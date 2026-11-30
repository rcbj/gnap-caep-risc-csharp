// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Reflection;
using System.Text.Json.Nodes;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// The concurrency suite, part one: one GnapClient shared by many request
/// threads, as a web application shares it, against the authorization server
/// stub of <see cref="ClientTests"/>. Threads start together (a barrier).
/// The class shares the stub with the demo tests, so they run in one collection.
/// </summary>
[Collection("GNAP_CONFIG")]
public partial class ClientTests
{
    const int Users = 8;

    internal static void Together(int count, Action<int> body)
    {
        using var barrier = new Barrier(count);
        var errors = new List<Exception>();
        var threads = Enumerable.Range(0, count).Select(index => new Thread(() =>
        {
            barrier.SignalAndWait();
            try
            {
                body(index);
            }
            catch (Exception err)
            {
                lock (errors) errors.Add(err);
            }
        }) { IsBackground = true }).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(60)), "a thread did not finish"));
        Assert.Empty(errors);
    }

    int Continues()
    {
        lock (As) return As.Seen.ToList().Count(call => call.Url == "/continue");
    }

    [Fact]
    public void Concurrency_one_finish_of_an_interaction_succeeds()
    {
        for (var round = 0; round < 40; round++)
        {
            As.Reset();
            var gnap = ClientFor("httpsig");
            var (result, request) = Started(gnap);
            var digest = FinishHash(request["interact"]["finish"]["nonce"].GetValue<string>(), "ref-" + round);
            var won = 0;
            var refused = 0;
            Together(Users, _ =>
            {
                try
                {
                    gnap.FinishRedirect(new Dictionary<string, string> { ["hash"] = digest, ["interact_ref"] = "ref-" + round }, new[] { result.Pending.Id });
                    Interlocked.Increment(ref won);
                }
                catch (GnapException)
                {
                    Interlocked.Increment(ref refused);
                }
            });
            Assert.Equal(1, won);
            Assert.Equal(Users - 1, refused);
            Assert.Equal(1, Continues());
        }
    }

    [Fact]
    public void Concurrency_users_finish_at_once_and_none_finishes_another_browsers_sign_in()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var started = new (string Id, string Digest, string Ref)[Users];
        Together(Users, k =>
        {
            var result = gnap.RequestGrant();
            var nonce = result.Pending.ClientNonce;
            started[k] = (result.Pending.Id, FinishHash(nonce, "ref-user-" + k), "ref-user-" + k);
        });
        Assert.Equal(Users, started.Select(s => s.Id).Distinct().Count());
        // A browser presenting another browser's finish is refused, and that
        // sign-in is still there for its own browser.
        var stolen = Assert.Throws<GnapException>(() => gnap.FinishRedirect(
            new Dictionary<string, string> { ["hash"] = started[1].Digest, ["interact_ref"] = started[1].Ref }, new[] { started[0].Id }));
        Assert.Contains("not a sign-in this browser started", stolen.Message);
        var grants = new Grant[Users];
        Together(Users, k =>
        {
            grants[k] = gnap.FinishRedirect(new Dictionary<string, string> { ["hash"] = started[k].Digest, ["interact_ref"] = started[k].Ref }, new[] { started[k].Id }).Grant;
        });
        Assert.All(grants, grant => Assert.NotNull(grant.Subject));
        Assert.Equal(Users, Continues());
    }

    [Fact]
    public void Concurrency_a_client_only_grant_asks_for_no_interaction_and_no_subject()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var grants = new Grant[Users];
        Together(Users, k => grants[k] = gnap.RequestClientGrant(new List<JsonNode> { "ssf.read" }));
        Assert.All(grants, grant => Assert.Equal("app-token", grant.AccessToken));
        Assert.All(grants, grant => Assert.Null(grant.Subject));
        List<Seen> posts;
        lock (As) posts = As.Seen.Where(call => call.Method == "POST" && call.Url == "/gnap").ToList();
        Assert.Equal(Users, posts.Count);
        foreach (var post in posts)
        {
            var body = JsonNode.Parse(post.Body)!.AsObject();
            Assert.Null(body["interact"]);
            Assert.Null(body["subject"]);
        }
    }

    [Fact]
    public void Concurrency_the_back_channel_reuses_its_clients()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var clients = (System.Collections.ICollection)typeof(Http).GetField("Clients", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        gnap.RequestClientGrant();
        var before = clients.Count;
        Together(Users, _ =>
        {
            for (var i = 0; i < 4; i++) gnap.RequestClientGrant();
        });
        Assert.Equal(before, clients.Count);
        Assert.True(clients.Count <= Http.MaxCachedClients);
        var answers = Task.WhenAll(Enumerable.Range(0, Users).Select(_ => Http.SendAsync(As.Base + "/jwks", "GET", null, null, gnap.Tls(), "test"))).GetAwaiter().GetResult();
        Assert.All(answers, answer => Assert.Equal(200, answer.Status));
    }
}

/// <summary>The concurrency suite, part two: one receiver shared by request threads and its poll.</summary>
public partial class SsfTests
{
    static SignalsReceiver Receiver(TxState state, Action<IReadOnlyList<string>, SignalEvent> onEnd) =>
        new(state.Base, (ids, evt) => onEnd(ids, evt), new ReceiverOpt
        {
            Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP app-token" },
            PollIntervalMs = 60000,
            Log = new Quiet(),
        });

    [Fact]
    public void Concurrency_a_session_revoked_for_one_user_ends_only_that_users_session()
    {
        var state = TxState.Start();
        var ended = new List<string>();
        var receiver = Receiver(state, (ids, _) => { lock (ended) ended.AddRange(ids); });
        receiver.Start();
        try
        {
            ClientTests.Together(8, k =>
            {
                receiver.Track(new TrackedSession { LocalId = "L-a" + k, Person = "urn:uuid:alice", Email = "alice@example.com", IdpSession = "IDP-A" + k });
                receiver.Track(new TrackedSession { LocalId = "L-b" + k, Person = "urn:uuid:bob", Email = "bob@example.com", IdpSession = "IDP-B" + k });
            });
            state.Deliver(Events.SessionRevoked, JsonNode.Parse("""
            {"format":"complex","user":{"format":"iss_sub","sub":"urn:uuid:alice"},"session":{"format":"opaque","id":"IDP-A3"}}
            """)!.AsObject(), null, Private);
            state.Deliver(Events.SessionRevoked, JsonNode.Parse("""
            {"format":"complex","user":{"format":"iss_sub","sub":"urn:uuid:carol"},"session":{"format":"opaque","id":"IDP-NOBODY"}}
            """)!.AsObject(), null, Private);
            receiver.PollOnce();
            Assert.Equal(new[] { "L-a3" }, ended);
        }
        finally
        {
            receiver.Stop();
            state.Stop();
        }
    }

    [Fact]
    public void Concurrency_track_untrack_handlers_and_polls_at_once_raise_nothing()
    {
        var state = TxState.Start();
        var receiver = Receiver(state, (_, _) => { });
        receiver.Start();
        try
        {
            ClientTests.Together(8, k =>
            {
                for (var i = 0; i < 40; i++)
                {
                    var local = "T-" + k + "-" + i;
                    receiver.Track(new TrackedSession { LocalId = local, Person = "urn:uuid:dana", Email = "dana@example.com", IdpSession = "IDP-D" + k + "-" + i });
                    if (i % 2 == 0) receiver.Untrack(local);
                    if (k == 0 && i % 10 == 0) receiver.On("*", _ => { });
                    if (k == 1 && i % 10 == 0) receiver.PollOnce();
                }
            });
        }
        finally
        {
            receiver.Stop();
            state.Stop();
        }
    }

    [Fact]
    public void Concurrency_poll_while_stopping_raises_nothing_unexpected()
    {
        var state = TxState.Start();
        var receiver = Receiver(state, (_, _) => { });
        receiver.Start();
        var polls = Task.Run(() =>
        {
            for (var i = 0; i < 20; i++)
            {
                try
                {
                    receiver.PollOnce();
                }
                catch (GnapException)
                {
                }
            }
        });
        Thread.Sleep(20);
        receiver.Stop();
        Assert.True(polls.Wait(TimeSpan.FromSeconds(20)));
        Assert.Null(polls.Exception);
        state.Stop();
    }
}

/// <summary>The concurrency suite, part three: the demo. GNAP_CONFIG is process-wide, so these run alone.</summary>
[Collection("GNAP_CONFIG")]
public class DemoConcurrencyTests
{
    [Fact]
    public void Concurrency_demo_an_unmatched_session_revoked_ends_only_the_named_persons_sessions()
    {
        var sessions = new List<(string, Person)>
        {
            ("L-alice", new Person { Sub = "urn:uuid:alice", Email = "alice@example.com" }),
            ("L-bob", new Person { Sub = "urn:uuid:bob", Email = "bob@example.com" }),
        };
        SignalEvent Revoked(Dictionary<string, string> subject) => new() { Type = Events.SessionRevoked, Subject = subject, Sessions = new List<string>() };
        Assert.Equal(new[] { "L-alice" }, DemoApp.UnmatchedRevocation(Revoked(new() { ["person"] = "urn:uuid:alice", ["idp_session"] = "sign-on-1" }), sessions));
        Assert.Equal(new[] { "L-bob" }, DemoApp.UnmatchedRevocation(Revoked(new() { ["email"] = "BOB@example.com" }), sessions));
        Assert.Empty(DemoApp.UnmatchedRevocation(Revoked(new() { ["person"] = "urn:uuid:carol" }), sessions));
        Assert.Empty(DemoApp.UnmatchedRevocation(Revoked(new()), sessions));
        var matched = Revoked(new() { ["person"] = "urn:uuid:alice" });
        matched.Sessions.Add("L-alice");
        Assert.Empty(DemoApp.UnmatchedRevocation(matched, sessions));
    }

    [Fact]
    public void Concurrency_demo_builds_one_receiver_and_polls_as_the_application()
    {
        var tx = SsfTests.TxState.Start();
        var dir = Directory.CreateTempSubdirectory("gnap-conc-");
        var before = Environment.GetEnvironmentVariable("GNAP_CONFIG");
        try
        {
            var config = ClientTests.ConfigJson("httpsig");
            config["ssf"] = new JsonObject { ["transmitter"] = tx.Base, ["pollIntervalMs"] = 60000 };
            var path = Path.Combine(dir.FullName, "gnap.json");
            File.WriteAllText(path, config.ToJsonString());
            Environment.SetEnvironmentVariable("GNAP_CONFIG", path);
            var demo = new DemoApp("", false, "3000");
            var watch = typeof(DemoApp).GetMethod("Watch", BindingFlags.NonPublic | BindingFlags.Instance)!;
            // Eight people finish signing in at once, each with their own grant.
            ClientTests.Together(8, k =>
            {
                var person = new Person { Sub = "urn:uuid:user-" + k, Email = "user-" + k + "@example.com" };
                var grant = new Grant { AccessToken = "user-token-" + k, GrantId = "grant-" + k, Subject = person };
                watch.Invoke(demo, new object[] { grant, person });
            });
            // One stream, created and polled with the application's own token
            // (the stub refuses anything else), never a person's.
            Assert.Equal(1, tx.Streams);
            Assert.Equal("GNAP app-token", tx.Authorization);
            var receiver = (SignalsReceiver)typeof(DemoApp).GetField("receiver", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(demo)!;
            receiver.PollOnce();
            Assert.Equal("GNAP app-token", tx.Authorization);
            receiver.Stop();
        }
        finally
        {
            Environment.SetEnvironmentVariable("GNAP_CONFIG", before);
            dir.Delete(true);
            tx.Stop();
        }
    }
}
