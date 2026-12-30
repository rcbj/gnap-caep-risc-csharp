// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace IyaSec.Gnap.Tests;

public partial class SsfTests
{
    internal static readonly RSA Private = RSA.Create(2048);
    static readonly RSA Other = RSA.Create(2048);
    static readonly JsonObject Jwk = TestCrypto.RsaJwk(Private, "k1");

    internal sealed class Quiet : ISignalsLog
    {
        public void Info(string message) { }
        public void Warn(string message) { }
        public void Error(string message) { }
    }

    [Fact]
    public void VerifiesASetAndRefusesAnotherKey()
    {
        var good = Sign(new JsonObject { ["alg"] = "RS256", ["kid"] = "k1", ["typ"] = "secevent+jwt" }, new JsonObject { ["a"] = 1 }, Private);
        var verified = JwsVerify.Compact(good, new[] { Jwk });
        Assert.Equal(1, verified.Payload["a"].GetValue<int>());
        var badKey = Sign(new JsonObject { ["alg"] = "RS256", ["kid"] = "k1", ["typ"] = "secevent+jwt" }, new JsonObject { ["a"] = 1 }, Other);
        var err = Assert.Throws<GnapException>(() => JwsVerify.Compact(badKey, new[] { Jwk }));
        Assert.Contains("does not verify", err.Message);
        var badKid = Sign(new JsonObject { ["alg"] = "RS256", ["kid"] = "nope" }, new JsonObject { ["a"] = 1 }, Private);
        err = Assert.Throws<GnapException>(() => JwsVerify.Compact(badKid, new[] { Jwk }));
        Assert.Contains("kid nope", err.Message);
        var none = Sign(new JsonObject { ["alg"] = "none" }, new JsonObject { ["a"] = 1 }, Private);
        err = Assert.Throws<GnapException>(() => JwsVerify.Compact(none, new[] { Jwk }));
        Assert.Contains("does not verify", err.Message);
    }

    [Fact]
    public void ReadsSubjectForms()
    {
        Assert.Equal("https://schemas.openid.net/secevent/caep/event-type/session-revoked", Events.SessionRevoked);
        Assert.Equal("https://schemas.openid.net/secevent/risc/event-type/credential-compromise", Events.CredentialCompromise);
        var got = Events.SubjectOf(JsonNode.Parse("""
        {"format":"complex","user":{"format":"iss_sub","iss":"https://i","sub":"urn:uuid:a"},"session":{"format":"opaque","id":"S1"}}
        """), "https://i");
        Assert.Equal("urn:uuid:a", got["person"]);
        Assert.Equal("S1", got["idp_session"]);
        Assert.Equal(2, got.Count);
        Assert.Empty(Events.SubjectOf(JsonNode.Parse("""{"format":"iss_sub","iss":"https://other","sub":"urn:uuid:a"}"""), "https://i"));
        var email = Events.SubjectOf(JsonNode.Parse("""{"format":"email","email":"A@x.com"}"""), "https://i");
        Assert.Equal("A@x.com", email["email"]);
        Assert.Single(email);
    }

    [Fact]
    public void AnAccountWideEventWithASessionInItsSubjectEndsEverySessionOfThePerson()
    {
        var state = TxState.Start();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(state.Base, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOpt
        {
            Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP app-token" },
            PollIntervalMs = 60000,
            Log = new Quiet()
        });
        receiver.Start();
        receiver.Stop();
        receiver.Track(new TrackedSession { LocalId = "L-d1", Person = "urn:uuid:dora", Email = "dora@example.com", IdpSession = "IDP-D1" });
        receiver.Track(new TrackedSession { LocalId = "L-d2", Person = "urn:uuid:dora", Email = "dora@example.com", IdpSession = "IDP-D2" });
        receiver.Track(new TrackedSession { LocalId = "L-e1", Person = "urn:uuid:eve", Email = "eve@example.com", IdpSession = "IDP-E1" });
        JsonObject Complex() => JsonNode.Parse("""
        {"format":"complex","user":{"format":"iss_sub","sub":"urn:uuid:dora"},"session":{"format":"opaque","id":"IDP-D1"}}
        """).AsObject();
        // session-revoked narrows to the session it names...
        state.Deliver(Events.SessionRevoked, Complex(), null, Private);
        receiver.PollOnce();
        Assert.Equal(new[] { "L-d1" }, ended);
        // Acknowledged, so it is not delivered again.
        receiver.PollOnce();
        receiver.Track(new TrackedSession { LocalId = "L-d1", Person = "urn:uuid:dora", Email = "dora@example.com", IdpSession = "IDP-D1" });
        ended.Clear();
        // ...an account-wide event does not, though its subject names one session.
        state.Deliver(Events.AccountDisabled, Complex(), null, Private);
        receiver.PollOnce();
        Assert.Equal(new[] { "L-d1", "L-d2" }, ended.OrderBy(x => x, StringComparer.Ordinal));
        state.Stop();
    }

    [Fact]
    public void TheSessionsEndBeforeTheCallbackAndAThrowingCallbackStillAcknowledges()
    {
        var state = TxState.Start();
        var calls = 0;
        var receiver = new SignalsReceiver(state.Base, (_, _) =>
        {
            Interlocked.Increment(ref calls);
            throw new InvalidOperationException("the application failed");
        }, new ReceiverOpt
        {
            Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP app-token" },
            PollIntervalMs = 60000,
            Log = new Quiet()
        });
        receiver.Start();
        receiver.Stop();
        receiver.Track(new TrackedSession { LocalId = "L-f1", Person = "urn:uuid:fred", Email = "fred@example.com", IdpSession = "IDP-F1" });
        JsonObject Fred() => JsonNode.Parse("""{"format":"iss_sub","sub":"urn:uuid:fred"}""").AsObject();
        state.Deliver(Events.AccountDisabled, Fred(), null, Private);
        receiver.PollOnce();
        receiver.PollOnce();
        receiver.PollOnce();
        // Called once: the SET was acknowledged, not delivered again.
        Assert.Equal(1, calls);
        // And the session was ended by the library: a second event finds none.
        state.Deliver(Events.AccountDisabled, Fred(), null, Private);
        receiver.PollOnce();
        Assert.Equal(1, calls);
        state.Stop();
    }

    [Fact]
    public void Concurrency_a_remove_subject_is_never_sent_after_the_add_of_a_live_session()
    {
        var state = TxState.Start();
        state.PublishSubjects = true;
        var receiver = new SignalsReceiver(state.Base, (_, _) => { }, new ReceiverOpt
        {
            Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP app-token" },
            PollIntervalMs = 60000,
            Log = new Quiet()
        });
        receiver.Start();
        try
        {
            for (var round = 0; round < 50; round++)
            {
                var person = "urn:uuid:jo" + round;
                receiver.Track(new TrackedSession { LocalId = "L-" + round + "-1", Person = person, IdpSession = "I1" });
                using var barrier = new Barrier(2);
                var untrack = new Thread(() =>
                {
                    barrier.SignalAndWait();
                    receiver.Untrack("L-" + round + "-1");
                });
                var track = new Thread(() =>
                {
                    barrier.SignalAndWait();
                    receiver.Track(new TrackedSession { LocalId = "L-" + round + "-2", Person = person, IdpSession = "I2" });
                });
                untrack.Start();
                track.Start();
                untrack.Join();
                track.Join();
                receiver.PollOnce();
                List<(bool Add, string Who)> calls;
                lock (state.SubjectCalls) calls = state.SubjectCalls.Where(call => call.Who == person).ToList();
                Assert.NotEmpty(calls);
                Assert.True(calls[^1].Add, "round " + round + ": Remove Subject sent after the Add of a live session");
            }
        }
        finally
        {
            receiver.Stop();
            state.Stop();
        }
    }

    [Fact]
    public void AnAccountWideEventNamingOnlyAProviderSessionEndsEverySessionOfItsOwner()
    {
        var state = TxState.Start();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(state.Base, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOpt
        {
            Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP app-token" },
            PollIntervalMs = 60000,
            Log = new Quiet()
        });
        receiver.Start();
        receiver.Stop();
        receiver.Track(new TrackedSession { LocalId = "L-g1", Person = "urn:uuid:gil", IdpSession = "IDP-G1" });
        receiver.Track(new TrackedSession { LocalId = "L-g2", Person = "urn:uuid:gil", IdpSession = "IDP-G2" });
        receiver.Track(new TrackedSession { LocalId = "L-h1", Person = "urn:uuid:hal", IdpSession = "IDP-H1" });
        receiver.Track(new TrackedSession { LocalId = "L-n1", IdpSession = "IDP-N1" });
        JsonObject Sid(string id) => new() { ["format"] = "complex", ["session"] = new JsonObject { ["format"] = "opaque", ["id"] = id } };
        state.Deliver(Events.AccountDisabled, Sid("IDP-G1"), null, Private);
        receiver.PollOnce();
        Assert.Equal(new[] { "L-g1", "L-g2" }, ended.OrderBy(x => x, StringComparer.Ordinal));
        receiver.PollOnce();
        ended.Clear();
        // No known owner: the provider session's own sessions.
        state.Deliver(Events.AccountDisabled, Sid("IDP-N1"), null, Private);
        receiver.PollOnce();
        Assert.Equal(new[] { "L-n1" }, ended);
        receiver.PollOnce();
        ended.Clear();
        // A provider session shared by an owner and a session that named
        // nobody: the owner's sessions and the ownerless one all end.
        receiver.Track(new TrackedSession { LocalId = "L-m1", Person = "urn:uuid:hal", IdpSession = "IDP-M" });
        receiver.Track(new TrackedSession { LocalId = "L-m2", IdpSession = "IDP-M" });
        state.Deliver(Events.AccountDisabled, Sid("IDP-M"), null, Private);
        receiver.PollOnce();
        Assert.Equal(new[] { "L-h1", "L-m1", "L-m2" }, ended.OrderBy(x => x, StringComparer.Ordinal));
        state.Stop();
    }

    [Fact]
    public void AnAccountWideEventNamingABareOpaqueIdEndsThatPersonsSessions()
    {
        var state = TxState.Start();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(state.Base, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOpt
        {
            Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP app-token" },
            PollIntervalMs = 60000,
            Log = new Quiet()
        });
        receiver.Start();
        receiver.Stop();
        receiver.Track(new TrackedSession { LocalId = "L-p1", Person = "urn:uuid:pia", IdpSession = "urn:uuid:other" });
        receiver.Track(new TrackedSession { LocalId = "L-p2", Person = "urn:uuid:pia", IdpSession = "IDP-P2" });
        receiver.Track(new TrackedSession { LocalId = "L-q1", Person = "urn:uuid:quinn", IdpSession = "urn:uuid:pia" });
        Assert.Equal("urn:uuid:pia", Events.SubjectOf(JsonNode.Parse("""{"format":"opaque","id":"urn:uuid:pia"}"""), state.Base)["person"]);
        state.Deliver(Events.AccountDisabled, new JsonObject { ["format"] = "opaque", ["id"] = "urn:uuid:pia" }, null, Private);
        receiver.PollOnce();
        // The person's sessions, and not a session whose provider id is that value.
        Assert.Equal(new[] { "L-p1", "L-p2" }, ended.OrderBy(x => x, StringComparer.Ordinal));
        state.Stop();
    }

    [Fact]
    public void PollsWithTheGnapTokenAndAcknowledges()
    {
        var state = TxState.Start();
        var ended = new List<string[]>();
        var seen = new List<SignalEvent>();
        var signed = new List<SsfRequest>();
        var gate = new object();
        var receiver = new SignalsReceiver(state.Base, (ids, _) => ended.Add(ids.ToArray()), new ReceiverOpt
        {
            Headers = request =>
            {
                lock (gate) signed.Add(request);
                return new Dictionary<string, string> { ["authorization"] = "GNAP app-token" };
            },
            PollIntervalMs = 60000,
            Log = new Quiet()
        });
        receiver.On("*", seen.Add);
        receiver.Start();
        receiver.Stop();
        Assert.Equal(1, state.Streams);
        Assert.Equal("GNAP app-token", state.Authorization);
        Assert.Equal("s1", receiver.Stream["stream_id"].GetValue<string>());
        string createBody;
        lock (gate) createBody = signed.Last(request => request.Method == "POST" && request.Url.EndsWith("/ssf/stream")).Body;
        Assert.Contains("\"delivery\"", createBody);
        receiver.Track(new TrackedSession { LocalId = "L-a1", Person = "urn:uuid:alice", Email = "alice@example.com", IdpSession = "IDP-A1" });
        receiver.Track(new TrackedSession { LocalId = "L-a2", Person = "urn:uuid:alice", Email = "alice@example.com", IdpSession = "IDP-A2" });
        receiver.Track(new TrackedSession { LocalId = "L-b1", Person = "urn:uuid:bob", Email = "bob@example.com", IdpSession = "IDP-B1" });
        var revoked = state.Deliver(Events.SessionRevoked, JsonNode.Parse("""
        {"format":"complex","user":{"format":"iss_sub","sub":"urn:uuid:alice"},"session":{"format":"opaque","id":"IDP-A1"}}
        """).AsObject(), null, Private);
        state.Deliver(Events.CredentialChange, new JsonObject { ["format"] = "iss_sub", ["iss"] = state.Base, ["sub"] = "urn:uuid:bob" }, new JsonObject { ["credential_type"] = "password" }, Private);
        receiver.PollOnce();
        Assert.Single(ended);
        Assert.Equal(new[] { "L-a1" }, ended[0]);
        Assert.Equal(2, seen.Count);
        Assert.True(seen[0].Ended);
        Assert.Equal(Events.CredentialChange, seen[1].Type);
        Assert.False(seen[1].Ended);
        SsfRequest poll;
        lock (gate) poll = signed.First(request => request.Url.Contains("/ssf/poll/"));
        Assert.Equal("POST", poll.Method);
        Assert.Contains("maxEvents", poll.Body);
        receiver.PollOnce();
        var acked = state.Acked.ToArray();
        Assert.NotEmpty(acked);
        Assert.Equal(revoked, acked[0]);
        Assert.Equal(new[] { revoked }.Concat(acked.Where(item => item != revoked)).ToArray(), acked);
        var bad = state.Deliver(Events.AccountDisabled, new JsonObject { ["format"] = "email", ["email"] = "alice@example.com" }, null, Other);
        receiver.PollOnce();
        receiver.PollOnce();
        Assert.Equal("invalid_key", state.Errs[bad]["err"]);
        receiver.Verify("abc");
        receiver.Stop();
        state.Stop();
    }

    [Fact]
    public void A401IsReportedAndTheNextPollCarriesANewGrant()
    {
        var state = TxState.Start();
        // The application's own cached grant, as the demo keeps it: requested when missing, dropped on a 401.
        var gate = new object();
        Grant cached = null;
        var requested = 0;
        var told = new List<SsfUnauthorized>();
        Grant Current()
        {
            lock (gate)
            {
                if (cached == null)
                {
                    requested++;
                    cached = new Grant { AccessToken = requested == 1 ? "app-token" : "app-token-" + requested };
                }
                return cached;
            }
        }
        var seen = new List<SignalEvent>();
        var receiver = new SignalsReceiver(state.Base, (_, _) => { }, new ReceiverOpt
        {
            Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP " + Current().AccessToken },
            OnUnauthorized = refused =>
            {
                lock (gate)
                {
                    told.Add(refused);
                    if (refused.Carried(cached)) cached = null;
                }
            },
            PollIntervalMs = 60000,
            Log = new Quiet()
        });
        receiver.On("*", seen.Add);
        receiver.Start();
        receiver.Stop();
        Assert.Equal(1, requested);
        // The session is revoked: iya-sts no longer accepts the grant's token.
        state.Accepted = "GNAP app-token-2";
        var err = Assert.Throws<GnapException>(() => receiver.PollOnce());
        Assert.Equal("ssf", err.Code);
        Assert.Equal(401, err.Context);
        var refused = Assert.Single(told);
        Assert.Equal(401, refused.Status);
        Assert.Equal("POST", refused.Method);
        Assert.Contains("/ssf/poll/", refused.Url);
        Assert.Equal("GNAP app-token", refused.Authorization);
        // The next poll requests a new grant, carries its token and is answered.
        var jti = state.Deliver(Events.CredentialChange, new JsonObject { ["format"] = "iss_sub", ["sub"] = "urn:uuid:bob" }, null, Private);
        receiver.PollOnce();
        Assert.Equal(2, requested);
        Assert.Equal("GNAP app-token-2", state.Authorization);
        Assert.Equal(jti, Assert.Single(seen).Jti);
        Assert.Equal(1, state.Unauthorized);
        // A stale 401 (a token already replaced) leaves the new grant alone.
        Assert.False(refused.Carried(cached));
        state.Stop();
    }

    [Fact]
    public void A401WithoutACallbackStillFailsThePoll()
    {
        var state = TxState.Start();
        var receiver = new SignalsReceiver(state.Base, (_, _) => { }, new ReceiverOpt
        {
            Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP app-token" },
            PollIntervalMs = 60000,
            Log = new Quiet()
        });
        receiver.Start();
        receiver.Stop();
        state.Accepted = "GNAP other";
        var err = Assert.Throws<GnapException>(() => receiver.PollOnce());
        Assert.Contains("401", err.Message);
        state.Stop();
    }

    static string Sign(JsonObject header, JsonObject payload, RSA key) => TestCrypto.SignJws(header, payload, key);

    sealed class TxItem
    {
        public string Jti;
        public string Token;
    }

    internal sealed class TxState
    {
        public string Base;
        public int Streams;
        public string Authorization = "";
        // The token the stub accepts; a test changes it to revoke the one in use.
        public string Accepted = "GNAP app-token";
        public int Unauthorized;
        public List<string> Acked = new();
        public Dictionary<string, Dictionary<string, string>> Errs = new();
        public volatile bool PublishSubjects;
        public readonly List<(bool Add, string Who)> SubjectCalls = new();
        readonly List<TxItem> queue = new();
        readonly object gate = new();
        WebApplication app;

        public static TxState Start()
        {
            var state = new TxState();
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            state.app = builder.Build();
            state.app.Run(ctx => state.Handle(ctx));
            state.app.StartAsync().GetAwaiter().GetResult();
            var feature = state.app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>();
            state.Base = feature.Addresses.First(item => item.StartsWith("http://")).TrimEnd('/');
            return state;
        }

        public void Stop() => app.StopAsync().GetAwaiter().GetResult();

        public int AckedCount()
        {
            lock (gate) return Acked.Count;
        }

        public string Deliver(string eventType, JsonObject subId, JsonObject extra, RSA key)
        {
            var jti = TestCrypto.B64Url(RandomNumberGenerator.GetBytes(16));
            var subject = subId.DeepClone().AsObject();
            if (subject["user"] is JsonObject user) user["iss"] = Base;
            else if (subject["iss"] == null) subject["iss"] = Base;
            var body = new JsonObject { ["event_timestamp"] = 1 };
            if (extra != null) foreach (var pair in extra) body[pair.Key] = pair.Value?.DeepClone();
            var token = TestCrypto.SignJws(
                new JsonObject { ["alg"] = "RS256", ["kid"] = "k1", ["typ"] = "secevent+jwt" },
                new JsonObject
                {
                    ["iss"] = Base, ["aud"] = "my-app", ["jti"] = jti, ["iat"] = 1,
                    ["sub_id"] = subject,
                    ["events"] = new JsonObject { [eventType] = body }
                }, key ?? Private);
            lock (gate) queue.Add(new TxItem { Jti = jti, Token = token });
            return jti;
        }

        async Task Handle(HttpContext ctx)
        {
            var raw = await new StreamReader(ctx.Request.Body).ReadToEndAsync();
            var path = ctx.Request.Path.Value ?? "/";
            var auth = ctx.Request.Headers.Authorization.ToString();
            string accepted;
            lock (gate) { Authorization = auth; accepted = Accepted; }
            if (auth != accepted && path != "/.well-known/ssf-configuration" && !path.StartsWith("/jwks"))
            {
                lock (gate) Unauthorized++;
                await Json(ctx, 401, new JsonObject { ["error"] = "invalid_token" });
                return;
            }
            if (path == "/.well-known/ssf-configuration" && ctx.Request.Method == "GET")
            {
                await Json(ctx, 200, new JsonObject
                {
                    ["issuer"] = Base,
                    ["jwks_uri"] = Base + "/jwks",
                    ["configuration_endpoint"] = Base + "/ssf/stream",
                    ["verification_endpoint"] = Base + "/ssf/verify",
                    ["delivery_methods_supported"] = new JsonArray("urn:ietf:rfc:8936"),
                    ["add_subject_endpoint"] = PublishSubjects ? Base + "/ssf/subjects:add" : null,
                    ["remove_subject_endpoint"] = PublishSubjects ? Base + "/ssf/subjects:remove" : null,
                });
                return;
            }
            if (path.StartsWith("/ssf/subjects:", StringComparison.Ordinal) && ctx.Request.Method == "POST")
            {
                var subject = JsonUtil.Obj(JsonUtil.Parse(raw)["subject"]);
                var who = JsonUtil.Str(subject?["sub"]) ?? JsonUtil.Str(subject?["email"]) ?? "";
                lock (SubjectCalls) SubjectCalls.Add((path.EndsWith("add", StringComparison.Ordinal), who));
                ctx.Response.StatusCode = 204;
                return;
            }
            if (path == "/jwks")
            {
                await Json(ctx, 200, new JsonObject { ["keys"] = new JsonArray(Jwk.DeepClone()) });
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.Method == "GET")
            {
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsync("[]");
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.Method == "POST")
            {
                var body = JsonNode.Parse(raw).AsObject();
                int id;
                lock (gate) { Streams++; id = Streams; }
                var delivery = body["delivery"].AsObject();
                await Json(ctx, 201, new JsonObject
                {
                    ["stream_id"] = "s" + id,
                    ["iss"] = Base,
                    ["aud"] = "my-app",
                    ["delivery"] = new JsonObject { ["method"] = delivery["method"].GetValue<string>(), ["endpoint_url"] = Base + "/ssf/poll/s" + id },
                    ["events_requested"] = body["events_requested"].DeepClone(),
                    ["events_delivered"] = body["events_requested"].DeepClone()
                });
                return;
            }
            if (path == "/ssf/verify")
            {
                ctx.Response.StatusCode = 204;
                return;
            }
            if (path.StartsWith("/ssf/poll/"))
            {
                var body = string.IsNullOrEmpty(raw) ? new JsonObject() : JsonNode.Parse(raw).AsObject();
                lock (gate)
                {
                    if (body["ack"] is JsonArray ack)
                        foreach (var item in ack)
                        {
                            var jti = item.GetValue<string>();
                            Acked.Add(jti);
                            queue.RemoveAll(one => one.Jti == jti);
                        }
                    if (body["setErrs"] is JsonObject setErrs)
                        foreach (var pair in setErrs)
                        {
                            var doc = new Dictionary<string, string>();
                            foreach (var field in pair.Value.AsObject()) doc[field.Key] = field.Value.GetValue<string>();
                            Errs[pair.Key] = doc;
                            queue.RemoveAll(one => one.Jti == pair.Key);
                        }
                }
                string payload;
                lock (gate)
                {
                    var sets = new JsonObject();
                    foreach (var item in queue) sets[item.Jti] = item.Token;
                    payload = new JsonObject { ["sets"] = sets, ["moreAvailable"] = false }.ToJsonString();
                }
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsync(payload);
                return;
            }
            await Json(ctx, 404, new JsonObject { ["error"] = "not_found" });
        }

        static async Task Json(HttpContext ctx, int status, JsonObject body)
        {
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = "application/json";
            await ctx.Response.WriteAsync(body.ToJsonString());
        }
    }
}
