// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Collections;
using System.Reflection;
using System.Text.Json.Nodes;

namespace IyaSec.Gnap.Tests;

// The client's in-memory token state (docs/token-cache.md): sealed grants in
// progress under hashed keys, single-flight rotation, redaction. Every option
// is off and the defaults need nothing external.
public partial class ClientTests
{
    static IDictionary PendingOf(GnapClient gnap) =>
        (IDictionary)typeof(GnapClient).GetField("pending", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(gnap)!;

    [Fact]
    public void GrantsInProgressAreSealedUnderHashedKeysAndStillFinish()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var (result, request) = Started(gnap);
        var pending = PendingOf(gnap);
        Assert.Single(pending);
        foreach (DictionaryEntry entry in pending)
        {
            var slot = (string)entry.Key;
            Assert.NotEqual(result.Pending.Id, slot);
            Assert.DoesNotContain(result.Pending.Id, slot);
            var held = entry.Value!.ToString()!;
            Assert.DoesNotContain(result.Pending.Continuation.AccessToken, held);
            Assert.DoesNotContain(request["interact"]["finish"]["nonce"].GetValue<string>(), held);
            Assert.DoesNotContain("server-nonce", held);
            Assert.Contains("\"v\":1", held);
        }
        var digest = FinishHash(request["interact"]["finish"]["nonce"].GetValue<string>(), "ref-1");
        var done = gnap.FinishRedirect(new Dictionary<string, string> { ["hash"] = digest, ["interact_ref"] = "ref-1" }, new[] { result.Pending.Id });
        Assert.Equal("access-1", done.Grant.AccessToken);
        Assert.Empty(pending);
    }

    [Fact]
    public void TheIdAGrantInProgressIsKeptUnderIsNotItsNonce()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var (result, request) = Started(gnap);
        var nonce = request["interact"]["finish"]["nonce"].GetValue<string>();
        var pending = result.Pending;
        Assert.NotEqual(nonce, pending.Id);
        Assert.DoesNotContain(nonce, pending.Id);
        Assert.Equal(43, pending.Id.Length);
        // No public property and no ToString carries a nonce.
        foreach (var property in typeof(Pending).GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            var value = Convert.ToString(property.GetValue(pending)) ?? "";
            Assert.DoesNotContain(nonce, value);
            Assert.DoesNotContain("server-nonce", value);
        }
        Assert.DoesNotContain(nonce, pending.ToString());
        Assert.DoesNotContain(nonce, result.ToString() ?? "");
        // The old nonce properties still compile, with no warning (a build that
        // treats warnings as errors still builds), and are always null.
        Assert.Null(pending.ClientNonce);
        Assert.Null(pending.ServerNonce);
        var legacy = new Pending { Id = "x", ClientNonce = "ignored", ServerNonce = "ignored" };
        Assert.Null(legacy.ClientNonce);
        Assert.Null(legacy.ServerNonce);
        foreach (var name in new[] { "ClientNonce", "ServerNonce" })
        {
            var property = typeof(Pending).GetProperty(name)!;
            Assert.Empty(property.GetCustomAttributes(typeof(ObsoleteAttribute), false));
            var hidden = (System.ComponentModel.EditorBrowsableAttribute)property.GetCustomAttributes(typeof(System.ComponentModel.EditorBrowsableAttribute), false).Single();
            Assert.Equal(System.ComponentModel.EditorBrowsableState.Never, hidden.State);
        }
        // The id is taken back unchanged.
        var digest = FinishHash(nonce, "ref-id");
        var done = gnap.FinishRedirect(new Dictionary<string, string> { ["hash"] = digest, ["interact_ref"] = "ref-id" }, new[] { pending.Id });
        Assert.Equal("access-1", done.Grant.AccessToken);
    }

    [Fact]
    public void Concurrency_callers_with_one_grant_rotate_it_once()
    {
        As.Reset();
        for (var round = 0; round < 5; round++)
        {
            // A client per round: the stub issues every grant the same manage
            // token, and one client rotates a manage token only once.
            var gnap = ClientFor("httpsig");
            var (result, request) = Started(gnap);
            var digest = FinishHash(request["interact"]["finish"]["nonce"].GetValue<string>(), "ref-" + round);
            var done = gnap.FinishRedirect(new Dictionary<string, string> { ["hash"] = digest, ["interact_ref"] = "ref-" + round }, new[] { result.Pending.Id });
            done.Grant.ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 10000;
            As.ClearSeen();
            const int Callers = 8;
            var got = new Grant[Callers];
            using var barrier = new Barrier(Callers);
            var threads = Enumerable.Range(0, Callers).Select(k => new Thread(() =>
            {
                barrier.SignalAndWait();
                got[k] = gnap.EnsureFresh(done.Grant);
            })).ToList();
            threads.ForEach(t => t.Start());
            threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30))));
            Assert.Single(As.Seen, call => call.Url == "/token/grant-9" && call.Method == "POST");
            Assert.All(got, g => Assert.Same(got[0], g));
            Assert.Equal("access-2", got[0].AccessToken);
            // A later call with the old grant gets the rotated one, not a second rotation.
            Assert.Same(got[0], gnap.EnsureFresh(done.Grant));
            Assert.Single(As.Seen, call => call.Url == "/token/grant-9" && call.Method == "POST");
        }
    }

    [Fact]
    public void Concurrency_a_grant_rebuilt_by_the_application_is_still_rotated_once()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var (result, request) = Started(gnap);
        var digest = FinishHash(request["interact"]["finish"]["nonce"].GetValue<string>(), "ref-rebuilt");
        var done = gnap.FinishRedirect(new Dictionary<string, string> { ["hash"] = digest, ["interact_ref"] = "ref-rebuilt" }, new[] { result.Pending.Id });
        As.ClearSeen();
        const int Callers = 8;
        var got = new Grant[Callers];
        using var barrier = new Barrier(Callers);
        // Each caller rebuilds the grant from what the application stored,
        // as a web farm or a session store does: no two hold the same object.
        var threads = Enumerable.Range(0, Callers).Select(k => new Thread(() =>
        {
            var copy = new Grant
            {
                AccessToken = done.Grant.AccessToken, Bearer = done.Grant.Bearer, Access = done.Grant.Access,
                ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 10000,
                Manage = new Continuation { Uri = done.Grant.Manage.Uri, AccessToken = done.Grant.Manage.AccessToken },
                InstanceId = done.Grant.InstanceId, Subject = done.Grant.Subject, GrantId = done.Grant.GrantId,
            };
            barrier.SignalAndWait();
            got[k] = gnap.EnsureFresh(copy);
        })).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30))));
        Assert.Single(As.Seen, call => call.Url == "/token/grant-9" && call.Method == "POST");
        Assert.All(got, g => Assert.Same(got[0], g));
        Assert.Equal("access-2", got[0].AccessToken);
    }

    [Fact]
    public void ARotationAnswerWithoutManageAndAShortLifetimeIsFollowedABoundedNumberOfTimes()
    {
        As.Reset();
        As.RotateWithoutManage = true;
        var gnap = ClientFor("httpsig");
        var start = new Grant
        {
            AccessToken = "access-1", ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 10_000,
            Manage = new Continuation { Uri = As.Base + "/token/grant-9", AccessToken = "manage-1" },
        };
        // The answer keeps manage-1 and expires in 30 s: the rotated grant is
        // itself due, under the same manage token.
        var first = Task.Run(() => gnap.EnsureFresh(start));
        Assert.True(first.Wait(TimeSpan.FromSeconds(30)), "EnsureFresh did not return");
        Assert.Equal("access-r1", first.Result.AccessToken);
        Assert.Equal("manage-1", first.Result.Manage.AccessToken);
        Assert.Equal(1, As.Rotations);
        // The old grant again: followed through the memo to the grant it was
        // rotated into, which is due and rotated once more; it returns.
        var again = Task.Run(() => gnap.EnsureFresh(start));
        Assert.True(again.Wait(TimeSpan.FromSeconds(30)), "EnsureFresh did not return");
        Assert.InRange(As.Rotations, 1, 3);
    }

    [Fact]
    public void ARevocationForgetsWhatGrantsWereRotatedInto()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var start = new Grant
        {
            AccessToken = "access-1", ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 10_000,
            Manage = new Continuation { Uri = As.Base + "/token/grant-9", AccessToken = "manage-1" },
            Continuation = new Continuation { Uri = As.Base + "/continue/grant-9", AccessToken = "continue-1" },
        };
        var next = gnap.EnsureFresh(start);
        var memo = (IDictionary)typeof(GnapClient).GetField("rotated", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(gnap)!;
        Assert.Equal(1, memo.Count);
        gnap.Revoke(next.Continuation == null ? start : next);
        Assert.Equal(0, memo.Count);
        gnap.EnsureFresh(start);
        Assert.Equal(1, memo.Count);
        gnap.ForgetRotatedGrants();
        Assert.Equal(0, memo.Count);
    }

    [Fact]
    public void AnEndingEventForgetsWhatGrantsWereRotatedIntoWhenTheReceiverHasTheClient()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        gnap.EnsureFresh(new Grant
        {
            AccessToken = "access-1", ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 10_000,
            Manage = new Continuation { Uri = As.Base + "/token/grant-9", AccessToken = "manage-1" },
        });
        var memo = (IDictionary)typeof(GnapClient).GetField("rotated", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(gnap)!;
        Assert.Equal(1, memo.Count);
        var state = SsfTests.TxState.Start();
        try
        {
            var receiver = new SignalsReceiver(state.Base, (_, _) => { }, new ReceiverOpt
            {
                Headers = _ => new Dictionary<string, string> { ["authorization"] = "GNAP app-token" },
                PollIntervalMs = 60000,
                Log = new SsfTests.Quiet(),
                Client = gnap,
            });
            receiver.Start();
            receiver.Stop();
            receiver.Track(new TrackedSession { LocalId = "L-r1", Person = "urn:uuid:rio", IdpSession = "IDP-R1" });
            state.Deliver(Events.AccountDisabled, new JsonObject { ["format"] = "iss_sub", ["iss"] = state.Base, ["sub"] = "urn:uuid:rio" }, null, SsfTests.Private);
            receiver.PollOnce();
            Assert.Equal(0, memo.Count);
        }
        finally
        {
            state.Stop();
        }
    }

    [Fact]
    public void ARotationInFlightWhenTheMemoIsClearedDoesNotWriteItsEntry()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var memo = (IDictionary)typeof(GnapClient).GetField("rotated", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(gnap)!;
        As.HeldToken = "manage-gen";
        As.Hold.Reset();
        As.HeldEntered.Reset();
        var rotation = Task.Run(() => gnap.EnsureFresh(new Grant
        {
            AccessToken = "access-1", ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 10_000,
            Manage = new Continuation { Uri = As.Base + "/token/grant-9", AccessToken = "manage-gen" },
        }));
        try
        {
            Assert.True(As.HeldEntered.Wait(TimeSpan.FromSeconds(30)));
            gnap.ForgetRotatedGrants();
        }
        finally
        {
            As.Hold.Set();
        }
        Assert.NotNull(rotation.GetAwaiter().GetResult());
        Assert.Equal(0, memo.Count);
    }

    [Fact]
    public void AnEmailIsUsedOnlyWhenVerified()
    {
        Person Of(JsonNode verified)
        {
            var claims = new JsonObject { ["email"] = "Vi@example.com" };
            if (verified != null) claims["email_verified"] = verified;
            return new Person { Sub = "urn:uuid:vi", Email = "Vi@example.com", Claims = claims };
        }
        Assert.Equal("Vi@example.com", Of(true).VerifiedEmail);
        Assert.Null(Of("true").VerifiedEmail);
        Assert.Null(Of(false).VerifiedEmail);
        Assert.Null(Of(null).VerifiedEmail);
        // The claim itself is kept as sent.
        Assert.Equal("Vi@example.com", Of(false).Email);
        Assert.Null(Sessions.FromPerson("L-v1", Of(false), null).Email);
        Assert.Equal("Vi@example.com", Sessions.FromPerson("L-v2", Of(true), null).Email);
    }

    [Fact]
    public void Concurrency_a_rotation_in_flight_holds_up_no_other_grant()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        var uri = As.Base + "/token/grant-9";
        // Two manage tokens that the client's own keyed hash would put on the
        // same one of 64 stripes: a lock per stripe held across the HTTP call
        // would make the second wait for the first.
        var keys = (ICacheKeyProvider)typeof(GnapClient).GetField("pendingKeys", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(gnap)!;
        int Stripe(string token) => (StringComparer.Ordinal.GetHashCode(TokenCacheSlots.Session(keys, "manage\0" + uri + "\0" + token)) & int.MaxValue) % 64;
        var first = "manage-held";
        var second = Enumerable.Range(0, 10_000).Select(i => "manage-other-" + i).First(token => Stripe(token) == Stripe(first));
        Grant Expiring(string token) => new()
        {
            AccessToken = "access-1", ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 10_000,
            Manage = new Continuation { Uri = uri, AccessToken = token },
        };
        As.HeldToken = first;
        As.Hold.Reset();
        As.HeldEntered.Reset();
        try
        {
            var held = new Thread(() => gnap.EnsureFresh(Expiring(first)));
            held.Start();
            Assert.True(As.HeldEntered.Wait(TimeSpan.FromSeconds(30)));
            var other = Task.Run(() => gnap.EnsureFresh(Expiring(second)));
            Assert.True(other.Wait(TimeSpan.FromSeconds(10)), "a rotation in flight held up another grant's");
            Assert.Equal("access-2", other.Result.AccessToken);
            As.Hold.Set();
            Assert.True(held.Join(TimeSpan.FromSeconds(30)));
        }
        finally
        {
            As.Hold.Set();
            As.HeldToken = null;
        }
    }

    [Fact]
    public void Concurrency_a_push_finish_presented_at_once_is_claimed_once()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        // Other grants in progress, as a push finish has to look through them.
        for (var i = 0; i < 20; i++) Started(gnap);
        var (_, request) = Started(gnap);
        var digest = FinishHash(request["interact"]["finish"]["nonce"].GetValue<string>(), "ref-push");
        const int Callers = 8;
        var wins = 0;
        var refused = 0;
        using var barrier = new Barrier(Callers);
        var threads = Enumerable.Range(0, Callers).Select(k => new Thread(() =>
        {
            barrier.SignalAndWait();
            try
            {
                gnap.FinishPush(new JsonObject { ["hash"] = digest, ["interact_ref"] = "ref-push" });
                Interlocked.Increment(ref wins);
            }
            catch (GnapException)
            {
                Interlocked.Increment(ref refused);
            }
        })).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30))));
        Assert.Equal(1, wins);
        Assert.Equal(Callers - 1, refused);
        Assert.Equal(20, PendingOf(gnap).Count);
    }

    [Fact]
    public void NothingTheClientHoldsPrintsATokenOrANonce()
    {
        var grant = new Grant
        {
            AccessToken = "at-secret-value",
            Manage = new Continuation { Uri = "https://as.example/token/x", AccessToken = "manage-secret-value" },
            Continuation = new Continuation { Uri = "https://as.example/continue/x", AccessToken = "cont-secret-value" },
        };
        Assert.DoesNotContain("secret-value", grant.ToString());
        Assert.DoesNotContain("secret-value", grant.Manage.ToString());
        Assert.DoesNotContain("/continue/x", grant.Continuation.ToString());
        var pending = new Pending { Id = "id-secret-value", Continuation = grant.Continuation };
        Assert.DoesNotContain("secret-value", pending.ToString());
    }

    [Fact]
    public void RevokedContinuationsAreRememberedByTheirHash()
    {
        var gnap = ClientFor("httpsig");
        gnap.RememberRevoked("https://as.example/continue/grant-secret");
        var revoked = (IEnumerable)typeof(GnapClient).GetField("revoked", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(gnap)!;
        var held = revoked.Cast<string>().Single();
        Assert.Equal(TokenCacheSlots.Sha256("https://as.example/continue/grant-secret"), held);
    }
}
