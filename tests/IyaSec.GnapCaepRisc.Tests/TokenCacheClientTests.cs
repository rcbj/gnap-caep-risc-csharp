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
        Assert.Equal(1, pending.Count);
        foreach (DictionaryEntry entry in pending)
        {
            var slot = (string)entry.Key;
            Assert.NotEqual(result.Pending.Id, slot);
            Assert.DoesNotContain(result.Pending.Id, slot);
            var held = entry.Value!.ToString()!;
            Assert.DoesNotContain(result.Pending.Continuation.AccessToken, held);
            Assert.DoesNotContain(result.Pending.ClientNonce, held);
            Assert.DoesNotContain(result.Pending.ServerNonce, held);
            Assert.Contains("\"v\":1", held);
        }
        var digest = FinishHash(request["interact"]["finish"]["nonce"].GetValue<string>(), "ref-1");
        var done = gnap.FinishRedirect(new Dictionary<string, string> { ["hash"] = digest, ["interact_ref"] = "ref-1" }, new[] { result.Pending.Id });
        Assert.Equal("access-1", done.Grant.AccessToken);
        Assert.Equal(0, pending.Count);
    }

    [Fact]
    public void Concurrency_callers_with_one_grant_rotate_it_once()
    {
        As.Reset();
        var gnap = ClientFor("httpsig");
        for (var round = 0; round < 5; round++)
        {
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
        var pending = new Pending { Id = "id-secret-value", ClientNonce = "cn-secret-value", ServerNonce = "sn-secret-value", Continuation = grant.Continuation };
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
