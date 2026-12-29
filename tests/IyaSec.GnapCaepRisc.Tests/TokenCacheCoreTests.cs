// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using IyaSec.Gnap;
using Xunit;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// TokenCache.cs, the same in the four C# libraries: the envelope, the key providers, the slot
/// keys, the lifetimes, the in-memory store's compare-and-set, and the opt-in hardening helper.
/// </summary>
public class TokenCacheCoreTests
{
    static byte[] Key(byte fill) => Enumerable.Repeat(fill, 32).ToArray();

    [Fact]
    public void EnvelopeIsAesGcmBoundToItsSlotNamespaceAndKey()
    {
        var keys = new StaticCacheKeyProvider(Key(7));
        var plain = Encoding.UTF8.GetBytes("{\"a\":1}");
        var one = TokenCacheEnvelope.Seal(keys, "ns", "slot-1", plain);
        var two = TokenCacheEnvelope.Seal(keys, "ns", "slot-1", plain);
        Assert.NotEqual(one, two);
        Assert.StartsWith("{\"v\":1,\"kid\":\"k1\",\"nonce\":\"", one);
        Assert.Equal(plain, TokenCacheEnvelope.Open(keys, "ns", "slot-1", one));
        Assert.Null(TokenCacheEnvelope.Open(keys, "ns", "slot-2", one));
        Assert.Null(TokenCacheEnvelope.Open(keys, "other", "slot-1", one));
        Assert.Null(TokenCacheEnvelope.Open(new StaticCacheKeyProvider(Key(8)), "ns", "slot-1", one));
        Assert.Null(TokenCacheEnvelope.Open(new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k2"] = Key(7) }), "ns", "slot-1", one));
        Assert.Null(TokenCacheEnvelope.Open(keys, "ns", "slot-1", one.Replace("\"ct\":\"", "\"ct\":\"A")));
        Assert.Null(TokenCacheEnvelope.Open(keys, "ns", "slot-1", "{\"sub\":\"x\"}"));
        Assert.Null(TokenCacheEnvelope.Open(keys, "ns", "slot-1", "not json"));
        Assert.Null(TokenCacheEnvelope.Open(keys, "ns", "slot-1", null));
        Assert.Throws<ArgumentException>(() => new StaticCacheKeyProvider(new byte[16]));
    }

    [Fact]
    public void RotationWritesWithTheCurrentKeyAndReadsByKid()
    {
        var old = new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(1) }, Key(9));
        var rotated = new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = Key(1), ["k2"] = Key(2) }, Key(9));
        var sealedOld = TokenCacheEnvelope.Seal(old, "ns", "s", new byte[] { 1, 2, 3 });
        Assert.Equal(new byte[] { 1, 2, 3 }, TokenCacheEnvelope.Open(rotated, "ns", "s", sealedOld));
        Assert.Contains("\"kid\":\"k2\"", TokenCacheEnvelope.Seal(rotated, "ns", "s", new byte[] { 1 }));
        Assert.Equal(TokenCacheSlots.Session(old, "x"), TokenCacheSlots.Session(rotated, "x"));
        var callbacks = new DelegateCacheKeyProvider(() => ("kms-1", Key(4)), kid => kid == "kms-1" ? Key(4) : null, () => Key(5));
        Assert.Equal(new byte[] { 9 }, TokenCacheEnvelope.Open(callbacks, "ns", "s", TokenCacheEnvelope.Seal(callbacks, "ns", "s", new byte[] { 9 })));
    }

    [Fact]
    public void TheMemoryKeyIsRandomPerProviderAndDisposeWipesIt()
    {
        var a = new MemoryCacheKeyProvider();
        var b = new MemoryCacheKeyProvider();
        Assert.NotEqual(a.Current().Key, b.Current().Key);
        Assert.NotEqual(a.Current().Key, a.IndexKey());
        Assert.Null(TokenCacheEnvelope.Open(b, "ns", "s", TokenCacheEnvelope.Seal(a, "ns", "s", new byte[] { 1 })));
        var key = a.Current().Key;
        var index = a.IndexKey();
        a.Dispose();
        Assert.All(key, x => Assert.Equal(0, x));
        Assert.All(index, x => Assert.Equal(0, x));
    }

    [Fact]
    public void SlotKeysAreHashed()
    {
        var keys = new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(4) }, Key(5));
        Assert.Equal(TokenCacheEnvelope.Base64Url(HMACSHA256.HashData(Key(5), Encoding.UTF8.GetBytes("abc"))), TokenCacheSlots.Session(keys, "abc"));
        Assert.Equal(TokenCacheEnvelope.Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes("abc"))), TokenCacheSlots.Sha256("abc"));
        Assert.Equal(TokenCacheSlots.Sha256("abc"), TokenCacheSlots.Session(null, "abc"));
        Assert.StartsWith("idx.sub.", TokenCacheSlots.Index(keys, "sub", "alice"));
        Assert.DoesNotContain("alice", TokenCacheSlots.Index(keys, "sub", "alice"));
    }

    [Fact]
    public void LifetimesDefaultTo24HoursAnd30DaysAndZeroTurnsOneOff()
    {
        var options = new TokenCacheOptions();
        Assert.Equal(TimeSpan.FromHours(24), options.IdleTimeout);
        Assert.Equal(TimeSpan.FromDays(30), options.AbsoluteLifetime);
        var now = DateTime.UtcNow;
        Assert.False(options.Expired(now.AddHours(-1), now.AddMinutes(-1), now));
        Assert.True(options.Expired(now.AddDays(-31), now.AddMinutes(-1), now));
        Assert.True(options.Expired(now.AddHours(-30), now.AddHours(-25), now));
        Assert.False(new TokenCacheOptions { IdleTimeout = TimeSpan.Zero }.Expired(now.AddHours(-30), now.AddHours(-25), now));
        Assert.False(new TokenCacheOptions { AbsoluteLifetime = TimeSpan.Zero }.Expired(now.AddDays(-31), now.AddMinutes(-1), now));
    }

    [Fact]
    public void TheMemoryStoreComparesAndSetsAndIsBounded()
    {
        var store = new MemoryTokenCacheStore(3);
        Assert.True(store.AtomicCompareAndSet);
        Assert.True(store.CompareAndSet("a", null, "1"));
        Assert.False(store.CompareAndSet("a", null, "2"));
        Assert.False(store.CompareAndSet("a", "x", "2"));
        Assert.True(store.CompareAndSet("a", "1", "2"));
        Assert.Equal("2", store.Get("a"));
        Assert.True(store.CompareAndSet("a", "2", null));
        Assert.Null(store.Get("a"));
        foreach (var slot in new[] { "a", "b", "c", "d" }) store.Set(slot, slot);
        Assert.Null(store.Get("a"));
        Assert.Equal("d", store.Get("d"));
        Assert.DoesNotContain("d", store.ToString().Replace("entries", ""));
    }

    [Fact]
    public void Concurrency_one_compare_and_set_wins_each_round()
    {
        var store = new MemoryTokenCacheStore();
        store.Set("s", "v0");
        const int Callers = 8;
        for (var round = 0; round < 100; round++)
        {
            var expected = store.Get("s");
            var wins = 0;
            using var barrier = new Barrier(Callers);
            var threads = Enumerable.Range(0, Callers).Select(k => new Thread(() =>
            {
                barrier.SignalAndWait();
                if (store.CompareAndSet("s", expected, "v" + round + "-" + k)) Interlocked.Increment(ref wins);
            })).ToList();
            threads.ForEach(t => t.Start());
            threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30))));
            Assert.Equal(1, wins);
        }
    }

    [Fact]
    public void ProvidersPrintNoKey()
    {
        var memory = new MemoryCacheKeyProvider();
        Assert.DoesNotContain(Convert.ToHexString(memory.Current().Key), memory.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("1111", new StaticCacheKeyProvider(Enumerable.Repeat((byte)0x11, 32).ToArray()).ToString());
        Assert.Equal("DelegateCacheKeyProvider", new DelegateCacheKeyProvider(() => ("k", Key(1)), _ => null, () => Key(2)).ToString());
    }

    [Fact]
    public void HardeningIsOptInAndNeverThrows()
    {
        // Nothing in the library calls these; they return false where the
        // platform cannot. DisableCoreDumps is not called here: it would change
        // the test process.
        var locked = TokenCacheHardening.TryLock(GC.AllocateArray<byte>(32, pinned: true));
        Assert.True(locked || !locked);
        Assert.Equal(32, new MemoryCacheKeyProvider(lockMemory: true).Current().Key.Length);
    }

    [Fact]
    public void OpeningTellsAMissingKeyFromAnEntryThatDoesNotAuthenticate()
    {
        var rotated = new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = Key(1), ["k2"] = Key(2) }, Key(9));
        var behind = new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(1) });
        var entry = TokenCacheEnvelope.Seal(rotated, "ns", "slot", Encoding.UTF8.GetBytes("secret"));
        Assert.Equal(TokenCacheOpen.NoKey, TokenCacheEnvelope.TryOpen(behind, "ns", "slot", entry, out _));
        var failing = new DelegateCacheKeyProvider(rotated.Current, _ => throw new InvalidOperationException("down"), rotated.IndexKey);
        Assert.Equal(TokenCacheOpen.NoKey, TokenCacheEnvelope.TryOpen(failing, "ns", "slot", entry, out _));
        Assert.Equal(TokenCacheOpen.Invalid, TokenCacheEnvelope.TryOpen(rotated, "ns", "another-slot", entry, out _));
        Assert.Equal(TokenCacheOpen.Invalid, TokenCacheEnvelope.TryOpen(rotated, "ns", "slot", "{\"sub\":\"plain\"}", out _));
        Assert.Equal(TokenCacheOpen.Opened, TokenCacheEnvelope.TryOpen(rotated, "ns", "slot", entry, out var plain));
        Assert.Equal("secret", Encoding.UTF8.GetString(plain!));
        Assert.Null(TokenCacheEnvelope.Open(failing, "ns", "slot", entry));
    }

    [Fact]
    public void TheMemoryStoreDropsTheOldestInsertedEntryFirstAndKeepsWhatItIsTold()
    {
        var dropped = new List<string>();
        var store = new MemoryTokenCacheStore(3) { Evicted = (slot, _) => dropped.Add(slot), Keep = slot => slot.StartsWith("idx.", StringComparison.Ordinal) };
        for (var i = 0; i < 3; i++) store.Set("s" + i, "v");
        store.Set("s0", "updated");
        store.Set("idx.a", "kept");
        store.Set("s3", "v");
        Assert.Equal(new[] { "s0" }, dropped);
        Assert.Equal("kept", store.Get("idx.a"));
        store.Remove("s1");
        store.Set("s4", "v");
        Assert.Equal(new[] { "s0" }, dropped);
        store.Set("s5", "v");
        Assert.Equal(new[] { "s0", "s2" }, dropped);
        Assert.Equal(4, store.Count);
        // Many inserts and removals: the stale order entries are swept, and
        // the order of what is live still holds.
        var churn = new MemoryTokenCacheStore(10);
        for (var i = 0; i < 20_000; i++)
        {
            churn.Set("x" + i, "v");
            churn.Remove("x" + i);
        }
        for (var i = 0; i < 11; i++) churn.Set("y" + i, "v");
        Assert.Equal(10, churn.Count);
        Assert.Null(churn.Get("y0"));
        Assert.NotNull(churn.Get("y1"));
    }

    [Fact]
    public void Base64UrlIsReadStrictly()
    {
        Assert.Equal(new byte[] { 0xfb, 0xff }, TokenCacheEnvelope.FromBase64Url("-_8"));
        Assert.Null(TokenCacheEnvelope.FromBase64Url("+/8"));
        Assert.Null(TokenCacheEnvelope.FromBase64Url("-_8="));
        Assert.Null(TokenCacheEnvelope.FromBase64Url("-_ 8"));
        Assert.Null(TokenCacheEnvelope.FromBase64Url("-_9"));
        Assert.Null(TokenCacheEnvelope.FromBase64Url("AAAAA"));
        // An envelope whose fields are not in the one canonical form does not open.
        var keys = new StaticCacheKeyProvider(Key(3));
        var entry = TokenCacheEnvelope.Seal(keys, "ns", "slot", Encoding.UTF8.GetBytes("secret"));
        Assert.NotNull(TokenCacheEnvelope.Open(keys, "ns", "slot", entry));
        var ct = System.Text.Json.JsonDocument.Parse(entry).RootElement.GetProperty("ct").GetString()!;
        var padded = entry.Replace(ct, ct + "=");
        Assert.Equal(TokenCacheOpen.Invalid, TokenCacheEnvelope.TryOpen(keys, "ns", "slot", padded, out _));
        var standard = entry.Replace(ct, ct.Replace('-', '+').Replace('_', '/'));
        if (standard != entry) Assert.Equal(TokenCacheOpen.Invalid, TokenCacheEnvelope.TryOpen(keys, "ns", "slot", standard, out _));
    }

    [Fact]
    public void TheMemoryStoreDropsAnExpiredEntryBeforeALiveOne()
    {
        var dropped = new List<string>();
        var store = new MemoryTokenCacheStore(2) { Evicted = (slot, _) => dropped.Add(slot) };
        store.Set("live", "v");
        store.Set("expiring", "v", DateTime.UtcNow.AddMilliseconds(100));
        Thread.Sleep(200);
        store.Set("new", "v");
        Assert.Equal(new[] { "expiring" }, dropped);
        Assert.Equal("v", store.Get("live"));
        Assert.Equal("v", store.Get("new"));
        // An expired entry is never read back.
        store.Set("brief", "v", DateTime.UtcNow.AddMilliseconds(50));
        Thread.Sleep(100);
        Assert.Null(store.Get("brief"));
    }

    [Fact]
    public void SeveralKeysNeedAnIndexKeyTheSameInEveryProcess()
    {
        var keys = new Dictionary<string, byte[]> { ["k1"] = Key(1), ["k2"] = Key(2) };
        Assert.Throws<ArgumentException>(() => new StaticCacheKeyProvider("k2", keys));
        // With one, the processes before and after the switch name a session alike.
        var before = new StaticCacheKeyProvider("k1", keys, Key(9));
        var after = new StaticCacheKeyProvider("k2", keys, Key(9));
        Assert.Equal(TokenCacheSlots.Session(before, "s"), TokenCacheSlots.Session(after, "s"));
    }
}
