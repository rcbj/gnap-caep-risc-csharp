// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The token cache's protection: encrypted entries, key providers, hashed slot
// keys, lifetimes, the string-level store interface with compare-and-set, and
// the opt-in process hardening helper. The same file (namespace aside) is in
// the four C# libraries; change it in all of them. docs/token-cache.md is the
// page that describes it.

#nullable enable

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace IyaSec.Gnap;

/// <summary>
/// The keys a token cache encrypts its entries with. <see cref="Current"/> names the key new
/// entries are written with; <see cref="ById"/> finds the key an entry was written with, so an
/// entry written before a rotation stays readable until it expires; <see cref="IndexKey"/> is the
/// stable HMAC key the slot keys are made with. Every key is 32 bytes. The library never changes or
/// wipes the arrays a provider returns: they belong to the provider.
/// </summary>
public interface ICacheKeyProvider
{
    /// <summary>The key id and key new entries are written with.</summary>
    (string Kid, byte[] Key) Current();

    /// <summary>The key with this id, or null when the provider no longer holds it.</summary>
    byte[]? ById(string kid);

    /// <summary>The HMAC-SHA-256 key slot keys are made with. It must not change across a rotation.</summary>
    byte[] IndexKey();
}

/// <summary>
/// The default key provider: one random 32-byte encryption key and one random 32-byte index key,
/// generated when it is built, held only in this process's memory (in arrays the garbage
/// collector does not move), never exported and never logged. What it encrypted cannot be read
/// by any other process or after a restart, which is right for an in-memory store.
/// <see cref="Dispose"/> wipes both keys.
/// </summary>
[DebuggerDisplay("MemoryCacheKeyProvider({kid})")]
public sealed class MemoryCacheKeyProvider : ICacheKeyProvider, IDisposable
{
    readonly string kid;
    readonly byte[] key = GC.AllocateUninitializedArray<byte>(32, pinned: true);
    readonly byte[] index = GC.AllocateUninitializedArray<byte>(32, pinned: true);

    /// <summary>A provider with fresh random keys. <paramref name="lockMemory"/> asks the operating system to keep the key pages out of swap (mlock, best effort).</summary>
    public MemoryCacheKeyProvider(bool lockMemory = false)
    {
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(index);
        kid = "mem-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
        if (lockMemory)
        {
            TokenCacheHardening.TryLock(key);
            TokenCacheHardening.TryLock(index);
        }
    }

    /// <inheritdoc />
    public (string Kid, byte[] Key) Current() => (kid, key);

    /// <inheritdoc />
    public byte[]? ById(string id) => id == kid ? key : null;

    /// <inheritdoc />
    public byte[] IndexKey() => index;

    /// <summary>Wipes both keys. Entries written with them can no longer be read.</summary>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(index);
    }

    /// <summary>Names the key id only.</summary>
    public override string ToString() => "MemoryCacheKeyProvider(" + kid + ")";
}

/// <summary>
/// Keys the application supplies, for a store several processes share or one that outlives the
/// process: a set of 32-byte keys by id, the id new entries are written with, and the index key.
/// Rotate by adding a key and naming it current; keep the old one until its entries have expired.
/// The arrays given are copied. Off unless the application builds one.
/// </summary>
[DebuggerDisplay("StaticCacheKeyProvider({current})")]
public sealed class StaticCacheKeyProvider : ICacheKeyProvider, IDisposable
{
    readonly string current;
    readonly Dictionary<string, byte[]> keys = new(StringComparer.Ordinal);
    readonly byte[] index;

    /// <summary>
    /// Keys by id, <paramref name="currentKid"/> the one new entries use, and
    /// <paramref name="indexKey"/> (32 bytes) the slot-key HMAC key. Without an index key it is
    /// derived from the current key, so a rotation then changes every slot key and the sessions in
    /// the store sign in once again; give one explicitly to rotate without that.
    /// </summary>
    public StaticCacheKeyProvider(string currentKid, IReadOnlyDictionary<string, byte[]> keySet, byte[]? indexKey = null)
    {
        if (string.IsNullOrEmpty(currentKid)) throw new ArgumentException("the current key id is required", nameof(currentKid));
        foreach (var entry in keySet)
        {
            if (entry.Value == null || entry.Value.Length != 32) throw new ArgumentException("every token cache key must be 32 bytes", nameof(keySet));
            keys[entry.Key] = (byte[])entry.Value.Clone();
        }
        if (!keys.ContainsKey(currentKid)) throw new ArgumentException("the current key id names no key", nameof(currentKid));
        current = currentKid;
        if (indexKey != null)
        {
            if (indexKey.Length != 32) throw new ArgumentException("the index key must be 32 bytes", nameof(indexKey));
            index = (byte[])indexKey.Clone();
        }
        else
        {
            index = HMACSHA256.HashData(keys[currentKid], Encoding.UTF8.GetBytes("iya-token-cache/v1 index"));
        }
    }

    /// <summary>One key, under id <c>k1</c>.</summary>
    public StaticCacheKeyProvider(byte[] key) : this("k1", new Dictionary<string, byte[]> { ["k1"] = key }) { }

    /// <inheritdoc />
    public (string Kid, byte[] Key) Current() => (current, keys[current]);

    /// <inheritdoc />
    public byte[]? ById(string kid) => keys.TryGetValue(kid, out var key) ? key : null;

    /// <inheritdoc />
    public byte[] IndexKey() => index;

    /// <summary>Wipes the copies this provider holds.</summary>
    public void Dispose()
    {
        foreach (var key in keys.Values) CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(index);
    }

    /// <summary>Names the current key id only.</summary>
    public override string ToString() => "StaticCacheKeyProvider(" + current + ")";
}

/// <summary>
/// A provider whose keys come from the application's callbacks, typically a KMS client the
/// application owns: the library depends on no KMS. Cache what the callbacks return; they are
/// called on every read and write.
/// </summary>
public sealed class DelegateCacheKeyProvider : ICacheKeyProvider
{
    readonly Func<(string Kid, byte[] Key)> current;
    readonly Func<string, byte[]?> byId;
    readonly Func<byte[]> indexKey;

    /// <summary>The three callbacks of <see cref="ICacheKeyProvider"/>.</summary>
    public DelegateCacheKeyProvider(Func<(string Kid, byte[] Key)> current, Func<string, byte[]?> byId, Func<byte[]> indexKey)
    {
        this.current = current ?? throw new ArgumentNullException(nameof(current));
        this.byId = byId ?? throw new ArgumentNullException(nameof(byId));
        this.indexKey = indexKey ?? throw new ArgumentNullException(nameof(indexKey));
    }

    /// <inheritdoc />
    public (string Kid, byte[] Key) Current() => current();

    /// <inheritdoc />
    public byte[]? ById(string kid) => byId(kid);

    /// <inheritdoc />
    public byte[] IndexKey() => indexKey();

    /// <summary>Says nothing about the keys.</summary>
    public override string ToString() => "DelegateCacheKeyProvider";
}

/// <summary>What <see cref="TokenCacheEnvelope.TryOpen"/> found.</summary>
public enum TokenCacheOpen
{
    /// <summary>The entry opened.</summary>
    Opened,
    /// <summary>The entry names a key the provider does not hold, or the provider failed: keep it.</summary>
    NoKey,
    /// <summary>Not an envelope, or it does not authenticate under a key that is held: delete it.</summary>
    Invalid,
}

/// <summary>
/// The envelope every protected cache entry is: <c>{"v":1,"kid":…,"nonce":…,"ct":…}</c>, with
/// AES-256-GCM (a fresh 12-byte random nonce per write, a 16-byte tag at the end of <c>ct</c>,
/// both base64url). The additional authenticated data is <c>iya-token-cache/v1</c>, the store
/// namespace, the hashed slot key and the key id, each preceded by its length (four bytes, big
/// endian), so an entry moved to another slot, namespace or key id does not open.
/// </summary>
public static class TokenCacheEnvelope
{
    const string Label = "iya-token-cache/v1";

    /// <summary>Seals <paramref name="plaintext"/> for one slot. The caller wipes the plaintext.</summary>
    public static string Seal(ICacheKeyProvider keys, string space, string slot, ReadOnlySpan<byte> plaintext)
    {
        var (kid, key) = keys.Current();
        if (key == null || key.Length != 32) throw new CryptographicException("the token cache key must be 32 bytes");
        var nonce = RandomNumberGenerator.GetBytes(12);
        var sealedBytes = new byte[plaintext.Length + 16];
        using (var gcm = new AesGcm(key, 16))
        {
            gcm.Encrypt(nonce, plaintext, sealedBytes.AsSpan(0, plaintext.Length), sealedBytes.AsSpan(plaintext.Length), Aad(space, slot, kid));
        }
        var buffer = new ArrayBufferWriter();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("v", 1);
            writer.WriteString("kid", kid);
            writer.WriteString("nonce", Base64Url(nonce));
            writer.WriteString("ct", Base64Url(sealedBytes));
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.Written);
    }

    /// <summary>
    /// The plaintext of an entry, or null when it does not open (see <see cref="TryOpen"/> for
    /// why). Never throws for a bad entry. The caller wipes what it gets.
    /// </summary>
    public static byte[]? Open(ICacheKeyProvider keys, string space, string slot, string? entry) =>
        TryOpen(keys, space, slot, entry, out var plain) == TokenCacheOpen.Opened ? plain : null;

    /// <summary>
    /// Opens an entry. <see cref="TokenCacheOpen.Opened"/> gives the plaintext (the caller wipes
    /// it). <see cref="TokenCacheOpen.NoKey"/>: the entry names a key this provider does not hold,
    /// or the provider failed; the entry may be another process's, so it is kept.
    /// <see cref="TokenCacheOpen.Invalid"/>: not a version 1 envelope (a legacy plaintext entry
    /// included), or its tag does not authenticate under a key that IS held; it is deleted.
    /// Never throws.
    /// </summary>
    public static TokenCacheOpen TryOpen(ICacheKeyProvider keys, string space, string slot, string? entry, out byte[]? plaintext)
    {
        plaintext = null;
        if (string.IsNullOrEmpty(entry) || entry[0] != '{') return TokenCacheOpen.Invalid;
        string kid;
        byte[]? nonce;
        byte[]? sealedBytes;
        try
        {
            using var document = JsonDocument.Parse(entry);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return TokenCacheOpen.Invalid;
            if (!root.TryGetProperty("v", out var v) || v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out var version) || version != 1) return TokenCacheOpen.Invalid;
            if (!root.TryGetProperty("kid", out var kidElement) || kidElement.ValueKind != JsonValueKind.String) return TokenCacheOpen.Invalid;
            if (!root.TryGetProperty("nonce", out var nonceElement) || nonceElement.ValueKind != JsonValueKind.String) return TokenCacheOpen.Invalid;
            if (!root.TryGetProperty("ct", out var ctElement) || ctElement.ValueKind != JsonValueKind.String) return TokenCacheOpen.Invalid;
            kid = kidElement.GetString()!;
            nonce = FromBase64Url(nonceElement.GetString()!);
            sealedBytes = FromBase64Url(ctElement.GetString()!);
        }
        catch (JsonException)
        {
            return TokenCacheOpen.Invalid;
        }
        catch (FormatException)
        {
            return TokenCacheOpen.Invalid;
        }
        if (nonce == null || nonce.Length != 12 || sealedBytes == null || sealedBytes.Length < 16) return TokenCacheOpen.Invalid;
        byte[]? key;
        try
        {
            key = keys.ById(kid);
        }
        catch (Exception)
        {
            // A KMS that is down is not a reason to sign anybody out.
            return TokenCacheOpen.NoKey;
        }
        if (key == null || key.Length != 32) return TokenCacheOpen.NoKey;
        var plain = new byte[sealedBytes.Length - 16];
        try
        {
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(nonce, sealedBytes.AsSpan(0, plain.Length), sealedBytes.AsSpan(plain.Length), plain, Aad(space, slot, kid));
            plaintext = plain;
            return TokenCacheOpen.Opened;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plain);
            return TokenCacheOpen.Invalid;
        }
    }

    static byte[] Aad(string space, string slot, string kid)
    {
        var parts = new[] { Label, space, slot, kid };
        var output = new List<byte>();
        foreach (var part in parts)
        {
            var bytes = Encoding.UTF8.GetBytes(part);
            output.Add((byte)(bytes.Length >> 24));
            output.Add((byte)(bytes.Length >> 16));
            output.Add((byte)(bytes.Length >> 8));
            output.Add((byte)bytes.Length);
            output.AddRange(bytes);
        }
        return output.ToArray();
    }

    /// <summary>Base64url without padding.</summary>
    public static string Base64Url(ReadOnlySpan<byte> bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static byte[]? FromBase64Url(string text)
    {
        var padded = text.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2:
                padded += "==";
                break;
            case 3:
                padded += "=";
                break;
            case 1:
                return null;
        }
        return Convert.FromBase64String(padded);
    }

    sealed class ArrayBufferWriter : System.Buffers.IBufferWriter<byte>
    {
        byte[] buffer = new byte[256];
        int count;

        public ReadOnlySpan<byte> Written => buffer.AsSpan(0, count);

        public void Advance(int n) => count += n;

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            Grow(sizeHint);
            return buffer.AsMemory(count);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            Grow(sizeHint);
            return buffer.AsSpan(count);
        }

        void Grow(int sizeHint)
        {
            var need = count + Math.Max(sizeHint, 1);
            if (need <= buffer.Length) return;
            Array.Resize(ref buffer, Math.Max(need, buffer.Length * 2));
        }
    }
}

/// <summary>
/// Slot keys: a store is never keyed by a raw session id or subject. A session's slot is
/// base64url(HMAC-SHA-256(index key, session id)), or base64url(SHA-256(session id)) when there
/// is no key provider; a secondary index's slot hashes its kind and value the same way.
/// </summary>
public static class TokenCacheSlots
{
    /// <summary>The slot of a session.</summary>
    public static string Session(ICacheKeyProvider? keys, string sessionId) => Hash(keys, sessionId);

    /// <summary>The slot of a secondary index entry (<paramref name="kind"/> <c>sub</c>, <c>sid</c> or <c>email</c>).</summary>
    public static string Index(ICacheKeyProvider? keys, string kind, string value) => "idx." + kind + "." + Hash(keys, kind + "\0" + value);

    /// <summary>The slot a store without a key provider is given for a session: SHA-256, base64url.</summary>
    public static string Sha256(string sessionId) => Hash(null, sessionId);

    static string Hash(ICacheKeyProvider? keys, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        var digest = keys == null ? SHA256.HashData(bytes) : HMACSHA256.HashData(keys.IndexKey(), bytes);
        return TokenCacheEnvelope.Base64Url(digest);
    }
}

/// <summary>How long a cached session may live. Checked at every read; no timer runs.</summary>
public sealed class TokenCacheOptions
{
    /// <summary>The default idle timeout, 24 hours.</summary>
    public static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromHours(24);

    /// <summary>The default absolute lifetime, 30 days.</summary>
    public static readonly TimeSpan DefaultAbsoluteLifetime = TimeSpan.FromDays(30);

    /// <summary>A session unused for this long is no session. <see cref="TimeSpan.Zero"/> turns the check off.</summary>
    public TimeSpan IdleTimeout { get; set; } = DefaultIdleTimeout;

    /// <summary>A session older than this is no session, used or not. <see cref="TimeSpan.Zero"/> turns the check off.</summary>
    public TimeSpan AbsoluteLifetime { get; set; } = DefaultAbsoluteLifetime;

    /// <summary>The most sessions the in-memory store holds (oldest dropped first at the insert).</summary>
    public int MaxSessions { get; set; } = 100_000;

    /// <summary>How often a read writes <c>lastUsedAt</c> back, at most. One minute.</summary>
    public TimeSpan TouchInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>True when an entry created and last used at these times has expired.</summary>
    public bool Expired(DateTime createdAt, DateTime lastUsedAt, DateTime now)
    {
        if (AbsoluteLifetime > TimeSpan.Zero && createdAt != default && now - createdAt >= AbsoluteLifetime) return true;
        if (IdleTimeout > TimeSpan.Zero && lastUsedAt != default && now - lastUsedAt >= IdleTimeout) return true;
        return false;
    }
}

/// <summary>
/// A string-valued store for protected cache entries, keyed by slot. Implement it over Redis, SQL
/// or anything else to share a cache between processes; the library depends on none of them.
/// <see cref="CompareAndSet"/> should be atomic (Redis WATCH/MULTI or a Lua script, an SQL
/// <c>UPDATE … WHERE value = @expected</c>); the default implementation is a get-check-set that is
/// not, and <see cref="AtomicCompareAndSet"/> says which a store offers.
/// </summary>
public interface ITokenCacheStore
{
    /// <summary>The entry in a slot, or null.</summary>
    string? Get(string slot);

    /// <summary>Writes an entry.</summary>
    void Set(string slot, string entry);

    /// <summary>Removes an entry. Removing a missing one does nothing.</summary>
    void Remove(string slot);

    /// <summary>
    /// Replaces the entry only when it is still <paramref name="expected"/> (null: absent).
    /// <paramref name="next"/> null removes it. True when the swap happened.
    /// </summary>
    bool CompareAndSet(string slot, string? expected, string? next)
    {
        if (!string.Equals(Get(slot), expected, StringComparison.Ordinal)) return false;
        if (next == null) Remove(slot);
        else Set(slot, next);
        return true;
    }

    /// <summary>True when <see cref="CompareAndSet"/> is atomic.</summary>
    bool AtomicCompareAndSet => false;
}

/// <summary>
/// The library's in-memory <see cref="ITokenCacheStore"/>: bounded (the oldest INSERTED entry is
/// dropped first, at the insert, in constant time), with an atomic compare-and-set. Two protected
/// stores built over one instance behave like two processes over one shared store, which is how
/// the tests use it. <see cref="Evicted"/> is told of every entry the bound drops; an entry
/// <see cref="Keep"/> names is never dropped and not counted.
/// </summary>
public sealed class MemoryTokenCacheStore : ITokenCacheStore
{
    sealed class Cell
    {
        public readonly string Value;
        public readonly long Order;

        public Cell(string value, long order)
        {
            Value = value;
            Order = order;
        }
    }

    readonly ConcurrentDictionary<string, Cell> cells = new(StringComparer.Ordinal);
    // Insertion order. An update keeps a cell's order, so each live cell has
    // one entry here; a removed cell leaves a stale entry, skipped when it
    // comes up and swept when they outnumber the live ones.
    readonly ConcurrentQueue<(string Slot, long Order)> inserted = new();
    readonly object sweep = new();
    readonly int max;
    long order;
    int kept;

    /// <summary>A store holding at most <paramref name="maxEntries"/> entries; 0 or less: unbounded.</summary>
    public MemoryTokenCacheStore(int maxEntries = 100_000)
    {
        max = maxEntries;
    }

    /// <summary>Called with the slot and entry of every entry the bound drops (never for a removal).</summary>
    public Action<string, string>? Evicted { get; set; }

    /// <summary>
    /// Names the slots the bound never drops and does not count (a protected store's indexes,
    /// which must last as long as the sessions they list). Set before the first write.
    /// </summary>
    public Func<string, bool>? Keep { get; set; }

    /// <summary>The number of entries held.</summary>
    public int Count => cells.Count;

    /// <inheritdoc />
    public string? Get(string slot) => cells.TryGetValue(slot, out var cell) ? cell.Value : null;

    /// <inheritdoc />
    public void Set(string slot, string entry)
    {
        while (true)
        {
            if (cells.TryGetValue(slot, out var cell))
            {
                if (cells.TryUpdate(slot, new Cell(entry, cell.Order), cell)) return;
                continue;
            }
            if (Insert(slot, entry)) return;
        }
    }

    /// <inheritdoc />
    public void Remove(string slot)
    {
        if (cells.TryRemove(slot, out _)) Removed(slot);
    }

    void Removed(string slot)
    {
        if (Keep?.Invoke(slot) == true) Interlocked.Decrement(ref kept);
    }

    /// <inheritdoc />
    public bool CompareAndSet(string slot, string? expected, string? next)
    {
        if (expected == null)
        {
            if (next == null) return !cells.ContainsKey(slot);
            return Insert(slot, next);
        }
        if (!cells.TryGetValue(slot, out var cell) || !string.Equals(cell.Value, expected, StringComparison.Ordinal)) return false;
        if (next == null)
        {
            if (!cells.TryRemove(new KeyValuePair<string, Cell>(slot, cell))) return false;
            Removed(slot);
            return true;
        }
        return cells.TryUpdate(slot, new Cell(next, cell.Order), cell);
    }

    /// <inheritdoc />
    public bool AtomicCompareAndSet => true;

    bool Insert(string slot, string entry)
    {
        var mine = new Cell(entry, Interlocked.Increment(ref order));
        if (!cells.TryAdd(slot, mine)) return false;
        if (Keep?.Invoke(slot) == true)
        {
            Interlocked.Increment(ref kept);
            return true;
        }
        inserted.Enqueue((slot, mine.Order));
        Bound();
        return true;
    }

    void Bound()
    {
        if (max > 0)
        {
            while (cells.Count - Volatile.Read(ref kept) > max && inserted.TryDequeue(out var oldest))
            {
                if (!cells.TryGetValue(oldest.Slot, out var cell) || cell.Order != oldest.Order) continue;
                if (cells.TryRemove(new KeyValuePair<string, Cell>(oldest.Slot, cell))) Evicted?.Invoke(oldest.Slot, cell.Value);
            }
        }
        if (inserted.Count <= 2 * cells.Count + 1024) return;
        lock (sweep)
        {
            if (inserted.Count <= 2 * cells.Count + 1024) return;
            // Constant time per insert, amortised: a sweep runs only once the
            // stale entries outnumber the live ones by 1024.
            var count = inserted.Count;
            for (var i = 0; i < count && inserted.TryDequeue(out var item); i++)
            {
                if (cells.TryGetValue(item.Slot, out var cell) && cell.Order == item.Order) inserted.Enqueue(item);
            }
        }
    }

    /// <summary>Says how many entries, never what they are.</summary>
    public override string ToString() => "MemoryTokenCacheStore(" + cells.Count + " entries)";
}

/// <summary>
/// Opt-in process hardening. The library never calls these by itself: they change the host
/// process, which is the application's decision.
/// </summary>
public static class TokenCacheHardening
{
    const int PrSetDumpable = 4;
    const int RlimitCore = 4;

    [StructLayout(LayoutKind.Sequential)]
    struct Rlimit
    {
        public ulong Current;
        public ulong Max;
    }

    [DllImport("libc", EntryPoint = "prctl", SetLastError = true)]
    static extern int Prctl(int option, ulong arg2, ulong arg3, ulong arg4, ulong arg5);

    [DllImport("libc", EntryPoint = "setrlimit", SetLastError = true)]
    static extern int SetRlimit(int resource, ref Rlimit limit);

    [DllImport("libc", EntryPoint = "mlock", SetLastError = true)]
    static extern int Mlock(IntPtr address, UIntPtr length);

    /// <summary>
    /// Turns core dumps off for this process (Linux: <c>prctl(PR_SET_DUMPABLE, 0)</c> and
    /// <c>setrlimit(RLIMIT_CORE, 0)</c>; macOS: <c>setrlimit</c>). False where it could not, or on
    /// Windows, where it does nothing. Irreversible: the HARD core-size limit is lowered to 0 too,
    /// and an unprivileged process cannot raise it again (nor can its children).
    /// </summary>
    public static bool DisableCoreDumps()
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                var limit = new Rlimit();
                var a = SetRlimit(RlimitCore, ref limit) == 0;
                var b = Prctl(PrSetDumpable, 0, 0, 0, 0) == 0;
                return a && b;
            }
            if (OperatingSystem.IsMacOS())
            {
                var limit = new Rlimit();
                return SetRlimit(RlimitCore, ref limit) == 0;
            }
        }
        catch (DllNotFoundException)
        {
            return false;
        }
        catch (EntryPointNotFoundException)
        {
            return false;
        }
        return false;
    }

    /// <summary>Locks a PINNED array's pages in memory (mlock), best effort. False where it could not.</summary>
    public static bool TryLock(byte[] pinned)
    {
        if (!(OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) || pinned.Length == 0) return false;
        try
        {
            var handle = GCHandle.Alloc(pinned, GCHandleType.Pinned);
            try
            {
                return Mlock(handle.AddrOfPinnedObject(), (UIntPtr)pinned.Length) == 0;
            }
            finally
            {
                handle.Free();
            }
        }
        catch (DllNotFoundException)
        {
            return false;
        }
        catch (EntryPointNotFoundException)
        {
            return false;
        }
    }
}
