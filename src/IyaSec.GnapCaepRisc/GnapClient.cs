// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
#if IYA_PEP
using IyaSec.IyaPep;
#endif

namespace IyaSec.Gnap;

[DebuggerDisplay("{ToString(),nq}")]
public sealed class Continuation
{
    public string Uri { get; init; }
    public string AccessToken { get; init; }
    public double? Wait { get; init; }

    /// <summary>Names the URI's origin, never the access token.</summary>
    public override string ToString() => "Continuation(uri=" + Redact.Origin(Uri) + ", accessToken=[redacted])";
}

public sealed class Grant
{
    public string AccessToken { get; set; }
    public bool Bearer { get; set; }
    public JsonNode Access { get; set; }
    public double? ExpiresIn { get; set; }
    public double? ExpiresAt { get; set; }
    public Continuation Manage { get; set; }
    public Continuation Continuation { get; set; }
    public string InstanceId { get; set; }
    public Person Subject { get; set; }
    public string GrantId { get; set; }

    /// <summary>Names the subject and whether the token is bound, never a token.</summary>
    public override string ToString() =>
        "Grant(subject=" + (Subject?.Sub ?? "none") + ", bearer=" + Bearer + ", accessToken=[redacted], manage=" +
        (Manage == null ? "none" : "[redacted]") + ", continuation=" + (Continuation == null ? "none" : "[redacted]") + ")";
}

static class Redact
{
    public static string Origin(string url) =>
        System.Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.GetLeftPart(UriPartial.Authority) : "[redacted]";
}

public sealed class Pending
{
    /// <summary>
    /// The id the application keeps (in a cookie or a URL) and gives back to
    /// <see cref="GnapClient.FinishRedirect(string, IReadOnlyList{string})"/>: 32 random bytes,
    /// base64url, independent of everything the interaction hash is made of.
    /// </summary>
    public string Id { get; init; }
    // The nonces are inputs of the interaction-finish hash: internal, and
    // sealed while the grant is in progress.
    internal string SealedClientNonce { get; init; }
    internal string SealedServerNonce { get; init; }

    /// <summary>
    /// Deprecated, and always null: the interaction nonces are no longer exposed. Kept so code that
    /// reads or sets it still compiles (a value set is ignored). Keep <see cref="Id"/>, which
    /// <c>FinishRedirect</c> takes.
    /// </summary>
    [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
    public string ClientNonce { get => null; init { } }

    /// <summary>
    /// Deprecated, and always null: the interaction nonces are no longer exposed. Kept so code that
    /// reads or sets it still compiles (a value set is ignored).
    /// </summary>
    [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
    public string ServerNonce { get => null; init { } }
    public Continuation Continuation { get; init; }
    public double ContinueNotBefore { get; init; }
    public string GrantEndpoint { get; init; }
    public double CreatedAt { get; init; }
    public object Context { get; init; }
    public string ExpectedSub { get; init; }

    /// <summary>Names no nonce and no continuation token.</summary>
    public override string ToString() => "Pending(id=[redacted], clientNonce=[redacted], serverNonce=[redacted], continuation=[redacted])";
}

public sealed class GrantResult
{
    public string RedirectUrl { get; init; }
    public Pending Pending { get; init; }
    public Grant Grant { get; init; }
}

public sealed class Finished
{
    public Grant Grant { get; init; }
    public object Context { get; init; }
}

public sealed class GnapClient
{
    static readonly string[] Front = { "access_token", "id_token", "token", "value", "continue", "refresh_token" };
    readonly object gate = new();
    JsonObject metadata;
    string instanceId;
    List<string> subIds;
    List<string> assertions;
    List<JsonObject> jwks;
    // The grants in progress hold continuation access tokens and nonces: each
    // is sealed (AES-256-GCM, TokenCacheEnvelope) under a random key held only
    // in this process's memory, and kept under the HMAC of its id. The
    // application's Context object is held beside it, as it is.
    readonly MemoryCacheKeyProvider pendingKeys = new();
    readonly Dictionary<string, (string Sealed, object Context, double CreatedAt)> pending = new();
    const string PendingSpace = "gnap-pending";
    // Single flight per grant in EnsureFresh, keyed by the HMAC of its manage
    // URI and manage token (not by the Grant object, so an application that
    // rebuilds its Grant from storage still gets one rotation): one rotation,
    // and the grant it produced for every caller that held the same grant.
    // One rotation in flight per manage token (callers of that token wait on
    // it; no lock is held across the HTTP call), and a bounded memo of what
    // each spent manage token was rotated into.
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<Grant>> rotating = new(StringComparer.Ordinal);
    readonly Dictionary<string, (Grant Next, long At)> rotated = new(StringComparer.Ordinal);
    readonly Queue<string> rotatedOrder = new();
    const int RotatedMax = 1000;
    // Raised by ForgetRotations, under the memo's lock.
    long rotationGeneration;
    const long RotatedMs = 3_600_000;
    readonly Dictionary<string, byte> used = new();
    readonly LinkedList<string> revoked = new();
    const int RevokedRemembered = 10000;

    public Config Config { get; }

#if IYA_PEP
    public Pep Pep => Config.Pep;
#endif

    public GnapClient(Config config)
    {
        Config = config;
        subIds = new List<string>(config.SubIdFormats);
        assertions = new List<string>(config.AssertionFormats);
#if IYA_PEP
        EmbeddedPep.Start(config.Pep);
#endif
    }

    public static GnapClient FromFile(string path) => new(ConfigLoader.ReadFile(path));

    public static Config Resolve(JsonObject raw, string baseDir) => ConfigLoader.Resolve(raw, baseDir);

    public TlsOpt Tls()
    {
        var opt = new TlsOpt { Ca = Config.TlsCa };
        var key = Config.Key;
        if (key != null && key.Proof == "mtls" && (!string.IsNullOrEmpty(key.ChainPem) || !string.IsNullOrEmpty(key.CertPem)))
            return new TlsOpt { Ca = Config.TlsCa, Cert = string.IsNullOrEmpty(key.ChainPem) ? key.CertPem : key.ChainPem, Key = key.PrivatePem() };
        return opt;
    }

    public GrantResult RequestGrant() => RequestGrant(null, null, null);

    public GrantResult RequestGrant(List<JsonNode> access, string expectedSub, JsonNode user) =>
        Request(access, expectedSub, user, true);

    /// <summary>
    /// A client-only grant (RFC 9635 section 1.6.2): the application acting as
    /// itself, with no interaction and no subject. This is the credential a
    /// Shared Signals receiver polls with, never a signed-in person's grant.
    /// The authorization server must allow this client to skip interaction
    /// (iya-sts: the application's <c>gnapSkipInteraction</c>).
    /// </summary>
    public Grant RequestClientGrant(List<JsonNode> access = null)
    {
        var result = Request(access, null, null, false);
        return result.Grant ?? throw new GnapException("protocol", "the grant server asked for an interaction for a client-only grant");
    }

    GrantResult Request(List<JsonNode> access, string expectedSub, JsonNode user, bool forPerson)
    {
        Discover();
        var rights = access ?? Config.Access;
        if (rights == null || rights.Count == 0) throw new GnapException("config", "access is required");
        var nonceBytes = new byte[24];
        System.Security.Cryptography.RandomNumberGenerator.Fill(nonceBytes);
        var clientNonce = JsonUtil.B64Url(nonceBytes);
        var body = new JsonObject
        {
            ["access_token"] = new JsonObject { ["access"] = new JsonArray(rights.Select(r => r?.DeepClone()).ToArray()) },
            ["client"] = ClientMember()
        };
        if (forPerson && !string.IsNullOrEmpty(Config.FinishUri))
        {
            body["interact"] = new JsonObject
            {
                ["start"] = new JsonArray(Config.InteractionStart.Select(s => (JsonNode)s).ToArray()),
                ["finish"] = new JsonObject { ["method"] = Config.FinishMethod, ["uri"] = Config.FinishUri, ["nonce"] = clientNonce }
            };
        }
        List<string> subs, asserts;
        lock (gate) { subs = new List<string>(subIds); asserts = new List<string>(assertions); }
        if (forPerson && (subs.Count > 0 || asserts.Count > 0))
        {
            var subject = new JsonObject();
            if (subs.Count > 0) subject["sub_id_formats"] = new JsonArray(subs.Select(s => (JsonNode)s).ToArray());
            if (asserts.Count > 0) subject["assertion_formats"] = new JsonArray(asserts.Select(s => (JsonNode)s).ToArray());
            body["subject"] = subject;
        }
        if (user != null) body["user"] = user.DeepClone();
        var answer = SignedJson("POST", Config.GrantEndpoint, body, null);
        RememberInstance(answer);
        var doc = JsonUtil.Obj(answer);
        if (doc?["interact"] != null)
            return new GrantResult { RedirectUrl = RedirectOf(doc), Pending = RememberPending(doc, clientNonce, null, expectedSub) };
        if (HasToken(answer))
        {
            var grant = GrantFrom(answer, null, null);
            Expect(grant, expectedSub);
            return new GrantResult { Grant = grant };
        }
        throw new GnapException("protocol", "the grant response has neither an interaction nor an access token");
    }

    public Finished FinishRedirect(object query, IReadOnlyList<string> allowedIds)
    {
        var names = QueryNames(query);
        var injected = Front.Where(names.ContainsKey).ToList();
        if (injected.Count > 0)
            throw new GnapException("validation", "the finish redirect carries " + string.Join(", ", injected) + "; GNAP does not send tokens through the browser");
        foreach (var pair in names)
            if (pair.Value.Count > 1) throw new GnapException("validation", "the finish redirect repeats \"" + pair.Key + "\"");
        var digest = First(names, "hash");
        var interact = First(names, "interact_ref");
        if (string.IsNullOrEmpty(digest) || string.IsNullOrEmpty(interact))
        {
            var code = First(names, "error");
            if (!string.IsNullOrEmpty(code))
            {
                var msg = First(names, "error_description");
                if (string.IsNullOrEmpty(msg)) msg = code;
                throw new GnapException("protocol", msg, gnapError: code);
            }
            throw new GnapException("validation", "the finish redirect has no hash or interact_ref");
        }
        var found = Match(digest, interact, allowedIds, true);
        return Finish(found, interact, digest);
    }

    public Finished FinishPush(JsonNode body)
    {
        var doc = JsonUtil.Obj(body);
        if (doc == null) throw new GnapException("validation", "a push finish is a JSON object");
        var digest = JsonUtil.Str(doc["hash"]);
        var interact = JsonUtil.Str(doc["interact_ref"]);
        if (digest == null || interact == null)
        {
            var code = JsonUtil.Str(doc["error"]);
            if (code != null) throw new GnapException("protocol", code, gnapError: code);
            throw new GnapException("validation", "a push finish needs hash and interact_ref");
        }
        return Finish(Match(digest, interact, null, false), interact, digest);
    }

    public Dictionary<string, string> AuthorizationHeaders(Grant grant, string method, string url, string body)
        => ProofHeaders(method, url, body, grant.AccessToken, null);

    public Answer Call(Grant grant, string url, string method = "GET", IDictionary<string, string> headers = null, string body = null)
    {
        var proof = AuthorizationHeaders(grant, method, url, body);
        var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (headers != null) foreach (var pair in headers) merged[pair.Key] = pair.Value;
        foreach (var pair in proof) merged[pair.Key] = pair.Value;
        return Http.Send(url, method, merged, body, Tls(), "protocol");
    }

    public Grant Rotate(Grant grant)
    {
        if (grant.Manage == null) throw new GnapException("protocol", "this access token has no manage URI");
        CheckOrigin(grant.Manage.Uri, "manage.uri");
        var answer = SignedJson("POST", grant.Manage.Uri, null, grant.Manage.AccessToken);
        if (!HasToken(answer)) throw new GnapException("protocol", "the rotation returned no access token");
        var next = GrantFrom(answer, grant, null);
        if (!grant.Bearer && next.Bearer) throw new GnapException("validation", "rotating a key-bound token returned a bearer token");
        return next;
    }

    public void Revoke(Grant grant)
    {
        if (grant.Continuation == null) throw new GnapException("protocol", "this grant has no continuation, so it cannot be revoked");
        CheckOrigin(grant.Continuation.Uri, "continue.uri");
        SignedJson("DELETE", grant.Continuation.Uri, null, grant.Continuation.AccessToken);
        RememberRevoked(grant.Continuation.Uri);
        ForgetRotations();
    }

#if IYA_PEP
    public Decision Decide(Person person, Access access)
    {
        if (person == null) return Decision.Deny("the grant names no subject");
        if (Pep == null) return Decision.Unavailable("no pep section is configured");
        try { return Pep.Decide(EmbeddedPep.SubjectFor(person), access); }
        catch (Exception err)
        {
            var why = (err.Message ?? "").Trim();
            if (why == "") why = "the PEP could not decide";
            return Decision.Unavailable(why);
        }
    }

    public Decision DecideGrant(Grant grant, Access access)
    {
        if (grant == null || grant.Subject == null) return Decision.Deny("the grant names no subject");
        if (grant.Continuation != null && IsRevoked(grant.Continuation.Uri))
            return Decision.Deny("the grant was revoked");
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (grant.ExpiresAt != null && grant.ExpiresAt.Value <= now)
            return Decision.Deny("the grant's access token has expired");
        return Decide(grant.Subject, access);
    }
#endif

    public void RememberRevoked(string uri)
    {
        if (string.IsNullOrEmpty(uri)) return;
        lock (gate)
        {
            if (revoked.Count >= RevokedRemembered) revoked.RemoveFirst();
            revoked.AddLast(TokenCacheSlots.Sha256(uri));
        }
    }

    bool IsRevoked(string uri)
    {
        var hashed = TokenCacheSlots.Sha256(uri);
        lock (gate) return revoked.Contains(hashed);
    }

    /// <summary>
    /// The grant itself while its access token has more than a minute left, otherwise the grant
    /// <see cref="Rotate"/> returns. One rotation per grant: callers holding the same grant
    /// object at once wait for it and all get the rotated grant, and a later call with the old
    /// object gets it too, so a server that spends the manage token on use never sees it twice.
    /// </summary>
    public Grant EnsureFresh(Grant grant)
    {
        // Iterative, and bounded: a grant is followed through the memo to what
        // it was rotated into, never into an entry holding its own access
        // token (a rotation answer without manage keeps the manage token, so
        // the key also names the access token being replaced).
        var current = grant;
        for (var depth = 0; depth < MaxFollow; depth++)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (current.ExpiresAt == null || current.ExpiresAt.Value - now > 60000) return current;
            if (current.Manage == null || string.IsNullOrEmpty(current.Manage.Uri) || string.IsNullOrEmpty(current.Manage.AccessToken)) return Rotate(current);
            var key = RotationKey(current);
            Grant already = null;
            lock (rotated)
            {
                if (rotated.TryGetValue(key, out var memo) && now - memo.At <= RotatedMs) already = memo.Next;
            }
            if (already != null)
            {
                if (already.AccessToken == current.AccessToken) return already;
                current = already;
                continue;
            }
            var held = current;
            var mine = new Lazy<Grant>(() => RotateOnce(key, held), LazyThreadSafetyMode.ExecutionAndPublication);
            var flight = rotating.GetOrAdd(key, mine);
            try
            {
                // Whoever rotated, the result is the fresh grant: returned
                // as it is, not rotated again.
                return flight.Value;
            }
            finally
            {
                if (ReferenceEquals(flight, mine)) rotating.TryRemove(new KeyValuePair<string, Lazy<Grant>>(key, mine));
            }
        }
        return current;
    }

    const int MaxFollow = 8;

    string RotationKey(Grant grant) =>
        TokenCacheSlots.Session(pendingKeys, "manage\0" + grant.Manage.Uri + "\0" + grant.Manage.AccessToken + "\0" + (grant.AccessToken ?? ""));

    // Forgets what a grant was rotated into (on revocation, or when a Shared
    // Signals event ends sessions), so a later EnsureFresh of a stale copy
    // cannot hand back a grant that has been revoked.
    internal void ForgetRotations()
    {
        lock (rotated)
        {
            // A rotation in flight that started before this does not write
            // its memo entry afterwards.
            rotationGeneration++;
            rotated.Clear();
            rotatedOrder.Clear();
        }
    }

    /// <summary>
    /// Forgets every grant this client remembers rotating, as on a revocation; a receiver calls
    /// it when a Shared Signals event ends sessions.
    /// </summary>
    public void ForgetRotatedGrants() => ForgetRotations();

    // The one rotation of a manage token: a caller that joined late finds the
    // memo instead of rotating again.
    Grant RotateOnce(string key, Grant grant)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long generation;
        lock (rotated)
        {
            if (rotated.TryGetValue(key, out var memo) && now - memo.At <= RotatedMs) return memo.Next;
            generation = rotationGeneration;
        }
        var next = Rotate(grant);
        lock (rotated)
        {
            if (generation != rotationGeneration) return next;
            if (!rotated.ContainsKey(key)) rotatedOrder.Enqueue(key);
            rotated[key] = (next, now);
            while (rotated.Count > RotatedMax && rotatedOrder.TryDequeue(out var oldest)) rotated.Remove(oldest);
        }
        return next;
    }

    void Discover()
    {
        lock (gate) if (metadata != null) return;
        var answer = Http.Send(Config.GrantEndpoint, "OPTIONS", new Dictionary<string, string> { ["accept"] = "application/json" }, null, Tls(), "discovery");
        JsonNode parsed;
        try { parsed = JsonUtil.Parse(answer.Body); }
        catch (Exception err) { throw new GnapException("discovery", Config.GrantEndpoint + " did not answer JSON grant-server metadata (" + answer.Status + ")", err); }
        if (answer.Status != 200) throw new GnapException("discovery", Config.GrantEndpoint + " answered " + answer.Status + " for discovery");
        var doc = JsonUtil.Obj(parsed) ?? throw new GnapException("discovery", "grant-server metadata must be a JSON object");
        var endpoint = JsonUtil.Str(doc["grant_request_endpoint"]);
        if (string.IsNullOrEmpty(endpoint)) throw new GnapException("discovery", "grant-server metadata has no grant_request_endpoint");
        if (Urls.Href(endpoint).TrimEnd('/') != Urls.Href(Config.GrantEndpoint).TrimEnd('/'))
            throw new GnapException("discovery", "the grant server says its endpoint is " + endpoint + ", not " + Config.GrantEndpoint);
        var proofs = StringList(doc["key_proofs_supported"]);
        if (proofs != null && !proofs.Contains(Config.Key.Proof))
            throw new GnapException("discovery", "the grant server does not accept the " + Config.Key.Proof + " key proof");
        var finishes = StringList(doc["interaction_finish_methods_supported"]);
        if (finishes != null && !string.IsNullOrEmpty(Config.FinishUri) && !finishes.Contains(Config.FinishMethod))
            throw new GnapException("discovery", "the grant server does not accept a " + Config.FinishMethod + " interaction finish");
        lock (gate)
        {
            if (metadata != null) return;
            var subs = StringList(doc["sub_id_formats_supported"]);
            var asserts = StringList(doc["assertion_formats_supported"]);
            if (subs != null) subIds = subIds.Where(subs.Contains).ToList();
            if (asserts != null) assertions = assertions.Where(asserts.Contains).ToList();
            metadata = doc;
        }
    }

    JsonNode ClientMember()
    {
        string instance;
        lock (gate) instance = instanceId;
        if (Config.UseInstanceId && !string.IsNullOrEmpty(instance)) return instance;
        var member = new JsonObject { ["key"] = Keys.PublicKeyObject(Config.Key) };
        if (Config.Display != null)
        {
            var display = new JsonObject();
            if (!string.IsNullOrEmpty(Config.Display.Name)) display["name"] = Config.Display.Name;
            if (!string.IsNullOrEmpty(Config.Display.Uri)) display["uri"] = Config.Display.Uri;
            if (display.Count > 0) member["display"] = display;
        }
        if (!string.IsNullOrEmpty(Config.ClassId)) member["class_id"] = Config.ClassId;
        return member;
    }

    void RememberInstance(JsonNode answer)
    {
        if (!Config.UseInstanceId) return;
        var id = JsonUtil.Str(JsonUtil.Obj(answer)?["instance_id"]);
        if (!string.IsNullOrEmpty(id)) lock (gate) instanceId = id;
    }

    string RedirectOf(JsonObject answer)
    {
        var redirect = JsonUtil.Str(JsonUtil.Obj(answer["interact"])?["redirect"]);
        if (string.IsNullOrEmpty(redirect)) throw new GnapException("protocol", "the interaction is not a redirect");
        if (!Uri.TryCreate(redirect, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
            throw new GnapException("protocol", "interact.redirect is not a URL: " + redirect);
        if (uri.Scheme != "https" && !(uri.Scheme == "http" && (Config.AllowInsecure || Urls.IsLoopback(redirect))))
            throw new GnapException("validation", "interact.redirect must use https: " + redirect);
        return redirect;
    }

    static string NewPendingId()
    {
        var bytes = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(bytes);
        return JsonUtil.B64Url(bytes);
    }

    Pending RememberPending(JsonObject answer, string clientNonce, object context, string expectedSub)
    {
        var finish = JsonUtil.Str(JsonUtil.Obj(answer["interact"])?["finish"]);
        if (string.IsNullOrEmpty(finish)) throw new GnapException("protocol", "the grant response has no interaction finish nonce");
        var cont = ReadContinuation(answer["continue"], "continue");
        var wait = cont.Wait ?? 0;
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var item = new Pending
        {
            Id = NewPendingId(), SealedClientNonce = clientNonce, SealedServerNonce = finish, Continuation = cont,
            ContinueNotBefore = now + wait * 1000, GrantEndpoint = Config.GrantEndpoint, CreatedAt = now,
            Context = context, ExpectedSub = expectedSub
        };
        lock (gate)
        {
            var cutoff = now - Config.TransactionTtlSec * 1000;
            foreach (var key in pending.Where(p => p.Value.CreatedAt < cutoff).Select(p => p.Key).ToList()) pending.Remove(key);
            var slot = TokenCacheSlots.Session(pendingKeys, item.Id);
            pending[slot] = (SealPending(slot, item), context, now);
            while (pending.Count > 1000) pending.Remove(pending.Keys.First());
        }
        return item;
    }

    Pending Match(string digest, string interactRef, IReadOnlyList<string> allowed, bool useAllow)
    {
        // The candidates are taken under the lock, opened and compared outside
        // it, and the one that matches is claimed under it again: a push
        // finish names no id, and its hash covers the interact_ref the server
        // chose at the finish, so no index can be built ahead of it; this
        // keeps the decryption of up to 1000 grants in progress off the lock.
        List<(string Slot, string Sealed, object Context)> candidates;
        lock (gate)
        {
            if (used.ContainsKey(digest)) throw new GnapException("validation", "this interaction finish was already used");
            // The browser's own ids are looked up by their hash; a push finish
            // names none, so every grant in progress is a candidate.
            var slots = useAllow
                ? (allowed ?? Array.Empty<string>()).Where(id => !string.IsNullOrEmpty(id)).Select(id => TokenCacheSlots.Session(pendingKeys, id)).Distinct()
                : pending.Keys;
            candidates = new List<(string, string, object)>();
            foreach (var slot in slots)
            {
                if (pending.TryGetValue(slot, out var held)) candidates.Add((slot, held.Sealed, held.Context));
            }
        }
        foreach (var candidate in candidates)
        {
            var item = OpenPending(candidate.Slot, candidate.Sealed, candidate.Context);
            if (item == null)
            {
                lock (gate) RemoveIfUnchanged(candidate.Slot, candidate.Sealed);
                continue;
            }
            var expected = Proofs.InteractionHash(item.SealedClientNonce, item.SealedServerNonce, interactRef, item.GrantEndpoint);
            if (!JsonUtil.TimingEqual(digest, expected)) continue;
            lock (gate)
            {
                // Claimed here, under the lock: of several finishes of one
                // interaction presented at once, exactly one gets the grant in
                // progress; the others see it used (or gone).
                if (used.ContainsKey(digest)) throw new GnapException("validation", "this interaction finish was already used");
                if (!RemoveIfUnchanged(candidate.Slot, candidate.Sealed)) break;
                if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - item.CreatedAt > Config.TransactionTtlSec * 1000)
                {
                    throw new GnapException("validation", "the approval took too long; start again", context: item.Context);
                }
                used[digest] = 1;
                while (used.Count > 1000) used.Remove(used.Keys.First());
                return item;
            }
        }
        throw new GnapException("validation", useAllow ? "this finish is not a sign-in this browser started" : "the interaction hash matches no grant in progress");
    }

    // Under gate: removes a grant in progress only if it is still the entry
    // that was read.
    bool RemoveIfUnchanged(string slot, string sealedEntry)
    {
        if (!pending.TryGetValue(slot, out var held) || !string.Equals(held.Sealed, sealedEntry, StringComparison.Ordinal)) return false;
        pending.Remove(slot);
        return true;
    }

    string SealPending(string slot, Pending item)
    {
        var doc = new JsonObject
        {
            ["id"] = item.Id, ["cn"] = item.SealedClientNonce, ["sn"] = item.SealedServerNonce,
            ["cu"] = item.Continuation.Uri, ["ct"] = item.Continuation.AccessToken,
            ["nb"] = item.ContinueNotBefore, ["ge"] = item.GrantEndpoint, ["at"] = item.CreatedAt,
        };
        if (item.Continuation.Wait != null) doc["cw"] = item.Continuation.Wait.Value;
        if (item.ExpectedSub != null) doc["es"] = item.ExpectedSub;
        var plain = Encoding.UTF8.GetBytes(doc.ToJsonString());
        try
        {
            return TokenCacheEnvelope.Seal(pendingKeys, PendingSpace, slot, plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    Pending OpenPending(string slot, string sealedEntry, object context)
    {
        var plain = TokenCacheEnvelope.Open(pendingKeys, PendingSpace, slot, sealedEntry);
        if (plain == null) return null;
        try
        {
            if (JsonUtil.Obj(JsonNode.Parse(plain)) is not JsonObject doc) return null;
            return new Pending
            {
                Id = JsonUtil.Str(doc["id"]), SealedClientNonce = JsonUtil.Str(doc["cn"]), SealedServerNonce = JsonUtil.Str(doc["sn"]),
                Continuation = new Continuation
                {
                    Uri = JsonUtil.Str(doc["cu"]), AccessToken = JsonUtil.Str(doc["ct"]),
                    Wait = JsonUtil.TryNumber(doc["cw"], out var wait) ? wait : null,
                },
                ContinueNotBefore = JsonUtil.TryNumber(doc["nb"], out var notBefore) ? notBefore : 0,
                GrantEndpoint = JsonUtil.Str(doc["ge"]),
                CreatedAt = JsonUtil.TryNumber(doc["at"], out var created) ? created : 0,
                Context = context,
                ExpectedSub = JsonUtil.Str(doc["es"]),
            };
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    // The item was claimed by Match. Finish blocks the calling thread while the
    // grant's continuation wait runs (at most MaxWaitSec), and for the HTTP call.
    Finished Finish(Pending item, string interactRef, string digest)
    {
        var due = item.ContinueNotBefore - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (due > 0)
        {
            var cap = Config.MaxWaitSec * 1000;
            if (due > cap) due = cap;
            Thread.Sleep(TimeSpan.FromMilliseconds(due));
        }
        JsonNode answer;
        try { answer = Continue(item.Continuation, new JsonObject { ["interact_ref"] = interactRef }); }
        catch (GnapException err) { err.Context = item.Context; throw; }
        if (!HasToken(answer)) throw new GnapException("protocol", "the resource owner did not approve the grant", gnapError: "user_denied", context: item.Context);
        try
        {
            var grant = GrantFrom(answer, null, item.Continuation);
            Expect(grant, item.ExpectedSub);
            return new Finished { Grant = grant, Context = item.Context };
        }
        catch (GnapException err) { err.Context = item.Context; throw; }
    }

    JsonNode Continue(Continuation cont, JsonObject body)
    {
        var current = cont;
        double waited = 0;
        var immediate = 0;
        while (true)
        {
            try { return SignedJson("POST", current.Uri, body, current.AccessToken); }
            catch (GnapException err)
            {
                if (err.GnapError != "too_fast") throw;
                if (err.Continuation != null)
                {
                    CheckOrigin(err.Continuation.Uri, "continue.uri");
                    current = err.Continuation;
                }
                var wait = current.Wait ?? 0;
                if (wait < 0) wait = 0;
                if (wait == 0)
                {
                    immediate++;
                    if (immediate > 2) throw;
                    continue;
                }
                if (waited + wait > Config.MaxWaitSec) throw;
                Thread.Sleep(TimeSpan.FromSeconds(wait));
                waited += wait;
            }
        }
    }

    JsonNode SignedJson(string method, string url, JsonNode body, string token)
    {
        CheckOrigin(url, "the request URL");
        string text = body == null ? null : JsonUtil.Dump(body);
        var headers = ProofHeaders(method, url, text, token, text == null ? null : new Dictionary<string, string> { ["content-type"] = "application/json" });
        headers["accept"] = "application/json";
        return Read(Http.Send(url, method, headers, text, Tls(), "protocol"));
    }

    Dictionary<string, string> ProofHeaders(string method, string url, string body, string token, Dictionary<string, string> extra)
    {
        var headers = extra == null ? new Dictionary<string, string>() : new Dictionary<string, string>(extra);
        if (!string.IsNullOrEmpty(token)) headers["authorization"] = "GNAP " + token;
        if (Config.Key.Proof == "httpsig")
            foreach (var pair in Proofs.SignRequest(Config.Key, method, url, headers, body)) headers[pair.Key] = pair.Value;
        else if (Config.Key.Proof == "jwsd")
            headers["detached-jws"] = Proofs.DetachedJws(Config.Key, method, url, body, token);
        return headers;
    }

    JsonNode Read(Answer answer)
    {
        if (answer.Status == 204 || string.IsNullOrEmpty(answer.Body))
        {
            if (answer.Status >= 400) throw new GnapException("protocol", "the authorization server answered " + answer.Status);
            return null;
        }
        JsonNode parsed;
        try { parsed = JsonUtil.Parse(answer.Body); }
        catch (Exception err) { throw new GnapException("protocol", "the authorization server answered " + answer.Status + " with a body that is not JSON", err); }
        if (answer.Status is >= 200 and < 300) return parsed;
        var doc = JsonUtil.Obj(parsed);
        var code = JsonUtil.Str(doc?["error"]);
        Continuation cont = null;
        var raw = JsonUtil.Obj(doc?["continue"]);
        if (raw != null)
        {
            var token = JsonUtil.Str(JsonUtil.Obj(raw["access_token"])?["value"]);
            var uri = JsonUtil.Str(raw["uri"]);
            if (uri != null && token != null)
            {
                double? wait = JsonUtil.TryNumber(raw["wait"], out var n) ? n : null;
                cont = new Continuation { Uri = uri, AccessToken = token, Wait = wait };
            }
        }
        var msg = JsonUtil.Str(doc?["error_description"]);
        if (string.IsNullOrEmpty(msg)) msg = code;
        if (string.IsNullOrEmpty(msg)) msg = "the authorization server answered " + answer.Status;
        throw new GnapException("protocol", msg, gnapError: code, continuation: cont);
    }

    static bool HasToken(JsonNode answer)
    {
        var doc = JsonUtil.Obj(answer);
        if (doc == null || doc["access_token"] == null) return false;
        var list = JsonUtil.Arr(doc["access_token"]);
        if (list != null) return list.Count > 0;
        return JsonUtil.Str(doc["access_token"]) != "";
    }

    Grant GrantFrom(JsonNode answer, Grant previous, Continuation previousContinue)
    {
        var doc = JsonUtil.Obj(answer) ?? new JsonObject();
        var token = doc["access_token"];
        if (JsonUtil.Arr(token) is JsonArray list) token = list.Count == 0 ? null : list[0];
        var tokenDoc = JsonUtil.Obj(token) ?? throw new GnapException("protocol", "the access token is not an object");
        var value = JsonUtil.Str(tokenDoc["value"]);
        if (string.IsNullOrEmpty(value)) throw new GnapException("protocol", "the access token has no value");
        var flags = JsonUtil.Arr(tokenDoc["flags"])?.Select(item => JsonUtil.Str(item) ?? "").ToList() ?? new List<string>();
        var bearer = flags.Contains("bearer");
        if (bearer && Config.RequireBoundTokens)
            throw new GnapException("validation", "the authorization server issued a bearer token, and this client requires a key-bound one");
        RememberInstance(answer);
        Continuation manage = null;
        if (JsonUtil.Obj(tokenDoc["manage"]) is JsonObject rawManage)
        {
            var manageToken = JsonUtil.Str(JsonUtil.Obj(rawManage["access_token"])?["value"]);
            var uri = JsonUtil.Str(rawManage["uri"]);
            if (uri == null || manageToken == null) throw new GnapException("protocol", "the access token manage object is not usable");
            CheckOrigin(uri, "manage.uri");
            manage = new Continuation { Uri = uri, AccessToken = manageToken };
        }
        else if (previous != null) manage = previous.Manage;
        Continuation cont = null;
        if (doc["continue"] != null) cont = ReadContinuation(doc["continue"], "continue");
        else if (previousContinue != null) cont = previousContinue;
        else if (previous != null) cont = previous.Continuation;
        string instance;
        lock (gate) instance = instanceId;
        var audiences = new List<string>();
        if (!string.IsNullOrEmpty(instance)) audiences.Add(instance);
        if (!string.IsNullOrEmpty(Config.Application)) audiences.Add(Config.Application);
        Person subject = null;
        if (doc["subject"] != null)
            subject = Subjects.From(doc["subject"], new IdCheck { Issuer = Config.IdTokenIssuer, Audiences = audiences, Skew = Config.ClockToleranceSec, Keys = IdTokenKeys });
        else if (previous != null) subject = previous.Subject;
        double? expiresIn = JsonUtil.TryNumber(tokenDoc["expires_in"], out var exp) ? exp : null;
        double? expiresAt = expiresIn == null ? null : DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + expiresIn.Value * 1000;
        return new Grant
        {
            AccessToken = value, Bearer = bearer, Access = tokenDoc["access"]?.DeepClone(), ExpiresIn = expiresIn, ExpiresAt = expiresAt,
            Manage = manage, Continuation = cont, InstanceId = instance, Subject = subject,
            GrantId = GrantIdOf(cont?.Uri)
        };
    }

    static void Expect(Grant grant, string expected)
    {
        if (!string.IsNullOrEmpty(expected) && grant.Subject != null && grant.Subject.Sub != expected)
            throw new GnapException("validation", "the grant was approved by somebody other than the account that was asked for");
    }

    Continuation ReadContinuation(JsonNode raw, string what)
    {
        var doc = JsonUtil.Obj(raw) ?? throw new GnapException("protocol", "the response has no " + what + " object");
        var token = JsonUtil.Str(JsonUtil.Obj(doc["access_token"])?["value"]);
        var uri = JsonUtil.Str(doc["uri"]);
        if (uri == null || token == null) throw new GnapException("protocol", "the response has no usable " + what + " object");
        CheckOrigin(uri, what + ".uri");
        double? wait = null;
        if (doc.ContainsKey("wait") && doc["wait"] != null)
        {
            if (!JsonUtil.TryNumber(doc["wait"], out var n) || n < 0)
                throw new GnapException("protocol", what + ".wait is not a number of seconds");
            wait = n;
        }
        return new Continuation { Uri = uri, AccessToken = token, Wait = wait };
    }

    void CheckOrigin(string uri, string what)
    {
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var parts) || (parts.Scheme != "http" && parts.Scheme != "https") || string.IsNullOrEmpty(parts.Host))
            throw new GnapException("validation", what + " is not a URL: " + uri);
        if (parts.Scheme != "https" && !Config.AllowInsecure)
            throw new GnapException("validation", what + " must use https: " + uri);
        if (Urls.Origin(uri) != Urls.Origin(Config.GrantEndpoint))
            throw new GnapException("validation", what + " " + uri + " is not on the grant endpoint's origin");
    }

    List<JsonObject> IdTokenKeys()
    {
        lock (gate) if (jwks != null) return jwks;
        var urls = Urls.WellKnown(Config.IdTokenIssuer, "openid-configuration");
        GnapException last = new("discovery", "no OpenID Provider metadata at " + string.Join(" or ", urls));
        JsonObject openid = null;
        for (var i = 0; i < urls.Count; i++)
        {
            var answer = Http.Send(urls[i], "GET", new Dictionary<string, string> { ["accept"] = "application/json" }, null, Tls(), "discovery");
            if (answer.Status == 404 && i != urls.Count - 1) continue;
            JsonObject doc = null;
            try { doc = JsonUtil.Obj(JsonUtil.Parse(answer.Body)); } catch { doc = null; }
            if (answer.Status != 200 || doc == null || string.IsNullOrEmpty(JsonUtil.Str(doc["jwks_uri"])))
            {
                last = new GnapException("discovery", urls[i] + " answered " + answer.Status + " without OpenID Provider metadata");
                continue;
            }
            var got = JsonUtil.Str(doc["issuer"]);
            if (!string.IsNullOrEmpty(got) && got.TrimEnd('/') != Config.IdTokenIssuer.TrimEnd('/'))
                throw new GnapException("discovery", urls[i] + " says its issuer is " + got + ", not " + Config.IdTokenIssuer);
            openid = doc;
            break;
        }
        if (openid == null) throw last;
        var jwksAnswer = Http.Send(JsonUtil.Str(openid["jwks_uri"]), "GET", new Dictionary<string, string> { ["accept"] = "application/json" }, null, Tls(), "discovery");
        JsonObject parsed;
        try { parsed = JsonUtil.Obj(JsonUtil.Parse(jwksAnswer.Body)); }
        catch (Exception err) { throw new GnapException("discovery", "the issuer JWKS is not JSON", err); }
        var list = JsonUtil.Arr(parsed?["keys"]);
        if (jwksAnswer.Status != 200 || list == null) throw new GnapException("discovery", "the issuer JWKS answered " + jwksAnswer.Status);
        var keys = list.Select(JsonUtil.Obj).Where(o => o != null).ToList();
        lock (gate) jwks = keys;
        return keys;
    }

    static string GrantIdOf(string uri)
    {
        if (string.IsNullOrEmpty(uri) || !Uri.TryCreate(uri, UriKind.Absolute, out var parts)) return null;
        var chunks = parts.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return chunks.Length == 0 ? null : Uri.UnescapeDataString(chunks[^1]);
    }

    static List<string> StringList(JsonNode node)
    {
        if (node == null) return null;
        var list = JsonUtil.Arr(node) ?? throw new GnapException("discovery", "a grant-server metadata list is not an array of strings");
        var outp = new List<string>();
        foreach (var item in list)
        {
            var text = JsonUtil.Str(item) ?? throw new GnapException("discovery", "a grant-server metadata list is not an array of strings");
            outp.Add(text);
        }
        return outp;
    }

    static Dictionary<string, List<string>> QueryNames(object query)
    {
        if (query is string text)
        {
            if (text.Contains("://") || text.StartsWith('/'))
            {
                if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) && !Uri.TryCreate("http://local" + text, UriKind.Absolute, out uri))
                    throw new GnapException("validation", "the finish redirect could not be read");
                text = uri.Query.TrimStart('?');
            }
            else if (text.StartsWith('?') || text.StartsWith('#')) text = text[1..];
            var parsed = System.Web.HttpUtility.ParseQueryString(text);
            var names = new Dictionary<string, List<string>>();
            foreach (string key in parsed)
            {
                if (key == null) continue;
                names[key] = parsed.GetValues(key)?.ToList() ?? new List<string>();
            }
            return names;
        }
        if (query is IReadOnlyDictionary<string, string> map)
            return map.ToDictionary(p => p.Key, p => new List<string> { p.Value });
        if (query is Dictionary<string, string> dict)
            return dict.ToDictionary(p => p.Key, p => new List<string> { p.Value });
        throw new GnapException("validation", "the finish redirect could not be read");
    }

    static string First(Dictionary<string, List<string>> names, string key) => names.TryGetValue(key, out var values) && values.Count > 0 ? values[0] : null;
}
