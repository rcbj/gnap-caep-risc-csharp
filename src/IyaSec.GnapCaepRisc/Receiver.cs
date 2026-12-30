// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
#if IYA_PEP
using IyaSec.IyaPep;
#endif

namespace IyaSec.Gnap;

public interface ISignalsLog
{
    void Info(string message);
    void Warn(string message);
    void Error(string message);
}

public sealed class SsfRequest
{
    public string Method { get; init; }
    public string Url { get; init; }
    public string Body { get; init; }
}

/// <summary>
/// A 401 from the transmitter, handed to <see cref="ReceiverOpt.OnUnauthorized"/>. The access token
/// the call carried is no longer accepted (revoked, expired, or its grant finalized): drop it, and let
/// the next call's <see cref="ReceiverOpt.Headers"/> carry a new one.
/// </summary>
public sealed class SsfUnauthorized
{
    public int Status { get; init; }
    public string Method { get; init; }
    public string Url { get; init; }
    /// <summary>The Authorization header the refused call carried, so the application drops only that token.</summary>
    public string Authorization { get; init; }

    /// <summary>Whether the refused call carried this grant's access token (<c>Authorization: GNAP &lt;token&gt;</c>).</summary>
    public bool Carried(Grant grant)
        => grant != null && !string.IsNullOrEmpty(grant.AccessToken) && Authorization == "GNAP " + grant.AccessToken;
}

public sealed class SignalEvent
{
    public string Type { get; set; }
    public JsonNode Payload { get; set; }
    public Dictionary<string, string> Subject { get; set; }
    public string Jti { get; set; }
    public List<string> Sessions { get; set; }
    public bool Ended { get; set; }
    public double? Iat { get; set; }
    public string Txn { get; set; }
}

public sealed class ReceiverOpt
{
    public TlsOpt Tls { get; init; }
    public Func<SsfRequest, Dictionary<string, string>> Headers { get; init; }
    public IReadOnlyList<string> EventsRequested { get; init; }
    public IReadOnlyList<string> EndOn { get; init; }
    public string Description { get; init; }
    public int PollIntervalMs { get; init; }
    public int MaxEvents { get; init; }
    public ISignalsLog Log { get; init; }
    /// <summary>
    /// Called when the transmitter answers 401 to any of the receiver's calls. The application drops
    /// the token named in <see cref="SsfUnauthorized.Authorization"/>; the poll then fails as before,
    /// and the next poll comes after the normal interval rather than the back-off, so it carries the
    /// new token. An exception it throws is logged.
    /// </summary>
    public Action<SsfUnauthorized> OnUnauthorized { get; init; }
    /// <summary>
    /// The application's GNAP client, if it wants its memo of rotated grants forgotten whenever an
    /// event ends sessions (as a revocation does), so a stale copy of a grant cannot be followed to
    /// the grant it was rotated into. Optional.
    /// </summary>
    public GnapClient Client { get; init; }
}

public sealed class SignalsReceiver
{
    const string PollMethod = "urn:ietf:rfc:8936";
    static readonly Regex SignatureRetry = new(@"publishes no|signing key|does not verify", RegexOptions.Compiled);

    public JsonObject Stream { get; private set; }

    readonly string transmitter;
    readonly TlsOpt tls;
    readonly Func<SsfRequest, Dictionary<string, string>> headers;
    readonly Action<SsfUnauthorized> onUnauthorized;
    readonly GnapClient client;
    // Set when a call's 401 was handed to onUnauthorized; the loop reads and clears it.
    int unauthorizedTold;
    readonly List<string> events;
    readonly List<string> endOn;
    readonly string description;
    readonly int interval;
    readonly int maxEvents;
    readonly ISignalsLog log;
    readonly Action<IReadOnlyList<string>, SignalEvent> onEnd;
    readonly MemoryIndex index = new();
    readonly HashSet<string> added = new();
    readonly HashSet<string> refused = new();
    readonly object mu = new();
#if IYA_PEP
    IPepSignals pep;
    EventStream? pepStream;
    bool HasPep => pep != null;
#else
    // Without the embedded PEP (-p:IyaPep=true) there is no PEP to tell.
    static bool HasPep => false;
#endif
    public bool AddSubjects { get; set; } = true;
    readonly object gate = new();
    JsonObject config;
    List<JsonObject> keys = new();
    double keysAt;
    bool running;
    List<string> ack = new();
    Dictionary<string, Dictionary<string, string>> errs = new();
    readonly Dictionary<string, List<Action<SignalEvent>>> handlers = new();
    Flight flight;
    Thread worker;
    ManualResetEventSlim entered;
    ManualResetEventSlim finished;

    sealed class Flight
    {
        public ManualResetEventSlim Done { get; } = new(false);
        public bool More;
        public Exception Err;
    }

    sealed class PrintLog : ISignalsLog
    {
        public void Info(string message) => Console.WriteLine(message);
        public void Warn(string message) => Console.WriteLine(message);
        public void Error(string message) => Console.WriteLine(message);
    }

    public SignalsReceiver(string transmitter, Action<IReadOnlyList<string>, SignalEvent> onEnd, ReceiverOpt opt)
    {
        if (onEnd == null) throw new GnapException("config", "onEndSessions is required");
        if (string.IsNullOrEmpty(transmitter) || (!transmitter.StartsWith("https://") && !transmitter.StartsWith("http://")))
            throw new GnapException("config", "transmitter must be an http(s) URL");
        opt ??= new ReceiverOpt();
        this.transmitter = transmitter.TrimEnd('/');
        tls = opt.Tls;
        headers = opt.Headers;
        onUnauthorized = opt.OnUnauthorized;
        client = opt.Client;
        events = opt.EventsRequested == null ? Events.DefaultRequested.ToList() : opt.EventsRequested.ToList();
        endOn = opt.EndOn == null ? Events.DefaultEnding.ToList() : opt.EndOn.ToList();
        description = opt.Description ?? "";
        interval = opt.PollIntervalMs == 0 ? 5000 : opt.PollIntervalMs;
        maxEvents = opt.MaxEvents == 0 ? 50 : opt.MaxEvents;
        log = opt.Log ?? new PrintLog();
        this.onEnd = onEnd;
    }

#if IYA_PEP
    public void UsePep(IPepSignals next)
    {
        if (next == null || !EmbeddedPep.WantsEvents(next))
        {
            pep = null;
            return;
        }
        pep = next;
        var ev = EmbeddedPep.PoliciesChangedEvent;
        if (!events.Contains(ev)) events.Add(ev);
        On(ev, signal =>
        {
            try { next.OnPolicyEvent(signal.Payload ?? new JsonObject()); }
            catch (Exception err) { log.Error("ssf: the PEP refused a policy event: " + err.Message); }
        });
    }
#endif

    public void Track(TrackedSession session)
    {
        // The change to the index and its Add/Remove Subject calls are one
        // step under trackGate, and the calls leave in the order they were
        // queued; each is decided against the index as it is when it is sent,
        // so a Remove is never sent while the person has a tracked session.
        lock (trackGate)
        {
            TrackedSession replaced;
            lock (mu)
            {
                replaced = index.Get(session.LocalId);
                index.Add(session);
            }
            if (replaced != null) QueueSubject(false, replaced);
            QueueSubject(true, session);
        }
        SendSubjectCalls();
    }

    public void Untrack(string localId)
    {
        lock (trackGate)
        {
            TrackedSession gone;
            lock (mu)
            {
                gone = index.Get(localId);
                index.Remove(localId);
            }
            if (gone != null) QueueSubject(false, gone);
        }
        SendSubjectCalls();
    }

    const int MaxSubjectCalls = 1000;
    readonly object trackGate = new();
    readonly object subjectLock = new();
    readonly object sendGate = new();
    readonly Queue<(bool Add, TrackedSession Session)> subjectCalls = new();

    void QueueSubject(bool add, TrackedSession session)
    {
        if (!AddSubjects) return;
        var dropped = false;
        lock (subjectLock)
        {
            if (subjectCalls.Count >= MaxSubjectCalls)
            {
                subjectCalls.Dequeue();
                dropped = true;
            }
            subjectCalls.Enqueue((add, session));
        }
        if (dropped) log.Warn("ssf: too many Add/Remove Subject calls waiting for the transmitter; dropped the oldest");
    }

    // One sender at a time: a caller that finds another sending leaves its
    // calls to that one, which drains until the queue is empty.
    // One sender at a time; a second caller returns at once (Monitor.TryEnter).
    // The sender sends what was queued when it started, then one more pass of
    // what was queued meanwhile, so no caller is held by an endless stream;
    // what is queued after that is sent by the next caller or poll.
    void SendSubjectCalls()
    {
        if (!Monitor.TryEnter(sendGate)) return;
        try
        {
            for (var pass = 0; pass < 2; pass++)
            {
                int count;
                lock (subjectLock) count = subjectCalls.Count;
                if (count == 0) return;
                for (var i = 0; i < count; i++)
                {
                    (bool Add, TrackedSession Session) next;
                    lock (subjectLock)
                    {
                        if (subjectCalls.Count == 0) return;
                        next = subjectCalls.Dequeue();
                    }
                    if (next.Add) SubjectAdded(next.Session);
                    else SubjectGone(next.Session);
                }
            }
        }
        finally
        {
            Monitor.Exit(sendGate);
        }
    }

    public SignalsReceiver On(string eventType, Action<SignalEvent> handler)
    {
        lock (mu)
        {
            if (!handlers.TryGetValue(eventType, out var list)) handlers[eventType] = list = new List<Action<SignalEvent>>();
            list.Add(handler);
        }
        return this;
    }

    public void Start()
    {
        lock (mu)
        {
            if (running) return;
        }
        Discover();
        Jwks(true);
        EnsureStream();
#if IYA_PEP
        if (pep != null)
        {
            var delivers = Carries(Stream, "events_delivered");
            var requested = Carries(Stream, "events_requested");
            var carried = delivers ?? requested ?? true;
            pepStream = carried ? EventStream.Requested : EventStream.Excluded;
            NotePep(pepStream.Value);
        }
#endif
        var delivery = JsonUtil.Obj(Stream?["delivery"]);
        var endpoint = JsonUtil.Str(delivery?["endpoint_url"]);
        if (string.IsNullOrEmpty(endpoint)) throw new GnapException("ssf", "the stream has no poll endpoint_url");
#if IYA_PEP
        if (AddSubjects && pep != null)
        {
            var application = pep.Application ?? "";
            if (application != "")
                AddSubject(new JsonObject { ["format"] = "opaque", ["id"] = application }, "the application its PEP hears about");
        }
#endif
        List<TrackedSession> existing;
        lock (mu) existing = index.Snapshot();
        foreach (var session in existing) SubjectAdded(session);
        var delivered = JsonUtil.Arr(Stream["events_delivered"]);
        log.Info("ssf: polling stream " + JsonUtil.Str(Stream["stream_id"]) + " at " + endpoint + ", delivering " + (delivered?.Count ?? 0) + " event type(s)");
        var started = new ManualResetEventSlim(false);
        var done = new ManualResetEventSlim(false);
        lock (mu)
        {
            running = true;
            entered = started;
            finished = done;
        }
        worker = new Thread(Loop) { IsBackground = true, Name = "ssf-poll" };
        worker.Start();
        started.Wait();
    }

    public void Stop()
    {
        ManualResetEventSlim done;
        lock (mu)
        {
            done = finished;
            running = false;
        }
        if (done != null) done.Wait();
        NotePepDown();
    }

    public bool PollOnce()
    {
        SendSubjectCalls();
        Flight mine = null;
        Flight current;
        lock (gate)
        {
            if (flight != null) current = flight;
            else mine = flight = current = new Flight();
        }
        if (mine == null)
        {
            current.Done.Wait();
            if (current.Err != null) throw current.Err;
            return current.More;
        }
        try { mine.More = PollNow(); }
        catch (Exception err)
        {
            mine.Err = err;
            NotePepDown();
        }
        if (mine.Err == null) NotePepStream();
        lock (gate)
        {
            if (flight == mine) flight = null;
        }
        mine.Done.Set();
        if (mine.Err != null) throw mine.Err;
        return mine.More;
    }

    public void Verify(string state)
    {
        var endpoint = JsonUtil.Str(config?["verification_endpoint"]);
        if (string.IsNullOrEmpty(endpoint)) throw new GnapException("ssf", "the transmitter publishes no verification_endpoint");
        var body = new JsonObject { ["stream_id"] = JsonUtil.Str(Stream?["stream_id"]) };
        if (!string.IsNullOrEmpty(state)) body["state"] = state;
        var (status, _) = Call("POST", endpoint, body);
        if (status != 200 && status != 204) throw new GnapException("ssf", "verification answered " + status);
    }

    void Loop()
    {
        var first = true;
        try
        {
            while (true)
            {
                bool live;
                lock (mu) live = running;
                if (!live)
                {
                    if (first) entered.Set();
                    return;
                }
                if (first && !HasPep)
                {
                    first = false;
                    entered.Set();
                }
                var delay = interval;
                Interlocked.Exchange(ref unauthorizedTold, 0);
                try
                {
                    if (PollOnce()) delay = 0;
                }
                catch (Exception err)
                {
                    log.Warn("ssf: poll failed: " + err.Message);
                    // A 401 the application was told about: its next token is ready, so the next poll
                    // comes after the normal interval instead of the back-off.
                    if (Interlocked.Exchange(ref unauthorizedTold, 0) == 0)
                    {
                        delay = interval * 4;
                        if (delay > 60000) delay = 60000;
                    }
                }
                if (first)
                {
                    first = false;
                    entered.Set();
                }
                lock (mu) live = running;
                if (!live) return;
                var left = delay;
                while (left > 0)
                {
                    var slice = Math.Min(left, 50);
                    Thread.Sleep(slice);
                    left -= slice;
                    lock (mu) live = running;
                    if (!live) return;
                }
            }
        }
        finally
        {
            finished.Set();
        }
    }

    (int Status, string Body) Call(string method, string rawUrl, JsonNode body)
    {
        string text = body == null ? null : JsonUtil.Dump(body);
        var sent = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["accept"] = "application/json" };
        if (headers != null)
        {
            var extra = headers(new SsfRequest { Method = method, Url = rawUrl, Body = text ?? "" });
            if (extra != null)
                foreach (var pair in extra) sent[pair.Key] = pair.Value;
        }
        if (text != null && !sent.ContainsKey("content-type")) sent["content-type"] = "application/json";
        var answer = Http.Send(rawUrl, method, sent, text, tls, "ssf");
        if (answer.Status == 401 && onUnauthorized != null)
        {
            try
            {
                onUnauthorized(new SsfUnauthorized
                {
                    Status = answer.Status,
                    Method = method,
                    Url = rawUrl,
                    Authorization = sent.TryGetValue("authorization", out var used) ? used : null
                });
                Interlocked.Exchange(ref unauthorizedTold, 1);
            }
            catch (Exception err)
            {
                log.Error("ssf: OnUnauthorized threw: " + err.Message);
            }
        }
        return (answer.Status, answer.Body);
    }

    void Discover()
    {
        var urls = Urls.WellKnown(transmitter, "ssf-configuration");
        GnapException last = new("ssf", "no transmitter configuration at " + string.Join(" or ", urls));
        for (var i = 0; i < urls.Count; i++)
        {
            var (status, raw) = Call("GET", urls[i], null);
            if (status == 404 && i != urls.Count - 1) continue;
            JsonObject doc = null;
            try { doc = JsonUtil.Obj(JsonUtil.Parse(raw)); }
            catch { doc = null; }
            if (status != 200 || doc == null || string.IsNullOrEmpty(JsonUtil.Str(doc["configuration_endpoint"])) || string.IsNullOrEmpty(JsonUtil.Str(doc["jwks_uri"])))
            {
                last = new GnapException("ssf", urls[i] + " answered " + status + " without a usable transmitter configuration");
                continue;
            }
            var methods = JsonUtil.Arr(doc["delivery_methods_supported"]);
            if (methods != null && methods.Count > 0 && !methods.Any(item => JsonUtil.Str(item) == PollMethod))
                throw new GnapException("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
            config = doc;
            return;
        }
        throw last;
    }

    List<JsonObject> Jwks(bool force)
    {
        if (!force && keys.Count > 0 && DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - keysAt < 3600000) return keys;
        var (status, raw) = Call("GET", JsonUtil.Str(config["jwks_uri"]), null);
        JsonObject doc = null;
        try { doc = JsonUtil.Obj(JsonUtil.Parse(raw)); }
        catch { doc = null; }
        var list = JsonUtil.Arr(doc?["keys"]);
        if (status != 200 || list == null) throw new GnapException("ssf", "the transmitter's JWKS answered " + status);
        var next = list.Select(JsonUtil.Obj).Where(o => o != null).ToList();
        keys = next;
        keysAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        return keys;
    }

    void EnsureStream()
    {
        var endpoint = JsonUtil.Str(config["configuration_endpoint"]);
        var (status, raw) = Call("GET", endpoint, null);
        if (status == 200)
        {
            JsonNode parsed = null;
            try { parsed = JsonUtil.Parse(raw); }
            catch { parsed = null; }
            var streams = new List<JsonNode>();
            if (JsonUtil.Arr(parsed) is JsonArray list) foreach (var item in list) streams.Add(item);
            else if (parsed != null) streams.Add(parsed);
            foreach (var item in streams)
            {
                var stream = JsonUtil.Obj(item);
                if (stream == null || string.IsNullOrEmpty(JsonUtil.Str(stream["stream_id"]))) continue;
                var delivery = JsonUtil.Obj(stream["delivery"]);
                if (JsonUtil.Str(delivery?["method"]) == PollMethod)
                {
                    Stream = WithRequestedEvents(stream, endpoint);
                    return;
                }
            }
        }
        else if (status != 404)
            throw new GnapException("ssf", "listing the streams at " + endpoint + " answered " + status + ": " + Clip(raw, 300));
        var payload = new JsonObject
        {
            ["delivery"] = new JsonObject { ["method"] = PollMethod },
            ["events_requested"] = new JsonArray(events.Select(item => (JsonNode)item).ToArray())
        };
        if (!string.IsNullOrEmpty(description)) payload["description"] = description;
        (status, raw) = Call("POST", endpoint, payload);
        JsonObject created = null;
        try { created = JsonUtil.Obj(JsonUtil.Parse(raw)); }
        catch { created = null; }
        if ((status != 200 && status != 201) || created == null || string.IsNullOrEmpty(JsonUtil.Str(created["stream_id"])))
            throw new GnapException("ssf", "creating a stream at " + endpoint + " answered " + status + ": " + Clip(raw, 300));
        Stream = created;
    }

    bool PollNow()
    {
        var delivery = JsonUtil.Obj(Stream["delivery"]);
        var rawUrl = JsonUtil.Str(delivery?["endpoint_url"]);
        List<string> pendingAck;
        Dictionary<string, Dictionary<string, string>> pendingErrs;
        lock (mu)
        {
            pendingAck = ack.ToList();
            ack = new List<string>();
            pendingErrs = errs;
            errs = new Dictionary<string, Dictionary<string, string>>();
        }
        var body = new JsonObject { ["maxEvents"] = maxEvents, ["returnImmediately"] = true };
        if (pendingAck.Count > 0) body["ack"] = new JsonArray(pendingAck.Select(item => (JsonNode)item).ToArray());
        if (pendingErrs.Count > 0)
        {
            var setErrs = new JsonObject();
            foreach (var pair in pendingErrs)
            {
                var one = new JsonObject();
                foreach (var field in pair.Value) one[field.Key] = field.Value;
                setErrs[pair.Key] = one;
            }
            body["setErrs"] = setErrs;
        }
        var (status, raw) = Call("POST", rawUrl, body);
        if (status != 200)
        {
            lock (mu)
            {
                ack.InsertRange(0, pendingAck);
                foreach (var pair in pendingErrs)
                    if (!errs.ContainsKey(pair.Key)) errs[pair.Key] = pair.Value;
            }
            throw new GnapException("ssf", "the poll answered " + status + ": " + Clip(raw, 300), context: status);
        }
        JsonObject envelope;
        try { envelope = string.IsNullOrEmpty(raw) ? new JsonObject() : JsonUtil.Obj(JsonUtil.Parse(raw)); }
        catch (Exception err) { throw new GnapException("ssf", "the poll answered 200 with a body that is not JSON", err); }
        if (envelope == null) throw new GnapException("ssf", "the poll answered 200 with a body that is not JSON");
        var sets = envelope["sets"];
        var keysInOrder = new List<string>();
        var tokens = new Dictionary<string, string>();
        if (sets != null && sets is not JsonObject)
            throw new GnapException("ssf", "the poll sets are not a JSON object");
        if (sets is JsonObject setObj)
        {
            foreach (var pair in setObj)
            {
                var token = JsonUtil.Str(pair.Value);
                if (token == null) throw new GnapException("ssf", "the poll sets are not a JSON object");
                keysInOrder.Add(pair.Key);
                tokens[pair.Key] = token;
            }
        }
        foreach (var jti in keysInOrder)
        {
            try { Handle(jti, tokens[jti]); }
            catch (Exception err)
            {
                log.Warn("ssf: SET " + jti + " refused: " + err.Message);
                var code = err is GnapException ge && ge.Code == "signature" ? "invalid_key" : "invalid_request";
                lock (mu) errs[jti] = new Dictionary<string, string> { ["err"] = code, ["description"] = err.Message };
                continue;
            }
            lock (mu) ack.Add(jti);
        }
        return envelope["moreAvailable"] is JsonValue more && more.TryGetValue<bool>(out var flag) && flag;
    }

    void Handle(string jti, string token)
    {
        var published = Jwks(false);
        VerifiedJws verified;
        try { verified = JwsVerify.Compact(token, published); }
        catch (GnapException err) when (SignatureRetry.IsMatch(err.Message))
        {
            published = Jwks(true);
            verified = JwsVerify.Compact(token, published);
        }
        var header = verified.Header;
        var payload = verified.Payload;
        if (header["typ"] != null && (JsonUtil.Str(header["typ"]) ?? "").ToLowerInvariant() != "secevent+jwt")
            throw new GnapException("validation", "the SET's typ is " + (JsonUtil.Str(header["typ"]) ?? header["typ"].ToJsonString()));
        if (JsonUtil.Str(payload["iss"]) != JsonUtil.Str(config["issuer"]))
            throw new GnapException("validation", "the SET was issued by " + (JsonUtil.Str(payload["iss"]) ?? payload["iss"]?.ToJsonString()) + ", not " + JsonUtil.Str(config["issuer"]));
        var want = Audience(Stream["aud"]);
        var got = Audience(payload["aud"]);
        if (want.Count > 0 && !got.Any(want.Contains))
            throw new GnapException("validation", "the SET is for " + string.Join(", ", got) + ", not this stream");
        if (payload["jti"] != null && JsonUtil.Str(payload["jti"]) != jti)
            throw new GnapException("validation", "the SET's jti is not the one it was delivered under");
        var eventMap = JsonUtil.Obj(payload["events"]);
        if (eventMap == null || eventMap.Count == 0) throw new GnapException("validation", "the SET carries no events");
        foreach (var pair in eventMap)
        {
            JsonNode subjectSource = payload["sub_id"];
            if (subjectSource == null) subjectSource = JsonUtil.Obj(pair.Value)?["subject"];
            var subject = Events.SubjectOf(subjectSource, JsonUtil.Str(config["issuer"]));
            var sessions = SessionsFor(pair.Key, subject);
            var ends = endOn.Contains(pair.Key) && sessions.Count > 0;
            var signal = new SignalEvent
            {
                Type = pair.Key,
                Payload = pair.Value,
                Subject = subject,
                Jti = jti,
                Sessions = sessions,
                Ended = ends,
                Txn = payload["txn"] == null ? "" : JsonUtil.Str(payload["txn"]) ?? ""
            };
            if (JsonUtil.TryNumber(payload["iat"], out var iat)) signal.Iat = iat;
            if (ends)
            {
                client?.ForgetRotations();
                // The library's own removals first, so the sessions end
                // whatever the application's callback does; a callback that
                // throws is logged, and the SET is still acknowledged.
                var gone = new List<TrackedSession>();
                lock (mu)
                {
                    foreach (var localId in sessions)
                    {
                        var one = index.Get(localId);
                        if (one != null) gone.Add(one);
                        index.Remove(localId);
                    }
                }
                lock (trackGate)
                {
                    foreach (var one in gone) QueueSubject(false, one);
                }
                SendSubjectCalls();
                try { onEnd(sessions, signal); }
                catch (Exception err)
                {
                    log.Error("ssf: onEndSessions threw for " + pair.Key + " (the sessions are ended and SET " + jti + " is still acknowledged): " + err.Message);
                }
            }
            List<Action<SignalEvent>> called;
            lock (mu)
            {
                called = new List<Action<SignalEvent>>();
                if (handlers.TryGetValue(pair.Key, out var typed)) called.AddRange(typed);
                if (handlers.TryGetValue("*", out var star)) called.AddRange(star);
            }
            foreach (var handler in called)
            {
                try { handler(signal); }
                catch (Exception err)
                {
                    log.Error("ssf: a handler for " + pair.Key + " threw (SET " + jti + " is still acknowledged): " + err.Message);
                }
            }
        }
    }

    List<string> SessionsFor(string eventType, Dictionary<string, string> subject)
    {
        if (eventType == Events.Verification || eventType == Events.StreamUpdated) return new List<string>();
        lock (mu)
        {
            // Only a session-revoked narrows to the session the subject names;
            // an account-wide event ends every session of the person, even
            // when its subject also names one session.
            subject.TryGetValue("idp_session", out var idp);
            if (!string.IsNullOrEmpty(idp) && eventType == Events.SessionRevoked) return index.ByIdp(idp);
            if (subject.TryGetValue("person", out var person) && !string.IsNullOrEmpty(person)) return index.ByPerson(person);
            if (subject.TryGetValue("email", out var email) && !string.IsNullOrEmpty(email)) return index.ByEmail(email);
            if (!string.IsNullOrEmpty(idp)) return OwnersOf(index.ByIdp(idp));
            return new List<string>();
        }
    }

    // An account-wide event naming only a provider session: every session of
    // the people who own that provider session's sessions, and the provider
    // session's own sessions (one with no known owner still ends). Under mu.
    List<string> OwnersOf(List<string> sessions)
    {
        var found = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var owners = new HashSet<string>(StringComparer.Ordinal);
        foreach (var localId in sessions)
        {
            var person = index.Get(localId)?.Person;
            if (string.IsNullOrEmpty(person) || !owners.Add(person)) continue;
            foreach (var theirs in index.ByPerson(person))
            {
                if (seen.Add(theirs)) found.Add(theirs);
            }
        }
        foreach (var localId in sessions)
        {
            if (seen.Add(localId)) found.Add(localId);
        }
        return found;
    }

    static List<string> Audience(JsonNode value)
    {
        if (value == null) return new List<string>();
        if (JsonUtil.Arr(value) is JsonArray list) return list.Select(item => JsonUtil.Str(item) ?? item.ToJsonString()).ToList();
        if (JsonUtil.Str(value) is string text) return new List<string> { text };
        return new List<string> { value.ToJsonString() };
    }

#if IYA_PEP
    void NotePepDown() => NotePep(EventStream.Down);

    void NotePepStream()
    {
        if (pepStream != null) NotePep(pepStream.Value);
    }

    void NotePep(EventStream state)
    {
        if (pep == null) return;
        try { pep.SetEventStream(state); }
        catch (Exception err) { log.Warn("ssf: the PEP did not take the stream state: " + err.Message); }
    }

    bool? Carries(JsonObject stream, string name)
    {
        var listed = JsonUtil.Arr(stream?[name]);
        if (listed == null) return null;
        var ev = EmbeddedPep.PoliciesChangedEvent;
        foreach (var item in listed)
            if (JsonUtil.Str(item) == ev) return true;
        return false;
    }
#else
    void NotePepDown()
    {
    }

    void NotePepStream()
    {
    }
#endif

    JsonObject SubjectOfSession(TrackedSession session)
    {
        if (session == null) return null;
        if (!string.IsNullOrWhiteSpace(session.Person))
        {
            var issuer = JsonUtil.Str(config?["issuer"]);
            if (string.IsNullOrWhiteSpace(issuer)) return null;
            return new JsonObject { ["format"] = "iss_sub", ["iss"] = issuer, ["sub"] = session.Person };
        }
        if (!string.IsNullOrWhiteSpace(session.Email))
            return new JsonObject { ["format"] = "email", ["email"] = session.Email.ToLowerInvariant() };
        return null;
    }

    bool SubjectEndpoint(string name, out string endpoint, out string streamId)
    {
        endpoint = JsonUtil.Str(config?[name]);
        streamId = JsonUtil.Str(Stream?["stream_id"]);
        return !string.IsNullOrEmpty(endpoint) && !string.IsNullOrEmpty(streamId);
    }

    void SubjectAdded(TrackedSession session)
    {
        if (!AddSubjects) return;
        var subject = SubjectOfSession(session);
        if (subject == null) return;
        AddSubject(subject, "a signed-in person");
    }

    void AddSubject(JsonObject subject, string what)
    {
        string endpoint;
        string streamId;
        string key;
        string fmt;
        lock (mu)
        {
            if (!SubjectEndpoint("add_subject_endpoint", out endpoint, out streamId)) return;
            key = JsonUtil.Dump(subject);
            if (added.Contains(key) || refused.Contains(key)) return;
            fmt = JsonUtil.Str(subject["format"]) ?? "";
        }
        int status;
        string body;
        try
        {
            (status, body) = Call("POST", endpoint, new JsonObject
            {
                ["stream_id"] = streamId,
                ["subject"] = subject.DeepClone(),
                ["verified"] = true
            });
        }
        catch (Exception err)
        {
            log.Warn("ssf: Add Subject (" + fmt + ") for " + what + " on stream " + streamId + " failed: " + err.Message);
            return;
        }
        if (status is 200 or 201 or 204)
        {
            lock (mu) added.Add(key);
            return;
        }
        lock (mu) refused.Add(key);
        log.Warn("ssf: Add Subject (" + fmt + ") for " + what + " on stream " + streamId + " answered " + status + ": " + Clip(body, 300));
    }

    void SubjectGone(TrackedSession session)
    {
        if (!AddSubjects) return;
        var subject = SubjectOfSession(session);
        if (subject == null) return;
        var key = JsonUtil.Dump(subject);
        string endpoint = null;
        string streamId = null;
        string fmt;
        lock (mu)
        {
            if (!added.Contains(key)) return;
            foreach (var other in index.Snapshot())
            {
                var theirs = SubjectOfSession(other);
                if (theirs != null && JsonUtil.Dump(theirs) == key) return;
            }
            if (!added.Remove(key)) return;
            fmt = JsonUtil.Str(subject["format"]) ?? "";
            if (!SubjectEndpoint("remove_subject_endpoint", out endpoint, out streamId)) return;
        }
        int status;
        string body;
        try { (status, body) = Call("POST", endpoint, new JsonObject { ["stream_id"] = streamId, ["subject"] = subject.DeepClone() }); }
        catch (Exception err)
        {
            log.Warn("ssf: Remove Subject (" + fmt + ") for a signed-out person on stream " + streamId + " failed: " + err.Message);
            return;
        }
        if (status is 200 or 204) return;
        log.Warn("ssf: Remove Subject (" + fmt + ") for a signed-out person on stream " + streamId + " answered " + status + ": " + Clip(body, 300));
    }

    JsonObject WithRequestedEvents(JsonObject stream, string endpoint)
    {
        var requested = StringList(stream?["events_requested"]) ?? StringList(stream?["events_delivered"]);
        if (requested == null) return stream;
        var missing = events.Where(item => !requested.Contains(item)).ToList();
        if (missing.Count == 0) return stream;
        var streamId = JsonUtil.Str(stream["stream_id"]) ?? "";
        var merged = requested.Concat(missing).ToList();
        int status;
        string raw;
        try
        {
            (status, raw) = Call("PATCH", endpoint, new JsonObject
            {
                ["stream_id"] = streamId,
                ["events_requested"] = new JsonArray(merged.Select(item => (JsonNode)item).ToArray())
            });
        }
        catch (Exception err)
        {
            log.Warn("ssf: adding " + string.Join(", ", missing) + " to stream " + streamId + " failed: " + err.Message);
            return stream;
        }
        JsonObject body = null;
        try { body = JsonUtil.Obj(JsonUtil.Parse(raw)); }
        catch { body = null; }
        if (status == 200 && body != null && JsonUtil.Str(body["stream_id"]) == streamId)
        {
            if (body["delivery"] == null && stream["delivery"] != null) body["delivery"] = stream["delivery"].DeepClone();
            return body;
        }
        log.Warn("ssf: adding " + string.Join(", ", missing) + " to stream " + streamId + " answered " + status + ": " + Clip(raw, 300));
        return stream;
    }

    static List<string> StringList(JsonNode node)
    {
        var list = JsonUtil.Arr(node);
        if (list == null) return null;
        var outp = new List<string>();
        foreach (var item in list)
        {
            var text = JsonUtil.Str(item);
            if (text != null) outp.Add(text);
        }
        return outp;
    }

    static string Clip(string value, int max) => string.IsNullOrEmpty(value) || value.Length <= max ? value ?? "" : value[..max];
}
