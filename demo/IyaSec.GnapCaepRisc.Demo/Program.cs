// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using IyaSec.Gnap;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

var (publicUrl, publicGiven) = PublicUrl(args);
var port = Environment.GetEnvironmentVariable("PORT");
if (string.IsNullOrEmpty(port)) port = "3000";
var demo = new DemoApp(publicUrl, publicGiven, port);
var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
builder.Logging.ClearProviders();
builder.WebHost.UseUrls("http://0.0.0.0:" + port);
var app = builder.Build();
Console.WriteLine("gnap-caep-risc demo on port " + port + ", configuration " + demo.ConfigPath);
// Endpoint routing picks the handler by path and method, so no handler is chosen by comparing the
// request's own method string in this code. A known path with another method answers 405.
app.MapGet("/healthz", ctx => demo.Guard(ctx, DemoApp.Healthz));
app.MapGet("/live-status", ctx => demo.Guard(ctx, demo.LiveStatus));
app.MapGet("/styles.css", ctx => demo.Guard(ctx, c => demo.Static(c, "styles.css", "text/css; charset=utf-8")));
app.MapGet("/app.js", ctx => demo.Guard(ctx, c => demo.Static(c, "app.js", "text/javascript; charset=utf-8")));
app.MapGet("/", ctx => demo.Guard(ctx, demo.Home));
app.MapGet("/login", ctx => demo.Guard(ctx, demo.Login));
app.MapGet("/callback", ctx => demo.Guard(ctx, demo.Callback));
app.MapPost("/logout", ctx => demo.Guard(ctx, demo.Logout));
app.MapPost("/signals/verify", ctx => demo.Guard(ctx, demo.VerifySignals));
app.MapPost("/gnap/push", ctx => demo.Guard(ctx, demo.Push));
app.MapGet("/attribute-protected", ctx => demo.Guard(ctx, demo.AttributeProtected));
app.MapGet("/orders/{id}", (string id, HttpContext ctx) => demo.Guard(ctx, c => demo.Protected(c, "read", "order", id)));
app.MapPost("/orders/{id}", (string id, HttpContext ctx) => demo.Guard(ctx, c => demo.Protected(c, "write", "order", id)));
app.MapGet("/pep-status", ctx => demo.Guard(ctx, demo.PepStatus));
app.MapFallback(ctx => demo.Guard(ctx, demo.NotFound));
app.Run();

static (string Url, bool Given) PublicUrl(string[] argv)
{
    var given = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PUBLIC_URL"));
    var publicUrl = (Environment.GetEnvironmentVariable("PUBLIC_URL") ?? "").TrimEnd('/');
    for (var i = 0; i < argv.Length; i++)
    {
        if (argv[i] == "--public-url" && i + 1 < argv.Length)
        {
            publicUrl = argv[++i].TrimEnd('/');
            given = true;
        }
    }
    return (publicUrl, given);
}

sealed class DemoApp
{
    // Browsers do not separate cookies by port, so two demos on one host overwrite each other's
    // cookies unless their names differ: these are this repository's own.
    public const string SessionCookie = "gnap_caep_risc_csharp_sid";
    public const string PendingCookie = "gnap_caep_risc_csharp_pending";
    public string ConfigPath { get; }
    readonly string publicDir;
    readonly string publicUrl;
    readonly bool publicGiven;
    readonly string port;
    readonly byte[] secret;
    readonly object gate = new();
    GnapClient client;
    string clientErr = "";
    readonly Dictionary<string, (Person Person, Grant Grant)> sessions = new();
    SignalsReceiver receiver;
    // The Shared Signals receiver authenticates as the application, with a
    // client-only grant of its own: never with a signed-in person's grant.
    Grant appGrant;
    readonly object appGrantGate = new();
    // One receiver is built, however many sign-ins finish at once.
    readonly object watchGate = new();
    // For GET /live-status: the receiver's state, and the type and jti of each event it accepted. No tokens.
    string receiverState = "not started (no sign-in yet)";
    readonly List<(string Type, string Jti)> liveEvents = new();

    public DemoApp(string publicUrl, bool given, string port)
    {
        var env = Environment.GetEnvironmentVariable("SESSION_SECRET");
        secret = string.IsNullOrEmpty(env) ? RandomNumberGenerator.GetBytes(32) : Encoding.UTF8.GetBytes(env);
        ConfigPath = Environment.GetEnvironmentVariable("GNAP_CONFIG");
        if (string.IsNullOrEmpty(ConfigPath)) ConfigPath = Path.Combine("demo", "gnap.json");
        publicDir = Path.Combine(Path.GetDirectoryName(ConfigPath) ?? "demo", "public");
        this.publicUrl = publicUrl;
        publicGiven = given;
        this.port = port;
    }

    // Runs one routed handler; an unexpected error is logged and answered with a page.
    public async Task Guard(HttpContext ctx, Func<HttpContext, Task> handler)
    {
        try
        {
            await handler(ctx);
        }
        catch (Exception err)
        {
            Console.WriteLine(err);
            await Html(ctx, 500, "Error", "<h1>Something went wrong</h1><p>" + WebUtility.HtmlEncode(err.Message) + "</p><p><a href=\"/\">Home</a></p>", null);
        }
    }

    public static async Task Healthz(HttpContext ctx)
    {
        ctx.Response.ContentType = "text/plain";
        ctx.Response.StatusCode = 200;
        await ctx.Response.WriteAsync("ok");
    }

    public Task NotFound(HttpContext ctx) => Html(ctx, 404, "Not found", "<h1>Not found</h1>", null);

    // JSON for scripts/live_iya_sts.py: whether this browser is signed in, as whom, the receiver's
    // state, and the type and jti of every event received. It carries no tokens.
    public async Task LiveStatus(HttpContext ctx)
    {
        var opened = Session(ctx);
        string subject = null;
        if (opened.Person != null)
        {
            var person = opened.Person;
            subject = Username(person);
        }
        var events = new JsonArray();
        string state;
        lock (gate)
        {
            foreach (var item in liveEvents) events.Add(new JsonObject { ["type"] = item.Type, ["jti"] = item.Jti });
            state = receiverState;
        }
        var body = new JsonObject
        {
            ["signedIn"] = opened.Person != null,
            ["subject"] = subject,
            ["receiver"] = state,
            ["events"] = events
        };
#if IYA_PEP
        var running = TryClient();
        if (running?.Pep != null)
        {
            var view = EmbeddedPep.StatusView(running.Pep);
            body["pep"] = new JsonObject
            {
                ["mode"] = view["mode"] as string ?? "",
                ["registered"] = view["registered"] is bool registered && registered,
                ["holdsPolicy"] = view["holdsPolicy"] is bool held && held,
                ["policyCount"] = view["policyCount"] is int count ? count : view["policyCount"] is long wide ? (int)wide : 0,
                ["eventsReceived"] = view["eventsReceived"] is long received ? received : view["eventsReceived"] is int narrow ? narrow : 0,
                ["syncToken"] = view["syncToken"] as string ?? "",
                ["lastError"] = view["lastError"] as string ?? ""
            };
        }
#else
        body["pep"] = new JsonObject { ["enabled"] = false, ["why"] = "this demo was built without the embedded PEP (-p:IyaPep=true)" };
#endif
        ctx.Response.ContentType = "application/json";
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.StatusCode = 200;
        await ctx.Response.WriteAsync(body.ToJsonString());
    }

    // The id the receiver knows a session by: the grant id, or the subject.
    static string TrackedId(Grant grant, Person person)
    {
        if (!string.IsNullOrEmpty(grant?.GrantId)) return grant.GrantId;
        return person?.Sub ?? grant?.Subject?.Sub ?? "";
    }

    // Ends every cookie session whose grant the receiver tracks under one of ids. The cookie id and the
    // tracked id differ, so this looks the sessions up by grant.
    void EndTracked(IReadOnlyList<string> ids)
    {
        lock (gate)
        {
            foreach (var local in sessions.Keys.ToList())
            {
                var known = TrackedId(sessions[local].Grant, sessions[local].Person);
                if (known != "" && ids.Contains(known)) sessions.Remove(local);
            }
        }
    }

    // Records an accepted event for /live-status; every signed-in user sees the list. A session-revoked
    // event that ended no tracked session (it can name the sign-on session by an id the grant did not
    // carry) ends the local sessions of the PERSON or email it names, and nobody else's.
    void Remember(SignalEvent signal)
    {
        var ended = new List<(Person Person, Grant Grant)>();
        SignalsReceiver current;
        lock (gate)
        {
            liveEvents.Add((signal.Type, signal.Jti));
            if (liveEvents.Count > 100) liveEvents.RemoveRange(0, liveEvents.Count - 100);
            if (!signal.Ended)
            {
                foreach (var local in UnmatchedRevocation(signal, sessions.Select(pair => (pair.Key, pair.Value.Person))))
                {
                    ended.Add(sessions[local]);
                    sessions.Remove(local);
                }
            }
            current = receiver;
        }
        foreach (var (person, grant) in ended)
        {
            var tracked = TrackedId(grant, person);
            if (current != null && tracked != "") current.Untrack(tracked);
            try { Client().Revoke(grant); }
            catch (Exception err) { Console.WriteLine("revoke: " + err.Message); }
        }
    }

    // The local sessions a session-revoked that matched no tracked session is about: those of the
    // person (sub) or email the event's subject names. An event that names neither, or names someone
    // not signed in here, ends nothing.
    static List<string> UnmatchedRevocation(SignalEvent signal, IEnumerable<(string Local, Person Person)> sessions)
    {
        var found = new List<string>();
        if (signal.Type != Events.SessionRevoked || (signal.Sessions?.Count ?? 0) > 0) return found;
        string person = null, email = null;
        signal.Subject?.TryGetValue("person", out person);
        signal.Subject?.TryGetValue("email", out email);
        if (string.IsNullOrEmpty(person) && string.IsNullOrEmpty(email)) return found;
        foreach (var (local, who) in sessions)
        {
            var samePerson = !string.IsNullOrEmpty(person) && who?.Sub == person;
            var sameEmail = !string.IsNullOrEmpty(email) && string.Equals(who?.Email, email, StringComparison.OrdinalIgnoreCase);
            if (samePerson || sameEmail) found.Add(local);
        }
        return found;
    }

    public async Task Static(HttpContext ctx, string name, string contentType)
    {
        var full = Path.Combine(publicDir, name);
        if (!File.Exists(full)) { await Html(ctx, 404, "Not found", "<h1>Not found</h1>", null); return; }
        ctx.Response.ContentType = contentType;
        ctx.Response.Headers.CacheControl = "max-age=300";
        await ctx.Response.WriteAsync(await File.ReadAllTextAsync(full));
    }

    public async Task Home(HttpContext ctx)
    {
        var opened = Session(ctx);
        if (opened.Person != null)
        {
            var who = Username(opened.Person) ?? opened.Person.Sub ?? "";
            var tab = TabOf(ctx.Request.Query["tab"].ToString());
            var panel = tab switch
            {
                "events" => EventsPanel(ctx.Request.Query["verify"].ToString()),
                "pep" => PolicyPanel(),
                _ => IdentityPanel(opened.Person, who),
            };
            var signed = "<h1>Signed in as " + WebUtility.HtmlEncode(who) + "</h1>" + SectionTabs(tab)
                + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + tab + "\">" + panel + "</div>";
            await Page(ctx, 200, "Signed in", signed, null, true, who, true);
            return;
        }
        var current = TryClient();
        var body = "<h1>GNAP CAEP RISC demo</h1>";
        if (current == null)
        {
            var msg = clientErr;
            if (string.IsNullOrEmpty(msg)) msg = "the key could not be read";
            body += "<p>The GNAP client is not configured yet: " + WebUtility.HtmlEncode(msg) + ". Generate the key at the privateKey path, then run scripts/configure_iya_sts.py.</p>";
        }
        else body += "<p><a class=\"button primary\" href=\"/login\">Sign in</a></p>";
        await Html(ctx, 200, "GNAP demo", body, null);
    }

    public async Task Login(HttpContext ctx)
    {
        GnapClient current;
        try { current = Client(); }
        catch (Exception err)
        {
            await Html(ctx, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>" + WebUtility.HtmlEncode(err.Message) + "</p><p><a href=\"/\">Start again</a></p>", null);
            return;
        }
        GrantResult started;
        try { started = current.RequestGrant(); }
        catch (Exception err)
        {
            await Html(ctx, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>" + WebUtility.HtmlEncode(err.Message) + "</p><p><a href=\"/\">Start again</a></p>", null);
            return;
        }
        if (started.Grant != null) { await Place(ctx, started.Grant, null); return; }
        var pending = Seal(new JsonObject { ["ids"] = new JsonArray(started.Pending.Id) });
        var secure = current.Config.FinishUri.StartsWith("https:") ? "; Secure" : "";
        ctx.Response.Headers.Location = started.RedirectUrl;
        ctx.Response.Headers.Append("set-cookie", PendingCookie + "=" + pending + "; Path=/callback; Max-Age=600; HttpOnly; SameSite=Lax" + secure);
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.StatusCode = 302;
    }

    public async Task Callback(HttpContext ctx)
    {
        var pending = Unseal(Cookie(ctx, PendingCookie));
        var ids = new List<string>();
        if (pending?["ids"] is JsonArray list)
            foreach (var item in list)
                if (item?.GetValue<string>() is string id) ids.Add(id);
        var flat = new Dictionary<string, string>();
        foreach (var pair in ctx.Request.Query)
            if (pair.Value.Count > 0) flat[pair.Key] = pair.Value[0];
        var clear = PendingCookie + "=; Path=/callback; Max-Age=0; HttpOnly; SameSite=Lax";
        GnapClient current;
        try { current = Client(); }
        catch (Exception err)
        {
            await Html(ctx, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>" + WebUtility.HtmlEncode(err.Message) + "</p><p><a href=\"/\">Start again</a></p>", clear);
            return;
        }
        Finished done;
        try { done = current.FinishRedirect(flat, ids); }
        catch (Exception err)
        {
            Console.WriteLine("sign-in refused: " + err.Message);
            await Html(ctx, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>" + WebUtility.HtmlEncode(err.Message) + "</p><p><a href=\"/\">Start again</a></p>", clear);
            return;
        }
        if (done.Grant.Subject == null)
        {
            await Html(ctx, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>the grant has no subject</p><p><a href=\"/\">Start again</a></p>", clear);
            return;
        }
        await Place(ctx, done.Grant, clear);
        Watch(done.Grant, done.Grant.Subject);
    }

    // Opens the local session for a finished grant.
    async Task Place(HttpContext ctx, Grant grant, string extra)
    {
        var local = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
        lock (gate) sessions[local] = (grant.Subject, grant);
        ctx.Response.Headers.Location = "/";
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.Headers.Append("set-cookie", SessionCookie + "=" + Seal(new JsonObject { ["id"] = local }) + "; Path=/; HttpOnly; SameSite=Lax" + SecureAttribute());
        if (!string.IsNullOrEmpty(extra)) ctx.Response.Headers.Append("set-cookie", extra);
        ctx.Response.StatusCode = 303;
        await Task.CompletedTask;
    }

    public async Task Logout(HttpContext ctx)
    {
        var opened = Unseal(Cookie(ctx, SessionCookie));
        if (opened != null && opened["id"]?.GetValue<string>() is string id)
        {
            (Person Person, Grant Grant) session = default;
            var found = false;
            SignalsReceiver currentReceiver;
            lock (gate)
            {
                found = sessions.TryGetValue(id, out session);
                sessions.Remove(id);
                currentReceiver = receiver;
            }
            if (found && currentReceiver != null)
            {
                var tracked = TrackedId(session.Grant, session.Person);
                if (tracked != "") currentReceiver.Untrack(tracked);
            }
            if (found)
            {
                try { Client().Revoke(session.Grant); }
                catch (Exception err) { Console.WriteLine("revoke: " + err.Message); }
            }
        }
        ctx.Response.Headers.Location = "/";
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.Headers.Append("set-cookie", SessionCookie + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
        ctx.Response.StatusCode = 303;
        await Task.CompletedTask;
    }

    public async Task Push(HttpContext ctx)
    {
        var raw = await new StreamReader(ctx.Request.Body).ReadToEndAsync();
        try
        {
            var current = Client();
            JsonNode body = string.IsNullOrEmpty(raw) ? null : JsonNode.Parse(raw);
            var done = current.FinishPush(body);
            if (done.Grant.Subject != null) Watch(done.Grant, done.Grant.Subject);
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.StatusCode = 204;
        }
        catch (Exception err)
        {
            ctx.Response.StatusCode = 400;
            ctx.Response.ContentType = "application/json";
            await ctx.Response.WriteAsync(new JsonObject { ["error"] = err.Message }.ToJsonString());
        }
    }

    GnapClient Client()
    {
        lock (gate)
        {
            if (client != null) return client;
            var doc = ReadRaw();
            client = new GnapClient(ConfigLoader.Resolve(doc, Path.GetDirectoryName(Path.GetFullPath(ConfigPath))));
            clientErr = "";
            return client;
        }
    }

    GnapClient TryClient()
    {
        try { return Client(); }
        catch (Exception err) { lock (gate) clientErr = err.Message; return null; }
    }

    JsonObject ReadRaw()
    {
        var doc = JsonNode.Parse(File.ReadAllText(ConfigPath)).AsObject();
        var display = doc["display"] as JsonObject;
        var displayUri = display?["uri"]?.GetValue<string>() ?? "";
        var finish = doc["finishUri"]?.GetValue<string>() ?? "";
        var moved = RedirectsFor(finish, displayUri, publicUrl, publicGiven, port);
        if (!string.IsNullOrEmpty(moved.Finish)) doc["finishUri"] = moved.Finish;
        if (display != null && !string.IsNullOrEmpty(moved.Display)) display["uri"] = moved.Display;
        return doc;
    }

    JsonObject SignalsWanted()
    {
        JsonObject doc;
        try { doc = JsonNode.Parse(File.ReadAllText(ConfigPath)).AsObject(); }
        catch { return null; }
        if (doc["signals"] is JsonValue flag && flag.TryGetValue<bool>(out var on) && !on) return null;
        if (doc["ssf"] is not JsonObject ssf) return null;
        var transmitter = ssf["transmitter"]?.GetValue<string>();
        if (string.IsNullOrEmpty(transmitter)) return null;
        return ssf;
    }

    // " ; Secure" when the demo is served over https (its finish URI says so).
    string SecureAttribute()
    {
        var current = TryClient();
        var finish = current?.Config.FinishUri ?? publicUrl;
        return finish != null && finish.StartsWith("https:", StringComparison.Ordinal) ? "; Secure" : "";
    }

    // The application's own client-only grant for the Shared Signals calls: requested once, rotated or
    // requested again when it nears expiry, one refresh at a time.
    Grant AppGrant()
    {
        lock (appGrantGate)
        {
            var current = Client();
            if (appGrant == null)
            {
                appGrant = current.RequestClientGrant(SsfRights());
                return appGrant;
            }
            try { appGrant = current.EnsureFresh(appGrant); }
            catch (GnapException) { appGrant = current.RequestClientGrant(SsfRights()); }
            return appGrant;
        }
    }

    // The transmitter answered 401 (the token was revoked, expired, or its grant finalized): drop the
    // cached grant, if it is still the one that call carried, so the next call's AppGrant() requests a
    // new one. A grant already replaced by a concurrent call is kept.
    void DropAppGrant(SsfUnauthorized refused)
    {
        lock (appGrantGate)
        {
            if (!refused.Carried(appGrant)) return;
            appGrant = null;
        }
        Console.WriteLine("ssf: the transmitter answered 401; the application's grant was dropped, and the next poll requests a new one");
    }

    // The rights the receiver's calls need: the stream and its subjects.
    static List<JsonNode> SsfRights() => new() { "ssf.read", "ssf.manage" };

    void Watch(Grant grant, Person person)
    {
        // Single flight: concurrent sign-ins build at most one receiver; the
        // others wait and then track their person on it.
        lock (watchGate) WatchHeld(grant, person);
    }

    void WatchHeld(Grant grant, Person person)
    {
        SignalsReceiver running;
        lock (gate) running = receiver;
        if (running != null)
        {
            running.Track(Sessions.FromPerson(TrackedId(grant, person), person, grant.ExpiresAt));
            return;
        }
        var wanted = SignalsWanted();
        if (wanted == null)
        {
            lock (gate) receiverState = "not configured (signals are off, or no ssf.transmitter)";
            return;
        }
        var interval = 5000;
        if (wanted["pollIntervalMs"] is JsonValue ms && ms.TryGetValue<int>(out var parsed) && parsed != 0) interval = parsed;
        else if (wanted["pollIntervalMs"] is JsonValue num && num.TryGetValue<double>(out var dbl) && dbl != 0) interval = (int)dbl;
        var transmitter = wanted["transmitter"].GetValue<string>();
        GnapClient current;
        try { current = Client(); }
        catch (Exception err) { Console.WriteLine("ssf: not started: " + err.Message); return; }
        SignalsReceiver opened;
        try
        {
            opened = new SignalsReceiver(transmitter, (ids, _) => EndTracked(ids), new ReceiverOpt
            {
                Tls = current.Tls(),
                PollIntervalMs = interval,
                OnUnauthorized = DropAppGrant,
                Headers = request =>
                {
                    try { return Client().AuthorizationHeaders(AppGrant(), request.Method, request.Url, request.Body); }
                    catch (Exception err)
                    {
                        Console.WriteLine("ssf: the application's grant: " + err.Message);
                        return new Dictionary<string, string>();
                    }
                }
            });
            opened.AddSubjects = current.Config.AddSubjects;
#if IYA_PEP
            if (current.Pep != null) opened.UsePep(EmbeddedPep.Signals(current.Pep));
#endif
            opened.On("*", Remember);
            opened.Start();
        }
        catch (Exception err)
        {
            Console.WriteLine("ssf: not started: " + err.Message);
            lock (gate) receiverState = "not running: " + err.Message;
            return;
        }
        opened.Track(Sessions.FromPerson(TrackedId(grant, person), person, grant.ExpiresAt));
        lock (gate)
        {
            receiver = opened;
            receiverState = "polling stream " + (opened.Stream?["stream_id"]?.ToString() ?? "") + " at " + transmitter;
        }
    }

    (Person Person, Grant Grant) Session(HttpContext ctx)
    {
        var opened = Unseal(Cookie(ctx, SessionCookie));
        if (opened?["id"]?.GetValue<string>() is not string id) return default;
        lock (gate) return sessions.TryGetValue(id, out var record) ? record : default;
    }

    static string Cookie(HttpContext ctx, string name)
    {
        var header = ctx.Request.Headers.Cookie.ToString();
        foreach (var part in header.Split(';'))
        {
            var item = part.Trim();
            if (item.StartsWith(name + "=")) return item[(name.Length + 1)..];
        }
        return "";
    }

    string Seal(JsonObject payload)
    {
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(payload.ToJsonString())).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        using var hmac = new HMACSHA256(secret);
        var mac = Convert.ToHexString(hmac.ComputeHash(Encoding.ASCII.GetBytes(encoded))).ToLowerInvariant();
        return encoded + "." + mac;
    }

    JsonObject Unseal(string token)
    {
        var dot = token?.LastIndexOf('.') ?? -1;
        if (string.IsNullOrEmpty(token) || dot <= 0) return null;
        var raw = token[..dot];
        var macText = token[(dot + 1)..];
        using var hmac = new HMACSHA256(secret);
        var mac = Convert.ToHexString(hmac.ComputeHash(Encoding.ASCII.GetBytes(raw))).ToLowerInvariant();
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(mac), Encoding.ASCII.GetBytes(macText))) return null;
        try
        {
            var text = raw.Replace('-', '+').Replace('_', '/');
            switch (text.Length % 4) { case 2: text += "=="; break; case 3: text += "="; break; }
            return JsonNode.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(text))) as JsonObject;
        }
        catch { return null; }
    }

    // The username a page shows: the assertion's username, then preferred_username, never sub first.
    static string Username(Person person)
    {
        if (person == null) return null;
        if (person.Claims?["username"] is JsonValue named)
        {
            string text = null;
            try { text = named.GetValue<string>(); }
            catch { text = null; }
            if (!string.IsNullOrEmpty(text)) return text;
        }
        if (!string.IsNullOrEmpty(person.PreferredUsername)) return person.PreferredUsername;
        if (!string.IsNullOrEmpty(person.Email)) return person.Email;
        if (!string.IsNullOrEmpty(person.Name)) return person.Name;
        if (!string.IsNullOrEmpty(person.Uid)) return person.Uid;
        if (!string.IsNullOrEmpty(person.Sub)) return person.Sub;
        return null;
    }

    bool PepOn()
    {
#if IYA_PEP
        var current = TryClient();
        return current != null && current.Pep != null;
#else
        return false;
#endif
    }

    // A signed-in page carries the top bar. An unsigned page is the same document with an empty header,
    // which is what the sign-in-first refusal uses.
    async Task Page(HttpContext ctx, int status, string title, string body, string cookie, bool signedIn, string who, bool noStore)
    {
        var nav = "";
        var menu = "";
        if (signedIn)
        {
            var links = "<a href=\"/\">Demo home</a>";
            if (PepOn())
            {
                links += "<a href=\"/attribute-protected\">Attribute-protected</a>";
                links += "<a href=\"/orders/42\">Order 42</a>";
            }
            nav = "<nav class=\"site-nav\">" + links + "</nav>";
            var label = string.IsNullOrEmpty(who) ? "Account" : WebUtility.HtmlEncode(who);
            menu = "<details class=\"acct-menu\"><summary>" + label + "</summary>"
                + "<form action=\"/logout\" method=\"post\"><button type=\"submit\">Sign out</button></form>"
                + "</details>";
        }
        var page = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>"
            + WebUtility.HtmlEncode(title) + "</title>\n<link rel=\"stylesheet\" href=\"/styles.css\">\n</head>\n<body>\n<header>"
            + nav + menu + "</header>\n<main>\n" + body + "\n</main>\n</body>\n</html>\n";
        if (!string.IsNullOrEmpty(cookie)) ctx.Response.Headers.Append("set-cookie", cookie);
        if (noStore) ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.ContentType = "text/html; charset=utf-8";
        ctx.Response.StatusCode = status;
        await ctx.Response.WriteAsync(page);
    }

    public async Task PepStatus(HttpContext ctx)
    {
        var opened = Session(ctx);
        ctx.Response.ContentType = "application/json";
        ctx.Response.Headers.CacheControl = "no-store";
        if (opened.Person == null)
        {
            ctx.Response.StatusCode = 401;
            await ctx.Response.WriteAsync("{\"error\":\"sign in first\"}");
            return;
        }
        var registered = false;
        var mode = "";
        var held = false;
#if IYA_PEP
        var running = TryClient();
        if (running?.Pep != null)
        {
            var view = EmbeddedPep.StatusView(running.Pep);
            mode = view["mode"] as string ?? "";
            registered = view["registered"] is bool flag && flag;
            held = view["holdsPolicy"] is bool policy && policy;
        }
#endif
        var body = new JsonObject
        {
            ["registered"] = registered,
            ["mode"] = mode,
            ["policy"] = new JsonObject { ["held"] = held }
        };
        ctx.Response.StatusCode = 200;
        await ctx.Response.WriteAsync(body.ToJsonString());
    }

    // GET /attribute-protected is a read permitted when attr1 is abc123. GET /orders/{id} is a read
    // permitted when acr is present. POST /orders/{id} is a write, which the demo policy denies.
    // 401 with nobody signed in is asked before the PEP. Only a permit is 200; every PEP failure is 403.
    // The resource is attr1, the attribute the policy reads, as the Rust demo asks (read on
    // attribute-protected:attr1); an empty id named nothing a policy could match.
    public const string AttributeResourceId = "attr1";

    public Task AttributeProtected(HttpContext ctx) => Protected(ctx, "read", "attribute-protected", AttributeResourceId);

    public async Task Protected(HttpContext ctx, string action, string resourceType, string resourceId)
    {
        var opened = Session(ctx);
        if (opened.Person == null)
        {
            await Page(ctx, 401, "Sign in first",
                "<h1>Sign in first</h1><p><a class=\"button primary\" href=\"/login\">Sign in</a></p>",
                null, false, "", true);
            return;
        }
        var who = Username(opened.Person) ?? opened.Person.Sub ?? "";
        var current = TryClient();
        if (current == null)
        {
            // No GNAP client to ask: a PEP failure, so 403, never a 500 (as the Rust demo's not_configured).
            await Page(ctx, 403, "Forbidden",
                "<h1>Not allowed</h1><p class=\"problem\">No decision could be asked for: the GNAP client is not configured.</p>",
                null, true, who, true);
            return;
        }
#if !IYA_PEP
        // Built without the embedded PEP: nothing can be decided, and only a
        // Permit is ever a 200.
        await Page(ctx, 403, "Forbidden",
            "<h1>Not allowed</h1><p class=\"problem\">This demo was built without the embedded PEP.</p>",
            null, true, who, true);
#else
        var decision = current.DecideGrant(opened.Grant, EmbeddedPep.MakeAccess(action, resourceType, resourceId));
        var status = decision.HttpStatus;
        string text;
        string title;
        if (resourceType == "attribute-protected")
        {
            text = status == 200 ? "The PEP permitted it: your attr1 is abc123." : "The PEP denied it.";
            title = "Attribute-protected";
        }
        else if (action == "write")
        {
            text = status != 200
                ? "The PEP denied <code>write</code> on order " + WebUtility.HtmlEncode(resourceId ?? "")
                : "The PEP permitted read.";
            title = "Order " + (resourceId ?? "");
        }
        else
        {
            text = status == 200 ? "The PEP permitted read." : "The PEP denied it.";
            title = "Order " + (resourceId ?? "");
        }
        var why = status == 200 ? "" : "<p>" + WebUtility.HtmlEncode(decision.Why ?? "") + "</p>";
        var body = "<h1>" + WebUtility.HtmlEncode(title) + "</h1><p>" + text + "</p>" + why;
        await Page(ctx, status, title, body, null, true, who, true);
#endif
    }

    async Task Html(HttpContext ctx, int status, string title, string body, string cookie)
    {
        var page = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>" + WebUtility.HtmlEncode(title) + "</title>\n<link rel=\"stylesheet\" href=\"/styles.css\">\n</head>\n<body>\n<main>\n" + body + "\n</main>\n</body>\n</html>\n";
        if (!string.IsNullOrEmpty(cookie)) ctx.Response.Headers.Append("set-cookie", cookie);
        ctx.Response.ContentType = "text/html; charset=utf-8";
        ctx.Response.StatusCode = status;
        await ctx.Response.WriteAsync(page);
    }

    static (string Finish, string Display) RedirectsFor(string finishUri, string displayUri, string publicUrl, bool given, string port)
    {
        if (given && !string.IsNullOrEmpty(publicUrl) && Uri.TryCreate(publicUrl + "/", UriKind.Absolute, out var baseUri))
            return (Move(finishUri, baseUri), Move(displayUri, baseUri));
        if (!string.IsNullOrEmpty(port)) return (OnPort(finishUri, port), OnPort(displayUri, port));
        return (finishUri, displayUri);
    }

    static string Move(string value, Uri baseUri)
    {
        if (string.IsNullOrEmpty(value) || !Uri.TryCreate(value, UriKind.Absolute, out var next)) return value;
        var path = string.IsNullOrEmpty(next.AbsolutePath) ? "/" : next.AbsolutePath;
        var builder = new UriBuilder(baseUri.Scheme, baseUri.Host, baseUri.Port, path) { Query = next.Query.TrimStart('?'), Fragment = next.Fragment.TrimStart('#') };
        return builder.Uri.ToString();
    }

    static string TabOf(string asked) => asked is "events" or "pep" ? asked : "identity";

    string SectionTabs(string active)
    {
        int count;
        lock (gate) count = liveEvents.Count;
        var shown = count == 0 ? "" : count.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var events = "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>";
        return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"
            + TabLink("identity", "Identity", active)
            + TabLink("events", events, active)
            + TabLink("pep", "Policy enforcement", active)
            + "</nav>";
    }

    static string TabLink(string id, string label, string active)
    {
        var selected = id == active ? "true" : "false";
        return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + id + "\" aria-selected=\"" + selected + "\">" + label + "</a>";
    }

    static string IdentityPanel(Person person, string who)
    {
        var rows = "";
        void Row(string label, string value)
        {
            if (string.IsNullOrEmpty(value)) return;
            rows += "<tr><th>" + WebUtility.HtmlEncode(label) + "</th><td>" + WebUtility.HtmlEncode(value) + "</td></tr>";
        }
        Row("Subject", person.Sub);
        Row("Issuer", person.Iss);
        Row("Email", person.Email);
        Row("Name", person.Name);
        Row("Username", who);
        if (rows.Length == 0) return "<p>Signed in.</p>";
        return "<table class=\"facts\">" + rows + "</table>";
    }

    string EventsPanel(string verify)
    {
        List<(string Type, string Jti)> items;
        string state;
        lock (gate)
        {
            items = liveEvents.ToList();
            state = receiverState;
        }
        var notice = verify switch
        {
            "sent" => "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>",
            "refused" => "<p class=\"problem\">The transmitter refused the verification request.</p>",
            _ => "",
        };
        var list = "";
        for (var i = items.Count - 1; i >= 0; i--)
        {
            var jti = string.IsNullOrEmpty(items[i].Jti) ? "" : "<p><small>jti " + WebUtility.HtmlEncode(items[i].Jti) + "</small></p>";
            list += "<li class=\"log-item\"><p>" + WebUtility.HtmlEncode(items[i].Type) + "</p>" + jti + "</li>";
        }
        if (list.Length == 0) list = "<li class=\"empty\">No CAEP or RISC event yet.</li>";
        return notice + "<p><small>Shared Signals: " + WebUtility.HtmlEncode(state) + "</small></p>"
            + "<form id=\"verify-form\" method=\"post\" action=\"/signals/verify\"><button type=\"submit\">Request verification event</button></form>"
            + "<ul class=\"log\" id=\"log\">" + list + "</ul>";
    }

    public async Task VerifySignals(HttpContext ctx)
    {
        if (Session(ctx).Person == null)
        {
            ctx.Response.Headers.Location = "/";
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.StatusCode = 303;
            return;
        }
        SignalsReceiver current;
        lock (gate) current = receiver;
        var outcome = "refused";
        if (current != null)
        {
            try
            {
                current.Verify("demo-" + DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
                outcome = "sent";
            }
            catch (Exception err)
            {
                Console.WriteLine("ssf: verification request refused: " + err.Message);
            }
        }
        ctx.Response.Headers.Location = "/?tab=events&verify=" + outcome;
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.StatusCode = 303;
        await Task.CompletedTask;
    }

    // The public PEP status, as four panes. Denied is the refused counter.
    string PolicyPanel()
    {
#if IYA_PEP
        var running = TryClient();
        if (running?.Pep == null)
            return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
        try
        {
            return "<h2>Policy enforcement</h2>" + PepPanes(EmbeddedPep.StatusView(running.Pep));
        }
        catch (Exception err)
        {
            Console.WriteLine("pep: status: " + err.Message);
            return "<h2>Policy enforcement</h2><p class=\"problem\">The policy enforcement point did not report its status.</p>";
        }
#else
        return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
#endif
    }

    static string PepPanes(IReadOnlyDictionary<string, object> status)
    {
        var local = PepField(status, "mode") as string == "local";
        var decisions = new StringBuilder();
        decisions.Append(PepFact("Decisions", PepText(PepField(status, "decisions"))));
        decisions.Append(PepFact("Allowed", PepText(PepField(status, "allowed"))));
        decisions.Append(PepFact("Denied", PepText(PepField(status, "refused"))));
        decisions.Append(PepFact("Unavailable (no decision; refused)", PepText(PepField(status, "unavailable"))));
        decisions.Append(PepFact("Stopped by an obligation", PepText(PepField(status, "undischargeable"))));
        decisions.Append(PepFact("Mean time per decision", PepMicros(PepField(status, "meanDecisionMicros"))));
        decisions.Append(PepFact("Slowest decision", PepMicros(PepField(status, "maxDecisionMicros"))));
        if (!local)
            decisions.Append(PepFact("Permit cache", PepText(PepField(status, "permitCacheEntries")) + " held, " + PepText(PepField(status, "permitCacheHits")) + " answered from it"));
        var policy = new StringBuilder();
        policy.Append(PepFact("Policies held", local ? PepText(PepField(status, "policyCount")) : "\u2014 (central mode: iya-sts decides)"));
        policy.Append(PepFact("Last policy update", PepAgo(PepField(status, "sincePolicyUpdateMs"))));
        policy.Append(PepFact("Last pull (changed or not)", PepAgo(PepField(status, "sinceLastPullMs"))));
        policy.Append(PepFact("Next scheduled pull", PepAhead(PepField(status, "untilNextPullMs"))));
        policy.Append(PepFact("Pulls", PepText(PepField(status, "pulls")) + " (" + PepText(PepField(status, "pullsChanged")) + " brought changes, " + PepText(PepField(status, "pullFailures")) + " failed)"));
        policy.Append(PepFact("Policy-change events", PepText(PepField(status, "eventsReceived")) + " acted on, " + PepText(PepField(status, "eventsIgnored")) + " for another PEP; last " + PepAgo(PepField(status, "sinceLastEventMs"))));
        policy.Append(PepFact("Catalogue claims sent", PepText(PepField(status, "catalogueSubjectProperties"))));
        if (local) policy.Append(PepFact("Policy set version", PepText(PepField(status, "syncToken"))));
        policy.Append(PepFact("Catalogue version", PepText(PepField(status, "catalogueToken"))));
        var up = PepAhead(PepField(status, "uptimeMs"));
        if (up.StartsWith("in ", StringComparison.Ordinal)) up = up[3..];
        var who = new StringBuilder();
        who.Append(PepFact("Name", PepText(PepField(status, "name"))));
        who.Append(PepFact("Mode", PepText(PepField(status, "mode"))));
        who.Append(PepFact("Application", PepText(PepField(status, "application"))));
        who.Append(PepFact("iya-sts", PepText(PepField(status, "pdpUrl"))));
        who.Append(PepFact("Registered", PepText(PepField(status, "registered"))));
        who.Append(PepFact("Running", PepText(PepField(status, "running")) + " (up " + up + ")"));
        who.Append(PepFact("Policy-change events on the stream", PepText(PepField(status, "eventStream"))));
        who.Append(PepFact("Protocol version", PepText(PepField(status, "protocolVersion"))));
        who.Append(PepFact("Key thumbprint", PepText(PepField(status, "keyThumbprint"))));
        var control = new StringBuilder();
        control.Append(PepFact("Heartbeats", PepText(PepField(status, "heartbeats")) + " (" + PepText(PepField(status, "heartbeatFailures")) + " failed)"));
        control.Append(PepFact("Last heartbeat", PepAgo(PepField(status, "sinceLastHeartbeatMs"))));
        control.Append(PepFact("Next heartbeat", PepAhead(PepField(status, "untilNextHeartbeatMs"))));
        control.Append(PepFact("Registrations", PepText(PepField(status, "registrations"))));
        control.Append(PepFact("Decision records", PepText(PepField(status, "recordsQueued")) + " queued, " + PepText(PepField(status, "recordsShipped")) + " sent, " + PepText(PepField(status, "recordsDropped")) + " dropped"));
        var html = new StringBuilder();
        if (PepField(status, "lastError") is string problem && problem.Length > 0)
            html.Append("<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">").Append(WebUtility.HtmlEncode(problem)).Append("</p></details>");
        html.Append(PepPane("pep-decisions", "Decisions", decisions.ToString()));
        html.Append(PepPane("pep-cached-policy", "Cached policy", policy.ToString()));
        html.Append(PepPane("pep-the-pep", "The PEP", who.ToString()));
        html.Append(PepPane("pep-control-plane", "Control plane", control.ToString()));
        return html.ToString();
    }

    static string PepPane(string id, string title, string rows) =>
        "<details class=\"card pane\" id=\"" + id + "\" open><summary><h2>" + WebUtility.HtmlEncode(title) + "</h2></summary><table class=\"facts\">" + rows + "</table></details>";

    static string PepFact(string label, string value) =>
        "<tr><th>" + WebUtility.HtmlEncode(label) + "</th><td>" + WebUtility.HtmlEncode(value) + "</td></tr>";

    static object PepField(IReadOnlyDictionary<string, object> status, string key)
    {
        object value;
        return status.TryGetValue(key, out value) ? value : null;
    }

    static string PepText(object value)
    {
        if (value == null) return "\u2014";
        if (value is string text) return text.Length == 0 ? "\u2014" : text;
        if (value is bool bit) return bit ? "yes" : "no";
        return Convert.ToString(value, CultureInfo.InvariantCulture) ?? "\u2014";
    }

    static string PepAgo(object value) => PepWhen(value, true);

    static string PepAhead(object value) => PepWhen(value, false);

    static string PepWhen(object value, bool ago)
    {
        var ms = PepWhole(value);
        if (ms == null) return "\u2014";
        var seconds = ms.Value < 0 ? 0 : ms.Value / 1000;
        if (seconds == 0) return ago ? "just now" : "now";
        string text;
        if (seconds < 120) text = seconds.ToString(CultureInfo.InvariantCulture) + " s";
        else if (seconds < 7200) text = (seconds / 60).ToString(CultureInfo.InvariantCulture) + " min " + (seconds % 60).ToString(CultureInfo.InvariantCulture) + " s";
        else text = (seconds / 3600).ToString(CultureInfo.InvariantCulture) + " h " + ((seconds % 3600) / 60).ToString(CultureInfo.InvariantCulture) + " min";
        return ago ? text + " ago" : "in " + text;
    }

    static string PepMicros(object value)
    {
        var n = PepWhole(value);
        if (n == null || n < 0) return "\u2014";
        if (n >= 1000) return (n.Value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " ms";
        return n.Value.ToString(CultureInfo.InvariantCulture) + " \u00B5s";
    }

    static long? PepWhole(object value)
    {
        if (value == null || value is string || value is bool) return null;
        if (value is int n) return n;
        if (value is long wide) return wide;
        if (value is uint uns) return uns;
        try { return Convert.ToInt64(value, CultureInfo.InvariantCulture); }
        catch (Exception) { return null; }
    }

    static string OnPort(string raw, string port)
    {
        if (string.IsNullOrEmpty(raw) || !Uri.TryCreate(raw, UriKind.Absolute, out var parsed) || string.IsNullOrEmpty(parsed.Host)) return raw;
        var host = parsed.Host.Trim('[', ']').ToLowerInvariant();
        if (host != "localhost" && host != "127.0.0.1" && host != "::1") return raw;
        var shown = parsed.Host;
        if (shown.Contains(':') && !shown.StartsWith('[')) shown = "[" + shown + "]";
        var builder = new UriBuilder(parsed) { Host = shown, Port = int.Parse(port) };
        return builder.Uri.ToString();
    }
}
