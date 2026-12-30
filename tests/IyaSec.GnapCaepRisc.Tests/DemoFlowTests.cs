// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#if IYA_PEP

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using IyaSec.Gnap;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// Signed-out pages, one verification event, and the local first-applicable policy.
/// The subject id is the grant sub (as:name). acr is an extra id-token claim.
/// </summary>
public partial class ClientTests
{
    const string GnapAllowed = "gnap-caep-risc-csharp-demo-user";
    const string GnapDenied = "gnap-caep-risc-csharp-demo-denied";

    [Fact]
    public async Task DemoFlowMatchesThePolicy()
    {
        As.Reset();
        As.ClaimExtras["acr"] = "mfa";
        var keyDir = Directory.CreateTempSubdirectory("gnap-pep-flow-").FullName;
        DemoProcess demo = null;
        try
        {
            using var pdp = new OrdersPdp(GnapAllowed, "pep-gnap-csharp");
            using var tx = new VerificationTx("GNAP app-token", Events.Verification);
            var made = TestCrypto.SelfSigned("pep-flow", null, null);
            var keyPath = Path.Combine(keyDir, "pep.pem");
            File.WriteAllText(keyPath, made.KeyPem);
            var config = DemoProcess.Config(tx.Url);
            config["ssf"].AsObject()["addSubjects"] = false;
            config["pep"] = new JsonObject
            {
                ["name"] = "pep-gnap-csharp",
                ["mode"] = "local",
                ["assertionKey"] = keyPath,
                ["pdpUrl"] = pdp.Url,
                ["application"] = "gnap-caep-risc-csharp-demo",
                ["signals"] = false,
                ["permitCacheMs"] = 0,
                ["timeoutMs"] = 2000,
                ["pollIntervalMs"] = 60000,
                // The PEP's smallest interval: Ready waits for a heartbeat that
                // succeeded, and one that did not is retried well within its wait.
                ["heartbeatIntervalMs"] = 1000,
                ["fallbackPollMs"] = 60000,
            };
            demo = DemoProcess.Start(config);
            var signedOut = new Browser();
            foreach (var path in new[] { "/attribute-protected", "/orders/42" })
            {
                var blocked = await demo.Send("GET", path, signedOut);
                Assert.Equal(401, blocked.Status);
                Assert.Contains("<h1>Sign in first</h1>", blocked.Body);
            }

            var allowed = new Browser();
            await demo.SignIn(allowed, "as:" + GnapAllowed);
            var home = await demo.Send("GET", "/", allowed);
            Assert.Equal(200, home.Status);
            AssertTabs(home.Body);
            await Ready(demo, allowed);

            var events = await demo.Send("GET", "/?tab=events", allowed);
            Assert.Contains("Request verification event", events.Body);
            Assert.Equal(0, LogItems(events.Body));
            AssertHtmlCounts(await demo.Send("GET", "/?tab=pep", allowed), 0, 0, 0);

            var posted = await demo.Send("POST", "/signals/verify", allowed);
            Assert.Equal(303, posted.Status);
            var logged = await UntilLog(demo, allowed);
            Assert.Equal(1, LogItems(logged));
            Assert.Contains(Events.Verification, logged);

            var attribute = await demo.Send("GET", "/attribute-protected", allowed);
            Assert.Equal(200, attribute.Status);
            Assert.Contains("The PEP permitted it: your attr1 is abc123.", attribute.Body);
            var order = await demo.Send("GET", "/orders/42", allowed);
            Assert.Equal(200, order.Status);
            Assert.Contains("<h1>Order 42</h1>", order.Body);
            Assert.Contains("The PEP permitted read.", order.Body);
            var write = await demo.Send("POST", "/orders/42", allowed);
            Assert.Equal(403, write.Status);
            Assert.Contains("The PEP denied <code>write</code> on order 42", write.Body);
            AssertHtmlCounts(await demo.Send("GET", "/?tab=pep", allowed), 3, 2, 1);

            var denied = new Browser();
            await demo.SignIn(denied, "as:" + GnapDenied);
            var deniedHome = await demo.Send("GET", "/", denied);
            Assert.Equal(200, deniedHome.Status);
            Assert.Contains(">Policy enforcement</a>", deniedHome.Body);
            AssertHtmlCounts(await demo.Send("GET", "/?tab=pep", denied), 3, 2, 1);

            var deniedAttribute = await demo.Send("GET", "/attribute-protected", denied);
            Assert.Equal(403, deniedAttribute.Status);
            Assert.Contains("The PEP denied it.", deniedAttribute.Body);
            var deniedOrder = await demo.Send("GET", "/orders/42", denied);
            Assert.Equal(200, deniedOrder.Status);
            Assert.Contains("The PEP permitted read.", deniedOrder.Body);
            var deniedWrite = await demo.Send("POST", "/orders/42", denied);
            Assert.Equal(403, deniedWrite.Status);
            Assert.Contains("The PEP denied <code>write</code> on order 42", deniedWrite.Body);
            AssertHtmlCounts(await demo.Send("GET", "/?tab=pep", denied), 6, 3, 3);
        }
        finally
        {
            if (demo != null) demo.Dispose();
            As.Reset();
            try { Directory.Delete(keyDir, true); }
            catch (IOException) { }
        }
    }

    static void AssertTabs(string html)
    {
        Assert.Contains("role=\"tablist\"", html);
        Assert.Contains(">Identity</a>", html);
        Assert.Contains("CAEP &amp; RISC events", html);
        Assert.Contains(">Policy enforcement</a>", html);
    }

    static void AssertHtmlCounts((int Status, string Body, string Location, string CacheControl) page, int decisions, int allowed, int refused)
    {
        Assert.Equal(200, page.Status);
        Assert.Contains("<th>Decisions</th><td>" + decisions + "</td>", page.Body);
        Assert.Contains("<th>Allowed</th><td>" + allowed + "</td>", page.Body);
        Assert.Contains("<th>Denied</th><td>" + refused + "</td>", page.Body);
        Assert.Contains("id=\"pep-decisions\"", page.Body);
        Assert.Contains("id=\"pep-cached-policy\"", page.Body);
        Assert.Contains("id=\"pep-the-pep\"", page.Body);
        Assert.Contains("id=\"pep-control-plane\"", page.Body);
    }

    static async Task Ready(DemoProcess demo, Browser browser)
    {
        var detail = "";
        var until = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < until)
        {
            var status = await demo.Send("GET", "/live-status", browser);
            using var doc = JsonDocument.Parse(status.Body);
            var root = doc.RootElement;
            var receiver = root.TryGetProperty("receiver", out var rec) ? rec.GetString() ?? "" : "";
            if (!root.TryGetProperty("pep", out var pep))
            {
                detail = "no pep on live-status; receiver=" + receiver;
            }
            else
            {
                var held = pep.TryGetProperty("holdsPolicy", out var bit) && bit.ValueKind == JsonValueKind.True;
                var count = pep.TryGetProperty("policyCount", out var policies) ? Number(policies) : -1;
                var err = Text(pep, "lastError");
                // live-status carries no heartbeat count here; the PEP tab draws it.
                var tab = await demo.Send("GET", "/?tab=pep", browser);
                var beats = Heartbeats(tab.Body);
                detail = "holdsPolicy=" + held + " policyCount=" + count + " heartbeats=" + beats + " lastError=" + err + " receiver=" + receiver;
                // Ready is a heartbeat that SUCCEEDED and no problem left after it, not
                // the first heartbeat's outcome: one that timed out is retried at the
                // next interval, and lastError clears when one succeeds.
                if (held && count == 1 && beats >= 1 && err.Length == 0 && receiver.Contains("polling", StringComparison.Ordinal)) return;
            }
            await Task.Delay(100);
        }
        Assert.Fail(detail);
    }

    static int Heartbeats(string html)
    {
        var found = System.Text.RegularExpressions.Regex.Match(html, "<th>Heartbeats</th><td>([0-9]+) ");
        return found.Success ? int.Parse(found.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) : 0;
    }

    static async Task<string> UntilLog(DemoProcess demo, Browser browser)
    {
        var body = "";
        var until = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < until)
        {
            var page = await demo.Send("GET", "/?tab=events", browser);
            body = page.Body;
            if (LogItems(body) == 1 && body.Contains(Events.Verification, StringComparison.Ordinal)) return body;
            await Task.Delay(100);
        }
        Assert.Fail("log-items=" + LogItems(body) + " refused=" + body.Contains("refused", StringComparison.Ordinal));
        return body;
    }

    static int LogItems(string html)
    {
        var count = 0;
        var at = 0;
        const string mark = "class=\"log-item\"";
        while ((at = html.IndexOf(mark, at, StringComparison.Ordinal)) >= 0)
        {
            count++;
            at += mark.Length;
        }
        return count;
    }

    static int Number(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Number)
            return value.TryGetInt32(out var narrow) ? narrow : (int)value.GetInt64();
        return int.Parse(value.GetString() ?? "0", System.Globalization.CultureInfo.InvariantCulture);
    }

    static string Text(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String) return "";
        return value.GetString() ?? "";
    }
}

/// <summary>Token, register, heartbeat, policies, catalogue, PIP, and audit. Other calls need a DPoP proof.</summary>
sealed class OrdersPdp : IDisposable
{
    const string PolicyXml =
        "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"urn:example:pepdemo-orders\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\"><Target/>" +
        "<Rule RuleId=\"readOrder\" Effect=\"Permit\"><Target><AnyOf><AllOf>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">order</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:resource\" AttributeId=\"urn:sts:xacml:authzen:resource-type\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match>" +
        "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:integer-greater-than\"><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-bag-size\"><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\" AttributeId=\"urn:example:acr\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Apply><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">0</AttributeValue></Apply></Condition></Rule>" +
        "<Rule RuleId=\"readAttributeProtected\" Effect=\"Permit\"><Target><AnyOf><AllOf>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">attribute-protected</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:resource\" AttributeId=\"urn:sts:xacml:authzen:resource-type\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match>" +
        "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">abc123</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\" AttributeId=\"urn:sts:xacml:attribute:attr1\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Apply></Condition></Rule>" +
        "<Rule RuleId=\"otherwise\" Effect=\"Deny\"/></Policy>";

    readonly HttpListener listener = new();
    readonly string allowedUser;
    readonly string name;
    readonly string policies;
    readonly string catalogue;

    public string Url { get; }

    public OrdersPdp(string allowedUser, string name)
    {
        this.allowedUser = allowedUser;
        this.name = name;
        policies = new JsonObject
        {
            ["syncToken"] = "p1",
            ["root"] = "orders",
            ["policies"] = new JsonArray(new JsonObject
            {
                ["name"] = "orders",
                ["policyId"] = "urn:example:pepdemo-orders",
                ["kind"] = "Policy",
                ["version"] = "1.0",
                ["combiningAlgId"] = "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable",
                ["isRoot"] = true,
                ["description"] = "",
                ["document"] = PolicyXml,
            }),
            ["withheld"] = new JsonArray(),
            ["note"] = "",
        }.ToJsonString();
        catalogue = new JsonObject
        {
            ["syncToken"] = "c1",
            ["realm"] = "demo",
            ["rows"] = new JsonArray(new JsonObject
            {
                ["object"] = "subject",
                ["property"] = "acr",
                ["attributeId"] = "urn:example:acr",
            }),
            ["settings"] = new JsonObject { ["enabled"] = true, ["obligationsProfile"] = false },
            ["note"] = "",
        }.ToJsonString();
        Url = FlowPorts.Start(listener);
        _ = Task.Factory.StartNew(Serve, TaskCreationOptions.LongRunning);
    }

    void Serve()
    {
        while (listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = listener.GetContext(); }
            catch { return; }
            // A thread of its own per request, never the shared pool: other test
            // classes in this process block pool threads, and a queued answer
            // could outlast the PEP's timeout.
            new Thread(() => Handle(ctx)) { IsBackground = true }.Start();
        }
    }

    void Handle(HttpListenerContext ctx)
    {
        try
        {
            using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
            var raw = reader.ReadToEnd();
            var path = ctx.Request.Url?.AbsolutePath ?? "/";
            var method = ctx.Request.HttpMethod;
            if (method == "POST" && path == "/oauth2/token")
            {
                Json(ctx, 200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
                return;
            }
            var authorization = ctx.Request.Headers["Authorization"] ?? "";
            var dpop = ctx.Request.Headers["DPoP"] ?? "";
            if (!authorization.StartsWith("DPoP ", StringComparison.Ordinal) || dpop.Length == 0)
            {
                Json(ctx, 401, "{\"error\":\"invalid_token\"}");
                return;
            }
            if (method == "POST" && path == "/xacml/pep/register")
            {
                Json(ctx, 201, "{\"registered\":true,\"name\":" + JsonSerializer.Serialize(name) + ",\"created\":true}");
                return;
            }
            if (method == "POST" && path == "/xacml/pep/heartbeat")
            {
                Json(ctx, 200, "{\"acknowledged\":true,\"name\":" + JsonSerializer.Serialize(name) + ",\"syncToken\":\"p1\",\"current\":true,\"action\":\"\"}");
                return;
            }
            if (method == "GET" && path == "/xacml/pep/policies")
            {
                if (Matches(ctx.Request.Headers["If-None-Match"], "p1"))
                {
                    Empty(ctx, 304, "\"p1\"");
                    return;
                }
                Json(ctx, 200, policies, "\"p1\"");
                return;
            }
            if (method == "GET" && path == "/xacml/pep/authzen-catalogue")
            {
                if (Matches(ctx.Request.Headers["If-None-Match"], "c1"))
                {
                    Empty(ctx, 304, "\"c1\"");
                    return;
                }
                Json(ctx, 200, catalogue, "\"c1\"");
                return;
            }
            if (method == "POST" && path == "/xacml/pip")
            {
                var value = raw.Contains(">" + allowedUser + "<", StringComparison.Ordinal) ? "abc123" : "not-abc123";
                var xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\"><Attribute AttributeId=\"urn:sts:xacml:attribute:attr1\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">" + value + "</AttributeValue></Attribute></Attributes></PIPResponse>";
                Bytes(ctx, 200, Encoding.UTF8.GetBytes(xml), "application/xml");
                return;
            }
            if (method == "POST" && path == "/admin-api/pep-audit")
            {
                Json(ctx, 200, "{\"acknowledged\":1,\"recorded\":1,\"duplicates\":0,\"ignored\":0,\"recording\":true}");
                return;
            }
            Json(ctx, 404, "{\"error\":\"not_found\"}");
        }
        catch
        {
            try { ctx.Response.Abort(); } catch { }
        }
    }

    static bool Matches(string header, string token)
    {
        var value = (header ?? "").Trim();
        return value == token || value == "\"" + token + "\"";
    }

    static void Json(HttpListenerContext ctx, int status, string json, string etag = null) =>
        Bytes(ctx, status, Encoding.UTF8.GetBytes(json), "application/json", etag);

    static void Empty(HttpListenerContext ctx, int status, string etag)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.Headers["ETag"] = etag;
        ctx.Response.ContentLength64 = 0;
        ctx.Response.Close();
    }

    static void Bytes(HttpListenerContext ctx, int status, byte[] body, string type, string etag = null)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = type;
        if (etag != null) ctx.Response.Headers["ETag"] = etag;
        ctx.Response.ContentLength64 = body.Length;
        ctx.Response.OutputStream.Write(body);
        ctx.Response.Close();
    }

    public void Dispose()
    {
        listener.Close();
    }
}

/// <summary>Queues one verification SET when verify is called. Metadata and JWKS stay open.</summary>
sealed class VerificationTx : IDisposable
{
    readonly HttpListener listener = new();
    readonly RSA key = RSA.Create(2048);
    readonly JsonObject jwk;
    readonly string bearer;
    readonly string eventUri;
    readonly object gate = new();
    readonly Dictionary<string, string> queue = new();
    readonly List<string> order = new();
    const string Aud = "demo-aud";

    public string Url { get; }

    public VerificationTx(string bearer, string eventUri)
    {
        this.bearer = bearer;
        this.eventUri = eventUri;
        var parts = key.ExportParameters(false);
        jwk = new JsonObject
        {
            ["kty"] = "RSA",
            ["n"] = Unsigned(parts.Modulus ?? Array.Empty<byte>()),
            ["e"] = Unsigned(parts.Exponent ?? Array.Empty<byte>()),
            ["kid"] = "k1",
            ["alg"] = "RS256",
            ["use"] = "sig",
        };
        Url = FlowPorts.Start(listener);
        _ = Task.Factory.StartNew(Serve, TaskCreationOptions.LongRunning);
    }

    void Serve()
    {
        while (listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = listener.GetContext(); }
            catch { return; }
            // A thread of its own per request, never the shared pool: other test
            // classes in this process block pool threads, and a queued answer
            // could outlast the PEP's timeout.
            new Thread(() => Handle(ctx)) { IsBackground = true }.Start();
        }
    }

    void Handle(HttpListenerContext ctx)
    {
        try
        {
            using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
            var raw = reader.ReadToEnd();
            var path = ctx.Request.Url?.AbsolutePath ?? "/";
            var open = path.EndsWith("/.well-known/ssf-configuration", StringComparison.Ordinal) || path == "/jwks";
            if (!open && bearer != null && (ctx.Request.Headers["Authorization"] ?? "") != bearer)
            {
                OrdersPdpSend(ctx, 401, "{\"error\":\"invalid_token\"}");
                return;
            }
            if (path.EndsWith("/.well-known/ssf-configuration", StringComparison.Ordinal))
            {
                var doc = new JsonObject
                {
                    ["issuer"] = Url,
                    ["jwks_uri"] = Url + "/jwks",
                    ["configuration_endpoint"] = Url + "/ssf/stream",
                    ["verification_endpoint"] = Url + "/ssf/verify",
                    ["delivery_methods_supported"] = new JsonArray("urn:ietf:rfc:8936"),
                };
                OrdersPdpSend(ctx, 200, doc.ToJsonString());
                return;
            }
            if (path == "/jwks")
            {
                OrdersPdpSend(ctx, 200, new JsonObject { ["keys"] = new JsonArray(jwk.DeepClone()) }.ToJsonString());
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.HttpMethod == "GET")
            {
                OrdersPdpSend(ctx, 200, "[]");
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.HttpMethod == "POST")
            {
                var body = string.IsNullOrEmpty(raw) ? new JsonObject() : JsonNode.Parse(raw)!.AsObject();
                var method = body["delivery"]?["method"]?.GetValue<string>() ?? "urn:ietf:rfc:8936";
                var events = body["events_requested"]?.DeepClone() ?? new JsonArray();
                var made = new JsonObject
                {
                    ["stream_id"] = "ssf-demo",
                    ["iss"] = Url,
                    ["aud"] = Aud,
                    ["delivery"] = new JsonObject { ["method"] = method, ["endpoint_url"] = Url + "/ssf/poll/ssf-demo" },
                    ["events_requested"] = events,
                    ["events_delivered"] = events.DeepClone(),
                };
                OrdersPdpSend(ctx, 201, made.ToJsonString());
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.HttpMethod == "PATCH")
            {
                var body = string.IsNullOrEmpty(raw) ? new JsonObject() : JsonNode.Parse(raw)!.AsObject();
                body["delivery"] = new JsonObject { ["method"] = "urn:ietf:rfc:8936", ["endpoint_url"] = Url + "/ssf/poll/ssf-demo" };
                if (body["events_requested"] != null) body["events_delivered"] = body["events_requested"]!.DeepClone();
                OrdersPdpSend(ctx, 200, body.ToJsonString());
                return;
            }
            if (path == "/ssf/verify" && ctx.Request.HttpMethod == "POST")
            {
                var state = "";
                if (!string.IsNullOrEmpty(raw))
                    state = JsonNode.Parse(raw)?["state"]?.GetValue<string>() ?? "";
                Enqueue(state);
                ctx.Response.StatusCode = 204;
                ctx.Response.ContentLength64 = 0;
                ctx.Response.Close();
                return;
            }
            if (path.StartsWith("/ssf/poll/", StringComparison.Ordinal))
            {
                OrdersPdpSend(ctx, 200, Poll(raw));
                return;
            }
            OrdersPdpSend(ctx, 404, "{\"error\":\"not_found\"}");
        }
        catch
        {
            try { ctx.Response.Abort(); } catch { }
        }
    }

    void Enqueue(string state)
    {
        var jti = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Sign(new JsonObject
        {
            ["iss"] = Url,
            ["aud"] = Aud,
            ["jti"] = jti,
            ["iat"] = now,
            ["events"] = new JsonObject { [eventUri] = new JsonObject { ["state"] = state } },
        });
        lock (gate)
        {
            queue[jti] = token;
            order.Add(jti);
        }
    }

    string Poll(string raw)
    {
        lock (gate)
        {
            if (!string.IsNullOrEmpty(raw) && JsonNode.Parse(raw)?["ack"] is JsonArray ack)
            {
                foreach (var item in ack)
                {
                    var jti = item?.GetValue<string>();
                    if (jti != null) queue.Remove(jti);
                }
            }
            var sets = new JsonObject();
            foreach (var jti in order)
                if (queue.TryGetValue(jti, out var token)) sets[jti] = token;
            return new JsonObject { ["sets"] = sets, ["moreAvailable"] = false }.ToJsonString();
        }
    }

    string Sign(JsonObject payload)
    {
        var header = new JsonObject { ["alg"] = "RS256", ["kid"] = "k1", ["typ"] = "secevent+jwt" };
        var h = B64(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var p = B64(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        var sig = key.SignData(Encoding.ASCII.GetBytes(h + "." + p), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return h + "." + p + "." + B64(sig);
    }

    static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static string Unsigned(byte[] data)
    {
        var start = 0;
        while (start < data.Length - 1 && data[start] == 0) start++;
        return B64(data[start..]);
    }

    static void OrdersPdpSend(HttpListenerContext ctx, int status, string json)
    {
        var body = Encoding.UTF8.GetBytes(json);
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = "application/json";
        ctx.Response.ContentLength64 = body.Length;
        ctx.Response.OutputStream.Write(body);
        ctx.Response.Close();
    }

    public void Dispose()
    {
        listener.Close();
        key.Dispose();
    }
}

static class FlowPorts
{
    public static string Start(HttpListener listener)
    {
        for (var attempt = 0; attempt < 40; attempt++)
        {
            var tcp = new TcpListener(IPAddress.Loopback, 0);
            tcp.Start();
            var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
            tcp.Stop();
            if (port is 3000 or 8081 or >= 18481 and <= 18495) continue;
            try
            {
                listener.Prefixes.Add("http://127.0.0.1:" + port + "/");
                listener.Start();
                return "http://127.0.0.1:" + port;
            }
            catch (HttpListenerException)
            {
                listener.Prefixes.Clear();
            }
        }
        throw new InvalidOperationException("no loopback port");
    }
}

#endif
