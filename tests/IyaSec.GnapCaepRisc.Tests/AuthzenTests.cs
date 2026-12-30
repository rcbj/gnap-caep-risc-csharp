// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP's tests: built with -p:IyaPep=true (Directory.Build.props).
#if IYA_PEP

using System.Text.Json.Nodes;
using IyaSec.IyaPep;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace IyaSec.Gnap.Tests;

public class AuthzenTests
{
    static readonly string TablePath = Path.Combine(AppContext.BaseDirectory, "authzen_cases.json");

    [Fact]
    public void TheTableDecidesAsExpectedInLocalMode()
    {
        var table = JsonNode.Parse(File.ReadAllText(TablePath)).AsObject();
        var realms = new List<Realm>();
        var clients = new List<GnapClient>();
        var realmOf = new Dictionary<string, Realm>();
        var clientOf = new Dictionary<string, GnapClient>();
        try
        {
            foreach (var pair in table["peps"].AsObject())
            {
                var realm = new Realm(pair.Value.AsObject(), table);
                realms.Add(realm);
                var client = LocalClient(table, pair.Value.AsObject(), realm);
                clients.Add(client);
                WaitReady(client, pair.Key);
                realmOf[pair.Key] = realm;
                clientOf[pair.Key] = client;
            }
            var failures = new List<string>();
            var ids = new HashSet<string>();
            foreach (var item in table["cases"].AsArray())
            {
                var one = item.AsObject();
                var caseId = one["id"].GetValue<string>();
                Assert.DoesNotContain(caseId, ids);
                ids.Add(caseId);
                var group = one["pep"] is JsonValue named ? named.GetValue<string>() : "main";
                var realm = realmOf[group];
                Assert.True(clientOf.TryGetValue(group, out var client), caseId + ": no pep " + group);
                int asked;
                lock (realm.Gate) asked = realm.Seen.Count;
                var decision = Ask(client, realm, table, one);
                var mismatch = Mismatch(caseId, one, decision, AnswerOf(decision));
                if (mismatch != null) failures.Add(mismatch);
                if (one["grant"] is JsonValue grantKind && grantKind.GetValue<string>() != "live")
                {
                    bool evaluated;
                    lock (realm.Gate) evaluated = realm.Seen.Skip(asked).Any(seen => seen.EndsWith("/xacml/pip", StringComparison.Ordinal));
                    Assert.False(evaluated, caseId + ": an ended grant was decided anyway");
                }
            }
            foreach (var client in clients)
                WaitNoProblem(client);
            Assert.True(failures.Count == 0, failures.Count + " of " + table["cases"].AsArray().Count + " cases:\n" + string.Join("\n", failures));
        }
        finally
        {
            foreach (var client in clients)
                try { client.Pep?.Stop(); } catch { }
            foreach (var realm in realms) realm.Stop();
        }
    }

    [Fact]
    public void TheTableCoversEachKindOfCase()
    {
        var table = JsonNode.Parse(File.ReadAllText(TablePath)).AsObject();
        var cases = table["cases"].AsArray();
        var decisions = new HashSet<string>();
        foreach (var item in cases)
        {
            var decision = item["expect"]?["decision"]?.GetValue<string>();
            if (decision != null) decisions.Add(decision);
        }
        Assert.Equal(new[] { "Deny", "Permit", "Unavailable" }.OrderBy(item => item), decisions.OrderBy(item => item));
        var types = new HashSet<string>();
        foreach (var row in table["catalogue"].AsArray())
            if (row["dataType"]?.GetValue<string>() is string type) types.Add(type);
        foreach (var wanted in new[] { "integer", "double", "boolean", "dateTime" })
            Assert.Contains(wanted, types);
        Assert.Contains(table["catalogue"].AsArray(), row => row["multiplicity"]?.GetValue<string>() == "bag");
        Assert.Contains(table["catalogue"].AsArray(), row => (row["property"]?.GetValue<string>() ?? "").Contains('.'));
        foreach (var grant in new[] { "live", "no-subject", "expired", "revoked" })
            Assert.Contains(cases, one => one["grant"]?.GetValue<string>() == grant);
        Assert.Contains(cases, one => one["expect"]?["obligations"] is JsonArray);
        Assert.Contains(table["peps"].AsObject(), pair =>
            pair.Value["policies"] is JsonArray policies && policies.Any(policy => policy["references"] is JsonArray));
    }

    static GnapClient LocalClient(JsonObject table, JsonObject group, Realm realm)
    {
        var directory = Directory.CreateTempSubdirectory("gnap-authzen-");
        var clientKey = TestCrypto.SelfSigned("app", null, null);
        var pepKey = TestCrypto.SelfSigned("pep", null, null);
        var keyFile = Path.Combine(directory.FullName, "pep-key.pem");
        File.WriteAllText(keyFile, pepKey.KeyPem);
        var obligations = new JsonArray();
        if (table["supportedObligations"] is JsonArray listed)
            foreach (var item in listed)
                if (item?.GetValue<string>() is string text) obligations.Add(text);
        return new GnapClient(GnapClient.Resolve(new JsonObject
        {
            ["grantEndpoint"] = realm.RealmUrl + "/gnap",
            ["application"] = "gnap-caep-risc-csharp-demo",
            ["privateKey"] = clientKey.KeyPem,
            ["keyProof"] = "httpsig",
            ["allowInsecure"] = true,
            ["pep"] = new JsonObject
            {
                ["name"] = "pep-authzen-offline",
                ["mode"] = "local",
                ["application"] = group["application"]?.GetValue<string>() ?? "",
                ["supportedObligations"] = obligations,
                ["signals"] = false,
                ["pollIntervalMs"] = 2000,
                // The PEP's smallest interval: WaitNoProblem waits for a heartbeat
                // that succeeded, and one that did not is retried well within its wait.
                ["heartbeatIntervalMs"] = 1000,
                ["assertionKey"] = keyFile
            }
        }, directory.FullName));
    }

    static void WaitReady(GnapClient client, string what)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (true)
        {
            var view = EmbeddedPep.StatusView(client.Pep);
            var mode = view["mode"] as string;
            var error = view["lastError"] as string ?? "";
            var policy = mode == "central" || view["holdsPolicy"] is true;
            if (view["registered"] is true && policy && !error.Contains("pull", StringComparison.Ordinal)) return;
            Assert.True(DateTime.UtcNow < deadline, what + ": the PEP did not get ready: registered " + view["registered"] + ", holdsPolicy " + view["holdsPolicy"] + ", lastError " + error);
            Thread.Sleep(200);
        }
    }

    // No problem is left once the cases have run: a heartbeat has SUCCEEDED and
    // lastError is empty after it. A heartbeat or a pull that failed on a loaded
    // runner is retried at its next interval and clears when one succeeds; a
    // problem the cases caused (a decision that failed) is never cleared, and
    // fails here.
    static void WaitNoProblem(GnapClient client)
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (true)
        {
            var view = EmbeddedPep.StatusView(client.Pep);
            var error = view["lastError"] as string ?? "";
            var beats = view["heartbeats"] is long count ? count : 0;
            if (beats >= 1 && error.Length == 0) return;
            Assert.True(DateTime.UtcNow < deadline, "the PEP was left with a problem: heartbeats " + beats + ", lastError " + error);
            Thread.Sleep(100);
        }
    }

    static Decision Ask(GnapClient client, Realm realm, JsonObject table, JsonObject one)
    {
        var person = PersonOf(table, one);
        var access = AccessOf(one);
        if (one["grant"] is not JsonValue kindNode) return client.Decide(person, access);
        var kind = kindNode.GetValue<string>();
        var grant = new Grant
        {
            AccessToken = "unused",
            Subject = person,
            ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 600000,
            GrantId = one["id"].GetValue<string>()
        };
        if (kind == "live") { }
        else if (kind == "no-subject") grant.Subject = null;
        else if (kind == "expired") grant.ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 1000;
        else if (kind == "revoked")
        {
            grant.Continuation = new Continuation { Uri = realm.RealmUrl + "/gnap/continue/" + one["id"].GetValue<string>(), AccessToken = "ct" };
            client.Revoke(grant);
        }
        else throw new Exception("the table names an unknown grant kind " + kind);
        return client.DecideGrant(grant, access);
    }

    static Person PersonOf(JsonObject table, JsonObject one)
    {
        var who = table["people"][one["person"].GetValue<string>()].AsObject();
        var claims = new JsonObject();
        if (who["claims"] is JsonObject baseClaims)
            foreach (var pair in baseClaims) claims[pair.Key] = pair.Value?.DeepClone();
        if (one["claims"] is JsonObject extra)
            foreach (var pair in extra) claims[pair.Key] = pair.Value?.DeepClone();
        if (one["dropClaims"] is JsonArray dropped)
            foreach (var name in dropped) claims.Remove(name.GetValue<string>());
        return new Person
        {
            Sub = who["sub"].GetValue<string>(),
            Claims = claims,
            AssertionVerified = true,
            Iss = "https://sts.example",
            Uid = who["uid"]?.GetValue<string>(),
            PreferredUsername = who["preferred_username"]?.GetValue<string>()
        };
    }

    static Access AccessOf(JsonObject one)
    {
        var raw = one["access"].AsObject();
        var resource = raw["resource"] as JsonObject ?? new JsonObject();
        return EmbeddedPep.MakeAccess(
            raw["action"]?.GetValue<string>() ?? "",
            resource["type"]?.GetValue<string>() ?? "",
            resource["id"]?.GetValue<string>() ?? "",
            raw["actionProperties"] as JsonObject,
            resource["properties"] as JsonObject,
            raw["context"] as JsonObject);
    }

    static JsonObject AnswerOf(Decision decision)
    {
        var name = decision.Kind.ToString();
        var answer = new JsonObject { ["decision"] = name };
        if (name != "Permit") return answer;
        if (decision.Obligations.Count > 0)
        {
            var obligations = new JsonArray();
            foreach (var item in decision.Obligations)
                obligations.Add(new JsonObject
                {
                    ["type"] = item.Kind ?? "",
                    ["properties"] = JsonNode.Parse(item.Properties.Dump()) ?? new JsonObject()
                });
            answer["obligations"] = obligations;
        }
        if (decision.Advice.Count > 0)
        {
            var advice = new JsonArray();
            foreach (var item in decision.Advice) advice.Add(item.Id);
            answer["advice"] = advice;
        }
        return answer;
    }

    static string Mismatch(string caseId, JsonObject one, Decision decision, JsonObject got)
    {
        var expect = one["expect"].AsObject();
        string name = null;
        JsonNode defect = null;
        if (one.ContainsKey("localDefect") && one["localDefect"] != null)
        {
            name = "localDefect";
            defect = one["localDefect"];
        }
        else if (one.ContainsKey("knownLocalDefect") && one["knownLocalDefect"] != null)
        {
            name = "knownLocalDefect";
            defect = one["knownLocalDefect"];
        }
        if (defect is JsonValue text && text.TryGetValue<string>(out _))
        {
            if (Same(got, expect)) return caseId + ": local now answers as expected; remove " + name;
            return null;
        }
        JsonNode want = expect;
        if (defect is JsonObject obj) want = obj["local"];
        if (Same(got, want)) return null;
        var why = decision.Kind == DecisionKind.Permit ? "" : decision.Why;
        return caseId + ": local " + got.ToJsonString() + " (" + why + "), expected " + (want?.ToJsonString() ?? "null");
    }

    static bool Same(JsonNode left, JsonNode right)
    {
        if (left == null && right == null) return true;
        if (left == null || right == null) return false;
        if (left is JsonValue a && right is JsonValue b)
        {
            if (a.TryGetValue<bool>(out var ba) && b.TryGetValue<bool>(out var bb)) return ba == bb;
            if (TryNumber(a, out var na) && TryNumber(b, out var nb)) return na == nb;
            return a.ToJsonString() == b.ToJsonString();
        }
        if (left is JsonArray aa && right is JsonArray rightArray)
        {
            if (aa.Count != rightArray.Count) return false;
            for (var i = 0; i < aa.Count; i++) if (!Same(aa[i], rightArray[i])) return false;
            return true;
        }
        if (left is JsonObject oa && right is JsonObject ob)
        {
            if (oa.Count != ob.Count) return false;
            foreach (var pair in oa)
                if (!ob.ContainsKey(pair.Key) || !Same(pair.Value, ob[pair.Key])) return false;
            return true;
        }
        return false;
    }

    static bool TryNumber(JsonValue value, out double number)
    {
        if (value.TryGetValue<double>(out number)) return true;
        if (value.TryGetValue<long>(out var whole)) { number = whole; return true; }
        number = 0;
        return false;
    }

    sealed class Realm
    {
        public readonly object Gate = new();
        public readonly List<string> Seen = new();
        public string RealmUrl;
        readonly Dictionary<string, Dictionary<string, string>> directory = new();
        readonly byte[] policies;
        readonly byte[] catalogue;
        WebApplication app;

        public Realm(JsonObject group, JsonObject table)
        {
            if (table["directory"] is JsonObject rows)
            {
                foreach (var person in rows)
                {
                    var values = new Dictionary<string, string>();
                    if (person.Value is JsonObject attrs)
                        foreach (var attr in attrs)
                            if (attr.Value?.GetValue<string>() is string text) values[attr.Key] = text;
                    directory[person.Key] = values;
                }
            }
            var policyDoc = new JsonObject
            {
                ["syncToken"] = "p1",
                ["root"] = "",
                ["policies"] = new JsonArray(),
                ["withheld"] = new JsonArray(),
                ["note"] = ""
            };
            foreach (var item in group["policies"]?.AsArray() ?? new JsonArray())
            {
                var policy = item.AsObject();
                var document = TextLines(policy["xacml"]);
                if (document == "") throw new Exception("a policy of " + group["application"] + " has no xacml in the table");
                var (policyId, kind) = Described(document);
                policyDoc["policies"].AsArray().Add(new JsonObject
                {
                    ["name"] = policy["name"]?.GetValue<string>() ?? "own",
                    ["policyId"] = policyId,
                    ["kind"] = kind,
                    ["version"] = "1.0",
                    ["isRoot"] = policy["root"] is JsonValue root && root.TryGetValue<bool>(out var isRoot) && isRoot,
                    ["description"] = "",
                    ["document"] = document
                });
            }
            var catalogueDoc = new JsonObject
            {
                ["syncToken"] = "c1",
                ["realm"] = "az",
                ["rows"] = table["catalogue"]?.DeepClone(),
                ["settings"] = new JsonObject { ["obligationsProfile"] = table["obligationsProfile"]?.DeepClone() },
                ["fgaApplications"] = group["fga"] is JsonValue fga && fga.TryGetValue<bool>(out var on) && on
                    ? new JsonArray(group["application"]?.GetValue<string>() ?? "")
                    : new JsonArray()
            };
            policies = System.Text.Encoding.UTF8.GetBytes(policyDoc.ToJsonString());
            catalogue = System.Text.Encoding.UTF8.GetBytes(catalogueDoc.ToJsonString());
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            app = builder.Build();
            app.Run(Handle);
            app.StartAsync().GetAwaiter().GetResult();
            var feature = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>();
            var baseUrl = feature.Addresses.First(item => item.StartsWith("http://")).TrimEnd('/');
            RealmUrl = baseUrl + "/realm/az";
        }

        public void Stop() => app.StopAsync().GetAwaiter().GetResult();

        async Task Handle(HttpContext ctx)
        {
            var request = await new StreamReader(ctx.Request.Body).ReadToEndAsync();
            var path = (ctx.Request.Path.Value ?? "/").Split('?')[0];
            const string prefix = "/realm/az";
            if (path.StartsWith(prefix, StringComparison.Ordinal)) path = path[prefix.Length..];
            if (path == "") path = "/";
            lock (Gate) Seen.Add(ctx.Request.Method + " " + path);
            if (path.StartsWith("/gnap/continue/", StringComparison.Ordinal) && ctx.Request.Method == "DELETE")
            {
                ctx.Response.StatusCode = 204;
                return;
            }
            if (path == "/oauth2/token")
            {
                await Bytes(ctx, 200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}", "application/json");
                return;
            }
            if (path == "/xacml/pep/register")
            {
                await Bytes(ctx, 201, "{\"registered\":true,\"identity\":\"uid=pep-az,ou=users,dc=example,dc=com\"}", "application/json");
                return;
            }
            if (path == "/xacml/pep/heartbeat")
            {
                await Bytes(ctx, 200, "{\"acknowledged\":true,\"current\":true}", "application/json");
                return;
            }
            if (path == "/xacml/pep/authzen-catalogue")
            {
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.Body.WriteAsync(catalogue);
                return;
            }
            if (path == "/xacml/pep/policies")
            {
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.Body.WriteAsync(policies);
                return;
            }
            if (path == "/admin-api/pep-audit")
            {
                await Bytes(ctx, 200, "{\"acknowledged\":0}", "application/json");
                return;
            }
            if (path == "/xacml/pip")
            {
                await Bytes(ctx, 200, Pip(request), "application/xml");
                return;
            }
            if (path == "/access/v1/evaluation")
            {
                await Bytes(ctx, 500, "{\"error\":\"this stub decides nothing\"}", "application/json");
                return;
            }
            await Bytes(ctx, 404, "{\"error\":\"not_found\"}", "application/json");
        }

        string Pip(string query)
        {
            var subject = "";
            var marker = query.IndexOf("subject:subject-id\"", StringComparison.Ordinal);
            if (marker >= 0)
            {
                var value = query.IndexOf("<AttributeValue", marker, StringComparison.Ordinal);
                if (value >= 0)
                {
                    var open = query.IndexOf('>', value);
                    var close = open < 0 ? -1 : query.IndexOf('<', open + 1);
                    if (open >= 0 && close > open) subject = query[(open + 1)..close];
                }
            }
            var attributes = new System.Text.StringBuilder();
            if (directory.TryGetValue(subject, out var row))
            {
                foreach (var pair in row)
                    attributes.Append("<Attribute AttributeId=\"").Append(XmlEscape(pair.Key)).Append("\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">")
                        .Append(XmlEscape(pair.Value)).Append("</AttributeValue></Attribute>");
            }
            return "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\">"
                + attributes + "</Attributes></PIPResponse>";
        }

        static string XmlEscape(string text) => text.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");

        static async Task Bytes(HttpContext ctx, int status, string body, string type)
        {
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = type;
            await ctx.Response.WriteAsync(body);
        }

        static string TextLines(JsonNode node)
        {
            if (node is not JsonArray lines) return "";
            return string.Join("\n", lines.Select(line => line?.GetValue<string>()).Where(line => line != null));
        }

        static (string Id, string Kind) Described(string document)
        {
            var start = document.IndexOf("<Policy", StringComparison.Ordinal);
            if (start < 0) throw new Exception("a Policy or PolicySet element");
            var kind = document.AsSpan(start).StartsWith("<PolicySet") ? "PolicySet" : "Policy";
            var marker = kind + "Id=\"";
            var at = document.IndexOf(marker, start, StringComparison.Ordinal);
            if (at < 0) throw new Exception("a policy document has no " + marker);
            at += marker.Length;
            var end = document.IndexOf('"', at);
            if (end < 0) throw new Exception("a policy document has no " + marker);
            return (document[at..end], kind);
        }
    }
}
#endif
