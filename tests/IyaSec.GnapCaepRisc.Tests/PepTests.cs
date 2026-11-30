// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP's tests: built with -p:IyaPep=true (Directory.Build.props).
#if IYA_PEP

using System.Security.Cryptography;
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

public class PepTests
{
    const string SameKey = "pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own";
    const string ReadOnly = "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/><Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf><Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match></AllOf></AnyOf></Target></Rule></Policy>";

    static readonly RSA Private = RSA.Create(2048);
    static readonly JsonObject Jwk = TestCrypto.RsaJwk(Private, "k1");

    [Fact]
    public void ThePdpUrlIsTheGrantEndpointsRealm()
    {
        Assert.Equal("https://sts.example/realm/acme", EmbeddedPep.DefaultPdpUrl("https://sts.example/realm/acme/gnap"));
        Assert.Equal("https://sts.example/realm/acme", EmbeddedPep.DefaultPdpUrl("https://sts.example/realm/acme/as/gnap"));
        Assert.Equal("https://sts.example", EmbeddedPep.DefaultPdpUrl("https://sts.example/gnap"));
        Assert.Equal("https://sts.example:8443/realm/acme", EmbeddedPep.DefaultPdpUrl("https://sts.example:8443/realm/acme/gnap/"));
        Assert.Equal("http://127.0.0.1:9/realm/r", EmbeddedPep.DefaultPdpUrl("http://127.0.0.1:9/realm/r/gnap"));
        Assert.Equal("", EmbeddedPep.DefaultPdpUrl("not a url"));
        Assert.NotEqual("https://idp.example", EmbeddedPep.DefaultPdpUrl("https://idp.example/realm/acme/gnap"));
    }

    [Fact]
    public void SubjectIdPrefersAccountThenUsernameThenPreferredThenSub()
    {
        Assert.Equal("ada", EmbeddedPep.SubjectId(PersonOf("pairwise", "ada", "Ada", new JsonObject { ["username"] = "from-token" })));
        Assert.Equal("from-token", EmbeddedPep.SubjectId(PersonOf("pairwise", null, "Ada", new JsonObject { ["username"] = "from-token" })));
        Assert.Equal("Ada", EmbeddedPep.SubjectId(PersonOf("pairwise", "", "Ada", new JsonObject { ["username"] = "" })));
        Assert.Equal("Ada", EmbeddedPep.SubjectId(PersonOf("pairwise", null, "Ada", new JsonObject())));
        Assert.Equal("pairwise", EmbeddedPep.SubjectId(PersonOf("pairwise", null, "", new JsonObject())));
        Assert.Equal("", EmbeddedPep.SubjectId(PersonOf("", null, null, new JsonObject())));
        var withAcr = PersonOf("sub", "ada", null, new JsonObject { ["acr"] = "urn:example:loa2", ["username"] = "from-token" });
        Assert.Equal("ada", EmbeddedPep.SubjectId(withAcr));
    }

    [Fact]
    public void TheAssertionKeyMustNotBeTheClientKey()
    {
        var directory = Directory.CreateTempSubdirectory("gnap-pep-");
        try
        {
            var client = TestCrypto.SelfSigned("app", null, null);
            var other = TestCrypto.SelfSigned("pep", null, null);
            var same = Path.Combine(directory.FullName, "same.pem");
            var different = Path.Combine(directory.FullName, "pep.pem");
            File.WriteAllText(same, client.KeyPem);
            File.WriteAllText(different, other.KeyPem);
            var err = Assert.Throws<GnapException>(() => GnapClient.Resolve(Section(client.KeyPem, same, "central"), directory.FullName));
            Assert.Equal("config", err.Code);
            Assert.Equal(SameKey, err.Message);
            var resolved = GnapClient.Resolve(Section(client.KeyPem, different, "central"), directory.FullName);
            Assert.NotNull(resolved.Pep);
            Assert.False(EmbeddedPep.WantsEvents(resolved.Pep));
            resolved.Pep.Stop();
            var cached = GnapClient.Resolve(Section(client.KeyPem, different, "central", new JsonObject { ["permitCacheMs"] = 1000 }), directory.FullName);
            Assert.True(EmbeddedPep.WantsEvents(cached.Pep));
            cached.Pep.Stop();
            var local = GnapClient.Resolve(Section(client.KeyPem, different, null), directory.FullName);
            Assert.True(EmbeddedPep.WantsEvents(local.Pep));
            Assert.Equal("local", EmbeddedPep.StatusView(local.Pep)["mode"]);
            var subject = EmbeddedPep.SubjectFor(PersonOf("sub", "ada", null, new JsonObject { ["acr"] = "urn:example:loa2", ["username"] = "from-token" }));
            Assert.NotNull(subject);
            local.Pep.Stop();
        }
        finally
        {
            directory.Delete(true);
        }
    }

    [Fact]
    public void DecideGrantDeniesAnEndedGrantWithoutAsking()
    {
        var clientKey = TestCrypto.SelfSigned("app", null, null);
        var resolved = GnapClient.Resolve(new JsonObject
        {
            ["grantEndpoint"] = "https://idp.example/gnap",
            ["application"] = "app",
            ["privateKey"] = clientKey.KeyPem,
            ["keyProof"] = "httpsig"
        }, ".");
        var client = new GnapClient(resolved);
        var access = EmbeddedPep.MakeAccess("read", "order", "42");
        var person = PersonOf("sub", "ada", null, new JsonObject { ["acr"] = "1" });
        var open = GrantOf(person, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 120000, null);
        var none = client.DecideGrant(open, access);
        Assert.Equal(403, none.HttpStatus);
        Assert.Equal("no pep section is configured", none.Why);
        Assert.Equal(403, client.DecideGrant(GrantOf(null, open.ExpiresAt, null), access).HttpStatus);
        Assert.Equal("the grant names no subject", client.DecideGrant(GrantOf(null, open.ExpiresAt, null), access).Why);
        Assert.Equal("the grant's access token has expired", client.DecideGrant(GrantOf(person, 1, null), access).Why);
        var revoked = GrantOf(person, open.ExpiresAt, new Continuation { Uri = "https://idp.example/continue/1", AccessToken = "token" });
        client.RememberRevoked(revoked.Continuation.Uri);
        Assert.Equal("the grant was revoked", client.DecideGrant(revoked, access).Why);
        Assert.Equal(403, client.DecideGrant(revoked, access).HttpStatus);
        for (var index = 0; index < 10000; index++) client.RememberRevoked("https://idp.example/continue/" + index);
        client.RememberRevoked("https://idp.example/continue/last");
        var oldest = GrantOf(person, open.ExpiresAt, new Continuation { Uri = "https://idp.example/continue/0", AccessToken = "token" });
        var newest = GrantOf(person, open.ExpiresAt, new Continuation { Uri = "https://idp.example/continue/last", AccessToken = "token" });
        Assert.Equal("no pep section is configured", client.DecideGrant(oldest, access).Why);
        Assert.Equal("the grant was revoked", client.DecideGrant(newest, access).Why);
    }

    [Fact]
    public void LocalModeFailsClosedThenDecidesInProcess()
    {
        var policiesUp = false;
        var evaluations = 0;
        var policyPulls = 0;
        var gate = new object();
        var catalogue = new JsonObject
        {
            ["syncToken"] = "c1",
            ["rows"] = new JsonArray(new JsonObject { ["object"] = "subject", ["property"] = "acr", ["attributeId"] = "urn:example:acr" }),
            ["settings"] = new JsonObject { ["obligationsProfile"] = false }
        }.ToJsonString();
        var policies = new JsonObject
        {
            ["syncToken"] = "p1",
            ["policies"] = new JsonArray(new JsonObject
            {
                ["policyId"] = "orders", ["kind"] = "Policy", ["version"] = "1.0", ["isRoot"] = true, ["document"] = ReadOnly
            })
        }.ToJsonString();
        var stub = Loopback.Start(async ctx =>
        {
            var path = (ctx.Request.Path.Value ?? "/").Split('?')[0];
            var method = ctx.Request.Method;
            var authorization = ctx.Request.Headers.Authorization.ToString();
            if (method == "POST" && path == "/oauth2/token")
            {
                await Json(ctx, 200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
                return;
            }
            if (!authorization.StartsWith("DPoP ", StringComparison.Ordinal))
            {
                await Json(ctx, 401, "{\"error\":\"invalid_token\"}");
                return;
            }
            if (method == "POST" && path == "/xacml/pep/register")
            {
                await Json(ctx, 201, "{\"registered\":true}");
                return;
            }
            if (method == "POST" && path == "/xacml/pep/heartbeat")
            {
                await Json(ctx, 200, "{\"acknowledged\":true,\"current\":true}");
                return;
            }
            if (method == "GET" && path == "/xacml/pep/authzen-catalogue")
            {
                await Json(ctx, 200, catalogue);
                return;
            }
            if (path == "/xacml/pep/policies")
            {
                lock (gate) policyPulls++;
                bool up;
                lock (gate) up = policiesUp;
                if (method != "GET" || !up)
                {
                    await Json(ctx, 503, "{\"error\":\"server_error\",\"error_description\":\"not now\"}");
                    return;
                }
                await Json(ctx, 200, policies);
                return;
            }
            if (method == "POST" && path == "/admin-api/pep-audit")
            {
                await Json(ctx, 200, "{\"acknowledged\":0}");
                return;
            }
            if (method == "POST" && path == "/access/v1/evaluation")
            {
                lock (gate) evaluations++;
                await Json(ctx, 200, "{\"decision\":true}");
                return;
            }
            await Json(ctx, 404, "{\"error\":\"not_found\"}");
        });
        GnapClient client = null;
        var directory = Directory.CreateTempSubdirectory("gnap-pep-");
        try
        {
            var clientKey = TestCrypto.SelfSigned("app", null, null);
            var pepKey = TestCrypto.SelfSigned("pep", null, null);
            var key = Path.Combine(directory.FullName, "pep-key.pem");
            File.WriteAllText(key, pepKey.KeyPem);
            client = new GnapClient(GnapClient.Resolve(new JsonObject
            {
                ["grantEndpoint"] = "https://idp.example/gnap",
                ["application"] = "app",
                ["privateKey"] = clientKey.KeyPem,
                ["keyProof"] = "httpsig",
                ["pep"] = new JsonObject
                {
                    ["name"] = "pep-test", ["mode"] = "local", ["assertionKey"] = key,
                    ["pdpUrl"] = stub.Base, ["pollIntervalMs"] = 1000, ["signals"] = false
                }
            }, directory.FullName));
            var who = PersonOf("0b6e-pairwise", "alice", "alice.token", new JsonObject
            {
                ["acr"] = "urn:example:mfa",
                ["amr"] = new JsonArray("pwd", "otp"),
                ["auth_time"] = 1700000000
            });
            var closed = client.Decide(who, EmbeddedPep.MakeAccess("read", "order", "42"));
            Assert.Equal(DecisionKind.Unavailable, closed.Kind);
            Assert.Equal(403, closed.HttpStatus);
            lock (gate) policiesUp = true;
            var deadline = DateTime.UtcNow.AddSeconds(12);
            var held = false;
            while (DateTime.UtcNow < deadline)
            {
                if (EmbeddedPep.StatusView(client.Pep)["holdsPolicy"] is true)
                {
                    held = true;
                    break;
                }
                Thread.Sleep(100);
            }
            Assert.True(held, "the poll did not pull a policy: " + EmbeddedPep.StatusView(client.Pep)["lastError"]);
            var read = client.Decide(who, EmbeddedPep.MakeAccess("read", "order", "42"));
            Assert.True(read.IsPermit);
            Assert.Equal(200, read.HttpStatus);
            var denied = client.Decide(who, EmbeddedPep.MakeAccess("write", "order", "42"));
            Assert.Equal(DecisionKind.Deny, denied.Kind);
            Assert.Equal(403, denied.HttpStatus);
            lock (gate)
            {
                Assert.Equal(0, evaluations);
                Assert.True(policyPulls >= 2);
            }
        }
        finally
        {
            try { client?.Pep?.Stop(); } catch { }
            stub.Stop();
            directory.Delete(true);
        }
    }

    [Fact]
    public void TheReceiverAsksForThePolicyEventAndNamesTheApplication()
    {
        var state = Tx.Start(Jwk);
        var pep = new FakePep("demo-app");
        var receiver = ReceiverOf(state, pep);
        receiver.Track(new TrackedSession { LocalId = "local-1", Person = "urn:uuid:ada", Email = "ada@example.com", IdpSession = "sid-1" });
        try
        {
            receiver.Start();
            var created = state.Streams[^1];
            Assert.Contains(EmbeddedPep.PoliciesChangedEvent, StringList(created["events_requested"]));
            Assert.NotEmpty(state.Adds);
            var first = state.Adds[0]["subject"].AsObject();
            Assert.Equal("opaque", first["format"].GetValue<string>());
            Assert.Equal("demo-app", first["id"].GetValue<string>());
            Assert.True(state.Adds[0]["verified"].GetValue<bool>());
            Assert.Contains(state.Adds.Skip(1), item =>
            {
                var subject = item["subject"].AsObject();
                return subject["format"].GetValue<string>() == "iss_sub"
                    && subject["iss"].GetValue<string>() == state.Base
                    && subject["sub"].GetValue<string>() == "urn:uuid:ada";
            });
            Assert.Equal("requested", pep.Streams[0].AsString());
            var jti = Guid.NewGuid().ToString();
            state.Deliver(jti, TestCrypto.SignJws(
                new JsonObject { ["alg"] = "RS256", ["kid"] = "k1", ["typ"] = "secevent+jwt" },
                new JsonObject
                {
                    ["iss"] = state.Base, ["aud"] = "my-app", ["jti"] = jti, ["iat"] = 1,
                    ["events"] = new JsonObject { [EmbeddedPep.PoliciesChangedEvent] = new JsonObject { ["sync"] = "p2" } }
                }, Private));
            receiver.PollOnce();
            Assert.Single(pep.Events);
            Assert.Equal("p2", pep.Events[0]["sync"].GetValue<string>());
            receiver.Untrack("local-1");
            Assert.Contains(state.Removes, item => item["subject"].AsObject()["format"].GetValue<string>() == "iss_sub");
            Assert.DoesNotContain(state.Removes, item => item["subject"].AsObject()["format"].GetValue<string>() == "opaque");
        }
        finally
        {
            receiver.Stop();
            state.Stop();
        }
    }

    [Fact]
    public void AReusedStreamGetsThePolicyEventAdded()
    {
        var state = Tx.Start(Jwk);
        state.Streams.Add(new JsonObject
        {
            ["stream_id"] = "old",
            ["iss"] = state.Base,
            ["aud"] = "my-app",
            ["delivery"] = new JsonObject { ["method"] = "urn:ietf:rfc:8936", ["endpoint_url"] = state.Base + "/ssf/poll/old" },
            ["events_requested"] = new JsonArray("https://schemas.openid.net/secevent/caep/event-type/session-revoked"),
            ["events_delivered"] = new JsonArray("https://schemas.openid.net/secevent/caep/event-type/session-revoked")
        });
        var pep = new FakePep();
        var receiver = ReceiverOf(state, pep);
        try
        {
            receiver.Start();
            Assert.NotEmpty(state.Patches);
            Assert.Contains(EmbeddedPep.PoliciesChangedEvent, StringList(state.Patches[0]["events_requested"]));
            Assert.Equal(0, state.Created);
        }
        finally
        {
            receiver.Stop();
            state.Stop();
        }
    }

    [Fact]
    public void ThePepsStreamStateFollowsThePolls()
    {
        var state = Tx.Start(Jwk);
        state.Fail = 1;
        var pep = new FakePep();
        var receiver = ReceiverOf(state, pep);
        try
        {
            receiver.Start();
            var names = pep.Streams.Select(item => item.AsString()).ToList();
            Assert.Contains("requested", names);
            Assert.Equal("down", names[^1]);
            receiver.PollOnce();
            Assert.Equal("requested", pep.Streams[^1].AsString());
            receiver.Stop();
            Assert.Equal("down", pep.Streams[^1].AsString());
        }
        finally
        {
            state.Stop();
        }
    }

    [Fact]
    public void CentralWithoutACacheDoesNotAskForThePolicyEvent()
    {
        var state = Tx.Start(Jwk);
        var pep = new FakePep(mode: "central", permitCacheMs: 0);
        var receiver = ReceiverOf(state, pep);
        try
        {
            receiver.Start();
            Assert.DoesNotContain(EmbeddedPep.PoliciesChangedEvent, StringList(state.Streams[^1]["events_requested"]));
            Assert.Empty(state.Adds);
            Assert.Empty(pep.Streams);
        }
        finally
        {
            receiver.Stop();
            state.Stop();
        }
    }

    [Fact]
    public void ARefusedAddIsReportedOnceAndFailsNothing()
    {
        var state = Tx.Start(Jwk);
        state.SubjectStatus = 403;
        var log = new ListLog();
        var receiver = new SignalsReceiver(state.Base, (_, _) => { }, new ReceiverOpt { PollIntervalMs = 60000, Log = log, Description = "pep test" });
        try
        {
            receiver.Start();
            receiver.Track(new TrackedSession { LocalId = "g1", Person = "carol" });
            Assert.Equal(new[] { "carol" }, state.AddedSubs.ToArray());
            var lines = log.Warnings.Where(line => line.Contains("Add Subject", StringComparison.Ordinal)).ToList();
            Assert.Single(lines);
            Assert.Contains("Add Subject (iss_sub)", lines[0]);
            Assert.Contains("answered 403", lines[0]);
            Assert.DoesNotContain("carol", lines[0]);
            receiver.Untrack("g1");
            Assert.Single(state.AddedSubs);
            Assert.Empty(state.Removes);
            state.SubjectStatus = 503;
            receiver.Track(new TrackedSession { LocalId = "g2", Person = "dave" });
            lines = log.Warnings.Where(line => line.Contains("Add Subject", StringComparison.Ordinal)).ToList();
            Assert.Equal(2, lines.Count);
            Assert.DoesNotContain("dave", lines[1]);
        }
        finally
        {
            receiver.Stop();
            state.Stop();
        }
    }

    /// <summary>As Rust's subject_for: acr and amr from the person when the claims lack them.</summary>
    [Fact]
    public void TheSubjectCarriesAcrAndAmrFromThePerson()
    {
        var bare = new Person
        {
            Sub = "sub", Uid = "ada", Claims = new JsonObject { ["username"] = "ada" },
            Acr = "urn:example:mfa", Amr = new List<string> { "pwd", "otp" }
        };
        var subject = EmbeddedPep.SubjectFor(bare);
        Assert.Equal("ada", subject.Id);
        Assert.Equal("urn:example:mfa", subject.Properties.Get("acr").Text);
        Assert.Equal("[\"pwd\",\"otp\"]", subject.Properties.Get("amr").Dump());
        // The verified assertion's own claims win over the person's.
        var claimed = new Person
        {
            Sub = "sub", Uid = "ada",
            Claims = new JsonObject { ["acr"] = "urn:example:loa2", ["amr"] = new JsonArray("hwk") },
            Acr = "urn:example:mfa", Amr = new List<string> { "pwd" }
        };
        var kept = EmbeddedPep.SubjectFor(claimed);
        Assert.Equal("urn:example:loa2", kept.Properties.Get("acr").Text);
        Assert.Equal("[\"hwk\"]", kept.Properties.Get("amr").Dump());
        // Neither, and nothing is invented.
        var none = EmbeddedPep.SubjectFor(new Person { Sub = "sub", Claims = new JsonObject() });
        Assert.Null(none.Properties.Get("acr"));
        Assert.Null(none.Properties.Get("amr"));
    }

    /// <summary>The demo's /attribute-protected asks about attribute-protected:attr1, as the Rust demo does.</summary>
    [Fact]
    public async Task TheAttributePageAsksAboutAttr1()
    {
        var resources = new List<string>();
        var gate = new object();
        var stub = Loopback.Start(async ctx =>
        {
            var path = (ctx.Request.Path.Value ?? "/").Split('?')[0];
            var method = ctx.Request.Method;
            if (method == "POST" && path == "/oauth2/token")
            {
                await Json(ctx, 200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
                return;
            }
            if (method == "POST" && path == "/xacml/pep/register")
            {
                await Json(ctx, 201, "{\"registered\":true}");
                return;
            }
            if (method == "POST" && path == "/xacml/pep/heartbeat")
            {
                await Json(ctx, 200, "{\"acknowledged\":true,\"current\":true}");
                return;
            }
            if (method == "GET" && path == "/xacml/pep/authzen-catalogue")
            {
                await Json(ctx, 200, "{\"syncToken\":\"c1\",\"rows\":[],\"settings\":{}}");
                return;
            }
            if (method == "POST" && path == "/access/v1/evaluation")
            {
                using var reader = new StreamReader(ctx.Request.Body);
                var body = JsonNode.Parse(await reader.ReadToEndAsync());
                lock (gate) resources.Add(body?["resource"]?["type"]?.GetValue<string>() + ":" + body?["resource"]?["id"]?.GetValue<string>());
                await Json(ctx, 200, "{\"decision\":true}");
                return;
            }
            await Json(ctx, 404, "{\"error\":\"not_found\"}");
        });
        var directory = Directory.CreateTempSubdirectory("gnap-demo-attr-");
        var before = Environment.GetEnvironmentVariable("GNAP_CONFIG");
        try
        {
            var clientKey = TestCrypto.SelfSigned("app", null, null);
            var pepKey = TestCrypto.SelfSigned("pep", null, null);
            var key = Path.Combine(directory.FullName, "pep-key.pem");
            File.WriteAllText(key, pepKey.KeyPem);
            var config = Path.Combine(directory.FullName, "gnap.json");
            File.WriteAllText(config, new JsonObject
            {
                ["grantEndpoint"] = "https://idp.example/gnap",
                ["application"] = "app",
                ["privateKey"] = clientKey.KeyPem,
                ["keyProof"] = "httpsig",
                ["pep"] = new JsonObject
                {
                    ["name"] = "pep-test", ["mode"] = "central", ["assertionKey"] = key,
                    ["pdpUrl"] = stub.Base, ["signals"] = false
                }
            }.ToJsonString());
            Environment.SetEnvironmentVariable("GNAP_CONFIG", config);
            var demo = new DemoApp("", false, "3000");
            var placing = new DefaultHttpContext();
            placing.Response.Body = new MemoryStream();
            await demo.Place(placing, new Grant { Subject = new Person { Sub = "alice", Uid = "alice", Claims = new JsonObject() } }, "");
            var gsid = placing.Response.Headers.SetCookie.ToString().Split(';')[0];
            var ctx = new DefaultHttpContext();
            ctx.Response.Body = new MemoryStream();
            ctx.Request.Headers.Cookie = gsid;
            await demo.Guard(ctx, demo.AttributeProtected);
            var html = System.Text.Encoding.UTF8.GetString(((MemoryStream)ctx.Response.Body).ToArray());
            lock (gate) Assert.True(resources.SequenceEqual(new[] { "attribute-protected:attr1" }), "asked about [" + string.Join(", ", resources) + "]: " + html);
            Assert.Equal(200, ctx.Response.StatusCode);
            Assert.Equal("attr1", DemoApp.AttributeResourceId);
        }
        finally
        {
            Environment.SetEnvironmentVariable("GNAP_CONFIG", before);
            stub.Stop();
            try { directory.Delete(true); } catch { }
        }
    }

    static Person PersonOf(string sub, string uid, string preferred, JsonObject claims) => new()
    {
        Sub = sub,
        Claims = claims,
        AssertionVerified = true,
        Iss = "https://idp.example",
        Uid = uid,
        PreferredUsername = preferred
    };

    static JsonObject Section(string privateKey, string assertionKey, string mode, JsonObject extra = null)
    {
        var pep = new JsonObject
        {
            ["name"] = "pep-test",
            ["assertionKey"] = assertionKey,
            ["pdpUrl"] = "https://sts.example"
        };
        if (mode != null) pep["mode"] = mode;
        if (extra != null) foreach (var pair in extra) pep[pair.Key] = pair.Value?.DeepClone();
        return new JsonObject
        {
            ["grantEndpoint"] = "https://sts.example/realm/acme/gnap",
            ["application"] = "app",
            ["privateKey"] = privateKey,
            ["keyProof"] = "httpsig",
            ["pep"] = pep
        };
    }

    static Grant GrantOf(Person person, double? expiresAt, Continuation continuation) => new()
    {
        AccessToken = "token",
        Bearer = false,
        Subject = person,
        ExpiresAt = expiresAt,
        Continuation = continuation
    };

    static SignalsReceiver ReceiverOf(Tx state, FakePep pep)
    {
        var receiver = new SignalsReceiver(state.Base, (_, _) => { }, new ReceiverOpt
        {
            PollIntervalMs = 60000,
            Description = "pep test",
            Log = new ListLog()
        });
        receiver.UsePep(pep);
        return receiver;
    }

    static List<string> StringList(JsonNode node)
    {
        var list = new List<string>();
        if (node is JsonArray array)
            foreach (var item in array)
                if (item?.GetValue<string>() is string text) list.Add(text);
        return list;
    }

    static Task Json(HttpContext ctx, int status, string body)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = "application/json";
        return ctx.Response.WriteAsync(body);
    }

    sealed class FakePep : IPepSignals
    {
        public string Mode { get; }
        public long PermitCacheMs { get; }
        public string Application { get; }
        public List<EventStream> Streams { get; } = new();
        public List<JsonNode> Events { get; } = new();

        public FakePep(string application = "demo-app", string mode = "local", long permitCacheMs = 0)
        {
            Application = application;
            Mode = mode;
            PermitCacheMs = permitCacheMs;
        }

        public void SetEventStream(EventStream state) => Streams.Add(state);

        public bool OnPolicyEvent(JsonNode payload)
        {
            Events.Add(payload?.DeepClone() ?? new JsonObject());
            return true;
        }
    }

    sealed class ListLog : ISignalsLog
    {
        public List<string> Warnings { get; } = new();
        public void Info(string message) { }
        public void Warn(string message) => Warnings.Add(message);
        public void Error(string message) { }
    }

    sealed class Loopback
    {
        public string Base;
        WebApplication app;

        public static Loopback Start(Func<HttpContext, Task> handle)
        {
            var stub = new Loopback();
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            stub.app = builder.Build();
            stub.app.Run(ctx => handle(ctx));
            stub.app.StartAsync().GetAwaiter().GetResult();
            var feature = stub.app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>();
            stub.Base = feature.Addresses.First(item => item.StartsWith("http://")).TrimEnd('/');
            return stub;
        }

        public void Stop() => app.StopAsync().GetAwaiter().GetResult();
    }

    sealed class Tx
    {
        public string Base;
        public int Created;
        public int Fail;
        public int SubjectStatus = 204;
        public List<JsonObject> Streams = new();
        public List<JsonObject> Adds = new();
        public List<string> AddedSubs = new();
        public List<JsonObject> Removes = new();
        public List<JsonObject> Patches = new();
        readonly Dictionary<string, string> queue = new();
        readonly object gate = new();
        WebApplication app;

        public static Tx Start(JsonObject jwk)
        {
            var state = new Tx();
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            state.app = builder.Build();
            state.app.Run(ctx => state.Handle(ctx, jwk));
            state.app.StartAsync().GetAwaiter().GetResult();
            var feature = state.app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>();
            state.Base = feature.Addresses.First(item => item.StartsWith("http://")).TrimEnd('/');
            return state;
        }

        public void Stop() => app.StopAsync().GetAwaiter().GetResult();

        public void Deliver(string jti, string token)
        {
            lock (gate) queue[jti] = token;
        }

        async Task Handle(HttpContext ctx, JsonObject jwk)
        {
            var raw = await new StreamReader(ctx.Request.Body).ReadToEndAsync();
            var path = (ctx.Request.Path.Value ?? "/").Split('?')[0];
            if (path == "/.well-known/ssf-configuration")
            {
                await Write(ctx, 200, new JsonObject
                {
                    ["issuer"] = Base,
                    ["jwks_uri"] = Base + "/jwks",
                    ["configuration_endpoint"] = Base + "/ssf/stream",
                    ["verification_endpoint"] = Base + "/ssf/verify",
                    ["add_subject_endpoint"] = Base + "/ssf/add",
                    ["remove_subject_endpoint"] = Base + "/ssf/remove",
                    ["delivery_methods_supported"] = new JsonArray("urn:ietf:rfc:8936")
                });
                return;
            }
            if (path == "/jwks")
            {
                await Write(ctx, 200, new JsonObject { ["keys"] = new JsonArray(jwk.DeepClone()) });
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.Method == "GET")
            {
                JsonArray list;
                lock (gate) list = new JsonArray(Streams.Select(item => item.DeepClone()).ToArray());
                await Write(ctx, 200, list);
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.Method == "POST")
            {
                var body = JsonNode.Parse(raw).AsObject();
                JsonObject stream;
                lock (gate)
                {
                    Created++;
                    stream = new JsonObject
                    {
                        ["stream_id"] = "s" + Created,
                        ["iss"] = Base,
                        ["aud"] = "my-app",
                        ["delivery"] = new JsonObject
                        {
                            ["method"] = body["delivery"]["method"].GetValue<string>(),
                            ["endpoint_url"] = Base + "/ssf/poll/s" + Created
                        },
                        ["events_requested"] = body["events_requested"].DeepClone(),
                        ["events_delivered"] = body["events_requested"].DeepClone()
                    };
                    Streams.Add(stream);
                }
                await Write(ctx, 201, stream);
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.Method == "PATCH")
            {
                var body = string.IsNullOrEmpty(raw) ? new JsonObject() : JsonNode.Parse(raw).AsObject();
                JsonObject updated = null;
                lock (gate)
                {
                    Patches.Add(body.DeepClone().AsObject());
                    foreach (var stream in Streams)
                    {
                        if (stream["stream_id"]?.GetValue<string>() == body["stream_id"]?.GetValue<string>())
                        {
                            stream["events_requested"] = body["events_requested"]?.DeepClone();
                            stream["events_delivered"] = body["events_requested"]?.DeepClone();
                            updated = stream;
                        }
                    }
                }
                await Write(ctx, 200, updated ?? new JsonObject());
                return;
            }
            if (path == "/ssf/add" && ctx.Request.Method == "POST")
            {
                var body = JsonNode.Parse(raw).AsObject();
                int status;
                lock (gate)
                {
                    Adds.Add(body);
                    var subject = body["subject"]?.AsObject();
                    AddedSubs.Add(subject?["sub"]?.GetValue<string>() ?? subject?["id"]?.GetValue<string>() ?? "");
                    status = SubjectStatus;
                }
                if (status == 204) { ctx.Response.StatusCode = 204; return; }
                await Write(ctx, status, new JsonObject { ["error"] = "no" });
                return;
            }
            if (path == "/ssf/remove" && ctx.Request.Method == "POST")
            {
                lock (gate) Removes.Add(JsonNode.Parse(raw).AsObject());
                ctx.Response.StatusCode = 204;
                return;
            }
            if (path.StartsWith("/ssf/poll/", StringComparison.Ordinal))
            {
                bool fail;
                lock (gate)
                {
                    fail = Fail > 0;
                    if (fail) Fail--;
                }
                if (fail)
                {
                    await Write(ctx, 500, new JsonObject { ["error"] = "down" });
                    return;
                }
                var body = string.IsNullOrEmpty(raw) ? new JsonObject() : JsonNode.Parse(raw).AsObject();
                JsonObject sets;
                lock (gate)
                {
                    if (body["ack"] is JsonArray ack)
                        foreach (var item in ack)
                            queue.Remove(item.GetValue<string>());
                    sets = new JsonObject();
                    foreach (var pair in queue) sets[pair.Key] = pair.Value;
                }
                await Write(ctx, 200, new JsonObject { ["sets"] = sets, ["moreAvailable"] = false });
                return;
            }
            await Write(ctx, 404, new JsonObject { ["error"] = "not_found" });
        }

        static Task Write(HttpContext ctx, int status, JsonNode body)
        {
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = "application/json";
            return ctx.Response.WriteAsync(body.ToJsonString());
        }
    }
}
#endif
