// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;
using IyaSec.Gnap;
using Microsoft.AspNetCore.Http;

namespace IyaSec.Gnap.Tests;

/// <summary>The demo's PEP-protected pages: 401 signed out, and every PEP failure a 403.</summary>
[Collection("GNAP_CONFIG")]
public class DemoPepTests
{
    [Fact]
    public async Task AProtectedPageWithNoConfiguredClientIs403NotA500()
    {
        var dir = Directory.CreateTempSubdirectory("gnap-demo-");
        var before = Environment.GetEnvironmentVariable("GNAP_CONFIG");
        try
        {
            // A configuration that does not exist: the GNAP client cannot be made.
            Environment.SetEnvironmentVariable("GNAP_CONFIG", Path.Combine(dir.FullName, "missing.json"));
            var demo = new DemoApp("", false, "3000");

            var signedOut = Context("");
            await demo.Guard(signedOut, c => demo.Protected(c, "read", "order", "42"));
            Assert.Equal(401, signedOut.Response.StatusCode);

            var placing = Context("");
            await demo.Place(placing, new Grant { Subject = new Person { Sub = "alice", PreferredUsername = "alice" } }, "");
            var gsid = placing.Response.Headers.SetCookie.ToString().Split(';')[0];
            Assert.StartsWith("gsid=", gsid);

            foreach (var (action, type, id) in new[] { ("read", "attribute-protected", "attr1"), ("read", "order", "42"), ("write", "order", "42") })
            {
                var ctx = Context(gsid);
                await demo.Guard(ctx, c => demo.Protected(c, action, type, id));
                var html = Body(ctx);
                Assert.Equal(403, ctx.Response.StatusCode);
                Assert.Contains("<title>Forbidden</title>", html);
                Assert.Contains("No decision could be asked for: the GNAP client is not configured.", html);
                Assert.Contains("acct-menu", html);
                Assert.Equal("no-store", ctx.Response.Headers.CacheControl.ToString());
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("GNAP_CONFIG", before);
            dir.Delete(true);
        }
    }

    static DefaultHttpContext Context(string cookie)
    {
        var ctx = new DefaultHttpContext();
        ctx.Response.Body = new MemoryStream();
        if (cookie != "") ctx.Request.Headers.Cookie = cookie;
        return ctx;
    }

    static string Body(DefaultHttpContext ctx) =>
        Encoding.UTF8.GetString(((MemoryStream)ctx.Response.Body).ToArray());
}
