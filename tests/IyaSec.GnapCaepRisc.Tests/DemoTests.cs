// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// The demo, run as its own process and driven over HTTP as browsers drive
/// it: signing in through the authorization server stub of
/// <see cref="ClientTests"/>, and (where a test asks) polling the transmitter
/// stub of <see cref="SsfTests"/>.
/// </summary>
public partial class ClientTests
{
    [Fact]
    public async Task DemoProtectedPagesAre401SignedOutAnd403WhenNoDecisionCanBeMade()
    {
        // No configuration at all: the GNAP client cannot be made.
        using (var bare = DemoProcess.Start(null))
        {
            foreach (var path in new[] { "/attribute-protected", "/orders/42" })
            {
                var page = await bare.Send("GET", path, new Browser());
                Assert.Equal(401, page.Status);
                Assert.Contains("Sign in first", page.Body);
            }
        }
        As.Reset();
        using var demo = DemoProcess.Start(DemoProcess.Config(null));
        var browser = new Browser();
        await demo.SignIn(browser, "as:alice");
        foreach (var (method, path) in new[] { ("GET", "/attribute-protected"), ("GET", "/orders/42"), ("POST", "/orders/42") })
        {
            var page = await demo.Send(method, path, browser);
            Assert.Equal(403, page.Status);
            Assert.Contains("acct-menu", page.Body);
            Assert.Equal("no-store", page.CacheControl);
        }
    }

    [Fact]
    public async Task Concurrency_demo_signs_in_users_at_once_and_each_sees_only_themselves()
    {
        As.Reset();
        using var demo = DemoProcess.Start(DemoProcess.Config(null));
        var browsers = Enumerable.Range(0, Users).Select(_ => new Browser()).ToArray();
        await Task.WhenAll(browsers.Select((browser, k) => demo.SignIn(browser, "as:person-" + k)));
        var pages = await Task.WhenAll(browsers.Select(browser => demo.Send("GET", "/", browser)));
        for (var k = 0; k < Users; k++)
        {
            Assert.Contains("person-" + k + "@", pages[k].Body);
            Assert.Contains("role=\"tablist\"", pages[k].Body);
            Assert.Contains(">Identity</a>", pages[k].Body);
            Assert.Contains("CAEP &amp; RISC events", pages[k].Body);
            Assert.Contains(">Policy enforcement</a>", pages[k].Body);
            for (var other = 0; other < Users; other++)
                if (other != k) Assert.DoesNotContain("person-" + other + "@", pages[k].Body);
        }
        // One sign-out leaves the others signed in.
        await demo.Send("POST", "/logout", browsers[0]);
        Assert.False(await demo.SignedIn(browsers[0]));
        for (var k = 1; k < Users; k++) Assert.True(await demo.SignedIn(browsers[k]));
    }

    [Fact]
    public async Task Concurrency_demo_builds_one_receiver_polls_as_the_application_and_ends_only_the_named_persons_session()
    {
        As.Reset();
        var tx = SsfTests.TxState.Start();
        try
        {
            using var demo = DemoProcess.Start(DemoProcess.Config(tx.Base));
            var browsers = Enumerable.Range(0, Users).Select(_ => new Browser()).ToArray();
            // Eight people finish signing in at once: one stream is created,
            // and every call to the transmitter carries the application's own
            // token (the stub refuses anything else), never a person's.
            await Task.WhenAll(browsers.Select((browser, k) => demo.SignIn(browser, "as:member-" + k)));
            await DemoProcess.Until(() => tx.Streams >= 1);
            Assert.Equal(1, tx.Streams);
            Assert.Equal("GNAP app-token", tx.Authorization);
            // A session-revoked naming member-3 by a session id the grant
            // never carried matches no tracked session and ends nothing.
            tx.Deliver(Events.SessionRevoked, JsonNode.Parse("""
            {"format":"complex","user":{"format":"iss_sub","sub":"member-3"},"session":{"format":"opaque","id":"never-seen"}}
            """)!.AsObject(), null, null);
            await DemoProcess.Until(() => tx.AckedCount() >= 1);
            for (var k = 0; k < Users; k++) Assert.True(await demo.SignedIn(browsers[k]), "member-" + k + " was signed out");
            // An account-disabled naming member-3 ends member-3's session and
            // nobody else's; one naming someone not signed in here ends nothing.
            tx.Deliver(Events.AccountDisabled, JsonNode.Parse("""
            {"format":"iss_sub","sub":"member-3"}
            """)!.AsObject(), null, null);
            tx.Deliver(Events.AccountDisabled, JsonNode.Parse("""
            {"format":"iss_sub","sub":"nobody"}
            """)!.AsObject(), null, null);
            await DemoProcess.Until(() => tx.AckedCount() >= 3);
            await DemoProcess.Until(async () => !await demo.SignedIn(browsers[3]));
            for (var k = 0; k < Users; k++)
                if (k != 3) Assert.True(await demo.SignedIn(browsers[k]), "member-" + k + " was signed out");
            Assert.Equal(1, tx.Streams);
            Assert.Equal("GNAP app-token", tx.Authorization);
        }
        finally
        {
            tx.Stop();
        }
    }
}

/// <summary>One browser's cookies, kept by hand (the demo's cookies have distinct names, so paths are ignored).</summary>
sealed class Browser
{
    readonly Dictionary<string, string> cookies = new(StringComparer.Ordinal);

    public string Header()
    {
        lock (cookies) return string.Join("; ", cookies.Select(entry => entry.Key + "=" + entry.Value));
    }

    public bool Has(string name)
    {
        lock (cookies) return cookies.ContainsKey(name);
    }

    public void Take(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return;
        lock (cookies)
        {
            foreach (var raw in values)
            {
                var pair = raw.Split(';')[0];
                var at = pair.IndexOf('=');
                if (at <= 0) continue;
                var value = pair[(at + 1)..];
                if (value.Length == 0 || raw.Contains("Max-Age=0", StringComparison.Ordinal)) cookies.Remove(pair[..at]);
                else cookies[pair[..at]] = value;
            }
        }
    }
}

/// <summary>The demo's own binary, started with a configuration file and a free port.</summary>
sealed class DemoProcess : IDisposable
{
    readonly Process process;
    readonly string dir;
    readonly HttpClient client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false }) { Timeout = TimeSpan.FromSeconds(30) };
    public string Url { get; }

    DemoProcess(Process process, string dir, string url)
    {
        this.process = process;
        this.dir = dir;
        Url = url;
    }

    /// <summary>The demo's configuration against the AS stub, and the transmitter when one is given.</summary>
    public static JsonObject Config(string transmitter)
    {
        // Without an ssf block the demo runs no receiver.
        var config = ClientTests.ConfigJson("httpsig");
        if (transmitter != null) config["ssf"] = new JsonObject { ["transmitter"] = transmitter, ["pollIntervalMs"] = 200 };
        return config;
    }

    public static DemoProcess Start(JsonObject config)
    {
        var root = RepoRoot();
        var dll = DemoDll(root);
        Assert.True(File.Exists(dll), "the demo was not built at " + dll);
        var dir = Directory.CreateTempSubdirectory("gnap-demo-").FullName;
        var configPath = Path.Combine(dir, config == null ? "missing.json" : "gnap.json");
        if (config != null) File.WriteAllText(configPath, config.ToJsonString());
        for (var attempt = 0; attempt < 8; attempt++)
        {
            var port = FreePort();
            var start = new ProcessStartInfo("dotnet", "exec \"" + dll + "\"")
            {
                WorkingDirectory = root,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            start.Environment["PORT"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            start.Environment["GNAP_CONFIG"] = configPath;
            start.Environment.Remove("PUBLIC_URL");
            var process = Process.Start(start)!;
            process.OutputDataReceived += (_, _) => { };
            process.ErrorDataReceived += (_, _) => { };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            var url = "http://127.0.0.1:" + port;
            if (WaitHealth(url, process)) return new DemoProcess(process, dir, url);
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            process.Dispose();
        }
        throw new Xunit.Sdk.XunitException("the demo did not start");
    }

    public async Task<(int Status, string Body, string Location, string CacheControl)> Send(string method, string path, Browser browser)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), Url + path);
        var cookie = browser.Header();
        if (cookie.Length > 0) request.Headers.TryAddWithoutValidation("Cookie", cookie);
        using var response = await client.SendAsync(request);
        browser.Take(response);
        var body = await response.Content.ReadAsStringAsync();
        return ((int)response.StatusCode, body, response.Headers.Location?.ToString(), response.Headers.CacheControl?.ToString() ?? "");
    }

    /// <summary>
    /// A whole sign-in: /login, then the redirect back that the authorization
    /// server sends once the person approved, carrying <paramref name="interactRef"/>.
    /// </summary>
    public async Task SignIn(Browser browser, string interactRef)
    {
        var login = await Send("GET", "/login", browser);
        Assert.Equal(302, login.Status);
        // Names of this repository's own, so another demo on the same host does not overwrite them.
        Assert.True(browser.Has("gnap_caep_risc_csharp_pending"), "the sign-in in flight is under gnap_caep_risc_csharp_pending");
        var nonce = Uri.UnescapeDataString(new Uri(login.Location).AbsolutePath.Split('/').Last());
        var hash = Proofs.InteractionHash(nonce, "server-nonce", interactRef, ClientTests.GrantEndpoint());
        var back = await Send("GET", "/callback?hash=" + Uri.EscapeDataString(hash) + "&interact_ref=" + Uri.EscapeDataString(interactRef), browser);
        Assert.True(back.Status == 303, "the callback answered " + back.Status + ": " + back.Body);
        Assert.True(browser.Has("gnap_caep_risc_csharp_sid"), "the session is under gnap_caep_risc_csharp_sid");
        Assert.False(browser.Has("gsid") || browser.Has("gpending"), "no generic cookie name is set");
    }

    public async Task<bool> SignedIn(Browser browser)
    {
        var status = await Send("GET", "/live-status", browser);
        return JsonNode.Parse(status.Body)?["signedIn"]?.GetValue<bool>() == true;
    }

    public static async Task Until(Func<bool> condition) => await Until(() => Task.FromResult(condition()));

    public static async Task Until(Func<Task<bool>> condition)
    {
        var until = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < until)
        {
            if (await condition()) return;
            await Task.Delay(100);
        }
        Assert.True(await condition(), "the condition did not hold within 20 s");
    }

    public void Dispose()
    {
        client.Dispose();
        if (!process.HasExited)
        {
            process.Kill(entireProcessTree: true);
            process.WaitForExit(5000);
        }
        process.Dispose();
        try
        {
            Directory.Delete(dir, true);
        }
        catch (IOException)
        {
            // A file still held is left for the system to remove.
        }
    }

    static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "scripts", "configure_iya_sts.py"))) return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("the repository root was not found above " + AppContext.BaseDirectory);
    }

    static string DemoDll(string root)
    {
        foreach (var config in new[] { "Debug", "Release" })
        {
            var path = Path.Combine(root, "demo", "IyaSec.GnapCaepRisc.Demo", "bin", config, "net10.0", "IyaSec.GnapCaepRisc.Demo.dll");
            if (File.Exists(path)) return path;
        }
        return Path.Combine(root, "demo", "IyaSec.GnapCaepRisc.Demo", "bin", "Debug", "net10.0", "IyaSec.GnapCaepRisc.Demo.dll");
    }

    static int FreePort()
    {
        for (var attempt = 0; attempt < 40; attempt++)
        {
            var tcp = new TcpListener(IPAddress.Loopback, 0);
            tcp.Start();
            var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
            tcp.Stop();
            if (port is not 3000 and not 8081 and not (>= 18481 and <= 18495)) return port;
        }
        throw new InvalidOperationException("no free port");
    }

    static bool WaitHealth(string url, Process process)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        using var probe = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
        while (DateTime.UtcNow < deadline)
        {
            if (process.HasExited) return false;
            try
            {
                using var response = probe.GetAsync(url + "/healthz").GetAwaiter().GetResult();
                if (response.StatusCode == HttpStatusCode.OK) return true;
            }
            catch (Exception)
            {
                // Not listening yet.
            }
            Thread.Sleep(100);
        }
        return false;
    }
}
