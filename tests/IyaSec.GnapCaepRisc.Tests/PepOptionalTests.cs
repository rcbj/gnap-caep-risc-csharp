// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using IyaSec.Gnap;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// The embedded PEP is optional and pinned, as the Rust crate's `pep` feature:
/// a plain build has none and refuses a pep section, and -p:IyaPep=true builds it
/// in from the commit iya-pep.commit names, and a release builds it the way
/// the images do.
/// </summary>
public class PepOptionalTests
{
#if IYA_PEP
    /// <summary>The PEP run of the suite really has the PEP, so its tests are not quietly compiled out.</summary>
    [Fact]
    public void ThePepRunIsBuiltWithThePep()
    {
        Assert.True(ConfigLoader.PepBuilt);
    }
#else
    /// <summary>As Rust's config.rs without the `pep` feature: refused, never ignored.</summary>
    [Fact]
    public void APepSectionIsRefusedWithoutThePep()
    {
        Assert.False(ConfigLoader.PepBuilt);
        var key = TestCrypto.SelfSigned("app", null, null).KeyPem;
        var config = Config(key);
        config["pep"] = new JsonObject { ["name"] = "pep-demo", ["assertionKey"] = "pep-key.pem" };
        var refused = Assert.Throws<GnapException>(() => GnapClient.Resolve(config, "."));
        Assert.Equal("config", refused.Code);
        Assert.Equal(ConfigLoader.PepNotBuilt, refused.Message);
        Assert.Contains("-p:IyaPep=true", refused.Message);
        var nulled = Config(key);
        nulled["pep"] = null;
        GnapClient.Resolve(nulled, ".");
        GnapClient.Resolve(Config(key), ".");
    }

    static JsonObject Config(string key) => new()
    {
        ["grantEndpoint"] = "https://idp.example/gnap",
        ["application"] = "app",
        ["privateKey"] = key,
        ["keyProof"] = "httpsig"
    };
#endif

    [Fact]
    public void ThePinIsACommitAndEveryBuildPacksFromIt()
    {
        var root = Root();
        var pin = File.ReadAllText(Path.Combine(root, "iya-pep.commit")).Trim();
        Assert.Matches(new Regex("^[0-9a-f]{40}$"), pin);
        var dockerfile = File.ReadAllText(Path.Combine(root, "Dockerfile"));
        var publish = File.ReadAllText(Path.Combine(root, ".github", "workflows", "publish.yml"));
        Assert.Contains("pack_iya_pep.sh /pep/iya-pep.commit /nupkg", dockerfile);
        Assert.Contains("-p:IyaPep=true", dockerfile);
        Assert.Contains("pack_iya_pep.sh iya-pep.commit /nupkg", publish);
        Assert.Contains("-p:IyaPep=true", publish);
        // A pin that moved by itself would not be a pin: no build clones a branch.
        Assert.DoesNotContain("git clone", dockerfile);
        Assert.DoesNotContain("git clone", publish);
        var library = File.ReadAllText(Path.Combine(root, "src", "IyaSec.GnapCaepRisc", "IyaSec.GnapCaepRisc.csproj"));
        Assert.Contains("Condition=\"'$(IyaPep)' == 'true'\"", library);
        Assert.Contains("PrivateAssets=\"all\"", library);
    }

    static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "iya-pep.commit"))) return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("iya-pep.commit not found above " + AppContext.BaseDirectory);
    }
}
