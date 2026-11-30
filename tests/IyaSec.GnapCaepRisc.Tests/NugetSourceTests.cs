// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable disable

using System.Xml.Linq;
using Xunit;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// IyaSec.IyaPep is restored only from the local source the Dockerfile packs
/// the pinned commit into, never from nuget.org (dependency confusion).
/// </summary>
public class NugetSourceTests
{
    [Fact]
    public void IyaPepResolvesOnlyFromTheLocalSource()
    {
        var config = XDocument.Load(NugetConfig());
        var sources = config.Root.Element("packageSources").Elements("add")
            .ToDictionary(e => (string)e.Attribute("key"), e => (string)e.Attribute("value"));
        var mapping = config.Root.Element("packageSourceMapping");
        Assert.NotNull(mapping);
        var mapped = mapping.Elements("packageSource")
            .Where(s => s.Elements("package").Any(p => (string)p.Attribute("pattern") == "IyaSec.IyaPep"))
            .Select(s => (string)s.Attribute("key"))
            .ToList();
        Assert.Single(mapped);
        Assert.Equal("/nupkg", sources[mapped[0]]);
        foreach (var source in mapping.Elements("packageSource"))
        {
            foreach (var package in source.Elements("package"))
            {
                var pattern = (string)package.Attribute("pattern");
                // No wildcard that could also claim IyaSec.IyaPep is more specific than the exact name.
                Assert.True(pattern == "*" || pattern == "IyaSec.IyaPep" || !"IyaSec.IyaPep".StartsWith(pattern.TrimEnd('*'), StringComparison.Ordinal),
                    "pattern " + pattern + " could claim IyaSec.IyaPep");
            }
        }
    }

    static string NugetConfig()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            var path = Path.Combine(dir.FullName, "nuget.config");
            if (File.Exists(path)) return path;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("nuget.config was not found above " + AppContext.BaseDirectory);
    }
}
