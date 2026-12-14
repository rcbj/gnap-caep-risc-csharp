// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;
using Xunit;

namespace IyaSec.GnapCaepRisc.Tests;

/// <summary>
/// Every link from a page in <c>docs/</c> to a README section names a heading the README has
/// (#89: docs/remote-pep.md linked to a README#credentials that did not exist).
/// </summary>
public class DocsLinkTests
{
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

    // GitHub's heading anchors: lower case, punctuation other than '-' and '_' dropped, spaces to '-'.
    static string Anchor(string heading) =>
        Regex.Replace(Regex.Replace(heading.Trim().ToLowerInvariant(), @"[^\p{L}\p{Nd}\s_-]", ""), @"\s", "-");

    [Fact]
    public void EveryReadmeAnchorLinkedFromDocsExists()
    {
        var root = RepoRoot();
        var anchors = File.ReadLines(Path.Combine(root, "README.md"))
            .Where(line => line.StartsWith('#'))
            .Select(line => Anchor(line.TrimStart('#')))
            .ToHashSet(StringComparer.Ordinal);
        var links = Directory.GetFiles(Path.Combine(root, "docs"), "*.md")
            .SelectMany(file => Regex.Matches(File.ReadAllText(file), @"\(\.\./README\.md#([^)]+)\)").Select(m => (File: Path.GetFileName(file), Anchor: m.Groups[1].Value)))
            .ToList();
        Assert.NotEmpty(links);
        foreach (var link in links)
            Assert.True(anchors.Contains(link.Anchor), link.File + " links to README.md#" + link.Anchor + ", which is not a README heading");
    }
}
