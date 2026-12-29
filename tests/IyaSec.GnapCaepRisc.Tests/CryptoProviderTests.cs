// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Text.Json.Nodes;
using Xunit;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// The algorithm table (<see cref="AlgorithmTable"/>): every algorithm the library verifies or
/// signs has exactly one row, the Iya rows are the migration checklist, base64url segments are
/// decoded strictly on both providers, and the providers share their process-wide state safely
/// when Standard and Iya algorithms run at once.
/// </summary>
public class CryptoProviderTests
{
    static readonly string Vectors = Path.Combine(AppContext.BaseDirectory, "vectors", "jws");

    /// <summary>
    /// The Iya rows, each with what it waits for. Moving one to a standard library is flipping its
    /// row in AlgorithmTable and deleting its line here; adding one is adding both.
    /// </summary>
    static readonly string[] Checklist =
    {
        "jws ES256K", "jws EdDSA", "jws Ed25519",
        "jws ML-DSA-44", "jws ML-DSA-65", "jws ML-DSA-87", "jws SLH-DSA-SHA2-128s", "jws SLH-DSA-SHAKE-128s",
        "jws ML-DSA-44-ES256", "jws ML-DSA-65-ES256", "jws ML-DSA-65-ES384", "jws ML-DSA-87-ES384",
        "jws ML-DSA-44-Ed25519", "jws ML-DSA-65-Ed25519", "jws ML-DSA-87-Ed448",
    };

    [Fact]
    public void TheIyaRowsAreTheChecklistAndEachSaysWhatItWaitsFor()
    {
        var iya = AlgorithmTable.Rows.Where(row => row.Provider == CryptoProvider.Iya).Select(row => row.Kind + " " + row.Id).OrderBy(x => x, StringComparer.Ordinal);
        Assert.Equal(Checklist.OrderBy(x => x, StringComparer.Ordinal), iya);
        Assert.All(AlgorithmTable.Rows, row => Assert.Equal(row.Provider == CryptoProvider.Iya, !string.IsNullOrEmpty(row.MovesWhen)));
        Assert.Equal(AlgorithmTable.Rows.Count, AlgorithmTable.Rows.Select(row => (row.Kind, row.Id)).Distinct().Count());
    }

    [Fact]
    public void EveryAlgorithmTheLibraryUsesHasARow()
    {
        Assert.All(SignatureAlgorithms.Jws, alg => Assert.True(AlgorithmTable.Has(AlgorithmTable.Jws, alg), alg));
        Assert.All(JwsSigningKey.Offered, alg => Assert.True(AlgorithmTable.Has(AlgorithmTable.Jws, alg), alg));
    }

    /// <summary>
    /// Base64url segments are decoded strictly (RFC 7515 section 2): a last character whose unused
    /// bits are not zero names the same octets, and is refused for Standard and Iya rows alike, in
    /// the token and in a JWK member.
    /// </summary>
    [Theory]
    // ES256 is the Standard row: every segment of the RS256 vectors (RSA-3072) is a multiple of four long.
    [InlineData("ES256")]
    [InlineData("EdDSA-ed25519")]
    [InlineData("ML-DSA-44")]
    public void Base64UrlSegmentsAreDecodedStrictly(string name)
    {
        var vector = JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, name + ".json")))!.AsObject();
        var keys = Keys(vector);
        var token = (string)vector["token"]!;
        JwsVerify.Compact(token, keys);
        var parts = token.Split('.');
        // A segment whose length is a multiple of four has no unused bits (an RSA-3072 signature).
        var tried = 0;
        for (var index = 0; index < 3; index++)
        {
            var altered = NonCanonical(parts[index]);
            if (altered == null) continue;
            tried++;
            var copy = (string[])parts.Clone();
            copy[index] = altered;
            var err = Assert.Throws<GnapException>(() => JwsVerify.Compact(string.Join('.', copy), keys));
            Assert.Contains("not base64url", err.Message);
        }
        Assert.True(tried > 0);
        var kty = (string)keys[0]["kty"]!;
        if (kty is "RSA" or "EC" or "OKP")
        {
            var member = kty == "RSA" ? "n" : "x";
            var altered = NonCanonical((string)keys[0][member]!);
            if (altered != null)
            {
                var copy = keys.Select(key => key.DeepClone().AsObject()).ToList();
                copy[0][member] = altered;
                Assert.Throws<GnapException>(() => JwsVerify.Compact(token, copy));
            }
        }
    }

    /// <summary>
    /// Microsoft.IdentityModel's factory and the BouncyCastle code are shared by the process: many
    /// threads, released together, verify JWS of Standard and Iya rows, each getting its own verdict.
    /// </summary>
    [Fact]
    public void StandardAndIyaAlgorithmsRunTogether()
    {
        var jws = new[] { "RS256", "PS256", "ES256", "ES512", "ES256K", "EdDSA-ed25519", "EdDSA-ed448", "ML-DSA-44", "SLH-DSA-SHA2-128s", "ML-DSA-44-ES256-draft07" }
            .SelectMany(name => new[] { (name + ".json", true), (name + "--sig-flipped.json", false) })
            .Select(item => (Node: JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, item.Item1)))!.AsObject(), Valid: item.Item2))
            .ToList();
        const int threads = 8;
        using var barrier = new Barrier(threads);
        var errors = new List<string>();
        var running = Enumerable.Range(0, threads).Select(t => new Thread(() =>
        {
            barrier.SignalAndWait();
            for (var step = 0; step < jws.Count; step++)
            {
                var (node, valid) = jws[(step + t * 3) % jws.Count];
                try
                {
                    var ok = Accepts(() => JwsVerify.Compact((string)node["token"]!, Keys(node)));
                    if (ok != valid) lock (errors) errors.Add("jws " + node["alg"] + " " + valid);
                }
                catch (Exception err)
                {
                    lock (errors) errors.Add(err.GetType().Name + ": " + err.Message);
                }
            }
        })).ToList();
        running.ForEach(thread => thread.Start());
        running.ForEach(thread => thread.Join());
        Assert.Empty(errors);
    }

    static List<JsonObject> Keys(JsonObject vector) => vector["jwks"]!["keys"]!.AsArray().Select(key => key!.DeepClone().AsObject()).ToList();

    /// <summary>The segment with its last character's unused low bit set, or null when it has no unused bits.</summary>
    internal static string? NonCanonical(string segment)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        if (segment.Length % 4 == 0) return null;
        return segment[..^1] + alphabet[alphabet.IndexOf(segment[^1]) ^ 1];
    }

    static bool Accepts(Action call)
    {
        try
        {
            call();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
