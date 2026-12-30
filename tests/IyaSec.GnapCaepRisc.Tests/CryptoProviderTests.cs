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
    /// The key rules hold in every provider entry point, not only above them: RS256 with an RSA
    /// key of 1024 bits neither verifies nor signs, where the same check with 2048 bits does.
    /// </summary>
    [Fact]
    public void TheProvidersApplyTheKeyRulesThemselves() => ProviderFixtures.KeyRulesHold();

    /// <summary>
    /// Base64url segments are decoded strictly (RFC 7515 section 2): a last character whose unused
    /// bits are not zero names the same octets, and is refused for Standard and Iya rows alike, in
    /// the token and in a JWK member.
    /// </summary>
    [Theory]
    // RS256 and ES256 are Standard rows. RS256-2048 is signed here (see Load): every segment of
    // the RS256 vectors (RSA-3072) is a multiple of four long, so it has no unused bits to alter.
    [InlineData("RS256-2048")]
    [InlineData("ES256")]
    [InlineData("EdDSA-ed25519")]
    [InlineData("ML-DSA-44")]
    public void Base64UrlSegmentsAreDecodedStrictly(string name)
    {
        var vector = Load(name);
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
        // A JWK member that is not canonical base64url is not a key: one whose last character has
        // unused bits set, and one with padding (which covers a member whose length is a multiple of four).
        var members = (string)keys[0]["kty"]! switch
        {
            "RSA" => new[] { "n", "e" },
            "EC" => new[] { "x", "y" },
            "OKP" => new[] { "x" },
            "AKP" => new[] { "pub" },
            _ => Array.Empty<string>(),
        };
        Assert.NotEmpty(members);
        foreach (var member in members)
        {
            var value = (string)keys[0][member]!;
            foreach (var altered in new[] { NonCanonical(value), value + "=" }.Where(item => item != null))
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

    /// <summary>
    /// An interop vector by name, or <c>RS256-2048</c>: an RS256 token signed here with a fresh
    /// RSA-2048 key, in the vectors' shape. Its 256-octet signature is 342 characters long, so its
    /// last character has unused bits; so does the 2048-bit modulus in its JWK.
    /// </summary>
    static JsonObject Load(string name)
    {
        if (name != "RS256-2048") return JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, name + ".json")))!.AsObject();
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var key = rsa.ExportParameters(false);
        static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var input = B64(System.Text.Encoding.UTF8.GetBytes("{\"alg\":\"RS256\",\"kid\":\"rs-2048\"}")) + "." +
            B64(System.Text.Encoding.UTF8.GetBytes("{\"iss\":\"https://issuer.example\",\"jti\":\"rs-2048\"}"));
        var signature = rsa.SignData(System.Text.Encoding.ASCII.GetBytes(input), System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        return new JsonObject
        {
            ["alg"] = "RS256",
            ["token"] = input + "." + B64(signature),
            ["jwks"] = new JsonObject
            {
                ["keys"] = new JsonArray(new JsonObject { ["kty"] = "RSA", ["kid"] = "rs-2048", ["n"] = B64(key.Modulus!), ["e"] = B64(key.Exponent!) }),
            },
        };
    }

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
