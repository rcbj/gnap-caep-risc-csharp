// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// The GNAP key proofs (httpsig, jwsd) sign with every algorithm <see cref="JwsSigningKey.Offered"/>
/// lists, from a PEM key and from a JWK, and the library's own verifier accepts every signature.
/// With OUTBOUND_ARTIFACTS set to a directory, each proof is also written there in the input
/// format of the iya-sts outbound harness (sig-interop-vectors/outbound/tools/sts-verify.mjs).
/// iya-sts refuses every post-quantum GNAP key proof until rcbj/iya-sts#2709; those artifacts
/// carry that as their known defect, so the harness reports DEFECT rather than a disagreement.
/// </summary>
public class KeyProofSigningTests
{
    const string Target = "https://as.example.test/gnap";

    public static IEnumerable<object[]> OfferedAlgorithms() => JwsSigningKey.Offered.Select(alg => new object[] { alg });

    static bool PostQuantum(string alg) => alg.StartsWith("ML-DSA", StringComparison.Ordinal) || alg.StartsWith("SLH-DSA", StringComparison.Ordinal);

    static ClientKey LoadFor(string alg, string proof, bool fromJwk)
    {
        var generated = JwsSigningKey.Generate(alg);
        var text = fromJwk ? generated.PrivateJwk().ToJsonString() : generated.ExportPkcs8Pem();
        var keyAlg = generated.Kty == "RSA" ? alg : null;
        return Keys.Load(text, null, proof, keyAlg);
    }

    static string GrantBody(ClientKey key) => new JsonObject
    {
        ["access_token"] = new JsonObject { ["access"] = new JsonArray("read") },
        ["client"] = new JsonObject { ["key"] = Keys.PublicKeyObject(key) },
    }.ToJsonString();

    [Theory]
    [MemberData(nameof(OfferedAlgorithms))]
    public void HttpsigSignsWithEveryOfferedAlgorithm(string alg)
    {
        foreach (var fromJwk in new[] { false, true })
        {
            var key = LoadFor(alg, "httpsig", fromJwk);
            Assert.Equal(alg, key.Alg);
            var body = GrantBody(key);
            var headers = new Dictionary<string, string> { ["content-type"] = "application/json" };
            var added = Proofs.SignRequest(key, "POST", Target, headers, body);
            var input = added["signature-input"];
            Assert.DoesNotContain(";alg=", input);
            Assert.Contains(";tag=\"gnap\"", input);
            var serialised = input["sig1=".Length..];
            var baseText = "\"@method\": POST\n\"@target-uri\": " + Target + "\n\"content-digest\": " + added["content-digest"] + "\n\"@signature-params\": " + serialised;
            var signature = Convert.FromBase64String(added["signature"]["sig1=:".Length..^1]);
            var jwk = Keys.PublicKeyObject(key)["jwk"]!.AsObject();
            Assert.Equal(alg, (string)jwk["alg"]!);
            Assert.True(Keys.Verify(jwk, alg, Encoding.UTF8.GetBytes(baseText), signature), alg + " httpsig does not verify");
            Assert.False(Keys.Verify(jwk, alg, Encoding.UTF8.GetBytes(baseText + " "), signature));
            if (!fromJwk) Write("httpsig--" + alg, key, body, headers.Concat(added).ToDictionary(p => p.Key, p => p.Value), Created(serialised));
        }
    }

    [Theory]
    [MemberData(nameof(OfferedAlgorithms))]
    public void JwsdSignsWithEveryOfferedAlgorithm(string alg)
    {
        foreach (var fromJwk in new[] { false, true })
        {
            var key = LoadFor(alg, "jwsd", fromJwk);
            var body = GrantBody(key);
            var jws = Proofs.DetachedJws(key, "POST", Target, body, null);
            var parts = jws.Split('.');
            var header = JsonNode.Parse(Encoding.UTF8.GetString(TestCrypto.B64UrlDecode(parts[0])))!.AsObject();
            Assert.Equal(alg, (string)header["alg"]!);
            Assert.Equal(key.Kid, (string)header["kid"]!);
            Assert.Equal("gnap-binding-jwsd", (string)header["typ"]!);
            // The payload is b64u(SHA-256(body)), sent attached (iya-sts takes attached or detached).
            var payload = TestCrypto.B64Url(SHA256.HashData(Encoding.UTF8.GetBytes(body)));
            Assert.Equal(payload, parts[1]);
            var jwk = Keys.PublicKeyObject(key)["jwk"]!.AsObject();
            Assert.True(Keys.Verify(jwk, alg, Encoding.ASCII.GetBytes(parts[0] + "." + payload), TestCrypto.B64UrlDecode(parts[2])), alg + " jwsd does not verify");
            if (!fromJwk)
                Write("jwsd--" + alg, key, body, new Dictionary<string, string> { ["content-type"] = "application/json", ["detached-jws"] = jws }, (long)header["created"]!);
        }
    }

    [Fact]
    public void EveryOfferedAlgorithmIsOneTheLibraryVerifies()
    {
        Assert.Equal(23, JwsSigningKey.Offered.Count);
        foreach (var alg in JwsSigningKey.Offered) Assert.Contains(alg, SignatureAlgorithms.Jws);
        // The guard: the theories above run over exactly this list.
        Assert.Equal(JwsSigningKey.Offered, OfferedAlgorithms().Select(row => (string)row[0]));
    }

    [Fact]
    public void EsDefaultsFollowTheCurveAndEs256StaysTheDefaultForP256()
    {
        Assert.Equal("ES256", LoadFor("ES256", "httpsig", false).Alg);
        Assert.Equal("ES384", LoadFor("ES384", "httpsig", false).Alg);
        Assert.Equal("ES512", LoadFor("ES512", "httpsig", false).Alg);
        Assert.Equal("RS256", Keys.Load(JwsSigningKey.Generate("RS256").ExportPkcs8Pem(), null, "httpsig").Alg);
    }

    // ------------------------------------------------------------ regressions (OUTBOUND_DEFECTS.md)

    [Fact]
    public void ASecp256k1KeyIsEs256KNotP256()
    {
        using var ec = ECDsa.Create(ECCurve.CreateFromFriendlyName("secP256k1"));
        var key = Keys.Load(Keys.Pem("PRIVATE KEY", ec.ExportPkcs8PrivateKey()), null, "httpsig");
        Assert.Equal("ES256K", key.Alg);
        Assert.Equal("secp256k1", (string)key.Jwk["crv"]!);
        var sec1 = Keys.Load(Keys.Pem("EC PRIVATE KEY", ec.ExportECPrivateKey()), null, "jwsd");
        Assert.Equal("ES256K", sec1.Alg);
    }

    [Fact]
    public void ABrainpoolKeyIsRefusedEvenAt256Bits()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var err = Assert.Throws<GnapException>(() => Keys.Load(Keys.Pem("PRIVATE KEY", ec.ExportPkcs8PrivateKey()), null, "httpsig"));
        Assert.Equal("config", err.Code);
        Assert.Contains("is not one this library signs with", err.Message);
        Assert.Contains("brainpoolP256r1", err.Message);
    }

    [Fact]
    public void AnRsaKeyUnder2048BitsIsRefused()
    {
        using var rsa = RSA.Create(1024);
        var err = Assert.Throws<GnapException>(() => Keys.Load(Keys.Pem("PRIVATE KEY", rsa.ExportPkcs8PrivateKey()), null, "httpsig"));
        Assert.Contains("the RSA key has 1024 bits; at least 2048 are required", err.Message);
        var pkcs1 = Assert.Throws<GnapException>(() => Keys.Load(Keys.Pem("RSA PRIVATE KEY", rsa.ExportRSAPrivateKey()), null, "httpsig"));
        Assert.Contains("at least 2048", pkcs1.Message);
    }

    [Theory]
    [InlineData("PS256")]
    [InlineData("PS384")]
    [InlineData("PS512")]
    [InlineData("RS384")]
    [InlineData("RS512")]
    public void KeyAlgReachesEveryRsaAlgorithmThroughTheConfiguration(string alg)
    {
        var pem = JwsSigningKey.Generate("RS256").ExportPkcs8Pem();
        var config = ConfigLoader.Resolve(new JsonObject
        {
            ["application"] = "app", ["grantEndpoint"] = Target, ["privateKey"] = pem, ["keyAlg"] = alg, ["signals"] = false, ["access"] = new JsonArray("read"),
        }, Path.GetTempPath());
        Assert.Equal(alg, config.Key.Alg);
        var added = Proofs.SignRequest(config.Key, "GET", Target, null, null);
        var serialised = added["signature-input"]["sig1=".Length..];
        var baseText = "\"@method\": GET\n\"@target-uri\": " + Target + "\n\"@signature-params\": " + serialised;
        Assert.True(Keys.Verify(config.Key.Jwk, alg, Encoding.UTF8.GetBytes(baseText), Convert.FromBase64String(added["signature"]["sig1=:".Length..^1])));
    }

    [Fact]
    public void KeyAlgThatDoesNotFitTheKeyIsRefused()
    {
        var pem = JwsSigningKey.Generate("ES256").ExportPkcs8Pem();
        var err = Assert.Throws<GnapException>(() => Keys.Load(pem, null, "httpsig", "PS256"));
        Assert.Contains("keyAlg PS256 does not fit the P-256 key; it signs ES256", err.Message);
        var empty = Assert.Throws<GnapException>(() => ConfigLoader.Resolve(new JsonObject
        {
            ["application"] = "app", ["grantEndpoint"] = Target, ["privateKey"] = pem, ["keyAlg"] = "", ["signals"] = false, ["access"] = new JsonArray("read"),
        }, Path.GetTempPath()));
        Assert.Contains("keyAlg must name a JWS algorithm", empty.Message);
    }

    [Theory]
    [InlineData("X25519")]
    [InlineData("X448")]
    public void AnXdhKeyIsRefusedAsASigningKeyAtLoad(string curve)
    {
        var random = new SecureRandom();
        Org.BouncyCastle.Crypto.AsymmetricKeyParameter key = curve == "X25519" ? new X25519PrivateKeyParameters(random) : new X448PrivateKeyParameters(random);
        var pem = Keys.Pem("PRIVATE KEY", PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetEncoded());
        var err = Assert.Throws<GnapException>(() => Keys.Load(pem, null, "httpsig"));
        Assert.Contains("key-agreement (ECDH) key, not a signing key", err.Message);
        var jwk = new JsonObject { ["kty"] = "OKP", ["crv"] = curve, ["d"] = "AAAA", ["x"] = "AAAA" };
        Assert.Contains("not a signing key", Assert.Throws<GnapException>(() => Keys.Load(jwk.ToJsonString(), null, "httpsig")).Message);
    }

    [Fact]
    public void AnEd25519KeyLoadsAndSignsEdDsaAsTheJavaLibraryDoes()
    {
        var pem = Keys.Pem("PRIVATE KEY", PrivateKeyInfoFactory.CreatePrivateKeyInfo(new Ed25519PrivateKeyParameters(new SecureRandom())).GetEncoded());
        var key = Keys.Load(pem, null, "httpsig");
        Assert.Equal("EdDSA", key.Alg);
        Assert.Equal("OKP", (string)key.Jwk["kty"]!);
        Assert.Equal("Ed25519", (string)key.Jwk["crv"]!);
    }

    [Fact]
    public void AnEd448KeySignsEdDsaOnEd448()
    {
        var key = Keys.Load(JwsSigningKey.Generate("Ed448").ExportPkcs8Pem(), null, "httpsig");
        Assert.Equal("EdDSA", key.Alg);
        Assert.Equal("Ed448", (string)key.Jwk["crv"]!);
        var added = Proofs.SignRequest(key, "POST", Target, new Dictionary<string, string> { ["content-type"] = "application/json" }, GrantBody(key));
        var serialised = added["signature-input"]["sig1=".Length..];
        var baseText = "\"@method\": POST\n\"@target-uri\": " + Target + "\n\"content-digest\": " + added["content-digest"] + "\n\"@signature-params\": " + serialised;
        var signature = Convert.FromBase64String(added["signature"]["sig1=:".Length..^1]);
        Assert.Equal(114, signature.Length);
        Assert.True(Keys.Verify(key.Jwk, "EdDSA", Encoding.UTF8.GetBytes(baseText), signature));
        Write("httpsig--EdDSA-Ed448", key, GrantBody(key), new Dictionary<string, string> { ["content-type"] = "application/json" }.Concat(added).ToDictionary(p => p.Key, p => p.Value), Created(serialised));
    }

    [Fact]
    public void AP521KeySignsEs512UnderHttpsigWithTheJwsNameAndNoAlgParameter()
    {
        // RFC 9421 registers no name for ECDSA P-521; section 3.3.7 lets the key's JWS alg decide,
        // and GNAP forbids the alg parameter. The key object carries alg ES512.
        var key = LoadFor("ES512", "httpsig", false);
        var added = Proofs.SignRequest(key, "GET", Target, null, null);
        Assert.DoesNotContain("alg=", added["signature-input"]);
        Assert.Equal("ES512", (string)Keys.PublicKeyObject(key)["jwk"]!["alg"]!);
        Assert.Equal(132, Convert.FromBase64String(added["signature"]["sig1=:".Length..^1]).Length);
    }

    [Fact]
    public void MtlsNeedsAKeyDotNetTlsCanPresent()
    {
        var err = Assert.Throws<GnapException>(() => Keys.Load(JwsSigningKey.Generate("ML-DSA-65").ExportPkcs8Pem(), null, "mtls"));
        Assert.Contains("keyProof \"mtls\" needs an RSA or EC P-256/P-384/P-521 key", err.Message);
    }

    [Fact]
    public void AnAkpKeyWithAMismatchedPubIsRefused()
    {
        var jwk = JwsSigningKey.Generate("ML-DSA-44").PrivateJwk();
        jwk["pub"] = JwsSigningKey.Generate("ML-DSA-44").PublicJwk()["pub"]!.GetValue<string>();
        Assert.Contains("pub is not the public half", Assert.Throws<GnapException>(() => Keys.Load(jwk.ToJsonString(), null, "httpsig")).Message);
        var noAlg = JwsSigningKey.Generate("ML-DSA-44").PrivateJwk();
        noAlg.Remove("alg");
        Assert.Contains("must name its algorithm", Assert.Throws<GnapException>(() => Keys.Load(noAlg.ToJsonString(), null, "httpsig")).Message);
    }

    [Theory]
    [InlineData("ML-DSA-44-ES256", 1312 + 65)]
    [InlineData("ML-DSA-87-ES384", 2592 + 97)]
    public void EcdsaCompositesUseTheDraft07Encoding(string alg, int pubLength)
    {
        var key = LoadFor(alg, "httpsig", false);
        var pub = TestCrypto.B64UrlDecode((string)key.Jwk["pub"]!);
        Assert.Equal(pubLength, pub.Length);
        Assert.Equal(0x04, pub[pubLength - (alg.EndsWith("256") ? 65 : 97)]);
        var signature = Keys.Sign(key, Encoding.ASCII.GetBytes("x"));
        var mlLength = alg.StartsWith("ML-DSA-44") ? 2420 : 4627;
        Assert.Equal(0x30, signature[mlLength]);
    }

    [Fact]
    public void PostQuantumKeysRoundTripThroughPkcs8AndJwk()
    {
        foreach (var alg in JwsSigningKey.Offered.Where(PostQuantum))
        {
            var key = JwsSigningKey.Generate(alg);
            var fromPem = JwsSigningKey.Parse(key.ExportPkcs8Pem());
            var fromJwk = JwsSigningKey.Parse(key.PrivateJwk().ToJsonString());
            Assert.Equal(key.Thumbprint(), fromPem.Thumbprint());
            Assert.Equal(key.Thumbprint(), fromJwk.Thumbprint());
        }
    }

    // ------------------------------------------------------------ harness output

    static long Created(string serialised)
    {
        var at = serialised.IndexOf(";created=", StringComparison.Ordinal) + ";created=".Length;
        var end = serialised.IndexOf(';', at);
        return long.Parse(serialised[at..end]);
    }

    static void Write(string name, ClientKey key, string body, Dictionary<string, string> headers, long now)
    {
        var dir = Environment.GetEnvironmentVariable("OUTBOUND_ARTIFACTS");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        var file = new JsonObject
        {
            ["kind"] = "gnap", ["alg"] = key.Alg, ["proof"] = key.Proof, ["now"] = now,
            ["method"] = "POST", ["target_uri"] = Target,
            ["headers"] = new JsonObject(headers.Select(p => KeyValuePair.Create(p.Key.ToLowerInvariant(), (JsonNode?)JsonValue.Create(p.Value)))),
            ["body"] = body, ["client_key"] = Keys.PublicKeyObject(key), ["expect"] = "accepted",
            ["producer"] = "gnap-caep-risc-csharp",
        };
        // In product mode iya-sts takes ES256K only where the realm lists it (OUTBOUND_SPEC.md section 2).
        if (key.Alg == "ES256K")
        {
            file.Remove("expect");
            file["expect_by_mode"] = new JsonObject { ["development"] = "accepted", ["product"] = "refused" };
        }
        if (PostQuantum(key.Alg)) file["known_defect"] = "rcbj/iya-sts#2709: iya-sts refuses every post-quantum GNAP key proof";
        File.WriteAllText(Path.Combine(dir, "gnap--" + name + ".json"), file.ToJsonString());
    }
}
