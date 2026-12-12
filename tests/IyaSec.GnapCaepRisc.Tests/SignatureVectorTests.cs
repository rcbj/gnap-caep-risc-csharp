// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Text;
using System.Text.Json.Nodes;

namespace IyaSec.Gnap.Tests;

/// <summary>
/// The interop vectors in vectors/ (see vectors/README.md): every valid JWS verifies through
/// JwsVerify.Compact, the check the Shared Signals receiver and the subject's ID token use, and
/// every invalid one is refused with the normal signature error. Every algorithm the client lists
/// must have a vector that verifies.
/// </summary>
public class SignatureVectorTests
{
    static readonly string Dir = Path.Combine(AppContext.BaseDirectory, "vectors");

    static JsonObject Vector(string file) => JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, file)))!.AsObject();

    static IEnumerable<JsonObject> Index(string kind) =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, "index.json")))!["vectors"]!.AsArray()
            .Select(item => item!.AsObject())
            .Where(item => (string?)item["kind"] == kind);

    public static IEnumerable<object[]> JwsFiles() => Index("jws").Select(item => new object[] { (string)item["file"]! });

    static List<JsonObject> Keys(JsonObject vector) => vector["jwks"]!["keys"]!.AsArray().Select(key => key!.AsObject()).ToList();

    [Fact]
    public void TheVectorsAreAllPresent()
    {
        Assert.Equal(146, Index("jws").Count());
        Assert.All(Index("jws"), item => Assert.True(File.Exists(Path.Combine(Dir, (string)item["file"]!)), (string)item["file"]!));
    }

    [Theory]
    [MemberData(nameof(JwsFiles))]
    public void EveryJwsVectorGetsItsVerdict(string file)
    {
        var vector = Vector(file);
        var alg = (string)vector["alg"]!;
        var token = (string)vector["token"]!;
        if (alg.StartsWith("HS", StringComparison.Ordinal))
        {
            // A transmitter signs a SET with its private key; a shared secret is never accepted.
            var refused = Assert.Throws<GnapException>(() => JwsVerify.Compact(token, Keys(vector)));
            Assert.Equal("signature", refused.Code);
            Assert.Contains("which this client does not verify", refused.Message);
            return;
        }
        if ((string)vector["expect"]! == "valid")
        {
            var verified = JwsVerify.Compact(token, Keys(vector));
            Assert.Equal((string)vector["payload"]!["jti"]!, (string)verified.Payload["jti"]!);
            Assert.Equal(alg, (string)verified.Header["alg"]!);
            return;
        }
        var err = Assert.Throws<GnapException>(() => JwsVerify.Compact(token, Keys(vector)));
        Assert.Equal("signature", err.Code);
        Assert.Contains("does not verify against the published keys", err.Message);
    }

    [Fact]
    public void EveryListedAlgorithmHasAVectorThatVerifies()
    {
        var proven = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in Index("jws").Where(item => (string?)item["expect"] == "valid"))
        {
            var vector = Vector((string)item["file"]!);
            var alg = (string)vector["alg"]!;
            if (alg.StartsWith("HS", StringComparison.Ordinal)) continue;
            JwsVerify.Compact((string)vector["token"]!, Keys(vector));
            proven.Add(alg);
        }
        // iya-sts never emits the RFC 9864 name in a JWS; the client still accepts it from other
        // issuers, so it is proven with a key made here.
        var (token, members) = SignFresh("Ed25519");
        var jwk = Jwk(members);
        Assert.Equal("Ed25519", (string)JwsVerify.Compact(token, new[] { jwk }).Header["alg"]!);
        proven.Add("Ed25519");
        Assert.All(SignatureAlgorithms.Jws, alg => Assert.Contains(alg, proven));
    }

    [Fact]
    public void EdDsaVerifiesBothCurvesAndTheCurveMustMatchTheKey()
    {
        foreach (var file in new[] { "jws/EdDSA-ed25519.json", "jws/EdDSA-ed448.json" })
        {
            var vector = Vector(file);
            Assert.NotNull(JwsVerify.Compact((string)vector["token"]!, Keys(vector)));
        }
        // An Ed448 signature presented with the key relabelled as Ed25519 (and the reverse) is refused.
        var ed448 = Vector("jws/EdDSA-ed448.json");
        var relabelled = Keys(ed448).Select(key => { var copy = key.DeepClone().AsObject(); copy["crv"] = "Ed25519"; return copy; }).ToList();
        Assert.Throws<GnapException>(() => JwsVerify.Compact((string)ed448["token"]!, relabelled));
        var ed25519 = Vector("jws/EdDSA-ed25519.json");
        relabelled = Keys(ed25519).Select(key => { var copy = key.DeepClone().AsObject(); copy["crv"] = "Ed448"; return copy; }).ToList();
        Assert.Throws<GnapException>(() => JwsVerify.Compact((string)ed25519["token"]!, relabelled));
    }

    [Fact]
    public void AnAkpKeyIsBoundToItsAlgorithm()
    {
        var vector = Vector("jws/ML-DSA-65.json");
        var unbound = Keys(vector).Select(key => { var copy = key.DeepClone().AsObject(); copy.Remove("alg"); return copy; }).ToList();
        Assert.Throws<GnapException>(() => JwsVerify.Compact((string)vector["token"]!, unbound));
    }

    [Fact]
    public void CompositeMessageRepresentativesMatchTheVectors()
    {
        foreach (var item in Index("jws").Where(item => (string?)item["case"] == "valid" && item["variant"] is JsonValue))
        {
            var vector = Vector((string)item["file"]!);
            if (vector["composite"] is not JsonObject composite) continue;
            var token = (string)vector["token"]!;
            var input = Encoding.ASCII.GetBytes(token[..token.LastIndexOf('.')]);
            var built = SignatureAlgorithms.CompositeMessage((string)vector["alg"]!, input)!;
            Assert.Equal((string)composite["message_representative_hex"]!, Convert.ToHexString(built).ToLowerInvariant());
        }
    }

    [Theory]
    [MemberData(nameof(RoundTripAlgorithms))]
    public void ASignatureMadeHereVerifiesAndAnAlteredOneDoesNot(string name)
    {
        var (token, jwk) = SignFresh(name);
        var verified = JwsVerify.Compact(token, new[] { Jwk(jwk) });
        Assert.Equal("round-trip-" + name, (string)verified.Payload["jti"]!);
        var at = token.LastIndexOf('.') + 2;
        var altered = token[..at] + (token[at] == 'A' ? 'B' : 'A') + token[(at + 1)..];
        Assert.Throws<GnapException>(() => JwsVerify.Compact(altered, new[] { Jwk(jwk) }));
    }

    static JsonObject Jwk(Dictionary<string, string> members) { var jwk = new JsonObject(); foreach (var (k, v) in members) jwk[k] = v; return jwk; }

    /// <summary>Algorithms the tests can sign with here (the platform, or BouncyCastle), for round trips.</summary>
    public static IEnumerable<object[]> RoundTripAlgorithms() => new[]
    {
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
        "EdDSA/Ed25519", "EdDSA/Ed448", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s",
    }.Select(alg => new object[] { alg });

    /// <summary>A fresh key, a SET signed with it, and its public JWK (members as strings).</summary>
    static (string Token, Dictionary<string, string> Jwk) SignFresh(string name)
    {
        var parts = name.Split('/');
        var alg = parts[0];
        var jwk = new Dictionary<string, string> { ["kid"] = "round-trip", ["use"] = "sig" };
        Func<byte[], byte[]> sign;
        static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        static System.Security.Cryptography.HashAlgorithmName Sha(string alg) => alg[^3..] switch
        {
            "384" => System.Security.Cryptography.HashAlgorithmName.SHA384,
            "512" => System.Security.Cryptography.HashAlgorithmName.SHA512,
            _ => System.Security.Cryptography.HashAlgorithmName.SHA256,
        };
        if (alg.StartsWith("RS", StringComparison.Ordinal) || alg.StartsWith("PS", StringComparison.Ordinal))
        {
            var rsa = System.Security.Cryptography.RSA.Create(2048);
            var p = rsa.ExportParameters(false);
            jwk["kty"] = "RSA"; jwk["n"] = B64(p.Modulus!); jwk["e"] = B64(p.Exponent!);
            var padding = alg[0] == 'P' ? System.Security.Cryptography.RSASignaturePadding.Pss : System.Security.Cryptography.RSASignaturePadding.Pkcs1;
            sign = data => rsa.SignData(data, Sha(alg), padding);
        }
        else if (alg.StartsWith("ES", StringComparison.Ordinal))
        {
            var (curve, crv) = alg switch
            {
                "ES384" => (System.Security.Cryptography.ECCurve.NamedCurves.nistP384, "P-384"),
                "ES512" => (System.Security.Cryptography.ECCurve.NamedCurves.nistP521, "P-521"),
                _ => (System.Security.Cryptography.ECCurve.NamedCurves.nistP256, "P-256"),
            };
            var ec = System.Security.Cryptography.ECDsa.Create(curve);
            var p = ec.ExportParameters(false);
            jwk["kty"] = "EC"; jwk["crv"] = crv; jwk["x"] = B64(p.Q.X!); jwk["y"] = B64(p.Q.Y!);
            sign = data => ec.SignData(data, Sha(alg), System.Security.Cryptography.DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        else if (alg is "EdDSA" or "Ed25519")
        {
            jwk["kty"] = "OKP";
            Org.BouncyCastle.Crypto.ISigner signer;
            if (parts.Length > 1 && parts[1] == "Ed448")
            {
                var key = new Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
                jwk["crv"] = "Ed448"; jwk["x"] = B64(key.GeneratePublicKey().GetEncoded());
                signer = new Org.BouncyCastle.Crypto.Signers.Ed448Signer(Array.Empty<byte>());
                signer.Init(true, key);
            }
            else
            {
                var key = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
                jwk["crv"] = "Ed25519"; jwk["x"] = B64(key.GeneratePublicKey().GetEncoded());
                signer = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
                signer.Init(true, key);
            }
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        else if (alg.StartsWith("ML-DSA", StringComparison.Ordinal))
        {
            var parameters = alg switch
            {
                "ML-DSA-65" => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_65,
                "ML-DSA-87" => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_87,
                _ => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_44,
            };
            var generator = new Org.BouncyCastle.Crypto.Generators.MLDsaKeyPairGenerator();
            generator.Init(new Org.BouncyCastle.Crypto.Parameters.MLDsaKeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), parameters));
            var pair = generator.GenerateKeyPair();
            jwk["kty"] = "AKP"; jwk["alg"] = alg; jwk["pub"] = B64(((Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters)pair.Public).GetEncoded());
            var signer = new Org.BouncyCastle.Crypto.Signers.MLDsaSigner(parameters, false);
            signer.Init(true, pair.Private);
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        else
        {
            var parameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters.slh_dsa_sha2_128s;
            var generator = new Org.BouncyCastle.Crypto.Generators.SlhDsaKeyPairGenerator();
            generator.Init(new Org.BouncyCastle.Crypto.Parameters.SlhDsaKeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), parameters));
            var pair = generator.GenerateKeyPair();
            jwk["kty"] = "AKP"; jwk["alg"] = alg; jwk["pub"] = B64(((Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters)pair.Public).GetEncoded());
            var signer = new Org.BouncyCastle.Crypto.Signers.SlhDsaSigner(parameters, false);
            signer.Init(true, pair.Private);
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        var header = B64(System.Text.Encoding.UTF8.GetBytes("{\"alg\":\"" + alg + "\",\"kid\":\"round-trip\",\"typ\":\"secevent+jwt\"}"));
        var payload = B64(System.Text.Encoding.UTF8.GetBytes("{\"jti\":\"round-trip-" + name + "\"}"));
        var input = System.Text.Encoding.ASCII.GetBytes(header + "." + payload);
        return (header + "." + payload + "." + B64(sign(input)), jwk);
    }
}
