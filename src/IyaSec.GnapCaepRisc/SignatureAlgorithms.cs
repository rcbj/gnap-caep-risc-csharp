// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using BcBigInteger = Org.BouncyCastle.Math.BigInteger;

namespace IyaSec.Gnap;

/// <summary>
/// Every signature an iya-sts release 1.2.0 issuer can put on what this library receives: the JWS
/// algorithms of RFC 7518, RFC 8037 (EdDSA on Ed25519 and Ed448, the key's crv decides), RFC 8812
/// (ES256K), RFC 9964 (ML-DSA, AKP keys), SLH-DSA (FIPS 205) and composite ML-DSA
/// (draft-ietf-jose-pq-composite-sigs -03 and -07 encodings).
/// Which code verifies each algorithm is <see cref="AlgorithmTable"/>'s choice: the RSA and
/// NIST-curve ECDSA JWS algorithms are Microsoft.IdentityModel's (<see cref="JoseProviders"/>);
/// ES256K, EdDSA, ML-DSA, SLH-DSA and the composites are this file's own (<see cref="VerifyIya"/>),
/// on BouncyCastle.Cryptography, so the result is the same on every operating system .NET 10 runs
/// on. Verification never
/// throws: a malformed key or signature is a signature that does not verify.
/// </summary>
public static class SignatureAlgorithms
{
    /// <summary>The asymmetric JWS algorithms this library verifies, in preference order.</summary>
    public static readonly IReadOnlyList<string> Jws = new[]
    {
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
        "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
        "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
        "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
    };

    /// <summary>The smallest RSA modulus accepted, in bits (RFC 7518 section 3.3; iya-sts never signs with less).</summary>
    public const int MinRsaBits = 2048;

    const int Ed25519Key = 32, Ed25519Sig = 64, Ed448Key = 57, Ed448Sig = 114;

    sealed record MlDsa(MLDsaParameters Parameters, int PublicKey, int Signature);

    static readonly Dictionary<string, MlDsa> MlDsas = new(StringComparer.Ordinal)
    {
        ["ML-DSA-44"] = new(MLDsaParameters.ml_dsa_44, 1312, 2420),
        ["ML-DSA-65"] = new(MLDsaParameters.ml_dsa_65, 1952, 3309),
        ["ML-DSA-87"] = new(MLDsaParameters.ml_dsa_87, 2592, 4627),
    };

    static readonly Dictionary<string, SlhDsaParameters> SlhDsas = new(StringComparer.Ordinal)
    {
        ["SLH-DSA-SHA2-128s"] = SlhDsaParameters.slh_dsa_sha2_128s,
        ["SLH-DSA-SHAKE-128s"] = SlhDsaParameters.slh_dsa_shake_128s,
    };
    const int SlhDsaPublicKey = 32, SlhDsaSignature = 7856;

    /// <summary>A composite ML-DSA algorithm: the ML-DSA half, the traditional half, the pre-hash and the Label.</summary>
    sealed record Composite(string MlDsa, string Traditional, string PreHash, string Label);

    static readonly Dictionary<string, Composite> Composites = new(StringComparer.Ordinal)
    {
        ["ML-DSA-44-ES256"] = new("ML-DSA-44", "P-256", "SHA-256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
        ["ML-DSA-65-ES256"] = new("ML-DSA-65", "P-256", "SHA-512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
        ["ML-DSA-65-ES384"] = new("ML-DSA-65", "P-384", "SHA-512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
        ["ML-DSA-87-ES384"] = new("ML-DSA-87", "P-384", "SHA-512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
        ["ML-DSA-44-Ed25519"] = new("ML-DSA-44", "Ed25519", "SHA-512", "COMPSIG-MLDSA44-Ed25519-SHA512"),
        ["ML-DSA-65-Ed25519"] = new("ML-DSA-65", "Ed25519", "SHA-512", "COMPSIG-MLDSA65-Ed25519-SHA512"),
        ["ML-DSA-87-Ed448"] = new("ML-DSA-87", "Ed448", "SHAKE256", "COMPSIG-MLDSA87-Ed448-SHAKE256"),
    };

    static readonly byte[] CompositePrefix = Encoding.ASCII.GetBytes("CompositeAlgorithmSignatures2025");

    /// <summary>The JWK kty an algorithm's key must have, or null for an algorithm this library does not verify.</summary>
    public static string? JwsKeyType(string? alg)
    {
        if (alg == null) return null;
        if (alg is "RS256" or "RS384" or "RS512" or "PS256" or "PS384" or "PS512") return "RSA";
        if (alg is "ES256" or "ES384" or "ES512" or "ES256K") return "EC";
        if (alg is "EdDSA" or "Ed25519") return "OKP";
        if (MlDsas.ContainsKey(alg) || SlhDsas.ContainsKey(alg) || Composites.ContainsKey(alg)) return "AKP";
        return null;
    }

    /// <summary>
    /// Verifies a JWS signature (RFC 7515 section 5.2) over <paramref name="input"/>, the ASCII
    /// octets of <c>header.payload</c>, with one public JWK. <paramref name="member"/> returns a
    /// JWK member as a string, or null. The key must suit the algorithm (<see cref="JwkFits"/>);
    /// the provider is the one <see cref="AlgorithmTable"/> names (<see cref="JoseProviders.VerifyRaw"/>).
    /// </summary>
    public static bool VerifyJws(string alg, Func<string, string?> member, byte[] input, byte[] signature)
    {
        try
        {
            return JwkFits(alg, member, signature) && JoseProviders.VerifyRaw(alg, member, input, signature);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// The key rules, above every provider: the JWK's kty is the algorithm's; an RSA key has
    /// <see cref="MinRsaBits"/> bits or more; an EC key is on the algorithm's curve with
    /// coordinates (and, given one, a signature) of the field's size; an OKP key's crv is Ed25519
    /// (or Ed448 for EdDSA); an AKP key's alg is the algorithm itself.
    /// </summary>
    public static bool JwkFits(string alg, Func<string, string?> member, byte[]? signature)
    {
        try
        {
            var kty = JwsKeyType(alg);
            if (kty == null || member("kty") != kty) return false;
            switch (kty)
            {
                case "RSA":
                {
                    var n = B64Url(member("n"));
                    if (n == null || B64Url(member("e")) == null) return false;
                    var modulus = TrimLeadingZeros(n);
                    var bits = (modulus.Length - 1) * 8;
                    for (var top = modulus[0]; top != 0; top >>= 1) bits++;
                    return bits >= MinRsaBits;
                }
                case "EC":
                {
                    var crv = member("crv");
                    var expected = alg switch { "ES256" => "P-256", "ES384" => "P-384", "ES512" => "P-521", _ => "secp256k1" };
                    if (crv != expected) return false;
                    var size = FieldSize(crv);
                    var x = B64Url(member("x"));
                    var y = B64Url(member("y"));
                    return x != null && y != null && x.Length == size && y.Length == size && (signature == null || signature.Length == 2 * size);
                }
                case "OKP":
                {
                    var crv = member("crv");
                    return B64Url(member("x")) != null && (crv == "Ed25519" || (crv == "Ed448" && alg == "EdDSA"));
                }
            }
            return member("alg") == alg && B64Url(member("pub")) != null;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// This library's own JWS verification, for the algorithms <see cref="AlgorithmTable"/> routes
    /// to <see cref="CryptoProvider.Iya"/>: ES256K, EdDSA and Ed25519, ML-DSA, SLH-DSA and the
    /// composites. The key has passed <see cref="JwkFits"/>. Never throws.
    /// </summary>
    internal static bool VerifyIya(string alg, Func<string, string?> member, byte[] input, byte[] signature)
    {
        try
        {
            if (!JwkFits(alg, member, signature)) return false;
            switch (JwsKeyType(alg))
            {
                case "EC":
                    if (alg != "ES256K") return false;
                    return VerifySecp256k1(B64Url(member("x"))!, B64Url(member("y"))!, SHA256.HashData(input), signature);
                case "OKP": return VerifyOkpJwk(alg, member, input, signature);
                case "AKP": break;
                default: return false;
            }
            var pub = B64Url(member("pub"));
            if (pub == null) return false;
            if (MlDsas.TryGetValue(alg, out var ml)) return VerifyMlDsa(ml, pub, input, signature, null);
            if (SlhDsas.TryGetValue(alg, out var slh)) return VerifySlhDsa(slh, pub, input, signature);
            if (Composites.TryGetValue(alg, out var composite)) return VerifyComposite(composite, pub, input, signature);
            return false;
        }
        catch (Exception)
        {
            return false;
        }
    }

    static bool VerifyOkpJwk(string alg, Func<string, string?> member, byte[] input, byte[] signature)
    {
        var crv = member("crv");
        var x = B64Url(member("x"));
        if (x == null) return false;
        if (crv == "Ed25519") return VerifyEd25519(x, input, signature);
        if (crv == "Ed448" && alg == "EdDSA") return VerifyEd448(x, input, signature);
        return false;
    }

    static bool VerifyNistEcdsa(string crv, byte[] x, byte[] y, byte[] data, byte[] signature, HashAlgorithmName hash, DSASignatureFormat format)
    {
        var curve = crv switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            "P-521" => ECCurve.NamedCurves.nistP521,
            _ => throw new ArgumentException("unsupported curve " + crv),
        };
        using var ec = ECDsa.Create(new ECParameters { Curve = curve, Q = new ECPoint { X = x, Y = y } });
        return ec.VerifyData(data, signature, hash, format);
    }

    static bool VerifySecp256k1(byte[] x, byte[] y, byte[] digest, byte[] rs)
    {
        var curve = CustomNamedCurves.GetByName("secp256k1");
        var domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H);
        var point = curve.Curve.ValidatePoint(new BcBigInteger(1, x), new BcBigInteger(1, y));
        var signer = new ECDsaSigner();
        signer.Init(false, new ECPublicKeyParameters(point, domain));
        return signer.VerifySignature(digest, new BcBigInteger(1, rs, 0, 32), new BcBigInteger(1, rs, 32, 32));
    }

    static bool VerifyEd25519(byte[] publicKey, byte[] data, byte[] signature)
    {
        if (publicKey.Length != Ed25519Key || signature.Length != Ed25519Sig) return false;
        var signer = new Ed25519Signer();
        signer.Init(false, new Ed25519PublicKeyParameters(publicKey));
        signer.BlockUpdate(data, 0, data.Length);
        return signer.VerifySignature(signature);
    }

    static bool VerifyEd448(byte[] publicKey, byte[] data, byte[] signature)
    {
        if (publicKey.Length != Ed448Key || signature.Length != Ed448Sig) return false;
        var signer = new Ed448Signer(Array.Empty<byte>());
        signer.Init(false, new Ed448PublicKeyParameters(publicKey));
        signer.BlockUpdate(data, 0, data.Length);
        return signer.VerifySignature(signature);
    }

    /// <summary>Pure ML-DSA (FIPS 204 Algorithm 3) with the given context string (empty when null).</summary>
    static bool VerifyMlDsa(MlDsa spec, byte[] publicKey, byte[] data, byte[] signature, byte[]? context)
    {
        if (publicKey.Length != spec.PublicKey || signature.Length != spec.Signature) return false;
        var signer = new MLDsaSigner(spec.Parameters, false);
        ICipherParameters key = MLDsaPublicKeyParameters.FromEncoding(spec.Parameters, publicKey);
        if (context != null) key = new ParametersWithContext(key, context);
        signer.Init(false, key);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.VerifySignature(signature);
    }

    /// <summary>Pure SLH-DSA (FIPS 205 slh_verify) with an empty context.</summary>
    static bool VerifySlhDsa(SlhDsaParameters parameters, byte[] publicKey, byte[] data, byte[] signature)
    {
        if (publicKey.Length != SlhDsaPublicKey || signature.Length != SlhDsaSignature) return false;
        var signer = new SlhDsaSigner(parameters, false);
        signer.Init(false, SlhDsaPublicKeyParameters.FromEncoding(parameters, publicKey));
        signer.BlockUpdate(data, 0, data.Length);
        return signer.VerifySignature(signature);
    }

    /// <summary>The composite message representative M' = Prefix || Label || 0x00 || PH(M).</summary>
    public static byte[]? CompositeMessage(string alg, byte[] message)
    {
        if (!Composites.TryGetValue(alg, out var spec)) return null;
        return CompositeMessage(spec, message);
    }

    static byte[] CompositeMessage(Composite spec, byte[] message)
    {
        byte[] prehash;
        switch (spec.PreHash)
        {
            case "SHA-256": prehash = SHA256.HashData(message); break;
            case "SHA-512": prehash = SHA512.HashData(message); break;
            default:
                var shake = new ShakeDigest(256);
                shake.BlockUpdate(message, 0, message.Length);
                prehash = new byte[64];
                shake.OutputFinal(prehash, 0, prehash.Length);
                break;
        }
        var label = Encoding.ASCII.GetBytes(spec.Label);
        var output = new byte[CompositePrefix.Length + label.Length + 1 + prehash.Length];
        Buffer.BlockCopy(CompositePrefix, 0, output, 0, CompositePrefix.Length);
        Buffer.BlockCopy(label, 0, output, CompositePrefix.Length, label.Length);
        output[CompositePrefix.Length + label.Length] = 0;
        Buffer.BlockCopy(prehash, 0, output, CompositePrefix.Length + label.Length + 1, prehash.Length);
        return output;
    }

    /// <summary>
    /// Both halves must verify. The ML-DSA half is pure ML-DSA over M' with the Label as its
    /// context; the traditional half is ECDSA (hash over M') or PureEdDSA over M'. ECDSA keys may
    /// be in the -07 form (0x04 || x || y, DER signature) or the -03 form (x || y, r || s).
    /// </summary>
    static bool VerifyComposite(Composite spec, byte[] publicKey, byte[] input, byte[] signature)
    {
        var ml = MlDsas[spec.MlDsa];
        if (publicKey.Length <= ml.PublicKey || signature.Length <= ml.Signature) return false;
        var tradKey = publicKey[ml.PublicKey..];
        var tradSig = signature[ml.Signature..];
        var label = Encoding.ASCII.GetBytes(spec.Label);
        var message = CompositeMessage(spec, input);
        bool trad;
        switch (spec.Traditional)
        {
            case "Ed25519":
                if (tradKey.Length != Ed25519Key || tradSig.Length != Ed25519Sig) return false;
                trad = VerifyEd25519(tradKey, message, tradSig);
                break;
            case "Ed448":
                if (tradKey.Length != Ed448Key || tradSig.Length != Ed448Sig) return false;
                trad = VerifyEd448(tradKey, message, tradSig);
                break;
            default:
                var field = FieldSize(spec.Traditional);
                byte[] x, y;
                if (tradKey.Length == 2 * field + 1 && tradKey[0] == 0x04)
                {
                    x = tradKey[1..(1 + field)];
                    y = tradKey[(1 + field)..];
                }
                else if (tradKey.Length == 2 * field)
                {
                    x = tradKey[..field];
                    y = tradKey[field..];
                }
                else return false;
                if (tradSig.Length < 8 || tradSig.Length > 2 * field + 8) return false;
                var hash = spec.Traditional == "P-256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
                trad = TryVerify(() => VerifyNistEcdsa(spec.Traditional, x, y, message, tradSig, hash, DSASignatureFormat.Rfc3279DerSequence));
                if (!trad && tradSig.Length == 2 * field)
                    trad = VerifyNistEcdsa(spec.Traditional, x, y, message, tradSig, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                break;
        }
        var mlOk = VerifyMlDsa(ml, publicKey[..ml.PublicKey], message, signature[..ml.Signature], label);
        return trad && mlOk;
    }

    // ---------------------------------------------------------------- helpers

    static bool TryVerify(Func<bool> check)
    {
        try { return check(); }
        catch (CryptographicException) { return false; }
    }

    static int FieldSize(string? crv) => crv switch
    {
        "P-256" or "secp256k1" => 32,
        "P-384" => 48,
        "P-521" => 66,
        _ => throw new ArgumentException("unsupported curve"),
    };

    static byte[] TrimLeadingZeros(byte[] value)
    {
        var start = 0;
        while (start < value.Length - 1 && value[start] == 0) start++;
        return start == 0 ? value : value[start..];
    }

    /// <summary>Strict base64url (RFC 7515 section 2): no padding, only the URL-safe alphabet, zero unused bits.</summary>
    public static byte[]? B64Url(string? text)
    {
        if (text == null) return null;
        foreach (var c in text)
        {
            if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_')) return null;
        }
        if (text.Length % 4 == 1) return null;
        var padded = text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - text.Length % 4) % 4);
        byte[] bytes;
        try { bytes = Convert.FromBase64String(padded); }
        catch (FormatException) { return null; }
        var canonical = Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return canonical == text ? bytes : null;
    }
}
