// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
/// (draft-ietf-jose-pq-composite-sigs -03 and -07 encodings), and the XML Signature methods of
/// RFC 9231 (RSA, ECDSA) and draft-eastlake-rfc9231bis-xmlsec-uris-11 (ML-DSA, SLH-DSA).
/// RSA and ECDSA on the NIST curves use the platform (System.Security.Cryptography); Ed25519,
/// Ed448, secp256k1, ML-DSA (with a context string) and SLH-DSA use BouncyCastle.Cryptography,
/// so the result is the same on every operating system .NET 10 runs on. Verification never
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
    /// JWK member as a string, or null. The key must suit the algorithm: kty, an EC key's crv, an
    /// OKP key's crv (Ed25519 or Ed448 for EdDSA), and an AKP key's alg.
    /// </summary>
    public static bool VerifyJws(string alg, Func<string, string?> member, byte[] input, byte[] signature)
    {
        try
        {
            var kty = JwsKeyType(alg);
            if (kty == null || member("kty") != kty) return false;
            switch (kty)
            {
                case "RSA": return VerifyRsaJwk(alg, member, input, signature);
                case "EC": return VerifyEcJwk(alg, member, input, signature);
                case "OKP": return VerifyOkpJwk(alg, member, input, signature);
            }
            if (member("alg") != alg) return false;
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

    static bool VerifyRsaJwk(string alg, Func<string, string?> member, byte[] input, byte[] signature)
    {
        var n = B64Url(member("n"));
        var e = B64Url(member("e"));
        if (n == null || e == null) return false;
        using var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = TrimLeadingZeros(n), Exponent = TrimLeadingZeros(e) });
        if (rsa.KeySize < MinRsaBits) return false;
        var padding = alg.StartsWith("PS", StringComparison.Ordinal) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
        return rsa.VerifyData(input, signature, ShaFor(alg), padding);
    }

    static bool VerifyEcJwk(string alg, Func<string, string?> member, byte[] input, byte[] signature)
    {
        var crv = member("crv");
        var expected = alg switch { "ES256" => "P-256", "ES384" => "P-384", "ES512" => "P-521", _ => "secp256k1" };
        if (crv != expected) return false;
        var size = FieldSize(crv);
        var x = B64Url(member("x"));
        var y = B64Url(member("y"));
        if (x == null || y == null || x.Length != size || y.Length != size || signature.Length != 2 * size) return false;
        if (alg == "ES256K") return VerifySecp256k1(x, y, SHA256.HashData(input), signature);
        return VerifyNistEcdsa(crv, x, y, input, signature, ShaFor(alg), DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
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

    // ---------------------------------------------------------------- XML Signature

    /// <summary>An XML Signature method (SignatureMethod Algorithm URI) and how to verify it.</summary>
    public sealed record XmlMethod(string Uri, string Name, string Kind, HashAlgorithmName Hash, string? Oid);

    /// <summary>The ECDSA SignatureMethod URIs of RFC 9231.</summary>
    public const string XmlEcdsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    public const string XmlEcdsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

    /// <summary>
    /// The XML Signature methods this library verifies: RSA PKCS #1 v1.5 and ECDSA (RFC 9231), and
    /// ML-DSA and SLH-DSA, pure with an empty context, by the URIs of
    /// draft-eastlake-rfc9231bis-xmlsec-uris-11 (an individual draft: the URIs may change).
    /// </summary>
    public static readonly IReadOnlyList<XmlMethod> Xml = new[]
    {
        new XmlMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "rsa-sha256", "RSA", HashAlgorithmName.SHA256, null),
        new XmlMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "rsa-sha384", "RSA", HashAlgorithmName.SHA384, null),
        new XmlMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", "rsa-sha512", "RSA", HashAlgorithmName.SHA512, null),
        new XmlMethod(XmlEcdsaSha256, "ecdsa-sha256", "ECDSA", HashAlgorithmName.SHA256, null),
        new XmlMethod(XmlEcdsaSha384, "ecdsa-sha384", "ECDSA", HashAlgorithmName.SHA384, null),
        new XmlMethod("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44", "ml-dsa-44", "ML-DSA-44", default, "2.16.840.1.101.3.4.3.17"),
        new XmlMethod("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65", "ml-dsa-65", "ML-DSA-65", default, "2.16.840.1.101.3.4.3.18"),
        new XmlMethod("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87", "ml-dsa-87", "ML-DSA-87", default, "2.16.840.1.101.3.4.3.19"),
        new XmlMethod("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s", "slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s", default, "2.16.840.1.101.3.4.3.20"),
    };

    /// <summary>The method for a SignatureMethod URI, or null when this library does not verify it.</summary>
    public static XmlMethod? XmlMethodOf(string? uri) => Xml.FirstOrDefault(method => method.Uri == uri);

    /// <summary>
    /// Verifies an XML SignatureValue over the canonical SignedInfo octets with the public key of a
    /// configured certificate. RSA needs at least <see cref="MinRsaBits"/> bits; ECDSA needs P-256
    /// or stronger and takes the raw r || s of XML Signature 1.1 (DER is also read); ML-DSA and
    /// SLH-DSA need the certificate's subjectPublicKeyInfo to name that algorithm (RFC 9881, RFC 9909).
    /// </summary>
    public static bool VerifyXml(string methodUri, X509Certificate2 certificate, byte[] signedInfo, byte[] signature)
    {
        try
        {
            var method = XmlMethodOf(methodUri);
            if (method == null) return false;
            switch (method.Kind)
            {
                case "RSA":
                {
                    using var rsa = certificate.GetRSAPublicKey();
                    if (rsa == null || rsa.KeySize < MinRsaBits) return false;
                    return rsa.VerifyData(signedInfo, signature, method.Hash, RSASignaturePadding.Pkcs1);
                }
                case "ECDSA":
                {
                    using var ec = certificate.GetECDsaPublicKey();
                    if (ec == null || ec.KeySize < 256) return false;
                    var field = (ec.KeySize + 7) / 8;
                    if (signature.Length == 2 * field)
                        return ec.VerifyData(signedInfo, signature, method.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    return ec.VerifyData(signedInfo, signature, method.Hash, DSASignatureFormat.Rfc3279DerSequence);
                }
            }
            var raw = SubjectPublicKey(certificate, method.Oid!);
            if (raw == null) return false;
            if (MlDsas.TryGetValue(method.Kind, out var ml)) return VerifyMlDsa(ml, raw, signedInfo, signature, null);
            if (SlhDsas.TryGetValue(method.Kind, out var slh)) return VerifySlhDsa(slh, raw, signedInfo, signature);
            return false;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>The subjectPublicKey octets of a certificate whose AlgorithmIdentifier is <paramref name="oid"/> with absent parameters.</summary>
    static byte[]? SubjectPublicKey(X509Certificate2 certificate, string oid)
    {
        var reader = new AsnReader(certificate.PublicKey.ExportSubjectPublicKeyInfo(), AsnEncodingRules.DER);
        var spki = reader.ReadSequence();
        var algorithm = spki.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != oid || algorithm.HasData) return null;
        var bits = spki.ReadBitString(out var unused);
        if (unused != 0 || spki.HasData || reader.HasData) return null;
        return bits;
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

    static HashAlgorithmName ShaFor(string alg) => alg[^3..] switch
    {
        "384" => HashAlgorithmName.SHA384,
        "512" => HashAlgorithmName.SHA512,
        _ => HashAlgorithmName.SHA256,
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
