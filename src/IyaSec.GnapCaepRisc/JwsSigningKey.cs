// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using BcBigInteger = Org.BouncyCastle.Math.BigInteger;

namespace IyaSec.Gnap;

/// <summary>
/// A private key this library signs JWS (and JWS-named RFC 9421) signatures with, and every
/// algorithm it can sign with: RS256/384/512 and PS256/384/512 (RSA of 2048 bits or more),
/// ES256/384/512 (P-256/384/521), ES256K (secp256k1), EdDSA (Ed25519 or Ed448, the key decides),
/// ML-DSA-44/65/87 and SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s (pure, empty context, hedged), and
/// the composites ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384 and
/// ML-DSA-44-Ed25519 (draft-ietf-jose-pq-composite-sigs-07 encoding: 0x04 point, DER ECDSA half)
/// and ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 (-03 names).
/// The formats are those <see cref="SignatureAlgorithms"/> verifies. An EC key's curve is read
/// from its OID, never from its size: brainpool and other curves are refused, and X25519/X448
/// (key agreement) keys are refused as signing keys. RSA and NIST-curve ECDSA are signed by
/// Microsoft.IdentityModel (<see cref="JoseProviders.SignStandard"/>, the Standard rows of
/// <see cref="AlgorithmTable"/>); everything else by this file over BouncyCastle.Cryptography. Loading problems throw
/// <see cref="ArgumentException"/> with a message fit for a configuration error.
/// This file is the same in the four C# libraries.
/// </summary>
public sealed class JwsSigningKey
{
    /// <summary>Every algorithm this file can sign with, in the order the documentation lists them.</summary>
    public static readonly IReadOnlyList<string> Offered = new[]
    {
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
        "ES256", "ES384", "ES512", "ES256K", "EdDSA",
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
        "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
        "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
    };

    static readonly string[] RsaAlgs = { "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" };

    static readonly Dictionary<string, MLDsaParameters> MlDsa = new(StringComparer.Ordinal)
    {
        ["ML-DSA-44"] = MLDsaParameters.ml_dsa_44,
        ["ML-DSA-65"] = MLDsaParameters.ml_dsa_65,
        ["ML-DSA-87"] = MLDsaParameters.ml_dsa_87,
    };

    static readonly Dictionary<string, SlhDsaParameters> SlhDsa = new(StringComparer.Ordinal)
    {
        ["SLH-DSA-SHA2-128s"] = SlhDsaParameters.slh_dsa_sha2_128s,
        ["SLH-DSA-SHAKE-128s"] = SlhDsaParameters.slh_dsa_shake_128s,
    };

    /// <summary>A composite: its ML-DSA half, traditional half, X.509 OID (RFC 10073) and Label.</summary>
    sealed record CompositeSpec(string MlDsa, string Traditional, string Oid, string Label);

    static readonly Dictionary<string, CompositeSpec> Composites = new(StringComparer.Ordinal)
    {
        ["ML-DSA-44-ES256"] = new("ML-DSA-44", "P-256", "1.3.6.1.5.5.7.6.40", "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
        ["ML-DSA-65-ES256"] = new("ML-DSA-65", "P-256", "1.3.6.1.5.5.7.6.45", "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
        ["ML-DSA-65-ES384"] = new("ML-DSA-65", "P-384", "1.3.6.1.5.5.7.6.46", "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
        ["ML-DSA-87-ES384"] = new("ML-DSA-87", "P-384", "1.3.6.1.5.5.7.6.49", "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
        ["ML-DSA-44-Ed25519"] = new("ML-DSA-44", "Ed25519", "1.3.6.1.5.5.7.6.39", "COMPSIG-MLDSA44-Ed25519-SHA512"),
        ["ML-DSA-65-Ed25519"] = new("ML-DSA-65", "Ed25519", "1.3.6.1.5.5.7.6.48", "COMPSIG-MLDSA65-Ed25519-SHA512"),
        ["ML-DSA-87-Ed448"] = new("ML-DSA-87", "Ed448", "1.3.6.1.5.5.7.6.51", "COMPSIG-MLDSA87-Ed448-SHAKE256"),
    };

    static readonly Dictionary<string, string> CurveOids = new(StringComparer.Ordinal)
    {
        ["1.2.840.10045.3.1.7"] = "P-256",
        ["1.3.132.0.34"] = "P-384",
        ["1.3.132.0.35"] = "P-521",
        ["1.3.132.0.10"] = "secp256k1",
    };

    static readonly SecureRandom Random = new();

    RSA? rsa;
    ECDsa? ec;
    ECPrivateKeyParameters? k1;
    Ed25519PrivateKeyParameters? ed25519;
    Ed448PrivateKeyParameters? ed448;
    MLDsaPrivateKeyParameters? mldsa;
    SlhDsaPrivateKeyParameters? slhdsa;

    /// <summary>The JWK kty: RSA, EC, OKP or AKP.</summary>
    public string Kty { get; private set; } = "";

    /// <summary>The curve of an EC key (P-256, P-384, P-521, secp256k1) or OKP key (Ed25519, Ed448).</summary>
    public string? Curve { get; private set; }

    /// <summary>The one algorithm of an AKP key (ML-DSA, SLH-DSA or composite).</summary>
    public string? AkpAlg { get; private set; }

    /// <summary>Every algorithm this key can sign with; the first is the default.</summary>
    public IReadOnlyList<string> Algorithms { get; private set; } = Array.Empty<string>();

    /// <summary>The default algorithm: RS256 for RSA, the curve's ES* or EdDSA, the AKP key's alg.</summary>
    public string DefaultAlgorithm => Algorithms[0];

    /// <summary>The platform RSA key, for an RSA key (TLS client authentication needs it).</summary>
    public RSA? Rsa => rsa;

    /// <summary>The platform ECDSA key, for a P-256/384/521 key (TLS client authentication needs it).</summary>
    public ECDsa? Ec => ec;

    /// <summary>Whether .NET's TLS stack can present this key as a client certificate key.</summary>
    public bool UsableForTls => rsa != null || ec != null;

    JwsSigningKey() { }

    // ------------------------------------------------------------------ loading

    /// <summary>
    /// Reads a private key: PEM (PKCS#8 "PRIVATE KEY", SEC 1 "EC PRIVATE KEY", PKCS#1 "RSA PRIVATE
    /// KEY") or a private JWK (RSA, EC, OKP, or AKP with <c>priv</c>). The first key in the text is used.
    /// </summary>
    public static JwsSigningKey Parse(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) throw new ArgumentException("the private key is empty");
        var trimmed = text.Trim();
        if (trimmed.StartsWith('{'))
        {
            JsonObject? jwk;
            try { jwk = JsonNode.Parse(trimmed) as JsonObject; }
            catch (Exception err) { throw new ArgumentException("the private key is not a JWK: " + err.Message, err); }
            if (jwk == null) throw new ArgumentException("the private key is not a JWK object");
            return FromJwk(jwk);
        }
        return FromPem(trimmed);
    }

    /// <summary>Reads the first private key PEM block of <paramref name="pem"/>.</summary>
    public static JwsSigningKey FromPem(string pem)
    {
        var match = System.Text.RegularExpressions.Regex.Match(pem ?? "", @"-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----");
        while (match.Success)
        {
            var label = match.Groups[1].Value;
            if (label is "PRIVATE KEY" or "EC PRIVATE KEY" or "RSA PRIVATE KEY" or "ENCRYPTED PRIVATE KEY")
            {
                if (label == "ENCRYPTED PRIVATE KEY") throw new ArgumentException("the private key is encrypted; give it unencrypted (PKCS#8 PRIVATE KEY)");
                byte[] der;
                try { der = Convert.FromBase64String(System.Text.RegularExpressions.Regex.Replace(match.Groups[2].Value, @"\s", "")); }
                catch (FormatException err) { throw new ArgumentException("the private key PEM is not base64: " + err.Message, err); }
                return label switch
                {
                    "PRIVATE KEY" => FromPkcs8(der),
                    "EC PRIVATE KEY" => FromSec1(der),
                    _ => FromPkcs1(der),
                };
            }
            match = match.NextMatch();
        }
        throw new ArgumentException("no PEM private key (PRIVATE KEY, EC PRIVATE KEY or RSA PRIVATE KEY) was found");
    }

    /// <summary>Reads a PKCS#8 PrivateKeyInfo (DER).</summary>
    public static JwsSigningKey FromPkcs8(byte[] der)
    {
        PrivateKeyInfo info;
        try { info = PrivateKeyInfo.GetInstance(Asn1Object.FromByteArray(der)); }
        catch (Exception err) { throw new ArgumentException("the private key is not PKCS#8: " + err.Message, err); }
        var oid = info.PrivateKeyAlgorithm.Algorithm.Id;
        switch (oid)
        {
            case "1.2.840.113549.1.1.1":
            {
                var key = RSA.Create();
                try { key.ImportPkcs8PrivateKey(der, out _); }
                catch (Exception err) { key.Dispose(); throw new ArgumentException("the RSA private key could not be read: " + err.Message, err); }
                return FromRsa(key);
            }
            case "1.2.840.113549.1.1.10":
                throw new ArgumentException("an RSASSA-PSS (id-RSASSA-PSS) key is not supported; give an rsaEncryption key and choose PS256/384/512 with the algorithm option");
            case "1.2.840.10045.2.1":
            {
                var parameters = info.PrivateKeyAlgorithm.Parameters;
                if (parameters is not DerObjectIdentifier curveOid)
                    throw new ArgumentException("the EC private key must name its curve (namedCurve OID); explicit or implicit curve parameters are refused");
                var ecKey = ECPrivateKeyStructure.GetInstance(info.ParsePrivateKey());
                return FromEcScalar(curveOid.Id, ecKey.GetKey());
            }
            case "1.3.101.112":
                return FromEd25519(((Ed25519PrivateKeyParameters)PrivateKeyFactory.CreateKey(info)).GetEncoded());
            case "1.3.101.113":
                return FromEd448(((Ed448PrivateKeyParameters)PrivateKeyFactory.CreateKey(info)).GetEncoded());
            case "1.3.101.110":
            case "1.3.101.111":
                throw new ArgumentException(XdhRefusal(oid == "1.3.101.110" ? "X25519" : "X448"));
        }
        foreach (var pair in Composites)
            if (pair.Value.Oid == oid)
                return FromCompositePrivate(pair.Key, Asn1OctetString.GetInstance(info.ParsePrivateKey()).GetOctets());
        AsymmetricKeyParameter parsed;
        try { parsed = PrivateKeyFactory.CreateKey(info); }
        catch (Exception err) { throw new ArgumentException("the private key (algorithm " + oid + ") is not one this library signs with: " + err.Message, err); }
        switch (parsed)
        {
            case MLDsaPrivateKeyParameters ml:
                return FromMlDsa(MlDsa.First(p => p.Value.Name == ml.Parameters.Name).Key, ml);
            case SlhDsaPrivateKeyParameters slh:
                foreach (var pair in SlhDsa)
                    if (pair.Value.Name == slh.Parameters.Name)
                        return FromSlhDsa(pair.Key, slh);
                throw new ArgumentException("the SLH-DSA parameter set " + slh.Parameters.Name + " is not one iya-sts accepts in JOSE (SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s)");
        }
        throw new ArgumentException("the private key (algorithm " + oid + ") is not one this library signs with");
    }

    static JwsSigningKey FromSec1(byte[] der)
    {
        ECPrivateKeyStructure structure;
        try { structure = ECPrivateKeyStructure.GetInstance(Asn1Object.FromByteArray(der)); }
        catch (Exception err) { throw new ArgumentException("the EC private key could not be read: " + err.Message, err); }
        if (structure.Parameters is not DerObjectIdentifier curveOid)
            throw new ArgumentException("the EC private key must name its curve (namedCurve OID); explicit or implicit curve parameters are refused");
        return FromEcScalar(curveOid.Id, structure.GetKey());
    }

    static JwsSigningKey FromPkcs1(byte[] der)
    {
        var key = RSA.Create();
        try { key.ImportRSAPrivateKey(der, out _); }
        catch (Exception err) { key.Dispose(); throw new ArgumentException("the RSA private key could not be read: " + err.Message, err); }
        return FromRsa(key);
    }

    /// <summary>Reads a private JWK: RSA, EC (P-256/384/521, secp256k1), OKP (Ed25519, Ed448) or AKP.</summary>
    public static JwsSigningKey FromJwk(JsonObject jwk)
    {
        string? Str(string name) => jwk[name] is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;
        byte[] Bytes(string name) => SignatureAlgorithms.B64Url(Str(name)) ?? throw new ArgumentException("the JWK member " + name + " is missing or not base64url");
        var kty = Str("kty");
        switch (kty)
        {
            case "RSA":
            {
                var key = RSA.Create();
                try
                {
                    key.ImportParameters(new RSAParameters
                    {
                        Modulus = Bytes("n"), Exponent = Bytes("e"), D = Bytes("d"), P = Bytes("p"), Q = Bytes("q"),
                        DP = Bytes("dp"), DQ = Bytes("dq"), InverseQ = Bytes("qi"),
                    });
                }
                catch (ArgumentException) { key.Dispose(); throw; }
                catch (Exception err) { key.Dispose(); throw new ArgumentException("the RSA JWK could not be read: " + err.Message, err); }
                return FromRsa(key);
            }
            case "EC":
            {
                var crv = Str("crv") ?? "";
                var oid = CurveOids.FirstOrDefault(p => p.Value == crv).Key
                    ?? throw new ArgumentException("the EC curve " + (crv == "" ? "(none)" : crv) + " is not one this library signs with (P-256, P-384, P-521, secp256k1)");
                var signer = FromEcScalar(oid, new BcBigInteger(1, Bytes("d")));
                var pub = signer.PublicJwk();
                if (Str("x") is string x && Str("y") is string y && (x != pub["x"]!.GetValue<string>() || y != pub["y"]!.GetValue<string>()))
                    throw new ArgumentException("the EC JWK's x and y are not the public half of its d");
                return signer;
            }
            case "OKP":
            {
                var crv = Str("crv") ?? "";
                var signer = crv switch
                {
                    "Ed25519" => FromEd25519(Bytes("d")),
                    "Ed448" => FromEd448(Bytes("d")),
                    "X25519" or "X448" => throw new ArgumentException(XdhRefusal(crv)),
                    _ => throw new ArgumentException("the OKP curve " + (crv == "" ? "(none)" : crv) + " is not one this library signs with (Ed25519, Ed448)"),
                };
                if (Str("x") is string x && x != signer.PublicJwk()["x"]!.GetValue<string>())
                    throw new ArgumentException("the OKP JWK's x is not the public half of its d");
                return signer;
            }
            case "AKP":
            {
                var alg = Str("alg") ?? throw new ArgumentException("an AKP JWK must name its algorithm (alg, RFC 9964)");
                var priv = Bytes("priv");
                JwsSigningKey signer;
                if (MlDsa.TryGetValue(alg, out var ml))
                {
                    if (priv.Length != 32) throw new ArgumentException("an " + alg + " JWK's priv must be the 32-octet seed (RFC 9964), not " + priv.Length + " octets");
                    signer = FromMlDsa(alg, MLDsaPrivateKeyParameters.FromSeed(ml, priv));
                }
                else if (SlhDsa.TryGetValue(alg, out var slh))
                {
                    if (priv.Length != 64) throw new ArgumentException("an " + alg + " JWK's priv must be the 64-octet FIPS 205 private key, not " + priv.Length + " octets");
                    signer = FromSlhDsa(alg, SlhDsaPrivateKeyParameters.FromEncoding(slh, priv));
                }
                else if (Composites.ContainsKey(alg)) signer = FromCompositePrivate(alg, priv);
                else throw new ArgumentException("the AKP algorithm " + alg + " is not one this library signs with");
                if (Str("pub") is string pubText && !SamePub(alg, pubText, signer))
                    throw new ArgumentException("the AKP JWK's pub is not the public half of its priv");
                return signer;
            }
        }
        throw new ArgumentException("a " + (kty ?? "(no kty)") + " JWK is not a key this library signs with");
    }

    static bool SamePub(string alg, string pubText, JwsSigningKey signer)
    {
        var mine = signer.PublicJwk()["pub"]!.GetValue<string>();
        if (pubText == mine) return true;
        // A -03 ECDSA composite public key (x || y, no 0x04) of the same key is the same key.
        if (!Composites.TryGetValue(alg, out var spec) || spec.Traditional.StartsWith("Ed", StringComparison.Ordinal)) return false;
        var theirs = SignatureAlgorithms.B64Url(pubText);
        var ours = SignatureAlgorithms.B64Url(mine)!;
        var mlLength = MlDsaPublicLength(spec.MlDsa);
        return theirs != null && theirs.Length == ours.Length - 1
            && theirs.AsSpan(0, mlLength).SequenceEqual(ours.AsSpan(0, mlLength))
            && theirs.AsSpan(mlLength).SequenceEqual(ours.AsSpan(mlLength + 1));
    }

    static string XdhRefusal(string curve) =>
        "an " + curve + " key is a key-agreement (ECDH) key, not a signing key; use an " + (curve == "X25519" ? "Ed25519" : "Ed448") + " key for EdDSA";

    static JwsSigningKey FromRsa(RSA key)
    {
        if (key.KeySize < SignatureAlgorithms.MinRsaBits)
        {
            var bits = key.KeySize;
            key.Dispose();
            throw new ArgumentException("the RSA key has " + bits + " bits; at least " + SignatureAlgorithms.MinRsaBits + " are required");
        }
        return new JwsSigningKey { rsa = key, Kty = "RSA", Algorithms = RsaAlgs };
    }

    static JwsSigningKey FromEcScalar(string curveOid, BcBigInteger d)
    {
        if (!CurveOids.TryGetValue(curveOid, out var crv))
        {
            var name = ECNamedCurveTable.GetName(new DerObjectIdentifier(curveOid)) ?? curveOid;
            throw new ArgumentException("the EC curve " + name + " is not one this library signs with: use P-256 (ES256), P-384 (ES384), P-521 (ES512) or secp256k1 (ES256K)");
        }
        if (crv == "secp256k1")
        {
            var curve = CustomNamedCurves.GetByName("secp256k1");
            var domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H, curve.GetSeed());
            if (d.SignValue <= 0 || d.CompareTo(curve.N) >= 0) throw new ArgumentException("the secp256k1 private key is out of range");
            return new JwsSigningKey { k1 = new ECPrivateKeyParameters(d, domain), Kty = "EC", Curve = crv, Algorithms = new[] { "ES256K" } };
        }
        var size = FieldSize(crv);
        var raw = d.ToByteArrayUnsigned();
        if (raw.Length > size) throw new ArgumentException("the " + crv + " private key is out of range");
        var key = ECDsa.Create();
        try
        {
            key.ImportParameters(new ECParameters { Curve = NistCurve(crv), D = Pad(raw, size) });
            // Make .NET compute and check Q.
            var parameters = key.ExportParameters(true);
            key.ImportParameters(parameters);
        }
        catch (Exception err) { key.Dispose(); throw new ArgumentException("the " + crv + " private key could not be read: " + err.Message, err); }
        return FromNistEc(key, crv);
    }

    static JwsSigningKey FromNistEc(ECDsa key, string crv)
    {
        var alg = crv switch { "P-256" => "ES256", "P-384" => "ES384", _ => "ES512" };
        return new JwsSigningKey { ec = key, Kty = "EC", Curve = crv, Algorithms = new[] { alg } };
    }

    static JwsSigningKey FromEd25519(byte[] raw)
    {
        if (raw.Length != 32) throw new ArgumentException("an Ed25519 private key is 32 octets, not " + raw.Length);
        return new JwsSigningKey { ed25519 = new Ed25519PrivateKeyParameters(raw), Kty = "OKP", Curve = "Ed25519", Algorithms = new[] { "EdDSA" } };
    }

    static JwsSigningKey FromEd448(byte[] raw)
    {
        if (raw.Length != 57) throw new ArgumentException("an Ed448 private key is 57 octets, not " + raw.Length);
        return new JwsSigningKey { ed448 = new Ed448PrivateKeyParameters(raw), Kty = "OKP", Curve = "Ed448", Algorithms = new[] { "EdDSA" } };
    }

    static JwsSigningKey FromMlDsa(string alg, MLDsaPrivateKeyParameters key) =>
        new() { mldsa = key, Kty = "AKP", AkpAlg = alg, Algorithms = new[] { alg } };

    static JwsSigningKey FromSlhDsa(string alg, SlhDsaPrivateKeyParameters key) =>
        new() { slhdsa = key, Kty = "AKP", AkpAlg = alg, Algorithms = new[] { alg } };

    /// <summary>
    /// A composite private key: the 32-octet ML-DSA seed, then the traditional private key: an
    /// RFC 5915 ECPrivateKey (the -07 / RFC 10073 form) or the bare scalar (-03), or the
    /// 32/57-octet RFC 8032 EdDSA key.
    /// </summary>
    static JwsSigningKey FromCompositePrivate(string alg, byte[] priv)
    {
        var spec = Composites[alg];
        if (priv.Length <= 32) throw new ArgumentException("the " + alg + " private key is too short");
        var seed = priv[..32];
        var trad = priv[32..];
        var signer = new JwsSigningKey { mldsa = MLDsaPrivateKeyParameters.FromSeed(MlDsa[spec.MlDsa], seed), Kty = "AKP", AkpAlg = alg, Algorithms = new[] { alg } };
        switch (spec.Traditional)
        {
            case "Ed25519":
                signer.ed25519 = FromEd25519(trad).ed25519;
                break;
            case "Ed448":
                signer.ed448 = FromEd448(trad).ed448;
                break;
            default:
                BcBigInteger d;
                if (trad.Length > 0 && trad[0] == 0x30)
                {
                    ECPrivateKeyStructure structure;
                    try { structure = ECPrivateKeyStructure.GetInstance(Asn1Object.FromByteArray(trad)); }
                    catch (Exception err) { throw new ArgumentException("the " + alg + " ECDSA private key is not an ECPrivateKey: " + err.Message, err); }
                    if (structure.Parameters is DerObjectIdentifier curveOid && (!CurveOids.TryGetValue(curveOid.Id, out var named) || named != spec.Traditional))
                        throw new ArgumentException("the " + alg + " ECDSA half must be on " + spec.Traditional);
                    d = structure.GetKey();
                }
                else if (trad.Length == FieldSize(spec.Traditional)) d = new BcBigInteger(1, trad);
                else throw new ArgumentException("the " + alg + " ECDSA private key has the wrong length");
                var oid = CurveOids.First(p => p.Value == spec.Traditional).Key;
                signer.ec = FromEcScalar(oid, d).ec;
                break;
        }
        return signer;
    }

    // ------------------------------------------------------------------ generation

    /// <summary>A new key for <paramref name="alg"/> (RSA keys are 3072 bits unless <paramref name="rsaBits"/> says otherwise).</summary>
    public static JwsSigningKey Generate(string alg, int rsaBits = 3072)
    {
        if (RsaAlgs.Contains(alg)) return FromRsa(RSA.Create(rsaBits));
        switch (alg)
        {
            case "ES256": return FromNistEc(ECDsa.Create(ECCurve.NamedCurves.nistP256), "P-256");
            case "ES384": return FromNistEc(ECDsa.Create(ECCurve.NamedCurves.nistP384), "P-384");
            case "ES512": return FromNistEc(ECDsa.Create(ECCurve.NamedCurves.nistP521), "P-521");
            case "ES256K":
            {
                var curve = CustomNamedCurves.GetByName("secp256k1");
                var generator = new ECKeyPairGenerator();
                generator.Init(new ECKeyGenerationParameters(new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H), Random));
                return FromEcScalar("1.3.132.0.10", ((ECPrivateKeyParameters)generator.GenerateKeyPair().Private).D);
            }
            case "EdDSA":
            case "Ed25519":
                return FromEd25519(new Ed25519PrivateKeyParameters(Random).GetEncoded());
            case "Ed448":
                return FromEd448(new Ed448PrivateKeyParameters(Random).GetEncoded());
        }
        if (MlDsa.ContainsKey(alg) || SlhDsa.ContainsKey(alg))
        {
            var seed = new byte[MlDsa.ContainsKey(alg) ? 32 : 0];
            if (MlDsa.TryGetValue(alg, out var ml))
            {
                Random.NextBytes(seed);
                return FromMlDsa(alg, MLDsaPrivateKeyParameters.FromSeed(ml, seed));
            }
            var generator = new SlhDsaKeyPairGenerator();
            generator.Init(new SlhDsaKeyGenerationParameters(Random, SlhDsa[alg]));
            return FromSlhDsa(alg, (SlhDsaPrivateKeyParameters)generator.GenerateKeyPair().Private);
        }
        if (Composites.TryGetValue(alg, out var spec))
        {
            var seed = new byte[32];
            Random.NextBytes(seed);
            byte[] trad = spec.Traditional switch
            {
                "Ed25519" => new Ed25519PrivateKeyParameters(Random).GetEncoded(),
                "Ed448" => new Ed448PrivateKeyParameters(Random).GetEncoded(),
                _ => Generate(spec.Traditional == "P-256" ? "ES256" : "ES384").Ec!.ExportECPrivateKey(),
            };
            return FromCompositePrivate(alg, seed.Concat(trad).ToArray());
        }
        throw new ArgumentException("this library does not sign with " + alg);
    }

    // ------------------------------------------------------------------ choosing an algorithm

    /// <summary>
    /// The algorithm to sign with: <paramref name="requested"/> when given (it must be one this key
    /// signs with), else the key's default. When <paramref name="advertised"/> (the provider's
    /// <c>*_alg_values_supported</c>) is not null, the result must be on it; without a request,
    /// the first of the key's algorithms that is advertised is chosen.
    /// </summary>
    public string Choose(string? requested, IEnumerable<string>? advertised, string what)
    {
        var list = advertised?.ToList();
        if (!string.IsNullOrEmpty(requested))
        {
            if (!Algorithms.Contains(requested))
                throw new ArgumentException(what + " " + requested + " does not fit the " + Describe() + "; it signs " + string.Join(", ", Algorithms));
            if (list != null && !list.Contains(requested))
                throw new ArgumentException(what + " " + requested + " is not one the provider advertises (" + string.Join(", ", list) + ")");
            return requested;
        }
        if (list == null) return DefaultAlgorithm;
        foreach (var alg in Algorithms)
            if (list.Contains(alg)) return alg;
        throw new ArgumentException("the provider advertises none of the algorithms the " + Describe() + " signs (" + string.Join(", ", Algorithms) + "); it advertises " + string.Join(", ", list));
    }

    /// <summary>A short description of the key, e.g. "RSA-3072 key", "P-256 key", "ML-DSA-65 key".</summary>
    public string Describe() => Kty switch
    {
        "RSA" => "RSA-" + rsa!.KeySize + " key",
        "AKP" => AkpAlg + " key",
        _ => Curve + " key",
    };

    // ------------------------------------------------------------------ public half

    /// <summary>
    /// The public JWK: RSA n/e, EC crv/x/y, OKP crv/x, or AKP alg/pub (composite: ML-DSA public key
    /// then the -07 traditional public key). No kid, use or alg except an AKP key's own alg.
    /// </summary>
    public JsonObject PublicJwk()
    {
        switch (Kty)
        {
            case "RSA":
            {
                var p = rsa!.ExportParameters(false);
                return new JsonObject { ["kty"] = "RSA", ["n"] = B64(Trim(p.Modulus!)), ["e"] = B64(Trim(p.Exponent!)) };
            }
            case "EC":
            {
                var (x, y) = EcPoint();
                return new JsonObject { ["kty"] = "EC", ["crv"] = Curve, ["x"] = B64(x), ["y"] = B64(y) };
            }
            case "OKP":
                return new JsonObject
                {
                    ["kty"] = "OKP", ["crv"] = Curve,
                    ["x"] = B64(ed25519 != null ? ed25519.GeneratePublicKey().GetEncoded() : ed448!.GeneratePublicKey().GetEncoded()),
                };
        }
        return new JsonObject { ["kty"] = "AKP", ["alg"] = AkpAlg, ["pub"] = B64(AkpPublic()) };
    }

    /// <summary>The RFC 7638 JWK thumbprint (SHA-256, base64url); for AKP over alg, kty, pub.</summary>
    public string Thumbprint()
    {
        var jwk = PublicJwk();
        string S(string name) => jwk[name]!.GetValue<string>();
        var canonical = Kty switch
        {
            "RSA" => "{\"e\":\"" + S("e") + "\",\"kty\":\"RSA\",\"n\":\"" + S("n") + "\"}",
            "EC" => "{\"crv\":\"" + S("crv") + "\",\"kty\":\"EC\",\"x\":\"" + S("x") + "\",\"y\":\"" + S("y") + "\"}",
            "OKP" => "{\"crv\":\"" + S("crv") + "\",\"kty\":\"OKP\",\"x\":\"" + S("x") + "\"}",
            _ => "{\"alg\":\"" + S("alg") + "\",\"kty\":\"AKP\",\"pub\":\"" + S("pub") + "\"}",
        };
        return B64(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>The DER SubjectPublicKeyInfo (composites: RFC 10073 OID and the concatenated key).</summary>
    public byte[] SubjectPublicKeyInfo()
    {
        if (rsa != null) return rsa.ExportSubjectPublicKeyInfo();
        if (ec != null && mldsa == null) return ec.ExportSubjectPublicKeyInfo();
        if (Kty == "AKP" && Composites.TryGetValue(AkpAlg!, out var spec))
            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(spec.Oid)), AkpPublic()).GetEncoded();
        AsymmetricKeyParameter pub = k1 != null ? new ECPublicKeyParameters("EC", k1.Parameters.G.Multiply(k1.D).Normalize(), SecObjectIdentifiers.SecP256k1)
            : ed25519 != null ? ed25519.GeneratePublicKey()
            : ed448 != null ? ed448.GeneratePublicKey()
            : mldsa != null ? mldsa.GetPublicKey()
            : slhdsa!.GetPublicKey();
        return SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pub).GetEncoded();
    }

    /// <summary>The PKCS#8 PrivateKeyInfo (DER) of this key (composites: RFC 10073 OID, seed then traditional key).</summary>
    public byte[] ExportPkcs8()
    {
        if (rsa != null) return rsa.ExportPkcs8PrivateKey();
        if (ec != null && mldsa == null) return ec.ExportPkcs8PrivateKey();
        if (Kty == "AKP" && Composites.TryGetValue(AkpAlg!, out var spec))
            return new PrivateKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(spec.Oid)), new DerOctetString(CompositePrivate())).GetEncoded();
        if (k1 != null)
        {
            var structure = new ECPrivateKeyStructure(256, k1.D, SecObjectIdentifiers.SecP256k1);
            return new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, SecObjectIdentifiers.SecP256k1), structure).GetEncoded();
        }
        AsymmetricKeyParameter priv = ed25519 != null ? ed25519 : ed448 != null ? ed448 : mldsa != null ? mldsa : slhdsa!;
        return PrivateKeyInfoFactory.CreatePrivateKeyInfo(priv).GetEncoded();
    }

    /// <summary>The PKCS#8 PEM of this key.</summary>
    public string ExportPkcs8Pem() =>
        "-----BEGIN PRIVATE KEY-----\n" + Convert.ToBase64String(ExportPkcs8(), Base64FormattingOptions.InsertLineBreaks) + "\n-----END PRIVATE KEY-----\n";

    /// <summary>The private JWK (RSA, EC, OKP; AKP with priv = ML-DSA seed, SLH-DSA key, or composite seed || traditional key).</summary>
    public JsonObject PrivateJwk()
    {
        var jwk = PublicJwk();
        switch (Kty)
        {
            case "RSA":
            {
                var p = rsa!.ExportParameters(true);
                jwk["d"] = B64(p.D!); jwk["p"] = B64(p.P!); jwk["q"] = B64(p.Q!);
                jwk["dp"] = B64(p.DP!); jwk["dq"] = B64(p.DQ!); jwk["qi"] = B64(p.InverseQ!);
                break;
            }
            case "EC":
                jwk["d"] = B64(k1 != null ? Pad(k1.D.ToByteArrayUnsigned(), 32) : Pad(ec!.ExportParameters(true).D!, FieldSize(Curve!)));
                break;
            case "OKP":
                jwk["d"] = B64(ed25519 != null ? ed25519.GetEncoded() : ed448!.GetEncoded());
                break;
            default:
                jwk["priv"] = B64(Composites.ContainsKey(AkpAlg!) ? CompositePrivate() : mldsa != null ? mldsa.GetSeed() : slhdsa!.GetEncoded());
                break;
        }
        return jwk;
    }

    byte[] CompositePrivate()
    {
        var seed = mldsa!.GetSeed() ?? throw new InvalidOperationException("the ML-DSA half has no seed");
        byte[] trad = ed25519 != null ? ed25519.GetEncoded()
            : ed448 != null ? ed448.GetEncoded()
            : EcPrivateKeyNoPublic();
        return seed.Concat(trad).ToArray();
    }

    /// <summary>RFC 5915 ECPrivateKey with the curve OID and no publicKey (the -07 composite form).</summary>
    byte[] EcPrivateKeyNoPublic()
    {
        var size = FieldSize(Curve ?? TraditionalCurve());
        var d = new BcBigInteger(1, ec!.ExportParameters(true).D!);
        var oid = new DerObjectIdentifier(CurveOids.First(p => p.Value == TraditionalCurve()).Key);
        return new ECPrivateKeyStructure(size * 8, d, oid).GetEncoded();
    }

    string TraditionalCurve() => Composites[AkpAlg!].Traditional;

    byte[] AkpPublic()
    {
        if (slhdsa != null) return slhdsa.GetPublicKeyEncoded();
        var ml = mldsa!.GetPublicKeyEncoded();
        if (!Composites.TryGetValue(AkpAlg!, out var spec)) return ml;
        byte[] trad = spec.Traditional switch
        {
            "Ed25519" => ed25519!.GeneratePublicKey().GetEncoded(),
            "Ed448" => ed448!.GeneratePublicKey().GetEncoded(),
            _ => new byte[] { 0x04 }.Concat(EcPointConcat()).ToArray(),
        };
        return ml.Concat(trad).ToArray();
    }

    byte[] EcPointConcat()
    {
        var (x, y) = EcPoint();
        return x.Concat(y).ToArray();
    }

    (byte[] X, byte[] Y) EcPoint()
    {
        if (k1 != null)
        {
            var q = k1.Parameters.G.Multiply(k1.D).Normalize();
            return (Pad(q.AffineXCoord.ToBigInteger().ToByteArrayUnsigned(), 32), Pad(q.AffineYCoord.ToBigInteger().ToByteArrayUnsigned(), 32));
        }
        var p = ec!.ExportParameters(false);
        var size = (ec.KeySize + 7) / 8;
        return (Pad(p.Q.X!, size), Pad(p.Q.Y!, size));
    }

    // ------------------------------------------------------------------ signing

    /// <summary>
    /// Signs <paramref name="data"/> (the JWS signing input, or an RFC 9421 signature base) with
    /// <paramref name="alg"/>, in the JWS signature format: RSA modulus-length, ECDSA r || s,
    /// EdDSA, ML-DSA and SLH-DSA raw, composites ML-DSA || traditional (-07, DER ECDSA).
    /// </summary>
    public byte[] Sign(string alg, byte[] data)
    {
        if (!Algorithms.Contains(alg))
            throw new ArgumentException("the " + Describe() + " does not sign " + alg + "; it signs " + string.Join(", ", Algorithms));
        // RS*, PS* and ES* are Standard rows of AlgorithmTable: Microsoft.IdentityModel signs them
        // (JoseProviders.SignStandard). The rest is this file's own code.
        if (rsa != null)
            return JoseProviders.SignStandard(alg, rsa, data) ?? throw new ArgumentException(alg + " has no provider for an RSA key");
        if (k1 != null)
        {
            var signer = new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest()));
            signer.Init(true, k1);
            var rs = signer.GenerateSignature(SHA256.HashData(data));
            var n = k1.Parameters.N;
            var s = rs[1];
            if (s.CompareTo(n.ShiftRight(1)) > 0) s = n.Subtract(s);
            return Pad(rs[0].ToByteArrayUnsigned(), 32).Concat(Pad(s.ToByteArrayUnsigned(), 32)).ToArray();
        }
        if (Kty == "AKP" && Composites.TryGetValue(alg, out var spec))
        {
            var message = SignatureAlgorithms.CompositeMessage(alg, data)!;
            var mlSig = MlDsaSign(message, Encoding.ASCII.GetBytes(spec.Label));
            byte[] trad = spec.Traditional switch
            {
                "Ed25519" => Ed25519Sign(message),
                "Ed448" => Ed448Sign(message),
                _ => ec!.SignData(message, spec.Traditional == "P-256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence),
            };
            return mlSig.Concat(trad).ToArray();
        }
        if (ec != null) return JoseProviders.SignStandard(alg, ec, data) ?? throw new ArgumentException(alg + " has no provider for an EC key");
        if (ed25519 != null) return Ed25519Sign(data);
        if (ed448 != null) return Ed448Sign(data);
        if (mldsa != null) return MlDsaSign(data, null);
        var slh = new SlhDsaSigner(slhdsa!.Parameters, false);
        slh.Init(true, new ParametersWithRandom(slhdsa, Random));
        slh.BlockUpdate(data, 0, data.Length);
        return slh.GenerateSignature();
    }

    byte[] MlDsaSign(byte[] data, byte[]? context)
    {
        var signer = new MLDsaSigner(mldsa!.Parameters, false);
        ICipherParameters parameters = new ParametersWithRandom(mldsa, Random);
        if (context != null) parameters = new ParametersWithContext(parameters, context);
        signer.Init(true, parameters);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    byte[] Ed25519Sign(byte[] data)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, ed25519);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    byte[] Ed448Sign(byte[] data)
    {
        var signer = new Ed448Signer(Array.Empty<byte>());
        signer.Init(true, ed448);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    /// <summary>
    /// A compact JWS: <paramref name="header"/> (alg is set to <paramref name="alg"/>) and
    /// <paramref name="payload"/> octets, signed with this key.
    /// </summary>
    public string SignCompact(string alg, JsonObject header, byte[] payload)
    {
        header["alg"] = alg;
        var input = B64(Encoding.UTF8.GetBytes(header.ToJsonString())) + "." + B64(payload);
        return input + "." + B64(Sign(alg, Encoding.ASCII.GetBytes(input)));
    }

    // ------------------------------------------------------------------ helpers

    static int MlDsaPublicLength(string alg) => alg switch { "ML-DSA-44" => 1312, "ML-DSA-65" => 1952, _ => 2592 };

    static int FieldSize(string crv) => crv switch
    {
        "P-256" or "secp256k1" => 32,
        "P-384" => 48,
        "P-521" => 66,
        _ => throw new ArgumentException("unsupported curve " + crv),
    };

    static ECCurve NistCurve(string crv) => crv switch
    {
        "P-256" => ECCurve.NamedCurves.nistP256,
        "P-384" => ECCurve.NamedCurves.nistP384,
        _ => ECCurve.NamedCurves.nistP521,
    };

    static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static byte[] Trim(byte[] value)
    {
        var start = 0;
        while (start < value.Length - 1 && value[start] == 0) start++;
        return start == 0 ? value : value[start..];
    }

    static byte[] Pad(byte[] raw, int size)
    {
        if (raw.Length == size) return raw;
        if (raw.Length > size) return raw[(raw.Length - size)..];
        var output = new byte[size];
        Buffer.BlockCopy(raw, 0, output, size - raw.Length, raw.Length);
        return output;
    }
}
