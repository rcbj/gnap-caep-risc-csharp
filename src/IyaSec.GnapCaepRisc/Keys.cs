// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace IyaSec.Gnap;

public sealed class ClientKey
{
    public string Proof { get; init; }
    /// <summary>The key that signs the httpsig and jwsd proofs (and, for mtls, the TLS handshake).</summary>
    public JwsSigningKey Signer { get; init; }
    public ECDsa Ec => Signer?.Ec;
    public RSA Rsa => Signer?.Rsa;
    public string Thumb { get; init; }
    public string Alg { get; init; }
    public string Kid { get; init; }
    public JsonObject Jwk { get; init; }
    public string CertPem { get; init; }
    public string ChainPem { get; init; }

    public string PrivatePem() => Signer.ExportPkcs8Pem();
}

public static class Keys
{
    public static readonly string[] Proofs = { "mtls", "httpsig", "jwsd" };
    static readonly Regex CertRe = new(@"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----", RegexOptions.Compiled);

    public static string Pem(string label, byte[] der)
    {
        var body = Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks);
        return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
    }

    public static ClientKey Load(string privatePem, string certificatePem, string proof) => Load(privatePem, certificatePem, proof, null);

    /// <summary>
    /// Loads the client instance key: a PEM private key (PKCS#8, SEC 1 or PKCS#1) or a private JWK
    /// (RSA, EC, OKP, or AKP for ML-DSA, SLH-DSA and the composites). <paramref name="keyAlg"/>
    /// chooses among the algorithms the key signs (an RSA key: RS256/384/512, PS256/384/512);
    /// without it the key decides (RS256, ES256/384/512, ES256K, EdDSA, or the AKP key's alg).
    /// </summary>
    public static ClientKey Load(string privatePem, string certificatePem, string proof, string keyAlg)
    {
        JwsSigningKey signer;
        string alg;
        try
        {
            signer = JwsSigningKey.Parse(privatePem);
            alg = signer.Choose(keyAlg, null, "keyAlg");
        }
        catch (ArgumentException err) { throw new GnapException("config", "the private key could not be used: " + err.Message, err); }
        var jwk = signer.PublicJwk();
        jwk["alg"] = alg;
        jwk["kid"] = signer.Thumbprint();
        System.Security.Cryptography.X509Certificates.X509Certificate2 cert = null;
        if (!string.IsNullOrWhiteSpace(certificatePem))
        {
            cert = ParseCert(certificatePem);
            if (!signer.SubjectPublicKeyInfo().AsSpan().SequenceEqual(cert.PublicKey.ExportSubjectPublicKeyInfo()))
                throw new GnapException("config", "the certificate is not the public half of the private key");
        }
        var chosen = proof;
        if (string.IsNullOrEmpty(chosen)) chosen = cert != null ? "mtls" : "httpsig";
        if (chosen == "mtls" && !signer.UsableForTls)
            throw new GnapException("config", "keyProof \"mtls\" needs an RSA or EC P-256/P-384/P-521 key: .NET TLS cannot present a client certificate for the " + signer.Describe());
        if (chosen == "mtls" && cert == null)
            throw new GnapException("config", "keyProof \"mtls\" needs certificate");
        var kid = jwk["kid"]!.GetValue<string>();
        if (chosen == "mtls")
        {
            var blocks = CertRe.Matches(certificatePem).Select(m => m.Value).ToList();
            var leaf = (blocks.Count > 0 ? blocks[0] : certificatePem).Trim() + "\n";
            var chain = blocks.Count == 0 ? new List<string> { certificatePem } : blocks;
            return new ClientKey
            {
                Proof = "mtls", Signer = signer, Thumb = JsonUtil.B64Url(SHA256.HashData(cert.RawData)),
                Alg = alg, Kid = kid, Jwk = jwk, CertPem = leaf,
                ChainPem = string.Join("\n", chain.Select(b => b.Trim())) + "\n"
            };
        }
        return new ClientKey
        {
            Proof = chosen, Signer = signer, Thumb = kid, Alg = alg, Kid = kid, Jwk = jwk,
            CertPem = certificatePem ?? ""
        };
    }

    public static JsonObject PublicKeyObject(ClientKey key)
    {
        if (key.Proof == "mtls")
        {
            if (string.IsNullOrWhiteSpace(key.CertPem))
                throw new GnapException("config", "mutual TLS needs the client certificate");
            return new JsonObject { ["proof"] = "mtls", ["cert"] = key.CertPem.Trim() };
        }
        var jwk = new JsonObject { ["kty"] = key.Jwk["kty"]!.GetValue<string>() };
        foreach (var name in new[] { "crv", "x", "y", "n", "e", "pub" })
            if (key.Jwk[name] != null) jwk[name] = key.Jwk[name]!.GetValue<string>();
        jwk["alg"] = key.Alg;
        jwk["kid"] = key.Kid;
        return new JsonObject { ["proof"] = key.Proof, ["jwk"] = jwk };
    }

    /// <summary>
    /// Signs an httpsig signature base or a jwsd signing input with the key's algorithm
    /// (<see cref="ClientKey.Alg"/>), in the JWS signature format (RFC 9421 section 3.3.7 uses the
    /// same octets for a JWS-named algorithm).
    /// </summary>
    public static byte[] Sign(ClientKey key, byte[] data)
    {
        if (key.Signer == null) throw new GnapException("config", "a key of this type is not a GNAP client key this library loads");
        try { return key.Signer.Sign(key.Alg, data); }
        catch (ArgumentException err) { throw new GnapException("config", err.Message, err); }
    }

    /// <summary>
    /// Verifies a JWS signature with one published JWK, by every algorithm in
    /// <see cref="SignatureAlgorithms.Jws"/>: RSA, ECDSA (P-256/384/521, secp256k1), EdDSA on
    /// Ed25519 or Ed448 (the key's crv decides), ML-DSA, SLH-DSA and composite ML-DSA.
    /// </summary>
    public static bool Verify(JsonObject jwk, string alg, byte[] data, byte[] signature) =>
        SignatureAlgorithms.VerifyJws(alg, name => JsonUtil.Str(jwk[name]), data, signature);

    public static string Fingerprint(System.Security.Cryptography.X509Certificates.X509Certificate2 cert)
    {
        var sum = SHA256.HashData(cert.RawData);
        return string.Join(":", sum.Select(b => b.ToString("X2")));
    }

    static System.Security.Cryptography.X509Certificates.X509Certificate2 ParseCert(string text)
    {
        try { return System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(text); }
        catch (Exception err) { throw new GnapException("config", "the certificate could not be read: " + err.Message, err); }
    }

    /// <summary>The RFC 7638 thumbprint of a public JWK (RSA, EC, OKP, or AKP over alg, kty, pub).</summary>
    public static string Thumb(JsonObject jwk)
    {
        var kty = jwk["kty"]!.GetValue<string>();
        string raw = kty switch
        {
            "EC" => "{\"crv\":\"" + jwk["crv"]!.GetValue<string>() + "\",\"kty\":\"EC\",\"x\":\"" + jwk["x"]!.GetValue<string>() + "\",\"y\":\"" + jwk["y"]!.GetValue<string>() + "\"}",
            "RSA" => "{\"e\":\"" + jwk["e"]!.GetValue<string>() + "\",\"kty\":\"RSA\",\"n\":\"" + jwk["n"]!.GetValue<string>() + "\"}",
            "OKP" => "{\"crv\":\"" + jwk["crv"]!.GetValue<string>() + "\",\"kty\":\"OKP\",\"x\":\"" + jwk["x"]!.GetValue<string>() + "\"}",
            "AKP" => "{\"alg\":\"" + jwk["alg"]!.GetValue<string>() + "\",\"kty\":\"AKP\",\"pub\":\"" + jwk["pub"]!.GetValue<string>() + "\"}",
            _ => throw new GnapException("config", "a " + kty + " key is not a GNAP client key this library loads")
        };
        return JsonUtil.B64Url(SHA256.HashData(Encoding.ASCII.GetBytes(raw)));
    }
}
