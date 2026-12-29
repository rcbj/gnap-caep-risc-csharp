// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace IyaSec.Gnap;

/// <summary>
/// The JOSE providers. A JWS is parsed and validated by Microsoft.IdentityModel's
/// <see cref="JsonWebTokenHandler"/> (header, the algorithm allow-list, key selection, the
/// signature check); the algorithms it does not implement (ES256K, EdDSA, ML-DSA, SLH-DSA, the
/// composites: the <see cref="CryptoProvider.Iya"/> rows of <see cref="AlgorithmTable"/>) are
/// plugged into it through <see cref="CryptoProviderFactory.CustomCryptoProvider"/>, as a
/// <see cref="SignatureProvider"/> over this library's own code in <see cref="SignatureAlgorithms"/>.
/// So the handler parses every token, and moving an algorithm to the standard library is one row
/// of the table. The caller's policy (which keys may be tried, RSA of 2048 bits or more, the EC
/// curve and the AKP alg of the key, crit and none refused) stays above both providers, in
/// <see cref="SignatureAlgorithms.JwkFits"/> and the caller. The factory and the handler are built
/// once and never changed, so concurrent verifications share them safely.
/// This file is the same in the four C# libraries; the HMAC and key-in-hand methods are used
/// by the OpenID Connect and GNAP ones.
/// </summary>
public static class JoseProviders
{
    /// <summary>The one factory: no provider cache (two transmitters may reuse a kid), our provider for the Iya rows.</summary>
    static readonly CryptoProviderFactory Factory = new()
    {
        CacheSignatureProviders = false,
        CustomCryptoProvider = new IyaJoseCryptoProvider(),
    };

    static readonly JsonWebTokenHandler Handler = new() { MapInboundClaims = false };

    /// <summary>
    /// Validates the compact JWS <paramref name="token"/>, signed with <paramref name="alg"/>, with
    /// each of <paramref name="keys"/> (public JWK members, already chosen by the caller's policy)
    /// through <see cref="JsonWebTokenHandler"/>. Returns the index of the key that verified, or -1.
    /// Nothing about the claims is checked here: the caller checks them, as before. Never throws.
    /// </summary>
    public static int VerifyCompact(string token, string alg, IReadOnlyList<Func<string, string?>> keys)
    {
        if (!SignatureAlgorithms.Jws.Contains(alg)) return -1;
        // Every segment is decoded strictly (no padding, zero unused bits) before the handler sees it.
        var segments = token.Split('.');
        if (segments.Length != 3 || segments.Any(segment => SignatureAlgorithms.B64Url(segment) == null)) return -1;
        var candidates = new List<SecurityKey>();
        for (var index = 0; index < keys.Count; index++)
            candidates.Add(new MemberJwk(keys[index], index));
        if (candidates.Count == 0) return -1;
        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            RequireExpirationTime = false,
            RequireAudience = false,
            ValidateIssuerSigningKey = false,
            ValidateTokenReplay = false,
            RequireSignedTokens = true,
            TryAllIssuerSigningKeys = true,
            ValidAlgorithms = SignatureAlgorithms.Jws,
            IssuerSigningKeys = candidates,
            CryptoProviderFactory = Factory,
        };
        try
        {
            var result = Handler.ValidateTokenAsync(token, parameters).GetAwaiter().GetResult();
            if (!result.IsValid || result.SecurityToken is not JsonWebToken verified || verified.Alg != alg) return -1;
            return verified.SigningKey is MemberJwk used ? used.Index : -1;
        }
        catch (Exception)
        {
            return -1;
        }
    }

    /// <summary>
    /// Validates the compact JWS <paramref name="token"/>, MACed with HS256, HS384 or HS512, with
    /// <paramref name="secret"/> through <see cref="JsonWebTokenHandler"/>. The caller has checked
    /// the secret's length (RFC 7518 section 3.2) and that HMAC is allowed at all. Never throws.
    /// </summary>
    public static bool VerifyHmacCompact(string token, string alg, byte[] secret)
    {
        if (alg is not ("HS256" or "HS384" or "HS512") || secret.Length == 0) return false;
        var segments = token.Split('.');
        if (segments.Length != 3 || segments.Any(segment => SignatureAlgorithms.B64Url(segment) == null)) return false;
        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            RequireExpirationTime = false,
            RequireAudience = false,
            ValidateIssuerSigningKey = false,
            ValidateTokenReplay = false,
            RequireSignedTokens = true,
            ValidAlgorithms = new[] { alg },
            IssuerSigningKey = new SymmetricSecurityKey(secret),
            CryptoProviderFactory = Factory,
        };
        try
        {
            var result = Handler.ValidateTokenAsync(token, parameters).GetAwaiter().GetResult();
            return result.IsValid && result.SecurityToken is JsonWebToken verified && verified.Alg == alg;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// One HMAC JWS signature over <paramref name="input"/> through Microsoft.IdentityModel
    /// (a constant-time comparison). The caller has checked the secret's length. Never throws.
    /// </summary>
    public static bool VerifyHmacRaw(string alg, byte[] secret, byte[] input, byte[] signature)
    {
        if (alg is not ("HS256" or "HS384" or "HS512") || secret.Length == 0) return false;
        return VerifyWith(new SymmetricSecurityKey(secret), alg, input, signature);
    }

    /// <summary>
    /// One JWS signature over <paramref name="input"/> with an RSA or NIST-curve EC public key
    /// already in hand (a Standard row), through Microsoft.IdentityModel. Never throws.
    /// </summary>
    public static bool VerifyStandard(string alg, System.Security.Cryptography.AsymmetricAlgorithm key, byte[] input, byte[] signature)
    {
        if (!AlgorithmTable.Has(AlgorithmTable.Jws, alg) || AlgorithmTable.Of(AlgorithmTable.Jws, alg) != CryptoProvider.Standard) return false;
        SecurityKey securityKey;
        switch (key)
        {
            case System.Security.Cryptography.RSA rsa:
                if (rsa.KeySize < SignatureAlgorithms.MinRsaBits) return false;
                securityKey = new RsaSecurityKey(rsa);
                break;
            case System.Security.Cryptography.ECDsa ec:
                securityKey = new ECDsaSecurityKey(ec);
                break;
            default:
                return false;
        }
        return VerifyWith(securityKey, alg, input, signature);
    }

    static bool VerifyWith(SecurityKey key, string alg, byte[] input, byte[] signature)
    {
        try
        {
            var provider = Factory.CreateForVerifying(key, alg);
            try
            {
                return provider.Verify(input, signature);
            }
            finally
            {
                Factory.ReleaseSignatureProvider(provider);
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies one JWS signature over <paramref name="input"/> (the ASCII octets of
    /// <c>header.payload</c>) with one public JWK: the Standard rows through Microsoft.IdentityModel's
    /// <see cref="SignatureProvider"/>, the Iya rows through this library's own code. The caller has
    /// checked the key against the algorithm (<see cref="SignatureAlgorithms.JwkFits"/>). Never throws.
    /// </summary>
    public static bool VerifyRaw(string alg, Func<string, string?> member, byte[] input, byte[] signature)
    {
        try
        {
            if (AlgorithmTable.Of(AlgorithmTable.Jws, alg) == CryptoProvider.Iya)
                return SignatureAlgorithms.VerifyIya(alg, member, input, signature);
            var key = new MemberJwk(member, 0);
            var provider = Factory.CreateForVerifying(key, alg);
            try
            {
                return provider.Verify(input, signature);
            }
            finally
            {
                Factory.ReleaseSignatureProvider(provider);
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Signs <paramref name="input"/> with an RSA or NIST-curve EC private key through
    /// Microsoft.IdentityModel (a Standard row): RSASSA-PKCS1-v1_5, RSASSA-PSS (salt the hash
    /// length) or ECDSA as r || s. Null when <paramref name="alg"/> is not a Standard row.
    /// </summary>
    public static byte[]? SignStandard(string alg, System.Security.Cryptography.AsymmetricAlgorithm key, byte[] input)
    {
        if (AlgorithmTable.Of(AlgorithmTable.Jws, alg) != CryptoProvider.Standard) return null;
        SecurityKey securityKey = key switch
        {
            System.Security.Cryptography.RSA rsa => new RsaSecurityKey(rsa),
            System.Security.Cryptography.ECDsa ec => new ECDsaSecurityKey(ec),
            _ => throw new ArgumentException("not an RSA or EC key"),
        };
        var provider = Factory.CreateForSigning(securityKey, alg);
        try
        {
            return provider.Sign(input);
        }
        finally
        {
            Factory.ReleaseSignatureProvider(provider);
        }
    }

    /// <summary>A public JWK the handler can hold, made from its members; the members are kept for our own provider.</summary>
    sealed class MemberJwk : JsonWebKey
    {
        internal Func<string, string?> Member { get; }
        internal int Index { get; }

        internal MemberJwk(Func<string, string?> member, int index)
        {
            Member = member;
            Index = index;
            Kty = member("kty") ?? "";
            Kid = member("kid");
            Crv = member("crv");
            X = member("x");
            Y = member("y");
            N = member("n");
            E = member("e");
        }
    }

    /// <summary>Hands the handler a provider of our own for the algorithms the table routes to Iya.</summary>
    sealed class IyaJoseCryptoProvider : ICryptoProvider
    {
        public bool IsSupportedAlgorithm(string algorithm, params object[] args) =>
            args.Length > 0 && args[0] is MemberJwk && SignatureAlgorithms.Jws.Contains(algorithm) &&
            AlgorithmTable.Of(AlgorithmTable.Jws, algorithm) == CryptoProvider.Iya;

        public object Create(string algorithm, params object[] args) => new IyaSignatureProvider((MemberJwk)args[0], algorithm);

        public void Release(object cryptoInstance)
        {
            if (cryptoInstance is IDisposable disposable) disposable.Dispose();
        }
    }

    /// <summary>Verifies with this library's own code (<see cref="SignatureAlgorithms.VerifyIya"/>); it never signs.</summary>
    sealed class IyaSignatureProvider : SignatureProvider
    {
        readonly MemberJwk jwk;

        internal IyaSignatureProvider(MemberJwk key, string algorithm) : base(key, algorithm)
        {
            jwk = key;
        }

        public override byte[] Sign(byte[] input) => throw new NotSupportedException("verification only");

        public override bool Verify(byte[] input, byte[] signature) =>
            SignatureAlgorithms.VerifyIya(Algorithm, jwk.Member, input, signature);

        public override bool Verify(byte[] input, int inputOffset, int inputLength, byte[] signature, int signatureOffset, int signatureLength) =>
            Verify(input.AsSpan(inputOffset, inputLength).ToArray(), signature.AsSpan(signatureOffset, signatureLength).ToArray());

        protected override void Dispose(bool disposing)
        {
        }
    }
}
