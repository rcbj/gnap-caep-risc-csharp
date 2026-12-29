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
/// <see cref="SignatureAlgorithms.JwkFits"/> and the caller, and every method here applies the key
/// rules again itself, so none of them verifies with a key the policy refuses. The factory and the handler are built
/// once and never changed, so concurrent verifications share them safely.
/// This file is the same in the four C# libraries, except that only the OpenID Connect one has the
/// HMAC and key-in-hand verification methods (VerifyHmacCompact, VerifyHmacRaw, VerifyStandard),
/// which only it uses.
/// </summary>
internal static class JoseProviders
{
    /// <summary>The one factory: no provider cache (two transmitters may reuse a kid), our provider for the Iya rows.</summary>
    static readonly CryptoProviderFactory Factory = new()
    {
        CacheSignatureProviders = false,
        CustomCryptoProvider = new IyaJoseCryptoProvider(),
    };

    /// <summary>
    /// The largest token the handler reads: 2 MiB, the most this library's HTTP client reads from
    /// any response, so no token that reaches it is refused for its size (the handler's own default
    /// is 250 KB). A post-quantum SET is a few tens of kilobytes.
    /// </summary>
    internal const int MaximumTokenSizeInBytes = 2 * 1024 * 1024;

    static readonly JsonWebTokenHandler Handler = new()
    {
        MapInboundClaims = false,
        MaximumTokenSizeInBytes = MaximumTokenSizeInBytes,
    };

    /// <summary>
    /// Validates the compact JWS <paramref name="token"/>, signed with <paramref name="alg"/>, with
    /// each of <paramref name="keys"/> (public JWK members, already chosen by the caller's policy)
    /// through <see cref="JsonWebTokenHandler"/>. Returns the index of the key that verified, or -1.
    /// Nothing about the claims is checked here: the caller checks them, as before. Never throws.
    /// </summary>
    internal static int VerifyCompact(string token, string alg, IReadOnlyList<Func<string, string?>> keys)
    {
        if (!SignatureAlgorithms.Jws.Contains(alg)) return -1;
        // Every segment is decoded strictly (no padding, zero unused bits) before the handler sees it.
        var segments = token.Split('.');
        if (segments.Length != 3 || segments.Any(segment => SignatureAlgorithms.B64Url(segment) == null)) return -1;
        var signature = SignatureAlgorithms.B64Url(segments[2])!;
        var candidates = new List<SecurityKey>();
        for (var index = 0; index < keys.Count; index++)
        {
            // The key rules, again: RSA of 2048 bits or more, the EC curve, the OKP crv, the AKP alg.
            if (SignatureAlgorithms.JwkFits(alg, keys[index], signature)) candidates.Add(new MemberJwk(keys[index], index));
        }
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
    /// The key rules for a key in hand: RSA of <see cref="SignatureAlgorithms.MinRsaBits"/> bits or
    /// more for RS* and PS*, and for ES256/384/512 an EC key of the algorithm's size (P-256, P-384,
    /// P-521). Null when the key does not fit.
    /// </summary>
    static SecurityKey? StandardKey(string alg, System.Security.Cryptography.AsymmetricAlgorithm key)
    {
        switch (key)
        {
            case System.Security.Cryptography.RSA rsa when alg[0] is 'R' or 'P':
                return rsa.KeySize >= SignatureAlgorithms.MinRsaBits ? new RsaSecurityKey(rsa) : null;
            case System.Security.Cryptography.ECDsa ec when alg.StartsWith("ES", StringComparison.Ordinal):
                return OnCurve(ec, alg) ? new ECDsaSecurityKey(ec) : null;
            default:
                return null;
        }
    }

    /// <summary>
    /// Whether an EC key is on the algorithm's NIST curve (ES256 P-256, ES384 P-384, ES512 P-521),
    /// read from the curve's OID, never from the key size alone (secp256k1 is 256 bits too).
    /// </summary>
    static bool OnCurve(System.Security.Cryptography.ECDsa ec, string alg)
    {
        var (oid, names) = alg switch
        {
            "ES256" => ("1.2.840.10045.3.1.7", new[] { "nistP256", "ECDSA_P256", "secp256r1", "prime256v1" }),
            "ES384" => ("1.3.132.0.34", new[] { "nistP384", "ECDSA_P384", "secp384r1" }),
            "ES512" => ("1.3.132.0.35", new[] { "nistP521", "ECDSA_P521", "secp521r1" }),
            _ => ("", Array.Empty<string>()),
        };
        if (oid.Length == 0) return false;
        try
        {
            var curve = ec.ExportParameters(false).Curve;
            if (!curve.IsNamed || curve.Oid == null) return false;
            return curve.Oid.Value == oid || (curve.Oid.Value == null && names.Contains(curve.Oid.FriendlyName));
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
    internal static bool VerifyRaw(string alg, Func<string, string?> member, byte[] input, byte[] signature)
    {
        try
        {
            if (!SignatureAlgorithms.JwkFits(alg, member, signature)) return false;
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
    internal static byte[]? SignStandard(string alg, System.Security.Cryptography.AsymmetricAlgorithm key, byte[] input)
    {
        if (!AlgorithmTable.Has(AlgorithmTable.Jws, alg) || AlgorithmTable.Of(AlgorithmTable.Jws, alg) != CryptoProvider.Standard) return null;
        var securityKey = StandardKey(alg, key) ?? throw new ArgumentException("the key does not fit " + alg + " (RSA of " + SignatureAlgorithms.MinRsaBits + " bits or more, or the algorithm's EC curve)");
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
