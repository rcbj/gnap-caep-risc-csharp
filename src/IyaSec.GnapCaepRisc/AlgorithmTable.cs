// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

namespace IyaSec.Gnap;

/// <summary>Who implements an algorithm: a maintained standard library, or this library's own code.</summary>
internal enum CryptoProvider
{
    /// <summary>The standard library the row names does the cryptography.</summary>
    Standard,

    /// <summary>This library's own code does it, because no released standard library supports it yet.</summary>
    Iya,
}

/// <summary>
/// One algorithm: its kind (<see cref="AlgorithmTable.Jws"/>), its identifier (a JWS alg), its
/// provider, what implements it, and, for an Iya row, what has to be released before it can move
/// to a standard library.
/// </summary>
internal sealed record AlgorithmRow(string Kind, string Id, CryptoProvider Provider, string Implementation, string? MovesWhen);

/// <summary>
/// The algorithm table: the ONE place a provider is chosen for every algorithm this library
/// verifies or signs (JWS; this library decrypts nothing). <see cref="JoseProviders"/> reads it.
/// Moving an algorithm to the standard library is changing its row from
/// <see cref="CryptoProvider.Iya"/> to <see cref="CryptoProvider.Standard"/>; the tests list every
/// Iya row with what it waits for. Which algorithms are accepted at all is unchanged
/// (<see cref="SignatureAlgorithms"/>); this table only says who does them.
/// </summary>
internal static class AlgorithmTable
{
    public const string Jws = "jws";

    const string IdentityModel = "Microsoft.IdentityModel.JsonWebTokens 8.26.0 (JsonWebTokenHandler)";
    const string IdentityModelCustom = "JsonWebTokenHandler parses; our SignatureProvider (CustomCryptoProvider) over BouncyCastle";
    const string NoEdDsa = "a Microsoft.IdentityModel release with EdDSA (RFC 8037) on every OS .NET 10 runs on; 8.26.0 has none";
    const string NoK1 = "a Microsoft.IdentityModel release with ES256K (RFC 8812); 8.26.0 has none";
    const string NoMlDsa = "a Microsoft.IdentityModel release that verifies ML-DSA (RFC 9964) AKP keys without OpenSSL 3.5; 8.26.0 has none";
    const string NoSlhDsa = "a Microsoft.IdentityModel release with SLH-DSA once the JOSE name is registered; 8.26.0 has none";
    const string NoComposite = "a Microsoft.IdentityModel release with draft-ietf-jose-pq-composite-sigs once it is an RFC; 8.26.0 has none";

    static AlgorithmRow S(string kind, string id, string implementation) => new(kind, id, CryptoProvider.Standard, implementation, null);

    static AlgorithmRow I(string kind, string id, string implementation, string movesWhen) => new(kind, id, CryptoProvider.Iya, implementation, movesWhen);

    /// <summary>Every row. An identifier appears once per kind.</summary>
    public static readonly IReadOnlyList<AlgorithmRow> Rows = Build();

    static IReadOnlyList<AlgorithmRow> Build()
    {
        var rows = new List<AlgorithmRow>
        {
            S(Jws, "RS256", IdentityModel), S(Jws, "RS384", IdentityModel), S(Jws, "RS512", IdentityModel),
            S(Jws, "PS256", IdentityModel), S(Jws, "PS384", IdentityModel), S(Jws, "PS512", IdentityModel),
            S(Jws, "ES256", IdentityModel), S(Jws, "ES384", IdentityModel), S(Jws, "ES512", IdentityModel),
            I(Jws, "ES256K", IdentityModelCustom, NoK1),
            I(Jws, "EdDSA", IdentityModelCustom, NoEdDsa),
            I(Jws, "Ed25519", IdentityModelCustom, NoEdDsa),
            I(Jws, "ML-DSA-44", IdentityModelCustom, NoMlDsa),
            I(Jws, "ML-DSA-65", IdentityModelCustom, NoMlDsa),
            I(Jws, "ML-DSA-87", IdentityModelCustom, NoMlDsa),
            I(Jws, "SLH-DSA-SHA2-128s", IdentityModelCustom, NoSlhDsa),
            I(Jws, "SLH-DSA-SHAKE-128s", IdentityModelCustom, NoSlhDsa),
            I(Jws, "ML-DSA-44-ES256", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-65-ES256", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-65-ES384", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-87-ES384", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-44-Ed25519", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-65-Ed25519", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-87-Ed448", IdentityModelCustom, NoComposite),
        };
        return rows;
    }

    static readonly Dictionary<(string, string), AlgorithmRow> ById = Rows.ToDictionary(row => (row.Kind, row.Id));

    /// <summary>True when the table has a row for <paramref name="id"/> of <paramref name="kind"/>.</summary>
    public static bool Has(string kind, string? id) => id != null && ById.ContainsKey((kind, id));

    /// <summary>The provider of <paramref name="id"/>; throws for an identifier with no row (a programming error).</summary>
    public static CryptoProvider Of(string kind, string id) =>
        ById.TryGetValue((kind, id), out var row) ? row.Provider : throw new KeyNotFoundException("no " + kind + " row for " + id);
}
