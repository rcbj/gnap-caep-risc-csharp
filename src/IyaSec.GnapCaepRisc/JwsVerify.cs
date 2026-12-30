// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;

namespace IyaSec.Gnap;

public sealed class VerifiedJws
{
    public JsonObject Header { get; init; }
    public JsonObject Payload { get; init; }
}

public static class JwsVerify
{
    /// <summary>The algorithms this client verifies and the JWK kty each needs (<see cref="SignatureAlgorithms.Jws"/>).</summary>
    static readonly (string Alg, string Kty)[] Algs =
        SignatureAlgorithms.Jws.Select(alg => (alg, SignatureAlgorithms.JwsKeyType(alg))).ToArray();

    public static VerifiedJws Compact(string token, IReadOnlyList<JsonObject> keys)
    {
        var parts = (token ?? "").Split('.');
        if (parts.Length != 3 || parts.Any(string.IsNullOrEmpty))
            throw new GnapException("signature", "the token is not a compact JWS");
        JsonObject header;
        JsonObject payload;
        try
        {
            header = JsonUtil.Obj(JsonUtil.Parse(Encoding.UTF8.GetString(Strict(parts[0], "header"))));
            payload = JsonUtil.Obj(JsonUtil.Parse(Encoding.UTF8.GetString(Strict(parts[1], "payload"))));
        }
        catch (GnapException) { throw; }
        catch (Exception err) { throw new GnapException("signature", "the token's header or payload is not JSON", err); }
        if (header == null || payload == null) throw new GnapException("signature", "the token's header or payload is not a JSON object");
        var alg = JsonUtil.Str(header["alg"]) ?? "";
        var spec = Algs.FirstOrDefault(item => item.Alg == alg);
        if (spec.Alg == null)
        {
            var shown = alg == "" ? "(no alg)" : alg;
            throw new GnapException("signature", "the token is signed with " + shown + ", which this client does not verify (" + string.Join(", ", Algs.Select(a => a.Alg)) + ")");
        }
        if (header.ContainsKey("crit"))
            throw new GnapException("signature", "the token's header has a crit member this client does not understand");
        var kid = JsonUtil.Str(header["kid"]);
        var candidates = new List<JsonObject>();
        foreach (var key in keys)
        {
            if (kid != null && JsonUtil.Str(key["kid"]) != kid) continue;
            if (JsonUtil.Str(key["kty"]) != spec.Kty) continue;
            var use = JsonUtil.Str(key["use"]);
            if (!string.IsNullOrEmpty(use) && use != "sig") continue;
            var keyAlg = JsonUtil.Str(key["alg"]);
            if (!string.IsNullOrEmpty(keyAlg) && keyAlg != alg) continue;
            candidates.Add(key);
        }
        if (candidates.Count == 0)
            throw new GnapException("signature", "no " + spec.Kty + " signing key" + (kid == null ? "" : " with kid " + kid) + " was published");
        var signature = Strict(parts[2], "signature");
        // The key rules stay here and in SignatureAlgorithms.JwkFits, above both providers; each
        // candidate that passes them goes, in order, to JsonWebTokenHandler (JoseProviders, AlgorithmTable).
        foreach (var jwk in candidates)
        {
            Func<string, string?> member = name => JsonUtil.Str(jwk[name]);
            if (SignatureAlgorithms.JwkFits(alg, member, signature) && JoseProviders.VerifyCompact(token!, alg, new[] { member }) >= 0)
                return new VerifiedJws { Header = header, Payload = payload };
        }
        throw new GnapException("signature", "the token's signature does not verify against the published keys");
    }

    /// <summary>Strict base64url (RFC 7515 section 2): the URL-safe alphabet, no padding, and zero unused bits.</summary>
    static byte[] Strict(string value, string what) =>
        SignatureAlgorithms.B64Url(value) ?? throw new GnapException("signature", "the JWS " + what + " is not base64url");
}
