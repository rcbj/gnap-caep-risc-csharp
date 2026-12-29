// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using IyaSec.Gnap;
using Xunit;

namespace IyaSec.Gnap.Tests;

/// <summary>Fixtures and checks the provider tests share.</summary>
static class ProviderFixtures
{
    static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// The key rules hold in every JoseProviders entry point, not only in the callers above them:
    /// RS256 with an RSA key of 1024 bits neither verifies nor signs where 2048 bits does, an
    /// algorithm with no row signs nothing.
    /// </summary>
    internal static void KeyRulesHold()
    {
        foreach (var (bits, fits) in new[] { (1024, false), (2048, true) })
        {
            using var rsa = RSA.Create(bits);
            var key = rsa.ExportParameters(false);
            var members = new Dictionary<string, string> { ["kty"] = "RSA", ["n"] = B64(key.Modulus!), ["e"] = B64(key.Exponent!) };
            Func<string, string?> member = name => members.GetValueOrDefault(name);
            var input = B64(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\"}")) + "." + B64(Encoding.UTF8.GetBytes("{\"n\":1}"));
            var signature = rsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            Assert.Equal(fits, JoseProviders.VerifyRaw("RS256", member, Encoding.ASCII.GetBytes(input), signature));
            Assert.Equal(fits, JoseProviders.VerifyCompact(input + "." + B64(signature), "RS256", new[] { member }) == 0);
            if (fits) Assert.NotNull(JoseProviders.SignStandard("RS256", rsa, new byte[] { 1 }));
            else Assert.Throws<ArgumentException>(() => JoseProviders.SignStandard("RS256", rsa, new byte[] { 1 }));
        }
        using (var anyKey = RSA.Create(2048))
            Assert.Null(JoseProviders.SignStandard("no-such-alg", anyKey, new byte[] { 1 }));
    }
}
