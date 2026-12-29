---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

`SignatureAlgorithms.cs` verifies every signature iya-sts can put on what this library receives: the Security Event Tokens of the Shared Signals stream (`SignalsReceiver`) and the `id_token` assertion in a GNAP subject. Both go through `JwsVerify.Compact`, which accepts exactly the algorithms in `SignatureAlgorithms.Jws`:

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS384` | RSA-PSS, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS512` | RSA-PSS, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID token assertion | `EC` key, `crv` `P-256`; signature `r \|\| s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID token assertion | `EC` key, `crv` `P-384`; signature `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID token assertion | `EC` key, `crv` `P-521`; signature `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID token assertion | `EC` key, `crv` `secp256k1`; signature `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 and Ed448 | SETs, ID token assertion | `OKP` key; the key's `crv` decides, `Ed25519` or `Ed448` |
| `Ed25519` | EdDSA Ed25519 (RFC 9864) | SETs, ID token assertion | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key (RFC 9964) whose `alg` is `ML-DSA-44`; registered in RFC 9964 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-65`; registered in RFC 9964 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-87`; registered in RFC 9964 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHA2-128s`; JOSE post-quantum draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHAKE-128s`; JOSE post-quantum draft name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; draft-ietf-jose-pq-composite-sigs -03 and -07 name |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -07 name |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |

- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify, over `M' = Prefix || Label || 0x00 || PH(M)`. The ECDSA composites read both drafts' encodings: -07's `0x04 || x || y` key and DER signature, and -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered JOSE names (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys:** chosen by the header's `kid`; with no `kid`, every published key of the algorithm's `kty` is tried. A key must fit the algorithm: its `kty`, an `EC` key's `crv`, an `OKP` key's `crv` (`Ed448` only for `EdDSA`), an `AKP` key's `alg`, and a key's own `alg` and `use`, when present, must agree. RSA keys under 2048 bits are refused. The SET receiver fetches the JWKS once more when no key fits or none verifies.
- **Refused:** `none`, `HS256`/`HS384`/`HS512` and every other name not in the table, and a header with `crit`.
- **Runtime:** every JWS is parsed and validated by [Microsoft.IdentityModel.JsonWebTokens](https://www.nuget.org/packages/Microsoft.IdentityModel.JsonWebTokens) 8.26.0 (MIT, `JsonWebTokenHandler`), which also does the cryptography of RS*, PS* and ES256/384/512 (and the ECDSA half of a composite stays on .NET's `System.Security.Cryptography`). ES256K, EdDSA, Ed25519, ML-DSA, SLH-DSA and the composites are this library's own code over [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0 (MIT), plugged into the handler as a `SignatureProvider` (`CryptoProviderFactory.CustomCryptoProvider`): 8.26.0 has none of them, .NET 10 has no EdDSA, its `MLDsa` needs OpenSSL 3.5 or a recent Windows build (`MLDsa.IsSupported` is false on Ubuntu 24.04's OpenSSL 3.0 and on macOS), and its `SlhDsa` is still `[Experimental]` (SYSLIB5006). The key rules stay in this library, in front of both. The library targets `net10.0`; the test image is `mcr.microsoft.com/dotnet/sdk:10.0`.
- **Base64url:** every segment (header, payload, signature) and every JWK member is decoded strictly (RFC 7515 section 2): the URL-safe alphabet, no padding, and zero unused bits in the last character.
- **JWS size:** `JsonWebTokenHandler` reads tokens up to 2 MiB, the most this library's HTTP client reads from a response. The handler's own default is 250 KB.
- **Interop:** `SignatureVectorTests` runs every vector in `tests/IyaSec.GnapCaepRisc.Tests/vectors` (made by iya-sts's own signer) through `JwsVerify.Compact`: every valid one verifies, every invalid one is refused, and `EveryListedAlgorithmHasAVectorThatVerifies` fails if an algorithm in `SignatureAlgorithms.Jws` has no passing vector.

### Who implements each algorithm

`AlgorithmTable` (`AlgorithmTable.cs`) is the one place a provider is chosen, and `JoseProviders` reads it. A `standard` row is done by Microsoft.IdentityModel.JsonWebTokens 8.26.0; an `iya` row is this library's code, plugged into it, until a release supports it. Moving one is changing its row; `CryptoProviderTests` lists every `iya` row with what it waits for.

| `standard` | `iya` (and what it waits for) |
|---|---|
| `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512` | `ES256K` (RFC 8812), `EdDSA` and `Ed25519` (RFC 8037), `ML-DSA-44/65/87` (RFC 9964, without OpenSSL 3.5), `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, the composites (draft-ietf-jose-pq-composite-sigs): none is in 8.26.0 |

### Signed by the library

The library signs with one key: the client instance key (`privateKey`, with `certificate` for `mtls`), loaded by `Keys.Load` into a `JwsSigningKey` (`JwsSigningKey.cs`), which signs in exactly the formats the verifier above checks. The key decides the algorithm; `keyAlg` chooses among the algorithms the key can sign (only an RSA key has more than one), and a `keyAlg` the key cannot sign is refused when the configuration loads.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP request proof, `httpsig` (HTTP Message Signatures, RFC 9421; `Proofs.SignRequest`, `Keys.Sign`) | `RS256` (= RFC 9421 `rsa-v1_5-sha256`), `RS384`, `RS512`, `PS256`, `PS384`, `PS512` (`PS512` = `rsa-pss-sha512`; RSA-PSS salt = hash length), `ES256` (= `ecdsa-p256-sha256`), `ES384` (= `ecdsa-p384-sha384`), `ES512`, `ES256K`, `EdDSA` (Ed25519 = RFC 9421 `ed25519`, or Ed448), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`. **The post-quantum algorithms are pending rcbj/iya-sts#2709**: iya-sts 1.2.0 refuses every post-quantum GNAP key proof | the key's: `RS256` (RSA), `ES256` (P-256), `ES384` (P-384), `ES512` (P-521), `ES256K` (secp256k1), `EdDSA` (Ed25519, Ed448), the AKP key's `alg` | PEM: PKCS#8 (`PRIVATE KEY`: RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA, and the composites under their RFC 10073 OIDs), SEC 1 (`EC PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`); or a private JWK (RSA, EC, OKP, AKP with `priv`: the 32-octet ML-DSA seed, the 64-octet SLH-DSA key, or the composite's ML-DSA seed then its traditional key). RSA ≥ 2048 bits. The EC curve is read from its OID: P-256, P-384, P-521, secp256k1; brainpool and every other curve are refused, and so are X25519/X448 (key-agreement) keys | `keyProof` `httpsig` (the default when no `certificate` is given); `keyAlg` (optional; e.g. `PS256` for an RSA key). The JWK in the grant request carries the JWS `alg` and the `kid`; no `alg` signature parameter is sent (RFC 9635 forbids it; RFC 9421 §3.3.7 lets the key's JWS algorithm decide, which is how `ES512`, `ES256K`, `RS384`/`RS512`, `PS256`/`PS384` and the post-quantum names, which RFC 9421 does not register, are used). Signature octets are the JWS signature's (ECDSA `r \|\| s`; composites ML-DSA then the -07 traditional half). Label `sig1`; covered components `"@method" "@target-uri"`, then `"content-digest"` (RFC 9530, `sha-256`) when the request has a body, then `"authorization"` when the request carries a token; parameters `created`, `nonce` (16 random bytes), `keyid` (the key's RFC 7638 thumbprint) and `tag="gnap"` |
| GNAP request proof, `jwsd` (detached JWS, RFC 9635 §7.3.3; `Proofs.DetachedJws`) | the same 23 | as above | as above | `keyProof` `jwsd`; `keyAlg`. Header `alg`, `created`, `htm`, `kid`, `typ` `gnap-binding-jwsd`, `uri`, and `ath` (SHA-256 of the access token) when a token is sent; the payload is the base64url SHA-256 of the body (for every `alg`, as iya-sts computes it), sent attached, empty without a body. Sent as `Detached-JWS` |
| GNAP request proof, `mtls` (RFC 9635 §7.3.1) | the TLS client signature (.NET `SslStream`, TLS 1.2 or 1.3; `Http.ClientFor`) with the same key | — | RSA ≥ 2048 or EC P-256 / P-384 / P-521 only (what .NET TLS can present); the key of `certificate`, which must be the public half of `privateKey`. Any other key with `mtls` is refused at load | `keyProof` `mtls` (the default when `certificate` is given). The library signs nothing itself; the TLS handshake does |
| Embedded PEP's RFC 7523 assertion and DPoP proofs (only with a `pep` section) | signed by the `IyaSec.IyaPep` package, not by this library: `ES256` for its P-256 key, `RS256` for an RSA key of 2048 bits or more | `ES256` | EC P-256; RSA ≥ 2048 | `pep.assertionKey`; it must not be the client instance key ([docs/remote-pep.md](docs/remote-pep.md)) |

- Composites: `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384` and `ML-DSA-87-ES384` are signed in the draft-ietf-jose-pq-composite-sigs-07 encoding (the published key ends in the `0x04 || x || y` point, the ECDSA half is DER); `ML-DSA-44-Ed25519` is the same in -03 and -07; `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. The ML-DSA half uses the Label as its context. ML-DSA and SLH-DSA are pure, with an empty context, and hedged (randomized).
- Until rcbj/iya-sts#2709 is fixed, use `ES256` (the default for a P-256 key), `ES384`, `EdDSA` or an RSA algorithm with iya-sts. The harness check below shows exactly which proofs iya-sts accepts today.
- In product mode iya-sts accepts `ES256K` only where the realm lists it (`keys.signingAlgorithms` or `keys.acceptedSigningAlgorithms`).
- The provider: RS*, PS* and ES256/384/512 are signed by Microsoft.IdentityModel 8.26.0 (`JoseProviders.SignStandard`); ES256K, EdDSA, ML-DSA, SLH-DSA and the composites by this library's code over BouncyCastle.Cryptography 2.7.0 (MIT) (see *Who implements each algorithm*).
- Tested by `KeyProofSigningTests`: both proofs sign with every algorithm in `JwsSigningKey.Offered`, from a PEM key and from a JWK, and the library's own verifier accepts each signature; the test that fails if an offered algorithm has no passing test is `EveryOfferedAlgorithmIsOneTheLibraryVerifies`. With `OUTBOUND_ARTIFACTS=<dir>`, the test writes every proof in the input format of the iya-sts outbound harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`). Its result on this library: every classical proof (`RS*`, `PS*`, `ES*`, `ES256K` in development, `EdDSA` on Ed25519 and Ed448) is accepted; all 24 post-quantum proofs are refused, as rcbj/iya-sts#2709 records (expected to fail, marked as that known defect).
- The library signs no DPoP proof, no client assertion and no request object of its own: GNAP binds every request to the client instance key through the proof above.

## Encryption algorithms

This library performs no encryption or decryption. It sends and accepts no JWE, and it has no encryption key. TLS on the back channel is .NET's (`SocketsHttpHandler`, TLS 1.2 or 1.3, `Http`); the library only supplies the trust anchors (`tlsCa`) and, under `mtls`, the client certificate.

**Other cryptography:** RFC 7638 JWK thumbprints (SHA-256) as the key's `kid`; the `mtls` key's SHA-256 certificate thumbprint; the RFC 9635 §4.2.3 interaction finish hash (SHA-256 of the two nonces, `interact_ref` and the grant endpoint; `Proofs.InteractionHash`), compared in constant time (`CryptographicOperations.FixedTimeEquals`), with each used hash refused a second time; the client finish nonce (24 bytes) and the `httpsig` nonce (16 bytes) from `RandomNumberGenerator`; RFC 9530 `Content-Digest` `sha-256`; `jwsd`'s `ath` (SHA-256); a SHA-256 of the TLS settings as the key of the cached HTTP clients (`Http.ClientFor`, not a secret).
