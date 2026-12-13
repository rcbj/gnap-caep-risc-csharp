# gnap-caep-risc

A server-side [GNAP](https://www.rfc-editor.org/rfc/rfc9635) client. The key is registered by value and proved with mutual TLS, an HTTP message signature, or a detached JWS. Access tokens are key-bound; a bearer token is refused. One Shared Signals poll stream carries CAEP and RISC events.

The private key stays in this process. The same `gnap.json` shape as the Python and Node libraries loads: the JSON keys are identical.

## Build and tests

```bash
docker build --target test .
```

The `test` stage runs `dotnet test --nologo` in `mcr.microsoft.com/dotnet/sdk:10.0`, then the Python tests of the install script's trust-chain step (`scripts/test_trust_chain.py`) and of its password file (`scripts/test_password_file.py`: a generated test-user password is written to `demo/generated/<user>.password`, mode 0600, and only that path is printed). GitHub Actions uses that command. Do not run the .NET SDK on the host. The demo image does not run the suite.

The embedded PEP is optional, as the Rust crate's `pep` feature. A plain build has none and refuses a `pep` section. `-p:IyaPep=true` builds it in from `IyaSec.IyaPep`, which `scripts/pack_iya_pep.sh` packs into `/nupkg` from the `iya-pep-csharp` commit in `iya-pep.commit` (never a branch). `nuget.config` restores that package only from `/nupkg`, and everything else from nuget.org. The `test` stage runs the suite with the PEP, where the PEP tests do not skip, and then without it. The demo `build` stage and `publish.yml` build with it. The released package carries `IyaSec.IyaPep.dll` itself. The engine is not vendored into this tree. See [docs/remote-pep.md](docs/remote-pep.md#building-with-the-pep).

`python3 scripts/live_iya_sts.py` is the live half. It starts a fresh iya-sts from its `main` branch in memory mode when `IYA_STS_URL` is unset (`IYA_STS_IMAGE` names an iya-sts image to start instead of building one). In a copy of the repository it makes the client key and its self-signed certificate with openssl in the `tools` stage, runs the install script `scripts/configure_iya_sts.py` (standard-library Python on the host), which registers the demo and writes iya-sts's listener CA trust chain to the `tlsCa` file, then builds the demo image, which carries that chain, and runs it with only the key and certificate mounted. The image command stays the demo's own. It signs in and requires a credential-change event and a session-revoked event on `GET /live-status`; the second ends the local session. `LIVE_STS_PORT` (default 18523) and `LIVE_DEMO_PORT` (default 18623) choose the ports. It never binds port 3000 or 8081, or 18481 to 18495, and it runs no .NET on the host. Use a fresh iya-sts for every run. `--pep` (or `LIVE_PEP=1`) also checks the embedded PEP in central mode and then local mode, including `/attribute-protected`. `--ui` (or `LIVE_UI=1`) drives that through headless Chromium. The nightly workflow (`.github/workflows/nightly.yml`) runs the unit suite and this script at 07:30 UTC (`30 7 * * *`), without `--pep`, and on demand.

Package id: `IyaSec.GnapCaepRisc`. Namespace: `IyaSec.Gnap`. A pull request merged into `main` publishes the package to nuget.org after the test workflow succeeds on that commit. A direct push does not. The key comes from nuget.org Trusted Publishing (`NuGet/login` trades the workflow's GitHub OIDC token for a one-hour API key); the `NUGET_USER` repository secret is the nuget.org profile name that owns the policy for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Three calls

```csharp
var client = GnapClient.FromFile("gnap.json");
var started = client.RequestGrant();
var done = client.FinishRedirect(query, new[] { started.Pending.Id });
```

`RequestGrant` returns a redirect and a pending grant. `FinishRedirect` checks the interaction hash against grants this process started, then continues the grant with the key proof. Pass the pending ids this browser was given.

`ConfigLoader.Resolve` loads the same document without starting a grant.

`RequestClientGrant(access)` asks for a client-only grant (RFC 9635 section 1.6.2): the application acting as itself, with no interaction and no subject. A Shared Signals receiver polls with that grant, never with a signed-in person's. iya-sts issues it when the application is marked `gnapSkipInteraction` (the setup script sets it).

## Thread safety

Build **one `GnapClient` and one `SignalsReceiver` per process** and share them across every request thread. Each browser's state (its pending grant ids, its grant) belongs in that browser's own session, never in a shared field.

| Object | Shared across threads? | |
|---|---|---|
| `GnapClient` | Yes | `RequestGrant`, `RequestClientGrant`, `FinishRedirect`, `FinishPush`, `Call`, `Rotate`, `Revoke` and `Decide` may run at once. An interaction finish is claimed under one lock: of several finishes of one interaction presented at once, exactly one continues the grant. Pending grants are per process, so a load balancer must send a browser's callback to the process that started its sign-in, or each process must be able to finish it. |
| `SignalsReceiver` | Yes | `Track`, `Untrack`, `On`, `PollOnce`, `Start` and `Stop` may run at once. |
| `Http` | Yes | One `HttpClient` per trust setting and host, reused for every call, its connections recycled every two minutes. `Send` blocks the calling thread; `SendAsync` does not. |
| `Grant`, `Pending`, `Finished` | No | Values for one sign-in. |

The client's calls are synchronous: `FinishRedirect` and `FinishPush` block the calling thread for the continuation request, and for the grant's `wait` (at most `maxWaitSec`) when the server asks the client to wait. In ASP.NET Core, call them from a handler that may block, or wrap them in `Task.Run`.

## Signals

`signals` omitted or `true` keeps CAEP and RISC on. The resolved configuration omits the key, fills `ssf` from `ssf.transmitter` or `transmitterIssuer`, and asks for `ssf.read` and `ssf.manage` when `access` does not say otherwise.

`signals: false` does not start the Shared Signals receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the GNAP access. The resolved configuration includes `signals: false`. If those two rights were the only ones, configuration fails and asks for another right the authorization server grants. Any other value fails with `signals must be true or false`.

`ssf.pollIntervalMs` is the poll interval in milliseconds. `SignalsReceiver.Stop` waits until the poll already in flight has finished.

`ssf.addSubjects` omitted or `true` adds each signed-in person to the stream and removes them after their last sign-out. `false` turns that off. Any other value fails with `ssf.addSubjects must be true or false`. The flag stays on `Config` and is not stored inside the `ssf` object. A refusal is reported once and does not fail the sign-in. When a PEP wants policy events, the receiver also adds the application itself and never removes it.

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
- **Runtime:** RSA, and ECDSA on P-256, P-384 and P-521 (also the ECDSA half of a composite), use .NET's own `System.Security.Cryptography`. Ed25519, Ed448, secp256k1, ML-DSA and SLH-DSA use [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0 (MIT): .NET 10 has no EdDSA, its `MLDsa` needs OpenSSL 3.5 or a recent Windows build (`MLDsa.IsSupported` is false on Ubuntu 24.04's OpenSSL 3.0 and on macOS), and its `SlhDsa` is still `[Experimental]` (SYSLIB5006). The library targets `net10.0`; the test image is `mcr.microsoft.com/dotnet/sdk:10.0`.
- **Interop:** `SignatureVectorTests` runs every vector in `tests/IyaSec.GnapCaepRisc.Tests/vectors` (made by iya-sts's own signer) through `JwsVerify.Compact`: every valid one verifies, every invalid one is refused, and `EveryListedAlgorithmHasAVectorThatVerifies` fails if an algorithm in `SignatureAlgorithms.Jws` has no passing vector.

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
- The runtime: RSA and NIST-curve ECDSA use .NET's `System.Security.Cryptography`; ES256K, EdDSA, ML-DSA, SLH-DSA and the composites use BouncyCastle.Cryptography 2.7.0 (MIT).
- Tested by `KeyProofSigningTests`: both proofs sign with every algorithm in `JwsSigningKey.Offered`, from a PEM key and from a JWK, and the library's own verifier accepts each signature; the test that fails if an offered algorithm has no passing test is `EveryOfferedAlgorithmIsOneTheLibraryVerifies`. With `OUTBOUND_ARTIFACTS=<dir>`, the test writes every proof in the input format of the iya-sts outbound harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`). Its result on this library: every classical proof (`RS*`, `PS*`, `ES*`, `ES256K` in development, `EdDSA` on Ed25519 and Ed448) is accepted; all 24 post-quantum proofs are refused, as rcbj/iya-sts#2709 records (expected to fail, marked as that known defect).
- The library signs no DPoP proof, no client assertion and no request object of its own: GNAP binds every request to the client instance key through the proof above.

## Encryption algorithms

This library performs no encryption or decryption. It sends and accepts no JWE, and it has no encryption key. TLS on the back channel is .NET's (`SocketsHttpHandler`, TLS 1.2 or 1.3, `Http`); the library only supplies the trust anchors (`tlsCa`) and, under `mtls`, the client certificate.

**Other cryptography:** RFC 7638 JWK thumbprints (SHA-256) as the key's `kid`; the `mtls` key's SHA-256 certificate thumbprint; the RFC 9635 §4.2.3 interaction finish hash (SHA-256 of the two nonces, `interact_ref` and the grant endpoint; `Proofs.InteractionHash`), compared in constant time (`CryptographicOperations.FixedTimeEquals`), with each used hash refused a second time; the client finish nonce (24 bytes) and the `httpsig` nonce (16 bytes) from `RandomNumberGenerator`; RFC 9530 `Content-Digest` `sha-256`; `jwsd`'s `ath` (SHA-256); a SHA-256 of the TLS settings as the key of the cached HTTP clients (`Http.ClientFor`, not a secret).

## Embedded PEP

Ask iya-sts whether a signed-in person may act on a resource. **[docs/remote-pep.md](docs/remote-pep.md)** is the full guide. [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The engine is [`iya-pep-csharp`](https://github.com/rcbj/iya-pep-csharp) at the commit in `iya-pep.commit`, built in with `-p:IyaPep=true`, namespace `IyaSec.IyaPep`. Thumbprints are `SigningKey.PemThumbprint`.

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```csharp
var decision = client.DecideGrant(grant, EmbeddedPep.MakeAccess("read", "order", orderId));
var status = decision.HttpStatus; // 200 for a permit, 403 for anything else
```

The section is off unless present. A section that names no `mode` is `local`. `pdpUrl` defaults to the grant endpoint's realm, not `idTokenIssuer`. The PEP's key must be its own: the comparison is the client instance key, and a match fails with `pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own`. Every PEP failure is a 403. The catalogue row the install script writes is `subject.acr` → `urn:example:acr`.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

```bash
docker compose up --build
```

`PORT` defaults to 3000 and is the bind port. Loopback finish and display URLs follow `PORT`. Any other host is left as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `ok`. `GET /live-status` is JSON for the sign-in in this browser and the Shared Signals events the demo has accepted: `signedIn`, `subject`, `receiver`, and events of `type` and `jti`. It does not include tokens. The home page has a sign-in control; `/login` starts a grant, `/callback` finishes it, and `POST /logout` signs out.

The shipped `demo/gnap.json` leaves `signals` on by omitting the key, and it has no `pep` section until `--pep` writes one. Key material is `file:` or `env:` and is not in the tree. Generate the client key first (openssl in the `tools` stage, which is what `scripts/live_iya_sts.py` does; the certificate subject is `CN=gnap-caep-risc-csharp-demo`). Then register the application. `--pep` is an option of that later step, not a step that has to run before the key exists:

```bash
ADMIN_API_CLIENT_SECRET=… python3 scripts/configure_iya_sts.py --config demo/gnap.json
ADMIN_API_CLIENT_SECRET=… python3 scripts/configure_iya_sts.py --config demo/gnap.json --pep
```

`--pep` is local when the mode is left out (`--pep central` asks iya-sts for every decision; `--pep-name` defaults to `pep-gnap-caep-risc-csharp-demo`). It creates the PEP service account, a P-256 key at `demo/generated/pep-key.pem` (mode 0600), the catalogue row `subject.acr`, and the application's own policy. `GET /attribute-protected` is 200 when `attr1` is `abc123`. `GET /orders/42` is 200 when `acr` is present. `POST /orders/42` is 403. Both pages are 401 signed out. The signed-in page shows the username, not `sub` alone. See [docs/remote-pep.md](docs/remote-pep.md).

Under product-mode PKI trust (`gnap.mtlsTrust` `pki`, or `auto` when `GET /mode` reports `product`) and `keyProof` `mtls`, the install script still calls `issue-tls-client-certificate` and replaces the generated key with the realm-issued certificate. The certificate's subject is the one the realm wrote. A certificate that is already not self-signed is kept.

`--dry-run` prints the admin API calls and sends nothing. When the `gnap-demo` container is running, its `PORT` wins over the shell `PORT`. The public URL default stays `http://localhost:3000`.

### The iya-sts TLS listener CA trust chain

`tlsCa` in `demo/gnap.json` is the trust store for iya-sts's TLS listener: the grant endpoint and the Shared Signals transmitter. Its default is `generated/idp-ca.pem`, relative to `demo/`. The install script sets it: `scripts/configure_iya_sts.py` fetches the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that document is missing, writes it to that file, and prints the path and the trust anchor's subject and SHA-256. The library takes the whole file as its trust store.

The demo image carries the chain from build time: `.dockerignore` admits `demo/generated/idp-ca.pem` and nothing else under `demo/generated`, and the Dockerfile's `COPY demo demo` puts it at `/app/demo/generated/idp-ca.pem`. A build before the install script has run still succeeds, without the file. Run the install script first, then build. After running it against a different iya-sts, rebuild the image (`docker compose up --build`). `docker-compose.yml` mounts only the client key and certificate. The container still refreshes the file from iya-sts when it starts (`scripts/trust_chain.py`), and keeps the built-in chain when that fails; `TLS_CA_REFRESH=0` turns that off, and the live script runs the demo that way.

The mtls proof presents its self-signed client certificate even when iya-sts's CertificateRequest names only iya-sts's own CA; .NET's `SslStream` sends the one configured certificate, and `TlsTests` holds that.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.
