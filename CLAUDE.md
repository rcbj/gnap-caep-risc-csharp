# gnap-caep-risc

Server-side GNAP client. The package is `IyaSec.GnapCaepRisc`. The namespace is `IyaSec.Gnap`.

```csharp
var client = GnapClient.FromFile("gnap.json");
var started = client.RequestGrant();
var done = client.FinishRedirect(query, new[] { started.Pending.Id });
```

`ConfigLoader.Resolve` loads the same JSON keys as the Python and Node libraries. Methods are `FromFile`, `RequestGrant`, and `FinishRedirect`.

## Tests

```bash
docker build --target test .
```

The `test` stage runs `dotnet test --nologo` in `mcr.microsoft.com/dotnet/sdk:10.0`. The PEP is optional (`-p:IyaPep=true`, `IYA_PEP`, `Directory.Build.props`); without it a `pep` section is refused (`ConfigLoader.PepNotBuilt`). That stage, the demo `build` stage and `publish.yml` pack `IyaSec.IyaPep` from the commit `iya-pep.commit` names into `/nupkg` with `scripts/pack_iya_pep.sh`; the test stage runs `dotnet test -p:IyaPep=true` and then `dotnet test` without it. The released package carries `IyaSec.IyaPep.dll` (`PrivateAssets="all"`). A fetch that fails is left failed. GitHub Actions uses `docker build --target test .`. Do not run the .NET SDK on the host. The demo image does not run the suite. `PepTests` and `AuthzenTests` do not skip.

Tests use an in-process stub on 127.0.0.1. They do not need a live authorization server. The test stage also runs `python3 -m unittest discover -s scripts -p 'test_*.py'`: `scripts/test_trust_chain.py` holds that the install script writes the whole listener chain to the `tlsCa` file; `scripts/test_password_file.py` holds that a generated test-user password goes to `demo/generated/<user>.password`, created 0600, and is never printed (only the path is). `TlsTests` holds that the library accepts that file as its trust store, and that the mtls proof presents its self-signed certificate when the server's CertificateRequest names only another CA (.NET sends it; Go did not, and needed a fix).

`python3 scripts/live_iya_sts.py` is the live half. It starts iya-sts unless `IYA_STS_URL` names one that is already running; `IYA_STS_IMAGE` starts a fresh container from that image instead of cloning and building `main`. iya-sts runs in memory mode with clustering and request workers off, published on `127.0.0.1:LIVE_STS_PORT` (default 18523). In a copy of the repository it builds the `tools` stage and makes the client key there as the invoking user, runs the install script on the host, builds the demo image (which must then hold the same chain file; the script checks), and runs it on `LIVE_DEMO_PORT` (default 18623) with host networking and only the key and certificate mounted. The image command stays `dotnet`. It never fetches the CA for the demo, rewrites `tlsCa`, or mounts a CA. It signs in through `/authn-api`, emits credential-change and then session-revoked, and checks both on `GET /live-status`. `--pep` adds the central-then-local demo checks, `/attribute-protected`, and the policy-change-via-event check, and mounts the PEP key read-only. `--ui` runs `scripts/live_ui_browser.py` in the Dockerfile `ui-browser` stage. Use a fresh iya-sts for every run: a second registration of the same application keeps the old key, and the grant then fails. It never binds port 3000 or 8081, or 18481 to 18495. `.github/workflows/nightly.yml` runs the unit suite and this script at 07:30 UTC (`30 7 * * *`), without `--pep`, and on demand. Do not add a schedule to `tests.yml`.

`scripts/configure_iya_sts.py` sends every `/admin-api` call through `admin_api()`, which reads `GET /admin-api` once and gives each operation marked with a `transaction` a fresh `Iya-Transaction-ID` from `POST /admin-api/transactions`, made with the same token as the call (iya-sts binds it to that token); it falls back to no header when the index or the create is refused, and stops with advice on `transaction_required`. The identifier is never printed. `scripts/test_transaction_ids.py` holds it. `ReceiverOpt.OnUnauthorized` reports a transmitter 401; the demo then drops its client-only grant (`DropAppGrant`), and `SsfTests` holds the 401, the new grant and the successful poll. The demo's cookies are `gnap_caep_risc_csharp_sid` and `gnap_caep_risc_csharp_pending`, unique to this repository.

`scripts/configure_iya_sts.py` continues when iya-sts refuses the `gnap_access_token` custom-claim set as "not one of" its sets; any other refusal stops it.

## The iya-sts TLS listener CA trust chain

`tlsCa` (default `generated/idp-ca.pem`, relative to `demo/`) is set by the install script, which writes the whole chain from `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root; the handshake's chain as a fallback) to that file. The demo image carries it from build time: `.dockerignore` admits only that file under `demo/generated`, and `COPY demo demo` takes it in; a build without it (CI, a fresh clone) succeeds. Rebuild the image after running the install script against a different iya-sts. The refresh at start stays, but is not the only way the chain gets in; `TLS_CA_REFRESH=0` turns it off, and the live script runs the demo that way and reports `tlsCaInImage`.

Signature algorithms: the README's [Signature algorithms](docs/algorithms.md#signature-algorithms) section is the one list of what the library verifies (Security Event Tokens and the GNAP `id_token` assertion, through `JwsVerify.Compact` and `SignatureAlgorithms.cs`), with its providers: `AlgorithmTable.cs` is the one place a provider is chosen per algorithm (Microsoft.IdentityModel.JsonWebTokens 8.26.0 for RS*, PS*, ES256/384/512; this library's code over BouncyCastle.Cryptography 2.7.0 for ES256K, EdDSA, ML-DSA, SLH-DSA and the composites), and `JoseProviders.cs` (the same in the four C# libraries) hands every JWS to `JsonWebTokenHandler`, with the Iya rows as a `CustomCryptoProvider`; `CryptoProviderTests` holds the Iya checklist, the strict base64url test and the concurrency test. Change it with the code. `SignatureAlgorithms.cs` is the same file in the four C# libraries; change it in all of them. `SignatureVectorTests` holds the section: it runs iya-sts's interop vectors in `tests/IyaSec.GnapCaepRisc.Tests/vectors` (data only; regenerate with `sig-interop-vectors/generate.mjs`) and fails when an algorithm in `SignatureAlgorithms.Jws` has no vector that verifies.

What the library signs and encrypts: the same README section's `### Signed by the library` (the GNAP key proofs `httpsig`, `jwsd` and `mtls` with the client instance key, from `Proofs.SignRequest`, `Proofs.DetachedJws`, `Keys.Load`, `Keys.Sign` and `JwsSigningKey.cs`: every algorithm in `JwsSigningKey.Offered`, chosen by the key and the optional `keyAlg`; the post-quantum ones are refused by iya-sts until rcbj/iya-sts#2709). `JwsSigningKey.cs` is the same file in the four C# libraries; change it in all of them. `KeyProofSigningTests` holds that table: it signs with every offered algorithm and verifies with `SignatureAlgorithms`, holds the key-loading regressions (curve by OID, RSA ≥ 2048, X25519/X448 refused, `keyAlg` reaches PS*/RS384/RS512, Ed25519 loads), and with `OUTBOUND_ARTIFACTS=<dir>` writes the proofs for the iya-sts outbound harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`; run it by hand, CI cannot). [Encryption algorithms](docs/algorithms.md#encryption-algorithms) section says there is no encryption or decryption and lists the other cryptography. Both are read from the code: change them when `Proofs`, `Keys` or `Http` change.

## Token state

`docs/token-cache.md` is the one description of the token state the client holds (keep it the only list). `TokenCache.cs` is the same file, namespace aside, in the four C# libraries (change it in all of them): the AES-256-GCM envelope, key providers, `TokenCacheSlots`, `TokenCacheOptions`, `ITokenCacheStore`, `MemoryTokenCacheStore`, and the opt-in `TokenCacheHardening`; `TokenCacheCoreTests.cs` is the same test in all four. Here it seals `GnapClient`'s grants in progress (`pending`, keyed by HMAC of the id, namespace `gnap-pending`, the application's context held beside it) under a per-client `MemoryCacheKeyProvider`; the revoked continuation URIs are kept as SHA-256; `EnsureFresh` rotates once per manage token (keyed by the HMAC of manage URI and token, striped locks, a memo of 1,000 rotations for an hour), so a rebuilt `Grant` rotates once too; `Match` opens and compares outside `gate` and claims under it; `Pending.Id` is 32 random bytes, never the client nonce (the nonces are internal); `Grant`, `Continuation` and `Pending` redact `ToString`. The library keeps no grant cache, so there is nothing for a Shared Signals event to remove; `TokenCacheClientTests.cs` covers the rest.

## Layout

- `src/IyaSec.GnapCaepRisc` the client, key proofs (mtls, httpsig, jwsd), `EmbeddedPep.cs` (the embedded PEP, which references `IyaSec.IyaPep` and does not vendor it), and one poll stream
- `tests/IyaSec.GnapCaepRisc.Tests` config, subject, client, TLS (client certificate, trust chain file), the Shared Signals receiver, `PepTests`, and `AuthzenTests` with `authzen_cases.json`
- `demo/IyaSec.GnapCaepRisc.Demo` the HTTP demo, including `/attribute-protected`, `/orders/{id}` and `/pep-status` when a `pep` section is configured; `demo/gnap.json` the sample configuration (no `pep` section until the install script's `--pep`)
- `docs/remote-pep.md` how to configure and call the embedded PEP
- `scripts/configure_iya_sts.py` registers the app, and with `--pep` the PEP account, key, catalogue row and policy (the install script); `scripts/redirects.py` and `scripts/trust_chain.py` support it; `scripts/test_trust_chain.py` tests the chain step; `scripts/test_password_file.py` tests the 0600 password file; `scripts/live_iya_sts.py` is the live sign-in; `scripts/live_ui_browser.py` is the Playwright check

## Demo

`docker compose up --build`. `PORT` defaults to 3000 and is the bind port. Loopback redirect and finish URLs follow `PORT`. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `ok`. Routes are ASP.NET Core endpoint routes (`MapGet`/`MapPost`), not an if-chain on the request method (CodeQL cs/user-controlled-bypass); a known path with another method answers 405. `GET /attribute-protected` and `GET /orders/{id}` are reads; `POST /orders/{id}` is a write. `GET /live-status` returns `signedIn`, `subject`, `receiver`, and each accepted event's `type` and `jti`, and a `pep` object when a PEP is configured; it carries no tokens. The subject shown is the assertion's `username`, then `preferred_username`, email, name, `uid`, and `sub` only after those. A session-revoked event ends the cookie sessions whose grant the receiver tracked; one that matched no tracked session still ends the demo's only local session. `ssf.pollIntervalMs` is a millisecond interval. `pdpUrl` is the grant endpoint's realm. The same-key refusal compares `SigningKey.PemThumbprint` of the client instance key with the PEP key.

## Signals

Omitted or `true` keeps CAEP and RISC on, and the resolved configuration omits `signals`. `false` does not start the receiver, does not require transmitter metadata, drops `ssf.read` and `ssf.manage`, and is kept on the resolved configuration. Anything else returns `signals must be true or false`. `SignalsReceiver.Stop` waits until the background poll has finished.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.

`develop` and `main` must be the same commit. A pull request merged into `main` publishes the package to nuget.org after the test workflow succeeds on that commit. A direct push does not. The key comes from nuget.org Trusted Publishing (`NuGet/login` trades the workflow's GitHub OIDC token for a one-hour API key); the `NUGET_USER` repository secret is the nuget.org profile name that owns the policy for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
