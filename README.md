# gnap-caep-risc

A server-side [GNAP](https://www.rfc-editor.org/rfc/rfc9635) client. The key is registered by value and proved with mutual TLS, an HTTP message signature, or a detached JWS. Access tokens are key-bound; a bearer token is refused. One Shared Signals poll stream carries CAEP and RISC events.

The private key stays in this process. The same `gnap.json` shape as the Python and Node libraries loads: the JSON keys are identical.

## Build and tests

```bash
docker build --target test .
```

The `test` stage runs `dotnet test --nologo` in `mcr.microsoft.com/dotnet/sdk:10.0`, then the Python tests of the install script's trust-chain step (`scripts/test_trust_chain.py`) of its password file (`scripts/test_password_file.py`: a generated test-user password is written to `demo/generated/<user>.password`, mode 0600, and only that path is printed), and of its transaction identifiers (`scripts/test_transaction_ids.py`, with the HTTP layer stubbed). GitHub Actions uses that command. Do not run the .NET SDK on the host. The demo image does not run the suite.

The embedded PEP is optional, as the Rust crate's `pep` feature. A plain build has none and refuses a `pep` section. `-p:IyaPep=true` builds it in from `IyaSec.IyaPep`, which `scripts/pack_iya_pep.sh` packs into `/nupkg` from the `iya-pep-csharp` commit in `iya-pep.commit` (never a branch). `nuget.config` restores that package only from `/nupkg`, and everything else from nuget.org. The `test` stage runs the suite with the PEP, where the PEP tests do not skip, and then without it. The demo `build` stage and `publish.yml` build with it. The released package carries `IyaSec.IyaPep.dll` itself. The engine is not vendored into this tree. See [docs/remote-pep.md](docs/remote-pep.md#building-with-the-pep).

`python3 scripts/live_iya_sts.py` is the live half. It starts a fresh iya-sts from its `main` branch in memory mode when `IYA_STS_URL` is unset (`IYA_STS_IMAGE` names an iya-sts image to start instead of building one). In a copy of the repository it makes the client key and its self-signed certificate with openssl in the `tools` stage, runs the install script `scripts/configure_iya_sts.py` (standard-library Python on the host), which registers the demo and writes iya-sts's listener CA trust chain to the `tlsCa` file, then builds the demo image, which carries that chain, and runs it with only the key and certificate mounted. The image command stays the demo's own. It signs in and requires a credential-change event and a session-revoked event on `GET /live-status`, then emits RISC account-disabled for the test account and requires it to end the local session. `LIVE_STS_PORT` (default 18523) and `LIVE_DEMO_PORT` (default 18623) choose the ports. It never binds port 3000 or 8081, or 18481 to 18495, and it runs no .NET on the host. Use a fresh iya-sts for every run. `--pep` (or `LIVE_PEP=1`) also checks the embedded PEP in central mode and then local mode, including `/attribute-protected`. `--ui` (or `LIVE_UI=1`) drives that through headless Chromium. The nightly workflow (`.github/workflows/nightly.yml`) runs the unit suite and this script at 07:30 UTC (`30 7 * * *`), without `--pep`, and on demand.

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

The grants in progress the client holds are sealed (AES-256-GCM, a random key held only in memory) under hashed keys, `EnsureFresh` rotates a grant once however many callers hold it, and no token or nonce is printed by `ToString`. [Token state the client holds](docs/token-cache.md) lists every default.

The client's calls are synchronous: `FinishRedirect` and `FinishPush` block the calling thread for the continuation request, and for the grant's `wait` (at most `maxWaitSec`) when the server asks the client to wait. In ASP.NET Core, call them from a handler that may block, or wrap them in `Task.Run`.

## Signals

`signals` omitted or `true` keeps CAEP and RISC on. The resolved configuration omits the key, fills `ssf` from `ssf.transmitter` or `transmitterIssuer`, and asks for `ssf.read` and `ssf.manage` when `access` does not say otherwise.

`signals: false` does not start the Shared Signals receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the GNAP access. The resolved configuration includes `signals: false`. If those two rights were the only ones, configuration fails and asks for another right the authorization server grants. Any other value fails with `signals must be true or false`.

`ssf.pollIntervalMs` is the poll interval in milliseconds. `SignalsReceiver.Stop` waits until the poll already in flight has finished.

`ReceiverOpt.OnUnauthorized` is called when the transmitter answers 401 to any of the receiver's calls: the token in `Headers` is no longer accepted (revoked, expired, or its grant finalized, for example after a CAEP session-revoked). It gets an `SsfUnauthorized` with `Status`, `Method`, `Url` and the `Authorization` header the call carried; `Carried(grant)` says whether that was the grant's token. Drop that grant there, and let `Headers` request a new one. The poll still fails with a `GnapException` (`Code` `ssf`, `Context` the status), and the next poll comes after the normal interval rather than the back-off. An exception the callback throws is logged. The demo drops its client-only grant this way, only when the refused call carried the grant it still holds.

`ssf.addSubjects` omitted or `true` adds each signed-in person to the stream and removes them after their last sign-out. `false` turns that off. Any other value fails with `ssf.addSubjects must be true or false`. The flag stays on `Config` and is not stored inside the `ssf` object. A refusal is reported once and does not fail the sign-in. When a PEP wants policy events, the receiver also adds the application itself and never removes it.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md).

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

In product mode iya-sts's `transactions.enforce` is `on`, and an operation `GET /admin-api` marks with a `transaction` (`roles/add-member`, and `users/set-password` when `GNAP_DEMO_USER_PASSWORD` replaces an existing user's password) needs an `Iya-Transaction-ID`. The install script reads that index once, and before each marked call creates a fresh identifier with `POST /admin-api/transactions` (`{"operation":"<operationId>","type":"api"}`) using the same token that makes the call, and sends it in that header. It never prints the identifier or its status handle. When the index cannot be read, or the create is refused (an iya-sts without [rcbj/iya-sts#2761](https://github.com/rcbj/iya-sts/issues/2761) answers 403 `transaction_forbidden`), the call goes without the header, which runs under `warn` or `off`. If iya-sts then answers `transaction_required`, the script stops and says to run an iya-sts that includes #2761, or to set the realm's `transactions.enforce` to `warn` (`POST /admin-api/config/set {"key":"transactions.enforce","value":"warn"}`).

The demo's cookies are `gnap_caep_risc_csharp_sid` (the sign-in) and `gnap_caep_risc_csharp_pending` (a sign-in in flight). Browsers do not separate cookies by port, so names of this repository's own keep two demos on one host from overwriting each other's sign-in.

`--dry-run` prints the admin API calls and sends nothing. When the `gnap-demo` container is running, its `PORT` wins over the shell `PORT`. The public URL default stays `http://localhost:3000`.

### The iya-sts TLS listener CA trust chain

`tlsCa` in `demo/gnap.json` is the trust store for iya-sts's TLS listener: the grant endpoint and the Shared Signals transmitter. Its default is `generated/idp-ca.pem`, relative to `demo/`. The install script sets it: `scripts/configure_iya_sts.py` fetches the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that document is missing, writes it to that file, and prints the path and the trust anchor's subject and SHA-256. The library takes the whole file as its trust store.

The demo image carries the chain from build time: `.dockerignore` admits `demo/generated/idp-ca.pem` and nothing else under `demo/generated`, and the Dockerfile's `COPY demo demo` puts it at `/app/demo/generated/idp-ca.pem`. A build before the install script has run still succeeds, without the file. Run the install script first, then build. After running it against a different iya-sts, rebuild the image (`docker compose up --build`). `docker-compose.yml` mounts only the client key and certificate. The container still refreshes the file from iya-sts when it starts (`scripts/trust_chain.py`), and keeps the built-in chain when that fails; `TLS_CA_REFRESH=0` turns that off, and the live script runs the demo that way.

The mtls proof presents its self-signed client certificate even when iya-sts's CertificateRequest names only iya-sts's own CA; .NET's `SslStream` sends the one configured certificate, and `TlsTests` holds that.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.
