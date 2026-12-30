# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether the person a GNAP grant names may do something to a resource in your application, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is the shared [`iya-pep`](https://github.com/rcbj/iya-pep-csharp) package (`IyaSec.IyaPep`, assembly `IyaSec.IyaPep` 0.1.0). This library builds it from your configuration, turns a GNAP sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The engine is not copied into this repository.

The PEP never permits by default. A decision is a permit, a deny, or unavailable, and unavailable (no policy held yet, iya-sts unreachable or answering badly, or a fault while deciding) is a refusal. Every PEP failure is a 403: `Decision.HttpStatus` is 200 for a permit and 403 for a deny and for unavailable alike.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is unavailable, and any cached permit is dropped | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

`local` is the default when `mode` is omitted. Pick `central` when decisions are infrequent or must reflect a change immediately, and `local` when decisions are on a hot path or must survive a short outage. Both modes are meant to give the same answer for the same request. `local` maps the request through the realm's catalogue the way iya-sts does.

## Install

The engine is not copied into this repository. A configuration without a `pep` section does not start a PEP.

## Building with the PEP

The PEP is optional, as the Rust crate's `pep` feature is:

- **A plain build has no PEP.** `dotnet build` needs nothing beyond nuget.org. A configuration with a `pep` section is refused when it is resolved: `pep is configured, and this build has no embedded PEP (build IyaSec.GnapCaepRisc with -p:IyaPep=true; see docs/remote-pep.md)`. A `pep: null` is no section. `ConfigLoader.PepBuilt` says which build this is. Without the PEP, `GnapClient.Pep`, `Decide` and `DecideGrant`, `EmbeddedPep` and `SignalsReceiver.UsePep` do not exist.
- **`-p:IyaPep=true` builds it in** (the `IYA_PEP` constant, `Directory.Build.props`), against `IyaSec.IyaPep` packed from [iya-pep-csharp](https://github.com/rcbj/iya-pep-csharp) at the commit `iya-pep.commit` names. The pin is a full SHA, never a branch.

  ```sh
  sh scripts/pack_iya_pep.sh iya-pep.commit /nupkg
  dotnet build -p:IyaPep=true
  ```

  `nuget.config` lets `IyaSec.IyaPep` come only from `/nupkg`, never from nuget.org.
- **The images and the release build with it.** The test image runs the suite twice: with the PEP, where none of its tests is skipped, and then without it, where a `pep` section must be refused. The demo image is built with the PEP. `publish.yml` packs `IyaSec.IyaPep` the same way and packs this library with `-p:IyaPep=true`. The package carries `IyaSec.IyaPep.dll` in its own `lib` folder rather than depending on a package nuget.org does not serve.

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). The steps below use the management API; `$API` is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm) and `$TOKEN` a token for it with write access. Every step has a console equivalent, named after it.

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "$2" "$API/$1"; }
```

### 1. Register the application

Register the GNAP client in iya-sts as usual. `scripts/configure_iya_sts.py` does it for the demo, and with `--pep` (local) or `--pep central` does steps 2 to 6 for the demo too (see [The demo](#the-demo)). Note its identifier: it is the `application` the PEP is bound to (the configuration's own `application` by default).

### 2. Create the PEP's service account

The PEP signs in as a service account of its own, never as a person or as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

Console: **Users → New user** (tick **Service account**), then the `remote-peps` group's **Add member**.

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine:

```bash
openssl ecparam -name prime256v1 -genkey -noout | \
  openssl pkcs8 -topk8 -nocrypt -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-orders", csr: $csr, application: "<application id>"}')"
```

`application` binds the PEP to the application in the same call (`POST /admin-api/xacml/set-pep-application` does it on its own). An EC P-256 key is preferred; RSA of 2048 bits or more is accepted. **The key must be the PEP's own**: this library refuses a configuration where it is the client instance key (`privateKey`, behind every `httpsig`, `jwsd` or `mtls` proof).

Console: **Protocols → XACML → Remote PEPs**, **Certify the key**, then the PEP's Overview, **Embedded in an application**.

### 4. Declare the claims your policy reads

The PEP sends a subject's claims only through the realm's AuthZEN attribute catalogue: a claim with no catalogue row is not sent (iya-sts would refuse the whole request). Add one row per claim your policy uses, on **Protocols → XACML → AuthZEN** or with `POST /admin-api/xacml/authzen/set-attribute`. For example, to make `acr` available as `urn:example:acr`:

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

which is the row

| `object` | `property` | `attributeId` |
|---|---|---|
| `subject` | `acr` | `urn:example:acr` |

The same applies to `resource.properties`, `action.properties` and `context` members you put on an access. iya-sts's [AuthZEN page](https://rcbj.github.io/iya-sts/v1.2.0/authzen.html), *The realm's conversion rules*, describes the rows.

### 5. Write the policy

The policy that decides is the application's own fine-grained authorization policy when the application enforces fine-grained authorization, and otherwise the realm's root policy. A `local` PEP is sent that policy and everything it references, and nothing else. The subject's id arrives as XACML's `subject-id`, the action's name as `action-id` and the resource's id as `resource-id`. Anything else comes through the catalogue rows of step 4, or from iya-sts's PIP for attributes on the person's directory entry. The resource's type arrives as `urn:sts:xacml:authzen:resource-type`.

For an application that enforces no fine-grained authorization, a root that permits `read` on an `order` when the person's `acr` arrived, and denies everything else, can be written in ALFA (the console's **Policies** tab does the same):

```bash
api xacml/import-alfa "$(jq -n --arg alfa '
namespace orders {
    attribute act { category = actionCat
        id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }
    attribute rtype { category = resourceCat
        id = "urn:sts:xacml:authzen:resource-type" type = string }
    attribute acr { category = subjectCat id = "urn:example:acr" type = string }
    policy ordersRoot {
        id = "urn:example:orders"
        apply firstApplicable
        rule readOrder {
            permit
            target clause act == "read"
            target clause rtype == "order"
            condition integerGreaterThan(stringBagSize(acr), 0)
        }
        rule otherwise { deny }
    }
}' '{name: "orders", alfa: $alfa}')"
api xacml/set-root '{"name":"orders"}'
```

Every change to that policy, or to which policy is the root, is sent to a `local` PEP as `pep-policies-changed` (step 6).

### 6. (`local` with signals) let the event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed` to it. Otherwise the PEP doesn't hear of a change until its fallback poll, and the application's page in the console warns about it.

## Credentials

The application's own credentials are in the README: the client instance key and the key proofs it signs in [Signed by the library](algorithms.md#signed-by-the-library), the install script, its admin calls and the development/product differences in [Demo](../README.md#demo), and the trust material in [The iya-sts TLS listener CA trust chain](../README.md#the-iya-sts-tls-listener-ca-trust-chain). The PEP's are these:

- **Identity.** The PEP is a service account of its own (step 2): no password (`credential: none`), in `remote-peps`, bound to one application. It is never a person, and never the application.
- **The PEP key** (`pep.assertionKey`, relative to the configuration's directory):
  - **Type.** EC P-256, or RSA of 2048 bits or more.
  - **Made where it runs.** Only its certificate request leaves the machine (step 3), and the file should be readable by the application's user only. The demo's install script writes `generated/pep-key.pem` mode 0600 with `openssl`, never prints it, and `.dockerignore` keeps it out of the image.
  - **Registered by `issue-pep-credential`.** That call certifies the request, registers the key for the PEP's entry, and binds the PEP to the application.
- **What the key authenticates.** Each call the PEP makes starts from an RFC 7523 JWT assertion, signed with this key (`iss` and `sub` are the PEP's `name`), sent to the realm's `/oauth2/token` as client `clientId` (default `sts-remote-pep`). The answer is a DPoP-bound (RFC 9449) access token, and every call carries a DPoP proof signed with the same key. There is one token per audience:
  - `xacml:pep`: registration, heartbeat, catalogue and policy pulls, and `POST /xacml/pip`.
  - `xacml:pep-audit`: decision records.
  - `authzen:evaluate`: `central` evaluations.

  Tokens are renewed before they expire and are never logged. Without a token the call is not made, and a decision that needed it is unavailable (a 403).
- **It must not be the client instance key.** The library compares JWK thumbprints and refuses the configuration: `pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own`. The client instance key proves the application's GNAP requests and holds its grants; the PEP key proves a different principal with its own entry, group and binding. One key for both would make each usable as the other, and a rotation or compromise of either would hit both.
- **Rotation.** Make a new key, have it certified with `issue-pep-credential`, and replace the file. The PEP reads the file again when it changes, and a changed key drops every token it held. For the demo, delete `demo/generated/pep-key.pem` and run `configure_iya_sts.py --pep` again: it makes and certifies a new key and keeps the account.
- **Trust.** The PEP verifies iya-sts with `pep.tlsCa`, by default the library's `tlsCa` when that value is a PEM.

## Configure

Add a `pep` section to `gnap.json`. The JSON members are camelCase. The PEP is off unless the section is present. `new GnapClient` and `GnapClient.FromFile` start it. `ConfigLoader.Resolve` builds the PEP and does not start it. A start that fails is a configuration error.

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account (step 2). |
| `mode` | `local` | `local` (the PEP pulls its application's policies, caches them in memory and decides in process) or `central` (it asks iya-sts for every decision). |
| `assertionKey` | required | The PEP's private key in PEM. A relative path is read from the configuration file's directory, like `privateKey`. |
| `pdpUrl` | the iya-sts realm the grant endpoint belongs to: `https://sts/realm/acme/gnap` and `https://sts/realm/acme/as/gnap` give `https://sts/realm/acme`, and `https://sts/gnap` gives `https://sts` | iya-sts, with `/realm/<id>` for a realm. This is the grant endpoint's realm, not `idTokenIssuer`. |
| `application` | the configuration's `application` | The application the PEP is bound to (step 3). |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | on when this library has a Shared Signals transmitter configured | Whether a signal stream hands over policy-change events. Without one, `local` polls at `pollIntervalMs`. |
| `pollIntervalMs` | 15000 | `local` without a signal stream. |
| `fallbackPollMs` | 300000 | `local` with one, in case an event is lost. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 (off) | `central` only: reuse a permit for this long, at most 60000. The policy-change event clears it, and so does a failed evaluation or a failed heartbeat. |
| `permitCacheMaxEntries` | 10000 | `central` only: the most permits the cache holds, from 1 to 1000000. Over the cap the least recently used is evicted; expired permits are dropped when read and swept. |
| `supportedObligations` | `[]` | The obligation types your application discharges (see *Obligations*). |
| `decisionRecords` | `true` | `local`: send each decision to iya-sts's audit log. |
| `tlsCa` | the library's `tlsCa`, when that value contains a PEM | PEM trust anchors for iya-sts's TLS. |
| `timeoutMs` | 10000 | Per request to iya-sts. |

An unknown member is refused, so a misspelt one does not quietly fall back to a default. `permitCacheMs` above zero, or `mode` `local`, is what makes the receiver ask for policy-change events.

## Decide

```csharp
var gnap = GnapClient.FromFile("gnap.json"); // starts the PEP; local mode pulls
var access = EmbeddedPep.MakeAccess("read", "order", orderId);
var decision = gnap.DecideGrant(grant, access);
var status = decision.HttpStatus; // 200 for a permit, 403 for anything else
```

`EmbeddedPep.MakeAccess(action, resourceType, resourceId)` carries the AuthZEN action and resource. Pass action properties, resource properties or context as your policy needs them, each declared in the catalogue (step 4).

**The subject** comes from the sign-in, never from a request header:

- **id:** a non-empty `uid` taken from the grant's `account` subject identifier, else the ID token assertion's `username` claim, else `preferred_username`, else `sub` (kept even when empty).
- **properties:** the verified ID token claims. This library does not add `acr` or `amr` onto that map when the assertion omitted them.

Only the properties the catalogue declares are sent.

**Ended sessions.** `DecideGrant` is a deny without asking when the grant has no subject, this client revoked it, or its access token has expired (`ExpiresAt` at or before now). Rotate it with `EnsureFresh` first. Revoked continuation URIs are remembered, up to 10,000, oldest dropped first.

**Without a `pep` section**, every decision is unavailable (`no pep section is configured`). `Decide` does not throw: a PEP exception is unavailable.

**401** for nobody signed in is your question, asked before the PEP's. Take the PEP's HTTP status from `Decision.HttpStatus`.

### Obligations

A permit can carry obligations, which your application must carry out before it grants the access (for example a step-up to a stronger `acr`). The PEP only hands you obligations of types you list in `supportedObligations`. A permit carrying any other obligation is turned into a deny, so an obligation is never silently dropped. Advice can be ignored.

```json
"pep": { "name": "pep-orders", "assertionKey": "pep-key.pem", "supportedObligations": ["step-up"] }
```

## Receive policy-change events

In `local` mode, and in `central` mode with a permit cache, the PEP wants to hear when the policies change. The demo's receiver calls `UsePep` before `Start` when a PEP is configured.

The receiver then asks its stream for `urn:iya:sts:secevent:event-type:pep-policies-changed`, verifies each SET like every other one, and hands the event payload to the PEP. A stream that already exists is updated with `PATCH` to ask for the event too. If the transmitter refuses, the receiver still starts, the refusal is logged, and the stream is kept. The event is only a hint: the PEP pulls with its own credential and never trusts the event's contents.

The receiver also adds each signed-in person to its stream (Add Subject at sign-in, Remove Subject after their last sign-out). `ssf.addSubjects` defaults to true; `false` turns it off. A non-boolean value fails configuration with `ssf.addSubjects must be true or false`. The subject is `iss_sub` (the transmitter's issuer and the person's subject) when both are present, otherwise the lowercased email. A subject is removed only when no other tracked sign-in maps to it.

Because a stream that names subjects carries only events about them, a receiver whose PEP wants events also adds the application itself (`{"format": "opaque", "id": "<application>"}`) when it starts, and never removes it. That id is the `application` member of `pep-policies-changed`'s subject.

The receiver tells the PEP how its stream is doing: `requested` when the delivered or requested event list carries the policy event (an absent list counts as carried), `excluded` when the list is present and does not, `down` after a failed poll and once `stop()` is called. A later good poll restores the earlier state. While the stream is `down` the PEP polls its policies itself.

## Operate it

- **Health.** `EmbeddedPep.StatusView` reports `mode`, `registered`, `holdsPolicy`, `policyCount`, `eventsReceived`, `syncToken` and `lastError`. It holds no secret. `GET /live-status` includes that object, and the count of heartbeats that succeeded (`heartbeats`), under `pep` when a PEP is configured. `GET /pep-status` answers `{registered, mode, policy: {held}}` and is 401 without a session.
- **In the console.** The PEP appears under **Protocols → XACML → Remote PEPs** with its kind, application, mode and whether its stream carries policy-change events.
- **Rotating the key.** Generate a new key, certify it with `issue-pep-credential`, and replace the file.
- **Audit.** In `local` mode each decision can become an audit row in iya-sts. In `central` mode iya-sts records its own.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| Every decision unavailable, `registered` false, a problem mentioning 403 | The PEP's entry has no binding, or is bound to another application. Repeat step 3 with the right `application`. |
| Unavailable and a problem naming the token endpoint (`invalid_grant`) | The key isn't certified for this account, or the account isn't in `remote-peps` (steps 2 and 3). |
| Unavailable with no policy held yet (`local`) | The first pull hasn't succeeded. Check `lastError`: a 403 on the policy pull means the PEP isn't registered as an embedded `local` PEP bound to that application. |
| A registration refused with 400 | The iya-sts release doesn't support this PEP's protocol version. Upgrade iya-sts or this library. |
| Deny saying the evaluation was refused | A resource, action or context property you sent has no catalogue row (step 4). Subject claims without a row are dropped, not refused. |
| Deny although the policy should permit | The policy reads a claim that has no catalogue row, so it never arrives (step 4). Or a permit carried an obligation type missing from `supportedObligations`. |
| Policy changes take minutes to apply (`local`) | The stream doesn't carry the event: check `ssfAllowedEvents` (step 6) and the receiver log for a refused stream update. |
| The configuration is refused for the assertion key | It is the GNAP client instance key. The PEP needs a key of its own. |
| the image build cannot restore `IyaSec.IyaPep` | `/nupkg` was not packed from the commit `iya-pep.commit` names (`scripts/pack_iya_pep.sh`), or `nuget.config` does not name it. The test and build stages and `publish.yml` pack that commit. |

## Test that central and local agree

`tests/authzen_cases.json` is this library's AuthZEN table: catalogue rows, policies, people, and evaluation cases. `AuthzenTests` asks every case through `Decide` or `DecideGrant` in `local` mode against a stub realm. A textual `localDefect` or `knownLocalDefect` means any wrong answer is still that defect, and matching the table's expect fails so the mark comes off. An object defect is compared with its `local` member. `docker build --target test .` runs that file. Do not run the .NET SDK on the host. The PEP tests do not skip.

`python3 scripts/live_iya_sts.py --pep` is the live half for the demo, not a second copy of the table. It checks `central` and then `local` on the demo's own pages: `GET /orders/42` 200, `POST /orders/42` 403, and `GET /attribute-protected` 200 for the user whose `attr1` is `abc123` and 403 for `gnap-caep-risc-csharp-demo-denied`. It then flips the application's own policy to deny read and requires `local` to apply that through `pep-policies-changed`. iya-sts's stored XACML must equal `tests/demo_orders_policy.xml`. This repository does not run a separate live AuthZEN table. The demo image's command stays `dotnet`. Ports stay 18523 and 18623.

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

With a `pep` section, the demo protects `GET /orders/<id>` (a `read` on resource type `order`, permitted when `acr` is non-empty) and `GET /attribute-protected` (a `read` on `attribute-protected:attr1`, permitted when directory attribute `attr1` is `abc123`). Any other method on an order is a `write`, which the policy denies. 401 without a sign-in, 200 on a permit, and 403 on a deny and on unavailable. The signed-in home page shows the username (the `username` claim, then `preferred_username`, email, name, `uid`, and `sub` only after those), and the top bar links Attribute-protected and Order 42.

One command sets it up:

```bash
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json --pep central   # or --pep (local)
```

It registers the client, then does steps 2 to 6: the service account `pep-gnap-caep-risc-csharp-demo` (`--pep-name`), a key in `demo/generated/pep-key.pem`, certified and bound to the demo's application, the catalogue row `subject.acr` → `urn:example:acr`, and the application's own policy (PolicyId `urn:example:gnapdemo-orders`), which it enforces. The realm root is untouched. It writes `pep` (`name`, `mode`, `assertionKey`) into the configuration. Run again to switch the mode: the account and the key are kept. The policy is written again while its enforced PolicyId is this script's own, and left alone otherwise. The test user gets `attr1=abc123` with or without `--pep`, and `--dry-run` lists those two calls. Defining that custom attribute uses one token with `admin:read admin:security`. On an application that already exists, a single-valued attribute `/applications/add` refuses is sent to `/applications/set`.

Under product-mode PKI trust (`gnap.mtlsTrust` `pki`, or `auto` when the server's mode is `product`) and `keyProof` `mtls`, the same script asks `POST /admin-api/applications/issue-tls-client-certificate` for an EC P-256 client certificate, decrypts the key into `privateKey` (mode 0600), writes the certificate and chain, and registers `gnapKey`. A certificate that is already not self-signed is kept. Development `auto` stays pinned, so a memory-mode iya-sts does not take that path.

### Testing the protected pages

- **Unit** (`docker build --target test .`): `PepTests` covers the grant-endpoint realm, the subject id, the same-key refusal, ended grants, the revoked-URI cap, a local-mode stub that fails closed until a policy is held, and the receiver's subject and stream-state calls. `AuthzenTests` runs the AuthZEN table in local mode. Neither starts iya-sts. Neither skips.
- **Live** (`python3 scripts/live_iya_sts.py --pep`): a fresh iya-sts, the install script with `--pep central`, then the same image with a local copy of the configuration. Ports stay 18523 and 18623. It refuses 3000, 8081 and 18481–18495. It runs no .NET on the host.
- **Browser** (`python3 scripts/live_iya_sts.py --ui`): the install script with `--pep local`, then headless Chromium in the `ui-browser` image (`mcr.microsoft.com/playwright/python:v1.49.0-noble`). The allowed user gets 200 on both protected pages. The denied user, in a fresh browser context, gets 403 on `/attribute-protected`, 200 on `GET /orders/42`, and 403 on `POST /orders/42`. After sign-out both pages are 401.

The nightly workflow runs `python3 scripts/live_iya_sts.py` without `--pep`.

## See also

- [`iya-pep-csharp`](https://github.com/rcbj/iya-pep-csharp) at the commit in `iya-pep.commit`: the package this library references. Thumbprints are `SigningKey.PemThumbprint`; this library does not reimplement them.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html): the service's side of the binding, registration and the scoped pull.
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.
