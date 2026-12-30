<!-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC -->
<!-- SPDX-License-Identifier: MIT -->

# Token state the client holds

The application holds its grants (`Grant`: the access token, the manage and continuation tokens) in its own session; this library keeps no cache of them. What `GnapClient` itself holds is the **grants in progress** between `RequestGrant` and `FinishRedirect`/`FinishPush` (each with its continuation access token and the two interaction nonces), the finish hashes already used, and the continuation URIs of revoked grants. This page lists how that state is protected, with every default.

**A fresh install needs nothing new**: everything below that is on works without an external service, package, key or setting.

## Defaults

| Feature | Default | Option |
|---|---|---|
| Encrypted grants in progress | **on**: each sealed with AES-256-GCM (`System.Security.Cryptography.AesGcm`, 16-byte tag, a fresh 12-byte nonce per write) under a random 32-byte key generated with the client, held only in its memory (pinned, never exported, never logged) | none needed |
| Hashed keys | **on**: a grant in progress is kept under HMAC-SHA-256 of its id; a revoked continuation URI is remembered as its SHA-256 | none |
| Lifetime of a grant in progress | **on**: `transactionTtlSec`, checked when the finish arrives, as before | `transactionTtlSec` |
| Single-flight rotation | **on**: `EnsureFresh` rotates a grant once, however many callers hold it, and whether they hold the same `Grant` object or one rebuilt from storage | none |
| Grant-in-progress id | **on**: `Pending.Id` is 32 random bytes (base64url), independent of the interaction nonces, which are internal and sealed | none |
| Redaction of tokens and nonces in `ToString` | **on** | none |
| Wiping of key and plaintext buffers | **on** | none |
| Process hardening (core dumps off, locked key pages) | **off** | `TokenCacheHardening.DisableCoreDumps()`, `new MemoryCacheKeyProvider(lockMemory: true)` |

## Encrypted grants in progress

Each entry is the envelope `{"v":1,"kid":"…","nonce":"…","ct":"…"}` of `TokenCacheEnvelope`, its additional authenticated data the UTF-8 of `iya-token-cache/v1`, the namespace `gnap-pending`, the hashed key and the key id, each preceded by its four-byte big-endian length. A finish's browser ids are looked up by their hash. A push finish names none, and its hash covers the `interact_ref` the server chose at the finish, so it cannot be looked up ahead of time: the grants in progress are taken under the client's lock, opened and compared outside it, and the one that matches is claimed under the lock again (of several finishes of one interaction presented at once, exactly one gets it). At most 1,000 grants are in progress.

**`Pending.Id` is a random value of its own** (32 bytes, base64url), not the interaction's client nonce: the application keeps it in a cookie or a URL, and the nonces, which the interaction hash is made of, stay internal (`Pending.ClientNonce` and `Pending.ServerNonce` are kept, deprecated, hidden from completion, and always return null) and sealed. `FinishRedirect(query, allowedIds)` takes the id as before. The application's `context` object is held beside the sealed entry as it is. An entry that does not open is dropped.

The grants in progress stay in the process that started them (see the README's thread-safety table). The key providers and the string-level store interface in `TokenCache.cs` (the same file in the four C# libraries) are there for the libraries that cache sessions; this one has no store to plug them into.

## Rotation

`EnsureFresh(grant)` returns the grant while its access token has more than a minute left. Otherwise one caller rotates it (`Rotate`); every other caller holding that grant waits and gets the rotated grant, and a later call with the old grant gets it too, so within one process the manage token is never presented twice (processes that share grants rotate each on their own). A grant is recognised by the HMAC of its manage URI and manage token, not by the object, so an application that rebuilds its `Grant` from a session store still rotates once. The client remembers the last 1,000 rotations for an hour. Keep the grant `EnsureFresh` returns.

## Redaction and wiping

`Grant`, `Continuation` and `Pending` override `ToString` (and `Continuation` its debugger display): no access token, manage or continuation token, nonce, or continuation path is printed, and no log line or error message carries one. The key arrays and the plaintext of every seal and open are wiped with `CryptographicOperations.ZeroMemory`; .NET strings cannot be wiped, and tokens are strings in the public API.

## Not applicable here

* Removal on Shared Signals events: the receiver ends the application's tracked sessions through `onEnd`, as before; the application drops the grants of the sessions it ends. The library holds no grant to remove.
* Idle and absolute lifetimes of cached sessions, and compare-and-set write-back: the library writes no session back.
* DPoP: GNAP's key proofs (`httpsig`, `jwsd`, `mtls`) bind every token; nothing changed.

## Process hardening (opt-in)

The library never changes the host process by itself. `TokenCacheHardening.DisableCoreDumps()` turns core dumps off (Linux `prctl(PR_SET_DUMPABLE, 0)` and `setrlimit(RLIMIT_CORE, 0)`; macOS `setrlimit`; nothing on Windows) and returns whether it could. **It cannot be undone**: it lowers the hard `RLIMIT_CORE` limit to 0 as well, which an unprivileged process cannot raise again, and child processes inherit it.

**The receiver ends the sessions before it calls the application.** For an event that ends sessions, the library removes them from its index first and then calls `onEndSessions`; a callback that fails is logged, and the event is still acknowledged.

**Rotation is followed, not repeated.** `EnsureFresh` follows a grant through the grants it was rotated into, keyed by its manage URI, manage token and access token (an answer without `manage` keeps the manage token), never into one holding its own access token, and at most eight steps. The memo is forgotten on `Revoke`, by `ForgetRotatedGrants()`, and, when the receiver is given the client (`ReceiverOpt.Client`), whenever an event ends sessions.

**Subject calls are ordered.** `Track`, `Untrack` and an event that ends sessions queue their Add/Remove Subject calls under one lock, and one sender sends them in order, each decided against the sessions tracked when it is sent, so a Remove is never sent while the person has a tracked session. The sender sends what was queued when it started and one more pass; a second caller never waits behind it.

**An email is used for matching only when verified.** A person's `Email`, and so the address a tracked session can be found by, is the `email` claim only when `email_verified` is true.

**An account-wide event that names only a provider session** ends every session of the people who own that provider session's sessions, and that provider session's own sessions. Only session-revoked narrows to the session it names.

**An account-wide event naming only a provider session** ends every session of the people who own that provider session's sessions, and only that provider session's sessions when none has a known owner. Only session-revoked narrows to the session.

