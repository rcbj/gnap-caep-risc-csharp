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
| Single-flight rotation | **on**: `EnsureFresh` rotates a grant once, however many callers hold it | none |
| Redaction of tokens and nonces in `ToString` | **on** | none |
| Wiping of key and plaintext buffers | **on** | none |
| Process hardening (core dumps off, locked key pages) | **off** | `TokenCacheHardening.DisableCoreDumps()`, `new MemoryCacheKeyProvider(lockMemory: true)` |

## Encrypted grants in progress

Each entry is the envelope `{"v":1,"kid":"…","nonce":"…","ct":"…"}` of `TokenCacheEnvelope`, its additional authenticated data the UTF-8 of `iya-token-cache/v1`, the namespace `gnap-pending`, the hashed key and the key id, each preceded by its four-byte big-endian length. A finish's browser ids are looked up by their hash; a push finish names none, so each grant in progress is opened and its interaction hash compared, as before. The application's `context` object is held beside the sealed entry as it is. An entry that does not open is dropped.

The grants in progress stay in the process that started them (see the README's thread-safety table). The key providers and the string-level store interface in `TokenCache.cs` (the same file in the four C# libraries) are there for the libraries that cache sessions; this one has no store to plug them into.

## Rotation

`EnsureFresh(grant)` returns the grant while its access token has more than a minute left. Otherwise one caller rotates it (`Rotate`); every other caller holding the same `Grant` object waits and gets the rotated grant, and a later call with the old object gets it too, so the manage token is never presented twice. Keep the grant `EnsureFresh` returns.

## Redaction and wiping

`Grant`, `Continuation` and `Pending` override `ToString` (and `Continuation` its debugger display): no access token, manage or continuation token, nonce, or continuation path is printed, and no log line or error message carries one. The key arrays and the plaintext of every seal and open are wiped with `CryptographicOperations.ZeroMemory`; .NET strings cannot be wiped, and tokens are strings in the public API.

## Not applicable here

* Removal on Shared Signals events: the receiver ends the application's tracked sessions through `onEnd`, as before; the application drops the grants of the sessions it ends. The library holds no grant to remove.
* Idle and absolute lifetimes of cached sessions, and compare-and-set write-back: the library writes no session back.
* DPoP: GNAP's key proofs (`httpsig`, `jwsd`, `mtls`) bind every token; nothing changed.

## Process hardening (opt-in)

The library never changes the host process by itself. `TokenCacheHardening.DisableCoreDumps()` turns core dumps off (Linux `prctl(PR_SET_DUMPABLE, 0)` and `setrlimit(RLIMIT_CORE, 0)`; macOS `setrlimit`; nothing on Windows) and returns whether it could.
