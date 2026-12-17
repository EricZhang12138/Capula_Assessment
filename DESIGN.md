# Design — Secure Password Vault Backup API

A zero-knowledge backup service for a password manager. The **client** derives
all keys from the user's email + master password, encrypts the vault locally,
and signs every mutating request. The **server** stores an opaque ciphertext and
authenticates requests with Ed25519 signatures — it can never decrypt the vault.

> **Scope.** A deliberately focused service: a single service, one SQLite file, a
> reference client, and a test suite. It implements every behaviour the
> specification requires and is structured so the obvious production hardening
> (see [§7](#7-known-limitations--the-path-to-production)) slots in without
> redesign.

---

## 1. Architecture

```mermaid
flowchart LR
    subgraph Client["CLIENT  (trusted — holds the secrets)"]
        direction TB
        MP["email + master password"]
        KDF["derive_keys()\nscrypt → HKDF"]
        SK["Ed25519 signing key\n(private)"]
        VK["AES-256 vault key"]
        ENC["encrypt_vault()\nAES-256-GCM"]
        ENV["build envelope\n{email, payload, nonce, signature}"]
        MP --> KDF
        KDF --> SK
        KDF --> VK
        VK --> ENC
        ENC -- "opaque blob" --> ENV
        SK -- "sign(email,payload,nonce)" --> ENV
    end

    ENV == "HTTPS / TLS" ==> API

    subgraph Server["SERVER  (untrusted with plaintext — zero-knowledge)"]
        direction TB
        API["FastAPI\n/register /verify /vault"]
        SVC["VaultService\n1. verify signature\n2. check freshness\n3. validate payload\n4. bump nonce (atomic)\n5. dispatch store/retrieve"]
        DB[("SQLite\naccounts · vaults\nnonce high-water mark")]
        API --> SVC --> DB
    end

    note["The server stores public keys + ciphertext only.\nIt never sees the master password or the vault key."]
    Server -.- note
```

### Request flow (store, then retrieve)

```mermaid
sequenceDiagram
    actor U as User
    participant C as Client
    participant S as Server
    participant DB as SQLite

    Note over C: keys = derive_keys(email, masterPassword)
    C->>S: POST /register {email, public_key}
    S->>DB: account(status=pending, token)
    S-->>C: { verification.token }  (MOCK: real deployments email this)
    C->>S: POST /verify {email, token}
    S->>DB: status=active
    S-->>C: active

    Note over C: blob = AES-GCM(vaultKey, vault)
    C->>S: POST /vault  {email, payload=b64{type:store,vault:blob}, nonce, signature}
    S->>S: verify sig over (email,payload,nonce)
    S->>S: freshness window ok?
    S->>DB: UPDATE last_nonce WHERE last_nonce < nonce  (atomic)
    S->>DB: upsert vault blob
    S-->>C: { stored, version }

    C->>S: POST /vault  {payload=b64{type:retrieve}, nonce', signature'}
    S->>DB: SELECT blob
    S-->>C: { vault: blob }
    Note over C: plaintext = AES-GCM⁻¹(vaultKey, blob)  → matches original
```

### Key hierarchy (client-side, fully deterministic)

```
                       scrypt(N=2^17, r=8, p=1)
 master password ───────────────┐  salt = normalized email
                                 ▼
                           master secret (32 B)
                    ┌────────────┴────────────┐
       HKDF info="…ed25519-signing"   HKDF info="…vault-aead"
                    ▼                          ▼
          Ed25519 seed (32 B)          AES-256 key (32 B)
                    ▼                          ▼
    signing key / public key        encrypt / decrypt vault
   (public key is registered)       (NEVER leaves the client)
```

Determinism is the crux: because every key is a pure function of
`(email, master password)`, the user can walk up to a brand-new device, type
those two things, and reconstruct both the signing key (to authenticate) and the
vault key (to decrypt) — **no synced client state, no escrow.**

---

## 2. Assumptions

1. **Trust boundary.** The client device is trusted with plaintext; the server
   and its operators are *not*. "Zero-knowledge" means the server cannot derive
   the vault key or read the vault, even with full database access.
2. **The master password is the only root secret.** There is no server-side
   password, no recovery email with a reset link, and no key escrow. If the user
   forgets the master password, the backup is unrecoverable **by design** — the
   server genuinely cannot help.
3. **Recovery requires email + master password only.** No per-user random salt
   or device key may be required at recovery time, because the user may have
   none of it. This forces deterministic derivation (see decision D2).
4. **Email verification is mocked.** A real deployment emails a one-time token;
   here the token is returned in the `/register` response so the demo/tests can
   run without a mail server. The verification *mechanism* (token issuance,
   pending→active gate) is real; only *delivery* is stubbed.
5. **TLS terminates in front of the app** in production (reverse proxy / load
   balancer). Local development runs over HTTP on `127.0.0.1`, or HTTPS with a
   self-signed cert (see §8). The envelope signatures are an application
   layer on top of — not a replacement for — transport security.
6. **Clients have a roughly correct clock** — not more than ~2 s ahead of the
   server and not more than 5 min behind it. The nonce is a millisecond
   timestamp; skew outside that asymmetric window is rejected. NTP-synced hosts
   (within milliseconds) satisfy this comfortably.
7. **One vault per account.** "Backup of *a* vault" is read as a single
   latest-wins blob per email; each store overwrites and bumps a version
   counter. Versioned history is out of scope here.
8. **Single-writer-per-account usage.** The reference client issues requests
   sequentially. Concurrent writers from the same account are not a target
   (see the nonce trade-off in D4).
9. **Honest registration is gated by email control.** Anyone may *attempt* to
   register any email, but only whoever controls the inbox can verify it, which
   is what actually binds a public key to an identity.

---

## 3. Design decisions

Each decision lists the choice, why, and the trade-off accepted.

### D1 — Language & stack: Python + FastAPI + PyCA `cryptography` + SQLite
- **Why.** Reviewer-friendly and readable; FastAPI gives typed request
  validation and auto-generated OpenAPI docs for free; PyCA `cryptography` is a
  well-audited library (no hand-rolled primitives — a stated assessment
  criterion); SQLite gives durable ACID storage with zero infrastructure.
- **Trade-off.** Python is slower than Go/Rust and needs a virtualenv. Acceptable
  for a backup service whose throughput is tiny and whose bottleneck is scrypt.

### D2 — Key derivation: scrypt (password → master secret) + HKDF (→ sub-keys)
- **Why.** scrypt is a memory-hard KDF in the same vetted library; it is the one
  expensive step that protects a low-entropy master password against offline
  brute force. HKDF then cheaply expands the 32-byte master secret into two
  **domain-separated** sub-keys (signing vs. vault) so neither reveals the other.
- **Cost = N=2¹⁷, r=8, p=1 (~128 MiB).** The master password is the *sole*
  secret protecting the vault and the salt is public (see below), so if the DB
  leaks the only barrier is the KDF cost. We size scrypt for a **long-term
  secret** (current OWASP tier), not interactive login. These params are part of
  the derivation contract, so a future change is a `PROTOCOL_VERSION` bump.
- **Salt = normalized email.** A per-user *random* salt would be stronger but
  would have to be stored and fetched at recovery — impossible under assumption
  A3. Using the email as salt keeps derivation deterministic and still prevents
  cross-user rainbow tables; the scrypt cost parameter is the real defense.
- **Trade-off.** Deterministic keys mean an attacker who learns the public key
  (or dumps the DB) can mount an *offline, targeted* brute-force of that user's
  master password, bounded only by scrypt's cost. This is inherent to "recover
  from email + password alone"; the mitigation is a strong master password + a
  high scrypt cost. Argon2id would be a marginally stronger KDF at the cost of an
  extra dependency.

### D3 — Signature scheme: Ed25519 (EdDSA)
- **Why.** The spec prefers elliptic-curve signatures. Ed25519 is modern, fast,
  misuse-resistant (deterministic, no per-signature RNG to get wrong), and its
  private key *is* a 32-byte seed — so it drops straight out of HKDF with no
  scalar-reduction gymnastics. Public keys are 32 bytes.
- **Trade-off.** Less ubiquitous in legacy PKI than ECDSA/P-256, but better in
  every way that matters here. The `key_algorithm` field leaves room to add
  schemes later.

### D4 — Replay protection: strictly-increasing nonce + freshness window
- **Construction.** The nonce is the client's wall-clock in **milliseconds**,
  forced strictly increasing within a session. The server keeps a per-account
  **high-water mark** (`last_nonce`) and accepts a request only if
  `last_nonce < nonce` **and** the nonce is **not more than 2 s in the future**
  **and** not more than 5 min in the past.
- **Why the window is asymmetric.** This is the subtle part. If the future bound
  were as generous as the past bound (a naïve `|now − nonce| ≤ 5 min`), a client
  with a fast clock could store a *future* `last_nonce`; every later,
  honestly-timestamped request would then be `≤ last_nonce` and rejected as a
  replay until the wall-clock caught up — and a second device with an accurate
  clock would be locked out for minutes. Capping the future at a 2 s grace means
  `last_nonce` can never run meaningfully ahead of real time, so any lockout is
  bounded by that grace while backward skew is still tolerated generously.
- **Why this shape.** A fresh recovery client has no stored counter, so a
  server-issued challenge or persisted counter is awkward; a timestamp is
  naturally monotonic and available on any device. The high-water mark makes
  replay a single atomic compare-and-set (`UPDATE … WHERE last_nonce < ?`),
  correct even under concurrent requests.
- **Why this order of checks.** (1) verify signature → (2) check account state →
  (3) freshness → (4) validate payload → (5) **bump nonce last**, immediately
  before any state change. A forged/altered request dies at step 1 and never
  touches nonce state; a replayed (genuine) request passes 1–4 but fails the
  atomic bump at 5.
- **Trade-off.** A strict high-water mark rejects *out-of-order* legitimate
  requests, so it assumes one sequential writer per account (A8). A production
  design for concurrent clients would switch to a sliding window of recently-seen
  nonces or server-issued nonces.

### D5 — Signed message: an explicit canonical byte string, not "the JSON body"
- **Construction.** The signature covers four fields joined into one string with a
  newline (`\n`) between each, in this exact order:

  ```
  vaultbackup/v1/envelope     <- ENVELOPE_CONTEXT (version/domain prefix)
  <normalized_email>
  <payload_base64>
  <nonce as a decimal integer>
  ```

  For example, the bytes actually signed look like:

  ```
  vaultbackup/v1/envelope
  alice@example.com
  eyJ0eXBlIjoicmV0cmlldmUifQ==
  1734300000123
  ```

  The client signs this string with its Ed25519 private key; the server rebuilds
  the identical string from the received `email`, `payload`, and `nonce` fields
  and verifies the signature against it.
- **Why.** Signing a reconstructed byte string (rather than the raw HTTP body)
  removes all JSON-canonicalization ambiguity. We sign the **base64 text** of the
  payload — the exact string on the wire — so client and server never need a
  canonical-JSON implementation to agree. A version/domain prefix
  (`vaultbackup/v1/envelope`) prevents cross-protocol signature reuse. Newline
  separation is unambiguous because none of the three fields can contain a
  newline (base64 alphabet, a normalized email, a decimal integer).
- **Trade-off.** Client and server must share this construction verbatim — which
  is exactly why it lives in one shared module (`protocol.py`) imported by both.

### D6 — API shape: one signed endpoint that dispatches on `payload.type`
- **Why.** The spec models a signed *envelope* wrapping a *typed payload*
  (`{"type":"store", …}`). A single `POST /vault` that verifies the envelope once
  and then dispatches on `type` mirrors that faithfully and keeps the entire
  authenticated path in one place. `register`/`verify` are separate *unsigned*
  endpoints because they bootstrap the key before any signature exists.
- **Trade-off.** Less "RESTful" than `PUT/GET /vault`, but a GET can't carry a
  signed body and the operation type is part of what the signature protects.

### D7 — Vault encryption: AES-256-GCM, fresh random nonce, email as AAD
- **Blob format.** The stored blob is the concatenation of three parts — a
  1-byte version, the 12-byte GCM nonce, then the ciphertext-plus-auth-tag —
  `version(1) || nonce(12) || ciphertext+tag`, base64-encoded on the wire.
- **Why.** AEAD gives confidentiality + integrity in one pass. Because the vault
  key is deterministic (the *same* key every session), a **fresh random 12-byte
  nonce per encryption is mandatory** — nonce reuse under a fixed GCM key is
  catastrophic. The email is bound as associated data so a blob can't be
  transplanted between accounts. The version byte allows future format changes.
- **Trade-off.** ChaCha20-Poly1305 is an equally good alternative (better on
  hardware without AES-NI); AES-GCM was chosen for ubiquity.

### D8 — Storage: SQLite, two tables, WAL, single guarded connection
- **Why.** Smallest thing that satisfies "survives restart" with no external
  infrastructure. `accounts` holds the public key, status, verification token,
  and `last_nonce`; `vaults` holds the opaque blob + version. A shared connection
  behind a lock serializes writes and keeps the nonce compare-and-set atomic.
- **Trade-off.** One lock serializes all writes — fine for this exercise, not for
  high concurrency. Production: Postgres + a connection pool, or per-request
  connections with row-level locking.

### D9 — Errors: stable machine codes + correct HTTP status
- Every rejection is `{"error":{"code","message"}}` with a precise status:
  `invalid_signature`→401, `replay_detected`→409, `not_verified`→403,
  `stale_request`→401, `vault_not_found`→404, `email_exists`→409, etc. (full
  table in §8). Token comparison is constant-time (`hmac.compare_digest`).
- Pydantic field-validation failures are normalized by a custom handler into the
  **same** `{"error":{…}}` envelope (code `invalid_request`, HTTP 422) rather than
  FastAPI's default `{"detail":[…]}`, so clients see one error shape everywhere
  and submitted input is not echoed back.

### D10 — Re-registration policy
- Re-registering a **pending** email is allowed (new token + key) so a user can
  recover from a lost token or reclaim an address an attacker squatted but could
  never verify. Re-registering an **active** email is rejected (`email_exists`);
  key rotation for an active account is a deliberate, signed flow left as a
  future extension.

### D11 — Pre-authentication hardening (enumeration, DoS, liveness)
- **Verify before revealing account state.** On `/vault`, the signature is
  checked *before* account existence/status is exposed — and against a fixed
  dummy key when the email is unknown — so an unauthenticated probe cannot tell
  "unknown email" from "known email, wrong signature" (both return
  `401 invalid_signature`). Only a caller holding the registered private key ever
  learns more (e.g. a `not_verified` on their own pending account).
- **Hard request-body cap.** An ASGI middleware rejects bodies over 4 MiB with
  `413 payload_too_large` *before* parsing, and the string fields carry
  `max_length` bounds — so an unauthenticated caller can't exhaust memory with a
  giant `/register` or `/vault` body. (The 1 MiB vault ceiling is a separate,
  post-decode check.)
- **Blocking I/O off the event loop.** The data routes are plain `def`, so
  FastAPI runs them in its worker thread pool and a slow SQLite `fsync` can't
  stall the loop; `/health` stays `async` and responsive under load.

---

## 4. Security properties (what the service actually guarantees)

| Property | How it is achieved |
|---|---|
| Server can't read the vault | Encryption/decryption + vault key are client-only; server stores ciphertext |
| Request authenticity | Ed25519 signature over `(email, payload, nonce)`; verified against the registered public key |
| Tamper resistance | Any change to a signed field breaks verification → `401 invalid_signature` |
| Replay resistance | Atomic strictly-increasing nonce high-water mark → `409 replay_detected` |
| Stale-capture resistance | Asymmetric freshness window (≤2 s future, ≤5 min past) → `401 stale_request` |
| No availability self-poisoning | Future nonces can't advance the high-water mark, so honest clients aren't locked out |
| Account-enumeration resistance | `/vault` verifies the signature before exposing existence/status (dummy-key path for unknown emails) |
| DoS resistance | 4 MiB request-body cap before parsing; blocking I/O runs off the event loop |
| Identity binding | Public key usable only after (mocked) email verification |
| Durability | SQLite file; survives process restart (test + demo prove it) |
| Vault integrity/confidentiality | AES-256-GCM with per-store random nonce, email bound as AAD |

---

## 5. What the reviewer runs

See the [README](./README.md). In short: `pip install -r requirements.txt`,
then `python demo.py` (one command — spins up a server, runs the full workflow,
the three rejections, and a real restart) and `pytest` (28 tests).

---

## 6. Threat model (abridged)

- **Malicious server / DB dump.** Sees public keys + ciphertext + nonces. Cannot
  decrypt vaults. Can delete/withhold data (availability, not confidentiality).
- **Network attacker (under TLS).** Blocked by TLS; even without it, cannot forge
  or replay (signatures + nonce) — though without TLS they learn which emails use
  the service and vault sizes.
- **Offline attacker with a public key.** Can brute-force the master password
  offline, bounded by scrypt cost. Mitigation: strong password + high cost.
- **Account squatter.** Can register someone's email but never verify it; the
  real owner reclaims it via pending re-registration (D10).

---

## 7. Known limitations & the path to production

- **KDF / Argon2id.** scrypt is already at the long-term `N=2¹⁷` tier; a next
  step is Argon2id and making the KDF params a negotiated, versioned profile.
- **Concurrency.** Replace the single-writer nonce high-water mark with a
  seen-nonce window or server-issued challenges; move to Postgres + pooling.
- **Email verification.** Wire a real mail provider; never return the token.
- **Rate limiting & residual enumeration.** `/vault` no longer leaks account
  existence, but `/register` still returns `email_exists` for a taken address
  (inherent to its UX). Add throttling/quotas on all endpoints and consider a
  verify-first registration flow to close that remaining oracle.
- **Key rotation & multi-device.** A signed rotation flow; possibly separate the
  (derived) identity key from a randomly-generated, password-wrapped vault key so
  the vault key can be rotated without re-deriving identity.
- **Observability & ops.** Structured audit logs, metrics, backups of the DB,
  and real TLS/secret management.
- **Versioned vault history** and soft-delete instead of latest-wins overwrite.

---

## 8. API reference & TLS

All bodies are JSON. `register`/`verify` are unsigned bootstrap; `/vault` carries
the signed envelope.

### `POST /register` (unsigned)
`{ "email": "...", "public_key": "<base64 raw 32-byte ed25519>", "key_algorithm": "ed25519" }`
→ `{ "status": "pending_verification", "verification": { "mock": true, "token": "…" } }`
(the token is emailed in production, never returned).

### `POST /verify` (unsigned)
`{ "email": "...", "token": "<token>" }` → `{ "status": "active" }`

### `POST /vault` (signed envelope)
```json
{ "email": "...", "payload": "<base64 UTF-8 JSON>", "nonce": 1733500000000, "signature": "<base64 ed25519>" }
```
`payload` decodes to **store** `{ "type":"store", "vault":"<base64 blob>" }` → `{ "status":"stored", "version":N }`,
or **retrieve** `{ "type":"retrieve" }` → `{ "vault":"<base64 blob>" }`.
Signature = Ed25519 over `"vaultbackup/v1/envelope\n" + email + "\n" + payload_b64 + "\n" + str(nonce)`.

### `GET /health` → `{ "status": "ok" }`

### Errors — `{ "error": { "code", "message" } }`
| HTTP | code | meaning |
|---|---|---|
| 400 | `invalid_request` | malformed field / bad base64 / bad payload JSON |
| 400 | `invalid_token` | wrong verification token |
| 400 | `unknown_type` | payload `type` not `store`/`retrieve` |
| 401 | `invalid_signature` | forged, altered, **or** unregistered email (uniform, anti-enumeration) |
| 401 | `stale_request` | nonce >2 s future or >5 min past |
| 403 | `not_verified` | account exists but email not verified |
| 404 | `not_found` | email not registered (`/verify` only) |
| 404 | `vault_not_found` | no vault stored |
| 409 | `email_exists` | email already registered **and** verified |
| 409 | `already_verified` | verify on an active account |
| 409 | `replay_detected` | nonce not strictly increasing |
| 413 | `vault_too_large` / `payload_too_large` | vault >1 MiB / body >4 MiB |
| 422 | `invalid_request` | schema validation failed |

### TLS
Production: terminate TLS at a reverse proxy / load balancer (nginx, Caddy, cloud LB).
Local HTTPS:
```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost"
VAULT_TLS_CERT=cert.pem VAULT_TLS_KEY=key.pem python run_server.py
```
Server env vars: `VAULT_DB`, `VAULT_HOST`, `VAULT_PORT`, `VAULT_TLS_CERT`, `VAULT_TLS_KEY`.
