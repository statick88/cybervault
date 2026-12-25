# RQ6 — Does the design resist an adversary holding the database?

**Status:** executed.
**Branch:** `research/issue-17-rq6`
**Protocol:** `research/PROTOCOL.md` P3, `research/EVALUATION-PLAN.md` RQ6
**Result:** 12/12 database tables and 8/8 Plus entry points enumerated; **0 reachable key paths** — no table and no entry point yields a key, a usable proof, or a bypass condition. RQ6 holds under the read-access model stated below.

---

## Research question

*Given every row in every table, what can an attacker actually recover?*

**Refutation bar** (`research/EVALUATION-PLAN.md` §3): any table from which a key, a usable proof, or a bypass condition can be derived refutes the split-trust claim for that asset. One refutation ends it; there is no partial credit. The metric is *reachable key paths* — zero is the only acceptable value (§4).

**Adversary model.** Full `SELECT *` over every Postgres table — the database half of RQ1's model (`research/RQ1-RESULTS.md` §2). Chrome storage, process memory and env files are RQ1's extension of the model and are not re-enumerated here; where a "not in the database" claim depends on them, RQ1's matrix is cited. This result answers the RQ6 claim ("given every row in every table") and nothing wider.

**Method.** Per P3: enumerate every Plus entry point and classify every value reaching it (§1), then enumerate every table — what it stores, whether a key or usable proof is derivable, and the recovery path (§2). Vestigial tables and columns are included: "we stopped writing it" is a weaker claim than "it is not there".

This document is **table-first**, unlike RQ1, which answers the same adversary with a key→storage reachability matrix and lists candidate tables in one run-on sentence (`RQ1-RESULTS.md:42`). Two tables were missing from any per-table analysis before this run: `trust_store` (named only in that sentence) and `schema_migrations` (not named at all). Both are enumerated below.

---

## 1. Plus entry points (P3 steps 1–2)

All eight HTTP routes, from the dispatch switch at `plus/api/server.ts:930`–`955`. Classification per `PROTOCOL.md`: **KEY** = private/symmetric key; **DERIVED** = a value from which key material or a usable proof derives; **ID** = identifier or non-secret metadata.

| Route | Handler | Auth gate | Inbound values (class) | Outbound | KEY material out? |
|---|---|---|---|---|---|
| `GET /health` | `:342` | none (probe) | — | status, timestamp, service | none |
| `GET /ready` | `:353` | none (probe) | — | status, checks | none |
| `POST /api/v1/capabilities/request` | `:501` | `X-Service-Secret` | userId, resourceId, operation, deviceId, assurance, ttlSeconds (ID); secretRef (ID, opaque); context (metadata) | `{capabilityToken, expiresAt}` — Ed25519 **signature**; or `{challengeRequired: true, challengeId, challengeExpiresAt}` when the entitlement/risk gate demands step-up (`:568`) | none — signing key is `plusPrivateKey` (env), not a table |
| `POST /api/v1/entitlements/check` | `:636` | `X-Service-Secret` | userId, resourceId, operation (ID) | `{allowed, reason, pestilloState, challengeRequired, …}` — authorization state read from `plus_entitlements` | none |
| `POST /api/v1/challenges/trigger` | `:715` | `X-Service-Secret` | userId, resourceId, operation, type, deviceId (ID); secretRef (ID); riskScore, riskReasons (metadata) | `{challengeId, expiresAt}` — challenge and nonce are server-generated | none |
| `POST /api/v1/challenges/approve` | `:773` | `X-Service-Secret` | challengeId, deviceId (ID); `approval` (**DERIVED** — a Core-signed proof presented by the caller) | `{success, capabilityToken}` | none — see below |
| `GET /api/v1/crypto/public-key` | `:819` | `X-Service-Secret` | — | `{publicKey, algorithm}` — the **public** half only | none (public by design) |
| `POST /api/v1/audit` | `:835` | `X-Service-Secret` | event, userId, resourceId, operation, decision (ID); riskScore, riskReasons (metadata); context | `{success: true}` — structured log, no table written | none |

The only unauthenticated routes are the two probes; every other path passes `authenticateServiceRequest` first (`plus/api/server.ts:923`–`928`).

**Constructors and exports reachable from these handlers** (P3 step 1):

- `CapabilityIssuer` (`plus/domain/services/capability-issuer.ts`) — holds `plusPrivateKey` (env or generated at startup), signs capabilities, exposes `getPublicKey` (public half only), and consumes JTIs through `verifyAndConsumeJti` / `withRedisCredentials`.
- `ChallengeService` (`plus/domain/services/challenge.ts`) — mints challenges with a server-side nonce and **no PIN material** (`:281`), verifies approvals with `verifySignedApproval` against the pinned Core public key (`:407`), and enforces single use with `verifyAndConsumeJti` (`:421`, `:457`).
- `riskEngine`, `entitlementRepo`, `userRepo`, `resourceRepo`, `challengeRepo` — reads and writes of the tables in §2; only identifiers, state and metadata flow through them.
- Core-side `verifyAndConsumeJti` (`src/infrastructure/crypto/jti-store.ts`) — consumes a stored nonce from Redis or process memory; it verifies, never derives, and no table contains it.

**Why no stored row can be turned into a passing proof:** `approve` requires a signature only Core's approval private key (env/file) can produce; every gated route requires `X-Service-Secret` (env); a capability requires `plusPrivateKey` (env). Tables supply identifiers and state — never the key that would make any of those three forgeable.

**Entry-point verdict: 0 of 8 routes emit key material; 0 of 8 gates are passable from stored rows alone.**

---

## 2. Every database table (P3 steps 3–4)

The complete set: every `CREATE TABLE` in `src/infrastructure/db/migrations/*.sql`, the repository-owned bootstrap tables, and the migration bookkeeping table — 12 in total.

| # | Table | Stored material | Key / usable proof derivable? | Recovery path — and why it fails |
|---|---|---|---|---|
| 1 | `users` (`001_initial_schema.sql:39`–`43`) | user_id, email, `hash`, `salt` | **No** | `hash` = PBKDF2-SHA512(passphrase, salt, 600000) — a password-equivalent **verifier**, never the passphrase itself (`src/infrastructure/api/auth.ts:15`, `:62`–`78`; `step-up-proof.ts:580`). Recovering the passphrase costs an offline PBKDF2 search at 600k iterations per guess; no master key, VEK or session key is derivable from the row (RQ1 §3). The step-up protocol deliberately never hands this verifier to a client (`step-up-proof.ts:584`–`588`). |
| 2 | `vaults` (`001:6`–`14`) | name, `encrypted_data` (ciphertext), `encryption_key_id` (ID), owner | **No** | Ciphertext under a key that exists only in Chrome session storage or process memory (RQ1 §3, "VEK" rows). `encryption_key_id` names a key; it is not one. |
| 3 | `credentials` (`001:21`–`32`) | title, username, url, notes (**plaintext metadata**), `encrypted_password` (ciphertext), `secret_ref` (ID) | **No** | Password ciphertext unwraps only through the vault session key → master key, neither in any table (RQ1 §3). The plaintext metadata columns are the already-named server-side metadata limitation, not key material. |
| 4 | `trust_store` (`001:49`–`54`) | domain, trusted, expires_at, `fingerprint` | **No** | **Vestigial:** zero readers or writers in `src/` or `plus/` — the only repo matches are an unrelated Chrome storage key (`chrome-storage-trust-store.ts:18`) and a reason string (`pre-submission-gate.ts:299`). `fingerprint` is one-way regardless. |
| 5 | `release_shares` (`002:26`–`28`) | `secret_ref` (PK), `wrapped_share` (ciphertext) | **No** | `wrapped_share` is wrapped under the Release Share KEK, which lives only in server process memory / env (RQ1 §3, "Release Share KEK" row). |
| 6 | `step_up_approval_challenges` (`007:71`–`81`) | binding_id, purpose, `challenge`, `salt`, rp_id, origin, expires_at, consumed_at | **No** | The WebAuthn challenge is server-generated and public by necessity; the assertion that answers it is verified against `user_authenticators.public_key`, and the private key never leaves the authenticator. Created for R11; single-use via `consumed_at`. |
| 7 | `user_authenticators` (`007:113`–`118`) | credential_id, `public_key`, counter, transports | **No** | `public_key` is a P-256 verification key — public by design (RQ1 §4). `counter` is anti-replay state. |
| 8 | `challenges` (`005_plus_schema.sql:65`–`89`) | identifiers (user/resource/operation/secret_ref/device), server `nonce`, status, attempts, risk fields, `pin_hmac`, `pin_salt` | **No** | Post-R3 rows write `""` into both PIN columns — "a stored non-secret" (`PostgresChallengeRepository.ts:166`–`171`); fresh challenges carry neither value (`challenge.ts:82`–`83`, `:281`). Expired rows are deleted (`PostgresChallengeRepository.ts:451`), and there is no scrub migration, so a pre-R3 row surviving in a long-lived database could still hold an HMAC — but the PIN it would recover gates nothing: R3 removed `verifyPin` (`challenge.ts:331`). Not a *usable* proof under the bar; this is THREAT-MODEL R5's resolution restated per table. |
| 9 | `plus_entitlements` (`005:127`–`146`) | id (userId:resourceId), pestillo_state, allowed_operations, validity window, metadata | **No** | Rows disclose *who may do what* to a reader — authorization state, not a key or a signed proof. Nothing in the row can be presented to an entry point of §1 as a credential. |
| 10 | `plus_users` (`005:147`–`164`, `006_pin_lockout.sql:70`–`71`) | id, email, name, role, habitual_countries, timezone, active; **vestigial R4**: `failed_pin_attempts`, `locked_until` | **No** | The two R4 columns are counters and a timestamp. Their repository methods exist (`PostgresPlusUserRepository.ts:331`, `:364`) and the port is declared (`challenge.ts:55`–`64`) but **nothing calls them** since R3 removed the wiring. Dead, attacker-visible, secretless. |
| 11 | `plus_resources` (`005:165`–`181`) | name, type, endpoint, environment, criticality, tags, owner_team | **No** | Pure metadata about the protected services. |
| 12 | `schema_migrations` (`src/infrastructure/db/migrate.ts:12`, `:30`) | id, name, applied_at | **No** | Migration bookkeeping; names of applied files. |

**Table verdict: 0 of 12 tables yield a key, a usable proof, or a bypass condition.**

---

## 3. Result

**RQ6 holds.** Reachable key paths: **0** — the only acceptable value under `EVALUATION-PLAN.md` §4. Refuting tables: 0 of 12. Refuting entry points: 0 of 8. The split-trust enumeration is closed for the database adversary: every stored value is either ciphertext under a key outside the database, a one-way verifier, public by design, an opaque identifier, ephemeral state, or dead surface.

### Residual surface — recorded, not refuting

1. **Plaintext metadata** in `credentials.username/url/notes` and the Plus state tables. A reader learns domains, usernames and authorization state. Already named as a system limitation ("server-side metadata"); metadata is not a key or a proof.
2. **Legacy `challenges.pin_hmac/pin_salt`** — no scrub migration exists; emptiness is guaranteed only for post-R3 writes plus expiry deletion (table row 8).
3. **Dead R4 code paths** — `IPinLockoutStore` and its two repository methods are implemented and unreachable (`challenge.ts:55`–`64`). Stronger than a dead column: the write path itself is gone, but the columns remain.
4. **`trust_store`** — a table with no code behind it. Attacker-visible DDL, no runtime meaning.

---

## 4. What this cannot show

- **A missed path.** This is a white-box reachability analysis; it cannot prove that no path exists which the enumeration missed. That is the fundamental limit P3 names.
- **Write access.** The model reads rows; it does not write them. An adversary who can `UPDATE plus_entitlements` grants entitlements directly — that is state tampering (integrity), a different property from deriving a key from a row (confidentiality), and the shipped topology publishes no host port for Postgres (`docs/ARCHITECTURE.md`, D8).
- **Locations outside the database.** Chrome storage, process memory and env are covered by RQ1's adversary model; claims of the form "key not in any table" rest on RQ1's matrix for those locations, not on this enumeration alone.
- **Deployment shapes beyond compose.** Everything here is reasoned against the shipped compose stack, matching the plan's single-deployment threat (§5).

---

## Files referenced for verification

- `src/infrastructure/db/migrations/001_initial_schema.sql` — `vaults`, `credentials`, `users`, `trust_store`
- `src/infrastructure/db/migrations/002_release_shares.sql` — `release_shares`
- `src/infrastructure/db/migrations/005_plus_schema.sql` — `challenges`, `plus_entitlements`, `plus_users`, `plus_resources`
- `src/infrastructure/db/migrations/006_pin_lockout.sql` — vestigial R4 columns
- `src/infrastructure/db/migrations/007_step_up_human_proof.sql` — `step_up_approval_challenges`, `user_authenticators`
- `src/infrastructure/db/migrate.ts` — `schema_migrations`
- `plus/api/server.ts` — route switch (`:930`), auth gate (`:923`–`:928`), the eight handlers
- `plus/domain/services/challenge.ts` — approval verification, JTI consumption, PIN removal
- `plus/domain/services/capability-issuer.ts` — capability signing, public key export
- `plus/infrastructure/repositories/PostgresChallengeRepository.ts` — legacy PIN column writes (`:166`–`:171`), expiry deletion (`:451`)
- `plus/infrastructure/repositories/PostgresPlusUserRepository.ts` — uncalled lockout methods (`:331`, `:364`)
- `research/RQ1-RESULTS.md` — the key→storage matrix this result complements
