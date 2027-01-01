# Design

Ident is an OpenID Connect provider with its own accounts, sessions and logins, built from small crates that each implement a family of published standards. This page gives the reasons that span crates. What one crate does is said by its types and by the names of its tests.

## 1. Crates

A crate is cut where a reader needs one family of standards and no other, or where the compiler can then enforce a rule.

- `ident-base`, `ident-expose`: what two protocol crates must agree on. `ident-base` is the shared vocabulary: time, entropy, secrets, digests, base64url and the store effect of [section 3](#3-sans-io-model). `ident-expose` is the one read of secret bytes, apart so that a crate can name it only through a dependency of its own.
- `ident-jose`, `ident-webauthn-rp`, `ident-factor`, `ident-oidc-provider`: one family each: signed tokens; passkeys; passwords, one-time codes and recovery codes, which share one throttle; the OAuth 2.0 and OpenID Connect provider. Each is of use without the rest of ident, so none depends on a crate of the next items, on another crate's internals or on a crate that does I/O.
- `ident-password-inprocess`: the password login of `ident-factor` with the hash computed by the caller, for a host of one process. The product does not use it.
- `ident-accounts`, `ident-host`, `ident-worker`: the product. `ident-accounts` holds the opinions: what an account is, which logins exist, what a recovery ends. `ident-host` is what any deployment does with a request or a scheduled event, once, so that two shells cannot differ. `ident-worker` is the shell for Cloudflare Workers and the only crate that depends on that platform.
- `ident-conformance`: the driver that runs the OpenID Foundation's suite, and a demo.
- `ident-store-memory`, `ident-testkit`, `ident-wipe`: test support: the in-memory reference store, the vector runner with the store and race harnesses, and the probes that read freed memory. Each needs a lint exception, so none is in the runtime graph of the Worker that is deployed or of a crate above, except that `ident-conformance`, which no deployment has, uses the first two.

Dependencies point one way: shell, host, `ident-accounts`, protocol crate, `ident-base`, `ident-expose`. Of the protocol crates only `ident-oidc-provider` uses another, `ident-jose`; `ident-password-inprocess` stands on `ident-factor`. The crates below the provider are `no_std` with `alloc`; the provider speaks the `http` types, which need `std`.

## 2. Public surfaces

- **A value that exists has been checked.** A public struct has private fields, a named constructor and accessors, and a verdict (an assertion, a match, a verified token) comes only from the function that verified it.
- **The surface can grow.** Public enums are `#[non_exhaustive]` where a new case is to be expected, and a trait is sealed unless extension is its purpose, so no consumer adds an algorithm that was not reviewed.
- **An error is a kind.** It holds no secret-derived detail, and `Debug` of any type shows names, lengths and digests, never a secret, since a message can become an oracle.
- **What is on is said once.** A capability, a lifetime or a policy of a protocol crate has no development default: the caller states it to one constructor, and the crate routes, advertises and refuses from that one value.
- **An algorithm belongs to a key.** The key's type fixes the algorithm and a token's header is only compared with it (RFC 8725 3.1), and issuing is typed like verifying. A published key has a purpose too, and enters the key set before it signs, so a verifier's cached copy already holds it.
- **Stored bytes are canonical.** A value has one encoding and a decoder refuses every other. A record starts with its version and a key has none, so a row is found whatever its record's layout. A corrupt row is an error, never an absent row.

Two boundaries follow from OpenID Connect Core. First, a login or a consent the provider needs is a return value: the host owns the pages and answers in a later call, so the protocol needs no second service and no redirect of its own. Second, `prompt` and `max_age` are the provider's duty (3.1.2.1, 15.1): the host states who logged in, when and under which generation of the account, and the provider judges it. It cannot see where that statement came from; `ident-accounts` closes the gap by type, since only a settled login makes one. A rise of the account's generation ends every grant made under an earlier one.

### Secrets

A secret type has no `Display`, `Clone`, `Serialize` or `==`; comparison is constant time by the `subtle` crate. Its bytes are read only through [`Expose`](../../crates/ident-expose/src/lib.rs), which `ident-base` implements and never exports again, so a crate that reads them shows it in its `Cargo.toml`. That such a crate passes nothing on is for the reader of a change. A store sees the digest of a bearer value and never the value. A provider's private signing key never enters a protocol crate, because signing is an effect; at rest it is [wrapped under a key the store does not hold](../../homelab/ident-host/tests/it/custody.rs). Wiping is best effort: [copies and moves are not tracked](../../crates/ident-wipe/src/lib.rs).

What one browser started no other can finish: passkey ceremonies and authorization requests carry a `BrowserBinding`, a labelled digest of a secret in the browser's cookie.

## 3. Sans-IO model

No crate below the shells reads a clock, draws its own randomness or opens a socket, and no decision calls a store. Time is an argument, randomness is `&mut impl Entropy` (which any `rand_core` generator can be), and storage, signing and network calls are values returned for the host to perform. One body of logic then runs natively and in WebAssembly, a test controls every input, and a password hash or a slow signature never runs inside a transaction.

**One effect.** A decision takes the rows the host loaded and returns one `Effect`: guards on the rows it read and the writes to make, applied whole or not at all. The standards ask for the same thing in many places: a code redeemed once (RFC 6749 4.1.2), a one-time password accepted once (RFC 6238 5.2), a ceremony finished once, a credential id registered once. All are "write only if this row is still as I read it", so there is one storage seam and not a store trait for each kind of record.

- Every write has a guard on its key, and every row a decision read is guarded, found or absent. Two requests that race for one row therefore cannot both win. There is one exception, below.
- A verdict stays inside `Pending` until the store's `Receipt` for that effect settles it, so no caller acts on a success that was not committed. No type can show that a receipt was made only after a commit: [a lint](../../clippy.toml) confines who makes one, and `store_conformance` tests it.
- `Conflict` means the rows moved: load and decide again, a bounded number of times. `Error` means the outcome is unknown: apply the same effect again, with the same time, and never decide again.

The exception is [the replay of a refresh token](../../crates/ident-oidc-provider/tests/it/row_refresh_reuse.rs). Each rotated token leaves a tombstone that names its successor, and a replay walks from the presented one to the live one. It guards the client and the two ends of the walk, not the tombstones between: they can outnumber an effect's bound, and to refuse a long walk would leave a long-lived family to a thief. That is safe only while no effect rewrites a tombstone but the replay itself, and while an effect that ends a family writes the row of its live token.

**Steps.** `ident-webauthn-rp` and `ident-factor` return an effect directly. In `ident-oidc-provider` and `ident-accounts` a later read depends on an earlier one, so an operation is a `Step`: load, commit, sign, fetch, or ask for the account's state, resumed with exactly the answer that step takes, until done. A synchronous host uses `drive`; an asynchronous one runs the loop itself. Signing is a step because a platform's key store may answer only asynchronously.

**Domains.** One effect is one transaction, so all its keys lie in one domain, and an effect that spans two is refused before anything is written.

| Domain | Holds | Why it is one place |
|---|---|---|
| account, one each | identity, sessions, login factors, attempt counts, the list of the account's passkeys | everything a login decides on; the authority for the account |
| passkeys | ceremonies and credential-id reservations | a ceremony starts before the account is known, and a credential id is unique across accounts |
| directory | names, email addresses, the first admin, the list of accounts | they are unique across accounts |
| provider | clients, codes, tokens, tickets, the signing-key ring, the day's mail count | a client change, an exchange and a replay must meet in one transaction |

Work that touches two domains is a sequence of effects, claims of uniqueness and single use first, and a crash after any of them fails closed. A passkey registration first reserves the credential id, then adds it to the account's `PasskeysOf`; [a reservation without that grant is inert](../../homelab/ident-accounts/src/enrol/grant.rs), since no login accepts a credential `PasskeysOf` does not name. No decision acts on a row of another domain without the account row that confirms it. Within an account, every verdict of `ident-factor` only raises the attempt count, and the effect that creates the session does the one reset.

**Shells.** A shell moves bytes and decides nothing. On Workers a Durable Object is a domain's store:

- Decisions run in the Worker. An object answers load, apply, purge and list, and its alarm deletes what has expired. List gives every row page by page, for a backup: most keys are random, so nothing else can name them all. Only the shell's own jobs call it, and no request of a client may lead there. A frame carries a version, since the Worker and the object can run different releases.
- An apply runs in `ctx.storage.transactionSync`. SQL cannot open a transaction there, and the platform rolls back only when the callback throws, so a refused effect leaves the callback as an exception (https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/).
- An account's object is named by the account's random id, never by an email address or a username.
- Expiry is checked when a row is read, so no decision waits for a cleanup.
- Object storage keeps its history, so no plaintext private key or token is ever written to it. It has no export of its own, so a backup is [a scheduled job](../../homelab/ident-worker/workerd/backups.mjs).

## 4. Proof

What the compiler can refuse is a type. The rest is a test, or a sentence in [the threat model](../THREAT-MODEL.md) or [the guide for owners](../../homelab/DEPLOY.md) that says what is not defended.

- **The judge is someone else's.** Expected values come from the vectors that standards bodies and other projects publish and from the OpenID Foundation's suite. A case that no publisher offers is written from the standard's text, never from our code; it lives in `vectors/`, in a family named `<crate>-derived` or `<source>-derived`. One runner reads every vector file and fails when no case ran.
- **Races run without threads.** `ident_testkit::race` takes decisions made on the same rows, in pairs and triples, and applies them in every order. The result must equal some serial order once each loser has decided again, and a row that was read and not guarded fails the test.
- **A store is proven where it runs.** [The Worker](../../homelab/ident-worker/src/workerd_gate.rs) runs `store_conformance` on its exact apply path: lost results, a guard that fails after a write, expired rows, reused ids, effects at the bound.
- **Nothing is formally verified.** To make that possible, decisions that grant, spend or revoke are moving into modules of their own, as pure functions: plain data in, the writes or the refusal out, with no closure, trait object, I/O or hash. [One for devices](../../crates/ident-oidc-provider/src/device_decide.rs) and [one for administrators](../../homelab/ident-accounts/src/admin/deciding.rs) show the shape. Such a move keeps the behaviour, judged by the tests there are.

## 5. Rules

1. Use the common crate for a job unless a technical reason rules it out, review it before adding it, and remove one that forces a workaround. Written here instead: the JWK types, so that a key's type fixes its algorithm, and the CBOR reader and other small parsers.
2. The lints in `Cargo.toml` and `clippy.toml` are errors. A crate that takes the workspace's lints has them at `forbid`: no line of it can call `unwrap` or `panic!`, index unchecked, convert with `as`, print, use `unsafe`, or reach a clock, a socket, a file or untyped JSON. No crate has a build script.
3. A public function takes text only to parse it into a validated type, and prefers an enum of two names to a `bool`.
4. One implementation for each concept. A helper two crates need moves to `ident-base`.
5. Every parser and every effect has a bound with a vector or test past it. The bound is checked before anything is allocated, a declared length is checked against the input that remains, and too much is a refusal of its own, `TooLarge` from a parser. What a crate cannot count, such as requests per address, the host must.

## 6. Choices that no standard settles

- **No permanent lock.** Failures lengthen the wait up to a cap of at least one hour, and only a completed login or recovery resets it. This departs from NIST SP 800-63B-4 3.2.2, which disables an authenticator after 100 consecutive failures, because a lock would let a stranger shut an owner out. A guesser gets [about 8,800 tries a year](../../crates/ident-factor/src/throttle.rs), and a sustained wait is signalled so that the host can alert.
- **A session lasts 30 days by default.** This departs from NIST SP 800-63B-4 2.2.3; [APPLICATIONS.md](../../homelab/APPLICATIONS.md#how-long-a-session-lasts) says how an owner shortens it.
- **HOTP is only the primitive under TOTP.** No counter is stored, so there is no look-ahead and no resynchronisation. Attempts, the last time step and each recovery code are rows of their own, so a match never rewrites the row that holds the key.
- **X25519 is not supported** in keys and tokens (ECDH-ES over OKP keys); one that uses it is `UnsupportedAlg`.
- **WebAuthn Level 3 to the letter** where a policy could be read into it. `uvInitialized` is reported and never refused: what it is worth is the consumer's choice. Every trust anchor whose subject matches is tried, so one anchor cannot hide another.
- **CBOR that an authenticator wrote** (the credential public key, the extensions, `attStmt`) is read in CTAP2 canonical order. The client may have written the outer `attestationObject` map again, so its key order is free; duplicate keys, indefinite lengths and integers not in shortest form are refused there too.
