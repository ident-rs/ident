# The crates

Building blocks that anybody may use, each with its own bounds. Nothing here depends on pages, a cloud or [`homelab/`](../homelab/README.md), tests included.

Pre-release and not audited: see [SECURITY.md](../SECURITY.md). Take one with `cargo add ident-jose`. All but `ident-wipe` are published, with one version, and any interface may change with the next.

| Crate | What it is for |
|---|---|
| `ident-base` | What the others share: time, entropy, secrets, digests, strict base64url and the store effect |
| `ident-expose` | The one way to read secret bytes, apart so that a crate must ask for it by name |
| `ident-jose` | Signed tokens and keys: JWS, JWK, JWA and JWT |
| `ident-webauthn-rp` | Passkeys: the WebAuthn Level 3 ceremonies of a relying party |
| `ident-factor` | Passwords with Argon2id, one-time codes, recovery codes and the throttle they share |
| `ident-password-inprocess` | The password login of `ident-factor` for a host of one process, which computes the hash itself |
| `ident-oidc-provider` | An OpenID Connect provider as steps over a store that you supply |
| `ident-store-memory` | For tests: the in-memory reference store |
| `ident-testkit` | For tests: the vector runner, the store and race harnesses, and a virtual passkey device |
| `ident-wipe` | For tests: probes that `ident-base` wipes the memory it owns |

The names of a crate's tests say what it does, and its documentation what it leaves to you. [The design](../docs/primitives/ARCHITECTURE.md) says why they are cut as they are.
