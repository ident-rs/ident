# Roadmap

What is to be built, for people. Take an item or bring your own idea: [CONTRIBUTING.md](CONTRIBUTING.md) says how.
A change that finishes an item deletes it here.

## Next

- **Mail domain.** The deploy command sets up the mail domain, and can undo it. Done when it prints what it will change, makes only what is missing, and undoing it removes that and nothing else.
- **Trial on Cloudflare.** People join, sign in to one real application, lose a device and recover. Done when what [SCOPE.md](SCOPE.md#what-is-built) says nobody has seen on Cloudflare is seen there or corrected.
- **Security review.** A strong model reviews the code that holds keys, sessions or tokens, with [the threat model](docs/THREAT-MODEL.md) in hand. Done when each finding is fixed with a test, or is written down as not claimed, and none above low is open.
- **Real applications.** Connect them one at a time, with a page that says how to connect one. This comes after the trial. Done when [SECURITY.md](SECURITY.md) names the version that carries the real sign-ins.
- **Second passkey.** People are asked to add one, so that a lost device is not a recovery.
- **Remembered consent.** The group's own applications do not ask again.
- **Fuzz the parsers.** CBOR first (`crates/ident-webauthn-rp/src/cbor.rs`), then JOSE (`crates/ident-jose`). Done when each has a fuzz target and what it found is an ordinary test.

## Later

In no order.

- **Server metadata.** The host serves the authorization server metadata document.
- **Key life cycle.** One test signs, rotates and retires a key under every algorithm.
- **Followups.** A lost followup is kept.
- **DNS check.** A command checks the DNS records of the mail domain.
- **Accessibility.** Every page is usable by keyboard and screen reader.
- **WebAuthn extensions.**
- **LDAP and RADIUS.** Through a helper that runs beside the applications.
- **First proof in Lean.** Of one property of the code that accepts tokens or sessions.
- **FIDO conformance.** Run the FIDO Alliance's server tests against `ident-webauthn-rp`.
- **Backup page.** An administrator sees whether last night's backup was made.
- **Measured cost.** Count what a sign-in costs on Cloudflare, against the goal in [README.md](README.md#aims).
- **A second platform.** The host runs somewhere other than Cloudflare Workers.

## Not planned

[SCOPE.md](SCOPE.md#what-it-does-not-do) lists what ident does not do.
