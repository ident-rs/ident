# Roadmap

What is to be built, for people. Take an item or bring your own idea: [CONTRIBUTING.md](CONTRIBUTING.md) says how.
A change that finishes an item deletes it here.

## Next

- **Mail domain.** The deploy command sets up the mail domain, and can undo it. Done when it prints what it will change, makes only what is missing, and undoing it removes that and nothing else.
- **Trial on Cloudflare.** People join, sign in to one real application, lose a device and recover. Done when what [SCOPE.md](SCOPE.md#what-is-built) says nobody has seen on Cloudflare is seen there or corrected.
- **Security review.** A strong model reviews the code that holds keys, sessions or tokens, with [the threat model](docs/THREAT-MODEL.md) in hand. Done when each finding is fixed with a test, or is written down as not claimed, and none above low is open.
- **Real applications.** Connect them one at a time, with a page that says how to connect one. This comes after the trial. Done when [SECURITY.md](SECURITY.md) names the version that carries the real sign-ins.

## Later

In no order.

- **Followups.** A clean-up that is lost after a day is carried out later.
- **DNS check.** A command checks the DNS records of the mail domain.
- **Accessibility.** Every page is usable by keyboard and screen reader.
- **LDAP and RADIUS.** Through a helper that runs beside the applications.
- **First proof in Lean.** Of one property of the code that accepts tokens or sessions.
- **FIDO conformance.** Run the FIDO Alliance's external server conformance tool (with MDS3) against `ident-webauthn-rp` (offline WebAuthn Level 3 server conformance is in `crates/ident-webauthn-rp/tests/`).
- **Measured cost.** Count what a sign-in costs on Cloudflare, against the goal in [README.md](README.md#aims).
- **A second platform.** The host runs somewhere other than Cloudflare Workers.

## Not planned

[SCOPE.md](SCOPE.md#what-it-does-not-do) lists what ident does not do.
