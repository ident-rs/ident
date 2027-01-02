# Roadmap

What is to be built, for people. Take an item or bring your own idea: [CONTRIBUTING.md](CONTRIBUTING.md) says how.
A change that finishes an item deletes it here.

## Next

- **Mail domain.** The deploy command sets up the mail domain, and can undo it. Done when it prints what it will change, makes only what is missing, and undoing it removes that and nothing else.
- **Trial on Cloudflare.** People join, sign in to one real application, lose a device and recover. Done when what [SCOPE.md](SCOPE.md#what-is-built) says nobody has seen on Cloudflare is seen there or corrected.
- **Security review.** A strong model reviews the code that holds keys, sessions or tokens, with [the threat model](docs/THREAT-MODEL.md) in hand. Done when each finding is fixed with a test, or is written down as not claimed, and none above low is open.
- **Real applications.** Connect them one at a time, with a page that says how to connect one. [homelab/APP-GUIDES.md](homelab/APP-GUIDES.md) holds machine-verified setup recipes; connecting real sign-ins comes after the trial. Done when [SECURITY.md](SECURITY.md) names the version that carries the real sign-ins.

## Later

In no order.

- **LDAP and RADIUS.** Through a helper that runs beside the applications. `homelab/ident-directory/` now includes IEEE 802.1X EAP-TLS (RFC 5216/9190), MS-MPPE, RFC 3580 dynamic VLANs, MAB, LDAPS, HTTPS roster sync from `GET /api/v1/directory/roster` with an atomic disk cache, and a CLI daemon (tested offline; live NAS/supplicant and `openssl` interop remain).
- **MCP configuration control.** `homelab/ident-mcp/` provides a local stdio JSON-RPC 2.0 server for `apps.json` validation/planning and group/membership management (default read/plan; opt-in audited `groups:write` machine endpoints tested offline; live operator trial remains).
- **First proof in Lean.** Of one property of the code that accepts tokens or sessions.
- **FIDO conformance.** Run the FIDO Alliance's external server conformance tool (with MDS3) against `ident-webauthn-rp` (offline WebAuthn Level 3 server conformance is in `crates/ident-webauthn-rp/tests/`).
- **Measured cost.** Count what a sign-in costs on live Cloudflare, against the goal in [README.md](README.md#aims) (host-level operation counts and $5/month estimates are in [docs/COST.md](docs/COST.md)).
- **A second platform.** The host runs somewhere other than Cloudflare Workers. An offline-tested standalone prototype with atomic file storage and optional native HTTPS (`homelab/ident-tls/`) is in `homelab/ident-standalone/`; production hardening remains.

## Not planned

[SCOPE.md](SCOPE.md#what-it-does-not-do) lists what ident does not do.
