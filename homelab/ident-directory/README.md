# ident-directory

A small LDAPv3 and RADIUS sidecar helper for legacy applications that cannot speak OpenID Connect.

## Architecture

`ident-directory` is a pure safe (`#![forbid(unsafe_code)]`) library crate with zero external dependencies beyond those already in the workspace:

- `md5`: pure safe RFC 1321 MD5 (and RFC 2104 HMAC-MD5) used only for RFC 2865/2869 RADIUS compatibility.
- `ber`: bounded ASN.1 BER encoder and decoder (definite lengths only, capped frame size and nesting depth).
- `ldap`: minimal LDAPv3 codec (`BindRequest`, `BindResponse`, `SearchRequest`, `SearchResultEntry`, `SearchResultDone`, `UnbindRequest`) and stateful connection handler.
- `radius`: minimal RADIUS codec (`Access-Request`, `Access-Accept`, `Access-Reject`), PAP `User-Password` hiding/unhiding (RFC 2865 section 5.2), Response Authenticator (RFC 2865 section 3), and `Message-Authenticator` (RFC 2869 section 5.14) verified in constant time.
- `auth`: multi-factor authentication enforcing **password + TOTP** (via `ident-factor`'s RFC 6238 `Totp` and `Throttle`) or **scoped app-token** verification (via `ident-jose` with key-pinned algorithms, issuer, audience, expiry, and scope checks).
- `server`: thin synchronous `std::net` TCP (LDAP) and UDP (RADIUS) handlers.

## Threat-model invariants

- **No password-alone login.** `Credential` has no bare-password variant. Human binds and RADIUS requests must present both a password and a fresh TOTP code; service binds must present a scoped, validly signed JWT.
- **No anonymous enumeration.** LDAP `SearchRequest` is rejected with `InsufficientAccessRights` until a bind succeeds, and a failed re-bind clears any prior session identity.
- **Single-use TOTP with paired consumption.** A TOTP step is consumed only when both password and TOTP match, preventing a wrong password from burning a code and preventing code replay across LDAP and RADIUS.
- **Constant-time verification.** Password verifiers, RADIUS `Message-Authenticator`, and Response Authenticators are compared with `subtle::ConstantTimeEq`.
- **Bounded parsing.** LDAP frames are capped at 64 KiB, BER nesting at 16 levels, filter nodes and requested attributes at 64, and RADIUS packets at RFC 2865's 20..=4096 bytes with `User-Password` capped at 128 bytes.
- **No secrets in logs or `Debug`.** Passwords, TOTP codes, shared secrets, tokens, and raw packet payloads are wrapped in `SecretBytes`/`Zeroizing` and redacted in `Debug`. Auth failures return one generic error regardless of whether the account exists or which factor failed.

## Running beside applications

Embed `ident-directory` in a sidecar process next to the legacy application on a private loopback or LAN network:

- Place TLS in front of the LDAP listener (LDAPS / stunnel / local loopback) because LDAP simple binds carry credentials inside the BER frame.
- Use a unique random shared secret per RADIUS client, and keep `require_message_authenticator = true` to enforce RFC 2869 `Message-Authenticator` on every `Access-Request`.
- In production, back `PasswordVerifier` with ident's own password-checking endpoint (Argon2id runs in ident's password worker) rather than storing password hashes in the sidecar.
- Scope app-token JWK sets to the exact issuer, audience, and required scope expected by the directory.
