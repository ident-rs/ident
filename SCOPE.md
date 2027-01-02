# Scope

Ident is an OpenID Provider that you host yourself, for one group of people who know each other. It holds the accounts, signs people in, and tells your applications who they are. One deployment serves one group. The project publishes the code and runs it for nobody else.

This page describes the first public version. ["What is built"](#what-is-built) says how far it is.

## What the first version does

**Signing in.** With a passkey, or with a password and a one-time code (TOTP) in one form with one answer. A password is never accepted alone, so every session rests on more than one factor. Passwords are off until the operator turns them on with the deploy command, for each new one is looked up at a service that lists leaked passwords, which gets five digits of its hash and never the password; [homelab/DEPLOY.md](homelab/DEPLOY.md#passwords) says how. Sensitive actions ask for a fresh sign-in.

**Accounts.** By invitation only. An invitation link enrols a passkey or a password with a one-time code, and gives recovery codes. People manage their own name, credentials and sessions, and add a passkey on another device with a link that lives 15 minutes; admins manage people, groups and invitations, and can read the audit log. The Services page reminds people of what they should do, and shows messages from admins, which can hold links, to people, groups or everybody.

**Recovery.** A recovery code, a link from an admin, or a link by email; an admin account has no recovery by email. Each one enrols a new credential, gives new recovery codes in place of the old, ends the old sessions and, unless the person keeps them, removes the older passkeys and password. None is a way to sign in.

**Sessions.** Each deployment sets how long a session lasts, within fixed bounds, for each way of signing in.

**Applications.** OpenID Connect with the authorization code flow and PKCE, discovery (OpenID Connect and OAuth 2.0 authorization server metadata), UserInfo, refresh tokens, which rotate for an application without a secret, and sign-out at the provider. An application that can be told is told when a session ends there, and when a person is turned off, loses a group it asks for or reaches their last day (back-channel logout); one that the deployment cannot reach over the internet keeps its own session until that ends. The device grant serves devices without a browser. A deployment declares its applications as a list, and an administrator can add others while it runs. An application lets nobody in until it names groups, a service is seen by nobody until it does, and neither can be open to everybody. A program without a person signs in with a key of its own (`private_key_jwt`) and gets a signed access token for one named service, for five minutes. The deployment's list names it and holds its public key; there is no secret for programs. For applications that need it, a client can send its secret in the request body (`client_secret_post`) and get role claims of its own. The ID token tells an application what its scopes allow, the name, the address and the groups, as UserInfo does.

**Cryptography.** Each application gets its tokens signed in the algorithm that its entry names: RS256, which the page for applications proposes because most applications understand it, ES256, or the post-quantum ML-DSA-65, once every application of the deployment can live with it ([homelab/APPLICATIONS.md](homelab/APPLICATIONS.md#post-quantum-signatures) says why). Signing keys rotate by themselves. Password hashing (Argon2id) runs in a Worker of its own.

**Running it.** The deployment target is Cloudflare Workers with Durable Objects. Only `ident-worker` depends on it; every other crate reaches storage, keys, time and mail through interfaces. Exports are encrypted with a hybrid of X25519 and ML-KEM-768.

## What it does not do

- Sign in by email, text message or another provider; open registration; password alone.
- Send the messages of admins by mail, or tell who has read or dismissed one.
- Serve several separate organisations, or synchronise with a directory (SCIM).
- Speak LDAP, RADIUS, or IEEE 802.1X in production yet. An offline-tested helper crate and CLI daemon are in `homelab/ident-directory/` (with shared pure-Rust TLS in `homelab/ident-tls/`); SAML may follow.
- Act as a forward-auth endpoint. An application without OpenID Connect sits behind a proxy that speaks it.
- The implicit and hybrid flows, dynamic client registration, pushed or signed authorization requests, token exchange, client certificates, front-channel logout, and the introspection and revocation endpoints.
- Fetch a client's keys from a URL: they are registered with the client.
- Issue certificates.
- Support deployments outside Cloudflare yet. The interfaces allow it, and an offline-tested standalone prototype is in `homelab/ident-standalone/`.
- Offer a choice where one good answer exists. An option is there only when a standard or a client needs it.

## What is built

Everything that the first version does is built and tested on a developer's machine. A trial deployment on Cloudflare has carried real sign-ins with real applications in a browser, and has sent mail.

[ROADMAP.md](ROADMAP.md) lists what is to be built next.

This is not proven:

- There has been no independent review of its security.
- Only the toolchain of `rust-toolchain.toml` builds the code; the older Rust that `Cargo.toml` allows is untested.
- On Cloudflare itself, one backup of three accounts was made by command and restored, and most of the operator's commands were run once, with the command of 0.1.1, which needs Wrangler. The API-based command ran on 2027-01-01 at `33a9e6f4` (update from 0.1.1, stop/retry, backup, restore, take-away) and in the `0.1.2` (`9879af7`) trial rehearsal (first deploy, passkey setup, pre-existing mail domain, interrupted subdomain setup/retry, `--mail-from none` preserving pre-existing DMARC, backup, status, take-away, restore). Not seen on live Cloudflare yet: apex mail domain setup/removal, live mail delivery, an `enabled: false` sending subdomain, the nightly backup, `ident cloudflare rotate pepper`, old key-encryption key deletion, and `0.1.3` changes (including auto-created `_dmarc` cleanup, `dns-check`, `/api/v1/directory/*` machine endpoints, `homelab/ident-directory`, and `homelab/ident-mcp`).
- Nor has anybody measured on live Cloudflare how the rate limits count, where storage is placed, how much CPU time a password hash takes, or actual billing against the estimates in [docs/COST.md](docs/COST.md). Chunked oversized `apps.json`, ML-DSA-65 signing, back-channel logout and mail retries, and private-address refusal are tested offline in `ident-host` and `workerd`, not yet observed live on Cloudflare.
