# ident-standalone

A minimal standalone, non-Cloudflare host for `ident-host` over `std::net::TcpListener`, backed by atomic durable files on local disk.

It exists to prove that `ident` runs cleanly outside Cloudflare Workers without new external dependencies:

- `src/store.rs` implements `ident_base::Store`, `Purge`, and `List` using a versioned JSON snapshot persisted with temp file + `sync_all` + atomic `rename` + parent directory `sync_all`.
- `src/host.rs` implements `ident_host::Shell` over those file stores (`stores/provider.json`, `stores/passkeys.json`, `stores/directory.json`, `stores/account-<id>.json`) and persists the deployment's `kek`, `pepper`, and setup token digest in `keys.json` (mode `0600` on Unix).
- `src/wire.rs` and `src/server.rs` serve HTTP/1.1 with bounded request headers (`16_384` bytes) and bodies (`ident_oidc_provider::MAX_BODY`), rejecting duplicate `Content-Length` and `Transfer-Encoding`.

## Usage

```sh
bazel run //homelab/ident-standalone:standalone -- --data /path/to/state --bind 127.0.0.1:8080 --issuer http://localhost:8080 --rp localhost [--pages /path/to/built]
```

Options:

- `--data <dir>`: state directory (created if missing).
- `--bind <addr>`: TCP listen address (default `127.0.0.1:8080`).
- `--issuer <url>`: issuer URL (default `https://id.example`).
- `--rp <domain>`: WebAuthn RP ID (default `id.example`).
- `--origin <url>`: own origin when serving behind another URL (for local testing over HTTP, `http://localhost:<port>`).
- `--pages <dir>`: built UI directory containing `manifest.json`.
- `--service-name <name>`: display name for pages (default `Ident standalone`).
- `--backdate-initial-keys`: on first creation only, backdate the first signing keys by `EMERGENCY_LEAD_SECS` so they can sign immediately.

On first creation, `ident-standalone` prints the one-time setup token to stdout. On subsequent starts, it reloads `keys.json` and all stores from `--data` without regenerating secrets or losing accounts, passkeys, signing keys, or registered clients.

This crate is a minimal reference host, not a production replacement for the Cloudflare Worker: mail delivery, breach-range fetching, and back-channel logout outbound HTTP are disabled, and rate limiting returns `Admit::Unknown`.
