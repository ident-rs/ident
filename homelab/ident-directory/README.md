# ident-directory

A minimal LDAPv3/LDAPS and RADIUS/EAP-TLS sidecar for legacy applications and IEEE 802.1X network access control (wired and wireless NAS / authenticators).

## Architecture

`ident-directory` is a pure safe (`#![forbid(unsafe_code)]`) native crate built on `ident-tls` (pure-Rust `rustls` 0.23 `CryptoProvider`):

- `md5`: pure safe RFC 1321 MD5 / HMAC-MD5 used only for RADIUS (RFC 2865/2869) and MS-MPPE key wrapping (RFC 2548).
- `ber`: bounded ASN.1 BER encoder and decoder.
- `ldap`: minimal LDAPv3 codec and stateful connection handler (plain TCP or native LDAPS on TCP 636 via `ident-tls`).
- `radius`: RADIUS packet codec (`Access-Request`, `Access-Accept`, `Access-Reject`, `Access-Challenge`), PAP `User-Password` hiding (RFC 2865), `Message-Authenticator` verification (RFC 2869), `EAP-Message` splitting/reassembly, opaque `State`, `MS-MPPE-Send-Key`/`MS-MPPE-Recv-Key` (RFC 2548), RFC 3580 dynamic VLANs, and MAC Auth Bypass (`Service-Type=Call-Check`).
- `eap_tls`: RFC 5216 (TLS 1.2) and RFC 9190 (TLS 1.3) EAP-TLS state machine with `L`/`M`/`S` fragmentation/reassembly, bounded opaque `State` table with TTL, X.509 CN/SAN identity matching against the roster, group-to-VLAN assignment, and 64-byte MSK export.
- `sync`: native HTTPS client signing an Ed25519 `private_key_jwt` assertion to fetch `GET <issuer>/api/v1/directory/roster` and atomically cache it on disk (`0600`, temp file + `sync_all` + `rename`) so LAN 802.1X survives WAN outages.
- `cli` / `main`: runnable `directory --config <path>` daemon.
- `auth`: legacy password + TOTP and scoped `at+jwt` authentication.

## Threat-model invariants

- **No password-alone login.** Legacy LDAP/RADIUS binds require both password + fresh TOTP or a scoped `at+jwt`.
- **Mutual TLS for 802.1X.** EAP-TLS verifies every supplicant certificate against the configured client CA and checks that the mapped user is `active` in the roster and matches an authorized VLAN rule (when `require_group_match` is `true`).
- **BlastRADIUS mitigation.** Keep `require_message_authenticator = true` so every `Access-Request` is verified with RFC 2869 `Message-Authenticator`.
- **Offline survival without widening access.** On sync failure, the daemon keeps the last atomically committed roster cache. Disabled or ended users are marked `active: false` on the next successful sync and immediately rejected on new 802.1X handshakes.
- **No secrets in logs or `Debug`.** Passwords, shared secrets, tokens, and MPPE VSAs are redacted in `Debug` and zeroized on drop.

## Remote `ident` configuration (`apps.json`)

Register a machine client in `apps.json` with resource `<issuer>/api/v1/directory` and scope `directory:read`:

```json
{
  "machines": [
    {
      "client_id": "lan-directory",
      "jwks": {
        "keys": [
          {
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "kid": "2026-12",
            "x": "<base64url raw 32-byte public key>"
          }
        ]
      },
      "resources": [
        {
          "resource": "https://id.example.org/api/v1/directory",
          "scope": "directory:read"
        }
      ]
    }
  ],
  "resources": [
    {
      "resource": "https://id.example.org/api/v1/directory",
      "scope": "directory:read",
      "access_token_signed_response_alg": "ES256"
    }
  ]
}
```

## Daemon configuration example

```json
{
  "radius_bind": "0.0.0.0:1812",
  "radius_secret_file": "/etc/ident-directory/radius.secret",
  "require_message_authenticator": true,
  "tls_cert": "/etc/ident-directory/server.pem",
  "tls_key": "/etc/ident-directory/server-key.pem",
  "client_ca": "/etc/ident-directory/client-ca.pem",
  "ldaps_bind": "0.0.0.0:636",
  "group_vlans": [
    { "group": "staff", "vlan": 10 },
    { "group": "guests", "vlan": 20 }
  ],
  "default_vlan": null,
  "require_group_match": true,
  "mab_allowlist": [
    { "mac": "aa:bb:cc:dd:ee:ff", "vlan": 30 }
  ],
  "sync": {
    "issuer": "https://id.example.org",
    "client_id": "lan-directory",
    "kid": "2026-12",
    "private_key_file": "/etc/ident-directory/sync-key.pem",
    "ca_file": "/etc/ssl/certs/ca-certificates.crt",
    "cache_path": "/var/lib/ident-directory/roster.json",
    "interval_secs": 300
  }
}
```

Run the daemon:

```sh
directory --config /etc/ident-directory/config.json
```

## 802.1X authenticator / NAS setup

Configure your IEEE 802.1X authenticator (wired switch or wireless access point):

1. Add a RADIUS authentication profile pointing to the host running `directory` on UDP port `1812` with the exact shared secret stored in `radius.secret`.
2. Enable RADIUS-assigned dynamic VLANs (RFC 3580 attributes `Tunnel-Type=13`, `Tunnel-Medium-Type=6`, `Tunnel-Private-Group-Id=<vlan>`).
3. Enable `Message-Authenticator` (RFC 2869) on outgoing `Access-Request` packets.
4. For wired ports or headless devices that cannot run EAP-TLS, enable MAC authentication (`Service-Type=Call-Check`) and add their MAC addresses to `mab_allowlist`.
5. For wireless SSIDs or wired ports serving user devices, select WPA2/WPA3-Enterprise (802.1X) with EAP-TLS pointing at the same RADIUS profile.

## Admin and member UX walkthrough

### Administrator

1. Stand up an internal CA for server and device certificates; issue a server certificate for the `directory` host and install the CA certificate in `client_ca`.
2. Generate an Ed25519 key pair for roster syncing, add the public key to `apps.json` under `machines`, and deploy the remote `ident` instance.
3. Map `ident` groups (`staff`, `guests`, etc.) to VLAN IDs in `config.json`.
4. Start `directory --config /etc/ident-directory/config.json`. It loads the last cached roster immediately and refreshes in the background.
5. To revoke a person's network access, disable their account or remove them from the mapped group in `ident` (and revoke their device certificate on your CA). On the next sync, `directory` marks them inactive and rejects new 802.1X handshakes.

### Member

1. Receive a device certificate signed by the site CA whose SAN email (or subject CN) matches your `ident` email (or username).
2. Install the CA root certificate and your device certificate/private key on your laptop or phone.
3. Connect to the 802.1X network using EAP-TLS; the supplicant validates the server certificate, presents your device certificate, and is placed automatically into your group's VLAN.
