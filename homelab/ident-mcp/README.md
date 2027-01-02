# `ident-mcp`

A minimal, zero-extra-dependency stdio JSON-RPC 2.0 MCP server for inspecting an `ident` roster, validating and planning `apps.json` changes, and optionally applying scoped `groups:write` group/membership changes.

## Tools

| Tool | Default mode | Effect |
| --- | --- | --- |
| `ident_list_roster` | Read-only | Calls `GET <issuer>/api/v1/directory/roster` via `ident-tls` + `private_key_jwt` (`directory:read`) |
| `ident_inspect_apps` | Read-only | Reads & validates configured local `apps_path` (and optional `directory_config_path` VLAN map) using `ident-host`'s real parser |
| `ident_plan_app_change` | Dry-run | Validates proposed `apps.json` (refusing invalid entries, empty `groups`, and `"groups": "everybody"`), returns line diff; writes atomically (`0600`) to `apps_path` only when `write: true` |
| `ident_plan_group_changes` | Dry-run | Diffs `create_groups`, `remove_groups`, and `memberships` against live roster |
| `ident_apply_group_changes` | Opt-in write | Requires `confirm: true`, `allow_groups_write: true` in config, and a `groups:write` machine token; fails closed on `403` |

## MCP Client Configuration Example

```json
{
  "mcpServers": {
    "ident": {
      "command": "/usr/local/bin/ident-mcp",
      "args": ["--config", "/etc/ident-mcp/config.json"]
    }
  }
}
```

Example `/etc/ident-mcp/config.json` (default read/validate/plan mode):

```json
{
  "issuer": "https://id.example.org",
  "client_id": "mcp-config",
  "kid": "mcp-config-1",
  "key_path": "/etc/ident-mcp/client-ed25519.pem",
  "apps_path": "/etc/ident/apps.json",
  "directory_config_path": "/etc/ident-directory/vlans.json",
  "ca_cert_path": "/etc/ssl/certs/ca-bundle.pem",
  "allow_groups_write": false
}
```

## `apps.json` Machine Entry Snippets

Read/validate/plan only (`directory:read`):

```json
{
  "resource": "https://id.example.org/api/v1/directory",
  "scope": "directory:read",
  "access_token_signed_response_alg": "ES256"
}
```

```json
{
  "client_id": "mcp-config",
  "jwks": { "keys": [ { "kty": "OKP", "crv": "Ed25519", "kid": "mcp-config-1", "x": "<base64url-pubkey>" } ] },
  "resources": [
    { "resource": "https://id.example.org/api/v1/directory", "scope": "directory:read" }
  ]
}
```

Opt-in group mutations (`directory:read groups:write`) — also set `"allow_groups_write": true` in `config.json`:

```json
{
  "resource": "https://id.example.org/api/v1/directory",
  "scope": "directory:read groups:write",
  "access_token_signed_response_alg": "ES256"
}
```

## Security Model

- File access is strictly restricted to the configured `apps_path` and `directory_config_path`; tool callers cannot pass arbitrary filesystem paths.
- Diagnostics go strictly to `stderr`; JSON-RPC 2.0 protocol output goes strictly to `stdout`.
- Private keys, JWT assertions, and bearer tokens are held in `Zeroizing` buffers and never logged.
- `ident-mcp` cannot deploy `apps.json` (deploys remain human-triggered), and `groups:write` cannot touch admin roles, recovery links, email vouching, account standing/deletion, sessions, or credentials.
- Every server-side group/membership mutation writes an audit log entry under the machine `client_id` before applying.
