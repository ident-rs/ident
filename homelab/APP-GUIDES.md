# Application guides

These recipes connect seven common applications to an `ident` deployment at `https://id.example.org`.

Before you deploy any snippet:

- Replace `https://id.example.org` and each application's address with your own.
- Run `./ident secret` for each application, put the secret in the application, and replace the placeholder digest `LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ` with the `client_secret_sha256` line it prints.
- Keep all applications you want in one `apps.json` file: [`./ident cloudflare deploy --clients apps.json` replaces the whole file list](APPLICATIONS.md#add-them-in-a-file).
- Change `groups` to the groups that may enter. Without a group nobody can sign in, administrators included.

## Grafana

Grafana uses its built-in generic OAuth provider. It supports PKCE (`S256`) and maps roles from either `groups` or `role_claim`.

In `grafana.ini`:

```ini
[auth.generic_oauth]
enabled = true
name = ident
client_id = grafana
client_secret = <secret from ./ident secret>
scopes = openid profile email groups
auth_url = https://id.example.org/authorize
token_url = https://id.example.org/token
api_url = https://id.example.org/userinfo
signout_redirect_url = https://id.example.org/end_session?post_logout_redirect_uri=https://grafana.example.org/login
use_pkce = true
use_refresh_token = true
role_attribute_path = role
allow_assign_grafana_admin = true
```

In `apps.json`:

```json
{
  "clients": [
    {
      "client_id": "grafana",
      "client_name": "Grafana",
      "redirect_uris": ["https://grafana.example.org/login/generic_oauth"],
      "post_logout_redirect_uris": ["https://grafana.example.org/login"],
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
      "id_token_signed_response_alg": "RS256",
      "refresh": true,
      "groups": ["admins", "family"],
      "role_claim": {
        "name": "role",
        "roles": [
          { "group": "admins", "value": "GrafanaAdmin" },
          { "group": "family", "value": "Viewer" }
        ]
      }
    }
  ]
}
```

## Immich

Configure Immich under **Administration → Settings → OAuth Authentication**:

- **Issuer URL**: `https://id.example.org`
- **Client ID**: `immich`
- **Client Secret**: `<secret from ./ident secret>`
- **Scope**: `openid email profile`
- **Signing Algorithm**: `RS256`
- **Token Endpoint Auth Method**: `client_secret_post`
- **Mobile Redirect URI Override**: leave at the default (`app.immich:///oauth-callback`)

In `apps.json`:

```json
{
  "clients": [
    {
      "client_id": "immich",
      "client_name": "Immich",
      "redirect_uris": [
        "https://immich.example.org/auth/login",
        "https://immich.example.org/user-settings",
        "app.immich:///oauth-callback"
      ],
      "post_logout_redirect_uris": ["https://immich.example.org/auth/login"],
      "token_endpoint_auth_method": "client_secret_post",
      "client_secret_sha256": "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
      "id_token_signed_response_alg": "RS256",
      "refresh": true,
      "groups": ["family"]
    }
  ]
}
```

If an older Immich release omits PKCE challenges, add `"pkce_optional": true` to the entry.

## Nextcloud

Install the **OpenID Connect Login** app (`user_oidc`) and add a provider:

- **Identifier**: `ident`
- **Client ID**: `nextcloud`
- **Client Secret**: `<secret from ./ident secret>`
- **Discovery Endpoint**: `https://id.example.org/.well-known/openid-configuration`
- **Scope**: `openid profile email groups`
- **Mapping → Groups**: `groups` (turn on **Group provisioning** if you want Nextcloud groups synced)
- Turn on **Send ID token hint on logout** if you use single sign-out.

In `apps.json` (replace `1` in `backchannel_logout_uri` with the provider ID shown by `user_oidc`, or remove that line if Nextcloud is not reachable from the internet):

```json
{
  "clients": [
    {
      "client_id": "nextcloud",
      "client_name": "Nextcloud",
      "redirect_uris": ["https://cloud.example.org/apps/user_oidc/code"],
      "post_logout_redirect_uris": ["https://cloud.example.org/"],
      "backchannel_logout_uri": "https://cloud.example.org/apps/user_oidc/backchannel-logout/1",
      "backchannel_logout_session_required": true,
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
      "id_token_signed_response_alg": "RS256",
      "pkce_optional": true,
      "refresh": true,
      "groups": ["family"]
    }
  ]
}
```

## Open WebUI

Set these environment variables for Open WebUI:

```sh
ENABLE_OAUTH_SIGNUP=true
OPENID_PROVIDER_URL=https://id.example.org/.well-known/openid-configuration
OAUTH_PROVIDER_NAME=ident
OAUTH_CLIENT_ID=open-webui
OAUTH_CLIENT_SECRET=<secret from ./ident secret>
OAUTH_SCOPES="openid email profile groups"
ENABLE_OAUTH_GROUP_MANAGEMENT=true
OAUTH_GROUPS_CLAIM=groups
```

In `apps.json`:

```json
{
  "clients": [
    {
      "client_id": "open-webui",
      "client_name": "Open WebUI",
      "redirect_uris": ["https://chat.example.org/oauth/oidc/callback"],
      "post_logout_redirect_uris": ["https://chat.example.org/"],
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
      "id_token_signed_response_alg": "RS256",
      "pkce_optional": true,
      "groups": ["family"]
    }
  ]
}
```

To map roles automatically, add a `role_claim` (for example `admins` to `admin`, `family` to `user`) and set `ENABLE_OAUTH_ROLE_MANAGEMENT=true` and `OAUTH_ROLES_CLAIM=role`.

## Forgejo / Gitea

Under **Site Administration → Authentication Sources → Add Authentication Source**:

- **Authentication Type**: `OAuth2`
- **Authentication Name**: `ident`
- **OAuth2 Provider**: `OpenID Connect`
- **Client ID**: `forgejo`
- **Client Secret**: `<secret from ./ident secret>`
- **OpenID Connect Auto Discovery URL**: `https://id.example.org/.well-known/openid-configuration`
- **Additional Scopes**: `email profile groups`
- **Group Claim Name**: `groups` (optional: fill in **Admin Group** or **Group Team Map**)

In `apps.json`:

```json
{
  "clients": [
    {
      "client_id": "forgejo",
      "client_name": "Forgejo",
      "redirect_uris": ["https://git.example.org/user/oauth2/ident/callback"],
      "post_logout_redirect_uris": ["https://git.example.org/"],
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
      "id_token_signed_response_alg": "RS256",
      "pkce_optional": true,
      "groups": ["admins", "family"]
    }
  ]
}
```

Use the same recipe for Gitea. Do not enable `ML-DSA-65` anywhere on the deployment if your Forgejo or Gitea build bundles `go-oidc` older than 3.20 ([APPLICATIONS.md](APPLICATIONS.md#post-quantum-signatures)).

## Home Assistant

Home Assistant does not include native OIDC sign-in. Choose one of two setups:

1. Put Home Assistant behind [`oauth2-proxy`](#oauth2-proxy) so you need no custom component.
2. Install a third-party OIDC integration such as `hass-oidc-auth` and point it at `https://id.example.org/.well-known/openid-configuration`. Check the integration's callback URL and enter it below.

In `apps.json` (for `hass-oidc-auth` at `https://ha.example.org`):

```json
{
  "clients": [
    {
      "client_id": "home-assistant",
      "client_name": "Home Assistant",
      "redirect_uris": ["https://ha.example.org/auth/oidc/callback"],
      "post_logout_redirect_uris": ["https://ha.example.org/"],
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
      "id_token_signed_response_alg": "RS256",
      "groups": ["family"]
    }
  ]
}
```

A Home Assistant instance that the internet cannot reach cannot receive back-channel logout notices, so it keeps its own session until that session ends ([APPLICATIONS.md](APPLICATIONS.md#sign-out)).

## oauth2-proxy

Use `oauth2-proxy` in front of internal web applications that have no OIDC support of their own.

Key flags (or matching `OAUTH2_PROXY_*` environment variables):

```sh
oauth2-proxy \
  --provider=oidc \
  --oidc-issuer-url=https://id.example.org \
  --client-id=oauth2-proxy \
  --client-secret=<secret from ./ident secret> \
  --redirect-url=https://proxy.example.org/oauth2/callback \
  --scope="openid profile email groups" \
  --code-challenge-method=S256 \
  --cookie-secret=<32 random bytes, base64url> \
  --session-store-type=redis \
  --redis-connection-url=redis://127.0.0.1:6379 \
  --cookie-refresh=55m \
  --email-domain="*" \
  --upstream=http://127.0.0.1:8080
```

Keep sessions on the server side (`--session-store-type=redis`) instead of in a browser cookie: ID tokens carrying many groups can exceed the 4 KB cookie limit and sign people out ([APPLICATIONS.md](APPLICATIONS.md#known-problems)).

In `apps.json`:

```json
{
  "clients": [
    {
      "client_id": "oauth2-proxy",
      "client_name": "oauth2-proxy",
      "redirect_uris": ["https://proxy.example.org/oauth2/callback"],
      "post_logout_redirect_uris": ["https://proxy.example.org/"],
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
      "id_token_signed_response_alg": "ES256",
      "refresh": true,
      "groups": ["family"]
    }
  ]
}
```
