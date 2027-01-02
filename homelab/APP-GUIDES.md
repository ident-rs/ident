# Application guides

These recipes connect seven common applications to an `ident` deployment at `https://id.example.org`.

Before you deploy any snippet:

- Replace `https://id.example.org` and each application's address with your own.
- Run `./ident secret` for each application, put the secret in the application, and replace the placeholder digest `AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI` (32 bytes of `0x02`, no usable secret) with the `client_secret_sha256` line it prints.
- Keep all applications you want in one `apps.json` file: [`./ident cloudflare deploy --clients apps.json` replaces the whole file list](APPLICATIONS.md#add-them-in-a-file).
- Change `groups` to the groups that may enter. Without a group nobody can sign in, administrators included.

## Grafana

Grafana uses its built-in generic OAuth provider. It supports PKCE (`S256`) and maps roles from either `groups` or `role_claim`.

In `grafana.ini` (set `root_url = https://grafana.example.org/` under `[server]`):

```ini
[auth.generic_oauth]
enabled = true
name = ident
client_id = grafana
client_secret = <secret from ./ident secret>
scopes = openid profile email groups offline_access
auth_url = https://id.example.org/authorize
token_url = https://id.example.org/token
api_url = https://id.example.org/userinfo
auth_style = InHeader
signout_redirect_url = https://id.example.org/end_session?client_id=grafana&post_logout_redirect_uri=https%3A%2F%2Fgrafana.example.org%2Flogin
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
      "client_secret_sha256": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
      "id_token_signed_response_alg": "RS256",
      "refresh": true,
      "groups": ["admins", "family"],
      "role_claim": {
        "name": "role",
        "roles": [
          { "group": "admins", "value": "Admin" },
          { "group": "family", "value": "Viewer" }
        ]
      }
    }
  ]
}
```

If you give no `role_claim`, set `skip_org_role_sync = true`, or each sign-in resets everyone to `Viewer`. Leave `oauth_allow_insecure_email_lookup` off.

## Immich

Configure Immich under **Administration → Settings → OAuth Authentication**:

- **Issuer URL**: `https://id.example.org`
- **Client ID**: `immich`
- **Client Secret**: `<secret from ./ident secret>`
- **Scope**: `openid email profile offline_access`
- **Signing Algorithm**: `RS256`
- **Token Endpoint Auth Method**: `client_secret_basic`
- **Mobile Redirect URI Override**: `https://immich.example.org/api/oauth/mobile-redirect`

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
        "https://immich.example.org/api/oauth/mobile-redirect"
      ],
      "post_logout_redirect_uris": ["https://immich.example.org/auth/login"],
      "backchannel_logout_uri": "https://immich.example.org/api/oauth/backchannel-logout",
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
      "id_token_signed_response_alg": "RS256",
      "refresh": true,
      "groups": ["family"]
    }
  ]
}
```

Warning: Immich assigns an existing account (including an administrator's) to whoever signs in with that email address, confirmed or not. If you configure `immich_role` via `role_claim`, give every entering group a role (`admin` or `user`): a person without one keeps their previous role, so a former administrator stays administrator.

## Nextcloud

Install the **OpenID Connect user backend** app (`user_oidc`) and add a provider:

- **Identifier**: `ident`
- **Client ID**: `nextcloud`
- **Client Secret**: `<secret from ./ident secret>`
- **Discovery Endpoint**: `https://id.example.org/.well-known/openid-configuration`
- **Scope**: `openid profile email groups offline_access`
- Leave **Use unique user ID** on: without it a person gets the account with the same user ID.
- Turn on **Send ID token hint on logout** if you use single sign-out.

In `apps.json` (remove `backchannel_logout_uri` and `backchannel_logout_session_required` if Nextcloud is not reachable from the internet):

```json
{
  "clients": [
    {
      "client_id": "nextcloud",
      "client_name": "Nextcloud",
      "redirect_uris": [
        "https://cloud.example.org/apps/user_oidc/code",
        "https://cloud.example.org/index.php/apps/user_oidc/code"
      ],
      "post_logout_redirect_uris": ["https://cloud.example.org/"],
      "backchannel_logout_uri": "https://cloud.example.org/index.php/apps/user_oidc/backchannel-logout/ident",
      "backchannel_logout_session_required": true,
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
      "id_token_signed_response_alg": "RS256",
      "refresh": true,
      "groups": ["family"]
    }
  ]
}
```

## Open WebUI

Set these environment variables for Open WebUI:

```sh
WEBUI_URL=https://chat.example.org
OPENID_REDIRECT_URI=https://chat.example.org/oauth/oidc/callback
OPENID_PROVIDER_URL=https://id.example.org/.well-known/openid-configuration
OAUTH_PROVIDER_NAME=ident
OAUTH_CLIENT_ID=open-webui
OAUTH_CLIENT_SECRET=<secret from ./ident secret>
OAUTH_SCOPES="openid email profile groups"
OAUTH_CODE_CHALLENGE_METHOD=S256
OAUTH_TOKEN_ENDPOINT_AUTH_METHOD=client_secret_basic
ENABLE_OAUTH_SIGNUP=true
ENABLE_OAUTH_BACKCHANNEL_LOGOUT=true
WEBUI_AUTH_SIGNOUT_REDIRECT_URL=https://chat.example.org/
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
      "backchannel_logout_uri": "https://chat.example.org/oauth/backchannel-logout",
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
      "id_token_signed_response_alg": "RS256",
      "groups": ["family"]
    }
  ]
}
```

Leave `OAUTH_MERGE_ACCOUNTS_BY_EMAIL` off. To map roles, add a `role_claim` named `roles` with values `admin` and `user` for every entering group (a person without one keeps their old role) and set `ENABLE_OAUTH_ROLE_MANAGEMENT=true`. The first person to sign in to an empty installation becomes its administrator.

## Forgejo / Gitea

Under **Site Administration → Authentication Sources → Add Authentication Source**:

- **Authentication Type**: `OAuth2`
- **Authentication Name**: `sso` (used in the redirect address)
- **OAuth2 Provider**: `OpenID Connect`
- **Client ID**: `forgejo`
- **Client Secret**: `<secret from ./ident secret>`
- **OpenID Connect Auto Discovery URL**: `https://id.example.org/.well-known/openid-configuration`
- **Additional Scopes**: `profile,email,groups` (comma-separated, no spaces)
- **Group Claim Name**: `groups` (optional: fill in **Admin Group** or **Group Team Map**)

In `apps.json` (for Gitea, also add `"pkce_optional": true`):

```json
{
  "clients": [
    {
      "client_id": "forgejo",
      "client_name": "Forgejo",
      "redirect_uris": ["https://git.example.org/user/oauth2/sso/callback"],
      "post_logout_redirect_uris": ["https://git.example.org/"],
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
      "id_token_signed_response_alg": "RS256",
      "groups": ["admins", "family"]
    }
  ]
}
```

Leave `ACCOUNT_LINKING` at `login`: `auto` gives an existing account to whoever has its username or email address. Make your own administrator account first, because the first account on an empty installation becomes administrator. Do not enable `ML-DSA-65` anywhere on the deployment if your build bundles `go-oidc` older than 3.20 ([APPLICATIONS.md](APPLICATIONS.md#post-quantum-signatures)).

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
      "client_secret_sha256": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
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
  --scope="openid profile email groups offline_access" \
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
      "client_secret_sha256": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
      "id_token_signed_response_alg": "ES256",
      "refresh": true,
      "groups": ["family"]
    }
  ]
}
```
