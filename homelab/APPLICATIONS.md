# Applications

For a deployment made as [DEPLOY.md](DEPLOY.md) says. Ready-made recipes for Grafana, Immich, Nextcloud, Open WebUI, Forgejo/Gitea, Home Assistant and oauth2-proxy are in [APP-GUIDES.md](APP-GUIDES.md).

## Add one on the page

An administrator opens `Applications`, chooses the application, and gives its address and who can enter. The page shows the client ID, the secret, once, and what to set in the application.

## Add them in a file

`./ident cloudflare deploy --clients apps.json` declares applications, programs and the services that they call. A deploy without it keeps the list from before. [The settings file](DEPLOY.md#settings) can name it too.

- **The file is the whole list**, at most 24 entries, and takes the place of the one before. The page takes 64 more. Keep it in `~/ident-backup/<address>`: no backup holds it.
- Do not change the list in the dashboard: one with a piece missing is refused, and everybody with it.
- An entry wins over an application added on the page with the same `client_id`, and **removes that one for good**. The plan of a deploy names every entry that is new in the file, so look on the page before you go on.

| Field of a client | Meaning |
|---|---|
| `client_id`, `redirect_uris` | needed; `client_name` is not |
| `id_token_signed_response_alg` | needed: `RS256`, `ES256` or [`ML-DSA-65`](#post-quantum-signatures) |
| `token_endpoint_auth_method` | needed: `client_secret_basic`, `client_secret_post` if it cannot do that, or `none` without a secret |
| `client_secret_sha256` | the digest of the secret, never the secret |
| `groups` | who can enter: a list of groups. **Without it nobody can, administrators included** |
| `passkey_only` | `true`: only a sign-in with a [passkey](#passkey-only) opens it |
| `role_claim` | `{"name": "role", "roles": [{"group": "family", "value": "editor"}]}` tells it the value of the person's first group there |
| `pkce_optional` | `true` if it sends no PKCE challenge. Needs a secret |
| `preauthorized` | `true`: people are not asked whether it may know their name, address and groups. Needs a secret |
| `refresh` | `true`: it stays signed in by itself. Without a secret, refreshing rotates the token and ends its older opaque access token. With `preauthorized`, nobody is asked about that either |
| `post_logout_redirect_uris` | where people come back to after a sign-out |
| `backchannel_logout_uri` | where it is told of a [sign-out](#sign-out); add `"backchannel_logout_session_required": true` if its manual asks |
| `device_grant` | `true`: [sign-in with a code](#televisions-and-command-lines) |
| `resources` | the services that it gets tokens for |

`./ident secret` makes a secret, for the application, and its digest, for the file. It needs no account. [DEPLOY.md](DEPLOY.md#get-the-command) says where `./ident` comes from.

A command-line program for people, a program without a person, and the service that both call:

```json
{
  "clients": [
    {
      "client_id": "notes-cli",
      "redirect_uris": ["http://127.0.0.1"],
      "token_endpoint_auth_method": "none",
      "id_token_signed_response_alg": "ES256",
      "device_grant": true,
      "refresh": true,
      "groups": ["family"],
      "resources": [{ "resource": "https://notes.example.org", "scope": "notes" }]
    }
  ],
  "machines": [
    {
      "client_id": "nightly-notes",
      "jwks": {
        "keys": [
          { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "2026-12", "x": "the public key" }
        ]
      },
      "resources": [{ "resource": "https://notes.example.org", "scope": "notes" }]
    }
  ],
  "resources": [
    { "resource": "https://notes.example.org", "scope": "notes", "access_token_signed_response_alg": "ES256" }
  ]
}
```

## Groups

Nothing is open to everybody: an application lets in, and a service is shown to, only the groups that it names, and without one nobody, administrators included. To let everybody in, make a group and put everybody in it.

Name groups by kind of person, such as `family` and `guests`, not one for each application. A token names every group of a person, up to 96, and some applications keep it in a cookie, which holds 4 KB.

A group is there once it is made, or once a service or an application names it; nobody can be put in another. Renaming one renames it for the people, services, messages and applications too, except one that your `apps.json` names: change that there. None can be given a name that somebody holds already. An application that keeps its own list of groups has to be told the new name.

## Passkey only

With `"passkey_only": true`, nobody gets into the application by password and code. Who is signed in that way is asked for the passkey, and then goes on. The same holds for a [sign-in with a code](#televisions-and-command-lines). Who has no passkey cannot enter, so let people add one first.

When you set it, a sign-in that the application keeps with `refresh` ends at its next refresh if it began with a password (for an application without a secret, its last opaque access token ends at that refresh too). Another access token that it already has is good until it expires, and a session that it keeps by itself goes on.

Before you go back to version 0.1.1, take `passkey_only` out of the file and deploy it: 0.1.1 refuses the whole file, and its command then changes nothing. Turn it off for the applications of the page too: 0.1.1 lets nobody into one that has it.

## Sign-out

An application with `backchannel_logout_uri` is told when a person signs out, and when you end their sessions, turn them off, delete them or take away a group that it asks for, or their last day comes. One that is down is tried again for 20 hours, or for one hour when the person may sign in again.

**These keep their own session until it ends by itself, also for a person whom you turned off:**

- an application that the internet cannot reach, such as one in your home network;
- one without that setting;
- one that you removed from the list.

No application is told when a session simply runs out.

A person ends the access of a device, or of an application with `preauthorized`, with **End all, here too** under Your account. Ending the other sessions does not do it.

## How long a session lasts

A session lasts 30 days, or 7 days unused. NIST SP 800-63B-4 section 2.2.3 advises at most 24 hours. To change it, deploy with a flag, in seconds, such as `./ident cloudflare deploy --passkey-idle-secs 86400`. Later updates keep it, `none` takes it back to the default, and [a restore takes it again](RECOVERY.md#restore). A value out of range is refused before anything changes.

| Flag | For | Seconds |
|---|---|---|
| `--passkey-absolute-secs`, `--passkey-idle-secs` | a passkey: in all, unused | 7200 to 31536000 |
| `--pair-absolute-secs`, `--pair-idle-secs` | a password with its code | the same |
| `--refresh-secs` | an application with `refresh` | 1 to 31536000 |

## Televisions and command lines

The device shows a code, and the person types it at `/device` on a phone or a computer (RFC 8628). No answer has `verification_uri_complete`, so the program shows the address and the code.

- **Name a small group for it**: whoever talks a person into typing a code gets in as that person.
- `notes-cli` asks for the scope `openid profile groups offline_access notes` and names its `resource` at the start.
- After its access ends, a service that checks tokens by itself takes the last one for up to ten minutes, unless you set `IDENT_ACCESS_TOKEN_SECS`.

## Post-quantum signatures

Ask for `ML-DSA-65` only when **every** application here can live with it. All read one list of keys, and older libraries, `go-oidc` before 3.20 among them, refuse the whole list for one key they do not know: nobody can sign in there.

- The key is made within an hour and signs 20 minutes later. Until then the application is refused.
- With more than about 50 groups with long names, a sign-out in the application can fail with 414. The person stays signed in until they press **Sign out** on a page of ident.
- After you stop asking, the key stays in the list for up to 91 days, or about 25 hours if you [replace it](RECOVERY.md#a-signing-key).

## Programs without a person

A script signs in with a key of its own and gets a token for one service, good for five minutes. It needs `curl` and OpenSSL 3 or later. Make one key for each program, where it runs, and leave it there:

```sh
(umask 077; openssl genpkey -algorithm ed25519 -out nightly-notes.pem)
openssl pkey -in nightly-notes.pem -pubout -outform DER | tail -c 32 | openssl base64 -A | tr '+/' '-_' | tr -d =
```

Put what the second command prints at `x` in its entry under `machines`, and run `./ident cloudflare deploy --clients apps.json`. Every change to the file needs that command: a deploy without it keeps the old list. **Never give a program an id that something else had, nor its id to an application later**: what the old one was given can count again.

```sh
id=nightly-notes kid=2026-12 key=nightly-notes.pem
issuer=https://id.example.org resource=https://notes.example.org

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d =; }
head=$(printf %s "{\"alg\":\"EdDSA\",\"kid\":\"$kid\"}" | b64url)
body=$(printf %s "{\"iss\":\"$id\",\"sub\":\"$id\",\"aud\":\"$issuer\",\"exp\":$(($(date +%s) + 30)),\"jti\":\"$(openssl rand -hex 16)\"}" | b64url)
tmp=$(mktemp) || exit 1
trap 'rm -f "$tmp"' EXIT
printf %s "$head.$body" > "$tmp"
sig=$(openssl pkeyutl -sign -rawin -inkey "$key" -in "$tmp" | b64url)
[ -n "$sig" ] || exit 1
answer=$(curl -fsS "$issuer/token" -d grant_type=client_credentials -d "resource=$resource" \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d "client_assertion=$head.$body.$sig") || exit 1
printf '%s\n' "$answer"
```

The token is `access_token`. Keep it for `expires_in` seconds.

- **Turn it off**: take its entry out and deploy. Its last token is good for up to five minutes, so for an end at once refuse its `client_id` at the service.
- **New key**: add it beside the first under another `kid`, deploy, change the script, take the first out, deploy.
- **Stolen key**: put a new one in its place in one deploy.

## What a service checks

The token's signature by `/jwks.json`, that `typ` is `at+jwt`, `iss` the sign-in address and `aud` **its own address**, and `exp` and `scope`. A token whose `sub` equals its `client_id` is a program's. Groups are in a token only if the scope `groups` was asked for; without them, take the person for one of no group.

A machine client registered with resource `<issuer>/api/v1/directory` and scope `directory:read` can call `GET /api/v1/directory/roster` with its `client_credentials` bearer token to read a minimal roster (`username`, `name`, `email`, `active`, `groups`). User tokens are refused.

To allow automated group management, explicitly add `groups:write` to the resource and machine `scope` in `apps.json`. That opt-in scope enables only `POST /api/v1/directory/groups`, `PATCH /api/v1/directory/groups/{name}`, `DELETE /api/v1/directory/groups/{name}`, and `PUT /api/v1/directory/memberships/{username}`. Every mutation is recorded in the audit log under the machine `client_id` before it is applied.

## Known problems

| What you see | Why, and what to do |
|---|---|
| 400 at `/token` | `resource` is not that of the entry, byte for byte, or the entry lacks the `scope` |
| 401 at `/token` | the entry is not deployed (wait a minute), the key, `kid`, `aud` or clock is wrong, or a `jti` came twice |
| 403, "error 1010" | Cloudflare's Browser Integrity Check, often for a missing `User-Agent`. Turn it off for this address with a Configuration Rule |
| 421 | plain `http`. Turn on "Always Use HTTPS" under SSL/TLS, Edge Certificates |
| 429 | programs and applications behind one address share 120 requests a minute; past that nobody there can sign in. All Workers in other zones count as one address. Wait a minute |
| People are signed out behind a proxy that signs them in | let the proxy keep its sessions on its side, not in its cookie |
