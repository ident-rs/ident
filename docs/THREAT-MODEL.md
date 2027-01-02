# Threat model

Each entry names an attack, what stops it, and what stays **open**. Links lead to a test, or to the source where no test holds the claim. Report a way around one as [SECURITY.md](../SECURITY.md) says.

There has been no independent review of the code.

Two gaps touch several entries:

- **Requests are counted by address, coarsely.** Cloudflare counts approximately, per location; nobody has checked this on a deployment. When it does not answer, [requests pass](../homelab/ident-worker/workerd/limits.mjs).
- **Mail is best effort.** Without a sender, a deployment [tells nobody](../homelab/ident-worker/workerd/events.mjs). Mail can get lost. All notices share [100 a day](../homelab/ident-accounts/tests/it/recovery.rs), which others can use up.

## An outsider with no account

### Forge or replay a passkey

A ceremony is for [one browser, 300 seconds and one use](../homelab/ident-accounts/src/passkey.rs). [Challenge, origin, signature](../crates/ident-webauthn-rp/tests/it/row_roundtrip.rs) and user verification are checked.

**Open:** guesses are not counted per account.

### Learn who has an account

[A passkey start names no account](../homelab/ident-host/tests/it/start.rs). Rejected logins share [one answer](../homelab/ident-accounts/tests/it/login.rs), as do [dead links and codes](../homelab/ident-host/tests/it/refusal.rs).

**Open:** response times are not equalised.

### Guess a password and code

A password counts [only with a code](../crates/ident-factor/tests/it/row_tag.rs), which [logs in once](../homelab/ident-accounts/tests/it/pair.rs). After wrong guesses the account's wait doubles, up to an hour.

**Open:** accounts never lock: [about 8,800 guesses a year](../crates/ident-factor/src/throttle.rs), plus about ten after each owner login or recovery. Across accounts, only the address is counted, 30 tries a minute. Nobody is told of continued guessing; a log line names no account.

### Use stolen credentials

Not stopped, but told: the first login in an unknown browser [sends a mail](../homelab/ident-accounts/tests/it/browsers.rs).

**Open:** no mail tells of a thief with the person's browser or cookie, of an account's first login before it has a browser list, or of logins after five such mails that day. A thief may read the mail first.

### Take over by recovery

A recovery code [works once](../homelab/ident-accounts/tests/it/recovery.rs) and opens an enrolment, not a session. Mail goes only to the account's own address, never for an administrator.

**Open:** recovery ends [sessions and links](../homelab/ident-accounts/src/enrol/grant.rs) and by default removes older passkeys and the password. A thief so shuts out the owner, who is mailed and must recover again. Any signed-in device can stop that recovery; the owner then needs a new link.

### Found the first administrator

[A secret token and a single founding](../homelab/ident-host/tests/it/setup.rs). A new setup link replaces [only a founder who never finished](../homelab/ident-accounts/src/enrol/tests.rs).

**Open:** only the address bounds guesses, against 256 bits.

### Make a signed-in browser act

[Exact `Origin`](../homelab/ident-host/tests/it/request.rs), [protected cookies](../homelab/ident-host/tests/it/cookie.rs), and [no framing](../homelab/ident-host/tests/it/api.rs).

**Open:** protocol routes check no `Origin`; they rest on PKCE, `state` and the ticket.

### Have a person allow a device (RFC 8628 5.4)

[No address carries the code](../crates/ident-oidc-provider/tests/it/row_device.rs). A yes needs [a login in the last five minutes](../homelab/ident-host/tests/it/device.rs) and covers only the application named. [The page](../homelab/ui/screens/device.tsx) says when to refuse.

**Open:** a person talked into it signs the device in until they end all sessions. The page cannot say where the device is. Everybody in the groups of the application can be talked into it.

### Guess a device's code

Only a recent login can look codes up, [five a minute per account](../homelab/ident-worker/workerd/limits.mjs).

### Forge a token

[The key fixes the algorithm](../crates/ident-jose/tests/it/row_rfc8725.rs); `none` is no algorithm.

### Exhaust the service or its budget

[Bodies are bounded](../homelab/ident-worker/workerd/ship.mjs). Endpoints have separate limits, [checked before any work](../homelab/ident-host/tests/it/limits.rs).

**Open:**

- Discovery, the key list, UserInfo and resuming a sign-in have no limit; each costs two to ten storage round trips.
- Any client writes a row per passkey start; invented cookies cause storage reads.
- One device can use up its home's or gateway's shared limit; an open page can, for authorization, token and sign-out.
- Applications on Workers of other Cloudflare zones share one address, and limit, with strangers.

## A person of the household

### Act on another's account

[A session reaches its own account alone](../homelab/ident-host/tests/it/sessions.rs). A step-up with [another's proof](../homelab/ident-accounts/tests/it/login.rs) is refused.

**Open:** an open enrolment shows its browser the username, name and ways to sign in.

### Administer

[Every administration route](../homelab/ident-host/tests/it/admin.rs) needs an administrator with a fresh login.

**Open:** the Services page tells an administrator without a fresh login that the backup is overdue, as `/health/backup` tells anybody.

### Become another person at an application

The subject is a random id; [no client id can look like one](../homelab/ident-host/tests/it/client.rs).

### Use a lookalike name

The username [never changes](../homelab/ident-accounts/tests/it/admin.rs) and shows wherever an administrator decides about a person.

**Open:** an application may show only the name.

### Enter another group's application

Each code and token needs [current membership in a client's group](../homelab/ident-host/tests/it/token.rs). Without groups a client [lets nobody in](../homelab/ident-host/tests/it/applications.rs), and [a service is seen by nobody](../homelab/ident-host/tests/it/services.rs). None can be open to everybody. A group is [renamed or removed for everybody at once or not at all](../homelab/ident-host/tests/it/groups.rs), wherever it breaks off. An account that cannot be read may keep the old name, and the log says that there is one.

**Open:** issued access tokens and the application's own session live on. Whoever already holds the name of a group that is made is in it.

### Finish another's enrolment

An enrolment is for [one browser](../homelab/ident-accounts/src/enrol.rs) and [completes once](../homelab/ident-accounts/src/enrol/grant.rs). Only administrators invite, for [an unused username and address](../homelab/ident-accounts/tests/it/admin.rs).

**Open:** whoever opens an invitation first can use it, for 7 days, until an enrolment completes or a newer one is made. It gives the role that the account has on that day, an administrator's too. It stays in its message and [the browser's address and history](../homelab/ui/tests/link.test.mjs). A one-time code from a newer page's key also works in the older page.

### Use an owner's link for another device

Making one needs [a fresh login](../homelab/ident-accounts/tests/it/stepup.rs). It works once, for 15 minutes, and [only adds a passkey](../homelab/ident-accounts/src/enrol/grant.rs). The owner is mailed.

**Open:** whoever uses the link or QR code first sees the username and name, has a passkey until it is removed, and once signed in can remove the others. The link lingers like an invitation.

### Misuse the administrator role

Each act of an administrator is [one entry in the log of the deployment](../homelab/ident-host/tests/it/log.rs), written before the act. A change to an account is in the history of that account too, but for a change of role, which is in the log alone. Pictures are [bounded PNG or JPEG](../homelab/ident-host/tests/it/services.rs).

A message to people is [text within bounds](../homelab/ident-host/tests/it/messages.rs) that the page marks as from an administrator. Its [few marks are drawn and markup stays text](../homelab/ui/tests/reminders.test.mjs). It can hold a link, only to an `https` address and with that whole address as its text, so a link cannot pretend to lead elsewhere. The words around it can, and an address can resemble another. It tells a person nothing about its group or its other readers, and any administrator sees and takes back what stands.

A role changes only after [a fresh login with a passkey](../homelab/ident-accounts/tests/it/admin.rs). Whoever becomes an administrator signs in anew, and no link or begun enrolment from before opens the account, but for an invitation that nobody has used yet, if the last day has not passed. Whoever loses the role stays signed in as a member, and the next request for an administrator's page is refused. An act that had begun is finished.

**Open:** an administrator can

- take over an account with a new link;
- make anybody an administrator, which outlasts their own role;
- put any account in any group;
- vouch for any address, which opens the matching account at applications that join accounts by confirmed address;
- add an application, or change one, so that it sends sign-ins to any `https` address;
- point a service at any `https` address;
- put words before one person, several or everybody, for example with a link to a false address, and so can whoever has such a session with a fresh login;
- read every message that stands, also one to a single person;
- let any group into an application and have it ask nobody.

The log says what was changed, with the old and the new value of a name, groups, a role or a last day. Of a text, an address or a picture it says only that it was changed, and of a message only to whom it went. [An export](../homelab/ident-host/tests/it/log.rs) is one entry too, asked for before the file is made, but reading the same lists or the log leaves none. Bytes packed in a picture are unchecked and may attack a browser's reader. Deleting an account deletes its own history, not what the log says of it, which stays for a year. One administrator can make 1,000 entries a day, then no more changes until the next, so a stolen session can use that up. Once 1,500 accounts have an entry in a day, no other account gets one until the next, and so can neither change anything as an administrator nor recover. Whoever holds the hosting account can change or delete the log.

## An application registered as a client

### Code sent to another address

Redirect addresses are [compared byte for byte](../crates/ident-oidc-provider/tests/it/row_redirect_uri.rs); [only three forms](../crates/ident-oidc-provider/tests/it/row_client.rs) register.

**Open:** loopback [ports are free](../crates/ident-oidc-provider/tests/it/row_authorize.rs).

### Stolen or injected code

[PKCE](../crates/ident-oidc-provider/tests/it/row_pkce.rs). A code is bound to its client and address and works once; reuse by that client [ends what it gave](../crates/ident-oidc-provider/tests/it/row_token_reuse.rs).

**Open:** a `pkce_optional` client may send no challenge.

### Mix-up with another issuer

Every authorization response [carries `iss`](../crates/ident-oidc-provider/tests/it/row_authorize.rs).

**Open:** the client must check it.

### Another client's refresh token

[It is bound to its client](../crates/ident-oidc-provider/tests/it/row_refresh.rs).

### Token used at another application

ID token and resource audiences [never share a name](../crates/ident-oidc-provider/tests/it/row_resource.rs).

**Open:** the other side must check `aud`.

### More scopes than allowed

[A decision comes before each code](../crates/ident-oidc-provider/tests/it/row_prompt.rs); a refresh [only narrows](../crates/ident-oidc-provider/tests/it/row_refresh.rs).

**Open:** a client with a secret marked `preauthorized` asks nobody. With `refresh` it stays signed in, unlisted on the account page. Withdrawing consent ends no code or token already given.

### Guess a client's secret

Digests are [compared in constant time](../crates/ident-oidc-provider/src/client.rs); guesses are counted by address.

**Open:** the secret must be [made at random](../homelab/APPLICATIONS.md#add-them-in-a-file).

### Keep access after removal

It is [refused from the next request](../homelab/ident-host/tests/it/token.rs).

**Open:** its unexpired tokens work again if it returns.

### Pass on personal data

It learns only [what its scopes release](../crates/ident-oidc-provider/tests/it/row_profile_claims.rs) and any role claim the operator set.

**Open:** what it does with them. ID tokens are not encrypted: whoever sees one reads the username, name, address and groups.

### Put an ID token in the address

It goes to [no log](../homelab/ident-host/tests/it/events.rs) and [leaves the address at sign-out](../homelab/ident-host/tests/it/signout.rs).

**Open:** browser history, and logs on the way, may hold it. When the person is asked, it stands after `#` until the page removes it. `POST` avoids this at sign-out, but a cross-site sign-in `POST` [becomes a `GET`](../homelab/ident-host/tests/it/authorize.rs) with it in the address.

## A program without a person

Only the deployment's list names one. Its one way in is [client credentials](../crates/ident-oidc-provider/tests/it/row_credentials.rs).

### Authenticate as another program

[Only a signed assertion](../crates/ident-oidc-provider/tests/it/row_assertion.rs), [good once](../crates/ident-oidc-provider/tests/it/row_assertion_race.rs).

**Open:** a stolen private key works until the operator changes the list, and its last token 5 minutes more. Only the called service sees its use, by `client_id`.

### Use its token elsewhere

[Audiences keep resources apart](../crates/ident-oidc-provider/tests/it/row_credentials.rs).

**Open:** all resources share the signing keys. Signed access tokens cannot be called back and are not bound to their sender.

### Shut people out by asking too often

Requests are counted by address.

**Open:** programs and applications in one house share a limit. A loop can use up the 120 token requests a minute all day, writing rows each time. Nothing counts by program, so a stolen key used from many addresses is unbounded.

## A stolen session, device or token

### Session cookie

It [ends at its bounds](../homelab/ident-accounts/src/session.rs), 30 days by default. The owner [sees and ends sessions](../homelab/ident-host/tests/it/sessions.rs). Removing a login method, renewing codes, adding a passkey and linking a device [need a fresh login](../homelab/ident-accounts/tests/it/stepup.rs).

**Open:** it is bound to no device or address, and no mail tells of use elsewhere. Ending one session leaves refresh tokens, and tells only [applications that take a back-channel logout](../homelab/ident-host/tests/it/causes.rs). A session that runs out tells none.

### Passkey device

The device verifies its user. [Removing a passkey ends the other sessions it opened](../homelab/ident-accounts/src/account.rs); a password [likewise](../homelab/ident-accounts/tests/it/pair.rs).

**Open:** any authenticator is accepted, without attestation. Copies at a passkey provider are recorded, not refused. The removing session, sessions opened by other methods, and refresh tokens stay until all sessions are ended.

### Sheet of recovery codes

A recovery is mailed. [New codes end the old ones](../homelab/ident-accounts/src/account.rs).

**Open:** the sheet names [the address and username](../homelab/ui/tests/codes.test.mjs), so its holder can take over the account, an administrator's too, until new codes are made. The account page shows when codes were made, so somebody else's set can be seen there.

### Refresh token

With a client secret, it is [good only with the secret](../crates/ident-oidc-provider/tests/it/row_refresh_kept.rs). Without, it rotates, and [reuse ends the family](../crates/ident-oidc-provider/tests/it/row_refresh_reuse.rs). Ending all sessions ends both kinds.

**Open:** it is not bound to its sender. A thief with the secret too goes unnoticed until the deadline; so does one holding it when a declared client loses its secret. Without a secret, a thief who uses it first keeps it until the client presents the old one, the deadline, or 1,024 rotations. A retry whose answer was lost gets no grace.

### Access token

An opaque one is short-lived and [dies with a replayed code](../crates/ident-oidc-provider/tests/it/row_userinfo.rs). That of a client without a secret also dies when its refresh token rotates, or [when reuse ends the family](../crates/ident-oidc-provider/tests/it/row_refresh_reuse.rs).

**Open:** a signed one lives until it expires, as does an opaque one that a client with a secret got [by a refresh](../crates/ident-oidc-provider/tests/it/row_refresh_kept.rs).

## An operator's mistake

### Wrong origin, client list or secret

A wrong [address](../homelab/ident-host/tests/it/origin.rs) or [entry](../homelab/ident-host/tests/it/client.rs) makes the deployment answer 503.

**Open:** a public suffix such as `co.uk` is accepted, and no passkey works. A listed algorithm may lack a key, and a client's group may be empty.

### Weak secret or pepper

The deploy command [makes random peppers](../homelab/ident-worker/src/deploy/keys_file.rs).

**Open:** a guessable one made otherwise goes unnoticed.

### Wrong address vouched for

Changing the address [ends the word for it](../homelab/ident-accounts/tests/it/admin.rs).

**Open:** an application that joins accounts by confirmed address may already have let the person into another's account. That mailbox's reader can recover the account by mail, confirmed or not, unless it is an administrator's.

### Lost key-encryption key or pepper

The first deploy seals both in a file, and uploads them only [once the paper's secret line has opened it](../homelab/ident-worker/src/deploy/tests.rs).

**Open:** without the pepper every password is lost; without the key-encryption key, every one-time-code key. Losing the file or both sheets of paper leaves no copy, and none can be made. Without the paper the backup is lost too.

### Keys file or paper in other hands

One without the other [opens nothing](../homelab/RECOVERY.md#what-to-keep).

**Open:** together they give both keys and, with a backup, the accounts. The secret line stays in the terminal's scrollback until closed.

### Key-encryption key deleted too early

The command [deletes it only when nothing is left under it](../homelab/ident-worker/src/deploy/tests/operating.rs).

### Test build published

Its feature is [off by default](../homelab/ident-worker/Cargo.toml).

### Leaked signing key

`ident cloudflare replace-key --leaked` [takes it out at once](../homelab/ident-worker/workerd/operator.mjs).

**Open:** its holder signs in as anybody at an application with the older key set, up to five minutes if it heeds the time given. Nothing notices a leak. Restoring an older backup brings the key back.

### Secrets in logs

[No log line holds a token](../homelab/ident-host/tests/it/events.rs), and [`Debug` shows no secret](../homelab/ident-accounts/src/step.rs).

**Open:** a shell of your own must do the same.

### Last administrator locked out

[The last login method stays](../homelab/ident-accounts/src/account.rs), and the last administrator is [neither disabled nor deleted nor made a member](../homelab/ident-accounts/tests/it/admin.rs), also when two take each other's role at once.

**Open:** an only administrator who loses every device and code needs the operator's [`ident cloudflare link`](../homelab/ident-host/tests/it/operator.rs).

## The platform, and someone who reads its storage

Nothing defends against whoever controls the hosting account or the running code.

### Reads the store

[Sessions, links](../homelab/ident-host/tests/it/cookie.rs), codes and refresh tokens are digests. Signing keys are [wrapped under a key the store lacks](../homelab/ident-host/tests/it/custody.rs), password hashes need the pepper, and [one-time-code keys](../homelab/ident-accounts/tests/it/row_seal.rs) and queued mails are sealed.

**Open:** names, addresses, groups and login history, with each session's browser and passkey, are readable. So is the log of what administrators did, for a year, with the usernames of accounts that are deleted since.

### Writes the store

A wrapped key opens only under its own names.

**Open:** it can list its own signing key and so forge tokens, plant a password hash, and force a new key ring.

### Reads or writes the backup bucket

A backup is [sealed to a key only the paper has](../homelab/ident-host/tests/backup.mjs); [a changed one is refused](../homelab/ident-host/tests/it/restore.rs).

**Open:** it can delete, damage or swap backups for older ones, unseen until a copy or restore. With a replaced key-encryption key it can write one with an earlier date; only [the operator's word](../homelab/ident-worker/src/deploy/tests/restoring.rs) guards that. It reads the deployment's address, and the number and sizes of backups.

### Restores an old copy

`ident cloudflare restore` fills only [an empty deployment](../homelab/ident-host/tests/it/restore.rs) of the same address. [Only administrators the operator picks](../homelab/ident-accounts/src/restore.rs) can sign in until they open the others.

**Open:** what was taken away since comes back: removed passkeys and applications, spent recovery codes, disabled people, replaced leaked secrets and keys. Nothing shows which. Whoever holds the platform can put back old storage without this command.

### Takes hold of a restore

The deployment [serves nobody until complete](../homelab/ident-worker/workerd/restore.mjs). Pieces and progress note are sealed under [keys only this restore has](../homelab/ident-host/tests/it/restore.rs).

**Open:** a bucket writer can stop the restore or put back an older note. An abandoned restore leaves sealed pieces in the bucket.

### Writes to the operator's command queues

Commands and answers are [sealed](../homelab/ident-host/tests/it/operator.rs), and [a command is taken once](../homelab/ident-worker/workerd/operator.mjs).

**Open:** it can hold messages back or fill the queues.

### Writes to the other queues with an old key-encryption key

Mails, purges and sign-out notices are [sealed under a key the deployment holds](../homelab/ident-host/tests/it/followup.rs).

**Open:** until the replaced key is deleted, about a day or until the operator runs `ident cloudflare rotate kek` again, the attacker can send a mail or sign-out notice, or have an account purged.

### Controls the password hasher

It sees [no account and no stored hash](../crates/ident-factor/src/password.rs).

**Open:** it sees each password, and can refuse a login or have a wrong password accepted; the one-time code still stands.

### Reads memory

Secrets are [wiped where they are owned](../crates/ident-wipe/src/lib.rs).

**Open:** copies are not.

## A recorder with a later quantum computer

### Recorded traffic

TLS, whose key agreement the platform and browser choose.

**Open:** passwords, recovery codes and personal data keep their value.

### Stored keys and operator commands

AES-256-GCM, with no public-key step to break.

### Forged signatures

A deployment [signs with ML-DSA-65](../homelab/ident-worker/workerd/ship.mjs) for each client that asks.

**Open:** other clients' ES256 or RS256 tokens can be forged. Passkeys are ES256, or RS256 where a device makes no other; the deployment offers no ML-DSA ones.

### Operator replies, keys file and backup

Sealed with [ML-KEM-768 and X25519 together](../homelab/ident-host/src/age.rs).

## A dependency

### Known flaw or unwanted source

[The lock file](../Cargo.lock) fixes every version. One with a published advisory, or from elsewhere, [is refused](../deny.toml).

**Open:** unreported flaws. The NIST curve, RSA and ML-DSA libraries have had no independent audit, nor have `x-wing` and `ml-kem`, which seal a backup's keys.

### Library that reads secrets

In the workspace, only a crate that depends on [`ident-expose`](../crates/ident-expose/src/lib.rs) can read a secret's bytes.

**Open:** only review checks what such a crate passes on. A malicious library has the rights of the whole process.

### Side channel

**Open:** constant time is each library's claim, not measured. RSA keeps [a known residual risk](../crates/ident-jose/Cargo.toml).

### Build tools, the forge or a maintainer's machine

**Open:** a setting that swaps the compiler, a replaced tool or a stolen maintainer login.

## Directory API endpoints

### Expose accounts via `GET /api/v1/directory/roster`

Requires an `Authorization: Bearer <at+jwt>` signed by the deployment's own `AccessToken` key ring with `typ: at+jwt`, exact `iss`, `aud` equal to `<issuer>/api/v1/directory`, `scope` containing `directory:read`, `sub == client_id` (machine `client_credentials` tokens only; user tokens are refused with 403), and valid `exp`/`nbf`/`iat`. Returns `Cache-Control: no-store` and only `{username, name, email, active, groups}` (no secrets, sessions, credentials, or audit entries).

**Open:** a compromised machine key can read the full user list until removed from `apps.json` and deployed (and its last token expires within five minutes).

### Opt-in scoped group management (`groups:write`)

`POST /api/v1/directory/groups`, `PATCH /api/v1/directory/groups/{name}`, `DELETE /api/v1/directory/groups/{name}`, and `PUT /api/v1/directory/memberships/{username}` use the same machine-only `at+jwt` verification and additionally require `scope` to contain `groups:write` (never granted unless explicitly declared in `apps.json`). They cannot touch admin roles, recovery links, email vouching, account standing/deletion, sessions, or credentials. Every mutation writes an audit entry attributed to the machine `client_id` before applying.

**Open:** a compromised `groups:write` machine key can alter groups and memberships (including access to group-gated applications) until removed from `apps.json` and deployed (and its last token expires within five minutes).
