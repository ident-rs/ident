# Deploy

This puts ident on your own Cloudflare account, for one group of people. Use it at your own risk: there is no guarantee, no supported version and has been no independent audit ([SECURITY.md](../SECURITY.md)).

Then: [applications](APPLICATIONS.md); [keys, backups and recovery](RECOVERY.md).

## What you need

- A Cloudflare account on the **Workers Paid** plan, with **R2 on** for the backups: in the dashboard, complete the checkout under Storage & databases, R2, Overview. Past a free allowance it costs money.
- **Workers & Pages opened once** in the dashboard: that gives the account its `workers.dev` name, without which Cloudflare refuses the Worker. Ident itself is not reachable there.
- A **domain** whose DNS is in that account. People sign in at a name under it, such as `id.example.org`. Choose the name for good: passkeys work at that name alone.
- The domain's **registration outside that account**, so that the name is still yours if the account is lost.
- A **second person** who can get into both.
- A **computer** with `curl`: Linux on x86_64 with glibc 2.28 or later, or a Mac with Apple silicon. Nobody has run the command on a Mac yet.
- Two sheets of paper, a pen, and a terminal that nobody else sees and nothing records.

## Get the command

From [the releases](https://gitlab.com/ident-rs/ident/-/releases), fetch `SHA256SUMS` and the archive for your computer into a new folder: `ident-x86_64-linux.tar.gz` or, for a Mac, `ident-aarch64-macos.tar.gz`. There:

```sh
sha256sum -c --ignore-missing SHA256SUMS    # on a Mac: shasum -a 256 -c --ignore-missing SHA256SUMS
tar -xzf ident-x86_64-linux.tar.gz          # or the other one
cd worker                                   # keep its name
./ident --version
```

- On a Mac, copy the link of the archive and fetch it with `curl -LO`. macOS can refuse a program that a browser fetched.
- The archive has these pages too, in `worker/homelab`.
- **Keep each release that you deploy**, in a folder of its own. It is the way back after a bad update, and the surest reader of the backups it made.

Every command on these pages starts with `./ident`, in that folder. `./ident --help` lists them. To build it yourself, see [From a clone](#from-a-clone).

## An API token

The command reaches your account with a token. [Make one](https://dash.cloudflare.com/profile/api-tokens) with Create Custom Token, for this account and this domain alone:

| | Permission | |
|---|---|---|
| Account | Account Settings | Read |
| Account | Workers Scripts | Edit |
| Account | Queues | Edit |
| Account | Workers R2 Storage | Edit |
| Account | Email Sending | Edit *(only if you want deploy to set up and remove the mail domain)* |
| Zone | Workers Routes | Edit |
| Zone | DNS | Edit *(optional: lets deploy and take-away also remove the `_dmarc` record Cloudflare auto-creates for a new mail domain)* |

Cloudflare's template "Edit Cloudflare Workers" lacks Queues. Whoever has the token can replace or delete the deployment, so give it an end and keep it like a password.

Each command that reaches the account asks for it. To type it once for a terminal:

```sh
read -rs CLOUDFLARE_API_TOKEN && export CLOUDFLARE_API_TOKEN
```

## Deploy

```sh
./ident cloudflare deploy --address id.example.org --dry-run    # look first: it changes nothing
./ident cloudflare deploy --address id.example.org
```

1. It asks for a **region**, where accounts, sessions and keys live. Take the one nearest to most people: nothing moves later. It is a wish, no promise that data stays in a country.
2. It shows its plan, asks once, and shows a **secret line**. Write it on both sheets, and type it back from the paper.
3. It ends with a **setup link**. Open it yourself, straight away: whoever uses it becomes the administrator. Usernames never change, and the name of a deleted account is never free again. Roles can change: an administrator who confirms with a passkey makes a member an administrator, or the reverse, but never takes the role from the last one.

If it stops half way, run the same command again. If a page looks unfinished in the first minute, load it again. A new address can take half an hour to answer. No application can be added or sign people in until 20 minutes after the setup.

## Straight after

1. **Paper**: keep one sheet at home and give one to a second person. Close the terminal window, and any `tmux` or `screen` session, for they show the line.
2. **Folder**: copy `~/ident-backup/<address>` to a stick or another computer. It holds the keys, sealed. Without the paper or the folder, no backup opens. [Why, and what else to keep](RECOVERY.md#what-to-keep).
3. **Recovery codes**: write down the ten that you see when you join, on paper and not on your device.
4. **Second administrator**: invite one as an administrator, or make a member one. Whoever becomes one has to sign in again everywhere. No mail recovers an administrator: only a code does, or a link from another administrator.
5. **First backup**: run `./ident cloudflare backup --now`, then copy the folder again. It asks for the secret line, so close the window again afterwards. [More about backups](RECOVERY.md#the-backup).

Now [add an application](APPLICATIONS.md).

## Settings

Give a setting as a flag, or keep them all in a file. What you do not give stays as it is.

```json
{
  "address": "id.example.org",
  "name": "Our house",
  "mail_from": "signin@id.example.org",
  "passwords": "none",
  "clients": "apps.json",
  "passkey_idle_secs": 86400,
  "cloudflare": { "account": "the id of the account", "near": "weur" }
}
```

```sh
./ident cloudflare deploy --settings ident.json
```

Each member is the flag of that name, with `_` for `-`; `./ident cloudflare deploy --help` has them all. A flag wins over the file. Only `cloudflare` has to be there, and it can be `{}`. The path in `clients` counts from the folder of the file. The file holds no secret. After the first deploy, keep it in `~/ident-backup/<address>`.

`./ident cloudflare status` says what is set and what runs, whether it answers, and when the last backup was made. It changes nothing.

### Mail

Without mail, you hand over each invitation and recovery link yourself, and nobody is told of a recovery, a changed address or a sign-in from a new browser. Some applications refuse a person whose address is not confirmed: an administrator confirms it under People, Account.

Run `./ident cloudflare deploy --mail-from signin@id.example.org` and send yourself an invitation as a test. `./ident cloudflare dns-check` checks the mail domain's Email Sending status and DNS records without changing anything (add `--domain mail.example.org` to check another domain). If the token has `Account, Email Sending: Edit` and the sender's domain is not onboarded yet, the command previews the missing DNS records, stops on any conflict with existing mail records, and sets up the domain after you confirm (at the apex of a domain, `--yes` alone is not enough, since SPF and DMARC there concern all mail of the domain). A domain that is already in Email Sending, enabled or disabled, is left as it is and never marked for removal. Without that permission, onboard the sender's domain yourself in the dashboard under Compute, Email Service, Email Sending first.

`--mail-from none` turns mail off; both `--mail-from none` and `take-away` remove a mail domain that this command made, and leave one that was already there or whose setup did not finish recording its id. When a new mail domain has no `_dmarc` record beforehand, Cloudflare auto-creates `TXT _dmarc.<domain> "v=DMARC1; p=reject;"` and leaves it behind on delete (while leaving a pre-existing DMARC record intact). When the token also has `Zone, DNS: Edit`, `--mail-from none` and `take-away` remove that auto-created record only if it was absent beforehand and still holds Cloudflare's exact default; a pre-existing or edited DMARC record is never deleted. Setting up the first mail domain of a zone also switches Email Sending on for that zone; removing the domain later does not switch that zone setting off.

### Passwords

`./ident cloudflare deploy --passwords on` offers passwords beside passkeys, always with a one-time code. Each new one is checked at Pwned Passwords, which gets five digits of its hash and your domain's name, never the password.

`--passwords none` takes them off the pages. Then:

- Whoever has a password and no passkey cannot sign in there, an administrator too. The command cannot tell you who that is.
- **It does not end the passwords.** They stay stored, and the server still takes one with its code from a program. If others may know yours, remove it under Your account.
- Nobody who has one should remove their last passkey: the page does not stop them.

### Sessions

`--passkey-idle-secs` and its like set [how long a session lasts](APPLICATIONS.md#how-long-a-session-lasts).

## Update

1. With the release that runs: `./ident cloudflare backup --now`.
2. [Get the new release](#get-the-command), in a folder of its own beside the old one. There, with the token in `CLOUDFLARE_API_TOKEN`:

   ```sh
   ./ident cloudflare deploy --dry-run    # says which commit runs, which comes and what would change
   ./ident cloudflare deploy
   ```

It keeps the accounts, the keys and every setting that you do not give. At the end it asks the deployment whether it answers, and if not, it says how to go back. With `--yes` it asks nothing.

**From 0.1.1 or before:**

- Its command has no word `cloudflare`, so step 1 is `ident backup --now` there, and it still needs Wrangler. The new one does not, and takes no log-in of Wrangler: make [a token](#an-api-token) first.
- A service in no group was seen by everybody, and is seen by nobody after the update. The page Services names each of them to the administrators, until you pick its groups or say there that nobody shall see it.
- An `apps.json` with `"groups": "everybody"`, also the one that is deployed, is refused before anything changes. On the page People, first put whom you let in into a group. Then write its name there, such as `["family"]`, and deploy with `--clients`.
- A group that only an application reads, and that no service or application in ident names, has to be made on the page Groups before anybody can be invited or put into it.
- For an application without a secret, refreshing now ends its older opaque access token at once.

### Go back

In the folder of the release that ran before, run `./ident cloudflare deploy`. Accounts, keys and settings stay. If you do not know which it was: the plan of the update and its last words name the commit, and the file `COMMIT` in each release says its own.

**To 0.1.1:** run the same without the word `cloudflare`, so `ident deploy`, or `just deploy` in a clone. It needs Wrangler, logged in. Before that:

- Open the page Groups. If it says that people still follow a rename or a removal, wait until it no longer does. **0.1.1 does not finish it:** whoever had not followed yet stands there in the group of the old name, and after a rename they lose what the group opens, until this version runs again.
- Give each service in no group a group, or remove it: **0.1.1 and before show it to everybody.**
- Turn off [passkey only](APPLICATIONS.md#passkey-only).

They refuse a backup of a later version once an administrator has changed anything there.

If the older one cannot read the newer data, deploy the newer one again, or [restore the backup](RECOVERY.md#restore) of step 1.

## When it goes wrong

See [the list of cases](RECOVERY.md#when-it-goes-wrong), [how to restore a backup](RECOVERY.md#restore), and [how to open the accounts that a restore holds](RECOVERY.md#open-the-held-accounts).

## Take it away

**This deletes every account for good.**

```sh
./ident cloudflare backup --now
./ident cloudflare take-away
```

It sees that the last backup is in your folder and that your paper opens the keys, shows what it deletes, and asks you to type the address. If it stops half way, run it again with `--address id.example.org`. For a deployment that nobody uses, `--without-backup` leaves out the backup and the paper.

After that:

- The bucket `sign-in-backups` stays, and nothing deletes its backups any more. Empty and delete it in the dashboard to be rid of them.
- See in the dashboard that the DNS record is gone. Delete the token if nothing else needs it.
- A new deployment at the address uses the keys in your folder. For new keys, move the folder away first.

## From a clone

Set the clone up as [the README](https://gitlab.com/ident-rs/ident#develop) says, on Linux. At its top, write this in the place of `./ident`:

```sh
bazel run --run_in_cwd //homelab/ident-worker:ident -- cloudflare deploy --address id.example.org
```

It builds the Workers first. To update, pull; to [go back](#go-back), `git checkout` the commit that ran. Deploy only commits that you can get again.

### In a container

With README's image `ident`, and the token in your shell:

```sh
mkdir -p ~/ident-backup
podman run -it --rm --init --log-driver none -e CLOUDFLARE_API_TOKEN -v "$PWD:$PWD:z" -v ident-cache:/root/.cache \
  -v "$HOME/ident-backup:/root/ident-backup:z" -w "$PWD" ident \
  bazel run --run_in_cwd //homelab/ident-worker:ident -- cloudflare deploy --address id.example.org
```

**Without the mounted `~/ident-backup`, the only copy of your keys is deleted when the run ends.** Without `--log-driver none`, Podman logs the secret line. Mount a whole clone, not a git worktree.
