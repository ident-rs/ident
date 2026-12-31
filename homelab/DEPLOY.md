# Deploy

This puts ident on your own Cloudflare account, for one group of people. It is pre-release and not audited, and no version is supported ([SECURITY.md](../SECURITY.md)): use it for a trial, not for anything you cannot lose.

Then: [applications](APPLICATIONS.md); [keys, backups and recovery](RECOVERY.md).

## What you need

- A Cloudflare account on the **Workers Paid** plan, with **R2 on** for the backups: in the dashboard, complete the checkout under Storage & databases, R2, Overview. Past a free allowance it costs money.
- A **domain** whose DNS is in that account. People sign in at a name under it, such as `id.example.org`. Choose the name for good: passkeys work at that name alone.
- The domain's **registration outside that account**, so that the name is still yours if the account is lost.
- A **second person** who can get into both.
- A clone of this repository on Linux, set up as [README.md](../README.md) says. Then `wrangler login` once, or [an API token](#an-api-token). If you use README's container, read [In a container](#in-a-container) first: without its mount, your keys are deleted.
- Two sheets of paper, a pen, and a terminal that nobody else sees and nothing records.

## Deploy

```sh
just deploy --address id.example.org --dry-run    # look first: it changes nothing
just deploy --address id.example.org
```

1. It asks for a **region**, where accounts, sessions and keys live. Take the one nearest to most people: nothing moves later. It is a wish, no promise that data stays in a country.
2. It shows its plan, asks once, and shows a **secret line**. Write it on both sheets, and type it back from the paper.
3. It ends with a **setup link**. Open it yourself, straight away: whoever uses it becomes the administrator. Usernames and roles never change, and the name of a deleted account is never free again.

If a page looks unfinished in the first minute, load it again. A new address can take half an hour to answer. Applications can sign people in 20 minutes after the setup.

## From a release

A release deploys without a clone and without a build, from an x86_64 Linux computer with glibc 2.28 or later. It needs, on your `PATH`: `wrangler`, of the version that [mise.toml](../mise.toml) names at that tag, with the Node it runs on, which on a bare Fedora wants the package `libatomic`; `curl`; and `age` with `age-keygen`, for a first deploy and for what opens the keys. Download `ident-worker.tar.gz` and `SHA256SUMS`, then:

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf ident-worker.tar.gz
cd worker    # keep its name
./ident deploy --address id.example.org
```

Where this page and [RECOVERY.md](RECOVERY.md) say `just deploy` or `ident`, run `./ident deploy` or `./ident`. A later run with `--yes` that keeps every setting is unattended.

## Straight after

1. **Paper**: keep one sheet at home and give one to a second person. Close the terminal window, and any `tmux` or `screen` session, for they show the line.
2. **Folder**: copy `~/ident-backup/<address>` to a stick or another computer. It holds the keys, sealed. Without the paper or the folder, no backup opens. [Why, and what else to keep](RECOVERY.md#what-to-keep).
3. **Recovery codes**: write down the ten that you see when you join, on paper and not on your device.
4. **Second administrator**: invite one, as an administrator from the start. No mail recovers an administrator: only a code does, or a link from another administrator.
5. **First backup**: run this, then copy the folder again. [More about backups](RECOVERY.md#the-backup).

   ```sh
   bazel run --run_in_cwd //homelab/ident-worker:ident -- backup --now
   ```

   It asks for the secret line, so close the window again afterwards.

Now [add an application](APPLICATIONS.md).

## Mail

Without mail, you hand over each invitation and recovery link yourself, and nobody is told of a recovery, a changed address or a sign-in from a new browser. Some applications refuse a person whose address is not confirmed: an administrator confirms it under People, Account.

To turn it on, first onboard the sender's domain in the dashboard: Compute, Email Service, Email Sending. Then run `just deploy --mail-from signin@id.example.org` and send yourself an invitation as a test. `--mail-from none` turns it off.

## Passwords

`just deploy --passwords on` offers passwords beside passkeys, always with a one-time code. Each new one is checked at Pwned Passwords, which gets five digits of its hash and your domain's name, never the password.

`--passwords none` takes them off the pages. Then:

- Whoever has a password and no passkey cannot sign in there, an administrator too. The command cannot tell you who that is.
- **It does not end the passwords.** They stay stored, and the server still takes one with its code from a program. If others may know yours, remove it under Your account.
- Nobody who has one should remove their last passkey: the page does not stop them.

## Update

1. Make a backup with `backup --now`, as above.
2. Note the commit that runs: `IDENT_COMMIT` of the Worker `ident` in the dashboard.
3. Pull, and run `just deploy`. It keeps the accounts, the keys and every setting.

Deploy only commits that you can get again: a later version may not read an older backup.

## When it goes wrong

See [the list of cases](RECOVERY.md#when-it-goes-wrong), [how to restore a backup](RECOVERY.md#restore), and [how to open the accounts that a restore holds](RECOVERY.md#open-the-held-accounts).

## Take it away

This deletes every account for good. Keep the order:

```sh
wrangler queues consumer remove ident-followups ident
wrangler queues consumer remove logout-notices ident
wrangler queues consumer remove operator-commands ident
wrangler delete --name ident
wrangler queues delete ident-followups
wrangler queues delete logout-notices
wrangler queues delete operator-commands
wrangler queues delete operator-answers
wrangler delete --name ident-hasher
```

- With an API token, `wrangler delete` ends with an authentication error and deletes the Worker all the same.
- The bucket `sign-in-backups` stays, and nothing deletes its backups any more. Empty and delete it in the dashboard to be rid of them.
- See that the DNS record is gone.
- A new deployment at the address uses the keys in your folder. For new keys, move the folder away first.

## An API token

Put it in `CLOUDFLARE_API_TOKEN`. On the account it needs Account Settings: Read; Workers Scripts, Queues and Workers R2 Storage: Edit; and Workers Tail: Read for `wrangler tail`. On the domain it needs Workers Routes: Edit. Cloudflare's template "Edit Cloudflare Workers" lacks Queues.

## In a container

With README's image `ident`, and the token in your shell:

```sh
mkdir -p ~/ident-backup
podman run -it --rm --init --log-driver none -e CLOUDFLARE_API_TOKEN -v "$PWD:$PWD:z" -v ident-cache:/root/.cache \
  -v "$HOME/ident-backup:/root/ident-backup:z" -w "$PWD" ident just deploy --address id.example.org
```

**Without the mounted `~/ident-backup`, the only copy of your keys is deleted when the run ends.** Without `--log-driver none`, Podman logs the secret line. Mount a whole clone, not a git worktree. Other commands take the place of `just deploy ...`.
