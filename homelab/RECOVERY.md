# Keys, backups and recovery

For a deployment made as [DEPLOY.md](DEPLOY.md) says. In a bad hour:

- [A command stopped, or an update is bad](#when-it-goes-wrong)
- [The account or the accounts are lost](#restore)
- [An administrator has lost everything](#an-administrator-has-lost-everything)
- [Somebody else may have a key](#a-signing-key)

`./ident` is the command in the folder `worker` of the release that runs. [DEPLOY.md](DEPLOY.md#get-the-command) says how to get it, which [token](DEPLOY.md#an-api-token) it asks for, and what to write [in a clone](DEPLOY.md#from-a-clone).

## What to keep

- **The secret line**, on two sheets: one at home, one with a second person. It alone opens the keys files and the backups, and it is in no file.
- **The folder `~/ident-backup/<address>`**, with a copy on a stick or another computer. `keys-1.age` holds the two keys that Cloudflare never shows again. After a replacement `keys-2.age` holds the new one too, and so on. **Keep them all**: an older backup needs the older keys.
- **Your settings and `apps.json`**, in that folder once the first deploy has made it. `./ident cloudflare backup` saves what is deployed there too.
- **The release that runs**, or the number of its version.
- **Your recovery codes**, on paper and not on your device. An only administrator without device and codes needs [`./ident cloudflare link`](#an-administrator-has-lost-everything).

Without the paper or the folder, no password or one-time code works again once the Cloudflare account or its Workers are lost. No command makes a new paper or folder yet. Whoever has both and a backup has everything. The running deployment needs neither.

After each command, close the terminal window and any `tmux` or `screen` session: the secret line stays in it.

## The backup

Every night, soon after 07:41 UTC, the deployment writes a backup to the R2 bucket `sign-in-backups` and keeps 30 days of them. Without R2 it makes none: switch R2 on and run `./ident cloudflare deploy`.

**It holds** the accounts with their passkeys, passwords and one-time-code keys, the groups, the history, the start page, what people allowed applications, and the signing keys. It is sealed to your secret line.

**It does not hold** [what you set with the command](DEPLOY.md#settings) (the applications file, the name, the region, the sender of mail, whether passwords are offered, [how long a session lasts](APPLICATIONS.md#how-long-a-session-lasts)), what you set in the dashboard, sessions, messages from administrators, or open invitations and other links.

**Copy it to your computer** now and then, and before a risky change: a lost Cloudflare account takes the bucket along.

```sh
./ident cloudflare backup                       # fetches the last one into the folder
./ident cloudflare backup --now                 # makes a new one first
./ident cloudflare backup --list                # shows the nights in the bucket
./ident cloudflare backup --night 2026-12-27    # fetches that one
```

Each that fetches also saves what is set now: `settings-as-deployed.json`, with the applications file beside it as `applications-as-deployed.json`. They hold no secret. Then copy the folder to the stick again.

`./ident cloudflare status` names the time of the last one, and the page People shows it to an administrator. The Services page reminds administrators when it is late. A monitor can ask with `GET`, not `HEAD`:

- `https://<address>/health/backup`: 200 while all is well, 503 when a backup is overdue or none is made yet, also after the key-encryption key was replaced, 404 if the deployment makes none.
- `https://<address>/health`: 503 until the first signing keys are made.

About 5,000 accounts fit in one backup, or 2,000 where most sign in daily; nobody has measured this. **Past it no backup is made.**

## Restore

This makes a new deployment at the same address out of a backup. It has been done once on Cloudflare, with three accounts and a `--now` backup. **Try it with a second account and domain before you rely on it.**

1. **Get the account ready.** If the old one is lost, make a new one with Workers Paid and R2, and move the domain's DNS there at its registrar. Make [a token](DEPLOY.md#an-api-token) for it, and [get the command](DEPLOY.md#get-the-command).
2. **Put the folder back** as `~/ident-backup/<address>`, with all its keys files and `recipient.txt`.
3. **Take the right night.** After a lost Cloudflare account, the newest that you have. After people's accounts were deleted or damaged, the last night *before* that, which you fetch now, while the deployment can still say what is set:

   ```sh
   ./ident cloudflare backup                       # the last one, which step 4 asks for
   ./ident cloudflare backup --list
   ./ident cloudflare backup --night 2026-12-27    # the one that you restore
   ```

4. **Take the old deployment away**, if this account has one: `./ident cloudflare take-away`. This deletes every account.
5. **Run it**, with what was set:

   ```sh
   ./ident cloudflare restore --from ~/ident-backup/id.example.org/backup-2026-12-27.age \
     --settings ~/ident-backup/id.example.org/settings-as-deployed.json --replace-address
   ```

   Before it asks whether to go on, it says what differs from that file. Without the file, give `--address`, `--clients`, [the session lifetimes](APPLICATIONS.md#how-long-a-session-lasts) and the rest as they were, and `--passwords on` if people had passwords. Without that no page offers one, but the server still takes one with its code from a program.
   - Do not open the address or look it up until it says Done: a "no such name" can stay cached for half an hour.
   - An `apps.json` that says `"everybody"` is refused before anything changes: [write groups there](DEPLOY.md#update) first.
   - If this version does not read the backup, restore [with the version that wrote it](#with-the-version-that-wrote-the-backup).
   - It may ask whether you took the copy out of the bucket **before the key was replaced**, since whoever has the old key can have written it. Type `yes` only if you know that you did, and that nobody else could write where you have kept it since.
6. **Choose who can sign in at first**: administrators who are still to be one, and surely still have what they sign in with. One is enough. Everybody else is held, the other administrators too: they cannot sign in until an administrator [opens their account](#open-the-held-accounts).
7. **Wait.** It can take over half an hour. Nobody can sign in before. If the command stops, run the same one again: the restore goes on meanwhile. Write down whom it names as without a mail address or some passkeys.
8. **After Done, and not before, set again what you had set in the dashboard.** Then sign in as before.
9. **Undo what came back.** The restore brings back that night, and with it:
   - passkeys and passwords removed or changed since, and used recovery codes. Tell people to look through their passkeys, to remove or set again a password that they had removed or changed, since its old one-time codes came back too, and to make new recovery codes;
   - people deleted or disabled since. Disable them before you open the held accounts;
   - roles changed since. Whoever was an administrator that night is one again: look through the administrators before you open the held accounts, and make a member of each who is not to be one;
   - applications removed since, and old secrets, also leaked ones. Remove those, and renew the secrets;
   - keys replaced since, also leaked ones. Replace them again, [in the right order](#the-key-encryption-key-and-the-pepper).

   The number of people should be the one that the command named.

### With the version that wrote the backup

The command names a commit, and the file `COMMIT` in each release says its own. [Get that release](DEPLOY.md#get-the-command) in a folder of its own, run step 5 there, and then [update](DEPLOY.md#update). In a clone, `git checkout` the commit.

A version before 0.1.2 has no word `cloudflare` and no `--settings`, and needs Wrangler, Node and `age`: set it up as [its own page](https://gitlab.com/ident-rs/ident/-/blob/v0.1.1/homelab/DEPLOY.md) says, then follow [its own steps](https://gitlab.com/ident-rs/ident/-/blob/v0.1.1/homelab/RECOVERY.md#restore) and give each setting as a flag.

### Open the held accounts

Under `People`, press `Open all`. The page says what became of each, and the line about held accounts goes when none is left. `Open` on a person opens that one.

Keep the old backup until nothing is missing. After Done, delete what is left under `restore/` in the bucket: it is a copy of the accounts.

## The operator's commands

Each needs the Cloudflare account, the folder and the paper together, and a deployment not older than the command: [update](DEPLOY.md#update) first. **Run them, and `deploy`, on one computer at a time**: two runs at once can leave a key in use that is in no folder. If one has no answer, run it again: that does no harm.

**Tried on Cloudflare so far, with the command of 0.1.1: `link`, `backup --now`, `replace-key --leaked` and the first run of `rotate kek`.** The rest, and the command that needs no Wrangler, ran on a developer's machine only.

### An administrator has lost everything

`./ident cloudflare link` lists the administrators, and makes a link with which the one you choose enrols a new passkey. It works once, for a day. **Whoever opens it is that administrator.** For others, an administrator makes one under People.

### A signing key

The deployment replaces them. You can too:

- **Somebody else may have a key**: `./ident cloudflare replace-key --leaked`. For up to 20 minutes nobody can sign in to the applications of that algorithm. An application trusts the old key until it reads the list again, about 5 minutes: restart it if unsure. Then run `./ident cloudflare backup --now`, for older backups still have the key.
- **You want one gone sooner**: `./ident cloudflare replace-key`. It is gone after about 25 hours.

### The key-encryption key and the pepper

These are the two keys in the keys file. Replace them when somebody may have seen them, or somebody who had them leaves. **Keep this order**, or the new signing keys are sealed under the key that leaked:

1. `./ident cloudflare rotate kek`, until it says that the deployment uses the new key.
2. `./ident cloudflare replace-key --leaked`, if a signing key leaked or whoever has the old key may have a backup or the storage.
3. `./ident cloudflare backup --now`, the first backup under the new keys.
4. `./ident cloudflare rotate pepper`. Each password moves when its person signs in, so run it now and then: it can take months.

Each `rotate` asks you to **copy the new keys file to the stick before it goes on**. If the stick has a file of that name, do not write over it: stop, and go on at the computer that made it. A day later, run `./ident cloudflare rotate kek` again: it deletes the old key at Cloudflare. `./ident cloudflare status` says while a rotation is not finished, and the Services page reminds administrators once one waits for its next run.

**If the paper was seen, this does not help**: the new file opens with the same line.

## When it goes wrong

Begin with `./ident cloudflare status`: it says what runs, whether it answers and what is not finished, and changes nothing. The dashboard keeps logs for 7 days: Workers, `ident` or `ident-hasher`, Observability.

- **A deploy stopped half way**: run it again on the same computer. If you began on two, keep the folder and paper of the run that finished.
- **The paper or folder is lost, and nobody uses the deployment yet**: `./ident cloudflare take-away --without-backup`, move the folder away, deploy again.
- **A command misses a key**: delete neither the keys files nor the deployment.
- **The setup link is lost, or you gave your names and did not finish in 15 minutes**: `./ident cloudflare deploy --new-link`. The new link takes the place of an account that was never finished, and of no other.
- **An update is bad**: [go back](DEPLOY.md#go-back) to the release that ran before.
- **A restore does not go on**: give the same command again. If a part stays missing, run `./ident cloudflare take-away --without-backup` and begin again: you still have the file that you restore.
- **The sign-in page comes, and the restore still waits**: **do not take it away**, for everything is stored. Run the command on a computer whose `curl` reaches the address. If none does, delete the variable `IDENT_RESTORE` and the secrets `IDENT_RESTORE_KEY` and `IDENT_RESTORE_NOTE_KEY` of the Worker `ident` in the dashboard, then run `./ident cloudflare deploy`.
- **You gave a restore up**: `./ident cloudflare take-away --without-backup`, and only then delete what is under `restore/` in the bucket.
- **Log: `sustained-guessing`**: somebody goes on guessing at one account.
- **Log: `a followup is lost: `**: a mail or a clean-up failed for good, after most of a day of tries where trying again could help. Make the invitation or recovery anew. `link-ended` is a recovery mail whose 15 minutes were over: the person asks for a new one. After a lost clean-up, rows of a deleted or never finished account stay in the storage; nobody can sign in with them.
- **Added applications do not show, but work**: this repairs itself within the hour. If the log says "a newer release wrote it", deploy the newer version again. To shut one out: name its `client_id` in `--clients`, deploy, begin a sign-in to any application, take the entry out, deploy.
