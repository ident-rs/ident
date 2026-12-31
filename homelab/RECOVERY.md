# Keys, backups and recovery

For a deployment made as [DEPLOY.md](DEPLOY.md) says. `ident` is short for `bazel run --run_in_cwd //homelab/ident-worker:ident --`, in the clone.

## What to keep

- **The secret line**, on two sheets: one at home, one with a second person. It alone opens the keys files and the backups, and it is in no file.
- **The folder `~/ident-backup/<address>`**, with a copy on a stick or another computer. `keys-1.age` holds the two keys that Cloudflare never shows again. After a replacement `keys-2.age` holds the new one too, and so on. **Keep them all**: an older backup needs the older keys.
- **`apps.json` and your settings**, in that folder once the first deploy has made it.
- **Your recovery codes**, on paper and not on your device. An only administrator without device and codes needs [`ident link`](#an-administrator-has-lost-everything).

Without the paper or the folder, no password or one-time code works again once the Cloudflare account or its Workers are lost. No command makes a new paper or folder yet. Whoever has both and a backup has everything. The running deployment needs neither.

After each command, close the terminal window and any `tmux` or `screen` session: the secret line stays in it.

## The backup

Every night, soon after 07:41 UTC, the deployment writes a backup to the R2 bucket `sign-in-backups` and keeps 30 days of them. Without R2 it makes none: switch R2 on and run `just deploy`.

**It holds** the accounts with their passkeys, passwords and one-time-code keys, the groups, the history, the start page, what people allowed applications, and the signing keys. It is sealed to your secret line.

**It does not hold** what you gave to `just deploy` (the applications file, the name, the region, the sender of mail, whether passwords are offered), what you set in the dashboard, sessions, or open invitations and other links.

**Copy it to your computer** now and then, and before a risky change: a lost Cloudflare account takes the bucket along.

```sh
ident backup          # fetches the last one into the folder
ident backup --now    # makes a new one first
```

Then copy the folder to the stick again.

`ident backup` names the time of the last one. A monitor can ask with `GET`, not `HEAD`:

- `https://<address>/health/backup`: 200 while all is well, 503 when a backup is overdue or none is made yet, also after the key-encryption key was replaced, 404 if the deployment makes none.
- `https://<address>/health`: 503 until the first signing keys are made.

About 5,000 accounts fit in one backup, or 2,000 where most sign in daily; nobody has measured this. **Past it no backup is made.**

## Restore

This makes a new deployment at the same address out of a backup. It has been done once on Cloudflare, with three accounts and a `--now` backup. **Try it with a second account and domain before you rely on it.**

1. **Get the account ready.** If the old one is lost, make a new one with Workers Paid and R2, and move the domain's DNS there at its registrar. Set up a computer as [DEPLOY.md](DEPLOY.md#what-you-need) says.
2. **Put the folder back** as `~/ident-backup/<address>`, with all its keys files and `recipient.txt`.
3. **Take the right night.** After a lost Cloudflare account, the newest that you have. After people's accounts were deleted or damaged, the last night *before* that. `ident backup` fetches the newest; for another, download it into the folder from `nightly/` in the bucket.
4. **Take the old deployment away**, if this account has one, as [DEPLOY.md](DEPLOY.md#take-it-away) says. Have the backup in the folder first: this deletes every account.
5. **Run it**, with the settings as they were, and `--passwords on` if people had passwords. Without that no page offers one, but the server still takes one with its code from a program.

   ```sh
   ident restore --from ~/ident-backup/id.example.org/backup-2026-12-27.age \
     --address id.example.org --clients ~/ident-backup/id.example.org/apps.json --replace-address
   ```

   - Do not open the address or look it up until it says Done: a "no such name" can stay cached for half an hour.
   - If this version does not read the backup, `git checkout` the commit that it names, restore, go back and `just deploy`.
   - It may ask whether you took the copy out of the bucket **before the key was replaced**, since whoever has the old key can have written it. Type `yes` only if you know that you did, and that nobody else could write where you have kept it since.
6. **Choose who can sign in**: administrators who surely still have what they sign in with. Everybody else is held: they cannot sign in until an administrator opens their account.
7. **Wait.** It can take over half an hour. Nobody can sign in before. Write down whom it names as without a mail address or some passkeys.
8. **After Done, and not before, set again what you had set in the dashboard.** Then sign in as before.
9. **Undo what came back.** The restore brings back that night, and with it:
   - passkeys and passwords removed or changed since, and used recovery codes. Tell people to look through their passkeys, to remove or set again a password that they had removed or changed, since its old one-time codes came back too, and to make new recovery codes;
   - people deleted or disabled since. Disable them before you open the held accounts;
   - applications removed since, and old secrets, also leaked ones. Remove those, and renew the secrets;
   - keys replaced since, also leaked ones. Replace them again, [in the right order](#the-key-encryption-key-and-the-pepper).

   The number of people should be the one that the command named.

### Open the held accounts

Under `People`, press `Open all`, and again if some are left. With more than 64 people, press `Load more` to the end and see that the line about held accounts is gone. `Open` on a person opens that one.

Keep the old backup until nothing is missing. After Done, delete what is left under `restore/` in the bucket: it is a copy of the accounts.

## The operator's commands

Each needs the Cloudflare account, the folder and the paper together, and a deployment not older than the clone: `just deploy` first. **Run them, and `just deploy`, on one computer at a time**: two runs at once can leave a key in use that is in no folder. If one has no answer, run it again: that does no harm.

**Tried on Cloudflare so far: `ident link`, `ident backup --now`, `ident replace-key --leaked` and the first run of `ident rotate kek`.** The rest ran on a developer's machine only.

### An administrator has lost everything

`ident link` makes a link with which that administrator enrols a new passkey. It works once, for a day. **Whoever opens it is that administrator.** For others, an administrator makes one under People.

### A signing key

The deployment replaces them. You can too:

- **Somebody else may have a key**: `ident replace-key --leaked`. For up to 20 minutes nobody can sign in to the applications of that algorithm. An application trusts the old key until it reads the list again, about 5 minutes: restart it if unsure. Then run `ident backup --now`, for older backups still have the key.
- **You want one gone sooner**: `ident replace-key`. It is gone after about 25 hours.

### The key-encryption key and the pepper

These are the two keys in the keys file. Replace them when somebody may have seen them, or somebody who had them leaves. **Keep this order**, or the new signing keys are sealed under the key that leaked:

1. `ident rotate kek`, until it says that the deployment uses the new key.
2. `ident replace-key --leaked`, if a signing key leaked or whoever has the old key may have a backup or the storage.
3. `ident backup --now`, the first backup under the new keys.
4. `ident rotate pepper`. Each password moves when its person signs in, so run it now and then: it can take months.

Each `rotate` asks you to **copy the new keys file to the stick before it goes on**. If the stick has a file of that name, do not write over it: stop, and go on at the computer that made it. A day later, run `ident rotate kek` again: it deletes the old key at Cloudflare.

**If the paper was seen, this does not help**: the new file opens with the same line.

## When it goes wrong

The dashboard keeps logs for 7 days: Workers, `ident` or `ident-hasher`, Observability. `wrangler tail ident` shows them live. To take a deployment away, see [DEPLOY.md](DEPLOY.md#take-it-away).

- **A deploy stopped half way**: run it again on the same computer. If you began on two, keep the folder and paper of the run that finished.
- **The paper or folder is lost, and nobody uses the deployment yet**: take it away, move the folder away, deploy again.
- **A command misses a key**: delete neither the keys files nor the deployment.
- **The setup link is lost**: `just deploy --new-link`.
- **You gave your names and made no passkey in 15 minutes**: take the Worker `ident` away and deploy again.
- **An update is bad**: `git checkout` the commit that you noted, and `just deploy`. If that cannot read the newer data, deploy the newer one again, or restore the backup from before.
- **A restore does not go on**: give the same command again. If a part stays missing, take the deployment away and begin again.
- **The sign-in page comes, and the restore still waits**: **do not take it away**, for everything is stored. Run the command on a computer whose `curl` reaches the address. If none does, delete the variable `IDENT_RESTORE` and the secrets `IDENT_RESTORE_KEY` and `IDENT_RESTORE_NOTE_KEY` of the Worker `ident`, then `just deploy`.
- **You gave a restore up**: take the deployment away, and only then delete what is under `restore/` in the bucket.
- **Log: `sustained-guessing`**: somebody goes on guessing at one account.
- **Log: `a followup is lost: `**: a mail or a clean-up failed for good. Make the invitation or recovery anew.
- **Added applications do not show, but work**: this repairs itself within the hour. If the log says "a newer release wrote it", deploy the newer version again. To shut one out: name its `client_id` in `--clients`, deploy, begin a sign-in to any application, take the entry out, deploy.
