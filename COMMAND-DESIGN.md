# The deploy command, for those who change it

How people use it is in [homelab/DEPLOY.md](homelab/DEPLOY.md) and [homelab/RECOVERY.md](homelab/RECOVERY.md). Its code is `homelab/ident-worker/src/deploy`, and the names of its tests say what it does. This page has what neither says: why it is so, what it relies on at Cloudflare, and what nobody has seen yet.

## A second platform

- The platform is always written: `ident <platform> <action>`. The command never assumes one. Only `ident secret` has none.
- What knows Cloudflare lies in `deploy/cloudflare/`. What lies beside it names as few Workers, queues and buckets as it can. There is no trait for a platform that we do not have: the second one shows what is common.
- The settings file has one block with a platform's name, and the command stops at the block of another.
- A platform gets a page and tests of its own, and is offered once it has run for real.

## What we rely on at Cloudflare

Read in Cloudflare's OpenAPI file (github.com/cloudflare/api-schemas at 490dda2e) and in Wrangler's source (tag `wrangler@4.177.0`), not seen on an account:

- **Documented**: every call that the command makes, but for the member `override_existing_dns_record` of `PUT workers/domains`, which only Wrangler and error texts name.
- **From Wrangler alone**: the codes 10007 and 10090 for a Worker that is not there, and that the first of `deployments` is the one that serves. The codes for R2, 10006 and 10042, are in its documentation.
- **Durable Objects** go by `exports`, which we send as `wrangler.json` has it. The namespace is made at the first deploy, matched at later ones and never deleted as a side effect, so there are no migrations.
- **One `PUT` for each Worker** has the code, the bindings, the variables and, on a first deploy, the secrets, so that no half version serves. `keep_bindings` keeps the secrets of an update. Every other binding is declared in full each time.
- **`code_update_strategy`** in the metadata of `ident` is Wrangler's default. Without it, objects that run could keep the old code.
- **A right for the domain**: the file names no zone permission for `workers/domains`, nor any for `GET accounts`. The trial below finds out whether Workers Routes: Edit is needed.

To compare with a newer Wrangler, run its `deploy --dry-run --outfile` on what `just worker` wrote, which needs no account, and compare the metadata with `tests/golden/*.metadata.json`. That does not show the calls beside the upload.

## Why curl

A Rust client (`ureq` with `rustls`) would bring 55 crates that `Cargo.lock` does not have, C code, and two licences that `deny.toml` refuses. macOS and most Linux systems have curl.

The whole request goes in on standard input, so neither the token nor a secret is in the list of processes or on disk. Up to 7.88.1 curl refuses a line of that over 100 KiB, and from 8.5.0 one over 10 MiB. Only a long list of applications gets there, and then curl stops before it sends.

## Whether there is an administrator

A deployment that 0.1.1 made or restored does not say it, so an update asks the deployment itself, once (`deploy/learn.rs`).

- The operator's commands need the line from the paper, which an update with `--yes` does not have. So the command sets a fresh secret, `QUESTION_KEY`, with a right that could replace the Worker as well. The Worker answers this one question under it and nothing else.
- The version before can still read the queue and drops what it cannot open, so the question is sent again until the answer comes.
- Only a clear yes is kept, as the secret `HAS_ADMINISTRATOR`. A run that is cut off can leave `QUESTION_KEY` there: nobody has its value.
- Who gave their names with a setup link and did not finish is no administrator, and a new link takes the place of that account. Nor is one whom a restore holds, and there no link opens.
- Neither name begins with `IDENT_`, since 0.1.1 refuses such a name that it does not know.
- With more than about 780 people of whom the first are no administrators, the answer stays open.

## The command for macOS

- Bazel's LLVM toolchain fetches Apple's SDK for a Mac target. As we read Apple's agreement (EA2002), the SDK may be used on Apple's computers only, and CI has none. So Cargo builds this one file, with Rust's own linker and `.ci/macos/usr/lib/libSystem.tbd`, a list of the symbols that it needs, written by hand. A symbol that is missing there stops the link by its name: add the line.
- arm64 Macs run only signed code. The linker signs the file ad hoc, so nothing may change it afterwards. It is not notarised, and so DEPLOY.md says to fetch it with curl.
- If this way fails, `cargo build` on a Mac makes the file.

## Not built

**A restore that starts at once.** A new schedule can take 15 minutes to run. The consumer of `operator-commands` could run `restoring::run` when a restore waits, and the command send one message at each look. The lease of 300 seconds keeps two runs apart, and the schedule goes on when the computer is closed.

## To be seen on a real account

The command has not run against Cloudflare. Use a throwaway address in an account without an `ident`, a token with the rights in DEPLOY.md, and a computer without Wrangler, Node and age. Delete here what has been seen.

1. Deploy 0.1.1 with Wrangler. Make an administrator, a passkey and an application, run its `ident backup --now`, and note the ids of the objects' namespaces.
2. Update with the new command. The old passkey signs in, the ids are the same, and the secrets and the readers of the queues are there.
3. `backup --now`. The age program opens the keys file and the backup.
4. `take-away` with the backup moved aside refuses. With it in place, no Worker, queue, domain or DNS record is left.
5. `restore` the backup of step 1. Sign in. Note how long the first word takes.
6. On a Mac: fetch the archive with curl, then `backup --now`, `take-away`, a first `deploy` with a new keys folder.
7. A first deploy without the zone's right in the token. If it works, that right leaves DEPLOY.md and the text of the command.
8. Stop a deploy with Ctrl-C after the upload of `ident`. The page still serves, and the same command finishes.
9. Ask for a Worker, a bucket and a right that are not there: the codes are those above.
