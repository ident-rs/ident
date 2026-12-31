# The homelab

The product, built on [the crates](../crates/README.md) and opinionated: one group of people, on Cloudflare Workers, with the accounts, sign-ins and pages that we want.

Contributions are welcome. We keep it small, so ask in a draft before you build a large feature. For something quite different, build your own on the crates: they are made for that.

- `ident-accounts`: accounts, sessions, enrolment, recovery and administration
- `ident-host`: what any deployment does with a request, whatever it runs on
- `ident-worker`: the shell for Cloudflare Workers, and the deploy command
- `ident-conformance`: the driver of the OpenID Foundation's suite, and a demo on one machine
- [`ui/`](ui/README.md): the pages for people

[DEPLOY.md](DEPLOY.md) says how to put it on your own Cloudflare account, [APPLICATIONS.md](APPLICATIONS.md) how to connect applications, and [RECOVERY.md](RECOVERY.md) how to keep the keys, back up and restore.
