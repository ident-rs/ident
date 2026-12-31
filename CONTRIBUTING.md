# Contributing

Welcome. Ident began as a hobby project of two people, and we want to make it a sign-in server that has proved itself in many hands. For that we need people who run it, build it and try to break it. You do not need to be a Rust or security expert, and a small contribution counts.

## Where you can help

**Verify it.** This helps most, and it is a good use for AI and compute that you can spare. Pick one:

- Attack an entry of [the threat model](docs/THREAT-MODEL.md), on your own copy: find a way around what is said to stop it.
- Break a line of code that keeps somebody out, and see whether a test fails. If none does, send the missing test.
- Fuzz a parser, or test it against another implementation or more published vectors. What it finds becomes an ordinary test.
- Run a trial, and see something that [SCOPE.md](SCOPE.md#what-is-built) says nobody has seen yet, or show that it does not happen.
- Prove a property in Lean. Nothing is proved yet, so you can shape how we do it.

**Found a way in? Report it in private,** as [SECURITY.md](SECURITY.md) says. Reproduce a finding before you send it: one that we can repeat is worth more than a long report. If you found nothing, tell us in an issue what you checked and at which commit.

**Run it.** [Put it on your own Cloudflare account](homelab/DEPLOY.md) as a trial (it needs the paid plan and a domain), connect your applications, and tell us what broke, what confused you and what worked.

**Build it.** [ROADMAP.md](ROADMAP.md) lists what comes next, and your own idea is welcome too.

For anything but a way in, questions included, open an issue on [GitLab](https://gitlab.com/ident-rs/ident/-/issues) or [GitHub](https://github.com/ident-rs/ident/issues).

## Send a change

- Open a merge request on [GitLab](https://gitlab.com/ident-rs/ident) or a pull request on [GitHub](https://github.com/ident-rs/ident). An early draft is welcome, and best for anything large: we can help before you have spent much time on it.
- GitLab is the home, and GitHub a copy of it. We land a pull request through GitLab with you as its author, so GitHub may show it as closed and not as merged.
- `just` prints how a change goes. Keep to one change at a time, and give a fix a test that fails without it. If you get stuck, send what you have and say so.
- Use any tools you like, AI included. You answer for what you send, so say what you ran and what you did not verify. Do not copy or paraphrase other projects' code.
- By the last line of the template you assign the copyright in your change to the project's owners, Andrew Dunn and Joshua Meekhof. They license it to you and everybody else under MIT OR Apache-2.0. Where the law does not allow the assignment, you license it to them under the same terms.

Somebody who did not write the change reads it, and an owner decides and lands it. If we say no, we say why. People who have helped for a while may be made owners. The licence lets you take your own direction at any time.

## Release

An owner lands the new version in the root `Cargo.toml` and runs `cargo publish --workspace --dry-run` there, since a published version stays for good. Then comes the tag, `git tag -a v<version>` on that commit: its message is the text of the release, which CI makes from it with the Workers and the command that deploys them, the crates, the lists of the crates the Workers and the command are built from and the checksums. `just release` builds the same files here. Last, CI publishes the crates.

crates.io takes them from CI alone once it knows the crate. So for a new one an owner publishes the first version by hand, adds the GitHub team with `cargo owner --add github:ident-rs:owners <crate>`, and registers this project under the crate's Settings, Trusted Publishing: GitLab, namespace `ident-rs`, project `ident`, workflow `.gitlab-ci.yml`, no environment.

## Tests and comments

Behaviour is said by types and by tests with telling names. A comment is for what would do harm and no test can stop, or for the section of a standard.

Every test names a bug that it would catch. Test a behaviour once, in the crate that owns it. The expected result comes from outside the code: a standard, a published vector, another implementation.

## Text

Plain English, short, in the present tense. State a fact once and point to it. Name no private path, machine or person.
