![ident](/hero.svg)

# ident

Ident is a set of Rust crates for identity, and an OpenID Connect provider built from them that you host yourself. Each crate implements a family of published standards and can be used on its own. The provider keeps its own accounts, sessions and sign-ins.

We build it to run our own homelabs. The provider runs on Cloudflare Workers, so sign-in does not depend on a machine at home.

## Aims

- **Edge deployment.** Sign-in with high availability at low cost. The goal is tens of thousands of sign-ins a month on Cloudflare's plan for $5; offline operation counts in [`docs/COST.md`](/docs/COST.md) show about 33,300 full passkey + OIDC sign-ins fit in the included allowances. Cloudflare Workers is the only supported platform today. The crates do not depend on it.
- **Current standards.** Adopt new identity and cryptography standards early. Passkeys and post-quantum signatures (ML-DSA-65) are implemented.
- **Formal verification.** Prove properties of the security-critical code in Lean. This has not started. The code is tested against published vectors and the OpenID Foundation's conformance suite.
- **More protocols.** OpenID Connect is implemented. LDAP and RADIUS are planned.
- **Production use.** Run it daily and have its security reviewed from outside the project.

**You can help with that.** Run a trial, build on it, or spend some AI and compute on trying to break it: [CONTRIBUTING.md](/CONTRIBUTING.md) says where to start, and [ROADMAP.md](/ROADMAP.md) what comes next.

Use it at your own risk: there is no guarantee and has been no independent audit ([SECURITY.md](/SECURITY.md)). Any interface may change. [SCOPE.md](/SCOPE.md) says what is built and what is not.

## Layout

One repository, two parts:

- [`crates/`](/crates/README.md) holds the building blocks: tokens, passkeys, passwords and codes, and an OpenID Connect provider as a library. Take these to build a sign-in of your own.
- [`homelab/`](/homelab/README.md) is the product that we build on them for ourselves: accounts, pages and a deployment on Cloudflare Workers. Take this to host ident our way.

Each `ident-*` directory in them is a crate; its `description` says what it is, and the names of its tests say what it does. [`docs/primitives/ARCHITECTURE.md`](/docs/primitives/ARCHITECTURE.md) says why the crates are cut as they are: read it first. `vectors/` holds the test vectors of both parts.

## Develop

On Fedora, x86_64:

```sh
sudo dnf install -y gcc git rustup
rustup-init -y --default-toolchain none && . ~/.cargo/env
git clone https://gitlab.com/ident-rs/ident.git
cd ident
./setup.sh
```

`setup.sh` installs the pinned tools and ends with the line that puts them on your `PATH`. Then run `just`: it prints how a change goes. [CONTRIBUTING.md](/CONTRIBUTING.md) has the rest.

On another x86_64 system, or without a compiler, the same in a container; the second line is for every run, with `check <crate>` in the place of `gate` while you write. The volume `ident-cache` grows and may be deleted at any time:

```sh
podman build -f .ci/Containerfile -t ident .
podman run --rm -v "$PWD:$PWD:z" -v ident-cache:/root/.cache -w "$PWD" ident just gate
```

To see it at work, `bazel run //homelab/ident-conformance:demo` sets up a deployment on your machine, makes a passkey with a virtual device, signs in with it and verifies the ID token, with no account and no cloud. `just pages` shows the pages. [homelab/DEPLOY.md](/homelab/DEPLOY.md) says how to put it on your own Cloudflare account.

## License

MIT OR Apache-2.0, at your option: `LICENSE` holds the MIT text, `LICENSE-APACHE` the Apache text. What `vectors/` and some tests copy from standards and test suites and the fonts in `homelab/ui/font/` keep their own terms, listed in [`NOTICES.md`](/NOTICES.md).
