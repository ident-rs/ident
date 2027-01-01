# Security

## Report a vulnerability

Open a [confidential issue on GitLab](https://gitlab.com/ident-rs/ident/-/issues/new?issue[confidential]=true). The link turns its confidentiality setting on; see that it is on before you submit: then only you and the project's members can read it. Do not use a public issue, a merge request, a pull request or a commit message.

Say which crate and commit, what an attacker gains, and how to reproduce it. We promise no time for an answer or a fix.

## State

Use ident at your own risk. It comes without a guarantee of any kind, no version is supported, and there has been no independent audit. Fixes go to `main` only.

## What is defended

The code is built so that:

- a forged, expired, replayed or misdirected token, code, passkey response or session is refused;
- a code works once, and so does the refresh token of a client without a secret, also when requests race;
- secrets stay out of logs, errors and comparisons that leak time, and a crate can read their bytes only by depending on [`ident-expose`](crates/ident-expose/src/lib.rs);
- signing keys are stored encrypted under a key that the store does not hold.

[The threat model](docs/THREAT-MODEL.md) names the attackers, what stops each and what does not. A way around any of these is a vulnerability.

## What is not

- Rate limits on requests are coarse and per address, and not every route has one. The counts are approximate, a request passes when the limiter does not answer, and no deployment has checked the limits yet. Only repeated wrong passwords and codes are slowed.
- Whoever controls the hosting account controls the deployment, its keys and its accounts. This is by design.
- An access token that is a signed token cannot be called back; its short lifetime is the limit.
- The libraries that make and check most signatures, `p256`, `p384`, `p521`, `ecdsa`, `rsa` and `ml-dsa`, have had no independent audit. Do not assume that a library this list leaves out was audited.
- The private keys in `vectors/` and in the tests of `crates/ident-jose/` are public test material. A deployment that uses one is open to everyone.

Two choices depart from NIST SP 800-63B-4: wrong guesses never lock an account for good, and a session lasts 30 days by default. [The design](docs/primitives/ARCHITECTURE.md#6-choices-that-no-standard-settles) says more, and what else we chose where no standard decides.
