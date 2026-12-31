# The OpenID conformance run

The OpenID Foundation's conformance suite drives the provider as a relying party would:

```sh
just conformance
```

It builds the Worker as it is deployed and runs the Basic OP, Config OP, RP-Initiated Logout OP and Back-Channel OP plans against it in workerd, in a `podman` pod without a network. The run gives the Worker new secrets and its clients and sends it the first event of its key schedule. `oidf-host` founds the deployment and signs one test account in for anyone who types its name, since the suite's browser has no passkey; the run's proxy serves its pages, `oidf/driver`, in place of the Worker's. No deployment has it. The logout token of the back-channel plan goes to the suite by the Worker's own `fetch`, with its rules as they ship: the suite's name leads to the pod itself, its certificate is of an authority made for the run, which workerd is told to trust, and `oidf/queue.mjs` stands in for the platform's queue. That plan is one token with a `sid`, to one application, delivered once: a token without a `sid`, several applications, a second try, and Cloudflare's own queue and network are not in it. It needs `podman`, `openssl` and `jq`, and the first time the network and room for the suite and the images that `oidf/pins.env` pins.

The exit status is the suite's own. `oidf/expected/` lists the failures and skips a plan may have, each with its reason, and the modules the suite leaves for a person to look at; anything else is red. The logs are in `target/oidf-log/`.

## The demo

`bazel run //homelab/ident-conformance:demo` runs one sign-in over loopback and tells each step: a fresh deployment of `ident-host` with its stores in memory, its setup, a passkey made by a virtual authenticator, a login with it, the code, its exchange, and the ID token verified as an app would. Nothing is kept. With `-- --serve <dir>`, `<dir>` the pages that `bazel build //homelab/ui:built` wrote in `$(bazel info bazel-bin)/homelab/ui/built`, it prints a setup link for your own browser instead.
