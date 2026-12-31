set shell := ["bash", "-euo", "pipefail", "-c"]

target := env("CARGO_TARGET_DIR", "target")

# how a change goes, and what we do not do
default:
    @echo '{{ how }}'

how := '''
From an idea to main:
  1. Take an item from ROADMAP.md, or your own idea. Branch from main.
  2. Write the code and its test. While you do:  just check <crate>   (just fix  repairs format and lints)
  3. Break the code by hand once, see the test fail, undo it. Keep only the test.
  4. Someone who did not write the change reads it. A reader reads; the gate is not theirs to run.
  5. Merge main into the branch and run once:  just gate
  6. Green: an owner lands it. CI runs the same command afterwards, and nobody waits for it.

To look at it:   just pages          every page in every state, on this machine
From outside:    just conformance    the OpenID Foundation suite against the Worker
To run your own: just deploy         homelab/DEPLOY.md says what it needs

We do not add checks of checks, stored faults, scripts around cargo or steps to this list.
A change that only deletes is good work.'''

# while editing: format, clippy and tests, of one crate or all
check crate="":
    cargo fmt --all
    bazel test {{ if crate == "" { "//..." } else { "//" + (if path_exists("crates" / crate) == "true" { "crates" } else { "homelab" }) / crate + "/..." } }}

# format, and what clippy can repair
fix:
    cargo clippy --fix --allow-dirty --allow-staged --workspace --all-targets --all-features
    cargo fmt --all

# to land, once, with main merged in; CI runs the same
gate:
    bazel test //...
    cargo deny --locked check

# the two Workers to deploy, in target/worker: `worker-hasher` first, then `worker`
worker: (_out "//homelab/ident-worker:shipped" "homelab/ident-worker/worker" "worker") (_out "//homelab/ident-worker:shipped" "homelab/ident-worker/worker-hasher" "worker")

# what a release holds, in target/release-files: the Workers and the command that deploys them, with the licences of what is in them, the lists of the crates they are built from, our crates and the checksums
release: worker (_out "//homelab/ident-worker:ident" "homelab/ident-worker/ident" "worker")
    rm -rf {{ target }}/release-files {{ target }}/package {{ target }}/worker/COMMIT
    [ -z "$(git status --porcelain)" ] || { echo "commit your changes first: a release names the commit it is built from" >&2; exit 1; }
    git rev-parse HEAD > {{ target }}/worker/COMMIT
    mkdir -p {{ target }}/release-files
    cargo about generate --locked --fail --features cli -c .ci/about.toml -m homelab/ident-worker/Cargo.toml .ci/about.hbs -o {{ target }}/worker/THIRD-PARTY.txt
    cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" {{ target }}/worker/RUST-LIBRARY.html
    cp homelab/ui/font/LICENSE {{ target }}/worker/LICENSE-FONTS
    cp LICENSE LICENSE-APACHE NOTICES.md {{ target }}/worker/
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="$(git log -1 --format=@%ct)" -C {{ target }} -czf {{ target }}/release-files/ident-worker.tar.gz worker
    cargo cyclonedx --manifest-path homelab/ident-worker/Cargo.toml --target wasm32-unknown-unknown --no-build-deps --format json --spec-version 1.5
    cargo cyclonedx --manifest-path homelab/ident-worker/Cargo.toml --features cli --target x86_64-unknown-linux-gnu --override-filename ident-command.cdx --no-build-deps --format json --spec-version 1.5
    cp homelab/ident-worker/ident-worker.cdx.json homelab/ident-worker/ident-command.cdx.json {{ target }}/release-files/
    cargo package --locked --workspace --exclude ident-wipe --exclude ident-worker --exclude ident-conformance
    cp {{ target }}/package/*.crate {{ target }}/release-files/
    cd {{ target }}/release-files && sha256sum * > SHA256SUMS

# build both Workers and deploy them to your Cloudflare account; homelab/DEPLOY.md says what it needs
[positional-arguments, no-exit-message]
deploy *args:
    @bazel run --run_in_cwd --noshow_progress --ui_event_filters=-info //homelab/ident-worker:ident -- deploy "$@"

# every page in every state, on this machine alone
pages port="8080":
    bazel run //homelab/ui:preview -- {{ port }}

# the OpenID Foundation's conformance suite against the Worker; homelab/ident-conformance/README.md says what it needs
conformance: worker (_out "//homelab/ident-conformance:oidf" "homelab/ident-conformance/run" "oidf")
    homelab/ident-conformance/oidf/run.sh basic {{ target }}
    homelab/ident-conformance/oidf/run.sh config {{ target }}
    homelab/ident-conformance/oidf/run.sh logout {{ target }}

# builds `label` as it ships and puts the folder `from` of what Bazel wrote in target/<to>
_out label from to:
    bazel build -c opt {{ label }}
    mkdir -p {{ target }}/{{ to }}
    rm -rf {{ target }}/{{ to }}/$(basename {{ from }})
    cp -rL "$(bazel info -c opt bazel-bin 2> /dev/null)/{{ from }}" {{ target }}/{{ to }}/
    chmod -R u+w {{ target }}/{{ to }}
