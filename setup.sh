#!/usr/bin/env bash
# Sets up a clone for work: the Rust toolchain of rust-toolchain.toml and the tools of mise.toml. It is safe to run again, asks for no root rights and edits no shell profile.
set -euo pipefail
cd "$(dirname "$0")"

# the one tool with no pin elsewhere: mise reads mise.toml, which pins the others
mise_version=v2026.12.7
mise_sha256=76af7c63ab8c198f9a3e071839b6b3d1b68697d39e99b9af7d3b3c103abefc1d # its linux-x64 line in the release's SHASUMS256.txt

for need in cc curl git rustup; do
    command -v "$need" > /dev/null || { echo "setup: $need is missing; README.md names the packages"; exit 1; }
done

mise=$(command -v mise || echo "$HOME/.local/bin/mise")
if [ ! -x "$mise" ]; then
    [ "$(uname -s) $(uname -m)" = "Linux x86_64" ] || { echo 'setup: install mise first: https://mise.jdx.dev'; exit 1; }
    mkdir -p "$(dirname "$mise")"
    curl -fsSL -o "$mise.part" "https://github.com/jdx/mise/releases/download/$mise_version/mise-$mise_version-linux-x64"
    echo "$mise_sha256  $mise.part" | sha256sum -c --quiet -
    chmod +x "$mise.part"
    mv "$mise.part" "$mise"
fi

rustup show active-toolchain > /dev/null 2>&1 || rustup toolchain install # an older rustup installs it in the first command and refuses the second
"$mise" trust --quiet mise.toml
"$mise" install

shell=$(basename "${SHELL:-bash}")
echo 'setup: done. This puts the tools on the PATH of this terminal; then run `just`:'
if [ "$shell" = fish ]; then echo "    $mise env -s fish | source"; else echo "    eval \"\$($mise env -s $shell)\""; fi
