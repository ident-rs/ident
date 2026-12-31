#!/bin/bash
# workerd.sh <node> <workerd> <name> <address>: homelab/ident-worker/workerd/<name>.mjs over the test build, in a folder that it may write to
# The ports are fixed, and in a container Bazel gives a test no network of its own, so each test has an address.
set -euo pipefail
node=$PWD/$1
mkdir "$TEST_TMPDIR/bin"
ln -s "$PWD/$2" "$TEST_TMPDIR/bin/workerd"
cp -rL homelab/ident-worker/test "$TEST_TMPDIR/site"
cp -rL homelab/ident-worker/workerd "$TEST_TMPDIR/tests"
cd "$TEST_TMPDIR"
chmod -R u+w site tests
sed -i "s/127\.0\.0\.1/$4/g" tests/*
cp tests/*-entry.mjs tests/{clock,hash-watch,watch}.mjs tests/*.capnp site/
trap 'cp site/*.log "$TEST_UNDECLARED_OUTPUTS_DIR"' EXIT # workerd's own, for a test that failed
PATH=$PWD/bin:$PATH "$node" "tests/$3.mjs" site
