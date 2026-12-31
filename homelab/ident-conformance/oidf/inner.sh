#!/usr/bin/env bash
# runs inside the runner container of run.sh: waits for the provider with its keys, the driver and the suite, then runs the plans, each a name and its configuration
set -euo pipefail
for url in "$ISSUER/jwks.json" "$ISSUER/driver/passkey" "$SUITE_BASE/"; do
    python3 - "$url" <<'PY'
import ssl, sys, time, urllib.request
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
deadline = time.time() + 240
while True:
    try:
        urllib.request.urlopen(sys.argv[1], context=context, timeout=5)
        break
    except Exception as e:
        if isinstance(e, urllib.error.HTTPError) and e.code < 500:
            break
        if time.time() > deadline:
            sys.exit(f"inner: {sys.argv[1]} is not up: {e}")
        time.sleep(2)
PY
done
exec python3 /suite/scripts/run-test-plan.py \
    --expected-failures-file /expected/failures.json \
    --expected-skips-file /expected/skips.json \
    --export-dir /export \
    --verbose \
    "$@"
