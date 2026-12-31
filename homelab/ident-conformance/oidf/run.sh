#!/usr/bin/env bash
# run.sh basic|config|logout <target>: the OpenID Foundation's conformance suite against the Worker of `just worker`, in workerd in a rootless podman pod without a network.
# `logout` is two plans, RP-initiated and back-channel. <target>/oidf/run holds workerd and oidf-host, which founds the deployment and signs in. The exit status is the suite's own, or 8 when that is 0 and other modules than the expected ones are left for a person to look at.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
. "$here/pins.env"
name=$1
case "$name" in
    basic) plans=('oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]' /plan/plan.json) ;;
    config) plans=(oidcc-config-certification-test-plan /plan/plan.json) ;;
    logout) plans=(
        'oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]' /plan/plan.json
        'oidcc-backchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]' /plan/backchannel.json
    ) ;;
esac
target=$(realpath "$2")
host=$target/oidf/run/oidf-host
work=$target/oidf
results=$target/oidf-log/$name
rm -rf "$results"
mkdir -p "$work" "$results"
suite=$work/suite
[ "$(git -C "$suite" rev-parse HEAD 2> /dev/null)" = "$SUITE_COMMIT" ] || {
    echo "oidf: no conformance suite $SUITE_TAG ($SUITE_COMMIT) at $suite; fetching it"
    rm -rf "$suite"
    git clone -q --depth 1 --branch "$SUITE_TAG" "$SUITE_REPO" "$suite"
    [ "$(git -C "$suite" rev-parse HEAD)" = "$SUITE_COMMIT" ] || { echo "oidf: the tag $SUITE_TAG is not $SUITE_COMMIT"; exit 4; }
}

expected=$here/expected/$name.json
reviews=$here/expected/reviews-$name.json

run=$work/run-$$
pod=oidf-$$
cleanup() {
    podman pod rm -f "$pod" > /dev/null 2>&1 || true
    rm -rf "$run"
}
trap cleanup EXIT
mkdir -p "$run"/{tls,trust,out,plan,export,expected,nginx}
(
    cd "$run/tls"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj '/CN=oidf run CA' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2> /dev/null
    openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj '/CN=op.ident.test' 2> /dev/null
    openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 2 \
        -extfile <(printf 'subjectAltName=DNS:op.ident.test,DNS:localhost.emobix.co.uk\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n') 2> /dev/null
)
printf '127.0.0.1 localhost op.ident.test localhost.emobix.co.uk\n' > "$run/hosts"
cp "$here/nginx.conf" "$run/nginx/nginx.conf"
cp "$host" "$run/out/oidf-host"
callback=$SUITE_BASE/test/a/$ALIAS/callback
signed_out=$SUITE_BASE/test/a/$ALIAS/post_logout_redirect
told=$SUITE_BASE/test/a/$ALIAS/backchannel_logout
mkdir -p "$run"/{objects,driver,site}
cp -r "$target/worker/worker" "$here/../../ident-worker/workerd/oidf.capnp" "$here/../../ident-worker/workerd/clock.mjs" "$here/queue.mjs" "$run/tls/ca.crt" "$target/oidf/run/workerd" "$run/site/"
cp "$here"/driver/* "$run/driver/"
cp "$here/driver.conf" "$run/nginx/driver.conf"
proxy=(-v "$run/driver:/driver:ro,z" -v "$run/nginx/driver.conf:/etc/nginx/driver.conf:ro,z")
# new secrets for each run: the list holds the digest of a client's secret, the suite's file the secret. The client `told` alone has a back-channel address, since a module that does not expect a logout token fails on one
b64u() { basenc --base64url -w0 | tr -d =; }
fresh() { openssl rand 32 | b64u; }
digest() { openssl dgst -sha256 -binary | b64u; }
umask 077
for client in client:ident-basic client2:ident-basic-2 client_secret_post:ident-post told:ident-told; do
    secret=$(fresh)
    jq -n --arg as "${client%%:*}" --arg id "${client#*:}" --arg secret "$secret" --arg digest "$(printf %s "$secret" | digest)" '{$as, $id, $secret, $digest, method: (if $as == "client_secret_post" then $as else "client_secret_basic" end)}'
done > "$run/clients"
jq -s 'map({(.as): {client_id: .id, client_secret: .secret}}) | add' "$run/clients" > "$run/out/clients.json"
openssl rand -out "$run/setup" 32
b64u < "$run/setup" > "$run/out/setup"
{
    echo "IDENT_ISSUER=$ISSUER"
    echo "IDENT_RP_ID=op.ident.test"
    echo "IDENT_SERVICE_NAME=Conformance"
    echo "IDENT_CLIENTS=$(jq -sc --arg callback "$callback" --arg signed_out "$signed_out" --arg told "$told" '{clients: map(.as as $as | {client_id: .id, redirect_uris: [$callback], post_logout_redirect_uris: [$signed_out], token_endpoint_auth_method: .method, client_secret_sha256: .digest, id_token_signed_response_alg: "RS256", pkce_optional: true, preauthorized: true, refresh: true, groups: "everybody"} + if $as == "told" then {backchannel_logout_uri: $told, backchannel_logout_session_required: true} else {} end)}' "$run/clients")"
    echo "IDENT_KEK_1=$(fresh)"
    echo "IDENT_PEPPERS=1"
    echo "IDENT_SETUP_DIGEST=$(digest < "$run/setup")"
} > "$run/env"
umask 022
cp "$here/inner.sh" "$run/plan/inner.sh"
cp "$expected" "$run/expected/failures.json"
cp "$here/expected/skips-$name.json" "$run/expected/skips.json"

sandbox=(--security-opt no-new-privileges --cap-drop=ALL --read-only)
alone=("${sandbox[@]}" --userns=keep-id)
podman run --rm "${alone[@]}" --network none -v "$run/tls:/tls:ro,z" -v "$run/trust:/trust:z" --entrypoint keytool "$SUITE_IMAGE" \
    -importcert -noprompt -alias oidf-run-ca -file /tls/ca.crt -keystore /trust/ca.p12 -storetype PKCS12 -storepass changeit > /dev/null

py=$work/py-$(sha256sum "$here/requirements.txt" | cut -c1-12)
if [ ! -d "$py" ]; then
    mkdir -p "$py.tmp"
    podman run --rm "${alone[@]}" --network pasta --tmpfs /tmp -v "$here/requirements.txt:/requirements.txt:ro,z" -v "$py.tmp:/py:z" \
        -e HOME=/tmp "$PYTHON_IMAGE" pip install --no-cache-dir --no-deps --require-hashes --target /py -r /requirements.txt
    mv "$py.tmp" "$py"
fi

podman pod create --name "$pod" --network none --userns=keep-id > /dev/null
inpod=(--pod "$pod" "${sandbox[@]}" --tmpfs /tmp -v "$run/hosts:/etc/hosts:ro,z")

podman run -d --name "$pod-mongo" "${inpod[@]}" --tmpfs /data/db:rw,mode=1777 "$MONGO_IMAGE" mongod --bind_ip 127.0.0.1 > /dev/null
podman run -d --name "$pod-nginx" "${inpod[@]}" -v "$run/tls:/tls:ro,z" -v "$run/nginx/nginx.conf:/etc/nginx/nginx.conf:ro,z" "${proxy[@]}" \
    "$NGINX_IMAGE" nginx -g 'daemon off;' > /dev/null
podman run -d --name "$pod-host" "${inpod[@]}" -v "$run/site:/site:ro,z" -v "$run/objects:/objects:z" -v "$run/tls:/tls:ro,z" \
    -e SSL_CERT_FILE=/tls/ca.crt --env-file "$run/env" \
    "$HOST_IMAGE" /site/workerd serve /site/oidf.capnp --experimental --directory-path objects=/objects --verbose > /dev/null
# the first event of the key schedule, dated back by the time a first key is published before it signs (EMERGENCY_LEAD_SECS)
podman run --rm --pod "$pod" "${sandbox[@]}" --tmpfs /tmp "$PYTHON_IMAGE" python3 -c '
import sys, time, urllib.parse, urllib.request
at = "http://127.0.0.1:9082/?" + urllib.parse.urlencode({"cron": sys.argv[1], "time": (int(time.time()) - 1200) * 1000})
for _ in range(120):
    try:
        urllib.request.urlopen("http://127.0.0.1:9082/?cron=none&time=0", timeout=30)
        break
    except Exception:
        time.sleep(1)
outcome = urllib.request.urlopen(at, timeout=60).read().decode()
sys.exit(None if outcome == "ok" else "the key schedule ended with " + outcome)
' "$(jq -r '.triggers.crons[0]' "$target/worker/worker/wrangler.json")" || { echo "oidf: the worker made no keys"; podman logs "$pod-host" 2>&1 | tail -20; exit 6; }
podman run -d --name "$pod-driver" "${inpod[@]}" -v "$run/out:/out:ro,z" "$HOST_IMAGE" /out/oidf-host \
    --issuer "$ISSUER" --at 127.0.0.1:9081 --listen 127.0.0.1:9083 --username "$USERNAME" --setup /out/setup > /dev/null
podman run -d --name "$pod-suite" "${inpod[@]}" -v "$run/trust:/trust:ro,z" \
    -e BASE_URL="$SUITE_BASE" -e BASE_MTLS_URL=https://localhost.emobix.co.uk:8444 -e MONGODB_HOST=127.0.0.1 \
    -e SPRING_PROFILES_ACTIVE=dev -e OIDC_GOOGLE_CLIENTID=google-client -e OIDC_GOOGLE_SECRET=google-secret -e OIDC_GITLAB_CLIENTID=gitlab-client -e OIDC_GITLAB_SECRET=gitlab-secret \
    -e JAVA_EXTRA_ARGS='-Djavax.net.ssl.trustStore=/trust/ca.p12 -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit' \
    "$SUITE_IMAGE" > /dev/null

(
    umask 077
    jq -s '.[0] * .[1] | del(.told)' "$here/plan.json" "$run/out/clients.json" > "$run/plan/plan.json"
    jq --slurpfile clients "$run/out/clients.json" '.client = $clients[0].told' "$run/plan/plan.json" > "$run/plan/backchannel.json"
)

rc=0
podman run --name "$pod-runner" "${inpod[@]}" --workdir /suite \
    -v "$suite:/suite:ro,z" -v "$py:/py:ro,z" -v "$run/plan:/plan:ro,z" -v "$run/expected:/expected:ro,z" -v "$run/export:/export:z" \
    -e CONFORMANCE_MAX_CONSECUTIVE_FAILURES=1000 -e PYTHONPATH=/py -e PYTHONDONTWRITEBYTECODE=1 -e CONFORMANCE_SERVER="$SUITE_BASE/" -e CONFORMANCE_DEV_MODE=1 \
    -e ISSUER="$ISSUER" -e SUITE_BASE="$SUITE_BASE" \
    "$PYTHON_IMAGE" bash /plan/inner.sh "${plans[@]}" || rc=$?
echo "oidf $name: run-test-plan.py exited $rc"
podman logs "$pod-runner" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' > "$run/export/runner.log"
grep -E 'Test \[[0-9]+:[0-9]+\] ' "$run/export/runner.log" | sed -nE 's/^.*Test \[[0-9]+:[0-9]+\] ([^[ ]+).* result ([A-Z]+)\..*$/\1\t\2/p' | LC_ALL=C sort > "$run/export/modules.tsv"
if [ "$(wc -l < "$run/export/modules.tsv")" -eq 0 ]; then echo "oidf $name: modules.tsv derived 0 lines"; [ "$rc" -ne 0 ] || rc=7; fi
if ! diff <(jq -r '.[]."test-name"' "$reviews" | LC_ALL=C sort) <(awk -F '\t' '$2 == "REVIEW" { print $1 }' "$run/export/modules.tsv") > "$run/export/reviews.diff"; then
    echo "oidf $name: the modules left for review are not those of $(basename "$reviews"):"
    cat "$run/export/reviews.diff"
    [ "$rc" -ne 0 ] || rc=8
fi
modules=$(grep -cE 'Test \[[0-9]+:[0-9]+\]' "$run/export/runner.log" || true)
count() { grep -E 'Test \[[0-9]+:[0-9]+\]' "$run/export/runner.log" | grep -c "result $1\." || true; }
echo "oidf $name: modules $modules: passed $(count PASSED), failed $(count FAILED), warning $(count WARNING), review $(count REVIEW), skipped $(count SKIPPED), unfinished $((modules - $(count PASSED) - $(count FAILED) - $(count WARNING) - $(count REVIEW) - $(count SKIPPED)))"
echo "oidf $name: unexpected: $(grep -cE '^[0-9: -]+\s*Unexpected (failure|warning)' "$run/export/runner.log" || true) conditions, expected entries unused: $(grep -c 'did not happen' "$run/export/runner.log" || true)"
for c in host suite driver; do
    podman container exists "$pod-$c" || continue
    podman logs "$pod-$c" > "$run/export/$c.log" 2>&1 || true
done
cp -r "$run/export/." "$results/"
exit "$rc"
