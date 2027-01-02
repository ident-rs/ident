import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { request } from "node:http";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { CALLBACK, CLIENT, HAND, LATTICE, ORIGIN, SHIP, b64u, cookies, deploy, device, event, found, fresh, good, jwks, load, near, post, rows, same, secrets, send, sha256, signIn, stay, subject, variables } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const { row, end } = rows();
const site = await deploy(out, "ship");

const BASE = { "strict-transport-security": "max-age=63072000", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" };
const POLICY = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types 'none'";
const wears = (answer, lines) => Object.entries({ ...BASE, ...lines }).every(([name, value]) => answer.headers.get(name) === value);
const bare = (answer, status) => answer.status === status && answer.body === "" && wears(answer, { "cache-control": "no-store" });
const login = () => send("/login");
const changed = (changes) => send("/login", { headers: { "x-gate-env": JSON.stringify(changes) } });

const refusals = [
  ...Object.keys({ ...variables, ...secrets }).filter((name) => name !== "IDENT_SETUP_DIGEST" && name !== "IDENT_CLIENTS" && name !== "IDENT_NEAR").map((name) => ({ [name]: null })),
  { IDENT_ISSUER: "http://id.example.org" },
  { IDENT_RP_ID: "example.com" },
  { IDENT_CLIENTS: "[]" },
  { IDENT_CLIENTS: variables.IDENT_CLIENTS.slice(0, 90) },
  { IDENT_CLIENTS_2: variables.IDENT_CLIENTS },
  { IDENT_NEAR: "ENAM" },
  { IDENT_CODE_SECS: "060" },
  { IDENT_CODE_SECS: 60 },
  { IDENT_REFRESH_SECS: "0" },
  { IDENT_PASSKEY_IDLE_SECS: "1" },
  { IDENT_SETUP_DIGEST: "short" },
  { IDENT_PEPPERS: "1,1" },
  { IDENT_PEPPERS: "1, 2" },
  { IDENT_PEPPERS: "256" },
  { IDENT_PEPPER_1: fresh() },
  { IDENT_KEK_x: fresh() },
  { IDENT_REFRESH_SEC: "60" },
];
const passed = [];
for (const change of refusals) {
  const before = await login();
  if (before.status !== 200 || !bare(await changed(change), 503)) passed.push(change);
}
row("a_refused_deployment_answers_503", passed.length === 0, JSON.stringify(passed));
const [head, tail] = [variables.IDENT_CLIENTS.slice(0, 90), variables.IDENT_CLIENTS.slice(90)];
const joined = await changed({ IDENT_CLIENTS: head, IDENT_CLIENTS_2: tail });
row("a_list_of_clients_in_two_pieces_is_served", joined.status === 200, String(joined.status));

const elsewhere = [];
for (const origin of ["http://id.example.org", "https://gate.example.dev", "https://id.example.org:8443"]) {
  elsewhere.push(bare(await send("/login", { headers: { "x-gate-origin": origin } }), 421));
}
for (const address of ["none", "ada"]) elsewhere.push(bare(await send("/login", { headers: { "x-gate-address": address } }), 503));
row("a_request_elsewhere_or_from_nobody_is_not_served", same(elsewhere, Array(5).fill(true)), JSON.stringify(elsewhere));

const answers = [
  await login(),
  await login(),
  await send("/api/v1/account"),
  await send("/jwks.json"),
  await changed({ IDENT_ISSUER: null }),
  await send("/login", { headers: { "x-gate-origin": "https://gate.example.dev" } }),
];
const ids = answers.map((answer) => answer.headers.get("ident-request"));
const lines = site.log().split("\n");
const traced = answers.map(({ status }, i) => /^[a-z]{12}$/.test(ids[i]) && lines.some((line) => line.startsWith(`{"request":"${ids[i]}",`) && line.includes(`"status":${status},`)));
row("every_answer_has_an_id_that_its_log_line_holds", traced.every(Boolean) && new Set(ids).size === ids.length, JSON.stringify([ids, traced, answers.map(({ status }) => status)]));

const configs = ["wrangler.json", "hasher/wrangler.json"].map((file) => JSON.parse(readFileSync(join(out, file), "utf8")));
row(
  "no_worker_has_an_address_of_the_platform_and_no_query_is_logged",
  configs.every(({ workers_dev, preview_urls, routes, observability }) => same([workers_dev, preview_urls, routes ?? null, observability.redact_query_string, observability.logs.invocation_logs, observability.traces.enabled], [false, false, null, true, false, false])) &&
    configs[0].compatibility_flags.includes("global_fetch_strictly_public"),
  JSON.stringify(configs),
);

const { default: pages } = await import(pathToFileURL(resolve(out, "pages.mjs")));
const manifest = JSON.parse(pages.manifest);
const listed = manifest.find((entry) => entry.path === "/login");
const page = await login();
const built = page.body.toString().replace("<strong data-service>Gate</strong>", "<strong data-service>this service</strong>").replace('<html lang="en" data-mails>', '<html lang="en">');
const assets = [];
for (const { path, type, sha256: hash } of manifest.filter((entry) => entry.path.startsWith("/ui/"))) {
  const asset = await send(path);
  assets.push(asset.status === 200 && sha256(asset.bytes).toString("hex") === hash && wears(asset, { "content-type": type, "cache-control": "public, max-age=31536000, immutable" }));
}
row(
  "get_login_is_the_built_page",
  page.status === 200 &&
    built !== page.body.toString() &&
    sha256(built).toString("hex") === listed.sha256 &&
    wears(page, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store, no-transform", "content-security-policy": POLICY }) &&
    assets.length > 0 &&
    assets.every(Boolean),
  `status=${page.status} assets=${assets}`,
);

const ringless = [await send("/jwks.json"), await send("/.well-known/openid-configuration")].map((answer) => answer.status);
const unrouted = await send("/api/v1/nothing");
row("without_a_ring_only_the_provider_is_unavailable", same(ringless, [503, 503]) && unrouted.status === 404, `${ringless} ${unrouted.status}`);

/** workerd closes the connection of a body that nobody reads on, and a client that still writes then fails with EPIPE before it reads the answer. */
const declared = (size) =>
  new Promise((resolve, reject) => {
    const headers = { origin: ORIGIN, "content-type": "application/json", "content-length": size };
    const asked = request(`${SHIP}/api/v1/setup`, { method: "POST", agent: false, headers, signal: AbortSignal.timeout(30_000) });
    let read = "";
    const rest = setTimeout(() => {
      read = " after the rest";
      asked.end("x".repeat(size - 65_537));
    }, 10_000);
    asked.once("response", (answer) => {
      clearTimeout(rest);
      resolve(`${answer.statusCode}${read}`);
      asked.destroy();
    });
    asked.on("error", (error) => {
      clearTimeout(rest);
      reject(error);
    });
    asked.write("x".repeat(65_537));
  });
const sizes = [];
for (const size of [65_536, 65_537]) sizes.push((await post("/api/v1/setup", "x".repeat(size))).status);
sizes.push(await declared(1_000_000));
row("a_body_past_the_bound_is_refused_before_the_rest_of_it", same(sizes, [400, 413, "413"]), `${sizes}`);

const first_run = await event("17 * * * *", Math.floor(Date.now() / 1000) - 1_200);
if (first_run !== "ok") throw new Error(`the first scheduled event ended ${first_run}`);

await found();
const first = await signIn();
row("an_id_token_of_the_deployment_verifies_under_node", first.good && first.alg === "ES256", JSON.stringify(first));
const lattice = await signIn(LATTICE);
row("an_ml_dsa_65_id_token_of_the_deployment_verifies_under_node", lattice.good && lattice.alg === "ML-DSA-65" && same(lattice.forged, [false, false]), JSON.stringify(lattice));

const oversizedClients = [
  ...JSON.parse(variables.IDENT_CLIENTS).clients,
  ...Array.from({ length: 18 }, (_, i) => ({
    client_id: `pad-app-${String(i).padStart(2, "0")}`,
    redirect_uris: [`https://pad-${i}.example.org/callback/${"x".repeat(780)}`],
    token_endpoint_auth_method: "none",
    id_token_signed_response_alg: "ES256",
    groups: ["staff"],
  })),
  {
    client_id: "tail-app",
    redirect_uris: ["https://tail.example.org/cb"],
    token_endpoint_auth_method: "none",
    id_token_signed_response_alg: "ES256",
    groups: ["staff"],
  },
];
const oversizedJson = JSON.stringify({ clients: oversizedClients });
const oversizedEnv = {};
for (let offset = 0, part = 1; offset < oversizedJson.length; offset += 5_000, part += 1) {
  oversizedEnv[part === 1 ? "IDENT_CLIENTS" : `IDENT_CLIENTS_${part}`] = oversizedJson.slice(offset, offset + 5_000);
}
const tailQuery = new URLSearchParams({
  response_type: "code",
  client_id: "tail-app",
  redirect_uri: "https://tail.example.org/cb",
  scope: "openid",
  state: fresh(),
  nonce: fresh(),
  code_challenge: b64u(sha256(fresh())),
  code_challenge_method: "S256",
});
const tailAuth = await send(`/authorize?${tailQuery}`, { headers: { "x-gate-env": JSON.stringify(oversizedEnv) } });
const gappedEnv = { ...oversizedEnv };
delete gappedEnv.IDENT_CLIENTS_3;
const gappedAuth = await send(`/authorize?${tailQuery}`, { headers: { "x-gate-env": JSON.stringify(gappedEnv) } });
row(
  "an_oversized_apps_json_across_four_chunks_serves_a_client_from_the_last_chunk",
  oversizedJson.length > 15_000 &&
    Object.keys(oversizedEnv).length >= 4 &&
    tailAuth.status === 302 &&
    (tailAuth.headers.get("location") ?? "").startsWith("/login#ticket=") &&
    gappedAuth.status === 503,
  JSON.stringify([oversizedJson.length, Object.keys(oversizedEnv), tailAuth.status, tailAuth.headers.get("location"), gappedAuth.status]),
);

const sub = await subject(first.access());
const stayed = await stay();
const loaded = await load("/login");
const served = await jwks();
const discoveryBody = good("discovery", await send("/.well-known/openid-configuration")).body;
const discovered = JSON.parse(discoveryBody);
const serverMetadata = good("server metadata", await send("/.well-known/oauth-authorization-server")).body;
row(
  "a_first_sign_in_and_two_refreshes_verify",
  first.good &&
    same(first.forged, [false, false]) &&
    sub === first.claims.sub &&
    stayed.good &&
    same(stayed.subjects, [sub, sub, sub]) &&
    [loaded, stayed.loaded].every((files) => files.some((file) => file.endsWith(".js")) && files.some((file) => file.endsWith(".css"))) &&
    same(served.map((key) => key.kid).sort(), [...first.keys].sort()) &&
    discovered.issuer === ORIGIN &&
    serverMetadata === discoveryBody,
  `verified=${first.good} forged=${first.forged} sub=${sub === first.claims.sub} stayed=${JSON.stringify(stayed)} loaded=${loaded} keys=${served.length} issuer=${discovered.issuer} serverMetadata=${serverMetadata === discoveryBody}`,
);

const shown = await device();
row(
  "a_device_signs_in_by_a_code_that_a_person_typed",
  same(shown, { page: `${ORIGIN}/device`, early: "slow_down", asked: [CLIENT, "openid"], allowed: 204, sub, good: true }),
  JSON.stringify(shown),
);

const session = cookies.get("__Host-ident");
const [ada, invented] = [session.slice(0, 22), b64u(randomBytes(16))];
const look = async (name) => JSON.parse(good("a look at an account", await send(`/gate/account/${name}`)).body);
const unseen = await look(invented);
const visit = new URLSearchParams({ response_type: "code", client_id: CLIENT, redirect_uri: CALLBACK, scope: "openid", state: fresh(), nonce: fresh(), code_challenge: fresh(), code_challenge_method: "S256" });
const stranger = await send(`/authorize?${visit}`, { headers: { cookie: `__Host-ident=${invented}${session.slice(22)}` } });
const [asked, real] = [await look(invented), await look(ada)];
row(
  "an_invented_account_leaves_no_table",
  same(unseen, { asked: 0, tables: [] }) && asked.asked > 0 && same(asked.tables, []) && real.asked > 0 && same(real.tables, ["ident_applied", "ident_row", "ident_version"]),
  JSON.stringify([stranger.status, unseen, asked, real]),
);

const unwraps = async () => Number((await send("/gate/unwraps")).body);
const cold = await unwraps();
const second = await signIn();
const warm = await unwraps();
row("a_warm_isolate_unwraps_no_key_again", cold > 0 && warm === cold && second.good && second.kid === first.kid, `unwraps ${cold} then ${warm}, ${JSON.stringify([first, second])}`);

const successor = good("the turnover", await send(`/turnover/replace/${first.kid}`, { method: "POST" }, HAND)).body;
const third = await signIn();
const opened = await unwraps();
row(
  "a_removed_key_stops_signing_in_a_warm_isolate",
  successor !== first.kid && first.keys.includes(first.kid) && !third.keys.includes(first.kid) && third.good && third.kid === successor && opened === warm + 1,
  `removed ${first.kid}, added ${successor}, unwraps ${warm} then ${opened}, ${JSON.stringify(third)}`,
);

const moved = await send("/.well-known/openid-configuration", { headers: { "x-gate-origin": "https://sso.example.org", "x-gate-env": JSON.stringify({ IDENT_ISSUER: "https://sso.example.org" }) } });
const home = await send("/.well-known/openid-configuration");
const issuers = [moved, home].map((answer) => JSON.parse(good("discovery", answer).body).issuer);
row("a_changed_binding_is_read_by_the_next_request", same(issuers, ["https://sso.example.org", ORIGIN]), `${issuers}`);

const asks = [...new Set((await near()).map((ask) => JSON.stringify(ask)))].sort();
const hinted = ["ACCOUNTS", "DIRECTORY", "PASSKEYS", "PROVIDER"].map((binding) => JSON.stringify([binding, { locationHint: "enam" }]));
const before = (await near()).length;
const anywhere = await send("/jwks.json", { headers: { "x-gate-env": JSON.stringify({ IDENT_NEAR: null }) } });
const unhinted = (await near()).slice(before);
row(
  "every_object_is_asked_for_near_the_region",
  same(asks, hinted) && anywhere.status === 200 && unhinted.length > 0 && unhinted.every((ask) => same(ask, ["PROVIDER", null])),
  `${asks} without one: ${anywhere.status} ${JSON.stringify(unhinted)}`,
);

end();
