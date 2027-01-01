import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CLOCK, HAND, ORIGIN, cookies, deploy, event, form, found, good, post, rows, same, send, signIn } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const { row, end } = rows();
const site = await deploy(out, "limits");
await event("17 * * * *", Math.floor(Date.now() / 1000) - 1_200);
await found();
await signIn();
const logged = (text) => site.log().split("\n").filter((line) => line === text).length;

const { ratelimits } = JSON.parse(readFileSync(join(out, "wrangler.json"), "utf8"));
const limiters = async (declared, how) => good("the limiters", await send("/gate/limits", { method: "POST", body: JSON.stringify({ declared, how }) }));
const counts = async () => JSON.parse(good("the counts", await send("/gate/limits")).body);
const counted = async (work) => {
  const was = (await counts()).length;
  const said = await work();
  return [said, (await counts()).slice(was)];
};

const json = { method: "POST", headers: { origin: ORIGIN, "content-type": "application/json" }, body: "{}" };
const behind = {
  LIMIT_LOGIN: ["/api/v1/login/passkey/start", json],
  LIMIT_ENROL: ["/api/v1/enrol/passkey/start", json],
  LIMIT_RECOVER: ["/api/v1/recover/email", { ...json, body: '{"email":"nobody@example.org"}' }],
  LIMIT_ACCOUNT: ["/api/v1/account", {}],
  LIMIT_AUTHORIZE: ["/authorize", {}],
  LIMIT_DEVICE_AUTHORIZATION: ["/device_authorization", { method: "POST", headers: { "content-type": form }, body: "" }],
  LIMIT_TOKEN: ["/token", { method: "POST", headers: { "content-type": form }, body: "" }],
  LIMIT_END_SESSION: ["/end_session", {}],
  LIMIT_HEALTH: ["/health", {}],
  LIMIT_LOGO: [`/api/v1/services/${"A".repeat(22)}/logo`, {}],
};
const ask = async (name, address = "192.0.2.7") => {
  const [path, init] = behind[name];
  const { status, headers } = await send(path, { ...init, headers: { ...init.headers, "x-gate-address": address } });
  return status === 429 ? `429 ${headers.get("retry-after")}` : status;
};

const plain = {};
await limiters(ratelimits);
const gates = [];
for (const name of Object.keys(behind)) {
  const { limit } = ratelimits.find((one) => one.name === name).simple;
  const [said, seen] = await counted(async () => {
    const all = [];
    for (let i = 0; i <= limit; i += 1) all.push(await ask(name));
    return all;
  });
  plain[name] = said[0];
  const under = said.slice(0, limit).every((one) => one === said[0] && !String(one).startsWith("429"));
  gates.push([name, limit, under, said[limit], seen.length === limit + 1 && seen.every((one) => same(one, [name, { key: "192.0.2.7" }]))]);
}
row("each_gate_refuses_the_request_past_its_coarse_limit", same(gates, [["LIMIT_LOGIN", 30], ["LIMIT_ENROL", 30], ["LIMIT_RECOVER", 5], ["LIMIT_ACCOUNT", 120], ["LIMIT_AUTHORIZE", 60], ["LIMIT_DEVICE_AUTHORIZATION", 10], ["LIMIT_TOKEN", 120], ["LIMIT_END_SESSION", 60], ["LIMIT_HEALTH", 10], ["LIMIT_LOGO", 1200]].map((one) => [...one, true, "429 60", true])), JSON.stringify(gates));

const OVER = "429 60";
const { LIMIT_LOGIN: START } = plain;
const others = await counted(async () => {
  const said = [];
  for (const address of ["192.0.2.8", "::ffff:192.0.2.7", ...Array(30).fill("2001:db8:1:2::1"), "2001:db8:1:2:3:4:5:6", "2001:db8:1:3::1"]) said.push(await ask("LIMIT_LOGIN", address));
  return said;
});
const keys = ["192.0.2.8", "192.0.2.7", ...Array(31).fill("2001:db8:1:2::/64"), "2001:db8:1:3::/64"];
row("each_address_is_counted_by_itself", !String(START).startsWith("429") && same(others, [[START, OVER, ...Array(30).fill(START), OVER, START], keys.map((key) => ["LIMIT_LOGIN", { key }])]), JSON.stringify([START, others]));

await limiters(ratelimits);
const codes = await counted(async () => {
  const said = [];
  for (let i = 0; i < 6; i += 1) said.push((await post("/api/v1/device/verify", '{"user_code":"BCDF-GHJK"}')).status);
  return said;
});
const account = cookies.get("__Host-ident").slice(0, 22);
row(
  "an_account_tries_five_codes_of_devices_in_a_minute",
  codes[0].slice(0, 5).every((status) => status === codes[0][0]) && codes[0][0] !== 429 && codes[0][5] === 429 && same(codes[1].filter(([name]) => name === "LIMIT_DEVICE"), Array(6).fill(["LIMIT_DEVICE", { key: account }])),
  JSON.stringify(codes),
);

const nobody = await counted(async () => [await ask("LIMIT_LOGIN", "none"), await ask("LIMIT_LOGIN", "ada"), await ask("LIMIT_LOGIN", "192.0.2.7, 192.0.2.8")]);
row("a_request_from_no_address_is_not_counted", same(nobody, [[503, 503, 503], []]), JSON.stringify(nobody));

const UNKNOWN = "counted: limit-unknown";
const mute = [];
for (const [declared, how] of [[ratelimits, "throw"], [ratelimits, "odd"], [[], undefined], [ratelimits, undefined]]) {
  await limiters(declared, how);
  const was = logged(UNKNOWN);
  mute.push([await ask("LIMIT_LOGIN", "192.0.2.9"), logged(UNKNOWN) - was]);
}
row("a_limiter_that_does_not_answer_is_counted_and_lets_pass", same(mute, [[START, 1], [START, 1], [START, 1], [START, 0]]), JSON.stringify(mute));

const PASSWORD = "correct-horse-battery-staple";
const HASH = createHash("sha1").update(PASSWORD).digest("hex").toUpperCase();
const RANGE = HASH.slice(0, 5);
const SERVICE = "https://ranges.example.org";
const LINE = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n";
const fetched = async (at) => {
  try {
    const { status, body } = await send(`/range/${PASSWORD}`, { method: "POST", body: at }, HAND);
    return status === 200 ? body : status;
  } catch (error) {
    return error.name;
  }
};
const service = async () => JSON.parse(good("the range service", await send("/asked", {}, CLOCK)).body);
const watched = async (at) => {
  const was = (await service()).length;
  const said = await fetched(at);
  return [said, (await service()).slice(was)];
};

const whole = await watched(`${SERVICE}/ok/`);
row("the_range_fetch_is_https_and_sends_only_the_range", same(whole, [LINE, [{ url: `${SERVICE}/ok/${RANGE}`, method: "GET", headers: [], body: "" }]]) && same(await watched("http://ranges.example.org/ok/"), ["no such address", []]), JSON.stringify(whole));

const failed = [];
for (const at of ["", ...["204", "206", "304", "404", "500", "broken", "cut", "stalled"].map((how) => `${SERVICE}/${how}/`)]) {
  const [said, seen] = await watched(at);
  failed.push([said, seen.length]);
}
row("every_failed_fetch_answers_unavailable", same(failed, [0, 1, 1, 1, 1, 1, 1, 1, 1].map((n) => ["Unavailable", n])), JSON.stringify(failed));

const moved = [];
for (const how of ["away", "down"]) {
  const [said, seen] = await watched(`${SERVICE}/${how}/`);
  moved.push([said, seen.map(({ url }) => url)]);
}
row("a_redirect_of_the_range_fetch_is_not_followed", same(moved, ["away", "down"].map((how) => ["Unavailable", [`${SERVICE}/${how}/${RANGE}`]])), JSON.stringify(moved));

const full = await fetched(`${SERVICE}/full/`);
const past = await fetched(`${SERVICE}/endless/`);
let endless;
for (let i = 0; i < 50 && !endless?.cancelled; i += 1) {
  await new Promise((resolve) => setTimeout(resolve, 100));
  endless = (await service()).at(-1);
}
row("a_range_is_read_to_its_bound", full === "0".repeat(262_144) && past === "Unavailable" && endless.cancelled === true && endless.sent < 1_048_576, JSON.stringify([String(full).length, String(past).slice(0, 40), endless]));

const lines = site.log().split("\n").filter((text) => text.startsWith("a breach range was not fetched: "));
row("no_line_of_the_log_holds_a_range", ![RANGE, RANGE.toLowerCase(), HASH.slice(5), HASH.slice(5).toLowerCase(), PASSWORD].some((text) => site.log().includes(text)), JSON.stringify(lines));
row(
  "a_failed_range_fetch_logs_the_service_and_why",
  lines.some((line) => line === "a breach range was not fetched: the deployment names no range service") &&
    lines.some((line) => line === `a breach range was not fetched: ${SERVICE}/500/: the service answered 500`) &&
    lines.some((line) => line === `a breach range was not fetched: ${SERVICE}/endless/: the answer is too long`) &&
    lines.some((line) => line.startsWith(`a breach range was not fetched: ${SERVICE}/broken/: `) && !line.includes("did not answer")) &&
    lines.some((line) => line.startsWith(`a breach range was not fetched: ${SERVICE}/stalled/: `) && !line.includes("did not answer")),
  JSON.stringify(lines),
);
await site.stop();
end();
