// The times are constants of ident-host and ident-oidc-provider, in seconds.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CALLBACK, LATTICE, begin, deploy, event, found, good, json, jwks, near, queued, rows, same, secrets, send, signIn } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const [EMERGENCY_LEAD, STANDARD_LEAD, ROTATE, RETIRE] = [1_200, 604_800, 7_776_000, 87_600];
const { row, end } = rows();
const cron = "17 * * * *";
const now = Math.floor(Date.now() / 1000);
const plant = async (how) => good("the plant", await send("/gate/events", { method: "POST", body: JSON.stringify(how) }));
const provider = async () => [await send("/.well-known/openid-configuration"), await send("/jwks.json")].map((answer) => answer.status);
const kids = async () => (await jwks()).map((key) => key.kid).sort();
const logged = (log, text) => log.split("\n").filter((line) => line === text).length;
const refusal = (at) => `IDENT_CLIENTS: client ${at}, counted from 0, is refused and the others are served: no key of its algorithm signs yet`;

const fresh = await deploy(out, "fresh");
const ringless = await provider();
await begin();
for (let i = 0; i < 150 && (await send("/jwks.json")).status !== 200; i += 1) await new Promise((resolve) => setTimeout(resolve, 100));
const [founded, own] = [await provider(), await kids()];
const hourly = await event(cron, now);
row(
  "a_setup_makes_the_keys_before_any_event",
  same([ringless, founded, hourly], [[503, 503], [200, 200], "ok"]) && own.length === 5 && same(await kids(), own),
  JSON.stringify([ringless, founded, own, hourly]),
);
await fresh.stop();

const raced = await deploy(out, "raced");
const none = await provider();
await plant({ together: 2 });
const outcomes = (await Promise.all([event(cron, now), event(cron, now)])).sort();
const [served, ring] = [await provider(), await kids()];
const again = await event(cron, now);
const conflicts = logged(raced.log(), "the key schedule failed: Conflict");
row(
  "two_events_at_once_leave_one_ring",
  same([none, served], [[503, 503], [200, 200]]) && same(outcomes, ["exception", "ok"]) && conflicts === 1 && ring.length === 5 && new Set(ring).size === 5 && again === "ok" && same(await kids(), ring),
  JSON.stringify([none, served, outcomes, conflicts, ring, again]),
);
await found();
const early = await signIn().then(
  () => "signed",
  (error) => error.message,
);
const waiting = [0, 1].map((at) => logged(raced.log(), refusal(at)));
row("an_app_is_refused_until_a_key_signs_for_it", early.startsWith("/authorize answered 400: ") && same(waiting, [1, 1]), JSON.stringify([early, waiting]));
await raced.stop();

const site = await deploy(out, "cron");
const began = now - 60 - RETIRE - ROTATE - EMERGENCY_LEAD;
const failures = [];
for (const [how, text] of [
  [{ env: { PROVIDER: null } }, "the key schedule failed: Ring(Store)"],
  [{ env: { IDENT_KEK_1: null } }, "no scheduled run starts: the secrets are refused: Missing"],
  [{ env: { IDENT_KEK_1: "short" } }, "no scheduled run starts: the secrets are refused: Malformed"],
  [{ panic: true }, "panic: planted"],
]) {
  await plant(how);
  const outcome = await event(cron, began);
  failures.push([outcome, logged(site.log(), text), await provider()]);
}
await plant({});
const leaked = Object.values(secrets).filter((secret) => site.log().includes(secret)).length;
row("a_failed_run_is_logged_and_fails_the_event", same(failures, Array(4).fill(["exception", 1, [503, 503]])) && leaked === 0, `${JSON.stringify(failures)} leaked=${leaked}`);

const regions = [];
for (const region of [{ IDENT_NEAR: "ENAM" }, { IDENT_NEAR: 7 }]) {
  await plant({ env: region });
  const before = (await near()).length;
  regions.push([await event(cron, began), (await near()).length - before]);
}
await plant({});
row("a_refused_region_makes_no_object", same(regions, Array(2).fill(["exception", 0])), JSON.stringify(regions));

const others = [await event("0 * * * *", began), await event("41 7 * * *", began), await event("* * * * *", began)];
const unknown = ["0 * * * *", "41 7 * * *"].map((text) => logged(site.log(), `nothing runs for the cron expression "${text}"`));
const idle = await provider();
const started = await event(cron, began);
const [open, first] = [await provider(), await kids()];
await found();
const signed = await signIn();
row(
  "a_new_deployment_makes_its_own_keys",
  same([idle, started, open], [[503, 503], "ok", [200, 200]]) && first.length === 5 && signed.good && first.includes(signed.kid),
  JSON.stringify([idle, started, open, first, signed]),
);

await plant({ env: { IDENT_ISSUER: null, IDENT_CLIENTS: "[]" } });
const due = began + EMERGENCY_LEAD + ROTATE - STANDARD_LEAD;
const retired = began + EMERGENCY_LEAD + ROTATE + RETIRE;
const seen = [];
for (const at of [began, due - 1, due, due, retired - 1, retired, retired]) seen.push([await event(cron, at), await kids()]);
const both = seen[2][1];
const next = both.filter((kid) => !first.includes(kid));
const successor = await signIn();
const debug = (list) => `[${list.join(", ")}]`;
const lattices = "(IdToken, MlDsa65)";
const classic = ["IdToken", "AccessToken"].flatMap((purpose) => ["Es256", "Rs256"].map((alg) => `(${purpose}, ${alg})`));
const lines = site
  .log()
  .split("\n")
  .filter((line) => line.startsWith("the ring "))
  .map((line) => line.replace(/Kid\("[^"]*"\)(, Kid\("[^"]*"\))*/, (list) => list.split(", ").sort().join(", ")));
const all = debug([lattices, ...classic]);
const logs = [
  `the ring has its first keys: ${all}`,
  `the ring changed: published ${all}, added [], removed []`,
  `the ring changed: published [], added [], removed ${debug(first.map((kid) => `Kid("${kid}")`))}`,
];
row(
  "scheduled_runs_the_key_plan",
  same([others, unknown], [["ok", "ok", "ok"], [1, 1]]) &&
    next.length === 5 &&
    both.length === 10 &&
    same(seen, [first, first, both, both, both, next, next].map((ring) => ["ok", ring])) &&
    successor.good &&
    next.includes(successor.kid) &&
    same(lines, logs),
  JSON.stringify([others, unknown, first, seen, successor, lines]),
);
const upkeep = async (sql) => JSON.parse(good("the upkeep", await send("/gate/upkeep/PROVIDER/provider", { method: "POST", body: JSON.stringify({ sql, ring: false }) })).body).seen;
const listed = "SELECT hex(record) FROM ident_row WHERE key = x'09'";
const lists = [];
await plant({});
for (const [torn, text] of [
  ["0109", "the list of applications did not read and was made again: 0 listed, 0 cleared"],
  ["0209", "the list of applications was not made again: a newer release wrote it"],
]) {
  await upkeep([`INSERT OR REPLACE INTO ident_row SELECT x'09', x'${torn}', last, NULL FROM ident_version`]);
  lists.push([await event(cron, retired), logged(site.log(), text), (await upkeep([listed])).flat(2)]);
}
await upkeep(["DELETE FROM ident_row WHERE key = x'09'"]);
await plant({ env: { IDENT_ISSUER: null, IDENT_CLIENTS: "[]" } });
row("the_hourly_event_makes_a_torn_list_of_applications_again", same(lists, [["ok", 1, [`0100${"00".repeat(32)}`]], ["exception", 1, ["0209"]]]), JSON.stringify(lists));
const swept = (told, ended) => `the sweep: 1 looked at, ${told} told, ${ended} ended`;
const sweeps = () => site.log().split("\n").filter((text) => text.startsWith("the sweep"));
const quiet = sweeps();
const mine = () => sweeps().slice(quiet.length);
const [last, person] = [now + 9 * 86_400, { username: "bob", email: "bob@example.org", name: "Bob", role: "member", groups: [], delivery: "copy" }];
await json("/api/v1/admin/users", JSON.stringify({ ...person, end: last }));
const seven = last - 604_800;
const hours = [];
await plant({});
for (const at of [seven - 1, seven, seven + 3_600, last + 299, last + 300, last + 300]) {
  const before = [mine().length, (await queued()).length];
  const outcome = await event(cron, at);
  hours.push([outcome, mine().slice(before[0]), (await queued()).length - before[1]]);
}
row("the_hourly_event_tells_of_a_last_day_and_finds_it_once", same([quiet, hours], [["1 left for a later one", "Failed(Reply)", "Failed(Reply)"].map((why) => `the sweep failed: ${why}`), [["ok", [], 0], ["ok", [swept(1, 0)], 1], ["ok", [], 0], ["ok", [], 0], ["ok", [swept(0, 1)], 0], ["ok", [], 0]]]), JSON.stringify([quiet, hours]));
await site.stop();

const flag = /"webcrypto_modern_algorithms"(, )?/g;
writeFileSync(join(out, "flagless.capnp"), readFileSync(join(out, "ship.capnp"), "utf8").replaceAll(flag, ""));
const reached = async () => {
  const query = new URLSearchParams({ response_type: "code", client_id: LATTICE, redirect_uri: CALLBACK, scope: "openid", state: "s", code_challenge: "A".repeat(43), code_challenge_method: "S256" });
  const answer = await send(`/authorize?${query}`);
  return [answer.status, answer.headers.has("location")];
};
const older = await deploy(out, "gains", "flagless.capnp");
const start = now - 60 - 2 * EMERGENCY_LEAD;
const made = await event(cron, start);
const [lacking, turned] = [await kids(), await reached()];
const told = logged(older.log(), refusal(1));
const partial = [`the ring has its first keys: ${debug(classic)}`, "the key schedule failed: no key was made for [(IdToken, MlDsa65, Custody(Unsupported))]"].map((text) => logged(older.log(), text));
await older.stop();
const newer = await deploy(out, "gains");
const gained = await event(cron, start + EMERGENCY_LEAD);
const grown = await kids();
const line = logged(newer.log(), `the ring changed: published [], added [${lattices}], removed []`);
await found();
const [old, lattice] = [await signIn(), await signIn(LATTICE)];
row(
  "an_older_ring_gains_a_key_and_the_app_that_waited_for_it_is_served",
  same([made, lacking.length, turned, told, partial], ["exception", 4, [400, false], 1, [1, 1]]) &&
    same([gained, grown.length, line], ["ok", 5, 1]) &&
    lacking.every((kid) => grown.includes(kid)) &&
    old.good &&
    lacking.includes(old.kid) &&
    lattice.good &&
    lattice.alg === "ML-DSA-65",
  JSON.stringify([made, lacking, turned, told, partial, gained, grown, line, old, lattice]),
);
await newer.stop();
end();
