import { createDecipheriv, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CLIENT, HAND, LATTICE, ORIGIN, browse, cookies, deliver, deploy, event, found, fresh as drawn, good, json, jwks, post, queued, rows, same, secrets, send, signIn, signed, stay, variables } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const files = join(process.env.TEST_SRCDIR, "_main");
const { unsealed } = await import(join(files, "homelab/ident-host/tests/backup.mjs"));
const [{ identity, recipient }] = JSON.parse(readFileSync(join(files, "vectors/cctv-age/hybrid.json"), "utf8")).cases;
const { row, end } = rows();
const [KEYS, NIGHTLY, MINUTE, LEASE] = ["17 * * * *", "41 7,8,9 * * *", "* * * * *", 300];
const list = JSON.parse(variables.IDENT_CLIENTS);
Object.assign(
  list.clients.find(({ client_id }) => client_id === CLIENT),
  { backchannel_logout_uri: "https://wiki.example.org/204/out" },
);
variables.IDENT_CLIENTS = JSON.stringify(list);
const always = { IDENT_EXPORT_TO: recipient, IDENT_BREACH_RANGE_URL: "https://ranges.example.org/ok/" };
const plant = async (how) => good("the plant", await send("/gate/events", { method: "POST", body: JSON.stringify(how) }));
const bucket = async () => JSON.parse(good("the bucket", await send("/gate/bucket")).body).objects;
const put = async (objects) => good("the bucket", await send("/gate/bucket", { method: "POST", body: JSON.stringify(objects) }));

let now = Math.floor(Date.now() / 1000);
const code = async (key) => {
  now += 30;
  good("the clock", await send("/gate/clock", { method: "POST", body: String(now * 1000) }));
  const bits = [...key].map((letter) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(letter).toString(2).padStart(5, "0")).join("");
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(now / 30)));
  const mac = createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)))).update(step).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
};
const PASSWORD = "correct horse battery staple";
const enrolled = async () => {
  const start = await json("/api/v1/enrol/pair/start", JSON.stringify({ password: PASSWORD }));
  const key = /[?&]secret=([A-Z2-7]+)/.exec(JSON.stringify(start))[1];
  await json("/api/v1/enrol/pair/finish", JSON.stringify({ code: await code(key) }));
  return key;
};
const pair = async (key, identifier = "ada") => (await post("/api/v1/login/pair", JSON.stringify({ identifier, password: PASSWORD, code: await code(key) }))).status;
const elsewhere = async (done) => {
  const mine = [...cookies];
  cookies.clear();
  const answer = await done();
  cookies.clear();
  for (const [name, value] of mine) cookies.set(name, value);
  return answer;
};
const DIRECTORY = "DIRECTORY/directory";
const held = async (object) => {
  const at = async (sql) => JSON.parse(good(object, await send(`/gate/upkeep/${object}`, { method: "POST", body: JSON.stringify({ sql: [sql] }) })).body).seen[0];
  const [[tables]] = await at("SELECT count(*) FROM sqlite_master WHERE name = 'ident_row'");
  return tables === 0 ? [] : at("SELECT hex(key), hex(record), version, expiry FROM ident_row ORDER BY key");
};
const stored = async (id) => {
  const all = [];
  for (const object of [DIRECTORY, "PASSKEYS/passkeys", "PROVIDER/provider", `ACCOUNTS/${id}`]) all.push(await held(object));
  return all;
};

const old = await deploy(out, "old");
await plant({ always });
if ((await event(KEYS, now - 1_260)) !== "ok") throw new Error("no keys");
await found();
const before = await signIn();
good("an enrolment", await post("/api/v1/enrol", "{}"));
const key = await enrolled();
const invited = await json("/api/v1/admin/users", JSON.stringify({ username: "bob", email: "bob@example.org", name: "Bob", role: "member", groups: [], delivery: "copy" }));
const his = await elsewhere(async () => {
  await json("/api/v1/links/redeem", JSON.stringify({ token: invited.link.split("#")[1] }));
  return enrolled();
});
const bob = () => elsewhere(() => pair(his, "bob"));
const welcome = await bob();
const kept = await stay();
const lattice = await signIn(LATTICE);
const session = [...cookies];
const ring = await jwks();
const [made] = [await event(NIGHTLY, now)];
const [name] = Object.keys(await bucket()).filter((one) => one.startsWith("nightly/"));
const sealed = Buffer.from((await bucket())[name], "base64");
const clear = unsealed(sealed, identity);
const kek = secrets.IDENT_KEK_1;
row("the_old_deployment_signs_in_and_makes_a_backup", made === "ok" && welcome === 200 && before.good && lattice.good && kept.good, JSON.stringify([made, welcome, before.good, lattice.good, kept.good]));

const given = { IDENT_RESTORE_KEY: drawn(), IDENT_RESTORE_NOTE_KEY: drawn() };
const planned = async (how = {}) => JSON.parse(good("the plan", await send("/restore", { method: "POST", body: JSON.stringify({ clear: clear.toString("base64url"), kek, key: given.IDENT_RESTORE_KEY, issuer: ORIGIN, rp: variables.IDENT_RP_ID, ...how }) }, HAND)).body);
const { id, pieces } = await planned();
const bent = Buffer.from(clear);
bent[bent.length >> 1] ^= 1;
const age = (bytes, line = identity) => {
  try {
    return unsealed(bytes, line).length;
  } catch {
    return "refused";
  }
};
const last = Buffer.from(sealed);
last[last.length - 1] ^= 1;
const refused = [
  age(sealed),
  age(sealed, `AGE-SECRET-KEY-PQ-1${identity.slice(19, -10)}QQQQQQQQQQ`),
  age(sealed.subarray(0, -1)),
  age(last),
  ...(await Promise.all([{ kek: Buffer.alloc(32, 7).toString("base64url") }, { clear: clear.subarray(0, -1).toString("base64url") }, { clear: bent.toString("base64url") }, { issuer: "https://login.example.org" }].map(planned))).map((one) => [one.refused, Object.keys(one.pieces).length]),
];
row(
  "a_wrong_key_a_cut_or_changed_file_and_another_address_are_refused",
  same(refused, [clear.length, "refused", "refused", "refused", ["Tag", 0], ["Tag", 0], ["Tag", 0], ["Address", 0]]),
  JSON.stringify(refused),
);

const ada = before.claims.sub;
await put(pieces);
await plant({ always: { ...always, ...given, IDENT_RESTORE: id } });
const full = await stored(ada);
const occupied = [await event(MINUTE, now), (await send("/login")).status];
const same_rows = same(await stored(ada), full);
await plant({ always });
occupied.push((await send("/login")).status, (await signIn()).good);
row("a_deployment_that_is_in_use_is_left_as_it_is", same(occupied, ["exception", 503, 200, true]) && same_rows && full.every((rows) => rows.length > 0), JSON.stringify([occupied, same_rows]));
await old.stop();

let fresh = await deploy(out, "new");
const mine = { ...always, ...given, IDENT_RESTORE: id };
await plant({ always: mine });
const closed = async () => {
  const statuses = [];
  for (const path of ["/login", "/jwks.json", "/.well-known/openid-configuration", "/health"]) statuses.push((await send(path)).status);
  statuses.push((await post("/api/v1/setup", JSON.stringify({ token: "A".repeat(43), username: "eve", email: "eve@example.org", name: "Eve" }))).status);
  return [...new Set(statuses)];
};
const shut = [await closed()];
const waiting = [await event(KEYS, now), await event(NIGHTLY, now)];
const messages = await deliver([{ id: "a", attempts: 1, body: "AAAA" }]);
const empty = await stored(ada);
row(
  "a_deployment_that_waits_for_its_restore_serves_nobody_and_makes_no_key",
  same(shut, [[503]]) && same(waiting, ["exception", "exception"]) && same([messages.acked, messages.again], [[], ["a"]]) && same(empty.map((rows) => rows.map(([key]) => key)), [[], [], ["0C"], []]),
  JSON.stringify([shut, waiting, messages, empty]),
);
await put(pieces);
await plant({ always: mine, slow: 1_000 });
const cut = event(MINUTE, now).catch(() => "ended");
// the directory is stored first, and the applications are told last
for (let i = 0; i < 400 && (await held(DIRECTORY)).length === 0; i += 1) await new Promise((resolve) => setTimeout(resolve, 50));
process.kill(fresh.pid, "SIGKILL");
await fresh.stop();
await cut;
fresh = await deploy(out, "new");
await put(pieces);
await plant({ always: mine });
const middle = (await stored(ada)).map((rows) => rows.length > 0);
const [busy, still] = [await event(MINUTE, now), await closed()];
now += LEASE;
good("the clock", await send("/gate/clock", { method: "POST", body: String(now * 1000) }));
const done = await event(MINUTE, now);
const served = (await send("/login")).status;
row(
  "a_restore_that_was_cut_off_goes_on_and_serves_nobody_before_its_end",
  middle.includes(true) && same([busy, still, done, served], ["ok", [503], "ok", 200]) && same(Object.keys(await bucket()), [`restore/${id}/state`]),
  JSON.stringify([middle, busy, still, done, served, Object.keys(await bucket())]),
);

const noted = async (key) => {
  const name = `restore/${id}/state`;
  const note = Buffer.from((await bucket())[name], "base64");
  const opener = createDecipheriv("aes-256-gcm", Buffer.from(key, "base64url"), note.subarray(12, 24));
  opener.setAAD(Buffer.concat([Buffer.from(`restore/1\n${name}`), note.subarray(0, 12)]));
  opener.setAuthTag(note.subarray(-16));
  try {
    return Buffer.concat([opener.update(note.subarray(24, -16)), opener.final()])[0];
  } catch {
    return "shut";
  }
};
const later = drawn();
const notes = [await noted(given.IDENT_RESTORE_NOTE_KEY), await noted(later)];
await plant({ always: { ...mine, IDENT_RESTORE_KEY: null, IDENT_RESTORE_NOTE_KEY: later } });
notes.push(await event(MINUTE, now), await noted(later));
row("a_restore_that_is_over_says_so_again_under_a_new_key", same(notes, [1, "shut", "ok", 1]), JSON.stringify(notes));

const mind = async () => (await browse("/api/v1/account")).status;
const dead = [await mind()];
cookies.clear();
dead.push(await mind());
const after = await signIn();
dead.push(await mind());
const keys = await jwks();
row(
  "the_passkey_signs_in_and_an_old_id_token_verifies_under_the_same_keys",
  same(dead, [403, 403, 200]) && after.good && after.claims.sub === before.claims.sub && same(keys, ring) && signed(before.token(), keys).ok && signed(lattice.token(), keys).ok,
  JSON.stringify([dead, after.good, keys.length, ring.length]),
);
cookies.clear();
const password = await pair(key);
row("the_password_and_the_code_sign_in", password === 200, String(password));
const page = async (path = "/api/v1/admin/users") => JSON.parse(good(path, await browse(path)).body);
const people = (users) => users.users?.map((one) => [one.username, one.held ?? false]) ?? users;
const listing = await page();
const shown = people(listing);
const unopened = listing.users.find((one) => one.held)?.id;
const refusal = await bob();
const opened = await post(`/api/v1/admin/users/${unopened}/open`, "{}");
const free = people(await page());
const back = await bob();
row("who_was_not_chosen_is_held_until_an_administrator_opens_them", same([shown, refusal, opened.status, free, back], [[["ada", false], ["bob", true]], 400, 204, [["ada", false], ["bob", false]], 200]), JSON.stringify([shown, refusal, opened.status, opened.body, free, back]));
const told = (await queued()).length;
const events = [await event(MINUTE, now + 60), await event(KEYS, now + 60)];
row("the_applications_are_told_and_the_hourly_work_goes_on", told > 0 && same(events, ["ok", "ok"]), JSON.stringify([told, events]));
const log = fresh.log();
const leaked = [kek, ...Object.values(given), later, PASSWORD, "bob@example.org", "ada@example.org", ...session.map(([, value]) => value)].filter((text) => log.includes(text));
row("the_log_of_a_restore_names_nobody", leaked.length === 0 && /the restore: Done/.test(log), JSON.stringify([leaked.length, log.split("\n").filter((line) => line.includes("restore"))]));
end();
