import { createHmac, hkdfSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CALLBACK, browse, deploy, event, found, good, json, rows, same, secrets, send, sha256, signIn } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const files = join(process.env.TEST_SRCDIR, "_main");
const { open } = await import(join(files, "homelab/ident-host/tests/backup.mjs"));
const [{ identity, recipient }] = JSON.parse(readFileSync(join(files, "vectors/cctv-age/hybrid.json"), "utf8")).cases;
const { row, end } = rows();
const [keys, nightly, day] = ["17 * * * *", "41 7,8,9 * * *", 86_400];
const now = Math.floor(Date.now() / 1000);
const plant = async (how = {}) => good("the plant", await send("/gate/events", { method: "POST", body: JSON.stringify({ env: { IDENT_EXPORT_TO: recipient }, ...how }) }));
const bucket = async () => JSON.parse(good("the bucket", await send("/gate/bucket")).body);
const named = (at) => `nightly/${new Date(at * 1000).toISOString().slice(0, 10)}.age`;
const last = async (env = { IDENT_EXPORT_TO: recipient }) => {
  const answer = await browse("/api/v1/admin/backup", { headers: { "x-gate-env": JSON.stringify(env) } });
  return [answer.status, answer.status === 200 ? JSON.parse(answer.body) : null];
};

const told = async (env = { IDENT_EXPORT_TO: recipient }) => {
  const { status, body } = await send("/health/backup", { headers: { "x-gate-env": JSON.stringify(env) } });
  return [status, body];
};

const site = await deploy(out, "backups");
const lines = (start) => site.log().split("\n").filter((line) => line.startsWith(start));
await event(keys, now - 1_260);
await found();
await signIn();
await json("/api/v1/admin/users", JSON.stringify({ username: "bob", email: "bob@example.org", name: "Bob", role: "member", groups: [], delivery: "copy" }));

const off = [];
for (const env of [{}, { IDENT_EXPORT_TO: recipient, BACKUPS: null }]) {
  await plant({ env });
  off.push([await event(nightly, now - day), (await last(env))[1], await told(env)]);
}
const none = { nightly: false, last: null, overdue: false };
row(
  "a_deployment_without_a_bucket_or_a_recipient_says_so",
  same(off, Array(2).fill(["ok", none, [404, "no backups"]])) && lines("no backup is made: the deployment has no bucket").length === 2 && same(await bucket(), { uploads: [], objects: {} }),
  JSON.stringify([off, await bucket()]),
);

const commit = "8d3ef72c0b8e4c1f9a5d6e7f80912a3b4c5d6e7f";
await plant({ env: { IDENT_EXPORT_TO: recipient, IDENT_COMMIT: commit } });
const before = [await last(), await told()];
const outcome = await event(nightly, now);
const held = await bucket();
const file = Buffer.from(held.objects[named(now)] ?? "", "base64");
const backup = open(file, identity, { 1: Buffer.from(secrets.IDENT_KEK_1, "base64url") });
const note = JSON.parse(Buffer.from(held.objects["latest.json"], "base64"));
const of = (name) => backup.objects.find((object) => object.name === name).rows.map(({ key }) => key);
const noted = createHmac("sha256", Buffer.from(hkdfSync("sha256", Buffer.from(secrets.IDENT_KEK_1, "base64url"), "", "backup/v1/mac", 32)));
const mac = noted.update("latest/1\n").update(JSON.stringify({ ...note, mac: "" })).digest("base64url");
const people = backup.objects.filter(({ name }) => name.length === 32);
// the tags of what a backup leaves out: sessions, enrolments, links, the gate of mails, browsers
const left = backup.objects.flatMap(({ name, rows }) => (name === "provider" ? [] : rows)).filter(({ key }) => ["02", "03", "04", "05", "0a", "15", "17"].includes(key.slice(0, 2)));
const all = Buffer.concat(backup.objects.flatMap(({ rows }) => rows.map(({ record }) => Buffer.from(record, "hex"))));
const clear = ["bob@example.org", CALLBACK].map((text) => [all.includes(text), file.includes(text)]);
const count = backup.objects.reduce((sum, { rows }) => sum + rows.length, 0);
row(
  "a_night_puts_one_sealed_backup_in_the_bucket",
  outcome === "ok" &&
    same(Object.keys(held.objects).sort(), ["latest.json", named(now)]) &&
    same(held.uploads, [{ name: named(now), ended: "complete" }]) &&
    same([backup.commit, backup.address, backup.rp, backup.time, backup.keks, backup.peppers], [commit, "https://id.example.org", "example.org", now, [1], [1]]) &&
    people.length === 2 &&
    people.every(({ rows }) => rows.length > 0) &&
    left.length === 0 &&
    // the head and the five keys of the ring, the list of clients, and two clients
    [["0300", 1], ["0301", 5], ["04", 1], ["0201", 2]].every(([tag, many]) => of("provider").filter((key) => key.startsWith(tag)).length === many) &&
    of("passkeys").length === 1 &&
    same(clear, [[true, false], [true, false]]) &&
    same(note, { address: backup.address, recipient, name: named(now), time: now, bytes: file.length, sha256: sha256(file).toString("hex"), kek: 1, mac }) &&
    same(lines("a backup was made"), [`a backup was made: 2 accounts, ${count} rows, ${file.length} bytes`]),
  JSON.stringify([outcome, held.uploads, Object.keys(held.objects), backup.keks, people.map(({ rows }) => rows.length), left, of("provider"), clear, note, lines("a backup")]),
);
const after = [await last(), await told()];
row("an_administrator_sees_when_it_was_made_and_a_monitor_whether_it_is_overdue", same([before, after], [[[200, { nightly: true, last: null, overdue: true }], [503, "overdue"]], [[200, { nightly: true, last: now, overdue: false }], [200, "made"]]]), JSON.stringify([before, after]));

const tries = [];
const [tomorrow, waits] = [now + day, { get: 0, createMultipartUpload: 0, uploadPart: 1, complete: 1 }];
for (const call of Object.keys(waits)) {
  await plant({ bucket: call });
  tries.push(await event(nightly, tomorrow));
}
await plant({ env: { IDENT_EXPORT_TO: recipient, ACCOUNTS: null } });
tries.push(await event(nightly, tomorrow));
const unchanged = await bucket();
await plant();
tries.push(await event(nightly, tomorrow), await event(nightly, tomorrow + 3_600));
const made = await bucket();
const aborted = Array(3).fill({ name: named(tomorrow), ended: "aborted" });
row(
  "a_failed_try_leaves_nothing_and_a_later_one_makes_the_backup",
  same(tries, [...Array(5).fill("exception"), "ok", "ok"]) &&
    same(unchanged.objects, held.objects) &&
    same(made.uploads, [...held.uploads, ...aborted, { name: named(tomorrow), ended: "complete" }]) &&
    same(Object.keys(made.objects).sort(), ["latest.json", named(now), named(tomorrow)]) &&
    same([lines("no backup was made: Storage").length, lines("no backup was made: Account").length], [4, 1]),
  JSON.stringify([tries, made.uploads, Object.keys(made.objects), lines("no backup was made")]),
);
const late = now + 31 * day;
const month = [await event(nightly, late), Object.keys((await bucket()).objects).sort()];
const secret = Object.values(secrets).filter((text) => site.log().includes(text)).length + lines("").filter((line) => /example\.org/.test(line) && /backup/.test(line)).length;
row("after_thirty_days_a_backup_goes", same([month, secret], [["ok", ["latest.json", named(tomorrow), named(late)]], 0]), JSON.stringify([month, secret]));
await site.stop();
end();
