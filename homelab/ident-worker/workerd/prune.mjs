import { deploy, drive, good, rows, same, send } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const DAY = 86_400_000;
const { row, end } = rows();

const post = async (path, body) => good(path, await send(path, { method: "POST", body })).body;
let now;
const clock = async (at) => {
  now = at;
  await post("/gate/clock", String(at));
};
const secs = () => Math.floor(now / 1000);
const at = async (object, sql = [], ring = false) => JSON.parse(await post(`/gate/upkeep/${object}`, JSON.stringify({ sql, ring })));
const settled = async (object, before) => {
  for (let i = 0; i < 300; i += 1) {
    const seen = await at(object);
    if (seen.ended + seen.failed > before) return seen;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`no alarm of ${object} ended`);
};
const ring = async (object) => {
  const { ended, failed } = await at(object, [], true);
  return settled(object, ended + failed);
};
const write = async (object, key, expiry, record) => {
  const made = await drive.frame(object, key, secs(), expiry, record);
  return { ...made, said: await drive.apply(object, made) };
};
const [ROWS, IDS] = ["SELECT count(*) FROM ident_row", "SELECT count(*) FROM ident_applied"];
const TABLES = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB '_cf_*' ORDER BY name";
const held = async (object) => (await at(object, [ROWS, IDS])).seen.flat(2);
const LEFT = "SELECT expiry FROM ident_row ORDER BY expiry";
const PASSKEYS = "PASSKEYS/passkeys";

let site = await deploy(out, "prune");
const start = Date.now() + 3_600_000;
await clock(start);
const one = await write("passkeys", 1, "never", "one");
const set = await at(PASSKEYS);
await clock(start + 5_000);
const two = await write("passkeys", 2, "never", "two");
const kept = await at(PASSKEYS);
await write("4", 1, "never", "four");
const update = await drive.frame("4", 1, secs(), "never", "five");
const late = await drive.frame("5", 1, secs(), "9007199254740992", "late");
const refused = [await drive.apply("5", update), await drive.apply("5", late), await drive.row("5", 1, secs())];
const empty = await at(late.at, [TABLES]);
row(
  "an_apply_that_holds_sets_the_alarm_a_day_ahead",
  same([one.said, two.said], [`applied ${one.id}`, `applied ${two.id}`]) &&
    same([set.alarm, kept.alarm], [start + DAY, start + DAY]) &&
    refused[0].startsWith("conflict ") &&
    same(refused.slice(1), ["Store", "none"]) &&
    same([empty.alarm, empty.seen], [null, [[]]]),
  JSON.stringify([start, one, two, set, kept, refused, empty]),
);

await clock(start + DAY - 1);
const before = await ring(PASSKEYS);
const replayed = await drive.apply("passkeys", one);
const inside = await held(PASSKEYS);
await clock(start + DAY);
const after = await ring(PASSKEYS);
const outside = await held(PASSKEYS);
const again = [await drive.apply("passkeys", one), await drive.apply("passkeys", two)];
const stand = [await drive.row("passkeys", 1, secs()), await drive.row("passkeys", 2, secs())];
row(
  "an_applied_id_is_kept_for_the_window_and_no_longer",
  same([before.alarm, after.alarm], [start + 2 * DAY - 1, start + 2 * DAY]) &&
    same([replayed, inside, outside], [`applied ${one.id}`, [2, 2], [2, 1]]) &&
    same(again, [`conflict Present ${one.key}`, `applied ${two.id}`]) &&
    same(stand, ["1 one", "2 two"]),
  JSON.stringify([before, after, replayed, inside, outside, again, stand]),
);

const expiring = [];
for (const [object, keys, others] of [["passkeys", [10, 11, 12], 2], ["1", [1, 2, 3], 0]]) {
  const end = secs() + 10;
  const made = [await write(object, keys[0], end, "gone"), await write(object, keys[1], end + 1, "live"), await write(object, keys[2], "never", "kept")];
  const nulls = Array(others + 1).fill([null]);
  await clock(end * 1000 - 1);
  await ring(made[0].at);
  const early = (await at(made[0].at, [LEFT])).seen[0];
  const read = await Promise.all(keys.map((key) => drive.row(object, key, secs())));
  await clock(end * 1000);
  await ring(made[0].at);
  const late = (await at(made[0].at, [LEFT])).seen[0];
  const still = await Promise.all(keys.map((key) => drive.row(object, key, secs())));
  const good = same(early, [...nulls, [end], [end + 1]]) && same(late, [...nulls, [end + 1]]) && same(still, ["none", ...read.slice(1)]) && same(read.map((text) => text.split(" ")[1]), ["gone", "live", "kept"]);
  expiring.push([good, early, late, read, still]);
}
row("expired_rows_are_deleted_and_live_ones_kept", expiring.every(([good]) => good), JSON.stringify(expiring));

const many = await write("directory", 1, "never", "kept");
const count = (most) => `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ${most})`;
await at(many.at, [
  `${count(1_500)} INSERT INTO ident_row (key, record, version, expiry) SELECT CAST('gate' || i AS BLOB), x'00', 1, 1 FROM n`,
  `${count(2_300)} INSERT INTO ident_applied (id, keys, written) SELECT CAST('gate' || i AS BLOB), x'00', 1 FROM n`,
]);
const steps = [];
for (let i = 0; i < 3; i += 1) {
  const { alarm } = await ring(many.at);
  steps.push([...(await held(many.at)), alarm - now]);
}
row("an_alarm_deletes_one_step_and_runs_again", same(steps, [[501, 1_301, 0], [1, 301, 0], [1, 1, DAY]]), JSON.stringify(steps));

const gone = await write("2", 1, secs() + 5, "a-record-no-log-holds");
const stays = await write("2", 2, "never", "another-record-no-log-holds");
await clock(now + DAY);
await at(gone.at, ["CREATE TRIGGER gate_stop BEFORE DELETE ON ident_applied BEGIN SELECT RAISE(ABORT, 'planted'); END"]);
const failed = await ring(gone.at);
const whole = await held(gone.at);
await at(gone.at, ["DROP TRIGGER gate_stop"]);
let ended = failed;
while (ended.ended === 0) ended = await settled(gone.at, ended.ended + ended.failed);
const finished = await held(gone.at);
const log = site.log();
const told = [gone, stays].flatMap(({ id, key }) => [id, key]).concat("record-no-log-holds", gone.at.split("/")[1]);
row(
  "an_alarm_that_fails_changes_nothing_and_is_run_again",
  failed.failed === 1 && failed.ended === 0 && same([whole, finished], [[2, 2], [1, 0]]) && log.includes("the alarm failed: Storage(") && !told.some((text) => log.includes(text)),
  JSON.stringify([failed, whole, ended, finished]),
);

const unwritten = await ring(late.at);
const none = (await at(late.at, [TABLES])).seen;
const more = await write("2", 1, "never", "more");
const woken = await at(gone.at);
row(
  "an_object_with_nothing_to_delete_has_no_alarm",
  same([ended.alarm, unwritten.alarm, unwritten.ended, none], [null, null, 1, [[]]]) && more.said === `applied ${more.id}` && woken.alarm === now + DAY && same(await drive.row("2", 1, secs()), "3 more"),
  JSON.stringify([ended, unwritten, none, more, woken]),
);

const [torn, winners] = [[], new Set()];
for (let round = 0; round < 12; round += 1) {
  const end = secs() + 10;
  const news = await Promise.all(Array.from({ length: 6 }, (_, i) => drive.frame("6", 1, end - 1, "never", `new-${i}`)));
  const seed = await write("6", 1, end, "seed");
  const [version] = (await drive.row("6", 1, end - 1)).split(" ");
  const changes = await Promise.all(Array.from({ length: 6 }, (_, i) => drive.frame("6", 1, end - 1, "never", `change-${i}`)));
  await clock(now + DAY + 10_000);
  const racers = changes.flatMap((change, i) => [change, news[i]]);
  const rung = ring(seed.at);
  const late = (i) => new Promise((resolve) => setTimeout(resolve, i + 2 * round));
  const answers = await Promise.all(racers.map((racer, i) => late(i).then(() => drive.apply("6", racer))));
  await rung;
  const won = answers.findIndex((answer) => answer.startsWith("applied"));
  const lost = ["Missing", "Changed", "Present"].map((why) => `conflict ${why} ${seed.key}`);
  const whole = answers.every((answer, i) => (i === won ? answer === `applied ${racers[i].id}` : lost.includes(answer)));
  const { seen, alarm } = await at(seed.at, [ROWS, IDS]);
  const left = await drive.row("6", 1, end - 1);
  const record = won % 2 === 0 ? `change-${won / 2}` : `new-${(won - 1) / 2}`;
  const due = won < 0 ? ["none", [0, 0], null] : [`${Number(version) + 1} ${record}`, [1, 1], now + DAY];
  if (!whole || !same([left, seen.flat(2), alarm], due)) torn.push([round, answers, left, seen, alarm, now]);
  winners.add(won < 0 ? "none" : record.split("-")[0]);
  if (won >= 0) await drive.apply("6", await drive.frame("6", 1, secs(), "never", "delete"));
}
row("an_alarm_among_effects_deletes_the_expired_row_or_finds_it_changed", torn.length === 0, JSON.stringify([torn, [...winners]]));

const slow = await write("7", 1, secs() + 10, "gone");
const behind = secs() + 9;
const seenThen = await drive.row("7", 1, behind);
const change = await drive.frame("7", 1, behind, "never", "change");
await clock(now + 10_000);
await ring(slow.at);
const gone7 = [await drive.row("7", 1, behind), await drive.apply("7", change)];
row("a_caller_behind_the_objects_clock_finds_an_expired_row_gone", same([seenThen, ...gone7], ["1 gone", "none", `conflict Missing ${slow.key}`]), JSON.stringify([seenThen, gone7]));

// Written by hand: a key, its record, and the keys of an effect, each after its length in 8 big-endian bytes.
const PINNED = [
  ["3", 1, "01FF333F9FDA91D09CA6DB37DA20B7B707"],
  ["passkeys", 3, `0D00${"03".repeat(32)}`],
  ["directory", 2, "1100000002"],
  ["provider", 1, "011200000001"],
];
const stored = [];
for (const [object, key, bytes] of PINNED) {
  const made = await write(object, key, "never", "pinned");
  const id = Buffer.from(made.id, "base64url").toString("hex");
  const { seen } = await at(made.at, ["SELECT hex(key), hex(record) FROM ident_row WHERE record = x'70696e6e6564'", `SELECT hex(keys) FROM ident_applied WHERE id = x'${id}'`]);
  const length = (bytes.length / 2).toString(16).toUpperCase().padStart(16, "0");
  stored.push([same(seen, [[[bytes, "70696E6E6564"]], [[length + bytes]]]), object, seen]);
}
row("a_key_a_record_and_the_applied_keys_are_stored_as_these_bytes", stored.every(([good]) => good), JSON.stringify(stored));
await site.stop();

end();
