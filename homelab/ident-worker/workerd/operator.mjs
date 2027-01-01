// Node seals a command and opens an answer as ident-host's `src/operator.rs` and `src/sealed.rs` lay them out.
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, hkdfSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { b64u, deliver, deploy, event, found, fresh, good, jwks, post, queued, rows, same, secrets, send, sha256, signIn, signed } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const files = join(process.env.TEST_SRCDIR, "_main");
const { unsealed } = await import(join(files, "homelab/ident-host/tests/backup.mjs"));
const { row, end } = rows();
const secs = () => Math.floor(Date.now() / 1000);
const keks = { 1: secrets.IDENT_KEK_1, 2: fresh() };
const question = fresh();
const key = (kek) => kek === question ? Buffer.from(kek, "base64url") : Buffer.from(hkdfSync("sha256", Buffer.from(kek, "base64url"), Buffer.alloc(0), "operator/v1/seal", 32));

/** X-Wing's recipient has the ML-KEM-768 key before the X25519 one. */
const identity = (seed) => {
  const bits = [...seed].map((byte) => byte.toString(2).padStart(8, "0")).join("").padEnd(260, "0");
  const text = bits.match(/.{5}/g).map((five) => "qpzry9x8gf2tvdw0s3jn54khce6mua7l"[parseInt(five, 2)]).join("");
  const expanded = createHash("shake256", { outputLength: 96 }).update(seed).digest();
  const half = (prefix, bytes, length) => createPublicKey(createPrivateKey({ key: Buffer.concat([Buffer.from(prefix, "hex"), bytes]), format: "der", type: "pkcs8" })).export({ format: "der", type: "spki" }).subarray(-length);
  const recipient = Buffer.concat([half("3054020100300b060960864801650304040204428040", expanded.subarray(0, 64), 1184), half("302e020100300506032b656e04220420", expanded.subarray(64), 32)]);
  return { text: `AGE-SECRET-KEY-PQ-1${text}qqqqqq`.toUpperCase(), recipient };
};
const command = (order, { version = 1, kek = keks[version], at = secs() } = {}) => {
  const [id, nonce, bound, own] = [randomBytes(16), randomBytes(12), Buffer.alloc(12), identity(randomBytes(32))];
  bound.writeUInt32BE(version);
  bound.writeBigUInt64BE(BigInt(at), 4);
  const cipher = createCipheriv("aes-256-gcm", key(kek), nonce).setAAD(Buffer.concat([Buffer.from("operator/v1/command"), bound]));
  const plain = JSON.stringify({ id: b64u(id), to: b64u(own.recipient), order });
  const text = b64u(Buffer.concat([bound, nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]));
  const read = (message) => {
    if (!message.subarray(0, 16).equals(id)) return "of another command";
    const inner = unsealed(message.subarray(16), own.text);
    const [head, tag] = [inner.subarray(0, 12), inner.subarray(-16)];
    const opened = createDecipheriv("aes-256-gcm", key(kek), inner.subarray(12, 24)).setAAD(Buffer.concat([Buffer.from("operator/v1/answer"), id, head])).setAuthTag(tag);
    return JSON.parse(Buffer.concat([opened.update(inner.subarray(24, -16)), opened.final()]));
  };
  return { text, read };
};
const give = (text, id = "one") => deliver([{ id, attempts: 1, text }], "operator-commands");
const taken = (id = "one") => ({ outcome: "ok", whole: false, acked: [id], again: [] });
let seen = 0;
const answers = async () => {
  const all = await queued();
  const more = all.slice(seen);
  seen = all.length;
  return more.map(({ format, body }) => (format === "text" ? Buffer.from(Buffer.from(body, "base64url").toString(), "base64url") : Buffer.from(format)));
};
const ask = async (order, how) => {
  const { text, read } = command(order, how);
  const told = await give(text);
  const got = await answers();
  if (!same(told, taken()) || got.length !== 1) throw new Error(`${JSON.stringify(order).slice(0, 9)}: ${JSON.stringify(told)}, ${got.length} answers`);
  return read(got[0]);
};
const planted = (changes) => send("/gate/events", { method: "POST", body: JSON.stringify(changes) }).then((answer) => good("the events", answer));

const site = await deploy(out, "operator");
await event("17 * * * *", secs() - 3_600);
await found();
const first = await signIn();
await answers();

const { queues } = JSON.parse(readFileSync(join(out, "wrangler.json"), "utf8"));
row(
  "no_binding_sends_a_command",
  !queues.producers.some(({ queue }) => queue === "operator-commands") && queues.producers.some(({ binding, queue }) => binding === "OPERATOR_ANSWERS" && queue === "operator-answers") && same(queues.consumers.filter(({ queue }) => queue.startsWith("operator")).map((one) => [one.queue, one.max_batch_size, one.max_concurrency]), [["operator-commands", 1, 1]]),
  JSON.stringify(queues),
);

const lost = command({ link: { username: "ada" } });
const told = [await give(lost.text)];
const [reply, ...more] = await answers();
if (!reply) throw new Error(`no answer: ${JSON.stringify(told)} ${site.log().slice(-600)}`);
const { link } = lost.read(reply);
told.push(await give(lost.text, "again"));
const twice = await answers();
row("a_command_is_answered_once_and_its_second_delivery_changes_nothing", same(told, [taken(), taken("again")]) && more.length === 0 && twice.length === 0 && /^\/link#[\w-]{22}\.[\w-]{43}$/.test(link), JSON.stringify([told, more.length, twice.length, link.replace(/\w/g, "x")]));
const redeemed = await post("/api/v1/links/redeem", JSON.stringify({ token: link.split("#")[1] }));
row("the_link_opens_an_enrolment", redeemed.status === 200, `${redeemed.status} ${redeemed.body}`);
row("a_name_of_nobody_is_told", same(await ask({ link: { username: "nobody" } }), "missing"));

const refused = [];
for (const text of [command("keys", { kek: fresh() }).text, "no command", "", b64u(Buffer.concat([Buffer.from([0, 0, 0, 1]), randomBytes(200)]))]) refused.push(await give(text));
const newer = await give(command("keys", { version: 2 }).text);
await planted({ env: { IDENT_RESTORE: b64u(randomBytes(16)) } });
const waiting = await give(command("keys").text);
await planted({});
const put = { ...taken(), acked: [], again: ["one"] };
row("a_command_of_nobody_is_dropped_and_one_that_cannot_run_yet_is_kept", refused.every((one) => same(one, taken())) && same([newer, waiting], [put, put]) && (await answers()).length === 0, JSON.stringify([refused, newer, waiting]));
const old = await ask("keys", { at: secs() - 700 });
row("a_command_that_comes_late_is_told_the_time", Math.abs(old.untimely - secs()) < 30, JSON.stringify(old));

const administrator = () => ask("administrator", { version: 0, kek: question });
const unasked = [await give(command("administrator", { version: 0, kek: question }).text), (await answers()).length];
await planted({ always: { QUESTION_KEY: question } });
const is = await administrator();
const other = await ask({ link: { username: "ada" } }, { version: 0, kek: question });
await planted({ always: {} });
row("the_key_of_a_deploy_asks_for_an_administrator_and_nothing_else", same([unasked, is, other], [[taken(), 0], { administrator: true }, "forbidden"]), JSON.stringify([unasked, is, other]));

const [{ recipient }] = JSON.parse(readFileSync(join(files, "vectors/cctv-age/hybrid.json"), "utf8")).cases;
const without = await ask("backup");
await planted({ env: { IDENT_EXPORT_TO: recipient } });
const { backup } = await ask("backup");
await planted({});
const { objects } = JSON.parse(good("the bucket", await send("/gate/bucket")).body);
const [stored, note] = [objects[backup.name] ?? "", objects["latest.json"] ?? ""].map((text) => Buffer.from(text, "base64"));
row(
  "a_backup_is_made_when_it_is_asked_for",
  typeof without.no_backup === "string" && /^nightly\/\d{4}-\d\d-\d\d-\d{6}\.age$/.test(backup.name) && stored.length === backup.bytes && sha256(stored).toString("hex") === backup.sha256 && same(JSON.parse(note), backup),
  JSON.stringify([without, backup, Object.keys(objects)]),
);

const before = await jwks();
await planted({ always: { IDENT_KEK_2: keks[2] } });
const { rewrapped } = await ask({ rewrap: { page: 0 } }, { version: 2 });
const again = await ask({ rewrap: { page: 0 } }, { version: 2 });
await planted({ always: { IDENT_KEK_2: keks[2], IDENT_KEK_1: null } });
const alone = await signIn();
const kids = (keys) => keys.map(({ kid }) => kid);
row(
  "every_key_goes_under_the_new_one_and_signs_without_the_old",
  rewrapped.kek === 2 && rewrapped.older_kek === 1 && rewrapped.keys.moved === before.length && rewrapped.next === null && again.rewrapped.keys.moved === 0 && again.rewrapped.kek_clear_at === rewrapped.kek_clear_at && alone.good && alone.claims.sub === first.claims.sub && same(kids(await jwks()), kids(before)),
  JSON.stringify([rewrapped, again, alone.good]),
);

const kid = alone.kid;
const { keys: left } = await ask({ replace: { kids: [kid], leaked: true } }, { version: 2 });
const after = await jwks();
row(
  "a_leaked_key_is_out_of_the_set_at_once",
  !kids(after).includes(kid) && after.length === before.length && same(kids(after), left.map((one) => one.kid)) && !signed(alone.token(), after).ok && left.at(-1).signs_from > secs() + 1_100,
  JSON.stringify([kid, left]),
);

const log = site.log();
const token = link.split("#")[1];
row("the_log_names_no_link_no_name_and_no_key", ![token, "ada", "nobody", lost.text, keks[2]].some((text) => log.includes(text)) && log.includes("a command of the operator was answered"), "something is in the log");
await site.stop();
end();
