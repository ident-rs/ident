import { argon2Sync, createHmac, randomBytes } from "node:crypto";
import { join } from "node:path";
import { setTimeout as after } from "node:timers/promises";
import { ORIGIN, begin, browse, deploy, good, rows, same, secrets, send, peppers as given } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const { row, end } = rows();

const site = await deploy(out, "hasher");
const HASHER = "http://127.0.0.1:47005";
const bare = [];
for (const [path, init] of [["/", {}], ["/hash", { method: "POST", body: "x" }]]) {
  const { status, body } = await send(path, init, HASHER);
  bare.push([status, body]);
}
row("a_request_to_the_hasher_is_404_with_no_body", same(bare, [[404, ""], [404, ""]]), JSON.stringify(bare));

const PASSWORD = "correct horse battery staple";
const COST = { memory: 65_536, passes: 3, parallelism: 4 };
const peppers = Object.values(given).map((text) => Buffer.from(text, "base64url"));
const framed = (version, salt, password) => {
  const numbers = Buffer.alloc(16);
  [version, COST.memory, COST.passes, COST.parallelism].forEach((number, i) => numbers.writeUInt32BE(number, 4 * i));
  return Buffer.concat([Buffer.from([1]), numbers, salt, Buffer.from(password)]);
};
const hashed = async (frame) => {
  const from = performance.now();
  const answer = await fetch(`${HASHER}/gate/hash`, { method: "POST", body: frame, signal: AbortSignal.timeout(30_000) });
  return { reply: Buffer.from(await answer.arrayBuffer()).toString("hex"), memory: Number(answer.headers.get("x-gate-memory")), ms: performance.now() - from };
};
const [made, memory, direct] = [[], [], { frames: [], replies: [] }];
for (let i = 0; i < 4; i += 1) {
  const [salt, version, password] = [randomBytes(16), 1 + (i % 2), `${PASSWORD} ${i}`];
  const tag = argon2Sync("argon2id", { ...COST, message: password, nonce: salt, tagLength: 32, secret: peppers[version - 1] });
  const frame = framed(version, salt, password);
  const seen = await hashed(frame);
  memory.push(seen.memory);
  direct.frames.push(frame);
  direct.replies.push(Buffer.from(seen.reply, "hex"));
  made.push(seen.reply === `0101${tag.toString("hex")}`);
}
row("a_hash_under_each_pepper_is_nodes_own", made.every(Boolean), JSON.stringify(made));
row("a_hash_leaves_no_memory_taken", new Set(memory).size === 1 && memory[0] < 100_000_000, JSON.stringify(memory));

const NONE = "SENTINEL-in-a-refused-frame";
const odd = [];
for (const frame of [framed(3, randomBytes(16), PASSWORD), Buffer.concat([Buffer.from([9]), Buffer.from(NONE)])]) odd.push((await hashed(frame)).reply);
row("a_pepper_not_held_is_missing_and_no_frame_is_unavailable", same(odd, ["0102", "0103"]), JSON.stringify(odd));

const asked = async () => JSON.parse(good("the frames", await send("/gate/asked", {}, HASHER)).body);
const instead = async (how) => good("the hasher", await send("/gate/how", { method: "POST", body: how }, HASHER));
const answered = async (path, body, env = {}) => {
  const was = (await asked()).length;
  const changes = JSON.stringify({ IDENT_BREACH_RANGE_URL: "https://ranges.example.org/ok/", ...env });
  const headers = { origin: ORIGIN, "content-type": "application/json", "x-gate-env": changes };
  const answer = await browse(path, { method: "POST", headers, body: JSON.stringify(body) });
  await after(200);
  return { body: answer.body, seen: [answer.status, (await asked()).slice(was)] };
};
let now = Math.floor(Date.now() / 1000);
const code = async (text) => {
  now += 30;
  good("the clock", await send("/gate/clock", { method: "POST", body: String(now * 1000) }));
  const bits = [...text].map((letter) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(letter).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(now / 30)));
  const mac = createHmac("sha1", key).update(step).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
};
await begin();
const [START, LOGIN] = ["/api/v1/enrol/pair/start", "/api/v1/login/pair"];
const FRAME = 33 + PASSWORD.length;
const unbound = await answered(START, { password: PASSWORD }, { HASHER: null });
const start = await answered(START, { password: PASSWORD });
const key = /[?&]secret=([A-Z2-7]+)/.exec(start.body)?.[1] ?? "AAAAAAAA";
const finish = await answered("/api/v1/enrol/pair/finish", { code: await code(key) });
const login = async (password = PASSWORD, env) => (await answered(LOGIN, { identifier: "ada", password, code: await code(key) }, env)).seen;
const right = await login();
const wrong = await login(PASSWORD.toUpperCase());
await instead("throw");
const broken = await login();
await instead("missing");
const unheld = await login();
await instead("none");
const pair = [start.seen, finish.seen, right, wrong, broken, unheld];
row("a_login_by_the_pair_is_one_hash_through_the_hasher", same(pair, [[200, [FRAME]], [200, []], [200, [FRAME]], [400, [FRAME]], [503, [FRAME]], [400, [FRAME]]]), JSON.stringify(pair));

const without = [unbound.seen, await login(PASSWORD, { HASHER: null })];
row("without_the_binding_nothing_is_hashed", same(without, [[503, []], [503, []]]), JSON.stringify(without));

const replies = [];
for (const how of ["short", "long", "text", "silent"]) {
  await instead(how);
  replies.push([how, await login()]);
}
row("anything_but_a_whole_reply_is_no_hash", replies.every(([, seen]) => same(seen, [503, [FRAME]])), JSON.stringify(replies));

const log = site.log();
const unheldLines = log.split("\n").filter((line) => /pepper/i.test(line));
const toldOf = (text) => unheldLines.filter((line) => line.endsWith(text)).length;
row("a_pepper_not_held_is_one_line_of_each_worker", unheldLines.length === 2 && toldOf("no hash was computed: the pepper 3 is not held") === 1 && toldOf("counted: pepper-missing") === 1, JSON.stringify(unheldLines));
const crossed = JSON.parse(good("the bytes that crossed", await send("/gate/crossed", {}, HASHER)).body);
const [frames, tagged] = ["frames", "replies"].map((name) => [...direct[name], ...crossed[name].map((bytes) => Buffer.from(bytes))]);
const written = (bytes) => [...["utf8", "hex", "base64url"].map((form) => bytes.toString(form)), bytes.toString("base64").replace(/=+$/, ""), [...bytes].join(","), [...bytes].join(", ")];
const parts = [...frames.flatMap((frame) => [frame, frame.subarray(17, 33), frame.subarray(33)]), ...tagged.flatMap((reply) => [reply, reply.subarray(2)]), ...peppers];
const texts = [PASSWORD, NONE, ...Object.values(secrets), ...Object.values(given), ...parts.filter((bytes) => bytes.length >= 16).flatMap(written)];
const held = texts.filter((text) => log.includes(text));
row("no_line_of_the_log_holds_a_password_or_a_pepper", held.length === 0, String(held.length));
await site.stop();
end();
