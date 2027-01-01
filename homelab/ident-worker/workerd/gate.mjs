import { createDecipheriv, createPrivateKey, createPublicKey, hkdfSync, randomBytes, verify } from "node:crypto";
import { fresh, launch, rows, same } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const at = "http://127.0.0.1:47000";
const kek = fresh();
const { row, end } = rows();
launch(out, "gate", "workerd.capnp", { IDENT_KEK_1: kek, IDENT_KEK_2: fresh() });
const ask = async (path) => {
  const answer = await fetch(`${at}/${path}`, { signal: AbortSignal.timeout(30_000) });
  return `${answer.status} ${await answer.text()}`;
};
const fields = (text) => Object.fromEntries(text.split(" ").slice(1).map((field) => field.split("=")));
for (let i = 0; !(await ask("up").catch(() => "")); i += 1) {
  if (i > 150) throw new Error("workerd never answered");
  await new Promise((resolve) => setTimeout(resolve, 100));
}

const conformance = await ask("conformance");
row("store_conformance", conformance === "200 store_conformance: pass", conformance);
const rollback = await ask("rollback");
row("rollback_leaves_no_trace", rollback === "200 result=Err(Range) first=absent seed=present version_before=Integer(1) version_after=Integer(1)", rollback);

for (const fault of ["panic", "abort", "stack"]) {
  const seeded = fields(await ask("tx-seed"));
  const hit = await ask(`tx-${fault}`);
  const after = fields(await ask("tx-after"));
  const want = { key: "absent", seed: "present", version: "Integer(1)", raw_rows: "Integer(1)", ping: "1" };
  row(`${fault}_in_a_transaction_rolls_back_and_resets`, seeded.seed === "Ok" && hit === "500 panic" && same(after, want), JSON.stringify([seeded, hit, after]));
}
const began = Date.now();
const hanging = ask("hang");
await new Promise((resolve) => setTimeout(resolve, 500));
await ask("tx-abort");
const hung = await hanging;
row("a_fault_ends_every_request_in_flight", hung === "500 panic" && Date.now() - began < 10_000, hung);

const { keys, extractable, turned, crossed } = JSON.parse((await ask("keys")).slice(4));
const hash = ({ alg }) => (alg === "ML-DSA-65" ? null : "sha256");
const faults = keys.map(({ purpose, jwk, nonce, sealed, sig, renamed }) => {
  const [text, bytes] = [Buffer.from(kek, "base64url"), Buffer.from(sealed, "base64url")];
  const cipher = createDecipheriv("aes-256-gcm", Buffer.from(hkdfSync("sha256", text, "", "ident/v1/wrap", 32)), Buffer.from(nonce, "base64url"));
  const names = [0, 0, 0, 1, { IdToken: 1, AccessToken: 2 }[purpose], { ES256: 1, RS256: 2, "ML-DSA-65": 3 }[jwk.alg], jwk.kid.length];
  cipher.setAAD(Buffer.concat([Buffer.from("ident/v1/key"), Buffer.from(names), Buffer.from(jwk.kid)]));
  cipher.setAuthTag(bytes.subarray(-16));
  const document = Buffer.concat([cipher.update(bytes.subarray(0, -16)), cipher.final()]);
  const opened = createPublicKey(createPrivateKey({ key: document, format: "der", type: "pkcs8" }));
  const key = createPublicKey({ key: jwk, format: "jwk" });
  const { modulusLength, publicExponent } = opened.asymmetricKeyDetails;
  const sized = jwk.alg !== "RS256" || (modulusLength === 3072 && publicExponent === 65537n);
  return [opened.equals(key) && sized, verify(hash(jwk), "ident-keys-rig signing input", { key, dsaEncoding: "ieee-p1363" }, Buffer.from(sig, "base64url")), renamed];
});
row("a_wrapped_key_opens_under_its_own_names_alone", same(faults, Array(3).fill([true, true, ["Unwrap", "Unwrap"]])), JSON.stringify(faults));
const givenOut = JSON.parse((await ask("given-out")).slice(4));
row("no_private_key_leaves_the_runtime_unwrapped", givenOut.length > 0 && givenOut.every((call) => call === "exportKey public"), JSON.stringify(givenOut));
row("a_kept_signing_key_is_not_extractable", same(extractable, [false, false, false]), JSON.stringify(extractable));

// a stored row names its version in its bytes 11 to 14
const versions = turned.rows.map((stored) => Buffer.from(stored, "base64url").subarray(11, 15).toString("hex"));
const verified = ({ jwk, sigs }) => sigs.map((sig) => verify(hash(jwk), "ident-keys-rig signing input", { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }, Buffer.from(sig, "base64url")));
const still = verified(turned);
row(
  "a_key_of_a_retiring_version_signs_until_the_version_is_gone_unless_wrapped_again",
  same(still, [true, true]) && same(versions, ["00000001", "00000002", "00000002"]) && turned.lost === "KekMissing",
  JSON.stringify([still, versions, turned.lost]),
);

const shells = crossed.map((one) => [one.jwk.alg, ...verified(one)]);
row("a_key_of_either_shell_signs_in_the_other", same(shells, ["ES256", "RS256", "ML-DSA-65", "ES256", "ML-DSA-65", "RS256"].map((alg) => [alg, true, true, true])), JSON.stringify(shells));

// Each frame is written here by hand.
const NOW = 1_800_000_000;
const int = (bytes, n) => {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(n));
  return out.subarray(8 - bytes);
};
const said = async (call, bytes) => {
  const answer = await fetch(`${at}/${call}`, { method: "POST", body: bytes, signal: AbortSignal.timeout(60_000) });
  return { status: answer.status, body: Buffer.from(await answer.arrayBuffer()) };
};
const word = ({ status, body }) => `${status} ${body}`;
const field = (key) => Buffer.concat([int(2, key.length), key]);
const loading = (keys) => Buffer.concat([Buffer.from([1, 1]), int(8, NOW), int(2, keys.length), ...keys.map(field)]);
const FOREVER = Buffer.from([0]);
const LAST = Buffer.concat([Buffer.from([1]), int(8, 2 ** 53 - 1)]);
const effect = (ops, expiry = FOREVER) => {
  const id = randomBytes(16);
  const op = ([key, record, seen]) => !record ? [field(key), Buffer.from([4]), int(8, seen)] : [field(key), seen === undefined ? Buffer.from([1]) : Buffer.concat([Buffer.from([2]), int(8, seen)]), expiry, int(4, record.length), record];
  return { frame: Buffer.concat([Buffer.from([1, 2]), int(8, NOW), id, int(2, ops.length), ...ops.flatMap(op)]), applied: Buffer.concat([Buffer.from([1, 4, 1]), id]) };
};
const applies = async ({ frame, applied }) => {
  const { status, body } = await said("apply", frame);
  return status === 200 && body.equals(applied);
};
const holds = async (held) => {
  const slot = ([key, version, record]) => [field(key), ...(record ? [Buffer.from([1]), int(8, version), int(4, record.length), record] : [Buffer.from([0])])];
  const { status, body } = await said("load", loading(held.map(([key]) => key)));
  return status === 200 && body.equals(Buffer.concat([Buffer.from([1, 3]), int(2, held.length), ...held.flatMap(slot)])) ? body.length : 0;
};
const long = (n) => Buffer.concat([Buffer.from([n]), Buffer.alloc(2_047, 0xff)]);
const many = Array.from({ length: 128 }, (_, n) => [long(n), randomBytes(32_768)]);
const halves = [effect(many.slice(0, 64)), effect(many.slice(64))];
const made = [await applies(halves[0]), await applies(halves[1])];
const second = many.slice(0, 64).map(([key], n) => [key, randomBytes(32_768), n + 1]);
const widest = effect(second, LAST);
made.push(await applies(widest), await applies(widest));
const all = [...second.map(([key, record], n) => [key, 129 + n, record]), ...many.slice(64).map(([key, record], n) => [key, 65 + n, record])];
row("a_large_effect_and_the_largest_load_pass_the_store", same(made, Array(4).fill(true)) && widest.frame.length === 2_229_788 && (await holds(all)) === 4_458_372, JSON.stringify([made, widest.frame.length, await holds(all)]));

const walk = [];
for (let key = null; key !== undefined; ) {
  const { status, body } = await said("list", Buffer.concat([Buffer.from([1, 7]), int(8, NOW), ...(key ? [Buffer.from([1]), field(key)] : [Buffer.from([0])])]));
  const from = walk.flatMap(({ rows }) => rows).length;
  const rows = all.slice(from, from + 30);
  const end = from + 30 < all.length;
  const due = rows.map(([name, version, record], n) => Buffer.concat([field(name), int(8, version), from + n < 64 ? LAST : FOREVER, int(4, record.length), record]));
  walk.push({ rows, pass: status === 200 && body.equals(Buffer.concat([Buffer.from([1, 8, end ? 1 : 0]), int(2, rows.length), ...due])) });
  key = end ? rows.at(-1)[0] : undefined;
}
const listing = await said("list", Buffer.concat([Buffer.from([1, 7]), int(8, 2 ** 53 - 1), Buffer.from([0])]));
const living = Buffer.concat([Buffer.from([1, 8, 1]), int(2, 30), field(all[64][0]), int(8, all[64][1])]);
row(
  "a_walk_gives_the_largest_rows_page_by_page_and_no_expired_one",
  same(walk.map(({ rows, pass }) => [rows.length, pass]), [30, 30, 30, 30, 8].map((n) => [n, true])) && listing.body.subarray(0, living.length).equals(living),
  JSON.stringify([walk.map(({ rows, pass }) => [rows.length, pass]), listing.status, listing.body.length]),
);

const small = Buffer.from("small");
const past = [
  await said("apply", effect([[small, Buffer.alloc(32_769)]]).frame),
  await said("apply", effect([[Buffer.alloc(2_049), small]]).frame),
  await said("apply", effect(Array.from({ length: 257 }, (_, n) => [int(2, n), small])).frame),
  await said("load", loading(Array.from({ length: 129 }, (_, n) => Buffer.from([n])))),
  await said("load", Buffer.alloc(4_458_373, 1)),
].map(word);
const empty = [await applies(effect([[small, Buffer.alloc(0)]])), await holds([[small, 193, Buffer.alloc(0)]])];
row("a_frame_past_a_bound_is_refused_and_an_empty_record_is_a_record", same(past, Array(5).fill("400 TooLarge")) && empty[0] && empty[1] > 0, JSON.stringify([past, empty]));

// SQLite refuses a page after some rows of the effect are written, and the runtime then ends the object.
const names = Array.from({ length: 64 }, (_, n) => Buffer.from(`full${n + 10}`));
const large = effect(names.map((key) => [key, randomBytes(32_768)]));
const full = [];
for (let i = 0; i < 2; i += 1) {
  await said("room", "100");
  full.push(word(await said("apply", large.frame)));
}
const unchanged = [await holds(all), await holds(names.map((key) => [key]))];
await said("room", "0");
const [last, version] = all.at(-1);
const dropped = [await applies(effect([[last, undefined, version]])), await holds([[last]])];
const purged = await said("purge", Buffer.from([1, 5]));
const freed = [await applies(large), await applies(halves[0]), await holds(all.map(([key]) => [key]))];
const next = [await applies(effect([[small, small]])), await holds([[small, 258, small]])];
row(
  "a_full_database_refuses_an_effect_whole_and_takes_a_delete_and_a_purge",
  full.every((text) => text === "500 database or disk is full: SQLITE_FULL") && unchanged.every((length) => length > 0) && purged.status === 200 && purged.body.equals(Buffer.from([1, 6])) && [...dropped, ...freed, ...next].every(Boolean),
  JSON.stringify([full, unchanged, dropped, word(purged), freed, next]),
);
await said("room", "100000");
const most = Array.from({ length: 256 }, (_, n) => [long(n), randomBytes(32_768)]);
const largest = effect(most.map(([key, record], n) => [key, record, 259 + n]), LAST);
const kept = [await applies(effect(most)), await applies(largest)];
for (const from of [0, 128]) kept.push((await holds(most.slice(from, from + 128).map(([key, record], n) => [key, 515 + from + n, record]))) === 4_458_372);
row("the_largest_effect_passes_the_store", largest.frame.length === 8_919_068 && same(kept, Array(4).fill(true)), JSON.stringify([largest.frame.length, kept]));
end();
