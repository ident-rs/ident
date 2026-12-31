// Opens a backup with Node's own cryptography and nothing of the crate, to print what it holds
// (`open`) or its clear bytes (`clear`).
import assert from "node:assert/strict";
import { createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, decapsulate, diffieHellman, hkdfSync } from "node:crypto";

const hkdf = (key, salt, info, length) => Buffer.from(hkdfSync("sha256", key, salt, info, length));
const hmac = (key, ...parts) => parts.reduce((mac, part) => mac.update(part), createHmac("sha256", key)).digest();
const PKCS8 = {
  mlkem: Buffer.from("3054020100300b060960864801650304040204428040", "hex"),
  x25519: Buffer.from("302e020100300506032b656e04220420", "hex"),
};
const SPKI = Buffer.from("302a300506032b656e032100", "hex");

function bech32(text) {
  const at = text.lastIndexOf("1");
  const values = [...text.slice(at + 1).toLowerCase()].map((c) => "qpzry9x8gf2tvdw0s3jn54khce6mua7l".indexOf(c)).slice(0, -6);
  const bits = values.map((value) => value.toString(2).padStart(5, "0")).join("");
  return Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
}

/** X-Wing, draft-connolly-cfrg-xwing-kem. */
function xwing(seed, enc) {
  const expanded = createHash("shake256", { outputLength: 96 }).update(seed).digest();
  const secret = (kind, bytes) => createPrivateKey({ key: Buffer.concat([PKCS8[kind], bytes]), format: "der", type: "pkcs8" });
  const own = secret("x25519", expanded.subarray(64));
  const point = enc.subarray(1088);
  const first = decapsulate(secret("mlkem", expanded.subarray(0, 64)), enc.subarray(0, 1088));
  const second = diffieHellman({ privateKey: own, publicKey: createPublicKey({ key: Buffer.concat([SPKI, point]), format: "der", type: "spki" }) });
  const mine = createPublicKey(own).export({ format: "der", type: "spki" }).subarray(-32);
  return createHash("sha3-256").update(Buffer.concat([first, second, point, mine, Buffer.from("5c2e2f2f5e5c", "hex")])).digest();
}

/** The base mode of RFC 9180, with HKDF-SHA256 and ChaCha20Poly1305. */
function hpke(shared, info) {
  const suite = Buffer.concat([Buffer.from("HPKE"), Buffer.from("647a00010003", "hex")]);
  const extract = (salt, label, input) => hmac(salt.length ? salt : Buffer.alloc(32), "HPKE-v1", suite, label, input);
  const context = Buffer.concat([Buffer.of(0), extract("", "psk_id_hash", ""), extract("", "info_hash", info)]);
  const secret = extract(shared, "secret", "");
  const expand = (label, length) => hmac(secret, Buffer.of(0, length), "HPKE-v1", suite, label, context, Buffer.of(1)).subarray(0, length);
  return [expand("key", 32), expand("base_nonce", 12)];
}

function decrypt(key, nonce, sealed) {
  const cipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAuthTag(sealed.subarray(-16));
  return Buffer.concat([cipher.update(sealed.subarray(0, -16)), cipher.final()]);
}

/** An age file (C2SP) for a recipient of the type mlkem768x25519. */
export function unsealed(file, identity) {
  const end = file.indexOf("\n--- ") + 5;
  const [title, stanza, body] = file.subarray(0, end).toString("latin1").split("\n");
  assert.equal(title, "age-encryption.org/v1");
  const [arrow, type, enc] = stanza.split(" ");
  assert.deepEqual([arrow, type], ["->", "mlkem768x25519"]);
  const [wrap, nonce] = hpke(xwing(bech32(identity), Buffer.from(enc, "base64")), "age-encryption.org/mlkem768x25519");
  const key = decrypt(wrap, nonce, Buffer.from(body, "base64"));
  const tag = hmac(hkdf(key, "", "header", 32), file.subarray(0, end - 1));
  assert.equal(file.subarray(end, end + 43).toString("latin1"), tag.toString("base64").slice(0, 43));
  const payload = file.subarray(end + 44);
  const stream = hkdf(key, payload.subarray(0, 16), "payload", 32);
  const sealed = payload.subarray(16);
  const plain = [];
  for (let at = 0, count = 0; at < sealed.length; at += 65_552, count += 1) {
    const counter = Buffer.alloc(12);
    counter.writeUInt32BE(count, 7);
    counter[11] = at + 65_552 >= sealed.length ? 1 : 0;
    plain.push(decrypt(stream, counter, sealed.subarray(at, at + 65_552)));
  }
  return Buffer.concat(plain);
}

export function open(file, identity, keks) {
  const plain = unsealed(file, identity);
  let at = 0;
  const take = (length) => {
    assert.ok(at + length <= plain.length, "cut");
    return plain.subarray(at, (at += length));
  };
  const byte = () => take(1)[0];
  const long = () => Number(take(8).readBigUInt64BE());
  const text = () => take(take(2).readUInt16BE()).toString();
  const versions = () => Array.from({ length: byte() }, () => take(4).readUInt32BE());
  assert.equal(take(9).toString(), "backup/1\n");
  const found = { commit: text(), address: text(), rp: text(), time: long(), keks: versions(), peppers: versions(), objects: [] };
  for (let mark = byte(); mark !== 0; mark = byte()) {
    if (mark === 5) {
      const key = take(take(2).readUInt16BE()).toString("hex");
      const version = long();
      const expiry = byte() === 1 ? long() : null;
      found.objects.at(-1).rows.push({ key, version, expiry, record: take(take(4).readUInt32BE()).toString("hex") });
    } else {
      const name = { 1: "directory", 2: "passkeys", 3: "provider", 4: "account" }[mark];
      assert.ok(name, `mark ${mark}`);
      found.objects.push({ name: mark === 4 ? take(16).toString("hex") : name, rows: [] });
    }
  }
  const [accounts, rows] = [long(), long()];
  assert.equal(accounts, found.objects.length - 3);
  assert.equal(rows, found.objects.reduce((sum, object) => sum + object.rows.length, 0));
  const key = hkdf(keks[found.keks.at(-1)], "", "backup/v1/mac", 32);
  assert.deepEqual(hmac(key, plain.subarray(0, at)), take(32));
  assert.equal(at, plain.length);
  return found;
}

if (["open", "clear"].includes(process.argv[2])) {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const { file, identity, keks } = JSON.parse(Buffer.concat(chunks));
  const bytes = Object.fromEntries(Object.entries(keks).map(([version, key]) => [version, Buffer.from(key, "base64")]));
  const sealed = Buffer.from(file, "base64");
  process.stdout.write(process.argv[2] === "clear" ? unsealed(sealed, identity) : JSON.stringify(open(sealed, identity, bytes)));
}
