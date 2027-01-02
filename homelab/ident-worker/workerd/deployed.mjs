import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdirSync, openSync, readFileSync } from "node:fs";
import { join } from "node:path";

export const CLOCK = "http://127.0.0.1:47004";
export const [SHIP, HAND] = ["http://127.0.0.1:47002", "http://127.0.0.1:47003"];
const RP = "example.org";
export const [CALLBACK, CLIENT] = ["https://app.example/cb", "gate-app"];
export const LATTICE = "gate-lattice";
export const ORIGIN = "https://id.example.org";
export const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
export const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
export const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
export const fresh = () => b64u(randomBytes(32));
export const form = "application/x-www-form-urlencoded";

export const rows = () => {
  let failures = 0;
  const row = (name, ok, detail = "") => {
    console.log(`row ${name} ${ok ? "pass" : `FAIL ${detail}`}`);
    if (!ok) failures += 1;
  };
  return { row, end: () => process.exit(failures === 0 ? 0 : 1) };
};

const secret = fresh();
const setup = randomBytes(32);
export const variables = {
  IDENT_ISSUER: ORIGIN,
  IDENT_RP_ID: RP,
  IDENT_SERVICE_NAME: "Gate",
  IDENT_PEPPERS: "1",
  IDENT_MAIL_FROM: "gate@example.org",
  IDENT_NEAR: "enam",
  IDENT_CLIENTS: JSON.stringify({
    clients: [
      [CLIENT, "ES256"],
      [LATTICE, "ML-DSA-65"],
    ].map(([client_id, id_token_signed_response_alg]) => ({
      client_id,
      redirect_uris: [CALLBACK],
      token_endpoint_auth_method: "client_secret_basic",
      client_secret_sha256: b64u(sha256(secret)),
      id_token_signed_response_alg,
      preauthorized: true,
      device_grant: client_id === CLIENT,
      refresh: true,
      groups: ["staff"],
    })),
  }),
};
export const peppers = { IDENT_PEPPER_1: fresh(), IDENT_PEPPER_2: fresh() };
export const secrets = { IDENT_KEK_1: fresh(), IDENT_SETUP_DIGEST: b64u(sha256(setup)) };

export const send = async (path, init = {}, at = SHIP) => {
  const answer = await fetch(`${at}${path}`, { redirect: "manual", ...init, signal: AbortSignal.timeout(30_000) });
  const bytes = Buffer.from(await answer.arrayBuffer());
  return { status: answer.status, headers: answer.headers, bytes, body: bytes.toString() };
};
export const good = (what, answer, status = 200) => {
  if (answer.status !== status) throw new Error(`${what} answered ${answer.status}: ${answer.body.slice(0, 200)}`);
  return answer;
};

export const launch = (out, name, config, env) => {
  const [objects, file] = [join(out, `${name}-objects`), join(out, `${name}.log`)];
  mkdirSync(objects, { recursive: true });
  const log = openSync(file, "w");
  const workerd = spawn("workerd", ["serve", join(out, config), "--experimental", "--directory-path", `objects=${objects}`, "--verbose"], {
    env: { PATH: process.env.PATH, ...env },
    stdio: ["ignore", log, log],
  });
  const ended = new Promise((resolve) => workerd.once("exit", resolve));
  const kill = () => workerd.kill();
  process.on("exit", kill);
  const stop = async () => {
    kill();
    await ended;
  };
  return { pid: workerd.pid, ended, log: () => readFileSync(file, "utf8"), stop };
};
export const deploy = async (out, name, config = "ship.capnp") => {
  const site = launch(out, name, config, { ...variables, ...secrets, ...peppers });
  for (let i = 0; ; i += 1) {
    try {
      await send("/gate/unwraps");
      break;
    } catch (error) {
      if (i === 150) throw error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  return site;
};
export const event = async (cron, at) => {
  const query = new URLSearchParams({ cron, time: String(at * 1000) });
  return good("the clock", await send(`/?${query}`, {}, CLOCK)).body;
};
export const deliver = async (messages, queue = "ident-followups") => JSON.parse(good("the queue", await send("/deliver", { method: "POST", body: JSON.stringify({ queue, messages }) }, CLOCK)).body);
export const near = async () => JSON.parse(good("the objects", await send("/gate/near")).body);
export const queued = async () => JSON.parse(good("the queue", await send("/queued", {}, CLOCK)).body);
export const jwks = async () => JSON.parse(good("the JWKS", await send("/jwks.json")).body).keys;

export const cookies = new Map();
const jar = () => [...cookies].map((pair) => pair.join("=")).join("; ");
export const browse = async (path, init = {}) => {
  const answer = await send(path, { ...init, headers: { ...init.headers, cookie: jar() } });
  for (const line of answer.headers.getSetCookie()) {
    const [, name, value] = /^([^=]+)=([^;]*)/.exec(line);
    if (/max-age=0/i.test(line)) cookies.delete(name);
    else cookies.set(name, value);
  }
  return answer;
};
const change = (method, path, body) => browse(path, { method, headers: { origin: ORIGIN, "content-type": "application/json" }, body });
export const post = (path, body) => change("POST", path, body);
export const json = async (path, body) => JSON.parse(good(path, await post(path, body)).body || "null");

const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const id = randomBytes(32);
let count = 0;
const data = (flags) => {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(count);
  return Buffer.concat([sha256(RP), Buffer.from([flags]), counter]);
};
const client = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin: ORIGIN }));
const credential = (response) => ({ id: b64u(id), rawId: b64u(id), type: "public-key", response, clientExtensionResults: {} });
const create = (challenge) => {
  const { x, y } = publicKey.export({ format: "jwk" });
  const cose = [Buffer.from("a5010203262001215820", "hex"), Buffer.from(x, "base64url"), Buffer.from("225820", "hex"), Buffer.from(y, "base64url")];
  const attested = Buffer.concat([data(0x45), Buffer.alloc(16), Buffer.from([0, 32]), id, ...cose]);
  const object = Buffer.concat([Buffer.from("a363666d74646e6f6e656761747453746d74a0686175746844617461", "hex"), Buffer.from([0x58, attested.length]), attested]);
  return credential({ clientDataJSON: b64u(client("webauthn.create", challenge)), attestationObject: b64u(object), transports: ["internal"] });
};
const get = (challenge, userHandle) => {
  count += 1;
  const [seen, authenticator] = [client("webauthn.get", challenge), data(0x05)];
  const signature = sign("sha256", Buffer.concat([authenticator, sha256(seen)]), privateKey);
  return credential({ clientDataJSON: b64u(seen), authenticatorData: b64u(authenticator), signature: b64u(signature), userHandle });
};

export const drive = {
  frame: async (object, key, now, expiry, record) => JSON.parse(good("a frame", await send(`/drive/frame/${object}/${key}/${now}/${expiry}/${record}`, {}, HAND)).body),
  apply: async (object, { frame }) => good("an apply", await send(`/drive/send/${object}`, { method: "POST", body: frame }, HAND)).body,
  row: async (object, key, now) => good("a row", await send(`/drive/row/${object}/${key}/${now}`, {}, HAND)).body,
  walk: async (object, now) => good("a walk", await send(`/drive/walk/${object}/${now}`, {}, HAND)).body,
  purge: async (object) => good("a purge", await send(`/drive/purge/${object}`, {}, HAND)).body,
};

let [options, grouped] = [];
export const begin = () => json("/api/v1/setup", JSON.stringify({ token: b64u(setup), username: "ada", email: "ada@example.org", name: "Ada" }));
export const found = async () => {
  await begin();
  grouped = false;
  options = await json("/api/v1/enrol/passkey/start", "{}");
  await json("/api/v1/enrol/passkey/finish", JSON.stringify({ label: "Gate", response: create(options.challenge) }));
};

// the founder is in no group at first, and the applications let in `staff`
const enter = async () => {
  if (grouped) return;
  const { version } = JSON.parse(good("the groups", await browse("/api/v1/admin/groups")).body);
  good("the group", await post("/api/v1/admin/groups", JSON.stringify({ version, name: "staff" })), 204);
  const own = `/api/v1/admin/users/${options.user.id}/groups`;
  good("the founder's groups", await change("PUT", own, JSON.stringify({ from: [], groups: ["staff"] })), 204);
  grouped = true;
};

export const load = async (path) => {
  const page = good(path, await send(path));
  const files = [...new Set([...page.body.matchAll(/ (?:href|src)="(\/ui\/[^"]+)"/g)].map(([, file]) => file))];
  for (const file of files) good(file, await send(file));
  return files;
};

const asApp = (path, fields, app = CLIENT) => {
  const headers = { authorization: `Basic ${Buffer.from(`${app}:${secret}`).toString("base64")}`, "content-type": form };
  return send(path, { method: "POST", headers, body: new URLSearchParams(fields).toString() });
};
const token = async (fields, app = CLIENT) => JSON.parse(good("the token endpoint", await asApp("/token", fields, app)).body);
export const signed = (jwt, keys) => {
  const [head, claims, signature] = jwt.split(".");
  const header = JSON.parse(Buffer.from(head, "base64url"));
  const jwk = keys.find((key) => key.kid === header.kid);
  const hash = { ES256: "sha256", "ML-DSA-65": null }[header.alg];
  const ok = hash !== undefined && jwk?.alg === header.alg && verify(hash, Buffer.from(`${head}.${claims}`), { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"));
  return { ok, kid: header.kid, alg: header.alg };
};
const changedIn = (jwt, at) => {
  const parts = jwt.split(".");
  const bytes = Buffer.from(parts[at], "base64url");
  bytes[0] ^= 1;
  return parts.with(at, b64u(bytes)).join(".");
};

const request = (scope, app = CLIENT) => {
  const [state, nonce, verifier] = [fresh(), fresh(), fresh()];
  const query = new URLSearchParams({ response_type: "code", client_id: app, redirect_uri: CALLBACK, scope, state, nonce, code_challenge: b64u(sha256(verifier)), code_challenge_method: "S256" });
  return { state, nonce, verifier, query };
};
const redeem = (location, verifier, app) => token({ grant_type: "authorization_code", code: new URL(location, ORIGIN).searchParams.get("code"), redirect_uri: CALLBACK, code_verifier: verifier }, app);

// the ID token of one code flow; the passkey signs in where no session answers
export const signIn = async (app = CLIENT) => {
  const { state, nonce, verifier, query } = request("openid", app);
  const location = await (async () => {
    const asked = await browse(`/authorize?${query}`);
    const sent = asked.headers.get("location");
    if (sent === null) throw new Error(`/authorize answered ${asked.status}: ${asked.body}`);
    const ticket = new URLSearchParams(new URL(sent, ORIGIN).hash.slice(1)).get("ticket");
    if (!ticket) return sent;
    const { challenge } = await json("/api/v1/login/passkey/start", "{}");
    await json("/api/v1/login/passkey", JSON.stringify(get(challenge, options.user.id)));
    await enter();
    return (await json("/login/resume", JSON.stringify({ ticket }))).location;
  })();
  const back = new URL(location, ORIGIN).searchParams;
  if (!back.has("code")) throw new Error(`the sign-in ended at ${location}`);
  const tokens = await redeem(location, verifier, app);
  const keys = await jwks();
  const read = signed(tokens.id_token, keys);
  const claims = JSON.parse(Buffer.from(tokens.id_token.split(".")[1], "base64url"));
  const { iss, aud, nonce: echoed } = claims;
  const forged = [1, 2].map((part) => signed(changedIn(tokens.id_token, part), keys).ok);
  const access = () => tokens.access_token;
  // a call, so that no line of a row holds the token
  const token = () => tokens.id_token;
  return { ...read, claims, token, forged, access, keys: keys.map((key) => key.kid), good: read.ok && iss === ORIGIN && aud === app && echoed === nonce && back.get("state") === state };
};

export const subject = async (access) => JSON.parse(good("UserInfo", await send("/userinfo", { headers: { authorization: `Bearer ${access}` } })).body).sub;

export const stay = async () => {
  const { state, verifier, query } = request("openid offline_access");
  query.set("prompt", "consent");
  const asked = await browse(`/authorize?${query}`);
  const page = new URL(asked.headers.get("location"), ORIGIN);
  if (page.pathname !== "/consent") throw new Error(`/authorize sent the browser to ${page}`);
  const loaded = await load(page.pathname);
  const ticket = new URLSearchParams(page.hash.slice(1)).get("ticket");
  const { scope } = await json("/api/v1/consent/question", JSON.stringify({ ticket }));
  const decision = { ticket, scope, remember: true };
  const { location } = await json("/api/v1/consent", JSON.stringify(decision));
  const given = [await redeem(location, verifier)];
  for (let i = 0; i < 2; i += 1) given.push(await token({ grant_type: "refresh_token", refresh_token: given.at(-1).refresh_token }));
  const subjects = [];
  for (const { access_token } of given) subjects.push(await subject(access_token));
  const kept = given.every(({ scope, refresh_token }) => scope === "offline_access openid" && refresh_token) && new Set(given.map((one) => one.refresh_token)).size === 1;
  return { subjects, loaded, good: kept && new URL(location).searchParams.get("state") === state };
};

export const device = async () => {
  const codes = JSON.parse(good("the device authorization endpoint", await asApp("/device_authorization", { scope: "openid" })).body);
  const poll = { grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: codes.device_code };
  const early = JSON.parse(good("an early poll", await asApp("/token", poll), 400).body).error;
  const { ticket, client_id, scope } = await json("/api/v1/device/verify", JSON.stringify({ user_code: codes.user_code }));
  const allowed = (await post("/api/v1/device/approve", JSON.stringify({ ticket, client_id, scope }))).status;
  const { id_token } = await token(poll);
  const { sub } = JSON.parse(Buffer.from(id_token.split(".")[1], "base64url"));
  return { page: codes.verification_uri, early, asked: [client_id, scope], allowed, sub, good: signed(id_token, await jwks()).ok };
};
