// Node seals a notice as ident-host's `src/sealed.rs` lays it out.
import { createCipheriv, hkdfSync, randomBytes } from "node:crypto";
import { CLIENT, CLOCK, ORIGIN, b64u, deliver, deploy, event, form, found, good, jwks, post, queued, rows, same, secrets, send, signIn, signed, variables } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const { row, end } = rows();
const key = Buffer.from(hkdfSync("sha256", Buffer.from(secrets.IDENT_KEK_1, "base64url"), Buffer.alloc(0), "ident/v1/queue", 32));
const secs = () => Math.floor(Date.now() / 1000);
const seal = (plain, at = secs()) => {
  const [bound, nonce] = [Buffer.alloc(12), randomBytes(12)];
  bound.writeUInt32BE(1);
  bound.writeBigUInt64BE(BigInt(at), 4);
  const cipher = createCipheriv("aes-256-gcm", key, nonce).setAAD(Buffer.concat([Buffer.from("logout-notice/v1"), bound]));
  return b64u(Buffer.concat([bound, nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]));
};
const text = (value) => {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(Buffer.byteLength(value));
  return Buffer.concat([length, Buffer.from(value)]);
};
const notice = (uri, sub, sid, alg = ES256, client = CLIENT) => Buffer.concat([Buffer.from([2, 0, 1]), text(client), text(uri), Buffer.from([alg]), text(sub), ...(sid ? [Buffer.from([1]), text(sid)] : [Buffer.from([0])]), Buffer.from([0])]);
const ES256 = 1;
const ML_DSA_65 = 3;
const asked = async () => JSON.parse(good("what was asked", await send("/asked", {}, CLOCK)).body);
const tell = (messages) => deliver(messages, "logout-notices");
const answer = (acked, again = [], waits = []) => ({ outcome: "ok", whole: false, acked, again, waits });

const list = JSON.parse(variables.IDENT_CLIENTS);
Object.assign(
  list.clients.find(({ client_id }) => client_id === CLIENT),
  { backchannel_logout_uri: "https://wiki.example.org/back/out", backchannel_logout_session_required: true },
);
variables.IDENT_CLIENTS = JSON.stringify(list);
const site = await deploy(out, "logouts");
await event("17 * * * *", secs() - 3_600);
await found();
const { claims } = await signIn();
const { sub, sid } = claims;
const at = (how) => `https://wiki.example.org/${how}/out`;
const body = (uri, session = sid, when) => seal(notice(uri, sub, session), when);

const one = { up: body(at("204")), down: body(at("503")) };
const down = await tell([{ id: "a", attempts: 1, body: one.down }]);
const later = await tell([{ id: "a", attempts: 4, body: one.down }]);
const up = await tell([{ id: "b", attempts: 5, body: one.up }]);
const got = await asked();
const keys = await jwks();
const tokens = got.map((request) => new URLSearchParams(request.body).get("logout_token"));
const read = tokens.map((token) => token.split(".").slice(0, 2).map((part) => JSON.parse(Buffer.from(part, "base64url"))));
const EVENT = "http://schemas.openid.net/event/backchannel-logout";
row(
  "an_application_that_was_down_is_told_when_it_answers",
  same([down, later, up], [answer([], ["a"], [30]), answer([], ["a"], [240]), answer(["b"])]) &&
    same(got.map(({ url, method }) => [url, method]), ["503", "503", "204"].map((how) => [at(how), "POST"])) &&
    got.every(({ headers, body }) => new Map(headers).get("content-type") === form && same([...new URLSearchParams(body).keys()], ["logout_token"])),
  JSON.stringify([down, later, up, got.map(({ url, headers }) => [url, headers])]),
);
row(
  "each_logout_token_is_signed_by_a_published_key",
  tokens.length === 3 &&
    tokens.every((token) => signed(token, keys).ok) &&
    read.every(([header, held]) => header.alg === "ES256" && header.typ === "logout+jwt" && same([held.iss, held.aud, held.sub, held.sid], [ORIGIN, CLIENT, sub, sid]) && same(held.events, { [EVENT]: {} }) && !("nonce" in held) && held.exp > secs()) &&
    new Set(read.map(([, { jti }]) => jti)).size === 3,
  JSON.stringify(read),
);

const ahead = [(await queued()).length, (await asked()).length];
const discovery = JSON.parse(good("discovery", await send("/.well-known/openid-configuration")).body);
const gone = await post("/api/v1/logout", "{}");
const left = async (tries = 100) => {
  const more = (await queued()).slice(ahead[0]);
  if (more.length > 0 || tries === 0) return more;
  await new Promise((resolve) => setTimeout(resolve, 100));
  return left(tries - 1);
};
const mine = await left();
const tried = [];
for (const attempts of [1, 2]) tried.push(await tell(mine.map(({ body }) => ({ id: "own", attempts, body }))));
const heard = (await asked()).slice(ahead[1]).map(({ url, body }) => [url, new URLSearchParams(body).get("logout_token")]);
const held = heard.map(([, token]) => JSON.parse(Buffer.from(token.split(".")[1], "base64url")));
row(
  "a_sign_out_tells_an_application_that_was_down_at_first",
  discovery.backchannel_logout_supported === true &&
    discovery.backchannel_logout_session_supported === true &&
    gone.status === 204 &&
    same(mine.map(({ format }) => format), ["bytes"]) &&
    same(tried, [answer([], ["own"], [30]), answer(["own"])]) &&
    same(heard.map(([url]) => url), [at("back"), at("back")]) &&
    heard.every(([, token]) => signed(token, keys).ok) &&
    held.every((claims) => same([claims.iss, claims.aud, claims.sub, claims.sid], [ORIGIN, CLIENT, sub, sid]) && same(claims.events, { [EVENT]: {} })),
  JSON.stringify([discovery, gone.status, mine.length, tried, heard]),
);

const before = (await asked()).length;
const start = Date.now();
const messages = { slow: at("silent"), away: at("away"), cut: at("cut"), bad: "https://wiki.example.org:99999/204", own: `${ORIGIN}/204/out` };
const mixed = await tell(Object.entries(messages).map(([id, uri]) => ({ id, attempts: 1, body: body(uri) })));
const took = Date.now() - start;
const reached = (await asked()).slice(before).map(({ url }) => url).sort();
row(
  "no_answer_and_no_address_hold_up_another",
  mixed.outcome === "ok" && same(mixed.acked, ["cut"]) && same(mixed.again.toSorted(), ["away", "bad", "own", "slow"]) && mixed.waits.every((wait) => wait === 30) && took < 15_000 && same(reached, [messages.away, messages.cut, messages.slow].sort()),
  JSON.stringify([mixed, took, reached]),
);

const beforeLattice = (await asked()).length;
const latticeOut = await tell([{ id: "mldsa", attempts: 1, body: seal(notice(at("204"), sub, sid, ML_DSA_65, "gate-lattice")) }]);
const latticeReq = (await asked()).slice(beforeLattice);
const latticeToken = latticeReq[0] ? new URLSearchParams(latticeReq[0].body).get("logout_token") : "";
const latticeVerified = latticeToken ? signed(latticeToken, keys) : { ok: false };
const latticeHeader = latticeToken ? JSON.parse(Buffer.from(latticeToken.split(".")[0], "base64url")) : {};
row(
  "an_ml_dsa_65_back_channel_logout_token_verifies_under_node",
  same(latticeOut, answer(["mldsa"])) &&
    latticeReq.length === 1 &&
    latticeVerified.ok &&
    latticeVerified.alg === "ML-DSA-65" &&
    latticeHeader.typ === "logout+jwt",
  JSON.stringify([latticeOut, latticeVerified, latticeHeader]),
);

const endless = await tell([{ id: "endless", attempts: 1, body: body(at("endless")) }]);
await new Promise((resolve) => setTimeout(resolve, 500));
const taken = (await asked()).at(-1);
row("the_body_of_an_answer_is_not_read", same(endless, answer(["endless"])) && taken.cancelled === true && taken.sent < 1_000_000, JSON.stringify([endless, taken]));

const given = await tell([
  { id: "refused", attempts: 1, body: body(at("400")) },
  { id: "over", attempts: 13, body: body(at("503"), sid, secs() - 72_001) },
  { id: "noise", attempts: 1, body: b64u(randomBytes(80)) },
]);
const log = site.log();
const said = ["counted: logout-refused", "counted: logout-unreached", "counted: logout-unopenable"].map((line) => log.split("\n").filter((held) => held === line).length);
const leaked = [...tokens, "wiki.example.org", sub, sid].filter((held) => log.includes(held));
row("what_is_given_up_is_counted_and_nothing_of_it_is_logged", same(given.acked.toSorted(), ["noise", "over", "refused"]) && same(given.again, []) && same(said, [1, 1, 1]) && leaked.length === 0, JSON.stringify([given, said, leaked.length]));

const beforePrivate = (await asked()).length;
const decodeRefused = {
  loopback4: "https://127.0.0.1/204/out",
  rfc1918a: "https://10.0.0.1/204/out",
  rfc1918b: "https://172.16.0.1/204/out",
  rfc1918c: "https://192.168.1.1/204/out",
  linklocal: "https://169.254.169.254/204/out",
  cgnat: "https://100.64.0.1/204/out",
  loopback6: "https://[::1]/204/out",
  ula6: "https://[fd12:3456::1]/204/out",
  linklocal6: "https://[fe80::1]/204/out",
  mapped6: "https://[::ffff:127.0.0.1]/204/out",
  localhost: "https://localhost/204/out",
  sublocal: "https://app.localhost/204/out",
};
const outboundRefused = {
  internal: "https://metadata.google.internal/204/out",
  mdns: "https://printer.local/204/out",
  arpa: "https://home.arpa/204/out",
};
const privateResult = await tell(
  Object.entries({ ...decodeRefused, ...outboundRefused }).map(([id, uri]) => ({ id, attempts: 1, body: body(uri) })),
);
const privateReached = (await asked()).slice(beforePrivate);
row(
  "private_and_loopback_logout_addresses_are_never_fetched",
  privateResult.outcome === "ok" &&
    same(privateResult.acked.toSorted(), Object.keys(decodeRefused).sort()) &&
    same(privateResult.again.toSorted(), Object.keys(outboundRefused).sort()) &&
    privateReached.length === 0,
  JSON.stringify([privateResult, privateReached]),
);
await site.stop();
end();
