// Node seals a followup as ident-host's `src/sealed.rs` lays it out.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { HAND, ORIGIN, b64u, deliver, deploy, drive, event, found, good, queued, rows, same, secrets, send, signIn } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const { row, end } = rows();
const name = "ident-followups";

const key = Buffer.from(hkdfSync("sha256", Buffer.from(secrets.IDENT_KEK_1, "base64url"), Buffer.alloc(0), "ident/v1/queue", 32));
const now = Math.floor(Date.now() / 1000);
const prefix = (version, at) => {
  const bytes = Buffer.alloc(12);
  bytes.writeUInt32BE(version);
  bytes.writeBigUInt64BE(BigInt(at), 4);
  return bytes;
};
const LABEL = Buffer.from("ident/v1/followup");
const aad = (bound) => Buffer.concat([LABEL, bound]);
const seal = (plain, { version = 1, at = now } = {}) => {
  const [bound, nonce] = [prefix(version, at), randomBytes(12)];
  const cipher = createCipheriv("aes-256-gcm", key, nonce).setAAD(aad(bound));
  return b64u(Buffer.concat([bound, nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]));
};
const open = (text) => {
  const bytes = Buffer.from(text, "base64url");
  const plain = createDecipheriv("aes-256-gcm", key, bytes.subarray(12, 24)).setAAD(aad(bytes.subarray(0, 12))).setAuthTag(bytes.subarray(-16));
  return Buffer.concat([plain.update(bytes.subarray(24, -16)), plain.final()]);
};
const tokens = [];
const link = () => {
  tokens.push(`${b64u(randomBytes(16))}.${b64u(randomBytes(32))}`);
  return `/link#${tokens.at(-1)}`;
};
const eight = (n) => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(n));
  return bytes;
};
const mail = (to, template = 3, link = "", end = null) => Buffer.concat([end === null ? Buffer.from([1]) : Buffer.concat([Buffer.from([3]), eight(end)]), Buffer.from([template]), randomBytes(16), Buffer.from("\x03ada"), Buffer.from([to.length]), Buffer.from(to), Buffer.from(link)]);
const bodies = [];
const message = (id, body, attempts = 1) => {
  bodies.push(body);
  return { id, body, attempts };
};
const plant = async (how) => good("the plant", await send("/gate/events", { method: "POST", body: JSON.stringify(how) }));
const mails = async () => JSON.parse(good("the mails", await send("/gate/mails")).body);
const site = await deploy(out, "events");
const logged = (text) => site.log().split("\n").filter((line) => line === text).length;
const answer = (acked, again = [], outcome = "ok", waits = again.map(() => 30)) => ({ outcome, whole: false, acked, again, waits });

const secs = () => Math.floor(Date.now() / 1000);
const made = await drive.frame("7", 1, secs(), "never", "seven");
await drive.apply("7", made);
const before = await drive.row("7", 1, secs());
const asked = good("the purge", await send("/followups/purge/7", {}, HAND)).body;
const sent = await queued();
const plain = sent.length === 1 ? open(sent[0].body) : Buffer.alloc(0);
const purge = Buffer.concat([Buffer.from([2]), Buffer.from(made.at.split("/")[1], "base64url")]);
const purged = sent.length === 1 ? await deliver([message("p", sent[0].body)]) : null;
const after = await drive.row("7", 1, secs());
row(
  "a_followup_is_queued_sealed_and_carried_out",
  asked === "Ok(())" && same(sent.map(({ format }) => format), ["bytes"]) && plain.equals(purge) && same(purged, answer(["p"])) && same([before, after], ["1 seven", "none"]),
  JSON.stringify([asked, sent, plain.toString("hex"), purge.toString("hex"), purged, before, after]),
);

const utc = (secs) => `${new Date(secs * 1_000).toISOString().slice(0, 16).replace("T", " at ")} UTC`;
const INVITE = ["Your invitation to Gate", `An administrator of Gate made an account for you. Your username is ada. If you did not expect this, do nothing. To set the account up, open this link. It works once, for 7 days, until ${utc(now + 604_800)}:`];
const RECOVERY = ["Recover your account at Gate", `A recovery of the account ada at Gate was asked for. If it was not you, do nothing. If it was you, open this link. It works once, for 15 minutes, until ${utc(now + 900)}:`];
const NOTICE = ["Your account at Gate was recovered", "A recovery added a new way to sign in to the account ada at Gate and ended every session. If it was not you, tell your administrator."];
const CHANGED = ["The email address of your account at Gate was changed", "An administrator changed the email address of the account ada at Gate. If you did not expect this, tell your administrator."];
const lastDay = now + 500_000;
const BROWSER = ["A new sign-in to your account at Gate", `Somebody signed in to the account ada at Gate on ${utc(now)}, in a browser that was not known for this account. If it was you, do nothing. If it was not you, open ${ORIGIN}/account and, under "Where you are signed in", press "End all, here too". Then tell your administrator.`];
const LAST_DAY = ["The last day of your account at Gate", `The account ada at Gate ends on ${utc(lastDay)}. From then on you cannot sign in with it. This is the time in UTC: by the clock where you are it may be another hour, and the day before or after. If you need the account for longer, ask your administrator before it ends.`];
const DEVICE = ["A new passkey for your account at Gate", `The account ada at Gate has a new passkey since ${utc(now)}. It was made with a link from "Set up another device". If it was you, do nothing. If it was not you, open ${ORIGIN}/account, remove it under "Passkeys" and, under "Where you are signed in", press "End all, here too". Then tell your administrator.`];
const links = [link(), link(), "", "", "", "", ""];
const each = [1, 2, 3, 4, 5, 6, 7].map((template, i) => message(`t${template}`, seal(mail(`t${template}@example.com`, template, links[i], template === 6 ? lastDay : null), { at: now })));
const told = await deliver(each);
const want = [INVITE, RECOVERY, NOTICE, CHANGED, BROWSER, LAST_DAY, DEVICE].map(([subject, body], i) => ({
  to: `t${i + 1}@example.com`,
  from: { email: "gate@example.org", name: "Gate" },
  subject,
  text: links[i] ? `${body}\n\n${ORIGIN}${links[i]}\n` : `${body}\n`,
}));
const given = await mails();
row("mailer_sends_the_queued_mail_as_given", same(told, answer(["t1", "t2", "t3", "t4", "t5", "t6", "t7"])) && same(given, want), JSON.stringify([told, given]));

const since = async (work) => {
  const count = (await mails()).length;
  const result = await work();
  return [result, (await mails()).slice(count).map(({ to }) => to)];
};
await plant({ mails: { "bad@example.com": "E_DELIVERY_FAILED", "barred@example.com": "E_RECIPIENT_SUPPRESSED" } });
const mixed = await since(() =>
  deliver([
    message("first", seal(mail("first@example.com"))),
    message("bad", seal(mail("bad@example.com", 2, link()))),
    message("barred", seal(mail("barred@example.com", 1, link()))),
    message("noise", b64u(randomBytes(80))),
    message("unheld", seal(mail("unheld@example.com"), { version: 2 })),
    message("old", seal(mail("old@example.com"), { at: now - 90_000 })),
    message("late", seal(mail("late@example.com", 2, link()), { at: now - 1_000 })),
    message("last", seal(mail("last@example.com"))),
  ]),
);
const lines = ["a mail was not sent: E_DELIVERY_FAILED", "a followup failed at delivery 1 and is asked for again", "a mail was not sent: E_RECIPIENT_SUPPRESSED", "a followup is lost: mail-refused", "a followup is lost: followup-unopenable", "a followup is lost: followup-expired", "a followup is lost: link-ended"].map(logged);
row(
  "each_message_is_answered_by_itself",
  same(mixed, [answer(["first", "barred", "noise", "unheld", "old", "late", "last"], ["bad"]), ["first@example.com", "last@example.com"]]) && same(lines, [1, 1, 1, 1, 2, 1, 1]),
  JSON.stringify([mixed, lines]),
);

const LOST = "a followup is lost: it failed at delivery 16, its last";
const LAST = "a followup is at delivery 101, its last: it is lost unless this one carries it out";
const tries = [];
for (const age of [69_000, 80_000]) tries.push([await deliver([message("bad", seal(mail("bad@example.com"), { at: now - age }), 16)]), logged(LAST), logged(LOST)]);
await plant({ mails: { "panic@example.com": "panic" } });
const ended = [await deliver(["panic", "behind"].map((id) => message(id, seal(mail(`${id}@example.com`)), 101))), logged(LAST), logged(LOST)];
row("a_followup_lost_after_its_last_retry_is_said", same([...tries, ended], [[answer([], ["bad"], "ok", [10_800]), 0, 0], [answer(["bad"]), 0, 1], [answer([], [], "exception"), 2, 1]]), JSON.stringify([tries, ended]));

await plant({
  mails: {
    "notready@example.com": "E_EMAIL_SENDING_NOT_READY",
    "ratelimited@example.com": "E_RATE_LIMIT_EXCEEDED",
    "transient@example.com": "E_DELIVERY_FAILED",
    "invalid@example.com": "E_VALIDATION_ERROR",
  },
});
const retryBatch = [
  message("nr", seal(mail("notready@example.com")), 1),
  message("rl", seal(mail("ratelimited@example.com")), 2),
  message("df", seal(mail("transient@example.com")), 3),
  message("ve", seal(mail("invalid@example.com")), 1),
];
const firstTry = await since(() => deliver(retryBatch));
await plant({});
const secondTry = await since(() =>
  deliver(retryBatch.slice(0, 3).map((m) => ({ ...m, attempts: m.attempts + 1 }))),
);
row(
  "transient_mail_errors_retry_with_backoff_and_succeed_once_cleared",
  same(firstTry, [answer(["ve"], ["nr", "rl", "df"], "ok", [30, 60, 120]), []]) &&
    same(secondTry, [
      answer(["nr", "rl", "df"]),
      ["notready@example.com", "ratelimited@example.com", "transient@example.com"],
    ]),
  JSON.stringify([firstTry, secondTry]),
);

await plant({});
const other = await since(() => deliver([message("other", seal(mail("other@example.com")))], "ident-operator"));
const unknown = logged('nothing runs for the queue "ident-operator"');
row("a_batch_of_another_queue_runs_nothing", same(other, [{ ...answer([]), whole: true }, []]) && unknown === 1, JSON.stringify([other, unknown]));

const login = async (env) => (await send("/login", { headers: { "x-gate-env": JSON.stringify(env) } })).status;
const served = [];
for (const env of [{}, { IDENT_MAIL_FROM: null }, {}, { IDENT_MAIL_FROM: "Gate <gate@example.org>" }, { MAIL: null }, { MAIL: null, IDENT_MAIL_FROM: null }, { IDENT_MAIL_FROM: null }]) served.push(await login(env));
await plant({ env: { MAIL: null, IDENT_MAIL_FROM: null } });
const refusals = logged("a followup is lost: mail-refused");
const unsent = await since(() => deliver([message("none", seal(mail("none@example.com", 2, link()))), message("notice", seal(mail("none@example.com"))), message("last-day", seal(mail("none@example.com", 6, "", lastDay)))]));
const dropped = logged("a followup is lost: mail-refused") - refusals;
const none = logged("a mail was not sent: the deployment has no mailer");
row("a_mail_binding_needs_a_sender", same(served, [200, 503, 200, 503, 200, 200, 503]) && same(unsent, [answer(["notice", "last-day"], ["none"]), []]) && none === 1 && dropped === 2, JSON.stringify([served, unsent, none, dropped]));

const recovery = { method: "POST", headers: { origin: ORIGIN, "content-type": "application/json" }, body: '{"email":"nobody@example.org"}' };
const offered = [];
for (const env of [{}, { MAIL: null }]) {
  const headers = { "x-gate-env": JSON.stringify(env) };
  const taken = await send("/api/v1/recover/email", { ...recovery, headers: { ...recovery.headers, ...headers } });
  offered.push([(await send("/recover", { headers })).body.includes(" data-mails>"), taken.status]);
}
row("a_recovery_by_mail_is_offered_and_taken_where_there_is_a_binding_for_mail", same(offered, [[true, 202], [false, 404]]), JSON.stringify(offered));

// an instance that was reset unwraps the key again
await plant({});
const cron = "17 * * * *";
const started = await event(cron, now - 3_600);
await found();
const unwrapped = async () => {
  const count = async () => Number((await send("/gate/unwraps")).body);
  const was = await count();
  const { good } = await signIn();
  return [good, (await count()) - was];
};
const [first, warm] = [await unwrapped(), await unwrapped()];
await plant({ panic: true });
const scheduled = [await event(cron, now), await unwrapped(), await unwrapped()];
await plant({ mails: { "panic@example.com": "panic" } });
const batch = [message("one", seal(mail("one@example.com"))), message("two", seal(mail("panic@example.com"))), message("three", seal(mail("three@example.com")))];
const [panicked, during] = await since(() => deliver(batch));
const reset = [await unwrapped(), await unwrapped()];
await plant({});
const again = await since(() => deliver(batch.slice(1)));
row(
  "panic_in_a_scheduled_event_resets",
  started === "ok" &&
    same([first[0], warm], [true, [true, 0]]) &&
    same(scheduled, ["exception", [true, 1], [true, 0]]) &&
    same([panicked, during], [answer(["one"], [], "exception"), ["one@example.com"]]) &&
    same(reset, [[true, 1], [true, 0]]) &&
    same(again, [answer(["two", "three"]), ["panic@example.com", "three@example.com"]]),
  JSON.stringify([started, first, warm, scheduled, panicked, during, reset, again]),
);

// workerd finishes a request whose client has left either way, so this sees only that the platform is asked to
const holds = async (path) => JSON.parse(good("the holds", await send("/gate/held")).body).filter((one) => one.path === path).map(({ settled }) => settled);
const page = [(await send("/login")).status, (await holds("/login")).at(-1)];
const JWKS = "/jwks.json";
const earlier = (await holds(JWKS)).length;
await plant({ slow: 1_500, panic: true });
const parked = send(JWKS);
await new Promise((resolve) => setTimeout(resolve, 500));
const early = (await holds(JWKS)).slice(earlier);
await event(cron, now);
const broken = await parked;
const late = [broken.status, (await holds(JWKS)).slice(earlier)];
await plant({});
row("a_request_is_held_until_it_is_answered", same([page, early, late], [[200, true], [false], [500, [true]]]), JSON.stringify([page, early, late]));

const id = broken.headers.get("ident-request");
const named = logged(JSON.stringify({ request: id, status: 500, cause: "panic" }));
row("a_panic_is_answered_with_an_id_and_a_line_that_names_it", /^[a-z]{12}$/.test(id) && named === 1, JSON.stringify([id, named]));

const thrown = [];
for (const how of [{ lines: 1 }, { answers: 2 }]) {
  await plant(how);
  const hit = await send("/login");
  const reference = hit.headers.get("ident-request");
  const cause = "answers" in how ? "javascript: Error" : "panic";
  thrown.push([hit.status, /^[a-z]{12}$/.test(reference), logged(JSON.stringify({ request: reference, status: 500, cause })), (await send("/login")).status]);
}
row("an_error_of_javascript_is_answered_with_an_id_and_a_line_too", same(thrown, [[500, true, 1, 200], [500, true, 1, 200]]), JSON.stringify(thrown));

const lateMade = await drive.frame("8", 1, secs(), "never", "eight");
await drive.apply("8", lateMade);
const lateBefore = await drive.row("8", 1, secs());
const queuedBefore = (await queued()).length;
const lateAsked = good("the late purge", await send("/followups/purge/8", {}, HAND)).body;
const lateSent = (await queued()).slice(queuedBefore);
const latePurge = Buffer.concat([Buffer.from([2]), Buffer.from(lateMade.at.split("/")[1], "base64url")]);
const expiredPurge = await deliver([message("p-late", seal(latePurge, { at: now - 90_000 }))]);
const stillThere = await drive.row("8", 1, secs());
const sweptLate = await event(cron, now);
const lateAfter = await drive.row("8", 1, secs());
row(
  "a_purge_lost_after_a_day_is_carried_out_by_the_sweep",
  lateAsked === "Ok(())" && lateSent.length === 1 && same(expiredPurge, answer(["p-late"])) && sweptLate === "ok" && same([lateBefore, stillThere, lateAfter], ["1 eight", "1 eight", "none"]),
  JSON.stringify([lateAsked, lateSent.length, expiredPurge, sweptLate, lateBefore, stillThere, lateAfter]),
);

const log = site.log();
const forms = bodies.flatMap((body) => [body, Buffer.from(body, "base64url").toString("base64"), Buffer.from(body, "base64url").toString("hex")]);
const leaked = [...tokens, "@example.com", "gate@example.org", ...Object.values(secrets), ...forms].filter((text) => log.includes(text));
row("no_line_of_the_log_holds_a_mail", leaked.length === 0 && tokens.length === 6 && logged("a mail was not sent: E_DELIVERY_FAILED") === 4, `${leaked.length} of them`);
await site.stop();
end();
