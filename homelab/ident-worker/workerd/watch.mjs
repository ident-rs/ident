// The deployed entry module, with what Cloudflare's edge and bindings do in place of theirs.
import entry, * as shipped from "./entry.mjs";

let unwraps = 0;
const { unwrapKey } = SubtleCrypto.prototype;
SubtleCrypto.prototype.unwrapKey = function (...args) {
  unwraps += 1;
  return unwrapKey.apply(this, args);
};

const { now } = Date;
const Answer = Response;
const planted = (what) => {
  if (!events[what]) return;
  events[what] -= 1;
  throw new TypeError(`planted: ${what}`);
};
globalThis.Response = new Proxy(Answer, { construct: (_, args) => (planted("answers"), new Answer(...args)) });
const { log } = console;
console.log = (...said) => (planted("lines"), log(...said));
const alarms = new Map();
const hex = (value) => (value instanceof ArrayBuffer ? [...new Uint8Array(value)].map((byte) => byte.toString(16).padStart(2, "0")).join("") : value);
let events = {};
const mails = [];
const mail = {
  async send(message) {
    const how = events.mails?.[message.to];
    if (how?.startsWith("E_")) throw Object.assign(new Error(JSON.stringify(message)), { code: how });
    if (how === "panic") {
      globalThis.identPanic("planted");
      return new Promise(() => {});
    }
    mails.push(message);
    return { messageId: String(mails.length) };
  },
};
// R2 as documented: nothing of an upload is there before `complete`, and each part but the last has one length of at least 5 MiB
const bucket = { objects: new Map(), uploads: [] };
const failing = (call) => {
  if (events.bucket === call) throw new Error(`planted: ${call}`);
};
const backups = {
  async get(name) {
    failing("get");
    const bytes = bucket.objects.get(name);
    return bytes ? { arrayBuffer: async () => bytes.slice().buffer } : null;
  },
  async put(name, bytes) {
    failing("put");
    bucket.objects.set(name, bytes.slice());
    return { key: name };
  },
  async list({ prefix }) {
    failing("list");
    return { objects: [...bucket.objects.keys()].filter((key) => key.startsWith(prefix)).sort().map((key) => ({ key })), truncated: false };
  },
  async delete(name) {
    failing("delete");
    bucket.objects.delete(name);
  },
  async createMultipartUpload(name) {
    failing("createMultipartUpload");
    const [parts, told] = [[], { name, ended: "open" }];
    bucket.uploads.push(told);
    return {
      async uploadPart(partNumber, bytes) {
        failing("uploadPart");
        parts[partNumber - 1] = bytes.slice();
        return { partNumber, etag: `etag-${partNumber}` };
      },
      async complete(given) {
        failing("complete");
        const sizes = parts.map((part) => part.length);
        const whole = given.every(({ partNumber, etag }, at) => partNumber === at + 1 && etag === `etag-${partNumber}`) && given.length === parts.length;
        if (!whole || sizes.slice(0, -1).some((size) => size < 5_242_880 || size !== sizes[0])) throw new Error("complete: the parts are refused");
        bucket.objects.set(name, new Uint8Array(await new Blob(parts).arrayBuffer()));
        told.ended = "complete";
      },
      async abort() {
        told.ended = "aborted";
      },
    };
  },
};
let limiters = {};
const asked = [];
const limiter = ({ name, simple }, how) => {
  const counts = new Map();
  const limit = async (what) => {
    asked.push([name, what]);
    if (how === "throw") throw new Error("planted");
    if (how === "odd") return {};
    counts.set(what.key, (counts.get(what.key) ?? 0) + 1);
    return { success: counts.get(what.key) <= simple.limit };
  };
  return [name, { limit }];
};
const waits = [];
const holding = (ctx, path) => ({
  waitUntil(work) {
    const wait = { path, settled: false };
    waits.push(wait);
    work.finally(() => (wait.settled = true));
    ctx.waitUntil(work);
  },
});
const held = [];
const together = (answer) => {
  if (!events.together) return answer;
  return new Promise((resolve) => {
    held.push(() => resolve(answer));
    if (held.length < events.together) return;
    events.together = 0;
    for (const free of held.splice(0)) free();
  });
};
const watched = (Shipped) =>
  class extends Shipped {
    asked = 0;
    rung() {
      const id = this.state.id.toString();
      if (!alarms.has(id)) alarms.set(id, { ended: 0, failed: 0 });
      return alarms.get(id);
    }
    async alarm() {
      try {
        await super.alarm();
        this.rung().ended += 1;
      } catch (error) {
        this.rung().failed += 1;
        throw error;
      }
    }
    async upkeep({ sql = [], ring = false }) {
      const { storage } = this.state;
      const seen = sql.map((statement) => [...storage.sql.exec(statement).raw()].map((row) => row.map(hex)));
      const answer = { seen, alarm: await storage.getAlarm(), ...this.rung() };
      if (ring) await storage.setAlarm(now());
      return Response.json(answer);
    }
    fetch(request) {
      if (new URL(request.url).pathname === "/gate/upkeep") return request.json().then((how) => this.upkeep(how));
      if (new URL(request.url).pathname === "/gate/look") {
        const held = this.state.storage.sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB '_cf_*' ORDER BY name");
        return Response.json({ asked: this.asked, tables: [...held].map((table) => table.name) });
      }
      this.asked += 1;
      return super.fetch(request);
    }
  };
export const IdentAccount = watched(shipped.IdentAccount);
export const IdentPasskeys = watched(shipped.IdentPasskeys);
export const IdentDirectory = watched(shipped.IdentDirectory);
export const IdentProvider = class extends watched(shipped.IdentProvider) {
  async fetch(request) {
    const answer = await super.fetch(request);
    if (events.slow) await new Promise((resolve) => setTimeout(resolve, events.slow));
    return together(answer);
  }
};
const near = [];
const placed = (env) =>
  ["ACCOUNTS", "PASSKEYS", "DIRECTORY", "PROVIDER"].map((binding) => {
    const get = (id, how) => {
      near.push([binding, how ?? null]);
      return env[binding].get(id, how);
    };
    return [binding, { idFromName: (name) => env[binding].idFromName(name), get }];
  });
const given = (env, changes) => {
  const changed = { ...env, ...Object.fromEntries(placed(env)), MAIL: mail, BACKUPS: backups, ...limiters };
  for (const [name, value] of Object.entries({ ...events.always, ...changes })) {
    if (value === null) delete changed[name];
    else changed[name] = value;
  }
  return changed;
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/gate/unwraps") return new Response(String(unwraps));
    if (url.pathname === "/gate/near") return Response.json(near);
    if (url.pathname === "/gate/held") return Response.json(waits);
    if (url.pathname === "/gate/bucket" && request.method === "POST") {
      for (const [name, text] of Object.entries(await request.json())) bucket.objects.set(name, Uint8Array.fromBase64(text, { alphabet: "base64url" }));
      return new Response();
    }
    if (url.pathname === "/gate/bucket") return Response.json({ uploads: bucket.uploads, objects: Object.fromEntries([...bucket.objects].map(([name, bytes]) => [name, bytes.toBase64()])) });
    if (url.pathname === "/gate/mails") return Response.json(mails);
    const looked = /^\/gate\/account\/(.+)$/.exec(url.pathname)?.[1];
    if (looked) return env.ACCOUNTS.get(env.ACCOUNTS.idFromName(looked)).fetch("https://object/gate/look");
    const [, binding, name] = /^\/gate\/upkeep\/([A-Z]+)\/(.+)$/.exec(url.pathname) ?? [];
    if (binding) return env[binding].get(env[binding].idFromName(name)).fetch("https://object/gate/upkeep", { method: "POST", body: request.body });
    if (url.pathname === "/gate/clock") {
      const at = Number(await request.text());
      Date.now = () => at;
      return new Response();
    }
    if (url.pathname === "/gate/events") {
      events = await request.json();
      return new Answer();
    }
    if (url.pathname === "/gate/limits") {
      if (request.method === "GET") return Response.json(asked);
      const { declared, how } = await request.json();
      limiters = Object.fromEntries(declared.map((one) => limiter(one, how)));
      return new Response();
    }
    const headers = new Headers(request.headers);
    const [origin, changes, address] = ["x-gate-origin", "x-gate-env", "x-gate-address"].map((name) => {
      const value = headers.get(name);
      headers.delete(name);
      return value;
    });
    if (address !== "none") headers.set("cf-connecting-ip", address ?? "192.0.2.7");
    const at = `${origin ?? "https://id.example.org"}${url.pathname}${url.search}`;
    const { method, body } = request;
    return entry.fetch(new Request(at, { method, headers, body, redirect: "manual" }), given(env, JSON.parse(changes)), holding(ctx, url.pathname));
  },
  scheduled(event, env, ctx) {
    const ended = entry.scheduled(event, given(env, events.env), ctx);
    if (events.panic) globalThis.identPanic("planted");
    return ended;
  },
  queue: (batch, env, ctx) => entry.queue(batch, given(env, events.env), ctx),
};
