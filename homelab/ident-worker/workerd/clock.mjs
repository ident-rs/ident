// Cloudflare's cron and queues to the shipped Worker, and every other host to the test build.
const queued = [];
const asked = [];
const wait = () => new Promise((resolve) => setTimeout(resolve, 20_000));
const line = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n";
const zeros = new Uint8Array(65_536).fill(48);
const ranges = {
  ok: () => new Response(line),
  full: () => new Response(new Uint8Array(262_144).fill(48)),
  away: () => new Response(line, { status: 302, headers: { location: "https://elsewhere.example.org/ok/ABCDE" } }),
  down: () => new Response(line, { status: 307, headers: { location: "http://ranges.example.org/ok/ABCDE" } }),
  broken: () => {
    throw new Error("planted");
  },
  cut: () => new Response(new ReadableStream({ start: (to) => to.enqueue(zeros), pull: (to) => to.error(new Error("planted")) })),
  silent: () => wait().then(() => new Response(line)),
  stalled: () => new Response(new ReadableStream({ start: (to) => to.enqueue(zeros), pull: (to) => wait().then(() => to.close()) })),
  endless: (told) =>
    new Response(
      new ReadableStream({
        pull(to) {
          told.sent = (told.sent ?? 0) + zeros.length;
          to.enqueue(zeros.slice());
        },
        cancel() {
          told.cancelled = true;
        },
      }),
    ),
};
const met = new Set();
const back = ({ url }) => (met.has(url) ? new Response(null, { status: 204 }) : met.add(url) && new Response(line, { status: 503 }));
const elsewhere = async (request, { pathname }) => {
  const told = { url: request.url, method: request.method, headers: [...request.headers], body: await request.text() };
  asked.push(told);
  const how = pathname.split("/")[1];
  if (how === "back") return back(told);
  return ranges[how]?.(told) ?? new Response([204, 304].includes(Number(how)) ? null : line, { status: Number(how) });
};
const deliver = (ship, { queue, messages }) =>
  ship.queue(
    queue,
    messages.map(({ id, attempts, body, text }) => ({ id, attempts, timestamp: new Date(), body: text ?? Uint8Array.fromBase64(body, { alphabet: "base64url" }).buffer })),
  );
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname, searchParams: query } = url;
    if (url.hostname.endsWith(".example.org")) return elsewhere(request, url);
    if (pathname === "/asked") return Response.json(asked);
    if (pathname === "/message" || pathname === "/batch") {
      const text = (bytes) => bytes.toBase64({ alphabet: "base64url", omitPadding: true });
      if (pathname === "/message") queued.push({ format: request.headers.get("x-msg-fmt"), body: text(await request.bytes()) });
      else for (const { contentType, body } of (await request.json()).messages) queued.push({ format: contentType, body: text(Uint8Array.fromBase64(body)) });
      return Response.json({ metadata: { metrics: { backlogCount: queued.length, backlogBytes: 0, oldestMessageTimestamp: 0 } } });
    }
    if (pathname === "/queued") return Response.json(queued);
    if (pathname === "/deliver") {
      const batch = await request.json();
      const { queue } = batch;
      const { outcome, retryBatch, explicitAcks, retryMessages } = await deliver(env.SHIP, batch);
      return Response.json({ outcome, whole: retryBatch.retry, acked: [...explicitAcks], again: retryMessages.map(({ msgId }) => msgId), ...(queue === "operator-commands" ? {} : { waits: retryMessages.map(({ delaySeconds }) => delaySeconds ?? null) }) });
    }
    if (url.protocol === "https:") return elsewhere(request, url);
    const { outcome } = await env.SHIP.scheduled({ cron: query.get("cron"), scheduledTime: new Date(Number(query.get("time"))) });
    return new Response(outcome);
  },
};
