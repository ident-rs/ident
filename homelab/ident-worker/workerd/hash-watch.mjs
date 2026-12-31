// What the binding HASHER of the main Worker reaches: the hashing Worker, watched, or an answer in its place.
import Shipped from "./hasher-entry.mjs";
import { initSync } from "./index.js";

const asked = [];
const crossed = { frames: [], replies: [] };
let how = "none";
const tag = (length) => new Uint8Array(length).fill(1);
const instead = {
  throw: () => Promise.reject(new Error("planted")),
  short: () => tag(33),
  long: () => tag(35),
  bare: () => tag(34).slice(2),
  empty: () => tag(0),
  text: () => "\u0001".repeat(34),
  nothing: () => undefined,
  missing: () => new Uint8Array([1, 2]),
  silent: () => new Promise((resolve) => setTimeout(() => resolve(tag(34)), 15_000)),
};
export default class extends Shipped {
  async hash(frame) {
    asked.push(frame.length);
    crossed.frames.push([...frame]);
    const reply = await (how === "none" ? super.hash(frame) : instead[how]());
    if (reply instanceof Uint8Array) crossed.replies.push([...reply]);
    return reply;
  }
  async fetch(request) {
    const { pathname } = new URL(request.url);
    if (pathname === "/gate/asked") return Response.json(asked);
    if (pathname === "/gate/crossed") return Response.json(crossed);
    if (pathname === "/gate/how") {
      how = await request.text();
      return new Response();
    }
    if (pathname === "/gate/hash") {
      const reply = await super.hash(await request.bytes());
      return new Response(reply, { headers: { "x-gate-memory": initSync().memory.buffer.byteLength } });
    }
    return super.fetch(request);
  }
}
