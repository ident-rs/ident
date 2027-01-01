import { PANIC, durable, fail, guard, rust } from "./guard.mjs";
import pages from "./pages.mjs";

// What an error says of itself may hold what was asked, so the line has its name alone.
const failed = (id, e) => {
  console.log(JSON.stringify({ request: id, status: 500, cause: e === PANIC ? "panic" : `javascript: ${e?.name ?? typeof e}` }));
  return new Response("panic", { status: 500, headers: id ? { "ident-request": id } : {} });
};

export default {
  fetch: (request, env, ctx) => {
    const told = {};
    const answer = guard(() => rust.serve(request, env, ctx, pages, told), (e) => failed(told.request, e));
    ctx.waitUntil(answer.catch(() => {}));
    return answer;
  },
  scheduled: (event, env, ctx) => guard(() => rust.scheduled(event.cron, event.scheduledTime, env, ctx), fail),
  queue: (batch, env, ctx) => guard(() => rust.queue(batch, env, ctx), fail),
};
export const IdentAccount = durable("IdentAccount", rust.object);
export const IdentPasskeys = durable("IdentPasskeys", rust.object);
export const IdentDirectory = durable("IdentDirectory", rust.object);
export const IdentProvider = durable("IdentProvider", rust.object);
