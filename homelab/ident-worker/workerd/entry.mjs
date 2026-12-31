import { durable, fail, guard, rust } from "./guard.mjs";
import pages from "./pages.mjs";

export default {
  fetch: (request, env, ctx) => {
    const answer = guard(() => rust.serve(request, env, ctx, pages));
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
