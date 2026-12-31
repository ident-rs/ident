import { WorkerEntrypoint } from "cloudflare:workers";
import { fail, guard, rust } from "./guard.mjs";

export default class extends WorkerEntrypoint {
  hash(frame) {
    return guard(() => rust.hash(frame, this.env), fail);
  }
  fetch() {
    return new Response(null, { status: 404 });
  }
}
