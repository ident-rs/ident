import { durable, guard, rust } from "./guard.mjs";

const givenOut = [];
for (const call of ["exportKey", "decrypt"]) {
  const real = SubtleCrypto.prototype[call];
  SubtleCrypto.prototype[call] = function (...args) {
    givenOut.push(call === "exportKey" ? `${call} ${args[1].type}` : call);
    return real.apply(this, args);
  };
}

export default {
  fetch: (request, env, ctx) => (new URL(request.url).pathname === "/given-out" ? Response.json(givenOut) : guard(() => rust.fetch(request, env, ctx))),
};
// SQLite may not grow the database by more pages than that, so what is refused is its own SQLITE_FULL.
export const ConformanceObject = class extends durable("conformance", rust.gate_object) {
  async fetch(request) {
    if (new URL(request.url).pathname !== "/room") return super.fetch(request);
    const { sql } = this.state.storage;
    sql.setMaxPageCountForTest(sql.databaseSize / 4_096 + Number(await request.text()));
    return new Response();
  }
};
