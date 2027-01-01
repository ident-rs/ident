import wasm from "./index_bg.wasm";
import * as rust from "./index.js";

if (typeof rust.__wbg_reset_state !== "function") {
  throw new Error("index.js has no __wbg_reset_state: wasm-bindgen ran without --experimental-reset-state-function");
}

export const PANIC = new Error("rust panic");
const trap = (e) => e instanceof WebAssembly.RuntimeError || (e instanceof RangeError && e.message.startsWith("Maximum call stack size exceeded"));
const waiting = new Map();
let era = 0;

const abort = (born) => {
  for (const [fail, seen] of waiting) if (seen === born) fail(PANIC);
};
const poison = (born) => {
  abort(born);
  if (era === born) {
    rust.__wbg_reset_state();
    era += 1;
  }
};
globalThis.identPanic = (message) => {
  console.error(`panic: ${message}`);
  abort(era);
};
// An error that JavaScript threw into a task of the module leaves it as unfit as a trap, and nobody else answers for it.
addEventListener("error", (event) => {
  console.error(`error: ${event.error}`);
  poison(era);
});
rust.initSync({ module: wasm });

const plain = (e) => {
  if (e !== PANIC) throw e;
  return new Response("panic", { status: 500 });
};
export const guard = async (call, failed = plain) => {
  const seen = era;
  let fail;
  const gone = new Promise((_, no) => (fail = no));
  waiting.set(fail, seen);
  try {
    return await Promise.race([call(), gone]);
  } catch (e) {
    if (e !== PANIC && !trap(e)) return failed(e);
    poison(seen);
    return failed(PANIC);
  } finally {
    waiting.delete(fail);
  }
};

export const fail = (e) => {
  throw e;
};

export const durable = (kind, answer) =>
  class {
    constructor(state) {
      this.state = state;
    }
    fetch(request) {
      return guard(() => answer(kind, this.state, request));
    }
    alarm() {
      return guard(() => rust.alarm(this.state), fail);
    }
  };

export { rust };
