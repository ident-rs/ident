import wasm from "./index_bg.wasm";
import * as rust from "./index.js";

if (typeof rust.__wbg_reset_state !== "function") {
  throw new Error("index.js has no __wbg_reset_state: wasm-bindgen ran without --experimental-reset-state-function");
}

const PANIC = new Error("rust panic");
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
addEventListener("error", (event) => {
  console.error(`error: ${event.error}`);
  if (trap(event.error)) poison(era);
});
rust.initSync({ module: wasm });

export const guard = async (call, panicked = () => new Response("panic", { status: 500 })) => {
  const seen = era;
  let fail;
  const gone = new Promise((_, no) => (fail = no));
  waiting.set(fail, seen);
  try {
    return await Promise.race([call(), gone]);
  } catch (e) {
    if (e !== PANIC && !trap(e)) throw e;
    poison(seen);
    return panicked(PANIC);
  } finally {
    waiting.delete(fail);
  }
};

export const fail = (panic) => {
  throw panic;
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
