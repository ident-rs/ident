// node deploy.mjs <pages> <out> <hasher>
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [pages, out, hashing] = process.argv.slice(2);
const manifest = readFileSync(join(pages, "manifest.json"), "utf8");
const written = ({ file, type }) => {
  const bytes = readFileSync(join(pages, file));
  return type.startsWith("text/") ? JSON.stringify(bytes.toString()) : `Uint8Array.fromBase64("${bytes.toString("base64")}")`;
};
const files = JSON.parse(manifest).map((entry) => `${JSON.stringify(entry.file)}: ${written(entry)}`);
writeFileSync(join(out, "pages.mjs"), `export default { manifest: ${JSON.stringify(manifest)}, files: {\n${files.join(",\n")}\n} };\n`);

const objects = { ACCOUNTS: "IdentAccount", PASSKEYS: "IdentPasskeys", DIRECTORY: "IdentDirectory", PROVIDER: "IdentProvider" };
const constant = (file, name) => {
  const lines = [...readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8").matchAll(new RegExp(`^pub const ${name}: (?:&str|u32) = (.*);$`, "gm"))];
  if (lines.length !== 1) throw new Error(`src/${file} has ${lines.length} lines of ${name}, not one`);
  return JSON.parse(lines[0][1]);
};
const crons = ["KEYS_CRON", "BACKUP_CRON"].map((name) => constant("cron.rs", name));
const queue = constant("followups.rs", "FOLLOWUP_QUEUE");
const logouts = constant("logouts.rs", "LOGOUT_QUEUE");
const commands = constant("operator.rs", "COMMAND_QUEUE");
const namespace = (binding) => String((createHash("sha256").update(binding).digest().readUInt32BE() >>> 1) + 1);
const limits = [
  ["LIMIT_LOGIN", 30, 60],
  ["LIMIT_ENROL", 30, 60],
  ["LIMIT_RECOVER", 5, 60],
  ["LIMIT_ACCOUNT", 120, 60],
  ["LIMIT_DEVICE", 5, 60],
  ["LIMIT_AUTHORIZE", 60, 60],
  ["LIMIT_DEVICE_AUTHORIZATION", 10, 60],
  ["LIMIT_TOKEN", 120, 60],
  ["LIMIT_END_SESSION", 60, 60],
  ["LIMIT_HEALTH", 10, 60],
  ["LIMIT_LOGO", 1200, 60],
];
const ratelimits = limits.map(([binding, requests, window]) => ({ name: binding, namespace_id: namespace(binding), simple: { limit: requests, period: window } }));
const module = {
  main: "entry.mjs",
  compatibility_date: "2026-11-20",
  no_bundle: true,
  rules: [
    { type: "ESModule", globs: ["*.mjs", "*.js"] },
    { type: "CompiledWasm", globs: ["*.wasm"], fallthrough: false },
  ],
  workers_dev: false,
  preview_urls: false,
  observability: { enabled: true, redact_query_string: true, logs: { enabled: true, invocation_logs: false }, traces: { enabled: false } },
};
const hasher = { name: "ident-hasher", ...module };
const config = {
  ...module,
  compatibility_flags: ["webcrypto_modern_algorithms", "global_fetch_strictly_public"],
  services: [{ binding: "HASHER", service: hasher.name }],
  triggers: { crons },
  queues: {
    producers: [
      { binding: "FOLLOWUPS", queue },
      { binding: "LOGOUTS", queue: logouts },
      { binding: "OPERATOR_ANSWERS", queue: constant("operator.rs", "ANSWER_QUEUE") },
    ],
    consumers: [
      { queue, max_batch_size: 10, max_batch_timeout: 1, max_retries: constant("followups.rs", "FOLLOWUP_RETRIES"), retry_delay: constant("followups.rs", "FOLLOWUP_RETRY_SECS") },
      { queue: logouts, max_batch_size: constant("logouts.rs", "LOGOUT_BATCH"), max_batch_timeout: 1, max_retries: constant("logouts.rs", "LOGOUT_RETRIES"), retry_delay: constant("logouts.rs", "LOGOUT_RETRY_SECS") },
      { queue: commands, max_batch_size: 1, max_batch_timeout: 1, max_concurrency: 1, max_retries: constant("operator.rs", "COMMAND_RETRIES"), retry_delay: constant("operator.rs", "COMMAND_RETRY_SECS") },
    ],
  },
  ratelimits,
  durable_objects: { bindings: Object.entries(objects).map(([name, class_name]) => ({ name, class_name })) },
  exports: Object.fromEntries(Object.values(objects).map((name) => [name, { type: "durable-object", storage: "sqlite" }])),
};
writeFileSync(join(out, "wrangler.json"), `${JSON.stringify(config, null, 2)}\n`);
mkdirSync(hashing, { recursive: true });
writeFileSync(join(hashing, "wrangler.json"), `${JSON.stringify(hasher, null, 2)}\n`);
