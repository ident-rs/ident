using Workerd = import "/workerd/workerd.capnp";
using Test = import "workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "ship", worker = .ship),
    (name = "hand", worker = .hand),
    (name = "clock", worker = .clock),
    (name = "hasher", worker = .hasher),
    (name = "objects", disk = (writable = true)),
  ],
  sockets = [
    (name = "ship", address = "127.0.0.1:47002", http = (), service = "ship"),
    (name = "hand", address = "127.0.0.1:47003", http = (), service = "hand"),
    (name = "clock", address = "127.0.0.1:47004", http = (), service = "clock"),
    (name = "hasher", address = "127.0.0.1:47005", http = (), service = "hasher"),
  ],
);

const ship :Workerd.Worker = (
  modules = [
    (name = "watch.mjs", esModule = embed "watch.mjs"),
    (name = "entry.mjs", esModule = embed "entry.mjs"),
    (name = "guard.mjs", esModule = embed "guard.mjs"),
    (name = "pages.mjs", esModule = embed "pages.mjs"),
    (name = "index.js", esModule = embed "index.js"),
    (name = "index_bg.wasm", wasm = embed "index_bg.wasm"),
  ],
  compatibilityDate = "2026-11-20",
  compatibilityFlags = ["webcrypto_modern_algorithms", "global_fetch_strictly_public"],
  durableObjectNamespaces = [
    (className = "IdentAccount", uniqueKey = "IdentAccount", enableSql = true),
    (className = "IdentPasskeys", uniqueKey = "IdentPasskeys", enableSql = true),
    (className = "IdentDirectory", uniqueKey = "IdentDirectory", enableSql = true),
    (className = "IdentProvider", uniqueKey = "IdentProvider", enableSql = true),
  ],
  durableObjectStorage = (localDisk = "objects"),
  bindings = [
    (name = "ACCOUNTS", durableObjectNamespace = "IdentAccount"),
    (name = "PASSKEYS", durableObjectNamespace = "IdentPasskeys"),
    (name = "DIRECTORY", durableObjectNamespace = "IdentDirectory"),
    (name = "PROVIDER", durableObjectNamespace = "IdentProvider"),
    (name = "FOLLOWUPS", queue = "clock"),
    (name = "LOGOUTS", queue = "clock"),
    (name = "OPERATOR_ANSWERS", queue = "clock"),
    (name = "HASHER", service = "hasher"),
    (name = "IDENT_MAIL_FROM", fromEnvironment = "IDENT_MAIL_FROM"),
    (name = "IDENT_NEAR", fromEnvironment = "IDENT_NEAR"),
    (name = "IDENT_ISSUER", fromEnvironment = "IDENT_ISSUER"),
    (name = "IDENT_RP_ID", fromEnvironment = "IDENT_RP_ID"),
    (name = "IDENT_SERVICE_NAME", fromEnvironment = "IDENT_SERVICE_NAME"),
    (name = "IDENT_CLIENTS", fromEnvironment = "IDENT_CLIENTS"),
    (name = "IDENT_KEK_1", fromEnvironment = "IDENT_KEK_1"),
    (name = "IDENT_PEPPERS", fromEnvironment = "IDENT_PEPPERS"),
    (name = "IDENT_SETUP_DIGEST", fromEnvironment = "IDENT_SETUP_DIGEST"),
  ],
  globalOutbound = "clock",
);

const hasher :Workerd.Worker = (
  modules = [
    (name = "hash-watch.mjs", esModule = embed "hash-watch.mjs"),
    (name = "hasher-entry.mjs", esModule = embed "hasher-entry.mjs"),
    (name = "guard.mjs", esModule = embed "guard.mjs"),
    (name = "index.js", esModule = embed "index.js"),
    (name = "index_bg.wasm", wasm = embed "index_bg.wasm"),
  ],
  compatibilityDate = "2026-11-20",
  bindings = [
    (name = "IDENT_PEPPER_1", fromEnvironment = "IDENT_PEPPER_1"),
    (name = "IDENT_PEPPER_2", fromEnvironment = "IDENT_PEPPER_2"),
  ],
);

const hand :Workerd.Worker = (
  modules = Test.modules,
  compatibilityDate = "2026-11-20",
  compatibilityFlags = ["webcrypto_modern_algorithms"],
  bindings = [
    (name = "ACCOUNTS", durableObjectNamespace = (className = "IdentAccount", serviceName = "ship")),
    (name = "PASSKEYS", durableObjectNamespace = (className = "IdentPasskeys", serviceName = "ship")),
    (name = "DIRECTORY", durableObjectNamespace = (className = "IdentDirectory", serviceName = "ship")),
    (name = "PROVIDER", durableObjectNamespace = (className = "IdentProvider", serviceName = "ship")),
    (name = "FOLLOWUPS", queue = "clock"),
    (name = "IDENT_KEK_1", fromEnvironment = "IDENT_KEK_1"),
  ],
  globalOutbound = "clock",
);

const clock :Workerd.Worker = (
  modules = [(name = "clock.mjs", esModule = embed "clock.mjs")],
  compatibilityDate = "2026-11-20",
  compatibilityFlags = ["service_binding_extra_handlers"],
  bindings = [(name = "SHIP", service = "ship")],
);
