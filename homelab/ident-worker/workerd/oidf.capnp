using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "oidf", worker = .oidf),
    (name = "clock", worker = .clock),
    (name = "queue", worker = .queue),
    (name = "suite", network = (allow = ["local"], tlsOptions = (trustedCertificates = [embed "ca.crt"]))),
    (name = "objects", disk = (writable = true)),
  ],
  sockets = [
    (name = "oidf", address = "127.0.0.1:9080", http = (forwardedProtoHeader = "X-Forwarded-Proto"), service = "oidf"),
    (name = "clock", address = "127.0.0.1:9082", http = (), service = "clock"),
  ],
);

const oidf :Workerd.Worker = (
  modules = [
    (name = "entry.mjs", esModule = embed "worker/entry.mjs"),
    (name = "guard.mjs", esModule = embed "worker/guard.mjs"),
    (name = "pages.mjs", esModule = embed "worker/pages.mjs"),
    (name = "index.js", esModule = embed "worker/index.js"),
    (name = "index_bg.wasm", wasm = embed "worker/index_bg.wasm"),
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
    (name = "LOGOUTS", queue = "queue"),
    (name = "IDENT_ISSUER", fromEnvironment = "IDENT_ISSUER"),
    (name = "IDENT_RP_ID", fromEnvironment = "IDENT_RP_ID"),
    (name = "IDENT_SERVICE_NAME", fromEnvironment = "IDENT_SERVICE_NAME"),
    (name = "IDENT_CLIENTS", fromEnvironment = "IDENT_CLIENTS"),
    (name = "IDENT_KEK_1", fromEnvironment = "IDENT_KEK_1"),
    (name = "IDENT_PEPPERS", fromEnvironment = "IDENT_PEPPERS"),
    (name = "IDENT_SETUP_DIGEST", fromEnvironment = "IDENT_SETUP_DIGEST"),
  ],
  globalOutbound = "suite",
);

const clock :Workerd.Worker = (
  modules = [(name = "clock.mjs", esModule = embed "clock.mjs")],
  compatibilityDate = "2026-11-20",
  compatibilityFlags = ["service_binding_extra_handlers"],
  bindings = [(name = "SHIP", service = "oidf")],
);

const queue :Workerd.Worker = (
  modules = [(name = "queue.mjs", esModule = embed "queue.mjs")],
  compatibilityDate = "2026-11-20",
  compatibilityFlags = ["service_binding_extra_handlers"],
  bindings = [(name = "OIDF", service = "oidf")],
);
