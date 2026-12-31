using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "gate", worker = .gate),
    (name = "objects", disk = (writable = true)),
  ],
  sockets = [(name = "gate", address = "127.0.0.1:47000", http = (), service = "gate")],
);

const modules :List(Workerd.Worker.Module) = [
  (name = "gate-entry.mjs", esModule = embed "gate-entry.mjs"),
  (name = "guard.mjs", esModule = embed "guard.mjs"),
  (name = "index.js", esModule = embed "index.js"),
  (name = "index_bg.wasm", wasm = embed "index_bg.wasm"),
];

const gate :Workerd.Worker = (
  modules = .modules,
  compatibilityDate = "2026-11-20",
  compatibilityFlags = ["experimental", "webcrypto_modern_algorithms"], # for `setMaxPageCountForTest` alone
  durableObjectNamespaces = [(className = "ConformanceObject", uniqueKey = "ident-conformance", enableSql = true)],
  durableObjectStorage = (localDisk = "objects"),
  bindings = [
    (name = "CONFORMANCE", durableObjectNamespace = "ConformanceObject"),
    (name = "IDENT_KEK_1", fromEnvironment = "IDENT_KEK_1"),
    (name = "IDENT_KEK_2", fromEnvironment = "IDENT_KEK_2"),
  ],
);
