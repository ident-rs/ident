"""One crate of the workspace, with its tests, and what is built of the pages."""

load("@crates//:defs.bzl", "all_crate_deps")
load("@features//:defs.bzl", "FEATURES", "OPTIONAL", "SHIPPED", "VERSION")
load("@rules_rust//cargo:defs.bzl", "extract_cargo_lints")
load("@rules_rust//rust:defs.bzl", "rust_binary", "rust_library", "rust_test")

NODE = "@nodejs//:bin/node"

# otherwise node follows Bazel's links out to files that nothing declares
PRESERVE = "--preserve-symlinks --preserve-symlinks-main"

def with_external(name, deps, features):
    """`deps` and what else [dependencies] of the crate `name`, which this package is, has, of the optional crates those that `features` turn on."""
    optional = [d for d, by in OPTIONAL[name].items() if any([feature in by for feature in features])]
    found = [str(Label(d)) for d in all_crate_deps(normal = True)] + [str(native.package_relative_label(d)) for d in deps + optional]
    return {d: None for d in found}.keys()

def ident_crate(name, deps = [], dev_deps = [], bins = {}, bin_features = None, test_data = [], without = []):
    """The library, its binaries, its unit tests as `<name>_unit` and tests/it as `<name>_it`.

    The features and the crates of others come from Cargo.toml: every feature here, and for wasm those of the Worker that ships.

    Args:
      name: the crate's
      deps: the crates of this workspace under [dependencies]
      dev_deps: those under [dev-dependencies] alone
      bins: the binaries, each name with its path
      bin_features: the features of the binaries, which then have a library of their own, `<name>_bins`; every one if not given
      test_data: what the tests read outside tests/ and vectors/
      without: crates of others that are optional, each with a feature of its name; for each, the library is built without either and tested again, as `<name>_without_<crate>`
    """
    extract_cargo_lints(
        name = name + "_lints",
        manifest = "Cargo.toml",
        workspace = "//:Cargo.toml",
    )
    srcs = native.glob(["src/**/*.rs"], exclude = bins.values())
    own, deps = deps, with_external(name, deps, FEATURES[name])
    dev = [d for d in [str(native.package_relative_label(d)) for d in dev_deps + all_crate_deps(normal_dev = True)] if d not in deps]
    common = _features(name)
    _tested(name, name, srcs, deps, dev, test_data, common, with_external(name, own, SHIPPED.get(name, [])))
    lib = name
    if bin_features:
        lib, deps = name + "_bins", with_external(name, own, bin_features)
        common = dict(common, crate_features = bin_features, version = VERSION)
        rust_library(
            name = lib,
            crate_name = name.replace("-", "_"),
            srcs = srcs,
            deps = deps,
            **common
        )
    for bin, path in bins.items():
        rust_binary(
            name = bin,
            srcs = [path],
            crate_root = path,
            deps = [":" + lib] + deps,
            **common
        )
    for off in without:
        # its alias and its versioned label; the tests may use the crate, the library cannot name it
        crate = [d for d in deps if Label(d).name == off or Label(d).name.startswith(off + "-")]
        if not crate or off not in FEATURES[name]:
            fail("%s has no optional crate %s with a feature of its name" % (name, off))
        _tested(name + "_without_" + off, name, srcs, [d for d in deps if d not in crate], dev + crate, test_data, _features(name, off))

def _features(name, off = None):
    """What every target of the crate `name` is built with, the feature `off` apart."""
    return dict(edition = "2024", lint_config = ":" + name + "_lints", crate_features = select({
        "@platforms//cpu:wasm32": [f for f in SHIPPED.get(name, []) if f != off],
        "//conditions:default": [f for f in FEATURES[name] if f != off],
    }))

def _tested(target, name, srcs, deps, dev, test_data, common, shipped = None):
    """The library of the crate `name` as `target`, with `<target>_unit` and `<target>_it`; for wasm it needs `shipped`, if that is given."""
    rust_library(
        name = target,
        crate_name = name.replace("-", "_"),
        srcs = srcs,
        visibility = ["//visibility:public"],
        deps = deps if shipped == None else select({"@platforms//cpu:wasm32": shipped, "//conditions:default": deps}),
        **common
    )

    # what the tests read, as they are compiled and as they run; some start node
    data = native.glob(["tests/**"], exclude = ["tests/**/*.rs"], allow_empty = True) + ["//:vectors", NODE] + test_data
    test = dict(
        common,
        data = data,
        compile_data = data,
        env = {"PATH": "../%s/bin:/usr/bin:/bin" % Label(NODE).workspace_name},
        rustc_env = {"CARGO_MANIFEST_DIR": "/proc/self/cwd/" + native.package_name()},
    )
    shared = native.glob(["tests/**/*.rs"], allow_empty = True)
    rust_test(
        name = target + "_unit",
        crate = ":" + target,
        deps = dev,
        **dict(test, compile_data = data + shared)
    )
    if native.glob(["tests/it/main.rs"], allow_empty = True):
        rust_test(
            name = target + "_it",
            srcs = shared,
            crate_root = "tests/it/main.rs",
            deps = [":" + target] + deps + dev,
            **test
        )

def _pages_impl(ctx):
    out = ctx.actions.declare_directory(ctx.label.name)
    ctx.actions.run(
        executable = ctx.executable._node,
        arguments = [ctx.file.build.path, out.path, ctx.file.packages.path],
        env = {"NODE_OPTIONS": PRESERVE},
        inputs = ctx.files.srcs + [ctx.file.build, ctx.file.packages],
        outputs = [out],
        mnemonic = "Pages",
    )
    return [DefaultInfo(files = depset([out]), runfiles = ctx.runfiles([out]))]

# the directory that homelab/ui/tools/build.mjs writes; its files are named by what they hold
pages = rule(
    implementation = _pages_impl,
    attrs = {
        "build": attr.label(allow_single_file = True),
        "packages": attr.label(allow_single_file = True),
        "srcs": attr.label_list(allow_files = True),
        "_node": attr.label(allow_single_file = True, cfg = "exec", default = NODE, executable = True),
    },
)

def _node_modules_impl(ctx):
    return [DefaultInfo(runfiles = ctx.runfiles(symlinks = {ctx.label.package + "/node_modules": ctx.file.packages}))]

# `packages` as the folder node_modules of this package, where node and tsc look for them
node_modules = rule(
    implementation = _node_modules_impl,
    attrs = {"packages": attr.label(allow_single_file = True)},
)
