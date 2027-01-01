"""What each Cargo.toml says of features: every one, for the tests, and those of the Worker that ships, as cargo resolves them; and the version of all."""

load("@toml.bzl", "toml")

def _shipped(manifests, shared, root):
    """The features that `root`, with none of its own, turns on in the crates of this workspace that it needs."""
    on = {root: {}}
    for _ in range(100):
        before = {name: len(features) for name, features in on.items()}
        for name in on.keys():
            manifest = manifests[name]
            asked = [ask for feature in on[name].keys() for ask in manifest.get("features", {}).get(feature, [])]
            on[name].update({ask: None for ask in asked if ask in manifest.get("features", {})})
            for dep, how in manifest.get("dependencies", {}).items():
                how = how if type(how) == "dict" else {}
                if dep not in manifests or (how.get("optional") and "dep:" + dep not in asked):
                    continue
                base = shared.get(dep, {}) if how.get("workspace") else {}
                features = how.get("features", []) + base.get("features", [])
                features += [ask.split("/")[1] for ask in asked if ask.startswith(dep + "/") or ask.startswith(dep + "?/")]
                if how.get("default-features", base.get("default-features", True)) and "default" in manifests[dep].get("features", {}):
                    features.append("default")
                on.setdefault(dep, {}).update({feature: None for feature in features})
        if before == {name: len(features) for name, features in on.items()}:
            return {name: sorted(features) for name, features in on.items()}
    fail("the features of %s do not settle" % root)

def _features_impl(ctx):
    home, manifests = {}, {}
    for group in ["crates", "homelab"]:
        for crate in ctx.workspace_root.get_child(group).readdir():
            if not crate.get_child("Cargo.toml").exists:
                continue
            if not crate.get_child("BUILD.bazel").exists:
                fail("%s has no BUILD.bazel, so nothing would test it" % crate)
            home[crate.basename] = "//%s/%s" % (group, crate.basename)
            manifests[crate.basename] = toml.decode(ctx.read(crate.get_child("Cargo.toml")))
    workspace = toml.decode(ctx.read(ctx.workspace_root.get_child("Cargo.toml")))["workspace"]
    shared = workspace["dependencies"]
    features = {name: sorted(manifest.get("features", {})) for name, manifest in manifests.items()}
    optional = {
        name: {
            home.get(dep, "@crates//:" + dep): [feature for feature, asks in manifest["features"].items() if "dep:" + dep in asks]
            for dep, how in manifest.get("dependencies", {}).items()
            if type(how) == "dict" and how.get("optional")
        }
        for name, manifest in manifests.items()
    }
    ctx.file("BUILD.bazel")
    ctx.file("defs.bzl", "FEATURES = %s\nOPTIONAL = %s\nSHIPPED = %s\nVERSION = %s\n" % tuple([
        json.encode_indent(said)
        for said in [features, optional, _shipped(manifests, shared, "ident-worker"), workspace["package"]["version"]]
    ]))

features = repository_rule(implementation = _features_impl)
