"""The packages of a package-lock.json, each with the digest it has there. They are unpacked and nothing of them is run."""

def _fits(pin):
    return all([here in pin.get(of, [here]) for of, here in [("os", "linux"), ("cpu", "x64"), ("libc", "glibc")]])

def _npm_impl(ctx):
    for path, pin in json.decode(ctx.read(ctx.attr.lock))["packages"].items():
        if path and _fits(pin):
            # those of DefinitelyTyped are packed under their own name
            ctx.download_and_extract(
                pin["resolved"],
                integrity = pin["integrity"],
                output = path,
                strip_prefix = path.split("/")[-1] if "/@types/" in path else "package",
            )
    ctx.file("BUILD.bazel", 'exports_files(["node_modules"])')

npm = repository_rule(
    implementation = _npm_impl,
    attrs = {"lock": attr.label(mandatory = True)},
)
