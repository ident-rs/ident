"""The node of mise.lock: the one that runs Wrangler builds the pages and runs the tests too."""

load("@toml.bzl", "toml")

def _node_impl(ctx):
    [tool] = toml.decode(ctx.read(ctx.attr.lock))["tools"]["node"]
    pin = tool["platforms.linux-x64"]
    ctx.download_and_extract(
        pin["url"],
        sha256 = pin["checksum"].removeprefix("sha256:"),
        strip_prefix = pin["url"].split("/")[-1].removesuffix(".tar.gz"),
    )
    ctx.file("BUILD.bazel", 'exports_files(["bin/node"])')

node = repository_rule(
    implementation = _node_impl,
    attrs = {"lock": attr.label(default = "//:mise.lock")},
)
