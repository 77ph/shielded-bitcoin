#!/usr/bin/env python3
"""Every path dependency of a published crate is published too (docs/RELEASES.md).

Reads the folders scripts/publish-crates.sh publishes, one per line, on stdin
(`scripts/publish-crates.sh --folders`), and the workspace from `cargo metadata`. A crate
that joins the tree as a dependency of a published one but is missing from the list fails
here, on the pull request that brings it in, rather than at the release's check (as
sb-shrincs did after #51). Dev-dependencies count: a published manifest keeps them with
their version, and crates.io refuses a dependency it does not hold.

Prints each dependency the list leaves out and exits 1, or prints the count and exits 0.
"""
import json, os, subprocess, sys

published = {line.strip() for line in sys.stdin if line.strip()}
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--no-deps", "--format-version", "1"]))
root = meta["workspace_root"]

def folder(path):
    return os.path.relpath(path, root)

members = {folder(os.path.dirname(p["manifest_path"])): p for p in meta["packages"]}
missing = []
for f in sorted(published - members.keys()):
    missing.append(f"{f}: in scripts/publish-crates.sh but not a member of the workspace")
for f in sorted(published & members.keys()):
    for d in members[f]["dependencies"]:
        if d.get("path") and folder(d["path"]) not in published:
            kind = f" ({d['kind']})" if d["kind"] else ""
            missing.append(f"{f} depends on {folder(d['path'])}{kind}, "
                           "which scripts/publish-crates.sh does not publish")
if missing:
    print("\n".join(missing))
    sys.exit(1)
print(f"{len(published)} published folders; each path dependency of theirs is among them")
