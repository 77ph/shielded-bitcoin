#!/usr/bin/env bash
# The crates.io copies of shielded-bitcoin's crates, packaged together from the
# committed tree under their published names (docs/RELEASES.md).
#
#   scripts/publish-crates.sh             check: package and build them all, upload nothing
#   scripts/publish-crates.sh --publish   upload (after `cargo login`; the owner's step)
#   scripts/publish-crates.sh --list      the published names
#   scripts/publish-crates.sh --folders   the folders in the tree they come from (CI's publish_list_check.py)
#   VERSION=0.1.0-pre.1 scripts/publish-crates.sh     the check, with the number to be published
#   CARGO="cargo +1.95.0" scripts/publish-crates.sh   a pinned toolchain (Cargo 1.90 or newer)
#   scripts/publish-crates.sh --publish --exclude shbtc-core   further arguments go to cargo publish
#     (after an upload that stopped partway: skip what is already published)
#
# What the copies change, and why:
# - each crate is published under the name below; its library keeps the tree's name (sb_core,
#   sba_replay, vesta_ecc, halo2_proofs), so the code is the repository's;
# - the command line is published twice, as shbtc-cli and as shbtc, so that `cargo install shbtc`
#   installs `sb`;
# - halo2_proofs: the workspace builds it from experiments/halo2_proofs-patched through
#   [patch.crates-io], which no published crate can carry. The fork is published as
#   shbtc-halo2-proofs, and halo2_gadgets (the bytes Cargo.lock pins), whose halo2_proofs would
#   otherwise be upstream's, as shbtc-halo2-gadgets, with that one dependency changed;
# - sba-indexer: no `testing` feature, the test world of other crates' tests;
# - one version for all, the release's; path dependencies carry it; each manifest records the commit;
# - the command line's README: its install lines name the version being published.
# - every other crate's README: packaging/crates/library-README.md, with its description and library name.
set -euo pipefail

# folder in the tree, then the name on crates.io ("-": halo2_gadgets, taken from crates.io)
crates="
crates/sb-primitives shbtc-primitives
crates/sb-core shbtc-core
crates/sb-shrincs shbtc-shrincs
crates/sb-common shbtc-common
crates/sb-circuit shbtc-circuit
crates/sb-indexer shbtc-indexer
crates/sb-wallet shbtc-wallet
crates/sb-ceremony shbtc-ceremony
crates/sb-cli shbtc-cli
crates/sb-cli shbtc
variants/a-halo2/crates/sba-primitives shbtc-halo2-primitives
variants/a-halo2/crates/sba-core shbtc-halo2-core
variants/a-halo2/crates/sba-circuit shbtc-halo2-circuit
variants/a-halo2/crates/sba-indexer shbtc-halo2-indexer
variants/a-halo2/crates/sba-wallet shbtc-halo2-wallet
variants/a-halo2/crates/sba-cli shbtc-halo2-cli
variants/a-halo2/crates/sba-replay shbtc-halo2-replay
experiments/halo2_proofs-patched shbtc-halo2-proofs
experiments/vesta-ecc shbtc-vesta-ecc
- shbtc-halo2-gadgets
"

MODE="${1:-}"
[ $# -gt 0 ] && shift
if [ "$MODE" = "--list" ]; then
  echo "$crates" | awk 'NF { print $2 }'
  exit 0
fi
if [ "$MODE" = "--folders" ]; then
  echo "$crates" | awk 'NF && $1 != "-" { print $1 }' | sort -u
  exit 0
fi
# The check runs under a number that is never published and that no page names, so that a
# copy still carrying another number fails it. An upload needs its number said.
if [ "$MODE" = "--publish" ] && [ -z "${VERSION:-}" ]; then
  echo "give the version to publish: VERSION=x.y.z scripts/publish-crates.sh --publish" >&2
  exit 1
fi
VERSION="${VERSION:-0.0.0-check}"
root="$(git rev-parse --show-toplevel)"
rev="$(git -C "$root" rev-parse HEAD)"
paths="Cargo.toml Cargo.lock packaging/crates $(echo "$crates" | awk 'NF && $1 != "-" { print $1 }' | sort -u)"
# shellcheck disable=SC2086 # one path per word
if [ -n "$(git -C "$root" status --porcelain -- $paths)" ]; then
  echo "uncommitted changes under one of: $paths; commit them first" >&2
  exit 1
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck disable=SC2086 # one path per word
git -C "$root" archive HEAD $paths | tar -x -C "$work"
ws="$work/publish"
mkdir -p "$ws"
cp "$work/Cargo.toml" "$work/Cargo.lock" "$ws/"

python3 - "$work" "$VERSION" "$rev" "$crates" <<'PY'
import hashlib, io, os, re, shutil, sys, tarfile, urllib.request
work, version, rev, spec = sys.argv[1:]
ws = f"{work}/publish"
pairs = [line.split() for line in spec.strip().splitlines()]
repo = "https://github.com/77ph/shielded-bitcoin"

def edit(path, subs):
    p = f"{ws}/{path}"
    s = open(p).read()
    for old, new in subs:
        n = len(re.findall(old, s, flags=re.M))
        if n != 1:
            sys.exit(f"{path}: expected one match of {old!r}, found {n}")
        s = re.sub(old, new, s, flags=re.M)
    open(p, "w").write(s)

def append(path, text):
    open(f"{ws}/{path}", "a").write(text)

def dep(new):
    return f'{{ package = "{new}", path = "{new}", version = "={version}" }}'

source = f'\n[package.metadata.source]\ncommit = "{rev}"\n'
for src, new in pairs:
    if src != "-":
        shutil.copytree(f"{work}/{src}", f"{ws}/{new}")

# halo2_gadgets: the version Cargo.lock pins, checked against the lock's checksum
lock = open(f"{ws}/Cargo.lock").read()
m = re.search(r'^name = "halo2_gadgets"\nversion = "([^"]+)"\n'
              r'source = "registry\+https://github\.com/rust-lang/crates\.io-index"\n'
              r'checksum = "([0-9a-f]{64})"$', lock, flags=re.M)
if not m:
    sys.exit("Cargo.lock: no halo2_gadgets from crates.io with a checksum")
gv, gsum = m.groups()
req = urllib.request.Request(f"https://static.crates.io/crates/halo2_gadgets/halo2_gadgets-{gv}.crate",
                             headers={"User-Agent": "shielded-bitcoin scripts/publish-crates.sh"})
data = urllib.request.urlopen(req, timeout=120).read()
if hashlib.sha256(data).hexdigest() != gsum:
    sys.exit(f"halo2_gadgets {gv}: the download's sha256 is not Cargo.lock's {gsum}")
tarfile.open(fileobj=io.BytesIO(data), mode="r:gz").extractall(f"{work}/gadgets", filter="data")
shutil.move(f"{work}/gadgets/halo2_gadgets-{gv}", f"{ws}/shbtc-halo2-gadgets")

# the workspace: the published folders; internal dependencies under their published names
names = [new for _, new in pairs]
members = "".join(f'    "{n}",\n' for n in names)
edit("Cargo.toml",
     [(r'(?s)^members = \[\n.*?^\]\n', f'members = [\n{members}]\n'),
      (r'^# standalone measurements.*\nexclude = .*\n', ''),
      (r'^version = "0\.1\.0"$', f'version = "{version}"'),
      (r'^halo2_proofs = "0\.3"$', f'halo2_proofs = {dep("shbtc-halo2-proofs")}'),
      (r'^halo2_gadgets = "0\.5"$', f'halo2_gadgets = {dep("shbtc-halo2-gadgets")}'),
      # the [patch] and its comment: the fork is a dependency by name now
      (r'(?s)^# halo2_proofs 0\.3\.5 with read-only.*?^\[patch\.crates-io\]\nhalo2_proofs = .*\n', '')]
     + [(rf'^([\w-]+) = \{{ path = "{re.escape(src)}" \}}$', rf'\1 = {dep(new)}')
        for src, new in pairs if src not in ("-", "crates/sb-cli", "experiments/halo2_proofs-patched")])

# the workspace's own crates: the name, the repository, the library's name kept
for src, new in pairs:
    if not src.startswith(("crates/", "variants/")):
        continue
    old = re.search(r'^name = "([^"]+)"$', open(f"{ws}/{new}/Cargo.toml").read(), flags=re.M).group(1)
    edit(f"{new}/Cargo.toml",
         [(rf'^name = "{re.escape(old)}"$', f'name = "{new}"'),
          (r'^license\.workspace = true$', 'license.workspace = true\nrepository.workspace = true')])
    if old == "sb-cli":
        # the command line, twice: its page is packaging/crates/shbtc/README.md
        edit(f"{new}/Cargo.toml", [(r'^(description = .*)$', r'\1' + '\nreadme = "README.md"')])
        shutil.copy(f"{work}/packaging/crates/shbtc/README.md", f"{ws}/{new}/README.md")
        append(f"{new}/Cargo.toml", source)
    else:
        append(f"{new}/Cargo.toml", f'\n[lib]\nname = "{old.replace("-", "_")}"\n' + source)

# sba-indexer: no test world in a published copy; sba-replay's tests asked for it
edit("shbtc-halo2-indexer/Cargo.toml",
     [(r'^rand = \{ workspace = true, optional = true \}\n', ''),
      (r'^rand_chacha = \{ workspace = true, optional = true \}\n', ''),
      (r'^ff = \{ workspace = true, optional = true \}\n', ''),
      (r'^\[features\]\n# the test world .*\ntesting = \[.*\]\n\n', ''),
      (r"^# the crate's own tests use the test world\nsba-indexer = \{ path = \"\.\", features = \[\"testing\"\] \}\n", '')])
edit("shbtc-halo2-replay/Cargo.toml",
     [(r'^sba-indexer = \{ workspace = true, features = \["testing"\] \}\n', '')])

# the halo2_proofs fork: its page, and the header docs.rs is told to load (upstream's file)
edit("shbtc-halo2-proofs/Cargo.toml",
     [(r'^name = "halo2_proofs"\nversion = "0\.3\.5"$', f'name = "shbtc-halo2-proofs"\nversion = "{version}"'),
      (r'(?s)^description = """.*?"""$',
       'description = "halo2_proofs 0.3.5 with read-only accessors made public and an earlier proof\'s '
       'claim opened inside a later proof, for shielded-bitcoin\'s variant A (CHANGES.md); '
       'the library is still halo2_proofs"'),
      (r'^documentation = .*\n', ''),
      (r'^repository = "https://github\.com/zcash/halo2"$', f'repository = "{repo}"')])
append("shbtc-halo2-proofs/Cargo.toml", source)
shutil.copy(f"{work}/packaging/crates/shbtc-halo2-proofs/README.md", f"{ws}/shbtc-halo2-proofs/README.md")
shutil.copy(f"{ws}/shbtc-halo2-gadgets/katex-header.html", f"{ws}/shbtc-halo2-proofs/")

# halo2_gadgets: upstream's code on the fork; cargo writes its own Cargo.toml.orig and lock
g = "shbtc-halo2-gadgets"
for f in ("Cargo.toml.orig", ".cargo_vcs_info.json", "Cargo.lock"):
    p = f"{ws}/{g}/{f}"
    if os.path.exists(p):
        os.remove(p)
edit(f"{g}/Cargo.toml",
     [(rf'^name = "halo2_gadgets"\nversion = "{re.escape(gv)}"$', f'name = "{g}"\nversion = "{version}"'),
      (r'^description = .*$',
       f'description = "halo2_gadgets {gv} unchanged but for its halo2_proofs, which is shbtc-halo2-proofs '
       f'(shielded-bitcoin\'s); the library is still halo2_gadgets"'),
      (r'^repository = "https://github\.com/zcash/halo2"$', f'repository = "{repo}"'),
      (r'^\[dependencies\.halo2_proofs\]\nversion = "0\.3"$',
       f'[dependencies.halo2_proofs]\npackage = "shbtc-halo2-proofs"\nversion = "={version}"\n'
       f'path = "../shbtc-halo2-proofs"')])
append(f"{g}/Cargo.toml", source)
shutil.copy(f"{work}/packaging/crates/{g}/README.md", f"{ws}/{g}/README.md")
for f in ("LICENSE-MIT", "LICENSE-APACHE"):
    shutil.copy(f"{ws}/shbtc-halo2-proofs/{f}", f"{ws}/{g}/{f}")

# vesta-ecc: on the fork
edit("shbtc-vesta-ecc/Cargo.toml",
     [(r'^name = "vesta-ecc"\nversion = "0\.1\.0"$', f'name = "shbtc-vesta-ecc"\nversion = "{version}"'),
      (r'^license = "Apache-2\.0"$', f'license = "Apache-2.0"\nrepository = "{repo}"'),
      (r'^halo2_proofs = "0\.3"$',
       f'halo2_proofs = {{ package = "shbtc-halo2-proofs", path = "../shbtc-halo2-proofs", version = "={version}" }}')])
append("shbtc-vesta-ecc/Cargo.toml", '\n[lib]\nname = "vesta_ecc"\n' + source)

# the forks' own lock files: the workspace's lock is the one
for d in ("shbtc-halo2-proofs", "shbtc-vesta-ecc"):
    os.remove(f"{ws}/{d}/Cargo.lock")

# every other crate: the page of packaging/crates/library-README.md, with the crate's description and
# its library's name
page = open(f"{work}/packaging/crates/library-README.md").read()
for _, new in pairs:
    if os.path.exists(f"{ws}/{new}/README.md"):
        continue
    toml = open(f"{ws}/{new}/Cargo.toml").read()
    desc = re.search(r'^description = "(.*)"$', toml, flags=re.M).group(1)
    lib = re.search(r'^\[lib\]\nname = "([^"]+)"$', toml, flags=re.M).group(1)
    desc = desc.replace("Shielded Bitcoin variant A: ", "for variant A, ").replace("Shielded Bitcoin: ", "")
    open(f"{ws}/{new}/README.md", "w").write(
        page.format(name=new, lib=lib, description=desc, version=version))
missing = [n for n in names if not os.path.exists(f"{ws}/{n}/README.md")]
if missing:
    sys.exit(f"no README for: {', '.join(missing)}")

# the command line's page names the version being published in its install lines: a reader who
# copied a line naming another would install that one
for d in ("shbtc", "shbtc-cli"):
    p = f"{ws}/{d}/README.md"
    s, n = re.subn(r"(cargo install shbtc(?:-cli)? --version )\S+", rf"\g<1>{version}", open(p).read())
    if n == 0:
        sys.exit(f"{d}/README.md: no `cargo install shbtc --version` line to set")
    open(p, "w").write(s)
print(f"copies assembled: {version}, from {rev}; halo2_gadgets {gv} sha256 {gsum}")
PY

# every install line of the published README names this version and no other
for d in shbtc shbtc-cli; do
  if grep -E "cargo install shbtc(-cli)? --version" "$ws/$d/README.md" | grep -qv -- "--version $VERSION "; then
    echo "$d/README.md: an install line names another version than $VERSION" >&2
    exit 1
  fi
done

cd "$ws"
if [ "$MODE" = "--publish" ]; then
  ${CARGO:-cargo} publish --workspace --allow-dirty "$@"
else
  ${CARGO:-cargo} publish --workspace --allow-dirty --dry-run "$@"
fi
