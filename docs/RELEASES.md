# Releases and published names

Where shielded-bitcoin is published, under which names, and how a release goes out. The official sources
are this repository, its release tags, and the packages below; anything else using these names is not ours.
The crates.io name `shielded-bitcoin` is not ours.

## The names

The prefix is `shbtc`. The command line keeps its program's name, `sb`.

| Registry | Name | What it is |
|---|---|---|
| crates.io | `shbtc` | the command line `sb` (`crates/sb-cli`) |
| crates.io | `shbtc-cli` | the same program under its folder's name |
| crates.io | `shbtc-primitives`, `shbtc-core`, `shbtc-shrincs`, `shbtc-common`, `shbtc-circuit`, `shbtc-indexer`, `shbtc-wallet`, `shbtc-ceremony` | the libraries of the paper's family, `crates/sb-<part>` |
| crates.io | `shbtc-halo2-primitives`, `shbtc-halo2-core`, `shbtc-halo2-circuit`, `shbtc-halo2-indexer`, `shbtc-halo2-wallet`, `shbtc-halo2-cli`, `shbtc-halo2-replay` | variant A's libraries, `variants/a-halo2/crates/sba-<part>` |
| crates.io | `shbtc-vesta-ecc` | the Vesta port of `halo2_gadgets`' ECC chip (`experiments/vesta-ecc`) |
| crates.io | `shbtc-halo2-proofs` | the modified `halo2_proofs` 0.3.5 (`experiments/halo2_proofs-patched`) |
| crates.io | `shbtc-halo2-gadgets` | upstream's `halo2_gadgets` 0.5.0 on `shbtc-halo2-proofs` ([below](#what-the-published-crates-differ-in)) |
| npm | `shbtc`, `shbtc-cli`, `shbtc-core` | pointers only (`packaging/npm/`): they install nothing and say where the real tool comes from |
| npm | `@shbtc` | the scope for npm packages of ours, should there be any; held so that no one else publishes under it |
| PyPI | `shbtc`, `shbtc-cli`, `shbtc-core` | pointers only (`packaging/pypi/`): importing from them raises `ImportError`; the commands print where the real tool comes from |

Every library keeps its name in the code: a dependency on `shbtc-core` is `use sb_core::...`, on
`shbtc-halo2-replay` `use sba_replay::...`, on `shbtc-halo2-proofs` `use halo2_proofs::...`.

## Versions

All the crates carry one version, the release's, given when they are published; the manifests in the tree
say `0.1.0` and are not what is published. Until an external audit a release is a pre-release,
`X.Y.Z-pre.N`, tagged `vX.Y.Z-pre.N`. A pre-release is never what `cargo install` picks by default, so every
install line names the version:

```sh
cargo install shbtc --version <the release's number> --locked
```

Each published manifest names the commit it was packaged from under `[package.metadata.source]`. The
README's status holds for every published version: pre-alpha, do not hold value with it.

## What the published crates differ in

`scripts/publish-crates.sh` assembles the copies from the committed tree and packages them together; run
alone, it is the check (it packages and builds every crate and uploads nothing).

- Every crate is published under its name above; its library keeps the tree's name, so the code is the
  repository's.
- The command line is published twice, as `shbtc-cli` and as `shbtc`, so that `cargo install shbtc`
  installs `sb`.
- `halo2_proofs`: the workspace builds the fork in `experiments/halo2_proofs-patched` through
  `[patch.crates-io]`, which no published crate can carry. The fork is published as `shbtc-halo2-proofs`,
  and `halo2_gadgets` 0.5.0 as `shbtc-halo2-gadgets`, with its dependency `halo2_proofs` pointing at the
  fork: otherwise variant A's crates, which pass `halo2_proofs` types to the gadgets' chips, would get two
  different `halo2_proofs` from crates.io and not build. The script takes `halo2_gadgets` from crates.io,
  the `.crate` file `Cargo.lock` pins, and refuses it unless its SHA-256 is the lock file's; the code is
  upstream's, and the crate's README says what changed.
- `sba-indexer` has no `testing` feature, the test world of other crates' tests; `sba-replay` does not ask
  for it.
- One version for all; path dependencies carry it.
- The command line's README, its page on crates.io (`packaging/crates/shbtc/README.md`), names the version
  being published in its install lines, whatever number the tree's copy carries; the script refuses a
  copy that names another. Its check runs under `0.0.0-check`, a number no page carries, unless `VERSION`
  is given.
- Every other crate's page is `packaging/crates/library-README.md`, filled in with the crate's description
  and its library's name; the script refuses a copy where a crate has no README. `0.1.0-pre.1` was
  published before this, so only `shbtc`, `shbtc-cli` and the two forks have a page there.

## Publishing (the owner's steps)

1. **Crates.** A version can be yanked but never deleted, so the crates are published from a release's
   tag and from nothing else, and the check runs first, from a clean checkout of the tagged commit:
   `VERSION=<the release's number> scripts/publish-crates.sh`.
   - **A crate's first upload is by hand:** `cargo login` with a token made for the day, then the same
     command with `--publish`, which refuses to run without the number. crates.io limits how many new
     crates one account creates in a short time; if an upload stops with "too many requests", wait the time
     it names and run it again with `--exclude <crate>` for each crate already published. Then make each
     crate owned by a team of the organisation too, not by people alone,
     `cargo owner --add github:<organisation>:<team> <crate>` (one crate per call); then `cargo logout`, and
     revoke the token.
   - **Later releases go by the workflow `publish-crates`,** with no token stored anywhere (crates.io's
     "trusted publishing"): one owner starts it,
     `gh workflow run publish-crates.yml -f version=<number> -f commit=<the tagged commit> -f publish=true`,
     and another approves it at the environment `crates-io`. Without `publish=true` it runs its check
     alone. It refuses unless the tag `v<number>` is on that commit and the release's notes on `main`,
     `docs/releases/v<number>.md`, name it. The token crates.io gives the run lives 30 minutes, is good for
     these crates only, and is in the upload step alone, which builds nothing. Once, before its first
     run: the environment `crates-io`, with required reviewers who cannot approve their own run and
     deployment branches limited to `main` (GitHub creates a missing environment with no rule); and, in the
     settings of each crate on crates.io, under "Trusted Publishing", a GitHub entry with the repository's
     owner `77ph`, its name `shielded-bitcoin`, the workflow's file name `publish-crates.yml` and the
     environment `crates-io`. Moving or renaming the repository, the file or the environment stops it
     until the entries are changed to match.
   - **A crate that joins in a later release** has its first upload by hand too, from that release's
     tag and before the workflow's run, which checks the crates that depend on it against crates.io:
     the command above with `--publish` and `--exclude <crate>` for every other crate
     (`scripts/publish-crates.sh --list` names them all), then its team owner and its "Trusted
     Publishing" entry. The workflow publishes the rest, started with `-f exclude=<the new crate>`.
     CI's `static` job keeps the list whole: a published crate with a path dependency (dev-dependencies
     included) that `scripts/publish-crates.sh` does not publish fails it
     (`scripts/publish_list_check.py`), so a new crate joins the list in the pull request that brings it in.
   - Published as `0.1.0-pre.1` on 2026-12-13 (UTC), by hand from its tag
     ([docs/releases/v0.1.0-pre.1.md](releases/v0.1.0-pre.1.md)). The environment `crates-io` exists since
     2026-12-12, and every crate's entry on crates.io since 2026-12-16.
   - Published as `0.1.0-pre.2` on 2026-12-16 (UTC), by the workflow from its tag, its first run
     ([docs/releases/v0.1.0-pre.2.md](releases/v0.1.0-pre.2.md)).
2. **npm.** Create the organisation `shbtc` on npmjs.com (free for public packages). Then, logged in with
   two-factor authentication, in each folder under `packaging/npm/`: `npm publish --access public`. Done for `shbtc`, `shbtc-cli` and `shbtc-core` on
   2026-12-12 (UTC).
3. **PyPI.** In each folder under `packaging/pypi/`: `uv build`, then `uv publish`. Add a second owner to
   each project. Done for `shbtc`, `shbtc-cli` and `shbtc-core` on 2026-12-12 (UTC).

The pointer packages are published once, at `0.0.1`, and change only if their text has to.
