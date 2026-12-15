# Contributing

Fixes, tests and documentation are welcome, and so is the report of an envelope that replay accepts
but should refuse: with the carrier and the expected verdict, it becomes a regression test. Every
change comes as a pull request, and CI must be green before it is merged.

## Layout

| Crate | Paper sections | Content |
|---|---|---|
| `crates/sb-primitives` | §2, §A.1 | Poseidon over BLS12-381 `Fr`, domain tags, Jubjub encodings, `DiversifyHash` |
| `crates/sb-core` | §5, §6, §9, §12, §13, §A.3, §A.5 | keys, addresses, notes, encryption, leaves, nullifiers, envelope codec (base and swap kinds), `h_body`, note tree, the indexed nullifier tree and batch statements of the replay proof, fee-authorization messages |
| `crates/sb-circuit` | §14, §B | R1CS gadgets, the transfer circuit, the swap extension circuit (SHA-256 in circuit), the batch circuit of the replay proof, Groth16 setup/prove/verify and batched verification |
| `crates/sb-common` | — | family-agnostic code shared with the variants (`docs/VARIANT-A.md` §6): chain sources, carrier extraction by candidate prefix, the publication layer, the fee-funding wallet and publishers, the witness commit-and-reveal pair, HTLC scripts, fee-authorization messages, the encrypted-file format |
| `variants/a-halo2/crates/sba-*` | `docs/PROFILE-A.md` | variant A (`docs/VARIANT-A.md`): the same protocol over Pasta with Halo 2 and no trusted setup; its own primitives, core, circuit, indexer, wallet, commands and the accumulated replay proof (`sba-replay`), reached through `sb` when a profile names family `a-halo2` |
| `crates/sb-indexer` | §8, §11, §15, §A.4, §A.6, §A.7 | replay over the shared chain sources and carrier rule, acceptance, state and checkpoints, reorg handling, dev mint, the batch witnesses and proven blocks of the replay proof |
| `crates/sb-wallet` | §10, §16, §C | scanning, recovery, note selection, anchor policy, transfer construction |
| `crates/sb-ceremony` | §8.4 | BGM17 multi-party setup: powers of tau, key derivation, delta contributions, beacon |
| `crates/sb-cli` | — | `sb` command-line tool |
| `deployments/` | profile §9, `PROFILE-A.md` §9 | deployment profiles of both families; a variant-A profile names its family (`signet-a-3.json`, `"family": "a-halo2"`) |
| `experiments/` | — | the measurements behind the documents' numbers (`experiments/README.md`): the 2-chain and MNT-cycle runs of `REMAINING.md`, the Halo 2 measurements of `VARIANT-A.md` and `REPLAY-PROOF-A.md`; two of them are workspace members `sba-replay` builds on, `halo2_proofs-patched` (the vendored prover with the accumulation step's openings and keys on disk) and `vesta-ecc` (the ECC chip over Vesta) |
| `audits/` | — | the internal audits: each report with the commit it read, its findings, and each finding's issue and fix |
| `scripts/` | — | the private signet, the drills (ceremony, swap, fee vault, replay chain) and the independent Poseidon-constant checks CI runs |
| `docs/` | — | the profiles, the studies and the records: [`docs/README.md`](docs/README.md) lists every page |

## Local checks

What CI runs ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), short of the cross-compiled
static build, the weekly recursion tests and the fuzzing:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --release --exclude halo2_proofs --exclude vesta-ecc -- -D warnings
cargo test --release --workspace -- --skip variant_a_cycle
cargo test --release -p sb-cli --test variant_a_e2e      # variant A end to end, minutes of proving
python3 scripts/poseidon_params_check.py && python3 scripts/poseidon_params_check_a.py
cargo audit --deny yanked
```

## Tests

The tests cover primitives against the arkworks reference, codec canonicality and
rejections, gadget/native equivalence, every circuit block rejecting its
violation, every public input bound by the proof, replay acceptance and all
rejection classes, reorg rollback, fresh-replay determinism, state and wallet
persistence, and a two-wallet mint → pay → change → reorg → repay flow.
`cargo test -p sb-indexer --release --test esplora_live -- --ignored` and
`--test electrum_live` hit public signet; `--test pg_store` needs
`SB_TEST_PG` pointing at a PostgreSQL database. Variant A has the same
kinds of tests in its own crates (`variants/a-halo2/crates/*/tests`), its
vectors locked in `docs/TEST_VECTORS-A.md` together with the verifying-key
identifier, and `sb` end to end on the fake node on both carriers
(`crates/sb-cli/tests/variant_a_e2e.rs`). The variant's end-to-end cycle
on both carriers is minutes of proving, so CI runs it in its own job and
skips it in the workspace pass (`-- --skip variant_a_cycle`). The
recursion's tests in `sba-replay` that fit a hosted runner are `#[ignore]`d
and run weekly in the `recursion` job (`cargo test -p sba-replay --release
-- --ignored <name>`); those at k = 18 need about 15 GB and run on the
server, with their figures in `docs/REPLAY-PROOF-A.md`.

## Fuzzing and properties

The code that reads untrusted bytes — envelopes off the chain, scripts and
transactions under the carrier rules, a proven step a light client is
served, the prover's own files, the codecs, the deployment and state files,
the HTTP request line — and the two indexers over generated chains with
reorganisations, run under libFuzzer from `fuzz/` (its own workspace, on
nightly: `cd fuzz && cargo +nightly fuzz run <target> -s none --
seeds/<target>`). `fuzz/README.md` names each target's invariant, the
campaigns run and what they found. CI builds every target and runs it from
its committed seeds on each push — half a minute each, the paper family's
indexer five minutes — and longer on the weekly schedule, which alone runs
variant A's indexer target (its fixture builds the real proving key first).
Beside them, `proptest` statements on the note tree, the nullifier tree,
the envelopes, the carrier rules and the replay proof's wire run with
`cargo test` in the crates.

## Coverage

```sh
cargo llvm-cov --workspace --exclude sba-replay --exclude vesta-ecc --exclude halo2_proofs \
  --release --ignore-run-fail \
  --ignore-filename-regex 'chain/fake\.rs|variants/a-halo2/crates/sba-cli/|variants/a-halo2/crates/sba-replay/|experiments/' \
  --fail-under-lines 90 -- --include-ignored --skip variant_a_cycle
```

Measured in CI on 3 November 2026 (PostgreSQL included, live network
tests best effort, variant A's crates included): **91.7 % of lines,
88.9 % of regions**; the paper crates alone stay at about 92 % of lines, the
variant's crates were at 88.9 % (the fixed-base tables the ECC chip
requires but the circuit never calls stay uncovered). Since 3 November
the variant's command-line crate and its end-to-end test (`sb` on both
carriers, minutes of proving) run in their own CI job, and since 10
November the recursion crate `sba-replay` and the vendored `experiments/`
crates it builds on are excluded as well; both are outside the measured
set. CI fails below 90 % of lines. The ceremony commands on the full-size circuit run only with
`SB_CEREMONY_FULL=1` (minutes) and are not counted. The in-process fake Esplora / RPC / Electrum servers
(`crates/sb-common/src/chain/fake.rs`) are test support and are excluded. `sb serve` runs in the tests as a subprocess that is stopped by a
signal, so its lines are not recorded. What stays uncovered otherwise is
of four kinds: error arms of `?` on multi-line calls,
interactive passphrase prompts, defensive branches that cannot be reached
through the public API (for example a non-canonical re-serialisation that
the strict parser already rejects), and a few corruption arms of rows inside
the PostgreSQL store.

## Secrets and addresses

Nothing that identifies a developer's or a server's network endpoint is
ever committed: not in documents, run logs, tests or commit messages. An
example address in a document is one from the RFC 5737 documentation
ranges (`192.0.2.10`). CI's `secrets` job runs
[gitleaks](https://github.com/gitleaks/gitleaks) over every push and pull
request with the stock rules for secrets and keys plus the project's own
rule against a public IPv4 literal (`.gitleaks.toml`); a manual run of the
workflow scans the whole history, which is clean since 17 November 2026
(an address committed on 29 October was removed from the history that
day). The same check runs before a commit once the hook is enabled in a
clone, with gitleaks if installed and a grep for addresses otherwise:

```sh
git config core.hooksPath .githooks
```

## Security reports

Not as issues or pull requests: see [`SECURITY.md`](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE) or
http://www.apache.org/licenses/LICENSE-2.0); the documents under `docs/`
are under the same license. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in the work by you
shall be licensed under both the Apache License, Version 2.0, and the MIT
license (http://opensource.org/licenses/MIT), without any additional terms
or conditions: the work is distributed under Apache-2.0 today, and
contributions offered under both keep a later move to `MIT OR Apache-2.0`
a decision of the copyright holder alone.

Two directories are derived from Zcash's `halo2` (The Electric Coin
Company and The Halo 2 developers; MIT OR Apache-2.0 upstream, taken here
under Apache-2.0): `experiments/halo2_proofs-patched`, a modified copy of
`halo2_proofs` 0.3.5, and `experiments/vesta-ecc`, a port of the ECC chip
of `halo2_gadgets` 0.5.0. Each keeps the upstream license texts next to a
`NOTICE` naming its origin and a `CHANGES.md` stating what was changed;
the repository's [NOTICE](NOTICE) lists both.
