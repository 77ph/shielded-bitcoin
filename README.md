# shielded-bitcoin

An independent implementation of
[**Shielded Bitcoin: Private Transfers on the Bitcoin L1**](https://eprint.iacr.org/2026/2749)
(Shikhelman, Komarov, Moskvin; IACR ePrint 2026/2749, November 2026; first
published by [alloc] init on 24 September 2026 as a
[PDF](https://www.allocinit.xyz/uploads/shielded-bitcoin.pdf); the ePrint
version keeps that version's section numbering, which the documents here cite).

Shielded Bitcoin is a *metaprotocol*: encrypted notes, nullifiers and Groth16
transfer proofs are published in a single `OP_RETURN` output of an ordinary
Bitcoin transaction, and every indexer rebuilds the shielded state (note tree,
nullifier set, per-block roots) by deterministic replay of accepted envelopes
in block order. **No change to Bitcoin consensus is required** — this is not a
soft fork or a hard fork.

> **Status: pre-alpha.** Nothing here has had an external audit (the
> internal ones are in [`audits/`](audits/README.md)), the paper-family
> deployments shipped here use a trusted setup from a published seed
> (anyone can forge proofs), the variant-A deployment has no setup but is
> development-grade code, and the only peg is a custodial development
> vault. Do not hold value with it.

## What works

| Layer | State |
|---|---|
| Profile (`docs/PROFILE.md`) | every open parameter of the paper fixed; departures listed in its §12 |
| Primitives | Poseidon (native + R1CS, pinned constants), Jubjub encodings, DiversifyHash |
| Core | key hierarchy, bech32m addresses, note encryption, leaves, nullifiers, 700-byte canonical envelope, note tree with historical paths |
| Circuit | 2-in/2-out transfer relation, 84 427 constraints, Groth16/BLS12-381; prove ≈ 1.5 s, verify ≈ 4 ms (16 threads) |
| Ceremony | `sb ceremony`: BGM17 multi-party setup (powers of tau, key derivation checked against arkworks, delta contributions, beacon), verifiable from files, for the base or the swap circuit; `profile-new --ceremony-vk` (`docs/CEREMONY.md`) |
| Swaps | the paper's §22.5 extension: a note locked through `h_aux` to a SHA-256 hash-lock, claimable with the preimage or refundable after a height, atomic with a P2WSH HTLC on Bitcoin; `sb swap …` / `sb htlc …`, extension circuit 174 803 constraints, kind `0x03` envelopes (`docs/SWAP.md`) |
| Witness carrier | the paper's §22.1 alternative: envelopes in a tapscript revealed by a script-path spend, commit-and-reveal pairs of 324–447 vB against 825–892 vB for OP_RETURN, standard under default node policy; `profile-new --carrier witness`, a separate non-interoperable deployment (`docs/WITNESS-CARRIER.md`) |
| Publication privacy, wallet policy | the paper's §22.3 surfaces: one SOCKS5 proxy for every outbound connection (`--proxy`, Tor or `ssh -D`), a separate publication route (`--publish-via`), delayed broadcast within the anchor window (`--delay`), a shared anchor depth per deployment, random change placement, and what stays visible (`docs/PUBLICATION.md`) |
| Replay proofs | the paper's §22.2 succinct replay proof, as far as it goes on this stack: a batch circuit proving the state transition over an indexed nullifier tree and a root tree, batched verification of the transfer proofs, `sb prove-batches` on the indexer and a `--chain proof:<url>` light client that keeps no nullifier set (`docs/REPLAY-PROOF.md`); the completeness of the carrier list stays trusted, and succinctness is per batch (the recursion frontier is measured) |
| Variant A (no trusted setup) | the paper's transfer protocol over the Pasta curves with Halo 2: a 4 416-byte proof, no ceremony, `k = 14`; a separate family of deployments (`profile-new --family a-halo2`), transfers, the development mint, withdraw and payouts, the outbox with third-party `publish`, a sponsored relayer (`relay-serve`, `--relay`), the indexer API and verified sync from it (`serve`, `--chain light:`), end to end on the fake node, the transfers run on public signet on the witness carrier (1 509 vB per transfer with a single-input commit, `docs/RUNS.md`), test vectors locked (`docs/TEST_VECTORS-A.md`); the accumulated replay proof of `docs/REPLAY-PROOF-A.md`: a transfer proof verified entirely inside circuits over the Pasta cycle, every block a step under one key set (`sba-replay`, `replay-prove` / `replay-decide`), the client of constant size (one step of 70 KB, decided from the genesis in about two seconds for a history of any length), run over ten blocks on the private signet and following public signet live since 11 November, since 3 December as the third deployment `signet-a-3`, begun from its own genesis when the transfer statement gained the burn (`docs/RUNS.md`); swap and fee vault not yet (`docs/VARIANT-A.md`, `docs/PROFILE-A.md`) |
| What remains of §22 | the three items that could not be implemented, closed with numbers: smaller proof systems, certified-recipient lineage, the PIPE-based boundary; every §22 item mapped to where it ends; two 2-chains and the MNT cycle measured (`docs/REMAINING.md`) |
| Fee vault | the paper's §20.5 fee-unlock vault as a development scaffold: credit deposited as a shielded note whose `rseed` commits to a BIP 340 key, signed draws publish carriers from the vault's pool, a deterministic release rule and ledger (no over-release, backing, reclaim), the operator's code where a PIPE covenant would be; `sb fee-vault`, `--fee-vault` on `send`/`withdraw`/`publish` (`docs/FEE-VAULT.md`) |
| Indexer | Bitcoin Core RPC / Esplora / Electrum / mock sources, carrier rule, normative acceptance order, per-block checkpoints with reorg rollback, JSON or PostgreSQL state |
| Wallet | scanning and sender recovery, note selection, anchor policy, change, input locks, reorg-safe rescan |
| Boundary | development **mint** into a custodial vault and **redeem** by a proven burn (kind `0x04`: the value and the destination script under the proof), the operator paying accepted burns from the vault; replay keeps the vault's ledger and refuses a mint or a payout the vault does not cover (`sb status` shows minted, burned, in the pool, and the vault against it) (`docs/BOUNDARY.md`) |
| CLI | `sb`: profile, wallets, sync, scan, mint, send, withdraw, payouts; carriers self-funded (fresh addresses), externally funded (`--no-broadcast` + `publish`) or relayed (`relay-serve`, `--relay`); indexer API (`serve`) and verified sync from it (`--chain light:`) |

Measured on this machine (release build): setup 1.5 s, prove 1.5 s,
verify 4 ms, envelope 700 bytes, carrier ≈ 830 vB.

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
| `docs/` | — | `PROFILE.md` (normative profile), `SWAP.md` (swap extension profile), `WITNESS-CARRIER.md` (witness carrier profile), `FEE-VAULT.md` (fee vault), `PUBLICATION.md` (publication privacy and wallet policy), `REPLAY-PROOF.md` (replay proofs), `REMAINING.md` (what remains of §22 and why), `POST-QUANTUM.md` (the post-quantum study), `VARIANT-A.md` (variant A: no trusted setup, study and plan), `PROFILE-A.md` (variant A profile, delta to `PROFILE.md`), `TEST_VECTORS-A.md` (variant A vectors), `REPLAY-PROOF-A.md` (the accumulated replay proof of variant A: study and the crate as built), `ROADMAP.md`, `BOUNDARY.md` (dev peg, fee funding), `CEREMONY.md` (parameter ceremony), `TEST_VECTORS.md`, `RUNS.md` |
| `deployments/` | profile §9, `PROFILE-A.md` §9 | deployment profiles of both families; a variant-A profile names its family (`signet-a-3.json`, `"family": "a-halo2"`) |
| `experiments/` | — | the measurements behind the documents' numbers (`experiments/README.md`): the 2-chain and MNT-cycle runs of `REMAINING.md`, the Halo 2 measurements of `VARIANT-A.md` and `REPLAY-PROOF-A.md`; two of them are workspace members `sba-replay` builds on, `halo2_proofs-patched` (the vendored prover with the accumulation step's openings and keys on disk) and `vesta-ecc` (the ECC chip over Vesta) |
| `audits/` | — | the internal audits: each report with the commit it read, its findings, and each finding's issue and fix |
| `scripts/` | — | the private signet, the drills (ceremony, swap, fee vault, replay chain) and the independent Poseidon-constant checks CI runs |

## Quick start (signet)

```sh
cargo build --release
SB="./target/release/sb --profile deployments/signet-dev-1.json --data-dir sb-data"

$SB wallet-new --name alice        # prints the shielded and the funding address
# send signet coins to the funding address (any signet faucet), then:
$SB sync                           # replay from the profile's activation height
$SB mint --name alice --amount 20000   # pays the dev vault, publishes the mint envelope
$SB sync && $SB scan --name alice      # after confirmation: balance 20000
$SB send --name alice --to tsb1... --amount 5000   # proves and publishes a private transfer
$SB sync && $SB scan --name alice      # change note appears, inputs marked spent
$SB withdraw --name alice --amount 3000 --to tb1q...   # dev boundary: a proven burn naming the destination
$SB payouts --name operator            # operator: pays accepted, settled burns from the vault
```

`--chain` selects the block source and the publisher: `esplora:<url>`
(default mempool.space signet), `electrum:ssl://host:port` (also `tcp://`;
blocks are rebuilt from `id_from_pos` + `transaction.get` in batches and
checked against the header's merkle root; a self-signed server is pinned by
certificate fingerprint: `sb electrum-fingerprint host:port`, then
`electrum:ssl-pin://host:port/<sha256>`), `rpc:<url>:<user>:<pass>` or
`rpc-cookie:<url>:<path>`
(UTXOs via `scantxoutset`, broadcast via `sendrawtransaction`, no node
wallet needed), and the two light modes below, `light:<url>` and
`proof:<url>`. Everything under `sb-data*/` is local and git-ignored.

**Trust boundary of chain sources.** Replay verifies every envelope itself,
so no source can forge a shielded transfer. What a source is trusted for is
*chain selection*: which block hash sits at a height and where the tip is.
Esplora and Electrum are remote APIs; the indexer checks that each block
hashes to the hash it asked for, extends the block replayed before it, and
(Electrum) matches its header's merkle root, so a server cannot alter or
truncate a block, but a server that serves a self-consistent fake chain
would lead the indexer onto a fake history. Proof-of-work and difficulty
are not validated. For anything that holds value, run your own node and use
the RPC source; that is also the assumption the paper makes about the
publication layer.

**Fee funding.** A carrier's inputs link carriers at the Bitcoin layer,
outside the paper's privacy claims (§20.5). `sb` offers three models, all
outside the profile: self-funding from a per-wallet fee wallet with fresh
addresses (the change chain still clusters a wallet's carriers), external
funding of an unfunded carrier template by any other wallet (Bitcoin Core's
`fundrawtransaction` or `sb publish --name <other wallet>`), and a sponsored
relayer (`sb relay-serve`, `sb send --relay`) that checks and pays
transfers from its own coins. Who pays, what each party sees and what
happens when a service is down are stated per model in "Fee funding" in
`docs/BOUNDARY.md`.

**Verified sync from an indexer.** `sb serve` exposes an indexer's replay
as an API (`/tip`, `/block/<height|hash>`, and `/batches/<height>` for its
proven blocks): per block, the header, every
transaction the carrier rule looks at, a BIP 37 partial merkle tree for
them and the indexer's own `R[h]`. A client with `--chain
light:<url>` checks each tree against the header, replays the carriers
itself and compares its roots with the indexer's claims, so the indexer
cannot forge, alter or reorder a carrier. A txid proof covers a
transaction's outputs, not its witness, so for a deployment whose carrier
is in the witness the view also carries the coinbase and a partial tree
over the wtxids, and the client checks the carriers' witnesses against the
commitment the coinbase makes to them (BIP 141); the deployment's carrier
mode, not the view, decides that this is required. With `light:<url>|<full source>`
the block hashes are also cross-checked against that source, so it cannot
choose the chain either; a bare `light:<url>` takes the indexer's headers
for the chain, so it trusts the indexer for *which* chain is replayed,
not for what the carriers say. What it can do is **omit** carriers, which the
client sees only as a root mismatch (against the indexer's own claim, or
against a second indexer or a full replay). This is the "verification of an
indexer response against Bitcoin data" option of the paper's §22.2. The
succinct proof of replay the paper asks for is the next step up: `sb
prove-batches` on the indexer proves each block's state transition, and a
client with `--chain proof:<url>` downloads the proven blocks instead of
the carriers and keeps no nullifier set (`docs/REPLAY-PROOF.md` §4.5);
what it still trusts is the completeness of the carrier list and the
backing of mints. A client in either mode publishes through the full
source or a relayer.

Indexer state lives in a JSON file by default; `--db "<libpq string>"`
(e.g. `host=/var/run/postgresql dbname=shielded_bitcoin`) keeps it in
PostgreSQL instead, one transaction per replayed block, rolled back by
height on a reorganisation. Tables are shared across deployments and keyed
by the deployment's state id (name, activation height and salt), so a name
redeployed at another activation starts from empty rows; one process at a
time holds a deployment's rows (a session lock taken on connect), so a
second `sb` against the same database and deployment is refused while the
first runs.

Wallet files are encrypted with a passphrase (Argon2id, 64 MiB / 3 passes,
then ChaCha20-Poly1305). The passphrase comes from `--passphrase-file`, the
`SB_WALLET_PASSPHRASE` environment variable, or a terminal prompt.
`wallet-new --no-encrypt` writes a plaintext file; `wallet-encrypt` migrates
one (or changes the passphrase).

### Private signet

`scripts/localsignet.sh` stands up a signet you can mine yourself
(`signetchallenge=51`), funds a wallet and mines on demand; it needs Bitcoin
Core binaries and a Core source checkout for `contrib/signet/miner`.
`deployments/localsignet-dev.json` is the matching profile (activation 100,
dev vault held by the `operator` wallet).

## Static build

A binary built on one distribution often fails on another over the glibc
version. With `musl-tools` installed (`apt install musl-tools`) the `sb`
binary builds fully static and runs on any x86-64 Linux:

```sh
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release -p sb-cli --target x86_64-unknown-linux-musl
# target/x86_64-unknown-linux-musl/release/sb, about 25 MB, static-pie
# (12 MB before variant A and its recursion were added)
```

## Tests

```sh
cargo test --release
```

Covers: primitives against the arkworks reference, codec canonicality and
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

### Fuzzing and properties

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

## Prior art

As of 28 October 2026 there is no official or production implementation.
Two proof-of-concepts exist and were studied before starting this project:

* [bitsagarob/shielded-btc-probe](https://github.com/bitsagarob/shielded-btc-probe) —
  Rust + arkworks, 2-in/2-out Groth16, Electrum indexer, ran on mainnet and
  signet. "Insecure by design, not usable today." Its `PROFILE.md` audit of
  the paper was a useful cross-check.
* [harshjv/shielded-bitcoin-poc](https://github.com/harshjv/shielded-bitcoin-poc) —
  TypeScript + circom browser demo, dev-only setup.

This project is written from scratch with its own profile, a workspace meant
to grow into a real indexer and wallet, and test-vector-first interoperability.

## Roadmap

Everything the paper specifies for the transfer layer, plus the
deployment layer it leaves open (fee funding, verified sync, a parameter
ceremony), is built and run on signet. `docs/ROADMAP.md` records what is
done and what comes next, taken from the paper's own "Future Work": the
atomic swap between a shielded note and transparent Bitcoin through the
reserved `h_aux` slot and a Bitcoin HTLC (§22.5), witness-carried
envelopes (§22.1), the fee-unlock vault (§20.5) as a development scaffold,
publication privacy (§22.3) and the succinct replay proof (§22.2), all
built, run on signet and reviewed; the three items that could not be
implemented are closed with numbers in `docs/REMAINING.md`; and, beyond
the paper, variant A without a trusted setup, whose accumulated replay
proof now follows public signet live. The security reviewer's firsthand
reviews are the `docs/REVIEW-*.md` files; the internal audits, each
finding with its issue and its fix, are in [`audits/`](audits/README.md).

Rust 1.88+ (edition 2024). The command line is on crates.io as `shbtc`, a pre-release, so the
version is named: `cargo install shbtc --version 0.1.0-pre.1 --locked`
([docs/RELEASES.md](docs/RELEASES.md) lists every published name).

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

## License

Copyright 2026 PostCryptum Research (https://postcryptum.io/).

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
