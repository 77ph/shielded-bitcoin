# shielded-bitcoin

**Private transfers on Bitcoin as it is. No fork, no new chain.**

Every Bitcoin payment shows everyone, for good, which coins paid which address and how much, and anyone
can follow the money from there. Private payments today mean leaving Bitcoin for another chain, trusting
a mixer, or waiting for a soft fork.

Shielded Bitcoin puts encrypted notes, nullifiers and a zero-knowledge proof into one `OP_RETURN` output
of an ordinary Bitcoin transaction. Every indexer replays these envelopes in block order and arrives at
the same shielded state. The proof hides the amounts, the notes spent and who pays whom, and Bitcoin's
consensus rules do not change. This repository is an independent implementation of the paper
[*Shielded Bitcoin: Private Transfers on the Bitcoin L1*](https://eprint.iacr.org/2026/2749)
(Shikhelman, Komarov, Moskvin, 2026), together with the parts its "Future Work" leaves open.

[![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](#license)
[![ci](https://github.com/77ph/shielded-bitcoin/actions/workflows/ci.yml/badge.svg)](https://github.com/77ph/shielded-bitcoin/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/shbtc?include_prereleases&label=crates.io)](https://crates.io/crates/shbtc)
![status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-orange)
![network: signet](https://img.shields.io/badge/network-signet-orange)
[![external audit: not yet](https://img.shields.io/badge/external%20audit-not%20yet-red)](#status)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-works-dark.svg">
  <img src="docs/img/how-it-works-light.svg" alt="An ordinary Bitcoin payment, where everything is readable, against a shielded transfer, where the chain shows one OP_RETURN; how one transfer goes from the wallet to every indexer; and the development vault through which bitcoin enters and leaves">
</picture>

## What you get

- **Private transfers on L1.** Two notes in, two out: a Groth16 proof in 1.5 s, a 700-byte envelope, a
  carrier of about 830 vB. Every parameter the paper leaves open is fixed in
  [`docs/PROFILE.md`](docs/PROFILE.md).
- **No trusted setup, if you prefer.** Variant A runs the same protocol over the Pasta curves with
  Halo 2: a 4 416-byte proof in about 2 s, and no ceremony ([`docs/VARIANT-A.md`](docs/VARIANT-A.md)).
- **Light clients.** Sync from someone else's indexer and check every carrier against Bitcoin's merkle
  proofs, or download replay proofs and keep no nullifier set. Variant A's client decides the whole
  history from one 70 KB step in about two seconds, however long the history
  ([`docs/REPLAY-PROOF-A.md`](docs/REPLAY-PROOF-A.md)).
- **Atomic swaps with Bitcoin.** A note locked to a SHA-256 hash-lock, settled against a P2WSH HTLC
  (§22.5, [`docs/SWAP.md`](docs/SWAP.md)).
- **A cheaper carrier.** Envelopes in a tapscript: 324–447 vB a transfer against 825–892 vB in
  `OP_RETURN`, standard under default node policy
  (§22.1, [`docs/WITNESS-CARRIER.md`](docs/WITNESS-CARRIER.md)).
- **Publication privacy.** One SOCKS5 proxy (Tor or `ssh -D`) for every connection, a separate route
  for publishing, a random delay within the anchor window
  (§22.3, [`docs/PUBLICATION.md`](docs/PUBLICATION.md)).
- **Fees paid four ways.** From the wallet's own fee coins, by any other wallet, by a sponsored relayer,
  or from a fee vault in shielded credit ([`docs/BOUNDARY.md`](docs/BOUNDARY.md#fee-funding)).
- **An indexer you can run.** Bitcoin Core RPC, Esplora or Electrum as the block source, reorganisations
  rolled back by checkpoint, the state in a JSON file or PostgreSQL; and a multi-party parameter
  ceremony, `sb ceremony` ([`docs/CEREMONY.md`](docs/CEREMONY.md)).

**What you do not get yet:** an external audit and a trustless peg (bitcoin enters and leaves through a
custodial development vault). It runs on signet, a Bitcoin test network. See [Status](#status).

## See it work

A run on public signet on 15 December 2026 with `sb 0.1.0-pre.1` as installed from crates.io, from the
record in [`docs/RUNS.md`](docs/RUNS.md#public-signet-15-december-2026-the-readmes-demo-with-the-published-binary-deployment-signet-dev-3-activation-335320).
The options naming the profile and the data directory are left out, and so are the output lines naming
local files; of a scan only the balance line is shown.

**1. Bitcoin enters the pool.** Alice's wallet pays 20 000 sat to the development vault and publishes
the mint's envelope in the same transaction
([the mint](https://mempool.space/signet/tx/49a5db36592b97dc17737a2ca8ee94ab8781413eb23a6558ee2840236b9cd725)).

```console
$ sb mint --name alice --amount 20000
broadcast 49a5db36592b97dc17737a2ca8ee94ab8781413eb23a6558ee2840236b9cd725 (242 vB)
```

**2. Alice pays bob 5 000, privately.** Her wallet proves the transfer and publishes a 700-byte
envelope ([the transfer](https://mempool.space/signet/tx/c5437cdf8742d45b836bdd9d5f02b8f6ba0e637f3cb5791905f02b28b0e37eff)).

```console
$ sb send --name alice --amount 5000 \
    --to tsb1cvntng5zqz7qeywu3c6fxwhf6gz5r5ed2u6h23pucx6ad9kqd2059ssjmrpaxlvtpxj6czcunwk
loading proving parameters…
proving (anchor 335321, tree size 1)…
broadcast c5437cdf8742d45b836bdd9d5f02b8f6ba0e637f3cb5791905f02b28b0e37eff (825 vB)
inputs locked until the transfer is accepted (`sb unlock` to release)
```

**3. What the chain shows.** One input (a fee coin of alice's), a 704-byte `OP_RETURN`, and change. Not
bob, not the 5 000, not which note was spent.

**4. Bob finds his note**, and alice sees her change:

```console
$ sb scan --name bob
balance 5000 sat (1 notes, 0 spent, 0 locked)
$ sb scan --name alice
balance 15000 sat (2 notes, 1 spent, 0 locked)
```

## In technical terms

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-fits-dark.svg">
  <img src="docs/img/how-it-fits-light.svg" alt="The parts and what each is trusted for. Bitcoin blocks come from a node, Esplora or Electrum, trusted only for which chain to follow. The indexer replays every envelope itself and serves its replay. Clients: a full replay, a light client that checks carriers against merkle proofs, a proof client that checks replay proofs, and variant A's client that decides the whole history from one step. The wallet publishes through its own fee coins, another wallet, a relayer or the fee vault, optionally through a proxy">
</picture>

An indexer believes nothing it is sent. It replays every envelope itself against the deployment's
profile (the carrier rule, the anchor window, the nullifier set, the proof), so two indexers on the
same chain reach the same roots. A block source is trusted only for which chain to follow: Esplora and
Electrum cannot alter a block, but proof-of-work is not checked, so for anything of value run your own
node ([chain sources](docs/GETTING_STARTED.md#chain-sources)).

A light client trusts less, but not nothing. A `light:` client checks every carrier against its
block's merkle root, yet cannot see a carrier the indexer leaves out; a `proof:` client checks each
block's state transition, and still trusts that the carrier list is complete and that mints are backed
([verified sync](docs/GETTING_STARTED.md#verified-sync-from-an-indexer)).

## Quick start

```sh
cargo install shbtc --version 0.1.0-pre.2 --locked     # installs `sb`; Rust 1.88+
curl -LO https://raw.githubusercontent.com/77ph/shielded-bitcoin/main/deployments/signet-dev-3.json
alias sb='sb --profile signet-dev-3.json --data-dir sb-data'

sb wallet-new --name alice      # prints a shielded and a funding address; fund it from a signet faucet
sb sync && sb mint --name alice --amount 20000
sb sync && sb scan --name alice                 # once the mint is in a block: balance 20000
sb send --name alice --to <shielded address> --amount 5000
```

`signet-dev-3` began at block 335320 (15 December 2026), so the first `sync` takes seconds. A `send` proves
against the note tree three blocks below the tip, so a note can be spent once its block has three
confirmations. Every option, a private signet, PostgreSQL and a static build:
[`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md).

## What an observer sees

| | A Bitcoin payment | A shielded transfer |
|---|---|---|
| Who pays, who is paid | the addresses | hidden |
| How much | every amount | hidden |
| Which coins are spent | the inputs | hidden: a nullifier, not linkable to its note |
| That a transfer happened | yes | yes: a carrier of known size and kind |
| The fee and what paid it | yes | yes: the fee inputs, clustered by the funding model |
| Who submitted it, and when | the IP address, to the node it reached | the same, unless sent through a proxy or Tor |
| Bitcoin entering or leaving | — | the amount and the address, at the vault |

Every vantage point, and what stays visible under every policy:
[`docs/PUBLICATION.md`](docs/PUBLICATION.md#1-what-an-observer-sees-by-vantage-point).

## Two families

| | Paper family | Variant A |
|---|---|---|
| Proof system | Groth16 over BLS12-381, as in the paper | Halo 2 over the Pasta curves |
| Trusted setup | yes; the deployments here use a published seed, so anyone can forge proofs | none |
| Proof | 192 bytes, in a 700-byte envelope | 4 416 bytes |
| Carrier on public signet | `OP_RETURN`, about 830 vB | witness, about 1 509 vB a transfer |
| Replay proof | per batch of blocks (`proof:`) | accumulated: one 70 KB step for the whole history |
| Swaps, fee vault | yes | not yet |
| Deployment | `signet-dev-3` | `signet-a-3` |

The two are separate deployments and do not interoperate; `sb` takes the family from the profile
([`docs/VARIANT-A.md`](docs/VARIANT-A.md), [`docs/PROFILE-A.md`](docs/PROFILE-A.md)).

## Status

> [!WARNING]
> **Pre-alpha, with no external audit.** The internal audits are in [`audits/`](audits/README.md). It
> runs on signet: the paper family's deployments use parameters from a published seed (anyone can forge
> proofs), variant A has no setup but is development-grade code, and the only peg is a custodial
> development vault. Do not hold value with it.

**The latest release** is `v0.1.0-pre.2` (2026-12-16): the command line `sb` and the 17 crates it is
built from, on crates.io. Its notes: [`docs/releases/v0.1.0-pre.2.md`](docs/releases/v0.1.0-pre.2.md).

What is done and what comes next, item by item of the paper's §22: [`docs/ROADMAP.md`](docs/ROADMAP.md).
Every run, with its transactions: [`docs/RUNS.md`](docs/RUNS.md).

## Docs

New here? [Getting started](docs/GETTING_STARTED.md), then [the profile](docs/PROFILE.md), every open
parameter of the paper fixed. Then: [Swaps](docs/SWAP.md) · [Witness carrier](docs/WITNESS-CARRIER.md) ·
[Replay proofs](docs/REPLAY-PROOF.md) · [Publication privacy](docs/PUBLICATION.md) ·
[Boundary and fees](docs/BOUNDARY.md) · [Variant A](docs/VARIANT-A.md) · [Runs](docs/RUNS.md) ·
[Releases](docs/RELEASES.md) · [Every page](docs/README.md)

## License

Copyright 2026 PostCryptum Research (https://postcryptum.io/).

Apache-2.0 ([`LICENSE`](LICENSE)); the documents under `docs/` are under the same license. What a
contribution is licensed under: [`CONTRIBUTING.md`](CONTRIBUTING.md#license). Two directories are
derived from Zcash's `halo2`: [`NOTICE`](NOTICE).

## Contributing · Security

Fixes, tests and documentation are welcome: [`CONTRIBUTING.md`](CONTRIBUTING.md) has the layout, the
local checks and what a pull request needs.

Report a vulnerability privately through the [security policy](SECURITY.md), not in a public issue.
