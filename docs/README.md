# Documents

Every page under `docs/`, by what it is for. New here? Start with the [README](../README.md), then
[`GETTING_STARTED.md`](GETTING_STARTED.md) to run it and [`PROFILE.md`](PROFILE.md) for what it implements.

The paper is
[*Shielded Bitcoin: Private Transfers on the Bitcoin L1*](https://eprint.iacr.org/2026/2749)
(Shikhelman, Komarov, Moskvin; IACR ePrint 2026/2749, November 2026; first published by [alloc] init
on 24 September 2026 as a [PDF](https://www.allocinit.xyz/uploads/shielded-bitcoin.pdf)). The ePrint
version keeps that version's section numbering, which the documents here cite as §N.

## Using it

- [`GETTING_STARTED.md`](GETTING_STARTED.md): install, a first transfer on signet, chain sources and what
  each is trusted for, verified sync from an indexer, fee funding, PostgreSQL, wallet files, a private
  signet, a static build.
- [`RELEASES.md`](RELEASES.md): the published names on crates.io, npm and PyPI, versions, and how a
  release is published; each release's notes are in [`releases/`](releases/).

## The specification

- [`PROFILE.md`](PROFILE.md): the normative profile, every open parameter of the paper fixed; departures
  in its §12.
- [`SWAP.md`](SWAP.md): the swap extension (§22.5), a note locked to a hash-lock beside a Bitcoin HTLC.
- [`WITNESS-CARRIER.md`](WITNESS-CARRIER.md): envelopes in a tapscript instead of `OP_RETURN` (§22.1).
- [`BOUNDARY.md`](BOUNDARY.md): the development peg (mint, redeem by a proven burn, supply) and the four
  ways a carrier's fee is paid. Not normative.
- [`TEST_VECTORS.md`](TEST_VECTORS.md): the vectors an independent implementation must reproduce.

## Studies and their designs

- [`REPLAY-PROOF.md`](REPLAY-PROOF.md): succinct replay proofs (§22.2), the batch circuit and the
  `proof:` light client.
- [`PUBLICATION.md`](PUBLICATION.md): publication privacy and wallet policy (§22.3), and what an observer
  still sees.
- [`FEE-VAULT.md`](FEE-VAULT.md): the fee-unlock vault (§20.5) as a development scaffold.
- [`CEREMONY.md`](CEREMONY.md): the multi-party parameter ceremony and its drills.
- [`REMAINING.md`](REMAINING.md): the §22 items that could not be implemented, closed with numbers.
- [`ACCEPTANCE-SOUNDNESS.md`](ACCEPTANCE-SOUNDNESS.md): every path that moves value, the enforcer that constrains it, and what is open.
- [`POST-QUANTUM.md`](POST-QUANTUM.md): the post-quantum study.

## Variant A: no trusted setup

- [`VARIANT-A.md`](VARIANT-A.md): the paper's protocol over the Pasta curves with Halo 2, study and plan.
- [`PROFILE-A.md`](PROFILE-A.md): its profile, as a delta to `PROFILE.md`.
- [`TEST_VECTORS-A.md`](TEST_VECTORS-A.md): its vectors and the verifying-key identifier.
- [`REPLAY-PROOF-A.md`](REPLAY-PROOF-A.md): the accumulated replay proof, study and the crate as built.

## Records

- [`RUNS.md`](RUNS.md): every run on the private signet, public signet and other test networks, with its
  transactions.
- [`ROADMAP.md`](ROADMAP.md): what is done, what comes next, and prior art.
- Reviews of each extension: [`REVIEW-SWAP.md`](REVIEW-SWAP.md) ·
  [`REVIEW-WITNESS-CARRIER.md`](REVIEW-WITNESS-CARRIER.md) · [`REVIEW-CEREMONY.md`](REVIEW-CEREMONY.md) ·
  [`REVIEW-FEE-VAULT-IMPL.md`](REVIEW-FEE-VAULT-IMPL.md) ·
  [`REVIEW-PUBLICATION-IMPL.md`](REVIEW-PUBLICATION-IMPL.md) ·
  [`REVIEW-REPLAY-PROOF-IMPL.md`](REVIEW-REPLAY-PROOF-IMPL.md) · [`REVIEW-REMAINING.md`](REVIEW-REMAINING.md).
- The internal audits, each finding with its issue and its fix: [`audits/`](../audits/README.md).
- The measurements behind the documents' numbers: [`experiments/`](../experiments/README.md).
