# shbtc

The command line of [shielded-bitcoin](https://github.com/77ph/shielded-bitcoin), an independent
implementation of [Shielded Bitcoin: Private Transfers on the Bitcoin L1](https://eprint.iacr.org/2026/2749)
(IACR ePrint 2026/2749). Shielded Bitcoin is a metaprotocol: encrypted notes, nullifiers and transfer proofs
are published in ordinary Bitcoin transactions, and every indexer rebuilds the shielded state by replaying
them in block order. No change to Bitcoin consensus is required. The program is `sb`.

> **Status: pre-alpha.** Nothing here has had an external audit, the paper-family deployments use a
> trusted setup from a published seed (anyone can forge proofs), the variant-A deployment has no setup but
> is development-grade code, and the only peg is a custodial development vault. Do not hold value with it.

```sh
cargo install shbtc --version 0.1.0-pre.1 --locked
```

A pre-release is never what `cargo install` picks by default, so the line names the version. `shbtc` and
`shbtc-cli` are the same program published under two names:
`cargo install shbtc-cli --version 0.1.0-pre.1 --locked` installs the same `sb`.
The libraries it is built from are `shbtc-<part>`, the variant A ones `shbtc-halo2-<part>`;
[docs/RELEASES.md](https://github.com/77ph/shielded-bitcoin/blob/main/docs/RELEASES.md) lists them, says how a published
crate differs from the repository's, and which sources are official.
