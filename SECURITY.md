# Security policy

## Status

This project is pre-alpha and runs on **signet**, a Bitcoin test network; nothing here holds value. It
has had internal audits ([`audits/`](audits/README.md)), not a third-party audit. The paper family's
deployments use parameters from a published seed, so anyone can forge their proofs, and the only peg is a
custodial development vault ([`docs/BOUNDARY.md`](docs/BOUNDARY.md)). Those two are known and stated, not
findings.

## Reporting a vulnerability

Report it privately through GitHub: the **Report a vulnerability** button on the repository's
Security tab. Only the maintainers see the report. Please do not open a public issue for it.
Direct link: <https://github.com/77ph/shielded-bitcoin/security/advisories/new>.
<!-- owner: the link works only once "Private vulnerability reporting" is enabled in the repository settings
     (Settings → Code security). -->

We aim to acknowledge a report within 5 business days.

Include the commit you looked at, the deployment profile, and a reproduction: an envelope, a carrier
transaction or a sequence of blocks, and the verdict replay should have given.

## Scope

- **Replay and acceptance** (`sb-indexer`, `sb-common`, and variant A's indexer): an envelope accepted
  that the profile refuses, or refused that it accepts; two indexers reaching different states from the
  same chain; a reorganisation that leaves state behind.
- **The circuits and their verification** (`sb-circuit`, `sba-circuit`, `sba-replay`): a proof that
  verifies for a statement the relation does not hold for, under parameters from a ceremony or, for
  variant A, with no setup at all.
- **The wallet** (`sb-wallet`, `sba-wallet`): a spending key, a note's secret or a passphrase leaving the
  wallet file, or a note the wallet spends twice.
- **Light clients**: a `light:` or `proof:` client, or variant A's replay client, accepting a state that
  replay of the same chain does not give, beyond what
  [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md#verified-sync-from-an-indexer) says it trusts.
- **Untrusted bytes**: a crash, a hang or an unbounded allocation on input from the chain, an indexer, a
  relayer or a file; [`fuzz/README.md`](fuzz/README.md) lists what is fuzzed already.

Out of scope, as stated residuals rather than bugs: forging proofs under a published-seed setup; what the
custodial vault's operator can do; what a chain source is trusted for
([`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md#chain-sources)); and what an observer still sees of
a transfer ([`docs/PUBLICATION.md`](docs/PUBLICATION.md#4-what-stays-visible-under-every-policy)).
