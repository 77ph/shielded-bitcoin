# Getting started

From an install to a private transfer on signet, then the options behind it: where blocks come from
and what each source is trusted for, how a carrier's fee is paid, syncing from someone else's indexer,
where the state is kept. The README's [Quick start](../README.md#quick-start) is the short form.

## Install

```sh
cargo install shbtc --version 0.1.0-pre.2 --locked    # installs `sb`
```

Rust 1.88 or later (edition 2024). The version is named because it is a pre-release; every published
name is in [`RELEASES.md`](RELEASES.md). From a clone, `cargo build --release` builds the same `sb` into
`target/release/`.

A deployment is a JSON profile in [`deployments/`](../deployments/): the network, the activation height,
the parameters and the development vault. `sb` reads it from a file, so take it from a clone or download
it:

```sh
curl -LO https://raw.githubusercontent.com/77ph/shielded-bitcoin/main/deployments/signet-dev-3.json
```

With no `--profile`, `sb` reads `deployments/signet-dev-3.json`, a path from where it is run: that is
the file in a clone's top folder. The download above lands in the current folder, so pass `--profile`
with it, as below. (`0.1.0-pre.1` named a file that does not exist.)

## A first transfer on signet

```sh
alias sb='sb --profile signet-dev-3.json --data-dir sb-data'

sb wallet-new --name alice      # prints the shielded and the funding address
sb wallet-new --name bob        # bob only receives: his shielded address is enough
# send signet coins to alice's funding address (any signet faucet), then:
sb sync                         # replay from the profile's activation height
sb mint --name alice --amount 20000      # pays the dev vault, publishes the mint envelope
sb sync && sb scan --name alice          # once the mint is in a block: balance 20000
sb send --name alice --to <bob's shielded address> --amount 5000    # proves and publishes
sb sync && sb scan --name bob            # bob's note: balance 5000
sb sync && sb scan --name alice          # the change note appears, the spent one is marked
sb withdraw --name alice --amount 3000 --to <signet address>        # a proven burn naming the destination
```

A `send` proves against the note tree as it stood three blocks below the tip (the deployment's anchor
depth), so a note can be spent once its block has three confirmations. A withdrawal is paid by the deployment's operator (`sb payouts`), who holds the
vault. A run of these steps, with its transactions, is in
[`RUNS.md`](RUNS.md#public-signet-15-december-2026-the-readmes-demo-with-the-published-binary-deployment-signet-dev-3-activation-335320).

`signet-dev-3` is the paper family's deployment on public signet, begun at block 335320 on 15 December
2026, so a first sync takes seconds. Its parameters come from a published seed, so anyone can forge its
proofs, and its peg is a custodial development vault ([`BOUNDARY.md`](BOUNDARY.md)). It is for trying
the protocol, not for value. The earlier `signet-dev-2` is halted by the backing rule and kept as the
record of the October runs.

## Chain sources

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

## Verified sync from an indexer

`sb serve` exposes an indexer's replay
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

## Fee funding

A carrier's inputs link carriers at the Bitcoin layer,
outside the paper's privacy claims (§20.5). `sb` offers three models, all
outside the profile: self-funding from a per-wallet fee wallet with fresh
addresses (the change chain still clusters a wallet's carriers), external
funding of an unfunded carrier template by any other wallet (Bitcoin Core's
`fundrawtransaction` or `sb publish --name <other wallet>`), and a sponsored
relayer (`sb relay-serve`, `sb send --relay`) that checks and pays
transfers from its own coins. Who pays, what each party sees and what
happens when a service is down are stated per model in "Fee funding" in
`docs/BOUNDARY.md`, which also has the fourth way: a fee vault paying in
shielded credit ([`FEE-VAULT.md`](FEE-VAULT.md)).

## Indexer state in PostgreSQL

Indexer state lives in a JSON file by default; `--db "<libpq string>"`
(e.g. `host=/var/run/postgresql dbname=shielded_bitcoin`) keeps it in
PostgreSQL instead, one transaction per replayed block, rolled back by
height on a reorganisation. Tables are shared across deployments and keyed
by the deployment's state id (name, activation height and salt), so a name
redeployed at another activation starts from empty rows; one process at a
time holds a deployment's rows (a session lock taken on connect), so a
second `sb` against the same database and deployment is refused while the
first runs.

## Wallet files

Wallet files are encrypted with a passphrase (Argon2id, 64 MiB / 3 passes,
then ChaCha20-Poly1305). The passphrase comes from `--passphrase-file`, the
`SB_WALLET_PASSPHRASE` environment variable, or a terminal prompt.
`wallet-new --no-encrypt` writes a plaintext file; `wallet-encrypt` migrates
one (or changes the passphrase).

## A private signet

`scripts/localsignet.sh` stands up a signet you can mine yourself
(`signetchallenge=51`), funds a wallet and mines on demand; it needs Bitcoin
Core binaries and a Core source checkout for `contrib/signet/miner`.
`deployments/localsignet-dev.json` is the matching profile (activation 100,
dev vault held by the `operator` wallet).

## A static build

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
