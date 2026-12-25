# One small hash-based proof for a batch of shielded transfers

Backs `docs/POST-QUANTUM.md` §4.0a. An experiment with Plonky2 1.1.0
(FRI over Goldilocks, Poseidon, native recursion); nothing here is
product code, and the transfer relation in `src/bin/transfer.rs` is
this experiment's own and unreviewed.

```sh
# <transfers> <rate_bits> <queries> <pow_bits> [plain]
cargo +nightly run --release --bin transfer -- 8 8 26 16 plain
# a chain of <hashes> hashes in place of the transfer: <hashes> <proofs> <rate_bits> <queries> <pow_bits> [zk|plain]
cargo +nightly run --release -- 4000 8 8 13 16 zk
```

A chain of steps (§4.0b, §4.0c): a pool end to end. Step 1 mints;
each later step verifies the previous step and one proof for a batch
of transfers that spend the notes the step before created, checks
their anchors against a history of roots, and updates the note tree
and the nullifier set:

```sh
# <transfers per step> <steps> <rate_bits> <queries> <pow_bits> [cycle_bits]
cargo +nightly run --release --bin chain -- 8 3 8 26 16 14   # 2 transfers a step: cycle_bits 13
```

The pool as two programs that share only bytes (§4.0d): a maker of
envelopes and a follower with no secret, which also reads
`step-<s>.env.mined` when a carrier left one:

```sh
cargo +nightly run --release --bin pool -- make 2 3 8 26 16 dir
cargo +nightly run --release --bin pool -- follow 2 8 26 16 13 dir
```

Two aggregators on one state (§4.0n, row 13 of §6.1): A and B build
batches on the same state over disjoint notes; the follower takes A,
then B (built before A landed: a past anchor, other nullifiers, so it
stands); C, who bundled A's transfers again under its own key, is
refused as a whole and was paid nothing for its proving; then A spends
its fee note as an ordinary input. The batches' proofs are real, the
follower's acceptance is the native check; the step proofs are not
made (they follow from accepted inputs as in `follow`):

```sh
cargo +nightly run --release --bin pool -- race 8 8 26 16 dir
```

A batch as bytes (§5.1g), for a Bitcoin transaction to carry, and its
checker, which needs no key file:

```sh
cargo +nightly run --release --bin envelope -- make 8 8 26 16 batch8.env
cargo +nightly run --release --bin envelope -- check 8 26 16 batch8.env
```

`plain` keeps zero knowledge in the transfers' own proofs and drops it
from the proofs that verify them. Without it every proof is zero
knowledge, the last circuit grows with the number of queries, and the
runs with many queries need more than 20 GB.

Each run prints the size of every proof on the way, the last proof's
size per transfer, and the query-phase bits under two readings: every
query counted in full (a conjecture, disproved near capacity in its
original forms) and counted at half (the Johnson radius).

Plonky2 needs a nightly Rust toolchain. Memory: 14 GB for the runs in
the study's table, on two threads.

`--bin compose` checks the facts §4.0f's composition argument uses:
two proofs of one transfer differ, and so do two proofs above the same
transfer proofs (the library randomises unused public-input wires).

## Notes through ML-KEM (`kpool.rs`, `note.rs`)

Backs `docs/POST-QUANTUM.md` §4.1b (v2.39). `note.rs` is
`transfer.rs`'s relation with a key that sees without spending,
randomness in the commitment and each output's value under a pad;
`kpool.rs` is `pool.rs` over it, with two ML-KEM-768 ciphertexts a
transfer in the envelope (`ml-kem` 0.3.8, feature `hazmat`) and a
third command:

    kpool make   <transfers per step> <steps> <rate_bits> <queries> <pow_bits> <dir>
    kpool follow <transfers per step> <rate_bits> <queries> <pow_bits> <cycle_bits> <dir>
    kpool scan   <transfers per step> <dir> <wallet 0|1>

`scan` holds one wallet's viewing key and reads the envelope files.
The other programs here keep the earlier relation. Plonky2 1.1.0
needs a nightly compiler; on a stable one the run used
`RUSTC_BOOTSTRAP=1`. Wallet keys and encapsulation bytes come from
fixed seeds: this is not a wallet.
