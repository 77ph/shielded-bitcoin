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
