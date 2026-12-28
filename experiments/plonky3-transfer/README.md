# The transfer relation in Plonky3's recursion library

Backs `docs/POST-QUANTUM.md` §4.0h. An experiment: nothing here is
product code, and the library it runs on says of itself that it is
under active development and has not been audited.

Two files, both examples for `Plonky3/Plonky3-recursion` at `3a69ba6`:

* `sb_transfer.rs` goes to `circuit-prover/examples/` (add an
  `[[example]]` entry named `sb_transfer` to `circuit-prover/Cargo.toml`).
  The hash-only 2-in-2-out relation of `experiments/plonky2-zk-shrink`,
  proved once with the library's default configuration.
  `sb_transfer tamper` gives a witness whose outputs exceed its inputs
  by one; `sb_transfer damage <n>` feeds the verifier `n` damaged
  copies of the proof and counts what happens.
* `sb_transfer_rec.rs` goes to `recursion/examples/` (examples there
  are found without an entry). It is the library's own
  `recursive_fibonacci.rs` (MIT or Apache-2.0, as the library) with
  the base circuit replaced by the same relation, one field kept
  (KoalaBear, Poseidon2, degree-4 challenge field) and the base proof
  given the tables of a recursive layer. Its options are the
  original's: `--num-recursive-layers`, `--zk`, `--log-blowup`,
  `--security-level`.

* `sb_transfer_agg.rs` also goes to `recursion/examples/`. It is the
  library's `recursive_aggregation.rs` with its dummy leaf replaced by
  the same relation and every leaf a different transfer
  (`--aggregation-arity`, `--num-recursive-layers` for the depth,
  `--zk`). Its root does not carry the leaves' public inputs: §4.0i.

* `sb_batch.rs`, also for `recursion/examples/`, is written from the
  library's tests and not from an example: leaves that export a
  statement, the trusted 2-to-1 aggregation, a root verified against
  the whole batch's statements and against three wrong lists (§4.0j).
  `sb_batch <transfers> <log_blowup> <queries> <query_pow_bits> [digest 0|1] [hiding 0|1] [root_log_blowup root_queries root_pow_bits [root_log_arity root_log_final_poly root_cap_height]]`
  (the last groups put the root alone under its own configuration; the
  run prints the parts of the root),
  for example `sb_batch 8 4 27 16 1 1`.

* `hashed-statement.patch` is a change to the library itself, not an
  example: `patch -p1` at the library's root. It adds one way to
  install the statement of a trusted aggregation — a hash of the two
  children's statements under a tag — and a constructor
  `TrustedPreparedAggregation::new_hashed` that uses it. With it
  applied, `SB_NODE_HASH=1 sb_batch 8 4 27 16 1 1 6 18 16 3 0 0`
  gives a root whose statement is 8 elements for any batch (§4.0j,
  v2.21). The root node also hashes two limbs of its prover's
  choosing after its children's statements (`new_hashed`'s count of
  extra limbs, `prove_with_extra`): the aggregator's key (v2.25).
  Since v2.26 it also adds a one-child layer whose statement a
  caller's relation defines over the verified child's statement
  (`VerifiedStatementTargets::install_relation`,
  `TrustedPreparedLayer::new_with_relation` and its
  `prove_with_extra`). The patch is ours, is not part of the library
  and has not been reviewed by anyone.

* `sb_step.rs`, also for `recursion/examples/`, needs that patch. A
  step of the pool as a leaf of the library's state-transition
  composition (§4.0k): it verifies one batch root and proves what the
  batch does to the pool's state, with the statement
  [state before, state after, 1]; two steps are then merged into
  [state before, state after, 2].
  `sb_step <transfers per batch> <log_blowup> <queries> <query_pow_bits>`,
  for example `sb_step 8 4 27 16`; `sb_step relation 8` proves the
  step's relation alone, without a batch proof under it and with the
  prover's lookup debugger on.

* `sb_chain.rs`, also for `recursion/examples/` with that patch. A
  chain of steps from an empty state (§4.0l): the step of `sb_step.rs`
  with mints, burns, the log and the sums minted and burned; a step
  without a batch; two batches, the second spending the first's
  outputs; the three steps merged into [empty state, state 3, 3].
  `sb_chain <transfers per batch> <log_blowup> <queries> <query_pow_bits>`,
  for example `sb_chain 8 4 27 16`; `sb_chain relation <mints> <transfers>`
  proves the relation alone with the lookup debugger on and tries a
  burn the transfer did not sign and a burn above the fee.

* `sb_cycle.rs`, also for `recursion/examples/` with that patch. One
  verifier key for a chain of any length (§4.0m): a node verifies a
  left proof whose key is on wires and a batch root, proves the step
  inside itself, and takes as its left child the base or itself; the
  statement carries a hash of the key, which the last verifier checks.
  The run iterates until a node takes its own proof, then uses it
  twice more. `sb_cycle <transfers per batch> <log_blowup> <queries> <query_pow_bits>`,
  for example `sb_cycle 2 4 27 16`. Three to six more numbers add a
  last layer over the final proof at its own configuration (blow-up,
  queries, proof-of-work bits, then folding arity, final polynomial
  and cap height, all logs): `sb_cycle 2 4 27 16 6 18 12 3`. Since
  v2.31 every slot of a batch has a bit, active or spare, and the
  chain it builds has batches with spares (the run of §4.0m v2.28–v2.30
  is the file before that commit). It needs the patch's `new_cyclic`
  and `prove_cyclic` (since v2.28 the patch touches four files): a
  two-child node whose statement a caller's relation defines, with the
  left child's preprocessing commitment left unconstrained for that
  relation to constrain. That removes a pin the library relies on; a
  relation that does not constrain the key proves nothing.

The relation text differs between the standalone file and the other two in one call: the
recursive example packs the tag and the value through the recompose
table "with coefficient lookups", the form the recursive layers use.

```
cargo build --profile optimized -p p3-circuit-prover --example sb_transfer
cargo build --profile optimized -p p3-recursion --example sb_transfer_rec
target/optimized/examples/sb_transfer damage 4000
target/optimized/examples/sb_transfer_rec --num-recursive-layers 2 --zk --log-blowup 6
```

The larger blow-ups need memory: at `--log-blowup 8` the run was
killed at 20 GB.

* `sb_note.rs` goes to `circuit-prover/examples/` beside
  `sb_transfer.rs` (an `[[example]]` entry named `sb_note`, and
  `ml-kem = { version = "=0.3.8", features = ["hazmat"] }` among that
  crate's `[dev-dependencies]`; the feature exposes the deterministic
  encapsulation a payer's disclosure repeats). The same relation with
  a key that sees without spending, randomness in the commitment and
  the output's value under a pad the relation ties to the commitment;
  outside the circuit, addresses with an ML-KEM-768 key, a recipient's
  scan, a payer's disclosure (§4.1b). `sb_note tamper` gives outputs
  that exceed the inputs by one, `sb_note tamper-cv` a masked value
  that is not the committed one (both refused by the runner, as an
  inconsistent witness). Since v2.62 the proof is verified against
  its statement through the Statement table, and the same proof is
  then handed a statement with one changed coefficient (a nullifier,
  an output's `cv`, the fee), each refused by the verifier. Its keys
  and encapsulation bytes come from a toy generator: it is not a
  wallet.
  Since v2.38 `sb_cycle.rs` runs this relation (a transfer's
  statement is 18 limbs); `sb_batch.rs`, `sb_step.rs` and
  `sb_chain.rs` keep the earlier one, as measured in their sections.
