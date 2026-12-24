# Circuit, replay and setup soundness: what is accepted, and on whose word (draft, 19 December 2026)

A model document. It adds no mechanism; it inventories every path
that moves value, says which enforcer constrains it, and lists what
is open. Unreviewed beyond the audit session's read of the items
marked so. Where a line below is an open item it says **work item**.

What this is not: a review of a spending policy. The project has no
configurable rule-set, allow-list or budget that an operator edits;
value is protected by proofs every full replayer re-verifies and by
fixed protocol rules. The five properties of §3 come from that other
kind of review and are used here only as a checklist over the
acceptance rule; the finding they produced (§3.5) is one of setup
integrity: which keys and parameters a verifier follows, and who
chose them.

Scope: the main protocol (`PROFILE.md`, Groth16), its development
boundary (`BOUNDARY.md`), the swap extension (`SWAP.md`), the fee
vault scaffold (`FEE-VAULT.md`), the replay proofs
(`REPLAY-PROOF.md`, `REPLAY-PROOF-A.md`) and Variant A where it
differs. The experiments of `POST-QUANTUM.md` are not product code and
are outside.

## 1. The class

Value here is protected by a rule and by nothing else. No key holds
the pool; no hardware attests anything (the project has no enclave,
by an invariant of its own). A note is worth what it is worth because
every replayer applies the same **acceptance rule** to the same
blocks: an envelope either changes the state or is rejected and
logged.

So the class is:

> **An accepting input that should not accept.** An envelope, a
> deployment file or a release request that satisfies the rule as
> written and yet creates value in the pool, or releases value from
> it, that the rule's author did not mean to allow.

It differs from a broken proof system or a stolen key. The proof
verifies, the signature is good, the code does what the rule says;
the rule is what is wrong. The test for every line below is the
audit's: *state the rule, then exhibit the input that satisfies it and
mints or releases what it should not.*

**Who enforces what.** Four enforcers, of unequal strength:

| Enforcer | Where it runs | What it can be lied to about |
|---|---|---|
| The circuit (a statement over public inputs) | in whoever proves; checked by every verifier | nothing, given the setup (§2.1) |
| Replay (the acceptance order, `PROFILE.md` §11) | every full replayer, from blocks | nothing it reads from a block |
| A replay proof's client | a light client | which envelopes exist (§2.2) |
| The operator's code (vault payouts, fee vault) | one host, one key | everything: the key signs what it is given |

## 2. Every path that moves value

The inventory the five properties are checked against.

| # | Path | Direction | Constrained by |
|---|---|---|---|
| P1 | mint, kind `0x02` | into the pool | replay: exactly one output paying exactly `v` to a script of the vault's chain; no proof |
| P2 | transfer, kind `0x01` | none (conserving) | circuit blocks 1–8; replay steps 1–7 |
| P3 | swap, kind `0x03` | none (conserving) | the extension circuit under its own key; replay as P2 |
| P4 | burn, kind `0x04` | out of the pool | the transfer circuit with `v_burn` public; replay rejects `v_burn = 0` |
| P5 | payout from the vault | Bitcoin leaves the vault | the operator's code and one key |
| P6 | fee vault: draw, reclaim | credit to miner fee, credit back to a note | the operator's code, rules R1–R5 and R-R |
| P7 | a mint as a proof client sees it | into the pool, in the client's view | the indexer's word |

## 3. The five properties

### 3.1 Non-vacuity: no rule that in effect allows any spend

* **The transfer statement is not vacuous in itself.** Value
  conservation is one equation over range-checked values (blocks
  6–7); `v_burn` is range-checked for the stated reason that without
  it a value near the modulus creates notes from nothing. A dummy
  input skips the Merkle check only when its value is zero, so it adds
  nothing to the left side. No public input is left unconstrained
  (block 8).
* **Every Groth16 deployment so far is vacuous by its setup, and says
  so.** `signet-dev-*` use an insecure setup from a published seed:
  whoever reads the seed proves any statement, so P2–P4 accept
  anything, and an accepted forged burn is a burn the operator's code
  pays (P5). Every tool prints it. A real rule needs a ceremony
  (`CEREMONY.md`: the tooling exists and has had no outside review) or
  Variant A, which has no setup.
* **The batch circuit of the main protocol's replay proof has no
  ceremony path** and runs on an insecure setup in every deployment
  (`REPLAY-PROOF.md` §4.6). Towards a proof client that proof is
  vacuous today. **Work item**, already recorded there.
* **P7 is vacuous by construction.** A mint carries no proof and is
  valid by a fact of the Bitcoin layer; a client holding headers
  cannot check it, so an indexer can invent one
  (`REPLAY-PROOF.md` §3). Inherent to a light client of this
  boundary, not fixable short of a boundary a proof can cover.
* **P5 is not a rule at all.** The vault is one key. `sb payouts`
  applies gates, but the key signs whatever it is handed
  (`BOUNDARY.md`: "never hold real value").
* **Absent sections reject.** A deployment without `boundary` rejects
  every mint; without `swap`, every kind `0x03`. Unknown kinds are
  rejected and logged.

### 3.2 Completeness: every value-releasing path is constrained

* P1–P4 are constrained for a full replayer, as the table says. P1's
  constraint is replay's reading of the carrier transaction, which is
  why a light source marks the vault ledger **partial**, and a partial
  ledger backs nothing and refuses to mint.
* **P5 is detected, not prevented.** A full replay keeps the vault
  ledger: every spend of a vault coin is classified against the burns
  owed, an output that is no burn's release is a **breach**, and a
  breach halts `sb mint` and `sb payouts` until the block that carries
  it is gone. The backing rule `U ≥ S` is checked, not trusted. None
  of that stops the key.
* **P6 has one stated lever.** The fee vault's operator can spend
  below its credit with `--force` (`FEE-VAULT.md` §6, I2), loud and
  confirmed; a client's exposure is its unspent credit.
* **Nothing pays on a memo.** The `"sbx"` OP_RETURN is recorded as
  opaque carrier data and is not part of replay (the earlier withdraw
  that paid on a memo was replaced by the burn on 3 December 2026).
* **The inventory against the tests** is §5: for each rule, the test
  in which a violation of that rule alone is refused, and the rules
  that have none.

### 3.3 Consistency: no two rules that together loosen

* **One statement, three kinds.** Replay derives `v_burn` from the
  kind and body it parsed (`0` for a transfer or a swap, the body's
  value for a burn), never from the prover, and `h_body` covers the
  kind: an envelope cannot be proved as one kind and accepted as
  another.
* **Two verifying keys over one tree and one nullifier set.** This is
  the place where two rules meet. The argument (`SWAP.md` §3): a
  locked note's leaf carries `h_aux ≠ 0`, the base circuit hashes
  leaves with `h_aux = 0`, so only the extension spends a locked note;
  and its nullifier is keyless, so one locked note has one nullifier
  whichever branch spends it. **Work item for the audit's test:** try
  to exhibit a note with two distinct accepted nullifiers across the
  two circuits (a plain note spent through both, or a locked note
  through claim and refund). The project's own review
  (`REVIEW-SWAP.md`) did not find one; it has not been attempted as a
  stated goal by someone other than the author.
* **Two carriers, one deployment.** A deployment selects OP_RETURN or
  the witness carrier; under one, the other's data is ignored. An
  envelope cannot be accepted once through each.
* **Two deployments.** `const_salt` enters `h_body` and every leaf, so
  an envelope of one deployment does not replay in another. But the
  salt is `SHA-256` of the name **by convention**; see §3.5.
* **Payout and reorganisation.** A payout is recorded under the
  carrier's txid and the burn's `h_body`, so the same burn republished
  under another carrier is not paid twice.
* **Funding and minting.** Every output on a script of the vault's
  chain (`BOUNDARY.md`, "Supply": the profile's first and the
  successors its marked spends add) counts as funding, whatever
  carried it, and only a mint adds to supply: the two rules together
  can over-back the pool, never under-back it.

### 3.4 Enforceability: checked where the input cannot be forged, and closed on failure

* **The statement is a function of the published envelope.** `h_body`,
  `r_anchor`, `v_burn` and `const_salt` are computed by replay; the
  prover supplies only the proof. Rejection never mutates state.
* **The verifying key is pinned.** `transfer_vk_sha256` (and
  `swap.vk_sha256`) are checked on every load; a key file that does
  not hash to the pin stops the tool.
* **What needs full blocks fails closed without them.** A partial
  ledger backs nothing; a proof client does not mint.
* **A Variant A client's obligation.** Its one-step check is against
  the deployment's genesis digest and both keys
  (`REPLAY-PROOF-A.md`). A client that takes the digest from the
  prover checks nothing; the digest is an input the client must hold
  from the deployment, not from the proof.
* **P5 and P6 are not enforceable against their operator.** They are
  enforced on the operator's host by the operator's code:
  write-before-broadcast, one run at a time, the halts. They bind an
  honest operator against mistakes and crashes, and bind nobody else.
  The documents say what would replace each (a covenant or a PIPE
  lock), and `REMAINING.md` §3 why it cannot be built on this stack
  today.

### 3.5 Authority: who can change the rule, and can they do it silently

* **The rule's text.** `PROFILE.md` is versioned; a deployment names
  its version and an implementation refuses any other. A change of
  circuit changes the key and so the pin.
* **A deployment's parameters.** A deployment is an unsigned JSON
  file, parsed and validated field by field. Read in the code
  (`crates/sb-indexer/src/deployment.rs` and Variant A's copy), and
  read again by the audit session:
  * *What is bound.* A replayed state carries `state_id`: the name,
    the activation height, the salt and a digest of the rule
    parameters (profile, network, carrier, the verifying keys' pins,
    `W`, `K_min`, the boundary, and for the main protocol the swap and
    batch sections). A state built under one vault script is not
    resumed under another.
  * *What is not.* The digest omits `setup`, so a ceremony key and an
    insecure seed that pin the same hash are one rule to it (they are
    one verifying key, so one rule for a verifier; the difference is
    who can prove, which is the whole difference). `const_salt` is the
    hash of the name by convention only: the derivation exists and the
    loader never calls it. And the **circuit's** identity is the salt
    alone: two deployments that share a salt and differ in the vault
    script are the same to the circuit and the leaves, though their
    `state_id`s differ. No tool shows a user the identifier of the
    file it was handed before following it.
  * *A Variant A light client* (traced for W5). The genesis digest is
    the hash of the opening before the first block: empty trees and
    the activation height. The client computes it itself, from its
    own deployment file; it binds the height and nothing else of the
    deployment. The step circuits' shapes are rebuilt from the
    client's deployment (activation, `W`, `K_min`, salt, the transfer
    key by its pinned identifier), but the two verifying keys and the
    commitment parameters are **read from files** in the client's
    directory, and the key set's identifier is compared with the
    metadata file beside them: a check that the directory agrees with
    itself. The deployment does not pin the key set. So a light
    client's authority is whoever can write its key directory. A full
    replayer is not exposed: it follows blocks, not keys.
    What this is and is not (the audit session's read of the
    circuit): the salt is a public input the verifier supplies from
    its own deployment, not a constant of the key, so a foreign key
    directory does not make two deployments equal and a proof for
    another salt fails. The exposure is a key that is not this
    circuit's, or commitment parameters whose generators the
    attacker chose, for the same layout of public inputs: either
    lets its maker prove a false step to that client. If the keys
    come from the deployment's publisher it is hardening; if a
    client fetches them from its indexer it is a forgery path.
  **Since 19 December 2026:** the salt is checked against the name
  on load in both families (W1a, #21); a Variant A deployment pins
  the replay chain's key set, identifier and both parameter sets, in
  `replay_pin`, and the deciding client refuses other files, and
  unpinned ones unless told, with a warning (W5, #22). What is
  written above about the salt "by convention" and the unpinned key
  directory describes the state these two closed. **W1b, as built:** the file has an identifier over
  every field (`Deployment::id`); every command prints it on stderr
  with the setup's kind and the vault script, and
  `--expect-deployment` refuses a file with another. `setup` was
  left out of the rules digest on purpose: a ceremony's key and an
  insecure seed that pin one verifying key are one rule of replay,
  and adding the field would have invalidated every saved state for
  nothing a replayer checks. A file with a field the reader does not know is refused on
  load, and the shipped files' identifiers are pinned by tests
  (`deployment_ids.rs` in both families). One asymmetry is kept:
  the swap and batch entries enter the rules digest whole, their
  `setup` included, which is more than replay needs. **What stays:** the file is unsigned,
  so the expected identifier is worth what its source is worth, and
  nothing forces a user to pass one.
* **The setup.** A ceremony's rule is one honest participant per
  phase; the coordinator is not trusted. An insecure seed hands the
  authority to every reader of the file.
* **The operator.** Holds the vault key and the fee vault's wallet;
  publishes its fee rate and margin. It cannot change what replay
  accepts. What it does with the key is visible to full replayers as
  a breach and to nobody else.
* **The indexer of a proof client.** Chooses batch boundaries and the
  list of envelopes; can omit, and can invent a mint (§3.1).
* **The repository.** A release is a signed tag and a crates.io
  publication bound to this repository and workflow; a change of the
  rule there is a public commit.

## 4. Work items, in one place

| # | Item | Property | State |
|---|---|---|---|
| W1a | `const_salt` checked against the name on load | authority | confirmed by the audit session; done (#21, 19 December 2026) |
| W1b | an identifier over the whole deployment file, shown by every command and checkable against an expected one | authority | built as `Deployment::id` and `--expect-deployment`; `setup` was **not** added to the rules digest (see §3.5) |
| W2 | an attempt to exhibit two accepted nullifiers for one note across the base and swap circuits | consistency | five hand-made forgeries refused, four of them shown refused by the leaf and nothing else (`one_leaf_has_one_nullifier`, #25); a search for a forgery that is **not** refused was made by the audit session on 22 December 2026 (three independent readers: the lock and value conservation, a dummy's free position and `rseed`, position and the one set) and found none — by reading the constraints, not by a proof; its two residuals are closed by tests: a dummy built from another wallet's notes publishes only its own keyed nullifiers (`a_dummy_input_is_free_but_keyed_to_its_spender`), and a repeated nullifier has no insertion in the batch circuit (`a_nullifier_already_in_the_set_has_no_insertion`) |
| W3 | a table from each rule to the test that rejects its lone violation | completeness | built, §5; three gaps closed with it |
| W3a | the untraced rows of §5; the mint rule's test for Variant A | completeness | done; two rows end as stated gaps (the commands' halts end to end, fee vault R5) |
| W4 | a ceremony path for the batch circuit | non-vacuity | recorded in `REPLAY-PROOF.md` §4.6 |
| W5 | the replay chain's key-set identifier pinned in the deployment; parameters not trusted from a file | authority, enforceability | traced: not bound today; done for Variant A (`replay_pin`, #22, 19 December 2026); `signet-a-3` carries its pin |
| — | P5, P7: the vault key and the invented mint | all | the development boundary's stated limits; no item short of another boundary |

## 5. Each rule and the test that refuses its violation (W3)

Built on 19 December 2026 by searching the tests for each rule; "by
name" means the test was found and not read line by line. A rule
whose row says **none** has no test in which a violation of that rule
alone is refused. The table is for the main protocol; Variant A has
its own copy of replay and its own tests, traced only where noted.

**The transfer circuit (`PROFILE.md` §8.3), `crates/sb-circuit/tests/transfer.rs`.**

| Rule | Refused in | Note |
|---|---|---|
| 1, 3: keys from `sk_spend`; the spender owns the input | `every_block_is_enforced` (a foreign `sk_spend`) | |
| 1: the input's value is the leaf's | same (value + 100, outputs balanced) | fails by membership |
| 2: membership unless `v = 0` | same (wrong anchor; a non-member with value 1) | the dummy with `v = 0` is shown accepted |
| 4: the nullifier | same (public nullifier + 1; wrong position) | |
| 5: output ciphertext matches the note | same (`c0` + 1) | |
| 6: 64-bit range of `v_burn` | `the_burn_value_is_range_checked` | |
| 6: 64-bit range of a note's `v` | **none** | a note's value is a `u64` in every native type, so no test can hand the circuit a larger one; the constraint is there (`alloc_bounded(.., 64)`) and is exercised only by honest values |
| 7: `v_in = v_out + v_burn` | `every_block_is_enforced` (output + 1), `a_burn_balances_inputs_against_outputs_and_the_public_value` | |
| 8: `N`, `M`, and no free public input | `groth16_prove_verify_and_public_input_binding` (by name) | |

**The swap extension (`SWAP.md` §7), `crates/sb-circuit/tests/swap.rs`.**
E1–E7 each in `every_block_rejects_its_violation`; a zero-value locked
input in `a_zero_value_input_must_be_unlocked`; `v_burn = 0` in
`a_swap_burns_nothing`; one leaf, one nullifier in
`one_leaf_has_one_nullifier`, where four forgeries are shown refused
by the leaf and by nothing else (§4, W2).

**What no spend proof gives.** Neither circuit makes an envelope's two
nullifiers distinct, and neither knows what is already spent: a
zero-value input skips membership, so its `rho` and position are free
and may repeat the other input's (`a_dummy_input_is_free_but_keyed_to_its_spender`
shows the relation holding with one nullifier twice). Uniqueness is
replay's step 5 and the insertion into the nullifier set, which the
batch circuit proves with a strict order check
(`a_nullifier_already_in_the_set_has_no_insertion`,
`crates/sb-circuit/tests/batch.rs`). So nothing may act on a spend
proof alone, and nullifiers are inserted one by one, never
deduplicated as a set. The invariant is written where both circuits
publish a nullifier.

**Replay (`PROFILE.md` §11), `crates/sb-indexer/tests/`.**

| Rule | Refused in | Note |
|---|---|---|
| 1: canonical parse | `replay.rs` (`accept_spend_reject_and_reorg`), `sb-core/tests/props.rs` (a flipped byte), the envelope fuzz targets | |
| 3: the anchor window | `replay.rs`; `sb-cli/tests/publication_e2e.rs` | |
| 4: a root for the anchor | `coverage.rs` (`rejection_classes_and_json_store`, an anchor above the chain) | added with this table |
| 5: nullifiers distinct | `coverage.rs` | |
| 5: nullifier not zero | `replay.rs` | |
| 5: nullifier unspent | `replay.rs`, `swap_replay.rs` | |
| 5: room in the nullifier tree | **none** | `2^32` entries; not reachable in a test without planting state |
| 6: the proof | `coverage.rs` (a flipped proof byte), `wallet_flow.rs` | |
| mint: a deployment without a boundary | `wallet_flow.rs` | |
| mint: one vault output of exactly the value; a valid diversifier | `mint_rules.rs` (no output, two, a split, over, under, another script, an invalid diversifier) | added with this table; before it only "the amount differs" was tested |
| burn: `v_burn = 0` | `wallet_flow.rs` | |
| swap: a deployment without the extension | `swap_replay.rs` | |
| a locked note through the base relation | `sb-circuit/tests/swap.rs` (`a_locked_note_has_no_spend_in_the_base_circuit`) | added with this table: `SWAP.md` §7 listed this break-test and no test of it was found; at the circuit, not through a replayed envelope |

**The boundary and the fee vault (operator's code).**

| Rule | Refused in | Note |
|---|---|---|
| a vault spend that is no burn's release is a breach | `wallet_flow.rs` (one breach, 400 unaccounted) | |
| `sb mint`, `sb payouts` halt on a breach; a partial ledger backs nothing | `sb-indexer/src/vault.rs` (`releases_are_exact_change_is_not_one_and_the_rest_is_a_breach`: a breached `Backing` halts and covers nothing); `sb-cli/tests/cli_e2e.rs` and `variant_a_e2e.rs` (a light source's ledger is partial) | the rule is tested where it is computed; that the two commands stop on it is **not** tested end to end |
| fee vault R1 (signature), R2 (deposit), R4 (`max_fee`, credit) | `sb-cli/tests/fee_vault_e2e.rs` | |
| fee vault R3 (the envelope would be accepted) | `sb-cli/src/relay.rs` (`submit_reports_refusals_and_outages`), `fee_vault_e2e.rs` (an envelope already published) | |
| fee vault R5 (ledger written before broadcast) | **none** | an ordering of two statements; a test of it needs a crash planted between them |

**What the table shows.** Three rules had no lone-violation test and
have one now (the mint's vault payment in all its forms; an anchor
with no root; a locked note taken to the base circuit, which a
document claimed was tested). Two have none and are stated: the range of a note's
value, which native types cannot violate, and a full nullifier tree.
Variant A's replay asserts the parse, both anchor rules, duplicate
and spent nullifiers, the proof and the zero burn
(`sba-indexer/tests/replay.rs`) and the mint rule's seven violations
(`sba-indexer/tests/mint_rules.rs`); the last two came with W3a,
which also traced the rows first left untraced. What W3a leaves
stated: the two commands' halts are tested at the ledger and not
end to end, and R5 has no test.

What this document does not claim: that the list of §2 is complete
because it is written down, or that any line marked as holding has
been checked by anyone but the author and the project's own reviews.
