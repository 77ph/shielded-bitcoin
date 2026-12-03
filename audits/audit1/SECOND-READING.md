# Audit 1, second reading: a re-audit of 472edd7, 2026-12-02

The decorrelated second reading of [audit 1](README.md), made by the same
auditor and reconciled into the report there.
Translated from the Russian original; the translation drops local paths
and keeps the proof-of-concept tests' names without publishing their code.
Its findings are numbered H-, M- and L- here; [`README.md`](README.md)
gives each its `SBTC-2026-12-02-NN` number, its issue and its fix.

- **Repository:** `77ph/shielded-bitcoin`.
- **Audited version:** `main @ 472edd72784f44abca07780a661b35e738bc7d8c`.
- **Previous round:** an earlier internal round at
  `4a4c379313b36e8d858620c84b2b755468f56507`; its findings' status is below.
- **Date:** 2026-12-02 (UTC).
- **Nature:** an internal read-only audit; no live transaction and no
  external RPC was used.

## Summary

Between the two versions: 47 commits, 78 files changed, about 3 262 lines
added and 408 removed. The developers closed the earlier Critical
(ceremony), the High for the full block sources, most of the Medium and
many Low. But the witness-commitment fix did not reach the `light:` source,
and some fixes were not carried to variant A or do not bind every
parameter of the state.

| Level | Count | In short |
|---|---:|---|
| High | 1 | `light:` does not authenticate the witness envelope through the txid partial Merkle tree |
| Medium | 5 | variant A's payout without depth; the fee vault across an ABA reorganisation; incomplete deployment binding; slow drip; an unbounded Electrum enumeration |
| Low | 5 | light-state validation; `decide_latest`; the relay's pending set; the passphrase file; a non-atomic in-process proof sync |

**No new Critical.** The earlier universal Groth16 forgery through the
ceremony's identity element is gone. The High below lets a malicious light
indexer put into a client's state a mint or transfer that is not in the
real block. Under the development boundary that can turn into a real BTC
payout by the operator; a wrong light root by itself is not accepted by an
honest full replay.

The proofs of concept use synthetic blocks and the real `BlockView`,
replay and CLI code. They are not evidence of exploitation on the current
signet or on mainnet and do not estimate damage.

## Scope and method

The changes across the whole workspace were checked: `sb-primitives`,
`sb-core`, `sb-common`, `sb-circuit`, `sb-indexer`, `sb-wallet`,
`sb-ceremony`, `sb-cli`, variant A and `sba-replay`. The critical paths
that did not change — acceptance, mint, state persistence, the witness
carrier — were read again. Vendored third-party code was not re-audited as
a whole.

For each earlier finding the fix's code was checked, not only its commit
message, together with the neighbouring implementations and whether the
new guard can be bypassed. Regression proofs of concept for the new paths
were written in a separate clone.

---

## High

### H-1: `light:` does not authenticate the witness envelope; the indexer substitutes a mint or a transfer

**Where:**

- `crates/sb-common/src/chain/light.rs`: only `(index, txid)` pairs are
  compared, and the source is marked `partial_blocks`;
- `crates/sb-indexer/src/replay.rs` and
  `variants/a-halo2/crates/sba-indexer/src/replay.rs`: the full
  `check_block` and the BIP-141 witness commitment are skipped for partial
  blocks;
- `README.md` stated that the indexer "cannot forge, alter or reorder a
  carrier".

**Mechanism.** A txid does not include the witness. A malicious light
indexer can take a real transaction with suitable outputs, replace its
witness with a tapscript carrying any published or self-made envelope, and
build a correct txid partial Merkle tree. `into_block` accepts the view,
and replay reads the envelope from the substituted witness.

The BIP-141 witness commitment would catch it, but the partial view holds
neither the coinbase nor the witness tree, and the code did not check it.
An added `|<full source>` helps only against the choice of another chain:
the block's hash stays the same.

**Impact.** A mint needs no proof: one vault output of the right amount is
enough, so a light client credits a mint that was not in the real block. A
transfer needs a valid proof, but an attacker can make in advance a valid
envelope to the operator's address with a payout memo, never publish it on
the real chain, and have the malicious indexer attach it to an ordinary
transaction with the same memo. An operator syncing through a light source
sees an incoming withdrawal and pays BTC, though an honest full replay
holds no such transfer.

This goes beyond the documented trust in enumeration: it is not hiding
carriers but substituting their content. `docs/REPLAY-PROOF.md` correctly
notes that a witness deployment needs a second, wtxid tree, but the
`light:` implementation had none and did not refuse such a deployment.

**Proof of concept:** the test
`light_witness_substitution_fabricates_a_mint_not_in_the_real_block`. The
substitution keeps the txid and the block hash and breaks only the witness
commitment; the full `check_block` refuses it, the light view accepts it,
and the real replay credits the fictitious mint. **Ran successfully.**

**Fix.** Until a wtxid Merkle proof with the coinbase and the BIP-141
commitment exists, forbid `light:` for `CarrierMode::Witness` at the CLI
and when the source is created; or extend `BlockView` with a full
authentication of the witness. A txid partial Merkle tree alone is not
enough.

---

## Medium

### M-1: variant A still pays payouts at zero depth

**Where:** `variants/a-halo2/crates/sba-wallet/src/payout.rs`,
`variants/a-halo2/crates/sba-cli/src/lib.rs`.

In the base implementation the fix requires `note.height + k_min <= tip`.
In variant A `pending_payouts` takes neither the tip nor `k_min`: any note
with a memo is payable at once, and the CLI then calls `ctx.pay`.

**The attack repeats the earlier M-3:** a withdrawal C1 gets one
confirmation and the operator pays; a shallow reorganisation removes C1;
the user publishes the same envelope with new fee inputs as C2. The
deduplication is by carrier txid, so C2 is paid again for the same
economic withdrawal.

**Proof of concept:** a test showing both the immediate payout at height
100 and the payout pending again after the txid's replacement, with the
first payout recorded. **Ran successfully.**

**Fix.** Carry the base's signature `pending_payouts(events, tip, k_min)`
and its depth check to variant A; add refused-payout reporting and a
reorganisation regression.

### M-2: an ABA reorganisation deletes a settled reclaim and returns both the credit and the paid note

**Where:** `crates/sb-cli/src/vault.rs`.

At `k_min` depth an entry is marked settled, and its `raw` and
`nullifiers` are then deleted. If the branch then disappears, the settled
reclaim is deleted whole and `a.reclaimed` decreases. If the original
branch returns (A → B → A), the reclaim is present in replay again, but
there is nothing to restore the entry from: the raw transaction and the
entry itself are gone.

**Result.** The client owns the paid shielded note again and gets back the
whole credit at the same time; it can use that credit again while the
vault has backing. Settled draws lose their accounting the same way: when
the branch returns, the publication is there and the fee charge is gone.

**Proof of concept:** `crates/sb-cli/tests/fee_vault_e2e.rs` extended:
after the existing deep-reorganisation test, the saved original branch is
restored block by block with the same headers, and the test checks both
`credit == left_now + 2000` and `balance == before + paid`. **Ran
successfully in release**, 1/1 in 126.80 s.

**Fix.** Do not delete an entry when its settled transfer disappears.
Return it to unsettled with its raw transaction, nullifiers, height and
txid kept; settle again when it reappears. An ABA regression is needed, not
only A → B.

### M-3: the deployment binding includes neither the profile, the carrier nor the verifying key

**Where:** `crates/sb-indexer/src/deployment.rs`,
`crates/sb-indexer/src/replay.rs`,
`variants/a-halo2/crates/sba-indexer/src/deployment.rs`.

`state_id = name@activation/salt`. It does not change when the profile
version, `OP_RETURN` ↔ witness, the transfer or batch verifying key, the
window, `k_min` or the development boundary change, so `bind_state` accepts
an old state under other replay rules.

**Scenario.** A profile with the same name, activation and salt changes its
carrier or its ceremony key. The old JSON or Postgres state loads without
an error and continues from its old tip, though acceptance and the leaf and
envelope semantics may have changed: a lasting divergence from honest
indexers. Notably, the audited diff changed the batch verifying key of
`deployments/signet-dev-2.json`, and the state id does not depend on it.

**Proof of concept:** the test
`state_id_does_not_bind_profile_carrier_or_verifying_key` shows the id
equal across all three changes. **Ran successfully.**

**Fix.** Put every consensus-critical parameter in the state id: family
and profile, carrier, verifying-key ids, the acceptance and boundary
parameters. An unbound, non-empty legacy state needs an explicit migration
or rescan, not an automatic acceptance of whatever the current id is.

### M-4: the HTTP timeout fix does not stop a slow drip

**Where:** `crates/sb-common/src/net.rs`, called from `chain/light.rs`,
`proof.rs`, `chain/esplora.rs` and `chain/rpc.rs`.

`timeout_read(60)` bounds one socket read, not the request. A server can
send one byte a little less often than every 60 seconds. The 64 MiB cap
ends unbounded memory growth but lets a sync be held practically for ever.
This is what remained of the earlier M-8.

**Fix.** A deadline on the whole request and response, redirects and body
included, not only connect, read and write timeouts; a regression with a
drip-feeding server.

### M-5: the Electrum transaction enumeration has no upper bound

**Where:** `crates/sb-common/src/chain/electrum.rs`.

`block()` asks `blockchain.transaction.id_from_pos` until the first
application error. A malicious Electrum server can withhold that error and
return transaction ids for ever. The `Vec<Txid>` grows until memory or time
runs out; the Merkle, duplicate and witness checks run only after the
enumeration ends. The line cap and `MAX_SKIPPED` do not bound this path:
every answer is well formed and carries the expected id.

**Fix.** Bound the total number of transaction ids by what a 4 MWU block can
hold (with a margin, like `MAX_TX_COUNT` in the light source) and stop the
sync with an error beyond it; a bounded-time regression against a server
that always answers.

---

## Low

### L-1: light-state validation does not prove the statement events consistent

`crates/sb-indexer/src/replay.rs` skips events with an empty `raw`: their
outputs, `h_aux` and `h_body` are not used to recompute the leaves, and
duplicate nullifiers are not checked. `statement_event` only deserialises
the fields. A corrupted JSON file can change what the wallet sees while the
tree stays the same. Checkpoints are checked only for strictly increasing
heights, not for `first == activation` and continuity. A local corruption
and integrity case, not a remote proof forgery.

### L-2: `decide_latest` returns an inconsistent pair for an unfinished fragment

`variants/a-halo2/crates/sba-replay/src/chain.rs` always returns
`opening_after.height − 1` with `s_next`. For a fragment in progress that
is the last complete height, while the digest already includes the applied
slots of the next block. The crate's own test pins `(1002, s4)`, where
`s4` holds three mints of block 1003. With activation 0 the first fragment
can underflow. The CLI does not store the height, so Low; the external API
misleads.

### L-3: the relay drops a pending entry at the first replay, without reorganisation maturity

`crates/sb-cli/src/relay.rs` removes a nullifier as soon as it appears in
the replayed set. If the carrier then disappears in a reorganisation, a
resubmission of the same envelope is not recognised as already paid, and
the relayer spends the fee again. The ledger should keep nullifiers until
`k_min` and return them to pending when they disappear.

### L-4: the passphrase file's permissions are not checked

Wallet files are now created `0600`, but `crates/sb-cli/src/main.rs` and
its variant-A counterpart read the passphrase file without checking or
warning about a world-readable mode. What remained of the earlier M-5,
lowered to Low once the wallet files were fixed.

### L-5: `proof:` sync is not atomic within one process

**Where:** `crates/sb-indexer/src/proof.rs`.

`apply_fragments` adds leaves, nullifiers and events while decoding `txid`
and `ct_out` in the same loop. An error in a later slot returns without
rolling back what was already changed. The separate undo exists only for a
mismatch after a complete `apply_fragments`, and it does not restore
`light.nf_root` and `nf_size` either.

**Impact.** With a malformed second slot in the activation block, the next
`proof::sync` on the same `ReplayState` no longer starts from the genesis
and needs a fresh state. With an earlier checkpoint a further rollback can
heal it. A one-shot CLI usually loses the uncommitted state on exit, so
**Low for the in-process API**, not a lasting denial of service of the CLI.

**Proof of concept, run:** `malformed_activation_block_poisons_light_state`.
Two real calls on one state: the first mint stays without a checkpoint, a
valid retry is refused, a fresh state accepts both mints.

**Fix.** Parse the metadata before mutating, or apply the block to a
temporary state; on any error restore the whole snapshot, `LightView`
included.

---

## The earlier round's findings

| Earlier | Status at `472edd7` |
|---|---|
| C-1 / C-1b, the ceremony's identity element | **Fixed:** the identity is refused in `same_ratio`, the proof of knowledge, shape and transition, phase 2 and key generation; regression tests present |
| H-1, full blocks' Merkle tree and duplicates | **Fixed:** the full `check_block` refuses; the light partial Merkle tree also refuses `IdenticalHashesFound` (proof of concept) |
| H-2, the witness commitment | **Fixed for full sources**; the light remainder is the new H-1 |
| H-3, a single-connection HTTP denial of service | **Fixed:** per-connection read and write threads, a total read deadline, caps, a write timeout |
| M-1, the batch's `h_aux` | **Fixed:** kinds 0, 1, 2; non-swap slots zero; the swap's `h_aux` public inputs |
| M-2, the wallet's reorganisation scan | **Fixed for the real carrier semantics:** a digest of the whole txid and height sequence, and `scan --rescan` |
| M-3, payout depth | **Fixed in the base; variant A remains, M-1** |
| M-4, the backing guard for deposit and swap locks | **Fixed** |
| M-5, wallet file permissions | **Fixed for wallets; the passphrase warning is L-4** |
| M-6, swap lock depth | **Fixed** |
| M-7, the light `tx_count` out of memory | **Fixed, cap 65 536** |
| M-8, an HTTP client without a timeout or a body cap | **Body cap added; the slow drip is M-4** |
| M-9, proof sync with the Postgres store | **Fixed by refusing a non-light store** |
| M-10, a full replay over a light state | **Fixed by a symmetric guard and binding** |
| M-11, an oversized block wedging the follower | **Fixed by fragmentation and tests; the API edge is L-2** |
| M-12, state and deployment confusion | **Partly fixed; the remainder is M-3** |
| L-1 to L-21 | Most addressed; the relevant remainders and new variants are above. The `f64` parsing of BTC amounts from RPC and other local robustness notes were not raised in severity |

## Areas checked without new findings

- The ceremony: the zero-ratio and identity class is closed in every
  pairing check examined; the beacon v2 and the bounded readers do what
  they are for.
- Transfer, swap, batch: the earlier freedom of `h_aux` is gone; the new
  public inputs go through the verification path.
- The full Esplora, RPC and Electrum sources: the Merkle root, duplicate
  txids and the witness commitment are checked centrally and again in
  replay. For `light:` a duplicate-tail mutation is refused by
  `PartialMerkleTree` itself (`IdenticalHashesFound`), so no finding there.
- `sba-replay`: the fragmentation of an oversized block agrees with the
  native relation, chaining and rollback; no new proof-soundness violation.
- Wallet permissions, the base's payout depth, the backing guards, swap
  lock maturity, the HTTP server's deadlines and caps: the fixes do what
  they claim.

## Execution and verification

- `cargo fmt --all -- --check` and `git diff --check`: **pass**.
- `cargo test -p sba-wallet --test reaudit_payout`: **1 passed**; the
  immediate payout and the second payout after the txid's replacement
  confirmed.
- `cargo test -p sb-indexer --test reaudit_light`: **3 passed**; the
  witness-substitution mint and the incomplete state id confirmed by
  execution. A separate regression shows the duplicate tail refused by
  `IdenticalHashesFound`; the first duplicate candidate was withdrawn.
- `cargo test --release -p sb-cli --test fee_vault_e2e`: **1 passed** in
  126.80 s; the ABA reorganisation confirmed.
- `cargo test --release -p sb-cli --test proof_e2e
  malformed_activation_block_poisons_light_state`: **1 passed** in
  75.50 s; the non-atomic in-process `proof::sync` confirmed.
- The whole `cargo test --release -p sb-cli --test proof_e2e`: **2 passed**
  in 699.53 s, the original long proof flow and the activation proof of
  concept.
- The rest of `sb-cli`: unit 6, `ceremony_cli` 1, publication 1 (66.68 s),
  swap 1 (237.97 s), witness 1 (79.47 s) — **all pass**. The first
  workspace shard also confirmed `cli_e2e` 1/1 in 181.30 s and the fee
  vault 1/1 in 124.46 s.
- A single workspace test in debug and in release twice reached the set
  wall-time limit without an assertion failure. **The same coverage was
  then completed by decomposition**, not declared skipped: the `sb-cli`
  shards above plus `cargo test --locked --release --workspace --exclude
  sb-cli --jobs 2 -- --skip variant_a_cycle --test-threads=1`, **pass**,
  exit 0 in 960 s, every test and doc-test result without failures.
- The separate CI job `cargo test --locked --release -p sb-cli --test
  variant_a_e2e --jobs 2 -- --test-threads=1`: **2 passed** in 503.82 s,
  both carrier cycles complete.
- `cargo build --locked --release --workspace --jobs 2`: **pass**, exit 0,
  with two Cargo warnings about unused dependencies (`sb-circuit`, `sha2`).
- `cargo clippy --locked --workspace --all-targets --release --exclude
  halo2_proofs --exclude vesta-ecc --jobs 2 -- -D warnings`: **pass**.
- `python3 scripts/poseidon_params_check.py` and
  `python3 scripts/poseidon_params_check_a.py`: **pass**; the base and
  variant A round constants and MDS matrices over Fp and Fq matched the
  independent reference generators.
- The PostgreSQL and service tests, the ignored recursion and heavy-hardware
  tests, the fuzz and live jobs and the musl static build were not run and
  are not part of the stated pass.

The audit's own changes were made only in a separate clone: two new test
files and regression additions to two existing end-to-end tests. The
user's clone was not modified.

## Priority of fixes, as recommended

1. H-1: stop trusting the current `light:` for value-holding use; above
   all, forbid witness deployments until wtxid authentication exists.
2. M-1: align variant A's payout depth with the base before operator
   payouts are used.
3. M-2: make the fee vault's ledger transactional across reorganisations;
   L-5: the same for proof sync on errors.
4. M-3: widen the deployment identity and migrate the state.
5. M-4, M-5 and the Low items as operations need.
