# Audit 1: the whole code base at 472edd7, 2026-12-02

An internal audit: one of the project's authors, acting as an auditor
rather than as a developer, with an AI model from another vendor than the
one that writes the code — a multi-agent adversarial
audit, then a second, decorrelated reading of the same commit, reconciled
into this report. It is not an external audit. Translated from the Russian
original; the translation drops only working notes (local paths, internal
references) and adds the issue and the fix of each finding.

- **Date:** 2026-12-02 (UTC). The findings are numbered `SBTC-2026-12-02-NN`.
- **Repository:** `77ph/shielded-bitcoin`, public.
- **Audited head:** `472edd72784f44abca07780a661b35e738bc7d8c` (`main`), a
  full audit of the current code, not a diff.
- **State of the project:** source code only; no live transaction and no
  external RPC was used. Test networks only.
- **System:** a Zcash-style shielded pool pegged to BTC. Profile S is
  Groth16 over BLS12-381/Jubjub with arkworks (`crates/*`); profile A is
  Halo 2 (PLONKish) over Pasta with a recursive in-circuit replay proof
  (`variants/a-halo2/*`).
- **Second reading:** [`SECOND-READING.md`](SECOND-READING.md), the
  decorrelated audit of the same commit, reconciled below.

## Method

Three runs of a multi-agent adversarial audit (88 agents, about 9.96 M
tokens: a map of the code, adversarial dimensions, a verification of each
finding, a coverage critic, three times), then a firsthand break-test of the
crux points by the lead auditor rather than by a subagent: an exploit
proof of concept for SWAP-1, a break-test of its fix in both directions, a
gate-level check of the in-circuit relation `batch.rs` and a line-level
check of the light-client decider `chain.rs`.

Round 1 (profile S, 42 agents); coverage critic: not covered. Round 2
(profile A and the fine points of profile S, 31 agents); critic: not
covered. Round 3 (the soundness of the recursion in depth: `batch.rs`, the
field arithmetic, transcript parity, the Groth16 randomness, the patched
`halo2_proofs`; 15 agents at high effort); critic: two crux points checked
only structurally, which the lead auditor then checked firsthand.

## Verdict

**Critical 0, High 2, Medium 6, Low about 15, Info about 9**, after the
reconciliation with the second reading; plus one carried obligation, the
peg's backing, which is not a live vulnerability.

**No confirmed path to an unbacked mint, inflation, a double spend or a
forged membership was found** — neither in the transfer, swap and batch
relations of profile S nor in the recursive state relation `batch.rs` and
the light-client decider `chain.rs` of profile A, checked firsthand at gate
and line level. The core of soundness holds. The two High findings are a
hole in the swap's padding flag and a hole in the light client's chain
authentication; each is fixed in one place.

**This is not an endorsement of any deployment.** "Clean" refers to the
source code at `472edd7`, not to anything deployed. The project itself
marks the peg as a development boundary: never hold real value with it.

| # | Severity | Finding | Where | Issue | Fix | State |
|---|---|---|---|---|---|---|
| SBTC-2026-12-02-01 | **High** | Swap (profile S): an input with `v == 0` need not be unlocked, so the keyless `nf_lock` of someone else's locked note can be published, freezing the counterparty's locked note for good (SWAP-1) | `crates/sb-circuit/src/swap.rs` | #1 | d268bfe | fixed, with a regression test |
| SBTC-2026-12-02-02 | **High** | Light client (both families) under the witness carrier: witness data is not authenticated, so a malicious indexer can substitute, forge or reorder carriers (LIGHT-1) | `crates/sb-common/src/chain/light.rs`, `carrier.rs`; both replays | #2 | 3636c2c | fixed, with a regression test |
| SBTC-2026-12-02-03 | Medium | Recursive verifier (profile A): `squeeze_split` does not canonicalise the Fiat–Shamir challenge, a `+p` alias gives about one free bit per challenge (grind-bounded) | `variants/a-halo2/crates/sba-replay/src/transcript.rs` | #3 | c857a78, 3c788de, d9dd83c | fixed, with a regression test; new key set and chain restart |
| SBTC-2026-12-02-04 | Medium | Variant A pays a payout at zero depth: a shallow reorganisation and a rebroadcast under a new txid make the operator pay twice | `variants/a-halo2/crates/sba-wallet/src/payout.rs` | #4 | 4164327 | fixed, with a regression test |
| SBTC-2026-12-02-05 | Medium | Fee vault: an A → B → A reorganisation loses a settled reclaim, returning both the paid note and the credit to the client | `crates/sb-cli/src/vault.rs` | #5 | 6cd6306 | fixed, with a regression test |
| SBTC-2026-12-02-06 | Medium | The replay state's id (`name@activation/salt`) does not bind the profile, the carrier, the verifying keys or the window, so an old state resumes under changed rules | `crates/sb-indexer/src/deployment.rs`, `replay.rs` | #6 | 79ead2d | fixed, with regression tests |
| SBTC-2026-12-02-07 | Medium | HTTP client: a per-read timeout, not a whole-request deadline, so a slow-drip server holds a sync indefinitely | `crates/sb-common/src/net.rs` | #7 | ddb9948 | fixed, with regression tests |
| SBTC-2026-12-02-08 | Medium | Electrum source: a block's transaction enumeration has no upper bound | `crates/sb-common/src/chain/electrum.rs` | #8 | 270ad32 | fixed, with a regression test |
| obligation | — | The peg (mint, withdraw, payout) is a documented custodial development boundary; backing the pool trustlessly is code to write now | `docs/BOUNDARY.md`; replay's mint acceptance | #9 | 8f573b9, 3b683ba, 3b5ca17 | built: the redeem is a proven burn, and replay enforces the backing rule |
| SBTC-2026-12-02-L* | Low ×~15 | parsing panics, out-of-memory prefills, Testnet/Signet address prefixes, ledger consistency, unbound swap fields, ceremony hygiene, fee-vault linkability by design | see below | #10 | 24 commits referencing #10, 2 December | every item ticked in #10 |
| SBTC-2026-12-02-I* | Info ×~9 | visibility, zeroisation, a non-saturating subtraction, a rate limit, routing notes | see below | #10 | as above | as above |

The fixes are on `main`; each issue was closed on 2026-12-03 with a comment naming its fix.

## Scope

Read and taken apart adversarially, independently, the reconciliation coming
only after the conclusions:

- **Profile S** `crates/*`: `sb-circuit` (the transfer, swap and batch
  relations, gadgets, Groth16 verify and batched verify), `sb-core` (keys,
  notes, nullifiers, tree, envelope, lock, fee authorisation),
  `sb-primitives` (field, Poseidon, encoding), `sb-ceremony` (powers of tau,
  phase 2), `sb-common` (the chain sources including light and Electrum, the
  witness carrier, publication, funding, HTLC and swap, the fee vault, file
  encryption, HTTP), `sb-indexer` (replay, acceptance, batch, store,
  rollback), `sb-wallet`, `sb-cli` (including the fee vault's off-chain
  payout ledger in `vault.rs`).
- **Profile A** `variants/a-halo2/*`: `sba-circuit` (custom gates),
  `sba-primitives` (Pasta Poseidon, scalars, diversify, nullifier),
  `sba-replay` (the in-circuit state relation `batch.rs`; the in-circuit
  Halo 2 verifier `verifier_body`, `verifier`, `verifier_split`; the field
  side and shadow bodies; the transcript, `transcript.rs` and `native.rs`;
  `capture.rs`; the step chain; `chain.rs` with its `ChainDecider`;
  persistence and wire format), `sba-indexer`, `sba-wallet`, `sba-cli`.
- `experiments/halo2_proofs-patched`, the vendored patched Halo 2 backend,
  as a semantic diff.

## SBTC-2026-12-02-01 (High): freezing a counterparty's locked note in a swap (SWAP-1)

**Where:** `crates/sb-circuit/src/swap.rs` (the per-input membership gate
and the locked nullifier); the gadget `nullifier_locked_var` in
`gadgets.rs`; the native `nullifier_locked` in `sb-core/src/note.rs`
("no key, so both parties can compute it").

**Mechanism (traced firsthand).** For each input, `is_real = !(v == 0)`
gates only the membership in the tree. Nothing forced a zero-value
(dummy, padding) input to be **unlocked**. On the locked branch
(`h_aux != 0`) the published nullifier is `nf_lock = PH(T_NFLOCK, rho,
pos)`, keyless by design. The claim branch is satisfiable with a lock the
prover chooses: the attacker sets `h_lo`/`h_hi` to the hash of a secret of
its own and its own key as the owner. `rho = PH(T_RHO, rseed)` depends on
neither the value nor the diversifier.

**Impact.** A swap counterparty is handed the locked note's plaintext
(`rseed`, `pos`) so that it can claim it, and so can compute the victim's
`nf_lock`. It builds a `v == 0` locked input with the victim's `rseed` and
`pos` (membership skipped, no preimage needed, the note need not be in the
tree) and publishes the victim's `nf_lock` in a zero-value swap. The
nullifier set marks the victim's locked note spent, and the victim's own
claim or refund is later refused as a double spend: the locked note is
frozen for good — griefing and a break of the HTLC's atomicity, at the cost
of one carrier's fee to the attacker.

**Reachability.** The swap is a live path: the indexer verifies a swap
envelope under the swap verifying key.

**Proof of concept.** Built and run: the circuit accepted the malicious
`v == 0` locked dummy, the published nullifier equalled the victim's real
`nf_lock`, and with a non-zero value the same witness failed membership.
The proof-of-concept code is not published.

**Fix (break-tested both ways).** A non-member (`v == 0`) input must be
unlocked:

```rust
(&locked & !is_real.clone()).enforce_equal(&Boolean::FALSE)?;
```

With it, the forgery is refused and the honest suites pass in full (batch,
swap, transfer, with full Groth16 prove and verify). `locked & !is_real` is
false in every honest case (a real locked spend has `is_real`; a plain or
dummy input has `locked = false`); only `v == 0 ∧ h_aux ≠ 0` is refused.
Fixed in d268bfe (#1), with the regression test in
`crates/sb-circuit/tests/swap.rs`.

## SBTC-2026-12-02-02 (High): the light client under the witness carrier does not authenticate the witness (LIGHT-1)

**Where:** `crates/sb-common/src/chain/light.rs` (the only content check,
and a comment that witnesses are not authenticated this way); `carrier.rs`
(the witness carrier reads the envelope from `input.witness`);
`chain/mod.rs` (`check_witness_commitment`), skipped by replay for partial
blocks in both families.

**Mechanism (traced firsthand; the second reading found it
independently).** The light client authenticates carriers only through a
BIP-37 txid Merkle proof against the header's Merkle root, and
`compute_txid()` excludes the segwit witness. Under the witness carrier the
envelope is in the input's witness (tapscript), and the witness commitment
in the coinbase is not loaded in light mode, so `check_block` and
`check_witness_commitment` are skipped. The code's caveat ("witnesses are
not authenticated this way … read for its outputs only") was a comment, not
a guard: nothing refused a light source when the carrier is the witness.

**Impact.** A malicious indexer takes any real transaction at position j
(its txid is really in the Merkle root) and swaps `input[0].witness` for a
tapscript with an envelope of its own that the circuit accepts (its own
transfer, or a real envelope moved or duplicated). The txid is unchanged,
so the Merkle check passes, and replay extracts and accepts the substituted
envelope. The light client's ledger diverges from the real chain: the
indexer forges, substitutes or reorders carriers. It cannot mint from
nothing through a transfer (the envelope still needs a valid proof), but it
breaks the "untrusted indexer" model for witness deployments: equivocation,
convincing a victim that a payment arrived when it did not, hiding or
reordering real ones. The second reading adds that a mint needs no proof,
so a light client could be shown a mint that is not in the block, and an
operator syncing through a light source could pay out on it. Adding a full
header source does not help: it pins block hashes and roots, not witnesses.

**Reachability.** A deployment with the witness carrier (documented in
`docs/WITNESS-CARRIER.md`) and a client on `--chain light:<indexer>`.

**Recommendation.** Fail closed: refuse light mode for a witness-carrier
deployment, or authenticate the witness (the coinbase and the witness
commitment or the witness tree). Fixed in 3636c2c (#2): a witness-carrier
deployment's witnesses are proven, as its carrier mode requires; the
regression test is in `crates/sb-indexer/tests/light.rs`.

## SBTC-2026-12-02-03 (Medium): a non-canonical in-circuit Fiat–Shamir challenge (squeeze_split)

**Where:** `variants/a-halo2/crates/sba-replay/src/transcript.rs` (used by
the live group-side verifier and the key-hash check), and the experimental
split verifier `verifier_split.rs`.

**Mechanism (confirmed firsthand and numerically).** The challenge split
constrained only `s0 = c + h · 2^128 (mod p)`, `c < 2^128`, `h < 2^127`.
For the Pasta base field `p >> 128 = 2^126` exactly, so the canonical high
part needs `h ≤ 2^126`. The bound `h < 2^127` admits the alias `(c1, h1) =
((s0 + p) mod 2^128, (s0 + p) >> 128)` for almost every `s0`, giving the
prover a free choice of about one bit of every squeezed challenge, a search
over about 2^26 challenge vectors. The circuit accepted values `native.rs`
never produces. The same code used the right strict bound `hi < 2^126` for
the high limbs of absorbed scalars, which shows the squeeze bound was an
unintended weakening.

**Assessment.** Grind-bounded, **not** a one-shot inflation or double
spend: every aliased challenge must still pass the correct algebraic
checks, and the margin of the inner-product argument on 128-bit challenges
absorbs about 26 bits. The field side's cross-check compares both sides,
but the attacker sets the same alias on both, so it does not catch the
difference; it is a split between the circuit and the native verifier that
a light client cannot detect.

**Recommendation.** Admit exactly the canonical decomposition, `c + 2^128 ·
h < p`. (A naive `h < 2^126` would wrongly refuse valid `s0 ∈ [2^254, p)`,
whose canonical high part is `2^126`.) Fixed in c857a78, 3c788de and
d9dd83c (#3), with a unit test; the circuits changed, so the key set was
regenerated and the chain restarted from its genesis on 2 December
(`docs/RUNS.md`).

## SBTC-2026-12-02-04, -05, -06 (Medium): the operator layer

Found by the second reading and confirmed firsthand on the code; described
in [`SECOND-READING.md`](SECOND-READING.md) as M-1, M-2 and M-3.

- **-04, variant A's payout at zero depth.** The base wallet waits for
  `note.height + k_min <= tip`; variant A's `pending_payouts` took neither
  the tip nor `k_min`, so a withdrawal was payable at once. A shallow
  reorganisation and the same envelope republished under a new carrier
  txid made the operator pay twice, the deduplication being by carrier
  txid. Fixed in 4164327 (#4): payouts wait for `k_min` and are paid once
  per transfer.
- **-05, the fee vault across A → B → A.** A settled entry dropped its raw
  transaction and nullifiers; if its branch left, the entry was deleted;
  if the branch came back, nothing could restore it, and the client held
  both the paid note and the full credit. Fixed in 6cd6306 (#5): a settled
  entry whose transfer a reorganisation removes goes back to unsettled with
  what it needs, and settles again when it returns.
- **-06, the replay state's binding.** `state_id = name@activation/salt`
  with the salt derived from the name did not change with the profile, the
  carrier, the verifying keys, the window or `k_min`, so a saved state
  resumed under changed consensus rules (the audited diff had changed a
  batch verifying key without changing the id). Fixed in 79ead2d (#6): a
  replay state is bound to every rule of its deployment.

## SBTC-2026-12-02-07, -08 (Medium): unbounded peers

Low in the first pass, raised to Medium by the second reading
(M-4 and M-5 there); accepted.

- **-07.** The HTTP client's `timeout_read` bounds one socket read, not the
  request: a server sending a byte less often than once a minute holds a
  sync for ever. Fixed in ddb9948 (#7): a deadline on the whole request.
- **-08.** The Electrum source's `block()` asked for transaction ids by
  position until the first application error; a malicious server that
  never errs grows the list until memory or time runs out. Fixed in
  270ad32 (#8): the enumeration is cut at what a block can hold.

## The peg (mint, withdraw, payout): not a live vulnerability, a carried obligation

Round-1 agents raised the peg-in mint ("authenticity only, no consuming
lock"), the withdraw ("moves a note to the operator, no burn") and the
`OP_RETURN` payout ("redirectable") as Critical or High. **The firsthand
conclusion: this is a documented custodial development boundary, off by
default, not missing checks.** `docs/BOUNDARY.md` says "Development
boundary (non-normative)" and "Never hold real value with this boundary.
The vault is a single key"; a profile without a `boundary` section refuses
every mint; the payout's redirect is "acceptable only for a development
deployment". The mint's acceptance checks only that one output pays the
note's value to the vault script — authenticity, by design, for
development.

**The carried obligation** (the project's rule: code is written now, on
test networks, not deferred): for any value-bearing deployment a trustless
peg must enforce on this side (a) a mint bound to a consumed or
covenant-locked BTC output, not to a single-key vault that can be spent
again; (b) a redeem that **burns** the pool's value against a real release
of BTC; (c) the payout's address and amount bound inside the signed
envelope or proof, not in a mutable `OP_RETURN` memo. It is a cross-boundary
backing invariant, named here rather than put out of scope; it is not a
defect of today's gated development code.

Built under #9: a redeem is a proven burn (kind `0x04`, the value leaving
the pool as the transfer statement's public input, the destination script
and amount under the proof), and replay enforces the backing rule — the
vault's unspent value covers the pool's, every payout releases an accepted
burn, any other spend of the vault is a breach that halts mints and
payouts (8f573b9, 3b683ba, 3b5ca17; `docs/BOUNDARY.md`, "Supply"). Item
(a), a mint bound to a consumed or covenant-locked output, needs a
covenant Bitcoin does not have; `docs/REMAINING.md` says what is possible
without one.

## Low (about 15)

All tracked and ticked in #10.

- **L-01** A malformed nonce in a wallet file panics the CLI
  (`Nonce::from_slice` length assertion) — `sb-common/src/filecrypto.rs`.
- **L-02** The phase-1 accumulator reader preallocates from the domain size
  the file claims (up to 2^28) before validating it: out of memory —
  `sb-ceremony/src/phase1.rs`.
- **L-03** The Electrum enumeration without a bound (raised to Medium, -08).
- **L-04** A deposit's deterministic `rseed` lets whoever knows the
  authorisation key P find the deposit note: fee-vault linkability by
  design — `sb-core/src/feeauth.rs`, `note.rs`.
- **L-05** A fee-vault top-up reuses the deposit note's ephemeral and
  encryption key deterministically, so top-ups are linkable. Bounded by the
  fee-vault deposit construction, whose `rseed` commits to the
  authorisation key by design (`docs/FEE-VAULT.md` §2); not a privacy leak
  of the transfer pool — `sb-cli/src/vault.rs`.
- **L-06** The swap agreement's `owner_address` and `btc_pk_y` are taken as
  given and not bound to the on-chain lock — `sb-cli/src/swap.rs`.
- **L-07** Address prefixes: Testnet and Signet encode to one HRP, and only
  Signet decodes — `sb-core/src/address.rs`.
- **L-08** The ceremony tools do not require, or warn, that a
  contribution's secret is destroyed in every phase — `sb-cli/src/ceremony.rs`,
  `phase1.rs`, `phase2.rs`.
- **L-09** A fee-vault reclaim carries no client-signed fee ceiling (a draw
  has a signed `max_fee`) — `sb-cli/src/vault.rs`.
- **L-10** `backing()` counts locked notes in `outstanding`, `balance()`
  leaves them out — `sb-cli/src/vault.rs`.
- **L-11** The indexer's and relayer's HTTP server: a set of slow or silent
  connections can take every `MAX_IN_FLIGHT` slot — `sb-common/src/http.rs`.
- **L-12** `bind()` has no length guard: `cells.iter().zip(links)` silently
  drops trailing field-side cells — `sba-replay/src/step2.rs`. Not reachable
  as soundness: `link` is fixed by the circuit, not by the prover.
- **L-13, L-14** Variant A: `Network::Testnet` addresses are marked and
  round-trip as Signet (a shared HRP) — `variants/a-halo2/…/address.rs`.
- **L-15** A long-running `serve`: a draw whose transfer a reorganisation
  removed while still pending may settle wrongly — `sb-cli/src/vault.rs`.

## Info (about 9)

- Variant A's transfer circuit leaves double spends, anchors and nullifier
  uniqueness to the indexer's guard `check_anchor_and_nullifiers` (checked:
  present and called unconditionally for full-replay followers). A light
  client does not run that guard; its protection is `batch.rs`, checked
  firsthand below.
- `verify_batch`'s soundness rests on each follower's `OsRng` (negligible,
  about 2^-128, documented).
- `GET /credit/<P>` has no rate limit and reveals a key's deposit.
- A bare `light:<indexer>` without a header source trusts the indexer for
  the whole chain.
- The circuit's `diversify()` panics through `.expect()` where the native
  one returns `None`.
- `resolve_pending` rolls back with a non-saturating subtraction where
  `settle` uses `saturating_sub`.
- A reloaded proof-client state is not re-derived by `check_state`.
- Incomplete zeroisation of secrets (a standalone `IncomingViewingKey`, a
  copy of the seed).
- A routing note on the peg: the mint kind's circuit does not enforce an
  anchor, nullifiers or value conservation — by design, bound by the digest
  D; routed to the peg's obligation.

## The crux points, break-tested firsthand

The round-3 coverage critic named two points checked only structurally;
the lead auditor checked both on the code.

**The nullifier insertion into the indexed Merkle tree in `batch.rs`:
sound, at gate level.** An insertion needs a predecessor `(lv, ln)` with
`lv < nf < ln` (or `ln = 0`), proven in the current tree (`before ==
cur_nf_root`), the new leaf at `new_pos == cur_nf_size` in a slot proven
empty (no overwrite), then the roots updated. A double insertion is
blocked: for a `nf` already present, the predecessor has `next == nf`, so
`nf < ln == nf` cannot hold. The primitives check out: `limbs` are
canonical (`lo < 2^128`, `hi < 2^126`, `lo + hi · 2^128 == x`); `lt128`
forces `b = (x < y)` through `range(select(b, y − x − 1, x − y)) < 2^128`;
`lt` is lexicographic, `hi_lt + hi_eq · lo_lt`; `is_zero` by an inverse
hint; `cond_eq(bit, a, b) = bit · (a − b) = 0`. The light client's in-circuit
protection against double spends holds.

**`ChainDecider`'s `decide`, `verify` and `public_values` in `chain.rs`:
sound, at line level.** `verify` runs `check_step` (`check_shape` pins the
instance columns' lengths to the keys' shape before any offset is read;
`check_heights` trusts only heights bound by the digest), **pins both
circuits' keys to the deployment's commitments** (`T_p`'s key is not the
deployment's → refused, symmetrically for `T_q`, and both key hashes: a key
substituted by an attacker cannot pass), and verifies both recursive proofs
under the deployment's verifying keys. `decide` checks the base bit (base
only at index 1) and the chain of `s_prev`. `public_values` checks
`D == batch_digest(slots)`, `s_next == opening.digest()` and **`g ==
genesis_digest`** (one step attests the whole history from the genesis).

## Checked and clean

The transfer relation of profile S: no under-constraint; value
conservation `v_in == v_out` with 64-bit ranges (no wrap, no negatives);
the nullifier bound to the key; commitment and Merkle membership;
`is_real` and padding (apart from SWAP-1 in the swap); the binding of the
public inputs and the Groth16 key pin; `verify_batch`'s randomness is not
seeded from the transcript or the proof, and an adversary can neither
predict nor influence it; the powers-of-tau and phase-2 ceremony; profile
A's custom gates and the delegation to the indexer for full followers;
profile A's `batch.rs` insertion and the decider (above); the field
evaluator and inversion as a witness (`a = 0` refused); the limb parity of
absorption (strict `2^126`); the determinism of the indexer and of replay.

## Not checked exhaustively

Checked structurally but not mutation-tested in full (deep inside the
recursion, low expected yield): (a) the totality of the field side's
equality constraints with the group side, one forced equality per group-side
multi-scalar term, present structurally, not proven cell by cell; (b) the
positional order of the transcript at the four hand-written points (a
same-length reordering would be a soundness hole, but the links are fixed
by the circuit, not by the prover: a class of development bug, not an
exploit); (c) adversarial deserialisation of `wire.rs` and `persist.rs`
(`check_shape` refuses wrong lengths, and the decider checks concrete
offsets against the deployment). Recommended as a separate pass over the
recursion's internals; not a blocker for this report.

## Reconciliation with the second reading

The second, decorrelated audit of the same `472edd7`
([`SECOND-READING.md`](SECOND-READING.md)) was reconciled with this one.
**Neither side found a Critical.** The decorrelation worked: each audit
caught what the other missed.

- **Convergence.** The second reading's H-1 is LIGHT-1: the same files,
  the same mechanism, found independently, so a confirmed High. It adds
  that variant A's replay skips the witness check too, so the fix had to
  cover both families.
- **Found by the second reading, missed by the first, all confirmed
  firsthand:** -04, -05, -06 (its M-1, M-2, M-3); and -07, -08 (its M-4,
  M-5), Low in the first pass, accepted as Medium.
- **Found by the first, not covered by the second, kept:** SWAP-1 (High,
  with a working proof of concept) and `squeeze_split` (Medium). The second
  reading's sweep of the swap and `h_aux` was about an earlier fix, and of
  `sba-replay` about fragmentation, chaining and rollback; it covered
  neither the `v == 0` → `nf_lock` path nor the width of the challenge
  split. Non-coverage, not refutation.
- **A lesson of method.** The 88-agent pass leaned towards circuit
  soundness, the light client and the recursion, and under-weighted the
  operator layer — the fee vault, variant A's reorganisation ledger and the
  deployment's identity — exactly where the second reading found three
  Medium. Future agent audits of a system with an operator payout layer
  need a dimension of its own for reorganisation (ABA) ledger accounting
  and deployment identity. That is the value of one decorrelated reading as
  a standing practice.
- **Earlier findings.** The second reading confirms that the earlier
  internal round's Critical (the ceremony's identity element) and High (the
  full block sources) were closed before `472edd7` with regression tests,
  and the witness commitment fixed for full sources; the light remainder is
  LIGHT-1.

## Priority, as recommended on 2026-12-02

1. SWAP-1 (High): the one-line fix, validated, no regressions — a real
   freeze of a counterparty's funds, reachable by an untrusted party.
2. LIGHT-1 (High): fail closed or authenticate the witness, in both
   families — it breaks the untrusted-indexer model for witness deployments.
3. -04, -05, -06 (Medium): the payout depth guard of variant A; the fee
   vault's revert instead of delete; the state id's binding with a
   migration — the operator layer, before any value-bearing use.
4. -03, -07, -08 (Medium): the canonical challenge split; a whole-request
   HTTP deadline; a bound on the Electrum enumeration.
5. The peg: trustless backing as code in the current queue; the
   development boundary is correctly off today.
6. Low and Info: fail-closed parsing, memory bounds, prefixes, ledger
   consistency, and the linkability by design stated in the documents.

All six were done on 2 and 3 December; the table at the top names the
commits.
