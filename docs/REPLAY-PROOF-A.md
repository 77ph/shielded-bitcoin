# Succinct replay proofs for variant A (study, draft v0.14)

Status: a study; its code is the crate `sba-replay` (§3.8) over the
vendored `experiments/halo2_proofs-patched` and `experiments/vesta-ecc`,
with `experiments/halo2-accumulate` for §2. The
question `VARIANT-A.md` §7 left for after S6: the paper's §22.2 asks
for one succinct proof of the whole replay; `REPLAY-PROOF.md` answered
it for the paper's stack with a per-batch proof and a measured
recursion frontier (no cycle for BLS12-381, one native level on a
two-chain, §4.4). Variant A lives on the Pasta cycle, which exists for
accumulation. This document says what that changes, what it does not,
what exists to build on, what was measured, and what the next
measurement would be. Tags: [measured] by the code here, [computed]
arithmetic from measured or stated quantities, [cited] with the source,
[estimate] my own, to be replaced by a measurement.

## 1. The three questions, under A

`REPLAY-PROOF.md` §2 splits the paper's one sentence into three:

* **Q1, the state transition** (the batch circuit `T`): unchanged in
  form. `T` proves, over an indexed nullifier tree and a root tree,
  that `n` accepted statements take the state from `S_prev` to
  `S_next` (§4.1–4.2 there). Under A it is a Halo 2 circuit over `Fp`
  with `PH_A`, the family's own hash, so the trees of the replay state
  are in the same field as the transfer circuit's values: **no
  non-native arithmetic** anywhere in `T`, and no setup per batch
  size `n` (a second `n` is a second circuit shape, nothing to
  ceremony). This is the same gain `VARIANT-A.md` §2 lists for the
  transfer circuit.
* **Q2, completeness of the envelope list**: untouched. It is a
  statement about what Bitcoin commits to (`REPLAY-PROOF.md` §3), not
  about the proof system; the carrier list stays trusted or full
  blocks are needed, for A exactly as for the paper.
* **Q3, recursion**: the wall of §4.4 falls, and what is left is
  engineering with a known shape. The rest of this document is Q3,
  plus the one part of Q1 that recursion decides: how the `n`
  transfer proofs inside a batch are verified.

## 2. The `n` transfer proofs inside a batch [measured]

`REPLAY-PROOF.md` §4.3 gives a client three ways to be sure the `n`
statements of a batch carry valid proofs: verify them one by one,
batch-verify them, or aggregate them into one proof (recursion). Under
A the first two are measured, and the third has a precise meaning,
because an inner-product-argument verifier splits into a **succinct
part** (reading the transcript, the challenges, a small
multi-scalar multiplication over the proof's few dozen commitments)
and a **deferred part** (the claim that the point `G` the argument
ends in equals `⟨s, params.g⟩` for the `2^k` generators, with `s`
determined by the `k` challenges), which is the `2^k`-sized
multi-scalar multiplication that makes IPA verification linear in the
circuit size. Halo's accumulation [cited: Halo, ePrint 2019/1021;
`halo2_proofs::poly::commitment::Guard::use_g`] lets a verifier
accept the prover's `G`, carry the claim `(G, u_1 … u_k)` forward, and
settle any number of such claims at once with one `2^k`
multi-scalar multiplication of a random linear combination.

`experiments/halo2-accumulate` verifies `n` proofs of the family's
transfer circuit (k = 14, 4 416-byte proofs, the Poseidon transcript of
profile a-0.3) in the three modes, on the laptop (release, 20 threads
for the multi-scalar multiplications):

| n | one by one, per proof | batched into one MSM (`Guard::use_challenges`), per proof | accumulated: succinct part per proof + one final MSM for all claims, per proof |
|---|---|---|---|
| 1 | 31.3 ms | 31.2 ms | 10.2 ms + 24.3 ms = 34.4 ms |
| 4 | 33.0 ms | 13.4 ms | (40.2 ms + 24.9 ms) / 4 = 16.3 ms |
| 16 | 33.0 ms | 8.8 ms | (111.5 ms + 30.3 ms) / 16 = 8.9 ms |
| 64 | 32.6 ms | 7.5 ms | (454.8 ms + 49.0 ms) / 64 = 7.9 ms |

[measured, 4 November 2026; 64 proofs in 146 s]. Under the Blake2b
transcript of a-0.2 the same run gave 30.5 / 5.8 / 5.7 ms at n = 64
[measured, 3 November]: the algebraic transcript costs about 2 ms of
native Poseidon per verification (≈ 135 permutations), the price of
being computable inside a circuit. The prover-side `G` (what a prover
ships with an accumulated proof) costs 32 ms per proof to compute, the
same MSM the verifier saves. The accumulator per proof is `G` (32 bytes) plus the
`k = 14` challenges (32 bytes each), 480 bytes, all of it
recomputable from the proof: nothing new goes on chain.

What the table says:

* **Batch verification is native to the stack and already pays off at
  the block level.** An indexer verifying a block of 64 transfers
  spends 0.37 s instead of 1.95 s; the 6 × verification penalty of A
  against Groth16 (`VARIANT-A.md` §4.2: 24.5 ms against 4 ms) shrinks
  to ≈ 1.4 × at 64 proofs. This is a plain code change in
  `sba-indexer` (verify a block's candidates together, reject the
  block's set and fall back to one-by-one verification to find the
  culprit when the batch fails), with no profile change and no new
  assumption [computed from the table]. Done: `Indexer::replay_block`
  verifies a block's candidates together (`verify_batch`) and, when the
  batch fails, one by one to find the culprit [built].
* **The succinct part is ≈ 7 ms of native work per proof** (454.8 ms /
  64), against ≈ 25 ms of deferred MSM. That ratio is the point of
  accumulation: a recursive verifier carries the 5 ms part in-circuit
  and the 25 ms part as a 480-byte claim folded into the next
  accumulator, and the whole history settles with one `2^k` MSM at the
  end. The paper's stack has no such split: a Groth16 verification is
  three pairings, indivisible and non-native on its own curve.

## 3. Q3: what recursion looks like for A

### 3.1 The shape

Halo's design [cited: ePrint 2019/1021 §4; the Halo 2 book,
"Recursion"]: two circuits, one per curve of the cycle, each
verifying the succinct part of a proof made with the other and
accumulating its deferred claim. For this stack the two halves fall
out of the fields:

* Transfer proofs and `T` are circuits over `Fp` (Pallas's base field),
  committed on **Vesta**; their commitments are Vesta points with
  coordinates in `Fq`, so the succinct verification of such a proof is
  `Fq` arithmetic, i.e. a circuit over `Fq` committed on **Pallas**.
  Call it `V_q`: it reads the transcript of one or more Vesta-committed
  proofs, derives the challenges, does the small MSM over the
  commitments, and outputs the accumulated claim.
* `V_q`'s own proof is Pallas-committed, so its succinct verification
  is `Fp` arithmetic: a circuit over `Fp`, committed on Vesta, which is
  where `T` already lives. `T_i` verifies the succinct part of
  `V_q`'s proof for batch `i − 1` and of `T_{i−1}`, and carries both
  accumulators. The chain alternates and never leaves native
  arithmetic; depth is unbounded; the final verifier settles two
  accumulators (one per curve) with two `2^k` MSMs.

So a light client of A would hold: the latest `T` proof (one Halo 2
proof, kilobytes), the two accumulators (480 bytes each, for the
respective `k`), and the state opening; it would verify one proof's
succinct part and two MSMs, independent of the history's length. That
is the paper's §22.2 "succinct proof of replay" as far as Q1 and Q3
go, with Q2's trust in the carrier list unchanged (§1).

### 3.2 What has to exist, and what exists

Three pieces, none shipped for this stack when this was written (3
November); all three exist since — §3.3, §3.7 and §3.8 — and the
estimates below stand as what was expected of them:

1. **A succinct-verifier gadget**: in-circuit transcript, challenge
   derivation, the small MSM, the accumulator fold, over the opposite
   curve, in `halo2_gadgets`' ECC chip. Zcash designed Halo 2 for
   this and never shipped it: "the vision of a recursive proving
   system was never completed" [cited: zcash/halo2 issue tracker and
   the DAG page, 2026]; the only in-circuit IPA verifier found is
   experimental, non-native over BN254 in `halo2-lib` (29 M advice
   cells for a batch of 20 openings of length 256, with the note that
   a native curve "should dramatically improve performance") [cited:
   notnotraju, HackMD]. For the Pasta cycle the gadget would be
   native, which is the whole difference; written and measured since
   (§3.3). Its size [estimate, before §3.3]: the transcript of a k = 14 proof of this
   circuit absorbs ≈ 50 commitments and ≈ 70 evaluations and squeezes
   ≈ 30 challenges, the small MSM has ≈ 50 terms, the accumulator
   fold adds `k + 1` scalar multiplications; at the ECC chip's cost of
   a variable-base multiplication (≈ 2 rows per scalar bit, Orchard's
   figures) and the width-3 Poseidon's ≈ 66 rows per permutation,
   that is of the order of 2^15–2^16 rows per verified proof, i.e. a
   `V_q` of k = 16–17 for one proof and k ≈ 20 for a batch of 16. To
   be measured by building the gadget, not by this arithmetic.
2. **An algebraic transcript.** The family's proofs used a Blake2b
   transcript until a-0.2 (`PROFILE-A.md` changelog; a-0.3 made it the
   duplex Poseidon transcript below); a verifier gadget would have had to
   compute Blake2b in-circuit, which is the one thing nobody does. The
   recursive profile needs a Poseidon transcript over the commitment
   curve's base field with challenges truncated to 128 bits, as Halo
   does [cited: ePrint 2019/1021 §5; the Halo 2 book, "Transcript"].
   That is a profile change: every proof's challenges move (the bytes
   keep their length and `vk_id` stays), a `a-0.x` bump with no change
   to the relation. **Done as a-0.3 on 4 November 2026** (`PROFILE-A.md`
   §1.1, `sba-circuit/src/transcript.rs`: a duplex sponge over `Fq`,
   128-bit challenges), before any deployment whose history is meant to
   be accumulated later, because proofs made under the Blake2b
   transcript can never be verified in-circuit; the paper implementation
   has the same kind of frozen choice in its Groth16 proofs.
3. **`T` in Halo 2** (ported since, §3.7: ≈ 37 000 rows a slot, k = 17
   for a fragment of three slots). A port of `crates/sb-circuit/src/batch.rs` to
   the family: the indexed nullifier tree and the root tree with
   `PH_A`, the statement digest, the slot rules. Rows [estimate from
   `REPLAY-PROOF.md` §6: ≈ 217 000 R1CS constraints per slot, almost
   all Poseidon, and the transfer circuit's ratio of 84 427 constraints
   to 2^14 rows]: ≈ 40 000 rows per slot, k = 19 for 16 slots; proving
   time on the laptop of the order of a minute per fragment, memory of
   the order of 10 GB [estimate: the k = 14 transfer takes 2 s and
   0.5 GB; the IPA prover is near-linear in rows]. The server's
   container is where it was measured (§3.7, §3.8).

Alternatives, and why they do not shortcut the three pieces:

* **Nova-style folding** (`nova-snark` 0.76, Pasta supported, zero
  knowledge by folding in a random instance before compression,
  compressed proofs with Spartan over IPA; [cited: microsoft/Nova
  README; `REMAINING.md` §2.3(d): ≈ 10 000-constraint folding
  verifier, compressed proofs ≈ 8–9 KB]; CycleFold reduces the
  second-curve circuit to ≈ 1 000–1 500 gates [cited: ePrint
  2023/1192]). Folding replaces piece 3's recursion plumbing by a
  cheaper fold, but the step circuit still has to **verify the
  transfer proofs**, which are Halo 2 / IPA proofs: piece 1 again, in
  R1CS (bellpepper) instead of PLONKish, and piece 2 identically. No
  IPA verifier for halo2 proofs exists in bellpepper either. Folding
  helps the `T`-to-`T` link, not the transfer-proof link, and the
  transfer-proof link is the expensive one (§2: 64 succinct
  verifications per block of 64).
* **Protostar / ProtoGalaxy / Sangria** for PLONKish folding: Sirius
  (bn256/grumpkin, archived March 2025) and Sonobe (bn254/grumpkin,
  alpha, "do not use in production") [cited: their repositories];
  neither on Pasta, neither with an IPA verifier gadget. Same remark.
* **Accordion** (ePrint 2026/2160, [cited]): batch proving by
  multi-folding many instances of one relation into one accumulator
  and one decider proof, instantiated with KZG; for 64 SHA-256
  instances 2.5 × faster proving and 4 × smaller proofs than 64
  separate proofs. It needs one prover holding every witness, which
  is a wallet proving many of its own transfers, not an indexer
  replaying other people's; not applicable to replay, worth
  remembering for a batch-sending wallet.
* **Changing the transfer circuit's proof system** to something with a
  cheaper in-circuit verifier (e.g. a pairing-based proof over a
  pairing-friendly cycle): that is `REMAINING.md` §2.3(a) again, MNT
  at 753 bits, and the reason A exists is to have no setup.

### 3.3 The verifier split by field: what each circuit computes

What a verifier of one transfer proof does, read off `halo2_proofs`'
verifier for this circuit (`print_verifier_shape` in
`sba-circuit/tests/transfer.rs`: 1 instance column, 10 advice, 21
fixed, 1 lookup, 15 permutation columns, 25 advice and 21 fixed
queries, k = 14; the proof's 138 elements are about 55 Vesta points and
83 `Fp` scalars):

1. **Transcript** (`Fq` sponge, §3.2 piece 2, done): absorb the key's
   representative, the instance commitment, the 10 advice commitments,
   the lookup's 3 and the permutation's product commitments, the
   quotient chunks, then the 83 evaluations, the multiopen's and the
   inner product's 29 points; squeeze ≈ 30 challenges (theta, beta,
   gamma, y, x, x_1…x_4, xi, z, the 14 round challenges). About 135
   permutations.
2. **Group arithmetic** (Vesta points, coordinates in `Fq`, native in
   the `Fq` circuit): the instance commitment (17 fixed-base
   multiplications over the Lagrange generators), the multiopen's
   combination of ≈ 50 commitments with scalars that are powers and
   products of `x_1`, `x_2`, `x_4` (full-width `Fp` scalars), the inner
   product's 28 `L_j`, `R_j` multiplications by `u_j` and `u_j^{-1}`
   (128-bit challenges, but the inverses are full-width), and the
   accumulator fold. Scalars live in `Fp`: the `Fq` circuit cannot
   compute them, so it takes them as witnesses, embedded in `Fq`
   (`p < q`), and the **`Fp` circuit** of the next step checks that
   they are the right functions of the challenges — the 128-bit
   challenges are the only values both circuits derive themselves (the
   `Fq` one from its sponge, the `Fp` one as public inputs it is handed),
   which is why they are 128-bit.
3. **Field algebra** (`Fp`, native in the `Fp` circuit, i.e. inside `T`
   of the next batch): the gate polynomials evaluated at `x` (every
   constraint of the transfer circuit, a few hundred multiplications),
   the permutation and lookup expressions, `l_0`, `l_last`, `l_blind`,
   the vanishing check, the multiopen scalars, `b = Π(1 + u_j x^{2^j})`,
   the inverses `u_j^{-1}`, and the equation the final MSM must satisfy
   (`c`, `f`, the `[-v] G_0` term). A few thousand rows.

Rows of the `Fq` circuit per verified proof [estimate from the ECC
chip's costs in `halo2_gadgets`: a variable-base multiplication by a
full-width scalar ≈ 2–3 rows per bit, so ≈ 700 rows; the width-3
Poseidon ≈ 66 rows per permutation]: ≈ 50 × 700 + 28 × 700 ≈ 55 000
for the multiplications, ≈ 9 000 for the transcript, ≈ 2 000 for the
17 fixed-base ones and the additions — of the order of **2^16 per
transfer proof**, k = 17 for one, k ≈ 21 for a batch of 16. That is
the same order as the paper's `T` costs per slot in R1CS (≈ 217 000
constraints, `REPLAY-PROOF.md` §6), which is to say: a batch step of A
with its transfer proofs verified in-circuit is not smaller than the
paper's, it is merely possible. The first measurement to make is this
circuit for one proof.

What has to exist for it: `halo2_gadgets`' ECC chip is written for
Pallas points in an `Fp` circuit (5 800 lines naming `pallas`); the
`Fq` circuit needs the same chip for **Vesta** points, which the crate
does not have — the mirror image, with the variable-base
multiplication's constants recomputed for the scalar field `Fp`
(`T_Q` → `T_P`, the 255-bit decomposition unchanged in shape). **Done,
4 November 2026: `experiments/vesta-ecc`**, the crate's `ecc` and
`utilities` modules copied with `pallas` → `vesta`, the two constants
swapped (`T_Q = p − 2^254`, `T_P = q − 2^254`), the Sinsemilla
dependency of the lookup table reduced to its constant, the
stored-circuit regression tests replaced by mock-prover runs; the
chip's own tests pass (add, variable-base and fixed-base multiplication,
range checks, the 4.5-bit variant). One asymmetry the port makes
explicit: the Pallas chip takes a base-field element as a scalar
because `p < q` makes every `Fp` element a valid `Fq` scalar; on Vesta
a base-field element (`Fq`) is a valid scalar only when it is `< p`, so
the Vesta chip's scalars are **`Fp` elements embedded in `Fq`** — which
is exactly what a verifier multiplies by (challenges and evaluation
scalars live in `Fp`) — and the crate's tests that drew scalars as
random base-field elements or `−1` were changed to draw them in `Fp`.
The transcript gadget is the gadget crate's `Pow5Chip` over `Fq` with
the sponge rule of `PROFILE-A.md` §1.1: **done the same day,
`variants/a-halo2/crates/sba-replay/src/transcript.rs`** [measured]: the gadget
reproduces the native sponge's challenges on random scripts (the mock
prover refuses a wrong challenge), the 128-bit challenge is a
constrained cell (`s0 = c + 2^128 h` as the canonical pair: `c < 2^128`
and either `h < 2^126` or `h = 2^126 ∧ c < p mod 2^128`, through the
10-bit table — the bound `h < 2^127` the gadget had until 2 December
2026 admitted the pair `(c + p mod 2^128, h + 2^126)` as well, and with
it a challenge that is not the native verifier's; the audit of that day
found it), and a transcript of the shape of a transfer proof's
(201 absorbed elements, 25 challenges, 104 permutations) fits
**k = 13** on its own, below the ≈ 9 000 rows estimated above.

**The verifier gadget, measured the same day**
(`variants/a-halo2/crates/sba-replay/src/{capture,verifier}.rs`). The native
verifier is run first with a recording Poseidon transcript and a
strategy that keeps the guard's deferred form (`Guard::use_g`, the
accumulated mode of §2), which yields for one real transfer proof: 1
instance commitment and the key's representative absorbed, 55 points
and 83 scalars read, 25 challenges, and a final multi-scalar
multiplication of **91 distinct points** (the proof's 55, the instance
commitment, the key's 21 fixed and 13 permutation commitments — three of
which coincide, as identical fixed columns commit to the same point and
`halo2_proofs` merges equal bases — `G_0`, and the prover's accumulator
`G`) plus `W` and `U`. The circuit over `Fq` walks the events: every
point is witnessed on the Vesta chip (on the curve, not the identity)
and absorbed as `x, y`; every scalar is witnessed as the embedded `Fq`
element and absorbed; every challenge is squeezed as a constrained
128-bit cell; then each of the 93 points is multiplied by its witnessed
scalar (the key's commitments, `G_0`, `W`, `U` pinned as constants) and
the sum is constrained to the identity. The instance commitment is
recomputed from the statement's 17 values as the native verifier does
(`Σ instance_i · G_lagrange[i] + [1] W`, the default blind being one),
17 more multiplications by pinned constants, so the statement itself is
a public input and not an opaque point. Public inputs (221): the
statement, the proof's scalars and the challenges in transcript order,
the 93 multiplication scalars, and `G`. [Since a-0.5, 3 December 2026,
the statement has 18 values (`v_burn`, `PROFILE-A.md` §8.1): the
instance commitment takes 18 multiplications and `T_q` exposes 222
public inputs, 289 with the key's commitments and the base bit
(`verifier.rs`, `keys_as_inputs_and_the_base_bit`). The counts below
are the a-0.3 measurements, one less each.] What it proves: these proof
bytes and this statement bind these challenges, and with these scalars
the group equation holds; the field side (that the scalars are the
right functions of the challenges and evaluations) is the `Fp`
circuit's, not yet written.

[measured, 4 November 2026, laptop]: **k = 15** (32 768 rows): 101
transcript permutations, 110 variable-base multiplications; the mock
prover accepts the real proof's capture in 0.9 s and refuses a
tampered multiplication scalar and a tampered statement value; as a
Pallas-committed proof of its own: key generation 13.1 s, proving
**4.5 s**, verification 50 ms, 4 416 bytes, 1.1 GB peak. That is a
quarter of the ≈ 2^17 estimated in §3.3: the chip's variable-base
multiplication costs ≈ 260 rows, not 700. Not yet in: the `Fp` side.

**Towards the `Fp` side** (same day): `variants/a-halo2/crates/sba-replay/src/
shadow.rs` recomputes natively, from the typed transcript events and the
key, every scalar of the final multi-scalar multiplication exactly as
`halo2_proofs`' verifier does — `x^n`, `l_0`, `l_last`, `l_blind`, the
gate polynomials at `x` (walked as expression trees over the
evaluations), the permutation and lookup expressions, the expected
quotient evaluation, the multiopen queries (77, over 55 commitment
references in 5 point sets of sizes 1, 2, 3, 3, 2, keyed by reference
as `halo2_proofs` keys them: two equal fixed commitments are two
entries with their own `x_1` powers), the Lagrange interpolation of
each set at `x_3`, `v`, `b`, and the inner product's scalars — and is
checked term by term against the captured MSM [measured: every scalar
equal]. `src/field.rs` is the `Fp` chip the circuit will use (one row
per operation: `a·b·m + a·sa + b·sb + c·sc + k = d`, with inversion as a
witnessed inverse and an expression-tree evaluator).

**The field side, measured the same day**
(`variants/a-halo2/crates/sba-replay/src/fieldside.rs`): the circuit over `Fp`
that mirrors the shadow step by step with that chip. Its structure
(the gate polynomials, the permutation columns and their query indices,
the lookup expressions, the evaluation points as rotations of `x`, the
point sets, each commitment reference's set and `x_1` exponent, and
which references share a point) is built once from the key and one
capture; its public inputs are the challenges and the proof's
evaluations in transcript order (107), then the 93 scalars in the group
circuit's source order, then the `W` and `U` scalars (202 in all). It
recomputes `x^n`, the Lagrange evaluations `l_0`, `l_last`, `l_blind`
(one inversion each), every gate polynomial at `x`, the permutation and
lookup expressions, the expected quotient evaluation, the multiopen
combination (the interpolation of each point set at `x_3` with the
inversions it needs), `v`, `b`, the inner product's scalars, and the
sums over coinciding points, and constrains the results to the
exposed scalars [measured: the mock prover accepts the real proof's
values and refuses a wrong challenge and a wrong output scalar]:
**3 192 field operations, k = 13**; as a Vesta-committed proof of its
own: key generation 2.5 s, proving **0.6 s**, verification 17 ms,
2 272 bytes.

**So the whole verification of one transfer proof is in two circuits:**
the group side over `Fq` (k = 15, 4.5 s to prove) and the field side
over `Fp` (k = 13, 0.6 s), joined by their shared public inputs (the
challenges, the evaluations, the 93 scalars, `W`, `U`). What a batch
step `T` adds is the accumulation itself: it carries the two
accumulators (one per curve), absorbs each new transfer proof's claim
`(G, u_1 … u_14)` into the Vesta one and the field circuit's proof's
claim into the Pallas one, and is verified in turn the same way; for 16
transfers per step that is ≈ 2^19 rows on the `Fq` side and ≈ 2^17 on
the `Fp` side, a minute of proving on the laptop by the scaling of the
transfer circuit (2 s at k = 14). Vendored for it, in `experiments/halo2_proofs-patched`:
`halo2_proofs` 0.3.5 with five read-only accessors made public (the
MSM's terms, the parameters' `W`, `U` and Lagrange generators, the
key's commitments), used through `[patch.crates-io]`; the fork has since
grown the extra openings of §3.4, the claims and `keys_io` (§3.8), is a
workspace member and serves `sba-replay`.

### 3.4 The step `T`, designed

A step proves one fragment of `n` statements of one block. It is two
proofs, one per curve, made **one after the other** by the indexer —
`T_q` first, then `T_p` verifying `T_q`'s group side — because a value
that crosses between the curves (a challenge derived on one side and
used on the other) can only be bound by the circuit that verifies the
proof it is a public input of; two circuits made side by side would
each leave the other's values unbound, and binding them one step later
would need the same binding again a step after that. Halo and Pickles
arrange their step and wrap proofs in the same alternation.

* **`T_q(i)`, over `Fq`, Pallas-committed.** The group side of each of
  the `n` transfer proofs (§3.3: k = 15 each); the group side of
  `T_p(i−1)` (Vesta points, native); the field side of `T_q(i−1)` (`Fq`
  arithmetic, native); and the opening of `T_q(i−1)`'s claim (a
  Pallas claim, inside a Pallas-committed proof). Its public inputs:
  the transfer proofs' challenges, scalars and `G`s, the deferred
  values of the two previous proofs.
* **`T_p(i)`, over `Fp`, Vesta-committed.** (a) The batch relation of
  `REPLAY-PROOF.md` §4.2 over the family's Poseidon: the state opening,
  the `n` statements applied in order through the indexed nullifier
  tree and the note tree, the anchor checks, the digest `D` [estimate
  as §3.2 item 3: ≈ 40 000 rows per slot, 2^20 for 16 slots, 2^18 for
  4]. (b) The field side of each of the `n` transfer proofs (§3.3:
  3 192 operations each). (c) The group side of `T_q(i)` — the same
  step's, which binds everything `T_q(i)` exposed — and the field side
  of `T_p(i−1)`. (d) The openings of the `n` transfer proofs' claims and
  of `T_p(i−1)`'s (Vesta claims, inside a Vesta-committed proof).

Every proof of step `i−1` is thereby verified by step `i`: `T_q(i−1)`'s
group side was in `T_p(i−1)`, its field side is in `T_q(i)`;
`T_p(i−1)`'s group side is in `T_q(i)`, its field side in `T_p(i)`. The
decider verifies the last step's two proofs natively and in full (the
claims `T_p(i)` opened are read from `T_q(i)`'s public inputs), settling
the two claims those leave by two multi-scalar multiplications.

**Scalars across the cycle** [built]. A proof's scalars live in its
curve's scalar field and the circuit verifying its group side in the
base field. For Vesta-committed proofs that is `Fp` in `Fq`, `p < q`:
one cell, range-checked below `2^254` so that the cell is a canonical
`Fp` element (without the check a prover could absorb `s + p` in place
of `s` and grind a second transcript per scalar). For Pallas-committed
proofs it is `Fq` in `Fp`, `q > p`: an `Fq` element does not fit, so it
is carried as two 128-bit limbs — in the proof's transcript (the
sponge over `Fp` absorbs low then high: `native.rs`), as the circuit's
public inputs (two cells, low below `2^128`, high below `2^126`), and
in the multiplications: `Σ [s_i] P_i = Σ [lo_i] P_i + [2^128] Σ
[hi_i] P_i`, two multiplications per term and one more at the end. The
other side reconstructs `hi · 2^128 + lo` natively. A coordinate of a
Vesta point exposed by `T_q` (a claim's `G`) is an `Fq` value `T_p`
reads as a Pallas scalar: it fits unless it lies in `[p, q)`, a range of
`2^-178` of the field — a completeness loss that small, not a
soundness one, since the commitment is binding.

**One step, measured (4 November 2026)** [measured,
`variants/a-halo2/crates/sba-replay/src/step.rs`]: the `q` group side of a
real transfer proof proven for real as `T_q` at k = 15 (keygen 10.8 s,
prove 4.2 s, 4 960 bytes, 221 public inputs, native verification 55 ms
with the Poseidon transcript over `Fp`); its capture: 61 points and 94
scalars read, 26 challenges, 99 MSM terms, 15 inner-product challenges;
the `p` group side of *that* proof in a circuit over `Fp`: 862 public
inputs, 159 permutations, (101 + 221) · 2 = 644 multiplications, **fits
k = 17** (mock prover 6.3 s, 1.2 GB for the whole run), and refuses a
wrong `G` or a wrong limb of a `T_q` instance value. The instance
commitment of `T_q` is 442 of the 644 multiplications: 221 values, each
two limbs, each multiplied as a variable base. Two reductions looked
plain. The first is done: the 219 of those values that are `Fp`
elements embedded in `Fq` (challenges, scalars, evaluations of the
transfer proof, its statement) are carried as one cell each (the
verified circuit says which of its instance values are such,
`instance_limbs_when_verified`), leaving 643 public inputs and 425
multiplications; the `p` group side then uses 70 826 rows [measured,
`CircuitCost`], still k = 17 (the limit of k = 16 is 65 536 rows), so a
variable-base multiplication costs ≈ 130 rows here, half the estimate.
The second — the Lagrange generators as fixed bases with the chip's
window tables — is therefore worth ≈ 40 rows per value, a tenth of the
circuit, and its tables cost 64 s of search per generator [measured,
`find_zs_and_us`], four CPU-hours for 221 of them per (curve, k): a
build artefact for later, not a lever. The lever is the number of
values that cross between the curves, and that is a transcript
question, §3.6.

**One transfer proof verified recursively, end to end (4 November
2026)** [measured, `step.rs::one_transfer_proof_verified_recursively`,
laptop]. `T_p(1)` as one circuit over `Fp`: the `p` group side of
`T_q(1)` and the field side of the transfer proof, bound in-circuit —
each of the field side's 202 values (challenges, evaluations, the 93
scalars, `W`'s, `U`'s) is constrained equal to the `T_q` instance value
the group side exposes, reconstructed from its limbs — and proven as a
Vesta-committed proof that opens the transfer proof's claim
(`create_proof_with_openings`). It fits **k = 17** with the field side
inside (3 192 field rows and 202 links fit in the group side's slack):
keygen 47.8 s, **prove 17.3 s, 5 664 bytes**, 862 public inputs; the
test's peak memory 5.8 GB (the laptop's limit for this; larger keys go
to the server). The decider verifies `T_q(1)` natively (47 ms) and
`T_p(1)` natively with the claim whose `G` and `u` are `T_q(1)`'s public
inputs (163 ms, the full `2^17` multiplication included), and refuses
`T_p(1)` without the claim or with a wrong `u`. The transfer proof
itself is never read by the decider: what it verifies is `T_q(1)`,
`T_p(1)`, and the claim — 10.6 KB and 480 bytes in place of 4.4 KB,
which is the expected loss for one proof and the gain for a block, since
the step's cost does not grow with the number of proofs it covers
beyond the per-proof circuits.

**The second step's pieces (4 November 2026)** [measured]. The field
side of a `T_q` proof, a circuit over `Fq` (`fieldside::fq`, the same
body as the transfer proof's field side with the field and the group
side's sources swapped): 222 public inputs, 3 037 field rows, **k = 13**
— the Pallas chip's gates evaluate in fewer rows than the transfer
circuit's. The `q` group side of a `T_p` proof — a proof that opened a
claim, so its transcript has a second common point, the claim's `G`,
witnessed and exposed and multiplied like a commitment — with `T_p`'s
643 instance values witnessed for its instance commitment but not
exposed (`expose_instance: false`; nothing after the step needs them,
and they are bound by the commitment): 117 MSM terms, 260 public
inputs, 120 210 rows, **k = 17**. So the two circuits of a steady-state
step, by the pieces: `T_q(i)` = the group side of a transfer proof
(≈ 33 000 rows) + the group side of `T_p(i−1)` (≈ 120 000) + the field
side of `T_q(i−1)` (≈ 4 000) ≈ 2^18; `T_p(i)` = the field side of the
transfer proof (≈ 3 000) + the group side of `T_q(i)` (≈ 500 instance
values and ≈ 120 terms, ≈ 80 000) + the field side of `T_p(i−1)`
(≈ 5 000) ≈ 2^17. The server's container for a k = 18 prover
(≈ 10 GB).

**The second step composed (4 November 2026)** [measured,
`step2.rs`]. `T_q(2)` as one circuit over `Fq`: the `q` group side of a
second transfer proof, the `q` group side of `T_p(1)` (sharing the first
one's chip and columns, its public inputs after the first one's), and
the field side of `T_q(1)` bound by 222 links to the `T_p(1)` instance
values the second group side witnessed — a value `T_p(1)` carried as
two limbs is rebuilt in `Fq` as `lo + 2^128 · hi` before the equality.
481 public inputs, 140 846 rows, **k = 18**, mock-satisfied on the
laptop (15 s). `T_p(2)` as one circuit over `Fp`: the field sides of
the transfer proof and of `T_p(1)`, bound to the two parts of `T_q(2)`'s
instance values the `p` group side of `T_q(2)` witnesses (not exposed).
The chain test proves both for real and decides them with `T_q(1)`'s
claim opened in `T_q(2)` and the transfer proof's and `T_p(1)`'s in
`T_p(2)`; k = 18 is the server's job. Run there (8 cores, the
container's): `T_q(2)` for real — **keygen 299 s, prove 113 s, 5 792
bytes**, the whole run's peak 11.8 GB; its capture 71 points and 110
scalars read, 29 challenges, 121 terms (the opened claim's `G` among
them). `T_p(2)` then stopped at the field side of `T_p(1)`: a proof that
opened a claim has one more commitment in its multi-point argument,
the claim's `G`, whose value at `x` is `b(x, u) = Π (1 + u_j x^{2^j})`
over the claim's challenges — the field side has to compute it, so a
proof's field side needs the challenges of every claim that proof
opened, and the group side verifying such a proof has to carry them
across (they are, for `T_p(1)`, among the instance values it no longer
exposes). Fixed the same way: the field side's parser and structure
take the opened commitments as terms with their values computed from
`u` in-circuit (14 multiplications per claim), the group side
re-exposes the instance values that hold a claim's challenges
(`opened_u_slots`), and `T_q(2)` has 495 public inputs for it.

**The loop closed (5 November 2026, the server)** [measured,
`step2.rs::two_steps_close_the_loop` with `SB_PROVE_STEP2=1`]. Two
transfer proofs, two steps: `T_q(1)` and `T_p(1)` as before; `T_q(2)`
at k = 18 (keygen 277 s, **prove 113 s, 5 792 bytes**); `T_p(2)` — the
field sides of the second transfer proof and of `T_p(1)` (with its
opened claim), the `p` group side of `T_q(2)` — 501 public inputs,
120 528 rows, k = 17 (keygen 130 s, **prove 56 s, 5 664 bytes**); the
decider verifies `T_q(2)` with `T_q(1)`'s claim and `T_p(2)` with the
transfer proof's and `T_p(1)`'s, natively, **1.6 s for both** (the
`2^18` and `2^17` multiplications included), and refuses either with a
missing or a wrong claim. The whole run: 17.6 minutes and 11.9 GB on
the container's 8 cores (the keys are made from scratch each time; a
deployment makes them once). So: every proof of step 1 and both
transfer proofs are verified by what the decider reads — two proofs of
11.5 KB, two claims, the public inputs — and a third step would cost
the same as the second. What the step does not yet contain is the
batch relation (§3.7, built and measured alone), and what it costs
more than it should is the crossing of values (§3.6).

**Accumulation, the Halo way** [cited: ePrint 2019/1021 §4 and §5].
Every verified proof leaves a claim `(G, u_1 … u_k)` on its curve:
the deferred assertion `G = ⟨s(u), params.g⟩`. The claim is settled
without the `2^k` multiplication by opening `G`, as a polynomial
commitment to `s(X)` whose coefficients the prover knows from `u`, at
the next proof's challenge point inside that next proof's multiopen
argument on the same curve: the verifier recomputes the claimed value
as `b(x_3, u) = Π_j (1 + u_j x_3^{2^j})` in `k` multiplications, so the
old claim becomes part of the new proof's single deferred claim, and
each curve carries exactly one claim at any time. In the step: the
Vesta claims of the `n` transfer proofs and of the previous `T_p` are
opened inside `T_p`'s own proof; the Pallas claim of the previous `T_q`
inside `T_q`'s. The decider (the light client, §3.5) settles the two
claims it is left with by two multi-scalar multiplications of `2^k`.
What this needed that `halo2_proofs` did not have — a prover that
adds external commitments with known polynomials to its multi-point
queries and a verifier that expects them — **is done (4 November 2026)
in the vendored crate** `experiments/halo2_proofs-patched`:
`poly::commitment::Claim` (`G`, `u`), `Guard::claim()`,
`create_proof_with_openings` and `verify_proof_with_openings`. Each
claim's `G` is absorbed as a common point after the instance
commitments; its `s(X)` is queried at the proof's `x` with zero
blinding (the crate's default blind is one, the first bug); the
verifier computes `s(x)` itself in `k` multiplications, so an opened
claim adds no bytes to the proof (`x` is a point set the proof already
has). A claim of a smaller `k` opens inside larger parameters because
the generators are hashed by index and so are a prefix. The test
`claims_chain_through_proofs_of_two_sizes` chains three proofs over
k = 5 and k = 6 with the decider at the end, and checks that a
missing, wrong-point or wrong-challenge claim is rejected, that a false
claim cannot be laundered through a proof made over it, and that a
claim larger than the parameters is refused. The alternative that needs no
prover change — a linear accumulator `G_acc ← α·G_acc + G_new` with
every accumulated `u` vector carried along — keeps 14 field elements
per accumulated proof in the state, ≈ 7 KB per 16-transfer block,
which is no longer constant in the history and is rejected for the
light client (it would do for an offline decider of a whole history).

**What crosses between the two circuits, and what it costs.** The
group side of a transfer proof (in `T_q`) derives the 25 challenges
from the proof bytes and needs the 95 multiplication scalars; the field
side (in `T_p`) needs the challenges and the 83 evaluations and
computes the scalars. So per transfer proof 108 values go `T_q → T_p`
and 95 go `T_p → T_q` (the evaluations are proof bytes both can read).
In Halo-style recursion a value crosses curves as a **public input of
the proof it comes from**, read by the circuit that verifies that proof
when it recomputes the instance commitment (§3.3: one multiplication
per value). The step's `T_q` therefore exposes `108 n` values and `T_p`
`95 n`, and the next step's circuits pay `(108 + 95) · n`
multiplications to bind them: for `n = 16`, 3 248 multiplications,
≈ 2^20 rows with the chip's variable-base multiplication (2^18 with
fixed-base tables for the Lagrange generators, which are the same at
every step) — of the same order as everything else in the step
together. This is the known cost of the two-curve design (Pickles
carries its deferred values the same way), and the lever is `n`: a
fragment of 4 statements makes the binding 2^18 rows and the whole
step ≈ 2^19 per side; a fragment of 16 makes it ≈ 2^21. The
indexer's memory sets `n` (the k = 14 transfer prover takes 0.5 GB;
proving scales linearly in rows: ≈ 16 GB at k = 19, which is the
server's container, not the laptop).

**Public inputs of a step** (both circuits): `digest(S_prev)`,
`digest(S_next)`, `D` (as the paper's `T`), the two claims carried in
(`G` as two coordinates, `k` challenges), the cross values above. The
statements themselves are witnesses of `T_p` (bound by `D`) and the
instance values of the transfer proofs' group sides in `T_q` (bound by
their instance commitments and, through the step, by `D`).

**A proven step** (the wire format the light client reads; built,
`variants/a-halo2/crates/sba-replay/src/wire.rs`, 10 November): the height,
the slots in replay order (17 elements each since 3 December 2026, 16
before: the public value `v_pub` was added; an empty slot all zeros),
the state opening after, `T_q`'s public inputs and proof, `T_p`'s
first-column public inputs and proof — a versioned byte string, read
back and decided. The transfer proofs' claims are not shipped: each
`G` and each claim's challenges are among `T_q`'s public inputs, and
the decider reads them by the `q` group side's layout
(`claims_of`), then verifies `T_q` natively in full, `T_p` with those
claims, and checks `T_p`'s last three public values — `s_prev` is the
client's own state digest, `D` is the client's own digest of the
slots, `s_next` is the opening's digest. The step's heights on the
wire are labels, not public inputs; the decider checks them against
the opening's height, which `s_next` binds (the opening stands at the
block after the step's last), before any proof, and returns the
opening's (the review of 19 November 2026, F-A2-1: `decide_latest` and
the prover's rewind state read the wire's height until then — a wrong
label at most, since the client's state keeps the step index and the
digest, and the prover's rewind reconciles against the indexer). The
wire's shape is checked next, before any position the layouts name is
read: the slot count and both columns' lengths against the keys'
(`check_shape`; a decider that indexed a short column would have
panicked — found by reading while the fuzz targets were written, 21
November 2026), and a count on the wire is refused before anything is
allocated for it when the bytes left cannot hold that many (the fuzz
target `proven_step` aborted the reader on a 14-byte input within
seconds of its first run; `fuzz/README.md`).

That the decider cannot be made to panic by what it is served rests on
three guards, each for its own class of input, and none stands in for
another. The reader is total: every field is read by a fixed size or by
a count bounded by the bytes left, so a step either parses whole or
returns an error, and the opening's 120 bytes are fixed reads that
cannot be short once the step has parsed (the fuzz target `proven_step`
is the evidence, millions of inputs). `check_shape` covers the lengths
the layouts index into, the instance columns and the slot count, and is
exact. The verifier's totality on the proof bytes themselves is Halo 2's
contract — a wrong instance length is `InvalidInstances`, garbage proof
bytes a transcript error, never a panic — and is not reached by the
fuzzer, which has no keys (a gigabyte); it is exercised by the chain
test on real keys, whose steps carry a flipped proof byte, zeroed proofs
of the right length and empty proofs beside the misshapen ones, and is
otherwise an assertion about the library (the auditor's point, 21
November 2026). Run on the server on 24 November with all nine
negatives in the test — the four misshapen steps and the five tampered
ones — every one was refused with an error and none with a panic
(`RUNS.md`, 17–24 November).

Measured for the two-transfer
block (the server): **57 076 bytes** on the wire — `T_q`'s 442 public
inputs (14 KB) and proof (5 KB), `T_p`'s 877 (28 KB) and proof (8 KB),
the three slots (1.5 KB) — read back and decided in **1.2 s**. What does
not shrink with recursion is the public inputs, `221 n` on `T_q`'s side
and about twice that on `T_p`'s (the crossing values, §3.6: the split
transcript brings `T_q`'s to `64 n`). The paper's proven block
(`REPLAY-PROOF.md` §4.5) ships, per slot, the envelope's own 192-byte
proof instead; here the transfer proofs are not shipped at all, the
step having verified them.

**Order of work:** the prover change (extra openings) in the vendored
crate with a test that a claim opened in a following proof settles
(done, above); the `p` group side over a real `T_q` (done, above);
`T_p(1)` whole, proven for real and decided, one transfer proof
verified recursively end to end (done, above); then the two reductions
of the instance cost;
then the field side of a `T_q` and the group side of a `T_p` (the
second step); then the batch relation ported from
`crates/sb-circuit/src/batch.rs`; then the fragment size chosen on the
server's memory and the light client's wire format. All of it done
since: the reductions in §3.6, the second step and every later one in
§3.8, the batch relation in §3.7, the fragment (three slots at k = 18,
22 GB while proving) and the wire in §3.8.

### 3.5 Sizes on the light client's side [computed]

Today, without recursion, A's light client would download a **chain
of `T` proofs** like the paper's (`REPLAY-PROOF.md` §4.5): one per
proven block. A Halo 2 proof of a k = 19 `T` is ≈ 6–7 KB [computed:
the proof grows with `k` as ≈ 2k + the fixed number of commitments and
evaluations; the k = 14 transfer proof is 4 416 bytes], against 192
bytes for Groth16: the paper's 245 proven signet blocks of 110 KB
would be ≈ 1.5 MB [computed: 245 × 6 KB] for the same history, 14 ×
more, which is still 23 × less than the 35.2 MB of full blocks
(`REPLAY-PROOF.md` §6) but no longer "succinct" in any sense that
improves with time. **For A, recursion is not an option on top of a
working per-batch chain; it is the way the light client gets back to
a constant-size download.** With it: one `T` proof (≈ 6–7 KB), two
accumulators (≈ 1 KB), the state opening: independent of the number of
blocks. Built as the chain of §3.8 with the genesis digest carried
through it (10 November): the newest step alone — two proofs, two
instances, the slot statements and the opening, 69 716 bytes measured
on 10 November, 70 040 with the key tail of 24 November — is decided
from the keys and the deployment's genesis digest. What the
decider holds of the keys (24 November, `ChainKeys::read_for_decider`,
§3.8): the two circuits' parameters (16 MB each), their verifying keys
(0.95 and 1.28 MB) and the transfer circuit's parameters and verifying
key (1.1 MB) — **35 MB on disk**, a quarter of a gigabyte resident with
the shapes rebuilt — and no proving key, which is the prover's 1.08 GB
on disk and ten gigabytes resident as cosets.

### 3.6 Fewer values across the cycle: the split transcript [built, measured; not adopted as a-0.4, the owner's decision of 11 November 2026]

Of the 221 values `T_q` exposes for one transfer proof, 83 are the
proof's evaluations and 93 the scalars of the final multiplication;
26 are challenges, 2 the claim's `G`, the rest the statement. Pickles
[cited: o1-labs/proof-systems, the Pickles design] crosses an order of
magnitude fewer per proof by splitting the transcript by field: the
group side's sponge (over `Fq`) absorbs the commitments and derives the
challenges needed before the evaluations, then squeezes its state into
one digest; the field side's sponge (over `Fp`) starts from that digest,
absorbs the evaluations natively — they are `Fp` elements — and derives
the remaining challenges (`x_1`, `x_2`, `x_3`, `x_4`, the inner-product
`u_j`). The evaluations then never cross; the scalars need not cross
either if the group side combines the commitments by Horner's rule in
the 128-bit challenges (`x_1`, `x_4`, `u_j`) rather than taking their
products as inputs, the few full-width scalars that remain (`u_j^{-1}`
by the Halo rearrangement, the `x^n` powers of the quotient chunks,
`-v`, `c`) being prover-claimed values the field side checks. What
crosses per transfer proof is then ≈ 26 challenges, one digest, a
handful of claimed scalars and `G`: ≈ 40 values in place of 221, and
the challenges after the evaluations cross the other way, from the
field side to the group side of the *following* step (the group side
of a proof needs `x_1 … x_4`, derived after the evaluations it does not
absorb), so the group side of a transfer proof moves to `T_q(i+1)` —
the same delay by one step that Pickles' wrap has. It is a change of
the family's transcript (a-0.4: two sponges, one per field, with a
digest between them), of `verifier_body.rs` (Horner in the challenges,
a 128-bit variable-base multiplication worth adding to the chip) and
of `fieldside.rs` (the second sponge and the challenge derivation).
Decided for later: the structure of the step comes first, then this.

**The rule, worked out (10 November 2026)** [design]. Two sponges: one
over `Fq` that absorbs the points, one over `Fp` that absorbs the
scalars — natively, no embedding either way. A challenge is squeezed
from the sponge that absorbed last, and every challenge, once produced,
is absorbed into the *other* sponge before that one absorbs anything
else, so each sponge's state depends on the whole history through the
challenges (128-bit values that fit both fields). For a transfer proof
that gives: `θ, β, γ, y, x` from the `Fq` sponge (points only so far);
the evaluations into the `Fp` sponge, seeded by `x`; `x_1, x_2` from
`Fp`; `q'` into `Fq` after `x_1, x_2`; `x_3` from `Fq`; the multi-point
evaluations into `Fp` after `x_3`; `x_4` from `Fp`; the `s`-polynomial
commitment into `Fq` after `x_4`; `ξ, z` from `Fq`; `L_j, R_j` into
`Fq`, `u_j` from `Fq`; `c, f` into `Fp`. The group side (over `Fq`)
then absorbs no evaluation and squeezes every challenge but `x_1, x_2,
x_4`, which it takes as witnesses and absorbs; the field side (over
`Fp`) absorbs the evaluations, takes the `Fq`-derived challenges as
inputs and squeezes `x_1, x_2, x_4` itself — the binding of the
evaluations is the equality of those three with what the group side
used. The group side combines the commitments by Horner's rule in
`x_1` within a point set and in `x_4` across sets (the same number of
multiplications as now, by 128-bit scalars — a 128-bit variable-base
multiplication in the chip would halve each), and the quotient chunks
in `x^n`; what still crosses as prover-claimed values the field side
checks is `x^n`, `−v`, `c`, `f`, `−c·b·z` and the fourteen `u_j^{−1}`.
Per transfer proof the `T_q` instance is then ≈ 64 values — 26
challenges, 20 claimed scalars, `G`, the 17-element statement — in
place of 221, and `T_p`'s recomputation of it a quarter of today's.
The transfer prover changes only in its transcript (a-0.4); the proof
bytes do not change. **Built natively** (`variants/a-halo2/crates/sba-replay/src/split.rs`,
10 November): a transfer proof made under the two sponges verifies
under them, its 4 416 bytes unchanged, its challenges come from the
sponges exactly as listed above (five from the points, `x_1 x_2` from
the scalars, `x_3` points, `x_4` scalars, then `ξ z u_1 … u_14` points),
the a-0.3 verifier refuses it and a flipped bit fails. The key's
representative goes into both sponges so that every challenge depends
on the key. **The group side under it** (`verifier_split.rs`, the same
day) [measured]: the `Fq` circuit absorbs the points and the key's
representative, squeezes 22 challenges natively and witnesses `x_1, x_2,
x_4` (128-bit, checked), combines the 60 commitments by Horner in `x_1`
within each of the 5 point sets, the sets in `x_4`, the 7 quotient
chunks in `x^n`, and adds the inner-product terms with the 19 claimed
scalars (`x^n, −v, −c, −f, −c·b·z, u_1^{−1} … u_14^{−1}`) — **64 public
inputs** (the key's representative, the 17-element statement, 25
challenges, 19 claimed scalars, `G`) in place of 221, 61 permutations
in place of 101, 112 multiplications, **19 343 rows** in place of
≈ 33 000, so k = 15 with room (2^14 is 16 384). A wrong witnessed
challenge or claimed scalar is refused. **The field side under it**
(`fieldside_body.rs`, `Structure::split`, the same day) [measured]: the
`Fp` circuit runs the scalars' sponge over its inputs in the rule's
order — the key's representative, the five challenges the points
produced, the 83 evaluations, then squeezes `x_1` and `x_2` and
constrains them equal to the values the group side used, absorbs `x_3`
and the multi-point evaluations, squeezes `x_4` likewise, absorbs
`ξ, z, u_j, c, f` — and outputs the 19 claimed scalars in place of the
93 combined ones: 128 public inputs (109 in, 19 out), **4 451 rows,
k = 13**; a changed evaluation moves `x_1` and is refused, so the
evaluations never cross and are bound all the same. **The step with
both sides split** (`step5.rs`, the same day, the indexer's two-transfer
block with its transfers proven again under the split transcript from
the same statements and witnesses) [measured]: `T_q` of two
`SplitCircuit`s — **128 public inputs** in place of 442, 38 684 rows,
k = 16 (keygen 22 s, prove 8.8 s on the laptop, 5 024 bytes); `T_p` with
the `p` group side of that `T_q`, the two split field sides (their
evaluations bound by their sponges, their challenges and claimed
scalars linked) and the three-slot relation — **560 public inputs** in
place of 874, k = 17 with the relation's 110 464 rows still the maximum.
Proven on the server: `T_p` keygen 185 s, **prove 131 s, 9 760 bytes**,
the decider 2.7 s for both, **38 484 bytes on the wire** in place of
57 076, 13.1 GB for the run. The honest reading: the split cuts what
crosses (and so the wire, and `T_p`'s recomputation of `T_q`'s instance)
by a third to two thirds, but `T_p`'s proof grows and its proving slows
(84 → 131 s), because the split field sides bring their sponge's
columns into `T_p` — 83 columns in all, each a commitment and an
evaluation — while the rows are still the relation's. The gain is on
the client's side (the wire, the decider's instance) and in `T_q`;
the prover pays for it. Which way to adopt it — as a-0.4 for the
transfer proofs (and the recursion's own proofs by the mirrored rule)
or not — is the owner's decision; the numbers are these. **Not
adopted** (the owner, 11 November 2026): a-0.3 stays the family's
transcript and the chain of §3.8 runs under it; the split stays here
as a measured option, with the code that built it, for the day the
client's side outweighs the prover's.

**Reviewed** (S7, 10 November 2026, the auditor's firsthand pass at
09f5fa9; the review document follows on an audit branch at the owner's
go): the two-sponge rule is **Fiat–Shamir sound** — a challenge squeezed
from the sponge that absorbed last and absorbed by the other threads the
whole history of both through the 128-bit digest the scheme assumes
anyway; the key's representative enters both; the evaluation binding
holds both ways (the group side witnesses the challenges the field side
squeezes, the links copy-constrain them; a tampered field-side
evaluation is refused, `step5.rs`). Adoption is safe; whether to adopt —
the prover's cost against the client's gain — is the owner's engineering
decision, not a security one. Standing condition, as for the ceremony:
one independent cryptographer before any value deployment.

### 3.7 The batch relation in `T_p` [built, measured]

What `T_p(i)` adds to the verifier circuits is `REPLAY-PROOF.md` §4.2's
relation over the family's own state, with one change of role: there
the batch circuit takes the statements on trust (their proofs being the
client's business, §4.3); here the same circuit holds, in the same
proof, the field sides of those statements' proofs and the group side
of the `T_q` that did the rest, so a slot's statement elements are
not free witnesses but copies, bound in-circuit, of the transfer
statement `T_q(i)` exposed as that proof's instance (the `q` group side
recomputes the instance commitment from them: a statement is bound to
its proof by the commitment, and to the slot by the links). `D` stays,
for the light client's own copy of the statements.

* **State.** The family's indexer keeps a note tree, a spent set and the
  roots by height (`sba-indexer/src/state.rs`); the relation needs what
  the paper's state has (`sb-core/src/batch.rs`): the note tree
  (`root`, `size`), an indexed nullifier tree (`nf_root`, `nf_size`;
  `sb-core/src/imt.rs`, sorted linked leaves `(value, next)`, insertion
  as two path updates), a root tree of the note roots by height
  (`h_root`), `height`, `applied`; the state digest `PH_A(T_STATE, …)`
  over the seven. The port: `imt.rs` and `batch.rs` into `sba-core`
  with `Fp` and `PH_A` and tags in the family's style (`sb-a/v1/state`,
  `sb-a/v1/imt`, `sb-a/v1/batch`), the three trees and the opening
  into `ReplayState` beside the spent set (the set stays as the index
  the CLI reads; the trees are what the proof opens), and the
  checkpoints extended so that a reorganisation rolls the trees back
  as it rolls the set back.
* **Slot.** The paper's 19 elements become the family's 17: `h_anchor`,
  `r_anchor`, 2 nullifiers, 2 × (`pk_eph` as two coordinates, `ct_note`
  as its 3 elements), `h_body`, the public value `v_pub` (a mint's value,
  a burn's `v_burn`, zero for a transfer; since 3 December 2026), the
  kind — with no `h_aux` (the
  family's leaf is `note_leaf(const_salt, h_body, j, pk_eph, ct)`,
  `sba-core/src/note.rs`, which the circuit recomputes with the
  Poseidon chip). The transfer statement's `const_salt` and arities are
  the circuit's constants.
* **Rows** [estimate from the paper's circuit, `sb-circuit/src/batch.rs`]:
  per slot, 13 Merkle paths of depth 32 (the anchor's, four per
  nullifier insertion, two per output leaf) and a few leaf hashes,
  ≈ 430 permutations of the width-3 Poseidon chip at ≈ 66 rows each
  ≈ 28 000 rows, plus the range checks of heights and positions
  (lookups) and the comparisons; the digest `D` over `23 n` elements.
  `n = 4`: ≈ 2^17 for the relation, so `T_p(i)` ≈ 2^18 with its
  verifier parts (§3.4's figures: 4 × 3 000 + 80 000 + 5 000), and
  `T_q(i)` with four transfer proofs' group sides (4 × 33 000) beside
  `T_p(i−1)`'s (120 000) ≈ 2^18, at its limit; `n = 8` puts both at
  2^19 — the server's k = 19 is the fragment size's ceiling until §3.6
  shrinks the group sides.
* **Order of work.** `sba-core`: `imt.rs`, `batch.rs` (the opening,
  the slot, the digest as a chain of `PH_A` over chunks of 8 from the
  slot count — `PH_A` takes at most 10 inputs — and the witnesses, with
  `BatchWitness::check`, the relation natively, rule by rule: the
  circuit's specification) — **done 4 November**; `sba-indexer`: the
  nullifier tree and the root tree beside the spent set, the opening,
  the batch witness produced per block and rolled back with it, the
  state file at version 2 (nullifiers in insertion order) — **done the
  same day**, every replayed block's witness accepted by the check and
  chained through the openings in the indexer's tests; the circuit in
  `variants/a-halo2/crates/sba-replay/src/batch.rs` over the Poseidon chip (a
  Merkle gadget, the indexed insertion, the slot rules) — **done the
  same day** [measured]: two slots (a transfer anchored in the root
  tree and a mint, over a synthetic two-block history driven as the
  indexer drives the trees) in **75 478 rows, k = 17**, ≈ 37 000 rows
  per slot (the estimate above assumed one permutation per node hash;
  `PH_A(T_NODE, l, r)` is three inputs and two permutations, and a
  path of depth 32 is ≈ 4 400 rows; the comparisons through limbs are
  the smaller part); a wrong `D` or `s_next`, a nullifier below its low
  leaf, an anchor outside the window are refused; every single-slot
  kind (a mint, a transfer anchored before activation, one anchored in
  the tree in an open block, an empty slot) is accepted; the hash
  gadget is checked against the native `PH_A` per input length. Two
  things the build taught: the family's leaf is `PH_A` over ten
  inputs (`h_aux = 0` last, `sba-core/src/note.rs`), and a circuit
  that shares the Poseidon chip's columns with its own gadgets is fine
  — the first failure was the leaf's input count, not the columns.
  Then into the step (`step3.rs`, **done the same day** [measured]):
  `T_p` = the `p` group side of `T_q`, the field side of the block's
  transfer proof, and the relation over the block's batch witness with
  each transfer slot's `r_anchor`, nullifiers, keys, ciphertexts,
  `h_body` and (since 3 December 2026) `v_pub`, bound to the statement's
  `v_burn`, bound to the statement `T_q` exposed for its proof — 15
  pairs (`h_anchor` and the kind are the slot's own, the kind fixed to a
  transfer for a linked slot, which a burn is; a mint has no proof and
  no link, its `v_pub` taken as published like the mint itself). The
  block is the indexer's own: its test world (now `sba_indexer::testing`)
  replays a mint, then a transfer and a mint, and the second block's
  witness and transfer proof go in. 646 public inputs, **k = 17** still
  — the relation's 75 478 rows sit beside the verifier parts in their
  own columns (26 advice columns in all), so the rows do not add; a slot
  whose `r_anchor` is not the proof's is refused; `s_prev` and `s_next`
  are the indexer's openings. Proven for real on the server: keygen
  156 s, **prove 79 s, 8 256 bytes** (the extra columns' commitments
  and evaluations), the decider 0.7 s with the transfer proof's claim,
  9.8 GB for the run. A block with more transfer proofs needs as many
  group and field sides, which is the fragment size's cost — measured
  (10 November, `step4.rs`, the indexer's replay of a block with two
  transfers and a mint): `T_q` with the two proofs' `q` group sides side
  by side (442 public inputs) fits **k = 16** (keygen 22 s, prove 8.3 s
  on the laptop, 5 024 bytes), so one group side is under 2^15 rows;
  `T_p` with the `p` group side of that `T_q`, both field sides and the
  three-slot relation: 874 public inputs, 110 464 rows, **k = 17** — the
  relation's rows (three slots) still the maximum, the verifier parts
  beside them in their own columns. Binding the second slot to the first
  proof's statement is refused. On the server: `T_q` prove 28 s, `T_p`
  keygen 169 s, **prove 84 s, 8 256 bytes**, the decider 1.0 s for both
  with the two claims, 10.8 GB for the run. By these figures a fragment
  of four
  transfers is `T_q` at k = 17 and `T_p` at k = 18 (the relation's
  ≈ 150 000 rows), eight at k = 18 / k = 19.

### 3.8 The crate [built, measured]

Since 10 November the pieces are the family's crate `sba-replay`
(`variants/a-halo2/crates/sba-replay`, development-grade), built on the
vendored `halo2_proofs` — now the whole workspace's through the root
`[patch.crates-io]`, so every crate's proofs are made by the same code
— and on the Vesta chip port, both workspace members. Its surface:

* `prover::Keys::generate(n_proofs, n_slots, k_q, k_p, params)`: a
  fragment's two circuits and their keys, made once per deployment. The
  shapes come from one sample transfer proof (every transfer proof has
  the same structure) and from a sample `T_q` proven with those keys;
  the relation's shape from the counts. A step's circuit depends only on
  `(n_proofs, n_slots)`: a slot binds to a proof through witnessed bits
  — one proof per active transfer slot (a slot is active exactly when
  its `h_body` is non-zero: the relation's bit, shown by an inverse both
  ways, is the bit the binding uses, 24 November), one slot per proof,
  the bits selecting which statement the slot's elements equal — so a
  block with its mints in any position uses the same keys.
* `prover::Prover::prove_block(height, witness, opening_after,
  transfers)`: the indexer's batch witness and the block's accepted
  transfer proofs in slot order to a `wire::ProvenStep` — `T_q` over
  the proofs' group sides, `T_p` over its group side, the field sides
  and the relation, opening the transfer proofs' claims.
* `wire::Decider` from the same keys: `decide(step, s_prev)` verifies
  `T_q` natively, reads the claims out of its public inputs, verifies
  `T_p` with them and checks the three public values; the client never
  sees a transfer proof.

The keys were in memory in this first version (`halo2_proofs` 0.3
serialises verifying keys, not proving keys; `keys_io` below added both,
11 November): a prover process made them at start — **267 s** for
a fragment of two transfers over three slots at k = 16/17 on the
server's 8 cores (the sample transfer proof, `T_q`'s keys and a sample
`T_q`, `T_p`'s keys); then `prove_block` **119 s** for the indexer's
two-transfer block (57 076 bytes on the wire) and `decide` **0.95 s**,
10 GB for the run [measured, `prover::tests`]. A fragment holds up to
`n_proofs` transfers: the rest are the keys' canned sample proof, bound
to no slot through a `used` bit, so a block with fewer transfers than
the fragment size uses the same keys. What the crate did not do yet at this point, and does since
(below): steps after the first, persistence between runs, keys on disk.
What it still does not do: the split transcript as the default (§3.6,
the owner's decision).

**The chain behind the prover** [design, 10 November]. Two key sets,
not three: a *genesis* step (`T_q(1)` the `n` group sides; `T_p(1)` the
`n` field sides, the relation, the group side of `T_q(1)`) and a
*steady* step (`T_q(i)` adds the group side of `T_p(i−1)` and the field
side of `T_q(i−1)` and opens `T_q(i−1)`'s claim; `T_p(i)` adds the field
side of `T_p(i−1)` and opens `T_p(i−1)`'s claim beside the `n` transfer
claims). Step 2 would differ from the steady state only in how many
claims `T_p(i−1)` opened (`n` against `n + 1`), so `T_p(1)` opens one
claim more — a *dummy* claim `(G_0, u = 0)`, valid by construction
since `s(0) = 1` and so `⟨s(0), g⟩ = G_0`, costing one query — and the
steady keys fit from step 2 on. What the decider of step `i` needs
beyond the two proofs: the claims they opened — the `n` transfer claims
and `T_p(i−1)`'s for `T_p(i)`, `T_q(i−1)`'s for `T_q(i)` — all of which
are values `T_q(i)` witnessed (the previous step's public inputs) and
must re-expose for the client, as it re-exposes the opened claims'
challenges today (`opened_u_slots`), plus the `G`s. Then
`Prover::prove_next(previous: &ProvenStep, …)` and a `Decider` that
takes the previous step's public inputs along.

**Where that design breaks, and the fix** [found 10 November, while
starting to build it]. Two key sets are not enough, because a group
side bakes the verified circuit's *verifying key* — its fixed and
permutation commitments — into its constraints as constants
(`Source::Constant`). `T_q(i)` verifies `T_p(i−1)`, so `T_q`'s
circuit depends on `T_p`'s key; `T_p(i)` verifies `T_q(i)`, so `T_p`'s
depends on `T_q`'s: a cycle, which the pieces built so far never met
because each step's circuits were made after the previous step's keys
existed — a different key set per step, which no deployment can have.
With a genesis step, step 2 verifies a genesis `T_p` and step 3 a
steady one: different constants, different keys; and so on. The way
out is Halo's and Pickles': the verified proof's key commitments are
*public inputs* of the verifying circuit (≈ 50 points, 100 cells per
verified proof, which the decider checks against the deployment's
keys), not constants; then the two circuits' *structures* fix each
other but their keys do not, and one key set serves every step. The
base case then needs a *dummy previous proof* — valid-looking bytes
(points on the curve, scalars) of no proof at all — and a `base` flag
that relaxes the one hard check the group side has on it, the final
identity (`(1 − base) · Σ = 0`); the field side asserts nothing of its
own (it only computes the scalars the group side uses), and the claims
a dummy opened are the trivial one `(G_0, 0)`. The decider knows step 1
is the base. Cost: the key commitments as public inputs add ≈ 100
cells to each `T_q` and `T_p` instance per verified proof. The keys as
inputs reach the decider for the step it holds; for the steps before
it, each circuit hashes the very key points it multiplies by (a
Poseidon sponge in a domain of its own, the result as two 128-bit
limbs) and ends its instance with that hash and, copied from the
verified proof's instance, the other circuit's: `T_q(i)` constrains
its hash of `T_p`'s key equal to the one `T_p(i−1)` carried, `T_p(i)`
its hash of `T_q`'s key equal to the one `T_q(i)` carried, at every
step, the base one over the dummy step 0's honest tail included
(`key_tail`, 24 November) — so the keys the decider checks on the
last step are every step's, and it checks the hashes beside them.
[measured, the server, 24 November: `T_p` 225 836 rows at k = 18,
2 477 more than before the tail; a step 70 040 bytes, 256 more — the
four tail values of each instance; proving and deciding times unchanged
within the run-to-run spread, `RUNS.md`]. The tail across a
real key change: the chain test's `a_step_under_another_key_set`
generates a second key set of the same structure (seven empty blocks a
step instead of eight: the same columns and instance layout, the same
`T_q` key, another `T_p` key), starts a chain under it, builds a mixed
step whose `T_q` is the second set's and whose `T_p` is the first's —
two valid proofs — and a step under the first set over it; the first
set's deciders refuse the base step and the mixed step by the exposed
key, and the step after at `T_q`, the tail unsatisfiable while every
other check passes [measured, the server, 25 November: the second set
1 121 s, the first 1 731 s under a host load of 19, one resident at a
time; steps 495 s, 304 + 394 s, 472 s; 1 h 16 min, 22.78 GB, `RUNS.md`].
**The mechanism is built** (`verifier_body.rs`, `keys_as_inputs` and
`allow_base`, the same night) [measured]: over a transfer proof the
`q` group side exposes its key's 33 commitments as 66 cells and the base
bit (288 public inputs in place of 221), a wrong key coordinate moves
the sum and is refused, and a dummy proof — the real proof with one
commitment's sign flipped, valid points and no proof — is refused with
`base = 0` and accepted with `base = 1`. **The chain's `T_q`** with it
(`chain.rs`, the same night) [measured]: the `q` group side of the next
transfer proof, the `q` group side of `T_p(1)` with its key's
commitments as inputs, the base bit, the opened claim's challenges and
`T_q(1)`'s claim re-exposed, and the field side of `T_q(1)` bound to
`T_p(1)`'s instance values — 601 public inputs, 140 846 rows, **k = 18**
(the same rows as the second step without the mechanism); over a dummy
`T_p(1)` of the same shape (`fake_capture`: random points and scalars,
the real instance and claim) it is refused with `base = 0` and accepted
with `base = 1`. The `T_p` of the chain (`StepPChain`) is written with
`s_prev` chained to the previous `s_next`. **The key bootstrap, the
prover and the decider are written** (`chain.rs`, the same night):
`ChainKeys::generate` shapes the two circuits from fake captures of
each other — a placeholder round, then two chain-shaped rounds whose
instance lengths and key sizes must agree, then the final keys —
and makes the dummy step 0 under them (a fake `T_q(0)`, a `T_p(0)`
whose instance is what its group side exposes of it with the genesis
digest as `s_next`, both as fake proofs); `ChainProver::prove` turns
each block into a step from the previous step's captures, the first
with `base = 1`, padding transfers with the keys' sample proof and slots
with empties; `ChainDecider::decide(step, index, s_prev)` reads every
claim the two proofs opened and both keys' commitments out of the
public inputs, checks the base bit against the step's index, verifies
both proofs natively and the three public values.

**One key set, three blocks** (`two_blocks_through_the_chain`, 10
November, the server container with four cores) [measured]. The
bootstrap needed four corrections before its shapes were the chain's,
each a fact about the mirror worth keeping: (1) a step's `T_p` had a
second, empty instance column — the batch relation's own — whose
commitment is `W`, and the verifier mirror, one instance column by
design, took it for an opened claim's `G`; the relation now shares the
step's column. (2) The placeholder `T_p` must open a claim of the
previous `T_p`'s shape (`k_p` challenges, not a transfer's 14): a
claim's shape is its challenge count. (3) The verifier's MSM merges
equal points, so the n sample proofs the keys are shaped over, and the
padding of a fragment's empty slots, must be *distinct* proofs: identical
claims collapse into one term and a real step has one term more than
the keys (seen as 1 025 → 1 026 public inputs between two bootstrap
rounds). (4) The chain's `T_p` over a two-proof `T_q` outgrows k = 17:
both circuits are at **k = 18**. Shapes for n = 2 proofs over 3 slots:
`T_q` 1 027 public inputs — two transfer group sides of 221, the group
side of `T_p(i−1)` with 585 exposed values (181 transcript
permutations, 167 MSM terms, keys and base bit among them), the field
side of `T_q(i−1)` in 3 268 rows; `T_p` 660 public inputs — the group
side of `T_q(i)` with 657 exposed values in two limbs each (186
permutations, 123 MSM terms), the two transfer field sides of 3 192
rows, the field side of `T_p(i−1)` in 4 199 rows, the relation's 3 951
rows for three slots and its three public values [since `g` and the
key tail: 1 032 and 665 public inputs in either shape, a live step's
split in `RUNS.md`, 25 November]. Figures: the key
bootstrap — four `T_q` and four `T_p` verifying keys at k = 18 and the
two proving keys — **1 293.5 s**; step 1 (two mints, both proofs the
padding, the base step over the dummy step 0) **387.1 s**; step 2 (two
transfers and a mint) **382.1 s**; step 3 (one transfer, one padding)
**333.2 s** — each a prove including the captures of the transfer
proofs and of the step's own two proofs, about three times the
fragment prover's 119 s (k = 18/17, a smaller `T_q`, no previous step);
**69 716 bytes** on the wire per step (two proofs, two instances, the
slot statements, the opening). The decider accepted each step against
the running digest and refused step 3 presented as step 1 and against
the genesis digest (its time was not taken this run; the fragment
decider over the same proof sizes took 0.95 s). The whole test 2 480 s.
What this establishes: one key set serves every step of the chain, the
base case is a dummy step under the same keys, a block with fewer
transfers than the fragment is padded with the keys' sample proofs, and
the decider needs the keys alone. What it costs: a step is a six-minute
prove on four cores at k = 18 twice; the key bootstrap is twenty minutes
once per deployment.

**Between runs, and in the CLI** (`persist.rs`, `chain.rs`, `sb
replay-prove` / `replay-decide` under a family-A profile, 10 November) [built]. What the chain
prover needs from the past is small: the previous step's two captures
(a step's *shape* is the keys', values apart, so the keys' shapes stand
in for the previous step's), the step count and the digest after it, the
next block, and which key set — `ChainState`, bytes with a version,
about the size of the two captures; the client keeps `ClientState`: the
key set, the step count, the digest. Keys are not persisted: `halo2`
0.3 has no key serialisation and a proving key at k = 18 is gigabytes
with its cosets; they are a function of the circuits' structure alone,
so every run of one configuration makes the same keys (`ChainKeys::id`
hashes the sizes and both keys' representatives, and a state names the
key set it is of) — twenty minutes at every start, the lever pulled the
next day (below). The prover runs its own replay of the
chain, one block at a time (`Capped`: the chain source's tip held at
the next block), proves the block the sync just replayed, writes the
step and its state (through a temporary file), and checks the step as
the client will; a run that synced and did not prove is rolled back to
where the prover stands (`reconcile`); a reorganisation below the
proven chain stopped it in this version (since 17 November it rewinds,
below) — the proven chain is of one branch, and a step
binds no block hash, only the statements and the state. The decider
command takes the steps on disk in order from the client's state. The
chain test saves the prover after step 1, resumes it from the bytes,
and proves step 3 through the runner [measured, the server, 10 November,
a quieter host than the first run's]: keys 872.6 s; step 1 397.5 s; the
saved state **92 482 bytes** (the two captures); step 2 by the resumed
prover 277.9 s; step 3 through the runner (the block synced and proven
in one call, the witness consumed, a block not yet on the chain reported
as none) 271.8 s; the decider **1.94 s** a step; the whole test 1 897 s.

**The client of constant size** (`chain.rs`, `ChainDecider::decide_latest`,
`sb replay-decide --latest`, 10 November, after the review) [built].
The decider so far took a step against the client's running digest, so
a client had to take every step in order — the download of §3.5 was not
yet constant. What was missing is one value carried through the chain:
**`g`, the genesis digest**, `T_p`'s fourth public value after
`[s_prev, s_next, D]`. In the base step the circuit sets `g := s_prev`
(the chain starts where it starts); in every other step `g := g` of
`T_p(i−1)`, re-exposed through `T_q(i)` as `s_next` is and
copy-constrained — one relation, `g = prev_g + base · (s_prev − prev_g)`,
with `base` the bit `T_q(i)` exposes. The decider of the latest step
checks `g` against the deployment's genesis digest, both keys, both
proofs with their claims, `D` and `s_next`; it needs no index: a prover
who restarts the chain with a base step at a later block gets `g` equal
to that block's `s_prev`, which is not the genesis — the opening's
height is in the digest, so no later state can equal the genesis
opening. No step counter is carried: the height is in the step and in
the digests. Cost: one public value and three rows in `T_p`, one more
re-exposed value in `T_q`. The sequential decider stays (`decide`) with
`g` checked too. The chain test takes steps 1–3 alone from the genesis,
proves a rogue base step at block 1001 and sees it refused by both
deciders, and refuses a step whose `g` was replaced (a public input of
the proof). [measured, the server, 10 November]: keys 931.2 s; steps
276.4 s, 280.8 s, 309.1 s, each **69 780 bytes** on the wire (64 more
than without `g`: one value in each instance), the saved state 92 546
bytes; the rogue base step 309.5 s to prove and refused; the sequential
decider 2.10 s a step, **the decider of the latest step alone 2.06 s**
— the light client of §3.5: one step of 69 780 bytes, two seconds, the
keys, and the deployment's genesis digest, whatever the history's length.
Run as such a client on 17 November (`RUNS.md`): a fresh directory with
the key set and one 70 296-byte step, the keys read in 185 s and the
step decided from the genesis in 2.46 s, 11.5 GB resident. That read was
the prover's — the two proving keys with their cosets, the padding
proved afresh, a dummy step 0 — charged to a client that needs none of
it. **The decider's own read** (24 November) [built, measured]:
`ChainKeys::read_for_decider` takes the parameters, the two verifying
keys and the transfer key from their files, rebuilds the shapes over
fake captures of the transfer statement — the shapes depend on the keys'
structure alone: the full read rebuilt them from fresh random padding
proofs on every read and reached the id the metadata pins — and checks
the id against the metadata as the full read does; the set it returns
has no prover's part (`ProverKeys`: the proving keys, the padding, step
0; `ChainProver::new` refuses such a set), and `replay-decide` uses it,
never generating keys. The chain test reads both sets from one
directory and asserts the same id, shapes and genesis digest, that the
decider's set decides step 3 as the full one does and reads its state,
and that it refuses to prove; run on the server on 24 November with the
follower stopped between steps, it passed, the prover's read 164 s and
the decider's 18 s from one directory (`RUNS.md`). Run as the client of
17 November again, on the laptop, from the server's key files (35 MB,
checksums compared) and the one file `step-000427-332274.bin` (70 296
bytes), the box under another project's load (load average 13): the
keys read in **21.5 s** —
the parameters and verifying keys 10.9 s, the transfer key 7.2 s (made
and written, the set predating `t.params`/`t.vk`), the shapes 3.3 s —
and step 427 decided from the genesis in **1.04 s**; 30.4 s of wall
clock, **243 MB resident**. The second run, the transfer key from its
files: 12.5 s (8.5 + 0.4 + 3.5) and 1.16 s. So the 185 s and 11.5 GB of
17 November were the prover's figures; the client's are tens of seconds
and a quarter of a gigabyte, the read now being the two parameter files'
points and the shapes' rebuild. On the server beside the live follower
(the same day; four cores on a host at load 10–13, the follower idle at
10.3 GB): **29.9 s** and **17.9 s** to read, step 428 decided from the
genesis in **3.18 s** and **2.86 s**, **242.5 MB resident** — against
the prover's read in the same place minutes earlier, 227–282 s and
2.91–3.43 s to decide (`RUNS.md`). The deciding is the same work on
either read path; the laptop's 1.0–1.2 s against the server's 2.9–3.4 s
is the machine, not the keys.

**Keys on disk** (11 November) [built]. The vendored `halo2_proofs`
gains `keys_io` — read and write for `VerifyingKey` and `ProvingKey`,
nothing of the prover or verifier changed: a verifying key is its `k`,
fixed and permutation commitments, selector assignments (now kept in the
key) and transcript representative, and reading it runs the circuit's
`configure` again and compresses the stored selectors as key generation
did, so the constraint system is rebuilt, not stored, and the
representative read must agree; a proving key adds the fixed and
permutation columns' Lagrange values, their coefficient and coset forms
and `l_0`, `l_blind`, `l_last` recomputed as `keygen_pk` computes them
(a k = 18 key is hundreds of megabytes this way, gigabytes with its
cosets). `ChainKeys::write` puts the four keys and the sizes under a
directory (the parameters too since 17 November, and since 24 November
the transfer circuit's parameters and verifying key, 1.1 MB, for the
decider's read above); `ChainKeys::read` takes them back and rebuilds all the rest —
the transfer key, fresh sample proofs for the padding, the two circuits'
shapes by the bootstrap's rounds over fake captures under the final keys
from the start (no key generation: seconds), a fresh dummy step 0 — and
checks the key set's id against the metadata. `sb replay-prove` and
`replay-decide` read the keys under `replay-<deployment>/keys` when they
are there and write them after generating them once. The chain test
writes its keys, reads them back and proves and decides steps 2 and 3
with the read set [measured, the server, 11 November, on a host under
five to six times its usual load right after a reboot]: the four files
**1 078 207 829 bytes, written in 6.0 s**; read in 1 342 s — the
parameters and the key files 1 264 s (the two `Params::new` at k = 18,
34 million scalars parsed, and 154 FFTs of 2^21 for the cosets), the
transfer key and padding 51.5 s (8 s on a quiet box), the shapes 21.4 s,
the dummy step 5.3 s; key generation on the same loaded host 969 s. So
on this host reading was no faster than generating, and the quiet-box
figure is still to be taken; what the run established is correctness:
the key set read from disk has the generated set's id, proves steps 2
and 3 and decides them (2.9 s, the latest alone 2.4 s). The CLI path the
same day on the same loaded host (load average above 20): `replay-decide
--latest` generated and wrote the drill's keys (1 557 s, 2 s to write,
1.1 GB), and a second call read them (1 385 s, the same id) and decided
the latest step; correctness again, speed not yet. **Where the time went**
(the fork's reader prints its phases under `HALO2_KEYS_IO_TIMING=1`; the
live follower's restart on 12 November, host load about 8–10): the four
key files took 122 s in all — `T_q`'s proving key 48 s (columns parsed
1.4 s, the coefficient forms 2.4 s, the fixed cosets 23 s, the
permutation polynomials and cosets 21 s), `T_p`'s 74 s — and the rest of
the 660 s was `Params::new` at k = 18 twice: hashing 2^18 points to the
curve is minutes, not seconds. So the parameters are now written next to
the keys (16 MB each, a second to read; made and written when missing),
and reading a key set should come to about the key files' two minutes on
this host. The restart of 17 November (host load about 12) still had the
parameters to make — 632 s in all: the parameters and the four key files
571 s (the files 131 s of it: `T_q` 56 s, `T_p` 75 s, the cosets' FFTs
two thirds of each), the transfer key and padding 48 s, the shapes 10 s,
the dummy step 2.7 s — and wrote them (16 MB each). **The restart with
everything on disk** (the same day, 12:02 UTC, host load about 12):
**205 s** — the parameters and the four key files 141 s (the parameters'
two files seconds of it; `T_q`'s key 54 s, `T_p`'s 71 s, the cosets'
FFTs two thirds of each), the transfer key and padding 53 s, the shapes
7.4 s, the dummy step 2.8 s — against 1 286 s to generate the set on this
host: six times faster, and the first step followed 324 s later. Memory
is the other figure: the process stands at 10.7 GB between steps (the
key set with its cosets) and peaks at 22.3 GB while proving a step, in a
24 GB container — the proving's scratch, not the read, sets the box. The
cosets' FFTs (a minute of the two) and the transfer key's generation
remain the levers: writing the cosets would be ten gigabytes a key set.

**Reorganisations** (`chain.rs`, `sb replay-prove --confirm`, 17
November) [built]. The live follower of `RUNS.md` stopped on 14 November
after 132 steps: signet reorganised at the tip it had just proven, and
the runner treated any rollback below the proven chain as fatal — right
in that a step of a block no longer on the chain cannot be continued,
wrong in that nothing was lost. Two things fix it. A **confirmation
depth**: a block is proven only when `confirm` blocks stand above it
(three by default), so a step is never cut at the very tip and a short
reorganisation touches nothing proven; the settle wait then waits for
confirmed blocks. And a **rewind**: a reorganisation deeper than that is
reported as its own error with the last height still on the chain (at
the runner's first look after it, a ready block or none: before it says
nothing is ready it checks that the last replayed block is still on the
chain — until 19 November it looked only when syncing a ready block, so
a proven block replaced at the same height went unseen until the block
after it was confirmed; the chain test's reorganisation, written on
17 November, found it the first time it ran, and passed on the server
the same day once fixed: the reorganisation reported, the rewind to
step 2 from its proof on disk, the new block proven in 419 s, the
orphaned step still verifying on its own; 53 min for the whole test at
k = 18, 22.8 GB resident); the
CLI takes the last step at or below it from disk, rebuilds the prover's
state from that step alone — its two proofs captured again with the
claims they opened, read out of their public inputs as the decider reads
them (`ChainKeys::state_of_step`) — moves the later steps to a
`steps/orphaned-<time>/` directory, rolls the indexer back, and goes on from there.
Nothing of a step depends on anything but the proofs on disk and the
keys, which is what makes the rewind possible without a saved history of
states. The chain test replaces block 1002 after proving it, sees the
runner report the fork, rewinds to step 2 and proves the replacement.
What the 14 November stop had been [measured, 17 November]: a flicker
of the tip, not a lost block. For a moment Esplora answered height
330796 with another hash; the indexer rolled back in memory and the
runner stopped; the chain kept the block the step had proven — its hash
stands at that height three days later — and the JSON store of that build wrote only
at the end of a sync (it saves every 32 blocks since), so the rollback
never reached the disk. The
restart found the indexer at the proven block and went on with step 133
without a rewind, which is the right outcome for that event, reached by
accident; with the confirmation depth the block would not have been
proven until three stood above it, and the flicker would have passed
unseen. The rewind itself has run on the mock chain only.

**Reviewed** (S7, 10 November 2026, the auditor's firsthand pass at
f78ef66 and 09f5fa9, the document to follow on an audit branch at the
owner's go): `capture`, `step4`, `wire`, `prover`, `verifier_body`,
`chain`, `batch` and `persist` — **no soundness finding**. Confirmed in
particular: fake captures shape circuits only; a padded or mint slot
cannot pass as a transfer and an active slot must equal its one bound
verified statement; the wire is canonical both ways; the key
commitments as inputs are bound into the MSM where the native verifier
absorbs them, and the `base` gate relaxes the final identity alone; the
decider ties `base = 1` to step 1 only, so no dummy predecessor passes
later; the continuity `s_prev = s_next` holds in circuit and in the
decider. Two notes fixed (09f5fa9): the split transcript asserts it
opens with the key's representative; the split step's test refuses a
tampered field-side evaluation. Trust points stated, not findings: the
vendored `halo2_proofs` patch is a separate, larger audit surface the
recursion rests on; a step binds no block hash (the replay layer does);
a mint carries no proof (F-3-1). Recommendation taken: the recursion's
mock tests that fit a hosted runner run weekly in CI (`recursion` job,
9ff5dcb); the k = 18 tests stay server runs with their figures here.

### 3.9 Empty blocks: a step over a block range [built, in the live follower]

The drill of 11 November (`RUNS.md`) proved ten blocks, seven of them
without a shielded event, each as a full step of five minutes: the
relation (`REPLAY-PROOF.md` §4.2) appends one leaf to the root tree per
block — position `height − activation + 1` is how a transfer's anchor
is found — so a block with nothing in it still costs a step. On a live
test network most blocks are such blocks; the chain's prover would
spend most of its time proving that nothing happened.

**The change.** A step covers a *range* of blocks: up to `E` blocks
without events, then one block with its statements (or without any,
when the range ends at the tip or at `E`). The relation gains, before
the slots, `E` conditional root appends: for each one in use, the
position equals the running `height − activation + 1`, the path from
the empty leaf opens to the running `h_root`, the new `h_root` is the
path's root with the *current* note root as the leaf (the state did
not change), and the running height advances by one; the statements
are then anchored against the advanced height, and the block's own
append closes the step as before. Nothing else moves: `s_prev` and
`s_next` still hash the opening before and after, `D` the statements,
`g` the genesis; an empty slot of the prefix does nothing, and a used
one is pinned by its position, so the prover cannot skip or reorder
blocks — the same argument that pins the single append today. The
indexer keeps its witness per block; the runner merges the witnesses
of up to `E` empty blocks into the next block's and proves them as one
step, which it emits when a block with events arrives, when `E` empty
blocks have gathered, or when the tip is reached (so a follower at the
tip still answers every block, and a prover catching up packs `E + 1`
blocks a step). On the wire a step records its first and last block.

**Cost and the choice of `E`.** One conditional append is two Merkle
roots of depth 32 (the position empty before, the note root after) and
a few selections: **5 184 rows** each [measured: the relation of two
slots is 75 478 rows alone and 96 214 with room for four empty blocks,
k = 17 for the relation by itself]. The step's `T_p` is at k = 18 with
headroom not yet measured (it did not fit k = 17); `E = 8` to start
(+41 k rows; a day of a quiet signet, 144 blocks, becomes 16 steps
instead of 144), raised when the measured headroom allows. Built
(`sba-core` `BatchWitness::empty_appends`, the circuit's prefix,
`prove_next_step`, `ProvenStep` version 2 with the step's first block;
10–11 November): natively and in the circuit a step closes two empty
blocks before its own, a swapped or dropped append is refused, and so
is a prefix after statements were applied in the block in progress.
[measured, the server, 11 November, the chain test with `E = 8` and
three slots]: keys 951 s; **`T_p` 223 359 rows at k = 18** (of 262 144:
room for about seven more appends, so `E ≤ 12` fits the CLI's four
slots); steps 304.7, 284.1, 281.2 s, 69 784 bytes each (four more than
before: the step's first block; with the key tail of 24 November,
225 836 rows and 70 040 bytes, `RUNS.md`); the rogue base step refused; the
decider 2.19 s, the latest step alone 2.27 s. What it does not change:
the anchor rule, the digests, the decider, the keys' structure beyond
the relation's new rows.

**Review.** A relation change: the auditor's S7 covered the relation
as it was; this section and its implementation go to the next batch.

## 4. What this study decides

* **Now, no profile change (done):** batch verification in the indexer
  (§2), a code change in `sba-indexer` with a test that a bad proof in a
  block is found. It cuts A's verification cost per transfer by 5 × at
  block size 64 and is independent of everything else here.
* **Before any accumulable deployment:** the algebraic transcript
  (§3.2 piece 2), as `a-0.x`, with the vectors regenerated; the rest
  of the circuit untouched. Done: a-0.3, 4 November 2026.
* **The measurement that decides the rest: made.** The succinct-verifier
  gadget (§3.3) verifies the group part of one transfer proof at k = 15,
  2^15 rows, a quarter of the estimate; a batch of 16 transfer proofs
  is ≈ 2^19 rows of verification, which the laptop proves (the k = 14
  transfer takes 2 s; k = 19 of the order of a minute). So the
  recursive `T` is a slice of ordinary size, on the paper's scale per
  slot, and the design stays the full one: every transfer proof
  verified in-circuit, no trust in the indexer for them.
* **Built, 10–17 November:** the recursion is a crate of the family since 10 November
  (`sba-replay`: the circuits, the steps, the relation, the wire format
  and the decider, on the vendored `halo2_proofs` and the Vesta chip
  port, both workspace members now); the loop is closed, the relation
  is inside the step bound to real statements, steps take several
  transfer proofs, and the split transcript is built on both sides
  with its trade-off measured (§3.6). Then: the prover over the indexer's
  blocks with its state between runs and its keys on disk, the second
  step and every step after it under the a-0.3 transcript, the client of
  constant size, the confirmation depth and the rewind after a
  reorganisation, steps over block ranges (§3.8, §3.9), and the chain
  following public signet live since 11 November (`RUNS.md`).
* **Decided, 11 November, and done, 17 November:** the split
  transcript is not adopted — a-0.3 stays the family's transcript and
  §3.6 stays a measured option (the owner's decision: the prover's cost
  against the client's gain); the deployment's transfers were carried in
  steps and the newest step decided from the genesis by a client holding
  the keys alone (`RUNS.md`, 17 November). What remains of the study is
  the S7 review document on its audit branch.
* **Not now:** Nova or any folding library, for the reason in §3.2
  (porting `T` before the gadget was measured was the other item here;
  both happened, in that order, §3.3 then §3.7).

## 5. Sources

* `REPLAY-PROOF.md` §2–§4, §6; `REMAINING.md` §2.3; `VARIANT-A.md`
  §2, §4.2, §7; `PROFILE-A.md` §1, §8.
* `experiments/halo2-accumulate` (this document's §2), 3 November 2026.
* Bowe, Grigg, Hopwood, *Halo: Recursive Proof Composition without a
  Trusted Setup*, ePrint 2019/1021. The Halo 2 book, chapters
  "Recursion" and "Transcript". `halo2_proofs` 0.3.5,
  `poly::commitment::{Guard, Accumulator, MSM}` and
  `tests/plonk_api.rs` (the accumulation strategy).
* zcash/halo2 DAG page and issue tracker (recursion never completed),
  read 3 November 2026.
* notnotraju, *Verification of batch IPA proofs in halo2-lib*, HackMD.
* Kothapalli, Setty, Tzialla, *Nova*, ePrint 2021/370; microsoft/Nova
  README (`nova-snark` 0.76, Pasta, zero knowledge, compression);
  Kothapalli, Setty, *CycleFold*, ePrint 2023/1192.
* snarkify/sirius (archived 24 March 2025); privacy-ethereum/sonobe
  (alpha); `sonobe` 0.1.0-alpha.1 on crates.io.
* Balbás, Nitulescu, Plançon, *Accordion: Efficient Batch Proving via
  Algebraic Folding*, ePrint 2026/2160.

## 6. Changelog

* **v0.15** (3 December 2026) — the slot's public value (17 elements;
  §3.4, §3.7, §3.8): a transfer slot's `v_pub` is the fifteenth pair of
  the link, bound to the proof's `v_burn`; a mint's is its value; the
  digest chain pads its last chunk (17 n is not a multiple of 8). The
  burn's statement and gate: `PROFILE-A.md` v0.5. The transfer statement's
  18 values make `T_q`'s instance 222 (289 with the keys and the base
  bit; §3.3); the measured counts in the text stay those of a-0.3. A new
  key set.
* **v0.14** (24 November 2026) — the chain's circuits carry the keys:
  each hashes the key points it verifies the other's proof under and
  ends its instance with the hash and the other circuit's, copied,
  constrained equal from step to step from the dummy step 0 on
  (`key_tail`, §3.8; the decider checks the hashes beside the key
  points); the relation's active bit is the bit the slot binding uses
  (`bind_slots` takes it from `synthesize_core`, which shows the inverse
  both ways). A new key set: the real-key chain test passed on the
  server under it the same evening (`T_p` 225 836 rows at k = 18, 2 477
  more; a step 70 040 bytes, 256 more; steps 315–368 s; 1 h 1 min,
  22.85 GB at the peak) and the live chain was restarted from the
  genesis under it at 18:52 UTC (`RUNS.md`). Tests: the chain's `T_q` over a dummy carrying
  another hash of `T_p`'s key refused and the honest dummy accepted
  (mock prover); a base step over a dummy step 0 carrying another hash
  of `T_q`'s key refused by both deciders (the real-key chain test); a
  transfer slot bound to no proof refused (mock prover). The auditor
  read the commit firsthand the same evening and passed both
  mechanisms (the hash is over the very cells the multi-scalar
  multiplication uses; the one active bit gates the state writes and
  the proof binding alike), noting that the decider's check of the
  exposed key points against the deployment's is what its security
  rests on, the hashes serving the chaining. The tail across a real
  key change tested on the server on 25 November
  (`a_step_under_another_key_set`): a second key set of the same
  structure, a chain under it, a mixed step with two valid proofs, a
  step under the first set over it — the first two refused by the
  exposed key, the last at `T_q` by the tail; 1 h 16 min, 22.78 GB
  (`RUNS.md`).
* **v0.13** (24 November 2026) — the decider reads its own part of the
  key set (`ChainKeys::read_for_decider`: parameters, verifying keys,
  transfer key, shapes over fake captures; no proving key, padding or
  step 0, which move into `ProverKeys`), `replay-decide` uses it; the
  light client of §3.5/§3.8 re-measured with it on the laptop and on the
  server beside the live follower — 35 MB of keys, the read in 18–30 s,
  the step in one to three seconds, a quarter of a gigabyte resident —
  against the 185 s / 11.5 GB of 17 November, which were the prover's
  read. The chain test checks the two reads agree; its server runs of
  24 November passed, the morning's with the nine negatives of §3.4, the
  afternoon's with the two reads' assertions beside them.
* **v0.12** (21 November 2026) — the wire's shape checked against the
  keys before any position is read (`check_shape`), and a count on the
  wire bounded by the bytes left before it sizes an allocation, in the
  step reader and the prover's state reader; both from the fuzzing pass
  of that day (`fuzz/README.md`), §3.4, which also names the three
  guards the decider's panic-freedom rests on (reader totality, the
  shape check, the verifier's own totality) and what evidences each.
  No figure changed.
* **v0.11** (19 November 2026) — the decider checks the wire's heights
  against the opening's (F-A2-1 of the auditor's 19 November pass, a
  binding-hygiene finding, no soundness impact), §3.4; the §3.9 prefix
  refused in the circuit for a swapped and a misplaced prefix as well as
  a dropped one (the review's coverage residual). The runner reports a
  reorganisation of the replayed blocks at its first look, not at the
  next ready block (the chain test's reorganisation run for the first
  time, §3.8).
* **v0.10** (18 November 2026) — the split transcript's adoption
  recorded as decided: not adopted as a-0.4 (the owner, 11 November),
  §3.6 and §4; §4's remaining items closed by the 17 November runs
  (`RUNS.md`); editorial, no figure changed.
* **v0.9** (17 November 2026) — §3.8 carried to the code as it stands:
  keys and parameters on disk (`keys_io`, 11 November; the restart with
  everything on disk measured), the confirmation depth and the rewind
  after a reorganisation (17 November), steps over block ranges (§3.9,
  built); the commands named as `sb` runs them under a family-A profile
  (no `sb a`); §3.2's inventory, §3.4's order of work and §4 marked
  against what exists; the §3.6 and §3.7 headings say built.
* **v0.6** (4 November 2026) — §3.4, the step `T` designed: the two
  circuits of a step, Halo-style accumulation by re-opening (and the
  prover change it needs, done the same day in the vendored crate:
  claims opened inside a later proof, tested over two sizes), the
  cross-circuit binding and its cost, the proven block's wire format,
  the order of work. Then, the same day: the sequential order of the
  two circuits (the binding argument), scalars across the cycle (two
  limbs, canonicity), and one step measured — the `p` group side of a
  real `T_q` proof at k = 17, then `T_p(1)` whole at k = 17 proven and
  decided: one transfer proof verified recursively end to end.
* **v0.8** (10 November 2026) — the recursion a crate (`sba-replay`,
  §3.8): prover and decider API, fragments of up to n proofs with
  padding, the key cycle found and resolved Halo-style (key commitments
  as public inputs, a dummy previous proof with a `base` flag), one key
  set for the whole chain bootstrapped from fake captures and run over
  three blocks on the server with the figures above; four facts about
  the verifier mirror learnt from the bootstrap. The same day: the chain
  between runs and in the CLI (`replay-prove`, `replay-decide`); the S7
  review (§3.6, §3.8: no soundness finding, a-0.4 sound); the genesis
  digest carried through the chain — the client of constant size of
  §3.5 built and measured (one step, two seconds).
* **v0.7** (5 November 2026) — the second step composed and run on the
  server, the loop closed (§3.4); opened claims through the field side;
  the batch relation designed (§3.7), ported natively into `sba-core`
  and the indexer, and built as a circuit, two slots at k = 17; the
  split transcript as the lever for the crossing values (§3.6).
* **v0.5** (4 November 2026) — the field side measured on the real
  proof (§3.3: k = 13, 0.6 s); the verification of one transfer proof
  complete in two circuits; the batch step `T` set as the next design.
* **v0.4** (4 November 2026) — the verifier gadget measured on a real
  proof (§3.3: k = 15, 4.5 s with the instance commitment recomputed
  in-circuit), §4's deciding measurement made and the next steps set.
* **v0.3** (4 November 2026) — §2 re-measured under the a-0.3
  transcript; §3.3, the verifier split by field with the message
  inventory of this circuit and the row estimate; §4's third decision
  made concrete; the Vesta chip port and the transcript gadget done and
  measured (§3.3).
* **v0.2** (4 November 2026) — §3.2 piece 2 and §4's second decision
  done (the Poseidon transcript, a-0.3).
* **v0.1** (3 November 2026) — the three questions under A, the
  measured verification modes, the recursion shape and inventory, the
  light-client arithmetic, the decisions.
