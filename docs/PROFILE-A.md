# Variant A implementation profile: Halo 2 over Pasta (draft v0.5)

Status: **draft, not frozen**; the normative profile of variant A
(`VARIANT-A.md`), the paper's transfer protocol with a transparent proof
system. This document is a **delta to `PROFILE.md` v0.3**: every section
below names the section of `PROFILE.md` it replaces or amends, and
everything not mentioned is inherited unchanged. Paper section numbers
are the paper's. Variant A is a separate **family** (`VARIANT-A.md` §6):
its envelopes are invalid under the paper profile and vice versa, and no
interoperability is claimed.

What is in scope of v0.1: the transfer relation and its envelope, keys,
addresses, notes, the tree, replay acceptance, the deployment profile.
Out of scope until their own slices: the swap extension (`SWAP.md`) and
the fee vault's signature scheme (`FEE-VAULT.md`, unchanged in principle:
it signs `h_body` with BIP 340 and never touches the proof system). The
replay proofs have their variant-A form in `REPLAY-PROOF-A.md` and the
crate `sba-replay`, built and running but not yet specified here (§15).

---

## 1. Algebraic setting (replaces `PROFILE.md` §1)

| Object | Choice |
|---|---|
| Proof system | Halo 2: PLONKish arithmetization, inner-product-argument polynomial commitment, no trusted setup (`halo2_proofs` 0.3 semantics) |
| Circuit field | `Fp` = base field of Pallas = scalar field of Vesta, `p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001` (255 bits; `2^254 < p < 2^255`) |
| Commitment curve | Vesta (`Fq`-points over `Fp`... see below): polynomial commitments are to points of Vesta, whose scalar field is `Fp` |
| Embedded curve | Pallas: short Weierstrass `y² = x³ + 5` over `Fp`, prime order `q = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001`, cofactor 1 |
| Scalars of Pallas | `Fq` elements; the protocol uses only scalars that are hash outputs in `Fp`, interpreted as integers (§3) |
| Public parameters | `Params::new(k)` of `halo2_proofs`: `2^k` generators of Vesta derived deterministically by hashing to the curve; nothing secret, nothing to trust, no ceremony |
| Circuit size | `k = 14` (`2^14` rows) for the transfer circuit of §8 |
| Proof encoding | the byte string of the proof of one instance of the transfer circuit under the transcript of §1.1: **4 416 bytes**, fixed by the circuit and `k` (the same point and scalar encodings as `halo2_proofs`' Blake2b transcript writes; only the challenge derivation differs) |

(Vesta's own base field is `Fq`; the only role of Vesta here is to carry the
commitments of the proof system, and nothing of the protocol is written in
`Fq`.)

### 1.1 Proof transcript

The Fiat–Shamir transcript of a proof is a duplex Poseidon sponge over
`Fq` (Vesta's base field, where the commitments' coordinates live), so
that a verifier written as a circuit over `Fq` recomputes every
challenge natively (`REPLAY-PROOF-A.md` §3.2): the `P128Pow5T3`
instance for `Fq` (width 3, rate 2, `x^5`, 8 full and 56 partial
rounds, constants pinned and re-derived like §2.1's), state
`[s_0, s_1, s_2]` with `s_2 = LE_int("sb-a/v1/transcript")` at the
start and `s_0 = s_1 = 0`.

* **absorb(v)**: if both rate slots hold a pending value, add them into
  `s_0, s_1` and permute; then store `v` in the first free slot.
* **squeeze**: add the pending values into `s_0, s_1` (none if there are
  none), permute, clear the slots, output `s_0`; the challenge is the
  low 128 bits of `s_0`, used as the same integer in `Fp` (the scalar
  field of the commitments). Two squeezes in a row permute twice.
* A Vesta point is absorbed as `x` then `y`; an `Fp` element (an
  evaluation, or the verifying key's transcript representative that
  `halo2_proofs` absorbs first) as the same integer in `Fq` (`p < q`).
  The identity cannot be absorbed; a proof containing it is invalid.

128-bit challenges are the size Halo's recursion uses [cited: ePrint
2019/1021 §5]; every challenge of the argument (`theta`, `beta`,
`gamma`, `y`, `x`, `v`, `u`, the `k` inner-product challenges) is drawn
this way. The verifying-key identifier of §8.4 is not a proof transcript
and keeps its Blake2b definition. Before v0.3 the transcript was
`halo2_proofs`' Blake2b one; proofs made under it do not verify under
this profile.

Field elements on the wire: **32-byte little-endian canonical** (`value < p`,
else reject).

Pallas points on the wire: **32-byte compressed**: `x` as 32-byte LE with bit
255 set to the least significant bit of `y` (the `pasta_curves` convention).
Decoding rejects `x ≥ p`, `x³ + 5` non-square, and the identity (all-zero
encoding). There is no subgroup check: the curve has prime order.

## 2. Hash functions (replaces `PROFILE.md` §2.1; §2.2 amended)

### 2.1 Poseidon

| Parameter | Value |
|---|---|
| Field | `Fp` |
| Width `t` | 3 (rate 2, capacity 1) |
| S-box | `x^5` |
| Full rounds `R_F` | 8 |
| Partial rounds `R_P` | 56 |
| Round constants, MDS | the `P128Pow5T3` instance of `halo2_gadgets` for the Pallas base field (generated by the Poseidon reference generator for `n = 255, t = 3, R_F = 8, R_P = 56`); pinned by the implementation as the gadget's instance, copied as hex into `sba-primitives/src/poseidon_params.rs` (a test keeps the copy equal to the gadget crate's) and re-derived in CI by `scripts/poseidon_params_check_a.py`, an independent port of the reference Grain generator, as `poseidon_params_check.py` does for the paper profile |

Hash mode `PH_A(tag, x_1, …, x_n)`: the **constant-length sponge** of
`halo2_gadgets` (`ConstantLength<L>` with `L = n + 1`) over the message
`[tag, x_1, …, x_n]`:

```
L        = n + 1
state    = [0, 0, L · 2^64]                 # capacity element encodes L (halo2 domain)
absorb the message two elements per permutation, padding with 0 to a multiple of 2
output   = state[0] after the last permutation
```

This differs from the paper profile's mode (capacity initialised to
`n + 1` in `state[0]`): the variant uses the halo2 domain so that the
in-circuit hash is the gadget's hash unchanged. Tags are first elements,
as before. Every `PH` of `PROFILE.md` §3–§6 is `PH_A` here.

Tags (replaces the table of `PROFILE.md` §2.1): `tag = LE_int(ASCII)` as
`Fp` (labels ≤ 31 bytes), with the labels `sb-a/v1/node`, `sb-a/v1/leaf`,
`sb-a/v1/nf`, `sb-a/v1/rho`, `sb-a/v1/eph`, `sb-a/v1/sknf`, `sb-a/v1/vkin`,
`sb-a/v1/view`, `sb-a/v1/div`, `sb-a/v1/kdf`, `sb-a/v1/stream`,
`sb-a/v1/mac`, `sb-a/v1/aux`, `sb-a/v1/nflock` (the last two reserved for
the swap extension), `sb-a/v1/feeauth` (reserved for the fee vault's
slice; the HKDF info of the same name derives the authorization secret),
`sb-a/v1/imt`, `sb-a/v1/state`, `sb-a/v1/batch` (the accumulated replay
proof's nullifier tree, state opening and batch digest,
`REPLAY-PROOF-A.md` §3.7). Distinct from the paper profile's `sb/v1/…`
labels by construction.

### 2.2 Byte-oriented hashes

`H_body = SHA-256(const_salt ‖ body_bytes)`, then **clear bits 254 and
255** of the LE value, interpreted as `Fp` (`< 2^254 < p`; 254-bit
collision resistance). Everything else of `PROFILE.md` §2.2 unchanged.

## 3. Keys and addresses (amends `PROFILE.md` §3)

| Key | Derivation |
|---|---|
| `sk_master`, `vk_out` | unchanged (HKDF-SHA256, infos `sb-a/v1/master`, `sb-a/v1/out`) |
| `sk_spend` | `LE_int(HKDF-SHA256(ikm = sk_master, salt = "", info = "sb-a/v1/spend", L = 64)) mod p`, an `Fp` element; this is the circuit witness |
| `sk_nf` | `PH_A(T_SKNF, sk_spend)` ∈ `Fp` (in circuit) |
| `vk_in` | `PH_A(T_VKIN, sk_spend)` ∈ `Fp` (in circuit) |
| `sk_view` | `PH_A(T_VIEW, vk_in)` ∈ `Fp`, **used as a Pallas scalar** (in circuit) |

**Field elements as scalars.** A hash output `s ∈ Fp` is used as the
scalar `LE_int(s) ∈ Fq`; since `p < q` no reduction occurs and the map is
injective. `s = 0` is invalid (the point would be the identity); the
probability is `1/p`. In circuit the gadget's base-field-element scalar
multiplication is used (`halo2_gadgets` `ScalarVar::from_base`), as
Orchard does for `[ivk] g_d`. The paper profile's `Scalar250` truncation
disappears.

Diversified address for diversifier `d` (11 bytes): `G_d = DiversifyHash(d)`
(§4.2), `pk_d = [sk_view] G_d`, `addr = (d, pk_d)`; no cofactor step.
Diversifier selection unchanged with info `sb-a/v1/diversifier`.

Address text encoding: bech32m, payload `d (11) ‖ pk_d (32)`. HRP: `sba`
mainnet, `tsba` signet/testnet, `rsba` regtest. Viewing keys: `sbavk1…`,
`sbaovk1…`.

## 4. Group operations (replaces `PROFILE.md` §4)

### 4.1 Point validation

On-curve and not the identity (§1). No subgroup check, no cofactor
clearing anywhere: every `[8]·` of the paper profile is removed.

### 4.2 DiversifyHash

```
DiversifyHash(d):
    x  = PH_A(T_DIV, LE_int(d))                     # d as an 88-bit field element
    u  = x^3 + 5
    if u is not a square in Fp: return INVALID
    y  = sqrt(u) with y even (LSB = 0)              # canonical sign
    return (x, y)                                   # prime order: no cofactor
```

In circuit the prover witnesses `y`, the point is witnessed as a
non-identity curve point (the gadget checks the curve equation), `x` is
constrained equal to the hash output, and `y` is constrained even by
`y = 2h` with `h ≤ (p − 1)/2`, so that `2h` never wraps modulo `p`:
`h = h_hi · 2^253 + h_lo` with `h_hi` boolean and `h_lo < 2^253`, and
`z = h_hi · (h_lo + K) < 2^125` with `K = 2^125 − c`, `c = (p + 1)/2 −
2^253`, so that `h_hi = 1` forces `h_lo < c`. (A bound `h < 2^254`
alone, as in v0.1, admits `h' = p − h` and therefore the odd root for
all but a `2^-129` fraction of diversifiers; review finding of 3
November 2026, no effect on ownership or value, since both roots carry
the same discrete logarithms up to sign and the wallet uses the even
one.) About half of all
diversifiers are invalid, as before.

## 5. Notes (amends `PROFILE.md` §5)

§5.1 unchanged with `Fp` in place of `Fr`; `rho = PH_A(T_RHO, rseed)`,
`sk_eph = PH_A(T_EPH, rseed)` used as a Pallas scalar (§3),
`pk_eph = [sk_eph] G_d`. §5.2 (recipient channel), §5.3 (leaf), §5.4
(nullifier) unchanged with `PH_A`, Pallas points and `Fp` elements; the
leaf's `h_aux = 0` as before.

## 6. Note tree (replaces `PROFILE.md` §6)

Append-only Merkle tree, depth **32**, nodes `PH_A(T_NODE, left, right)`,
empty leaf `0`, empty subtree roots `E_0 = 0`, `E_{i+1} = PH_A(T_NODE,
E_i, E_i)`. Positions and per-block roots as before.

## 7. Transfer envelope (amends `PROFILE.md` §7)

Arity fixed at **N = 2, M = 2** with dummy padding. Body bytes exactly as
`PROFILE.md` §7.1 with these substitutions:

| # | Field | Bytes | Change |
|---|---|---|---|
| 0 | `magic` | 3 | `"btc"` (unchanged) |
| 1 | `version` | 1 | **`0x02`** (family A) |
| 7 | `nf[0..2]` | 2 × 32 | `Fp` LE canonical |
| 8 | `pk_eph[0..2]` | 2 × 32 | compressed Pallas (§1) |
| 9 | `ct_note[0..2]` | 2 × 96 | three `Fp` each |
| 10 | `ct_out` | 176 | unchanged (ChaCha20-Poly1305, §7.3) with the HKDF infos `sb-a/v1/ctout/key`, `sb-a/v1/ctout/nonce` |
| — | **body total** | **508** | unchanged |
| 11 | `proof` | **4 416** | Halo 2 proof, §1 |
| — | **envelope total** | **4 924** | |

`h_body = H_body(const_salt ‖ body_bytes)` (§2.2), proof bytes excluded as
before. The parser rejects a proof field of any other length. The paper
profile's indexer rejects version `0x02` as an unknown version
(`PROFILE.md` §11 step 1) and this profile's indexer rejects `0x01`. A
burn (kind `0x04`, `BOUNDARY.md` "Redeem") appends to this body the 43
bytes of `PROFILE.md` §7.1 — `v_burn`, the script length, the script,
the padding — for a 551-byte body and a 4 967-byte envelope, `h_body`
over the whole body.

## 8. Transfer statement and circuit (replaces `PROFILE.md` §8)

### 8.1 Public inputs

The 18 `Fp` elements in the order of `PROFILE.md` §8.1 (`const_salt`,
`r_anchor`, `N`, `M`, `nf_0`, `nf_1`, `pk_eph_0.x`, `pk_eph_0.y`,
`pk_eph_1.x`, `pk_eph_1.y`, `c_0^0`, `c_1^0`, `tag^0`, `c_0^1`, `c_1^1`,
`tag^1`, `h_body`, `v_burn`), as one instance column; `v_burn` as there,
zero for a transfer, the body's value for a burn, derived by replay.

### 8.2 Witness

As `PROFILE.md` §8.2 with `Fp` elements and Pallas points; additionally
the even `y` of each `G_d` and, for every input, `pk_d` as a witnessed
point constrained equal to `[sk_view] G_d` (the gadget's scalar
multiplication yields a possibly-identity point; equality with a
witnessed non-identity point gives the non-identity check).

### 8.3 Constraints (Appendix B blocks)

Blocks 1–8 of `PROFILE.md` §8.3 with these readings:

1. Derivations as there, `PH_A` throughout; `pk_d = [sk_view] G_d`,
   `pk_eph = [sk_eph] G_d`, `ss = [sk_eph] pk_d` by variable-base
   multiplication with base-field scalars.
2. The Merkle root equals `r_anchor` unless `v = 0`: `(root − r_anchor) · v = 0`.
3–5. As there.
6. `v` and `v_burn` are 64-bit range-checked (six 10-bit lookups and a 4-bit check), `d`
   88-bit (eight lookups and an 8-bit check), `pos` is decomposed into 32
   constrained bits that also drive the Merkle path's swaps; the parity
   rule of §4.2 costs, per `G_d`, 25 lookups and a 3-bit check on `h_lo`
   and 12 lookups and a 5-bit check on `z`.
7. `v_in_0 + v_in_1 = v_out_0 + v_out_1 + v_burn` (one gate; `v_burn`
   copied from its instance cell).
8. `h_body`, `N`, `M` are instance cells; `N` and `M` are constrained to
   the constants 2 and 2; `h_body` and `r_anchor` need no extra
   constraint in PLONKish (instance cells are bound by the permutation
   argument).

Arithmetization note: the circuit's gates, column layout (ten advice
columns, one instance column, eight fixed columns of which six carry
Poseidon round constants, one coefficient column, one 10-bit lookup
table) and chips (`halo2_gadgets` Poseidon `Pow5`, ECC, lookup range
check; own gates for the linear combinations, the bit decomposition,
the conditional swap, the dummy rule, the parity rule and the sum) are
those of `sba-circuit` (`variants/a-halo2/crates/sba-circuit`), ported
from `experiments/halo2-transfer`, which remains the record of the S1
measurement.

Measured (`VARIANT-A.md` §4.2): `k = 14`, proof 4 416 bytes, proving
2.0 s, verification 24.5 ms (20 threads).

### 8.4 Verifying key

No key material is generated or distributed. The verifying key is a
deterministic function of the circuit and `k`; an implementation
derives it (`keygen_vk` over `Params::new(14)`) and a deployment profile
pins its identifier `vk_id`: the 32-byte LE encoding of the scalar
squeezed from a Blake2b transcript into which the verifying key was
hashed (`VerifyingKey::hash_into`, then one challenge). Two
implementations that derive different `vk_id` disagree on the circuit
and must not share a deployment. The identifier for `k = 14` is pinned in
`TEST_VECTORS-A.md` and checked by `sba-circuit`'s vector test.

## 9. Deployment profile (replaces `PROFILE.md` §9)

```json
{
  "profile": "a-0.5",
  "family": "a-halo2",
  "name": "signet-a-1",
  "network": "signet",
  "activation_height": 0,
  "const_salt": "…32 bytes…",
  "transfer_k": 14,
  "transfer_vk_id": "…32 bytes…",
  "window_w": 100,
  "k_min": 1,
  "anchor_depth": 3,
  "carrier": "witness",
  "boundary": { "vault_script_hex": "…", "operator_address": "tsba1…" },
  "replay_pin": "…32 bytes, optional…"
}
```

No `setup` and no `vk_sha256` fields exist in this family.
`const_salt = SHA-256("sb-a/v1/const_salt/" ‖ name)`, and a file whose
salt is not the salt of its name is refused (since 19 December 2026).
`replay_pin` pins the key set of the accumulated replay proof
(`REPLAY-PROOF-A.md`): a hash over the key set's identifier and both
sets of commitment parameters. A client that decides steps reads its
verifying keys and parameters from files; with the pin it refuses files
that are not the deployment's, and without one it refuses to decide
unless told to take the files on their word (`--unpinned-keys`). The
pin is a client's check, not a rule of replay: it is not part of a
replayed state's identifier. The file's own identifier, printed by
every command and checked by `--expect-deployment`, is as in
`PROFILE.md` §9 and covers the pin. Anchor
window, `K_min`, `anchor_depth`, boundary and extension fields as in the
paper profile and its later documents.

## 10. Publication carrier (amends `PROFILE.md` §10 and `WITNESS-CARRIER.md`)

Both carriers are defined for the family with the envelope of §7:

* **Witness carrier (default).** As `WITNESS-CARRIER.md`: the envelope in
  a tapscript revealed by a script-path spend of a NUMS-keyed P2TR
  output. 4 924 bytes of envelope in 520-byte pushes; the pair weighs
  153 + 1 356 = 1 509 vB with a single-input commit [measured on public
  signet, `RUNS.md` 1 November 2026; 1 503 computed in `VARIANT-A.md`
  §4.3].
* **OP_RETURN carrier.** As `PROFILE.md` §10 with a 4 924-byte push
  (`OP_PUSHDATA2`), ≈ 5 049 vB; permitted, not recommended.

A deployment names one carrier; the candidate rule, the exactly-one
rule and the rejection logging are those of the chosen carrier's
document.

## 11. Replay acceptance order (amends `PROFILE.md` §11)

Steps 1–5 and 7 unchanged (a burn as in `PROFILE.md` §11). Step 6:
**verify the Halo 2 proof** for the 18 instance values of §8.1 against
the deployment's verifying key (§8.4), else reject. An indexer may verify several proofs in one batch
(accumulation) provided the result is identical to verifying each
alone; acceptance is defined per envelope.

## 12. Departures from the paper's recommended defaults

The table of `PROFILE.md` §12 applies, plus:

| Paper | This profile | Why |
|---|---|---|
| Groth16 over BLS12-381 (§A.1), trusted setup (§8.4) | Halo 2 over Pasta, no setup | the point of the variant (`VARIANT-A.md` §2) |
| Jubjub (cofactor 8) with `[8]·` clearings and `x`-parity | Pallas (prime order), `y`-parity | the curve |
| `Scalar250` truncation of hash outputs used as scalars | the full `Fp` element as an `Fq` integer | `p < q`; in circuit the gadget decomposes 255 bits natively |
| Poseidon `R_P = 57`, paper-profile capacity mode | `R_P = 56`, halo2 constant-length domain | the gadget's instance, unchanged, so that the native and in-circuit hashes are the same code |
| Proof 192 bytes | 4 416 bytes | measured |
| 3-bit clearing of `h_body` | 2-bit clearing | `p > 2^254` |

## 13. Versioning (amends `PROFILE.md` §13)

The family's profile version is `a-MAJOR.MINOR` (this document's title,
`a-0.5`); its wire version byte is `0x02`. The rules of `PROFILE.md` §13
apply within the family: while the profile is a draft, every
incompatible change bumps MINOR and old envelopes are rejected; from
`a-1.0` on, changes bump the wire version byte. Family bytes are
assigned once: `0x01` the paper profile, `0x02` this family; later
families take the next values (`VARIANT-A.md` §6.2).

### Changelog

* **v0.5** (3 December 2026) — the burn (kind `0x04`, `BOUNDARY.md`
  "Redeem") as in `PROFILE.md` v0.3: `v_burn` the 18th instance value,
  the sum gate `v_in = v_out + v_burn`, `v_burn` range-checked (§7, §8.1,
  §8.3, §11). A new `vk_id`: envelopes proven under a-0.3 are not valid
  under a-0.5. The label a-0.4 stays with the split transcript that was
  not adopted (`REPLAY-PROOF-A.md` §3.6) and names no profile.
* **v0.3, amended** (18 November 2026; editorial) — the scope notes
  record that the split transcript (a-0.4) is not adopted.
* **v0.3, amended** (17 November 2026; editorial, no vector or rule
  changed) — the example deployment names a-0.3; the scope notes point
  at the replay proof as built.
* **v0.3** (4 November 2026) — the proof transcript is a duplex Poseidon
  sponge over `Fq` with 128-bit challenges (§1.1), the prerequisite of an
  in-circuit verifier; proof bytes keep their length, `vk_id` is
  unchanged, proofs of a-0.2 are rejected.
* **v0.2** (3 November 2026) — the parity rule of DiversifyHash bounds
  `h ≤ (p − 1)/2` (§4.2, §8.3); the verifying key and `vk_id` change,
  `TEST_VECTORS-A.md` regenerated, envelopes of a-0.1 are rejected.
* **v0.1, amended** (1 November 2026, after S4 and S5; no vector
  changed) — the circuit crate referenced (§8.3), the `feeauth` tag and
  the `ct_out` infos written out (§2.1, §7), the deployment example
  corrected (§9), the carrier measured (§10), the verifying-key
  identifier pinned in `TEST_VECTORS-A.md` (§8.4).
* **v0.1, amended** (3 November 2026) — the Poseidon constants
  re-derived independently of the gadget crate (§2.1,
  `scripts/poseidon_params_check_a.py`, in CI).
* **v0.1** (30 October 2026) — initial draft, after S1 (`VARIANT-A.md`
  §4.2): the algebraic setting, the hash mode, scalars from field
  elements, DiversifyHash on Pallas, the envelope with a 4 416-byte
  proof, the circuit as built in `experiments/halo2-transfer`, the
  verifying-key identifier, the deployment profile with `family`.

## 14. Security analysis: what the variant changes (new)

The paper's analysis (§17–§20) is inherited where it does not depend on
the proof system or the curve; the parts that do:

* **Knowledge soundness** (§19): Groth16's argument in the generic group
  model is replaced by Halo 2's: discrete logarithm on Pasta and the
  random-oracle model for the Fiat–Shamir transcript. No pairing, no
  q-type assumption, no setup trust.
* **Proof re-randomization** (§14.3): the known Groth16 re-randomization
  map does not exist for a Fiat–Shamir proof whose transcript includes
  the statement; non-malleability of Halo 2 proofs is nonetheless not
  proven, so the caveat is restated as "non-malleability unproven", and
  the defence (replay rejects a repeated nullifier) stands unchanged.
* **Trusted setup** (§8.4 of the paper profile, `CEREMONY.md`): void.
* **Verification cost**: 24.5 ms per proof against 4 ms (§8.3), linear in
  `2^k`; the indexer's replay throughput and the light-client sync of
  `REPLAY-PROOF.md` must be re-measured for the family.
* **Encryption and keys** (§12, §6): unchanged in design; the curve change
  does not alter the privacy argument (ECDH on a prime-order curve with
  a committing symmetric layer).
* **Not post-quantum**: `POST-QUANTUM.md` §1 applies in full.

## 15. Out of scope of this profile

As `PROFILE.md` §14, plus: the swap extension and the fee vault's
accounting are specified for the paper profile only until their
variant-A slices exist (`VARIANT-A.md` §7, "later"). The accumulated
replay proof of `REPLAY-PROOF-A.md` is built (`sba-replay`) and runs over
the deployment's blocks without touching this profile: it consumes
accepted statements and the state digests, changes no acceptance rule.
Its step relation, wire format and genesis digest are specified in that
study (§3.4, §3.5, §3.8) and enter this profile when adopted. The
split transcript of its §3.6 (a-0.4) is not adopted (the owner,
11 November 2026): the a-0.3 transcript stays this family's (a-0.5
changed the statement, not the transcript).
