# The post-quantum thread: a study before any code (draft v2.72)

Status: a study, 30 October 2026, refreshed 3 December 2026 (§1.1,
§1.2, §2.3, §5.4, §6, the changelog), 9 December 2026 (§5.1c) and 11 December 2026
(§5.1d, §5.1e, §5.1f, §6.1). No changes to the product's code; experiments
added under `experiments/`. It answers three
questions the owner asked after §22 was closed, and it fixes what "the
post-quantum part" of this project would mean. Conventions as in
`REMAINING.md`: **[cited]** with the source, **[measured]** on this
stack, **[computed]** with the arithmetic shown, **[estimate]** with
the assumption. Sources in §7.

The three questions:

1. Does this project need variant **A**, a change of proof system to
   something proven in production such as Zcash's Halo 2, and what does
   that solve and not solve?
2. If the proof system changes anyway, should it go straight to a
   post-quantum one (variant **B**), with no change to Bitcoin?
3. Should the project aim at a post-quantum Bitcoin that has Zcash's
   properties from the start (variant **C**)?

## 1. What "post-quantum" means for this stack

A quantum adversary with a cryptographically relevant quantum computer
(CRQC) runs Shor's algorithm against discrete logarithms and Grover's
against hashes. Against this profile (`PROFILE.md`) that means, surface
by surface:

| Surface | In this profile | A CRQC can | Post-quantum today? |
|---|---|---|---|
| Soundness of the transfer, swap and batch proofs | Groth16 over BLS12-381 (pairings, q-type assumptions) | forge proofs: inflation, theft from the pool | no |
| Zero knowledge of those proofs | Groth16, perfect zero knowledge | nothing: a published proof reveals no witness, to any adversary | **yes** |
| Note encryption `ct_note`, `ct_out` (§5.2, §7.3) | ECDH on Jubjub, Poseidon/ChaCha20-Poly1305 symmetric part | recover every shared secret from the published `pk_eph` and decrypt the whole history, retroactively | no |
| Spend authority and addresses (`sk_spend`, `sk_view`, `pk_d`, diversified addresses, §3) | discrete logarithm on Jubjub for `pk_d = [sk_view] G_d`; `sk_view`, `sk_nf` and `vk_in` are Poseidon images of `sk_spend` | derive `sk_view` from `pk_d` and read that address's notes; not `sk_spend`, a Poseidon preimage (§1.2, v0.3) — though with row 1 broken it need not, it forges the proof | no, for reading; spending falls with row 1 |
| Note commitments, nullifiers, `h_body`, the trees | Poseidon over `Fr`, SHA-256 | Grover: 255-bit → ≈ 128-bit preimage work, no structural break | yes (with the usual halving) |
| The Bitcoin boundary: funding keys, HTLC, fee-vault draw key, a future PIPE | secp256k1 ECDSA / BIP 340 | what it can do to any Bitcoin output | no, and not ours to fix |

Two facts follow and drive everything below.

**The proof system is not where privacy dies.** Groth16's zero
knowledge is information-theoretic; the Ethereum post-quantum privacy
analysis states the same for shielded protocols in general: "ZK itself
is quantum-safe; the vulnerability lies in" the encrypted notes and the
elliptic-curve key exchange, and "any privacy-relevant ciphertext
posted today is harvestable by default and will remain exposed for the
lifetime of the ledger" [cited: ethresear.ch, "Post-Quantum Threats to
Ethereum Privacy"]. Zcash's own 2026 roadmap says of its current
protocol that "signatures, proof verification, and note encryption
still depend on pre-quantum primitives" and makes the removal of
in-band secret distribution (Project Tachyon) its answer to
harvest-now-decrypt-later [cited: ZODL roadmap, Consensus, 8 May 2026,
as reported]. For this profile the published `pk_eph` and `ct_note` of
every transfer are exactly such ciphertexts.

**Replacing the proof system buys inflation resistance, not privacy.**
A post-quantum proof system closes the first row. The third and fourth
rows are closed only by post-quantum key agreement in the envelope and
post-quantum ownership in the key hierarchy, and they must be closed
*before* a CRQC exists, because the chain is the archive.

### 1.1 Variant A as built, the replay proof and the backing rule (v0.2)

Since v0.1 the project has a second family, variant A
(`VARIANT-A.md`, `PROFILE-A.md`), an accumulated replay proof that
follows public signet (`REPLAY-PROOF-A.md`, `RUNS.md`), and, since
3 December, a proven burn and a backing rule (`BOUNDARY.md`,
"Supply"). The same surfaces, for those:

| Surface | In variant A | A CRQC can | Post-quantum today? |
|---|---|---|---|
| Soundness of the transfer proof | Halo 2 with the inner-product argument over Pasta (discrete log on Vesta) | forge proofs: inflation, theft from the pool | no |
| Zero knowledge of the transfer proof | Halo 2 with blinding | nothing retroactive | **yes** (as for Groth16, §1) |
| Soundness of the replay proof (`T_q`, `T_p`, the accumulation) | discrete log on both Pasta curves; every step's accumulator is a Pasta commitment | forge one step: a light client accepts any state from the genesis digest | no |
| Note encryption | ECDH on Pallas (`pk_eph = [sk_eph] G_d`), Poseidon-based symmetric part | decrypt the whole history, retroactively | no |
| Spend authority and addresses | discrete log on Pallas for `pk_d = [sk_view] G_d`; `sk_view` a Poseidon image of `sk_spend` | as in §1: `sk_view`, not `sk_spend` (§1.2) | no, for reading; spending falls with the proofs |
| Note leaves, nullifiers, `h_body`, the trees, the replay state's digests | Poseidon over `Fp` (`P128Pow5T3`) | Grover only | yes (with the usual halving) |
| The burn's binding of the payout script and amount | under `h_body` (Poseidon) and the transfer proof's balance `v_in = v_out + v_burn` | forge a burn by forging the proof | only as far as the proof is |
| The backing rule `U ≥ S` | a replayer's rule over Bitcoin outputs (the vault's script, its spends) | nothing to the rule itself; but `S` moves with accepted burns, so a forged burn makes the operator pay it from the vault | the rule yes, its inputs no |

Two consequences beyond §1.

**The note leaves are Poseidon hashes; what they bind is open.** Zcash's ZIP 2005
gives as its reason that "the note commitment algorithms used by the
Sapling and Orchard shielded protocols are not post-quantum binding",
so that even with a post-quantum proof system and a rebuilt tree "it
would still be possible for a quantum … adversary to forge and spend
notes that are not actually in the commitment tree" [cited: ZIP 2005,
Motivation]. Both families of this project compute a note's leaf as a
Poseidon hash, `leaf = PH(T_LEAF, const_salt, h_body, j, pk_eph.x,
pk_eph.y, c_0, c_1, tag, h_aux)` (`PROFILE.md` §5.3, `PROFILE-A.md`
§5.3), not as a Pedersen or Sinsemilla commitment, so the tree itself
binds under Grover only. Whether that makes a note's *value and owner*
post-quantum binding is a further question: the leaf binds the
ciphertext and the ephemeral key, and the value is bound to them by the
key-committing encryption under an ECDH secret (`PROFILE.md` §5.2), so
the answer depends on whether a discrete-log adversary can open the
same `pk_eph` and ciphertext to another key and value. If it cannot,
Zcash's obstacle is absent here and a post-quantum successor could
keep today's leaves; a recovery path would then still need a spend
statement whose secret is a hash preimage rather than a discrete
logarithm. Both questions are §6, item 8; §1.2 argues an answer to
both.

**The replay proof does not change the picture, it concentrates it.**
A light client that trusts one step trusts the accumulation's
discrete-log soundness for the whole history; a full replayer that
checks every transfer proof trusts the same assumption once per
transfer. A CRQC breaks both; the step only makes the break cheaper to
exploit against light clients. A post-quantum replay proof is
therefore part of B, not a separate item.

**Two surfaces of the proofs' soundness, which migrate differently.**
The soundness of the transfer and replay proofs rests on two kinds of
assumption, and only one of them is what a quantum computer breaks:

* *the hardness assumption*: discrete logarithms on Pasta (BLS12-381
  pairings in the paper's family), behind the binding of the
  polynomial commitments and the inner-product argument. Shor breaks
  it; a successor replaces it with a hash-based or lattice-based
  commitment;
* *the model*: Fiat–Shamir, with the family's Poseidon sponge as the
  random oracle, for both the arguments and their accumulation. A
  quantum computer does not break it, but a hash-based successor
  carries it too, and its soundness then has to be argued in the
  quantum random-oracle model (§4), which for recursion and
  accumulation is a further heuristic, not a swap.

So "post-quantum" for a successor is both: a new commitment, and the
same heuristic re-grounded in the quantum random-oracle model. The
hashes themselves (Poseidon, the trees, the digests) need neither.
[from the auditor's review of 3 December]

### 1.2 A recovery path without a change to the notes (v0.3, analysis)

§6, item 8 asked two questions of both families: does the leaf bind a
note's opening against an adversary who can take discrete logarithms,
and does a note's owner hold a secret that adversary cannot learn? Both
answers are read off the profiles and the circuits; this is an
argument on paper, not a machine-checked proof. The security reviewer
tried to break it against the constraints of both circuits at
`0f0672a` and confirmed it (4 December 2026).

**The leaf binds the opening by hashes alone.** The transfer circuit of
each family rebuilds an input note's leaf from its opening: from the
note `(v, d, rseed)` and the owner's `pk_d` it computes `G_d =
DiversifyHash(d)`, `sk_eph` from `rseed`, `pk_eph = [sk_eph] G_d`,
`ss = [sk_eph] pk_d`, `k = PH(T_KDF, ss, pk_eph)`, the ciphertext
`c_i = m_i + PH(T_STREAM, k, i)` with `tag = PH(T_MAC, k, c_0, c_1)`,
and `leaf = PH(T_LEAF, const_salt, h_body, j, pk_eph, c_0, c_1, tag,
h_aux)` (`crates/sb-circuit/src/gadgets.rs`, `output_channel`,
`leaf_var`; the same in `sba-circuit`). Suppose an adversary holds two
different openings of the same leaf. Unless it has found a Poseidon
collision (two different inputs, one output), their `pk_eph`, `c_0`, `c_1`
and `tag` are equal; then their `k` are equal (else `tag` collides);
then their `ss` are equal (else `k` collides); equal `k` and `c_i` give
equal `m_0` and `m_1`, so equal `v`, `d` and `rseed` (`m_0 = v + 2^64
· d` with `v` range-checked to 64 bits and `d` of 88 bits is below
`2^152`, so it unpacks uniquely; `m_1` is `rseed` itself), hence equal
`sk_eph` and `G_d`; and `pk_d` is the unique point with `[sk_eph] pk_d
= ss` in a group of prime order. No step needs the hardness of
discrete logarithms, and none is helped by an adversary who can
compute them. So the obstacle ZIP 2005 names for Orchard, a note
commitment that is not post-quantum binding, is absent in both
families, up to Poseidon's collision resistance (about 128 bits under
Grover).

**The spend secret is a hash preimage.** The circuit's witness is
`sk_spend`; it derives `sk_nf = PH(T_SKNF, sk_spend)`, `vk_in =
PH(T_VKIN, sk_spend)` and `sk_view = PH(T_VIEW, vk_in)` (truncated to
250 bits in the paper's family), and checks `pk_d = [sk_view] G_d` and
`nf = PH(T_NF, sk_nf, rho, pos)` (`PROFILE.md` §3, `PROFILE-A.md` §3;
`transfer.rs` and `sba-circuit`'s `circuit.rs`). An adversary who takes
discrete logarithms learns `sk_view` from `pk_d`, and with it reads
every note sent to that address, but not `vk_in`, `sk_nf` or
`sk_spend`, which are Poseidon preimages.

**So the statement a recovery would prove already exists.** "I know
`sk_spend` and an opening whose leaf is in the tree, and this is its
nullifier" is the input half of today's transfer statement. Proven
under a post-quantum proof system, it lets an owner move a note out of
a pool whose current proof system has been switched off; an adversary
with discrete logarithms can neither forge such a proof for someone
else's note (no `sk_spend`) nor open a leaf to another value or owner
(the argument above), and the nullifier stops a second recovery. Unlike
Orchard, neither family needs a change to note derivation first: every
note already on chain would be recoverable.

**What this does not give, and the exceptions.**

* It is a property of the notes, not a recovery protocol. Using it
  needs B (a post-quantum proof system for that statement), a
  deployment rule that switches the old proofs off, and the vault's
  side of a recovered note; all of that is future work.
* Privacy is not recovered: the same adversary reads the history
  (§1, rows 3 and 4).
* The swap's locked notes are an exception to analyse separately: their
  nullifier `nf_lock` is keyless by design (`SWAP.md`), and their claim
  and refund paths involve the HTLC's hash lock and Bitcoin keys.
* The argument is about the circuits at `0f0672a`; a change to the
  note channel or the leaf must re-check it.


So the levels are:

* **A: transparent.** No trusted setup; not post-quantum. Halo 2 over
  the Pasta cycle with the inner-product argument, as in Zcash Orchard
  and in the owner's `kupermind/confidant` (which reuses "the Zcash
  Orchard Action circuit unchanged", `orchard` 0.15.5 [cited: its
  README]).
* **B: post-quantum soundness.** A hash-based (FRI, STIR, WHIR) or
  lattice-based proof system; no trusted setup either.
* **C: post-quantum privacy.** B plus post-quantum note encryption and
  ownership. Independently of A/B/C, the Bitcoin boundary becomes
  post-quantum only if Bitcoin does (§5).

### 1.3 Quantum attacks on zero-knowledge proofs, apart from signatures (v0.9)

News reports put "post-quantum signatures" and "post-quantum shielded
transactions" in one basket. They are three different problems, studied
to different depths. Every statement below was read at the source named
(abstracts, and the full text where a section is cited) on 4 December
2026.

**Three things a quantum computer attacks.**

| What is protected | Broken by | When the damage happens | The replacement and its maturity |
|---|---|---|---|
| A signature (the right to spend) | Shor's algorithm on a published public key | on the day the machine exists, key by key | standardised: FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) |
| Note encryption (privacy) | Shor's algorithm on the recipient's address key | retroactively: recorded today, read later | a standardised KEM (FIPS 203), which lacks the diversified addresses a shielded protocol needs; hence Zcash's own draft KEM (§5.4) |
| A zero-knowledge proof (soundness: nobody creates money) | Shor's algorithm on the proof system's public parameters | on the day the machine exists, for the whole system at once | no standard and no selection process; research systems (§2.4) |

**What is the same as for signatures.** The attack on today's proof
systems is Shor's algorithm [Shor95], and nothing subtler: Groth16
rests on pairings [Gro16], Bulletproofs and Halo on discrete logarithms
[BBBPWM17; BGH19]. The resource estimates are the ones made for keys:
at most 9n + 2⌈log₂ n⌉ + 10 logical qubits for an n-bit prime curve in
2017 [RNSL17], and in March 2026 under 1 200 logical qubits and 90
million Toffoli gates, or under 1 450 and 70 million, for a 256-bit
curve [BZG+26]. The curves of this project's proofs (BLS12-381, Pallas,
Vesta, about 255 bits) are in that class.

**What is different.**

* *The consequence.* A broken signature key loses one owner's coins. A
  broken commitment key or reference string lets the attacker prove
  false statements, which in a shielded pool is inflation that nobody
  can see (§1, row 1).
* *The target is always exposed.* A signature's public key can stay
  behind an address hash until it is spent from; a proof system's
  parameters are public by construction.
* *Privacy is not what the proof loses.* The proofs hide their witness
  statistically, not computationally; Zcash's draft says of its own:
  the proofs "have statistical privacy, not computational", and the
  witness "is unrecoverable to a quantum adversary" (§5.4). What a
  quantum adversary reads is the note encryption and the address
  structure (§1, rows 3 and 4).

**How well the replacements are studied against quantum adversaries.**

* *Hash-based arguments: proven in the quantum random-oracle model.*
  The Micali construction is "unconditionally secure in the *quantum*
  random oracle model", with zero knowledge and proof of knowledge
  inherited from the underlying proof, and the same paper treats the
  BCS construction behind interactive-oracle-proof systems such as
  STARKs [CMS19, §8]. Kilian's interactive argument is post-quantum
  secure in the standard model from collapsing hash functions
  [CMSZ21]. Fiat–Shamir itself is secure against quantum adversaries
  for sigma-protocols under mild conditions [DFMS19; LZ19].
* *The known quantum attacks on them are the generic ones*: Grover's
  search in O(√N) [Gro96] and the collision algorithm in O(N^{1/3})
  evaluations [BHT97], both answered by the hash's output length.
* *Their short parameters are a classical question, and it moved.*
  The proximity-gap conjectures that justified the smallest FRI, STIR
  and WHIR proofs were disproved in their stated form: "we prove that
  the following conjectures are false" [CS25], with a further
  counterexample near capacity [KKH26]. This is why §4.0 separates a
  proven bound from a conjectured one, and why the proven sizes are the
  ones to plan with.
* *Lattice arguments: smaller, and less settled.* LaBRADOR proves an
  R1CS of 2^20 constraints in 58 KB under Module-SIS [BS22]; Greyhound
  gives 53 KB evaluation proofs [NS24]. Their knowledge soundness
  against quantum adversaries needed a new technique, quantum rewinding
  across many rounds, shown to apply to "recent Bulletproofs-like
  protocols based on lattices" [LMS22]. Their assumption, Module-SIS,
  is a module-lattice problem; whether §5.1b's finding reaches it is
  not said by its source (§5.1b, "The reach of the finding").
* *Algebraic hashes inside the circuits: not studied quantumly.* The
  classical cryptanalysis of Poseidon is active (its designers' own
  Poseidon2 paper closes a round-skipping attack [GKS23]); a search on
  4 December 2026 found no paper on quantum attacks specific to
  Poseidon. The generic bounds above are all there is. This project's
  notes and §1.2's recovery argument rest on Poseidon.
* *Recursion and accumulation: heuristic even classically.* The
  theorem that turns an accumulation scheme into proof-carrying data
  preserves post-quantum security, but "does not carry over to the
  random oracle model", so the constructions "are heuristic as they
  involve instantiating the random oracle" [BCMS20, §1]. Fractal gives
  a post-quantum, transparent recursion from hashes [COS19]; a later
  line builds proof-carrying data in a model that avoids the heuristic
  [CCGOS23]. No source was found proving an accumulation-based
  recursion secure in the quantum random-oracle model. The replay
  proof is such a recursion.
* *The Fiat–Shamir heuristic has a practical counter-example.* For a
  standard succinct argument based on GKR, "for every choice of FS hash
  function" an instantiation is not adaptively sound [KRS25]. It is a
  classical attack; it bears on every system above, post-quantum or
  not.

**What follows for this project.**

1. The order of urgency is privacy, then soundness: note encryption
   fails retroactively, the proofs only once the machine exists. It is
   the order Zcash follows (§5.4), and §1.2 already gives this layer
   the first step.
2. For the proofs, the hash-based line is the one with security proofs
   against quantum adversaries; its price is §4.0's. The lattice line
   is smaller and stands on newer arguments and on a structured
   assumption.
3. The open spot nobody has closed is recursion in the quantum
   random-oracle model. A post-quantum light client inherits it.
4. Poseidon's quantum security is assumed, not studied; a 256-bit
   output against the generic bounds is the whole argument.

## 2. The proof-system landscape, with numbers

### 2.1 Proof sizes [cited]

| System | Assumption | Setup | Proof size | Source |
|---|---|---|---|---|
| Groth16 (this profile) | pairings, GGM | circuit-specific | 192 B | `PROFILE.md` §7.1 |
| Polymath / Pari | pairings, AGMOS / AGM+ROM | circuit-specific | 176 / 160 B | `REMAINING.md` §1 |
| Halo 2 + IPA (Orchard) | discrete log on Pasta | none | 4 992 B for 1 action, 7 264 B for 2 (2 272 B per action) | zebra-chain `orchard::shielded_data::expected_proof_size`; halo2 book, "Orchard transaction format" |
| Plonky2 (FRI, Goldilocks) | hash (conjectured PQ) | none | "about 43 kilobytes", "down to 45kb with only 20 seconds of proving time" | Polygon, "Introducing Plonky2" |
| RISC Zero succinct receipt (FRI) | hash | none | "approximately 200kB", wrapped in Groth16 for on-chain use | RISC Zero docs, "Recursion" |
| STARKs in general | hash | none | "typically few hundred kilobytes" | Zcash forum, STARK-as-TZE thread |
| FRI / STIR / WHIR as proximity arguments, 128-bit, degree 2²⁴, rate ½ | hash | none | 306 / 160 / 157 KiB | WHIR paper §6 (ePrint 2024/1586) |
| WHIR, 128-bit, degrees 2¹⁸–2³⁰ | hash | none | 120–187 KiB at rate ½; 56–87 KiB at rate 1/16 | ePrint 2024/1586 §1.1 |
| STIR, 128-bit | hash | none | 94 KiB (d = 2²⁴, ρ = ½) to 189 KiB (d = 2²⁸); 107–128 KiB at ρ = ¼ | ePrint 2024/390 §1, Table 3 |
| LaBRADOR (Module-SIS) | lattice (PQ) | none | 47–58 KB for 2¹⁰–2²⁰ R1CS constraints | ePrint 2022/1341 §1 |

Reading the table. The proximity-argument rows are lower bounds for a
hash-based SNARK of that size, not full proofs (a SNARK commits to
several polynomials and adds its own openings); the full-system rows
(Plonky2, RISC Zero) are what shipping provers produce, at their own
security levels (Plonky2's figure is at its default ≈ 100-bit
conjectured security; the STIR/WHIR figures are at 128 bits). LaBRADOR
is the compact post-quantum alternative, but its verifier is not
succinct in the SNARK sense (the paper's own comparison is on proof
size, and verification work is linear in the statement), which rules
it out where a light client or a replay proof must verify many of them
cheaply. The direction of travel is down (FRI → STIR → WHIR halves the
argument), but nothing published puts a 128-bit hash-based proof of a
relation of this profile's size below several tens of kilobytes.

The transfer relation of this profile is 84 427 R1CS constraints
[measured, `README.md`], degree 2¹⁷ after padding; the swap circuit
174 803; the batch circuit ≈ 217 000 per slot [measured,
`REPLAY-PROOF.md` §6].

### 2.2 What each class costs on the carrier [computed]

The measured carriers of this profile: OP_RETURN 825 vB and witness
447 vB for the 700-byte envelope (`WITNESS-CARRIER.md` §6), so the
non-envelope part is 125 vB (OP_RETURN) and 272 vB (witness, at
0.25 vB per envelope byte). The envelope is 508 bytes of body plus the
proof.

| Proof | Envelope | OP_RETURN carrier | Witness carrier | Share of a 1 MvB block | Transfers per block (witness) |
|---|---|---|---|---|---|
| 192 B (Groth16, today) | 700 B | 825 vB | 447 vB | 0.045 % | ≈ 2 200 |
| 4 992 B (Halo 2, 1 action) | 5 500 B | 5 625 vB | 1 647 vB | 0.16 % | ≈ 600 |
| 7 264 B (Halo 2, 2 actions) | 7 772 B | 7 897 vB | 2 215 vB | 0.22 % | ≈ 450 |
| 45 KB (Plonky2 class) | 45.5 KB | 45 633 vB | 11 649 vB | 1.2 % | ≈ 85 |
| 58 KB (LaBRADOR class) | 58.5 KB | 58 633 vB | 14 899 vB | 1.5 % | ≈ 67 |
| 150 KB (STIR/WHIR class, 128-bit) | 150.5 KB | not relayable (above the 100 000-byte OP_RETURN default of current Bitcoin Core) | 37 899 vB | 3.8 % | ≈ 26 |
| 200 KB (RISC Zero class) | 200.5 KB | not relayable | 50 399 vB | 5.0 % | ≈ 19 |

At 1 sat/vB the witness-carried fee is the vB figure in satoshi; at
20 sat/vB, twenty times that. Today's transfer at 20 sat/vB costs
8 940 sat; a 45-KB proof costs 232 980 sat, a 150-KB proof 757 980 sat.
The witness carrier stays standard up to the 400 000-WU transaction
limit, so every row fits one transaction; the OP_RETURN carrier is
out of the question above 100 KB.

### 2.3 This project's own measured sizes (v0.2) [measured]

| Object | Bytes | Carrier | Source |
|---|---|---|---|
| Variant A transfer proof, `k = 14` | 4 416 | — | `PROFILE-A.md` §1 |
| Variant A transfer envelope | 4 924 | witness pair 1 509 vB (commit 153 + reveal 1 356), public signet, 3 December | `RUNS.md`, 3 December |
| Variant A burn envelope | 4 967 | witness pair 1 520 vB (153 + 1 367) | same |
| Variant A replay step (two proofs over four slots, `k = 18`) | 70 840 | none: off chain, decided by the client in 0.5 s on a laptop | same |

The measured variant-A pair, 1 509 vB, sits where §2.2's Halo 2 row put
it (1 647 vB for a 4 992-byte proof). A hash-based replay step would not
be carried on chain either, so its size matters for the light client's
download, not for fees: a few hundred kilobytes against today's
70 840 bytes, if the §2.1 sizes carry over.

### 2.4 A taxonomy of post-quantum proof systems, with their maturity (v0.6)

§4.0 measured one system. It is one point in one family. This section
lists the families a post-quantum backend could come from, what each
rests on, and how alive each implementation is. Repository figures are
GitHub's on 4 December 2026 (stars, contributors, last push); "ZK"
means the implementation, not the paper, offers zero knowledge. Sizes
marked *lit.* are the papers' own figures recalled here and not
re-read for this version; only §4.0's are measured.

| # | Family | Rests on | Proof size at this relation's scale | Implementations and their state | ZK shipped |
|---|---|---|---|---|---|
| 1 | **FRI STARKs over an AIR** | hash collision resistance, random-oracle model | 50–200 KB at 100 conjectured bits (§2.1) | **Plonky3** (869★, 157 contributors, pushed Oct 2026, release candidates; the base of SP1 and OpenVM); **Stwo** (511★, v1.0.0, in production under Starknet's prover); Winterfell (914★, no push since July 2025); Plonky2 (archived) | Plonky3: yes (`HidingFriPcs`); Stwo: no; Winterfell: no |
| 2 | **Multilinear arguments with newer proximity tests** (WHIR, STIR, BaseFold, binary-field Binius) | the same | 195–350 KB at a proven 128 bits [measured, §4.0]; less at conjectured security | **WHIR** (227★, pushed daily) with **ProveKit** (149★); `p3-whir` and `p3-stir` inside Plonky3; **Binius64** (209★, 27 contributors, no release; zero knowledge through its second system, "Iron Spartan" over GF(2^128), and a `--zk` configuration); STIR's own repository (77★, research) | ProveKit: yes; `p3-whir`: at the commitment layer only; `p3-stir`: no; Binius64: claimed |
| 3 | **Linear-code arguments** (Ligero and descendants: Brakedown, Orion, Ligerito) | the same; no FFT-friendly field needed | O(√n): hundreds of KB *lit.* | **Longfellow** (Google, 1 342★, v0.9, independent reviews, a Lean development, an IETF draft); **Ligetron** (Ligero Inc., 69★, v1.7.0, a WASM zkVM); `lcpc` (stale); Ligerito (work in progress) | Longfellow: yes; Ligetron: yes |
| 4 | **Lattice arguments** (LaBRADOR, Greyhound, LatticeFold) | Module-SIS over structured lattices | **tens of KB** (LaBRADOR ≈ 58 KB for 2^20 constraints *lit.*) with a linear-time verifier | **LaZer** (IBM, C with Python, 78★, needs AVX-512 and SageMath; the project's server has no AVX-512); **lattirust** (68★, "not audited nor fit for real-world deployment"; its LaBRADOR is a separate repository, 12★, no push since April 2025); LatticeFold (Nethermind, 131★, proof of concept, no push since May 2026) | LaZer: yes; lattirust: research |
| 5 | **MPC- and VOLE-in-the-head** (FAEST, Limbo, QuickSilver) | symmetric primitives only | linear in the circuit: megabytes here *lit.* | signature candidates (FAEST) and interactive, designated-verifier libraries (`emp-zk`, 110★) | yes, but not succinct, and the interactive ones cannot be replayed from a chain |
| 6 | **First-generation IOP SNARKs** (Aurora, Fractal) | hashes | 100–250 KB *lit.* | `libiop` (182★, no push since January 2024) | yes, unmaintained |
| 7 | **Hash-based accumulation and folding** (Arc, WARP, [BCFW25]) | hashes | concerns the replay proof, not the transfer | papers; no maintained implementation found | — |
| 8 | **A zkVM around the existing verifier** (RISC Zero 2 219★, SP1 1 776★, Jolt 1 067★ alpha, Miden VM 781★) | family 1 or 2 underneath | the underlying STARK's, 200 KB and more | the most-used code of all, but their zero-knowledge and small proofs come from a pairing-based wrapper, which is not post-quantum | not without the wrapper |

**What the table says.**

* Only family 4 has proofs under the 50 KB gate, and it rests on a
  module-lattice assumption (Module-SIS) in the class that §5.1b's
  finding concerns, though the finding's assessment does not discuss
  that problem or any proof system; it has research-grade
  code only, and works over small rings: this relation's Poseidon over
  a 255-bit field would have to be redesigned, not ported.
* Families 1–3 and 6 rest on hashes alone and differ by a small factor
  in size; none approaches the gate. The best-supported code is in
  family 1 (Plonky3, Stwo) and family 3 (Longfellow, the only one with
  independent reviews and machine-checked bounds).
* Family 5 is the conservative choice for signatures and unusable for
  a succinct on-chain proof. Family 8 moves the question into a
  wrapper that is not post-quantum.
* Community support and post-quantum zero knowledge rarely coincide:
  the production STARK provers (Stwo, the zkVMs) do not ship zero
  knowledge without a pairing wrapper.

**The experiments that follow from it** (each a stand-in relation of
this transfer's size, as in §4.0, at the system's native field; proof
size, proving time and memory; recorded in §4.0 as they finish):

1. family 2, ProveKit: done (§4.0);
2. family 1, Plonky3 with `HidingFriPcs`: Poseidon2 permutations in an
   AIR, at 100 conjectured bits and at the highest proven setting it
   offers;
3. family 4, LaBRADOR in lattirust (LaZer if the server has AVX-512):
   an R1CS of the same count at the ring's native modulus, to see
   whether "tens of KB" survives zero knowledge;
4. family 3, Longfellow: a circuit of the same size in its own
   compiler;
5. family 2 again, Binius64: the same count of 64-bit-word constraints.

Not planned: Stwo and Winterfell (no zero knowledge), family 5 (the
size follows from arithmetic), `libiop` (unmaintained), the zkVMs (the
wrapper).

## 3. Question 1: variant A, Halo 2 as in Zcash and confidant

**What A solves.**

* The ceremony. `CEREMONY.md`, the BGM17 code, the drills, the
  "insecure setup from a published seed" caveat on every deployment
  profile and the operational condition "a ceremony with independent
  participants before any value deployment" all disappear. For a
  project whose owner has ruled out a real ceremony, this is the one
  concrete gain.
* A production-proven circuit toolkit (Orchard's gadgets: Sinsemilla,
  Poseidon, the Merkle path, ECC) and shared ground with confidant.
* Recursion. The Pasta cycle is built for accumulation, and §2.3(d) of
  `REMAINING.md` already prices it: Nova's ≈ 10 000-constraint verifier
  circuit, split accumulation's 52 000-constraint recursion threshold
  on Pasta [cited there]. The lineage obstacle R1 of `REMAINING.md` §2
  becomes an engineering problem on A, at packages of kilobytes per
  output (`REMAINING.md` §2.4).

**What A does not solve.**

* Nothing post-quantum: the inner-product argument's soundness is a
  discrete-logarithm assumption, and the note encryption and keys stay
  as they are (§1). Zcash, which runs A, lists its proof verification
  among the pre-quantum components it has to replace [cited: §1].
* The footprint: 192 → 4 992–7 264 bytes per transfer, 3.7–5× the
  witness carrier, 6.8–9.6× the OP_RETURN carrier (§2.2).
* The migration is total. Pasta's fields are not BLS12-381's scalar
  field: every Poseidon value (commitments, nullifiers, `h_body`'s
  embedding, the three trees), the embedded curve of the key hierarchy
  (Jubjub → Pallas), addresses, test vectors, the swap and batch
  circuits, the envelope codec. This is a new, non-interoperable
  profile, the same size of work as B's migration, and done twice if B
  follows.
* A does not lead to B. Halo 2's accumulation is specific to the
  discrete-logarithm commitment; a hash-based successor keeps nothing
  of it but the PLONKish front end.

**Answer.** This project does not need A on its own path. A is the
right choice for a project whose goal is "ship a shielded pool now with
no ceremony and a battle-tested circuit", which is confidant's goal,
not this one's. For the post-quantum thread A is a detour that costs a
full profile migration and would have to be repeated; the one thing it
offers that B needs, recursion, hash-based systems also have (Plonky2,
Plonky3, RISC Zero and Stwo all recurse natively, since a hash-based
verifier is arithmetic over the same field). If the owner wants A for
the ceremony-free property or for a common stack with confidant, it
should be an explicit, separate decision with that justification, not
a step of the post-quantum thread.

## 4. Question 2: straight to B, no change to Bitcoin

**Yes, if the proof system changes at all, B is the only change worth
making**, for the reason in §3: the migration cost is the same and A
does not compound into B.

**What B buys and does not buy.** It closes row 1 of §1 (no forgery, no
inflation by a CRQC), removes the ceremony like A, keeps zero knowledge
(the FRI-based systems have zero-knowledge variants; this must be
checked per implementation, several ship without it by default), and
keeps recursion. It does not touch rows 3 and 4: privacy stays
pre-quantum until C. Its soundness is conjectural in the quantum random
oracle model like every hash-based system's, which is the accepted
state of the art.

**What B costs.** The footprint, and only the footprint. From §2.2: the
smallest shipping hash-based proofs put a transfer at ≈ 11 600 vB on
the witness carrier, 26 × today's, ≈ 85 transfers per Bitcoin block;
128-bit STIR/WHIR-class proofs at ≈ 38 000 vB, 85 × today's, 26 per
block. The OP_RETURN carrier is gone above 100 KB. There is no
engineering around this: the proof is published in every envelope by
the paper's design (replay from Bitcoin alone), and off-chain proofs
would reintroduce exactly the availability trust that `REPLAY-PROOF.md`
§3 refuses.

**What is not known and must be measured.** The table in §2.1 is other
people's circuits. The number that decides B is the proof size and
proving time of *this* transfer relation (84 427 R1CS constraints, with
Poseidon and the Jubjub arithmetic) in a concrete hash-based system at
128 bits with zero knowledge, on this laptop. Candidates with a Rust
implementation: Plonky3 (AIR over BabyBear/Goldilocks with Poseidon2),
Stwo (Circle STARK over M31), and an arkworks-adjacent R1CS route
(Spartan-style with a WHIR commitment; WHIR's authors "plan to upstream
into arkworks" [cited: ePrint 2024/1586 §1.1]). The relation would have
to be re-expressed (R1CS → AIR for the first two), and the in-circuit
Jubjub arithmetic, native over BLS12-381's scalar field today, becomes
non-native over a 31- or 64-bit field, which is where the constraint
count will move. A decision gate the owner can set now, from §2.2: for
example "≤ 50 KB per transfer and ≤ 30 × today's fee on the witness
carrier", which the Plonky2 class meets and the 128-bit STIR/WHIR class
does not.

**Answer.** B is the post-quantum thread's core and should be chosen
over A. It is feasible on Bitcoin as it is, on the witness carrier
only, at a fee 26–85 × today's, and it is worth doing only together
with the analysis of C, because B alone leaves every note readable by
the adversary it is meant to resist.

### 4.0 A first measurement of B (v0.5) [measured]

The owner agreed to the experiment on 4 December 2026, with the gate
proposed above: at most 50 KB per transfer and at most 30 × today's fee
on the witness carrier.

**The system.** ProveKit (`worldfnd/provekit` at `893f6d5`, MIT): a
Spartan-style argument for R1CS with the WHIR polynomial commitment
(ePrint 2024/1586) over Merkle trees, a zero-knowledge mode, 128 bits
under the Johnson bound (a proven bound, not a conjectured one), rate
1/2, 10 bits of proof of work, over the BN254 scalar field. It was the
only candidate of this section that takes an R1CS of this size with
zero knowledge today; its prover is generic over the field, so this
project's own relation over the BLS12-381 scalar field could be fed to
it by adding a field, which was not done (below).

**The relation measured is a stand-in**, not the transfer circuit: a
chain of 369 Poseidon hashes, 84 501 constraints after ProveKit's
elimination pass against the transfer relation's 84 427. The proof size
of this system depends on the dimensions of the R1CS (both round up to
2^17) and on the field's size (254 against 255 bits), not on what the
constraints say, so the stand-in gives the size; the proving time of
the real relation may differ with the density of its matrices.

| Relation | Mode | Proof | Prove | Peak memory |
|---|---|---|---|---|
| 231 constraints | zero knowledge | 229 497 B | 0.07 s | 15 MB |
| 231 constraints | not hiding | 68 482 B | — | — |
| **84 501 constraints** | **zero knowledge** | **346 232 B** | **1.0 s** | **148 MB** |
| 84 501 constraints | not hiding | 194 576 B | 0.9 s | 154 MB |
| 2 290 000 constraints | zero knowledge | 485 525 B | 29 s | 3.0 GB |

SHA-256 Merkle trees; proofs as written by the tool (its file format
compresses with zstd); every proof verified; the project's server
(8 cores), not the laptop.

**A second system, family 1 of §2.4 (v0.7).** Plonky3 at `0d80373`:
its zero-knowledge Poseidon2 example (`HidingFriPcs` with a hiding
Merkle tree, BabyBear with a degree-4 extension, Keccak; its
"benchmark" parameters: blow-up 4, 100 queries, 16 bits of proof of
work), with the trace length made a parameter and the proof serialised
with `postcard`. Again a stand-in: Poseidon2 permutations over a 31-bit
field, not this relation, whose curve arithmetic would be non-native
there.

| Trace | Permutations | Proof | Prove | Peak memory |
|---|---|---|---|---|
| 2^10 rows, one permutation per row | 1 024 | 324 542 B | 0.2 s | — |
| 2^13 rows, one per row | 8 192 | 450 936 B | 1.5 s | 132 MB |
| 2^16 rows, one per row | 65 536 | 601 813 B | 15.0 s | 1.0 GB |
| 2^10 rows, eight per row | 8 192 | 1 197 629 B | 1.7 s | 90 MB |
| 2^13 rows, eight per row | 65 536 | 1 327 070 B | 13.6 s | 669 MB |
| 2^16 rows, eight per row | 524 288 | 1 463 896 B | 80.8 s | 5.3 GB |

The size follows the trace's width more than its length (every query
opens every column): the same 8 192 permutations cost 451 KB narrow
and 1 198 KB wide. A trace too short cannot hide at all (2^6 rows:
`HidingBudgetExceeded` for 100 queries). At these parameters family 1
is not smaller than family 2: 325–600 KB against 346 KB.

**Two more systems (v0.9).** Their own example circuits, not
stand-ins sized to this relation; each proof verified by the tool.

*Family 3, Longfellow* (`longfellow-zk` at `fde2947`, the Rust
implementation, its own benchmarks): the deployed version 1 (sumcheck
with Ligero) proves its identity-credential circuit (an ECDSA P-256
signature and SHA-256 hashing) in **360 276 B**; version 2 ("still
evolving and is not final", Ligero replaced by its successor) proves
the same statement in **138 272 B**, prover 0.22 s. Its commitment
kernel alone, 8 192 witnesses: 63 080 B over GF(2^128), 110 568 B over
the P-256 field, printed with the tool's own warning "UNCERTIFIED
PROTOTYPE PARAMETERS".

*Family 2, Binius64* (`binius64` at `487127b`, its example binary with
and without `--zk`, SHA-256 Merkle trees, rate 1/2):

| Circuit | Not hiding | Zero knowledge |
|---|---|---|
| SHA-256 | 75 KiB | 355 KiB |
| secp256k1 multi-scalar multiplication (112 197 AND, 20 524 integer-multiplication and 23 632 binary-multiplication constraints) | 314 KiB | 499 KiB |
| Bitcoin P2PKH: knowledge of the key behind an address | — | 498 KiB |
| a hash-based multi-signature (XMSS) | — | 391 KiB |

Each run took 5–11 s and under 1 GB. Zero knowledge here is a second
proof wrapped around the first, and costs 180–280 KiB by itself.

**All four together.** Zero-knowledge proofs for statements of this
kind, from hashes alone, measured on the project's server on
4 December 2026: 138 KB (Longfellow's unfinished version 2), 346 KB
(ProveKit), 325–600 KB (Plonky3), 360 KB (Longfellow as deployed),
355–499 KiB (Binius64). The smallest is 2.8 × the gate and comes from
a version its authors call not final; nothing is within the gate.
Family 4 (lattices) could not be measured on the server or the laptop:
both complete LaBRADOR implementations need AVX-512, and lattirust's is
the core protocol without R1CS or zero knowledge. It was measured on a
third machine, below.

**Family 4, LaBRADOR (v1.1).** The authors' implementation
(`lattice-dogs/labrador` at `8b6626b`, C, Apache-2.0, last commit
September 2024), built unchanged on a machine with AVX-512 (a Xeon
Platinum 8370C, 2 cores) the owner made available on 4 December 2026.
Its three test programs, each a front end followed by LaBRADOR
recursion, ring of degree 64 with a 32-bit modulus; "pack" is the
complete proof, verified by the program:

| Front end and statement | Witness | Proof | Prove | Verify | Peak memory |
|---|---|---|---|---|---|
| Chihuahua: a ternary vector under 2 linear constraints and a norm bound | 2^17 coefficients | **34.65 KB** | 0.02 s | 0.01 s | 23 MB |
| Dachshund: two vectors, 2 linear constraints, norm bounds | 2^23 coefficients | **61.77 KB** | 2.6 s | 1.5 s | 1.0 GB |
| Greyhound: an evaluation of a committed polynomial | 2^19 ring elements | **50.63 KB** | 1.0 s | 0.3 s | 2.0 GB |

So the family's "tens of KB" is real on a machine one can rent: the
proofs are 6–10 × smaller than the smallest hash-based one above, at
or under the gate, and the prover is fast. What these runs are not:

* not zero knowledge: this code proves knowledge of a short witness
  and hides nothing; the masking a shielded transfer needs is extra;
* not R1CS: the statements are linear relations and norm bounds over
  a small ring. The paper's own R1CS figure is 58 KB for 2^20
  constraints modulo 2^64 + 1 [BS22]; this code has no such front end,
  and this relation's Poseidon over a 255-bit field has none either;
* not a succinct verifier: verification is linear in the witness
  (1.5 s at 2^23 coefficients), which matters for a replay proof and
  not for one transfer;
* an unmaintained research artefact resting on Module-SIS (§5.1b, "The
  reach of the finding").

The gate, read with all five families: no hash-based system passes it;
the lattice family would, for a statement redesigned for it, without
zero knowledge yet, on an assumption younger than hashes.

**Against the gate.** A zero-knowledge transfer proof of 346 KB is
78 × today's 4 416 B and 7 × the gate's 50 KB. On the witness carrier
it is ≈ 86 700 vB against today's 1 509 vB pair, 57 × the fee against
the gate's 30 ×, and about 11 transfers fill a Bitcoin block; the
OP_RETURN carrier is out of reach. The floor is not the relation: 231
constraints already cost 229 KB with zero knowledge, so shrinking the
circuit does not help. **B, in this system at a proven 128 bits, does
not pass the gate.** Proving is not the obstacle (one second, 148 MB).

**What this does not settle.**

* Conjectured-security parameters (the "capacity" regime behind the
  smaller figures of §2.1) were not measured: ProveKit's zero-knowledge
  mode requires the Johnson bound. They would shrink the proof by a
  small factor, not by the factor of seven the gate needs.
* The AIR systems (Plonky3, Stwo) were not measured; they need the
  relation rewritten with non-native curve arithmetic, and their
  shipping proof sizes (§2.1) are of the same order.
* One step of a hash-based replay proof (§6, item 7) was not measured:
  it needs a verifier of this system inside the relation, which
  ProveKit offers only through a pairing-based wrapper.
* The transfer relation itself over BLS12-381 was not ported; given
  the factor above, the port would refine the proving time, not the
  verdict.

**Reading.** The footprint estimate of this section (26–85 × today's
fee) is confirmed at its upper half by a measurement: 57 ×. A
post-quantum backend remains possible on Bitcoin as it is, and remains
a cost the layer's users would pay on every transfer. Together with
§1.2 (today's notes are recoverable later without a change) this
argues for waiting (superseded on 11 December 2026: §4.0a tests a way
through instead): nothing has to be decided before a post-quantum
proof becomes cheaper or necessary.

### 4.0a A hypothesis tested: one small proof for many transfers (v2.0) [measured]

§4.0 ended on "B does not pass the gate" and on waiting. The owner's
instruction of 11 December 2026 ends the waiting: this project looks
for the solution itself, and may be wrong. This section states a
hypothesis, tests it, and reports what held.

**The hypothesis.** §4.0 measured one proof per transfer. Two things
were not tried there:

1. *Recursion shrinks.* A hash-based proof verified inside another
   proof of the same system can be re-proved at a higher blow-up, where
   each query is worth more bits and fewer are needed.
2. *One proof for a batch.* A proof that verifies N transfer proofs is
   no larger than a proof that verifies one. Published once, it costs
   each transfer 1/N of itself. The statements still go on chain in
   full, so replay from Bitcoin alone is kept; the N inner proofs do
   not.

**The vehicle.** Plonky2 1.1.0 (FRI over the 64-bit Goldilocks field
with a quadratic extension, Poseidon, native recursion, a
zero-knowledge configuration), `experiments/plonky2-zk-shrink`, on the
project's server, two threads, 11–12 December 2026. Plonky2 is
archived by its authors in favour of Plonky3; it is used here because
its recursion is complete and small, as an instrument and not as a
choice of backend.

**The relation is real this time, and has no elliptic curve.** A
2-in-2-out shielded transfer from hashes alone (`src/bin/transfer.rs`),
with H = Poseidon over Goldilocks and four field elements out:

| | |
|---|---|
| owner's key | `pk = H(1, sk)`: a hash preimage, no curve |
| note commitment | `cm = H(2, value, pk, rho)`, a leaf of a note tree of depth 32 |
| nullifier | `nf = H(3, sk, rho)` |
| an output's `rho` | `H(4, nf_1, nf_2, j)`, unique by the nullifiers |
| checked | both inputs under the anchor (a zero-value input is exempt), values under 2^62, inputs = outputs + fee |
| public | the anchor, two nullifiers, two output commitments, the fee, a body hash: 25 field elements |

A witness that creates one unit of value is refused in every run. The
relation is this experiment's. It is not the product's: it has no
note encryption and no diversified addresses, and nobody has reviewed
it.

**Result 1: zero knowledge belongs in the transfer's own proof only.**
A proof that verifies a zero-knowledge proof has that proof as its
witness, and that proof already hides the notes. Making the outer
proofs zero knowledge as well is what made the first runs large and
slow: the blinding rows grow with the number of queries and pushed the
last circuit from 2^14 rows to 2^17–2^18. With zero knowledge in the
transfers' proofs only, the outer circuits are 2^12 rows and the last
proof takes 30 s. The argument is a composition argument and is
stated here, not proven; it is the first thing a reviewer of this
section should attack.

**Result 2: the sizes.** The last proof, compressed as the library
writes it, with a 32-byte digest of the batch's statements as its only
public input. "Conjectured" counts log2(1/rate) bits per query;
"Johnson" counts half of that, the radius up to which FRI's soundness
is proven. Each adds 16 bits of proof of work.

| Batch | Outer proofs | Rate, queries | Bits: conjectured / Johnson | Last proof | Per transfer |
|---|---|---|---|---|---|
| 1 | not hiding | 1/256, 13 | 120 / 68 | 68 909 B | 68 909 B |
| 8 | not hiding | 1/256, 13 | 120 / 68 | 69 069 B | 8 633 B |
| 8 | not hiding | 1/256, 26 | 224 / **120** | 123 666 B | **15 458 B** |
| 32 | not hiding | 1/256, 26 | 224 / **120** | 125 426 B | **3 919 B** |
| 8 | not hiding | 1/512, 23 | 223 / 119 | 115 719 B | 14 464 B |
| 8 | not hiding | 1/64, 35 | 226 / 121 | 151 283 B | 18 910 B |
| 8 | zero knowledge | 1/256, 13 | 120 / 68 | 77 770 B | 9 721 B |
| 32 | zero knowledge | 1/256, 13 | 120 / 68 | 77 962 B | 2 436 B |
| 8 | zero knowledge | 1/32, 42 | 226 / 121 | 230 284 B | 28 785 B |

One transfer's own zero-knowledge proof is 133 KB and takes 6–7 s; it
never goes on chain. Verifying 8 of them in one proof takes 25–28 s,
32 of them 77–106 s (a circuit of 2^18 rows); each shrinking step
1.3 s; the last proof 30 s at rate 1/256. The last proof verifies in
3–6 ms. Three earlier runs with zero-knowledge outer proofs were
killed at 20 GB; none of the runs above came near it.

**Against the gate** (50 KB per transfer, 30 × today's fee on the
witness carrier; §2.2's carrier arithmetic, 272 vB plus a quarter of
a vB per envelope byte, with today's 508-byte body per transfer):

| Batch, security | Envelope | Carrier | Per transfer | Against today's 447 vB |
|---|---|---|---|---|
| 1, conjectured | 69 417 B | 17 626 vB | 17 626 vB | 39 × — fails both gates |
| 2, conjectured | 69 925 B | 17 753 vB | 8 877 vB | 20 × — passes |
| 8, conjectured | 73 133 B | 18 555 vB | 2 319 vB | 5.2 × |
| 8, Johnson | 127 730 B | 32 205 vB | 4 026 vB | 9.0 × |
| 32, conjectured (zero-knowledge outer proofs, the run made) | 94 218 B | 23 827 vB | 745 vB | 1.7 × |
| 32, Johnson | 141 682 B | 35 693 vB | 1 115 vB | 2.5 × |

The batch-of-2 row is computed from the batch-of-1 proof's size, which
the table above shows does not move with the batch. For comparison,
variant A's pair today is 1 509 vB: **a batch of 32 hash-based
transfers costs each transfer less than variant A does now, at either
security reading.** B passes the gate from a batch of two.

**What the hypothesis costs: an aggregator.** Someone must collect N
transfer proofs and make the outer proof. What that party is trusted
for, as designed here and not yet built:

* *Soundness: nothing.* The outer proof is checked by replay; a wrong
  batch has no proof.
* *Privacy: what goes on chain anyway.* It receives statements and
  zero-knowledge proofs. It also sees who sent them and when, which a
  self-published transfer does not reveal to anyone in particular.
* *Liveness: nothing it can keep.* Anyone can aggregate. A user alone
  is a batch of one, at 39 × today's fee; two users, or one user's two
  transfers, are a batch of two.
* *A spent note in the batch.* The nullifier check is replay's and is
  per statement, so a statement whose note was spent while the batch
  waited is skipped and the rest apply. The proof stays valid: it
  attests the proofs, not the nullifier set.

Open in this design: how the aggregator is paid (the relation has a
public fee and no rule yet for who collects it); the batch's anchor
when its transfers used different ones; ordering inside a batch.

**What it says about a replay step** (§6.1 row 7). A hash-based replay
step is the same object: a proof that verifies the previous step and
a batch. Here that is a 2^18-row circuit proved in 77–106 s on two
threads for 32 transfers, against variant A's 270 s on four cores
for its step, and a last proof of 69–125 KB against 70 840 bytes. The
state transition itself (inserting into the trees) is not in these
circuits.

**What this does not establish.**

* *The security level is two numbers, and neither is "128 proven".*
  The conjecture that every query counts in full has been disproved
  near capacity in its original forms [CS25, KKH26]; what replaces it
  is unsettled. The Johnson figure counts the query phase only: the
  other terms of FRI's soundness are bounded by the 128-bit extension
  field and are not computed here.
* *The hash.* Poseidon over Goldilocks is younger than SHA-256, and a
  256-bit digest gives about 128 bits against classical collision
  search and about 85 against the known quantum one.
* *The library* is archived and unaudited in this configuration.
* *The body.* 508 bytes is today's; note encryption that resists a
  quantum adversary (§4.1) makes it larger, per transfer, and no batch
  divides that.
* *The carrier.* A 70–142 KB envelope fits today's witness carrier
  and not a script limited to 10 000 bytes (§5.1d).

**Reading.** §4.0's verdict stands for one proof per transfer and is
reversed for batches: the footprint is not a property of hash-based
proofs but of publishing one per transfer. The next steps are in
§6.1.

### 4.0b A replay chain from hashes alone (v2.1) [measured]

The paper's light client rests on variant A's chain of steps over
elliptic curves. This section builds the same object from hashes:
`experiments/plonky2-zk-shrink/src/bin/chain.rs`, same vehicle and
machine as §4.0a, 12 December 2026.

**The step.** One circuit, verified by itself (cyclic recursion). A
step:

1. verifies the previous step's proof, or starts from the empty state;
2. verifies one proof for a batch of transfers (§4.0a) and checks the
   batch's statements against the digest that proof carries;
3. appends every output commitment to the note tree (depth 32);
4. inserts every nullifier into the nullifier set, a sparse Merkle
   tree of depth 128 keyed by the nullifier's first two field
   elements in canonical bits; the place must be empty before;
5. extends a digest of the log of batches.

Its public inputs are the log digest, the two roots, the note count
and the step count. A client holds the last step's proof.

**Measured**, two threads:

| Transfers a step | Step circuit | A step proved in | Batch prepared in | Client's proof | Bits: conjectured / Johnson | Client verifies in |
|---|---|---|---|---|---|---|
| 2 | 2^14 rows | 6.8–7.1 s | 27–29 s | 126 850 B | 224 / 120 | 8 ms |
| 8 | 2^15 | 9.8–10.4 s | 89–92 s | 124 930 B | 224 / 120 | 8 ms |
| 32 | 2^16 | 27.9–29.6 s | 341–343 s | 122 690 B | 224 / 120 | 6 ms |
| 8, without the nullifier set | 2^14 | 4.3–5.7 s | 87–92 s | 69 341 B | 120 / 68 | 3 ms |

"Batch prepared" is proving each transfer in zero knowledge (6–7 s
each, the users' work in a deployment) and verifying them all in one
proof (the aggregator's). The client's proof is the last step
re-proved small, 30–44 s once, whenever a client asks.

In every run a further step that spends the first batch's notes
again has no proof: the old path does not open to an empty leaf.

**Against variant A's chain as it runs today** (the paper's §7):

| | Variant A (Halo 2, Pasta) | This chain |
|---|---|---|
| a step proved in | about 270 s on four cores, 23 GB | 7–30 s on two threads, plus the batch |
| the client holds | 70 840 B and 37 MB of keys | 123–127 KB and the circuit's digest |
| the client decides in | 0.5 s after an 8 s key read | 6–8 ms |
| rests on | discrete logarithms on Pasta | a hash, and FRI's soundness |

The comparison is of orders, not a ranking: variant A's step closes
real blocks with their mints and burns and binds heights; this step
does neither.

**What is missing from the step**, in the order it will be added:
the anchors checked against a history of roots (the transfers here
anchor to a toy tree of their own); mints, burns and the backing
rule; block heights and empty blocks; the envelope's bytes as Bitcoin
carries them. The completeness limit of the paper applies unchanged:
a replay proof attests the list of batches, not that the list is all
there is.

**Reading.** The row that §6 had as "not measured", one replay step
in a hash-based system, is now a running chain with a state. Its cost
is small enough that the prover is no longer the obstacle; the open
questions are the security level one may state for it (§4.0a) and the
parts of replay not yet inside.

### 4.0c The chain end to end: mints, and transfers that spend its own notes (v2.2) [measured]

§4.0b's transfers anchored to a toy tree of their own, so its chain
measured a cost. This version is a pool: the same file
(`src/bin/chain.rs`), rewritten.

**The step now applies**, after verifying the previous step:

* *mints*: a value, an owner's key and a `rho`, all public and all in
  the log; the commitment is computed inside the step and appended.
  That a mint is backed by a payment on Bitcoin stays outside the
  proof, as in the paper: it is the enumerator's word;
* *a batch of transfers*, when the step has one: every anchor must be
  a leaf of the history of roots; every output commitment is
  appended; every nullifier is inserted and must be absent;
* *the new note root*, appended to the history (a tree of the note
  roots after each step).

**The run.** Step 1 mints. Each later step's transfers spend the
notes the step before created (its mints, then its outputs), with
their real paths under the root that step left, by keys the wallet
of the experiment derives.

| Transfers a step | Step circuit | Minting step | A step with a batch | Batch prepared in | Client's proof | Client verifies in |
|---|---|---|---|---|---|---|
| 2 | 2^14 rows | 4.7 s | 4.2–5.0 s | 25–31 s | 126 082 B | 6 ms |
| 8 | 2^15 | 10.5 s | 8.7–10.0 s | 86–88 s | 125 282 B | 6 ms |

Three steps each, two threads, 120 bits by the Johnson reading (224
conjectured). In both runs two further steps have no proof: one that
spends again the notes the last step spent (valid transfers, the
nullifiers already in the set), and one whose anchor is opened at the
wrong place in the history.

**What a client learns from 125 KB.** The log digest, the note root,
the nullifier root, the history root, the note count and the step
count, and that they follow from the empty state by valid steps. To
find its own notes it still needs the envelopes, as in every design
of this family; note encryption is not in this experiment.

**Not inside yet:** burns and the backing rule (the sum minted
against the sum burned); block heights and the steps' binding to
them; the batch as bytes in a Bitcoin transaction. The last is the
next experiment: this envelope in a reveal under §5.1f's output.

### 4.0d Maker, blocks, follower: the pool built from what a block gives back (v2.7) [measured]

§4.0c ran in one process, §5.1g carried a batch that no chain
applied. Here the pool is two programs that share only bytes
(`src/bin/pool.rs`), with a Bitcoin node between them.

* **`pool make`**, a wallet and an aggregator: one envelope a step,
  holding the step's mints, the transfers' statements and one proof
  for the batch at 120 bits by the Johnson reading. It proves no
  step.
* **The carrier** (§5.1f's node at `f546324` with the local relay
  patch, two nodes): each envelope in a reveal that spends a P2MR
  output with a SHRINCS signature, pushed in pieces of 6 000 bytes.
* **`pool follow`**, with no secret and no key file: it rebuilds the
  circuits, reads each envelope out of its block, checks it, proves a
  step for it, and makes the client's proof.

The run of 12 December, three steps of two transfers:

| Envelope | Bytes | Made in | Reveal | Follower's check | Step proved in |
|---|---|---|---|---|---|
| 1: 4 mints | 295 | — | 310 vB | < 1 ms | 12.2 s |
| 2: 4 mints, 2 transfers | 127 243 | 68 s | 32 063 vB | 12 ms | 4.7 s |
| 3: 4 mints, 2 transfers | 126 763 | 68 s | 31 943 vB | 11 ms | 4.9 s |

Each reveal was accepted, reached the second node, was mined and read
back byte for byte. The follower's state after the third envelope is
the maker's: the same log digest, note root, nullifier root, history
root, 20 notes, 3 steps. The client's proof: 125 122 bytes, verified
in 10 ms, carrying that state.

**What the follower does not apply**, each tried on the last
envelope:

* the same envelope again: "a nullifier already in the set";
* one bit of an output commitment changed: "the proof is for other
  statements";
* one bit of the proof changed: skipped, and here the library, not
  the proof system, spoke first. Plonky2 1.1.0 **panics** on that
  input (`get_challenges.rs`, a missing map entry) where it should
  return an error. The follower catches the panic and counts the
  envelope invalid. A follower without that guard is stopped by one
  malformed transaction: a parser for a consensus-adjacent role must
  be total, and this one is not.
* a step forced on the replayed envelope, past the follower's own
  check: no proof.

**Two things the join taught.** The batch's proof needs the Merkle
cap of the step's own configuration (16 hashes, not 1): the
conditional verifier selects between it and a dummy, and their caps
must have one size. The envelope grew by about 3 KB for it. And the
step with a batch at these parameters is 15 069 gates of 16 384: the
cycle sized for §4.0c's step still holds it, with 8 % to spare.

**What it is not.** A batch of two is a demonstration, not a price:
16 114 vB a transfer here, against 3 932 at eight (§5.1g) and
745–1 115 at thirty-two (§4.0a). The follower reads files a script
took out of blocks, not the node's own interface; it follows no
reorganisation; an invalid envelope costs it a check of 12 ms, and
whoever publishes one pays the reveal's fee for nothing, which is
the only rate limit here. Regtest, patched relay.

### 4.0e Burns, the two sums, heights and the aggregator's pay, inside the step (v2.8) [measured]

§4.0d's step left out what makes a pool a bridge. Four additions to
`pool.rs`, the same day, run through blocks as before.

* **Burns.** The transfer relation is unchanged: it already binds a
  free "body" hash and a public fee field. A transfer that leaves
  the pool sets its body to the hash of a value and a destination,
  and its fee field to fee plus that value. The envelope opens the
  two; the step checks the opening, that the burn is not above the
  fee field, and puts both in the log, where a vault's rule can read
  them.
* **The two sums.** Minted and burned so far are public inputs of
  every step, so of the client's proof. Conservation inside the
  relation gives the rest: notes outstanding are worth minted minus
  burned.
* **Heights.** A step carries the height of its block and it must
  exceed the last step's. The height itself is the enumerator's
  word, like a mint's backing.
* **The aggregator's pay** (§6.1 row 13). A batch's fees, less its
  burns, become one note to the aggregator's key, appended by the
  step; its `rho` follows from the batch. The key is hashed with the
  statements into the digest the batch's proof carries, so a batch
  lifted from the mempool cannot be republished to another key:
  whoever lifts it has one proof and no transfer proofs to make
  another.

The run: three envelopes of two transfers, the last one's first
transfer burning 7 000.

| | |
|---|---|
| envelopes | 295, 126 555 and 128 155 bytes; reveals of 310, 31 891 and 32 291 vB, each relayed, mined, read back |
| heights | 111, 112, 113, as the node reported them |
| step circuit | 15 195 gates of 16 384; steps proved in 12.3, 4.5 and 5.0 s |
| state | the follower's equals the maker's: 22 notes, minted 200 000, burned 7 000 |
| client's proof | 124 346 bytes, 6 ms, carrying roots, sums and height |

Skipped by the follower, each a variant of the last envelope: sent
again; in a block not above the last step's; an output commitment
changed; its burn raised by one unit; its burn sent elsewhere;
another aggregator's key in place of its own; a bit of its proof
changed (the library's panic of §4.0d, caught). A step forced on the
replay has no proof.

**At eight transfers a step (v2.12)**, the same run through blocks:

| | |
|---|---|
| envelopes | 1 159 bytes (16 mints), 128 219 and 130 459 bytes (16 mints, 8 transfers), made in 103–105 s |
| reveals | 526, 32 307 and 32 867 vB, each mined and read back |
| step circuit | 24 235 gates, in the cycle sized for 2^15 rows; steps proved in 25.8, 10.3 and 9.0 s |
| state | the follower's equals the maker's: 82 notes, minted 800 000, burned 7 000 |
| client's proof | 124 986 bytes, 6 ms |
| skipped | the same seven variants; a step forced on the replay has no proof |

A transfer costs 4 059–4 129 vB here, commit and reveal together,
against §5.1g's 3 932 for a bare batch of eight: the full step's
additions (burn openings, the aggregator's key, a wider Merkle cap)
and sixteen mints that are this run's scaffolding cost 3–5 %. The
envelope grew by 2 KB from two transfers to eight; the client's
proof did not grow.

**What is still outside.** That a mint has a deposit and a burn a
payout: the vault's rule reads the log, and nothing here runs it.
The aggregator finds its note (the run checks the commitment) but
does not spend it. The fee note's value is public: the sum of a
batch's fees, which were public one by one already. Ordering between
aggregators is whatever the blocks say. Only the replay was forced
past the follower's check into the prover; the other refusals are
the follower's, with the same constraints in the step behind them.

### 4.0f Zero knowledge in the transfer's proof only: the argument, and where it stops (v2.11)

§4.0a's first result was used ever since and only asserted. Written
out, with the one fact it rests on checked
(`src/bin/compose.rs`).

**The setting.** A user proves a transfer with a zero-knowledge
proof π_i for a public statement x_i. An aggregator, who sees the
π_i, proves "I know proofs that verify for x_1 … x_n" with a proof Π
that has no zero knowledge of its own, and a few more such proofs
above it. The public sees the x_i and the last proof. The claim:
the public learns nothing about the transfers' witnesses beyond
the x_i, and neither does the aggregator.

**The argument.**

1. *The aggregator's view* is (x_i, π_i): the transfer proof's own
   zero knowledge, nothing to add.
2. *The upper prover has no input but the proofs.* It is given the
   π_i and public data; no witness of a transfer reaches it. So Π is
   a randomised function f of the π_i, with coins independent of
   every witness.
3. *Post-processing.* If a simulator S makes, from x_i alone,
   proofs that no efficient distinguisher tells from real ones,
   then f applied to S's proofs is not told from f applied to real
   ones: a distinguisher for the pair after f, composed with f, is a
   distinguisher before it. So "run S, then run the upper prover on
   what S made" simulates the public's view.

**What was checked.** Step 2's "function of the proofs" is by
construction: `wrap` takes proofs. Whether f is deterministic does
not matter to the argument, and the first guess here was wrong: two
upper proofs made from the same transfer proofs differ in every
commitment. The library fills the unused wires of the public-input
row with fresh random values in every configuration
(`randomize_unused_pi_wires`, against a division by zero in the
permutation argument). Those coins are the prover's own. Two
transfer proofs of one witness agree in 0.7 % of their bytes, as a
randomised proof should.

**Where it stops.** Step 3 needs the upper prover to accept what S
made. In the model where the transfer proof's zero knowledge is
proven, S programs a random oracle: its proofs verify against the
programmed oracle, and against no fixed hash function. The upper
circuit verifies with a fixed function, Poseidon, written out as
gates. So S's proofs do not satisfy the circuit, and step 3 has
nothing to run on. This is not a defect of the batch: no
non-interactive proof without a setup has a simulator against a
fixed hash at all, and every recursive proof from hashes proves its
soundness across the same gap.

**What closes it, in a model.** An oracle whose queries a proof can
speak about. Chen, Chiesa and Spooner [CCS22, cited by its
abstract] give one, a low-degree encoding of a random oracle,
relative to which transparent proofs exist that "can directly prove
a computation about its own verifier". There the upper prover and
the simulator share the oracle, S's programmed proofs are accepting
for the upper circuit, and steps 1–3 go through as written, given a
transfer proof that is zero knowledge relative to that oracle. The
remaining step is the usual one: the oracle is instantiated by
Poseidon.

**So the claim's standing is:** as strong as recursion's own
soundness claim in this family, by the same heuristic, and no
stronger. Three things it does not cover:

* *The transfer proof's zero knowledge itself.* The library's
  zero-knowledge configuration (blinding rows, salted leaves) is its
  authors' construction; no proof of it was read here, and the
  library is archived.
* *Leakage outside the proofs.* Proving time, which transfers share
  a batch, who handed them to the aggregator and when.
* *An aggregator that keeps the π_i.* It holds proofs the public
  never sees. Zero knowledge says they reveal nothing; it is still
  more than the public has, and a flaw in the transfer proof's
  blinding would be visible to the aggregator first.

### 4.0g A maintained system, first measurement: Plonky3's recursion (v2.14) [measured]

Everything from §4.0a on runs on Plonky2 1.1.0, archived since July
2025, which also panics on a malformed proof (§4.0d). The system
its authors moved to has a recursion library:
`Plonky3/Plonky3-recursion` (at `3a69ba6`, 17 October 2026; "under
active development and hasn't been audited yet"). It offers what
the pool uses: a recursive verifier for its own proofs, N-to-1
aggregation, a zero-knowledge mode, and a circuit builder with
Poseidon2. This section measures its own aggregation example, not
the pool: what one aggregation proof weighs and costs at parameters
comparable to §4.0a's.

Built on the project's server with stable Rust; `recursive_aggregation`,
KoalaBear (31 bits, quartic extension), two proofs into one, two
threads. Its `--security-level` is by its own description
"(conjectured)", a target per error term.

| Target | Blow-up | Aggregation proof | Proved in | Verified in |
|---|---|---|---|---|
| 124 | 4 (the default) | 240–249 KB | — | 14 ms |
| 124 | 16 | 139–148 KB | 21 s | 7–8 ms |
| 124 | 64 | 107–115 KB | 84 s | 7–9 ms |
| 124 | 256 | 88.7 KB | 542 s | 4 ms |
| 240 | 64 | 217–232 KB | 242 s | 11–17 ms |
| 240 | 256 | 165.6 KB | 571 s | 8–12 ms |
| 124, zero knowledge | 4 | 344–346 KB | 33 s | 15–27 ms |
| 124, zero knowledge | 64 | 152–157 KB | 274 s | 7–12 ms |

Goldilocks at the defaults: 298–323 KB, 13 s, 11 ms. At a blow-up
of 256 the second level of the tree was killed at the container's
20 GB in both runs; the sizes in those rows are the first level's.

Against §4.0a's last proofs on Plonky2, at the same blow-up of 256:

| Reading | Plonky2 1.1.0 | Plonky3 recursion |
|---|---|---|
| ≈ 120–124 bits conjectured | 68.9–69.1 KB, ≈ 30 s | 88.7 KB, 542 s |
| ≈ 224–240 conjectured (120 by the Johnson reading) | 123.7–125.4 KB, ≈ 30 s | 165.6 KB, 571 s |

**Reading.**

* *The port is possible and costs about a third more bytes*: 1.3 ×
  at both levels. The carrier arithmetic of §4.0a moves by that
  much: 40 KB more in the envelope takes a batch of 32 at the
  Johnson reading from 1 115 to about 1 430 vB a transfer, still
  under variant A's pair of 1 509.
* *The last proof is the expensive one.* Plonky2's last circuit is
  2^12 rows; this library's verifier circuit is a table of 2^15
  Poseidon2 rows 165 columns wide, and at a blow-up of 256 it takes
  nine minutes and more than 20 GB for two threads. The shape of a
  port is therefore not "the same, re-typed": the high-rate proof
  should be made once, over the smallest circuit that can be had,
  and that circuit here is larger.
* *The numbers are not a like-for-like security statement.* Both
  columns are query-phase targets under a conjecture that has been
  refuted near capacity (§4.0a). KoalaBear's quartic extension is
  124 bits wide, so a target of 240 for the queries does not make
  the whole proof a 240-bit one; the library also offers a quintic
  extension, not run here.
* *Not done here:* the transfer relation in this library's builder,
  its zero-knowledge mode around the transfer and the proof's parser
  against malformed input, for which see §4.0h; the step.

### 4.0h The transfer relation in that library, proved, hidden and verified in a layer (v2.16) [measured]

§4.0g ended on three things not done. This section does them for
the transfer; the step of the chain is still Plonky2's.

**The relation.** The same 2-in-2-out relation as §4.0a (owner's key
a hash preimage, note commitment, nullifier, a path of depth 32,
balance with a fee), written in the library's circuit builder over
KoalaBear with Poseidon2 of width 16 (`experiments/plonky3-transfer`).
What the move changed:

* A circuit value is an element of the degree-4 extension and a
  digest is two of them, 8 KoalaBear elements (248 bits). One
  permutation absorbs 248 bits where Plonky2's absorbs 512, and the
  relation still needs only 92 permutations, because the tag and the
  value share one element.
* The field has 31 bits, so a value is two limbs of 28 bits (56 bits,
  against 62 before) and the balance is checked limb by limb with a
  carry.
* §4.0a's exemption of a zero-value input from the path check did
  not come along: both inputs open under the anchor, so a wallet
  with one note first makes itself a second (a zero-value output is
  allowed). Stricter than §4.0a said, noticed in the review of
  v2.62.
* A private input that only feeds a hash must first enter an
  arithmetic row, or the builder refuses the circuit; naming it twice
  in one row unbalances the lookup argument and the proof then fails
  to verify. Both were met and are noted in the code.

**One transfer, in zero knowledge, and a layer that verifies it**
(two threads, target 124 "conjectured" as in §4.0g):

| Blow-up | Transfer proof | Proved in | Layer over it | Proved in |
|---|---|---|---|---|
| 4 (default) | 233.6 KB | 0.8 s | 335.8 KB | 36–40 s |
| 16 | 146.2 KB | 12 s | 194.6 KB | 91 s |
| 64 | 128.1 KB | 61–167 s | 149.5 KB | 143–283 s |
| 256 | killed at 20 GB | | | |

Without zero knowledge at the default: 147.9 KB in 0.4 s, and a
layer of 244.8 KB in 12 s. A second layer over the first is 341.1 KB
at a blow-up of 4 and 149.9 KB at 64: the layers settle at one size.
§4.0a's transfer proof on Plonky2 is 133 KB in 6–7 s.

**Damaged proofs.** 4 000 copies of a serialised proof, each with a
flipped bit, a random byte, a truncation or a run of `0xff`: 2 155
did not parse, 1 840 were refused by the verifier, none was accepted
and **none panicked**. Plonky2 1.1.0 panics on a damaged compressed
proof (§4.0d), and the follower there has to catch it.

**Reading.**

* *The relation ports, and the library's layer accepts it as it
  accepts its own layers.* The base proof has to carry the tables of
  a layer (the shared Poseidon2 table and the recompose table), or
  the layer rejects its shape.
* *The client gains nothing in bytes and little in time.* At a size
  near Plonky2's (146 KB against 133) the proof takes 12 s against
  6–7; the 0.8 s proof is 234 KB. The client's proof never reaches
  the chain in the batch design, so its size matters only for the
  path to the aggregator; its time does matter.
* *The parser is the clear gain*: an error where Plonky2 panics.
* *Times at the larger blow-ups are rough.* Two runs of the same
  setting differ by almost three times (the server was shared), and
  the jump from 0.8 s to 12 s between blow-ups of 4 and 16, for a
  table of a few hundred rows, is not explained here.
* *Not done:* the chain's step and N-to-1 aggregation of transfers
  in this library; its quintic extension; a blow-up of 256 within
  the memory at hand; any review of the relation.

### 4.0i Transfers as the leaves of the library's aggregation (v2.17) [measured]

The library's aggregation example with its dummy leaf replaced by
§4.0h's transfer, every leaf a different transfer proved in zero
knowledge (`sb_transfer_agg.rs`). Default parameters (blow-up 4,
target 124 conjectured), two threads; a leaf is 238–241 KB in about
a second.

| Transfers | Tree | Root proof | Time for the tree |
|---|---|---|---|
| 2 | one 2-to-1 circuit | 360.1 KB | 61 s |
| 8 | one 8-to-1 circuit | 420.6 KB | 212 s |
| 8 | binary, three levels | 347.5 KB | 278 s (169 + 71 + 38) |

**What this is and is not.** The root says that every leaf proof
verifies. It does **not** carry the leaves' public inputs, so nobody
can read from it which nullifiers and commitments it covers: this is
a measurement of size and time, not yet a batch proof. §4.0a's
Plonky2 batch needed a layer of its own for that (a digest of the
statements).

**The library has the missing piece, and more.** Its guide describes
a second aggregation path in which a parent exports its children's
*statements*: either their ordered concatenation, or, for children
that each state "initial state, final state, count", one statement
of the same width, with the left child's final state tied to the
right child's initial state and the counts added. The second form is
the shape of this study's chain step (§4.0b–§4.0e), as a tree and
not a chain. Neither was run here.

**Reading.**

* *The tree settles near 350 KB at this blow-up*, as §4.0g's dummy
  leaves did (344–346 KB): the transfer as a leaf costs the tree
  nothing visible. A last proof at a high blow-up is still to be
  put on top (§4.0h: about 150 KB at 64, minutes).
* *Eight in one circuit is cheaper in time than the binary tree and
  dearer in bytes* (212 s and 421 KB against 278 s and 348 KB); the
  binary tree's levels can run in parallel, this run did not.
* *Against Plonky2:* the batch of eight there is 130 KB in about
  105 s with its statements bound (§4.0e). Here the tree alone takes
  two to three times as long before the last proof.
* *Next:* statements through the tree: §4.0j.

### 4.0j A batch proof in that library: statements through the tree (v2.18) [measured]

§4.0i's root covered nobody's nullifiers. Here it does
(`sb_batch.rs`): each leaf exports a statement, the library's
trusted 2-to-1 aggregation exports its children's statements in
order, and the root is verified against the list for the whole
batch. Leaves are proved in zero knowledge under the library's
random-codeword configuration and the tree above them under the
plain one, the split §4.0f argues for; two threads, 16 bits of
grinding, queries for about 124 conjectured.

**Eight transfers.**

| Leaf exports | Leaves | Blow-up | Leaf | Level 1 | Level 2 | Root | Tree made in |
|---|---|---|---|---|---|---|---|
| its 14 public inputs (50 elements) | plain | 4 | 248 KB | 429 KB | 566 KB | 893 KB | 213 s |
| the same | plain | 16 | 155 KB | 251 KB | 320 KB | 504 KB | 306 s |
| one hash of them (8 elements) | plain | 4 | 189 KB | 310 KB | 328 KB | 378 KB | 216 s |
| the same | plain | 16 | 120 KB | 182 KB | 192 KB | 218 KB | 329 s |
| the same | **hiding** | 16 | 191 KB, 4.8 s | 183 KB | 194 KB | **221.8 KB** | 286 s |

The root verifies in 11–40 ms. Against it, in every row: the same
list with two transfers swapped, with one element changed, and with
the last transfer cut off are each refused. The library's portable
form of the root (a proof artifact for a verifier built from bytes)
is 3 KB larger.

**What was met on the way.**

* *The proof grows with the statement.* The parent carries its
  children's statements side by side, and 400 elements at the root
  cost about 500 KB at a blow-up of 4. A leaf that exports one hash
  of its public inputs brings the root's statement to 64 elements;
  whoever verifies recomputes the eight hashes from the envelope.
  That is §4.0a's digest layer, placed inside the leaf at the price
  of three more permutations.
* *It still grows*, by about 10 KB and then 26 KB a level at a
  blow-up of 16: at 32 transfers the root would carry 256 elements.
  The library's other composition, with a statement of fixed width
  (§4.0i), needs each leaf to name its place in a chain, which a
  client does not know; it would take a layer of the aggregator's
  over every transfer. Not run.
* *The hiding commitment has a budget.* With tables of 32 rows the
  prover refuses ("HidingBudgetExceeded": too few masked rows for
  what 27–54 queries open), so every table of a hiding leaf is at
  least 1 024 rows. The library checks what Plonky2 leaves to its
  user.
* *An exported extension value needs the recompose table "with
  coefficient lookups"* registered, or the prover has no table for
  it.

**Reading.**

* *This is a batch proof in a maintained library*: zero knowledge in
  the leaves, statements bound in order, wrong lists refused, a
  verifier that can be shipped as bytes.
* *It is not yet a better one.* Eight transfers: 222 KB and 286 s
  here against 130 KB and about 105 s on Plonky2 (§4.0e), which
  also carries the chain's step. The last proof here is at a blow-up
  of 16, Plonky2's at 256; the root alone at a higher blow-up is
  measured below.
* *Not done:* the fixed-width statement; the step; the library's
  quintic extension; any review.

**The root alone at a higher blow-up (v2.19).** The library takes a
configuration per level, so the tree stays at a blow-up of 16 and
only the last level, the one proof that goes on chain, is made
under another: `sb_batch 8 4 27 16 1 1 <root_log_blowup>
<root_queries> <root_pow_bits>`. Hiding leaves, eight transfers, two
threads, queries for 124–128 conjectured bits.

| Root's blow-up | Queries, grinding | Root | Last level: prepared + proved | Verified in |
|---|---|---|---|---|
| 16 (the row above) | 27, 16 bits | 221.8 KB | 9 s + 37 s | 11 ms |
| 64 | 18, 16 bits | **170.4 KB** | 41 s + 222 s | 9 ms |
| 128 | 16, 16 bits | 165.5 KB | 79 s + 309 s | 14 ms |
| 256 | 14, 12 bits | **153.1 KB** | 201 s + 639 s | 20 ms |

The two levels under the root took 235–295 s in these runs (the
server was shared, load about 5). The three wrong lists are refused
in every row; the portable artifact is 2 KB larger; no run met the
20 GB cap.

* *The blow-up buys 50–70 KB and no more.* From 16 to 64 the root
  loses 51 KB for a last level about as long as the tree under it;
  from 64 to 256 it loses 17 KB more and the last level alone takes
  14 minutes. The preparation of the last level is paid once for a
  batch size, the proving on every batch.
* *The floor is near 150 KB in this construction*: §4.0h's layer
  over one transfer came to 149.5 KB at 64, and the root of eight at
  256 is 153.1 KB. With fewer queries the part of the proof that
  does not depend on them shows: the opened values of every table
  of the verifier circuit and the 64-element statement.
* *Against Plonky2*: 153 KB against 130 KB, and about 18 minutes
  against about 105 s. A higher blow-up for the root does not close
  the gap; what remains to try is on the other side — fewer or
  narrower tables in the last level and a statement of fixed width.
  (v2.19 also named the quintic extension here. That was wrong: its
  elements are larger, and it serves a stated full soundness, not
  bytes.)

**Where the root's bytes are (v2.20).** `sb_batch` now prints the
parts of the root, and takes three more settings for the root
alone: the largest folding arity, the length of the final polynomial
and the height of the Merkle cap. Root at a blow-up of 64, 18
queries, folding by 4 as in every run above:

| Part of the root | Two transfers (16 elements) | Eight transfers (64 elements) |
|---|---|---|
| table rows opened at the queries | 43.4 KB (595 columns) | 64.2 KB (883 columns) |
| Merkle paths to those rows | 36.6 KB | 36.9 KB |
| Merkle paths in the folding rounds | 42.5 KB | 40.5 KB |
| siblings in the folding rounds | 6.2 KB | 6.2 KB |
| values at the out-of-domain point | 17.6 KB | 25.3 KB |
| commitments and the rest | 0.5 KB | 0.6 KB |
| **root** | **147.2 KB** | **174.1 KB** |

* *The statement's width costs 27–29 KB between two and eight
  transfers*, all of it in opened columns and point values: 48 more
  statement elements open 288 more columns at every query. The paths
  do not move.
* *Half of the root is Merkle paths* (77–79 KB), though the library
  already shares them between queries in one proof per tree.

**Settings of the last level** (two transfers, blow-up 64):

| Folding arity | Merkle cap | Root | Paths in folding | Siblings in folding |
|---|---|---|---|---|
| 4 | none | 147.2 KB | 42.5 KB | 6.2 KB |
| **8** | none | **135.3 KB** | 30.0 KB | 8.5 KB |
| 16 | none | 143.0 KB | 30.1 KB | 13.9 KB |
| 8 | height 3 | 142.8 KB | 33.0 KB | 8.5 KB |
| 8 | height 5 | 145.7 KB | 29.5 KB | 8.5 KB |

Folding by 8 saves 12 KB; by 16 the siblings take back what the
paths give. A cap makes the root larger: the shared proof already
spends little on the top of a tree, and the cap is paid in every
commitment. A final polynomial longer than one coefficient is
refused ("InputHeightTooSmall") while the batch has a table of one
row.

**Eight transfers with the root folded by 8:**

| Root's blow-up | Root | Last level: prepared + proved |
|---|---|---|
| 64 | **164.3 KB** (170.4 KB by 4) | 35 s + 141 s |
| 256 | **145.5 KB** (153.1 KB by 4) | 170 s + 603 s |

The three wrong lists are refused in both.

* *Reading.* The best root of eight is 145.5 KB against Plonky2's
  130 KB, and of that about 29 KB is the 64-element statement. A
  tree whose every node exports one hash of its two children's
  statements would hold the root at the width of a leaf for any
  batch: by these parts near 135 KB at a blow-up of 64 and, as an
  estimate not a measurement, under 125 KB at 256. The library's
  ready aggregation concatenates statements, so that node has to be
  written as its own circuit: done below.

**A hash of the statements at every node (v2.21).** A node that
exports H(tag, left statement, right statement), two limbs, in place
of the two statements side by side. The library has no such
composition, so it is added to a local copy by
`experiments/plonky3-transfer/hashed-statement.patch` (two files, 75
lines: one more way to install the statement of a trusted
aggregation, built from the library's own hash and recompose
operations). `SB_NODE_HASH=1 sb_batch …` uses it. The verifier holds
the root and the list of the leaves' statements, recomputes the tree
of hashes (seven for eight transfers, three permutations each) and
verifies the root against 8 elements.

Eight transfers, hiding leaves, tree at a blow-up of 16, root folded
by 8, two threads:

| Root's blow-up | Root | Level 1 | Level 2 | Last level: prepared + proved | Whole tree | Verified in |
|---|---|---|---|---|---|---|
| 64 | **119.1 KB** | 179 KB | 174 KB | 17 s + 77 s | about 290 s | 9 ms |
| 256 | **106.7 KB** | 179 KB | 175 KB | 73 s + 318 s | about 590 s | 6 ms |

Two transfers with every level at 16 and folded by 4: 174.1 KB
(184.8 KB with the statements side by side). In each run the root
is refused against the tree of hashes of the list with two transfers
swapped, with one element changed, and with the last transfer
replaced by a copy of the first.

| Part of the root, eight transfers | Blow-up 64 | Blow-up 256 |
|---|---|---|
| table rows opened at the queries | 39.9 KB | 31.1 KB |
| Merkle paths to those rows | 33.9 KB | 31.1 KB |
| Merkle paths in the folding rounds | 19.2 KB | 20.5 KB |
| siblings in the folding rounds | 9.0 KB | 7.0 KB |
| values at the out-of-domain point | 16.3 KB | 16.3 KB |

* *The root no longer depends on the batch size*, and it is smaller
  than the estimate above (135 KB): a node with an 8-element
  statement is also a smaller circuit for its parent to verify, so
  the last level's tables and their folding paths shrink too, and
  the last level is made in half the time.
* *Against Plonky2* (§4.0e: 130 KB, about 105 s for eight): **119 KB
  in about 290 s, or 107 KB in about 590 s.** Smaller by 8 % or by
  18 %; slower by 2.8 or 5.6 times on two threads of a shared
  server. (v2.21 said here that the Plonky2 figure includes the
  chain's step. It does not: see v2.25 below.)
* *What the three refusals show, and what they do not.* The circuit's
  hash and the one computed outside agree (the right list verifies),
  and the verifier binds the root to its statement. That the node
  constrains its output to the hash of exactly its children's
  verified statements rests on reading the patch, which uses the
  targets the library hands over as verified; nobody has reviewed
  it. A leaf's hash and a node's hash are not confused because each
  level has its own verifier key, so the depth is fixed by the key
  the root is verified with.
* *Not done:* the step; the tree at a blow-up other than 16; any
  review of the patch; an upstream proposal of the composition.

**Thirty-two transfers (v2.22).** The same run with 32 leaves and
five levels, root at a blow-up of 64 folded by 8:

| Level | Proofs | Each | Made in |
|---|---|---|---|
| 1 | 16 | 178 KB | 9 s + 477 s |
| 2 | 8 | 172 KB | 6 s + 250 s |
| 3 | 4 | 160 KB | 6 s + 93 s |
| 4 | 2 | 165 KB | 7 s + 46 s |
| root | 1 | **125.3 KB** | 23 s + 89 s |

About 1 000 s for the tree on two threads, 31 s a transfer (36 s a
transfer at eight); the root verifies in 8 ms against 8 elements and
refuses the same three wrong lists.

* *The root's statement, opened rows and point values are those of
  the batch of eight to the byte* (39.9 KB and 16.3 KB). The root is
  still 6.2 KB larger, all of it Merkle paths: 35.3 KB against
  33.9 KB to the rows and 24.9 KB against 19.2 KB in the folding
  rounds. *Settled in v2.24:* it is the shape of the last level, not
  chance. Repeats, same settings:

  | Transfers | Root | Folding paths | Log heights of the root's tables |
  |---|---|---|---|
  | 8 (three runs) | 116.7, 119.1, 119.4 KB | 18.0–19.6 KB | 9, 9, 14, 14, 14, 0 |
  | 16 | 124.2 KB | 24.3 KB | 9, 8, 14, 14, 14, 0 |
  | 32 | 125.3 KB | 24.9 KB | not printed in that run |

  The draw of query positions moves the root by about 1.5 KB either
  way. From 16 transfers on, the root verifies a node whose children
  are nodes and not leaves' parents, one of its tables is half as
  tall, and the folding then has one more height to stop at: about
  5 KB more in paths. So the root is 117–119 KB for eight and
  124–125 KB for 16 and 32, and should stay there for larger
  batches. Padding that table to the height of its neighbour should
  give the 5 KB back; not tried.
* *Time is linear in the count*, as a tree's must be, and it is the
  first level that costs: 30 s a pair on two threads. An aggregator
  with eight cores has room for four such pairs at once; not run.

**The aggregator's key, and what the two envelopes compare (v2.25).**
In §4.0e the proof an envelope carries is the batch's: `pool make`
"proves no step", and the step is proved by whoever follows the
chain. So the 130 KB of Plonky2 and the root here are the same
object, the bytes a batch puts on chain, with one difference: the
Plonky2 batch hashes the aggregator's key with the statements.
Added here: the root node hashes two more limbs after its
children's statements, private inputs of that node, so the root's
statement is H(tag, left, right, key) and still 8 elements. The
patch grew to 102 lines for it (a count of extra limbs, and a
`prove_with_extra`).

| Transfers | Root with the key bound | Last level |
|---|---|---|
| 2 (every level at 16, folded by 4) | 178.2 KB | 9 s + 33 s |
| 8 | **120.6 KB** | 23 s + 103 s |
| 16 | **122.9 KB** | 31 s + 124 s |

Within the spread of the runs without the key (117–119 KB and
124 KB). Refused in each: the three wrong lists, and the right list
under another aggregator's key.

* *Like for like, in bytes on chain:* **121–125 KB against 130 KB**
  for a batch of 8 to 32 hash-only transfers, statements and the
  aggregator's key bound, at a root blow-up of 64; about 107 KB at
  256 (measured without the key). In time to make: 290 s against
  about 105 s for eight.
* *What is still not the same.* Plonky2's last proof is shaped for
  its step to verify (a Merkle cap of height 4, which costs it
  bytes); the leaf's soundness figures are each library's own
  conjecture and not one stated number (§6.1 row 16); the relation
  here has had no review.

**The step in this library: a different construction (analysis).**
§4.0b's chain is cyclic: one circuit verifies a proof of itself, and
a client's proof stays one proof of one key however long the chain.
This library has no such thing. A parent pins its child's
preprocessed commitment as a constant ("trusted" sources), so a
circuit cannot name its own key; what it calls a fixed point is
about table shapes. What it has in place of a cycle is the
state-transition composition (§4.0i): children prove
[state before, state after, count], and a parent checks that the
left's "after" is the right's "before" and adds the counts.

* *A step becomes a leaf*, not a link: it verifies one batch root
  and proves the transition of the pool's state that batch makes
  (notes appended, nullifiers inserted, anchors in the history of
  roots, the sums, the height, the aggregator's note). Nothing in it
  verifies the step before.
* *A follower needs no more than that*: it holds the state and
  checks each step against it, as now.
* *A client's proof of the whole history is a tree of steps*, made
  off chain by anyone. Its key depends on the tree's shape, so the
  shapes have to be fixed: perfect trees of 2^k steps, and a history
  of n steps is at most log2 n proofs, one for each bit of n, where
  the cyclic chain has one. Joining them into one proof needs a
  parent for every pair of heights. Whether that is acceptable for a
  light client, or whether the cycle should be built into the
  library (a child's key as a hashed input, which it does not offer),
  is open.
* *Built in v2.26:* §4.0k. (v2.25 put the step leaf "on the order
  of 2 000 permutations" for eight transfers, counting the nullifier
  tree at depth 32. At §4.0b's kind of depth it is 5 459.)

### 4.0k The step as a leaf of a tree of state transitions (v2.26) [measured]

`experiments/plonky3-transfer/sb_step.rs`, on the same library at
`3a69ba6`, two threads, every level at a blow-up of 16 with 27
queries and 16 bits of grinding. The relation is this experiment's
and nobody has reviewed it.

**What a step proves.** It verifies one batch root of §4.0j (hashed
statements, the aggregator's key at the root) and, over private
inputs, the change that batch makes to the pool's state:

* the transfers it names hash to the root's statement under the
  aggregator's key (the same tree of hashes as the batch's);
* every anchor is a leaf of the history of note roots;
* every nullifier's leaf goes from empty to present in a sparse
  tree of depth 124, keyed by the canonical bits of the four
  coefficients of the nullifier's first limb;
* the outputs, then one note for the summed fees to the
  aggregator's key (its `rho` from the batch's statement), are
  appended to the note tree at the note count;
* the new note root is appended to the history at the step count;
  the height grows by 1 to 2^30.

The state is three roots and three integers, 27 field elements; the
statement is [state before, state after, 1], 55 elements. Every tree
update computes the old root and the new root over one set of
sibling wires. *Left out* against §4.0e's step: mints, burns, the
log and its two sums, a step without a batch. *The starting state is
made up*: its history holds the anchors of the test transfers, which
are notes of no earlier step.

**The hook.** The library's one-child trusted layer re-exports its
child's statement. The patch now adds a variant whose statement a
caller's function defines over the verified child's statement
targets, and a `prove_with_extra` for the private inputs that
function allocates (the patch was then 186 added lines in two
files; 345 in four since §4.0m).
Two things the builder wanted, both found with the prover's lookup
debugger (`sb_step relation <n>` proves the relation alone with it
on): two outputs of the permutation table may not be joined by
`connect` (the joined wire has no creator on the witness bus;
equality goes through a subtraction), and the recursion backend
carries only the recompose table with coefficient lookups.

| | 2 transfers a batch | 8 transfers a batch |
|---|---|---|
| permutations in the relation [computed] | 1 463 | 5 459 (3 968 of them the sixteen nullifier insertions) |
| its private inputs | 1 609 | 6 019 |
| the relation alone, proved and verified | 1.9 s | 8.1 s |
| a step: verifier of the batch root and the relation | 204.6 and 205.6 KB, 36 s each | 213.9 and 215.3 KB, 93 and 57 s |
| a step's verification | 18 ms | 17 and 88 ms |
| two steps merged: [state 0, state 2, 2] | 204.3 KB, 16 s to prepare, 61 s | 206.1 KB, 42 s to prepare, 102 s |
| the merged proof's verification | 10 ms | 21 ms |

(The server ran other work at the time; times within a column vary
by that much.) Refused in both runs: a step's proof against a
statement whose state did not change; the merged proof against
[state 0, state 1, 2] and against [state 0, state 2, 1]. The prover
fails, and no proof comes out, on: a height not above the last; the
first batch offered again on the state it made; the second batch
with the first's private inputs; the two steps merged in the other
order. Outside the circuit the first batch again is refused for a
nullifier already in the set.

* *The pool's logic is the small part.* The relation alone is 8 s
  for eight transfers; the step is one to one and a half minutes,
  nearly all of it the verifier of the batch root, and its size
  barely moves from two transfers to eight.
* *Against §4.0e's step* (eight transfers, with mints and burns):
  9–26 s there against 57–93 s here; the client's proof 125 KB there
  against 206 KB here at a blow-up of 16, which nobody puts on
  chain. A last proof at a higher blow-up would be smaller, as the
  batch root's was (§4.0j); not run.
* *What the merged proof is.* One proof that the state went from
  state 0 to state 2 in two steps, with nothing about which steps.
  A client still needs the tree's shapes fixed and a way to join
  trees of different heights (the analysis above); not built.
* *Done in §4.0l:* mints, burns, the log, a step without a batch,
  a starting state reached by steps, three steps. *Not done:* the
  nullifier set as a sorted list in a tree of depth 32 in place of
  124 levels (it would take most of the 3 968 permutations; not
  tried, and the relation is not what the time goes to).

### 4.0l A chain from an empty state: mints, burns, the log (v2.27) [measured]

`experiments/plonky3-transfer/sb_chain.rs`, the same library, patch
and parameters as §4.0k (a blow-up of 16, 27 queries, 16 bits, two
threads). It takes up four of §4.0k's "not done" items. The relation
is this experiment's and nobody has reviewed it.

**The state** gains the running hash of the log and the sums minted
and burned (two 28-bit limbs each): four digests and seven integers,
39 field elements; the statement [state before, state after, count]
is 79.

**What a step adds** to §4.0k's, for m mints and a batch of n
transfers:

* every mint (a value, a key, a `rho`) is appended to the note tree
  as a note and its value added to the sum minted;
* every transfer comes with a burn (a value and a destination)
  whose hash is the `body` the transfer's proof carries; the burn is
  not above the transfer's fee (a subtraction with a borrow bit,
  both limbs of the difference range-checked) and is added to the
  sum burned;
* the aggregator's note holds the fees less the burns;
* the log becomes H(log, the mints, the batch root, the burns, the
  height).

Whether a mint has a deposit behind it is not the step's to prove:
the log binds the mints for whoever checks the vault, as in §4.0b.

**A step without a batch** is the same relation with n = 0 in a
circuit of its own, with no proof under it. The library's
composition takes it as a child beside a step that has one: the two
children of a state-transition node need not be the same circuit.

**The run.** An empty state; a step of 2n mints; step 1, one mint
and a batch of n transfers spending the minted notes, anchored at
the note root that the first step put into the history, the first
transfer burning 7 000 of its fee of 8 000; step 2, one mint and a
batch spending step 1's outputs. Then (mints, step 1) merged, and
that proof merged with step 2: a tree that leans left, its children
of different heights.

| | 2 transfers a batch | 8 transfers a batch |
|---|---|---|
| the relation alone, one mint and the batch (`sb_chain relation 1 n`) | 1.9 s | not run |
| the step of 2n mints, no proof under it | 188.3 KB, 1.5 s | 201.8 KB, 3.3 s |
| its private inputs | 364 | 1 216 |
| a step with a batch | 224.7 and 222.6 KB, 25 s each | 235.7 and 235.9 KB, 28 s each |
| its private inputs | 1 699 | 6 145 |
| (mints, step 1): [empty, state 2, 2] | 226.1 KB, 13 s to prepare, 48 s | 225.0 KB, 10 s to prepare, 40 s |
| ((mints, step 1), step 2): [empty, state 3, 3] | 223.0 KB, 12 s to prepare, 50 s | 224.1 KB, 10 s to prepare, 42 s |
| verification of a step, of the last proof | 16–18 ms, 10 ms | 11–16 ms, 11 ms |

The final state of the run with eight: 52 notes, 16 000 000 131
minted, 7 000 burned, three steps; the verifier takes these numbers
from the statement.

Refused in both runs. By the verifier: the step of mints against a
larger sum minted; a step against an unchanged state; the last proof
against [empty, state 2, 3], against [empty, state 3, 2] and against
a larger sum burned. By the prover, no proof coming out: a height
not above the last; a burn the transfer did not sign (6 999 for
7 000); step 1's batch on the state it made; step 2's batch with
step 1's inputs; step 2 merged before the first two. With the
relation alone (n = 2): a burn of 8 001 against a fee of 8 000 is
refused when the transfer signed it, and a burn equal to the fee is
accepted.

* *The starting state is no longer made up.* Every anchor in the
  run is a note root that an earlier step of the same chain put into
  the history, and every note spent was minted or made by a
  transfer under a proof in it.
* *Mints, burns and the log cost little.* A step with a batch grew
  from 214–215 KB to 236 KB for eight transfers, the statement being
  24 elements wider; the relation's time is unchanged at two
  transfers.
* *Times against §4.0k are not a comparison.* A step with a batch
  took 28 s here and 57–93 s there for the same batch size; the
  circuit grew, so the difference is the server's other load on the
  two days.
* *A left-leaning merge works and stays flat*: 223–226 KB at every
  merge, 40–50 s each. A follower that extends the chain by one step
  pays one step and one merge, about 70 s at these parameters for a
  batch of eight, beside the batch itself. This is a chain by
  repeated merging, not §4.0e's cycle: each merge is prepared as a
  circuit of its own, and the proof of three steps is refused under
  the key of the proof of two (run at two transfers a batch). A
  trusted layer holds its child's key as part of the circuit (the
  analysis in §4.0k), so the key should change with every length;
  beyond two against three that is read from the library, not run.
  A client cannot hold a key per length: it needs the fixed tree
  shapes of §4.0k's analysis, or a cycle, which §4.0m builds.
* *Two items taken off this list without code (v2.32).*
  *A mint's `rho` and key from a deposit* is not the circuit's work.
  The step already puts every mint's (value, key, `rho`) into the
  log's hash, so whoever checks the vault holds them in the clear:
  the rule "this mint's value is the deposit's, its key is the one
  the deposit names, its `rho` is the hash of the deposit's
  outpoint" is checked there, beside "a deposit is behind it", and
  a step whose log fails it is refused as a step with no deposit
  is. A `rho` fixed by the outpoint makes two notes of one
  commitment impossible, which a depositor could otherwise make
  only at their own loss. The number of mints a step is fixed in
  the key (one, in the runs), so a step without a deposit mints a
  note of value zero; the rule must accept that one (noticed in the
  review of v2.62).
  *The nullifier set as a sorted list* would not shorten a step
  here. The sparse tree costs 248 permutations a nullifier, 992 a
  step at two transfers and 3 968 at eight; §4.0m's node has the
  same table heights at both (2^9, 2^9, 2^15, 2^15, 2^15) and
  nearly the same time (86–93 s and 94–102 s). The step's time is the two verifications in it, not
  the hashing of the state.
* *Not done:* a review of the relation. (The last proof at a higher
  blow-up is in §4.0m.)

### 4.0m A cycle: one verifier key for a chain of any length (v2.28) [measured]

`experiments/plonky3-transfer/sb_cycle.rs`, the same library and
parameters (a blow-up of 16, 27 queries, 16 bits, two threads). It
answers the question §4.0j's analysis left open and §4.0l ran into:
this library pins a child's key as constants, so a chain by merging
has a key for every length. The construction below is this
experiment's, rests on a local change to the library that removes
one of its pins, and no person has reviewed either (a read by this
project's audit session is recorded at the end of the section).

**The change to the library.** A trusted layer allocates the child's
preprocessing commitment as wires and then constrains them to the
child's commitment as constants. The patch adds a two-child node
(`new_cyclic`) that can leave the left child's wires free and hands
them, with the two verified statements, to a caller's relation; and
a way to prove with the left proof read under another verifier of
the same shape (`prove_cyclic`). The right child's commitment stays
a constant. The patch is now 345 added lines in four files.

**The node.** Its statement is
[state before, state after, steps, kd], 87 field elements. It
verifies a left proof under a commitment C on wires and a batch root
under a constant key, and proves §4.0l's step from the left proof's
"state after": the step is inside the node, so there is no separate
step proof and no merge. With one private bit it takes one of two
left children:

* *the base*: H(C) and the left statement's kd both equal a
  constant, the hash of the base circuit's commitment;
* *itself*: H(C) and the left statement's kd both equal this node's
  kd.

kd is a free input, carried up unchanged. **Whoever checks the last
proof checks one more thing: that kd is the hash of the commitment
of the key it verified under.** Then the left child of the last
proof was a proof of the base or of this same circuit carrying the
same kd, and so on down. The steps are counted and the count is
range-checked.

**The shape has to be a fixed point, and it is reached by
iteration.** A node is built over a sample left proof, and the
library takes a later proof in that place only if its shape equals
the sample's, the exact row count of every table included. That is
the library's own check and it is left as it is. A node's proofs
have other row counts than a base's, so the first node does not
take its own proof. The run therefore iterates: a node that does
not take its own proof becomes the next base (its key a constant
in the next node), and the next node is built over its proof.

| Two transfers a batch | Proof | Made in | Tables (log heights) |
|---|---|---|---|
| base 1: the step of mints (a circuit of its own) and batch 1, both keys constants | 240.0 KB | 19 s + 82 s | 9, 9, 15, 15, 14 |
| base 2: base 1's proof and batch 2 | 232.1 KB | 11 s + 53 s | 9, 9, 15, 15, 15 |
| node 1 over base 2's proof | 233.7 KB | 13 s + 84 s | the same |
| node 1 over its own proof | not taken: row counts differ | | |
| node 2 over node 1's proof | 230.3 KB | 22 s + 87 s | the same |
| **node 2 over its own proof** | **232.5 KB** | 86 s | the same |
| **node 2 over that proof** | **231.7 KB** | 93 s | the same |

From node 2 on the chain has one key: the proofs of 6 and of 7
steps verify under the same verifier (26 ms), against
[empty state, state 7, 7, kd] with kd equal to the hash of that
verifier's commitment. The first run, with one base only, stopped
earlier: base 1's proof has one table half as tall as a node's, so
a node built over it cannot take a node's proof at all; base 2 is
there to give the node's heights.

Refused, by the verifier: the last proof against the state before
it, against one step fewer, against another kd, and under the
base's key. By the prover, no proof coming out: the node's own
proof named as the base; the base's proof named as the node's own
with kd the node's key.

**The forgery the last check is for.** The base's proof named as
"the node's own" with kd set to the hash of the *base's* key
satisfies the node's relation: a proof comes out and verifies under
the node's key. Its kd is not the hash of the node's key, so the
check of kd against the key refuses it; and offered as the left
child of a further step with the right kd, the prover fails. Without
that last check the construction proves nothing about what is
below the last step.

**The same at eight transfers a batch (v2.29).** The fixed point
is reached at the same place, node 2, and the figures hardly move:
the batch root is one proof whatever the batch holds.

| Eight transfers a batch | Proof | Made in |
|---|---|---|
| base 1 | 239.2 KB | 10 s + 42 s |
| base 2 | 229.0 KB | 18 s + 77 s |
| node 1 over base 2's proof | 229.9 KB | 20 s + 78 s |
| node 1 over its own proof | not taken: row counts differ | |
| node 2 over node 1's proof | 229.1 KB | 23 s + 106 s |
| **node 2 over its own proof** | **232.1 KB** | 102 s |
| **node 2 over that proof** | **232.3 KB** | 94 s |

Table heights as at two transfers; verification 20 ms; kd equal to
the hash of the key; the same refusals, the same forgery and the
same outcome of it. The times were taken with the server's load
average near 15 on eight cores, the run held to two.

**The proof a client holds: the last node's proof wrapped (v2.30).**
One more layer over the last proof, at a configuration of its own:
it verifies the node's proof under the node's key, a constant in
this circuit, holds the statement's kd to that key's hash, and
exports one hash of [state before, state after, steps] — eight
elements in place of 87, a statement's width being paid at every
query (§4.0j). The check of kd against the key is then inside the
proof: the client verifies under the wrap's key and nothing else.
Two transfers a batch, the wrap folded by 8, the settings of
§4.0j's root:

| The wrap's blow-up, queries | Proof | Prepared + proved | Verified in |
|---|---|---|---|
| 64, 18 | **125.9 KB** (7 steps), 122.1 KB (6 steps) | 19 s + 165 s | 12 ms |
| 256, 14 | **111.8 KB** (7 steps), 110.6 KB (6 steps) | 312 s + 599 s | 31 ms |

Both chain lengths are wrapped under one key. The wrapped proof of
7 steps against the hash for 6 is refused; the forged proof above
(kd the hash of the base's key), which verifies under the node's
key, is not wrapped: no proof comes out. §4.0e's proof in Plonky2
was 125 KB: the size is met at a blow-up of 64 and passed at 256,
at the price of the wrap's time, paid once by whoever hands the
proof to a client, not at every step. The second row was timed
with the server busier than the first (the same nodes took three
times as long in that run).

**Batches of any size under the one key (v2.31).** The node's key
holds the batch's size: the step's circuit takes n transfers. A set
of keys for the right child was the plan; the library's comparison
of shapes (exact row counts) makes that a fixed point over several
circuits at once. What was built is simpler: **a bit a slot.** A
slot is active or a spare. A spare still holds a transfer under the
batch's proof — one of two notes of a tree that is not the pool's,
which any aggregator can make — and the step leaves the state as it
was for it: its anchor is not looked up, the empty leaf is written
over the empty leaf and the count stays, its nullifiers are shown
absent and stay absent, its fee counts as zero (so it burns
nothing). The bits enter the log's hash after the batch root, so a
follower knows which transfers took effect. The transfer's circuit
and the batch tree are not touched; the step's circuit is the same
for every pattern, so its rows and its key are.

Run at two slots a batch, the batches 11, 10, 11, 00, 01, 11, 11
(1 = active): the fixed point is at node 2 as before, and node 2's
one key verifies the steps with batch 00 (over its base), 01 (over
its own proof) and 11 (over that), 230.8–231.4 KB, heights as above.
The relation alone, on batch 10: as applied, satisfied; the spare
named active, refused (its anchor is no past note root); the active
transfer named a spare, refused (the paths are of a tree that took
its outputs). The refusals and the forgery above come out the same.
The times of that run (320–385 s a step) are the server's, which
was at a load of 25 on eight cores, not the circuit's: the step has
n more bits and 4n + 2n multiplications.

The same at eight slots a batch with the wrap (v2.33), the
batches 8, 7, 8, 0, 7, 8 and 8 transfers: one key from node 2 on
(227.4–229.2 KB a step, the heights as above), and the wrap at a
blow-up of 64 gives **122.4 KB** for 7 steps and 125.9 KB for 6
under one key, verified in 23 ms; the wrong step count and the
forged proof are refused as at two. The relation alone on the batch
of seven: satisfied as applied, refused with the spare named active
and with the first transfer named a spare. Times again the loaded
server's.

* *What a spare costs.* A full step whatever the batch holds, and
  n transfer proofs under it, spares included. A chain of mostly
  empty batches wants a smaller n and more steps, not a larger n.
* *What it does not hide.* The bits are in the log: how many
  transfers a step applied is public, as the count already made it.
* *An aggregator can name a real transfer a spare.* That is leaving
  it out: nothing of it takes effect, its notes stay spendable. (A
  spare's nullifiers are shown absent and its burn is zero, so only
  an unspent transfer with no burn can be parked that way; the maker
  of a batch that lacks transfers makes its spares itself. Review of
  v2.62.)

* *What is gained over §4.0l.* One key however long the chain, and
  one proof a step in place of a step and a merge: about 90 s a step
  at these parameters (the server shared), 232 KB for the client's
  proof at a blow-up of 16, 112–126 KB once wrapped (above).
  §4.0e's cyclic step in Plonky2 was 9–26 s and 125 KB; the gap in
  time remains.
* *What the argument rests on.* That the commitment, with the shape
  the library compares, fixes the circuit a proof is of: the tables'
  constraints are the same for every circuit of a shape and a
  circuit lives in its preprocessed columns. That is how the
  library's own trusted layers treat it (they pin the commitment and
  nothing else of the child), but it is read from the code, not
  proved here. And on the hash of a commitment of eight field
  elements into two limbs being collision-resistant.
* *What is fixed in a node's key:* the batch root's key, so the
  number of slots a batch, and the number of mints a step. Batches
  of fewer transfers go under the same key by spare slots (above).
* *A read by the audit session (v2.36).* Another session of this
  project, the one that audits it, read the patch, the relations in
  `sb_cycle.rs` (the node, the base, the wrap, the bit a slot) at
  `1a83bec` and the library at `3a69ba6`, and found no break. What
  it checked in the library: the wires the patch hands to the
  relation are the ones `constrain_constant` pinned — every limb of
  every root of the Merkle cap, the same list
  `to_observation_targets` gives the challenger — so leaving the
  left pin off frees nothing the transcript did not already carry,
  and the hash of them held to kd ties it again; the shape is still
  compared against the sample at proving. It is a read by one
  session, also a model, not a review by the library's authors or
  by a person. What it leaves standing is what stood before: the
  digest's collision resistance and the soundness of the library's
  recursive verifier.
* *From that read, three things made explicit.* The step count is
  range-checked in the base and in the wrap as it was in the node. Re-run
  with the checks in at two slots a batch: one key from node 2 on,
  the wrap 123.6 KB at a blow-up of 64, every refusal as before
  (times on a loaded server, not comparable).
  **A client's obligation:** the wrap's statement is one hash of
  [state before, state after, steps], and "from the empty state"
  holds only if the client computes it with the empty state as the
  state before; a proof verified against another first state says
  nothing about the chain's start. And the hash of a key outside
  the circuit (`key_digest`) must be the one the circuit computes
  over the wires: the run prints that they agree and a wrap would
  not prove if they did not, but a change of the hash's
  configuration has to change both.
* *Not done:* a review by the library's authors or by a person; the
  step's time against the children's configuration (waiting for a
  quiet server: a time taken at a load of 25 says nothing).

### 4.0n Two aggregators on one state: the blocks' order, a wasted bundle, the fee note spent (v2.54) [measured]

§4.0e left two things unshown about the aggregator's pay: the ordering
between aggregators, and the spending of the fee note. `pool race`
(`experiments/plonky2-zk-shrink`, `data/race-8.txt`) plays them out
with the batches' proofs real and the follower's acceptance native
(`check` and `apply_input`; the step proofs that would follow are
§4.0d's and are not made here). Eight transfers a batch, the shared
server, three cores at low priority.

Two sets of sixteen notes are minted at heights 1 and 2. Two
aggregators, A and B, then build on the same state, A over the first
set, B over the second: the users' proofs 34 s a batch, the
aggregation under the aggregator's key 39–40 s, envelopes of 129–130 KB.
The blocks hand the follower A at height 3 and B at height 4:

* **B stands although it was built before A landed.** Its anchor is
  the root after the mints, a past root the step accepts; its
  nullifiers are not A's. Both aggregators are paid, each its own fee
  note of 8 000. Ordering between aggregators with disjoint transfers
  is whatever the blocks say, and nothing is lost to it.
* **What the order does move is positions.** B assumed its outputs'
  places in the tree from the state it built on; A landing first put
  33 leaves before them (A's sixteen mints, sixteen outputs and fee
  note). B's wallet must read its notes' positions from the chain, as
  the follower of §4.0d does; the run checks each of B's outputs at
  its moved position before spending them.
* **A bundle of transfers already landed is refused whole.** C takes
  A's eight transfers, the users' proofs that anyone may bundle, and
  aggregates them under its own key in 37.5 s; the follower refuses
  the envelope at the first nullifier already in the set. Nothing of
  it is applied, its fee note never exists, the 37.5 s paid nothing.
  This is the shape of note 000012's relay hazard (§5.5): an
  aggregator's work can be made worthless by another's landing first,
  and a node cannot tell before the check. Here the refusal costs at
  most the 11 ms an accepted 130 KB envelope takes (the duplicate
  nullifier stops the check early), so the waste is the aggregator's,
  not the follower's.
* **The fee note is spent as any note.** A's fee note (value 8 000,
  key A, `rho` derived from the batch's digest) is the first input of
  a transfer in A's next batch, beside a zero-value note of A's mints;
  the other seven transfers spend B's outputs at their moved positions.
  The follower accepts the batch at height 5 and the fee note's
  nullifier is in the set. The fee note's value was public; the
  outputs it becomes are hidden as any transfer's (§4.0f).

What this does not show: a policy for who aggregates. The blocks' order
decides, the losing bundle's work is lost, and a wallet that gave its
transfer to two aggregators sees it land once. Whether the second
aggregator could be paid something, or the user's transfer could name
its aggregator so that only one may bundle it, is design beyond the
step; the step as it stands makes the race safe for the ledger and
costly for the loser.

### 4.1 What C adds, as analysis

* Note encryption: ML-KEM-768 (FIPS 203) has 1 184-byte encapsulation
  keys and 1 088-byte ciphertexts, "33x larger than compressed ECDH
  points" [cited: ethresear.ch]. Per output: +1 088 bytes in the
  envelope, replacing the 32-byte `pk_eph`; per address: a 1 184-byte
  encapsulation key where today's address is 43 bytes. Two outputs add
  ≈ 2.1 KB to every envelope, small against B's proof but a change of
  the address format and of §5.2's committing encryption: the KEM
  encapsulation cannot be proven in-circuit at a sane cost, so the
  profile would prove only the symmetric part (as Orchard proves
  nothing about its ciphertexts) and lose the in-circuit
  ciphertext-consistency property of §12.1 of the paper, or keep it
  for a symmetric key the recipient derives by other means.
* Ownership: a hash-based key hierarchy (spend key = preimage,
  `ak = PH(ask)`), which this circuit does cheaply (one Poseidon), but
  diversified addresses as designed depend on an elliptic-curve
  `DiversifyHash`; a post-quantum address is a (KEM key, hash key)
  pair with no diversifier, so address unlinkability must be bought
  by fresh keys, as Tachyon buys it by out-of-band delivery.
* The boundary stays Bitcoin's (§5).

### 4.1a What post-quantum note encryption does to the batch (v2.10) [computed]

§4.0a's table carried today's 508-byte body per transfer. The same
arithmetic with ML-KEM-768 ciphertexts (FIPS 203, 1 088 bytes) in
place of the two 32-byte ephemeral keys: a body of 2 620 bytes, 528
vB more per transfer, which no batch divides.

| Batch, security | Today's body | Two KEM ciphertexts | One KEM ciphertext |
|---|---|---|---|
| 8, Johnson | 4 026 vB | 4 554 vB | 4 290 vB |
| 32, conjectured | 745 vB | 1 273 vB | 1 009 vB |
| 32, Johnson | 1 115 vB | 1 643 vB | 1 379 vB |
| 64, Johnson (estimated) | 671 vB | 1 199 vB | 935 vB |
| 100, Johnson (estimated) | 493 vB | 1 021 vB | 757 vB |

Per transfer, for the one envelope; rows 64 and 100 take a proof of
125.4 KB as constant, which §4.0a's runs support to within 2 %.
Variant A's pair today is 1 509 vB, with curves throughout.

What follows:

* **The ciphertexts become the bill.** At 32 transfers they are
  69 KB against a proof of 125 KB; from about 58 transfers on they
  are the larger part. Batching answers the proof and does nothing
  for them: the floor is 705 vB a transfer however large the batch,
  1.6 × today's 447.
* **The batch has a ceiling.** A standard transaction is at most
  100 000 vB. With two ciphertexts a transfer that is reached at
  about 97 transfers; with today's body, at about 380.
* **Full post-quantum privacy still passes the gate, and at 32
  transfers costs about what variant A costs now** (1 643 against
  1 509 vB at the Johnson reading; 1 273 at the conjectured one).
* **An output to oneself needs no encapsulation.** A wallet can
  encrypt its change under a key it derives from its own secret. If
  every transfer has the shape "one ciphertext to a recipient, one
  output to self", the body is 1 564 bytes and the third column
  applies. The price is a fixed shape: a transfer to two outside
  recipients becomes two transfers, and the shape must be uniform or
  the length says which output is the change.
* ML-KEM-512 (768-byte ciphertexts) would give 1 483 vB at 32,
  Johnson; the study's level elsewhere is the 768 parameter set, and
  §5.3's lattice result argues against going lower.

Not computed here: whether the encapsulation can be bound to the
note in the relation (§4.1's open point), and what a hybrid with the
curve costs (one more 32-byte key per ciphertext: nothing at this
scale).

### 4.1b Notes and addresses designed and run (v2.37) [built]

§4.1 and §4.1a priced note encryption; this section designs it for
the hash-only relation and runs it. `experiments/plonky3-transfer/
sb_note.rs` is §4.0h's transfer with three changes inside the
relation and a wallet's side outside it. An experiment, unreviewed;
its keys come from a toy generator.

**What the relation lacked.** As it stood, `cm = H(value, pk, rho)`
with `rho` computed from the transfer's public nullifiers: nothing
in the commitment was unknown to someone who holds the address. Such
a party could test a guessed value against every commitment on chain
and find the payments to that address. And `nf = H(sk, rho)` made
the key that sees a spend the key that spends.

**The relation now.**

    auth = H(5, s), nk = H(6, s)      s spends
    pk   = H(1, auth, nk)             the address's hash half
    rcm  = H(7, seed)                 randomness of the commitment
    pad  = H(8, seed, rho)
    cm   = H((2, v_lo, v_hi), pk, rho, rcm)
    nf   = H(3, nk, rho)
    cv   = (v_lo, v_hi, 0, 0) + pad[0]     public, one limb an output

* *Keys.* `s` spends. `(auth, nk)` with the KEM's decapsulation key
  sees incoming notes and names the nullifier of each when it is
  spent; it cannot spend. The decapsulation key with `pk` sees
  incoming notes only. A payer knows `pk` and `rho` of what it sent
  and cannot compute the nullifier.
* *Delivery.* An address is an ML-KEM-768 encapsulation key (FIPS
  203, 1 184 bytes) and `pk` (8 field elements). The payer
  encapsulates to the key; `seed` is a hash of the 32-byte shared
  secret; an output carries the 1 088-byte ciphertext and `cv`. No
  other symmetric ciphertext and no tag: `rho` is public, `rcm` and
  the pad follow from `seed`, and the value is `cv` minus the pad.
* *What the relation proves about delivery.* That `cm` is committed
  with `rcm = H(7, seed)` and that `cv` hides the committed value
  under `H(8, seed, rho)`: whoever learns `seed` learns the note.
  The body hash, a public input, covers both ciphertexts and both
  `cv`.
* *What it does not prove:* that the ciphertext carries `seed` to
  the recipient's key. An encapsulation inside a hash-based circuit
  is not attempted. A payer can therefore commit a note its
  recipient will not find; the value is then out of the payer's
  hands and not in the recipient's.
* *A payer's disclosure in its place.* ML-KEM's encapsulation is a
  function of the key and 32 bytes. A payer who reveals those bytes,
  the address and the value lets anyone repeat the encapsulation,
  compare the ciphertext with the one on chain and open the
  commitment. So "this output paid that address this value, and the
  address could read it" is checkable by a third party, for one
  output, at the price of that output's privacy. The swap, where a
  payment may be disputed, is where this matters.
* *Scanning.* One decapsulation and four hashes an output for each
  KEM key held. ML-KEM answers a ciphertext not meant for the key
  with a pseudorandom secret and no error, so the test is the
  commitment.

**Run** (Plonky3-recursion at `3a69ba6`, the library's default
configuration, `ml-kem` 0.3.8; the server was under others' load, so
times are indications).

| | §4.0h's relation | with the changes |
|---|---|---|
| Poseidon2 permutation rows | 92 | 116 |
| Tables' log heights | 5, 2, 8, 7, 2 | 6, 2, 8, 7, 3 |
| Proof, default configuration | 266 310 B | 266 417 B |

* B's key finds output 0 and its value, A's key the change; each
  finds nothing in the other's output.
* One bit of a ciphertext flipped: the recipient finds nothing, and
  the body hash is no longer the proof's.
* A's viewing key, without `s`, names both nullifiers the transfer
  publishes.
* The disclosure of output 0 is accepted; with other bytes, another
  value or another address it is refused.
* Outputs exceeding inputs by one: no witness. A `cv` that is not
  the committed value under the pad: no witness.
* 2 000 outputs of others scanned with one key: 64 and 257
  microseconds an output in two runs, none taken for its own.

**What follows.**

* The largest table keeps its height, so the leaf's proof does not
  grow; 24 more permutations a transfer is what the batch pays in
  proving.
* **In the batch and the cycle (v2.38).** `sb_cycle.rs` now runs
  this relation. A transfer's statement is 18 limbs for 14: the two
  `cv` and a digest of its two ciphertexts, which the relation does
  not open and the batch's root carries into the log. A mint's note
  and the fee note are public and take zero for `rcm`. No KEM runs
  there: the maker holds both sides and derives the seeds; delivery
  is `sb_note.rs`'s. At two slots a batch, §4.0m's configuration,
  with spares: one key from node 2 on (229.6, 231.4, 233.0 KB),
  every table at the height it had, the wrap 124.6 KB at a blow-up
  of 64 (123.6 before), the same refusals and the forged proof not
  wrapped. Times on a loaded server, not compared.
* §4.1a's price stands: the ciphertext is the cost, and this design
  adds 16 bytes an output to it. Its table is not recomputed here.
* **Through blocks, with a wallet reading them (v2.39).**
  `experiments/plonky2-zk-shrink`, `kpool.rs` and `note.rs`: §4.0e's
  pool with this relation in Plonky2 and the ciphertexts in the
  envelope. A transfer's statement is 27 field elements for 25 (the
  two `cv`); its body hash opens to the burn and to a digest of its
  two ciphertexts, which the follower recomputes from the envelope's
  bytes. Eight transfers a step, three envelopes, the regtest node
  of §5.1f (the draft code at `4c336d6`), P2MR and SHRINCS:

  | | |
  |---|---|
  | envelopes | 1 159 bytes (16 mints), 146 011 and 148 891 bytes (16 mints, 8 transfers, 17 408 bytes of ciphertexts) |
  | reveals | 36 757 and 37 477 vB, each relayed, mined and read back |
  | a transfer | 4 615–4 705 vB, commit and reveal; 4 059–4 129 without the ciphertexts (§4.0e): 556–576 more, as §4.1a computed (528, before the masked values and the digest) |
  | step circuit | 24 251 gates (24 235 before); steps proved in 76, 36 and 33 s on the loaded server |
  | follower, no secret | its state equals the maker's: 82 notes, minted 800 000, burned 7 000 |
  | client's proof | 124 986 bytes, 12 ms: unchanged |
  | a wallet with its viewing key only | each of two finds 24 notes, 16 of them spent since, and a balance of 388 500: the maker's count; 49–66 microseconds an output tried |

  The two balances, the 7 000 burned and the 16 000 of fees are the
  800 000 minted. Skipped by the follower, beside §4.0e's seven
  variants: one bit of a note's ciphertext changed; one bit of a
  masked value changed. A step forced on the replay has no proof.
  The wallet reads the envelopes and no proof: that an envelope was
  applied is the follower's word or the client's proof.
* *Addresses do not diversify.* Two addresses that must not be
  linked need two KEM keys, and a wallet then scans with each: the
  cost is the number of keys times the number of outputs. The Zcash
  draft "Xiphos" (pull request 1499 in `zcash/zips`, open, last
  changed 13 December 2026) is a lattice KEM whose public key
  diversifies under one secret, 992-byte keys and 1 088-byte
  ciphertexts; it is a draft and not a standard, and is not used
  here.
* *Whether a ciphertext names its key.* Anonymity of Kyber and of
  hybrid encryption from it is proved in the quantum random-oracle
  model (ePrint 2022/1696) [cited]; this study has not checked the
  result against ML-KEM as standardised.

* **Reviewed (v2.62).** Two readings of the code against this
  section and §4.0k–§4.0n, made independently of its author and of
  each other, with the library's pinned checkout at hand, nothing
  run: one of the relation (`sb_note.rs`), one of the step and the
  cycle (`sb_cycle.rs`). Neither found a way to create value, spend
  another's note, spend a note twice, open a note not under the
  anchor, or alter a statement the inner proofs were verified
  against; neither found a leak beyond the ones stated above. What
  they found, and what was done:
  * *The demo verified without its statement.* `sb_note.rs` called
    the verifier with the proof alone, so it proved "a valid
    statement exists", not "this one", and every refusal §4.1b
    reports ("no witness") was the runner's on an inconsistent
    witness, not the verifier's on a dishonest prover. The batch
    and the cycle always verified against the statement through
    the Statement table. The demo now does too, and then hands the
    same proof a statement with one coefficient changed (a
    nullifier, an output's `cv`, the fee), each refused by the
    verifier ("attached Statement values differ from the caller's
    expected statement"). With the Statement table and the split
    recompose tables the batch's leaf already had, the demo's proof
    is 448 910 bytes at the default configuration (266 417 above,
    without them); the batch's and the cycle's figures are not
    touched.
  * *The relation's tags and the step's overlapped.* The step's fee
    note's `rho`, log and burn used tags 6, 7, 8, the relation's
    `nk`, `rcm` and pad; every use has a fixed length, and no
    exploit was found (the one collision lets an author expose its
    own output's value), but the spaces are now disjoint (15, 16,
    17). The cycle builds with them and is not re-run: a tag
    changes digests, not sizes.
  * *Where soundness rests.* Both inputs' paths and all the
    relation's hashes live in one Poseidon2 table, and that a hash
    row's initial state is the fixed one is pinned by the library's
    commits of 16 October 2026 (`58fc58d`, the empty lanes of a
    sponge start; `537fc01`, the Merkle direction bits); the pin
    `3a69ba6` of the day after carries both, and every Plonky3 run
    of this study is at that pin. Before them, a spender could pick
    the sponge's capacity and have 2^248 nullifiers for one note.
    Named here so that a move of the pin keeps them.
  * *Said to be the relation's, enforced by the step.* Two inputs
    of one transfer may be the same note (one nullifier twice);
    the relation proves it, the step's nullifier set refuses it,
    as it refuses the same nullifier in two transfers. The set is
    keyed by a nullifier's first limb (124 bits), so a note whose
    nullifier shares a first limb with an earlier one cannot be
    spent: a 2^62 birthday over the whole set.
  * *Documentary:* the three notes above in §4.0h, §4.0l and
    §4.0m; the body hash is not opened by the relation (the
    follower recomputes it and the proof's public input binds it).
  * *Not reviewed:* the library's recursive verifier and that a
    preprocessed commitment with the shape fixes the circuit, both
    declared assumptions (§4.0m); the library's Merkle verifier
    against the maker's tree beyond the runs' agreement. Negatives
    not exercised: a wrong spending key, a wrong path, the same
    note twice, a limb of 2^28, a wrong output `rho`.

  A reading by this project's own hands, recorded as such; it is
  not the review a backend needs before a product carries it.

Not done: that review; a memo; a hybrid with the curve; an output to
oneself without an encapsulation (§4.1a's third column), which needs
a uniform shape; a payer's disclosure checked against a block; a
wallet that also checks the client's proof.

## 5. Question 3: aiming at a post-quantum Bitcoin

### 5.1 The taxonomy, as of 30 October 2026 [cited]

**(i) Soft forks to Bitcoin itself.**

* **BIP-360, Pay-to-Merkle-Root (P2MR).** Draft, merged into the BIPs
  repository on 11 February 2026; SegWit version 2 (`bc1z…`), Taproot
  without the key path. It protects against "long exposure attacks"
  only and says itself that "protection against … short exposure
  attacks … may require the introduction of post-quantum signatures in
  Bitcoin. We … intend to offer a separate proposal"; "we are currently
  researching options for the potential proposal of post-quantum
  signature algorithms". A Bitcoin Core pull request (#35107, April
  2026) wires validation, policy and wallet support; no activation
  mechanism has been agreed. [cited: bip-0360.mediawiki, Core PR
  #35107, news reports]
* **BIP-361, Post Quantum Migration and Legacy Signature Sunset.**
  Draft, informational, "Requires: TBD Post Quantum Signature BIP";
  Phase A forbids sending to quantum-vulnerable addresses, Phase B
  encumbers ECDSA/Schnorr spends "by a well-publicized flag-day five
  years after activation". [cited: bip-0361.mediawiki]
* **OP_CAT (BIP-347) with Lamport/WOTS.** Hash-based one-time
  signatures in tapscript; BIP-360's own related-work section notes
  they "are one-time signatures … a significant security downgrade" for
  everyday use, and that a Taproot commitment with a key path would
  not be quantum resistant anyway. [cited: bip-0360.mediawiki, BIP-347]
* Signature sizes that any of these would put in witnesses: ML-DSA-44
  2 420 B, ML-DSA-65 3 309 B, ML-DSA-87 4 627 B, SLH-DSA-SHA2-128s
  7 856 B [FIPS 204, FIPS 205], against 64 B for BIP 340.

**(ii) No-fork demonstrations on Bitcoin mainnet.**

* **StarkWare / "Quantum Safe Bitcoin" (Avihu Levy).** A spend
  confirmed in block 964 199 on 26 August 2026 by "signature grinding":
  "brute-forcing millions of candidates until one has a shape that does
  not expose the public key material"; ≈ 3 100 GPU-hours, ≈ $320 of
  compute later recomputed to $67, and non-standard: "it had to be
  handed straight to a miner willing to accept it". [cited: The Block,
  Cointelegraph, Forklog]
* **QuFi Network.** An external verification layer: "separates
  verification from settlement, using a decentralized network of nodes
  to validate transactions with post-quantum cryptography before they
  are settled"; uBTC on Bitcoin Testnet4, ML-DSA-65, SLH-DSA, ML-KEM-1024;
  "without requiring changes to existing blockchain settlement
  networks". The quantum resistance lives in the node network's
  policy, not in Bitcoin's rules. [cited: Cointelegraph, 4 Sept 2026]
* **Fireblocks / "Post-Quantum Bitcoin" (PQB), 1 December 2026
  (v1.0).** The same idea made cheaper, and live: an open-source
  transaction format that "runs under the consensus rules Bitcoin
  enforces now, so it needs no soft fork". The lock commits to a table
  of hashed one-time secrets (153 in the example); a spend reveals
  some of them (20), bound to the transaction by Binohash's
  introspection in Script and by three hash puzzles of about 2^46 GPU
  tries each, and carries an ordinary ECDSA signature as well: "a
  forger needs both". Claimed: NIST level 1 (2^128 classical, 2^64
  with Grover, after seeing the spend); a 4 696-byte locking script
  against QSB's 9 923; "about $3 of GPU grinding per spending
  transaction, against $59". Like QSB it is valid but non-standard:
  "ordinary nodes won't pass them along", and inclusion goes through a
  miner that takes them directly (MARA's Slipstream). Spends are on
  mainnet. The post calls a soft fork "the best long-term fix". No BIP,
  specification or audit is linked; the security argument is in a
  whitepaper this study has not read. [cited: fireblocks.com blog,
  1 December 2026; `fireblocks-labs/pqb`]

**(iii) Separate chains derived from Bitcoin Core.**

* **Bitcoin Quantum (BTQ Technologies, bitcoinquantum.com).** A Core-
  derived fork (`btq-ag/btq-core`, MIT, releases v0.3.0-testnet … v0.5.0-
  testnet, 20 August 2026) with ML-DSA in place of ECDSA, BIP-360 P2MR
  addresses (`tbtq1z…`) implemented in March 2026 with wallet RPC
  support, a public permissionless testnet since 12 January 2026 (> 50
  miners, > 200 000 blocks by March), "Phase 03 (Mainnet): Upcoming".
  Block parameters differ by source and date: 64 MiB blocks in the
  January announcement, "8 MB" and "1 min" on the site in August. No
  bridge to Bitcoin and no privacy feature is described. [cited:
  bitcoinquantum.com, The Quantum Insider, Cointelegraph, GitHub]
* **qBTC (qb.tc).** "The world's first quantum-safe sidechain for
  Bitcoin", ML-DSA-87 for every transaction, `bqs1` addresses, a
  "failsafe bridge" whose mechanism is not described, Jameson Lopp as
  advisor, chief architect Christian Papathanasiou (also a BIP-361
  author); a public testnet since 2025; the site renders only in a
  browser, so its whitepaper could not be read by this study. [cited:
  news.bitcoin.com, search summaries]
* Smaller forks exist (e.g. `beartec-jpg/QuantBTC`); none claims a
  shielded layer.

**(iv) Not Bitcoin, but the reference for "Zcash properties".** Zcash
itself: quantum-recoverable wallets announced for June 2026, "full
transition to post-quantum cryptography over the next 12 to 18 months",
Tachyon removing in-band note delivery. [cited: §1]

### 5.1a Bitcoin's proposals, as of 3 December 2026 (v0.2) [cited]

BIP-360 is still a Draft at version 0.12.1, last edited on
2 December 2026 (typographical fixes); BIP-361 is still a Draft. No
post-quantum signature BIP has been merged and no activation mechanism
is agreed. Nothing in §5.1 (i) has moved in a way that changes §5.3.
[cited: `bitcoin/bips`, bip-0360.mediawiki and bip-0361.mediawiki
headers and history]

### 5.1b The joint statement of 3 December and what prompted it (v0.4) [cited]

**The statement.** On 3 December 2026 nine Bitcoin developers (Antoine
Poinsot, Cory Fields, Greg Sanders, Jonas Nick, Matt Corallo, Michael
Ford, Murch, Pieter Wuille, Tim Ruffing), signing as individuals,
published a joint statement on Delving Bitcoin (topic 3166, posted by
Pieter Wuille): post-quantum signatures are their top priority; they
"intend to draft a set of proposals by the end of January 2027 for
transacting safely on Bitcoin without relying solely on elliptic curve
cryptography", including "a post-quantum signature scheme, its
integration into Bitcoin Script, and at least one new output type";
adoption "will depend on Bitcoin's users like any other proposal"; and
"We are not aware of any concrete attacks, and have no non-public
information". It is a plan to draft, not a draft: on 4 December
BIP-360 is still a Draft at 0.12.1 (last edit 2 December), and no
signature BIP is in `bitcoin/bips`. The work it builds on is public:
the SHRINCS working group's draft tapscript version with a 6 KB stack
element limit, and Bitcoin Core PR #36721 (reference-counted stack
elements), discussed on Delving Bitcoin topic 3128 from 27 November.

**What prompted it.** The statement cites "the discoveries referred to
by the US government on December 2nd". Read at the primary sources:

* The Cryptography Incident Review Group's assessment of 30 November
  ("Initial Assessment of Anthropic's Findings on Lattice
  Cryptography", cirg.org/statements/1) describes a *quantum*,
  quasi-polynomial-time algorithm for certain module-lattice problems
  (some versions of Ring- and Module-LWE), with no improvement in
  classical attacks and none on unstructured lattices; for ML-KEM and
  ML-DSA it "requires vastly more computation than the best previously
  known attacks" and "falls far short of compromising the current NIST
  standards". The papers and a Lean formalisation are public
  (`anthropics/formal-math`, `lattices/`), and say the results are
  asymptotic and not practical for those parameter sets.
* The NSA advisory and press release of 1–2 December, and a joint
  statement of eight technology companies of 2 December, urge an
  immediate move to the NIST post-quantum standards. The NSA documents
  could not be read by this study (the servers refused automated
  reads); their content is known here only through press quotes, which
  name no curve and no algorithm.

**What it means here.** No source claims a new attack on elliptic-curve
discrete logarithms, classical or quantum; §1's surfaces and their
assumptions are unchanged. (As read on 4 December. A statement of
5 December and the reading Bitcoin's developers gave it are in §5.1c.) The finding concerns structured lattices,
which this project does not use; it is an argument for the hash-based
line of B (§2, §4) over a lattice-based one, and for keeping lattice
schemes out of the commitment of a successor unless hybrid.

**The reach of the finding, read again (v1.0).** The assessment is
narrower than "lattices" and narrower than the news. It covers
"certain module-lattice problems, including some versions of Ring- and
Module-LWE", by a quantum algorithm whose running time is
quasi-polynomial in the ring degree n for a fixed rank k; ML-KEM and
ML-DSA raise their security by the rank with n = 256 fixed, which is
why the attack "requires vastly more computation than the best
previously known attacks" on them. It names two standards, ML-KEM and
ML-DSA. It does not discuss Module-SIS, NTRU, FN-DSA, SLH-DSA, HQC,
any proof system or any zero-knowledge argument; it reports no
classical improvement and no quantum attack on unstructured lattices.
Its recommendations are to continue the transition, to "choose the
highest security level each application can support", to use "hybrids
that combine schemes based on different mathematical foundations", to
design "agile systems so that individual schemes can be replaced
quickly", and for standard bodies to add "public-key cryptosystems
based on diverse designs, even at some cost in efficiency". For this
study: the lattice proof systems of §2.4 (Module-SIS over small rings
of high rank) are neither named nor cleared by it; the two properties
it recommends, hybrids and agility, are the ones the family boundary
of §6 item 6 exists for. Bitcoin's
timeline (§5.3) moved from "no plan" to "drafts promised for January
2027"; question 3's answer stays: a venue for a drill, not a target,
until an output type exists on Bitcoin's own signet.
[cited: delvingbitcoin.org topics 3166 and 3128; cirg.org/statements/1;
github.com/anthropics/formal-math; `bitcoin/bips`; press reports of the
NSA advisory (The Register, CBS News, Al Jazeera, 2–3 December)]

### 5.1c Bitcoin's design of 7 December, and the claim it answers (v2.63) [cited]

Read at the sources on 9 December 2026: the Delving Bitcoin topics
3338 (the design and its first 100 posts), 3288 (leaf versions) and 3454
(signature sizes); the SHRINCS specification at the commit the design
links; BIP 360's text; the joint statement of two laboratories; and
(v1.6) the NSA's advisory and the two government press releases of
2 December, from copies the owner downloaded at the publisher. Not
read: the mailing-list post on Tripwire.

**The design.** Ten developers (the nine of §5.1b's statement and one
more), posting as a group, gave "a concrete high level design" ahead of
the BIP drafts with code they promised for January. It is not a BIP and
names no activation.

* *One new output type*: "an output type that commits to the root of a
  Merkle tree of scripts (like P2MR), with two different leaf versions
  available"; a single new segwit version, no key path, as many leaves
  as a wallet wants.
* *Two leaf versions.* PQC leaves take SHRINCS, a hybrid SHRINCS+P-521,
  or (added on 8 December) SHRINCS+P-521+secp256k1. ECC leaves take
  P-521, or (same edit) P-521+secp256k1. No leaf takes secp256k1 alone.
  The split by leaf, instead of by opcode, is argued in topic 3288: a
  script that mixes the two kinds has no clear meaning once one kind
  is disabled.
* *ECC leaves are expected to be disabled.* "ECC leaves may be disabled
  in a later soft fork if/when funds secured solely by P-521 are at
  imminent risk of being stolen", an expectation written into consensus
  by a Tripwire on a P-521 point; "wallets must provide a SHRINCS
  spending path". Of the Tripwire its author says it "is not intended
  as a security feature".
* *Existing outputs are out of scope*: "We do not take a stance as a
  group on the orthogonal question of 'freezing' or burning vulnerable
  coins."
* *ML-DSA is declined*: after "the recent breakthrough in lattice-based
  cryptography", "picking a system and parameters for it today that we
  expect to be secure long into the future feels impractical".
* *SHRINCS* [cited: the specification at commit f6ec72b]: hash-based,
  SHA-256 only, NIST category 1 ("128 bits of classical and 64 bits of
  quantum security"), with "a work-in-progress security proof". A
  48-byte public key. Two ways to sign under it: stateless, 5 777
  bytes, by FIPS 205's algorithms under a parameter set that is not one
  of FIPS 205's (a budget of 2⁴⁰ signatures a key instead of 2⁶⁴);
  stateful, 548 to 4 619 bytes, the smallest for the first signatures
  of a key whose signer keeps count. Verification costs up to 2 792
  SHA-256 compressions, against about 127 equivalent for BIP 340 by the
  specification's own benchmark.
* *Not said yet*: the opcodes, the signature hash, any change to the
  witness discount, the leaf-version numbers, the stack-element limit,
  P-521's signature format.

BIP 360 itself moved to 0.13.0 on 4 December (a tree of one leaf is
executed again; 0.12.0 had made it anyone-can-spend) and is still a
Draft. The one-leaf P2MR output of `RUNS.md` (8 December) is that case.

**The claim it answers.** This is new since §5.1b. On 5 December two
laboratories published a joint statement: testing unreleased models,
each "separately found weaknesses in some of the cryptography that
protects the internet. The weaknesses are in the underlying mathematics
and have always existed. These findings do not affect NIST's
post-quantum standards and they aren't an immediate threat to the
public"; they are "unrelated to" the lattice papers of §5.1b; the
methods are not published. The statement names no primitive. The
design reads it as about elliptic curves of Bitcoin's size: confidence
in "secp256k1's ECDLP, seems to be eroding today", the proposal
addresses "immediate concerns about the security of 256-bit elliptic
curves", and it plans for "a scenario where secp256k1 security is
weakened through classical cryptanalysis". That is the developers'
reading, not a published result. In the thread nobody shows a break;
one participant sums up the two primary documents as recommending the
move to post-quantum cryptography while "neither proves that 256-bit
curves are uniquely broken while 521-bit NIST curves remain safe";
another would deploy no new curve "until the attack's severity is at
least proven". The choice of P-521 is the most contested part of the
design.

**What the government documents say (v1.6).** §5.1b knew them through
press quotes only. Read now, they name no attack and no algorithm
broken either:

* The NSA's press release (2 December): laboratories disclosed "recent
  discoveries that impact the security of some cryptographic systems
  currently in use. This threat, alongside the existing concerns about
  quantum computing, presents a significant threat". The discoveries
  are set beside quantum computing, not under it.
* The joint statement of three agencies (same day): the assessment is
  that the advances "do not present an immediate and widespread threat
  to that cryptography".
* The advisory ("Immediate Actions to Push Toward Post-Quantum",
  PP-26-4956, version 1.0, 7 pages) is a list of actions. Its
  inventory step asks to record "algorithms not approved in CNSA 2.0
  or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521
  for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups,
  pairing-based cryptography)"; its TLS step asks for "removing all
  weaker elliptic-curve and deprecated DH options"; where
  post-quantum algorithms are not yet available it accepts "the
  strongest approved classical options" as an interim, which its
  appendix gives as P-384 and 3072-bit RSA and Diffie-Hellman. Its
  post-quantum signature is ML-DSA-87; its hash is SHA-384 or SHA-512.

What that does and does not show. The list of what to flag is the
suites' own boundary: the appendix dates the P-384 requirement to
2016, and its tables hold no pairing-based scheme, so the list by
itself is not news about what was found. What is consistent with the
developers' reading is the interim advice: larger classical
parameters remain acceptable for now, smaller curves are to be
removed, and the threat is described as other than the quantum one.
That is the ground P-521 stands on, and it is an inference. For this
stack the two flagged classes are exactly its two: curves of about
255 bits (Pasta, Jubjub, secp256k1) and pairings (BLS12-381 in the
paper's family). And the two chains part ways on the document itself:
Bitcoin Quantum's ML-DSA-87 is this suite's signature, while Bitcoin's
design declines it for SHRINCS, whose 128-bit hashes over SHA-256 are
not in the suite.

**What it means here.**

1. *A second threat, if the reading is right, and it is not a quantum
   one.* §1 and §1.3 are written for Shor's algorithm. A classical
   weakening of discrete logarithms on curves of about 256 bits would
   reach the same surfaces, with no machine to wait for: soundness of
   variant A's proofs and of the replay proof (discrete logarithms on
   Pallas and Vesta, 255 bits), note encryption and address keys
   (Pallas; Jubjub in the paper's family), and the boundary
   (secp256k1). Whether it reaches the pairings of the paper's family
   (BLS12-381) nobody can say from what is public; neither can anyone
   say how much is lost. §1.3's order of urgency, privacy before
   soundness, rested on soundness failing only "on the day the machine
   exists"; under this reading the two are not ordered. Nothing here
   can be checked and nothing in the code changes on a reading; the
   families are labelled pre-quantum (§6 item 6) and that label now
   also stands for "rests on 255-bit curves".
2. *Bitcoin's hedge has no counterpart in this layer.* Bitcoin can add
   a larger standard curve beside a hash-based scheme. Halo 2's
   recursion needs a cycle of curves, and Pasta at 255 bits is the one
   in production; a larger cycle is not a parameter change but a new
   proof stack. For this layer the hedge against both threats is the
   same one: B on hashes (§4), including the replay step (§6 item 7).
   The developers chose as §5.1b argued: hashes, not lattices.
3. *The venue's signature is not Bitcoin's.* Bitcoin Quantum signs
   with ML-DSA-87; Bitcoin's own design declines ML-DSA. What v1.4
   sized (§5.2, a wallet of our own on that chain) is a fact about
   that chain. What carries over is the output's shape: a Merkle root
   of scripts, a leaf, a control block, no key path.
4. *The boundary's price, when it comes* [computed, from the sizes
   above; witness bytes at a quarter of a vbyte, which the design does
   not say it keeps]. A signature of 5 777 bytes in place of BIP 340's
   64 adds 5 713 witness bytes, about 1 428 vB, to every input that
   signs statelessly: a payout from the vault, an HTLC leg, a funding
   input. The witness carrier's reveal checks one signature
   (`WITNESS-CARRIER.md` §2); a 700-byte transfer's pair, 447 vB
   today, would be about 1 875 vB with a stateless signature and about
   570 vB with the smallest stateful one. A reveal key that signs once
   is the case the stateful path is smallest for; a vault key that
   signs every payout is the case its specification warns about
   (state to keep, a budget to count).
5. *Nothing to build against.* There is no BIP, no code, no signet
   with the output type, and the parts a carrier depends on (the
   element limit, the signature hash, the leaf versions) are not said.
   §5.3 and §6 item 4 stand: the next step of question 3 is a drill on
   Bitcoin's own test network when one carries the type, and before
   that a reading of the BIP drafts for the two questions above: does
   the reveal's inert branch fit the new leaf, and what does a
   SHRINCS signature cost a payout. *Status (1 January 2027): the
   drafts exist since 30 December; §5.1m reads them and ports the
   carrier.*

**The follow-up statement of 30 December, and NIST's dates (v2.63)
[cited].** On 30 December 2026 five agencies (ODNI, ONCD, NSA, CISA,
NIST) published a follow-up to the statement of 2 December, and NIST's
"Cryptographic Algorithm Transitions" page was updated the same day;
its statuses and dates "supersede the transition guidelines in SP
800-131A and NIST IR 8547". Both were read from the pages themselves
this time (saved copies of 31 December), not from press quotes.

* *The algorithms, named.* The statement lists four classes to move
  "on an accelerated timeline": DSA; the deprecated Diffie-Hellman
  groups; "Elliptic Curve Pairing-based cryptography"; and
  "Cryptography based on Prime Field Elliptic Curves other than P-384
  or P-521 (such as EC DH P-256, EC DSA P-256, or Ed25519)". Of these,
  DSA, the DH groups and pairings "are the most vulnerable and should
  be mitigated immediately"; elliptic curves "should be quickly
  transitioned". The reason is given as before, "mathematical
  discoveries by US frontier SI labs", and the assessment "has not
  changed". No algorithm of attack, no bound, no curve-specific
  finding is stated. The inventory list of the advisory, which v1.5
  above could only read as the suites' own boundary, is now the
  statement's own list of what to leave.
* *The dates.* NIST's page puts the rule by security level, not by
  curve, in its own words: "elliptic-curve cryptography on curves
  smaller than 384 bits, including P-256 and Ed25519, is deprecated",
  and in the signing row of P-224 and P-256, "other curves that meet
  FIPS 140 IG Annex C.A (Use of non-Approved Elliptic Curves). Such a
  curve takes the status for its security strength." ECDSA, EdDSA,
  ECDH and ECMQV on curves of 112–128-bit security (P-224, P-256,
  Ed25519, the K- and B-curves to 283 bits) are *deprecated now* and
  *disallowed after 31 December 2027*, with one exception, "legacy
  use: verifying signatures and recomputing keys for information that
  is already protected". P-384, P-521 and Ed448
  are acceptable through 2028, deprecated from 2029, and with RSA
  "planned to be generally disallowed" after 2032. SHA-256, SHA-384,
  SHA-512 and SHA3-256, SHA3-384 and SHA3-512 are acceptable for all
  uses with no end date; the 112-bit ones, SHA-224, SHA-512/224 and
  SHA3-224, are deprecated through 2030 and disallowed from 2031 for
  signing and other protection, and nothing here uses them;
  SLH-DSA, LMS, HSS, XMSS and XMSS^MT are acceptable with no end
  date; ML-DSA is acceptable with no end date, and the page still
  recommends ML-DSA-65 as the default, a month after the lattice
  finding of §5.1b. The page's reading of that finding is the
  statement's: the advances "affect traditional public-key
  algorithms", and the lattice standards are not moved.
* *Where this stack stands on the list.* secp256k1 is not a NIST curve
  and has no row; it is a 128-bit prime-field curve, the class the
  statement names by exclusion, and it has the same security level as
  the rows deprecated now. Pallas and Vesta (variant A's proofs and
  the replay proof) and Jubjub (the paper's family) are in the same
  class by level. BLS12-381's pairings (the paper's family's Groth16;
  Polymath and Pari in `REMAINING.md` §1) are in the class marked
  "mitigate immediately". Halo 2 uses no pairing. On the hash side
  nothing of B is touched: SHA-256 and the stateful hash-based
  signatures, SHRINCS's nearest standardised relatives, carry no date.
  BIP 340's Schnorr signature and ECDSA on secp256k1 are, by the
  page's Annex C.A clause, where P-256 is: deprecated now, and under
  this rule not to be used alone for new protection from 2028,
  verification of what exists allowed. Alone, because every curve row
  carries the same condition on signing: "After signature generation is
  disallowed, the algorithm can still be one component of a dual
  signature, as long as at least one other component algorithm is
  approved for signature generation." A BIP 340 key that signs beside
  an approved scheme stays usable after 2027; that is the page's own
  form of the hybrid §5.1b's assessment recommends.
* *What it changes here.* Nothing in code, and nothing in §1's list of
  surfaces: the surfaces were already those of 255-bit curves and
  pairings (item 1 above). What changes is the standing of item 1's
  reading: it is no longer an inference from an inventory list but the
  statement's own words, and it has a government date, 31 December
  2027, that the developers' plan of §5.1b (proposals by the end of
  January 2027) now sits eleven months ahead of. For B the page is the
  first official text that gives the hash-based line a standing with no end
  date while dating every curve this stack uses. The legacy-use
  exception is the one Bitcoin's nodes need and the one this layer's
  replay proof needs too: old signatures and old proofs are verified,
  not made. The fee-vault slot kept at BIP 340 (§5.1h) is a key that
  signs new payouts; by this rule BIP 340 alone in it is the kind of
  use the page dates first, and BIP 340 beside a second, approved
  scheme is the kind the page keeps. That is an argument recorded, not
  a decision taken (the slot stays BIP 340 by the owner's decision of
  25 December 2026, row 10 of §6.1). On the lattice side the
  page's keeping ML-DSA-65 as the default says the finding of §5.1b
  did not move NIST's parameters, which is what the finding's authors
  said of it.

[cited: delvingbitcoin.org topics 3338, 3288 and 3454; NSA,
"Immediate Actions to Push Toward Post-Quantum", PP-26-4956, December
2026; nsa.gov press releases of 2 December 2026 ("NSA Advises
Immediate Transition to Post-Quantum Cryptography to Protect National
Security Systems"; "Joint Statement from ONCD, NSA, and CISA on Recent
Advances in Cryptographic and Cybersecurity Capabilities");
github.com/SHRINCS/shrincs-bip, `SHRINCS.md` at commit f6ec72b;
`bitcoin/bips`, bip-0360.mediawiki; anthropic.com, "Joint statement
from Anthropic and OpenAI on recent advances in cryptography",
5 December 2026; nsa.gov, "USG Follow-Up Joint Statement on
Post-Quantum Cryptography", 30 December 2026 (ODNI, ONCD, NSA, CISA,
NIST); csrc.nist.gov/projects/crypto-transitions/timelines,
"Cryptographic Algorithm Transitions", last updated 30 December 2026,
as saved on 31 December 2026]

### 5.1d The carrier and the boundary under the drafts of 9–11 December (v1.7)

§5.1c ended on two questions to put to the BIP drafts. Drafts now
exist, though not from the design's ten authors: forum posts,
repository files and, for the signature scheme alone, a pull request
to the BIP repository (§5.1e, "In the BIP repository"). They are read
here on 11 December 2026 as the nearest thing to a specification. The owner's rule for this
section: the forum is treated as a pre-BIP for choosing what to test;
nothing in it is a fact about Bitcoin. Every size below is
**[computed]** from this project's measured transactions and the
drafts' stated sizes; nothing was run, because no node implements any
of it.

**What was posted** [cited].

* *The main thread* (topic 3338, 204 posts). Support for a smaller
  first step, "P2MR with SHRINCS only". One of the authors on how the
  two leaf types choose a scheme: per public key, for instance by a
  prefix byte, a hybrid key expecting a hybrid signature in which
  every component must verify. The Tripwire is the spend of an output
  on a chosen nothing-up-my-sleeve point. A P-521 verification is
  estimated at 3–10 × a secp256k1 one, so its budget per block is
  open. Variable witness weighting is called desirable "as a
  longer-term thing".
* *CHECKSIGMUX* (`pqc-workgroup/CHECKSIGMUX` at `81bcdb2`, a draft by
  four authors of the SHRINCS group, version 0.0.1, no reference
  implementation). A tapscript dialect, leaf version `0xc2`: a public
  key is `flag ‖ key`, the flag selects the scheme, an unassigned flag
  succeeds; a signature is `signature ‖ hash_type` with the hash type
  mandatory and `SIGHASH_DEFAULT` invalid; the signature message is
  BIP 341's with BIP 342's extension, `key_version` set to the flag;
  stack elements up to 6 000 bytes; the per-input budget stays 50 plus
  the witness size, each scheme stating its own cost. Everything else
  is BIP 342's. Flag `0x02` is drafted for BIP 340; none for SHRINCS
  or P-521 yet.
  *Since 25 December (v2.55):* the repository's head is `ae38afd`
  (14 December, an author's e-mail; the text unchanged). Still no
  implementation, so this draft's carrier cannot be run; the measured
  rows of §5.1e–§5.1k are all under the other draft. Two open items
  touch this study. A pull request (28, version 0.1.0, open since
  14 December) forbids copying a stack element over 520 bytes
  (`OP_DUP`, `OP_PICK`, `OP_OVER` and the like fail), so that every
  large element is paid for in the witness and read once; this is the
  second alternative of topic 3128 below, chosen. Our scripts under
  this leaf (§5.1d's question 1, §5.1h's vault) push one key and one
  signature and copy nothing, so the rule costs them nothing. An
  issue (30, 23 December) runs the reserved-flag concern this bullet
  states: a key from another script type pasted as is (a bare 32-byte
  x-only key, a 33- or 65-byte SEC key) starts with a flag the draft
  reserves, and under "an unassigned flag succeeds" any non-empty
  signature spends it. The study's position is unchanged: a leaf
  whose unknown flag succeeds is a key path for anyone until every
  flag a wallet can emit by mistake is assigned or fails.
* *P2ST* (topic 3552, a draft by one author, 11 December, offered as a
  replacement of BIP 360). A Merkle root of scripts with no leaf
  version, no annex and no control block (a bare Merkle path); scripts
  limited to 10 000 bytes and elements to 10 000, "restoring
  pre-Taproot" limits; the leaf's rules left to another document.
* *Large elements* (topic 3128). The alternatives to a general raise
  of the element limit: elements over 520 bytes only from the witness,
  copying and hashing opcodes refusing them, or a separate stack for
  signatures.
* *SHRINCS* (`SHRINCS/shrincs-bip` at `9a04e76`). Sizes as in §5.1c.
  New to this study: in the unbalanced stateful tree the first
  signature is 548 bytes and each later one is 16 or 17 bytes longer,
  up to 4 619; a balanced tree gives a constant size, 16 bytes more
  per level. A draft security proof and two formalisations are
  announced as work in progress, and an independent implementation in
  C reproduces the test vectors.
  *Since 15 December (v2.23):* the working repository, at `74180e3`,
  encodes the leaf index of the stateful tree as a 32-bit integer in
  four bytes instead of eight, so its largest stateful signature is
  4 615 bytes, not 4 619; the smallest (548) and the stateless one
  (5 777) are unchanged. The pull request in the BIP repository
  (2407) followed the same day at `8a7141a`, still version 0.2.0,
  and was given the number BIP 363; the Hashcover branch (still
  `4c336d6`) carries the eight-byte form, so the specification and
  the code that runs it do not agree today. Every signature measured in §5.1e–§5.1g was made in
  the eight-byte form; the reveals' sizes would fall by four bytes a
  stateful signature, which changes no conclusion. To re-run when
  the branch follows.
* *A P-521 Schnorr signature* encoded as BIP 340's would be 132 bytes
  (topic 3493); the public key's encoding is not fixed anywhere.
  Below it is taken as 67 bytes **[estimate]**. *Since fixed (v2.47):*
  a draft of 22 December, bip-p521-tapscript, makes a 66-byte key
  before `OP_CHECKSIG*` in a `0xc0` leaf a P-521 key, with a 132-byte
  signature; the rows below are measured against it in §5.1j.

**Question 1: does the reveal's inert branch fit the new leaf?** The
reveal's script is `<key> OP_CHECKSIG OP_FALSE OP_IF <chunks> OP_ENDIF`
(`WITNESS-CARRIER.md` §2). Read against each draft:

| | Today, P2TR leaf `0xc0` | P2MR with a CHECKSIGMUX leaf | P2ST |
|---|---|---|---|
| The inert branch | allowed | allowed: BIP 342's rules apart from signatures and limits | not said: the leaf's rules are deferred |
| The live instruction | `OP_CHECKSIG`, 32-byte key, 64-byte signature | the same opcode; key `flag ‖ key`; signature with a hash-type byte | not said |
| Chunks of 520 bytes | the largest a script may push | still valid; up to 6 000 allowed, which would save 2 bytes of a 700-byte envelope and 26 of a 4 924-byte one | still valid |
| Script size | no limit | no limit | 10 000 bytes: an envelope of at most 9 888 |
| Proof of the committed leaf | control block, 33 bytes | control block, 1 byte for a single leaf | an empty Merkle path |
| Key path | closed by a point of unknown logarithm | none | none |

Three consequences.

1. *Both families' envelopes fit either draft.* The scripts are 759
   bytes (the paper's family, a 700-byte transfer) and 5 007 bytes
   (variant A, 4 924 bytes) with a 48-byte key.
2. *P2ST would close the witness carrier to variant B.* The
   hash-based proofs measured in §4.0 are 138–600 KB. Today they fit
   one reveal, up to the standard transaction weight (§2.2). Under a
   10 000-byte script limit they would need 14 to 61 inputs, each with
   its own script and signature, and the carrier rule reads exactly
   one revealing input (`WITNESS-CARRIER.md` §4). Of everything posted
   this is the one rule that decides whether B has a carrier, and it
   is the difference between the two output-type drafts: BIP 360 keeps
   tapscript's absence of a script limit, P2ST removes it.
3. *The commit's argument gets simpler, and today's version of it
   rests on the curve in question.* The commit output is unspendable
   by key because its internal key is BIP 341's point `H`, whose
   discrete logarithm on secp256k1 nobody knows
   (`WITNESS-CARRIER.md` §3). Under the reading of §5.1c, whoever
   could compute that logarithm could spend a commit output without
   revealing its envelope. That takes the output's value, a fee and
   dust or a mint's payment, and creates nothing: an envelope not
   revealed is not a carrier. An output type with no key path removes
   the assumption instead of repairing it.

What changes in code when an output type exists, none of it now: the
shape the indexer accepts (a flagged key of another length; a rule
change, so a new profile and a new deployment), the signer (a
mandatory hash type, another signature message), the control block,
and the annex clause of the carrier rule if the type has no annex.
The chunk size should stay 520: it is valid under every draft and
keeps one canonical form.

**Question 2: what does a signature cost?** Witness bytes at a
quarter of a vbyte, which no draft changes. The reveal of a single
leaf under a P2MR-like output, against today's measured 294 vB (the
paper's family) and 1 356 vB (variant A):

| The reveal's signature | Reveal, 700-byte envelope | Reveal, 4 924-byte envelope |
|---|---|---|
| BIP 340, today | 294 vB | 1 356 vB |
| P-521 alone, an ECC leaf | 312 vB | 1 374 vB |
| SHRINCS stateful, a key's first signature | 412 vB | 1 474 vB |
| SHRINCS stateful + P-521 | 462 vB | 1 524 vB |
| SHRINCS stateful + P-521 + secp256k1 | 486 vB | 1 548 vB |
| SHRINCS stateless | 1 719 vB | 2 781 vB |
| SHRINCS stateless + P-521 | 1 769 vB | 2 831 vB |

And any input that spends a wallet's own coin, a commit's funding
input or a payout from the vault, against 68 vB for today's P2WPKH
input:

| The input's signature | One input |
|---|---|
| P-521 alone | 93 vB |
| SHRINCS stateful, first signature | 193 vB |
| SHRINCS stateful + P-521 | 243 vB |
| SHRINCS stateless | 1 500 vB |
| SHRINCS stateless + P-521 | 1 550 vB |

Read together:

* *A transfer's pair.* The commit is 153 vB today with one P2WPKH
  input. With stateful first signatures on both transactions the pair
  is 278 + 412 = 690 vB for the paper's family (447 today, × 1.5) and
  278 + 1 474 = 1 752 vB for variant A (1 509 today, × 1.2). With
  stateless signatures on both it is 1 585 + 1 719 = 3 304 vB and
  1 585 + 2 781 = 4 366 vB (× 7.4 and × 2.9). §5.1c's 570 and
  1 875 vB counted the reveal's signature only; these count the
  commit's input as well.
* *The reveal key is the favourable case, but not as the code has
  it.* Today every reveal of a wallet is signed by one key, the fee
  wallet's receive key 0. Under a stateful scheme that key would be a
  counter to keep for the wallet's life, its signatures growing by 16
  or 17 bytes each (about 2 180 bytes at the hundredth). A key derived
  per envelope signs once and always at 548 bytes. One case signs
  twice: a reveal re-signed at a higher fee is a second message under
  the same key, so a fee bump must take the key's next one-time leaf
  and record that it did. The outbox already persists each entry;
  the leaf index would be one more field of it.
* *The vault is the unfavourable case.* A payout spends a vault coin,
  and the vault's script is one for the deployment's life
  (`BOUNDARY.md`): one key, one signature per payout. Unbalanced, the
  key is spent after 256 payouts and its last signatures are over
  4 KB; balanced, a tree of 2²⁰ signatures costs about 320 bytes more
  per signature **[estimate, from the 16 bytes per level]** and a
  counter that must never go back. A payout of one input and two
  outputs, 141 vB today, would be about 266 vB stateful and 1 573 vB
  stateless.
* *The reveal as a short exposure.* The reveal's key is public only
  from the reveal's broadcast to its confirmation, and guards the
  commit output's value alone. If a deployment could choose, the
  cheapest leaf the type offers is defensible there; the vault and the
  wallet's coins are long exposures and are not.

**What to test, in order, when there is something to run.**

1. The reveal under each leaf a test network offers: accepted by the
   node, relayed under its default policy, and read by an indexer with
   the changed shape. Until then this section's tables are the test's
   expected values.
2. A reveal key per envelope and the fee-bump rule above, which can be
   written and tested against the SHRINCS reference code without any
   node.
3. Whether the output type that goes forward keeps a script without a
   size limit. If it does not, §6 item 2 gains a precondition: B needs
   a carrier before it needs a smaller proof.

[cited: delvingbitcoin.org topics 3338 (posts 104–204), 3128, 3288,
3493 and 3552, read 11 December 2026;
github.com/pqc-workgroup/CHECKSIGMUX,
`leaf-version-0xc2.mediawiki` and `schnorr-bip340.mediawiki` at
`81bcdb2`; github.com/SHRINCS/shrincs-bip, `SHRINCS.md` at `9a04e76`;
`bitcoin/bitcoin` v30.0, `src/script/interpreter.cpp`, for the push
limit]

**BIP-360 at 0.13.0 (v2.64, corrected in v2.67) [cited].** Read on 1
January 2027. The draft is at 0.13.0 since commit
`19fd0174b11aaaf31b724c9ba3e5d5a026d4c2ad` of 4 December 2026
("bip360: restore depth-zero Script execution"; the BIP's changelog:
"0.13.0 (2026-12-04) - Execute depth-zero leaf scripts; policy may
discourage such paths"), the move §5.1c and §5.1e already record:
0.12.x had made a tree of one leaf anyone-can-spend, and 0.13.0
executes it again. Three clarifying commits followed within 0.13.0,
none of them changing the version. Commit
`59520473c15be207f36155a0c83f0351de260436` of 5 December says the root
of a single-leaf tree is "tagged 'TapLeaf' for a single-leaf tree":
the carrier's "the program is the leaf hash itself", in the BIP's own
words. Commit `c383715916d7c25d3840c9689b9c03eb00cfbfe4` of 15
December makes the size comparison with a P2TR script path read "32 or
34 bytes smaller", for the internal key the control block no longer
carries; it replaced "32 bytes smaller … except at m = 7", in since
`e635387272fa381567967078a850d47a7e37d6ba` of 4 December. Commit
`1520e170e6a3754924acaf6402bfb400a0f51c7b` of 18 December ("clarify
tree hashing and script validation", four lines replaced) writes the
lexicographic sort of a branch's two children explicitly, "as in BIP
341", and scopes the rules of Script Validation to "a 34-byte
scriptPubKey `OP_2 OP_PUSHBYTES_32 <hash>`": they "only apply when
such an output is being spent". Nothing the carrier relies on moved in
these three: its tree has one leaf, with no branch to sort, and
`WITNESS-CARRIER.md` §9's sizes already count the control block at one
byte; the change that did touch a tree of one leaf is 0.13.0 itself.
Status: Draft. (On Testnet4 a version-2 program is anyone-can-spend by
consensus, and Bitcoin Core's relay policy treats its spend as
non-standard; the only network where such a spend is checked is still
the custom signet of §5.1i.)

### 5.1e The reveal signed with the reference code (v1.8) [measured]

§5.1d's reveal rows were arithmetic. This section runs them
(`experiments/shrincs-reveal`): the SHRINCS reference implementation
at `9a04e76`, whose own 20 integration tests pass at that commit, on
the project's server on 11 December 2026, one core, in a container
without network. The reference is pure Python; its times are its own.

**The check behind the rest.** The script computes BIP 341's signature
message and leaf hash itself. Both are checked against consensus
first: for this project's reveal mined in signet block 328973 (the
4 924-byte envelope of 1 November, `RUNS.md`) the mined BIP 340
signature verifies under the computed message, and the commit output
is the tweak of the computed leaf.

**The pair rebuilt.** The same commit and reveal with a P2MR-like
commit output over a single leaf, leaf version `0xc2`, the key
`flag ‖ 48-byte SHRINCS key`, the signature followed by `SIGHASH_ALL`:

| | Signature | Reveal, measured | §5.1d |
|---|---|---|---|
| variant A, stateful, a key's first | 548 B | 1 474 vB | 1 474 vB |
| variant A, stateless | 5 777 B | 2 781 vB | 2 781 vB |
| the paper's family (700 bytes), stateful | 548 B | 412 vB | 412 vB |
| the paper's family, stateless | 5 777 B | 1 719 vB | 1 719 vB |

Every signature verifies under the reference. With its hash-type byte
a stateless signature is 5 778 bytes, 222 under the drafted element
limit of 6 000; a concatenated P-521 signature of 132 bytes would
leave 90 and a secp256k1 one beside it 26 **[computed]**: the limit is
drawn close to the largest hybrid. The stateful signature grows by 16
bytes per use at these depths: 548, 564, … 660 for a key of depth 8,
the last two equal, as the specification says.

**Times of the reference**, one core: a key in 3.0–3.6 s, of which
the stateless half's root is nearly all; a stateful signature in
0.01 s, verified in 2–3 ms; a stateless signature in 19–21 s, verified
in 17–18 ms.

**A reveal key needs no state.** The specification asks for a counter
in storage that cannot be rolled back and says a file system is not
one. For the reveal the counter can be removed instead of kept:

* The key's seed is derived from the wallet's secret and from
  everything that fixes the reveal's signature message apart from the
  key: the commit without its first output's script, the reveal
  without its outpoint, the envelope, the scheme's constants.
* The commit's txid follows from those and the key, so the message
  does too. One key can meet only one message.
* The stateful path is deterministic. Signing again, from a restored
  copy of the wallet's files or after a crash, gives the same bytes.

Run: the same inputs gave the same key, message and signature; a fee
changed in the reveal, another funding coin, another envelope, another
sequence number and another lock time each gave another key and so
another commit address. What the rule costs: a reveal is never
re-signed at a higher fee. A fee is raised by a child transaction, or
by a new pair under a new key. What it asks of the wallet: the
reveal's outputs chosen before the commit is built, which the
publisher already does (`WITNESS-CARRIER.md` §3), and the reveal
rebuilt from the same recorded fields on a retry.

**A key with no stateless half.** The stateful verifier recomputes
only the stateful root. A key whose stateless root is arbitrary bytes
signed and verified at 548 bytes, and took 0.01–0.02 s to generate
instead of 3 s. Such a key has no fallback, and under the rule above
it needs none. This is an observation about the verifier, not a
recommendation: the specification defines a key as carrying both
roots.

**The same question, asked of wallets (v2.6)** [cited]. A Delving
Bitcoin topic of 12 December (3583, from a hardware wallet's
developers) lists what a derivation of SHRINCS keys from a seed
phrase must face. Three of its points meet this section:

* *"Restoring the key does not restore the state"*: a key restored
  from a seed signs only statelessly, 5 777 bytes and not 548. For a
  wallet's spending keys that stands. For a reveal key it does not
  bite: the rule above leaves no state to restore, because the key
  has one message and the stateful path is deterministic.
* *The tree structure is part of the key*: another structure gives
  another public key. The experiment's derivation did not hash the
  structure bytes: the same seed under two structures gave two keys,
  so two commits and two messages, over one-time keys drawn from one
  secret. That is the reuse the rule exists to exclude, reachable by
  a wallet restored under another setting. The derivation now hashes
  the structure; the rule's "constants" must be read to include it.
* *Key generation costs*: about 292 000 hash compressions for the
  stateless root, 0.7 s on that device with a SHA peripheral. The
  rule above pays this for every reveal, since every reveal has its
  own key; the reference in Python took 3 s here. A publisher on a
  server does not notice; a hardware signer that publishes would.

The topic's fourth point, no public derivation and so no watch-only
wallet from one extended key, concerns the vault's and the users'
keys (rows 4 and 10 of §6.1), not the reveal.

**In the BIP repository** [cited], read after the run:

* *SHRINCS is a pull request there since 10 December*
  (`bitcoin/bips` #2407 at `7bfbd44`, version 0.2.0, six authors). It
  specifies the scheme and nothing about scripts: no flag, no cost, no
  context string. Its reference code is byte for byte the file this
  section ran.
* *BIP 360 at version 0.13.0 confirms three things assumed above*: a
  control block of one byte plus 32 per level, the signature message
  of BIP 342 unchanged, and a single-leaf tree whose script is
  executed. It adds that policy "may discourage" single-leaf trees,
  which version 0.12.0 had made spendable by anyone for a privacy
  reason. The commit of §5.1d is a single leaf. With one dummy sibling
  it is 32 witness bytes, 8 vB, more; every reveal row above should be
  read with that margin.
* *A wallet-layer draft* (#2409) derives post-quantum keys by hardened
  paths only, since these schemes have no public derivation. A key per
  envelope derived from the wallet's secret is of that kind.

**Not shown.** No node accepted anything. The flag byte for SHRINCS
is this script's placeholder; the signature message is BIP 341's as
the CHECKSIGMUX draft has it, and BIP 360 may define its own; the
context string is empty; no scheme's cost against the per-input
budget is drafted; P-521 was not exercised.

### 5.1f A node accepts the reveal: P2MR with OP_CHECKSHRINCS on regtest (v1.9) [measured]

§5.1e ended on "no node accepted anything". On 11 December 2026 a
second path was posted on the developers' forum ("Hashcover", topics
3559 and 3567 [cited]), and it comes with a Bitcoin Core branch. That
branch is run here.

**What Hashcover is, against §5.1d's drafts.** Two changes and no
more: BIP 360's output and three opcodes (`OP_CHECKSHRINCS`,
`…VERIFY`, `…ADD`, replacing `OP_SUCCESS210–212`) inside ordinary
tapscript.

| | CHECKSIGMUX draft (§5.1d) | Hashcover (`bip-checkshrincs` at `4419bc3`) |
|---|---|---|
| leaf version | a new one, `0xc2` | `0xc0`, unchanged |
| key in the script | `flag ‖ key` | the bare 48-byte key |
| signature message | BIP 342's, `key_version` = flag | BIP 342's, `key_version` = `0x03` |
| context string | not drafted | `bitcoin/tapscript` |
| hash type byte | mandatory, `0x00` invalid | optional, `0x00` invalid when explicit |
| large elements | 6 000 bytes | over 520 only from the witness, in a script that contains the opcode; none may be created |
| cost against the input's budget | per scheme, not drafted for SHRINCS | 75 stateful, 750 stateless |
| an implementation | none | Bitcoin Core branch, a second in Rust, 86 shared vectors |

**The run** (`experiments/shrincs-reveal/regtest_hashcover.py`). Core
built from `bitcoin-hashcover/bitcoin` at `81b42da` on the project's
server; a regtest node with the deployment `p2mr` active; the SHRINCS
reference code as in §5.1e. For each case the wallet funds a commit to
a single-leaf P2MR output whose leaf is
`<key> OP_CHECKSHRINCS OP_FALSE OP_IF <envelope> OP_ENDIF`; the reveal
spends it with one signature; both are mined; the reveal is read back
from the block and the envelope out of its witness.

| Case | Signature | Reveal as mined | §5.1d | Commit |
|---|---|---|---|---|
| variant A (4 924 bytes), stateful | 548 B | 5 893 WU, **1 474 vB** | 1 474 vB | 165 vB |
| the paper's family (700 bytes), stateful | 548 B | 1 645 WU, **412 vB** | 412 vB | 165 vB |
| variant A, stateless | 5 777 B | 11 122 WU, **2 781 vB** | 2 781 vB | 165 vB |
| the paper's family, stateless | 5 777 B | 6 874 WU, **1 719 vB** | 1 719 vB | 165 vB |

The node reports the spent output as `witness_v2_p2mr`. The sizes
equal §5.1d's although the encoding differs: this draft drops the
flag byte and the hash-type byte, two witness bytes, which a
virtual byte's rounding absorbs.

**What the node refuses, at consensus.** The same block with the
reveal's signature changed is refused by block validation, with the
script's own error: one bit flipped, a signature under an empty
context, a signature over `key_version` 0 ("Invalid SHRINCS
signature"), and an explicit hash type `0x00` ("Invalid SHRINCS
signature hash type"). The same block with the good signature is
valid.

**A finding about relay.** The node's mempool refuses every one of
these reveals, the good ones included: `bad-witness-nonstandard`. The
cause is in the branch's `policy.cpp`: a P2MR spend is held to
tapscript's standardness limit of 80 bytes per witness stack item,
and the smallest SHRINCS signature is 548. So at this commit a
SHRINCS spend is valid in a block and relayed by no node; the
reveals above were mined by handing them to block assembly. It reads
as an omission of a first branch, since the draft's own text relaxes
the consensus limit for exactly these elements. Until it changes, a
publisher under this path needs a miner's cooperation; the row to
watch is this limit.

**A local fix, and relay with it.** The limit is lifted for a leaf
that contains one of the three opcodes, up to a stateless signature
with its hash-type byte (5 778 bytes): eighteen lines in
`policy.cpp`, kept as `experiments/shrincs-reveal/hashcover-relay.patch`
and not sent upstream. Two nodes of the patched build, the second
with no wallet and connected to the first: each of the four reveals
is accepted by the first node's mempool, reaches the second node's
mempool over the peer connection, and is mined from the mempool at
the sizes above. The four tampered signatures are refused as before.
So the carrier needs nothing from this path beyond what its draft
already intends; the standardness rule is the one gap between the
draft and its first branch.

**The one-message rule, end to end.** The commit is funded first with
a placeholder program, which fixes its inputs and change; the reveal
key is derived from that skeleton, the reveal's outputs and the
envelope (§5.1e); only then is the program written and the commit
signed. The wallet's ordinary funding call is enough.

**The branch moved, the results did not (v2.4).** On 12 December the
branch was rewritten (six commits re-laid, head `6c4ad6b`, with the
branch's own functional tests added). The 80-byte rule is unchanged
at the new head, the local patch applies as it is, and a node built
from it repeats every result of this section and of §5.1g: the four
reveals accepted, relayed and mined at the same sizes, twenty
tampered signatures refused by block validation, the 123 512-byte
batch envelope mined and read back byte for byte.

**Pushes of 6 000 bytes (v2.5).** A further commit on the branch the
same day (`f546324`) replaces "large elements may be consumed, never
produced" by one limit: in a tapscript that contains one of the three
opcodes, witness elements and pushes may be up to 6 000 bytes, and
every opcode treats them as any other. The carrier's leaf contains
the opcode, so its envelope may be pushed in pieces of 6 000 bytes
and not 520. On a node built from that head, with the local relay
patch, which still applies:

| Envelope | Reveal, 520-byte pushes | Reveal, 6 000-byte pushes |
|---|---|---|
| variant A, 4 924 bytes | 1 474 vB | **1 467 vB** |
| the paper's family, 700 bytes | 412 vB | **411 vB** |
| the batch of eight (§5.1g), 123 512 bytes | 31 292 vB | **31 130 vB** |

Each was accepted, relayed to the second node, mined and read back.
A push of 6 001 bytes is refused by block validation ("Push value
size limit exceeded") although the branch that holds it never runs:
the interpreter checks a push before it asks whether it executes, as
it does for 520 today (`WITNESS-CARRIER.md` §2). The saving is half
a percent; the point is that the reader of a carrier under this path
must accept pushes of either size.

**The branch as published, again (v2.13).** A node built from
`f546324` with no local change repeats the consensus results: for
the four reveals (4 924 and 700 bytes, stateful and stateless) and
for the two stateful ones with 6 000-byte pushes, the commit and the
reveal were put in a block directly, the node validated and mined
it, and the envelope was read back; sizes 1 474, 412, 2 781, 1 719,
1 467 and 411 vB as before. The four tampered variants of each were
refused by block validation. Its mempool refuses every one of these
reveals (`bad-witness-nonstandard`), as at `81b42da`.

**The branch relays SHRINCS spends itself (v2.15).** On 13 December
its authors changed the relay rule (`a24c780`, "policy: relay
SHRINCS signatures: 5778-byte items in tapscripts with
OP_CHECKSHRINCS*"; the script is scanned only when an item exceeds
80 bytes, `ff5ae3e`), with functional tests for it. That is the
change this section's local patch made; nobody here had written to
them. A node built from the branch's head `4c336d6` with **no local
change**, and a second one beside it, on 15 December:

| Envelope | Reveal | Mempool | Reached the second node | Mined, read back |
|---|---|---|---|---|
| 4 924 bytes, stateful | 1 474 vB (1 467 with 6 000-byte pushes) | accepted | yes | yes |
| 700 bytes, stateful | 412 vB (411) | accepted | yes | yes |
| 4 924 bytes, stateless | 2 781 vB | accepted | yes | yes |
| 700 bytes, stateless | 1 719 vB | accepted | yes | yes |
| the batch of eight, 123 512 bytes | 31 130 vB | accepted | yes | yes |

Twenty-eight tampered spends were refused by block validation as
before. So the relay finding of this section is closed at the
source, `hashcover-relay.patch` is history (it is kept in the
experiment for the earlier heads), and "relay by an unpatched node"
leaves the list below. A reveal of 31 130 vB is relayed by default
policy here because it is one transaction under 100 000 vB whose
only large items sit in a leaf with the opcode.

*Re-run on 17 December (v2.31):* the same binaries (the branch had
not moved from `4c336d6`), the first four rows and the two with
6 000-byte pushes: the same sizes to the byte, each accepted,
passed to the second node, mined and read back; 24 tampered spends
refused. BIP 363's text was by then at `0e04c85` with the largest
stateful signature at 4 615 bytes (a four-byte leaf index); the
branch still writes eight.

**A boundary the drafts' vectors do not reach (v2.9)** [cited]. A
pull request to the BIP repository of 12 December (`bitcoin/bips`
#2415) observes that BIP 360's construction vectors hold scripts of
7 to 69 bytes, so they exercise only the one-byte form of the
length that enters a leaf's hash, and adds a vector at 252 and 253
bytes. The carrier's leaves sit past both boundaries: 756 and about
5 000 bytes take the three-byte form, and the batch envelopes'
leaves of 123 628 to 128 000 bytes take the five-byte form, past
65 535. Their leaf hashes are computed by this project's own code
(`reveal_check.py`) and each became a P2MR output that the node
then let its script spend, so both forms are checked here against
an implementation. No vector in the drafts covers the five-byte
form.

**Still not shown.** When this was written no public test network
with these rules existed and the stateful path had not gone past its
first signature; both are in §5.1i since 22 December 2026. What
remains: P-521 or the larger curves of the same post's second tier; the
other draft (CHECKSIGMUX), which has no implementation.

### 5.1g The whole stack on one node: a batch of hash-only transfers in a SHRINCS-signed reveal (v2.3) [measured]

§4.0a made a batch and its proof; §5.1f had a node accept a reveal.
This section joins them, on 12 December 2026, on the project's
server.

**The envelope** (`experiments/plonky2-zk-shrink`, `--bin envelope`):
the bytes `sbq1`, the number of transfers, 25 field elements a
transfer, then the batch's proof. For eight transfers at 120 bits by
the Johnson reading: **123 512 bytes**, of which 1 606 are statements
and 121 906 the proof; made in 103 s on two threads. Its checker
holds no key file: it rebuilds the circuits (33 s, once) and verifies
the proof (12 ms). A copy with one statement byte changed is refused:
"the proof is for other statements".

**The carrier** (`regtest_hashcover.py --relay --envelope-file`), two
nodes of §5.1f's patched build:

| | |
|---|---|
| commit | 165 vB, to a single-leaf P2MR output |
| leaf | `<SHRINCS key> OP_CHECKSHRINCS OP_FALSE OP_IF <238 pushes of 520 bytes> OP_ENDIF`, 124 279 bytes |
| reveal | one stateful SHRINCS signature of 548 bytes; 125 168 WU, **31 292 vB** |
| first node's mempool | accepted |
| second node | received it over the peer connection |
| block | mined from the mempool; the spent output reported as `witness_v2_p2mr` |
| read back | the envelope out of the block's witness, byte for byte the file |
| checked | the read-back bytes pass the envelope's checker: 8 transfers, valid |

Per transfer: 3 932 vB for commit and reveal together, 2.6 × variant
A's pair today, at a batch of eight; §4.0a's arithmetic had 4 026.

**What this is.** Every cryptographic object between a user's note
and the block is post-quantum by the usual reading, on one stand: a
transfer relation from hashes, a zero-knowledge proof from hashes,
one recursive proof for the batch, an output with no key path, and a
hash-based signature on the transaction that carries it, validated
by a node built from a draft of Bitcoin's own upgrade.

**What it is not.** Not a public network; the node's relay rule is
patched here (§5.1f). The transfers in this envelope are the toy
ones of §4.0a, not spends from §4.0c's chain: a follower that reads
such blocks and makes the steps is the next piece. Note encryption,
the one part of the design still resting on a curve today (§4.1), is
not in it. The security readings of §4.0a apply.

### 5.1h The boundary's other keys: the vault, the swap's HTLC, the fee vault's authorisation (v2.34) [analysis; the HTLC measured]

Rows 4 and 10 of §6.1. The HTLC is run on a node (below); the rest
is analysis. The sizes are §5.1d's
and §5.1e's (a first stateful signature 548 bytes, 16 more per use,
5 777 stateless; a payout of one input and two outputs 141 vB today,
266 vB with a first stateful signature, 1 573 vB stateless), and the
scheme is SHRINCS as BIP 363 has it on 17 December.

**What decides each case** is the question §5.1e asked of the
reveal: how many different messages can one key meet, and who can
know the number.

| Key | Messages it meets | State | Size that matters |
|---|---|---|---|
| reveal (§5.1e) | one, by derivation | none | on chain, 548 |
| HTLC refund (the funder's) | one, by derivation | none | on chain, 548 |
| HTLC claim (the counterparty's) | one a funding output, by a fixed spend | the swap's record, which the wallet keeps anyway | on chain, 548 |
| vault payout | one an input, for the deployment's life | a counter, or the rotation below | on chain, 548 and growing |
| fee vault's authorisation | one a draw, many a deposit | none if stateless | off chain: none |

**The swap's HTLC** (`SWAP.md` §9: P2WSH, a hash-lock with the
claimer's key, a time-lock with the funder's). Under the drafts it
is a P2MR output of two leaves, each ending in OP_CHECKSHRINCS. The
hash-lock is SHA-256 and stays.

* *The refund key is the reveal's case.* The funder builds the
  funding transaction, so the rule of §5.1e applies as written: the
  key's seed from the wallet's secret and everything that fixes the
  refund's message but the key. One key, one message, no state. In
  `sb` the agreement names both keys before the funding exists, so
  the path cannot carry the funding; since v2.69 it carries the
  swap's hash, the role and a random value kept in the swap record
  (#69), which stands in for the funding: a wallet without the record
  derives another key for another agreement under the same hash,
  never this one again.
* *The claim key is not.* The counterparty funds, so the claimer
  cannot derive its key from a transaction it has not seen. What it
  can do is fix the spend: one input, one output to the signer's
  first receive address (the same in every copy of the wallet;
  `SWAP.md` §9 step 3), the fee rate agreed with the swap's terms. The message is then a function of the
  swap's record and the funding outpoint; a restored wallet that
  has the record (it needs it for the secret) signs the same bytes.
  A fee is raised by a child, as for the reveal.
* *The case that breaks "one message":* a second output paid to the
  same HTLC script. It is a second outpoint and a second message.
  The claimer takes the first by the fixed spend and any other
  through the key's stateless half, at 5 777 bytes; it never takes
  a second stateful leaf on the word of its own files.
* *Run on the node of §5.1f* (v2.35) **[measured]**:
  `experiments/shrincs-reveal/regtest_htlc.py`, the unchanged build
  of 13 December (`4c336d6`), regtest, one miner. The output is a
  P2MR of two leaves, `OP_SHA256 <H> OP_EQUALVERIFY <key>
  OP_CHECKSHRINCS` (85 bytes) and `<T> OP_CHECKLOCKTIMEVERIFY
  OP_DROP <key> OP_CHECKSHRINCS` (55 bytes).

  | Spend | Today, P2WSH (`RUNS.md`) | P2MR, SHRINCS |
  |---|---|---|
  | funding | 153 vB | 165 vB |
  | claim with the preimage | 139 vB | **259 vB** (signature 548) |
  | refund after `T` | 130 vB | **243 vB** (signature 548) |
  | claim of a second output, stateless half | | 1 566 vB (signature 5 777) |

  Each spend was accepted by the mempool and mined; the preimage
  was read back out of the block, which is what the counterparty
  does. Signing the fixed claim and the derived refund a second time
  gave the same bytes. Refused by block validation: a claim with
  another preimage, a claim signed with the refund key, a claim
  with one bit of the signature flipped, a refund before its height
  (non-final), the same with lock time 0 (the script's lock time
  check), a refund signed with the claim key.
* *Price:* 120 vB more for a claim and 113 for a refund than today;
  about 1 430 more through the stateless half.
* *The shielded leg* holds the same hash and a refund key on
  Jubjub; that key is row 9's question, not this one's, and §1.2
  already excepts the swap's locked notes from a later claim.

**The fee vault's authorisation key** (`FEE-VAULT.md` §2–§3: a
BIP 340 key `P` a deposit, committed in the note's `rseed`, signing
every draw). The signature travels in an HTTP request and is never
on chain, so its size costs nothing that is metered: the stateless
scheme is the right one, one key a deposit signing any number of
draws, no counter anywhere. Three things change in the profile and
none in the flow: `C(P)` commits to a hash of the public key in two
128-bit limbs (collision resistance in place of injectivity); the
draw's `sig` is that scheme's; the request's size cap admits it.
A stateless signature takes the reference 19–21 s on one core
(§5.1e), which a draw would feel and an optimised signer would not.
If a PIPE verifier later checks the authorisation on chain, the
signature becomes witness bytes and this answer has to be made
again.

*The three changes are in `sb` since v2.53 as a slot, with BIP 340 the
one scheme in it* (`FEE-VAULT.md` §2–§3, v0.2): a draw, a reclaim and
the wallet's account record name the key's **scheme** (`bip340` when
absent, so the deployments running today are unchanged); the key's
length and the verifier are the scheme's, and a scheme the vault does
not know is refused by name before anything else is looked at;
`C(scheme, P)` commits to a key of any other scheme through the two
limbs of `SHA-256("sb/v1/feeauth/key" ‖ scheme ‖ P)`, the scheme's
name under the hash; the vault's request cap is 32 KiB, so a 5 777-byte
signature in hex fits beside the envelope. The message a scheme signs
is the 32-byte tagged hash, the same for every scheme; §5.1l signs it
with the reference's stateless half. What is not in `sb` is the second
scheme itself: a post-quantum verifier in the product is a backend, and
this study's rule is that a backend waits for the owner's word and the
auditor's re-audit; the reference signs statelessly in 19–21 s, which a
wallet would feel at every draw.

**The vault's key** (`BOUNDARY.md`: one script for the deployment's
life, one signature an input of every payout). §5.1d gave the
prices of keeping one key: an unbalanced key is spent after 256
signatures with its last ones over 4 KB; a balanced tree of 2²⁰
costs about 320 bytes more a signature and a counter that must
never go back; stateless is 1 573 vB a payout. A fourth way keeps
the signatures small and makes the counter's loss survivable:

* *Rotate through the change.* A vault key signs a small number of
  inputs, say 16, so its signatures stay between 548 and 788 bytes
  (266–326 vB a payout of one input). Every payout already returns
  change to the vault; the last payout of a key pays its change to
  the next key's script. The ledger's rule (`BOUNDARY.md`, the vault
  ledger) changes from "outputs on the vault script" to "outputs on
  a script of the vault's chain": the profile names the first
  script, and a spend of vault coins that pays change to a new
  script, in an output the rule marks, adds it. The succession is
  signed by the key it replaces, on chain.
* *A deposit to a retired script still counts.* Its script is in the
  chain, so the backing rule sees it; its key has no leaves left, so
  it is spent through that key's stateless half. Depositors are
  told the current script by the replayer's state; one who uses an
  old one costs the operator a large input, not the pool its
  backing.
* *The counter's loss.* A stateful signature's size tells its leaf,
  so the chain holds a lower bound of every key's counter: the
  number of confirmed spends under it. What the chain cannot hold
  is a signature made and not confirmed. A signer restored from a
  copy therefore does one thing before anything else: it moves the
  current key's coins to a fresh key through the stateless half,
  once, and goes on from there. The stateless half is the recovery
  tool, used once a restore, not the running cost.
* *What it does not fix.* The vault is one key held by the operator
  either way (`BOUNDARY.md`, "never hold real value"); this is the
  scaffold's key under another scheme, not the boundary the paper
  intends. A payout that spends k vault coins signs k times, so
  the vault consolidates as it pays.

*Not done:* the authorisation's second scheme (its slot is in `sb`
since v2.53, above; §5.1l signs the slot's message with the reference);
the signer in `sb` (it must refuse at the tree's end, §5.1k); the HTLC's
keys in the wallet (the run derives them in the script). *The vault's rotation is run in
§5.1k (v2.50); the ledger's rule with a chain of scripts is in `sb`
since v2.52 (`BOUNDARY.md`, "Supply": a succession mark in a vault
spend adds the change's script to the chain; `sb payouts --succeed`
makes one).*

*The BIP's text, 18 December 2026 (v2.40).* Pull request 2413 in
`bitcoin/bips` was merged: BIP 360's pseudocode now sorts a
branch's two children as BIP 341 does (read literally it gave
another root for 9 of the 13 trees in the BIP's own vectors), and
the validation rules are said to apply only to the 34-byte
version 2 output. Nothing here changes: the HTLC's script sorts the
two leaf hashes, the node accepted its root, the reveal has one
leaf, and every output of these runs is the 34-byte one.

*The scheme's text, 19 December 2026 (v2.41).* The specification's
pull request (2407, BIP 363, still version 0.2.0) moved by ten
commits to `19e3902`. Sizes are as they were: 548 to 4 615 bytes
with state, 5 777 without. A node's index in the stateful tree is
now written as a 32-bit value zero-padded into its 8-byte field, so
the bytes hashed do not change. Checked and not assumed
(`experiments/shrincs-reveal/xref.py`): under the reference this
study has used (`shrincs-bip` at `9a04e76`) and under the pull
request's `shrincs.py` at `19e3902`, the same seed gives the same
keys and the same signature bytes for three tree structures at
seven counters and for the stateless path, and each verifies the
other's. The node of §5.1f, built on 13 December, therefore still
speaks the scheme as written; the draft code and the Script draft
did not move. New in the text: a key-generation variant may
disable either half of the scheme by replacing its root with a
public constant. For a key that signs one message (§5.1e) that
would be the stateless half, a statement that the key cannot be
asked for a second signature that way; the size of the key and of
the signature would not change. Taken up in the next paragraph.

*A key with one half disabled (v2.44).* The draft's section
"Disabling a Signing Component" (pull request 2407 at `19e3902`):
a key-generation variant "MAY disable the stateful component by
replacing `sf_root`, or the stateless component by replacing
`sl_root`"; "a transparent public constant such as `zeros(16)`
makes the choice visible to anyone who knows the convention"; such
keys "are not outputs of the `shrincs_keygen` procedure" and the
text "does not define the alternative derivation or an import
procedure" for them. What that is, read from the reference and run
(`experiments/shrincs-reveal/disabled_half.py`, the pull request's
`shrincs.py`, one seed, an unbalanced tree of depth 8):

* The public key is `pk_seed ‖ sl_root ‖ sf_root`, 48 bytes, so a
  zero root is sixteen zero bytes in the key. With the stateless
  root zeroed a stateful signature (548 bytes at counter 0) verifies
  and a stateless one does not; with the stateful root zeroed it is
  the other way round, 5 777 bytes. A verifier does nothing new: a
  node needs no change to accept such a key.
* It is another key, not a restriction of the same one. Each half
  signs over the other half's root (the stateless path signs
  `sf_root ‖ message`, the stateful path binds `sl_root`), so no
  signature of the ordinary key verifies under the variant or the
  reverse. An output has to be made for the variant from the start.
* Forging through the disabled half means producing a tree whose
  root is sixteen zero bytes: a preimage for the scheme's 128-bit
  hash, the same assumption the enabled half rests on.
* The key is in a leaf, and a P2MR output shows a leaf only when it
  is spent. "Visible to anyone" therefore holds where the script is
  published beforehand, not for an ordinary wallet output.

Where it would matter here, and where not:

* *The vault's key, stateful half disabled.* The vault's script is
  published in the deployment's profile, so a depositor can read
  the key before depositing. A stateful key's worst failure is not
  its holder's alone: a counter used twice lets "anyone who observes
  the resulting signatures" forge, which for the vault is everyone's
  backing. A key whose stateful root is zero cannot fail that way,
  and shows it. The price is the one §5.1h already gives for a
  stateless vault, 1 573 vB a payout of one input against 266–326
  with rotation, and the stateless budget of 2⁴⁰ signatures. It is
  the choice between that risk carried by the operator's state
  handling and about 1 300 vB a payout; this study does not make
  it, the profile of a deployment would.
* *The reveal's key, stateless half disabled.* Nothing gained. The
  key signs one message by derivation (§5.1e); a stateless signature
  by it would be safe and merely larger. The zero root would only
  say that the larger form cannot appear, and nobody but the wallet
  is asked.
* *The fee vault's authorisation* (§5.1h) is stateless already and
  off chain; a zero stateful root there states what the design
  assumes, at no cost in size.

Not built: no wallet here makes such keys, and the draft leaves
their derivation and import undefined, so a second implementation
would have to agree on them outside the text.

### 5.1j P-521 keys in a tapscript leaf, on SHRINCSnet, a public test network running the draft (v2.47) [measured: through the node built here]

The P-521 rows of §5.1d's two tables were estimates with a key of
unfixed encoding. On 22 December a draft fixed it:
*bip-p521-tapscript* (rbitcoin-org/bips at `e763b36`, with
*bip-p521-schnorr* beside it) gives meaning to one key length BIP
342 leaves unknown. A 66-byte key before `OP_CHECKSIG`,
`OP_CHECKSIGVERIFY` or `OP_CHECKSIGADD` in a leaf of version `0xc0`
is a P-521 key in a packed encoding (the *y* parity in a spare bit of
the top byte), its signature 132 bytes or 133 with a hash type, its
signature message BIP 342's with `key_version` 0x04, and each check
costs 201 units of the validation budget. No new opcode and no new
leaf version: the draft's own example of a script that needs every
key is `<k1> OP_CHECKSIGVERIFY <p521> OP_CHECKSIGVERIFY <shrincs>
OP_CHECKSHRINCS`, the hybrid of §5.1d written in opcodes. The
network's node enforces it from height 6990 (the two commits past
the downloads' `dd4b243`, §5.1i), and relays a 133-byte item when
the script has a 66-byte push directly before one of those opcodes;
the 5 778-byte allowance for `OP_CHECKSHRINCS*` takes precedence.

The run of 23 December, through the node built here and with the
same key as before (its counters 5, 6 and 7, each recorded in the
state file before signing) and a P-521 key of the experiment
(`experiments/shrincs-reveal/p521_packed.py`, written from the
draft's text and agreeing with the node's 19 test vectors, signing
with zero auxiliary randomness as the draft allows). The coin left by
§5.1i was split into four one-leaf outputs and the rest, and each of
the four spent once, back to the run's resting script:

| | The leaf's script | Witness items, bytes | vB | §5.1d's estimate |
|---|---|---|---|---|
| A | `<p521> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS`, then the 700-byte envelope's inert branch | 644 (SHRINCS, counter 6), 132, script 826, control 1 | 498 | 462 at a first signature; 474 here when the signature's 96 extra bytes are taken off |
| B | `<p521> OP_CHECKSIG`, then the inert branch | 132, script 776, control 1 | 324 | 312 |
| C | `<p521> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS` | 660 (counter 7), 132, script 118, control 1 | 324, the input 270.5 | 243 an input at a first signature; 242.5 here with the signature's 112 extra bytes taken off |
| D | `<p521> OP_CHECKSIG`, signed with hash type 0x01 | 133, script 68, control 1 | 146, the input 92.5 | 93 an input |

The input rows meet the estimates within half a vbyte once the
signature's growth by counter is taken off. Both reveal rows sit 12
vB above theirs, the same 12 in each: the reveal the estimates were
built on (§5.1e) paid to a 22-byte P2WPKH script and these pay to a
34-byte P2MR one, 12 bytes outside the witness. The keys cost what
was estimated. A hybrid leaf signs two messages for one input, BIP
342's with `key_version` 0x03 for the SHRINCS key and 0x04 for the
P-521 key, which the run asserts are different.

Ten damaged copies went to the node's `testmempoolaccept`, none
needing a second SHRINCS signature: in A the SHRINCS signature stays
sound and only the P-521 one is damaged, and B has no SHRINCS key.
Each came back `mempool-script-verify-flag-failed` with its reason:

| The copy | The node's reason |
|---|---|
| B, one bit of the signature flipped; B, the R parity bit flipped | Invalid P-521 signature |
| B, the signature one byte short; A, the two signatures in the other order | Invalid P-521 signature size |
| B, hash type 0x00 appended as a 133rd byte | Invalid P-521 signature hash type |
| B, signed over the SHRINCS message (`key_version` 0x03); B, signed over BIP 342's (0x00) | Invalid P-521 signature |
| A, the P-521 signature empty beside a sound SHRINCS one | Script failed an OP_CHECKSIGVERIFY operation |
| B, the signature empty | Script evaluated without error but finished with a false/empty top stack element |

The two `key_version` rows are the ones that matter for the hybrid:
a P-521 signature over the message the SHRINCS key signs, or over
the message a 32-byte key would sign, is refused, so a signature
cannot move between key types on one transaction, which is what BIP
342's `key_version` is for. The empty-signature rows are BIP 342's
own: an empty signature fails the check without spending budget, and
`OP_CHECKSIGVERIFY` fails the script where `OP_CHECKSIG` leaves a
false result.

The five sound transactions were accepted by the same call, sent
through the node and requested by both of its full-relay peers. At
the time of writing no block had been found for half an hour and the
network's explorer was re-indexing from its genesis, so their heights
are not yet recorded; `data/shrincsnet-p521.json` holds the
transactions, sizes, fees and reasons, and the heights are added
when they are mined. The key has used counters 0 to 7; 760 440 sat of
test coins rest at the same script as before. What this shows: the
hybrid of §5.1d is one leaf today under a published draft, at the
estimated size, and a node with the draft's code refuses every
damage tried at its mempool's door. What it does not show: a block
with such a spend refused (regtest only, §5.1f), and the draft's
validation-weight argument, which is for a block full of such checks
and not for five transactions.

### 5.1k The vault's key rotating through its change, on a node (v2.50) [measured: regtest]

Row 4 of §6.1, which §5.1h analysed and did not build. Run on
24 December 2026 (`experiments/shrincs-reveal/regtest_vault.py`,
results in `data/regtest-vault.json`) on a regtest of the
`bitcoin-hashcover/bitcoin` branch at `4c336d6`, the build of §5.1f
and the HTLC run, with the reference `shrincs-bip` at `9a04e76`
signing. The vault script is one leaf, `<48-byte key>
OP_CHECKSHRINCS`, 50 bytes, under a P2MR output with no key path; a
key is an unbalanced tree of depth 15, so 16 leaves and 16 payouts,
the size §5.1h proposed. Nothing of the wallet: keys and state live
in the script, and the node does the validating.

**The rotation (phase A).** Four deposits fund S1. Sixteen payouts
each spend one vault coin, pay 30 000 sat to a fresh P2WPKH output
and return the change to the vault; the last two return it to S2,
the next key's script, so the succession is signed by the key it
replaces, on chain. All sixteen were accepted by the node's mempool
under its own relay rule and mined.

| counter | signature | payout, 1 in 2 out | §5.1h's estimate |
|---|---|---|---|
| 0 | 548 B | 277 vB | 266 |
| 7 | 660 B | 305 vB | |
| 8 | 677 B | 309 vB | |
| 14, 15 | 773 B | 333 vB | 326 |

The signature grows 16 bytes a counter (17 once at counter 8, for
the index byte), the payout 4 vB. The estimate is 11 and 7 vB low:
it priced both outputs as P2WPKH, and the change here is a 43-byte
P2MR output, 12 vB more; and the tree's last two leaves share a
depth, so the largest signature is 773 bytes, not 788. Today's
payout is 141 vB; so a vault payout under this scheme costs 2.0 to
2.4 times today's.

With no leaf left, the two coins still on S1 moved to S2 in one
transaction through the key's stateless half: two 5 777-byte
signatures, 3 053 vB. A deposit paid to the retired S1 afterwards
was spent the same way, 1 553 vB (§5.1h's 1 573 was for two
outputs). Both relayed under the node's rule. One observation about
the reference: asked to sign at counter 16, past the tree, it does
not refuse; it returns a stateless signature (5 777 bytes, valid).
A signer that keeps its counter in a wider integer than its tree
will therefore not notice exhaustion by an error, only by the size
of what it signed. *Requirement for the signer in `sb`, carried
from this run (v2.51):* at a counter equal to the tree's size the
signer refuses with an error; it never falls through to the
stateless half, which is reached only by the explicit recovery
path. Its test asks to sign at exactly that counter and expects the
error, not a signature. *Done (v2.56):* `crates/sb-shrincs` in `sb`'s
workspace: the scheme is the published `shrincs` crate (0.2.0,
pinned; it follows the text of 7 December, which for trees no deeper
than 32 writes the same bytes as the current one, so the crate's
allowed depths stop there), checked byte for byte against the
reference at `f1af5a7` for the three shapes `sb` will use; around it
the signer with the refusal above, the leaf, the P2MR output, the
branch's sighash (key version 3) and the witness, all against
vectors from `reveal_check.py`. *Derivation (v2.57, from the auditor's reading of the signing-device
pitfalls):* a wallet key's 48-byte seed is HKDF over the name *and* the
tree's shape, so that one name under two prunings is two keys with no
one-time key in common; the library's leaf keys depend on the seed and
the leaf's place alone, so the binding has to be ours. The device model
is **one wallet**: the operator wallet computes the whole key (no half
of a root supplied from outside) and both halves sign deterministically
(no randomizer to leak the seed). A split signing device or a hardware
wallet is outside this model, and taking one on re-opens the device
review the notes lay out — signing on two independent devices and
comparing, and retiring a device after a few refusals, since refusals
leak too. The disposition is conditional on the model, not a waiver.
*And in the wallet (v2.57):* a profile
whose boundary says `vault_scheme: shrincs` keys the vault with the
operator wallet's SHRINCS keys (`sb vault-key`, `BOUNDARY.md` "The
vault's scheme"); `sb payouts` reserves each leaf in the wallet file
before it signs, refuses past the tree and refuses a counter below the
stateful signatures the chain shows under the current key (the ledger
reads them off the witnesses), and `--succeed --recover` is phase B's
recovery, the stateless half once. Run end to end over the mock chain
(`crates/sb-cli/tests/vault_pq_e2e.rs`): payout, the damaged counter
refused, the recovery to the next key, the next key's first payout; the
first run of that test on the server found the succession with nothing
pending moving one coin where its text promised all, and the input
planner now sweeps every coin for that succession (v2.58; the caller
asks for the sweep, since an OP_RETURN transfer's outputs add up to
nothing as well and must take one coin). The
product's own payout is accepted by a regtest node of the rules in "On
the node" below. *The review of that build (26 December; v2.61):* the
counter lived in the wallet file, which every command saves, so a
`send` that loaded before a payout reserved a leaf wrote the old counter
back; the recovery counted the next key from the wallet's state, so a
copy from before a succession could not recover; the chain-read bound
took the higher of the two counters the deepest leaf can mean and
refused an honest wallet at its last leaf; a succession's signed bytes
were not kept, so between its signature and its block the wallet was
told to recover; leaves were reserved before the checks that could
still refuse; a succession riding on a payout left the other coins on
the retired key. Since v2.61 the state is a file of its own written only
by the payout path under its lock and never lower; the recovery counts
from the key the chain shows; the ledger reads the counter off the
signature's leaf index (`counter_of_signature`), exact to the leaf;
the succession is kept with its bytes and sent again, and a run before
its block is told to wait; every check comes before the reservation;
every succession moves every coin (`BOUNDARY.md` "The vault's scheme").
A reorganisation that drops a confirmed succession's block leaves the
chain at the old key and the state at the new; the next run meets the
mismatch, and the recovery sweeps the old key to the new one through
the stateless half, so the old key's leaves are never used again at
the cost of one stateless sweep (the auditor's question on the pass);
if the state had already moved past the dropped succession's key, the
recovery moves the coins to the state's key and its counter stands,
since that key's leaves may be on the chain. *The second pass of the
review (27 December):* the chain-read bound counted the blocks' spends
only, so a copy of the wallet from before a payout — a backup restored,
a standby started — met the same counter while the payout waited for
its block, and would have signed the same leaf over another message;
the files cannot tell two copies apart, but the network can: the bound
now counts the mempool's spends of the key as well, and the copy is
refused and sent to the recovery. The focused pass on that fix found
the bound still the maximum of two readings that could each fall
short — the blocks' half read from a ledger that may be behind the
node, the mempool's half from a query keyed on the coins this run
would spend (Core RPC) or on a capped address list (Esplora) — and a
guard against a one-time leaf's reuse must fail closed, so the bound
is now built to be complete or to refuse: the payout path first
requires the ledger's last block to be the chain source's at that
height, by hash, and the chain source's tip no higher (`run sb sync
first` otherwise; the hash, because a fork of equal height could hold
the spend); the question to the publisher's node is asked about every
unspent output of the key's script the ledger shows (`unspent_of`),
not the coins of this run, and it counts every spend that node knows,
in its mempool or in its blocks, since the publisher may be another
node than the chain source (a light client's indexer and its full
node; `--publish-via`) and a spend confirmed there before the ledger
read it must count; Core RPC answers with `gettxout` (gone: spent
somewhere) and `gettxspendingprevout` (the mempool's spender), and an
output gone with no mempool spender is an error — a block the ledger
has not read, or another fork — rather than a smaller count; Esplora
answers with `/tx/:txid/outspend/:vout` for each (exact, one answer
each, confirmed or not) and the capped `/address/:a/txs/mempool` only
as an extra; Electrum with `get_history`, blocks and mempool alike; an
answer a backend cannot give completely is an error, never a shorter
list (`spenders_seen`); and the chain source's tip is read again after
the publisher, by height and hash, so a block that arrived between the
ledger's check and the publisher's reading — which could carry the
spend the mempool no longer holds — refuses the run rather than
slipping between the two halves. The fourth round of the pass found
the second node (the publisher) and the equal-height fork; both are in
the paragraph above.
What remains is a copy whose node has not seen the spend — a
partition, or a transaction never relayed — which is the operator's
network, not the wallet's files; and a standby copy on another host
that reads the same node at the same moment as the live wallet, since
the lock holds per data directory and both could sign the same leaf
before either spend is in the node's mempool (#69): one copy runs
`payouts`, as one copy publishes an entry. That residual is one node's, so the
program refuses to sign a stateful payout when `--publish-via` makes
the publisher a node other than the chain source (the mempool half of
the bound would be that node's view alone); `payouts
--accept-publisher-view` says, for that run, that the operator accepts
it (it writes nothing down and makes nothing safer), a recovery (the
stateless half) and a listing (`--no-broadcast`) are not refused, and
the default, one node for both, has no such gap. The auditor's pass
asked for this refusal after the fourth round, and named one case the
check cannot see: a chain spec that is one URL in front of several
nodes (a public Esplora behind a load balancer, such as the default
`--chain`) is "one node" to the program while the mempool it reads may
be a different backend's than the one a copy's spend reached, which is
the same residual under one name; a vault under these rules belongs on
a single node the operator runs, read and published through the same
spec.

*The pass, on record.* The auditor's adversarial pass on the signer
(December 2026, four rounds, held private while it ran) found two
defects of one class before the code was merged: a copy of the wallet
from before a payout could sign the same stateful leaf again while the
first payout waited in the mempool (fixed by counting the mempool's
spends in the bound), and the bound could be read from an incomplete
or stale view (a capped listing, a ledger behind the node, a second
node, a block arriving between two reads; fixed by the
complete-or-refuse reading anchored on the ledger's block hash and the
tip re-read). No published version carries the signer in any form:
the two pre-releases on crates.io (0.1.0-pre.1, 0.1.0-pre.2) predate
the drafted-rules code altogether, and the first release to carry it
will carry the fixed code; no deployment with coins has a vault under
these rules. The payout lock is
an OS lock (`flock`) released with the process, so a run that died
leaves nothing to remove and two runs cannot both read a counter
before either writes it. The e2e now runs the recovery from a copy
that names the retired key (to the key after the chain's), a copy from
before a payout against the mempool, a run against a ledger behind the
node, a run between a succession's signature and its block, and the
sweep of a succession with nothing pending.
*And the swap's HTLC (v2.58, row 10 of §6.1):* a deployment whose swap
section says `htlc_scheme: shrincs` makes the Bitcoin HTLC the P2MR
output of §5.1i's two leaves, with a SHRINCS key per swap and party
(`sb/v1/htlc/shrincs/<H>/<role>/<salt>` since v2.69, the salt a
random value in the party's swap record; `SWAP.md` §9 step 3, §12); the
agreement carries the scheme, and Y reads the preimage off the P2MR
witness as off the P2WSH one. The first build gave the keys a counter in
the swap record, the review of it (26 December) showed what §5.1h had
said: nothing makes that counter safe (a restored copy signs leaf 0
again while the first spend is unconfirmed; the preimage is public by
then). *Since v2.60 the keys keep none*, as §5.1h decided: the
agreement fixes the fee rate of both spends (`htlc_fee_rate`), the
record keeps that and the height the wallet first saw the swap at, and
the one stateful leaf signs the one spend they fix — the HTLC output,
its whole value less that fee, to the signer's first receive address —
only when the chain, read from that height, shows exactly one output
to the HTLC's script, buried by the anchor depth: the auditor's pass on
the first cut found the bare chain read not robust to a reorganisation
(the funder replaces a one-block-deep funding, the claimer re-claims the
replacement, the same leaf signs a second message), so the leaf waits
for the depth the shielded side already trusts, and what it signs — the
output and the message — is written, before the signature, into a file
of its own beside the wallet file (since v2.71; the swap record mirrors
it), after which the leaf signs that message again and no other.
A second output (anyone can pay one), another fee, another destination
or any later message is the stateless half's (`--stateless`); a fee is
raised with a child. A restored wallet that has the record signs the
same bytes; a copy without the leaf's record signs once, the one time
the record would have allowed. The size estimate
now matches the node's (259, 243 and 1 566 vB; it was 14 vB over). End
to end over the mock chain (`crates/sb-cli/tests/swap_pq_e2e.rs`): a
completed swap, a refund that meets a second output and takes the
stateless half, the refusals of another fee and of an offer without
the rate; the leaves' bytes asserted against `regtest_htlc.py`'s.

*On the node (v2.58):* the mock chain validates no script, and the
first server run of the HTLC test caught nothing when the witness
helper put the preimage under the signature instead of over it (the
unit test did). So the product's own code paths were offered to a
regtest node of the drafted rules
(`experiments/shrincs-reveal/regtest_sb.py` driving the example
`crates/sb-common/examples/shrincs_regtest.rs`, which builds the
transactions through `funding::build_tx_spending` and
`HtlcPq::spend`; result in `experiments/shrincs-reveal/data/regtest-sb.json`,
25 December 2026). Accepted into the mempool and mined: vault payouts
with leaves 0, 14 and 15 (234, 290, 290 vB) and the stateless half
(1 541 vB); the HTLC claim with leaf 0 (259 vB), the refund at its
height (243 vB) and a claim through the stateless half (1 566 vB).
Refused: a leaf's signature moved onto another coin ("Invalid SHRINCS
signature"), the refund before its height ("non-final"), and a vault
spend whose control block's lowest bit is cleared (0xc0 for 0xc1: "the
lowest bit of the first byte of a P2MR control block must be set"), so
the bit, which the sighash does not cover, is no malleability of the
witness under the rules. The auditor's read of the two branches (26
December) added two hardenings: the chain reader takes a spend's
signature from the witness's first element, the same position in every
shape the branch makes, and the wallet save's directory fsync error is
propagated rather than swallowed.

*And the reveal key in the wallet (v2.62, row 3 of §6.1):* a deployment
whose carrier is `witness-shrincs` (`docs/WITNESS-CARRIER.md` §9)
publishes every envelope as §5.1f's pair: the commit to the P2MR
output of the single leaf `<key> OP_CHECKSHRINCS OP_FALSE OP_IF …
OP_ENDIF`, the reveal signed once with the key's first leaf. The key
is §5.1e's rule in the fee wallet: derived for the pair from everything
that fixes the reveal's message apart from the key (the envelope, the
reveal's outputs, memo, change and fee rate, and the commit as built
with a zero key, or a random identifier when another wallet funds the
commit), `sb/v1/carrier/shrincs/<salt>` of a two-leaf tree, so one key
meets one message and keeps no counter; the outbox entry records what
the key was derived for and what it signed, and `publish --reveal`
rebuilds the reveal from the record only (a changed field, a second
reveal or another message is refused). The relayer publishes pairs the
same way; family A reads the carrier and does not publish it. End to
end over the mock chain (`crates/sb-cli/tests/carrier_pq_e2e.rs`: a
mint's pair 442 vB, a 700-byte transfer's 565; the other two carriers'
deployments see nothing). On the node (`regtest_sb.py`, 26 December
2026, `data/regtest-sb2.json`): three pairs of one envelope from three
coins gave three keys and three commit addresses; the publisher's own
commit (153 vB) and reveal (412 vB, the figure §5.1f measured for the
experiment's) were accepted and mined, the envelope read back out of
the witness; refused: the reveal's signature over another message
("Invalid SHRINCS signature"), its control bit cleared, and another
pair's reveal on its commit ("Witness program hash mismatch").

**The counter's loss (phase B).** K2 made six payouts from S2 and
signed a seventh at counter 6 that was withheld, as a payment made
and not confirmed before a restore. Both that payout and a second
one signed under the same counter for another address validate in a
block on their own (`generateblock` without submission): consensus
sees a valid leaf, not a reused one, which is why the state is the
signer's to keep. The restored signer then read the chain as §5.1h
said it could: six confirmed spends under S2, their signatures
548 to 628 bytes, so a lower bound of six on the counter, short by
one of the truth. It did not continue the counter. It moved every
S2 coin to S3 through the stateless half in one transaction (four
inputs, 6 052 vB), and the withheld payout was refused by block
validation afterwards (`bad-txns-inputs-missingorspent`). The
stateless half is the recovery, used once; the counter is never
reused.

**Refused by block validation**, each with `Invalid SHRINCS
signature`: a payout signed with the previous key under the new
script, one bit of a signature flipped, and an amount changed after
signing.

**What this shows and does not.** The rotation and the recovery run
end to end on a node of the drafted rules, with the sizes above; the
ledger rule they need (`BOUNDARY.md`'s "outputs on the vault script"
becoming "outputs on a script of the vault's chain") is in `sb` since
v2.52, with today's signatures (the mark output it defines is what
this run's successions would carry), and the authorisation key of
§5.1h is not in code. The vault
remains one key held by the operator, as §5.1h says. A regtest, not
a public network; the same spends on SHRINCSnet would differ only in
fees.

### 5.1l The fee vault's authorisation signed with the stateless half (v2.53) [measured: the reference, no node]

§5.1h's answer for the authorisation key was the stateless scheme: the
signature travels in an HTTP request, never on chain, so its size costs
nothing metered, and one key a deposit signs any number of draws with no
counter anywhere. Since v2.53 `sb` names the key's scheme and signs a
32-byte tagged hash, the same message for every scheme (§5.1h,
`FEE-VAULT.md` v0.2). `experiments/shrincs-reveal/feeauth_stateless.py`
builds that message as `sb-common` does, for a draw and for a reclaim,
and signs both with the reference's stateless half under one key; the
figures are in `data/feeauth-stateless.json` (the reference at 9a04e76,
one core of the shared server under a load of 10).

| | |
|---|---|
| public key / secret key | 48 B / 82 B; key generation 4.2 s |
| the draw's signature | 5 777 B, indicator byte 255 (stateless); signed in 26.0 s, verified in 23 ms |
| the reclaim's signature, same key | 5 777 B, another signature; verifies; signed in 26.3 s |
| the request as the wallet would send it | 13 117 B: under the vault's 32 KiB and under the relayer's 16 KiB too |
| refused | the draw's signature over the reclaim's message; a damaged signature; another key's signature |
| the stateful half, for comparison | 548 B at counter 0: a state the wallet would keep per deposit, which the design does not take |

What this shows: the slot's message and sizes admit the scheme as it
is. The request is a third of the vault's cap, so the cap is headroom,
not the deciding line; the two caps differ for the relayer's sake, not
this scheme's. The key hash `H` that `C(scheme, P)` feeds to Poseidon
is computed here for the 48-byte key (`sb-core` splits it into two
limbs; the Poseidon step is not recomputed in Python, `sb-core`'s unit
test covers the dispatch). What it does not show: the scheme in `sb`.
The second scheme is a post-quantum backend in the product, which waits
for the owner's word and the auditor's re-audit; and 26 s a signature
on one core is the reference's price (§5.1e: 19–21 s unloaded), which a
wallet would pay at every draw and an optimised signer would not. The
verifier's 23 ms is the vault's side and is already cheap.

### 5.2 What "a post-quantum Bitcoin with Zcash's properties" means here

Nothing in (i)–(iii) has a shielded layer; the Zcash-like properties
would be *this* metaprotocol, running on such a chain. What that needs:

* **The carrier**: unchanged. OP_RETURN and witness carriers are
  Bitcoin transactions; a Core-derived chain relays them under its own
  policy. Checked on Bitcoin Quantum's regtest (v1.2, `RUNS.md`, 4
  December 2026): the OP_RETURN carrier is refused as non-standard
  (`-datacarriersize` 83), the witness carrier relays and mines; on
  its public testnet (v1.3, `RUNS.md`, 7 December 2026) the witness
  carrier was relayed between nodes and mined by the network's pool.
* **Funding the carriers**: ML-DSA keys instead of the profile's
  P2WPKH funding wallet. This stack already has the mode that
  sidesteps it: `--no-broadcast` plus the node wallet's
  `fundrawtransaction` / `signrawtransactionwithwallet` (`BOUNDARY.md`
  model 2, run on signet in `RUNS.md`); the chain's own wallet signs
  with whatever it has. What a wallet of our own would need on Bitcoin
  Quantum is small (v1.4, `RUNS.md`, 8 December 2026): the signature is
  ML-DSA-87 of FIPS 204 over BIP 341's script-path signature hash with
  a mandatory hash-type byte, in a one-leaf P2MR output; a transaction
  signed that way outside the node, with rust-bitcoin and a FIPS 204
  crate, was mined there. Whether the witness carrier's own reveal can
  sit in a P2MR leaf is read from the node's code, not run.
* **The boundary**: the HTLC of `SWAP.md` is a hash-lock plus a
  signature, so it is whatever signature the chain has; the fee vault
  signs draws with a key of the profile's choosing (`FEE-VAULT.md` §3,
  BIP 340 today, replaceable); a PIPE over ML-DSA keys is a question
  for the PIPE authors.
* **The shielded layer itself**: B and C, exactly as on Bitcoin.
  Bigger blocks change only the economics: on an 8-MB or 64-MiB chain
  a 45-KB envelope is 0.07–0.6 % of a block, not 1.2 %.

So "aiming at a post-quantum Bitcoin" is not a design choice of this
project; it is a choice of venue, and the layer's own post-quantum
work (B, C) is identical on every venue. What the venue decides is
whether B's footprint is affordable (cheap block space) and whether the
boundary is post-quantum (the chain's signatures).

### 5.3 Answer

Not as a target: no post-quantum Bitcoin exists to target. BIP-360 is a
draft without post-quantum signatures and without an activation plan;
BIP-361 waits on a signature BIP that does not exist; the mainnet
demonstration is non-standard and costs GPU-hours per spend; the
external layers move the trust into a node network. The forks are
testnets of companies with a mainnet "upcoming". (9 December: a design
for an output type and a hash-based signature is public, §5.1c; still
no BIP, no code and no network that carries it.)

As a venue for a drill, yes, and cheaply: the metaprotocol as it is
today should run on Bitcoin Quantum's testnet through the node-funded
publishing mode, with P2MR funding addresses, without changing a line
of the shielded layer. The result is a run record (`RUNS.md`) showing
that the layer survives the chain's post-quantum migration by
construction, because it never touched secp256k1 except at the
boundary, and the chain's relay policy for carriers, measured. That is
the only form of question 3 that produces evidence now; the "Zcash
properties" part of it is B and C, whose numbers come from question 2.

### 5.4 Zcash since 30 October (v0.2)

Zcash shares this project's primitives (Halo 2 and Pasta in variant A;
Groth16 and BLS12-381 in the paper's family, as Sapling), so its
post-quantum steps are the reference. Primary sources first, then
what is reported.

**Specified and deployed** [cited: `zcash/zips`; Zebra releases]:

* **ZIP 2005, "Ironwood Quantum Recoverability", Status: Final.** A
  change to how notes are derived, "designed to improve Zcash's
  long-term resilience" against quantum computers; it "does not by
  itself make the protocol secure against quantum adversaries", but
  lets a future Recovery Protocol, "expected to remain secure against
  discrete-logarithm-breaking and quantum adversaries", recover funds
  from the new Ironwood pool if the current protocols must be
  disabled. "Recovery would not be possible for funds still in the
  Sprout, Sapling, or Orchard pools"; such funds "should be migrated
  to the Ironwood pool".
* **ZIP 258, the NU6.3 network upgrade**, created the Ironwood pool;
  mainnet activation height 3 428 143. "From that point onward, every
  Ironwood-pool output note uses the quantum-recoverable note
  plaintext format."
* **NU7**'s mainnet activation height is 3 543 405 (Zebra 7.0.0,
  22 October 2026). Its release notes describe no post-quantum change.

**Reported, not yet specified** [cited: CoinDesk, 3 December 2026;
crypto.news, 3 December 2026]:

* Sean Bowe (Project Tachyon), 2 December 2026: "Given recent
  breakthroughs, Zcash can't ship new non-quantum sound shielded pools.
  The internal components of Tachyon that were not PQ-sound need to be
  substituted with (ideally) hash-based schemes".
* **Bonsai**, announced 3 December 2026 by Zakura (drawn from Project
  Tachyon and Valar Group): hash-based signatures for Zcash's
  transparent addresses; to ship "within weeks", no
  activation date announced. crypto.news gives 7 812-byte signatures,
  "a modified version of the SPHINCS hash-based signature system", and
  23.96 s to sign at the 90th percentile on a hardware wallet; these
  figures are the article's, not checked here.
* An NSA advisory urging operators of national-security systems to
  prioritise quantum-resistant digital signatures, dated 2 December
  2026 by crypto.news; CoinDesk describes it as a call for a faster
  switch.

**Re-checked on 4 December 2026 (v0.8): what Zcash has for the
shielded transactions themselves.** The owner's question: a team at
this frontier must be making the shielded transactions post-quantum,
not only recoverable. At the primary sources:

* *Post-quantum privacy of notes: a draft, two days old.* Pull request
  1499 in `zcash/zips` (2 December 2026, by an editor of the protocol
  specification, "getting my current draft up given the announcement
  today that the PQ migration needs to be accelerated") adds two draft
  ZIPs: "Xiphos: Diversifiable Kopis", a lattice key-encapsulation
  mechanism (a Saber derivative) with public-key diversification, and
  "Full Post-Quantum Privacy", hybrid note encryption from the existing
  ECDH secret and Xiphos (public key 992 B, ciphertext 1 088 B per
  output). Its own scope: "the note commitment and spending circuit
  remain unchanged"; it "does not make the underlying spending
  authorization post-quantum secure, nor protect old outputs". This is
  this study's C (§4.1), not B.
* *A post-quantum proof system: announced, not specified.* No ZIP,
  draft or pull request specifies a post-quantum proof system or pool.
  The open issue "Fully post-quantum Zcash" (`zcash/zips` 1134, opened
  in 2016) still lists "a practical PPQ-zk-SNARK" as a missing
  component. On the community forum on 3 December a protocol designer
  wrote: "The Ironwood pool is quantum recoverable but it is not fully
  post-quantum", and "I think it is obvious that there will be a
  post-quantum shielded pool in the near future. But it isn't specified
  yet". A separate team (Shielded Labs' "Epoch", announced 1 October
  2026, three cryptographers) states the goal of "production-ready,
  high-assurance post-quantum cryptography" for Zcash with formal
  verification, and says of Ironwood that it "does not make Zcash
  post-quantum today".
* *Not a counter-example:* pull request 1107 (a Circle STARK verifier
  as a transparent extension) is for verifying a second layer's
  proofs, not for shielded transactions.

So the owner's expectation is right about the direction and the
intent, and the record is: recoverability deployed; post-quantum
privacy of notes drafted with a lattice KEM; a post-quantum pool
expected by its own designers and unspecified. Nobody has published
the proof system, its proof size or its fee. §4.0's measurements are
the kind of number that design will have to meet; when Zcash's
appears, it is the first thing to compare against.
[cited: `zcash/zips` pull requests 1499 and 1107, issue 1134;
forum.zcashcommunity.com topics 59895 and 57955]

**What this means here.** Zcash's order is recoverability first (a
recovery path for existing notes), then post-quantum signatures for
the transparent side, then post-quantum internals for the next pool.
For this project the first step is already taken (§1.2: today's notes
are recoverable under a post-quantum proof of today's spend statement,
with no change to note derivation), the second is Bitcoin's (§5.1, the boundary),
and the third is B and C. Zcash's December position, no new shielded
pool that is not post-quantum sound, agrees with §4's answer: if this
project's proof system changes at all, the change worth making is a
post-quantum one.

### 5.1i The reveal on a public test network with the drafted rules (v2.43–v2.45) [measured: through the network's explorer, then on a node built here]

Row 12 of §6.1. SHRINCSnet (`shrincsnet.com`) is a custom signet,
public since December 2026, whose nodes run P2MR with
`OP_CHECKSHRINCS` in tapscript leaves from height 1850 — the rules of
the branch §5.1f built — beside the Delving design's leaf versions.
On 22 December 2026 `experiments/shrincs-reveal/shrincsnet.py` put
the witness carrier's reveal on it, with no node of this project:
coins from the network's faucet, transactions through its explorer's
REST API, and what was mined read back from there.

**The run.** One SHRINCS key, an unbalanced tree of depth 8, signs a
chain in which each reveal spends the output the one before it made.
Every output is a two-leaf P2MR output; the leaf spent is the key,
`OP_CHECKSHRINCS` and the envelope in 520-byte pushes; the sibling is
the key with no envelope, so the control block is 33 bytes.

| Reveal | Signature | Script | Virtual size | Height |
|---|---|---|---|---|
| the variant A envelope (4 924 bytes), counter 0 | 548 | 5 006 | 1 537 vB | 8038 |
| a 700-byte envelope, counter 1 | 564 | 758 | 436 vB | 8039 |
| a 100-byte envelope, counter 2 | 580 | 155 | 288 vB | 8040 |
| a 700-byte envelope, stateless | 5 777 | 758 | 1 739 vB | 8042 |

Each was relayed at 2 sat/vB and mined in the next block or the one
after. For each, the explorer's weight equals this project's own
model of it, the envelope read back from the mined witness is the
envelope sent, and the signature is the one made. The first reveal,
`672f71afa16aa0fdf00fc598852e084765f5709649117cc0722acdbe776fc587`,
carries the same envelope the project mined on public signet under a
BIP 340 key on 1 November 2026; the last is
`ba55f305a997efc7ccbd99a9681132af92c84b0030cb2aca7c0b0c1385f4d7ff`.
The whole output is in `data/shrincsnet-run1.json`.

**The stateful path past its first signature.** Counters 0, 1 and 2
of one key, 16 bytes more each, as §5.1e computed. The script binds a
counter to the one message it signs in a state file before the
signature is made, and refuses a counter recorded for another
message; a rerun resumes from the file. This is the experiment's
discipline and not a wallet's: the file is the only state.

**A one-leaf tree.** The first reveal also made an output whose root
is one leaf's hash. The network's notes call one-leaf trees
non-standard; its nodes relayed and mined the spend all the same
(counter 3, a one-byte control block, 262 vB, height 8043,
`b699544dd1601ba00c97cceabd986e3a3693305fc351a8b4a81b3acf50016065`).
The notes' sentence may be about the other leaf versions; this run
shows only what happened to a `0xc0` leaf.

**What it is not.**

* No node of this project took part in the run itself: the
  transactions went in through the explorer, and relay between nodes
  was not watched. A node built here validated the chain afterwards
  (below).
* One negative only: the first reveal with a bit of its signature
  flipped was refused by the broadcast endpoint with the node's code
  −26 and no reason text, so this run cannot say whether policy or
  the script check refused it; a node built here later gave the
  reason (below). The four tampered signatures that a
  block refuses are §5.1f's, on a node built here. No second negative
  was made on purpose: another signature under the same counter over
  another message would have published a one-time key twice.
* The commit is the faucet's transaction, not this project's, so the
  reveal's key is not bound to the commit as §5.1e has it.
* The second and fourth outputs are one address (the same key over
  the same envelope).
* The key comes from a secret written in the script. Whoever reads
  the repository can spend what the run left (961 920 sat of test
  coins at the last address then, 961 356 after the spend below).
* The network says of itself that its consensus code is unreviewed
  and that its rules will change with the drafts.

**A node of this project on that network (v2.44).** The same day
the network's node was built here from source with no local change
(`shrincsnet/bitcoin-dev`, branch `hashcover` at `7c25529`, two
commits past the `dd4b243` the network's downloads name; the two add
P-521 keys in tapscript from height 6990) and synchronised from the
genesis block from the network's own seed node, with
`assumevalid=0`, so every script of every block was run and not
assumed. It reached height 8115 with no block refused; its
deployment list reads P2MR from 1, hashcover from 1850, P-521 from
6990. It holds the faucet's transaction (height 8037) and the run's five
at the heights given above, with the sizes and weights of the table
(1 537, 436, 288, 1 739 and 262 vB) and witness items of 548, 564,
580, 5 777 and 596 bytes for the signatures. What that adds to the
explorer's word: an independent build of the published consensus
code accepted these spends under full script checks. What it does
not add: the code is the network's, built and not reviewed here;
the node spoke to the network's seed node only and did not listen; nothing was sent through
it (that is the next paragraph).
The node's answers are in `data/shrincsnet-node1.json`.

**A spend through that node, and the refusals' reasons (v2.45).** On
23 December 2026 `experiments/shrincs-reveal/shrincsnet_node.py`
made one more spend by the run's key, of the output the run left,
under counter 4 (a 612-byte signature, 272 vB), and from that one
signature five damaged copies that change bytes and never the
signed message. The copies went to the node's `testmempoolaccept`,
which answers and broadcasts nothing:

| Damaged copy | The node's reason |
|---|---|
| one bit of the signature flipped | Invalid SHRINCS signature |
| the signature one byte short | Invalid SHRINCS signature size |
| another envelope in the script | Witness program hash mismatch |
| one bit of the control block's sibling flipped | Witness program hash mismatch |
| one satoshi less in the output, so another message | Invalid SHRINCS signature |

Each reason came as `mempool-script-verify-flag-failed`: the script
check refused them, which answers what the explorer's bare −26
left open for the first of them. The sound transaction was accepted
by the same call, sent through the node, relayed by it to the
network's node and mined in the next block:
`a18fc3d7328b1c8e175aec840deb983a6625d6ac8f2bf584fa14ed71f4eb29f0`,
height 8193, read back from the node with the signature made and
from the explorer with the same weight. These are refusals at the
mempool's door of one node under its policy flags; that a block
with such a spend is refused was shown on regtest (§5.1f) and not
here. The key has now used counters 0 to 4; 961 356 sat of test
coins are left at the same address. Output in
`data/shrincsnet-node2.json`.

### 5.5 Two sets of notes of 22 December read against this study (v2.48)

On 22 December 2026 the repository `anthropics/crypto-notes`
published two long notes signed "By Claude", presented "as is" as
rough working notes, dual-licensed MIT and CC0, with scripts and
Lean proofs beside them. Note 000011, *Notes on a design for a
Bitcoin cryptography upgrade* (17 chapters, 12 appendices), is about
the proposal this section's drafts come from: P2MR, SHRINCS and
P-521. Note 000012, *Exploring post-quantum cryptography through
Zcash* (13 chapters, about 400 pages of technical notes), is about
the ground of §4 and §5.2: hash-based proofs that merge, note
delivery without curves, wallets that keep no files. Both were read
on 23 December (000011 chapters 1–14 and its `scripts/weights.py`;
000012 its overview and chapters 1–11 and 13). What follows is what
they confirm, what they add, and where they differ from this study.
Nothing here is theirs restated as ours; the pointers are to their
files.

**The weights agree to the byte.** Note 000011's `weights.py`
prices the five key types for an input in a two-leaf tree: 402 WU
for P-521, 802 for stateful SHRINCS at its smallest, 1 001 for the
hybrid. §5.1d's one-leaf estimates, 93, 193 and 243 vB, are 370,
770 and 969 WU before rounding; each differs from the note's figure
by the 32 bytes of the second leaf's hash, with the note's type byte
per key against this study's hash-type byte cancelling in the P-521
row. Its formula for a stateful signature by depth,
`531 + ceil(depth/8) + 16·depth`, is the one §5.1e measured. The
run of §5.1j (92.5 and 242.5 vB an input) is therefore also within a
byte of the note's model. Both were derived from the same drafts, so
this is agreement of two readings, not an independent measurement.

**The note's 156 SHRINCS vectors against the two references here.**
Chapter 14 of 000011 publishes 156 test vectors for verifiers of
SHRINCS 0.2.0 (66 valid, 90 invalid, each invalid one breaking a
single rule, with ten more of 2¹⁶-byte fields), aimed at checks that
a corrupted-signature test cannot see, such as a missing digit-sum
check that would let anyone forge from one stateful signature in a
median of 2³⁹ hashes. Run here on 23 December
(`experiments/shrincs-reveal/notes_vectors.py`) against the two
checkouts this study uses: `shrincs-bip` at `9a04e76` agrees on all
156; BIP 363's pull request at `19e3902` disagrees on 17, all of them
valid vectors with stateful trees of depth 33 to 65 "and greatest
index", which it rejects. That is the version change §5.1h recorded
(the tree's maximum depth and the leaf index cut from 64 to 32 bits,
`BXMSS_MAX_DEPTH`, `FXMSS_INDEX_BITS`), not a fault in either
verifier: the vectors are for 0.2.0, and the BIP's draft no longer
admits those trees. Every key of this study's runs is at depth 8 and
unaffected. The note observes that a verifier which truncates the
index or skips the depth check passes the specification's own tests
and would split a chain; the BIP version's smaller limits make that
check matter the more.

*Added in v2.49, the same day.* The vectors were then run through
the verifier of the node that validates SHRINCSnet itself,
`src/crypto/shrincs.cpp` of the `hashcover` branch at `7c25529`,
the build of §5.1i and §5.1j, by a 30-line harness around its
`shrincs::Verify` (`experiments/shrincs-reveal/notes_vectors_node.cpp`,
built with the node's `sha256.cpp` and nothing else of it). It agrees
with all 156, and with the ten long vectors of `verify_long.csv`
(fields of 2¹⁶ bytes or more; `9a04e76` agrees with those too). So
the node accepts the depth-33-to-65 trees that BIP 363's `19e3902`
rejects: its constants are `FXMSS_HEIGHT 255`, `FXMSS_INDEX_BITS 64`
and a stateful signature of at most 4 619 bytes, the 0.2.0 shape.
Read plainly: the network this study measured on runs the
specification's 0.2.0 tree limits, and the BIP's current text has
narrower ones; a key with a tree deeper than 32 would be spendable
on SHRINCSnet today and invalid under the BIP as now written. No
coin of this study is such a key (depth 8 throughout). This is a
drafts-in-motion observation, as §5.1h's was, and no finding
against either; it is recorded because the two documents a reader
would check against each other differ on it.

**What 000011 says that bears on §5.1.**

* *The unknown-key hook (its chapter 7, "A key in the wrong leaf").*
  The note argues that under two kinds of leaf BIP 342's rule, "any
  non-empty signature passes under a key of unknown type", should be
  replaced by failure for all but values reserved for upgrades,
  because a backup leaf given the wrong version or a key of the wrong
  length is then spendable by anyone who knows the script. The draft
  §5.1j ran, bip-p521-tapscript, is built on exactly that hook in the
  `0xc0` leaf, and says so: before its activation "any non-empty
  signature satisfies a 66-byte key". On SHRINCSnet the rule is
  active, so the run met the enforced form; a coin paid to such a
  leaf on a network where it is not would be the note's case. For
  this study's carrier the point is already made another way in
  §5.1d: a reveal key is a short exposure, a vault or wallet key is
  not, and only the first may take a leaf whose rules are young.
* *The validation charge (its chapter 6).* The note measures a
  P-521 check at 7.4 units of a BIP 340 check (its own verifier 6 to
  7, or 4 with a 256-bit challenge), and so would charge 370 weight
  units at 50 a unit, or make an input's whole weight its budget. The
  draft §5.1j ran charges 201 and admits the shortfall (a block full
  of such checks 21 to 48 % slower than today's worst case, its own
  table). §5.1j's five transactions say nothing about a block's worst
  case, as that section states; the note's figures are the ones to
  read for it.
* *A constant root for a key that never signs statefully (its
  chapters 4 and 13).* The note asks that a backup key close its
  stateful mode with one public, nonzero constant that is the same
  for everyone, so that a host which completes an HSM's key cannot
  plant a stateful root of its own, and notes that the
  specification's rule for valid keys needs an exception for such
  keys. §5.1h read BIP 363's "Disabling a Signing Component" from the
  reference and ran it: the same mechanism, seen from the key's side
  (another key, visible where the script is published). The two
  readings agree; the note adds the reason to standardise the
  constant.
* *The cover condition (its chapter 2) and a stateless input's fee
  (its chapter 9).* A contract that relies on an ECC leaf must be
  completable through a PQC leaf, unaided, at the same transaction.
  This study's contracts (commit and reveal, the vault's payouts,
  the swap's HTLC of §5.1 row 10) were run with SHRINCS keys alone,
  with no ECC leaf to lose, so the condition holds by construction;
  what carries over is the fee clause: a PQC spend weighs more, and
  the note shows that a stateless input (about 6 000 WU) cannot ride
  as a fee-paying child under BIP 431's 4 000-WU cap. The vault's
  payouts pay their own fee from their own input and are not in that
  case; a fee bump of a reveal by a child would be.
* *Data in a stateless signature (its chapter 8).* The note makes a
  valid stateless SHRINCS signature in which 5 072 of 5 777 bytes
  are chosen text, to show that a byte discount for SHRINCS would be
  a discount for storing any data. For the witness carrier this is a
  second place an envelope could sit, at full weight today and so
  with no gain over the inert branch; it would change the carrier
  rule's reading of "the revealing input" only if such a discount
  came. Noted, not pursued.
* *Shared signatures (its chapter 10), many keys (its chapter 12),
  signing devices (its chapter 13).* One signature for all of a
  transaction's inputs under one key, 307 WU an input after the
  first, which cannot be added to an existing leaf later; a proof
  that forging under any of 2²⁷ keys is no easier than under one
  (2¹²⁷ classical, with 24-word seeds); a seed pruned two ways or a
  host that supplies half a key as ways a device goes wrong. None
  changes a row of §6.1; the first would matter to a wallet that
  sweeps many notes' fee coins, which this design does not do.

**What 000012 says that bears on §4 and §5.2.** Its twelve ledgers
are built from an empty chain and are not Bitcoin designs, but three
of them meet §4's questions head on.

* *Sizes against §4.0–§4.0a (rows 6, 7, 16).* Its hash-based
  *recursive design* merges proofs of 81 kB (a merge about 0.7 s on
  one core) and seals a block in 60 kB, which further layers bring to
  29 and 15 kB at a price in time and assumptions; in a full block of
  500 payments that is 0.47 kB a payment on chain, before a memo of
  about 2 kB. §4.0a's batch measured 2.4–15 KB a transfer in Plonky2
  and a client proof of about 125 KB; §4.0h's Plonky3 port 1.3 ×
  that in bytes. The note's final proofs are smaller than this
  study's by four to eight times, on a different relation and a
  purpose-built prover; its per-payment on-chain bytes are in the
  range §4.0e priced. No figure of this study moves; the note shows
  where the range's floor is with today's techniques.
* *The composition argument of §4.0f (row 14).* The note names the
  obstacle §4.0f met: a proof that verifies another runs the hash's
  code, so the random oracle "has no circuit" and extraction stops
  one level down. It assumes extraction for its recursive design, as
  §4.0f's second half does, and builds a third ledger, the *logged
  design*, that proves it: each proof leaves about 0.6 kB of digests
  on chain, from which validators derive the challenges themselves,
  and a classical attacker needs about 2¹¹¹ work to create money
  (its Theorem A; Lean for a model). Its Conjecture 3 says such a
  proof costs about 2λ bits per challenge per proof. For zero
  knowledge across the composition it proves a barrier for the usual
  simulator and gives, instead, an unconditional hiding argument for
  the outer proof's Merkle leaves (a salt mixed into the leaf under a
  public matrix, Halevi–Micali style), valid for any hash. §4.0f's
  argument, stated for an oracle model where proofs may speak about
  the oracle, is the heuristic side of this; the note's two
  constructions are what a full answer to row 14 would cost.
* *Addresses and delivery against §4.1b (row 9).* The note proves
  that a wallet which keeps no files and tries T keys per payment has
  addresses linkable with advantage about 1/T whenever the KEM is a
  black box, and builds a *diversified KEM* that escapes it: one
  lattice secret, any number of addresses, 1 584 bytes an address
  and a ciphertext (against 1 568 for ML-KEM-1024), under
  Module-LWE with unboundedly many samples, or 2 384 bytes under a
  standard instance. §4.1b gave each address its own ML-KEM-768 key
  (1 184 bytes) and `pk`, and did not try to diversify; the note's
  construction is the answer to what §4.1b left open there, at the
  price of a non-standard assumption. On the download it finds that
  scanning at ten payments a second reads about 2 GB a day and that
  no stateless wallet reads much less without leaking something a
  scan hides. §4.1b's 1 088-byte ciphertext per output is in the
  same regime.
* *Aggregators (row 13).* Among the faults the note found in every
  design: a miner cannot tell a merged proof worth fetching from an
  invented one, and three relay rules of its own all let an attacker
  waste more work than it pays for. That is a named form of what
  §4.0e left "not shown" about the ordering between aggregators.
* *Balance without addition (its chapter 2).* A quantum algorithm
  for abelian hidden subgroups breaks any commitment that adds
  without limit and has short unique encodings; the sum therefore
  moves inside the proof, which §4.1b's relation already does for a
  single payer. For several payers the note prices committed pads at
  40–152 bytes; this design has one payer per transfer and needs
  none.

**What the notes do not do for this study.** They do not measure a
transaction on any Bitcoin test network; their 000011 figures are
models of the drafts, and the agreement above is between two
readings of one text. They do not touch the replay chain or the
witness carrier. And they are, by their own description, unpolished
working notes; where they state a theorem, its conditions are in the
files pointed to, and this study has not checked the Lean proofs.

### 5.1m The Waystone drafts of 30 December, and the carrier ported to them (v2.65) [cited; the port measured on the fake node and against a third party's vectors]

**What appeared.** On 30 December 2026 three draft BIPs were opened
as pull requests to a repository of the design's authors
(`BitcoinWaystone/bips` PRs 1–3: *Waystone*, the output type, header
"Replaces: 360"; *Wayscript*, the leaf language; *Schnorr signatures
over secp521r1*), with a discussion topic on Delving Bitcoin
("Waystone Updates", topic 4108, about fifty posts by 1 January). They
are the first text from the design's own authors; §5.1d–§5.1l were
built against the Hashcover branch's rules, which are not these.
Read here on 31 December and 1 January.

**The output type.** BIP 360's is kept: `OP_2 <32 bytes>` (witness
version 2), a control block of `1 + 32·m` bytes for a path of `m`
hashes, `m ≤ 128`. What changes is the leaf. A Wayscript leaf has
version `0xc2`. *Any other leaf version is undefined, and a spend
under an undefined version succeeds without executing the script*
(the drafts reserve them for soft forks). So the leaf of §5.1d–§5.1l
(`0xc0`, control byte `0xc1`, `OP_CHECKSHRINCS` = `0xd2`) is, on a node
of the drafts, an anyone-can-spend output once its leaf and path are
published, and the reveal's signature is never checked. That leaf
stays valid where the branch's rules run (SHRINCSnet, §5.1i; the
branch's regtest, §5.1f) and nowhere the drafts run. A carrier that
wants both has two modes, not one.

**Wayscript, as it touches the carrier.** Public keys are
`key_type ‖ key_data`: `0x01` secp256k1 (32 bytes of data, 64 of
signature, 50 of cost), `0x02` secp521r1 (66, 131, 131), `0x40`
SHRINCS (48 bytes of data, a variable signature, cost = its size). The
ordinary `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD`
dispatch on the type byte; unknown types pass (the drafts' upgrade
hook). Hybrids are made in Script from single-key leaves; the
"recommended default" in the topic is a secp521r1 leaf and a SHRINCS
leaf, and a standalone secp256k1 leaf is allowed (added, a co-author
wrote on 30 December, for agreement; 256-bit elliptic curves were put
in "an implied 80–90-bit range" there). The SHRINCS context is
`bitcoin0` (the branch: `bitcoin/tapscript`). A hash-type byte is
required and explicit, one of `0x01 0x02 0x03 0x81 0x82 0x83`; `0x00`
is not allowed (the branch: no byte). The message is
`hash_TapSighash(0x01 ‖ …)` (epoch 1), with a hash of the inputs'
annexes after the sequences, a `spend_type` of `2 + annex_present`,
and an extension of `hash_TapLeafPath(tapleaf_hash ‖ merkle_path)`,
the whole public key and the code-separator position (the branch:
BIP 342's message with `key_version` `0x03`). Initial witness
elements may be up to 6,000 bytes; a large element may only be moved,
dropped, sized or consumed by a signature opcode. The fee budget is
the witness size with no 50-byte allowance. The drafts name their
reference implementation and test vectors as to come.

**Rule by rule against the branch.**

| | Hashcover branch (§5.1d–§5.1l) | Waystone drafts (this section) |
|---|---|---|
| output | `OP_2 <32>`, P2MR | the same |
| leaf version / control byte | `0xc0` / `0xc1` | `0xc2` / `0xc2` |
| SHRINCS check | `OP_CHECKSHRINCS` (`0xd2`) against a 48-byte key | `OP_CHECKSIG` against `0x40 ‖ key` (49 bytes) |
| hash-type byte | none | required, `0x01`… |
| message | BIP 342's, `key_version` `0x03`, epoch 0 | epoch 1, annexes hashed, leaf bound through its path hash, whole key in the message |
| SHRINCS context | `bitcoin/tapscript` | `bitcoin0` |
| stateful first-leaf signature | 548 bytes | 549 bytes |
| a leaf of the other's version | undefined → `OP_SUCCESS`-like, spend succeeds | undefined → spend succeeds |
| where it runs | SHRINCSnet, the branch's regtest | a third party's Core branch (below); no network |

**The carrier ported (`witness-wayscript`).** `docs/WITNESS-CARRIER.md`
§10. The same inert branch behind `<0x40 ‖ key> OP_CHECKSIG` in a
Wayscript leaf; the reveal signed once with the key's first leaf
under the drafts' message and context, the hash-type byte appended;
the key derived per pair as in §5.1e with the rules in the derivation
(`sb/v1/carrier/wayscript/<salt>` against `sb/v1/carrier/shrincs/<salt>`),
so that the same pair's fields under the two rules are two keys and
no key meets two messages; the record and the fail-closed signer
unchanged, the signer computing the message under the commit's rules.
The three witness rules are disjoint by their heads, and the fuzz and
property tests check it. The branch's mode stays as it was for the
networks that run it. In the crate the rules are a module beside the
branch's (`crates/sb-shrincs/src/wayscript.rs`): leaf, control block,
annex definition, message, signing with the context and the byte,
verification that refuses another key type, a missing or other
hash-type byte, an element over 6,000 bytes, and the branch's context.

**What checked it.** No node of the drafts has run here yet. A third
party published, on 1 January 2027, a branch of Bitcoin Core with the
drafts (an organisation named `bitcoin-2050`: a Core branch
`waystone` behind a build flag, a Python reference of Wayscript in its
functional test framework, a demo, and a file of 365 spends, 161 of
them valid, of which eight carry SHRINCS messages and five are
SHRINCS-only valid spends), along with a Rust SHRINCS crate
(`bitcoin2050-shrincs` 1.0.0, following the BIP draft at its
28–30 December revision, with the pinned `shrincs` crate as its
differential oracle) and a proof repository. The five SHRINCS-only
spends and one refused one (a SHRINCS signature made over BIP 342's
message under a `0x40` key) were extracted into
`crates/sb-shrincs/tests/data/wayscript_shrincs_vectors.json` with
their provenance, and `tests/wayscript_vectors.rs` recomputes each
message and hash from the module and verifies each witness's large
element with it: 5 accepted, the refused one refused, the flipped
hash, another key type and a missing hash byte refused. That is an
agreement between two independent readings of the drafts on the
message and the check, not a node's acceptance. The port's own pair
runs through the fake node end to end
(`carrier_under_the_waystone_drafts_end_to_end`: the reveal
`[549-byte signature, leaf, 0xc2]`, the signature verified under the
drafts' message and refused under the branch's, a branch deployment
over the same chain seeing nothing). Building the third party's node
here and offering the pair to it is the next step; it was not done on
1 January.

**What this does to the study's earlier answers.**

* §5.1d–§5.1g, §5.1i, §5.1k: measured under the branch's rules, they
  stand for the networks that run them and are not measurements of
  the drafts. The sizes carry over within two bytes.
* §5.1c item 5 ("nothing to build against") is closed: there is a
  text from the design's authors, and the two questions it asked are
  answered: the reveal's inert branch fits the new leaf unchanged
  (the drafts restrict what a *large* element may do, not what a
  script may push inside `OP_IF`), and a SHRINCS signature costs a
  payout its size in budget, 549 bytes stateful first leaf.
* §5.1h, §5.1l (the vault's key, the fee vault's authorisation): the
  signing shapes are the same under the drafts with the type byte and
  the hash-type byte; the owner's decision that the fee vault's slot
  stays BIP 340-only (25 December) is unchanged by this section.
* §6.1 row 3 gains the second set of rules; row 12 notes that the
  network with the output type (SHRINCSnet) runs the branch's rules,
  not the drafts', so a reveal under the drafts has no public network
  yet.

**Context, not a finding (corrected in v2.68).** The drafts' remark on
256-bit curves comes with no published algorithm. A series of preprints
of October to December 2026 claims sub-exponential classical
elliptic-curve discrete logarithms: Akshima, Bacho, Huang, Kiltz and
others (28 October; ePrint 2026/3187), Kaarelson (31 October, version 2
of 1 November), Liu, Zhang and Ren (24 November; ePrint 2026/3020), and
on 16 December K. Zhang's `L_p[1/2, sqrt(12)]` for every curve over a
prime field, a paper its own repository calls "primarily AI-generated"
and awaiting independent review (its Lean theorem leaves the coefficient
unspecified; the `sqrt(12)` "awaits full formal verification", the
readme says); E. Kiltz's variant of the same day lowers the constant to
`L_p[1/2, 2]`. The analyses read on 31 December and again on 2 January
show no practical attack. Menezes's note of 18 December (his posts of 16
to 18 December): ignoring every hidden constant, the 16 December
algorithm costs about `2^151` for a 256-bit prime and Kiltz's about
`2^87.5`, against Pollard rho's `2^128`; the one estimate with the
constants that he relays (the Ethereum Foundation team's, 17 December)
is about `2^391` with `2^53` of memory and a crossover with Pollard rho
near 2,104 bits, so the attack "is not currently a threat" and "more
experimentation is needed". MPCVault's analysis (19 December) is of a
narrower claim: a separate supplement the author shared with them, read
with the repository at revision
`90fe9f2b74a83b6138af0063688356711ea81b78`, proposes the coefficient
`sqrt(6)` for a special class of curves with additional algebraic
structure, secp256k1 among them (the repository's index lists no such
paper). MPCVault's machine-checked theorems fix no value of the
coefficient; its earlier presentation had put the leading term alone at
about `2^107.1` for secp256k1's field size (`2^111.6` under the other
size convention), and the post says why that bounds nothing: an
asymptotic coefficient whose error term is of unspecified size at 256
bits, a size convention that moves the answer by more than four bits,
and units that differ. Its verdict: "a conditional result with a
rigorous formal foundation", whose reading "as a concrete change to
Bitcoin's security" depends on evidence "beyond the established
theorems". postquantum.com (updated 23 December) finds no author
claiming an advantage over Pollard rho at the key sizes in use; the
philly-bitdevs reference (10 October) covers the October claims only. So
the figures below `2^128` (Kiltz's `2^87.5`, the `2^107.1`) ignore the
hidden constants or the error term, and the one estimate with the
constants is `2^391`. The study records the claims as the reason the
drafts give, not as a change to what it relies on; its line B uses no
curve.

## 6. Recommendation of the study

1. **A: no**, unless the owner wants the ceremony-free property or a
   common stack with confidant for their own sake; then as a separate,
   so-justified decision, not as a post-quantum step. *Status (1 November
   2026): the owner took that decision for the ceremony-free property
   on 30 October; A exists as its own family (`VARIANT-A.md`,
   `PROFILE-A.md`, `variants/a-halo2`), run on signet, and is not
   counted as post-quantum progress; B and C remain this thread.*
2. **B: the core of the thread, measured before chosen.** One
   experiment in the spirit of `experiments/`: the transfer relation in
   one or two hash-based systems with zero knowledge at 128 bits, proof
   size and proving time on this laptop, and the carrier arithmetic of
   §2.2 applied to the result; a decision gate on footprint set by the
   owner beforehand. *Status (4 December 2026): a first
   measurement is in §4.0; the gate is not passed.*
3. **C: analysed in the same document**, with the envelope and address
   sizes of §4.1 made exact for this profile and the
   ciphertext-consistency question settled, because B without C is a
   proof system no adversary needs to break.
4. **The venue: a drill on Bitcoin Quantum's testnet** with the current
   code, no shielded-layer changes, recorded in `RUNS.md`; nothing more
   until a post-quantum output type exists on Bitcoin's own signet.
5. **Not now**: anything that waits on BIP-360/361 activation, on a PQ
   signature BIP, or on PIPEs over post-quantum keys. *On the last
   (23 December 2026): the first figure for a witness encryption
   under a hash-based verifier is EPOQUE's estimate of about 390 TB a
   key release, for statements of 2¹⁷ constraints with larger ones
   "reduced to this size by recursion", security conjectured and a
   quantum analysis called "still required" by its authors
   (`REMAINING.md` §3.3a). The recursive proofs of §4.0 are the shape
   such a lock would take as its statement; the size keeps it out.*

Added in v1.5 (9 December 2026): none of the items changes. Bitcoin's
design (§5.1c) gives items 2 and 7 a second reason, since a proof
system on hashes is also the answer to a weakening of 255-bit curves
that needs no quantum computer; and it fixes what item 4 waits for: an
output type on Bitcoin's own test network, with SHRINCS, not ML-DSA.

Added in v1.7 (11 December 2026): no item changes. §5.1d reads the
drafts posted since and answers the two questions §5.1c left: the
witness carrier fits either drafted output type for both families,
and a signature's cost is tabulated per scheme. Item 2 gains a
dependency it did not have: one of the two drafted output types limits
a script to 10 000 bytes, and under it no hash-based proof measured in
§4.0 has a carrier.

Added in v0.2 (3 December 2026):

6. **The current families stay as they are.** Variant A and the
   paper's family are pre-quantum and say so; nothing here changes
   their code. A post-quantum backend, if the owner chooses B, is a new
   family behind the existing family boundary (the shared
   `sb-common` layer, the profile's `family`), added beside the others
   and reviewed before use.
7. **Measure B on the replay proof too.** The experiment of item 2
   should include one step of a hash-based replay proof, because the
   light client is where a forged proof does the most damage (§1.1).
8. **A recovery-path analysis, on paper.** For each family, does the
   key hierarchy give a note's owner a hash-preimage secret it could
   prove knowledge of in a post-quantum statement, so that today's
   notes stay recoverable as Ironwood's are? If yes, say so in the
   profiles; if no, say what change to note derivation would give one,
   as ZIP 2005 does for Orchard. The first half of the question is
   §1.1's: whether the leaf, through the key-committing encryption,
   binds a note's value and owner against a discrete-log adversary.
   A study item, not code. *Answered in §1.2 (v0.3): yes to both, in
   both families; the swap's locked notes excepted.*

### 6.1 The open questions and where each stands (v1.8)

The owner's instruction of 11 December 2026: work through every
unsolved question of this thread as information arrives, follow the
drafts as they change, postpone nothing. This table is the list; a
version of the study that moves a row says so in the changelog.

| # | Question | State on 11 December 2026 | Where |
|---|---|---|---|
| 1 | Does the witness carrier fit Bitcoin's next output type? | yes for both families, on the drafts; **a node built from one draft mined the reveal** (regtest), and since 13 December the draft's own relay rule passes it between nodes | §5.1d, §5.1f |
| 2 | What does a signature cost the carrier and the boundary? | computed; the reveal's SHRINCS rows measured against the reference; **the P-521 and hybrid rows measured on SHRINCSnet (a public test network running the draft)** under a draft of 22 December that fixes the encoding: the inputs within half a vbyte of the estimates, the reveals 12 vB above for the output script's size | §5.1d, §5.1e, §5.1j |
| 3 | How does a reveal key keep its state? | it keeps none: one key, one message, by derivation; run in the experiment (§5.1e) and **in the wallet** (v2.62: `carrier: witness-shrincs`, the key derived per pair in the fee wallet, the entry's record and its refusals), the wallet's own pair accepted by a regtest node of the rules; **v2.65: the same derivation under the Waystone drafts** (`carrier: witness-wayscript`, the rules in the key's info so that one key never meets the two messages), checked on the fake node and against a third party's vectors, not yet on a node of the drafts | §5.1e, §5.1k, §5.1m |
| 4 | How does the vault's key keep its state, one key signing every payout? | analysed and **run on a regtest node**: a key of 16 leaves signs 16 payouts (277–333 vB against 141 today) and hands the vault on through the change; the stateless half moves the coins once after a restore, and a withheld payout cannot follow; the ledger's rule for the chain of scripts **in `sb`** (v2.52: the succession mark, `sb payouts --succeed`); **the signer itself in `sb`** (v2.57: `vault_scheme: shrincs`, leaf reservation before signing, the chain-read counter bound, succession and recovery; v2.61, after review: the state in its own file, never lowered; the bound exact to the leaf; the recovery from the chain's key; the signed succession kept; checks before reservation; every succession a full sweep), its payouts accepted by a regtest node of the rules (v2.58) | §5.1d, §5.1h, §5.1k |
| 5 | Does variant B have a carrier? | **yes under P2MR with OP_CHECKSHRINCS**: a 123.5 KB batch envelope relayed and mined on regtest; no under a script limit of 10 000 bytes, where a reveal over several inputs is not designed | §5.1g, §5.1d |
| 6 | Is there a hash-based zero-knowledge proof within the footprint gate? | not one per transfer (69 KB at best); **yes for a batch of two or more under one recursive proof**, 2.4–15 KB per transfer measured | §4.0, §4.0a |
| 7 | What does one replay step cost in a hash-based system? | **a pool runs end to end, through blocks** (sizes read against note 000012's hash-based ledgers in §5.5): a maker writes envelopes, a node carries them under P2MR and SHRINCS, a follower with no secret builds the steps from what the blocks give back and ends in the maker's state; 4–10 s a step, a 125 KB client proof; with burns, the sums minted and burned, heights and the aggregator's fee note inside the step; the vault's rule over the log is not run | §4.0b–§4.0e |
| 8 | Can today's notes be claimed after a change of proof system? | analysed: yes in both families, the swap's locked notes excepted | §1.2 |
| 9 | What replaces note encryption and addresses on 255-bit curves? | analysed as sizes, and priced in the batch: 1 643 vB a transfer at 32 with ML-KEM-768, a floor of 705; **designed and run for one transfer**: a viewing key, a hiding commitment, the note through ML-KEM-768 with the value's mask tied to the commitment in the relation, a payer's disclosure; the relation runs in the batch and the cycle with no growth of a table; **the ciphertexts through blocks, a wallet finding its notes with a viewing key**: 4 615–4 705 vB a transfer at 8; addresses do not diversify | §4.1, §4.1a, §4.1b |
| 10 | The swap's hash-locked legs and the fee vault's authorisation keys under another signature scheme | analysed: the HTLC's refund key is the reveal's case, its claim key signs one fixed spend; the authorisation is off chain and takes the stateless scheme; **the HTLC run on the regtest node**: claim 259 vB, refund 243 vB; **the authorisation's scheme is a named slot in `sb`** (v2.53: `scheme` in a draw, a reclaim and the account, the key committed through a hash, the cap 32 KiB; BIP 340 the one scheme) and the slot's message is signed with the reference's stateless half in §5.1l; **the HTLC keys in `sb`** (v2.58: `htlc_scheme: shrincs`, a key per swap and party; v2.60: no counter, as designed — the agreement's fee rate and the chain's one output fix the one stateful spend, the stateless half signs any other), its claim and refund accepted by a regtest node of the rules; the authorisation slot stays BIP 340 by the owner's decision of 25 December 2026 | §5.1h, §5.1k, §5.1l |
| 11 | The commit's key path rests on secp256k1 | noted; an output type without a key path removes it | §5.1d |
| 13 | Who aggregates, how it is paid, and what a batch's anchor is | **a first answer runs**: the fees as one note to a key the batch's proof binds; **two aggregators on one state run** (v2.54): a batch built before another landed stands on its past anchor, both are paid; a bundle of transfers already landed is refused whole and its proving paid nothing (the relay hazard note 000012 names, §5.5); the fee note is spent as any note; a policy for who aggregates is not designed | §4.0e, §4.0n, §5.5 |
| 14 | Is "zero knowledge only in the inner proof" sound as a composition? | written out (and set beside note 000012's logged design and re-proof barrier in §5.5): a post-processing argument that holds in an oracle model where proofs can speak about the oracle, and by the usual instantiation heuristic outside it; the transfer proof's own zero knowledge is the library's claim | §4.0f |
| 15 | The hash-only transfer relation: review, note encryption, addresses | note delivery and addresses added in §4.1b; two independent readings of the relation and the cycle in v2.62 found no break, closed the demo's unbound verification and the overlapping tags, and named what soundness rests on; a review from outside the project is still not done | §4.0a, §4.1b |
| 16 | The same batch in a maintained system (Plonky3 recursion) and at a stated full soundness | first measurement: Plonky3's recursion library builds and aggregates; its last proof is 1.3 × Plonky2's in bytes and far heavier to make; **the transfer relation is ported**, hidden and verified in a layer, and damaged proofs are refused without a panic; **a batch of eight with its statements bound is 222 KB in 286 s** (Plonky2: 130 KB, about 105 s); **the root alone at a blow-up of 64–256 is 170–153 KB** for a last level of 4–14 minutes, so the blow-up does not close the gap; **folded by 8 the root is 164–145.5 KB**, about 29 KB of it the statement's width, which a hash of the statements at every node removes: **119.1 KB in about 290 s, 106.7 KB in about 590 s, under Plonky2's 130 KB in bytes and 2.8–5.6 × over it in time**, by a local patch to the library that nobody has reviewed; **with the aggregator's key bound, 121–125 KB for 8 to 32 transfers: the same object as Plonky2's 130 KB envelope**; **the step is built as a leaf of the library's state-transition tree** (no cyclic recursion there): 214 KB and about a minute for a batch of eight at a blow-up of 16, two steps merged into one proof; **with mints, burns, the log and its sums, a chain of three steps from an empty state merges left to right into one proof of 224 KB** (28 s a step, 42 s a merge for a batch of eight); **a cycle built by leaving the left child's key on wires (a local patch): one verifier key for any length from the second node on, 232 KB and about 90 s a step**; the patch and the argument are unreviewed | §4.0g–§4.0m |
| 12 | A test network of Bitcoin's own with the output type | a public one exists since December 2026 (SHRINCSnet, a custom signet) and **the reveal was mined on it** on 22 December 2026: four spends by one key, counters 0–2 and stateless, read back through its explorer, and then found by a node built here that checked every script from the genesis block; a further spend went out through that node, which names the reason for each of five damaged copies. A regtest of a Core branch is run here as before. **v2.65**: that network runs the Hashcover branch's rules; the Waystone drafts of 30 December (§5.1m) have no public network and no reference node yet, a third party's Core branch only | §5.1f, §5.1i, §5.1m |

## 7. Sources

* The Waystone drafts (§5.1m): `github.com/BitcoinWaystone/bips`
  pull requests 1 (Waystone), 2 (Wayscript) and 3 (Schnorr over
  secp521r1), opened 30 December 2026; delvingbitcoin.org topic 4108
  ("Waystone Updates"), read 31 December and 1 January. The third
  party's artefacts: `github.com/bitcoin-2050` (`bitcoin-core`, branch
  `waystone`, commit `2d8a60db1f08255ab24e9f81c14f205df49c7bd4`,
  1 January 2027; `shrincs-rs`, crates.io
  `bitcoin2050-shrincs` 1.0.0, 31 December 2026; `shrincs-proofs`);
  delvingbitcoin.org topic 4187. The elliptic-curve claims: K. Zhang,
  "Elliptic Curve Discrete Logarithms in L[1/2] Time", 16 December
  2026, `github.com/kzoacn/math`,
  `preprints/Elliptic-Curve-Discrete-Logarithms-in-L-half-Time-December-16-2026/paper.pdf`
  (published by commit `90fe9f2b74a83b6138af0063688356711ea81b78`);
  E. Kiltz, "Elliptic Curve Discrete Logarithms in L[1/2, 2] Time", 16
  December 2026, `hexagonmath.org/pdf/2612.03048v1` (that site's own
  identifier; arXiv's 2612.03048 is an unrelated paper); Akshima, R. Bacho,
  Y. Huang, E. Kiltz, A. Nishaburi, S. Nooripoor, N. Tittelbach and
  E. Wiedijk, "A subexponential time algorithm for elliptic curve
  discrete logarithm", ePrint 2026/3187; K. Kaarelson, "A Fast
  Algorithm for Elliptic-Curve Discrete Logarithms",
  `github.com/kaarelkaarelson/fast-ecdlp` (31 October 2026, version 2
  of 1 November; Apache-2.0); Liu, Zhang and Ren, ePrint 2026/3020
  (received 24 November 2026). The analyses read on
  31 December and again on 2 January: A. Menezes, "Remarks on
  subexponential-time ECDLP attacks", 18 December 2026,
  `cryptography101.ca/wp-content/uploads/ecdlp.pdf`; M. Ivezic,
  "Subexponential ECDLP Claims: No P-256 Break Shown", postquantum.com,
  26 November 2026, updated 23 December
  (`/security-pqc/subexponential-ecdlp-attacks/`); MPCVault Team, "A
  new classical bound on elliptic curve discrete logarithms?", 19
  December 2026 (`mpcvault.com/blog/secp256k1-discrete-log-verification`);
  philly-bitdevs, "secp256k1 Master Reference: Security Status, Open
  Problems, and the October 2026 AI-Math Wave", 10 October 2026
  (`bitdevs.magicinternetmath.com/content/secp256k1-open-problems`).
* `anthropics/crypto-notes`, notes `000011-bitcoin-upgrade` and
  `000012-pq-zcash` (22 December 2026, "By Claude", MIT or CC0):
  their `README.md`, chapters as cited in §5.5,
  `000011/scripts/weights.py` and `000011/scripts/vectors/verify.csv`.
* This repository: `PROFILE.md`, `WITNESS-CARRIER.md` §6,
  `REPLAY-PROOF.md`, `REMAINING.md`, `BOUNDARY.md`, `RUNS.md`.
* ethresear.ch, *Post-Quantum Threats to Ethereum Privacy* (thread
  24450).
* Zcash: ZODL roadmap presented at Consensus, 8 May 2026 (CoinDesk,
  Decrypt, Blockhead reports); Project Tachyon (zeroknowledge.fm
  episode 388 and the Zcash community forum).
* `kupermind/confidant` README (Orchard Action circuit reused
  unchanged).
* Orchard proof size: zebra-chain, `orchard::shielded_data::
  expected_proof_size`; the halo2 book, "Orchard transaction format".
* Polygon, *Introducing Plonky2* (proof size); RISC Zero developer
  docs, *Recursion* (succinct receipt ≈ 200 kB); Zcash community forum,
  *STARK verification as a Transparent Zcash Extension*.
* ePrint 2022/1696, *Post-Quantum Anonymity of Kyber* (abstract
  read through the web-archive mirror); the `ml-kem` crate 0.3.8
  (RustCrypto) for FIPS 203.
* ePrint 2024/390 (STIR), 2024/1586 (WHIR), 2022/1341 (LaBRADOR); read
  through the web-archive mirror of eprint.iacr.org.
* arXiv 2512.10020, *A Comparative Analysis of zk-SNARKs and
  zk-STARKs* (a toy benchmark: 384 B vs 68 564 B; cited only as one
  more measured ratio).
* `bitcoin/bips`: bip-0360.mediawiki (Draft; v0.12.1 when first read,
  v0.13.0 since commit `19fd0174b11aaaf31b724c9ba3e5d5a026d4c2ad` of 4
  December 2026, last changed by
  `1520e170e6a3754924acaf6402bfb400a0f51c7b` of 18 December),
  bip-0361.mediawiki (Draft), bip-0347.mediawiki; Bitcoin Core
  PR #35107.
* Bitcoin Quantum: bitcoinquantum.com (page dated 20 August 2026),
  `btq-ag/btq-core` releases, The Quantum Insider (12 January and 20
  March 2026), Cointelegraph.
* qBTC: news.bitcoin.com (May 2025), qb.tc (not machine-readable).
* QuFi Network: Cointelegraph, 4 September 2026.
* Fireblocks / PQB: fireblocks.com/blog/post-quantum-bitcoin-pqb-launch
  (1 December 2026), `fireblocks-labs/pqb`.
* StarkWare / QSB: The Block, 26 August 2026; Cointelegraph; Forklog
  (cost recomputed to $67).
* NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA) for key,
  ciphertext and signature sizes.
* v0.2: `zcash/zips`, ZIP 2005 (Final) and ZIP 258 (Final);
  `ZcashFoundation/zebra` release v7.0.0 (22 October 2026); CoinDesk,
  "Zcash moves closer to quantum-safe transactions with new upgrade
  targeted in weeks", 3 December 2026; crypto.news, "Zcash developers
  target quantum-resistant upgrade within weeks as Bonsai cuts wallet
  signing time to 24 seconds", 3 December 2026; `bitcoin/bips`
  history of bip-0360.mediawiki.

Added in v0.9 (read on 4 December 2026; ePrint through the Wayback
Machine's copy, arXiv directly):

* [Shor95] arXiv quant-ph/9508027. [Gro96] arXiv quant-ph/9605043.
  [BHT97] arXiv quant-ph/9705002.
* [RNSL17] Roetteler, Naehrig, Svore, Lauter, arXiv 1706.06752.
  [BZG+26] Babbush et al., arXiv 2603.28846.
* [Gro16] ePrint 2016/260. [BBBPWM17] ePrint 2017/1066. [BGH19] ePrint
  2019/1021.
* [CMS19] Chiesa, Manohar, Spooner, ePrint 2019/834. [DFMS19] Don,
  Fehr, Majenz, Schaffner, ePrint 2019/190. [LZ19] Liu, Zhandry, ePrint
  2019/262. [CMSZ21] Chiesa, Ma, Spooner, Zhandry, ePrint 2021/334.
  [LMS22] Lai, Malavolta, Spooner, ePrint 2022/889.
* [CS25] Crites, Stewart, ePrint 2025/2046. [KKH26] Krachun, Kazanin,
  Haböck, ePrint 2026/782.
* [BS22] Beullens, Seiler, ePrint 2022/1341. [NS24] Nguyen, Seiler,
  ePrint 2024/1293.
* [GKS23] Grassi, Khovratovich, Schofnegger, ePrint 2023/323 (through
  a search summary, not read in full).
* [BCMS20] Bünz, Chiesa, Mishra, Spooner, ePrint 2020/499. [COS19]
  Chiesa, Ojha, Spooner, ePrint 2019/1076. [CCGOS23] Chen, Chiesa, Gur,
  O'Connor, Spooner, ePrint 2023/587.
* [KRS25] Khovratovich, Rothblum, Soukhanov, ePrint 2025/118.
* `longfellow-zk/longfellow-zk`, `binius-zk/binius64`,
  `lattirust/labrador`, `lattice-dogs/labrador` (README: AVX-512
  required).

* [CS25] E. Crites, A. Stewart, IACR ePrint 2025/2046 (the
  up-to-capacity conjectures for correlated agreement, for WHIR's
  mutual correlated agreement and for DEEP-FRI's list decoding are
  false); [KKH26] Krachun, Kazanin, Haböck, IACR ePrint 2026/782 (a
  counterexample near capacity over prime fields). Both through their
  abstracts, not read in full.
* [CCS22] Chen, Chiesa, Spooner, "On Succinct Non-Interactive
  Arguments in Relativized Worlds", IACR ePrint 2022/383, through its
  abstract.
* `Plonky3/Plonky3-recursion` at `3a69ba6` (17 October 2026), its
  readme and its `recursive_aggregation` example, built and run 12
  December 2026.
* Plonky2 1.1.0 (crates.io), as built in `experiments/plonky2-zk-shrink`.
* SHRINCSnet, `https://shrincsnet.com/`, read 22 December 2026 (a
  custom signet; activation heights as its front page states them).
* `bitcoin-hashcover/bips` at `4419bc3` (`bip-checkshrincs.md`);
  `bitcoin-hashcover/bitcoin` at `81b42da`; Delving Bitcoin topics
  3559 and 3567, read 11–12 December 2026; topic 3583 ("Deriving
  SHRINCS keys from a BIP39 seed phrase"), read 12 December 2026.

## 8. Changelog

* **v2.72** (2 January 2027) — §5.1k: a succession with more coins than
  leaves left moves the rest through the stateless half; a recovery does
  not send the succession it gives up; every chosen coin goes into the
  built spend, so no reserved leaf is left unused; the Electrum
  publisher's spender listing in the vault's e2e (`BOUNDARY.md`; #69,
  point 3).
* **v2.71** (2 January 2027) — §5.1h: the HTLC leaf's record in a file
  of its own beside the wallet file, the wallet's reading of the HTLC's
  outputs kept, the leaf's wait against the timeout (`SWAP.md` §9 step
  3, §10; #69, point 2).
* **v2.70** (2 January 2027) — §5.1k: the standby on another host
  reading the same node as the live wallet, which the per-directory
  lock does not cover, joins what remains (#69, point 3); the wallet
  file's field marks the key exhausted once the state file exists, and
  the chain's current key is found past the gap (`docs/BOUNDARY.md`).
* **v2.69** (2 January 2027) — §5.1h: the HTLC key's path carries a
  random value kept in the swap record, since the agreement names the
  keys before the funding exists (#69, point 2); the claim's fixed
  spend pays the signer's first receive address, as `SWAP.md` and the
  code say, not an address derived from the swap's identifier.
* **v2.68** (2 January 2027) — §5.1m, the elliptic-curve context
  paragraph and its sources, after #74's review (item 10): the preprints
  and the analyses are cited by title, author, date and location; the
  claims are a series of five from October to December, not two; the
  costs are the analyses' own figures (about `2^151` and `2^87.5` for a
  256-bit prime ignoring the hidden constants, about `2^391` with them),
  against Pollard rho's `2^128` as every cited analysis puts it,
  replacing a `2^126.5` that none of them gives; MPCVault's analysis is
  named as being of the narrower `sqrt(6)` claim for curves with
  additional structure, with its `2^107.1` leading-term illustration and
  the post's own reasons it bounds nothing; the philly-bitdevs reference
  predates the December preprint and is cited for the October claims
  only. The short commit pins of the Waystone artefacts (§7,
  `wayscript.rs`, the vectors) are full hashes (#74, item 9). No
  conclusion moves.
* **v2.67** (2 January 2027) — §5.1d, corrections to v2.64 after its
  review: BIP 360 is at 0.13.0 since commit
  `19fd0174b11aaaf31b724c9ba3e5d5a026d4c2ad` of 4 December, as §5.1c
  and §5.1e record, not since 18 December;
  `1520e170e6a3754924acaf6402bfb400a0f51c7b` of 18 December is the
  last of three clarifying commits within 0.13.0 and replaces four
  lines, not ten; "32 or 34 bytes" came in with
  `c383715916d7c25d3840c9689b9c03eb00cfbfe4` of 15 December; the
  single-leaf root in the BIP's words
  (`59520473c15be207f36155a0c83f0351de260436`) is cited; the one-leaf
  case is named as the one 0.13.0 changed; the sentence on a third
  party's bridge code is dropped for want of a source; a version-2
  spend on Testnet4 is anyone-can-spend by consensus and non-standard
  by relay policy. `WITNESS-CARRIER.md` §10: the Wayscript reveal's
  size is in vB. No conclusion moves.
* **v2.66** (2 January 2027) — §5.1c, corrections to v2.63 after its
  review: the date of the owner's decision on the fee-vault slot is 25
  December (row 10 of §6.1), not 26, in §5.1m too; the page's
  dual-signature condition on every curve row is quoted, so BIP 340 is
  dated alone, not beside an approved scheme, and the fee-vault
  paragraph says so; the hashes with no end date are SHA-256 and up
  and SHA3-256 and up, the 224-bit ones are dated 2031; the rule by
  security level is quoted from the page (its summary and the Annex
  C.A clause), not inferred; "a year ahead" is eleven months. No
  conclusion moves.
* **v2.65** (1 January 2027) — §5.1m: the Waystone drafts of
  30 December read (leaf `0xc2`, key-type byte, `bitcoin0`, explicit
  hash type, the new message, 6,000-byte elements; any other leaf
  version anyone-can-spend) and compared rule by rule with the
  Hashcover branch; the carrier ported as `witness-wayscript`
  (`docs/WITNESS-CARRIER.md` §10) with the rules in the key's
  derivation; the crate's module checked against a third party's
  vectors; §5.1c item 5 closed; §6.1 rows 3 and 12.
* **v2.64** (1 January 2027) — §5.1d: BIP-360 at 0.13.0 since
  18 December (explicit child sort, restated spending rules, "32 or 34
  bytes"); nothing the carrier relies on moved. Sources updated.
* **v2.63** (31 December 2026) — §5.1c: the follow-up statement of
  30 December (five agencies) and NIST's transition page of the same
  day, read from the pages: four classes named, 128-bit curves
  deprecated now and disallowed after 2027 except legacy verification,
  P-384/P-521 dated 2029–2032, SHA-256 and up, SHA3-256 and up,
  SLH-DSA, LMS/XMSS and ML-DSA with no end date, ML-DSA-65 still the
  default. Where this stack's curves and the paper's pairings fall;
  nothing in code moves.
* **v2.62** (28 December 2026) — row 15 of §6.1: two independent
  readings of the hash-only relation (`sb_note.rs`) and of the step and
  cycle (`sb_cycle.rs`) against §4.0k–§4.1b, nothing run, no break
  found; the demo now verifies against its statement and refuses one
  with a changed coefficient; the step's tags made disjoint from the
  relation's; the library commits the hash-IV binding rests on named;
  §4.0h, §4.0l, §4.0m amended (no zero-value exemption, one mint a
  step, what a spare can be). A reading by the project's own hands,
  not the outside review a backend needs.
* **v2.61** (27 December 2026) — the vault's key signer in `sb` after
  the review of its first build (row 4 of §6.1): the key's state in a
  file of its own, written only under the payout lock and never lower
  than it holds; the ledger's counter bound read off the signature's
  leaf index (`sb_shrincs::counter_of_signature`), so the last leaf is
  not refused; the recovery's next key counted from the chain's current
  key; the signed succession kept with its bytes and sent again, a run
  before its block told to wait; every refusal and deferral before the
  leaf reservation; every succession a sweep of every coin; the change
  output counted at its script's size in the fee; BOUNDARY "The vault's
  scheme". End to end over the mock chain.
* **v2.60** (27 December 2026) — the swap's HTLC keys in `sb` keep no
  counter (row 10 of §6.1, after the review of the first build): the
  agreement fixes both spends' fee rate, the one stateful leaf signs the
  one fixed spend when the chain shows one output to the HTLC buried by
  the anchor depth, and the record binds the leaf to that one message
  before the signature (the auditor's reorganisation case), the
  stateless half signs anything else (`--stateless`); the record's
  counter is gone, the size estimate matches the node's three figures,
  a deployment file with an unknown `vault_scheme` or `htlc_scheme`, or
  a scheme that disagrees with the vault script, is refused when it
  loads; SWAP §9 step 3, §12. The input planner's sweep is the
  caller's to ask for, so an OP_RETURN transfer takes one coin again
  (the review's first point, merged apart).
* **v2.62** (26 December 2026) — the reveal key in `sb` (row 3 of
  §6.1): the carrier `witness-shrincs`, §5.1f's pair published by the
  wallet with a key derived for the pair under §5.1e's rule (one key,
  one message, no counter), the entry's record and the refusals that
  keep it so, the relayer; `WITNESS-CARRIER.md` §9. End to end over the
  mock chain, and the wallet's own commit and reveal accepted by a
  regtest node of the drafted rules at §5.1f's sizes.
* **v2.58** (26 December 2026) — the swap's HTLC keys in `sb` (row 10
  of §6.1): the swap section's `htlc_scheme`, the P2MR HTLC of two
  SHRINCS leaves with a key per swap and party, the agreement's scheme
  check, leaf reservation before signing; SWAP §9, §12. End to end over
  the mock chain, and the product's vault payouts and HTLC spends
  accepted by a regtest node of the drafted rules (`regtest_sb.py`),
  after that run's first finding: the witness helper's order of the
  preimage and the signature, fixed. The vault e2e's first server run
  found the succession with nothing pending moving one coin; the input
  planner now sweeps every coin when there is nothing to pay. Rows 4
  and 10 of §6.1 updated.
* **v2.57** (26 December 2026) — the vault's key signer in `sb` (row 4
  of §6.1): the boundary's `vault_scheme`, SHRINCS vault keys of the
  operator wallet, payouts that reserve a leaf before signing, the
  chain-read counter bound, the succession to the next key and the
  recovery through the stateless half; the vault ledger records the leaf
  each spend used. End to end over the mock chain.
* **v2.56** (25 December 2026) — `crates/sb-shrincs`: SHRINCS in `sb`'s
  workspace on the published crate, pinned, with the signer's counter
  contract of §5.1k (an error at the tree's end, the stateless half on
  request alone), the branch's leaf, output, sighash and witness, and
  known answers from the reference and the prototype. Code only; no
  wallet uses it yet (rows 4 and 10 of §6.1 continue in the wallets).
* **v2.55** (25 December 2026) — §5.1d's CHECKSIGMUX bullet: the
  draft's state on 25 December (no implementation; the open pull
  request forbidding copies of large elements, which costs our scripts
  nothing; the open issue on reserved flags, which runs this study's
  own caveat). Text only.
* **v2.54** (25 December 2026) — new §4.0n: two aggregators build
  on one state; the follower takes the second although it was built
  before the first landed (a past anchor, other nullifiers), its
  outputs' positions moved by the first; a third that re-bundled the
  first's transfers is refused whole, its aggregation paid nothing; the
  fee note is spent as an ordinary input. `pool race` in
  `experiments/plonky2-zk-shrink`. Row 13 of §6.1 updated.
* **v2.53** (24 December 2026) — §5.1h: the fee vault's authorisation
  names its signature scheme in `sb` (`FEE-VAULT.md` v0.2): `scheme` in
  a draw, a reclaim and the wallet's account record, `bip340` when
  absent; the key's length and verifier by scheme, an unknown scheme
  refused by name; `C(scheme, P)` through a hash for any other scheme;
  the vault's request cap 32 KiB. One scheme implemented: the slot, not
  the post-quantum scheme (a backend; the owner's call). New §5.1l: the
  slot's 32-byte message signed and verified with the reference's
  stateless half, two messages under one key, the request against both
  caps. Row 10 of §6.1 updated.
* **v2.52** (24 December 2026) — the ledger's rule with a chain of
  vault scripts is in `sb` (`BOUNDARY.md`, "Supply"): a vault spend
  carrying one succession mark (`OP_RETURN sb/vault/next <script>`)
  and paying that script once adds it to the chain as the current
  script; deposits to retired scripts still count; `sb mint` pays the
  current one; `sb payouts --succeed` makes the succession to a fresh
  address of the operator wallet; `sb status` prints the chain. Row 4
  of §6.1 and §5.1h's not-done line updated. Code, with today's
  signatures: the rule a bounded-signature key needs, before the key.
* **v2.51** (24 December 2026) — §5.1k: the observation on the
  reference signer past its tree becomes a stated requirement for
  the signer in `sb`: refuse at a counter equal to the tree's size,
  never fall through to the stateless half, with a test that asks for
  exactly that counter and expects the error (the auditor's
  carry-forward from the review of v2.50). §5.1h's not-done line
  names the signer.
* **v2.50** (24 December 2026) — §5.1k: the vault's key rotating
  through its change, run on a regtest node of the drafted rules:
  16 payouts under one key (277–333 vB), the succession in the last
  two, the stateless half moving the rest once; a restore that reads
  the chain's lower bound and moves the coins instead of continuing
  the counter, a withheld payout refused afterwards; three refusals.
  Row 4 of §6.1. §5.1h's not-done line shortened. The notes section
  of v2.48 renumbered §5.5 (it clashed with §5.3).
  `experiments/shrincs-reveal/regtest_vault.py`,
  `data/regtest-vault.json`.
* **v2.49** (23 December 2026) — §5.5: the note's 156 vectors and
  its ten long ones also run through the SHRINCSnet node's own
  verifier at `7c25529`: all agree; the node keeps 0.2.0's 64-bit
  index and depth up to 255, where BIP 363's `19e3902` cuts to 32,
  so the live test network and the BIP's current text differ on
  trees deeper than 32 (no key of this study is one).
  `experiments/shrincs-reveal/notes_vectors_node.cpp`.
* **v2.48** (23 December 2026) — §5.5: two notes of 22 December from
  `anthropics/crypto-notes` (000011 on the P2MR/SHRINCS/P-521
  proposal, 000012 on post-quantum Zcash) read against this study:
  the input weights agree to the byte; the note's 156 SHRINCS vectors
  all pass on `shrincs-bip` at `9a04e76` and 17 of them (depth 33–65)
  fail on BIP 363's `19e3902`, the version change of §5.1h; the
  unknown-key hook, the validation charge, the constant root, the
  cover condition, data in a stateless signature; 000012's sizes,
  its logged design and re-proof barrier set beside §4.0f, its
  diversified KEM beside §4.1b, its relay hazard beside §4.0e. §6.1
  rows 7, 13 and 14 point there. (Numbered §5.3 until v2.50, which
  clashed with "§5.3 Answer".) The §5.1i heading now says "test
  network".
* **v2.47** (23 December 2026) — §5.1j: P-521 keys in a `0xc0` leaf
  under bip-p521-tapscript, run on SHRINCSnet (a public test network
  running the draft) through the node built here: a hybrid P-521 + SHRINCS leaf and a P-521 leaf,
  each as a reveal and as a plain input; the sizes meet §5.1d's
  estimates (the inputs within half a vbyte, the reveals 12 vB above
  for the output script); ten damaged copies refused with reasons,
  two of them signatures over another key type's message. §6.1 row 2
  moved. Heights to follow when the network mines again.
* **v2.46** (23 December 2026) — §6 item 5: the first size for a
  witness encryption under a hash-based verifier (EPOQUE, about 390 TB
  a key release, estimated), pointing to `REMAINING.md` §3.3a.
* **v2.45** (23 December 2026) — §5.1i: one more spend by the run's
  key (counter 4) sent through the node built here and mined; five
  damaged copies of it refused by that node's script check, each
  with its reason. No further signature was made for them.
* **v2.44** (22 December 2026) — §5.1i: the network's node built here
  from source, synchronised from the genesis block with every script
  checked, holds the run's transactions as the explorer gave them;
  §6.1 row 12 says so. §5.1h: BIP 363's option to disable one half
  of a key, read from the reference and run: another key and not a
  restriction of the same one, visible only where the script is
  published; it would matter for the vault's key, at the stateless
  price, and not for the reveal's. Not built.
* **v2.43** (22 December 2026) — §5.1i: the reveal mined on that
  network. One key, counters 0–2 and a stateless signature, the
  variant A envelope among them; sizes as modelled; a one-leaf tree's
  spend relayed too. Through the network's explorer, with no node of
  ours.
* **v2.42** (22 December 2026) — a correction: §5.1f and §6.1 row 12
  said no public test network with these rules exists. One does
  (SHRINCSnet, `shrincsnet.com`, read 22 December 2026).
* **v2.41** (19 December 2026) — §5.1h: BIP 363's text moved to
  `19e3902`; sizes unchanged, the 32-bit index padded to eight
  bytes; the old and the new reference give the same keys and
  signature bytes and verify each other's (`xref.py`).
* **v2.40** (18 December 2026) — §5.1h: BIP 360's text clarified
  upstream (sorted branch children, the 34-byte output); the runs
  here already follow it.
* **v2.39** (18 December 2026) — §4.1b: the notes through blocks.
  §4.0e's pool with the relation and two ML-KEM-768 ciphertexts a
  transfer in the envelope, on the regtest node: 4 615–4 705 vB a
  transfer at eight, the follower's state the maker's, and a wallet
  holding only a viewing key finds its notes and its balance.
* **v2.38** (18 December 2026) — §4.1b: its relation carried into
  the batch and the cycle: a statement of 18 limbs a transfer, one
  key from node 2 on, no table higher, the wrap 124.6 KB.
* **v2.37** (18 December 2026) — §4.1b, rows 9 and 15 of §6.1: note
  delivery and addresses designed for the hash-only relation and
  run for one transfer: a key that sees without spending, randomness
  in the commitment (the earlier one let a holder of an address test
  guessed values), the note through ML-KEM-768 with the value's mask
  tied to the commitment inside the relation, a payer's disclosure
  by repeating the encapsulation; 116 permutation rows against 92,
  the proof's size unchanged.
* **v2.36** (18 December 2026) — §4.0m: the audit session's read
  of the cycle's patch and relations, with the library at `3a69ba6`:
  no break found, the wires left free are the ones the library
  pinned and the challenger observes; the step count range-checked
  in the base and the wrap; the client's obligation to verify
  against the empty state as the state before, written out.
* **v2.35** (18 December 2026) — §5.1h: the swap's HTLC as a
  two-leaf P2MR output with OP_CHECKSHRINCS run on the regtest node:
  claim 259 vB and refund 243 vB against 139 and 130 today, a second
  output claimed through the stateless half at 1 566 vB, six
  wrong spends refused by block validation.
* **v2.34** (18 December 2026) — §5.1h, rows 4 and 10 of §6.1: the
  vault's key, the swap's HTLC and the fee vault's authorisation
  under SHRINCS, as analysis: which keys can be bound to one
  message, a vault that rotates through its change with the
  stateless half as the tool of a restore, an authorisation that is
  off chain and needs no state.
* **v2.33** (18 December 2026) — §4.0m: the cycle with spare slots
  and the wrap at eight slots a batch: one key over batches of 8, 7
  and 0 transfers, the wrapped proof 122.4 KB at a blow-up of 64.
* **v2.32** (17 December 2026) — §4.0l: two "not done" items
  closed as analysis: a mint's `rho` and key from its deposit is a
  rule of whoever checks the vault, over the log the step already
  binds; a sorted nullifier list would not shorten the step, whose
  tables do not grow between two and eight transfers.
* **v2.31** (17 December 2026) — §4.0m: batches of any size under
  the cycle's one key, by a bit a slot: a spare slot holds a transfer
  of a tree that is not the pool's and leaves the state as it was;
  the bits are in the log. Batches of two, one and no transfers
  verified under the same key; a spare named active and an active
  transfer named a spare are refused. §5.1f: the node test re-run on
  17 December on the unchanged build of 13 December, the same
  figures.
* **v2.30** (16 December 2026) — §4.0m: the last proof of the
  cycle wrapped at its own configuration, kd held to the node's key
  inside it, the statement one hash: 125.9 KB at a blow-up of 64,
  111.8 KB at 256, one key for both chain lengths tried; the forged
  proof is not wrapped.
* **v2.29** (16 December 2026) — §4.0m: the cycle run at eight
  transfers a batch: the fixed point at the same node, 232 KB and
  94–102 s a step, the same refusals.
* **v2.28** (16 December 2026) — §4.0m: a cycle in a library that
  has none. The left child's preprocessing commitment is left on
  wires (a local patch) and the node's relation takes the base's key
  or its own, its own named by a hash the statement carries and the
  last verifier checks against the key. The shape is brought to a
  fixed point by iteration (the second node takes its own proofs):
  one verifier key from then on, about 232 KB and 90 s a step, the
  step inside the node. A chain that names another key as its own
  yields a proof and is refused by that last check.

* **v2.27** (16 December 2026) — §4.0l: a chain of steps in Plonky3
  from an empty state. The step gains mints, burns bound to each
  transfer's `body` and capped by its fee, the log and the sums
  minted and burned; a step without a batch is a circuit of its own
  and merges with the others; the second batch spends the first's
  outputs. Three steps merged left to right into
  [empty state, state 3, 3]: 224 KB, 42 s a merge, 28 s a step for a
  batch of eight; unsigned and oversized burns, wrong sums, states,
  counts, orders and replays refused.

* **v2.26** (16 December 2026) — §4.0k: the step built as a leaf
  of the library's state-transition composition: it verifies a
  batch root and proves the pool's change of state (anchors,
  nullifiers, outputs, the aggregator's fee note, history, height);
  214 KB and 57–93 s for a batch of eight at a blow-up of 16, the
  relation alone 8 s; two steps merged into one proof of
  [state 0, state 2, 2], 206 KB; wrong states, counts, orders and
  replays refused. Mints, burns and the log are left out; the patch
  gains a one-child layer with a caller's relation. v2.25's rough
  count of the relation corrected (5 459 permutations, not 2 000).

* **v2.25** (15 December 2026) — §4.0j: the aggregator's key bound
  at the root of the Plonky3 tree at no cost in bytes (120.6 KB for
  eight transfers, 122.9 KB for sixteen; another key refused);
  correction: Plonky2's 130 KB envelope carries the batch's proof,
  not the step's, so the two compare like for like; the step in
  this library is a leaf of a tree of state transitions, the
  library having no cyclic recursion (analysis, not built).

* **v2.24** (15 December 2026) — §4.0j: repeats settle the root's
  size with hashed statements: 117–119 KB for eight transfers (three
  runs), 124–125 KB for 16 and 32; the step is one table of the last
  level being half as tall, not the draw of queries.

* **v2.23** (15 December 2026) — §5.1d: the SHRINCS working
  repository moved the stateful leaf index to four bytes (largest
  stateful signature 4 615 bytes, was 4 619); the BIP pull request
  and the Hashcover branch still carry eight; the study's measured
  signatures are in the eight-byte form.

* **v2.22** (15 December 2026) — §4.0j: 32 transfers in the tree
  with hashed statements: a root of 125.3 KB in about 1 000 s on two
  threads; statement, opened rows and point values as for eight, the
  6 KB over the root of eight all in Merkle paths, cause not
  established.

* **v2.21** (15 December 2026) — §4.0j: every node of the Plonky3
  tree exports one hash of its children's statements (a local patch
  to the library, `hashed-statement.patch`): the root of eight
  transfers is 119.1 KB at a blow-up of 64 and 106.7 KB at 256, made
  in about 290 s and 590 s — the first Plonky3 root under Plonky2's
  130 KB, and slower by 2.8–5.6 times.

* **v2.20** (15 December 2026) — §4.0j: the parts of the Plonky3
  root measured: half is Merkle paths, and the statement's width
  costs 27–29 KB between two and eight transfers; folding the root
  by 8 gives 164.3 KB at a blow-up of 64 and 145.5 KB at 256; a
  Merkle cap and folding by 16 make it larger; v2.19's mention of
  the quintic extension as a way to fewer bytes withdrawn.

* **v2.19** (15 December 2026) — §4.0j: the root of the Plonky3
  batch alone at a higher blow-up than its tree: 170.4 KB at 64,
  165.5 KB at 128, 153.1 KB at 256 (221.8 KB at 16), for a last level
  of 4, 6 and 14 minutes; the floor of the construction is near
  150 KB, above Plonky2's 130 KB.

* **v2.18** (15 December 2026) — §4.0j: a batch proof in Plonky3's
  recursion library with the transfers' statements carried through
  the tree: eight transfers, zero knowledge in the leaves, a root of
  221.8 KB made in 286 s, wrong lists refused; the proof grows with
  the statement, so a leaf exports one hash of its public inputs.

* **v2.17** (15 December 2026) — §4.0i: transfers as the leaves of
  Plonky3's aggregation: two in 360 KB and 61 s, eight in 348–421 KB
  and 212–278 s at the default blow-up; the root does not yet carry
  the leaves' statements, and the library has a statement path (and
  a state-transition composition) not yet run.

* **v2.16** (15 December 2026) — §4.0h: the transfer relation in
  Plonky3's recursion library: proved in zero knowledge (234 KB in
  0.8 s at the default, 128–146 KB at larger blow-ups in 12 s and
  more), verified by a recursive layer (150–336 KB), and 4 000
  damaged proofs refused with no panic.

* **v2.15** (15 December 2026) — §5.1f: the Hashcover branch relays
  SHRINCS spends by its own rule since 13 December (`a24c780`); a
  node built from its head `4c336d6` with no local change accepts,
  relays and mines every reveal of this study, the 123.5 KB batch
  envelope among them. The local patch is no longer needed.

* **v2.14** (12 December 2026) — §4.0g: Plonky3's recursion library
  built and its aggregation example measured at blow-ups of 4 to 256
  and two security targets: 88.7 and 165.6 KB where Plonky2 gave 69
  and 125, at nine minutes and over 20 GB for the last proof.

* **v2.13** (12 December 2026) — §5.1f: the consensus results
  repeated on a node built from `f546324` with no local change.

* **v2.12** (12 December 2026) — §4.0e: the full step at eight
  transfers through blocks: 128–130 KB envelopes, 4 059–4 129 vB a
  transfer, steps in 9–10 s, the same client proof of 125 KB.

* **v2.11** (12 December 2026) — §4.0f: the argument for zero
  knowledge in the transfer's proof only, written out: post-processing
  of the transfer proof's simulator, the point where a programmed
  oracle meets a fixed hash in a circuit, and the model that closes
  it. The upper proofs turned out randomised too (the library fills
  unused public-input wires), which the argument does not need.

* **v2.10** (12 December 2026) — §4.1a: the batch's cost with ML-KEM
  ciphertexts in the body. They become the larger part from about 58
  transfers, set a floor of 705 vB a transfer and a ceiling of about
  97 transfers a standard transaction; at 32 the whole costs about
  what variant A costs now.

* **v2.9** (12 December 2026) — §5.1f: the carrier's leaves exercise
  the three- and five-byte forms of the script length in a P2MR leaf
  hash against a node; the drafts' vectors stop at 69 bytes
  (`bitcoin/bips` #2415 adds 252 and 253).

* **v2.8** (12 December 2026) — §4.0e: burns opened from a
  transfer's body hash, the sums minted and burned and the block's
  height as public inputs, and a batch's fees paid as one note to an
  aggregator's key that the batch's proof binds; run through blocks,
  seven variants of an envelope skipped.

* **v2.7** (12 December 2026) — §4.0d: maker, blocks, follower. The
  pool as two programs sharing only bytes; three envelopes carried in
  SHRINCS-signed reveals, mined, read back; the follower ends in the
  maker's state; a replay and two tampered envelopes are skipped.
  Plonky2 1.1.0 panics on a proof with one bit changed.

* **v2.6** (12 December 2026) — §5.1e: a forum topic on deriving
  SHRINCS keys from a seed phrase, read against the one-message rule:
  the lost state it warns of does not touch a reveal key, the tree
  structure must be among the derivation's inputs, and a key
  generation is paid for every reveal.

* **v2.5** (12 December 2026) — §5.1f: the branch's head `f546324`
  allows elements and pushes of 6 000 bytes in a tapscript with
  `OP_CHECKSHRINCS*`; the carrier's envelope pushed in such pieces is
  accepted, relayed and mined (1 467, 411 and 31 130 vB), and a push
  of 6 001 bytes is refused in an unexecuted branch.

* **v2.4** (12 December 2026) — §5.1f: the Hashcover branch of
  Bitcoin Core was rewritten (head `6c4ad6b`); its relay rule is
  unchanged, the local patch applies, and a node built from the new
  head repeats the results of §5.1f and §5.1g.

* **v2.3** (12 December 2026) — §5.1g: the whole stack on one node. A
  batch of eight hash-only transfers with its proof, 123 512 bytes,
  carried in a reveal that spends a P2MR output with a SHRINCS
  signature: relayed between two nodes, mined, read back from the
  block byte for byte and verified with no key file. 3 932 vB per
  transfer.

* **v2.2** (12 December 2026) — §4.0c: the hash-only chain as a pool.
  Steps mint notes and apply batches of transfers that spend the
  chain's own notes, with anchors checked against a history of roots;
  a repeated spend and an anchor outside the history have no step.
  4–10 s a step at 2 and 8 transfers, a 125 KB client proof.

* **v2.1** (12 December 2026) — §4.0b: a replay chain from hashes
  alone. A step verifies the previous step, one proof for a batch of
  transfers, appends the notes and inserts the nullifiers; a repeated
  spend has no step. 7–30 s a step for 2–32 transfers, and a client's
  proof of 123–127 KB at 120 bits by the Johnson reading, verified in
  6–8 ms with no key files.

* **v2.0** (12 December 2026) — §4.0a: a hypothesis tested. A shielded
  transfer relation from hashes alone, proved in zero knowledge, any
  number of them verified in one recursive proof whose size does not
  grow with the batch: 69–125 KB for the batch, 2.4–15 KB per transfer
  at batches of 8 and 32; on the witness carrier a batch of 32 costs
  each transfer less than variant A's pair does today. Zero knowledge
  is needed in the inner proof only. B passes the footprint gate from
  a batch of two, at the price of an aggregator trusted for nothing
  but timing metadata. Four new open rows in §6.1.

* **v1.9** (12 December 2026) — §5.1f: the commit and the reveal mined
  by a regtest node built from the Hashcover branch of Bitcoin Core
  (P2MR with `OP_CHECKSHRINCS`): four reveals at §5.1d's sizes, four
  tampered signatures refused by block validation; the branch's
  mempool refuses every SHRINCS spend under tapscript's 80-byte
  stack-item limit; with a local fix of that rule the reveals relay
  between two nodes. The owner's instruction of 11 December widens the
  thread: hypotheses are formed and tested here, not waited for.

* **v1.8** (11 December 2026) — §5.1e: §5.1d's reveal rows run
  against the SHRINCS reference code on this project's mined reveal
  (`experiments/shrincs-reveal`): the sizes agree to the vbyte; the
  reference's timings; a reveal key bound by derivation to its one
  message, so that it keeps no counter and a restored wallet re-signs
  the same bytes; a key without a stateless half verifies. §6.1: the
  thread's open questions as a table, on the owner's instruction to
  work through all of them. The BIP repository read: SHRINCS is a pull
  request there since 10 December, its code identical to the file run;
  BIP 360 0.13.0 confirms the output's shape and warns that policy may
  discourage a single-leaf tree (8 vB more with a sibling).

* **v1.7** (11 December 2026) — §5.1d: the drafts posted since the
  design (the CHECKSIGMUX leaf, the P2ST output, the threads on large
  stack elements and on P-521 signatures) read as a pre-BIP. The
  reveal's script fits both drafted output types for both families;
  P2ST's 10 000-byte script limit would leave variant B without a
  witness carrier; the commit's unspendable key path rests on
  secp256k1 and an output without a key path removes that. The cost of
  a reveal and of an input under each candidate signature, computed;
  the reveal key and the vault as the favourable and the unfavourable
  case of a stateful scheme. §5.1c's two figures counted the reveal
  only and are completed there.

* **v1.6** (9 December 2026) — §5.1c: the NSA's advisory and the two
  government press releases of 2 December read in full. They name no
  attack; the advisory flags curves other than P-384 and P-521 and
  pairing-based cryptography as outside its suites, and accepts larger
  classical parameters as an interim. §5.1b's note that they were
  known only through press quotes is answered there.

* **v1.5** (9 December 2026) — §5.1c: the design Bitcoin's developers
  posted on 7 December (a P2MR-like output with separate leaf versions
  for SHRINCS and for P-521, ML-DSA declined), the SHRINCS sizes read
  in its specification, and the unpublished claim the design answers,
  which its authors read as a classical weakening of 256-bit curves;
  what that reading would reach in this stack, and what a SHRINCS
  signature would cost the carrier and the boundary. No code here.

* **v1.4** (8 December 2026) — §5.2: what spending Bitcoin Quantum's
  post-quantum coins takes outside its node, read from its source and
  checked on its testnet (`RUNS.md`): FIPS 204 ML-DSA-87, BIP 341's
  signature hash, a one-leaf P2MR output; an externally signed spend
  mined. No code here.

* **v1.3** (7 December 2026) — the same drill on Bitcoin Quantum's
  public testnet (`RUNS.md`), with coins from that project's
  community: every carrier relayed and mined by the network's pool,
  the commit paid under a Dilithium signature and the withdrawal to a
  P2MR output included; the node's own fee estimate found far above
  its relay floor. One fix in our CLI (`profile-new --network testnet`
  of variant A).

* **v1.2** (4 December 2026) — the drill of §7 item 4 run on Bitcoin
  Quantum's regtest (`RUNS.md`): mint, two transfers, one of them with
  the commit paid under a Dilithium signature, and a withdrawal to a
  P2MR output; one change outside the shielded layer (coin lookup by
  script). The public testnet waits for coins.

* **v1.1** (4 December 2026) — §4.0: the lattice family measured on a
  machine with AVX-512: LaBRADOR's own code gives 35–62 KB proofs in
  seconds, at or under the gate, without zero knowledge and without an
  R1CS front end.

* **v1.0** (4 December 2026) — §5.1: Fireblocks' PQB, a second
  no-soft-fork transitional output, about $3 a spend, non-standard
  relay. §5.1b: the reach of the lattice finding read again — two
  standards named, Module-SIS and proof systems not discussed; the
  wording of §1.3 and §2.4 corrected to match.

* **v0.9** (4 December 2026) — §1.3: quantum attacks on zero-knowledge
  proofs apart from signatures, each statement at its source: what is
  the same (Shor), what differs (the consequence, the exposure, privacy
  untouched), and how far each replacement is proven against quantum
  adversaries. §4.0: Longfellow (138 KB and 360 KB) and Binius64
  (355–499 KiB); the lattice family cannot be measured on this
  hardware.

* **v0.8** (4 December 2026) — §5.4 re-checked at the owner's
  question: Zcash has drafted post-quantum privacy of notes (a hybrid
  lattice KEM, 2 December) and its designers expect a post-quantum
  shielded pool, which is not specified; no post-quantum proof system
  is published.

* **v0.7** (4 December 2026) — §4.0: a second measurement, Plonky3
  with its hiding FRI: 325–600 KB for a narrow trace, 1.2–1.5 MB for a
  wide one; family 1 is not smaller than family 2 at these parameters.
  §2.4: the lattice implementations are thinner than first written.

* **v0.6** (4 December 2026) — §2.4: a taxonomy of eight families of
  post-quantum proof systems, what each rests on, the state of their
  implementations (GitHub figures of the day) and whether zero
  knowledge ships; the queue of stand-in experiments, one per family
  worth measuring.

* **v0.5** (4 December 2026) — §4.0: a first measurement of B.
  ProveKit (Spartan with WHIR, zero knowledge, 128 bits under the
  Johnson bound) on a stand-in relation of the transfer's size: a
  346 KB proof in 1.0 s, 57 × today's fee on the witness carrier; the
  gate (50 KB, 30 ×) is not passed.

* **v0.4** (4 December 2026) — §5.1b: the joint statement of nine
  Bitcoin developers (drafts by the end of January 2027) and the
  lattice finding behind the US guidance of 2 December, at their
  primary sources; nothing in it touches elliptic curves; it favours
  the hash-based line of B.

* **v0.3** (3 December 2026) — §1.2: the analysis of §6, item 8 for
  both families: the leaf binds a note's opening by Poseidon alone, the
  spend secret is a Poseidon preimage, so a post-quantum proof of
  today's spend statement would recover every existing note without a
  change to note derivation; the swap's locked notes excepted. An
  argument on paper, confirmed by the security reviewer against both
  circuits.

* **v0.2** (3 December 2026) — §1.1: the surfaces of variant A, the
  replay proof and the backing rule, the question of what the
  Poseidon note leaves bind against a discrete-log adversary, and the
  proofs' hardness assumption apart from their random-oracle model; §2.3: the
  project's own measured sizes; §5.1a: Bitcoin's proposals unchanged;
  §5.4: Zcash's steps since 30 October, primary sources separated from
  reports; §6: items 6–8. Nothing in §1–§5 of v0.1 is withdrawn.

* **v0.1, status note** (1 November 2026) — §6.1 records the owner's
  decision on A and where it lives; nothing else changed.
* **v0.1** (30 October 2026) — the study: the six surfaces, the
  proof-system table and carrier arithmetic, the three questions
  answered, the taxonomy of post-quantum Bitcoin efforts.
