//! A chain of steps of the pool from an empty state: mints, transfers, burns, the log.
//! Backs docs/POST-QUANTUM.md §4.0l. An experiment: the relation is this file's, not
//! the product's. An example for Plonky3-recursion at 3a69ba6 (recursion/examples/),
//! with `hashed-statement.patch` applied. It extends sb_step.rs (§4.0k).
//!
//! The state: the roots of the note tree, of the nullifier tree, of the history of
//! note roots and the running hash of the log (two limbs each); the number of notes,
//! the number of steps, the height; the sums minted and burned (two 28-bit limbs each).
//!
//! A step with m mints and a batch of n transfers proves, from the state before:
//! every mint's note is appended and its value added to the sum minted; the batch root
//! (sb_batch.rs with SB_NODE_HASH, the aggregator's key hashed at the root) is the one
//! the child proof is about; every anchor is a leaf of the history; the outputs are
//! appended; every transfer's burn opens its `body`, is not above its fee and is added
//! to the sum burned; the fees less the burns go as one note to the aggregator's key;
//! every nullifier goes from absent to present; the new note root is appended to the
//! history; the height grows; the log absorbs the mints, the batch root, the burns and
//! the height. A step without a batch (n = 0) is the same relation in a circuit of its
//! own, with no child proof.
//!
//! The run: an empty state; a step of 2n mints; two steps of one mint and a batch of n
//! transfers, the first spending the minted notes and the second the first's outputs;
//! the three merged left to right by the library's state-transition composition into
//! [empty state, state 3, 3].
//!
//!   sb_chain <transfers per batch> <log_blowup> <queries> <query_pow_bits>
//!   sb_chain relation <mints> <transfers>     the relation alone, lookups debugged
use std::collections::HashMap;
use std::error::Error;
use std::time::Instant;

use p3_circuit::ops::{
    NpoPrivateData, Poseidon2Config, Poseidon2PermCall, Poseidon2PermPrivateData,
    generate_poseidon2_trace, generate_recompose_trace,
};
use p3_circuit::{
    Circuit, CircuitBuilder, CircuitBuilderError, CircuitRunner, ExprId, NonPrimitiveOpId,
    StateTransitionLayout, StatementExport, StatementField, StatementSchema,
};
use p3_circuit_prover::batch_stark_prover::{poseidon2_air_builders, recompose_air_builders};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, ConstraintProfile, Poseidon2Preprocessor,
    PreparedCircuitProver, RecomposePreprocessor, StatementAirBuilder, StatementPreprocessor,
    StatementProver, TablePacking,
};
use p3_field::extension::BinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField64};
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear, default_koalabear_poseidon2_16};
use p3_poseidon2_circuit_air::KoalaBearD4Width16;
use p3_recursion::artifact::ArtifactLimits;
use p3_recursion::builtin_config::{
    FriConfigV1, KoalaBearD4Poseidon2BinaryConfig, SuiteIdV1, koala_bear_d4_poseidon2_binary,
};
use p3_recursion::{
    BatchOnly, FriRecursionBackend, ProveNextLayerParams, TrustedPreparedAggregation,
    TrustedPreparedInput, TrustedPreparedLayer, TrustedPreparedSource,
};
use p3_symmetric::Permutation;

type Config = KoalaBearD4Poseidon2BinaryConfig;
type Base = KoalaBear;
type E = BinomialExtensionField<Base, 4>;
type Perm = Poseidon2KoalaBear<16>;
type Digest = [E; 2];
const CFG: Poseidon2Config = Poseidon2Config::KOALA_BEAR_D4_W16;
const DEPTH: usize = 32;
const LIMB_BITS: usize = 28;
/// Bits of a note index, a step index and a height difference: integers stay below
/// 2^30, inside one field element; the two top levels of a path take the zero branch.
const INDEX_BITS: usize = 30;
/// The nullifier tree's depth: the four coefficients of a nullifier's first limb,
/// 31 canonical bits each.
const NF_DEPTH: usize = 124;
const NODE_TAG: u64 = 9;
const FEE_TAG: u64 = 6;
const LOG_TAG: u64 = 7;
const BURN_TAG: u64 = 8;
const MASK: u64 = (1 << LIMB_BITS) - 1;

fn e(x: u64) -> E {
    E::from_prime_subfield(Base::from_u64(x))
}

// ---- the same functions outside the circuit ----

fn flat(limbs: &[E]) -> Vec<Base> {
    limbs.iter().flat_map(|l| l.as_basis_coefficients_slice().to_vec()).collect()
}
fn digest_of(state: &[Base; 16]) -> Digest {
    [
        E::from_basis_coefficients_slice(&state[0..4]).unwrap(),
        E::from_basis_coefficients_slice(&state[4..8]).unwrap(),
    ]
}
/// The builder's `add_hash_slice`: two limbs a permutation, written over the state.
fn h(perm: &Perm, limbs: &[E]) -> Digest {
    let mut state = [Base::ZERO; 16];
    for chunk in limbs.chunks(2) {
        let b = flat(chunk);
        state[..b.len()].copy_from_slice(&b);
        state = perm.permute(state);
    }
    digest_of(&state)
}
/// One level of the tree: the permutation of left ‖ right, first two limbs.
fn two(perm: &Perm, l: &Digest, r: &Digest) -> Digest {
    let mut state = [Base::ZERO; 16];
    state[0..8].copy_from_slice(&flat(l));
    state[8..16].copy_from_slice(&flat(r));
    digest_of(&perm.permute(state))
}
fn tagged(tag: u64, parts: &[&[E]]) -> Vec<E> {
    let mut v = vec![e(tag)];
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}
fn split(value: u64) -> [E; 2] {
    assert!(value < 1 << (2 * LIMB_BITS));
    [e(value & ((1 << LIMB_BITS) - 1)), e(value >> LIMB_BITS)]
}

// ---- the relation ----

struct In {
    sk: [ExprId; 2],
    value: [ExprId; 2],
    rho: [ExprId; 2],
    dirs: Vec<ExprId>,
    path_ops: Vec<NonPrimitiveOpId>,
}
struct Out {
    value: [ExprId; 2],
    pk: [ExprId; 2],
}
struct Relation {
    ins: Vec<In>,
    outs: Vec<Out>,
    carry: [ExprId; 2],
    /// The public inputs in order, and which of them are base-field values.
    public: Vec<(ExprId, bool)>,
}

fn hash_t(b: &mut CircuitBuilder<E>, tag: u64, parts: &[&[ExprId]]) -> Result<[ExprId; 2], Box<dyn Error>> {
    let mut v = vec![b.alloc_const(e(tag), "tag")];
    for p in parts {
        v.extend_from_slice(p);
    }
    let o = b.add_hash_slice(&CFG, &v, true)?;
    Ok([o[0], o[1]])
}
/// A private digest. The builder wants every private input to enter an arithmetic
/// row before a hash reads it, so each limb is added to a constant once; the sum is unused. (Squaring it would
/// name the limb twice in one row and unbalance the witness bus.)
fn secret(b: &mut CircuitBuilder<E>, label: &'static str) -> [ExprId; 2] {
    let x = [b.alloc_private_input(label), b.alloc_private_input(label)];
    let one = b.alloc_const(E::ONE, "1");
    for l in x {
        let _ = b.add(l, one);
    }
    x
}
/// cm: the tag and the two value limbs are base-field elements, so they travel as the
/// coefficients of one limb (the recompose table checks the packing).
fn commit(
    b: &mut CircuitBuilder<E>,
    value: &[ExprId; 2],
    pk: &[ExprId; 2],
    rho: &[ExprId; 2],
) -> Result<[ExprId; 2], Box<dyn Error>> {
    let tag = b.alloc_const(e(2), "tag");
    let zero = b.alloc_const(E::ZERO, "0");
    let head = b.recompose_base_coeffs_to_ext::<Base>(&[tag, value[0], value[1], zero])?;
    let o = b.add_hash_slice(&CFG, &[head, pk[0], pk[1], rho[0], rho[1]], true)?;
    Ok([o[0], o[1]])
}
fn cm_of(perm: &Perm, value: u64, pk: &Digest, rho: &Digest) -> Digest {
    let mask = (1u64 << LIMB_BITS) - 1;
    let head = E::from_basis_coefficients_slice(&[
        Base::from_u64(2),
        Base::from_u64(value & mask),
        Base::from_u64(value >> LIMB_BITS),
        Base::ZERO,
    ])
    .unwrap();
    h(perm, &[head, pk[0], pk[1], rho[0], rho[1]])
}
fn limb(b: &mut CircuitBuilder<E>) -> Result<ExprId, Box<dyn Error>> {
    let x = b.alloc_private_input("value limb");
    b.decompose_to_bits::<Base>(x, LIMB_BITS)?;
    Ok(x)
}

/// Public inputs, in order: anchor (2), nf_1 (2), nf_2 (2), cm_1 (2), cm_2 (2),
/// fee (2 limbs), body (2). Private inputs are allocated in the order `witness` gives them.
fn relation(b: &mut CircuitBuilder<E>) -> Result<Relation, Box<dyn Error>> {
    let anchor = [b.public_input(), b.public_input()];
    let nf_pub: Vec<[ExprId; 2]> = (0..2).map(|_| [b.public_input(), b.public_input()]).collect();
    let cm_pub: Vec<[ExprId; 2]> = (0..2).map(|_| [b.public_input(), b.public_input()]).collect();
    let fee = [b.public_input(), b.public_input()];
    for f in fee {
        b.decompose_to_bits::<Base>(f, LIMB_BITS)?;
    }
    let body = [b.public_input(), b.public_input()];

    let mut ins = Vec::new();
    let mut nfs = Vec::new();
    for i in 0..2 {
        let sk = secret(b, "sk");
        let value = [limb(b)?, limb(b)?];
        let rho = secret(b, "rho");
        let pk = hash_t(b, 1, &[&sk])?;
        let cm = commit(b, &value, &pk, &rho)?;
        let nf = hash_t(b, 3, &[&sk, &rho])?;
        b.connect(nf[0], nf_pub[i][0]);
        b.connect(nf[1], nf_pub[i][1]);
        let dirs: Vec<ExprId> = (0..DEPTH)
            .map(|_| {
                let d = b.alloc_private_input("direction");
                b.assert_bool(d);
                d
            })
            .collect();
        let mut openings = vec![Vec::new(); DEPTH];
        openings[0] = cm.to_vec();
        let path_ops = b.add_mmcs_verify(CFG, &openings, &dirs, &anchor)?;
        nfs.push(nf);
        ins.push(In { sk, value, rho, dirs, path_ops });
    }
    let mut outs = Vec::new();
    for j in 0..2 {
        let value = [limb(b)?, limb(b)?];
        let pk = secret(b, "pk");
        let jc = b.alloc_const(e(j as u64), "j");
        let rho = hash_t(b, 4, &[&nfs[0], &nfs[1], &[jc]])?;
        let cm = commit(b, &value, &pk, &rho)?;
        b.connect(cm[0], cm_pub[j][0]);
        b.connect(cm[1], cm_pub[j][1]);
        outs.push(Out { value, pk });
    }
    // in_1 + in_2 = out_1 + out_2 + fee over the integers, limb by limb with one
    // carry k in {-2, …, 1}: every limb is below 2^28, so both sides of each
    // equation stay far below the modulus.
    let c0 = b.alloc_private_input("carry bit");
    let c1 = b.alloc_private_input("carry bit");
    b.assert_bool(c0);
    b.assert_bool(c1);
    let two_c = b.alloc_const(e(2), "2");
    let k = {
        let t = b.mul(two_c, c1);
        let t = b.add(t, c0);
        b.sub(t, two_c)
    };
    let shift = b.alloc_const(e(1 << LIMB_BITS), "2^28");
    let mut diff = Vec::new();
    for l in 0..2 {
        let a = b.add(ins[0].value[l], ins[1].value[l]);
        let o = b.add(outs[0].value[l], outs[1].value[l]);
        let o = b.add(o, fee[l]);
        diff.push(b.sub(a, o));
    }
    let ks = b.mul(k, shift);
    b.connect(diff[0], ks);
    let z = b.add(diff[1], k);
    b.assert_zero(z);
    let mut public: Vec<(ExprId, bool)> = anchor.iter().map(|&x| (x, false)).collect();
    public.extend(nf_pub.iter().flatten().map(|&x| (x, false)));
    public.extend(cm_pub.iter().flatten().map(|&x| (x, false)));
    public.extend(fee.iter().map(|&x| (x, true)));
    public.extend(body.iter().map(|&x| (x, false)));
    Ok(Relation { ins, outs, carry: [c0, c1], public })
}

// ---- a witness: two notes in a tree that holds only them, two outputs, a fee ----

/// A note its holder can spend: the key, the value, rho and its place in the note tree.
#[derive(Clone)]
struct Note {
    sk: Digest,
    value: u64,
    rho: Digest,
    index: u64,
}
struct Witness {
    public: Vec<E>,
    private: Vec<E>,
    siblings: Vec<Vec<Digest>>,
}
fn rnd(perm: &Perm, a: u64, b: u64, c: u64) -> Digest {
    h(perm, &[e(a), e(b), e(c)])
}
fn pk_of(perm: &Perm, sk: &Digest) -> Digest {
    h(perm, &tagged(1, &[sk]))
}

/// A transfer of two notes that are leaves of `tree`, anchored at its root. Returns the
/// two notes it makes, their places not yet known.
fn witness(
    perm: &Perm,
    tree: &Tree,
    ins: &[Note],
    out_sks: &[Digest; 2],
    out_values: [u64; 2],
    fee: u64,
    body: Digest,
) -> (Witness, Vec<Note>) {
    assert_eq!(ins[0].value + ins[1].value, out_values[0] + out_values[1] + fee);
    let nfs: Vec<Digest> = ins.iter().map(|n| h(perm, &tagged(3, &[&n.sk, &n.rho]))).collect();
    let mut public = tree.root().to_vec();
    public.extend(nfs.iter().flatten());
    let mut outs = Vec::new();
    for j in 0..2 {
        let rho = h(perm, &tagged(4, &[&nfs[0], &nfs[1], &[e(j as u64)]]));
        public.extend(cm_of(perm, out_values[j], &pk_of(perm, &out_sks[j]), &rho));
        outs.push(Note { sk: out_sks[j], value: out_values[j], rho, index: 0 });
    }
    public.extend(split(fee));
    public.extend(body);

    let mut private = Vec::new();
    let mut siblings = Vec::new();
    for n in ins {
        assert!(
            tree.get(0, n.index as u128) == cm_of(perm, n.value, &pk_of(perm, &n.sk), &n.rho),
            "the note is not at its place"
        );
        private.extend(n.sk);
        private.extend(split(n.value));
        private.extend(n.rho);
        private.extend((0..DEPTH).map(|l| e((n.index >> l) & 1)));
        siblings.push(tree.path(n.index as u128));
    }
    for j in 0..2 {
        private.extend(split(out_values[j]));
        private.extend(pk_of(perm, &out_sks[j]));
    }
    // The carry of the low limbs.
    let low = |v: u64| (v & MASK) as i64;
    let k = (low(ins[0].value) + low(ins[1].value) - low(out_values[0]) - low(out_values[1]) - low(fee)) >> LIMB_BITS;
    let k2 = (k + 2) as u64;
    private.push(e(k2 & 1));
    private.push(e(k2 >> 1));
    (Witness { public, private, siblings }, outs)
}

fn assign(runner: &mut CircuitRunner<'_, E>, rel: &Relation, w: &Witness) {
    runner.set_public_inputs(&w.public).unwrap();
    runner.set_private_inputs(&w.private).unwrap();
    for (i, input) in rel.ins.iter().enumerate() {
        for (op, s) in input.path_ops.iter().zip(&w.siblings[i]) {
            runner
                .set_private_data(*op, NpoPrivateData::new(Poseidon2PermPrivateData { sibling: s.to_vec() }))
                .unwrap();
        }
    }
    let _ = (&rel.ins[0].sk, &rel.ins[0].rho, &rel.ins[0].dirs, &rel.outs[0].pk, &rel.carry);
}

/// A leaf's statement as the library flattens it: four coefficients for a limb
/// exported as an extension value, one for a base value.
fn statement(rel: &Relation, w: &Witness, perm: &Perm, digest: bool) -> Vec<Base> {
    if digest {
        return flat(&h(perm, &w.public));
    }
    let mut out = Vec::new();
    for ((_, base), v) in rel.public.iter().zip(&w.public) {
        let c = v.as_basis_coefficients_slice();
        if *base {
            out.push(c[0]);
        } else {
            out.extend_from_slice(c);
        }
    }
    out
}

fn descriptor(log_blowup: u32, queries: u32, pow: u32) -> FriConfigV1 {
    FriConfigV1::new(SuiteIdV1::KoalaBearD4Poseidon2BinaryFri, log_blowup, 0, 2, queries, 0, pow, 0, 0, 0, 0)
}

/// A transfer's leaf, exporting one hash of its 14 public inputs.
fn leaf(config: Config) -> (Circuit<E>, Relation, PreparedCircuitProver<Config>) {
    let perm = default_koalabear_poseidon2_16();
    let mut builder = CircuitBuilder::<E>::new();
    builder.enable_poseidon2_perm::<KoalaBearD4Width16, _>(generate_poseidon2_trace::<E, KoalaBearD4Width16>, perm);
    builder.enable_recompose::<Base>(generate_recompose_trace::<Base, E>);
    let rel = relation(&mut builder).unwrap();
    let all: Vec<ExprId> = rel.public.iter().map(|&(x, _)| x).collect();
    let d = builder.add_hash_slice(&CFG, &all, true).unwrap();
    let schema = builder
        .set_statement_exports::<Base>(&[StatementExport::Extension(d[0]), StatementExport::Extension(d[1])])
        .unwrap();
    let circuit = builder.build().unwrap();
    let preprocessors: Vec<Box<dyn NpoPreprocessor<Base>>> = vec![
        Box::new(Poseidon2Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut air_builders: Vec<Box<dyn NpoAirBuilder<Config, 4>>> = poseidon2_air_builders::<_, 4>();
    air_builders.extend(recompose_air_builders(1, true));
    air_builders.push(Box::new(StatementAirBuilder::<4>::new(schema.clone())));
    let mut prover =
        BatchStarkProver::new(config).with_table_packing(TablePacking::new(4, 4).with_min_trace_height(32));
    prover.register_poseidon2_table::<4>(CFG);
    prover.register_recompose_table::<4>(true);
    prover.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
    let prepared = prover
        .prepare_circuit::<E, 4>(&circuit, &preprocessors, &air_builders, ConstraintProfile::Standard)
        .unwrap();
    (circuit, rel, prepared)
}

fn size(proof: &BatchStarkProof<Config>) -> usize {
    postcard::to_allocvec(proof).unwrap().len()
}

/// A statement node of the batch's tree: H(tag, left, right[, key]); the key at the root.
fn node(perm: &Perm, l: &[Base], r: &[Base], key: &[E]) -> Vec<Base> {
    let limbs: Vec<E> =
        l.chunks(4).chain(r.chunks(4)).map(|c| E::from_basis_coefficients_slice(c).unwrap()).collect();
    flat(&h(perm, &tagged(NODE_TAG, &[&limbs, key])))
}
fn agg_key(perm: &Perm, who: u64) -> Digest {
    h(perm, &[e(4242), e(who)])
}

// ---- the pool's state outside the circuit ----

/// A sparse tree: level 0 holds the leaves, a zero digest where nothing was set.
#[derive(Clone)]
struct Tree {
    depth: usize,
    empty: Vec<Digest>,
    nodes: HashMap<(usize, u128), Digest>,
}
impl Tree {
    fn new(perm: &Perm, depth: usize) -> Self {
        let mut empty = vec![[E::ZERO; 2]];
        for l in 0..depth {
            empty.push(two(perm, &empty[l], &empty[l]));
        }
        Tree { depth, empty, nodes: HashMap::new() }
    }
    fn get(&self, level: usize, index: u128) -> Digest {
        *self.nodes.get(&(level, index)).unwrap_or(&self.empty[level])
    }
    fn root(&self) -> Digest {
        self.get(self.depth, 0)
    }
    /// The siblings of a leaf, bottom up.
    fn path(&self, index: u128) -> Vec<Digest> {
        (0..self.depth).map(|l| self.get(l, (index >> l) ^ 1)).collect()
    }
    /// Sets a leaf; returns its siblings.
    fn set(&mut self, perm: &Perm, index: u128, leaf: Digest) -> Vec<Digest> {
        let path = self.path(index);
        let mut cur = leaf;
        self.nodes.insert((0, index), cur);
        for l in 0..self.depth {
            let i = index >> l;
            cur = if i & 1 == 0 { two(perm, &cur, &path[l]) } else { two(perm, &path[l], &cur) };
            self.nodes.insert((l + 1, i >> 1), cur);
        }
        path
    }
}

fn coeffs(x: &E) -> &[Base] {
    <E as BasedVectorSpace<Base>>::as_basis_coefficients_slice(x)
}
fn digest_key(d: &Digest) -> Vec<u64> {
    flat(d).iter().map(|x| x.as_canonical_u64()).collect()
}
/// A nullifier's place in its tree: the canonical bits of its first limb's coefficients.
fn nf_index(nf: &Digest) -> u128 {
    coeffs(&nf[0])
        .iter()
        .enumerate()
        .map(|(i, c)| (c.as_canonical_u64() as u128) << (31 * i))
        .sum()
}
fn present() -> Digest {
    [E::ONE, E::ZERO]
}

#[derive(Clone)]
struct Pool {
    notes: Tree,
    nfs: Tree,
    hist: Tree,
    log: Digest,
    count: u64,
    steps: u64,
    height: u64,
    minted: u64,
    burned: u64,
    /// A past note root, and its place in the history.
    at: HashMap<Vec<u64>, u64>,
}
impl Pool {
    fn new(perm: &Perm, height: u64) -> Self {
        Pool {
            notes: Tree::new(perm, DEPTH),
            nfs: Tree::new(perm, NF_DEPTH),
            hist: Tree::new(perm, DEPTH),
            log: [E::ZERO; 2],
            count: 0,
            steps: 0,
            height,
            minted: 0,
            burned: 0,
            at: HashMap::new(),
        }
    }
    /// The fifteen limbs the relation takes.
    fn limbs(&self) -> Vec<E> {
        let mut v = self.notes.root().to_vec();
        v.extend(self.nfs.root());
        v.extend(self.hist.root());
        v.extend(self.log);
        v.extend([e(self.count), e(self.steps), e(self.height)]);
        v.extend(split(self.minted));
        v.extend(split(self.burned));
        v
    }
    /// The state as a statement carries it: four digests of eight elements, seven integers.
    fn flat(&self) -> Vec<Base> {
        let l = self.limbs();
        let mut v = flat(&l[..8]);
        v.extend(l[8..].iter().map(|x| coeffs(x)[0]));
        v
    }
}

#[derive(Clone)]
struct Mint {
    value: u64,
    pk: Digest,
    rho: Digest,
}
/// A value leaving the pool and where to; a transfer's `body` is its hash.
#[derive(Clone)]
struct Burn {
    value: u64,
    dest: Digest,
}
fn body_of(perm: &Perm, burn: &Burn) -> Digest {
    h(perm, &tagged(BURN_TAG, &[&split(burn.value), &burn.dest]))
}
struct Batch<'a> {
    publics: &'a [Vec<E>],
    burns: &'a [Burn],
    key: &'a Digest,
}
fn batch_root(perm: &Perm, publics: &[Vec<E>], key: &Digest) -> Vec<Base> {
    let mut level: Vec<Vec<Base>> = publics.iter().map(|p| flat(&h(perm, p))).collect();
    while level.len() > 1 {
        let k: &[E] = if level.len() == 2 { key } else { &[] };
        level = level.chunks(2).map(|c| node(perm, &c[0], &c[1], k)).collect();
    }
    level.remove(0)
}
/// A sum of two limbs takes a value; the carry of the low limb is a private input.
fn carry_add(lo: &mut u64, hi: &mut u64, v: u64, x: &mut Vec<E>) {
    *lo += v & MASK;
    let c = *lo >> LIMB_BITS;
    *lo &= MASK;
    *hi = hi.wrapping_add((v >> LIMB_BITS) + c);
    x.push(e(c));
}

/// The step outside the circuit, in the circuit's order: what a follower does with an
/// envelope, and the private inputs of the step's relation. With `strict` off it gives
/// the inputs of a step a follower refuses, for the circuit to refuse.
fn apply(
    perm: &Perm,
    pool: &mut Pool,
    mints: &[Mint],
    batch: Option<Batch<'_>>,
    height: u64,
    strict: bool,
) -> Result<Vec<E>, String> {
    if strict && (height <= pool.height || height - pool.height > 1 << INDEX_BITS) {
        return Err("a height not above the last step's".into());
    }
    let ext = |x: &mut Vec<E>, path: &[Digest]| x.extend(path.iter().flatten());
    let int = |v: &E| coeffs(v)[0].as_canonical_u64();
    let wide = (1u64 << (2 * LIMB_BITS)) - 1;
    let mut x: Vec<E> = Vec::new();
    if let Some(bt) = &batch {
        x.extend(bt.key);
        for p in bt.publics {
            x.extend(p);
        }
    }
    x.extend(pool.limbs());
    let mut root = vec![E::ZERO; 2];
    if let Some(bt) = &batch {
        for p in bt.publics {
            let i = *pool.at.get(&digest_key(&[p[0], p[1]])).ok_or("an anchor that is not a past note root")?;
            x.extend((0..DEPTH).map(|l| e((i >> l) & 1)));
            ext(&mut x, &pool.hist.path(i as u128));
        }
        root = batch_root(perm, bt.publics, bt.key)
            .chunks(4)
            .map(|c| E::from_basis_coefficients_slice(c).unwrap())
            .collect();
    }
    let mut log: Vec<E> = pool.log.to_vec();

    let (mut lo, mut hi) = (pool.minted & MASK, pool.minted >> LIMB_BITS);
    for m in mints {
        if m.value > wide {
            return Err("a minted value out of range".into());
        }
        let row: Vec<E> = split(m.value).into_iter().chain(m.pk).chain(m.rho).collect();
        x.extend(&row);
        let path = pool.notes.set(perm, pool.count as u128, cm_of(perm, m.value, &m.pk, &m.rho));
        ext(&mut x, &path);
        pool.count += 1;
        carry_add(&mut lo, &mut hi, m.value, &mut x);
        log.extend(row);
    }
    pool.minted = hi << LIMB_BITS | lo;
    log.extend(&root);

    if let Some(bt) = &batch {
        for p in bt.publics {
            for j in 0..2 {
                let path = pool.notes.set(perm, pool.count as u128, [p[6 + 2 * j], p[7 + 2 * j]]);
                ext(&mut x, &path);
                pool.count += 1;
            }
        }
        // The burns; the fees less the burns as one note to the aggregator's key.
        let (mut flo, mut fhi) = (0, 0);
        let (mut blo, mut bhi) = (pool.burned & MASK, pool.burned >> LIMB_BITS);
        for (p, burn) in bt.publics.iter().zip(bt.burns) {
            let fee = int(&p[11]) << LIMB_BITS | int(&p[10]);
            if strict && body_of(perm, burn) != [p[12], p[13]] {
                return Err("a burn that its transfer did not sign".into());
            }
            if strict && burn.value > fee {
                return Err("a burn above its transfer's fee".into());
            }
            let row: Vec<E> = split(burn.value).into_iter().chain(burn.dest).collect();
            x.extend(&row);
            x.push(e(((fee & MASK) < (burn.value & MASK)) as u64));
            carry_add(&mut flo, &mut fhi, fee.wrapping_sub(burn.value) & wide, &mut x);
            carry_add(&mut blo, &mut bhi, burn.value, &mut x);
            log.extend(row);
        }
        pool.burned = bhi << LIMB_BITS | blo;
        let rho = h(perm, &tagged(FEE_TAG, &[&root]));
        let path =
            pool.notes.set(perm, pool.count as u128, cm_of(perm, (fhi << LIMB_BITS | flo) & wide, bt.key, &rho));
        ext(&mut x, &path);
        pool.count += 1;
        for p in bt.publics {
            for j in 0..2 {
                let index = nf_index(&[p[2 + 2 * j], p[3 + 2 * j]]);
                if strict && pool.nfs.nodes.contains_key(&(0, index)) {
                    return Err("a nullifier already in the set".into());
                }
                let path = pool.nfs.set(perm, index, present());
                ext(&mut x, &path);
            }
        }
    }
    let notes = pool.notes.root();
    let path = pool.hist.set(perm, pool.steps as u128, notes);
    ext(&mut x, &path);
    pool.at.insert(digest_key(&notes), pool.steps);
    pool.steps += 1;
    x.push(e(height));
    pool.height = height;
    pool.log = h(perm, &tagged(LOG_TAG, &[&log, &[e(height)]]));
    Ok(x)
}

// ---- the step's relation ----

type R<T> = Result<T, CircuitBuilderError>;

/// A private input of the step; it enters an arithmetic row before a hash reads it.
fn pin(b: &mut CircuitBuilder<E>, one: ExprId) -> ExprId {
    let x = b.alloc_private_input("step");
    let _ = b.add(x, one);
    x
}
fn pin2(b: &mut CircuitBuilder<E>, one: ExprId) -> [ExprId; 2] {
    [pin(b, one), pin(b, one)]
}
fn siblings(b: &mut CircuitBuilder<E>, one: ExprId, depth: usize) -> Vec<[ExprId; 2]> {
    (0..depth).map(|_| pin2(b, one)).collect()
}
/// One level of a tree with both children on wires: the permutation of left ‖ right.
fn compress(b: &mut CircuitBuilder<E>, l: [ExprId; 2], r: [ExprId; 2]) -> R<[ExprId; 2]> {
    let (_, out) = b.add_poseidon2_perm(&Poseidon2PermCall {
        config: CFG,
        new_start: true,
        merkle_path: false,
        mmcs_bit: None,
        mmcs_bit2: None,
        inputs: vec![Some(l[0]), Some(l[1]), Some(r[0]), Some(r[1])],
        out_ctl: vec![true; 2],
        return_all_outputs: false,
        absorb_len: 0,
    })?;
    Ok([out[0].ok_or(CircuitBuilderError::MissingOutput)?, out[1].ok_or(CircuitBuilderError::MissingOutput)?])
}
/// Two wires hold one value. Not `connect`: two outputs of the permutation table joined
/// into one wire leave it without a creator on the witness bus.
fn same(b: &mut CircuitBuilder<E>, x: ExprId, y: ExprId) {
    let d = b.sub(x, y);
    b.assert_zero(d);
}
/// The root above a leaf: a set bit puts the running digest on the right.
fn climb(b: &mut CircuitBuilder<E>, leaf: [ExprId; 2], bits: &[ExprId], sibs: &[[ExprId; 2]]) -> R<[ExprId; 2]> {
    let mut cur = leaf;
    for (&bit, s) in bits.iter().zip(sibs) {
        let l = [b.select(bit, s[0], cur[0]), b.select(bit, s[1], cur[1])];
        let r = [b.select(bit, cur[0], s[0]), b.select(bit, cur[1], s[1])];
        cur = compress(b, l, r)?;
    }
    Ok(cur)
}
/// A leaf goes from `old` to `new` under one set of siblings; `root` moves with it.
fn update(
    b: &mut CircuitBuilder<E>,
    one: ExprId,
    root: &mut [ExprId; 2],
    bits: &[ExprId],
    old: [ExprId; 2],
    new: [ExprId; 2],
) -> R<()> {
    let sibs = siblings(b, one, bits.len());
    let before = climb(b, old, bits, &sibs)?;
    same(b, before[0], root[0]);
    same(b, before[1], root[1]);
    *root = climb(b, new, bits, &sibs)?;
    Ok(())
}
/// The path bits of an integer index below 2^30 in a tree of depth 32.
fn index_bits(b: &mut CircuitBuilder<E>, zero: ExprId, index: ExprId) -> R<Vec<ExprId>> {
    let mut bits = b.decompose_to_bits::<Base>(index, INDEX_BITS)?;
    bits.extend(std::iter::repeat_n(zero, DEPTH - INDEX_BITS));
    Ok(bits)
}
fn hash_c(b: &mut CircuitBuilder<E>, tag: u64, parts: &[&[ExprId]]) -> R<[ExprId; 2]> {
    let mut v = vec![b.alloc_const(e(tag), "tag")];
    for p in parts {
        v.extend_from_slice(p);
    }
    let o = b.add_hash_slice(&CFG, &v, true)?;
    Ok([o[0], o[1]])
}

/// `child`: the eight statement elements of the verified batch root. Private inputs
/// A note's commitment on wires: the tag and the two value limbs as one limb.
fn note_cm(b: &mut CircuitBuilder<E>, zero: ExprId, value: [ExprId; 2], pk: [ExprId; 2], rho: [ExprId; 2]) -> R<[ExprId; 2]> {
    let tag = b.alloc_const(e(2), "tag");
    let head = b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(&[tag, value[0], value[1], zero])?;
    let cm = b.add_hash_slice(&CFG, &[head, pk[0], pk[1], rho[0], rho[1]], true)?;
    Ok([cm[0], cm[1]])
}
/// A private value of two 28-bit limbs.
fn limbs2(b: &mut CircuitBuilder<E>, one: ExprId) -> R<[ExprId; 2]> {
    let v = pin2(b, one);
    for l in v {
        b.decompose_to_bits::<Base>(l, LIMB_BITS)?;
    }
    Ok(v)
}
/// acc += v over two 28-bit limbs, the low limb's carry a private bit; both limbs of
/// the sum are range-checked, so the sum stays below 2^56.
fn add_limbs(b: &mut CircuitBuilder<E>, shift: ExprId, acc: &mut [ExprId; 2], v: [ExprId; 2]) -> R<()> {
    let c = b.alloc_private_input("carry");
    b.assert_bool(c);
    let cs = b.mul(c, shift);
    let s = b.add(acc[0], v[0]);
    acc[0] = b.sub(s, cs);
    b.decompose_to_bits::<Base>(acc[0], LIMB_BITS)?;
    let s = b.add(acc[1], v[1]);
    acc[1] = b.add(s, c);
    b.decompose_to_bits::<Base>(acc[1], LIMB_BITS)?;
    Ok(())
}

/// `child`: the eight statement elements of the verified batch root, when the step has
/// a batch under a proof. Private inputs in the order `apply` gives them. Returns
/// [state before, state after, 1].
fn step_relation(b: &mut CircuitBuilder<E>, child: Option<&[ExprId]>, m: usize, n: usize) -> R<Vec<StatementExport>> {
    let one = b.alloc_const(E::ONE, "1");
    let zero = b.alloc_const(E::ZERO, "0");
    let shift = b.alloc_const(e(1 << LIMB_BITS), "2^28");
    let key = if n > 0 { pin2(b, one) } else { [zero, zero] };
    let publics: Vec<Vec<ExprId>> = (0..n).map(|_| (0..14).map(|_| pin(b, one)).collect()).collect();
    let (notes0, nfs0, hist0, log0) = (pin2(b, one), pin2(b, one), pin2(b, one), pin2(b, one));
    let (count0, steps0, height0) = (pin(b, one), pin(b, one), pin(b, one));
    let (minted0, burned0) = (pin2(b, one), pin2(b, one));

    // Every anchor is a leaf of the history of note roots.
    for t in &publics {
        let bits: Vec<ExprId> = (0..DEPTH)
            .map(|_| {
                let d = b.alloc_private_input("anchor index bit");
                b.assert_bool(d);
                d
            })
            .collect();
        let sibs = siblings(b, one, DEPTH);
        let root = climb(b, [t[0], t[1]], &bits, &sibs)?;
        same(b, root[0], hist0[0]);
        same(b, root[1], hist0[1]);
    }

    // The transfers are the ones the batch's proof is about, under this aggregator's key.
    let mut batch = [zero, zero];
    if n > 0 {
        let mut level = Vec::new();
        for t in &publics {
            let d = b.add_hash_slice(&CFG, t, true)?;
            level.push([d[0], d[1]]);
        }
        while level.len() > 1 {
            let top = level.len() == 2;
            let mut next = Vec::new();
            for c in level.chunks(2) {
                let k: &[ExprId] = if top { &key } else { &[] };
                next.push(hash_c(b, NODE_TAG, &[&c[0], &c[1], k])?);
            }
            level = next;
        }
        batch = level[0];
    }
    if let Some(child) = child {
        for (chunk, limb) in child.chunks(4).zip(batch) {
            let c = b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(chunk)?;
            same(b, c, limb);
        }
    }
    let mut log: Vec<ExprId> = log0.to_vec();

    // Every mint's note is appended; its value joins the sum minted.
    let (mut notes, mut count, mut minted) = (notes0, count0, minted0);
    for _ in 0..m {
        let value = limbs2(b, one)?;
        let (pk, rho) = (pin2(b, one), pin2(b, one));
        let cm = note_cm(b, zero, value, pk, rho)?;
        let bits = index_bits(b, zero, count)?;
        update(b, one, &mut notes, &bits, [zero, zero], cm)?;
        count = b.add(count, one);
        add_limbs(b, shift, &mut minted, value)?;
        log.extend([value[0], value[1], pk[0], pk[1], rho[0], rho[1]]);
    }
    log.extend(batch);

    // The outputs are appended to the note tree.
    for t in &publics {
        for j in 0..2 {
            let bits = index_bits(b, zero, count)?;
            update(b, one, &mut notes, &bits, [zero, zero], [t[6 + 2 * j], t[7 + 2 * j]])?;
            count = b.add(count, one);
        }
    }
    // Every burn opens its transfer's body and is not above its fee; the fees less the
    // burns are summed for the aggregator, the burns join the sum burned.
    let (mut fees, mut burned) = ([zero, zero], burned0);
    for t in &publics {
        let value = limbs2(b, one)?;
        let dest = pin2(b, one);
        let body = hash_c(b, BURN_TAG, &[&value, &dest])?;
        same(b, body[0], t[12]);
        same(b, body[1], t[13]);
        let borrow = b.alloc_private_input("borrow");
        b.assert_bool(borrow);
        let bs = b.mul(borrow, shift);
        let d = b.sub(t[10], value[0]);
        let net_lo = b.add(d, bs);
        b.decompose_to_bits::<Base>(net_lo, LIMB_BITS)?;
        let d = b.sub(t[11], value[1]);
        let net_hi = b.sub(d, borrow);
        b.decompose_to_bits::<Base>(net_hi, LIMB_BITS)?;
        add_limbs(b, shift, &mut fees, [net_lo, net_hi])?;
        add_limbs(b, shift, &mut burned, value)?;
        log.extend([value[0], value[1], dest[0], dest[1]]);
    }
    let mut nfs = nfs0;
    if n > 0 {
        let rho = hash_c(b, FEE_TAG, &[&batch])?;
        let cm = note_cm(b, zero, fees, key, rho)?;
        let bits = index_bits(b, zero, count)?;
        update(b, one, &mut notes, &bits, [zero, zero], cm)?;
        count = b.add(count, one);

        // Every nullifier goes from absent to present.
        for t in &publics {
            for j in 0..2 {
                let bits = b.decompose_to_bits::<Base>(t[2 + 2 * j], NF_DEPTH)?;
                update(b, one, &mut nfs, &bits, [zero, zero], [one, zero])?;
            }
        }
    }

    // The new note root is appended to the history; the height grows; the log absorbs
    // the step.
    let mut hist = hist0;
    let bits = index_bits(b, zero, steps0)?;
    update(b, one, &mut hist, &bits, [zero, zero], notes)?;
    let steps = b.add(steps0, one);
    let height = pin(b, one);
    b.decompose_to_bits::<Base>(height, INDEX_BITS)?;
    let d = b.sub(height, height0);
    let d = b.sub(d, one);
    b.decompose_to_bits::<Base>(d, INDEX_BITS)?;
    log.push(height);
    let log = hash_c(b, LOG_TAG, &[&log])?;

    let state = |roots: [[ExprId; 2]; 4], ints: [ExprId; 7]| {
        roots
            .into_iter()
            .flatten()
            .map(StatementExport::Extension)
            .chain(ints.into_iter().map(StatementExport::Base))
            .collect::<Vec<_>>()
    };
    let mut out = state(
        [notes0, nfs0, hist0, log0],
        [count0, steps0, height0, minted0[0], minted0[1], burned0[0], burned0[1]],
    );
    out.extend(state([notes, nfs, hist, log], [count, steps, height, minted[0], minted[1], burned[0], burned[1]]));
    out.push(StatementExport::Base(one));
    Ok(out)
}

fn refused<T, Err>(f: impl FnOnce() -> Result<T, Err>) -> &'static str {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(_)) => "ACCEPTED",
        _ => "refused",
    }
}

/// The step's relation alone, without the batch's proof under it: the eight statement
/// elements of a batch root are private inputs. `sb_step relation <transfers>`.
/// The relation in a circuit of its own: no child proof. With `child`, eight private
/// inputs stand for the batch root's statement (the stand-alone check of a batch step).
fn plain(
    config: Config,
    m: usize,
    n: usize,
    child: bool,
    debug: bool,
) -> Result<(Circuit<E>, PreparedCircuitProver<Config>), Box<dyn Error>> {
    let perm = default_koalabear_poseidon2_16();
    let mut builder = CircuitBuilder::<E>::new();
    builder.enable_poseidon2_perm::<KoalaBearD4Width16, _>(generate_poseidon2_trace::<E, KoalaBearD4Width16>, perm);
    builder.enable_recompose::<Base>(generate_recompose_trace::<Base, E>);
    let one = builder.alloc_const(E::ONE, "1");
    let pins: Vec<ExprId> = if child { (0..8).map(|_| pin(&mut builder, one)).collect() } else { Vec::new() };
    let exports = step_relation(&mut builder, if child { Some(&pins) } else { None }, m, n)?;
    let schema = builder.set_statement_exports::<Base>(&exports)?;
    let circuit = builder.build()?;
    let preprocessors: Vec<Box<dyn NpoPreprocessor<Base>>> = vec![
        Box::new(Poseidon2Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut air_builders: Vec<Box<dyn NpoAirBuilder<Config, 4>>> = poseidon2_air_builders::<_, 4>();
    air_builders.extend(recompose_air_builders(1, true));
    air_builders.push(Box::new(StatementAirBuilder::<4>::new(schema.clone())));
    let mut prover =
        BatchStarkProver::new(config).with_table_packing(TablePacking::new(4, 4).with_min_trace_height(32));
    if debug {
        prover = prover.with_debug_lookups();
    }
    prover.register_poseidon2_table::<4>(CFG);
    prover.register_recompose_table::<4>(true);
    prover.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
    let prepared =
        prover.prepare_circuit::<E, 4>(&circuit, &preprocessors, &air_builders, ConstraintProfile::Standard)?;
    Ok((circuit, prepared))
}
fn transition(a: &Pool, z: &Pool, count: u64) -> Vec<Base> {
    let mut st = a.flat();
    st.extend(z.flat());
    st.push(Base::from_u64(count));
    st
}
/// 2n notes to keys this file holds.
fn first_mints(perm: &Perm, n: usize) -> (Vec<Mint>, Vec<Note>) {
    let mut owned = Vec::new();
    let mints = (0..2 * n as u64)
        .map(|k| {
            let (sk, rho, value) = (rnd(perm, 1, k, 0), rnd(perm, 1, k, 1), 1_000_000_000 + k);
            owned.push(Note { sk, value, rho, index: k });
            Mint { value, pk: pk_of(perm, &sk), rho }
        })
        .collect();
    (mints, owned)
}
/// n transfers, each spending two of `owned`, anchored at the pool's note root; the
/// first carries `burn`, and signs `signed` as its burn. Returns the notes they make,
/// placed after `mints_before` mints of the step that takes them.
fn transfers(
    perm: &Perm,
    pool: &Pool,
    owned: &[Note],
    s: u64,
    burn: u64,
    signed: u64,
    fee: u64,
    mints_before: u64,
) -> (Vec<Witness>, Vec<Burn>, Vec<Note>) {
    let (mut ws, mut burns, mut next) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..owned.len() / 2 {
        let first = i == 0;
        let b = Burn { value: if first { burn } else { 0 }, dest: rnd(perm, 3, s, i as u64) };
        let f = if first { fee } else { 1_000 };
        let ins = &owned[2 * i..2 * i + 2];
        let total = ins[0].value + ins[1].value - f;
        let body = body_of(perm, &Burn { value: if first { signed } else { 0 }, dest: b.dest });
        let (w, mut outs) = witness(
            perm,
            &pool.notes,
            ins,
            &[rnd(perm, 20 + s, i as u64, 0), rnd(perm, 20 + s, i as u64, 1)],
            [total - 5_000, 5_000],
            f,
            body,
        );
        for (j, o) in outs.iter_mut().enumerate() {
            o.index = pool.count + mints_before + (2 * i + j) as u64;
        }
        next.extend(outs);
        ws.push(w);
        burns.push(b);
    }
    (ws, burns, next)
}

fn relation_alone(m: usize, n: usize) -> Result<(), Box<dyn Error>> {
    let limits = ArtifactLimits::default();
    let config = || koala_bear_d4_poseidon2_binary(&descriptor(2, 10, 0), &limits.verifier);
    let perm = default_koalabear_poseidon2_16();
    let (circuit, prepared) = plain(config()?, m, n, n > 0, true)?;
    let key = agg_key(&perm, 1);
    let mut pool = Pool::new(&perm, 100);
    let (first, owned) = first_mints(&perm, n);
    if n > 0 {
        apply(&perm, &mut pool, &first, None, 101, true)?;
    }
    let mints: Vec<Mint> =
        (0..m as u64).map(|k| Mint { value: 77 + k, pk: rnd(&perm, 4, k, 0), rho: rnd(&perm, 4, k, 1) }).collect();
    // One try: the first transfer burns `burn` and signs `signed`, with a fee of `fee`.
    let attempt = |burn: u64, signed: u64, fee: u64, strict: bool| -> Result<(usize, f64, Vec<usize>), Box<dyn Error>> {
        let mut pool = pool.clone();
        let before = pool.clone();
        let (ws, burns, _) = transfers(&perm, &pool, &owned, 0, burn, signed, fee, m as u64);
        let publics: Vec<Vec<E>> = ws.iter().map(|w| w.public.clone()).collect();
        let mut private: Vec<E> = Vec::new();
        let batch = (n > 0).then(|| {
            private.extend(batch_root(&perm, &publics, &key).iter().map(|&x| E::from_prime_subfield(x)));
            Batch { publics: &publics, burns: &burns, key: &key }
        });
        private.extend(apply(&perm, &mut pool, &mints, batch, 102, strict)?);
        let mut runner = circuit.runner();
        runner.set_private_inputs(&private)?;
        let t = Instant::now();
        let proof = prepared.prove(&runner.run()?)?;
        prepared.verifier().verify(&proof, &transition(&before, &pool, 1))?;
        Ok((private.len(), t.elapsed().as_secs_f64(), proof.proof.degree_bits.clone()))
    };
    let (len, took, heights) = attempt(7_000, 7_000, 8_000, true)?;
    println!(
        "the relation alone, {m} mints and {n} transfers: {len} private inputs, proved in {took:.1} s and verified; tables of log heights {heights:?}"
    );
    if n > 0 {
        println!(
            "a burn its transfer did not sign: {}; a burn above its transfer's fee: {}; a burn equal to the fee: {}",
            refused(|| attempt(6_999, 7_000, 8_000, false)),
            refused(|| attempt(8_001, 8_001, 8_000, false)),
            if attempt(8_000, 8_000, 8_000, true).is_ok() { "accepted" } else { "REFUSED" },
        );
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    if std::env::args().nth(1).as_deref() == Some("relation") {
        let a: Vec<usize> = std::env::args().skip(2).map(|s| s.parse().unwrap()).collect();
        return relation_alone(a[0], a[1]);
    }
    let a: Vec<u32> = std::env::args().skip(1).map(|s| s.parse().unwrap()).collect();
    let (n, log_blowup, queries, pow) = (a[0] as usize, a[1], a[2], a[3]);
    assert!(n.is_power_of_two() && n >= 2);
    let limits = ArtifactLimits::default();
    let d = descriptor(log_blowup, queries, pow);
    let config = || koala_bear_d4_poseidon2_binary(&d, &limits.verifier);
    let backend =
        || FriRecursionBackend::<16, 8, _>::new(Poseidon2Config::KOALA_BEAR_D4_W16).for_extension_degree::<4>();
    let perm = default_koalabear_poseidon2_16();
    macro_rules! src {
        ($v:expr, $p:expr, $s:expr) => {
            TrustedPreparedSource::BatchStark { verifier: $v.clone(), proof: $p, statement: $s }
        };
    }
    macro_rules! input {
        ($p:expr, $s:expr) => {
            TrustedPreparedInput::BatchStark { proof: $p, statement: $s }
        };
    }

    // The chain outside the circuits: an empty state, a step of 2n mints, two steps of
    // one mint and a batch of n transfers.
    let keys = [agg_key(&perm, 1), agg_key(&perm, 2)];
    let mut pool = Pool::new(&perm, 100);
    let mut pools = vec![pool.clone()];
    let (first, mut owned) = first_mints(&perm, n);
    let extra0 = apply(&perm, &mut pool, &first, None, 101, true)?;
    pools.push(pool.clone());
    let (mut ws, mut extras, mut step_publics, mut step_burns, mut step_mints) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for s in 0..2u64 {
        let (w, burns, next) = transfers(&perm, &pool, &owned, s, if s == 0 { 7_000 } else { 0 }, if s == 0 { 7_000 } else { 0 }, if s == 0 { 8_000 } else { 1_000 }, 1);
        let publics: Vec<Vec<E>> = w.iter().map(|w| w.public.clone()).collect();
        let mint = vec![Mint { value: 5 + s, pk: rnd(&perm, 4, s, 0), rho: rnd(&perm, 4, s, 1) }];
        let batch = Batch { publics: &publics, burns: &burns, key: &keys[s as usize] };
        extras.push(apply(&perm, &mut pool, &mint, Some(batch), 102 + s, true)?);
        pools.push(pool.clone());
        owned = next;
        ws.extend(w);
        step_publics.push(publics);
        step_burns.push(burns);
        step_mints.push(mint);
    }
    println!(
        "outside the circuits: {} notes, minted {}, burned {}, {} steps",
        pool.count, pool.minted, pool.burned, pool.steps
    );

    // The two batches under proofs.
    let (circuit, rel, prepared) = leaf(config()?);
    let mut verifier = prepared.verifier();
    let (mut proofs, mut statements) = (Vec::new(), Vec::new());
    let t = Instant::now();
    for w in &ws {
        let mut runner = circuit.runner();
        assign(&mut runner, &rel, w);
        proofs.push(prepared.prove(&runner.run()?)?);
        statements.push(statement(&rel, w, &perm, true));
    }
    println!("{} transfers proved in {:.1} s", 2 * n, t.elapsed().as_secs_f64());
    let mut depth = 0;
    while proofs.len() > 2 {
        depth += 1;
        let top = proofs.len() == 4;
        let t = Instant::now();
        let owner = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 4>::new_hashed(
            src!(verifier, &proofs[0], &statements[0]),
            src!(verifier, &proofs[1], &statements[1]),
            config()?,
            backend(),
            ProveNextLayerParams::default(),
            CFG,
            e(NODE_TAG),
            if top { 2 } else { 0 },
        )
        .map_err(|e| format!("prepare level {depth}: {e:?}"))?;
        let (mut next, mut next_statements) = (Vec::new(), Vec::new());
        for pair in 0..proofs.len() / 2 {
            let (l, r) = (2 * pair, 2 * pair + 1);
            let key: Vec<E> = if top { keys[pair].to_vec() } else { Vec::new() };
            let out = owner
                .prove_with_extra(input!(&proofs[l], &statements[l]), input!(&proofs[r], &statements[r]), &key)
                .map_err(|e| format!("prove level {depth}: {e:?}"))?;
            next.push(out.0);
            next_statements.push(node(&perm, &statements[l], &statements[r], &key));
        }
        verifier = owner.verifier();
        println!(
            "batch level {depth}: {} proofs of {} bytes in {:.1} s",
            next.len(),
            size(&next[0]),
            t.elapsed().as_secs_f64()
        );
        proofs = next;
        statements = next_statements;
    }
    for s in 0..2 {
        verifier.verify(&proofs[s], &statements[s])?;
    }

    // The step of mints: the relation in a circuit of its own.
    let t = Instant::now();
    let (circuit0, prepared0) = plain(config()?, 2 * n, 0, false, false)?;
    let verifier0 = prepared0.verifier();
    let prepared_in = t.elapsed().as_secs_f64();
    let mut runner = circuit0.runner();
    runner.set_private_inputs(&extra0)?;
    let t = Instant::now();
    let proof0 = prepared0.prove(&runner.run()?)?;
    let took = t.elapsed().as_secs_f64();
    let st0 = transition(&pools[0], &pools[1], 1);
    let w = pools[0].flat().len();
    let t = Instant::now();
    verifier0.verify(&proof0, &st0)?;
    let mut more = st0.clone();
    more[w + w - 4] += Base::ONE;
    println!(
        "the step of {} mints: {} bytes, {} private inputs, prepared in {prepared_in:.1} s, proved in {took:.1} s, verified against [empty state, state 1, 1] ({} elements) in {:.1} ms; tables of log heights {:?}; against a larger sum minted: {}",
        2 * n,
        size(&proof0),
        extra0.len(),
        st0.len(),
        t.elapsed().as_secs_f64() * 1e3,
        proof0.proof.degree_bits,
        if verifier0.verify(&proof0, &more).is_err() { "refused" } else { "ACCEPTED" },
    );

    // The steps with a batch: a layer over the batch root's proof.
    let t = Instant::now();
    let hook = move |b: &mut CircuitBuilder<E>, child: &[ExprId]| step_relation(b, Some(child), 1, n);
    let step = TrustedPreparedLayer::<Config, Config, BatchOnly, _, 4>::new_with_relation(
        src!(verifier, &proofs[0], &statements[0]),
        config()?,
        backend(),
        ProveNextLayerParams::default(),
        &hook,
    )
    .map_err(|e| format!("prepare the step: {e:?}"))?;
    let step_verifier = step.verifier();
    println!("step prepared in {:.1} s", t.elapsed().as_secs_f64());
    let (mut step_proofs, mut step_statements) = (Vec::new(), Vec::new());
    for s in 0..2 {
        let t = Instant::now();
        let out = step
            .prove_with_extra(input!(&proofs[s], &statements[s]), &extras[s])
            .map_err(|e| format!("prove step {}: {e:?}", s + 1))?;
        let took = t.elapsed().as_secs_f64();
        let st = transition(&pools[s + 1], &pools[s + 2], 1);
        let t = Instant::now();
        step_verifier.verify(&out.0, &st)?;
        println!(
            "step {}: {} bytes, {} private inputs of the relation, proved in {took:.1} s, verified against [before, after, 1] in {:.1} ms; tables of log heights {:?}",
            s + 1,
            size(&out.0),
            extras[s].len(),
            t.elapsed().as_secs_f64() * 1e3,
            out.0.proof.degree_bits
        );
        step_proofs.push(out.0);
        step_statements.push(st);
    }

    // What a step's verifier and prover refuse.
    let mut stale = step_statements[0].clone();
    for k in 0..w {
        stale[w + k] = stale[k];
    }
    // The inputs of a step a follower refuses: step 1 on state 1 with something changed,
    // or step 1's batch on the state it already made.
    let bad = |from: usize, height: u64, burn: Option<u64>| -> Vec<E> {
        let mut burns = step_burns[0].clone();
        if let Some(v) = burn {
            burns[0].value = v;
        }
        let batch = Batch { publics: &step_publics[0], burns: &burns, key: &keys[0] };
        apply(&perm, &mut pools[from].clone(), &step_mints[0], Some(batch), height, false).unwrap()
    };
    let (low, unsigned, replay) = (bad(1, 101, None), bad(1, 102, Some(6_999)), bad(2, 103, None));
    let again = Batch { publics: &step_publics[0], burns: &step_burns[0], key: &keys[0] };
    println!(
        "a step's proof against an unchanged state: {}; proving with a height not above the last: {}; with a burn the transfer did not sign: {}; the first batch on the state after it: {}; the second batch with the first's witness: {}; outside the circuit, the first batch again: {}",
        if step_verifier.verify(&step_proofs[0], &stale).is_err() { "refused" } else { "ACCEPTED" },
        refused(|| step.prove_with_extra(input!(&proofs[0], &statements[0]), &low)),
        refused(|| step.prove_with_extra(input!(&proofs[0], &statements[0]), &unsigned)),
        refused(|| step.prove_with_extra(input!(&proofs[0], &statements[0]), &replay)),
        refused(|| step.prove_with_extra(input!(&proofs[1], &statements[1]), &extras[0])),
        refused(|| apply(&perm, &mut pool.clone(), &step_mints[0], Some(again), 200, true)),
    );

    // The three steps under one proof, left to right: (mints, step 1), then step 2.
    let mut fields = vec![StatementField::Extension { degree: 4 }; 8];
    fields.extend(vec![StatementField::Base; 7]);
    let layout = || -> Result<StateTransitionLayout, Box<dyn Error>> {
        Ok(StateTransitionLayout::try_new(StatementSchema::try_new(fields.clone())?, 24)?)
    };
    let t = Instant::now();
    let first = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 4>::new_state_transition(
        src!(verifier0, &proof0, &st0),
        src!(step_verifier, &step_proofs[0], &step_statements[0]),
        config()?,
        backend(),
        ProveNextLayerParams::default(),
        layout()?,
    )
    .map_err(|e| format!("prepare the first merger: {e:?}"))?;
    let prepared_in = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let two = first
        .prove(input!(&proof0, &st0), input!(&step_proofs[0], &step_statements[0]))
        .map_err(|e| format!("prove the first merger: {e:?}"))?
        .0;
    let took = t.elapsed().as_secs_f64();
    let st_two = transition(&pools[0], &pools[2], 2);
    let first_verifier = first.verifier();
    first_verifier.verify(&two, &st_two)?;
    println!(
        "the mints and step 1: {} bytes, prepared in {prepared_in:.1} s, proved in {took:.1} s, verified against [empty state, state 2, 2]; tables of log heights {:?}",
        size(&two),
        two.proof.degree_bits
    );
    let t = Instant::now();
    let second = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 4>::new_state_transition(
        src!(first_verifier, &two, &st_two),
        src!(step_verifier, &step_proofs[1], &step_statements[1]),
        config()?,
        backend(),
        ProveNextLayerParams::default(),
        layout()?,
    )
    .map_err(|e| format!("prepare the second merger: {e:?}"))?;
    let prepared_in = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let three = second
        .prove(input!(&two, &st_two), input!(&step_proofs[1], &step_statements[1]))
        .map_err(|e| format!("prove the second merger: {e:?}"))?
        .0;
    let took = t.elapsed().as_secs_f64();
    let merged = second.verifier();
    let t = Instant::now();
    merged.verify(&three, &transition(&pools[0], &pools[3], 3))?;
    println!(
        "three steps: {} bytes, prepared in {prepared_in:.1} s, proved in {took:.1} s, verified against [empty state, state 3, 3] in {:.1} ms; tables of log heights {:?}",
        size(&three),
        t.elapsed().as_secs_f64() * 1e3,
        three.proof.degree_bits
    );
    let mut burned = transition(&pools[0], &pools[3], 3);
    burned[w + w - 2] += Base::ONE;
    println!(
        "against [empty state, state 2, 3]: {}; against [empty state, state 3, 2]: {}; against a larger sum burned: {}; step 2 before the first two: {}",
        if merged.verify(&three, &transition(&pools[0], &pools[2], 3)).is_err() { "refused" } else { "ACCEPTED" },
        if merged.verify(&three, &transition(&pools[0], &pools[3], 2)).is_err() { "refused" } else { "ACCEPTED" },
        if merged.verify(&three, &burned).is_err() { "refused" } else { "ACCEPTED" },
        refused(|| second.prove(input!(&step_proofs[1], &step_statements[1]), input!(&two, &st_two))),
    );
    // One key for every length? The proof of three steps under the verifier of two.
    println!(
        "the proof of three steps under the key of the proof of two, against [empty state, state 3, 3]: {}",
        if first_verifier.verify(&three, &transition(&pools[0], &pools[3], 3)).is_err() { "refused" } else { "ACCEPTED" },
    );
    Ok(())
}
