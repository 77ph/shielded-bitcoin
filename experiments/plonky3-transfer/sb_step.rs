//! A step of the pool as a leaf of a tree of state transitions.
//! Backs docs/POST-QUANTUM.md §4.0k. An experiment: the relation is this file's, not
//! the product's. An example for Plonky3-recursion at 3a69ba6 (recursion/examples/),
//! with `hashed-statement.patch` applied.
//!
//! A step verifies one batch root (sb_batch.rs with SB_NODE_HASH, the aggregator's
//! key hashed at the root) and proves what that batch does to the pool's state:
//! every anchor is a leaf of the history of note roots, every nullifier goes from
//! absent to present in a sparse tree keyed by 124 of its bits, the outputs and one
//! fee note to the aggregator's key are appended to the note tree, the new note root
//! is appended to the history, the height grows. Its statement is
//! [state before, state after, 1]; two steps are then merged by the library's
//! state-transition composition into [state before, state after, 2].
//!
//! Left out against §4.0b's step: mints, burns, the log and its totals, a step
//! without a batch. The starting state is made up: its history holds the anchors of
//! the test transfers.
//!
//!   sb_step <transfers per batch> <log_blowup> <queries> <query_pow_bits>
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

struct Witness {
    public: Vec<E>,
    private: Vec<E>,
    siblings: Vec<Vec<Digest>>,
}

fn witness(perm: &Perm, seed: u64, tamper: bool) -> Witness {
    let d = |a: u64, c: u64| -> Digest { h(perm, &[e(seed), e(a), e(c)]) };
    let sks = [d(10, 0), d(10, 1)];
    let rhos = [d(11, 0), d(11, 1)];
    let values = [700_000_000_000u64 + seed, 41_000_000_123];
    let fee = 1_000u64;
    let out_values = [values[0] + values[1] - fee - 5_000_000_000, 5_000_000_000 + tamper as u64];
    let pks: Vec<Digest> = sks.iter().map(|sk| h(perm, &tagged(1, &[sk]))).collect();
    let cms: Vec<Digest> =
        (0..2).map(|i| cm_of(perm, values[i], &pks[i], &rhos[i])).collect();
    let nfs: Vec<Digest> = (0..2).map(|i| h(perm, &tagged(3, &[&sks[i], &rhos[i]]))).collect();
    // The tree: leaves 0 and 1 are the two notes, every other leaf is zero.
    let mut empty = vec![[E::ZERO; 2]];
    for l in 0..DEPTH {
        empty.push(two(perm, &empty[l], &empty[l]));
    }
    let mut anchor = two(perm, &cms[0], &cms[1]);
    for l in 1..DEPTH {
        anchor = two(perm, &anchor, &empty[l]);
    }
    let out_pks = [d(12, 0), d(12, 1)];
    let out_cms: Vec<Digest> = (0..2)
        .map(|j| {
            let rho = h(perm, &tagged(4, &[&nfs[0], &nfs[1], &[e(j as u64)]]));
            cm_of(perm, out_values[j], &out_pks[j], &rho)
        })
        .collect();
    let body = d(13, 0);

    let mut public = anchor.to_vec();
    public.extend(nfs.iter().flatten());
    public.extend(out_cms.iter().flatten());
    public.extend(split(fee));
    public.extend(body);

    let mut private = Vec::new();
    let mut siblings = Vec::new();
    for i in 0..2 {
        private.extend(sks[i]);
        private.extend(split(values[i]));
        private.extend(rhos[i]);
        private.push(e(i as u64));
        private.extend(std::iter::repeat_n(E::ZERO, DEPTH - 1));
        let mut s = vec![cms[1 - i]];
        s.extend(empty[1..DEPTH].iter().copied());
        siblings.push(s);
    }
    for j in 0..2 {
        private.extend(split(out_values[j]));
        private.extend(out_pks[j]);
    }
    // The carry of the low limbs.
    let low = |v: u64| (v & ((1 << LIMB_BITS) - 1)) as i64;
    let k = (low(values[0]) + low(values[1]) - low(out_values[0]) - low(out_values[1]) - low(fee)) >> LIMB_BITS;
    let k2 = (k + 2) as u64;
    private.push(e(k2 & 1));
    private.push(e(k2 >> 1));
    Witness { public, private, siblings }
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
    count: u64,
    steps: u64,
    height: u64,
    /// A past note root, and its place in the history.
    at: HashMap<Vec<u64>, u64>,
}
impl Pool {
    fn limbs(&self) -> Vec<E> {
        let mut v = self.notes.root().to_vec();
        v.extend(self.nfs.root());
        v.extend(self.hist.root());
        v.extend([e(self.count), e(self.steps), e(self.height)]);
        v
    }
    /// The state as a statement carries it: three roots of eight elements, three integers.
    fn flat(&self) -> Vec<Base> {
        let l = self.limbs();
        let mut v = flat(&l[..6]);
        v.extend(l[6..].iter().map(|x| coeffs(x)[0]));
        v
    }
}

/// The step outside the circuit, in the circuit's order: what a follower does with a
/// batch, and the private inputs of the step's relation.
fn apply(perm: &Perm, pool: &mut Pool, publics: &[Vec<E>], key: &Digest, height: u64) -> Result<Vec<E>, String> {
    if height <= pool.height || height - pool.height > 1 << INDEX_BITS {
        return Err("a height not above the last step's".into());
    }
    let ext = |x: &mut Vec<E>, path: &[Digest]| x.extend(path.iter().flatten());
    let mut x: Vec<E> = key.to_vec();
    for p in publics {
        x.extend(p);
    }
    x.extend(pool.limbs());
    for p in publics {
        let i = *pool.at.get(&digest_key(&[p[0], p[1]])).ok_or("an anchor that is not a past note root")?;
        x.extend((0..DEPTH).map(|l| e((i >> l) & 1)));
        ext(&mut x, &pool.hist.path(i as u128));
    }
    let mut level: Vec<Vec<Base>> = publics.iter().map(|p| flat(&h(perm, p))).collect();
    while level.len() > 1 {
        let k: &[E] = if level.len() == 2 { key } else { &[] };
        level = level.chunks(2).map(|c| node(perm, &c[0], &c[1], k)).collect();
    }
    let root: Vec<E> = level[0].chunks(4).map(|c| E::from_basis_coefficients_slice(c).unwrap()).collect();
    for p in publics {
        for j in 0..2 {
            let path = pool.notes.set(perm, pool.count as u128, [p[6 + 2 * j], p[7 + 2 * j]]);
            ext(&mut x, &path);
            pool.count += 1;
        }
    }
    // The fees as one note to the aggregator's key.
    let int = |v: &E| coeffs(v)[0].as_canonical_u64();
    let (mut lo, mut hi) = (int(&publics[0][10]), int(&publics[0][11]));
    for p in &publics[1..] {
        lo += int(&p[10]);
        let c = lo >> LIMB_BITS;
        lo &= (1 << LIMB_BITS) - 1;
        hi += int(&p[11]) + c;
        x.push(e(c));
    }
    let rho = h(perm, &tagged(FEE_TAG, &[&root]));
    let path = pool.notes.set(perm, pool.count as u128, cm_of(perm, hi << LIMB_BITS | lo, key, &rho));
    ext(&mut x, &path);
    pool.count += 1;
    for p in publics {
        for j in 0..2 {
            let index = nf_index(&[p[2 + 2 * j], p[3 + 2 * j]]);
            if pool.nfs.nodes.contains_key(&(0, index)) {
                return Err("a nullifier already in the set".into());
            }
            let path = pool.nfs.set(perm, index, present());
            ext(&mut x, &path);
        }
    }
    let notes = pool.notes.root();
    let path = pool.hist.set(perm, pool.steps as u128, notes);
    ext(&mut x, &path);
    pool.at.insert(digest_key(&notes), pool.steps);
    pool.steps += 1;
    x.push(e(height));
    pool.height = height;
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
/// in the order `apply` gives them. Returns [state before, state after, 1].
fn step_relation(b: &mut CircuitBuilder<E>, child: &[ExprId], n: usize) -> R<Vec<StatementExport>> {
    let one = b.alloc_const(E::ONE, "1");
    let zero = b.alloc_const(E::ZERO, "0");
    let key = pin2(b, one);
    let publics: Vec<Vec<ExprId>> = (0..n).map(|_| (0..14).map(|_| pin(b, one)).collect()).collect();
    let (notes0, nfs0, hist0) = (pin2(b, one), pin2(b, one), pin2(b, one));
    let (count0, steps0, height0) = (pin(b, one), pin(b, one), pin(b, one));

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
    let batch = level[0];
    for (chunk, limb) in child.chunks(4).zip(batch) {
        let c = b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(chunk)?;
        same(b, c, limb);
    }

    // The outputs are appended to the note tree.
    let (mut notes, mut count) = (notes0, count0);
    for t in &publics {
        for j in 0..2 {
            let bits = index_bits(b, zero, count)?;
            update(b, one, &mut notes, &bits, [zero, zero], [t[6 + 2 * j], t[7 + 2 * j]])?;
            count = b.add(count, one);
        }
    }
    // The fees, summed limb by limb with a carry, as one note to the aggregator's key.
    let shift = b.alloc_const(e(1 << LIMB_BITS), "2^28");
    let (mut lo, mut hi) = (publics[0][10], publics[0][11]);
    for t in &publics[1..] {
        let c = b.alloc_private_input("fee carry");
        b.assert_bool(c);
        let cs = b.mul(c, shift);
        let s = b.add(lo, t[10]);
        lo = b.sub(s, cs);
        b.decompose_to_bits::<Base>(lo, LIMB_BITS)?;
        let s = b.add(hi, t[11]);
        hi = b.add(s, c);
        b.decompose_to_bits::<Base>(hi, LIMB_BITS)?;
    }
    let rho = hash_c(b, FEE_TAG, &[&batch])?;
    let tag = b.alloc_const(e(2), "tag");
    let head = b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(&[tag, lo, hi, zero])?;
    let cm = b.add_hash_slice(&CFG, &[head, key[0], key[1], rho[0], rho[1]], true)?;
    let bits = index_bits(b, zero, count)?;
    update(b, one, &mut notes, &bits, [zero, zero], [cm[0], cm[1]])?;
    count = b.add(count, one);

    // Every nullifier goes from absent to present.
    let mut nfs = nfs0;
    for t in &publics {
        for j in 0..2 {
            let bits = b.decompose_to_bits::<Base>(t[2 + 2 * j], NF_DEPTH)?;
            update(b, one, &mut nfs, &bits, [zero, zero], [one, zero])?;
        }
    }

    // The new note root is appended to the history; the height grows.
    let mut hist = hist0;
    let bits = index_bits(b, zero, steps0)?;
    update(b, one, &mut hist, &bits, [zero, zero], notes)?;
    let steps = b.add(steps0, one);
    let height = pin(b, one);
    b.decompose_to_bits::<Base>(height, INDEX_BITS)?;
    let d = b.sub(height, height0);
    let d = b.sub(d, one);
    b.decompose_to_bits::<Base>(d, INDEX_BITS)?;

    let state = |roots: [[ExprId; 2]; 3], ints: [ExprId; 3]| {
        roots
            .into_iter()
            .flatten()
            .map(StatementExport::Extension)
            .chain(ints.into_iter().map(StatementExport::Base))
            .collect::<Vec<_>>()
    };
    let mut out = state([notes0, nfs0, hist0], [count0, steps0, height0]);
    out.extend(state([notes, nfs, hist], [count, steps, height]));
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
fn relation_alone(n: usize) -> Result<(), Box<dyn Error>> {
    let limits = ArtifactLimits::default();
    let config = koala_bear_d4_poseidon2_binary(&descriptor(2, 10, 0), &limits.verifier)?;
    let perm = default_koalabear_poseidon2_16();
    let mut builder = CircuitBuilder::<E>::new();
    builder.enable_poseidon2_perm::<KoalaBearD4Width16, _>(generate_poseidon2_trace::<E, KoalaBearD4Width16>, perm.clone());
    builder.enable_recompose::<Base>(generate_recompose_trace::<Base, E>);
    let one = builder.alloc_const(E::ONE, "1");
    let child: Vec<ExprId> = (0..8).map(|_| pin(&mut builder, one)).collect();
    let exports = step_relation(&mut builder, &child, n)?;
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
    let mut prover = BatchStarkProver::new(config)
        .with_table_packing(TablePacking::new(4, 4).with_min_trace_height(32))
        .with_debug_lookups();
    prover.register_poseidon2_table::<4>(CFG);
    prover.register_recompose_table::<4>(true);
    prover.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
    let prepared =
        prover.prepare_circuit::<E, 4>(&circuit, &preprocessors, &air_builders, ConstraintProfile::Standard)?;

    let publics: Vec<Vec<E>> = (0..n).map(|i| witness(&perm, i as u64 + 1, false).public).collect();
    let key = agg_key(&perm, 1);
    let mut pool = Pool {
        notes: Tree::new(&perm, DEPTH),
        nfs: Tree::new(&perm, NF_DEPTH),
        hist: Tree::new(&perm, DEPTH),
        count: 0,
        steps: n as u64,
        height: 100,
        at: HashMap::new(),
    };
    for (i, p) in publics.iter().enumerate() {
        pool.hist.set(&perm, i as u128, [p[0], p[1]]);
        pool.at.insert(digest_key(&[p[0], p[1]]), i as u64);
    }
    let mut level: Vec<Vec<Base>> = publics.iter().map(|p| flat(&h(&perm, p))).collect();
    while level.len() > 1 {
        let k: &[E] = if level.len() == 2 { &key } else { &[] };
        level = level.chunks(2).map(|c| node(&perm, &c[0], &c[1], k)).collect();
    }
    let mut private: Vec<E> = level[0].iter().map(|&x| E::from_prime_subfield(x)).collect();
    let mut st = pool.flat();
    private.extend(apply(&perm, &mut pool, &publics, &key, 101)?);
    st.extend(pool.flat());
    st.push(Base::ONE);
    let mut runner = circuit.runner();
    runner.set_private_inputs(&private)?;
    let t = Instant::now();
    let proof = prepared.prove(&runner.run()?)?;
    prepared.verifier().verify(&proof, &st)?;
    println!(
        "the relation alone, {n} transfers: {} private inputs, proved in {:.1} s and verified; tables of log heights {:?}",
        private.len(),
        t.elapsed().as_secs_f64(),
        proof.proof.degree_bits
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    if std::env::args().nth(1).as_deref() == Some("relation") {
        return relation_alone(std::env::args().nth(2).unwrap().parse()?);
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

    // Two batches of n transfers.
    let (circuit, rel, prepared) = leaf(config()?);
    let mut verifier = prepared.verifier();
    let (mut proofs, mut statements, mut publics) = (Vec::new(), Vec::new(), Vec::new());
    let t = Instant::now();
    for i in 0..2 * n {
        let w = witness(&perm, i as u64 + 1, false);
        let mut runner = circuit.runner();
        assign(&mut runner, &rel, &w);
        proofs.push(prepared.prove(&runner.run()?)?);
        statements.push(statement(&rel, &w, &perm, true));
        publics.push(w.public);
    }
    println!("{} transfers proved in {:.1} s", 2 * n, t.elapsed().as_secs_f64());
    let keys = [agg_key(&perm, 1), agg_key(&perm, 2)];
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

    // A made-up starting state: the history holds the test transfers' anchors.
    let mut pool = Pool {
        notes: Tree::new(&perm, DEPTH),
        nfs: Tree::new(&perm, NF_DEPTH),
        hist: Tree::new(&perm, DEPTH),
        count: 0,
        steps: 2 * n as u64,
        height: 100,
        at: HashMap::new(),
    };
    for (i, p) in publics.iter().enumerate() {
        let anchor = [p[0], p[1]];
        pool.hist.set(&perm, i as u128, anchor);
        pool.at.insert(digest_key(&anchor), i as u64);
    }

    let t = Instant::now();
    let hook = move |b: &mut CircuitBuilder<E>, child: &[ExprId]| step_relation(b, child, n);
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

    let mut states = vec![pool.flat()];
    let (mut step_proofs, mut step_statements, mut extras) = (Vec::new(), Vec::new(), Vec::new());
    for s in 0..2 {
        let extra = apply(&perm, &mut pool, &publics[s * n..(s + 1) * n], &keys[s], 101 + s as u64)?;
        let t = Instant::now();
        let out = step
            .prove_with_extra(input!(&proofs[s], &statements[s]), &extra)
            .map_err(|e| format!("prove step {s}: {e:?}"))?;
        let took = t.elapsed().as_secs_f64();
        states.push(pool.flat());
        let mut st = states[s].clone();
        st.extend_from_slice(&states[s + 1]);
        st.push(Base::ONE);
        let t = Instant::now();
        step_verifier.verify(&out.0, &st)?;
        println!(
            "step {s}: {} bytes, {} private inputs of the relation, proved in {took:.1} s, verified against [before, after, 1] ({} elements) in {:.1} ms; tables of log heights {:?}",
            size(&out.0),
            extra.len(),
            st.len(),
            t.elapsed().as_secs_f64() * 1e3,
            out.0.proof.degree_bits
        );
        step_proofs.push(out.0);
        step_statements.push(st);
        extras.push(extra);
    }

    // What a step's verifier and prover refuse.
    let w = 27;
    let mut stale = step_statements[0].clone();
    for k in 0..w {
        stale[w + k] = stale[k];
    }
    let mut low = extras[0].clone();
    *low.last_mut().unwrap() = e(100);
    // The first batch again on the state it already made: the state's limbs replaced.
    let mut replay = extras[0].clone();
    let at = 2 + 14 * n;
    replay[at..at + 9].copy_from_slice(&pool_limbs_of(&states[1]));
    println!(
        "a step's proof against an unchanged state: {}; proving with a height not above the last: {}; the first batch on the state after it: {}; the second batch with the first's witness: {}; outside the circuit, the first batch again: {}",
        if step_verifier.verify(&step_proofs[0], &stale).is_err() { "refused" } else { "ACCEPTED" },
        refused(|| step.prove_with_extra(input!(&proofs[0], &statements[0]), &low)),
        refused(|| step.prove_with_extra(input!(&proofs[0], &statements[0]), &replay)),
        refused(|| step.prove_with_extra(input!(&proofs[1], &statements[1]), &extras[0])),
        refused(|| apply(&perm, &mut pool.clone(), &publics[0..n], &keys[0], 200)),
    );

    // Two steps under one proof: [state before the first, state after the second, 2].
    let mut fields = vec![StatementField::Extension { degree: 4 }; 6];
    fields.extend(vec![StatementField::Base; 3]);
    let layout = || -> Result<StateTransitionLayout, Box<dyn Error>> {
        Ok(StateTransitionLayout::try_new(StatementSchema::try_new(fields.clone())?, 24)?)
    };
    let t = Instant::now();
    let merger = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 4>::new_state_transition(
        src!(step_verifier, &step_proofs[0], &step_statements[0]),
        src!(step_verifier, &step_proofs[1], &step_statements[1]),
        config()?,
        backend(),
        ProveNextLayerParams::default(),
        layout()?,
    )
    .map_err(|e| format!("prepare the merger: {e:?}"))?;
    let prepared_in = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let out = merger
        .prove(input!(&step_proofs[0], &step_statements[0]), input!(&step_proofs[1], &step_statements[1]))
        .map_err(|e| format!("prove the merger: {e:?}"))?;
    let took = t.elapsed().as_secs_f64();
    let both = |a: &[Base], z: &[Base], count: u64| {
        let mut st = a.to_vec();
        st.extend_from_slice(z);
        st.push(Base::from_u64(count));
        st
    };
    let merged = merger.verifier();
    let t = Instant::now();
    merged.verify(&out.0, &both(&states[0], &states[2], 2))?;
    println!(
        "two steps: {} bytes, prepared in {prepared_in:.1} s, proved in {took:.1} s, verified against [state 0, state 2, 2] in {:.1} ms; tables of log heights {:?}",
        size(&out.0),
        t.elapsed().as_secs_f64() * 1e3,
        out.0.proof.degree_bits
    );
    println!(
        "against [state 0, state 1, 2]: {}; against [state 0, state 2, 1]: {}; the two steps in the other order: {}",
        if merged.verify(&out.0, &both(&states[0], &states[1], 2)).is_err() { "refused" } else { "ACCEPTED" },
        if merged.verify(&out.0, &both(&states[0], &states[2], 1)).is_err() { "refused" } else { "ACCEPTED" },
        refused(|| merger.prove(
            input!(&step_proofs[1], &step_statements[1]),
            input!(&step_proofs[0], &step_statements[0])
        )),
    );
    Ok(())
}

/// A flattened state back as the nine limbs the relation takes.
fn pool_limbs_of(flat_state: &[Base]) -> Vec<E> {
    let mut v: Vec<E> =
        flat_state[..24].chunks(4).map(|c| E::from_basis_coefficients_slice(c).unwrap()).collect();
    v.extend(flat_state[24..].iter().map(|&x| E::from_prime_subfield(x)));
    v
}
