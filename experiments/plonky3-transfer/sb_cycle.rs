//! A cycle in a library that has none: one verifier key for a chain of any length.
//! Backs docs/POST-QUANTUM.md §4.0m. An experiment: the relation is this file's, not
//! the product's. An example for Plonky3-recursion at 3a69ba6 (recursion/examples/),
//! with `hashed-statement.patch` applied (its `new_cyclic` and `prove_cyclic`).
//!
//! The library's trusted layers hold a child's preprocessing commitment as constants,
//! so a circuit cannot verify a proof of itself. Here the left child's commitment stays
//! on wires and the node's relation says which keys it takes:
//!
//!   statement = [state before, state after, steps, kd]
//!
//! A node N verifies a left proof under a commitment C on wires and a batch root under
//! a constant key, and proves the step of sb_chain.rs from the left proof's "state
//! after". With a private bit it takes one of two left children: the base (H(C) and the
//! left statement's kd are both a constant, the hash of the base circuit's key) or
//! itself (both are this node's kd). kd is a free input of the node, carried up;
//! whoever checks the last proof checks that kd is the hash of the key it verified
//! under. Then every left proof below was a proof of N or of the base.
//!
//! A node is built over a sample left proof and takes only proofs of that sample's
//! shape, row counts included; its own proofs have other row counts than a base's. So
//! the run iterates: two bases with constant keys (the step of 2n mints with the first
//! batch; that proof with the second batch), then a node over the last proof, tried on
//! its own proof; a node that does not take its own proof becomes the next base, and
//! the next node is built over its proof. The node that takes its own proof is used
//! twice more.
//!
//! Since v2.38 the transfer's relation is §4.1b's (sb_note.rs): a key that sees without
//! spending, randomness in the commitment, each output's value under a pad as a public
//! input. No KEM runs here: the maker holds both sides and derives the seeds.
//!
//!   sb_cycle <transfers per batch> <log_blowup> <queries> <query_pow_bits> [wrap_log_blowup wrap_queries wrap_pow_bits [wrap_log_arity wrap_log_final_poly wrap_cap_height]]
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
    BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile, Poseidon2Preprocessor,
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
/// A transfer's public inputs, in limbs.
const TW: usize = 18;
const LIMB_BITS: usize = 28;
/// Bits of a note index, a step index and a height difference: integers stay below
/// 2^30, inside one field element; the two top levels of a path take the zero branch.
const INDEX_BITS: usize = 30;
/// The nullifier tree's depth: the four coefficients of a nullifier's first limb,
/// 31 canonical bits each.
const NF_DEPTH: usize = 124;
const NODE_TAG: u64 = 9;
// Tags of the step's own hashes, disjoint from the relation's (1–8, 13, 14) since the
// review of v2.62: 6, 7 and 8 were the relation's nk, rcm and pad tags.
const FEE_TAG: u64 = 15;
const LOG_TAG: u64 = 16;
const BURN_TAG: u64 = 17;
const WRAP_TAG: u64 = 10;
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
    rcm: &[ExprId; 2],
) -> Result<[ExprId; 2], Box<dyn Error>> {
    let tag = b.alloc_const(e(2), "tag");
    let zero = b.alloc_const(E::ZERO, "0");
    let head = b.recompose_base_coeffs_to_ext::<Base>(&[tag, value[0], value[1], zero])?;
    let o = b.add_hash_slice(&CFG, &[head, pk[0], pk[1], rho[0], rho[1], rcm[0], rcm[1]], true)?;
    Ok([o[0], o[1]])
}
fn cm_of(perm: &Perm, value: u64, pk: &Digest, rho: &Digest, rcm: &Digest) -> Digest {
    let mask = (1u64 << LIMB_BITS) - 1;
    let head = E::from_basis_coefficients_slice(&[
        Base::from_u64(2),
        Base::from_u64(value & mask),
        Base::from_u64(value >> LIMB_BITS),
        Base::ZERO,
    ])
    .unwrap();
    h(perm, &[head, pk[0], pk[1], rho[0], rho[1], rcm[0], rcm[1]])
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
    // §4.1b: an output's value under its pad, and a digest of the two KEM ciphertexts,
    // which the relation does not open.
    let cv_pub = [b.public_input(), b.public_input()];
    let ctd = [b.public_input(), b.public_input()];

    let mut ins = Vec::new();
    let mut nfs = Vec::new();
    for i in 0..2 {
        let sk = secret(b, "sk");
        let value = [limb(b)?, limb(b)?];
        let rho = secret(b, "rho");
        let rcm = secret(b, "rcm");
        let auth = hash_t(b, 5, &[&sk])?;
        let nk = hash_t(b, 6, &[&sk])?;
        let pk = hash_t(b, 1, &[&auth, &nk])?;
        let cm = commit(b, &value, &pk, &rho, &rcm)?;
        let nf = hash_t(b, 3, &[&nk, &rho])?;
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
        let seed = secret(b, "seed");
        let rcm = hash_t(b, 7, &[&seed])?;
        let pad = hash_t(b, 8, &[&seed, &rho])?;
        let cm = commit(b, &value, &pk, &rho, &rcm)?;
        b.connect(cm[0], cm_pub[j][0]);
        b.connect(cm[1], cm_pub[j][1]);
        let zero = b.alloc_const(E::ZERO, "0");
        let v = b.recompose_base_coeffs_to_ext::<Base>(&[value[0], value[1], zero, zero])?;
        let cv = b.add(v, pad[0]);
        b.connect(cv, cv_pub[j]);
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
    public.extend(cv_pub.iter().chain(&ctd).map(|&x| (x, false)));
    Ok(Relation { ins, outs, carry: [c0, c1], public })
}

// ---- a witness: two notes in a tree that holds only them, two outputs, a fee ----

/// A note its holder can spend: the key, the value, rho and its place in the note tree.
#[derive(Clone)]
struct Note {
    sk: Digest,
    value: u64,
    rho: Digest,
    rcm: Digest,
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
    h(perm, &tagged(1, &[&h(perm, &tagged(5, &[sk])), &nk_of(perm, sk)]))
}
fn nk_of(perm: &Perm, sk: &Digest) -> Digest {
    h(perm, &tagged(6, &[sk]))
}
/// The seed of an output. In a wallet it comes from the KEM's shared secret (sb_note.rs);
/// here the maker holds both sides and derives it.
fn seed_of(perm: &Perm, sk: &Digest, rho: &Digest) -> Digest {
    h(perm, &tagged(13, &[sk, rho]))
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
    let nfs: Vec<Digest> = ins.iter().map(|n| h(perm, &tagged(3, &[&nk_of(perm, &n.sk), &n.rho]))).collect();
    let mut public = tree.root().to_vec();
    public.extend(nfs.iter().flatten());
    let mut outs = Vec::new();
    let (mut seeds, mut cvs) = (Vec::new(), Vec::new());
    for j in 0..2 {
        let rho = h(perm, &tagged(4, &[&nfs[0], &nfs[1], &[e(j as u64)]]));
        let seed = seed_of(perm, &out_sks[j], &rho);
        let rcm = h(perm, &tagged(7, &[&seed]));
        let v = split(out_values[j]);
        let limb = E::from_basis_coefficients_slice(&[
            v[0].as_basis_coefficients_slice()[0],
            v[1].as_basis_coefficients_slice()[0],
            Base::ZERO,
            Base::ZERO,
        ])
        .unwrap();
        cvs.push(limb + h(perm, &tagged(8, &[&seed, &rho]))[0]);
        public.extend(cm_of(perm, out_values[j], &pk_of(perm, &out_sks[j]), &rho, &rcm));
        outs.push(Note { sk: out_sks[j], value: out_values[j], rho, rcm, index: 0 });
        seeds.push(seed);
    }
    public.extend(split(fee));
    public.extend(body);
    public.extend(&cvs);
    // The digest of the two ciphertexts: no ciphertext is made in this file.
    public.extend(h(perm, &tagged(14, &[&nfs[0]])));

    let mut private = Vec::new();
    let mut siblings = Vec::new();
    for n in ins {
        assert!(
            tree.get(0, n.index as u128) == cm_of(perm, n.value, &pk_of(perm, &n.sk), &n.rho, &n.rcm),
            "the note is not at its place"
        );
        private.extend(n.sk);
        private.extend(split(n.value));
        private.extend(n.rho);
        private.extend(n.rcm);
        private.extend((0..DEPTH).map(|l| e((n.index >> l) & 1)));
        siblings.push(tree.path(n.index as u128));
    }
    for j in 0..2 {
        private.extend(split(out_values[j]));
        private.extend(pk_of(perm, &out_sks[j]));
        private.extend(seeds[j]);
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

/// A transfer's leaf, exporting one hash of its 18 public inputs.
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
    /// A slot that is not active is a spare: its transfer is under the batch's proof and
    /// leaves the state as it was.
    active: &'a [bool],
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
        x.extend(bt.active.iter().map(|&a| e(a as u64)));
    }
    x.extend(pool.limbs());
    let mut root = vec![E::ZERO; 2];
    if let Some(bt) = &batch {
        for (p, &a) in bt.publics.iter().zip(bt.active) {
            if !a {
                // A spare's anchor is not looked up: any path will do.
                x.extend(vec![E::ZERO; DEPTH + 2 * DEPTH]);
                continue;
            }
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
        let path = pool.notes.set(perm, pool.count as u128, cm_of(perm, m.value, &m.pk, &m.rho, &[E::ZERO; 2]));
        ext(&mut x, &path);
        pool.count += 1;
        carry_add(&mut lo, &mut hi, m.value, &mut x);
        log.extend(row);
    }
    pool.minted = hi << LIMB_BITS | lo;
    log.extend(&root);

    if let Some(bt) = &batch {
        log.extend(bt.active.iter().map(|&a| e(a as u64)));
        for (p, &a) in bt.publics.iter().zip(bt.active) {
            for j in 0..2 {
                if !a {
                    ext(&mut x, &pool.notes.path(pool.count as u128));
                    continue;
                }
                let path = pool.notes.set(perm, pool.count as u128, [p[6 + 2 * j], p[7 + 2 * j]]);
                ext(&mut x, &path);
                pool.count += 1;
            }
        }
        // The burns; the fees less the burns as one note to the aggregator's key.
        let (mut flo, mut fhi) = (0, 0);
        let (mut blo, mut bhi) = (pool.burned & MASK, pool.burned >> LIMB_BITS);
        for ((p, burn), &a) in bt.publics.iter().zip(bt.burns).zip(bt.active) {
            // A spare pays no fee, so it burns nothing.
            let fee = if a { int(&p[11]) << LIMB_BITS | int(&p[10]) } else { 0 };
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
            pool.notes.set(perm, pool.count as u128, cm_of(perm, (fhi << LIMB_BITS | flo) & wide, bt.key, &rho, &[E::ZERO; 2]));
        ext(&mut x, &path);
        pool.count += 1;
        for (p, &a) in bt.publics.iter().zip(bt.active) {
            for j in 0..2 {
                let index = nf_index(&[p[2 + 2 * j], p[3 + 2 * j]]);
                if strict && pool.nfs.nodes.contains_key(&(0, index)) {
                    return Err("a nullifier already in the set".into());
                }
                if !a {
                    ext(&mut x, &pool.nfs.path(index));
                    continue;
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
    // A mint's note and the fee note are public: their commitment's randomness is zero.
    let cm = b.add_hash_slice(&CFG, &[head, pk[0], pk[1], rho[0], rho[1], zero, zero], true)?;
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

/// A state on wires: four digests, seven integers.
type St = ([[ExprId; 2]; 4], [ExprId; 7]);

/// `given`: the state before, when it is already on wires (a verified child's statement);
/// otherwise it is fifteen private inputs.
/// `child`: the eight statement elements of the verified batch root, when the step has
/// a batch under a proof. Private inputs in the order `apply` gives them. Returns the
/// state before and the state after.
fn step_core(b: &mut CircuitBuilder<E>, child: Option<&[ExprId]>, given: Option<St>, m: usize, n: usize) -> R<(St, St)> {
    let one = b.alloc_const(E::ONE, "1");
    let zero = b.alloc_const(E::ZERO, "0");
    let shift = b.alloc_const(e(1 << LIMB_BITS), "2^28");
    let key = if n > 0 { pin2(b, one) } else { [zero, zero] };
    let publics: Vec<Vec<ExprId>> = (0..n).map(|_| (0..TW).map(|_| pin(b, one)).collect()).collect();
    // One bit a slot: an active transfer, or a spare that leaves the state as it was.
    let acts: Vec<ExprId> = (0..n)
        .map(|_| {
            let a = pin(b, one);
            b.assert_bool(a);
            a
        })
        .collect();
    let st0: St = match given {
        Some(s) => s,
        None => (
            [pin2(b, one), pin2(b, one), pin2(b, one), pin2(b, one)],
            [pin(b, one), pin(b, one), pin(b, one), pin(b, one), pin(b, one), pin(b, one), pin(b, one)],
        ),
    };
    let ([notes0, nfs0, hist0, log0], [count0, steps0, height0, m0, m1, b0, b1]) = st0;
    let (minted0, burned0) = ([m0, m1], [b0, b1]);

    // Every active transfer's anchor is a leaf of the history of note roots.
    for (t, &a) in publics.iter().zip(&acts) {
        let bits: Vec<ExprId> = (0..DEPTH)
            .map(|_| {
                let d = b.alloc_private_input("anchor index bit");
                b.assert_bool(d);
                d
            })
            .collect();
        let sibs = siblings(b, one, DEPTH);
        let root = climb(b, [t[0], t[1]], &bits, &sibs)?;
        for i in 0..2 {
            let want = b.select(a, hist0[i], root[i]);
            same(b, root[i], want);
        }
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
    log.extend(&acts);

    // The outputs of the active transfers are appended to the note tree; a spare writes
    // the empty leaf over the empty leaf and the count stays.
    for (t, &a) in publics.iter().zip(&acts) {
        for j in 0..2 {
            let bits = index_bits(b, zero, count)?;
            let leaf = [b.mul(a, t[6 + 2 * j]), b.mul(a, t[7 + 2 * j])];
            update(b, one, &mut notes, &bits, [zero, zero], leaf)?;
            count = b.add(count, a);
        }
    }
    // Every burn opens its transfer's body and is not above its fee; the fees less the
    // burns are summed for the aggregator, the burns join the sum burned.
    let (mut fees, mut burned) = ([zero, zero], burned0);
    for (t, &a) in publics.iter().zip(&acts) {
        let fee = [b.mul(a, t[10]), b.mul(a, t[11])];
        let value = limbs2(b, one)?;
        let dest = pin2(b, one);
        let body = hash_c(b, BURN_TAG, &[&value, &dest])?;
        same(b, body[0], t[12]);
        same(b, body[1], t[13]);
        let borrow = b.alloc_private_input("borrow");
        b.assert_bool(borrow);
        let bs = b.mul(borrow, shift);
        let d = b.sub(fee[0], value[0]);
        let net_lo = b.add(d, bs);
        b.decompose_to_bits::<Base>(net_lo, LIMB_BITS)?;
        let d = b.sub(fee[1], value[1]);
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

        // Every active transfer's nullifier goes from absent to present; a spare's is
        // absent and stays so.
        for (t, &a) in publics.iter().zip(&acts) {
            for j in 0..2 {
                let bits = b.decompose_to_bits::<Base>(t[2 + 2 * j], NF_DEPTH)?;
                update(b, one, &mut nfs, &bits, [zero, zero], [a, zero])?;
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

    Ok((st0, ([notes, nfs, hist, log], [count, steps, height, minted[0], minted[1], burned[0], burned[1]])))
}
fn exports(st: &St) -> Vec<StatementExport> {
    st.0.iter()
        .flatten()
        .map(|&x| StatementExport::Extension(x))
        .chain(st.1.iter().map(|&x| StatementExport::Base(x)))
        .collect()
}
/// [state before, state after, 1], the state before a private input.
fn step_relation(b: &mut CircuitBuilder<E>, child: Option<&[ExprId]>, m: usize, n: usize) -> R<Vec<StatementExport>> {
    let (a, z) = step_core(b, child, None, m, n)?;
    let one = b.alloc_const(E::ONE, "1");
    let mut out = exports(&a);
    out.extend(exports(&z));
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
            owned.push(Note { sk, value, rho, rcm: [E::ZERO; 2], index: k });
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
    active: &[bool],
) -> (Vec<Witness>, Vec<Burn>, Vec<Note>) {
    let (mut ws, mut burns, mut next) = (Vec::new(), Vec::new(), Vec::new());
    let mut placed = 0;
    for i in 0..owned.len() / 2 {
        if !active[i] {
            // A spare: a transfer of two notes of a tree that is not the pool's. The
            // slot's own notes stay unspent for the next step.
            let mut tree = Tree::new(perm, DEPTH);
            let fake: Vec<Note> = (0..2)
                .map(|j| Note { sk: rnd(perm, 50 + s, i as u64, j), value: 10_000, rho: rnd(perm, 60 + s, i as u64, j), rcm: [E::ZERO; 2], index: j })
                .collect();
            for f in &fake {
                tree.set(perm, f.index as u128, cm_of(perm, f.value, &pk_of(perm, &f.sk), &f.rho, &f.rcm));
            }
            let b = Burn { value: 0, dest: rnd(perm, 3, s, i as u64) };
            let (w, _) = witness(
                perm,
                &tree,
                &fake,
                &[rnd(perm, 70 + s, i as u64, 0), rnd(perm, 70 + s, i as u64, 1)],
                [14_000, 5_000],
                1_000,
                body_of(perm, &b),
            );
            next.extend(owned[2 * i..2 * i + 2].iter().cloned());
            ws.push(w);
            burns.push(b);
            continue;
        }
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
            o.index = pool.count + mints_before + (2 * placed + j) as u64;
        }
        placed += 1;
        next.extend(outs);
        ws.push(w);
        burns.push(b);
    }
    (ws, burns, next)
}

/// A state from 39 statement elements of a verified child: eight limbs in coefficients,
/// seven integers.
fn state_of(b: &mut CircuitBuilder<E>, t: &[ExprId]) -> R<St> {
    let mut limbs = Vec::new();
    for c in t[..32].chunks(4) {
        limbs.push(b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(c)?);
    }
    Ok((
        [[limbs[0], limbs[1]], [limbs[2], limbs[3]], [limbs[4], limbs[5]], [limbs[6], limbs[7]]],
        [t[32], t[33], t[34], t[35], t[36], t[37], t[38]],
    ))
}
const W: usize = 39;
fn cyc_exports(a: &St, z: &St, count: ExprId, kd: [ExprId; 2]) -> Vec<StatementExport> {
    let mut out = exports(a);
    out.extend(exports(z));
    out.push(StatementExport::Base(count));
    out.extend(kd.map(StatementExport::Extension));
    out
}
/// The base: the left child is the step of mints [s0, s1, 1] under a constant key; the
/// step with the first batch follows. kd is free.
fn base_relation(b: &mut CircuitBuilder<E>, left: &[ExprId], right: &[ExprId], n: usize) -> R<Vec<StatementExport>> {
    let one = b.alloc_const(E::ONE, "1");
    let kd = pin2(b, one);
    let s0 = state_of(b, &left[..W])?;
    let s1 = state_of(b, &left[W..2 * W])?;
    let (_, s2) = step_core(b, Some(right), Some(s1), 1, n)?;
    let count = b.add(left[2 * W], one);
    b.decompose_to_bits::<Base>(count, 24)?;
    Ok(cyc_exports(&s0, &s2, count, kd))
}
/// The node: the left child is the base or this circuit; `key` is its commitment.
fn cycle_relation(
    b: &mut CircuitBuilder<E>,
    left: &[ExprId],
    right: &[ExprId],
    key: &[ExprId],
    base_key: Digest,
    n: usize,
) -> R<Vec<StatementExport>> {
    let one = b.alloc_const(E::ONE, "1");
    let kd = pin2(b, one);
    let own = b.alloc_private_input("the left child is this circuit");
    b.assert_bool(own);
    let d = b.add_hash_slice(&CFG, key, true)?;
    let at = 2 * W + 1;
    let left_kd = [
        b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(&left[at..at + 4])?,
        b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(&left[at + 4..at + 8])?,
    ];
    // The left child's key and the kd its statement carries are both: this node's kd, or
    // the base's key. A base proof that carries another kd is not taken.
    for i in 0..2 {
        let base = b.alloc_const(base_key[i], "the base's key");
        let want = b.select(own, kd[i], base);
        same(b, d[i], want);
        same(b, left_kd[i], want);
    }
    let sa = state_of(b, &left[..W])?;
    let sb = state_of(b, &left[W..2 * W])?;
    let (_, sc) = step_core(b, Some(right), Some(sb), 1, n)?;
    let count = b.add(left[2 * W], one);
    b.decompose_to_bits::<Base>(count, 24)?;
    Ok(cyc_exports(&sa, &sc, count, kd))
}
/// The last proof: the node's proof verified under its key, a constant here, and its kd
/// held to that key's hash. The statement is one hash of [state before, state after,
/// steps]: a statement's width is paid at every query (§4.0j).
fn wrap_relation(b: &mut CircuitBuilder<E>, child: &[ExprId], key: Digest) -> R<Vec<StatementExport>> {
    let one = b.alloc_const(E::ONE, "1");
    let sa = state_of(b, &child[..W])?;
    let sz = state_of(b, &child[W..2 * W])?;
    let at = 2 * W + 1;
    for i in 0..2 {
        let kd = b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(&child[at + 4 * i..at + 4 * i + 4])?;
        let want = b.alloc_const(key[i], "the node's key");
        same(b, kd, want);
    }
    let count = b.mul(child[2 * W], one);
    b.decompose_to_bits::<Base>(count, 24)?;
    let mut v: Vec<ExprId> = Vec::new();
    for st in [&sa, &sz] {
        v.extend(st.0.iter().flatten());
        v.extend(st.1.iter());
    }
    v.push(count);
    let d = hash_c(b, WRAP_TAG, &[&v])?;
    Ok(d.map(StatementExport::Extension).to_vec())
}
/// The wrap's statement outside the circuit.
fn wrapped(perm: &Perm, a: &Pool, z: &Pool, count: u64) -> Vec<Base> {
    let mut v = a.limbs().to_vec();
    v.extend(z.limbs());
    v.push(e(count));
    flat(&h(perm, &tagged(WRAP_TAG, &[&v])))
}
/// The hash of a verifier's preprocessing commitment, as the node computes it.
fn key_digest(perm: &Perm, v: &CircuitVerifier<Config>) -> Digest {
    let cap = &v.common_data().preprocessed.as_ref().expect("a preprocessing commitment").commitment;
    let limbs: Vec<E> = cap.roots().iter().flatten().map(|&x| E::from_prime_subfield(x)).collect();
    h(perm, &limbs)
}
fn cyc(a: &Pool, z: &Pool, count: u64, kd: &Digest) -> Vec<Base> {
    let mut st = transition(a, z, count);
    st.extend(flat(kd));
    st
}

fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<u32> = std::env::args().skip(1).map(|s| s.parse().unwrap()).collect();
    let (n, log_blowup, queries, pow) = (a[0] as usize, a[1], a[2], a[3]);
    assert!(n.is_power_of_two() && n >= 2);
    const BATCHES: usize = 7;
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

    // The chain outside the circuits: an empty state, a step of 2n mints, seven steps of
    // one mint and a batch of n transfers, each batch spending the outputs before it.
    let keys: Vec<Digest> = (0..BATCHES as u64).map(|k| agg_key(&perm, k + 1)).collect();
    let mut pool = Pool::new(&perm, 100);
    let mut pools = vec![pool.clone()];
    let (first, mut owned) = first_mints(&perm, n);
    let extra0 = apply(&perm, &mut pool, &first, None, 101, true)?;
    pools.push(pool.clone());
    let (mut ws, mut extras) = (Vec::new(), Vec::new());
    let (mut masks, mut probe): (Vec<String>, Vec<E>) = (Vec::new(), Vec::new());
    for s in 0..BATCHES as u64 {
        let burn = if s == 0 { 7_000 } else { 0 };
        // Which slots hold a transfer: batch 2 has a spare in its last slot, batch 4 is
        // all spares, batch 5 has a spare in its first slot.
        let active: Vec<bool> = (0..n).map(|i| !(s == 1 && i == n - 1 || s == 3 || s == 4 && i == 0)).collect();
        masks.push(active.iter().map(|&a| if a { '1' } else { '0' }).collect::<String>());
        let (w, burns, next) = transfers(&perm, &pool, &owned, s, burn, burn, 1_000 + burn, 1, &active);
        let publics: Vec<Vec<E>> = w.iter().map(|w| w.public.clone()).collect();
        let mint = vec![Mint { value: 5 + s, pk: rnd(&perm, 4, s, 0), rho: rnd(&perm, 4, s, 1) }];
        let batch = Batch { publics: &publics, burns: &burns, key: &keys[s as usize], active: &active };
        let mut x = apply(&perm, &mut pool, &mint, Some(batch), 102 + s, true)?;
        if s == 1 {
            // Kept whole for the check of the relation alone, below.
            probe = batch_root(&perm, &publics, &keys[1]).into_iter().map(E::from_prime_subfield).chain(x.iter().copied()).collect();
        }
        // The state is on the wires of the left child's statement, not a private input.
        x.drain(2 + (TW + 1) * n..2 + (TW + 1) * n + 15);
        extras.push(x);
        pools.push(pool.clone());
        owned = next;
        ws.extend(w);
    }
    println!(
        "outside the circuits: {} notes, minted {}, burned {}, {} steps; active slots by batch: {}",
        pool.count,
        pool.minted,
        pool.burned,
        pool.steps,
        masks.join(" ")
    );
    // The relation of a step alone, on batch 2 (a spare in its last slot): as applied; with
    // the spare named active; with the active first slot named a spare.
    {
        let (c, _) = plain(config()?, 1, n, true, false)?;
        let run = |x: &[E]| {
            refused(|| -> Result<(), Box<dyn Error>> {
                let mut r = c.runner();
                r.set_private_inputs(x)?;
                r.run()?;
                Ok(())
            })
        };
        let at = 8 + 2 + TW * n;
        let (mut up, mut down) = (probe.clone(), probe.clone());
        up[at + n - 1] = E::ONE;
        down[at] = E::ZERO;
        println!(
            "the step's relation alone, batch 2: as applied: {}; its spare named active: {}; its first transfer named a spare: {}",
            run(&probe),
            run(&up),
            run(&down)
        );
    }

    // The batches under proofs.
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
    println!("{} transfers proved in {:.1} s", ws.len(), t.elapsed().as_secs_f64());
    let mut depth = 0;
    while proofs.len() > BATCHES {
        depth += 1;
        let top = proofs.len() == 2 * BATCHES;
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

    // The step of mints: the relation in a circuit of its own.
    let (circuit0, prepared0) = plain(config()?, 2 * n, 0, false, false)?;
    let verifier0 = prepared0.verifier();
    let mut runner = circuit0.runner();
    runner.set_private_inputs(&extra0)?;
    let proof0 = prepared0.prove(&runner.run()?)?;
    let st0 = transition(&pools[0], &pools[1], 1);
    verifier0.verify(&proof0, &st0)?;

    // The base: the mints and the first batch.
    let with = |head: &[E], x: &[E]| -> Vec<E> { head.iter().chain(x).copied().collect() };
    let t = Instant::now();
    let base_hook = move |b: &mut CircuitBuilder<E>, l: &[ExprId], r: &[ExprId], _: &[ExprId]| base_relation(b, l, r, n);
    let base = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 4>::new_cyclic(
        src!(verifier0, &proof0, &st0),
        src!(verifier, &proofs[0], &statements[0]),
        config()?,
        backend(),
        ProveNextLayerParams::default(),
        true,
        &base_hook,
    )
    .map_err(|e| format!("prepare the base: {e:?}"))?;
    let base_verifier = base.verifier();
    let kb = key_digest(&perm, &base_verifier);
    let prepared_in = t.elapsed().as_secs_f64();
    let prove_base = |kd: &Digest| -> Result<(BatchStarkProof<Config>, Vec<Base>), Box<dyn Error>> {
        let p = base
            .prove_cyclic(None, input!(&proof0, &st0), input!(&proofs[0], &statements[0]), &with(kd, &extras[0]))
            .map_err(|e| format!("prove the base: {e:?}"))?
            .0;
        let st = cyc(&pools[0], &pools[2], 2, kd);
        base_verifier.verify(&p, &st)?;
        Ok((p, st))
    };
    let t = Instant::now();
    let (pb, stb) = prove_base(&[E::ZERO; 2])?;
    println!(
        "the base (mints, batch 1): {} bytes, prepared in {prepared_in:.1} s, proved in {:.1} s, verified against [empty, state 2, 2, 0]; tables of log heights {:?}",
        size(&pb),
        t.elapsed().as_secs_f64(),
        pb.proof.degree_bits
    );

    // The second base: the first base's proof and the second batch, its key a constant
    // too. Its proof has the tables of a node's proof, which the first base's has not
    // (one table is half as tall), so it is what the node is built over.
    let t = Instant::now();
    let second = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 4>::new_cyclic(
        src!(base_verifier, &pb, &stb),
        src!(verifier, &proofs[1], &statements[1]),
        config()?,
        backend(),
        ProveNextLayerParams::default(),
        true,
        &base_hook,
    )
    .map_err(|e| format!("prepare the second base: {e:?}"))?;
    let base_verifier = second.verifier();
    let kb = key_digest(&perm, &base_verifier);
    let prepared_in = t.elapsed().as_secs_f64();
    let prove_base = |kd: &Digest| -> Result<(BatchStarkProof<Config>, Vec<Base>), Box<dyn Error>> {
        let p = second
            .prove_cyclic(None, input!(&pb, &stb), input!(&proofs[1], &statements[1]), &with(kd, &extras[1]))
            .map_err(|e| format!("prove the second base: {e:?}"))?
            .0;
        let st = cyc(&pools[0], &pools[3], 3, kd);
        base_verifier.verify(&p, &st)?;
        Ok((p, st))
    };
    let t = Instant::now();
    let (pb, stb) = prove_base(&kb)?;
    println!(
        "the second base (the base, batch 2): {} bytes, prepared in {prepared_in:.1} s, proved in {:.1} s, verified against [empty, state 3, 3, H(its key)]; tables of log heights {:?}",
        size(&pb),
        t.elapsed().as_secs_f64(),
        pb.proof.degree_bits
    );

    // The node. It is built over a sample left proof, and takes its own proofs only if
    // they have that sample's shape, row counts included. So: build a node over the last
    // proof, prove with it, try it on its own proof; if the shapes differ, the node
    // becomes the next base and the next node is built over its proof.
    let mut chain = vec![(pb, stb)];
    let mut base_v = base_verifier.clone();
    let mut kb = kb;
    let mut s = 2;
    for round in 1..=4 {
        let t = Instant::now();
        let hook = move |b: &mut CircuitBuilder<E>, l: &[ExprId], r: &[ExprId], k: &[ExprId]| cycle_relation(b, l, r, k, kb, n);
        let (bp, bst) = chain.last().unwrap();
        let node_ = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 4>::new_cyclic(
            src!(base_v, bp, bst),
            src!(verifier, &proofs[s], &statements[s]),
            config()?,
            backend(),
            ProveNextLayerParams::default(),
            false,
            &hook,
        )
        .map_err(|e| format!("prepare node {round}: {e:?}"))?;
        let nv = node_.verifier();
        let kn = key_digest(&perm, &nv);
        let prepared_in = t.elapsed().as_secs_f64();
        let head = |kd: &Digest, own: bool| -> Vec<E> { kd.iter().copied().chain([e(own as u64)]).collect() };
        let first = s;
        let t = Instant::now();
        let p = node_
            .prove_cyclic(None, input!(bp, bst), input!(&proofs[s], &statements[s]), &with(&head(&kn, false), &extras[s]))
            .map_err(|e| format!("node {round} over its base: {e:?}"))?
            .0;
        let took = t.elapsed().as_secs_f64();
        let st = cyc(&pools[0], &pools[s + 2], s as u64 + 2, &kn);
        nv.verify(&p, &st)?;
        println!(
            "node {round} over its base's proof: {} bytes, prepared in {prepared_in:.1} s, proved in {took:.1} s, verified under its key against [empty, state {}, {}, H(its key)]; tables of log heights {:?}",
            size(&p),
            s + 2,
            s + 2,
            p.proof.degree_bits
        );
        s += 1;
        let t = Instant::now();
        let own = node_.prove_cyclic(Some(&nv), input!(&p, &st), input!(&proofs[s], &statements[s]), &with(&head(&kn, true), &extras[s]));
        let took = t.elapsed().as_secs_f64();
        let q = match own {
            Ok(o) => o.0,
            Err(err) => {
                println!("node {round} over its own proof: not taken ({err:?}); it becomes the next base");
                chain.push((p, st));
                base_v = nv;
                kb = kn;
                continue;
            }
        };
        let stq = cyc(&pools[0], &pools[s + 2], s as u64 + 2, &kn);
        let t = Instant::now();
        nv.verify(&q, &stq)?;
        println!(
            "node {round} over its own proof: {} bytes, proved in {took:.1} s, verified under the same key against [empty, state {}, {}, H(its key)] in {:.1} ms; tables of log heights {:?}",
            size(&q),
            s + 2,
            s + 2,
            t.elapsed().as_secs_f64() * 1e3,
            q.proof.degree_bits
        );
        s += 1;
        let t = Instant::now();
        let r = node_
            .prove_cyclic(Some(&nv), input!(&q, &stq), input!(&proofs[s], &statements[s]), &with(&head(&kn, true), &extras[s]))
            .map_err(|e| format!("node {round} over its own proof, again: {e:?}"))?
            .0;
        let took = t.elapsed().as_secs_f64();
        let steps = s + 2;
        let str_ = cyc(&pools[0], &pools[steps], steps as u64, &kn);
        nv.verify(&r, &str_)?;
        println!(
            "and again: {} bytes, proved in {took:.1} s, verified under the same key against [empty, state {steps}, {steps}, H(its key)]; the key's hash is the statement's kd: {}",
            size(&r),
            flat(&kn) == str_[str_.len() - 8..],
        );

        // What is refused.
        let mut other = str_.clone();
        let len = other.len();
        other[len - 1] += Base::ONE;
        println!(
            "the last proof against [empty, state {}, {steps}, kd]: {}; against {} steps: {}; against another kd: {}; under the base's key: {}",
            steps - 1,
            if nv.verify(&r, &cyc(&pools[0], &pools[steps - 1], steps as u64, &kn)).is_err() { "refused" } else { "ACCEPTED" },
            steps - 1,
            if nv.verify(&r, &cyc(&pools[0], &pools[steps], steps as u64 - 1, &kn)).is_err() { "refused" } else { "ACCEPTED" },
            if nv.verify(&r, &other).is_err() { "refused" } else { "ACCEPTED" },
            if base_v.verify(&r, &str_).is_err() { "refused" } else { "ACCEPTED" },
        );
        println!(
            "proving with the node's own proof named as the base: {}; with the base's proof named as the node's own, kd = H(the node's key): {}",
            refused(|| node_.prove_cyclic(Some(&nv), input!(&p, &st), input!(&proofs[first + 1], &statements[first + 1]), &with(&head(&kn, false), &extras[first + 1]))),
            refused(|| node_.prove_cyclic(None, input!(bp, bst), input!(&proofs[first], &statements[first]), &with(&head(&kn, true), &extras[first]))),
        );
        // The forgery the key check is for: the base's proof taken as "the node's own" with
        // kd = H(the base's key). The relation holds; the kd is not the node's key.
        match node_.prove_cyclic(None, input!(bp, bst), input!(&proofs[first], &statements[first]), &with(&head(&kb, true), &extras[first])) {
            Ok(o) => {
                let stf = cyc(&pools[0], &pools[first + 2], first as u64 + 2, &kb);
                println!(
                    "a chain that names the base's key as its own: a proof comes out and verifies under the node's key with kd = H(the base's key): {}; that kd is H(the node's key): {} (the check of kd against the key refuses it)",
                    nv.verify(&o.0, &stf).is_ok(),
                    kb == kn
                );
                // And one step further: the node does not take it as its own proof either.
                println!(
                    "that proof as the left child of a further step, named the node's own with kd = H(the node's key): {}",
                    refused(|| node_.prove_cyclic(Some(&nv), input!(&o.0, &stf), input!(&proofs[first + 1], &statements[first + 1]), &with(&head(&kn, true), &extras[first + 1]))),
                );
            }
            Err(err) => println!("a chain that names the base's key as its own: no proof ({err:?})"),
        }
        println!("one key from round {round} on");
        // The proof a client holds: the last node's proof wrapped at another configuration.
        if let (Some(&wb), Some(&wq), Some(&wp)) = (a.get(4), a.get(5), a.get(6)) {
            let dw = FriConfigV1::new(
                SuiteIdV1::KoalaBearD4Poseidon2BinaryFri,
                wb,
                a.get(8).copied().unwrap_or(0),
                a.get(7).copied().unwrap_or(2),
                wq,
                0,
                wp,
                a.get(9).copied().unwrap_or(0),
                a.get(9).copied().unwrap_or(0),
                0,
                0,
            );
            let t = Instant::now();
            let hook = move |b: &mut CircuitBuilder<E>, child: &[ExprId]| wrap_relation(b, child, kn);
            let wrap = TrustedPreparedLayer::<Config, Config, BatchOnly, _, 4>::new_with_relation(
                src!(nv, &r, &str_),
                koala_bear_d4_poseidon2_binary(&dw, &limits.verifier)?,
                backend(),
                ProveNextLayerParams::default(),
                &hook,
            )
            .map_err(|e| format!("prepare the wrap: {e:?}"))?;
            let wv = wrap.verifier();
            let prepared_in = t.elapsed().as_secs_f64();
            let t = Instant::now();
            let out = wrap.prove_with_extra(input!(&r, &str_), &[]).map_err(|e| format!("prove the wrap: {e:?}"))?.0;
            let took = t.elapsed().as_secs_f64();
            let stw = wrapped(&perm, &pools[0], &pools[steps], steps as u64);
            let t = Instant::now();
            wv.verify(&out, &stw)?;
            let ms = t.elapsed().as_secs_f64() * 1e3;
            let t = Instant::now();
            let again = wrap.prove_with_extra(input!(&q, &stq), &[]).map_err(|e| format!("prove the wrap of the proof before: {e:?}"))?.0;
            let took2 = t.elapsed().as_secs_f64();
            let stp = wrapped(&perm, &pools[0], &pools[steps - 1], steps as u64 - 1);
            wv.verify(&again, &stp)?;
            println!(
                "the wrap at {:?}: {} bytes, prepared in {prepared_in:.1} s, proved in {took:.1} s, verified against H(empty, state {steps}, {steps}) ({} elements) in {ms:.1} ms; tables of log heights {:?}; the proof of {} steps wrapped under the same key: {} bytes in {took2:.1} s; against {} steps: {}",
                &a[4..],
                size(&out),
                stw.len(),
                out.proof.degree_bits,
                steps - 1,
                size(&again),
                steps - 1,
                if wv.verify(&out, &stp).is_err() { "refused" } else { "ACCEPTED" },
            );
            // A proof that verifies under the node's key but carries another kd is not wrapped.
            if let Ok(o) = node_.prove_cyclic(None, input!(bp, bst), input!(&proofs[first], &statements[first]), &with(&head(&kb, true), &extras[first])) {
                let stf = cyc(&pools[0], &pools[first + 2], first as u64 + 2, &kb);
                println!(
                    "the wrap of the proof that names the base's key as its own: {}",
                    refused(|| wrap.prove_with_extra(input!(&o.0, &stf), &[])),
                );
            }
        }
        return Ok(());
    }
    println!("no node took its own proof in four rounds");
    Ok(())
}
