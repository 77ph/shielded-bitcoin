//! A batch of transfers under one proof that carries every transfer's public inputs.
//! Backs docs/POST-QUANTUM.md §4.0j. An experiment: the relation is this file's, not
//! the product's. An example for Plonky3-recursion at 3a69ba6 (recursion/examples/).
//!
//! Leaves: the hash-only 2-in-2-out transfer relation of sb_transfer.rs, each leaf
//! exporting its 14 public inputs as a statement (50 KoalaBear elements). Tree: the
//! library's trusted 2-to-1 aggregation, whose parent exports its children's
//! statements in order. The root is checked against all leaves' statements, against
//! the same list with two leaves swapped, and against one changed element.
//!
//!   sb_batch <transfers> <log_blowup> <queries> <query_pow_bits> [digest 0|1] [hiding 0|1] [root_log_blowup root_queries root_pow_bits [root_log_arity root_log_final_poly root_cap_height]]
//!
//! With `digest` a leaf exports one hash of its public inputs (8 elements); with
//! `hiding` the leaves are proved in zero knowledge and the tree above them is not.
use std::error::Error;
use std::time::Instant;

use p3_circuit::ops::{
    NpoPrivateData, Poseidon2Config, Poseidon2PermPrivateData, generate_poseidon2_trace,
    generate_recompose_trace,
};
use p3_circuit::{Circuit, CircuitBuilder, CircuitRunner, ExprId, NonPrimitiveOpId, StatementExport};
use p3_circuit_prover::batch_stark_prover::{poseidon2_air_builders, recompose_air_builders};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, ConstraintProfile, Poseidon2Preprocessor,
    PreparedCircuitProver, RecomposePreprocessor, StatementAirBuilder, StatementPreprocessor,
    StatementProver, TablePacking,
};
use p3_field::extension::BinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear, default_koalabear_poseidon2_16};
use p3_poseidon2_circuit_air::KoalaBearD4Width16;
use p3_recursion::artifact::{ArtifactLimits, PortableArtifactExport};
use p3_recursion::builtin_config::{
    FriConfigV1, KoalaBearD4Poseidon2BinaryConfig, KoalaBearD4Poseidon2RandomCodewordConfig,
    SuiteIdV1, koala_bear_d4_poseidon2_binary, koala_bear_d4_poseidon2_random_codeword,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use p3_recursion::{
    BatchOnly, FriRecursionBackend, ProveNextLayerParams, TrustedPreparedAggregation,
    TrustedPreparedInput, TrustedPreparedSource,
};
use p3_symmetric::Permutation;

type Config = KoalaBearD4Poseidon2BinaryConfig;
type HidingConfig = KoalaBearD4Poseidon2RandomCodewordConfig<StdRng>;

type Base = KoalaBear;
type E = BinomialExtensionField<Base, 4>;
type Perm = Poseidon2KoalaBear<16>;
type Digest = [E; 2];
const CFG: Poseidon2Config = Poseidon2Config::KOALA_BEAR_D4_W16;
const DEPTH: usize = 32;
const LIMB_BITS: usize = 28;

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

fn descriptor(suite: SuiteIdV1, log_blowup: u32, queries: u32, pow: u32, random_codewords: u32) -> FriConfigV1 {
    FriConfigV1::new(suite, log_blowup, 0, 2, queries, 0, pow, 0, 0, random_codewords, 0)
}

macro_rules! leaf_fn {
    ($name:ident, $cfg:ty, $min_height:expr) => {
        fn $name(config: $cfg, digest: bool) -> (Circuit<E>, Relation, PreparedCircuitProver<$cfg>) {
            let perm = default_koalabear_poseidon2_16();
            let mut builder = CircuitBuilder::<E>::new();
            builder.enable_poseidon2_perm::<KoalaBearD4Width16, _>(
                generate_poseidon2_trace::<E, KoalaBearD4Width16>,
                perm,
            );
            builder.enable_recompose::<Base>(generate_recompose_trace::<Base, E>);
            let rel = relation(&mut builder).unwrap();
            let exports: Vec<StatementExport> = if digest {
                // One hash of the 14 public inputs stands for them: 8 elements, not 50.
                let all: Vec<ExprId> = rel.public.iter().map(|&(x, _)| x).collect();
                let d = builder.add_hash_slice(&CFG, &all, true).unwrap();
                vec![StatementExport::Extension(d[0]), StatementExport::Extension(d[1])]
            } else {
                rel.public
                    .iter()
                    .map(|&(x, base)| if base { StatementExport::Base(x) } else { StatementExport::Extension(x) })
                    .collect()
            };
            let schema = builder.set_statement_exports::<Base>(&exports).unwrap();
            let circuit = builder.build().unwrap();
            let preprocessors: Vec<Box<dyn NpoPreprocessor<Base>>> = vec![
                Box::new(Poseidon2Preprocessor),
                Box::new(RecomposePreprocessor::new(true)),
                Box::new(StatementPreprocessor::new(schema.clone())),
            ];
            let mut air_builders: Vec<Box<dyn NpoAirBuilder<$cfg, 4>>> = poseidon2_air_builders::<_, 4>();
            air_builders.extend(recompose_air_builders(1, true));
            air_builders.push(Box::new(StatementAirBuilder::<4>::new(schema.clone())));
            let mut prover = BatchStarkProver::new(config)
                .with_table_packing(TablePacking::new(4, 4).with_min_trace_height($min_height));
            prover.register_poseidon2_table::<4>(CFG);
            prover.register_recompose_table::<4>(true);
            prover.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
            let prepared = prover
                .prepare_circuit::<E, 4>(&circuit, &preprocessors, &air_builders, ConstraintProfile::Standard)
                .unwrap();
            (circuit, rel, prepared)
        }
    };
}
leaf_fn!(leaf_plain, Config, 32);
// The hiding commitment refuses a table too short to mask what the queries open
// ("HidingBudgetExceeded" at a height of 32), so every table of a hiding leaf is
// at least 1024 rows.
leaf_fn!(leaf_hiding, HidingConfig, 1024);

fn size<SC: p3_batch_stark::StarkGenericConfig>(proof: &BatchStarkProof<SC>) -> usize
where
    BatchStarkProof<SC>: serde::Serialize,
{
    postcard::to_allocvec(proof).unwrap().len()
}

/// The tag of a statement node: H(tag, left statement, right statement).
const NODE_TAG: u64 = 9;
/// SB_NODE_HASH=1: every node of the tree exports one hash of its two children's
/// statements (this needs `hashed-statement.patch` applied to the library).
fn node_hash() -> bool {
    std::env::var("SB_NODE_HASH").as_deref() == Ok("1")
}
/// `key`: limbs hashed after the two statements. The root takes the aggregator's
/// key there, so a batch lifted from the mempool cannot be republished to another.
fn node(perm: &Perm, l: &[Base], r: &[Base], key: &[E]) -> Vec<Base> {
    let limbs: Vec<E> =
        l.chunks(4).chain(r.chunks(4)).map(|c| E::from_basis_coefficients_slice(c).unwrap()).collect();
    flat(&h(perm, &tagged(NODE_TAG, &[&limbs, key])))
}
/// This run's aggregator key: any two limbs.
fn agg_key(perm: &Perm, who: u64) -> Digest {
    h(perm, &[e(4242), e(who)])
}
/// The root statement of a list of leaf statements under SB_NODE_HASH.
fn tree(perm: &Perm, leaves: &[Vec<Base>], key: &Digest) -> Vec<Base> {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let k: &[E] = if level.len() == 2 { key } else { &[] };
        level = level.chunks(2).map(|p| node(perm, &p[0], &p[1], k)).collect();
    }
    level.remove(0)
}

fn sz<T: serde::Serialize>(t: &T) -> usize {
    postcard::to_allocvec(t).unwrap().len()
}

macro_rules! level {
    ($in:ty, $proofs:ident, $statements:ident, $verifier:ident, $level:ident, $limits:ident, $d:expr) => {{
        let t = Instant::now();
        let config = koala_bear_d4_poseidon2_binary($d, &$limits.verifier)?;
        let backend = FriRecursionBackend::<16, 8, _>::new(Poseidon2Config::KOALA_BEAR_D4_W16)
            .for_extension_degree::<4>();
        let (src_l, src_r) = (
            TrustedPreparedSource::BatchStark { verifier: $verifier.clone(), proof: &$proofs[0], statement: &$statements[0] },
            TrustedPreparedSource::BatchStark { verifier: $verifier.clone(), proof: &$proofs[1], statement: &$statements[1] },
        );
        let perm = default_koalabear_poseidon2_16();
        let key: Vec<E> = if node_hash() && $proofs.len() == 2 { agg_key(&perm, 1).to_vec() } else { Vec::new() };
        let owner = if node_hash() {
            TrustedPreparedAggregation::<$in, Config, BatchOnly, BatchOnly, _, 4>::new_hashed(
                src_l, src_r, config, backend, ProveNextLayerParams::default(), CFG, e(NODE_TAG), key.len(),
            )
        } else {
            TrustedPreparedAggregation::<$in, Config, BatchOnly, BatchOnly, _, 4>::new(
                src_l, src_r, config, backend, ProveNextLayerParams::default(),
            )
        }
        .map_err(|e| format!("prepare level {}: {e:?}", $level))?;
        let prepared_in = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let mut next = Vec::new();
        let mut next_statements = Vec::new();
        for pair in 0..$proofs.len() / 2 {
            let (l, r) = (2 * pair, 2 * pair + 1);
            let out = owner
                .prove_with_extra(
                    TrustedPreparedInput::BatchStark { proof: &$proofs[l], statement: &$statements[l] },
                    TrustedPreparedInput::BatchStark { proof: &$proofs[r], statement: &$statements[r] },
                    &key,
                )
                .map_err(|e| format!("prove level {}: {e:?}", $level))?;
            let st = if node_hash() {
                node(&perm, &$statements[l], &$statements[r], &key)
            } else {
                let mut st = $statements[l].clone();
                st.extend_from_slice(&$statements[r]);
                st
            };
            next.push(out.0);
            next_statements.push(st);
        }
        let next_verifier = owner.verifier();
        drop(owner);
        println!(
            "level {}: {} proofs of {} bytes; prepared in {prepared_in:.1} s, proved in {:.1} s",
            $level,
            next.len(),
            size(&next[0]),
            t.elapsed().as_secs_f64()
        );
        (next, next_statements, next_verifier)
    }};
}

macro_rules! run {
    ($label:expr, $in:ty, $leaf_fn:ident, $leaf_config:expr, $n:ident, $digest:ident, $limits:ident, $d:expr, $dr:expr) => {{
        let n = $n;
        let digest = $digest;
        let limits = $limits;
        let perm = default_koalabear_poseidon2_16();
    let (circuit, rel, prepared) = $leaf_fn($leaf_config, digest);
    let verifier = prepared.verifier();
    let mut proofs = Vec::new();
    let mut statements: Vec<Vec<Base>> = Vec::new();
    for i in 0..n {
        let w = witness(&perm, i as u64 + 1, false);
        let mut runner = circuit.runner();
        assign(&mut runner, &rel, &w);
        let t = Instant::now();
        let proof = prepared.prove(&runner.run()?)?;
        let st = statement(&rel, &w, &perm, digest);
        verifier.verify(&proof, &st)?;
        if i == 0 {
            println!(
                "leaf ({}): {} bytes, proved in {:.2} s, statement of {} elements",
                $label,
                size(&proof),
                t.elapsed().as_secs_f64(),
                st.len()
            );
        }
        proofs.push(proof);
        statements.push(st);
    }

        let mut level = 1;
        let leaves = statements.clone();
        // The last level may run under its own descriptor: a larger blow-up
        // for the one proof that goes on chain.
        let first = if proofs.len() == 2 { &$dr } else { &$d };
        let (mut proofs, mut statements, mut verifier) = level!($in, proofs, statements, verifier, level, limits, first);
        while proofs.len() > 1 {
            level += 1;
            let dd = if proofs.len() == 2 { &$dr } else { &$d };
            let (p, s, v) = level!(Config, proofs, statements, verifier, level, limits, dd);
            proofs = p;
            statements = s;
            verifier = v;
        }
    let root = &proofs[0];
    // Under SB_NODE_HASH the root's statement is recomputed from the leaves' statements.
    let st = &if node_hash() { tree(&perm, &leaves, &agg_key(&perm, 1)) } else { statements[0].clone() };
    let t = Instant::now();
    verifier.verify(root, st)?;
    println!(
        "root: {} bytes, verified against {} transfers' statements ({} elements) in {:.1} ms",
        size(root),
        n,
        st.len(),
        t.elapsed().as_secs_f64() * 1e3
    );
    {
        // Where the root's bytes sit.
        let p = &root.proof;
        let o = &p.opening_proof;
        println!(
            "root parts: commitments {}, values at the point {}, opening {}, the rest {}",
            sz(&p.commitments),
            sz(&p.opened_values),
            sz(o),
            size(root) - sz(&p.commitments) - sz(&p.opened_values) - sz(o)
        );
        println!(
            "opening parts: rows opened at the queries {} with paths {}, folding siblings {} with paths {}, final polynomial {}",
            o.input_openings.iter().map(|b| sz(&b.opened_values)).sum::<usize>(),
            o.input_openings.iter().map(|b| sz(&b.opening_proof)).sum::<usize>(),
            o.commit_phase_openings.iter().map(|c| sz(&c.sibling_values)).sum::<usize>(),
            o.commit_phase_openings.iter().map(|c| sz(&c.opening_proof)).sum::<usize>(),
            sz(&o.final_poly)
        );
        println!(
            "tables: {} of log heights {:?}, columns opened at a query per commitment: {:?}",
            p.opened_values.instances.len(),
            p.degree_bits,
            o.input_openings.iter().map(|b| b.opened_values[0].iter().map(|r| r.len()).sum::<usize>()).collect::<Vec<_>>()
        );
    }
    if node_hash() {
        let mut swapped = leaves.clone();
        swapped.swap(0, 1);
        let mut changed = leaves.clone();
        changed[1][3] += Base::ONE;
        let mut replaced = leaves.clone();
        replaced[n - 1] = leaves[0].clone();
        let key = agg_key(&perm, 1);
        let no = |list: &[Vec<Base>], k: &Digest| {
            if verifier.verify(root, &tree(&perm, list, k)).is_err() { "refused" } else { "ACCEPTED" }
        };
        println!(
            "two transfers swapped: {}; one element changed: {}; last transfer replaced by the first: {}; another aggregator's key: {}",
            no(&swapped, &key),
            no(&changed, &key),
            no(&replaced, &key),
            no(&leaves, &agg_key(&perm, 2)),
        );
    } else {
    let per = st.len() / n;
    let mut swapped = st.clone();
    for k in 0..per {
        swapped.swap(k, per + k);
    }
    let mut changed = st.clone();
    changed[per + 3] += Base::ONE;
    println!(
        "two transfers swapped: {}; one element changed: {}; last transfer cut off: {}",
        if verifier.verify(root, &swapped).is_err() { "refused" } else { "ACCEPTED" },
        if verifier.verify(root, &changed).is_err() { "refused" } else { "ACCEPTED" },
        if verifier.verify(root, &st[..st.len() - per]).is_err() { "refused" } else { "ACCEPTED" },
    );
    }
    let artifact = verifier.encode_proof_artifact(root, limits).map(|b| b.len());
    println!("root as a portable artifact: {artifact:?} bytes");
    }};
}

fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<u32> = std::env::args().skip(1).map(|s| s.parse().unwrap()).collect();
    let (n, log_blowup, queries, pow) = (a[0] as usize, a[1], a[2], a[3]);
    let digest = a.get(4) == Some(&1);
    let hiding = a.get(5) == Some(&1);
    assert!(n.is_power_of_two() && n >= 2);
    let limits = ArtifactLimits::default();
    let d = descriptor(SuiteIdV1::KoalaBearD4Poseidon2BinaryFri, log_blowup, queries, pow, 0);
    let dr = match (a.get(6), a.get(7), a.get(8)) {
        // Optional after them: the root's largest folding arity (log), the
        // length of its final polynomial (log) and its Merkle cap height.
        (Some(&b), Some(&q), Some(&p)) => FriConfigV1::new(
            SuiteIdV1::KoalaBearD4Poseidon2BinaryFri,
            b,
            a.get(10).copied().unwrap_or(0),
            a.get(9).copied().unwrap_or(2),
            q,
            0,
            p,
            a.get(11).copied().unwrap_or(0),
            a.get(11).copied().unwrap_or(0),
            0,
            0,
        ),
        _ => descriptor(SuiteIdV1::KoalaBearD4Poseidon2BinaryFri, log_blowup, queries, pow, 0),
    };
    if hiding {
        // Zero knowledge in the leaves only (§4.0f): four random codewords.
        let mut seed = [0u8; 32];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut seed)?;
        let dh = descriptor(SuiteIdV1::KoalaBearD4Poseidon2RandomCodewordFri, log_blowup, queries, pow, 4);
        run!(
            "hiding",
            HidingConfig,
            leaf_hiding,
            koala_bear_d4_poseidon2_random_codeword(&dh, &limits.verifier, StdRng::from_seed(seed))?,
            n, digest, limits, d, dr
        );
    } else {
        run!("plain", Config, leaf_plain, koala_bear_d4_poseidon2_binary(&d, &limits.verifier)?, n, digest, limits, d, dr);
    }
    Ok(())
}
