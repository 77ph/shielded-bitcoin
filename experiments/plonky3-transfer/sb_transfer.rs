// The hash-only 2-in-2-out transfer relation of experiments/plonky2-zk-shrink,
// rebuilt in the circuit builder of Plonky3-recursion (KoalaBear, Poseidon2
// width 16, challenge field of degree 4). Backs docs/POST-QUANTUM.md §4.0h.
// An experiment: the relation is this file's, not the product's.
//
// Placed as circuit-prover/examples/sb_transfer.rs of Plonky3-recursion at
// 3a69ba6 (see README.md beside this file).
//
// A circuit value is one element of the degree-4 extension ("limb"); a digest
// is two limbs, 8 KoalaBear elements. H is the builder's sponge over limbs.
//   pk  = H(1, sk)                     the owner's key is a hash preimage
//   cm  = H((2, v_lo, v_hi), pk, rho)  the note commitment, a leaf of the note tree;
//                                      the tag and the value share one limb
//   nf  = H(3, sk, rho)                the nullifier
//   rho'_j = H(4, nf_1, nf_2, j)       an output's rho, unique by the nullifiers
// A value is two limbs of 28 bits each (KoalaBear has 31 bits), so 56 bits.
// Public: the anchor, two nullifiers, two output commitments, the fee, a body hash.
use std::error::Error;
use std::time::Instant;

use p3_batch_stark::ProverData;
use p3_circuit::ops::{
    NpoPrivateData, NpoTypeId, Poseidon2Config, Poseidon2PermPrivateData, generate_poseidon2_trace,
    generate_recompose_trace,
};
use p3_circuit::{CircuitBuilder, ExprId, NonPrimitiveOpId};
use p3_circuit_prover::batch_stark_prover::{
    BatchStarkProof, poseidon2_air_builders, recompose_air_builders,
};
use p3_circuit_prover::common::{NpoPreprocessor, get_airs_and_degrees_with_prep};
use p3_circuit_prover::config::KoalaBearConfig;
use p3_circuit_prover::{
    BatchStarkProver, CircuitProverData, ConstraintProfile, Poseidon2Preprocessor,
    RecomposePreprocessor, TablePacking, config,
};
use p3_field::extension::BinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear, default_koalabear_poseidon2_16};
use p3_poseidon2_circuit_air::KoalaBearD4Width16;
use p3_symmetric::Permutation;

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
    let _body = [b.public_input(), b.public_input()];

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
    Ok(Relation { ins, outs, carry: [c0, c1] })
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

fn main() -> Result<(), Box<dyn Error>> {
    let tamper = std::env::args().any(|a| a == "tamper");
    let perm = default_koalabear_poseidon2_16();

    let t = Instant::now();
    let mut builder = CircuitBuilder::<E>::new();
    builder.enable_poseidon2_perm::<KoalaBearD4Width16, _>(
        generate_poseidon2_trace::<E, KoalaBearD4Width16>,
        perm.clone(),
    );
    builder.enable_recompose::<Base>(generate_recompose_trace::<Base, E>);
    let rel = relation(&mut builder)?;
    let _ = (&rel.ins[0].sk, &rel.ins[0].rho, &rel.ins[0].dirs, &rel.outs[0].pk, &rel.carry);
    let circuit = builder.build()?;
    println!("circuit built in {:.2} s", t.elapsed().as_secs_f64());

    let table_packing = TablePacking::new(4, 4);
    let stark_config = config::koala_bear();
    let npo_prep: Vec<Box<dyn NpoPreprocessor<Base>>> =
        vec![Box::new(Poseidon2Preprocessor), Box::new(RecomposePreprocessor::default())];
    let mut air_builders = poseidon2_air_builders::<_, 4>();
    air_builders.extend(recompose_air_builders(1, false));
    let (airs_degrees, primitive_columns, non_primitive_columns) =
        get_airs_and_degrees_with_prep::<KoalaBearConfig, _, 4>(
            &circuit,
            &table_packing,
            &npo_prep,
            &air_builders,
            ConstraintProfile::Standard,
        )?;
    let (airs, degrees): (Vec<_>, Vec<usize>) = airs_degrees.into_iter().unzip();
    println!("tables: {} with log heights {:?}", degrees.len(), degrees);

    let w = witness(&perm, 7, tamper);
    let mut runner = circuit.runner();
    runner.set_public_inputs(&w.public)?;
    runner.set_private_inputs(&w.private)?;
    for (i, input) in rel.ins.iter().enumerate() {
        for (op, s) in input.path_ops.iter().zip(&w.siblings[i]) {
            runner.set_private_data(
                *op,
                NpoPrivateData::new(Poseidon2PermPrivateData { sibling: s.to_vec() }),
            )?;
        }
    }
    let t = Instant::now();
    let traces = match runner.run() {
        Ok(t) => t,
        Err(err) => {
            println!("witness refused: {err}");
            return Ok(());
        }
    };
    let rows = traces
        .non_primitive_trace::<p3_circuit::ops::Poseidon2Trace<Base>>(&NpoTypeId::poseidon2_perm(CFG))
        .expect("poseidon2 trace")
        .total_rows();
    println!("witness run in {:.2} s; {} permutation rows", t.elapsed().as_secs_f64(), rows);

    let t = Instant::now();
    let prover_data = ProverData::from_airs_and_degrees(&stark_config, &airs, &degrees).unwrap();
    let circuit_prover_data = CircuitProverData::new(prover_data, primitive_columns, non_primitive_columns);
    let mut prover = BatchStarkProver::new(stark_config).with_table_packing(table_packing);
    prover.register_poseidon2_table::<4>(CFG);
    prover.register_recompose_table::<4>(false);
    println!("keys in {:.2} s", t.elapsed().as_secs_f64());

    let t = Instant::now();
    let proof = prover.prove_all_tables(&traces, &circuit_prover_data)?;
    let secs = t.elapsed().as_secs_f64();
    let bytes = postcard::to_allocvec(&proof.proof)?.len();
    println!("proved in {secs:.2} s; proof {bytes} bytes");
    let t = Instant::now();
    prover.verify_all_tables::<E>(&proof)?;
    println!("verified in {:.1} ms", t.elapsed().as_secs_f64() * 1e3);

    // The proof's parser and verifier against damaged bytes: `damage <n>` on the
    // command line. A panic is counted, not hidden: Plonky2 1.1.0 panics here (§4.0d).
    let n: usize = std::env::args()
        .skip_while(|a| a != "damage")
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if n > 0 {
        let bytes = postcard::to_allocvec(&proof)?;
        println!("whole proof with its manifest: {} bytes", bytes.len());
        std::panic::set_hook(Box::new(|_| {}));
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let (mut unparsed, mut refused, mut accepted, mut panicked) = (0, 0, 0, 0);
        let mut accepted_at = Vec::new();
        for i in 0..n {
            let mut b = bytes.clone();
            let at = (next() as usize) % b.len();
            match i % 4 {
                0 => b[at] ^= 1 << (next() % 8),
                1 => b[at] = next() as u8,
                2 => b.truncate(at),
                _ => {
                    let len = 1 + (next() as usize) % 64;
                    for x in b.iter_mut().skip(at).take(len) {
                        *x = 0xff;
                    }
                }
            }
            if b == bytes {
                continue;
            }
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match postcard::from_bytes::<BatchStarkProof<KoalaBearConfig>>(&b) {
                    Err(_) => 0,
                    Ok(p) => match prover.verify_all_tables::<E>(&p) {
                        Err(_) => 1,
                        Ok(()) => 2,
                    },
                }
            }));
            match r {
                Ok(0) => unparsed += 1,
                Ok(1) => refused += 1,
                Ok(_) => {
                    accepted += 1;
                    accepted_at.push((i % 4, at));
                }
                Err(_) => panicked += 1,
            }
        }
        println!(
            "damaged proofs: {n} tried; {unparsed} did not parse, {refused} refused by the verifier, {accepted} accepted, {panicked} panicked"
        );
        if !accepted_at.is_empty() {
            println!("accepted (kind, offset): {:?}", &accepted_at[..accepted_at.len().min(12)]);
        }
    }
    Ok(())
}
