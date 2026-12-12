// A shielded 2-in-2-out transfer relation built from hashes only (no elliptic
// curve anywhere), proved in zero knowledge, several of them verified inside
// one proof, and that proof made small. Backs docs/POST-QUANTUM.md §4.0a.
// An experiment: the relation is this file's, not the product's.
//
//   transfer <transfers> <rate_bits> <queries> <pow_bits> [plain]
//
// With "plain" only the transfers' own proofs are zero knowledge; the proofs
// that verify them are not, since their witness is a proof that already hides.
//
// Notes, with H = Poseidon over Goldilocks, four field elements out:
//   pk  = H(1, sk)                 the owner's key is a hash preimage
//   cm  = H(2, value, pk, rho)     the note commitment, a leaf of the note tree
//   nf  = H(3, sk, rho)            the nullifier
//   rho'_j = H(4, nf_1, nf_2, j)   an output's rho, unique by the nullifiers
// Public: the anchor, two nullifiers, two output commitments, the fee, a body hash.
use std::time::Instant;

use anyhow::Result;
use plonky2::field::goldilocks_field::GoldilocksField;
use plonky2::field::types::Field;
use plonky2::fri::reduction_strategies::FriReductionStrategy;
use plonky2::fri::FriConfig;
use plonky2::hash::hash_types::{HashOut, HashOutTarget};
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::{BoolTarget, Target};
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::circuit_data::{CircuitConfig, CircuitData};
use plonky2::plonk::config::{Hasher, PoseidonGoldilocksConfig};
use plonky2::plonk::proof::ProofWithPublicInputs;

pub type F = GoldilocksField;
pub type C = PoseidonGoldilocksConfig;
pub const D: usize = 2;
pub type Data = CircuitData<F, C, D>;
pub type Proof = ProofWithPublicInputs<F, C, D>;
pub type B = CircuitBuilder<F, D>;
pub const DEPTH: usize = 32;
const VALUE_BITS: usize = 62;

pub fn h(v: &[F]) -> HashOut<F> {
    PoseidonHash::hash_no_pad(v)
}
pub fn f(x: u64) -> F {
    F::from_canonical_u64(x)
}
pub fn cat(tag: u64, parts: &[&[F]]) -> Vec<F> {
    let mut v = vec![f(tag)];
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

pub struct InTargets {
    sk: HashOutTarget,
    value: Target,
    rho: HashOutTarget,
    siblings: Vec<HashOutTarget>,
    bits: Vec<BoolTarget>,
}
pub struct OutTargets {
    value: Target,
    pk: HashOutTarget,
}
pub struct Targets {
    pub ins: Vec<InTargets>,
    pub outs: Vec<OutTargets>,
    anchor: HashOutTarget,
    fee: Target,
    body: HashOutTarget,
}

pub fn hash_t(b: &mut B, tag: u64, parts: &[&[Target]]) -> HashOutTarget {
    let mut v = vec![b.constant(f(tag))];
    for p in parts {
        v.extend_from_slice(p);
    }
    b.hash_n_to_hash_no_pad::<PoseidonHash>(v)
}

pub fn relation(b: &mut B) -> Targets {
    let anchor = b.add_virtual_hash();
    let fee = b.add_virtual_target();
    let body = b.add_virtual_hash();
    b.range_check(fee, VALUE_BITS);
    let mut ins = Vec::new();
    let mut nfs = Vec::new();
    let mut sum_in = b.zero();
    for _ in 0..2 {
        let sk = b.add_virtual_hash();
        let value = b.add_virtual_target();
        let rho = b.add_virtual_hash();
        b.range_check(value, VALUE_BITS);
        let pk = hash_t(b, 1, &[&sk.elements]);
        let cm = hash_t(b, 2, &[&[value], &pk.elements, &rho.elements]);
        let nf = hash_t(b, 3, &[&sk.elements, &rho.elements]);
        let mut node = cm;
        let mut siblings = Vec::new();
        let mut bits = Vec::new();
        for _ in 0..DEPTH {
            let sib = b.add_virtual_hash();
            let bit = b.add_virtual_bool_target_safe();
            let mut l = Vec::new();
            let mut r = Vec::new();
            for k in 0..4 {
                l.push(b.select(bit, sib.elements[k], node.elements[k]));
                r.push(b.select(bit, node.elements[k], sib.elements[k]));
            }
            l.extend(r);
            node = b.hash_n_to_hash_no_pad::<PoseidonHash>(l);
            siblings.push(sib);
            bits.push(bit);
        }
        // A note of value zero needs no place in the tree (a dummy input).
        for k in 0..4 {
            let d = b.sub(node.elements[k], anchor.elements[k]);
            let z = b.mul(d, value);
            b.assert_zero(z);
        }
        sum_in = b.add(sum_in, value);
        nfs.push(nf);
        ins.push(InTargets { sk, value, rho, siblings, bits });
    }
    let mut outs = Vec::new();
    let mut cms = Vec::new();
    let mut sum_out = fee;
    for j in 0..2u64 {
        let value = b.add_virtual_target();
        let pk = b.add_virtual_hash();
        b.range_check(value, VALUE_BITS);
        let jt = b.constant(f(j));
        let rho = hash_t(b, 4, &[&nfs[0].elements, &nfs[1].elements, &[jt]]);
        let cm = hash_t(b, 2, &[&[value], &pk.elements, &rho.elements]);
        sum_out = b.add(sum_out, value);
        cms.push(cm);
        outs.push(OutTargets { value, pk });
    }
    b.connect(sum_in, sum_out);
    b.register_public_inputs(&anchor.elements);
    for nf in &nfs {
        b.register_public_inputs(&nf.elements);
    }
    for cm in &cms {
        b.register_public_inputs(&cm.elements);
    }
    b.register_public_input(fee);
    b.register_public_inputs(&body.elements);
    Targets { ins, outs, anchor, fee, body }
}

// Two notes at leaves 0 and 1 of an otherwise empty tree of depth 32.
pub struct Note {
    sk: HashOut<F>,
    value: u64,
    rho: HashOut<F>,
}
pub fn commitment(n: &Note) -> HashOut<F> {
    let pk = h(&cat(1, &[&n.sk.elements]));
    h(&cat(2, &[&[f(n.value)], &pk.elements, &n.rho.elements]))
}
pub fn two(l: &HashOut<F>, r: &HashOut<F>) -> HashOut<F> {
    let mut v = l.elements.to_vec();
    v.extend_from_slice(&r.elements);
    h(&v)
}

pub fn witness(t: &Targets, seed: u64, tamper: bool) -> Result<PartialWitness<F>> {
    let notes = [
        Note { sk: h(&[f(seed), f(11)]), value: 70_000, rho: h(&[f(seed), f(12)]) },
        Note { sk: h(&[f(seed), f(21)]), value: 30_000, rho: h(&[f(seed), f(22)]) },
    ];
    let cm = [commitment(&notes[0]), commitment(&notes[1])];
    let mut empty = vec![HashOut::<F>::ZERO];
    for d in 0..DEPTH {
        let e = empty[d];
        empty.push(two(&e, &e));
    }
    let mut root = two(&cm[0], &cm[1]);
    for d in 1..DEPTH {
        root = two(&root, &empty[d]);
    }
    let mut pw = PartialWitness::new();
    pw.set_hash_target(t.anchor, root)?;
    pw.set_target(t.fee, f(1_000))?;
    pw.set_hash_target(t.body, h(&[f(seed), f(99)]))?;
    for i in 0..2 {
        let n = &notes[i];
        pw.set_hash_target(t.ins[i].sk, n.sk)?;
        pw.set_target(t.ins[i].value, f(n.value))?;
        pw.set_hash_target(t.ins[i].rho, n.rho)?;
        for d in 0..DEPTH {
            let sib = if d == 0 { cm[1 - i] } else { empty[d] };
            pw.set_hash_target(t.ins[i].siblings[d], sib)?;
            pw.set_bool_target(t.ins[i].bits[d], d == 0 && i == 1)?;
        }
    }
    let out_values = [60_000u64, if tamper { 39_001 } else { 39_000 }];
    for j in 0..2 {
        pw.set_target(t.outs[j].value, f(out_values[j]))?;
        pw.set_hash_target(t.outs[j].pk, h(&[f(seed), f(31 + j as u64)]))?;
    }
    Ok(pw)
}

// A spend of real notes: each input with its path under the anchor.
pub struct Spend {
    pub sk: HashOut<F>,
    pub value: u64,
    pub rho: HashOut<F>,
    pub siblings: Vec<HashOut<F>>,
    pub index: u64,
}
pub fn nullifier(sk: &HashOut<F>, rho: &HashOut<F>) -> HashOut<F> {
    h(&cat(3, &[&sk.elements, &rho.elements]))
}
pub fn public_key(sk: &HashOut<F>) -> HashOut<F> {
    h(&cat(1, &[&sk.elements]))
}
pub fn note_commitment(value: u64, pk: &HashOut<F>, rho: &HashOut<F>) -> HashOut<F> {
    h(&cat(2, &[&[f(value)], &pk.elements, &rho.elements]))
}
pub fn output_rho(nf1: &HashOut<F>, nf2: &HashOut<F>, j: u64) -> HashOut<F> {
    h(&cat(4, &[&nf1.elements, &nf2.elements, &[f(j)]]))
}
pub fn witness_for(
    t: &Targets,
    anchor: HashOut<F>,
    ins: &[Spend; 2],
    outs: &[(u64, HashOut<F>); 2],
    fee: u64,
    body: HashOut<F>,
) -> Result<PartialWitness<F>> {
    let mut pw = PartialWitness::new();
    pw.set_hash_target(t.anchor, anchor)?;
    pw.set_target(t.fee, f(fee))?;
    pw.set_hash_target(t.body, body)?;
    for i in 0..2 {
        let n = &ins[i];
        pw.set_hash_target(t.ins[i].sk, n.sk)?;
        pw.set_target(t.ins[i].value, f(n.value))?;
        pw.set_hash_target(t.ins[i].rho, n.rho)?;
        for d in 0..DEPTH {
            pw.set_hash_target(t.ins[i].siblings[d], n.siblings[d])?;
            pw.set_bool_target(t.ins[i].bits[d], (n.index >> d) & 1 == 1)?;
        }
    }
    for j in 0..2 {
        pw.set_target(t.outs[j].value, f(outs[j].0))?;
        pw.set_hash_target(t.outs[j].pk, outs[j].1)?;
    }
    Ok(pw)
}

pub fn sizes(tag: &str, data: &Data, proof: &Proof, secs: f64) -> Result<usize> {
    let raw = proof.to_bytes().len();
    let cb = proof
        .clone()
        .compress(&data.verifier_only.circuit_digest, &data.common)?
        .to_bytes()
        .len();
    let t = Instant::now();
    data.verify(proof.clone())?;
    let v = t.elapsed().as_secs_f64() * 1000.0;
    let c = &data.common.config.fri_config;
    println!(
        "{tag}: degree 2^{}, {} gates, zk {}, rate 1/2^{}, {} queries, {} pow bits; proof {raw} B, compressed {cb} B, public inputs {}; prove {secs:.2} s, verify {v:.1} ms",
        data.common.degree_bits(),
        data.common.gates.len(),
        data.common.config.zero_knowledge,
        c.rate_bits,
        c.num_query_rounds,
        c.proof_of_work_bits,
        proof.public_inputs.len()
    );
    Ok(cb)
}

pub fn wrap(inner: &[(&Data, &Proof)], config: CircuitConfig, digest: bool) -> Result<(Data, Proof, f64)> {
    let mut b = B::new(config);
    let mut pw = PartialWitness::new();
    let mut all = Vec::new();
    for (data, proof) in inner {
        let pt = b.add_virtual_proof_with_pis(&data.common);
        let vd = b.constant_verifier_data(&data.verifier_only);
        b.verify_proof::<C>(&pt, &vd, &data.common);
        if digest {
            all.extend_from_slice(&pt.public_inputs);
        } else {
            b.register_public_inputs(&pt.public_inputs);
        }
        pw.set_proof_with_pis_target(&pt, proof)?;
    }
    if digest {
        // The statements go on chain in the envelope; the proof carries their digest.
        let d = b.hash_n_to_hash_no_pad::<PoseidonHash>(all);
        b.register_public_inputs(&d.elements);
    }
    let data = b.build::<C>();
    eprintln!("  (proving a circuit of degree 2^{})", data.common.degree_bits());
    let t = Instant::now();
    let proof = data.prove(pw)?;
    Ok((data, proof, t.elapsed().as_secs_f64()))
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let n: usize = a[1].parse()?;
    let rate_bits: usize = a[2].parse()?;
    let queries: usize = a[3].parse()?;
    let pow: u32 = a[4].parse()?;
    let zk = CircuitConfig::standard_recursion_zk_config();
    let outer = if a.get(5).map(|s| s == "plain").unwrap_or(false) {
        CircuitConfig::standard_recursion_config()
    } else {
        zk.clone()
    };

    let mut b = B::new(zk.clone());
    let t = relation(&mut b);
    let leaf_data = b.build::<C>();
    // The relation refuses a transfer that creates value.
    let bad = leaf_data.prove(witness(&t, 1, true)?);
    println!("a transfer that creates one unit: {}", if bad.is_err() { "refused by the prover's witness check" } else { "PROVED (a bug)" });
    assert!(bad.is_err());
    let mut proofs = Vec::new();
    for i in 0..n {
        let s = Instant::now();
        let p = leaf_data.prove(witness(&t, 1 + i as u64, false)?)?;
        if i == 0 {
            sizes("one transfer", &leaf_data, &p, s.elapsed().as_secs_f64())?;
        }
        proofs.push(p);
    }
    let refs: Vec<(&Data, &Proof)> = proofs.iter().map(|p| (&leaf_data, p)).collect();
    let (mut data, mut proof, s) = wrap(&refs, outer.clone(), true)?;
    let statements: Vec<F> = proofs.iter().flat_map(|p| p.public_inputs.clone()).collect();
    assert_eq!(proof.public_inputs, h(&statements).elements.to_vec());
    sizes(&format!("one proof over {n} transfers"), &data, &proof, s)?;
    loop {
        let (d2, p2, s) = wrap(&[(&data, &proof)], outer.clone(), false)?;
        let stop = d2.common.degree_bits() >= data.common.degree_bits();
        sizes("wrap", &d2, &p2, s)?;
        data = d2;
        proof = p2;
        if stop {
            break;
        }
    }
    let last = CircuitConfig {
        fri_config: FriConfig {
            rate_bits,
            cap_height: 0,
            proof_of_work_bits: pow,
            reduction_strategy: FriReductionStrategy::MinSize(None),
            num_query_rounds: queries,
        },
        ..outer
    };
    let (d3, p3, s) = wrap(&[(&data, &proof)], last, false)?;
    let cb = sizes("final", &d3, &p3, s)?;
    println!(
        "per transfer: {} proof bytes, the statements' digest included; query-phase bits {} (conjecture) / {} (Johnson radius)",
        cb / n,
        rate_bits * queries + pow as usize,
        rate_bits * queries / 2 + pow as usize
    );
    Ok(())
}
