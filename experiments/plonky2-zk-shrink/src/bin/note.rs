// transfer.rs's relation with what docs/POST-QUANTUM.md §4.1b adds: a key that
// sees without spending, randomness in the commitment, each output's value
// under a pad as a public input. A module of kpool.rs; an experiment.
//
// Notes, with H = Poseidon over Goldilocks, four field elements out:
//   auth = H(5, s), nk = H(6, s)     s spends; (auth, nk) and the KEM key see
//   pk   = H(1, auth, nk)
//   rcm  = H(7, seed)                seed comes from the KEM's shared secret
//   pad  = H(8, seed, rho)
//   cm   = H(2, value, pk, rho, rcm)
//   nf   = H(3, nk, rho)
//   rho'_j = H(4, nf_1, nf_2, j)
//   cv_j = value_j + pad_j[0]
// Public: the anchor, two nullifiers, two output commitments, the fee, a body
// hash, two cv: 27 field elements.
#![allow(dead_code)]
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
    rcm: HashOutTarget,
    siblings: Vec<HashOutTarget>,
    bits: Vec<BoolTarget>,
}
pub struct OutTargets {
    value: Target,
    pk: HashOutTarget,
    seed: HashOutTarget,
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
        let rcm = b.add_virtual_hash();
        let auth = hash_t(b, 5, &[&sk.elements]);
        let nk = hash_t(b, 6, &[&sk.elements]);
        let pk = hash_t(b, 1, &[&auth.elements, &nk.elements]);
        let cm = hash_t(b, 2, &[&[value], &pk.elements, &rho.elements, &rcm.elements]);
        let nf = hash_t(b, 3, &[&nk.elements, &rho.elements]);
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
        ins.push(InTargets { sk, value, rho, rcm, siblings, bits });
    }
    let mut outs = Vec::new();
    let mut cms = Vec::new();
    let mut cvs = Vec::new();
    let mut sum_out = fee;
    for j in 0..2u64 {
        let value = b.add_virtual_target();
        let pk = b.add_virtual_hash();
        b.range_check(value, VALUE_BITS);
        let jt = b.constant(f(j));
        let rho = hash_t(b, 4, &[&nfs[0].elements, &nfs[1].elements, &[jt]]);
        let seed = b.add_virtual_hash();
        let rcm = hash_t(b, 7, &[&seed.elements]);
        let pad = hash_t(b, 8, &[&seed.elements, &rho.elements]);
        let cm = hash_t(b, 2, &[&[value], &pk.elements, &rho.elements, &rcm.elements]);
        cvs.push(b.add(value, pad.elements[0]));
        sum_out = b.add(sum_out, value);
        cms.push(cm);
        outs.push(OutTargets { value, pk, seed });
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
    b.register_public_inputs(&cvs);
    Targets { ins, outs, anchor, fee, body }
}

pub fn two(l: &HashOut<F>, r: &HashOut<F>) -> HashOut<F> {
    let mut v = l.elements.to_vec();
    v.extend_from_slice(&r.elements);
    h(&v)
}

// A spend of real notes: each input with its path under the anchor.
pub struct Spend {
    pub sk: HashOut<F>,
    pub value: u64,
    pub rho: HashOut<F>,
    pub rcm: HashOut<F>,
    pub siblings: Vec<HashOut<F>>,
    pub index: u64,
}
/// What sees without spending: (auth, nk).
pub fn view_keys(sk: &HashOut<F>) -> (HashOut<F>, HashOut<F>) {
    (h(&cat(5, &[&sk.elements])), h(&cat(6, &[&sk.elements])))
}
pub fn nullifier_nk(nk: &HashOut<F>, rho: &HashOut<F>) -> HashOut<F> {
    h(&cat(3, &[&nk.elements, &rho.elements]))
}
pub fn nullifier(sk: &HashOut<F>, rho: &HashOut<F>) -> HashOut<F> {
    nullifier_nk(&view_keys(sk).1, rho)
}
pub fn public_key(sk: &HashOut<F>) -> HashOut<F> {
    let (auth, nk) = view_keys(sk);
    h(&cat(1, &[&auth.elements, &nk.elements]))
}
pub fn rcm_of(seed: &HashOut<F>) -> HashOut<F> {
    h(&cat(7, &[&seed.elements]))
}
pub fn pad_of(seed: &HashOut<F>, rho: &HashOut<F>) -> F {
    h(&cat(8, &[&seed.elements, &rho.elements])).elements[0]
}
pub fn note_commitment(value: u64, pk: &HashOut<F>, rho: &HashOut<F>, rcm: &HashOut<F>) -> HashOut<F> {
    h(&cat(2, &[&[f(value)], &pk.elements, &rho.elements, &rcm.elements]))
}
pub fn output_rho(nf1: &HashOut<F>, nf2: &HashOut<F>, j: u64) -> HashOut<F> {
    h(&cat(4, &[&nf1.elements, &nf2.elements, &[f(j)]]))
}
pub fn witness_for(
    t: &Targets,
    anchor: HashOut<F>,
    ins: &[Spend; 2],
    outs: &[(u64, HashOut<F>, HashOut<F>); 2], // value, pk, seed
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
        pw.set_hash_target(t.ins[i].rcm, n.rcm)?;
        for d in 0..DEPTH {
            pw.set_hash_target(t.ins[i].siblings[d], n.siblings[d])?;
            pw.set_bool_target(t.ins[i].bits[d], (n.index >> d) & 1 == 1)?;
        }
    }
    for j in 0..2 {
        pw.set_target(t.outs[j].value, f(outs[j].0))?;
        pw.set_hash_target(t.outs[j].pk, outs[j].1)?;
        pw.set_hash_target(t.outs[j].seed, outs[j].2)?;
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
