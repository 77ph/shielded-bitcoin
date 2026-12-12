// A hash-only zero-knowledge proof made small by recursion, and one proof for
// several statements. Backs docs/POST-QUANTUM.md §4.0a. A stand-in relation
// (a chain of Poseidon hashes over Goldilocks), not this project's transfer.
//
//   plonky2-zk-shrink <hashes> <proofs> <rate_bits> <queries> <pow_bits> [zk|plain]
//
// Makes <proofs> zero-knowledge proofs of a chain of <hashes> hashes each,
// verifies all of them inside one circuit, then wraps that proof until the
// circuit stops shrinking, the last wrap under the given FRI parameters.
use std::time::Instant;

use anyhow::Result;
use plonky2::field::goldilocks_field::GoldilocksField;
use plonky2::field::types::Field;
use plonky2::fri::reduction_strategies::FriReductionStrategy;
use plonky2::fri::FriConfig;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::circuit_data::{CircuitConfig, CircuitData};
use plonky2::plonk::config::PoseidonGoldilocksConfig;
use plonky2::plonk::proof::ProofWithPublicInputs;

type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;
type Data = CircuitData<F, C, D>;
type Proof = ProofWithPublicInputs<F, C, D>;

fn sizes(tag: &str, data: &Data, proof: &Proof, secs: f64) -> Result<()> {
    let raw = proof.to_bytes().len();
    let compressed = proof
        .clone()
        .compress(&data.verifier_only.circuit_digest, &data.common)?;
    let cb = compressed.to_bytes().len();
    let t = Instant::now();
    data.verify(proof.clone())?;
    let v = t.elapsed().as_secs_f64() * 1000.0;
    let f = &data.common.config.fri_config;
    println!(
        "{tag}: degree 2^{}, zk {}, rate 1/2^{}, {} queries, {} pow bits; proof {raw} B, compressed {cb} B; prove {secs:.2} s, verify {v:.1} ms",
        data.common.degree_bits(),
        data.common.config.zero_knowledge,
        f.rate_bits,
        f.num_query_rounds,
        f.proof_of_work_bits
    );
    Ok(())
}

fn leaf(hashes: usize, zk: bool, seed: u64) -> Result<(Data, Proof, f64)> {
    let config = if zk {
        CircuitConfig::standard_recursion_zk_config()
    } else {
        CircuitConfig::standard_recursion_config()
    };
    let mut b = CircuitBuilder::<F, D>::new(config);
    let x = b.add_virtual_target();
    let mut h = b.hash_n_to_hash_no_pad::<PoseidonHash>(vec![x]);
    for _ in 1..hashes {
        h = b.hash_n_to_hash_no_pad::<PoseidonHash>(h.elements.to_vec());
    }
    b.register_public_inputs(&h.elements);
    let data = b.build::<C>();
    let mut pw = PartialWitness::new();
    pw.set_target(x, F::from_canonical_u64(seed))?;
    let t = Instant::now();
    let proof = data.prove(pw)?;
    Ok((data, proof, t.elapsed().as_secs_f64()))
}

fn wrap(inner: &[(&Data, &Proof)], config: CircuitConfig) -> Result<(Data, Proof, f64)> {
    let mut b = CircuitBuilder::<F, D>::new(config);
    let mut pw = PartialWitness::new();
    for (data, proof) in inner {
        let pt = b.add_virtual_proof_with_pis(&data.common);
        let vd = b.constant_verifier_data(&data.verifier_only);
        b.verify_proof::<C>(&pt, &vd, &data.common);
        b.register_public_inputs(&pt.public_inputs);
        pw.set_proof_with_pis_target(&pt, proof)?;
    }
    let data = b.build::<C>();
    let t = Instant::now();
    let proof = data.prove(pw)?;
    Ok((data, proof, t.elapsed().as_secs_f64()))
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let hashes: usize = a[1].parse()?;
    let n: usize = a[2].parse()?;
    let rate_bits: usize = a[3].parse()?;
    let queries: usize = a[4].parse()?;
    let pow: u32 = a[5].parse()?;
    let zk = a.get(6).map(|s| s != "plain").unwrap_or(true);

    let mut leaves = Vec::new();
    for i in 0..n {
        let (d, p, s) = leaf(hashes, zk, 1 + i as u64)?;
        if i == 0 {
            sizes("leaf", &d, &p, s)?;
        }
        leaves.push((d, p));
    }
    let base = if zk {
        CircuitConfig::standard_recursion_zk_config()
    } else {
        CircuitConfig::standard_recursion_config()
    };
    let refs: Vec<(&Data, &Proof)> = leaves.iter().map(|(d, p)| (d, p)).collect();
    let (mut data, mut proof, s) = wrap(&refs, base.clone())?;
    sizes(&format!("one proof over {n}"), &data, &proof, s)?;
    // Wrap until the circuit stops shrinking.
    loop {
        let (d2, p2, s) = wrap(&[(&data, &proof)], base.clone())?;
        let stop = d2.common.degree_bits() >= data.common.degree_bits();
        sizes("wrap", &d2, &p2, s)?;
        data = d2;
        proof = p2;
        if stop {
            break;
        }
    }
    let last = CircuitConfig {
        zero_knowledge: zk,
        fri_config: FriConfig {
            rate_bits,
            cap_height: 0,
            proof_of_work_bits: pow,
            reduction_strategy: FriReductionStrategy::MinSize(None),
            num_query_rounds: queries,
        },
        ..base
    };
    let (d3, p3, s) = wrap(&[(&data, &proof)], last)?;
    sizes("final", &d3, &p3, s)?;
    let conj = rate_bits * queries + pow as usize;
    let half = rate_bits * queries / 2 + pow as usize;
    println!(
        "query-phase bits: {conj} if every query counts log2(1/rate) (the conjecture), {half} if it counts half of that (the Johnson radius); public inputs {}",
        p3.public_inputs.len()
    );
    Ok(())
}
