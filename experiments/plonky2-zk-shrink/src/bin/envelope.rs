// A batch of transfers as bytes: the statements and one proof, written by the
// aggregator and checked by anyone who rebuilds the circuits. The file is what
// a Bitcoin transaction carries (docs/POST-QUANTUM.md §5.1g). An experiment.
//
//   envelope make  <transfers> <rate_bits> <queries> <pow_bits> <file>
//   envelope check <rate_bits> <queries> <pow_bits> <file>
//
// Format: "sbq1", the number of transfers (u16, little endian), 25 field
// elements a transfer (8 bytes each, little endian), then the proof.
// `check` holds no key file: it derives the verifier from the circuits.
#[allow(dead_code)]
#[path = "transfer.rs"]
mod transfer;

use std::time::Instant;

use anyhow::{anyhow, Result};
use plonky2::field::types::{Field, Field64, PrimeField64};
use plonky2::fri::reduction_strategies::FriReductionStrategy;
use plonky2::fri::FriConfig;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_data::CircuitConfig;
use plonky2::plonk::proof::{CompressedProofWithPublicInputs, ProofWithPublicInputsTarget};
use transfer::*;

struct Layer {
    data: Data,
    targets: Vec<ProofWithPublicInputsTarget<D>>,
}

fn layer(inner: &[&Data], config: CircuitConfig, digest: bool) -> Layer {
    let mut b = B::new(config);
    let mut targets = Vec::new();
    let mut all = Vec::new();
    for data in inner {
        let pt = b.add_virtual_proof_with_pis(&data.common);
        let vd = b.constant_verifier_data(&data.verifier_only);
        b.verify_proof::<C>(&pt, &vd, &data.common);
        if digest {
            all.extend_from_slice(&pt.public_inputs);
        } else {
            b.register_public_inputs(&pt.public_inputs);
        }
        targets.push(pt);
    }
    if digest {
        let d = b.hash_n_to_hash_no_pad::<PoseidonHash>(all);
        b.register_public_inputs(&d.elements);
    }
    Layer { data: b.build::<C>(), targets }
}

fn prove(l: &Layer, proofs: &[Proof]) -> Result<Proof> {
    let mut pw = PartialWitness::new();
    for (t, p) in l.targets.iter().zip(proofs) {
        pw.set_proof_with_pis_target(t, p)?;
    }
    l.data.prove(pw)
}

// The transfer circuit and every circuit above it, for a batch of n; no proof is needed to build them.
fn circuits(n: usize, rate_bits: usize, queries: usize, pow: u32) -> (Data, Targets, Vec<Layer>) {
    let plain = CircuitConfig::standard_recursion_config();
    let mut b = B::new(CircuitConfig::standard_recursion_zk_config());
    let t = relation(&mut b);
    let leaf = b.build::<C>();
    let leaves: Vec<&Data> = (0..n).map(|_| &leaf).collect();
    let mut layers = vec![layer(&leaves, plain.clone(), true)];
    loop {
        let next = layer(&[&layers.last().unwrap().data], plain.clone(), false);
        let stop = next.data.common.degree_bits() >= layers.last().unwrap().data.common.degree_bits();
        layers.push(next);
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
        ..plain
    };
    let fin = layer(&[&layers.last().unwrap().data], last, false);
    layers.push(fin);
    (leaf, t, layers)
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "make" => {
            let n: usize = a[2].parse()?;
            let (leaf, t, layers) = circuits(n, a[3].parse()?, a[4].parse()?, a[5].parse()?);
            let t0 = Instant::now();
            let proofs: Vec<Proof> = (0..n).map(|i| leaf.prove(witness(&t, 1 + i as u64, false).unwrap()).unwrap()).collect();
            let mut p = prove(&layers[0], &proofs)?;
            for l in &layers[1..] {
                p = prove(l, &[p])?;
            }
            let fin = &layers.last().unwrap().data;
            let proof = p.compress(&fin.verifier_only.circuit_digest, &fin.common)?.to_bytes();
            let mut out = b"sbq1".to_vec();
            out.extend_from_slice(&(n as u16).to_le_bytes());
            for q in &proofs {
                for x in &q.public_inputs {
                    out.extend_from_slice(&x.to_canonical_u64().to_le_bytes());
                }
            }
            let body = out.len();
            out.extend_from_slice(&proof);
            std::fs::write(&a[6], &out)?;
            println!("envelope: {} bytes ({} of statements for {n} transfers, {} of proof), made in {:.1} s", out.len(), body, proof.len(), t0.elapsed().as_secs_f64());
        }
        "check" => {
            let raw = std::fs::read(&a[5])?;
            if raw.len() < 6 || &raw[0..4] != b"sbq1" {
                return Err(anyhow!("not an envelope"));
            }
            let n = u16::from_le_bytes([raw[4], raw[5]]) as usize;
            let body = 6 + n * 25 * 8;
            if n == 0 || raw.len() < body {
                return Err(anyhow!("truncated"));
            }
            let mut st = Vec::new();
            for c in raw[6..body].chunks(8) {
                let v = u64::from_le_bytes(c.try_into().unwrap());
                if v >= F::ORDER {
                    return Err(anyhow!("a statement element is not canonical"));
                }
                st.push(F::from_canonical_u64(v));
            }
            let t0 = Instant::now();
            let (_, _, layers) = circuits(n, a[2].parse()?, a[3].parse()?, a[4].parse()?);
            let built = t0.elapsed().as_secs_f64();
            let fin = &layers.last().unwrap().data;
            let proof = CompressedProofWithPublicInputs::<F, C, D>::from_bytes(raw[body..].to_vec(), &fin.common)?;
            if proof.public_inputs != h(&st).elements.to_vec() {
                return Err(anyhow!("the proof is for other statements"));
            }
            let t1 = Instant::now();
            fin.verify_compressed(proof)?;
            println!("envelope valid: {n} transfers; circuits rebuilt in {built:.1} s, proof verified in {:.1} ms", t1.elapsed().as_secs_f64() * 1000.0);
            for (i, s) in st.chunks(25).enumerate() {
                let hex = |x: &[F]| x.iter().map(|e| format!("{:016x}", e.to_canonical_u64())).collect::<String>();
                println!("  transfer {i}: nullifiers {} {}, fee {}", &hex(&s[4..8])[..16], &hex(&s[8..12])[..16], s[20].to_canonical_u64());
            }
        }
        _ => return Err(anyhow!("make or check")),
    }
    Ok(())
}
