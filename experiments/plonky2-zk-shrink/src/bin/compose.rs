// Two facts the composition argument of docs/POST-QUANTUM.md §4.0f uses, checked:
// the proof of one transfer is randomised (two proofs of one witness differ), and
// so is the proof above it, although its configuration has no zero knowledge (which
// parts differ is printed). An experiment.
//
//   compose <transfers>
#[allow(dead_code)]
#[path = "transfer.rs"]
mod transfer;

use anyhow::Result;
use plonky2::plonk::circuit_data::CircuitConfig;
use transfer::*;

fn main() -> Result<()> {
    let n: usize = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(2);
    let mut b = B::new(CircuitConfig::standard_recursion_zk_config());
    let t = relation(&mut b);
    let leaf = b.build::<C>();
    let a = leaf.prove(witness(&t, 1, false)?)?;
    let a2 = leaf.prove(witness(&t, 1, false)?)?;
    assert_eq!(a.public_inputs, a2.public_inputs);
    let (x, y) = (a.to_bytes(), a2.to_bytes());
    let same = x.iter().zip(&y).filter(|(p, q)| p == q).count();
    println!("one witness, two transfer proofs: {} bytes each, {} bytes equal ({:.1} %), statements equal", x.len(), same, 100.0 * same as f64 / x.len() as f64);
    assert!(x != y);
    let mut proofs = vec![a];
    for i in 1..n {
        proofs.push(leaf.prove(witness(&t, 1 + i as u64, false)?)?);
    }
    let refs: Vec<(&Data, &Proof)> = proofs.iter().map(|p| (&leaf, p)).collect();
    let plain = CircuitConfig::standard_recursion_config();
    let (d1, p1, _) = wrap(&refs, plain.clone(), true)?;
    let (d2, p2, _) = wrap(&refs, plain.clone(), true)?;
    println!(
        "  circuit digest {}, public inputs {}, wires cap {}, Z cap {}, quotient cap {}, openings {}, FRI caps {}, final polynomial {}, nonce {}",
        d1.verifier_only.circuit_digest == d2.verifier_only.circuit_digest,
        p1.public_inputs == p2.public_inputs,
        p1.proof.wires_cap == p2.proof.wires_cap,
        p1.proof.plonk_zs_partial_products_cap == p2.proof.plonk_zs_partial_products_cap,
        p1.proof.quotient_polys_cap == p2.proof.quotient_polys_cap,
        p1.proof.openings == p2.proof.openings,
        p1.proof.opening_proof.commit_phase_merkle_caps == p2.proof.opening_proof.commit_phase_merkle_caps,
        p1.proof.opening_proof.final_poly == p2.proof.opening_proof.final_poly,
        p1.proof.opening_proof.pow_witness == p2.proof.opening_proof.pow_witness
    );
    // Not a function of the transfer proofs alone: the library fills the unused wires of the
    // public-input row with fresh random values in every configuration (circuit_builder.rs,
    // randomize_unused_pi_wires), so the commitments differ from run to run. What the argument
    // needs is weaker and holds by construction: the prover above has no input but the proofs.
    assert!(d1.verifier_only.circuit_digest == d2.verifier_only.circuit_digest && p1.public_inputs == p2.public_inputs);
    println!("the same {n} transfer proofs, two proofs above them: the same circuit and statement, {}", if p1.to_bytes() == p2.to_bytes() { "identical bytes" } else { "different bytes" });
    Ok(())
}
