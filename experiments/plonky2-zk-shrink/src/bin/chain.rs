// A chain of steps from hashes alone: each step verifies the previous step
// (cyclic recursion), verifies one proof for a batch of shielded transfers,
// appends the batch's output commitments to the note tree, inserts its
// nullifiers into the nullifier set (refusing one already there) and extends a
// log digest. Backs docs/POST-QUANTUM.md §4.0b. An experiment.
//
//   chain <transfers per step> <steps> <rate_bits> <queries> <pow_bits> [cycle_bits]
//
// cycle_bits sizes the recursion: 13 (the default) holds 2 transfers a step,
// 14 holds 8, 15 holds 32.
//
// Not in the step yet: the anchors against a root history.
//
// The nullifier set is a sparse Merkle tree of depth 128 keyed by the first two
// field elements of a nullifier, each decomposed canonically.
#[allow(dead_code)]
#[path = "transfer.rs"]
mod transfer;

use std::time::Instant;

use anyhow::Result;
use hashbrown::HashMap;
use plonky2::field::types::Field;
use plonky2::fri::reduction_strategies::FriReductionStrategy;
use plonky2::fri::FriConfig;
use plonky2::gates::noop::NoopGate;
use plonky2::hash::hash_types::{HashOut, HashOutTarget};
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::{BoolTarget, Target};
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_data::{CircuitConfig, CommonCircuitData};
use plonky2::recursion::cyclic_recursion::check_cyclic_proof_verifier_data;
use plonky2::recursion::dummy_circuit::cyclic_base_proof;
use transfer::*;

fn common_for_cycle(bits: usize) -> CommonCircuitData<F, D> {
    let config = CircuitConfig::standard_recursion_config();
    let b = B::new(config.clone());
    let data = b.build::<C>();
    let mut b = B::new(config.clone());
    let proof = b.add_virtual_proof_with_pis(&data.common);
    let vd = b.add_virtual_verifier_data(data.common.config.fri_config.cap_height);
    b.verify_proof::<C>(&proof, &vd, &data.common);
    let data = b.build::<C>();
    let mut b = B::new(config);
    let proof = b.add_virtual_proof_with_pis(&data.common);
    let vd = b.add_virtual_verifier_data(data.common.config.fri_config.cap_height);
    b.verify_proof::<C>(&proof, &vd, &data.common);
    while b.num_gates() < 1 << bits {
        b.add_gate(NoopGate, vec![]);
    }
    b.build::<C>().common
}

fn select_hash(b: &mut B, c: BoolTarget, x: HashOutTarget, y: HashOutTarget) -> HashOutTarget {
    HashOutTarget { elements: core::array::from_fn(|k| b.select(c, x.elements[k], y.elements[k])) }
}

const NF_DEPTH: usize = 128;

fn empties(depth: usize) -> Vec<HashOut<F>> {
    let mut e = vec![HashOut::<F>::ZERO];
    for d in 0..depth {
        let x = e[d];
        e.push(two(&x, &x));
    }
    e
}

// A Merkle tree, natively: only its non-empty nodes.
struct Tree {
    depth: usize,
    levels: Vec<HashMap<u128, HashOut<F>>>,
    empty: Vec<HashOut<F>>,
}
impl Tree {
    fn new(depth: usize) -> Self {
        Tree { depth, levels: (0..=depth).map(|_| HashMap::new()).collect(), empty: empties(depth) }
    }
    fn node(&self, d: usize, i: u128) -> HashOut<F> {
        *self.levels[d].get(&i).unwrap_or(&self.empty[d])
    }
    fn root(&self) -> HashOut<F> {
        self.node(self.depth, 0)
    }
    // Writes a leaf and returns the path it had before.
    fn set(&mut self, key: u128, leaf: HashOut<F>) -> Vec<HashOut<F>> {
        let path: Vec<HashOut<F>> = (0..self.depth).map(|d| self.node(d, (key >> d) ^ 1)).collect();
        let mut i = key;
        self.levels[0].insert(i, leaf);
        for d in 0..self.depth {
            let (l, r) = (self.node(d, i & !1), self.node(d, i | 1));
            i >>= 1;
            self.levels[d + 1].insert(i, two(&l, &r));
        }
        path
    }
}

// The 64 bits of a field element, least significant first, in its one
// canonical form: the top 32 bits all set leave no room for a low part.
fn canonical_bits(b: &mut B, x: Target) -> Vec<BoolTarget> {
    let bits = b.split_le(x, 64);
    let mut all = bits[32].target;
    for k in 33..64 {
        all = b.mul(all, bits[k].target);
    }
    let low: Vec<Target> = bits[0..32].iter().map(|t| t.target).collect();
    let low = b.add_many(low);
    let z = b.mul(all, low);
    b.assert_zero(z);
    bits
}

// One leaf rewritten: the root with the old leaf and the root with the new one, over the same path.
fn rewrite(b: &mut B, bits: &[BoolTarget], old_leaf: HashOutTarget, new_leaf: HashOutTarget) -> (HashOutTarget, HashOutTarget, Vec<HashOutTarget>) {
    let (mut old, mut new) = (old_leaf, new_leaf);
    let mut sibs = Vec::new();
    for bit in bits {
        let sib = b.add_virtual_hash();
        let mut lo = Vec::new();
        let mut ro = Vec::new();
        let mut ln = Vec::new();
        let mut rn = Vec::new();
        for k in 0..4 {
            lo.push(b.select(*bit, sib.elements[k], old.elements[k]));
            ro.push(b.select(*bit, old.elements[k], sib.elements[k]));
            ln.push(b.select(*bit, sib.elements[k], new.elements[k]));
            rn.push(b.select(*bit, new.elements[k], sib.elements[k]));
        }
        lo.extend(ro);
        ln.extend(rn);
        old = b.hash_n_to_hash_no_pad::<PoseidonHash>(lo);
        new = b.hash_n_to_hash_no_pad::<PoseidonHash>(ln);
        sibs.push(sib);
    }
    (old, new, sibs)
}

fn present() -> HashOut<F> {
    HashOut::<F>::from_vec(vec![F::ONE, F::ZERO, F::ZERO, F::ZERO])
}
fn nf_key(sv: &[F], j: usize) -> u128 {
    use plonky2::field::types::PrimeField64;
    (sv[4 + 4 * j].to_canonical_u64() as u128) | ((sv[5 + 4 * j].to_canonical_u64() as u128) << 64)
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let n: usize = a[1].parse()?;
    let steps: usize = a[2].parse()?;
    let rate_bits: usize = a[3].parse()?;
    let queries: usize = a[4].parse()?;
    let pow: u32 = a[5].parse()?;
    let cycle_bits: usize = a.get(6).map(|s| s.parse().unwrap()).unwrap_or(13);
    let plain = CircuitConfig::standard_recursion_config();

    // The transfers and one proof per batch, as in transfer.rs.
    let mut b = B::new(CircuitConfig::standard_recursion_zk_config());
    let t = relation(&mut b);
    let leaf = b.build::<C>();
    let mut batches = Vec::new();
    for s in 0..steps {
        let t0 = Instant::now();
        let proofs: Vec<Proof> = (0..n)
            .map(|i| leaf.prove(witness(&t, 1 + (s * n + i) as u64, false).unwrap()).unwrap())
            .collect();
        let refs: Vec<(&Data, &Proof)> = proofs.iter().map(|p| (&leaf, p)).collect();
        let (mut d, mut p, _) = wrap(&refs, plain.clone(), true)?;
        loop {
            let (d2, p2, _) = wrap(&[(&d, &p)], plain.clone(), false)?;
            let stop = d2.common.degree_bits() >= d.common.degree_bits();
            d = d2;
            p = p2;
            if stop {
                break;
            }
        }
        let statements: Vec<Vec<F>> = proofs.iter().map(|p| p.public_inputs.clone()).collect();
        println!("batch {s}: {n} transfers proved and aggregated in {:.1} s, the batch's proof of degree 2^{}", t0.elapsed().as_secs_f64(), d.common.degree_bits());
        batches.push((d, p, statements));
    }
    let agg = &batches[0].0;

    // The step.
    let mut common = common_for_cycle(cycle_bits);
    let mut b = B::new(plain.clone());
    let log_out = b.add_virtual_hash();
    let root_out = b.add_virtual_hash();
    b.register_public_inputs(&log_out.elements);
    b.register_public_inputs(&root_out.elements);
    let nfroot_out = b.add_virtual_hash();
    b.register_public_inputs(&nfroot_out.elements);
    let count_out = b.add_virtual_public_input();
    let steps_out = b.add_virtual_public_input();
    let vd_target = b.add_verifier_data_public_inputs();
    common.num_public_inputs = b.num_public_inputs();
    let cond = b.add_virtual_bool_target_safe();
    let prev = b.add_virtual_proof_with_pis(&common);
    let pis = prev.public_inputs.clone();
    let zero_h = HashOutTarget { elements: [b.zero(); 4] };
    let empty_root = b.constant_hash(empties(DEPTH)[DEPTH]);
    let empty_nf_root = b.constant_hash(empties(NF_DEPTH)[NF_DEPTH]);
    let present_t = b.constant_hash(present());
    let p_log = select_hash(&mut b, cond, HashOutTarget::from_vec(pis[0..4].to_vec()), zero_h);
    let p_root = select_hash(&mut b, cond, HashOutTarget::from_vec(pis[4..8].to_vec()), empty_root);
    let p_nfroot = select_hash(&mut b, cond, HashOutTarget::from_vec(pis[8..12].to_vec()), empty_nf_root);
    let p_count = b.mul(cond.target, pis[12]);
    let p_steps = b.mul(cond.target, pis[13]);
    // The batch: its proof, and its statements against the proof's digest.
    let batch_proof = b.add_virtual_proof_with_pis(&agg.common);
    let batch_vd = b.constant_verifier_data(&agg.verifier_only);
    b.verify_proof::<C>(&batch_proof, &batch_vd, &agg.common);
    let st: Vec<Vec<Target>> = (0..n).map(|_| b.add_virtual_targets(25)).collect();
    let digest = b.hash_n_to_hash_no_pad::<PoseidonHash>(st.concat());
    b.connect_hashes(digest, HashOutTarget::from_vec(batch_proof.public_inputs.clone()));
    let mut v = p_log.elements.to_vec();
    v.extend_from_slice(&digest.elements);
    let new_log = b.hash_n_to_hash_no_pad::<PoseidonHash>(v);
    b.connect_hashes(new_log, log_out);
    // Append every output commitment to the note tree.
    let mut root = p_root;
    let mut idx = p_count;
    let mut paths = Vec::new();
    let one = b.one();
    for s in &st {
        for j in 0..2 {
            let cm = HashOutTarget::from_vec(s[12 + 4 * j..16 + 4 * j].to_vec());
            let bits = b.split_le(idx, DEPTH);
            let (old, new, sibs) = rewrite(&mut b, &bits, zero_h, cm);
            b.connect_hashes(old, root);
            root = new;
            idx = b.add(idx, one);
            paths.push(sibs);
        }
    }
    // Insert every nullifier: its place must be empty before.
    let mut nfroot = p_nfroot;
    let mut nf_paths = Vec::new();
    for s in &st {
        for j in 0..2 {
            let mut bits = canonical_bits(&mut b, s[4 + 4 * j]);
            bits.extend(canonical_bits(&mut b, s[5 + 4 * j]));
            let (old, new, sibs) = rewrite(&mut b, &bits, zero_h, present_t);
            b.connect_hashes(old, nfroot);
            nfroot = new;
            nf_paths.push(sibs);
        }
    }
    b.connect_hashes(nfroot, nfroot_out);
    b.connect_hashes(root, root_out);
    b.connect(idx, count_out);
    let s1 = b.add(p_steps, one);
    b.connect(s1, steps_out);
    b.conditionally_verify_cyclic_proof_or_dummy::<C>(cond, &prev, &common)?;
    println!("step circuit: {} gates before padding (the cycle is sized for 2^{cycle_bits})", b.num_gates());
    let step = b.build::<C>();
    println!("step circuit built: degree 2^{}", step.common.degree_bits());

    let mut tree = Tree::new(DEPTH);
    let mut nfs = Tree::new(NF_DEPTH);
    let mut count: u64 = 0;
    let mut log = HashOut::<F>::ZERO;
    let mut last: Option<Proof> = None;
    for (s, (_, bp, statements)) in batches.iter().enumerate() {
        let mut pw = PartialWitness::new();
        pw.set_bool_target(cond, s > 0)?;
        match &last {
            Some(p) => pw.set_proof_with_pis_target::<C, D>(&prev, p)?,
            None => pw.set_proof_with_pis_target::<C, D>(&prev, &cyclic_base_proof(&common, &step.verifier_only, HashMap::new()))?,
        }
        pw.set_verifier_data_target(&vd_target, &step.verifier_only)?;
        pw.set_proof_with_pis_target(&batch_proof, bp)?;
        let flat: Vec<F> = statements.concat();
        let digest = h(&flat);
        let mut v = log.elements.to_vec();
        v.extend_from_slice(&digest.elements);
        log = h(&v);
        let mut k = 0;
        for (i, sv) in statements.iter().enumerate() {
            pw.set_target_arr(&st[i], sv)?;
            for j in 0..2 {
                let cm = HashOut::<F>::from_vec(sv[12 + 4 * j..16 + 4 * j].to_vec());
                let path = tree.set(count as u128, cm);
                count += 1;
                for d in 0..DEPTH {
                    pw.set_hash_target(paths[k][d], path[d])?;
                }
                k += 1;
            }
        }
        let mut k = 0;
        for sv in statements.iter() {
            for j in 0..2 {
                let key = nf_key(sv, j);
                assert!(nfs.node(0, key) == HashOut::<F>::ZERO);
                let path = nfs.set(key, present());
                for d in 0..NF_DEPTH {
                    pw.set_hash_target(nf_paths[k][d], path[d])?;
                }
                k += 1;
            }
        }
        pw.set_hash_target(nfroot_out, nfs.root())?;
        pw.set_hash_target(log_out, log)?;
        pw.set_hash_target(root_out, tree.root())?;
        pw.set_target(count_out, F::from_canonical_u64(count))?;
        pw.set_target(steps_out, F::from_canonical_u64(s as u64 + 1))?;
        let t0 = Instant::now();
        let proof = step.prove(pw)?;
        let secs = t0.elapsed().as_secs_f64();
        check_cyclic_proof_verifier_data(&proof, &step.verifier_only, &step.common)?;
        assert_eq!(proof.public_inputs[4..8], tree.root().elements);
        sizes(&format!("step {}: {} notes in the tree, {} nullifiers in the set", s + 1, count, count), &step, &proof, secs)?;
        last = Some(proof);
    }
    // A batch whose nullifiers are already in the set has no step: the old path does not open to an empty leaf.
    {
        let (_, bp, statements) = &batches[0];
        let mut pw = PartialWitness::new();
        pw.set_bool_target(cond, true)?;
        pw.set_proof_with_pis_target::<C, D>(&prev, last.as_ref().unwrap())?;
        pw.set_verifier_data_target(&vd_target, &step.verifier_only)?;
        pw.set_proof_with_pis_target(&batch_proof, bp)?;
        let mut k = 0;
        for (i, sv) in statements.iter().enumerate() {
            pw.set_target_arr(&st[i], sv)?;
            for j in 0..2 {
                let cm = HashOut::<F>::from_vec(sv[12 + 4 * j..16 + 4 * j].to_vec());
                let path = tree.set(count as u128, cm);
                count += 1;
                for d in 0..DEPTH {
                    pw.set_hash_target(paths[k][d], path[d])?;
                }
                k += 1;
            }
        }
        let mut k = 0;
        for sv in statements.iter() {
            for j in 0..2 {
                let path = nfs.set(nf_key(sv, j), present());
                for d in 0..NF_DEPTH {
                    pw.set_hash_target(nf_paths[k][d], path[d])?;
                }
                k += 1;
            }
        }
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step.prove(pw).is_err())).unwrap_or(true);
        println!("a step that spends the first batch's notes again: {}", if refused { "refused" } else { "PROVED (a bug)" });
        assert!(refused);
    }
    // What a client downloads: the last step, re-proved small.
    let fin = CircuitConfig {
        fri_config: FriConfig {
            rate_bits,
            cap_height: 0,
            proof_of_work_bits: pow,
            reduction_strategy: FriReductionStrategy::MinSize(None),
            num_query_rounds: queries,
        },
        ..plain.clone()
    };
    let lastp = last.unwrap();
    let (d1, p1, s1t) = wrap(&[(&step, &lastp)], plain, false)?;
    sizes("the last step, wrapped", &d1, &p1, s1t)?;
    let (d2, p2, s2t) = wrap(&[(&d1, &p1)], fin, false)?;
    sizes("the client's proof", &d2, &p2, s2t)?;
    println!(
        "query-phase bits {} (conjecture) / {} (Johnson radius)",
        rate_bits * queries + pow as usize,
        rate_bits * queries / 2 + pow as usize
    );
    Ok(())
}
