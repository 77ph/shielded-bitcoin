// A shielded pool with a light client, from hashes alone: a chain of steps,
// each verifying the previous step (cyclic recursion) and applying to the state
//   - mints: notes with a public value, owner and rho, appended to the note tree;
//   - one proof for a batch of shielded transfers, when the step has a batch:
//     every anchor must be a past note root (a tree of the roots after each
//     step), every output commitment is appended, every nullifier is inserted
//     into the nullifier set and must not be there already;
//   - the new note root, appended to the history of roots.
// The transfers spend notes that earlier steps of this same chain created.
// Backs docs/POST-QUANTUM.md §4.0b and §4.0c. An experiment.
//
//   chain <transfers per step> <steps> <rate_bits> <queries> <pow_bits> [cycle_bits]
//
// cycle_bits sizes the recursion: 13 (the default) for 2 transfers a step, 14 for 8.
// Step 1 only mints; each later step's transfers spend the previous step's notes.
//
// Not in the step: that a mint is backed by a payment on Bitcoin (the
// enumerator's word, as in the paper), burns, block heights.
//
// The nullifier set is a sparse Merkle tree of depth 128 keyed by the first two
// field elements of a nullifier, each decomposed canonically.
#[allow(dead_code)]
#[path = "transfer.rs"]
pub mod transfer;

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
use plonky2::recursion::dummy_circuit::{cyclic_base_proof, dummy_circuit, dummy_proof};
use transfer::*;

pub fn common_for_cycle(bits: usize) -> CommonCircuitData<F, D> {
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

pub fn select_hash(b: &mut B, c: BoolTarget, x: HashOutTarget, y: HashOutTarget) -> HashOutTarget {
    HashOutTarget { elements: core::array::from_fn(|k| b.select(c, x.elements[k], y.elements[k])) }
}

pub const NF_DEPTH: usize = 128;

pub fn empties(depth: usize) -> Vec<HashOut<F>> {
    let mut e = vec![HashOut::<F>::ZERO];
    for d in 0..depth {
        let x = e[d];
        e.push(two(&x, &x));
    }
    e
}

// A Merkle tree, natively: only its non-empty nodes.
pub struct Tree {
    pub depth: usize,
    pub levels: Vec<HashMap<u128, HashOut<F>>>,
    pub empty: Vec<HashOut<F>>,
}
impl Tree {
    pub fn new(depth: usize) -> Self {
        Tree { depth, levels: (0..=depth).map(|_| HashMap::new()).collect(), empty: empties(depth) }
    }
    pub fn node(&self, d: usize, i: u128) -> HashOut<F> {
        *self.levels[d].get(&i).unwrap_or(&self.empty[d])
    }
    pub fn root(&self) -> HashOut<F> {
        self.node(self.depth, 0)
    }
    pub fn path(&self, key: u128) -> Vec<HashOut<F>> {
        (0..self.depth).map(|d| self.node(d, (key >> d) ^ 1)).collect()
    }
    // Writes a leaf and returns the path it had before.
    pub fn set(&mut self, key: u128, leaf: HashOut<F>) -> Vec<HashOut<F>> {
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
pub fn canonical_bits(b: &mut B, x: Target) -> Vec<BoolTarget> {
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
pub fn rewrite(b: &mut B, bits: &[BoolTarget], old_leaf: HashOutTarget, new_leaf: HashOutTarget) -> (HashOutTarget, HashOutTarget, Vec<HashOutTarget>) {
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

pub fn present() -> HashOut<F> {
    HashOut::<F>::from_vec(vec![F::ONE, F::ZERO, F::ZERO, F::ZERO])
}
pub fn nf_key(sv: &[F], j: usize) -> u128 {
    use plonky2::field::types::PrimeField64;
    (sv[4 + 4 * j].to_canonical_u64() as u128) | ((sv[5 + 4 * j].to_canonical_u64() as u128) << 64)
}

// With `on`, the old root must be `root` and the result is the new root; without, `root` passes through.
pub fn apply(b: &mut B, on: BoolTarget, root: HashOutTarget, bits: &[BoolTarget], old_leaf: HashOutTarget, new_leaf: HashOutTarget) -> (HashOutTarget, Vec<HashOutTarget>) {
    let (old, new, sibs) = rewrite(b, bits, old_leaf, new_leaf);
    for k in 0..4 {
        let d = b.sub(old.elements[k], root.elements[k]);
        let z = b.mul(d, on.target);
        b.assert_zero(z);
    }
    (select_hash(b, on, new, root), sibs)
}

pub struct Owned {
    sk: HashOut<F>,
    value: u64,
    rho: HashOut<F>,
    index: u64,
}

pub fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let n: usize = a[1].parse()?;
    let steps: usize = a[2].parse()?;
    let rate_bits: usize = a[3].parse()?;
    let queries: usize = a[4].parse()?;
    let pow: u32 = a[5].parse()?;
    let cycle_bits: usize = a.get(6).map(|s| s.parse().unwrap()).unwrap_or(13);
    let plain = CircuitConfig::standard_recursion_config();
    let m = 2 * n; // mints a step

    // The transfer circuit, and the circuits of one proof for a batch (built once, by a first pass over dummies of the right shape).
    let mut b = B::new(CircuitConfig::standard_recursion_zk_config());
    let t = relation(&mut b);
    let leaf = b.build::<C>();
    let aggregate = |proofs: &[Proof]| -> Result<(Data, Proof)> {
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
        Ok((d, p))
    };
    // The batch circuit's shape is needed before the step circuit: take it from a batch of the toy transfers.
    let t0 = Instant::now();
    let shape: Vec<Proof> = (0..n).map(|i| leaf.prove(witness(&t, 1 + i as u64, false).unwrap()).unwrap()).collect();
    let (agg, _) = aggregate(&shape)?;
    println!("the batch circuits built from a first batch in {:.1} s", t0.elapsed().as_secs_f64());

    // The step.
    let mut common = common_for_cycle(cycle_bits);
    let mut b = B::new(plain.clone());
    let log_out = b.add_virtual_hash();
    let root_out = b.add_virtual_hash();
    let nfroot_out = b.add_virtual_hash();
    let hist_out = b.add_virtual_hash();
    for x in [&log_out, &root_out, &nfroot_out, &hist_out] {
        b.register_public_inputs(&x.elements);
    }
    let count_out = b.add_virtual_public_input();
    let steps_out = b.add_virtual_public_input();
    let vd_target = b.add_verifier_data_public_inputs();
    common.num_public_inputs = b.num_public_inputs();
    let cond = b.add_virtual_bool_target_safe();
    let prev = b.add_virtual_proof_with_pis(&common);
    let pis = prev.public_inputs.clone();
    let zero_h = HashOutTarget { elements: [b.zero(); 4] };
    let e32 = b.constant_hash(empties(DEPTH)[DEPTH]);
    let e128 = b.constant_hash(empties(NF_DEPTH)[NF_DEPTH]);
    let present_t = b.constant_hash(present());
    let p_log = select_hash(&mut b, cond, HashOutTarget::from_vec(pis[0..4].to_vec()), zero_h);
    let p_root = select_hash(&mut b, cond, HashOutTarget::from_vec(pis[4..8].to_vec()), e32);
    let p_nfroot = select_hash(&mut b, cond, HashOutTarget::from_vec(pis[8..12].to_vec()), e128);
    let p_hist = select_hash(&mut b, cond, HashOutTarget::from_vec(pis[12..16].to_vec()), e32);
    let p_count = b.mul(cond.target, pis[16]);
    let p_steps = b.mul(cond.target, pis[17]);
    let yes = b._true();
    let one = b.one();

    // Mints: value, owner and rho are public (they go into the log); the commitment is computed here.
    let mint_t: Vec<Vec<Target>> = (0..m).map(|_| b.add_virtual_targets(9)).collect();
    let mut root = p_root;
    let mut idx = p_count;
    let mut mint_paths = Vec::new();
    for mt in &mint_t {
        b.range_check(mt[0], 62);
        let mut v = vec![b.constant(f(2))];
        v.extend_from_slice(mt);
        let cm = b.hash_n_to_hash_no_pad::<PoseidonHash>(v);
        let bits = b.split_le(idx, DEPTH);
        let (r, sibs) = apply(&mut b, yes, root, &bits, zero_h, cm);
        root = r;
        idx = b.add(idx, one);
        mint_paths.push(sibs);
    }
    // The batch, if the step has one.
    let has_batch = b.add_virtual_bool_target_safe();
    let batch_proof = b.add_virtual_proof_with_pis(&agg.common);
    let batch_vd = b.constant_verifier_data(&agg.verifier_only);
    b.conditionally_verify_proof_or_dummy::<C>(has_batch, &batch_proof, &batch_vd, &agg.common)?;
    let st: Vec<Vec<Target>> = (0..n).map(|_| b.add_virtual_targets(25)).collect();
    let digest = b.hash_n_to_hash_no_pad::<PoseidonHash>(st.concat());
    for k in 0..4 {
        let d = b.sub(digest.elements[k], batch_proof.public_inputs[k]);
        let z = b.mul(d, has_batch.target);
        b.assert_zero(z);
    }
    // Every anchor is a past note root.
    let mut anchor_paths = Vec::new();
    let mut anchor_idx = Vec::new();
    for s in &st {
        let ai = b.add_virtual_target();
        let bits = b.split_le(ai, DEPTH);
        let anchor = HashOutTarget::from_vec(s[0..4].to_vec());
        let (in_hist, _, sibs) = rewrite(&mut b, &bits, anchor, anchor);
        for k in 0..4 {
            let d = b.sub(in_hist.elements[k], p_hist.elements[k]);
            let z = b.mul(d, has_batch.target);
            b.assert_zero(z);
        }
        anchor_paths.push(sibs);
        anchor_idx.push(ai);
    }
    // Every output commitment is appended.
    let mut out_paths = Vec::new();
    for s in &st {
        for j in 0..2 {
            let cm = HashOutTarget::from_vec(s[12 + 4 * j..16 + 4 * j].to_vec());
            let bits = b.split_le(idx, DEPTH);
            let (r, sibs) = apply(&mut b, has_batch, root, &bits, zero_h, cm);
            root = r;
            idx = b.add(idx, has_batch.target);
            out_paths.push(sibs);
        }
    }
    // Every nullifier is inserted; its place must be empty before.
    let mut nfroot = p_nfroot;
    let mut nf_paths = Vec::new();
    for s in &st {
        for j in 0..2 {
            let mut bits = canonical_bits(&mut b, s[4 + 4 * j]);
            bits.extend(canonical_bits(&mut b, s[5 + 4 * j]));
            let (r, sibs) = apply(&mut b, has_batch, nfroot, &bits, zero_h, present_t);
            nfroot = r;
            nf_paths.push(sibs);
        }
    }
    // The new note root joins the history.
    let hbits = b.split_le(p_steps, DEPTH);
    let (hist, hist_path) = apply(&mut b, yes, p_hist, &hbits, zero_h, root);
    // The log: what this step applied.
    let mut v = p_log.elements.to_vec();
    v.extend(mint_t.concat());
    v.push(has_batch.target);
    for k in 0..4 {
        v.push(b.mul(digest.elements[k], has_batch.target));
    }
    let new_log = b.hash_n_to_hash_no_pad::<PoseidonHash>(v);
    b.connect_hashes(new_log, log_out);
    b.connect_hashes(root, root_out);
    b.connect_hashes(nfroot, nfroot_out);
    b.connect_hashes(hist, hist_out);
    b.connect(idx, count_out);
    let s1 = b.add(p_steps, one);
    b.connect(s1, steps_out);
    b.conditionally_verify_cyclic_proof_or_dummy::<C>(cond, &prev, &common)?;
    println!("step circuit: {} gates before padding (the cycle is sized by {cycle_bits})", b.num_gates());
    let step = b.build::<C>();
    println!("step circuit built: degree 2^{}", step.common.degree_bits());

    // The state, natively, and a wallet that owns every note.
    let mut tree = Tree::new(DEPTH);
    let mut nfs = Tree::new(NF_DEPTH);
    let mut hist = Tree::new(DEPTH);
    let mut log = HashOut::<F>::ZERO;
    let mut count: u64 = 0;
    let mut last: Option<Proof> = None;
    let mut owned: Vec<Owned> = Vec::new(); // the notes the next step's transfers spend
    let dummy_batch = dummy_proof(&dummy_circuit::<F, C, D>(&agg.common), HashMap::new())?;
    let key = |s: usize, k: usize| h(&[f(7), f(s as u64), f(k as u64)]);

    // One step's witness; `spend` false makes a step without a batch.
    let mut run = |s: usize,
                   spend: bool,
                   wrong_anchor: bool,
                   tree: &mut Tree,
                   nfs: &mut Tree,
                   hist: &mut Tree,
                   log: &mut HashOut<F>,
                   count: &mut u64,
                   owned: &mut Vec<Owned>,
                   last: &Option<Proof>|
     -> Result<(PartialWitness<F>, f64)> {
        let mut pw = PartialWitness::new();
        pw.set_bool_target(cond, last.is_some())?;
        match last {
            Some(p) => pw.set_proof_with_pis_target::<C, D>(&prev, p)?,
            None => pw.set_proof_with_pis_target::<C, D>(&prev, &cyclic_base_proof(&common, &step.verifier_only, HashMap::new()))?,
        }
        pw.set_verifier_data_target(&vd_target, &step.verifier_only)?;
        // The transfers are made against the state before this step.
        let anchor = tree.root();
        let anchor_index = hist_len(hist) - if spend { 1 } else { 0 };
        let mut prep = 0.0;
        let mut statements: Vec<Vec<F>> = vec![vec![F::ZERO; 25]; n];
        let mut next_owned: Vec<(u64, HashOut<F>, HashOut<F>)> = Vec::new(); // value, sk, rho of this step's outputs
        let bp = if spend {
            let t0 = Instant::now();
            let mut proofs = Vec::new();
            for i in 0..n {
                let (x, y) = (&owned[2 * i], &owned[2 * i + 1]);
                let ins = [
                    Spend { sk: x.sk, value: x.value, rho: x.rho, siblings: tree.path(x.index as u128), index: x.index },
                    Spend { sk: y.sk, value: y.value, rho: y.rho, siblings: tree.path(y.index as u128), index: y.index },
                ];
                let total = x.value + y.value;
                let fee = 1_000;
                let v0 = (total - fee) / 2;
                let v1 = total - fee - v0;
                let (sk0, sk1) = (key(s, 2 * i), key(s, 2 * i + 1));
                let outs = [(v0, public_key(&sk0)), (v1, public_key(&sk1))];
                let p = leaf.prove(witness_for(&t, anchor, &ins, &outs, fee, h(&[f(s as u64), f(i as u64)]))?)?;
                let (nf1, nf2) = (nullifier(&x.sk, &x.rho), nullifier(&y.sk, &y.rho));
                next_owned.push((v0, sk0, output_rho(&nf1, &nf2, 0)));
                next_owned.push((v1, sk1, output_rho(&nf1, &nf2, 1)));
                statements[i] = p.public_inputs.clone();
                proofs.push(p);
            }
            let (_, p) = aggregate(&proofs)?;
            prep = t0.elapsed().as_secs_f64();
            p
        } else {
            dummy_batch.clone()
        };
        pw.set_bool_target(has_batch, spend)?;
        pw.set_proof_with_pis_target(&batch_proof, &bp)?;
        // Mints: real value in a step without a batch, zero-value notes otherwise.
        let mut flat_mints = Vec::new();
        let mut minted = Vec::new();
        for k in 0..m {
            let sk = key(1000 + s, k);
            let (value, pk, rho) = (if spend { 0 } else { 50_000 }, public_key(&sk), h(&[f(9), f(s as u64), f(k as u64)]));
            let mut row = vec![f(value)];
            row.extend_from_slice(&pk.elements);
            row.extend_from_slice(&rho.elements);
            pw.set_target_arr(&mint_t[k], &row)?;
            flat_mints.extend(row);
            let path = tree.set(*count as u128, note_commitment(value, &pk, &rho));
            for d in 0..DEPTH {
                pw.set_hash_target(mint_paths[k][d], path[d])?;
            }
            minted.push(Owned { sk, value, rho, index: *count });
            *count += 1;
        }
        let hist_path_for_anchor = hist.path(if wrong_anchor { 0 } else { anchor_index as u128 });
        let mut k = 0;
        for (i, sv) in statements.iter().enumerate() {
            pw.set_target_arr(&st[i], sv)?;
            pw.set_target(anchor_idx[i], f(if spend { anchor_index } else { 0 }))?;
            for d in 0..DEPTH {
                pw.set_hash_target(anchor_paths[i][d], if spend { hist_path_for_anchor[d] } else { HashOut::<F>::ZERO })?;
            }
            for j in 0..2 {
                let path = if spend {
                    let cm = HashOut::<F>::from_vec(sv[12 + 4 * j..16 + 4 * j].to_vec());
                    let (value, sk, rho) = next_owned[2 * i + j];
                    assert_eq!(cm, note_commitment(value, &public_key(&sk), &rho));
                    let p = tree.set(*count as u128, cm);
                    *count += 1;
                    p
                } else {
                    vec![HashOut::<F>::ZERO; DEPTH]
                };
                for d in 0..DEPTH {
                    pw.set_hash_target(out_paths[k][d], path[d])?;
                }
                k += 1;
            }
        }
        let mut k = 0;
        for sv in statements.iter() {
            for j in 0..2 {
                let path = if spend { nfs.set(nf_key(sv, j), present()) } else { vec![HashOut::<F>::ZERO; NF_DEPTH] };
                for d in 0..NF_DEPTH {
                    pw.set_hash_target(nf_paths[k][d], path[d])?;
                }
                k += 1;
            }
        }
        let hp = hist.set(hist_len(hist) as u128, tree.root());
        for d in 0..DEPTH {
            pw.set_hash_target(hist_path[d], hp[d])?;
        }
        let digest = h(&statements.concat());
        let mut v = log.elements.to_vec();
        v.extend(flat_mints);
        v.push(if spend { F::ONE } else { F::ZERO });
        v.extend(if spend { digest.elements.to_vec() } else { vec![F::ZERO; 4] });
        *log = h(&v);
        pw.set_hash_target(log_out, *log)?;
        pw.set_hash_target(root_out, tree.root())?;
        pw.set_hash_target(nfroot_out, nfs.root())?;
        pw.set_hash_target(hist_out, hist.root())?;
        pw.set_target(count_out, f(*count))?;
        pw.set_target(steps_out, f(hist_len(hist)))?;
        // What the next step's transfers can spend: this step's outputs if it had a batch, its mints otherwise.
        let first_out = *count - 2 * n as u64;
        *owned = if spend {
            next_owned.iter().enumerate().map(|(q, (value, sk, rho))| Owned { sk: *sk, value: *value, rho: *rho, index: first_out + q as u64 }).collect()
        } else {
            minted
        };
        Ok((pw, prep))
    };

    let mut spent: Vec<Owned> = Vec::new(); // the notes the last step spent
    for s in 1..=steps {
        if s == steps {
            spent = owned.iter().map(|o| Owned { sk: o.sk, value: o.value, rho: o.rho, index: o.index }).collect();
        }
        let (pw, prep) = run(s, s > 1, false, &mut tree, &mut nfs, &mut hist, &mut log, &mut count, &mut owned, &last)?;
        let t0 = Instant::now();
        let proof = step.prove(pw)?;
        let secs = t0.elapsed().as_secs_f64();
        check_cyclic_proof_verifier_data(&proof, &step.verifier_only, &step.common)?;
        assert_eq!(proof.public_inputs[4..8], tree.root().elements);
        let what = if s > 1 { format!("{n} transfers spending the previous step's notes (batch prepared in {prep:.1} s)") } else { format!("{m} mints") };
        sizes(&format!("step {s}: {what}; {count} notes in the tree"), &step, &proof, secs)?;
        last = Some(proof);
    }
    // A step that spends again the notes the last step spent has no proof: the transfers are valid, the nullifiers are in the set.
    if steps > 1 {
        let (mut t2, mut n2, mut h2, mut l2, mut c2) = (clone_tree(&tree), clone_tree(&nfs), clone_tree(&hist), log, count);
        let (pw, _) = run(steps + 1, true, false, &mut t2, &mut n2, &mut h2, &mut l2, &mut c2, &mut spent, &last)?;
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step.prove(pw).is_err())).unwrap_or(true);
        println!("a step that spends the last step's inputs again: {}", if refused { "refused" } else { "PROVED (a bug)" });
        assert!(refused);
    }
    // A step whose transfers anchor to something that is not a past root has no proof.
    {
        let (mut t2, mut n2, mut h2, mut l2, mut c2) = (clone_tree(&tree), clone_tree(&nfs), clone_tree(&hist), log, count);
        let mut o2: Vec<Owned> = owned.iter().map(|o| Owned { sk: o.sk, value: o.value, rho: o.rho, index: o.index }).collect();
        let (pw, _) = run(steps + 1, true, true, &mut t2, &mut n2, &mut h2, &mut l2, &mut c2, &mut o2, &last)?;
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step.prove(pw).is_err())).unwrap_or(true);
        println!("a step whose anchor is opened at the wrong place in the history: {}", if refused { "refused" } else { "PROVED (a bug)" });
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

pub fn hist_len(hist: &Tree) -> u64 {
    hist.levels[0].len() as u64
}
pub fn clone_tree(t: &Tree) -> Tree {
    Tree { depth: t.depth, levels: t.levels.clone(), empty: t.empty.clone() }
}
