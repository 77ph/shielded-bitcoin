// The pool of chain.rs, split in two programs that share only bytes
// (docs/POST-QUANTUM.md §4.0d). An experiment.
//
//   pool make   <transfers per step> <steps> <rate_bits> <queries> <pow_bits> <dir>
//   pool follow <transfers per step> <rate_bits> <queries> <pow_bits> <cycle_bits> <dir>
//
// `make` is a wallet and an aggregator: it writes one envelope a step,
// <dir>/step-<s>.env, and proves no step. `follow` holds no secret: it reads
// <dir>/step-<s>.env.mined if a carrier left one (experiments/shrincs-reveal,
// regtest_hashcover.py --envelope-file), else step-<s>.env, checks each
// envelope, proves a step for each valid one, and makes the client's proof.
//
// An envelope: "sbc1"; the number of mints (u16) and 9 field elements a mint
// (value, owner, rho); one byte, 1 if a batch follows; then the number of
// transfers (u16), 25 field elements a transfer, and the batch's proof at the
// rate, queries and proof of work given. Field elements are 8 bytes, little endian.
#[allow(dead_code)]
#[path = "chain.rs"]
mod chain;

use std::time::Instant;

use anyhow::{anyhow, Result};
use chain::transfer::*;
use chain::*;
use hashbrown::HashMap;
use plonky2::field::types::{Field, Field64, PrimeField64};
use plonky2::fri::reduction_strategies::FriReductionStrategy;
use plonky2::fri::FriConfig;
use plonky2::hash::hash_types::{HashOut, HashOutTarget};
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_data::CircuitConfig;
use plonky2::plonk::proof::{CompressedProofWithPublicInputs, ProofWithPublicInputsTarget};
use plonky2::recursion::cyclic_recursion::check_cyclic_proof_verifier_data;
use plonky2::recursion::dummy_circuit::{cyclic_base_proof, dummy_circuit, dummy_proof};

type H = HashOut<F>;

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

fn prove_layer(l: &Layer, proofs: &[Proof]) -> Result<Proof> {
    let mut pw = PartialWitness::new();
    for (t, p) in l.targets.iter().zip(proofs) {
        pw.set_proof_with_pis_target(t, p)?;
    }
    l.data.prove(pw)
}

// The transfer circuit and every circuit above it for a batch of n, built with no proof in hand.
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
            cap_height: 4, // as the step: its conditional verifier needs caps of one size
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

// What one step applies: all of it is in the envelope.
struct StepInput {
    mints: Vec<Vec<F>>,
    batch: Option<(Vec<Vec<F>>, Proof)>,
}

fn put(out: &mut Vec<u8>, v: &[F]) {
    for x in v {
        out.extend_from_slice(&x.to_canonical_u64().to_le_bytes());
    }
}

fn write_input(inp: &StepInput, fin: &Data) -> Result<Vec<u8>> {
    let mut out = b"sbc1".to_vec();
    out.extend_from_slice(&(inp.mints.len() as u16).to_le_bytes());
    for m in &inp.mints {
        put(&mut out, m);
    }
    match &inp.batch {
        None => out.push(0),
        Some((st, proof)) => {
            out.push(1);
            out.extend_from_slice(&(st.len() as u16).to_le_bytes());
            for s in st {
                put(&mut out, s);
            }
            out.extend_from_slice(&proof.clone().compress(&fin.verifier_only.circuit_digest, &fin.common)?.to_bytes());
        }
    }
    Ok(out)
}

fn take(raw: &[u8], at: &mut usize, count: usize) -> Result<Vec<F>> {
    let end = *at + 8 * count;
    if raw.len() < end {
        return Err(anyhow!("truncated"));
    }
    let mut v = Vec::new();
    for c in raw[*at..end].chunks(8) {
        let x = u64::from_le_bytes(c.try_into().unwrap());
        if x >= F::ORDER {
            return Err(anyhow!("an element is not canonical"));
        }
        v.push(F::from_canonical_u64(x));
    }
    *at = end;
    Ok(v)
}

fn read_input(raw: &[u8], m: usize, n: usize, fin: &Data) -> Result<StepInput> {
    if raw.len() < 7 || &raw[0..4] != b"sbc1" {
        return Err(anyhow!("not an envelope"));
    }
    if u16::from_le_bytes([raw[4], raw[5]]) as usize != m {
        return Err(anyhow!("another number of mints"));
    }
    let mut at = 6;
    let mut mints = Vec::new();
    for _ in 0..m {
        mints.push(take(raw, &mut at, 9)?);
    }
    if raw.len() <= at {
        return Err(anyhow!("truncated"));
    }
    let has = raw[at];
    at += 1;
    let batch = match has {
        0 => {
            if raw.len() != at {
                return Err(anyhow!("bytes after the end"));
            }
            None
        }
        1 => {
            if raw.len() < at + 2 || u16::from_le_bytes([raw[at], raw[at + 1]]) as usize != n {
                return Err(anyhow!("another number of transfers"));
            }
            at += 2;
            let mut st = Vec::new();
            for _ in 0..n {
                st.push(take(raw, &mut at, 25)?);
            }
            let c = CompressedProofWithPublicInputs::<F, C, D>::from_bytes(raw[at..].to_vec(), &fin.common).map_err(|_| anyhow!("the proof does not parse"))?;
            let p = c.decompress(&fin.verifier_only.circuit_digest, &fin.common).map_err(|_| anyhow!("the proof does not decompress"))?;
            Some((st, p))
        }
        _ => return Err(anyhow!("a flag that is neither 0 nor 1")),
    };
    Ok(StepInput { mints, batch })
}

struct State {
    tree: Tree,
    nfs: Tree,
    hist: Tree,
    roots: HashMap<[u64; 4], u64>, // a past note root, and the step it stood after
    log: H,
    count: u64,
}

fn hk(x: &H) -> [u64; 4] {
    core::array::from_fn(|k| x.elements[k].to_canonical_u64())
}

impl State {
    fn new() -> Self {
        State { tree: Tree::new(DEPTH), nfs: Tree::new(NF_DEPTH), hist: Tree::new(DEPTH), roots: HashMap::new(), log: H::ZERO, count: 0 }
    }
    fn copy(&self) -> Self {
        State { tree: clone_tree(&self.tree), nfs: clone_tree(&self.nfs), hist: clone_tree(&self.hist), roots: self.roots.clone(), log: self.log, count: self.count }
    }
    fn line(&self) -> String {
        let x = |h: &H| format!("{:016x}", h.elements[0].to_canonical_u64());
        format!("log {}.., notes {}.., nullifiers {}.., history {}.., {} notes, {} steps", x(&self.log), x(&self.tree.root()), x(&self.nfs.root()), x(&self.hist.root()), self.count, hist_len(&self.hist))
    }
}

// An envelope parsed and checked. Plonky2 1.1.0 panics on some malformed compressed proofs
// (get_challenges.rs, a missing map entry): for a follower that is one more way to be invalid.
fn admit(st: &State, raw: &[u8], m: usize, n: usize, fin: &Data) -> Result<StepInput> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_input(raw, m, n, fin).and_then(|i| check(st, &i, fin).map(|_| i))))
        .unwrap_or_else(|_| Err(anyhow!("the proof makes the verifier's code panic")))
}

// What a follower checks before it spends a proof on an envelope.
fn check(st: &State, inp: &StepInput, fin: &Data) -> Result<()> {
    for m in &inp.mints {
        if m[0].to_canonical_u64() >> 62 != 0 {
            return Err(anyhow!("a minted value out of range"));
        }
    }
    if let Some((sv, proof)) = &inp.batch {
        if proof.public_inputs != h(&sv.concat()).elements.to_vec() {
            return Err(anyhow!("the proof is for other statements"));
        }
        fin.verify(proof.clone()).map_err(|_| anyhow!("the batch's proof does not verify"))?;
        let mut seen = Vec::new();
        for s in sv {
            if !st.roots.contains_key(&hk(&H::from_vec(s[0..4].to_vec()))) {
                return Err(anyhow!("an anchor that is not a past note root"));
            }
            for j in 0..2 {
                let k = nf_key(s, j);
                if st.nfs.levels[0].contains_key(&k) || seen.contains(&k) {
                    return Err(anyhow!("a nullifier already in the set"));
                }
                seen.push(k);
            }
        }
    }
    Ok(())
}

struct Paths {
    mints: Vec<Vec<H>>,
    anchor_idx: Vec<u64>,
    anchors: Vec<Vec<H>>,
    outs: Vec<Vec<H>>,
    nfs: Vec<Vec<H>>,
    hist: Vec<H>,
}

// The step, natively, in the circuit's order; returns the paths its witness needs.
fn apply_input(st: &mut State, inp: &StepInput, n: usize) -> Paths {
    let mut p = Paths { mints: vec![], anchor_idx: vec![], anchors: vec![], outs: vec![], nfs: vec![], hist: vec![] };
    let mut flat = Vec::new();
    for m in &inp.mints {
        let cm = note_commitment(m[0].to_canonical_u64(), &H::from_vec(m[1..5].to_vec()), &H::from_vec(m[5..9].to_vec()));
        p.mints.push(st.tree.set(st.count as u128, cm));
        st.count += 1;
        flat.extend_from_slice(m);
    }
    match &inp.batch {
        Some((sv, _)) => {
            for s in sv {
                let i = *st.roots.get(&hk(&H::from_vec(s[0..4].to_vec()))).unwrap_or(&0);
                p.anchor_idx.push(i);
                p.anchors.push(st.hist.path(i as u128));
            }
            for s in sv {
                for j in 0..2 {
                    p.outs.push(st.tree.set(st.count as u128, H::from_vec(s[12 + 4 * j..16 + 4 * j].to_vec())));
                    st.count += 1;
                }
            }
            for s in sv {
                for j in 0..2 {
                    p.nfs.push(st.nfs.set(nf_key(s, j), present()));
                }
            }
        }
        None => {
            p.anchor_idx = vec![0; n];
            p.anchors = vec![vec![H::ZERO; DEPTH]; n];
            p.outs = vec![vec![H::ZERO; DEPTH]; 2 * n];
            p.nfs = vec![vec![H::ZERO; NF_DEPTH]; 2 * n];
        }
    }
    let steps = hist_len(&st.hist);
    let root = st.tree.root();
    p.hist = st.hist.set(steps as u128, root);
    st.roots.insert(hk(&root), steps);
    let mut v = st.log.elements.to_vec();
    v.extend(flat);
    match &inp.batch {
        Some((sv, _)) => {
            v.push(F::ONE);
            v.extend(h(&sv.concat()).elements);
        }
        None => v.extend(vec![F::ZERO; 5]),
    }
    st.log = h(&v);
    p
}

struct Owned {
    sk: H,
    value: u64,
    rho: H,
    index: u64,
}

fn make(a: &[String]) -> Result<()> {
    let n: usize = a[2].parse()?;
    let steps: usize = a[3].parse()?;
    let dir = &a[7];
    let m = 2 * n;
    let (leaf, t, layers) = circuits(n, a[4].parse()?, a[5].parse()?, a[6].parse()?);
    let fin = &layers.last().unwrap().data;
    let key = |s: usize, k: usize| h(&[f(7), f(s as u64), f(k as u64)]);
    let mut st = State::new();
    let mut owned: Vec<Owned> = Vec::new();
    for s in 1..=steps {
        let t0 = Instant::now();
        let spend = s > 1;
        let mut mints = Vec::new();
        let mut minted = Vec::new();
        for k in 0..m {
            let sk = key(1000 + s, k);
            let (value, pk, rho) = (if spend { 0 } else { 50_000 }, public_key(&sk), h(&[f(9), f(s as u64), f(k as u64)]));
            let mut row = vec![f(value)];
            row.extend_from_slice(&pk.elements);
            row.extend_from_slice(&rho.elements);
            mints.push(row);
            minted.push(Owned { sk, value, rho, index: st.count + k as u64 });
        }
        let mut outs_owned = Vec::new();
        let batch = if spend {
            let anchor = st.tree.root();
            let mut proofs = Vec::new();
            for i in 0..n {
                let (x, y) = (&owned[2 * i], &owned[2 * i + 1]);
                let ins = [
                    Spend { sk: x.sk, value: x.value, rho: x.rho, siblings: st.tree.path(x.index as u128), index: x.index },
                    Spend { sk: y.sk, value: y.value, rho: y.rho, siblings: st.tree.path(y.index as u128), index: y.index },
                ];
                let total = x.value + y.value;
                let fee = 1_000;
                let v0 = (total - fee) / 2;
                let v1 = total - fee - v0;
                let (sk0, sk1) = (key(s, 2 * i), key(s, 2 * i + 1));
                let outs = [(v0, public_key(&sk0)), (v1, public_key(&sk1))];
                proofs.push(leaf.prove(witness_for(&t, anchor, &ins, &outs, fee, h(&[f(s as u64), f(i as u64)]))?)?);
                let (nf1, nf2) = (nullifier(&x.sk, &x.rho), nullifier(&y.sk, &y.rho));
                for (j, (v, sk)) in [(v0, sk0), (v1, sk1)].into_iter().enumerate() {
                    outs_owned.push(Owned { sk, value: v, rho: output_rho(&nf1, &nf2, j as u64), index: st.count + (m + 2 * i + j) as u64 });
                }
            }
            let sv: Vec<Vec<F>> = proofs.iter().map(|p| p.public_inputs.clone()).collect();
            let mut p = prove_layer(&layers[0], &proofs)?;
            for l in &layers[1..] {
                p = prove_layer(l, &[p])?;
            }
            Some((sv, p))
        } else {
            None
        };
        let inp = StepInput { mints, batch };
        let bytes = write_input(&inp, fin)?;
        check(&st, &inp, fin)?;
        apply_input(&mut st, &inp, n);
        std::fs::write(format!("{dir}/step-{s}.env"), &bytes)?;
        println!("envelope {s}: {} bytes ({m} mints{}), made in {:.1} s", bytes.len(), if spend { format!(", {n} transfers spending the previous envelope's notes") } else { String::new() }, t0.elapsed().as_secs_f64());
        owned = if spend { outs_owned } else { minted };
    }
    println!("the maker's state: {}", st.line());
    Ok(())
}

fn follow(a: &[String]) -> Result<()> {
    let n: usize = a[2].parse()?;
    let rate_bits: usize = a[3].parse()?;
    let queries: usize = a[4].parse()?;
    let pow: u32 = a[5].parse()?;
    let cycle_bits: usize = a[6].parse()?;
    let dir = &a[7];
    let m = 2 * n;
    let plain = CircuitConfig::standard_recursion_config();
    let t0 = Instant::now();
    let (_, _, layers) = circuits(n, rate_bits, queries, pow);
    let agg = &layers.last().unwrap().data;
    println!("the batch circuits rebuilt in {:.1} s, with no proof and no key file", t0.elapsed().as_secs_f64());

    // The step: chain.rs's, with the batch's proof at the envelope's parameters.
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
    let has_batch = b.add_virtual_bool_target_safe();
    let batch_proof = b.add_virtual_proof_with_pis(&agg.common);
    let batch_vd = b.constant_verifier_data(&agg.verifier_only);
    b.conditionally_verify_proof_or_dummy::<C>(has_batch, &batch_proof, &batch_vd, &agg.common)?;
    let st_t: Vec<Vec<Target>> = (0..n).map(|_| b.add_virtual_targets(25)).collect();
    let digest = b.hash_n_to_hash_no_pad::<PoseidonHash>(st_t.concat());
    for k in 0..4 {
        let d = b.sub(digest.elements[k], batch_proof.public_inputs[k]);
        let z = b.mul(d, has_batch.target);
        b.assert_zero(z);
    }
    let mut anchor_paths = Vec::new();
    let mut anchor_idx = Vec::new();
    for s in &st_t {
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
    let mut out_paths = Vec::new();
    for s in &st_t {
        for j in 0..2 {
            let cm = HashOutTarget::from_vec(s[12 + 4 * j..16 + 4 * j].to_vec());
            let bits = b.split_le(idx, DEPTH);
            let (r, sibs) = apply(&mut b, has_batch, root, &bits, zero_h, cm);
            root = r;
            idx = b.add(idx, has_batch.target);
            out_paths.push(sibs);
        }
    }
    let mut nfroot = p_nfroot;
    let mut nf_paths = Vec::new();
    for s in &st_t {
        for j in 0..2 {
            let mut bits = canonical_bits(&mut b, s[4 + 4 * j]);
            bits.extend(canonical_bits(&mut b, s[5 + 4 * j]));
            let (r, sibs) = apply(&mut b, has_batch, nfroot, &bits, zero_h, present_t);
            nfroot = r;
            nf_paths.push(sibs);
        }
    }
    let hbits = b.split_le(p_steps, DEPTH);
    let (hist, hist_path) = apply(&mut b, yes, p_hist, &hbits, zero_h, root);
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
    let dummy_batch = dummy_proof(&dummy_circuit::<F, C, D>(&agg.common), HashMap::new())?;

    // A step's witness, from an envelope, the paths its application gave, and the state after it.
    let witness = |inp: &StepInput, p: &Paths, st: &State, last: &Option<Proof>| -> Result<PartialWitness<F>> {
        let mut pw = PartialWitness::new();
        pw.set_bool_target(cond, last.is_some())?;
        match last {
            Some(q) => pw.set_proof_with_pis_target::<C, D>(&prev, q)?,
            None => pw.set_proof_with_pis_target::<C, D>(&prev, &cyclic_base_proof(&common, &step.verifier_only, HashMap::new()))?,
        }
        pw.set_verifier_data_target(&vd_target, &step.verifier_only)?;
        pw.set_bool_target(has_batch, inp.batch.is_some())?;
        let zero = vec![vec![F::ZERO; 25]; n];
        let sv = match &inp.batch {
            Some((sv, q)) => {
                pw.set_proof_with_pis_target(&batch_proof, q)?;
                sv
            }
            None => {
                pw.set_proof_with_pis_target(&batch_proof, &dummy_batch)?;
                &zero
            }
        };
        for k in 0..m {
            pw.set_target_arr(&mint_t[k], &inp.mints[k])?;
            for d in 0..DEPTH {
                pw.set_hash_target(mint_paths[k][d], p.mints[k][d])?;
            }
        }
        for i in 0..n {
            pw.set_target_arr(&st_t[i], &sv[i])?;
            pw.set_target(anchor_idx[i], f(p.anchor_idx[i]))?;
            for d in 0..DEPTH {
                pw.set_hash_target(anchor_paths[i][d], p.anchors[i][d])?;
            }
        }
        for k in 0..2 * n {
            for d in 0..DEPTH {
                pw.set_hash_target(out_paths[k][d], p.outs[k][d])?;
            }
            for d in 0..NF_DEPTH {
                pw.set_hash_target(nf_paths[k][d], p.nfs[k][d])?;
            }
        }
        for d in 0..DEPTH {
            pw.set_hash_target(hist_path[d], p.hist[d])?;
        }
        pw.set_hash_target(log_out, st.log)?;
        pw.set_hash_target(root_out, st.tree.root())?;
        pw.set_hash_target(nfroot_out, st.nfs.root())?;
        pw.set_hash_target(hist_out, st.hist.root())?;
        pw.set_target(count_out, f(st.count))?;
        pw.set_target(steps_out, f(hist_len(&st.hist)))?;
        Ok(pw)
    };

    let mut st = State::new();
    let mut last: Option<Proof> = None;
    let mut last_bytes: Vec<u8> = Vec::new();
    let mut s = 1;
    loop {
        let (mined, plain_file) = (format!("{dir}/step-{s}.env.mined"), format!("{dir}/step-{s}.env"));
        let (raw, from) = match std::fs::read(&mined) {
            Ok(r) => (r, "read back from a block"),
            Err(_) => match std::fs::read(&plain_file) {
                Ok(r) => (r, "from the maker's file"),
                Err(_) => break,
            },
        };
        let t0 = Instant::now();
        let inp = match admit(&st, &raw, m, n, agg) {
            Ok(i) => i,
            Err(e) => {
                println!("envelope {s} ({} bytes, {from}): skipped, {e}", raw.len());
                s += 1;
                continue;
            }
        };
        let checked = t0.elapsed().as_secs_f64() * 1000.0;
        let paths = apply_input(&mut st, &inp, n);
        let t0 = Instant::now();
        let proof = step.prove(witness(&inp, &paths, &st, &last)?)?;
        let secs = t0.elapsed().as_secs_f64();
        check_cyclic_proof_verifier_data(&proof, &step.verifier_only, &step.common)?;
        let what = if inp.batch.is_some() { format!("{m} mints and {n} transfers") } else { format!("{m} mints") };
        sizes(&format!("envelope {s} ({} bytes, {from}; checked in {checked:.0} ms): a step with {what}; {} notes in the tree", raw.len(), st.count), &step, &proof, secs)?;
        last = Some(proof);
        last_bytes = raw;
        s += 1;
    }
    println!("the follower's state: {}", st.line());

    // Envelopes a follower does not apply.
    let refuse = |name: &str, raw: &[u8]| {
        let r = admit(&st, raw, m, n, agg);
        println!("{name}: {}", match &r { Err(e) => format!("skipped, {e}"), Ok(_) => "APPLIED (a bug)".to_string() });
        assert!(r.is_err());
    };
    refuse("the last envelope a second time", &last_bytes);
    let at_statement = 6 + m * 72 + 3 + 12 * 8; // inside the first transfer's first output commitment
    let mut bad = last_bytes.clone();
    bad[at_statement] ^= 1;
    refuse("the last envelope with one bit of an output commitment changed", &bad);
    let mut bad = last_bytes.clone();
    let end = bad.len() - 40;
    bad[end] ^= 1;
    refuse("the last envelope with one bit of its proof changed", &bad);
    // And the step itself has no proof for the replay, whatever the follower's check says.
    {
        let inp = read_input(&last_bytes, m, n, agg)?;
        let mut st2 = st.copy();
        let paths = apply_input(&mut st2, &inp, n);
        let pw = witness(&inp, &paths, &st2, &last)?;
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step.prove(pw).is_err())).unwrap_or(true);
        println!("a step forced on the replayed envelope: {}", if refused { "no proof" } else { "PROVED (a bug)" });
        assert!(refused);
    }

    // What a client downloads.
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
    assert_eq!(p2.public_inputs[0..4], st.log.elements);
    assert_eq!(p2.public_inputs[4..8], st.tree.root().elements);
    println!("the client's proof carries the follower's state; query-phase bits {} (conjecture) / {} (Johnson radius)", rate_bits * queries + pow as usize, rate_bits * queries / 2 + pow as usize);
    Ok(())
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("make") => make(&a),
        Some("follow") => follow(&a),
        _ => Err(anyhow!("make or follow")),
    }
}
