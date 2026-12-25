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
// An envelope: "sbc2"; the number of mints (u16) and 9 field elements a mint
// (value, owner, rho); one byte, 1 if a batch follows; then the number of
// transfers (u16), 25 field elements a transfer, 5 a transfer for its burn (a
// value and where to), the aggregator's key (4), and the batch's proof at the
// rate, queries and proof of work given. Field elements are 8 bytes, little endian.
//
// The step also keeps the sums minted and burned and the height of its block
// (read from step-<s>.env.height, else the envelope's number), and pays each
// batch's fees as one note to the aggregator's key, which the batch's proof binds.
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
    key: Vec<Target>, // the aggregator's key, in the first layer: hashed with the statements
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
    let mut key = Vec::new();
    if digest {
        key = b.add_virtual_targets(4);
        all.extend_from_slice(&key);
        let d = b.hash_n_to_hash_no_pad::<PoseidonHash>(all);
        b.register_public_inputs(&d.elements);
    }
    Layer { data: b.build::<C>(), targets, key }
}

fn prove_layer(l: &Layer, proofs: &[Proof], key: &H) -> Result<Proof> {
    let mut pw = PartialWitness::new();
    if !l.key.is_empty() {
        pw.set_target_arr(&l.key, &key.elements)?;
    }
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
struct Batch {
    sv: Vec<Vec<F>>,    // 25 elements a transfer
    burns: Vec<Vec<F>>, // a value leaving the pool and where to (4 elements), a transfer; its body hash opens to them
    agg: H,             // the key the batch's fees are paid to
    proof: Proof,
}
struct StepInput {
    mints: Vec<Vec<F>>,
    batch: Option<Batch>,
}
fn digest_of(sv: &[Vec<F>], agg: &H) -> H {
    let mut v = sv.concat();
    v.extend_from_slice(&agg.elements);
    h(&v)
}
fn body_of(burn: &[F]) -> H {
    let mut v = vec![f(5)];
    v.extend_from_slice(burn);
    h(&v)
}

fn put(out: &mut Vec<u8>, v: &[F]) {
    for x in v {
        out.extend_from_slice(&x.to_canonical_u64().to_le_bytes());
    }
}

fn write_input(inp: &StepInput, fin: &Data) -> Result<Vec<u8>> {
    let mut out = b"sbc2".to_vec();
    out.extend_from_slice(&(inp.mints.len() as u16).to_le_bytes());
    for m in &inp.mints {
        put(&mut out, m);
    }
    match &inp.batch {
        None => out.push(0),
        Some(Batch { sv, burns, agg, proof }) => {
            out.push(1);
            out.extend_from_slice(&(sv.len() as u16).to_le_bytes());
            for s in sv {
                put(&mut out, s);
            }
            for s in burns {
                put(&mut out, s);
            }
            put(&mut out, &agg.elements);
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
    if raw.len() < 7 || &raw[0..4] != b"sbc2" {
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
            let mut sv = Vec::new();
            for _ in 0..n {
                sv.push(take(raw, &mut at, 25)?);
            }
            let mut burns = Vec::new();
            for _ in 0..n {
                burns.push(take(raw, &mut at, 5)?);
            }
            let agg = H::from_vec(take(raw, &mut at, 4)?);
            let c = CompressedProofWithPublicInputs::<F, C, D>::from_bytes(raw[at..].to_vec(), &fin.common).map_err(|_| anyhow!("the proof does not parse"))?;
            let p = c.decompress(&fin.verifier_only.circuit_digest, &fin.common).map_err(|_| anyhow!("the proof does not decompress"))?;
            Some(Batch { sv, burns, agg, proof: p })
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
    minted: u64,
    burned: u64,
    height: u64,
}

fn hk(x: &H) -> [u64; 4] {
    core::array::from_fn(|k| x.elements[k].to_canonical_u64())
}

impl State {
    fn new() -> Self {
        State { tree: Tree::new(DEPTH), nfs: Tree::new(NF_DEPTH), hist: Tree::new(DEPTH), roots: HashMap::new(), log: H::ZERO, count: 0, minted: 0, burned: 0, height: 0 }
    }
    fn copy(&self) -> Self {
        State { tree: clone_tree(&self.tree), nfs: clone_tree(&self.nfs), hist: clone_tree(&self.hist), roots: self.roots.clone(), log: self.log, count: self.count, minted: self.minted, burned: self.burned, height: self.height }
    }
    fn line(&self) -> String {
        let x = |h: &H| format!("{:016x}", h.elements[0].to_canonical_u64());
        format!("notes {}.., nullifiers {}.., history {}.., {} notes, {} steps, minted {}, burned {}", x(&self.tree.root()), x(&self.nfs.root()), x(&self.hist.root()), self.count, hist_len(&self.hist), self.minted, self.burned)
    }
}

// An envelope parsed and checked. Plonky2 1.1.0 panics on some malformed compressed proofs
// (get_challenges.rs, a missing map entry): for a follower that is one more way to be invalid.
fn admit(st: &State, raw: &[u8], height: u64, m: usize, n: usize, fin: &Data) -> Result<StepInput> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_input(raw, m, n, fin).and_then(|i| check(st, &i, height, fin).map(|_| i))))
        .unwrap_or_else(|_| Err(anyhow!("the proof makes the verifier's code panic")))
}

// What a follower checks before it spends a proof on an envelope.
fn check(st: &State, inp: &StepInput, height: u64, fin: &Data) -> Result<()> {
    if height <= st.height || height - st.height > 1 << 32 {
        return Err(anyhow!("a block not above the last step's"));
    }
    for m in &inp.mints {
        if m[0].to_canonical_u64() >> 62 != 0 {
            return Err(anyhow!("a minted value out of range"));
        }
    }
    if let Some(Batch { sv, burns, agg, proof }) = &inp.batch {
        if proof.public_inputs != digest_of(sv, agg).elements.to_vec() {
            return Err(anyhow!("the proof is for other statements or another aggregator"));
        }
        fin.verify(proof.clone()).map_err(|_| anyhow!("the batch's proof does not verify"))?;
        let mut seen = Vec::new();
        for (s, burn) in sv.iter().zip(burns) {
            if body_of(burn).elements.to_vec() != s[21..25].to_vec() {
                return Err(anyhow!("a burn that its transfer did not sign"));
            }
            if burn[0].to_canonical_u64() > s[20].to_canonical_u64() {
                return Err(anyhow!("a burn above its transfer's fee field"));
            }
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
    fee: Vec<H>,
    hist: Vec<H>,
}

// The step, natively, in the circuit's order; returns the paths its witness needs.
fn apply_input(st: &mut State, inp: &StepInput, height: u64, n: usize) -> Paths {
    let mut p = Paths { mints: vec![], anchor_idx: vec![], anchors: vec![], outs: vec![], nfs: vec![], fee: vec![], hist: vec![] };
    let mut v = st.log.elements.to_vec();
    for m in &inp.mints {
        let cm = note_commitment(m[0].to_canonical_u64(), &H::from_vec(m[1..5].to_vec()), &H::from_vec(m[5..9].to_vec()));
        p.mints.push(st.tree.set(st.count as u128, cm));
        st.count += 1;
        st.minted += m[0].to_canonical_u64();
        v.extend_from_slice(m);
    }
    v.push(f(height));
    match &inp.batch {
        Some(Batch { sv, burns, agg, .. }) => {
            let digest = digest_of(sv, agg);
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
            // The fees, less what is burned, as one note to the aggregator's key.
            let mut fees = 0u64;
            for (s, burn) in sv.iter().zip(burns) {
                fees += s[20].to_canonical_u64().wrapping_sub(burn[0].to_canonical_u64());
                st.burned += burn[0].to_canonical_u64();
            }
            p.fee = st.tree.set(st.count as u128, fee_note(fees, agg, &digest));
            st.count += 1;
            for s in sv {
                for j in 0..2 {
                    p.nfs.push(st.nfs.set(nf_key(s, j), present()));
                }
            }
            v.push(F::ONE);
            v.extend(digest.elements);
            v.extend(burns.concat());
        }
        None => {
            p.anchor_idx = vec![0; n];
            p.anchors = vec![vec![H::ZERO; DEPTH]; n];
            p.outs = vec![vec![H::ZERO; DEPTH]; 2 * n];
            p.nfs = vec![vec![H::ZERO; NF_DEPTH]; 2 * n];
            p.fee = vec![H::ZERO; DEPTH];
            v.extend(vec![F::ZERO; 5 + 5 * n]);
        }
    }
    let steps = hist_len(&st.hist);
    let root = st.tree.root();
    p.hist = st.hist.set(steps as u128, root);
    st.roots.insert(hk(&root), steps);
    st.log = h(&v);
    st.height = height;
    p
}
fn fee_rho(digest: &H) -> H {
    let mut v = vec![f(6)];
    v.extend_from_slice(&digest.elements);
    h(&v)
}
fn fee_note(value: u64, agg: &H, digest: &H) -> H {
    note_commitment(value, agg, &fee_rho(digest))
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
    let agg_sk = key(5000, 0);
    let agg = public_key(&agg_sk);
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
            let mut burns = Vec::new();
            for i in 0..n {
                let (x, y) = (&owned[2 * i], &owned[2 * i + 1]);
                let ins = [
                    Spend { sk: x.sk, value: x.value, rho: x.rho, siblings: st.tree.path(x.index as u128), index: x.index },
                    Spend { sk: y.sk, value: y.value, rho: y.rho, siblings: st.tree.path(y.index as u128), index: y.index },
                ];
                let total = x.value + y.value;
                // The last envelope's first transfer takes 7 000 out of the pool; every transfer pays 1 000.
                let burn = if s == steps && i == 0 { 7_000 } else { 0 };
                let mut row = vec![f(burn)];
                row.extend(h(&[f(8), f(s as u64), f(i as u64)]).elements); // where to, on Bitcoin
                let fee = 1_000 + burn;
                let v0 = (total - fee) / 2;
                let v1 = total - fee - v0;
                let (sk0, sk1) = (key(s, 2 * i), key(s, 2 * i + 1));
                let outs = [(v0, public_key(&sk0)), (v1, public_key(&sk1))];
                proofs.push(leaf.prove(witness_for(&t, anchor, &ins, &outs, fee, body_of(&row))?)?);
                burns.push(row);
                let (nf1, nf2) = (nullifier(&x.sk, &x.rho), nullifier(&y.sk, &y.rho));
                for (j, (v, sk)) in [(v0, sk0), (v1, sk1)].into_iter().enumerate() {
                    outs_owned.push(Owned { sk, value: v, rho: output_rho(&nf1, &nf2, j as u64), index: st.count + (m + 2 * i + j) as u64 });
                }
            }
            let sv: Vec<Vec<F>> = proofs.iter().map(|p| p.public_inputs.clone()).collect();
            let mut p = prove_layer(&layers[0], &proofs, &agg)?;
            for l in &layers[1..] {
                p = prove_layer(l, &[p], &agg)?;
            }
            Some(Batch { sv, burns, agg, proof: p })
        } else {
            None
        };
        let inp = StepInput { mints, batch };
        let bytes = write_input(&inp, fin)?;
        check(&st, &inp, s as u64, fin)?;
        apply_input(&mut st, &inp, s as u64, n);
        if let Some(bt) = &inp.batch {
            // The aggregator can find its fee note: it knows the key, the sum and the digest.
            let fees: u64 = bt.sv.iter().zip(&bt.burns).map(|(s, b)| s[20].to_canonical_u64() - b[0].to_canonical_u64()).sum();
            assert_eq!(st.tree.node(0, (st.count - 1) as u128), fee_note(fees, &public_key(&agg_sk), &digest_of(&bt.sv, &bt.agg)));
        }
        std::fs::write(format!("{dir}/step-{s}.env"), &bytes)?;
        println!("envelope {s}: {} bytes ({m} mints{}), made in {:.1} s", bytes.len(), if spend { format!(", {n} transfers spending the previous envelope's notes") } else { String::new() }, t0.elapsed().as_secs_f64());
        owned = if spend { outs_owned } else { minted };
    }
    println!("the maker's state: {}", st.line());
    Ok(())
}

// Two aggregators on one state (docs/POST-QUANTUM.md §4.0n, row 13 of §6.1):
// the batches' proofs are real, the follower's acceptance is `check` and
// `apply_input` natively (the step proofs it would make follow §4.0d, and are
// not made here). A plays out: both aggregators build on the state after the
// mints; the blocks hand the follower A first, then B (built before A landed:
// its anchor is a past root, its nullifiers are disjoint, so it stands); then
// C, who bundled A's transfers again under its own key, is refused as a whole
// and its proving was for nothing; then A spends its fee note.
//
//   pool race <transfers per step> <rate_bits> <queries> <pow_bits> <dir>
fn race(a: &[String]) -> Result<()> {
    let n: usize = a[2].parse()?;
    let dir = &a[6];
    let m = 2 * n;
    let (leaf, t, layers) = circuits(n, a[3].parse()?, a[4].parse()?, a[5].parse()?);
    let fin = &layers.last().unwrap().data;
    let key = |s: usize, k: usize| h(&[f(7), f(s as u64), f(k as u64)]);
    let agg_sk = [key(5000, 0), key(5000, 1), key(5000, 2)]; // A, B, C
    let agg: Vec<H> = agg_sk.iter().map(public_key).collect();
    let mut st = State::new();
    let mut height = 0u64;
    let mut report = Vec::new();

    // the mints: value at the first two heights (two sets of notes to spend), zero after
    let mint_rows = |s: usize, value: u64, count: u64| -> (Vec<Vec<F>>, Vec<Owned>) {
        let (mut rows, mut owned) = (Vec::new(), Vec::new());
        for k in 0..m {
            let sk = key(1000 + s, k);
            let rho = h(&[f(9), f(s as u64), f(k as u64)]);
            let mut row = vec![f(value)];
            row.extend_from_slice(&public_key(&sk).elements);
            row.extend_from_slice(&rho.elements);
            rows.push(row);
            owned.push(Owned { sk, value, rho, index: count + k as u64 });
        }
        (rows, owned)
    };
    // a batch of n transfers over 2n notes, each paying 1 000, no burns; the proofs are the users', the aggregation the key's
    let batch_over = |st: &State, s: usize, notes: &[Owned], agg_k: &H| -> Result<(Vec<Proof>, Vec<Vec<F>>, Batch, Vec<Owned>, f64)> {
        let t0 = Instant::now();
        let anchor = st.tree.root();
        let (mut proofs, mut burns, mut outs_owned) = (Vec::new(), Vec::new(), Vec::new());
        for i in 0..n {
            let (x, y) = (&notes[2 * i], &notes[2 * i + 1]);
            let ins = [
                Spend { sk: x.sk, value: x.value, rho: x.rho, siblings: st.tree.path(x.index as u128), index: x.index },
                Spend { sk: y.sk, value: y.value, rho: y.rho, siblings: st.tree.path(y.index as u128), index: y.index },
            ];
            let total = x.value + y.value;
            let mut row = vec![f(0)];
            row.extend(h(&[f(8), f(s as u64), f(i as u64)]).elements);
            let fee = 1_000;
            let (v0, v1) = ((total - fee) / 2, total - fee - (total - fee) / 2);
            let (sk0, sk1) = (key(s, 2 * i), key(s, 2 * i + 1));
            let outs = [(v0, public_key(&sk0)), (v1, public_key(&sk1))];
            proofs.push(leaf.prove(witness_for(&t, anchor, &ins, &outs, fee, body_of(&row))?)?);
            burns.push(row);
            let (nf1, nf2) = (nullifier(&x.sk, &x.rho), nullifier(&y.sk, &y.rho));
            for (j, (v, sk)) in [(v0, sk0), (v1, sk1)].into_iter().enumerate() {
                outs_owned.push(Owned { sk, value: v, rho: output_rho(&nf1, &nf2, j as u64), index: st.count + (m + 2 * i + j) as u64 });
            }
        }
        let users = t0.elapsed().as_secs_f64();
        let sv: Vec<Vec<F>> = proofs.iter().map(|p| p.public_inputs.clone()).collect();
        let t1 = Instant::now();
        let mut p = prove_layer(&layers[0], &proofs, agg_k)?;
        for l in &layers[1..] {
            p = prove_layer(l, &[p], agg_k)?;
        }
        println!("a batch of {n} under aggregator {}: the users' proofs in {users:.1} s, the aggregation in {:.1} s", hex4(agg_k), t1.elapsed().as_secs_f64());
        Ok((proofs, sv.clone(), Batch { sv, burns, agg: *agg_k, proof: p }, outs_owned, t1.elapsed().as_secs_f64()))
    };
    let aggregate = |proofs: &[Proof], sv: &[Vec<F>], burns: &[Vec<F>], agg_k: &H| -> Result<(Batch, f64)> {
        let t1 = Instant::now();
        let mut p = prove_layer(&layers[0], proofs, agg_k)?;
        for l in &layers[1..] {
            p = prove_layer(l, &[p], agg_k)?;
        }
        Ok((Batch { sv: sv.to_vec(), burns: burns.to_vec(), agg: *agg_k, proof: p }, t1.elapsed().as_secs_f64()))
    };
    // the follower's side: an envelope handed to it at the next height
    let hand = |st: &mut State, name: &str, inp: &StepInput, height: &mut u64, report: &mut Vec<String>| -> Result<bool> {
        let bytes = write_input(inp, fin)?;
        std::fs::write(format!("{dir}/{name}.env"), &bytes)?;
        *height += 1;
        let t0 = Instant::now();
        let r = admit(st, &bytes, *height, m, n, fin);
        let ms = t0.elapsed().as_millis();
        match r {
            Ok(i) => {
                apply_input(st, &i, *height, n);
                let line = format!("{name} ({} bytes) at height {height}: accepted in {ms} ms; {} notes", bytes.len(), st.count);
                println!("{line}");
                report.push(line);
                Ok(true)
            }
            Err(e) => {
                *height -= 1;
                let line = format!("{name} ({} bytes): refused, {e}", bytes.len());
                println!("{line}");
                report.push(line);
                Ok(false)
            }
        }
    };
    let zero_mints = |s: usize, count: u64| mint_rows(s, 0, count);

    // heights 1 and 2: two sets of notes, X and Y, no batch
    let (rows_x, x) = mint_rows(1, 50_000, st.count);
    assert!(hand(&mut st, "step-1-mints-x", &StepInput { mints: rows_x, batch: None }, &mut height, &mut report)?);
    let (rows_y, y) = mint_rows(2, 50_000, st.count);
    assert!(hand(&mut st, "step-2-mints-y", &StepInput { mints: rows_y, batch: None }, &mut height, &mut report)?);
    let root_after_mints = st.tree.root();

    // both aggregators build on this state
    let (proofs_a, sv_a, batch_a, outs_a, _) = batch_over(&st, 3, &x, &agg[0])?;
    let (_, _, batch_b, outs_b, _) = batch_over(&st, 4, &y, &agg[1])?;
    let burns_a = batch_a.burns.clone();
    let digest_a = digest_of(&sv_a, &agg[0]);
    let fee_index_a = st.count + m as u64 + 2 * n as u64; // after A's mints and its 2n outputs

    // the blocks: A first
    let (mints_a, zero_a) = zero_mints(3, st.count);
    assert!(hand(&mut st, "step-3-aggregator-a", &StepInput { mints: mints_a, batch: Some(batch_a) }, &mut height, &mut report)?);
    let fees_a = n as u64 * 1_000;
    assert_eq!(st.tree.node(0, fee_index_a as u128), fee_note(fees_a, &agg[0], &digest_a), "A's fee note where the step put it");
    let _ = outs_a;
    // then B, built before A landed: its anchor is a past root, its nullifiers are not A's
    let (mints_b, _) = zero_mints(4, st.count);
    let count_before_b = st.count;
    let b_stood = hand(&mut st, "step-4-aggregator-b-built-before-a", &StepInput { mints: mints_b, batch: Some(batch_b) }, &mut height, &mut report)?;
    assert!(b_stood);
    assert!(st.roots.contains_key(&hk(&root_after_mints)));
    // B assumed its outputs' positions from the state it built on; A landing first moved them. A wallet
    // reads positions from the chain, as the follower does; here the maker does the same arithmetic.
    let assumed = outs_b[0].index;
    let mut outs_b = outs_b;
    for (k, o) in outs_b.iter_mut().enumerate() {
        o.index = count_before_b + m as u64 + k as u64;
        assert_eq!(st.tree.node(0, o.index as u128), note_commitment(o.value, &public_key(&o.sk), &o.rho), "B's output found at its position after A");
    }
    let line = format!("B's outputs sit {} leaves after where B assumed them when it built: positions come from the chain, not from the builder", outs_b[0].index - assumed);
    println!("{line}");
    report.push(line);
    // C bundled A's transfers again (the users' proofs are anyone's to bundle) under its own key
    let (batch_c, t_c) = aggregate(&proofs_a, &sv_a, &burns_a, &agg[2])?;
    println!("aggregator C re-bundled A's {n} transfers under its own key in {t_c:.1} s");
    let (mints_c, _) = zero_mints(5, st.count);
    let c_stood = hand(&mut st, "step-5-aggregator-c-the-same-transfers", &StepInput { mints: mints_c, batch: Some(batch_c) }, &mut height, &mut report)?;
    assert!(!c_stood);
    report.push(format!("C's aggregation of {t_c:.1} s paid nothing: the batch is refused as a whole, its fee note never exists"));

    // A spends its fee note: the first transfer takes the fee note and a zero-value note of A's own mints,
    // the others spend B's outputs
    let fee_owned = Owned { sk: agg_sk[0], value: fees_a, rho: fee_rho(&digest_a), index: fee_index_a };
    let z = &zero_a[0];
    let mut notes: Vec<Owned> = vec![fee_owned, Owned { sk: z.sk, value: z.value, rho: z.rho, index: z.index }];
    notes.extend(outs_b.into_iter().take(2 * n - 2));
    let (_, _, batch_a2, _, _) = batch_over(&st, 6, &notes, &agg[0])?;
    let (mints_a2, _) = zero_mints(6, st.count);
    assert!(hand(&mut st, "step-6-aggregator-a-spends-its-fee-note", &StepInput { mints: mints_a2, batch: Some(batch_a2) }, &mut height, &mut report)?);
    let nf = nullifier(&agg_sk[0], &fee_rho(&digest_a));
    let nf_k = (nf.elements[0].to_canonical_u64() as u128) | ((nf.elements[1].to_canonical_u64() as u128) << 64);
    assert!(st.nfs.levels[0].contains_key(&nf_k), "the fee note's nullifier is in the set");

    println!("the follower's state: {}", st.line());
    std::fs::write(format!("{dir}/race.txt"), report.join("\n") + "\n")?;
    Ok(())
}
fn hex4(x: &H) -> String {
    format!("{:016x}", x.elements[0].to_canonical_u64())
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
    let minted_out = b.add_virtual_public_input();
    let burned_out = b.add_virtual_public_input();
    let height_out = b.add_virtual_public_input();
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
    let p_minted = b.mul(cond.target, pis[18]);
    let p_burned = b.mul(cond.target, pis[19]);
    let p_height = b.mul(cond.target, pis[20]);
    // The step's block is above the last step's.
    let gap = b.sub(height_out, p_height);
    let gap = b.add_const(gap, -F::ONE);
    b.range_check(gap, 32);
    let mut minted = p_minted;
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
        minted = b.add(minted, mt[0]);
        mint_paths.push(sibs);
    }
    b.range_check(minted, 63);
    b.connect(minted, minted_out);
    let has_batch = b.add_virtual_bool_target_safe();
    let batch_proof = b.add_virtual_proof_with_pis(&agg.common);
    let batch_vd = b.constant_verifier_data(&agg.verifier_only);
    b.conditionally_verify_proof_or_dummy::<C>(has_batch, &batch_proof, &batch_vd, &agg.common)?;
    let st_t: Vec<Vec<Target>> = (0..n).map(|_| b.add_virtual_targets(25)).collect();
    let agg_t = b.add_virtual_targets(4);
    let mut dv = st_t.concat();
    dv.extend_from_slice(&agg_t);
    let digest = b.hash_n_to_hash_no_pad::<PoseidonHash>(dv);
    // Burns: each transfer's body hash opens to a value and a destination; the rest of its fee field is the fee.
    let burn_t: Vec<Vec<Target>> = (0..n).map(|_| b.add_virtual_targets(5)).collect();
    let mut fees = b.zero();
    let mut burned = b.zero();
    for (s, burn) in st_t.iter().zip(&burn_t) {
        let mut v = vec![b.constant(f(5))];
        v.extend_from_slice(burn);
        let body = b.hash_n_to_hash_no_pad::<PoseidonHash>(v);
        for k in 0..4 {
            let d = b.sub(body.elements[k], s[21 + k]);
            let z = b.mul(d, has_batch.target);
            b.assert_zero(z);
        }
        b.range_check(burn[0], 62);
        let net = b.sub(s[20], burn[0]);
        b.range_check(net, 62);
        fees = b.add(fees, net);
        burned = b.add(burned, burn[0]);
    }
    let burned = b.mul(burned, has_batch.target);
    let burned = b.add(p_burned, burned);
    b.range_check(burned, 63);
    b.connect(burned, burned_out);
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
    // The fees as one note to the aggregator's key; its rho follows from the batch.
    let fee_path = {
        let mut v = vec![b.constant(f(6))];
        v.extend_from_slice(&digest.elements);
        let rho = b.hash_n_to_hash_no_pad::<PoseidonHash>(v);
        let mut v = vec![b.constant(f(2)), fees];
        v.extend_from_slice(&agg_t);
        v.extend_from_slice(&rho.elements);
        let cm = b.hash_n_to_hash_no_pad::<PoseidonHash>(v);
        let bits = b.split_le(idx, DEPTH);
        let (r, sibs) = apply(&mut b, has_batch, root, &bits, zero_h, cm);
        root = r;
        idx = b.add(idx, has_batch.target);
        sibs
    };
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
    v.push(height_out);
    v.push(has_batch.target);
    for k in 0..4 {
        v.push(b.mul(digest.elements[k], has_batch.target));
    }
    for x in burn_t.concat() {
        v.push(b.mul(x, has_batch.target));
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
        let zero5 = vec![vec![F::ZERO; 5]; n];
        let (sv, burns, agg) = match &inp.batch {
            Some(bt) => {
                pw.set_proof_with_pis_target(&batch_proof, &bt.proof)?;
                (&bt.sv, &bt.burns, bt.agg)
            }
            None => {
                pw.set_proof_with_pis_target(&batch_proof, &dummy_batch)?;
                (&zero, &zero5, H::ZERO)
            }
        };
        pw.set_target_arr(&agg_t, &agg.elements)?;
        for i in 0..n {
            pw.set_target_arr(&burn_t[i], &burns[i])?;
        }
        for d in 0..DEPTH {
            pw.set_hash_target(fee_path[d], p.fee[d])?;
        }
        pw.set_target(minted_out, f(st.minted))?;
        pw.set_target(burned_out, f(st.burned))?;
        pw.set_target(height_out, f(st.height))?;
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
        // The block's height is the enumerator's word, as a mint's backing is.
        let height: u64 = std::fs::read_to_string(format!("{dir}/step-{s}.env.height")).ok().and_then(|x| x.trim().parse().ok()).unwrap_or(s as u64);
        let t0 = Instant::now();
        let inp = match admit(&st, &raw, height, m, n, agg) {
            Ok(i) => i,
            Err(e) => {
                println!("envelope {s} ({} bytes, {from}): skipped, {e}", raw.len());
                s += 1;
                continue;
            }
        };
        let checked = t0.elapsed().as_secs_f64() * 1000.0;
        let paths = apply_input(&mut st, &inp, height, n);
        let t0 = Instant::now();
        let proof = step.prove(witness(&inp, &paths, &st, &last)?)?;
        let secs = t0.elapsed().as_secs_f64();
        check_cyclic_proof_verifier_data(&proof, &step.verifier_only, &step.common)?;
        let what = if let Some(bt) = &inp.batch { format!("{m} mints, {n} transfers, {} burned", bt.burns.iter().map(|x| x[0].to_canonical_u64()).sum::<u64>()) } else { format!("{m} mints") };
        sizes(&format!("envelope {s} ({} bytes, {from}; checked in {checked:.0} ms): a step at height {height} with {what}; {} notes in the tree", raw.len(), st.count), &step, &proof, secs)?;
        last = Some(proof);
        last_bytes = raw;
        s += 1;
    }
    println!("the follower's state: {}", st.line());

    // Envelopes a follower does not apply.
    let refuse = |name: &str, raw: &[u8], height: u64| {
        let r = admit(&st, raw, height, m, n, agg);
        println!("{name}: {}", match &r { Err(e) => format!("skipped, {e}"), Ok(_) => "APPLIED (a bug)".to_string() });
        assert!(r.is_err());
    };
    let up = st.height + 1;
    let flip = |at: usize| {
        let mut bad = last_bytes.clone();
        bad[at] ^= 1;
        bad
    };
    let sv_at = 6 + m * 72 + 3;
    let (burn_at, agg_at) = (sv_at + n * 200, sv_at + n * 240);
    refuse("the last envelope a second time", &last_bytes, up);
    refuse("the last envelope in a block not above the last step's", &last_bytes, st.height);
    refuse("with one bit of an output commitment changed", &flip(sv_at + 12 * 8), up);
    refuse("with its burn raised by one unit", &flip(burn_at), up);
    refuse("with its burn sent elsewhere", &flip(burn_at + 8), up);
    refuse("with another aggregator's key in place of its own", &flip(agg_at), up);
    refuse("with one bit of its proof changed", &flip(last_bytes.len() - 40), up);
    // And the step itself has no proof for the replay, whatever the follower's check says.
    {
        let inp = read_input(&last_bytes, m, n, agg)?;
        let mut st2 = st.copy();
        let paths = apply_input(&mut st2, &inp, up, n);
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
    assert_eq!(p2.public_inputs[18].to_canonical_u64(), st.minted);
    assert_eq!(p2.public_inputs[19].to_canonical_u64(), st.burned);
    assert_eq!(p2.public_inputs[20].to_canonical_u64(), st.height);
    assert_eq!(p2.public_inputs[4..8], st.tree.root().elements);
    println!("the client's proof carries the follower's state; query-phase bits {} (conjecture) / {} (Johnson radius)", rate_bits * queries + pow as usize, rate_bits * queries / 2 + pow as usize);
    Ok(())
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("make") => make(&a),
        Some("follow") => follow(&a),
        Some("race") => race(&a),
        _ => Err(anyhow!("make, follow or race")),
    }
}
