// The hash-only 2-in-2-out transfer relation with what a wallet needs around it:
// a key that sees without spending, a commitment that hides, and a note the
// recipient learns through ML-KEM-768 (FIPS 203). Backs docs/POST-QUANTUM.md §4.1b.
// An experiment: the relation is this file's, not the product's; the keys and
// the encapsulation randomness below come from a toy generator.
//
// Placed as circuit-prover/examples/sb_note.rs of Plonky3-recursion at 3a69ba6,
// with `ml-kem = { version = "=0.3.8", features = ["hazmat"] }` among the crate's
// dev-dependencies (see README.md beside this file).
//
//   auth = H(5, s), nk = H(6, s)       s spends; (auth, nk) and the KEM key see
//   pk   = H(1, auth, nk)              the address's hash half
//   seed                               from the KEM's shared secret, outside the circuit
//   rcm  = H(7, seed)                  the commitment's randomness
//   pad  = H(8, seed, rho)             one limb of it masks the value
//   cm   = H((2, v_lo, v_hi), pk, rho, rcm)
//   nf   = H(3, nk, rho)
//   rho'_j = H(4, nf_1, nf_2, j)
//   cv_j = (v_lo, v_hi, 0, 0) + pad[0]   public: the value under the pad
// Public: the anchor, two nullifiers, two commitments, the fee, a body hash, two cv.
// The relation proves that whoever learns seed learns the note; that the KEM
// ciphertext carries seed to the recipient's key it does not prove.
use std::error::Error;
use std::time::Instant;

use p3_circuit::ops::{
    NpoPrivateData, NpoTypeId, Poseidon2Config, Poseidon2PermPrivateData, generate_poseidon2_trace,
    generate_recompose_trace,
};
use p3_circuit::statement::StatementSchema;
use p3_circuit::{CircuitBuilder, ExprId, NonPrimitiveOpId, StatementExport};
use p3_circuit_prover::batch_stark_prover::{
    poseidon2_air_builders, recompose_air_builders,
};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::config::KoalaBearConfig;
use p3_circuit_prover::{
    BatchStarkProver, ConstraintProfile, Poseidon2Preprocessor, RecomposePreprocessor,
    StatementAirBuilder, StatementPreprocessor, StatementProver, TablePacking, config,
};
use p3_field::extension::BinomialExtensionField;
use ml_kem::{B32, Ciphertext, Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport, MlKem768, Seed};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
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
    rcm: [ExprId; 2],
    dirs: Vec<ExprId>,
    path_ops: Vec<NonPrimitiveOpId>,
}
struct Out {
    value: [ExprId; 2],
    pk: [ExprId; 2],
    seed: [ExprId; 2],
}
struct Relation {
    ins: Vec<In>,
    outs: Vec<Out>,
    carry: [ExprId; 2],
    /// The 16 public inputs in order: the statement the verifier is handed.
    public: Vec<ExprId>,
    schema: StatementSchema,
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
    rcm: &[ExprId; 2],
) -> Result<[ExprId; 2], Box<dyn Error>> {
    let tag = b.alloc_const(e(2), "tag");
    let zero = b.alloc_const(E::ZERO, "0");
    let head = b.recompose_base_coeffs_to_ext::<Base>(&[tag, value[0], value[1], zero])?;
    let o = b.add_hash_slice(&CFG, &[head, pk[0], pk[1], rho[0], rho[1], rcm[0], rcm[1]], true)?;
    Ok([o[0], o[1]])
}
fn cm_of(perm: &Perm, value: u64, pk: &Digest, rho: &Digest, rcm: &Digest) -> Digest {
    let mask = (1u64 << LIMB_BITS) - 1;
    let head = E::from_basis_coefficients_slice(&[
        Base::from_u64(2),
        Base::from_u64(value & mask),
        Base::from_u64(value >> LIMB_BITS),
        Base::ZERO,
    ])
    .unwrap();
    h(perm, &[head, pk[0], pk[1], rho[0], rho[1], rcm[0], rcm[1]])
}
fn limb(b: &mut CircuitBuilder<E>) -> Result<ExprId, Box<dyn Error>> {
    let x = b.alloc_private_input("value limb");
    b.decompose_to_bits::<Base>(x, LIMB_BITS)?;
    Ok(x)
}

/// Public inputs, in order: anchor (2), nf_1 (2), nf_2 (2), cm_1 (2), cm_2 (2),
/// fee (2 limbs), body (2), cv_1, cv_2 (one limb each). Private inputs are allocated in the order `witness` gives them.
fn relation(b: &mut CircuitBuilder<E>) -> Result<Relation, Box<dyn Error>> {
    let anchor = [b.public_input(), b.public_input()];
    let nf_pub: Vec<[ExprId; 2]> = (0..2).map(|_| [b.public_input(), b.public_input()]).collect();
    let cm_pub: Vec<[ExprId; 2]> = (0..2).map(|_| [b.public_input(), b.public_input()]).collect();
    let fee = [b.public_input(), b.public_input()];
    for f in fee {
        b.decompose_to_bits::<Base>(f, LIMB_BITS)?;
    }
    let _body = [b.public_input(), b.public_input()];
    let cv_pub = [b.public_input(), b.public_input()];
    let mut public: Vec<ExprId> = anchor.to_vec();
    public.extend(nf_pub.iter().flatten());
    public.extend(cm_pub.iter().flatten());
    public.extend(fee);
    public.extend(_body);
    public.extend(cv_pub);
    let exports: Vec<StatementExport> = public.iter().map(|&x| StatementExport::Extension(x)).collect();
    let schema = b.set_statement_exports::<Base>(&exports)?;

    let mut ins = Vec::new();
    let mut nfs = Vec::new();
    for i in 0..2 {
        let sk = secret(b, "sk");
        let value = [limb(b)?, limb(b)?];
        let rho = secret(b, "rho");
        let rcm = secret(b, "rcm");
        let auth = hash_t(b, 5, &[&sk])?;
        let nk = hash_t(b, 6, &[&sk])?;
        let pk = hash_t(b, 1, &[&auth, &nk])?;
        let cm = commit(b, &value, &pk, &rho, &rcm)?;
        let nf = hash_t(b, 3, &[&nk, &rho])?;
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
        ins.push(In { sk, value, rho, rcm, dirs, path_ops });
    }
    let mut outs = Vec::new();
    for j in 0..2 {
        let value = [limb(b)?, limb(b)?];
        let pk = secret(b, "pk");
        let jc = b.alloc_const(e(j as u64), "j");
        let rho = hash_t(b, 4, &[&nfs[0], &nfs[1], &[jc]])?;
        let seed = secret(b, "seed");
        let rcm = hash_t(b, 7, &[&seed])?;
        let pad = hash_t(b, 8, &[&seed, &rho])?;
        let cm = commit(b, &value, &pk, &rho, &rcm)?;
        b.connect(cm[0], cm_pub[j][0]);
        b.connect(cm[1], cm_pub[j][1]);
        let zero = b.alloc_const(E::ZERO, "0");
        let v = b.recompose_base_coeffs_to_ext::<Base>(&[value[0], value[1], zero, zero])?;
        let cv = b.add(v, pad[0]);
        b.connect(cv, cv_pub[j]);
        outs.push(Out { value, pk, seed });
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
    Ok(Relation { ins, outs, carry: [c0, c1], public, schema })
}

// ---- keys, addresses and the note's delivery, outside the circuit ----

/// A toy byte generator for keys and encapsulation randomness: an experiment's, not a wallet's.
struct Toy(u64);
impl Toy {
    fn fill<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for b in out.iter_mut() {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0 >> 24) as u8;
        }
        out
    }
}
/// Bytes as limbs: three bytes an element, four elements a limb.
fn pack(bytes: &[u8]) -> Vec<E> {
    let els: Vec<Base> = bytes
        .chunks(3)
        .map(|c| Base::from_u64(c.iter().rev().fold(0u64, |a, &x| a << 8 | x as u64)))
        .collect();
    els.chunks(4)
        .map(|c| {
            let mut a = [Base::ZERO; 4];
            a[..c.len()].copy_from_slice(c);
            E::from_basis_coefficients_slice(&a).unwrap()
        })
        .collect()
}
/// The seed of a note from the KEM's 32-byte shared secret.
fn seed_of(perm: &Perm, shared: &[u8]) -> Digest {
    h(perm, &tagged(9, &[&pack(shared)]))
}
/// The body hash: both ciphertexts and both masked values, under a tag and their length.
fn body_of(perm: &Perm, cts: &[Vec<u8>], cvs: &[E]) -> Digest {
    let mut v = vec![e(11), e(cts.len() as u64), e(cts[0].len() as u64)];
    for ct in cts {
        v.extend(pack(ct));
    }
    v.extend_from_slice(cvs);
    h(perm, &v)
}
/// What spends.
struct Wallet {
    s: Digest,
    dk: DecapsulationKey768,
}
/// What sees: incoming notes through `dk`, their spending through `nk`. It cannot spend.
struct View {
    auth: Digest,
    nk: Digest,
    dk: DecapsulationKey768,
}
/// What a payer is given: 1 184 bytes of KEM key and one digest.
#[derive(Clone)]
struct Address {
    ek: EncapsulationKey768,
    pk: Digest,
}
impl Wallet {
    fn new(perm: &Perm, toy: &mut Toy, n: u64) -> Self {
        Wallet { s: h(perm, &[e(100), e(n)]), dk: DecapsulationKey768::from_seed(Seed::from(toy.fill::<64>())) }
    }
    fn view(&self, perm: &Perm) -> View {
        View {
            auth: h(perm, &tagged(5, &[&self.s])),
            nk: h(perm, &tagged(6, &[&self.s])),
            dk: self.dk.clone(),
        }
    }
}
impl View {
    fn pk(&self, perm: &Perm) -> Digest {
        h(perm, &tagged(1, &[&self.auth, &self.nk]))
    }
    fn address(&self, perm: &Perm) -> Address {
        Address { ek: self.dk.encapsulation_key().clone(), pk: self.pk(perm) }
    }
    /// One output of a transfer, tried against this key: one decapsulation and four
    /// hashes. ML-KEM never refuses a ciphertext (it answers a wrong one with a
    /// pseudorandom secret), so the test is the commitment.
    fn scan(&self, perm: &Perm, ct: &Ciphertext<MlKem768>, cv: E, cm: &Digest, rho: &Digest) -> Option<u64> {
        let shared = self.dk.decapsulate(ct);
        let seed = seed_of(perm, shared.as_slice());
        let value = open_value(cv - h(perm, &tagged(8, &[&seed, rho]))[0])?;
        let rcm = h(perm, &tagged(7, &[&seed]));
        (cm_of(perm, value, &self.pk(perm), rho, &rcm) == *cm).then_some(value)
    }
}
fn open_value(x: E) -> Option<u64> {
    let c: &[Base] = x.as_basis_coefficients_slice();
    if c[2] != Base::ZERO || c[3] != Base::ZERO {
        return None;
    }
    let (lo, hi) = (c[0].as_canonical_u32() as u64, c[1].as_canonical_u32() as u64);
    (lo < 1 << LIMB_BITS && hi < 1 << LIMB_BITS).then_some(lo | hi << LIMB_BITS)
}
/// A payer's disclosure of one output to a third party: the encapsulation's 32
/// bytes, the address and the value. Encapsulation is a function of the key and
/// those bytes, so anyone repeats it and compares with what the chain holds.
fn disclosed(perm: &Perm, m: &[u8; 32], to: &Address, value: u64, ct: &Ciphertext<MlKem768>, cv: E, cm: &Digest, rho: &Digest) -> bool {
    let (ct2, shared) = to.ek.encapsulate_deterministic(&B32::from(*m));
    let seed = seed_of(perm, shared.as_slice());
    ct2 == *ct
        && cv - h(perm, &tagged(8, &[&seed, rho]))[0] == split_limb(value)
        && cm_of(perm, value, &to.pk, rho, &h(perm, &tagged(7, &[&seed]))) == *cm
}
fn split_limb(value: u64) -> E {
    let v = split(value);
    E::from_basis_coefficients_slice(&[
        v[0].as_basis_coefficients_slice()[0],
        v[1].as_basis_coefficients_slice()[0],
        Base::ZERO,
        Base::ZERO,
    ])
    .unwrap()
}

// ---- a witness: two notes of wallet A in a tree that holds only them; one output
// to wallet B's address, the change to A's own ----

struct Witness {
    public: Vec<E>,
    private: Vec<E>,
    siblings: Vec<Vec<Digest>>,
    a: Wallet,
    b: Wallet,
    cts: Vec<Ciphertext<MlKem768>>,
    ms: Vec<[u8; 32]>,
    cvs: Vec<E>,
    out_cms: Vec<Digest>,
    out_rhos: Vec<Digest>,
    out_values: [u64; 2],
    in_rhos: [Digest; 2],
    nfs: Vec<Digest>,
    body: Digest,
}

fn witness(perm: &Perm, seed: u64, tamper: bool, tamper_cv: bool) -> Witness {
    let d = |a: u64, c: u64| -> Digest { h(perm, &[e(seed), e(a), e(c)]) };
    let mut toy = Toy(0x9e37_79b9_7f4a_7c15 ^ seed);
    let (a, bw) = (Wallet::new(perm, &mut toy, 1), Wallet::new(perm, &mut toy, 2));
    let (va, vb) = (a.view(perm), bw.view(perm));
    let rhos = [d(11, 0), d(11, 1)];
    let rcms = [h(perm, &tagged(7, &[&d(14, 0)])), h(perm, &tagged(7, &[&d(14, 1)]))];
    let values = [700_000_000_000u64 + seed, 41_000_000_123];
    let fee = 1_000u64;
    let out_values = [5_000_000_000u64, values[0] + values[1] - fee - 5_000_000_000];
    let claimed = [out_values[0] + tamper as u64, out_values[1]];
    let pk_a = va.pk(perm);
    let cms: Vec<Digest> = (0..2).map(|i| cm_of(perm, values[i], &pk_a, &rhos[i], &rcms[i])).collect();
    let nfs: Vec<Digest> = (0..2).map(|i| h(perm, &tagged(3, &[&va.nk, &rhos[i]]))).collect();
    // The tree: leaves 0 and 1 are the two notes, every other leaf is zero.
    let mut empty = vec![[E::ZERO; 2]];
    for l in 0..DEPTH {
        empty.push(two(perm, &empty[l], &empty[l]));
    }
    let mut anchor = two(perm, &cms[0], &cms[1]);
    for l in 1..DEPTH {
        anchor = two(perm, &anchor, &empty[l]);
    }
    let to = [vb.address(perm), va.address(perm)];
    let (mut cts, mut ms, mut seeds, mut cvs, mut out_cms, mut out_rhos) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for j in 0..2 {
        let m = toy.fill::<32>();
        let (ct, shared) = to[j].ek.encapsulate_deterministic(&B32::from(m));
        let sd = seed_of(perm, shared.as_slice());
        let rho = h(perm, &tagged(4, &[&nfs[0], &nfs[1], &[e(j as u64)]]));
        let rcm = h(perm, &tagged(7, &[&sd]));
        let pad = h(perm, &tagged(8, &[&sd, &rho]));
        cvs.push(split_limb(claimed[j]) + pad[0] + if tamper_cv && j == 0 { E::ONE } else { E::ZERO });
        out_cms.push(cm_of(perm, claimed[j], &to[j].pk, &rho, &rcm));
        out_rhos.push(rho);
        cts.push(ct);
        ms.push(m);
        seeds.push(sd);
    }
    let body = body_of(perm, &cts.iter().map(|c| c.as_slice().to_vec()).collect::<Vec<_>>(), &cvs);

    let mut public = anchor.to_vec();
    public.extend(nfs.iter().flatten());
    public.extend(out_cms.iter().flatten());
    public.extend(split(fee));
    public.extend(body);
    public.extend(cvs.iter());

    let mut private = Vec::new();
    let mut siblings = Vec::new();
    for i in 0..2 {
        private.extend(a.s);
        private.extend(split(values[i]));
        private.extend(rhos[i]);
        private.extend(rcms[i]);
        private.push(e(i as u64));
        private.extend(std::iter::repeat_n(E::ZERO, DEPTH - 1));
        let mut s = vec![cms[1 - i]];
        s.extend(empty[1..DEPTH].iter().copied());
        siblings.push(s);
    }
    for j in 0..2 {
        private.extend(split(claimed[j]));
        private.extend(to[j].pk);
        private.extend(seeds[j]);
    }
    // The carry of the low limbs.
    let low = |v: u64| (v & ((1 << LIMB_BITS) - 1)) as i64;
    let k = (low(values[0]) + low(values[1]) - low(claimed[0]) - low(claimed[1]) - low(fee)) >> LIMB_BITS;
    let k2 = (k + 2) as u64;
    private.push(e(k2 & 1));
    private.push(e(k2 >> 1));
    Witness { public, private, siblings, a, b: bw, cts, ms, cvs, out_cms, out_rhos, out_values, in_rhos: rhos, nfs, body }
}

fn main() -> Result<(), Box<dyn Error>> {
    let tamper = std::env::args().any(|a| a == "tamper");
    let tamper_cv = std::env::args().any(|a| a == "tamper-cv");
    let perm = default_koalabear_poseidon2_16();

    let t = Instant::now();
    let mut builder = CircuitBuilder::<E>::new();
    builder.enable_poseidon2_perm::<KoalaBearD4Width16, _>(
        generate_poseidon2_trace::<E, KoalaBearD4Width16>,
        perm.clone(),
    );
    builder.enable_recompose::<Base>(generate_recompose_trace::<Base, E>);
    let rel = relation(&mut builder)?;
    let _ = (&rel.ins[0].sk, &rel.ins[0].rho, &rel.ins[0].rcm, &rel.ins[0].dirs, &rel.outs[0].pk, &rel.outs[0].seed, &rel.carry);
    let circuit = builder.build()?;
    println!("circuit built in {:.2} s", t.elapsed().as_secs_f64());

    // The Statement table binds the 16 public inputs to the proof: the verifier is
    // handed the statement and refuses any other (the review of v2.62; before it the
    // demo verified without a statement, and every refusal was the runner's).
    let t = Instant::now();
    let schema = rel.schema.clone();
    let table_packing = TablePacking::new(4, 4);
    let stark_config = config::koala_bear();
    let npo_prep: Vec<Box<dyn NpoPreprocessor<Base>>> = vec![
        Box::new(Poseidon2Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut air_builders: Vec<Box<dyn NpoAirBuilder<KoalaBearConfig, 4>>> = poseidon2_air_builders::<_, 4>();
    air_builders.extend(recompose_air_builders(1, true));
    air_builders.push(Box::new(StatementAirBuilder::<4>::new(schema.clone())));
    let mut prover = BatchStarkProver::new(stark_config).with_table_packing(table_packing);
    prover.register_poseidon2_table::<4>(CFG);
    prover.register_recompose_table::<4>(true);
    prover.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
    let prepared = prover.prepare_circuit::<E, 4>(&circuit, &npo_prep, &air_builders, ConstraintProfile::Standard)?;
    let verifier = prepared.verifier();
    println!("keys in {:.2} s", t.elapsed().as_secs_f64());

    let w = witness(&perm, 7, tamper, tamper_cv);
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
    let proof = prepared.prove(&traces)?;
    let secs = t.elapsed().as_secs_f64();
    let bytes = postcard::to_allocvec(&proof)?.len();
    println!("proved in {secs:.2} s; proof {bytes} bytes");

    // The statement as the library flattens it: four coefficients a limb.
    let statement = flat(&w.public);
    assert_eq!(statement.len(), 4 * rel.public.len());
    let t = Instant::now();
    verifier.verify(&proof, &statement)?;
    println!("verified against its statement in {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
    // The same proof against a changed statement: one coefficient of a nullifier,
    // of an output's cv, of the fee. Each must be refused by the verifier, not the runner.
    for (name, at) in [("nullifier 1", 2 * 4), ("cv of output 0", 14 * 4), ("fee", 10 * 4)] {
        let mut other = statement.clone();
        other[at] += Base::ONE;
        match verifier.verify(&proof, &other) {
            Err(err) => println!("a statement with another {name}: refused ({err})"),
            Ok(()) => return Err(format!("a statement with another {name} was accepted").into()),
        }
    }

    // ---- what the wallets see ----
    let (va, vb) = (w.a.view(&perm), w.b.view(&perm));
    let (addr_a, addr_b) = (va.address(&perm), vb.address(&perm));
    println!(
        "an address: {} bytes of ML-KEM-768 key and a digest of 8 field elements; an output carries a ciphertext of {} bytes and one limb for the value",
        addr_b.ek.to_bytes().len(),
        w.cts[0].len()
    );
    let see = |v: &View, j: usize| v.scan(&perm, &w.cts[j], w.cvs[j], &w.out_cms[j], &w.out_rhos[j]);
    println!(
        "scan: B on output 0: {:?} (sent {}); A on output 1: {:?} (sent {}); B on output 1: {:?}; A on output 0: {:?}",
        see(&vb, 0), w.out_values[0], see(&va, 1), w.out_values[1], see(&vb, 1), see(&va, 0)
    );
    let mut bent = w.cts[0].clone();
    bent[100] ^= 1;
    let body2 = body_of(&perm, &[bent.as_slice().to_vec(), w.cts[1].as_slice().to_vec()], &w.cvs);
    println!(
        "one bit of ciphertext 0 flipped: B finds {:?}; the body hash still the proof's: {}",
        vb.scan(&perm, &bent, w.cvs[0], &w.out_cms[0], &w.out_rhos[0]),
        body2 == w.body
    );
    let seen: Vec<bool> = (0..2).map(|i| h(&perm, &tagged(3, &[&va.nk, &w.in_rhos[i]])) == w.nfs[i]).collect();
    println!("A's viewing key (auth, nk, KEM key; not s) names the nullifiers of the two notes spent: {seen:?}");
    let ok = disclosed(&perm, &w.ms[0], &addr_b, w.out_values[0], &w.cts[0], w.cvs[0], &w.out_cms[0], &w.out_rhos[0]);
    let other_m = disclosed(&perm, &w.ms[1], &addr_b, w.out_values[0], &w.cts[0], w.cvs[0], &w.out_cms[0], &w.out_rhos[0]);
    let other_v = disclosed(&perm, &w.ms[0], &addr_b, w.out_values[0] + 1, &w.cts[0], w.cvs[0], &w.out_cms[0], &w.out_rhos[0]);
    let other_to = disclosed(&perm, &w.ms[0], &addr_a, w.out_values[0], &w.cts[0], w.cvs[0], &w.out_cms[0], &w.out_rhos[0]);
    println!(
        "the payer's disclosure of output 0 (32 bytes, the address, the value): accepted: {ok}; with other bytes: {other_m}; another value: {other_v}; another address: {other_to}"
    );
    // The cost of scanning: outputs that are not this wallet's.
    let n = 2000usize;
    let mut toy = Toy(77);
    let foreign: Vec<Ciphertext<MlKem768>> =
        (0..n).map(|_| addr_a.ek.encapsulate_deterministic(&B32::from(toy.fill::<32>())).0).collect();
    let t = Instant::now();
    let hits = foreign.iter().filter(|ct| vb.scan(&perm, ct, w.cvs[0], &w.out_cms[0], &w.out_rhos[0]).is_some()).count();
    println!(
        "scanning {n} outputs of others with one key: {:.1} microseconds an output, {hits} taken for its own",
        t.elapsed().as_secs_f64() * 1e6 / n as f64
    );
    Ok(())
}
