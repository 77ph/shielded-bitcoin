//! The proof transcript of `PROFILE-A.md` §1.1 as a gadget: the same duplex
//! Poseidon sponge, driven through `halo2_gadgets`' `Pow5Chip`, squeezing
//! 128-bit challenges as constrained cells. A circuit over the commitment
//! curve's base field that absorbs the elements of a proof in the
//! verifier's order obtains exactly the challenges the native verifier
//! derives (`native.rs`), which is the first requirement of verifying such
//! a proof in-circuit. Generic over the field: `Fq` for the family's
//! Vesta-committed proofs, `Fp` for the recursion's Pallas-committed ones.
//!
//! Rule (as the native sponge): state `[s0, s1, s2]` with `s2 =
//! T_TRANSCRIPT`; absorb stores into a pending rate slot, permuting first
//! when both slots are taken; squeeze adds the pending slots (zero for an
//! empty one), permutes, clears them and returns `s0`; the challenge is
//! `s0 mod 2^128`, constrained by `s0 = c + 2^128 h` as the *canonical*
//! decomposition of `s0`: `c < 2^128`, and either `h < 2^126`, or
//! `h = 2^126` and `c < p mod 2^128` (both Pasta base fields have
//! `p >> 128 = 2^126`), through the 10-bit lookup table. `c < 2^128` and
//! `h < 2^127` alone would admit a second pair, `(c + p mod 2^128, h +
//! 2^126)`, and with it a challenge that is not the native verifier's.

use std::iter;

use ff::{FromUniformBytes, PrimeFieldBits};
use halo2_gadgets::poseidon::primitives::{Absorbing, Domain, P128Pow5T3, Spec, State};
use halo2_gadgets::poseidon::{
    PaddedWord, PoseidonInstructions, PoseidonSpongeInstructions, Pow5Chip, Pow5Config,
};
use halo2_proofs::circuit::{AssignedCell, Layouter, Value};
use halo2_proofs::plonk::{
    Advice, Column, ConstraintSystem, Constraints, Error, Expression, Selector, TableColumn,
};
use halo2_proofs::poly::Rotation;
use vesta_ecc::utilities::lookup_range_check::{LookupRangeCheck, LookupRangeCheckConfig};

pub use crate::native::tag;
pub use sba_primitives::poseidon_fq::Fq;

type Cell<F> = AssignedCell<F, F>;
/// A squeezed element and its two limbs: `(s0, c, h)`, `s0 = c + 2^128 h`.
pub type Split<F> = (Cell<F>, Cell<F>, Cell<F>);

/// `p mod 2^128` of the field, with the check the split rests on: `p >> 128
/// = 2^126` (true of both Pasta base fields).
fn p_lo<F: TranscriptField>() -> u128 {
    let m = F::MODULUS.trim_start_matches("0x");
    assert_eq!(m.len(), 64, "a 255-bit modulus");
    assert_eq!(
        &m[..32],
        "40000000000000000000000000000000",
        "p >> 128 = 2^126"
    );
    u128::from_str_radix(&m[32..], 16).expect("hex")
}

fn two_128<F: TranscriptField>() -> F {
    F::from_u128(1u128 << 64).square()
}

fn two_126<F: TranscriptField>() -> F {
    F::from_u128(1u128 << 126)
}
type Chip<F> = Pow5Chip<F, 3, 2>;

/// The fields the gadget runs over.
pub trait TranscriptField:
    FromUniformBytes<64> + PrimeFieldBits + Ord + crate::native::PoseidonField
{
}
impl TranscriptField for pasta_curves::pallas::Base {}
impl TranscriptField for pasta_curves::vesta::Base {}

/// The sponge domain: capacity initialised to the transcript tag, no padding
/// (the protocol fixes every message's length).
#[derive(Clone, Copy, Debug)]
pub struct TranscriptDomain;

impl<F: TranscriptField> Domain<F, 2> for TranscriptDomain {
    type Padding = iter::Empty<F>;

    fn name() -> String {
        "sb-a/v1/transcript".into()
    }

    fn initial_capacity_element() -> F {
        tag()
    }

    fn padding(_input_len: usize) -> Self::Padding {
        iter::empty()
    }
}

#[derive(Clone, Debug)]
pub struct TranscriptConfig<F: TranscriptField> {
    pub poseidon: Pow5Config<F, 3, 2>,
    /// The gadget's own 10-bit range check (its running sums in one
    /// advice column, the table shared with the rest of the circuit).
    pub range: LookupRangeCheckConfig<F, 10>,
    /// `[s0, c, h]` of the challenge split on one row; below it the
    /// canonicity witnesses `[e, inv, h − e]` and, on a third row,
    /// `c + e (2^128 − p mod 2^128)`.
    pub split: [Column<Advice>; 3],
    q_split: Selector,
    /// The 10-bit table the range checks look up (shared or own).
    pub table: TableColumn,
}

impl<F: TranscriptField> TranscriptConfig<F> {
    /// `split`: three columns for the split gate (any, equality-enabled);
    /// `running_sum`: one equality-enabled column for the range checks;
    /// `poseidon` configured by the caller (it is shared with the rest of
    /// a verifier circuit).
    pub fn configure(
        meta: &mut ConstraintSystem<F>,
        poseidon: Pow5Config<F, 3, 2>,
        running_sum: Column<Advice>,
        table_idx: TableColumn,
        split: [Column<Advice>; 3],
    ) -> Self {
        let range = LookupRangeCheckConfig::<F, 10>::configure(meta, running_sum, table_idx);
        let q_split = meta.selector();
        // s0 = c + 2^128 h, and the pair is the canonical one: e = [h =
        // 2^126] (boolean, forced both ways through inv), h − e and c + e
        // (2^128 − p_lo) are the cells the range checks below bound by
        // 2^126 and 2^128 — so either h < 2^126, or h = 2^126 and c < p_lo.
        // Three rows, the selector on the middle one: the queries are at
        // the rotations −1, 0, 1, the ones the recursive verifier of this
        // circuit knows (`fieldside_body::rot_of`); a rotation of 2 would
        // not be.
        let gap = two_128::<F>() - F::from_u128(p_lo::<F>());
        meta.create_gate("s0 = c + 2^128 h, canonical", |m| {
            let q = m.query_selector(q_split);
            let s0 = m.query_advice(split[0], Rotation::prev());
            let c = m.query_advice(split[1], Rotation::prev());
            let h = m.query_advice(split[2], Rotation::prev());
            let e = m.query_advice(split[0], Rotation::cur());
            let inv = m.query_advice(split[1], Rotation::cur());
            let hm = m.query_advice(split[2], Rotation::cur());
            let cp = m.query_advice(split[0], Rotation::next());
            let one = Expression::Constant(F::ONE);
            let d = h.clone() - Expression::Constant(two_126::<F>());
            Constraints::with_selector(
                q,
                [
                    (
                        "split",
                        s0 - c.clone() - h.clone() * Expression::Constant(two_128::<F>()),
                    ),
                    ("e boolean", e.clone() * (one.clone() - e.clone())),
                    ("e ⇒ h = 2^126", d.clone() * e.clone()),
                    ("h = 2^126 ⇒ e", d * inv - (one - e.clone())),
                    ("h − e", hm - (h - e.clone())),
                    (
                        "c + e (2^128 − p_lo)",
                        cp - (c + e * Expression::Constant(gap)),
                    ),
                ],
            )
        });
        TranscriptConfig {
            poseidon,
            range,
            split,
            q_split,
            table: table_idx,
        }
    }

    /// Fill the 10-bit table (once per circuit, by whoever owns it).
    pub fn assign_table(&self, layouter: &mut impl Layouter<F>) -> Result<(), Error> {
        layouter.assign_table(
            || "10-bit table",
            |mut t| {
                for i in 0..(1 << 10) {
                    t.assign_cell(|| "idx", self.table, i, || Value::known(F::from(i as u64)))?;
                }
                Ok(())
            },
        )
    }

    /// `v < 2^(10·words + short)`: `words` 10-bit words through the table
    /// and a `short`-bit remainder (`0 < short < 10`).
    pub fn check(
        &self,
        layouter: &mut impl Layouter<F>,
        v: &Cell<F>,
        words: usize,
        short: usize,
    ) -> Result<(), Error> {
        let zs = self
            .range
            .copy_check(layouter.namespace(|| "words"), v.clone(), words, false)?;
        self.range
            .copy_short_check(layouter.namespace(|| "short"), zs[words].clone(), short)
    }

    /// `v < 2^128`: twelve words and an 8-bit remainder.
    pub fn check_128(&self, layouter: &mut impl Layouter<F>, v: &Cell<F>) -> Result<(), Error> {
        self.check(layouter, v, 12, 8)
    }

    /// The canonical split of a cell: `(c, h)` with `s0 = c + 2^128 h`,
    /// `c < 2^128`, and `h < 2^126` or `h = 2^126 ∧ c < p mod 2^128` — the
    /// one pair of integers below `2^128` and `2^126 + 1` the element has.
    pub fn split(
        &self,
        layouter: &mut impl Layouter<F>,
        s0: &Cell<F>,
    ) -> Result<(Cell<F>, Cell<F>), Error> {
        self.split_with(layouter, s0, None)
    }

    /// [`Self::split`] with the pair given instead of computed (tests: the
    /// constraints must refuse every pair but the canonical one).
    fn split_with(
        &self,
        layouter: &mut impl Layouter<F>,
        s0: &Cell<F>,
        pair: Option<(F, F)>,
    ) -> Result<(Cell<F>, Cell<F>), Error> {
        let (cv, hv) = match pair {
            Some((c, h)) => (Value::known(c), Value::known(h)),
            None => s0
                .value()
                .map(|v| {
                    let repr = v.to_repr();
                    let mut lo = F::Repr::default();
                    lo.as_mut()[..16].copy_from_slice(&repr.as_ref()[..16]);
                    let mut hi = F::Repr::default();
                    hi.as_mut()[..16].copy_from_slice(&repr.as_ref()[16..]);
                    (F::from_repr(lo).unwrap(), F::from_repr(hi).unwrap())
                })
                .unzip(),
        };
        let gap = two_128::<F>() - F::from_u128(p_lo::<F>());
        let ev = hv.map(|h| if h == two_126::<F>() { F::ONE } else { F::ZERO });
        let invv = hv.map(|h| (h - two_126::<F>()).invert().unwrap_or(F::ZERO));
        let hmv = hv.zip(ev).map(|(h, e)| h - e);
        let cpv = cv.zip(ev).map(|(c, e)| c + e * gap);
        let (c, h, hm, cp) = layouter.assign_region(
            || "challenge split",
            |mut r| {
                // the gate looks one row up and one down from the selector
                self.q_split.enable(&mut r, 1)?;
                s0.copy_advice(|| "s0", &mut r, self.split[0], 0)?;
                let c = r.assign_advice(|| "c", self.split[1], 0, || cv)?;
                let h = r.assign_advice(|| "h", self.split[2], 0, || hv)?;
                r.assign_advice(|| "e", self.split[0], 1, || ev)?;
                r.assign_advice(|| "inv", self.split[1], 1, || invv)?;
                let hm = r.assign_advice(|| "h − e", self.split[2], 1, || hmv)?;
                let cp = r.assign_advice(|| "c + e gap", self.split[0], 2, || cpv)?;
                Ok((c, h, hm, cp))
            },
        )?;
        // c < 2^128
        self.check_128(layouter, &c)?;
        // h − e < 2^126: twelve words and a 6-bit remainder
        self.check(layouter, &hm, 12, 6)?;
        // c + e (2^128 − p_lo) < 2^128: with e, c < p_lo
        self.check_128(layouter, &cp)?;
        Ok((c, h))
    }
}

/// The sponge in the circuit.
pub struct Transcript<'c, F: TranscriptField>
where
    P128Pow5T3: Spec<F, 3, 2>,
{
    cfg: &'c TranscriptConfig<F>,
    chip: Chip<F>,
    state: State<<Chip<F> as PoseidonInstructions<F, P128Pow5T3, 3, 2>>::Word, 3>,
    pending: Vec<Cell<F>>,
    /// Permutations performed (for the measurement).
    pub permutations: usize,
}

impl<'c, F: TranscriptField> Transcript<'c, F>
where
    P128Pow5T3: Spec<F, 3, 2>,
{
    pub fn new(
        cfg: &'c TranscriptConfig<F>,
        layouter: &mut impl Layouter<F>,
    ) -> Result<Self, Error> {
        let chip = Pow5Chip::construct(cfg.poseidon.clone());
        let state = <Chip<F> as PoseidonSpongeInstructions<
            F,
            P128Pow5T3,
            TranscriptDomain,
            3,
            2,
        >>::initial_state(&chip, layouter)?;
        Ok(Transcript {
            cfg,
            chip,
            state,
            pending: Vec::with_capacity(2),
            permutations: 0,
        })
    }

    fn flush(&mut self, layouter: &mut impl Layouter<F>) -> Result<(), Error> {
        if !self.pending.is_empty() {
            let mut input = Absorbing::<PaddedWord<F>, 2>::init_empty();
            let n = self.pending.len();
            for cell in self.pending.drain(..) {
                if input.absorb(PaddedWord::Message(cell)).is_err() {
                    panic!("at most two pending");
                }
            }
            for _ in n..2 {
                if input.absorb(PaddedWord::Padding(F::ZERO)).is_err() {
                    panic!("fits");
                }
            }
            self.state = <Chip<F> as PoseidonSpongeInstructions<
                F,
                P128Pow5T3,
                TranscriptDomain,
                3,
                2,
            >>::add_input(&self.chip, layouter, &self.state, &input)?;
        }
        self.state = <Chip<F> as PoseidonInstructions<F, P128Pow5T3, 3, 2>>::permute(
            &self.chip,
            layouter,
            &self.state,
        )?;
        self.permutations += 1;
        Ok(())
    }

    /// Absorb one cell: a coordinate, or a limb of a scalar.
    pub fn absorb(&mut self, layouter: &mut impl Layouter<F>, v: Cell<F>) -> Result<(), Error> {
        if self.pending.len() == 2 {
            self.flush(layouter)?;
        }
        self.pending.push(v);
        Ok(())
    }

    /// Squeeze: the full `s0` (for tests) and the 128-bit challenge cell.
    pub fn squeeze(
        &mut self,
        layouter: &mut impl Layouter<F>,
    ) -> Result<(Cell<F>, Cell<F>), Error> {
        let (s0, c, _) = self.squeeze_split(layouter)?;
        Ok((s0, c))
    }

    /// Squeeze: the full `s0` and its canonical split `s0 = c + 2^128 h`
    /// ([`TranscriptConfig::split`]) — the element as two canonical cells.
    pub fn squeeze_split(&mut self, layouter: &mut impl Layouter<F>) -> Result<Split<F>, Error> {
        self.flush(layouter)?;
        let s0: Cell<F> = self.state[0].clone().into();
        let (c, h) = self.cfg.split(layouter, &s0)?;
        Ok((s0, c, h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{Challenge, Sponge};
    use ff::Field;
    use ff::PrimeField;
    use halo2_gadgets::poseidon::primitives as poseidon;
    use halo2_proofs::circuit::{SimpleFloorPlanner, Value};
    use halo2_proofs::dev::MockProver;
    use halo2_proofs::plonk::{Circuit, Instance, TableColumn};
    use halo2_proofs::transcript::EncodedChallenge;
    use pasta_curves::vesta;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    /// A sequence of absorbs (Some(value)) and squeezes (None).
    #[derive(Clone)]
    struct Script(Vec<Option<Fq>>);

    #[derive(Clone)]
    struct Config {
        t: TranscriptConfig<Fq>,
        advices: [Column<Advice>; 10],
        instance: Column<Instance>,
        table_idx: TableColumn,
    }

    #[derive(Clone, Default)]
    struct SpongeCircuit {
        script: Option<Script>,
    }

    impl Circuit<Fq> for SpongeCircuit {
        type Config = Config;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fq>) -> Config {
            let advices: [Column<Advice>; 10] = core::array::from_fn(|_| meta.advice_column());
            for a in &advices {
                meta.enable_equality(*a);
            }
            let instance = meta.instance_column();
            meta.enable_equality(instance);
            let fixed: [halo2_proofs::plonk::Column<halo2_proofs::plonk::Fixed>; 7] =
                core::array::from_fn(|_| meta.fixed_column());
            meta.enable_constant(fixed[0]);
            let table_idx = meta.lookup_table_column();
            let poseidon = Pow5Chip::configure::<poseidon::P128Pow5T3>(
                meta,
                advices[6..9].try_into().unwrap(),
                advices[5],
                fixed[1..4].try_into().unwrap(),
                fixed[4..7].try_into().unwrap(),
            );
            let t = TranscriptConfig::configure(
                meta,
                poseidon,
                advices[9],
                table_idx,
                [advices[0], advices[1], advices[2]],
            );
            Config {
                t,
                advices,
                instance,
                table_idx,
            }
        }

        fn synthesize(&self, cfg: Config, mut layouter: impl Layouter<Fq>) -> Result<(), Error> {
            layouter.assign_table(
                || "10-bit table",
                |mut table| {
                    for i in 0..(1 << 10) {
                        table.assign_cell(
                            || "idx",
                            cfg.table_idx,
                            i,
                            || Value::known(Fq::from(i as u64)),
                        )?;
                    }
                    Ok(())
                },
            )?;
            let mut t = Transcript::new(&cfg.t, &mut layouter)?;
            let script = self.script.clone().unwrap_or(Script(vec![]));
            let mut n_challenges = 0;
            for op in &script.0 {
                match op {
                    Some(v) => {
                        let v = *v;
                        let cell = layouter.assign_region(
                            || "absorbed value",
                            |mut r| r.assign_advice(|| "v", cfg.advices[3], 0, || Value::known(v)),
                        )?;
                        t.absorb(&mut layouter, cell)?;
                    }
                    None => {
                        let (_s0, c) = t.squeeze(&mut layouter)?;
                        layouter.constrain_instance(c.cell(), cfg.instance, n_challenges)?;
                        n_challenges += 1;
                    }
                }
            }
            eprintln!("permutations: {}", t.permutations);
            Ok(())
        }
    }

    /// One cell split under a chosen or the honest pair; the challenge
    /// limb exposed.
    #[derive(Clone, Default)]
    struct SplitCircuit {
        s0: Option<Fq>,
        pair: Option<(Fq, Fq)>,
    }

    impl Circuit<Fq> for SplitCircuit {
        type Config = Config;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fq>) -> Config {
            SpongeCircuit::configure(meta)
        }

        fn synthesize(&self, cfg: Config, mut layouter: impl Layouter<Fq>) -> Result<(), Error> {
            cfg.t.assign_table(&mut layouter)?;
            let s0 = layouter.assign_region(
                || "s0",
                |mut r| {
                    r.assign_advice(
                        || "s0",
                        cfg.advices[3],
                        0,
                        || self.s0.map(Value::known).unwrap_or(Value::unknown()),
                    )
                },
            )?;
            let (c, _) = cfg.t.split_with(&mut layouter, &s0, self.pair)?;
            layouter.constrain_instance(c.cell(), cfg.instance, 0)
        }
    }

    fn u(x: u128) -> Fq {
        Fq::from_u128(x)
    }

    /// `c + 2^128 h` in the field.
    fn compose(c: u128, h: u128) -> Fq {
        u(c) + u(h) * two_128::<Fq>()
    }

    /// The canonical pair of an element: the low and high 128 bits of its
    /// representative.
    fn canonical(v: Fq) -> (u128, u128) {
        let r = v.to_repr();
        (
            u128::from_le_bytes(r[..16].try_into().unwrap()),
            u128::from_le_bytes(r[16..].try_into().unwrap()),
        )
    }

    /// Does the circuit accept `s0` split as `pair` (honest when `None`),
    /// with the challenge limb it exposes?
    fn accepts(s0: Fq, pair: Option<(u128, u128)>) -> bool {
        let exposed = match pair {
            Some((c, _)) => u(c),
            None => u(canonical(s0).0),
        };
        let circuit = SplitCircuit {
            s0: Some(s0),
            pair: pair.map(|(c, h)| (u(c), u(h))),
        };
        MockProver::run(12, &circuit, vec![vec![exposed]])
            .unwrap()
            .verify()
            .is_ok()
    }

    const TWO_126: u128 = 1 << 126;

    /// The honest split is accepted for every element — the boundary ones
    /// included — and gives the native challenge; every other pair the
    /// field equation admits is refused: the alias by `+ p`, `h` above
    /// `2^126`, and `h = 2^126` with `c` at `p mod 2^128`.
    #[test]
    fn the_split_accepts_the_canonical_pair_and_nothing_else() {
        let p_lo = p_lo::<Fq>();
        assert_eq!(compose(p_lo, TWO_126), Fq::ZERO, "p = 2^254 + p_lo");
        // the honest split: random elements and the boundaries
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..4 {
            assert!(accepts(Fq::random(&mut rng), None));
        }
        assert!(accepts(-Fq::ONE, None), "p − 1: h = 2^126, c = p_lo − 1");
        assert_eq!(canonical(-Fq::ONE), (p_lo - 1, TWO_126));
        assert!(
            accepts(compose(0, TWO_126), None),
            "2^254: h = 2^126, c = 0"
        );
        assert!(accepts(compose(u128::MAX, TWO_126 - 1), None), "2^254 − 1");
        assert!(accepts(Fq::ZERO, None));
        // the alias: for an element with h < 2^126 and c < 2^128 − p_lo the
        // pair (c + p_lo, h + 2^126) satisfies s0 = c + 2^128 h in the field
        // under c < 2^128 and h < 2^127 — the checks before this one
        let mut aliased = 0;
        for seed in 0..32u64 {
            let s0 = Fq::random(&mut StdRng::seed_from_u64(100 + seed));
            let (c, h) = canonical(s0);
            if h < TWO_126 && c < u128::MAX - p_lo + 1 {
                let alias = (c + p_lo, h + TWO_126);
                assert_eq!(compose(alias.0, alias.1), s0, "an alias in the field");
                assert!(!accepts(s0, Some(alias)), "the alias is refused");
                aliased += 1;
            }
        }
        assert!(aliased >= 16, "{aliased} aliases tried");
        // h = 2^126 with c = p_lo is zero's second pair
        assert!(!accepts(Fq::ZERO, Some((p_lo, TWO_126))));
        // h in (2^126, 2^127): the pair the old check admitted
        let s0 = compose(7, TWO_126 + 1);
        assert!(!accepts(s0, Some((7, TWO_126 + 1))));
        assert!(accepts(s0, None), "the same element, split honestly");
        // a pair that is not the element at all
        assert!(!accepts(compose(5, 6), Some((5, 7))));
    }

    /// The native sponge's challenges for the script.
    fn native(script: &Script) -> Vec<Fq> {
        let mut s = Sponge::<vesta::Affine>::default();
        let mut out = vec![];
        for op in &script.0 {
            match op {
                Some(v) => s.absorb(*v),
                None => {
                    let c = Challenge::<vesta::Affine>::new(&s.squeeze());
                    // the challenge as an Fq integer: the same 128 bits
                    out.push(Fq::from_repr(c.get_scalar().to_repr()).unwrap());
                }
            }
        }
        out
    }

    fn script(seed: u64, absorbs_then_squeezes: &[(usize, usize)]) -> Script {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut ops = vec![];
        for &(a, s) in absorbs_then_squeezes {
            for _ in 0..a {
                ops.push(Some(Fq::random(&mut rng)));
            }
            for _ in 0..s {
                ops.push(None);
            }
        }
        Script(ops)
    }

    #[test]
    fn gadget_matches_native_sponge_on_a_small_script() {
        let sc = script(1, &[(1, 1), (3, 2), (0, 1), (2, 1)]);
        let expected = native(&sc);
        let circuit = SpongeCircuit { script: Some(sc) };
        MockProver::run(12, &circuit, vec![expected.clone()])
            .unwrap()
            .assert_satisfied();
        // a wrong expected challenge is refused
        let mut wrong = expected;
        wrong[0] += Fq::ONE;
        assert!(
            MockProver::run(12, &circuit, vec![wrong])
                .unwrap()
                .verify()
                .is_err()
        );
    }

    /// The shape of a transfer proof's transcript (REPLAY-PROOF-A.md §3.3):
    /// the vk representative, the instance commitment, 10 advice
    /// commitments, theta; 2 permuted-lookup commitments, beta, gamma; 3
    /// permutation products + 1 lookup product + the random commitment, y;
    /// 8 quotient chunks, x; 83 evaluations, x_1, x_2; q', x_3; 3 u's, x_4;
    /// the s-polynomial commitment, xi, z; 14 × (L, R, u_j); c, f.
    fn transfer_shape() -> Vec<(usize, usize)> {
        let mut v = vec![
            (1 + 2 + 20, 1),
            (4, 2),
            (10, 1),
            (16, 1),
            (83, 2),
            (2, 1),
            (3, 1),
            (2, 2),
        ];
        for _ in 0..14 {
            v.push((4, 1));
        }
        v.push((2, 0));
        v
    }

    #[test]
    fn transfer_shaped_transcript_fits_and_matches() {
        let sc = script(2, &transfer_shape());
        let expected = native(&sc);
        println!(
            "challenges: {}, absorbs: {}",
            expected.len(),
            sc.0.iter().filter(|o| o.is_some()).count()
        );
        let circuit = SpongeCircuit { script: Some(sc) };
        let mut k = 10;
        loop {
            match MockProver::run(k, &circuit, vec![expected.clone()]) {
                Ok(p) => {
                    p.assert_satisfied();
                    println!("transfer-shaped transcript fits k = {k}");
                    break;
                }
                Err(_) => k += 1,
            }
            assert!(k <= 20);
        }
    }
}
