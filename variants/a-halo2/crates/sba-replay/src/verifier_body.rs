// Included twice by `verifier.rs`, with `curve`, `ecc`, `RangeConfig`,
// `LookupRangeCheck` and `Bases` bound per side.

use ecc::ecc::chip::{CircuitVersion, EccChip, EccConfig};
use ecc::ecc::{NonIdentityPoint, Point, ScalarVar};
use ff::{Field, PrimeField};
use halo2_gadgets::poseidon::primitives as poseidon;
use halo2_gadgets::poseidon::Pow5Chip;
use halo2_proofs::circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Fixed, Instance, TableColumn,
};
use halo2_proofs::poly::commitment::Params;

use crate::capture::{Capture, Event};
use crate::native::Limbs;
use crate::transcript::{Transcript, TranscriptConfig};

/// The verified proof's commitment curve.
pub type C = curve::Affine;
/// The circuit's field, the curve's base field.
pub type F = curve::Base;
/// The verified proof's scalar field.
pub type S = curve::Scalar;
/// Cells per scalar of the verified proof.
pub const N: usize = <C as Limbs>::N;

type Ecc = EccChip<Bases, RangeConfig>;
type Cell = AssignedCell<F, F>;
type Pt = NonIdentityPoint<C, Ecc>;

/// The kind of each transcript event: the circuit's structure, fixed by the
/// verifying key; the values come with a capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The instance commitment, recomputed from the instance values.
    CommonPoint,
    /// The `G` of a claim the proof opens: witnessed and exposed.
    OpenedPoint,
    CommonScalar,
    ReadPoint,
    ReadScalar,
    Squeeze,
}

/// Where a term of the final MSM takes its point from.
#[derive(Clone, Copy, Debug)]
pub enum Source {
    /// The i-th point read from the proof.
    Read(usize),
    /// The instance commitment (the first common point).
    Common,
    /// The i-th opened claim's `G` (the following common points).
    Opened(usize),
    /// A constant point of the parameters: `G_0`.
    Constant(C),
    /// A commitment of the verified circuit's key (fixed or permutation):
    /// a constant of this circuit, or — `keys_as_inputs` — a witnessed
    /// point exposed as public inputs, so that this circuit does not
    /// depend on the verified circuit's key (the chain's key cycle).
    Key(C),
    /// The prover's accumulator point `G`.
    Claim,
}

/// The structure (from the key) and, when proving, the values.
#[derive(Clone, Debug)]
pub struct VerifierCircuit {
    pub kinds: Vec<Kind>,
    /// One per term of the final MSM, in a canonical order.
    pub sources: Vec<Source>,
    /// The parameters' `W` and `U` (constants of the circuit).
    pub params_w: C,
    pub params_u: C,
    /// The Lagrange generators of the instance values (constants).
    pub lagrange: Vec<C>,
    /// Cells per instance value of the verified proof: 1 for a value known
    /// to be below `2^254` (a scalar-field element of the proof *it*
    /// verified, embedded), `N` otherwise.
    pub instance_limbs: Vec<usize>,
    /// Whether the verified proof's instance values are public inputs of
    /// this circuit (a circuit embedding this one binds them in-circuit
    /// instead when nothing later needs them; they are witnessed and
    /// bound by the instance commitment either way).
    pub expose_instance: bool,
    /// Per claim the verified proof opened: the indices of its instance
    /// values holding that claim's challenges, which this circuit exposes
    /// even when `expose_instance` is off (the field side of the verified
    /// proof needs them for the claim's value at `x`).
    pub opened_u_slots: Vec<Vec<usize>>,
    /// Further instance values of the verified proof to expose for the
    /// client (a claim's `G` the decider reads), not linked to a field side.
    pub re_expose: Vec<usize>,
    /// The verified key's commitments as public inputs instead of
    /// constants (§3.8, the chain).
    pub keys_as_inputs: bool,
    /// A base step: a witnessed bit, exposed, that relaxes the final
    /// identity check (`(1 − base) · Σ = 0`) — the previous proof is then
    /// a dummy of valid shape. Without it the check is unconditional.
    pub allow_base: bool,
    /// The bit's value when proving (`allow_base`).
    pub base: bool,
    pub capture: Option<Capture<C>>,
}

#[derive(Clone, Debug)]
pub struct VerifierConfig {
    pub ecc: EccConfig<Bases, RangeConfig>,
    pub transcript: TranscriptConfig<F>,
    pub advices: [Column<Advice>; 11],
    pub instance: Column<Instance>,
    pub table_idx: TableColumn,
    /// `base · (base − 1) = 0`, `(1 − base) · x = 0`, `(1 − base) · y = 0`.
    pub q_base: halo2_proofs::plonk::Selector,
}

/// The cells exposed as public inputs, in the instance's order, and the
/// verified proof's instance values among them (the limbs of each).
pub struct Exposed {
    pub cells: Vec<Cell>,
    pub instance_values: Vec<Vec<Cell>>,
    /// `keys_as_inputs`: the hash of the key the proof was verified under
    /// — of the very points the multiplication used — as two 128-bit
    /// limbs, low first, for the circuit embedding this one to carry
    /// across steps (§3.8).
    pub key_hash: Option<(Cell, Cell)>,
}

/// The hash of a key's commitments as the circuit computes it over the
/// points it multiplies when `keys_as_inputs`: a sponge in this side's
/// domain over the coordinates in `Source::Key` order, split into two
/// 128-bit limbs, low first.
pub fn key_hash(keys: &[C]) -> (F, F) {
    let mut s = crate::native::Sponge::<C>::default();
    s.absorb(F::from(KEY_HASH_TAG));
    for k in keys {
        s.absorb_point(*k).expect("a key commitment is not the identity");
    }
    split_128(s.squeeze())
}

/// `v = lo + 2^128 hi`, the transcript gadget's split.
pub fn split_128(v: F) -> (F, F) {
    let repr = v.to_repr();
    let bytes: &[u8] = repr.as_ref();
    let mut lo = <F as PrimeField>::Repr::default();
    let mut hi = <F as PrimeField>::Repr::default();
    let lo_bytes: &mut [u8] = lo.as_mut();
    lo_bytes[..16].copy_from_slice(&bytes[..16]);
    let hi_bytes: &mut [u8] = hi.as_mut();
    hi_bytes[..16].copy_from_slice(&bytes[16..]);
    (F::from_repr(lo).unwrap(), F::from_repr(hi).unwrap())
}

impl VerifierCircuit {
    /// The circuit over a capture of a proof of `vk` under `params`, its
    /// instance values exposed one cell each (the usual first use: the
    /// verified proof's scalars are this side's base-field elements).
    pub fn over(params: &Params<C>, vk: &halo2_proofs::plonk::VerifyingKey<C>, cap: &Capture<C>) -> Self {
        let (kinds, sources) =
            Self::shape(cap, params, vk.fixed_commitments(), vk.permutation_commitments());
        VerifierCircuit {
            kinds,
            sources,
            params_w: params.get_w(),
            params_u: params.get_u(),
            lagrange: params.get_g_lagrange()[..cap.instance.len()].to_vec(),
            instance_limbs: vec![1; cap.instance.len()],
            expose_instance: true,
            opened_u_slots: vec![],
            re_expose: vec![],
            keys_as_inputs: false,
            allow_base: false,
            base: false,
            capture: Some(cap.clone()),
        }
    }

    /// The structure of a capture: the event kinds and, for every term of
    /// its MSM, where the point comes from; `terms` of a later capture of
    /// the same circuit are matched to these sources by coordinates.
    pub fn shape(
        cap: &Capture<C>,
        params: &Params<C>,
        fixed_commitments: &[C],
        permutation_commitments: &[C],
    ) -> (Vec<Kind>, Vec<Source>) {
        let mut commons = 0usize;
        let kinds = cap
            .events
            .iter()
            .map(|e| match e {
                Event::CommonPoint(_) => {
                    commons += 1;
                    if commons == 1 {
                        Kind::CommonPoint
                    } else {
                        Kind::OpenedPoint
                    }
                }
                Event::CommonScalar(_) => Kind::CommonScalar,
                Event::ReadPoint(_) => Kind::ReadPoint,
                Event::ReadScalar(_) => Kind::ReadScalar,
                Event::Squeeze(_) => Kind::Squeeze,
            })
            .collect();
        // one source per distinct point: `halo2_proofs`' MSM merges equal
        // points (two identical fixed columns commit to the same point), so
        // a repeated point keeps its first source only
        let mut candidates: Vec<(Source, C)> = Vec::new();
        for (i, p) in cap.points_read().iter().enumerate() {
            candidates.push((Source::Read(i), *p));
        }
        let commons = cap.common_points();
        candidates.push((Source::Common, commons[0]));
        for (i, p) in commons[1..].iter().enumerate() {
            candidates.push((Source::Opened(i), *p));
        }
        for c in fixed_commitments.iter().chain(permutation_commitments) {
            candidates.push((Source::Key(*c), *c));
        }
        candidates.push((Source::Constant(params.get_g()[0]), params.get_g()[0]));
        candidates.push((Source::Claim, cap.g));
        let mut seen: Vec<C> = Vec::new();
        let mut sources = Vec::new();
        for (src, p) in candidates {
            if seen.contains(&p) {
                continue;
            }
            seen.push(p);
            sources.push(src);
        }
        (kinds, sources)
    }

    /// The scalar of each source in a capture (zero for a source the MSM
    /// has no term for).
    pub fn scalars(&self, cap: &Capture<C>) -> Vec<S> {
        let read = cap.points_read();
        let commons = cap.common_points();
        let scalar_of = |p: &C| -> S {
            cap.terms
                .iter()
                .find(|(_, q)| q == p)
                .map(|(s, _)| *s)
                .unwrap_or(S::ZERO)
        };
        self.sources
            .iter()
            .map(|s| match s {
                Source::Read(i) => scalar_of(&read[*i]),
                Source::Common => scalar_of(&commons[0]),
                Source::Opened(i) => scalar_of(&commons[1 + *i]),
                Source::Constant(c) | Source::Key(c) => scalar_of(c),
                Source::Claim => scalar_of(&cap.g),
            })
            .collect()
    }

    /// The public inputs of a capture, in the circuit's order: the
    /// transcript walk (each scalar as its `N` limbs, the instance values
    /// likewise, each opened `G` as two coordinates, each challenge as one
    /// cell), the MSM scalars (`N` limbs each), `W`'s and `U`'s, `G`.
    pub fn instance(&self, cap: &Capture<C>) -> Vec<F> {
        let mut v = Vec::new();
        let mut commons = 0usize;
        for e in &cap.events {
            match e {
                Event::CommonScalar(s) | Event::ReadScalar(s) => {
                    v.extend(C::cells(s, N));
                }
                Event::Squeeze(s) => v.push(C::limbs(s)[0]),
                Event::CommonPoint(p) => {
                    commons += 1;
                    if commons == 1 {
                        for (j, (s, limbs)) in
                            cap.instance.iter().zip(&self.instance_limbs).enumerate()
                        {
                            if self.exposes_value(j) {
                                v.extend(C::cells(s, *limbs));
                            }
                        }
                    } else {
                        let (x, y) = coords(p);
                        v.push(x);
                        v.push(y);
                    }
                }
                Event::ReadPoint(_) => {}
            }
        }
        for s in self.scalars(cap) {
            v.extend(C::cells(&s, N));
        }
        v.extend(C::cells(&cap.w_scalar, N));
        v.extend(C::cells(&cap.u_scalar, N));
        let (gx, gy) = coords(&cap.g);
        v.push(gx);
        v.push(gy);
        if self.keys_as_inputs {
            for s in &self.sources {
                if let Source::Key(c) = s {
                    let (x, y) = coords(c);
                    v.push(x);
                    v.push(y);
                }
            }
        }
        if self.allow_base {
            v.push(F::from(self.base as u64));
        }
        v
    }
}

/// One public input of the circuit, by what it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// A limb of a scalar event (the `i`-th scalar event, limb `l`).
    Scalar(usize, usize),
    /// A squeezed challenge (the `i`-th).
    Challenge(usize),
    /// A limb of the `j`-th instance value of the verified proof.
    InstanceValue(usize, usize),
    /// A coordinate of the `i`-th opened claim's `G`.
    Opened(usize, usize),
    /// A limb of the `j`-th MSM scalar.
    Msm(usize, usize),
    /// A limb of `W`'s scalar, of `U`'s.
    W(usize),
    U(usize),
    /// A coordinate of the claim's `G`.
    G(usize),
    /// A coordinate of the i-th key commitment (`keys_as_inputs`).
    Key(usize, usize),
    /// The base-step bit (`allow_base`).
    Base,
}

impl VerifierCircuit {
    /// Whether the j-th instance value of the verified proof is a public
    /// input of this circuit.
    pub fn exposes_value(&self, j: usize) -> bool {
        self.expose_instance
            || self.opened_u_slots.iter().any(|s| s.contains(&j))
            || self.re_expose.contains(&j)
    }

    /// Positions in the layout of the last `k` challenges: the inner-product
    /// challenges `u_1 … u_k` of the verified proof, its claim's.
    pub fn ipa_challenge_slots(&self, k: usize) -> Vec<usize> {
        let layout = self.layout();
        let n = self.kinds.iter().filter(|k| matches!(k, Kind::Squeeze)).count();
        (n - k..n)
            .map(|c| {
                layout
                    .iter()
                    .position(|s| matches!(s, Slot::Challenge(i) if *i == c))
                    .expect("exposed")
            })
            .collect()
    }

    /// Positions in the layout of the j-th instance value's cells.
    pub fn instance_value_slots(&self, j: usize) -> Vec<usize> {
        self.layout()
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, Slot::InstanceValue(i, _) if *i == j))
            .map(|(p, _)| p)
            .collect()
    }

    /// The public inputs' layout: what each one is.
    pub fn layout(&self) -> Vec<Slot> {
        let mut v = Vec::new();
        let (mut scalars, mut challenges, mut commons) = (0usize, 0usize, 0usize);
        for kind in &self.kinds {
            match kind {
                Kind::CommonScalar | Kind::ReadScalar => {
                    for l in 0..N {
                        v.push(Slot::Scalar(scalars, l));
                    }
                    scalars += 1;
                }
                Kind::Squeeze => {
                    v.push(Slot::Challenge(challenges));
                    challenges += 1;
                }
                Kind::CommonPoint => {
                    for (j, limbs) in self.instance_limbs.iter().enumerate() {
                        if self.exposes_value(j) {
                            for l in 0..*limbs {
                                v.push(Slot::InstanceValue(j, l));
                            }
                        }
                    }
                }
                Kind::OpenedPoint => {
                    v.push(Slot::Opened(commons, 0));
                    v.push(Slot::Opened(commons, 1));
                    commons += 1;
                }
                Kind::ReadPoint => {}
            }
        }
        for j in 0..self.sources.len() {
            for l in 0..N {
                v.push(Slot::Msm(j, l));
            }
        }
        for l in 0..N {
            v.push(Slot::W(l));
        }
        for l in 0..N {
            v.push(Slot::U(l));
        }
        v.push(Slot::G(0));
        v.push(Slot::G(1));
        if self.keys_as_inputs {
            let n_keys = self.sources.iter().filter(|s| matches!(s, Source::Key(_))).count();
            for i in 0..n_keys {
                v.push(Slot::Key(i, 0));
                v.push(Slot::Key(i, 1));
            }
        }
        if self.allow_base {
            v.push(Slot::Base);
        }
        v
    }

    /// How a proof of *this* circuit's instance values are carried by the
    /// circuit verifying it: a scalar-field element of the proof verified
    /// here (embedded, below `2^254`) fits one cell; a coordinate of a
    /// point of this circuit's curve (an opened claim's `G`, the claim's
    /// `G`) is a full base-field element and takes two.
    pub fn instance_limbs_when_verified(&self) -> Vec<usize> {
        self.layout()
            .iter()
            .map(|s| match s {
                Slot::Opened(..) | Slot::G(_) | Slot::Key(..) => 2,
                _ => 1,
            })
            .collect()
    }

    /// For the field side of the same proof (`fieldside`'s inputs: the
    /// scalar events in transcript order; its outputs: the MSM scalars,
    /// `W`'s, `U`'s), the indices of this circuit's public inputs that
    /// carry each value, low limb first.
    pub fn links_for_field_side(&self) -> Vec<Vec<usize>> {
        let layout = self.layout();
        let find = |pred: &dyn Fn(&Slot) -> bool| -> Vec<usize> {
            layout
                .iter()
                .enumerate()
                .filter(|(_, s)| pred(s))
                .map(|(i, _)| i)
                .collect()
        };
        let mut links = Vec::new();
        // the scalar events and challenges, in transcript order
        let (mut scalars, mut challenges) = (0usize, 0usize);
        for kind in &self.kinds {
            match kind {
                Kind::CommonScalar | Kind::ReadScalar => {
                    let i = scalars;
                    links.push(find(&|s| matches!(s, Slot::Scalar(k, _) if *k == i)));
                    scalars += 1;
                }
                Kind::Squeeze => {
                    let i = challenges;
                    links.push(find(&|s| matches!(s, Slot::Challenge(k) if *k == i)));
                    challenges += 1;
                }
                _ => {}
            }
        }
        for slots in &self.opened_u_slots {
            for j in slots {
                links.push(find(&|s| matches!(s, Slot::InstanceValue(i, _) if *i == *j)));
            }
        }
        for j in 0..self.sources.len() {
            links.push(find(&|s| matches!(s, Slot::Msm(k, _) if *k == j)));
        }
        links.push(find(&|s| matches!(s, Slot::W(_))));
        links.push(find(&|s| matches!(s, Slot::U(_))));
        links
    }
}

fn coords(p: &C) -> (F, F) {
    use pasta_curves::arithmetic::CurveAffine;
    let c = p.coordinates().unwrap();
    (*c.x(), *c.y())
}

/// The public inputs exposed so far, from `first_row` of the instance column.
struct Exposer {
    first_row: usize,
    cells: Vec<Cell>,
}

/// Expose a cell as the next public input.
fn expose<L: Layouter<F>>(
    cfg: &VerifierConfig,
    layouter: &mut L,
    c: &Cell,
    exposed: &mut Exposer,
) -> Result<(), Error> {
    layouter.constrain_instance(c.cell(), cfg.instance, exposed.first_row + exposed.cells.len())?;
    exposed.cells.push(c.clone());
    Ok(())
}

/// A constant point as a non-identity point of the chip: witnessed, then
/// pinned to the constant.
fn pinned<L: Layouter<F>>(ecc: &Ecc, layouter: &mut L, c: C) -> Result<Pt, Error> {
    let w = NonIdentityPoint::new(
        ecc.clone(),
        layouter.namespace(|| "constant"),
        Value::known(c),
    )?;
    let k = Point::new_from_constant(ecc.clone(), layouter.namespace(|| "constant"), c)?;
    w.constrain_equal(layouter.namespace(|| "pin"), &k)?;
    Ok(w)
}

/// Witness one value.
fn witness<L: Layouter<F>>(
    cfg: &VerifierConfig,
    layouter: &mut L,
    v: Value<F>,
) -> Result<Cell, Error> {
    layouter.assign_region(
        || "scalar",
        |mut r| r.assign_advice(|| "s", cfg.advices[3], 0, || v),
    )
}

/// A scalar of the verified proof as `n` range-checked limbs, exposed or
/// not. The limbs are the canonical ones: the low limb below `2^128`, the
/// high one below `2^126`, so the scalar they encode is below `2^254 < p`
/// of either field and has no second encoding — every recombination `lo +
/// 2^128 hi` of exposed limbs (`fold` below, `step::bind`, `step2::bind`,
/// in whichever circuit reads them) rests on these checks and makes none
/// of its own. A single cell is bounded by `2^254` for the same reason.
fn witness_scalar<L: Layouter<F>>(
    cfg: &VerifierConfig,
    layouter: &mut L,
    s: Option<S>,
    n: usize,
    exposed: Option<&mut Exposer>,
) -> Result<Vec<Cell>, Error> {
    let limbs = s.map(|s| C::cells(&s, n));
    let mut cells = Vec::with_capacity(n);
    let mut exposed = exposed;
    for l in 0..n {
        let v = limbs
            .as_ref()
            .map(|limbs| Value::known(limbs[l]))
            .unwrap_or(Value::unknown());
        let cell = witness(cfg, layouter, v)?;
        if let Some(exposed) = exposed.as_deref_mut() {
            expose(cfg, layouter, &cell, exposed)?;
        }
        match (n, l) {
            // one cell: below 2^254 (25 words and 4 bits), hence canonical
            (1, _) => cfg.transcript.check(layouter, &cell, 25, 4)?,
            // low limb below 2^128
            (_, 0) => cfg.transcript.check_128(layouter, &cell)?,
            // high limb below 2^126 (12 words and 6 bits): the scalar below 2^254
            _ => cfg.transcript.check(layouter, &cell, 12, 6)?,
        }
        cells.push(cell);
    }
    Ok(cells)
}

/// Per-limb accumulators of a multi-scalar multiplication.
struct Acc(Vec<Option<Point<C, Ecc>>>);

impl Acc {
    fn new() -> Self {
        Acc((0..N).map(|_| None).collect())
    }

    /// `acc_l += [limb_l] base` for each limb.
    fn add_term<L: Layouter<F>>(
        &mut self,
        ecc: &Ecc,
        layouter: &mut L,
        base: &Pt,
        limbs: &[Cell],
    ) -> Result<(), Error> {
        for (l, limb) in limbs.iter().enumerate() {
            let scalar = ScalarVar::from_base(ecc.clone(), layouter.namespace(|| "scalar var"), limb)?;
            let (prod, _) = base.mul(layouter.namespace(|| "mul"), scalar)?;
            self.0[l] = Some(match self.0[l].take() {
                None => prod,
                Some(a) => a.add(layouter.namespace(|| "add"), &prod)?,
            });
        }
        Ok(())
    }

    /// `acc_0 + [2^128] acc_1`: the per-limb accumulators recombined, the
    /// limbs canonical by `witness_scalar`'s checks.
    fn fold<L: Layouter<F>>(self, cfg: &VerifierConfig, ecc: &Ecc, layouter: &mut L) -> Result<Point<C, Ecc>, Error> {
        let mut it = self.0.into_iter();
        let lo = it.next().flatten().expect("terms");
        match it.next().flatten() {
            None => Ok(lo),
            Some(hi) => {
                let hi_pt = NonIdentityPoint::new(
                    ecc.clone(),
                    layouter.namespace(|| "high sum"),
                    hi.inner().point(),
                )?;
                hi_pt.constrain_equal(layouter.namespace(|| "pin high sum"), &hi)?;
                let two_128 = F::from_u128(1u128 << 64).square();
                let cell = layouter.assign_region(
                    || "2^128",
                    |mut r| {
                        let c = r.assign_advice(|| "2^128", cfg.advices[3], 0, || Value::known(two_128))?;
                        r.constrain_constant(c.cell(), two_128)?;
                        Ok(c)
                    },
                )?;
                let scalar = ScalarVar::from_base(ecc.clone(), layouter.namespace(|| "2^128 var"), &cell)?;
                let (shifted, _) = hi_pt.mul(layouter.namespace(|| "shift"), scalar)?;
                lo.add(layouter.namespace(|| "fold"), &shifted)
            }
        }
    }
}

impl Circuit<F> for VerifierCircuit {
    type Config = VerifierConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        VerifierCircuit {
            kinds: self.kinds.clone(),
            sources: self.sources.clone(),
            params_w: self.params_w,
            params_u: self.params_u,
            lagrange: self.lagrange.clone(),
            instance_limbs: self.instance_limbs.clone(),
            expose_instance: self.expose_instance,
            opened_u_slots: self.opened_u_slots.clone(),
            re_expose: self.re_expose.clone(),
            keys_as_inputs: self.keys_as_inputs,
            allow_base: self.allow_base,
            base: false,
            capture: None,
        }
    }

    fn configure(meta: &mut ConstraintSystem<F>) -> VerifierConfig {
        let advices: [Column<Advice>; 11] = core::array::from_fn(|_| meta.advice_column());
        for a in &advices {
            meta.enable_equality(*a);
        }
        let lagrange_coeffs: [Column<Fixed>; 8] = core::array::from_fn(|_| meta.fixed_column());
        meta.enable_constant(lagrange_coeffs[0]);
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let table_idx = meta.lookup_table_column();
        let range = RangeConfig::configure(meta, advices[9], table_idx);
        let ecc = EccChip::<Bases>::configure(
            meta,
            advices[..10].try_into().unwrap(),
            lagrange_coeffs,
            range,
        );
        let poseidon = Pow5Chip::configure::<poseidon::P128Pow5T3>(
            meta,
            advices[6..9].try_into().unwrap(),
            advices[5],
            lagrange_coeffs[2..5].try_into().unwrap(),
            lagrange_coeffs[5..8].try_into().unwrap(),
        );
        let transcript = TranscriptConfig::configure(
            meta,
            poseidon,
            advices[10],
            table_idx,
            [advices[0], advices[1], advices[2]],
        );
        let q_base = meta.selector();
        meta.create_gate("base relaxes the identity", |m| {
            use halo2_proofs::plonk::{Constraints, Expression};
            use halo2_proofs::poly::Rotation;
            let q = m.query_selector(q_base);
            let base = m.query_advice(advices[3], Rotation::cur());
            let x = m.query_advice(advices[4], Rotation::cur());
            let y = m.query_advice(advices[5], Rotation::cur());
            let one = Expression::Constant(F::ONE);
            Constraints::with_selector(
                q,
                [
                    ("bool", base.clone() * (base.clone() - one.clone())),
                    ("x", (one.clone() - base.clone()) * x),
                    ("y", (one - base) * y),
                ],
            )
        });
        VerifierConfig {
            ecc,
            transcript,
            advices,
            instance,
            table_idx,
            q_base,
        }
    }

    fn synthesize(&self, cfg: VerifierConfig, mut layouter: impl Layouter<F>) -> Result<(), Error> {
        cfg.assign_table(&mut layouter)?;
        self.synthesize_core(&cfg, &mut layouter, 0).map(|_| ())
    }
}

impl VerifierConfig {
    /// The 10-bit lookup table, once per circuit.
    pub fn assign_table(&self, layouter: &mut impl Layouter<F>) -> Result<(), Error> {
        layouter.assign_table(
            || "10-bit table",
            |mut table| {
                for i in 0..(1 << 10) {
                    table.assign_cell(|| "idx", self.table_idx, i, || Value::known(F::from(i as u64)))?;
                }
                Ok(())
            },
        )
    }
}

impl VerifierCircuit {
    /// The whole circuit but the table, its public inputs from row
    /// `first_row` of the instance column, returning its exposed cells (for
    /// a circuit that embeds this one and binds other cells to them).
    pub fn synthesize_core(
        &self,
        cfg: &VerifierConfig,
        layouter: &mut impl Layouter<F>,
        first_row: usize,
    ) -> Result<Exposed, Error> {
        let cfg = cfg.clone();
        let mut layouter = layouter.namespace(|| "group side");
        let layouter = &mut layouter;
        let ecc = EccChip::construct(cfg.ecc.clone(), CircuitVersion::AnchoredBase);
        let mut t = Transcript::new(&cfg.transcript, layouter)?;
        let cap = self.capture.as_ref();
        let commons: Vec<C> = cap.map(|c| c.common_points()).unwrap_or_default();
        let mut exposed = Exposer {
            first_row,
            cells: Vec::new(),
        };
        let mut instance_values: Vec<Vec<Cell>> = Vec::new();

        // the transcript walk
        let mut read_points: Vec<Pt> = Vec::new();
        let mut common_point: Option<Pt> = None;
        let mut opened_points: Vec<Pt> = Vec::new();
        for (i, kind) in self.kinds.iter().enumerate() {
            match kind {
                Kind::CommonScalar | Kind::ReadScalar => {
                    let s = cap.map(|c| match &c.events[i] {
                        Event::CommonScalar(s) | Event::ReadScalar(s) => *s,
                        _ => unreachable!(),
                    });
                    for limb in witness_scalar(&cfg, layouter, s, N, Some(&mut exposed))? {
                        t.absorb(layouter, limb)?;
                    }
                }
                Kind::CommonPoint => {
                    // the instance commitment from the instance values:
                    // Σ instance_j · G_lagrange[j] + [1] W
                    let mut acc = Acc::new();
                    for (j, g) in self.lagrange.iter().enumerate() {
                        let s = cap.map(|c| c.instance[j]);
                        let limbs = witness_scalar(
                            &cfg,
                            layouter,
                            s,
                            self.instance_limbs[j],
                            self.exposes_value(j).then_some(&mut exposed),
                        )?;
                        let base = pinned(&ecc, layouter, *g)?;
                        acc.add_term(&ecc, layouter, &base, &limbs)?;
                        instance_values.push(limbs);
                    }
                    let sum = acc.fold(&cfg, &ecc, layouter)?;
                    let w = Point::new_from_constant(ecc.clone(), layouter.namespace(|| "W"), self.params_w)?;
                    let commitment = sum.add(layouter.namespace(|| "blind"), &w)?;
                    // as a non-identity point: witnessed and pinned to the sum
                    let p = NonIdentityPoint::new(
                        ecc.clone(),
                        layouter.namespace(|| "instance commitment"),
                        commitment.inner().point(),
                    )?;
                    p.constrain_equal(layouter.namespace(|| "pin commitment"), &commitment)?;
                    t.absorb(layouter, p.inner().x())?;
                    t.absorb(layouter, p.inner().y())?;
                    common_point = Some(p);
                }
                Kind::OpenedPoint => {
                    let v = commons
                        .get(1 + opened_points.len())
                        .map(|p| Value::known(*p))
                        .unwrap_or(Value::unknown());
                    let p = NonIdentityPoint::new(ecc.clone(), layouter.namespace(|| "opened G"), v)?;
                    expose(&cfg, layouter, &p.inner().x(), &mut exposed)?;
                    expose(&cfg, layouter, &p.inner().y(), &mut exposed)?;
                    t.absorb(layouter, p.inner().x())?;
                    t.absorb(layouter, p.inner().y())?;
                    opened_points.push(p);
                }
                Kind::ReadPoint => {
                    let v = cap
                        .map(|c| match &c.events[i] {
                            Event::ReadPoint(p) => Value::known(*p),
                            _ => unreachable!(),
                        })
                        .unwrap_or(Value::unknown());
                    let p = NonIdentityPoint::new(ecc.clone(), layouter.namespace(|| "point"), v)?;
                    t.absorb(layouter, p.inner().x())?;
                    t.absorb(layouter, p.inner().y())?;
                    read_points.push(p);
                }
                Kind::Squeeze => {
                    let (_, c) = t.squeeze(layouter)?;
                    expose(&cfg, layouter, &c, &mut exposed)?;
                }
            }
        }

        // the multi-scalar multiplication
        let scalars: Option<Vec<S>> = cap.map(|c| self.scalars(c));
        let mut acc = Acc::new();
        let mut claim_point: Option<Pt> = None;
        let mut key_points: Vec<Pt> = Vec::new();
        for (j, source) in self.sources.iter().enumerate() {
            let limbs = witness_scalar(
                &cfg,
                layouter,
                scalars.as_ref().map(|v| v[j]),
                N,
                Some(&mut exposed),
            )?;
            let base: Pt = match source {
                Source::Read(i) => read_points[*i].clone(),
                Source::Common => common_point.clone().expect("absorbed before the MSM"),
                Source::Opened(i) => opened_points[*i].clone(),
                Source::Constant(c) => pinned(&ecc, layouter, *c)?,
                Source::Key(c) => {
                    if self.keys_as_inputs {
                        let p = NonIdentityPoint::new(
                            ecc.clone(),
                            layouter.namespace(|| "key"),
                            Value::known(*c),
                        )?;
                        key_points.push(p.clone());
                        p
                    } else {
                        pinned(&ecc, layouter, *c)?
                    }
                }
                Source::Claim => {
                    let v = cap.map(|c| Value::known(c.g)).unwrap_or(Value::unknown());
                    let g = NonIdentityPoint::new(ecc.clone(), layouter.namespace(|| "G"), v)?;
                    claim_point = Some(g.clone());
                    g
                }
            };
            acc.add_term(&ecc, layouter, &base, &limbs)?;
        }
        // W and U
        for (point, value) in [
            (self.params_w, cap.map(|c| c.w_scalar)),
            (self.params_u, cap.map(|c| c.u_scalar)),
        ] {
            let limbs = witness_scalar(&cfg, layouter, value, N, Some(&mut exposed))?;
            let w = pinned(&ecc, layouter, point)?;
            acc.add_term(&ecc, layouter, &w, &limbs)?;
        }
        // the claim's G exposed, and the sum must be the identity (0, 0)
        let g = claim_point.expect("a claim term");
        expose(&cfg, layouter, &g.inner().x(), &mut exposed)?;
        expose(&cfg, layouter, &g.inner().y(), &mut exposed)?;
        for kp in &key_points {
            expose(&cfg, layouter, &kp.inner().x(), &mut exposed)?;
            expose(&cfg, layouter, &kp.inner().y(), &mut exposed)?;
        }
        // the hash of those very points, in this side's domain, as two
        // canonical limbs (`key_hash` natively)
        let key_hash = if self.keys_as_inputs {
            let mut h = Transcript::new(&cfg.transcript, layouter)?;
            let tag = layouter.assign_region(
                || "key hash domain",
                |mut r| {
                    r.assign_advice_from_constant(
                        || "tag",
                        cfg.advices[3],
                        0,
                        F::from(KEY_HASH_TAG),
                    )
                },
            )?;
            h.absorb(layouter, tag)?;
            for kp in &key_points {
                h.absorb(layouter, kp.inner().x())?;
                h.absorb(layouter, kp.inner().y())?;
            }
            let (_, lo, hi) = h.squeeze_split(layouter)?;
            Some((lo, hi))
        } else {
            None
        };
        let sum = acc.fold(&cfg, &ecc, layouter)?;
        if self.allow_base {
            // (1 − base) · Σ = 0: the base step's previous proof is a dummy
            let base = witness(&cfg, layouter, Value::known(F::from(self.base as u64)))?;
            expose(&cfg, layouter, &base, &mut exposed)?;
            layouter.assign_region(
                || "base identity",
                |mut r| {
                    cfg.q_base.enable(&mut r, 0)?;
                    base.copy_advice(|| "base", &mut r, cfg.advices[3], 0)?;
                    sum.inner().x().copy_advice(|| "x", &mut r, cfg.advices[4], 0)?;
                    sum.inner().y().copy_advice(|| "y", &mut r, cfg.advices[5], 0)?;
                    Ok(())
                },
            )?;
        } else {
            layouter.assign_region(
                || "identity",
                |mut r| {
                    r.constrain_constant(sum.inner().x().cell(), F::ZERO)?;
                    r.constrain_constant(sum.inner().y().cell(), F::ZERO)?;
                    Ok(())
                },
            )?;
        }
        eprintln!(
            "transcript permutations: {}, msm terms: {} ({} limbs each), public inputs {}",
            t.permutations,
            self.sources.len() + 2,
            N,
            exposed.cells.len()
        );
        Ok(Exposed {
            cells: exposed.cells,
            instance_values,
            key_hash,
        })
    }
}
