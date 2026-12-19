//! The chain's two circuits with one key set (`docs/REPLAY-PROOF-A.md`
//! §3.8): `T_q(i)` = the `q` group sides of the fragment's transfer proofs,
//! the `q` group side of `T_p(i−1)` with that key's commitments as public
//! inputs and the base bit, and the field side of `T_q(i−1)`; `T_p(i)` =
//! the `p` group side of `T_q(i)` (its key's commitments as inputs), the
//! transfer proofs' field sides, the field side of `T_p(i−1)`, and the
//! relation, with `s_prev` chained to `T_p(i−1)`'s `s_next`. Neither
//! circuit's constants depend on the other's key, so the same keys serve
//! every step; the first step verifies a dummy previous step under
//! `base = 1`. Each circuit hashes the key it verifies the other under
//! and ends its instance with that hash and the other's, copied, so that
//! every step's keys are the next step's (`key_tail`).

use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner};
use halo2_proofs::plonk::{Circuit, ConstraintSystem, Error};
use pasta_curves::{pallas, vesta};

use crate::batch::{BatchCircuit, BatchConfig};
use crate::field;
use crate::fieldside;
use crate::native::Limbs;
use crate::step2::bind;
use crate::step4::bind_slots;
use crate::verifier::{p, q};
use sba_primitives::Fp;

/// `T_q(i)`.
#[derive(Clone)]
pub struct StepQChain {
    pub groups_pi: Vec<q::VerifierCircuit>,
    /// Over `T_p(i−1)`: `keys_as_inputs`, `allow_base`, instance values
    /// witnessed and re-exposed as the next circuits need them.
    pub group_tp: q::VerifierCircuit,
    /// The field side of `T_q(i−1)`, its values among `T_p(i−1)`'s instance.
    pub field_tq: fieldside::fq::FieldSideCircuit,
    pub links_tq: Vec<Vec<usize>>,
}

#[derive(Clone, Debug)]
pub struct StepQChainConfig {
    pub group: q::VerifierConfig,
    pub field: field::fq::FieldConfig,
}

impl std::fmt::Debug for StepQChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StepQChain({} proofs)", self.groups_pi.len())
    }
}

impl StepQChain {
    pub fn instance(&self) -> Vec<pallas::Scalar> {
        let mut v: Vec<_> = self
            .groups_pi
            .iter()
            .flat_map(|g| g.instance(g.capture.as_ref().expect("values")))
            .collect();
        v.extend(
            self.group_tp
                .instance(self.group_tp.capture.as_ref().expect("values")),
        );
        v.extend(self.key_tail());
        v
    }
    /// The last four public inputs: the hash of the key `T_p(i−1)` is
    /// verified under, two limbs, then `T_p(i−1)`'s own hash of `T_q(i−1)`'s
    /// key, copied from its instance for `T_p(i)` to check against its own.
    pub fn key_tail(&self) -> [pallas::Scalar; 4] {
        let cap = self.group_tp.capture.as_ref().expect("values");
        let (lo, hi) = q::key_hash(&key_commitments_q(&self.group_tp));
        let n_p = cap.instance.len();
        [
            lo,
            hi,
            vesta::Affine::embed(&cap.instance[n_p - 8]),
            vesta::Affine::embed(&cap.instance[n_p - 7]),
        ]
    }
    /// Where each transfer proof's part starts, then `T_p(i−1)`'s.
    pub fn offsets(&self) -> Vec<usize> {
        let mut v = Vec::new();
        let mut at = 0;
        for g in &self.groups_pi {
            v.push(at);
            at += g.layout().len();
        }
        v.push(at);
        v
    }
    pub fn instance_limbs_when_verified(&self) -> Vec<usize> {
        let mut v: Vec<usize> = self
            .groups_pi
            .iter()
            .flat_map(|g| g.instance_limbs_when_verified())
            .collect();
        v.extend(self.group_tp.instance_limbs_when_verified());
        v.extend([1, 1, 1, 1]);
        v
    }
}

impl Circuit<pallas::Scalar> for StepQChain {
    type Config = StepQChainConfig;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        StepQChain {
            groups_pi: self
                .groups_pi
                .iter()
                .map(|g| g.without_witnesses())
                .collect(),
            group_tp: self.group_tp.without_witnesses(),
            field_tq: self.field_tq.without_witnesses(),
            links_tq: self.links_tq.clone(),
        }
    }
    fn configure(meta: &mut ConstraintSystem<pallas::Scalar>) -> StepQChainConfig {
        StepQChainConfig {
            group: q::VerifierCircuit::configure(meta),
            field: fieldside::fq::FieldSideCircuit::configure_field(meta),
        }
    }
    fn synthesize(
        &self,
        cfg: StepQChainConfig,
        mut l: impl Layouter<pallas::Scalar>,
    ) -> Result<(), Error> {
        cfg.group.assign_table(&mut l)?;
        let mut at = 0;
        for g in &self.groups_pi {
            let ex = g.synthesize_core(&cfg.group, &mut l, at)?;
            at += ex.cells.len();
        }
        let ex_tp = self.group_tp.synthesize_core(&cfg.group, &mut l, at)?;
        let (inputs, outputs) = self
            .field_tq
            .synthesize_core(&cfg.field, None, None, &mut l)?;
        let cells: Vec<_> = inputs.into_iter().chain(outputs).collect();
        let mut ch = field::fq::FieldChip::new(&cfg.field);
        bind(
            &mut ch,
            &mut l,
            &cells,
            &self.links_tq,
            &ex_tp.instance_values,
            0,
        )?;
        // the key T_p(i−1) is verified under, hashed over the very points
        // the verification used, is the one T_p(i−1) carried as T_q(i−1)'s
        // (its instance ends [.., kh_q, kh_p, s_prev, s_next, D, g], each
        // hash two limbs) — at every step, the base one included
        let (kh_lo, kh_hi) = ex_tp
            .key_hash
            .as_ref()
            .expect("the chain verifies T_p under a key given as input");
        let vals = &ex_tp.instance_values;
        let n_p = vals.len();
        for v in &vals[n_p - 8..n_p - 4] {
            assert_eq!(v.len(), 1);
        }
        ch.assert_equal(&mut l, kh_lo, &vals[n_p - 6][0])?;
        ch.assert_equal(&mut l, kh_hi, &vals[n_p - 5][0])?;
        // the tail: that hash, then T_p(i−1)'s own copied for T_p(i)
        let first = at + ex_tp.cells.len();
        for (i, cell) in [kh_lo, kh_hi, &vals[n_p - 8][0], &vals[n_p - 7][0]]
            .into_iter()
            .enumerate()
        {
            l.constrain_instance(cell.cell(), cfg.group.instance, first + i)?;
        }
        Ok(())
    }
}

/// `T_p(i)`.
#[derive(Clone)]
pub struct StepPChain {
    /// Over `T_q(i)`: `keys_as_inputs`; its instance values witnessed, the
    /// opened claim's challenges re-exposed for `T_q(i+1)`'s field side.
    pub group_tq: p::VerifierCircuit,
    pub fields_pi: Vec<(fieldside::fp::FieldSideCircuit, Vec<Vec<usize>>, usize)>,
    /// The field side of `T_p(i−1)`, its values in `T_q(i)`'s `T_p(i−1)` part.
    pub field_tp: (fieldside::fp::FieldSideCircuit, Vec<Vec<usize>>, usize),
    pub batch: BatchCircuit,
    pub statement_positions: Vec<Vec<usize>>,
    pub slot_proof: Vec<Option<usize>>,
    pub used: Vec<bool>,
    /// Among `T_q(i)`'s instance values, `T_p(i−1)`'s `s_next` (re-exposed),
    /// which this step's `s_prev` must equal.
    pub prev_s_next: Option<usize>,
    /// Among `T_q(i)`'s instance values, `T_p(i−1)`'s `g` (re-exposed): the
    /// chain's genesis digest, this step's fourth public value — equal to
    /// the previous step's, or to this step's `s_prev` in the base step.
    pub prev_g: Option<usize>,
    /// Among `T_q(i)`'s instance values, its `base` bit.
    pub base_pos: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct StepPChainConfig {
    pub group: p::VerifierConfig,
    pub field: field::fp::FieldConfig,
    pub batch: BatchConfig,
}

impl std::fmt::Debug for StepPChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StepPChain({} proofs, {} slots)",
            self.fields_pi.len(),
            self.batch.n
        )
    }
}

impl StepPChain {
    /// The public inputs: `T_q(i)`'s group side's exposure, the key tail,
    /// the relation's `[s_prev, s_next, D]`, then `g` — the chain's
    /// genesis digest.
    pub fn instance(&self) -> Vec<Fp> {
        let cap = self.group_tq.capture.as_ref().expect("values");
        let mut v = self.group_tq.instance(cap);
        let batch = self.batch.instance();
        let g = match (self.base_pos, self.prev_g) {
            (Some(b), Some(pg)) => {
                // T_q(i)'s instance values are Fq cells holding Fp integers
                let as_fp = |x: &vesta::Base| {
                    Option::from(Fp::from_repr(x.to_repr())).expect("an Fp value in an Fq cell")
                };
                if as_fp(&cap.instance[b]) == Fp::from(1u64) {
                    batch[0]
                } else {
                    as_fp(&cap.instance[pg])
                }
            }
            _ => batch[0],
        };
        v.extend(self.key_tail());
        v.extend(batch);
        v.push(g);
        v
    }
    /// Four public inputs before the relation's: the hash of the key
    /// `T_q(i)` is verified under, two limbs, then `T_q(i)`'s own hash of
    /// `T_p(i−1)`'s key, copied from its instance for `T_q(i+1)` to check
    /// against its own.
    pub fn key_tail(&self) -> [Fp; 4] {
        let cap = self.group_tq.capture.as_ref().expect("values");
        let (lo, hi) = p::key_hash(&key_commitments_p(&self.group_tq));
        let n_q = cap.instance.len();
        [
            lo,
            hi,
            pallas::Affine::embed(&cap.instance[n_q - 4]),
            pallas::Affine::embed(&cap.instance[n_q - 3]),
        ]
    }
}

impl Circuit<vesta::Scalar> for StepPChain {
    type Config = StepPChainConfig;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        StepPChain {
            group_tq: self.group_tq.without_witnesses(),
            fields_pi: self
                .fields_pi
                .iter()
                .map(|(f, l, o)| (f.without_witnesses(), l.clone(), *o))
                .collect(),
            field_tp: (
                self.field_tp.0.without_witnesses(),
                self.field_tp.1.clone(),
                self.field_tp.2,
            ),
            batch: self.batch.without_witnesses(),
            statement_positions: self.statement_positions.clone(),
            slot_proof: vec![None; self.slot_proof.len()],
            used: vec![false; self.used.len()],
            prev_s_next: self.prev_s_next,
            prev_g: self.prev_g,
            base_pos: self.base_pos,
        }
    }
    fn configure(meta: &mut ConstraintSystem<Fp>) -> StepPChainConfig {
        let group = p::VerifierCircuit::configure(meta);
        StepPChainConfig {
            batch: BatchConfig::configure_in(meta, group.instance),
            group,
            field: fieldside::fp::FieldSideCircuit::configure_field(meta),
        }
    }
    fn synthesize(&self, cfg: StepPChainConfig, mut l: impl Layouter<Fp>) -> Result<(), Error> {
        cfg.group.assign_table(&mut l)?;
        cfg.batch.assign_table(&mut l)?;
        let ex = self.group_tq.synthesize_core(&cfg.group, &mut l, 0)?;
        let mut ch = field::fp::FieldChip::new(&cfg.field);
        for (f, links, offset) in self.fields_pi.iter().chain(std::iter::once(&self.field_tp)) {
            let (inputs, outputs) = f.synthesize_core(&cfg.field, None, None, &mut l)?;
            let cells: Vec<_> = inputs.into_iter().chain(outputs).collect();
            bind(&mut ch, &mut l, &cells, links, &ex.instance_values, *offset)?;
        }
        // the key T_q(i) is verified under, hashed over the very points the
        // verification used, is the one T_q(i) carried as T_p(i−1)'s (its
        // instance ends [.., kh_p, kh_q], each hash two limbs)
        let (kh_lo, kh_hi) = ex
            .key_hash
            .as_ref()
            .expect("the chain verifies T_q under a key given as input");
        let vals = &ex.instance_values;
        let n_q = vals.len();
        for v in &vals[n_q - 4..] {
            assert_eq!(v.len(), 1);
        }
        ch.assert_equal(&mut l, kh_lo, &vals[n_q - 2][0])?;
        ch.assert_equal(&mut l, kh_hi, &vals[n_q - 1][0])?;
        // the tail: that hash, then T_q(i)'s own copied for T_q(i+1)
        let first = ex.cells.len();
        for (i, cell) in [kh_lo, kh_hi, &vals[n_q - 4][0], &vals[n_q - 3][0]]
            .into_iter()
            .enumerate()
        {
            l.constrain_instance(cell.cell(), cfg.group.instance, first + i)?;
        }
        let (slots, actives, [s_prev, _, _]) = self.batch.synthesize_core(
            &cfg.batch,
            &mut l,
            Some((cfg.group.instance, first + 4)),
        )?;
        bind_slots(
            &mut ch,
            &mut l,
            &slots,
            &actives,
            &ex.instance_values,
            &self.statement_positions,
            &self.slot_proof,
            &self.used,
            self.batch.witness.as_ref(),
        )?;
        if let Some(pos) = self.prev_s_next {
            let prev = &ex.instance_values[pos];
            assert_eq!(prev.len(), 1);
            ch.assert_equal(&mut l, &s_prev, &prev[0])?;
        }
        // g = prev_g + base · (s_prev − prev_g): the previous step's genesis
        // digest, or this step's s_prev when this is the base step
        let mut ctx = crate::batch::Ctx::new(&cfg.batch);
        let g = match (self.base_pos, self.prev_g) {
            (Some(b), Some(pg)) => {
                let base = &ex.instance_values[b];
                let prev_g = &ex.instance_values[pg];
                assert_eq!((base.len(), prev_g.len()), (1, 1));
                let d = ctx.sub(&mut l, &s_prev, &prev_g[0])?;
                let t = ctx.mul(&mut l, &base[0], &d)?;
                ctx.add(&mut l, &prev_g[0], &t)?
            }
            _ => s_prev.clone(),
        };
        l.constrain_instance(g.cell(), cfg.group.instance, first + 7)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::fake_capture;
    use crate::fieldside::fq::Structure as StructureQ;
    use crate::step::tests_support::{tp, tq};
    use crate::verifier::p::Slot;
    use crate::verifier::tests_support::{q_circuit, real, real_with_seed};
    use ff::Field;
    use halo2_proofs::dev::MockProver;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use sba_circuit::K;

    /// `T_q(1)` of the chain over a dummy `T_p(0)`: fake bytes of `T_p(1)`'s
    /// shape over `T_p(1)`'s exposure, the chain's key tail and its public
    /// values — accepted as the base step; refused with base 0 (the dummy
    /// is no proof) and refused when the dummy carries another hash of
    /// `T_p`'s key: `cargo test -p sba-replay --release the_chain_t_q -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn the_chain_t_q_over_a_dummy_previous_step() {
        let (params, vk, cap1) = real();
        let (_, _, cap2) = real_with_seed(6);
        let (outer, ovk, instance_q1, _proof_q1, cap_q1) = tq(&params, &vk, &cap1);
        let (step1, pparams, pvk, instance_p1, _proof_p1, cap_p1, claim1) =
            tp(&params, &vk, &cap1, &outer, &ovk, &instance_q1, &cap_q1);
        // what T_q(2) re-exposes of T_p(1): the challenges of the claim
        // T_p(1) opened (the transfer's), the claim of T_q(1) (G, u)
        let qc1 = q_circuit(&params, &vk, &cap1);
        let u_pi_in_tp1: Vec<usize> = qc1
            .ipa_challenge_slots(cap1.u.len())
            .iter()
            .map(|j| step1.group.instance_value_slots(*j)[0])
            .collect();
        let layout_p1 = step1.group.layout();
        let g_q1_in_tp1: Vec<usize> = [Slot::G(0), Slot::G(1)]
            .iter()
            .map(|s| layout_p1.iter().position(|x| x == s).unwrap())
            .collect();
        let u_q1_in_tp1 = step1.group.ipa_challenge_slots(cap_q1.u.len());
        let mut re_expose = g_q1_in_tp1.clone();
        re_expose.extend(u_q1_in_tp1.iter().copied());
        let build = |cap_p: &crate::capture::Capture<vesta::Affine>, base: bool| -> StepQChain {
            let mut group_tp = q::VerifierCircuit::over(&pparams, &pvk, cap_p);
            group_tp.expose_instance = false;
            group_tp.keys_as_inputs = true;
            group_tp.allow_base = true;
            group_tp.base = base;
            group_tp.opened_u_slots = vec![u_pi_in_tp1.clone()];
            group_tp.re_expose = re_expose.clone();
            let (_, sources_q1) = p::VerifierCircuit::shape(
                &cap_q1,
                &outer,
                ovk.fixed_commitments(),
                ovk.permutation_commitments(),
            );
            let (structure, shadow) = StructureQ::build(&outer, &ovk, &cap_q1, &sources_q1);
            StepQChain {
                groups_pi: vec![q_circuit(&params, &vk, &cap2)],
                group_tp,
                field_tq: fieldside::fq::FieldSideCircuit {
                    structure,
                    shadow: Some(shadow),
                },
                links_tq: step1.group.links_for_field_side(),
            }
        };
        // the dummy T_p(0)'s instance: T_p(1)'s group side's exposure (all
        // `instance_p1` is), then the key tail — its own hash of T_q's key
        // (not checked by T_q), the hash of T_p's key it carries — then
        // [s_prev, s_next, D] and g, which T_q does not read
        let (kp_lo, kp_hi) = q::key_hash(&key_commitments_q(&q::VerifierCircuit::over(
            &pparams, &pvk, &cap_p1,
        )));
        // T_q's Fq limbs as T_p's instance holds them: the same integers in Fp
        let (kp_lo, kp_hi) = (pallas::Affine::embed(&kp_lo), pallas::Affine::embed(&kp_hi));
        assert_eq!(instance_p1.len(), step1.group.layout().len());
        let dummy_instance = |carried_lo: Fp| -> Vec<Fp> {
            let mut v = instance_p1.clone();
            v.extend([Fp::ZERO, Fp::ZERO, carried_lo, kp_hi]);
            v.extend([7, 8, 9, 7].map(|x| Fp::from(x as u64)));
            v
        };
        let fake = |inst: &[Fp], seed: u64| {
            fake_capture(
                &pparams,
                &pvk,
                inst,
                std::slice::from_ref(&claim1),
                StdRng::seed_from_u64(seed),
            )
            .unwrap()
            .0
        };
        let fake_p0 = fake(&dummy_instance(kp_lo), 3);
        assert_eq!(fake_p0.events.len(), cap_p1.events.len());
        let step = build(&fake_p0, true);
        let instance = step.instance();
        println!("chain T_q public inputs: {}", instance.len());
        let t = std::time::Instant::now();
        let mut k = 17;
        let prover = loop {
            match MockProver::run(k, &step, vec![instance.clone()]) {
                Ok(p) => break p,
                Err(_) => {
                    k += 1;
                    assert!(k <= 20);
                }
            }
        };
        prover.assert_satisfied();
        println!(
            "chain T_q fits k = {k} (mock {:.1} s)",
            t.elapsed().as_secs_f64()
        );
        println!(
            "{:?}",
            halo2_proofs::dev::CircuitCost::<pallas::Point, _>::measure(k, &step)
        );
        // base 0: the dummy is no proof
        let dummy0 = build(&fake_p0, false);
        let pi = dummy0.instance();
        assert!(
            MockProver::run(k, &dummy0, vec![pi])
                .unwrap()
                .verify()
                .is_err()
        );
        // the dummy carrying another hash of T_p's key: refused at the base step
        let other = build(&fake(&dummy_instance(kp_lo + Fp::ONE), 4), true);
        let pi = other.instance();
        assert!(
            MockProver::run(k, &other, vec![pi])
                .unwrap()
                .verify()
                .is_err()
        );
        let _ = K;
    }
}

// ---------------------------------------------------------------- keys, prover, decider

use crate::capture::{Capture, capture, fake_capture};
use crate::persist::ChainState;
use crate::wire::ProvenStep;
use bitcoin::{Block, BlockHash};
use blake2::{Blake2s256, Digest};
use ff::PrimeField;
use halo2_proofs::arithmetic::CurveAffine;
use halo2_proofs::plonk::{self, ProvingKey, VerifyingKey};
use halo2_proofs::poly::commitment::{Claim, Params};
use halo2_proofs::transcript::{Blake2bWrite, Challenge255, EncodedChallenge, Transcript};
use rand::rngs::OsRng;
use sba_circuit::{K, TransferCircuit, TransferParams, TransferStatement};
use sba_core::batch::{BatchParams, BatchWitness, StateOpening};
use sba_indexer::{BlockId, ChainError, ChainSource, Indexer, StateStore};

/// Positions in a group side's layout: its claim's `G` and `u`.
fn claim_positions(g: &q::VerifierCircuit, k: usize) -> Vec<usize> {
    let layout = g.layout();
    let mut v: Vec<usize> = [q::Slot::G(0), q::Slot::G(1)]
        .iter()
        .map(|s| layout.iter().position(|x| x == s).expect("G exposed"))
        .collect();
    v.extend(g.ipa_challenge_slots(k));
    v
}
fn claim_positions_p(g: &p::VerifierCircuit, k: usize) -> Vec<usize> {
    let layout = g.layout();
    let mut v: Vec<usize> = [p::Slot::G(0), p::Slot::G(1)]
        .iter()
        .map(|s| layout.iter().position(|x| x == s).expect("G exposed"))
        .collect();
    v.extend(g.ipa_challenge_slots(k));
    v
}

/// A claim read out of public inputs at `positions` (`G` coordinates, then
/// `u`, 128-bit values carried as one cell each).
fn claim_at<C: crate::native::Limbs>(
    values: &[C::Base],
    positions: &[usize],
) -> Result<Claim<C>, String> {
    use ff::Field;
    let at = |i: usize| -> Result<C::Base, String> {
        values
            .get(positions[i])
            .copied()
            .ok_or_else(|| "short instance".to_string())
    };
    let g: C = Option::from(C::from_xy(at(0)?, at(1)?)).ok_or("G off the curve")?;
    let mut u = Vec::with_capacity(positions.len() - 2);
    for i in 2..positions.len() {
        u.push(C::from_limbs(&[at(i)?, C::Base::ZERO]));
    }
    Ok(Claim { g, u })
}

/// The key commitments a group side exposes (`Source::Key` order).
fn key_commitments_q(g: &q::VerifierCircuit) -> Vec<vesta::Affine> {
    g.sources
        .iter()
        .filter_map(|s| {
            if let q::Source::Key(c) = s {
                Some(*c)
            } else {
                None
            }
        })
        .collect()
}
fn key_commitments_p(g: &p::VerifierCircuit) -> Vec<pallas::Affine> {
    g.sources
        .iter()
        .filter_map(|s| {
            if let p::Source::Key(c) = s {
                Some(*c)
            } else {
                None
            }
        })
        .collect()
}
/// Where a group side's layout puts the j-th instance value of the proof
/// it verifies (one cell).
fn pos_q(g: &q::VerifierCircuit, j: usize) -> usize {
    g.layout()
        .iter()
        .position(|s| matches!(s, q::Slot::InstanceValue(i, _) if *i == j))
        .expect("exposed")
}
fn pos_p(g: &p::VerifierCircuit, j: usize) -> usize {
    g.layout()
        .iter()
        .position(|s| matches!(s, p::Slot::InstanceValue(i, _) if *i == j))
        .expect("exposed")
}
/// Where a `q` group side exposes its `base` bit.
fn base_slot_q(g: &q::VerifierCircuit) -> usize {
    g.layout()
        .iter()
        .position(|s| matches!(s, q::Slot::Base))
        .expect("base")
}
fn key_slots_q(g: &q::VerifierCircuit) -> Vec<usize> {
    g.layout()
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s, q::Slot::Key(..)))
        .map(|(i, _)| i)
        .collect()
}
fn key_slots_p(g: &p::VerifierCircuit) -> Vec<usize> {
    g.layout()
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s, p::Slot::Key(..)))
        .map(|(i, _)| i)
        .collect()
}

/// The chain's circuits from the previous step's captures (real or fake):
/// the shapes, and the values when the captures carry them.
pub struct Shaper<'k> {
    /// Blocks without events a step may close before its block (§3.9).
    pub n_empty: usize,
    pub tparams: &'k Params<vesta::Affine>,
    pub tvk: &'k VerifyingKey<vesta::Affine>,
    pub outer: &'k Params<pallas::Affine>,
    pub pparams: &'k Params<vesta::Affine>,
    pub pvk: &'k VerifyingKey<vesta::Affine>,
    pub ovk: &'k VerifyingKey<pallas::Affine>,
    pub n_slots: usize,
    pub batch_params: BatchParams,
}

impl Shaper<'_> {
    /// `T_q(i)`: the fragment's transfer captures; `T_p(i−1)`'s capture and
    /// the `T_p` circuit it is a proof of (for where its instance puts
    /// things); `T_q(i−1)`'s capture; the base bit.
    pub fn step_q(
        &self,
        caps: &[Capture<vesta::Affine>],
        prev_p: &Capture<vesta::Affine>,
        prev_sp: &StepPChain,
        prev_q: &Capture<pallas::Affine>,
        base: bool,
    ) -> StepQChain {
        let groups_pi: Vec<q::VerifierCircuit> = caps
            .iter()
            .map(|c| q::VerifierCircuit::over(self.tparams, self.tvk, c))
            .collect();
        let g_prev = &prev_sp.group_tq;
        let k_q = prev_q.u.len();
        // T_p(i−1)'s instance: the re-exposed T_q(i−1) values (the u's of
        // the n+1 claims T_p(i−1) opened) sit at pos_p(j) for j in g_prev.re_expose
        let n = caps.len();
        let k_t = K as usize;
        let mut opened_u_slots = Vec::new();
        let mut it = g_prev.re_expose.iter();
        for _ in 0..n {
            opened_u_slots.push(
                (0..k_t)
                    .map(|_| pos_p(g_prev, *it.next().expect("re-exposed")))
                    .collect::<Vec<_>>(),
            );
        }
        let k_p = prev_p.u.len();
        opened_u_slots.push(
            (0..k_p)
                .map(|_| pos_p(g_prev, *it.next().expect("re-exposed")))
                .collect::<Vec<_>>(),
        );
        // T_q(i−1)'s claim (G, u), then T_p(i−1)'s s_next and g, as T_p(i−1)
        // instance indices (its instance ends [s_prev, s_next, D, g])
        let mut re_expose = claim_positions_p(g_prev, k_q);
        let n_p = prev_p.instance.len();
        re_expose.push(n_p - 3);
        re_expose.push(n_p - 1);
        let mut group_tp = q::VerifierCircuit::over(self.pparams, self.pvk, prev_p);
        group_tp.expose_instance = false;
        group_tp.keys_as_inputs = true;
        group_tp.allow_base = true;
        group_tp.base = base;
        group_tp.opened_u_slots = opened_u_slots;
        group_tp.re_expose = re_expose;
        // the field side of T_q(i−1): its values in T_p(i−1)'s instance as
        // T_p(i−1)'s group side laid them out
        let (_, sources) = p::VerifierCircuit::shape(
            prev_q,
            self.outer,
            self.ovk.fixed_commitments(),
            self.ovk.permutation_commitments(),
        );
        let (structure, shadow) =
            fieldside::fq::Structure::build(self.outer, self.ovk, prev_q, &sources);
        StepQChain {
            groups_pi,
            group_tp,
            field_tq: fieldside::fq::FieldSideCircuit {
                structure,
                shadow: Some(shadow),
            },
            links_tq: g_prev.links_for_field_side(),
        }
    }

    /// `T_p(i)`: over `T_q(i)`'s capture and circuit, the transfer
    /// captures, `T_p(i−1)`'s capture (its field side) and the previous
    /// `T_p` circuit, the batch witness and the slot data.
    #[allow(clippy::too_many_arguments)]
    pub fn step_p(
        &self,
        cap_q: &Capture<pallas::Affine>,
        sq: &StepQChain,
        caps: &[Capture<vesta::Affine>],
        prev_p: &Capture<vesta::Affine>,
        prev_sp: &StepPChain,
        witness: Option<BatchWitness>,
        slot_proof: Vec<Option<usize>>,
        used: Vec<bool>,
    ) -> StepPChain {
        let offsets = sq.offsets();
        let off_tp = offsets[caps.len()];
        let k_t = K as usize;
        let k_p = prev_p.u.len();
        // T_q(i) opened T_q(i−1)'s claim: its u's are the re-exposed values
        // of T_p(i−1)'s instance at the claim's positions (after G's two);
        // the last two re-exposed are T_p(i−1)'s s_next and g
        let re = &sq.group_tp.re_expose;
        let claim_q_prev_in_tp = &re[..re.len() - 2];
        let u_q_prev_in_tq: Vec<usize> = claim_q_prev_in_tp[2..]
            .iter()
            .map(|j| off_tp + pos_q(&sq.group_tp, *j))
            .collect();
        // what T_p(i) re-exposes for T_q(i+1): the u's of the n+1 claims it
        // opens — the transfers' (their parts' squeezes) and T_p(i−1)'s
        // (the T_p part's squeezes)
        let mut re_expose = Vec::new();
        for (i, g) in sq.groups_pi.iter().enumerate() {
            re_expose.extend(g.ipa_challenge_slots(k_t).iter().map(|p| offsets[i] + p));
        }
        re_expose.extend(
            sq.group_tp
                .ipa_challenge_slots(k_p)
                .iter()
                .map(|p| off_tp + p),
        );
        let (kinds, sources) = p::VerifierCircuit::shape(
            cap_q,
            self.outer,
            self.ovk.fixed_commitments(),
            self.ovk.permutation_commitments(),
        );
        let instance_q_len = sq.instance_limbs_when_verified().len();
        let group_tq = p::VerifierCircuit {
            kinds,
            sources,
            params_w: self.outer.get_w(),
            params_u: self.outer.get_u(),
            lagrange: self.outer.get_g_lagrange()[..instance_q_len].to_vec(),
            instance_limbs: sq.instance_limbs_when_verified(),
            expose_instance: false,
            opened_u_slots: vec![u_q_prev_in_tq],
            re_expose,
            keys_as_inputs: true,
            allow_base: false,
            base: false,
            capture: Some(cap_q.clone()),
        };
        let mut fields_pi = Vec::new();
        let mut statement_positions = Vec::new();
        for (i, (cap, g)) in caps.iter().zip(&sq.groups_pi).enumerate() {
            let (_, src) = q::VerifierCircuit::shape(
                cap,
                self.tparams,
                self.tvk.fixed_commitments(),
                self.tvk.permutation_commitments(),
            );
            let (structure, shadow) =
                fieldside::fp::Structure::build(self.tparams, self.tvk, cap, &src);
            fields_pi.push((
                fieldside::fp::FieldSideCircuit {
                    structure,
                    shadow: Some(shadow),
                },
                g.links_for_field_side(),
                offsets[i],
            ));
            statement_positions.push(
                (0..cap.instance.len())
                    .map(|j| offsets[i] + g.instance_value_slots(j)[0])
                    .collect(),
            );
        }
        let (_, src_p) = q::VerifierCircuit::shape(
            prev_p,
            self.pparams,
            self.pvk.fixed_commitments(),
            self.pvk.permutation_commitments(),
        );
        let (structure, shadow) =
            fieldside::fp::Structure::build(self.pparams, self.pvk, prev_p, &src_p);
        let field_tp = (
            fieldside::fp::FieldSideCircuit {
                structure,
                shadow: Some(shadow),
            },
            sq.group_tp.links_for_field_side(),
            off_tp,
        );
        let s_next_prev = re[re.len() - 2];
        let g_prev = re[re.len() - 1];
        let _ = prev_sp;
        StepPChain {
            group_tq,
            fields_pi,
            field_tp,
            batch: BatchCircuit {
                n: self.n_slots,
                n_empty: self.n_empty,
                params: self.batch_params,
                witness,
            },
            statement_positions,
            slot_proof,
            used,
            prev_s_next: Some(off_tp + pos_q(&sq.group_tp, s_next_prev)),
            prev_g: Some(off_tp + pos_q(&sq.group_tp, g_prev)),
            base_pos: Some(off_tp + base_slot_q(&sq.group_tp)),
        }
    }
}

/// The shapes and keys of the chain's two circuits, made once, and the
/// dummy step 0 the first real step builds on.
pub struct ChainKeys {
    pub n_proofs: usize,
    pub n_slots: usize,
    pub n_empty: usize,
    pub tparams: Params<vesta::Affine>,
    pub tvk: VerifyingKey<vesta::Affine>,
    pub outer: Params<pallas::Affine>,
    pub ovk: VerifyingKey<pallas::Affine>,
    pub pparams: Params<vesta::Affine>,
    pub pvk: VerifyingKey<vesta::Affine>,
    pub step_q: StepQChain,
    pub step_p: StepPChain,
    pub batch_params: BatchParams,
    /// The digest of the genesis opening, the state before step 1 (what
    /// the dummy step 0 exposes as its `g`).
    pub genesis_digest: Fp,
    /// What only the prover needs; `None` for a key set read for deciding
    /// alone ([`Self::read_for_decider`]).
    pub prover: Option<ProverKeys>,
}

/// The prover's part of a key set: the two proving keys (a gigabyte on
/// disk, ten times that resident as cosets), the padding proofs and the
/// dummy step 0 the chain starts from. The decider needs none of it: it
/// verifies with the parameters, the verifying keys and the shapes.
pub struct ProverKeys {
    pub opk: ProvingKey<pallas::Affine>,
    pub ppk: ProvingKey<vesta::Affine>,
    /// One valid transfer proof of the sample statement per fragment slot,
    /// all distinct: the verifier's MSM merges equal points, so identical
    /// proofs in two slots would open identical claims and `T_p`'s proof
    /// would have one term fewer than the keys' shape.
    pub padding: Vec<(TransferStatement, Vec<u8>)>,
    pub step0: Artifacts,
}

const KEYS_META_VERSION: u8 = 1;

impl ChainKeys {
    /// Write the four keys, the two parameter sets and a line of metadata
    /// under `dir` (`t_q.vk`, `t_q.pk`, `t_p.vk`, `t_p.pk`, `t_q.params`,
    /// `t_p.params`, `meta`): the keys through the vendored `halo2_proofs`'
    /// `keys_io` (hundreds of megabytes a proving key at k = 18, no
    /// cosets), the parameters 16 MB each (minutes to make at k = 18, a
    /// second to read), the metadata the sizes and the key set's id.
    /// The shapes are not written: [`Self::read`] rebuilds them from the
    /// keys, as they are a function of the keys' structure.
    pub fn write(&self, dir: &std::path::Path) -> std::io::Result<()> {
        use std::io::{BufWriter, Write};
        std::fs::create_dir_all(dir)?;
        let file = |name: &str| -> std::io::Result<BufWriter<std::fs::File>> {
            Ok(BufWriter::new(std::fs::File::create(dir.join(name))?))
        };
        let p = self.prover().map_err(std::io::Error::other)?;
        self.ovk.write(&mut file("t_q.vk")?)?;
        p.opk.write(&mut file("t_q.pk")?)?;
        self.pvk.write(&mut file("t_p.vk")?)?;
        p.ppk.write(&mut file("t_p.pk")?)?;
        // the parameters too: `Params::new` at k = 18 hashes 2^18 points to
        // the curve, minutes; their file is 16 MB and reads in a second
        self.outer.write(&mut file("t_q.params")?)?;
        self.pparams.write(&mut file("t_p.params")?)?;
        // the transfer circuit's parameters and verifying key, so a reader
        // need not generate them (seconds each; the decider's read is the
        // one that minds)
        self.tparams.write(&mut file("t.params")?)?;
        self.tvk.write(&mut file("t.vk")?)?;
        let mut meta = vec![KEYS_META_VERSION];
        for v in [
            self.n_proofs as u32,
            self.n_slots as u32,
            self.n_empty as u32,
            self.outer.k(),
            self.pparams.k(),
        ] {
            meta.extend_from_slice(&v.to_le_bytes());
        }
        meta.extend_from_slice(&self.id());
        file("meta")?.write_all(&meta)
    }

    /// Whether `dir` holds a key set of these sizes (its metadata agrees).
    pub fn on_disk(
        dir: &std::path::Path,
        n_proofs: usize,
        n_slots: usize,
        n_empty: usize,
        k_q: u32,
        k_p: u32,
    ) -> bool {
        let Ok(meta) = std::fs::read(dir.join("meta")) else {
            return false;
        };
        let mut want = vec![KEYS_META_VERSION];
        for v in [n_proofs as u32, n_slots as u32, n_empty as u32, k_q, k_p] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        meta.len() == want.len() + 32 && meta[..want.len()] == want[..]
    }

    /// Read a key set written by [`Self::write`] for these sizes, and
    /// rebuild everything else: the transfer key and `n` fresh sample
    /// proofs (the padding), the two circuits' shapes by the bootstrap's
    /// rounds over fake captures — under the final keys from the start, so
    /// no key generation — and a fresh dummy step 0 under `genesis`. The
    /// metadata's id must be the keys' id.
    #[allow(clippy::too_many_arguments)]
    pub fn read(
        dir: &std::path::Path,
        n_proofs: usize,
        n_slots: usize,
        n_empty: usize,
        k_q: u32,
        k_p: u32,
        batch_params: BatchParams,
        genesis: &StateOpening,
    ) -> Result<Self, String> {
        Self::read_inner(
            dir,
            n_proofs,
            n_slots,
            n_empty,
            k_q,
            k_p,
            batch_params,
            genesis,
            true,
        )
    }

    /// The decider's part of a key set written by [`Self::write`]: the
    /// parameters, the two verifying keys, the transfer key and the shapes
    /// — no proving key read (a gigabyte less on disk, ten less resident),
    /// no padding proved, no step 0; the shapes are rebuilt over fake
    /// captures of the transfer statement, as they depend on the keys'
    /// structure alone (the full read rebuilds them from fresh padding
    /// proofs each time, so they cannot depend on a proof's values). The
    /// metadata's id must be the keys' id, as for [`Self::read`]. The
    /// result decides steps ([`ChainDecider`]) and reads states
    /// ([`Self::state_of_step`]); [`ChainProver::new`] refuses it.
    #[allow(clippy::too_many_arguments)]
    pub fn read_for_decider(
        dir: &std::path::Path,
        n_proofs: usize,
        n_slots: usize,
        n_empty: usize,
        k_q: u32,
        k_p: u32,
        batch_params: BatchParams,
        genesis: &StateOpening,
    ) -> Result<Self, String> {
        Self::read_inner(
            dir,
            n_proofs,
            n_slots,
            n_empty,
            k_q,
            k_p,
            batch_params,
            genesis,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_inner(
        dir: &std::path::Path,
        n_proofs: usize,
        n_slots: usize,
        n_empty: usize,
        k_q: u32,
        k_p: u32,
        batch_params: BatchParams,
        genesis: &StateOpening,
        with_prover: bool,
    ) -> Result<Self, String> {
        use crate::step4::StepQN;
        use std::io::BufReader;
        if !Self::on_disk(dir, n_proofs, n_slots, n_empty, k_q, k_p) {
            return Err("no key set of these sizes on disk".into());
        }
        let meta = std::fs::read(dir.join("meta")).map_err(err)?;
        let stored_id: [u8; 32] = meta[meta.len() - 32..].try_into().unwrap();
        let mut t = std::time::Instant::now();
        let lap = |t: &mut std::time::Instant, what: &str| {
            println!("keys read: {what} {:.1} s", t.elapsed().as_secs_f64());
            *t = std::time::Instant::now();
        };
        // the parameters from their files when present (written since 12
        // November; made and written here otherwise, so the next read is fast)
        fn params_from<C: CurveAffine>(dir: &std::path::Path, name: &str, k: u32) -> Params<C> {
            if let Ok(f) = std::fs::File::open(dir.join(name))
                && let Ok(p) = Params::<C>::read(&mut std::io::BufReader::new(f))
                && p.k() == k
            {
                return p;
            }
            let p = Params::<C>::new(k);
            if let Ok(f) = std::fs::File::create(dir.join(name)) {
                let _ = p.write(&mut std::io::BufWriter::new(f));
            }
            p
        }
        let outer: Params<pallas::Affine> = params_from(dir, "t_q.params", k_q);
        let pparams: Params<vesta::Affine> = params_from(dir, "t_p.params", k_p);
        let open = |name: &str| -> Result<BufReader<std::fs::File>, String> {
            Ok(BufReader::new(
                std::fs::File::open(dir.join(name)).map_err(|e| format!("{name}: {e}"))?,
            ))
        };
        let ovk =
            VerifyingKey::<pallas::Affine>::read::<_, StepQChain>(&mut open("t_q.vk")?, &outer)
                .map_err(|e| format!("t_q.vk: {e}"))?;
        let pvk =
            VerifyingKey::<vesta::Affine>::read::<_, StepPChain>(&mut open("t_p.vk")?, &pparams)
                .map_err(|e| format!("t_p.vk: {e}"))?;
        let pks = if with_prover {
            let opk =
                ProvingKey::<pallas::Affine>::read::<_, StepQChain>(&mut open("t_q.pk")?, &outer)
                    .map_err(|e| format!("t_q.pk: {e}"))?;
            let ppk =
                ProvingKey::<vesta::Affine>::read::<_, StepPChain>(&mut open("t_p.pk")?, &pparams)
                    .map_err(|e| format!("t_p.pk: {e}"))?;
            Some((opk, ppk))
        } else {
            None
        };
        lap(
            &mut t,
            if with_prover {
                "params and key files"
            } else {
                "params and verifying keys"
            },
        );
        // the transfer key: its parameters and verifying key from their files
        // when present (written since 24 November), made otherwise and
        // written for the next read
        let (st, w) = crate::sample::sample();
        let tparams: Params<vesta::Affine> = params_from(dir, "t.params", K);
        let tvk = match std::fs::File::open(dir.join("t.vk")) {
            Ok(f) => VerifyingKey::<vesta::Affine>::read::<_, TransferCircuit>(
                &mut BufReader::new(f),
                &tparams,
            )
            .map_err(|e| format!("t.vk: {e}"))?,
            Err(_) => {
                let vk = plonk::keygen_vk(&tparams, &TransferCircuit::default()).map_err(err)?;
                if let Ok(f) = std::fs::File::create(dir.join("t.vk")) {
                    let _ = vk.write(&mut std::io::BufWriter::new(f));
                }
                vk
            }
        };
        // the padding for the prover: n fresh proofs of the sample statement,
        // captured; for the decider, fake captures of the same statement —
        // the shapes read only a capture's structure
        let mut padding = Vec::with_capacity(n_proofs);
        let mut caps: Vec<Capture<vesta::Affine>> = Vec::with_capacity(n_proofs);
        if with_prover {
            let tp = TransferParams::build().map_err(err)?;
            for _ in 0..n_proofs {
                let proof = tp.prove(&st, &w, &mut OsRng).map_err(err)?;
                caps.push(
                    capture(&tparams, &tvk, &st.to_field_elements(), &proof, &[]).map_err(err)?,
                );
                padding.push((st.clone(), proof));
            }
        } else {
            for _ in 0..n_proofs {
                let (cap, _) = fake_capture(&tparams, &tvk, &st.to_field_elements(), &[], OsRng)
                    .map_err(err)?;
                caps.push(cap);
            }
        }
        let claims_t: Vec<Claim<vesta::Affine>> = caps.iter().map(|c| c.claim()).collect();
        lap(
            &mut t,
            if with_prover {
                "transfer key and padding"
            } else {
                "transfer key"
            },
        );
        let k_p_usize = k_p as usize;
        // the shapes: the bootstrap's rounds with the final keys throughout
        let q0 = StepQN {
            groups: caps
                .iter()
                .map(|c| q::VerifierCircuit::over(&tparams, &tvk, c))
                .collect(),
        };
        let (cap_q0, _) = fake_capture(&outer, &ovk, &q0.instance(), &[], OsRng).map_err(err)?;
        let p0 = crate::prover::Keys::step_p(
            &q0,
            &cap_q0,
            &outer,
            &ovk,
            &tparams,
            &tvk,
            &caps,
            n_slots,
            batch_params,
            None,
            &[],
            &vec![false; n_proofs],
        )?;
        let mut claims_p0 = claims_t.clone();
        claims_p0.push(Claim {
            g: group::Curve::to_affine(&<vesta::Point as group::Group>::random(OsRng)),
            u: (1..=k_p_usize as u64).map(Fp::from).collect(),
        });
        let (cap_p0, _) =
            fake_capture(&pparams, &pvk, &p0.instance(), &claims_p0, OsRng).map_err(err)?;
        let shaper = Shaper {
            n_empty,
            tparams: &tparams,
            tvk: &tvk,
            outer: &outer,
            pparams: &pparams,
            pvk: &pvk,
            ovk: &ovk,
            n_slots,
            batch_params,
        };
        let p0_as_chain = StepPChain {
            group_tq: {
                let mut g = p0.group.clone();
                g.re_expose = {
                    let mut v = Vec::new();
                    for (i, gq) in q0.groups.iter().enumerate() {
                        v.extend(
                            gq.ipa_challenge_slots(K as usize)
                                .iter()
                                .map(|p| q0.offsets()[i] + p),
                        );
                    }
                    v.extend(gq_dummy_u(k_p_usize, q0.instance().len()));
                    v
                };
                g
            },
            fields_pi: Vec::new(),
            field_tp: (p0.fields[0].0.clone(), Vec::new(), 0),
            batch: p0.batch.clone(),
            statement_positions: Vec::new(),
            slot_proof: Vec::new(),
            used: Vec::new(),
            prev_s_next: None,
            prev_g: None,
            base_pos: None,
        };
        // rounds until the T_q instance length repeats, as generate() goes
        let mut cap_p = cap_p0;
        let mut sp = p0_as_chain;
        let mut cap_q = cap_q0;
        let mut sq_prev_len = 0usize;
        let (sq, sp, cap_q_final, cap_p_final) = loop {
            let sq = shaper.step_q(&caps, &cap_p, &sp, &cap_q, true);
            let (cap_q_next, _) = fake_capture(
                &outer,
                &ovk,
                &sq.instance(),
                std::slice::from_ref(&cap_q.claim()),
                OsRng,
            )
            .map_err(err)?;
            let sp_next = shaper.step_p(
                &cap_q_next,
                &sq,
                &caps,
                &cap_p,
                &sp,
                None,
                vec![None; n_slots],
                vec![false; n_proofs],
            );
            let mut claims_p = claims_t.clone();
            claims_p.push(cap_p.claim());
            let (cap_p_next, _) =
                fake_capture(&pparams, &pvk, &sp_next.instance(), &claims_p, OsRng).map_err(err)?;
            let len = sq.instance().len();
            let stable = len == sq_prev_len;
            sq_prev_len = len;
            if stable {
                break (sq, sp_next, cap_q_next, cap_p_next);
            }
            cap_p = cap_p_next;
            sp = sp_next;
            cap_q = cap_q_next;
        };
        let keys = ChainKeys {
            n_proofs,
            n_slots,
            n_empty,
            tparams,
            tvk,
            outer,
            ovk,
            pparams,
            pvk,
            step_q: sq.without_witnesses(),
            step_p: sp.without_witnesses(),
            batch_params,
            genesis_digest: genesis.digest(),
            prover: None,
        };
        lap(&mut t, "shapes");
        if keys.id() != stored_id {
            return Err("the key files are not the key set the metadata names".into());
        }
        let Some((opk, ppk)) = pks else {
            return Ok(keys);
        };
        // the dummy step 0 under genesis, as generate() makes it
        let sq0 = keys
            .shaper()
            .step_q(&caps, &cap_p_final, &keys.step_p, &cap_q_final, true);
        let (cap_q0f, _) = fake_capture(
            &keys.outer,
            &keys.ovk,
            &sq0.instance(),
            std::slice::from_ref(&cap_q_final.claim()),
            OsRng,
        )
        .map_err(err)?;
        let mut sp0 = keys.shaper().step_p(
            &cap_q0f,
            &sq0,
            &caps,
            &cap_p_final,
            &keys.step_p,
            None,
            vec![None; n_slots],
            vec![false; n_proofs],
        );
        let s0 = genesis.digest();
        let mut instance_p0 = sp0.group_tq.instance(&cap_q0f);
        instance_p0.extend(sp0.key_tail());
        instance_p0.extend([s0, s0, Fp::from(0u64), s0]);
        let mut claims_p0f = claims_t.clone();
        claims_p0f.push(claim_at::<vesta::Affine>(
            &sq0.instance(),
            &claim_positions(&sq0.group_tp, cap_p_final.u.len())
                .iter()
                .map(|p| sq0.offsets()[n_proofs] + p)
                .collect::<Vec<_>>(),
        )?);
        let (cap_p0f, _) = fake_capture(&keys.pparams, &keys.pvk, &instance_p0, &claims_p0f, OsRng)
            .map_err(err)?;
        sp0.batch.witness = None;
        lap(&mut t, "step 0");
        Ok(ChainKeys {
            prover: Some(ProverKeys {
                opk,
                ppk,
                padding,
                step0: Artifacts {
                    cap_q: cap_q0f,
                    cap_p: cap_p0f,
                    sq: sq0.without_witnesses(),
                    sp: sp0.without_witnesses(),
                },
            }),
            ..keys
        })
    }
}

/// What a step leaves for the next.
#[derive(Clone)]
pub struct Artifacts {
    pub cap_q: Capture<pallas::Affine>,
    pub cap_p: Capture<vesta::Affine>,
    pub sq: StepQChain,
    pub sp: StepPChain,
}

fn err<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

/// A key's representative (its `transcript_repr`, through the Blake2b
/// transcript), as bytes.
fn key_repr<C: CurveAffine>(vk: &VerifyingKey<C>) -> Vec<u8>
where
    C::Scalar: ff::FromUniformBytes<64>,
{
    let mut t = Blake2bWrite::<Vec<u8>, C, Challenge255<C>>::init(vec![]);
    vk.hash_into(&mut t).expect("hashing a key cannot fail");
    t.squeeze_challenge()
        .get_scalar()
        .to_repr()
        .as_ref()
        .to_vec()
}

impl ChainKeys {
    /// The key set's identifier: the fragment's sizes, both `k`, and both
    /// verifying keys' representatives, hashed. Keys are a function of the
    /// circuits' structure alone, so two bootstraps of one configuration
    /// agree on it; a chain state names the key set it was made under.
    pub fn id(&self) -> [u8; 32] {
        let mut h = Blake2s256::new();
        h.update(b"sba-replay chain keys v1");
        for v in [
            self.n_proofs as u32,
            self.n_slots as u32,
            self.n_empty as u32,
            self.outer.k(),
            self.pparams.k(),
        ] {
            h.update(v.to_le_bytes());
        }
        h.update(key_repr(&self.ovk));
        h.update(key_repr(&self.pvk));
        h.finalize().into()
    }

    /// What a deployment pins of this key set (`replay_pin`): [`Self::id`]
    /// and the two sets of commitment parameters, as they are written. A
    /// client that reads keys and parameters from files compares this with
    /// its deployment, so neither a key that is not this circuit's nor
    /// generators somebody chose are taken on the directory's word.
    pub fn pin(&self) -> [u8; 32] {
        struct Into<'a>(&'a mut Blake2s256);
        impl std::io::Write for Into<'_> {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.update(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut h = Blake2s256::new();
        h.update(b"sba-replay chain keys pin v1");
        h.update(self.id());
        self.outer
            .write(&mut Into(&mut h))
            .expect("hashing does not fail");
        h.update(b"/");
        self.pparams
            .write(&mut Into(&mut h))
            .expect("hashing does not fail");
        h.finalize().into()
    }

    /// The digest of the genesis opening, as the dummy step 0 exposes it:
    /// its `g`, the last of its public values `[s_prev, s_next, D, g]`.
    pub fn genesis_digest(&self) -> Fp {
        self.genesis_digest
    }

    /// The prover's part, or why there is none.
    pub fn prover(&self) -> Result<&ProverKeys, String> {
        self.prover
            .as_ref()
            .ok_or_else(|| "this key set was read for deciding alone: no proving keys".to_string())
    }

    /// Keys for fragments of `n_proofs` over `n_slots` at `k_q`, `k_p`,
    /// starting the chain from `genesis` (the state opening before the
    /// first block). Minutes: the two circuits are shaped from fake
    /// captures of each other until stable (three key generations a side).
    pub fn generate(
        n_proofs: usize,
        n_slots: usize,
        n_empty: usize,
        k_q: u32,
        k_p: u32,
        batch_params: BatchParams,
        genesis: &StateOpening,
    ) -> Result<Self, String> {
        use crate::step4::{StepPN, StepQN};
        let tp = TransferParams::build().map_err(err)?;
        let (st, w) = crate::sample::sample();
        let tparams: Params<vesta::Affine> = Params::new(K);
        let tvk = plonk::keygen_vk(&tparams, &TransferCircuit::default()).map_err(err)?;
        // n proofs of the sample, distinct (see `padding`)
        let mut padding = Vec::with_capacity(n_proofs);
        let mut caps: Vec<Capture<vesta::Affine>> = Vec::with_capacity(n_proofs);
        for _ in 0..n_proofs {
            let proof = tp.prove(&st, &w, &mut OsRng).map_err(err)?;
            caps.push(capture(&tparams, &tvk, &st.to_field_elements(), &proof, &[]).map_err(err)?);
            padding.push((st.clone(), proof));
        }
        let outer: Params<pallas::Affine> = Params::new(k_q);
        let pparams: Params<vesta::Affine> = Params::new(k_p);
        // placeholders of the right columns: a T_q of the transfer group
        // sides alone, a T_p over its fake with the relation
        let q0 = StepQN {
            groups: caps
                .iter()
                .map(|c| q::VerifierCircuit::over(&tparams, &tvk, c))
                .collect(),
        };
        let vk_q0 = plonk::keygen_vk(&outer, &q0.without_witnesses())
            .map_err(|e| format!("T_q keys: {e:?}"))?;
        let (cap_q0, _) = fake_capture(&outer, &vk_q0, &q0.instance(), &[], OsRng).map_err(err)?;
        let p0 = crate::prover::Keys::step_p(
            &q0,
            &cap_q0,
            &outer,
            &vk_q0,
            &tparams,
            &tvk,
            &caps,
            n_slots,
            batch_params,
            None,
            &[],
            &vec![false; n_proofs],
        )?;
        let vk_p0 = plonk::keygen_vk(&pparams, &p0.without_witnesses())
            .map_err(|e| format!("T_p keys: {e:?}"))?;
        let claims_t: Vec<Claim<vesta::Affine>> = caps.iter().map(|c| c.claim()).collect();
        // the placeholder opens what a chain T_p opens: the transfers' claims
        // and a previous T_p's — one of k_p challenges (any values: a claim's
        // shape is its challenge count)
        let k_p = k_p as usize;
        let mut claims_p0 = claims_t.clone();
        claims_p0.push(Claim {
            g: group::Curve::to_affine(&<vesta::Point as group::Group>::random(OsRng)),
            u: (1..=k_p as u64).map(Fp::from).collect(),
        });
        let (cap_p0, _) =
            fake_capture(&pparams, &vk_p0, &p0.instance(), &claims_p0, OsRng).map_err(err)?;
        // the placeholder T_p as a StepPChain shape is not available; the
        // first chain round shapes group_tp over the StepPN fake through a
        // minimal StepPChain-like view of it
        let _ = StepPN::instance;
        let shaper0 = Shaper {
            n_empty,
            tparams: &tparams,
            tvk: &tvk,
            outer: &outer,
            pparams: &pparams,
            pvk: &vk_p0,
            ovk: &vk_q0,
            n_slots,
            batch_params,
        };
        // round 1: T_q over (p0 fake, q0 fake); p0's group side is a StepPN's
        // — it exposed every T_q(−1) instance value, so re_expose/opened
        // positions are read off it as if it had re-exposed them
        let p0_as_chain = StepPChain {
            group_tq: {
                let mut g = p0.group.clone();
                // every value is exposed; mark the ones the chain re-exposes
                g.re_expose = {
                    let mut v = Vec::new();
                    for (i, gq) in q0.groups.iter().enumerate() {
                        v.extend(
                            gq.ipa_challenge_slots(K as usize)
                                .iter()
                                .map(|p| q0.offsets()[i] + p),
                        );
                    }
                    v.extend(gq_dummy_u(k_p, q0.instance().len()));
                    v
                };
                g
            },
            fields_pi: Vec::new(),
            field_tp: (p0.fields[0].0.clone(), Vec::new(), 0),
            batch: p0.batch.clone(),
            statement_positions: Vec::new(),
            slot_proof: Vec::new(),
            used: Vec::new(),
            prev_s_next: None,
            prev_g: None,
            base_pos: None,
        };
        let sq1 = shaper0.step_q(&caps, &cap_p0, &p0_as_chain, &cap_q0, true);
        let vk_q1 = plonk::keygen_vk(&outer, &sq1.without_witnesses())
            .map_err(|e| format!("T_q keys: {e:?}"))?;
        let (cap_q1, _) = fake_capture(
            &outer,
            &vk_q1,
            &sq1.instance(),
            std::slice::from_ref(&cap_q0.claim()),
            OsRng,
        )
        .map_err(err)?;
        let shaper1 = Shaper {
            n_empty,
            tparams: &tparams,
            tvk: &tvk,
            outer: &outer,
            pparams: &pparams,
            pvk: &vk_p0,
            ovk: &vk_q1,
            n_slots,
            batch_params,
        };
        let sp1 = shaper1.step_p(
            &cap_q1,
            &sq1,
            &caps,
            &cap_p0,
            &p0_as_chain,
            None,
            vec![None; n_slots],
            vec![false; n_proofs],
        );
        let vk_p1 = plonk::keygen_vk(&pparams, &sp1.without_witnesses())
            .map_err(|e| format!("T_p keys: {e:?}"))?;
        let mut claims_p1 = claims_t.clone();
        claims_p1.push(cap_p0.claim());
        let (cap_p1, _) =
            fake_capture(&pparams, &vk_p1, &sp1.instance(), &claims_p1, OsRng).map_err(err)?;
        // round 2: over the chain-shaped fakes; the shapes must now be stable
        let shaper2 = Shaper {
            n_empty,
            tparams: &tparams,
            tvk: &tvk,
            outer: &outer,
            pparams: &pparams,
            pvk: &vk_p1,
            ovk: &vk_q1,
            n_slots,
            batch_params,
        };
        let sq2 = shaper2.step_q(&caps, &cap_p1, &sp1, &cap_q1, true);
        let vk_q2 = plonk::keygen_vk(&outer, &sq2.without_witnesses())
            .map_err(|e| format!("T_q keys: {e:?}"))?;
        let (cap_q2, _) = fake_capture(
            &outer,
            &vk_q2,
            &sq2.instance(),
            std::slice::from_ref(&cap_q1.claim()),
            OsRng,
        )
        .map_err(err)?;
        let shaper3 = Shaper {
            n_empty,
            tparams: &tparams,
            tvk: &tvk,
            outer: &outer,
            pparams: &pparams,
            pvk: &vk_p1,
            ovk: &vk_q2,
            n_slots,
            batch_params,
        };
        let sp2 = shaper3.step_p(
            &cap_q2,
            &sq2,
            &caps,
            &cap_p1,
            &sp1,
            None,
            vec![None; n_slots],
            vec![false; n_proofs],
        );
        let vk_p2 = plonk::keygen_vk(&pparams, &sp2.without_witnesses())
            .map_err(|e| format!("T_p keys: {e:?}"))?;
        if sq2.instance().len() != sq1.instance().len()
            || sp2.instance().len() != sp1.instance().len()
        {
            return Err(format!(
                "shapes not stable: T_q {} → {}, T_p {} → {}",
                sq1.instance().len(),
                sq2.instance().len(),
                sp1.instance().len(),
                sp2.instance().len()
            ));
        }
        if vk_q2.fixed_commitments().len() != vk_q1.fixed_commitments().len()
            || vk_p2.fixed_commitments().len() != vk_p1.fixed_commitments().len()
        {
            return Err("key shapes not stable".into());
        }
        // round 3: the final keys over round-2 fakes, and the dummy step 0
        let shaper4 = Shaper {
            n_empty,
            tparams: &tparams,
            tvk: &tvk,
            outer: &outer,
            pparams: &pparams,
            pvk: &vk_p2,
            ovk: &vk_q2,
            n_slots,
            batch_params,
        };
        let mut claims_p2 = claims_t.clone();
        claims_p2.push(cap_p1.claim());
        let (cap_p2, _) =
            fake_capture(&pparams, &vk_p2, &sp2.instance(), &claims_p2, OsRng).map_err(err)?;
        let sq3 = shaper4.step_q(&caps, &cap_p2, &sp2, &cap_q2, true);
        let ovk = plonk::keygen_vk(&outer, &sq3.without_witnesses())
            .map_err(|e| format!("T_q keys: {e:?}"))?;
        let opk = plonk::keygen_pk(&outer, ovk.clone(), &sq3.without_witnesses())
            .map_err(|e| format!("T_q keys: {e:?}"))?;
        let (cap_q3, _) = fake_capture(
            &outer,
            &ovk,
            &sq3.instance(),
            std::slice::from_ref(&cap_q2.claim()),
            OsRng,
        )
        .map_err(err)?;
        let shaper5 = Shaper {
            n_empty,
            tparams: &tparams,
            tvk: &tvk,
            outer: &outer,
            pparams: &pparams,
            pvk: &vk_p2,
            ovk: &ovk,
            n_slots,
            batch_params,
        };
        let sp3 = shaper5.step_p(
            &cap_q3,
            &sq3,
            &caps,
            &cap_p2,
            &sp2,
            None,
            vec![None; n_slots],
            vec![false; n_proofs],
        );
        let pvk = plonk::keygen_vk(&pparams, &sp3.without_witnesses())
            .map_err(|e| format!("T_p keys: {e:?}"))?;
        let ppk = plonk::keygen_pk(&pparams, pvk.clone(), &sp3.without_witnesses())
            .map_err(|e| format!("T_p keys: {e:?}"))?;
        if ovk.fixed_commitments().len() != vk_q2.fixed_commitments().len()
            || pvk.fixed_commitments().len() != vk_p2.fixed_commitments().len()
        {
            return Err("final key shapes differ".into());
        }
        // the dummy step 0 under the final keys: T_q(0) a fake over the
        // final T_q key; T_p(0)'s instance what its group side exposes of
        // it, then [s0, s0, 0] with s0 the genesis digest; its proof a fake
        let shaper = Shaper {
            n_empty,
            tparams: &tparams,
            tvk: &tvk,
            outer: &outer,
            pparams: &pparams,
            pvk: &pvk,
            ovk: &ovk,
            n_slots,
            batch_params,
        };
        let (cap_q0f, _) = fake_capture(
            &outer,
            &ovk,
            &sq3.instance(),
            std::slice::from_ref(&cap_q2.claim()),
            OsRng,
        )
        .map_err(err)?;
        let sq0 = shaper.step_q(&caps, &cap_p2, &sp2, &cap_q2, true);
        let mut sp0 = shaper.step_p(
            &cap_q0f,
            &sq0,
            &caps,
            &cap_p2,
            &sp2,
            None,
            vec![None; n_slots],
            vec![false; n_proofs],
        );
        let s0 = genesis.digest();
        let mut instance_p0 = sp0.group_tq.instance(&cap_q0f);
        instance_p0.extend(sp0.key_tail());
        instance_p0.extend([s0, s0, Fp::from(0u64), s0]);
        let mut claims_p0f = claims_t.clone();
        claims_p0f.push(claim_at::<vesta::Affine>(
            &sq0.instance(),
            &claim_positions(&sq0.group_tp, cap_p2.u.len())
                .iter()
                .map(|p| sq0.offsets()[n_proofs] + p)
                .collect::<Vec<_>>(),
        )?);
        let (cap_p0f, _) =
            fake_capture(&pparams, &pvk, &instance_p0, &claims_p0f, OsRng).map_err(err)?;
        sp0.batch.witness = None;
        Ok(ChainKeys {
            n_proofs,
            n_slots,
            n_empty,
            tparams,
            tvk,
            outer,
            ovk,
            pparams,
            pvk,
            step_q: sq3.without_witnesses(),
            step_p: sp3.without_witnesses(),
            batch_params,
            genesis_digest: s0,
            prover: Some(ProverKeys {
                opk,
                ppk,
                padding,
                step0: Artifacts {
                    cap_q: cap_q0f,
                    cap_p: cap_p0f,
                    sq: sq0,
                    sp: sp0,
                },
            }),
        })
    }

    pub fn shaper(&self) -> Shaper<'_> {
        Shaper {
            n_empty: self.n_empty,
            tparams: &self.tparams,
            tvk: &self.tvk,
            outer: &self.outer,
            pparams: &self.pparams,
            pvk: &self.pvk,
            ovk: &self.ovk,
            n_slots: self.n_slots,
            batch_params: self.batch_params,
        }
    }
}

/// Placeholder positions for the round-0 placeholder (no T_p part exists).
fn gq_dummy_u(k: usize, n: usize) -> Vec<usize> {
    (0..k).map(|i| (n.saturating_sub(k)) + i).collect()
}

/// The chain prover: each call proves the next block from the previous
/// step's artifacts (the dummy step 0 first).
pub struct ChainProver<'k> {
    pub keys: &'k ChainKeys,
    pub prev: Artifacts,
    pub steps: usize,
    /// The state digest after the last step (the genesis digest before
    /// the first): the next block's witness must open from it.
    pub s: Fp,
}

impl<'k> ChainProver<'k> {
    pub fn new(keys: &'k ChainKeys) -> Result<Self, String> {
        Ok(ChainProver {
            keys,
            prev: keys.prover()?.step0.clone(),
            steps: 0,
            s: keys.genesis_digest(),
        })
    }

    /// The prover as a saved state left it: the previous step's captures
    /// with the keys' shapes (a step's shape is the keys', values apart).
    pub fn resume(keys: &'k ChainKeys, state: &ChainState) -> Result<Self, String> {
        if state.keys_id != keys.id() {
            return Err("the chain state is of another key set".into());
        }
        Ok(ChainProver {
            keys,
            prev: Artifacts {
                cap_q: state.cap_q.clone(),
                cap_p: state.cap_p.clone(),
                sq: keys.step_q.clone(),
                sp: keys.step_p.clone(),
            },
            steps: state.index as usize,
            s: state.s,
        })
    }

    /// What to save: `next_height` is the block the next step takes.
    pub fn state(&self, next_height: u32) -> ChainState {
        ChainState {
            keys_id: self.keys.id(),
            index: self.steps as u32,
            next_height,
            s: self.s,
            cap_q: self.prev.cap_q.clone(),
            cap_p: self.prev.cap_p.clone(),
        }
    }

    /// Prove the step closing blocks `first_height..=height`: the blocks
    /// before `height` without events (`witness.empty_appends`), then
    /// `height` with its statements and `transfers`.
    pub fn prove(
        &mut self,
        first_height: u32,
        height: u32,
        witness: &BatchWitness,
        opening_after: &StateOpening,
        transfers: &[(TransferStatement, Vec<u8>)],
    ) -> Result<ProvenStep, String> {
        let k = self.keys;
        if transfers.len() > k.n_proofs || witness.slots.len() > k.n_slots {
            return Err("fragment size".into());
        }
        // a block with fewer statements than the fragment: empty slots
        let mut witness = witness.clone();
        while witness.slots.len() < k.n_slots {
            witness.slots.push(None);
        }
        let witness = &witness;
        let statement = witness
            .check(&k.batch_params)
            .ok_or("the relation refuses the witness")?;
        if statement.s_prev != self.s {
            return Err("the witness does not open from the chain's state".into());
        }
        if statement.s_next != opening_after.digest() {
            return Err("the opening after is not the witness's".into());
        }
        let used: Vec<bool> = (0..k.n_proofs).map(|i| i < transfers.len()).collect();
        let mut transfers = transfers.to_vec();
        while transfers.len() < k.n_proofs {
            transfers.push(k.prover()?.padding[transfers.len()].clone());
        }
        let mut next = 0;
        let slot_proof: Vec<Option<usize>> = witness
            .slots
            .iter()
            .map(|s| match s {
                Some(s) if !s.statement.mint => {
                    next += 1;
                    Some(next - 1)
                }
                _ => None,
            })
            .collect();
        if next != used.iter().filter(|u| **u).count() {
            return Err("transfer slots and proofs differ".into());
        }
        let caps: Vec<Capture<vesta::Affine>> = transfers
            .iter()
            .map(|(st, proof)| {
                capture(&k.tparams, &k.tvk, &st.to_field_elements(), proof, &[]).map_err(err)
            })
            .collect::<Result<_, _>>()?;
        let shaper = k.shaper();
        let base = self.steps == 0;
        let sq = shaper.step_q(
            &caps,
            &self.prev.cap_p,
            &self.prev.sp,
            &self.prev.cap_q,
            base,
        );
        let instance_q = sq.instance();
        let mut tr = crate::native::PoseidonWrite::<_, pallas::Affine>::init(vec![]);
        plonk::create_proof_with_openings(
            &k.outer,
            &k.prover()?.opk,
            std::slice::from_ref(&sq),
            &[&[&instance_q[..]]],
            std::slice::from_ref(&self.prev.cap_q.claim()),
            OsRng,
            &mut tr,
        )
        .map_err(|e| format!("T_q: {e:?}"))?;
        let proof_q = tr.finalize();
        let cap_q = capture(
            &k.outer,
            &k.ovk,
            &instance_q,
            &proof_q,
            std::slice::from_ref(&self.prev.cap_q.claim()),
        )
        .map_err(err)?;
        let sp = shaper.step_p(
            &cap_q,
            &sq,
            &caps,
            &self.prev.cap_p,
            &self.prev.sp,
            Some(witness.clone()),
            slot_proof,
            used,
        );
        let instance_p = sp.instance();
        let mut claims: Vec<Claim<vesta::Affine>> = caps.iter().map(|c| c.claim()).collect();
        claims.push(self.prev.cap_p.claim());
        let mut tr = crate::native::PoseidonWrite::<_, vesta::Affine>::init(vec![]);
        plonk::create_proof_with_openings(
            &k.pparams,
            &k.prover()?.ppk,
            std::slice::from_ref(&sp),
            &[&[&instance_p[..]]],
            &claims,
            OsRng,
            &mut tr,
        )
        .map_err(|e| format!("T_p: {e:?}"))?;
        let proof_p = tr.finalize();
        let cap_p = capture(&k.pparams, &k.pvk, &instance_p, &proof_p, &claims).map_err(err)?;
        self.prev = Artifacts {
            cap_q,
            cap_p,
            sq: sq.without_witnesses(),
            sp: sp.without_witnesses(),
        };
        self.steps += 1;
        self.s = statement.s_next;
        Ok(ProvenStep {
            first_height,
            height,
            slots: witness
                .slots
                .iter()
                .map(|s| s.as_ref().map(|s| s.statement))
                .collect(),
            opening_after: *opening_after,
            instance_q,
            proof_q,
            instance_p,
            proof_p,
        })
    }
}

/// The transfer statements and proofs of block `height` as the indexer
/// accepted them, the statement rebuilt as its verifier saw it: a burn's
/// is the transfer statement with the body's `v_burn` and the burn body's
/// `h_body` (the slot's `v_pub` is bound to it by the step's link).
pub fn transfers_of(
    idx: &Indexer,
    height: u32,
) -> Result<Vec<(TransferStatement, Vec<u8>)>, String> {
    use sba_core::envelope::{Envelope, parse_envelope};
    use sba_core::event::EventKind;
    let d = &idx.deployment;
    idx.state
        .events
        .iter()
        .filter(|e| matches!(e.kind, EventKind::Transfer | EventKind::Burn) && e.height == height)
        .map(|ev| {
            let (body, h_body, v_burn, proof) = match parse_envelope(&ev.raw).map_err(err)? {
                Envelope::Transfer(t) => {
                    let h = t.body.h_body(&d.const_salt);
                    (t.body, h, 0, t.proof)
                }
                Envelope::Burn(b) => {
                    let h = b.body.h_body(&d.const_salt);
                    (b.body.base, h, b.body.v_burn, b.proof)
                }
                Envelope::Mint(_) => {
                    return Err("a transfer event carrying a mint envelope".into());
                }
            };
            let r_anchor = idx
                .root_at(body.h_anchor)
                .ok_or("the anchor's root is not replayed")?;
            Ok((
                TransferStatement {
                    const_salt: d.const_salt_fp(),
                    r_anchor,
                    nullifiers: body.nullifiers,
                    pk_eph: body.pk_eph,
                    ct_note: body.ct_note,
                    h_body,
                    v_burn,
                },
                proof,
            ))
        })
        .collect()
}

/// A chain source whose tip is held at `tip`: the indexer replays up to
/// that block and no further, one step's block at a time.
pub struct Capped<'c> {
    pub inner: &'c dyn ChainSource,
    pub tip: u32,
}

impl ChainSource for Capped<'_> {
    fn tip(&self) -> Result<BlockId, ChainError> {
        let t = self.inner.tip()?;
        if t.height <= self.tip {
            return Ok(t);
        }
        match self.inner.block_hash(self.tip)? {
            Some(hash) => Ok(BlockId {
                height: self.tip,
                hash,
            }),
            None => Ok(t),
        }
    }
    fn block_hash(&self, height: u32) -> Result<Option<BlockHash>, ChainError> {
        if height > self.tip {
            return Ok(None);
        }
        self.inner.block_hash(height)
    }
    fn partial_blocks(&self) -> bool {
        self.inner.partial_blocks()
    }
    fn block(&self, hash: &BlockHash) -> Result<Block, ChainError> {
        self.inner.block(hash)
    }
}

/// What stops a step: the chain reorganised below the proven chain
/// (`fork` is the last height still on it — rewind to the last step at
/// or below it), or anything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepError {
    Reorg { fork: u32 },
    Other(String),
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StepError::Reorg { fork } => write!(
                f,
                "the chain reorganised: block {} is the last still on it",
                fork
            ),
            StepError::Other(e) => f.write_str(e),
        }
    }
}

impl From<String> for StepError {
    fn from(e: String) -> Self {
        StepError::Other(e)
    }
}

/// Replay the indexer's next blocks from `chain` (persisting through
/// `store`, if any) and prove them as the chain's next steps: blocks
/// without a shielded event are closed by the step of the first block
/// with one after them, up to the keys' `n_empty` of them, or by the
/// last block ready when no more are (§3.9). A block with more statements
/// than a fragment holds (the keys' slots, or transfer proofs) is proven
/// as consecutive fragments of the same block ([`fragments`]), one step
/// each, the last closing it; a block within one fragment is one step. A block is ready when it has
/// `confirm` blocks above it (a step is never cut at the very tip, which
/// a one-block reorganisation would undo); with `settle`, the runner
/// waits up to that long (looking every `poll`) for more ready blocks
/// before it cuts a step of empty ones, so a quiet chain costs a step per
/// `settle`, not per block. `None` when no block is ready; otherwise the
/// steps and the time spent waiting. The indexer must stand exactly where
/// the prover does (`reconcile`); a reorganisation below the proven chain
/// is [`StepError::Reorg`] — the caller rewinds to the last step still on
/// the chain (`ChainKeys::state_of_step`) and goes on. It is seen at the
/// first call after it, ready block or none: before `None` the runner
/// checks that the last replayed block is still on the chain
/// ([`reorg_below`]), since the sync that would notice runs only for a
/// ready block.
#[allow(clippy::too_many_arguments)]
pub fn prove_next_step(
    prover: &mut ChainProver,
    idx: &mut Indexer,
    mut store: Option<&mut dyn StateStore>,
    chain: &dyn ChainSource,
    confirm: u32,
    settle: std::time::Duration,
    poll: std::time::Duration,
) -> Result<Option<(Vec<ProvenStep>, std::time::Duration)>, StepError> {
    let started = std::time::Instant::now();
    let mut waited = std::time::Duration::ZERO;
    let first = idx.next_height();
    let n_empty = prover.keys.n_empty;
    let mut empties: Vec<sba_core::tree::MerklePath> = Vec::new();
    let mut prev: Option<StateOpening> = None;
    let ready = |h: u32| -> Result<bool, StepError> {
        Ok(chain.tip().map_err(err)?.height >= h.saturating_add(confirm))
    };
    loop {
        let height = idx.next_height();
        if !ready(height)? {
            // nothing more is ready: a step of the empty blocks so far, if any
            let Some(last) = empties.pop() else {
                // nothing to prove; but what was replayed must still be on
                // the chain, or the caller has a rewind to do now
                if let Some(fork) = reorg_below(idx, chain)? {
                    return Err(StepError::Reorg { fork });
                }
                return Ok(None);
            };
            let merged = BatchWitness {
                prev: prev.expect("a prefix has an opening"),
                empty_appends: empties,
                slots: vec![None; prover.keys.n_slots],
                final_block: true,
                root_append: Some(last),
            };
            let opening_after = idx.state.opening(idx.next_height());
            let step = prover.prove(first, height - 1, &merged, &opening_after, &[])?;
            return Ok(Some((vec![step], waited)));
        }
        let blocks_before = idx.state.blocks.len();
        // the store reborrowed for this block only
        let store_now: Option<&mut dyn StateStore> = match store.as_mut() {
            Some(s) => Some(&mut **s),
            None => None,
        };
        let report = idx
            .sync_with(
                &Capped {
                    inner: chain,
                    tip: height,
                },
                store_now,
            )
            .map_err(err)?;
        if let Some(fork) = report.rolled_back_to {
            return Err(StepError::Reorg { fork });
        }
        if idx.state.blocks.len() != blocks_before + 1 || idx.state.last_height() != Some(height) {
            return Err("the sync did not replay exactly the next block"
                .to_string()
                .into());
        }
        let witness = idx
            .state
            .batches
            .pop()
            .ok_or_else(|| "the replayed block left no batch witness".to_string())?;
        let prev = *prev.get_or_insert(witness.prev);
        let has_events = witness.slots.iter().any(|s| s.is_some());
        let mut more = ready(height + 1)?;
        // at the confirmed tip with an empty block: wait for more, up to `settle`
        while !has_events && !more && empties.len() < n_empty && started.elapsed() < settle {
            std::thread::sleep(poll);
            waited += poll;
            more = ready(height + 1)?;
        }
        if has_events || empties.len() == n_empty || !more {
            let k = prover.keys;
            let frags = fragments(
                prev,
                empties,
                witness.slots,
                witness.root_append,
                k.n_slots,
                k.n_proofs,
                &k.batch_params,
            )?;
            let opening_after = idx.state.opening(idx.next_height());
            let transfers = transfers_of(idx, height)?;
            let n = frags.len();
            let mut steps = Vec::with_capacity(n);
            let mut taken = 0;
            for (j, w) in frags.iter().enumerate() {
                // the fragment's transfer proofs, in slot order
                let n_tr = w
                    .slots
                    .iter()
                    .filter(|s| matches!(s, Some(sw) if !sw.statement.mint))
                    .count();
                let tr = transfers
                    .get(taken..taken + n_tr)
                    .ok_or_else(|| "fewer transfer proofs than transfer slots".to_string())?;
                taken += n_tr;
                let after = if j + 1 == n {
                    opening_after
                } else {
                    w.next_opening(&k.batch_params)
                        .ok_or_else(|| "the relation refuses a fragment of the block".to_string())?
                };
                // the empty blocks before are the first fragment's
                let first = if j == 0 { first } else { height };
                steps.push(prover.prove(first, height, w, &after, tr)?);
            }
            if taken != transfers.len() {
                return Err("transfer slots and proofs differ".to_string().into());
            }
            return Ok(Some((steps, waited)));
        }
        // a block without events: its root append joins the prefix
        empties.push(
            witness
                .root_append
                .ok_or_else(|| "a replayed block without its root append".to_string())?,
        );
    }
}

/// Cut a block's slots into fragments: each holds at most `n_slots` slots
/// and at most `n_proofs` transfer slots (`transfer[i]` says whether slot
/// `i` is one; a mint carries no proof). The lengths in order; one
/// fragment, possibly empty, for a block without events.
pub fn cut_slots(transfer: &[bool], n_slots: usize, n_proofs: usize) -> Result<Vec<usize>, String> {
    if n_slots == 0 {
        return Err("a fragment of no slots".into());
    }
    let mut lengths = Vec::new();
    let (mut len, mut proofs) = (0usize, 0usize);
    for &t in transfer {
        if t && n_proofs == 0 {
            return Err("a transfer slot under keys without transfer proofs".into());
        }
        if len == n_slots || (t && proofs == n_proofs) {
            lengths.push(len);
            len = 0;
            proofs = 0;
        }
        len += 1;
        proofs += usize::from(t);
    }
    lengths.push(len);
    Ok(lengths)
}

/// A block's batch witness as the fragments the keys take, each opening
/// from the state the one before leaves ([`BatchWitness::next_opening`]):
/// the first carries the blocks without events before, the last closes
/// the block; one witness when the block fits a fragment.
pub fn fragments(
    prev: StateOpening,
    empty_appends: Vec<sba_core::tree::MerklePath>,
    slots: Vec<Option<sba_core::batch::SlotWitness>>,
    root_append: Option<sba_core::tree::MerklePath>,
    n_slots: usize,
    n_proofs: usize,
    p: &BatchParams,
) -> Result<Vec<BatchWitness>, String> {
    let transfer: Vec<bool> = slots
        .iter()
        .map(|s| matches!(s, Some(sw) if !sw.statement.mint))
        .collect();
    let lengths = cut_slots(&transfer, n_slots, n_proofs)?;
    let n = lengths.len();
    let mut slots = slots.into_iter();
    let mut empty_appends = empty_appends;
    let mut root_append = root_append;
    let mut prev = prev;
    let mut out = Vec::with_capacity(n);
    for (j, len) in lengths.into_iter().enumerate() {
        let last = j + 1 == n;
        let w = BatchWitness {
            prev,
            empty_appends: std::mem::take(&mut empty_appends),
            slots: slots.by_ref().take(len).collect(),
            final_block: last,
            root_append: if last { root_append.take() } else { None },
        };
        if !last {
            prev = w
                .next_opening(p)
                .ok_or_else(|| "the relation refuses a fragment of the block".to_string())?;
        }
        out.push(w);
    }
    Ok(out)
}

/// Is the last block the indexer replayed still on the chain? `None` when
/// it is (or nothing was replayed); otherwise the last replayed height
/// that is — the fork the indexer's own sync would roll back to — or the
/// block before the activation when none is.
pub fn reorg_below(idx: &Indexer, chain: &dyn ChainSource) -> Result<Option<u32>, StepError> {
    let Some(last) = idx.state.blocks.last() else {
        return Ok(None);
    };
    if chain.block_hash(last.height).map_err(err)? == Some(last.hash) {
        return Ok(None);
    }
    for cp in idx.state.blocks.iter().rev().skip(1) {
        if chain.block_hash(cp.height).map_err(err)? == Some(cp.hash) {
            return Ok(Some(cp.height));
        }
    }
    Ok(Some(idx.deployment.activation_height.saturating_sub(1)))
}

/// Put the indexer where the prover is: blocks it replayed beyond
/// `next_height − 1` (a run that synced and did not prove) are rolled back,
/// in memory and in `store`; batch witnesses in memory are dropped (the
/// next sync makes the one needed).
pub fn reconcile(
    idx: &mut Indexer,
    store: Option<&mut dyn StateStore>,
    next_height: u32,
) -> Result<(), String> {
    if idx.next_height() > next_height {
        let keep = next_height.saturating_sub(1);
        idx.state.rollback_to(keep);
        if let Some(store) = store {
            store.rollback_to(&idx.state, keep).map_err(err)?;
        }
    }
    if idx.next_height() != next_height {
        return Err(format!(
            "the indexer stands at block {}, the chain at {next_height}",
            idx.next_height()
        ));
    }
    idx.state.batches.clear();
    Ok(())
}

/// The claims a step's proofs opened, read out of its public inputs: the
/// one `T_q(i)` opened (`T_q(i−1)`'s, re-exposed from `T_p(i−1)`'s
/// instance) and those `T_p(i)` opened (the transfers' and `T_p(i−1)`'s,
/// from `T_q(i)`'s instance).
pub fn claims_of_step(
    k: &ChainKeys,
    step: &ProvenStep,
) -> Result<(Claim<pallas::Affine>, Vec<Claim<vesta::Affine>>), String> {
    let sq = &k.step_q;
    let offsets = sq.offsets();
    let off_tp = offsets[k.n_proofs];
    let iq = &step.instance_q;
    if step.instance_p.len() < 4 {
        return Err("short T_p instance".into());
    }
    // the last two re-exposed values are T_p(i−1)'s s_next and g
    let re = &sq.group_tp.re_expose;
    let claim_q_prev_pos: Vec<usize> = re[..re.len() - 2]
        .iter()
        .map(|j| off_tp + pos_q(&sq.group_tp, *j))
        .collect();
    // a Pallas claim carried in Fq cells: its coordinates are Fp values
    // (the same integers), its challenges 128-bit
    let as_fp: Vec<Fp> = iq
        .iter()
        .map(|v| Option::from(Fp::from_repr(v.to_repr())).ok_or("a value above p"))
        .collect::<Result<_, _>>()?;
    let claim_q_prev = claim_at::<pallas::Affine>(&as_fp, &claim_q_prev_pos)?;
    let mut claims: Vec<Claim<vesta::Affine>> = Vec::new();
    for (i, g) in sq.groups_pi.iter().enumerate() {
        let pos: Vec<usize> = claim_positions(g, K as usize)
            .iter()
            .map(|p| offsets[i] + p)
            .collect();
        claims.push(claim_at::<vesta::Affine>(iq, &pos)?);
    }
    let k_p = k.pparams.k() as usize;
    let pos: Vec<usize> = claim_positions(&sq.group_tp, k_p)
        .iter()
        .map(|p| off_tp + p)
        .collect();
    claims.push(claim_at::<vesta::Affine>(iq, &pos)?);
    Ok((claim_q_prev, claims))
}

/// The step's heights on the wire against the opening after it. The
/// opening's height is inside its digest, which is `s_next`, a public
/// input of the proof; the wire's `height` and `first_height` are not,
/// so a decider that read them would read a label anyone can rewrite.
/// The opening stands at the block after the step's last when the step
/// closes it, and at the step's own block when the step is a fragment
/// leaving it in progress (statements applied); the first block of the
/// step is not above the last. Checked before any proof.
pub fn check_heights(step: &ProvenStep) -> Result<(), String> {
    let o = &step.opening_after;
    if o.applied == 0 {
        if step.height.checked_add(1) != Some(o.height) {
            return Err(format!(
                "the step's height {} is not the opening's ({}, the block after the step)",
                step.height, o.height
            ));
        }
    } else if step.height != o.height {
        return Err(format!(
            "the step's height {} is not the opening's ({}, the block a fragment leaves in progress)",
            step.height, o.height
        ));
    }
    if step.first_height > step.height {
        return Err(format!(
            "the step's first block {} is above its last {}",
            step.first_height, step.height
        ));
    }
    Ok(())
}

/// The step's public inputs against the keys' shape, before any value is
/// read at a position the layouts name: the slot count of a fragment, and
/// the lengths `T_q`'s and `T_p`'s instance columns have under these keys.
/// A step off the wire carries any lengths (`wire.rs` reads whatever the
/// counts say); a decider that indexed them would panic on a short one,
/// and a proof verifies against the values given, so a longer or shorter
/// column is not something the proofs alone refuse.
pub fn check_shape(
    step: &ProvenStep,
    n_slots: usize,
    len_q: usize,
    len_p: usize,
) -> Result<(), String> {
    if step.slots.len() != n_slots {
        return Err(format!(
            "{} slots on the wire, the keys take {n_slots}",
            step.slots.len()
        ));
    }
    if step.instance_q.len() != len_q {
        return Err(format!(
            "T_q's instance has {} values on the wire, the keys' shape {len_q}",
            step.instance_q.len()
        ));
    }
    if step.instance_p.len() != len_p {
        return Err(format!(
            "T_p's instance has {} values on the wire, the keys' shape {len_p}",
            step.instance_p.len()
        ));
    }
    Ok(())
}

impl ChainKeys {
    /// The lengths of `T_q`'s and `T_p`'s instance columns under these
    /// keys: every group side's layout and the key tail, then for `T_p`
    /// the batch relation's three values and `g`.
    pub fn instance_lengths(&self) -> (usize, usize) {
        let sq = &self.step_q;
        let len_q = sq.offsets()[self.n_proofs] + sq.group_tp.layout().len() + 4;
        let len_p = self.step_p.group_tq.layout().len() + 4 + 3 + 1;
        (len_q, len_p)
    }

    /// [`check_heights`] and [`check_shape`] for a step under these keys.
    pub fn check_step(&self, step: &ProvenStep) -> Result<(), String> {
        check_heights(step)?;
        let (len_q, len_p) = self.instance_lengths();
        check_shape(step, self.n_slots, len_q, len_p)
    }

    /// The prover's state right after `step` (the `index`-th), from the
    /// step alone: its two proofs captured again with the claims they
    /// opened — what the prover saved then, rebuilt — so a chain can be
    /// rewound to any step on disk (a reorganisation below later steps).
    pub fn state_of_step(&self, step: &ProvenStep, index: u32) -> Result<ChainState, String> {
        self.check_step(step)?;
        let (claim_q_prev, claims) = claims_of_step(self, step)?;
        let cap_q = capture(
            &self.outer,
            &self.ovk,
            &step.instance_q,
            &step.proof_q,
            std::slice::from_ref(&claim_q_prev),
        )
        .map_err(err)?;
        let cap_p = capture(
            &self.pparams,
            &self.pvk,
            &step.instance_p,
            &step.proof_p,
            &claims,
        )
        .map_err(err)?;
        let n = step.instance_p.len();
        Ok(ChainState {
            keys_id: self.id(),
            index,
            next_height: step.opening_after.height,
            s: step.instance_p[n - 3],
            cap_q,
            cap_p,
        })
    }
}

/// What one step alone attests from the genesis ([`ChainDecider::decide_latest`]):
/// the state's digest and where it stands. `height` is the block in
/// progress (the first whose root is not in the root tree) and `applied`
/// how many of its statements the digest already has; between blocks
/// `applied` is 0 and the digest is the state after block `height − 1`.
/// A digest mid-block is the state after some of block `height`'s
/// statements, of no complete block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Latest {
    pub height: u32,
    pub applied: u32,
    pub digest: Fp,
}

impl Latest {
    /// The last block all of whose statements the digest has applied:
    /// the one before `height`; none at the first block.
    pub fn complete_height(&self) -> Option<u32> {
        self.height.checked_sub(1)
    }

    /// Whether the digest stands between blocks, i.e. is the state after
    /// [`Self::complete_height`] and nothing of block `height`.
    pub fn between_blocks(&self) -> bool {
        self.applied == 0
    }
}

/// The client's decider for the chain: from the keys alone.
pub struct ChainDecider<'k> {
    pub keys: &'k ChainKeys,
}

impl ChainDecider<'_> {
    /// Decide step `index` (1 for the first real block) against the
    /// client's state digest; the digest after on success.
    pub fn decide(&self, step: &ProvenStep, index: usize, s_prev: Fp) -> Result<Fp, String> {
        self.verify(step)?;
        let sq = &self.keys.step_q;
        let off_tp = sq.offsets()[self.keys.n_proofs];
        let want_base = if index == 1 {
            pallas::Scalar::from(1u64)
        } else {
            pallas::Scalar::from(0u64)
        };
        if step.instance_q[off_tp + base_slot_q(&sq.group_tp)] != want_base {
            return Err("the base bit is not the step's".into());
        }
        let ip = &step.instance_p;
        if ip[ip.len() - 4] != s_prev {
            return Err("s_prev is not the client's state".into());
        }
        Ok(self.public_values(step)?.1)
    }

    /// Both proofs verified natively with the claims and the keys read out
    /// of the public inputs: `T_q(i)` with `T_q(i−1)`'s claim (re-exposed
    /// from `T_p(i−1)`'s instance), `T_p(i)` with the transfers' claims and
    /// `T_p(i−1)`'s (from `T_q(i)`'s instance); both keys' commitments
    /// against the deployment's. First the wire's heights against the
    /// opening's and its lengths against the keys' shape ([`check_heights`],
    /// [`check_shape`]).
    fn verify(&self, step: &ProvenStep) -> Result<(), String> {
        // `SB_DECIDE_TIMING=1` prints the split of a decision: the shape and
        // claims read, each proof's verification, the public values.
        let timing = std::env::var_os("SB_DECIDE_TIMING").is_some();
        let mut t = std::time::Instant::now();
        let mut lap = |what: &str| {
            if timing {
                println!("decide: {what} {:.3} s", t.elapsed().as_secs_f64());
                t = std::time::Instant::now();
            }
        };
        let k = self.keys;
        k.check_step(step)?;
        let sq = &k.step_q;
        let sp = &k.step_p;
        let off_tp = sq.offsets()[k.n_proofs];
        let iq = &step.instance_q;
        let ip = &step.instance_p;
        let (claim_q_prev, claims) = claims_of_step(k, step)?;
        lap("shape, keys and claims read");
        // T_p(i−1)'s key
        let keys_p = key_commitments_q(&sq.group_tp);
        for (i, pos) in key_slots_q(&sq.group_tp).chunks(2).enumerate() {
            use pasta_curves::arithmetic::CurveAffine;
            let c = keys_p[i].coordinates().unwrap();
            if iq[off_tp + pos[0]] != *c.x() || iq[off_tp + pos[1]] != *c.y() {
                return Err("T_p's key is not the deployment's".into());
            }
        }
        let (lo, hi) = q::key_hash(&keys_p);
        let n_q = iq.len();
        if iq[n_q - 4] != lo || iq[n_q - 3] != hi {
            return Err("T_q's hash of T_p's key is not the deployment's".into());
        }
        let mut tr = crate::native::PoseidonRead::<_, pallas::Affine>::init(&step.proof_q[..]);
        plonk::verify_proof_with_openings(
            &k.outer,
            &k.ovk,
            plonk::SingleVerifier::new(&k.outer),
            &[&[&iq[..]]],
            &mut tr,
            std::slice::from_ref(&claim_q_prev),
        )
        .map_err(|e| format!("T_q: {e:?}"))?;
        lap("T_q verified");
        // T_q(i)'s key as T_p exposed it
        let keys_q = key_commitments_p(&sp.group_tq);
        for (i, pos) in key_slots_p(&sp.group_tq).chunks(2).enumerate() {
            use pasta_curves::arithmetic::CurveAffine;
            let c = keys_q[i].coordinates().unwrap();
            if ip[pos[0]] != *c.x() || ip[pos[1]] != *c.y() {
                return Err("T_q's key is not the deployment's".into());
            }
        }
        let (lo, hi) = p::key_hash(&keys_q);
        let n_p = ip.len();
        if ip[n_p - 8] != lo || ip[n_p - 7] != hi {
            return Err("T_p's hash of T_q's key is not the deployment's".into());
        }
        let mut tr = crate::native::PoseidonRead::<_, vesta::Affine>::init(&step.proof_p[..]);
        plonk::verify_proof_with_openings(
            &k.pparams,
            &k.pvk,
            plonk::SingleVerifier::new(&k.pparams),
            &[&[&ip[..]]],
            &mut tr,
            &claims,
        )
        .map_err(|e| format!("T_p: {e:?}"))?;
        lap("T_p verified");
        Ok(())
    }

    /// Decide the latest step alone, from the keys and the deployment's
    /// genesis digest: the step's `g` must be the genesis — the base step
    /// set it to its `s_prev` and every step since carried it — so one
    /// step attests the whole history from the genesis. Returns the
    /// block height and the state digest after it — the height from the
    /// opening, which `s_next` binds, not from the wire.
    pub fn decide_latest(&self, step: &ProvenStep) -> Result<Latest, String> {
        self.verify(step)?;
        let (_, s_next) = self.public_values(step)?;
        Ok(Latest {
            height: step.opening_after.height,
            applied: step.opening_after.applied,
            digest: s_next,
        })
    }

    /// Both proofs verified with the claims and keys read out of the
    /// public inputs; `D` and `s_next` against the step's data; `g`
    /// against the genesis. What `decide` adds is the base bit for the
    /// index and `s_prev` for the running digest.
    fn public_values(&self, step: &ProvenStep) -> Result<(Fp, Fp), String> {
        let ip = &step.instance_p;
        let n = ip.len();
        if ip[n - 2] != sba_core::batch::batch_digest(&step.slots) {
            return Err("D is not the digest of the statements".into());
        }
        if ip[n - 3] != step.opening_after.digest() {
            return Err("s_next is not the opening's digest".into());
        }
        if ip[n - 1] != self.keys.genesis_digest() {
            return Err("the chain's genesis is not the deployment's".into());
        }
        Ok((ip[n - 4], ip[n - 3]))
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;
    use ff::Field;

    /// What `decide_latest` reports for a step whose state is `o`.
    fn latest(o: &sba_core::batch::StateOpening) -> Latest {
        Latest {
            height: o.height,
            applied: o.applied,
            digest: o.digest(),
        }
    }

    /// The wire's heights against the opening's, before any proof: the
    /// opening stands at the block after the step, the first block is not
    /// above the last; each off by one is refused.
    #[test]
    fn the_wire_shape_is_checked_against_the_keys() {
        let step = ProvenStep {
            first_height: 1001,
            height: 1003,
            slots: vec![None, None],
            opening_after: sba_core::batch::StateOpening {
                root: Fp::from(1u64),
                size: 2,
                nf_root: Fp::from(3u64),
                nf_size: 4,
                h_root: Fp::from(5u64),
                height: 1004,
                applied: 0,
            },
            instance_q: vec![pallas::Scalar::from(1u64); 5],
            proof_q: vec![],
            instance_p: vec![Fp::from(2u64); 4],
            proof_p: vec![],
        };
        assert!(check_shape(&step, 2, 5, 4).is_ok());
        // a slot, a value of either column more or less: refused
        assert!(check_shape(&step, 1, 5, 4).is_err());
        assert!(check_shape(&step, 3, 5, 4).is_err());
        assert!(check_shape(&step, 2, 4, 4).is_err());
        assert!(check_shape(&step, 2, 6, 4).is_err());
        assert!(check_shape(&step, 2, 5, 3).is_err());
        assert!(check_shape(&step, 2, 5, 5).is_err());
        // an empty step is refused for the shape, not by indexing it
        let mut empty = step.clone();
        empty.slots.clear();
        empty.instance_q.clear();
        empty.instance_p.clear();
        assert!(check_shape(&empty, 2, 5, 4).is_err());
    }

    #[test]
    fn the_wire_heights_are_checked_against_the_opening() {
        let step = ProvenStep {
            first_height: 1001,
            height: 1003,
            slots: vec![None, None],
            opening_after: sba_core::batch::StateOpening {
                root: Fp::from(1u64),
                size: 2,
                nf_root: Fp::from(3u64),
                nf_size: 4,
                h_root: Fp::from(5u64),
                height: 1004,
                applied: 0,
            },
            instance_q: vec![],
            proof_q: vec![],
            instance_p: vec![],
            proof_p: vec![],
        };
        assert_eq!(check_heights(&step), Ok(()));
        let mut bad = step.clone();
        bad.height = 1004;
        assert!(
            check_heights(&bad).is_err(),
            "the wire's height above the opening's"
        );
        bad.height = 1002;
        assert!(check_heights(&bad).is_err(), "below it");
        let mut bad = step.clone();
        bad.opening_after.height = 1003;
        assert!(
            check_heights(&bad).is_err(),
            "the opening at the step's own block"
        );
        let mut bad = step.clone();
        bad.first_height = 1004;
        assert!(
            check_heights(&bad).is_err(),
            "the first block above the last"
        );
        bad.first_height = 1003;
        assert_eq!(check_heights(&bad), Ok(()), "one block");
        // a fragment leaving its block in progress: the opening at the
        // step's own block, statements applied
        let mut frag = step.clone();
        frag.opening_after.applied = 2;
        assert!(
            check_heights(&frag).is_err(),
            "applied, yet the opening at the block after"
        );
        frag.opening_after.height = 1003;
        assert_eq!(check_heights(&frag), Ok(()), "a fragment of block 1003");
        frag.height = 1002;
        assert!(check_heights(&frag).is_err(), "a fragment of another block");
        let mut bad = step;
        bad.height = u32::MAX;
        assert!(check_heights(&bad).is_err(), "no wrap");
    }

    #[test]
    fn a_block_is_cut_into_fragments_by_slots_and_proofs() {
        let (t, m) = (true, false);
        assert_eq!(cut_slots(&[], 3, 2), Ok(vec![0]));
        assert_eq!(cut_slots(&[m, m], 3, 2), Ok(vec![2]));
        assert_eq!(cut_slots(&[m, m, m, m], 3, 2), Ok(vec![3, 1]));
        assert_eq!(cut_slots(&[t, t, t], 3, 2), Ok(vec![2, 1]));
        assert_eq!(cut_slots(&[t, m, t, m, t], 3, 2), Ok(vec![3, 2]));
        assert_eq!(cut_slots(&[m; 7], 3, 2), Ok(vec![3, 3, 1]));
        assert_eq!(cut_slots(&[t, t], 3, 1), Ok(vec![1, 1]));
        assert!(cut_slots(&[t], 3, 0).is_err());
        assert!(cut_slots(&[m], 0, 2).is_err());
    }

    /// A block of more statements than a fragment holds, cut into
    /// fragments the relation accepts one after the other, each opening
    /// from the state the one before leaves, the last leaving the
    /// indexer's.
    #[test]
    fn a_block_over_several_fragments_chains_through_the_relation() {
        let mut w = World::new();
        let (_, alice0) = w.alice.ivk.find_address(0);
        let mut chain = MockChain::new(ACTIVATION);
        let mut idx = w.indexer();
        let mints: Vec<_> = (0..5).map(|i| w.mint_tx(&alice0, 100 + i).0).collect();
        chain.push_block(mints);
        idx.sync(&chain).unwrap();
        let p = idx.batch_params();
        let wit = idx.state.batches.pop().unwrap();
        let after = idx.state.opening(idx.next_height());
        let frags = fragments(
            wit.prev,
            Vec::new(),
            wit.slots.clone(),
            wit.root_append.clone(),
            2,
            1,
            &p,
        )
        .unwrap();
        assert_eq!(
            frags.iter().map(|f| f.slots.len()).collect::<Vec<_>>(),
            vec![2, 2, 1]
        );
        let mut s = wit.prev.digest();
        for (j, f) in frags.iter().enumerate() {
            assert_eq!(f.final_block, j == 2);
            let st = f.check(&p).expect("the relation accepts the fragment");
            assert_eq!(st.s_prev, s);
            s = st.s_next;
            if j < 2 {
                let o = f.next_opening(&p).unwrap();
                assert_eq!((o.height, o.applied), (ACTIVATION, 2 * (j as u32 + 1)));
                assert_eq!(frags[j + 1].prev, o);
            }
        }
        assert_eq!(
            s,
            after.digest(),
            "the last fragment leaves the indexer's state"
        );
        // one fragment when the block fits
        let one = fragments(
            wit.prev,
            Vec::new(),
            wit.slots.clone(),
            wit.root_append.clone(),
            8,
            2,
            &p,
        )
        .unwrap();
        assert_eq!(one, vec![wit]);
    }

    /// A reorganisation of blocks already replayed is reported by the
    /// runner at once, with the fork, even when no block is ready — the
    /// case the chain test's reorganisation is in (the replacing block at
    /// the same height), found when that test first ran, 19 November.
    #[test]
    fn a_reorganisation_of_replayed_blocks_is_seen_when_nothing_is_ready() {
        let w = World::new();
        let mut chain = MockChain::new(ACTIVATION);
        let mut idx = w.indexer();
        chain.push_block(vec![]);
        chain.push_block(vec![]);
        idx.sync(&chain).unwrap();
        assert_eq!(idx.state.last_height(), Some(ACTIVATION + 1));
        assert_eq!(reorg_below(&idx, &chain).unwrap(), None);
        // the last block replaced by another at the same height
        chain.reorg_to(ACTIVATION);
        chain.push_block_salted(vec![], 1);
        assert_eq!(reorg_below(&idx, &chain).unwrap(), Some(ACTIVATION));
        // everything replaced: the fork is the block before the activation
        chain.reorg_to(ACTIVATION - 1);
        chain.push_block_salted(vec![], 2);
        chain.push_block_salted(vec![], 3);
        assert_eq!(reorg_below(&idx, &chain).unwrap(), Some(ACTIVATION - 1));
    }

    /// The verifier mirror takes one instance column: the relation shares
    /// the step's.
    #[test]
    fn the_chain_circuits_have_one_instance_column() {
        let mut cs = ConstraintSystem::<pallas::Base>::default();
        StepPChain::configure(&mut cs);
        assert_eq!(cs.num_instance_columns(), 1);
        let mut cs = ConstraintSystem::<vesta::Base>::default();
        StepQChain::configure(&mut cs);
        assert_eq!(cs.num_instance_columns(), 1);
    }
    use sb_common::carrier::carrier_output;
    use sba_core::note::decrypt_as_recipient;
    use sba_indexer::testing::{ACTIVATION, MockChain, World, tx_with};

    /// One key set, two blocks: `cargo test -p sba-replay --release two_blocks_through_the_chain -- --ignored --nocapture`
    /// (the server: keys at k = 18/18 — the chain's `T_p` over a two-proof
    /// `T_q` of ≈ 1 000 public inputs outgrows k = 17 — and six proofs,
    /// about an hour).
    #[test]
    #[ignore]
    fn two_blocks_through_the_chain() {
        let mut w = World::new();
        let (_, alice0) = w.alice.ivk.find_address(0);
        let (_, bob0) = w.bob.ivk.find_address(0);
        let mut chain = MockChain::new(ACTIVATION);
        let mut idx = w.indexer();
        let genesis = idx.state.opening(idx.next_height());
        let (m1, _) = w.mint_tx(&alice0, 1000);
        let (m2, _) = w.mint_tx(&alice0, 400);
        chain.push_block(vec![m1, m2]);
        idx.sync(&chain).unwrap();
        let bparams = idx.batch_params();
        let t = std::time::Instant::now();
        let keys = ChainKeys::generate(2, 3, 8, 18, 18, bparams, &genesis).unwrap();
        println!("chain keys: {:.1} s", t.elapsed().as_secs_f64());
        println!(
            "chain T_p shape: {:?}",
            halo2_proofs::dev::CircuitCost::<vesta::Point, _>::measure(18, &keys.step_p)
        );
        let mut prover = ChainProver::new(&keys).unwrap();
        let decider = ChainDecider { keys: &keys };
        // block 1000 (the two mints) as the first step: no transfers
        let mut s = genesis.digest();
        let w0 = idx.state.batches[0].clone();
        let o0 = idx.state.opening(idx.next_height());
        let t = std::time::Instant::now();
        let step1 = prover.prove(1000, 1000, &w0, &o0, &[]).unwrap();
        println!(
            "step 1 (two mints, base): {:.1} s, {} bytes",
            t.elapsed().as_secs_f64(),
            step1.to_bytes().len()
        );
        s = decider.decide(&step1, 1, s).unwrap();
        assert_eq!(s, o0.digest());
        // a base step over a dummy step 0 carrying another hash of T_q's
        // key: T_q(1) copies it as any, T_p(1) finds it is not its own
        let t = std::time::Instant::now();
        let mut other = ChainProver::new(&keys).unwrap();
        let mut claims: Vec<Claim<vesta::Affine>> = keys
            .prover()
            .unwrap()
            .padding
            .iter()
            .map(|(st, proof)| {
                capture(
                    &keys.tparams,
                    &keys.tvk,
                    &st.to_field_elements(),
                    proof,
                    &[],
                )
                .unwrap()
                .claim()
            })
            .collect();
        let sq = &keys.step_q;
        let pos: Vec<usize> = claim_positions(&sq.group_tp, other.prev.cap_p.u.len())
            .iter()
            .map(|p| sq.offsets()[keys.n_proofs] + p)
            .collect();
        claims.push(claim_at::<vesta::Affine>(&other.prev.cap_q.instance, &pos).unwrap());
        let mut inst = other.prev.cap_p.instance.clone();
        let n = inst.len();
        inst[n - 8] += Fp::ONE;
        other.prev.cap_p = fake_capture(&keys.pparams, &keys.pvk, &inst, &claims, OsRng)
            .unwrap()
            .0;
        let bad1 = other.prove(1000, 1000, &w0, &o0, &[]).unwrap();
        println!(
            "base step over a dummy with another key hash: {:.1} s",
            t.elapsed().as_secs_f64()
        );
        let e = decider.decide(&bad1, 1, genesis.digest()).unwrap_err();
        assert!(e.starts_with("T_p"), "{e}");
        assert!(decider.decide_latest(&bad1).is_err());
        // the prover put away and taken up again from its saved state
        let saved = prover.state(idx.next_height()).to_bytes();
        println!("chain state: {} bytes", saved.len());
        let restored = ChainState::from_bytes(&saved).unwrap();
        assert_eq!(
            (restored.index, restored.next_height, restored.s),
            (1, 1001, s)
        );
        // the keys written and read back (the shapes rebuilt without key
        // generation): the read set proves and decides from here on
        let dir = std::env::temp_dir().join(format!("sb-chain-keys-{}", std::process::id()));
        let t = std::time::Instant::now();
        keys.write(&dir).unwrap();
        let size: u64 = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum();
        println!(
            "keys written: {size} bytes in {:.1} s",
            t.elapsed().as_secs_f64()
        );
        // the generated set goes first: a key set is about ten gigabytes in
        // memory with its cosets, and the container holds one, not two
        let id = keys.id();
        drop(decider);
        drop(prover);
        drop(keys);
        let t = std::time::Instant::now();
        let keys = ChainKeys::read(&dir, 2, 3, 8, 18, 18, bparams, &genesis).unwrap();
        println!("keys read: {:.1} s", t.elapsed().as_secs_f64());
        assert_eq!(keys.id(), id);
        // the decider's part alone: no proving key read, no padding proved,
        // the same id, the same shapes, the same genesis digest; it decides
        // (below, on step 3) and refuses to prove
        let t = std::time::Instant::now();
        let slim = ChainKeys::read_for_decider(&dir, 2, 3, 8, 18, 18, bparams, &genesis).unwrap();
        println!("keys read for deciding: {:.1} s", t.elapsed().as_secs_f64());
        assert_eq!(slim.id(), id);
        assert!(slim.prover.is_none());
        assert_eq!(slim.genesis_digest(), keys.genesis_digest());
        assert_eq!(slim.instance_lengths(), keys.instance_lengths());
        assert_eq!(slim.step_q.offsets(), keys.step_q.offsets());
        assert_eq!(slim.n_slots, keys.n_slots);
        assert!(ChainProver::new(&slim).is_err());
        // the pin a deployment carries: the same for both reads, and another
        // once two generators of a parameter file change places — the id,
        // which the directory's own metadata vouches for, does not see that
        let pin = keys.pin();
        assert_eq!(slim.pin(), pin);
        assert_ne!(pin, id);
        let mut bytes = std::fs::read(dir.join("t_p.params")).unwrap();
        let (a, b) = (bytes[4..36].to_vec(), bytes[36..68].to_vec());
        assert_ne!(a, b);
        bytes[4..36].copy_from_slice(&b);
        bytes[36..68].copy_from_slice(&a);
        let exchanged = Params::<vesta::Affine>::read(&mut &bytes[..]).unwrap();
        let mut slim = slim;
        let honest = std::mem::replace(&mut slim.pparams, exchanged);
        assert_eq!(slim.id(), id, "the id does not cover the parameters");
        assert_ne!(slim.pin(), pin, "the pin does");
        slim.pparams = honest;
        assert_eq!(slim.pin(), pin);
        std::fs::remove_dir_all(&dir).unwrap();
        let decider = ChainDecider { keys: &keys };
        let mut prover = ChainProver::resume(&keys, &restored).unwrap();
        // block 1001: two transfers and a mint
        let notes: Vec<_> = idx.state.events[..2]
            .iter()
            .map(|ev| {
                let (pk_eph, ct) = &ev.outputs[0];
                let pt = decrypt_as_recipient(&w.alice.ivk.sk_view, pk_eph, ct).unwrap();
                (pt, ev.h_body, ev.first_position)
            })
            .collect();
        let e1 = w.transfer(
            &idx,
            1000,
            Some((notes[0].0, notes[0].1, 0, notes[0].2)),
            [(bob0, 700), (alice0, 300)],
        );
        let e2 = w.transfer(
            &idx,
            1000,
            Some((notes[1].0, notes[1].1, 0, notes[1].2)),
            [(bob0, 400), (alice0, 0)],
        );
        let (m3, _) = w.mint_tx(&alice0, 5);
        chain.push_block(vec![
            tx_with(vec![carrier_output(&e1.to_bytes())]),
            tx_with(vec![carrier_output(&e2.to_bytes())]),
            m3,
        ]);
        idx.sync(&chain).unwrap();
        let w1 = idx.state.batches[1].clone();
        let o1 = idx.state.opening(idx.next_height());
        let tr1 = transfers_of(&idx, 1001).unwrap();
        assert_eq!(tr1.len(), 2);
        let t = std::time::Instant::now();
        let step2 = prover.prove(1001, 1001, &w1, &o1, &tr1).unwrap();
        println!(
            "step 2 (two transfers, a mint): {:.1} s, {} bytes",
            t.elapsed().as_secs_f64(),
            step2.to_bytes().len()
        );
        s = decider.decide(&step2, 2, s).unwrap();
        assert_eq!(s, o1.digest());
        // the client of constant size: step 2 alone, from the genesis
        assert_eq!(decider.decide_latest(&step2).unwrap(), latest(&o1));
        assert_eq!(decider.decide_latest(&step1).unwrap(), latest(&o0));
        // a rogue prover restarting the chain at block 1001 (a base step over
        // the real T_p(1)): its g is block 1001's s_prev, not the genesis
        let mut rogue = ChainProver::resume(&keys, &restored).unwrap();
        rogue.steps = 0;
        let t = std::time::Instant::now();
        let rogue2 = rogue.prove(1001, 1001, &w1, &o1, &tr1).unwrap();
        println!(
            "rogue base step at block 1001: {:.1} s",
            t.elapsed().as_secs_f64()
        );
        assert_eq!(
            rogue2.instance_p.last(),
            Some(&o0.digest()),
            "its g is its s_prev"
        );
        assert!(decider.decide_latest(&rogue2).is_err(), "not the genesis");
        assert!(
            decider.decide(&rogue2, 2, o0.digest()).is_err(),
            "base at index 2"
        );
        // block 1002: one transfer (alice's change), padded to the fragment
        let ev = &idx.state.events[2];
        let (pk_eph, ct) = &ev.outputs[1];
        let change = decrypt_as_recipient(&w.alice.ivk.sk_view, pk_eph, ct).unwrap();
        let e3 = w.transfer(
            &idx,
            1001,
            Some((change, ev.h_body, 1, ev.first_position + 1)),
            [(bob0, 300), (alice0, 0)],
        );
        chain.push_block(vec![tx_with(vec![carrier_output(&e3.to_bytes())])]);
        // through the runner: the indexer stands at 1002, the chain has it
        reconcile(&mut idx, None, 1002).unwrap();
        let t = std::time::Instant::now();
        let zero = std::time::Duration::ZERO;
        let (mut steps, _) = prove_next_step(&mut prover, &mut idx, None, &chain, 0, zero, zero)
            .unwrap()
            .expect("the block is on the chain");
        assert_eq!(steps.len(), 1, "one block within one fragment: one step");
        let step3 = steps.remove(0);
        assert_eq!(step3.height, 1002);
        assert_eq!(idx.next_height(), 1003);
        assert!(
            idx.state.batches.is_empty(),
            "the runner consumed the witness"
        );
        let o2 = idx.state.opening(1003);
        assert!(
            prove_next_step(&mut prover, &mut idx, None, &chain, 0, zero, zero)
                .unwrap()
                .is_none(),
            "no block 1003 yet"
        );
        println!(
            "step 3 (one transfer, padded): {:.1} s, {} bytes",
            t.elapsed().as_secs_f64(),
            step3.to_bytes().len()
        );
        let t = std::time::Instant::now();
        s = decider.decide(&step3, 3, s).unwrap();
        println!("decide: {:.2} s", t.elapsed().as_secs_f64());
        assert_eq!(s, o2.digest());
        // the wrong index (base bit) and a wrong state are refused
        assert!(decider.decide(&step3, 1, o1.digest()).is_err());
        assert!(decider.decide(&step3, 3, genesis.digest()).is_err());
        let t = std::time::Instant::now();
        assert_eq!(decider.decide_latest(&step3).unwrap(), latest(&o2));
        println!("decide_latest: {:.2} s", t.elapsed().as_secs_f64());
        let mut other = step3.clone();
        *other.instance_p.last_mut().unwrap() = o0.digest();
        assert!(
            decider.decide_latest(&other).is_err(),
            "g is a public input of the proof"
        );
        // the heights on the wire are labels: the decider checks them
        // against the opening's, which s_next binds, both ways
        let mut mislabelled = step3.clone();
        mislabelled.height = 1003;
        assert!(
            decider.decide_latest(&mislabelled).is_err(),
            "a wire height off the opening's"
        );
        assert!(decider.decide(&mislabelled, 3, o1.digest()).is_err());
        assert!(keys.state_of_step(&mislabelled, 3).is_err());
        let mut mislabelled = step3.clone();
        mislabelled.opening_after.height = 1004;
        assert!(
            decider.decide_latest(&mislabelled).is_err(),
            "an opening height off the wire's (and off s_next)"
        );
        assert!(keys.state_of_step(&mislabelled, 3).is_err());
        assert!(keys.state_of_step(&step3, 3).is_ok());
        // the columns' lengths are checked against the keys' shape before
        // any position is read: a value fewer, a value more, a slot fewer
        let (len_q, len_p) = keys.instance_lengths();
        assert_eq!(
            (step3.instance_q.len(), step3.instance_p.len()),
            (len_q, len_p)
        );
        for (name, misshapen) in [
            ("T_q short", {
                let mut m = step3.clone();
                m.instance_q.pop();
                m
            }),
            ("T_p short", {
                let mut m = step3.clone();
                m.instance_p.pop();
                m
            }),
            ("T_p long", {
                let mut m = step3.clone();
                m.instance_p.push(Fp::from(0u64));
                m
            }),
            ("a slot fewer", {
                let mut m = step3.clone();
                m.slots.pop();
                m
            }),
        ] {
            let e = decider.decide_latest(&misshapen).unwrap_err();
            assert!(e.contains("on the wire"), "{name}: {e}");
            assert!(
                decider.decide(&misshapen, 3, o1.digest()).is_err(),
                "{name}"
            );
            assert!(keys.state_of_step(&misshapen, 3).is_err(), "{name}");
        }
        // the decider's key set decides step 3 as the full one does, from
        // the genesis and in sequence, and reads its state
        let slim_decider = ChainDecider { keys: &slim };
        assert_eq!(
            slim_decider.decide_latest(&step3).unwrap(),
            decider.decide_latest(&step3).unwrap()
        );
        assert_eq!(
            slim_decider.decide(&step3, 3, o1.digest()).unwrap(),
            decider.decide(&step3, 3, o1.digest()).unwrap()
        );
        assert_eq!(
            slim.state_of_step(&step3, 3).unwrap().to_bytes(),
            keys.state_of_step(&step3, 3).unwrap().to_bytes()
        );
        assert!(slim_decider.decide_latest(&mislabelled).is_err());
        // the proof bytes themselves: the shape passes, the verifier must
        // refuse without panicking — a flipped byte in either proof, zeroed
        // proofs of the right length, empty proofs (the fuzzer has no keys,
        // so the verifier's totality is exercised here on real ones)
        for (name, tampered) in [
            ("T_q proof byte flipped", {
                let mut m = step3.clone();
                m.proof_q[7] ^= 0x01;
                m
            }),
            ("T_p proof byte flipped", {
                let mut m = step3.clone();
                let at = m.proof_p.len() / 2;
                m.proof_p[at] ^= 0x80;
                m
            }),
            ("T_q proof zeroed", {
                let mut m = step3.clone();
                m.proof_q.iter_mut().for_each(|b| *b = 0);
                m
            }),
            ("T_p proof zeroed", {
                let mut m = step3.clone();
                m.proof_p.iter_mut().for_each(|b| *b = 0);
                m
            }),
            ("both proofs empty", {
                let mut m = step3.clone();
                m.proof_q.clear();
                m.proof_p.clear();
                m
            }),
        ] {
            assert!(
                keys.check_step(&tampered).is_ok(),
                "{name}: the shape is intact"
            );
            assert!(decider.decide_latest(&tampered).is_err(), "{name}");
            assert!(decider.decide(&tampered, 3, o1.digest()).is_err(), "{name}");
        }
        // a reorganisation: block 1002 replaced by another (a mint only); the
        // runner reports it, the chain is rewound to step 2 from its proof on
        // disk, and the new block 1002 becomes the new step 3
        chain.reorg_to(1001);
        let (m4, _) = w.mint_tx(&alice0, 7);
        chain.push_block(vec![m4]);
        let res = prove_next_step(&mut prover, &mut idx, None, &chain, 0, zero, zero);
        assert_eq!(res.unwrap_err(), StepError::Reorg { fork: 1001 });
        let st2 = keys.state_of_step(&step2, 2).unwrap();
        assert_eq!((st2.index, st2.next_height, st2.s), (2, 1002, o1.digest()));
        let mut prover = ChainProver::resume(&keys, &st2).unwrap();
        reconcile(&mut idx, None, 1002).unwrap();
        let t = std::time::Instant::now();
        let (mut steps, _) = prove_next_step(&mut prover, &mut idx, None, &chain, 0, zero, zero)
            .unwrap()
            .expect("the new block 1002");
        let step3b = steps.remove(0);
        println!(
            "step 3 again after a reorganisation (a mint): {:.1} s",
            t.elapsed().as_secs_f64()
        );
        assert_eq!(step3b.slots.iter().filter(|s| s.is_some()).count(), 1);
        assert_eq!(
            decider.decide_latest(&step3b).unwrap(),
            latest(&idx.state.opening(1003))
        );
        assert!(
            decider.decide_latest(&step3).is_ok(),
            "the orphaned step still verifies on its own"
        );
        // block 1003: four mints over three slots, more statements than a
        // fragment holds, proven as two consecutive steps of the block —
        // the first leaving it in progress, the second closing it
        let s3 = idx.state.opening(1003).digest();
        let mints: Vec<_> = (0..4).map(|i| w.mint_tx(&alice0, 10 + i).0).collect();
        chain.push_block(mints);
        let t = std::time::Instant::now();
        let (steps, _) = prove_next_step(&mut prover, &mut idx, None, &chain, 0, zero, zero)
            .unwrap()
            .expect("block 1003");
        println!(
            "block 1003 as {} fragments: {:.1} s",
            steps.len(),
            t.elapsed().as_secs_f64()
        );
        assert_eq!(steps.len(), 2);
        assert_eq!((steps[0].height, steps[1].height), (1003, 1003));
        assert_eq!((steps[0].first_height, steps[1].first_height), (1003, 1003));
        assert_eq!(steps[0].slots.iter().filter(|s| s.is_some()).count(), 3);
        assert_eq!(steps[1].slots.iter().filter(|s| s.is_some()).count(), 1);
        assert_eq!(
            (
                steps[0].opening_after.height,
                steps[0].opening_after.applied
            ),
            (1003, 3)
        );
        assert_eq!(steps[1].opening_after, idx.state.opening(1004));
        let s4 = decider.decide(&steps[0], 4, s3).unwrap();
        assert_eq!(s4, steps[0].opening_after.digest());
        let s5 = decider.decide(&steps[1], 5, s4).unwrap();
        assert_eq!(s5, idx.state.opening(1004).digest());
        assert!(
            decider.decide(&steps[1], 5, s3).is_err(),
            "the second fragment opens from the first's state, not the block's"
        );
        // alone from the genesis: the first fragment attests block 1002 as
        // the last complete block with part of block 1003 applied (its
        // digest is of no complete block), the second block 1003 complete
        let l0 = decider.decide_latest(&steps[0]).unwrap();
        assert_eq!(
            (l0.complete_height(), l0.height, l0.digest),
            (Some(1002), 1003, s4)
        );
        assert!(l0.applied > 0 && !l0.between_blocks(), "{l0:?}");
        let l1 = decider.decide_latest(&steps[1]).unwrap();
        assert_eq!(
            (l1.complete_height(), l1.height, l1.digest),
            (Some(1003), 1004, s5)
        );
        assert!(l1.between_blocks(), "{l1:?}");
        let mut relabelled = steps[0].clone();
        relabelled.opening_after.applied = 0;
        relabelled.opening_after.height = 1004;
        assert!(
            decider.decide_latest(&relabelled).is_err(),
            "a fragment relabelled as closing its block"
        );
        let st4 = keys.state_of_step(&steps[0], 4).unwrap();
        assert_eq!(
            (st4.index, st4.next_height, st4.s),
            (4, 1003, s4),
            "the prover's state after a fragment stands at the block in progress"
        );
    }

    /// Two key sets of the same structure: the second closes seven blocks
    /// without events a step instead of eight, so its `T_p` has the same
    /// columns and instance layout under another key, and its `T_q` is the
    /// first set's (the `T_p` key is `T_q`'s input, not its constant). A
    /// chain started under the second set, continued by a step whose `T_q`
    /// is the second set's and whose `T_p` is the first's — two valid
    /// proofs — and then by a step under the first set alone. The first
    /// set's deciders refuse the second set's base step and the mixed step
    /// by the exposed key, and the step after the mixed one by its `T_q`
    /// proof: the key tail leaves that circuit unsatisfiable while every
    /// other check of the step passes. The mixed step's two proofs verify
    /// natively, so the refusal after it is the tail's alone. Two key sets
    /// generated, one resident at a time (about an hour on the server).
    #[test]
    #[ignore]
    fn a_step_under_another_key_set() {
        let mut w = World::new();
        let (_, alice0) = w.alice.ivk.find_address(0);
        let (_, bob0) = w.bob.ivk.find_address(0);
        let mut chain = MockChain::new(ACTIVATION);
        let mut idx = w.indexer();
        let genesis = idx.state.opening(idx.next_height());
        // block 1000: two mints
        let (m1, _) = w.mint_tx(&alice0, 1000);
        let (m2, _) = w.mint_tx(&alice0, 400);
        chain.push_block(vec![m1, m2]);
        idx.sync(&chain).unwrap();
        let bparams = idx.batch_params();
        let w0 = idx.state.batches[0].clone();
        let o0 = idx.state.opening(idx.next_height());
        // block 1001: two transfers and a mint
        let notes: Vec<_> = idx.state.events[..2]
            .iter()
            .map(|ev| {
                let (pk_eph, ct) = &ev.outputs[0];
                let pt = decrypt_as_recipient(&w.alice.ivk.sk_view, pk_eph, ct).unwrap();
                (pt, ev.h_body, ev.first_position)
            })
            .collect();
        let e1 = w.transfer(
            &idx,
            1000,
            Some((notes[0].0, notes[0].1, 0, notes[0].2)),
            [(bob0, 700), (alice0, 300)],
        );
        let e2 = w.transfer(
            &idx,
            1000,
            Some((notes[1].0, notes[1].1, 0, notes[1].2)),
            [(bob0, 400), (alice0, 0)],
        );
        let (m3, _) = w.mint_tx(&alice0, 5);
        chain.push_block(vec![
            tx_with(vec![carrier_output(&e1.to_bytes())]),
            tx_with(vec![carrier_output(&e2.to_bytes())]),
            m3,
        ]);
        idx.sync(&chain).unwrap();
        let w1 = idx.state.batches[1].clone();
        let o1 = idx.state.opening(idx.next_height());
        let tr1 = transfers_of(&idx, 1001).unwrap();
        assert_eq!(tr1.len(), 2);
        // block 1002: a mint
        let (m4, _) = w.mint_tx(&alice0, 7);
        chain.push_block(vec![m4]);
        idx.sync(&chain).unwrap();
        let w2 = idx.state.batches[2].clone();
        let o2 = idx.state.opening(idx.next_height());

        // the second key set first: its base step, then the T_q of a step
        // over it, which the first set's prover would make the same way
        let t = std::time::Instant::now();
        let keys_b = ChainKeys::generate(2, 3, 7, 18, 18, bparams, &genesis).unwrap();
        println!(
            "second key set (seven empty blocks a step): {:.1} s",
            t.elapsed().as_secs_f64()
        );
        let lengths_b = keys_b.instance_lengths();
        let offsets_b = keys_b.step_q.offsets();
        let fixed_p_b: Vec<vesta::Affine> = keys_b.pvk.fixed_commitments().to_vec();
        let fixed_q_b: Vec<pallas::Affine> = keys_b.ovk.fixed_commitments().to_vec();
        let mut prover_b = ChainProver::new(&keys_b).unwrap();
        let decider_b = ChainDecider { keys: &keys_b };
        let t = std::time::Instant::now();
        let step1_b = prover_b.prove(1000, 1000, &w0, &o0, &[]).unwrap();
        println!(
            "step 1 under the second set: {:.1} s",
            t.elapsed().as_secs_f64()
        );
        assert_eq!(
            decider_b.decide(&step1_b, 1, genesis.digest()).unwrap(),
            o0.digest()
        );
        assert_eq!(decider_b.decide_latest(&step1_b).unwrap(), latest(&o0));
        let prev_b = prover_b.prev.clone();
        let caps: Vec<Capture<vesta::Affine>> = tr1
            .iter()
            .map(|(st, proof)| {
                capture(
                    &keys_b.tparams,
                    &keys_b.tvk,
                    &st.to_field_elements(),
                    proof,
                    &[],
                )
                .unwrap()
            })
            .collect();
        let t = std::time::Instant::now();
        let sq2 = keys_b
            .shaper()
            .step_q(&caps, &prev_b.cap_p, &prev_b.sp, &prev_b.cap_q, false);
        let instance_q2 = sq2.instance();
        let claim_q1 = prev_b.cap_q.claim();
        let mut tr = crate::native::PoseidonWrite::<_, pallas::Affine>::init(vec![]);
        plonk::create_proof_with_openings(
            &keys_b.outer,
            &keys_b.prover().unwrap().opk,
            std::slice::from_ref(&sq2),
            &[&[&instance_q2[..]]],
            std::slice::from_ref(&claim_q1),
            OsRng,
            &mut tr,
        )
        .unwrap();
        let proof_q2 = tr.finalize();
        let cap_q2 = capture(
            &keys_b.outer,
            &keys_b.ovk,
            &instance_q2,
            &proof_q2,
            std::slice::from_ref(&claim_q1),
        )
        .unwrap();
        println!("T_q of the mixed step: {:.1} s", t.elapsed().as_secs_f64());
        // one key set resident at a time
        drop(decider_b);
        drop(prover_b);
        drop(keys_b);

        // the first key set: the same shapes, the same T_q key, another T_p key
        let t = std::time::Instant::now();
        let keys = ChainKeys::generate(2, 3, 8, 18, 18, bparams, &genesis).unwrap();
        println!(
            "first key set (eight empty blocks a step): {:.1} s",
            t.elapsed().as_secs_f64()
        );
        assert_eq!(keys.instance_lengths(), lengths_b);
        assert_eq!(keys.step_q.offsets(), offsets_b);
        assert_eq!(
            keys.ovk.fixed_commitments(),
            &fixed_q_b[..],
            "T_q is one circuit under both sets"
        );
        assert_ne!(
            keys.pvk.fixed_commitments(),
            &fixed_p_b[..],
            "T_p's key differs"
        );
        let decider = ChainDecider { keys: &keys };
        // the second set's base step: refused by the exposed key
        let e = decider.decide(&step1_b, 1, genesis.digest()).unwrap_err();
        assert!(e.contains("T_p's key"), "{e}");
        let e = decider.decide_latest(&step1_b).unwrap_err();
        assert!(e.contains("T_p's key"), "{e}");
        // the mixed step's T_p under the first set, over the second set's
        // T_q(2) and T_p(1), as the prover builds a T_p
        let t = std::time::Instant::now();
        let mut witness = w1.clone();
        while witness.slots.len() < keys.n_slots {
            witness.slots.push(None);
        }
        let mut next = 0;
        let slot_proof: Vec<Option<usize>> = witness
            .slots
            .iter()
            .map(|s| match s {
                Some(s) if !s.statement.mint => {
                    next += 1;
                    Some(next - 1)
                }
                _ => None,
            })
            .collect();
        assert_eq!(next, 2);
        let sp2 = keys.shaper().step_p(
            &cap_q2,
            &sq2,
            &caps,
            &prev_b.cap_p,
            &prev_b.sp,
            Some(witness.clone()),
            slot_proof,
            vec![true, true],
        );
        let instance_p2 = sp2.instance();
        let mut claims: Vec<Claim<vesta::Affine>> = caps.iter().map(|c| c.claim()).collect();
        claims.push(prev_b.cap_p.claim());
        let mut tr = crate::native::PoseidonWrite::<_, vesta::Affine>::init(vec![]);
        plonk::create_proof_with_openings(
            &keys.pparams,
            &keys.prover().unwrap().ppk,
            std::slice::from_ref(&sp2),
            &[&[&instance_p2[..]]],
            &claims,
            OsRng,
            &mut tr,
        )
        .unwrap();
        let proof_p2 = tr.finalize();
        let cap_p2 = capture(&keys.pparams, &keys.pvk, &instance_p2, &proof_p2, &claims).unwrap();
        println!("T_p of the mixed step: {:.1} s", t.elapsed().as_secs_f64());
        // both proofs of the mixed step verify natively under the keys they
        // were made for: what refuses the step is the key T_q exposes
        let mut rd = crate::native::PoseidonRead::<_, pallas::Affine>::init(&proof_q2[..]);
        plonk::verify_proof_with_openings(
            &keys.outer,
            &keys.ovk,
            plonk::SingleVerifier::new(&keys.outer),
            &[&[&instance_q2[..]]],
            &mut rd,
            std::slice::from_ref(&claim_q1),
        )
        .unwrap();
        let mut rd = crate::native::PoseidonRead::<_, vesta::Affine>::init(&proof_p2[..]);
        plonk::verify_proof_with_openings(
            &keys.pparams,
            &keys.pvk,
            plonk::SingleVerifier::new(&keys.pparams),
            &[&[&instance_p2[..]]],
            &mut rd,
            &claims,
        )
        .unwrap();
        let step2 = ProvenStep {
            first_height: 1001,
            height: 1001,
            slots: witness
                .slots
                .iter()
                .map(|s| s.as_ref().map(|s| s.statement))
                .collect(),
            opening_after: o1,
            instance_q: instance_q2,
            proof_q: proof_q2,
            instance_p: instance_p2,
            proof_p: proof_p2,
        };
        let e = decider.decide_latest(&step2).unwrap_err();
        assert!(e.contains("T_p's key"), "{e}");
        let e = decider.decide(&step2, 2, o0.digest()).unwrap_err();
        assert!(e.contains("T_p's key"), "{e}");
        // the step after it, under the first set alone: its keys and their
        // hashes are the deployment's, and its T_q cannot carry the tail
        let mut prover = ChainProver {
            keys: &keys,
            prev: Artifacts {
                cap_q: cap_q2,
                cap_p: cap_p2,
                sq: sq2.without_witnesses(),
                sp: sp2.without_witnesses(),
            },
            steps: 2,
            s: o1.digest(),
        };
        let t = std::time::Instant::now();
        let step3 = prover.prove(1002, 1002, &w2, &o2, &[]).unwrap();
        println!(
            "step 3 under the first set over the mixed step: {:.1} s",
            t.elapsed().as_secs_f64()
        );
        let e = decider.decide_latest(&step3).unwrap_err();
        assert!(e.starts_with("T_q:"), "{e}");
        let e = decider.decide(&step3, 3, o1.digest()).unwrap_err();
        assert!(e.starts_with("T_q:"), "{e}");
    }
}
