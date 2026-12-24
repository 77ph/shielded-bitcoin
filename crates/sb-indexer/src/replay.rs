//! Deterministic replay (paper §8, §15; profile §11), plus the development
//! mint of docs/BOUNDARY.md.

use std::collections::HashSet;

use bitcoin::hashes::Hash;
use bitcoin::{Block, ScriptBuf, Transaction};
use log::{debug, info, warn};

use sb_circuit::{SwapStatement, SwapVerifier, TransferStatement, TransferVerifier};
use sb_core::envelope::{
    BurnEnvelope, CANDIDATE_PREFIX, Envelope, MintEnvelope, ParseError, SwapEnvelope, TransferBody,
    TransferEnvelope, parse_envelope,
};
use sb_core::event::AcceptedEvent;
use sb_core::note::{note_leaf, note_leaf_aux};
use sb_core::recovery::N_OUT;
use sb_primitives::Fr;

use crate::carrier::CarrierError;
use crate::chain::{BlockId, ChainError, ChainSource};
use crate::deployment::Deployment;
use crate::state::{BlockCheckpoint, Rejection, ReplayState};
use crate::store::{StateStore, StoreError};

/// Why an envelope did not mutate state (profile §11, steps 1–6).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RejectReason {
    #[error("carrier: {0}")]
    Carrier(#[from] CarrierError),
    #[error("parse: {0}")]
    Parse(#[from] ParseError),
    #[error("anchor {h_anchor} outside the window for block {height}")]
    AnchorOutOfWindow { h_anchor: u32, height: u32 },
    #[error("anchor {0} has no replayed root")]
    AnchorUnknown(u32),
    #[error("duplicate nullifier inside the envelope")]
    DuplicateNullifier,
    #[error("nullifier is zero, the nullifier tree's sentinel")]
    ZeroNullifier,
    #[error("the nullifier tree is full")]
    NullifierTreeFull,
    #[error("nullifier already spent")]
    SpentNullifier,
    #[error("proof does not verify")]
    ProofInvalid,
    #[error("mint: this deployment has no boundary")]
    MintDisabled,
    #[error("mint: vault output missing or amount differs")]
    MintVault,
    #[error("mint: invalid diversifier")]
    MintDiversifier,
    #[error("swap: this deployment has no swap extension")]
    SwapDisabled,
    #[error("burn: nothing leaves the pool")]
    BurnZero,
}

/// What [`Indexer::check_transfer`] learned about a valid transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferCheck {
    pub h_body: Fr,
    pub h_anchor: u32,
    pub nullifiers: [Fr; 2],
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlockReport {
    pub accepted: usize,
    pub rejected: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("chain: {0}")]
    Chain(#[from] ChainError),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error(
        "this state was built by a proof client (no nullifier tree); a full replay needs its own"
    )]
    LightState,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub rolled_back_to: Option<u32>,
    pub blocks: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub tip: Option<u32>,
}

pub struct Indexer {
    pub deployment: Deployment,
    verifier: TransferVerifier,
    /// The swap extension's verifier when the deployment enables it.
    swap_verifier: Option<SwapVerifier>,
    pub state: ReplayState,
    vault_script: Option<ScriptBuf>,
    /// Does the source of the sync in progress hand over full blocks? The
    /// vault ledger (`docs/BOUNDARY.md`, "Supply") reads every transaction;
    /// a partial block marks it partial for good.
    full_blocks: bool,
}

impl Indexer {
    pub fn new(deployment: Deployment, verifier: TransferVerifier, state: ReplayState) -> Self {
        let vault_script = deployment.boundary.as_ref().map(|b| {
            ScriptBuf::from_bytes(hex::decode(&b.vault_script_hex).expect("vault script hex"))
        });
        Indexer {
            deployment,
            verifier,
            swap_verifier: None,
            state,
            vault_script,
            full_blocks: true,
        }
    }

    /// Enable the swap extension (`docs/SWAP.md` §8) with its verifier.
    /// Bind the state to this deployment: a state built under another one
    /// (name, activation or salt) is refused rather than resumed from its
    /// tip under the wrong constants; an unbound state (new, or a file from
    /// before the field) takes this deployment's id. `light` says whether
    /// the caller is a proof client: a replayed state of the other kind is
    /// refused rather than checked by the other kind's rules (the `light`
    /// field comes from the store, so it cannot be what decides them).
    pub fn bind_state(&mut self, light: bool) -> Result<(), crate::StateError> {
        if !self.state.blocks.is_empty() && self.state.light.is_some() != light {
            return Err(crate::StateError::Corrupt(if light {
                "this state was built by a full replay; a proof client needs its own".into()
            } else {
                "this state was built by a proof client (no nullifier tree); a full replay needs its own"
                    .into()
            }));
        }
        let id = self.deployment.state_id();
        match &self.state.deployment {
            Some(d) if *d == id => {}
            // the id's old form named the deployment but not its rules: a
            // state replayed under it may have been built under other
            // rules, so it is not resumed; an empty one just takes the id
            Some(d) if !d.contains('#') && !self.state.blocks.is_empty() => {
                return Err(crate::StateError::Corrupt(format!(
                    "the state was built under deployment {d}, before the id bound the replay's rules; this is {id}: replay it afresh from the activation height"
                )));
            }
            Some(d) if !d.contains('#') => self.state.deployment = Some(id),
            Some(d) => {
                return Err(crate::StateError::Corrupt(format!(
                    "the state was built under deployment {d}, this is {id}"
                )));
            }
            None => self.state.deployment = Some(id),
        }
        self.check_state()
    }

    /// The loaded state must be what replay would have built from the
    /// envelopes it keeps: a store is trusted for availability, not for
    /// contents (one that is written to from outside could otherwise
    /// plant a note, drop a spend or change what an event says).
    fn check_state(&self) -> Result<(), crate::StateError> {
        let corrupt = |what: &str| crate::StateError::Corrupt(format!("state: {what}"));
        let s = &self.state;
        // every block from the activation on has a checkpoint, in order
        if s.blocks
            .first()
            .is_some_and(|b| b.height != self.deployment.activation_height)
        {
            return Err(corrupt("the first block is not the activation"));
        }
        if s.blocks.windows(2).any(|w| w[1].height != w[0].height + 1) {
            return Err(corrupt("block heights are not contiguous"));
        }
        // a nullifier is spent by one event, and the set is the events'
        let mut spent = HashSet::with_capacity(s.nullifiers.len());
        for nf in s.events.iter().flat_map(|e| e.nullifiers.iter()) {
            if !spent.insert(*nf) {
                return Err(corrupt("a nullifier is spent by two events"));
            }
        }
        if spent != s.nullifiers {
            return Err(corrupt("the nullifier set is not the events'"));
        }
        let salt_fe = self.deployment.const_salt_fr();
        let const_salt = &self.deployment.const_salt;
        let leaves = s.tree.leaves();
        let mut position = 0usize;
        for e in &s.events {
            let n = e.leaves.len();
            if e.first_position != position as u64
                || leaves.get(position..position + n) != Some(&e.leaves[..])
            {
                return Err(corrupt("an event's leaves are not the tree's"));
            }
            position += n;
            if e.raw.is_empty() {
                // a proof client's event carries no envelope: its leaves are
                // recomputed from the statement it kept
                let derived: Vec<Fr> = e
                    .outputs
                    .iter()
                    .enumerate()
                    .map(|(j, (pk_eph, ct))| {
                        let h_aux = e.h_aux.get(j).copied().unwrap_or_default();
                        note_leaf_aux(&salt_fe, &e.h_body, j as u64, pk_eph, ct, &h_aux)
                    })
                    .collect();
                if derived != e.leaves {
                    return Err(corrupt("an event's leaves are not its statement's"));
                }
                continue;
            }
            let envelope = parse_envelope(&e.raw)
                .map_err(|_| corrupt("an event's envelope does not parse"))?;
            let (h_body, derived, nullifiers): (Fr, Vec<Fr>, Vec<Fr>) = match &envelope {
                Envelope::Transfer(t) => {
                    let h = t.body.h_body(const_salt);
                    let l = (0..N_OUT)
                        .map(|j| {
                            note_leaf(
                                &salt_fe,
                                &h,
                                j as u64,
                                &t.body.pk_eph[j],
                                &t.body.ct_note[j],
                            )
                        })
                        .collect();
                    (h, l, t.body.nullifiers.to_vec())
                }
                Envelope::Swap(w) => {
                    let h = w.body.h_body(const_salt);
                    let b = &w.body.base;
                    let l = (0..N_OUT)
                        .map(|j| {
                            note_leaf_aux(
                                &salt_fe,
                                &h,
                                j as u64,
                                &b.pk_eph[j],
                                &b.ct_note[j],
                                &w.body.h_aux[j],
                            )
                        })
                        .collect();
                    (h, l, b.nullifiers.to_vec())
                }
                Envelope::Burn(bn) => {
                    let h = bn.body.h_body(const_salt);
                    let b = &bn.body.base;
                    let l = (0..N_OUT)
                        .map(|j| note_leaf(&salt_fe, &h, j as u64, &b.pk_eph[j], &b.ct_note[j]))
                        .collect();
                    (h, l, b.nullifiers.to_vec())
                }
                Envelope::Mint(m) => {
                    let h = m.h_body(const_salt);
                    let d = m
                        .derive()
                        .ok_or_else(|| corrupt("a mint's diversifier is invalid"))?;
                    (h, vec![note_leaf(&salt_fe, &h, 0, &d.0, &d.1)], Vec::new())
                }
            };
            if h_body != e.h_body || derived != e.leaves || nullifiers != e.nullifiers {
                return Err(corrupt("an event is not what its envelope gives"));
            }
        }
        if position as u64 != s.tree.size() {
            return Err(corrupt("the tree holds leaves no event made"));
        }
        // the checkpoints: each block's counters are where the events and
        // rejections stood before it, its events are at its height, its
        // nullifiers are its events' and the root recorded for it is the
        // tree's after its leaves (a planted root would open the anchor
        // window to notes no block made)
        let (mut ev, mut rj) = (0usize, 0usize);
        for (i, b) in s.blocks.iter().enumerate() {
            let next = s.blocks.get(i + 1);
            let ev_end = next.map_or(s.events.len(), |n| n.events_before);
            let rj_end = next.map_or(s.rejections.len(), |n| n.rejections_before);
            if b.events_before != ev
                || b.rejections_before != rj
                || ev_end < ev
                || ev_end > s.events.len()
                || rj_end < rj
                || rj_end > s.rejections.len()
            {
                return Err(corrupt("a block's counters are not the events'"));
            }
            let leaf_at = |e: usize| s.events.get(e).map_or(s.tree.size(), |x| x.first_position);
            if b.leaf_count_before != leaf_at(ev) {
                return Err(corrupt("a block's leaf count is not the tree's"));
            }
            let in_block = &s.events[ev..ev_end];
            if in_block.iter().any(|e| e.height != b.height) {
                return Err(corrupt("an event is not at its block's height"));
            }
            if s.light.is_none() {
                let added: Vec<_> = in_block
                    .iter()
                    .flat_map(|e| e.nullifiers.iter().copied())
                    .collect();
                if b.nullifiers_added != added {
                    return Err(corrupt("a block's nullifiers are not its events'"));
                }
            }
            if s.roots.get(&b.height) != Some(&s.tree.root_at(leaf_at(ev_end))) {
                return Err(corrupt("a block's root is not the tree's"));
            }
            (ev, rj) = (ev_end, rj_end);
        }
        if ev != s.events.len() || s.roots.len() != s.blocks.len() {
            return Err(corrupt("events or roots beyond the blocks"));
        }
        if s.light.is_none() {
            let mut spent = HashSet::with_capacity(s.nullifiers.len());
            for nf in s.events.iter().flat_map(|e| e.nullifiers.iter()) {
                if !spent.insert(*nf) {
                    return Err(corrupt("a nullifier is spent twice"));
                }
            }
            if spent != s.nullifiers {
                return Err(corrupt("the nullifier set is not the events'"));
            }
            if !s.check_commitments() {
                return Err(corrupt("the commitments do not match the sets"));
            }
        }
        Ok(())
    }

    pub fn with_swap_verifier(mut self, verifier: SwapVerifier) -> Self {
        self.swap_verifier = Some(verifier);
        self
    }

    /// Height the next replayed block must have.
    pub fn next_height(&self) -> u32 {
        self.state
            .last_height()
            .map(|h| h + 1)
            .unwrap_or(self.deployment.activation_height)
    }

    /// `R[h]` as replay defines it.
    pub fn root_at(&self, height: u32) -> Option<Fr> {
        self.state
            .root_at(height, self.deployment.activation_height)
    }

    /// Replay one block at the expected height. Panics if `id.height` is not
    /// [`Self::next_height`]; `sync` guarantees the order.
    pub fn replay_block(&mut self, id: BlockId, block: &Block) -> BlockReport {
        assert_eq!(
            id.height,
            self.next_height(),
            "blocks must be replayed in order"
        );
        let mut cp = BlockCheckpoint {
            height: id.height,
            hash: id.hash,
            leaf_count_before: self.state.tree.size(),
            events_before: self.state.events.len(),
            rejections_before: self.state.rejections.len(),
            nullifiers_added: Vec::new(),
        };
        let mut report = BlockReport::default();
        for (tx_index, tx) in block.txdata.iter().enumerate() {
            let Some(candidate) = self.deployment.carrier.extract(tx, &CANDIDATE_PREFIX) else {
                self.scan_vault(id.height, tx, false);
                continue;
            };
            let txid = tx.compute_txid().to_byte_array();
            let result = candidate.map_err(RejectReason::from).and_then(|c| {
                self.accept(id.height, tx_index as u32, txid, tx, &c.envelope)
                    .map(|mut ev| {
                        ev.memo = c.memo;
                        ev
                    })
            });
            match result {
                Ok(event) => {
                    cp.nullifiers_added.extend_from_slice(&event.nullifiers);
                    info!(
                        "height {} tx {}: accepted {:?}, leaves at {}",
                        id.height, tx_index, event.kind, event.first_position
                    );
                    self.state.events.push(event);
                    report.accepted += 1;
                }
                Err(reason) => {
                    debug!("height {} tx {}: rejected: {}", id.height, tx_index, reason);
                    self.state.rejections.push(Rejection {
                        height: id.height,
                        tx_index: tx_index as u32,
                        txid,
                        reason: reason.to_string(),
                    });
                    report.rejected += 1;
                }
            }
            // after the carrier: a burn in this very transaction is owed from
            // the next one on, never released by its own carrier
            self.scan_vault(id.height, tx, true);
        }
        let root = self.state.tree.root();
        self.state.roots.insert(id.height, root);
        self.state.root_tree.append(root);
        self.state.blocks.push(cp);
        report
    }

    /// The vault ledger's view of one transaction (`docs/BOUNDARY.md`,
    /// "Supply"): outputs on the vault's scripts and spends of them, classified
    /// against the burns owed. Only from full blocks: a partial block (a
    /// light source) marks the ledger partial, and it backs nothing after.
    ///
    /// A succession mark is read in a transaction that is not a carrier
    /// (`carrier` false), in both kinds of replay: a light one sees the
    /// successions the indexer served beside the carriers and follows the
    /// chain of scripts from them, backing nothing still.
    fn scan_vault(&mut self, height: u32, tx: &Transaction, carrier: bool) {
        let Some(vault) = &self.vault_script else {
            return;
        };
        if !self.full_blocks {
            self.state.vault.partial = true;
            if !carrier {
                self.state.vault.note_succession(height, tx, vault);
            }
            return;
        }
        let (spends, pays) = self.state.vault.touches(tx, vault);
        if !spends && !pays {
            return;
        }
        let pending = if spends {
            self.state.pending_burns()
        } else {
            Vec::new()
        };
        self.state
            .vault
            .scan_tx_in(height, tx, vault, pending, !carrier);
    }

    fn accept(
        &mut self,
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        tx: &Transaction,
        bytes: &[u8],
    ) -> Result<AcceptedEvent, RejectReason> {
        match parse_envelope(bytes)? {
            Envelope::Transfer(env) => self.accept_transfer(height, tx_index, txid, env),
            Envelope::Mint(env) => self.accept_mint(height, tx_index, txid, tx, env),
            Envelope::Swap(env) => self.accept_swap(height, tx_index, txid, env),
            Envelope::Burn(env) => self.accept_burn(height, tx_index, txid, env),
        }
    }

    /// Would this envelope be accepted if its carrier were included at
    /// `height`? Read-only: profile §11 steps 1–6 against the current state.
    /// A publisher that pays the carrier fee for someone else runs this
    /// before spending (docs/BOUNDARY.md, "Fee funding"). Mints are not
    /// checkable here (`None`): their validity depends on the carrier's
    /// vault output.
    pub fn check_transfer(
        &self,
        bytes: &[u8],
        height: u32,
    ) -> Result<Option<TransferCheck>, RejectReason> {
        match parse_envelope(bytes)? {
            Envelope::Mint(_) => Ok(None),
            Envelope::Transfer(env) => {
                let h_body = self.validate_transfer(height, &env)?;
                Ok(Some(TransferCheck {
                    h_body,
                    h_anchor: env.body.h_anchor,
                    nullifiers: env.body.nullifiers,
                }))
            }
            Envelope::Swap(env) => {
                let h_body = self.validate_swap(height, &env)?;
                Ok(Some(TransferCheck {
                    h_body,
                    h_anchor: env.body.base.h_anchor,
                    nullifiers: env.body.base.nullifiers,
                }))
            }
            Envelope::Burn(env) => {
                let h_body = self.validate_burn(height, &env)?;
                Ok(Some(TransferCheck {
                    h_body,
                    h_anchor: env.body.base.h_anchor,
                    nullifiers: env.body.base.nullifiers,
                }))
            }
        }
    }

    /// Validate and, if accepted, apply one transfer (profile §11).
    fn accept_transfer(
        &mut self,
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        envelope: TransferEnvelope,
    ) -> Result<AcceptedEvent, RejectReason> {
        let h_body = self.validate_transfer(height, &envelope)?;
        self.apply_transfer(height, tx_index, txid, envelope, h_body)
    }

    /// Profile §11 steps 2–6; returns `h_body`.
    fn validate_transfer(
        &self,
        height: u32,
        envelope: &TransferEnvelope,
    ) -> Result<Fr, RejectReason> {
        let body = &envelope.body;
        // 2. h_body
        let h_body = body.h_body(&self.deployment.const_salt);
        let r_anchor = self.check_anchor_and_nullifiers(height, body)?;
        let statement = self.statement(body, r_anchor, h_body, 0);
        // 6. proof
        if !self.verifier.verify(&statement, &envelope.proof) {
            return Err(RejectReason::ProofInvalid);
        }
        Ok(h_body)
    }

    /// `docs/SWAP.md` §8: the base steps with the extension's verifier and
    /// statement; returns `h_body` over the swap body.
    fn validate_swap(&self, height: u32, envelope: &SwapEnvelope) -> Result<Fr, RejectReason> {
        let verifier = self
            .swap_verifier
            .as_ref()
            .ok_or(RejectReason::SwapDisabled)?;
        let body = &envelope.body.base;
        let h_body = envelope.body.h_body(&self.deployment.const_salt);
        let r_anchor = self.check_anchor_and_nullifiers(height, body)?;
        let statement = SwapStatement {
            base: self.statement(body, r_anchor, h_body, 0),
            h_anchor: body.h_anchor,
            h_aux: envelope.body.h_aux,
        };
        if !verifier.verify(&statement, &envelope.proof) {
            return Err(RejectReason::ProofInvalid);
        }
        Ok(h_body)
    }

    /// The statement an envelope's proof is verified against. `v_burn` is
    /// the kind's: zero for a transfer or a swap, the body's value for a
    /// burn — derived here from what was published, never taken from the
    /// prover, so that the instance is the body's and a kind cannot be
    /// relabelled after proving (`docs/BOUNDARY.md`, "Redeem").
    fn statement(
        &self,
        body: &TransferBody,
        r_anchor: Fr,
        h_body: Fr,
        v_burn: u64,
    ) -> TransferStatement {
        TransferStatement {
            const_salt: self.deployment.const_salt_fr(),
            r_anchor,
            nullifiers: body.nullifiers,
            pk_eph: body.pk_eph,
            ct_note: body.ct_note,
            h_body,
            v_burn,
        }
    }

    /// A burn (`docs/BOUNDARY.md`, "Redeem"): the transfer checks over the
    /// base body, the proof under the statement whose `v_burn` is the
    /// body's, and a value that actually leaves the pool.
    fn validate_burn(&self, height: u32, envelope: &BurnEnvelope) -> Result<Fr, RejectReason> {
        let body = &envelope.body;
        if body.v_burn == 0 {
            return Err(RejectReason::BurnZero);
        }
        let h_body = body.h_body(&self.deployment.const_salt);
        let r_anchor = self.check_anchor_and_nullifiers(height, &body.base)?;
        let statement = self.statement(&body.base, r_anchor, h_body, body.v_burn);
        if !self.verifier.verify(&statement, &envelope.proof) {
            return Err(RejectReason::ProofInvalid);
        }
        Ok(h_body)
    }

    /// Validate and apply one burn: the notes and nullifiers as a transfer's,
    /// the event with the value and the release script for the ledger.
    fn accept_burn(
        &mut self,
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        envelope: BurnEnvelope,
    ) -> Result<AcceptedEvent, RejectReason> {
        let h_body = self.validate_burn(height, &envelope)?;
        let (first_position, leaves) = self.apply_body(&envelope.body.base, h_body);
        Ok(AcceptedEvent::from_burn(
            height,
            tx_index,
            txid,
            &envelope,
            h_body,
            first_position,
            leaves,
        ))
    }

    /// Profile §11 step 7 for a plain body: the two output leaves appended,
    /// the two nullifiers inserted.
    fn apply_body(&mut self, body: &TransferBody, h_body: Fr) -> (u64, Vec<Fr>) {
        let salt_fe = self.deployment.const_salt_fr();
        let first_position = self.state.tree.size();
        let mut leaves = Vec::with_capacity(N_OUT);
        for j in 0..N_OUT {
            let leaf = note_leaf(
                &salt_fe,
                &h_body,
                j as u64,
                &body.pk_eph[j],
                &body.ct_note[j],
            );
            self.state.tree.append(leaf);
            leaves.push(leaf);
        }
        for nf in &body.nullifiers {
            self.state.nullifiers.insert(*nf);
            self.state
                .nullifier_tree
                .insert(*nf)
                .expect("step 5 refuses zero, duplicate, spent and over-capacity nullifiers");
        }
        (first_position, leaves)
    }

    /// Profile §11 steps 3–5; returns `r_anchor`.
    fn check_anchor_and_nullifiers(
        &self,
        height: u32,
        body: &TransferBody,
    ) -> Result<Fr, RejectReason> {
        // 3. anchor window: H - W <= h_anchor <= H - K_min
        let d = &self.deployment;
        let in_window = body.h_anchor as u64 + d.window_w as u64 >= height as u64
            && body.h_anchor as u64 + d.k_min as u64 <= height as u64;
        if !in_window {
            return Err(RejectReason::AnchorOutOfWindow {
                h_anchor: body.h_anchor,
                height,
            });
        }
        // 4. r_anchor
        let r_anchor = self
            .root_at(body.h_anchor)
            .ok_or(RejectReason::AnchorUnknown(body.h_anchor))?;
        // 5. nullifiers
        if body.nullifiers[0] == body.nullifiers[1] {
            return Err(RejectReason::DuplicateNullifier);
        }
        // a nullifier is a Poseidon output, zero with negligible probability;
        // the rule makes the commitment's sentinel (`docs/REPLAY-PROOF.md`
        // §4.1) unreachable by construction rather than by chance
        if body.nullifiers.iter().any(|nf| *nf == Fr::from(0u64)) {
            return Err(RejectReason::ZeroNullifier);
        }
        // the commitment holds 2^32 leaves; a deployment that reaches it is
        // beyond what this scaffold is for, but the rule makes the insertion
        // below total (it never meets `ImtError::Full`)
        if self.state.nullifier_tree.size() + body.nullifiers.len() as u64
            > 1u64 << sb_core::tree::DEPTH
        {
            return Err(RejectReason::NullifierTreeFull);
        }
        if body
            .nullifiers
            .iter()
            .any(|nf| self.state.nullifiers.contains(nf))
        {
            return Err(RejectReason::SpentNullifier);
        }
        Ok(r_anchor)
    }

    /// Validate and apply one swap envelope (`docs/SWAP.md` §8).
    fn accept_swap(
        &mut self,
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        envelope: SwapEnvelope,
    ) -> Result<AcceptedEvent, RejectReason> {
        let h_body = self.validate_swap(height, &envelope)?;
        let body = &envelope.body.base;
        let salt_fe = self.deployment.const_salt_fr();
        let first_position = self.state.tree.size();
        let mut leaves = Vec::with_capacity(N_OUT);
        for j in 0..N_OUT {
            let leaf = note_leaf_aux(
                &salt_fe,
                &h_body,
                j as u64,
                &body.pk_eph[j],
                &body.ct_note[j],
                &envelope.body.h_aux[j],
            );
            self.state.tree.append(leaf);
            leaves.push(leaf);
        }
        for nf in &body.nullifiers {
            self.state.nullifiers.insert(*nf);
            self.state
                .nullifier_tree
                .insert(*nf)
                .expect("step 5 refuses zero, duplicate, spent and over-capacity nullifiers");
        }
        Ok(AcceptedEvent::from_swap(
            height,
            tx_index,
            txid,
            &envelope,
            h_body,
            first_position,
            leaves,
        ))
    }

    /// Profile §11 step 7.
    fn apply_transfer(
        &mut self,
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        envelope: TransferEnvelope,
        h_body: Fr,
    ) -> Result<AcceptedEvent, RejectReason> {
        let (first_position, leaves) = self.apply_body(&envelope.body, h_body);
        Ok(AcceptedEvent::from_transfer(
            height,
            tx_index,
            txid,
            &envelope,
            h_body,
            first_position,
            leaves,
        ))
    }

    /// Development mint (docs/BOUNDARY.md).
    fn accept_mint(
        &mut self,
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        tx: &Transaction,
        envelope: MintEnvelope,
    ) -> Result<AcceptedEvent, RejectReason> {
        let vault = self
            .vault_script
            .as_ref()
            .ok_or(RejectReason::MintDisabled)?;
        // any script of the vault's chain: a deposit to a retired one still
        // backs the pool (docs/BOUNDARY.md, "Supply")
        let chain = self.state.vault.chain(vault);
        let paid: Vec<u64> = tx
            .output
            .iter()
            .filter(|o| chain.contains(&o.script_pubkey))
            .map(|o| o.value.to_sat())
            .collect();
        if paid.len() != 1 || paid[0] != envelope.note.value {
            return Err(RejectReason::MintVault);
        }
        let h_body = envelope.h_body(&self.deployment.const_salt);
        let derived = envelope.derive().ok_or(RejectReason::MintDiversifier)?;
        let salt_fe = self.deployment.const_salt_fr();
        let leaf = note_leaf(&salt_fe, &h_body, 0, &derived.0, &derived.1);
        let first_position = self.state.tree.append(leaf);
        Ok(AcceptedEvent::from_mint(
            height,
            tx_index,
            txid,
            &envelope,
            h_body,
            derived,
            first_position,
            leaf,
        ))
    }

    /// Roll back to the last block that is still on the active chain, then
    /// replay every block up to the tip (state kept in memory only).
    pub fn sync(&mut self, chain: &dyn ChainSource) -> Result<SyncReport, SyncError> {
        self.sync_with(chain, None)
    }

    /// [`Self::sync`] that also persists through `store`: a rollback is
    /// recorded before replay resumes and every replayed block is committed
    /// as soon as it is applied, so a crash loses at most the block in flight.
    pub fn sync_with(
        &mut self,
        chain: &dyn ChainSource,
        mut store: Option<&mut dyn StateStore>,
    ) -> Result<SyncReport, SyncError> {
        // the mirror of `proof::sync`'s refusal of a full-replay state: a
        // light state has no nullifier tree to append to
        if self.state.light.is_some() {
            return Err(SyncError::LightState);
        }
        let mut report = SyncReport::default();
        let tip = chain.tip()?;
        report.tip = Some(tip.height);
        self.full_blocks = !chain.partial_blocks();

        // Reorganisation detection: walk back until a stored hash matches.
        let mut fork: Option<u32> = None;
        for cp in self.state.blocks.iter().rev() {
            if chain.block_hash(cp.height)? == Some(cp.hash) {
                fork = Some(cp.height);
                break;
            }
        }
        if let Some(last) = self.state.last_height()
            && fork != Some(last)
        {
            let rollback_to = fork.unwrap_or(self.deployment.activation_height.saturating_sub(1));
            warn!(
                "reorganisation: rolling back from {} to {}",
                last, rollback_to
            );
            if fork.is_none() {
                self.state = ReplayState::new();
            } else {
                self.state.rollback_to(rollback_to);
            }
            if let Some(s) = store.as_mut() {
                s.rollback_to(&self.state, rollback_to)?;
            }
            report.rolled_back_to = Some(rollback_to);
        }

        let mut h = self.next_height();
        while h <= tip.height {
            // An Esplora tip height can run ahead of its block-hash lookup for a
            // few seconds; retry briefly before giving up on this round.
            let mut hash = chain.block_hash(h)?;
            let mut tries = 0;
            while hash.is_none() && tries < 10 {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_secs(3));
                hash = chain.block_hash(h)?;
            }
            let Some(hash) = hash else {
                break;
            };
            let block = chain.block(&hash)?;
            // The source is trusted for chain selection, not for block
            // contents: the block must be the one named by the hash, a full
            // block must pass `check_block`, and it must extend the block
            // replayed before it.
            if block.block_hash() != hash {
                return Err(
                    ChainError::Decode(format!("block at {h} does not hash to {hash}")).into(),
                );
            }
            if !chain.partial_blocks() {
                sb_common::chain::check_block(&hash, &block)?;
            }
            if let Some(prev) = self.state.blocks.last()
                && block.header.prev_blockhash != prev.hash
            {
                return Err(ChainError::Decode(format!(
                    "block {h} ({hash}) does not extend replayed block {} ({})",
                    prev.height, prev.hash
                ))
                .into());
            }
            let r = self.replay_block(BlockId { height: h, hash }, &block);
            if let Some(s) = store.as_mut() {
                s.commit_block(&self.state, self.state.blocks.len() - 1)?;
            }
            report.blocks += 1;
            report.accepted += r.accepted;
            report.rejected += r.rejected;
            h += 1;
        }
        if let Some(s) = store {
            s.flush(&self.state)?;
        }
        Ok(report)
    }

    /// Accepted history after `index` (for wallet scanning).
    pub fn events_from(&self, index: usize) -> &[AcceptedEvent] {
        &self.state.events[index.min(self.state.events.len())..]
    }

    /// Is this transaction a carrier candidate under this deployment's rule?
    pub fn is_carrier(&self, tx: &Transaction) -> bool {
        self.deployment.carrier.is_carrier(tx, &CANDIDATE_PREFIX)
    }
}
