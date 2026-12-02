//! Deterministic replay of family-A envelopes (paper §8, §15; PROFILE-A.md
//! §11), plus the development mint of docs/BOUNDARY.md.

use std::collections::HashSet;

use bitcoin::hashes::Hash;
use bitcoin::{Block, ScriptBuf, Transaction};
use log::{debug, info, warn};

use sba_circuit::{TransferStatement, TransferVerifier};
use sba_core::batch::{
    BatchParams, BatchWitness, NO_CT, NullifierInsert, SlotStatement, SlotWitness, no_path,
};
use sba_core::envelope::N_IN;
use sba_core::envelope::{
    CANDIDATE_PREFIX, Envelope, MintEnvelope, ParseError, TransferBody, TransferEnvelope,
    parse_envelope,
};
use sba_core::event::AcceptedEvent;
use sba_core::event::EventKind;
use sba_core::note::note_leaf;
use sba_core::recovery::N_OUT;
use sba_core::tree::DEPTH;
use sba_core::xy;
use sba_primitives::Fp;
use sba_primitives::encoding::fp_to_bytes;

use sb_common::carrier::CarrierError;
use sb_common::chain::{BlockId, ChainError, ChainSource};

use crate::deployment::Deployment;
use crate::state::{BlockCheckpoint, Rejection, ReplayState};
use crate::store::{StateStore, StoreError};

/// Why an envelope did not mutate state (PROFILE-A.md §11, steps 1–6).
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
    #[error("nullifier is zero")]
    ZeroNullifier,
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
}

/// What [`Indexer::check_transfer`] learned about a valid transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferCheck {
    pub h_body: Fp,
    pub h_anchor: u32,
    pub nullifiers: [Fp; 2],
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
    pub state: ReplayState,
    vault_script: Option<ScriptBuf>,
    /// Test hook: leave the first transfer of a block out of the batch, so
    /// that the completeness guard of [`replay_block`](Self::replay_block)
    /// is exercised. Nothing but tests sets it.
    #[doc(hidden)]
    pub drop_first_from_batch: bool,
    /// The batch witness's slots of the block in progress.
    pending_slots: Vec<Option<SlotWitness>>,
}

impl Indexer {
    /// Bind the state to this deployment: a state built under another one
    /// (name, activation or salt) is refused rather than resumed from its
    /// tip under the wrong constants; an unbound state (new, or a file from
    /// before the field) takes this deployment's id.
    pub fn bind_state(&mut self) -> Result<(), crate::StateError> {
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
        if s.blocks.windows(2).any(|w| w[0].height >= w[1].height) {
            return Err(corrupt("block heights do not increase"));
        }
        let salt_fe = self.deployment.const_salt_fp();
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
            let envelope = parse_envelope(&e.raw)
                .map_err(|_| corrupt("an event's envelope does not parse"))?;
            let (h_body, derived, nullifiers): (Fp, Vec<Fp>, Vec<Fp>) = match &envelope {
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
            let added: Vec<_> = in_block
                .iter()
                .flat_map(|e| e.nullifiers.iter().copied())
                .collect();
            if b.nullifiers_added != added {
                return Err(corrupt("a block's nullifiers are not its events'"));
            }
            if s.roots.get(&b.height) != Some(&s.tree.root_at(leaf_at(ev_end))) {
                return Err(corrupt("a block's root is not the tree's"));
            }
            if s.h_tree.leaves().get(i + 1) != s.roots.get(&b.height) {
                return Err(corrupt("the root tree is not the roots'"));
            }
            (ev, rj) = (ev_end, rj_end);
        }
        if ev != s.events.len() || s.roots.len() != s.blocks.len() {
            return Err(corrupt("events or roots beyond the blocks"));
        }
        let mut spent = HashSet::with_capacity(s.nullifiers.len());
        for nf in s.events.iter().flat_map(|e| e.nullifiers.iter()) {
            if !spent.insert(fp_to_bytes(nf)) {
                return Err(corrupt("a nullifier is spent twice"));
            }
        }
        if spent != s.nullifiers {
            return Err(corrupt("the nullifier set is not the events'"));
        }
        if s.nf_tree.len() != s.nullifiers.len() || s.h_tree.size() != s.roots.len() as u64 + 1 {
            return Err(corrupt("the commitments do not match the sets"));
        }
        Ok(())
    }

    pub fn new(deployment: Deployment, verifier: TransferVerifier, state: ReplayState) -> Self {
        let vault_script = deployment.boundary.as_ref().map(|b| {
            ScriptBuf::from_bytes(hex::decode(&b.vault_script_hex).expect("vault script hex"))
        });
        Indexer {
            deployment,
            verifier,
            state,
            vault_script,
            drop_first_from_batch: false,
            pending_slots: Vec::new(),
        }
    }

    /// Height the next replayed block must have.
    pub fn next_height(&self) -> u32 {
        self.state
            .last_height()
            .map(|h| h + 1)
            .unwrap_or(self.deployment.activation_height)
    }

    /// `R[h]` as replay defines it.
    pub fn root_at(&self, height: u32) -> Option<Fp> {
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
        // Optimistic pass first (`REPLAY-PROOF-A.md` §2): every envelope goes
        // through steps 1–5 and 7 in order with its proof left for a batch
        // verification at the end of the block. When the batch holds, every
        // proof was valid and the outcome equals the normative one. When it
        // does not, the block is undone and replayed sequentially with each
        // proof verified alone (§11 as written), which also names the culprit.
        let prev = self.state.opening(id.height);
        let mut cp = self.checkpoint(id);
        let mut report = BlockReport::default();
        let mut batch = Vec::new();
        self.pending_slots.clear();
        self.replay_txs(id, block, &mut cp, &mut report, Some(&mut batch));
        // Completeness guard: every transfer the pass accepted must be in the
        // batch, one entry each, else nothing certifies the ones outside it.
        // An empty batch is therefore valid only when no transfer was accepted.
        // The binding is structural, not only a count: the i-th batch entry
        // must be the i-th accepted transfer's own statement (`h_body` binds
        // the envelope's body; the proof was cloned from the same envelope).
        let accepted: Vec<&AcceptedEvent> = self.state.events[cp.events_before..]
            .iter()
            .filter(|e| e.kind == EventKind::Transfer)
            .collect();
        let complete = batch.len() == accepted.len()
            && batch
                .iter()
                .zip(&accepted)
                .all(|((st, _), ev)| st.h_body == ev.h_body);
        if !complete {
            warn!(
                "height {}: {} accepted transfers against {} proofs in the batch (or out of order); replaying sequentially",
                id.height,
                accepted.len(),
                batch.len()
            );
        }
        if !complete || (!batch.is_empty() && !self.verifier.verify_batch(&batch)) {
            debug!(
                "height {}: batch of {} proofs not accepted, replaying sequentially",
                id.height,
                batch.len()
            );
            self.undo(&cp);
            cp = self.checkpoint(id);
            report = BlockReport::default();
            self.replay_txs(id, block, &mut cp, &mut report, None);
        }
        let root = self.state.tree.root();
        self.state.roots.insert(id.height, root);
        // the block's batch witness, and its root into the root tree
        let root_append = self.state.h_tree.append_path();
        self.state.h_tree.append(root);
        self.state.batches.push(BatchWitness {
            prev,
            empty_appends: Vec::new(),
            slots: std::mem::take(&mut self.pending_slots),
            final_block: true,
            root_append: Some(root_append),
        });
        self.state.blocks.push(cp);
        report
    }

    /// The relation's constants of this deployment.
    pub fn batch_params(&self) -> BatchParams {
        BatchParams {
            activation: self.deployment.activation_height,
            window_w: self.deployment.window_w,
            k_min: self.deployment.k_min,
            const_salt: self.deployment.const_salt_fp(),
        }
    }

    fn checkpoint(&self, id: BlockId) -> BlockCheckpoint {
        BlockCheckpoint {
            height: id.height,
            hash: id.hash,
            leaf_count_before: self.state.tree.size(),
            events_before: self.state.events.len(),
            rejections_before: self.state.rejections.len(),
            nullifiers_added: Vec::new(),
        }
    }

    /// Undo a block in progress: back to the checkpoint's before-state.
    fn undo(&mut self, cp: &BlockCheckpoint) {
        self.state.tree.truncate(cp.leaf_count_before);
        for nf in &cp.nullifiers_added {
            self.state.unmark_spent(nf);
        }
        self.state.unspend_last(cp.nullifiers_added.len());
        self.state.events.truncate(cp.events_before);
        self.state.rejections.truncate(cp.rejections_before);
        self.pending_slots.clear();
    }

    /// The block's carriers in order; with `batch`, transfer proofs are
    /// collected instead of verified.
    fn replay_txs(
        &mut self,
        id: BlockId,
        block: &Block,
        cp: &mut BlockCheckpoint,
        report: &mut BlockReport,
        mut batch: Option<&mut Vec<(TransferStatement, Vec<u8>)>>,
    ) {
        for (tx_index, tx) in block.txdata.iter().enumerate() {
            let Some(candidate) = self.deployment.carrier.extract(tx, &CANDIDATE_PREFIX) else {
                continue;
            };
            let txid = tx.compute_txid().to_byte_array();
            let result = candidate.map_err(RejectReason::from).and_then(|c| {
                self.accept(
                    id.height,
                    tx_index as u32,
                    txid,
                    tx,
                    &c.envelope,
                    batch.as_deref_mut(),
                )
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
        }
    }

    fn accept(
        &mut self,
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        tx: &Transaction,
        bytes: &[u8],
        batch: Option<&mut Vec<(TransferStatement, Vec<u8>)>>,
    ) -> Result<AcceptedEvent, RejectReason> {
        match parse_envelope(bytes)? {
            Envelope::Transfer(env) => {
                let (h_body, statement) =
                    self.validate_transfer_with(height, &env, batch.is_none())?;
                let r_anchor = statement.r_anchor;
                if let Some(batch) = batch {
                    if self.drop_first_from_batch && batch.is_empty() {
                        self.drop_first_from_batch = false;
                    } else {
                        batch.push((statement, env.proof.clone()));
                    }
                }
                self.apply_transfer(height, tx_index, txid, env, h_body, r_anchor)
            }
            Envelope::Mint(env) => self.accept_mint(height, tx_index, txid, tx, env),
        }
    }

    /// Would this envelope be accepted if its carrier were included at
    /// `height`? Read-only: PROFILE-A.md §11 steps 1–6 against the current
    /// state. Mints are not checkable here (`None`).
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
        }
    }

    /// PROFILE-A.md §11 steps 2–6; returns `h_body`.
    fn validate_transfer(
        &self,
        height: u32,
        envelope: &TransferEnvelope,
    ) -> Result<Fp, RejectReason> {
        self.validate_transfer_with(height, envelope, true)
            .map(|(h_body, _)| h_body)
    }

    /// Steps 2–5, and step 6 when `check_proof`; returns `h_body` and the
    /// statement the proof is (to be) verified against.
    fn validate_transfer_with(
        &self,
        height: u32,
        envelope: &TransferEnvelope,
        check_proof: bool,
    ) -> Result<(Fp, TransferStatement), RejectReason> {
        let body = &envelope.body;
        let h_body = body.h_body(&self.deployment.const_salt);
        let r_anchor = self.check_anchor_and_nullifiers(height, body)?;
        let statement = TransferStatement {
            const_salt: self.deployment.const_salt_fp(),
            r_anchor,
            nullifiers: body.nullifiers,
            pk_eph: body.pk_eph,
            ct_note: body.ct_note,
            h_body,
        };
        if check_proof && !self.verifier.verify(&statement, &envelope.proof) {
            return Err(RejectReason::ProofInvalid);
        }
        Ok((h_body, statement))
    }

    /// Steps 3–5; returns `r_anchor`.
    fn check_anchor_and_nullifiers(
        &self,
        height: u32,
        body: &TransferBody,
    ) -> Result<Fp, RejectReason> {
        let d = &self.deployment;
        let in_window = body.h_anchor as u64 + d.window_w as u64 >= height as u64
            && body.h_anchor as u64 + d.k_min as u64 <= height as u64;
        if !in_window {
            return Err(RejectReason::AnchorOutOfWindow {
                h_anchor: body.h_anchor,
                height,
            });
        }
        let r_anchor = self
            .root_at(body.h_anchor)
            .ok_or(RejectReason::AnchorUnknown(body.h_anchor))?;
        if body.nullifiers[0] == body.nullifiers[1] {
            return Err(RejectReason::DuplicateNullifier);
        }
        if body.nullifiers.iter().any(|nf| *nf == Fp::zero()) {
            return Err(RejectReason::ZeroNullifier);
        }
        if body.nullifiers.iter().any(|nf| self.state.is_spent(nf)) {
            return Err(RejectReason::SpentNullifier);
        }
        Ok(r_anchor)
    }

    /// Step 7.
    fn apply_transfer(
        &mut self,
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        envelope: TransferEnvelope,
        h_body: Fp,
        r_anchor: Fp,
    ) -> Result<AcceptedEvent, RejectReason> {
        let body = &envelope.body;
        let salt_fe = self.deployment.const_salt_fp();
        let first_position = self.state.tree.size();
        // the batch witness's parts, taken as the trees are changed
        let activation = self.deployment.activation_height;
        let anchor_siblings = if body.h_anchor < activation {
            [Fp::zero(); DEPTH]
        } else {
            self.state
                .h_tree
                .path((body.h_anchor - activation) as u64 + 1)
                .expect("the anchor's root is in the root tree")
                .siblings
        };
        let mut leaves = Vec::with_capacity(N_OUT);
        let mut leaf_paths = Vec::with_capacity(N_OUT);
        for j in 0..N_OUT {
            let leaf = note_leaf(
                &salt_fe,
                &h_body,
                j as u64,
                &body.pk_eph[j],
                &body.ct_note[j],
            );
            leaf_paths.push(self.state.tree.append_path());
            self.state.tree.append(leaf);
            leaves.push(leaf);
        }
        let mut inserts = Vec::with_capacity(N_IN);
        for nf in &body.nullifiers {
            inserts.push(NullifierInsert::from(&self.state.mark_spent(nf)));
        }
        self.pending_slots.push(Some(SlotWitness {
            statement: SlotStatement {
                h_anchor: body.h_anchor,
                r_anchor,
                nullifiers: body.nullifiers,
                pk_eph: [xy(&body.pk_eph[0]), xy(&body.pk_eph[1])],
                ct: body.ct_note,
                h_body,
                mint: false,
            },
            anchor_siblings,
            nullifiers: inserts.try_into().expect("N_IN"),
            leaves: leaf_paths.try_into().expect("N_OUT"),
        }));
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
        let paid: Vec<u64> = tx
            .output
            .iter()
            .filter(|o| o.script_pubkey == *vault)
            .map(|o| o.value.to_sat())
            .collect();
        if paid.len() != 1 || paid[0] != envelope.note.value {
            return Err(RejectReason::MintVault);
        }
        let h_body = envelope.h_body(&self.deployment.const_salt);
        let derived = envelope.derive().ok_or(RejectReason::MintDiversifier)?;
        let salt_fe = self.deployment.const_salt_fp();
        let leaf = note_leaf(&salt_fe, &h_body, 0, &derived.0, &derived.1);
        let leaf_path = self.state.tree.append_path();
        let first_position = self.state.tree.append(leaf);
        self.pending_slots.push(Some(SlotWitness {
            statement: SlotStatement {
                h_anchor: 0,
                r_anchor: Fp::zero(),
                nullifiers: [Fp::zero(); N_IN],
                pk_eph: [xy(&derived.0), (Fp::zero(), Fp::zero())],
                ct: [derived.1, NO_CT],
                h_body,
                mint: true,
            },
            anchor_siblings: [Fp::zero(); DEPTH],
            nullifiers: [NullifierInsert::none(), NullifierInsert::none()],
            leaves: [leaf_path, no_path()],
        }));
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

    /// Roll back to the last block still on the active chain, then replay
    /// every block up to the tip (in memory only).
    pub fn sync(&mut self, chain: &dyn ChainSource) -> Result<SyncReport, SyncError> {
        self.sync_with(chain, None)
    }

    /// [`Self::sync`] that also persists through `store`.
    pub fn sync_with(
        &mut self,
        chain: &dyn ChainSource,
        mut store: Option<&mut dyn StateStore>,
    ) -> Result<SyncReport, SyncError> {
        let mut report = SyncReport::default();
        let tip = chain.tip()?;
        report.tip = Some(tip.height);

        let mut fork: Option<u32> = None;
        for cp in self.state.blocks.iter().rev() {
            if chain.block_hash(cp.height)? == Some(cp.hash) {
                fork = Some(cp.height);
                break;
            }
        }
        if let Some(last) = self.state.last_height() {
            if fork != Some(last) {
                let rollback_to =
                    fork.unwrap_or(self.deployment.activation_height.saturating_sub(1));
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
        }

        let mut h = self.next_height();
        while h <= tip.height {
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
            // the source is trusted for chain selection, not for block
            // contents: the hash, `check_block` on a full block, and the link
            // to the block before
            if block.block_hash() != hash {
                return Err(
                    ChainError::Decode(format!("block at {h} does not hash to {hash}")).into(),
                );
            }
            if !chain.partial_blocks() {
                sb_common::chain::check_block(&hash, &block)?;
            }
            if let Some(prev) = self.state.blocks.last() {
                if block.header.prev_blockhash != prev.hash {
                    return Err(ChainError::Decode(format!(
                        "block {h} ({hash}) does not extend replayed block {} ({})",
                        prev.height, prev.hash
                    ))
                    .into());
                }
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
