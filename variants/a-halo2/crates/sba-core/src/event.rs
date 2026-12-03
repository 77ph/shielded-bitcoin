//! An accepted envelope as recorded by replay (paper §15). Shared by the
//! indexer (producer) and wallets (consumers). Transfers and development
//! mints both create note leaves, so wallets scan them uniformly.

use crate::envelope::{BurnEnvelope, MintEnvelope, TransferEnvelope};
use crate::note::NoteCiphertext;
use crate::recovery::CT_OUT_LEN;
use crate::{Affine, Fp};

/// Display form of a txid (byte-reversed hex, as explorers show it).
pub fn txid_hex(txid: &[u8; 32]) -> String {
    let mut r = *txid;
    r.reverse();
    hex::encode(r)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Transfer,
    Mint,
    /// A transfer with a public value leaving the pool (`docs/BOUNDARY.md`, "Redeem").
    Burn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedEvent {
    pub kind: EventKind,
    /// Bitcoin block height of the carrier transaction.
    pub height: u32,
    /// Index of the carrier transaction inside its block.
    pub tx_index: u32,
    /// Carrier transaction id (internal byte order).
    pub txid: [u8; 32],
    /// The published envelope bytes.
    pub raw: Vec<u8>,
    pub h_body: Fp,
    pub nullifiers: Vec<Fp>,
    /// `(pk_eph, ct_note)` per created output, in output order.
    pub outputs: Vec<(Affine, NoteCiphertext)>,
    pub ct_out: Option<[u8; CT_OUT_LEN]>,
    /// Tree position of output 0; output `j` is at `first_position + j`.
    pub first_position: u64,
    /// Replay-derived leaves, one per output.
    pub leaves: Vec<Fp>,
    /// Opaque memo published next to the envelope (deployment extensions).
    pub memo: Option<Vec<u8>>,
    /// The public value: a mint's minted value, a burn's `v_burn`, zero
    /// for a transfer (`docs/BOUNDARY.md`, "Supply").
    pub v_pub: u64,
    /// A burn's release script.
    pub burn_script: Option<Vec<u8>>,
}

impl AcceptedEvent {
    pub fn from_transfer(
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        env: &TransferEnvelope,
        h_body: Fp,
        first_position: u64,
        leaves: Vec<Fp>,
    ) -> Self {
        let b = &env.body;
        AcceptedEvent {
            kind: EventKind::Transfer,
            height,
            tx_index,
            txid,
            raw: env.to_bytes(),
            h_body,
            nullifiers: b.nullifiers.to_vec(),
            outputs: (0..b.pk_eph.len())
                .map(|j| (b.pk_eph[j], b.ct_note[j]))
                .collect(),
            ct_out: Some(b.ct_out),
            first_position,
            leaves,
            memo: None,
            v_pub: 0,
            burn_script: None,
        }
    }

    /// A burn (`docs/BOUNDARY.md`, "Redeem"): a transfer's event with the
    /// value leaving the pool and the script that receives it.
    pub fn from_burn(
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        env: &BurnEnvelope,
        h_body: Fp,
        first_position: u64,
        leaves: Vec<Fp>,
    ) -> Self {
        let b = &env.body.base;
        AcceptedEvent {
            kind: EventKind::Burn,
            height,
            tx_index,
            txid,
            raw: env.to_bytes(),
            h_body,
            nullifiers: b.nullifiers.to_vec(),
            outputs: (0..b.pk_eph.len())
                .map(|j| (b.pk_eph[j], b.ct_note[j]))
                .collect(),
            ct_out: Some(b.ct_out),
            first_position,
            leaves,
            memo: None,
            v_pub: env.body.v_burn,
            burn_script: Some(env.body.script_pubkey.clone()),
        }
    }

    /// `derived` is `(pk_eph, ct_note)` recomputed from the mint plaintext.
    #[allow(clippy::too_many_arguments)]
    pub fn from_mint(
        height: u32,
        tx_index: u32,
        txid: [u8; 32],
        env: &MintEnvelope,
        h_body: Fp,
        derived: (Affine, NoteCiphertext),
        first_position: u64,
        leaf: Fp,
    ) -> Self {
        AcceptedEvent {
            kind: EventKind::Mint,
            height,
            tx_index,
            txid,
            raw: env.to_bytes(),
            h_body,
            nullifiers: Vec::new(),
            outputs: vec![derived],
            ct_out: None,
            first_position,
            leaves: vec![leaf],
            memo: None,
            v_pub: env.note.value,
            burn_script: None,
        }
    }
}
