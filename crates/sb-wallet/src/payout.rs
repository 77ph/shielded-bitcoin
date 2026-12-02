//! Development withdraw path (docs/BOUNDARY.md): a transfer to the operator's
//! shielded address plus a payout memo in a second OP_RETURN.
//!
//! Memo (version 2): `"sbx" ‖ 0x02 ‖ amount (u64 LE) ‖ nonce (32) ‖ scriptPubKey`.
//!
//! The memo is carrier data, outside the proof; what binds it to the
//! transfer is the operator's output note. The withdrawing wallet derives
//! that note's `rseed` from the memo ([`payout_rseed`]); the proof covers
//! `ct_note`, so the `rseed` the operator decrypts is the one the prover
//! chose, and the operator pays only a memo that derives it. A memo
//! rewritten in transit (a relayer redirecting the payout) derives another
//! `rseed` and is refused. Version 1 memos (`"sbx" ‖ 0x01 ‖ amount ‖
//! scriptPubKey`) bound nothing: they parse, are shown as refused, and are
//! never paid.

use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use sb_core::envelope::bytes_to_fr_253;
use sb_core::event::{AcceptedEvent, txid_hex};
use sb_primitives::Fr;

use crate::wallet::{NoteRecord, Wallet, fr_hex};

pub const MEMO_MAGIC: [u8; 3] = *b"sbx";
/// The unbound memo of the first deployments: parsed, never paid.
pub const MEMO_VERSION_UNBOUND: u8 = 1;
pub const MEMO_VERSION: u8 = 2;
pub const MEMO_NONCE_LEN: usize = 32;
/// Domain of the note `rseed` a memo derives.
const RSEED_DOMAIN: &[u8] = b"sb/v1/payout-rseed";
/// Magic, version, amount.
const HEAD_LEN: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutRequest {
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
    /// The memo's nonce; `None` for a version 1 memo, which binds nothing.
    pub nonce: Option<[u8; MEMO_NONCE_LEN]>,
}

/// A fresh request for `amount` to `script_pubkey`: the memo to publish
/// and the `rseed` the operator's output note must carry.
pub fn new_payout_memo<R: RngCore + CryptoRng>(
    amount: u64,
    script_pubkey: &[u8],
    rng: &mut R,
) -> (Vec<u8>, Fr) {
    let mut nonce = [0u8; MEMO_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let memo = build_payout_memo(amount, &nonce, script_pubkey);
    let rseed = payout_rseed(&memo);
    (memo, rseed)
}

pub fn build_payout_memo(
    amount: u64,
    nonce: &[u8; MEMO_NONCE_LEN],
    script_pubkey: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEAD_LEN + MEMO_NONCE_LEN + script_pubkey.len());
    m.extend_from_slice(&MEMO_MAGIC);
    m.push(MEMO_VERSION);
    m.extend_from_slice(&amount.to_le_bytes());
    m.extend_from_slice(nonce);
    m.extend_from_slice(script_pubkey);
    m
}

/// The version 1 memo, which binds nothing; kept so that its refusal is
/// tested.
pub fn build_unbound_payout_memo(amount: u64, script_pubkey: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEAD_LEN + script_pubkey.len());
    m.extend_from_slice(&MEMO_MAGIC);
    m.push(MEMO_VERSION_UNBOUND);
    m.extend_from_slice(&amount.to_le_bytes());
    m.extend_from_slice(script_pubkey);
    m
}

/// The `rseed` of the operator's note a memo binds:
/// `bytes_to_fr_253(SHA-256("sb/v1/payout-rseed" ‖ memo))`. The 32-byte
/// nonce gives it the randomness of a drawn `rseed`.
pub fn payout_rseed(memo: &[u8]) -> Fr {
    let d: [u8; 32] = Sha256::new()
        .chain_update(RSEED_DOMAIN)
        .chain_update(memo)
        .finalize()
        .into();
    bytes_to_fr_253(&d)
}

pub fn parse_payout_memo(memo: &[u8]) -> Option<PayoutRequest> {
    if memo.len() < HEAD_LEN || memo[..3] != MEMO_MAGIC {
        return None;
    }
    let amount = u64::from_le_bytes(memo[4..12].try_into().unwrap());
    let (nonce, script_pubkey) = match memo[3] {
        MEMO_VERSION_UNBOUND => (None, &memo[HEAD_LEN..]),
        MEMO_VERSION => {
            if memo.len() < HEAD_LEN + MEMO_NONCE_LEN {
                return None;
            }
            let nonce: [u8; MEMO_NONCE_LEN] = memo[HEAD_LEN..HEAD_LEN + MEMO_NONCE_LEN]
                .try_into()
                .unwrap();
            (Some(nonce), &memo[HEAD_LEN + MEMO_NONCE_LEN..])
        }
        _ => return None,
    };
    if script_pubkey.is_empty() || script_pubkey.len() > 83 {
        return None;
    }
    Some(PayoutRequest {
        amount,
        script_pubkey: script_pubkey.to_vec(),
        nonce,
    })
}

/// A payout the operator still has to make: the received note and the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPayout {
    pub note: NoteRecord,
    pub request: PayoutRequest,
}

/// A payout request a note carries that cannot be paid as written.
#[derive(Clone, Debug)]
pub struct RefusedPayout {
    pub note: NoteRecord,
    pub request: PayoutRequest,
    pub reason: &'static str,
}

impl Wallet {
    /// Has this note's request been paid, or recorded as refused? By the
    /// carrier's txid and by the transfer's `h_body`: the same envelope
    /// re-published under another carrier after a reorganisation is the
    /// same request, paid once.
    fn paid(&self, n: &NoteRecord) -> bool {
        self.payouts
            .iter()
            .any(|p| p.txid == n.txid || p.h_body.as_deref() == Some(n.h_body_create.as_str()))
    }

    /// Why a note's request is not one to pay, if it is not: the memo must
    /// be a bound (version 2) one, derive the note's `rseed`, and ask for
    /// a positive amount within the note.
    fn refusal(
        &self,
        n: &NoteRecord,
        memo: &[u8],
        request: &PayoutRequest,
    ) -> Option<&'static str> {
        if request.nonce.is_none() {
            return Some("is a version 1 memo, bound to no note");
        }
        if fr_hex(&n.rseed).ok() != Some(payout_rseed(memo)) {
            return Some("does not derive the note's rseed (rewritten in transit?)");
        }
        if request.amount == 0 {
            return Some("asks for nothing");
        }
        if request.amount > n.value {
            return Some("asks for more than the note holds");
        }
        None
    }

    /// Received notes whose creating transfer carried a payout request bound
    /// to the note and not exceeding its value, that have not been paid yet
    /// (by carrier or by transfer), and that are settled: at least `k_min`
    /// blocks below `tip`. A request whose carrier a reorganisation could
    /// still replace is not one to pay yet.
    pub fn pending_payouts(
        &self,
        events: &[AcceptedEvent],
        tip: u32,
        k_min: u32,
    ) -> Vec<PendingPayout> {
        let mut out = Vec::new();
        for n in &self.notes {
            if n.height.saturating_add(k_min) > tip {
                continue;
            }
            if self.paid(n) {
                continue;
            }
            let Some(ev) = events.iter().find(|e| txid_hex(&e.txid) == n.txid) else {
                continue;
            };
            let Some(memo) = ev.memo.as_deref() else {
                continue;
            };
            let Some(request) = parse_payout_memo(memo) else {
                continue;
            };
            if self.refusal(n, memo, &request).is_some() {
                continue;
            }
            out.push(PendingPayout {
                note: n.clone(),
                request,
            });
        }
        out
    }

    /// The requests [`Self::pending_payouts`] leaves out because they are
    /// unbound, do not derive the note's `rseed`, or ask for nothing or
    /// for more than the note holds, and that no payout record covers:
    /// shown so that a misbuilt or rewritten request is noticed, never
    /// paid or recorded.
    pub fn refused_payouts(&self, events: &[AcceptedEvent]) -> Vec<RefusedPayout> {
        let mut out = Vec::new();
        for n in &self.notes {
            if self.paid(n) {
                continue;
            }
            let Some(ev) = events.iter().find(|e| txid_hex(&e.txid) == n.txid) else {
                continue;
            };
            let Some(memo) = ev.memo.as_deref() else {
                continue;
            };
            let Some(request) = parse_payout_memo(memo) else {
                continue;
            };
            let Some(reason) = self.refusal(n, memo, &request) else {
                continue;
            };
            out.push(RefusedPayout {
                note: n.clone(),
                request,
                reason,
            });
        }
        out
    }

    /// Remember a payout so it is never made twice: under the carrier's
    /// txid and under the transfer's `h_body`.
    pub fn record_payout(
        &mut self,
        note: &NoteRecord,
        request: &PayoutRequest,
        paid_txid: Option<String>,
    ) {
        self.payouts.push(crate::wallet::PayoutRecord {
            txid: note.txid.clone(),
            h_body: Some(note.h_body_create.clone()),
            amount: request.amount,
            script_hex: hex::encode(&request.script_pubkey),
            paid_txid,
        });
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn memo_parsing_edge_cases() {
        let nonce = [9u8; MEMO_NONCE_LEN];
        assert_eq!(parse_payout_memo(b"sbx"), None);
        let mut m = build_payout_memo(5, &nonce, &[0x51]);
        m[3] = 3;
        assert_eq!(parse_payout_memo(&m), None, "an unknown version");
        assert_eq!(parse_payout_memo(&build_payout_memo(5, &nonce, &[])), None);
        assert_eq!(
            parse_payout_memo(&build_payout_memo(5, &nonce, &[0u8; 84])),
            None
        );
        assert_eq!(
            parse_payout_memo(&build_payout_memo(5, &nonce, &[0x51])[..43]),
            None,
            "a version 2 memo cut inside its nonce"
        );
        let ok = parse_payout_memo(&build_payout_memo(5, &nonce, &[0x51])).unwrap();
        assert_eq!(
            ok,
            PayoutRequest {
                amount: 5,
                script_pubkey: vec![0x51],
                nonce: Some(nonce),
            }
        );
        // version 1 parses and binds nothing
        let v1 = parse_payout_memo(&build_unbound_payout_memo(5, &[0x51])).unwrap();
        assert_eq!(
            v1,
            PayoutRequest {
                amount: 5,
                script_pubkey: vec![0x51],
                nonce: None,
            }
        );
        // the rseed depends on every byte of the memo, and a fresh nonce
        // gives a fresh one
        let (memo, rseed) = new_payout_memo(5, &[0x51], &mut rand::thread_rng());
        assert_eq!(payout_rseed(&memo), rseed);
        for i in 0..memo.len() {
            let mut other = memo.clone();
            other[i] ^= 1;
            assert_ne!(payout_rseed(&other), rseed, "byte {i}");
        }
        assert_ne!(
            new_payout_memo(5, &[0x51], &mut rand::thread_rng()).1,
            rseed
        );
    }
}

#[cfg(test)]
mod once_per_transfer_tests {
    use super::*;
    use crate::wallet::hex_fr;
    use sb_core::address::Network;
    use sb_core::event::EventKind;
    use sb_core::keys::Seed;
    use sb_primitives::Fr;

    fn wallet_with_note(height: u32, txid: &str, h_body: &str, value: u64, rseed: &Fr) -> Wallet {
        let mut w = Wallet::from_seed(Seed([7u8; 32]), Network::Signet, "test");
        w.notes.push(NoteRecord {
            value,
            d: "00".repeat(11),
            rseed: hex_fr(rseed),
            h_body_create: h_body.into(),
            output_index: 0,
            pos: 0,
            nullifier: "00".repeat(32),
            height,
            txid: txid.into(),
            spent_at: None,
            locked_by: None,
            h_aux: String::new(),
        });
        w
    }

    fn event(height: u32, txid: [u8; 32], memo: Vec<u8>) -> AcceptedEvent {
        AcceptedEvent {
            kind: EventKind::Transfer,
            height,
            tx_index: 1,
            txid,
            raw: vec![],
            h_body: Fr::from(1u64),
            nullifiers: vec![],
            outputs: vec![],
            ct_out: None,
            first_position: 0,
            leaves: vec![],
            h_aux: vec![],
            memo: Some(memo),
        }
    }

    #[test]
    fn payouts_wait_for_k_min_and_are_paid_once_per_transfer() {
        let script = [vec![0x00, 0x14], vec![0x11u8; 20]].concat();
        let (memo, rseed) = new_payout_memo(4000, &script, &mut rand::thread_rng());
        let tx_a = [1u8; 32];
        let h_body = "aa".repeat(32);
        let mut w = wallet_with_note(100, &txid_hex(&tx_a), &h_body, 5000, &rseed);
        let ev_a = event(100, tx_a, memo.clone());
        // the carrier is at the tip: not k_min = 1 deep
        assert!(
            w.pending_payouts(std::slice::from_ref(&ev_a), 100, 1)
                .is_empty()
        );
        let pending = w.pending_payouts(std::slice::from_ref(&ev_a), 101, 1);
        assert_eq!(pending.len(), 1);
        assert!(w.refused_payouts(std::slice::from_ref(&ev_a)).is_empty());
        // paid: recorded under the txid and the transfer
        let p = pending[0].clone();
        w.record_payout(&p.note, &p.request, Some("paid".into()));
        assert!(
            w.pending_payouts(std::slice::from_ref(&ev_a), 110, 1)
                .is_empty()
        );
        assert_eq!(w.payouts[0].h_body.as_deref(), Some(h_body.as_str()));
        // the same envelope re-published under another carrier after a
        // reorganisation deeper than k_min: the wallet sees the note under
        // the new txid, the request is the same transfer, paid once
        let tx_b = [2u8; 32];
        w.notes[0].txid = txid_hex(&tx_b);
        w.notes[0].height = 103;
        let ev_b = event(103, tx_b, memo.clone());
        assert!(
            w.pending_payouts(std::slice::from_ref(&ev_b), 110, 1)
                .is_empty()
        );
        assert!(w.refused_payouts(std::slice::from_ref(&ev_b)).is_empty());
        // a record from before the field: by txid only
        w.payouts[0].h_body = None;
        assert_eq!(w.pending_payouts(&[ev_b], 110, 1).len(), 1);
        // a refused request is recorded once too
        let tx_c = [3u8; 32];
        let (big, rseed_c) = new_payout_memo(9000, &script, &mut rand::thread_rng());
        let mut w = wallet_with_note(100, &txid_hex(&tx_c), &"cc".repeat(32), 5000, &rseed_c);
        let big = event(100, tx_c, big);
        let refused = w.refused_payouts(std::slice::from_ref(&big));
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].reason, "asks for more than the note holds");
        let r = refused[0].clone();
        w.record_payout(&r.note, &r.request, None);
        assert!(w.refused_payouts(&[big]).is_empty());
    }

    /// The memo is bound to the note: rewritten in transit, in its
    /// destination, amount or nonce, it no longer derives the note's rseed
    /// and is refused; a version 1 memo binds nothing and is refused too.
    /// Without the binding (the memo taken as published) every rewritten
    /// request below would be pending and paid to the rewriter.
    #[test]
    fn a_rewritten_or_unbound_memo_is_refused_never_paid() {
        let script = [vec![0x00, 0x14], vec![0x11u8; 20]].concat();
        let (memo, rseed) = new_payout_memo(4000, &script, &mut rand::thread_rng());
        let tx = [4u8; 32];
        let w = wallet_with_note(100, &txid_hex(&tx), &"dd".repeat(32), 5000, &rseed);
        // as built: pending
        assert_eq!(
            w.pending_payouts(&[event(100, tx, memo.clone())], 110, 1)
                .len(),
            1
        );
        // the destination rewritten to the rewriter's
        let mut to_thief = memo.clone();
        let n = to_thief.len();
        to_thief[n - 20..].copy_from_slice(&[0x22u8; 20]);
        let ev = event(100, tx, to_thief);
        assert!(
            w.pending_payouts(std::slice::from_ref(&ev), 110, 1)
                .is_empty()
        );
        let refused = w.refused_payouts(&[ev]);
        assert_eq!(refused.len(), 1);
        assert!(
            refused[0].reason.contains("rewritten"),
            "{}",
            refused[0].reason
        );
        assert_eq!(refused[0].request.script_pubkey[2..], [0x22u8; 20]);
        // the amount rewritten (still within the note)
        let mut less = memo.clone();
        less[4..12].copy_from_slice(&1000u64.to_le_bytes());
        assert!(
            w.pending_payouts(&[event(100, tx, less)], 110, 1)
                .is_empty()
        );
        // the nonce rewritten
        let mut renonced = memo.clone();
        renonced[12] ^= 1;
        assert!(
            w.pending_payouts(&[event(100, tx, renonced)], 110, 1)
                .is_empty()
        );
        // a version 1 memo for the same note, asking rightly
        let v1 = event(100, tx, build_unbound_payout_memo(4000, &script));
        assert!(
            w.pending_payouts(std::slice::from_ref(&v1), 110, 1)
                .is_empty()
        );
        let refused = w.refused_payouts(&[v1]);
        assert_eq!(refused.len(), 1);
        assert!(
            refused[0].reason.contains("version 1"),
            "{}",
            refused[0].reason
        );
    }
}
