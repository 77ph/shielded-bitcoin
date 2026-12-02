//! Development withdraw path (docs/BOUNDARY.md): a transfer to the operator's
//! shielded address plus a payout memo in a second OP_RETURN.
//!
//! Memo: `"sbx" ‖ 0x01 ‖ amount (u64 LE) ‖ scriptPubKey`.

use sb_core::event::{AcceptedEvent, txid_hex};

use crate::wallet::{NoteRecord, Wallet};

pub const MEMO_MAGIC: [u8; 3] = *b"sbx";
pub const MEMO_VERSION: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutRequest {
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
}

pub fn build_payout_memo(amount: u64, script_pubkey: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(12 + script_pubkey.len());
    m.extend_from_slice(&MEMO_MAGIC);
    m.push(MEMO_VERSION);
    m.extend_from_slice(&amount.to_le_bytes());
    m.extend_from_slice(script_pubkey);
    m
}

pub fn parse_payout_memo(memo: &[u8]) -> Option<PayoutRequest> {
    if memo.len() < 12 || memo[..3] != MEMO_MAGIC || memo[3] != MEMO_VERSION {
        return None;
    }
    let amount = u64::from_le_bytes(memo[4..12].try_into().unwrap());
    let script_pubkey = memo[12..].to_vec();
    if script_pubkey.is_empty() || script_pubkey.len() > 83 {
        return None;
    }
    Some(PayoutRequest {
        amount,
        script_pubkey,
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

    /// Received notes whose creating transfer carried a valid payout request
    /// not exceeding the note value, that have not been paid yet (by
    /// carrier or by transfer), and that are settled: at least `k_min`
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
            if request.amount == 0 || request.amount > n.value {
                continue;
            }
            out.push(PendingPayout {
                note: n.clone(),
                request,
            });
        }
        out
    }

    /// The requests [`Self::pending_payouts`] leaves out because they ask
    /// for nothing or for more than the note holds, and that no payout
    /// record covers: shown so that a misbuilt request is noticed, never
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
            let Some(request) = ev.memo.as_deref().and_then(parse_payout_memo) else {
                continue;
            };
            let reason = if request.amount == 0 {
                "asks for nothing"
            } else if request.amount > n.value {
                "asks for more than the note holds"
            } else {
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
        assert_eq!(parse_payout_memo(b"sbx"), None);
        let mut m = build_payout_memo(5, &[0x51]);
        m[3] = 2;
        assert_eq!(parse_payout_memo(&m), None);
        assert_eq!(parse_payout_memo(&build_payout_memo(5, &[])), None);
        assert_eq!(parse_payout_memo(&build_payout_memo(5, &[0u8; 84])), None);
        let ok = parse_payout_memo(&build_payout_memo(5, &[0x51])).unwrap();
        assert_eq!(
            ok,
            PayoutRequest {
                amount: 5,
                script_pubkey: vec![0x51]
            }
        );
    }
}

#[cfg(test)]
mod once_per_transfer_tests {
    use super::*;
    use sb_core::address::Network;
    use sb_core::event::EventKind;
    use sb_core::keys::Seed;
    use sb_primitives::Fr;

    fn wallet_with_note(height: u32, txid: &str, h_body: &str, value: u64) -> Wallet {
        let mut w = Wallet::from_seed(Seed([7u8; 32]), Network::Signet, "test");
        w.notes.push(NoteRecord {
            value,
            d: "00".repeat(11),
            rseed: "00".repeat(32),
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
        let memo = build_payout_memo(4000, &script);
        let tx_a = [1u8; 32];
        let h_body = "aa".repeat(32);
        let mut w = wallet_with_note(100, &txid_hex(&tx_a), &h_body, 5000);
        let ev_a = event(100, tx_a, memo.clone());
        // the carrier is at the tip: not k_min = 1 deep
        assert!(
            w.pending_payouts(std::slice::from_ref(&ev_a), 100, 1)
                .is_empty()
        );
        let pending = w.pending_payouts(std::slice::from_ref(&ev_a), 101, 1);
        assert_eq!(pending.len(), 1);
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
        let mut w = wallet_with_note(100, &txid_hex(&tx_c), &"cc".repeat(32), 5000);
        let big = event(100, tx_c, build_payout_memo(9000, &script));
        let refused = w.refused_payouts(std::slice::from_ref(&big));
        assert_eq!(refused.len(), 1);
        let r = refused[0].clone();
        w.record_payout(&r.note, &r.request, None);
        assert!(w.refused_payouts(&[big]).is_empty());
    }
}
