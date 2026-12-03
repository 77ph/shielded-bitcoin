//! The operator's release path (`docs/BOUNDARY.md`, "Redeem"): a burn
//! names, under its proof, the value that leaves the pool and the script
//! that receives it; the operator pays every settled burn once, from the
//! vault. The paper family's `sb-wallet/src/payout.rs`, over `Fp`.
//!
//! What binds the request to the proof is the envelope itself: `v_burn` is
//! a public input of the transfer circuit and the release script is under
//! `h_body`, so neither can be rewritten in transit — a relayer that
//! changed either would publish an envelope whose proof no longer verifies.
//! Replay refuses a burn of nothing, so every accepted burn is a request to
//! pay.

use std::collections::HashSet;

use sba_core::event::{AcceptedEvent, EventKind, txid_hex};
use sba_primitives::encoding::fp_to_bytes;

use crate::wallet::{PayoutRecord, Wallet, hex_fp};

/// A settled burn the operator still has to pay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPayout {
    /// The burn's carrier.
    pub txid: String,
    /// The burn's `h_body`, hex: what names it however its carrier is
    /// re-published after a reorganisation.
    pub h_body: String,
    pub height: u32,
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
}

/// A payout signed from the vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidPayout {
    pub txid: String,
    /// What left the vault: the amount and the fee.
    pub outflow: u64,
    /// The signed transaction, for re-broadcast until it confirms.
    pub tx_hex: String,
}

impl Wallet {
    /// Has this burn been paid, or recorded as refused? By the carrier's
    /// txid and by the burn's `h_body`: the same envelope re-published under
    /// another carrier after a reorganisation is the same request, paid
    /// once.
    fn paid(&self, txid: &str, h_body: &str) -> bool {
        self.payouts
            .iter()
            .any(|p| p.txid == txid || p.h_body.as_deref() == Some(h_body))
    }

    /// The accepted burns not paid yet and settled: at least `k_min` blocks
    /// below `tip` (a carrier a reorganisation could still replace is not
    /// paid yet), and not among `released` — the burns the chain already
    /// shows a release for (`ReplayState::vault`, by the bytes of `h_body`), whatever this file says.
    /// Only a full replay's events carry the release script.
    pub fn pending_payouts(
        &self,
        events: &[AcceptedEvent],
        released: &HashSet<[u8; 32]>,
        tip: u32,
        k_min: u32,
    ) -> Vec<PendingPayout> {
        let mut out = Vec::new();
        for e in events {
            if e.kind != EventKind::Burn
                || e.v_pub == 0
                || released.contains(&fp_to_bytes(&e.h_body))
            {
                continue;
            }
            let Some(script) = &e.burn_script else {
                continue;
            };
            if e.height.saturating_add(k_min) > tip {
                continue;
            }
            let txid = txid_hex(&e.txid);
            let h_body = hex_fp(&e.h_body);
            if self.paid(&txid, &h_body) {
                continue;
            }
            out.push(PendingPayout {
                txid,
                h_body,
                height: e.height,
                amount: e.v_pub,
                script_pubkey: script.clone(),
            });
        }
        out
    }

    /// Remember a payout so it is never made twice: under the carrier's
    /// txid and under the burn's `h_body`; `None` records a refusal.
    pub fn record_payout(&mut self, p: &PendingPayout, paid: Option<PaidPayout>) {
        self.payouts.push(PayoutRecord {
            txid: p.txid.clone(),
            h_body: Some(p.h_body.clone()),
            amount: p.amount,
            script_hex: hex::encode(&p.script_pubkey),
            paid_txid: paid.as_ref().map(|q| q.txid.clone()),
            outflow: paid.as_ref().map(|q| q.outflow),
            tx_hex: paid.map(|q| q.tx_hex),
        });
    }

    /// The payouts signed and not among `confirmed` (the vault spends the
    /// chain shows, `VaultLedger::confirmed_spends`, txids as displayed): to
    /// re-broadcast, and to reserve against the vault meanwhile.
    pub fn unconfirmed_payouts(&self, confirmed: &HashSet<String>) -> Vec<&PayoutRecord> {
        self.payouts
            .iter()
            .filter(|p| {
                p.paid_txid
                    .as_deref()
                    .is_some_and(|t| !confirmed.contains(t))
            })
            .collect()
    }

    /// What this wallet has taken from the vault that the chain does not
    /// show yet: subtracted from the vault's value before any payout is
    /// signed, so that two payouts cannot pass the backing rule against the
    /// same coins.
    pub fn in_flight(&self, confirmed: &HashSet<String>) -> u64 {
        self.unconfirmed_payouts(confirmed)
            .iter()
            .map(|p| p.outflow.unwrap_or(p.amount))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sba_core::address::Network;
    use sba_core::envelope::{BurnBody, BurnEnvelope, PROOF_LEN, TransferBody};
    use sba_core::keys::{Seed, WalletKeys};
    use sba_core::note::NoteCiphertext;
    use sba_core::recovery::CT_OUT_LEN;
    use sba_primitives::Fp;

    const SALT: [u8; 32] = [9u8; 32];

    /// An accepted burn of `v_burn` sat to `script`, without a real proof.
    fn burn(height: u32, v_burn: u64, script: &[u8], seed: u8) -> AcceptedEvent {
        let zero = NoteCiphertext {
            c0: Fp::zero(),
            c1: Fp::zero(),
            tag: Fp::zero(),
        };
        let (_, addr) = WalletKeys::from_seed(&Seed([1u8; 32])).ivk.find_address(0);
        let body = BurnBody {
            base: TransferBody {
                h_anchor: 1,
                nullifiers: [Fp::from(seed as u64 * 2 + 1), Fp::from(seed as u64 * 2 + 2)],
                pk_eph: [addr.pk_d; 2],
                ct_note: [zero; 2],
                ct_out: [0u8; CT_OUT_LEN],
            },
            v_burn,
            script_pubkey: script.to_vec(),
        };
        let h_body = body.h_body(&SALT);
        let env = BurnEnvelope {
            body,
            proof: vec![0u8; PROOF_LEN],
        };
        let mut txid = [0u8; 32];
        txid[0] = seed;
        AcceptedEvent::from_burn(height, 0, txid, &env, h_body, 0, vec![Fp::zero(); 2])
    }

    /// An accepted transfer: no request, whatever it pays and carries.
    fn transfer(height: u32, seed: u8) -> AcceptedEvent {
        let mut e = burn(height, 1, &[0x51], seed);
        e.kind = EventKind::Transfer;
        e.v_pub = 0;
        e.burn_script = None;
        e.memo = Some(b"sbx".to_vec());
        e
    }

    #[test]
    fn payouts_wait_for_k_min_and_are_paid_once_per_burn() {
        let script = [vec![0x00, 0x14], vec![0x11u8; 20]].concat();
        let mut w = Wallet::from_seed(Seed([7u8; 32]), Network::Signet, "test");
        let none = HashSet::new();
        let events = [
            burn(100, 4000, &script, 1),
            transfer(101, 2),
            burn(102, 7, &[0x51], 3),
        ];
        // the carrier at the tip is not k_min = 1 deep
        assert!(w.pending_payouts(&events[..1], &none, 100, 1).is_empty());
        assert_eq!(w.pending_payouts(&events[..1], &none, 101, 1).len(), 1);
        assert!(w.pending_payouts(&events, &none, 105, 6).is_empty());
        assert_eq!(w.pending_payouts(&events, &none, 106, 6).len(), 1);
        assert_eq!(w.pending_payouts(&events, &none, 108, 6).len(), 2);
        let pending = w.pending_payouts(&events, &none, 1_000, 1);
        assert_eq!(pending.len(), 2, "the transfer is not a request");
        assert_eq!(
            (pending[0].amount, pending[0].script_pubkey.as_slice()),
            (4000, &script[..])
        );
        assert_eq!(pending[0].txid, txid_hex(&events[0].txid));
        // a burn the chain shows released is not pending whatever this file says
        let released: HashSet<[u8; 32]> = [fp_to_bytes(&events[0].h_body)].into_iter().collect();
        assert_eq!(w.pending_payouts(&events, &released, 1_000, 1).len(), 1);
        // paid: recorded under the txid and the burn, with what left the
        // vault; in flight until the chain shows the spend
        let paid = PaidPayout {
            txid: hex::encode([0xcc; 32]),
            outflow: 4150,
            tx_hex: "00".into(),
        };
        w.record_payout(&pending[0], Some(paid));
        assert_eq!(w.pending_payouts(&events, &none, 1_000, 1).len(), 1);
        assert_eq!(
            w.payouts[0].h_body.as_deref(),
            Some(pending[0].h_body.as_str())
        );
        assert_eq!(
            (w.payouts[0].amount, w.payouts[0].outflow),
            (4000, Some(4150))
        );
        let no_spends: HashSet<String> = HashSet::new();
        assert_eq!(w.in_flight(&no_spends), 4150);
        assert_eq!(w.unconfirmed_payouts(&no_spends).len(), 1);
        let confirmed: HashSet<String> = [hex::encode([0xcc; 32])].into_iter().collect();
        assert_eq!(w.in_flight(&confirmed), 0);
        assert!(w.unconfirmed_payouts(&confirmed).is_empty());
        // the same envelope re-published under another carrier after a
        // reorganisation deeper than k_min: the same burn, paid once
        let mut moved = events[0].clone();
        moved.txid = [0xaa; 32];
        moved.height = 103;
        assert!(
            w.pending_payouts(std::slice::from_ref(&moved), &none, 1_000, 1)
                .is_empty()
        );
        // a record from before the h_body field names the carrier only
        w.payouts[0].h_body = None;
        assert_eq!(w.pending_payouts(&[moved], &none, 1_000, 1).len(), 1);
        // a refused payout (below dust, say) is recorded once too, and is
        // not in flight
        w.record_payout(&pending[1], None);
        assert!(w.pending_payouts(&events[2..], &none, 1_000, 1).is_empty());
        assert_eq!(w.in_flight(&confirmed), 0);
        // an event without the script (a client that did not open the body)
        let mut light = burn(100, 5, &[0x51], 4);
        light.burn_script = None;
        assert!(w.pending_payouts(&[light], &none, 1_000, 1).is_empty());
    }
}
