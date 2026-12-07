//! The deployment vault as replay sees it (`docs/BOUNDARY.md`, "Supply"):
//! every output on the vault script and every spend of one, read from the
//! full blocks beside the carriers. The backing rule — the vault's unspent
//! value `U` against the pool's `S = minted − burned` — is then a fact of
//! the replayed chain, not of the operator's ledger: a payout that would
//! leave `U` below `S` is refused by the operator's own `sb payouts`, and a
//! wallet refuses to mint into a vault that does not back the pool.
//!
//! A spend of vault outputs is a **release** of the accepted burns whose
//! `(script, v_burn)` its outputs pay exactly; change back to the vault
//! script is neither a release nor a loss; anything else leaving is
//! **unaccounted** — a breach that halts minting and payouts (`sb status`
//! lists it) until the deployment's owner has looked at it. The paper
//! family's `sb-indexer/src/vault.rs`, over `Fp`.

use std::collections::HashSet;

use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, ScriptBuf, Transaction};
use serde::{Deserialize, Serialize};

use sba_core::event::{AcceptedEvent, EventKind, txid_hex};
use sba_primitives::Fp;
use sba_primitives::encoding::fp_to_bytes;

use crate::hexbytes;

/// Blocks after which an accepted burn without a release on the chain is
/// overdue (`sb status`): a day of blocks.
pub const PAYOUT_WITHIN: u32 = 144;

/// An output on the vault script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultOutput {
    pub height: u32,
    #[serde(with = "hexbytes")]
    pub txid: [u8; 32],
    pub vout: u32,
    pub value: u64,
    /// The height of the transaction that spent it, once one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spent_at: Option<u32>,
}

/// A burn an output of a vault spend paid exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    #[serde(with = "hexbytes::fp")]
    pub h_body: Fp,
    pub amount: u64,
}

/// A transaction that spent vault outputs, classified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSpend {
    pub height: u32,
    #[serde(with = "hexbytes")]
    pub txid: [u8; 32],
    /// Vault value the transaction consumed.
    pub taken: u64,
    /// Returned to the vault script by the same transaction.
    pub returned: u64,
    /// The accepted burns it released: each by an output paying the burn's
    /// script exactly the burn's value, each burn at most once.
    pub released: Vec<Release>,
    /// Value to scripts no pending burn called for: a breach when non-zero.
    pub unaccounted: u64,
}

impl VaultSpend {
    pub fn is_breach(&self) -> bool {
        self.unaccounted > 0
    }

    pub fn released_total(&self) -> u64 {
        self.released.iter().map(|r| r.amount).sum()
    }

    /// What the miner took: the rest of what left the vault.
    pub fn fee(&self) -> u64 {
        self.taken
            .saturating_sub(self.returned)
            .saturating_sub(self.released_total())
            .saturating_sub(self.unaccounted)
    }
}

/// An accepted burn the chain shows no release for: what the operator owes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBurn {
    pub height: u32,
    pub h_body: Fp,
    pub script: Vec<u8>,
    pub amount: u64,
}

/// The vault's history under a deployment, rolled back by height with the
/// blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultLedger {
    #[serde(default)]
    pub outputs: Vec<VaultOutput>,
    #[serde(default)]
    pub spends: Vec<VaultSpend>,
    /// Set once a block was replayed without its full transactions (a light
    /// source hands over the carriers alone): the ledger misses the spends
    /// from then on and backs nothing. Sticky, as the gap is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

impl VaultLedger {
    pub fn is_empty(&self) -> bool {
        self.outputs.is_empty() && self.spends.is_empty() && !self.partial
    }

    /// `U`: the value the vault holds.
    pub fn unspent(&self) -> u64 {
        self.outputs
            .iter()
            .filter(|o| o.spent_at.is_none())
            .map(|o| o.value)
            .sum()
    }

    pub fn unspent_count(&self) -> usize {
        self.outputs.iter().filter(|o| o.spent_at.is_none()).count()
    }

    /// The burns the chain shows a release for, by the canonical bytes of
    /// `h_body` (`Fp` has no `Hash`).
    pub fn released(&self) -> HashSet<[u8; 32]> {
        self.spends
            .iter()
            .flat_map(|s| s.released.iter().map(|r| fp_to_bytes(&r.h_body)))
            .collect()
    }

    pub fn is_released(&self, h_body: &Fp) -> bool {
        self.spends
            .iter()
            .any(|s| s.released.iter().any(|r| r.h_body == *h_body))
    }

    pub fn breaches(&self) -> impl Iterator<Item = &VaultSpend> {
        self.spends.iter().filter(|s| s.is_breach())
    }

    /// The txids of the vault spends the chain confirmed: what a signed
    /// payout is checked against before it counts as in flight.
    pub fn confirmed_spends(&self) -> HashSet<String> {
        self.spends.iter().map(|s| txid_hex(&s.txid)).collect()
    }

    /// Is `op` an unspent output of the ledger? A coin on the vault script
    /// that is not — one paid before the activation height, or in a block
    /// not replayed yet — is outside `U`, and a payment from it would not
    /// show here as a spend.
    pub fn holds(&self, op: &OutPoint) -> bool {
        self.unspent_index(op).is_some()
    }

    fn unspent_index(&self, op: &OutPoint) -> Option<usize> {
        let txid = op.txid.to_byte_array();
        self.outputs
            .iter()
            .position(|o| o.spent_at.is_none() && o.txid == txid && o.vout == op.vout)
    }

    /// Does `tx` spend a vault output, does it pay the vault script?
    pub fn touches(&self, tx: &Transaction, vault: &ScriptBuf) -> (bool, bool) {
        let spends = tx
            .input
            .iter()
            .any(|i| self.unspent_index(&i.previous_output).is_some());
        let pays = tx.output.iter().any(|o| o.script_pubkey == *vault);
        (spends, pays)
    }

    /// Record one transaction of block `height`. `pending` is what the
    /// operator owes before it, in acceptance order (unused unless the
    /// transaction spends the vault): each output paying a pending burn's
    /// script exactly its value releases that burn, once.
    pub fn scan_tx(
        &mut self,
        height: u32,
        tx: &Transaction,
        vault: &ScriptBuf,
        mut pending: Vec<PendingBurn>,
    ) {
        let (spends, pays) = self.touches(tx, vault);
        if !spends && !pays {
            return;
        }
        let txid = tx.compute_txid().to_byte_array();
        let mut taken = 0u64;
        if spends {
            for i in &tx.input {
                if let Some(k) = self.unspent_index(&i.previous_output) {
                    self.outputs[k].spent_at = Some(height);
                    taken = taken.saturating_add(self.outputs[k].value);
                }
            }
        }
        let mut returned = 0u64;
        let mut released = Vec::new();
        let mut unaccounted = 0u64;
        for (vout, o) in tx.output.iter().enumerate() {
            let value = o.value.to_sat();
            if o.script_pubkey == *vault {
                self.outputs.push(VaultOutput {
                    height,
                    txid,
                    vout: vout as u32,
                    value,
                    spent_at: None,
                });
                if spends {
                    returned = returned.saturating_add(value);
                }
                continue;
            }
            if !spends {
                continue;
            }
            match pending
                .iter()
                .position(|b| b.script == o.script_pubkey.as_bytes() && b.amount == value)
            {
                Some(k) => {
                    let b = pending.remove(k);
                    released.push(Release {
                        h_body: b.h_body,
                        amount: b.amount,
                    });
                }
                None => unaccounted = unaccounted.saturating_add(value),
            }
        }
        if spends {
            self.spends.push(VaultSpend {
                height,
                txid,
                taken,
                returned,
                released,
                unaccounted,
            });
        }
    }

    /// Undo every block above `height`.
    pub fn rollback_to(&mut self, height: u32) {
        self.outputs.retain(|o| o.height <= height);
        for o in &mut self.outputs {
            if o.spent_at.is_some_and(|h| h > height) {
                o.spent_at = None;
            }
        }
        self.spends.retain(|s| s.height <= height);
    }
}

/// The accepted burns without a release, in acceptance order. Only a full
/// replay's events carry the script (a proof client's do not), and those
/// are the events the operator pays from.
pub fn pending_burns(events: &[AcceptedEvent], ledger: &VaultLedger) -> Vec<PendingBurn> {
    let released = ledger.released();
    events
        .iter()
        .filter(|e| {
            e.kind == EventKind::Burn && e.v_pub != 0 && !released.contains(&fp_to_bytes(&e.h_body))
        })
        .filter_map(|e| {
            e.burn_script.as_ref().map(|script| PendingBurn {
                height: e.height,
                h_body: e.h_body,
                script: script.clone(),
                amount: e.v_pub,
            })
        })
        .collect()
}

/// The backing rule at a height: the vault against the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backing {
    /// `U`: the vault's unspent value.
    pub vault: u64,
    /// `S`: `minted − burned`, what the pool's notes sum to.
    pub supply: u64,
    /// Vault spends that paid what no burn called for.
    pub breaches: usize,
    /// Accepted burns without a release after [`PAYOUT_WITHIN`] blocks.
    pub overdue: usize,
    /// The ledger was built from partial blocks and knows no spends.
    pub partial: bool,
}

impl Backing {
    /// `U ≥ S`, known from full blocks.
    pub fn backed(&self) -> bool {
        !self.partial && self.vault >= self.supply
    }

    /// Why no value may enter or leave the pool now; `None` when it may.
    pub fn halt(&self) -> Option<String> {
        if self.partial {
            return Some(
                "the vault ledger is partial (this state was replayed from a light source, which hands over the carriers alone); a full replay is needed to check the backing"
                    .into(),
            );
        }
        if self.breaches > 0 {
            return Some(format!(
                "{} vault spend(s) paid what no burn called for (`sb status` lists them); frozen until the deployment's owner has looked at them",
                self.breaches
            ));
        }
        if !self.backed() {
            return Some(format!(
                "the vault holds {} sat against a pool of {} sat",
                self.vault, self.supply
            ));
        }
        None
    }

    /// May `outflow` leave the vault with `in_flight` already signed and
    /// unconfirmed? `U − in_flight − outflow ≥ S`, with nothing halting.
    pub fn covers(&self, outflow: u64, in_flight: u64) -> bool {
        self.halt().is_none()
            && self.vault.saturating_sub(in_flight) >= self.supply.saturating_add(outflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness};

    fn vault() -> ScriptBuf {
        ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0xaa; 20]].concat())
    }

    fn pay(outputs: Vec<(ScriptBuf, u64)>, inputs: Vec<(Txid, u32)>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|(txid, vout)| TxIn {
                    previous_output: OutPoint::new(txid, vout),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs
                .into_iter()
                .map(|(s, v)| TxOut {
                    value: Amount::from_sat(v),
                    script_pubkey: s,
                })
                .collect(),
        }
    }

    fn burn(h_body: u64, script: &ScriptBuf, amount: u64) -> PendingBurn {
        PendingBurn {
            height: 1,
            h_body: Fp::from(h_body),
            script: script.to_bytes(),
            amount,
        }
    }

    #[test]
    fn releases_are_exact_change_is_not_one_and_the_rest_is_a_breach() {
        let v = vault();
        let dest = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0xbb; 20]].concat());
        let other = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0xcc; 20]].concat());
        let mut l = VaultLedger::default();
        // two fundings, one of them in a transaction that also has an
        // unrelated output
        let f1 = pay(vec![(v.clone(), 10_000)], vec![(Txid::all_zeros(), 0)]);
        let f2 = pay(
            vec![(other.clone(), 5), (v.clone(), 3_000)],
            vec![(Txid::all_zeros(), 1)],
        );
        l.scan_tx(1, &f1, &v, vec![]);
        l.scan_tx(1, &f2, &v, vec![]);
        assert_eq!(
            (l.unspent(), l.unspent_count(), l.spends.len()),
            (13_000, 2, 0)
        );
        // a release of two burns to the same script and value, change to the
        // vault, a 100-sat fee; a third burn of the same shape stays pending
        let pending = vec![
            burn(1, &dest, 700),
            burn(2, &dest, 700),
            burn(3, &dest, 700),
        ];
        let r = pay(
            vec![(dest.clone(), 700), (dest.clone(), 700), (v.clone(), 8_500)],
            vec![(f1.compute_txid(), 0)],
        );
        l.scan_tx(2, &r, &v, pending.clone());
        let s = l.spends.last().unwrap();
        assert_eq!(
            (s.taken, s.returned, s.unaccounted, s.fee()),
            (10_000, 8_500, 0, 100)
        );
        assert_eq!(
            s.released.iter().map(|r| r.h_body).collect::<Vec<_>>(),
            vec![Fp::from(1u64), Fp::from(2u64)]
        );
        assert!(!s.is_breach());
        assert_eq!(l.unspent(), 3_000 + 8_500);
        assert!(l.is_released(&Fp::from(2u64)) && !l.is_released(&Fp::from(3u64)));
        // an underpayment, a payment to another script and a second payment
        // of a released burn are all unaccounted; nothing is released
        let pending = vec![burn(3, &dest, 700)];
        let b = pay(
            vec![
                (dest.clone(), 699),
                (other.clone(), 1),
                (dest.clone(), 700),
                (v.clone(), 1_000),
            ],
            vec![(f2.compute_txid(), 1), (r.compute_txid(), 2)],
        );
        l.scan_tx(3, &b, &v, pending);
        let s = l.spends.last().unwrap();
        assert_eq!((s.taken, s.returned, s.unaccounted), (11_500, 1_000, 700));
        assert_eq!(
            s.released,
            vec![Release {
                h_body: Fp::from(3u64),
                amount: 700
            }]
        );
        assert!(s.is_breach());
        assert_eq!(l.breaches().count(), 1);
        assert_eq!(l.unspent(), 1_000);
        // a rollback of the breach restores the outputs it spent
        let before = {
            let mut c = l.clone();
            c.rollback_to(2);
            c
        };
        assert_eq!(before.unspent(), 11_500);
        assert_eq!(before.breaches().count(), 0);
        assert!(before.is_released(&Fp::from(1u64)) && !before.is_released(&Fp::from(3u64)));
        let mut c = l.clone();
        c.rollback_to(0);
        assert_eq!(c, VaultLedger::default());
        // the rule
        let backing = Backing {
            vault: 1_000,
            supply: 900,
            breaches: 0,
            overdue: 0,
            partial: false,
        };
        assert!(backing.backed() && backing.halt().is_none());
        assert!(backing.covers(100, 0) && !backing.covers(101, 0) && !backing.covers(100, 1));
        let short = Backing {
            supply: 1_001,
            ..backing
        };
        assert!(!short.backed() && short.halt().is_some() && !short.covers(0, 0));
        let breached = Backing {
            breaches: 1,
            ..backing
        };
        assert!(breached.backed() && breached.halt().is_some() && !breached.covers(0, 0));
        let partial = Backing {
            partial: true,
            ..backing
        };
        assert!(!partial.backed() && !partial.covers(0, 0));
        // the file keeps it
        let json = serde_json::to_string(&l).unwrap();
        assert_eq!(serde_json::from_str::<VaultLedger>(&json).unwrap(), l);
    }
}
