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
//! lists it) until the deployment's owner has looked at it.
//!
//! The vault is a **chain of scripts**, not one script: the profile names
//! the first, and a spend of vault coins that carries one mark output
//! (`OP_RETURN` with [`SUCCESSION_TAG`] and a script) and pays exactly one
//! output to that script adds the script to the chain, as its current
//! member. Every script of the chain funds the vault and is spent from it;
//! change to any of them is change; a mint pays any of them. This is how a
//! key hands the vault on through its change (`docs/POST-QUANTUM.md`
//! §5.1h, §5.1k): a signature scheme with a bounded number of signatures
//! per key needs the next key's script in the chain before the current one
//! runs out, signed by the key it replaces.

use std::collections::HashSet;

use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Script, ScriptBuf, Transaction};
use serde::{Deserialize, Serialize};

use sb_core::event::{AcceptedEvent, EventKind, txid_hex};
use sb_primitives::Fr;

use crate::hexbytes;

/// Blocks after which an accepted burn without a release on the chain is
/// overdue (`sb status`): a day of blocks.
pub const PAYOUT_WITHIN: u32 = 144;

/// The tag of the output that names a vault spend's successor script:
/// `OP_RETURN <tag || scriptPubKey>`.
pub const SUCCESSION_TAG: &[u8] = b"sb/vault/next";

/// The mark output's script for a succession to `next`.
pub fn succession_mark(next: &Script) -> ScriptBuf {
    let data = [SUCCESSION_TAG, next.as_bytes()].concat();
    bitcoin::script::Builder::new()
        .push_opcode(bitcoin::opcodes::all::OP_RETURN)
        .push_slice(bitcoin::script::PushBytesBuf::try_from(data).expect("a script fits a push"))
        .into_script()
}

/// The script a mark output names, if `spk` is one: `OP_RETURN` and one
/// push of the tag followed by a non-empty script, nothing else.
pub fn succession_named(spk: &Script) -> Option<ScriptBuf> {
    use bitcoin::script::Instruction;
    let mut it = spk.instructions();
    match it.next() {
        Some(Ok(Instruction::Op(bitcoin::opcodes::all::OP_RETURN))) => {}
        _ => return None,
    }
    let data = match it.next() {
        Some(Ok(Instruction::PushBytes(b))) => b.as_bytes(),
        _ => return None,
    };
    if it.next().is_some() {
        return None;
    }
    let rest = data.strip_prefix(SUCCESSION_TAG)?;
    if rest.is_empty() {
        return None;
    }
    Some(ScriptBuf::from_bytes(rest.to_vec()))
}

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
    /// The script of the chain it is on; empty in a ledger from before the
    /// field (then no leaf use is counted for it either).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "hexbytes::bytes"
    )]
    pub script: Vec<u8>,
}

/// One stateful SHRINCS signature a vault spend showed: the input's script
/// and the depth of the leaf it used (`sb_shrincs::leaf_depth`). What a
/// restored signer counts to bound its counter from below
/// (`docs/POST-QUANTUM.md` §5.1k, phase B).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafUse {
    #[serde(with = "hexbytes::bytes")]
    pub script: Vec<u8>,
    pub depth: u8,
    /// The counter the signature's leaf index names
    /// (`sb_shrincs::counter_of_signature`): exact where the depth alone
    /// would leave the last two leaves undecided. Absent in a ledger from
    /// before the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<u64>,
}

/// A burn an output of a vault spend paid exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    #[serde(with = "hexbytes::fr")]
    pub h_body: Fr,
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
    /// The script this spend added to the vault's chain, when it carried a
    /// succession mark and paid that script.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hexbytes::opt_bytes"
    )]
    pub next_script: Option<Vec<u8>>,
    /// The stateful SHRINCS signatures among its inputs, for a vault under
    /// the drafted rules; empty for today's vault.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaf_uses: Vec<LeafUse>,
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
    pub h_body: Fr,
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

    /// The burns the chain shows a release for.
    pub fn released(&self) -> HashSet<Fr> {
        self.spends
            .iter()
            .flat_map(|s| s.released.iter().map(|r| r.h_body))
            .collect()
    }

    pub fn is_released(&self, h_body: &Fr) -> bool {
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

    /// The vault's unspent outputs on `script`, as the replayed blocks
    /// show them: what a signer with one-time leaves asks the node about
    /// before it signs (`docs/POST-QUANTUM.md` §5.1k).
    pub fn unspent_of(&self, script: &Script) -> Vec<OutPoint> {
        self.outputs
            .iter()
            .filter(|o| o.spent_at.is_none() && o.script.as_slice() == script.as_bytes())
            .map(|o| OutPoint {
                txid: bitcoin::Txid::from_byte_array(o.txid),
                vout: o.vout,
            })
            .collect()
    }

    /// How many stateful SHRINCS signatures the chain shows under `script`
    /// (a vault under the drafted rules): a lower bound on the counter of
    /// the key behind it, which a signer that has lost its state reads
    /// before deciding to recover (`docs/POST-QUANTUM.md` §5.1k, phase B).
    /// A light replay (`partial`) misses spends and so undercounts; the
    /// bound stays a bound.
    pub fn stateful_uses(&self, script: &Script) -> u64 {
        self.leaf_uses_of(script).count() as u64
    }

    fn leaf_uses_of<'a>(&'a self, script: &'a Script) -> impl Iterator<Item = &'a LeafUse> + 'a {
        self.spends
            .iter()
            .flat_map(|s| s.leaf_uses.iter())
            .filter(move |u| u.script.as_slice() == script.as_bytes())
    }

    /// The least counter a wallet may sign with next under `script`, from
    /// the chain alone: one past the highest counter any stateful
    /// signature there used (read off the signature's leaf index; for a
    /// use recorded before that was read, the higher of the two counters
    /// its depth can mean), and at least the number of such signatures. A
    /// wallet whose counter is below this has a history the chain
    /// contradicts — a restored copy — and must not sign statefully under
    /// the key again.
    pub fn stateful_bound(&self, script: &Script, structure: sb_shrincs::Structure) -> u64 {
        let by_leaf = self
            .leaf_uses_of(script)
            .filter_map(|u| match u.counter {
                Some(c) => Some(c + 1),
                None => sb_shrincs::counters_of_depth(structure, u.depth).map(|(_, hi)| hi + 1),
            })
            .max()
            .unwrap_or(0);
        by_leaf.max(self.stateful_uses(script))
    }

    fn unspent_index(&self, op: &OutPoint) -> Option<usize> {
        let txid = op.txid.to_byte_array();
        self.outputs
            .iter()
            .position(|o| o.spent_at.is_none() && o.txid == txid && o.vout == op.vout)
    }

    /// The vault's chain of scripts: `first` (the profile's) and every
    /// successor the spends added, in order; the last is the current one.
    pub fn chain(&self, first: &ScriptBuf) -> Vec<ScriptBuf> {
        let mut chain = vec![first.clone()];
        chain.extend(
            self.spends
                .iter()
                .filter_map(|s| s.next_script.as_ref())
                .map(|b| ScriptBuf::from_bytes(b.clone())),
        );
        chain
    }

    /// The script a deposit is told to pay: the chain's last.
    pub fn current(&self, first: &ScriptBuf) -> ScriptBuf {
        self.chain(first).pop().expect("the chain has its first")
    }

    /// Is `spk` a script of the vault's chain?
    pub fn in_chain(&self, first: &ScriptBuf, spk: &Script) -> bool {
        self.chain(first).iter().any(|s| s.as_script() == spk)
    }

    /// Does `tx` spend a vault output, does it pay a script of the chain?
    pub fn touches(&self, tx: &Transaction, first: &ScriptBuf) -> (bool, bool) {
        let spends = tx
            .input
            .iter()
            .any(|i| self.unspent_index(&i.previous_output).is_some());
        let chain = self.chain(first);
        let pays = tx.output.iter().any(|o| chain.contains(&o.script_pubkey));
        (spends, pays)
    }

    /// The successor a vault spend names: exactly one mark output, naming a
    /// script not in the chain, and exactly one output paying it. Anything
    /// else (two marks, a mark alone, a mark for a known script) names none,
    /// and the outputs classify as they would without the mark.
    fn successor(tx: &Transaction, chain: &[ScriptBuf]) -> Option<ScriptBuf> {
        let mut marks = tx
            .output
            .iter()
            .filter_map(|o| succession_named(&o.script_pubkey));
        let next = marks.next()?;
        if marks.next().is_some() || chain.contains(&next) {
            return None;
        }
        let paying = tx.output.iter().filter(|o| o.script_pubkey == next).count();
        (paying == 1).then_some(next)
    }

    /// Record one transaction of block `height`. `pending` is what the
    /// operator owes before it, in acceptance order (unused unless the
    /// transaction spends the vault): each output paying a pending burn's
    /// script exactly its value releases that burn, once. A succession
    /// mark is read.
    pub fn scan_tx(
        &mut self,
        height: u32,
        tx: &Transaction,
        first: &ScriptBuf,
        pending: Vec<PendingBurn>,
    ) {
        self.scan_tx_in(height, tx, first, pending, true)
    }

    /// [`scan_tx`](Self::scan_tx) with the succession mark read only when
    /// `succession` is set: replay clears it for a carrier transaction, so
    /// that a light replay, which is served the successions beside the
    /// carriers and cannot tell a carrier's mark from a stranger's, reads
    /// the same chain as a full one.
    pub fn scan_tx_in(
        &mut self,
        height: u32,
        tx: &Transaction,
        first: &ScriptBuf,
        mut pending: Vec<PendingBurn>,
        succession: bool,
    ) {
        let (spends, pays) = self.touches(tx, first);
        if !spends && !pays {
            return;
        }
        let mut chain = self.chain(first);
        // a succession is signed by the vault's own key: only a spend names one
        let next = if spends && succession {
            Self::successor(tx, &chain)
        } else {
            None
        };
        if let Some(n) = &next {
            chain.push(n.clone());
        }
        let txid = tx.compute_txid().to_byte_array();
        let mut taken = 0u64;
        let mut leaf_uses = Vec::new();
        if spends {
            for i in &tx.input {
                if let Some(k) = self.unspent_index(&i.previous_output) {
                    self.outputs[k].spent_at = Some(height);
                    taken = taken.saturating_add(self.outputs[k].value);
                    // a vault under the drafted rules: the leaf each
                    // stateful signature used, for the signer's counter
                    // bound. The spent output is the key's (a P2MR of
                    // its leaf), so the signature is the witness's first
                    // item whatever follows it (the leaf, the control
                    // block, an annex): a spend behind an annex counts
                    let script = &self.outputs[k].script;
                    if sb_shrincs::script::p2mr_root(Script::from_bytes(script)).is_some()
                        && let Some(sig) = i.witness.nth(0).map(|s| s.to_vec())
                        && let Some(depth) = sb_shrincs::leaf_depth(&sig)
                    {
                        leaf_uses.push(LeafUse {
                            script: script.clone(),
                            depth,
                            counter: sb_shrincs::counter_of_signature(
                                sb_shrincs::Structure::vault(),
                                &sig,
                            ),
                        });
                    }
                }
            }
        }
        let mut returned = 0u64;
        let mut released = Vec::new();
        let mut unaccounted = 0u64;
        for (vout, o) in tx.output.iter().enumerate() {
            let value = o.value.to_sat();
            if chain.contains(&o.script_pubkey) {
                self.outputs.push(VaultOutput {
                    height,
                    txid,
                    vout: vout as u32,
                    value,
                    spent_at: None,
                    script: o.script_pubkey.to_bytes(),
                });
                if spends {
                    returned = returned.saturating_add(value);
                }
                continue;
            }
            if !spends {
                continue;
            }
            // the mark of this spend's own succession carries no value
            if next.is_some() && value == 0 && succession_named(&o.script_pubkey).is_some() {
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
                next_script: next.map(|n| n.to_bytes()),
                leaf_uses,
            });
        }
    }

    /// A light replay's record of a succession the indexer served beside
    /// the carriers: the chain grows by the script the mark names, with
    /// nothing else known of the spend (the ledger is partial and backs
    /// nothing). A transaction without a well-formed mark records nothing.
    pub fn note_succession(&mut self, height: u32, tx: &Transaction, first: &ScriptBuf) {
        let chain = self.chain(first);
        let Some(next) = Self::successor(tx, &chain) else {
            return;
        };
        self.spends.push(VaultSpend {
            height,
            txid: tx.compute_txid().to_byte_array(),
            taken: 0,
            returned: 0,
            released: Vec::new(),
            unaccounted: 0,
            next_script: Some(next.to_bytes()),
            leaf_uses: Vec::new(),
        });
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
        .filter(|e| e.kind == EventKind::Burn && e.v_pub != 0 && !released.contains(&e.h_body))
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
            h_body: Fr::from(h_body),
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
            vec![Fr::from(1u64), Fr::from(2u64)]
        );
        assert!(!s.is_breach());
        assert_eq!(l.unspent(), 3_000 + 8_500);
        assert!(l.is_released(&Fr::from(2u64)) && !l.is_released(&Fr::from(3u64)));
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
                h_body: Fr::from(3u64),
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
        assert!(before.is_released(&Fr::from(1u64)) && !before.is_released(&Fr::from(3u64)));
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

    #[test]
    fn a_marked_spend_hands_the_vault_on_through_its_change() {
        let v = vault();
        let s2 = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0xdd; 20]].concat());
        let s3 = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0xee; 20]].concat());
        let dest = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0xbb; 20]].concat());
        assert_eq!(succession_named(&succession_mark(&s2)), Some(s2.clone()));
        assert_eq!(succession_named(&v), None);
        let mut l = VaultLedger::default();
        let f1 = pay(vec![(v.clone(), 10_000)], vec![(Txid::all_zeros(), 0)]);
        l.scan_tx(1, &f1, &v, vec![]);
        // a mark in a transaction that spends nothing of the vault names
        // nothing: no vault key signed it
        let stray = pay(
            vec![(succession_mark(&s2), 0), (s2.clone(), 5)],
            vec![(Txid::all_zeros(), 1)],
        );
        l.scan_tx(1, &stray, &v, vec![]);
        assert_eq!((l.chain(&v), l.unspent()), (vec![v.clone()], 10_000));
        // a payout whose change goes to S2 under a mark: a release, the
        // change counted as returned, S2 the current script from here
        let r = pay(
            vec![
                (dest.clone(), 700),
                (succession_mark(&s2), 0),
                (s2.clone(), 9_200),
            ],
            vec![(f1.compute_txid(), 0)],
        );
        l.scan_tx(2, &r, &v, vec![burn(1, &dest, 700)]);
        let s = l.spends.last().unwrap();
        assert_eq!(
            (
                s.taken,
                s.returned,
                s.unaccounted,
                s.fee(),
                s.released.len()
            ),
            (10_000, 9_200, 0, 100, 1)
        );
        assert_eq!(s.next_script.as_deref(), Some(s2.as_bytes()));
        assert_eq!(l.chain(&v), vec![v.clone(), s2.clone()]);
        assert_eq!(l.current(&v), s2);
        assert!(l.in_chain(&v, &s2) && l.in_chain(&v, &v) && !l.in_chain(&v, &s3));
        assert_eq!(l.unspent(), 9_200);
        // a deposit to the retired script still counts
        let late = pay(vec![(v.clone(), 1_000)], vec![(Txid::all_zeros(), 2)]);
        l.scan_tx(3, &late, &v, vec![]);
        assert_eq!((l.unspent(), l.unspent_count()), (10_200, 2));
        // two marks, a mark for a script already in the chain, and a mark
        // whose script no output pays name no successor; the outputs then
        // classify as without the mark (an unknown script is unaccounted)
        let two = pay(
            vec![
                (succession_mark(&s3), 0),
                (succession_mark(&dest), 0),
                (s3.clone(), 100),
                (s2.clone(), 9_000),
            ],
            vec![(r.compute_txid(), 2)],
        );
        let mut c = l.clone();
        c.scan_tx(4, &two, &v, vec![]);
        let s = c.spends.last().unwrap();
        assert_eq!(
            (s.next_script.clone(), s.unaccounted, s.returned),
            (None, 100, 9_000)
        );
        assert!(s.is_breach());
        let known = pay(
            vec![(succession_mark(&v), 0), (v.clone(), 9_100)],
            vec![(r.compute_txid(), 2)],
        );
        let mut c = l.clone();
        c.scan_tx(4, &known, &v, vec![]);
        let s = c.spends.last().unwrap();
        assert_eq!(
            (s.next_script.clone(), s.unaccounted, s.returned),
            (None, 0, 9_100)
        );
        let alone = pay(
            vec![(succession_mark(&s3), 0), (s2.clone(), 9_100)],
            vec![(r.compute_txid(), 2)],
        );
        let mut c = l.clone();
        c.scan_tx(4, &alone, &v, vec![]);
        let s = c.spends.last().unwrap();
        assert_eq!((s.next_script.clone(), s.unaccounted), (None, 0));
        assert_eq!(c.chain(&v).len(), 2);
        // a mark that carries value: the value is unaccounted
        let paid_mark = pay(
            vec![(succession_mark(&s3), 10), (s3.clone(), 9_000)],
            vec![(r.compute_txid(), 2)],
        );
        let mut c = l.clone();
        c.scan_tx(4, &paid_mark, &v, vec![]);
        let s = c.spends.last().unwrap();
        assert_eq!(
            (s.next_script.as_deref(), s.unaccounted, s.returned),
            (Some(s3.as_bytes()), 10, 9_000)
        );
        // a second succession from S2 to S3 with every coin moved, then a
        // rollback below it: S3 leaves the chain with its outputs
        let on = pay(
            vec![(succession_mark(&s3), 0), (s3.clone(), 10_000)],
            vec![(r.compute_txid(), 2), (late.compute_txid(), 0)],
        );
        l.scan_tx(5, &on, &v, vec![]);
        assert_eq!(l.chain(&v), vec![v.clone(), s2.clone(), s3.clone()]);
        assert_eq!((l.unspent(), l.unspent_count()), (10_000, 1));
        l.rollback_to(4);
        assert_eq!(l.chain(&v), vec![v.clone(), s2.clone()]);
        assert_eq!((l.unspent(), l.unspent_count()), (10_200, 2));
        // a light replay follows the chain from the served succession alone,
        // backing nothing; a carrier's mark is not read by either replay
        let mut light = VaultLedger {
            partial: true,
            ..VaultLedger::default()
        };
        light.note_succession(1, &stray, &v);
        light.note_succession(2, &r, &v);
        assert_eq!(light.chain(&v), vec![v.clone(), s2.clone()]);
        assert_eq!((light.unspent(), light.spends.len()), (0, 1));
        let mut c = VaultLedger::default();
        c.scan_tx(1, &f1, &v, vec![]);
        c.scan_tx_in(2, &r, &v, vec![burn(1, &dest, 700)], false);
        assert_eq!(c.chain(&v), vec![v.clone()]);
        assert_eq!(c.spends.last().unwrap().unaccounted, 9_200);
        // the file keeps the chain, and a file from before the chain loads
        let json = serde_json::to_string(&l).unwrap();
        assert_eq!(serde_json::from_str::<VaultLedger>(&json).unwrap(), l);
        let old =
            r#"{"height":2,"txid":"00","taken":1,"returned":0,"released":[],"unaccounted":0}"#
                .replace("\"00\"", &format!("\"{}\"", "00".repeat(32)));
        assert_eq!(
            serde_json::from_str::<VaultSpend>(&old)
                .unwrap()
                .next_script,
            None
        );
    }

    #[test]
    fn a_vault_under_the_drafted_rules_shows_its_leaf_uses() {
        // outputs keep their script; a spend whose witness has the branch's
        // shape records the leaf each stateful signature used, under the
        // script it spent, and the stateless half records nothing
        let key = sb_shrincs::Key::derive(
            &[5u8; 32],
            "sb/v1/vault/shrincs/0",
            sb_shrincs::Structure::vault(),
        )
        .unwrap();
        let v = sb_shrincs::script::single_leaf_output(key.public());
        let leaf = sb_shrincs::script::leaf(key.public());
        let mut l = VaultLedger::default();
        let f = pay(
            vec![
                (v.clone(), 10_000),
                (v.clone(), 20_000),
                (v.clone(), 30_000),
            ],
            vec![(Txid::all_zeros(), 0)],
        );
        l.scan_tx(1, &f, &v, vec![]);
        assert!(l.outputs.iter().all(|o| o.script == v.to_bytes()));
        assert_eq!(l.stateful_uses(&v), 0);
        let f_txid = f.compute_txid();
        let mut spend = pay(
            vec![(v.clone(), 59_000)],
            vec![(f_txid, 0), (f_txid, 1), (f_txid, 2)],
        );
        let control = sb_shrincs::script::control_block(&[]);
        for (i, counter) in [(0usize, Some(0u64)), (1, Some(7)), (2, None)] {
            let sig = match counter {
                Some(c) => key.sign_stateful(b"m", c).unwrap(),
                None => key.sign_stateless(b"m", None).unwrap(),
            };
            spend.input[i].witness = sb_shrincs::script::witness(&[], &sig, &leaf, &control);
        }
        l.scan_tx(2, &spend, &v, vec![]);
        assert_eq!(
            l.spends[0].leaf_uses,
            vec![
                LeafUse {
                    script: v.to_bytes(),
                    depth: 1,
                    counter: Some(0)
                },
                LeafUse {
                    script: v.to_bytes(),
                    depth: 8,
                    counter: Some(7)
                }
            ]
        );
        assert_eq!(l.stateful_uses(&v), 2);
        // the bound is one past the highest counter used (leaf depth 8 is
        // counter 7), not the count of uses: a skipped leaf still counts
        let shape = sb_shrincs::Structure::vault();
        assert_eq!(l.stateful_bound(&v, shape), 8);
        let other = ScriptBuf::from_bytes(vec![0x51]);
        assert_eq!(l.stateful_uses(&other), 0);
        assert_eq!(l.stateful_bound(&other, shape), 0);
        // the deepest leaf is one of two counters: the signature's index
        // tells them apart, so an honest wallet at its last leaf (counter 15
        // after 14's spend) is not refused; a use recorded without the index
        // (a ledger from before the field) falls back to the higher
        let mut spend2 = pay(vec![(v.clone(), 58_000)], vec![(spend.compute_txid(), 0)]);
        spend2.input[0].witness = sb_shrincs::script::witness(
            &[],
            &key.sign_stateful(b"m", 14).unwrap(),
            &leaf,
            &control,
        );
        l.scan_tx(3, &spend2, &v, vec![]);
        assert_eq!(l.spends[1].leaf_uses[0].counter, Some(14));
        assert_eq!(l.stateful_bound(&v, shape), 15);
        let mut spend3 = pay(vec![(v.clone(), 57_000)], vec![(spend2.compute_txid(), 0)]);
        spend3.input[0].witness = sb_shrincs::script::witness(
            &[],
            &key.sign_stateful(b"m", 15).unwrap(),
            &leaf,
            &control,
        );
        l.scan_tx(4, &spend3, &v, vec![]);
        assert_eq!(l.stateful_bound(&v, shape), 16);
        l.spends[2].leaf_uses[0].counter = None;
        assert_eq!(l.stateful_bound(&v, shape), 16);
        l.spends[1].leaf_uses[0].counter = None;
        l.spends[2].leaf_uses.clear();
        assert_eq!(
            l.stateful_bound(&v, shape),
            16,
            "depth 15 alone names 14 or 15"
        );
        // today's vault: a P2WPKH script, no leaf use whatever the witness
        let w = vault();
        let mut t = VaultLedger::default();
        let f = pay(vec![(w.clone(), 1_000)], vec![(Txid::all_zeros(), 0)]);
        t.scan_tx(1, &f, &w, vec![]);
        let mut s = pay(vec![(w.clone(), 900)], vec![(f.compute_txid(), 0)]);
        s.input[0].witness = sb_shrincs::script::witness(&[], &[9u8; 548], &leaf, &control);
        t.scan_tx(2, &s, &w, vec![]);
        assert!(t.spends[0].leaf_uses.is_empty());
    }

    /// A spend of the key's output behind a BIP 341 annex (a last witness
    /// item starting `0x50`) is a spend of the leaf: its signature is the
    /// first item whatever follows, and the ledger records the leaf use
    /// it would have missed with a reader that wants the control block
    /// last (the reader the annex hides it from).
    #[test]
    fn an_annexed_spend_records_its_leaf_use() {
        let key = sb_shrincs::Key::derive(
            &[6u8; 32],
            "sb/v1/vault/shrincs/0",
            sb_shrincs::Structure::vault(),
        )
        .unwrap();
        let v = sb_shrincs::script::single_leaf_output(key.public());
        let leaf = sb_shrincs::script::leaf(key.public());
        let control = sb_shrincs::script::control_block(&[]);
        let mut l = VaultLedger::default();
        let f = pay(vec![(v.clone(), 10_000)], vec![(Txid::all_zeros(), 0)]);
        l.scan_tx(1, &f, &v, vec![]);
        let mut spend = pay(vec![(v.clone(), 9_000)], vec![(f.compute_txid(), 0)]);
        let sig = key.sign_stateful(b"m", 3).unwrap();
        let mut w = Witness::new();
        w.push(&sig);
        w.push(leaf.as_bytes());
        w.push(&control);
        w.push([0x50u8, 1, 2, 3]);
        assert!(
            sb_shrincs::script::leaf_of_witness(&w).is_none(),
            "the lenient reader does not see the leaf behind the annex"
        );
        spend.input[0].witness = w;
        l.scan_tx(2, &spend, &v, vec![]);
        assert_eq!(
            l.spends[0].leaf_uses,
            vec![LeafUse {
                script: v.to_bytes(),
                depth: 4,
                counter: Some(3)
            }]
        );
        assert_eq!(l.stateful_bound(&v, sb_shrincs::Structure::vault()), 4);
    }
}
