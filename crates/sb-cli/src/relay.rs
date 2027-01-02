//! Sponsored relayer (deployment layer, docs/BOUNDARY.md "Fee funding"):
//! an HTTP endpoint that publishes other people's transfer envelopes from
//! its own fee wallet, after checking each one against its own replayed
//! state exactly as the indexer would at the next block.
//!
//! * Who pays: the relayer's operator, from the relayer wallet's fee coins.
//! * What it sees: the envelope and memo (public on chain anyway), the
//!   client's network address and the submission time. Nothing private to
//!   the transfer: the relayer cannot decrypt notes or alter the body.
//! * When unavailable: the client keeps the envelope in its outbox and
//!   self-funds it, funds it from another wallet, or tries another relayer.
//!
//! The wire format is one JSON object per request:
//! `POST /relay {"envelope": "<hex>", "memo": "<hex>"?}` →
//! `{"txid": "..."}` or `{"error": "..."}` (HTTP 400); `GET /info` →
//! deployment name, network, replayed tip and fee rate.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, TcpListener};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bitcoin::{OutPoint, Transaction, Txid};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use sb_indexer::carrier::{MEMO_MAGIC, carrier_output, memo_output};
use sb_indexer::{ChainSource, Indexer, StateStore, TransferCheck};
use sb_primitives::Fr;
use sb_wallet::Wallet;

use crate::funding::{Chain, Coin, FundingState, FundingWallet, Publisher};
use crate::http::post_json;

#[derive(Debug, Serialize, Deserialize)]
pub struct RelayRequest {
    pub envelope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
}

/// A carrier built from the fee wallet but not yet broadcast: one
/// transaction (OP_RETURN mode) or a commit-and-reveal pair, the counters
/// it advanced, and the miner fee it pays in total.
pub struct Carrier {
    pub txs: Vec<Transaction>,
    pub next: FundingState,
    pub fee: u64,
    /// Under the drafted rules: the pair's key record, with the signed
    /// reveal's bytes, kept in the ledger until the reveal is deep enough.
    pub pq_record: Option<crate::witness::CarrierPqRecord>,
}

/// A signed reveal under the drafted rules, kept from before its
/// broadcast: a reveal the network dropped is sent again from these bytes
/// (never signed again) while its commit output is unspent, until a spend
/// of that output (the reveal, in the ordinary course) is in a block
/// `k_min` deep. The pair's age is not the condition: a reveal still in
/// the mempool when the pair is old can still be dropped, and the bytes
/// are the only way to spend the commit (the review of #67).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeptReveal {
    pub commit_address: String,
    pub reveal_hex: String,
    /// The commit's bytes, kept with the reveal's (#69): a commit the node
    /// accepted and then lost is sent again before the reveal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_hex: Option<String>,
    /// The chain height when the pair was built: no spend is earlier.
    pub at_height: u32,
    /// Blocks up to this height were searched for a spend of the commit.
    #[serde(default)]
    pub checked_to: u32,
    /// The tip at which the waiting was last reported.
    #[serde(default)]
    pub reported_at: u32,
    /// The transfer's nullifiers (hex), marked pending when the pair was
    /// paid for: free again if the pair is dropped. Absent in records from
    /// before the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nullifiers: Vec<String>,
}

/// What a pass over a kept pair decided (`Relayer::resend_kept`).
enum Kept {
    /// The entry stays, its fields perhaps advanced.
    Keep,
    /// The spend of its commit output is deep, or its commit can never
    /// confirm: the entry goes.
    Drop,
}

impl Carrier {
    /// The carrier's txid: the reveal's in witness mode.
    pub fn txid(&self) -> Txid {
        self.txs
            .last()
            .expect("a carrier has a transaction")
            .compute_txid()
    }
}

/// Miner fee of `tx`: its inputs' values (looked up) minus its outputs'.
pub(crate) fn tx_fee(tx: &Transaction, value_of: impl Fn(&OutPoint) -> Option<u64>) -> Result<u64> {
    let mut ins = 0u64;
    for i in &tx.input {
        ins += value_of(&i.previous_output)
            .ok_or_else(|| anyhow!("fee: unknown input {}", i.previous_output))?;
    }
    let outs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    ins.checked_sub(outs)
        .ok_or_else(|| anyhow!("fee: outputs exceed inputs"))
}

/// A running relayer: indexer, chain, fee wallet and the policy knobs.
pub struct Relayer {
    pub indexer: Indexer,
    pub store: Box<dyn StateStore>,
    pub chain: Box<dyn ChainSource>,
    pub publisher: Box<dyn Publisher>,
    pub funding: FundingWallet,
    pub wallet: Wallet,
    pub wallet_path: PathBuf,
    pub network: bitcoin::Network,
    pub fee_rate: u64,
    pub max_per_hour: u32,
    /// Nullifiers of transfers already paid for but not yet replayed, so the
    /// same envelope is not paid twice while it sits in the mempool; kept
    /// on disk with the payment times, so that a restart forgets neither.
    pending: HashSet<Fr>,
    /// Payment times (seconds since the epoch) within the last hour.
    paid_at: Vec<u64>,
    /// Signed reveals under the drafted rules not yet `k_min` deep.
    kept: Vec<KeptReveal>,
    ledger_path: PathBuf,
    /// The check path (replay to tip, proof verification) is the expensive
    /// one: at most this many submissions per client address per minute.
    pub max_checks_per_minute: u32,
    checks: HashMap<IpAddr, Vec<Instant>>,
    /// Replay to the tip at most this often; between syncs the last tip serves.
    pub sync_interval: Duration,
    last_sync: Option<Instant>,
}

impl Relayer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        indexer: Indexer,
        store: Box<dyn StateStore>,
        chain: Box<dyn ChainSource>,
        publisher: Box<dyn Publisher>,
        funding: FundingWallet,
        wallet: Wallet,
        wallet_path: PathBuf,
        network: bitcoin::Network,
        fee_rate: u64,
        max_per_hour: u32,
    ) -> Result<Self> {
        let ledger_path = wallet_path.with_extension("relay.json");
        // a ledger that cannot be read is not an empty one: starting
        // without it would pay again for what sits in the mempool
        let ledger = RelayLedger::load(&ledger_path).with_context(|| {
            format!(
                "relay ledger {}: fix or remove the file",
                ledger_path.display()
            )
        })?;
        Ok(Relayer {
            indexer,
            store,
            chain,
            publisher,
            funding,
            wallet,
            wallet_path,
            network,
            fee_rate,
            max_per_hour,
            pending: ledger.pending,
            paid_at: ledger.paid_at,
            kept: ledger.kept,
            ledger_path,
            max_checks_per_minute: 6,
            checks: HashMap::new(),
            sync_interval: Duration::from_secs(5),
            last_sync: None,
        })
    }

    /// Write the pending nullifiers and the payment times.
    fn save_ledger(&self) -> Result<()> {
        RelayLedger {
            pending: self
                .pending
                .iter()
                .map(|nf| hex::encode(sb_primitives::encoding::fr_to_bytes(nf)))
                .collect(),
            paid_at: self.paid_at.clone(),
            kept: self.kept.clone(),
        }
        .save(&self.ledger_path)
    }

    /// Every kept pair, once per refresh: the blocks since the last pass
    /// are read for a spend of the commit output (the pair's end once it
    /// is `k_min` deep) and for a spend of one of the commit's own inputs
    /// by another transaction (`k_min` deep, the commit can never confirm:
    /// nothing of the pair is at stake, it is dropped and its nullifiers
    /// are free again); otherwise the reveal is sent again while the
    /// commit output is unspent, and the commit before it when the node
    /// holds neither the output nor a spend of it. An entry whose own
    /// step fails (the node or the chain source gave no answer) is kept
    /// as it was for the next pass; no error here empties the ledger.
    fn resend_kept(&mut self, tip: u32) -> Result<()> {
        if self.kept.is_empty() {
            return Ok(());
        }
        let mut keep = Vec::with_capacity(self.kept.len());
        let mut changed = false;
        let mut released: Vec<String> = Vec::new();
        for mut k in std::mem::take(&mut self.kept) {
            let before = (k.checked_to, k.reported_at);
            match self.resend_one(&mut k, tip) {
                Ok(Kept::Drop) => {
                    changed = true;
                    released.extend(k.nullifiers.iter().cloned());
                }
                Ok(Kept::Keep) => {
                    changed |= (k.checked_to, k.reported_at) != before;
                    keep.push(k);
                }
                Err(e) => {
                    eprintln!(
                        "relay: the kept pair built at height {}: {e:#}; kept as it was for the next pass",
                        k.at_height
                    );
                    changed |= (k.checked_to, k.reported_at) != before;
                    keep.push(k);
                }
            }
        }
        self.kept = keep;
        for nf in &released {
            if let Ok(b) = hex::decode(nf)
                && let Ok(fr) = sb_primitives::encoding::fr_from_bytes(&b)
            {
                self.pending.remove(&fr);
            }
        }
        if changed {
            self.save_ledger()?;
        }
        Ok(())
    }

    /// One pass over one kept pair (`resend_kept`).
    fn resend_one(&self, k: &mut KeptReveal, tip: u32) -> Result<Kept> {
        let k_min = self.indexer.deployment.k_min;
        // a block at height h is tip - h + 1 deep: deep enough up to here
        let deep_to = tip.saturating_add(1).saturating_sub(k_min);
        let tx: Transaction = bitcoin::consensus::deserialize(&hex::decode(&k.reveal_hex)?)?;
        let reveal_id = tx.compute_txid();
        let commit: Option<Transaction> = match &k.commit_hex {
            Some(h) => Some(bitcoin::consensus::deserialize(&hex::decode(h)?)?),
            None => None,
        };
        let address = k
            .commit_address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()?
            .require_network(self.network)?;
        let funding = tx.input[0].previous_output;
        // the blocks since the last pass, to the tip: a spend of the
        // commit output, or of one of the commit's inputs by another
        // transaction, ends the pair once it is k_min deep, and is read
        // again next pass while shallower; `checked_to` advances over the
        // deep blocks alone, so each is read once (a light source hands
        // over the deployment's transactions: the reveal is one of them,
        // a conflicting spend of the relayer's coin is not, and under such
        // a source that end never comes)
        let from = k.checked_to.max(k.at_height) + 1;
        let mut spent_at: Option<u32> = None;
        let mut conflict: Option<(u32, OutPoint)> = None;
        let mut read_to = from - 1;
        for h in from..=tip {
            let Some(hash) = self.chain.block_hash(h)? else {
                break;
            };
            let block = self.chain.block(&hash)?;
            for t in &block.txdata {
                if t.input.iter().any(|i| i.previous_output == funding) {
                    spent_at.get_or_insert(h);
                }
                if let Some(c) = &commit
                    && t.compute_txid() != c.compute_txid()
                    && let Some(i) = t.input.iter().find(|i| {
                        c.input
                            .iter()
                            .any(|ci| ci.previous_output == i.previous_output)
                    })
                {
                    conflict.get_or_insert((h, i.previous_output));
                }
            }
            read_to = h;
            if spent_at.is_some() || conflict.is_some() {
                break;
            }
            if h <= deep_to {
                k.checked_to = h;
            }
        }
        if spent_at.is_some_and(|h| h <= deep_to) {
            return Ok(Kept::Drop);
        }
        if let Some((h, input)) = conflict
            && h <= deep_to
        {
            eprintln!(
                "relay: the input {input} of the kept commit {} is spent by another transaction in a block {k_min} deep: the commit can never confirm, nothing of the pair (reveal {reveal_id}, built at height {}) is at stake, and its bytes are dropped",
                commit
                    .as_ref()
                    .map(|c| c.compute_txid().to_string())
                    .unwrap_or_default(),
                k.at_height
            );
            return Ok(Kept::Drop);
        }
        if spent_at.is_none() && conflict.is_none() {
            // every block to the tip read, none spends the output or
            // conflicts with the commit
            let chain_read = read_to == tip;
            let listed = self
                .publisher
                .utxos(&address)?
                .iter()
                .any(|u| u.outpoint == funding);
            if listed {
                // the commit output is there, unspent: the reveal goes
                // again (past the deployment's window too: the envelope
                // is stale then, the transaction is the chain's to take
                // and it returns the change)
                if let Err(e) = self.publisher.broadcast(&tx) {
                    eprintln!(
                        "relay: the kept reveal {reveal_id} was refused again ({e:#}); kept for the next pass"
                    );
                }
            } else {
                // not listed: spent by the reveal in the mempool (in a
                // block, the read above found it), or the commit never
                // reached the chain (the node accepted it and lost it; a
                // commit refused at the broadcast drops the entry at
                // once). The node's spenders say which. Core's `gettxout`
                // cannot tell an output spent in a block from one that
                // never existed, and the publisher errs: then the blocks
                // read to the tip decide, and with no spend among them
                // the commit is not on the chain
                let spent = match self
                    .publisher
                    .spenders_seen(&address, std::slice::from_ref(&funding))
                {
                    Ok(sp) => Some(
                        sp.iter()
                            .any(|t| t.input.iter().any(|i| i.previous_output == funding)),
                    ),
                    Err(e) if chain_read => {
                        eprintln!(
                            "relay: the node could not say whether the commit output {funding} of the kept reveal {reveal_id} is spent ({e:#}); the blocks to the tip show no spend of it, so the commit is taken as not on the chain"
                        );
                        Some(false)
                    }
                    Err(e) => {
                        eprintln!(
                            "relay: the node could not say whether the commit output {funding} of the kept reveal {reveal_id} is spent ({e:#}), and the chain source has not given every block to the tip; kept for the next pass"
                        );
                        None
                    }
                };
                if spent == Some(false) {
                    match &commit {
                        Some(c) => match self.publisher.broadcast(c) {
                            Ok(_) => {
                                if let Err(e) = self.publisher.broadcast(&tx) {
                                    eprintln!(
                                        "relay: the kept commit {} went out again but the reveal {reveal_id} was refused ({e:#}); kept for the next pass",
                                        c.compute_txid()
                                    );
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "relay: the node holds neither the commit output {funding} nor a spend of it, and refused the kept commit {} again ({e:#}); kept for the next pass (the pair ends once a spend of the commit's input by another transaction is {k_min} deep)",
                                    c.compute_txid()
                                );
                            }
                        },
                        // an older ledger kept no commit bytes: nothing to
                        // send; the line below names the entry
                        None => {}
                    }
                }
            }
        }
        // once every 144 blocks of waiting (a refresh that missed the
        // exact multiple missed the line before, #69)
        if tip.saturating_sub(k.at_height) >= 144 && tip.saturating_sub(k.reported_at) >= 144 {
            eprintln!(
                "relay: the reveal {reveal_id} of a pair built at height {} is not in a block {k_min} deep yet; its bytes are kept{}",
                k.at_height,
                if commit.is_none() {
                    "; its commit's are not (an older ledger): if the commit is not on the chain, remove the entry from the ledger by hand"
                } else {
                    ""
                }
            );
            k.reported_at = tip;
        }
        Ok(Kept::Keep)
    }

    /// Is the pair whose reveal is `reveal_txid` kept, to be sent again
    /// by `refresh` until its end? The fee vault leaves such a carrier to
    /// the relayer instead of its own re-broadcast and revert.
    pub(crate) fn is_kept(&self, reveal_txid: &str) -> bool {
        self.kept.iter().any(|k| {
            hex::decode(&k.reveal_hex)
                .ok()
                .and_then(|b| bitcoin::consensus::deserialize::<Transaction>(&b).ok())
                .is_some_and(|t| t.compute_txid().to_string() == reveal_txid)
        })
    }

    pub(crate) fn funding_state(&self) -> FundingState {
        FundingState {
            receive: self.wallet.funding_receive,
            change: self.wallet.funding_change,
        }
    }

    /// Replay to the tip (at most once per `sync_interval`); the check below
    /// is against the next block.
    pub(crate) fn refresh(&mut self) -> Result<u32> {
        if self
            .last_sync
            .is_none_or(|t| t.elapsed() >= self.sync_interval)
        {
            self.indexer
                .sync_with(self.chain.as_ref(), Some(self.store.as_mut()))?;
            self.last_sync = Some(Instant::now());
            // paid-for transfers whose carrier is k_min deep no longer need
            // tracking; shallower, a reorganisation can still drop the
            // carrier, and the same envelope must not be paid for twice
            // meanwhile
            let state = &self.indexer.state;
            let tip = state.last_height().unwrap_or(0);
            let k_min = self.indexer.deployment.k_min;
            let deep: HashSet<&Fr> = state
                .events
                .iter()
                .filter(|e| e.height.saturating_add(k_min) <= tip)
                .flat_map(|e| e.nullifiers.iter())
                .collect();
            let before = self.pending.len();
            self.pending.retain(|nf| !deep.contains(nf));
            if self.pending.len() != before {
                self.save_ledger()?;
            }
            self.resend_kept(tip)?;
        }
        self.indexer
            .state
            .last_height()
            .ok_or_else(|| anyhow!("indexer has not replayed any block"))
    }

    /// Are any of these nullifiers in a carrier paid for but not yet replayed?
    pub(crate) fn is_pending(&self, nullifiers: &[Fr]) -> bool {
        nullifiers.iter().any(|nf| self.pending.contains(nf))
    }

    pub(crate) fn mark_pending(&mut self, nullifiers: impl IntoIterator<Item = Fr>) {
        self.pending.extend(nullifiers);
    }

    /// One more submission from `ip` allowed within the last minute?
    pub(crate) fn admit(&mut self, ip: IpAddr) -> bool {
        let minute_ago = Instant::now() - Duration::from_secs(60);
        let times = self.checks.entry(ip).or_default();
        times.retain(|t| *t > minute_ago);
        if times.len() as u32 >= self.max_checks_per_minute {
            return false;
        }
        times.push(Instant::now());
        self.checks.retain(|_, t| !t.is_empty());
        true
    }

    /// The envelope as the indexer would see it at `tip + 1` (profile §11),
    /// plus the publication rules every paying service shares: transfers
    /// and burns only (a mint pays the vault), and a memo must carry the
    /// `sbx` magic and fit a standard OP_RETURN.
    pub(crate) fn check(&mut self, envelope: &[u8], memo: Option<&[u8]>) -> Result<TransferCheck> {
        let tip = self.refresh()?;
        let check = self
            .indexer
            .check_transfer(envelope, tip + 1)
            .map_err(|e| anyhow!("rejected: {e}"))?
            .ok_or_else(|| anyhow!("rejected: a mint pays the vault; publish it yourself"))?;
        if let Some(m) = memo
            && (!m.starts_with(&MEMO_MAGIC) || m.len() > 80)
        {
            bail!("rejected: memo must start with \"sbx\" and fit a standard OP_RETURN");
        }
        Ok(check)
    }

    /// The fee wallet's coins but the vault's, which are the operator's
    /// payouts' alone (`docs/BOUNDARY.md`, "Supply").
    pub(crate) fn fee_coins(&self) -> Result<(Vec<sb_common::funding::Coin>, FundingState)> {
        let vault = match &self.indexer.deployment.boundary {
            Some(b) => self
                .indexer
                .state
                .vault
                .chain(&bitcoin::ScriptBuf::from_bytes(hex::decode(
                    &b.vault_script_hex,
                )?)),
            None => Vec::new(),
        };
        self.funding
            .coins_except(self.publisher.as_ref(), self.funding_state(), &vault)
    }

    /// Build the carrier from the fee wallet's coins at this service's fee
    /// rate, without broadcasting it.
    pub(crate) fn build_carrier(&self, envelope: &[u8], memo: Option<&[u8]>) -> Result<Carrier> {
        let (coins, st) = self.fee_coins()?;
        self.build_carrier_from(&coins, st, envelope, memo)
    }

    /// [`Self::build_carrier`] from given coins (the fee vault prices a
    /// carrier before the envelope exists, from the same coins).
    pub(crate) fn build_carrier_from(
        &self,
        coins: &[Coin],
        st: FundingState,
        envelope: &[u8],
        memo: Option<&[u8]>,
    ) -> Result<Carrier> {
        let value_of = |o: &OutPoint| {
            coins
                .iter()
                .find(|c| c.utxo.outpoint == *o)
                .map(|c| c.utxo.value)
        };
        if self.indexer.deployment.carrier.is_witness() {
            let mut pq_record = None;
            let p = if let Some(rules) = self.indexer.deployment.carrier.pq_rules() {
                // the key derived for this pair (`docs/WITNESS-CARRIER.md`
                // §9); a relayer keeps no outbox, so the signed reveal's
                // bytes go to its ledger instead, from where a refused
                // reveal is sent again
                let p = crate::witness::build_pair_pq(
                    &self.funding,
                    coins,
                    st,
                    envelope,
                    vec![],
                    memo,
                    self.fee_rate,
                    self.network,
                    rules,
                )?;
                pq_record = Some(p.record);
                crate::witness::Published {
                    commit: p.commit,
                    reveal: p.reveal,
                    next: p.next,
                }
            } else {
                let key = self.funding.key(Chain::Receive, 0)?;
                crate::witness::build_pair(
                    &self.funding,
                    &key,
                    coins,
                    st,
                    envelope,
                    vec![],
                    memo,
                    self.fee_rate,
                    self.network,
                )?
            };
            let commit_fee = tx_fee(&p.commit, value_of)?;
            let commit_txid = p.commit.compute_txid();
            let reveal_fee = tx_fee(&p.reveal, |o| {
                (o.txid == commit_txid)
                    .then(|| {
                        p.commit
                            .output
                            .get(o.vout as usize)
                            .map(|x| x.value.to_sat())
                    })
                    .flatten()
            })?;
            Ok(Carrier {
                txs: vec![p.commit, p.reveal],
                next: p.next,
                fee: commit_fee + reveal_fee,
                pq_record,
            })
        } else {
            let mut outputs = vec![carrier_output(envelope)];
            if let Some(m) = memo {
                outputs.push(memo_output(m));
            }
            let (tx, next) = self.funding.build_tx(coins, st, outputs, self.fee_rate)?;
            let fee = tx_fee(&tx, value_of)?;
            Ok(Carrier {
                txs: vec![tx],
                next,
                fee,
                pq_record: None,
            })
        }
    }

    /// Persist the counters the carrier advanced, then broadcast it. Under
    /// the drafted rules the signed pair's bytes are in the ledger before
    /// anything is sent, and from there `refresh` sends them again until
    /// the pair's end; so the commit's refusal alone — the node's answer
    /// that it never entered its mempool — is an error here (the pair is
    /// dead, its entry goes with it, the caller takes the transfer back
    /// and the next attempt derives another key), while no answer for the
    /// commit, and any failure of the reveal (after the retries a node
    /// that has not seen the commit yet gets), leave the pair kept and
    /// the transfer standing: the caller is given the reveal's txid.
    pub(crate) fn broadcast_carrier(&mut self, c: &Carrier, nullifiers: &[Fr]) -> Result<Txid> {
        // counters first: a crash after the broadcast must not reuse the
        // change address (an unused index is the harmless outcome)
        self.wallet.funding_receive = c.next.receive;
        self.wallet.funding_change = c.next.change;
        self.wallet.save(&self.wallet_path)?;
        let mut kept_hex: Option<String> = None;
        if let Some(r) = &c.pq_record
            && let Some(hex) = &r.reveal_hex
            && c.txs.len() == 2
        {
            kept_hex = Some(hex.clone());
            let funding = c.txs[1].input[0].previous_output;
            let spk = &c.txs[0].output[funding.vout as usize].script_pubkey;
            let commit_address = bitcoin::Address::from_script(spk, self.network)?.to_string();
            let at_height = match self.indexer.state.last_height() {
                Some(h) => h,
                None => self.chain.tip()?.height,
            };
            self.kept.push(KeptReveal {
                commit_address,
                reveal_hex: hex.clone(),
                commit_hex: Some(hex::encode(bitcoin::consensus::serialize(&c.txs[0]))),
                at_height,
                checked_to: 0,
                reported_at: 0,
                nullifiers: nullifiers
                    .iter()
                    .map(|nf| hex::encode(sb_primitives::encoding::fr_to_bytes(nf)))
                    .collect(),
            });
            self.save_ledger()?;
        }
        let first = &c.txs[0];
        if let Err(e) = self.publisher.broadcast(first) {
            if let Some(reveal) = c.txs.get(1)
                && kept_hex.is_some()
                && !crate::funding::is_refusal(&e)
            {
                // no answer is not a refusal: the commit may be in the
                // node's mempool, and the kept pair is sent again from its
                // bytes by the next refresh
                let reveal = reveal.compute_txid();
                log::warn!(
                    "the commit {} of the pair with reveal {reveal} got no answer from the node ({e:#}); the pair is kept and sent again",
                    first.compute_txid()
                );
                return Ok(reveal);
            }
            // refused: the pair never left, and its kept reveal would wait
            // for a commit output that never comes (#69)
            if let Some(h) = &kept_hex {
                self.kept.retain(|k| k.reveal_hex != *h);
                self.save_ledger()?;
            }
            return Err(e);
        }
        let Some(reveal) = c.txs.get(1) else {
            return Ok(first.compute_txid());
        };
        match crate::witness::broadcast_reveal_paced(
            self.publisher.as_ref(),
            first.compute_txid(),
            reveal,
            crate::witness::REVEAL_PAUSE,
        ) {
            Ok(t) => Ok(t),
            Err(e) if kept_hex.is_some() => {
                // the commit is out: the reveal is sent again while the
                // commit output is unspent
                let txid = reveal.compute_txid();
                log::warn!(
                    "the reveal {txid} was not taken ({e:#}); its bytes are kept and sent again while the commit output is unspent"
                );
                Ok(txid)
            }
            Err(e) => Err(e),
        }
    }

    /// Check, pay and broadcast one envelope.
    pub fn relay(&mut self, envelope: &[u8], memo: Option<&[u8]>) -> Result<Txid> {
        let check = self.check(envelope, memo)?;
        if self.is_pending(&check.nullifiers) {
            bail!("rejected: already relayed, waiting for a block");
        }
        let now = now_secs();
        self.paid_at.retain(|t| *t > now.saturating_sub(3600));
        if self.paid_at.len() as u32 >= self.max_per_hour {
            bail!("busy: hourly budget spent, try later");
        }
        let carrier = self.build_carrier(envelope, memo)?;
        // the ledger before the broadcast: a crash between the two leaves
        // the transfer marked as paid for (the operator removes the entry
        // from the ledger file once sure the carrier never went out); the
        // other order would pay for it twice. A broadcast that reports its
        // failure takes the entry back.
        self.mark_pending(check.nullifiers.iter().copied());
        self.paid_at.push(now);
        self.save_ledger()?;
        let txid = match self.broadcast_carrier(&carrier, &check.nullifiers) {
            Ok(txid) => txid,
            Err(e) => {
                for nf in &check.nullifiers {
                    self.pending.remove(nf);
                }
                self.paid_at.pop();
                self.save_ledger()?;
                return Err(e);
            }
        };
        log::info!(
            "relayed transfer {} (anchor {}) in {txid}, fee {} sat",
            hex::encode(&sb_primitives::encoding::fr_to_bytes(&check.h_body)[..8]),
            check.h_anchor,
            carrier.fee
        );
        Ok(txid)
    }

    /// Cheap: the last replayed tip, no sync.
    pub fn info(&self) -> Value {
        let tip = self.indexer.state.last_height();
        json!({
            "deployment": self.indexer.deployment.name,
            "network": format!("{:?}", self.indexer.deployment.network).to_lowercase(),
            "tip": tip,
            "fee_rate": self.fee_rate,
        })
    }

    /// Serve until `max_requests` requests were answered (`None`: forever).
    /// The first replay happens here, before the first request.
    pub fn serve(&mut self, listener: TcpListener, max_requests: Option<u32>) -> Result<()> {
        self.refresh()?;
        crate::http::serve(
            listener,
            max_requests,
            || false,
            |method, path, body, ip| self.handle(method, path, body, ip),
        )
    }

    fn handle(&mut self, method: &str, path: &str, body: &[u8], ip: IpAddr) -> (u16, Value) {
        match (method, path) {
            ("GET", "/info") => (200, self.info()),
            ("POST", "/relay") => {
                if !self.admit(ip) {
                    return (
                        429,
                        json!({"error": "busy: too many submissions from this address, try later"}),
                    );
                }
                let req: RelayRequest = match serde_json::from_slice(body) {
                    Ok(r) => r,
                    Err(e) => return (400, json!({"error": format!("bad request: {e}")})),
                };
                let envelope = match hex::decode(&req.envelope) {
                    Ok(e) => e,
                    Err(e) => return (400, json!({"error": format!("bad envelope hex: {e}")})),
                };
                let memo = match req.memo.as_deref().map(hex::decode).transpose() {
                    Ok(m) => m,
                    Err(e) => return (400, json!({"error": format!("bad memo hex: {e}")})),
                };
                match self.relay(&envelope, memo.as_deref()) {
                    Ok(txid) => (200, json!({"txid": txid.to_string()})),
                    Err(e) => (400, json!({"error": format!("{e:#}")})),
                }
            }
            _ => (404, json!({"error": "not found"})),
        }
    }
}

/// Client side: hand an envelope to a relayer and return the carrier txid.
pub fn submit(url: &str, envelope: &[u8], memo: Option<&[u8]>) -> Result<Txid> {
    let req = RelayRequest {
        envelope: hex::encode(envelope),
        memo: memo.map(hex::encode),
    };
    let url = format!("{}/relay", url.trim_end_matches('/'));
    let v = post_json(&url, &req, "relayer")?;
    v["txid"]
        .as_str()
        .ok_or_else(|| anyhow!("relayer response has no txid: {v}"))?
        .parse()
        .context("txid")
}

/// Seconds since the epoch.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the relayer remembers across restarts: the nullifiers of transfers
/// paid for and not yet replayed, and when it paid within the last hour
/// (the budget). Beside the wallet file, as `<wallet>.relay.json`.
#[derive(Default, Serialize, Deserialize)]
struct RelayLedger {
    #[serde(default)]
    pending: Vec<String>,
    #[serde(default)]
    paid_at: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    kept: Vec<KeptReveal>,
}

struct LoadedLedger {
    pending: HashSet<Fr>,
    paid_at: Vec<u64>,
    kept: Vec<KeptReveal>,
}

impl RelayLedger {
    fn load(path: &PathBuf) -> Result<LoadedLedger> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        let l: RelayLedger = if bytes.is_empty() {
            RelayLedger::default()
        } else {
            serde_json::from_slice(&bytes)?
        };
        let mut pending = HashSet::new();
        for s in &l.pending {
            let b = hex::decode(s)?;
            pending.insert(sb_primitives::encoding::fr_from_bytes(&b).map_err(|e| anyhow!("{e}"))?);
        }
        Ok(LoadedLedger {
            pending,
            paid_at: l.paid_at,
            kept: l.kept,
        })
    }

    fn save(&self, path: &PathBuf) -> Result<()> {
        use std::io::Write;
        let tmp = path.with_extension("tmp");
        // written and synced before the rename: a power loss leaves either
        // the old ledger or the new one, not a truncated file
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(self)?)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{MAX_BODY, read_request, respond};
    use std::net::TcpListener;

    /// The pending nullifiers and the payment times survive a restart
    /// through the ledger file; a missing file is an empty ledger.
    #[test]
    fn the_relay_ledger_round_trips() {
        let dir = std::env::temp_dir().join(format!("sb-relay-ledger-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("default.relay.json");
        let empty = RelayLedger::load(&path).unwrap();
        assert!(empty.pending.is_empty() && empty.paid_at.is_empty());
        let nf = Fr::from(7u64);
        RelayLedger {
            pending: vec![hex::encode(sb_primitives::encoding::fr_to_bytes(&nf))],
            paid_at: vec![1, 2, 3],
            kept: vec![KeptReveal {
                commit_address: "bcrt1z".into(),
                reveal_hex: "0200".into(),
                commit_hex: Some("0100".into()),
                at_height: 9,
                checked_to: 7,
                reported_at: 153,
                nullifiers: vec!["ab".into()],
            }],
        }
        .save(&path)
        .unwrap();
        let back = RelayLedger::load(&path).unwrap();
        assert!(back.pending.contains(&nf));
        assert_eq!(back.paid_at, vec![1, 2, 3]);
        assert_eq!(back.kept.len(), 1);
        let k = &back.kept[0];
        assert_eq!(
            (k.at_height, k.checked_to, k.reported_at),
            (9, 7, 153),
            "{k:?}"
        );
        assert_eq!(k.commit_hex.as_deref(), Some("0100"));
        assert_eq!(k.nullifiers, vec!["ab".to_string()]);
        // a ledger from before the commit bytes, the report height and the
        // nullifiers: the fields default, nothing is refused
        std::fs::write(
            &path,
            br#"{"pending":[],"paid_at":[],"kept":[{"commit_address":"bcrt1z","reveal_hex":"0200","at_height":4}]}"#,
        )
        .unwrap();
        let old = RelayLedger::load(&path).unwrap();
        let k = &old.kept[0];
        assert!(k.commit_hex.is_none() && k.nullifiers.is_empty());
        assert_eq!((k.at_height, k.checked_to, k.reported_at), (4, 0, 0));
        std::fs::write(&path, b"{").unwrap();
        assert!(RelayLedger::load(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn admission_is_per_address_per_minute() {
        let mut checks: HashMap<IpAddr, Vec<Instant>> = HashMap::new();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let max = 3u32;
        let mut admit = |ip: IpAddr| {
            let minute_ago = Instant::now() - Duration::from_secs(60);
            let times = checks.entry(ip).or_default();
            times.retain(|t| *t > minute_ago);
            if times.len() as u32 >= max {
                return false;
            }
            times.push(Instant::now());
            true
        };
        assert!((0..3).all(|_| admit(a)));
        assert!(!admit(a));
        assert!(admit(b));
    }

    #[test]
    fn submit_reports_refusals_and_outages() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for reply in [
                (400, json!({"error": "rejected: proof does not verify"})),
                (200, json!({"nope": 1})),
            ] {
                let (conn, _) = listener.accept().unwrap();
                let _ = read_request(&conn, MAX_BODY);
                respond(conn, reply.0, &reply.1);
            }
        });
        let url = format!("http://{addr}");
        let e = submit(&url, b"xx", None).unwrap_err().to_string();
        assert!(e.contains("refused (400)") && e.contains("proof"), "{e}");
        let e = submit(&url, b"xx", Some(b"sbx")).unwrap_err().to_string();
        assert!(e.contains("no txid"), "{e}");
        let e = submit("http://127.0.0.1:1", b"xx", None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("unreachable"), "{e}");
    }
}
