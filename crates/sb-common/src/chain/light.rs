//! Verified indexer sync (paper §22.2, the "verification of an indexer
//! response against Bitcoin data" option): instead of downloading every
//! block, a client asks an indexer for each block's **carrier candidates**
//! together with a BIP 37 partial merkle tree, checks the tree against the
//! block header, and replays the candidates itself. The indexer can hide
//! carriers from such a client, which makes the client's roots diverge from
//! the network's (it can compare them with the indexer's own claimed roots
//! and with other indexers); it cannot forge, alter or reorder a carrier,
//! because the proofs and the replay rules are checked locally. A txid
//! proof covers a transaction's outputs, not its witness: for a deployment
//! whose carrier is in the witness (`WITNESS-CARRIER.md`) the view also
//! carries the coinbase and a partial tree over the wtxids, and the client
//! checks the carriers' witnesses against the commitment the coinbase makes
//! to them (BIP 141) — required by the deployment's carrier mode, never by
//! what the view happens to carry.
//!
//! With a header source next to it (any full chain source), the client does
//! not trust the indexer for chain selection either: the hash the indexer
//! names for a height must be the one the header source has.
//!
//! The paper's light client proper, a succinct proof that `R[h]` is the
//! correct replay, is open research and not what this is.

use std::collections::HashMap;
use std::sync::Mutex;

use bitcoin::block::{Header, WitnessMerkleNode};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::merkle_tree::PartialMerkleTree;
use bitcoin::{Block, BlockHash, Transaction, Txid};
use serde::{Deserialize, Serialize};

use super::{BlockId, ChainError, ChainSource, MAX_TX_COUNT};
use crate::carrier::CarrierMode;

/// The witness commitment output of a coinbase starts with these bytes
/// (BIP 141: `OP_RETURN`, a 36-byte push, the header `aa21a9ed`).
const WITNESS_COMMITMENT_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

/// What an indexer serves for one block: the header, every transaction the
/// carrier rule would look at, and one partial merkle tree proving their
/// positions. `root_after` is the indexer's own `R[h]` claim, for the
/// client to compare with what it replays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockView {
    pub height: u32,
    pub hash: String,
    /// 80-byte header, hex.
    pub header: String,
    pub tx_count: u32,
    pub carriers: Vec<CarrierView>,
    /// Consensus-encoded `PartialMerkleTree`, hex; empty when there are no carriers.
    pub merkle: String,
    /// For a witness-carrier deployment with carriers: the coinbase
    /// transaction, hex, proven at position 0 by `merkle`, and a second
    /// partial merkle tree, hex, over the wtxids (zero for the coinbase,
    /// BIP 141) with the coinbase and the carriers matched, which proves
    /// the carriers' witnesses into the root the coinbase commits to.
    /// Empty for an OP_RETURN deployment, whose envelopes the txid tree
    /// covers; a view is for one carrier mode.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coinbase: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wmerkle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_after: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarrierView {
    /// Position in the block.
    pub index: u32,
    /// Consensus-encoded transaction, hex.
    pub tx: String,
}

/// Does the carrier rule look at this transaction (candidate or probe)?
pub fn is_carrier(mode: CarrierMode, prefix: &[u8], tx: &Transaction) -> bool {
    mode.is_carrier(tx, prefix)
}

impl BlockView {
    /// The view of a full block under a carrier rule: every candidate
    /// (including malformed probes, so rejections replay the same way)
    /// with its proof; under the witness carrier, the coinbase and the
    /// wtxid tree beside it.
    pub fn from_block(
        mode: CarrierMode,
        prefix: &[u8],
        height: u32,
        block: &Block,
        root_after: Option<String>,
    ) -> Self {
        Self::from_block_with(mode, prefix, height, block, root_after, &[])
    }

    /// The view with `also` proven and served beside the carriers: the
    /// transactions that are not carriers but that a client's replay needs
    /// all the same — the vault's successions (`docs/BOUNDARY.md`,
    /// "Supply"), which a light replay cannot find on its own.
    pub fn from_block_with(
        mode: CarrierMode,
        prefix: &[u8],
        height: u32,
        block: &Block,
        root_after: Option<String>,
        also: &[Txid],
    ) -> Self {
        let txids: Vec<Txid> = block.txdata.iter().map(|t| t.compute_txid()).collect();
        let mut matches: Vec<bool> = block
            .txdata
            .iter()
            .enumerate()
            .map(|(i, t)| is_carrier(mode, prefix, t) || also.contains(&txids[i]))
            .collect();
        let carriers = block
            .txdata
            .iter()
            .enumerate()
            .filter(|(i, _)| matches[*i])
            .map(|(i, t)| CarrierView {
                index: i as u32,
                tx: hex::encode(serialize(t)),
            })
            .collect::<Vec<_>>();
        let witness = matches!(mode, CarrierMode::Witness) && !carriers.is_empty();
        if witness {
            // the coinbase is proven at position 0, for its commitment
            matches[0] = true;
        }
        let merkle = if carriers.is_empty() {
            String::new()
        } else {
            hex::encode(serialize(&PartialMerkleTree::from_txids(&txids, &matches)))
        };
        let (coinbase, wmerkle) = if witness {
            let wtxids: Vec<Txid> = block
                .txdata
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    if i == 0 {
                        Txid::all_zeros()
                    } else {
                        Txid::from_byte_array(t.compute_wtxid().to_byte_array())
                    }
                })
                .collect();
            (
                hex::encode(serialize(&block.txdata[0])),
                hex::encode(serialize(&PartialMerkleTree::from_txids(&wtxids, &matches))),
            )
        } else {
            (String::new(), String::new())
        };
        BlockView {
            height,
            hash: block.block_hash().to_string(),
            header: hex::encode(serialize(&block.header)),
            tx_count: block.txdata.len() as u32,
            carriers,
            merkle,
            coinbase,
            wmerkle,
            root_after,
        }
    }

    /// Check the view against `expected` and turn it into a block the replay
    /// can run on: the real header, the carriers at their proven positions,
    /// and empty placeholder transactions (which the carrier rule skips)
    /// everywhere else so transaction indexes match a full replay. `mode`
    /// is the deployment's carrier: under the witness carrier the envelopes
    /// are read from witnesses, which a txid proof does not cover, so the
    /// view must prove them too (`check_witnesses`) — the deployment
    /// decides that, not the view.
    pub fn into_block(self, expected: &BlockHash, mode: CarrierMode) -> Result<Block, ChainError> {
        let bad = |what: &str| ChainError::Decode(format!("indexer block {}: {what}", self.height));
        let header: Header =
            deserialize(&hex::decode(&self.header).map_err(|_| bad("header hex"))?)
                .map_err(|_| bad("header"))?;
        if header.block_hash() != *expected {
            return Err(bad(&format!(
                "header hashes to {}, expected {expected}",
                header.block_hash()
            )));
        }
        if self.tx_count == 0 {
            return Err(bad("empty block"));
        }
        // the placeholders below are allocated by this count, which the
        // indexer states: a block of 4 MB weight holds under 16 000
        // transactions
        if self.tx_count > MAX_TX_COUNT {
            return Err(bad("tx_count above what a block holds"));
        }
        let mut txs: Vec<(u32, Transaction)> = Vec::with_capacity(self.carriers.len());
        for c in &self.carriers {
            let tx: Transaction = deserialize(&hex::decode(&c.tx).map_err(|_| bad("tx hex"))?)
                .map_err(|_| bad("tx"))?;
            if c.index >= self.tx_count {
                return Err(bad("carrier index past tx_count"));
            }
            txs.push((c.index, tx));
        }
        let coinbase = if matches!(mode, CarrierMode::Witness) && !txs.is_empty() {
            Some(self.coinbase_for_witnesses(&txs, &bad)?)
        } else {
            None
        };
        if !txs.is_empty() {
            let pmt: PartialMerkleTree =
                deserialize(&hex::decode(&self.merkle).map_err(|_| bad("merkle hex"))?)
                    .map_err(|_| bad("merkle tree"))?;
            if pmt.num_transactions() != self.tx_count {
                return Err(bad("merkle tree is for another transaction count"));
            }
            let mut matched = Vec::new();
            let mut indexes = Vec::new();
            let root = pmt
                .extract_matches(&mut matched, &mut indexes)
                .map_err(|e| bad(&format!("merkle tree: {e:?}")))?;
            if root != header.merkle_root {
                return Err(bad("merkle root does not match the header"));
            }
            // exactly the claimed carriers, at exactly the claimed positions
            let proven: Vec<(u32, Txid)> = indexes
                .iter()
                .copied()
                .zip(matched.iter().copied())
                .collect();
            let mut claimed: Vec<(u32, Txid)> = Vec::with_capacity(txs.len() + 1);
            if let Some(cb) = &coinbase {
                claimed.push((0, cb.compute_txid()));
            }
            claimed.extend(txs.iter().map(|(i, t)| (*i, t.compute_txid())));
            if proven != claimed {
                return Err(bad("carriers are not the proven transactions"));
            }
        }
        if let Some(cb) = &coinbase {
            self.check_witnesses(cb, &txs, &bad)?;
        }
        let placeholder = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let mut txdata = vec![placeholder; self.tx_count as usize];
        for (i, tx) in txs {
            txdata[i as usize] = tx;
        }
        Ok(Block { header, txdata })
    }

    /// The coinbase a witness-carrier view with carriers must carry: a
    /// coinbase (one input spending nothing), with no carrier at its
    /// position. A view without it proves no witness and is refused.
    fn coinbase_for_witnesses(
        &self,
        txs: &[(u32, Transaction)],
        bad: &impl Fn(&str) -> ChainError,
    ) -> Result<Transaction, ChainError> {
        if self.coinbase.is_empty() || self.wmerkle.is_empty() {
            return Err(bad(
                "the view does not authenticate the witnesses this deployment's carriers are read from (no coinbase, no wtxid tree)",
            ));
        }
        let cb: Transaction =
            deserialize(&hex::decode(&self.coinbase).map_err(|_| bad("coinbase hex"))?)
                .map_err(|_| bad("coinbase"))?;
        if !cb.is_coinbase() {
            return Err(bad("the transaction given as the coinbase is not one"));
        }
        if txs.iter().any(|(i, _)| *i == 0) {
            return Err(bad("a carrier at the coinbase's position"));
        }
        Ok(cb)
    }

    /// BIP 141, as a full node checks it: the wtxid tree proves zero for
    /// the coinbase and the carriers' wtxids at the carriers' positions;
    /// its root and the reserved value in the coinbase's witness hash to
    /// the commitment in the coinbase's last commitment output. A block
    /// without a commitment proves no witness.
    fn check_witnesses(
        &self,
        cb: &Transaction,
        txs: &[(u32, Transaction)],
        bad: &impl Fn(&str) -> ChainError,
    ) -> Result<(), ChainError> {
        let pmt: PartialMerkleTree =
            deserialize(&hex::decode(&self.wmerkle).map_err(|_| bad("wtxid tree hex"))?)
                .map_err(|_| bad("wtxid tree"))?;
        if pmt.num_transactions() != self.tx_count {
            return Err(bad("wtxid tree is for another transaction count"));
        }
        let mut matched = Vec::new();
        let mut indexes = Vec::new();
        let root = pmt
            .extract_matches(&mut matched, &mut indexes)
            .map_err(|e| bad(&format!("wtxid tree: {e:?}")))?;
        let proven: Vec<(u32, Txid)> = indexes
            .iter()
            .copied()
            .zip(matched.iter().copied())
            .collect();
        let mut claimed = vec![(0u32, Txid::all_zeros())];
        claimed.extend(
            txs.iter()
                .map(|(i, t)| (*i, Txid::from_byte_array(t.compute_wtxid().to_byte_array()))),
        );
        if proven != claimed {
            return Err(bad("the carriers' witnesses are not the proven ones"));
        }
        let Some(out) = cb.output.iter().rev().find(|o| {
            o.script_pubkey.len() >= 38
                && o.script_pubkey.as_bytes()[..6] == WITNESS_COMMITMENT_PREFIX
        }) else {
            return Err(bad("the coinbase carries no witness commitment"));
        };
        let committed = &out.script_pubkey.as_bytes()[6..38];
        let reserved: Vec<&[u8]> = cb
            .input
            .first()
            .map(|i| i.witness.iter().collect())
            .unwrap_or_default();
        if reserved.len() != 1 || reserved[0].len() != 32 {
            return Err(bad("the coinbase's witness is not one reserved value"));
        }
        let commitment = Block::compute_witness_commitment(
            &WitnessMerkleNode::from_byte_array(root.to_byte_array()),
            reserved[0],
        );
        if commitment.as_byte_array()[..] != *committed {
            return Err(bad(
                "the coinbase does not commit to the witnesses as proven",
            ));
        }
        Ok(())
    }
}

/// A chain source over an indexer's `/tip` and `/block/<height|hash>`
/// routes; `headers`, when given, must agree on every block hash.
pub struct LightSource {
    base: String,
    headers: Option<Box<dyn ChainSource>>,
    /// The deployment's carrier: what a view has to prove.
    carrier: CarrierMode,
    views: Mutex<HashMap<BlockHash, BlockView>>,
    /// `R[h]` as the indexer claimed it, per height served.
    claims: Mutex<HashMap<u32, String>>,
}

impl LightSource {
    pub fn new(base: &str, headers: Option<Box<dyn ChainSource>>, carrier: CarrierMode) -> Self {
        LightSource {
            base: base.trim_end_matches('/').to_string(),
            headers,
            carrier,
            views: Mutex::new(HashMap::new()),
            claims: Mutex::new(HashMap::new()),
        }
    }

    /// Compare every root the indexer claimed with what local replay
    /// produced (`root_hex_at`: the local root after a height, in the
    /// family's hex encoding, `None` when not replayed); the number
    /// compared, or the first height that differs (the indexer hid a
    /// carrier from us, or one of us is wrong).
    pub fn verify_claims(
        &self,
        root_hex_at: impl Fn(u32) -> Option<String>,
    ) -> Result<usize, ChainError> {
        let claims = self.claims.lock().unwrap();
        let mut heights: Vec<&u32> = claims.keys().collect();
        heights.sort();
        let mut n = 0;
        for h in heights {
            let Some(ours) = root_hex_at(*h) else {
                continue;
            };
            if claims[h] != ours {
                return Err(ChainError::Decode(format!(
                    "the indexer claims R[{h}] = {} but local replay gives {ours}: it served a different carrier set",
                    claims[h]
                )));
            }
            n += 1;
        }
        Ok(n)
    }

    fn get(&self, path: &str) -> Result<Option<serde_json::Value>, ChainError> {
        match crate::net::agent()
            .get(&format!("{}{}", self.base, path))
            .call()
        {
            Ok(r) => {
                Ok(Some(crate::net::json(r).map_err(|e| {
                    ChainError::Decode(format!("indexer {path}: {e}"))
                })?))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn view(&self, path: &str) -> Result<Option<BlockView>, ChainError> {
        let Some(v) = self.get(path)? else {
            return Ok(None);
        };
        let view: BlockView = serde_json::from_value(v)
            .map_err(|e| ChainError::Decode(format!("indexer {path}: {e}")))?;
        let hash: BlockHash = view
            .hash
            .parse()
            .map_err(|_| ChainError::Decode(format!("indexer {path}: hash")))?;
        if let Some(h) = &self.headers {
            let ours = h.block_hash(view.height)?;
            if ours != Some(hash) {
                return Err(ChainError::Decode(format!(
                    "indexer names {hash} at {} but the header source has {ours:?}",
                    view.height
                )));
            }
        }
        if let Some(r) = &view.root_after {
            self.claims.lock().unwrap().insert(view.height, r.clone());
        }
        self.views.lock().unwrap().insert(hash, view.clone());
        Ok(Some(view))
    }
}

impl ChainSource for LightSource {
    fn tip(&self) -> Result<BlockId, ChainError> {
        let v = self
            .get("/tip")?
            .ok_or_else(|| ChainError::NotFound("tip".into()))?;
        let height = v["height"]
            .as_u64()
            .and_then(|h| u32::try_from(h).ok())
            .ok_or_else(|| ChainError::Decode("indexer tip".into()))?;
        let hash: BlockHash = v["hash"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ChainError::Decode("indexer tip hash".into()))?;
        if let Some(h) = &self.headers {
            // the indexer's tip must be on the header source's chain; a
            // header tip behind the indexer's is fine, replay stops there
            if h.block_hash(height)? != Some(hash) {
                return Err(ChainError::Decode(format!(
                    "indexer tip {hash} at {height} is not on the header source's chain"
                )));
            }
        }
        Ok(BlockId { height, hash })
    }

    fn block_hash(&self, height: u32) -> Result<Option<BlockHash>, ChainError> {
        Ok(self
            .view(&format!("/block/{height}"))?
            .map(|v| v.hash.parse().expect("checked in view")))
    }

    fn block(&self, hash: &BlockHash) -> Result<Block, ChainError> {
        let cached = self.views.lock().unwrap().remove(hash);
        let view = match cached {
            Some(v) => v,
            None => self
                .view(&format!("/block/{hash}"))?
                .ok_or_else(|| ChainError::NotFound(hash.to_string()))?,
        };
        view.into_block(hash, self.carrier)
    }

    /// The carriers are proven into the header's merkle root by the view
    /// and, under the witness carrier, their witnesses into the root the
    /// coinbase commits to; the other positions hold placeholders, so a
    /// light block is read for its carriers only.
    fn partial_blocks(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const CANDIDATE_PREFIX: [u8; 4] = *b"btc\x01"; // the paper profile's prefix, for the tests
    use crate::chain::mock::{MockChain, carrier_tx, carrier_tx_witness};

    fn block_with(n_plain: usize, carriers_at: &[usize]) -> Block {
        let mut txs = Vec::new();
        for i in 0..n_plain {
            if carriers_at.contains(&i) {
                let mut env = vec![0u8; 700];
                env[..4].copy_from_slice(&CANDIDATE_PREFIX);
                env[4] = i as u8;
                txs.push(carrier_tx(&env, i as u32));
            } else {
                txs.push(Transaction {
                    version: bitcoin::transaction::Version::TWO,
                    lock_time: bitcoin::absolute::LockTime::from_consensus(i as u32),
                    input: vec![],
                    output: vec![bitcoin::TxOut {
                        value: bitcoin::Amount::from_sat(1 + i as u64),
                        script_pubkey: bitcoin::ScriptBuf::new(),
                    }],
                });
            }
        }
        let mut chain = MockChain::new(0);
        chain.push_block(txs);
        chain.blocks()[0].clone()
    }

    #[test]
    fn view_round_trips_and_keeps_positions() {
        for (n, at) in [
            (1, vec![0]),
            (3, vec![1]),
            (6, vec![0, 5]),
            (7, vec![2, 3, 4]),
            (4, vec![]),
        ] {
            let block = block_with(n, &at);
            let view = BlockView::from_block(
                CarrierMode::OpReturn,
                &CANDIDATE_PREFIX,
                9,
                &block,
                Some("rr".into()),
            );
            assert_eq!(view.carriers.len(), at.len());
            let json = serde_json::to_string(&view).unwrap();
            let back: BlockView = serde_json::from_str(&json).unwrap();
            let rebuilt = back
                .into_block(&block.block_hash(), CarrierMode::OpReturn)
                .unwrap();
            assert_eq!(rebuilt.block_hash(), block.block_hash());
            assert_eq!(rebuilt.txdata.len(), block.txdata.len());
            // (the mock chain puts a coinbase first, so every position is +1)
            for (i, tx) in block.txdata.iter().enumerate() {
                if is_carrier(CarrierMode::OpReturn, &CANDIDATE_PREFIX, tx) {
                    assert!(at.contains(&(i - 1)));
                    assert_eq!(&rebuilt.txdata[i], tx);
                } else {
                    assert!(rebuilt.txdata[i].output.is_empty());
                    assert!(!is_carrier(
                        CarrierMode::OpReturn,
                        &CANDIDATE_PREFIX,
                        &rebuilt.txdata[i]
                    ));
                }
            }
        }
    }

    #[test]
    fn a_transaction_served_beside_the_carriers_is_proven_too() {
        let block = block_with(6, &[1, 4]);
        // position 3 (+1 for the coinbase) is no carrier; served as `also`
        // it travels with its proof and comes back in place
        let extra = block.txdata[3].compute_txid();
        let view = BlockView::from_block_with(
            CarrierMode::OpReturn,
            &CANDIDATE_PREFIX,
            1,
            &block,
            None,
            &[extra],
        );
        assert_eq!(view.carriers.len(), 3);
        let rebuilt = view
            .into_block(&block.block_hash(), CarrierMode::OpReturn)
            .unwrap();
        assert_eq!(rebuilt.txdata[3], block.txdata[3]);
        assert!(rebuilt.txdata[6].output.is_empty());
        // a txid not in the block changes nothing
        let same = BlockView::from_block_with(
            CarrierMode::OpReturn,
            &CANDIDATE_PREFIX,
            1,
            &block,
            None,
            &[Txid::all_zeros()],
        );
        assert_eq!(
            same,
            BlockView::from_block(CarrierMode::OpReturn, &CANDIDATE_PREFIX, 1, &block, None)
        );
    }

    #[test]
    fn tampered_views_are_refused() {
        let block = block_with(6, &[1, 4]);
        let hash = block.block_hash();
        let good = BlockView::from_block(CarrierMode::OpReturn, &CANDIDATE_PREFIX, 1, &block, None);
        let err = |v: BlockView, h: &BlockHash| match v.clone().into_block(h, CarrierMode::OpReturn)
        {
            Ok(_) => panic!(
                "accepted: carriers {:?}, tx_count {}, header {}…, merkle {}…, expected {h}",
                v.carriers.iter().map(|c| c.index).collect::<Vec<_>>(),
                v.tx_count,
                &v.header[..16],
                &v.merkle[..v.merkle.len().min(16)]
            ),
            Err(e) => e.to_string(),
        };
        // wrong expected hash
        assert!(err(good.clone(), &BlockHash::all_zeros()).contains("header hashes to"));
        // a carrier replaced by another transaction
        let mut v = good.clone();
        v.carriers[0].tx = good.carriers[1].tx.clone();
        assert!(err(v, &hash).contains("not the proven"));
        // a carrier moved to another position (the carriers sit at 2 and 5)
        assert_eq!(good.carriers[0].index, 2);
        let mut v = good.clone();
        v.carriers[0].index = 3;
        assert!(err(v, &hash).contains("not the proven"));
        // a carrier dropped
        let mut v = good.clone();
        v.carriers.pop();
        assert!(err(v, &hash).contains("not the proven"));
        // another transaction count (the block has 7: coinbase + 6)
        assert_eq!(good.tx_count, 7);
        let mut v = good.clone();
        v.tx_count = 8;
        assert!(err(v, &hash).contains("another transaction count"));
        let mut v = good.clone();
        v.carriers[1].index = 8;
        v.tx_count = 9;
        assert!(err(v, &hash).contains("another transaction count"));
        let mut v = good.clone();
        v.carriers[1].index = 9;
        assert!(err(v, &hash).contains("past tx_count"));
        let mut v = good.clone();
        v.tx_count = u32::MAX;
        assert!(err(v, &hash).contains("above what a block holds"));
        let mut v = good.clone();
        v.carriers.clear();
        v.merkle.clear();
        v.tx_count = u32::MAX;
        assert!(err(v, &hash).contains("above what a block holds"));
        // garbage fields
        for (field, needle) in [("header", "header hex"), ("merkle", "merkle hex")] {
            let mut v = good.clone();
            match field {
                "header" => v.header = "zz".into(),
                _ => v.merkle = "zz".into(),
            }
            assert!(err(v, &hash).contains(needle));
        }
        let mut v = good.clone();
        v.header = "00".repeat(10);
        assert!(err(v, &hash).contains("header"));
        let mut v = good.clone();
        v.merkle = "00".repeat(4);
        assert!(err(v, &hash).contains("merkle tree"));
        let mut v = good.clone();
        v.carriers[0].tx = "zz".into();
        assert!(err(v, &hash).contains("tx hex"));
        let mut v = good.clone();
        v.carriers[0].tx = "00".into();
        assert!(err(v, &hash).contains("tx"));
        let mut v = good.clone();
        v.tx_count = 0;
        assert!(err(v, &hash).contains("empty block"));
        // a merkle tree of a different block (same count, other transactions)
        let mut v = good.clone();
        v.merkle = BlockView::from_block(
            CarrierMode::OpReturn,
            &CANDIDATE_PREFIX,
            1,
            &block_with(6, &[4]),
            None,
        )
        .merkle;
        assert!(err(v, &hash).contains("merkle root does not match"));
    }

    /// `block_with` under the witness carrier: the carriers reveal their
    /// envelopes in tapscripts; `tag` varies the envelopes between blocks.
    fn witness_block(n_plain: usize, carriers_at: &[usize], tag: u8) -> Block {
        let mut txs = Vec::new();
        for i in 0..n_plain {
            if carriers_at.contains(&i) {
                let mut env = vec![0u8; 700];
                env[..4].copy_from_slice(&CANDIDATE_PREFIX);
                env[4] = i as u8;
                env[5] = tag;
                txs.push(carrier_tx_witness(
                    &env,
                    i as u32,
                    vec![bitcoin::TxOut {
                        value: bitcoin::Amount::from_sat(1000),
                        script_pubkey: bitcoin::ScriptBuf::new(),
                    }],
                ));
            } else {
                txs.push(Transaction {
                    version: bitcoin::transaction::Version::TWO,
                    lock_time: bitcoin::absolute::LockTime::from_consensus(i as u32),
                    input: vec![],
                    output: vec![bitcoin::TxOut {
                        value: bitcoin::Amount::from_sat(1 + i as u64),
                        script_pubkey: bitcoin::ScriptBuf::new(),
                    }],
                });
            }
        }
        let mut chain = MockChain::new(0);
        chain.push_block(txs);
        chain.blocks()[0].clone()
    }

    #[test]
    fn witness_views_prove_the_witnesses() {
        let block = witness_block(6, &[1, 4], 0);
        let hash = block.block_hash();
        let view = BlockView::from_block(CarrierMode::Witness, &CANDIDATE_PREFIX, 3, &block, None);
        assert_eq!(view.carriers.len(), 2);
        assert!(!view.coinbase.is_empty() && !view.wmerkle.is_empty());
        let json = serde_json::to_string(&view).unwrap();
        let back: BlockView = serde_json::from_str(&json).unwrap();
        assert_eq!(back, view);
        let rebuilt = back.into_block(&hash, CarrierMode::Witness).unwrap();
        for c in &view.carriers {
            let i = c.index as usize;
            assert_eq!(rebuilt.txdata[i], block.txdata[i], "witness and all");
        }
        assert!(
            rebuilt.txdata[0].output.is_empty(),
            "the coinbase is proven, not replayed"
        );
        // a view is for one carrier mode: under OP_RETURN the coinbase is not
        // expected among the proven transactions
        assert!(
            view.clone()
                .into_block(&hash, CarrierMode::OpReturn)
                .is_err()
        );
        let err = |v: BlockView| match v.into_block(&hash, CarrierMode::Witness) {
            Ok(_) => panic!("accepted"),
            Err(e) => e.to_string(),
        };
        // the deployment, not the view, decides that witnesses must be proven
        let mut v = view.clone();
        v.coinbase.clear();
        v.wmerkle.clear();
        assert!(err(v).contains("does not authenticate the witnesses"));
        let mut v = view.clone();
        v.wmerkle.clear();
        assert!(err(v).contains("does not authenticate the witnesses"));
        // a carrier whose witness was replaced: the txid proof still holds
        let mut v = view.clone();
        let mut a: Transaction = deserialize(&hex::decode(&v.carriers[0].tx).unwrap()).unwrap();
        let b: Transaction = deserialize(&hex::decode(&v.carriers[1].tx).unwrap()).unwrap();
        a.input[0].witness = b.input[0].witness.clone();
        assert_eq!(
            a.compute_txid(),
            block.txdata[v.carriers[0].index as usize].compute_txid()
        );
        v.carriers[0].tx = hex::encode(serialize(&a));
        assert!(err(v).contains("witnesses are not the proven"));
        // the wtxid tree of a block with other envelopes at the same positions
        let mut v = view.clone();
        v.wmerkle = BlockView::from_block(
            CarrierMode::Witness,
            &CANDIDATE_PREFIX,
            3,
            &witness_block(6, &[1, 4], 1),
            None,
        )
        .wmerkle;
        assert!(err(v).contains("witnesses are not the proven"));
        // the coinbase's reserved value changed: same txid, another commitment
        let mut v = view.clone();
        let mut cb: Transaction = deserialize(&hex::decode(&v.coinbase).unwrap()).unwrap();
        cb.input[0].witness = bitcoin::Witness::from_slice(&[[1u8; 32]]);
        v.coinbase = hex::encode(serialize(&cb));
        assert!(err(v).contains("does not commit to the witnesses"));
        // a coinbase witness that is not one reserved value
        let mut v = view.clone();
        let mut cb: Transaction = deserialize(&hex::decode(&v.coinbase).unwrap()).unwrap();
        cb.input[0].witness = bitcoin::Witness::from_slice(&[[0u8; 32], [0u8; 32]]);
        v.coinbase = hex::encode(serialize(&cb));
        assert!(err(v).contains("not one reserved value"));
        // a block mined without a witness commitment proves no witness
        let mut bare = block.clone();
        bare.txdata[0].output.pop();
        bare.header.merkle_root = bare.compute_merkle_root().unwrap();
        let v = BlockView::from_block(CarrierMode::Witness, &CANDIDATE_PREFIX, 3, &bare, None);
        let e = v
            .into_block(&bare.block_hash(), CarrierMode::Witness)
            .unwrap_err()
            .to_string();
        assert!(e.contains("carries no witness commitment"), "{e}");
        // something other than the coinbase in its place: a transaction that
        // spends an output is not a coinbase, and the real coinbase's txid is
        // what the tree proves at position 0
        let mut v = view.clone();
        v.coinbase = v.carriers[0].tx.clone();
        let e = err(v);
        assert!(
            e.contains("is not one") || e.contains("not the proven transactions"),
            "{e}"
        );
        let mut v = view.clone();
        let mut fake: Transaction = deserialize(&hex::decode(&v.coinbase).unwrap()).unwrap();
        fake.input[0].previous_output.vout = 0;
        v.coinbase = hex::encode(serialize(&fake));
        assert!(err(v).contains("is not one"));
        // garbage
        let mut v = view.clone();
        v.wmerkle = "zz".into();
        assert!(err(v).contains("wtxid tree hex"));
        let mut v = view.clone();
        v.wmerkle = "00".repeat(4);
        assert!(err(v).contains("wtxid tree"));
        let mut v = view.clone();
        v.coinbase = "zz".into();
        assert!(err(v).contains("coinbase hex"));
        // a block without carriers carries no proof and needs none
        let empty = witness_block(3, &[], 0);
        let v = BlockView::from_block(CarrierMode::Witness, &CANDIDATE_PREFIX, 3, &empty, None);
        assert!(v.coinbase.is_empty() && v.wmerkle.is_empty());
        assert!(
            v.into_block(&empty.block_hash(), CarrierMode::Witness)
                .is_ok()
        );
    }
}
