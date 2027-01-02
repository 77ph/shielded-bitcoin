//! In-process fake servers over a [`MockChain`] for tests: an HTTP server
//! that speaks the Esplora routes and Bitcoin Core JSON-RPC used by this
//! project, and a TCP Electrum server. Nothing is validated: any
//! transaction posted lands in the mempool and the next mined block.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc as StdArc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use serde_json::{Value, json};

use super::mock::MockChain;
use super::{BlockId, ChainSource};

/// The candidate prefix of the paper profile (`"btc"` ‖ version 1): the
/// fake light route serves a paper-profile deployment.
pub const PAPER_PREFIX: [u8; 4] = *b"btc\x01";

#[derive(Clone)]
pub struct Shared {
    pub chain: Arc<Mutex<MockChain>>,
    pub mempool: Arc<Mutex<Vec<Transaction>>>,
    /// Electrum: report one transaction fewer per block (merkle mismatch).
    pub truncate: Arc<AtomicBool>,
    /// Electrum: answer `id_from_pos` for every position (an enumeration
    /// that never ends).
    pub endless: Arc<AtomicBool>,
    /// Electrum: close the connection after the next request (reconnect test).
    pub drop_next: Arc<AtomicBool>,
    /// Electrum: close the connection when the next request is a batch.
    pub drop_next_batch: Arc<AtomicBool>,
    /// Electrum: send an id-less notification line before the next answer.
    pub notify_first: Arc<AtomicBool>,
    /// Light routes: leave the last carrier of every block out (censorship).
    pub light_omit: Arc<AtomicBool>,
    /// Light routes: claim an all-zero root after every block.
    pub light_bogus_root: Arc<AtomicBool>,
    /// Light routes: name the previous block's hash for every height.
    pub light_wrong_hash: Arc<AtomicBool>,
    /// Esplora: refuse the next broadcast as a node refusing a fee would
    /// (one answer, then cleared).
    pub refuse_next_tx: Arc<AtomicBool>,
    /// Esplora: refuse the n-th broadcast from now (1 = the next), the
    /// ones before it taken; 0 = off. A pair's reveal is refused with 2.
    pub refuse_nth_tx: Arc<AtomicUsize>,
    /// Esplora: take the next broadcast into the mempool and answer 502
    /// all the same, as a gateway that timed out after forwarding the
    /// transaction to its node would (one answer, then cleared).
    pub accept_then_fail_next_tx: Arc<AtomicBool>,
    /// Every broadcast that arrived (Esplora `POST /tx` and RPC
    /// `sendrawtransaction`), taken or refused: a test counts what a
    /// step sent, since the mempool holds a transaction once.
    pub broadcasts: Arc<AtomicUsize>,
}

impl Shared {
    pub fn new(chain: MockChain) -> Self {
        Shared {
            chain: Arc::new(Mutex::new(chain)),
            mempool: Arc::new(Mutex::new(Vec::new())),
            truncate: Arc::new(AtomicBool::new(false)),
            endless: Arc::new(AtomicBool::new(false)),
            light_omit: Arc::new(AtomicBool::new(false)),
            light_bogus_root: Arc::new(AtomicBool::new(false)),
            light_wrong_hash: Arc::new(AtomicBool::new(false)),
            drop_next: Arc::new(AtomicBool::new(false)),
            drop_next_batch: Arc::new(AtomicBool::new(false)),
            notify_first: Arc::new(AtomicBool::new(false)),
            refuse_next_tx: Arc::new(AtomicBool::new(false)),
            refuse_nth_tx: Arc::new(AtomicUsize::new(0)),
            accept_then_fail_next_tx: Arc::new(AtomicBool::new(false)),
            broadcasts: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// One broadcast arrived: is it the one `refuse_nth_tx` names? (The
    /// count steps down once per broadcast, in one atomic update.)
    fn refuse_this(&self) -> bool {
        let mut n = self.refuse_nth_tx.load(Ordering::SeqCst);
        loop {
            if n == 0 {
                return false;
            }
            match self
                .refuse_nth_tx
                .compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return n == 1,
                Err(current) => n = current,
            }
        }
    }

    /// Where the node holds a transaction of this txid already: in a
    /// block (`Some(true)`: Core answers -27, "already in block chain"),
    /// in its mempool (`Some(false)`: answered with the txid, as Core
    /// does), or nowhere.
    fn already_known(&self, txid: &Txid) -> Option<bool> {
        if self
            .mempool
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.compute_txid() == *txid)
        {
            return Some(false);
        }
        self.chain
            .lock()
            .unwrap()
            .blocks()
            .iter()
            .any(|b| b.txdata.iter().any(|t| t.compute_txid() == *txid))
            .then_some(true)
    }

    /// Does every input of `tx` spend an output the node knows and has
    /// not seen spent, in a block or in its mempool? A real node refuses
    /// a transaction otherwise (`bad-txns-inputs-missingorspent`), and so
    /// does this one; a synthetic funding transaction has no inputs.
    fn inputs_known(&self, tx: &Transaction) -> bool {
        if tx.input.is_empty() {
            return true;
        }
        let chain = self.chain.lock().unwrap();
        let mempool = self.mempool.lock().unwrap();
        let mut outputs: HashSet<OutPoint> = HashSet::new();
        let mut spent: HashSet<OutPoint> = HashSet::new();
        for t in chain
            .blocks()
            .iter()
            .flat_map(|b| b.txdata.iter())
            .chain(mempool.iter())
        {
            let txid = t.compute_txid();
            for vout in 0..t.output.len() as u32 {
                outputs.insert(OutPoint { txid, vout });
            }
            for i in &t.input {
                spent.insert(i.previous_output);
            }
        }
        tx.input
            .iter()
            .all(|i| outputs.contains(&i.previous_output) && !spent.contains(&i.previous_output))
    }

    /// Mine a block with everything in the mempool.
    pub fn mine(&self, salt: u32) -> BlockId {
        let txs: Vec<Transaction> = std::mem::take(&mut *self.mempool.lock().unwrap());
        self.chain.lock().unwrap().push_block_salted(txs, salt)
    }

    /// Reorganise: drop every block above `keep`, their transactions with
    /// them (the other fork never carried them), and mine `fresh` empty
    /// blocks salted from `salt` so the new tip is higher than the old.
    pub fn reorg(&self, keep: u32, salt: u32, fresh: u32) -> BlockId {
        let mut chain = self.chain.lock().unwrap();
        chain.reorg_to(keep);
        let mut id = chain.tip().expect("a block kept");
        for i in 0..fresh {
            id = chain.push_block_salted(Vec::new(), salt + i);
        }
        id
    }

    /// Put a synthetic funding transaction (no inputs) into the mempool.
    pub fn fund(&self, script: &ScriptBuf, value: u64) -> Txid {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(value),
                script_pubkey: script.clone(),
            }],
        };
        let txid = tx.compute_txid();
        self.mempool.lock().unwrap().push(tx);
        txid
    }

    /// `(outpoint, value, confirmed height or None)` for a script, over the
    /// chain and the mempool.
    pub fn utxos(&self, script: &ScriptBuf) -> Vec<(OutPoint, u64, Option<u32>)> {
        let chain = self.chain.lock().unwrap();
        let mempool = self.mempool.lock().unwrap();
        let start = chain.start_height();
        let mut all: Vec<(Option<u32>, Transaction)> = Vec::new();
        for (i, b) in chain.blocks().iter().enumerate() {
            for t in &b.txdata {
                all.push((Some(start + i as u32), t.clone()));
            }
        }
        for t in mempool.iter() {
            all.push((None, t.clone()));
        }
        let mut spent: HashSet<OutPoint> = HashSet::new();
        let mut out = Vec::new();
        for (height, tx) in &all {
            for i in &tx.input {
                spent.insert(i.previous_output);
            }
            let txid = tx.compute_txid();
            for (vout, o) in tx.output.iter().enumerate() {
                if o.script_pubkey == *script {
                    out.push((
                        OutPoint {
                            txid,
                            vout: vout as u32,
                        },
                        o.value.to_sat(),
                        *height,
                    ));
                }
            }
        }
        out.into_iter()
            .filter(|(op, _, _)| !spent.contains(op))
            .collect()
    }

    fn tx_status(&self, txid: &Txid) -> Value {
        let chain = self.chain.lock().unwrap();
        for (i, b) in chain.blocks().iter().enumerate() {
            if b.txdata.iter().any(|t| t.compute_txid() == *txid) {
                return json!({"confirmed": true, "block_height": chain.start_height() + i as u32, "block_hash": b.block_hash().to_string()});
            }
        }
        json!({"confirmed": false})
    }

    /// Every transaction that pays `script` or spends an output of it,
    /// with its height (`None`: in the mempool).
    fn txs_touching(&self, script: &ScriptBuf) -> Vec<(Transaction, Option<u32>)> {
        let chain = self.chain.lock().unwrap();
        let mempool = self.mempool.lock().unwrap();
        let start = chain.start_height();
        let mut all: Vec<(Transaction, Option<u32>)> = Vec::new();
        for (i, b) in chain.blocks().iter().enumerate() {
            for t in &b.txdata {
                all.push((t.clone(), Some(start + i as u32)));
            }
        }
        for t in mempool.iter() {
            all.push((t.clone(), None));
        }
        let outputs_of: HashSet<OutPoint> = all
            .iter()
            .flat_map(|(t, _)| {
                let txid = t.compute_txid();
                t.output
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| o.script_pubkey == *script)
                    .map(move |(vout, _)| OutPoint {
                        txid,
                        vout: vout as u32,
                    })
            })
            .collect();
        all.into_iter()
            .filter(|(t, _)| {
                t.output.iter().any(|o| o.script_pubkey == *script)
                    || t.input
                        .iter()
                        .any(|i| outputs_of.contains(&i.previous_output))
            })
            .collect()
    }

    fn find_tx(&self, txid: &Txid) -> Option<Transaction> {
        let chain = self.chain.lock().unwrap();
        chain
            .blocks()
            .iter()
            .flat_map(|b| b.txdata.iter())
            .chain(self.mempool.lock().unwrap().iter())
            .find(|t| t.compute_txid() == *txid)
            .cloned()
    }
}

fn scripthash(script: &ScriptBuf) -> String {
    let mut h = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    h.reverse();
    hex::encode(h)
}

// ---------------------------------------------------------------- HTTP ----

/// HTTP server: Esplora routes at `/` and Bitcoin Core JSON-RPC at `/rpc`.
pub struct FakeHttp {
    pub addr: SocketAddr,
    pub shared: Shared,
}

impl FakeHttp {
    pub fn start(shared: Shared) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s = shared.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let s = s.clone();
                std::thread::spawn(move || handle_http(conn, &s));
            }
        });
        FakeHttp { addr, shared }
    }

    pub fn esplora_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn rpc_url(&self) -> String {
        format!("http://{}/rpc", self.addr)
    }
}

fn handle_http(mut conn: TcpStream, s: &Shared) {
    // One request per connection; the response says `Connection: close`.
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
            return;
        };
        let (method, path) = (method.to_string(), path.to_string());
        let mut content_length = 0usize;
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).unwrap_or(0) == 0 {
                return;
            }
            if h.trim().is_empty() {
                break;
            }
            if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        let (status, ctype, out): (u16, &str, Vec<u8>) = match (method.as_str(), path.as_str()) {
            ("POST", "/rpc") => {
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let (status, v) = rpc(s, &req);
                (status, "application/json", serde_json::to_vec(&v).unwrap())
            }
            ("POST", "/tx") => {
                s.broadcasts.fetch_add(1, Ordering::SeqCst);
                // both knobs see every broadcast: the n-th count steps
                // down whether or not the next one is refused
                let refuse_next = s.refuse_next_tx.swap(false, Ordering::SeqCst);
                let refuse_nth = s.refuse_this();
                if refuse_next || refuse_nth {
                    (
                        400,
                        "text/plain",
                        b"sendrawtransaction RPC error: {\"code\":-26,\"message\":\"min relay fee not met\"}"
                            .to_vec(),
                    )
                } else {
                    let hex = String::from_utf8_lossy(&body).trim().to_string();
                    match hex::decode(&hex)
                        .ok()
                        .and_then(|b| deserialize::<Transaction>(&b).ok())
                    {
                        // like Bitcoin Core: a transaction already in the
                        // mempool is answered with its txid, not added twice;
                        // one already in a block is refused with -27
                        Some(tx) if s.already_known(&tx.compute_txid()) == Some(false) => {
                            (200, "text/plain", tx.compute_txid().to_string().into_bytes())
                        }
                        Some(tx) if s.already_known(&tx.compute_txid()) == Some(true) => (
                            400,
                            "text/plain",
                            b"sendrawtransaction RPC error: {\"code\":-27,\"message\":\"Transaction already in block chain\"}"
                                .to_vec(),
                        ),
                        Some(tx) if !s.inputs_known(&tx) => (
                            400,
                            "text/plain",
                            b"sendrawtransaction RPC error: {\"code\":-25,\"message\":\"bad-txns-inputs-missingorspent\"}"
                                .to_vec(),
                        ),
                        Some(tx)
                            if tx
                                .output
                                .iter()
                                .all(|o| o.value.to_sat() == 0 || o.value.to_sat() >= 294) =>
                        {
                            let txid = tx.compute_txid();
                            s.mempool.lock().unwrap().push(tx);
                            if s.accept_then_fail_next_tx.swap(false, Ordering::SeqCst) {
                                // taken, and the answer lost on the way back
                                (502, "text/plain", b"bad gateway".to_vec())
                            } else {
                                (200, "text/plain", txid.to_string().into_bytes())
                            }
                        }
                        Some(_) => (
                            400,
                            "text/plain",
                            b"sendrawtransaction RPC error: {\"code\":-26,\"message\":\"dust\"}"
                                .to_vec(),
                        ),
                        None => (400, "text/plain", b"bad tx".to_vec()),
                    }
                }
            }
            ("GET", p) => esplora(s, p),
            _ => (404, "text/plain", b"not found".to_vec()),
        };
        let header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            status,
            if status == 200 { "OK" } else { "Error" },
            ctype,
            out.len()
        );
        let _ = conn.write_all(header.as_bytes());
        let _ = conn.write_all(&out);
        let _ = conn.flush();
    }
}

/// The confirmed history of an address, newest first, 25 a page, paged by
/// the last txid seen (Esplora's `/address/:addr/txs/chain[/:last]`).
fn address_history(s: &Shared, addr: &str, after: Option<&str>) -> (u16, &'static str, Vec<u8>) {
    let script = addr
        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .map(|a| a.assume_checked().script_pubkey())
        .unwrap_or_default();
    let mut confirmed: Vec<(Transaction, u32)> = s
        .txs_touching(&script)
        .into_iter()
        .filter_map(|(t, h)| h.map(|h| (t, h)))
        .collect();
    confirmed.sort_by_key(|(_, h)| std::cmp::Reverse(*h));
    let skip = match after {
        Some(l) => confirmed
            .iter()
            .position(|(t, _)| t.compute_txid().to_string() == l)
            .map(|i| i + 1)
            .unwrap_or(confirmed.len()),
        None => 0,
    };
    let list: Vec<Value> = confirmed
        .iter()
        .skip(skip)
        .take(25)
        .map(|(t, h)| {
            json!({"txid": t.compute_txid().to_string(),
                   "status": {"confirmed": true, "block_height": h}})
        })
        .collect();
    (200, "application/json", serde_json::to_vec(&list).unwrap())
}

fn esplora(s: &Shared, path: &str) -> (u16, &'static str, Vec<u8>) {
    let chain = s.chain.lock().unwrap();
    let text = |t: String| (200u16, "text/plain", t.into_bytes());
    match path
        .trim_start_matches('/')
        .split('/')
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["blocks", "tip", "height"] => match chain.height() {
            Some(h) => text(h.to_string()),
            None => (404, "text/plain", b"no blocks".to_vec()),
        },
        ["blocks", "tip", "hash"] => match chain.tip() {
            Ok(t) => text(t.hash.to_string()),
            Err(_) => (404, "text/plain", b"no blocks".to_vec()),
        },
        ["block-height", h] => match h
            .parse::<u32>()
            .ok()
            .and_then(|h| chain.block_hash(h).ok().flatten())
        {
            Some(hash) => text(hash.to_string()),
            None => (404, "text/plain", b"Block not found".to_vec()),
        },
        ["block", hash, "raw"] => match hash.parse().ok().and_then(|h| chain.block(&h).ok()) {
            Some(b) => (200, "application/octet-stream", serialize(&b)),
            None => (404, "text/plain", b"Block not found".to_vec()),
        },
        // Esplora's address summary: the counts of confirmed and
        // unconfirmed transactions touching the address
        ["address", addr] => {
            drop(chain);
            let script = addr
                .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                .map(|a| a.assume_checked().script_pubkey())
                .unwrap_or_default();
            let all = s.txs_touching(&script);
            let confirmed = all.iter().filter(|(_, h)| h.is_some()).count();
            let unconfirmed = all.len() - confirmed;
            let v = json!({
                "address": addr,
                "chain_stats": {"tx_count": confirmed},
                "mempool_stats": {"tx_count": unconfirmed},
            });
            (200, "application/json", serde_json::to_vec(&v).unwrap())
        }
        ["address", addr, "utxo"] => {
            drop(chain);
            let script = addr
                .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                .map(|a| a.assume_checked().script_pubkey())
                .unwrap_or_default();
            let list: Vec<Value> = s
                .utxos(&script)
                .into_iter()
                .map(|(op, value, height)| {
                    json!({"txid": op.txid.to_string(), "vout": op.vout, "value": value,
                           "status": {"confirmed": height.is_some(), "block_height": height}})
                })
                .collect();
            (200, "application/json", serde_json::to_vec(&list).unwrap())
        }
        // the confirmed history, newest first, 25 a page, paged by the
        // last txid seen (Esplora's shape)
        ["address", addr, "txs", "chain"] => {
            drop(chain);
            address_history(s, addr, None)
        }
        ["address", addr, "txs", "chain", last] => {
            drop(chain);
            address_history(s, addr, Some(last))
        }
        ["address", addr, "txs", "mempool"] => {
            drop(chain);
            let script = addr
                .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                .map(|a| a.assume_checked().script_pubkey())
                .unwrap_or_default();
            let list: Vec<Value> = s
                .txs_touching(&script)
                .into_iter()
                .filter(|(_, h)| h.is_none())
                .map(|(t, _)| json!({"txid": t.compute_txid().to_string()}))
                .collect();
            (200, "application/json", serde_json::to_vec(&list).unwrap())
        }
        ["tx", txid, "outspend", vout] => {
            drop(chain);
            let op = txid
                .parse::<Txid>()
                .ok()
                .zip(vout.parse::<u32>().ok())
                .map(|(txid, vout)| OutPoint { txid, vout });
            let v = match op {
                Some(op) => {
                    let spender = {
                        let chain = s.chain.lock().unwrap();
                        let start = chain.start_height();
                        let mut found: Option<(Transaction, usize, Option<u32>)> = None;
                        for (i, b) in chain.blocks().iter().enumerate() {
                            for t in &b.txdata {
                                if let Some(vin) =
                                    t.input.iter().position(|i| i.previous_output == op)
                                {
                                    found = Some((t.clone(), vin, Some(start + i as u32)));
                                }
                            }
                        }
                        if found.is_none() {
                            for t in s.mempool.lock().unwrap().iter() {
                                if let Some(vin) =
                                    t.input.iter().position(|i| i.previous_output == op)
                                {
                                    found = Some((t.clone(), vin, None));
                                }
                            }
                        }
                        found
                    };
                    match spender {
                        Some((t, vin, h)) => {
                            json!({"spent": true, "txid": t.compute_txid().to_string(), "vin": vin,
                            "status": {"confirmed": h.is_some(), "block_height": h}})
                        }
                        None => json!({"spent": false}),
                    }
                }
                None => json!({"spent": false}),
            };
            (200, "application/json", serde_json::to_vec(&v).unwrap())
        }
        ["tx", txid, "hex"] => {
            drop(chain);
            match txid.parse::<Txid>().ok().and_then(|t| s.find_tx(&t)) {
                Some(tx) => text(hex::encode(serialize(&tx))),
                None => (404, "text/plain", b"Transaction not found".to_vec()),
            }
        }
        ["tx", txid, "status"] => {
            drop(chain);
            let v = txid
                .parse::<Txid>()
                .map(|t| s.tx_status(&t))
                .unwrap_or(json!({"confirmed": false}));
            (200, "application/json", serde_json::to_vec(&v).unwrap())
        }
        // what `sb serve` answers, over the mock chain
        ["light", "tip"] => match chain.tip() {
            Ok(t) => (
                200,
                "application/json",
                serde_json::to_vec(&json!({"height": t.height, "hash": t.hash.to_string()}))
                    .unwrap(),
            ),
            Err(_) => (
                404,
                "application/json",
                b"{\"error\":\"no blocks\"}".to_vec(),
            ),
        },
        ["light", "block", which] => {
            let id = if let Ok(h) = which.parse::<u32>() {
                chain.block_hash(h).ok().flatten().map(|hash| (h, hash))
            } else {
                which.parse().ok().and_then(|hash| {
                    chain
                        .blocks()
                        .iter()
                        .position(|b| b.block_hash() == hash)
                        .map(|i| (chain.start_height() + i as u32, hash))
                })
            };
            let Some((height, hash)) = id else {
                return (
                    404,
                    "application/json",
                    b"{\"error\":\"not replayed\"}".to_vec(),
                );
            };
            let block = chain.block(&hash).unwrap();
            let mut view = super::light::BlockView::from_block(
                super::super::carrier::CarrierMode::OpReturn,
                &PAPER_PREFIX,
                height,
                &block,
                None,
            );
            if s.light_omit.load(Ordering::SeqCst) {
                view = omit_last_carrier(&block, view);
            }
            if s.light_bogus_root.load(Ordering::SeqCst) {
                view.root_after = Some("00".repeat(32));
            }
            if s.light_wrong_hash.load(Ordering::SeqCst) {
                view.hash = block.header.prev_blockhash.to_string();
            }
            (200, "application/json", serde_json::to_vec(&view).unwrap())
        }
        ["light", "bad-json", ..] => (200, "application/json", b"{not json".to_vec()),
        _ => (404, "text/plain", b"not found".to_vec()),
    }
}

/// The block's view with its last carrier left out, proof and all, as a
/// censoring indexer would serve it.
fn omit_last_carrier(
    block: &bitcoin::Block,
    mut view: super::light::BlockView,
) -> super::light::BlockView {
    let Some(last) = view.carriers.pop() else {
        return view;
    };
    let txids: Vec<Txid> = block.txdata.iter().map(|t| t.compute_txid()).collect();
    let matches: Vec<bool> = block
        .txdata
        .iter()
        .enumerate()
        .map(|(i, t)| {
            i as u32 != last.index
                && super::light::is_carrier(
                    super::super::carrier::CarrierMode::OpReturn,
                    &PAPER_PREFIX,
                    t,
                )
        })
        .collect();
    view.merkle = if view.carriers.is_empty() {
        String::new()
    } else {
        hex::encode(serialize(
            &bitcoin::merkle_tree::PartialMerkleTree::from_txids(&txids, &matches),
        ))
    };
    view
}

fn rpc(s: &Shared, req: &Value) -> (u16, Value) {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let params = req
        .get("params")
        .and_then(|p| p.as_array())
        .cloned()
        .unwrap_or_default();
    let err = |code: i64, msg: &str| {
        (
            500u16,
            json!({"result": null, "error": {"code": code, "message": msg}, "id": id}),
        )
    };
    let ok = |v: Value| (200u16, json!({"result": v, "error": null, "id": id}));
    let chain = s.chain.lock().unwrap();
    match req.get("method").and_then(|m| m.as_str()) {
        Some("getblockcount") => match chain.height() {
            Some(h) => ok(json!(h)),
            None => err(-1, "no blocks"),
        },
        Some("getblockhash") => {
            let h = params.first().and_then(|v| v.as_u64()).unwrap_or(u64::MAX) as u32;
            if h == 4_000_000_000 {
                return err(-1, "simulated failure");
            }
            if h == 4_000_000_001 {
                return ok(json!("not-a-hash"));
            }
            match chain.block_hash(h).ok().flatten() {
                Some(hash) => ok(json!(hash.to_string())),
                None => err(-8, "Block height out of range"),
            }
        }
        Some("getblock") => {
            let hash = params
                .first()
                .and_then(|v| v.as_str())
                .and_then(|h| h.parse().ok());
            match hash.and_then(|h| chain.block(&h).ok()) {
                Some(b) => ok(json!(hex::encode(serialize(&b)))),
                None => err(-5, "Block not found"),
            }
        }
        Some("gettxout") => {
            drop(chain);
            // Core: null once the output is spent, in a block or (with the
            // third argument) in the mempool
            let op = params
                .first()
                .and_then(|v| v.as_str())
                .and_then(|t| t.parse::<Txid>().ok())
                .zip(params.get(1).and_then(|v| v.as_u64()))
                .map(|(txid, vout)| OutPoint {
                    txid,
                    vout: vout as u32,
                });
            let v = match op.and_then(|op| {
                s.find_tx(&op.txid)
                    .and_then(|t| t.output.get(op.vout as usize).cloned())
                    .map(|o| (op, o))
            }) {
                Some((op, o)) => {
                    let unspent = s.utxos(&o.script_pubkey).iter().any(|(u, _, _)| *u == op);
                    if unspent {
                        json!({"value": o.value.to_btc(), "scriptPubKey": {"hex": hex::encode(o.script_pubkey.as_bytes())}})
                    } else {
                        Value::Null
                    }
                }
                None => Value::Null,
            };
            ok(v)
        }
        Some("gettxspendingprevout") => {
            drop(chain);
            let asked = params
                .first()
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mempool = s.mempool.lock().unwrap();
            let answers: Vec<Value> = asked
                .iter()
                .map(|a| {
                    let op = a["txid"]
                        .as_str()
                        .and_then(|t| t.parse::<Txid>().ok())
                        .zip(a["vout"].as_u64())
                        .map(|(txid, vout)| OutPoint {
                            txid,
                            vout: vout as u32,
                        });
                    let spender = op.and_then(|op| {
                        mempool
                            .iter()
                            .find(|t| t.input.iter().any(|i| i.previous_output == op))
                            .map(|t| t.compute_txid().to_string())
                    });
                    match spender {
                        Some(txid) => {
                            json!({"txid": a["txid"], "vout": a["vout"], "spendingtxid": txid})
                        }
                        None => json!({"txid": a["txid"], "vout": a["vout"]}),
                    }
                })
                .collect();
            ok(Value::Array(answers))
        }
        Some("getrawtransaction") => {
            drop(chain);
            let txid = params
                .first()
                .and_then(|v| v.as_str())
                .and_then(|t| t.parse::<Txid>().ok());
            match txid.and_then(|t| s.find_tx(&t)) {
                Some(tx) => ok(json!(hex::encode(serialize(&tx)))),
                None => err(-5, "No such mempool or blockchain transaction"),
            }
        }
        Some("scantxoutset") => {
            drop(chain);
            // every `raw(...)` or `addr(...)` descriptor, like Core: each unspent names
            // its scriptPubKey so the caller can tell them apart
            let descs: Vec<String> = params
                .get(1)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let mut unspents: Vec<Value> = Vec::new();
            for desc in descs {
                let script = match desc.strip_prefix("raw(") {
                    Some(h) => hex::decode(h.trim_end_matches(')'))
                        .map(bitcoin::ScriptBuf::from_bytes)
                        .unwrap_or_default(),
                    None => desc
                        .trim_start_matches("addr(")
                        .trim_end_matches(')')
                        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                        .map(|a| a.assume_checked().script_pubkey())
                        .unwrap_or_default(),
                };
                unspents.extend(
                    s.utxos(&script)
                        .into_iter()
                        .filter(|(_, _, h)| h.is_some())
                        .map(|(op, value, h)| json!({"txid": op.txid.to_string(), "vout": op.vout, "scriptPubKey": hex::encode(script.as_bytes()), "amount": value as f64 / 1e8, "height": h})),
                );
            }
            ok(json!({"success": true, "unspents": unspents}))
        }
        Some("sendrawtransaction") => {
            drop(chain);
            s.broadcasts.fetch_add(1, Ordering::SeqCst);
            let hex = params.first().and_then(|v| v.as_str()).unwrap_or("");
            match hex::decode(hex)
                .ok()
                .and_then(|b| deserialize::<Transaction>(&b).ok())
            {
                Some(tx) if s.already_known(&tx.compute_txid()) == Some(false) => {
                    ok(json!(tx.compute_txid().to_string()))
                }
                Some(tx) if s.already_known(&tx.compute_txid()) == Some(true) => {
                    err(-27, "Transaction already in block chain")
                }
                Some(tx) if !s.inputs_known(&tx) => err(-25, "bad-txns-inputs-missingorspent"),
                Some(tx) => {
                    let txid = tx.compute_txid();
                    s.mempool.lock().unwrap().push(tx);
                    ok(json!(txid.to_string()))
                }
                None => err(-22, "TX decode failed"),
            }
        }
        Some("noresult") => (200, json!({"error": null, "id": id})),
        _ => err(-32601, "Method not found"),
    }
}

// ------------------------------------------------------------- Electrum ----

pub struct FakeElectrum {
    pub addr: SocketAddr,
    pub shared: Shared,
}

impl FakeElectrum {
    pub fn start(shared: Shared) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s = shared.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let s = s.clone();
                std::thread::spawn(move || handle_electrum(conn, &s));
            }
        });
        FakeElectrum { addr, shared }
    }

    pub fn url(&self) -> String {
        format!("tcp://{}", self.addr)
    }

    /// TLS variant with a fresh self-signed certificate; returns the server
    /// and the certificate's SHA-256 fingerprint (what a client would pin).
    pub fn start_tls(shared: Shared) -> (Self, [u8; 32]) {
        Self::start_tls_with(shared, false)
    }

    /// `tls12_only` restricts the server to TLS 1.2 (the client's TLS 1.2
    /// signature path is otherwise never taken).
    pub fn start_tls_with(shared: Shared, tls12_only: bool) -> (Self, [u8; 32]) {
        let certified = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let fingerprint = sha256::Hash::hash(cert_der.as_ref()).to_byte_array();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
        let builder = rustls::ServerConfig::builder_with_provider(StdArc::new(
            rustls::crypto::ring::default_provider(),
        ));
        let builder = if tls12_only {
            builder
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
        } else {
            builder.with_safe_default_protocol_versions().unwrap()
        };
        let config = builder
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .unwrap();
        let config = StdArc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s = shared.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let s = s.clone();
                let config = config.clone();
                std::thread::spawn(move || {
                    let tls = rustls::ServerConnection::new(config).unwrap();
                    handle_electrum(rustls::StreamOwned::new(tls, conn), &s);
                });
            }
        });
        (FakeElectrum { addr, shared }, fingerprint)
    }
}

fn handle_electrum<S: Read + Write>(conn: S, s: &Shared) {
    let mut reader = BufReader::new(conn);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        if s.drop_next.swap(false, Ordering::SeqCst) {
            return; // connection dropped without an answer
        }
        let req: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            Err(_) => return,
        };
        if req.is_array() && s.drop_next_batch.swap(false, Ordering::SeqCst) {
            return;
        }
        if s.notify_first.swap(false, Ordering::SeqCst) {
            let note = "{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.headers.subscribe\",\"params\":[{\"height\":0,\"hex\":\"\"}]}\n";
            if reader.get_mut().write_all(note.as_bytes()).is_err() {
                return;
            }
        }
        let resp = match req {
            Value::Array(items) => Value::Array(items.iter().map(|r| electrum_one(s, r)).collect()),
            other => electrum_one(s, &other),
        };
        let mut out = serde_json::to_string(&resp).unwrap();
        out.push('\n');
        if reader.get_mut().write_all(out.as_bytes()).is_err() {
            return;
        }
    }
}

fn electrum_one(s: &Shared, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let params = req
        .get("params")
        .and_then(|p| p.as_array())
        .cloned()
        .unwrap_or_default();
    let err = |msg: &str| json!({"jsonrpc": "2.0", "id": id, "error": {"code": 1, "message": msg}});
    let ok = |v: Value| json!({"jsonrpc": "2.0", "id": id, "result": v});
    let chain = s.chain.lock().unwrap();
    match req.get("method").and_then(|m| m.as_str()) {
        Some("server.version") => ok(json!(["fake-electrum", "1.4"])),
        Some("blockchain.headers.subscribe") => match chain.tip() {
            Ok(t) => {
                let b = chain.block(&t.hash).unwrap();
                ok(json!({"height": t.height, "hex": hex::encode(serialize(&b.header))}))
            }
            Err(_) => err("no blocks"),
        },
        Some("blockchain.block.header") => {
            let h = params.first().and_then(|v| v.as_u64()).unwrap_or(u64::MAX) as u32;
            match chain
                .block_hash(h)
                .ok()
                .flatten()
                .and_then(|hash| chain.block(&hash).ok())
            {
                Some(b) => ok(json!(hex::encode(serialize(&b.header)))),
                None => err("height out of range"),
            }
        }
        Some("blockchain.transaction.id_from_pos") => {
            let h = params.first().and_then(|v| v.as_u64()).unwrap_or(u64::MAX) as u32;
            let pos = params.get(1).and_then(|v| v.as_u64()).unwrap_or(u64::MAX) as usize;
            let block = chain
                .block_hash(h)
                .ok()
                .flatten()
                .and_then(|hash| chain.block(&hash).ok());
            match block {
                Some(b) => {
                    let n = if s.truncate.load(Ordering::SeqCst) {
                        b.txdata.len().saturating_sub(1)
                    } else {
                        b.txdata.len()
                    };
                    if s.endless.load(Ordering::SeqCst) {
                        ok(json!(
                            b.txdata[pos % b.txdata.len()].compute_txid().to_string()
                        ))
                    } else if pos < n {
                        ok(json!(b.txdata[pos].compute_txid().to_string()))
                    } else {
                        err("no tx at position")
                    }
                }
                None => err("height out of range"),
            }
        }
        Some("blockchain.transaction.get") => {
            drop(chain);
            let txid = params
                .first()
                .and_then(|v| v.as_str())
                .and_then(|t| t.parse::<Txid>().ok());
            match txid.and_then(|t| s.find_tx(&t)) {
                Some(tx) => ok(json!(hex::encode(serialize(&tx)))),
                None => err("No such mempool or blockchain transaction"),
            }
        }
        Some("blockchain.scripthash.get_history") => {
            drop(chain);
            let want = params
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let scripts: Vec<ScriptBuf> = {
                let chain = s.chain.lock().unwrap();
                chain
                    .blocks()
                    .iter()
                    .flat_map(|b| b.txdata.iter())
                    .chain(s.mempool.lock().unwrap().iter())
                    .flat_map(|t| t.output.iter().map(|o| o.script_pubkey.clone()))
                    .collect()
            };
            let list: Vec<Value> = scripts
                .iter()
                .find(|sc| scripthash(sc) == want)
                .map(|sc| {
                    s.txs_touching(sc)
                        .into_iter()
                        .map(|(t, h)| json!({"tx_hash": t.compute_txid().to_string(), "height": h.unwrap_or(0)}))
                        .collect()
                })
                .unwrap_or_default();
            ok(Value::Array(list))
        }
        Some("blockchain.scripthash.listunspent") => {
            drop(chain);
            let want = params
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            // find the script with that hash among every output we know
            let scripts: Vec<ScriptBuf> = {
                let chain = s.chain.lock().unwrap();
                chain
                    .blocks()
                    .iter()
                    .flat_map(|b| b.txdata.iter())
                    .chain(s.mempool.lock().unwrap().iter())
                    .flat_map(|t| t.output.iter().map(|o| o.script_pubkey.clone()))
                    .collect()
            };
            let list: Vec<Value> = scripts
                .iter()
                .find(|sc| scripthash(sc) == want)
                .map(|sc| {
                    s.utxos(sc)
                        .into_iter()
                        .map(|(op, value, h)| json!({"tx_hash": op.txid.to_string(), "tx_pos": op.vout, "height": h.unwrap_or(0), "value": value}))
                        .collect()
                })
                .unwrap_or_default();
            ok(Value::Array(list))
        }
        Some("blockchain.transaction.broadcast") => {
            drop(chain);
            let hex = params.first().and_then(|v| v.as_str()).unwrap_or("");
            match hex::decode(hex)
                .ok()
                .and_then(|b| deserialize::<Transaction>(&b).ok())
            {
                Some(tx) => {
                    let txid = tx.compute_txid();
                    s.mempool.lock().unwrap().push(tx);
                    ok(json!(txid.to_string()))
                }
                None => err("TX decode failed"),
            }
        }
        _ => err("unknown method"),
    }
}

/// An in-process SOCKS5 proxy (RFC 1928, no authentication, CONNECT by
/// name or address) that records every target it was asked to reach:
/// the test double for `crate::net` and `--proxy`.
pub struct FakeSocks {
    pub addr: SocketAddr,
    pub targets: Arc<Mutex<Vec<String>>>,
}

impl FakeSocks {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let t = targets.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut c) = conn else { continue };
                let t = t.clone();
                std::thread::spawn(move || {
                    let _ = serve_socks(&mut c, &t);
                });
            }
        });
        FakeSocks { addr, targets }
    }

    pub fn url(&self) -> String {
        format!("socks5://{}", self.addr)
    }
}

fn serve_socks(c: &mut TcpStream, targets: &Mutex<Vec<String>>) -> std::io::Result<()> {
    let mut greeting = [0u8; 2];
    c.read_exact(&mut greeting)?;
    let mut methods = vec![0u8; greeting[1] as usize];
    c.read_exact(&mut methods)?;
    c.write_all(&[5, 0])?;
    let mut head = [0u8; 4];
    c.read_exact(&mut head)?;
    let host = match head[3] {
        1 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a)?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            c.read_exact(&mut l)?;
            let mut n = vec![0u8; l[0] as usize];
            c.read_exact(&mut n)?;
            String::from_utf8_lossy(&n).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            c.read_exact(&mut a)?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return Ok(()),
    };
    let mut p = [0u8; 2];
    c.read_exact(&mut p)?;
    let port = u16::from_be_bytes(p);
    targets.lock().unwrap().push(format!("{host}:{port}"));
    let mut up = match TcpStream::connect((host.as_str(), port)) {
        Ok(s) => s,
        Err(_) => {
            c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Ok(());
        }
    };
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let mut c2 = c.try_clone()?;
    let mut up2 = up.try_clone()?;
    let pump = std::thread::spawn(move || {
        let _ = std::io::copy(&mut c2, &mut up2);
        let _ = up2.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut up, c);
    let _ = c.shutdown(std::net::Shutdown::Write);
    let _ = pump.join();
    Ok(())
}
