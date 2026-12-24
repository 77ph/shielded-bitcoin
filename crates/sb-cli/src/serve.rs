//! The indexer API behind `sb serve`: what a verified-sync client
//! (`--chain light:<url>`) reads. `GET /tip` replays to the chain tip and
//! answers with it; `GET /block/<height>` and `GET /block/<hash>` answer
//! with the block's carrier candidates, their partial merkle tree and the
//! replayed root after the block (`sb_indexer::chain::light::BlockView`).
//! The server fetches the full block from its own chain source on demand.

use std::net::TcpListener;

use anyhow::Result;
use bitcoin::BlockHash;
use bitcoin::hashes::Hash;
use serde_json::{Value, json};

use sb_indexer::chain::light::BlockView;
use sb_indexer::{ChainSource, Indexer, StateStore};

pub struct Server {
    pub indexer: Indexer,
    pub store: Box<dyn StateStore>,
    pub chain: Box<dyn ChainSource>,
    /// Proven blocks (`sb prove-batches`), served at `/batches/<height>`.
    pub batches: Option<std::path::PathBuf>,
}

impl Server {
    /// Serve until `max_requests` requests were answered (`None`: forever).
    pub fn serve(&mut self, listener: TcpListener, max_requests: Option<u32>) -> Result<()> {
        crate::http::serve(
            listener,
            max_requests,
            || false,
            |method, path, _, _| self.handle(method, path),
        )
    }

    fn handle(&mut self, method: &str, path: &str) -> (u16, Value) {
        if method != "GET" {
            return (404, json!({"error": "not found"}));
        }
        if let Some(h) = path.strip_prefix("/batches/") {
            return self.batch(h);
        }
        match path.strip_prefix("/block/") {
            Some(rest) => self.block(rest),
            None if path == "/tip" => self.tip(),
            None => (404, json!({"error": "not found"})),
        }
    }

    /// A proven block, as `sb prove-batches` wrote it, and only while it
    /// is the active block at that height: after a reorganisation the
    /// file describes an orphaned block until the prover rewrites it, and
    /// a client must not see it (it would roll back on its own, but
    /// there is no reason to hand it stale data first).
    fn batch(&self, which: &str) -> (u16, Value) {
        let Ok(height) = which.parse::<u32>() else {
            return (400, json!({"error": "height expected"}));
        };
        let Some(dir) = &self.batches else {
            return (404, json!({"error": "no proven blocks"}));
        };
        let v = match std::fs::read_to_string(dir.join(format!("{height}.json"))) {
            Ok(text) => match serde_json::from_str::<Value>(&text) {
                Ok(v) => v,
                Err(e) => return (500, json!({"error": format!("proven block {height}: {e}")})),
            },
            Err(_) => return (404, json!({"error": "not proven"})),
        };
        let active = match self.chain.block_hash(height) {
            Ok(h) => h.map(|h| h.to_string()),
            Err(e) => return (500, json!({"error": format!("chain: {e}")})),
        };
        match (active, v.get("hash").and_then(Value::as_str)) {
            (Some(a), Some(f)) if a == f => (200, v),
            (None, _) => (404, json!({"error": "above the chain tip"})),
            _ => (
                404,
                json!({"error": format!("proven block {height} is not the active block (reorganised, not yet re-proven)")}),
            ),
        }
    }

    fn tip(&mut self) -> (u16, Value) {
        if let Err(e) = self
            .indexer
            .sync_with(self.chain.as_ref(), Some(self.store.as_mut()))
        {
            return (500, json!({"error": format!("sync: {e}")}));
        }
        match self.indexer.state.blocks.last() {
            Some(cp) => (
                200,
                json!({"height": cp.height, "hash": cp.hash.to_string()}),
            ),
            None => (404, json!({"error": "nothing replayed yet"})),
        }
    }

    fn block(&mut self, which: &str) -> (u16, Value) {
        let cp = if let Ok(h) = which.parse::<u32>() {
            self.indexer.state.blocks.iter().find(|cp| cp.height == h)
        } else if let Ok(hash) = which.parse::<BlockHash>() {
            self.indexer.state.blocks.iter().find(|cp| cp.hash == hash)
        } else {
            return (400, json!({"error": "height or block hash expected"}));
        };
        let Some(cp) = cp.cloned() else {
            return (404, json!({"error": "not replayed"}));
        };
        let block = match self.chain.block(&cp.hash) {
            Ok(b) => b,
            Err(e) => return (500, json!({"error": format!("chain: {e}")})),
        };
        if block.block_hash() != cp.hash {
            return (500, json!({"error": "chain source returned another block"}));
        }
        let root = self
            .indexer
            .root_at(cp.height)
            .map(|r| hex::encode(sb_primitives::encoding::fr_to_bytes(&r)));
        // the vault's successions of this block go with the carriers: a
        // light replay follows the chain of scripts from them
        // (docs/BOUNDARY.md, "Supply")
        let successions: Vec<bitcoin::Txid> = self
            .indexer
            .state
            .vault
            .spends
            .iter()
            .filter(|s| s.height == cp.height && s.next_script.is_some())
            .map(|s| bitcoin::Txid::from_byte_array(s.txid))
            .collect();
        let view = BlockView::from_block_with(
            self.indexer.deployment.carrier,
            &sb_core::envelope::CANDIDATE_PREFIX,
            cp.height,
            &block,
            root,
            &successions,
        );
        (200, serde_json::to_value(view).unwrap_or(Value::Null))
    }
}
