//! An in-memory chain for tests: push blocks of transactions, reorganise.

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::blockdata::script::{Builder, ScriptBuf};
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, Sequence, Transaction, TxIn, TxMerkleNode,
    TxOut, Witness,
};

use super::{BlockId, ChainError, ChainSource};
use crate::carrier::{carrier_output, memo_output};

#[derive(Clone, Debug)]
pub struct MockChain {
    start_height: u32,
    blocks: Vec<Block>,
}

fn coinbase(height: u32, salt: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new()
                .push_int(height as i64)
                .push_int(salt as i64)
                .into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_0000_0000),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

fn fake_input(nonce: u32) -> TxIn {
    TxIn {
        previous_output: OutPoint::null(),
        script_sig: Builder::new().push_int(nonce as i64).into_script(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

/// A reveal transaction carrying `envelope` in its witness
/// (`docs/WITNESS-CARRIER.md`), with a placeholder signature and control
/// block: the mock chain validates nothing.
pub fn carrier_tx_witness(envelope: &[u8], nonce: u32, outputs: Vec<TxOut>) -> Transaction {
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    let key = Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[0x42u8; 32]).unwrap(),
    )
    .x_only_public_key()
    .0;
    let script = crate::carrier::envelope_tapscript(envelope, &key);
    let mut w = Witness::new();
    w.push([1u8; 64]);
    w.push(script.as_bytes());
    w.push([0xc0u8; 33]);
    let mut input = fake_input(nonce);
    input.script_sig = ScriptBuf::new();
    input.witness = w;
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![input],
        output: outputs,
    }
}

/// [`carrier_tx_witness`] under the drafted rules' head: a 48-byte key,
/// `OP_CHECKSHRINCS`, a placeholder 548-byte signature and the one-byte
/// control block; the mock chain validates nothing.
pub fn carrier_tx_witness_shrincs(envelope: &[u8], nonce: u32, outputs: Vec<TxOut>) -> Transaction {
    let key = [0x42u8; sb_shrincs::PUBLIC_KEY_SIZE];
    let script = crate::carrier::envelope_tapscript_shrincs(envelope, &key);
    let mut w = Witness::new();
    w.push([1u8; 548]);
    w.push(script.as_bytes());
    w.push([0xc1u8]);
    let mut input = fake_input(nonce);
    input.script_sig = ScriptBuf::new();
    input.witness = w;
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![input],
        output: outputs,
    }
}

/// [`carrier_tx_witness_shrincs`] under the Waystone drafts: the leaf's
/// head is `<0x40 ‖ key> OP_CHECKSIG`, the control block `0xc2`, the
/// signature 549 bytes with its hash-type byte.
pub fn carrier_tx_witness_wayscript(
    envelope: &[u8],
    nonce: u32,
    outputs: Vec<TxOut>,
) -> Transaction {
    let key = [0x42u8; sb_shrincs::PUBLIC_KEY_SIZE];
    let script = crate::carrier::envelope_tapscript_wayscript(envelope, &key);
    let mut w = Witness::new();
    w.push([1u8; 549]);
    w.push(script.as_bytes());
    w.push([0xc2u8]);
    let mut input = fake_input(nonce);
    input.script_sig = ScriptBuf::new();
    input.witness = w;
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![input],
        output: outputs,
    }
}

/// A transaction whose only output is the carrier for `envelope`; `nonce`
/// makes repeated publications of the same envelope distinct transactions.
pub fn carrier_tx(envelope: &[u8], nonce: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![fake_input(nonce)],
        output: vec![carrier_output(envelope)],
    }
}

/// A carrier with an `sbx` memo in a second OP_RETURN.
pub fn carrier_tx_with_memo(envelope: &[u8], memo: &[u8], nonce: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![fake_input(nonce)],
        output: vec![carrier_output(envelope), memo_output(memo)],
    }
}

/// A mint carrier: pays `value` to `vault` and carries `envelope`.
pub fn mint_tx(envelope: &[u8], vault: &ScriptBuf, value: u64, nonce: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![fake_input(nonce)],
        output: vec![
            TxOut {
                value: Amount::from_sat(value),
                script_pubkey: vault.clone(),
            },
            carrier_output(envelope),
        ],
    }
}

impl MockChain {
    /// An empty chain whose first block will have height `start_height`.
    pub fn new(start_height: u32) -> Self {
        MockChain {
            start_height,
            blocks: Vec::new(),
        }
    }

    /// Every block, lowest height first.
    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn start_height(&self) -> u32 {
        self.start_height
    }

    pub fn height(&self) -> Option<u32> {
        if self.blocks.is_empty() {
            None
        } else {
            Some(self.start_height + self.blocks.len() as u32 - 1)
        }
    }

    /// Append a block with the given transactions (a coinbase is prepended).
    /// `salt` changes the block hash for otherwise identical blocks (reorg tests).
    pub fn push_block_salted(&mut self, txs: Vec<Transaction>, salt: u32) -> BlockId {
        let height = self.start_height + self.blocks.len() as u32;
        let prev_blockhash = self
            .blocks
            .last()
            .map(|b| b.block_hash())
            .unwrap_or_else(BlockHash::all_zeros);
        let mut txdata = vec![coinbase(height, salt)];
        txdata.extend(txs);
        let mut block = Block {
            header: Header {
                version: BlockVersion::TWO,
                prev_blockhash,
                merkle_root: TxMerkleNode::all_zeros(),
                time: height,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: salt,
            },
            txdata,
        };
        // the coinbase commits to the witnesses (BIP 141), as a real one does
        let witness_root = block.witness_root().expect("non-empty");
        let commitment = Block::compute_witness_commitment(&witness_root, &[0u8; 32]);
        let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        script.extend_from_slice(commitment.as_byte_array());
        block.txdata[0].output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(script),
        });
        block.txdata[0].input[0].witness = Witness::from_slice(&[[0u8; 32]]);
        block.header.merkle_root = block.compute_merkle_root().expect("non-empty");
        let id = BlockId {
            height,
            hash: block.block_hash(),
        };
        self.blocks.push(block);
        id
    }

    pub fn push_block(&mut self, txs: Vec<Transaction>) -> BlockId {
        self.push_block_salted(txs, 0)
    }

    /// Drop every block above `height` (then push replacements).
    pub fn reorg_to(&mut self, height: u32) {
        let keep = (height + 1).saturating_sub(self.start_height) as usize;
        self.blocks.truncate(keep);
    }
}

impl ChainSource for MockChain {
    fn tip(&self) -> Result<BlockId, ChainError> {
        let b = self
            .blocks
            .last()
            .ok_or_else(|| ChainError::NotFound("empty chain".into()))?;
        Ok(BlockId {
            height: self.height().unwrap(),
            hash: b.block_hash(),
        })
    }

    fn block_hash(&self, height: u32) -> Result<Option<BlockHash>, ChainError> {
        if height < self.start_height {
            return Ok(None);
        }
        Ok(self
            .blocks
            .get((height - self.start_height) as usize)
            .map(|b| b.block_hash()))
    }

    fn block(&self, hash: &BlockHash) -> Result<Block, ChainError> {
        self.blocks
            .iter()
            .find(|b| b.block_hash() == *hash)
            .cloned()
            .ok_or_else(|| ChainError::NotFound(hash.to_string()))
    }
}
