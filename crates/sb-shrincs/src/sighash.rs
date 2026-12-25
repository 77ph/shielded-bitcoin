//! The message a SHRINCS signature signs under the branch: BIP 341's
//! script-path signature message with BIP 342's extension, hash type
//! `SIGHASH_DEFAULT` (so no hash-type byte follows the signature), no
//! annex, the leaf's tapleaf hash, `key_version` [`KEY_VERSION`] and no
//! `OP_CODESEPARATOR` (`0xffffffff`). The `bitcoin` crate's own taproot
//! sighash fixes `key_version` at 0, hence this function
//! (`experiments/shrincs-reveal/reveal_check.py`, `sighash_script_path`).

use bitcoin::consensus::Encodable;
use bitcoin::{Transaction, TxOut};
use sha2::{Digest, Sha256};

use crate::script::{KEY_VERSION, tagged};

/// The signature message of input `index` of `tx`, whose inputs spend
/// `prevouts` (one per input, in order), through the leaf with `leaf_hash`.
///
/// # Panics
///
/// If `prevouts` has not one entry per input or `index` is out of range.
pub fn script_path(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    leaf_hash: &[u8; 32],
) -> [u8; 32] {
    assert_eq!(prevouts.len(), tx.input.len(), "one prevout per input");
    assert!(index < tx.input.len(), "input index");
    let mut m = Vec::with_capacity(220);
    m.push(0u8); // epoch
    m.push(0u8); // hash type: default
    m.extend_from_slice(&tx.version.0.to_le_bytes());
    m.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    m.extend_from_slice(&sha_of(
        tx.input.iter().map(|i| encoded(&i.previous_output)),
    ));
    m.extend_from_slice(&sha_of(
        prevouts
            .iter()
            .map(|p| p.value.to_sat().to_le_bytes().to_vec()),
    ));
    m.extend_from_slice(&sha_of(prevouts.iter().map(|p| encoded(&p.script_pubkey))));
    m.extend_from_slice(&sha_of(
        tx.input.iter().map(|i| i.sequence.0.to_le_bytes().to_vec()),
    ));
    m.extend_from_slice(&sha_of(tx.output.iter().map(encoded)));
    m.push(2u8); // spend type: ext_flag 1 (script path), no annex
    m.extend_from_slice(&(index as u32).to_le_bytes());
    m.extend_from_slice(leaf_hash);
    m.push(KEY_VERSION);
    m.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    tagged("TapSighash", &m)
}

fn encoded<T: Encodable>(t: &T) -> Vec<u8> {
    let mut v = Vec::new();
    t.consensus_encode(&mut v).expect("vec");
    v
}

fn sha_of<I: Iterator<Item = Vec<u8>>>(parts: I) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
