//! The output and the witness under the Waystone drafts of 30 December 2026
//! (`BitcoinWaystone/bips`: bip-waystone at
//! f471883ebea23c1e34f819443d942920bb8dba96, bip-wayscript at
//! 4e627caf9271a343999ce7711e1ddbca647cccdd; `docs/POST-QUANTUM.md`
//! §5.1m): the same P2MR output as
//! [`crate::script`] (BIP 360's form, which Waystone keeps), but the leaf is
//! a Wayscript leaf, version `0xc2`, of `<key type ‖ key> OP_CHECKSIG`, and
//! the signature is a SHRINCS signature under the context `bitcoin0` over
//! Wayscript's message, followed by an explicit hash-type byte.
//!
//! What differs from the branch's rules of [`crate::script`] and
//! [`crate::sighash`], item by item, is in `docs/WITNESS-CARRIER.md` §10.
//! Under Waystone a leaf of version `0xc0` or `0xc1` is *undefined* and
//! passes with no script run: a commit built by [`crate::script`] would be
//! anyone's to spend on a network of these rules, so a deployment picks one
//! set of rules and a node of the other sees nothing of its reveals.

use bitcoin::blockdata::script::{Builder, PushBytesBuf};
use bitcoin::consensus::Encodable;
use bitcoin::opcodes::all::OP_CHECKSIG;
use bitcoin::{Address, Script, ScriptBuf, Transaction, TxOut, Witness};
use sha2::{Digest, Sha256};

use crate::script::{p2mr, p2mr_address, tagged};
use crate::{Error, Key, PUBLIC_KEY_SIZE};

/// The leaf version of Wayscript.
pub const LEAF_VERSION: u8 = 0xc2;
/// The key-type bit of a SHRINCS key; the key type of a key with that
/// component alone.
pub const KEY_TYPE_SHRINCS: u8 = 0x40;
/// The context string a SHRINCS component signs under.
pub const CTX: &[u8] = b"bitcoin0";
/// The hash type of a signature over the whole transaction, the only one
/// this module makes; Wayscript allows no `SIGHASH_DEFAULT`.
pub const SIGHASH_ALL: u8 = 0x01;
/// The largest element of the initial stack.
pub const MAX_ELEMENT: usize = 6_000;
/// A public key of key type [`KEY_TYPE_SHRINCS`]: the type byte and the key.
pub const PUBKEY_SIZE: usize = 1 + PUBLIC_KEY_SIZE;
/// The annex marker (BIP 341).
const ANNEX_TAG: u8 = 0x50;

/// `0x40 ‖ key`, 49 bytes.
pub fn pubkey(pk: &[u8; PUBLIC_KEY_SIZE]) -> [u8; PUBKEY_SIZE] {
    let mut p = [0u8; PUBKEY_SIZE];
    p[0] = KEY_TYPE_SHRINCS;
    p[1..].copy_from_slice(pk);
    p
}

/// The 48-byte key of a public key of type [`KEY_TYPE_SHRINCS`], if that is
/// what the bytes are.
pub fn key_of_pubkey(pubkey: &[u8]) -> Option<[u8; PUBLIC_KEY_SIZE]> {
    if pubkey.len() != PUBKEY_SIZE || pubkey[0] != KEY_TYPE_SHRINCS {
        return None;
    }
    let mut k = [0u8; PUBLIC_KEY_SIZE];
    k.copy_from_slice(&pubkey[1..]);
    Some(k)
}

/// `<0x40 ‖ key> OP_CHECKSIG`, 51 bytes.
pub fn leaf(pk: &[u8; PUBLIC_KEY_SIZE]) -> ScriptBuf {
    let push = PushBytesBuf::try_from(pubkey(pk).to_vec()).expect("49 bytes push");
    Builder::new()
        .push_slice(push)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

fn compact_size(n: u64) -> Vec<u8> {
    let mut v = Vec::new();
    bitcoin::VarInt(n).consensus_encode(&mut v).expect("vec");
    v
}

/// The tapleaf hash of `script` under [`LEAF_VERSION`].
pub fn tapleaf_hash(script: &Script) -> [u8; 32] {
    let mut data = vec![LEAF_VERSION];
    data.extend_from_slice(&compact_size(script.len() as u64));
    data.extend_from_slice(script.as_bytes());
    tagged("TapLeaf", &data)
}

/// The control block of a leaf: the leaf version byte, which in P2MR is
/// the whole byte (no parity bit), then the Merkle path from the leaf up.
pub fn control_block(path: &[[u8; 32]]) -> Vec<u8> {
    let mut c = vec![LEAF_VERSION];
    for h in path {
        c.extend_from_slice(h);
    }
    c
}

/// The output of one leaf: its tapleaf hash is the root.
pub fn single_leaf_output(pk: &[u8; PUBLIC_KEY_SIZE]) -> ScriptBuf {
    p2mr(&tapleaf_hash(&leaf(pk)))
}

/// The address of one leaf's output.
pub fn single_leaf_address(pk: &[u8; PUBLIC_KEY_SIZE], network: bitcoin::Network) -> Address {
    p2mr_address(&tapleaf_hash(&leaf(pk)), network)
}

/// The witness of a script-path spend, `[signature, leaf, control block]`
/// (as [`crate::script::witness`], for this leaf version).
pub fn witness(sig: &[u8], leaf: &Script, control: &[u8]) -> Witness {
    Witness::from_slice(&[sig, leaf.as_bytes(), control])
}

fn encoded<T: Encodable>(t: &T) -> Vec<u8> {
    let mut v = Vec::new();
    t.consensus_encode(&mut v).expect("vec");
    v
}

fn sha_of<I: IntoIterator<Item = Vec<u8>>>(items: I) -> [u8; 32] {
    let mut h = Sha256::new();
    for i in items {
        h.update(&i);
    }
    h.finalize().into()
}

/// The annex of input `i` as Wayscript defines it: the input spends a
/// P2MR output and its witness has at least two elements, the last of
/// which starts with `0x50`. Inputs of other output types have none.
fn annex_of(tx: &Transaction, prevouts: &[TxOut], i: usize) -> Option<Vec<u8>> {
    crate::script::p2mr_root(&prevouts[i].script_pubkey)?;
    let w = &tx.input[i].witness;
    if w.len() < 2 {
        return None;
    }
    let last = w.last()?;
    (last.first() == Some(&ANNEX_TAG)).then(|| last.to_vec())
}

/// Wayscript's signature message for input `index` of `tx` (the bytes
/// before the tagged hash), hash type [`SIGHASH_ALL`], the signature
/// opcode at `codesep_pos` `0xffffffff`: BIP 341's script-path message
/// with the epoch `0x01`, `sha_annexes` after `sha_sequences`, and the
/// extension `leaf_path_hash ‖ pubkey ‖ codesep_pos`, where
/// `leaf_path_hash = hash_TapLeafPath(leaf hash ‖ Merkle path)`.
///
/// # Panics
///
/// If `prevouts` has not one entry per input or `index` is out of range.
pub fn signature_message(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    leaf_hash: &[u8; 32],
    merkle_path: &[u8],
    pubkey: &[u8],
) -> Vec<u8> {
    assert_eq!(prevouts.len(), tx.input.len(), "one prevout per input");
    assert!(index < tx.input.len(), "input index");
    let annexes: Vec<Option<Vec<u8>>> = (0..tx.input.len())
        .map(|i| annex_of(tx, prevouts, i))
        .collect();
    let mut m = Vec::with_capacity(300);
    m.push(SIGHASH_ALL);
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
    m.extend_from_slice(&sha_of(annexes.iter().map(|a| {
        let a = a.as_deref().unwrap_or(&[]);
        let mut v = compact_size(a.len() as u64);
        v.extend_from_slice(a);
        v
    })));
    m.extend_from_slice(&sha_of(tx.output.iter().map(encoded)));
    m.push(2 + u8::from(annexes[index].is_some()));
    m.extend_from_slice(&(index as u32).to_le_bytes());
    let mut lp = leaf_hash.to_vec();
    lp.extend_from_slice(merkle_path);
    m.extend_from_slice(&tagged("TapLeafPath", &lp));
    m.extend_from_slice(pubkey);
    m.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    m
}

/// What a signature signs: `hash_TapSighash(0x01 ‖ message)`.
pub fn sighash(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    leaf_hash: &[u8; 32],
    merkle_path: &[u8],
    pubkey: &[u8],
) -> [u8; 32] {
    let mut data = vec![0x01u8];
    data.extend_from_slice(&signature_message(
        tx,
        index,
        prevouts,
        leaf_hash,
        merkle_path,
        pubkey,
    ));
    tagged("TapSighash", &data)
}

/// The signature element of a spend of a single-leaf output of `key`'s
/// leaf `counter`: the SHRINCS signature over `msg` under [`CTX`], then
/// the hash-type byte [`SIGHASH_ALL`].
pub fn sign_stateful(key: &Key, msg: &[u8; 32], counter: u64) -> Result<Vec<u8>, Error> {
    let mut sig = key.sign_stateful_in(msg, counter, CTX)?;
    sig.push(SIGHASH_ALL);
    Ok(sig)
}

/// The same with the key's stateless half.
pub fn sign_stateless(
    key: &Key,
    msg: &[u8; 32],
    rand: Option<&[u8; 16]>,
) -> Result<Vec<u8>, Error> {
    let mut sig = key.sign_stateless_in(msg, rand, CTX)?;
    sig.push(SIGHASH_ALL);
    Ok(sig)
}

/// Is `sig` (with its hash-type byte) a valid signature of `msg` under
/// the 49-byte `pubkey`, as a Wayscript check of a key with the SHRINCS
/// component alone decides it: the key type must be [`KEY_TYPE_SHRINCS`],
/// the hash type [`SIGHASH_ALL`] (the message is computed for that one),
/// and the rest a SHRINCS signature under [`CTX`].
pub fn verify(pubkey: &[u8], msg: &[u8; 32], sig: &[u8]) -> bool {
    let Some(pk) = key_of_pubkey(pubkey) else {
        return false;
    };
    let Some((&hash_type, body)) = sig.split_last() else {
        return false;
    };
    if hash_type != SIGHASH_ALL || sig.len() > MAX_ELEMENT {
        return false;
    }
    crate::verify_in(&pk, msg, body, CTX)
}

/// The signature and the leaf of a script-path witness of this module's
/// shape (`[sig, leaf, control]`, the control block of [`LEAF_VERSION`]);
/// `None` otherwise, a witness with an annex included: the last element is
/// taken as the control block. A reader of a spend that may carry an annex
/// takes the script with `sb_common::carrier::tapscript_of`.
pub fn leaf_of_witness(w: &Witness) -> Option<(Vec<u8>, ScriptBuf)> {
    if w.len() < 3 {
        return None;
    }
    let control = w.last()?;
    if control.is_empty() || (control.len() - 1) % 32 != 0 || control[0] != LEAF_VERSION {
        return None;
    }
    let script = ScriptBuf::from_bytes(w.nth(w.len() - 2)?.to_vec());
    Some((w.nth(0)?.to_vec(), script))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Structure;

    fn key() -> Key {
        Key::derive(&[7u8; 32], "test/wayscript", Structure::carrier()).unwrap()
    }

    #[test]
    fn leaf_and_output_shape() {
        let k = key();
        let l = leaf(k.public());
        assert_eq!(l.len(), 51);
        assert_eq!(l.as_bytes()[0], 49);
        assert_eq!(l.as_bytes()[1], KEY_TYPE_SHRINCS);
        assert_eq!(*l.as_bytes().last().unwrap(), 0xac);
        let out = single_leaf_output(k.public());
        assert_eq!(out.as_bytes()[..2], [0x52, 0x20]);
        assert_eq!(control_block(&[]), vec![0xc2]);
        assert_eq!(key_of_pubkey(&pubkey(k.public())), Some(*k.public()));
        assert_eq!(key_of_pubkey(&[0x41u8; 49]), None);
    }

    #[test]
    fn a_signature_under_the_branch_context_is_refused_here_and_the_reverse() {
        let k = key();
        let msg = [9u8; 32];
        let pk = pubkey(k.public());
        let ours = sign_stateful(&k, &msg, 0).unwrap();
        assert!(verify(&pk, &msg, &ours));
        assert!(!verify(&pk, &[8u8; 32], &ours));
        // the branch's context, same key, same message: not a Wayscript signature
        let mut other = k.sign_stateful(&msg, 0).unwrap();
        other.push(SIGHASH_ALL);
        assert!(!verify(&pk, &msg, &other));
        // and a Wayscript signature is not the branch's
        assert!(!crate::verify(k.public(), &msg, &ours[..ours.len() - 1]));
        // no hash-type byte, or another one: refused
        assert!(!verify(&pk, &msg, &ours[..ours.len() - 1]));
        let mut def = ours.clone();
        *def.last_mut().unwrap() = 0x00;
        assert!(!verify(&pk, &msg, &def));
        // stateless half, 5 778 bytes with its hash type, under the cap
        let big = sign_stateless(&k, &msg, None).unwrap();
        assert_eq!(big.len(), crate::STATELESS_SIGNATURE_SIZE + 1);
        assert!(big.len() <= MAX_ELEMENT);
        assert!(verify(&pk, &msg, &big));
    }
}
