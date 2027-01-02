//! The output and the witness under the branch's rules: a P2MR output
//! (BIP 360: witness version 2, a 32-byte Merkle root of tapleaf hashes,
//! no key path) over leaves of `<48-byte key> OP_CHECKSHRINCS`, spent with
//! `[signature, leaf script, control block]` where the control block is one
//! byte, the leaf version with the parity bit, followed by the Merkle path
//! and no internal key.

use bitcoin::blockdata::script::PushBytesBuf;
use bitcoin::opcodes::Opcode;
use bitcoin::{Address, Script, ScriptBuf, Witness, WitnessProgram, WitnessVersion};
use sha2::{Digest, Sha256};

use crate::PUBLIC_KEY_SIZE;

/// The branch's opcode: the signature and the 48-byte key on the stack,
/// the sighash under `bitcoin/tapscript` as the message.
pub const OP_CHECKSHRINCS: u8 = 0xd2;

/// The leaf version the branch verifies the opcode under.
pub const LEAF_VERSION: u8 = 0xc0;

/// `key_version` in the sighash's extension: the branch's value for a
/// SHRINCS key.
pub const KEY_VERSION: u8 = 0x03;

/// `SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ data)`.
pub fn tagged(tag: &str, data: &[u8]) -> [u8; 32] {
    let t = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(data);
    h.finalize().into()
}

/// `<pk> OP_CHECKSHRINCS`, 50 bytes.
pub fn leaf(pk: &[u8; PUBLIC_KEY_SIZE]) -> ScriptBuf {
    let push = PushBytesBuf::try_from(pk.to_vec()).expect("48 bytes push");
    bitcoin::blockdata::script::Builder::new()
        .push_slice(push)
        .push_opcode(Opcode::from(OP_CHECKSHRINCS))
        .into_script()
}

/// BIP 341's tapleaf hash of `script` under [`LEAF_VERSION`].
pub fn tapleaf_hash(script: &Script) -> [u8; 32] {
    let mut data = vec![LEAF_VERSION];
    data.extend_from_slice(compact_size(script.len() as u64).as_slice());
    data.extend_from_slice(script.as_bytes());
    tagged("TapLeaf", &data)
}

/// BIP 341's branch of two nodes, the lesser first.
pub fn tapbranch(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(lo);
    data[32..].copy_from_slice(hi);
    tagged("TapBranch", &data)
}

/// The P2MR output script of a Merkle root: `OP_2 <32 bytes>`.
pub fn p2mr(root: &[u8; 32]) -> ScriptBuf {
    ScriptBuf::new_witness_program(&program(root))
}

/// The output's address, bech32m with the network's prefix.
pub fn p2mr_address(root: &[u8; 32], network: bitcoin::Network) -> Address {
    Address::from_witness_program(program(root), network)
}

fn program(root: &[u8; 32]) -> WitnessProgram {
    WitnessProgram::new(WitnessVersion::V2, root).expect("32 bytes is a valid program")
}

/// The output of one leaf: its tapleaf hash is the root (the vault's
/// script, §5.1k: `<key> OP_CHECKSHRINCS` alone, no key path).
pub fn single_leaf_output(pk: &[u8; PUBLIC_KEY_SIZE]) -> ScriptBuf {
    p2mr(&tapleaf_hash(&leaf(pk)))
}

/// Is `spk` a P2MR output, and of which root?
pub fn p2mr_root(spk: &Script) -> Option<[u8; 32]> {
    let b = spk.as_bytes();
    if b.len() == 34 && b[0] == 0x52 && b[1] == 0x20 {
        Some(b[2..].try_into().expect("32 bytes"))
    } else {
        None
    }
}

/// The control block of a leaf: the leaf version with the parity bit set
/// (the branch takes it so; there is no internal key whose parity it would
/// be), then the Merkle path from the leaf up.
pub fn control_block(path: &[[u8; 32]]) -> Vec<u8> {
    let mut c = vec![LEAF_VERSION | 1];
    for h in path {
        c.extend_from_slice(h);
    }
    c
}

/// The witness of a script-path spend: `[signature, leaf, control block]`,
/// with any stack elements the leaf consumes before it reaches the
/// signature placed above the signature (`above`, in stack order: the
/// first is the lowest, the last is what the leaf's first opcode sees).
/// The prototype's claim is `[sig, preimage, leaf, control]`.
pub fn witness(above: &[&[u8]], sig: &[u8], leaf: &Script, control: &[u8]) -> Witness {
    let mut items: Vec<&[u8]> = vec![sig];
    items.extend_from_slice(above);
    items.push(leaf.as_bytes());
    items.push(control);
    Witness::from_slice(&items)
}

/// The signature and the leaf of a script-path witness of the branch's
/// shape (`[sig, (what the leaf consumes above it,) leaf, control]`):
/// the signature is the first element in every shape [`witness`] makes,
/// the leaf the second to last; `None` if the control block is not the
/// branch's, a witness with an annex included: the last element is taken
/// as the control block. What a reader of the chain uses to tell which
/// script a spend used and which leaf of the key signed it; a reader of a
/// spend that may carry an annex takes the script with
/// `sb_common::carrier::tapscript_of`.
pub fn leaf_of_witness(w: &Witness) -> Option<(Vec<u8>, ScriptBuf)> {
    if w.len() < 3 {
        return None;
    }
    let control = w.nth(w.len() - 1)?;
    if control.is_empty() || (control.len() - 1) % 32 != 0 || control[0] & 0xfe != LEAF_VERSION {
        return None;
    }
    let script = ScriptBuf::from_bytes(w.nth(w.len() - 2)?.to_vec());
    Some((w.nth(0)?.to_vec(), script))
}

pub(crate) fn compact_size(n: u64) -> Vec<u8> {
    match n {
        0..=252 => vec![n as u8],
        253..=0xffff => {
            let mut v = vec![0xfd];
            v.extend_from_slice(&(n as u16).to_le_bytes());
            v
        }
        0x1_0000..=0xffff_ffff => {
            let mut v = vec![0xfe];
            v.extend_from_slice(&(n as u32).to_le_bytes());
            v
        }
        _ => {
            let mut v = vec![0xff];
            v.extend_from_slice(&n.to_le_bytes());
            v
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_leaf_the_output_and_the_witness_have_the_branch_s_shape() {
        let pk = [0xabu8; 48];
        let l = leaf(&pk);
        assert_eq!(l.len(), 50);
        assert_eq!(l.as_bytes()[0], 0x30);
        assert_eq!(l.as_bytes()[49], OP_CHECKSHRINCS);
        let spk = single_leaf_output(&pk);
        assert_eq!(spk.len(), 34);
        assert_eq!(&spk.as_bytes()[..2], &[0x52, 0x20]);
        assert_eq!(p2mr_root(&spk), Some(tapleaf_hash(&l)));
        assert_eq!(p2mr_root(&ScriptBuf::from_bytes(vec![0x51, 0x20])), None);
        let addr = p2mr_address(&tapleaf_hash(&l), bitcoin::Network::Regtest);
        assert!(addr.to_string().starts_with("bcrt1z"), "{addr}");
        assert_eq!(addr.script_pubkey(), spk);
        let w = witness(&[], &[9u8; 548], &l, &control_block(&[]));
        assert_eq!(w.len(), 3);
        assert_eq!(w.nth(2), Some(&[LEAF_VERSION | 1][..]));
        let (sig, script) = leaf_of_witness(&w).unwrap();
        assert_eq!((sig.len(), script), (548, l.clone()));
        // two leaves: the sibling in the control block, the root their branch
        let other = tapleaf_hash(&leaf(&[0xcdu8; 48]));
        let root = tapbranch(&tapleaf_hash(&l), &other);
        assert_eq!(root, tapbranch(&other, &tapleaf_hash(&l)));
        let w2 = witness(&[b"preimage"], &[9u8; 548], &l, &control_block(&[other]));
        assert_eq!(w2.len(), 4);
        // the signature first, the element the leaf consumes above it; the
        // reader finds the signature, not that element, in the longer shape
        assert_eq!(w2[0], [9u8; 548]);
        assert_eq!(w2[1], *b"preimage");
        assert_eq!(
            leaf_of_witness(&w2).unwrap(),
            ([9u8; 548].to_vec(), l.clone())
        );
        assert_eq!(p2mr_root(&p2mr(&root)), Some(root));
    }

    #[test]
    fn compact_sizes() {
        assert_eq!(compact_size(50), vec![50]);
        assert_eq!(compact_size(253), vec![0xfd, 0xfd, 0]);
        assert_eq!(compact_size(0x1_0000), vec![0xfe, 0, 0, 1, 0]);
    }
}
