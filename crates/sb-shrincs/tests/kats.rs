//! The crate against the reference implementation's answers
//! (`tests/data/kats.json`, made by `tests/data/gen_kats.py`): keys from
//! seeds, every signature byte for byte, the stateless half, the refusal
//! where the reference falls through, and the branch's sighash.

use bitcoin::consensus::deserialize;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use sb_shrincs::{Error, Key, Structure, script, sighash, verify};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
struct Kats {
    reference: String,
    ctx: String,
    keys: Vec<KeyVec>,
    signatures: Vec<SigVec>,
    exhausted: Vec<Exhausted>,
    sighash: Sighash,
}

#[derive(Deserialize)]
struct KeyVec {
    name: String,
    depth: u8,
    seed: String,
    pk: String,
}

#[derive(Deserialize)]
struct SigVec {
    key: String,
    counter: Option<u64>,
    msg: String,
    sig: String,
}

#[derive(Deserialize)]
struct Exhausted {
    key: String,
    counter: u64,
    reference_len: usize,
    reference_indicator: u8,
}

#[derive(Deserialize)]
struct Sighash {
    tx_hex: String,
    prevouts: Vec<Prevout>,
    inputs: Vec<InputVec>,
}

#[derive(Deserialize)]
struct Prevout {
    value: u64,
    spk: String,
}

#[derive(Deserialize)]
struct InputVec {
    index: usize,
    key: String,
    leaf: String,
    leaf_hash: String,
    msg: String,
}

fn load() -> Kats {
    serde_json::from_str(include_str!("data/kats.json")).expect("kats.json")
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

fn keys(k: &Kats) -> HashMap<String, Key> {
    k.keys
        .iter()
        .map(|v| {
            let seed: [u8; 48] = h(&v.seed).try_into().unwrap();
            let key = Key::from_seed(&seed, Structure::unbalanced(v.depth).unwrap()).unwrap();
            assert_eq!(hex::encode(key.public()), v.pk, "public key of {}", v.name);
            (v.name.clone(), key)
        })
        .collect()
}

#[test]
fn keys_and_signatures_match_the_reference_byte_for_byte() {
    let k = load();
    assert!(!k.reference.is_empty());
    assert_eq!(k.ctx.as_bytes(), sb_shrincs::CTX);
    let keys = keys(&k);
    assert_eq!(keys.len(), 3);
    let mut stateful = 0;
    let mut stateless = 0;
    for v in &k.signatures {
        let key = &keys[&v.key];
        let msg = h(&v.msg);
        let want = h(&v.sig);
        let got = match v.counter {
            Some(c) => {
                stateful += 1;
                key.sign_stateful(&msg, c).unwrap()
            }
            None => {
                stateless += 1;
                key.sign_stateless(&msg, None).unwrap()
            }
        };
        assert_eq!(got, want, "{} at counter {:?}", v.key, v.counter);
        assert!(verify(key.public(), &msg, &want));
        assert!(!verify(key.public(), &[0u8; 32], &want));
        match v.counter {
            Some(c) => {
                let d = sb_shrincs::leaf_depth(&want).unwrap();
                let (lo, hi) = sb_shrincs::counters_of_depth(key.structure(), d).unwrap();
                assert!(lo <= c && c <= hi);
            }
            None => assert_eq!(sb_shrincs::leaf_depth(&want), None),
        }
    }
    assert_eq!((stateful, stateless), (16 + 2 + 4, 3));
}

#[test]
fn where_the_reference_falls_through_this_crate_refuses() {
    let k = load();
    let keys = keys(&k);
    for e in &k.exhausted {
        assert_eq!((e.reference_len, e.reference_indicator), (5777, 255));
        let key = &keys[&e.key];
        assert_eq!(e.counter, key.structure().leaves());
        assert_eq!(
            key.sign_stateful(b"anything", e.counter),
            Err(Error::Exhausted {
                counter: e.counter,
                leaves: e.counter
            })
        );
    }
}

#[test]
fn the_branch_s_sighash_and_scripts_match_the_prototype() {
    let k = load();
    let keys = keys(&k);
    let tx: Transaction = deserialize(&h(&k.sighash.tx_hex)).unwrap();
    let prevouts: Vec<TxOut> = k
        .sighash
        .prevouts
        .iter()
        .map(|p| TxOut {
            value: Amount::from_sat(p.value),
            script_pubkey: ScriptBuf::from_bytes(h(&p.spk)),
        })
        .collect();
    assert_eq!(k.sighash.inputs.len(), 2);
    for i in &k.sighash.inputs {
        let key = &keys[&i.key];
        let leaf = script::leaf(key.public());
        assert_eq!(hex::encode(leaf.as_bytes()), i.leaf);
        let lh = script::tapleaf_hash(&leaf);
        assert_eq!(hex::encode(lh), i.leaf_hash);
        assert_eq!(
            script::single_leaf_output(key.public()),
            prevouts[i.index].script_pubkey
        );
        let msg = sighash::script_path(&tx, i.index, &prevouts, &lh);
        assert_eq!(hex::encode(msg), i.msg, "sighash of input {}", i.index);
        // and a signature over it spends the input, as the node would check
        let sig = key.sign_stateful(&msg, 0).unwrap();
        assert!(verify(key.public(), &msg, &sig));
        let w = script::witness(&[], &sig, &leaf, &script::control_block(&[]));
        let (sig_back, leaf_back) = script::leaf_of_witness(&w).unwrap();
        assert_eq!((sig_back, leaf_back), (sig, leaf));
    }
}
