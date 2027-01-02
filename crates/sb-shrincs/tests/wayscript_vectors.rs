//! The Wayscript rules of `sb_shrincs::wayscript` against another
//! implementation's spends: `tests/data/wayscript_shrincs_vectors.json`
//! holds the entries of `src/test/data/wayscript_spends.json` of the
//! Bitcoin Core branch `waystone` of `bitcoin-2050/bitcoin-core` (commit
//! 2d8a60db1f08255ab24e9f81c14f205df49c7bd4, 1 January 2027, MIT) whose every signature is of key type
//! `0x40`, SHRINCS alone, made by that branch's Python reference
//! (`test/functional/test_framework/wayscript.py`), plus one refused entry.
//! For each: the message this crate computes equals the file's, its hash
//! too, and the SHRINCS signature in the witness, made by a third
//! implementation of BIP 363, is accepted by the pinned `shrincs` crate
//! under the context `bitcoin0`; the refused entry (a signature over the
//! BIP 342 message) is refused.

use bitcoin::consensus::deserialize;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use sb_shrincs::wayscript;
use serde::Deserialize;

#[derive(Deserialize)]
struct File {
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    name: String,
    valid: bool,
    input: usize,
    tx: String,
    spent_outputs: Vec<Spent>,
    signature_messages: Option<Vec<Message>>,
}

#[derive(Deserialize)]
struct Spent {
    amount: u64,
    script_pubkey: String,
}

#[derive(Deserialize)]
struct Message {
    public_key: String,
    hash_type: u8,
    message: String,
    hash: String,
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[test]
fn the_third_party_spends() {
    let file: File =
        serde_json::from_str(include_str!("data/wayscript_shrincs_vectors.json")).unwrap();
    assert_eq!(file.entries.len(), 6);
    let mut checked_valid = 0;
    let mut checked_refused = 0;
    for e in &file.entries {
        let tx: Transaction = deserialize(&hex::decode(&e.tx).unwrap()).unwrap();
        let prevouts: Vec<TxOut> = e
            .spent_outputs
            .iter()
            .map(|s| TxOut {
                value: Amount::from_sat(s.amount),
                script_pubkey: ScriptBuf::from_bytes(hex::decode(&s.script_pubkey).unwrap()),
            })
            .collect();
        let w = &tx.input[e.input].witness;
        let control = w.last().unwrap();
        assert_eq!(control[0], wayscript::LEAF_VERSION, "{}", e.name);
        let script = ScriptBuf::from_bytes(w.nth(w.len() - 2).unwrap().to_vec());
        let leaf_hash = wayscript::tapleaf_hash(&script);
        let path = &control[1..];
        // the signature: the one large element of the initial stack (a
        // SHRINCS signature is at least 548 bytes; nothing else here is)
        let large: Vec<&[u8]> = (0..w.len() - 2)
            .map(|i| w.nth(i).unwrap())
            .filter(|x| x.len() > 520)
            .collect();
        assert_eq!(large.len(), 1, "{}", e.name);
        let sig = large[0];
        if e.valid {
            let msgs = e.signature_messages.as_ref().unwrap();
            assert_eq!(msgs.len(), 1, "{}", e.name);
            let m = &msgs[0];
            assert_eq!(m.hash_type, wayscript::SIGHASH_ALL);
            let pubkey = hex::decode(&m.public_key).unwrap();
            assert_eq!(pubkey.len(), wayscript::PUBKEY_SIZE);
            let ours =
                wayscript::signature_message(&tx, e.input, &prevouts, &leaf_hash, path, &pubkey);
            assert_eq!(hex::encode(&ours), m.message, "message of {}", e.name);
            let h = wayscript::sighash(&tx, e.input, &prevouts, &leaf_hash, path, &pubkey);
            assert_eq!(h, hex32(&m.hash), "hash of {}", e.name);
            assert!(
                wayscript::verify(&pubkey, &h, sig),
                "signature of {}",
                e.name
            );
            // another message, another key type, no hash-type byte: refused
            let mut other = h;
            other[0] ^= 1;
            assert!(!wayscript::verify(&pubkey, &other, sig));
            let mut pk2 = pubkey.clone();
            pk2[0] = 0x42;
            assert!(!wayscript::verify(&pk2, &h, sig));
            assert!(!wayscript::verify(&pubkey, &h, &sig[..sig.len() - 1]));
            checked_valid += 1;
        } else {
            // the refused entry: the key is the leaf's push; the message is
            // Wayscript's, which this signature (over BIP 342's) is not of
            let pubkey = script.as_bytes()[1..1 + wayscript::PUBKEY_SIZE].to_vec();
            assert_eq!(pubkey[0], wayscript::KEY_TYPE_SHRINCS);
            let h = wayscript::sighash(&tx, e.input, &prevouts, &leaf_hash, path, &pubkey);
            assert!(
                !wayscript::verify(&pubkey, &h, sig),
                "{} must be refused",
                e.name
            );
            checked_refused += 1;
        }
    }
    assert_eq!((checked_valid, checked_refused), (5, 1));
}
