//! A wallet flow of variant A against the indexer and a mock chain: a mint
//! is found, spent to another wallet with change, both sides see it, the
//! file round-trips encrypted, and a reorganisation triggers a rescan.

use std::collections::HashSet;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use ff::Field;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use sb_common::carrier::{CarrierMode, carrier_output};
use sb_common::chain::mock::MockChain;
use sba_circuit::TransferParams;
use sba_core::address::Network;
use sba_core::envelope::MintEnvelope;
use sba_core::keys::{Seed, WalletKeys};
use sba_core::note::NotePlaintext;
use sba_indexer::{Deployment, DevBoundary, Indexer, ReplayState};
use sba_primitives::Fp;
use sba_wallet::{PaidPayout, Wallet, anchor_for};

const ACTIVATION: u32 = 10;

fn vault() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![
        0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    ])
}

fn tx(outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: outputs,
    }
}

#[test]
fn mint_pay_change_persist_reorg() {
    let dir = std::env::temp_dir().join(format!("sba-wallet-flow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut rng = ChaCha20Rng::from_seed([3u8; 32]);
    let params = TransferParams::build().unwrap();
    let deployment = Deployment {
        profile: sba_core::PROFILE_VERSION.into(),
        family: sba_core::FAMILY.into(),
        name: "flow-a".into(),
        network: Network::Regtest,
        activation_height: ACTIVATION,
        const_salt: Deployment::derive_const_salt("flow-a"),
        transfer_k: sba_circuit::K,
        transfer_vk_id: params.vk_id(),
        window_w: 100,
        k_min: 1,
        anchor_depth: 3,
        boundary: Some(DevBoundary {
            vault_script_hex: hex::encode(vault().as_bytes()),
            operator_address: None,
        }),
        carrier: CarrierMode::OpReturn,
        replay_pin: None,
    };
    let salt_fp = deployment.const_salt_fp();
    let mut idx = Indexer::new(
        deployment.clone(),
        deployment.verifier().unwrap(),
        ReplayState::new(),
    );
    let mut alice = Wallet::from_seed(Seed([1u8; 32]), Network::Regtest, "flow-a");
    let mut bob = Wallet::from_seed(Seed([2u8; 32]), Network::Regtest, "flow-a");
    let mut chain = MockChain::new(ACTIVATION);

    // block 10: mint 5000 to alice; blocks 11-12 empty
    let a0 = alice.default_address();
    let mint = MintEnvelope {
        note: NotePlaintext {
            value: 5000,
            d: a0.d,
            rseed: Fp::random(&mut rng),
        },
        pk_d: a0.pk_d,
    };
    chain.push_block(vec![tx(vec![
        carrier_output(&mint.to_bytes()),
        TxOut {
            value: Amount::from_sat(5000),
            script_pubkey: vault(),
        },
    ])]);
    chain.push_block(vec![]);
    chain.push_block(vec![]);
    idx.sync(&chain).unwrap();
    assert_eq!(
        alice
            .scan(&salt_fp, &idx.state.events, &idx.state.nullifiers)
            .unwrap(),
        1
    );
    assert_eq!(alice.balance(), 5000);
    assert_eq!(
        bob.scan(&salt_fp, &idx.state.events, &idx.state.nullifiers)
            .unwrap(),
        0
    );

    // alice pays bob 2000, anchored by the wallet policy
    let tip = idx.state.last_height().unwrap();
    let h_anchor = anchor_for(tip, sba_wallet::K_WALLET);
    let size = idx.state.size_at(h_anchor).unwrap();
    let built = alice
        .build_send(
            &params,
            &deployment.const_salt,
            &idx.state.tree,
            h_anchor,
            size,
            bob.default_address(),
            2000,
            &mut rng,
        )
        .unwrap();
    assert_eq!(
        alice.balance(),
        0,
        "the input is locked while the transfer is pending"
    );
    chain.push_block(vec![tx(vec![carrier_output(&built.envelope.to_bytes())])]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(r.accepted, 1);
    alice
        .scan(&salt_fp, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    bob.scan(&salt_fp, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    assert_eq!(alice.balance(), 3000);
    assert_eq!(bob.balance(), 2000);
    assert_eq!(alice.sent.len(), 2);
    assert!(alice.sent.iter().any(|s| s.is_change && s.value == 3000));
    assert!(alice.sent.iter().any(|s| !s.is_change && s.value == 2000));
    assert_eq!(
        alice.notes.iter().filter(|n| n.spent_at.is_some()).count(),
        1
    );

    // the encrypted file round-trips; wrong passphrase refused
    let path = dir.join("alice.json");
    alice.set_passphrase("pw", &mut rng).unwrap();
    alice.save(&path).unwrap();
    assert!(matches!(
        Wallet::load(&path, None),
        Err(sba_wallet::WalletError::PassphraseRequired)
    ));
    assert!(matches!(
        Wallet::load(&path, Some("no")),
        Err(sba_wallet::WalletError::WrongPassphrase)
    ));
    let back = Wallet::load(&path, Some("pw")).unwrap();
    assert_eq!(back.balance(), 3000);
    assert_eq!(back.notes, alice.notes);
    assert_eq!(back.sent, alice.sent);
    assert!(back.is_encrypted());

    // reorg drops the payment block: alice's note is unspent again, bob has nothing
    chain.reorg_to(ACTIVATION + 2);
    chain.push_block(vec![]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(r.rolled_back_to, Some(ACTIVATION + 2));
    alice
        .scan(&salt_fp, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    bob.scan(&salt_fp, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    assert_eq!(alice.balance(), 5000);
    assert_eq!(bob.balance(), 0);
    assert!(alice.sent.is_empty());

    // alice redeems 1500 to a script: a burn, the change back to her; the
    // operator pays it once it is k_min deep
    let tip = idx.state.last_height().unwrap();
    let h_anchor = anchor_for(tip, sba_wallet::K_WALLET);
    let size = idx.state.size_at(h_anchor).unwrap();
    let script = [vec![0x00, 0x14], vec![7u8; 20]].concat();
    let wd = alice
        .build_withdraw(
            &params,
            &deployment.const_salt,
            &idx.state.tree,
            h_anchor,
            size,
            1500,
            &script,
            &mut rng,
        )
        .unwrap();
    assert_eq!(wd.statement.v_burn, 1500);
    assert_eq!(alice.balance(), 0, "the input is locked");
    chain.push_block(vec![tx(vec![carrier_output(&wd.envelope.to_bytes())])]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 0),
        "{:?}",
        idx.state.rejections
    );
    alice
        .scan(&salt_fp, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    assert_eq!(alice.balance(), 3500);
    let supply = idx.state.supply();
    assert_eq!(
        (supply.minted, supply.burned, supply.net()),
        (5000, 1500, 3500)
    );
    let mut operator = Wallet::from_seed(Seed([9u8; 32]), Network::Regtest, "flow-a");
    let tip = idx.state.last_height().unwrap();
    let none = HashSet::new();
    assert!(
        operator
            .pending_payouts(&idx.state.events, &none, tip, 1)
            .is_empty()
    );
    let pending = operator.pending_payouts(&idx.state.events, &none, tip + 1, 1);
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (pending[0].amount, &pending[0].script_pubkey),
        (1500, &script)
    );
    // the vault ledger (docs/BOUNDARY.md, "Supply"): the mint's 5000 on the
    // vault, the pool at 3500, backed, one burn owed
    let backing = idx.state.backing(tip);
    assert_eq!(
        (
            backing.vault,
            backing.supply,
            backing.breaches,
            backing.overdue
        ),
        (5000, 3500, 0, 0)
    );
    assert!(backing.halt().is_none() && backing.covers(1500, 0) && !backing.covers(1501, 0));
    // the operator pays from the vault: 1500 to the script, 3400 back, 100 fee
    let mint_txid = bitcoin::Txid::from_byte_array(idx.state.events[0].txid);
    let burn_h_body = idx.state.events.last().unwrap().h_body;
    let release = spend(
        vec![(mint_txid, 1)],
        vec![
            (ScriptBuf::from_bytes(script.clone()), 1500),
            (vault(), 3400),
        ],
    );
    let release_txid = release.compute_txid();
    chain.push_block(vec![release]);
    idx.sync(&chain).unwrap();
    let tip = idx.state.last_height().unwrap();
    let sp = idx.state.vault.spends.last().unwrap();
    assert_eq!(
        (
            sp.taken,
            sp.returned,
            sp.unaccounted,
            sp.fee(),
            sp.released.len()
        ),
        (5000, 3400, 0, 100, 1)
    );
    assert_eq!(sp.released[0].h_body, burn_h_body);
    assert!(idx.state.vault.is_released(&burn_h_body));
    let backing = idx.state.backing(tip);
    assert_eq!((backing.vault, backing.supply), (3400, 3500));
    assert!(!backing.backed(), "the fee came out of the vault's cover");
    assert!(backing.halt().is_some());
    // released on the chain: nothing pending whatever the operator's file says
    assert!(
        operator
            .pending_payouts(&idx.state.events, &idx.state.vault.released(), tip + 1, 1)
            .is_empty()
    );
    operator.record_payout(
        &pending[0],
        Some(PaidPayout {
            txid: release_txid.to_string(),
            outflow: 1600,
            tx_hex: String::new(),
        }),
    );
    assert_eq!(operator.in_flight(&idx.state.vault.confirmed_spends()), 0);
    assert_eq!(operator.in_flight(&HashSet::new()), 1600);
    assert!(
        operator
            .pending_payouts(&idx.state.events, &none, tip + 1, 1)
            .is_empty()
    );
    // a funding of the vault restores the cover
    chain.push_block(vec![tx(vec![TxOut {
        value: Amount::from_sat(1000),
        script_pubkey: vault(),
    }])]);
    idx.sync(&chain).unwrap();
    let backing = idx.state.backing(idx.state.last_height().unwrap());
    assert_eq!((backing.vault, backing.supply), (4400, 3500));
    assert!(backing.halt().is_none());
    // the burn and the ledger survive persistence and a fresh replay
    let reloaded = ReplayState::from_json(&idx.state.to_json()).unwrap();
    assert_eq!(reloaded, idx.state);
    assert_eq!(reloaded.vault, idx.state.vault);

    // selection errors
    assert!(matches!(
        bob.select_inputs(1, idx.state.tree.size()),
        Err(sba_wallet::WalletError::Insufficient { have: 0, need: 1 })
    ));
    assert!(matches!(
        alice.select_inputs(3600, idx.state.tree.size()),
        Err(sba_wallet::WalletError::Insufficient { .. })
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key whose diversifier 0 is invalid has its default address at a
/// later index; the first fresh address must still be another one.
#[test]
fn a_fresh_address_is_never_the_default_one() {
    let seed = (0u8..=255)
        .find(|s| {
            WalletKeys::from_seed(&Seed([*s; 32]))
                .ivk
                .address_at(0)
                .is_none()
        })
        .expect("about half of all diversifiers are invalid");
    let mut w = Wallet::from_seed(Seed([seed; 32]), Network::Regtest, "flow");
    let (i0, _) = w.keys.ivk.find_address(0);
    assert!(i0 >= 1);
    let (i, fresh) = w.new_address();
    assert!(i > i0);
    assert_ne!(fresh, w.default_address());
}

/// A transaction spending `inputs` into `outputs` (the mock chain checks no
/// signature).
fn spend(inputs: Vec<(bitcoin::Txid, u32)>, outputs: Vec<(ScriptBuf, u64)>) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: inputs
            .into_iter()
            .map(|(txid, vout)| bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(txid, vout),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            })
            .collect(),
        output: outputs
            .into_iter()
            .map(|(script_pubkey, v)| TxOut {
                value: Amount::from_sat(v),
                script_pubkey,
            })
            .collect(),
    }
}
