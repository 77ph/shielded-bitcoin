//! Mint → private payment → change, through the stateful wallet, with
//! persistence and a reorganisation-triggered rescan.

use std::collections::HashSet;

use ark_ff::UniformRand;
use bitcoin::ScriptBuf;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use sb_circuit::{TransferParams, TransferVerifier, vk_sha256};
use sb_core::address::Network;
use sb_core::envelope::MintEnvelope;
use sb_core::event::EventKind;
use sb_core::keys::Seed;
use sb_core::note::NotePlaintext;
use sb_indexer::chain::mock::{MockChain, carrier_tx, mint_tx};
use sb_indexer::deployment::DevBoundary;
use sb_indexer::{Deployment, Indexer, ReplayState, Setup};
use sb_primitives::Fr;
use sb_wallet::{K_WALLET, PaidPayout, Wallet, WalletError, anchor_for};

const ACTIVATION: u32 = 1000;

#[test]
fn mint_pay_change_persist_reorg() {
    let mut rng = ChaCha20Rng::from_seed([3u8; 32]);
    let params = TransferParams::insecure_setup(&[0u8; 32]).unwrap();
    let vault = ScriptBuf::from_bytes(vec![0x51]);
    let deployment = Deployment {
        profile: sb_core::PROFILE_VERSION.into(),
        name: "mock-boundary".into(),
        network: Network::Regtest,
        activation_height: ACTIVATION,
        const_salt: Deployment::derive_const_salt("mock-boundary"),
        transfer_vk_sha256: vk_sha256(params.vk()),
        setup: Setup::InsecureSeed { seed: [0u8; 32] },
        window_w: 100,
        anchor_depth: 3,
        batch: None,
        k_min: 1,
        boundary: Some(DevBoundary {
            vault_script_hex: "51".into(),
            operator_address: None,
            vault_scheme: None,
        }),
        swap: None,
        carrier: Default::default(),
    };
    let salt = deployment.const_salt_fr();
    let mut idx = Indexer::new(
        deployment.clone(),
        TransferVerifier::new(params.vk().clone()),
        ReplayState::new(),
    );
    let mut alice = Wallet::from_seed(Seed([1u8; 32]), Network::Regtest, "mock-boundary");
    let mut bob = Wallet::from_seed(Seed([2u8; 32]), Network::Regtest, "mock-boundary");
    let mut operator = Wallet::from_seed(Seed([9u8; 32]), Network::Regtest, "mock-boundary");
    let alice_addr = alice.default_address();
    let (_, bob_addr) = bob.new_address();

    // Block 1000: mint 1000 sat to Alice; a mint with the wrong vault amount
    // and one to an unknown deployment-less indexer are rejected.
    let mut chain = MockChain::new(ACTIVATION);
    let mint = MintEnvelope {
        note: NotePlaintext {
            value: 1000,
            d: alice_addr.d,
            rseed: Fr::rand(&mut rng),
        },
        pk_d: alice_addr.pk_d,
    };
    let bad = MintEnvelope {
        note: NotePlaintext {
            value: 500,
            d: alice_addr.d,
            rseed: Fr::rand(&mut rng),
        },
        pk_d: alice_addr.pk_d,
    };
    chain.push_block(vec![
        mint_tx(&mint.to_bytes(), &vault, 1000, 1),
        mint_tx(&bad.to_bytes(), &vault, 499, 2),
    ]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 1),
        "{:?}",
        idx.state.rejections
    );
    assert!(idx.state.rejections[0].reason.contains("vault"));
    assert_eq!(idx.state.tree.size(), 1);

    let mut no_boundary = Indexer::new(
        Deployment {
            boundary: None,
            ..deployment.clone()
        },
        TransferVerifier::new(params.vk().clone()),
        ReplayState::new(),
    );
    no_boundary.sync(&chain).unwrap();
    assert_eq!(no_boundary.state.events.len(), 0);
    assert!(
        no_boundary
            .state
            .rejections
            .iter()
            .all(|r| r.reason.contains("no boundary"))
    );

    assert_eq!(
        alice
            .scan(&salt, &idx.state.events, &idx.state.nullifiers)
            .unwrap(),
        1
    );
    assert_eq!(alice.balance(), 1000);
    assert_eq!(
        bob.scan(&salt, &idx.state.events, &idx.state.nullifiers)
            .unwrap(),
        0
    );

    // Two more blocks so K_wallet = 3 allows anchoring at 1000.
    chain.push_block(vec![]);
    chain.push_block(vec![]);
    idx.sync(&chain).unwrap();
    let tip = idx.state.last_height().unwrap();
    let h_anchor = anchor_for(tip, K_WALLET);
    assert_eq!(h_anchor, ACTIVATION);
    let size = idx.state.size_at(h_anchor).unwrap();
    assert_eq!(size, 1);

    // Alice pays Bob 600 with 400 change.
    assert!(matches!(
        alice.select_inputs(1001, size),
        Err(WalletError::Insufficient { .. })
    ));
    let built = alice
        .build_send(
            &params,
            &deployment.const_salt,
            &idx.state.tree,
            h_anchor,
            size,
            bob_addr,
            600,
            &mut rng,
        )
        .unwrap();
    assert_eq!(alice.balance(), 0, "inputs are locked while pending");
    chain.push_block(vec![carrier_tx(&built.envelope.to_bytes(), 3)]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 0),
        "{:?}",
        idx.state.rejections
    );

    assert_eq!(
        alice
            .scan(&salt, &idx.state.events, &idx.state.nullifiers)
            .unwrap(),
        1
    );
    assert_eq!(alice.balance(), 400);
    assert_eq!(
        alice.notes.iter().filter(|n| n.spent_at.is_some()).count(),
        1
    );
    assert_eq!(alice.sent.len(), 2);
    assert_eq!(alice.sent.iter().filter(|s| s.is_change).count(), 1);
    assert_eq!(alice.sent.iter().find(|s| !s.is_change).unwrap().value, 600);
    assert_eq!(
        bob.scan(&salt, &idx.state.events, &idx.state.nullifiers)
            .unwrap(),
        1
    );
    assert_eq!(bob.balance(), 600);

    // Persistence.
    let dir = std::env::temp_dir().join(format!("sb-wallet-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("alice.json");
    alice.save(&path).unwrap();
    let reloaded = Wallet::load(&path, None).unwrap();
    assert_eq!(reloaded.balance(), 400);
    assert_eq!(reloaded.notes, alice.notes);
    assert_eq!(reloaded.scanned_events, alice.scanned_events);
    // encrypted file: needs the passphrase, rejects a wrong one, round-trips
    let mut enc = Wallet::load(&path, None).unwrap();
    enc.set_passphrase("correct horse", &mut rng).unwrap();
    let epath = dir.join("alice.enc.json");
    enc.save(&epath).unwrap();
    assert!(
        std::fs::read_to_string(&epath)
            .unwrap()
            .contains("\"version\": 2")
    );
    assert!(matches!(
        Wallet::load(&epath, None),
        Err(WalletError::PassphraseRequired)
    ));
    assert!(matches!(
        Wallet::load(&epath, Some("wrong")),
        Err(WalletError::WrongPassphrase)
    ));
    let dec = Wallet::load(&epath, Some("correct horse")).unwrap();
    assert_eq!(dec.balance(), 400);
    assert!(dec.is_encrypted());
    std::fs::remove_dir_all(&dir).unwrap();

    // Reorg drops the payment block: Alice's note is unspent again, Bob has nothing.
    chain.reorg_to(ACTIVATION + 2);
    chain.push_block_salted(vec![], 7);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(r.rolled_back_to, Some(ACTIVATION + 2));
    alice
        .scan(&salt, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    bob.scan(&salt, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    assert_eq!(alice.balance(), 1000);
    assert_eq!(alice.sent.len(), 0);
    assert_eq!(bob.balance(), 0);

    // Bob later spends his note after the payment is re-included.
    chain.push_block(vec![carrier_tx(&built.envelope.to_bytes(), 4)]);
    for _ in 0..2 {
        chain.push_block(vec![]);
    }
    idx.sync(&chain).unwrap();
    alice
        .scan(&salt, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    bob.scan(&salt, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    assert_eq!((alice.balance(), bob.balance()), (400, 600));
    let tip = idx.state.last_height().unwrap();
    let h_anchor = anchor_for(tip, K_WALLET);
    let size = idx.state.size_at(h_anchor).unwrap();
    let back = bob
        .build_send(
            &params,
            &deployment.const_salt,
            &idx.state.tree,
            h_anchor,
            size,
            alice_addr,
            600,
            &mut rng,
        )
        .unwrap();
    chain.push_block(vec![carrier_tx(&back.envelope.to_bytes(), 5)]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 0),
        "{:?}",
        idx.state.rejections
    );
    alice
        .scan(&salt, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    bob.scan(&salt, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    assert_eq!((alice.balance(), bob.balance()), (1000, 0));
    assert_eq!(idx.state.tree.size(), 5);

    // Redeem: Alice burns 250 to a script; the operator pays it from the vault.
    for _ in 0..2 {
        chain.push_block(vec![]);
    }
    idx.sync(&chain).unwrap();
    let tip = idx.state.last_height().unwrap();
    let h_anchor = anchor_for(tip, K_WALLET);
    let size = idx.state.size_at(h_anchor).unwrap();
    let script = [
        0x00, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    ];
    let wd = alice
        .build_withdraw(
            &params,
            &deployment.const_salt,
            &idx.state.tree,
            h_anchor,
            size,
            250,
            &script,
            &mut rng,
        )
        .unwrap();
    assert_eq!(wd.statement.v_burn, 250);
    // the body is under the proof: a zero burn is refused before the proof
    // is looked at, and a redirected script or a changed value is another
    // statement, which the proof does not satisfy
    let mut zero = wd.envelope.clone();
    zero.body.v_burn = 0;
    let mut redirected = wd.envelope.clone();
    redirected.body.script_pubkey[2] ^= 1;
    let mut more = wd.envelope.clone();
    more.body.v_burn += 1;
    chain.push_block(vec![
        carrier_tx(&zero.to_bytes(), 10),
        carrier_tx(&redirected.to_bytes(), 11),
        carrier_tx(&more.to_bytes(), 12),
        carrier_tx(&wd.envelope.to_bytes(), 6),
    ]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 3),
        "{:?}",
        idx.state.rejections
    );
    let reasons: Vec<&str> = idx
        .state
        .rejections
        .iter()
        .rev()
        .take(3)
        .rev()
        .map(|r| r.reason.as_str())
        .collect();
    assert!(
        reasons[0].contains("nothing leaves the pool"),
        "{reasons:?}"
    );
    assert!(reasons[1].contains("proof does not verify"), "{reasons:?}");
    assert!(reasons[2].contains("proof does not verify"), "{reasons:?}");
    let burn = idx.state.events.last().unwrap();
    assert_eq!(burn.kind, EventKind::Burn);
    assert_eq!(
        (burn.v_pub, burn.burn_script.as_deref()),
        (250, Some(&script[..]))
    );
    let supply = idx.state.supply();
    assert_eq!(
        (supply.minted, supply.burned, supply.net()),
        (1000, 250, 750)
    );
    let burn_h_body = burn.h_body;
    operator
        .scan(&salt, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    assert_eq!(operator.balance(), 0, "a burn pays the operator no note");
    // the vault ledger (docs/BOUNDARY.md, "Supply"): both mint carriers paid
    // the vault (the refused mint's payment is a funding like any other),
    // nothing spent; the pool is backed
    let tip = idx.state.last_height().unwrap();
    let backing = idx.state.backing(tip);
    assert_eq!(
        (
            backing.vault,
            backing.supply,
            backing.breaches,
            backing.overdue,
            backing.partial
        ),
        (1499, 750, 0, 0, false)
    );
    assert!(backing.backed() && backing.halt().is_none());
    assert_eq!(idx.state.vault.unspent_count(), 2);
    assert_eq!(idx.state.pending_burns().len(), 1);
    // not before the carrier's block is k_min deep
    let none = HashSet::new();
    assert!(
        operator
            .pending_payouts(&idx.state.events, &none, tip, 1)
            .is_empty()
    );
    let pending = operator.pending_payouts(&idx.state.events, &none, tip + 1, 1);
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (pending[0].amount, pending[0].script_pubkey[1]),
        (250, 0x14)
    );
    // the operator pays from the vault: the mint's 1000-sat output, 250 to
    // the burn's script, 700 back to the vault, 50 to the miner — a release
    let mint_txid = mint_tx(&mint.to_bytes(), &vault, 1000, 1).compute_txid();
    let release = spend(
        vec![(mint_txid, 0)],
        vec![
            (ScriptBuf::from_bytes(script.to_vec()), 250),
            (vault.clone(), 700),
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
        (1000, 700, 0, 50, 1)
    );
    assert_eq!(sp.released[0].h_body, burn_h_body);
    let backing = idx.state.backing(tip);
    assert_eq!((backing.vault, backing.supply), (1199, 750));
    assert!(backing.halt().is_none());
    assert!(idx.state.pending_burns().is_empty());
    // released on the chain: not pending for the operator, whatever its file says
    assert!(
        operator
            .pending_payouts(&idx.state.events, &idx.state.vault.released(), tip + 1, 1)
            .is_empty()
    );
    // the operator's own record is in flight until the chain shows the spend
    operator.record_payout(
        &pending[0],
        Some(PaidPayout {
            txid: release_txid.to_string(),
            outflow: 300,
            tx_hex: String::new(),
        }),
    );
    assert_eq!(operator.in_flight(&idx.state.vault.confirmed_spends()), 0);
    assert_eq!(operator.in_flight(&HashSet::new()), 300);
    // a breach: the refused mint's 499-sat output spent to a script no burn
    // called for; minting and payouts halt
    let bad_txid = mint_tx(&bad.to_bytes(), &vault, 499, 2).compute_txid();
    let breach = spend(
        vec![(bad_txid, 0)],
        vec![(ScriptBuf::from_bytes(vec![0x52]), 400)],
    );
    chain.push_block(vec![breach]);
    idx.sync(&chain).unwrap();
    let tip = idx.state.last_height().unwrap();
    let backing = idx.state.backing(tip);
    assert_eq!((backing.vault, backing.breaches), (700, 1));
    assert!(backing.halt().is_some() && !backing.covers(0, 0));
    assert_eq!(idx.state.vault.breaches().next().unwrap().unaccounted, 400);
    // the ledger survives state persistence
    let reloaded = ReplayState::from_json(&idx.state.to_json()).unwrap();
    assert_eq!(reloaded, idx.state);
    assert_eq!(reloaded.vault, idx.state.vault);
    // a reorganisation that drops the breach's block restores the output
    chain.reorg_to(tip - 1);
    chain.push_block_salted(vec![], 9);
    idx.sync(&chain).unwrap();
    let backing = idx.state.backing(idx.state.last_height().unwrap());
    assert_eq!((backing.vault, backing.breaches), (1199, 0));
    assert!(idx.state.vault.is_released(&burn_h_body));
    assert!(backing.halt().is_none());
    alice
        .scan(&salt, &idx.state.events, &idx.state.nullifiers)
        .unwrap();
    assert_eq!(alice.balance(), 750);

    // the vault hands itself on (docs/BOUNDARY.md, "Supply"): a spend of
    // its 700-sat change pays S2 under the succession mark; S2 is the
    // current script from then on, a mint to it is accepted, and a mint to
    // the retired script still is (its coin still backs the pool)
    let s2 = ScriptBuf::from_bytes(vec![0x53]);
    let before_mint = MintEnvelope {
        note: NotePlaintext {
            value: 100,
            d: alice_addr.d,
            rseed: Fr::rand(&mut rng),
        },
        pk_d: alice_addr.pk_d,
    };
    // before the succession, S2 is nobody's vault
    chain.push_block(vec![mint_tx(&before_mint.to_bytes(), &s2, 100, 3)]);
    idx.sync(&chain).unwrap();
    assert!(
        idx.state
            .rejections
            .last()
            .unwrap()
            .reason
            .contains("vault")
    );
    let handed = spend(
        vec![(release_txid, 1)],
        vec![(sb_indexer::succession_mark(&s2), 0), (s2.clone(), 650)],
    );
    let handed_txid = handed.compute_txid();
    chain.push_block(vec![handed]);
    idx.sync(&chain).unwrap();
    let tip = idx.state.last_height().unwrap();
    assert_eq!(
        idx.state.vault.chain(&vault),
        vec![vault.clone(), s2.clone()]
    );
    assert_eq!(idx.state.vault.current(&vault), s2);
    let sp = idx.state.vault.spends.last().unwrap();
    assert_eq!(
        (
            sp.taken,
            sp.returned,
            sp.unaccounted,
            sp.fee(),
            sp.next_script.as_deref()
        ),
        (700, 650, 0, 50, Some(s2.as_bytes()))
    );
    let backing = idx.state.backing(tip);
    assert_eq!(
        (backing.vault, backing.supply, backing.breaches),
        (1149, 750, 0)
    );
    let to_s2 = MintEnvelope {
        note: NotePlaintext {
            value: 100,
            d: alice_addr.d,
            rseed: Fr::rand(&mut rng),
        },
        pk_d: alice_addr.pk_d,
    };
    let to_old = MintEnvelope {
        note: NotePlaintext {
            value: 40,
            d: alice_addr.d,
            rseed: Fr::rand(&mut rng),
        },
        pk_d: alice_addr.pk_d,
    };
    chain.push_block(vec![
        mint_tx(&to_s2.to_bytes(), &s2, 100, 4),
        mint_tx(&to_old.to_bytes(), &vault, 40, 5),
    ]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (2, 0),
        "{:?}",
        idx.state.rejections
    );
    let tip = idx.state.last_height().unwrap();
    let backing = idx.state.backing(tip);
    assert_eq!((backing.vault, backing.supply), (1289, 890));
    // the chain survives persistence and leaves with a reorganisation
    let reloaded = ReplayState::from_json(&idx.state.to_json()).unwrap();
    assert_eq!(reloaded.vault.chain(&vault), idx.state.vault.chain(&vault));
    chain.reorg_to(tip - 2);
    chain.push_block_salted(vec![], 11);
    idx.sync(&chain).unwrap();
    assert_eq!(idx.state.vault.chain(&vault), vec![vault.clone()]);
    assert!(
        !idx.state
            .vault
            .confirmed_spends()
            .contains(&handed_txid.to_string())
    );
    assert_eq!(
        idx.state.backing(idx.state.last_height().unwrap()).vault,
        1199
    );
}

/// A transaction spending `inputs` into `outputs` (the mock chain checks no
/// signature).
fn spend(
    inputs: Vec<(bitcoin::Txid, u32)>,
    outputs: Vec<(ScriptBuf, u64)>,
) -> bitcoin::Transaction {
    bitcoin::Transaction {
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
            .map(|(script_pubkey, v)| bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(v),
                script_pubkey,
            })
            .collect(),
    }
}
