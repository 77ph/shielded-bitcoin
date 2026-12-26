//! The mint rule (`docs/BOUNDARY.md`, kind `0x02`): the carrier pays the
//! vault script in exactly one output, exactly the note's value, and the
//! note's diversifier is valid. A mint carries no proof, so this rule is
//! all that stands between a transaction and new supply; each lone
//! violation is refused here beside a mint that is accepted
//! (`docs/ACCEPTANCE-SOUNDNESS.md` §5).

use bitcoin::{Amount, ScriptBuf, TxOut};
use sb_circuit::{TransferParams, TransferVerifier, vk_sha256};
use sb_core::address::Network;
use sb_core::envelope::MintEnvelope;
use sb_core::keys::{Seed, WalletKeys};
use sb_core::note::NotePlaintext;
use sb_indexer::chain::mock::{MockChain, mint_tx};
use sb_indexer::deployment::DevBoundary;
use sb_indexer::{Deployment, Indexer, ReplayState, Setup};
use sb_primitives::Fr;

const ACTIVATION: u32 = 1000;

#[test]
fn a_mint_pays_the_vault_once_and_exactly() {
    let params = TransferParams::insecure_setup(&[0u8; 32]).unwrap();
    let vault = ScriptBuf::from_bytes(vec![0x51]);
    let deployment = Deployment {
        profile: sb_core::PROFILE_VERSION.into(),
        name: "mint-rules".into(),
        network: Network::Regtest,
        activation_height: ACTIVATION,
        const_salt: Deployment::derive_const_salt("mint-rules"),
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
    let mut idx = Indexer::new(
        deployment,
        TransferVerifier::new(params.vk().clone()),
        ReplayState::new(),
    );
    let keys = WalletKeys::from_seed(&Seed([1u8; 32]));
    let (_, addr) = keys.ivk.find_address(0);
    // a mint of 1000 to the address, each with its own rseed
    let mint = |d: [u8; 11], rseed: u64| MintEnvelope {
        note: NotePlaintext {
            value: 1000,
            d,
            rseed: Fr::from(rseed),
        },
        pk_d: addr.pk_d,
    };
    let to_vault = |sat: u64| TxOut {
        value: Amount::from_sat(sat),
        script_pubkey: vault.clone(),
    };

    let good = mint_tx(&mint(addr.d, 1).to_bytes(), &vault, 1000, 1);
    // no output on the vault script at all
    let mut none = mint_tx(&mint(addr.d, 2).to_bytes(), &vault, 1000, 2);
    none.output.remove(0);
    // two outputs of the full value: which one is the mint's?
    let mut twice = mint_tx(&mint(addr.d, 3).to_bytes(), &vault, 1000, 3);
    twice.output.push(to_vault(1000));
    // two outputs that add up to the value
    let mut split = mint_tx(&mint(addr.d, 4).to_bytes(), &vault, 600, 4);
    split.output.push(to_vault(400));
    // one satoshi more, one less
    let over = mint_tx(&mint(addr.d, 5).to_bytes(), &vault, 1001, 5);
    let under = mint_tx(&mint(addr.d, 6).to_bytes(), &vault, 999, 6);
    // the full value to another script
    let elsewhere = mint_tx(
        &mint(addr.d, 7).to_bytes(),
        &ScriptBuf::from_bytes(vec![0x52]),
        1000,
        7,
    );
    // a diversifier that hashes to no point
    let bad_d = (0u8..=255)
        .map(|i| {
            let mut d = [0u8; 11];
            d[0] = i;
            d
        })
        .find(|d| mint(*d, 8).derive().is_none())
        .expect("an invalid diversifier among 256");
    let invalid = mint_tx(&mint(bad_d, 8).to_bytes(), &vault, 1000, 8);

    let mut chain = MockChain::new(ACTIVATION);
    chain.push_block(vec![
        good, none, twice, split, over, under, elsewhere, invalid,
    ]);
    let r = idx.sync(&chain).unwrap();
    let reasons: Vec<&str> = idx
        .state
        .rejections
        .iter()
        .map(|r| r.reason.as_str())
        .collect();
    assert_eq!((r.accepted, r.rejected), (1, 7), "{reasons:?}");
    for (i, what) in [
        "no vault output",
        "two full outputs",
        "a split payment",
        "one satoshi over",
        "one satoshi under",
        "another script",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            reasons[i].contains("vault output missing or amount differs"),
            "{what}: {}",
            reasons[i]
        );
    }
    assert!(reasons[6].contains("invalid diversifier"), "{}", reasons[6]);
    // one note, and nothing else, entered the tree
    assert_eq!(idx.state.tree.size(), 1);
    assert_eq!(idx.state.events.len(), 1);
}
