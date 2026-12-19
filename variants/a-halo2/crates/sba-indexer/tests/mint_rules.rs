//! The mint rule of the family (`docs/BOUNDARY.md`, kind `0x02`): the
//! carrier pays the vault script in exactly one output, exactly the note's
//! value, and the note's diversifier is valid. A mint carries no proof, so
//! this rule is all that stands between a transaction and new supply; each
//! lone violation is refused here beside a mint that is accepted
//! (`docs/ACCEPTANCE-SOUNDNESS.md` §5, the paper profile's
//! `sb-indexer/tests/mint_rules.rs`).

use bitcoin::{Amount, ScriptBuf, TxOut};

use sb_common::carrier::carrier_output;
use sba_core::envelope::MintEnvelope;
use sba_core::note::NotePlaintext;
use sba_indexer::testing::{ACTIVATION, MockChain, World, vault_script};
use sba_primitives::Fp;

#[test]
fn a_mint_pays_the_vault_once_and_exactly() {
    let mut w = World::new();
    let (_, alice0) = w.alice.ivk.find_address(0);
    let mut idx = w.indexer();
    let to_vault = |sat: u64| TxOut {
        value: Amount::from_sat(sat),
        script_pubkey: vault_script(),
    };

    // the helper's carrier is [envelope, vault output]
    let (good, _) = w.mint_tx(&alice0, 1000);
    // no output on the vault script at all
    let (mut none, _) = w.mint_tx(&alice0, 1000);
    none.output.remove(1);
    // two outputs of the full value: which one is the mint's?
    let (mut twice, _) = w.mint_tx(&alice0, 1000);
    twice.output.push(to_vault(1000));
    // two outputs that add up to the value
    let (mut split, _) = w.mint_tx(&alice0, 1000);
    split.output[1].value = Amount::from_sat(600);
    split.output.push(to_vault(400));
    // one satoshi more, one less
    let (mut over, _) = w.mint_tx(&alice0, 1000);
    over.output[1].value = Amount::from_sat(1001);
    let (mut under, _) = w.mint_tx(&alice0, 1000);
    under.output[1].value = Amount::from_sat(999);
    // the full value to another script
    let (mut elsewhere, _) = w.mint_tx(&alice0, 1000);
    elsewhere.output[1].script_pubkey = ScriptBuf::from_bytes(vec![0x52]);
    // a diversifier that hashes to no point
    let with_d = |d: [u8; 11]| MintEnvelope {
        note: NotePlaintext {
            value: 1000,
            d,
            rseed: Fp::from(8u64),
        },
        pk_d: alice0.pk_d,
    };
    let bad_d = (0u8..=255)
        .map(|i| {
            let mut d = [0u8; 11];
            d[0] = i;
            d
        })
        .find(|d| with_d(*d).derive().is_none())
        .expect("an invalid diversifier among 256");
    let (mut invalid, _) = w.mint_tx(&alice0, 1000);
    invalid.output[0] = carrier_output(&with_d(bad_d).to_bytes());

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
