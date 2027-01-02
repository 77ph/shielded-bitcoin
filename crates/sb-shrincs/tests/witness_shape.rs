//! `leaf_of_witness` of both rule sets reads the witness shape its module
//! makes and gives `None` for a witness with an annex, as its doc says.

use bitcoin::Witness;
use sb_shrincs::{PUBLIC_KEY_SIZE, script, wayscript};

/// The witness with an annex (an element starting `0x50`) pushed last.
fn annexed(w: &Witness) -> Witness {
    let mut items = w.to_vec();
    items.push(vec![0x50, 0x01, 0x02]);
    Witness::from_slice(&items)
}

#[test]
fn the_wayscript_reader_takes_no_annex() {
    let leaf = wayscript::leaf(&[7; PUBLIC_KEY_SIZE]);
    let w = wayscript::witness(b"sig", &leaf, &wayscript::control_block(&[]));
    assert_eq!(
        wayscript::leaf_of_witness(&w),
        Some((b"sig".to_vec(), leaf))
    );
    assert_eq!(wayscript::leaf_of_witness(&annexed(&w)), None);
}

#[test]
fn the_branch_reader_takes_no_annex() {
    let leaf = script::leaf(&[7; PUBLIC_KEY_SIZE]);
    let w = script::witness(&[], b"sig", &leaf, &script::control_block(&[]));
    assert_eq!(script::leaf_of_witness(&w), Some((b"sig".to_vec(), leaf)));
    assert_eq!(script::leaf_of_witness(&annexed(&w)), None);
}
