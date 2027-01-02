//! The fee wallet's coin selection as a transfer sees it: an OP_RETURN
//! carrier is a zero-value output, and paying it takes one coin, not
//! every coin the wallet holds.
use bitcoin::hashes::Hash;
use bitcoin::{Network, OutPoint, Txid};
use sb_common::carrier::carrier_output;
use sb_common::funding::{Chain, Coin, FundingState, FundingWallet, Utxo};

#[test]
fn an_op_return_transfer_takes_one_coin() {
    let fw = FundingWallet::new([2u8; 32], Network::Regtest);
    let coins: Vec<Coin> = (1..=3u8)
        .map(|n| Coin {
            utxo: Utxo {
                outpoint: OutPoint {
                    txid: Txid::from_byte_array([n; 32]),
                    vout: 0,
                },
                value: 10_000 * n as u64,
                confirmed: true,
                height: None,
            },
            chain: Chain::Receive,
            index: 0,
        })
        .collect();
    let st = FundingState::default();
    let carrier = carrier_output(b"btc\x01an envelope");
    let (tx, next) = fw.build_tx(&coins, st, vec![carrier], 2).unwrap();
    // the largest coin alone: the other two stay unspent and untied to it
    assert_eq!(tx.input.len(), 1);
    assert_eq!(tx.input[0].previous_output, coins[2].utxo.outpoint);
    // the carrier, then the change: that coin less the fee
    assert_eq!(tx.output.len(), 2);
    assert_eq!(tx.output[0].value.to_sat(), 0);
    let fee = 30_000 - tx.output[1].value.to_sat();
    assert_eq!(
        fee,
        2 * (11 + 68 + (9 + tx.output[0].script_pubkey.len() as u64) + 31)
    );
    assert_eq!(next.change, st.change + 1);
}
