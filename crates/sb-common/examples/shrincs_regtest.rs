//! Transactions of the product's SHRINCS paths for a regtest node of the
//! drafted rules (`experiments/shrincs-reveal/regtest_sb.py` drives it):
//! the vault's single-leaf payout (`funding::build_tx_spending`) and the
//! swap's two-leaf HTLC (`htlc::HtlcPq::spend`). Keys come from fixed
//! seeds; nothing here is a wallet.
//!
//!     shrincs_regtest vault address
//!     shrincs_regtest vault spend <txid:vout> <sats> <counter|stateless> <to>
//!     shrincs_regtest htlc address <timeout-height>
//!     shrincs_regtest htlc spend <txid:vout> <sats> <claim|refund> <counter|stateless> <to> <timeout-height>
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail};
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, TxOut, consensus::encode::serialize_hex,
};
use sb_common::funding::{FundingState, FundingWallet, Spendable, Spender, Utxo};
use sb_common::htlc::HtlcPq;
use sb_shrincs::{Key, Structure};

const FEE_RATE: u64 = 2;

fn vault_key() -> Result<Key> {
    Ok(Key::derive(
        &[7u8; 32],
        "sb/v1/vault/shrincs/0",
        Structure::vault(),
    )?)
}

fn htlc_keys() -> Result<(Key, Key)> {
    Ok((
        Key::derive(
            &[8u8; 32],
            "sb/v1/htlc/shrincs/regtest/claim",
            Structure::htlc(),
        )?,
        Key::derive(
            &[9u8; 32],
            "sb/v1/htlc/shrincs/regtest/refund",
            Structure::htlc(),
        )?,
    ))
}

fn secret() -> [u8; 32] {
    [0x5eu8; 32]
}

fn htlc(timeout: u32) -> Result<HtlcPq> {
    let (c, r) = htlc_keys()?;
    use bitcoin::hashes::{Hash, sha256};
    Ok(HtlcPq {
        hash: sha256::Hash::hash(&secret()).to_byte_array(),
        claim_pk: *c.public(),
        refund_pk: *r.public(),
        timeout,
    })
}

fn counter(s: &str) -> Result<Option<u64>> {
    Ok(match s {
        "stateless" => None,
        n => Some(n.parse().context("counter")?),
    })
}

fn outpoint(s: &str) -> Result<OutPoint> {
    OutPoint::from_str(s).map_err(|e| anyhow!("outpoint: {e}"))
}

fn address(s: &str) -> Result<Address> {
    Ok(Address::from_str(s)?.require_network(Network::Regtest)?)
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let s: Vec<&str> = a.iter().map(String::as_str).collect();
    match s.as_slice() {
        ["vault", "address"] => {
            let k = vault_key()?;
            let spk = sb_shrincs::script::single_leaf_output(k.public());
            let addr = Address::from_script(&spk, Network::Regtest)?;
            println!(
                "{}",
                serde_json::json!({"address": addr.to_string(), "pk": hex::encode(k.public())})
            );
        }
        ["vault", "spend", op, sats, ctr, to] => {
            let k = vault_key()?;
            let w = FundingWallet::new([1u8; 32], Network::Regtest);
            let coins = [Spendable {
                utxo: Utxo {
                    outpoint: outpoint(op)?,
                    value: sats.parse()?,
                    confirmed: true,
                },
                spender: Spender::Shrincs {
                    key: &k,
                    counter: counter(ctr)?,
                },
            }];
            let value: u64 = sats.parse()?;
            // one output taking the coin less the fee at the planned size
            let to = address(to)?.script_pubkey();
            let probe = [TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: to.clone(),
            }];
            let plan = sb_common::funding::plan_inputs(&coins, &probe, FEE_RATE, false)?;
            let outputs = vec![TxOut {
                value: Amount::from_sat(value.checked_sub(plan.fee).context("fee")?),
                script_pubkey: to,
            }];
            let (tx, _) = w.build_tx_spending(
                &coins,
                FundingState {
                    receive: 0,
                    change: 0,
                },
                outputs,
                FEE_RATE,
                ScriptBuf::new(),
                false,
            )?;
            println!("{}", serialize_hex(&tx));
        }
        ["htlc", "address", t] => {
            let h = htlc(t.parse()?)?;
            println!(
                "{}",
                serde_json::json!({
                    "address": h.address(Network::Regtest).to_string(),
                    "hash": hex::encode(h.hash),
                    "claim_leaf": hex::encode(h.claim_leaf().as_bytes()),
                    "refund_leaf": hex::encode(h.refund_leaf().as_bytes()),
                })
            );
        }
        ["htlc", "spend", op, sats, path, ctr, to, t] => {
            let h = htlc(t.parse()?)?;
            let (c, r) = htlc_keys()?;
            let (key, sec) = match *path {
                "claim" => (&c, Some(secret())),
                "refund" => (&r, None),
                _ => bail!("claim or refund"),
            };
            let tx = h.spend(
                outpoint(op)?,
                sats.parse()?,
                key,
                counter(ctr)?,
                sec,
                &address(to)?,
                FEE_RATE,
            )?;
            println!("{}", serialize_hex(&tx));
        }
        _ => bail!("see the file's header for the commands"),
    }
    Ok(())
}
