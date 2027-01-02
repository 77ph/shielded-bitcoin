//! `sb swap …` and `sb htlc …`: the two roles of the swap protocol of
//! `docs/SWAP.md` §9, as commands over an agreement exchanged as JSON
//! files. X holds the secret, locks the shielded note and claims the HTLC;
//! Y verifies the lock, funds the HTLC and claims the note with the
//! revealed preimage. Either side refunds after its height.

use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use clap::Subcommand;
use serde::{Deserialize, Serialize};

use sb_core::address::PaymentAddress;
use sb_core::lock::{LockOpening, Secret};
use sb_wallet::{SwapRecord, anchor_for};

use crate::funding::Chain;
use crate::htlc::{AnyHtlc, Htlc, HtlcPq, parse_outpoint};
use crate::{Ctx, OutboxEntry, PublishMode};

/// Reaction margin `R` of `docs/SWAP.md` §10.
pub const REACTION_MARGIN: u32 = 6;

/// The agreement as it travels between the parties (`docs/SWAP.md` §9 step 1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Agreement {
    pub network: String,
    pub deployment: String,
    /// `SHA-256(s)`, hex.
    pub hash: String,
    pub v_sh: u64,
    pub v_btc: u64,
    pub t_refund: u32,
    pub t_htlc: u32,
    /// X's shielded refund address.
    pub refund_address: String,
    /// X's Bitcoin claim key, compressed hex.
    pub btc_pk_x: String,
    /// Y's shielded address, owner of the locked note (filled by `accept`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_address: Option<String>,
    /// Y's Bitcoin refund key (filled by `accept`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btc_pk_y: Option<String>,
    /// The HTLC's signature scheme, as the deployment names it: absent,
    /// P2WSH with secp256k1 keys; `shrincs`, the P2MR HTLC of two
    /// SHRINCS leaves (`docs/SWAP.md` §9). Both parties' deployments must
    /// say the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htlc_scheme: Option<String>,
    /// Under `shrincs`: the fee rate, sat/vB, of both parties' HTLC spends.
    /// Each key's one stateful leaf signs one fixed spend (§9 step 3), and
    /// its fee is part of what fixes it; a higher fee is a child's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htlc_fee_rate: Option<u64>,
}

#[derive(Subcommand)]
pub enum SwapCmd {
    /// X: propose a swap; writes the offer and keeps the secret in the wallet.
    Offer {
        #[arg(long, default_value = "default")]
        name: String,
        /// Shielded amount locked to Y.
        #[arg(long)]
        v_sh: u64,
        /// Bitcoin amount Y puts in the HTLC.
        #[arg(long)]
        v_btc: u64,
        /// Height from which X may refund the note.
        #[arg(long)]
        t_refund: u32,
        /// Height from which Y may refund the HTLC (`t_htlc + Δ ≤ t_refund`).
        #[arg(long)]
        t_htlc: u32,
        /// Under a SHRINCS HTLC: the fee rate (sat/vB) of both parties'
        /// HTLC spends, fixed by the agreement; raise a fee with a child.
        #[arg(long, default_value = "2")]
        htlc_fee_rate: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Y: accept an offer; checks the timeouts and adds Y's addresses.
    Accept {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// X: lock the shielded note to Y under the agreed hash-lock.
    Lock {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        #[arg(long)]
        no_broadcast: bool,
        #[arg(long, conflicts_with = "no_broadcast")]
        relay: Option<String>,
        /// Lock even if it leaves this wallet's own fee-vault credit
        /// under-backed (asks for confirmation).
        #[arg(long)]
        force: bool,
    },
    /// Y: after `sync`, check that the locked note is there with the agreed lock.
    Check {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        hash: String,
    },
    /// Y: claim the locked note with the preimage (given, or read from the HTLC spend).
    Claim {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        hash: String,
        /// The preimage, hex (otherwise it is read from the HTLC's spend on chain).
        #[arg(long)]
        secret: Option<String>,
        /// Keep polling the chain for the HTLC spend this many seconds at most.
        #[arg(long, default_value = "0")]
        wait: u64,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        #[arg(long)]
        no_broadcast: bool,
        #[arg(long, conflicts_with = "no_broadcast")]
        relay: Option<String>,
    },
    /// X: take the locked note back after `t_refund`.
    Refund {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        hash: String,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        #[arg(long)]
        no_broadcast: bool,
        #[arg(long, conflicts_with = "no_broadcast")]
        relay: Option<String>,
    },
    /// The wallet's swap records.
    List {
        #[arg(long, default_value = "default")]
        name: String,
    },
}

#[derive(Subcommand)]
pub enum HtlcCmd {
    /// Y: fund the HTLC of an accepted swap from the fee wallet.
    Fund {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        hash: String,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
    },
    /// X: claim the HTLC with the secret (reveals it on chain).
    Claim {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        hash: String,
        /// `txid:vout` of the HTLC output (as `htlc fund` printed it).
        #[arg(long)]
        outpoint: String,
        /// sat/vB (default 2). Under a SHRINCS HTLC the stateful spend's
        /// fee is the agreement's rate; another rate needs `--stateless`.
        #[arg(long)]
        fee_rate: Option<u64>,
        /// Under a SHRINCS HTLC: sign with the key's stateless half (5 777
        /// bytes) instead of its one leaf; any fee rate, any outpoint.
        #[arg(long)]
        stateless: bool,
    },
    /// Y: refund the HTLC after `t_htlc`.
    Refund {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        hash: String,
        /// sat/vB (default 2). Under a SHRINCS HTLC the stateful spend's
        /// fee is the agreement's rate; another rate needs `--stateless`.
        #[arg(long)]
        fee_rate: Option<u64>,
        /// Under a SHRINCS HTLC: sign with the key's stateless half (5 777
        /// bytes) instead of its one leaf; any fee rate, any outpoint.
        #[arg(long)]
        stateless: bool,
    },
    /// The HTLC address of an agreement (to inspect it on an explorer).
    Address {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        hash: String,
    },
}

/// `Δ = K_min + K_wallet + R` (`docs/SWAP.md` §10).
fn delta(ctx: &Ctx) -> u32 {
    ctx.deployment.k_min + ctx.deployment.anchor_depth + REACTION_MARGIN
}

fn check_timeouts(ctx: &Ctx, t_htlc: u32, t_refund: u32) -> Result<()> {
    let d = delta(ctx);
    if t_htlc.checked_add(d).is_none_or(|v| v > t_refund) {
        bail!(
            "timeouts: need t_htlc + {d} ≤ t_refund, got t_htlc = {t_htlc}, t_refund = {t_refund}"
        );
    }
    Ok(())
}

fn read_agreement(path: &PathBuf) -> Result<Agreement> {
    let text = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    serde_json::from_str(&text).with_context(|| path.display().to_string())
}

fn write_agreement(path: &PathBuf, a: &Agreement) -> Result<()> {
    std::fs::write(path, serde_json::to_string_pretty(a)?)
        .with_context(|| path.display().to_string())
}

fn parse_hash(hex_hash: &str) -> Result<[u8; 32]> {
    hex::decode(hex_hash)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("hash: expected 32 bytes of hex"))
}

fn parse_pubkey(hex_pk: &str) -> Result<bitcoin::CompressedPublicKey> {
    let bytes = hex::decode(hex_pk).context("public key hex")?;
    bitcoin::CompressedPublicKey::from_slice(&bytes).context("public key")
}

fn shielded(ctx: &Ctx, s: &str) -> Result<PaymentAddress> {
    let (net, addr) = PaymentAddress::decode(s)?;
    if !net.shares_hrp(ctx.deployment.network) {
        bail!(
            "address {s} is for {net:?}, the profile is {:?}",
            ctx.deployment.network
        );
    }
    Ok(addr)
}

/// The lock opening of a record (`docs/SWAP.md` §2).
fn opening(ctx: &Ctx, r: &SwapRecord) -> Result<LockOpening> {
    Ok(LockOpening {
        hash: parse_hash(&r.hash)?,
        pk_refund: shielded(ctx, &r.refund_address)?.pk_d,
        t_refund: r.t_refund,
    })
}

/// The deployment's HTLC scheme (`None`: P2WSH with secp256k1 keys).
pub fn htlc_scheme(ctx: &Ctx) -> Option<&str> {
    ctx.deployment
        .swap
        .as_ref()
        .and_then(|s| s.htlc_scheme.as_deref())
}

pub fn htlc_is_shrincs(ctx: &Ctx) -> bool {
    ctx.deployment
        .swap
        .as_ref()
        .is_some_and(|s| s.htlc_is_shrincs())
}

fn parse_pq_key(hex_pk: &str) -> Result<[u8; sb_shrincs::PUBLIC_KEY_SIZE]> {
    hex::decode(hex_pk)
        .ok()
        .and_then(|b| <[u8; sb_shrincs::PUBLIC_KEY_SIZE]>::try_from(b).ok())
        .ok_or_else(|| anyhow!("a SHRINCS key is 48 bytes of hex"))
}

/// Check a counterparty's Bitcoin key against the deployment's scheme.
fn check_btc_pk(ctx: &Ctx, hex_pk: &str) -> Result<()> {
    if htlc_is_shrincs(ctx) {
        parse_pq_key(hex_pk).map(|_| ())
    } else {
        parse_pubkey(hex_pk).map(|_| ())
    }
}

fn htlc_of(ctx: &Ctx, r: &SwapRecord) -> Result<AnyHtlc> {
    if r.btc_pk_y.is_empty() {
        bail!("the swap has not been accepted yet (no Y key)");
    }
    Ok(if htlc_is_shrincs(ctx) {
        AnyHtlc::Shrincs(HtlcPq {
            hash: parse_hash(&r.hash)?,
            claim_pk: parse_pq_key(&r.btc_pk_x)?,
            refund_pk: parse_pq_key(&r.btc_pk_y)?,
            timeout: r.t_htlc,
        })
    } else {
        AnyHtlc::Ecdsa(Htlc {
            hash: parse_hash(&r.hash)?,
            claim_pk: parse_pubkey(&r.btc_pk_x)?,
            refund_pk: parse_pubkey(&r.btc_pk_y)?,
            timeout: r.t_htlc,
        })
    })
}

/// The fee wallet's swap key (receive index 0).
fn btc_key(ctx: &Ctx, w: &sb_wallet::Wallet) -> Result<crate::funding::FundingKey> {
    ctx.funding(w)?.key(Chain::Receive, 0)
}

/// The path of the wallet's SHRINCS key for the HTLC of swap `hash` in
/// `role`: with the record's random value since #69, without it for a
/// record from before (`SWAP.md` §9 step 3).
fn htlc_key_info(hash: &str, role: &str, salt: Option<&str>) -> String {
    match salt {
        Some(salt) => format!("sb/v1/htlc/shrincs/{hash}/{role}/{salt}"),
        None => format!("sb/v1/htlc/shrincs/{hash}/{role}"),
    }
}

/// The random value a new swap record puts in its HTLC key's path, hex.
fn fresh_htlc_key_salt() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    hex::encode(bytes)
}

/// The wallet's SHRINCS key for the HTLC of swap `hash` in `role`
/// (`htlc_key_info`; the HTLC shape, one stateful leaf for the one fixed
/// spend, the stateless half for anything else).
fn htlc_pq_key(
    ctx: &Ctx,
    w: &sb_wallet::Wallet,
    hash: &str,
    role: &str,
    salt: Option<&str>,
) -> Result<sb_shrincs::Key> {
    ctx.shrincs_key(
        w,
        &htlc_key_info(hash, role, salt),
        sb_shrincs::Structure::htlc(),
    )
}

/// Under a SHRINCS HTLC the agreement fixes both spends' fee rate, and the
/// HTLC's value must pay either fixed spend (the claim's, the larger, and
/// the refund's) and leave the dust limit: an agreement that cannot has a
/// stateful spend nobody can make, and only the stateless half could move
/// the coin (#69). The sizes do not depend on the keys.
fn check_fixed_spends(t_htlc: u32, v_btc: u64, rate: u64) -> Result<()> {
    let probe = HtlcPq {
        hash: [0; 32],
        claim_pk: [0; sb_shrincs::PUBLIC_KEY_SIZE],
        refund_pk: [0; sb_shrincs::PUBLIC_KEY_SIZE],
        timeout: t_htlc,
    };
    let sig_len = sb_shrincs::stateful_signature_len(sb_shrincs::Structure::htlc(), 0)
        .expect("counter 0 is in the tree");
    let claim = probe.spend_fee(sig_len, true, rate);
    let refund = probe.spend_fee(sig_len, false, rate);
    let need = claim.max(refund) + crate::funding::DUST_LIMIT;
    if v_btc < need {
        bail!(
            "v_btc {v_btc} cannot pay the HTLC's fixed spends at {rate} sat/vB: the claim's fee is {claim}, the refund's {refund}, and the spend must leave the dust limit ({}); at least {need}",
            crate::funding::DUST_LIMIT
        );
    }
    Ok(())
}

/// This wallet's Bitcoin key for the HTLC of swap `hash` in `role`, hex,
/// of the deployment's scheme.
fn own_btc_pk(
    ctx: &Ctx,
    w: &sb_wallet::Wallet,
    hash: &str,
    role: &str,
    salt: Option<&str>,
) -> Result<String> {
    Ok(if htlc_is_shrincs(ctx) {
        hex::encode(htlc_pq_key(ctx, w, hash, role, salt)?.public())
    } else {
        hex::encode(btc_key(ctx, w)?.pubkey().to_bytes())
    })
}

/// How a SHRINCS HTLC key signs (`docs/POST-QUANTUM.md` §5.1h; `SWAP.md`
/// §9 step 3). The key keeps no counter. Its one stateful leaf signs the
/// one spend the agreement fixes: the HTLC output, the whole value less
/// the agreement's fee rate, to this wallet's first receive address. The
/// leaf is used for that spend only when the chain, read from the height
/// the wallet first saw the swap at, shows exactly one output to the
/// HTLC's script, that one, buried by the deployment's anchor depth (a
/// shallower funding can still be replaced, and the replacement would be
/// a second message); and what it signs is written into the swap record
/// before the signature, so that the leaf signs that message again and
/// no other, whatever the chain shows afterwards. A second output to the
/// script, another fee rate, another destination, or any message after
/// the recorded one is the stateless half's (`--stateless` takes it
/// outright, for any fee rate). A restored copy of the wallet that has
/// the record signs the same bytes; a copy without the leaf's record
/// signs once, which is the one time that record would have allowed.
enum Leaf {
    /// Counter 0, at the agreement's fee rate.
    Stateful,
    /// The stateless half, at this fee rate.
    Stateless(u64),
}

/// Which half of the HTLC key signs this spend, and the wallet's settled
/// reading of the chain to keep, if it moved. `used` is the leaf's record
/// as the spend found it (the leaf file first, then the wallet's mirror).
#[allow(clippy::too_many_arguments)]
fn pq_leaf_rule(
    ctx: &Ctx,
    r: &SwapRecord,
    htlc: &HtlcPq,
    outpoint: bitcoin::OutPoint,
    fee_rate: Option<u64>,
    stateless: bool,
    claim: bool,
    used: Option<&sb_wallet::HtlcLeafUse>,
) -> Result<(Leaf, Option<sb_wallet::HtlcScan>)> {
    let agreed = r.htlc_fee_rate;
    if stateless {
        eprintln!("signing with the key's stateless half (5 777 bytes), as asked");
        return Ok((Leaf::Stateless(fee_rate.or(agreed).unwrap_or(2)), None));
    }
    let Some(agreed) = agreed else {
        bail!(
            "this swap's agreement fixes no HTLC fee rate (made before the keys lost their \
             counter); sign with `--stateless`"
        );
    };
    if fee_rate.is_some_and(|f| f != agreed) {
        bail!(
            "the HTLC's stateful spend pays the agreement's fee rate, {agreed} sat/vB, not {}: \
             raise the fee with a child transaction, or sign the other spend with `--stateless`",
            fee_rate.unwrap_or_default()
        );
    }
    // the record's word first: a leaf that signed already signs its one
    // message again (below) and nothing else
    if let Some(used) = used
        && used.outpoint != outpoint.to_string()
    {
        eprintln!(
            "the key's leaf signed the spend of {} already; this is another message, so the \
             stateless half signs (5 777 bytes)",
            used.outpoint
        );
        return Ok((Leaf::Stateless(agreed), None));
    }
    // then the chain's: one output to the script, this one, buried by the
    // anchor depth
    let chain = ctx.chain_source()?;
    let since = match r.since {
        Some(h) => h,
        None => idx_from_height(ctx)?,
    };
    let tip = chain.tip()?.height;
    let need = ctx.deployment.anchor_depth;
    // the blocks an earlier spend read and the chain has buried since are
    // in the record (#69: every block since `since` was read again at
    // each spend); the rest is read now
    let (from, mut outputs) = match &r.htlc_scan {
        Some(s) if s.through >= since && s.through <= tip => (
            s.through + 1,
            s.outputs
                .iter()
                .map(|(h, o)| Ok((*h, parse_outpoint(o)?)))
                .collect::<Result<Vec<_>>>()?,
        ),
        _ => (since, Vec::new()),
    };
    if from <= tip {
        outputs.extend(sb_common::htlc::outputs_to(
            chain.as_ref(),
            &htlc.script_pubkey(),
            from,
        )?);
    }
    // what this reading settles: the blocks buried by the anchor depth
    let through = (tip + 1).saturating_sub(need);
    let scan = (through >= from && through >= since).then(|| sb_wallet::HtlcScan {
        through,
        outputs: outputs
            .iter()
            .filter(|(h, _)| *h <= through)
            .map(|(h, o)| (*h, o.to_string()))
            .collect(),
    });
    match outputs.as_slice() {
        [] => bail!(
            "the chain shows no confirmed output to the HTLC since height {from}; wait for the \
             funding's block, or sign with `--stateless`"
        ),
        [(h, only)] if *only == outpoint => {
            let depth = tip.saturating_sub(*h) + 1;
            if depth < need {
                // the wait ends when the funding's block is `need` deep; a
                // claim that would wait to the HTLC's timeout, when the
                // refund path opens, cannot be the leaf's (#69: the timeouts
                // check at the agreement does not know this wait)
                let ready = (*h + need).saturating_sub(1);
                if claim && ready >= r.t_htlc {
                    bail!(
                        "the funding is {depth} block(s) deep and the key's one leaf waits for the \
                         anchor depth, {need}: the wait ends at height {ready}, not before the \
                         HTLC's timeout {}, when the refund path opens; `--stateless` signs now",
                        r.t_htlc
                    );
                }
                bail!(
                    "the funding is {depth} block(s) deep; the key's one leaf waits for the anchor \
                     depth, {need} (a shallower funding can still be replaced, and the replacement \
                     would be a second message), or `--stateless` signs now"
                );
            }
            Ok((Leaf::Stateful, scan))
        }
        [(_, only)] => bail!(
            "the chain's one output to the HTLC is {only}, not {outpoint}; the key's leaf signs \
             that one, or `--stateless` signs this one"
        ),
        many => {
            eprintln!(
                "the chain shows {} outputs to the HTLC's script: two messages for one key, so \
                 the stateless half signs (5 777 bytes)",
                many.len()
            );
            Ok((Leaf::Stateless(agreed), scan))
        }
    }
}

/// Spend a swap's HTLC with this wallet's key of the deployment's scheme:
/// the claim path with the secret, the refund path without. Under
/// `shrincs` the leaf and the fee follow [`pq_leaf_rule`], the destination
/// is the wallet's first receive address, and the leaf's one message is
/// written to the swap record before it is signed.
#[allow(clippy::too_many_arguments)]
fn spend_htlc(
    ctx: &Ctx,
    w: &mut sb_wallet::Wallet,
    name: &str,
    r: &SwapRecord,
    htlc: &AnyHtlc,
    outpoint: bitcoin::OutPoint,
    value: u64,
    secret: Option<[u8; 32]>,
    fee_rate: Option<u64>,
    stateless: bool,
) -> Result<(bitcoin::Transaction, bitcoin::Address)> {
    let fw = ctx.funding(w)?;
    match htlc {
        AnyHtlc::Ecdsa(h) => {
            let to = fw.receive_address(crate::funding::FundingState {
                receive: w.funding_receive,
                change: w.funding_change,
            })?;
            let key = btc_key(ctx, w)?;
            let tx = h.spend(outpoint, value, &key, secret, &to, fee_rate.unwrap_or(2))?;
            Ok((tx, to))
        }
        AnyHtlc::Shrincs(h) => {
            // the fixed spend's destination: the first receive address, the
            // same in every copy of the wallet
            let to = fw.receive_address(crate::funding::FundingState::default())?;
            let key = htlc_pq_key(ctx, w, &r.hash, &r.role, r.htlc_key_salt.as_deref())?;
            let claim = secret.is_some();
            // the leaf's record in its own file first (`docs/SWAP.md` §9
            // step 3): another command's save of the wallet, from a copy
            // read before a spend, cannot write that file over
            let wallet_path = ctx.wallet_path(name);
            let leaves = sb_wallet::load_htlc_leaves(&wallet_path)?;
            let used = leaves.get(&r.hash).or(r.htlc_leaf0.as_ref());
            let (leaf, scan) = pq_leaf_rule(ctx, r, h, outpoint, fee_rate, stateless, claim, used)?;
            if let Some(s) = scan
                && let Some(rec) = w.swap_mut(&r.hash)
            {
                rec.htlc_scan = Some(s);
                w.save(&wallet_path)?;
            }
            let (counter, tx, msg) = match leaf {
                Leaf::Stateless(rate) => {
                    let (tx, msg) = h.unsigned(
                        outpoint,
                        value,
                        sb_shrincs::STATELESS_SIGNATURE_SIZE,
                        claim,
                        &to,
                        rate,
                    )?;
                    (None, tx, msg)
                }
                Leaf::Stateful => {
                    let agreed = r.htlc_fee_rate.expect("the rule checked it");
                    let sig_len = sb_shrincs::stateful_signature_len(key.structure(), 0)
                        .expect("counter 0 is in the tree");
                    let (tx, msg) = h.unsigned(outpoint, value, sig_len, claim, &to, agreed)?;
                    let this = sb_wallet::HtlcLeafUse {
                        outpoint: outpoint.to_string(),
                        message: hex::encode(msg),
                    };
                    match used {
                        // the recorded message again: the same bytes (and
                        // the file gets the record a wallet from before the
                        // file held alone)
                        Some(u) if *u == this => {
                            sb_wallet::record_htlc_leaf(&wallet_path, &r.hash, &this)?;
                        }
                        // the same output, another message (the agreement's
                        // terms cannot change, so this is a damaged record):
                        // the leaf signs nothing new
                        Some(u) => bail!(
                            "the key's leaf signed another message over {outpoint} (recorded \
                             {}); the stateless half signs this one: `--stateless`",
                            u.message
                        ),
                        // the record first, in its file and then the wallet's
                        // mirror, then the signature
                        None => {
                            sb_wallet::record_htlc_leaf(&wallet_path, &r.hash, &this)?;
                            w.swap_mut(&r.hash)
                                .ok_or_else(|| anyhow!("no swap {}", r.hash))?
                                .htlc_leaf0 = Some(this);
                            w.save(&wallet_path)?;
                        }
                    }
                    (Some(0), tx, msg)
                }
            };
            let tx = h.signed(tx, &msg, &key, counter, secret)?;
            Ok((tx, to))
        }
    }
}

/// `--stateless` names the SHRINCS key's other half; a P2WSH HTLC's key has
/// none, and the flag was accepted and ignored there (#69).
fn check_stateless_flag(ctx: &Ctx, stateless: bool) -> Result<()> {
    if stateless && !htlc_is_shrincs(ctx) {
        bail!(
            "--stateless is for a SHRINCS HTLC (`htlc_scheme: shrincs`); this deployment's HTLC is P2WSH, whose key has no stateless half"
        );
    }
    Ok(())
}

fn record(ctx: &Ctx, name: &str, hash: &str) -> Result<(sb_wallet::Wallet, SwapRecord)> {
    let w = ctx.wallet(name)?;
    let r = w
        .swap(hash)
        .cloned()
        .ok_or_else(|| anyhow!("wallet {name} has no swap {hash}"))?;
    Ok((w, r))
}

/// Replayed tip, anchor and tree size the wallet should build against.
fn anchor(ctx: &Ctx) -> Result<(sb_indexer::Indexer, u32, u32, u64)> {
    let (idx, _store) = ctx.indexer()?;
    let tip = idx
        .state
        .last_height()
        .ok_or_else(|| anyhow!("run `sb sync` first"))?;
    let h_anchor = anchor_for(tip, ctx.deployment.anchor_depth);
    let size = idx
        .state
        .size_at(h_anchor)
        .ok_or_else(|| anyhow!("anchor {h_anchor} not replayed"))?;
    Ok((idx, tip, h_anchor, size))
}

pub fn run_swap(ctx: &Ctx, cmd: SwapCmd) -> Result<()> {
    match cmd {
        SwapCmd::Offer {
            name,
            v_sh,
            v_btc,
            t_refund,
            t_htlc,
            htlc_fee_rate,
            out,
        } => {
            check_timeouts(ctx, t_htlc, t_refund)?;
            let htlc_fee_rate = htlc_is_shrincs(ctx).then_some(htlc_fee_rate);
            if htlc_fee_rate == Some(0) {
                bail!("the HTLC fee rate must be at least 1 sat/vB");
            }
            if v_btc < crate::funding::DUST_LIMIT {
                bail!("v_btc {v_btc} is below the dust limit");
            }
            if let Some(rate) = htlc_fee_rate {
                check_fixed_spends(t_htlc, v_btc, rate)?;
            }
            let mut w = ctx.wallet(&name)?;
            let secret = Secret::random(&mut rand::thread_rng());
            let hash = hex::encode(secret.hash());
            let refund_address = w.default_address().encode(ctx.deployment.network);
            let htlc_key_salt = htlc_is_shrincs(ctx).then(fresh_htlc_key_salt);
            let btc_pk_x = own_btc_pk(ctx, &w, &hash, "x", htlc_key_salt.as_deref())?;
            let a = Agreement {
                network: format!("{:?}", ctx.deployment.network).to_lowercase(),
                deployment: ctx.deployment.name.clone(),
                hash: hash.clone(),
                v_sh,
                v_btc,
                t_refund,
                t_htlc,
                refund_address: refund_address.clone(),
                btc_pk_x: btc_pk_x.clone(),
                owner_address: None,
                btc_pk_y: None,
                htlc_scheme: htlc_scheme(ctx).map(str::to_owned),
                htlc_fee_rate,
            };
            write_agreement(&out, &a)?;
            w.swaps.push(SwapRecord {
                hash: hash.clone(),
                role: "x".into(),
                secret: Some(hex::encode(secret.0)),
                v_sh,
                v_btc,
                refund_address,
                owner_address: String::new(),
                t_refund,
                t_htlc,
                btc_pk_x,
                btc_pk_y: String::new(),
                h_aux: String::new(),
                status: "offered".into(),
                lock_txid: None,
                htlc_outpoint: None,
                spend_txid: None,
                htlc_fee_rate,
                since: None,
                htlc_leaf0: None,
                htlc_scan: None,
                htlc_key_salt,
            });
            w.save(&ctx.wallet_path(&name))?;
            println!("offer written to {} (hash {hash})", out.display());
            println!("send it to the counterparty; the secret stays in wallet {name}");
        }
        SwapCmd::Accept { name, input, out } => {
            let mut a = read_agreement(&input)?;
            if a.deployment != ctx.deployment.name {
                bail!(
                    "the offer is for deployment {}, this profile is {}",
                    a.deployment,
                    ctx.deployment.name
                );
            }
            check_timeouts(ctx, a.t_htlc, a.t_refund)?;
            parse_hash(&a.hash)?;
            if a.htlc_scheme.as_deref() != htlc_scheme(ctx) {
                bail!(
                    "the offer's HTLC scheme is {}, this deployment's is {}",
                    a.htlc_scheme.as_deref().unwrap_or("P2WSH"),
                    htlc_scheme(ctx).unwrap_or("P2WSH")
                );
            }
            check_btc_pk(ctx, &a.btc_pk_x)?;
            if htlc_is_shrincs(ctx) {
                match a.htlc_fee_rate {
                    Some(0) | None => bail!(
                        "a SHRINCS HTLC's agreement fixes the fee rate of both spends \
                         (`htlc_fee_rate`, at least 1 sat/vB); this offer does not"
                    ),
                    Some(rate) => check_fixed_spends(a.t_htlc, a.v_btc, rate)?,
                }
            }
            let refund = shielded(ctx, &a.refund_address)?;
            let mut w = ctx.wallet(&name)?;
            if w.swap(&a.hash).is_some() {
                bail!("wallet {name} already has swap {}", a.hash);
            }
            let owner = w.default_address();
            let owner_address = owner.encode(ctx.deployment.network);
            let htlc_key_salt = htlc_is_shrincs(ctx).then(fresh_htlc_key_salt);
            let btc_pk_y = own_btc_pk(ctx, &w, &a.hash, "y", htlc_key_salt.as_deref())?;
            a.owner_address = Some(owner_address.clone());
            a.btc_pk_y = Some(btc_pk_y.clone());
            write_agreement(&out, &a)?;
            let opening = LockOpening {
                hash: parse_hash(&a.hash)?,
                pk_refund: refund.pk_d,
                t_refund: a.t_refund,
            };
            w.swaps.push(SwapRecord {
                hash: a.hash.clone(),
                role: "y".into(),
                secret: None,
                v_sh: a.v_sh,
                v_btc: a.v_btc,
                refund_address: a.refund_address.clone(),
                owner_address,
                t_refund: a.t_refund,
                t_htlc: a.t_htlc,
                btc_pk_x: a.btc_pk_x.clone(),
                btc_pk_y,
                h_aux: hex::encode(sb_primitives::encoding::fr_to_bytes(&opening.commitment())),
                status: "accepted".into(),
                lock_txid: None,
                htlc_outpoint: None,
                spend_txid: None,
                htlc_fee_rate: a.htlc_fee_rate,
                since: None,
                htlc_leaf0: None,
                htlc_scan: None,
                htlc_key_salt,
            });
            w.save(&ctx.wallet_path(&name))?;
            println!(
                "accepted: {} written; expected lock h_aux {}",
                out.display(),
                w.swap(&a.hash).unwrap().h_aux
            );
        }
        SwapCmd::Lock {
            name,
            input,
            fee_rate,
            no_broadcast,
            relay,
            force,
        } => {
            let a = read_agreement(&input)?;
            let (mut w, mut r) = record(ctx, &name, &a.hash)?;
            if r.role != "x" {
                bail!("only X (the offerer) locks the note");
            }
            let owner_s = a
                .owner_address
                .clone()
                .ok_or_else(|| anyhow!("the agreement has no owner address: Y has not accepted"))?;
            let btc_pk_y = a
                .btc_pk_y
                .clone()
                .ok_or_else(|| anyhow!("the agreement has no Y key"))?;
            check_btc_pk(ctx, &btc_pk_y)?;
            if a.v_sh != r.v_sh
                || a.v_btc != r.v_btc
                || a.t_refund != r.t_refund
                || a.t_htlc != r.t_htlc
                || a.refund_address != r.refund_address
                || a.btc_pk_x != r.btc_pk_x
            {
                bail!("the accepted agreement differs from the offer this wallet made");
            }
            let owner = shielded(ctx, &owner_s)?;
            let opening = opening(ctx, &r)?;
            let (idx, tip, h_anchor, size) = anchor(ctx)?;
            w.scan(
                &ctx.deployment.const_salt_fr(),
                &idx.state.events,
                &idx.state.nullifiers,
            )?;
            crate::vault::backing_guard(ctx, &w, &name, r.v_sh, force)?;
            eprintln!("loading the swap proving parameters…");
            let params = ctx.swap_params()?;
            eprintln!("proving the lock (anchor {h_anchor}, tree size {size})…");
            let built = w.build_lock(
                &params,
                &ctx.deployment.const_salt,
                &idx.state.tree,
                h_anchor,
                size,
                owner,
                r.v_sh,
                opening,
                &mut rand::thread_rng(),
            )?;
            r.owner_address = owner_s;
            r.btc_pk_y = btc_pk_y;
            r.h_aux = hex::encode(sb_primitives::encoding::fr_to_bytes(&built.h_aux[0]));
            r.status = "locked".into();
            // where this wallet's reading of the HTLC's history starts: the
            // HTLC cannot be funded before the lock it answers
            r.since.get_or_insert(tip);
            *w.swap_mut(&a.hash).unwrap() = r.clone();
            w.save(&ctx.wallet_path(&name))?;
            let label = format!("swaplock-{}", &r.hash[..16]);
            let entry = OutboxEntry::new(&built.envelope.to_bytes(), None, vec![]);
            let txid = ctx.publish(
                Some((&mut w, &name)),
                &label,
                &entry,
                fee_rate,
                PublishMode::pick(no_broadcast, relay, None, None),
            )?;
            if let Some(t) = txid {
                w.swap_mut(&a.hash).unwrap().lock_txid = Some(t.to_string());
                w.save(&ctx.wallet_path(&name))?;
            }
            println!(
                "locked {} sat to {} under h_aux {}",
                r.v_sh, r.owner_address, r.h_aux
            );
        }
        SwapCmd::Check { name, hash } => {
            let (mut w, r) = record(ctx, &name, &hash)?;
            if r.role != "y" {
                bail!("only Y checks the lock");
            }
            let (idx, tip, _h, _s) = anchor(ctx)?;
            w.scan(
                &ctx.deployment.const_salt_fr(),
                &idx.state.events,
                &idx.state.nullifiers,
            )?;
            // where Y's reading of the HTLC's history starts: Y funds it
            // after this check
            if let Some(rec) = w.swap_mut(&hash) {
                rec.since.get_or_insert(tip);
            }
            w.save(&ctx.wallet_path(&name))?;
            let expected = hex::encode(sb_primitives::encoding::fr_to_bytes(
                &opening(ctx, &r)?.commitment(),
            ));
            let note = w
                .notes
                .iter()
                .find(|n| n.h_aux == expected && n.spent_at.is_none())
                .ok_or_else(|| {
                    anyhow!("no locked note with h_aux {expected} yet; sync and retry")
                })?;
            if note.value != r.v_sh {
                bail!(
                    "the locked note holds {} sat, the agreement says {}: do not fund",
                    note.value,
                    r.v_sh
                );
            }
            // the note is in this wallet, so it is to one of its addresses;
            // the agreement names which
            let owner = shielded(ctx, &r.owner_address)?;
            if note.d != hex::encode(owner.d) {
                bail!(
                    "the locked note is to another address of this wallet (diversifier {}), not to the agreement's {}: do not fund",
                    note.d,
                    r.owner_address
                );
            }
            // settled: a lock a reorganisation could still undo is no lock
            // to fund against
            if note.height.saturating_add(ctx.deployment.k_min) > tip {
                bail!(
                    "the locked note (block {}) is not yet {} blocks below the tip ({tip}): sync later and check again",
                    note.height,
                    ctx.deployment.k_min
                );
            }
            println!(
                "locked note at position {} holds {} sat under the agreed lock (height {}); fund the HTLC with `sb htlc fund --hash {hash}`",
                note.pos, note.value, note.height
            );
            w.swap_mut(&hash).unwrap().status = "verified".into();
            w.save(&ctx.wallet_path(&name))?;
        }
        SwapCmd::Claim {
            name,
            hash,
            secret,
            wait,
            fee_rate,
            no_broadcast,
            relay,
        } => {
            let (mut w, r) = record(ctx, &name, &hash)?;
            if r.role != "y" {
                bail!("only Y claims the note");
            }
            let htlc = htlc_of(ctx, &r)?;
            let s: [u8; 32] = match secret {
                Some(h) => parse_hash(&h)?,
                None => {
                    let outpoint = parse_outpoint(
                        r.htlc_outpoint
                            .as_deref()
                            .ok_or_else(|| anyhow!("no HTLC outpoint recorded; pass --secret"))?,
                    )?;
                    let from = r.lock_txid.as_ref().map(|_| 0).unwrap_or(0);
                    let _ = from;
                    let chain = ctx.chain_source()?;
                    let start = std::time::Instant::now();
                    loop {
                        let from_height = idx_from_height(ctx)?;
                        match htlc.find_preimage(chain.as_ref(), outpoint, from_height)? {
                            Some((h, s)) => {
                                println!("preimage revealed at height {h}");
                                break s;
                            }
                            None if start.elapsed().as_secs() < wait => {
                                std::thread::sleep(std::time::Duration::from_secs(5));
                            }
                            None => {
                                bail!("the HTLC has not been claimed yet; wait or pass --secret")
                            }
                        }
                    }
                }
            };
            if Secret(s).hash() != htlc.hash() {
                bail!("the secret does not hash to the agreement's hash");
            }
            let opening = opening(ctx, &r)?;
            let (idx, _tip, h_anchor, size) = anchor(ctx)?;
            w.scan(
                &ctx.deployment.const_salt_fr(),
                &idx.state.events,
                &idx.state.nullifiers,
            )?;
            eprintln!("loading the swap proving parameters…");
            let params = ctx.swap_params()?;
            eprintln!("proving the claim (anchor {h_anchor}, tree size {size})…");
            let built = w.build_claim(
                &params,
                &ctx.deployment.const_salt,
                &idx.state.tree,
                h_anchor,
                size,
                opening,
                Secret(s),
                &mut rand::thread_rng(),
            )?;
            w.swap_mut(&hash).unwrap().status = "claimed".into();
            w.save(&ctx.wallet_path(&name))?;
            let label = format!("swapclaim-{}", &hash[..16]);
            let entry = OutboxEntry::new(&built.envelope.to_bytes(), None, vec![]);
            let txid = ctx.publish(
                Some((&mut w, &name)),
                &label,
                &entry,
                fee_rate,
                PublishMode::pick(no_broadcast, relay, None, None),
            )?;
            if let Some(t) = txid {
                w.swap_mut(&hash).unwrap().spend_txid = Some(t.to_string());
                w.save(&ctx.wallet_path(&name))?;
            }
            println!("claimed {} sat with the preimage", r.v_sh);
        }
        SwapCmd::Refund {
            name,
            hash,
            fee_rate,
            no_broadcast,
            relay,
        } => {
            let (mut w, r) = record(ctx, &name, &hash)?;
            if r.role != "x" {
                bail!("only X refunds the note");
            }
            let opening = opening(ctx, &r)?;
            let (idx, tip, h_anchor, size) = anchor(ctx)?;
            w.scan(
                &ctx.deployment.const_salt_fr(),
                &idx.state.events,
                &idx.state.nullifiers,
            )?;
            let h_aux_hex =
                hex::encode(sb_primitives::encoding::fr_to_bytes(&opening.commitment()));
            if let Ok(nf) = w.sent_lock_nullifier(&h_aux_hex)
                && idx.state.nullifiers.contains(&nf)
            {
                bail!(
                    "the counterparty already claimed this note with the preimage; nothing to refund"
                );
            }
            if h_anchor < r.t_refund {
                bail!(
                    "the refund opens at anchor {} and the wallet's anchor is {h_anchor} (tip {tip}); wait for height {}",
                    r.t_refund,
                    r.t_refund + ctx.deployment.anchor_depth - 1
                );
            }
            w.scan(
                &ctx.deployment.const_salt_fr(),
                &idx.state.events,
                &idx.state.nullifiers,
            )?;
            eprintln!("loading the swap proving parameters…");
            let params = ctx.swap_params()?;
            eprintln!("proving the refund (anchor {h_anchor}, tree size {size})…");
            let built = w.build_refund(
                &params,
                &ctx.deployment.const_salt,
                &idx.state.tree,
                h_anchor,
                size,
                opening,
                &mut rand::thread_rng(),
            )?;
            w.swap_mut(&hash).unwrap().status = "refunded".into();
            w.save(&ctx.wallet_path(&name))?;
            let label = format!("swaprefund-{}", &hash[..16]);
            let entry = OutboxEntry::new(&built.envelope.to_bytes(), None, vec![]);
            let txid = ctx.publish(
                Some((&mut w, &name)),
                &label,
                &entry,
                fee_rate,
                PublishMode::pick(no_broadcast, relay, None, None),
            )?;
            if let Some(t) = txid {
                w.swap_mut(&hash).unwrap().spend_txid = Some(t.to_string());
                w.save(&ctx.wallet_path(&name))?;
            }
            println!("refund of {} sat published", r.v_sh);
        }
        SwapCmd::List { name } => {
            let w = ctx.wallet(&name)?;
            println!("{} swap(s)", w.swaps.len());
            for r in &w.swaps {
                println!(
                    "  {} role {} {}: {} sat shielded / {} sat BTC, t_refund {}, t_htlc {}{}{}",
                    &r.hash[..16],
                    r.role,
                    r.status,
                    r.v_sh,
                    r.v_btc,
                    r.t_refund,
                    r.t_htlc,
                    r.htlc_outpoint
                        .as_ref()
                        .map(|o| format!(", HTLC {o}"))
                        .unwrap_or_default(),
                    r.spend_txid
                        .as_ref()
                        .map(|t| format!(", spend {t}"))
                        .unwrap_or_default(),
                );
            }
        }
    }
    Ok(())
}

/// The height to scan HTLC spends from: the deployment's activation
/// (cheap enough on test networks; a record of the funding height would
/// narrow it).
fn idx_from_height(ctx: &Ctx) -> Result<u32> {
    Ok(ctx.deployment.activation_height)
}

pub fn run_htlc(ctx: &Ctx, cmd: HtlcCmd) -> Result<()> {
    match cmd {
        HtlcCmd::Fund {
            name,
            hash,
            fee_rate,
        } => {
            let (mut w, r) = record(ctx, &name, &hash)?;
            if r.role != "y" {
                bail!("only Y funds the HTLC");
            }
            if r.status != "verified" {
                bail!(
                    "check the locked note first (`sb swap check --hash {hash}`); status is {}",
                    r.status
                );
            }
            let htlc = htlc_of(ctx, &r)?;
            if let AnyHtlc::Shrincs(_) = &htlc {
                // a claim under the key's one leaf waits for the funding to
                // be the anchor depth deep (§9 step 3) and then needs its
                // own block before the timeout opens the refund path: the
                // funder is told when the timeout leaves no room (#69)
                let tip = ctx.chain_source()?.tip()?.height;
                let need = ctx.deployment.anchor_depth;
                let ready = tip + need;
                if ready + REACTION_MARGIN >= r.t_htlc {
                    eprintln!(
                        "WARNING: the HTLC's timeout {} is {} block(s) past the tip {tip}; a claim \
                         under the key's one leaf waits for the anchor depth ({need}) after the \
                         funding's block and comes at height {ready} at the earliest, without \
                         {REACTION_MARGIN} blocks to spare before the timeout: X may have to sign \
                         with the stateless half (5 777 bytes), or not at all; fund earlier, or \
                         agree a later timeout",
                        r.t_htlc,
                        r.t_htlc.saturating_sub(tip)
                    );
                }
            }
            let out = bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(r.v_btc),
                script_pubkey: htlc.script_pubkey(),
            };
            let tx = ctx.pay(&mut w, &name, vec![out], fee_rate)?;
            let vout = tx
                .output
                .iter()
                .position(|o| o.script_pubkey == htlc.script_pubkey())
                .expect("the output we just added") as u32;
            let outpoint = format!("{}:{vout}", tx.compute_txid());
            {
                let rec = w.swap_mut(&hash).unwrap();
                rec.htlc_outpoint = Some(outpoint.clone());
                rec.status = "funded".into();
            }
            w.save(&ctx.wallet_path(&name))?;
            println!(
                "HTLC funded with {} sat at {outpoint} ({}), refundable from height {}",
                r.v_btc,
                htlc.address(ctx.btc_network()),
                r.t_htlc
            );
        }
        HtlcCmd::Claim {
            name,
            hash,
            outpoint,
            fee_rate,
            stateless,
        } => {
            check_stateless_flag(ctx, stateless)?;
            let (mut w, r) = record(ctx, &name, &hash)?;
            if r.role != "x" {
                bail!("only X claims the HTLC");
            }
            let secret = parse_hash(r.secret.as_deref().ok_or_else(|| anyhow!("no secret"))?)?;
            let htlc = htlc_of(ctx, &r)?;
            let outpoint = parse_outpoint(&outpoint)?;
            let publisher = ctx.publisher()?;
            let coins = publisher.utxos(&htlc.address(ctx.btc_network()))?;
            let coin = coins
                .iter()
                .find(|c| c.outpoint == outpoint)
                .ok_or_else(|| {
                    anyhow!("{outpoint} is not an unspent output of the HTLC address")
                })?;
            if coin.value != r.v_btc {
                bail!(
                    "the HTLC holds {} sat, the agreement says {}",
                    coin.value,
                    r.v_btc
                );
            }
            let value = coin.value;
            let (tx, to) = spend_htlc(
                ctx,
                &mut w,
                &name,
                &r,
                &htlc,
                outpoint,
                value,
                Some(secret),
                fee_rate,
                stateless,
            )?;
            let txid = publisher.broadcast(&tx)?;
            {
                let rec = w.swap_mut(&hash).unwrap();
                rec.htlc_outpoint = Some(outpoint.to_string());
                rec.spend_txid = Some(txid.to_string());
                rec.status = "htlc-claimed".into();
            }
            w.save(&ctx.wallet_path(&name))?;
            println!(
                "HTLC claimed in {txid}: the preimage is now on chain, {} sat to {to}",
                tx.output[0].value.to_sat()
            );
        }
        HtlcCmd::Refund {
            name,
            hash,
            fee_rate,
            stateless,
        } => {
            check_stateless_flag(ctx, stateless)?;
            let (mut w, r) = record(ctx, &name, &hash)?;
            if r.role != "y" {
                bail!("only Y refunds the HTLC");
            }
            let htlc = htlc_of(ctx, &r)?;
            let outpoint = parse_outpoint(
                r.htlc_outpoint
                    .as_deref()
                    .ok_or_else(|| anyhow!("no HTLC funded"))?,
            )?;
            let publisher = ctx.publisher()?;
            let coins = publisher.utxos(&htlc.address(ctx.btc_network()))?;
            let coin = coins
                .iter()
                .find(|c| c.outpoint == outpoint)
                .ok_or_else(|| {
                    anyhow!(
                        "{outpoint} is not an unspent output of the HTLC address (claimed already?)"
                    )
                })?;
            let value = coin.value;
            let (tx, to) = spend_htlc(
                ctx, &mut w, &name, &r, &htlc, outpoint, value, None, fee_rate, stateless,
            )?;
            let txid = publisher.broadcast(&tx)?;
            {
                let rec = w.swap_mut(&hash).unwrap();
                rec.spend_txid = Some(txid.to_string());
                rec.status = "htlc-refunded".into();
            }
            w.save(&ctx.wallet_path(&name))?;
            println!(
                "HTLC refunded in {txid} ({} sat to {to})",
                tx.output[0].value.to_sat()
            );
        }
        HtlcCmd::Address { name, hash } => {
            let (_w, r) = record(ctx, &name, &hash)?;
            let htlc = htlc_of(ctx, &r)?;
            println!("{}", htlc.address(ctx.btc_network()));
            match &htlc {
                AnyHtlc::Ecdsa(h) => println!(
                    "witness script: {}",
                    hex::encode(h.witness_script().as_bytes())
                ),
                AnyHtlc::Shrincs(h) => {
                    println!("claim leaf:  {}", hex::encode(h.claim_leaf().as_bytes()));
                    println!("refund leaf: {}", hex::encode(h.refund_leaf().as_bytes()));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record's random value enters the key's path; a record from before
    /// the value keeps the shorter path, so its key stays derivable.
    #[test]
    fn the_htlc_key_path_carries_the_records_salt() {
        assert_eq!(htlc_key_info("ab", "x", None), "sb/v1/htlc/shrincs/ab/x");
        assert_eq!(
            htlc_key_info("ab", "y", Some("0011")),
            "sb/v1/htlc/shrincs/ab/y/0011"
        );
        let a = fresh_htlc_key_salt();
        let b = fresh_htlc_key_salt();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }

    /// The agreement's value pays either fixed spend at the agreed rate and
    /// leaves the dust limit, or the agreement is refused.
    #[test]
    fn the_agreements_value_pays_the_fixed_spends() {
        assert!(check_fixed_spends(500, 10_000, 1).is_ok());
        let e = check_fixed_spends(500, 600, 2).unwrap_err().to_string();
        assert!(
            e.contains("cannot pay the HTLC's fixed spends at 2 sat/vB"),
            "{e}"
        );
        // the claim carries the preimage: the larger of the two
        let probe = HtlcPq {
            hash: [0; 32],
            claim_pk: [0; sb_shrincs::PUBLIC_KEY_SIZE],
            refund_pk: [0; sb_shrincs::PUBLIC_KEY_SIZE],
            timeout: 500,
        };
        let sig_len = sb_shrincs::stateful_signature_len(sb_shrincs::Structure::htlc(), 0).unwrap();
        let need = probe.spend_fee(sig_len, true, 3) + crate::funding::DUST_LIMIT;
        assert!(check_fixed_spends(500, need, 3).is_ok());
        assert!(check_fixed_spends(500, need - 1, 3).is_err());
    }
}
