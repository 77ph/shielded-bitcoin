//! Transparent fee wallet for carrier transactions (deployment layer,
//! docs/BOUNDARY.md "Fee funding"). Keys are derived from the shielded
//! wallet seed on two chains, receive and change, so no address is used
//! twice; coins are looked up and transactions broadcast through the same
//! backend as `--chain`.
//!
//! Fee inputs still link carriers at the Bitcoin layer through the change
//! chain (paper §20.5); fresh addresses remove address reuse, not that
//! link. The two models that do break it, external funding and a relayer,
//! live in `main.rs` and `relay.rs`.

use anyhow::{Context, Result, anyhow, bail};
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness,
};
use hkdf::Hkdf;
use serde::Deserialize;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// One transparent key of the fee wallet.
pub struct FundingKey {
    sk: SecretKey,
    pk: CompressedPublicKey,
    pub address: Address,
}

impl FundingKey {
    /// The compressed public key (a swap's Bitcoin-side key).
    pub fn pubkey(&self) -> CompressedPublicKey {
        self.pk
    }

    /// The key pair, for Schnorr signatures of taproot script paths.
    pub fn keypair(&self) -> bitcoin::secp256k1::Keypair {
        bitcoin::secp256k1::Keypair::from_secret_key(&Secp256k1::new(), &self.sk)
    }

    /// ECDSA over a BIP 143 sighash (for script-path spends such as the
    /// swap HTLC).
    pub fn sign(&self, sighash: [u8; 32]) -> bitcoin::ecdsa::Signature {
        let secp = Secp256k1::new();
        bitcoin::ecdsa::Signature {
            signature: secp.sign_ecdsa(&Message::from_digest(sighash), &self.sk),
            sighash_type: EcdsaSighashType::All,
        }
    }
}

/// Which derivation chain an index lives on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    /// Addresses handed out to be funded.
    Receive,
    /// Addresses that take the change of carriers.
    Change,
}

/// Addresses past the last known index that are still looked up for coins
/// (an address shown but not yet recorded as funded, or change of a carrier
/// built just before a crash).
pub const GAP: u32 = 5;

#[derive(Debug, Deserialize)]
struct EsploraUtxo {
    txid: String,
    vout: u32,
    value: u64,
    status: EsploraStatus,
}

#[derive(Debug, Deserialize)]
struct EsploraStatus {
    confirmed: bool,
    #[serde(default)]
    block_height: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub value: u64,
    pub confirmed: bool,
    /// The height of the block the publisher shows the coin in, when it
    /// names one (Esplora's `status.block_height`, Electrum's `height`,
    /// `scantxoutset`'s `height`); none for a coin in the mempool.
    pub height: Option<u32>,
}

/// A coin together with the key that can spend it.
#[derive(Clone, Debug)]
pub struct Coin {
    pub utxo: Utxo,
    pub chain: Chain,
    pub index: u32,
}

/// How a coin is spent.
pub enum Spender<'a> {
    /// A key of the fee wallet (P2WPKH, ECDSA).
    Funding { chain: Chain, index: u32 },
    /// A leaf of a SHRINCS key under the drafted rules: the coin is on the
    /// key's single-leaf P2MR output (`sb_shrincs::script::single_leaf_output`);
    /// `counter` is the leaf reserved for it, or `None` for the stateless
    /// half (the recovery path, `docs/POST-QUANTUM.md` §5.1k).
    Shrincs {
        key: &'a sb_shrincs::Key,
        counter: Option<u64>,
    },
}

impl Spender<'_> {
    /// The input's share of the transaction's virtual size.
    fn vbytes(&self) -> u64 {
        match self {
            Spender::Funding { .. } => 68,
            Spender::Shrincs { key, counter } => sb_shrincs::input_vbytes(match counter {
                Some(c) => sb_shrincs::stateful_signature_len(key.structure(), *c)
                    .unwrap_or(sb_shrincs::STATELESS_SIGNATURE_SIZE),
                None => sb_shrincs::STATELESS_SIGNATURE_SIZE,
            }),
        }
    }
}

/// A coin and its spender, for [`FundingWallet::build_tx_spending`].
pub struct Spendable<'a> {
    pub utxo: Utxo,
    pub spender: Spender<'a>,
}

/// The inputs a payment takes from a coin list, and what they add up to.
pub struct Plan {
    /// Indices into the coin list, in the order chosen.
    pub inputs: Vec<usize>,
    pub total: u64,
    /// The fee at the planned size: inputs at their own sizes, the
    /// outputs, a change output and the overhead.
    pub fee: u64,
}

/// Choose the inputs that pay `outputs` at `fee_rate`: confirmed first,
/// then largest first (the fewest inputs, so the fewest addresses tied
/// together by one transaction), until the coins cover the outputs, the
/// fee and a dust-sized change; every coin if they never do (the caller
/// tells), and every coin with `sweep` (a vault's succession moves all of
/// it to the next script). The caller says so: outputs that add up to
/// nothing are no sign of it, an OP_RETURN transfer's carrier being one,
/// and that payment takes one coin. The fee counts a change output paying
/// `change` (a P2WPKH's 31 vB, a P2MR's 43). Public so that a signer with
/// leaves to reserve can plan before it reserves exactly the leaves the
/// payment will use.
pub fn plan_inputs(
    coins: &[Spendable],
    outputs: &[TxOut],
    fee_rate: u64,
    change: &bitcoin::Script,
    sweep: bool,
) -> Result<Plan> {
    let target: u64 = outputs
        .iter()
        .try_fold(0u64, |a, o| a.checked_add(o.value.to_sat()))
        .context("the outputs' values overflow")?;
    let out_bytes: u64 = outputs
        .iter()
        .map(|o| 9 + o.script_pubkey.len() as u64)
        .sum();
    let mut order: Vec<usize> = (0..coins.len()).collect();
    order.sort_by(|&a, &b| {
        let (a, b) = (&coins[a].utxo, &coins[b].utxo);
        b.confirmed.cmp(&a.confirmed).then(b.value.cmp(&a.value))
    });
    let mut plan = Plan {
        inputs: Vec::new(),
        total: 0,
        fee: 0,
    };
    let mut in_bytes = 0u64;
    for i in order {
        let c = &coins[i];
        plan.inputs.push(i);
        // the values come from a server: no sum of them is trusted to fit
        plan.total = plan
            .total
            .checked_add(c.utxo.value)
            .context("the coins' values overflow")?;
        // P2WPKH input ≈ 68 vB, a SHRINCS input its signature's size
        // (sb_shrincs::input_vbytes), the change output at its script's
        // size, overhead ≈ 11 vB
        in_bytes += c.spender.vbytes();
        let vbytes = 11 + in_bytes + out_bytes + 9 + change.len() as u64;
        plan.fee = vbytes.checked_mul(fee_rate).context("the fee overflows")?;
        let need = target
            .checked_add(plan.fee)
            .and_then(|v| v.checked_add(DUST_LIMIT))
            .context("the amount overflows")?;
        if !sweep && plan.total >= need {
            break;
        }
    }
    Ok(plan)
}

/// The fee wallet: every key of both chains, derived on demand; the seed
/// is erased when the wallet is dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FundingWallet {
    seed: [u8; 32],
    #[zeroize(skip)]
    network: Network,
}

/// Counters a wallet persists for its fee wallet: the next receive and the
/// next change index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FundingState {
    pub receive: u32,
    pub change: u32,
}

impl FundingWallet {
    pub fn new(seed: [u8; 32], network: Network) -> Self {
        FundingWallet { seed, network }
    }

    /// HKDF-SHA256(seed, info) → secp256k1 secret key, with
    /// info = `"sb/v1/funding"` for receive index 0 (the pre-HD key, so
    /// wallets funded before fresh addresses existed keep their coins),
    /// `"sb/v1/funding/<i>"` for receive index i ≥ 1 and
    /// `"sb/v1/funding/change/<i>"` for change index i.
    pub fn key(&self, chain: Chain, index: u32) -> Result<FundingKey> {
        let info = match (chain, index) {
            (Chain::Receive, 0) => "sb/v1/funding".to_string(),
            (Chain::Receive, i) => format!("sb/v1/funding/{i}"),
            (Chain::Change, i) => format!("sb/v1/funding/change/{i}"),
        };
        let mut raw = [0u8; 32];
        Hkdf::<Sha256>::new(None, &self.seed)
            .expand(info.as_bytes(), &mut raw)
            .unwrap();
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&raw).context("funding key")?;
        let pk = CompressedPublicKey(sk.public_key(&secp));
        let address = Address::p2wpkh(&pk, self.network);
        Ok(FundingKey { sk, pk, address })
    }

    /// The address to show for funding: the first receive index not yet
    /// recorded as used.
    pub fn receive_address(&self, st: FundingState) -> Result<Address> {
        Ok(self.key(Chain::Receive, st.receive)?.address)
    }

    /// Every coin on both chains up to the known counters plus [`GAP`],
    /// and the counters advanced past any index that holds coins.
    pub fn coins(
        &self,
        publisher: &dyn Publisher,
        st: FundingState,
    ) -> Result<(Vec<Coin>, FundingState)> {
        let mut coins = Vec::new();
        let mut next = st;
        for (chain, upto) in [
            (Chain::Receive, st.receive + GAP),
            (Chain::Change, st.change + GAP),
        ] {
            let addrs: Vec<Address> = (0..=upto)
                .map(|i| self.key(chain, i).map(|k| k.address))
                .collect::<Result<_>>()?;
            for (i, utxos) in publisher.utxos_many(&addrs)?.into_iter().enumerate() {
                let i = i as u32;
                if !utxos.is_empty() {
                    let counter = match chain {
                        Chain::Receive => &mut next.receive,
                        Chain::Change => &mut next.change,
                    };
                    *counter = (*counter).max(i + 1);
                }
                coins.extend(utxos.into_iter().map(|utxo| Coin {
                    utxo,
                    chain,
                    index: i,
                }));
            }
        }
        Ok((coins, next))
    }

    /// The SHRINCS key that signs one witness-carrier reveal under the
    /// drafted rules (`docs/WITNESS-CARRIER.md` §9): `salt` is
    /// [`crate::witness::carrier_salt`] over everything that fixes the
    /// reveal's message apart from the key, so one key meets one message
    /// and keeps no counter (`docs/POST-QUANTUM.md` §5.1e); the info is
    /// `<rules' prefix>/<salt hex>` ([`crate::carrier::PqRules::key_info`]:
    /// `sb/v1/carrier/shrincs` or `sb/v1/carrier/wayscript`, so that the
    /// same fields under the other rules give another key and no key meets
    /// two messages), the tree [`sb_shrincs::Structure::carrier`].
    pub fn carrier_pq_key(
        &self,
        salt: &[u8; 32],
        rules: crate::carrier::PqRules,
    ) -> Result<sb_shrincs::Key> {
        Ok(sb_shrincs::Key::derive(
            &self.seed,
            &format!("{}/{}", rules.key_info(), hex::encode(salt)),
            sb_shrincs::Structure::carrier(),
        )?)
    }

    /// [`Self::coins`] without the coins on `excluded` — the vault script of
    /// a development boundary (`docs/BOUNDARY.md`, "Supply"): the vault's
    /// coins are the operator's payouts' alone, and any other payment from
    /// them, with its change to a fresh address, would read as a breach of
    /// the backing rule.
    pub fn coins_except(
        &self,
        publisher: &dyn Publisher,
        st: FundingState,
        excluded: &[ScriptBuf],
    ) -> Result<(Vec<Coin>, FundingState)> {
        let (coins, st) = self.coins(publisher, st)?;
        if excluded.is_empty() {
            return Ok((coins, st));
        }
        let coins = coins
            .into_iter()
            .filter(|c| {
                self.key(c.chain, c.index)
                    .is_ok_and(|k| !excluded.contains(&k.address.script_pubkey()))
            })
            .collect();
        Ok((coins, st))
    }

    /// Build and sign a transaction paying `outputs`; the fee comes from the
    /// coins (`fee_rate` in sat/vB) and the change goes to a fresh change
    /// address. Returns the transaction and the counters advanced past the
    /// change index it used, if any.
    pub fn build_tx(
        &self,
        coins: &[Coin],
        st: FundingState,
        outputs: Vec<TxOut>,
        fee_rate: u64,
    ) -> Result<(Transaction, FundingState)> {
        let change = self.key(Chain::Change, st.change)?.address.script_pubkey();
        let (tx, used_change) = self.build_tx_to(coins, st, outputs, fee_rate, change)?;
        let mut next = st;
        if used_change {
            next.change = st.change + 1;
        }
        Ok((tx, next))
    }

    /// [`Self::build_tx`] with the change to `change` (the vault script for
    /// an operator's payout, `docs/BOUNDARY.md` "Supply"); the second value
    /// says whether a change output was made.
    pub fn build_tx_to(
        &self,
        coins: &[Coin],
        st: FundingState,
        outputs: Vec<TxOut>,
        fee_rate: u64,
        change: ScriptBuf,
    ) -> Result<(Transaction, bool)> {
        let spendable: Vec<Spendable> = coins
            .iter()
            .map(|c| Spendable {
                utxo: c.utxo.clone(),
                spender: Spender::Funding {
                    chain: c.chain,
                    index: c.index,
                },
            })
            .collect();
        self.build_tx_spending(&spendable, st, outputs, fee_rate, change, false)
    }

    /// [`Self::build_tx_to`] over coins each with its own way of being
    /// spent: a funding key, or a SHRINCS leaf of the vault's key under the
    /// drafted rules (`docs/BOUNDARY.md` "Supply", the vault's scheme). The
    /// inputs are chosen confirmed first, then largest first, as before;
    /// the fee counts each input at its own size. With `sweep` every coin
    /// is spent ([`plan_inputs`]).
    pub fn build_tx_spending(
        &self,
        coins: &[Spendable],
        st: FundingState,
        outputs: Vec<TxOut>,
        fee_rate: u64,
        change: ScriptBuf,
        sweep: bool,
    ) -> Result<(Transaction, bool)> {
        let target: u64 = outputs
            .iter()
            .try_fold(0u64, |a, o| a.checked_add(o.value.to_sat()))
            .context("the outputs' values overflow")?;
        let plan = plan_inputs(coins, &outputs, fee_rate, &change, sweep)?;
        let inputs: Vec<&Spendable> = plan.inputs.iter().map(|&i| &coins[i]).collect();
        let (total, fee) = (plan.total, plan.fee);
        if inputs.is_empty() {
            bail!(
                "funding address {} has no confirmed coins; fund it first",
                self.receive_address(st)?
            );
        }
        if total < target.saturating_add(fee) {
            bail!(
                "fee wallet holds {total} sat; need {target} + fee {fee} (fund {})",
                self.receive_address(st)?
            );
        }
        let change_value = total - target - fee;
        let mut output = outputs;
        let used_change = change_value >= DUST_LIMIT;
        if used_change {
            output.push(TxOut {
                value: Amount::from_sat(change_value),
                script_pubkey: change,
            });
        }
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|c| TxIn {
                    previous_output: c.utxo.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output,
        };
        let secp = Secp256k1::new();
        let mut cache = SighashCache::new(tx.clone());
        // every prevout, for the SHRINCS inputs' message (BIP 341's is over all of them)
        let prevouts: Vec<TxOut> = inputs
            .iter()
            .map(|c| {
                Ok(TxOut {
                    value: Amount::from_sat(c.utxo.value),
                    script_pubkey: match &c.spender {
                        Spender::Funding { chain, index } => {
                            self.key(*chain, *index)?.address.script_pubkey()
                        }
                        Spender::Shrincs { key, .. } => {
                            sb_shrincs::script::single_leaf_output(key.public())
                        }
                    },
                })
            })
            .collect::<Result<_>>()?;
        for (i, c) in inputs.iter().enumerate() {
            match &c.spender {
                Spender::Funding { chain, index } => {
                    let key = self.key(*chain, *index)?;
                    let sighash = cache
                        .p2wpkh_signature_hash(
                            i,
                            &prevouts[i].script_pubkey,
                            Amount::from_sat(c.utxo.value),
                            EcdsaSighashType::All,
                        )
                        .context("sighash")?;
                    let sig =
                        secp.sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), &key.sk);
                    let sig = bitcoin::ecdsa::Signature {
                        signature: sig,
                        sighash_type: EcdsaSighashType::All,
                    };
                    tx.input[i].witness = Witness::p2wpkh(&sig, &key.pk.0);
                }
                Spender::Shrincs { key, counter } => {
                    let leaf = sb_shrincs::script::leaf(key.public());
                    let leaf_hash = sb_shrincs::script::tapleaf_hash(&leaf);
                    let msg = sb_shrincs::sighash::script_path(&tx, i, &prevouts, &leaf_hash);
                    let sig = match counter {
                        Some(c) => key.sign_stateful(&msg, *c)?,
                        None => key.sign_stateless(&msg, None)?,
                    };
                    tx.input[i].witness = sb_shrincs::script::witness(
                        &[],
                        &sig,
                        &leaf,
                        &sb_shrincs::script::control_block(&[]),
                    );
                }
            }
        }
        Ok((tx, used_change))
    }

    /// Look the coins up, pay `outputs`, return the signed transaction and
    /// the counters to persist.
    pub fn pay(
        &self,
        publisher: &dyn Publisher,
        st: FundingState,
        outputs: Vec<TxOut>,
        fee_rate: u64,
    ) -> Result<(Transaction, FundingState)> {
        let (coins, st) = self.coins(publisher, st)?;
        self.build_tx(&coins, st, outputs, fee_rate)
    }
}

/// Smallest output this tool will create or pay (Bitcoin Core's dust limit for
/// P2WPKH is 294 sat; 546 covers every standard script type).
pub const DUST_LIMIT: u64 = 546;

/// Where UTXOs are looked up and transactions are broadcast.
pub trait Publisher {
    fn utxos(&self, address: &Address) -> Result<Vec<Utxo>>;
    /// Coins of several addresses, in order; one call where the backend has one.
    fn utxos_many(&self, addresses: &[Address]) -> Result<Vec<Vec<Utxo>>> {
        addresses.iter().map(|a| self.utxos(a)).collect()
    }
    fn broadcast(&self, tx: &Transaction) -> Result<Txid>;
    /// Every transaction this node knows — in a block or in its mempool —
    /// that spends one of `outpoints` (each of them must be asked about: a
    /// signer with one-time leaves reads this before it signs, so that a
    /// spend another copy of the wallet signed is seen whether it waits in
    /// the mempool or sits in a block the wallet's own ledger has not read;
    /// `docs/POST-QUANTUM.md` §5.1k), and any others the backend lists for
    /// `address`. May return more than the spenders; the caller filters.
    /// An answer the backend cannot give completely — an outpoint it shows
    /// spent whose spender it cannot return included — is an error, never
    /// a shorter list.
    fn spenders_seen(&self, address: &Address, outpoints: &[OutPoint]) -> Result<Vec<Transaction>>;

    /// Does [`Self::spenders_seen`] return every transaction that spends
    /// from `address`, confirmed or in the node's mempool, and not only
    /// the spenders of the outpoints named? A one-time key's guard
    /// proves a negative ("this leaf never signed") from that list, and
    /// a backend that cannot give the whole list cannot prove it: the
    /// caller refuses rather than signs. Esplora (address history, paged
    /// to its end) and Electrum (`get_history`) can; Core's
    /// `scantxoutset` RPC without a wallet cannot list an address's
    /// spent history.
    fn address_history_complete(&self) -> bool {
        false
    }
}

/// A broadcast the node answered with a refusal — Esplora's 4xx, Core's
/// verdict on the transaction (`sendrawtransaction`'s codes -22, -25 and
/// -26), an Electrum server's error object for the request: the
/// transaction never entered that node's mempool. Any other failure (a
/// timeout, a reply that did not parse, a gateway's error object in front
/// of a hosted node, Core warming up) leaves it unknown whether it did,
/// and a caller that holds the signed bytes keeps them for another try
/// rather than treat the transaction as never sent.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// Was this broadcast error the node's refusal, as against no answer?
pub fn is_refusal(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<Refused>().is_some())
}

/// Is this `sendrawtransaction` error code Core's verdict on the
/// transaction itself? -22 (`RPC_DESERIALIZATION_ERROR`: the bytes are
/// not a transaction), -25 (`RPC_VERIFY_ERROR`: missing or spent inputs
/// and the other consensus failures) and -26 (`RPC_VERIFY_REJECTED`: the
/// mempool's policy). Any other code — -27 (already in the chain), -28
/// (warming up), -32xxx (a malformed request), a gateway's own object —
/// says nothing about whether the node took the transaction.
pub fn core_refuses(code: i64) -> bool {
    matches!(code, -22 | -25 | -26)
}

/// Core's `sendrawtransaction` error as the publisher reports it: refused
/// on the node's verdict alone (`core_refuses`), anything else a plain
/// failure.
fn core_broadcast_error(e: crate::chain::ChainError) -> anyhow::Error {
    match e {
        crate::chain::ChainError::Rpc(m)
            if crate::chain::rpc::rpc_code(&m).is_some_and(core_refuses) =>
        {
            anyhow::Error::new(Refused(format!("sendrawtransaction: {m}")))
        }
        other => anyhow!("sendrawtransaction: {other}"),
    }
}

/// An Electrum broadcast as the publisher reports it: the server's error
/// object for the request is its refusal; a connection failure or a reply
/// that did not parse is a plain failure.
fn electrum_broadcast_result(
    r: Result<Result<Txid, String>, crate::chain::ChainError>,
) -> Result<Txid> {
    match r {
        Ok(Ok(txid)) => Ok(txid),
        Ok(Err(m)) => Err(anyhow::Error::new(Refused(format!(
            "electrum broadcast: {m}"
        )))),
        Err(other) => Err(anyhow!("electrum broadcast: {other}")),
    }
}

fn tx_from_hex(hex: &str) -> Result<Transaction> {
    bitcoin::consensus::deserialize(&hex::decode(hex.trim()).context("tx hex")?).context("tx bytes")
}

/// Esplora HTTP (`/address/:addr/utxo`, `POST /tx`).
pub struct EsploraPublisher {
    base: String,
}

impl EsploraPublisher {
    pub fn new(base: &str) -> Self {
        EsploraPublisher {
            base: base.trim_end_matches('/').to_string(),
        }
    }
}

impl Publisher for EsploraPublisher {
    fn utxos(&self, address: &Address) -> Result<Vec<Utxo>> {
        let url = format!("{}/address/{}/utxo", self.base, address);
        let list: Vec<EsploraUtxo> =
            crate::net::json(crate::net::get(&url).context("esplora utxo")?)?;
        list.into_iter()
            .map(|u| {
                Ok(Utxo {
                    outpoint: OutPoint {
                        txid: u.txid.parse::<Txid>()?,
                        vout: u.vout,
                    },
                    value: u.value,
                    confirmed: u.status.confirmed,
                    height: u.status.block_height.filter(|_| u.status.confirmed),
                })
            })
            .collect()
    }

    fn broadcast(&self, tx: &Transaction) -> Result<Txid> {
        let hex = bitcoin::consensus::encode::serialize_hex(tx);
        let url = format!("{}/tx", self.base);
        let resp = crate::net::agent()
            .post(&url)
            .send_string(&hex)
            .map_err(|e| match e {
                // Esplora answers policy rejections (dust, fee, missing inputs…) with 400 and a text body.
                ureq::Error::Status(code, r) if (400..500).contains(&code) => {
                    anyhow::Error::new(Refused(format!(
                        "broadcast rejected ({code}): {}",
                        r.into_string().unwrap_or_default().trim()
                    )))
                }
                ureq::Error::Status(code, r) => anyhow!(
                    "broadcast: HTTP {code}: {}",
                    r.into_string().unwrap_or_default().trim()
                ),
                other => anyhow!("broadcast: {other}{}", crate::net::route()),
            })?;
        let txid = resp.into_string()?;
        txid.trim().parse().context("txid")
    }

    /// `/tx/:txid/outspend/:vout` for every outpoint (exact, one answer
    /// each, confirmed or not), plus `/address/:addr/txs/mempool` and the
    /// address's confirmed history (`/address/:addr/txs/chain`, paged
    /// through to its end): the spenders of coins the caller cannot
    /// name, for a one-time key's address. Both lists are checked against
    /// the counts `/address/:addr` reports (`mempool_stats.tx_count`,
    /// `chain_stats.tx_count`): a list shorter than its count (Esplora
    /// caps the mempool page; a custom server may cap either) is an
    /// error, not a shorter answer. `/tx/:txid/hex` for each.
    fn spenders_seen(&self, address: &Address, outpoints: &[OutPoint]) -> Result<Vec<Transaction>> {
        let stats: serde_json::Value = crate::net::json(
            crate::net::get(&format!("{}/address/{}", self.base, address))
                .context("esplora address")?,
        )?;
        let count_of = |v: &serde_json::Value| -> Result<usize> {
            let n = v["tx_count"].as_u64().context("address stats: tx_count")?;
            usize::try_from(n).context("tx_count")
        };
        let mempool_count = count_of(&stats["mempool_stats"])?;
        let chain_count = count_of(&stats["chain_stats"])?;
        let mut txids: Vec<String> = Vec::new();
        for o in outpoints {
            let url = format!("{}/tx/{}/outspend/{}", self.base, o.txid, o.vout);
            let v: serde_json::Value =
                crate::net::json(crate::net::get(&url).context("esplora outspend")?)?;
            let spent = v["spent"].as_bool().context("outspend: spent")?;
            if !spent {
                continue;
            }
            let txid = v["txid"].as_str().context("outspend: txid")?;
            if !txids.iter().any(|t| t == txid) {
                txids.push(txid.to_string());
            }
        }
        let url = format!("{}/address/{}/txs/mempool", self.base, address);
        let list: Vec<serde_json::Value> =
            crate::net::json(crate::net::get(&url).context("esplora mempool")?)?;
        // the list against the count the server itself reports: a caller
        // proving a negative from this list must not take a capped page
        // for the whole mempool view
        if list.len() != mempool_count {
            bail!(
                "esplora lists {} unconfirmed transactions for {address} but counts {mempool_count}: the mempool view of the address is not complete (or it moved; run again)",
                list.len()
            );
        }
        for t in list {
            let txid = t["txid"].as_str().context("txid")?;
            if !txids.iter().any(|x| x == txid) {
                txids.push(txid.to_string());
            }
        }
        // the confirmed history, paged by the last txid of each page until
        // a page comes back empty (no assumption on the page size), then
        // checked against the count
        let mut chain_ids: Vec<String> = Vec::new();
        let mut last: Option<String> = None;
        loop {
            let url = match &last {
                None => format!("{}/address/{}/txs/chain", self.base, address),
                Some(l) => format!("{}/address/{}/txs/chain/{l}", self.base, address),
            };
            let page: Vec<serde_json::Value> =
                crate::net::json(crate::net::get(&url).context("esplora address history")?)?;
            let Some(tail) = page.last() else { break };
            let tail_id = tail["txid"].as_str().context("txid")?.to_string();
            for t in &page {
                let txid = t["txid"].as_str().context("txid")?;
                if !chain_ids.iter().any(|x| x == txid) {
                    chain_ids.push(txid.to_string());
                }
            }
            if last.as_deref() == Some(tail_id.as_str()) {
                break;
            }
            last = Some(tail_id);
        }
        if chain_ids.len() != chain_count {
            bail!(
                "esplora lists {} confirmed transactions for {address} but counts {chain_count}: the history of the address is not complete (or it moved; run again)",
                chain_ids.len()
            );
        }
        for txid in chain_ids {
            if !txids.contains(&txid) {
                txids.push(txid);
            }
        }
        let mut out = Vec::new();
        for txid in txids {
            let url = format!("{}/tx/{}/hex", self.base, txid);
            let hex = crate::net::get(&url)
                .context("esplora tx hex")?
                .into_string()?;
            out.push(tx_from_hex(&hex)?);
        }
        Ok(out)
    }

    fn address_history_complete(&self) -> bool {
        true
    }
}

/// Electrum server: `listunspent` by scripthash and `transaction.broadcast`.
pub struct ElectrumPublisher {
    pub electrum: crate::chain::electrum::Electrum,
}

impl Publisher for ElectrumPublisher {
    fn utxos(&self, address: &Address) -> Result<Vec<Utxo>> {
        let list = self
            .electrum
            .listunspent(&address.script_pubkey())
            .map_err(|e| anyhow!("electrum listunspent: {e}"))?;
        Ok(list
            .into_iter()
            .map(|(txid, vout, value, height)| Utxo {
                outpoint: OutPoint { txid, vout },
                value,
                confirmed: height > 0,
                height: (height > 0).then_some(height),
            })
            .collect())
    }

    fn broadcast(&self, tx: &Transaction) -> Result<Txid> {
        // the server's error object for this request is its answer; "no
        // result" or a reply that did not parse is not
        electrum_broadcast_result(self.electrum.broadcast_split(tx))
    }

    /// `scripthash.get_history` (every transaction of the script the
    /// server knows, in blocks and in its mempool), then `transaction.get`
    /// for each.
    fn spenders_seen(
        &self,
        address: &Address,
        _outpoints: &[OutPoint],
    ) -> Result<Vec<Transaction>> {
        let txids = self
            .electrum
            .history_txids(&address.script_pubkey())
            .map_err(|e| anyhow!("electrum get_history: {e}"))?;
        let mut out = Vec::new();
        for txid in txids {
            let hex = self
                .electrum
                .call(
                    "blockchain.transaction.get",
                    serde_json::json!([txid.to_string()]),
                )
                .map_err(|e| anyhow!("electrum transaction.get: {e}"))?;
            out.push(tx_from_hex(hex.as_str().context("tx hex")?)?);
        }
        Ok(out)
    }

    fn address_history_complete(&self) -> bool {
        true
    }
}

/// Bitcoin Core RPC without a node wallet: `scantxoutset` for UTXOs (confirmed
/// only) and `sendrawtransaction`.
pub struct RpcPublisher {
    pub rpc: crate::chain::rpc::BitcoinCoreRpc,
}

impl Publisher for RpcPublisher {
    fn utxos(&self, address: &Address) -> Result<Vec<Utxo>> {
        Ok(self
            .utxos_many(std::slice::from_ref(address))?
            .pop()
            .unwrap_or_default())
    }

    fn utxos_many(&self, addresses: &[Address]) -> Result<Vec<Vec<Utxo>>> {
        // `raw(<scriptPubKey>)`, not `addr(<address>)`: a chain that keeps
        // Bitcoin's scripts under its own address prefix refuses the latter
        let descs: Vec<String> = addresses
            .iter()
            .map(|a| format!("raw({})", hex::encode(a.script_pubkey().as_bytes())))
            .collect();
        let res = self
            .rpc
            .call("scantxoutset", serde_json::json!(["start", descs]))
            .map_err(|e| anyhow!("scantxoutset: {e}"))?;
        let mut out = vec![Vec::new(); addresses.len()];
        for u in res["unspents"].as_array().cloned().unwrap_or_default() {
            let txid: Txid = u["txid"].as_str().context("txid")?.parse()?;
            let vout = u["vout"].as_u64().context("vout")? as u32;
            let amount = Amount::from_btc(u["amount"].as_f64().context("amount")?)?;
            let spk = ScriptBuf::from_bytes(hex::decode(
                u["scriptPubKey"].as_str().context("scriptPubKey")?,
            )?);
            let Some(i) = addresses.iter().position(|a| a.script_pubkey() == spk) else {
                continue;
            };
            out[i].push(Utxo {
                outpoint: OutPoint { txid, vout },
                value: amount.to_sat(),
                confirmed: true,
                height: u["height"].as_u64().map(|h| h as u32),
            });
        }
        Ok(out)
    }

    fn broadcast(&self, tx: &Transaction) -> Result<Txid> {
        let hex = bitcoin::consensus::encode::serialize_hex(tx);
        let res = self
            .rpc
            .call("sendrawtransaction", serde_json::json!([hex]))
            .map_err(core_broadcast_error)?;
        res.as_str().context("txid")?.parse().context("txid")
    }

    /// `gettxout` for every outpoint (spent, in a block or in the mempool,
    /// when the node has no entry), `gettxspendingprevout` for the mempool's
    /// spenders and `getrawtransaction` for each; an outpoint the node
    /// shows spent with no mempool spender sits in a block this wallet's
    /// ledger has not read, or on another fork, and is an error.
    fn spenders_seen(
        &self,
        _address: &Address,
        outpoints: &[OutPoint],
    ) -> Result<Vec<Transaction>> {
        if outpoints.is_empty() {
            return Ok(Vec::new());
        }
        let mut gone: Vec<OutPoint> = Vec::new();
        for o in outpoints {
            let res = self
                .rpc
                .call(
                    "gettxout",
                    serde_json::json!([o.txid.to_string(), o.vout, true]),
                )
                .map_err(|e| anyhow!("gettxout: {e}"))?;
            if res.is_null() {
                gone.push(*o);
            }
        }
        let asked: Vec<serde_json::Value> = outpoints
            .iter()
            .map(|o| serde_json::json!({"txid": o.txid.to_string(), "vout": o.vout}))
            .collect();
        let res = self
            .rpc
            .call("gettxspendingprevout", serde_json::json!([asked]))
            .map_err(|e| anyhow!("gettxspendingprevout: {e}"))?;
        let answers = res
            .as_array()
            .context("gettxspendingprevout: not an array")?;
        if answers.len() != outpoints.len() {
            bail!(
                "gettxspendingprevout answered for {} of {} outpoints",
                answers.len(),
                outpoints.len()
            );
        }
        let mut seen: Vec<String> = Vec::new();
        let mut out = Vec::new();
        for (o, r) in outpoints.iter().zip(answers) {
            let txid = match &r["spendingtxid"] {
                serde_json::Value::Null => {
                    if gone.contains(o) {
                        bail!(
                            "the node shows {o} spent in a block this wallet's ledger has not read (or on another fork): run `sb sync` and run again"
                        );
                    }
                    continue;
                }
                v => v.as_str().context("gettxspendingprevout: spendingtxid")?,
            };
            if seen.iter().any(|s| s == txid) {
                continue;
            }
            seen.push(txid.to_string());
            let hex = self
                .rpc
                .call("getrawtransaction", serde_json::json!([txid]))
                .map_err(|e| anyhow!("getrawtransaction: {e}"))?;
            out.push(tx_from_hex(hex.as_str().context("tx hex")?)?);
        }
        Ok(out)
    }
}

/// A transaction with these outputs and no inputs, framed the way Bitcoin
/// Core's `createrawtransaction` writes it (legacy framing: version, empty
/// input list, outputs, lock time). The segwit framing would put a marker
/// and flag where Core expects the input count, and Core rejects it.
pub fn unfunded_hex(outputs: &[bitcoin::TxOut]) -> String {
    use bitcoin::consensus::Encodable;
    let mut v = Vec::new();
    v.extend_from_slice(&2i32.to_le_bytes());
    v.push(0);
    bitcoin::VarInt(outputs.len() as u64)
        .consensus_encode(&mut v)
        .expect("vec");
    for o in outputs {
        o.consensus_encode(&mut v).expect("vec");
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    hex::encode(v)
}

/// A transparent destination as the command line takes it: an address of
/// `network`, or `script:<hex>`, the output script itself. The script form
/// is for a chain that keeps Bitcoin's scripts under its own address
/// prefix, and for output types this build's address parser does not know.
pub fn destination_script(to: &str, network: bitcoin::Network) -> Result<ScriptBuf> {
    if let Some(h) = to.strip_prefix("script:") {
        let bytes = hex::decode(h).map_err(|_| anyhow!("script:<hex>: not hex"))?;
        if bytes.is_empty() {
            bail!("script:<hex>: an empty script");
        }
        return Ok(ScriptBuf::from_bytes(bytes));
    }
    Ok(to
        .parse::<Address<bitcoin::address::NetworkUnchecked>>()?
        .require_network(network)?
        .script_pubkey())
}

/// How a destination script is shown: its address on the network, or
/// `script:<hex>` when Bitcoin has no address for it — a witness version
/// above 1 (a P2MR output of a post-quantum chain) would print as an address
/// that no node of that chain accepts. What this prints, `destination_script`
/// reads back.
pub fn destination_label(spk: &bitcoin::Script, network: bitcoin::Network) -> String {
    let known = spk.witness_version().is_none_or(|v| v.to_num() <= 1);
    match Address::from_script(spk, network) {
        Ok(a) if known => a.to_string(),
        _ => format!("script:{}", hex::encode(spk.as_bytes())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A publisher over an in-memory coin list.
    struct Coins(RefCell<Vec<(ScriptBuf, Utxo)>>, RefCell<Vec<Transaction>>);

    impl Publisher for Coins {
        fn utxos(&self, address: &Address) -> Result<Vec<Utxo>> {
            let spk = address.script_pubkey();
            Ok(self
                .0
                .borrow()
                .iter()
                .filter(|(s, _)| *s == spk)
                .map(|(_, u)| u.clone())
                .collect())
        }
        fn broadcast(&self, tx: &Transaction) -> Result<Txid> {
            self.1.borrow_mut().push(tx.clone());
            Ok(tx.compute_txid())
        }
        fn spenders_seen(
            &self,
            _address: &Address,
            _outpoints: &[OutPoint],
        ) -> Result<Vec<Transaction>> {
            Ok(self.1.borrow().clone())
        }
    }

    #[test]
    fn a_destination_is_shown_as_an_address_or_as_the_script_it_reads_back() {
        let net = bitcoin::Network::Signet;
        for hexspk in [
            // P2WPKH: an address
            "00146a2e24cf04e2a0077bda27faf94badb227ac12bf",
            // witness version 2 (P2MR): the script
            "522062b0c62ffe2e8464b928002dc7034f2c6807afb9ad2b2d8268b02c4221d3095a",
            // no address at all: the script
            "6a0468656c6c6f",
        ] {
            let spk = ScriptBuf::from_bytes(hex::decode(hexspk).unwrap());
            let shown = destination_label(&spk, net);
            assert_eq!(
                shown.starts_with("script:"),
                !hexspk.starts_with("0014"),
                "{shown}"
            );
            assert_eq!(destination_script(&shown, net).unwrap(), spk);
        }
    }

    #[test]
    fn a_destination_is_an_address_of_the_network_or_a_script() {
        let addr = "bcrt1qevt4t9l5m9ag4ler7hrkm5fl2lt53tver0qf55";
        let spk = "0014cb175597f4d97a8aff23f5c76dd13f57d748ad99";
        let by_addr = destination_script(addr, bitcoin::Network::Regtest).unwrap();
        assert_eq!(hex::encode(by_addr.as_bytes()), spk);
        let by_script =
            destination_script(&format!("script:{spk}"), bitcoin::Network::Regtest).unwrap();
        assert_eq!(by_script, by_addr);
        // a witness version the address parser has no name for
        let v2 = format!("script:5220{}", "ab".repeat(32));
        assert_eq!(
            destination_script(&v2, bitcoin::Network::Bitcoin)
                .unwrap()
                .len(),
            34
        );
        assert!(destination_script(addr, bitcoin::Network::Bitcoin).is_err());
        assert!(destination_script("script:", bitcoin::Network::Regtest).is_err());
        assert!(destination_script("script:zz", bitcoin::Network::Regtest).is_err());
        // an address of another prefix is refused, not guessed at
        assert!(
            destination_script(
                "qcrt1qevt4t9l5m9ag4ler7hrkm5fl2lt53tvedqtpqe",
                bitcoin::Network::Regtest
            )
            .is_err()
        );
    }

    fn utxo(n: u8, value: u64, confirmed: bool) -> Utxo {
        Utxo {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([n; 32]),
                vout: 0,
            },
            value,
            confirmed,
            height: confirmed.then_some(1),
        }
    }

    #[test]
    fn derivation_is_deterministic_and_index_zero_is_the_legacy_key() {
        let fw = FundingWallet::new([7u8; 32], Network::Regtest);
        let legacy = {
            let mut raw = [0u8; 32];
            Hkdf::<Sha256>::new(None, &[7u8; 32])
                .expand(b"sb/v1/funding", &mut raw)
                .unwrap();
            let sk = SecretKey::from_slice(&raw).unwrap();
            Address::p2wpkh(
                &CompressedPublicKey(sk.public_key(&Secp256k1::new())),
                Network::Regtest,
            )
        };
        assert_eq!(fw.key(Chain::Receive, 0).unwrap().address, legacy);
        let mut seen = std::collections::HashSet::new();
        for chain in [Chain::Receive, Chain::Change] {
            for i in 0..4 {
                assert!(seen.insert(fw.key(chain, i).unwrap().address));
                assert_eq!(
                    fw.key(chain, i).unwrap().address,
                    fw.key(chain, i).unwrap().address
                );
            }
        }
        assert_eq!(
            fw.receive_address(FundingState {
                receive: 2,
                change: 9
            })
            .unwrap(),
            fw.key(Chain::Receive, 2).unwrap().address
        );
    }

    #[test]
    fn coins_are_found_on_both_chains_and_counters_advance() {
        let fw = FundingWallet::new([1u8; 32], Network::Regtest);
        let pubs = Coins(RefCell::new(vec![]), RefCell::new(vec![]));
        let st = FundingState::default();
        let (coins, next) = fw.coins(&pubs, st).unwrap();
        assert!(coins.is_empty());
        assert_eq!(next, st);
        // a coin on receive 3 (within the gap) and on change 1
        pubs.0.borrow_mut().push((
            fw.key(Chain::Receive, 3).unwrap().address.script_pubkey(),
            utxo(1, 10_000, true),
        ));
        pubs.0.borrow_mut().push((
            fw.key(Chain::Change, 1).unwrap().address.script_pubkey(),
            utxo(2, 20_000, false),
        ));
        // beyond the gap: not seen
        pubs.0.borrow_mut().push((
            fw.key(Chain::Receive, GAP + 1)
                .unwrap()
                .address
                .script_pubkey(),
            utxo(3, 99_000, true),
        ));
        let (coins, next) = fw.coins(&pubs, st).unwrap();
        assert_eq!(coins.len(), 2);
        assert_eq!(
            next,
            FundingState {
                receive: 4,
                change: 2
            }
        );
        // with the counters advanced the far coin comes into view
        let (coins, next2) = fw.coins(&pubs, next).unwrap();
        assert_eq!(coins.len(), 3);
        assert_eq!(next2.receive, GAP + 2);
    }

    #[test]
    fn build_tx_signs_every_input_with_its_own_key_and_pays_change_to_a_fresh_address() {
        let fw = FundingWallet::new([2u8; 32], Network::Regtest);
        let a = fw.key(Chain::Receive, 0).unwrap();
        let b = fw.key(Chain::Change, 4).unwrap();
        let coins = vec![
            Coin {
                utxo: utxo(1, 30_000, true),
                chain: Chain::Receive,
                index: 0,
            },
            Coin {
                utxo: utxo(2, 25_000, true),
                chain: Chain::Change,
                index: 4,
            },
            Coin {
                utxo: utxo(3, 90_000, false),
                chain: Chain::Receive,
                index: 1,
            },
        ];
        let st = FundingState {
            receive: 2,
            change: 5,
        };
        let out = TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: ScriptBuf::new_op_return([1u8; 4]),
        };
        let (tx, next) = fw.build_tx(&coins, st, vec![out], 1).unwrap();
        // both confirmed coins (largest first), the unconfirmed one untouched
        assert_eq!(tx.input.len(), 2);
        assert_eq!(tx.input[0].previous_output, coins[0].utxo.outpoint);
        assert_eq!(tx.input[1].previous_output, coins[1].utxo.outpoint);
        assert_eq!(tx.output.len(), 2);
        assert_eq!(
            tx.output[1].script_pubkey,
            fw.key(Chain::Change, 5).unwrap().address.script_pubkey()
        );
        assert_eq!(
            next,
            FundingState {
                receive: 2,
                change: 6
            }
        );
        // the witnesses verify against their own keys
        let secp = Secp256k1::verification_only();
        let mut cache = SighashCache::new(&tx);
        for (i, key) in [&a, &b].into_iter().enumerate() {
            let sighash = cache
                .p2wpkh_signature_hash(
                    i,
                    &key.address.script_pubkey(),
                    Amount::from_sat(coins[i].utxo.value),
                    EcdsaSighashType::All,
                )
                .unwrap();
            let w = &tx.input[i].witness;
            let sig = bitcoin::ecdsa::Signature::from_slice(&w[0]).unwrap();
            assert_eq!(w[1], key.pk.to_bytes());
            secp.verify_ecdsa(
                &Message::from_digest(sighash.to_byte_array()),
                &sig.signature,
                &key.pk.0,
            )
            .unwrap();
        }
        // exact spend leaves no change output and no counter change
        let fee = 11 + 68 * 2 + (9 + 6) + 31;
        let out = TxOut {
            value: Amount::from_sat(55_000 - fee),
            script_pubkey: ScriptBuf::new_op_return([1u8; 4]),
        };
        let (tx, next) = fw.build_tx(&coins[..2], st, vec![out], 1).unwrap();
        assert_eq!(tx.output.len(), 1);
        assert_eq!(next, st);
        // too little, and nothing at all
        let out = TxOut {
            value: Amount::from_sat(60_000),
            script_pubkey: ScriptBuf::new_op_return([1u8; 4]),
        };
        let e = fw
            .build_tx(&coins[..2], st, vec![out], 1)
            .unwrap_err()
            .to_string();
        assert!(e.contains("need 60000"), "{e}");
        let e = fw.build_tx(&[], st, vec![], 1).unwrap_err().to_string();
        assert!(e.contains("no confirmed coins"), "{e}");
    }

    #[test]
    fn pay_looks_coins_up_and_builds() {
        let fw = FundingWallet::new([3u8; 32], Network::Regtest);
        let pubs = Coins(RefCell::new(vec![]), RefCell::new(vec![]));
        pubs.0.borrow_mut().push((
            fw.key(Chain::Receive, 0).unwrap().address.script_pubkey(),
            utxo(1, 10_000, true),
        ));
        let out = TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new_op_return([0u8; 4]),
        };
        let (tx, next) = fw
            .pay(&pubs, FundingState::default(), vec![out], 2)
            .unwrap();
        assert_eq!(tx.input.len(), 1);
        assert_eq!(
            next,
            FundingState {
                receive: 1,
                change: 1
            }
        );
        assert_eq!(pubs.broadcast(&tx).unwrap(), tx.compute_txid());
    }

    #[test]
    fn a_shrincs_leaf_spends_a_vault_coin_under_the_drafted_rules() {
        // a vault key of the drafted rules beside a funding coin: the plan
        // counts each input at its size, the SHRINCS input is signed over
        // the branch's script-path message and its witness has the branch's
        // shape, the funding input as before
        let wallet = FundingWallet::new([3u8; 32], bitcoin::Network::Regtest);
        let key = sb_shrincs::Key::derive(
            &[3u8; 32],
            "sb/v1/vault/shrincs/0",
            sb_shrincs::Structure::vault(),
        )
        .unwrap();
        let vault = sb_shrincs::script::single_leaf_output(key.public());
        let coins = vec![
            Spendable {
                utxo: utxo(1, 100_000, true),
                spender: Spender::Shrincs {
                    key: &key,
                    counter: Some(3),
                },
            },
            Spendable {
                utxo: utxo(2, 40_000, true),
                spender: Spender::Funding {
                    chain: Chain::Receive,
                    index: 0,
                },
            },
        ];
        let dest = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0xdd; 20]].concat());
        let out = TxOut {
            value: Amount::from_sat(120_000),
            script_pubkey: dest,
        };
        let plan = plan_inputs(&coins, std::slice::from_ref(&out), 2, &vault, false).unwrap();
        assert_eq!(
            plan.inputs,
            vec![0, 1],
            "largest first, then the funding coin"
        );
        let sig_len = sb_shrincs::stateful_signature_len(key.structure(), 3).unwrap();
        // the change is the vault's P2MR output, 43 vB
        let vbytes = 11 + sb_shrincs::input_vbytes(sig_len) + 68 + (9 + 22) + 43;
        assert_eq!(plan.fee, 2 * vbytes);
        let (tx, change) = wallet
            .build_tx_spending(
                &coins,
                FundingState::default(),
                vec![out],
                2,
                vault.clone(),
                false,
            )
            .unwrap();
        assert!(change);
        assert_eq!(tx.input.len(), 2);
        // the SHRINCS input: [sig, leaf, control], the signature over the
        // branch's message, stateful at counter 3 (leaf depth 4)
        let w = &tx.input[0].witness;
        let (sig, leaf) = sb_shrincs::script::leaf_of_witness(w).unwrap();
        assert_eq!(leaf, sb_shrincs::script::leaf(key.public()));
        assert_eq!(sig.len(), sig_len);
        assert_eq!(sb_shrincs::leaf_depth(&sig), Some(4));
        let prevouts = [
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: vault.clone(),
            },
            TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: wallet
                    .key(Chain::Receive, 0)
                    .unwrap()
                    .address
                    .script_pubkey(),
            },
        ];
        let msg = sb_shrincs::sighash::script_path(
            &tx,
            0,
            &prevouts,
            &sb_shrincs::script::tapleaf_hash(&leaf),
        );
        assert!(sb_shrincs::verify(key.public(), &msg, &sig));
        assert!(!sb_shrincs::verify(key.public(), &[0u8; 32], &sig));
        // the funding input as before, and the change to the vault
        assert_eq!(tx.input[1].witness.len(), 2);
        assert!(tx.output.iter().any(|o| o.script_pubkey == vault));
        // the stateless half on request; an exhausted leaf is an error, not
        // a stateless signature
        let recovery = vec![Spendable {
            utxo: utxo(1, 100_000, true),
            spender: Spender::Shrincs {
                key: &key,
                counter: None,
            },
        }];
        let out = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0xee; 20]].concat()),
        };
        let (tx, _) = wallet
            .build_tx_spending(
                &recovery,
                FundingState::default(),
                vec![out.clone()],
                1,
                vault.clone(),
                false,
            )
            .unwrap();
        let (sig, _) = sb_shrincs::script::leaf_of_witness(&tx.input[0].witness).unwrap();
        assert_eq!(sig.len(), sb_shrincs::STATELESS_SIGNATURE_SIZE);
        let past = vec![Spendable {
            utxo: utxo(1, 100_000, true),
            spender: Spender::Shrincs {
                key: &key,
                counter: Some(16),
            },
        }];
        let err = wallet
            .build_tx_spending(&past, FundingState::default(), vec![out], 1, vault, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("past the key's 16 leaves"), "{err}");
    }

    #[test]
    fn a_sweep_is_every_coin_and_only_when_asked_for() {
        let coins: Vec<Spendable> = (1..=3u8)
            .map(|n| Spendable {
                utxo: utxo(n, 10_000 * n as u64, n != 2),
                spender: Spender::Funding {
                    chain: Chain::Receive,
                    index: 0,
                },
            })
            .collect();
        // a sweep under a zero-value mark: every coin, confirmed first, largest first
        let mark = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return([7u8; 4]),
        };
        let change = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9u8; 20]));
        let plan = plan_inputs(&coins, std::slice::from_ref(&mark), 1, &change, true).unwrap();
        assert_eq!(plan.inputs, vec![2, 0, 1]);
        assert_eq!(plan.total, 60_000);
        assert_eq!(
            plan.fee,
            11 + 3 * 68 + (9 + mark.script_pubkey.len() as u64) + 31
        );
        // no outputs at all: the same
        assert_eq!(
            plan_inputs(&coins, &[], 1, &change, true).unwrap().inputs,
            vec![2, 0, 1]
        );
        // the same mark without the sweep (an OP_RETURN transfer's carrier
        // is such an output): the first coin that covers the fee
        assert_eq!(
            plan_inputs(&coins, std::slice::from_ref(&mark), 1, &change, false)
                .unwrap()
                .inputs,
            vec![2]
        );
        // something to pay: the first coin that covers it
        let pay = TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new_op_return([7u8; 4]),
        };
        assert_eq!(
            plan_inputs(&coins, std::slice::from_ref(&pay), 1, &change, false)
                .unwrap()
                .inputs,
            vec![2]
        );
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use crate::chain::ChainError;

    fn txid() -> Txid {
        "1111111111111111111111111111111111111111111111111111111111111111"
            .parse()
            .unwrap()
    }

    /// The marker is found through `context`, as the callers wrap it.
    #[test]
    fn a_refusal_is_seen_through_context() {
        let e = anyhow::Error::new(Refused("dust".into())).context("the commit");
        assert!(is_refusal(&e));
        let e = anyhow!("timed out").context("the commit");
        assert!(!is_refusal(&e));
    }

    /// Core: the mempool's and the decoder's verdicts refuse; a gateway's
    /// object, "already in chain", "warming up" and a body that did not
    /// parse do not.
    #[test]
    fn core_refuses_on_its_verdict_alone() {
        for (code, refused) in [
            (-22, true),
            (-25, true),
            (-26, true),
            (-27, false),
            (-28, false),
            (-1, false),
            (-32600, false),
            (504, false),
        ] {
            let m = format!(r#"{{"code":{code},"message":"x"}}"#);
            let e = core_broadcast_error(ChainError::Rpc(m));
            assert_eq!(is_refusal(&e), refused, "code {code}: {e:#}");
        }
        for m in ["no result", "upstream request timeout", "<html>502</html>"] {
            assert!(!is_refusal(&core_broadcast_error(ChainError::Rpc(
                m.into()
            ))));
        }
        assert!(!is_refusal(&core_broadcast_error(ChainError::Http(
            "connection reset".into()
        ))));
    }

    /// Electrum: the server's error object refuses; a connection failure,
    /// "no result" and a reply that is not a txid do not.
    #[test]
    fn electrum_refuses_on_the_servers_error_object_alone() {
        assert_eq!(electrum_broadcast_result(Ok(Ok(txid()))).unwrap(), txid());
        let e = electrum_broadcast_result(Ok(Err(
            "the transaction was rejected by network rules".into()
        )))
        .unwrap_err();
        assert!(is_refusal(&e), "{e:#}");
        for other in [
            ChainError::Http("electrum connection closed".into()),
            ChainError::Rpc("no result".into()),
            ChainError::Rpc("bad txid".into()),
            ChainError::Decode("odd length".into()),
        ] {
            let e = electrum_broadcast_result(Err(other)).unwrap_err();
            assert!(!is_refusal(&e), "{e:#}");
        }
    }
}
