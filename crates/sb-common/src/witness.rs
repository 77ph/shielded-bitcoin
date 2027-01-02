//! The witness carrier's two-transaction publication
//! (`docs/WITNESS-CARRIER.md` §3): a commit transaction pays a P2TR output
//! whose only script path is the envelope tapscript; the reveal
//! transaction spends it through that path, so the envelope bytes sit in
//! its witness at one weight unit per byte. The internal key is the
//! BIP 341 unspendable point, so only the script path exists.

use anyhow::{Context, Result, bail};
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    XOnlyPublicKey,
};

use serde::{Deserialize, Serialize};

use crate::carrier::{
    PqRules, envelope_tapscript, envelope_tapscript_shrincs, envelope_tapscript_wayscript,
    memo_output,
};

use crate::funding::{Coin, DUST_LIMIT, FundingKey, FundingState, FundingWallet, Publisher};

/// BIP 341's "nothing up my sleeve" x-only key, which nobody can sign for.
pub const NUMS_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// The commitment of an envelope: its tapscript, the taproot spend info and
/// the P2TR address that carries it.
pub struct Commitment {
    pub script: ScriptBuf,
    pub spend_info: TaprootSpendInfo,
    pub address: Address,
}

impl Commitment {
    pub fn new(envelope: &[u8], key: &XOnlyPublicKey, network: Network) -> Result<Self> {
        let secp = Secp256k1::new();
        let script = envelope_tapscript(envelope, key);
        let internal = XOnlyPublicKey::from_slice(&NUMS_KEY).expect("valid NUMS key");
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, script.clone())
            .context("taproot leaf")?
            .finalize(&secp, internal)
            .map_err(|_| anyhow::anyhow!("taproot finalize"))?;
        let address = Address::p2tr_tweaked(spend_info.output_key(), network);
        Ok(Commitment {
            script,
            spend_info,
            address,
        })
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.address.script_pubkey()
    }

    fn control_block(&self) -> ControlBlock {
        self.spend_info
            .control_block(&(self.script.clone(), LeafVersion::TapScript))
            .expect("the leaf we built")
    }

    /// The reveal transaction spending `outpoint` (which holds `value`
    /// satoshis at our address): `extra` outputs first, an optional memo,
    /// then the remainder after `fee_rate` to `change`.
    #[allow(clippy::too_many_arguments)]
    pub fn reveal(
        &self,
        key: &FundingKey,
        outpoint: OutPoint,
        value: u64,
        extra: Vec<TxOut>,
        memo: Option<&[u8]>,
        change: &Address,
        fee_rate: u64,
    ) -> Result<Transaction> {
        let extra_sum: u64 = extra.iter().map(|o| o.value.to_sat()).sum();
        let mut outputs = extra;
        if let Some(m) = memo {
            outputs.push(memo_output(m));
        }
        outputs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: change.script_pubkey(),
        });
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: outputs,
        };
        // size with a placeholder signature, then the fee and the remainder
        tx.input[0].witness = self.witness(&[0u8; 64]);
        let fee = tx.vsize() as u64 * fee_rate;
        if value < extra_sum + fee + DUST_LIMIT {
            bail!(
                "commit output holds {value} sat; the reveal needs {extra_sum} for its outputs, {fee} fee and {DUST_LIMIT} change"
            );
        }
        let last = tx.output.len() - 1;
        tx.output[last].value = Amount::from_sat(value - extra_sum - fee);
        let prevout = TxOut {
            value: Amount::from_sat(value),
            script_pubkey: self.script_pubkey(),
        };
        let sighash = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[prevout]),
                TapLeafHash::from_script(&self.script, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .context("taproot sighash")?;
        let secp = Secp256k1::new();
        let sig = secp.sign_schnorr(
            &Message::from_digest(sighash.to_byte_array()),
            &key.keypair(),
        );
        tx.input[0].witness = self.witness(sig.as_ref());
        Ok(tx)
    }

    fn witness(&self, sig: &[u8]) -> Witness {
        let mut w = Witness::new();
        w.push(sig);
        w.push(self.script.as_bytes());
        w.push(self.control_block().serialize());
        w
    }

    /// What the commit output must hold for a reveal with these outputs
    /// at `fee_rate`: their values, the reveal fee and a dust change.
    pub fn required_value(&self, extra: &[TxOut], memo: Option<&[u8]>, fee_rate: u64) -> u64 {
        let extra_sum: u64 = extra.iter().map(|o| o.value.to_sat()).sum();
        let mut outputs = extra.to_vec();
        if let Some(m) = memo {
            outputs.push(memo_output(m));
        }
        outputs.push(TxOut {
            value: Amount::from_sat(DUST_LIMIT),
            script_pubkey: self.address.script_pubkey(),
        });
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: outputs,
        };
        tx.input[0].witness = self.witness(&[0u8; 64]);
        extra_sum + tx.vsize() as u64 * fee_rate + DUST_LIMIT
    }
}

/// A published pair.
pub struct Published {
    pub commit: Transaction,
    pub reveal: Transaction,
    pub next: FundingState,
}

/// Build the commit from the fee wallet's coins and the reveal from it.
#[allow(clippy::too_many_arguments)]
pub fn build_pair(
    fw: &FundingWallet,
    key: &FundingKey,
    coins: &[Coin],
    state: FundingState,
    envelope: &[u8],
    extra: Vec<TxOut>,
    memo: Option<&[u8]>,
    fee_rate: u64,
    network: Network,
) -> Result<Published> {
    let commitment = Commitment::new(envelope, &key.keypair().x_only_public_key().0, network)?;
    let value = commitment.required_value(&extra, memo, fee_rate);
    let (commit, next) = fw.build_tx(
        coins,
        state,
        vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: commitment.script_pubkey(),
        }],
        fee_rate,
    )?;
    let vout = commit
        .output
        .iter()
        .position(|o| o.script_pubkey == commitment.script_pubkey())
        .expect("the output we added") as u32;
    let change = fw.key(crate::funding::Chain::Change, next.change)?.address;
    let next = FundingState {
        receive: next.receive,
        change: next.change + 1,
    };
    let reveal = commitment.reveal(
        key,
        OutPoint {
            txid: commit.compute_txid(),
            vout,
        },
        value,
        extra,
        memo,
        &change,
        fee_rate,
    )?;
    Ok(Published {
        commit,
        reveal,
        next,
    })
}

/// The commitment of an envelope under the drafted post-quantum rules
/// (`docs/WITNESS-CARRIER.md` §9; `docs/POST-QUANTUM.md` §5.1e, §5.1f):
/// the tapscript `<48-byte SHRINCS key> OP_CHECKSHRINCS OP_FALSE OP_IF …
/// OP_ENDIF` as the single leaf of a P2MR output. There is no key path at
/// all: the output is the leaf's root, and only the reveal spends it. The
/// key is one of the fee wallet's [`FundingWallet::carrier_pq_key`]s,
/// derived for this one reveal.
pub struct CommitmentPq {
    pub script: ScriptBuf,
    /// The leaf's tapleaf hash, which is the P2MR output's root.
    pub root: [u8; 32],
    pub address: Address,
    /// Which drafted rules the leaf, the control block, the message and
    /// the signature follow.
    pub rules: PqRules,
}

/// The bytes a carrier key's one signature takes: its first leaf, stateful;
/// under Wayscript one more, the hash-type byte.
fn carrier_sig_len(rules: PqRules) -> usize {
    let body = sb_shrincs::stateful_signature_len(sb_shrincs::Structure::carrier(), 0)
        .expect("counter 0 is within a carrier key");
    match rules {
        PqRules::Branch => body,
        PqRules::Wayscript => body + 1,
    }
}

impl CommitmentPq {
    pub fn new(
        envelope: &[u8],
        key: &[u8; sb_shrincs::PUBLIC_KEY_SIZE],
        network: Network,
        rules: PqRules,
    ) -> Self {
        let (script, root) = match rules {
            PqRules::Branch => {
                let script = envelope_tapscript_shrincs(envelope, key);
                let root = sb_shrincs::script::tapleaf_hash(&script);
                (script, root)
            }
            PqRules::Wayscript => {
                let script = envelope_tapscript_wayscript(envelope, key);
                let root = sb_shrincs::wayscript::tapleaf_hash(&script);
                (script, root)
            }
        };
        let address = sb_shrincs::script::p2mr_address(&root, network);
        CommitmentPq {
            script,
            root,
            address,
            rules,
        }
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.address.script_pubkey()
    }

    /// The key the leaf names.
    pub fn key(&self) -> [u8; sb_shrincs::PUBLIC_KEY_SIZE] {
        // after the push's length byte; under Wayscript after the key-type
        // byte too
        let start = match self.rules {
            PqRules::Branch => 1,
            PqRules::Wayscript => 2,
        };
        let mut k = [0u8; sb_shrincs::PUBLIC_KEY_SIZE];
        k.copy_from_slice(&self.script.as_bytes()[start..start + sb_shrincs::PUBLIC_KEY_SIZE]);
        k
    }

    /// `[signature, leaf, control block]`, the control block one byte and no
    /// path: `0xc1` under the branch (leaf version `0xc0`, the bit the rules
    /// require set), `0xc2` under Wayscript (the leaf version, whole).
    fn witness(&self, sig: &[u8]) -> Witness {
        let control = match self.rules {
            PqRules::Branch => sb_shrincs::script::control_block(&[]),
            PqRules::Wayscript => sb_shrincs::wayscript::control_block(&[]),
        };
        sb_shrincs::script::witness(&[], sig, &self.script, &control)
    }

    /// The reveal with a placeholder signature of the right size, and its
    /// signature message (BIP 341's script path with the branch's
    /// `key_version`). Nothing is signed: the caller records the message
    /// first and signs it with [`Self::sign`] against that record.
    pub fn reveal_message(
        &self,
        outpoint: OutPoint,
        value: u64,
        extra: Vec<TxOut>,
        memo: Option<&[u8]>,
        change: &Address,
        fee_rate: u64,
    ) -> Result<(Transaction, [u8; 32])> {
        let extra_sum: u64 = extra.iter().map(|o| o.value.to_sat()).sum();
        let mut outputs = extra;
        if let Some(m) = memo {
            outputs.push(memo_output(m));
        }
        outputs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: change.script_pubkey(),
        });
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: outputs,
        };
        tx.input[0].witness = self.witness(&vec![0u8; carrier_sig_len(self.rules)]);
        let fee = tx.vsize() as u64 * fee_rate;
        if value < extra_sum + fee + DUST_LIMIT {
            bail!(
                "commit output holds {value} sat; the reveal needs {extra_sum} for its outputs, {fee} fee and {DUST_LIMIT} change"
            );
        }
        let last = tx.output.len() - 1;
        tx.output[last].value = Amount::from_sat(value - extra_sum - fee);
        let msg = self.message_of(&tx, value);
        Ok((tx, msg))
    }

    /// Sign `tx` (from [`Self::reveal_message`]) with the key's first leaf.
    /// Fail-closed: the key must be the leaf's, and the message of `tx`
    /// over a commit output of `value` sat must equal
    /// `recorded`, the message the caller wrote down before calling, or
    /// nothing is signed. The one-time leaf therefore never signs a
    /// message that is not on record (auditor's read, 26 December 2026).
    pub fn sign(
        &self,
        key: &sb_shrincs::Key,
        tx: &mut Transaction,
        value: u64,
        recorded: &[u8; 32],
    ) -> Result<()> {
        if *key.public() != self.key() {
            bail!("the key is not the one the commit's leaf names");
        }
        // the message is computed here from the transaction about to be
        // signed, not taken from the caller: what the caller wrote down
        // and what the leaf signs are compared, not a value with itself
        let msg = self.message_of(tx, value);
        if msg != *recorded {
            bail!(
                "the reveal's message is not the recorded one; the key signs only what is on record (one key, one message)"
            );
        }
        let sig = match self.rules {
            PqRules::Branch => key.sign_stateful(&msg, 0)?,
            PqRules::Wayscript => sb_shrincs::wayscript::sign_stateful(key, &msg, 0)?,
        };
        tx.input[0].witness = self.witness(&sig);
        Ok(())
    }

    /// The message a reveal of this commit signs: the script-path sighash
    /// of `tx`'s one input over the commit output of `value` sat, as
    /// [`Self::reveal_message`] computes it.
    pub fn message_of(&self, tx: &Transaction, value: u64) -> [u8; 32] {
        let prevout = TxOut {
            value: Amount::from_sat(value),
            script_pubkey: self.script_pubkey(),
        };
        match self.rules {
            PqRules::Branch => sb_shrincs::sighash::script_path(tx, 0, &[prevout], &self.root),
            PqRules::Wayscript => sb_shrincs::wayscript::sighash(
                tx,
                0,
                &[prevout],
                &self.root,
                &[],
                &sb_shrincs::wayscript::pubkey(&self.key()),
            ),
        }
    }

    /// What the commit output must hold for a reveal with these outputs at
    /// `fee_rate` (as [`Commitment::required_value`], at this branch's
    /// signature size).
    pub fn required_value(&self, extra: &[TxOut], memo: Option<&[u8]>, fee_rate: u64) -> u64 {
        let extra_sum: u64 = extra.iter().map(|o| o.value.to_sat()).sum();
        let mut outputs = extra.to_vec();
        if let Some(m) = memo {
            outputs.push(memo_output(m));
        }
        outputs.push(TxOut {
            value: Amount::from_sat(DUST_LIMIT),
            script_pubkey: self.address.script_pubkey(),
        });
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: outputs,
        };
        tx.input[0].witness = self.witness(&vec![0u8; carrier_sig_len(self.rules)]);
        extra_sum + tx.vsize() as u64 * fee_rate + DUST_LIMIT
    }
}

/// What a carrier key is derived from (`docs/POST-QUANTUM.md` §5.1e):
/// everything that fixes the reveal's signature message apart from the
/// key itself. For a pair the wallet funds, the commit's txid follows
/// from these and the key, so the message does too, and one key meets
/// one message by derivation. For a commit another wallet funds, the
/// identifier is random and does not bind the coin: there the property
/// rests on the record (the message written before signing) and on
/// [`CommitmentPq::sign`], which signs only a recorded message.
pub struct CarrierKeyFields<'a> {
    pub envelope: &'a [u8],
    /// The reveal's extra outputs (a mint's vault payment).
    pub extra: &'a [TxOut],
    pub memo: Option<&'a [u8]>,
    /// The reveal's change address, fixed before the commit is built.
    pub change: &'a Address,
    /// The reveal's fee rate: a reveal is never re-signed at another one.
    pub fee_rate: u64,
    /// What stands for the commit: its txid as built with a zero key in
    /// the leaf (its inputs, change and value, which the key does not
    /// move) when the wallet funds it; a fresh random value when any
    /// wallet may (`docs/WITNESS-CARRIER.md` §9).
    pub commit_id: &'a [u8; 32],
}

/// The tagged hash of [`CarrierKeyFields`], the salt of
/// [`FundingWallet::carrier_pq_key`].
pub fn carrier_salt(f: &CarrierKeyFields) -> [u8; 32] {
    let mut m = Vec::new();
    let len = |m: &mut Vec<u8>, n: usize| m.extend_from_slice(&(n as u64).to_le_bytes());
    len(&mut m, f.envelope.len());
    m.extend_from_slice(f.envelope);
    len(&mut m, f.extra.len());
    for o in f.extra {
        m.extend_from_slice(&o.value.to_sat().to_le_bytes());
        len(&mut m, o.script_pubkey.len());
        m.extend_from_slice(o.script_pubkey.as_bytes());
    }
    match f.memo {
        Some(x) => {
            m.push(1);
            len(&mut m, x.len());
            m.extend_from_slice(x);
        }
        None => m.push(0),
    }
    let spk = f.change.script_pubkey();
    len(&mut m, spk.len());
    m.extend_from_slice(spk.as_bytes());
    m.extend_from_slice(&f.fee_rate.to_le_bytes());
    m.extend_from_slice(f.commit_id);
    sb_shrincs::script::tagged("sb/carrier/shrincs", &m)
}

/// What a wallet records beside an outbox entry published under the
/// drafted rules, so that the reveal can be rebuilt, and only rebuilt,
/// from the fields its key was derived for: the salt's inputs that are
/// not the entry's own, and the message once signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarrierPqRecord {
    /// The rules the pair was built under. A record is read back only
    /// under a deployment of the same rules ([`Self::check`]): the key it
    /// names was derived for these rules' message and signs no other.
    /// Absent in records written before the Waystone mode existed, which
    /// were all the branch's.
    #[serde(default)]
    pub rules: PqRules,
    /// Hex of [`CarrierKeyFields::commit_id`].
    pub commit_id: String,
    /// Hex of the salt, for the check that the fields still hash to it.
    pub salt: String,
    /// The reveal's change address.
    pub change: String,
    pub fee_rate: u64,
    /// Hex of the message the key signed, once it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The reveal broadcast, once it has been: the key signs nothing after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revealed: Option<String>,
    /// The commit output the key's one message spends (`txid:vout`),
    /// written with the message: a reveal rebuilt later spends this coin
    /// and no other at the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding: Option<String>,
    /// Hex of the signed reveal, kept from before its broadcast: a reveal
    /// the mempool dropped is sent again from these bytes, never signed
    /// again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reveal_hex: Option<String>,
    /// Hex of the commit the wallet built for the pair, kept with the
    /// reveal: a commit the node refused or never saw is sent from these
    /// bytes, and the kept reveal after it. Absent for a template funded by
    /// someone else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_hex: Option<String>,
}

impl CarrierPqRecord {
    pub fn new(f: &CarrierKeyFields, salt: &[u8; 32], rules: PqRules) -> Self {
        CarrierPqRecord {
            rules,
            commit_id: hex::encode(f.commit_id),
            salt: hex::encode(salt),
            change: f.change.to_string(),
            fee_rate: f.fee_rate,
            message: None,
            revealed: None,
            funding: None,
            reveal_hex: None,
            commit_hex: None,
        }
    }

    /// The recorded message, once there is one.
    pub fn recorded_message(&self) -> Result<Option<[u8; 32]>> {
        self.message
            .as_deref()
            .map(|m| -> Result<[u8; 32]> {
                let v = hex::decode(m)?;
                <[u8; 32]>::try_from(v.as_slice()).map_err(|_| anyhow::anyhow!("message length"))
            })
            .transpose()
    }

    /// The recorded funding outpoint, once there is one.
    pub fn funding_outpoint(&self) -> Result<Option<OutPoint>> {
        self.funding
            .as_deref()
            .map(|f| {
                f.parse::<OutPoint>()
                    .map_err(|e| anyhow::anyhow!("funding: {e}"))
            })
            .transpose()
    }

    /// The kept reveal, once there is one.
    pub fn kept_reveal(&self) -> Result<Option<Transaction>> {
        self.reveal_hex
            .as_deref()
            .map(|h| -> Result<Transaction> {
                Ok(bitcoin::consensus::deserialize(&hex::decode(h)?)?)
            })
            .transpose()
    }

    /// The commit the wallet built, when its bytes were kept.
    pub fn kept_commit(&self) -> Result<Option<Transaction>> {
        self.commit_hex
            .as_deref()
            .map(|h| -> Result<Transaction> {
                Ok(bitcoin::consensus::deserialize(
                    &hex::decode(h).context("commit_hex")?,
                )?)
            })
            .transpose()
    }

    pub fn commit_id(&self) -> Result<[u8; 32]> {
        let v = hex::decode(&self.commit_id)?;
        <[u8; 32]>::try_from(v.as_slice()).map_err(|_| anyhow::anyhow!("commit_id length"))
    }

    pub fn change(&self, network: Network) -> Result<Address> {
        Ok(self
            .change
            .parse::<Address<bitcoin::address::NetworkUnchecked>>()?
            .require_network(network)?)
    }

    /// Does the salt still hash from these fields, and is the record of
    /// the deployment's rules? Refuses a reveal whose fields were changed
    /// after the key was derived (another fee rate, another change): the
    /// key would not be the leaf's, and the rule that one key meets one
    /// message holds by construction. Refuses a record made under the
    /// other rules before any key is derived: the same salt under other
    /// rules is another key, and the commit's leaf is the record's rules'.
    pub fn check(&self, f: &CarrierKeyFields, rules: PqRules) -> Result<[u8; 32]> {
        if self.rules != rules {
            bail!(
                "the record was made under {:?} rules and this deployment runs {:?}: a reveal is signed under the rules its commit was built under, by the deployment that built it",
                self.rules,
                rules
            );
        }
        let salt = carrier_salt(f);
        if hex::encode(salt) != self.salt {
            bail!(
                "the reveal's fields are not the ones its key was derived for (envelope, outputs, memo, change {}, fee rate {}); a reveal is never re-signed at other fields: build a new pair",
                self.change,
                self.fee_rate
            );
        }
        Ok(salt)
    }
}

/// A published pair under the drafted rules.
pub struct PublishedPq {
    pub commit: Transaction,
    pub reveal: Transaction,
    pub next: FundingState,
    pub record: CarrierPqRecord,
}

/// [`build_pair`] under the drafted rules: the commit to the P2MR
/// commitment of a key derived for this pair, the reveal signed with that
/// key's first leaf. The commit is built twice over the same coins: first
/// with a zero key in the leaf, whose txid stands for its inputs, change
/// and value in the key's derivation; then with the derived key, which
/// moves nothing but the output's 32-byte root. The second build is
/// checked against the first.
#[allow(clippy::too_many_arguments)]
pub fn build_pair_pq(
    fw: &FundingWallet,
    coins: &[Coin],
    state: FundingState,
    envelope: &[u8],
    extra: Vec<TxOut>,
    memo: Option<&[u8]>,
    fee_rate: u64,
    network: Network,
    rules: PqRules,
) -> Result<PublishedPq> {
    let zero = CommitmentPq::new(
        envelope,
        &[0u8; sb_shrincs::PUBLIC_KEY_SIZE],
        network,
        rules,
    );
    let value = zero.required_value(&extra, memo, fee_rate);
    let output = |spk: ScriptBuf| {
        vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: spk,
        }]
    };
    let (commit0, next) = fw.build_tx(coins, state, output(zero.script_pubkey()), fee_rate)?;
    let change = fw.key(crate::funding::Chain::Change, next.change)?.address;
    let commit_id = commit0.compute_txid().to_byte_array();
    let fields = CarrierKeyFields {
        envelope,
        extra: &extra,
        memo,
        change: &change,
        fee_rate,
        commit_id: &commit_id,
    };
    let salt = carrier_salt(&fields);
    let mut record = CarrierPqRecord::new(&fields, &salt, rules);
    let key = fw.carrier_pq_key(&salt, rules)?;
    let c = CommitmentPq::new(envelope, key.public(), network, rules);
    let (commit, next2) = fw.build_tx(coins, state, output(c.script_pubkey()), fee_rate)?;
    let same = next2 == next
        && commit.input.len() == commit0.input.len()
        && commit
            .input
            .iter()
            .zip(&commit0.input)
            .all(|(a, b)| a.previous_output == b.previous_output)
        && commit.output.len() == commit0.output.len()
        && commit
            .output
            .iter()
            .zip(&commit0.output)
            .all(|(a, b)| a.value == b.value);
    if !same {
        bail!("the commit's shape changed between the key's derivation and its build");
    }
    let vout = commit
        .output
        .iter()
        .position(|o| o.script_pubkey == c.script_pubkey())
        .expect("the output we added") as u32;
    let next = FundingState {
        receive: next.receive,
        change: next.change + 1,
    };
    let (mut reveal, msg) = c.reveal_message(
        OutPoint {
            txid: commit.compute_txid(),
            vout,
        },
        value,
        extra,
        memo,
        &change,
        fee_rate,
    )?;
    record.message = Some(hex::encode(msg));
    record.funding = Some(reveal.input[0].previous_output.to_string());
    let recorded = record
        .recorded_message()?
        .expect("the message was just recorded");
    c.sign(&key, &mut reveal, value, &recorded)?;
    record.reveal_hex = Some(hex::encode(bitcoin::consensus::serialize(&reveal)));
    record.commit_hex = Some(hex::encode(bitcoin::consensus::serialize(&commit)));
    Ok(PublishedPq {
        commit,
        reveal,
        next,
        record,
    })
}

/// Attempts a reveal gets while the network answers that its input is not
/// known: a load-balanced broadcast endpoint can hand the commit to one
/// node and the reveal to another that has not seen the commit yet.
pub const REVEAL_ATTEMPTS: u32 = 5;
/// The pause between those attempts.
pub const REVEAL_PAUSE: std::time::Duration = std::time::Duration::from_secs(3);

/// Broadcast the pair in order: the commit, then the reveal, which is
/// retried `REVEAL_PAUSE` apart while the network has not seen the commit.
/// The error after the last attempt names the commit, which is on the
/// network by then: `publish <label> --reveal` spends it once it is seen.
pub fn broadcast(
    publisher: &dyn Publisher,
    p: &Published,
) -> Result<(bitcoin::Txid, bitcoin::Txid)> {
    broadcast_paced(publisher, p, REVEAL_PAUSE)
}

/// `broadcast` with the pause between reveal attempts given (the tests).
pub fn broadcast_paced(
    publisher: &dyn Publisher,
    p: &Published,
    pause: std::time::Duration,
) -> Result<(bitcoin::Txid, bitcoin::Txid)> {
    let c = publisher.broadcast(&p.commit)?;
    let r = broadcast_reveal_paced(publisher, c, &p.reveal, pause)?;
    Ok((c, r))
}

/// The reveal of a pair whose commit `c` is out: retried `pause` apart
/// while the node has not seen the commit, at most `REVEAL_ATTEMPTS`
/// times; any other refusal, or the last, is the error.
pub fn broadcast_reveal_paced(
    publisher: &dyn Publisher,
    c: bitcoin::Txid,
    reveal: &Transaction,
    pause: std::time::Duration,
) -> Result<bitcoin::Txid> {
    let mut attempt = 1;
    loop {
        match publisher.broadcast(reveal) {
            Ok(r) => return Ok(r),
            Err(e) if attempt < REVEAL_ATTEMPTS && commit_not_seen(&e) => {
                log::warn!(
                    "reveal refused ({e:#}): the commit {c} may not have reached that node yet; attempt {attempt} of {REVEAL_ATTEMPTS}"
                );
                std::thread::sleep(pause);
                attempt += 1;
            }
            Err(e) => {
                return Err(e.context(format!(
                    "commit {c} is published, the reveal is not: once the commit is seen, `sb publish <label> --reveal` spends it"
                )));
            }
        }
    }
}

/// Bitcoin Core's words for an input the node does not know
/// (`bad-txns-inputs-missingorspent`, `missing-inputs`).
fn commit_not_seen(e: &anyhow::Error) -> bool {
    let s = format!("{e:#}").to_lowercase();
    s.contains("missingorspent") || s.contains("missing-inputs") || s.contains("missing inputs")
}

#[cfg(test)]
mod tests {
    use super::*;
    const CANDIDATE_PREFIX: [u8; 4] = *b"btc\x01"; // the paper profile's prefix, for the tests
    use crate::funding::{Chain, Utxo};
    use bitcoin::Txid;

    #[test]
    fn commit_and_reveal_carry_the_envelope() {
        let fw = FundingWallet::new([3u8; 32], Network::Regtest);
        let key = fw.key(Chain::Receive, 0).unwrap();
        let mut env = vec![0u8; 700];
        env[..4].copy_from_slice(&CANDIDATE_PREFIX);
        let coins = vec![Coin {
            utxo: Utxo {
                outpoint: OutPoint {
                    txid: Txid::all_zeros(),
                    vout: 0,
                },
                value: 50_000,
                confirmed: true,
                height: None,
            },
            chain: Chain::Receive,
            index: 0,
        }];
        let extra = vec![TxOut {
            value: Amount::from_sat(5000),
            script_pubkey: ScriptBuf::new_op_return([9u8; 4]),
        }];
        let p = build_pair(
            &fw,
            &key,
            &coins,
            FundingState::default(),
            &env,
            extra.clone(),
            Some(b"sbx\x01m"),
            2,
            Network::Regtest,
        )
        .unwrap();
        // the commit pays a P2TR output; the reveal spends it by script path
        let commitment =
            Commitment::new(&env, &key.keypair().x_only_public_key().0, Network::Regtest).unwrap();
        assert!(
            p.commit
                .output
                .iter()
                .any(|o| o.script_pubkey == commitment.script_pubkey())
        );
        assert!(commitment.script_pubkey().is_p2tr());
        assert_eq!(
            p.reveal.input[0].previous_output.txid,
            p.commit.compute_txid()
        );
        let w = &p.reveal.input[0].witness;
        assert_eq!(w.len(), 3);
        assert_eq!(w[0].len(), 64);
        assert_eq!(&w[1], commitment.script.as_bytes());
        assert_eq!(w[2].len(), 33);
        // the indexer's witness rule finds the envelope and the memo
        let c = crate::carrier::CarrierMode::Witness
            .extract(&p.reveal, &CANDIDATE_PREFIX)
            .unwrap()
            .unwrap();
        assert_eq!(c.envelope, env);
        assert_eq!(c.memo, Some(b"sbx\x01m".to_vec()));
        // outputs: the extra one, the memo, the change; values add up
        assert_eq!(p.reveal.output.len(), 3);
        assert_eq!(p.reveal.output[0], extra[0]);
        let commit_value = p
            .commit
            .output
            .iter()
            .find(|o| o.script_pubkey == commitment.script_pubkey())
            .unwrap()
            .value
            .to_sat();
        let reveal_out: u64 = p.reveal.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(commit_value - reveal_out, p.reveal.vsize() as u64 * 2);
        assert!(p.reveal.output[2].value.to_sat() >= DUST_LIMIT);
        assert_eq!(p.next.change, 2, "commit change and reveal change");
        // the signature verifies under the key against the script-path sighash
        let prevout = TxOut {
            value: Amount::from_sat(commit_value),
            script_pubkey: commitment.script_pubkey(),
        };
        let sighash = SighashCache::new(&p.reveal)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[prevout]),
                TapLeafHash::from_script(&commitment.script, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .unwrap();
        let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&w[0]).unwrap();
        Secp256k1::verification_only()
            .verify_schnorr(
                &sig,
                &Message::from_digest(sighash.to_byte_array()),
                &key.keypair().x_only_public_key().0,
            )
            .unwrap();
        // the control block commits to the NUMS internal key
        let cb = ControlBlock::decode(&w[2]).unwrap();
        assert_eq!(cb.internal_key.serialize(), NUMS_KEY);
        assert!(cb.verify_taproot_commitment(
            &Secp256k1::verification_only(),
            commitment.spend_info.output_key().to_x_only_public_key(),
            &commitment.script
        ));
        // too small a commit output
        let e = commitment
            .reveal(&key, OutPoint::null(), 100, vec![], None, &key.address, 1)
            .unwrap_err()
            .to_string();
        assert!(e.contains("commit output holds"), "{e}");
    }

    /// A pair over one 50 000-sat coin, no extra output, no memo.
    fn pair() -> Published {
        let fw = FundingWallet::new([3u8; 32], Network::Regtest);
        let key = fw.key(Chain::Receive, 0).unwrap();
        let mut env = vec![0u8; 700];
        env[..4].copy_from_slice(&CANDIDATE_PREFIX);
        let coins = vec![Coin {
            utxo: Utxo {
                outpoint: OutPoint {
                    txid: Txid::all_zeros(),
                    vout: 0,
                },
                value: 50_000,
                confirmed: true,
                height: None,
            },
            chain: Chain::Receive,
            index: 0,
        }];
        build_pair(
            &fw,
            &key,
            &coins,
            FundingState::default(),
            &env,
            vec![],
            None,
            2,
            Network::Regtest,
        )
        .unwrap()
    }

    /// A network that refuses the reveal `refusals` times with `reason`
    /// and records every transaction handed to it.
    struct Flaky {
        reveal: Txid,
        refusals: std::cell::Cell<u32>,
        reason: &'static str,
        seen: std::cell::RefCell<Vec<Txid>>,
    }

    impl Publisher for Flaky {
        fn utxos(&self, _address: &Address) -> Result<Vec<Utxo>> {
            Ok(vec![])
        }
        fn spenders_seen(
            &self,
            _address: &Address,
            _outpoints: &[bitcoin::OutPoint],
        ) -> Result<Vec<Transaction>> {
            Ok(vec![])
        }
        fn broadcast(&self, tx: &Transaction) -> Result<Txid> {
            let txid = tx.compute_txid();
            self.seen.borrow_mut().push(txid);
            if txid == self.reveal && self.refusals.get() > 0 {
                self.refusals.set(self.refusals.get() - 1);
                bail!("broadcast rejected (400): {}", self.reason);
            }
            Ok(txid)
        }
    }

    fn flaky(p: &Published, refusals: u32, reason: &'static str) -> Flaky {
        Flaky {
            reveal: p.reveal.compute_txid(),
            refusals: std::cell::Cell::new(refusals),
            reason,
            seen: std::cell::RefCell::new(vec![]),
        }
    }

    #[test]
    fn the_pair_under_the_waystone_drafts() {
        use crate::carrier::CarrierMode;
        let fw = FundingWallet::new([3u8; 32], Network::Regtest);
        let mut env = vec![0u8; 700];
        env[..4].copy_from_slice(&CANDIDATE_PREFIX);
        let coins = vec![Coin {
            utxo: Utxo {
                outpoint: OutPoint {
                    txid: Txid::all_zeros(),
                    vout: 0,
                },
                value: 50_000,
                confirmed: true,
                height: None,
            },
            chain: Chain::Receive,
            index: 0,
        }];
        let p = build_pair_pq(
            &fw,
            &coins,
            FundingState::default(),
            &env,
            vec![],
            None,
            2,
            Network::Regtest,
            PqRules::Wayscript,
        )
        .unwrap();
        // the commit pays a P2MR output whose root is the Wayscript leaf's
        // hash; the reveal spends it with [signature ‖ 0x01, leaf, 0xc2]
        let vout = p.reveal.input[0].previous_output.vout as usize;
        let out = &p.commit.output[vout];
        let root = sb_shrincs::script::p2mr_root(&out.script_pubkey).unwrap();
        let w = &p.reveal.input[0].witness;
        assert_eq!(w.len(), 3);
        assert_eq!(w.nth(2), Some(&[0xc2u8][..]));
        let (sig, leaf) = sb_shrincs::wayscript::leaf_of_witness(w).unwrap();
        assert_eq!(sig.len(), 549);
        assert_eq!(*sig.last().unwrap(), sb_shrincs::wayscript::SIGHASH_ALL);
        assert_eq!(sb_shrincs::wayscript::tapleaf_hash(&leaf), root);
        assert_eq!(&leaf.as_bytes()[..2], &[0x31, 0x40]);
        assert_eq!(&leaf.as_bytes()[50..53], &[0xac, 0x00, 0x63]);
        // the signature verifies under Wayscript's message for the leaf's
        // key, and under nothing else: not the branch's message, not the
        // branch's context
        let pubkey = leaf.as_bytes()[1..50].to_vec();
        let msg = sb_shrincs::wayscript::sighash(
            &p.reveal,
            0,
            std::slice::from_ref(out),
            &root,
            &[],
            &pubkey,
        );
        assert!(sb_shrincs::wayscript::verify(&pubkey, &msg, &sig));
        let branch_msg =
            sb_shrincs::sighash::script_path(&p.reveal, 0, std::slice::from_ref(out), &root);
        assert_ne!(branch_msg, msg);
        let pk: [u8; 48] = pubkey[1..].try_into().unwrap();
        assert!(!sb_shrincs::verify(&pk, &msg, &sig[..548]));
        assert!(!sb_shrincs::verify(&pk, &branch_msg, &sig[..548]));
        // the rule locates the envelope, and the other rules see nothing
        let located = CarrierMode::WitnessWayscript
            .extract(&p.reveal, &CANDIDATE_PREFIX)
            .unwrap()
            .unwrap();
        assert_eq!(located.envelope, env);
        assert!(
            CarrierMode::WitnessShrincs
                .extract(&p.reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert!(
            CarrierMode::Witness
                .extract(&p.reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        // the same salt under the branch's rules is another key: one key
        // never meets the two messages
        let salt: [u8; 32] = hex::decode(&p.record.salt).unwrap().try_into().unwrap();
        assert_eq!(
            fw.carrier_pq_key(&salt, PqRules::Wayscript)
                .unwrap()
                .public(),
            &pk
        );
        assert_ne!(
            fw.carrier_pq_key(&salt, PqRules::Branch).unwrap().public(),
            &pk
        );
        // the record and the fail-closed signer work as under the branch
        assert!(p.record.reveal_hex.is_some() && p.record.funding.is_some());
        assert_eq!(p.record.rules, PqRules::Wayscript);
        // a record written before the Waystone mode existed reads as the
        // branch's
        let old: CarrierPqRecord =
            serde_json::from_str(r#"{"commit_id":"00","salt":"00","change":"x","fee_rate":1}"#)
                .unwrap();
        assert_eq!(old.rules, PqRules::Branch);
        assert!(
            serde_json::to_string(&p.record)
                .unwrap()
                .contains("\"rules\":\"wayscript\"")
        );
        let c = CommitmentPq::new(&env, &pk, Network::Regtest, PqRules::Wayscript);
        assert_eq!(c.key(), pk);
        assert_eq!(c.root, root);
        assert_eq!(c.message_of(&p.reveal, out.value.to_sat()), msg);
        let key = fw.carrier_pq_key(&salt, PqRules::Wayscript).unwrap();
        let mut again = p.reveal.clone();
        let e = c
            .sign(&key, &mut again, out.value.to_sat(), &[0u8; 32])
            .unwrap_err();
        assert!(e.to_string().contains("only what is on record"));
        c.sign(&key, &mut again, out.value.to_sat(), &msg).unwrap();
        assert_eq!(again, p.reveal, "signing again gives the same bytes");
    }

    #[test]
    fn the_pair_under_the_drafted_rules_is_one_key_one_message() {
        use crate::carrier::CarrierMode;
        let fw = FundingWallet::new([3u8; 32], Network::Regtest);
        let mut env = vec![0u8; 700];
        env[..4].copy_from_slice(&CANDIDATE_PREFIX);
        let coins = vec![Coin {
            utxo: Utxo {
                outpoint: OutPoint {
                    txid: Txid::all_zeros(),
                    vout: 0,
                },
                value: 50_000,
                confirmed: true,
                height: None,
            },
            chain: Chain::Receive,
            index: 0,
        }];
        let extra = vec![TxOut {
            value: Amount::from_sat(5000),
            script_pubkey: ScriptBuf::new_op_return([9u8; 4]),
        }];
        let memo: &[u8] = b"sbx\x01m";
        let pair = |fee_rate: u64| {
            build_pair_pq(
                &fw,
                &coins,
                FundingState::default(),
                &env,
                extra.clone(),
                Some(memo),
                fee_rate,
                Network::Regtest,
                PqRules::Branch,
            )
            .unwrap()
        };
        let p = pair(2);
        // the commit pays a P2MR output whose root is the leaf's hash; the
        // reveal spends it with one 548-byte signature of the leaf's key
        let commit_out = p
            .commit
            .output
            .iter()
            .find(|o| sb_shrincs::script::p2mr_root(&o.script_pubkey).is_some())
            .unwrap();
        let w = &p.reveal.input[0].witness;
        assert_eq!(w.len(), 3);
        assert_eq!(w.nth(2), Some(&[0xc1u8][..]));
        let (sig, leaf) = sb_shrincs::script::leaf_of_witness(w).unwrap();
        assert_eq!(sig.len(), 548);
        let root = sb_shrincs::script::tapleaf_hash(&leaf);
        assert_eq!(
            sb_shrincs::script::p2mr_root(&commit_out.script_pubkey),
            Some(root)
        );
        let pk: [u8; 48] = leaf.as_bytes()[1..49].try_into().unwrap();
        let msg =
            sb_shrincs::sighash::script_path(&p.reveal, 0, std::slice::from_ref(commit_out), &root);
        assert!(sb_shrincs::verify(&pk, &msg, &sig));
        assert_eq!(p.record.message.as_deref(), Some(hex::encode(msg).as_str()));
        assert!(p.record.revealed.is_none());
        // the branch's rule reads the envelope back; the other two rules do not
        assert_eq!(
            CarrierMode::WitnessShrincs
                .extract(&p.reveal, &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap()
                .envelope,
            env
        );
        assert!(
            CarrierMode::Witness
                .extract(&p.reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert!(
            CarrierMode::OpReturn
                .extract(&p.reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert!(
            CarrierMode::WitnessShrincs
                .extract(&p.commit, &CANDIDATE_PREFIX)
                .is_none()
        );
        // deterministic: the same fields give the same bytes, key included
        let q = pair(2);
        assert_eq!(q.commit, p.commit);
        assert_eq!(q.reveal, p.reveal);
        assert_eq!(q.record, p.record);
        // another fee rate is another key and another commit: the first key
        // never meets a second message
        let r = pair(3);
        let (_, leaf3) = sb_shrincs::script::leaf_of_witness(&r.reveal.input[0].witness).unwrap();
        assert_ne!(&leaf3.as_bytes()[1..49], &pk[..]);
        assert_ne!(r.commit.compute_txid(), p.commit.compute_txid());
        // the record: its fields hash to its salt, changed ones do not, and
        // the salt gives the wallet's key, which is the leaf's
        let change = p.record.change(Network::Regtest).unwrap();
        let id = p.record.commit_id().unwrap();
        let f = CarrierKeyFields {
            envelope: &env,
            extra: &extra,
            memo: Some(memo),
            change: &change,
            fee_rate: 2,
            commit_id: &id,
        };
        let salt = p.record.check(&f, PqRules::Branch).unwrap();
        // the record crossing into a deployment of the other rules is
        // refused before a key is derived
        assert!(
            p.record
                .check(&f, PqRules::Wayscript)
                .unwrap_err()
                .to_string()
                .contains("made under Branch rules")
        );
        let mut crossed = p.record.clone();
        crossed.rules = PqRules::Wayscript;
        assert!(crossed.check(&f, PqRules::Branch).is_err());
        assert_eq!(hex::encode(salt), p.record.salt);
        assert_eq!(
            fw.carrier_pq_key(&salt, PqRules::Branch).unwrap().public(),
            &pk
        );
        let other_fee = CarrierKeyFields { fee_rate: 3, ..f };
        assert!(
            p.record
                .check(&other_fee, PqRules::Branch)
                .unwrap_err()
                .to_string()
                .contains("never re-signed")
        );
        let other_change = fw.key(Chain::Change, 7).unwrap().address;
        let f2 = CarrierKeyFields {
            change: &other_change,
            ..f
        };
        assert!(p.record.check(&f2, PqRules::Branch).is_err());
        // a key that is not the leaf's is refused before anything is signed
        let c = CommitmentPq::new(&env, &pk, Network::Regtest, PqRules::Branch);
        assert_eq!(c.key(), pk);
        let stranger = fw.carrier_pq_key(&[9u8; 32], PqRules::Branch).unwrap();
        let (mut tx, m) = c
            .reveal_message(
                OutPoint {
                    txid: p.commit.compute_txid(),
                    vout: 0,
                },
                commit_out.value.to_sat(),
                extra.clone(),
                Some(memo),
                &change,
                2,
            )
            .unwrap();
        let value = commit_out.value.to_sat();
        let e = c.sign(&stranger, &mut tx, value, &m).unwrap_err();
        assert!(
            e.to_string()
                .contains("not the one the commit's leaf names")
        );
        // and the leaf's own key signs only the message on record: another
        // message is refused before any signature exists
        let own = fw.carrier_pq_key(&salt, PqRules::Branch).unwrap();
        let e = c.sign(&own, &mut tx, value, &[0u8; 32]).unwrap_err();
        assert!(e.to_string().contains("only what is on record"));
        assert!(tx.input[0].witness.nth(0).unwrap().iter().all(|b| *b == 0));
        // the message is the transaction's, not the caller's: a record of
        // this message over another transaction (the same outputs, another
        // coin) is refused too
        let mut other = tx.clone();
        other.input[0].previous_output.vout = 1;
        let e = c.sign(&own, &mut other, value, &m).unwrap_err();
        assert!(e.to_string().contains("only what is on record"));
        assert_eq!(c.message_of(&tx, value), m);
        c.sign(&own, &mut tx, value, &m).unwrap();
        assert!(sb_shrincs::verify(
            &pk,
            &m,
            tx.input[0].witness.nth(0).unwrap()
        ));
        // the reveal pays its fee at the rate and leaves a change above dust
        let change_value = p.reveal.output.last().unwrap().value.to_sat();
        let fee = commit_out.value.to_sat() - 5000 - change_value;
        assert_eq!(fee, p.reveal.vsize() as u64 * 2);
        assert!(change_value >= DUST_LIMIT);
    }

    #[test]
    fn a_reveal_refused_before_the_commit_is_seen_is_retried() {
        let p = pair();
        let net = flaky(
            &p,
            2,
            "sendrawtransaction RPC error -25: bad-txns-inputs-missingorspent",
        );
        let (c, r) = broadcast_paced(&net, &p, std::time::Duration::ZERO).unwrap();
        assert_eq!(c, p.commit.compute_txid());
        assert_eq!(r, p.reveal.compute_txid());
        // the commit once, the reveal three times (two refusals, then accepted)
        assert_eq!(net.seen.borrow().as_slice(), &[c, r, r, r]);
    }

    #[test]
    fn a_reveal_refused_for_another_reason_fails_at_once_naming_the_commit() {
        let p = pair();
        let net = flaky(&p, 1, "bad-txns-in-belowout");
        let e = format!(
            "{:#}",
            broadcast_paced(&net, &p, std::time::Duration::ZERO).unwrap_err()
        );
        assert!(e.contains(&p.commit.compute_txid().to_string()), "{e}");
        assert!(e.contains("--reveal"), "{e}");
        assert!(e.contains("bad-txns-in-belowout"), "{e}");
        assert_eq!(net.seen.borrow().len(), 2);
    }

    #[test]
    fn a_commit_never_seen_gives_up_after_the_attempts() {
        let p = pair();
        let net = flaky(&p, 100, "missing-inputs");
        let e = format!(
            "{:#}",
            broadcast_paced(&net, &p, std::time::Duration::ZERO).unwrap_err()
        );
        assert!(e.contains("missing-inputs"), "{e}");
        assert_eq!(net.seen.borrow().len() as u32, 1 + REVEAL_ATTEMPTS);
    }
}
