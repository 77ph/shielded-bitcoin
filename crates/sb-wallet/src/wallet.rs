//! Stateful wallet: owned notes, spent/locked status, sent history,
//! incremental scanning with reorg-safe rescans, input selection and
//! transfer construction (paper §10, §16.4, Appendix C).
//!
//! Wallet files are encrypted with a passphrase (Argon2id → ChaCha20-Poly1305,
//! file version 2). Version-1 files (plaintext seed) still load so they can
//! be migrated with [`Wallet::set_passphrase`] + [`Wallet::save`].

use std::collections::HashSet;
use std::path::Path;

use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use sb_circuit::{SwapParams, TransferParams};
use sb_core::address::{Network, PaymentAddress};
use sb_core::event::{AcceptedEvent, txid_hex};
use sb_core::keys::{Seed, WalletKeys};
use sb_core::lock::{LockOpening, Secret};
use sb_core::note::{NotePlaintext, nullifier, nullifier_locked};
use sb_core::tree::NoteTree;
use sb_primitives::encoding::{fr_from_bytes, fr_to_bytes, point_from_bytes, point_to_bytes};
use sb_primitives::{Fr, JubjubAffine};

use crate::builder::{
    BuildError, BuiltBurn, BuiltSwap, BuiltTransfer, Recipient, SpendableNote, SwapInput,
    SwapOutput, build_burn, build_swap_transfer, build_transfer_seeded,
};
use crate::scan::{scan_incoming, scan_outgoing};

/// Default wallet anchor depth `K_wallet` (profile §9).
pub const K_WALLET: u32 = 3;

pub(crate) fn hex_fr(f: &Fr) -> String {
    hex::encode(fr_to_bytes(f))
}

pub(crate) fn fr_hex(s: &str) -> Result<Fr, WalletError> {
    let b = hex::decode(s).map_err(|e| WalletError::Corrupt(e.to_string()))?;
    fr_from_bytes(&b).map_err(|e| WalletError::Corrupt(e.to_string()))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteRecord {
    pub value: u64,
    pub d: String,
    pub rseed: String,
    pub h_body_create: String,
    pub output_index: u64,
    pub pos: u64,
    pub nullifier: String,
    pub height: u32,
    pub txid: String,
    /// Height of the accepted transfer that spent it.
    pub spent_at: Option<u32>,
    /// `h_body` of a built-but-not-yet-accepted transfer that consumes it.
    pub locked_by: Option<String>,
    /// The leaf's `h_aux` slot, hex; empty or zero for a plain note. A
    /// locked note (`docs/SWAP.md`) is spent only through the swap
    /// extension and does not count towards the plain balance.
    #[serde(default)]
    pub h_aux: String,
}

impl NoteRecord {
    /// Is this a plain note (no lock in its slot)?
    pub fn is_plain(&self) -> bool {
        self.h_aux.is_empty() || self.h_aux.bytes().all(|b| b == b'0')
    }

    pub fn h_aux_fr(&self) -> Result<Fr, WalletError> {
        if self.is_plain() {
            Ok(Fr::from(0u64))
        } else {
            fr_hex(&self.h_aux)
        }
    }

    pub fn plaintext(&self) -> Result<NotePlaintext, WalletError> {
        let d = hex::decode(&self.d).map_err(|e| WalletError::Corrupt(e.to_string()))?;
        Ok(NotePlaintext {
            value: self.value,
            d: d.try_into()
                .map_err(|_| WalletError::Corrupt("diversifier".into()))?,
            rseed: fr_hex(&self.rseed)?,
        })
    }

    pub fn spendable(&self) -> Result<SpendableNote, WalletError> {
        Ok(SpendableNote {
            note: self.plaintext()?,
            h_body_create: fr_hex(&self.h_body_create)?,
            output_index: self.output_index,
            pos: self.pos,
        })
    }

    pub fn is_unspent(&self) -> bool {
        self.spent_at.is_none() && self.locked_by.is_none()
    }
}

/// A swap agreement this wallet is a party to (`docs/SWAP.md` §9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapRecord {
    /// `SHA-256(s)`, hex: the agreement's identifier.
    pub hash: String,
    /// `"x"` (holds the secret, locks the note, claims the HTLC) or `"y"`.
    pub role: String,
    /// The secret, hex, when we are X.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub v_sh: u64,
    pub v_btc: u64,
    /// X's refund address (shielded, encoded).
    pub refund_address: String,
    /// Y's shielded address, the locked note's owner.
    #[serde(default)]
    pub owner_address: String,
    pub t_refund: u32,
    pub t_htlc: u32,
    /// Compressed secp256k1 keys, hex: X claims the HTLC, Y refunds it.
    pub btc_pk_x: String,
    #[serde(default)]
    pub btc_pk_y: String,
    /// `h_aux` of the locked note, hex, once agreed.
    #[serde(default)]
    pub h_aux: String,
    /// `offered`, `accepted`, `locked`, `funded`, `claimed`, `refunded`, `done`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_txid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htlc_outpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_txid: Option<String>,
    /// Under a SHRINCS HTLC (`docs/SWAP.md` §9 step 3): the fee rate the
    /// agreement fixes for both parties' spends. The keys keep no counter;
    /// the one stateful leaf signs the one spend the agreement and the
    /// funding fix, and that spend's fee is this rate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htlc_fee_rate: Option<u64>,
    /// The chain height this wallet first saw the swap at (X at the lock, Y
    /// at the check): where its reading of the HTLC's history starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u32>,
    /// What the HTLC key's one stateful leaf signed, written before the
    /// signature: the output and the message. The leaf signs that message
    /// again and no other, whatever the chain shows afterwards (a reorg
    /// that replaces the funding is a second output and a second message:
    /// the stateless half's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htlc_leaf0: Option<HtlcLeafUse>,
    /// Under a SHRINCS HTLC, since #69: the random value in this wallet's
    /// HTLC key's path (`sb/v1/htlc/shrincs/<hash>/<role>/<salt>`), chosen
    /// at the offer or the acceptance. The funding is built after the
    /// agreement names the keys, so the key cannot be derived from it; the
    /// value does what the funding would: another agreement under the same
    /// hash, by a wallet without this record, derives another key and not
    /// this one. A record from before keeps the shorter path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htlc_key_salt: Option<String>,
    /// This wallet's reading of the chain for outputs to the HTLC's
    /// script, kept so that a spend does not read every block since
    /// `since` again: the outputs found in the blocks through `through`,
    /// a height buried by the anchor depth when it was written (a
    /// shallower block can still be replaced, and is read again).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htlc_scan: Option<HtlcScan>,
}

/// The one use of a SHRINCS HTLC key's stateful leaf (`docs/SWAP.md` §9
/// step 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcLeafUse {
    /// `txid:vout` of the HTLC output spent.
    pub outpoint: String,
    /// The signed message, hex: the spend's script-path sighash.
    pub message: String,
}

/// A wallet's settled reading of the outputs to an HTLC's script
/// (`SwapRecord::htlc_scan`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcScan {
    /// The last block read and buried by the anchor depth at the time.
    pub through: u32,
    /// `(height, txid:vout)` of every output to the script in the blocks
    /// from the record's `since` through `through`, in chain order.
    pub outputs: Vec<(u32, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentRecord {
    pub value: u64,
    pub to_d: String,
    pub pos: u64,
    pub height: u32,
    pub txid: String,
    /// `true` when the output went to one of this wallet's own addresses.
    pub is_change: bool,
    /// Enough to rebuild the note we created: for refunding a locked note
    /// (`docs/SWAP.md` §9). Empty on records written before the extension.
    #[serde(default)]
    pub rseed: String,
    #[serde(default)]
    pub h_body_create: String,
    #[serde(default)]
    pub output_index: u64,
    #[serde(default)]
    pub h_aux: String,
    /// The recipient's `pk_d`, compressed hex.
    #[serde(default)]
    pub pk_d: String,
}

/// A fee-vault deposit this wallet made (`docs/FEE-VAULT.md` §8): the
/// account it draws against at that vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeAccountRecord {
    /// The vault's URL when the deposit was made (its address below is
    /// what identifies the vault; the URL may change).
    pub vault: String,
    /// The vault's deposit address: the account belongs to this vault.
    #[serde(default)]
    pub address: String,
    /// Index of the authorization key in the wallet's derivation.
    pub index: u64,
    /// The key's signature scheme (`FEE-VAULT.md` §3); records written
    /// before the field existed are BIP 340's.
    #[serde(default = "bip340")]
    pub scheme: String,
    /// The public key `P`, hex: the x-only key under BIP 340.
    pub key: String,
    /// `h_body` of the deposit transfer, hex.
    pub h_body: String,
    pub value: u64,
    /// Carrier txid once published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
}

fn bip340() -> String {
    "bip340".to_string()
}

/// An operator payout made (or refused) for a withdraw request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutRecord {
    /// Carrier txid of the transfer that requested the payout.
    pub txid: String,
    /// `h_body` of that transfer: what names it however its carrier is
    /// re-published after a reorganisation. Absent in records from before
    /// the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h_body: Option<String>,
    pub amount: u64,
    pub script_hex: String,
    pub paid_txid: Option<String>,
    /// What the payment took from the vault, the amount and the fee, once
    /// signed: reserved against the vault until the chain confirms it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outflow: Option<u64>,
    /// The signed payment, kept for re-broadcast until the chain confirms it
    /// (the record is written before the broadcast).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hex: Option<String>,
}

/// The encrypted file format is `sb_common::filecrypto` (version 2,
/// Argon2id + ChaCha20-Poly1305); this profile's associated data:
const WALLET_AAD: &[u8] = b"sb/v1/wallet";

pub use sb_common::filecrypto::FileCrypto as WalletCrypto;
use sb_common::filecrypto::{CryptoError, EncryptedFile};

/// Plaintext wallet body (also the version-1 file format).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct WalletFile {
    version: u32,
    seed: Zeroizing<String>,
    network: Network,
    deployment: String,
    notes: Vec<NoteRecord>,
    sent: Vec<SentRecord>,
    #[serde(default)]
    payouts: Vec<PayoutRecord>,
    #[serde(default)]
    swaps: Vec<SwapRecord>,
    #[serde(default)]
    fee_accounts: Vec<FeeAccountRecord>,
    /// Next fee-vault authorization key index.
    #[serde(default)]
    fee_deposit_next: u64,
    scanned_events: usize,
    last_scanned_txid: Option<String>,
    #[serde(default)]
    scanned_digest: Option<String>,
    next_address_index: u64,
    /// Next transparent funding receive index (deployment layer, docs/BOUNDARY.md).
    #[serde(default)]
    funding_receive: u32,
    /// Next transparent funding change index.
    #[serde(default)]
    funding_change: u32,
    /// The vault's SHRINCS key state, for an operator of a vault under the
    /// drafted rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault_pq: Option<VaultPqState>,
}

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("corrupt wallet: {0}")]
    Corrupt(String),
    #[error("insufficient spendable balance: have {have}, need {need}")]
    Insufficient { have: u64, need: u64 },
    #[error("amount needs more than two inputs; consolidate first (send to yourself)")]
    NeedsConsolidation,
    #[error("no input is confirmed under the selected anchor")]
    NothingUnderAnchor,
    #[error("build: {0}")]
    Build(#[from] BuildError),
    #[error("wallet file is encrypted; a passphrase is required")]
    PassphraseRequired,
    #[error("wrong passphrase (or corrupt wallet file)")]
    WrongPassphrase,
    #[error("no unspent locked note (or sent locked note) with that lock")]
    NoSuchLockedNote,
    #[error(
        "the vault key's file holds key {key_index} at counter {counter}, past this run's state: another run reserved leaves meanwhile; run again"
    )]
    StaleVaultState { key_index: u32, counter: u64 },
    #[error(
        "the HTLC leaf file holds another record for swap {hash}: its leaf signed the spend of {outpoint} (message {message})"
    )]
    HtlcLeafUsed {
        hash: String,
        outpoint: String,
        message: String,
    },
}

impl From<CryptoError> for WalletError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Corrupt(m) => WalletError::Corrupt(m),
            CryptoError::WrongPassphrase => WalletError::WrongPassphrase,
        }
    }
}

pub struct Wallet {
    seed: Seed,
    crypto: Option<WalletCrypto>,
    pub keys: WalletKeys,
    pub network: Network,
    pub deployment: String,
    pub notes: Vec<NoteRecord>,
    pub sent: Vec<SentRecord>,
    pub payouts: Vec<PayoutRecord>,
    pub swaps: Vec<SwapRecord>,
    pub fee_accounts: Vec<FeeAccountRecord>,
    pub fee_deposit_next: u64,
    pub scanned_events: usize,
    pub last_scanned_txid: Option<[u8; 32]>,
    /// [`scan_digest`] of the scanned events; `None` in a wallet from
    /// before the field, or before the first scan.
    pub scanned_digest: Option<[u8; 32]>,
    pub next_address_index: u64,
    /// Next transparent funding receive index (docs/BOUNDARY.md, "Fee funding").
    pub funding_receive: u32,
    /// Next transparent funding change index.
    pub funding_change: u32,
    /// The state of the vault's SHRINCS key, for an operator wallet of a
    /// vault under the drafted rules (`docs/BOUNDARY.md` "Supply").
    pub vault_pq: Option<VaultPqState>,
}

/// The operator's state for a vault keyed by SHRINCS keys
/// (`docs/POST-QUANTUM.md` §5.1k): which key the chain's current script is,
/// and how many of its leaves this wallet has reserved. The counter is
/// written before a signature is made and never moved back: a reserved leaf
/// that signed nothing is a leaf lost, not a leaf reused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPqState {
    /// The index of the current key (`sb/v1/vault/shrincs/<key_index>`).
    pub key_index: u32,
    /// Leaves of the current key reserved so far: the next counter to sign with.
    pub counter: u64,
    /// A succession this wallet signed and the chain has not shown yet:
    /// sent again at each run and kept until the chain's current script
    /// is this key's, so that the gap between a signature and its block
    /// is told from a real mismatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_succession: Option<PendingSuccession>,
}

/// The signed succession a [`VaultPqState`] waits on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSuccession {
    pub txid: String,
    pub tx_hex: String,
    /// The key the vault is handed from.
    pub from_index: u32,
}

/// The vault key's state lives in a file of its own beside the wallet
/// (`<name>.vault-pq.json`; a key index and a counter are no secret), so
/// that no other command's save of the wallet writes an older counter back
/// over a reserved leaf: only the payout path writes it, and never lower.
pub fn vault_pq_path(wallet_path: &Path) -> std::path::PathBuf {
    wallet_path.with_extension("vault-pq.json")
}

/// The state in its file, `None` when there is none yet.
pub fn load_vault_pq(wallet_path: &Path) -> Result<Option<VaultPqState>, WalletError> {
    match std::fs::read_to_string(vault_pq_path(wallet_path)) {
        Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Write the state, durably (the file flushed, renamed into place, the
/// directory flushed), and never lower than the file holds: a state whose
/// `(key_index, counter)` is below the file's is another run's past, and
/// writing it would hand a reserved leaf back.
pub fn save_vault_pq(wallet_path: &Path, state: &VaultPqState) -> Result<(), WalletError> {
    let path = vault_pq_path(wallet_path);
    if let Some(on_disk) = load_vault_pq(wallet_path)?
        && (on_disk.key_index, on_disk.counter) > (state.key_index, state.counter)
    {
        return Err(WalletError::StaleVaultState {
            key_index: on_disk.key_index,
            counter: on_disk.counter,
        });
    }
    write_durable(&path, serde_json::to_string_pretty(state)?.as_bytes())
}

/// Write `bytes` to `path` durably: a temporary beside it, flushed,
/// renamed into place, the directory flushed.
fn write_durable(path: &Path, bytes: &[u8]) -> Result<(), WalletError> {
    let tmp = path.with_extension("tmp");
    write_private(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        let d = std::fs::File::open(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })?;
        d.sync_all()?;
    }
    Ok(())
}

/// The HTLC keys' leaf records live in a file of their own beside the
/// wallet file (`<name>.htlc-pq.json`, `docs/SWAP.md` §9 step 3): what
/// each swap's one stateful leaf signed, by the swap's hash. The wallet
/// file mirrors the record for the listing, but another command's save of
/// the wallet, from a copy read before the spend, cannot write this file
/// over: `sb htlc claim|refund` alone writes it, an entry once written is
/// never removed or changed, and a spend reads it first.
pub fn htlc_leaf_path(wallet_path: &Path) -> std::path::PathBuf {
    wallet_path.with_extension("htlc-pq.json")
}

/// The leaf records in their file, by the swap's hash; empty when there is
/// no file yet.
pub fn load_htlc_leaves(
    wallet_path: &Path,
) -> Result<std::collections::BTreeMap<String, HtlcLeafUse>, WalletError> {
    match std::fs::read_to_string(htlc_leaf_path(wallet_path)) {
        Ok(text) => Ok(serde_json::from_str(&text)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
        Err(e) => Err(e.into()),
    }
}

/// Record what the leaf of swap `hash` signs, before the signature: the
/// same record again changes nothing; another record for the hash is
/// refused, since the leaf signed that one.
pub fn record_htlc_leaf(
    wallet_path: &Path,
    hash: &str,
    this: &HtlcLeafUse,
) -> Result<(), WalletError> {
    let mut leaves = load_htlc_leaves(wallet_path)?;
    match leaves.get(hash) {
        Some(used) if used == this => return Ok(()),
        Some(used) => {
            return Err(WalletError::HtlcLeafUsed {
                hash: hash.to_string(),
                outpoint: used.outpoint.clone(),
                message: used.message.clone(),
            });
        }
        None => {
            leaves.insert(hash.to_string(), this.clone());
        }
    }
    write_durable(
        &htlc_leaf_path(wallet_path),
        serde_json::to_string_pretty(&leaves)?.as_bytes(),
    )
}

impl Wallet {
    pub fn from_seed(seed: Seed, network: Network, deployment: &str) -> Self {
        let keys = WalletKeys::from_seed(&seed);
        Wallet {
            seed,
            crypto: None,
            keys,
            network,
            deployment: deployment.to_string(),
            notes: Vec::new(),
            sent: Vec::new(),
            payouts: Vec::new(),
            swaps: Vec::new(),
            fee_accounts: Vec::new(),
            fee_deposit_next: 0,
            scanned_events: 0,
            last_scanned_txid: None,
            scanned_digest: None,
            next_address_index: 0,
            funding_receive: 0,
            funding_change: 0,
            vault_pq: None,
        }
    }

    pub fn create<R: RngCore + CryptoRng>(rng: &mut R, network: Network, deployment: &str) -> Self {
        Self::from_seed(Seed::random(rng), network, deployment)
    }

    /// The seed as the file carries it; the copy is erased when dropped.
    pub fn seed_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.seed.0))
    }

    /// Load a wallet file. Version-2 files need `passphrase`; version-1
    /// (plaintext) files load without one.
    pub fn load(path: &Path, passphrase: Option<&str>) -> Result<Self, WalletError> {
        // every copy of the file's plaintext (a version-1 file, a decrypted
        // body) holds the seed and is erased when dropped
        let text = Zeroizing::new(std::fs::read_to_string(path)?);
        #[derive(Deserialize)]
        struct Version {
            #[serde(default)]
            version: u64,
        }
        let probe: Version = serde_json::from_str(&text)?;
        match probe.version {
            1 => Self::from_body(serde_json::from_str(&text)?, None),
            2 => {
                let f: EncryptedFile = serde_json::from_str(&text)?;
                let passphrase = passphrase.ok_or(WalletError::PassphraseRequired)?;
                let (body, crypto) = WalletCrypto::open(&f, passphrase, WALLET_AAD)?;
                let body = Zeroizing::new(body);
                Self::from_body(serde_json::from_slice(&body)?, Some(crypto))
            }
            other => Err(WalletError::Corrupt(format!("unknown version {other}"))),
        }
    }

    fn from_body(f: WalletFile, crypto: Option<WalletCrypto>) -> Result<Self, WalletError> {
        if f.version != 1 {
            return Err(WalletError::Corrupt(format!(
                "unknown body version {}",
                f.version
            )));
        }
        let seed =
            Zeroizing::new(hex::decode(&*f.seed).map_err(|e| WalletError::Corrupt(e.to_string()))?);
        let seed = Seed(
            <[u8; 32]>::try_from(&seed[..])
                .map_err(|_| WalletError::Corrupt("seed length".into()))?,
        );
        let mut w = Self::from_seed(seed, f.network, &f.deployment);
        w.crypto = crypto;
        w.notes = f.notes;
        w.sent = f.sent;
        w.payouts = f.payouts;
        w.swaps = f.swaps;
        w.fee_accounts = f.fee_accounts;
        w.fee_deposit_next = f.fee_deposit_next;
        w.scanned_events = f.scanned_events;
        w.last_scanned_txid = match f.last_scanned_txid {
            Some(s) => {
                let b = hex::decode(&s).map_err(|e| WalletError::Corrupt(e.to_string()))?;
                Some(
                    b.try_into()
                        .map_err(|_| WalletError::Corrupt("txid".into()))?,
                )
            }
            None => None,
        };
        w.scanned_digest = match f.scanned_digest {
            Some(s) => {
                let b = hex::decode(&s).map_err(|e| WalletError::Corrupt(e.to_string()))?;
                Some(
                    b.try_into()
                        .map_err(|_| WalletError::Corrupt("scan digest".into()))?,
                )
            }
            None => None,
        };
        w.next_address_index = f.next_address_index;
        w.funding_receive = f.funding_receive;
        w.funding_change = f.funding_change;
        w.vault_pq = f.vault_pq;
        Ok(w)
    }

    /// Is this wallet saved encrypted?
    pub fn is_encrypted(&self) -> bool {
        self.crypto.is_some()
    }

    /// Encrypt the file under `passphrase` from the next `save` on.
    pub fn set_passphrase<R: RngCore + CryptoRng>(
        &mut self,
        passphrase: &str,
        rng: &mut R,
    ) -> Result<(), WalletError> {
        self.crypto = Some(WalletCrypto::fresh(passphrase, rng)?);
        Ok(())
    }

    fn body(&self) -> WalletFile {
        WalletFile {
            version: 1,
            seed: self.seed_hex(),
            network: self.network,
            deployment: self.deployment.clone(),
            notes: self.notes.clone(),
            sent: self.sent.clone(),
            payouts: self.payouts.clone(),
            swaps: self.swaps.clone(),
            fee_accounts: self.fee_accounts.clone(),
            fee_deposit_next: self.fee_deposit_next,
            scanned_events: self.scanned_events,
            last_scanned_txid: self.last_scanned_txid.map(hex::encode),
            scanned_digest: self.scanned_digest.map(hex::encode),
            next_address_index: self.next_address_index,
            funding_receive: self.funding_receive,
            funding_change: self.funding_change,
            vault_pq: self.vault_pq.clone(),
        }
    }

    /// Forget the scan: the notes, the outgoing records and the scanned
    /// count, so that the next [`scan`](Self::scan) reads the accepted
    /// history from the start (`rescan`).
    pub fn reset_scan(&mut self) {
        self.notes.clear();
        self.sent.clear();
        self.scanned_events = 0;
        self.last_scanned_txid = None;
        self.scanned_digest = None;
    }

    /// Write the wallet file (encrypted when a passphrase is set).
    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        let text = match &self.crypto {
            None => Zeroizing::new(serde_json::to_string_pretty(&self.body())?),
            Some(c) => {
                let plain = Zeroizing::new(serde_json::to_vec(&self.body())?);
                Zeroizing::new(serde_json::to_string_pretty(&c.seal(&plain, WALLET_AAD))?)
            }
        };
        let tmp = path.with_extension("tmp");
        write_private(&tmp, text.as_bytes())?;
        std::fs::rename(tmp, path)?;
        // the rename is durable once the directory is: a counter reserved
        // here (a SHRINCS leaf) must survive a crash that follows the
        // signature it covers
        if let Some(dir) = path.parent() {
            let d = std::fs::File::open(if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            })?;
            d.sync_all()?;
        }
        Ok(())
    }

    /// The wallet's primary address (receive path 0 or the first valid one).
    pub fn default_address(&self) -> PaymentAddress {
        self.keys.ivk.find_address(0).1
    }

    /// A fresh address, advancing the receive-path counter.
    pub fn new_address(&mut self) -> (u64, PaymentAddress) {
        // never the default address again: the first fresh index is the one
        // after the default's, which is not 1 when `d_0` is invalid
        let after_default = self.keys.ivk.find_address(0).0 + 1;
        let (i, a) = self
            .keys
            .ivk
            .find_address(self.next_address_index.max(after_default));
        self.next_address_index = i + 1;
        (i, a)
    }

    /// Spendable balance: unspent, unlocked, plain notes.
    pub fn balance(&self) -> u64 {
        self.notes
            .iter()
            .filter(|n| n.is_unspent() && n.is_plain())
            .map(|n| n.value)
            .sum()
    }

    /// Value held in unspent locked notes we own (claimable with their
    /// preimages, not part of [`Self::balance`]).
    pub fn locked_balance(&self) -> u64 {
        self.notes
            .iter()
            .filter(|n| n.is_unspent() && !n.is_plain())
            .map(|n| n.value)
            .sum()
    }

    /// Scan accepted history incrementally. If the history no longer matches
    /// what was scanned (reorganisation), everything is rescanned from the
    /// start: wallet view is a pure function of seed and history (§16.4).
    pub fn scan(
        &mut self,
        const_salt: &Fr,
        events: &[AcceptedEvent],
        replayed_nullifiers: &HashSet<Fr>,
    ) -> Result<usize, WalletError> {
        let consistent = self.scanned_events <= events.len()
            && match (
                self.scanned_events,
                self.scanned_digest,
                self.last_scanned_txid,
            ) {
                (0, _, _) => true,
                // the digest binds every scanned event in order
                (n, Some(d), _) => scan_digest(&events[..n]) == d,
                // a wallet from before the digest: the last event's txid
                (n, None, Some(txid)) => events[n - 1].txid == txid,
                (_, None, None) => false,
            };
        if !consistent {
            log::warn!("accepted history changed under the wallet; rescanning from the start");
            self.reset_scan();
        }
        let mut new_notes = 0;
        for ev in &events[self.scanned_events..] {
            // incoming
            for r in scan_incoming(&self.keys.ivk, const_salt, ev) {
                let plain = r.h_aux == Fr::from(0u64);
                let nf = if plain {
                    nullifier(&self.keys.sk_nf, &r.note.rho(), r.pos)
                } else {
                    nullifier_locked(&r.note.rho(), r.pos)
                };
                if self.notes.iter().any(|n| n.pos == r.pos) {
                    continue;
                }
                self.notes.push(NoteRecord {
                    value: r.note.value,
                    d: hex::encode(r.note.d),
                    rseed: hex_fr(&r.note.rseed),
                    h_body_create: hex_fr(&r.h_body_create),
                    output_index: r.output_index,
                    pos: r.pos,
                    nullifier: hex_fr(&nf),
                    height: r.height,
                    txid: txid_hex(&r.txid),
                    spent_at: None,
                    locked_by: None,
                    h_aux: if plain {
                        String::new()
                    } else {
                        hex_fr(&r.h_aux)
                    },
                });
                new_notes += 1;
            }
            // spends of our notes by this envelope
            let ours: Vec<usize> = self
                .notes
                .iter()
                .enumerate()
                .filter(|(_, n)| ev.nullifiers.iter().any(|nf| hex_fr(nf) == n.nullifier))
                .map(|(i, _)| i)
                .collect();
            for i in &ours {
                self.notes[*i].spent_at = Some(ev.height);
                self.notes[*i].locked_by = None;
            }
            // outgoing records only for transfers that spent one of our notes
            if !ours.is_empty()
                && let Some(sent) = scan_outgoing(&self.keys.ovk, const_salt, ev)
            {
                for s in sent {
                    let is_change = self
                        .keys
                        .ivk
                        .address_for(s.note.d)
                        .map(|a| a.pk_d == s.pk_d)
                        .unwrap_or(false);
                    self.sent.push(SentRecord {
                        value: s.note.value,
                        to_d: hex::encode(s.note.d),
                        pos: s.pos,
                        height: s.height,
                        txid: txid_hex(&s.txid),
                        is_change,
                        rseed: hex_fr(&s.note.rseed),
                        h_body_create: hex_fr(&ev.h_body),
                        output_index: s.output_index,
                        h_aux: if s.h_aux == Fr::from(0u64) {
                            String::new()
                        } else {
                            hex_fr(&s.h_aux)
                        },
                        pk_d: hex::encode(point_to_bytes(&s.pk_d)),
                    });
                }
            }
            self.scanned_events += 1;
            self.last_scanned_txid = Some(ev.txid);
        }
        self.scanned_digest = Some(scan_digest(&events[..self.scanned_events]));
        // Spends we did not see as envelopes (same seed elsewhere).
        for n in self.notes.iter_mut() {
            if n.spent_at.is_none() && replayed_nullifiers.contains(&fr_hex(&n.nullifier)?) {
                n.spent_at = Some(0);
                n.locked_by = None;
            }
        }
        Ok(new_notes)
    }

    /// Release locks left by transfers that were never accepted.
    pub fn unlock_all(&mut self) {
        for n in self.notes.iter_mut() {
            n.locked_by = None;
        }
    }

    /// Choose up to two unspent notes under `anchor_size` covering `amount`,
    /// largest first.
    pub fn select_inputs(
        &self,
        amount: u64,
        anchor_size: u64,
    ) -> Result<Vec<&NoteRecord>, WalletError> {
        let mut candidates: Vec<&NoteRecord> = self
            .notes
            .iter()
            .filter(|n| n.is_unspent() && n.is_plain() && n.pos < anchor_size)
            .collect();
        if candidates.is_empty() {
            return Err(if self.balance() == 0 {
                WalletError::Insufficient {
                    have: 0,
                    need: amount,
                }
            } else {
                WalletError::NothingUnderAnchor
            });
        }
        candidates.sort_by_key(|n| std::cmp::Reverse(n.value));
        if let Some(exact) = candidates.iter().find(|n| n.value == amount) {
            return Ok(vec![exact]);
        }
        if candidates[0].value >= amount {
            return Ok(vec![candidates[0]]);
        }
        if candidates.len() >= 2 && candidates[0].value + candidates[1].value >= amount {
            return Ok(vec![candidates[0], candidates[1]]);
        }
        let have: u64 = candidates.iter().map(|n| n.value).sum();
        if have >= amount {
            Err(WalletError::NeedsConsolidation)
        } else {
            Err(WalletError::Insufficient { have, need: amount })
        }
    }

    /// Build a payment of `amount` to `to` with change back to this wallet,
    /// anchored at `h_anchor` (tree size `anchor_size`), and lock its inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn build_send<R: RngCore + CryptoRng>(
        &mut self,
        params: &TransferParams,
        const_salt: &[u8; 32],
        tree: &NoteTree,
        h_anchor: u32,
        anchor_size: u64,
        to: PaymentAddress,
        amount: u64,
        rng: &mut R,
    ) -> Result<BuiltTransfer, WalletError> {
        self.build_send_seeded(
            params,
            const_salt,
            tree,
            h_anchor,
            anchor_size,
            to,
            amount,
            None,
            rng,
        )
    }

    /// [`Self::build_send`] with a chosen `rseed` for the payment output
    /// (a fee-vault deposit, `docs/FEE-VAULT.md` §2).
    #[allow(clippy::too_many_arguments)]
    pub fn build_send_seeded<R: RngCore + CryptoRng>(
        &mut self,
        params: &TransferParams,
        const_salt: &[u8; 32],
        tree: &NoteTree,
        h_anchor: u32,
        anchor_size: u64,
        to: PaymentAddress,
        amount: u64,
        rseed: Option<Fr>,
        rng: &mut R,
    ) -> Result<BuiltTransfer, WalletError> {
        let selected: Vec<NoteRecord> = self
            .select_inputs(amount, anchor_size)?
            .into_iter()
            .cloned()
            .collect();
        let inputs: Vec<SpendableNote> = selected
            .iter()
            .map(|n| n.spendable())
            .collect::<Result<_, _>>()?;
        let total: u64 = selected.iter().map(|n| n.value).sum();
        let mut outputs = vec![Recipient {
            address: to,
            value: amount,
        }];
        if total > amount {
            outputs.push(Recipient {
                address: self.default_address(),
                value: total - amount,
            });
        }
        let built = build_transfer_seeded(
            params,
            &self.keys,
            const_salt,
            tree,
            h_anchor,
            anchor_size,
            &inputs,
            &outputs,
            &[rseed],
            rng,
        )?;
        let lock = hex_fr(&built.statement.h_body);
        for n in self.notes.iter_mut() {
            if selected.iter().any(|s| s.pos == n.pos) {
                n.locked_by = Some(lock.clone());
            }
        }
        Ok(built)
    }

    /// Redeem `amount` to `script_pubkey` (`docs/BOUNDARY.md`, "Redeem"): a
    /// burn of our plain notes with the change back to us. The inputs are
    /// locked until the burn is accepted, as for a payment.
    #[allow(clippy::too_many_arguments)]
    pub fn build_withdraw<R: RngCore + CryptoRng>(
        &mut self,
        params: &TransferParams,
        const_salt: &[u8; 32],
        tree: &NoteTree,
        h_anchor: u32,
        anchor_size: u64,
        amount: u64,
        script_pubkey: &[u8],
        rng: &mut R,
    ) -> Result<BuiltBurn, WalletError> {
        let selected: Vec<NoteRecord> = self
            .select_inputs(amount, anchor_size)?
            .into_iter()
            .cloned()
            .collect();
        let inputs: Vec<SpendableNote> = selected
            .iter()
            .map(|n| n.spendable())
            .collect::<Result<_, _>>()?;
        let total: u64 = selected.iter().map(|n| n.value).sum();
        let mut outputs = Vec::new();
        if total > amount {
            outputs.push(Recipient {
                address: self.default_address(),
                value: total - amount,
            });
        }
        let built = build_burn(
            params,
            &self.keys,
            const_salt,
            tree,
            h_anchor,
            anchor_size,
            &inputs,
            &outputs,
            amount,
            script_pubkey,
            rng,
        )?;
        let positions: Vec<u64> = selected.iter().map(|n| n.pos).collect();
        self.lock_inputs(&positions, &built.statement.h_body);
        Ok(built)
    }
}

impl Wallet {
    fn lock_inputs(&mut self, positions: &[u64], h_body: &Fr) {
        let lock = hex_fr(h_body);
        for n in self.notes.iter_mut() {
            if positions.contains(&n.pos) {
                n.locked_by = Some(lock.clone());
            }
        }
    }

    /// Lock `amount` to `owner` under `opening` (we are X): plain inputs of
    /// ours, one locked output, change back to us (`docs/SWAP.md` §9 step 2).
    #[allow(clippy::too_many_arguments)]
    pub fn build_lock<R: RngCore + CryptoRng>(
        &mut self,
        params: &SwapParams,
        const_salt: &[u8; 32],
        tree: &NoteTree,
        h_anchor: u32,
        anchor_size: u64,
        owner: PaymentAddress,
        amount: u64,
        opening: LockOpening,
        rng: &mut R,
    ) -> Result<BuiltSwap, WalletError> {
        let selected = self.select_inputs(amount, anchor_size)?;
        let inputs: Vec<SwapInput> = selected
            .iter()
            .map(|n| n.spendable().map(SwapInput::Plain))
            .collect::<Result<_, _>>()?;
        let positions: Vec<u64> = selected.iter().map(|n| n.pos).collect();
        let total: u64 = selected.iter().map(|n| n.value).sum();
        let mut outputs = vec![SwapOutput {
            recipient: Recipient {
                address: owner,
                value: amount,
            },
            lock: Some(opening),
        }];
        if total > amount {
            outputs.push(SwapOutput {
                recipient: Recipient {
                    address: self.default_address(),
                    value: total - amount,
                },
                lock: None,
            });
        }
        let built = build_swap_transfer(
            params,
            &self.keys,
            const_salt,
            tree,
            h_anchor,
            anchor_size,
            &inputs,
            &outputs,
            rng,
        )?;
        self.lock_inputs(&positions, &built.statement.base.h_body);
        Ok(built)
    }

    /// Claim the locked note whose slot is `opening.commitment()` with
    /// `secret` (we are Y), paying its value to ourselves.
    #[allow(clippy::too_many_arguments)]
    pub fn build_claim<R: RngCore + CryptoRng>(
        &mut self,
        params: &SwapParams,
        const_salt: &[u8; 32],
        tree: &NoteTree,
        h_anchor: u32,
        anchor_size: u64,
        opening: LockOpening,
        secret: Secret,
        rng: &mut R,
    ) -> Result<BuiltSwap, WalletError> {
        let h_aux = hex_fr(&opening.commitment());
        let note = self
            .notes
            .iter()
            .find(|n| n.h_aux == h_aux && n.is_unspent())
            .ok_or(WalletError::NoSuchLockedNote)?;
        if note.pos >= anchor_size {
            return Err(WalletError::NothingUnderAnchor);
        }
        let pos = note.pos;
        let value = note.value;
        let input = SwapInput::Claim {
            note: note.spendable()?,
            opening,
            secret,
        };
        let built = build_swap_transfer(
            params,
            &self.keys,
            const_salt,
            tree,
            h_anchor,
            anchor_size,
            &[input],
            &[SwapOutput {
                recipient: Recipient {
                    address: self.default_address(),
                    value,
                },
                lock: None,
            }],
            rng,
        )?;
        self.lock_inputs(&[pos], &built.statement.base.h_body);
        Ok(built)
    }

    /// Refund a locked note we created (we are X): rebuilt from the sent
    /// record whose slot is `opening.commitment()`, paid back to us.
    #[allow(clippy::too_many_arguments)]
    pub fn build_refund<R: RngCore + CryptoRng>(
        &mut self,
        params: &SwapParams,
        const_salt: &[u8; 32],
        tree: &NoteTree,
        h_anchor: u32,
        anchor_size: u64,
        opening: LockOpening,
        rng: &mut R,
    ) -> Result<BuiltSwap, WalletError> {
        let h_aux = hex_fr(&opening.commitment());
        let sent = self
            .sent
            .iter()
            .find(|s| s.h_aux == h_aux)
            .ok_or(WalletError::NoSuchLockedNote)?;
        if sent.pos >= anchor_size {
            return Err(WalletError::NothingUnderAnchor);
        }
        let d = hex::decode(&sent.to_d).map_err(|e| WalletError::Corrupt(e.to_string()))?;
        let note = SpendableNote {
            note: NotePlaintext {
                value: sent.value,
                d: d.try_into()
                    .map_err(|_| WalletError::Corrupt("diversifier".into()))?,
                rseed: fr_hex(&sent.rseed)?,
            },
            h_body_create: fr_hex(&sent.h_body_create)?,
            output_index: sent.output_index,
            pos: sent.pos,
        };
        let owner_bytes =
            hex::decode(&sent.pk_d).map_err(|e| WalletError::Corrupt(e.to_string()))?;
        let owner: JubjubAffine =
            point_from_bytes(&owner_bytes).map_err(|e| WalletError::Corrupt(e.to_string()))?;
        let value = sent.value;
        let d_refund = self
            .diversifier_for(&opening.pk_refund)
            .ok_or(WalletError::NoSuchLockedNote)?;
        let built = build_swap_transfer(
            params,
            &self.keys,
            const_salt,
            tree,
            h_anchor,
            anchor_size,
            &[SwapInput::Refund {
                note,
                opening,
                owner,
                d_refund,
            }],
            &[SwapOutput {
                recipient: Recipient {
                    address: self.default_address(),
                    value,
                },
                lock: None,
            }],
            rng,
        )?;
        Ok(built)
    }

    /// The diversifier of this wallet's address with transmission key
    /// `pk_d`, searched over the receive paths handed out so far plus a
    /// margin (the address book, not a fixed range).
    pub fn diversifier_for(&self, pk_d: &JubjubAffine) -> Option<[u8; 11]> {
        let upto = self.next_address_index + 32;
        (0..=upto)
            .filter_map(|k| self.keys.ivk.address_at(k))
            .find(|a| a.pk_d == *pk_d)
            .map(|a| a.d)
    }

    /// The nullifier a locked note we created will carry (either path), from
    /// its sent record: to tell a counterparty's claim from a note still
    /// waiting for our refund.
    pub fn sent_lock_nullifier(&self, h_aux: &str) -> Result<Fr, WalletError> {
        let sent = self
            .sent
            .iter()
            .find(|s| s.h_aux == h_aux)
            .ok_or(WalletError::NoSuchLockedNote)?;
        let rseed = fr_hex(&sent.rseed)?;
        let rho = sb_primitives::poseidon::native::hash(
            sb_primitives::tags::t_rho(),
            std::slice::from_ref(&rseed),
        );
        Ok(nullifier_locked(&rho, sent.pos))
    }

    /// The swap record with this hash, if any.
    pub fn swap_mut(&mut self, hash: &str) -> Option<&mut SwapRecord> {
        self.swaps.iter_mut().find(|s| s.hash == hash)
    }

    pub fn swap(&self, hash: &str) -> Option<&SwapRecord> {
        self.swaps.iter().find(|s| s.hash == hash)
    }
}

/// Wallet anchor policy: the newest anchor a transfer included at
/// `replayed_tip + 1` may use under `K_wallet`.
pub fn anchor_for(replayed_tip: u32, k_wallet: u32) -> u32 {
    (replayed_tip + 1).saturating_sub(k_wallet)
}

/// Write `bytes` to a fresh file the owner alone can read: a wallet holds
/// the spending keys, in clear without a passphrase.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    // flushed to the device before the rename makes it the file
    f.sync_all()
}

/// What the wallet has scanned, bound in order: a digest over every
/// accepted event's txid and height up to the scanned count. A history
/// rewritten under the wallet anywhere before its last scanned event —
/// not only at the end — fails it and the wallet rescans from the start.
pub fn scan_digest(events: &[AcceptedEvent]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"sb-wallet/scan/");
    for ev in events {
        h.update(ev.txid);
        h.update(ev.height.to_le_bytes());
    }
    h.finalize().into()
}

#[cfg(test)]
mod private_branches {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// The HTLC leaf file: empty until written; a swap's record is written
    /// once, the same again changes nothing, another for the swap is
    /// refused; other swaps' records stay (#69).
    #[test]
    fn the_htlc_leaf_file_is_written_once_per_swap() {
        let dir = std::env::temp_dir().join(format!("sb-htlc-leaf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("lp.json");
        assert!(htlc_leaf_path(&wallet).ends_with("lp.htlc-pq.json"));
        assert!(load_htlc_leaves(&wallet).unwrap().is_empty());
        let a = HtlcLeafUse {
            outpoint: format!("{}:0", "aa".repeat(32)),
            message: "11".repeat(32),
        };
        record_htlc_leaf(&wallet, "h1", &a).unwrap();
        record_htlc_leaf(&wallet, "h1", &a).unwrap();
        let other = HtlcLeafUse {
            message: "22".repeat(32),
            ..a.clone()
        };
        assert!(matches!(
            record_htlc_leaf(&wallet, "h1", &other),
            Err(WalletError::HtlcLeafUsed { ref hash, .. }) if hash == "h1"
        ));
        record_htlc_leaf(&wallet, "h2", &other).unwrap();
        let leaves = load_htlc_leaves(&wallet).unwrap();
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves["h1"], a);
        assert_eq!(leaves["h2"], other);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The vault key's state file: none until written; a state below the
    /// file's is refused, one at or above it is written (#69).
    #[test]
    fn the_vault_state_file_never_goes_back() {
        let dir = std::env::temp_dir().join(format!("sb-vault-pq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("op.json");
        assert!(vault_pq_path(&wallet).ends_with("op.vault-pq.json"));
        assert!(load_vault_pq(&wallet).unwrap().is_none());
        let s = |key_index, counter| VaultPqState {
            key_index,
            counter,
            pending_succession: None,
        };
        save_vault_pq(&wallet, &s(0, 3)).unwrap();
        assert_eq!(load_vault_pq(&wallet).unwrap(), Some(s(0, 3)));
        assert!(matches!(
            save_vault_pq(&wallet, &s(0, 2)),
            Err(WalletError::StaleVaultState {
                key_index: 0,
                counter: 3
            })
        ));
        save_vault_pq(&wallet, &s(0, 3)).unwrap();
        save_vault_pq(&wallet, &s(1, 0)).unwrap();
        assert!(matches!(
            save_vault_pq(&wallet, &s(0, 9)),
            Err(WalletError::StaleVaultState { .. })
        ));
        assert_eq!(load_vault_pq(&wallet).unwrap(), Some(s(1, 0)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn body_version_and_build_send_errors() {
        let body = WalletFile {
            version: 9,
            seed: Zeroizing::new("00".repeat(32)),
            network: Network::Regtest,
            deployment: "x".into(),
            notes: vec![],
            sent: vec![],
            payouts: vec![],
            swaps: vec![],
            fee_accounts: vec![],
            fee_deposit_next: 0,
            scanned_events: 0,
            last_scanned_txid: None,
            scanned_digest: None,
            next_address_index: 0,
            funding_receive: 0,
            funding_change: 0,
            vault_pq: None,
        };
        assert!(matches!(
            Wallet::from_body(body, None),
            Err(WalletError::Corrupt(_))
        ));
        // a note record that is not in the tree makes build_send fail inside the builder
        let mut w = Wallet::from_seed(Seed([4u8; 32]), Network::Regtest, "x");
        let addr = w.default_address();
        w.notes.push(NoteRecord {
            value: 10,
            d: hex::encode(addr.d),
            rseed: hex_fr(&Fr::from(1u64)),
            h_body_create: hex_fr(&Fr::from(2u64)),
            output_index: 0,
            pos: 0,
            nullifier: hex_fr(&Fr::from(3u64)),
            height: 1,
            txid: "aa".repeat(32),
            spent_at: None,
            locked_by: None,
            h_aux: String::new(),
        });
        let params = TransferParams::insecure_setup(&[0u8; 32]).unwrap();
        let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
        let mut tree = NoteTree::new();
        tree.append(Fr::from(99u64)); // some other leaf sits at the record's position
        let r = w.build_send(&params, &[0u8; 32], &tree, 5, 1, addr, 10, &mut rng);
        assert!(matches!(
            r,
            Err(WalletError::Build(BuildError::LeafMismatch(0)))
        ));
        assert!(
            w.notes[0].locked_by.is_none(),
            "a failed build leaves no lock"
        );
    }
}
