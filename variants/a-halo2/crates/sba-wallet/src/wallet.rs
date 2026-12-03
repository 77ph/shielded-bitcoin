//! Stateful wallet: owned notes, spent/locked status, sent history,
//! incremental scanning with reorg-safe rescans, input selection and
//! transfer construction (paper §10, §16.4, Appendix C).
//!
//! Wallet files are encrypted with a passphrase (`sb_common::filecrypto`,
//! file version 2) under this family's associated data.

use std::collections::HashSet;
use std::path::Path;

use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use sb_common::filecrypto::{CryptoError, EncryptedFile, FileCrypto};
use sba_circuit::TransferParams;
use sba_core::address::{Network, PaymentAddress};
use sba_core::event::{AcceptedEvent, txid_hex};
use sba_core::keys::{Seed, WalletKeys};
use sba_core::note::{NotePlaintext, nullifier};
use sba_core::tree::NoteTree;
use sba_primitives::Fp;
use sba_primitives::encoding::{fp_from_bytes, fp_to_bytes, point_to_bytes};

use crate::builder::{
    BuildError, BuiltBurn, BuiltTransfer, Recipient, SpendableNote, build_burn,
    build_transfer_seeded,
};
use crate::scan::{scan_incoming, scan_outgoing};

/// Default wallet anchor depth `K_wallet` (profile §9).
pub const K_WALLET: u32 = 3;

/// This family's file domain for the encrypted wallet format.
const WALLET_AAD: &[u8] = b"sb-a/v1/wallet";

pub(crate) fn hex_fp(f: &Fp) -> String {
    hex::encode(fp_to_bytes(f))
}

pub(crate) fn fp_hex(s: &str) -> Result<Fp, WalletError> {
    let b = hex::decode(s).map_err(|e| WalletError::Corrupt(e.to_string()))?;
    fp_from_bytes(&b).map_err(|e| WalletError::Corrupt(e.to_string()))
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
}

impl NoteRecord {
    pub fn plaintext(&self) -> Result<NotePlaintext, WalletError> {
        let d = hex::decode(&self.d).map_err(|e| WalletError::Corrupt(e.to_string()))?;
        Ok(NotePlaintext {
            value: self.value,
            d: d.try_into()
                .map_err(|_| WalletError::Corrupt("diversifier".into()))?,
            rseed: fp_hex(&self.rseed)?,
        })
    }

    pub fn spendable(&self) -> Result<SpendableNote, WalletError> {
        Ok(SpendableNote {
            note: self.plaintext()?,
            h_body_create: fp_hex(&self.h_body_create)?,
            output_index: self.output_index,
            pos: self.pos,
        })
    }

    pub fn is_unspent(&self) -> bool {
        self.spent_at.is_none() && self.locked_by.is_none()
    }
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
    pub rseed: String,
    pub h_body_create: String,
    pub output_index: u64,
    /// The recipient's `pk_d`, compressed hex.
    pub pk_d: String,
}

/// An operator payout made (or refused) for a withdraw request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutRecord {
    /// Carrier txid of the transfer that requested the payout.
    pub txid: String,
    /// `h_body` of that transfer: what a re-published envelope keeps while
    /// its carrier's txid changes, so the request is paid once (a record
    /// from before the field has none).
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

/// Plaintext wallet body (also the version-1 file format).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct WalletFile {
    version: u32,
    family: String,
    seed: Zeroizing<String>,
    network: Network,
    deployment: String,
    notes: Vec<NoteRecord>,
    sent: Vec<SentRecord>,
    #[serde(default)]
    payouts: Vec<PayoutRecord>,
    scanned_events: usize,
    last_scanned_txid: Option<String>,
    #[serde(default)]
    scanned_digest: Option<String>,
    next_address_index: u64,
    #[serde(default)]
    funding_receive: u32,
    #[serde(default)]
    funding_change: u32,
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
    crypto: Option<FileCrypto>,
    pub keys: WalletKeys,
    pub network: Network,
    pub deployment: String,
    pub notes: Vec<NoteRecord>,
    pub sent: Vec<SentRecord>,
    pub payouts: Vec<PayoutRecord>,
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
            scanned_events: 0,
            last_scanned_txid: None,
            scanned_digest: None,
            next_address_index: 0,
            funding_receive: 0,
            funding_change: 0,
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
                let (body, crypto) = FileCrypto::open(&f, passphrase, WALLET_AAD)?;
                let body = Zeroizing::new(body);
                Self::from_body(serde_json::from_slice(&body)?, Some(crypto))
            }
            other => Err(WalletError::Corrupt(format!("unknown version {other}"))),
        }
    }

    fn from_body(f: WalletFile, crypto: Option<FileCrypto>) -> Result<Self, WalletError> {
        if f.version != 1 || f.family != sba_core::FAMILY {
            return Err(WalletError::Corrupt(format!(
                "unknown body version {} / family {}",
                f.version, f.family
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
        self.crypto = Some(FileCrypto::fresh(passphrase, rng)?);
        Ok(())
    }

    fn body(&self) -> WalletFile {
        WalletFile {
            version: 1,
            family: sba_core::FAMILY.into(),
            seed: self.seed_hex(),
            network: self.network,
            deployment: self.deployment.clone(),
            notes: self.notes.clone(),
            sent: self.sent.clone(),
            payouts: self.payouts.clone(),
            scanned_events: self.scanned_events,
            last_scanned_txid: self.last_scanned_txid.map(hex::encode),
            scanned_digest: self.scanned_digest.map(hex::encode),
            next_address_index: self.next_address_index,
            funding_receive: self.funding_receive,
            funding_change: self.funding_change,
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

    /// Spendable balance: unspent, unlocked notes.
    pub fn balance(&self) -> u64 {
        self.notes
            .iter()
            .filter(|n| n.is_unspent())
            .map(|n| n.value)
            .sum()
    }

    /// Scan accepted history incrementally. If the history no longer matches
    /// what was scanned (reorganisation), everything is rescanned from the
    /// start: wallet view is a pure function of seed and history (§16.4).
    /// `spent` tells whether a nullifier is in the replayed set.
    pub fn scan(
        &mut self,
        const_salt: &Fp,
        events: &[AcceptedEvent],
        spent: &HashSet<[u8; 32]>,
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
            for r in scan_incoming(&self.keys.ivk, const_salt, ev) {
                let nf = nullifier(&self.keys.sk_nf, &r.note.rho(), r.pos);
                if self.notes.iter().any(|n| n.pos == r.pos) {
                    continue;
                }
                self.notes.push(NoteRecord {
                    value: r.note.value,
                    d: hex::encode(r.note.d),
                    rseed: hex_fp(&r.note.rseed),
                    h_body_create: hex_fp(&r.h_body_create),
                    output_index: r.output_index,
                    pos: r.pos,
                    nullifier: hex_fp(&nf),
                    height: r.height,
                    txid: txid_hex(&r.txid),
                    spent_at: None,
                    locked_by: None,
                });
                new_notes += 1;
            }
            let ours: Vec<usize> = self
                .notes
                .iter()
                .enumerate()
                .filter(|(_, n)| ev.nullifiers.iter().any(|nf| hex_fp(nf) == n.nullifier))
                .map(|(i, _)| i)
                .collect();
            for i in &ours {
                self.notes[*i].spent_at = Some(ev.height);
                self.notes[*i].locked_by = None;
            }
            if !ours.is_empty() {
                if let Some(sent) = scan_outgoing(&self.keys.ovk, const_salt, ev) {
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
                            rseed: hex_fp(&s.note.rseed),
                            h_body_create: hex_fp(&ev.h_body),
                            output_index: s.output_index,
                            pk_d: hex::encode(point_to_bytes(&s.pk_d)),
                        });
                    }
                }
            }
            self.scanned_events += 1;
            self.last_scanned_txid = Some(ev.txid);
        }
        self.scanned_digest = Some(scan_digest(&events[..self.scanned_events]));
        // spends we did not see as envelopes (same seed elsewhere)
        for n in self.notes.iter_mut() {
            if n.spent_at.is_none() && spent.contains(&fp_to_bytes(&fp_hex(&n.nullifier)?)) {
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
            .filter(|n| n.is_unspent() && n.pos < anchor_size)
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

    /// [`Self::build_send`] with a chosen `rseed` for the payment output:
    /// a note whose `rseed` commits to something, as a fee-vault deposit
    /// commits to its authorization key (`docs/FEE-VAULT.md` §2).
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
        rseed: Option<Fp>,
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
        let lock = hex_fp(&built.statement.h_body);
        for n in self.notes.iter_mut() {
            if selected.iter().any(|s| s.pos == n.pos) {
                n.locked_by = Some(lock.clone());
            }
        }
        Ok(built)
    }

    /// Redeem `amount` to `script_pubkey` (`docs/BOUNDARY.md`, "Redeem"): a
    /// burn of our notes with the change back to us. The inputs are locked
    /// until the burn is accepted, as for a payment.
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
        let lock = hex_fp(&built.statement.h_body);
        for n in self.notes.iter_mut() {
            if selected.iter().any(|s| s.pos == n.pos) {
                n.locked_by = Some(lock.clone());
            }
        }
        Ok(built)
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
    o.open(path)?.write_all(bytes)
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
