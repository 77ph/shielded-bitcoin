//! The Bitcoin side of a swap (`docs/SWAP.md` §9): a P2WSH HTLC with the
//! shared SHA-256 hash-lock, funded, claimed with the preimage or refunded
//! after its height, and watched for the spend that reveals the preimage.
//!
//! ```text
//! OP_IF OP_SHA256 <H> OP_EQUALVERIFY <P_X> OP_CHECKSIG
//! OP_ELSE <T_htlc> OP_CHECKLOCKTIMEVERIFY OP_DROP <P_Y> OP_CHECKSIG OP_ENDIF
//! ```
//!
//! And, for a deployment whose swap section says `htlc_scheme: shrincs`
//! (`docs/SWAP.md` §9, `docs/POST-QUANTUM.md` §5.1i, §5.1k), the same two
//! paths as two leaves of a P2MR output under the drafted rules, each
//! keyed by a 48-byte SHRINCS key ([`HtlcPq`]):
//!
//! ```text
//! claim:  OP_SHA256 <H> OP_EQUALVERIFY <P_X> OP_CHECKSHRINCS
//! refund: <T_htlc> OP_CHECKLOCKTIMEVERIFY OP_DROP <P_Y> OP_CHECKSHRINCS
//! ```
//!
//! What binds what: `OP_CHECKSHRINCS` verifies the signature over the
//! script-path sighash, which commits to the transaction, every prevout
//! and the leaf; the preimage is held to `H` by the hash-lock
//! (`OP_SHA256 <H> OP_EQUALVERIFY`) and the node's clean-stack rule, not
//! by the signature. The control block's lowest bit must be set under
//! the rules (a node refuses `0xc0`), so a third party cannot change the
//! witness's identifier by flipping it.

use anyhow::{Context, Result, anyhow, bail};
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::*;
use bitcoin::script::Builder;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Witness,
};

use crate::ChainSource;

use crate::funding::{DUST_LIMIT, FundingKey};

/// The HTLC's parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Htlc {
    pub hash: [u8; 32],
    pub claim_pk: CompressedPublicKey,
    pub refund_pk: CompressedPublicKey,
    pub timeout: u32,
}

impl Htlc {
    pub fn witness_script(&self) -> ScriptBuf {
        Builder::new()
            .push_opcode(OP_IF)
            .push_opcode(OP_SHA256)
            .push_slice(self.hash)
            .push_opcode(OP_EQUALVERIFY)
            .push_slice(self.claim_pk.to_bytes())
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ELSE)
            .push_int(self.timeout as i64)
            .push_opcode(OP_CLTV)
            .push_opcode(OP_DROP)
            .push_slice(self.refund_pk.to_bytes())
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ENDIF)
            .into_script()
    }

    pub fn address(&self, network: Network) -> Address {
        Address::p2wsh(&self.witness_script(), network)
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.witness_script().to_p2wsh()
    }

    /// Fee for a one-input one-output spend at `fee_rate` sat/vB
    /// (claim ≈ 150 vB, refund ≈ 140 vB).
    fn spend_fee(fee_rate: u64) -> u64 {
        160 * fee_rate
    }

    /// Spend the HTLC output `outpoint` of `value` to `to`: the claim path
    /// with `secret`, or the refund path (`secret = None`, lock time set to
    /// the timeout). `key` is the claim or refund key respectively.
    pub fn spend(
        &self,
        outpoint: OutPoint,
        value: u64,
        key: &FundingKey,
        secret: Option<[u8; 32]>,
        to: &Address,
        fee_rate: u64,
    ) -> Result<Transaction> {
        let fee = Self::spend_fee(fee_rate);
        if value < fee + DUST_LIMIT {
            bail!("HTLC value {value} does not cover the fee {fee} plus dust");
        }
        let script = self.witness_script();
        let expected = match secret {
            Some(_) => self.claim_pk,
            None => self.refund_pk,
        };
        if key.pubkey() != expected {
            bail!("this wallet does not hold the key of that path");
        }
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: match secret {
                Some(_) => LockTime::ZERO,
                None => LockTime::from_height(self.timeout).context("timeout height")?,
            },
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                // both paths signal replace-by-fee (0xfffffffd), which also
                // enables the refund's absolute lock time: a spend stuck on
                // its fee can be bumped while it races the other side
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value - fee),
                script_pubkey: to.script_pubkey(),
            }],
        };
        let sighash = SighashCache::new(&tx)
            .p2wsh_signature_hash(0, &script, Amount::from_sat(value), EcdsaSighashType::All)
            .context("sighash")?;
        let sig = key.sign(sighash.to_byte_array());
        let mut w = Witness::new();
        w.push(sig.to_vec());
        match secret {
            Some(s) => {
                w.push(s);
                w.push([1u8]);
            }
            None => {
                w.push([]);
            }
        }
        w.push(script.as_bytes());
        tx.input[0].witness = w;
        Ok(tx)
    }

    /// The preimage revealed by a claim of `outpoint`, found by scanning
    /// blocks `from..=tip` through `chain`: `Some((height, secret))`.
    pub fn find_preimage(
        &self,
        chain: &dyn ChainSource,
        outpoint: OutPoint,
        from: u32,
    ) -> Result<Option<(u32, [u8; 32])>> {
        find_preimage(chain, outpoint, from, &self.hash)
    }
}

/// The HTLC of a swap under the drafted rules: the two paths of [`Htlc`]
/// as two leaves of one P2MR output, each keyed by a SHRINCS key of the
/// HTLC shape. The keys keep no counter (`docs/POST-QUANTUM.md` §5.1h):
/// each key's one stateful leaf signs the one spend that the agreement
/// and the funding fix, and every other signature is the key's stateless
/// half. The witness of a path is `[sig, (secret,) leaf, 0xc1 ‖ sibling]`,
/// as `experiments/shrincs-reveal/regtest_htlc.py` had a node of the
/// rules accept it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtlcPq {
    pub hash: [u8; 32],
    pub claim_pk: [u8; sb_shrincs::PUBLIC_KEY_SIZE],
    pub refund_pk: [u8; sb_shrincs::PUBLIC_KEY_SIZE],
    pub timeout: u32,
}

impl HtlcPq {
    fn pk_push(pk: &[u8; sb_shrincs::PUBLIC_KEY_SIZE]) -> bitcoin::script::PushBytesBuf {
        bitcoin::script::PushBytesBuf::try_from(pk.to_vec()).expect("48 bytes push")
    }

    /// `OP_SHA256 <H> OP_EQUALVERIFY <P_X> OP_CHECKSHRINCS`.
    pub fn claim_leaf(&self) -> ScriptBuf {
        Builder::new()
            .push_opcode(OP_SHA256)
            .push_slice(self.hash)
            .push_opcode(OP_EQUALVERIFY)
            .push_slice(Self::pk_push(&self.claim_pk))
            .push_opcode(bitcoin::opcodes::Opcode::from(
                sb_shrincs::script::OP_CHECKSHRINCS,
            ))
            .into_script()
    }

    /// `<T_htlc> OP_CHECKLOCKTIMEVERIFY OP_DROP <P_Y> OP_CHECKSHRINCS`.
    pub fn refund_leaf(&self) -> ScriptBuf {
        Builder::new()
            .push_int(self.timeout as i64)
            .push_opcode(OP_CLTV)
            .push_opcode(OP_DROP)
            .push_slice(Self::pk_push(&self.refund_pk))
            .push_opcode(bitcoin::opcodes::Opcode::from(
                sb_shrincs::script::OP_CHECKSHRINCS,
            ))
            .into_script()
    }

    fn leaf_hashes(&self) -> ([u8; 32], [u8; 32]) {
        (
            sb_shrincs::script::tapleaf_hash(&self.claim_leaf()),
            sb_shrincs::script::tapleaf_hash(&self.refund_leaf()),
        )
    }

    /// The Merkle root of the two leaves.
    pub fn root(&self) -> [u8; 32] {
        let (c, r) = self.leaf_hashes();
        sb_shrincs::script::tapbranch(&c, &r)
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        sb_shrincs::script::p2mr(&self.root())
    }

    pub fn address(&self, network: Network) -> Address {
        sb_shrincs::script::p2mr_address(&self.root(), network)
    }

    /// The virtual size of a one-input one-output spend with a signature
    /// of `sig_len` bytes: the input at its witness's size (the signature,
    /// the secret for a claim, the leaf, the control block of one sibling,
    /// each with its length prefix, and the item count), the output a
    /// P2WPKH. The node of the rules measured 259, 243 and 1 566 vB for the
    /// claim, the refund and the stateless claim (`regtest-sb.json`); the
    /// unit test holds this to those.
    pub fn spend_vbytes(&self, sig_len: usize, claim: bool) -> u64 {
        let leaf = if claim {
            self.claim_leaf().len()
        } else {
            self.refund_leaf().len()
        };
        let witness = 1 + (3 + sig_len) + if claim { 1 + 32 } else { 0 } + (1 + leaf) + (1 + 33);
        // 41 non-witness bytes of the input, 10 of the transaction, 31 of
        // the output; the witness and the segwit marker and flag at a
        // quarter, rounded up once
        41 + 10 + 31 + (witness as u64 + 2).div_ceil(4)
    }

    /// The fee of that spend at `fee_rate` sat/vB.
    pub fn spend_fee(&self, sig_len: usize, claim: bool, fee_rate: u64) -> u64 {
        self.spend_vbytes(sig_len, claim) * fee_rate
    }

    /// The unsigned spend of the HTLC output `outpoint` of `value` to `to`
    /// (the claim path when `claim`, else the refund path with the lock
    /// time at the timeout), its fee for a signature of `sig_len` bytes at
    /// `fee_rate`, and the message that signature covers: BIP 341's
    /// script-path sighash over the path's leaf. What a signer records
    /// before it signs with its one stateful leaf (`docs/SWAP.md` §9 step 3).
    pub fn unsigned(
        &self,
        outpoint: OutPoint,
        value: u64,
        sig_len: usize,
        claim: bool,
        to: &Address,
        fee_rate: u64,
    ) -> Result<(Transaction, [u8; 32])> {
        let fee = self.spend_fee(sig_len, claim, fee_rate);
        if value < fee + DUST_LIMIT {
            bail!("HTLC value {value} does not cover the fee {fee} plus dust");
        }
        let leaf = if claim {
            self.claim_leaf()
        } else {
            self.refund_leaf()
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: if claim {
                LockTime::ZERO
            } else {
                LockTime::from_height(self.timeout).context("timeout height")?
            },
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value - fee),
                script_pubkey: to.script_pubkey(),
            }],
        };
        let prevout = TxOut {
            value: Amount::from_sat(value),
            script_pubkey: self.script_pubkey(),
        };
        let msg = sb_shrincs::sighash::script_path(
            &tx,
            0,
            std::slice::from_ref(&prevout),
            &sb_shrincs::script::tapleaf_hash(&leaf),
        );
        Ok((tx, msg))
    }

    /// Sign the unsigned spend from [`Self::unsigned`] over `msg`: the
    /// claim path with `secret`, the refund path without; `key` the path's
    /// key, `counter` its leaf (`None`: the stateless half). The caller
    /// decides the leaf (`docs/POST-QUANTUM.md` §5.1h; `sb`'s rule is in
    /// `swap.rs`), and has recorded what it signs before this is called.
    pub fn signed(
        &self,
        mut tx: Transaction,
        msg: &[u8; 32],
        key: &sb_shrincs::Key,
        counter: Option<u64>,
        secret: Option<[u8; 32]>,
    ) -> Result<Transaction> {
        let expected = match secret {
            Some(_) => &self.claim_pk,
            None => &self.refund_pk,
        };
        if key.public() != expected {
            bail!("this wallet does not hold the key of that path");
        }
        let (leaf, sibling) = {
            let (c, r) = self.leaf_hashes();
            match secret {
                Some(_) => (self.claim_leaf(), r),
                None => (self.refund_leaf(), c),
            }
        };
        let sig = match counter {
            Some(c) => key.sign_stateful(msg, c)?,
            None => key.sign_stateless(msg, None)?,
        };
        let control = sb_shrincs::script::control_block(&[sibling]);
        let above: Vec<&[u8]> = match &secret {
            Some(s) => vec![&s[..]],
            None => vec![],
        };
        tx.input[0].witness = sb_shrincs::script::witness(&above, &sig, &leaf, &control);
        Ok(tx)
    }

    /// [`Self::unsigned`] then [`Self::signed`] in one call, for a signer
    /// that records nothing (the example on the regtest node, the tests).
    #[allow(clippy::too_many_arguments)]
    pub fn spend(
        &self,
        outpoint: OutPoint,
        value: u64,
        key: &sb_shrincs::Key,
        counter: Option<u64>,
        secret: Option<[u8; 32]>,
        to: &Address,
        fee_rate: u64,
    ) -> Result<Transaction> {
        let sig_len = match counter {
            Some(c) => sb_shrincs::stateful_signature_len(key.structure(), c)
                .ok_or_else(|| anyhow!("counter {c} is past the key's leaves"))?,
            None => sb_shrincs::STATELESS_SIGNATURE_SIZE,
        };
        let (tx, msg) = self.unsigned(outpoint, value, sig_len, secret.is_some(), to, fee_rate)?;
        let tx = self.signed(tx, &msg, key, counter, secret)?;
        debug_assert_eq!(tx.input[0].witness[0].len(), sig_len);
        Ok(tx)
    }

    /// As [`Htlc::find_preimage`]: the claim's witness carries the secret
    /// second in both shapes.
    pub fn find_preimage(
        &self,
        chain: &dyn ChainSource,
        outpoint: OutPoint,
        from: u32,
    ) -> Result<Option<(u32, [u8; 32])>> {
        find_preimage(chain, outpoint, from, &self.hash)
    }
}

/// An HTLC of either scheme, as a swap record names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyHtlc {
    Ecdsa(Htlc),
    Shrincs(HtlcPq),
}

impl AnyHtlc {
    pub fn hash(&self) -> [u8; 32] {
        match self {
            AnyHtlc::Ecdsa(h) => h.hash,
            AnyHtlc::Shrincs(h) => h.hash,
        }
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        match self {
            AnyHtlc::Ecdsa(h) => h.script_pubkey(),
            AnyHtlc::Shrincs(h) => h.script_pubkey(),
        }
    }

    pub fn address(&self, network: Network) -> Address {
        match self {
            AnyHtlc::Ecdsa(h) => h.address(network),
            AnyHtlc::Shrincs(h) => h.address(network),
        }
    }

    pub fn find_preimage(
        &self,
        chain: &dyn ChainSource,
        outpoint: OutPoint,
        from: u32,
    ) -> Result<Option<(u32, [u8; 32])>> {
        find_preimage(chain, outpoint, from, &self.hash())
    }
}

/// The preimage of `hash` revealed by a claim of `outpoint`, found by
/// scanning blocks `from..=tip` through `chain`: `Some((height, secret))`.
/// Both schemes' claim witnesses carry the secret as their second item,
/// in four items.
pub fn find_preimage(
    chain: &dyn ChainSource,
    outpoint: OutPoint,
    from: u32,
    secret_hash: &[u8; 32],
) -> Result<Option<(u32, [u8; 32])>> {
    {
        let tip = chain.tip()?.height;
        for h in from..=tip {
            let Some(hash) = chain.block_hash(h)? else {
                // a gap below the tip is the source's problem, not "not
                // spent yet"
                bail!("chain source has no block at height {h} (tip {tip}); try again");
            };
            let block = chain.block(&hash)?;
            for tx in &block.txdata {
                for input in &tx.input {
                    if input.previous_output != outpoint {
                        continue;
                    }
                    let w = &input.witness;
                    // claim witness: sig, secret, 1, script (P2WSH) or
                    // sig, secret, leaf, control (P2MR)
                    if w.len() == 4 && w[1].len() == 32 {
                        let mut s = [0u8; 32];
                        s.copy_from_slice(&w[1]);
                        if bitcoin::hashes::sha256::Hash::hash(&s).to_byte_array() == *secret_hash {
                            return Ok(Some((h, s)));
                        }
                    }
                    bail!("HTLC {outpoint} was spent at height {h} without a preimage (refunded)");
                }
            }
        }
        Ok(None)
    }
}

/// Every output paying `script` in blocks `from..=tip`, in chain order,
/// spent or not, each with its height. What a SHRINCS HTLC key's holder
/// reads before using the key's one stateful leaf: with one output there
/// is one spend to sign, with two there are two messages and the
/// stateless half signs both (`docs/POST-QUANTUM.md` §5.1h).
pub fn outputs_to(
    chain: &dyn ChainSource,
    script: &ScriptBuf,
    from: u32,
) -> Result<Vec<(u32, OutPoint)>> {
    let tip = chain.tip()?.height;
    let mut found = Vec::new();
    for h in from..=tip {
        let Some(hash) = chain.block_hash(h)? else {
            bail!("chain source has no block at height {h} (tip {tip}); try again");
        };
        let block = chain.block(&hash)?;
        for tx in &block.txdata {
            let txid = tx.compute_txid();
            for (vout, out) in tx.output.iter().enumerate() {
                if out.script_pubkey == *script {
                    found.push((
                        h,
                        OutPoint {
                            txid,
                            vout: vout as u32,
                        },
                    ));
                }
            }
        }
    }
    Ok(found)
}

/// Parse `txid:vout`.
pub fn parse_outpoint(s: &str) -> Result<OutPoint> {
    let (txid, vout) = s
        .split_once(':')
        .ok_or_else(|| anyhow!("expected txid:vout"))?;
    Ok(OutPoint {
        txid: txid.parse().context("txid")?,
        vout: vout.parse().context("vout")?,
    })
}

#[cfg(test)]
mod tests {
    /// The outputs to a script from a height on, each with its block's
    /// height, in chain order; nothing from before the height, nothing
    /// of another script (#69).
    #[test]
    fn outputs_to_reads_the_blocks_from_the_height_given() {
        use crate::chain::mock::MockChain;
        let script = ScriptBuf::from_bytes(vec![0x51]);
        let pay = |value: u64, salt: u64| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(salt),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x52]),
                },
            ],
        };
        let mut chain = MockChain::new(100);
        let h0 = chain.push_block(vec![pay(1, 1)]).height;
        let h1 = chain.push_block(vec![]).height;
        let h2 = chain.push_block(vec![pay(2, 2), pay(3, 3)]).height;
        let all = super::outputs_to(&chain, &script, h0).unwrap();
        assert_eq!(
            all.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
            vec![h0, h2, h2]
        );
        assert!(all.iter().all(|(_, o)| o.vout == 0));
        assert_eq!(all[1].1.txid, pay(2, 2).compute_txid());
        assert_eq!(super::outputs_to(&chain, &script, h1).unwrap().len(), 2);
        assert!(
            super::outputs_to(&chain, &script, h2 + 1)
                .unwrap()
                .is_empty()
        );
        assert!(
            super::outputs_to(&chain, &ScriptBuf::from_bytes(vec![0x53]), h0)
                .unwrap()
                .is_empty()
        );
    }

    use super::*;
    use crate::funding::{Chain, FundingWallet};
    use bitcoin::consensus::encode::serialize;
    use bitcoin::secp256k1::Secp256k1;
    use sha2::{Digest, Sha256};

    fn keys() -> (FundingKey, FundingKey) {
        let a = FundingWallet::new([1u8; 32], Network::Regtest);
        let b = FundingWallet::new([2u8; 32], Network::Regtest);
        (
            a.key(Chain::Receive, 0).unwrap(),
            b.key(Chain::Receive, 0).unwrap(),
        )
    }

    #[test]
    fn script_paths_and_witnesses() {
        let (x, y) = keys();
        let secret = [9u8; 32];
        let secret_hash: [u8; 32] = Sha256::digest(secret).into();
        let htlc = Htlc {
            hash: secret_hash,
            claim_pk: x.pubkey(),
            refund_pk: y.pubkey(),
            timeout: 150,
        };
        let script = htlc.witness_script();
        assert!(script.as_bytes().windows(32).any(|w| w == secret_hash));
        assert_eq!(
            htlc.address(Network::Regtest).script_pubkey(),
            htlc.script_pubkey()
        );
        assert!(htlc.script_pubkey().is_p2wsh());
        let outpoint = parse_outpoint(&format!("{}:1", bitcoin::Txid::all_zeros())).unwrap();
        let to = x.address.clone();
        // claim: witness [sig, secret, 1, script], no lock time
        let claim = htlc
            .spend(outpoint, 10_000, &x, Some(secret), &to, 2)
            .unwrap();
        let w = &claim.input[0].witness;
        assert_eq!(w.len(), 4);
        assert_eq!(w[1], secret);
        assert_eq!(w[2], [1u8]);
        assert_eq!(&w[3], script.as_bytes());
        assert_eq!(claim.lock_time, LockTime::ZERO);
        assert_eq!(claim.output[0].value.to_sat(), 10_000 - 320);
        // the signature verifies under the claim key
        let sighash = SighashCache::new(&claim)
            .p2wsh_signature_hash(0, &script, Amount::from_sat(10_000), EcdsaSighashType::All)
            .unwrap();
        let sig = bitcoin::ecdsa::Signature::from_slice(&w[0]).unwrap();
        Secp256k1::verification_only()
            .verify_ecdsa(
                &bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array()),
                &sig.signature,
                &x.pubkey().0,
            )
            .unwrap();
        // refund: witness [sig, <>, script], lock time = timeout
        let refund = htlc
            .spend(outpoint, 10_000, &y, None, &y.address, 1)
            .unwrap();
        let w = &refund.input[0].witness;
        assert_eq!(w.len(), 3);
        assert!(w[1].is_empty());
        assert_eq!(refund.lock_time, LockTime::from_height(150).unwrap());
        assert_eq!(refund.input[0].sequence, Sequence::ENABLE_RBF_NO_LOCKTIME);
        assert!(
            refund.input[0].sequence.is_rbf()
                && refund.input[0].sequence.enables_absolute_lock_time()
        );
        assert!(!serialize(&refund).is_empty());
        // the wrong key for a path, and a value that cannot pay the fee
        assert!(
            htlc.spend(outpoint, 10_000, &y, Some(secret), &to, 1)
                .is_err()
        );
        assert!(htlc.spend(outpoint, 10_000, &x, None, &to, 1).is_err());
        assert!(htlc.spend(outpoint, 500, &x, Some(secret), &to, 1).is_err());
        assert!(parse_outpoint("nocolon").is_err());
        assert!(parse_outpoint("zz:1").is_err());
    }

    #[test]
    fn the_shrincs_htlc_has_the_prototype_s_leaves_and_witnesses() {
        let x = sb_shrincs::Key::derive(
            &[1u8; 32],
            "sb/v1/htlc/shrincs/h/x",
            sb_shrincs::Structure::htlc(),
        )
        .unwrap();
        let y = sb_shrincs::Key::derive(
            &[2u8; 32],
            "sb/v1/htlc/shrincs/h/y",
            sb_shrincs::Structure::htlc(),
        )
        .unwrap();
        let secret = [9u8; 32];
        let secret_hash: [u8; 32] = Sha256::digest(secret).into();
        let htlc = HtlcPq {
            hash: secret_hash,
            claim_pk: *x.public(),
            refund_pk: *y.public(),
            timeout: 150,
        };
        // the leaves byte for byte as regtest_htlc.py builds them
        let mut claim = vec![0xa8, 0x20];
        claim.extend_from_slice(&secret_hash);
        claim.push(0x88);
        claim.push(0x30);
        claim.extend_from_slice(x.public());
        claim.push(0xd2);
        assert_eq!(htlc.claim_leaf().to_bytes(), claim);
        let mut refund = vec![0x02, 150, 0x00, 0xb1, 0x75, 0x30];
        refund.extend_from_slice(y.public());
        refund.push(0xd2);
        assert_eq!(htlc.refund_leaf().to_bytes(), refund);
        let spk = htlc.script_pubkey();
        assert_eq!(spk.len(), 34);
        assert_eq!(spk.as_bytes()[..2], [0x52, 0x20]);
        assert_eq!(htlc.address(Network::Regtest).script_pubkey(), spk);
        assert!(
            htlc.address(Network::Regtest)
                .to_string()
                .starts_with("bcrt1z")
        );
        let any = AnyHtlc::Shrincs(htlc.clone());
        assert_eq!(
            (any.hash(), any.script_pubkey()),
            (secret_hash, spk.clone())
        );

        let outpoint = parse_outpoint(&format!("{}:1", bitcoin::Txid::all_zeros())).unwrap();
        let to = FundingWallet::new([3u8; 32], Network::Regtest)
            .key(Chain::Receive, 0)
            .unwrap()
            .address;
        // claim with leaf 0: witness [sig, secret, claim leaf, 0xc1 ‖ h(refund leaf)]
        let claim_tx = htlc
            .spend(outpoint, 20_000, &x, Some(0), Some(secret), &to, 2)
            .unwrap();
        let w = &claim_tx.input[0].witness;
        assert_eq!(w.len(), 4);
        assert_eq!(w[0].len(), 548);
        assert_eq!(w[1], secret);
        assert_eq!(w[2], htlc.claim_leaf().to_bytes());
        let mut control = vec![0xc1];
        control.extend_from_slice(&sb_shrincs::script::tapleaf_hash(&htlc.refund_leaf()));
        assert_eq!(w[3], control);
        assert_eq!(claim_tx.lock_time, LockTime::ZERO);
        assert_eq!(
            claim_tx.output[0].value.to_sat(),
            20_000 - htlc.spend_fee(548, true, 2)
        );
        // the size estimate is the transaction's own, and the node's
        // measurements (`regtest-sb.json`: claim 259, refund 243, stateless
        // claim 1 566 vB)
        assert_eq!(htlc.spend_vbytes(548, true), claim_tx.vsize() as u64);
        assert_eq!(htlc.spend_vbytes(548, true), 259);
        assert_eq!(htlc.spend_vbytes(548, false), 243);
        assert_eq!(
            htlc.spend_vbytes(sb_shrincs::STATELESS_SIGNATURE_SIZE, true),
            1_566
        );
        let prevout = TxOut {
            value: Amount::from_sat(20_000),
            script_pubkey: spk.clone(),
        };
        let msg = sb_shrincs::sighash::script_path(
            &claim_tx,
            0,
            std::slice::from_ref(&prevout),
            &sb_shrincs::script::tapleaf_hash(&htlc.claim_leaf()),
        );
        assert!(sb_shrincs::verify(x.public(), &msg, &w[0]));
        assert!(!sb_shrincs::verify(y.public(), &msg, &w[0]));
        // the preimage is read off the claim's witness as off the P2WSH one
        assert!(w[1].len() == 32 && Sha256::digest(&w[1])[..] == secret_hash);
        // refund with the stateless half: [sig, refund leaf, 0xc1 ‖ h(claim leaf)]
        let refund_tx = htlc
            .spend(outpoint, 20_000, &y, None, None, &to, 1)
            .unwrap();
        let w = &refund_tx.input[0].witness;
        assert_eq!(w.len(), 3);
        assert_eq!(w[0].len(), sb_shrincs::STATELESS_SIGNATURE_SIZE);
        assert_eq!(w[1], htlc.refund_leaf().to_bytes());
        assert_eq!(w[2][0], 0xc1);
        assert_eq!(refund_tx.lock_time, LockTime::from_height(150).unwrap());
        assert_eq!(
            htlc.spend_vbytes(sb_shrincs::STATELESS_SIGNATURE_SIZE, false),
            refund_tx.vsize() as u64
        );
        assert_eq!(
            refund_tx.input[0].sequence,
            Sequence::ENABLE_RBF_NO_LOCKTIME
        );
        let msg = sb_shrincs::sighash::script_path(
            &refund_tx,
            0,
            std::slice::from_ref(&prevout),
            &sb_shrincs::script::tapleaf_hash(&htlc.refund_leaf()),
        );
        assert!(sb_shrincs::verify(y.public(), &msg, &w[0]));
        // the wrong key for a path, a counter past the two leaves, a value
        // that cannot pay the fee
        assert!(
            htlc.spend(outpoint, 20_000, &y, Some(0), Some(secret), &to, 1)
                .is_err()
        );
        assert!(
            htlc.spend(outpoint, 20_000, &x, Some(0), None, &to, 1)
                .is_err()
        );
        assert!(
            htlc.spend(outpoint, 20_000, &x, Some(2), Some(secret), &to, 1)
                .is_err()
        );
        assert!(
            htlc.spend(outpoint, 600, &x, Some(0), Some(secret), &to, 1)
                .is_err()
        );
    }
}
