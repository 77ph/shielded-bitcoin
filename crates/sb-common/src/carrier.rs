//! Publication carrier (paper §A.4; profile §10): locate the envelope bytes
//! in a Bitcoin transaction. Two carrier rules exist, one per deployment:
//! the base profile's single OP_RETURN output, and the witness-carried
//! alternative of `docs/WITNESS-CARRIER.md` (paper §22.1), where the
//! envelope sits in an unexecuted branch of a tapscript revealed by a
//! script-path spend. The witness rule has a second form under the drafted
//! post-quantum rules (`docs/WITNESS-CARRIER.md` §9, `docs/POST-QUANTUM.md`
//! §5.1k): the same inert branch behind a 48-byte SHRINCS key and
//! `OP_CHECKSHRINCS`, in a single-leaf P2MR output.

use bitcoin::blockdata::opcodes::Opcode;
use bitcoin::blockdata::opcodes::all::{OP_CHECKSIG, OP_ENDIF, OP_IF, OP_PUSHBYTES_0, OP_RETURN};
use bitcoin::blockdata::script::{Builder, Instruction, PushBytesBuf, ScriptBuf};
use bitcoin::{Amount, Transaction, TxOut, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
pub enum CarrierError {
    #[error("more than one OP_RETURN output carries an envelope")]
    MultipleEnvelopes,
    #[error("OP_RETURN script is not a single minimal push")]
    MalformedScript,
    #[error("more than one input reveals an envelope tapscript")]
    MultipleWitnessEnvelopes,
    #[error("envelope tapscript is malformed")]
    MalformedTapscript,
}

/// Where a deployment's envelopes live (profile §10 or `docs/WITNESS-CARRIER.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CarrierMode {
    /// One OP_RETURN output with a single minimal push.
    #[default]
    OpReturn,
    /// A tapscript revealed by a script-path spend, the envelope in its
    /// unexecuted `OP_FALSE OP_IF … OP_ENDIF` branch.
    Witness,
    /// The witness carrier under the drafted post-quantum rules: the same
    /// branch behind `<48-byte SHRINCS key> OP_CHECKSHRINCS`, revealed from
    /// a single-leaf P2MR output (`docs/WITNESS-CARRIER.md` §9). Only a
    /// node of those rules accepts the reveal; a deployment under it sees
    /// no envelope of the other two rules.
    WitnessShrincs,
    /// The witness carrier under the Waystone drafts of 30 December 2026:
    /// the same branch behind `<0x40 ‖ 48-byte SHRINCS key> OP_CHECKSIG` in
    /// a Wayscript leaf (version `0xc2`) of a single-leaf P2MR output
    /// (`docs/WITNESS-CARRIER.md` §10). Only a node of those drafts accepts
    /// the reveal; a deployment under it sees no envelope of the other rules.
    WitnessWayscript,
}

/// Which drafted post-quantum rules a witness carrier follows: the
/// Hashcover branch's (`OP_CHECKSHRINCS`, leaf `0xc0`, the branch's message
/// and context) or the Waystone drafts' (Wayscript leaf `0xc2`, a key-type
/// byte, `bitcoin0`, Wayscript's message). A key is derived for one set of
/// rules and never meets the other's message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqRules {
    Branch,
    Wayscript,
}

impl Default for PqRules {
    /// The rules every record written before the Waystone mode existed
    /// was made under.
    fn default() -> Self {
        PqRules::Branch
    }
}

impl PqRules {
    /// The prefix of the info a pair's key is derived with
    /// (`FundingWallet::carrier_pq_key`): another set of rules, another
    /// key, so that one key never signs two messages.
    pub fn key_info(self) -> &'static str {
        match self {
            PqRules::Branch => "sb/v1/carrier/shrincs",
            PqRules::Wayscript => "sb/v1/carrier/wayscript",
        }
    }
}

impl CarrierMode {
    /// The candidate envelope of a transaction under this rule. `prefix`
    /// is the family's candidate prefix (magic ‖ version byte): a payload
    /// is a candidate when it starts with it.
    pub fn extract(
        &self,
        tx: &Transaction,
        prefix: &[u8],
    ) -> Option<Result<Candidate, CarrierError>> {
        match self {
            CarrierMode::OpReturn => extract_envelope(tx, prefix),
            CarrierMode::Witness => extract_witness(tx, prefix, Head::Schnorr),
            CarrierMode::WitnessShrincs => extract_witness(tx, prefix, Head::Shrincs),
            CarrierMode::WitnessWayscript => extract_witness(tx, prefix, Head::Wayscript),
        }
    }

    pub fn is_carrier(&self, tx: &Transaction, prefix: &[u8]) -> bool {
        self.extract(tx, prefix).is_some()
    }

    /// Does the carrier live in a reveal's witness (either witness rule)?
    /// What a light client's block view needs the coinbase for.
    pub fn is_witness(&self) -> bool {
        matches!(
            self,
            CarrierMode::Witness | CarrierMode::WitnessShrincs | CarrierMode::WitnessWayscript
        )
    }

    /// The post-quantum rules of this carrier, if it is one of theirs.
    pub fn pq_rules(&self) -> Option<PqRules> {
        match self {
            CarrierMode::OpReturn | CarrierMode::Witness => None,
            CarrierMode::WitnessShrincs => Some(PqRules::Branch),
            CarrierMode::WitnessWayscript => Some(PqRules::Wayscript),
        }
    }
}

/// The live head of an envelope tapscript: the key and the opcode that
/// checks the reveal's signature against it. The inert branch after it is
/// the same under both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Head {
    /// `<32-byte x-only key> OP_CHECKSIG` (today's rules).
    Schnorr,
    /// `<48-byte SHRINCS key> OP_CHECKSHRINCS` (the drafted rules).
    Shrincs,
    /// `<0x40 ‖ 48-byte SHRINCS key> OP_CHECKSIG` (the Waystone drafts).
    Wayscript,
}

impl Head {
    fn key_len(self) -> usize {
        match self {
            Head::Schnorr => 32,
            Head::Shrincs => sb_shrincs::PUBLIC_KEY_SIZE,
            Head::Wayscript => sb_shrincs::wayscript::PUBKEY_SIZE,
        }
    }
    /// Is this push a key of the head's kind? Wayscript's carries its key
    /// type in its first byte, and only the SHRINCS-alone type is this
    /// carrier's.
    fn key_ok(self, key: &[u8]) -> bool {
        match self {
            Head::Schnorr | Head::Shrincs => true,
            Head::Wayscript => key.first() == Some(&sb_shrincs::wayscript::KEY_TYPE_SHRINCS),
        }
    }

    fn opcode(self) -> Opcode {
        match self {
            Head::Schnorr => OP_CHECKSIG,
            Head::Shrincs => Opcode::from(sb_shrincs::script::OP_CHECKSHRINCS),
            Head::Wayscript => OP_CHECKSIG,
        }
    }
}

/// Largest push a script may carry.
pub const MAX_PUSH: usize = 520;

/// The tapscript that carries `envelope` (`docs/WITNESS-CARRIER.md` §2):
/// `<key> OP_CHECKSIG OP_FALSE OP_IF <chunks of at most 520 bytes> OP_ENDIF`.
pub fn envelope_tapscript(envelope: &[u8], key: &XOnlyPublicKey) -> ScriptBuf {
    inert_branch(
        Builder::new().push_x_only_key(key).push_opcode(OP_CHECKSIG),
        envelope,
    )
}

/// The tapscript that carries `envelope` under the drafted rules
/// (`docs/WITNESS-CARRIER.md` §9): `<48-byte SHRINCS key> OP_CHECKSHRINCS
/// OP_FALSE OP_IF <chunks> OP_ENDIF`, the leaf §5.1f's node mined.
pub fn envelope_tapscript_shrincs(
    envelope: &[u8],
    key: &[u8; sb_shrincs::PUBLIC_KEY_SIZE],
) -> ScriptBuf {
    let push = PushBytesBuf::try_from(key.to_vec()).expect("48 bytes push");
    inert_branch(
        Builder::new()
            .push_slice(push)
            .push_opcode(Head::Shrincs.opcode()),
        envelope,
    )
}

/// The tapscript that carries `envelope` under the Waystone drafts
/// (`docs/WITNESS-CARRIER.md` §10): `<0x40 ‖ 48-byte SHRINCS key>
/// OP_CHECKSIG OP_FALSE OP_IF <chunks> OP_ENDIF`, a Wayscript leaf.
pub fn envelope_tapscript_wayscript(
    envelope: &[u8],
    key: &[u8; sb_shrincs::PUBLIC_KEY_SIZE],
) -> ScriptBuf {
    let push =
        PushBytesBuf::try_from(sb_shrincs::wayscript::pubkey(key).to_vec()).expect("49 bytes push");
    inert_branch(
        Builder::new()
            .push_slice(push)
            .push_opcode(Head::Wayscript.opcode()),
        envelope,
    )
}

/// `OP_FALSE OP_IF <chunks of at most 520 bytes> OP_ENDIF` after `head`.
fn inert_branch(head: Builder, envelope: &[u8]) -> ScriptBuf {
    let mut b = head.push_opcode(OP_PUSHBYTES_0).push_opcode(OP_IF);
    for chunk in envelope.chunks(MAX_PUSH) {
        b = b.push_slice(PushBytesBuf::try_from(chunk.to_vec()).expect("≤ 520 bytes"));
    }
    b.push_opcode(OP_ENDIF).into_script()
}

/// The payload of an envelope tapscript with `head`, `None` if the script
/// has another shape (not a candidate), `Some(Err)` if it has the shape
/// but breaks a rule (non-minimal push, chunking, trailing opcodes).
fn tapscript_payload(script: &ScriptBuf, head: Head) -> Result<Option<Vec<u8>>, CarrierError> {
    let mut it = script.instructions_minimal();
    // <key> <check opcode> OP_FALSE OP_IF
    match it.next() {
        Some(Ok(Instruction::PushBytes(p)))
            if p.len() == head.key_len() && head.key_ok(p.as_bytes()) => {}
        _ => return Ok(None),
    }
    match it.next() {
        Some(Ok(Instruction::Op(op))) if op == head.opcode() => {}
        _ => return Ok(None),
    }
    match it.next() {
        Some(Ok(Instruction::PushBytes(p))) if p.is_empty() => {}
        _ => return Ok(None),
    }
    match it.next() {
        Some(Ok(Instruction::Op(OP_IF))) => {}
        _ => return Ok(None),
    }
    let mut payload = Vec::new();
    loop {
        match it.next() {
            Some(Ok(Instruction::PushBytes(p))) => {
                // no chunk empty, none over the push limit (an unexecuted
                // branch could carry a longer one; the rule reads the
                // canonical form only — the fuzz target `carrier_script`
                // found a 521-byte chunk accepted, 21 November 2026)
                if p.is_empty() || p.len() > MAX_PUSH {
                    return Err(CarrierError::MalformedTapscript);
                }
                // every chunk but the last is full
                if !payload.is_empty() && payload.len() % MAX_PUSH != 0 {
                    return Err(CarrierError::MalformedTapscript);
                }
                payload.extend_from_slice(p.as_bytes());
            }
            Some(Ok(Instruction::Op(OP_ENDIF))) => break,
            _ => return Err(CarrierError::MalformedTapscript),
        }
    }
    if it.next().is_some() {
        return Err(CarrierError::MalformedTapscript);
    }
    Ok(Some(payload))
}

/// The script of a taproot script-path spend: the second-to-last witness
/// item, or the third-to-last when a BIP 341 annex (a last item starting
/// with `0x50`) is present.
pub fn tapscript_of(witness: &bitcoin::Witness) -> Option<ScriptBuf> {
    let n = witness.len();
    let has_annex = n >= 2 && witness[n - 1].first() == Some(&0x50);
    let index = if has_annex {
        if n < 3 {
            return None;
        }
        n - 3
    } else {
        if n < 2 {
            return None;
        }
        n - 2
    };
    Some(ScriptBuf::from_bytes(witness[index].to_vec()))
}

/// The witness-carrier rule: exactly one input whose script-path witness
/// (`…, script, control block[, annex]`) reveals an envelope tapscript
/// whose payload starts with the magic. Memos stay in OP_RETURN outputs.
pub fn extract_envelope_witness(
    tx: &Transaction,
    prefix: &[u8],
) -> Option<Result<Candidate, CarrierError>> {
    extract_witness(tx, prefix, Head::Schnorr)
}

/// [`extract_envelope_witness`] under the drafted rules: the tapscript's
/// head is a SHRINCS key and `OP_CHECKSHRINCS` (`CarrierMode::WitnessShrincs`).
pub fn extract_envelope_witness_shrincs(
    tx: &Transaction,
    prefix: &[u8],
) -> Option<Result<Candidate, CarrierError>> {
    extract_witness(tx, prefix, Head::Shrincs)
}

fn extract_witness(
    tx: &Transaction,
    prefix: &[u8],
    head: Head,
) -> Option<Result<Candidate, CarrierError>> {
    let mut found: Option<Vec<u8>> = None;
    for input in &tx.input {
        let Some(script) = tapscript_of(&input.witness) else {
            continue;
        };
        match tapscript_payload(&script, head) {
            Ok(Some(payload)) if payload.starts_with(prefix) => {
                if found.is_some() {
                    return Some(Err(CarrierError::MultipleWitnessEnvelopes));
                }
                found = Some(payload);
            }
            Ok(_) => {}
            Err(e) => {
                if script.as_bytes().windows(prefix.len()).any(|w| w == prefix) {
                    return Some(Err(e));
                }
            }
        }
    }
    let envelope = found?;
    let mut memo = None;
    for out in &tx.output {
        if let Ok(Some(payload)) = op_return_payload(&out.script_pubkey)
            && payload.starts_with(&MEMO_MAGIC)
            && memo.is_none()
        {
            memo = Some(payload);
        }
    }
    Some(Ok(Candidate { envelope, memo }))
}

/// Parse an `OP_RETURN <push>` script into its payload, requiring exactly one
/// minimally encoded push.
fn op_return_payload(script: &ScriptBuf) -> Result<Option<Vec<u8>>, CarrierError> {
    if !script.is_op_return() {
        return Ok(None);
    }
    let mut it = script.instructions_minimal();
    match it.next() {
        Some(Ok(Instruction::Op(OP_RETURN))) => {}
        _ => return Err(CarrierError::MalformedScript),
    }
    let payload = match it.next() {
        Some(Ok(Instruction::PushBytes(p))) => p.as_bytes().to_vec(),
        None => return Ok(Some(Vec::new())),
        _ => return Err(CarrierError::MalformedScript),
    };
    if it.next().is_some() {
        return Err(CarrierError::MalformedScript);
    }
    Ok(Some(payload))
}

/// Prefix of the non-normative carrier memo (opaque data the indexer records
/// next to the event), carried in a second OP_RETURN that the carrier rule
/// ignores.
pub const MEMO_MAGIC: [u8; 3] = *b"sbx";

/// A located envelope plus the optional memo next to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub envelope: Vec<u8>,
    pub memo: Option<Vec<u8>>,
}

/// The candidate envelope of a transaction, if any.
///
/// * `None`: the transaction carries no Shielded Bitcoin envelope.
/// * `Some(Ok(c))`: exactly one OP_RETURN output with a candidate payload.
/// * `Some(Err(_))`: the transaction looks like a carrier but violates the
///   carrier rule; replay records it as a rejection.
pub fn extract_envelope(
    tx: &Transaction,
    prefix: &[u8],
) -> Option<Result<Candidate, CarrierError>> {
    let mut found: Option<Vec<u8>> = None;
    let mut memo: Option<Vec<u8>> = None;
    for out in &tx.output {
        match op_return_payload(&out.script_pubkey) {
            Ok(Some(payload)) if payload.starts_with(prefix) => {
                if found.is_some() {
                    return Some(Err(CarrierError::MultipleEnvelopes));
                }
                found = Some(payload);
            }
            Ok(Some(payload)) if payload.starts_with(&MEMO_MAGIC) => {
                if memo.is_none() {
                    memo = Some(payload);
                }
            }
            Ok(_) => {}
            Err(e) => {
                // A malformed OP_RETURN whose raw bytes start with our magic
                // is a probe; anything else is somebody else's data.
                if out
                    .script_pubkey
                    .as_bytes()
                    .windows(prefix.len())
                    .any(|w| w == prefix)
                {
                    return Some(Err(e));
                }
            }
        }
    }
    found.map(|envelope| Ok(Candidate { envelope, memo }))
}

/// A memo output (second OP_RETURN, no protocol magic).
pub fn memo_output(memo: &[u8]) -> TxOut {
    debug_assert!(memo.starts_with(&MEMO_MAGIC));
    carrier_output(memo)
}

/// Build the carrier output for an envelope (one minimal push).
pub fn carrier_output(envelope: &[u8]) -> TxOut {
    let push = PushBytesBuf::try_from(envelope.to_vec()).expect("envelope fits a push");
    let script = Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice(push)
        .into_script();
    TxOut {
        value: Amount::ZERO,
        script_pubkey: script,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    const CANDIDATE_PREFIX: [u8; 4] = *b"btc\x01"; // the paper profile's prefix, for the tests
    const ENVELOPE_LEN: usize = 700;

    fn tx_with(outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: outputs,
        }
    }

    fn envelope() -> Vec<u8> {
        let mut e = vec![0u8; ENVELOPE_LEN];
        e[..4].copy_from_slice(&CANDIDATE_PREFIX);
        e
    }

    #[test]
    fn extracts_single_minimal_push() {
        let e = envelope();
        let tx = tx_with(vec![carrier_output(&e)]);
        assert_eq!(
            extract_envelope(&tx, &CANDIDATE_PREFIX),
            Some(Ok(Candidate {
                envelope: e.clone(),
                memo: None
            }))
        );
        // PUSHDATA2 is the minimal encoding for a 700-byte envelope
        assert_eq!(tx.output[0].script_pubkey.as_bytes()[1], 0x4d);
    }

    #[test]
    fn ignores_unrelated_and_rejects_probes() {
        let e = envelope();
        let other = Builder::new()
            .push_opcode(OP_RETURN)
            .push_slice(b"hello")
            .into_script();
        let tx = tx_with(vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: other.clone(),
        }]);
        assert_eq!(extract_envelope(&tx, &CANDIDATE_PREFIX), None);
        // one envelope plus an unrelated OP_RETURN is fine
        let tx = tx_with(vec![
            carrier_output(&e),
            TxOut {
                value: Amount::ZERO,
                script_pubkey: other,
            },
        ]);
        assert_eq!(
            extract_envelope(&tx, &CANDIDATE_PREFIX),
            Some(Ok(Candidate {
                envelope: e.clone(),
                memo: None
            }))
        );
        // two envelopes
        let tx = tx_with(vec![carrier_output(&e), carrier_output(&e)]);
        assert_eq!(
            extract_envelope(&tx, &CANDIDATE_PREFIX),
            Some(Err(CarrierError::MultipleEnvelopes))
        );
        // extra push after the envelope
        let mut script = Builder::new()
            .push_opcode(OP_RETURN)
            .push_slice(PushBytesBuf::try_from(e.clone()).unwrap());
        script = script.push_slice(b"x");
        let tx = tx_with(vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: script.into_script(),
        }]);
        assert_eq!(
            extract_envelope(&tx, &CANDIDATE_PREFIX),
            Some(Err(CarrierError::MalformedScript))
        );
        // non-minimal push (PUSHDATA4) of the envelope
        let mut raw = vec![0x6a, 0x4e];
        raw.extend_from_slice(&(e.len() as u32).to_le_bytes());
        raw.extend_from_slice(&e);
        let tx = tx_with(vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(raw),
        }]);
        assert_eq!(
            extract_envelope(&tx, &CANDIDATE_PREFIX),
            Some(Err(CarrierError::MalformedScript))
        );
    }

    #[test]
    fn a_chunk_over_the_push_limit_is_a_probe() {
        use bitcoin::Witness;
        use bitcoin::secp256k1::Secp256k1;
        let key = bitcoin::secp256k1::Keypair::from_secret_key(
            &Secp256k1::new(),
            &bitcoin::secp256k1::SecretKey::from_slice(&[0x42u8; 32]).unwrap(),
        )
        .x_only_public_key()
        .0;
        let mut env = vec![0u8; MAX_PUSH + 1];
        env[..4].copy_from_slice(&CANDIDATE_PREFIX);
        let reveal = |chunks: &[&[u8]]| {
            let mut b = Builder::new()
                .push_x_only_key(&key)
                .push_opcode(OP_CHECKSIG)
                .push_opcode(OP_PUSHBYTES_0)
                .push_opcode(OP_IF);
            for c in chunks {
                b = b.push_slice(PushBytesBuf::try_from(c.to_vec()).unwrap());
            }
            let script = b.push_opcode(OP_ENDIF).into_script();
            let mut w = Witness::new();
            w.push([1u8; 64]);
            w.push(script.as_bytes());
            w.push([0xc0u8; 33]);
            Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: bitcoin::Sequence::MAX,
                    witness: w,
                }],
                output: vec![],
            }
        };
        // the canonical form: a full chunk and the remainder
        let canonical = reveal(&[&env[..MAX_PUSH], &env[MAX_PUSH..]]);
        assert_eq!(
            CarrierMode::Witness
                .extract(&canonical, &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap()
                .envelope,
            env
        );
        assert_eq!(
            envelope_tapscript(&env, &key),
            tapscript_of(&canonical.input[0].witness).unwrap()
        );
        // the same bytes in one 521-byte chunk, or as 519 ‖ 2: probes
        for chunks in [
            vec![&env[..]],
            vec![&env[..MAX_PUSH - 1], &env[MAX_PUSH - 1..]],
        ] {
            assert_eq!(
                CarrierMode::Witness
                    .extract(&reveal(&chunks), &CANDIDATE_PREFIX)
                    .unwrap()
                    .unwrap_err(),
                CarrierError::MalformedTapscript
            );
        }
    }

    #[test]
    fn bare_op_return_is_not_a_candidate() {
        let bare = Builder::new().push_opcode(OP_RETURN).into_script();
        let tx = tx_with(vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: bare,
        }]);
        assert_eq!(extract_envelope(&tx, &CANDIDATE_PREFIX), None);
    }

    #[test]
    fn witness_rule_finds_one_envelope_and_rejects_the_rest() {
        use bitcoin::Witness;
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let key = bitcoin::secp256k1::Keypair::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[7u8; 32]).unwrap(),
        )
        .x_only_public_key()
        .0;
        let mut env = vec![0u8; ENVELOPE_LEN];
        env[..4].copy_from_slice(&CANDIDATE_PREFIX);
        env[5] = 9;
        let script = envelope_tapscript(&env, &key);
        assert_eq!(script.len(), 1 + 32 + 1 + 1 + 1 + (3 + 520) + (2 + 180) + 1);
        let reveal_input = |script: &ScriptBuf| {
            let mut w = Witness::new();
            w.push([1u8; 64]);
            w.push(script.as_bytes());
            w.push([0xc0u8; 33]);
            bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: w,
            }
        };
        let tx = |inputs: Vec<bitcoin::TxIn>, outputs: Vec<TxOut>| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs,
            output: outputs,
        };
        let good = tx(vec![reveal_input(&script)], vec![]);
        let c = CarrierMode::Witness
            .extract(&good, &CANDIDATE_PREFIX)
            .unwrap()
            .unwrap();
        assert_eq!(c.envelope, env);
        assert_eq!(c.memo, None);
        assert!(CarrierMode::Witness.is_carrier(&good, &CANDIDATE_PREFIX));
        // the rule of the drafted post-quantum branch does not see it
        // (another head), nor does this rule see that branch's leaf
        assert!(
            CarrierMode::WitnessShrincs
                .extract(&good, &CANDIDATE_PREFIX)
                .is_none()
        );
        // the Waystone drafts' head: a 49-byte key with its type byte and
        // OP_CHECKSIG in a Wayscript leaf, located by its rule alone; a
        // 49-byte push of another key type is not this head
        let ws = envelope_tapscript_wayscript(&env, &[0xabu8; 48]);
        assert_eq!(&ws.as_bytes()[..2], &[0x31, 0x40]);
        assert_eq!(&ws.as_bytes()[50..53], &[0xac, 0x00, 0x63]);
        let ws_reveal = tx(vec![reveal_input(&ws)], vec![]);
        assert_eq!(
            CarrierMode::WitnessWayscript
                .extract(&ws_reveal, &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap()
                .envelope,
            env
        );
        assert!(
            CarrierMode::WitnessShrincs
                .extract(&ws_reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert!(
            CarrierMode::Witness
                .extract(&ws_reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert!(
            CarrierMode::WitnessWayscript
                .extract(&good, &CANDIDATE_PREFIX)
                .is_none()
        );
        let mut other = ws.to_bytes();
        other[1] = 0x42;
        let other_reveal = tx(vec![reveal_input(&ScriptBuf::from_bytes(other))], vec![]);
        assert!(
            CarrierMode::WitnessWayscript
                .extract(&other_reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert_eq!(
            CarrierMode::WitnessWayscript.pq_rules(),
            Some(PqRules::Wayscript)
        );
        assert_eq!(
            CarrierMode::WitnessShrincs.pq_rules(),
            Some(PqRules::Branch)
        );
        assert_eq!(CarrierMode::Witness.pq_rules(), None);
        let pq = envelope_tapscript_shrincs(&env, &[0xabu8; 48]);
        assert_eq!(&pq.as_bytes()[..1], &[0x30]);
        assert_eq!(
            &pq.as_bytes()[49..52],
            &[sb_shrincs::script::OP_CHECKSHRINCS, 0x00, 0x63]
        );
        assert_eq!(pq.as_bytes()[pq.len() - 1], 0x68);
        let pq_reveal = tx(vec![reveal_input(&pq)], vec![]);
        assert_eq!(
            CarrierMode::WitnessShrincs
                .extract(&pq_reveal, &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap()
                .envelope,
            env
        );
        assert!(
            CarrierMode::Witness
                .extract(&pq_reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert!(
            CarrierMode::OpReturn
                .extract(&pq_reveal, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert!(CarrierMode::WitnessShrincs.is_witness() && !CarrierMode::OpReturn.is_witness());
        // the OP_RETURN rule does not see it, and vice versa
        assert!(
            CarrierMode::OpReturn
                .extract(&good, &CANDIDATE_PREFIX)
                .is_none()
        );
        let op_return = tx(vec![], vec![carrier_output(&env)]);
        assert!(
            CarrierMode::Witness
                .extract(&op_return, &CANDIDATE_PREFIX)
                .is_none()
        );
        assert!(CarrierMode::OpReturn.is_carrier(&op_return, &CANDIDATE_PREFIX));
        // a memo output rides along
        let with_memo = tx(
            vec![reveal_input(&script)],
            vec![memo_output(b"sbx\x01hello")],
        );
        assert_eq!(
            CarrierMode::Witness
                .extract(&with_memo, &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap()
                .memo,
            Some(b"sbx\x01hello".to_vec())
        );
        // two revealing inputs
        let two = tx(vec![reveal_input(&script), reveal_input(&script)], vec![]);
        assert_eq!(
            CarrierMode::Witness
                .extract(&two, &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap_err(),
            CarrierError::MultipleWitnessEnvelopes
        );
        // a key-path spend (one witness item) and an unrelated script are not candidates
        let mut w = Witness::new();
        w.push([1u8; 64]);
        let keypath = tx(
            vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: w,
            }],
            vec![],
        );
        assert!(
            CarrierMode::Witness
                .extract(&keypath, &CANDIDATE_PREFIX)
                .is_none()
        );
        let other = Builder::new().push_opcode(OP_CHECKSIG).into_script();
        assert!(
            CarrierMode::Witness
                .extract(&tx(vec![reveal_input(&other)], vec![]), &CANDIDATE_PREFIX)
                .is_none()
        );
        // a tapscript with the magic but broken chunking is a probe: rejected
        let bad = Builder::new()
            .push_x_only_key(&key)
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_PUSHBYTES_0)
            .push_opcode(OP_IF)
            .push_slice(PushBytesBuf::try_from(env[..100].to_vec()).unwrap())
            .push_slice(PushBytesBuf::try_from(env[100..].to_vec()).unwrap())
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(
            CarrierMode::Witness
                .extract(&tx(vec![reveal_input(&bad)], vec![]), &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap_err(),
            CarrierError::MalformedTapscript
        );
        // trailing opcode after OP_ENDIF
        let mut trailing = script.to_bytes();
        trailing.push(OP_CHECKSIG.to_u8());
        let trailing = ScriptBuf::from_bytes(trailing);
        assert_eq!(
            CarrierMode::Witness
                .extract(
                    &tx(vec![reveal_input(&trailing)], vec![]),
                    &CANDIDATE_PREFIX
                )
                .unwrap()
                .unwrap_err(),
            CarrierError::MalformedTapscript
        );
        // an empty push inside the branch
        let empty = Builder::new()
            .push_x_only_key(&key)
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_PUSHBYTES_0)
            .push_opcode(OP_IF)
            .push_slice(
                PushBytesBuf::try_from(env.clone())
                    .unwrap_or_else(|_| PushBytesBuf::try_from(env[..520].to_vec()).unwrap()),
            )
            .push_slice(PushBytesBuf::new())
            .push_opcode(OP_ENDIF)
            .into_script();
        assert!(matches!(
            CarrierMode::Witness
                .extract(&tx(vec![reveal_input(&empty)], vec![]), &CANDIDATE_PREFIX),
            Some(Err(CarrierError::MalformedTapscript))
        ));
        // a reveal with a BIP 341 annex: the script is the third-to-last item
        let mut with_annex = reveal_input(&script);
        with_annex.witness.push([0x50u8, 1, 2, 3]);
        assert_eq!(
            CarrierMode::Witness
                .extract(&tx(vec![with_annex], vec![]), &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap()
                .envelope,
            env
        );
        // an annex on a two-item witness leaves no script to read
        let mut w = Witness::new();
        w.push(script.as_bytes());
        w.push([0x50u8]);
        assert!(tapscript_of(&w).is_none());
        // a small envelope fits one push
        let mut small = vec![0u8; 89];
        small[..4].copy_from_slice(&CANDIDATE_PREFIX);
        let s1 = envelope_tapscript(&small, &key);
        assert_eq!(
            CarrierMode::Witness
                .extract(&tx(vec![reveal_input(&s1)], vec![]), &CANDIDATE_PREFIX)
                .unwrap()
                .unwrap()
                .envelope,
            small
        );
        // serde of the mode
        assert_eq!(
            serde_json::to_string(&CarrierMode::Witness).unwrap(),
            "\"witness\""
        );
        assert_eq!(
            serde_json::from_str::<CarrierMode>("\"op-return\"").unwrap(),
            CarrierMode::OpReturn
        );
        assert_eq!(CarrierMode::default(), CarrierMode::OpReturn);
    }

    /// Every boundary of the three heads: a push of 32, 48 or 49 bytes
    /// before each of the two opcodes, and a 49-byte push whose first
    /// byte is not the SHRINCS type. No script is located by two rules,
    /// and a head's length without its opcode (or its type byte) is no
    /// head.
    #[test]
    fn the_three_heads_are_disjoint_at_every_boundary() {
        use bitcoin::script::PushBytesBuf;
        let mut env = vec![0u8; 100];
        env[..4].copy_from_slice(&CANDIDATE_PREFIX);
        let heads: Vec<(Vec<u8>, Opcode)> = {
            let mut v = vec![];
            for len in [31usize, 32, 33, 47, 48, 49, 50] {
                for first in [0x00u8, 0x01, 0x02, 0x40, 0x42] {
                    let mut k = vec![0xabu8; len];
                    k[0] = first;
                    v.push((k.clone(), OP_CHECKSIG));
                    v.push((k, Opcode::from(sb_shrincs::script::OP_CHECKSHRINCS)));
                }
            }
            v
        };
        for (key, op) in heads {
            let push = PushBytesBuf::try_from(key.clone()).unwrap();
            let script = inert_branch(Builder::new().push_slice(push).push_opcode(op), &env);
            let mut w = Witness::new();
            w.push([1u8; 64]);
            w.push(script.as_bytes());
            w.push([0xc0u8; 33]);
            let reveal = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: bitcoin::Sequence::MAX,
                    witness: w,
                }],
                output: vec![],
            };
            let by: Vec<CarrierMode> = [
                CarrierMode::Witness,
                CarrierMode::WitnessShrincs,
                CarrierMode::WitnessWayscript,
            ]
            .into_iter()
            .filter(|m| m.extract(&reveal, &CANDIDATE_PREFIX).is_some())
            .collect();
            assert!(
                by.len() <= 1,
                "{} bytes, {op}: located by {by:?}",
                key.len()
            );
            let expected = match (key.len(), op == OP_CHECKSIG, key[0]) {
                (32, true, _) => Some(CarrierMode::Witness),
                (48, false, _) => Some(CarrierMode::WitnessShrincs),
                (49, true, 0x40) => Some(CarrierMode::WitnessWayscript),
                _ => None,
            };
            assert_eq!(
                by.first().copied(),
                expected,
                "{} bytes, {op}, first {:#x}",
                key.len(),
                key[0]
            );
            assert!(
                CarrierMode::OpReturn
                    .extract(&reveal, &CANDIDATE_PREFIX)
                    .is_none()
            );
        }
    }
}
