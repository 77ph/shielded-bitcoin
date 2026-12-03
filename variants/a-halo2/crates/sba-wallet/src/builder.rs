//! Transfer construction (paper §13.1, Appendix C; PROFILE-A.md §7, §8).

use ff::Field;
use rand::{CryptoRng, RngCore};

use sba_circuit::{
    InputWitness, OutputWitness, TransferParams, TransferStatement, TransferWitness,
};
use sba_core::address::PaymentAddress;
use sba_core::envelope::{
    BURN_SCRIPT_MAX, BurnBody, BurnEnvelope, N_IN, TransferBody, TransferEnvelope,
};
use sba_core::keys::WalletKeys;
use sba_core::note::{NotePlaintext, encrypt_note, note_leaf, nullifier};
use sba_core::recovery::{N_OUT, RecoveryEntry, binding_digest, encrypt_recovery};
use sba_core::tree::NoteTree;
use sba_core::{Affine, Fp};

/// A note the wallet can spend: plaintext plus the creation data needed to
/// rebuild its leaf (paper §C.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendableNote {
    pub note: NotePlaintext,
    pub h_body_create: Fp,
    pub output_index: u64,
    pub pos: u64,
}

impl SpendableNote {
    /// Rebuild the leaf from the stored plaintext and creation fields (§C.4).
    pub fn leaf(&self, const_salt: &Fp, pk_d: &Affine) -> Option<Fp> {
        let (pk_eph, ct) = encrypt_note(&self.note, pk_d)?;
        Some(note_leaf(
            const_salt,
            &self.h_body_create,
            self.output_index,
            &pk_eph,
            &ct,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub address: PaymentAddress,
    pub value: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("at most {N_IN} inputs allowed")]
    InputCount,
    #[error("between 1 and {N_OUT} outputs required")]
    OutputCount,
    #[error("inputs sum to {inputs} but outputs sum to {outputs}")]
    Imbalance { inputs: u64, outputs: u64 },
    #[error("input at position {0} is not the note described by the wallet record")]
    LeafMismatch(u64),
    #[error("input at position {0} does not belong to this wallet")]
    NotOwned(u64),
    #[error("input at position {0} is not under the anchor")]
    NotUnderAnchor(u64),
    #[error("value overflow")]
    Overflow,
    #[error("burn: nothing leaves the pool")]
    BurnZero,
    #[error("burn: release script of {0} bytes (1..={BURN_SCRIPT_MAX} allowed)")]
    BurnScript(usize),
    #[error("proving: {0}")]
    Proof(#[from] sba_circuit::ProofError),
}

/// Everything a wallet needs to remember about a transfer it built.
#[derive(Clone, Debug)]
pub struct BuiltTransfer {
    pub envelope: TransferEnvelope,
    pub statement: TransferStatement,
    pub output_notes: [NotePlaintext; N_OUT],
    pub output_addresses: [PaymentAddress; N_OUT],
}

/// Build and prove a transfer.
///
/// * `tree` is the replayed note tree; `anchor_size` is its leaf count after
///   block `h_anchor`, so paths are taken under `R[h_anchor]`.
/// * Fewer than two inputs/outputs are padded with dummies (profile §8.2);
///   with no real inputs every output must be zero-valued.
#[allow(clippy::too_many_arguments)]
pub fn build_transfer<R: RngCore + CryptoRng>(
    params: &TransferParams,
    keys: &WalletKeys,
    const_salt: &[u8; 32],
    tree: &NoteTree,
    h_anchor: u32,
    anchor_size: u64,
    inputs: &[SpendableNote],
    outputs: &[Recipient],
    rng: &mut R,
) -> Result<BuiltTransfer, BuildError> {
    build_transfer_seeded(
        params,
        keys,
        const_salt,
        tree,
        h_anchor,
        anchor_size,
        inputs,
        outputs,
        &[],
        rng,
    )
}

/// [`build_transfer`] with a chosen `rseed` for some outputs: `rseeds[j]`
/// seeds output `j`, `None` or absent means random.
#[allow(clippy::too_many_arguments)]
pub fn build_transfer_seeded<R: RngCore + CryptoRng>(
    params: &TransferParams,
    keys: &WalletKeys,
    const_salt: &[u8; 32],
    tree: &NoteTree,
    h_anchor: u32,
    anchor_size: u64,
    inputs: &[SpendableNote],
    outputs: &[Recipient],
    rseeds: &[Option<Fp>],
    rng: &mut R,
) -> Result<BuiltTransfer, BuildError> {
    let p = prepare_plain(
        keys,
        const_salt,
        tree,
        h_anchor,
        anchor_size,
        inputs,
        outputs,
        rseeds,
        0,
        rng,
    )?;
    // 4. binding, 5. prove
    let h_body = p.body.h_body(const_salt);
    let statement = p.statement(const_salt, h_body, 0);
    let proof = params.prove(&statement, &p.witness, rng)?;
    Ok(BuiltTransfer {
        envelope: TransferEnvelope {
            body: p.body,
            proof,
        },
        statement,
        output_notes: p.output_notes,
        output_addresses: p.output_addresses,
    })
}

/// Everything a wallet needs to remember about a burn it built.
#[derive(Clone, Debug)]
pub struct BuiltBurn {
    pub envelope: BurnEnvelope,
    pub statement: TransferStatement,
    pub output_notes: [NotePlaintext; N_OUT],
    pub output_addresses: [PaymentAddress; N_OUT],
}

/// Build and prove a burn (`docs/BOUNDARY.md`, "Redeem"): `v_burn` satoshis
/// leave the pool to `script_pubkey`, the rest of the inputs' value goes to
/// `outputs` (the change, normally to the builder's own address; none when
/// the inputs match exactly). The proof's public `v_burn` is the body's:
/// replay verifies the proof under the statement it derives from the
/// published body, so neither the value nor the script (under `h_body`)
/// can be rewritten after proving.
#[allow(clippy::too_many_arguments)]
pub fn build_burn<R: RngCore + CryptoRng>(
    params: &TransferParams,
    keys: &WalletKeys,
    const_salt: &[u8; 32],
    tree: &NoteTree,
    h_anchor: u32,
    anchor_size: u64,
    inputs: &[SpendableNote],
    outputs: &[Recipient],
    v_burn: u64,
    script_pubkey: &[u8],
    rng: &mut R,
) -> Result<BuiltBurn, BuildError> {
    if v_burn == 0 {
        return Err(BuildError::BurnZero);
    }
    if !(1..=BURN_SCRIPT_MAX).contains(&script_pubkey.len()) {
        return Err(BuildError::BurnScript(script_pubkey.len()));
    }
    let p = prepare_plain(
        keys,
        const_salt,
        tree,
        h_anchor,
        anchor_size,
        inputs,
        outputs,
        &[],
        v_burn,
        rng,
    )?;
    let body = BurnBody {
        base: p.body.clone(),
        v_burn,
        script_pubkey: script_pubkey.to_vec(),
    };
    // the binding is over the burn body: kind, value and script included
    let h_body = body.h_body(const_salt);
    let statement = p.statement(const_salt, h_body, v_burn);
    let proof = params.prove(&statement, &p.witness, rng)?;
    Ok(BuiltBurn {
        envelope: BurnEnvelope { body, proof },
        statement,
        output_notes: p.output_notes,
        output_addresses: p.output_addresses,
    })
}

/// A plain or burn transfer before its body is bound and proved: the body,
/// the witness and what the wallet remembers about the outputs.
struct Prepared {
    body: TransferBody,
    r_anchor: Fp,
    witness: TransferWitness,
    output_notes: [NotePlaintext; N_OUT],
    output_addresses: [PaymentAddress; N_OUT],
}

impl Prepared {
    fn statement(&self, const_salt: &[u8; 32], h_body: Fp, v_burn: u64) -> TransferStatement {
        TransferStatement {
            const_salt: sba_core::envelope::bytes_to_fp_254(const_salt),
            r_anchor: self.r_anchor,
            nullifiers: self.body.nullifiers,
            pk_eph: self.body.pk_eph,
            ct_note: self.body.ct_note,
            h_body,
            v_burn,
        }
    }
}

/// Steps 1–4 of §13.1 for a plain body: inputs under the anchor, outputs
/// padded and shuffled, the recovery ciphertext. `v_burn` is what the
/// outputs may fall short of the inputs by (a burn); `0` for a transfer.
#[allow(clippy::too_many_arguments)]
fn prepare_plain<R: RngCore + CryptoRng>(
    keys: &WalletKeys,
    const_salt: &[u8; 32],
    tree: &NoteTree,
    h_anchor: u32,
    anchor_size: u64,
    inputs: &[SpendableNote],
    outputs: &[Recipient],
    rseeds: &[Option<Fp>],
    v_burn: u64,
    rng: &mut R,
) -> Result<Prepared, BuildError> {
    if inputs.len() > N_IN {
        return Err(BuildError::InputCount);
    }
    if (outputs.is_empty() && v_burn == 0) || outputs.len() > N_OUT {
        return Err(BuildError::OutputCount);
    }
    let salt_fe = sba_core::envelope::bytes_to_fp_254(const_salt);
    let sum_in = inputs
        .iter()
        .try_fold(0u64, |a, i| a.checked_add(i.note.value))
        .ok_or(BuildError::Overflow)?;
    let sum_out = outputs
        .iter()
        .try_fold(v_burn, |a, o| a.checked_add(o.value))
        .ok_or(BuildError::Overflow)?;
    if sum_in != sum_out {
        return Err(BuildError::Imbalance {
            inputs: sum_in,
            outputs: sum_out,
        });
    }
    let (_, own_addr) = keys.ivk.find_address(0);

    // 1. input preparation (§13.1)
    let r_anchor = tree.root_at(anchor_size);
    let mut input_witnesses = Vec::with_capacity(N_IN);
    let mut nullifiers = Vec::with_capacity(N_IN);
    for i in inputs {
        let pk_d = keys.pk_d(i.note.d).ok_or(BuildError::NotOwned(i.pos))?;
        let leaf = i.leaf(&salt_fe, &pk_d).ok_or(BuildError::NotOwned(i.pos))?;
        if tree.leaves().get(i.pos as usize) != Some(&leaf) {
            return Err(BuildError::LeafMismatch(i.pos));
        }
        let path = tree
            .path_at(i.pos, anchor_size)
            .ok_or(BuildError::NotUnderAnchor(i.pos))?;
        debug_assert_eq!(path.root(&leaf), r_anchor);
        input_witnesses.push(InputWitness {
            note: i.note,
            h_body_create: i.h_body_create,
            output_index: i.output_index,
            pos: i.pos,
            siblings: path.siblings,
        });
        nullifiers.push(nullifier(&keys.sk_nf, &i.note.rho(), i.pos));
    }
    while input_witnesses.len() < N_IN {
        let dummy = InputWitness::dummy(own_addr.d, Fp::random(&mut *rng));
        nullifiers.push(nullifier(&keys.sk_nf, &dummy.note.rho(), dummy.pos));
        input_witnesses.push(dummy);
    }
    debug_assert_ne!(nullifiers[0], nullifiers[1], "distinct rseed/pos");

    // 2. output construction
    let mut output_witnesses = Vec::with_capacity(N_OUT);
    let mut addresses = Vec::with_capacity(N_OUT);
    for (j, o) in outputs.iter().enumerate() {
        let rseed = rseeds
            .get(j)
            .copied()
            .flatten()
            .unwrap_or_else(|| Fp::random(&mut *rng));
        output_witnesses.push(OutputWitness {
            note: NotePlaintext {
                value: o.value,
                d: o.address.d,
                rseed,
            },
            pk_d: o.address.pk_d,
        });
        addresses.push(o.address);
    }
    while output_witnesses.len() < N_OUT {
        output_witnesses.push(OutputWitness {
            note: NotePlaintext {
                value: 0,
                d: own_addr.d,
                rseed: Fp::random(&mut *rng),
            },
            pk_d: own_addr.pk_d,
        });
        addresses.push(own_addr);
    }
    // change placement (docs/PUBLICATION.md §3.2): uniformly random order
    if rng.next_u32() & 1 == 1 {
        output_witnesses.swap(0, 1);
        addresses.swap(0, 1);
    }
    let mut pk_eph = Vec::with_capacity(N_OUT);
    let mut ct_note = Vec::with_capacity(N_OUT);
    let mut entries = Vec::with_capacity(N_OUT);
    for o in &output_witnesses {
        let (p, c) = encrypt_note(&o.note, &o.pk_d).expect("recipient diversifier was validated");
        pk_eph.push(p);
        ct_note.push(c);
        entries.push(RecoveryEntry {
            pk_d: o.pk_d,
            sk_eph: o.note.sk_eph(),
        });
    }
    let pk_eph: [_; N_OUT] = pk_eph.try_into().unwrap();
    let ct_note: [_; N_OUT] = ct_note.try_into().unwrap();
    let entries: [_; N_OUT] = entries.try_into().unwrap();

    // 3. recovery ciphertext
    let digest = binding_digest(&pk_eph, &ct_note);
    let ct_out = encrypt_recovery(&keys.ovk, &digest, &entries);

    // 4. the body
    let nullifiers: [Fp; N_IN] = nullifiers.try_into().unwrap();
    let body = TransferBody {
        h_anchor,
        nullifiers,
        pk_eph,
        ct_note,
        ct_out,
    };
    Ok(Prepared {
        body,
        r_anchor,
        witness: TransferWitness {
            sk_spend: keys.sk_spend,
            inputs: input_witnesses.try_into().unwrap(),
            outputs: output_witnesses.clone().try_into().unwrap(),
        },
        output_notes: [output_witnesses[0].note, output_witnesses[1].note],
        output_addresses: addresses.try_into().unwrap(),
    })
}
