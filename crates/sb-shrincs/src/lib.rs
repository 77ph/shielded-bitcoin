//! SHRINCS keys for `sb` under the rules drafted for Bitcoin (BIP 363,
//! `SHRINCS/shrincs-bip`; BIP 360's P2MR output with `OP_CHECKSHRINCS`, as
//! the `bitcoin-hashcover/bitcoin` branch and SHRINCSnet run them):
//! the vault's key (`docs/POST-QUANTUM.md` §5.1h, §5.1k) and the swap's
//! HTLC keys (row 10 of its §6.1).
//!
//! The scheme itself is the `shrincs` crate, pinned at 0.2.0 and checked
//! here against the reference implementation's vectors
//! (`tests/data/kats.json`, made by `tests/data/gen_kats.py` from
//! `impl/shrincs.py`). This crate adds what the scheme leaves to its
//! caller and what the chain's rules add:
//!
//! * **The counter's contract** (§5.1k's requirement). [`Key::sign_stateful`]
//!   signs only at a counter below the tree's number of leaves and returns
//!   [`Error::Exhausted`] at or past it; it never falls through to the
//!   stateless half, which [`Key::sign_stateless`] gives on request alone
//!   (the recovery path: a key whose state is lost or used up moves its
//!   coins once, §5.1k phase B). Keeping the counter durable and never
//!   reusing it is the caller's.
//! * **The trees allowed.** Unbalanced trees of depth 1 to 32: depth 0 the
//!   current reference refuses, and past depth 32 the drafts' versions
//!   encode the leaf index in different widths (eight bytes until
//!   15 December 2026, four since). Below 32 every version writes the same
//!   bytes, which the vectors from the current reference assert.
//! * **The script, the sighash and the witness** ([`script`], [`sighash`]):
//!   a leaf `<48-byte key> OP_CHECKSHRINCS` under a P2MR output, BIP 341's
//!   script-path message with key version 3 and the context
//!   `bitcoin/tapscript`, the witness `[signature, leaf, control block]`.
//!
//! The product's wallets use this for the vault's keys (`docs/BOUNDARY.md`,
//! "The vault's scheme"), the swap's HTLC keys (`docs/SWAP.md` §9 step 3)
//! and the witness carrier's reveal key (`docs/WITNESS-CARRIER.md` §9);
//! the fee vault's authorisation stays BIP 340 (`docs/FEE-VAULT.md`).

#![forbid(unsafe_code)]

pub mod script;
pub mod sighash;
pub mod wayscript;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use shrincs::{PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, SEED_SIZE, STATELESS_SIGNATURE_SIZE};

/// The signature's context under the chain's rules (the branch's
/// `OP_CHECKSHRINCS`; `regtest_vault.py`, `regtest_htlc.py`).
pub const CTX: &[u8] = b"bitcoin/tapscript";

/// The unbalanced tree of the vault's key: 16 leaves, 16 payouts, the size
/// §5.1h proposed and §5.1k ran.
pub const VAULT_DEPTH: u8 = 15;

/// The unbalanced tree of an HTLC key: one spend and one spare leaf.
pub const HTLC_DEPTH: u8 = 1;

/// The unbalanced tree of a witness carrier's reveal key (§5.1e of the
/// study): the key meets one message by derivation, so the smallest tree
/// the library makes, its first leaf signing the reveal at 548 bytes and
/// its second never used.
pub const CARRIER_DEPTH: u8 = 1;

/// The deepest tree this crate signs with (see the crate's documentation).
pub const MAX_DEPTH: u8 = 32;

/// The signature's first byte on the stateless half (`FXMSS_HEIGHT`).
const STATELESS_INDICATOR: u8 = 255;

/// What can go wrong here. The library's own errors (a context over 255
/// bytes, an impossible grind) are wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the tree's depth must be 1 to {MAX_DEPTH}, not {0}")]
    Depth(u8),
    #[error(
        "counter {counter} is past the key's {leaves} leaves; the stateless half is the recovery path and is taken on request alone"
    )]
    Exhausted { counter: u64, leaves: u64 },
    #[error("the library answered counter {0} with a stateless signature; refused")]
    NotStateful(u64),
    #[error("the library answered a stateless request with a stateful signature; refused")]
    NotStateless,
    #[error("shrincs: {0}")]
    Lib(#[from] shrincs::Error),
}

/// The shape of a key's stateful tree: unbalanced, of a depth this crate
/// allows. An unbalanced tree of depth `d` has `d + 1` leaves, the first
/// signature is the smallest (548 bytes) and each later one is 16 bytes
/// longer (17 once, for the index byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Structure {
    depth: u8,
}

impl Structure {
    pub fn unbalanced(depth: u8) -> Result<Self, Error> {
        if depth == 0 || depth > MAX_DEPTH {
            return Err(Error::Depth(depth));
        }
        Ok(Structure { depth })
    }

    /// The vault's shape ([`VAULT_DEPTH`]).
    pub fn vault() -> Self {
        Structure { depth: VAULT_DEPTH }
    }

    /// An HTLC key's shape ([`HTLC_DEPTH`]).
    pub fn htlc() -> Self {
        Structure { depth: HTLC_DEPTH }
    }

    /// A reveal key's shape ([`CARRIER_DEPTH`]).
    pub fn carrier() -> Self {
        Structure {
            depth: CARRIER_DEPTH,
        }
    }

    pub fn depth(self) -> u8 {
        self.depth
    }

    /// How many stateful signatures the key has.
    pub fn leaves(self) -> u64 {
        u64::from(self.depth) + 1
    }

    fn inner(self) -> shrincs::TreeStructure {
        shrincs::TreeStructure::Unbalanced { depth: self.depth }
    }
}

/// A SHRINCS key pair; the secret half is erased when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Key {
    secret: [u8; SECRET_KEY_SIZE],
    #[zeroize(skip)]
    public: [u8; PUBLIC_KEY_SIZE],
    #[zeroize(skip)]
    structure: Structure,
}

impl Key {
    /// The key of a 48-byte seed (the reference's `shrincs_keygen`).
    pub fn from_seed(seed: &[u8; SEED_SIZE], structure: Structure) -> Result<Self, Error> {
        let pair = shrincs::keygen(seed, structure.inner())?;
        Ok(Key {
            secret: pair.secret,
            public: pair.public,
            structure,
        })
    }

    /// A key derived from a wallet's 32-byte seed: HKDF-SHA256 with `info`
    /// and the tree's description expanded to the 48-byte seed. The wallets
    /// name their keys `sb/v1/vault/shrincs/<n>` (the vault's `n`-th key)
    /// and `sb/v1/htlc/shrincs/<hash>/<role>` (a swap's).
    ///
    /// The structure is part of the derivation, not a convention beside
    /// it: the library's one-time keys depend on the 48-byte seed and the
    /// leaf's place alone, so two wallets that derived one seed under two
    /// prunings would hold the same one-time keys under different roots
    /// and could sign two values with one of them (a forgery at about
    /// 2^29 hashes instead of 2^127). Here a different depth is a
    /// different seed.
    pub fn derive(seed: &[u8; 32], info: &str, structure: Structure) -> Result<Self, Error> {
        let mut raw = [0u8; SEED_SIZE];
        Hkdf::<Sha256>::new(None, seed)
            .expand(&Self::derivation_info(info, structure), &mut raw)
            .expect("48 bytes is within HKDF's bound");
        let key = Self::from_seed(&raw, structure);
        raw.zeroize();
        key
    }

    /// HKDF's info: `info` ‖ 0x00 ‖ the library's two-byte description of
    /// the tree (its kind and depth, as the secret key carries it).
    pub fn derivation_info(info: &str, structure: Structure) -> Vec<u8> {
        let mut v = Vec::with_capacity(info.len() + 3);
        v.extend_from_slice(info.as_bytes());
        v.push(0);
        // the library's own two-byte description of the tree ([shape,
        // depth]; 0 is unbalanced), so that the binding follows it if a
        // shape is ever added here
        v.extend_from_slice(&structure.inner().to_bytes());
        v
    }

    /// The 48-byte public key that goes in the leaf.
    pub fn public(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.public
    }

    pub fn structure(&self) -> Structure {
        self.structure
    }

    /// A stateful signature with the leaf `counter` selects, under [`CTX`].
    /// `counter` must be below [`Structure::leaves`] and must never have been
    /// used under this key: the caller reserves it durably before calling.
    /// At or past the last leaf this returns [`Error::Exhausted`] and no
    /// signature.
    pub fn sign_stateful(&self, msg: &[u8], counter: u64) -> Result<Vec<u8>, Error> {
        self.sign_stateful_in(msg, counter, CTX)
    }

    /// [`Self::sign_stateful`] under another context string: the rules of
    /// Wayscript use `bitcoin0` ([`crate::wayscript::CTX`]), the branch's
    /// `bitcoin/tapscript` ([`CTX`]). A signature under one context is not
    /// valid under another, which is what a context is for (BIP 363).
    pub fn sign_stateful_in(&self, msg: &[u8], counter: u64, ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let leaves = self.structure.leaves();
        if counter >= leaves {
            return Err(Error::Exhausted { counter, leaves });
        }
        let sig = shrincs::sign(msg, ctx, &self.secret, Some(counter), None)?;
        if !sig.is_stateful() {
            return Err(Error::NotStateful(counter));
        }
        Ok(sig.as_bytes().to_vec())
    }

    /// The stateless half: a 5 777-byte signature that consumes no leaf, for
    /// the recovery path. With `rand`, hedged; without, deterministic (the
    /// reference's `opt_rand=None`).
    pub fn sign_stateless(&self, msg: &[u8], rand: Option<&[u8; 16]>) -> Result<Vec<u8>, Error> {
        self.sign_stateless_in(msg, rand, CTX)
    }

    /// [`Self::sign_stateless`] under another context string.
    pub fn sign_stateless_in(
        &self,
        msg: &[u8],
        rand: Option<&[u8; 16]>,
        ctx: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let sig = shrincs::sign(msg, ctx, &self.secret, None, rand)?;
        if !sig.is_stateless() {
            // a stateful signature here would be a leaf spent outside the
            // counter's bookkeeping: refused, release build included
            return Err(Error::NotStateless);
        }
        Ok(sig.as_bytes().to_vec())
    }
}

/// Does `sig` sign `msg` under `pk` and [`CTX`]? Either half.
pub fn verify(pk: &[u8; PUBLIC_KEY_SIZE], msg: &[u8], sig: &[u8]) -> bool {
    verify_in(pk, msg, sig, CTX)
}

/// [`verify`] under another context string.
pub fn verify_in(pk: &[u8; PUBLIC_KEY_SIZE], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    shrincs::verify(msg, sig, ctx, pk)
}

/// The byte length of the stateful signature `counter` makes under
/// `structure` (the leaf's depth decides it: 531 bytes, the index's width
/// and 16 bytes a level), or `None` past the last leaf.
pub fn stateful_signature_len(structure: Structure, counter: u64) -> Option<usize> {
    if counter >= structure.leaves() {
        return None;
    }
    let depth = usize::from(structure.depth()).min(counter as usize + 1);
    Some(531 + depth.div_ceil(8) + 16 * depth)
}

/// The virtual size a script-path input with a signature of `sig_len`
/// bytes adds to a transaction under the branch: the input's 41 bytes and
/// the witness (`[sig, 50-byte leaf, 1-byte control]` with its lengths) at
/// a quarter. §5.1k measured 277 vB for a one-input, two-output payout at
/// 548 bytes; this gives 193 for the input, and 11 + 31 + 43 for the rest.
pub fn input_vbytes(sig_len: usize) -> u64 {
    let witness = 1 + 3 + sig_len + 1 + 50 + 1 + 1;
    41 + (witness as u64).div_ceil(4)
}

/// The depth of the leaf a stateful signature used, read from its first
/// byte (the leaf's height); `None` for the stateless half. What a restored
/// signer reads off the chain to bound its counter (§5.1k phase B).
pub fn leaf_depth(sig: &[u8]) -> Option<u8> {
    match sig.first() {
        Some(&STATELESS_INDICATOR) | None => None,
        Some(&height) => Some(STATELESS_INDICATOR - height),
    }
}

/// In an unbalanced tree, the counter a stateful signature's leaf depth
/// implies: counters `0..depth-1` use leaves of depth `1..depth` and the last
/// counter the second leaf of depth `depth`, so a depth below the tree's
/// names one counter and the tree's own depth names the last two.
pub fn counters_of_depth(structure: Structure, depth: u8) -> Option<(u64, u64)> {
    let d = structure.depth();
    if depth == 0 || depth > d {
        return None;
    }
    if depth == d {
        Some((u64::from(d) - 1, u64::from(d)))
    } else {
        Some((u64::from(depth) - 1, u64::from(depth) - 1))
    }
}

/// The leaf index a stateful signature names: after its first byte (the
/// height) and the 16-byte randomizer, `ceil(depth / 8)` bytes big-endian,
/// as the reference's wire format lays them out. `None` for the stateless
/// half or a signature too short to hold them.
pub fn leaf_index(sig: &[u8]) -> Option<u64> {
    let depth = usize::from(leaf_depth(sig)?);
    let size = depth.div_ceil(8);
    if size > 8 {
        return None;
    }
    let bytes = sig.get(1 + 16..1 + 16 + size)?;
    let mut padded = [0u8; 8];
    padded[8 - size..].copy_from_slice(bytes);
    Some(u64::from_be_bytes(padded))
}

/// The counter a stateful signature under an unbalanced tree used, read
/// from its leaf's depth and index: a leaf above the tree's depth is
/// counter `depth - 1`, and at the tree's depth the index tells the last
/// two apart (index 1 is counter `d - 1`, index 0 is counter `d`), where
/// [`counters_of_depth`] alone can only name both. What the ledger reads
/// off a witness so that an honest wallet at its last leaf is not refused.
pub fn counter_of_signature(structure: Structure, sig: &[u8]) -> Option<u64> {
    let depth = leaf_depth(sig)?;
    let index = leaf_index(sig)?;
    let d = structure.depth();
    if depth == 0 || depth > d {
        return None;
    }
    match (depth == d, index) {
        (true, 1) => Some(u64::from(d) - 1),
        (true, 0) => Some(u64::from(d)),
        (false, 1) => Some(u64::from(depth) - 1),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_names_its_counter() {
        // every counter of the vault's tree reads back, the last two told
        // apart by the leaf index where the depth alone names both
        let k = key();
        for c in 0..16u64 {
            let sig = k.sign_stateful(&[2u8; 32], c).unwrap();
            assert_eq!(counter_of_signature(k.structure(), &sig), Some(c), "{c}");
            let (lo, hi) = counters_of_depth(k.structure(), leaf_depth(&sig).unwrap()).unwrap();
            assert!((lo..=hi).contains(&c));
        }
        assert_eq!(
            counter_of_signature(k.structure(), &k.sign_stateless(&[2u8; 32], None).unwrap()),
            None
        );
        let h = Key::derive(&[8u8; 32], "sb/v1/htlc/shrincs/x/x", Structure::htlc()).unwrap();
        for c in 0..2u64 {
            let sig = h.sign_stateful(&[3u8; 32], c).unwrap();
            assert_eq!(counter_of_signature(h.structure(), &sig), Some(c));
        }
        // read against another shape, the depth is past the tree
        assert_eq!(
            counter_of_signature(Structure::htlc(), &k.sign_stateful(&[2u8; 32], 5).unwrap()),
            None
        );
    }

    fn key() -> Key {
        Key::derive(&[7u8; 32], "sb/v1/vault/shrincs/0", Structure::vault()).unwrap()
    }

    #[test]
    fn the_counter_stops_at_the_tree_and_never_falls_through() {
        let k = key();
        assert_eq!(k.structure().leaves(), 16);
        let msg = [1u8; 32];
        let first = k.sign_stateful(&msg, 0).unwrap();
        assert_eq!(first.len(), 548);
        assert!(verify(k.public(), &msg, &first));
        assert_eq!(leaf_depth(&first), Some(1));
        let last = k.sign_stateful(&msg, 15).unwrap();
        assert_eq!(leaf_depth(&last), Some(15));
        assert_eq!(last.len(), 548 + 14 * 16 + 1);
        // §5.1k: the reference answers counter 16 with a stateless
        // signature; here it is an error and nothing is signed
        assert_eq!(
            k.sign_stateful(&msg, 16),
            Err(Error::Exhausted {
                counter: 16,
                leaves: 16
            })
        );
        assert!(matches!(
            k.sign_stateful(&msg, u64::MAX),
            Err(Error::Exhausted { .. })
        ));
        let recovery = k.sign_stateless(&msg, None).unwrap();
        assert_eq!(recovery.len(), STATELESS_SIGNATURE_SIZE);
        assert_eq!(leaf_depth(&recovery), None);
        assert!(verify(k.public(), &msg, &recovery));
        assert!(!verify(k.public(), &[2u8; 32], &recovery));
    }

    #[test]
    fn the_shapes_this_crate_signs_with() {
        assert_eq!(Structure::unbalanced(0), Err(Error::Depth(0)));
        assert_eq!(Structure::unbalanced(33), Err(Error::Depth(33)));
        assert_eq!(Structure::unbalanced(32).unwrap().leaves(), 33);
        assert_eq!(Structure::htlc().leaves(), 2);
    }

    #[test]
    fn derivation_separates_names_and_the_public_key_is_the_seed_s() {
        let a = Key::derive(&[7u8; 32], "sb/v1/vault/shrincs/0", Structure::vault()).unwrap();
        let b = Key::derive(&[7u8; 32], "sb/v1/vault/shrincs/1", Structure::vault()).unwrap();
        assert_ne!(a.public(), b.public());
        let again = Key::derive(&[7u8; 32], "sb/v1/vault/shrincs/0", Structure::vault()).unwrap();
        assert_eq!(a.public(), again.public());
        assert_eq!(a.secret, again.secret);
        // the tree's shape is in the seed: one name under two depths is two
        // keys with no one-time key in common (the first leaf's signature
        // of a message differs beyond its index and path), and the info
        // string cannot imitate the shape's bytes
        let deep = Key::derive(&[7u8; 32], "sb/v1/vault/shrincs/0", Structure::htlc()).unwrap();
        assert_ne!(a.public(), deep.public());
        assert_ne!(a.secret[..48], deep.secret[..48]);
        let spoof = Key::derive(
            &[7u8; 32],
            "sb/v1/vault/shrincs/0\u{0}\u{0}\u{1}",
            Structure::vault(),
        )
        .unwrap();
        assert_ne!(spoof.public(), deep.public());
        assert_eq!(
            Key::derivation_info("x", Structure::vault()),
            [b'x', 0, 0, 15]
        );
    }

    #[test]
    fn sizes_follow_the_counter_as_measured() {
        let s = Structure::vault();
        // §5.1k's table: 548, 660 at counter 7, 677 at 8, 773 at 14 and 15
        assert_eq!(stateful_signature_len(s, 0), Some(548));
        assert_eq!(stateful_signature_len(s, 7), Some(660));
        assert_eq!(stateful_signature_len(s, 8), Some(677));
        assert_eq!(stateful_signature_len(s, 14), Some(773));
        assert_eq!(stateful_signature_len(s, 15), Some(773));
        assert_eq!(stateful_signature_len(s, 16), None);
        let k = key();
        for c in [0u64, 7, 8, 15] {
            assert_eq!(
                k.sign_stateful(b"m", c).unwrap().len(),
                stateful_signature_len(s, c).unwrap()
            );
        }
        assert_eq!(input_vbytes(548), 193);
        assert_eq!(
            input_vbytes(STATELESS_SIGNATURE_SIZE),
            41 + 5834_u64.div_ceil(4)
        );
    }

    #[test]
    fn a_leaf_depth_names_the_counters_it_can_be() {
        let s = Structure::vault();
        assert_eq!(counters_of_depth(s, 1), Some((0, 0)));
        assert_eq!(counters_of_depth(s, 14), Some((13, 13)));
        assert_eq!(counters_of_depth(s, 15), Some((14, 15)));
        assert_eq!(counters_of_depth(s, 16), None);
        assert_eq!(counters_of_depth(s, 0), None);
        let k = key();
        for c in [0u64, 7, 14, 15] {
            let d = leaf_depth(&k.sign_stateful(b"m", c).unwrap()).unwrap();
            let (lo, hi) = counters_of_depth(s, d).unwrap();
            assert!(lo <= c && c <= hi, "counter {c} at depth {d}");
        }
    }
}
