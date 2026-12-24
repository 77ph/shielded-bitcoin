//! The fee vault's authorization-key commitment (`docs/FEE-VAULT.md` §2):
//! a deposit note's `rseed` commits to the key that may draw against the
//! deposit, a BIP 340 x-only key today, a key of a named scheme in
//! general. Only the commitment lives here; the key
//! itself, the signatures and the vault are deployment-layer code.

use sb_primitives::Fr;
use sb_primitives::poseidon::hash;
use sb_primitives::tags::t_feeauth;
use sha2::{Digest, Sha256};

use crate::lock::hash_halves;

/// `C(P) = PH(T_FEEAUTH, LE_int(P[0..16]), LE_int(P[16..32]))`: the
/// commitment to a BIP 340 key, injective in `P`.
pub fn key_commitment(key: &[u8; 32]) -> Fr {
    let (lo, hi) = hash_halves(key);
    hash(t_feeauth(), &[lo, hi])
}

/// Tag of the key hash under a scheme other than BIP 340.
pub const KEY_HASH_TAG: &[u8] = b"sb/v1/feeauth/key";

/// The commitment to a key of `scheme` (`FEE-VAULT.md` §2). A BIP 340
/// key is committed as [`key_commitment`] does; a key of any other
/// scheme, whatever its length, through the two 128-bit limbs of
/// `SHA-256(KEY_HASH_TAG ‖ LE16(len(scheme)) ‖ scheme ‖ key)`, so the
/// commitment stays two field elements and collision resistance stands
/// in for injectivity. The scheme's name is under the hash: the same
/// bytes under two schemes are two commitments.
pub fn key_commitment_under(scheme: &str, key: &[u8]) -> Fr {
    if scheme == "bip340" {
        if let Ok(k) = <&[u8; 32]>::try_from(key) {
            return key_commitment(k);
        }
    }
    let mut h = Sha256::new();
    h.update(KEY_HASH_TAG);
    h.update((scheme.len() as u16).to_le_bytes());
    h.update(scheme.as_bytes());
    h.update(key);
    let d: [u8; 32] = h.finalize().into();
    let (lo, hi) = hash_halves(&d);
    hash(t_feeauth(), &[lo, hi])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Seed, WalletKeys};

    #[test]
    fn commitment_is_injective_in_both_halves_and_keys_are_per_index() {
        let p = [7u8; 32];
        let mut lo = p;
        lo[0] ^= 1;
        let mut hi = p;
        hi[31] ^= 1;
        assert_ne!(key_commitment(&p), key_commitment(&lo));
        assert_ne!(key_commitment(&p), key_commitment(&hi));
        assert_eq!(key_commitment(&p), key_commitment(&[7u8; 32]));
        // the scheme-named form: BIP 340 as before, every other scheme
        // through the hash, apart by scheme and by key
        assert_eq!(key_commitment_under("bip340", &p), key_commitment(&p));
        let k48 = [3u8; 48];
        let c = key_commitment_under("shrincs", &k48);
        assert_eq!(c, key_commitment_under("shrincs", &[3u8; 48]));
        assert_ne!(c, key_commitment_under("other", &k48));
        assert_ne!(c, key_commitment_under("shrincs", &[4u8; 48]));
        assert_ne!(c, key_commitment_under("shrincs", &k48[..47]));
        assert_ne!(key_commitment_under("shrincs", &p), key_commitment(&p));
        assert_ne!(
            key_commitment_under("bip340", &k48),
            key_commitment_under("shrincs", &k48)
        );
        let k = WalletKeys::from_seed(&Seed([3u8; 32]));
        assert_ne!(k.fee_auth_secret(0), k.fee_auth_secret(1));
        assert_eq!(k.fee_auth_secret(5), k.fee_auth_secret(5));
        assert_ne!(
            k.fee_auth_secret(0),
            WalletKeys::from_seed(&Seed([4u8; 32])).fee_auth_secret(0)
        );
    }
}
