//! Fee-vault authorizations (`docs/FEE-VAULT.md` §2–§3): the client's
//! key under a named signature scheme (BIP 340 today), the draw and
//! reclaim messages and their signatures, over bytes only. The commitment that ties a key to a deposit note and the
//! derivation of the key's secret from the wallet seed are the profile's
//! (`sb_core::feeauth`, `sb_core::keys`).

use anyhow::{Context, Result, anyhow};
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

pub const DRAW_TAG: &str = "sb/v1/feeauth/draw";
pub const RECLAIM_TAG: &str = "sb/v1/feeauth/reclaim";

/// BIP 340 tagged hash: `SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ msg)`.
pub fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let t: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().into()
}

fn push_len16(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// The draw message (§3): deployment, `h_body` (the family's 32-byte
/// encoding), `max_fee`, memo.
pub fn draw_message(
    deployment: &str,
    h_body: &[u8; 32],
    max_fee: u64,
    memo: Option<&[u8]>,
) -> [u8; 32] {
    let mut m = Vec::new();
    push_len16(&mut m, deployment.as_bytes());
    m.extend_from_slice(h_body);
    m.extend_from_slice(&max_fee.to_le_bytes());
    push_len16(&mut m, memo.unwrap_or(&[]));
    tagged_hash(DRAW_TAG, &m)
}

/// The reclaim message (§3): deployment, the address to pay, the total
/// the client believes it deposited under the key, and the most the
/// reclaim may cost it (`max_fee`, as a draw's).
pub fn reclaim_message(deployment: &str, address: &str, deposited: u64, max_fee: u64) -> [u8; 32] {
    let mut m = Vec::new();
    push_len16(&mut m, deployment.as_bytes());
    push_len16(&mut m, address.as_bytes());
    m.extend_from_slice(&deposited.to_le_bytes());
    m.extend_from_slice(&max_fee.to_le_bytes());
    tagged_hash(RECLAIM_TAG, &m)
}

/// The client's authorization key (§2), from the 32-byte secret the
/// profile derives for a key index.
pub struct AuthKey {
    keypair: Keypair,
}

impl AuthKey {
    pub fn from_secret(secret: &[u8; 32], index: u64) -> Result<Self> {
        let sk = SecretKey::from_slice(secret)
            .map_err(|_| anyhow!("fee-auth key {index} is out of range; use the next index"))?;
        Ok(AuthKey {
            keypair: Keypair::from_secret_key(&Secp256k1::new(), &sk),
        })
    }

    /// `P`, the x-only public key.
    pub fn public(&self) -> [u8; 32] {
        self.keypair.x_only_public_key().0.serialize()
    }

    pub fn sign(&self, msg: &[u8; 32]) -> [u8; 64] {
        Secp256k1::new()
            .sign_schnorr(&Message::from_digest(*msg), &self.keypair)
            .serialize()
    }
}

/// Verify a BIP 340 signature under the x-only key `key`.
/// The signature scheme of today's authorisation keys: BIP 340 over
/// secp256k1, a 32-byte x-only key, a 64-byte signature.
pub const SCHEME_BIP340: &str = "bip340";
/// Every scheme this code verifies. A request names its scheme
/// (`FEE-VAULT.md` §3); one not listed here is refused by name, so a
/// vault and a wallet of different ages disagree loudly, not silently.
/// A name is `[a-z0-9]+`: it travels in a URL path (`/credit/<name>`)
/// and before a colon in the ledger's `scheme:hex`, so no `:`, no `/`,
/// nothing a path or a split would read otherwise.
pub const SCHEMES: &[&str] = &[SCHEME_BIP340];

/// Length of a public key under `scheme`.
pub fn key_len(scheme: &str) -> Result<usize> {
    match scheme {
        SCHEME_BIP340 => Ok(32),
        _ => bail_unknown(scheme),
    }
}

fn bail_unknown<T>(scheme: &str) -> Result<T> {
    Err(anyhow!(
        "unknown signature scheme {scheme:?}; this code knows {}",
        SCHEMES.join(", ")
    ))
}

/// Verify `sig` over `msg` under `key` of `scheme`.
pub fn verify_under(scheme: &str, key: &[u8], msg: &[u8; 32], sig: &[u8]) -> Result<()> {
    match scheme {
        SCHEME_BIP340 => {
            let key: &[u8; 32] = key
                .try_into()
                .map_err(|_| anyhow!("bad key: 32 bytes expected under {scheme}"))?;
            verify(key, msg, sig)
        }
        _ => bail_unknown(scheme),
    }
}

pub fn verify(key: &[u8; 32], msg: &[u8; 32], sig: &[u8]) -> Result<()> {
    let pk = XOnlyPublicKey::from_slice(key).context("bad key")?;
    let sig = Signature::from_slice(sig).context("bad signature encoding")?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(*msg), &pk)
        .map_err(|_| anyhow!("bad signature"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_sign_and_verify_and_messages_differ() {
        let k0 = AuthKey::from_secret(&[9u8; 32], 0).unwrap();
        let k1 = AuthKey::from_secret(&[10u8; 32], 1).unwrap();
        assert_ne!(k0.public(), k1.public());
        assert_eq!(
            k0.public(),
            AuthKey::from_secret(&[9u8; 32], 0).unwrap().public()
        );
        assert!(AuthKey::from_secret(&[0u8; 32], 0).is_err());
        let hb = [77u8; 32];
        let m = draw_message("e2e", &hb, 1000, None);
        assert_ne!(m, draw_message("e2e", &[78u8; 32], 1000, None));
        assert_ne!(m, draw_message("e2e", &hb, 1001, None));
        assert_ne!(m, draw_message("e2e", &hb, 1000, Some(b"x")));
        assert_ne!(m, draw_message("e2f", &hb, 1000, None));
        let r = reclaim_message("e2e", "addr", 5, 900);
        assert_ne!(r, reclaim_message("e2e", "addr", 6, 900));
        assert_ne!(r, reclaim_message("e2e", "addr", 5, 901));
        let sig = k0.sign(&m);
        verify(&k0.public(), &m, &sig).unwrap();
        assert!(verify(&k1.public(), &m, &sig).is_err());
        assert!(verify(&k0.public(), &r, &sig).is_err());
        assert!(verify(&k0.public(), &m, &sig[..63]).is_err());
        assert!(verify(&[0u8; 32], &m, &sig).is_err());
    }

    #[test]
    fn a_scheme_name_is_lowercase_letters_and_digits_only() {
        for s in SCHEMES {
            assert!(
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
                "scheme name {s:?} would not survive a URL path or the ledger's scheme:hex"
            );
        }
    }

    #[test]
    fn the_scheme_is_named_and_an_unknown_one_is_refused_by_name() {
        let k = AuthKey::from_secret(&[9u8; 32], 0).unwrap();
        let m = draw_message("e2e", &[1u8; 32], 10, None);
        let sig = k.sign(&m);
        assert_eq!(key_len(SCHEME_BIP340).unwrap(), 32);
        verify_under(SCHEME_BIP340, &k.public(), &m, &sig).unwrap();
        let short = verify_under(SCHEME_BIP340, &k.public()[..31], &m, &sig).unwrap_err();
        assert!(short.to_string().contains("32 bytes expected"), "{short}");
        for scheme in ["shrincs", "", "BIP340"] {
            let e = verify_under(scheme, &k.public(), &m, &sig).unwrap_err();
            assert!(e.to_string().contains("unknown signature scheme"), "{e}");
            assert!(e.to_string().contains("bip340"), "{e}");
            assert!(key_len(scheme).is_err());
        }
    }
}
