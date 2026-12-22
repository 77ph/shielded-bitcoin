//! Deployment profile of family A (PROFILE-A.md §9): everything replay
//! needs to agree on. No key material: the verifying key is derived from
//! the circuit and checked against the pinned identifier.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sba_circuit::{K, TransferParams, TransferVerifier};
use sba_core::address::Network;
use sba_core::envelope::bytes_to_fp_254;
use sba_primitives::Fp;

use crate::hexbytes;

/// Custodial development boundary (docs/BOUNDARY.md). Absent → mints rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevBoundary {
    /// Hex `scriptPubKey` of the vault that mints must pay.
    pub vault_script_hex: String,
    /// The operator's shielded address; withdrawals are transfers to it.
    #[serde(default)]
    pub operator_address: Option<String>,
}

fn default_anchor_depth() -> u32 {
    DEFAULT_ANCHOR_DEPTH
}

/// The anchor depth of the paper profile's deployments (`PUBLICATION.md` §3.3).
pub const DEFAULT_ANCHOR_DEPTH: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    /// `docs/PROFILE-A.md` version (must equal `sba_core::PROFILE_VERSION`).
    pub profile: String,
    /// The family (must equal `sba_core::FAMILY`).
    pub family: String,
    pub name: String,
    pub network: Network,
    /// First block height replay looks at.
    pub activation_height: u32,
    #[serde(with = "hexbytes")]
    pub const_salt: [u8; 32],
    /// Rows of the transfer circuit, `2^k` (must equal `sba_circuit::K`).
    pub transfer_k: u32,
    /// The verifying-key identifier (PROFILE-A.md §8.4).
    #[serde(with = "hexbytes")]
    pub transfer_vk_id: [u8; 32],
    /// `W` (profile §A.6).
    pub window_w: u32,
    /// `K_min` (profile §A.6).
    pub k_min: u32,
    #[serde(default = "default_anchor_depth")]
    pub anchor_depth: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<DevBoundary>,
    /// Where envelopes are published (`PROFILE-A.md` §10): the witness
    /// carrier by default.
    #[serde(default = "default_carrier")]
    pub carrier: sb_common::carrier::CarrierMode,
    /// The pin of the replay chain's key set (`sba_replay::ChainKeys::pin`,
    /// 64 hex digits): what a light client's key files must hash to. It is
    /// a client's check, not a rule of replay, and is not in the state id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_pin: Option<String>,
}

fn default_carrier() -> sb_common::carrier::CarrierMode {
    sb_common::carrier::CarrierMode::Witness
}

#[derive(Debug, thiserror::Error)]
pub enum DeploymentError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("proof system: {0}")]
    Proof(#[from] sba_circuit::ProofError),
    #[error("verifying key mismatch: profile pins {expected}, the circuit gives {got}")]
    VkMismatch { expected: String, got: String },
    #[error("deployment follows profile {found} but this build implements {expected}")]
    ProfileMismatch { found: String, expected: String },
    #[error("deployment is of family {found}, this code is family {expected}")]
    FamilyMismatch { found: String, expected: String },
    #[error("profile: {0}")]
    Invalid(String),
    #[error("this deployment file has the identifier {got}, not {expected}")]
    IdMismatch { expected: String, got: String },
    #[error("const_salt {found} is not the salt of the name {name:?} ({expected})")]
    SaltMismatch {
        name: String,
        found: String,
        expected: String,
    },
    #[error("deployment names k = {found}, this circuit has k = {expected}")]
    KMismatch { found: u32, expected: u32 },
}

/// `serde_json::to_string` behind a trait object, for the rules digest.
mod erased {
    pub trait Serialize {
        fn to_json(&self) -> String;
    }
    impl<T: serde::Serialize> Serialize for T {
        fn to_json(&self) -> String {
            serde_json::to_string(self).expect("serializable")
        }
    }
}

impl Deployment {
    /// What a replay state is bound to: the name, the activation height,
    /// the salt and a digest of every parameter the replay's rules depend
    /// on — the profile and the family, the network, the carrier, the
    /// transfer circuit's size and verifying-key identifier, `W`, `K_min`
    /// and the boundary — so a state built under one set of rules is not
    /// resumed under another ([`crate::Indexer::bind_state`]). The anchor
    /// depth is a wallet policy, not a rule, and is not part of it.
    pub fn state_id(&self) -> String {
        format!(
            "{}@{}/{}#{}",
            self.name,
            self.activation_height,
            hex::encode(self.const_salt),
            hex::encode(&self.rules_digest()[..16])
        )
    }

    /// The identifier of this deployment file: SHA-256 over every field,
    /// as the file is written back. Two files that differ anywhere — the
    /// vault script, where the keys come from, a path — have two
    /// identifiers. It is what a user compares with the identifier the
    /// deployment's publisher gives ([`Self::expect_id`]); a replayed state
    /// is bound by [`Self::state_id`], which covers the rules of replay
    /// alone and does not move with this.
    pub fn id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"sb-a/v1/deployment/");
        h.update(
            serde_json::to_string(self)
                .expect("serializable")
                .as_bytes(),
        );
        hex::encode(h.finalize())
    }

    /// Refuse a file whose identifier is not the one named.
    pub fn expect_id(&self, want: &str) -> Result<(), DeploymentError> {
        let got = self.id();
        if got != want.trim().to_ascii_lowercase() {
            return Err(DeploymentError::IdMismatch {
                expected: want.trim().to_string(),
                got,
            });
        }
        Ok(())
    }

    /// One line for a person: which file a command follows and where a
    /// mint's bitcoin goes (the family has no setup to name).
    pub fn describe(&self) -> String {
        let vault = match &self.boundary {
            Some(b) => format!("vault script {}", b.vault_script_hex),
            None => "no boundary (mints refused)".into(),
        };
        let pin = match &self.replay_pin {
            Some(_) => "replay keys pinned",
            None => "replay keys not pinned",
        };
        format!(
            "deployment {}, id {}: no trusted setup; {vault}; {pin}",
            self.name,
            self.id()
        )
    }
    /// SHA-256 over the rule parameters, one per line.
    fn rules_digest(&self) -> [u8; 32] {
        let json = |v: &dyn erased::Serialize| v.to_json();
        let mut h = Sha256::new();
        for line in [
            format!("profile {}", self.profile),
            format!("family {}", self.family),
            format!("network {}", json(&self.network)),
            format!("carrier {}", json(&self.carrier)),
            format!("transfer_k {}", self.transfer_k),
            format!("transfer_vk {}", hex::encode(self.transfer_vk_id)),
            format!("window_w {}", self.window_w),
            format!("k_min {}", self.k_min),
            format!("boundary {}", json(&self.boundary)),
        ] {
            h.update(line.as_bytes());
            h.update(b"\n");
        }
        h.finalize().into()
    }

    /// `const_salt = SHA-256("sb-a/v1/const_salt/" ‖ name)` (PROFILE-A.md §9).
    pub fn derive_const_salt(name: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"sb-a/v1/const_salt/");
        h.update(name.as_bytes());
        h.finalize().into()
    }

    /// The `Fp` embedding used in leaves and as a public input.
    pub fn const_salt_fp(&self) -> Fp {
        bytes_to_fp_254(&self.const_salt)
    }

    pub fn from_json(json: &str) -> Result<Self, DeploymentError> {
        let d: Deployment = serde_json::from_str(json)?;
        // The salt is the circuit's only notion of which deployment this is
        // (leaves, `h_body`, a public input): a file may not carry another
        // deployment's salt under its own name.
        let expected = Self::derive_const_salt(&d.name);
        if d.const_salt != expected {
            return Err(DeploymentError::SaltMismatch {
                name: d.name,
                found: hex::encode(d.const_salt),
                expected: hex::encode(expected),
            });
        }
        if d.family != sba_core::FAMILY {
            return Err(DeploymentError::FamilyMismatch {
                found: d.family,
                expected: sba_core::FAMILY.to_string(),
            });
        }
        if d.profile != sba_core::PROFILE_VERSION {
            return Err(DeploymentError::ProfileMismatch {
                found: d.profile,
                expected: sba_core::PROFILE_VERSION.to_string(),
            });
        }
        if let Some(pin) = &d.replay_pin
            && (pin.len() != 64
                || !pin
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            return Err(DeploymentError::Invalid(
                "replay_pin must be 64 lowercase hex digits".into(),
            ));
        }
        if d.transfer_k != K {
            return Err(DeploymentError::KMismatch {
                found: d.transfer_k,
                expected: K,
            });
        }
        if let Some(b) = &d.boundary {
            let script = hex::decode(&b.vault_script_hex)
                .map_err(|e| DeploymentError::Invalid(format!("vault_script_hex: {e}")))?;
            if script.is_empty() || script.len() > 10_000 {
                return Err(DeploymentError::Invalid(
                    "vault_script_hex: not a script".into(),
                ));
            }
        }
        Ok(d)
    }

    pub fn load(path: &Path) -> Result<Self, DeploymentError> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("serializable")
    }

    /// Derive the proving parameters (wallets) and check the pinned identifier.
    pub fn params(&self) -> Result<TransferParams, DeploymentError> {
        let params = TransferParams::build()?;
        self.check_vk(&params.vk_id())?;
        Ok(params)
    }

    /// Derive the verifier (indexers) and check the pinned identifier.
    pub fn verifier(&self) -> Result<TransferVerifier, DeploymentError> {
        let v = TransferVerifier::build()?;
        self.check_vk(&v.vk_id())?;
        Ok(v)
    }

    fn check_vk(&self, got: &[u8; 32]) -> Result<(), DeploymentError> {
        if *got != self.transfer_vk_id {
            return Err(DeploymentError::VkMismatch {
                expected: hex::encode(self.transfer_vk_id),
                got: hex::encode(got),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_id_binds_the_rules() {
        let d = Deployment {
            profile: sba_core::PROFILE_VERSION.into(),
            family: sba_core::FAMILY.into(),
            name: "regtest-a".into(),
            network: Network::Regtest,
            activation_height: 100,
            const_salt: Deployment::derive_const_salt("regtest-a"),
            transfer_k: K,
            transfer_vk_id: [0u8; 32],
            window_w: 100,
            k_min: 1,
            anchor_depth: 3,
            boundary: None,
            carrier: default_carrier(),
            replay_pin: None,
        };
        let id = d.state_id();
        assert!(id.starts_with("regtest-a@100/") && id.contains('#'));
        // a field the reader does not know is an error, not a field ignored
        let extra = d.to_json().replacen('{', "{\n  \"boundry\": null,", 1);
        assert!(Deployment::from_json(&extra).is_err());
        // nor does a misspelt field with a default load as the default
        let typo = d
            .to_json()
            .replacen("\"anchor_depth\"", "\"anchor_dept\"", 1);
        assert_ne!(typo, d.to_json());
        assert!(Deployment::from_json(&typo).is_err());
        // the file's identifier covers what the state id leaves out
        let file = d.id();
        assert!(d.expect_id(&file).is_ok());
        assert!(matches!(
            d.expect_id(&"0".repeat(64)),
            Err(DeploymentError::IdMismatch { .. })
        ));
        let mut pinned = d.clone();
        pinned.replay_pin = Some("ab".repeat(32));
        assert_eq!(
            pinned.state_id(),
            id,
            "the pin is a client's check, not a rule"
        );
        assert_ne!(pinned.id(), file);
        assert!(pinned.describe().contains("replay keys pinned") && d.describe().contains(&file));
        let mut depth = d.clone();
        depth.anchor_depth += 1;
        assert_eq!(depth.state_id(), id);
        assert_ne!(depth.id(), file);
        assert_eq!(
            Deployment::from_json(&serde_json::to_string(&d).unwrap()).unwrap(),
            d
        );
        let mut stolen = d.clone();
        stolen.const_salt = Deployment::derive_const_salt("signet-a-3");
        assert!(matches!(
            Deployment::from_json(&serde_json::to_string(&stolen).unwrap()),
            Err(DeploymentError::SaltMismatch { .. })
        ));
        let mut renamed = d.clone();
        renamed.name = "regtest-a-2".into();
        assert!(matches!(
            Deployment::from_json(&serde_json::to_string(&renamed).unwrap()),
            Err(DeploymentError::SaltMismatch { .. })
        ));
        let mut c = d.clone();
        c.carrier = sb_common::carrier::CarrierMode::OpReturn;
        assert_ne!(c.state_id(), id, "the carrier is a rule");
        let mut k = d.clone();
        k.transfer_vk_id[0] ^= 1;
        assert_ne!(k.state_id(), id, "the verifying key is a rule");
        let mut w = d.clone();
        w.window_w += 1;
        assert_ne!(w.state_id(), id);
        let mut m = d.clone();
        m.k_min += 1;
        assert_ne!(m.state_id(), id);
        let mut b = d.clone();
        b.boundary = Some(DevBoundary {
            vault_script_hex: "00".into(),
            operator_address: None,
        });
        assert_ne!(b.state_id(), id, "the boundary is a rule");
        let mut a = d.clone();
        a.anchor_depth += 1;
        assert_eq!(a.state_id(), id, "a wallet policy is not");
    }

    #[test]
    fn json_round_trip_and_refusals() {
        let d = Deployment {
            profile: sba_core::PROFILE_VERSION.into(),
            family: sba_core::FAMILY.into(),
            name: "regtest-a".into(),
            network: Network::Regtest,
            activation_height: 100,
            const_salt: Deployment::derive_const_salt("regtest-a"),
            transfer_k: K,
            transfer_vk_id: [0u8; 32],
            window_w: 100,
            k_min: 1,
            anchor_depth: 3,
            boundary: None,
            carrier: Default::default(),
            replay_pin: None,
        };
        let json = d.to_json();
        assert!(json.contains("\"family\": \"a-halo2\""));
        assert_eq!(Deployment::from_json(&json).unwrap(), d);
        let other = json.replace("\"family\": \"a-halo2\"", "\"family\": \"b-stark\"");
        assert!(matches!(
            Deployment::from_json(&other),
            Err(DeploymentError::FamilyMismatch { .. })
        ));
        let mut bad = d.clone();
        bad.boundary = Some(DevBoundary {
            vault_script_hex: "zz".into(),
            operator_address: None,
        });
        assert!(matches!(
            Deployment::from_json(&bad.to_json()),
            Err(DeploymentError::Invalid(_))
        ));
        let other = json.replace(
            &format!("\"profile\": \"{}\"", sba_core::PROFILE_VERSION),
            "\"profile\": \"a-9.9\"",
        );
        assert!(matches!(
            Deployment::from_json(&other),
            Err(DeploymentError::ProfileMismatch { .. })
        ));
        let other = json.replace("\"transfer_k\": 14", "\"transfer_k\": 13");
        assert!(matches!(
            Deployment::from_json(&other),
            Err(DeploymentError::KMismatch { .. })
        ));
        // a paper-profile deployment has no family field: refused by serde
        assert!(Deployment::from_json(r#"{"profile":"0.2","name":"x"}"#).is_err());
    }
}
