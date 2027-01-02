//! Deployment profile (profile §9): everything replay needs to agree on.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sb_circuit::{
    BatchParams, BatchVerifier, SwapParams, SwapVerifier, TransferParams, TransferVerifier,
    vk_sha256,
};
use sb_core::address::Network;
use sb_core::envelope::bytes_to_fr_253;
use sb_primitives::Fr;

use crate::hexbytes;

/// Where the Groth16 keys come from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Setup {
    /// Deterministic **insecure** setup from a public seed (dev/test only).
    InsecureSeed {
        #[serde(with = "hexbytes")]
        seed: [u8; 32],
    },
    /// Keys produced by a ceremony; `vk_path` is relative to the profile.
    Ceremony {
        vk_path: String,
        pk_path: Option<String>,
    },
}

/// Custodial development boundary (docs/BOUNDARY.md). Absent → mints rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevBoundary {
    /// Hex `scriptPubKey` of the vault that mints must pay.
    pub vault_script_hex: String,
    /// The operator's shielded address; withdrawals are transfers to it.
    #[serde(default)]
    pub operator_address: Option<String>,
    /// How the vault's scripts are keyed: absent, a P2WPKH address of the
    /// operator wallet's fee wallet (today's rules); `"shrincs"`, the
    /// single-leaf P2MR outputs of the wallet's SHRINCS keys under the
    /// drafted rules (`docs/BOUNDARY.md` "Supply", `docs/POST-QUANTUM.md`
    /// §5.1k), which only a node of those rules accepts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_scheme: Option<String>,
}

impl DevBoundary {
    /// The name of the vault's scheme under the drafted rules.
    pub const SCHEME_SHRINCS: &'static str = "shrincs";

    /// Is the vault keyed by SHRINCS keys?
    pub fn vault_is_shrincs(&self) -> bool {
        self.vault_scheme.as_deref() == Some(Self::SCHEME_SHRINCS)
    }
}

/// The swap extension of a deployment (`docs/SWAP.md` §12): its own
/// verifying-key hash and setup. Absent → kind `0x03` envelopes are rejected.
/// The batch circuit of `docs/REPLAY-PROOF.md` §4.2 for this deployment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchDeployment {
    /// Slots per batch (`n`): the circuit's shape.
    pub n: usize,
    #[serde(with = "hexbytes")]
    pub vk_sha256: [u8; 32],
    pub setup: Setup,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapDeployment {
    #[serde(with = "hexbytes")]
    pub vk_sha256: [u8; 32],
    pub setup: Setup,
    /// The Bitcoin HTLC's signature scheme: absent, today's P2WSH with
    /// secp256k1 keys; `"shrincs"`, two leaves of a P2MR output keyed by
    /// SHRINCS keys under the drafted rules (`docs/SWAP.md` §9). Both
    /// parties read it from the same deployment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htlc_scheme: Option<String>,
}

impl SwapDeployment {
    pub const HTLC_SCHEME_SHRINCS: &'static str = "shrincs";

    pub fn htlc_is_shrincs(&self) -> bool {
        self.htlc_scheme.as_deref() == Some(Self::HTLC_SCHEME_SHRINCS)
    }
}

fn default_anchor_depth() -> u32 {
    DEFAULT_ANCHOR_DEPTH
}

/// The anchor depth wallets used before the field existed.
pub const DEFAULT_ANCHOR_DEPTH: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    /// `docs/PROFILE.md` version this deployment follows (must equal
    /// `sb_core::PROFILE_VERSION`).
    pub profile: String,
    pub name: String,
    pub network: Network,
    /// First block height replay looks at.
    pub activation_height: u32,
    #[serde(with = "hexbytes")]
    pub const_salt: [u8; 32],
    #[serde(with = "hexbytes")]
    pub transfer_vk_sha256: [u8; 32],
    pub setup: Setup,
    /// `W` (profile §A.6).
    pub window_w: u32,
    /// `K_min` (profile §A.6).
    pub k_min: u32,
    /// How many blocks before the next block every wallet of this
    /// deployment anchors its transfers (`tip + 1 − anchor_depth`,
    /// `docs/PUBLICATION.md` §3.3): shared, so that the anchor age does not
    /// fingerprint a wallet.
    #[serde(default = "default_anchor_depth")]
    pub anchor_depth: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<DevBoundary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap: Option<SwapDeployment>,
    /// Replay proofs (`docs/REPLAY-PROOF.md`): the batch circuit's size and
    /// setup, when the deployment's indexers prove their batches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<BatchDeployment>,
    /// Where envelopes are published: the base profile's OP_RETURN output
    /// (default), the witness carrier of `docs/WITNESS-CARRIER.md`, or that
    /// carrier under drafted post-quantum rules, the Hashcover branch's
    /// (`witness-shrincs`, its §9) or the Waystone drafts'
    /// (`witness-wayscript`, its §10). A different carrier is a different,
    /// non-interoperable deployment.
    #[serde(default)]
    pub carrier: crate::carrier::CarrierMode,
}

#[derive(Debug, thiserror::Error)]
pub enum DeploymentError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("proof system: {0}")]
    Proof(#[from] sb_circuit::ProofError),
    #[error("verifying key hash mismatch: profile pins {expected}, keys give {got}")]
    VkMismatch { expected: String, got: String },
    #[error("deployment follows profile {found} but this build implements {expected}")]
    ProfileMismatch { found: String, expected: String },
    #[error("key path {0:?} must be a relative path inside the profile's directory")]
    KeyPath(String),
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
    /// on — the profile, the network, the carrier, the verifying keys of
    /// the transfer, swap and batch circuits, `W`, `K_min` and the
    /// boundary — so a state built under one set of rules is not resumed
    /// under another ([`crate::Indexer::bind_state`]). The anchor depth
    /// is a wallet policy, not a rule, and is not part of it.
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
        h.update(b"sb/v1/deployment/");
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

    /// One line for a person: which file a command follows, who can prove
    /// under it, and where a mint's bitcoin goes.
    pub fn describe(&self) -> String {
        let setup = match &self.setup {
            Setup::InsecureSeed { .. } => {
                "INSECURE setup from a public seed (anyone can forge a proof)"
            }
            Setup::Ceremony { .. } => "ceremony keys",
        };
        let vault = match &self.boundary {
            Some(b) => format!("vault script {}", b.vault_script_hex),
            None => "no boundary (mints refused)".into(),
        };
        format!(
            "deployment {}, id {}: {setup}; {vault}",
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
            format!("network {}", json(&self.network)),
            format!("carrier {}", json(&self.carrier)),
            format!("transfer_vk {}", hex::encode(self.transfer_vk_sha256)),
            format!("window_w {}", self.window_w),
            format!("k_min {}", self.k_min),
            format!("boundary {}", json(&self.boundary)),
            format!("swap {}", json(&self.swap)),
            format!("batch {}", json(&self.batch)),
        ] {
            h.update(line.as_bytes());
            h.update(b"\n");
        }
        h.finalize().into()
    }

    /// `const_salt = SHA-256("sb/v1/const_salt/" ‖ name)` (profile §9).
    pub fn derive_const_salt(name: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"sb/v1/const_salt/");
        h.update(name.as_bytes());
        h.finalize().into()
    }

    /// The `Fr` embedding used in leaves and as a public input.
    pub fn const_salt_fr(&self) -> Fr {
        bytes_to_fr_253(&self.const_salt)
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
        if d.profile != sb_core::PROFILE_VERSION {
            return Err(DeploymentError::ProfileMismatch {
                found: d.profile,
                expected: sb_core::PROFILE_VERSION.to_string(),
            });
        }
        if let Some(b) = &d.boundary {
            check_vault_script(&b.vault_script_hex)?;
            // the scheme names how the vault's scripts are keyed, and the
            // script shows it: the two must agree, and an unknown scheme
            // is an error, not today's rules
            match b.vault_scheme.as_deref() {
                None | Some(DevBoundary::SCHEME_SHRINCS) => {}
                Some(other) => {
                    return Err(DeploymentError::Invalid(format!(
                        "vault_scheme {other:?} is not known (absent or \"shrincs\")"
                    )));
                }
            }
            if b.vault_is_shrincs() != is_p2mr_hex(&b.vault_script_hex) {
                return Err(DeploymentError::Invalid(if b.vault_is_shrincs() {
                    "vault_scheme shrincs needs a P2MR vault script (OP_2 <32 bytes>)".into()
                } else {
                    "a P2MR vault script needs vault_scheme shrincs".into()
                }));
            }
        }
        if let Some(sw) = &d.swap {
            match sw.htlc_scheme.as_deref() {
                None | Some(SwapDeployment::HTLC_SCHEME_SHRINCS) => {}
                Some(other) => {
                    return Err(DeploymentError::Invalid(format!(
                        "htlc_scheme {other:?} is not known (absent or \"shrincs\")"
                    )));
                }
            }
        }
        if d.batch.as_ref().is_some_and(|b| b.n == 0) {
            return Err(DeploymentError::Invalid(
                "batch n must be at least 1".into(),
            ));
        }
        Ok(d)
    }

    pub fn load(path: &Path) -> Result<Self, DeploymentError> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("serializable")
    }

    /// Build the full proving parameters (wallets and dev indexers) and
    /// check the pinned verifying-key hash.
    pub fn params(&self, base_dir: &Path) -> Result<TransferParams, DeploymentError> {
        let params = match &self.setup {
            Setup::InsecureSeed { seed } => TransferParams::insecure_setup(seed)?,
            Setup::Ceremony { pk_path, .. } => {
                let pk_path = pk_path.as_ref().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "profile has no proving key path",
                    )
                })?;
                TransferParams::from_pk_bytes(&std::fs::read(key_file(base_dir, pk_path)?)?)?
            }
        };
        self.check_vk(&vk_sha256(params.vk()))?;
        Ok(params)
    }

    /// Build only the verifier (indexers), checking the pinned hash.
    pub fn verifier(&self, base_dir: &Path) -> Result<TransferVerifier, DeploymentError> {
        let verifier = match &self.setup {
            Setup::InsecureSeed { seed } => {
                let params = TransferParams::insecure_setup(seed)?;
                TransferVerifier::new(params.vk().clone())
            }
            Setup::Ceremony { vk_path, .. } => {
                TransferVerifier::from_vk_bytes(&std::fs::read(key_file(base_dir, vk_path)?)?)?
            }
        };
        self.check_vk(&vk_sha256(&verifier.vk))?;
        Ok(verifier)
    }

    fn check_vk(&self, got: &[u8; 32]) -> Result<(), DeploymentError> {
        Self::check_pin(&self.transfer_vk_sha256, got)
    }

    fn check_pin(expected: &[u8; 32], got: &[u8; 32]) -> Result<(), DeploymentError> {
        if got != expected {
            return Err(DeploymentError::VkMismatch {
                expected: hex::encode(expected),
                got: hex::encode(got),
            });
        }
        Ok(())
    }

    /// The swap extension's proving parameters, if the deployment has it.
    pub fn swap_params(&self, base_dir: &Path) -> Result<Option<SwapParams>, DeploymentError> {
        let Some(sw) = &self.swap else {
            return Ok(None);
        };
        let params = match &sw.setup {
            Setup::InsecureSeed { seed } => SwapParams::insecure_setup(seed)?,
            Setup::Ceremony { pk_path, .. } => {
                let pk_path = pk_path.as_ref().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "swap section has no proving key path",
                    )
                })?;
                SwapParams::from_pk_bytes(&std::fs::read(key_file(base_dir, pk_path)?)?)?
            }
        };
        Self::check_pin(&sw.vk_sha256, &vk_sha256(params.vk()))?;
        Ok(Some(params))
    }

    /// The swap extension's verifier, if the deployment has it.
    /// The batch circuit's shape for this deployment.
    pub fn batch_shape(&self) -> Option<sb_circuit::groth16::BatchShape> {
        self.batch
            .as_ref()
            .map(|b| sb_circuit::groth16::BatchShape {
                n: b.n,
                activation: self.activation_height,
                window_w: self.window_w,
                k_min: self.k_min,
                const_salt: self.const_salt_fr(),
            })
    }

    /// Proving parameters of the batch circuit (indexers that prove).
    pub fn batch_params(&self, base_dir: &Path) -> Result<Option<BatchParams>, DeploymentError> {
        let (Some(b), Some(shape)) = (&self.batch, self.batch_shape()) else {
            return Ok(None);
        };
        let params = match &b.setup {
            Setup::InsecureSeed { seed } => BatchParams::insecure_setup(shape, seed)?,
            Setup::Ceremony { pk_path, .. } => {
                let pk_path = pk_path
                    .as_ref()
                    .ok_or_else(|| std::io::Error::other("no batch proving key in the profile"))?;
                BatchParams::from_pk_bytes(shape, &std::fs::read(key_file(base_dir, pk_path)?)?)?
            }
        };
        if vk_sha256(params.vk()) != b.vk_sha256 {
            return Err(DeploymentError::VkMismatch {
                expected: hex::encode(b.vk_sha256),
                got: hex::encode(vk_sha256(params.vk())),
            });
        }
        Ok(Some(params))
    }

    /// The batch circuit's verifier (clients).
    pub fn batch_verifier(
        &self,
        base_dir: &Path,
    ) -> Result<Option<BatchVerifier>, DeploymentError> {
        let (Some(b), Some(shape)) = (&self.batch, self.batch_shape()) else {
            return Ok(None);
        };
        let v = match &b.setup {
            Setup::InsecureSeed { seed } => {
                BatchVerifier::new(BatchParams::insecure_setup(shape, seed)?.vk().clone())
            }
            Setup::Ceremony { vk_path, .. } => {
                BatchVerifier::from_vk_bytes(&std::fs::read(key_file(base_dir, vk_path)?)?)?
            }
        };
        if vk_sha256(&v.vk) != b.vk_sha256 {
            return Err(DeploymentError::VkMismatch {
                expected: hex::encode(b.vk_sha256),
                got: hex::encode(vk_sha256(&v.vk)),
            });
        }
        Ok(Some(v))
    }

    pub fn swap_verifier(&self, base_dir: &Path) -> Result<Option<SwapVerifier>, DeploymentError> {
        let Some(sw) = &self.swap else {
            return Ok(None);
        };
        let verifier = match &sw.setup {
            Setup::InsecureSeed { seed } => {
                let params = SwapParams::insecure_setup(seed)?;
                SwapVerifier::new(params.vk().clone())
            }
            Setup::Ceremony { vk_path, .. } => {
                SwapVerifier::from_vk_bytes(&std::fs::read(key_file(base_dir, vk_path)?)?)?
            }
        };
        Self::check_pin(&sw.vk_sha256, &vk_sha256(&verifier.vk))?;
        Ok(Some(verifier))
    }
}

/// A key file named by a profile: a relative path inside the profile's
/// directory (a profile is data; it must not name files elsewhere).
fn key_file(base_dir: &Path, rel: &str) -> Result<PathBuf, DeploymentError> {
    let p = Path::new(rel);
    if rel.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(DeploymentError::KeyPath(rel.to_string()));
    }
    Ok(base_dir.join(p))
}

/// The vault `scriptPubKey` of a dev boundary: hex of a non-empty script
/// no longer than consensus allows.
fn check_vault_script(hex_script: &str) -> Result<(), DeploymentError> {
    let script = hex::decode(hex_script)
        .map_err(|e| DeploymentError::Invalid(format!("vault_script_hex: {e}")))?;
    if script.is_empty() || script.len() > 10_000 {
        return Err(DeploymentError::Invalid(
            "vault_script_hex: not a script".into(),
        ));
    }
    Ok(())
}

/// Is the hex script a P2MR output (`OP_2 <32 bytes>`, the drafted rules)?
fn is_p2mr_hex(hex_script: &str) -> bool {
    hex::decode(hex_script).is_ok_and(|s| s.len() == 34 && s[0] == 0x52 && s[1] == 0x20)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_round_trip() {
        let d = Deployment {
            profile: sb_core::PROFILE_VERSION.into(),
            name: "regtest-dev".into(),
            network: Network::Regtest,
            activation_height: 100,
            const_salt: Deployment::derive_const_salt("regtest-dev"),
            transfer_vk_sha256: [0u8; 32],
            setup: Setup::InsecureSeed { seed: [1u8; 32] },
            window_w: 100,
            anchor_depth: 3,
            batch: None,
            k_min: 1,
            boundary: None,
            swap: None,
            carrier: Default::default(),
        };
        let json = d.to_json();
        assert!(json.contains("\"insecure-seed\""));
        assert_eq!(Deployment::from_json(&json).unwrap(), d);
        // the file's identifier: the same after a round trip, another when
        // anything in the file changes — also what the state id leaves out
        let id = d.id();
        assert_eq!(Deployment::from_json(&json).unwrap().id(), id);
        assert!(d.expect_id(&id).is_ok() && d.expect_id(&id.to_uppercase()).is_ok());
        assert!(matches!(
            d.expect_id(&"0".repeat(64)),
            Err(DeploymentError::IdMismatch { .. })
        ));
        let mut ceremony = d.clone();
        ceremony.setup = Setup::Ceremony {
            vk_path: "transfer.vk".into(),
            pk_path: None,
        };
        assert_eq!(
            ceremony.state_id(),
            d.state_id(),
            "one key, one rule of replay"
        );
        assert_ne!(ceremony.id(), id, "but another file: who can prove differs");
        assert!(d.describe().contains("INSECURE") && !ceremony.describe().contains("INSECURE"));
        let mut depth = d.clone();
        depth.anchor_depth += 1;
        assert_eq!(depth.state_id(), d.state_id());
        assert_ne!(depth.id(), id);
        let mut vault = d.clone();
        vault.boundary = Some(DevBoundary {
            vault_script_hex: "51".into(),
            operator_address: None,
            vault_scheme: None,
        });
        assert_ne!(vault.id(), id);
        assert!(vault.describe().contains("vault script 51") && d.describe().contains(&id));
        // a field the file's reader does not know is an error, not a field
        // ignored: a misspelt `boundary` must not load as "no boundary"
        let typo = json.replacen("\"anchor_depth\"", "\"anchor_dept\"", 1);
        assert_ne!(typo, json);
        assert!(Deployment::from_json(&typo).is_err());
        let extra = json.replacen('{', "{\n  \"boundry\": null,", 1);
        assert!(Deployment::from_json(&extra).is_err());
        // another deployment's salt under this name, and this salt under another name
        let mut stolen = d.clone();
        stolen.const_salt = Deployment::derive_const_salt("signet-dev-3");
        assert!(matches!(
            Deployment::from_json(&stolen.to_json()),
            Err(DeploymentError::SaltMismatch { .. })
        ));
        let mut renamed = d.clone();
        renamed.name = "regtest-dev-2".into();
        assert!(matches!(
            Deployment::from_json(&renamed.to_json()),
            Err(DeploymentError::SaltMismatch { .. })
        ));
        let other = json.replace(
            &format!("\"profile\": \"{}\"", sb_core::PROFILE_VERSION),
            "\"profile\": \"0.0\"",
        );
        assert!(matches!(
            Deployment::from_json(&other),
            Err(DeploymentError::ProfileMismatch { .. })
        ));
    }

    /// A profile is data: its key paths stay inside its directory, its
    /// vault script is a script and its batch has at least one slot.
    #[test]
    fn a_profile_is_checked_beyond_its_shape() {
        assert_eq!(
            key_file(Path::new("/p"), "keys/x.vk").unwrap(),
            PathBuf::from("/p/keys/x.vk")
        );
        for bad in ["", "/etc/passwd", "../x.vk", "keys/../../x.vk"] {
            assert!(matches!(
                key_file(Path::new("/p"), bad),
                Err(DeploymentError::KeyPath(_))
            ));
        }
        let mut d = Deployment {
            profile: sb_core::PROFILE_VERSION.into(),
            name: "regtest-dev".into(),
            network: Network::Regtest,
            activation_height: 100,
            const_salt: Deployment::derive_const_salt("regtest-dev"),
            transfer_vk_sha256: [0u8; 32],
            setup: Setup::InsecureSeed { seed: [1u8; 32] },
            window_w: 100,
            anchor_depth: 3,
            batch: Some(BatchDeployment {
                n: 0,
                vk_sha256: [0u8; 32],
                setup: Setup::InsecureSeed { seed: [1u8; 32] },
            }),
            k_min: 1,
            boundary: None,
            swap: None,
            carrier: Default::default(),
        };
        assert!(matches!(
            Deployment::from_json(&d.to_json()),
            Err(DeploymentError::Invalid(_))
        ));
        d.batch = None;
        for bad in ["", "zz", "0014"] {
            d.boundary = Some(DevBoundary {
                vault_script_hex: bad.into(),
                operator_address: None,
                vault_scheme: None,
            });
            let r = Deployment::from_json(&d.to_json());
            assert!(
                matches!(r, Err(DeploymentError::Invalid(_))) == (bad.len() != 4),
                "{bad:?}: {r:?}"
            );
        }
    }

    #[test]
    fn a_scheme_is_known_and_agrees_with_its_script() {
        let mut d = Deployment {
            profile: sb_core::PROFILE_VERSION.into(),
            name: "regtest-dev".into(),
            network: Network::Regtest,
            activation_height: 100,
            const_salt: Deployment::derive_const_salt("regtest-dev"),
            transfer_vk_sha256: [0u8; 32],
            setup: Setup::InsecureSeed { seed: [1u8; 32] },
            window_w: 100,
            anchor_depth: 3,
            batch: None,
            k_min: 1,
            boundary: None,
            swap: None,
            carrier: Default::default(),
        };
        let p2wpkh = "0014".to_string() + &"11".repeat(20);
        let p2mr = "5220".to_string() + &"22".repeat(32);
        let loads = |d: &Deployment| Deployment::from_json(&d.to_json()).is_ok();
        for (script, scheme, ok) in [
            (&p2wpkh, None, true),
            (&p2mr, Some("shrincs"), true),
            // a P2MR script under today's rules, and the scheme over a
            // P2WPKH script: the file says two things
            (&p2mr, None, false),
            (&p2wpkh, Some("shrincs"), false),
            // a scheme the reader does not know is not today's rules
            (&p2wpkh, Some("shrinks"), false),
            (&p2mr, Some("sphincs"), false),
        ] {
            d.boundary = Some(DevBoundary {
                vault_script_hex: script.clone(),
                operator_address: None,
                vault_scheme: scheme.map(str::to_owned),
            });
            assert_eq!(loads(&d), ok, "{script} {scheme:?}");
        }
        d.boundary = None;
        for (scheme, ok) in [
            (None, true),
            (Some("shrincs"), true),
            (Some("p2wsh"), false),
        ] {
            d.swap = Some(SwapDeployment {
                vk_sha256: [0u8; 32],
                setup: Setup::InsecureSeed { seed: [1u8; 32] },
                htlc_scheme: scheme.map(str::to_owned),
            });
            assert_eq!(loads(&d), ok, "{scheme:?}");
        }
    }
}
