//! Indexer branches the main scenarios do not reach: rejection classes,
//! chain-source tampering, full-reset reorganisation, the JSON store,
//! deployment key sources and state-file errors.

use bitcoin::{Block, BlockHash};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use sb_circuit::{TransferParams, TransferVerifier, vk_sha256, vk_to_bytes};
use sb_core::address::Network;
use sb_core::envelope::TransferEnvelope;
use sb_core::keys::{Seed, WalletKeys};
use sb_indexer::chain::mock::{MockChain, carrier_tx};
use sb_indexer::{
    BlockId, ChainError, ChainSource, Deployment, DeploymentError, Indexer, JsonStore, ReplayState,
    Setup, StateError, StateStore, SyncError,
};
use sb_wallet::{Recipient, build_transfer};

const ACT: u32 = 50;

fn deployment(params: &TransferParams, name: &str) -> Deployment {
    Deployment {
        profile: sb_core::PROFILE_VERSION.into(),
        name: name.into(),
        network: Network::Regtest,
        activation_height: ACT,
        const_salt: Deployment::derive_const_salt(name),
        transfer_vk_sha256: vk_sha256(params.vk()),
        setup: Setup::InsecureSeed { seed: [0u8; 32] },
        window_w: 10,
        anchor_depth: 3,
        batch: None,
        k_min: 1,
        boundary: None,
        swap: None,
        carrier: Default::default(),
    }
}

fn indexer(params: &TransferParams, d: &Deployment) -> Indexer {
    Indexer::new(
        d.clone(),
        TransferVerifier::new(params.vk().clone()),
        ReplayState::new(),
    )
}

/// A state is bound to the deployment it was built under: resumed under
/// the same one, refused under another (another name, or another
/// activation of the same name); a state from before the binding takes it.
#[test]
fn a_state_is_bound_to_its_deployment() {
    let params = TransferParams::insecure_setup(&[0u8; 32]).unwrap();
    let d = deployment(&params, "bound");
    let mut idx = indexer(&params, &d);
    assert_eq!(idx.state.deployment, None);
    idx.bind_state(false).unwrap();
    assert_eq!(idx.state.deployment.as_deref(), Some(d.state_id().as_str()));
    let json = idx.state.to_json();
    let back = ReplayState::from_json(&json).unwrap();
    assert_eq!(back.deployment, idx.state.deployment);
    // the same deployment resumes
    let mut same = Indexer::new(
        d.clone(),
        TransferVerifier::new(params.vk().clone()),
        back.clone(),
    );
    same.bind_state(false).unwrap();
    // another name, or another activation of the same name, does not
    let other = deployment(&params, "other");
    let mut idx2 = Indexer::new(
        other,
        TransferVerifier::new(params.vk().clone()),
        back.clone(),
    );
    let e = idx2.bind_state(false).unwrap_err().to_string();
    assert!(e.contains("built under deployment"), "{e}");
    // another rule — here the carrier — is another deployment too
    let mut other_carrier = d.clone();
    other_carrier.carrier = sb_indexer::carrier::CarrierMode::Witness;
    let mut idx_c = Indexer::new(
        other_carrier,
        TransferVerifier::new(params.vk().clone()),
        back.clone(),
    );
    let e = idx_c.bind_state(false).unwrap_err().to_string();
    assert!(e.contains("built under deployment"), "{e}");
    let mut moved = d.clone();
    moved.activation_height += 1;
    let mut idx3 = Indexer::new(moved, TransferVerifier::new(params.vk().clone()), back);
    assert!(idx3.bind_state(false).is_err());
    // a file from before the field is unbound and takes the deployment
    let mut unbound: serde_json::Value = serde_json::from_str(&json).unwrap();
    unbound.as_object_mut().unwrap().remove("deployment");
    let old = ReplayState::from_json(&unbound.to_string()).unwrap();
    assert_eq!(old.deployment, None);
    let mut idx4 = Indexer::new(d.clone(), TransferVerifier::new(params.vk().clone()), old);
    idx4.bind_state(false).unwrap();
    assert_eq!(
        idx4.state.deployment.as_deref(),
        Some(d.state_id().as_str())
    );
    // the id's old form named the deployment but bound none of its rules:
    // a state that replayed anything under it is not resumed, an empty one
    // takes the new id
    let legacy = format!(
        "{}@{}/{}",
        d.name,
        d.activation_height,
        hex::encode(d.const_salt)
    );
    let mut empty = ReplayState::new();
    empty.deployment = Some(legacy.clone());
    let mut idx5 = Indexer::new(
        d.clone(),
        TransferVerifier::new(params.vk().clone()),
        empty.clone(),
    );
    idx5.bind_state(false).unwrap();
    assert_eq!(
        idx5.state.deployment.as_deref(),
        Some(d.state_id().as_str())
    );
    let mut replayed = empty;
    replayed.blocks.push(sb_indexer::BlockCheckpoint {
        height: ACT,
        hash: <BlockHash as bitcoin::hashes::Hash>::all_zeros(),
        leaf_count_before: 0,
        events_before: 0,
        rejections_before: 0,
        nullifiers_added: Vec::new(),
    });
    let mut idx6 = Indexer::new(
        d.clone(),
        TransferVerifier::new(params.vk().clone()),
        replayed,
    );
    let e = idx6.bind_state(false).unwrap_err().to_string();
    assert!(e.contains("before the id bound the replay's rules"), "{e}");
    assert!(e.contains(&legacy), "{e}");
}

fn zero_transfer(
    params: &TransferParams,
    d: &Deployment,
    idx: &Indexer,
    h_anchor: u32,
    rng: &mut ChaCha20Rng,
) -> TransferEnvelope {
    let alice = WalletKeys::from_seed(&Seed([1u8; 32]));
    let (_, a) = alice.ivk.find_address(0);
    let size = idx.state.size_at(h_anchor).unwrap();
    let outs = [
        Recipient {
            address: a,
            value: 0,
        },
        Recipient {
            address: a,
            value: 0,
        },
    ];
    build_transfer(
        params,
        &alice,
        &d.const_salt,
        &idx.state.tree,
        h_anchor,
        size,
        &[],
        &outs,
        rng,
    )
    .unwrap()
    .envelope
}

#[test]
fn rejection_classes_and_json_store() {
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let params = TransferParams::insecure_setup(&[0u8; 32]).unwrap();
    let d = deployment(&params, "cov-reject");
    let dir = std::env::temp_dir().join(format!("sb-indexer-cov-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = JsonStore::new(dir.join("state.json"));
    let mut idx = Indexer::new(
        d.clone(),
        TransferVerifier::new(params.vk().clone()),
        store.load().unwrap(),
    );
    let mut chain = MockChain::new(ACT);
    chain.push_block(vec![]);
    idx.sync_with(&chain, Some(&mut store)).unwrap();

    let t = zero_transfer(&params, &d, &idx, ACT, &mut rng);
    // an anchor above the chain has no root: what a relayer's check meets
    // when an envelope names a height replay has not reached
    let mut future = t.clone();
    future.body.h_anchor = ACT + 5000;
    assert!(matches!(
        idx.check_transfer(&future.to_bytes(), ACT + 5001),
        Err(sb_indexer::RejectReason::AnchorUnknown(_))
    ));
    // duplicate nullifier inside the envelope
    let mut dup = t.clone();
    dup.body.nullifiers[1] = dup.body.nullifiers[0];
    // invalid proof
    let mut bad = t.clone();
    bad.proof[5] ^= 1;
    chain.push_block(vec![
        carrier_tx(&dup.to_bytes(), 1),
        carrier_tx(&bad.to_bytes(), 2),
        carrier_tx(&t.to_bytes(), 3),
    ]);
    let r = idx.sync_with(&chain, Some(&mut store)).unwrap();
    assert_eq!((r.accepted, r.rejected), (1, 2));
    assert!(
        idx.state.rejections[0]
            .reason
            .contains("duplicate nullifier"),
        "{}",
        idx.state.rejections[0].reason
    );
    assert!(
        idx.state.rejections[1]
            .reason
            .contains("proof does not verify"),
        "{}",
        idx.state.rejections[1].reason
    );
    assert_eq!(idx.events_from(0).len(), 1);
    assert_eq!(idx.events_from(100).len(), 0);
    assert!(sb_indexer::carrier::CarrierMode::OpReturn.is_carrier(
        &carrier_tx(&t.to_bytes(), 9),
        &sb_core::envelope::CANDIDATE_PREFIX
    ));

    // JSON store persisted the state; a reorg goes through the store too
    let loaded = JsonStore::new(dir.join("state.json")).load().unwrap();
    assert_eq!(loaded, idx.state);
    chain.reorg_to(ACT);
    chain.push_block_salted(vec![], 3);
    let r = idx.sync_with(&chain, Some(&mut store)).unwrap();
    assert_eq!(r.rolled_back_to, Some(ACT));
    assert_eq!(
        JsonStore::new(dir.join("state.json")).load().unwrap(),
        idx.state
    );

    // a chain sharing no block with the replayed history resets everything
    let mut other = MockChain::new(ACT);
    other.push_block_salted(vec![], 77);
    other.push_block_salted(vec![], 78);
    let r = idx.sync_with(&other, Some(&mut store)).unwrap();
    assert_eq!(r.rolled_back_to, Some(ACT - 1));
    assert_eq!(idx.state.blocks.len(), 2);
    assert_eq!(idx.state.events.len(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Serves `a` up to `switch`, then `b` above it (hashes link within each
/// chain but not across), and optionally returns the wrong block for a hash.
struct Spliced {
    a: MockChain,
    b: MockChain,
    switch: u32,
    wrong_block: bool,
    lag_once: std::cell::Cell<bool>,
}

impl ChainSource for Spliced {
    fn tip(&self) -> Result<BlockId, ChainError> {
        self.b.tip()
    }
    fn block_hash(&self, height: u32) -> Result<Option<BlockHash>, ChainError> {
        if self.lag_once.replace(false) {
            return Ok(None);
        }
        if height <= self.switch {
            self.a.block_hash(height)
        } else {
            self.b.block_hash(height)
        }
    }
    fn block(&self, hash: &BlockHash) -> Result<Block, ChainError> {
        let block = self.a.block(hash).or_else(|_| self.b.block(hash))?;
        if self.wrong_block {
            // a different (valid) block than the one asked for
            let other = self.a.block_hash(ACT)?.unwrap();
            if other != *hash {
                return self.a.block(&other);
            }
        }
        Ok(block)
    }
}

#[test]
fn tampered_sources_are_refused() {
    let params = TransferParams::insecure_setup(&[0u8; 32]).unwrap();
    let d = deployment(&params, "cov-tamper");
    let mut a = MockChain::new(ACT);
    a.push_block(vec![]);
    a.push_block(vec![]);
    let mut b = MockChain::new(ACT);
    b.push_block_salted(vec![], 9);
    b.push_block_salted(vec![], 9);
    b.push_block_salted(vec![], 9);

    // block at switch+1 comes from b: it does not extend a's block at switch
    let mut idx = indexer(&params, &d);
    let spliced = Spliced {
        a: a.clone(),
        b: b.clone(),
        switch: ACT + 1,
        wrong_block: false,
        lag_once: false.into(),
    };
    match idx.sync(&spliced) {
        Err(SyncError::Chain(ChainError::Decode(msg))) => {
            assert!(msg.contains("does not extend"), "{msg}")
        }
        other => panic!("expected a linkage error, got {other:?}"),
    }
    assert_eq!(idx.state.last_height(), Some(ACT + 1));

    // a block that does not hash to the requested hash
    let mut idx = indexer(&params, &d);
    let spliced = Spliced {
        a: a.clone(),
        b: a.clone(),
        switch: ACT + 5,
        wrong_block: true,
        lag_once: false.into(),
    };
    match idx.sync(&spliced) {
        Err(SyncError::Chain(ChainError::Decode(msg))) => {
            assert!(msg.contains("does not hash"), "{msg}")
        }
        other => panic!("expected a hash error, got {other:?}"),
    }

    // a momentary None below the tip is retried
    let mut idx = indexer(&params, &d);
    let spliced = Spliced {
        a: a.clone(),
        b: a.clone(),
        switch: ACT + 5,
        wrong_block: false,
        lag_once: true.into(),
    };
    let r = idx.sync(&spliced).unwrap();
    assert_eq!(r.blocks, 2);
}

#[test]
fn deployment_key_sources_and_state_files() {
    let params = TransferParams::insecure_setup(&[0u8; 32]).unwrap();
    let dir = std::env::temp_dir().join(format!("sb-deploy-cov-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut d = deployment(&params, "cov-deploy");
    // file round trip
    std::fs::write(dir.join("d.json"), d.to_json()).unwrap();
    assert_eq!(Deployment::load(&dir.join("d.json")).unwrap(), d);
    assert!(matches!(
        Deployment::load(&dir.join("missing.json")),
        Err(DeploymentError::Io(_))
    ));
    // insecure seed params
    assert!(d.params(&dir).is_ok());
    // ceremony files
    std::fs::write(dir.join("transfer.vk"), vk_to_bytes(params.vk())).unwrap();
    std::fs::write(dir.join("transfer.pk"), params.pk_to_bytes().unwrap()).unwrap();
    d.setup = Setup::Ceremony {
        vk_path: "transfer.vk".into(),
        pk_path: None,
    };
    assert!(d.verifier(&dir).is_ok());
    assert!(matches!(d.params(&dir), Err(DeploymentError::Io(_))));
    d.setup = Setup::Ceremony {
        vk_path: "transfer.vk".into(),
        pk_path: Some("transfer.pk".into()),
    };
    assert!(d.params(&dir).is_ok());
    d.transfer_vk_sha256 = [1u8; 32];
    assert!(matches!(
        d.params(&dir),
        Err(DeploymentError::VkMismatch { .. })
    ));
    assert!(
        format!(
            "{}",
            DeploymentError::ProfileMismatch {
                found: "a".into(),
                expected: "b".into()
            }
        )
        .contains("profile a")
    );

    // state files
    assert!(matches!(
        ReplayState::from_json(
            r#"{"version":2,"leaves":[],"nullifiers":[],"roots":[],"blocks":[],"events":[],"rejections":[]}"#
        ),
        Err(StateError::Corrupt(_))
    ));
    assert!(matches!(
        ReplayState::from_json("nope"),
        Err(StateError::Json(_))
    ));
    assert!(matches!(
        ReplayState::load(&dir.join("none.json")),
        Err(StateError::Io(_))
    ));
    let s = ReplayState::new();
    assert_eq!(s.size_at(5), Some(0));
    s.save(&dir.join("s.json")).unwrap();
    assert_eq!(ReplayState::load(&dir.join("s.json")).unwrap(), s);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn mock_chain_edges() {
    let c = MockChain::new(5);
    assert_eq!(c.height(), None);
    assert!(c.tip().is_err());
    assert_eq!(c.block_hash(1).unwrap(), None);
    assert!(c.block(&BlockHash::from_byte_array([0u8; 32])).is_err());
    use bitcoin::hashes::Hash;
    let _ = BlockHash::all_zeros();
}

#[test]
fn json_store_direct() {
    let dir = std::env::temp_dir().join(format!("sb-json-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let mut store = JsonStore::new(path.clone());
    assert_eq!(
        store.load().unwrap().blocks.len(),
        0,
        "no file yet means an empty state"
    );
    let state = ReplayState::new();
    store.commit_block(&state, 0).unwrap();
    store.rollback_to(&state, 0).unwrap();
    assert!(!path.exists(), "per-block hooks do not write; flush does");
    store.flush(&state).unwrap();
    assert!(path.exists());
    assert_eq!(JsonStore::new(path).load().unwrap(), state);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn state_file_bad_hex() {
    let json = r#"{"version":1,"leaves":[],"nullifiers":["zz"],"roots":[],"blocks":[],"events":[],"rejections":[]}"#;
    assert!(matches!(
        ReplayState::from_json(json),
        Err(StateError::Json(_))
    ));
    let json = r#"{"version":1,"leaves":[],"nullifiers":[],"roots":[[1,"zz"]],"blocks":[],"events":[],"rejections":[]}"#;
    assert!(matches!(
        ReplayState::from_json(json),
        Err(StateError::Corrupt(_))
    ));
    let json = r#"{"version":1,"leaves":[],"nullifiers":[],"roots":[],"blocks":[],"events":[{"height":1,"tx_index":0,"txid":"00","raw":"00","h_body":"00","first_position":0,"leaves":[],"memo":null}],"rejections":[]}"#;
    assert!(ReplayState::from_json(json).is_err());
}
