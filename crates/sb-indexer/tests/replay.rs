//! Replay against a mock chain: acceptance, every rejection class,
//! reorganisation rollback, determinism and state persistence.

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use sb_circuit::{TransferParams, TransferVerifier, vk_sha256};
use sb_core::address::{Network, PaymentAddress};
use sb_core::envelope::TransferEnvelope;
use sb_core::keys::{Seed, WalletKeys};
use sb_core::tree::{DEPTH, EMPTY_ROOTS};
use sb_indexer::chain::mock::{MockChain, carrier_tx};
use sb_indexer::{Deployment, Indexer, ReplayState, Setup};
use sb_primitives::Fr;
use sb_wallet::{Recipient, SpendableNote, build_transfer, scan_incoming, scan_outgoing};

const ACTIVATION: u32 = 1000;

struct World {
    deployment: Deployment,
    params: TransferParams,
    alice: WalletKeys,
    bob: WalletKeys,
    rng: ChaCha20Rng,
}

impl World {
    fn new() -> Self {
        let params = TransferParams::insecure_setup(&[0u8; 32]).unwrap();
        let deployment = Deployment {
            profile: sb_core::PROFILE_VERSION.into(),
            name: "mock".into(),
            network: Network::Regtest,
            activation_height: ACTIVATION,
            const_salt: Deployment::derive_const_salt("mock"),
            transfer_vk_sha256: vk_sha256(params.vk()),
            setup: Setup::InsecureSeed { seed: [0u8; 32] },
            window_w: 5,
            anchor_depth: 3,
            batch: None,
            k_min: 1,
            boundary: None,
            swap: None,
            carrier: Default::default(),
        };
        World {
            deployment,
            params,
            alice: WalletKeys::from_seed(&Seed([1u8; 32])),
            bob: WalletKeys::from_seed(&Seed([2u8; 32])),
            rng: ChaCha20Rng::from_seed([7u8; 32]),
        }
    }

    fn indexer(&self) -> Indexer {
        let verifier = TransferVerifier::new(self.params.vk().clone());
        Indexer::new(self.deployment.clone(), verifier, ReplayState::new())
    }

    /// A transfer from Alice spending `inputs` (dummies when empty) to `outputs`,
    /// anchored at `h_anchor`.
    fn transfer(
        &mut self,
        idx: &Indexer,
        h_anchor: u32,
        inputs: &[SpendableNote],
        outputs: &[Recipient],
    ) -> TransferEnvelope {
        let size = idx
            .state
            .size_at(h_anchor)
            .expect("anchor height replayed or before activation");
        let alice = self.alice.clone();
        build_transfer(
            &self.params,
            &alice,
            &self.deployment.const_salt,
            &idx.state.tree,
            h_anchor,
            size,
            inputs,
            outputs,
            &mut self.rng,
        )
        .unwrap()
        .envelope
    }

    /// Two dummy inputs, two zero-value outputs to `to`.
    fn zero_transfer(
        &mut self,
        idx: &Indexer,
        h_anchor: u32,
        to: &PaymentAddress,
    ) -> TransferEnvelope {
        let outs = [
            Recipient {
                address: *to,
                value: 0,
            },
            Recipient {
                address: *to,
                value: 0,
            },
        ];
        self.transfer(idx, h_anchor, &[], &outs)
    }
}

#[test]
fn accept_spend_reject_and_reorg() {
    let mut w = World::new();
    let mut idx = w.indexer();
    let salt = w.deployment.const_salt_fr();
    let (_, alice_addr) = w.alice.ivk.find_address(0);
    let (_, bob_addr) = w.bob.ivk.find_address(0);

    // Two blocks before activation are ignored by replay.
    let mut chain = MockChain::new(ACTIVATION - 2);
    chain.push_block(vec![]);
    chain.push_block(vec![]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(r.blocks, 0);
    assert_eq!(idx.next_height(), ACTIVATION);

    // Block 1000: Alice creates two zero-value notes to herself from dummies.
    // (Without a boundary no value can enter; replay logic is identical.)
    let t1 = w.zero_transfer(&idx, ACTIVATION - 1, &alice_addr);
    let b1 = chain.push_block(vec![carrier_tx(&t1.to_bytes(), 1)]);
    assert_eq!(b1.height, ACTIVATION);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 0),
        "{:?}",
        idx.state.rejections
    );
    assert_eq!(idx.state.tree.size(), 2);
    assert_eq!(idx.state.nullifiers.len(), 2);

    // Alice scans and finds her two notes; Bob finds nothing.
    let ev = &idx.state.events[0];
    let received = scan_incoming(&w.alice.ivk, &salt, ev);
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].pos, 0);
    assert_eq!(received[1].pos, 1);
    assert!(scan_incoming(&w.bob.ivk, &salt, ev).is_empty());
    assert_eq!(scan_outgoing(&w.alice.ovk, &salt, ev).unwrap().len(), 2);
    assert!(scan_outgoing(&w.bob.ovk, &salt, ev).is_none());

    // Block 1001: Alice spends both notes (real membership under R[1000]) to Bob,
    // and a truncated probe sits in the same block.
    let inputs: Vec<SpendableNote> = received
        .iter()
        .map(|r| SpendableNote {
            note: r.note,
            h_body_create: r.h_body_create,
            output_index: r.output_index,
            pos: r.pos,
        })
        .collect();
    let t2 = w.transfer(
        &idx,
        ACTIVATION,
        &inputs,
        &[Recipient {
            address: bob_addr,
            value: 0,
        }],
    );
    // a zero nullifier is the nullifier tree's sentinel and is refused
    // before the proof is looked at (REPLAY-PROOF.md §4.1)
    let mut zero = t2.clone();
    zero.body.nullifiers[0] = sb_primitives::Fr::from(0u64);
    assert!(matches!(
        idx.check_transfer(&zero.to_bytes(), ACTIVATION + 1),
        Err(sb_indexer::RejectReason::ZeroNullifier)
    ));
    let mut garbage = t2.to_bytes();
    garbage.truncate(100);
    chain.push_block(vec![carrier_tx(&garbage, 2), carrier_tx(&t2.to_bytes(), 3)]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 1),
        "{:?}",
        idx.state.rejections
    );
    assert!(
        idx.state.rejections[0].reason.starts_with("parse"),
        "{}",
        idx.state.rejections[0].reason
    );
    assert_eq!(idx.state.tree.size(), 4);
    let bob_notes = scan_incoming(&w.bob.ivk, &salt, &idx.state.events[1]);
    assert_eq!(bob_notes.len(), 1);
    // the builder places the outputs in a random order (PUBLICATION.md §3.2)
    assert_eq!(bob_notes[0].pos, 2 + bob_notes[0].output_index);
    // the commitments of REPLAY-PROOF.md §4.1 follow the sets, and survive
    // a JSON round trip
    assert!(idx.state.check_commitments());
    let digest = idx.state.digest(ACTIVATION);
    let again = sb_indexer::state::ReplayState::from_json(&idx.state.to_json()).unwrap();
    assert!(again.check_commitments());
    assert_eq!(again.digest(ACTIVATION), digest);

    // Block 1002: t2 republished (double spend) plus a fresh anchor-999 transfer
    // (still inside the window W = 5).
    let t3 = w.zero_transfer(&idx, ACTIVATION - 1, &alice_addr);
    chain.push_block(vec![
        carrier_tx(&t2.to_bytes(), 4),
        carrier_tx(&t3.to_bytes(), 5),
    ]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 1),
        "{:?}",
        idx.state.rejections
    );
    assert!(
        idx.state.rejections[1].reason.contains("already spent"),
        "{}",
        idx.state.rejections[1].reason
    );

    // Blocks 1003..1005 empty; at 1006 an anchor of 999 is older than H - W.
    for _ in 0..3 {
        chain.push_block(vec![]);
    }
    let t4 = w.zero_transfer(&idx, ACTIVATION - 1, &alice_addr);
    chain.push_block(vec![carrier_tx(&t4.to_bytes(), 6)]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!((r.accepted, r.rejected), (0, 1));
    assert!(
        idx.state.rejections[2]
            .reason
            .contains("outside the window"),
        "{}",
        idx.state.rejections[2].reason
    );
    // A valid anchor at 1005 for a block at 1007 is accepted (tree has 6 leaves).
    let t5 = w.zero_transfer(&idx, ACTIVATION + 5, &alice_addr);
    chain.push_block(vec![carrier_tx(&t5.to_bytes(), 7)]);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(
        (r.accepted, r.rejected),
        (1, 0),
        "{:?}",
        idx.state.rejections
    );
    assert_eq!(idx.state.tree.size(), 8);
    let snapshot = idx.state.clone();

    // Reorg: replace everything above 1001 with one empty block; t2 (1001) survives.
    chain.reorg_to(ACTIVATION + 1);
    chain.push_block_salted(vec![], 99);
    let r = idx.sync(&chain).unwrap();
    assert_eq!(r.rolled_back_to, Some(ACTIVATION + 1));
    assert_eq!(idx.state.tree.size(), 4);
    assert_eq!(idx.state.events.len(), 2);
    assert_eq!(idx.state.rejections.len(), 1);
    assert_eq!(idx.state.nullifiers.len(), 4);
    assert_eq!(idx.state.last_height(), Some(ACTIVATION + 2));
    assert_ne!(idx.state, snapshot);
    // the commitments were rebuilt by the rollback and differ from before it
    assert!(idx.state.check_commitments());
    assert_ne!(idx.state.digest(ACTIVATION), snapshot.digest(ACTIVATION));

    // Determinism: a fresh indexer over the same chain derives the same state.
    let mut fresh = w.indexer();
    fresh.sync(&chain).unwrap();
    assert_eq!(fresh.state, idx.state);
    assert_eq!(fresh.state.digest(ACTIVATION), idx.state.digest(ACTIVATION));

    // Replay proofs (REPLAY-PROOF.md §4.5): every replayed block, including
    // the mint's and the empty ones, builds fragments that satisfy the batch
    // circuit and chain through the state digests to the replayed state
    {
        let salt = w.deployment.const_salt_fr();
        let mut expected_prev = sb_indexer::state::ReplayState::default()
            .opening(ACTIVATION)
            .digest();
        for b in &idx.state.blocks {
            let frags =
                sb_indexer::batch::build_block(&idx.state, b.height, 2, ACTIVATION, &salt).unwrap();
            for f in &frags {
                assert_eq!(f.statement.s_prev, expected_prev, "the chain of digests");
                let (ok, _) = sb_circuit::BatchCircuit {
                    n: 2,
                    activation: ACTIVATION,
                    window_w: w.deployment.window_w,
                    k_min: w.deployment.k_min,
                    const_salt: salt,
                    statement: Some(f.statement),
                    witness: Some(f.witness.clone()),
                }
                .check()
                .unwrap();
                assert!(ok, "block {} fragment", b.height);
                expected_prev = f.statement.s_next;
            }
        }
        assert_eq!(
            expected_prev,
            idx.state.digest(ACTIVATION),
            "ends at the replayed state"
        );
    }

    // Persistence round trip.
    let json = idx.state.to_json();
    assert_eq!(ReplayState::from_json(&json).unwrap(), idx.state);

    // A store is not trusted for contents: a planted leaf, a dropped spend
    // or an event that is not what its envelope gives is refused on load.
    let bound = |state: ReplayState| {
        let verifier = TransferVerifier::new(w.params.vk().clone());
        let mut i = Indexer::new(w.deployment.clone(), verifier, state);
        i.bind_state(false).map_err(|e| e.to_string())
    };
    assert!(bound(idx.state.clone()).is_ok());
    let mut planted = idx.state.clone();
    planted.tree.append(Fr::from(7u64));
    assert!(bound(planted).unwrap_err().contains("leaves no event made"));
    let mut dropped = idx.state.clone();
    let nf = *dropped.nullifiers.iter().next().unwrap();
    dropped.nullifiers.remove(&nf);
    assert!(bound(dropped).unwrap_err().contains("nullifier set"));
    let mut forged = idx.state.clone();
    forged.events[0].h_body += Fr::from(1u64);
    assert!(
        bound(forged)
            .unwrap_err()
            .contains("not what its envelope gives")
    );
    let mut moved = idx.state.clone();
    moved.events[0].leaves[0] += Fr::from(1u64);
    assert!(bound(moved).unwrap_err().contains("not the tree's"));
    let mut forged_root = idx.state.clone();
    let last = *forged_root.roots.keys().next_back().unwrap();
    forged_root.roots.insert(last, Fr::from(9u64));
    assert!(
        bound(forged_root)
            .unwrap_err()
            .contains("root is not the tree's")
    );
    let mut miscounted = idx.state.clone();
    miscounted.blocks[0].nullifiers_added.push(Fr::from(3u64));
    assert!(
        bound(miscounted)
            .unwrap_err()
            .contains("nullifiers are not its events'")
    );
    let mut shifted = idx.state.clone();
    shifted.blocks.last_mut().unwrap().leaf_count_before += 1;
    assert!(bound(shifted).unwrap_err().contains("leaf count"));
    // the checkpoints run from the activation without a gap
    let mut gapped = idx.state.clone();
    gapped.blocks.remove(1);
    assert!(bound(gapped).unwrap_err().contains("not contiguous"));
    let mut late = idx.state.clone();
    for b in &mut late.blocks {
        b.height += 1;
    }
    assert!(bound(late).unwrap_err().contains("not the activation"));
    // one spend, one event
    let mut doubled = idx.state.clone();
    let nf = *doubled.nullifiers.iter().next().unwrap();
    let other = doubled
        .events
        .iter()
        .position(|e| !e.nullifiers.contains(&nf))
        .unwrap();
    doubled.events[other].nullifiers.push(nf);
    assert!(bound(doubled).unwrap_err().contains("two events"));
    // a proof client's events keep no envelope: their leaves are checked
    // against the statement they keep instead
    let bound_light = |state: ReplayState| {
        let verifier = TransferVerifier::new(w.params.vk().clone());
        let mut i = Indexer::new(w.deployment.clone(), verifier, state);
        i.bind_state(true).map_err(|e| e.to_string())
    };
    let mut light = idx.state.clone();
    light.light = Some(Default::default());
    for e in &mut light.events {
        e.raw.clear();
    }
    assert_eq!(bound_light(light.clone()), Ok(()));
    let mut restated = light.clone();
    restated.events[0].h_body += Fr::from(1u64);
    assert!(
        bound_light(restated)
            .unwrap_err()
            .contains("not its statement's")
    );
    // the kind of state is the caller's to say, not the file's
    let mut flagged = idx.state.clone();
    flagged.light = Some(Default::default());
    assert!(
        bound(flagged)
            .unwrap_err()
            .contains("built by a proof client")
    );
    let mut as_light = Indexer::new(
        w.deployment.clone(),
        TransferVerifier::new(w.params.vk().clone()),
        idx.state.clone(),
    );
    assert!(
        as_light
            .bind_state(true)
            .unwrap_err()
            .to_string()
            .contains("built by a full replay")
    );

    // Roots: every replayed height has one; anchors below activation are empty.
    for h in ACTIVATION..=ACTIVATION + 2 {
        assert!(idx.root_at(h).is_some());
    }
    assert_eq!(idx.root_at(ACTIVATION - 1), Some(EMPTY_ROOTS[DEPTH]));
    assert_eq!(idx.root_at(ACTIVATION + 3), None);
}

#[test]
fn pinned_vk_hash_is_checked() {
    let mut d = World::new().deployment;
    d.transfer_vk_sha256 = [0u8; 32];
    assert!(matches!(
        d.verifier(std::path::Path::new(".")),
        Err(sb_indexer::DeploymentError::VkMismatch { .. })
    ));
}
