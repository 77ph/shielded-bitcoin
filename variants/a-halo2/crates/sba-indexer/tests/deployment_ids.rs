//! The identifier of the family's shipped deployment file
//! (`Deployment::id`, `docs/PROFILE-A.md` §9), pinned for the reason given
//! in the paper profile's `sb-indexer/tests/deployment_ids.rs`: a change to
//! the file's reader that moves it breaks every `--expect-deployment`.

use sba_indexer::Deployment;

#[test]
fn the_shipped_deployment_keeps_its_identifier() {
    let path = format!(
        "{}/../../../../deployments/signet-a-3.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let d = Deployment::load(std::path::Path::new(&path)).expect("signet-a-3 loads");
    let id = "9eaddcd0ec07f188196fdc602cdda31379194bd0c2a2b310afffa8f25c8a223a";
    assert_eq!(d.id(), id);
    assert!(d.expect_id(id).is_ok());
}
