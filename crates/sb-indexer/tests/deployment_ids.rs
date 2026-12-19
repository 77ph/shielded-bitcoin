//! The identifiers of the deployment files this repository ships
//! (`Deployment::id`, `docs/PROFILE.md` §9). A user pins one with
//! `--expect-deployment`; the identifier is computed over the file as the
//! reader writes it back, so a field reordered, renamed or newly
//! serialised would move every identifier and break every such pin. This
//! test is where that shows first: a change that moves an identifier here
//! is a change to say aloud, with the new identifiers published.

use sb_indexer::Deployment;

fn shipped(name: &str) -> Deployment {
    let path = format!(
        "{}/../../deployments/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    Deployment::load(std::path::Path::new(&path)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn the_shipped_deployments_keep_their_identifiers() {
    for (name, id) in [
        (
            "signet-dev-3",
            "3bc31b73c6e2cbb24d1b509146061c5832c816c426d547aa4837fd0de5adfdc5",
        ),
        (
            "signet-dev-2",
            "f27544f8e305089ae8bee3520396f6fa3cc3eb939b4551057b7b6eb0b38273b7",
        ),
        (
            "signet-dev-1",
            "3fa06417e6e2e83369240edca31b7b5bd16ca5dcc3580ccee152a12d8ddef82d",
        ),
        (
            "localsignet-dev",
            "79b1851530852176fa453f163806b72e37dfdc703e49f608da1220ad2ffa95d1",
        ),
    ] {
        let d = shipped(name);
        assert_eq!(d.id(), id, "{name}");
        assert!(d.expect_id(id).is_ok());
    }
}
