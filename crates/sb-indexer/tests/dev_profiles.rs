//! The hashes pinned by the development profiles under `deployments/`.

use std::path::Path;

use sb_indexer::Deployment;
use sb_indexer::deployment::Setup;

/// Prints the batch circuit's `SHA-256(vk)` for a development profile whose
/// batch setup is the insecure seed: what its `batch.vk_sha256` must say
/// after a circuit change. The profile is `SB_PROFILE` relative to the
/// repository root, `deployments/signet-dev-2.json` by default:
///
/// ```sh
/// cargo test -p sb-indexer --test dev_profiles print_batch_vk -- --ignored --nocapture
/// ```
#[test]
#[ignore]
fn print_batch_vk() {
    let rel =
        std::env::var("SB_PROFILE").unwrap_or_else(|_| "deployments/signet-dev-2.json".into());
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(&rel);
    let d = Deployment::load(&path).unwrap();
    let (Some(b), Some(shape)) = (&d.batch, d.batch_shape()) else {
        panic!("{rel}: no batch section");
    };
    let Setup::InsecureSeed { seed } = &b.setup else {
        panic!("{rel}: the batch setup is not the insecure seed");
    };
    let params = sb_circuit::BatchParams::insecure_setup(shape, seed).unwrap();
    println!(
        "{rel}: batch.vk_sha256 {} (pinned {})",
        hex::encode(sb_circuit::vk_sha256(params.vk())),
        hex::encode(b.vk_sha256)
    );
}
