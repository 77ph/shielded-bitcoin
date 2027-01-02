//! Family A refuses to publish a witness carrier under drafted
//! post-quantum rules, and the refusal names the deployment's own mode
//! and its section of `docs/WITNESS-CARRIER.md` (#74's review).

use sb_common::carrier::CarrierMode;

#[test]
fn the_refusal_names_the_deployments_own_mode() {
    let branch = sba_cli::pq_carrier_refusal(CarrierMode::WitnessShrincs);
    assert!(branch.contains("`witness-shrincs`"), "{branch}");
    assert!(branch.contains("docs/WITNESS-CARRIER.md §9"), "{branch}");

    let waystone = sba_cli::pq_carrier_refusal(CarrierMode::WitnessWayscript);
    assert!(waystone.contains("`witness-wayscript`"), "{waystone}");
    assert!(
        waystone.contains("docs/WITNESS-CARRIER.md §10"),
        "{waystone}"
    );
    assert!(!waystone.contains("witness-shrincs"), "{waystone}");
}
