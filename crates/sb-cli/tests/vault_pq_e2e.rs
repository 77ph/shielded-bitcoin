//! The `sb` binary with a vault keyed by SHRINCS keys under the drafted
//! rules (`docs/BOUNDARY.md` "Supply", the vault's scheme;
//! `docs/POST-QUANTUM.md` §5.1k), over the mock chain: the operator's key
//! is a P2MR script, a payout spends it with a stateful leaf and reserves
//! the leaf in the wallet before signing, a succession hands the vault to
//! the next key, and a wallet whose counter is behind what the chain shows
//! refuses to sign until it recovers through the stateless half; the
//! recovery counts from the key the chain shows, not the wallet's; a
//! signed succession waiting for its block is told from a damaged state.
//!
//! The mock chain validates no script: the witness's acceptance by a node
//! of the drafted rules is the crate `sb-shrincs`'s vectors and the regtest
//! runs of `experiments/shrincs-reveal`.

mod common;

use std::path::PathBuf;
use std::process::Command;

use bitcoin::ScriptBuf;
use sb_indexer::chain::fake::{FakeElectrum, FakeHttp, Shared};
use sb_indexer::chain::mock::MockChain;

fn owner_only(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Cli {
    data: PathBuf,
    profile: PathBuf,
    chain: String,
}

impl Cli {
    fn run(&self, args: &[&str]) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_sb"))
            .arg("--profile")
            .arg(&self.profile)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--chain")
            .arg(&self.chain)
            .arg("--passphrase-file")
            .arg(self.data.join("pass"))
            .args(args)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    fn ok(&self, args: &[&str]) -> String {
        let (ok, text) = self.run(args);
        assert!(ok, "`sb {}` failed:\n{text}", args.join(" "));
        text
    }

    fn fails(&self, args: &[&str], needle: &str) {
        let (ok, text) = self.run(args);
        assert!(
            !ok,
            "`sb {}` unexpectedly succeeded:\n{text}",
            args.join(" ")
        );
        assert!(
            text.contains(needle),
            "`sb {}` error lacks {needle:?}:\n{text}",
            args.join(" ")
        );
    }
}

fn field<'a>(text: &'a str, label: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in:\n{text}"))
        .trim()
}

fn script_of(addr: &str) -> ScriptBuf {
    addr.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .unwrap()
        .assume_checked()
        .script_pubkey()
}

fn script_hex(hex: &str) -> ScriptBuf {
    ScriptBuf::from_bytes(hex::decode(hex).unwrap())
}

/// A pending withdrawal of `amount` to `to`, confirmed and settled.
fn withdraw(cli: &Cli, shared: &Shared, salt: &mut u32, from: &str, amount: &str, to: &str) {
    let w = cli.ok(&[
        "withdraw",
        "--name",
        from,
        "--amount",
        amount,
        "--to",
        to,
        "--fee-rate",
        "1",
    ]);
    assert!(w.contains("operator pays"), "{w}");
    *salt += 1;
    shared.mine(*salt);
    *salt += 1;
    shared.mine(*salt);
    cli.ok(&["sync"]);
}

#[test]
fn a_shrincs_vault_pays_succeeds_and_recovers() {
    let tmp = common::TempDir::new("vault-pq-e2e");
    let dir = tmp.path().to_path_buf();
    std::fs::write(dir.join("pass"), "test passphrase\n").unwrap();
    owner_only(&dir.join("pass"));
    let mut chain = MockChain::new(10);
    chain.push_block(vec![]);
    chain.push_block(vec![]);
    let shared = Shared::new(chain);
    let http = FakeHttp::start(shared.clone());
    let electrum = FakeElectrum::start(shared.clone());
    let cli = Cli {
        data: dir.clone(),
        profile: dir.join("profile.json"),
        chain: format!("esplora:{}", http.esplora_url()),
    };
    let mut salt = 100u32;

    // the operator's first vault key names the profile's vault script
    cli.ok(&[
        "profile-new",
        "--name",
        "pq",
        "--network",
        "regtest",
        "--activation",
        "12",
    ]);
    // plaintext, so that the test can damage its state below
    let op = cli.ok(&["wallet-new", "--name", "operator", "--no-encrypt"]);
    let op_shielded = field(&op, "shielded address:").to_string();
    let key0 = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(key0.contains("vault key 0"), "{key0}");
    let vault0 = field(&key0, "script:").to_string();
    assert!(vault0.starts_with("5220"), "a P2MR output: {vault0}");
    let addr0 = field(&key0, "address:").to_string();
    assert!(addr0.starts_with("bcrt1z"), "{addr0}");
    assert_eq!(script_of(&addr0), script_hex(&vault0));
    cli.fails(
        &[
            "profile-new",
            "--name",
            "pq",
            "--network",
            "regtest",
            "--activation",
            "12",
            "--vault-script",
            &vault0,
            "--vault-scheme",
            "lamport",
        ],
        "unknown vault scheme",
    );
    cli.ok(&[
        "profile-new",
        "--name",
        "pq",
        "--network",
        "regtest",
        "--activation",
        "12",
        "--vault-script",
        &vault0,
        "--vault-scheme",
        "shrincs",
        "--operator-address",
        &op_shielded,
    ]);
    let profile = std::fs::read_to_string(&cli.profile).unwrap();
    assert!(
        profile.contains("\"vault_scheme\": \"shrincs\""),
        "{profile}"
    );
    let alice = cli.ok(&["wallet-new", "--name", "alice"]);
    let alice_funding = field(&alice, "funding address:").to_string();
    shared.mine(0); // height 12 = activation
    cli.ok(&["sync"]);

    // a mint pays the vault's P2MR script; the operator funds the vault
    // beyond the pool for the fees
    shared.fund(&script_of(&alice_funding), 200_000);
    shared.mine(1);
    let m = cli.ok(&[
        "mint",
        "--name",
        "alice",
        "--amount",
        "20000",
        "--fee-rate",
        "1",
    ]);
    assert!(m.contains("broadcast"), "{m}");
    shared.mine(2);
    cli.ok(&["sync"]);
    assert!(
        shared
            .utxos(&script_hex(&vault0))
            .iter()
            .any(|(_, v, _)| *v == 20_000),
        "the mint pays the vault's script"
    );
    shared.fund(&script_hex(&vault0), 50_000);
    shared.mine(3);
    // anchor depth 3: the mint's note is under the anchor two blocks on
    shared.mine(4);
    cli.ok(&["sync"]);
    assert!(cli.ok(&["status"]).contains(": backed"));

    // a withdrawal, paid from the vault with a stateful leaf: the counter
    // is reserved before the signature and shows in the key's state
    withdraw(&cli, &shared, &mut salt, "alice", "3000", &alice_funding);
    let listed = cli.ok(&["payouts", "--name", "operator", "--no-broadcast"]);
    assert!(listed.contains("1 pending"), "{listed}");
    // the publisher's node is not the chain source: the mempool half of the
    // leaf-reuse bound would be that one node's view, so a stateful payout
    // is refused unless the operator records the acceptance; a listing
    // signs nothing and is not; the same node under a second spec is the
    // chain source still
    let via = format!("rpc:{}:user:pass", http.rpc_url());
    cli.fails(
        &[
            "--publish-via",
            &via,
            "payouts",
            "--name",
            "operator",
            "--fee-rate",
            "1",
        ],
        "only as complete as the publisher's node's view",
    );
    let listed = cli.ok(&[
        "--publish-via",
        &via,
        "payouts",
        "--name",
        "operator",
        "--no-broadcast",
    ]);
    assert!(listed.contains("1 pending"), "{listed}");
    let same = cli.ok(&[
        "--publish-via",
        &cli.chain,
        "payouts",
        "--name",
        "operator",
        "--no-broadcast",
    ]);
    assert!(same.contains("1 pending"), "{same}");
    assert!(!same.contains("WARNING"), "{same}");
    // a copy of the wallet from before the payment: its files, as a
    // backup would hold them
    let wallet_path = dir.join("wallets").join("operator.json");
    let state_path = dir.join("wallets").join("operator.vault-pq.json");
    let stale_wallet = std::fs::read(&wallet_path).unwrap();
    let stale_state = std::fs::read(&state_path).ok();
    // the acceptance recorded: the payout signs on the publisher's node's
    // view, under the warning
    let paid = cli.ok(&[
        "--publish-via",
        &via,
        "payouts",
        "--name",
        "operator",
        "--fee-rate",
        "1",
        "--accept-publisher-view",
    ]);
    assert!(paid.contains("paid in"), "{paid}");
    assert!(paid.contains("WARNING: the mempool half"), "{paid}");
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 0 is current, 1 of its leaves reserved"),
        "{state}"
    );
    // the payment waits for its block; the copy from before it, restored
    // now, knows nothing of it and would pay the same burn again with
    // the same leaf. The mempool shows the leaf used: the copy refuses
    // and is sent to the recovery (the second pass of the review)
    let live_wallet = std::fs::read(&wallet_path).unwrap();
    let live_state = std::fs::read(&state_path).unwrap();
    std::fs::write(&wallet_path, &stale_wallet).unwrap();
    match &stale_state {
        Some(b) => std::fs::write(&state_path, b).unwrap(),
        None => std::fs::remove_file(&state_path).unwrap(),
    }
    cli.fails(
        &["payouts", "--name", "operator", "--fee-rate", "1"],
        "in blocks or in the mempool",
    );
    assert_eq!(
        shared.utxos(&script_of(&alice_funding)).len(),
        1,
        "nothing was signed"
    );
    std::fs::write(&wallet_path, &live_wallet).unwrap();
    std::fs::write(&state_path, &live_state).unwrap();
    salt += 1;
    shared.mine(salt);
    // the payment is in a block the ledger has not read: the counter
    // bound reads the blocks from the ledger, so a run before the sync
    // is refused rather than trusted
    cli.fails(
        &["payouts", "--name", "operator", "--fee-rate", "1"],
        "run `sb sync` first (the vault key's counter",
    );
    cli.ok(&["sync"]);
    assert!(
        shared
            .utxos(&script_of(&alice_funding))
            .iter()
            .any(|(_, v, _)| *v == 3_000),
        "the payout reached its address"
    );
    let status = cli.ok(&["status"]);
    assert!(status.contains(": backed"), "{status}");

    // the chain shows one stateful signature under key 0; a wallet whose
    // counter is behind that refuses to sign (§5.1k phase B) and recovers
    // through the stateless half to key 1. The key's state is a file of its
    // own beside the wallet, which only the payout path writes
    let wallet_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("wallets").join("operator.json")).unwrap(),
    )
    .unwrap();
    // the wallet's own field marks the key exhausted once the state file
    // exists: a copy without the file signs nothing with a leaf (#69)
    assert_eq!(
        wallet_json["vault_pq"]["counter"], 16,
        "the exhausted marker: {wallet_json}"
    );
    let mut w: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(w["counter"], 1);
    w["counter"] = serde_json::json!(0);
    std::fs::write(&state_path, serde_json::to_string_pretty(&w).unwrap()).unwrap();
    withdraw(&cli, &shared, &mut salt, "alice", "2000", &alice_funding);
    // the wallet file alone, without its state file (a move or a restore
    // that left it behind): the field marks the key exhausted, nothing is
    // signed with a leaf, and the recovery is the way (#69)
    let kept_state = std::fs::read(&state_path).unwrap();
    std::fs::remove_file(&state_path).unwrap();
    cli.fails(
        &["payouts", "--name", "operator", "--fee-rate", "1"],
        "has 0 of its 16 leaves left",
    );
    std::fs::write(&state_path, &kept_state).unwrap();
    cli.fails(
        &["payouts", "--name", "operator", "--fee-rate", "1"],
        "the state is behind the chain",
    );
    cli.fails(&["payouts", "--name", "operator", "--recover"], "--succeed");
    let planned = cli.ok(&[
        "payouts",
        "--name",
        "operator",
        "--no-broadcast",
        "--succeed",
        "--recover",
    ]);
    assert!(
        planned.contains("succession: the vault's next script is script:5220")
            && planned.contains("SHRINCS vault key 1")
            && planned.contains("recovery"),
        "{planned}"
    );
    let key1 = cli.ok(&["vault-key", "--name", "operator", "--index", "1"]);
    let vault1 = field(&key1, "script:").to_string();
    let handed = cli.ok(&[
        "payouts",
        "--name",
        "operator",
        "--fee-rate",
        "1",
        "--succeed",
        "--recover",
    ]);
    assert!(handed.contains("handed on in"), "{handed}");
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    let status = cli.ok(&["status"]);
    assert!(status.contains("vault scripts: 2 in the chain"), "{status}");
    assert!(status.contains(": backed"), "{status}");
    assert!(shared.utxos(&script_hex(&vault0)).is_empty());
    assert!(!shared.utxos(&script_hex(&vault1)).is_empty());
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 1 is current, 0 of its leaves reserved"),
        "{state}"
    );
    // the retired key cannot be driven back into its leaves: a wallet copy
    // from before the succession, whose state still names key 0, is
    // refused whatever its counter, and its recovery counts from the key
    // the chain shows (key 1), not from its own state: to key 2
    let w: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(w["key_index"], 1);
    std::fs::write(
        &state_path,
        serde_json::to_string_pretty(&serde_json::json!({ "key_index": 0, "counter": 0 })).unwrap(),
    )
    .unwrap();
    cli.fails(
        &["payouts", "--name", "operator", "--fee-rate", "1"],
        "the counter cannot be trusted",
    );
    let key2 = cli.ok(&["vault-key", "--name", "operator", "--index", "2"]);
    let vault2 = field(&key2, "script:").to_string();
    let handed = cli.ok(&[
        "payouts",
        "--name",
        "operator",
        "--fee-rate",
        "1",
        "--succeed",
        "--recover",
    ]);
    assert!(
        handed.contains("SHRINCS vault key 2") && handed.contains("handed on in"),
        "{handed}"
    );
    // until its block, the state waits on the signed succession: a run
    // meanwhile is told so, not told to recover
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 2 is current, 0 of its leaves reserved")
            && state.contains("succession pending in"),
        "{state}"
    );
    cli.fails(
        &["payouts", "--name", "operator", "--fee-rate", "1"],
        "is not in a block yet",
    );
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    assert!(shared.utxos(&script_hex(&vault1)).is_empty());
    assert!(!shared.utxos(&script_hex(&vault2)).is_empty());

    // the pending withdrawal waited for the next key, which pays it with
    // its first leaf; a mint now pays the chain's current script
    let paid = cli.ok(&["payouts", "--name", "operator", "--fee-rate", "1"]);
    assert!(paid.contains("paid in"), "{paid}");
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    assert!(
        shared
            .utxos(&script_of(&alice_funding))
            .iter()
            .any(|(_, v, _)| *v == 2_000)
    );
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 2 is current, 1 of its leaves reserved") && !state.contains("pending"),
        "{state}"
    );
    // (6000: what the withdrawals below take from alice)
    let m = cli.ok(&[
        "mint",
        "--name",
        "alice",
        "--amount",
        "6000",
        "--fee-rate",
        "1",
    ]);
    assert!(m.contains("broadcast"), "{m}");
    salt += 1;
    shared.mine(salt);
    assert!(
        shared
            .utxos(&script_hex(&vault2))
            .iter()
            .any(|(_, v, _)| *v == 6_000),
        "the deposit pays the chain's current script"
    );
    cli.ok(&["sync"]);
    assert!(cli.ok(&["status"]).contains(": backed"));

    // two payouts due and a succession, from a healthy state: the first
    // rides the succession and every coin moves to key 3 (one leaf each,
    // none stays on the retired key); the second waits for its block and
    // the run says so (#69: it ended in an error)
    withdraw(&cli, &shared, &mut salt, "alice", "1500", &alice_funding);
    withdraw(&cli, &shared, &mut salt, "alice", "1500", &alice_funding);
    let key3 = cli.ok(&["vault-key", "--name", "operator", "--index", "3"]);
    let vault3 = field(&key3, "script:").to_string();
    let handed = cli.ok(&[
        "payouts",
        "--name",
        "operator",
        "--fee-rate",
        "1",
        "--succeed",
    ]);
    assert!(
        handed.contains("2 pending payout(s)")
            && handed.contains("SHRINCS vault key 3")
            && handed.contains("hands the vault on in"),
        "{handed}"
    );
    assert_eq!(handed.matches("paid in").count(), 1, "{handed}");
    assert!(
        handed.contains("the remaining payout(s) wait for the succession in"),
        "{handed}"
    );
    cli.fails(
        &["payouts", "--name", "operator", "--fee-rate", "1"],
        "is not in a block yet",
    );
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    assert!(shared.utxos(&script_hex(&vault2)).is_empty());
    assert_eq!(shared.utxos(&script_hex(&vault3)).len(), 1);
    let paid = cli.ok(&["payouts", "--name", "operator", "--fee-rate", "1"]);
    assert!(
        paid.contains("1 pending payout(s)") && paid.contains("paid in"),
        "{paid}"
    );
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    let listed = cli.ok(&["payouts", "--name", "operator", "--fee-rate", "1"]);
    assert!(listed.contains("0 pending"), "{listed}");
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 3 is current, 1 of its leaves reserved") && !state.contains("pending"),
        "{state}"
    );
    assert!(cli.ok(&["status"]).contains(": backed"));

    // a succession with more coins on the current key than leaves left
    // (#69): two more coins land on key 3's script (anyone can pay it; the
    // ledger holds every output to a vault script), and the state is put
    // at 14 leaves reserved (raising it is allowed, lowering is not): the
    // two leaves left go to the two largest coins, the third coin moves
    // through the stateless half, and nothing stays on the retired key
    shared.fund(&script_hex(&vault3), 4_000);
    shared.fund(&script_hex(&vault3), 3_000);
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    assert_eq!(shared.utxos(&script_hex(&vault3)).len(), 3);
    let mut w: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(w["key_index"], 3);
    w["counter"] = serde_json::json!(14);
    std::fs::write(&state_path, serde_json::to_string_pretty(&w).unwrap()).unwrap();
    withdraw(&cli, &shared, &mut salt, "alice", "800", &alice_funding);
    let key4 = cli.ok(&["vault-key", "--name", "operator", "--index", "4"]);
    let vault4 = field(&key4, "script:").to_string();
    let handed = cli.ok(&[
        "payouts",
        "--name",
        "operator",
        "--fee-rate",
        "1",
        "--succeed",
    ]);
    assert!(
        handed.contains(
            "moves 3 coin(s) of the current key with 2 leaf(s) left: 1 through the stateless half"
        ) && handed.contains("SHRINCS vault key 4")
            && handed.contains("hands the vault on in"),
        "{handed}"
    );
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1, "the succession alone");
        let tx = &pool[0];
        assert_eq!(tx.input.len(), 3, "every coin: {tx:?}");
        let mut sizes: Vec<usize> = tx
            .input
            .iter()
            .map(|i| i.witness.nth(0).unwrap().len())
            .collect();
        sizes.sort();
        assert_eq!(
            sizes[2], 5_777,
            "the stateless half for the third coin: {sizes:?}"
        );
        assert!(
            sizes[0] < 1_000 && sizes[1] < 1_000,
            "two leaves: {sizes:?}"
        );
    }
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    assert!(shared.utxos(&script_hex(&vault3)).is_empty());
    assert_eq!(shared.utxos(&script_hex(&vault4)).len(), 1);
    // the wallet's record still names the succession as pending until a
    // payouts run reads the chain; a run with nothing to pay ends the wait
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 4 is current, 0 of its leaves reserved")
            && state.contains("succession pending in"),
        "{state}"
    );
    cli.ok(&["payouts", "--name", "operator", "--fee-rate", "1"]);
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 4 is current, 0 of its leaves reserved") && !state.contains("pending"),
        "{state}"
    );
    // the pending payout rode the succession; it is paid
    assert!(
        shared
            .utxos(&script_of(&alice_funding))
            .iter()
            .any(|(_, v, _)| *v == 800)
    );

    // a recovery from a pending succession the node lost: the operator's
    // word that it will never confirm, so it is not sent again first (#69);
    // the recovery's own transaction is the only one the node gets, and
    // the payout that rode the lost succession is pending again, paid from
    // the new key by the next run
    withdraw(&cli, &shared, &mut salt, "alice", "600", &alice_funding);
    let key5 = cli.ok(&["vault-key", "--name", "operator", "--index", "5"]);
    let vault5 = field(&key5, "script:").to_string();
    let handed = cli.ok(&[
        "payouts",
        "--name",
        "operator",
        "--fee-rate",
        "1",
        "--succeed",
    ]);
    assert!(
        handed.contains("SHRINCS vault key 5") && handed.contains("hands the vault on in"),
        "{handed}"
    );
    let lost = {
        let mut pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1);
        let lost = pool[0].compute_txid();
        pool.clear();
        lost
    };
    let recovered = cli.ok(&[
        "payouts",
        "--name",
        "operator",
        "--fee-rate",
        "1",
        "--succeed",
        "--recover",
    ]);
    assert!(
        recovered.contains("1 payout(s) rode the given-up succession")
            && recovered.contains("SHRINCS vault key 5")
            && recovered.contains("handed on in"),
        "{recovered}"
    );
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(
            pool.len(),
            1,
            "the recovery alone, not the lost succession again"
        );
        assert_ne!(pool[0].compute_txid(), lost);
        assert_eq!(pool[0].input[0].witness.nth(0).unwrap().len(), 5_777);
    }
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    assert!(shared.utxos(&script_hex(&vault4)).is_empty());
    assert_eq!(shared.utxos(&script_hex(&vault5)).len(), 1);
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 5 is current, 0 of its leaves reserved")
            && state.contains("succession pending in"),
        "{state}"
    );
    let paid = cli.ok(&["payouts", "--name", "operator", "--fee-rate", "1"]);
    assert!(
        paid.contains("1 pending payout(s)") && paid.contains("paid in"),
        "{paid}"
    );
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    assert!(
        shared
            .utxos(&script_of(&alice_funding))
            .iter()
            .any(|(_, v, _)| *v == 600)
    );
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 5 is current, 1 of its leaves reserved"),
        "{state}"
    );

    // the Electrum publisher (#69: its spender listing was untested): a
    // payout whose mempool half is read at an Electrum server, under the
    // accepted split view; the leaf-reuse bound reads the address's
    // history there, and the payment goes out through it
    withdraw(&cli, &shared, &mut salt, "alice", "700", &alice_funding);
    let via_electrum = format!("electrum:{}", electrum.url());
    let paid = cli.ok(&[
        "--publish-via",
        &via_electrum,
        "payouts",
        "--name",
        "operator",
        "--fee-rate",
        "1",
        "--accept-publisher-view",
    ]);
    assert!(
        paid.contains("paid in") && paid.contains("WARNING: the mempool half"),
        "{paid}"
    );
    assert_eq!(shared.mempool.lock().unwrap().len(), 1);
    salt += 1;
    shared.mine(salt);
    cli.ok(&["sync"]);
    assert!(
        shared
            .utxos(&script_of(&alice_funding))
            .iter()
            .any(|(_, v, _)| *v == 700)
    );
    let state = cli.ok(&["vault-key", "--name", "operator"]);
    assert!(
        state.contains("key 5 is current, 2 of its leaves reserved"),
        "{state}"
    );
    assert!(cli.ok(&["status"]).contains(": backed"));
}
