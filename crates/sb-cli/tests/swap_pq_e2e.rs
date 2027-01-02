//! The swap protocol end to end through the `sb` binary on the fake node,
//! with the HTLC keyed by SHRINCS leaves (`docs/SWAP.md` §9 step 3, §14):
//! a completed swap out, a double refund, the refusals that keep the
//! mixed endings impossible, and the keys' rule of §5.1h (one leaf, one
//! fixed spend; the stateless half for a second output or another fee).
//! The fake node does not validate scripts; the HTLC paths proper are
//! checked on a regtest node of the drafted rules
//! (`experiments/shrincs-reveal/regtest_sb.py`).

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use bitcoin::ScriptBuf;
use sb_indexer::chain::fake::{FakeHttp, Shared};
use sb_indexer::chain::mock::MockChain;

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
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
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
            "`sb {}` lacks {needle:?}:\n{text}",
            args.join(" ")
        );
    }
}

fn field<'a>(text: &'a str, label: &str) -> &'a str {
    text.lines()
        .find(|l| l.starts_with(label))
        .unwrap_or_else(|| panic!("{label} not in:\n{text}"))
        .split_whitespace()
        .last()
        .unwrap()
}

fn script_of(addr: &str) -> ScriptBuf {
    addr.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .unwrap()
        .assume_checked()
        .script_pubkey()
}

fn balance(text: &str) -> u64 {
    text.lines()
        .find(|l| l.starts_with("balance"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

/// The outpoint `sb htlc fund` prints ("HTLC funded with … at <txid:vout> …").
fn funded_outpoint(funded: &str) -> String {
    let outpoint = funded
        .lines()
        .find(|l| l.starts_with("HTLC funded"))
        .unwrap()
        .split(" at ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert!(outpoint.contains(':'), "{funded}");
    outpoint
}

/// A wallet's swap record, as the wallet file holds it.
/// A swap's record in a wallet, read through the wallet (lp's file is
/// encrypted under the test's passphrase).
fn swap_record(dir: &Path, name: &str, hash: &str) -> serde_json::Value {
    let w = sb_wallet::Wallet::load(
        &dir.join("wallets").join(format!("{name}.json")),
        Some("pw"),
    )
    .unwrap();
    serde_json::to_value(&w.swaps)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["hash"] == hash)
        .unwrap()
        .clone()
}

fn hash_of(offer: &Path) -> String {
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(offer).unwrap()).unwrap();
    v["hash"].as_str().unwrap().to_string()
}

#[test]
fn a_shrincs_htlc_swap_completes_and_a_second_one_refunds() {
    let tmp = common::TempDir::new("swap-pq-e2e");
    let dir = tmp.path().to_path_buf();
    std::fs::write(dir.join("pass"), "pw\n").unwrap();
    let mut chain = MockChain::new(10);
    chain.push_block(vec![]);
    chain.push_block(vec![]);
    let shared = Shared::new(chain);
    let http = FakeHttp::start(shared.clone());
    let cli = Cli {
        data: dir.clone(),
        profile: dir.join("profile.json"),
        chain: format!("esplora:{}", http.esplora_url()),
    };
    let p = |s: &str| dir.join(s).display().to_string();
    let tip = |shared: &Shared| shared.chain.lock().unwrap().height().unwrap();

    // a profile with the extension, three wallets, coins on both sides
    cli.ok(&[
        "profile-new",
        "--name",
        "swap",
        "--network",
        "regtest",
        "--activation",
        "12",
    ]);
    let op = cli.ok(&["wallet-new", "--name", "operator"]);
    let vault = hex::encode(script_of(field(&op, "funding address:")).as_bytes());
    let written = cli.ok(&[
        "profile-new",
        "--name",
        "swap",
        "--network",
        "regtest",
        "--activation",
        "12",
        "--vault-script",
        &vault,
        "--swap-insecure",
        "--htlc-scheme",
        "shrincs",
    ]);
    assert!(
        written.contains("\"swap\"") && written.contains("\"htlc_scheme\": \"shrincs\""),
        "{written}"
    );
    cli.fails(
        &[
            "profile-new",
            "--name",
            "swap",
            "--network",
            "regtest",
            "--activation",
            "12",
            "--htlc-scheme",
            "shrincs",
        ],
        "needs the swap extension",
    );
    // plaintext, so that the test can read its swap records below
    let alice = cli.ok(&["wallet-new", "--name", "alice", "--no-encrypt"]);
    let alice_funding = field(&alice, "funding address:").to_string();
    assert!(
        cli.ok(&["address", "--name", "alice"])
            .contains("swap keys:        SHRINCS")
    );
    let lp = cli.ok(&["wallet-new", "--name", "lp"]);
    let lp_funding = field(&lp, "funding address:").to_string();
    shared.fund(&script_of(&alice_funding), 100_000);
    shared.fund(&script_of(&lp_funding), 100_000);
    shared.mine(1);
    cli.ok(&[
        "mint",
        "--name",
        "alice",
        "--amount",
        "5000",
        "--fee-rate",
        "1",
    ]);
    for i in 2..5 {
        shared.mine(i);
    }
    cli.ok(&["sync"]);
    assert_eq!(balance(&cli.ok(&["scan", "--name", "alice"])), 5000);

    // ---- swap out: alice (X) → lp (Y), completed ----
    let t = tip(&shared);
    cli.fails(
        &[
            "swap",
            "offer",
            "--name",
            "alice",
            "--v-sh",
            "2000",
            "--v-btc",
            "10000",
            "--t-refund",
            &(t + 5).to_string(),
            "--t-htlc",
            &(t + 1).to_string(),
            "--out",
            &p("bad.json"),
        ],
        "timeouts",
    );
    // a value that cannot pay the fixed spends at the agreed rate is no
    // agreement: only the stateless half could ever move the coin
    cli.fails(
        &[
            "swap",
            "offer",
            "--name",
            "alice",
            "--v-sh",
            "2000",
            "--v-btc",
            "600",
            "--t-refund",
            &(t + 40).to_string(),
            "--t-htlc",
            &(t + 20).to_string(),
            "--htlc-fee-rate",
            "2",
            "--out",
            &p("bad.json"),
        ],
        "cannot pay the HTLC's fixed spends at 2 sat/vB",
    );
    cli.ok(&[
        "swap",
        "offer",
        "--name",
        "alice",
        "--v-sh",
        "2000",
        "--v-btc",
        "10000",
        "--t-refund",
        &(t + 40).to_string(),
        "--t-htlc",
        &(t + 20).to_string(),
        "--htlc-fee-rate",
        "1",
        "--out",
        &p("offer1.json"),
    ]);
    let h1 = hash_of(&dir.join("offer1.json"));
    {
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("offer1.json")).unwrap())
                .unwrap();
        assert_eq!(v["htlc_scheme"], "shrincs");
        assert_eq!(
            v["htlc_fee_rate"], 1,
            "the agreement fixes both spends' fee"
        );
        assert_eq!(
            v["btc_pk_x"].as_str().unwrap().len(),
            96,
            "a 48-byte SHRINCS key"
        );
        // an offer from a deployment of the other scheme is refused
        let mut other = v.clone();
        other["htlc_scheme"] = serde_json::Value::Null;
        std::fs::write(p("other.json"), serde_json::to_string(&other).unwrap()).unwrap();
        cli.fails(
            &[
                "swap",
                "accept",
                "--name",
                "lp",
                "--in",
                &p("other.json"),
                "--out",
                &p("o.json"),
            ],
            "HTLC scheme is P2WSH, this deployment's is shrincs",
        );
        // and one that fixes no fee rate for the spends
        let mut nofee = v.clone();
        nofee.as_object_mut().unwrap().remove("htlc_fee_rate");
        std::fs::write(p("nofee.json"), serde_json::to_string(&nofee).unwrap()).unwrap();
        cli.fails(
            &[
                "swap",
                "accept",
                "--name",
                "lp",
                "--in",
                &p("nofee.json"),
                "--out",
                &p("o.json"),
            ],
            "fixes the fee rate of both spends",
        );
    }
    cli.fails(
        &["swap", "lock", "--name", "alice", "--in", &p("offer1.json")],
        "not accepted",
    );
    cli.ok(&[
        "swap",
        "accept",
        "--name",
        "lp",
        "--in",
        &p("offer1.json"),
        "--out",
        &p("accept1.json"),
    ]);
    cli.fails(
        &[
            "swap",
            "accept",
            "--name",
            "lp",
            "--in",
            &p("offer1.json"),
            "--out",
            &p("x.json"),
        ],
        "already has swap",
    );
    cli.fails(
        &["htlc", "fund", "--name", "lp", "--hash", &h1],
        "check the locked note first",
    );
    cli.fails(
        &["swap", "check", "--name", "lp", "--hash", &h1],
        "no locked note",
    );
    let locked = cli.ok(&[
        "swap",
        "lock",
        "--name",
        "alice",
        "--in",
        &p("accept1.json"),
        "--fee-rate",
        "1",
    ]);
    assert!(
        locked.contains("broadcast") && locked.contains("locked 2000 sat"),
        "{locked}"
    );
    shared.mine(5);
    cli.ok(&["sync"]);
    // the lock is at the tip: not yet k_min deep
    cli.fails(
        &["swap", "check", "--name", "lp", "--hash", &h1],
        "not yet 1 blocks below the tip",
    );
    shared.mine(50);
    cli.ok(&["sync"]);
    assert_eq!(
        balance(&cli.ok(&["scan", "--name", "alice"])),
        3000,
        "the change; the lock is not alice's"
    );
    let lp_scan = cli.ok(&["scan", "--name", "lp"]);
    assert_eq!(balance(&lp_scan), 0, "a locked note is not plain balance");
    assert!(lp_scan.contains("hash-locked 2000 sat"), "{lp_scan}");
    assert!(
        cli.ok(&["swap", "check", "--name", "lp", "--hash", &h1])
            .contains("fund the HTLC")
    );
    let funded = cli.ok(&[
        "htlc",
        "fund",
        "--name",
        "lp",
        "--hash",
        &h1,
        "--fee-rate",
        "1",
    ]);
    let outpoint = funded
        .lines()
        .find(|l| l.starts_with("HTLC funded"))
        .unwrap()
        .split(" at ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert!(outpoint.contains(':'), "{funded}");
    // the timeout (20 blocks on) leaves the leaf's claim room to wait for
    // the anchor depth: no warning
    assert!(!funded.contains("WARNING"), "{funded}");
    shared.mine(6);
    let htlc_addr = cli.ok(&["htlc", "address", "--name", "lp", "--hash", &h1]);
    let htlc_script = script_of(htlc_addr.lines().next().unwrap().trim());
    assert!(
        htlc_addr.starts_with("bcrt1z"),
        "a P2MR address: {htlc_addr}"
    );
    assert!(
        htlc_addr.contains("claim leaf:  a820") && htlc_addr.contains("refund leaf: "),
        "{htlc_addr}"
    );
    assert_eq!(htlc_script.as_bytes()[..2], [0x52, 0x20]);
    assert_eq!(shared.utxos(&htlc_script).len(), 1);
    // lp cannot claim before the preimage is on chain
    cli.fails(
        &["swap", "claim", "--name", "lp", "--hash", &h1],
        "has not been claimed yet",
    );
    cli.fails(
        &[
            "swap",
            "claim",
            "--name",
            "lp",
            "--hash",
            &h1,
            "--secret",
            &"11".repeat(32),
        ],
        "does not hash",
    );
    // alice claims the HTLC, revealing the secret. The stateful spend is
    // the fixed one: the agreement's fee rate, to the wallet's first
    // receive address; another rate is a child's or the stateless half's
    cli.fails(
        &[
            "htlc",
            "claim",
            "--name",
            "alice",
            "--hash",
            &h1,
            "--outpoint",
            &outpoint,
            "--fee-rate",
            "3",
        ],
        "pays the agreement's fee rate, 1 sat/vB, not 3",
    );
    // one block deep, the funding can still be replaced by a reorg, and
    // the replacement would be a second message for the one leaf: the leaf
    // waits for the anchor depth (3), the stateless half would sign now
    cli.fails(
        &[
            "htlc",
            "claim",
            "--name",
            "alice",
            "--hash",
            &h1,
            "--outpoint",
            &outpoint,
            "--fee-rate",
            "1",
        ],
        "deep; the key's one leaf waits for the anchor depth, 3",
    );
    shared.mine(61);
    shared.mine(62);
    cli.fails(
        &[
            "htlc",
            "claim",
            "--name",
            "alice",
            "--hash",
            &h1,
            "--outpoint",
            &format!("{}:0", "aa".repeat(32)),
        ],
        "not an unspent output",
    );
    let claimed = cli.ok(&[
        "htlc",
        "claim",
        "--name",
        "alice",
        "--hash",
        &h1,
        "--outpoint",
        &outpoint,
        "--fee-rate",
        "1",
    ]);
    assert!(
        claimed.contains("preimage is now on chain") && !claimed.contains("stateless"),
        "{claimed}"
    );
    shared.mine(7);
    assert!(shared.utxos(&htlc_script).is_empty());
    // the claim's fee is the P2MR witness's: a 548-byte signature, the
    // secret, the leaf and the control block, 259 vB at 1 sat/vB; the
    // coin is at the wallet's first receive address, as in every copy of
    // the wallet
    assert!(
        shared
            .utxos(&script_of(&alice_funding))
            .iter()
            .any(|(_, v, _)| *v == 10_000 - 259),
        "{:?}",
        shared.utxos(&script_of(&alice_funding))
    );
    // the record keeps no counter: the agreement's fee rate and the height
    // the wallet first saw the swap at are all the key's rule needs
    {
        let w: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("wallets").join("alice.json")).unwrap(),
        )
        .unwrap();
        let rec = w["swaps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["hash"] == h1.as_str())
            .unwrap();
        assert!(rec.get("htlc_sigs").is_none(), "{rec}");
        assert_eq!(rec["htlc_fee_rate"], 1, "{rec}");
        // the key's path carries the record's random value (#69)
        assert_eq!(
            rec["htlc_key_salt"].as_str().map(str::len),
            Some(64),
            "{rec}"
        );
        assert!(rec["since"].as_u64().is_some(), "{rec}");
        // and what the leaf signed, written before the signature: the
        // output and the message; the leaf signs nothing else from now on
        assert_eq!(rec["htlc_leaf0"]["outpoint"], outpoint.as_str(), "{rec}");
        assert_eq!(rec["htlc_leaf0"]["message"].as_str().unwrap().len(), 64);
        // and in the leaf file of its own, which no other command writes
        let leaves: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("wallets").join("alice.htlc-pq.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            leaves[h1.as_str()]["outpoint"],
            outpoint.as_str(),
            "{leaves}"
        );
    }
    // lp reads the preimage from the chain and claims the note
    cli.ok(&["sync"]);
    let claimed = cli.ok(&[
        "swap",
        "claim",
        "--name",
        "lp",
        "--hash",
        &h1,
        "--fee-rate",
        "1",
    ]);
    assert!(
        claimed.contains("preimage revealed") && claimed.contains("broadcast"),
        "{claimed}"
    );
    shared.mine(8);
    let synced = cli.ok(&["sync"]);
    assert!(synced.contains("accepted: 1"), "{synced}");
    assert_eq!(balance(&cli.ok(&["scan", "--name", "lp"])), 2000);
    // alice's refund is now impossible, and says why
    for i in 9..60 {
        shared.mine(i);
    }
    cli.ok(&["sync"]);
    cli.fails(
        &["swap", "refund", "--name", "alice", "--hash", &h1],
        "already claimed",
    );
    let list = cli.ok(&["swap", "list", "--name", "lp"]);
    assert!(list.contains("role y claimed"), "{list}");

    // ---- second swap: nobody claims, both sides refund ----
    let t = tip(&shared);
    cli.ok(&[
        "swap",
        "offer",
        "--name",
        "alice",
        "--v-sh",
        "1000",
        "--v-btc",
        "8000",
        "--t-refund",
        &(t + 16).to_string(),
        "--t-htlc",
        &(t + 6).to_string(),
        "--htlc-fee-rate",
        "1",
        "--out",
        &p("offer2.json"),
    ]);
    let h2 = hash_of(&dir.join("offer2.json"));
    cli.ok(&[
        "swap",
        "accept",
        "--name",
        "lp",
        "--in",
        &p("offer2.json"),
        "--out",
        &p("accept2.json"),
    ]);
    cli.ok(&[
        "swap",
        "lock",
        "--name",
        "alice",
        "--in",
        &p("accept2.json"),
        "--fee-rate",
        "1",
    ]);
    shared.mine(100);
    shared.mine(150);
    cli.ok(&["sync"]);
    cli.ok(&["swap", "check", "--name", "lp", "--hash", &h2]);
    let funded = cli.ok(&[
        "htlc",
        "fund",
        "--name",
        "lp",
        "--hash",
        &h2,
        "--fee-rate",
        "1",
    ]);
    assert!(funded.contains("HTLC funded"), "{funded}");
    // the timeout is 6 blocks on and the leaf's claim would wait for the
    // anchor depth (3) after the funding's block: the funder is warned
    assert!(
        funded.contains("WARNING: the HTLC's timeout") && funded.contains("stateless half"),
        "{funded}"
    );
    shared.mine(101);
    // too early for either refund
    cli.fails(
        &["swap", "refund", "--name", "alice", "--hash", &h2],
        "wait for height",
    );
    while tip(&shared) < t + 6 {
        shared.mine(102);
    }
    cli.ok(&["sync"]);
    // a second output to the HTLC's script (anyone can pay one): two
    // messages for one key, so the refund takes the key's stateless half
    // (5 777 bytes, about 1 550 vB) and the leaf stays unused
    let htlc2_addr = cli.ok(&["htlc", "address", "--name", "lp", "--hash", &h2]);
    let htlc2_script = script_of(htlc2_addr.lines().next().unwrap().trim());
    // the stateless refund's size, from the refund leaf the command prints
    // (its length follows the timeout's push): the witness is the count,
    // the signature, the leaf and the control block, each with its length
    let refund_leaf_len = htlc2_addr
        .lines()
        .find_map(|l| l.strip_prefix("refund leaf: "))
        .map(|h| h.trim().len() / 2)
        .unwrap();
    let witness = 1 + (3 + 5_777) + (1 + refund_leaf_len) + (1 + 33);
    let refund_vbytes = 41 + 10 + 31 + (witness as u64 + 2).div_ceil(4);
    shared.fund(&htlc2_script, 600);
    shared.mine(106);
    let refunded = cli.ok(&[
        "htlc",
        "refund",
        "--name",
        "lp",
        "--hash",
        &h2,
        "--fee-rate",
        "1",
    ]);
    assert!(
        refunded.contains("HTLC refunded") && refunded.contains("2 outputs to the HTLC's script"),
        "{refunded}"
    );
    // "HTLC refunded in <txid> (<sat> sat to <address>)": the refund, less
    // the stateless witness's fee (about 1 550 vB at 1 sat/vB), at the
    // wallet's first receive address
    let inside = refunded
        .split_once('(')
        .and_then(|(_, r)| r.split_once(')'))
        .map(|(x, _)| x)
        .unwrap_or_default();
    let (sats, to) = inside
        .split_once(" sat to ")
        .unwrap_or_else(|| panic!("{refunded}"));
    let sats: u64 = sats.trim().parse().unwrap();
    assert_eq!(sats, 8_000 - refund_vbytes, "{refunded}");
    assert!((1_549..=1_552).contains(&refund_vbytes), "{refund_vbytes}");
    assert_eq!(script_of(to.trim()), script_of(&lp_funding));
    shared.mine(103);
    assert!(
        shared
            .utxos(&script_of(to.trim()))
            .iter()
            .any(|(_, v, _)| *v == sats),
        "{refunded}"
    );
    // alice refunds the note once her anchor reaches t_refund
    while tip(&shared) < t + 16 + 3 {
        shared.mine(104);
    }
    cli.ok(&["sync"]);
    let before = balance(&cli.ok(&["scan", "--name", "alice"]));
    let refund = cli.ok(&[
        "swap",
        "refund",
        "--name",
        "alice",
        "--hash",
        &h2,
        "--fee-rate",
        "1",
    ]);
    assert!(refund.contains("refund of 1000 sat published"), "{refund}");
    shared.mine(105);
    let synced = cli.ok(&["sync"]);
    assert!(synced.contains("accepted: 1"), "{synced}");
    assert_eq!(
        balance(&cli.ok(&["scan", "--name", "alice"])),
        before + 1000
    );
    // lp's note claim is impossible now (the note is spent)
    cli.fails(
        &[
            "swap",
            "claim",
            "--name",
            "lp",
            "--hash",
            &h2,
            "--secret",
            &"22".repeat(32),
        ],
        "does not hash",
    );
    let list = cli.ok(&["swap", "list", "--name", "alice"]);
    assert!(
        list.contains("role x refunded") && list.contains("role x htlc-claimed"),
        "{list}"
    );

    // ---- third swap: the leaf's wait against the timeout, an output paid
    // before either party's reading, the leaf's record in its own file,
    // the reading kept (#69, point 2) ----
    let t3 = tip(&shared);
    cli.ok(&[
        "swap",
        "offer",
        "--name",
        "alice",
        "--v-sh",
        "1000",
        "--v-btc",
        "8000",
        "--t-refund",
        &(t3 + 40).to_string(),
        "--t-htlc",
        &(t3 + 20).to_string(),
        "--htlc-fee-rate",
        "1",
        "--out",
        &p("offer3.json"),
    ]);
    let h3 = hash_of(&dir.join("offer3.json"));
    cli.ok(&[
        "swap",
        "accept",
        "--name",
        "lp",
        "--in",
        &p("offer3.json"),
        "--out",
        &p("accept3.json"),
    ]);
    // anyone can pay the HTLC's script: an output of the agreed value
    // lands before alice's lock and lp's check, outside both readings
    let htlc3_addr = cli.ok(&["htlc", "address", "--name", "lp", "--hash", &h3]);
    let htlc3_script = script_of(htlc3_addr.lines().next().unwrap().trim());
    let early = format!("{}:0", shared.fund(&htlc3_script, 8000));
    shared.mine(300);
    shared.mine(301);
    cli.ok(&["sync"]);
    cli.ok(&[
        "swap",
        "lock",
        "--name",
        "alice",
        "--in",
        &p("accept3.json"),
        "--fee-rate",
        "1",
    ]);
    shared.mine(302);
    // the funding comes late: a claim under the leaf would have to wait
    // for the anchor depth past the timeout
    while tip(&shared) < t3 + 18 {
        shared.mine(303);
    }
    cli.ok(&["sync"]);
    cli.ok(&["swap", "check", "--name", "lp", "--hash", &h3]);
    let funded = cli.ok(&[
        "htlc",
        "fund",
        "--name",
        "lp",
        "--hash",
        &h3,
        "--fee-rate",
        "1",
    ]);
    assert!(
        funded.contains("HTLC funded") && funded.contains("WARNING: the HTLC's timeout"),
        "{funded}"
    );
    let outpoint3 = funded_outpoint(&funded);
    // not in a block yet: alice's reading shows no confirmed output (the
    // early one is from before she saw the swap)
    cli.fails(
        &[
            "htlc",
            "claim",
            "--name",
            "alice",
            "--hash",
            &h3,
            "--outpoint",
            &outpoint3,
            "--fee-rate",
            "1",
        ],
        "no confirmed output to the HTLC since height",
    );
    shared.mine(304);
    // one block deep, and the wait for the anchor depth would end at or
    // past the timeout, when the refund path opens
    cli.fails(
        &[
            "htlc",
            "claim",
            "--name",
            "alice",
            "--hash",
            &h3,
            "--outpoint",
            &outpoint3,
            "--fee-rate",
            "1",
        ],
        "not before the HTLC's timeout",
    );
    // the early output is unspent at the address, but not the one output
    // alice's reading shows
    cli.fails(
        &[
            "htlc",
            "claim",
            "--name",
            "alice",
            "--hash",
            &h3,
            "--outpoint",
            &early,
            "--fee-rate",
            "1",
        ],
        "the chain's one output to the HTLC is",
    );
    // the stateless half signs it now
    let claimed = cli.ok(&[
        "htlc",
        "claim",
        "--name",
        "alice",
        "--hash",
        &h3,
        "--outpoint",
        &early,
        "--fee-rate",
        "1",
        "--stateless",
    ]);
    assert!(
        claimed.contains("preimage is now on chain") && claimed.contains("stateless half"),
        "{claimed}"
    );
    shared.mine(305);
    // lp's refund of its own funding, from the timeout on, is the leaf's:
    // the one output since lp's check, buried. The leaf's record lives in
    // a file beside the wallet; a foreign record there for this swap means
    // the leaf signed something else, and the spend refuses
    while tip(&shared) < t3 + 22 {
        shared.mine(306);
    }
    cli.ok(&["sync"]);
    let lp_leaves = dir.join("wallets").join("lp.htlc-pq.json");
    assert!(!lp_leaves.exists(), "lp's leaves signed nothing yet");
    std::fs::write(
        &lp_leaves,
        serde_json::json!({ h3.as_str(): { "outpoint": outpoint3, "message": "cc".repeat(32) } })
            .to_string(),
    )
    .unwrap();
    cli.fails(
        &[
            "htlc",
            "refund",
            "--name",
            "lp",
            "--hash",
            &h3,
            "--fee-rate",
            "1",
        ],
        "signed another message over",
    );
    std::fs::remove_file(&lp_leaves).unwrap();
    let refunded = cli.ok(&[
        "htlc",
        "refund",
        "--name",
        "lp",
        "--hash",
        &h3,
        "--fee-rate",
        "1",
    ]);
    assert!(
        refunded.contains("HTLC refunded") && !refunded.contains("stateless"),
        "{refunded}"
    );
    let leaves: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&lp_leaves).unwrap()).unwrap();
    assert_eq!(
        leaves[h3.as_str()]["outpoint"],
        outpoint3.as_str(),
        "{leaves}"
    );
    let rec = swap_record(&dir, "lp", &h3);
    assert_eq!(rec["htlc_leaf0"]["outpoint"], outpoint3.as_str(), "{rec}");
    // the reading kept: through the last block buried by the anchor depth
    // (3), the one output among them
    let through = rec["htlc_scan"]["through"].as_u64().unwrap();
    assert_eq!(through, u64::from(tip(&shared) + 1 - 3), "{rec}");
    assert_eq!(
        rec["htlc_scan"]["outputs"].as_array().unwrap().len(),
        1,
        "{rec}"
    );
    shared.mine(307);
    assert!(shared.utxos(&htlc3_script).is_empty());
}
