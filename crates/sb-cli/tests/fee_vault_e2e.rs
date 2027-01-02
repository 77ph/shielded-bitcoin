//! The fee vault (`docs/FEE-VAULT.md`) end to end on the fake node: a
//! deposit, draws for a transfer and a withdraw, every refusal of the
//! rule, a restart with a pending draw (I3), the operator's backing guard
//! (I2), a top-up and a reclaim, a reclaim paid through another carrier,
//! a carrier mined after its anchor left the window (#87).

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use bitcoin::ScriptBuf;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use sb_indexer::chain::fake::{FakeHttp, Shared};
use sb_indexer::chain::mock::MockChain;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

struct Cli {
    data: PathBuf,
    profile: PathBuf,
    chain: String,
}

impl Cli {
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sb"));
        c.arg("--profile")
            .arg(&self.profile)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--chain")
            .arg(&self.chain)
            .arg("--passphrase-file")
            .arg(self.data.join("pass"))
            .args(args);
        c
    }

    fn run(&self, args: &[&str]) -> (bool, String) {
        let out = self.command(args).output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    /// Run with `input` on stdin (the backing guard's confirmation).
    fn run_with_stdin(&self, args: &[&str], input: &str) -> (bool, String) {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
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

fn outbox_label(text: &str) -> String {
    let path = field(text, "envelope (");
    Path::new(path)
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

/// `(charged N sat, credit left M sat)` from a draw's output.
fn charged(text: &str) -> (u64, u64) {
    let line = text
        .lines()
        .find(|l| l.contains("charged "))
        .unwrap_or_else(|| panic!("no charge line in:\n{text}"));
    let after = |marker: &str| -> u64 {
        line.split(marker)
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    (after("charged "), after("credit left "))
}

struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start a vault on `cli`'s data directory; returns the process and its URL.
/// `stop_vault` ends it gracefully (a killed process flushes nothing,
/// neither its ledger writes in flight nor its coverage data).
fn start_vault(cli: &Cli) -> (KillOnDrop, String) {
    let stop = cli.data.join("vault.stop");
    let _ = std::fs::remove_file(&stop);
    let server = cli
        .command(&[
            "fee-vault",
            "serve",
            "--name",
            "vault",
            "--listen",
            "127.0.0.1:0",
            "--fee-rate",
            "1",
            "--margin",
            "10",
            "--sync-interval",
            "0",
            // a release build posts faster than the per-address limit
            "--max-checks-per-minute",
            "1000",
            "--stop-file",
            stop.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut server = KillOnDrop(server);
    let url = {
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(server.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let start = line.find("http://").unwrap();
        line[start..].split_whitespace().next().unwrap().to_string()
    };
    (server, url)
}

fn get(url: &str) -> Value {
    ureq::get(url).call().unwrap().into_json().unwrap()
}

/// Ask the vault to stop (the stop file, then one request so that it
/// looks) and wait for the process to exit on its own.
fn stop_vault(cli: &Cli, mut server: KillOnDrop, url: &str) {
    std::fs::write(cli.data.join("vault.stop"), b"stop").unwrap();
    let _ = ureq::get(&format!("{url}/info")).call();
    let status = server.0.wait().unwrap();
    assert!(status.success(), "vault exited with {status}");
    std::mem::forget(server);
}

fn post(url: &str, body: &Value) -> (u16, Value) {
    match ureq::post(url).send_json(body) {
        Ok(r) => (200, r.into_json().unwrap()),
        Err(ureq::Error::Status(c, r)) => (c, r.into_json().unwrap_or(Value::Null)),
        Err(e) => panic!("{e}"),
    }
}

/// BIP 340 tagged hash and the draw message of FEE-VAULT.md §3, written
/// here independently of the implementation.
fn tagged(tag: &str, msg: &[u8]) -> [u8; 32] {
    let t: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().into()
}

fn draw_message(name: &str, h_body: &[u8; 32], max_fee: u64, memo: &[u8]) -> [u8; 32] {
    let mut m = Vec::new();
    m.extend_from_slice(&(name.len() as u16).to_le_bytes());
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(h_body);
    m.extend_from_slice(&max_fee.to_le_bytes());
    m.extend_from_slice(&(memo.len() as u16).to_le_bytes());
    m.extend_from_slice(memo);
    tagged("sb/v1/feeauth/draw", &m)
}

#[test]
fn fee_vault_end_to_end() {
    let tmp = common::TempDir::new("fee-vault-e2e");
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
    let mut salt = 100u32;
    let mut mine = |n: u32| {
        for _ in 0..n {
            salt += 1;
            shared.mine(salt);
        }
    };

    // profile with a dev boundary (for the withdraw), wallets, coins
    cli.ok(&[
        "profile-new",
        "--name",
        "fv",
        "--network",
        "regtest",
        "--activation",
        "12",
    ]);
    let op = cli.ok(&["wallet-new", "--name", "operator"]);
    let op_shielded = field(&op, "shielded address:").to_string();
    let op_funding = field(&op, "funding address:").to_string();
    cli.ok(&[
        "profile-new",
        "--name",
        "fv",
        "--network",
        "regtest",
        "--activation",
        "12",
        "--vault-script",
        &hex::encode(script_of(&op_funding).as_bytes()),
        "--operator-address",
        &op_shielded,
    ]);
    let alice = cli.ok(&["wallet-new", "--name", "alice"]);
    let alice_funding = field(&alice, "funding address:").to_string();
    let bob = cli.ok(&["wallet-new", "--name", "bob"]);
    let bob_shielded = field(&bob, "shielded address:").to_string();
    let bob_funding = field(&bob, "funding address:").to_string();
    // the vault: its own wallet and data directory, the same profile
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    std::fs::write(vault_dir.join("pass"), "vault pw\n").unwrap();
    let vault_cli = Cli {
        data: vault_dir.clone(),
        profile: cli.profile.clone(),
        chain: cli.chain.clone(),
    };
    let vault_wallet = vault_cli.ok(&["wallet-new", "--name", "vault"]);
    let vault_funding = field(&vault_wallet, "funding address:").to_string();
    shared.fund(&script_of(&alice_funding), 300_000);
    shared.fund(&script_of(&vault_funding), 300_000);
    mine(1);
    cli.ok(&[
        "mint",
        "--name",
        "alice",
        "--amount",
        "20000",
        "--fee-rate",
        "1",
    ]);
    mine(3);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    assert_eq!(balance(&cli.ok(&["scan", "--name", "alice"])), 20000);

    // the vault comes up
    let (server, url) = start_vault(&vault_cli);
    let info = get(&format!("{url}/info"));
    assert_eq!(info["deployment"], "fv");
    assert_eq!(info["margin"], 10);
    assert_eq!(info["min_depth"], 1);
    assert_eq!(info["carrier"], "opreturn");
    let est_transfer = info["fee_estimate"]["transfer"].as_u64().unwrap();
    let est_withdraw = info["fee_estimate"]["withdraw"].as_u64().unwrap();
    assert!(est_transfer > 800 && est_transfer < 900, "{info}");
    assert!(est_withdraw > est_transfer, "{info}");
    let deposit_address = info["deposit_address"].as_str().unwrap().to_string();
    assert!(deposit_address.starts_with("rsb1"), "{deposit_address}");

    // no deposit yet: the client does not even ask
    cli.fails(
        &[
            "send",
            "--name",
            "alice",
            "--to",
            &bob_shielded,
            "--amount",
            "1000",
            "--fee-rate",
            "1",
            "--fee-vault",
            &url,
        ],
        "no deposit at",
    );
    cli.ok(&["unlock", "--name", "alice"]);

    // 1. the deposit: an ordinary transfer to the vault's address
    let dep = cli.ok(&[
        "fee-vault",
        "deposit",
        "--name",
        "alice",
        "--vault",
        &url,
        "--amount",
        "2500",
        "--fee-rate",
        "1",
    ]);
    assert!(dep.contains("deposit of 2500 sat"), "{dep}");
    let dep_label = outbox_label(&dep);
    assert_eq!(shared.mempool.lock().unwrap().len(), 1);
    // not settled: in the mempool, then one block deep (min_depth 1 means
    // a block below the tip)
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(acc.contains("credit 0"), "{acc}");
    mine(1);
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(
        acc.contains("unsettled 2500") && acc.contains("credit 0"),
        "{acc}"
    );
    mine(3);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(
        acc.contains("deposited 2500") && acc.contains("credit 2500"),
        "{acc}"
    );
    // 2. refusals before any charge
    let dep_hex =
        std::fs::read_to_string(dir.join("outbox").join(format!("{dep_label}.hex"))).unwrap();
    let secp = Secp256k1::new();
    let stranger = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[7u8; 32]).unwrap());
    let stranger_pk = stranger.x_only_public_key().0.serialize();
    // R1: a bad signature under a well-formed key
    let (code, body) = post(
        &format!("{url}/draw"),
        &json!({"envelope": dep_hex.trim(), "key": hex::encode(stranger_pk), "max_fee": 5000, "sig": "00".repeat(64)}),
    );
    assert_eq!(code, 400, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("bad signature"),
        "{body}"
    );
    // R2: a valid signature under a key nobody deposited for
    let profile: Value =
        serde_json::from_str(&std::fs::read_to_string(&cli.profile).unwrap()).unwrap();
    let const_salt: [u8; 32] = hex::decode(profile["const_salt"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let envelope = hex::decode(dep_hex.trim()).unwrap();
    let h_body = sb_primitives::encoding::fr_to_bytes(&sb_core::envelope::h_body(
        &const_salt,
        &envelope[..sb_core::envelope::BODY_LEN],
    ));
    let m = draw_message("fv", &h_body, 5000, &[]);
    let sig = secp
        .sign_schnorr(&Message::from_digest(m), &stranger)
        .serialize();
    let (code, body) = post(
        &format!("{url}/draw"),
        &json!({"envelope": dep_hex.trim(), "key": hex::encode(stranger_pk), "max_fee": 5000, "sig": hex::encode(sig)}),
    );
    assert_eq!(code, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("no deposit for this key"),
        "{body}"
    );
    // a mint is not a transfer
    let (code, body) = post(
        &format!("{url}/draw"),
        &json!({"envelope": "00", "key": hex::encode(stranger_pk), "max_fee": 1, "sig": hex::encode(sig)}),
    );
    assert_eq!(code, 400);
    assert!(
        body["error"].as_str().unwrap().contains("malformed"),
        "{body}"
    );
    // the scheme is named: one the vault does not know is refused by
    // name, before the signature is looked at; a BIP 340 key of the wrong
    // length is refused by length; `/credit` names a key the same way
    let (code, body) = post(
        &format!("{url}/draw"),
        &json!({"envelope": dep_hex.trim(), "scheme": "shrincs", "key": hex::encode([3u8; 48]), "max_fee": 5000, "sig": hex::encode(sig)}),
    );
    assert_eq!(code, 400, "{body}");
    let e = body["error"].as_str().unwrap();
    assert!(
        e.contains("unknown signature scheme \"shrincs\"") && e.contains("bip340"),
        "{body}"
    );
    let (code, body) = post(
        &format!("{url}/draw"),
        &json!({"envelope": dep_hex.trim(), "scheme": "bip340", "key": hex::encode(&stranger_pk[..31]), "max_fee": 5000, "sig": hex::encode(sig)}),
    );
    assert_eq!(code, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("32 hex bytes expected"),
        "{body}"
    );
    let unknown =
        match ureq::get(&format!("{url}/credit/shrincs:{}", hex::encode([3u8; 48]))).call() {
            Err(ureq::Error::Status(400, r)) => r.into_json::<Value>().unwrap(),
            other => panic!("a credit under an unknown scheme answered {other:?}"),
        };
    assert!(
        unknown["error"]
            .as_str()
            .unwrap()
            .contains("unknown signature scheme"),
        "{unknown}"
    );
    // the vault reads a body the relayer would refuse: a signature of
    // 6 000 bytes (a hash-based scheme's size) in hex, judged on its
    // content, not its length
    let (code, body) = post(
        &format!("{url}/draw"),
        &json!({"envelope": dep_hex.trim(), "key": hex::encode(stranger_pk), "max_fee": 5000, "sig": "00".repeat(6000)}),
    );
    assert_eq!(code, 400, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("bad signature"),
        "{body}"
    );
    // R4: a ceiling below the fee
    cli.fails(
        &[
            "send",
            "--name",
            "alice",
            "--to",
            &bob_shielded,
            "--amount",
            "1000",
            "--fee-rate",
            "1",
            "--fee-vault",
            &url,
            "--max-fee",
            "1",
        ],
        "exceeds max_fee 1",
    );
    cli.ok(&["unlock", "--name", "alice"]);

    // 3. a transfer drawn from the credit
    let sent = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "1000",
        "--fee-rate",
        "1",
        "--fee-vault",
        &url,
    ]);
    assert!(sent.contains("published by the fee vault"), "{sent}");
    let (fee1, left1) = charged(&sent);
    assert_eq!(fee1, est_transfer, "{sent}");
    assert_eq!(left1, 2500 - fee1);
    let sent_label = outbox_label(&sent);
    cli.fails(
        &[
            "publish",
            &sent_label,
            "--name",
            "alice",
            "--fee-vault",
            &url,
            "--max-fee",
            "5000",
        ],
        "already published",
    );
    assert_eq!(shared.mempool.lock().unwrap().len(), 1);
    mine(3);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    assert_eq!(balance(&cli.ok(&["scan", "--name", "bob"])), 1000);
    let ledger: Value = serde_json::from_str(
        &std::fs::read_to_string(vault_dir.join("fee-vault-vault.json")).unwrap(),
    )
    .unwrap();
    let account = ledger["accounts"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(account["released"], fee1);
    assert_eq!(account["draws"].as_array().unwrap().len(), 1);

    // 4. a withdraw drawn from the credit, left in the mempool; then the
    //    vault restarts with it pending (I3)
    let wd = cli.ok(&[
        "withdraw",
        "--name",
        "alice",
        "--amount",
        "2000",
        "--to",
        &bob_funding,
        "--fee-rate",
        "1",
        "--fee-vault",
        &url,
    ]);
    assert!(wd.contains("published by the fee vault"), "{wd}");
    let (fee2, left2) = charged(&wd);
    // a burn envelope is 43 bytes longer than a transfer's; the estimate is
    // for exactly that carrier
    assert!(fee2 > fee1 && fee2 <= est_withdraw, "{wd}");
    assert_eq!(left2, left1 - fee2);
    let wd_label = outbox_label(&wd);
    assert_eq!(shared.mempool.lock().unwrap().len(), 1);
    stop_vault(&vault_cli, server, &url);
    let (server, url) = start_vault(&vault_cli);
    // the pending draw was re-broadcast (the node already had it) and is
    // still pending: the same envelope is not charged again
    assert_eq!(shared.mempool.lock().unwrap().len(), 1);
    cli.fails(
        &[
            "publish",
            &wd_label,
            "--name",
            "alice",
            "--fee-vault",
            &url,
            "--max-fee",
            "5000",
        ],
        "already published",
    );
    let (_, left_now) = {
        let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
        assert!(acc.contains(&format!("credit {left2}")), "{acc}");
        (0, left2)
    };
    mine(3);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));

    // 5. R4 on the vault's side: credit below the fee (the client's own
    //    pre-check is skipped when --max-fee is explicit)
    assert!(
        left_now < est_transfer,
        "credit {left_now} should be below one fee"
    );
    let nb = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "500",
        "--fee-rate",
        "1",
        "--no-broadcast",
    ]);
    let nb_label = outbox_label(&nb);
    cli.fails(
        &[
            "publish",
            &nb_label,
            "--name",
            "alice",
            "--fee-vault",
            &url,
            "--max-fee",
            "5000",
        ],
        "insufficient credit",
    );
    cli.fails(
        &["publish", &nb_label, "--name", "alice", "--fee-vault", &url],
        "below the estimated fee",
    );
    cli.ok(&["unlock", "--name", "alice"]);
    // a remainder below the reclaim fee cannot be reclaimed on its own
    cli.fails(
        &["fee-vault", "reclaim", "--name", "alice", "--vault", &url],
        "does not cover the reclaim fee",
    );

    // 6. the operator's backing guard (I2): the vault wallet holds the
    //    2500-sat deposit note, outstanding credit is what is left of it
    stop_vault(&vault_cli, server, &url);
    let status = vault_cli.ok(&["fee-vault", "status", "--name", "vault"]);
    assert!(
        status.contains(&format!("outstanding credit (upper bound): {left_now} sat")),
        "{status}"
    );
    assert!(status.contains("backing: ok"), "{status}");
    vault_cli.fails(
        &[
            "send",
            "--name",
            "vault",
            "--to",
            &bob_shielded,
            "--amount",
            "2400",
            "--no-broadcast",
        ],
        "under-back",
    );
    let (ok, text) = vault_cli.run_with_stdin(
        &[
            "send",
            "--name",
            "vault",
            "--to",
            &bob_shielded,
            "--amount",
            "2400",
            "--no-broadcast",
            "--force",
        ],
        "no\n",
    );
    assert!(!ok && text.contains("not confirmed"), "{text}");
    let short = left_now - (2500 - 2400);
    let (ok, text) = vault_cli.run_with_stdin(
        &[
            "send",
            "--name",
            "vault",
            "--to",
            &bob_shielded,
            "--amount",
            "2400",
            "--no-broadcast",
            "--force",
        ],
        &format!("under-back {short}\n"),
    );
    assert!(ok, "{text}");
    vault_cli.ok(&["unlock", "--name", "vault"]);
    // spending within the bound needs no confirmation
    vault_cli.ok(&[
        "send",
        "--name",
        "vault",
        "--to",
        &bob_shielded,
        "--amount",
        "100",
        "--no-broadcast",
    ]);
    vault_cli.ok(&["unlock", "--name", "vault"]);

    // 7. top-up under the same key, then reclaim everything
    let (server, url) = start_vault(&vault_cli);
    let top = cli.ok(&[
        "fee-vault",
        "deposit",
        "--name",
        "alice",
        "--vault",
        &url,
        "--amount",
        "2000",
        "--fee-rate",
        "1",
        "--index",
        "0",
    ]);
    assert!(top.contains("key 0 ("), "{top}");
    mine(4);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(
        acc.contains(&format!("credit {}", left_now + 2000)),
        "{acc}"
    );
    let before = balance(&cli.ok(&["scan", "--name", "alice"]));
    // the client's ceiling binds the reclaim's fee as it binds a draw's
    cli.fails(
        &[
            "fee-vault",
            "reclaim",
            "--name",
            "alice",
            "--vault",
            &url,
            "--max-fee",
            "1",
        ],
        "exceeds max_fee",
    );
    let rc = cli.ok(&["fee-vault", "reclaim", "--name", "alice", "--vault", &url]);
    assert!(rc.contains("reclaimed "), "{rc}");
    let paid: u64 = rc
        .split("reclaimed ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(paid, left_now + 2000 - est_transfer, "{rc}");
    // a second reclaim finds nothing
    cli.fails(
        &["fee-vault", "reclaim", "--name", "alice", "--vault", &url],
        "no deposit with credit",
    );
    assert_eq!(shared.mempool.lock().unwrap().len(), 1);
    mine(3);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    assert_eq!(
        balance(&cli.ok(&["scan", "--name", "alice"])),
        before + paid
    );
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(acc.contains("credit 0"), "{acc}");

    // 8. a reorganisation deeper than k_min removes the reclaim's block
    //    (and the two above it): the settled reclaim goes back to unsettled
    //    and is re-broadcast; its charge stands while the transfer can
    //    return, and the paid note is out of alice's wallet meanwhile
    let tip = shared.chain.lock().unwrap().height().unwrap();
    let saved: Vec<bitcoin::Block> = {
        let chain = shared.chain.lock().unwrap();
        let first = (tip - 3 + 1 - chain.start_height()) as usize;
        chain.blocks()[first..].to_vec()
    };
    shared.reorg(tip - 3, 900, 5);
    cli.ok(&["sync"]);
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(acc.contains("credit 0"), "the charge stands: {acc}");
    assert_eq!(balance(&cli.ok(&["scan", "--name", "alice"])), before);
    assert!(
        !shared.mempool.lock().unwrap().is_empty(),
        "the vault re-broadcast the reclaim"
    );
    // 9. A → B → A: the original branch returns, block by block with the
    //    same headers; the reclaim settles again and nothing is counted
    //    twice — the note is back and the credit stays consumed
    {
        let mut chain = shared.chain.lock().unwrap();
        chain.reorg_to(tip - 3);
        for b in &saved {
            let id = chain.push_block_salted(b.txdata[1..].to_vec(), b.header.nonce);
            assert_eq!(id.hash, b.block_hash(), "the same block again");
        }
    }
    shared.mempool.lock().unwrap().clear();
    cli.ok(&["sync"]);
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(acc.contains("credit 0"), "{acc}");
    assert_eq!(
        balance(&cli.ok(&["scan", "--name", "alice"])),
        before + paid
    );

    // 10. a draw whose carrier never confirms (dropped from the mempool, as
    //     a reorganisation drops it) and whose transfer alice then publishes
    //     herself: once that carrier is k_min deep the vault did not pay
    //     for the transfer and gives the charge back; the credit is then
    //     reclaimed so that the books close
    let top = cli.ok(&[
        "fee-vault",
        "deposit",
        "--name",
        "alice",
        "--vault",
        &url,
        "--amount",
        "2000",
        "--fee-rate",
        "1",
        "--index",
        "0",
    ]);
    assert!(top.contains("key 0 ("), "{top}");
    mine(2);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(acc.contains("credit 2000"), "{acc}");
    let sent = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "100",
        "--fee-rate",
        "1",
        "--fee-vault",
        &url,
    ]);
    assert!(sent.contains("published by the fee vault"), "{sent}");
    let (fee3, left3) = charged(&sent);
    assert_eq!(left3, 2000 - fee3, "{sent}");
    let own_label = outbox_label(&sent);
    shared.mempool.lock().unwrap().clear();
    let own = cli.ok(&["publish", &own_label, "--name", "alice", "--fee-rate", "1"]);
    assert!(!own.contains("fee vault"), "{own}");
    assert_eq!(shared.mempool.lock().unwrap().len(), 1);
    mine(2);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(
        acc.contains("credit 2000"),
        "the charge for a transfer the vault did not carry is given back: {acc}"
    );
    let rc = cli.ok(&["fee-vault", "reclaim", "--name", "alice", "--vault", &url]);
    assert!(
        rc.contains(&format!("reclaimed {} sat", 2000 - est_transfer)),
        "{rc}"
    );
    mine(2);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(acc.contains("credit 0"), "{acc}");

    // 11. a reclaim whose carrier is dropped from the mempool and whose
    //     envelope then reaches the chain in somebody else's transaction:
    //     the vault's notes went to alice all the same, so the reclaim is
    //     settled, not reverted (#87: a revert would give the credit back
    //     for a payment that was made, and alice would reclaim it twice)
    let top = cli.ok(&[
        "fee-vault",
        "deposit",
        "--name",
        "alice",
        "--vault",
        &url,
        "--amount",
        "2000",
        "--fee-rate",
        "1",
        "--index",
        "0",
    ]);
    assert!(top.contains("key 0 ("), "{top}");
    mine(2);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    let before = balance(&cli.ok(&["scan", "--name", "alice"]));
    let rc = cli.ok(&["fee-vault", "reclaim", "--name", "alice", "--vault", &url]);
    assert!(
        rc.contains(&format!("reclaimed {} sat", 2000 - est_transfer)),
        "{rc}"
    );
    let ledger: Value = serde_json::from_str(
        &std::fs::read_to_string(vault_dir.join("fee-vault-vault.json")).unwrap(),
    )
    .unwrap();
    let reclaim = ledger["accounts"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|a| a["reclaims"].as_array().unwrap().clone())
        .find(|r| r["settled"] == false)
        .expect("the pending reclaim in the ledger");
    let vault_carrier: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(reclaim["raw"][0].as_str().unwrap()).unwrap())
            .unwrap();
    // the vault's carrier is dropped; the same envelope (its OP_RETURN
    // outputs) rides in a transaction of bob's, spending bob's coin
    shared.mempool.lock().unwrap().clear();
    let bob_coin = shared.fund(&script_of(&bob_funding), 10_000);
    let other = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint {
                txid: bob_coin,
                vout: 0,
            },
            ..Default::default()
        }],
        output: vault_carrier
            .output
            .iter()
            .filter(|o| o.script_pubkey.is_op_return())
            .cloned()
            .collect(),
    };
    assert_ne!(other.compute_txid(), vault_carrier.compute_txid());
    let posted = ureq::post(&format!("{}/tx", http.esplora_url()))
        .send_string(&hex::encode(bitcoin::consensus::serialize(&other)))
        .unwrap();
    assert_eq!(posted.status(), 200);
    mine(2);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    assert_eq!(
        balance(&cli.ok(&["scan", "--name", "alice"])),
        before + 2000 - est_transfer,
        "alice was paid through bob's carrier"
    );
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(
        acc.contains("credit 0"),
        "the reclaim paid through another carrier stays consumed: {acc}"
    );
    cli.fails(
        &["fee-vault", "reclaim", "--name", "alice", "--vault", &url],
        "no deposit with credit",
    );
    assert!(
        shared.mempool.lock().unwrap().is_empty(),
        "the vault's own carrier is not sent again for a settled reclaim"
    );

    // 12. a draw whose carrier is dropped from the mempool, stays out for
    //     longer than the anchor window while the vault is not asked to
    //     look, and is then mined: the chain has the carrier and replay
    //     refuses the envelope (anchor out of the window). The network
    //     answers the re-broadcast with "already in block chain"; the entry
    //     is reverted once the carrier has been in the chain k_min blocks
    //     with the transfer not accepted, and the charge is given back
    //     (#87: it used to stay charged and pending forever)
    let top = cli.ok(&[
        "fee-vault",
        "deposit",
        "--name",
        "alice",
        "--vault",
        &url,
        "--amount",
        "2000",
        "--fee-rate",
        "1",
        "--index",
        "0",
    ]);
    assert!(top.contains("key 0 ("), "{top}");
    mine(2);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    let sent = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "100",
        "--fee-rate",
        "1",
        "--fee-vault",
        &url,
    ]);
    assert!(sent.contains("published by the fee vault"), "{sent}");
    let (fee4, left4) = charged(&sent);
    assert_eq!(left4, 2000 - fee4, "{sent}");
    let late: Vec<bitcoin::Transaction> = shared.mempool.lock().unwrap().drain(..).collect();
    assert_eq!(late.len(), 1, "the vault's carrier");
    // the window is 100 blocks; the anchor sits anchor_depth (3) below the
    // tip at build time, so 100 blocks later the envelope is out of it
    mine(100);
    shared.mempool.lock().unwrap().extend(late);
    mine(1);
    let sync = cli.ok(&["sync"]);
    assert!(
        sync.contains("rejected: 1"),
        "the late carrier's envelope is refused: {sync}"
    );
    // the first look records the carrier in the chain; one block later
    // (k_min = 1) the entry is reverted
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(acc.contains(&format!("credit {left4}")), "{acc}");
    mine(1);
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(
        acc.contains("credit 2000"),
        "the charge for a carrier the chain took without its transfer is given back: {acc}"
    );
    assert!(
        shared.mempool.lock().unwrap().is_empty(),
        "nothing is re-broadcast for a reverted entry"
    );
    let rc = cli.ok(&["fee-vault", "reclaim", "--name", "alice", "--vault", &url]);
    assert!(
        rc.contains(&format!("reclaimed {} sat", 2000 - est_transfer)),
        "{rc}"
    );
    mine(2);
    assert!(cli.ok(&["sync"]).contains("accepted: 1"));
    let acc = cli.ok(&["fee-vault", "accounts", "--name", "alice", "--vault", &url]);
    assert!(acc.contains("credit 0"), "{acc}");
    stop_vault(&vault_cli, server, &url);
    let status = vault_cli.ok(&["fee-vault", "status", "--name", "vault"]);
    assert!(
        status.contains("outstanding credit (upper bound): 0 sat"),
        "{status}"
    );
    assert!(
        status.contains(&format!("earned: {} sat", fee1 + fee2 + 4 * est_transfer)),
        "the reclaims' fees are earned once each, the reverted draws' not at all: {status}"
    );
}
