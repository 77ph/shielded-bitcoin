//! The witness carrier under the drafted post-quantum rules through the
//! `sb` binary on the fake node (`docs/WITNESS-CARRIER.md` §9,
//! `docs/POST-QUANTUM.md` §5.1k): a profile with `--carrier
//! witness-shrincs`, a mint and a payment as commit-and-reveal pairs whose
//! commit is a P2MR output and whose reveal carries one 548-byte SHRINCS
//! signature of a key derived for the pair; external funding of a commit
//! and `publish --reveal` from the entry's record, with the refusals that
//! keep one key to one message; a relayer publishing pairs; and the two
//! other carriers' deployments over the same chain seeing none of it. The
//! fake node validates no script: what a node of the rules accepts is in
//! `experiments/shrincs-reveal/regtest_sb.py`.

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

    fn fails(&self, args: &[&str], needle: &str) -> String {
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
        text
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

/// The commit output's value and address from the `witness carrier: commit
/// output <value> sat to <address> …` line.
fn commit_of(built: &str) -> (u64, String) {
    let line = built
        .lines()
        .find(|l| l.starts_with("witness carrier"))
        .unwrap();
    let value: u64 = line.split_whitespace().nth(4).unwrap().parse().unwrap();
    let address = line
        .split(" to ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    (value, address)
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

/// The pair's vB from the `commit … reveal …: N vB for the pair` line.
fn pair_vb(text: &str) -> u64 {
    text.lines()
        .find(|l| l.starts_with("commit "))
        .unwrap()
        .split("): ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// The pair in the mempool: the commit (a P2MR output) and the reveal
/// spending it with `[548-byte signature, leaf, 0xc1]`; the reveal's leaf
/// names a 48-byte key and `OP_CHECKSHRINCS`, and its root is the commit's.
fn check_pair(shared: &Shared) -> (bitcoin::Transaction, bitcoin::Transaction) {
    let pool = shared.mempool.lock().unwrap();
    assert_eq!(pool.len(), 2, "commit and reveal");
    let commit = pool
        .iter()
        .find(|t| {
            t.output
                .iter()
                .any(|o| sb_shrincs::script::p2mr_root(&o.script_pubkey).is_some())
        })
        .expect("a commit with a P2MR output")
        .clone();
    let reveal = pool
        .iter()
        .find(|t| t.compute_txid() != commit.compute_txid())
        .unwrap()
        .clone();
    let commit_txid = commit.compute_txid();
    let input = &reveal.input[0];
    assert_eq!(input.previous_output.txid, commit_txid);
    let out = &commit.output[input.previous_output.vout as usize];
    let w = &input.witness;
    assert_eq!(w.len(), 3, "[signature, leaf, control]");
    assert_eq!(w.nth(2), Some(&[0xc1u8][..]));
    let (sig, leaf) = sb_shrincs::script::leaf_of_witness(w).unwrap();
    assert_eq!(sig.len(), 548);
    let leaf_bytes = leaf.as_bytes();
    assert_eq!(leaf_bytes[0], 0x30);
    assert_eq!(
        &leaf_bytes[49..52],
        &[sb_shrincs::script::OP_CHECKSHRINCS, 0x00, 0x63]
    );
    assert_eq!(leaf_bytes[leaf_bytes.len() - 1], 0x68);
    let root = sb_shrincs::script::tapleaf_hash(&leaf);
    assert_eq!(
        sb_shrincs::script::p2mr_root(&out.script_pubkey),
        Some(root)
    );
    // the signature verifies under the leaf's key over the branch's message
    let pk: [u8; 48] = leaf_bytes[1..49].try_into().unwrap();
    let msg = sb_shrincs::sighash::script_path(&reveal, 0, std::slice::from_ref(out), &root);
    assert!(sb_shrincs::verify(&pk, &msg, &sig));
    (commit, reveal)
}

struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A relayer serving one request, and its URL.
fn spawn_relay(relay_cli: &Cli, relay_dir: &Path) -> (KillOnDrop, String) {
    spawn_relay_via(relay_cli, relay_dir, &[])
}

/// `spawn_relay` with global arguments (`--publish-via …`) before the command.
fn spawn_relay_via(relay_cli: &Cli, relay_dir: &Path, global: &[&str]) -> (KillOnDrop, String) {
    let (server, url, _) = spawn_relay_full(relay_cli, relay_dir, global, false);
    (server, url)
}

/// `spawn_relay_via`, with the error output captured when `capture_err`
/// (to read once the relayer has exited).
fn spawn_relay_full(
    relay_cli: &Cli,
    relay_dir: &Path,
    global: &[&str],
    capture_err: bool,
) -> (KillOnDrop, String, Option<std::process::ChildStderr>) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sb"));
    cmd.arg("--profile")
        .arg(&relay_cli.profile)
        .arg("--data-dir")
        .arg(&relay_cli.data)
        .arg("--chain")
        .arg(&relay_cli.chain)
        .arg("--passphrase-file")
        .arg(relay_dir.join("pass"))
        .args(global)
        .args([
            "relay-serve",
            "--name",
            "operator",
            "--listen",
            "127.0.0.1:0",
            "--fee-rate",
            "1",
            "--max-requests",
            "1",
        ])
        .stdout(std::process::Stdio::piped());
    if capture_err {
        cmd.stderr(std::process::Stdio::piped());
    }
    let server = cmd.spawn().unwrap();
    let mut server = KillOnDrop(server);
    let err = server.0.stderr.take();
    let url = {
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(server.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let start = line.find("http://").unwrap();
        line[start..].split_whitespace().next().unwrap().to_string()
    };
    (server, url, err)
}

/// One `GET /info` to a relayer: its one request, after which it exits.
fn relay_info(url: &str) -> String {
    use std::io::{Read, Write};
    let host = url.trim_start_matches("http://").trim_end_matches('/');
    let mut conn = std::net::TcpStream::connect(host).unwrap();
    conn.write_all(b"GET /info HTTP/1.0\r\n\r\n").unwrap();
    let mut reply = String::new();
    conn.read_to_string(&mut reply).unwrap();
    reply
}

#[test]
fn carrier_under_the_drafted_rules_end_to_end() {
    let tmp = common::TempDir::new("carrier-pq-e2e");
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

    // the profile under the drafted rules' carrier, wallets, coins
    cli.ok(&[
        "profile-new",
        "--name",
        "pqc",
        "--network",
        "regtest",
        "--activation",
        "12",
    ]);
    let op = cli.ok(&["wallet-new", "--name", "operator"]);
    let op_shielded = field(&op, "shielded address:").to_string();
    let op_funding = field(&op, "funding address:").to_string();
    let vault = hex::encode(script_of(&op_funding).as_bytes());
    let written = cli.ok(&[
        "profile-new",
        "--name",
        "pqc",
        "--network",
        "regtest",
        "--activation",
        "12",
        "--vault-script",
        &vault,
        "--operator-address",
        &op_shielded,
        "--carrier",
        "witness-shrincs",
    ]);
    assert!(
        written.contains("\"carrier\": \"witness-shrincs\""),
        "{written}"
    );
    let alice = cli.ok(&["wallet-new", "--name", "alice"]);
    let alice_funding = field(&alice, "funding address:").to_string();
    let bob = cli.ok(&["wallet-new", "--name", "bob"]);
    let bob_shielded = field(&bob, "shielded address:").to_string();
    let bob_funding = field(&bob, "funding address:").to_string();
    shared.fund(&script_of(&alice_funding), 200_000);
    shared.fund(&script_of(&bob_funding), 100_000);
    shared.mine(1);

    // mint: a commit to a P2MR output and a reveal with one SHRINCS
    // signature, the vault paid by the reveal
    let minted = cli.ok(&[
        "mint",
        "--name",
        "alice",
        "--amount",
        "5000",
        "--fee-rate",
        "1",
    ]);
    assert!(
        minted.contains("commit ") && minted.contains("reveal "),
        "{minted}"
    );
    let mint_vb = pair_vb(&minted);
    // §5.1d/§5.1e: the stateful reveal of a small envelope is a few hundred
    // vB; the 89-byte mint's pair stays well under today's OP_RETURN-free
    // bound of a kilobyte
    assert!(mint_vb < 500, "{mint_vb} vB for the mint's pair");
    let (commit, _) = check_pair(&shared);
    assert!(
        bitcoin::Address::from_script(
            &commit
                .output
                .iter()
                .find(|o| sb_shrincs::script::p2mr_root(&o.script_pubkey).is_some())
                .unwrap()
                .script_pubkey,
            bitcoin::Network::Regtest
        )
        .unwrap()
        .to_string()
        .starts_with("bcrt1z")
    );
    shared.mine(2);
    assert!(
        shared
            .utxos(&script_of(&op_funding))
            .iter()
            .any(|(_, v, _)| *v == 5000),
        "vault paid"
    );
    for i in 3..6 {
        shared.mine(i);
    }
    let synced = cli.ok(&["sync"]);
    assert!(synced.contains("accepted: 1"), "{synced}");
    assert_eq!(balance(&cli.ok(&["scan", "--name", "alice"])), 5000);

    // a private payment: the 700-byte envelope behind the key
    let sent = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "2000",
        "--fee-rate",
        "1",
    ]);
    let send_vb = pair_vb(&sent);
    println!(
        "700-byte envelope as a pair under the drafted rules: {send_vb} vB (mint {mint_vb} vB)"
    );
    // §5.1f's node mined the 700-byte reveal at 412 vB and the commit at
    // 165, and regtest_sb.py the publisher's own at 412 + 153; the fake
    // node's pair, with a 548-byte signature and a change output, is 565
    // (the mint's 442)
    assert!(send_vb < 650, "{send_vb} vB");
    check_pair(&shared);
    shared.mine(6);
    cli.ok(&["sync"]);
    assert_eq!(balance(&cli.ok(&["scan", "--name", "bob"])), 2000);
    assert_eq!(balance(&cli.ok(&["scan", "--name", "alice"])), 3000);

    // the two other carriers' deployments over the same chain see nothing
    for (other, mode) in [("plain", "op-return"), ("wit", "witness")] {
        let text = std::fs::read_to_string(&cli.profile).unwrap().replace(
            "\"carrier\": \"witness-shrincs\"",
            &format!("\"carrier\": \"{mode}\""),
        );
        assert!(text.contains(mode));
        std::fs::write(dir.join(format!("{other}.json")), text).unwrap();
        let other_dir = dir.join(other);
        std::fs::create_dir_all(&other_dir).unwrap();
        std::fs::copy(dir.join("pass"), other_dir.join("pass")).unwrap();
        let o = Cli {
            data: other_dir,
            profile: dir.join(format!("{other}.json")),
            chain: cli.chain.clone(),
        };
        let s = o.ok(&["sync"]);
        assert!(
            s.contains("accepted: 0") && s.contains("rejected: 0"),
            "{mode}: {s}"
        );
    }

    // external funding: alice writes the entry (the key derived for it, its
    // change and fee rate recorded), bob funds the commit address, alice
    // reveals once
    shared.mine(7);
    shared.mine(8);
    cli.ok(&["sync"]);
    let built = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "500",
        "--no-broadcast",
    ]);
    assert!(built.contains("witness carrier: commit output"), "{built}");
    assert!(
        built.contains("derived for this entry alone") && built.contains("KEEP "),
        "{built}"
    );
    let label = outbox_label(&built);
    let commit_line = built
        .lines()
        .find(|l| l.starts_with("witness carrier"))
        .unwrap();
    let value: u64 = commit_line
        .split_whitespace()
        .nth(4)
        .unwrap()
        .parse()
        .unwrap();
    let commit_addr = commit_line
        .split(" to ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert!(commit_addr.starts_with("bcrt1z"), "{commit_addr}");
    let entry_path = dir.join("outbox").join(format!("{label}.json"));
    let entry = std::fs::read_to_string(&entry_path).unwrap();
    assert!(
        entry.contains("\"carrier_pq\"")
            && entry.contains("\"fee_rate\": 2")
            && !entry.contains("\"revealed\""),
        "{entry}"
    );
    cli.fails(
        &["publish", &label, "--name", "alice", "--reveal"],
        "nothing at the commit address",
    );
    // a publish of the entry without `--reveal` would derive a second key
    // over the record of the first: refused, the record untouched
    cli.fails(
        &["publish", &label, "--name", "alice"],
        "already records a reveal key and no reveal",
    );
    assert_eq!(std::fs::read_to_string(&entry_path).unwrap(), entry);
    cli.ok(&[
        "fund-send",
        "--name",
        "bob",
        "--to",
        &commit_addr,
        "--amount",
        &value.to_string(),
        "--fee-rate",
        "1",
    ]);
    // the funding is in the mempool only: the key's one message is not
    // recorded for a coin that a replacement or a reorganisation could move
    cli.fails(
        &["publish", &label, "--name", "alice", "--reveal"],
        "not in a block yet",
    );
    assert_eq!(std::fs::read_to_string(&entry_path).unwrap(), entry);
    shared.mine(13);
    // in a block, but one deep: the deployment's anchor depth (3) buries
    // the funding before the key's one message names it
    cli.fails(
        &["publish", &label, "--name", "alice", "--reveal"],
        "waits for the anchor depth",
    );
    assert_eq!(std::fs::read_to_string(&entry_path).unwrap(), entry);
    shared.mine(113);
    shared.mine(114);
    // an entry whose recorded fields were changed is refused before signing
    let tampered = entry.replace("\"fee_rate\": 2", "\"fee_rate\": 3");
    assert_ne!(tampered, entry);
    std::fs::write(&entry_path, &tampered).unwrap();
    cli.fails(
        &["publish", &label, "--name", "alice", "--reveal"],
        "not the ones its key was derived for",
    );
    std::fs::write(&entry_path, &entry).unwrap();
    // a publisher other than the chain source is a second view of the
    // chain: the first signature is refused before anything is read (the
    // node named here does not exist, and is never asked), unless the
    // operator accepts the split view for the run
    let split = cli.fails(
        &[
            "publish",
            &label,
            "--name",
            "alice",
            "--reveal",
            "--publish-via",
            "esplora:http://127.0.0.1:9/none",
        ],
        "a second view of the chain",
    );
    assert!(split.contains("--accept-publisher-view"), "{split}");
    assert_eq!(std::fs::read_to_string(&entry_path).unwrap(), entry);
    // a light chain source without a full source after `|` cannot show a
    // plain payment to the commit address: refused by name before the
    // light source is asked anything (the one named here does not exist)
    let light = Cli {
        data: cli.data.clone(),
        profile: cli.profile.clone(),
        chain: "light:http://127.0.0.1:9/none".into(),
    };
    light.fails(
        &[
            "publish",
            &label,
            "--name",
            "alice",
            "--reveal",
            "--publish-via",
            &cli.chain,
            "--accept-publisher-view",
        ],
        "a light one with no full source",
    );
    assert_eq!(std::fs::read_to_string(&entry_path).unwrap(), entry);
    // the command line's fee rate does not move the reveal: the recorded one signs
    let revealed = cli.ok(&[
        "publish",
        &label,
        "--name",
        "alice",
        "--reveal",
        "--fee-rate",
        "7",
    ]);
    assert!(revealed.contains("reveal "), "{revealed}");
    assert!(revealed.contains("recorded fee rate 2"), "{revealed}");
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1);
        let w = &pool[0].input[0].witness;
        assert_eq!(w.len(), 3);
        assert_eq!(w.nth(0).unwrap().len(), 548);
    }
    let after = std::fs::read_to_string(&entry_path).unwrap();
    assert!(
        after.contains("\"revealed\"")
            && after.contains("\"message\"")
            && after.contains("\"funding\"")
            && after.contains("\"reveal_hex\""),
        "{after}"
    );
    let reveal_txid = revealed
        .lines()
        .find(|l| l.starts_with("reveal "))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_string();
    // the mempool dropped the reveal: the kept bytes are sent again, the
    // key signs nothing a second time
    shared.mempool.lock().unwrap().clear();
    let again = cli.ok(&["publish", &label, "--name", "alice", "--reveal"]);
    assert!(
        again.contains("sent again") && again.contains(&reveal_txid),
        "{again}"
    );
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].compute_txid().to_string(), reveal_txid);
    }
    // the key signs nothing else: a second, larger coin at the address is
    // not this key's to spend; once the reveal is in a block there is
    // nothing to send
    cli.ok(&[
        "fund-send",
        "--name",
        "bob",
        "--to",
        &commit_addr,
        "--amount",
        &(value + 1000).to_string(),
        "--fee-rate",
        "1",
    ]);
    shared.mine(14);
    let done = cli.ok(&["publish", &label, "--name", "alice", "--reveal"]);
    assert!(
        done.contains("nothing to send") && done.contains(&reveal_txid),
        "{done}"
    );
    {
        let pool = shared.mempool.lock().unwrap();
        assert!(pool.is_empty(), "{}", pool.len());
    }
    // the record restored from a copy made before the reveal (or a second
    // copy of this wallet): no message, no funding on record, and a
    // second, confirmed coin at the public commit address. The record
    // alone would let the one-time leaf sign again; the chain's reading
    // refuses it (the auditor's finding of 1 January 2027), and the
    // record is left as restored
    std::fs::write(&entry_path, &entry).unwrap();
    for i in 15..18 {
        shared.mine(i);
    }
    let refused = cli.fails(
        &["publish", &label, "--name", "alice", "--reveal"],
        "has already signed",
    );
    assert!(refused.contains(&reveal_txid), "{refused}");
    assert!(shared.mempool.lock().unwrap().is_empty());
    assert_eq!(std::fs::read_to_string(&entry_path).unwrap(), entry);
    std::fs::write(&entry_path, &after).unwrap();
    cli.ok(&["sync"]);
    assert_eq!(balance(&cli.ok(&["scan", "--name", "bob"])), 2500);
    let wit_same_data = Cli {
        data: dir.clone(),
        profile: dir.join("wit.json"),
        chain: cli.chain.clone(),
    };
    // under today's witness rule the same entry is not this wallet's to
    // reveal: it records a reveal key of the other rule and no funding key
    // signed for its address
    wit_same_data.fails(
        &["publish", &label, "--name", "alice", "--reveal"],
        "nothing at the commit address",
    );

    // a pair whose commit the node refused: the record (with the kept
    // commit and reveal) is on disk, nothing is on the chain. A publish
    // without `--reveal` is refused and points to `--reveal`, which sends
    // the same pair from the kept bytes, nothing signed again
    for i in 120..123 {
        shared.mine(i);
    }
    cli.ok(&["sync"]);
    shared
        .refuse_next_tx
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (refused_ok, refused) = cli.run(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--fee-rate",
        "1",
    ]);
    assert!(
        !refused_ok && refused.contains("min relay fee not met"),
        "{refused}"
    );
    assert!(shared.mempool.lock().unwrap().is_empty());
    // the refused pair's entry: the one the send named, else the newest
    let dead_label = if refused.contains("envelope (") {
        outbox_label(&refused)
    } else {
        std::fs::read_dir(dir.join("outbox"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .max_by_key(|p| std::fs::metadata(p).unwrap().modified().unwrap())
            .map(|p| p.file_stem().unwrap().to_str().unwrap().to_string())
            .expect("the refused pair's entry")
    };
    let dead_path = dir.join("outbox").join(format!("{dead_label}.json"));
    let dead_entry = std::fs::read_to_string(&dead_path).unwrap();
    assert!(
        dead_entry.contains("\"commit_hex\"")
            && dead_entry.contains("\"reveal_hex\"")
            && dead_entry.contains("\"funding\"")
            && !dead_entry.contains("\"revealed\""),
        "{dead_entry}"
    );
    cli.fails(
        &["publish", &dead_label, "--name", "alice"],
        "The pair is signed and kept",
    );
    assert_eq!(std::fs::read_to_string(&dead_path).unwrap(), dead_entry);
    let pool_before: Vec<String> = shared
        .mempool
        .lock()
        .unwrap()
        .iter()
        .map(|t| t.compute_txid().to_string())
        .collect();
    let resent = cli.ok(&["publish", &dead_label, "--name", "alice", "--reveal"]);
    assert!(
        resent.contains("was not known to the node") && resent.contains("kept reveal"),
        "{resent}\n--- mempool before: {pool_before:?}\n--- entry: {dead_entry}\n--- refused send: {refused}"
    );
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 2, "the kept commit and the kept reveal");
        assert_eq!(
            pool[1].input[0].previous_output.txid,
            pool[0].compute_txid()
        );
    }
    assert!(
        std::fs::read_to_string(&dead_path)
            .unwrap()
            .contains("\"revealed\"")
    );
    // and once more: the pair is in the mempool, so the node shows the
    // commit output spent by the reveal; nothing to send, nothing signed
    let again2 = cli.ok(&["publish", &dead_label, "--name", "alice", "--reveal"]);
    assert!(
        again2.contains("has spent the commit") && again2.contains("nothing to send"),
        "{again2}"
    );
    assert_eq!(shared.mempool.lock().unwrap().len(), 2);
    shared.mine(115);
    cli.ok(&["sync"]);
    // 2500 after the externally funded reveal, 300 from the refused-then-sent pair
    assert_eq!(balance(&cli.ok(&["scan", "--name", "bob"])), 2800);

    // a relayer under the drafted rules publishes pairs from its own coins
    let relay_dir = dir.join("relay");
    std::fs::create_dir_all(relay_dir.join("wallets")).unwrap();
    std::fs::copy(dir.join("pass"), relay_dir.join("pass")).unwrap();
    std::fs::copy(
        dir.join("wallets").join("operator.json"),
        relay_dir.join("wallets").join("operator.json"),
    )
    .unwrap();
    let relay_cli = Cli {
        data: relay_dir.clone(),
        profile: dir.join("profile.json"),
        chain: cli.chain.clone(),
    };
    let op_fees = field(
        &cli.ok(&["address", "--name", "operator", "--new"]),
        "funding address:",
    )
    .to_string();
    shared.fund(&script_of(&op_fees), 50_000);
    shared.mine(15);
    let (mut server, relay_url) = spawn_relay(&relay_cli, &relay_dir);
    shared.mine(17);
    shared.mine(18);
    cli.ok(&["sync"]);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server.0.wait().unwrap().success());
    // the relayer keeps the signed reveal's bytes in its ledger, from
    // where a refused or dropped reveal is sent again, never signed again
    let ledger =
        std::fs::read_to_string(relay_dir.join("wallets").join("operator.relay.json")).unwrap();
    assert!(
        ledger.contains("\"kept\"") && ledger.contains("\"reveal_hex\""),
        "{ledger}"
    );
    let (relay_commit, relay_reveal) = check_pair(&shared);
    // the mempool keeps the commit and drops the reveal; two blocks pass
    // (the pair is older than k_min = 1): the relayer's next refresh finds
    // the commit output unspent and sends the kept bytes again
    shared
        .mempool
        .lock()
        .unwrap()
        .retain(|t| t.compute_txid() == relay_commit.compute_txid());
    shared.mine(16);
    shared.mine(130);
    assert!(shared.mempool.lock().unwrap().is_empty());
    let (mut server2, relay_url2) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url2).contains("\"tip\""));
    assert!(server2.0.wait().unwrap().success());
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1, "the kept reveal, sent again");
        assert_eq!(pool[0].compute_txid(), relay_reveal.compute_txid());
    }
    // the ledger still holds the bytes: the spend is not in a block yet
    let ledger2 =
        std::fs::read_to_string(relay_dir.join("wallets").join("operator.relay.json")).unwrap();
    assert!(ledger2.contains("\"reveal_hex\""), "{ledger2}");
    shared.mine(131);
    cli.ok(&["sync"]);
    // 2500 after the externally funded reveal, 300 from the refused-then-resent
    // pair, 300 relayed
    assert_eq!(balance(&cli.ok(&["scan", "--name", "bob"])), 3100);
    let status = cli.ok(&["status"]);
    assert!(
        status.contains(": backed") && !status.contains("breach"),
        "{status}"
    );

    // a mint's commit funded from outside and revealed more than a window
    // (100 blocks) later: no anchor rule refuses a mint, and the funding's
    // block is read where the publisher puts it, at any depth (#69)
    let built = cli.ok(&[
        "mint",
        "--name",
        "alice",
        "--amount",
        "2000",
        "--fee-rate",
        "1",
        "--no-broadcast",
    ]);
    assert!(built.contains("witness carrier: commit output"), "{built}");
    let deep_label = outbox_label(&built);
    let commit_line = built
        .lines()
        .find(|l| l.starts_with("witness carrier"))
        .unwrap();
    let value: u64 = commit_line
        .split_whitespace()
        .nth(4)
        .unwrap()
        .parse()
        .unwrap();
    let commit_addr = commit_line
        .split(" to ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    cli.ok(&[
        "fund-send",
        "--name",
        "bob",
        "--to",
        &commit_addr,
        "--amount",
        &value.to_string(),
        "--fee-rate",
        "1",
    ]);
    shared.mine(3000);
    for salt in 3001..3111 {
        shared.mine(salt);
    }
    let deep = cli.ok(&["publish", &deep_label, "--name", "alice", "--reveal"]);
    assert!(deep.contains("reveal "), "{deep}");
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(
            pool.len(),
            1,
            "the reveal of the mint funded 111 blocks ago"
        );
    }
    shared.mine(3200);
    cli.ok(&["sync"]);
    let status = cli.ok(&["status"]);
    assert!(
        status.contains(": backed") && !status.contains("breach"),
        "{status}"
    );

    // a transfer's commit funded, then left past its anchor's window (100
    // blocks): the chain would reject the envelope, and the entry's key
    // signs the reveal alone, so the reveal is the one way the coin comes
    // back to the wallet (#69, point 1; the review of #76)
    let whole = balance(&cli.ok(&["scan", "--name", "alice"]));
    let built = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--no-broadcast",
    ]);
    // the template names the deadline: the funding's block and the
    // reveal's tip at the latest
    assert!(
        built.contains("at the latest and the reveal at a tip of"),
        "{built}"
    );
    let stale_label = outbox_label(&built);
    let (value, commit_addr) = commit_of(&built);
    cli.ok(&[
        "fund-send",
        "--name",
        "bob",
        "--to",
        &commit_addr,
        "--amount",
        &value.to_string(),
        "--fee-rate",
        "1",
    ]);
    shared.mine(3201);
    for salt in 3202..3305 {
        shared.mine(salt);
    }
    cli.ok(&["sync"]);
    // without --reveal: refused, and the way the coin comes back is named
    let refused = cli.fails(
        &["publish", &stale_label, "--name", "alice"],
        "is outside the window",
    );
    assert!(refused.contains("--reveal"), "{refused}");
    let stale = cli.ok(&["publish", &stale_label, "--name", "alice", "--reveal"]);
    assert!(
        stale.contains("WARNING: anchor") && stale.contains("reveal "),
        "{stale}"
    );
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1, "the stale envelope's reveal");
        let tx = &pool[0];
        assert_eq!(tx.output.len(), 1, "the change alone: {tx:?}");
        assert!(tx.output[0].value.to_sat() < value && tx.output[0].value.to_sat() > 0);
    }
    shared.mine(3305);
    let synced = cli.ok(&["sync"]);
    assert!(synced.contains("accepted: 0"), "{synced}");
    // the transfer's inputs, locked by the build, come back by hand
    assert!(balance(&cli.ok(&["scan", "--name", "alice"])) < whole);
    assert_eq!(balance(&cli.ok(&["unlock", "--name", "alice"])), whole);

    // the relayer's kept pairs (#69): a commit the node accepted and then
    // lost is sent again from the kept bytes, then the reveal; a commit the
    // node refuses at the broadcast ends the pair at once, nothing kept; a
    // reveal the node refuses stays kept and is sent again; a pair whose
    // commit can never confirm (its input spent by another transaction, a
    // block k_min deep) is dropped and its nullifiers are free again
    let ledger_path = relay_dir.join("wallets").join("operator.relay.json");
    let ledger_json = |path: &Path| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let kept_count = |path: &Path| -> usize {
        ledger_json(path)["kept"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0)
    };
    let pending_count = |path: &Path| -> usize {
        ledger_json(path)["pending"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0)
    };
    // the earlier pair's reveal is in a block two deep: the start-up
    // refresh drops its entry, and the ledger holds the new pair alone
    let (mut server3, relay_url3) = spawn_relay(&relay_cli, &relay_dir);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url3,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server3.0.wait().unwrap().success());
    assert_eq!(
        kept_count(&ledger_path),
        1,
        "the earlier entry gone once its spend was deep; the new pair kept"
    );
    let (lost_commit, lost_reveal) = check_pair(&shared);
    // both in the mempool: a refresh finds the reveal as the commit
    // output's spender, and sends nothing (the broadcasts are counted: the
    // mempool would hold a resent transaction once and show nothing)
    let sent_before = shared.broadcasts.load(std::sync::atomic::Ordering::SeqCst);
    let (mut server3b, relay_url3b) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url3b).contains("\"tip\""));
    assert!(server3b.0.wait().unwrap().success());
    assert_eq!(shared.mempool.lock().unwrap().len(), 2);
    assert_eq!(
        shared.broadcasts.load(std::sync::atomic::Ordering::SeqCst),
        sent_before,
        "nothing sent while the reveal waits in the mempool"
    );
    // the node loses both: nothing at the commit address, no spend of it.
    // The refresh runs through Core's RPC here, whose `gettxout` cannot
    // tell an output spent in a block from one that never existed: the
    // blocks to the tip are read, none spends the output, and the kept
    // commit is sent again, then the kept reveal
    shared.mempool.lock().unwrap().clear();
    shared.mine(3400);
    let via_rpc = format!("rpc:{}:user:pass", http.rpc_url());
    let (mut server4, relay_url4) =
        spawn_relay_via(&relay_cli, &relay_dir, &["--publish-via", &via_rpc]);
    assert!(relay_info(&relay_url4).contains("\"tip\""));
    assert!(server4.0.wait().unwrap().success());
    {
        let pool = shared.mempool.lock().unwrap();
        let ids: Vec<bitcoin::Txid> = pool.iter().map(|t| t.compute_txid()).collect();
        assert_eq!(
            ids,
            vec![lost_commit.compute_txid(), lost_reveal.compute_txid()],
            "the kept commit, then the kept reveal"
        );
    }
    assert_eq!(kept_count(&ledger_path), 1, "kept until a spend is deep");
    shared.mine(3401);
    shared.mine(3402);
    // a commit the node refuses: the send fails, the relayer takes the
    // transfer back, and the ledger keeps no reveal for it
    cli.ok(&["sync"]);
    let (mut server5, relay_url5) = spawn_relay(&relay_cli, &relay_dir);
    shared
        .refuse_next_tx
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (ok, refused) = cli.run(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url5,
    ]);
    assert!(!ok, "{refused}");
    let _ = server5.0.wait();
    assert!(shared.mempool.lock().unwrap().is_empty());
    // the transfer's notes, locked by the build, come back
    cli.ok(&["unlock", "--name", "alice"]);
    // the resent pair is in a block two deep now (k_min = 1): its entry is
    // gone, the refused one was never kept, and nothing is pending
    let (mut server6, relay_url6) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url6).contains("\"tip\""));
    assert!(server6.0.wait().unwrap().success());
    assert_eq!(kept_count(&ledger_path), 0);
    assert_eq!(pending_count(&ledger_path), 0);
    // a reveal the node refuses: the commit is out, so the send succeeds
    // and the reveal's bytes are kept; the next refresh sends the reveal
    let (mut server7, relay_url7) = spawn_relay(&relay_cli, &relay_dir);
    shared
        .refuse_nth_tx
        .store(2, std::sync::atomic::Ordering::SeqCst);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url7,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server7.0.wait().unwrap().success());
    let kept_commit = {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1, "the commit alone: the reveal was refused");
        pool[0].clone()
    };
    assert_eq!(kept_count(&ledger_path), 1);
    let (mut server8, relay_url8) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url8).contains("\"tip\""));
    assert!(server8.0.wait().unwrap().success());
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 2, "the commit, and the reveal sent again");
        assert_eq!(pool[0].compute_txid(), kept_commit.compute_txid());
        assert_eq!(
            pool[1].input[0].previous_output.txid,
            kept_commit.compute_txid()
        );
    }
    shared.mine(3403);
    shared.mine(3404);
    cli.ok(&["sync"]);
    // a pair whose commit can never confirm: the node loses the pair, and
    // the relayer's coin behind the commit is spent by another transaction
    // (the operator wallet's other copy, same keys). Past the window the
    // pair is still sent again, since the coin is at stake until that
    // spend, and the line about the wait is written once, its height
    // kept; once the conflicting spend is a block deep (k_min = 1: one
    // block above its own) the entry is
    // dropped and the transfer's nullifiers are free again
    shared.fund(&script_of(&op_fees), 900_000);
    shared.mine(3405);
    let coin = shared
        .utxos(&script_of(&op_fees))
        .iter()
        .find(|(_, v, _)| *v == 900_000)
        .map(|(o, _, _)| *o)
        .expect("the large coin");
    let (mut server9, relay_url9) = spawn_relay(&relay_cli, &relay_dir);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url9,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server9.0.wait().unwrap().success());
    let (dead_commit, dead_reveal) = check_pair(&shared);
    assert!(
        dead_commit.input.iter().any(|i| i.previous_output == coin),
        "the commit spends the large coin: {dead_commit:?}"
    );
    assert_eq!(kept_count(&ledger_path), 1);
    assert!(pending_count(&ledger_path) > 0);
    shared.mempool.lock().unwrap().clear();
    for salt in 3406..3550 {
        shared.mine(salt);
    }
    let (mut server10, relay_url10) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url10).contains("\"tip\""));
    assert!(server10.0.wait().unwrap().success());
    {
        let pool = shared.mempool.lock().unwrap();
        let ids: Vec<bitcoin::Txid> = pool.iter().map(|t| t.compute_txid()).collect();
        assert_eq!(
            ids,
            vec![dead_commit.compute_txid(), dead_reveal.compute_txid()],
            "past the window, the pair is sent again all the same"
        );
    }
    let reported = ledger_json(&ledger_path)["kept"][0]["reported_at"]
        .as_u64()
        .unwrap();
    assert!(reported > 0, "the line's height is kept");
    // the conflict: the coin goes elsewhere, and the pair is lost again
    shared.mempool.lock().unwrap().clear();
    cli.ok(&[
        "fund-send",
        "--name",
        "operator",
        "--to",
        &bob_funding,
        "--amount",
        "800000",
        "--fee-rate",
        "1",
    ]);
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1);
        assert!(
            pool[0].input.iter().any(|i| i.previous_output == coin),
            "the other copy spends the commit's coin: {:?}",
            pool[0]
        );
    }
    shared.mine(3550);
    // the conflicting spend's block, then one more: k_min = 1 deep means
    // one block above it, as everywhere else in the product
    shared.mine(3560);
    let (mut server11, relay_url11) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url11).contains("\"tip\""));
    assert!(server11.0.wait().unwrap().success());
    assert_eq!(
        kept_count(&ledger_path),
        0,
        "the pair whose commit can never confirm is dropped"
    );
    assert_eq!(
        pending_count(&ledger_path),
        0,
        "its nullifiers are free again"
    );
    assert!(
        shared.mempool.lock().unwrap().is_empty(),
        "nothing sent for a dead pair"
    );

    // a commit that spends an output of a pair whose commit can never
    // confirm (the review of #77): a relayer with one coin chains its
    // commits; the node loses both pairs and the coin goes elsewhere. The
    // first pair is dead by the rule above; the second's commit spends an
    // output that will never exist, which no block can show, and it goes
    // with the first in the same pass. Nothing stays pending
    let alice_shielded = field(&alice, "shielded address:").to_string();
    let relay2_dir = dir.join("relay2");
    std::fs::create_dir_all(relay2_dir.join("wallets")).unwrap();
    std::fs::copy(dir.join("pass"), relay2_dir.join("pass")).unwrap();
    let relay2_cli = Cli {
        data: relay2_dir.clone(),
        profile: dir.join("profile.json"),
        chain: cli.chain.clone(),
    };
    let op2 = relay2_cli.ok(&["wallet-new", "--name", "operator"]);
    let op2_fees = field(&op2, "funding address:").to_string();
    shared.fund(&script_of(&op2_fees), 60_000);
    shared.mine(3551);
    let coin2 = shared
        .utxos(&script_of(&op2_fees))
        .iter()
        .find(|(_, v, _)| *v == 60_000)
        .map(|(o, _, _)| *o)
        .expect("the one coin");
    cli.ok(&["unlock", "--name", "alice"]);
    cli.ok(&["sync"]);
    let ledger2_path = relay2_dir.join("wallets").join("operator.relay.json");
    let (mut server12, relay_url12) = spawn_relay(&relay2_cli, &relay2_dir);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url12,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server12.0.wait().unwrap().success());
    let (c1, r1) = check_pair(&shared);
    assert!(
        c1.input.iter().any(|i| i.previous_output == coin2),
        "the first commit spends the one coin: {c1:?}"
    );
    // nothing mined in between: the second commit has only the first
    // pair's change to spend
    let (mut server13, relay_url13) = spawn_relay(&relay2_cli, &relay2_dir);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "bob",
        "--to",
        &alice_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url13,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server13.0.wait().unwrap().success());
    let c2 = {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 4, "two pairs");
        pool[2].clone()
    };
    let first_pair = [c1.compute_txid(), r1.compute_txid()];
    assert!(
        !c2.input.is_empty()
            && c2
                .input
                .iter()
                .all(|i| first_pair.contains(&i.previous_output.txid)),
        "the second commit spends the first pair's change: {c2:?}"
    );
    assert_eq!(kept_count(&ledger2_path), 2);
    assert!(pending_count(&ledger2_path) >= 2);
    // the node loses both pairs, and the coin goes elsewhere
    shared.mempool.lock().unwrap().clear();
    relay2_cli.ok(&[
        "fund-send",
        "--name",
        "operator",
        "--to",
        &bob_funding,
        "--amount",
        "40000",
        "--fee-rate",
        "1",
    ]);
    {
        let pool = shared.mempool.lock().unwrap();
        assert_eq!(pool.len(), 1);
        assert!(pool[0].input.iter().any(|i| i.previous_output == coin2));
    }
    shared.mine(3552);
    shared.mine(3561);
    let (mut server14, relay_url14) = spawn_relay(&relay2_cli, &relay2_dir);
    assert!(relay_info(&relay_url14).contains("\"tip\""));
    assert!(server14.0.wait().unwrap().success());
    assert_eq!(
        kept_count(&ledger2_path),
        0,
        "the dead pair and the pair chained on it are dropped in one pass"
    );
    assert_eq!(pending_count(&ledger2_path), 0, "nothing stays pending");
    assert!(
        shared.mempool.lock().unwrap().is_empty(),
        "nothing of either pair is sent"
    );
    cli.ok(&["unlock", "--name", "alice"]);
    cli.ok(&["unlock", "--name", "bob"]);

    // a commit mined alone, its reveal lost: the commit's own block is
    // no conflict (the commit's txid is excluded from the rule), the pair
    // is kept, and the reveal is sent again
    cli.ok(&["sync"]);
    let (mut server15, relay_url15) = spawn_relay(&relay_cli, &relay_dir);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url15,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server15.0.wait().unwrap().success());
    let (c3, r3) = check_pair(&shared);
    shared
        .mempool
        .lock()
        .unwrap()
        .retain(|t| t.compute_txid() == c3.compute_txid());
    shared.mine(3553);
    cli.ok(&["sync"]);
    let (mut server16, relay_url16) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url16).contains("\"tip\""));
    assert!(server16.0.wait().unwrap().success());
    {
        let pool = shared.mempool.lock().unwrap();
        let ids: Vec<bitcoin::Txid> = pool.iter().map(|t| t.compute_txid()).collect();
        assert_eq!(
            ids,
            vec![r3.compute_txid()],
            "the reveal alone, sent again: the commit's own block is no conflict"
        );
    }
    assert_eq!(kept_count(&ledger_path), 1);
    shared.mine(3554);
    shared.mine(3555);
    let (mut server17, relay_url17) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url17).contains("\"tip\""));
    assert!(server17.0.wait().unwrap().success());
    assert_eq!(kept_count(&ledger_path), 0, "done once the reveal is deep");

    // the commit taken and its answer lost on the way back (a gateway's
    // timeout): no refusal, so the send succeeds and the pair is kept;
    // the reveal is tried at once, not left to the next client
    cli.ok(&["sync"]);
    let (mut server18, relay_url18) = spawn_relay(&relay_cli, &relay_dir);
    let sent_before = shared.broadcasts.load(std::sync::atomic::Ordering::SeqCst);
    shared
        .accept_then_fail_next_tx
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "300",
        "--relay",
        &relay_url18,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server18.0.wait().unwrap().success());
    assert_eq!(
        shared.broadcasts.load(std::sync::atomic::Ordering::SeqCst) - sent_before,
        2,
        "the commit, then the reveal at once"
    );
    let (c4, _) = check_pair(&shared);
    assert_ne!(c4.compute_txid(), c3.compute_txid());
    assert_eq!(kept_count(&ledger_path), 1);
    shared.mine(3556);
    shared.mine(3557);
    let (mut server19, relay_url19) = spawn_relay(&relay_cli, &relay_dir);
    assert!(relay_info(&relay_url19).contains("\"tip\""));
    assert!(server19.0.wait().unwrap().success());
    assert_eq!(kept_count(&ledger_path), 0);

    // a relayer under a light chain source (the review of #77, item 7): a
    // light block holds the deployment's transactions alone and never
    // shows the spend of the relayer's coin by another transaction, so
    // the kept pairs' blocks are read from the full source after `|`;
    // under a light source alone the pair would wait for ever, and the
    // relayer says so at start. `sb serve` over the fake node, on a copy
    // of alice's state, is the light source
    cli.ok(&["sync"]);
    let (mut server20, relay_url20) = spawn_relay(&relay_cli, &relay_dir);
    let relayed = cli.ok(&[
        "send",
        "--name",
        "alice",
        "--to",
        &bob_shielded,
        "--amount",
        "100",
        "--relay",
        &relay_url20,
    ]);
    assert!(relayed.contains("relayed by"), "{relayed}");
    assert!(server20.0.wait().unwrap().success());
    let (light_commit, _) = check_pair(&shared);
    assert_eq!(kept_count(&ledger_path), 1);
    // the node loses the pair, and another transaction spends the
    // commit's coin
    shared.mempool.lock().unwrap().clear();
    let coin = light_commit.input[0].previous_output;
    let conflict = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: coin,
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: script_of(&bob_funding),
        }],
    };
    let posted = ureq::post(&format!("{}/tx", http.esplora_url()))
        .send_string(&hex::encode(bitcoin::consensus::serialize(&conflict)))
        .unwrap();
    assert_eq!(posted.status(), 200);
    shared.mine(3570);
    shared.mine(3571);
    cli.ok(&["sync"]);
    let api_dir = dir.join("api");
    std::fs::create_dir_all(&api_dir).unwrap();
    for f in std::fs::read_dir(&cli.data).unwrap() {
        let f = f.unwrap().path();
        let name = f.file_name().unwrap().to_owned();
        if name.to_str().unwrap().starts_with("state-") {
            std::fs::copy(&f, api_dir.join(name)).unwrap();
        }
    }
    let api = Command::new(env!("CARGO_BIN_EXE_sb"))
        .arg("--profile")
        .arg(&cli.profile)
        .arg("--data-dir")
        .arg(&api_dir)
        .arg("--chain")
        .arg(&cli.chain)
        .args(["serve", "--listen", "127.0.0.1:0"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut api = KillOnDrop(api);
    let api_url = {
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(api.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let start = line.find("http://").unwrap();
        line[start..].split_whitespace().next().unwrap().to_string()
    };
    // light alone: the pass reads light blocks, the conflict is not in
    // them, the pair stays; the warning is on the error output
    let light_alone = Cli {
        data: relay_cli.data.clone(),
        profile: relay_cli.profile.clone(),
        chain: format!("light:{api_url}"),
    };
    let (mut server21, relay_url21, err21) = spawn_relay_full(
        &light_alone,
        &relay_dir,
        &["--publish-via", &cli.chain],
        true,
    );
    assert!(relay_info(&relay_url21).contains("\"tip\""));
    assert!(server21.0.wait().unwrap().success());
    let mut warned = String::new();
    std::io::Read::read_to_string(&mut err21.unwrap(), &mut warned).unwrap();
    assert!(
        warned.contains("a light one with no full source after `|`"),
        "{warned}"
    );
    assert_eq!(
        kept_count(&ledger_path),
        1,
        "under a light source alone the conflict is never seen"
    );
    // light with the full source after `|`: the conflict is read from the
    // full source, the pair is dropped and its nullifiers are free
    let light_full = Cli {
        data: relay_cli.data.clone(),
        profile: relay_cli.profile.clone(),
        chain: format!("light:{api_url}|{}", cli.chain),
    };
    let (mut server22, relay_url22) = spawn_relay(&light_full, &relay_dir);
    assert!(relay_info(&relay_url22).contains("\"tip\""));
    assert!(server22.0.wait().unwrap().success());
    assert_eq!(
        kept_count(&ledger_path),
        0,
        "the conflict is read from the full source after `|`"
    );
    assert_eq!(pending_count(&ledger_path), 0);
    drop(api);
}

/// The pair under the Waystone drafts (`docs/WITNESS-CARRIER.md` §10):
/// the reveal spends the commit's P2MR output with
/// `[549-byte signature, leaf, 0xc2]`; the leaf names a 49-byte key with
/// its type byte `0x40` and `OP_CHECKSIG`; the signature verifies under
/// Wayscript's message and not under the branch's.
fn check_pair_wayscript(shared: &Shared) -> bitcoin::Transaction {
    let pool = shared.mempool.lock().unwrap();
    assert_eq!(pool.len(), 2, "commit and reveal");
    let commit = pool
        .iter()
        .find(|t| {
            t.output
                .iter()
                .any(|o| sb_shrincs::script::p2mr_root(&o.script_pubkey).is_some())
        })
        .expect("a commit with a P2MR output")
        .clone();
    let reveal = pool
        .iter()
        .find(|t| t.compute_txid() != commit.compute_txid())
        .unwrap()
        .clone();
    let input = &reveal.input[0];
    assert_eq!(input.previous_output.txid, commit.compute_txid());
    let out = &commit.output[input.previous_output.vout as usize];
    let w = &input.witness;
    assert_eq!(w.len(), 3, "[signature, leaf, control]");
    assert_eq!(w.nth(2), Some(&[0xc2u8][..]));
    let (sig, leaf) = sb_shrincs::wayscript::leaf_of_witness(w).unwrap();
    assert_eq!(sig.len(), 549);
    let leaf_bytes = leaf.as_bytes();
    assert_eq!(&leaf_bytes[..2], &[0x31, 0x40]);
    assert_eq!(&leaf_bytes[50..53], &[0xac, 0x00, 0x63]);
    assert_eq!(leaf_bytes[leaf_bytes.len() - 1], 0x68);
    let root = sb_shrincs::wayscript::tapleaf_hash(&leaf);
    assert_eq!(
        sb_shrincs::script::p2mr_root(&out.script_pubkey),
        Some(root)
    );
    let pubkey = &leaf_bytes[1..50];
    let msg =
        sb_shrincs::wayscript::sighash(&reveal, 0, std::slice::from_ref(out), &root, &[], pubkey);
    assert!(sb_shrincs::wayscript::verify(pubkey, &msg, &sig));
    let pk: [u8; 48] = pubkey[1..].try_into().unwrap();
    let branch = sb_shrincs::sighash::script_path(&reveal, 0, std::slice::from_ref(out), &root);
    assert!(!sb_shrincs::verify(&pk, &branch, &sig[..548]));
    commit
}

#[test]
fn carrier_under_the_waystone_drafts_end_to_end() {
    let tmp = common::TempDir::new("carrier-ws-e2e");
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
    cli.ok(&[
        "profile-new",
        "--name",
        "ws",
        "--network",
        "regtest",
        "--activation",
        "12",
    ]);
    let op = cli.ok(&["wallet-new", "--name", "operator"]);
    let op_shielded = field(&op, "shielded address:").to_string();
    let op_funding = field(&op, "funding address:").to_string();
    let vault = hex::encode(script_of(&op_funding).as_bytes());
    let written = cli.ok(&[
        "profile-new",
        "--name",
        "ws",
        "--network",
        "regtest",
        "--activation",
        "12",
        "--vault-script",
        &vault,
        "--operator-address",
        &op_shielded,
        "--carrier",
        "witness-wayscript",
    ]);
    assert!(
        written.contains("\"carrier\": \"witness-wayscript\""),
        "{written}"
    );
    // regtest is the drafts' own stand; the warning is for the networks
    // without them
    assert!(!written.contains("WARNING"), "{written}");
    let alice = cli.ok(&["wallet-new", "--name", "alice"]);
    let alice_funding = field(&alice, "funding address:").to_string();
    shared.fund(&script_of(&alice_funding), 200_000);
    shared.mine(1);

    let minted = cli.ok(&[
        "mint",
        "--name",
        "alice",
        "--amount",
        "5000",
        "--fee-rate",
        "1",
    ]);
    assert!(
        minted.contains("commit ") && minted.contains("reveal "),
        "{minted}"
    );
    let mint_vb = pair_vb(&minted);
    // one byte more than the branch's pair: the hash-type byte
    assert!(mint_vb < 500, "{mint_vb} vB for the mint's pair");
    check_pair_wayscript(&shared);
    shared.mine(2);
    assert!(
        shared
            .utxos(&script_of(&op_funding))
            .iter()
            .any(|(_, v, _)| *v == 5000),
        "vault paid"
    );
    for i in 3..6 {
        shared.mine(i);
    }
    let synced = cli.ok(&["sync"]);
    assert!(synced.contains("accepted: 1"), "{synced}");
    assert_eq!(balance(&cli.ok(&["scan", "--name", "alice"])), 5000);

    // a deployment under the branch's rules over the same chain sees
    // nothing: another head, another leaf version
    let text = std::fs::read_to_string(&cli.profile).unwrap().replace(
        "\"carrier\": \"witness-wayscript\"",
        "\"carrier\": \"witness-shrincs\"",
    );
    assert!(text.contains("witness-shrincs"));
    std::fs::write(dir.join("branch.json"), text).unwrap();
    let other_dir = dir.join("branch");
    std::fs::create_dir_all(&other_dir).unwrap();
    std::fs::copy(dir.join("pass"), other_dir.join("pass")).unwrap();
    let o = Cli {
        data: other_dir,
        profile: dir.join("branch.json"),
        chain: cli.chain.clone(),
    };
    let s = o.ok(&["sync"]);
    assert!(s.contains("accepted: 0"), "{s}");
}
