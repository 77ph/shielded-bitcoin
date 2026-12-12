#!/usr/bin/env python3
"""The witness carrier's commit and reveal accepted by a node: regtest of the
Bitcoin Core branch that implements P2MR (BIP 360) with OP_CHECKSHRINCS
(bitcoin-hashcover/bitcoin, branch p2mr-checkshrincs).

Backs docs/POST-QUANTUM.md §5.1f. Standard library only.

    python3 regtest_hashcover.py <shrincs-bip checkout> <dir of bitcoind and bitcoin-cli> <empty data dir> [--stateless] [--relay] [--envelope-file <file>] [--chunk <bytes>]

With --relay a second node is started and the reveal must reach its mempool
over the peer connection; that needs a node whose policy admits SHRINCS
signatures (hashcover-relay.patch beside this file).

The script starts its own regtest node, funds a wallet, and for each case
builds a commit to a single-leaf P2MR output whose leaf is

    <48-byte SHRINCS key> OP_CHECKSHRINCS OP_FALSE OP_IF <envelope in 520-byte chunks> OP_ENDIF

and a reveal that spends it with one SHRINCS signature. It asks the node's
mempool, then mines both, and reads the reveal back from the block.
"""
import hashlib, hmac, importlib, json, os, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reveal_check as R

OP_CHECKSHRINCS = 0xD2
KEY_VERSION = 0x03
CTX = b"bitcoin/tapscript"
LEAF = 0xC0

# ---------------------------------------------------------------- bech32m (BIP 350)
CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def _polymod(v):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; c = 1
    for x in v:
        b = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
        for i in range(5): c ^= g[i] if (b >> i) & 1 else 0
    return c
def _bits(data, f, t):
    acc = 0; n = 0; out = []
    for b in data:
        acc = (acc << f) | b; n += f
        while n >= t: n -= t; out.append((acc >> n) & ((1 << t) - 1))
    if n: out.append((acc << (t - n)) & ((1 << t) - 1))
    return out
def segwit_address(hrp, version, program):
    d = [version] + _bits(program, 8, 5)
    e = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    p = _polymod(e + d + [0] * 6) ^ 0x2bc830a3
    return hrp + "1" + "".join(CH[x] for x in d + [(p >> 5 * (5 - i)) & 31 for i in range(6)])

CHUNK = int(sys.argv[sys.argv.index("--chunk") + 1]) if "--chunk" in sys.argv else 520

def leaf_script(pk, envelope):
    # 520 bytes is tapscript's push limit; the branch's head of 12 December (f546324)
    # allows 6 000 in a tapscript that contains OP_CHECKSHRINCS*.
    chunks = [envelope[i:i + CHUNK] for i in range(0, len(envelope), CHUNK)]
    return R.pushdata(pk) + bytes([OP_CHECKSHRINCS]) + b"\x00\x63" + b"".join(R.pushdata(c) for c in chunks) + b"\x68"

def main():
    ref, bindir, datadir = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.path.insert(0, ref)
    S = importlib.import_module("impl.shrincs")
    base = [os.path.join(bindir, "bitcoin-cli"), "-regtest", "-datadir=" + datadir]
    def cli(*a, wallet=True, ok=True):
        # Parameters go through stdin: a large transaction does not fit an argument.
        r = subprocess.run(base + (["-rpcwallet=w"] if wallet else []) + ["-stdin", str(a[0])],
                           input="\n".join(str(x) for x in a[1:]), capture_output=True, text=True)
        if r.returncode != 0:
            if ok: raise SystemExit("bitcoin-cli %s: %s" % (a[0], r.stderr.strip()))
            return {"error": r.stderr.strip()}
        o = r.stdout.strip()
        try: return json.loads(o)
        except ValueError: return o

    subprocess.run([os.path.join(bindir, "bitcoind"), "-regtest", "-datadir=" + datadir, "-daemon", "-fallbackfee=0.0001",
                    "-txindex=1", "-listen=1", "-bind=127.0.0.1:18555", "-rpcport=18556"], check=True, capture_output=True)
    base.append("-rpcport=18556")
    relay = "--relay" in sys.argv
    d2 = datadir.rstrip("/") + "-peer"
    def cli2(*a):
        r = subprocess.run([os.path.join(bindir, "bitcoin-cli"), "-regtest", "-datadir=" + d2, "-rpcport=18558"] + [str(x) for x in a],
                           capture_output=True, text=True)
        try: return json.loads(r.stdout)
        except ValueError: return r.stdout.strip() or {"error": r.stderr.strip()}
    if relay:
        # A second node of the same build, connected to the first, with no wallet: it only relays.
        os.makedirs(d2, exist_ok=True)
        subprocess.run([os.path.join(bindir, "bitcoind"), "-regtest", "-datadir=" + d2, "-daemon", "-listen=0",
                        "-connect=127.0.0.1:18555", "-rpcport=18558"], check=True, capture_output=True)
    for _ in range(60):
        if isinstance(cli("getblockcount", wallet=False, ok=False), int): break
        time.sleep(1)
    out = {"node": cli("getnetworkinfo", wallet=False)["subversion"]}
    try:
        cli("createwallet", "w", wallet=False)
        mine_to = cli("getnewaddress", "", "bech32")
        cli("generatetoaddress", 110, mine_to)
        info = cli("getdeploymentinfo", wallet=False)
        out["deployments"] = {k: v.get("active") for k, v in info["deployments"].items()}
        secret = R.sha(b"a wallet secret of this experiment only")
        U1 = bytes([S.FXMSS_SHAPE_UNBALANCED, 1])
        real_env = R.envelope_of(R.parse_tx(bytes.fromhex(open(os.path.join(HERE, "data/reveal-2a70ba59.hex")).read().strip()))["vin"][0]["witness"][1])
        cases = [("variant A envelope, stateful", real_env, 0), ("700-byte envelope, stateful", b"btc\x01" + bytes(696), 0)]
        if "--stateless" in sys.argv:
            cases += [("variant A envelope, stateless", real_env, None), ("700-byte envelope, stateless", b"btc\x01" + bytes(696), None)]
        # An envelope from a file (for example a batch of transfers with its proof,
        # experiments/plonky2-zk-shrink --bin envelope); what the block gives back is
        # written beside it as <file>.mined for the envelope's own checker.
        # The option may be given several times: one commit and reveal a file, in that order.
        env_files = [sys.argv[i + 1] for i, x in enumerate(sys.argv) if x == "--envelope-file"]
        if env_files:
            cases = [("the envelope file (%s), stateful" % os.path.basename(x), open(x, "rb").read(), 0) for x in env_files]
        out["cases"] = []
        for name, env, ctr in cases:
            # The commit, funded by the wallet with a placeholder program, so that
            # its inputs and change are fixed before the reveal key is derived.
            value = 0.0002 if len(env) < 20000 else 0.002
            dummy = segwit_address("bcrt", 2, bytes(32))
            raw = cli("createrawtransaction", "[]", json.dumps([{dummy: value}]))
            funded = cli("fundrawtransaction", raw, json.dumps({"changePosition": 1, "lockUnspents": True}))
            commit = R.parse_tx(bytes.fromhex(funded["hex"]))
            assert commit["vout"][0]["script"] == b"\x52\x20" + bytes(32)
            back = cli("getnewaddress", "", "bech32")
            back_spk = bytes.fromhex(cli("getaddressinfo", back)["scriptPubKey"])
            fee = (3000 if ctr is None else 1600) + (len(env) // 4 if len(env) >= 20000 else 0)
            reveal = {"version": struct.pack("<I", 2), "locktime": bytes(4),
                      "vin": [{"outpoint": bytes(36), "script_sig": b"", "sequence": struct.pack("<I", 0xfffffffd), "witness": []}],
                      "vout": [{"value": commit["vout"][0]["value"] - fee, "script": back_spk}]}
            # One key for this one reveal: everything that fixes its message but the key.
            skel = {**commit, "vout": [dict(o) for o in commit["vout"]]}; skel["vout"][0]["script"] = b""
            binding = R.sha(bytes([LEAF, OP_CHECKSHRINCS, KEY_VERSION]) + CTX + R.sha(R.ser_tx(skel, witness=False))
                            + R.sha(R.ser_tx(reveal, witness=False)) + R.sha(env))
            seed = b"".join(hmac.new(secret, b"sb/reveal-key/experiment" + bytes([i]) + binding, hashlib.sha256).digest() for i in range(2))[:48]
            sk, pk = S.shrincs_keygen(seed, U1)
            script = leaf_script(pk, env)
            leaf = R.tapleaf_hash(LEAF, script)
            commit["vout"][0]["script"] = b"\x52\x20" + leaf       # a single leaf: the root is the leaf hash
            signed = cli("signrawtransactionwithwallet", R.ser_tx(commit, witness=False).hex())
            assert signed["complete"]
            commit_tx = R.parse_tx(bytes.fromhex(signed["hex"]))
            reveal["vin"][0]["outpoint"] = R.txid(commit_tx) + struct.pack("<I", 0)
            msg = R.sighash_script_path(reveal, 0, [commit_tx["vout"][0]], 0, leaf, KEY_VERSION)
            sig = S.shrincs_sign(msg, CTX, sk, ctr, None)
            assert S.shrincs_verify(msg, sig, CTX, pk)
            control = bytes([LEAF | 1])
            def with_sig(s):
                r = {**reveal, "vin": [dict(reveal["vin"][0])]}; r["vin"][0]["witness"] = [s, script, control]; return r
            good = with_sig(sig)
            c = {"case": name, "signature_bytes": len(sig), "script_bytes": len(script), "envelope_bytes": len(env)}
            a = cli("testmempoolaccept", json.dumps([signed["hex"]]))[0]
            c["commit_mempool"] = a.get("allowed", a)
            c["commit_txid"] = cli("sendrawtransaction", signed["hex"])
            # Negatives first, against the node's script check.
            bad = bytearray(sig); bad[40] ^= 1
            wrong_ctx = S.shrincs_sign(msg, b"", sk, ctr, None)
            wrong_kv = S.shrincs_sign(R.sighash_script_path(reveal, 0, [commit_tx["vout"][0]], 0, leaf, 0), CTX, sk, ctr, None)
            neg = {}
            for label, s in (("one bit of the signature flipped", bytes(bad)), ("signed under an empty context", wrong_ctx),
                             ("signed over key_version 0", wrong_kv), ("hash type 0x00 appended", sig + b"\x00")):
                # Consensus, not policy: ask the node to assemble and validate a block with it, without submitting.
                t = cli("generateblock", mine_to, json.dumps([c["commit_txid"], R.ser_tx(with_sig(s)).hex()]), "false", ok=False)
                refused = isinstance(t, dict) and "error" in t
                neg[label] = "block refused: " + t["error"].splitlines()[-1][:140] if refused else "BLOCK ACCEPTED"
                assert refused
            # (When the script itself is invalid every variant above is refused for that reason.)
            dry = cli("generateblock", mine_to, json.dumps([c["commit_txid"], R.ser_tx(with_sig(sig)).hex()]), "false", ok=False)
            c["push_bytes"] = CHUNK
            if "hex" not in dry:
                # The script itself is refused (for example a push over the node's limit): record and go on.
                c["same_block_with_the_good_signature"] = "refused: " + dry["error"].splitlines()[-1][:160]
                out["cases"].append(c)
                continue
            c["same_block_with_the_good_signature"] = "valid"
            c["negatives"] = neg
            t = cli("testmempoolaccept", json.dumps([R.ser_tx(good).hex()]))[0]
            c["reveal_mempool"] = "allowed" if t.get("allowed") else "refused by policy: " + str(t.get("reject-reason"))
            if t.get("allowed"):
                c["reveal_txid"] = cli("sendrawtransaction", R.ser_tx(good).hex())
                if relay:
                    seen = False
                    for _ in range(60):
                        e = cli2("getmempoolentry", c["reveal_txid"])
                        if isinstance(e, dict) and "vsize" in e: seen = True; break
                        time.sleep(1)
                    c["reached_the_peer_mempool"] = seen
                    assert seen
                blk = cli("generatetoaddress", 1, mine_to)[0]
            else:
                # Not relayed by this node's policy: put both in a block directly, which is the consensus check.
                blk = cli("generateblock", mine_to, json.dumps([c["commit_txid"], R.ser_tx(good).hex()]))["hash"]
                c["reveal_txid"] = R.txid(good)[::-1].hex()
            got = cli("getrawtransaction", c["reveal_txid"], 2, blk, wallet=False)
            c["mined_in_block"] = got.get("blockhash") == blk
            c["reveal_weight"], c["reveal_vsize"] = got["weight"], got["vsize"]
            c["commit_vsize"] = cli("getrawtransaction", c["commit_txid"], 2, blk, wallet=False)["vsize"]
            c["spent_output_type"] = got["vin"][0]["prevout"]["scriptPubKey"].get("type")
            c["model_vsize"] = R.vsize(good)
            assert c["mined_in_block"] and c["model_vsize"] == c["reveal_vsize"]
            # The envelope is read back from the mined witness.
            w = bytes.fromhex(got["vin"][0]["txinwitness"][1])
            assert w[0] == 48 and w[49:52] == bytes([OP_CHECKSHRINCS, 0x00, 0x63]) and w[-1] == 0x68
            o = 52; back_env = b""
            while o < len(w) - 1:
                op = w[o]
                if op <= 75: l, o = op, o + 1
                elif op == 0x4c: l, o = w[o + 1], o + 2
                else: l, o = struct.unpack_from("<H", w, o + 1)[0], o + 3
                back_env += w[o:o + l]; o += l
            c["envelope_read_back"] = back_env == env
            assert c["envelope_read_back"]
            if env_files:
                open(env_files[len(out["cases"])] + ".mined", "wb").write(back_env)
                open(env_files[len(out["cases"])] + ".height", "w").write(str(cli("getblockcount", wallet=False)))
            out["cases"].append(c)
    finally:
        cli("stop", wallet=False, ok=False)
        if relay: cli2("stop")
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
