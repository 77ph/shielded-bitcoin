#!/usr/bin/env python3
"""The run of shrincsnet.py continued on a node of our own (docs/POST-QUANTUM.md §5.1i).

    python3 -I shrincsnet_node.py <shrincs-bip checkout at 9a04e76> <the run's state file> <bitcoin-cli> [cli options...]

The node is the network's, built from source and synchronised (see the README).
One more spend by the run's key, counter 4, of the output the run left:

  * five damaged copies of it are put to the node's `testmempoolaccept`, which
    answers with a reason and broadcasts nothing;
  * the sound one is put to the same call, then sent through the node, and the
    script waits until the node has it in a block.

All six are made from ONE signature: the copies change the signature's bytes,
the script, the control block or an output, never the signed message. The
counter is recorded in the state file with its message before the signature
is made, as in shrincsnet.py; a rerun finds the transaction in the file and
signs nothing.
"""
import hashlib, hmac, importlib, json, os, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reveal_check as R
from regtest_hashcover import segwit_address, leaf_script, OP_CHECKSHRINCS, KEY_VERSION, CTX, LEAF

CTR = 4
PREV = {"txid": "ba55f305a997efc7ccbd99a9681132af92c84b0030cb2aca7c0b0c1385f4d7ff", "vout": 0, "value": 961920}
RATE = 2

def main():
    ref, state_path, cli = sys.argv[1], sys.argv[2], sys.argv[3:]
    sys.path.insert(0, ref)
    S = importlib.import_module("impl.shrincs")
    st = json.load(open(state_path))
    def save():
        tmp = state_path + ".tmp"
        json.dump(st, open(tmp, "w"), indent=1); os.replace(tmp, state_path)
    def rpc(*a):
        p = subprocess.run(cli + list(a), capture_output=True, text=True)
        if p.returncode: raise SystemExit("%s: %s" % (a[0], p.stderr.strip()[:300]))
        return json.loads(p.stdout) if p.stdout.strip()[:1] in "[{" else p.stdout.strip()

    # the run's key, as shrincsnet.py derives it
    secret = R.sha(b"a wallet secret of this experiment only")
    seed = b"".join(hmac.new(secret, b"sb/shrincsnet/run-1" + bytes([i]), hashlib.sha256).digest() for i in range(2))[:48]
    sk, pk = S.shrincs_keygen(seed, bytes([S.FXMSS_SHAPE_UNBALANCED, 8]))
    branch = lambda a, b: R.tagged("TapBranch", min(a, b) + max(a, b))
    sibling = R.tapleaf_hash(LEAF, R.pushdata(pk) + bytes([OP_CHECKSHRINCS]))
    script = leaf_script(pk, b"btc\x01")            # the last output of the run: an empty envelope
    leaf = R.tapleaf_hash(LEAF, script)
    spk = b"\x52\x20" + branch(leaf, sibling)
    control = bytes([LEAF | 1]) + sibling

    out = {"node": rpc("getnetworkinfo")["subversion"], "tip_at_start": rpc("getblockcount")}
    u = rpc("gettxout", PREV["txid"], str(PREV["vout"]))
    key = "node1"
    if key not in st["tx"]:
        assert u and u["scriptPubKey"]["hex"] == spk.hex() and round(u["value"] * 1e8) == PREV["value"], u
    size = 531 + -(-(CTR + 1) // 8) + 16 * (CTR + 1)
    tx = {"version": struct.pack("<I", 2), "locktime": bytes(4),
          "vin": [{"outpoint": bytes.fromhex(PREV["txid"])[::-1] + struct.pack("<I", PREV["vout"]), "script_sig": b"",
                   "sequence": struct.pack("<I", 0xfffffffd), "witness": [bytes(size), script, control]}],
          "vout": [{"value": PREV["value"], "script": spk}]}
    fee = RATE * R.vsize(tx) + 20
    tx["vout"][0]["value"] -= fee
    if key in st["tx"]:
        tx = R.parse_tx(bytes.fromhex(st["tx"][key]["hex"]))
    else:
        msg = R.sighash_script_path(tx, 0, [{"value": PREV["value"], "script": spk}], 0, leaf, KEY_VERSION)
        k = str(CTR)
        if k in st["counters"] and st["counters"][k] != msg.hex():
            raise SystemExit("counter %d is recorded for another message: refusing to sign" % CTR)
        st["counters"][k] = msg.hex(); save()
        sig = S.shrincs_sign(msg, CTX, sk, CTR, None)
        assert len(sig) == size and S.shrincs_verify(msg, sig, CTX, pk)
        tx["vin"][0]["witness"][0] = sig
        st["tx"][key] = {"hex": R.ser_tx(tx).hex(), "txid": R.txid(tx)[::-1].hex()}; save()
    txid = st["tx"][key]["txid"]
    sig, good = tx["vin"][0]["witness"][0], R.ser_tx(tx).hex()

    def variant(w=None, vout=None):
        t = {**tx, "vin": [dict(tx["vin"][0])], "vout": [dict(o) for o in tx["vout"]]}
        if w: t["vin"][0]["witness"] = w
        if vout is not None: t["vout"][0]["value"] = vout
        return R.ser_tx(t).hex()
    flip = lambda b, i: bytes(b[:i]) + bytes([b[i] ^ 1]) + bytes(b[i + 1:])
    negatives = [
        ("one bit of the signature flipped", variant([flip(sig, 40), script, control])),
        ("the signature one byte short", variant([sig[:-1], script, control])),
        ("another envelope in the script", variant([sig, leaf_script(pk, b"btc\x02"), control])),
        ("one bit of the control block's sibling flipped", variant([sig, script, flip(control, 5)])),
        ("one satoshi less in the output (another message)", variant(vout=tx["vout"][0]["value"] - 1)),
    ]
    out["signature_bytes"], out["counter"], out["fee_sat"], out["model_vsize"] = len(sig), CTR, fee, R.vsize(tx)
    out["negatives"] = []
    if not st["tx"][key].get("sent"):
        for name, hexa in negatives:
            r = rpc("testmempoolaccept", json.dumps([hexa]))[0]
            if r["allowed"]: raise SystemExit("the node would take: " + name)
            out["negatives"].append({"case": name, "allowed": False, "reject_reason": r.get("reject-reason")})
        st["negatives_node"] = out["negatives"]; save()
        r = rpc("testmempoolaccept", json.dumps([good]))[0]
        out["sound"] = {"txid": txid, "allowed": r["allowed"], "vsize": r.get("vsize"), "reject_reason": r.get("reject-reason")}
        if not r["allowed"]:
            print(json.dumps(out, indent=1)); return
        assert rpc("sendrawtransaction", good) == txid
        st["tx"][key]["sent"] = True; save()
    else:
        out["negatives"] = st.get("negatives_node"); out["sound"] = {"txid": txid, "allowed": True}
    for _ in range(160):
        g = rpc("getrawtransaction", txid, "1")
        if g.get("confirmations"): break
        time.sleep(15)
    else:
        raise SystemExit("%s not in a block after 40 minutes" % txid)
    h = rpc("getblockheader", g["blockhash"])
    out["sound"].update({"block_height": h["height"], "blockhash": g["blockhash"], "weight": g["weight"], "vsize": g["vsize"],
                         "signature_read_back": g["vin"][0]["txinwitness"][0] == sig.hex()})
    assert out["sound"]["signature_read_back"] and g["vsize"] == out["model_vsize"]
    out["peers"] = rpc("getconnectioncount")
    out["counters_used"] = sorted(int(k) for k in st["counters"])
    out["left_unspent"] = {"txid": txid, "vout": 0, "value": tx["vout"][0]["value"], "address": segwit_address("tb", 2, spk[2:])}
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
