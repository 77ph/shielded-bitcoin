#!/usr/bin/env python3
"""The witness carrier's reveal on a public network with the drafted rules:
SHRINCSnet, a custom signet (https://shrincsnet.com/, read 22 December 2026)
that runs P2MR (BIP 360) with OP_CHECKSHRINCS in tapscript leaves from
height 1850.

Backs docs/POST-QUANTUM.md §5.1i. Standard library only, and no node of our
own: coins come from the network's faucet, transactions go out through its
explorer's REST API, and what was mined is read back from there. So what is
shown is what that network's nodes relayed and mined, as its explorer
reports it; nothing here validates a block.

    python3 -I shrincsnet.py <shrincs-bip checkout at 9a04e76> <state file>

One SHRINCS key signs a chain of reveals, each spending the output the one
before it made:

    faucet -> A0 -> A1 -> A2 -> A3 -> A4
              ctr 0  ctr 1 ctr 2 stateless

A_i is a two-leaf P2MR output; the leaf spent is

    <48-byte SHRINCS key> OP_CHECKSHRINCS OP_FALSE OP_IF <envelope i> OP_ENDIF

and its sibling the same key with no envelope. The first reveal also makes a
ONE-leaf output, which a last transaction tries to spend (counter 3): the
network's notes call one-leaf trees non-standard, and this records what its
policy does with one.

The stateful counter of a key must never sign two messages. The state file
records every counter with the message it signed BEFORE the signature is
made, and a rerun resumes from it; a counter recorded for another message
stops the script.
"""
import hashlib, hmac, importlib, json, os, struct, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reveal_check as R
from regtest_hashcover import segwit_address, leaf_script, OP_CHECKSHRINCS, KEY_VERSION, CTX, LEAF

API = "https://mempool.shrincsnet.com/api"
FAUCET = "https://faucet.shrincsnet.com/api"
AGENT = {"User-Agent": "python-urllib"}

def http(url, data=None, ctype=None):
    h = dict(AGENT)
    if ctype: h["Content-Type"] = ctype
    for attempt in range(6):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=40) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")
            if e.code in (429, 502, 503, 504) and attempt < 5:
                time.sleep(15); continue
            return e.code, body
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt == 5: return 0, str(e)
            time.sleep(15)

def get_json(path):
    c, b = http(API + path)
    if c != 200: raise SystemExit("GET %s: %s %s" % (path, c, b[:200]))
    return json.loads(b)

def branch(a, b):
    return R.tagged("TapBranch", min(a, b) + max(a, b))

def addrs_preview(pk):
    sib = R.tapleaf_hash(LEAF, R.pushdata(pk) + bytes([OP_CHECKSHRINCS]))
    leaf = R.tapleaf_hash(LEAF, leaf_script(pk, b"btc\x01"))
    return segwit_address("tb", 2, branch(leaf, sib))

def main():
    ref, state_path = sys.argv[1], sys.argv[2]
    sys.path.insert(0, ref)
    S = importlib.import_module("impl.shrincs")
    st = json.load(open(state_path)) if os.path.exists(state_path) else {"counters": {}, "tx": {}}
    def save():
        tmp = state_path + ".tmp"
        json.dump(st, open(tmp, "w"), indent=1); os.replace(tmp, state_path)

    # One key of this run. Depth 8 of the unbalanced tree: counters 0..3 are used.
    secret = R.sha(b"a wallet secret of this experiment only")
    seed = b"".join(hmac.new(secret, b"sb/shrincsnet/run-1" + bytes([i]), hashlib.sha256).digest() for i in range(2))[:48]
    sk, pk = S.shrincs_keygen(seed, bytes([S.FXMSS_SHAPE_UNBALANCED, 8]))

    def sig_size(ctr):
        return 5777 if ctr is None else 531 + -(-(ctr + 1) // 8) + 16 * (ctr + 1)
    if "--self-check" in sys.argv:
        # Sizes by counter, and the tree's depth, on a throwaway key: the run's own
        # key signs nothing that is not broadcast.
        t_sk, t_pk = S.shrincs_keygen(R.sha(b"throwaway")[:24] * 2, bytes([S.FXMSS_SHAPE_UNBALANCED, 8]))
        for c in (0, 1, 2, 3):
            m = R.sha(b"self-check %d" % c)
            g = S.shrincs_sign(m, CTX, t_sk, c, None)
            assert S.shrincs_verify(m, g, CTX, t_pk) and len(g) == sig_size(c), (c, len(g), sig_size(c))
        print("self-check: sizes by counter", [sig_size(c) for c in (0, 1, 2, 3)], "as signed; key", len(pk), "bytes")
        print("addresses", addrs_preview(pk))
        return

    real_env = R.envelope_of(R.parse_tx(bytes.fromhex(open(os.path.join(HERE, "data/reveal-2a70ba59.hex")).read().strip()))["vin"][0]["witness"][1])
    envs = [real_env, b"btc\x01" + bytes(696), b"btc\x01" + bytes(96), b"btc\x01" + bytes(696), b"btc\x01"]
    names = ["variant A envelope, stateful, counter 0", "700-byte envelope, stateful, counter 1",
             "100-byte envelope, stateful, counter 2", "700-byte envelope, stateless"]
    ctrs = [0, 1, 2, None]
    sibling_script = R.pushdata(pk) + bytes([OP_CHECKSHRINCS])
    sibling = R.tapleaf_hash(LEAF, sibling_script)
    scripts = [leaf_script(pk, e) for e in envs]
    leaves = [R.tapleaf_hash(LEAF, s) for s in scripts]
    spks = [b"\x52\x20" + branch(l, sibling) for l in leaves]
    addrs = [segwit_address("tb", 2, spk[2:]) for spk in spks]
    control = bytes([LEAF | 1]) + sibling
    # the one-leaf output: the root is the leaf hash, the control block one byte
    solo_script = leaf_script(pk, b"btc\x01one leaf")
    solo_leaf = R.tapleaf_hash(LEAF, solo_script)
    solo_spk = b"\x52\x20" + solo_leaf
    SOLO_VALUE = 30000

    out = {"network": "SHRINCSnet (custom signet), through " + API, "key_bytes": len(pk), "addresses": addrs,
           "tip_at_start": get_json("/blocks/tip/height")}
    rate = max(2, int(get_json("/v1/fees/recommended").get("fastestFee", 1)))
    out["feerate_sat_vb"] = rate

    def sign(msg, ctr):
        """Sign, with the counter bound to this one message in the state file first."""
        if ctr is None:
            return S.shrincs_sign(msg, CTX, sk, None, None)
        k = str(ctr)
        if k in st["counters"]:
            if st["counters"][k] != msg.hex():
                raise SystemExit("counter %d is recorded for another message: refusing to sign" % ctr)
        else:
            st["counters"][k] = msg.hex(); save()
        return S.shrincs_sign(msg, CTX, sk, ctr, None)

    def wait_confirmed(txid, what):
        for _ in range(120):
            c, b = http(API + "/tx/" + txid + "/status")
            if c == 200 and json.loads(b).get("confirmed"): return json.loads(b)
            time.sleep(20)
        raise SystemExit("%s %s not confirmed in 40 minutes" % (what, txid))

    def broadcast(tx):
        return http(API + "/tx", data=R.ser_tx(tx).hex().encode(), ctype="text/plain")

    # ---- funding: the faucet pays A0, so its transaction is the first commit
    if "funding" not in st["tx"]:
        c, b = http(FAUCET + "/challenge")
        if c != 200: raise SystemExit("faucet challenge: %s %s" % (c, b[:200]))
        ch = json.loads(b); n = 0
        while int.from_bytes(hashlib.sha256(("%s:%d" % (ch["challenge"], n)).encode()).digest(), "big") >> (256 - ch["bits"]):
            n += 1
        c, b = http(FAUCET + "/claim", data=json.dumps({"address": addrs[0], "sats": 1000000,
                    "challenge": ch["challenge"], "nonce": str(n)}).encode(), ctype="application/json")
        if c != 200: raise SystemExit("faucet claim: %s %s" % (c, b[:300]))
        st["tx"]["funding"] = json.loads(b)["txid"]; save()
    out["funding_txid"] = st["tx"]["funding"]
    wait_confirmed(st["tx"]["funding"], "funding")
    f = get_json("/tx/" + st["tx"]["funding"])
    vout = [i for i, o in enumerate(f["vout"]) if o["scriptpubkey"] == spks[0].hex()][0]
    out["funding_output_type"] = f["vout"][vout].get("scriptpubkey_type")
    prev = {"txid": st["tx"]["funding"], "vout": vout, "value": f["vout"][vout]["value"], "script": spks[0]}

    def spend(prev, script, leaf, ctl, outputs, ctr, key):
        """A reveal of `prev` under `script`; the fee comes off the first output."""
        tx = {"version": struct.pack("<I", 2), "locktime": bytes(4),
              "vin": [{"outpoint": bytes.fromhex(prev["txid"])[::-1] + struct.pack("<I", prev["vout"]), "script_sig": b"",
                       "sequence": struct.pack("<I", 0xfffffffd), "witness": []}],
              "vout": [dict(o) for o in outputs]}
        # the signature's size is fixed by the counter before anything is signed
        size = sig_size(ctr)
        tx["vin"][0]["witness"] = [bytes(size), script, ctl]
        fee = rate * R.vsize(tx) + 20
        tx["vout"][0]["value"] -= fee
        if key in st["tx"]:
            return R.parse_tx(bytes.fromhex(st["tx"][key]["hex"])), fee
        msg = R.sighash_script_path(tx, 0, [{"value": prev["value"], "script": prev["script"]}], 0, leaf, KEY_VERSION)
        sig = sign(msg, ctr)
        assert len(sig) == size, (len(sig), size)
        assert S.shrincs_verify(msg, sig, CTX, pk)
        tx["vin"][0]["witness"][0] = sig
        st["tx"][key] = {"hex": R.ser_tx(tx).hex(), "txid": R.txid(tx)[::-1].hex()}; save()
        return tx, fee

    out["cases"] = []
    solo_prev = None
    for i in range(4):
        key = "reveal%d" % i
        outputs = [{"value": prev["value"], "script": spks[i + 1]}]
        if i == 0:
            outputs[0]["value"] -= SOLO_VALUE
            outputs.append({"value": SOLO_VALUE, "script": solo_spk})
        tx, fee = spend(prev, scripts[i], leaves[i], control, outputs, ctrs[i], key)
        txid = st["tx"][key]["txid"]
        c = {"case": names[i], "txid": txid, "signature_bytes": len(tx["vin"][0]["witness"][0]), "script_bytes": len(scripts[i]),
             "envelope_bytes": len(envs[i]), "control_block_bytes": len(control), "fee_sat": fee, "model_vsize": R.vsize(tx)}
        if not st["tx"][key].get("sent"):
            if i == 0:
                # one negative, with no further signature: a bit of this one flipped
                bad = {**tx, "vin": [dict(tx["vin"][0])]}
                w = bytearray(tx["vin"][0]["witness"][0]); w[40] ^= 1
                bad["vin"][0]["witness"] = [bytes(w)] + tx["vin"][0]["witness"][1:]
                code, body = broadcast(bad)
                st["negative"] = "refused (%s): %s" % (code, body.strip()[:200]) if code != 200 else "ACCEPTED " + body
                save()
                if code == 200: raise SystemExit("the network took a reveal with a damaged signature: " + body)
            code, body = broadcast(tx)
            if code != 200 and "already" not in body.lower():
                c["broadcast"] = "refused (%s): %s" % (code, body.strip()[:300])
                out["cases"].append(c); out["stopped"] = "reveal %d was not relayed" % i
                print(json.dumps(out, indent=1)); return
            st["tx"][key]["sent"] = True; save()
        s = wait_confirmed(txid, key)
        got = get_json("/tx/" + txid)
        c["block_height"] = s["block_height"]
        c["weight"], c["vsize"] = got["weight"], -(-got["weight"] // 4)
        c["spent_output_type"] = got["vin"][0]["prevout"].get("scriptpubkey_type")
        w = bytes.fromhex(got["vin"][0]["witness"][1])
        assert w[0] == 48 and w[49:52] == bytes([OP_CHECKSHRINCS, 0x00, 0x63]) and w[-1] == 0x68
        o = 52; back = b""
        while o < len(w) - 1:
            op = w[o]
            if op <= 75: l, o = op, o + 1
            elif op == 0x4c: l, o = w[o + 1], o + 2
            else: l, o = struct.unpack_from("<H", w, o + 1)[0], o + 3
            back += w[o:o + l]; o += l
        c["envelope_read_back"] = back == envs[i]
        c["signature_read_back"] = got["vin"][0]["witness"][0] == tx["vin"][0]["witness"][0].hex()
        assert c["envelope_read_back"] and c["signature_read_back"] and c["vsize"] == c["model_vsize"]
        out["cases"].append(c)
        if i == 0:
            solo_prev = {"txid": txid, "vout": 1, "value": SOLO_VALUE, "script": solo_spk}
        prev = {"txid": txid, "vout": 0, "value": tx["vout"][0]["value"], "script": spks[i + 1]}
    out["negative_damaged_signature"] = st.get("negative")
    out["left_unspent"] = {"txid": prev["txid"], "vout": 0, "value": prev["value"], "address": addrs[4]}

    # ---- the one-leaf output: does the network's policy relay its spend?
    tx, fee = spend(solo_prev, solo_script, solo_leaf, bytes([LEAF | 1]), [{"value": SOLO_VALUE, "script": spks[4]}], 3, "solo")
    p = {"txid": st["tx"]["solo"]["txid"], "signature_bytes": len(tx["vin"][0]["witness"][0]), "control_block_bytes": 1, "fee_sat": fee}
    if not st["tx"]["solo"].get("sent"):
        code, body = broadcast(tx)
        if code == 200 or "already" in body.lower():
            st["tx"]["solo"]["sent"] = True
        else:
            st["tx"]["solo"]["refused"] = "refused (%s): %s" % (code, body.strip()[:300])
        save()
    if st["tx"]["solo"].get("sent"):
        s = wait_confirmed(p["txid"], "solo")
        p["relayed_and_mined_at"] = s["block_height"]
        p["vsize"] = -(-get_json("/tx/" + p["txid"])["weight"] // 4)
    else:
        p["broadcast"] = st["tx"]["solo"]["refused"]
    out["one_leaf_tree"] = p
    out["counters_used"] = sorted(int(k) for k in st["counters"])
    out["tip_at_end"] = get_json("/blocks/tip/height")
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
