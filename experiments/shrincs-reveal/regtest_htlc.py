#!/usr/bin/env python3
"""The swap's Bitcoin HTLC (docs/SWAP.md §9) as a P2MR output with OP_CHECKSHRINCS,
on a regtest node of the Bitcoin Core branch that implements both
(bitcoin-hashcover/bitcoin, branch p2mr-checkshrincs).

Backs docs/POST-QUANTUM.md §5.1h. Standard library only.

    python3 regtest_htlc.py <shrincs-bip checkout> <dir of bitcoind and bitcoin-cli> <empty data dir>

The output has two leaves and no key path:

    claim:   OP_SHA256 <H> OP_EQUALVERIFY <X's 48-byte SHRINCS key> OP_CHECKSHRINCS
    refund:  <T> OP_CHECKLOCKTIMEVERIFY OP_DROP <Y's 48-byte SHRINCS key> OP_CHECKSHRINCS

Y funds and can refund from height T; X claims with the preimage. The script runs
one HTLC to a claim and one to a refund, asks the node to validate blocks with
spends that must fail, and claims a second output on the claim's script through
the key's stateless half.
"""
import hashlib, hmac, importlib, json, os, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reveal_check as R
from regtest_hashcover import segwit_address

OP_CHECKSHRINCS = 0xD2
KEY_VERSION = 0x03
CTX = b"bitcoin/tapscript"
LEAF = 0xC0
OP_SHA256, OP_EQUALVERIFY, OP_CLTV, OP_DROP = 0xA8, 0x88, 0xB1, 0x75


def scriptnum(n):
    b = bytearray()
    while n:
        b.append(n & 0xFF); n >>= 8
    if b and b[-1] & 0x80: b.append(0)
    return bytes(b)


def claim_leaf(h, pk): return bytes([OP_SHA256]) + R.pushdata(h) + bytes([OP_EQUALVERIFY]) + R.pushdata(pk) + bytes([OP_CHECKSHRINCS])
def refund_leaf(t, pk): return R.pushdata(scriptnum(t)) + bytes([OP_CLTV, OP_DROP]) + R.pushdata(pk) + bytes([OP_CHECKSHRINCS])
def branch(a, b): return R.tagged("TapBranch", min(a, b) + max(a, b))


def main():
    ref, bindir, datadir = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.path.insert(0, ref)
    S = importlib.import_module("impl.shrincs")
    base = [os.path.join(bindir, "bitcoin-cli"), "-regtest", "-datadir=" + datadir, "-rpcport=18556"]

    def cli(*a, wallet=True, ok=True):
        r = subprocess.run(base + (["-rpcwallet=w"] if wallet else []) + ["-stdin", str(a[0])],
                           input="\n".join(str(x) for x in a[1:]), capture_output=True, text=True)
        if r.returncode != 0:
            if ok: raise SystemExit("bitcoin-cli %s: %s" % (a[0], r.stderr.strip()))
            return {"error": r.stderr.strip()}
        o = r.stdout.strip()
        try: return json.loads(o)
        except ValueError: return o

    subprocess.run([os.path.join(bindir, "bitcoind"), "-regtest", "-datadir=" + datadir, "-daemon", "-fallbackfee=0.0001",
                    "-txindex=1", "-listen=0", "-rpcport=18556"], check=True, capture_output=True)
    for _ in range(60):
        if isinstance(cli("getblockcount", wallet=False, ok=False), int): break
        time.sleep(1)
    out = {"node": cli("getnetworkinfo", wallet=False)["subversion"], "today_p2wsh": {"claim_vsize": 139, "refund_vsize": 130}}
    U1 = bytes([S.FXMSS_SHAPE_UNBALANCED, 1])
    try:
        cli("createwallet", "w", wallet=False)
        mine_to = cli("getnewaddress", "", "bech32")
        cli("generatetoaddress", 110, mine_to)

        def block_with(txs):
            """Consensus only: the node assembles and validates a block, without submitting it."""
            t = cli("generateblock", mine_to, json.dumps(txs), "false", ok=False)
            return "valid" if "hex" in t else "block refused: " + t["error"].splitlines()[-1][:150]

        def spend(prev_tx, vout, fee, back_spk, locktime=0):
            return {"version": struct.pack("<I", 2), "locktime": struct.pack("<I", locktime),
                    "vin": [{"outpoint": R.txid(prev_tx) + struct.pack("<I", vout), "script_sig": b"",
                             "sequence": struct.pack("<I", 0xfffffffd), "witness": []}],
                    "vout": [{"value": prev_tx["vout"][vout]["value"] - fee, "script": back_spk}]}

        def new_spk():
            return bytes.fromhex(cli("getaddressinfo", cli("getnewaddress", "", "bech32"))["scriptPubKey"])

        def htlc(tag, t_delta):
            """One swap: X's claim key from the swap's identifier, Y's refund key from everything
            that fixes the refund's message but the key (the rule of §5.1e)."""
            swap_id = R.sha(b"swap " + tag)
            s = R.sha(b"preimage " + tag)
            h = R.sha(s)
            T = cli("getblockcount", wallet=False) + t_delta
            seed_x = b"".join(hmac.new(R.sha(b"X's wallet secret, this experiment only"), b"sb/htlc-claim/experiment" + bytes([i]) + swap_id,
                                       hashlib.sha256).digest() for i in range(2))[:48]
            sk_x, pk_x = S.shrincs_keygen(seed_x, U1)
            # Y: the funding transaction with a placeholder program, and the refund without its outpoint.
            value = 0.0005
            raw = cli("createrawtransaction", "[]", json.dumps([{segwit_address("bcrt", 2, bytes(32)): value}]))
            funded = cli("fundrawtransaction", raw, json.dumps({"changePosition": 1, "lockUnspents": True}))
            fund = R.parse_tx(bytes.fromhex(funded["hex"]))
            refund_spk, refund_fee = new_spk(), 1600
            skel = {**fund, "vout": [dict(o) for o in fund["vout"]]}; skel["vout"][0]["script"] = b""
            shape = {"version": struct.pack("<I", 2), "locktime": struct.pack("<I", T),
                     "vin": [{"outpoint": bytes(36), "script_sig": b"", "sequence": struct.pack("<I", 0xfffffffd), "witness": []}],
                     "vout": [{"value": fund["vout"][0]["value"] - refund_fee, "script": refund_spk}]}
            binding = R.sha(bytes([LEAF, OP_CHECKSHRINCS, KEY_VERSION]) + CTX + R.sha(R.ser_tx(skel, witness=False))
                            + R.sha(R.ser_tx(shape, witness=False)) + h + pk_x + struct.pack("<I", T))
            seed_y = b"".join(hmac.new(R.sha(b"Y's wallet secret, this experiment only"), b"sb/htlc-refund/experiment" + bytes([i]) + binding,
                                       hashlib.sha256).digest() for i in range(2))[:48]
            sk_y, pk_y = S.shrincs_keygen(seed_y, U1)
            lc, lr = claim_leaf(h, pk_x), refund_leaf(T, pk_y)
            hc, hr = R.tapleaf_hash(LEAF, lc), R.tapleaf_hash(LEAF, lr)
            root = branch(hc, hr)
            fund["vout"][0]["script"] = R.p2mr_script(root)
            signed = cli("signrawtransactionwithwallet", R.ser_tx(fund, witness=False).hex())
            assert signed["complete"]
            fund_tx = R.parse_tx(bytes.fromhex(signed["hex"]))
            return dict(s=s, h=h, T=T, sk_x=sk_x, pk_x=pk_x, sk_y=sk_y, pk_y=pk_y, lc=lc, lr=lr, hc=hc, hr=hr, root=root,
                        fund_hex=signed["hex"], fund=fund_tx, refund_spk=refund_spk, refund_fee=refund_fee,
                        address=segwit_address("bcrt", 2, root))

        def claim_tx(w, prev_tx, vout, back_spk, fee, ctr, preimage=None, sk=None):
            tx = spend(prev_tx, vout, fee, back_spk)
            msg = R.sighash_script_path(tx, 0, [prev_tx["vout"][vout]], 0, w["hc"], KEY_VERSION)
            sig = S.shrincs_sign(msg, CTX, sk or w["sk_x"], ctr, None)
            tx["vin"][0]["witness"] = [sig, preimage or w["s"], w["lc"], bytes([LEAF | 1]) + w["hr"]]
            return tx, sig, msg

        def refund_tx(w, sk=None, locktime=None):
            tx = spend(w["fund"], 0, w["refund_fee"], w["refund_spk"], w["T"] if locktime is None else locktime)
            msg = R.sighash_script_path(tx, 0, [w["fund"]["vout"][0]], 0, w["hr"], KEY_VERSION)
            sig = S.shrincs_sign(msg, CTX, sk or w["sk_y"], 0, None)
            tx["vin"][0]["witness"] = [sig, w["lr"], bytes([LEAF | 1]) + w["hc"]]
            return tx, sig

        # ---- 1. An HTLC that is claimed.
        w = htlc(b"one", 40)
        c = {"case": "claimed", "refund_height": w["T"], "claim_leaf_bytes": len(w["lc"]), "refund_leaf_bytes": len(w["lr"])}
        c["funding_mempool"] = cli("testmempoolaccept", json.dumps([w["fund_hex"]]))[0].get("allowed")
        fid = cli("sendrawtransaction", w["fund_hex"])
        back, fee = new_spk(), 1600
        good, sig, msg = claim_tx(w, w["fund"], 0, back, fee, 0)
        assert S.shrincs_verify(msg, sig, CTX, w["pk_x"])
        # The fixed spend signs to the same bytes again: a restored wallet repeats, it does not re-sign.
        c["signed_again_same_bytes"] = claim_tx(w, w["fund"], 0, back, fee, 0)[1] == sig
        c["signature_bytes"] = len(sig)
        early, _ = refund_tx(w)
        flipped = {**good, "vin": [dict(good["vin"][0])]}
        fb = bytearray(sig); fb[40] ^= 1
        flipped["vin"][0]["witness"] = [bytes(fb)] + good["vin"][0]["witness"][1:]
        c["negatives"] = {
            "claim with another preimage": block_with([fid, R.ser_tx(claim_tx(w, w["fund"], 0, back, fee, 0, preimage=R.sha(b"not it"))[0]).hex()]),
            "claim signed with the refund key": block_with([fid, R.ser_tx(claim_tx(w, w["fund"], 0, back, fee, 0, sk=w["sk_y"])[0]).hex()]),
            "claim with one bit of the signature flipped": block_with([fid, R.ser_tx(flipped).hex()]),
            "refund before its height": block_with([fid, R.ser_tx(early).hex()]),
            "refund before its height, lock time 0": block_with([fid, R.ser_tx(refund_tx(w, locktime=0)[0]).hex()]),
        }
        assert all(v != "valid" for v in c["negatives"].values()), c["negatives"]
        c["same_block_with_the_claim"] = block_with([fid, R.ser_tx(good).hex()])
        assert c["same_block_with_the_claim"] == "valid"
        t = cli("testmempoolaccept", json.dumps([R.ser_tx(good).hex()]))[0]
        c["claim_mempool"] = "allowed" if t.get("allowed") else "refused by policy: " + str(t.get("reject-reason"))
        cid = cli("sendrawtransaction", R.ser_tx(good).hex()) if t.get("allowed") else None
        if cid: blk = cli("generatetoaddress", 1, mine_to)[0]
        else:
            blk = cli("generateblock", mine_to, json.dumps([fid, R.ser_tx(good).hex()]))["hash"]; cid = R.txid(good)[::-1].hex()
        got = cli("getrawtransaction", cid, 2, blk, wallet=False)
        c["claim_vsize"], c["funding_vsize"] = got["vsize"], cli("getrawtransaction", fid, 2, blk, wallet=False)["vsize"]
        c["spent_output_type"] = got["vin"][0]["prevout"]["scriptPubKey"].get("type")
        # What the counterparty does: reads the preimage out of the block.
        c["preimage_read_from_block"] = R.sha(bytes.fromhex(got["vin"][0]["txinwitness"][1])) == w["h"]
        assert c["preimage_read_from_block"] and R.vsize(good) == c["claim_vsize"]

        # A second output on the same script: another outpoint, another message. Taken through the stateless half.
        raw = cli("createrawtransaction", "[]", json.dumps([{w["address"]: 0.0005}]))
        f2 = cli("signrawtransactionwithwallet", cli("fundrawtransaction", raw, json.dumps({"changePosition": 1}))["hex"])
        f2tx = R.parse_tx(bytes.fromhex(f2["hex"]))
        f2id = cli("sendrawtransaction", f2["hex"])
        second, sig2, _ = claim_tx(w, f2tx, 0, new_spk(), 3000, None)
        t = cli("testmempoolaccept", json.dumps([R.ser_tx(second).hex()]))[0]
        c["second_output"] = {"signature_bytes": len(sig2), "mempool": "allowed" if t.get("allowed") else "refused by policy: " + str(t.get("reject-reason"))}
        if t.get("allowed"):
            sid = cli("sendrawtransaction", R.ser_tx(second).hex()); blk = cli("generatetoaddress", 1, mine_to)[0]
        else:
            blk = cli("generateblock", mine_to, json.dumps([f2id, R.ser_tx(second).hex()]))["hash"]; sid = R.txid(second)[::-1].hex()
        c["second_output"]["claim_vsize"] = cli("getrawtransaction", sid, 2, blk, wallet=False)["vsize"]
        out["cases"] = [c]

        # ---- 2. An HTLC that is refunded.
        w = htlc(b"two", 6)
        c = {"case": "refunded", "refund_height": w["T"]}
        fid = cli("sendrawtransaction", w["fund_hex"])
        cli("generatetoaddress", 1, mine_to)
        tx, sig = refund_tx(w)
        c["signature_bytes"] = len(sig)
        c["signed_again_same_bytes"] = refund_tx(w)[1] == sig
        c["height_now"] = cli("getblockcount", wallet=False)
        c["refund_before_its_height"] = block_with([R.ser_tx(tx).hex()])
        assert c["refund_before_its_height"] != "valid"
        cli("generatetoaddress", w["T"] - c["height_now"], mine_to)
        c["refund_signed_with_the_claim_key"] = block_with([R.ser_tx(refund_tx(w, sk=w["sk_x"])[0]).hex()])
        assert c["refund_signed_with_the_claim_key"] != "valid"
        t = cli("testmempoolaccept", json.dumps([R.ser_tx(tx).hex()]))[0]
        c["refund_mempool"] = "allowed" if t.get("allowed") else "refused by policy: " + str(t.get("reject-reason"))
        if t.get("allowed"):
            rid = cli("sendrawtransaction", R.ser_tx(tx).hex()); blk = cli("generatetoaddress", 1, mine_to)[0]
        else:
            blk = cli("generateblock", mine_to, json.dumps([R.ser_tx(tx).hex()]))["hash"]; rid = R.txid(tx)[::-1].hex()
        got = cli("getrawtransaction", rid, 2, blk, wallet=False)
        c["refund_vsize"], c["mined_at"] = got["vsize"], cli("getblockcount", wallet=False)
        assert R.vsize(tx) == c["refund_vsize"]
        out["cases"].append(c)
    finally:
        cli("stop", wallet=False, ok=False)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
