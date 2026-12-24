#!/usr/bin/env python3
"""The vault's key under SHRINCS, rotating through its change (docs/POST-QUANTUM.md §5.1h,
row 4 of §6.1), on a regtest node of the branch that implements P2MR and OP_CHECKSHRINCS.

    python3 -I regtest_vault.py <shrincs-bip checkout> <dir of bitcoind and bitcoin-cli> <empty data dir> [--depth D]

One vault script a key, a single leaf `<48-byte key> OP_CHECKSHRINCS`, no key path. A key is
an unbalanced tree of depth D (D + 1 leaves, counters 0..D; 15 by default, so 16 payouts).

Phase A, the rotation. Deposits fund the first script S1. Payouts spend one vault coin each,
pay a P2WPKH output and return change to the vault; the last two payouts of K1 return their
change to S2, the next key's script, so the succession is signed by the key it replaces.
With no leaf left, K1's remaining coins move to S2 through its stateless half, once.

Phase B, the counter's loss. K2 pays out from S2; one payout is signed and withheld. A
"restored" signer reads from the chain how many spends S2 has seen (the lower bound), sees
that it cannot know about the withheld one, and moves every S2 coin to S3 through the
stateless half instead of continuing the counter. The withheld payout then cannot be mined.

Also shown: the node validates two different payouts signed under one counter, both (the
reuse consensus cannot see, which is why the signer keeps state); a deposit to the retired
S1 is spent through K1's stateless half; a payout signed with the wrong key is refused.
Standard library only; the node does the validating.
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
DEPOSIT = 1_000_000        # sat
PAYOUT = 30_000
RATE = 2                   # sat/vB, as the public-network runs


def leaf_script(pk): return R.pushdata(pk) + bytes([OP_CHECKSHRINCS])


def main():
    ref, bindir, datadir = sys.argv[1], sys.argv[2], sys.argv[3]
    depth = int(sys.argv[sys.argv.index("--depth") + 1]) if "--depth" in sys.argv else 15
    sys.path.insert(0, ref)
    S = importlib.import_module("impl.shrincs")
    structure = bytes([S.FXMSS_SHAPE_UNBALANCED, depth])
    base = [os.path.join(bindir, "bitcoin-cli"), "-regtest", "-datadir=" + datadir, "-rpcport=18557"]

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
                    "-txindex=1", "-listen=0", "-rpcport=18557"], check=True, capture_output=True)
    for _ in range(60):
        if isinstance(cli("getblockcount", wallet=False, ok=False), int): break
        time.sleep(1)
    out = {"node": cli("getnetworkinfo", wallet=False)["subversion"], "tree": "unbalanced, depth %d, %d leaves" % (depth, depth + 1),
           "today": {"payout_vsize_p2wpkh_one_input_two_outputs": 141}}
    try:
        cli("createwallet", "w", wallet=False)
        mine_to = cli("getnewaddress", "", "bech32")
        cli("generatetoaddress", 110, mine_to)
        secret = R.sha(b"the vault operator's secret, this experiment only")

        class Key:
            def __init__(self, n):
                seed = b"".join(hmac.new(secret, b"sb/vault/experiment" + bytes([n, i]), hashlib.sha256).digest() for i in range(2))[:48]
                self.n = n
                self.sk, self.pk = S.shrincs_keygen(seed, structure)
                self.leaf = leaf_script(self.pk)
                self.leaf_hash = R.tapleaf_hash(LEAF, self.leaf)
                self.spk = R.p2mr_script(self.leaf_hash)        # a single leaf: the root is the leaf's hash
                self.address = segwit_address("bcrt", 2, self.leaf_hash)
                self.ctr = 0                                    # the signer's state
                self.signed = []                                # (counter, message) pairs the signer made

        def block_with(txs):
            """Consensus only: the node assembles and validates a block without submitting it."""
            t = cli("generateblock", mine_to, json.dumps(txs), "false", ok=False)
            return "valid" if "hex" in t else "block refused: " + t["error"].splitlines()[-1][:150]

        def new_spk():
            return bytes.fromhex(cli("getaddressinfo", cli("getnewaddress", "", "bech32"))["scriptPubKey"])

        def deposit(key, n=1):
            ids = []
            for _ in range(n):
                ids.append(cli("sendtoaddress", key.address, DEPOSIT / 1e8))
            return ids

        def coins(key):
            """The vault's coins on one script, as the chain has them."""
            r = cli("scantxoutset", "start", json.dumps(["raw(%s)" % key.spk.hex()]), wallet=False)
            return sorted(r["unspents"], key=lambda u: (-u["amount"], u["txid"], u["vout"]))   # the largest first

        def prevout_of(u):
            return {"value": round(u["amount"] * 1e8), "script": bytes.fromhex(u["scriptPubKey"])}

        def build(inputs, outputs, signers):
            """inputs: utxos from coins(); outputs: list of (value, spk); signers: a (key, counter or None) an input."""
            tx = {"version": struct.pack("<I", 2), "locktime": struct.pack("<I", 0),
                  "vin": [{"outpoint": bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]), "script_sig": b"",
                           "sequence": struct.pack("<I", 0xfffffffd), "witness": []} for u in inputs],
                  "vout": [{"value": v, "script": s} for v, s in outputs]}
            prevouts = [prevout_of(u) for u in inputs]
            sigs = []
            for i, (key, ctr) in enumerate(signers):
                msg = R.sighash_script_path(tx, i, prevouts, 0, key.leaf_hash, KEY_VERSION)
                sig = S.shrincs_sign(msg, CTX, key.sk, ctr, None)
                assert S.shrincs_verify(msg, sig, CTX, key.pk)
                tx["vin"][i]["witness"] = [sig, key.leaf, bytes([LEAF | 1])]
                sigs.append(sig)
                if ctr is not None: key.signed.append((ctr, msg))
            return tx, sigs

        def payout(key, coin, change_to, ctr, to_spk=None, fee=None):
            """One vault coin in; the payout and the change out."""
            value = round(coin["amount"] * 1e8)
            d = min(ctr + 1, depth)                                   # the leaf's depth in an unbalanced tree
            siglen = 531 + -(-d // 8) + 16 * d
            fee = fee or RATE * (277 + -(-(siglen - 548) // 4))      # 277 vB measured at a 548-byte signature
            tx, sigs = build([coin], [(PAYOUT, to_spk or new_spk()), (value - PAYOUT - fee, change_to.spk)], [(key, ctr)])
            return tx, sigs[0], fee

        def mine(txs):
            for t in txs: cli("sendrawtransaction", R.ser_tx(t).hex())
            blk = cli("generatetoaddress", 1, mine_to)[0]
            return [cli("getrawtransaction", R.txid(t)[::-1].hex(), 2, blk, wallet=False) for t in txs]

        def policy(tx):
            t = cli("testmempoolaccept", json.dumps([R.ser_tx(tx).hex()]))[0]
            return "allowed" if t.get("allowed") else "refused: " + str(t.get("reject-reason"))

        def spends_seen(key, since=110):
            """What a restored signer reads: the confirmed spends under a script, and the leaf each signature used."""
            n, leaves = 0, []
            tip = cli("getblockcount", wallet=False)
            for h in range(since, tip + 1):
                b = cli("getblock", cli("getblockhash", h, wallet=False), 3, wallet=False)   # verbosity 3 gives each input its prevout
                for tx in b["tx"]:
                    for vin in tx.get("vin", []):
                        if vin.get("prevout", {}).get("scriptPubKey", {}).get("hex") == key.spk.hex():
                            n += 1
                            sig = bytes.fromhex(vin["txinwitness"][0])
                            leaves.append(len(sig))
            return n, leaves

        K = [Key(1), Key(2), Key(3)]
        K1, K2, K3 = K
        out["script_bytes"] = len(K1.leaf)
        out["phase_a"] = A = {"deposits": 4, "payouts": []}

        # ---- Phase A: K1 pays out and rotates to S2.
        deposit(K1, 4); cli("generatetoaddress", 1, mine_to)
        for ctr in range(depth + 1):
            coin = coins(K1)[0]
            change_to = K2 if ctr >= depth - 1 else K1          # the last two payouts hand the vault on
            tx, sig, fee = payout(K1, coin, change_to, ctr)
            p = {"counter": ctr, "signature_bytes": len(sig), "vsize": R.vsize(tx), "fee_rate": round(fee / R.vsize(tx), 2),
                 "change_to": "S%d" % change_to.n, "policy": policy(tx)}
            got = mine([tx])[0]
            assert got["vsize"] == p["vsize"]
            K1.ctr += 1
            A["payouts"].append(p)
        # No leaf left: the reference refuses the next counter.
        try:
            past = S.shrincs_sign(b"\0" * 32, CTX, K1.sk, depth + 1, None)
            A["counter_past_the_tree"] = "the reference signs, and the signature has %d bytes: %s" % (
                len(past), "the stateless half" if len(past) == 5777 else "a stateful leaf")
        except Exception as e:
            A["counter_past_the_tree"] = "refused by the reference: " + type(e).__name__
        # The coins still on S1 go to S2 through the stateless half, in one transaction.
        rest = coins(K1)
        A["coins_left_on_s1"] = len(rest)
        total = sum(round(u["amount"] * 1e8) for u in rest)
        fee = RATE * (11 + 41 * len(rest) + 43 + (5777 + 60) * len(rest) // 4 + 20)
        tx, sigs = build(rest, [(total - fee, K2.spk)], [(K1, None)] * len(rest))
        A["stateless_sweep"] = {"inputs": len(rest), "signature_bytes": [len(s) for s in sigs], "vsize": R.vsize(tx),
                                "fee_rate": round(fee / R.vsize(tx), 2), "policy": policy(tx)}
        mine([tx])
        assert coins(K1) == []
        A["coins_on_s2_after"] = len(coins(K2))

        # A deposit to the retired script still counts: it is spent through the retired key's stateless half.
        deposit(K1); cli("generatetoaddress", 1, mine_to)
        late = coins(K1)
        assert len(late) == 1
        fee = RATE * 1600
        tx, sigs = build(late, [(DEPOSIT - fee, K2.spk)], [(K1, None)])
        A["deposit_to_retired_s1"] = {"signature_bytes": len(sigs[0]), "vsize": R.vsize(tx), "policy": policy(tx)}
        mine([tx])

        # ---- Phase B: K2 pays out; one payout is withheld; a restore; the stateless move.
        out["phase_b"] = B = {"payouts": []}
        k = 6
        for ctr in range(k):
            coin = coins(K2)[0]
            tx, sig, fee = payout(K2, coin, K2, ctr)
            B["payouts"].append({"counter": ctr, "signature_bytes": len(sig), "vsize": R.vsize(tx)})
            mine([tx]); K2.ctr += 1
        # Signed and withheld: made at counter k, never broadcast.
        coin = coins(K2)[0]
        withheld, wsig, _ = payout(K2, coin, K2, k)
        K2.ctr += 1
        B["withheld"] = {"counter": k, "valid_alone": block_with([R.ser_tx(withheld).hex()])}
        assert B["withheld"]["valid_alone"] == "valid"
        # The reuse consensus cannot see: another payout of the same coin signed under the same counter.
        other, osig, _ = payout(K2, coin, K2, k, to_spk=new_spk())
        B["same_counter_other_message"] = {"also_valid_alone": block_with([R.ser_tx(other).hex()]),
                                           "signatures_differ": osig != wsig,
                                           "messages_differ": K2.signed[-1][1] != K2.signed[-2][1]}
        assert B["same_counter_other_message"]["also_valid_alone"] == "valid"
        # The restore: the signer's counter is gone; the chain gives a lower bound.
        n_seen, leaves = spends_seen(K2)
        B["restored_signer_reads"] = {"confirmed_spends_under_s2": n_seen, "signature_bytes_seen": leaves,
                                      "counter_actually_used": K2.ctr,
                                      "lower_bound_is_short_by": K2.ctr - n_seen}
        B["restored_signer_reads"]["as_expected"] = (n_seen == k and K2.ctr == k + 1)
        # So it does not continue the counter: every S2 coin moves to S3 through the stateless half, once.
        rest = coins(K2)
        total = sum(round(u["amount"] * 1e8) for u in rest)
        fee = RATE * (11 + 41 * len(rest) + 43 + (5777 + 60) * len(rest) // 4 + 20)
        tx, sigs = build(rest, [(total - fee, K3.spk)], [(K2, None)] * len(rest))
        B["stateless_move"] = {"inputs": len(rest), "signature_bytes": [len(s) for s in sigs], "vsize": R.vsize(tx),
                               "fee_rate": round(fee / R.vsize(tx), 2), "policy": policy(tx)}
        mine([tx])
        assert coins(K2) == []
        B["withheld_after_the_move"] = block_with([R.ser_tx(withheld).hex()])
        assert B["withheld_after_the_move"] != "valid"
        B["coins_on_s3"] = len(coins(K3))

        # ---- Negatives against S3.
        coin = coins(K3)[0]
        neg = {}
        tx, _ = build([coin], [(PAYOUT, new_spk()), (round(coin["amount"] * 1e8) - PAYOUT - 2000, K3.spk)], [(K2, 0)])
        tx["vin"][0]["witness"][1] = K3.leaf                       # K2's signature presented under K3's leaf
        neg["payout signed with the previous key"] = block_with([R.ser_tx(tx).hex()])
        tx, sigs = payout(K3, coin, K3, 0)[:2]
        fb = bytearray(sigs); fb[100] ^= 1; tx["vin"][0]["witness"][0] = bytes(fb)
        neg["one bit of the signature flipped"] = block_with([R.ser_tx(tx).hex()])
        tx, sig, _ = payout(K3, coin, K3, 0)
        tx["vout"][0]["value"] += 1                                 # the message changes after signing
        neg["payout amount changed after signing"] = block_with([R.ser_tx(tx).hex()])
        assert all(v != "valid" for v in neg.values()), neg
        out["negatives"] = neg
        out["height"] = cli("getblockcount", wallet=False)
    finally:
        cli("stop", wallet=False, ok=False)
        print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
