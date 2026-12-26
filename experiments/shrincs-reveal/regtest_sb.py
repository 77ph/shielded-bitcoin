#!/usr/bin/env python3
"""The product's SHRINCS transactions on a regtest node of the drafted rules
(bitcoin-hashcover/bitcoin, branch p2mr-checkshrincs): the vault payout of
`sb_common::funding::build_tx_spending`, the swap HTLC's claim and refund
of `sb_common::htlc::HtlcPq::spend`, and the witness carrier's commit and
reveal of `sb_common::witness::build_pair_pq` (docs/WITNESS-CARRIER.md §9),
built by the Rust example `crates/sb-common/examples/shrincs_regtest.rs`.
Backs docs/POST-QUANTUM.md §5.1k. Standard library only.

    python3 regtest_sb.py <dir of bitcoind and bitcoin-cli> <empty data dir> <shrincs_regtest binary> [out.json]

Each spend is first offered with testmempoolaccept, then sent and mined;
a claim whose signature is reused on another message, and a refund before
its height, are offered and must be refused.
"""
import json, os, struct, subprocess, sys, time


def varint(n):
    return bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n)


def main():
    bindir, datadir, sbx = sys.argv[1], sys.argv[2], sys.argv[3]
    out_path = sys.argv[4] if len(sys.argv) > 4 else None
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

    def sb(*a):
        r = subprocess.run([sbx] + [str(x) for x in a], capture_output=True, text=True)
        if r.returncode != 0: raise SystemExit("shrincs_regtest %s: %s" % (a, r.stderr.strip()))
        o = r.stdout.strip()
        try: return json.loads(o)
        except ValueError: return o

    def accept(hex_):
        t = cli("testmempoolaccept", json.dumps([hex_]))[0]
        return t.get("allowed"), t.get("reject-reason", "")

    def fund(address, btc):
        txid = cli("sendtoaddress", address, btc)
        cli("generatetoaddress", 1, mine_to)
        tx = cli("getrawtransaction", txid, "true")
        vout = next(o["n"] for o in tx["vout"] if o["scriptPubKey"]["address"] == address)
        return "%s:%d" % (txid, vout), round(tx["vout"][vout]["value"] * 1e8)

    subprocess.run([os.path.join(bindir, "bitcoind"), "-regtest", "-datadir=" + datadir, "-daemon", "-fallbackfee=0.0001",
                    "-txindex=1", "-listen=0", "-rpcport=18557"], check=True, capture_output=True)
    for _ in range(60):
        if isinstance(cli("getblockcount", wallet=False, ok=False), int): break
        time.sleep(1)
    out = {"node": cli("getnetworkinfo", wallet=False)["subversion"]}
    try:
        cli("createwallet", "w", wallet=False)
        mine_to = cli("getnewaddress", "", "bech32")
        cli("generatetoaddress", 110, mine_to)
        back = cli("getnewaddress", "", "bech32")

        # the vault: a leaf of the key, then the stateless half
        v = sb("vault", "address")
        out["vault_address"] = v["address"]
        for tag, ctr in (("leaf_0", 0), ("leaf_14", 14), ("leaf_15", 15), ("stateless", "stateless")):
            op, sats = fund(v["address"], 0.001)
            hx = sb("vault", "spend", op, sats, ctr, back)
            ok, why = accept(hx)
            c = {"input": op, "vsize": cli("decoderawtransaction", hx)["vsize"], "mempool": ok, "reason": why}
            if ok:
                c["txid"] = cli("sendrawtransaction", hx); cli("generatetoaddress", 1, mine_to)
            out["vault_" + tag] = c
        # a signature made for one coin offered on another: refused
        op1, s1 = fund(v["address"], 0.001)
        op2, s2 = fund(v["address"], 0.001)
        good = sb("vault", "spend", op1, s1, 1, back)
        other = sb("vault", "spend", op2, s2, 2, back)
        d, e = cli("decoderawtransaction", good), cli("decoderawtransaction", other)
        swapped = cli("createrawtransaction", json.dumps([{"txid": e["vin"][0]["txid"], "vout": e["vin"][0]["vout"]}]),
                      json.dumps([{back: e["vout"][0]["value"]}]))
        # the witness of `good` on the other coin's input
        w = d["vin"][0]["txinwitness"]
        raw = bytes.fromhex(swapped)
        wit = varint(len(w)) + b"".join(varint(len(bytes.fromhex(x))) + bytes.fromhex(x) for x in w)
        forged = (raw[:4] + b"\x00\x01" + raw[4:-4] + wit + raw[-4:]).hex()
        ok, why = accept(forged)
        out["vault_signature_on_other_coin"] = {"mempool": ok, "reason": why}
        # the control block's lowest bit cleared (0xc1 -> 0xc0): refused by the rules,
        # so the bit is no malleability of the witness
        assert good[-12:-8] == "01c1", good[-16:]
        ok, why = accept(good[:-10] + "c0" + good[-8:])
        out["vault_control_bit_cleared"] = {"mempool": ok, "reason": why}
        ok, why = accept(good)
        c = {"mempool": ok, "reason": why}
        if ok: c["txid"] = cli("sendrawtransaction", good); cli("generatetoaddress", 1, mine_to)
        out["vault_leaf_1"] = c

        # the HTLC: claim with leaf 0, refund with leaf 0 after the height, refund early refused
        T = cli("getblockcount", wallet=False) + 20
        h = sb("htlc", "address", T)
        out["htlc_address"] = h["address"]
        op, sats = fund(h["address"], 0.001)
        hx = sb("htlc", "spend", op, sats, "claim", 0, back, T)
        ok, why = accept(hx)
        c = {"input": op, "vsize": cli("decoderawtransaction", hx)["vsize"], "mempool": ok, "reason": why}
        if ok: c["txid"] = cli("sendrawtransaction", hx); cli("generatetoaddress", 1, mine_to)
        out["htlc_claim"] = c
        op, sats = fund(h["address"], 0.001)
        hx = sb("htlc", "spend", op, sats, "refund", 0, back, T)
        ok, why = accept(hx)
        out["htlc_refund_early"] = {"mempool": ok, "reason": why}
        cli("generatetoaddress", T - cli("getblockcount", wallet=False), mine_to)
        ok, why = accept(hx)
        c = {"input": op, "vsize": cli("decoderawtransaction", hx)["vsize"], "mempool": ok, "reason": why}
        if ok: c["txid"] = cli("sendrawtransaction", hx); cli("generatetoaddress", 1, mine_to)
        out["htlc_refund_at_height"] = c
        # the claim key's stateless half
        op, sats = fund(h["address"], 0.001)
        hx = sb("htlc", "spend", op, sats, "claim", "stateless", back, T)
        ok, why = accept(hx)
        c = {"input": op, "vsize": cli("decoderawtransaction", hx)["vsize"], "mempool": ok, "reason": why}
        if ok: c["txid"] = cli("sendrawtransaction", hx); cli("generatetoaddress", 1, mine_to)
        out["htlc_claim_stateless"] = c

        # the witness carrier under the rules: the commit to the leaf's P2MR
        # output, the reveal signed with the first leaf of a key derived for
        # the pair; the envelope read back out of the mined reveal
        def witness_of(hx):
            return cli("decoderawtransaction", hx)["vin"][0]["txinwitness"]

        def with_witness(raw_hex, w):
            raw = bytes.fromhex(raw_hex)
            wit = varint(len(w)) + b"".join(varint(len(bytes.fromhex(x))) + bytes.fromhex(x) for x in w)
            return (raw[:4] + b"\x00\x01" + raw[4:-4] + wit + raw[-4:]).hex()

        def chunks_of(leaf_hex):
            # <48-byte key> OP_CHECKSHRINCS OP_0 OP_IF <pushes> OP_ENDIF
            b = bytes.fromhex(leaf_hex)
            assert b[0] == 0x30 and b[49:52] == bytes([0xd2, 0x00, 0x63]) and b[-1] == 0x68, leaf_hex[:110]
            i, out_ = 52, b""
            while i < len(b) - 1:
                n = b[i]
                if n < 0x4c: i += 1
                elif n == 0x4c: n = b[i + 1]; i += 2
                elif n == 0x4d: n = int.from_bytes(b[i + 1:i + 3], "little"); i += 3
                else: raise AssertionError("push")
                out_ += b[i:i + n]; i += n
            return out_.hex()

        fa = sb("carrier", "address")["address"]
        env = "62746301" + "00" * 696   # 700 bytes: the family's candidate prefix, then zeros
        pairs = []
        for k in range(3):
            op, sats = fund(fa, 0.001)
            pairs.append(sb("carrier", "pair", op, sats, env))
        # three pairs of one envelope from three coins: three keys, three commit addresses
        out["carrier_three_pairs_three_addresses"] = len({p["commit_address"] for p in pairs}) == 3
        p = pairs[0]
        ok, why = accept(p["commit"])
        c = {"vsize": cli("decoderawtransaction", p["commit"])["vsize"], "mempool": ok, "reason": why, "address": p["commit_address"]}
        if ok: c["txid"] = cli("sendrawtransaction", p["commit"]); cli("generatetoaddress", 1, mine_to)
        out["carrier_commit"] = c
        ok, why = accept(p["reveal"])
        c = {"vsize": cli("decoderawtransaction", p["reveal"])["vsize"], "mempool": ok, "reason": why}
        if ok:
            c["txid"] = cli("sendrawtransaction", p["reveal"]); cli("generatetoaddress", 1, mine_to)
            mined = cli("getrawtransaction", c["txid"], "true")
            c["confirmations"] = mined.get("confirmations")
            c["envelope_read_back"] = chunks_of(mined["vin"][0]["txinwitness"][1]) == env
        out["carrier_reveal"] = c
        # the second pair's commit is sent; its reveal's signature, offered over
        # another message (another output value) on the same commit, is refused
        q = pairs[1]
        cli("sendrawtransaction", q["commit"]); cli("generatetoaddress", 1, mine_to)
        w = witness_of(q["reveal"])
        d = cli("decoderawtransaction", q["reveal"])
        vin = [{"txid": d["vin"][0]["txid"], "vout": d["vin"][0]["vout"], "sequence": d["vin"][0]["sequence"]}]
        other = cli("createrawtransaction", json.dumps(vin), json.dumps([{back: round((q["commit_value"] - 1000) / 1e8, 8)}]))
        ok, why = accept(with_witness(other, w))
        out["carrier_signature_on_other_message"] = {"mempool": ok, "reason": why}
        # the control block's lowest bit cleared: refused
        assert w[2] == "c1", w[2]
        bare = cli("createrawtransaction", json.dumps(vin),
                   json.dumps([{o["scriptPubKey"]["address"]: o["value"]} for o in d["vout"]]))
        assert accept(with_witness(bare, w))[0], "the rebuilt reveal with its own witness is the reveal"
        ok, why = accept(with_witness(bare, [w[0], w[1], "c0"]))
        out["carrier_control_bit_cleared"] = {"mempool": ok, "reason": why}
        # the third pair's reveal on the second pair's commit (another leaf, another root): refused
        r = pairs[2]
        ok, why = accept(with_witness(bare, witness_of(r["reveal"])))
        out["carrier_other_pairs_reveal"] = {"mempool": ok, "reason": why}
        ok, why = accept(q["reveal"])
        c = {"mempool": ok, "reason": why}
        if ok: c["txid"] = cli("sendrawtransaction", q["reveal"]); cli("generatetoaddress", 1, mine_to)
        out["carrier_second_pair_reveal"] = c
        out["height"] = cli("getblockcount", wallet=False)
    finally:
        cli("stop", wallet=False, ok=False)
    s = json.dumps(out, indent=1)
    print(s)
    if out_path:
        with open(out_path, "w") as f: f.write(s + "\n")


if __name__ == "__main__":
    main()
