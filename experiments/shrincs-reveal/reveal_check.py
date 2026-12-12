#!/usr/bin/env python3
"""The witness carrier's reveal under the drafted post-quantum leaf: sizes,
signatures and the one-message rule, against the SHRINCS reference code.

Backs docs/POST-QUANTUM.md §5.1d and §5.1e. Standard library only. The
SHRINCS reference (github.com/SHRINCS/shrincs-bip, impl/shrincs.py) is not
vendored: pass the path of a checkout as the first argument.

    python3 reveal_check.py <shrincs-bip checkout> [--stateless] [--keygen-sweep]

The transaction data are this project's own carrier pair on public signet
(docs/RUNS.md, 1 November 2026, block 328973).
"""
import hashlib, hmac, importlib, json, os, struct, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- bytes
def sha(b): return hashlib.sha256(b).digest()
def dsha(b): return sha(sha(b))
def tagged(tag, b):
    t = sha(tag.encode()); return sha(t + t + b)
def cs(n):
    if n < 253: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)
def rd_cs(b, o):
    n = b[o]
    if n < 253: return n, o + 1
    if n == 253: return struct.unpack_from("<H", b, o + 1)[0], o + 3
    return struct.unpack_from("<I", b, o + 1)[0], o + 5

# ---------------------------------------------------------------- transactions
def parse_tx(raw):
    o = 0; ver = raw[0:4]; o = 4
    seg = raw[4] == 0 and raw[5] == 1
    if seg: o = 6
    n, o = rd_cs(raw, o); vin = []
    for _ in range(n):
        op = raw[o:o + 36]; o += 36
        l, o = rd_cs(raw, o); ss = raw[o:o + l]; o += l
        seq = raw[o:o + 4]; o += 4
        vin.append({"outpoint": op, "script_sig": ss, "sequence": seq, "witness": []})
    n, o = rd_cs(raw, o); vout = []
    for _ in range(n):
        val = struct.unpack_from("<q", raw, o)[0]; o += 8
        l, o = rd_cs(raw, o); vout.append({"value": val, "script": raw[o:o + l]}); o += l
    if seg:
        for i in vin:
            k, o = rd_cs(raw, o)
            for _ in range(k):
                l, o = rd_cs(raw, o); i["witness"].append(raw[o:o + l]); o += l
    lock = raw[o:o + 4]; o += 4
    assert o == len(raw)
    return {"version": ver, "vin": vin, "vout": vout, "locktime": lock}

def ser_out(o): return struct.pack("<q", o["value"]) + cs(len(o["script"])) + o["script"]
def ser_tx(tx, witness=True):
    seg = witness and any(i["witness"] for i in tx["vin"])
    b = tx["version"] + (b"\x00\x01" if seg else b"") + cs(len(tx["vin"]))
    for i in tx["vin"]:
        b += i["outpoint"] + cs(len(i["script_sig"])) + i["script_sig"] + i["sequence"]
    b += cs(len(tx["vout"])) + b"".join(ser_out(o) for o in tx["vout"])
    if seg:
        for i in tx["vin"]:
            b += cs(len(i["witness"])) + b"".join(cs(len(w)) + w for w in i["witness"])
    return b + tx["locktime"]
def txid(tx): return dsha(ser_tx(tx, witness=False))  # internal byte order
def weight(tx): return 3 * len(ser_tx(tx, witness=False)) + len(ser_tx(tx))
def vsize(tx): return -(-weight(tx) // 4)

def tapleaf_hash(leaf_version, script):
    return tagged("TapLeaf", bytes([leaf_version]) + cs(len(script)) + script)

def sighash_script_path(tx, index, prevouts, hash_type, leaf_hash, key_version):
    """BIP 341's signature message with BIP 342's extension, one hash type
    family only: DEFAULT (0x00) and ALL (0x01), no annex."""
    assert hash_type in (0, 1)
    m = bytes([hash_type]) + tx["version"] + tx["locktime"]
    m += sha(b"".join(i["outpoint"] for i in tx["vin"]))
    m += sha(b"".join(struct.pack("<q", p["value"]) for p in prevouts))
    m += sha(b"".join(cs(len(p["script"])) + p["script"] for p in prevouts))
    m += sha(b"".join(i["sequence"] for i in tx["vin"]))
    m += sha(b"".join(ser_out(o) for o in tx["vout"]))
    m += bytes([2])                      # spend_type: ext_flag 1, no annex
    m += struct.pack("<I", index)
    ext = leaf_hash + bytes([key_version]) + b"\xff\xff\xff\xff"
    return tagged("TapSighash", b"\x00" + m + ext)

# ---------------------------------------------------------------- secp256k1 / BIP 340, to check the above against consensus
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def padd(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b: l = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else: l = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)
def pmul(k, a):
    r = None
    while k:
        if k & 1: r = padd(r, a)
        a = padd(a, a); k >>= 1
    return r
def lift_x(x):
    y2 = (pow(x, 3, P) + 7) % P; y = pow(y2, (P + 1) // 4, P)
    if pow(y, 2, P) != y2: return None
    return (x, y if y % 2 == 0 else P - y)
def bip340_verify(pk, msg, sig):
    A = lift_x(int.from_bytes(pk, "big")); r = int.from_bytes(sig[:32], "big"); s = int.from_bytes(sig[32:], "big")
    if A is None or r >= P or s >= N: return False
    e = int.from_bytes(tagged("BIP0340/challenge", sig[:32] + pk + msg), "big") % N
    R = padd(pmul(s, G), pmul(N - e, A))
    return R is not None and R[1] % 2 == 0 and R[0] == r

# ---------------------------------------------------------------- the carrier's script
def pushdata(b):
    n = len(b)
    if n <= 75: return bytes([n]) + b
    if n <= 255: return b"\x4c" + bytes([n]) + b
    return b"\x4d" + struct.pack("<H", n) + b
def envelope_script(key_push, envelope):
    chunks = [envelope[i:i + 520] for i in range(0, len(envelope), 520)]
    return pushdata(key_push) + b"\xac\x00\x63" + b"".join(pushdata(c) for c in chunks) + b"\x68"
def envelope_of(script):
    """The envelope bytes of a script of WITNESS-CARRIER.md §2 with a 32-byte key."""
    assert script[0] == 0x20 and script[33:36] == b"\xac\x00\x63" and script[-1] == 0x68
    o = 36; out = b""
    while o < len(script) - 1:
        op = script[o]
        if op <= 75: l, o = op, o + 1
        elif op == 0x4c: l, o = script[o + 1], o + 2
        else: l, o = struct.unpack_from("<H", script, o + 1)[0], o + 3
        out += script[o:o + l]; o += l
    return out

# ---------------------------------------------------------------- the drafts' parameters, as assumed here
LEAF_MUX = 0xC2          # pqc-workgroup/CHECKSIGMUX at 81bcdb2
FLAG_SHRINCS = 0x10      # NOT assigned by any draft: a placeholder of this experiment
SIGHASH_ALL = 0x01       # mandatory in the draft; SIGHASH_DEFAULT is invalid there
ELEMENT_LIMIT = 6000     # the draft's stack element limit
def p2mr_script(root): return b"\x52\x20" + root          # a version-2 witness program, as BIP 360

def main():
    ref = sys.argv[1]
    sys.path.insert(0, ref)
    S = importlib.import_module("impl.shrincs")
    out = {}

    commit = parse_tx(bytes.fromhex(open(os.path.join(HERE, "data/commit-6ad5c4f6.hex")).read().strip()))
    reveal = parse_tx(bytes.fromhex(open(os.path.join(HERE, "data/reveal-2a70ba59.hex")).read().strip()))
    assert txid(commit)[::-1].hex().startswith("6ad5c4f6") and txid(reveal)[::-1].hex().startswith("2a70ba59")
    assert reveal["vin"][0]["outpoint"] == txid(commit) + struct.pack("<I", 0)
    sig, script, control = reveal["vin"][0]["witness"]
    prev = [commit["vout"][0]]

    # 1. The signature message code, against a signature Bitcoin's consensus accepted.
    lh = tapleaf_hash(0xC0, script)
    m = sighash_script_path(reveal, 0, prev, 0, lh, 0)
    assert bip340_verify(script[1:33], m, sig), "sighash code disagrees with the mined signature"
    Hn = lift_x(int.from_bytes(control[1:], "big"))
    t = int.from_bytes(tagged("TapTweak", control[1:] + lh), "big")
    Q = padd(Hn, pmul(t, G))
    assert Q[0].to_bytes(32, "big") == prev[0]["script"][2:], "leaf hash code disagrees with the commit output"
    env = envelope_of(script)
    assert envelope_script(script[1:33], env) == script
    out["mined"] = {"reveal_vsize": vsize(reveal), "reveal_weight": weight(reveal), "commit_vsize": vsize(commit),
                    "envelope_bytes": len(env), "script_bytes": len(script),
                    "sighash_and_leaf_hash_checked_against_consensus": True}

    # 2. A key for exactly this reveal. Its seed is a function of everything that
    #    fixes the reveal's signature message apart from the key itself: the
    #    whole commit but its first output's script, the whole reveal but its
    #    outpoint, the envelope, and the scheme's constants. One key, one
    #    message, by derivation.
    def reveal_key(secret, commit_tx, reveal_tx, envelope, structure):
        commit_skel = {**commit_tx, "vout": [dict(o) for o in commit_tx["vout"]]}
        commit_skel["vout"][0]["script"] = b""              # the one field the key decides
        reveal_skel = {**reveal_tx, "vin": [dict(reveal_tx["vin"][0])]}
        reveal_skel["vin"][0]["outpoint"] = bytes(36)       # the commit's txid follows from the key
        binding = sha(bytes([LEAF_MUX, FLAG_SHRINCS, SIGHASH_ALL]) + sha(ser_tx(commit_skel, witness=False))
                      + sha(ser_tx(reveal_skel, witness=False)) + sha(envelope) + sha(bytes(structure)))
        # The tree structure is bound too: the same seed under two structures would be two
        # public keys, so two messages, over one-time keys from the same secret.
        seed = b"".join(hmac.new(secret, b"sb/reveal-key/experiment" + bytes([i]) + binding, hashlib.sha256).digest()
                        for i in range(2))[:48]
        t0 = time.perf_counter(); r = S.shrincs_keygen(seed, structure); dt = time.perf_counter() - t0
        assert not isinstance(r, S.Err)
        return r[0], r[1], dt

    def build(secret, commit_tx, reveal_tx, envelope, structure, state_ctr):
        """The pair rebuilt under a P2MR-like output with a CHECKSIGMUX leaf."""
        sk, pk, t_keygen = reveal_key(secret, commit_tx, reveal_tx, envelope, structure)
        scr = envelope_script(bytes([FLAG_SHRINCS]) + pk, envelope)
        leaf = tapleaf_hash(LEAF_MUX, scr)
        c2 = {**commit_tx, "vout": [dict(o) for o in commit_tx["vout"]]}
        c2["vout"][0]["script"] = p2mr_script(leaf)          # a single leaf: the root is the leaf hash
        r2 = {**reveal_tx, "vin": [dict(reveal_tx["vin"][0])], "vout": [dict(o) for o in reveal_tx["vout"]]}
        r2["vin"][0]["outpoint"] = txid(c2) + struct.pack("<I", 0)
        msg = sighash_script_path(r2, 0, [c2["vout"][0]], SIGHASH_ALL, leaf, FLAG_SHRINCS)
        t0 = time.perf_counter(); s = S.shrincs_sign(msg, b"", sk, state_ctr, None); t_sign = time.perf_counter() - t0
        assert not isinstance(s, S.Err)
        t0 = time.perf_counter(); ok = S.shrincs_verify(msg, s, b"", pk); t_verify = time.perf_counter() - t0
        assert ok
        r2["vin"][0]["witness"] = [s + bytes([SIGHASH_ALL]), scr, bytes([LEAF_MUX | 1])]
        assert all(len(w) <= ELEMENT_LIMIT for w in r2["vin"][0]["witness"][:1])
        return {"sk": sk, "pk": pk, "msg": msg, "sig": s, "commit": c2, "reveal": r2, "script": scr,
                "t": {"keygen_s": round(t_keygen, 2), "sign_s": round(t_sign, 2), "verify_s": round(t_verify, 3)}}

    secret = sha(b"a wallet secret of this experiment only")
    U1 = bytes([S.FXMSS_SHAPE_UNBALANCED, 1])
    a = build(secret, commit, reveal, env, U1, 0)
    out["variant_a_stateful_first"] = {"signature_bytes": len(a["sig"]), "script_bytes": len(a["script"]),
        "witness_bytes": sum(len(cs(len(w))) + len(w) for w in a["reveal"]["vin"][0]["witness"]) + 1 + 2,
        "reveal_vsize": vsize(a["reveal"]), "expected_vsize": 1474, **a["t"]}
    assert vsize(a["reveal"]) == 1474

    # 3. Determinism: the same inputs give the same key, message and signature
    #    (the stateful path ignores opt_rand), so a wallet restored from an old
    #    copy of its files re-signs the same bytes and reuses nothing.
    b = build(secret, commit, reveal, env, U1, 0)
    assert (b["pk"], b["msg"], b["sig"]) == (a["pk"], a["msg"], a["sig"])
    # Any change to what fixes the message gives another key, hence another
    # commit address: a fee change in the reveal, another funding coin, another
    #    envelope, another sequence number or lock time.
    bump = {**reveal, "vout": [dict(o) for o in reveal["vout"]]}; bump["vout"][0]["value"] -= 100
    c = build(secret, commit, bump, env, U1, 0)
    other_coin = {**commit, "vin": [dict(i) for i in commit["vin"]]}
    other_coin["vin"][0]["outpoint"] = sha(b"another coin") + struct.pack("<I", 1)
    d = build(secret, other_coin, reveal, env, U1, 0)
    e = build(secret, commit, reveal, env[:-1] + bytes([env[-1] ^ 1]), U1, 0)
    seq = {**reveal, "vin": [dict(reveal["vin"][0])]}; seq["vin"][0]["sequence"] = b"\xfe\xff\xff\xff"
    f = build(secret, commit, seq, env, U1, 0)
    lock = {**reveal, "locktime": struct.pack("<I", 1)}
    g = build(secret, commit, lock, env, U1, 0)
    keys = {x["pk"] for x in (a, c, d, e, f, g)}
    msgs = {x["msg"] for x in (a, c, d, e, f, g)}
    assert len(keys) == 6 and len(msgs) == 6
    assert not S.shrincs_verify(c["msg"], a["sig"], b"", a["pk"])
    out["one_message_rule"] = {"same_inputs_same_key_message_signature": True,
                               "changed_fee_coin_envelope_sequence_or_locktime_gives_another_key": True}

    # 4. What a wallet that instead re-signs under the same key must do: take the
    #    next one-time leaf. Shown for sizes only; the rule above needs no counter.
    U8 = bytes([S.FXMSS_SHAPE_UNBALANCED, 8])
    sizes = []
    sk8, pk8, t8 = reveal_key(secret, commit, reveal, env, U8)
    for ctr in range(0, 9):
        s = S.shrincs_sign(a["msg"], b"", sk8, ctr, None); assert S.shrincs_verify(a["msg"], s, b"", pk8); sizes.append(len(s))
    out["unbalanced_depth_8"] = {"keygen_s": round(t8, 2), "signature_bytes_by_counter": sizes}

    # 5. A key with no stateless half: the stateful verifier never recomputes
    #    sl_root, so a wallet that will sign one message can skip the hypertree.
    seed = sha(b"no stateless half") + sha(b"x")[:16]
    t0 = time.perf_counter()
    sf_root = S.fxmss_node(seed[0:16], 0, S.FXMSS_HEIGHT, seed[32:48], S.FXMSS_SHAPE_UNBALANCED, 1)
    t_sf = time.perf_counter() - t0
    fake_sl = sha(b"not a root")[:16]
    sk_x = seed[0:16] + seed[16:32] + seed[32:48] + fake_sl + U1 + sf_root
    pk_x = seed[32:48] + fake_sl + sf_root
    s = S.shrincs_sign(a["msg"], b"", sk_x, 0, None)
    out["stateful_only_key"] = {"keygen_s": round(t_sf, 3), "signature_bytes": len(s),
                                "verifies": bool(S.shrincs_verify(a["msg"], s, b"", pk_x))}

    # 6. The paper's family: a 700-byte envelope in the same pair (sizes only; the bytes are not an envelope).
    env700 = b"btc\x01" + bytes(696)
    p = build(secret, commit, reveal, env700, U1, 0)
    out["paper_family_stateful_first"] = {"script_bytes": len(p["script"]), "reveal_vsize": vsize(p["reveal"]), "expected_vsize": 412}
    assert vsize(p["reveal"]) == 412

    if "--stateless" in sys.argv:
        z = build(secret, commit, reveal, env, U1, None)
        out["variant_a_stateless"] = {"signature_bytes": len(z["sig"]), "reveal_vsize": vsize(z["reveal"]),
                                      "expected_vsize": 2781, "fits_the_drafted_element_limit": len(z["sig"]) + 1 <= ELEMENT_LIMIT, **z["t"]}
        assert vsize(z["reveal"]) == 2781
        z7 = build(secret, commit, reveal, env700, U1, None)
        out["paper_family_stateless"] = {"reveal_vsize": vsize(z7["reveal"]), "expected_vsize": 1719}
        assert vsize(z7["reveal"]) == 1719

    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
