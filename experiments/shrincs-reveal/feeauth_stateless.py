#!/usr/bin/env python3
"""The fee vault's authorisation under the reference's stateless half (docs/POST-QUANTUM.md §5.1l).

    python3 -I feeauth_stateless.py <shrincs-bip checkout> [out.json]

`sb` names the signature scheme of an authorisation key since FEE-VAULT.md v0.2 and
signs a 32-byte tagged hash, the same message for every scheme. This script builds that
message exactly as `sb-common/src/feeauth.rs` does, signs it with the SHRINCS reference's
stateless half (no counter, so one key signs any number of draws), verifies, signs a
second message (a reclaim) under the same key, and measures what the slot would carry:
the key, the signature, the request's size against the vault's 32 KiB cap and the
relayer's 16 KiB, and the key hash that `C(scheme, P)` of FEE-VAULT.md §2 feeds to
Poseidon. It shows the slot's message and sizes admit the scheme; the scheme itself is
not in `sb` (the owner's call, POST-QUANTUM.md §5.1h). Nothing here touches a node.
"""
import hashlib, hmac, importlib, json, os, struct, sys, time

SCHEME = "shrincs"            # the name the request would carry; not known to `sb` today
KEY_HASH_TAG = b"sb/v1/feeauth/key"


def sha(b):
    return hashlib.sha256(b).digest()


def tagged_hash(tag, msg):
    t = sha(tag.encode())
    return sha(t + t + msg)


def le16(b):
    return struct.pack("<H", len(b)) + b


def draw_message(name, h_body, max_fee, memo=b""):
    """FEE-VAULT.md §3, as sb-common's `draw_message`."""
    return tagged_hash("sb/v1/feeauth/draw", le16(name.encode()) + h_body + struct.pack("<Q", max_fee) + le16(memo))


def reclaim_message(name, address, deposited, max_fee):
    return tagged_hash("sb/v1/feeauth/reclaim",
                       le16(name.encode()) + le16(address.encode()) + struct.pack("<Q", deposited) + struct.pack("<Q", max_fee))


def key_hash(scheme, pk):
    """`H` of FEE-VAULT.md §2 for a scheme other than BIP 340; `sb` splits it into two 128-bit limbs for Poseidon."""
    return sha(KEY_HASH_TAG + le16(scheme.encode()) + pk)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    ref = os.path.abspath(sys.argv[1])
    sys.path.insert(0, ref)
    S = importlib.import_module("impl.shrincs")
    out = {"reference": ref, "scheme_name_in_request": SCHEME}

    # one key a deposit, as the wallet derives one; the tree is the smallest the reference
    # allows, since the stateful half is never used here
    secret = sha(b"the client's seed, this experiment only")
    seed = b"".join(hmac.new(secret, b"sb/v1/feeauth/experiment" + bytes([i]), hashlib.sha256).digest() for i in range(2))[:48]
    structure = bytes([S.FXMSS_SHAPE_UNBALANCED, 8])
    t0 = time.perf_counter(); r = S.shrincs_keygen(seed, structure); t_keygen = time.perf_counter() - t0
    assert not isinstance(r, S.Err), r
    sk, pk = r
    out["key"] = {"public_bytes": len(pk), "secret_bytes": len(sk), "keygen_s": round(t_keygen, 3), "structure": structure.hex()}
    h = key_hash(SCHEME, pk)
    out["key_commitment_input"] = {"sha256": h.hex(),
                                   "limb_lo": int.from_bytes(h[:16], "little"), "limb_hi": int.from_bytes(h[16:], "little"),
                                   "note": "C(scheme, P) = Poseidon(T_FEEAUTH, lo, hi) in sb-core; Poseidon is not recomputed here"}

    # the draw: a 700-byte envelope stands in (its bytes are not an envelope; only h_body enters the message)
    name, max_fee = "fv", 5000
    envelope = b"btc\x01" + bytes(696)
    h_body = sha(b"h_body of the envelope, this experiment only")
    m_draw = draw_message(name, h_body, max_fee)
    t0 = time.perf_counter(); sig = S.shrincs_sign(m_draw, b"", sk, None, None); t_sign = time.perf_counter() - t0
    assert not isinstance(sig, S.Err), sig
    t0 = time.perf_counter(); ok = S.shrincs_verify(m_draw, sig, b"", pk); t_verify = time.perf_counter() - t0
    assert ok
    out["draw"] = {"message_bytes": len(m_draw), "signature_bytes": len(sig), "indicator_byte": sig[0],
                   "stateless": sig[0] == S.FXMSS_HEIGHT, "sign_s": round(t_sign, 2), "verify_s": round(t_verify, 3)}

    # the request as the wallet would send it, against the two caps
    req = json.dumps({"envelope": envelope.hex(), "scheme": SCHEME, "key": pk.hex(), "max_fee": max_fee, "sig": sig.hex()},
                     separators=(",", ":")).encode()
    out["request"] = {"bytes": len(req), "fits_vault_cap_32k": len(req) <= 32 * 1024, "fits_relayer_cap_16k": len(req) <= 16 * 1024}

    # a second message under the same key: a reclaim; the stateless half has no counter to spend
    m_reclaim = reclaim_message(name, "sbtest1anaddress", 20000, 900)
    t0 = time.perf_counter(); sig2 = S.shrincs_sign(m_reclaim, b"", sk, None, None); t_sign2 = time.perf_counter() - t0
    assert not isinstance(sig2, S.Err), sig2
    assert S.shrincs_verify(m_reclaim, sig2, b"", pk)
    out["reclaim"] = {"signature_bytes": len(sig2), "sign_s": round(t_sign2, 2), "verifies": True,
                      "same_signature_as_draw": sig == sig2}

    # what must fail: the draw's signature over the reclaim's message, a damaged signature,
    # another key's signature over the same message
    r2 = S.shrincs_keygen(sha(b"another client")[:16] * 3, structure)
    sig_other = S.shrincs_sign(m_draw, b"", r2[0], None, None)
    damaged = bytearray(sig); damaged[len(sig) // 2] ^= 1
    out["refused"] = {"draw_signature_over_reclaim_message": not S.shrincs_verify(m_reclaim, sig, b"", pk),
                      "damaged_signature": not S.shrincs_verify(m_draw, bytes(damaged), b"", pk),
                      "another_keys_signature": not S.shrincs_verify(m_draw, sig_other, b"", pk)}
    assert all(out["refused"].values())

    # the stateful half would be wrong here: a counter the wallet would have to keep across
    # draws, and the second draw at the same counter is the one-time key's second message
    sf = S.shrincs_sign(m_draw, b"", sk, 0, None)
    out["stateful_half_for_comparison"] = {"signature_bytes": len(sf), "verifies": bool(S.shrincs_verify(m_draw, sf, b"", pk)),
                                           "note": "a state a wallet would keep per deposit; the design takes the stateless half"}

    text = json.dumps(out, indent=1)
    print(text)
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w") as f:
            f.write(text + "\n")


if __name__ == "__main__":
    main()
