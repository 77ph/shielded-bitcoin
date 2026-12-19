#!/usr/bin/env python3
"""Two checkouts of the SHRINCS reference: the same keys and signature bytes, and each verifies the other's?
    python3 -I xref.py <old checkout> <new checkout>"""
import hashlib, importlib, json, sys

def load(path):
    for k in [k for k in sys.modules if k == "impl" or k.startswith("impl.")]:
        del sys.modules[k]
    sys.path.insert(0, path)
    m = importlib.import_module("impl.shrincs")
    sys.path.pop(0)
    return m

A, B = load(sys.argv[1]), load(sys.argv[2])
assert A is not B and A.__file__ != B.__file__
out = {"old": A.__file__, "new": B.__file__, "cases": []}
h = lambda b: hashlib.sha256(b).hexdigest()[:16]
seed = hashlib.sha256(b"sb/xref/1").digest() + hashlib.sha256(b"sb/xref/2").digest()[:16]
msg = hashlib.sha256(b"sb/xref/message").digest()
for shape_name, depth, ctrs in [("FXMSS_SHAPE_UNBALANCED", 1, [0]), ("FXMSS_SHAPE_UNBALANCED", 8, [0, 3, 7]), ("FXMSS_SHAPE_BALANCED", 5, [0, 17, 31])]:
    if not hasattr(A, shape_name):
        continue
    st = bytes([getattr(A, shape_name), depth])
    ka, kb = A.shrincs_keygen(seed, st), B.shrincs_keygen(seed, st)
    same_keys = tuple(ka) == tuple(kb)
    for ctr in ctrs:
        sa = A.shrincs_sign(msg, b"", ka[0], ctr, None)
        sb = B.shrincs_sign(msg, b"", kb[0], ctr, None)
        out["cases"].append({
            "shape": shape_name, "depth": depth, "counter": ctr, "same_keys": same_keys,
            "signature_bytes": len(sa), "same_signature_bytes": bytes(sa) == bytes(sb), "sha256_prefix": h(bytes(sa)),
            "new_verifies_old": B.shrincs_verify(msg, sa, b"", ka[1]), "old_verifies_new": A.shrincs_verify(msg, sb, b"", kb[1]),
        })
if "--stateless" in sys.argv:
    st = bytes([A.FXMSS_SHAPE_UNBALANCED, 1])
    ka, kb = A.shrincs_keygen(seed, st), B.shrincs_keygen(seed, st)
    sa = A.shrincs_sign(msg, b"", ka[0], None, bytes(16))
    sb = B.shrincs_sign(msg, b"", kb[0], None, bytes(16))
    out["stateless"] = {"signature_bytes": len(sa), "same_signature_bytes": bytes(sa) == bytes(sb),
                        "new_verifies_old": B.shrincs_verify(msg, sa, b"", ka[1]), "old_verifies_new": A.shrincs_verify(msg, sb, b"", kb[1])}
out["all_same"] = all(c["same_keys"] and c["same_signature_bytes"] and c["new_verifies_old"] and c["old_verifies_new"] for c in out["cases"])
print(json.dumps(out, indent=1))
