"""P-521 Schnorr in the packed66 encoding (bip-p521-schnorr, the libp521/v4 SHAKE256 profile).

Written from the draft's text; checked against the vectors of the network's node
(src/test/data/p521_tapscript_schnorr_vectors.json at shrincsnet/bitcoin-dev 7c25529)
by `python3 -I p521_packed.py <vectors.json>`. Signing is deterministic with zero
auxiliary randomness, which the draft allows; this is an experiment's signer and
not a wallet's.
"""
import hashlib, json, sys

P = 2**521 - 1
B = 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00
N = 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
G = (0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
     0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650)
L = 66

def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0: return None
        lam = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)

def mul(k, a):
    r = None
    for i in reversed(range(k.bit_length())):
        r = add(r, r)
        if (k >> i) & 1: r = add(r, a)
    return r

def encode(pt):
    x, y = pt
    return (x + ((y & 1) << 527)).to_bytes(L, "big")

def decode(enc):
    if len(enc) != L or enc[0] & 0x7e: return None
    x = int.from_bytes(enc, "big") % 2**527
    if x >= P: return None
    c = (pow(x, 3, P) - 3 * x + B) % P
    y = pow(c, 2**519, P)
    if y * y % P != c: return None
    return (x, y) if (y & 1) == (enc[0] >> 7) else (x, P - y)

def frame(b): return len(b).to_bytes(8, "big") + b

def expand(tag, *parts):
    t = frame(b"libp521/v4") + frame(b"SHAKE256") + frame(tag.encode()) + L.to_bytes(8, "big")
    for p in parts: t += frame(p)
    return hashlib.shake_256(t).digest(L)

def to_scalar(tag, *parts): return int.from_bytes(expand(tag, *parts), "big") % N

def keygen(seed):
    """A secret from a seed: 66 bytes of SHAKE256 reduced into [1, n-1]; and the packed public key."""
    d = int.from_bytes(hashlib.shake_256(b"sb/p521/" + seed).digest(80), "big") % (N - 1) + 1
    return d.to_bytes(L, "big"), encode(mul(d, G))

def sign(sk, msg, aux=bytes(32)):
    d = int.from_bytes(sk, "big"); assert 0 < d < N
    pk = encode(mul(d, G))
    t = bytes(a ^ b for a, b in zip(sk, expand("schnorr/aux", aux)))
    k = to_scalar("schnorr/nonce", t, pk, msg); assert k
    r = encode(mul(k, G))
    e = to_scalar("schnorr/challenge", r, pk, msg)
    sig = r + ((k + e * d) % N).to_bytes(L, "big")
    assert verify(pk, msg, sig)
    return sig

def verify(pk, msg, sig):
    if len(sig) != 2 * L: return False
    Pt = decode(pk)
    if Pt is None: return False
    R0 = decode(sig[:L])
    if R0 is None: return False
    s = int.from_bytes(sig[L:], "big")
    if s >= N: return False
    e = to_scalar("schnorr/challenge", sig[:L], pk, msg)
    R = add(mul(s, G), mul(N - e, Pt))
    return R is not None and encode(R) == sig[:L]

if __name__ == "__main__":
    v = json.load(open(sys.argv[1]))
    bad = [x["comment"] for x in v if verify(bytes.fromhex(x["pubkey"]), bytes.fromhex(x["msg"]), bytes.fromhex(x["sig"])) != x["valid"]]
    print("vectors:", len(v), "disagreements:", bad)
    # the signer against the first valid vectors whose secret key the comment names
    sk3 = (3).to_bytes(L, "big"); assert encode(mul(3, G)) == bytes.fromhex(v[0]["pubkey"]), "key of 3"
    print("sign(3, msg0) equals vector 0:", sign(sk3, bytes.fromhex(v[0]["msg"])) == bytes.fromhex(v[0]["sig"]))
