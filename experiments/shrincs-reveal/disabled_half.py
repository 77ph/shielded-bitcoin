# BIP 363, "Disabling a Signing Component": keys with one root replaced by zeros(16), under the draft's reference.
# Usage: python3 -I disabled_half.py <path to impl/shrincs.py>
import sys, hashlib, time, importlib.util
spec = importlib.util.spec_from_file_location("shrincs", sys.argv[1]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
seed = hashlib.sha256(b"sb/disable-check/1").digest() + hashlib.sha256(b"sb/disable-check/2").digest()[:16]
ST = bytes([m.FXMSS_SHAPE_UNBALANCED, 8]); Z = bytes(16); ctx = b"bitcoin/tapscript"; msg = hashlib.sha256(b"m").digest()
t = time.time(); sk, pk = m.shrincs_keygen(seed, ST); print("keygen s", round(time.time() - t, 1))
def variant(sk, which):
    if which == "sl": sk2 = sk[:48] + Z + sk[64:]
    else: sk2 = sk[:66] + Z
    return sk2, m.shrincs_pubkey_from_seckey(sk2)
out = {}
for which in ("sl", "sf"):
    sk2, pk2 = variant(sk, which)
    assert len(pk2) == 48 and (pk2[16:32] == Z if which == "sl" else pk2[32:48] == Z)
    t = time.time(); sf = m.shrincs_sign(msg, ctx, sk2, 0, None); a = time.time() - t
    t = time.time(); sl = m.shrincs_sign(msg, ctx, sk2, None, bytes(16)); b = time.time() - t
    out[which] = dict(pk=pk2.hex(), sf_len=len(sf), sl_len=len(sl),
        sf_ok=m.shrincs_verify(msg, sf, ctx, pk2), sl_ok=m.shrincs_verify(msg, sl, ctx, pk2),
        sf_under_plain_key=m.shrincs_verify(msg, sf, ctx, pk), sl_under_plain_key=m.shrincs_verify(msg, sl, ctx, pk),
        sign_s=(round(a, 1), round(b, 1)))
    print(which, "disabled:", out[which])
# the plain key's signatures do not carry over either
sf0 = m.shrincs_sign(msg, ctx, sk, 0, None)
print("plain stateful under sl-disabled key:", m.shrincs_verify(msg, sf0, ctx, variant(sk, "sl")[1]))
