"""Run the 156 SHRINCS vectors of crypto-notes 000011 (scripts/vectors/verify.csv) against a reference checkout."""
import csv, importlib, sys
ref, path = sys.argv[1], sys.argv[2]
sys.path.insert(0, ref)
S = importlib.import_module("impl.shrincs")
csv.field_size_limit(1 << 26)
rows = list(csv.DictReader(open(path)))
bad = []
for r in rows:
    try:
        got = bool(S.shrincs_verify(bytes.fromhex(r["message"]), bytes.fromhex(r["signature"]), bytes.fromhex(r["ctx"]), bytes.fromhex(r["pubkey"])))
    except Exception as e:
        got = False
    if got != (r["result"].strip().upper() == "TRUE"): bad.append((r["comment"], r["result"], got))
print(ref.split("/")[-1], "rows", len(rows), "valid", sum(r["result"].strip().upper()=="TRUE" for r in rows), "disagreements", len(bad))
for b in bad[:10]: print("  ", b)
