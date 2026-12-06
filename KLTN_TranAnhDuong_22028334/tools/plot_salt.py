#!/usr/bin/env python3
"""Thí nghiệm C mở rộng: tấn công dò trên 4 phương án neo × vị trí kẻ tấn công (data/eval-v2/salt/salt-r*.json,
do vnu-trust/frontend/tools/eval-salt.mts sinh). Ghi generated/eval/tab-salt.tex và generated/eval/numbers-salt.tex.

    python3 tools/plot_salt.py
"""
import glob, json, os, statistics as st

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "data", "eval-v2", "salt"); OUT = os.path.join(ROOT, "generated", "eval")
runs = [json.load(open(p, encoding="utf8")) for p in sorted(glob.glob(os.path.join(SRC, "salt-r*.json")))]
runs = [r for r in runs if r["run"] > 0]
R = len(runs); assert R > 0, "chưa có lượt nào"

def vn(x, d=0):
    s = f"{x:,.{d}f}".replace(",", "X").replace(".", "{,}").replace("X", ".")
    return s

def cells(scheme, salt, attacker, n):
    return [c for r in runs for c in r["cells"] if c["scheme"] == scheme and c["salt"] == salt and c["attacker"] == attacker and c["n"] == n]

def cell_txt(cs):
    if not cs: return "--"
    ok = sum(c["correct"] for c in cs); wrong = sum(c["found"] and not c["correct"] for c in cs)
    assert wrong == 0, "có lần khớp sai"
    if ok == 0: return f"0/{len(cs)}"
    med = st.median([c["ms"] for c in cs if c["correct"]]) / 1000
    return f"{ok}/{len(cs)} ({vn(med, 2)}\\,s)"

rows = []
def row(label, scheme, salt, n, extra=None):
    a = cells(scheme, salt, "chain", n); b = cells(scheme, salt, "proof-sibling", n)
    if scheme == "per-vc": b = a          # neo từng văn bằng: giá trị băm đã công khai, bên giữ bằng chứng thấy như chuỗi
    rows.append(f"{label} & {cell_txt(a)} & {cell_txt(b) if (scheme == 'per-vc' or (n or 0) >= 2) else 'không có lá anh em'} \\\\ \\hline")

for salt, tag in ((False, "không muối"), (True, "có muối")):
    rows.append(f"\\multicolumn{{3}}{{|l|}}{{\\textit{{Văn bằng {tag}}}}} \\\\ \\hline")
    row("Neo từng văn bằng", "per-vc", salt, None)
    for n in (1, 2, 16, 256):
        row(f"Merkle theo lô, $N = {n}$", "merkle", salt, n)

ns = cells("merkle", False, "proof-nonsibling", 16) + cells("merkle", False, "proof-nonsibling", 256)
ni = cells("merkle", False, "proof-sibling-noid", 16) + cells("merkle", False, "proof-sibling-noid", 256)
fails = [c for r in runs for c in r["cells"] if not c["found"]]
assert all(c["tries"] == runs[0]["space"] for c in fails)
exhaust = st.median([c["ms"] for c in fails]) / 1000
guess_us = st.median([c["ms"] / c["tries"] * 1000 for r in runs for c in r["cells"]])

body = f"""% SINH TỰ ĐỘNG bởi tools/plot_salt.py — đừng sửa tay.
% Nguồn: data/eval-v2/salt/salt-r*.json ({R} lượt)
\\begin{{table}}[!htbp]
\\centering
\\caption[Tấn công dò trên bốn phương án neo]{{Tấn công dò trên bốn phương án neo: số lượt khôi phục đúng trên {R} lượt (trung vị thời gian tới khi khớp)}}
\\label{{tab:v3-salt}}
\\renewcommand{{\\arraystretch}}{{1.08}}
\\small
\\begin{{tabular}}{{|p{{4.6cm}}|p{{4.6cm}}|p{{4.9cm}}|}}
\\hline
\\textbf{{Phương án neo}} & \\textbf{{Kẻ chỉ đọc chuỗi}} & \\textbf{{Bên giữ bằng chứng của văn bằng đứng cạnh}} \\\\ \\hline
""" + "\n".join(rows) + "\n\\end{tabular}\n\\end{table}\n"
os.makedirs(OUT, exist_ok=True)
open(os.path.join(OUT, "tab-salt.tex"), "w", encoding="utf8").write(body)

c0 = runs[0]["cost"]
M = {
    "SaltRuns": str(R), "SaltSpace": vn(runs[0]["space"]), "SaltBits": str(runs[0]["saltBits"]),
    "SaltPerVc": vn(st.median([c["ms"] for c in cells("per-vc", False, "chain", None)]) / 1000, 2),
    "SaltSib": vn(st.median([c["ms"] for n in (2, 16, 256) for c in cells("merkle", False, "proof-sibling", n)]) / 1000, 2),
    "SaltExhaust": vn(exhaust, 2), "SaltGuessUs": vn(guess_us, 0),
    "SaltNonSibOk": str(sum(c["correct"] for c in ns)), "SaltNonSibN": str(len(ns)),
    "SaltNoIdOk": str(sum(c["correct"] for c in ni)), "SaltNoIdN": str(len(ni)),
    "SaltCostNo": vn(st.median([r["cost"]["noSalt"]["p50"] for r in runs]) * 1000, 0),
    "SaltCostYes": vn(st.median([r["cost"]["salt"]["p50"] for r in runs]) * 1000, 0),
    "SaltBytes": str(int(st.median([r["cost"]["bytesSame"]["salt"] - r["cost"]["bytesSame"]["noSalt"] for r in runs if "bytesSame" in r["cost"]]))),
    "SaltSaltedOk": str(sum(c["correct"] for r in runs for c in r["cells"] if c["salt"])),
    "SaltSaltedN": vn(sum(1 for r in runs for c in r["cells"] if c["salt"])),
}
with open(os.path.join(OUT, "numbers-salt.tex"), "w", encoding="utf8") as f:
    f.write("% SINH TỰ ĐỘNG bởi tools/plot_salt.py — đừng sửa tay.\n")
    for k, v in M.items(): f.write(f"\\providecommand{{\\{k}}}{{}}\\renewcommand{{\\{k}}}{{{v}}}\n")
print(f"{R} lượt"); [print(f"  {k} = {v}") for k, v in M.items()]
print("  -> tab-salt.tex, numbers-salt.tex")
