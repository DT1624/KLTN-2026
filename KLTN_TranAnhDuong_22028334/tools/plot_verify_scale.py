#!/usr/bin/env python3
"""Bảng số lời gọi và thời gian xác minh theo số đơn vị cấp (U) x số lô (B) trên hệ thống thật.

Nguồn:
  - data/eval-v2/verify-calls.json: số lời gọi view/HTTP (bộ đếm trên mã bộ xác minh);
  - vnu-trust/eval/results/<RUN>/raw/verify-scale.json: thời gian đo (eval/live/11-verify-scale.mjs).
Gộp mọi lượt của các thư mục RUN theo (U, B); loại mẫu lỗi hoặc có 429; thời gian dùng netMs
(đã trừ khoảng nghỉ giữa các lời gọi). Phân vị nội suy tuyến tính, giống plot_live.py.
Ghi generated/live/tab-verify-scale.tex.
"""
import json, os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.normpath(os.path.join(ROOT, "..", "vnu-trust", "eval", "results"))
RUNS = os.environ.get("VERIFY_SCALE_RUNS", "2026-12-05-a3-gap250,2026-12-05-a3-gap250-b").split(",")
OUT = os.path.join(ROOT, "generated", "live")
os.makedirs(OUT, exist_ok=True)


def vn(x, d=0):
    """Số kiểu Việt Nam: nghìn bằng dấu chấm, thập phân bằng dấu phẩy."""
    return f"{x:,.{d}f}".replace(",", "X").replace(".", "{,}").replace("X", ".")


def q(xs, p):
    xs = sorted(xs)
    i = (len(xs) - 1) * p
    lo = int(i); hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


# ---- số lời gọi: lấy ô k=1, kiểm khớp công thức và k=16 cùng giá trị
calls = {}
for c in json.load(open(os.path.join(ROOT, "data", "eval-v2", "verify-calls.json"), encoding="utf8"))["cells"]:
    key = (c["U"], c["B"])
    assert c["ok"] and c["views"] == c["predicted"] == 1 + 2 * c["B"] + 6 * c["U"] and c["http"] == c["U"], c
    if key in calls:
        assert calls[key] == (c["views"], c["http"]), key  # k=1 và k=16 phải bằng nhau
    calls[key] = (c["views"], c["http"])

# ---- thời gian: gộp các lượt, loại mẫu lỗi/429
acc = {}  # (U,B) -> {"net": [], "tot": [], "drop": 0, "all": 0}
gaps = set()
for run in RUNS:
    d = json.load(open(os.path.join(RES, run, "raw", "verify-scale.json"), encoding="utf8"))
    gaps.add(d.get("viewGapMs"))
    for cb in d["combos"]:
        a = acc.setdefault((cb["U"], cb["B"]), {"net": [], "tot": [], "drop": 0, "all": 0, "sess": []})
        sess_ = []
        for s in cb["samples"]:
            a["all"] += 1
            if s.get("error") is not None or s.get("had429") or s.get("http", {}).get("n429", 0) > 0 \
                    or s.get("netMs") is None or s.get("ms") is None:
                a["drop"] += 1
                continue
            a["net"].append(s["netMs"] / 1000.0)
            a["tot"].append(s["ms"] / 1000.0)
            sess_.append(s["netMs"] / 1000.0)
        if sess_:
            a["sess"].append(q(sess_, .5))

rows = []
for key in sorted(acc, key=lambda k: (k[0], k[1])):
    a = acc[key]
    U, B = key
    v, h = calls[key]
    rows.append(f"{U} & {B} & {v} & {h} & {vn(q(a['net'], .5), 1)} & {vn(min(a['sess']), 1)}--{vn(max(a['sess']), 1)} & {vn(q(a['net'], .95), 1)} & {len(a['net'])} \\\\ \\hline")
    print(f"{U}x{B}: views={v} http={h} netMs p50={q(a['net'], .5):.2f} p95={q(a['net'], .95):.2f} "
          f"| tong ms p50={q(a['tot'], .5):.2f} p95={q(a['tot'], .95):.2f} | n={len(a['net'])} loai={a['drop']}/{a['all']}")
print("viewGapMs:", sorted(g for g in gaps if g is not None), "tong mau loai:", sum(a["drop"] for a in acc.values()),
      "/", sum(a["all"] for a in acc.values()))

nmin = min(len(a["net"]) for a in acc.values())
body = (
    "% SINH TỰ ĐỘNG bởi tools/plot_verify_scale.py — đừng sửa tay.\n"
    "% Nguồn: data/eval-v2/verify-calls.json + eval/results/" + " + ".join(RUNS) + "/raw/verify-scale.json\n"
    "\\begin{table}[!htbp]\n\\centering\n"
    "\\caption[Số lời gọi và thời gian xác minh theo số đơn vị cấp và số lô]{Số lời gọi và thời gian xác minh trong trình duyệt "
    "theo số đơn vị cấp ($U$) và số lô ($B$) trên hệ thống thật (" + str(len(RUNS)) + " phiên đo)}\n"
    "\\label{tab:verify-scale}\n"
    "\\renewcommand{\\arraystretch}{1.08}\n\\small\n\\setlength{\\tabcolsep}{9pt}\n"
    "\\begin{tabular}{|c|c|r|r|r|c|r|r|}\n\\hline\n"
    "\\textbf{$U$} & \\textbf{$B$} & \\textbf{Lời gọi view} & \\textbf{Yêu cầu HTTP} & \\textbf{p50 (s)} & \\textbf{p50 từng phiên} & \\textbf{p95 (s)} & \\textbf{$n$} \\\\ \\hline\n"
    + "\n".join(rows) + "\n\\end{tabular}\n\\end{table}\n"
)
with open(os.path.join(OUT, "tab-verify-scale.tex"), "w", encoding="utf8") as f:
    f.write(body)
print("  -> tab-verify-scale.tex (n nho nhat:", nmin, ")")

# Macro cho văn bản Chương 4 (không ghi tay con số): trung vị, p95 theo tổ hợp; số phiên, số mẫu nhỏ nhất mỗi tổ hợp.
def mac(name, val):
    return f"\\providecommand{{\\{name}}}{{}}\\renewcommand{{\\{name}}}{{{val}}}\n"
nm = {1: "One", 2: "Two", 4: "Four", 8: "Eight"}
macs = "% SINH TỰ ĐỘNG bởi tools/plot_verify_scale.py — đừng sửa tay. Nguồn: " + " + ".join(RUNS) + "\n"
macs += mac("VsSess", str(len(RUNS))) + mac("VsNmin", str(nmin))
for (U, B), a in sorted(acc.items()):
    macs += mac(f"Vs{nm[U]}x{nm[B]}P", vn(q(a["net"], .5), 1)) + mac(f"Vs{nm[U]}x{nm[B]}Pf", vn(q(a["net"], .95), 1))
    macs += mac(f"Vs{nm[U]}x{nm[B]}Lo", vn(min(a["sess"]), 1)) + mac(f"Vs{nm[U]}x{nm[B]}Hi", vn(max(a["sess"]), 1))
    macs += mac(f"Vs{nm[U]}x{nm[B]}Pr", str(round(q(a["net"], .5)))) + mac(f"Vs{nm[U]}x{nm[B]}Pfr", str(round(q(a["net"], .95))))
with open(os.path.join(OUT, "numbers-vs.tex"), "w", encoding="utf8") as f:
    f.write(macs.replace("x", "X") if False else macs)
print("  -> numbers-vs.tex")
