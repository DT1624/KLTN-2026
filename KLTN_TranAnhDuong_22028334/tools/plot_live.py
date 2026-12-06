#!/usr/bin/env python3
"""Sinh biểu đồ, bảng và macro số liệu (pgfplots/LaTeX) cho phần đo trên hệ thống thật ở Chương 4.

    python3 tools/plot_live.py

Đầu vào (chỉ đọc, không sửa): ../vnu-trust/eval/results/<EVAL>/ (một đợt đo trên gói đang triển khai)
    fee-breakdown.json            FeeStatement của 230 giao dịch thật của 10 lượt vòng đời,
                                  mỗi giao dịch có exec/io/storage_octas, số khối dải bit mới (chunksNew), tạo IssuerList
    summary.json                  10 lượt: xác minh trong trình duyệt theo k (đọc cả dải bit), hộp thư, tuyến đọc công khai
    raw/round-*.json              thời gian ký + gửi + xác nhận của từng giao dịch; phát hành đầu-cuối
    raw/flows-*.json, raw/newapi.json   ca luồng nghiệp vụ và ca chức năng quản trị trên chuỗi thật
    extra/anchor-small.json       21 giao dịch neo nối tiếp trên một đơn vị mới (lô k=1,2,4,8; có c=0, f=0)
    extra/extra-tx-run*.json      gia hạn đơn vị cấp, cấp lại, tạm ngưng/kích hoạt lại theo lô (2 lần x 12)
    ui/runs/run-*.json            xác minh qua giao diện công khai thật (12 lượt)
    gas-total.json                tổng số giao dịch và phí của cả đợt
Đầu ra: generated/live/*.tex (mỗi tệp ghi nguồn ở dòng đầu) và generated/live/numbers-live.tex (macro số liệu).
Mọi số trong văn bản lấy từ macro; không gõ tay.

Giá gas: gas_unit_price = 100 octa (đọc từ từng giao dịch); 1 MOVE = 1e8 octa.
Mô hình chi phí: MỘT hồi quy OLS gas ~ 1 + k + c + f trên mọi giao dịch anchor_batch (vòng đời + bù);
mọi cận, ước lượng in ra đều suy từ mô hình này (assert bằng hệ số hiển thị, hàm derive).
Ước lượng "dải bit còn trống": chỉ số ngẫu nhiên trong 131.072 vị trí = 64 khối 2.048 bit;
số khối mới kỳ vọng của một lô k chỉ số khi chưa khối nào tồn tại = 64·(1 − (63/64)^k).
"""
import glob, json, os, re, statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIVE = os.path.normpath(os.path.join(ROOT, "..", "vnu-trust", "eval", "results"))
EVAL = os.environ.get("EVAL_LIVE", "2026-12-04")
EV = os.path.join(LIVE, EVAL)
# Thời gian phụ thuộc mã ứng dụng (xác minh theo k, chặng phát hành, hộp thư, kích thước bản trình bày, tuyến công khai) chỉ lấy
# từ các lượt chạy trên bản mã đang mô tả (EVAL_LIVE_APP, mặc định = EVAL_LIVE). Gas, phí và thời gian xác nhận giao dịch
# (hợp đồng và đường gửi giao dịch không đổi) lấy từ mọi lượt trong EVAL_LIVE.
EVAL_APP = os.environ.get("EVAL_LIVE_APP", EVAL)
EVA = os.path.join(LIVE, EVAL_APP)
OUT = os.path.join(ROOT, "generated", "live")
os.makedirs(OUT, exist_ok=True)

KS = [1, 4, 16, 64, 256]
CHUNKS, LIST_SIZE = 64, 131072
OCTA_PER_MOVE = 1e8

# Bảng màu đã kiểm bằng validator của skill dataviz (light): mỗi chuỗi còn có dấu/kiểu nét riêng.
COL = {"exec": "2F6DB5", "io": "3F9E7A", "st": "E08A2E", "worst": "B8466A", "gray": "6B6B6B"}
COLDEF = "".join(f"\\definecolor{{lv{k}}}{{HTML}}{{{v}}}" for k, v in COL.items())

AX = ("grid=major, grid style={gray!18}, label style={font=\\small}, tick label style={font=\\footnotesize}, "
      "legend style={font=\\scriptsize, fill=white, fill opacity=0.92, text opacity=1, draw=gray!40}, legend cell align=left")


def vn(x, d=0):
    """Số kiểu Việt Nam: nghìn bằng dấu chấm, thập phân bằng dấu phẩy (dạng an toàn cho LaTeX)."""
    s = f"{x:,.{d}f}".replace(",", "X").replace(".", "{,}").replace("X", ".")
    return s


def q(xs, p):
    xs = sorted(xs)
    if not xs:
        return float("nan")
    i = (len(xs) - 1) * p
    lo = int(i); hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def five(xs):
    return {"n": len(xs), "min": min(xs), "p25": q(xs, .25), "p50": q(xs, .5), "p75": q(xs, .75), "max": max(xs)}


def ols(X, y):
    n = len(X[0])
    A = [[sum(r[i] * r[j] for r in X) for j in range(n)] + [sum(r[i] * yy for r, yy in zip(X, y))] for i in range(n)]
    for i in range(n):
        p = max(range(i, n), key=lambda r: abs(A[r][i])); A[i], A[p] = A[p], A[i]
        for r in range(n):
            if r != i:
                f = A[r][i] / A[i][i]; A[r] = [a - f * c for a, c in zip(A[r], A[i])]
    c = [A[i][n] / A[i][i] for i in range(n)]
    yh = [sum(a * b for a, b in zip(r, c)) for r in X]; my = sum(y) / len(y)
    r2 = 1 - sum((a - b) ** 2 for a, b in zip(y, yh)) / sum((a - my) ** 2 for a in y)
    return c, r2


def inv(M_):
    """Nghịch đảo ma trận vuông nhỏ (Gauss-Jordan, chọn trụ)."""
    n = len(M_)
    A_ = [list(map(float, r)) + [1.0 if i == j else 0.0 for j in range(n)] for i, r in enumerate(M_)]
    for i in range(n):
        p = max(range(i, n), key=lambda r: abs(A_[r][i])); A_[i], A_[p] = A_[p], A_[i]
        pv = A_[i][i]; A_[i] = [a / pv for a in A_[i]]
        for r in range(n):
            if r != i:
                f = A_[r][i]; A_[r] = [a - f * c for a, c in zip(A_[r], A_[i])]
    return [r[n:] for r in A_]


def t975(df):
    """Phân vị 0,975 của phân phối t (tích phân Simpson mật độ + chia đôi); không cần scipy."""
    import math
    cst = math.gamma((df + 1) / 2) / (math.sqrt(df * math.pi) * math.gamma(df / 2))
    pdf = lambda x: cst * (1 + x * x / df) ** (-(df + 1) / 2)
    def cdf0(x, m=2000):     # P(0 < T < x)
        h = x / m
        return h / 3 * (pdf(0) + pdf(x) + sum((4 if i % 2 else 2) * pdf(i * h) for i in range(1, m)))
    lo, hi = 0.0, 20.0
    for _ in range(60):
        mid = (lo + hi) / 2
        if cdf0(mid) < 0.475: lo = mid
        else: hi = mid
    return (lo + hi) / 2


def ols_se(X, y):
    """OLS kèm sai số chuẩn cổ điển của hệ số: se_j = sqrt(s^2 (X'X)^-1_jj), s^2 = RSS/(n-p)."""
    c, r2 = ols(X, y)
    n_, p_ = len(X), len(X[0])
    XtX = [[sum(r[i] * r[j] for r in X) for j in range(p_)] for i in range(p_)]
    iv = inv(XtX)
    rss = sum((yy - sum(a * b for a, b in zip(r, c))) ** 2 for r, yy in zip(X, y))
    s2 = rss / (n_ - p_)
    se = [(s2 * iv[j][j]) ** 0.5 for j in range(p_)]
    return c, se, r2, n_ - p_


def write(name, src, body):
    with open(os.path.join(OUT, name), "w", encoding="utf8") as f:
        f.write(f"% SINH TỰ ĐỘNG bởi tools/plot_live.py — đừng sửa tay.\n% Nguồn: {src}\n{body}")
    print("  ->", name)


M = {}
def put(k, v):
    assert k.isalpha(), k
    M[k] = v


# ====================================================================== dữ liệu phí
FEE = json.load(open(os.path.join(EV, "fee-breakdown.json"), encoding="utf8"))
rows = [r for r in FEE["rows"] if r["success"]]
prices = {r["gas_unit_price"] for r in rows}
assert prices == {100}, prices
PRICE = 100
for r in rows:
    r["stg"] = r["storage_octas"] / PRICE           # phí lưu trữ quy ra đơn vị gas
assert all(abs(r["total"] - (r["exec"] + r["io"] + r["stg"])) <= 2.01 for r in rows), "gas_used lệch công thức > 2"
rounds_all = sorted({(r["date"], r["round"]) for r in rows})
put("LvRoundsAll", str(len(rounds_all)))
put("LvTxN", vn(len([r for r in rows if not r["fn"].startswith("aptos_account")]), 0))
put("LvPrice", str(PRICE))

A = [r for r in rows if r["fn"] == "vc_anchor::anchor_batch"]
R = [r for r in rows if r["fn"] == "status_list::revoke"]
first = lambda r: 1 if r["firstForIssuer"] else 0

# ---------------------------------------------------------------- dữ liệu bù: lô nhỏ trên một đơn vị mới (1 lượt)
SM = json.load(open(os.path.join(EV, "extra", "anchor-small.json"), encoding="utf8"))
assert not SM["dry"] and len(SM["units"]) == 1
S = [r for r in SM["rows"] if r["success"]]
assert len(S) == len(SM["rows"]) == 21, len(S)
assert {r["gas_unit_price"] for r in S} == {PRICE}
for r in S:
    r["stg"] = r["storage_octas"] / PRICE
    assert abs(r["gas_used"] - (r["exec"] + r["io"] + r["stg"])) <= 2.01
    # c = số khối mới: khối của mọi chỉ số trong lô (chỉ số < 2048 thuộc khối 0)
    assert len({i // 2048 for i in r["indices"]}) == 1 and len(r["indices"]) == r["k"]
assert [r["f"] for r in S] == [1] + [0] * 20, "chỉ giao dịch đầu tiên khởi tạo dải trạng thái"
put("LvSmN", str(len(S)))

# ---------------------------------------------------------------- MÔ HÌNH DUY NHẤT: gas ~ 1 + k + c + f
# Gộp 50 giao dịch neo của 10 lượt vòng đời (fee-breakdown.json) với 21 giao dịch của anchor-small.json.
# Dữ liệu bù có lô k=1, 2, 4, 8 với c=0 và f=0, nên f không còn trùng với chỉ báo "lô k=1" và
# hệ số chặn được ước lượng từ chính các giao dịch f=0. Mọi cận, ước lượng trong văn bản đều suy từ pred().
P = ([{"k": r["k"], "c": r["chunksNew"], "f": first(r), "g": r["total"], "stg": r["stg"], "src": "vd"} for r in A] +
     [{"k": r["k"], "c": r["c"], "f": r["f"], "g": r["gas_used"], "stg": r["stg"], "src": "sm", "n": r["n"]} for r in S])
Xm = [[1, p["k"], p["c"], p["f"]] for p in P]
ym = [p["g"] for p in P]
cm, sem, r2m, dfm = ols_se(Xm, ym)
tq = t975(dfm)
rssm = sum((yy - sum(a * b for a, b in zip(x, cm))) ** 2 for x, yy in zip(Xm, ym))
put("LvRegN", str(len(P))); put("LvRegNold", str(len(A))); put("LvRegNnew", str(len(S)))
put("LvRegP", str(len(Xm[0]))); put("LvRegDf", str(dfm)); put("LvRegT", vn(tq, 3))
put("LvRegS", vn((rssm / dfm) ** 0.5, 0)); put("LvTotRsq", vn(r2m, 3))
DEC = {"A": 0, "K": 1, "C": 0, "F": 0}
for nm_, j in (("A", 0), ("K", 1), ("C", 2), ("F", 3)):
    d = DEC[nm_]
    put(f"LvTot{nm_}", vn(cm[j], d)); put(f"LvTot{nm_}se", vn(sem[j], d))
    put(f"LvTot{nm_}lo", vn(cm[j] - tq * sem[j], d)); put(f"LvTot{nm_}hi", vn(cm[j] + tq * sem[j], d))
assert all(cm[j] - tq * sem[j] > 0 for j in range(4)), "mọi hệ số phải khác 0 có ý nghĩa"
c_disp = [round(cm[0]), round(cm[1], 1), round(cm[2]), round(cm[3])]   # đúng các số in trong phương trình
ci_disp = [(cm[j] - tq * sem[j], cm[j] + tq * sem[j]) for j in range(4)]   # khoảng tin cậy 95 %, in trong chú thích bảng
print(f"     t(0,975; df={dfm}) = {tq:.3f}; hệ số ± se: " + ", ".join(f"{v:.2f}±{s_:.2f}" for v, s_ in zip(cm, sem)) + f"; R2 = {r2m:.4f}")

def pred(k, c, f=0, coef=None):
    b = coef or cm
    return b[0] + b[1] * k + b[2] * c + b[3] * f

DERIVED = []      # (tên, hàm của hệ số) — assert: tính bằng hệ số hiển thị cho cùng số với hệ số đầy đủ
def derive(name, fn, d, rel=0.01):
    full, disp = fn(cm), fn(c_disp)
    assert abs(full - disp) <= rel * abs(full), (name, full, disp)
    put(name, vn(full, d)); DERIVED.append((name, full, disp))
    return full

# Miền hợp lệ
put("LvCmax", str(max(p["c"] for p in P)))
put("LvKmax", str(max(p["k"] for p in P)))
k1 = [r for r in A if r["k"] == 1]
assert all(first(r) == 1 for r in k1) and all(first(r) == 0 for r in A if r["k"] != 1)
put("LvAncaFirstN", str(sum(first(r) for r in k1)))

# Phí lưu trữ (Hình phí lưu trữ): mô tả thành phần, cùng 70 giao dịch, không dùng để tính cận
c_st, se_st, r2_st, _ = ols_se([[1, p["c"], p["f"]] for p in P], [p["stg"] * PRICE for p in P])
c_rst, r2_rst = ols([[1, r["chunksNew"]] for r in R], [r["storage_octas"] for r in R])
put("LvRegNrev", str(len(R)))
put("LvStC", vn(c_st[1], 0)); put("LvStF", vn(c_st[2], 0)); put("LvStRsq", vn(r2_st, 3))
put("LvStCgas", vn(c_st[1] / PRICE, 0)); put("LvStFgas", vn(c_st[2] / PRICE, 0)); put("LvStCse", vn(se_st[1] / PRICE, 0))
put("LvRstC", vn(c_rst[1], 0)); put("LvRstRsq", vn(r2_rst, 3)); put("LvRstCgas", vn(c_rst[1] / PRICE, 0))


def exp_chunks(k):
    return CHUNKS * (1 - (1 - 1 / CHUNKS) ** k)


# Tổng hợp theo k (11 lượt vòng đời)
AG = {}
for k in KS:
    xs = [r for r in A if r["k"] == k]
    AG[k] = {"n": len(xs), "tot": five([r["total"] for r in xs]), "ex": five([r["exec"] for r in xs]),
             "io": five([r["io"] for r in xs]), "sg": five([r["stg"] for r in xs]), "c": five([r["chunksNew"] for r in xs]),
             "touch": five([r["chunksTouched"] for r in xs]), "first": sum(first(r) for r in xs),
             "share": five([r["stg"] / r["total"] for r in xs])}
WC = {k: pred(k, exp_chunks(k)) for k in KS}        # dải bit còn trống, không tính khởi tạo
BC = {k: pred(k, 0) for k in KS}                    # mọi chỉ số rơi vào khối đã có
share_all = [r["stg"] / r["total"] for r in A if r["chunksNew"] and r["chunksNew"] > 0]
put("LvStShareMin", vn(100 * min(share_all), 0)); put("LvStShareMax", vn(100 * max(share_all), 0))
for k, nm in zip(KS, ["a", "b", "c", "d", "e"]):
    put(f"LvAnc{nm}", vn(AG[k]["tot"]["p50"], 0))
    put(f"LvAnc{nm}min", vn(AG[k]["tot"]["min"], 0)); put(f"LvAnc{nm}max", vn(AG[k]["tot"]["max"], 0))
    put(f"LvAnc{nm}n", str(AG[k]["n"]))
    put(f"LvChunk{nm}", vn(AG[k]["c"]["p50"], 0)); put(f"LvChunk{nm}min", vn(AG[k]["c"]["min"], 0)); put(f"LvChunk{nm}max", vn(AG[k]["c"]["max"], 0))
    put(f"LvExp{nm}", vn(exp_chunks(k), 1))
    derive(f"LvWc{nm}", lambda b, k=k: pred(k, exp_chunks(k), 0, b), 0)
    derive(f"LvWcPer{nm}", lambda b, k=k: pred(k, exp_chunks(k), 0, b) / k, 0)
    derive(f"LvBcPer{nm}", lambda b, k=k: pred(k, 0, 0, b) / k, 0)
    put(f"LvPer{nm}", vn(AG[k]["tot"]["p50"] / k, 0))
put("LvTouche", vn(AG[256]["touch"]["p50"], 0))
put("LvShareaP", vn(100 * AG[1]["share"]["p50"], 0))
derive("LvWcMoveE", lambda b: pred(256, exp_chunks(256), 0, b) * PRICE / OCTA_PER_MOVE, 4)
derive("LvInitPred", lambda b: b[3], 0)

# ---------------------------------------------------------------- số đo lô nhỏ, f = 0 (dữ liệu bù)
def grp(k, c, f):
    return [r for r in S if r["k"] == k and r["c"] == c and r["f"] == f]
SG = {k: five([r["gas_used"] for r in grp(k, 0, 0)]) for k in (1, 2, 4, 8)}
single = SG[1]
put("LvSingle", vn(single["p50"], 0)); put("LvSingleN", str(single["n"]))
put("LvSingleMin", vn(single["min"], 0)); put("LvSingleMax", vn(single["max"], 0))
put("LvSingleQa", vn(single["p25"], 0)); put("LvSingleQc", vn(single["p75"], 0))
put("LvSingleMove", vn(single["p50"] * PRICE / OCTA_PER_MOVE, 6))
for k, nm in ((2, "b"), (4, "c"), (8, "d")):
    put(f"LvSmall{nm}", vn(SG[k]["p50"], 0)); put(f"LvSmall{nm}n", str(SG[k]["n"]))
opn = sorted(r["gas_used"] for r in grp(1, 1, 0))
assert len(opn) == 2
put("LvOpenLo", vn(opn[0], 0)); put("LvOpenHi", vn(opn[1], 0))
put("LvSmFirst", vn(grp(1, 1, 1)[0]["gas_used"], 0))
derive("LvSinglePred", lambda b: pred(1, 0, 0, b), 0)
put("LvSingleGap", vn(single["p50"] - pred(1, 0, 0), 0))
# tỉ lệ đo / đo: neo lẻ trên đơn vị đã có dải bit so với lô 256
put("LvRatioMeas", vn(single["p50"] / (AG[256]["tot"]["p50"] / 256), 1))
# bản tiếng Anh (Abstract): thập phân bằng dấu chấm
put("LvRatioMeasEn", f'{single["p50"] / (AG[256]["tot"]["p50"] / 256):.1f}')
# đột biến phí lưu trữ (f = 0): giữ trong trung vị, báo phần dư
SPK = [r for r in S if r["f"] == 0 and r["storage_octas"] > 50000]
NSP = [r for r in S if r["f"] == 0 and r["storage_octas"] <= 50000]
assert all(r["storage_octas"] <= 11000 for r in NSP if r["c"] == 0) and len(SPK) == 4, [r["storage_octas"] for r in S]
put("LvSpikeN", str(len(SPK))); put("LvSpikeOf", str(len(SPK) + len([r for r in NSP if r["c"] == 0])))
put("LvSpikeStLo", vn(min(r["stg"] for r in SPK), 0)); put("LvSpikeStHi", vn(max(r["stg"] for r in SPK), 0))
res_sp = [r["gas_used"] - pred(r["k"], r["c"], r["f"]) for r in SPK]
res_ns = [r["gas_used"] - pred(r["k"], r["c"], r["f"]) for r in NSP]
put("LvSpikeResLo", vn(min(res_sp), 0)); put("LvSpikeResHi", vn(max(res_sp), 0))
sg_ = lambda x: ("$-$" if x < 0 else "") + vn(abs(x), 0)
put("LvNoSpikeResLo", sg_(min(res_ns))); put("LvNoSpikeResHi", sg_(max(res_ns)))
put("LvSpikeGap", vn(st.median([SPK[i + 1]["n"] - SPK[i]["n"] for i in range(len(SPK) - 1)]), 0))
print("     đột biến lưu trữ: #" + ", #".join(str(r["n"]) for r in SPK) + " phần dư " + ", ".join(f"{x:.0f}" for x in res_sp))

# ---------------------------------------------------------------- một đợt tốt nghiệp 5.000 người
# Neo lô: 19 lô 256 + 1 lô 136. Dải bit có 64 khối nên cả đợt tạo nhiều nhất 64 khối mới (tổng c <= 64);
# kỳ vọng với 5.000 chỉ số ngẫu nhiên là 64(1-(63/64)^5000) ~ 64. Tính cả phí khởi tạo (f = 1 một lần).
COHORT = 5000
lots = [256] * (COHORT // 256) + ([COHORT % 256] if COHORT % 256 else [])
assert sum(lots) == COHORT and max(lots) <= 256
assert exp_chunks(COHORT) > 63.99
cohort_batch = lambda b: sum(b[0] + b[1] * kk for kk in lots) + b[2] * CHUNKS + b[3]
put("LvCohort", vn(COHORT, 0)); put("LvCohortBatches", str(len(lots))); put("LvCohortEn", f"{COHORT:,}")   # tóm tắt tiếng Anh
derive("LvCohortBatchGas", cohort_batch, 0)
_cbm = derive("LvCohortBatchMove", lambda b: cohort_batch(b) * PRICE / OCTA_PER_MOVE, 2)
# Văn bản viết "không quá khoảng ... MOVE" (cận trên) nên làm tròn LÊN, không làm tròn gần nhất.
import math
put("LvCohortBatchMove", vn(math.ceil(_cbm * 100 - 1e-9) / 100, 2))
# Neo lẻ: số đo trung vị f = 0, c = 0 nhân số văn bằng (chưa kể phí tạo khối và khởi tạo) — là số đo, không qua mô hình
put("LvCohortSingleMove", vn(COHORT * single["p50"] * PRICE / OCTA_PER_MOVE, 2))
put("LvCohortRatio", vn(COHORT * single["p50"] / cohort_batch(cm), 0))
put("LvMaxGasAll", vn(max(r["total"] for r in rows if not r["fn"].startswith("aptos_account")), 0))

# ---------------------------------------------------------------- bảng đối chiếu đo và mô hình theo nhóm
GR = [("sm", 1, 0, 0), ("sm", 2, 0, 0), ("sm", 4, 0, 0), ("sm", 8, 0, 0), ("sm", 1, 1, 0), ("*", 1, None, 1),
      ("vd", 4, None, 0), ("vd", 16, None, 0), ("vd", 64, None, 0), ("vd", 256, None, 0)]
frow = []; FIT = []
for src, k, c, f in GR:
    xs = [p for p in P if (src == "*" or p["src"] == src) and p["k"] == k and p["f"] == f and (c is None or p["c"] == c)]
    g = five([p["g"] for p in xs]); pr = st.median([pred(p["k"], p["c"], p["f"]) for p in xs])
    rs = st.median([p["g"] - pred(p["k"], p["c"], p["f"]) for p in xs])
    cs = sorted({p["c"] for p in xs}); ctxt = str(cs[0]) if len(cs) == 1 else f"{cs[0]}--{cs[-1]}"
    srct = {"sm": "bù, 1 lượt", "vd": f"vòng đời", "*": "cả hai"}[src]
    FIT.append((k, c, f, g["p50"], pr, rs))
    frow.append(f"{k} & {ctxt} & {f} & {srct} & {len(xs)} & {vn(g['p50'])} & {vn(g['min'])}--{vn(g['max'])} & {vn(pr)} & {'$+$' if rs > 0 else '$-$'}{vn(abs(rs))} \\\\ \\hline")
assert sum(int(r.split(' & ')[4]) for r in frow) == len(P)
sgn = lambda x: ("$-$" if x < 0 else "$+$") + vn(abs(x), 0)
fs_ = [r[5] for r in FIT if r[2] == 0 and r[1] == 0]
put("LvFitSmallLo", sgn(min(fs_))); put("LvFitSmallHi", sgn(max(fs_)))
put("LvFitSmallAbs", vn(max(abs(x) for x in fs_), 0))
put("LvFitFourRes", vn(abs([r[5] for r in FIT if r[0] == 4 and r[1] is None][0]), 0))
put("LvFitBigRes", vn(abs([r[5] for r in FIT if r[0] == 256][0]), 0))
write("tab-anchor-fit.tex", f"fee-breakdown.json ({len(A)} giao dịch) + extra/anchor-small.json ({len(S)} giao dịch); mô hình gas ~ 1 + k + c + f", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Gas của giao dịch neo lô: số đo so với mô hình]{{Gas của giao dịch neo lô theo nhóm $(k, c, f)$: số đo so với mô hình $\\text{{gas}} \\approx {vn(c_disp[0])} + {vn(c_disp[1], 1)}\\,k + {vn(c_disp[2])}\\,c + {vn(c_disp[3])}\\,f$ ({len(P)} giao dịch). Khoảng tin cậy 95\\,\\% của hệ số: chặn {vn(ci_disp[0][0])}--{vn(ci_disp[0][1])}, $k$ {vn(ci_disp[1][0], 1)}--{vn(ci_disp[1][1], 1)}, $c$ {vn(ci_disp[2][0])}--{vn(ci_disp[2][1])}, $f$ {vn(ci_disp[3][0])}--{vn(ci_disp[3][1])}}}
\\label{{tab:live-anchor-fit}}
\\renewcommand{{\\arraystretch}}{{1.08}}
\\small
\\setlength{{\\tabcolsep}}{{6.95pt}}
\\begin{{tabular}}{{|c|c|c|l|c|r|r|r|r|}}
\\hline
\\textbf{{$k$}} & \\textbf{{$c$}} & \\textbf{{$f$}} & \\textbf{{Nguồn}} & \\textbf{{$n$}} & \\textbf{{Đo (trung vị)}} & \\textbf{{Min--max}} & \\textbf{{Mô hình}} & \\textbf{{Phần dư}} \\\\ \\hline
{chr(10).join(frow)}
\\end{{tabular}}
\\end{{table}}
""")

# ---------------------------------------------------------------- Hình 1: gas neo lô theo k, cột chồng
xs_i = {k: i + 1 for i, k in enumerate(KS)}
ymax = max(max(AG[k]["tot"]["max"] for k in KS), max(WC[k] for k in KS)) * 1.12
def stack(key):
    return " ".join(f"({xs_i[k]},{AG[k][key]['p50']:.1f})" for k in KS)
err = " ".join(f"({xs_i[k]},{AG[k]['ex']['p50'] + AG[k]['io']['p50'] + AG[k]['sg']['p50']:.1f}) -= (0,{AG[k]['ex']['p50'] + AG[k]['io']['p50'] + AG[k]['sg']['p50'] - AG[k]['tot']['min']:.1f}) += (0,{AG[k]['tot']['max'] - (AG[k]['ex']['p50'] + AG[k]['io']['p50'] + AG[k]['sg']['p50']):.1f})" for k in KS)
wc = " ".join(f"({xs_i[k]},{WC[k]:.1f})" for k in KS)
common = f"width=0.9\\textwidth, height=7cm, xmin=0.4, xmax=5.6, ymin=0, ymax={ymax:.0f}, xtick={{1,...,5}}, xticklabels={{1,4,16,64,256}}, scaled y ticks=false, y tick label style={{/pgf/number format/.cd, use comma, 1000 sep={{.}}}}"
write("fig-anchor-gas.tex", f"fee-breakdown.json ({len(A)} giao dịch anchor_batch)", f"""{COLDEF}
\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[{common}, {AX}, ybar stacked, bar width=17pt, xlabel={{Số văn bằng trong lô $k$}}, ylabel={{Gas của một giao dịch \\texttt{{anchor\\_batch}}}},
    legend pos=north west, xmajorgrids=false]
  \\addplot[fill=lvexec, draw=white] coordinates {{{stack('ex')}}}; \\addlegendentry{{thực thi}}
  \\addplot[fill=lvio, draw=white] coordinates {{{stack('io')}}}; \\addlegendentry{{đọc, ghi trạng thái}}
  \\addplot[fill=lvst, draw=white] coordinates {{{stack('sg')}}}; \\addlegendentry{{phí lưu trữ (quy ra gas: octa/100)}}
\\end{{axis}}
\\begin{{axis}}[{common}, axis lines=none, ticks=none, legend style={{font=\\scriptsize, fill=white, draw=gray!40, at={{(0.03,0.62)}}, anchor=north west}}, legend cell align=left]
  \\addplot[only marks, mark=-, mark size=0pt, black, error bars/.cd, y dir=both, y explicit, error mark=-, error bar style={{line width=0.8pt}}] coordinates {{{err}}};
  \\addlegendentry{{tổng: khoảng min--max}}
  \\addplot[only marks, mark=diamond*, mark size=3.6pt, color=lvworst, mark options={{draw=white, line width=0.6pt}}] coordinates {{{wc}}};
  \\addlegendentry{{ước lượng khi dải bit còn trống}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Gas của giao dịch neo lô theo kích thước lô, tách theo thành phần phí}}
\\label{{fig:live-anchor-gas}}
\\end{{figure}}
""")

# ---------------------------------------------------------------- Hình 2: gas/VC log-log
def per(k, v): return f"({k},{v / k:.2f})"
meas = " ".join(f"({k},{AG[k]['tot']['p50'] / k:.2f}) -= (0,{(AG[k]['tot']['p50'] - AG[k]['tot']['min']) / k:.2f}) += (0,{(AG[k]['tot']['max'] - AG[k]['tot']['p50']) / k:.2f})" for k in KS)
kk_line = [1, 2, 4, 8, 16, 32, 64, 128, 256]
wcl = " ".join(per(k, pred(k, exp_chunks(k))) for k in kk_line)
bcl = " ".join(per(k, pred(k, 0)) for k in kk_line)
sml = " ".join(f"({k},{SG[k]['p50'] / k:.2f})" for k in (1, 2, 4, 8))
write("fig-pervc.tex", "fee-breakdown.json + extra/anchor-small.json; đường ước lượng từ mô hình gas ~ 1 + k + c + f", f"""{COLDEF}
\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{loglogaxis}}[width=0.86\\textwidth, height=6.4cm, {AX}, xmin=0.75, xmax=340, ymin=8, ymax=6000, log basis x=2, xtick={{1,4,16,64,256}}, xticklabels={{1,4,16,64,256}},
    ytick={{10,30,100,300,1000,3000}}, yticklabels={{10,30,100,300,{vn(1000)},{vn(3000)}}}, xlabel={{Số văn bằng trong lô $k$}}, ylabel={{Gas cho mỗi văn bằng}}, legend style={{at={{(0.5,-0.26)}}, anchor=north, legend columns=2, /tikz/every even column/.append style={{column sep=8pt}}}}]
  \\addplot[color=lvworst, thick, mark=diamond*, mark size=2.6pt] coordinates {{{wcl}}}; \\addlegendentry{{ước lượng: dải bit còn trống}}
  \\addplot[color=lvgray, thick, dashed, mark=none] coordinates {{{bcl}}}; \\addlegendentry{{ước lượng: mọi khối đã có}}
  \\addplot[color=lvexec, thick, mark=*, mark size=2.4pt, error bars/.cd, y dir=both, y explicit] coordinates {{{meas}}}; \\addlegendentry{{đo, {len(rounds_all)} lượt vòng đời (trung vị, min--max)}}
  \\addplot[color=lvio, only marks, mark=triangle*, mark size=2.8pt] coordinates {{{sml}}}; \\addlegendentry{{đo, đơn vị đã có dải bit, $c=0$ (1 lượt)}}
  \\node[font=\\scriptsize, anchor=west, text=black!75] at (axis cs:1.15,{AG[1]['tot']['p50']:.0f}) {{gồm khởi tạo dải trạng thái}};
\\end{{loglogaxis}}
\\end{{tikzpicture}}
\\caption{{Gas cho mỗi văn bằng theo kích thước lô: số đo và hai cận của mô hình}}
\\label{{fig:live-pervc}}
\\end{{figure}}
""")

# ---------------------------------------------------------------- Hình 3: phân tán phí lưu trữ theo khối mới
an0 = " ".join(f"({p['c']},{p['stg']:.1f})" for p in P if not p["f"])
an1 = " ".join(f"({p['c']},{p['stg']:.1f})" for p in P if p["f"])
rv = " ".join(f"({r['chunksNew']},{r['stg']:.1f})" for r in R)
cmax = max(r["chunksNew"] for r in A + R) + 2
la = f"({0},{max(0, c_st[0]) / PRICE:.1f}) ({cmax},{(c_st[0] + c_st[1] * cmax) / PRICE:.1f})"
lr = f"({1},{(c_rst[0] + c_rst[1]) / PRICE:.1f}) ({cmax},{(c_rst[0] + c_rst[1] * cmax) / PRICE:.1f})"
write("fig-storage.tex", f"fee-breakdown.json ({len(A)} anchor_batch, {len(R)} revoke) + extra/anchor-small.json ({len(S)} anchor_batch)", f"""{COLDEF}
\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[width=0.86\\textwidth, height=6.4cm, {AX}, xmin=-1, xmax={cmax}, ymin=-300, xlabel={{Số khối 2.048 bit được tạo mới trong giao dịch}},
    ylabel={{Phí lưu trữ (octa/100)}}, scaled y ticks=false, y tick label style={{/pgf/number format/.cd, use comma, 1000 sep={{.}}}}, legend pos=north west]
  \\addplot[color=lvexec, only marks, mark=*, mark size=1.9pt, opacity=0.75] coordinates {{{an0}}}; \\addlegendentry{{\\texttt{{anchor\\_batch}}}}
  \\addplot[color=lvworst, only marks, mark=triangle*, mark size=2.6pt] coordinates {{{an1}}}; \\addlegendentry{{\\texttt{{anchor\\_batch}} đầu tiên của đơn vị}}
  \\addplot[color=lvst, only marks, mark=square*, mark size=1.7pt, opacity=0.75] coordinates {{{rv}}}; \\addlegendentry{{\\texttt{{revoke}} theo lô}}
  \\addplot[color=lvexec, thick, forget plot] coordinates {{{la}}};
  \\addplot[color=lvst, thick, dashed, forget plot] coordinates {{{lr}}};
  \\node[font=\\scriptsize, anchor=north west, text=black!80, align=left] at (rel axis cs:0.42,0.34) {{neo: $\\approx {vn(c_st[1] / PRICE, 0)}$ cho mỗi khối mới, $R^2 = {vn(r2_st, 3)}$\\\\thu hồi: $\\approx {vn(c_rst[1] / PRICE, 0)}$ cho mỗi khối mới, $R^2 = {vn(r2_rst, 3)}$}};
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Phí lưu trữ của từng giao dịch theo số khối dải bit được tạo mới}}
\\label{{fig:live-storage}}
\\end{{figure}}
""")

# ---------------------------------------------------------------- xác minh trong trình duyệt
S1 = json.load(open(os.path.join(EVA, "summary.json"), encoding="utf8"))
put("LvRoundsApp", str(len(glob.glob(os.path.join(EVA, "raw", "round-*.json")))))
V1 = {v["k"]: v for v in S1["verify"].values()}
for v in V1.values():
    assert v["viewsByName"].get("get_status", 0) == 0 and v["viewsByName"]["get_status_list"] == 3, v
    assert v["viewsByName"].get("get_root_indices") == 1, v
    assert v["allGreen"] == v["n"]
def ebar(V, key, ks):
    return " ".join(f"({k},{V[k][key]['p50'] / 1000:.3f}) -= (0,{(V[k][key]['p50'] - V[k][key]['p25']) / 1000:.3f}) += (0,{(V[k][key]['p75'] - V[k][key]['p50']) / 1000:.3f})" for k in ks)
def mm(V, key, ks, w):
    return " ".join(f"({k},{V[k][key][w] / 1000:.3f})" for k in ks)
k1 = sorted(V1)
xtl = ",".join(str(k) if V1[k]["nVc"] == k else f"{k} ({V1[k]['nVc']})" for k in k1)
write("fig-verify.tex", f"summary.json ({V1[1]['n']} lượt, đọc cả dải bit)", f"""{COLDEF}
\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{semilogxaxis}}[width=0.86\\textwidth, height=6cm, {AX}, log basis x=2, xmin=0.75, xmax=340, ymin=0, xtick={{1,4,16,64,256}}, xticklabels={{{xtl}}},
    xlabel={{Kích thước lô $k$ (số văn bằng trong bản trình bày)}}, ylabel={{Thời gian xác minh (s)}}, y tick label style={{/pgf/number format/.cd, use comma}}, legend pos=south west]
  \\addplot[color=lvexec, thick, mark=*, mark size=2.2pt, error bars/.cd, y dir=both, y explicit] coordinates {{{ebar(V1, 'ms', k1)}}}; \\addlegendentry{{gồm khoảng nghỉ của bộ đo ({V1[1]['n']} lượt)}}
  \\addplot[color=lvexec, only marks, mark=-, mark size=3pt, forget plot] coordinates {{{mm(V1, 'ms', k1, 'max')}}};
  \\addplot[color=lvexec, dashed, mark=o, mark size=1.8pt] coordinates {{{mm(V1, 'netMs', k1, 'p50')}}}; \\addlegendentry{{đã trừ khoảng nghỉ (cận dưới)}}
\\end{{semilogxaxis}}
\\end{{tikzpicture}}
\\caption[Thời gian xác minh theo kích thước lô trên Movement testnet]{{Thời gian xác minh ba nhóm theo kích thước lô trên Movement testnet ({V1[1]['n']} lượt; điểm là trung vị, thanh là khoảng tứ phân vị)}}
\\label{{fig:live-verify}}
\\end{{figure}}
""")
for k, nm in zip(KS, "abcde"):
    put(f"LvVer{nm}", vn(V1[k]["ms"]["p50"] / 1000, 2)); put(f"LvVerNet{nm}", vn(V1[k]["netMs"]["p50"] / 1000, 2))
    put(f"LvVerIqr{nm}", vn(V1[k]["ms"]["iqr"], 0)); put(f"LvVerVc{nm}", str(V1[k]["nVc"]))
put("LvVerViews", str(V1[1]["views"])); put("LvVerRounds", str(V1[1]["n"]))
put("LvVerMinAll", vn(min(V1[k]["ms"]["p50"] for k in KS) / 1000, 1)); put("LvVerMaxAll", vn(max(V1[k]["ms"]["p50"] for k in KS) / 1000, 1))
put("LvVerMinAllEn", f'{min(V1[k]["ms"]["p50"] for k in KS) / 1000:.1f}'); put("LvVerMaxAllEn", f'{max(V1[k]["ms"]["p50"] for k in KS) / 1000:.1f}')   # tóm tắt tiếng Anh: dấu chấm thập phân
put("LvVerNetMinAll", vn(min(V1[k]["netMs"]["p50"] for k in KS) / 1000, 2)); put("LvVerNetMaxAll", vn(max(V1[k]["netMs"]["p50"] for k in KS) / 1000, 2))
put("LvVerIqrMax", vn(max(V1[k]["ms"]["iqr"] for k in KS) / 1000, 2))
put("LvVerRtt", vn(st.median([V1[k]["viewRttP50"] for k in KS]), 0))
put("LvVerVcMax", str(max(V1[k]["nVc"] for k in KS)))
srv = [V1[k]["serverMs"]["p50"] for k in KS if V1[k]["serverMs"].get("n")]
put("LvSrvMin", vn(min(srv) / 1000, 1)); put("LvSrvMax", vn(max(srv) / 1000, 1))
put("LvAgree", str(sum(V1[k]["agree"] for k in KS)))
put("LvAgreeN", str(sum(V1[k]["nCompared"] for k in KS)))
assert M["LvAgree"] == M["LvAgreeN"]

def uirow(run, rid):
    xs = [r for r in run["rows"] if r["id"] == rid]
    return xs[0] if xs else None

# Các phiên đo giao diện trên bản mã cuối (EVAL_UI: danh sách thư mục, phân tách bằng dấu phẩy): liên kết 3 văn bằng ở 3 lô
# của 1 đơn vị (U=1, B=3, kỳ vọng 1 + 2B + 6U lời gọi view). Phiên có thêm tình huống thu hồi / bị sửa / giả mạo thì đếm riêng.
UI_DIRS = [d.strip() for d in os.environ.get("EVAL_UI", "2026-12-05-ui").split(",") if d.strip()]
UIR2 = []
for d_ in UI_DIRS:
    UIE = os.path.join(LIVE, d_, "runs")
    UIR2 += [json.load(open(p_, encoding="utf8")) for p_ in sorted(glob.glob(os.path.join(UIE, "run-*.json")), key=lambda s: int(re.search(r"run-(\d+)", s).group(1)))]
if UIR2:
    def ui2(rid, need_ok=True):
        rs = [uirow(r, rid) for r in UIR2]
        return [r for r in rs if r is not None and (r["ok"] or not need_ok)]
    c2, w2, d2 = ui2("2.verify"), ui2("2.verify-warm"), ui2("4.chain-down")
    assert len(c2) == len(w2) == len(d2) == len(UIR2), (len(c2), len(w2), len(d2))
    assert all(r["s429"] == 0 and r["tx"] == 0 for r in UIR2)
    V2 = []
    for r in UIR2:
        vw = r["viewsCold"]
        assert vw.get("get_status", 0) == 0, vw
        V2.append(sum(vw.values()))
    n_vc, n_b, n_u = 3, 3, 1
    assert set(V2) == {1 + 2 * n_b + 6 * n_u}, V2
    m2 = [r["ms"] for r in c2]; w2m = [r["ms"] for r in w2]; d2m = [r["ms"] for r in d2]
    put("LvUiNFin", str(len(UIR2))); put("LvUiSess", str(len(UI_DIRS)))
    put("LvUiViewsFin", str(int(st.median(V2))))
    put("LvUiColdP", vn(q(m2, .5) / 1000, 2)); put("LvUiColdPf", vn(q(m2, .95) / 1000, 2))
    put("LvUiColdPr", vn(q(m2, .5) / 1000, 1)); put("LvUiColdPEn", f"{q(m2, .5) / 1000:.1f}")   # tóm tắt Việt / Anh
    put("LvUiColdIqr", vn((q(m2, .75) - q(m2, .25)) / 1000, 2))
    put("LvUiWarmP", vn(q(w2m, .5) / 1000, 2)); put("LvUiDownP", vn(q(d2m, .5) / 1000, 2))
    put("LvUiVcs", str(n_vc)); put("LvUiBatches", str(n_b))
    put("LvUiRateLim", str(sum(r["s429"] for r in UIR2)))
    # ba tình huống không đạt (chỉ các phiên có đo): số lượt cho kết luận đúng / số lượt
    for rid, nm in [("5.revoked", "Rev"), ("6.tampered", "Tam"), ("7.forged", "Forg")]:
        allr = ui2(rid, need_ok=False)
        put(f"LvUi{nm}N", str(len(allr))); put(f"LvUi{nm}Ok", str(sum(1 for r in allr if r["ok"])))
        if allr: put(f"LvUi{nm}P", vn(q([r["ms"] for r in allr], .5) / 1000, 2))
    # Bảng phụ lục: mọi tình huống, mọi phiên (số lượt, số lượt kết luận đúng, trung vị và min--max thời gian tới kết luận)
    rows_ = []
    for rid, label in [("2.verify", "Liên kết hợp lệ, lần mở đầu"), ("2.verify-warm", "Liên kết hợp lệ, mở lại"),
                       ("4.chain-down", "Chặn kết nối tới nút đầy đủ"), ("5.revoked", "Có văn bằng đã bị thu hồi"),
                       ("6.tampered", "Văn bằng bị sửa sau khi cấp"), ("7.forged", "Văn bằng do khóa lạ tự ký")]:
        allr = ui2(rid, need_ok=False)
        if not allr: continue
        ms_ = [r["ms"] / 1000 for r in allr]
        verdict_ = {"2.verify": "Văn bằng thật", "2.verify-warm": "Văn bằng thật", "4.chain-down": "Chưa xác minh được"}.get(rid, "Không xác minh được")
        rows_.append(f"{label} & {verdict_} & {len(allr)} & {sum(1 for r in allr if r['ok'])} & {vn(q(ms_, .5), 2)} & {vn(min(ms_), 2)}--{vn(max(ms_), 2)} \\\\ \\hline")
    write("tab-ui-scenarios.tex", f"eval/results/{{{','.join(UI_DIRS)}}}/runs ({len(UIR2)} lượt)", f"""\\begin{{table}}[!htbp]
\\centering
\\caption{{Xác minh qua giao diện công khai trên hệ thống đang vận hành, theo tình huống ({len(UIR2)} lượt; thời gian tính bằng giây)}}
\\label{{tab:live-ui-scenarios}}
\\renewcommand{{\\arraystretch}}{{1.08}}
\\small
\\begin{{tabular}}{{|p{{4.6cm}}|p{{3.1cm}}|c|c|r|c|}}
\\hline
\\textbf{{Tình huống}} & \\textbf{{Kết luận đúng}} & \\textbf{{Lượt}} & \\textbf{{Đúng}} & \\textbf{{Trung vị}} & \\textbf{{Min--max}} \\\\ \\hline
""" + "\n".join(rows_) + """
\\end{tabular}
\\end{table}
""")

# kích thước bản trình bày theo k (mọi lượt)
pb = {}
for p_ in sorted(glob.glob(os.path.join(EVA, "raw", "round-*.json"))):
    for s_ in json.load(open(p_, encoding="utf8"))["steps"]:
        if "presentations k=" in s_["name"] and s_.get("payloadBytes"):
            pb.setdefault(s_["k"], []).append(s_["payloadBytes"])
for k, nm in zip(KS, "abcde"):
    put(f"LvPay{nm}", vn(st.median(pb[k]) / 1024, 0))
assert all(v["viaShare"] for p_ in glob.glob(os.path.join(EVA, "raw", "round-*.json")) for v in json.load(open(p_, encoding="utf8"))["verify"])

# phát hành đầu-cuối (dựng lô + giao dịch neo + ghi chỉ mục) và hộp thư mù theo k
E2E = {k: [] for k in KS}
for p_ in sorted(glob.glob(os.path.join(EVA, "raw", "round-*.json"))):
    R_ = json.load(open(p_, encoding="utf8"))
    for k in KS:
        b_ = next((s_["ms"] for s_ in R_["steps"] if s_["name"].startswith(f"T5 dung lo k={k} ")), None)
        t_ = next((t["ms"] for t in R_["tx"] if t["name"] == f"anchor_batch({k})"), None)
        c_ = next((s_["ms"] for s_ in R_["steps"] if s_["name"] == f"T5 POST /issuer/credentials k={k}"), None)
        if None not in (b_, t_, c_):
            E2E[k].append((b_, t_, c_, b_ + t_ + c_))
IB = {v["k"]: v for v in S1["inbox"].values()}
erow = []
for k, nm in zip(KS, "abcde"):
    e = E2E[k]; assert len(e) == V1[k]["n"], (k, len(e))
    tot = [x[3] for x in e]
    put(f"LvIss{nm}", vn(q(tot, .5) / 1000, 2))
    put(f"LvInb{nm}", vn(IB[k]["firstSeenMs"]["p50"], 0))
    erow.append(f"{k} & {vn(q([x[0] for x in e], .5))} & {vn(q([x[1] for x in e], .5))} & {vn(q([x[2] for x in e], .5))} & {vn(q(tot, .5))} & {vn(IB[k]['firstSeenMs']['p50'])} & {vn(IB[k]['firstSeenMs']['p25'])}--{vn(IB[k]['firstSeenMs']['p75'])} \\\\ \\hline")
write("tab-e2e.tex", "raw/round-*.json (bước T5 và giao dịch anchor_batch) + summary.json (inbox)", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Phát hành đầu-cuối và nhận qua hộp thư mù trên hệ thống thật]{{Phát hành đầu-cuối và nhận qua hộp thư mù trên hệ thống thật theo kích thước lô (ms, trung vị; cột cuối là khoảng tứ phân vị của thời gian nhận)}}
\\label{{tab:live-e2e}}
\\renewcommand{{\\arraystretch}}{{1.08}}
\\small
\\setlength{{\\tabcolsep}}{{12pt}}
\\begin{{tabular}}{{|c|r|r|r|r|r|r|}}
\\hline
\\textbf{{$k$}} & \\textbf{{Dựng lô}} & \\textbf{{Neo}} & \\textbf{{Chỉ mục}} & \\textbf{{Tổng}} & \\textbf{{Hộp thư}} & \\textbf{{Khoảng tứ phân vị}} \\\\ \\hline
{chr(10).join(erow)}
\\end{{tabular}}
\\end{{table}}
""")

# tuyến đọc công khai của dịch vụ thật
PR = S1["publicRoutes"]
assert all(v["n429"] == 0 and v["nErr"] == 0 for v in PR.values())
for key, nm in (("GET /health", "Health"), ("GET /ipfs/:cid", "Ipfs"), ("GET /status/:issuer/revocation", "Status"),
                ("GET /verify/share/:token", "Share"), ("GET /did/resolve", "Did")):
    put(f"LvRt{nm}", vn(PR[key]["ms"]["p50"], 0)); put(f"LvRt{nm}P", vn(PR[key]["ms"]["p95"], 0))
put("LvRtN", str(PR["GET /health"]["n"]))
# Các phiên đo tuyến công khai (raw/api-*.json): số phiên, và các mẫu vượt ngưỡng 500 ms của tuyến đọc trạng thái
# (ở mọi phiên là mẫu đầu và mẫu đầu sau mỗi lần bộ đệm 5 giây của dịch vụ hết hạn, khi dịch vụ đọc lại dải bit từ nút đầy đủ).
APIF = sorted(glob.glob(os.path.join(EVA, "raw", "api-*.json")))
put("LvRtSess", str(len(APIF)))
slow_ = []
for p_ in APIF:
    d_ = json.load(open(p_, encoding="utf8"))
    slow_ += [x["ms"] for x in (d_.get("data") or d_)["routes"]["GET /status/:issuer/revocation"]["samples"] if x["ms"] > 500]
put("LvRtStatusSlowN", str(len(slow_)))
if slow_:
    put("LvRtStatusSlowLo", vn(min(slow_) / 1000, 2)); put("LvRtStatusSlowHi", vn(max(slow_) / 1000, 2))
put("LvGw", vn(S1["gateway"]["ms"]["p50"] / 1000, 1)); put("LvGwN", str(S1["gateway"]["n"]))

# quy mô của cả đợt đo
# gas-total.json (09-txtable.mjs) chỉ có ở thư mục một đợt; thư mục gộp nhiều đợt không có tệp này. Ba macro dưới không dùng trong khóa luận.
if os.path.exists(os.path.join(EV, "gas-total.json")):
    GT = json.load(open(os.path.join(EV, "gas-total.json"), encoding="utf8"))
    put("LvAllTx", vn(GT["n"], 0)); put("LvAllFail", str(GT["failed"])); put("LvAllMove", vn(GT["gasMOVE"], 2))

# ---------------------------------------------------------------- thời gian xác nhận giao dịch (gộp 11 lượt)
NAMES = [("register_did", "Đăng ký định danh"), ("approve_issuer", "Phê duyệt đơn vị cấp"), ("revoke_issuer", "Thu hồi đơn vị cấp"),
         ("anchor_batch(1)", "Neo lô, $k=1$"), ("anchor_batch(4)", "Neo lô, $k=4$"), ("anchor_batch(16)", "Neo lô, $k=16$"),
         ("anchor_batch(64)", "Neo lô, $k=64$"), ("anchor_batch(256)", "Neo lô, $k=256$"),
         ("status_list::suspend", "Tạm ngưng một văn bằng"), ("status_list::reinstate", "Kích hoạt lại"),
         ("status_list::revoke", "Thu hồi một văn bằng"), ("status_list::revoke(16) issuer", "Thu hồi lô 16 chỉ số"),
         ("status_list::revoke(64) admin", "Thu hồi lô 64 chỉ số"), ("status_list::revoke(256) admin", "Thu hồi lô 256 chỉ số")]
# admin_revoke_root do root ký qua Movement CLI nên thời gian không so được với giao dịch ký bằng mã của ví; chỉ lấy gas.
TX = {}
nrounds = 0
for p in sorted(glob.glob(os.path.join(EV, "raw", "round-*.json"))):
    d = json.load(open(p, encoding="utf8")); nrounds += 1
    for t in d["tx"]:
        if t.get("ok") and not t.get("expectFail"):
            TX.setdefault(t["name"], []).append(t)
nfail = sum(1 for p in sorted(glob.glob(os.path.join(EV, "raw", "round-*.json")))
            for t in json.load(open(p, encoding="utf8"))["tx"] if not t.get("ok") and not t.get("expectFail"))
assert nrounds == len(rounds_all), (nrounds, rounds_all)
put("LvTxFail", str(nfail))
lat = [(lbl, five([t["ms"] for t in TX[nm]]), five([t["msPost"] for t in TX[nm]])) for nm, lbl in NAMES]
labels = ",".join("{" + l + "}" for l, _, _ in lat)
n = len(lat)
pts = " ".join(f"({s['p50'] / 1000:.3f},{n - i}) -= ({(s['p50'] - s['p25']) / 1000:.3f},0) += ({(s['p75'] - s['p50']) / 1000:.3f},0)" for i, (_, s, _) in enumerate(lat))
ptp = " ".join(f"({sp['p50'] / 1000:.3f},{n - i})" for i, (_, _, sp) in enumerate(lat))
write("fig-txlat.tex", f"raw/round-*.json ({nrounds} lượt)", f"""{COLDEF}
\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[width=0.78\\textwidth, height=6.4cm, {AX}, xmin=0, xmax=2.2, ymin=0.4, ymax={n + 0.6}, ytick={{{",".join(str(n - i) for i in range(n))}}},
    yticklabels={{{labels}}}, y tick label style={{font=\\scriptsize}}, ymajorgrids=false, xlabel={{Thời gian (s)}}, x tick label style={{/pgf/number format/.cd, use comma}},
    legend style={{at={{(0.5,1.02)}}, anchor=south, legend columns=2, /tikz/every even column/.append style={{column sep=8pt}}}}]
  \\addplot[color=lvexec, only marks, mark=*, mark size=2.2pt, error bars/.cd, x dir=both, x explicit] coordinates {{{pts}}}; \\addlegendentry{{ký, gửi tới khi xác nhận}}
  \\addplot[color=lvst, only marks, mark=o, mark size=2.2pt] coordinates {{{ptp}}}; \\addlegendentry{{chỉ từ lúc gửi tới khi xác nhận}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Thời gian xác nhận từng loại giao dịch trên Movement testnet}}
\\label{{fig:live-txlat}}
\\end{{figure}}
""")
allms = [t["ms"] for nm, _ in NAMES for t in TX[nm]]
allpost = [t["msPost"] for nm, _ in NAMES for t in TX[nm]]
put("LvLatP", vn(q(allms, .5) / 1000, 2)); put("LvLatPost", vn(q(allpost, .5) / 1000, 2))
put("LvLatMax", vn(max(s["p50"] for _, s, _ in lat) / 1000, 2)); put("LvLatMin", vn(min(s["p50"] for _, s, _ in lat) / 1000, 2))
put("LvLatNtx", vn(len(allms), 0))

# ---------------------------------------------------------------- bảng gas các giao dịch khác
FN = [("did_registry::register_did", None, "Đăng ký định danh"), ("authority::approve_issuer", None, "Phê duyệt đơn vị cấp"),
      ("authority::revoke_issuer", None, "Thu hồi đơn vị cấp"), ("status_list::suspend", 1, "Tạm ngưng một văn bằng"),
      ("status_list::reinstate", 1, "Kích hoạt lại một văn bằng"), ("status_list::revoke", 1, "Thu hồi một văn bằng"),
      ("status_list::revoke", 16, "Thu hồi lô 16 chỉ số"), ("status_list::revoke", 64, "Thu hồi lô 64 chỉ số"),
      ("status_list::revoke", 256, "Thu hồi lô 256 chỉ số"), ("vc_anchor::admin_revoke_root", 4, "Thu hồi cả gốc lô 4 văn bằng (gốc ký)")]
trs = []
for fn, k, lbl in FN:
    xs = [r for r in rows if r["fn"] == fn and (k is None or r["k"] == k)]
    g = five([r["total"] for r in xs]); sh = q([r["stg"] / r["total"] for r in xs], .5)
    trs.append(f"{lbl} & {len(xs)} & {vn(g['p50'])} & {vn(g['min'])}--{vn(g['max'])} & {vn(100 * sh)}\\,\\% \\\\ \\hline")
    if fn == "vc_anchor::admin_revoke_root":
        put("LvRootRev", vn(g["p50"], 0)); put("LvRootRevN", str(len(xs)))
XT = []
for f_ in sorted(glob.glob(os.path.join(EV, "extra", "extra-tx-run*.json"))):
    XT += [r for r in json.load(open(f_, encoding="utf8"))["rows"] if r["ok"]]
for nm_, lbl, mac in (("authority::renew_issuer", "Gia hạn đơn vị cấp", "Renew"), ("vc_anchor::reissue", "Cấp lại một văn bằng", "Reissue"),
                      ("status_list::suspend(64)", "Tạm ngưng lô 64 chỉ số", "SusSixtyFour")):
    xs = [r["gas"] for r in XT if r["name"] == nm_]
    g = five(xs)
    put(f"Lv{mac}", vn(g["p50"], 0)); put(f"Lv{mac}N", str(len(xs)))
    trs.append(f"{lbl} & {len(xs)} & {vn(g['p50'])} & {vn(g['min'])}--{vn(g['max'])} & -- \\\\ \\hline")
for kk in (1, 4, 16, 64):
    put("LvSus" + "abcd"[[1, 4, 16, 64].index(kk)], vn(st.median([r["gas"] for r in XT if r["name"] == f"status_list::suspend({kk})"]), 0))
write("tab-tx-gas.tex", "fee-breakdown.json", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Gas của các giao dịch quản trị và trạng thái trên chuỗi thật]{{Gas của các giao dịch quản trị và trạng thái trên chuỗi thật ({len(rounds_all)} lượt vòng đời; ba dòng cuối từ hai lần chạy lặp riêng)}}
\\label{{tab:live-tx-gas}}
\\renewcommand{{\\arraystretch}}{{1.08}}
\\small
\\begin{{tabular}}{{|p{{7.14cm}}|c|r|c|r|}}
\\hline
\\textbf{{Giao dịch}} & \\textbf{{$n$}} & \\textbf{{Gas (trung vị)}} & \\textbf{{Min--max}} & \\textbf{{Lưu trữ}} \\\\ \\hline
{chr(10).join(trs)}
\\end{{tabular}}
\\end{{table}}
""")

# ---------------------------------------------------------------- bảng so sánh chi phí mỗi văn bằng
def mv(g): return vn(g * 1000 * PRICE / OCTA_PER_MOVE, 3)  # MOVE cho 1.000 văn bằng
crow = []
crow.append(f"Neo từng văn bằng ($k=1$), lô đầu tiên của đơn vị & đo (trung vị, {AG[1]['n']} lượt) & {vn(AG[1]['tot']['p50'])} & {mv(AG[1]['tot']['p50'])} & Gồm phí khởi tạo dải trạng thái; lộ giá trị băm của văn bằng \\\\ \\hline")
crow.append(f"Neo từng văn bằng ($k=1$), đơn vị đã có dải bit & đo (trung vị {single['n']} giao dịch, 1 lượt) & {vn(single['p50'])} & {mv(single['p50'])} & Chỉ số rơi vào khối đã có; mỗi văn bằng một giao dịch; lộ giá trị băm \\\\ \\hline")
for k in (16, 64, 256):
    crow.append(f"Neo lô, $k={k}$ & đo (trung vị) & {vn(AG[k]['tot']['p50'] / k)} & {mv(AG[k]['tot']['p50'] / k)} & Dải bit đã có một phần khối \\\\ \\hline")
    crow.append(f"Neo lô, $k={k}$ & ước lượng & {vn(BC[k] / k)}--{vn(WC[k] / k)} & {mv(BC[k] / k)}--{mv(WC[k] / k)} & Từ mọi khối đã có tới dải còn trống \\\\ \\hline")
crow.append("Cơ sở dữ liệu tập trung & -- & 0 & 0 & Không phí chuỗi nhưng có chi phí vận hành; bên xác minh phụ thuộc sự sẵn sàng và tính trung thực của nơi trả lời \\\\ \\hline")
write("tab-cost.tex", "fee-breakdown.json + extra/anchor-small.json; ước lượng từ mô hình gas ~ 1 + k + c + f", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Chi phí neo trên chuỗi cho mỗi văn bằng theo cách neo]{{Chi phí neo trên chuỗi cho mỗi văn bằng theo cách neo; dòng ``ước lượng'' tính từ mô hình ở Mục \\ref{{sec:tn-chain}}}}
\\label{{tab:live-cost}}
\\renewcommand{{\\arraystretch}}{{1.08}}
\\small
\\begin{{tabular}}{{|>{{\\raggedright\\arraybackslash}}p{{3.58cm}}|>{{\\raggedright\\arraybackslash}}p{{2.05cm}}|>{{\\raggedleft\\arraybackslash}}p{{1.64cm}}|>{{\\raggedleft\\arraybackslash}}p{{2.97cm}}|>{{\\raggedright\\arraybackslash}}p{{3.58cm}}|}}
\\hline
\\textbf{{Cách neo}} & \\textbf{{Nguồn số}} & \\textbf{{Gas mỗi văn bằng}} & \\textbf{{MOVE cho 1.000 văn bằng}} & \\textbf{{Ghi chú}} \\\\ \\hline
{chr(10).join(crow)}
\\end{{tabular}}
\\end{{table}}
""")

# ---------------------------------------------------------------- luồng nghiệp vụ trên chuỗi thật
FLC = []
for f_ in sorted(glob.glob(os.path.join(EV, "raw", "flows-*.json"))):
    d_ = json.load(open(f_, encoding="utf8"))
    if "cases" in d_:
        ph_ = os.path.basename(f_)[6]          # flows-A.json -> A (id F4.x trùng giữa pha A và B)
        FLC += [dict(c, phase=ph_) for c in d_["cases"]]
chk = [c for c in FLC if c["kind"] == "check"]; obs = [c for c in FLC if c["kind"] == "observe"]
assert len(chk) + len(obs) == len(FLC)
put("LvFlowPass", str(sum(1 for c in chk if c["ok"]))); put("LvFlowFail", str(sum(1 for c in chk if not c["ok"])))
put("LvFlowObs", str(len(obs)))
put("LvFlowHarness", str(sum(1 for c in chk if c["ok"] and c["group"] == "harness")))
put("LvFlowBiz", str(sum(1 for c in chk if c["ok"] and c["group"] != "harness")))
NA = json.load(open(os.path.join(EV, "raw", "newapi.json"), encoding="utf8"))["cases"]
nchk = [c for c in NA if c["kind"] == "check"]
put("LvNewPass", str(sum(1 for c in nchk if c["ok"]))); put("LvNewN", str(len(nchk)))
assert M["LvNewPass"] == M["LvNewN"] and M["LvFlowFail"] == "0"

# ---------------------------------------------------------------- khung quản trị theo kịch bản (Mục 4.2.4)
def fnum(cid):
    m = re.match(r"F(\d+)b?\.(\d+)", cid); return (int(m.group(1)), int(m.group(2))) if m else None
def pick(group, lo, hi, phase=None, extra=()):
    out = []
    for c in chk:
        if c["group"] != group or (phase and c["phase"] != phase): continue
        n = fnum(c["id"])
        if (n and lo <= n[1] <= hi) or c["id"] in extra: out.append(c)
    return out
GOV = [
    ("Cấp sai nội dung, cần đính chính", "Cấp lại nguyên tử: chỉ số cũ bị thu hồi với lý do thay thế, văn bằng mới mang \\texttt{vnu:replaces}; hợp đồng từ chối cấp lại văn bằng đang tạm ngưng hay đã thu hồi",
     "Văn bằng cũ: Từ chối; văn bằng mới: Hợp lệ", pick("F4", 0, 6, "A") + pick("F4", 7, 9, "B") + pick("F7", 8, 9), "Đơn vị quyết định đính chính theo quy chế"),
    ("Cấp nhầm người, gian lận", "Thu hồi chỉ số, không đảo ngược; nghi vấn thì tạm ngưng trước, kích hoạt lại chỉ quản trị viên; thu hồi cả lô chỉ thực thể gốc; đơn vị khác không đổi được trạng thái",
     "Từ chối ở nhóm hiệu lực$^\\dagger$", pick("F5", 13, 17) + pick("F3", 15, 18), "Xác định văn bằng nào sai"),
    ("Đơn vị cấp nghi bị lộ khóa", "Tạm ngưng vai trò: hợp đồng chặn neo lô mới và chặn đơn vị tự đổi trạng thái; chỉ quản trị viên kích hoạt lại (Bảng~\\ref{tab:lo-khoa})",
     "Lô ký sau khi tạm ngưng không có neo: Từ chối", pick("F3", 1, 6), "Chọn điểm tin cậy cuối, đối soát lô trong khoảng nghi vấn"),
    ("Đơn vị bị thu hồi thẩm quyền, đổi cơ cấu", "Thu hồi vai trò vĩnh viễn, không kích hoạt lại được; đơn vị mới hay tài khoản mới được phê duyệt thành bản ghi mới",
     "Văn bằng đã cấp: Hợp lệ kèm lưu ý$^\\dagger$; lưu ý chưa phân biệt đổi cơ cấu với mất tin cậy", pick("F3", 7, 14), "Quyết định tổ chức; văn bằng có vấn đề thì thu hồi riêng"),
    ("Thẩm quyền hết hạn", "Hợp đồng chặn neo sau hạn; đơn vị vẫn tự thu hồi được văn bằng của mình", "Văn bằng đã cấp giữ hiệu lực", pick("F3", 20, 24), "Gia hạn hay không"),
    ("Đơn vị cha bị tạm ngưng, thu hồi", "Cấp dưới mất quyền neo theo cha; cha được phê duyệt lại không hồi sinh cấp dưới; cha thu hồi và cấp lại văn bằng của cấp dưới; cấp dưới không ủy quyền tiếp",
     "Như hai dòng trên, theo trạng thái của cả chuỗi ủy quyền", pick("F4", 1, 5, "B") + pick("F4", 10, 31, "B"), "Như dòng đơn vị bị thu hồi"),
    ("Người học mất khóa", "Người học tự khóa định danh cũ; quản trị viên ghi chuyển ví; đơn vị cấp đọc lại phong bì cũ và cấp lại cho ví mới", "Văn bằng cũ: Từ chối; văn bằng mới: Hợp lệ", pick("F7", 1, 7) + pick("F7", 10, 10), "Xác nhận người học qua hệ thống đào tạo"),
]
ids_ = [id(c) for _, _, _, cs, _ in GOV for c in cs]
assert len(ids_) == len(set(ids_)), "ca bị đếm hai lần"
assert all(cs and all(c["ok"] for c in cs) for _, _, _, cs, _ in GOV)
put("LvGovCases", str(len(ids_)))
# Cột "Bên xác minh thấy": ô có dấu † được bộ xác minh kiểm thật ở mọi lượt vòng đời (T9 tạm ngưng/thu hồi văn bằng,
# T11 thu hồi đơn vị cấp -> hợp lệ kèm lưu ý, T11 thu hồi cả lô); ô khác là kết quả theo thiết kế.
GV = []
for f_ in sorted(glob.glob(os.path.join(EVA, "raw", "round-*.json"))):
    for st_ in json.load(open(f_, encoding="utf8")).get("steps", []):
        nm_ = st_.get("name", "")
        if nm_.startswith(("T9 verifyPayload", "T11 sau revoke_issuer", "T11 sau admin_revoke_root")):
            GV.append(st_)
assert GV and all(x["ok"] for x in GV)
assert all(x.get("overallValid") is True or "overallValid=true" in str(x.get("msg")) for x in GV if x["name"].startswith("T11 sau revoke_issuer"))
put("LvGovVerN", str(len(GV)))
grow = "\n".join(f"{a} & {b} & {v} & {len(cs)}/{len(cs)} & {h} \\\\ \\hline" for a, b, v, cs, h in GOV)
write("tab-governance.tex", "raw/flows-*.json (ca kiểm của luồng nghiệp vụ trên chuỗi thật)", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Khung quản trị theo kịch bản trên chuỗi thật]{{Khung quản trị theo kịch bản trên chuỗi thật}}
\\label{{tab:vong-doi}}
\\renewcommand{{\\arraystretch}}{{1.08}}
\\footnotesize
\\setlength{{\\tabcolsep}}{{3pt}}
\\begin{{tabular}}{{|p{{2.5cm}}|p{{5.3cm}}|p{{3.0cm}}|r|p{{2.5cm}}|}}
\\hline
\\textbf{{Kịch bản}} & \\textbf{{Thao tác trên chuỗi}} & \\textbf{{Bên xác minh thấy (thiết kế)}} & \\textbf{{Ca đạt}} & \\textbf{{Con người quyết định}} \\\\ \\hline
{grow}
\\end{{tabular}}
\\end{{table}}
""")

# ---------------------------------------------------------------- macro
with open(os.path.join(OUT, "numbers-live.tex"), "w", encoding="utf8") as f:
    f.write("% SINH TỰ ĐỘNG bởi tools/plot_live.py — số liệu đo trên hệ thống thật (vnu-trust/eval/results), dùng trong văn bản.\n")
    for k, v in M.items():
        f.write(f"\\providecommand{{\\{k}}}{{}}\\renewcommand{{\\{k}}}{{{v}}}\n")
print("  -> numbers-live.tex (", len(M), "macro )")
for nm_, full, disp in DERIVED:
    print(f"     [suy từ mô hình] {nm_} = {M[nm_]} (hệ số đầy đủ {full:.4f}, hệ số hiển thị {disp:.4f})")
for k in ("LvTotA", "LvTotK", "LvTotC", "LvTotF", "LvTotRsq", "LvRegS", "LvWce", "LvWcPere", "LvBcPere", "LvPere", "LvSingle", "LvSinglePred", "LvRatioMeas",
          "LvCohortBatchMove", "LvCohortSingleMove", "LvCohortRatio", "LvUiColdP", "LvUiColdIqr", "LvUiWarmP", "LvUiDownP", "LvVera", "LvVere", "LvLatP", "LvLatPost", "LvStShareMin", "LvStShareMax", "LvAgree", "LvAgreeN"):
    print(f"     {k} = {M[k]}")
