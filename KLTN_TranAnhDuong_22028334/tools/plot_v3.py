#!/usr/bin/env python3
"""Sinh biểu đồ và bảng (pgfplots/LaTeX) cho Chương 4 của bản v3 (gói hợp đồng v2, dịch vụ Go).

    python3 tools/plot_v3.py

Đầu vào: data/eval-v2/*.json (dữ liệu thô, không sửa)
    client-r*.json     thí nghiệm phía máy khách, nhiều lượt độc lập (frontend/tools/eval-client.mts)
    chain-sim-r*.json  độ trễ view + gas mô phỏng anchor_batch trên testnet (eval/v2/chain-sim.mjs)
    sweep-go.json      quét tải dịch vụ Go (tests/tools/eval-load-go.mjs sweep)
    scale-go.json      quy mô dữ liệu (… scale)
    live-v2.json       giao dịch thật trên gói thử, làn Go (trích từ nhật ký chạy 25/11/2026)
Đầu ra: generated/eval/*.tex — mỗi tệp ghi nguồn ở dòng đầu.
Mọi con số tổng hợp = trung vị giữa các lượt; độ phân tán = min–max giữa các lượt.
"""
import glob, json, math, os, statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(ROOT, "data", "eval-v2")
OUT = os.path.join(ROOT, "generated", "eval")
os.makedirs(OUT, exist_ok=True)

AX = ("grid=both, grid style={gray!18}, label style={font=\\small}, tick label style={font=\\footnotesize}, "
      "legend style={font=\\scriptsize, fill=white, fill opacity=0.9, text opacity=1, draw=gray!40}, legend cell align=left")

def vn(x, d=1):
    s = f"{x:,.{d}f}".replace(",", "X").replace(".", "{,}").replace("X", ".")
    return s

# Hình không còn được main.tex dùng (05/12/2026): vẫn tính số liệu, nhưng không ghi tệp.
SKIP = {"fig-gas.tex", "fig-verify-k.tex", "fig-verifypath.tex", "tab-live.tex"}

def write(name, src, body):
    if name in SKIP:
        print("  -- bỏ qua", name, "(không dùng trong main)")
        return
    with open(os.path.join(OUT, name), "w", encoding="utf8") as f:
        f.write(f"% SINH TỰ ĐỘNG bởi tools/plot_v3.py — đừng sửa tay.\n% Nguồn: {src}\n{body}")
    print("  ->", name)

def _natkey(p):
    # Sắp theo số lượt (r1, r2, …, r10) chứ không theo thứ tự chữ (r1, r10, r11, …, r2):
    # phép so "nửa đầu – nửa sau" (\ADRIFT) cần đúng thứ tự thời gian của các lượt.
    import re
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", os.path.basename(p))]

def load_all(pat):
    return [json.load(open(p, encoding="utf8")) for p in sorted(glob.glob(os.path.join(DATA, pat)), key=_natkey)]

def cv(xs):
    m = st.mean(xs)
    return st.pstdev(xs) / m * 100 if m else 0

summary = {}

# ============================================================== phía máy khách
C = load_all("client-r*.json")
if C:
    R = len(C)
    summary["client_rounds"] = R
    # ---- A: bảng chi phí mật mã
    rows = [
        ("pbkdf2_600k", "Mở ví: PBKDF2-SHA256, 600.000 vòng (WebCrypto)", 2),
        ("ed25519_sign", "Ký Ed25519 một văn bằng", 3),
        ("ed25519_verify", "Kiểm chữ ký Ed25519", 3),
        ("sha3_canonical", "Tuần tự hóa tất định + SHA3-256 một văn bằng", 3),
        ("envelope_seal", "Niêm phong phong bì (2 người nhận, thẻ hộp thư)", 2),
        ("envelope_open", "Mở phong bì phía người học", 2),
        ("vault_put", "Cất vào két (giải mã, tự kiểm, mã hóa lại)", 2),
        ("vault_get", "Đọc một bản ghi két", 3),
        ("share_encrypt", "Mã hóa gói chia sẻ (1 văn bằng)", 3),
        ("share_decrypt", "Giải mã gói chia sẻ", 3),
    ]
    lines = []
    for key, label, d in rows:
        p50 = [c["A"][key]["p50"] for c in C]; p95 = [c["A"][key]["p95"] for c in C]
        summary[f"A_{key}_p50"] = st.median(p50)
        lines.append(f"{label} & {vn(st.median(p50), d)} & {vn(min(p50), d)}--{vn(max(p50), d)} & {vn(st.median(p95), d)} & {vn(cv(p50), 0)}\\,\\% \\\\ \\hline")
    n_each = C[0]["A"]["ed25519_sign"]["n"]
    write("tab-crypto.tex", f"client-r*.json ({R} lượt)", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Chi phí các thao tác mật mã phía máy khách]{{Chi phí các thao tác mật mã phía máy khách (ms), chạy chính mã của giao diện trên Node.js {C[0]['node']}; trung vị của {R} lượt độc lập, mỗi lượt 10--300 mẫu tùy thao tác; CV là hệ số biến thiên của p50 giữa các lượt}}
\\label{{tab:v3-crypto}}
\\renewcommand{{\\arraystretch}}{{1.15}}
\\small
\\begin{{tabular}}{{|p{{8.82cm}}|r|c|r|r|}}
\\hline
\\textbf{{Thao tác}} & \\textbf{{p50}} & \\textbf{{p50 min--max}} & \\textbf{{p95}} & \\textbf{{CV}} \\\\ \\hline
{chr(10).join(lines)}
\\end{{tabular}}
\\end{{table}}
""")
    summary["A_envelope_bytes"] = C[0]["A"]["envelope_bytes"]; summary["A_vc_bytes"] = C[0]["A"]["vc_bytes"]

    # ---- M: cây Merkle
    Ms = C[0]["M"]
    pts_b = []; pts_v = []
    for i, m in enumerate(Ms):
        b = [c["M"][i]["buildMs"]["p50"] for c in C]; v = [c["M"][i]["verifyMs"]["p50"] for c in C]
        pts_b.append((m["n"], st.median(b), min(b), max(b))); pts_v.append((m["n"], st.median(v) * 1000, m["proofLen"]))
    summary["M"] = [(n, round(b, 3)) for n, b, _, _ in pts_b]
    body_b = " ".join(f"({n},{b:.4f}) +- (0,0)" for n, b, lo, hi in pts_b if n > 1)
    err = " ".join(f"({n},{b:.4f}) -= (0,{b-lo:.4f}) += (0,{hi-b:.4f})" for n, b, lo, hi in pts_b if n > 1)
    write("fig-merkle.tex", f"client-r*.json ({R} lượt)", f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[width=0.62\\textwidth, height=5.8cm, xmode=log, ymode=log, log basis x=2, xtick={{2,8,32,128,512,2048}}, xticklabels={{2,8,32,128,512,2048}},
    xmin=1.5, xmax=6000, ymin=0.005, ymax=200, xlabel={{Số văn bằng trong lô $N$}}, ylabel={{Thời gian (ms)}}, {AX}, legend pos=north west]
    \\addplot[color=blue!70!black, mark=*, mark size=1.5pt, thick, error bars/.cd, y dir=both, y explicit] coordinates {{{err}}};
    \\addlegendentry{{dựng cây (trung vị, min--max giữa {R} lượt)}}
    \\addplot[color=green!45!black, mark=square*, mark size=1.4pt, thick] coordinates {{{" ".join(f"({n},{v/1000:.5f})" for n, v, _ in pts_v if n > 1)}}};
    \\addlegendentry{{kiểm một bằng chứng}}
    \\addplot[black!40, dashed, domain=2:4096, samples=2] {{0.0118*x}};
    \\addlegendentry{{tham chiếu tuyến tính}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Thời gian dựng cây Merkle và kiểm một bằng chứng theo kích thước lô}}
\\label{{fig:v3-merkle}}
\\end{{figure}}
""")

    # ---- V: xác minh trong trình duyệt theo k
    Vs = C[0]["V"]; vrows = []
    for i, v in enumerate(Vs):
        cpu = [c["V"][i]["cpuMs"]["p50"] for c in C]; wall = [c["V"][i]["wallMsAtViewLatency"] for c in C]
        vrows.append((v["k"], st.median(cpu), st.median(wall), v["viewCalls"], v["checks"]))
    summary["V"] = vrows
    lat = Vs[0]["viewLatencyMs"]
    write("fig-verify-k.tex", f"client-r*.json ({R} lượt); độ trễ view lấy từ chain-sim", f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[width=0.86\\textwidth, height=6.0cm, xtick={{1,2,4,8,16,20}}, xmin=0, xmax=21, ymin=0, ymax=7, xlabel={{Số văn bằng trong bản trình bày $k$}},
    ylabel={{Thời gian xác minh (s)}}, {AX}, legend pos=north west]
    \\addplot[color=red!70!black, mark=*, thick] coordinates {{{" ".join(f"({k},{w/1000:.3f})" for k, _, w, _, _ in vrows)}}};
    \\addlegendentry{{hiện tại: gọi view tuần tự, {lat}\\,ms mỗi lời gọi}}
    \\addplot[color=red!70!black, densely dotted, thick, domain=1:20, samples=2] {{(4+x)*{lat/1000:.3f}}};
    \\addlegendentry{{mô hình $(k+4)\\times$RTT}}
    \\addplot[color=green!45!black, very thick, domain=1:20, samples=2] {{3*{lat/1000:.3f}}};
    \\addlegendentry{{đề xuất: gộp theo đơn vị cấp và song song, $\\approx 3\\times$RTT}}
    \\addplot[color=blue!70!black, mark=square*, thick] coordinates {{{" ".join(f"({k},{c/1000:.4f})" for k, c, _, _, _ in vrows)}}};
    \\addlegendentry{{phần tính toán cục bộ (chữ ký, Merkle)}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Thời gian xác minh trong trình duyệt theo số văn bằng, khi mỗi lời gọi \\texttt{{view}} mất đúng độ trễ trung vị đo trên testnet; phần tính toán cục bộ là trung vị của {R} lượt}}
\\label{{fig:v3-verify-k}}
\\end{{figure}}
""")

    # ---- H: ma trận giả mạo
    Hs = C[0]["H"]; gname = {"integrity": "T", "issuer": "Đ", "validity": "H"}; hl = []
    # Lớp giả mạo ↔ hành vi đe dọa ở Bảng tab:v3-threat (Phụ lục B); "--" = lớp đối chứng hoặc trạng thái hợp lệ hóa.
    DMAP = {"T1": "D7", "T2": "D7", "T3": "D8", "T4": "D8", "T5": "D9", "T6": "D7", "T7": "D9", "T10": "D20", "T13": "D20", "T14": "D19"}
    totv = 0; totc = 0
    for i, h in enumerate(Hs):
        corr = sum(c["H"][i]["correct"] for c in C); reps = sum(c["H"][i]["reps"] for c in C)
        totv += reps; totc += corr
        g = {}
        for c in C:
            for k, v in c["H"][i]["groups"].items(): g[k] = g.get(k, 0) + v
        adv = sum(c["H"][i]["advisoryFlag"] for c in C)
        def cell(k):
            n = g.get(k, 0)
            return "--" if n == 0 else ("\\checkmark" if n == reps else f"{n}")
        exp = "hợp lệ" if h["expect"] == "valid" else "từ chối"
        hl.append(f"{h['id']} & {DMAP.get(h['id'], '--')} & {h['label'].replace('Người giữ', 'Người học').replace('người giữ', 'người học').replace('khoá', 'khóa')} & {exp} & {corr}/{reps} & {cell('integrity')} & {cell('issuer')} & {cell('validity')} & {'\\checkmark' if adv == reps else ('--' if adv == 0 else adv)} \\\\ \\hline")
    summary["H"] = (totc, totv, len(Hs))
    write("tab-tamper.tex", f"client-r*.json ({R} lượt)", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Ma trận giả mạo trên bộ xác minh trong trình duyệt]{{Ma trận giả mạo trên bộ xác minh trong trình duyệt: {len(Hs)} lớp, mỗi lớp {Hs[0]['reps']*R} biến thể ngẫu nhiên ({R} lượt); dấu \\checkmark{{}} nghĩa là nhóm đó có phép không đạt ở mọi biến thể; cột ``Đe dọa'' trỏ tới hành vi tương ứng ở Bảng~\\ref{{tab:v3-threat}}; cột cuối là phép cảnh báo}}
\\label{{tab:v3-tamper}}
\\renewcommand{{\\arraystretch}}{{1.12}}
\\footnotesize
\\setlength{{\\tabcolsep}}{{4pt}}
\\begin{{tabular}}{{|c|c|p{{3.48cm}}|c|c|c|c|c|c|}}
\\hline
\\textbf{{Lớp}} & \\textbf{{Đe dọa}} & \\textbf{{Biến đổi}} & \\textbf{{Mong đợi}} & \\textbf{{Đúng}} & \\textbf{{Toàn vẹn}} & \\textbf{{Đơn vị}} & \\textbf{{Hiệu lực}} & \\textbf{{Cảnh báo}} \\\\ \\hline
{chr(10).join(hl)}
\\end{{tabular}}
\\end{{table}}
""")

    # ---- B: máy xác nhận
    Bc = C[0]["B"]["cases"]; bl = []
    for i, b in enumerate(Bc):
        found = sum(1 for c in C if c["B"]["cases"][i]["found"]); ms = [c["B"]["cases"][i]["ms"] for c in C]
        tries = b["tries"]
        bl.append((b["model"], found, R, tries, st.median(ms)))
    summary["B"] = bl; summary["B_space"] = C[0]["B"]["space"]
    rowsB = []
    for m, f, r, t, ms in bl:
        name = "Neo từng văn bằng: băm công khai" if m.startswith("v1") else f"Gốc Merkle, lô $N={m.split()[-1]}$"
        res = f"khôi phục {f}/{r}" if f else f"0/{r}"
        rowsB.append(f"{name} & {res} & {vn(t,0)} & {vn(ms,0)} \\\\ \\hline")
    write("tab-oracle.tex", f"client-r*.json ({R} lượt)", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Dò thuộc tính văn bằng từ dữ liệu trên chuỗi]{{Dò xếp loại, năm tốt nghiệp và điểm của một văn bằng khi kẻ tấn công biết mẫu và định danh văn bằng; không gian dò {vn(C[0]['B']['space'],0)} tổ hợp; thời gian là trung vị của {R} lần đo}}
\\label{{tab:v3-oracle}}
\\renewcommand{{\\arraystretch}}{{1.15}}
\\small
\\begin{{tabular}}{{|p{{7.29cm}}|c|r|r|}}
\\hline
\\textbf{{Thứ có trên chuỗi}} & \\textbf{{Kết quả}} & \\textbf{{Số lần thử}} & \\textbf{{Thời gian (ms)}} \\\\ \\hline
{chr(10).join(rowsB)}
\\end{{tabular}}
\\end{{table}}
""")

    # ---- S: dải bit trạng thái
    # trung vị giữa các lượt cho mỗi cấu hình (vị trí bit thu hồi là ngẫu nhiên mỗi lượt)
    S = []
    for j, r0 in enumerate(C[0]["S"]):
        S.append({**r0, "gzipBytes": st.median([c["S"][j]["gzipBytes"] for c in C])})
    def series(used, layout):
        return " ".join(f"({r['rate']*100:g},{r['gzipBytes']})" for r in S if r["used"] == used and r["layout"] == layout and r["rate"] > 0)
    summary["S"] = [(r["used"], r["rate"], r["layout"], r["gzipBytes"]) for r in S]
    write("fig-statuslist.tex", f"client-r*.json ({R} lượt, trung vị)", f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[width=0.8\\textwidth, height=5.8cm, xmode=log, ymode=log, xtick={{0.1,1,5,10}}, xticklabels={{0{{,}}1,1,5,10}}, xlabel={{Tỉ lệ văn bằng bị thu hồi (\\%)}},
    ylabel={{Dải bit sau nén gzip (byte)}}, ymin=40, ymax=40000, {AX}, legend style={{at={{(0.5,-0.24)}}, anchor=north, legend columns=2, /tikz/every even column/.append style={{column sep=8pt}}}}]
    \\addplot[color=blue!70!black, mark=*, thick] coordinates {{{series(10000,'random')}}}; \\addlegendentry{{10.000 văn bằng, chỉ số ngẫu nhiên}}
    \\addplot[color=blue!70!black, mark=o, densely dashed] coordinates {{{series(10000,'sequential')}}}; \\addlegendentry{{10.000 văn bằng, chỉ số liền nhau}}
    \\addplot[color=red!70!black, mark=square*, thick] coordinates {{{series(50000,'random')}}}; \\addlegendentry{{50.000 văn bằng, chỉ số ngẫu nhiên}}
    \\addplot[color=red!70!black, mark=square, densely dashed] coordinates {{{series(50000,'sequential')}}}; \\addlegendentry{{50.000 văn bằng, chỉ số liền nhau}}
    \\addplot[black!50, densely dotted, thick, domain=0.08:12, samples=2] {{16384}}; \\addlegendentry{{chưa nén: 16.384 byte}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Kích thước dải bit thu hồi sau khi nén, theo tỉ lệ thu hồi và cách chọn chỉ số}}
\\label{{fig:v3-statuslist}}
\\end{{figure}}
""")

# ============================================================== chuỗi: mô phỏng gas + view
CH = load_all("chain-sim-r*.json")
if CH:
    allg = [g for c in CH for g in c["anchorGas"] if g["ok"]]
    summary["chain_rounds"] = len(CH); summary["gas_samples"] = len(allg)
    def gas_series(layout):
        out = []
        for n in sorted({g["n"] for g in allg}):
            xs = [g["gas"] for g in allg if g["layout"] == layout and g["n"] == n]
            if xs: out.append((n, st.median(xs), min(xs), max(xs), len(xs)))
        return out
    seq = gas_series("sequential"); rnd = gas_series("random")
    summary["gas_seq"] = seq; summary["gas_rnd"] = rnd
    def coords(sr, per=False):
        if per: return " ".join(f"({n},{m/n:.2f})" for n, m, lo, hi, k in sr)
        return " ".join(f"({n},{m:.0f}) -= (0,{m-lo:.0f}) += (0,{hi-m:.0f})" for n, m, lo, hi, k in sr)
    reps = min(k for *_, k in seq + rnd)
    write("fig-gas.tex", f"chain-sim-r*.json ({len(CH)} lượt, {len(allg)} mô phỏng)", f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{groupplot}}[group style={{group size=2 by 1, horizontal sep=1.6cm}}, width=0.5\\textwidth, height=6.0cm, xmode=log, log basis x=2,
    xtick={{1,4,16,64,256}}, xticklabels={{1,4,16,64,256}}, xlabel={{Kích thước lô $N$}}, {AX}]
\\nextgroupplot[title={{(a) Gas của một giao dịch \\texttt{{anchor\\_batch}}}}, title style={{font=\\small}}, ylabel={{Đơn vị gas}}, ymin=0, ymax=30000, legend pos=north west]
    \\addplot[color=red!70!black, mark=*, thick, error bars/.cd, y dir=both, y explicit] coordinates {{{coords(rnd)}}}; \\addlegendentry{{chỉ số ngẫu nhiên (đang dùng)}}
    \\addplot[color=blue!70!black, mark=square*, thick, error bars/.cd, y dir=both, y explicit] coordinates {{{coords(seq)}}}; \\addlegendentry{{chỉ số liền nhau}}
\\nextgroupplot[title={{(b) Gas tính cho mỗi văn bằng}}, title style={{font=\\small}}, ymode=log, ymin=10, ymax=3000, legend pos=north east]
    \\addplot[color=red!70!black, mark=*, thick] coordinates {{{coords(rnd, True)}}}; \\addlegendentry{{ngẫu nhiên}}
    \\addplot[color=blue!70!black, mark=square*, thick] coordinates {{{coords(seq, True)}}}; \\addlegendentry{{liền nhau}}
\\end{{groupplot}}
\\end{{tikzpicture}}
\\caption{{Gas của giao dịch neo lô theo kích thước lô, đo bằng mô phỏng trên Movement testnet với tài khoản của một đơn vị cấp thật; điểm là trung vị, thanh là min--max của ít nhất {reps} mô phỏng; giá gas 100 octa/đơn vị}}
\\label{{fig:v3-gas}}
\\end{{figure}}
""")
    # view RTT
    names = ["get_root", "get_status", "get_status_list", "has_active_did", "is_active_issuer"]
    vr = []
    for nm in names:
        p50 = [c["views"][nm]["p50"] for c in CH]; p95 = [c["views"][nm]["p95"] for c in CH]
        n = sum(c["views"][nm]["n"] for c in CH); by = CH[0]["views"][nm]["responseBytes"]
        vr.append((nm, st.median(p50), st.median(p95), min(p50), max(p50), n, by))
    summary["views"] = vr
    summary["view_rtt"] = st.median([r[1] for r in vr])

# ============================================================== giao dịch thật (làn Go)
L = os.path.join(DATA, "live-v2.json")
if os.path.exists(L):
    live = json.load(open(L, encoding="utf8"))
    label = {
        "register_did": "Đăng ký định danh \\texttt{register\\_did}",
        "grant_admin": "Cấp quyền quản trị viên",
        "approve_issuer": "Phê duyệt đơn vị cấp",
        "anchor_batch(2)": "Neo lô 2 văn bằng",
        "anchor_batch(3)": "Neo lô 3 văn bằng",
        "status_list::suspend": "Tạm ngưng 1 văn bằng",
        "status_list::reinstate": "Kích hoạt lại 1 văn bằng",
        "status_list::revoke": "Thu hồi 1 văn bằng",
        "status_list::revoke(2) admin": "Quản trị viên thu hồi 2 văn bằng",
        "reissue": "Cấp lại nguyên tử",
        "admin_revoke_root": "Thu hồi cả lô",
    }
    rows = []; summ = {}
    for k in label:
        xs = live["tx"].get(k)
        if not xs: continue
        g = st.median([x["gas"] for x in xs]); ms = [x["ms"] for x in xs]
        summ[k] = (len(xs), g, st.median(ms), min(ms), max(ms))
        rows.append(f"{label[k]} & {len(xs)} & {vn(g,0)} & {vn(g*100/1e8*1000,3)} & {vn(st.median(ms)/1000,2)} & {vn(min(ms)/1000,2)}--{vn(max(ms)/1000,2)} \\\\ \\hline")
    ver = [v["ms"] for v in live["verify"]]
    summ["verify"] = (len(ver), st.median(ver), min(ver), max(ver))
    summary["live"] = summ; summary["live_runs"] = len(live["runs"])
    write("tab-live.tex", "live-v2.json (giao dịch thật, làn Go, " + str(len(live["runs"])) + " lượt chạy 25/11/2026)", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Gas và thời gian xác nhận của giao dịch thật trên Movement testnet]{{Gas và thời gian của toàn bộ đường ghi phía ví (lấy số thứ tự, nhờ nút đầy đủ tuần tự hóa, ký, gửi, thăm dò mỗi 600\\,ms tới khi được xác nhận) cho các giao dịch thật trên gói thử, qua {len(live['runs'])} lượt chạy trọn vòng đời; cột ``mMOVE'' là phí ở giá gas 100 octa (1 MOVE $= 10^8$ octa)}}
\\label{{tab:v3-live}}
\\renewcommand{{\\arraystretch}}{{1.15}}
\\small
\\begin{{tabular}}{{|p{{5.2cm}}|c|r|r|r|c|}}
\\hline
\\textbf{{Giao dịch}} & \\textbf{{$n$}} & \\textbf{{Gas}} & \\textbf{{mMOVE}} & \\textbf{{p50 (s)}} & \\textbf{{min--max (s)}} \\\\ \\hline
{chr(10).join(rows)}
\\end{{tabular}}
\\end{{table}}
""")


# ============================================================== dịch vụ Go: quét tải + quy mô
SW = os.path.join(DATA, "sweep-go.json")
STY = {
    "GET /health":                  ("kiểm tra sống",              "black!60",        "o"),
    "GET /status (danh sách bit)":  ("danh sách bit trạng thái",   "orange!85!black", "square*"),
    "GET /did/resolve":             ("phân giải DID",              "blue!70!black",   "*"),
    "GET /auth/me":                 ("hồ sơ đăng nhập",            "violet!80!black", "diamond*"),
    "GET /inbox/scan":              ("quét hộp thư",               "cyan!60!black",   "triangle"),
    "POST /verify/share k=1":       ("xác minh $k{=}1$",           "red!70!black",    "triangle*"),
    "POST /verify/share k=8":       ("xác minh $k{=}8$",           "green!50!black",  "pentagon*"),
}
if os.path.exists(SW):
    sw = json.load(open(SW, encoding="utf8"))
    rows = sw["rows"]; concs = sw["concs"]
    total = sum(sum(r_["ok"] + sum(r_["bad"].values()) for r_ in r["rounds"]) for r in rows)
    bad = sum(r["bad"] for r in rows)
    summary["sweep"] = {"total": total, "bad": bad, "rounds": sw["rounds"], "n": sw["n"],
                        "max_p95": max((r["p95"]["median"], r["route"], r["conc"]) for r in rows),
                        "over500": sum(r["over500"] for r in rows),
                        "rows": [(r["route"], r["conc"], round(r["p50"]["median"], 2), round(r["p95"]["median"], 2), round(r["p95"]["min"], 2), round(r["p95"]["max"], 2), round(r["rps"]["median"]), round(r["p95"]["cv"] * 100)) for r in rows]}
    pa = []; pb = []
    for name, (lab, col, mk) in STY.items():
        rr = [r for r in rows if r["route"] == name]
        if not rr: continue
        e = " ".join(f"({r['conc']},{r['p95']['median']:.2f}) -= (0,{r['p95']['median']-r['p95']['min']:.2f}) += (0,{r['p95']['max']-r['p95']['median']:.2f})" for r in rr)
        pa.append(f"    \\addplot[color={col}, mark={mk}, mark size=1.5pt, thick, error bars/.cd, y dir=both, y explicit] coordinates {{{e}}}; \\addlegendentry{{{lab}}}")
        pb.append(f"    \\addplot[color={col}, mark={mk}, mark size=1.5pt, thick] coordinates {{{' '.join(f'({r['conc']},{r['rps']['median']:.0f})' for r in rr)}}};")
    write("fig-sweep.tex", f"sweep-go.json ({sw['rounds']} lượt × {sw['n']} yêu cầu mỗi điểm, {vn(total,0)} yêu cầu)", f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{groupplot}}[group style={{group size=2 by 1, horizontal sep=1.5cm}}, width=0.5\\textwidth, height=6.4cm, xmode=log, log basis x=2,
    xtick={{1,2,4,8,16,32,64}}, xticklabels={{1,2,4,8,16,32,64}}, xlabel={{Số yêu cầu đồng thời}}, {AX}]
\\nextgroupplot[title={{(a) Phân vị 95 của thời gian phục vụ}}, title style={{font=\\small}}, ymode=log, ymin=0.3, ymax=1000, ylabel={{p95 (ms)}},
    legend to name=sweepleg, legend columns=4]
{chr(10).join(pa)}
    \\addplot[red!60, densely dashed, thick, domain=1:64, samples=2, forget plot] {{500}};
\\nextgroupplot[title={{(b) Thông lượng}}, title style={{font=\\small}}, ymode=log, ymin=50, ymax=30000, ylabel={{Yêu cầu/giây}}]
{chr(10).join(pb)}
\\end{{groupplot}}
\\end{{tikzpicture}}
\\pgfplotslegendfromname{{sweepleg}}
\\caption{{Thời gian phục vụ và thông lượng của dịch vụ Go theo số yêu cầu đồng thời; đường đứt là ngưỡng 500\\,ms của N8}}
\\label{{fig:v3-sweep}}
\\end{{figure}}
""")

SC = os.path.join(DATA, "scale-go.json")
SCS = {
    "GET /status (đơn vị độn)":     ("danh sách bit của đơn vị có $\\min(N,10^5)$ văn bằng", "orange!85!black", "square*"),
    "GET /inbox/scan":              ("quét hộp thư từ đầu",  "cyan!60!black",  "triangle"),
    "GET /inbox/scan (đuôi)":       ("quét hộp thư từ cuối", "cyan!60!black",  "triangle*"),
    "POST /verify/share k=1":       ("xác minh $k{=}1$",     "red!70!black",   "triangle*"),
    "POST /verify/share k=8":       ("xác minh $k{=}8$",     "green!50!black", "pentagon*"),
    "GET /did/resolve":             ("phân giải DID",        "blue!70!black",  "*"),
}
if os.path.exists(SC):
    sc = json.load(open(SC, encoding="utf8"))
    xv = {0: 100, 1000: 1000, 10000: 10000, 100000: 100000}
    pl = []
    summary["scale"] = [(r["level"], r["route"], round(r["p50"], 2), round(r["p95"], 2)) for r in sc["rows"]]
    for name, (lab, col, mk) in SCS.items():
        rr = [r for r in sc["rows"] if r["route"] == name]
        if not rr: continue
        pts = " ".join(f"({xv[r['level']]},{r['p50']:.3f})" for r in rr)
        pl.append(f"    \\addplot[color={col}, mark={mk}, mark size=1.6pt, thick] coordinates {{{pts}}}; \\addlegendentry{{{lab}}}")
    write("fig-scale.tex", f"scale-go.json ({sc['rounds']} lượt × {sc['perRound']} yêu cầu mỗi điểm)", f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[width=0.86\\textwidth, height=6.2cm, xmode=log, ymode=log, xtick={{100,1000,10000,100000}}, xticklabels={{$\\approx$0,$10^3$,$10^4$,$10^5$}},
    ymin=0.1, ymax=100, xlabel={{Số văn bằng và phong bì nạp thêm $N$}}, ylabel={{Trung vị thời gian phục vụ (ms)}}, {AX}, legend pos=north west, legend columns=2]
{chr(10).join(pl)}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Thời gian phục vụ của dịch vụ Go khi dữ liệu tăng tới $10^5$ văn bằng}}
\\label{{fig:v3-scale}}
\\end{{figure}}
""")


# ============================================================== G3: hai đường đọc của bộ xác minh trên chuỗi thật
g3 = [x for c in CH for x in c.get("verifyPaths", [])] if CH else []
if g3:
    ks = sorted({x["k"] for x in g3}); cur = []; prop = []
    for k in ks:
        a = [x["currentMs"] for x in g3 if x["k"] == k]; b = [x["proposedMs"] for x in g3 if x["k"] == k]
        cur.append((k, st.median(a), min(a), max(a), len(a))); prop.append((k, st.median(b), min(b), max(b), len(b)))
    summary["g3"] = {"cur": cur, "prop": prop, "bad": sum(x["bad"] for x in g3)}
    def ec(sr): return " ".join(f"({k},{m/1000:.3f}) -= (0,{(m-lo)/1000:.3f}) += (0,{(hi-m)/1000:.3f})" for k, m, lo, hi, n in sr)
    nmin = min(n for *_, n in cur + prop)
    write("fig-verifypath.tex", f"chain-sim-r*.json, G3 ({len(g3)} cặp đo)", f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[width=0.86\\textwidth, height=5.8cm, xtick={{{",".join(str(k) for k in ks)}}}, xmin=0, xmax=21, ymin=0, xlabel={{Số văn bằng trong bản trình bày $k$}},
    ylabel={{Thời gian đọc chuỗi (s)}}, {AX}, legend pos=north west]
    \\addplot[color=red!70!black, mark=*, thick, error bars/.cd, y dir=both, y explicit] coordinates {{{ec(cur)}}};
    \\addlegendentry{{hiện tại: tuần tự, $k+4$ lời gọi}}
    \\addplot[color=green!45!black, mark=square*, thick, error bars/.cd, y dir=both, y explicit] coordinates {{{ec(prop)}}};
    \\addlegendentry{{đề xuất: 5 lời gọi, dải bit cả đơn vị, $\\le 4$ song song}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Thời gian đọc chuỗi của hai mẫu gọi trong bộ xác minh, đo với nút đầy đủ công khai của Movement testnet; điểm là trung vị, thanh là min--max của ít nhất {nmin} lần đo qua {sum(1 for c in CH if c.get('verifyPaths'))} phiên}}
\\label{{fig:v3-verifypath}}
\\end{{figure}}
""")

# ============================================================== quét hộp thư mù (eval-inbox.mts)
INB = None
_ip = os.path.join(DATA, "inbox-scan.json")
if os.path.exists(_ip):
    INB = json.load(open(_ip, encoding="utf8"))
    rows = []
    for r in INB["results"]:
        rows.append(f"{vn(r['n'], 0)} & {vn(r['p50'] / 1000, 2)} & {vn(r['q1'] / 1000, 2)}--{vn(r['q3'] / 1000, 2)} & "
                    f"{vn(r['min'] / 1000, 2)}--{vn(r['max'] / 1000, 2)} & {vn(r['perItemUs'] / 1000, 2)} & {vn(r['scanCalls'], 0)} & {vn(r['scanBytes'] / 1e6, 1)} \\\\ \\hline")
    R_ = INB["results"][0]["rounds"]
    write("tab-inbox.tex", f"inbox-scan.json ({R_} lượt mỗi mức)", f"""\\begin{{table}}[!htbp]
\\centering
\\caption[Chi phí quét hộp thư mù phía ví]{{Chi phí quét hộp thư mù phía ví khi khôi phục trên thiết bị mới: ví quét toàn bộ $N$ phong bì của hệ thống, không phong bì nào thuộc ví ({R_} lượt mỗi mức; thời gian tính toán, chưa gồm mạng)}}
\\label{{tab:v3-inbox}}
\\renewcommand{{\\arraystretch}}{{1.15}}
\\small
\\setlength{{\\tabcolsep}}{{4pt}}
\\begin{{tabular}}{{|r|r|r|r|r|r|r|}}
\\hline
\\textbf{{$N$}} & \\textbf{{Trung vị (s)}} & \\textbf{{Q1--Q3 (s)}} & \\textbf{{min--max (s)}} & \\textbf{{ms/phong bì}} & \\textbf{{Lời gọi}} & \\textbf{{Tải về (MB)}} \\\\ \\hline
""" + "\n".join(rows) + """
\\end{tabular}
\\end{table}
""")

# ============================================================== macro số liệu cho văn bản
M = {}
def put(k, v): M[k] = v
if C:
    put("HREPS", vn(C[0]["H"][0]["reps"] * len(C), 0)); put("HTOTAL", vn(summary["H"][1], 0))
    put("APBKDF", vn(summary["A_pbkdf2_600k_p50"], 0)); put("ASEAL", vn(summary["A_envelope_seal_p50"], 1))
    put("AENVB", vn(summary["A_envelope_bytes"], 0)); put("AVCB", vn(summary["A_vc_bytes"], 0))
    V = summary["V"]; put("VCPUa", vn(V[0][1], 1)); put("VCPUb", vn(V[-1][1], 1))
    put("VWALLa", vn(V[0][2] / 1000, 2)); put("VWALLb", vn(V[-1][2] / 1000, 2))
    put("BSPACE", vn(summary["B_space"], 0)); put("BMSa", vn(summary["B"][0][4], 0))
    put("MBUILD", vn(dict(summary["M"])[256], 1))
    sa = [r for r in summary["S"] if r[0] == 10000 and r[1] == 0.01 and r[2] == "random"]
    put("SAa", vn(sa[0][3], 0) if sa else "?")
    put("CROUNDS", str(len(C)))
    if len(C) >= 4:
        h = len(C) // 2; drift = 0
        for key in C[0]["A"]:
            if isinstance(C[0]["A"][key], dict):
                a = st.median([c["A"][key]["p50"] for c in C[:h]]); b = st.median([c["A"][key]["p50"] for c in C[h:]])
                drift = max(drift, abs(a - b) / ((a + b) / 2) * 100)
        put("ADRIFT", vn(drift, 1)); put("AHALF", str(h))
    # N7 xét theo trung vị: nêu kèm trung vị lớn nhất của một lượt, p95 lớn nhất của một lượt và mẫu đơn lẻ lớn nhất
    es = [c["A"]["envelope_seal"] for c in C]
    put("ASEALMAXP", vn(max(e["p50"] for e in es), 2)); put("ASEALPNF", vn(max(e["p95"] for e in es), 1)); put("ASEALMAX", vn(max(e["max"] for e in es), 1))
if CH:
    put("VRTT", vn(summary["view_rtt"], 0))
    seq = dict((n, m) for n, m, *_ in summary["gas_seq"]); rnd = dict((n, m) for n, m, *_ in summary["gas_rnd"])
    put("GREPS", str(min(k for *_, k in summary["gas_seq"] + summary["gas_rnd"]))); put("GROUNDS", str(len(CH)))
    put("GSEQa", vn(seq[1], 0)); put("GSEQb", vn(seq[256], 0)); put("GSEQper", vn(seq[256] / 256, 0))
    put("GRNDb", vn(rnd[256], 0)); put("GRNDper", vn(rnd[256] / 256, 0))
    put("GRNDmove", vn(rnd[256] * 100 / 1e8, 4)); put("GRNDmovePer", vn(rnd[256] * 100 / 1e8 / 256, 6))
    put("GSINGLE", vn(rnd[1] * 100 / 1e8, 4)); put("GRATIO", vn(rnd[256] / seq[256], 1))
    vv = [r[1] for r in summary["views"]]; put("VIEWmin", vn(min(vv), 0)); put("VIEWmax", vn(max(vv), 0))
    if "g3" in summary:
        g = summary["g3"]; put("GTcurA", vn(g["cur"][0][1] / 1000, 2)); put("GTcurB", vn(g["cur"][-1][1] / 1000, 2))
        pm = [x[1] for x in g["prop"]]; put("GTpropA", vn(min(pm) / 1000, 2)); put("GTpropB", vn(max(pm) / 1000, 2)); put("GTmodel", vn((4 + g["cur"][-1][0]) * summary["view_rtt"] / 1000, 1)); put("GTratio", vn(g["cur"][-1][1] / g["prop"][-1][1], 1))
if "live" in summary:
    put("LRUNS", str(summary["live_runs"])); put("LVERIFY", vn(summary["live"]["verify"][1] / 1000, 2))
if "sweep" in summary:
    sw = summary["sweep"]; put("SWR", str(sw["rounds"])); put("SWN", vn(sw["n"], 0)); put("SWTOTAL", vn(sw["total"], 0))
    put("SWOVER", str(sw["over500"])); put("SWPOINTS", vn(len(sw["rows"]) * sw["rounds"], 0))
    mx = sw["max_p95"]; put("SWMAX", vn(mx[0], 1)); put("SWMAXceil", str(int(math.ceil(mx[0] / 10.0) * 10))); put("SWMAXR", "\\texttt{" + mx[1].replace("_", "\\_") + "}")
if INB:
    big = INB["results"][-1]; small_ = INB["results"][0]
    put("IBROUNDS", str(big["rounds"])); put("IBNMAX", vn(big["n"], 0)); put("IBTMAX", vn(big["p50"] / 1000, 0))
    put("IBPER", vn(big["perItemUs"] / 1000, 2)); put("IBCALLS", vn(big["scanCalls"], 0)); put("IBMB", vn(big["scanBytes"] / 1e6, 1))
    put("IBNMIN", vn(small_["n"], 0)); put("IBTMIN", vn(small_["p50"] / 1000, 1))
with open(os.path.join(OUT, "numbers.tex"), "w", encoding="utf8") as f:
    f.write("% SINH TỰ ĐỘNG bởi tools/plot_v3.py — số liệu dùng trong văn bản Chương 4, lấy thẳng từ data/eval-v2.\n")
    for k, v in M.items():
        f.write(f"\\providecommand{{\\{k}}}{{}}\\renewcommand{{\\{k}}}{{{v}}}\n")
print("  -> numbers.tex", len(M), "macro")

with open(os.path.join(OUT, "summary.json"), "w", encoding="utf8") as f:
    json.dump(summary, f, ensure_ascii=False, indent=1, default=str)
print("  -> summary.json")
