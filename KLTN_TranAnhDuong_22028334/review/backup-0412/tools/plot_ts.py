#!/usr/bin/env python3
"""Sinh biểu đồ và bảng (pgfplots/LaTeX) cho Chương 5, chỉ với tầng dịch vụ TypeScript.

    python3 tools/plot_ts.py [thư mục .bench]   (mặc định ../vnu-trust/.bench)

Đầu vào (dữ liệu thô, không sửa):
    eval/scale.json, eval/isolation.json, eval/chain.json   đo ngày 11/11/2026, mã trước tối ưu
    eval-ts/scale.json, eval-ts/sweep.json                    đo lại trên mã hiện tại, chỉ TS
    samplesize.json                                           đo tháng 10/2026
    perf-views-before.json, perf-views-after.json             nút đầy đủ giả lập
Đầu ra: source/v3/chart/*.tex. Mỗi tệp ghi nguồn dữ liệu ở dòng đầu.
"""
import json, math, os, random, statistics, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BENCH = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "..", "vnu-trust", ".bench")
OUT = os.path.join(ROOT, "source", "v3", "chart")
os.makedirs(OUT, exist_ok=True)

def load(rel):
    p = os.path.join(BENCH, rel)
    return json.load(open(p, encoding="utf8")) if os.path.exists(p) else None

def vn(x, d=1):
    """Số kiểu Việt: dấu phẩy thập phân, dấu chấm hàng nghìn, bọc {,} cho TeX."""
    s = f"{x:,.{d}f}".replace(",", "X").replace(".", "{,}").replace("X", ".")
    return s

def write(name, header, body):
    with open(os.path.join(OUT, name), "w", encoding="utf8") as f:
        f.write(f"% SINH TỰ ĐỘNG bởi tools/plot_ts.py — đừng sửa tay.\n% Nguồn: {header}\n{body}")
    print("  ->", name)

AX = ("grid=both, grid style={gray!18}, label style={font=\\small}, tick label style={font=\\footnotesize}, "
      "legend style={font=\\scriptsize, fill=white, fill opacity=0.9, text opacity=1, draw=gray!40}, legend cell align=left")
ROUTE_STYLE = {
    "/did/resolve":        ("phân giải DID",        "blue!70!black",   "*"),
    "/auth/me":            ("hồ sơ đăng nhập",      "violet!80!black", "diamond*"),
    "/holder/credentials": ("ví: danh sách VC",     "orange!85!black", "square*"),
    "verify k=1":          ("xác minh $k{=}1$",     "red!70!black",    "triangle*"),
    "verify k=8":          ("xác minh $k{=}8$",     "green!50!black",  "pentagon*"),
}

# ------------------------------------------------------------------ D: quy mô dữ liệu
def scale_rows(d, tag=""):
    return {(r["level"], r["route"]): r for r in d["data"] if r.get("backend", "TS") == "TS" and r["tag"] == tag}

def fig_scale(old, new):
    xs = [0, 1000, 10000, 100000]
    xv = {0: 100, 1000: 1000, 10000: 10000, 100000: 100000}
    names = ["/did/resolve", "/holder/credentials", "verify k=1", "verify k=8"]
    def panel(d, title, legend):
        rows = scale_rows(d)
        out = [f"\\nextgroupplot[title={{{title}}}, title style={{font=\\small}}{', ylabel={Trung vị thời gian phục vụ (ms)}' if legend else ''}]"]
        for n in names:
            lab, col, mk = ROUTE_STYLE[n]
            pts = " ".join(f"({xv[x]},{rows[(x, n)]['p50']:.2f})" for x in xs if (x, n) in rows)
            out.append(f"    \\addplot[color={col}, mark={mk}, mark size=1.6pt, thick] coordinates {{{pts}}};")
            if legend: out.append(f"    \\addlegendentry{{{lab}}}")
        idx = scale_rows(d, "index")
        for n in names:
            if (100000, n) in idx:
                lab, col, mk = ROUTE_STYLE[n]
                out.append(f"    \\addplot[color={col}, mark={mk}, mark options={{fill=white}}, mark size=2.2pt, only marks, forget plot] coordinates {{(100000,{idx[(100000, n)]['p50']:.2f})}};")
        return "\n".join(out)
    body = f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{groupplot}}[group style={{group size=2 by 1, horizontal sep=1.3cm}}, width=0.52\\textwidth, height=6.2cm,
    xmode=log, ymode=log, xtick={{100,1000,10000,100000}}, xticklabels={{$\\approx$0,$10^3$,$10^4$,$10^5$}}, ymin=0.3, ymax=700,
    xlabel={{Số bản ghi độn thêm $N$}}, {AX}, legend style={{at={{(0.03,0.97)}}, anchor=north west}}]
{panel(old, "(a) Trước khi sửa: tra từng văn bằng", True)}
{panel(new, "(b) Sau khi sửa: đọc theo lô", False)}
\\end{{groupplot}}
\\end{{tikzpicture}}
\\caption{{Trung vị thời gian phục vụ theo kích thước dữ liệu, một yêu cầu đồng thời, khi cột \\texttt{{on\\_chain\\_vc\\_id}} chưa có chỉ mục; điểm rỗng ở $N=10^5$ là kết quả sau khi thêm chỉ mục. Hai trục theo thang logarit}}
\\label{{fig:v2-scale}}
\\end{{figure}}
"""
    write("fig-scale.tex", "eval/scale.json (11/11/2026) và eval-ts/scale.json (đo lại, mã hiện tại); chỉ TS", body)

def k_points(d):
    pts = {}
    for tag in ("", "noindex", "index"):
        for r in d["data"]:
            if r.get("backend", "TS") != "TS" or r["level"] != 100000 or not r["route"].startswith("verify"): continue
            key = "index" if r["tag"] == "index" else ("noindex" if r["tag"] in ("", "noindex") else None)
            if r["tag"] != tag or key is None: continue
            k = int(r["route"].split("=")[1])
            pts.setdefault(key, {})[k] = r["p50"]
    return pts

def fig_scale_k(old, new):
    po, pn = k_points(old), k_points(new)
    def line(pts, style, lab):
        if not pts: return ""
        c = " ".join(f"({k},{v:.2f})" for k, v in sorted(pts.items()))
        return f"    \\addplot[{style}] coordinates {{{c}}};\n    \\addlegendentry{{{lab}}}\n"
    body = f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[width=0.78\\textwidth, height=6.2cm, xtick={{1,2,4,8}}, xlabel={{Số văn bằng trong bản trình bày $k$}},
    ylabel={{Trung vị thời gian xác minh (ms)}}, ymode=log, ymin=1, ymax=700, {AX}, legend pos=north west]
{line(po.get('noindex', {}), 'color=red!70!black, mark=*, thick', 'trước khi sửa, chưa có chỉ mục')}{line(pn.get('noindex', {}), 'color=red!70!black, mark=*, thick, densely dashed, mark options={solid, fill=white}', 'đọc theo lô, chưa có chỉ mục')}{line(po.get('index', {}), 'color=blue!70!black, mark=square*, thick', 'trước khi sửa, có chỉ mục')}{line(pn.get('index', {}), 'color=blue!70!black, mark=square*, thick, densely dashed, mark options={solid, fill=white}', 'đọc theo lô, có chỉ mục')}\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Thời gian xác minh theo số văn bằng $k$ ở $N = 10^5$ bản ghi, trước và sau khi chuyển sang đọc theo lô, có và không có chỉ mục (trục tung theo thang logarit)}}
\\label{{fig:v2-scale-k}}
\\end{{figure}}
"""
    write("fig-scale-k.tex", "eval/scale.json và eval-ts/scale.json; chỉ TS, N = 10^5", body)

def tab_explain(d, src):
    rows = []
    sizes = {s["level"]: s["credentialsBytes"] for s in d["size"]}
    for e in d["explain"]:
        lv = e["level"]
        n = vn(lv, 0) + (" (có chỉ mục)" if e["index"] else "")
        rows.append(f"{n} & {vn(sizes.get(lv, 0) / 2**20, 1)} & {e['node']} & {vn(e['rowsRemoved'], 0)} & {vn(e['execMs'], 3)} \\\\ \\hline")
    body = """\\begin{table}[!htbp]
\\centering
\\caption{Kế hoạch thực thi của truy vấn trạng thái theo \\texttt{on\\_chain\\_vc\\_id} (EXPLAIN ANALYZE)}
\\label{tab:v2-explain}
\\renewcommand{\\arraystretch}{1.2}
\\small
\\begin{tabular}{|r|r|l|r|r|}
\\hline
\\rowcolor{dauBang}\\textbf{$N$} & \\textbf{Bảng (MB)} & \\textbf{Kiểu quét} & \\textbf{Dòng bị lọc bỏ} & \\textbf{Thời gian (ms)} \\\\ \\hline
""" + "\n".join(rows) + """
\\end{tabular}
\\end{table}
"""
    write("tab-explain.tex", src, body)

# ------------------------------------------------------------------ E: nguồn nhiễu
def boot_cv(vals, B=4000, seed=7):
    rnd = random.Random(seed); n = len(vals); cvs = []
    for _ in range(B):
        s = [vals[rnd.randrange(n)] for _ in range(n)]
        m = statistics.mean(s); cvs.append(statistics.stdev(s) / m * 100 if m else 0)
    cvs.sort(); return cvs[int(0.025 * B)], cvs[int(0.975 * B)]

def fig_tab_isolation(d):
    names = [("/did/resolve", "phân giải DID"), ("/auth/me", "hồ sơ đăng nhập"), ("verify k=1", "xác minh $k{=}1$")]
    rows = {(r["label"], r["route"]): r for r in d["data"] if r["backend"] == "TS"}
    bars = {"shared": [], "pinned": []}; trs = []
    for i, (n, lab) in enumerate(names):
        cells = []
        for lb in ("shared", "pinned"):
            r = rows[(lb, n)]
            p95s = [x["p95"] for x in r["raw"]]
            cv = statistics.stdev(p95s) / statistics.mean(p95s) * 100
            lo, hi = boot_cv(p95s)
            bars[lb].append(f"(g{i},{cv:.2f}) -= (0,{max(cv - lo, 0):.2f}) += (0,{max(hi - cv, 0):.2f})")
            cells += [vn(statistics.median(p95s), 2), vn(cv, 1), vn(statistics.median([x['rps'] for x in r['raw']]), 0)]
        trs.append(f"{lab} & " + " & ".join(cells) + " \\\\ \\hline")
    fig = f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[ybar, width=0.72\\textwidth, height=5.6cm, bar width=14pt, ymin=0, ymax=80, enlarge x limits=0.25,
    symbolic x coords={{g0,g1,g2}}, xtick=data, xticklabels={{{{phân giải DID}},{{hồ sơ đăng nhập}},{{xác minh $k{{=}}1$}}}},
    ylabel={{CV của p95 giữa các lượt (\\%)}}, {AX}, xmajorgrids=false, legend pos=north west, error bars/error bar style={{black!70}}]
    \\addplot[fill=gray!40, draw=gray!60!black, error bars/.cd, y dir=both, y explicit] coordinates {{{' '.join(bars['shared'])}}};
    \\addlegendentry{{bộ sinh tải dùng chung CPU}}
    \\addplot[fill=blue!45, draw=blue!60!black, error bars/.cd, y dir=both, y explicit] coordinates {{{' '.join(bars['pinned'])}}};
    \\addlegendentry{{ghim CPU: dịch vụ \\{{0,1\\}}, bộ sinh tải \\{{2,3\\}}}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Độ phân tán của p95 giữa 10 lượt đo lặp lại, khi bộ sinh tải dùng chung và khi tách lõi CPU; thanh lỗi là khoảng tin cậy bootstrap 95\\% của CV}}
\\label{{fig:v2-isolation}}
\\end{{figure}}
"""
    write("fig-isolation.tex", "eval/isolation.json (11/11/2026), dòng TS; CV và khoảng tin cậy tính lại từ 10 lượt", fig)
    tab = """\\begin{table}[!htbp]
\\centering
\\caption{Kết quả đo lặp lại 10 lượt, mỗi lượt 1.000 yêu cầu ở 8 yêu cầu đồng thời (p95 và thông lượng lấy trung vị giữa các lượt)}
\\label{tab:v2-isolation}
\\renewcommand{\\arraystretch}{1.2}
\\small
\\begin{tabular}{|l|r|r|r|r|r|r|}
\\hline
\\rowcolor{dauBang} & \\multicolumn{3}{c|}{\\textbf{Dùng chung CPU}} & \\multicolumn{3}{c|}{\\textbf{Ghim CPU}} \\\\ \\cline{2-7}
\\rowcolor{dauBang}\\textbf{Tuyến} & \\textbf{p95 (ms)} & \\textbf{CV (\\%)} & \\textbf{yc/s} & \\textbf{p95 (ms)} & \\textbf{CV (\\%)} & \\textbf{yc/s} \\\\ \\hline
""" + "\n".join(trs) + """
\\end{tabular}
\\end{table}
"""
    write("tab-isolation.tex", "eval/isolation.json (11/11/2026), dòng TS", tab)

def tab_samplesize(d):
    rows = [r for r in d["data"] if r["backend"] == "TS"]
    ns = sorted({r["n"] for r in rows})
    names = [("/health", "kiểm tra trạng thái"), ("/did/resolve", "phân giải DID"), ("/auth/me", "hồ sơ đăng nhập")]
    lines = []
    for n, lab in names:
        cv = {r["n"]: r["p95_cv"] for r in rows if r["route"] == n}
        lines.append(f"{lab} & " + " & ".join(vn(cv[x], 0) for x in ns) + " \\\\ \\hline")
    avg = [statistics.mean(r["p95_cv"] for r in rows if r["n"] == x) for x in ns]
    lines.append("\\textit{Trung bình} & " + " & ".join(f"\\textit{{{vn(a, 0)}}}" for a in avg) + " \\\\ \\hline")
    body = """\\begin{table}[!htbp]
\\centering
\\caption{Hệ số biến thiên của p95 (\\%) theo số yêu cầu mỗi lượt, 12 lượt mỗi mức, 12 yêu cầu đồng thời (đo tháng 10/2026)}
\\label{tab:bench-samplesize}
\\renewcommand{\\arraystretch}{1.2}
\\small
\\begin{tabular}{|l|""" + "r|" * len(ns) + """}
\\hline
\\rowcolor{dauBang}\\textbf{Tuyến} & """ + " & ".join(f"\\textbf{{{vn(x, 0)}}}" for x in ns) + """ \\\\ \\hline
""" + "\n".join(lines) + """
\\end{tabular}
\\end{table}
"""
    write("tab-samplesize.tex", "samplesize.json (10/2026), dòng TS", body)
    return dict(zip(ns, avg))

# ------------------------------------------------------------------ F: đường cong tải
def fig_sweep(d):
    rows = d["data"]
    routes = [r for r in ROUTE_STYLE if any(x["route"] == r for x in rows)]
    def series(metric, band, legend):
        out = []
        for rt in routes:
            lab, col, mk = ROUTE_STYLE[rt]
            pts = sorted((x["conc"], x[metric]) for x in rows if x["route"] == rt)
            if band:
                up = " ".join(f"({c},{m['max']:.2f})" for c, m in pts)
                dn = " ".join(f"({c},{m['min']:.2f})" for c, m in reversed(pts))
                out.append(f"    \\addplot[draw=none, fill={col}, fill opacity=0.12, forget plot] coordinates {{{up} {dn}}} \\closedcycle;")
            line = " ".join(f"({c},{m['median']:.2f})" for c, m in pts)
            out.append(f"    \\addplot[color={col}, mark={mk}, mark size=1.6pt, thick] coordinates {{{line}}};")
            if legend: out.append(f"    \\addlegendentry{{{lab}}}")
        return "\n".join(out)
    concs = sorted({x["conc"] for x in rows})
    xt = ",".join(str(c) for c in concs)
    meta = d.get("meta", {})
    body = f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{groupplot}}[group style={{group size=1 by 2, vertical sep=1.6cm}}, width=0.94\\textwidth, height=5.4cm,
    xmode=log, log basis x=2, xtick={{{xt}}}, xticklabels={{{xt}}}, {AX}]
\\nextgroupplot[ylabel={{Thông lượng (yc/giây)}}, ymin=0, title={{(a) Thông lượng: đường là trung vị của {meta.get('repeats', 5)} lượt, vùng tô là khoảng nhỏ nhất -- lớn nhất}}, title style={{font=\\small}}]
{series('rps', True, False)}
\\nextgroupplot[ylabel={{p95 (ms)}}, ymode=log, xlabel={{Số yêu cầu đồng thời (thang logarit)}},
    title={{(b) Độ trễ p95: đường gạch đỏ là ngưỡng 500 ms của yêu cầu N10}}, title style={{font=\\small}},
    extra y ticks={{500}}, extra y tick labels={{500}}, extra y tick style={{grid=major, grid style={{red!60, densely dashed, thick}}}},
    legend style={{at={{(0.5,-0.32)}}, anchor=north, font=\\footnotesize}}, legend columns=5]
{series('p95', True, True)}
\\end{{groupplot}}
\\end{{tikzpicture}}
\\caption{{Thông lượng và độ trễ p95 của tầng dịch vụ theo mức đồng thời; {meta.get('repeats', 5)} lượt mỗi điểm, {vn(meta.get('n', 1000), 0)} yêu cầu mỗi lượt, dịch vụ và PostgreSQL ghim ở lõi \\{{0,1\\}}, bộ sinh tải ở lõi \\{{2,3\\}}}}
\\label{{fig:v2-sweep}}
\\end{{figure}}
"""
    write("fig-sweep.tex", "eval-ts/sweep.json (đo lại, mã hiện tại, chỉ TS)", body)

def sweep_summary(d):
    """In bảng tóm tắt để viết văn bản: CV p95 giữa các lượt theo mức đồng thời."""
    out = []
    for x in sorted(d["data"], key=lambda r: (r["route"], r["conc"])):
        p95 = [r["p95"] for r in x["runs"]]
        cv = statistics.stdev(p95) / statistics.mean(p95) * 100 if len(p95) > 1 else 0
        out.append((x["route"], x["conc"], x["rps"]["median"], x["p95"]["median"], x["p95"]["max"], cv, x.get("bad", 0)))
    return out

# ------------------------------------------------------------------ G: chuỗi
def fig_chain(d):
    data = d["data"]
    rtt = data["rtt"]["view"]["p50"]
    seq = data.get("verify", {})
    body = r"""\begin{figure}[!htbp]
\centering
\begin{tikzpicture}
\begin{axis}[width=0.86\textwidth, height=6.2cm, xtick={1,2,4,8}, xlabel={Số văn bằng trong bản trình bày $k$}, ylabel={Thời gian các vòng gọi view (ms)},
    ymin=0, ymax=7600, legend pos=north west, """ + AX + r"""]
    \addplot[color=red!70!black, mark=*, thick] coordinates {(1,1263) (2,1863) (4,3274) (8,6876)};
    \addlegendentry{gọi tuần tự (trước tối ưu), đo thật}
    \addplot[color=red!70!black, densely dotted, thick, domain=1:8, samples=8] {(x+3)*@RTT@};
    \addlegendentry{mô hình $(k+3)\times$RTT}
    \addplot[color=blue!70!black, mark=square*, thick] coordinates {(1,1837) (2,2012) (4,1952) (8,3272)};
    \addlegendentry{gọi song song, đo thật (bị giới hạn tần suất)}
    \addplot[color=green!45!black, very thick, domain=1:8, samples=2] {3*@RTT@};
    \addlegendentry{đọc theo lô (đang dùng), mô hình $3\times$RTT}
    \node[font=\scriptsize, blue!60!black, anchor=north] at (axis cs:4,1952) {\shortstack{59/130\\bị chặn}};
    \node[font=\scriptsize, blue!60!black, anchor=north] at (axis cs:8,3272) {\shortstack{167/250\\bị chặn}};
\end{axis}
\end{tikzpicture}
\caption{Thời gian các vòng gọi tới nút đầy đủ công khai của bước xác minh ở chế độ đọc chuỗi, RTT $=333$\,ms; nhãn ghi số lời gọi bị từ chối vì vượt hạn mức}
\label{fig:v2-chaincost}
\end{figure}
""".replace("@RTT@", f"{rtt:.1f}")
    write("fig-chain.tex", "eval/chain.json (11/11/2026), nút đầy đủ testnet.movementnetwork.xyz", body)

# ------------------------------------------------------------------ tổng hợp ngân sách thời gian
def fig_budget(old_scale):
    o = scale_rows(old_scale); oi = scale_rows(old_scale, "index")
    items = [  # nhãn, k=1, k=8
        ("Chuẩn hoá và băm nội dung", 0.0425, 0.34),
        ("Kiểm một chữ ký Ed25519", 1.54, 1.54),
        ("Toàn tuyến, chỉ mục, dữ liệu nhỏ", o[(0, "verify k=1")]["p50"], o[(0, "verify k=8")]["p50"]),
        ("Toàn tuyến, $10^5$ bản ghi, có chỉ mục", oi[(100000, "verify k=1")]["p50"], oi[(100000, "verify k=8")]["p50"]),
        ("Toàn tuyến, $10^5$ bản ghi, thiếu chỉ mục", o[(100000, "verify k=1")]["p50"], o[(100000, "verify k=8")]["p50"]),
        ("Gọi view theo lô, $3\\times$RTT (mô hình)", 1000.1, 1000.1),
        ("Gọi view tuần tự, đo thật", 1263, 6876),
    ]
    ys = list(range(len(items)))[::-1]
    labels = ",".join("{" + it[0] + "}" for it in items)
    body = f"""\\begin{{figure}}[!htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[xbar, width=0.62\\textwidth, height=7.4cm, bar width=5pt, xmode=log, xmin=0.01, xmax=30000, log origin=infty,
    ytick={{0,...,{len(items) - 1}}}, yticklabels={{{labels}}}, y dir=reverse, enlarge y limits=0.09,
    xlabel={{Thời gian (ms, thang logarit)}}, {AX}, ymajorgrids=false, legend pos=north east,
    yticklabel style={{font=\\footnotesize, align=right, text width=5.2cm}},
    nodes near coords, nodes near coords style={{font=\\tiny, anchor=west}},
    point meta=explicit symbolic]
    \\addplot[fill=blue!45, draw=blue!60!black] coordinates {{{' '.join(f'({it[1]:.4f},{y}) [{fmt_ms(it[1])}]' for it, y in zip(items, range(len(items))))}}};
    \\addlegendentry{{$k=1$}}
    \\addplot[fill=orange!60, draw=orange!70!black] coordinates {{{' '.join(f'({it[2]:.4f},{y}) [{fmt_ms(it[2])}]' for it, y in zip(items, range(len(items))))}}};
    \\addlegendentry{{$k=8$}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{Ngân sách thời gian của một lần xác minh theo thành phần (trung vị); ba nhóm trên là phép tính cục bộ và truy cập cơ sở dữ liệu, hai nhóm dưới là vòng gọi tới nút đầy đủ}}
\\label{{fig:v2-budget}}
\\end{{figure}}
"""
    write("fig-budget.tex", "eval/crypto.json, eval/scale.json (dòng TS), eval/chain.json", body)

def fmt_ms(x):
    if x < 1: return vn(x, 2)
    if x < 100: return vn(x, 1)
    return vn(x, 0)

# ------------------------------------------------------------------ chạy
if __name__ == "__main__":
    old = load("eval/scale.json"); new = load("eval-ts/scale.json")
    iso = load("eval/isolation.json"); ch = load("eval/chain.json"); ss = load("samplesize.json"); sw = load("eval-ts/sweep.json")
    if old and new: fig_scale(old, new); fig_scale_k(old, new); tab_explain(new, "eval-ts/scale.json (đo lại, mã hiện tại)")
    elif old: print("  (chưa có eval-ts/scale.json)")
    if iso: fig_tab_isolation(iso)
    if ss: print("  CV trung bình theo n:", {k: round(v, 1) for k, v in tab_samplesize(ss).items()})
    if sw:
        fig_sweep(sw)
        for row in sweep_summary(sw): print("  sweep", row[0], "c=%d" % row[1], "rps=%.0f p95=%.1f max=%.1f cv=%.0f%% bad=%d" % row[2:])
    if ch: fig_chain(ch)
    if old: fig_budget(old)
