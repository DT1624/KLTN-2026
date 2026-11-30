#!/usr/bin/env python3
"""Xem trước và kiểm lỗi trình bày cho bộ slide, không cần PowerPoint hay LibreOffice.

    python3 tools/preview.py            # đọc out/trace.json -> out/render/slide-NN.png, out/render/qa.txt

build/deck.js ghi lại mọi thành phần nó đưa vào .pptx (vị trí, cỡ chữ, nội dung) vào trace.json.
Tệp này vẽ lại các thành phần đó bằng phông thật (Calibri, Cambria lấy từ Windows) để:
  - đo chữ tràn ô: ngắt dòng như PowerPoint (theo bề rộng ô), so tổng chiều cao với chiều cao ô;
  - phát hiện hai ô chữ chồng lên nhau, thành phần vượt mép slide, chữ dưới cỡ tối thiểu;
  - cho ảnh để nhìn tổng thể. Biểu đồ được vẽ xấp xỉ bằng matplotlib (PowerPoint tự dàn biểu đồ).
"""
import json, os, re, sys
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "out", "render")
os.makedirs(OUT, exist_ok=True)
DPI = 150
W, H = 13.333, 7.5
FONTDIR = "/mnt/c/Windows/Fonts"
FONTS = {
    ("Calibri", False, False): "calibri.ttf", ("Calibri", True, False): "calibrib.ttf",
    ("Calibri", False, True): "calibrii.ttf", ("Calibri", True, True): "calibriz.ttf",
    ("Cambria", False, False): "cambria.ttc", ("Cambria", True, False): "cambriab.ttf",
    ("Cambria", False, True): "cambriai.ttf", ("Cambria", True, True): "cambriaz.ttf",
    ("Segoe UI Symbol", False, False): "seguisym.ttf", ("Segoe UI Symbol", True, False): "seguisym.ttf",
}
LINE = {"Calibri": 1.22, "Cambria": 1.17, "Segoe UI Symbol": 1.33}
SYMBOLS = set("✓✗∧¬⊆◯●")
_cache = {}


def font(name, bold, italic, size_pt):
    key = (name if (name, bold, italic) in FONTS or (name, bold, False) in FONTS else "Calibri", bold, italic, size_pt)
    if key not in _cache:
        fam = key[0]
        fn = FONTS.get((fam, bold, italic)) or FONTS.get((fam, bold, False)) or FONTS[("Calibri", False, False)]
        _cache[key] = ImageFont.truetype(os.path.join(FONTDIR, fn), max(1, round(size_pt * DPI / 72)))
    return _cache[key]


def px(v):
    return round(v * DPI)


def width(text, r):
    """Bề rộng (inch) của một đoạn chữ theo kiểu của run r, có thay phông cho ký hiệu."""
    tot = 0.0
    for part, sym in split_sym(text):
        f = font("Segoe UI Symbol" if sym else r["font"], r["bold"], r["italic"], r["size"])
        tot += f.getlength(part) / DPI
    return tot


def split_sym(text):
    out, buf, cur = [], "", None
    for ch in text:
        s = ch in SYMBOLS
        if cur is None or s == cur:
            buf += ch
        else:
            out.append((buf, cur)); buf = ch
        cur = s
    if buf:
        out.append((buf, cur))
    return out


def paragraphs(runs):
    paras, cur = [], []
    for r in runs:
        pieces = r["text"].split("\n")
        for i, p in enumerate(pieces):
            if i > 0:
                paras.append(cur); cur = []
            cur.append({**r, "text": p})
        if r.get("br"):
            paras.append(cur); cur = []
    if cur:
        paras.append(cur)
    return paras


def layout_text(item):
    """Ngắt dòng; trả về danh sách dòng [(các mảnh (text, run, x)), chiều cao dòng], tổng cao, cờ lỗi."""
    inner_w = item["w"] - 2 * item.get("margin", 0) / 72
    lines, total_h, broke = [], 0.0, False
    psa = item.get("psa", 0) / 72
    lsm = item.get("lsm", 1) or 1
    for para in paragraphs(item["runs"]):
        bullet = any(r.get("bullet") for r in para)
        indent = 0.25 if bullet else 0.0
        tokens = []
        for r in para:
            for t in re.split(r"(\s+)", r["text"]):
                if t:
                    tokens.append((t, r))
        size = max([r["size"] for r in para] or [12])
        lh = size / 72 * LINE.get(para[0]["font"] if para else "Calibri", 1.22) * lsm
        cur, cur_w = [], indent
        def flush():
            nonlocal cur, cur_w, total_h
            lines.append((cur, lh, (bullet and not lines_has_para_start[0]), indent))
            total_h += lh
            cur, cur_w = [], indent
        lines_has_para_start = [False]
        for t, r in tokens:
            tw = width(t, r)
            if t.isspace():
                if cur:
                    cur.append((t, r, cur_w)); cur_w += tw
                continue
            if cur_w + tw > inner_w + 1e-3 and any(not x[0].isspace() for x in cur):
                while cur and cur[-1][0].isspace():
                    cur.pop()
                flush(); lines_has_para_start[0] = True
            if tw > inner_w + 1e-3:
                broke = True
            cur.append((t, r, cur_w)); cur_w += tw
        flush()
        total_h += psa
    return lines, total_h - psa if lines else 0.0, broke


def hexc(c, default="000000"):
    c = (c or default).lstrip("#")
    return "#" + c[:6]


def draw_chart(img, it):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return
    o = it["opts"] or {}
    fig = plt.figure(figsize=(it["w"], it["h"]), dpi=DPI)
    ax = fig.add_axes([0.1, 0.22, 0.86, 0.66])
    cols = ["#" + c for c in o.get("chartColors", ["2F6690"])]
    data = it["data"]
    if it["type"] == "LINE":
        for i, s in enumerate(data):
            xs = list(range(len(s["labels"])))
            ys = [v if v is not None else float("nan") for v in s["values"]]
            ax.plot(xs, ys, marker="o", ms=3, lw=1.6, color=cols[i % len(cols)], label=s["name"])
        ax.set_xticks(range(len(data[0]["labels"])), data[0]["labels"], fontsize=8)
    else:
        s = data[0]
        n = len(s["labels"])
        if o.get("barDir") == "bar":
            ys = list(range(n))[::-1] if o.get("catAxisOrientation") == "maxMin" else list(range(n))
            ax.barh(ys, s["values"], color=cols[0])
            ax.set_yticks(ys, s["labels"], fontsize=7)
            if o.get("valAxisLogScaleBase"):
                ax.set_xscale("log")
        else:
            ax.bar(range(n), s["values"], color=cols[0])
            ax.set_xticks(range(n), s["labels"], fontsize=7, rotation=0)
    if o.get("valAxisLogScaleBase") and it["type"] == "LINE":
        ax.set_yscale("log")
    if o.get("showTitle"):
        ax.set_title(o.get("title", ""), fontsize=9)
    if o.get("showLegend"):
        ax.legend(fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3, frameon=False)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    tmp = os.path.join(OUT, "_chart.png")
    fig.savefig(tmp, dpi=DPI); plt.close(fig)
    ch = Image.open(tmp).convert("RGB").resize((px(it["w"]), px(it["h"])))
    img.paste(ch, (px(it["x"]), px(it["y"])))


def render(trace):
    problems = []
    for n, sl in enumerate(trace, 1):
        img = Image.new("RGB", (px(W), px(H)), hexc(sl["bg"], "FFFFFF"))
        dr = ImageDraw.Draw(img)
        texts = []
        for it in sl["items"]:
            k = it["k"]
            if k in ("rect", "rrect", "oval"):
                box = [px(it["x"]), px(it["y"]), px(it["x"] + it["w"]), px(it["y"] + it["h"])]
                fill = hexc(it["fill"]) if it.get("fill") else None
                outline = hexc(it["line"]) if it.get("line") else None
                lw = max(1, round(it.get("lineW", 1) * DPI / 72)) if outline else 0
                if k == "oval":
                    dr.ellipse(box, fill=fill, outline=outline, width=lw)
                elif k == "rrect":
                    dr.rounded_rectangle(box, radius=px(min(it.get("r", 0.08), it["h"] / 2, it["w"] / 2)), fill=fill, outline=outline, width=lw)
                else:
                    dr.rectangle(box, fill=fill, outline=outline, width=lw)
            elif k == "line":
                lw = max(1, round(it["width"] * DPI / 72))
                dr.line([px(it["x1"]), px(it["y1"]), px(it["x2"]), px(it["y2"])], fill=hexc(it["color"]), width=lw)
                if it.get("arrow"):
                    import math
                    ang = math.atan2(it["y2"] - it["y1"], it["x2"] - it["x1"])
                    L = 0.11
                    p0 = (it["x2"], it["y2"])
                    p1 = (it["x2"] - L * math.cos(ang - 0.45), it["y2"] - L * math.sin(ang - 0.45))
                    p2 = (it["x2"] - L * math.cos(ang + 0.45), it["y2"] - L * math.sin(ang + 0.45))
                    dr.polygon([(px(a), px(b)) for a, b in (p0, p1, p2)], fill=hexc(it["color"]))
            elif k == "image":
                try:
                    im = Image.open(it["path"]).convert("RGB").resize((px(it["w"]), px(it["h"])))
                    img.paste(im, (px(it["x"]), px(it["y"])))
                except Exception:
                    pass
            elif k == "chart":
                draw_chart(img, it)
                dr = ImageDraw.Draw(img)
            elif k == "footer":
                f = font("Calibri", False, False, 10)
                dr.text((px(0.6), px(7.05)), "Trần Ánh Dương · Bảo vệ khoá luận tốt nghiệp · 2026", font=f, fill="#7D8797")
                dr.text((px(12.733) - 20, px(7.05)), str(n), font=f, fill="#7D8797")
            elif k == "text":
                if it["w"] <= 0 or it["h"] <= 0:
                    problems.append(f"slide {n}: Ô CHỮ KÍCH THƯỚC ÂM/0 ({it['w']:.2f}×{it['h']:.2f}) — “{''.join(r['text'] for r in it['runs'])[:50]}”")
                    it = {**it, "w": max(it["w"], 0.05), "h": max(it["h"], 0.05)}
                lines, th, broke = layout_text(it)
                m = it.get("margin", 0) / 72
                x0, y0 = it["x"] + m, it["y"] + m
                ih = it["h"] - 2 * m
                if it.get("valign") == "middle":
                    y0 += max(0, (ih - th) / 2)
                elif it.get("valign") == "bottom":
                    y0 += max(0, ih - th)
                y = y0
                bx0, bx1 = 1e9, -1e9
                for segs, lh, first_b, ind in lines:
                    lw_ = sum(width(t, r) for t, r, _ in segs)
                    inner = it["w"] - 2 * m
                    dx = (inner - lw_) / 2 if it.get("align") == "center" else (inner - lw_ if it.get("align") == "right" else 0)
                    xx = x0 + dx + ind
                    if first_b:
                        dr.text((px(x0 + dx + 0.05), px(y + lh * 0.08)), "•", font=font("Calibri", False, False, segs[0][1]["size"] if segs else 14), fill="#1B2333")
                    if segs:
                        bx0, bx1 = min(bx0, xx), max(bx1, xx + lw_)
                    for t, r, _ in segs:
                        for part, sym in split_sym(t):
                            f = font("Segoe UI Symbol" if sym else r["font"], r["bold"], r["italic"], r["size"])
                            dr.text((px(xx), px(y + lh * 0.08)), part, font=f, fill=hexc(r["color"]))
                            xx += f.getlength(part) / DPI
                    y += lh
                min_size = min(r["size"] for r in it["runs"]) if it["runs"] else 12
                label = "".join(r["text"] for r in it["runs"])[:60].replace("\n", " ")
                if th > it["h"] + 0.03:
                    problems.append(f"slide {n}: TRÀN {th - it['h']:.2f}\" — “{label}”")
                    dr.rectangle([px(it["x"]), px(it["y"]), px(it["x"] + it["w"]), px(it["y"] + it["h"])], outline="#FF00FF", width=3)
                if broke:
                    problems.append(f"slide {n}: TỪ BỊ CẮT GIỮA CHỪNG — “{label}”")
                if min_size < 10:
                    problems.append(f"slide {n}: chữ {min_size}pt dưới 10pt — “{label}”")
                if it["x"] < 0.3 or it["y"] < 0.2 or it["x"] + it["w"] > W - 0.3 or it["y"] + it["h"] > H - 0.1:
                    problems.append(f"slide {n}: sát/vượt mép slide — “{label}”")
                if bx1 > bx0:
                    texts.append(({"x": bx0, "y": y0, "w": bx1 - bx0, "h": th}, th, label))
        # hai ô chữ chồng nhau (theo phần chữ thật sự chiếm, không theo cả ô)
        for i in range(len(texts)):
            for j in range(i + 1, len(texts)):
                a, ah, al = texts[i]; b, bh, bl = texts[j]
                ax0, ay0, ax1, ay1 = a["x"], a["y"], a["x"] + a["w"], a["y"] + min(a["h"], ah)
                bx0, by0, bx1, by1 = b["x"], b["y"], b["x"] + b["w"], b["y"] + min(b["h"], bh)
                ix = min(ax1, bx1) - max(ax0, bx0); iy = min(ay1, by1) - max(ay0, by0)
                if ix > 0.05 and iy > 0.05:
                    problems.append(f"slide {n}: CHỒNG CHỮ — “{al[:35]}” × “{bl[:35]}”")
        img.save(os.path.join(OUT, f"slide-{n:02d}.png"))
    return problems


def sheet(n_from, n_to, name, cols=3):
    files = [os.path.join(OUT, f"slide-{i:02d}.png") for i in range(n_from, n_to + 1) if os.path.exists(os.path.join(OUT, f"slide-{i:02d}.png"))]
    if not files:
        return
    tw, thh = 666, 375
    rows = (len(files) + cols - 1) // cols
    sh = Image.new("RGB", (cols * (tw + 10) + 10, rows * (thh + 10) + 10), "#888888")
    for k, f in enumerate(files):
        im = Image.open(f).resize((tw, thh))
        r, c = divmod(k, cols)
        sh.paste(im, (10 + c * (tw + 10), 10 + r * (thh + 10)))
    sh.save(os.path.join(OUT, name))


if __name__ == "__main__":
    trace = json.load(open(os.path.join(ROOT, "out", "trace.json"), encoding="utf8"))
    probs = render(trace)
    with open(os.path.join(OUT, "qa.txt"), "w", encoding="utf8") as f:
        f.write("\n".join(probs) + ("\n" if probs else "Không phát hiện lỗi trình bày.\n"))
    n = len(trace)
    for a in range(1, n + 1, 6):
        sheet(a, min(n, a + 5), f"sheet-{a:02d}.png")
    print(f"{n} slide -> {OUT}; {len(probs)} vấn đề")
    for p in probs:
        print("  " + p)
