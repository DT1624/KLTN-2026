#!/usr/bin/env python3
"""Xuất bộ slide ra PDF vector từ out/trace.json, cùng bố cục với .pptx.

    python3 tools/export_pdf.py        # -> out/KLTN_bao_ve.pdf

Không cần PowerPoint hay LibreOffice. Hình, chữ, đường kẻ lấy đúng toạ độ mà build/deck.js đã
ghi vào .pptx; chữ được ngắt dòng bằng cùng thuật toán và cùng phông với tools/preview.py,
phông được nhúng (TrueType) nên chữ chọn và tìm được. Biểu đồ được vẽ lại bằng matplotlib theo
đúng dữ liệu và tuỳ chọn của biểu đồ trong .pptx; PowerPoint dàn biểu đồ hơi khác một chút.
Muốn bản PDF giống hệt PowerPoint thì mở .pptx trong PowerPoint và chọn Lưu thành PDF.
"""
import math, os, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.font_manager import FontProperties
from matplotlib import patches
from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import preview as P  # dùng lại thuật toán ngắt dòng và bảng phông

matplotlib.rcParams["pdf.fonttype"] = 42
matplotlib.rcParams["axes.unicode_minus"] = False
W, H = P.W, P.H
ROOT = P.ROOT
_fp = {}


def fp(name, bold=False, italic=False, size=12):
    fam = name if (name, bold, italic) in P.FONTS or (name, bold, False) in P.FONTS else "Calibri"
    fn = P.FONTS.get((fam, bold, italic)) or P.FONTS.get((fam, bold, False))
    path = os.path.join(P.FONTDIR, fn)
    if fn.endswith(".ttc"):  # matplotlib không đọc .ttc tốt: dùng bản thường của Cambria
        path = os.path.join(P.FONTDIR, "cambria.ttc")
    key = (path, size)
    if key not in _fp:
        _fp[key] = FontProperties(fname=path, size=size)
    return _fp[key]


def col(c, default="000000"):
    return "#" + (c or default).lstrip("#")[:6]


BODY = fp("Calibri", size=10)


def draw_text(ax, it):
    if it["w"] <= 0 or it["h"] <= 0:
        return
    lines, th, _ = P.layout_text(it)
    m = it.get("margin", 0) / 72
    x0, y0, ih = it["x"] + m, it["y"] + m, it["h"] - 2 * m
    if it.get("valign") == "middle":
        y0 += max(0, (ih - th) / 2)
    elif it.get("valign") == "bottom":
        y0 += max(0, ih - th)
    y = y0
    inner = it["w"] - 2 * m
    for segs, lh, first_b, ind in lines:
        lw_ = sum(P.width(t, r) for t, r, _ in segs)
        dx = (inner - lw_) / 2 if it.get("align") == "center" else (inner - lw_ if it.get("align") == "right" else 0)
        xx = x0 + dx + ind
        size = max([r["size"] for _, r, _ in segs] or [12])
        base = y + (lh - size / 72 * 1.0) / 2 + size / 72 * 0.80
        if first_b:
            ax.text(x0 + dx + 0.05, base, "•", fontproperties=fp("Calibri", size=size), color="#1B2333", va="baseline")
        for t, r, _ in segs:
            for part, sym in P.split_sym(t):
                f = fp("Segoe UI Symbol" if sym else r["font"], r["bold"], r["italic"], r["size"])
                if part.strip():
                    ax.text(xx, base, part, fontproperties=f, color=col(r["color"]), va="baseline", ha="left")
                xx += P.width(part, r if not sym else {**r, "font": "Segoe UI Symbol"})
        y += lh


def nice_ticks_log(lo, hi):
    a, b = math.floor(math.log10(lo)), math.ceil(math.log10(hi))
    return [10 ** k for k in range(a, b + 1)]


def fmt_val(v, code=None):
    if v is None:
        return ""
    if abs(v) >= 100 or (code == "0"):
        return f"{v:,.0f}".replace(",", ".")
    return f"{v:.1f}".replace(".", ",")


def draw_chart(fig, it):
    o = it["opts"] or {}
    x, y, w, h = it["x"], it["y"], it["w"], it["h"]
    cols = [col(c) for c in o.get("chartColors", ["2F6690"])]
    data = it["data"]
    horiz = it["type"] == "BAR" and o.get("barDir") == "bar"
    has_title = o.get("showTitle")
    legend = o.get("showLegend") and len(data) > 1
    left = 0.42 if horiz else 0.11
    bottom = 0.30 if legend else (0.12 if not o.get("showCatAxisTitle") else 0.16)
    top = 0.12 if has_title else 0.04
    ax = fig.add_axes([(x + w * left) / W, 1 - (y + h * (1 - bottom)) / H, w * (1 - left - 0.04) / W, h * (1 - bottom - top) / H])
    lab = dict(fontproperties=fp("Calibri", size=o.get("catAxisLabelFontSize", 11)), color=col(o.get("catAxisLabelColor", "7D8797")))
    if it["type"] == "LINE":
        n = len(data[0]["labels"])
        for i, s in enumerate(data):
            ys = [v if v is not None else float("nan") for v in s["values"]]
            ax.plot(range(n), ys, color=cols[i % len(cols)], lw=o.get("lineSize", 2) * 0.8, marker="o",
                    ms=o.get("lineDataSymbolSize", 6) * 0.7, label=s["name"], zorder=3)
            if o.get("showValue"):
                for k, v in enumerate(ys):
                    if not math.isnan(v):
                        ax.annotate(fmt_val(v, o.get("dataLabelFormatCode")), (k, v), textcoords="offset points", xytext=(0, 6), ha="center",
                                    fontproperties=fp("Calibri", size=o.get("dataLabelFontSize", 10)), color=col("1B2333"))
        ax.set_xticks(range(n))
        ax.set_xticklabels(data[0]["labels"], **lab)
        if o.get("valAxisLogScaleBase"):
            ax.set_yscale("log")
            lo, hi = o.get("valAxisMinVal", 1), o.get("valAxisMaxVal", 1000)
            ax.set_ylim(lo, hi)
            tk = nice_ticks_log(lo, hi)
            ax.set_yticks(tk)
            ax.set_yticklabels([fmt_val(t) if t >= 1 else str(t) for t in tk], **lab)
            ax.minorticks_off()
        ax.set_xlim(-0.3, n - 0.7)
    else:
        s = data[0]
        n = len(s["labels"])
        vals = s["values"]
        if horiz:
            order = list(range(n))
            ys = [n - 1 - i for i in order] if o.get("catAxisOrientation") == "maxMin" else order
            ax.barh(ys, vals, color=cols[0], height=0.62, zorder=3)
            ax.set_yticks(ys)
            ax.set_yticklabels(s["labels"], **lab)
            if o.get("valAxisLogScaleBase"):
                ax.set_xscale("log")
                ax.set_xlim(o.get("valAxisMinVal", 1), max(vals) * 3)
            else:
                ax.set_xlim(0, max(vals) * 1.15)
            if o.get("showValue"):
                for yy, v in zip(ys, vals):
                    ax.text(v * (1.06 if o.get("valAxisLogScaleBase") else 1) + (0 if o.get("valAxisLogScaleBase") else max(vals) * 0.01), yy, fmt_val(v),
                            va="center", fontproperties=fp("Calibri", size=o.get("dataLabelFontSize", 10)), color=col("1B2333"))
            if o.get("valAxisHidden"):
                ax.set_xticks([])
                ax.spines["bottom"].set_visible(False)
        else:
            ax.bar(range(n), vals, color=cols[0], width=0.6, zorder=3)
            ax.set_xticks(range(n))
            ax.set_xticklabels([l.replace(", ", ",\n", 1) if len(l) > 18 else l for l in s["labels"]], **lab)
            if o.get("valAxisMaxVal"):
                ax.set_ylim(o.get("valAxisMinVal", 0), o["valAxisMaxVal"])
            if o.get("showValue"):
                for k, v in enumerate(vals):
                    ax.text(k, v + (ax.get_ylim()[1] * 0.015), fmt_val(v, o.get("dataLabelFormatCode")), ha="center", va="bottom",
                            fontproperties=fp("Calibri", size=o.get("dataLabelFontSize", 10)), color=col("1B2333"))
    for t in ax.get_yticklabels() + ax.get_xticklabels():
        t.set_fontproperties(lab["fontproperties"]); t.set_color(lab["color"])
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax.spines[sp].set_color("#C9D1DC")
    ax.tick_params(colors="#7D8797", length=0)
    gl = o.get("valGridLine", {})
    if gl.get("style") != "none":
        ax.grid(axis="x" if horiz else "y", color="#E3E8EF", lw=0.8, zorder=0)
    if o.get("showValAxisTitle"):
        (ax.set_xlabel if horiz else ax.set_ylabel)(o.get("valAxisTitle", ""), fontproperties=fp("Calibri", size=o.get("valAxisTitleFontSize", 11)), color=col("7D8797"))
    if o.get("showCatAxisTitle"):
        (ax.set_ylabel if horiz else ax.set_xlabel)(o.get("catAxisTitle", ""), fontproperties=fp("Calibri", size=o.get("catAxisTitleFontSize", 11)), color=col("7D8797"))
    if has_title:
        fig.text((x + w / 2) / W, 1 - (y + 0.08) / H, o.get("title", ""), ha="center", va="top",
                 fontproperties=fp("Calibri", True, size=o.get("titleFontSize", 12)), color=col(o.get("titleColor", "1F3557")))
    if legend:
        handles, labels = ax.get_legend_handles_labels()
        fig.legend(handles, labels, loc="lower center", bbox_to_anchor=((x + w / 2) / W, 1 - (y + h) / H), ncol=3, frameon=False,
                   prop=fp("Calibri", size=o.get("legendFontSize", 11)), handlelength=1.6, columnspacing=1.2)


def page(pdf, sl, n):
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W); ax.set_ylim(H, 0); ax.axis("off")
    ax.add_patch(patches.Rectangle((0, 0), W, H, color=col(sl["bg"], "FFFFFF"), zorder=0))
    for it in sl["items"]:
        k = it["k"]
        if k in ("rect", "rrect", "oval"):
            fc = col(it["fill"]) if it.get("fill") else "none"
            ec = col(it["line"]) if it.get("line") else "none"
            lw = it.get("lineW", 1) if it.get("line") else 0
            ls = "--" if it.get("dash") else "-"
            if k == "oval":
                p = patches.Ellipse((it["x"] + it["w"] / 2, it["y"] + it["h"] / 2), it["w"], it["h"], fc=fc, ec=ec, lw=lw, ls=ls)
            elif k == "rrect":
                r = min(it.get("r", 0.08), it["h"] / 2, it["w"] / 2)
                p = patches.FancyBboxPatch((it["x"] + r, it["y"] + r), max(it["w"] - 2 * r, 1e-4), max(it["h"] - 2 * r, 1e-4),
                                           boxstyle=f"round,pad={r},rounding_size={r}", fc=fc, ec=ec, lw=lw, ls=ls)
            else:
                p = patches.Rectangle((it["x"], it["y"]), it["w"], it["h"], fc=fc, ec=ec, lw=lw, ls=ls)
            ax.add_patch(p)
        elif k == "line":
            c = col(it["color"])
            ls = (0, (4, 3)) if it.get("dash") else "-"
            if it.get("arrow"):
                ax.annotate("", xy=(it["x2"], it["y2"]), xytext=(it["x1"], it["y1"]),
                            arrowprops=dict(arrowstyle="-|>,head_length=0.55,head_width=0.28", color=c, lw=it["width"], linestyle=ls, shrinkA=0, shrinkB=0))
            else:
                ax.plot([it["x1"], it["x2"]], [it["y1"], it["y2"]], color=c, lw=it["width"], linestyle=ls)
        elif k == "image":
            try:
                im = Image.open(it["path"]).convert("RGB")
                ax.imshow(im, extent=(it["x"], it["x"] + it["w"], it["y"] + it["h"], it["y"]), zorder=2)
                ax.set_xlim(0, W); ax.set_ylim(H, 0)
            except Exception:
                pass
        elif k == "text":
            draw_text(ax, it)
        elif k == "footer":
            ax.text(0.6, 7.05 + 0.18, "Trần Ánh Dương · Bảo vệ khoá luận tốt nghiệp · 2026", fontproperties=fp("Calibri", size=10), color="#7D8797", va="baseline")
            ax.text(12.733, 7.05 + 0.18, str(n), fontproperties=fp("Calibri", size=10), color="#7D8797", va="baseline", ha="right")
        elif k == "chart":
            draw_chart(fig, it)
    pdf.savefig(fig)
    plt.close(fig)


if __name__ == "__main__":
    import json
    trace = json.load(open(os.path.join(ROOT, "out", "trace.json"), encoding="utf8"))
    out = os.path.join(ROOT, "out", "KLTN_bao_ve.pdf")
    with PdfPages(out, metadata={"Title": "Bảo vệ khoá luận: khung quản trị niềm tin và kiến trúc định danh số cho văn bằng số",
                                 "Author": "Trần Ánh Dương", "Subject": "Khoá luận tốt nghiệp 2026"}) as pdf:
        for n, sl in enumerate(trace, 1):
            page(pdf, sl, n)
    print(f"{len(trace)} trang -> {out}")
