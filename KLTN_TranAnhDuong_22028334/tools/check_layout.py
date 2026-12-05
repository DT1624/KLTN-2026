#!/usr/bin/env python3
"""Quét PDF tìm lỗi dàn trang: trang thân bài trống nhiều (vùng trống cuối trang lớn) và dòng lẻ ở đầu trang.
    python3 tools/check_layout.py [build/main.pdf]
"""
import sys, fitz
d = fitz.open(sys.argv[1] if len(sys.argv) > 1 else "build/main.pdf")
H = d[0].rect.height
bad = 0
for i, p in enumerate(d):
    t = p.get_text()
    if i < 16 or "TÀI LIỆU THAM KHẢO" in t.upper()[:300]:
        continue
    bl = [b for b in p.get_text("blocks") if b[4].strip() and b[3] < H - 60]       # bỏ số trang
    imgs = [r for r in (p.get_drawings() or [])]
    bottom = max([b[3] for b in bl] + [dr["rect"].y1 for dr in imgs if dr["rect"].y1 < H - 60] + [0])
    nxt = d[i + 1].get_text().strip()[:40] if i + 1 < len(d) else ""
    gap = (H - 60 - bottom) / H
    starts_chapter = nxt.upper().startswith(("CHƯƠNG", "PHỤ LỤC", "TÀI LIỆU")) or "CHƯƠNG" in nxt.upper()[:20]
    if gap > 0.30 and not starts_chapter and i + 1 < len(d):
        print(f"trang PDF {i+1} (in {i+1-16}): trống {gap:.0%} cuối trang"); bad += 1
    first = sorted(bl, key=lambda b: b[1])[0][4].strip() if bl else ""
    if first and "\n" not in first and len(first) < 90 and (first[:1].islower() or first[:1] in "“}"):
        print(f"trang PDF {i+1} (in {i+1-16}): dòng lẻ đầu trang {first[:60]!r}"); bad += 1
print("lỗi dàn trang:", bad)
