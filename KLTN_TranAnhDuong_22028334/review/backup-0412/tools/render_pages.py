"""Render trang PDF thành PNG để soát trực quan.
  python3 tools/render_pages.py <pdf> <thư mục ra> <mục> [<mục> ...]
mục = số trang vật lý (1-based) hoặc chuỗi văn bản (trang đầu tiên chứa chuỗi đó, sau trang 12).
Cần PyMuPDF (pip install --target <dir> pymupdf; đặt PYTHONPATH)."""
import sys,os,pymupdf
pdf,out=sys.argv[1],sys.argv[2]; os.makedirs(out,exist_ok=True)
d=pymupdf.open(pdf)
for it in sys.argv[3:]:
    if it.isdigit(): pn=int(it)-1
    else:
        pn=next((i for i in range(12,len(d)) if it in d[i].get_text()),None)
        if pn is None: print('KHÔNG THẤY',it); continue
    f=os.path.join(out,f'p{pn+1:03d}.png'); d[pn].get_pixmap(dpi=int(os.environ.get('DPI','80'))).save(f); print(it,'->',f)
