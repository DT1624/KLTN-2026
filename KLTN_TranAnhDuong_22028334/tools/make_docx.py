#!/usr/bin/env python3
"""Chuyển khóa luận bản v3 sang Word (.docx) bằng pandoc, giữ đánh số giống bản PDF.

    PYTHONPATH=<thư mục có pymupdf, python-docx> python3 tools/make_docx.py

Cần chạy ./build.sh trước (đọc .aux, .bbl trong build/ để lấy số hình, bảng, mục, công thức, trích dẫn).
Các bước:
  1. Làm phẳng main.tex (mở \\include, \\input), thay macro số liệu bằng giá trị.
  2. Mỗi môi trường figure (TikZ, pgfplots, ảnh cắt khung) được biên dịch riêng bằng tectonic với đúng
     phần đầu của main.tex, cắt theo khung nội dung và xuất PNG 220 dpi.
  3. Thay \\ref, \\cite bằng số lấy từ .aux; thêm "Hình x.y:", "Bảng x.y:" vào chú thích; số công thức.
  4. pandoc -> docx với tệp mẫu (Times New Roman 13pt, giãn dòng 1,3, bảng kẻ khung).
Thư mục làm việc: build/docx/ (đã được .gitignore bỏ qua).
"""
import os, re, subprocess, sys, shutil, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
BUILD = os.path.join(ROOT, 'build/docx')
OUTDIR = os.path.join(ROOT, 'out')
NAME = 'KLTN_TranAnhDuong_22028334'
TECTONIC = os.environ.get('TECTONIC', os.path.expanduser('~/.local/bin/tectonic'))
os.makedirs(BUILD, exist_ok=True)
os.makedirs(os.path.join(BUILD, 'fig'), exist_ok=True)

def read(p): return open(p, encoding='utf-8').read()
def strip_comments(s):
    s = re.sub(r'(?m)^[ \t]*%.*\n', '', s)          # dòng chỉ có chú thích: bỏ cả dòng
    return re.sub(r'(?<!\\)%.*', '', s)

def balanced(s, i):
    """s[i]=='{' -> trả về chỉ số sau dấu '}' tương ứng."""
    d = 0
    for j in range(i, len(s)):
        if s[j] == '{' and (j == 0 or s[j-1] != '\\'): d += 1
        elif s[j] == '}' and s[j-1] != '\\':
            d -= 1
            if d == 0: return j + 1
    raise ValueError('ngoặc không cân')

# ---------- 1. làm phẳng ----------
def flatten(path):
    s = strip_comments(read(path if path.endswith('.tex') else path + '.tex'))
    def sub(m):
        p = m.group(2)
        if not os.path.exists(p if p.endswith('.tex') else p + '.tex'): return ''
        return flatten(p)
    return re.sub(r'\\(input|include)\{([^}]+)\}', sub, s)

main = strip_comments(read('main.tex'))
preamble = main[:main.index(r'\begin{document}')]
doc = flatten('main.tex')
body = doc[doc.index(r'\begin{document}') + len(r'\begin{document}'):doc.index(r'\end{document}')]

# macro số liệu (không đối số)
macros = {}
for f in ['generated/eval/numbers.tex', 'tables/testnums.tex', 'generated/live/numbers-live.tex']:
    s = strip_comments(read(f))
    for m in re.finditer(r'\\(?:re)?newcommand\{?\\([A-Za-z]+)\}?\{', s):
        a = m.end() - 1; b = balanced(s, a)
        macros[m.group(1)] = s[a+1:b-1]
def expand_macros(s):
    for _ in range(3):
        s = re.sub(r'\\([A-Za-z]+)(\{\})?', lambda m: macros.get(m.group(1), m.group(0)) if m.group(1) in macros else m.group(0), s)
    return s

# ---------- nhãn và trích dẫn từ .aux ----------
labels = {}
for aux in glob.glob('build/**/*.aux', recursive=True):
    for m in re.finditer(r'\\newlabel\{([^}]+)\}\{\{([^}]*)\}', read(aux)):
        labels[m.group(1)] = m.group(2)
cites = {m.group(1): m.group(2) for m in re.finditer(r'\\bibcite\{([^}]+)\}\{\{(\d+)\}', read('build/main.aux'))}

# ---------- 2. hình: biên dịch riêng từng hình ----------
figs = []
def take_figure(m):
    env = m.group(0)
    cap_i = env.find(r'\caption')
    caption, short = '', None
    if cap_i >= 0:
        j = cap_i + len(r'\caption')
        if env[j] == '[':
            k = env.index(']', j); j = k + 1
        b = balanced(env, j); caption = env[j+1:b-1]
        inner = env[:cap_i] + env[b:]
    else:
        inner = env
    lab = re.search(r'\\label\{([^}]+)\}', env)
    inner = re.sub(r'\\label\{[^}]*\}', '', inner)
    inner = re.sub(r'^\\begin\{figure\}(\[[^]]*\])?', '', inner.strip())
    inner = re.sub(r'\\end\{figure\}$', '', inner.strip())
    n = len(figs) + 1
    figs.append(inner)
    num = labels.get(lab.group(1), '?') if lab else '?'
    if not caption:
        return f'\n\n\\begin{{center}}\\includegraphics{{fig/fig{n:02d}.png}}\\end{{center}}\n\n'
    return f'\n\n\\begin{{figure}}\n\\centering\n\\includegraphics{{fig/fig{n:02d}.png}}\n\\caption{{Hình {num}: {caption}}}\n\\end{{figure}}\n\n'
# định nghĩa màu, kiểu nằm ngoài môi trường figure (đầu tệp biểu đồ) cũng phải có trong tài liệu dựng hình
figdefs = '\n'.join(sorted(set(re.findall(r'\\(?:definecolor|colorlet)\{[^}]*\}(?:\{[^}]*\}){1,2}', body))))
body = re.sub(r'\\begin\{figure\}.*?\\end\{figure\}', take_figure, body, flags=re.S)

uishot = r'\providecommand{\uishot}[2]{\includegraphics[#2]{figures/screenshots/#1.png}}'
figdoc = preamble + r'''
\begin{document}
\pagestyle{empty}
''' + '\n'.join(f'\\input{{{f}}}' for f in ['generated/eval/numbers', 'tables/testnums', 'generated/live/numbers-live']) + '\n' + uishot + '\n' + figdefs + '\n'
for f in figs:
    figdoc += '\\clearpage\\thispagestyle{empty}\\centering\\fsize{13}\n' + f + '\n\\par\n'
figdoc += '\\end{document}\n'
open(os.path.join(ROOT, '_figs_docx.tex'), 'w', encoding='utf-8').write(figdoc)
rr = subprocess.run([TECTONIC, '-X', 'compile', '_figs_docx.tex', '--outdir', BUILD, '--keep-logs'],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
os.remove(os.path.join(ROOT, '_figs_docx.tex'))
if rr.returncode: sys.exit('Lỗi biên dịch hình:\n' + rr.stdout[-3000:])
import pymupdf
pdf = pymupdf.open(os.path.join(BUILD, '_figs_docx.pdf'))
pages = [p for p in pdf if p.get_bboxlog()]
if len(pages) != len(figs): sys.exit(f'Số trang hình ({len(pages)}) khác số hình ({len(figs)})')
for n, p in enumerate(pages, 1):
    r = pymupdf.Rect()
    for _, bb in p.get_bboxlog():
        bb = pymupdf.Rect(bb)
        if bb.is_valid and not bb.is_empty and bb.width < p.rect.width * 0.999: r |= bb
    r = (r + (-4, -4, 4, 4)) & p.rect
    pix = p.get_pixmap(dpi=220, clip=r, alpha=False)
    # Ảnh cắt khung (trim, clip) vẫn báo khung bao của cả ảnh gốc: bỏ các hàng trắng tinh ở trên và dưới.
    st, s = pix.stride, pix.samples
    rows = [y for y in range(pix.height) if s[y*st:(y+1)*st].strip(b'\xff')]
    if rows and rows[0] + (pix.height - 1 - rows[-1]) > 0.25 * pix.height:   # chỉ khi khoảng trắng đáng kể
        y0, y1 = max(0, rows[0] - 8), min(pix.height, rows[-1] + 9)
        k = 72 / 220
        pix = p.get_pixmap(dpi=220, clip=pymupdf.Rect(r.x0, r.y0 + y0 * k, r.x1, r.y0 + y1 * k), alpha=False)
    pix.save(os.path.join(BUILD, 'fig', f'fig{n:02d}.png'))

# ---------- 3. bảng, tham chiếu, trích dẫn, công thức ----------
def cap_table(m):
    env = m.group(0)
    lab = re.search(r'\\label\{([^}]+)\}', env)
    num = labels.get(lab.group(1), '?') if lab else '?'
    i = env.find(r'\caption')
    if i < 0: return env
    j = i + len(r'\caption')
    if env[j] == '[': j = env.index(']', j) + 1
    b = balanced(env, j)
    cap = env[j+1:b-1]
    rest = env[:i] + env[b:]
    if m.group(1) == 'longtable':     # chú thích longtable nằm trong bảng: đưa ra ngoài thành đoạn
        rest = re.sub(r'\\label\{[^}]*\}\s*\\\\', '', rest)
        return f'\n\n\\noindent\\textbf{{Bảng {num}:}} {cap}\n\n' + rest
    return rest.replace(r'\centering', f'\\centering\n\\caption{{Bảng {num}: {cap}}}', 1)
body = re.sub(r'\\begin\{(table|longtable)\}.*?\\end\{\1\}', cap_table, body, flags=re.S)
# longtable -> tabular (pandoc đọc tabular ổn định hơn)
body = re.sub(r'\\endfirsthead.*?\\endhead', '', body, flags=re.S)   # bỏ phần đầu lặp trang
body = re.sub(r'\\end(firsthead|head|foot|lastfoot)\b', '', body)
def dedup_head(m):
    t = m.group(0)
    rows = t.split(r'\\')
    return t
body = body.replace(r'\begin{longtable}', r'\begin{tabular}').replace(r'\end{longtable}', r'\end{tabular}')

def eq(m):
    env, content = m.group(1), m.group(2)
    lines = re.split(r'\\\\', content)
    out = []
    for ln in lines:
        lab = re.search(r'\\label\{([^}]+)\}', ln)
        ln = re.sub(r'\\label\{[^}]*\}', '', ln).strip()
        if lab: ln += r' \quad\quad\quad \text{(' + labels.get(lab.group(1), '?') + ')}'
        out.append(ln)
    if env.startswith('align'):
        return '\n\\[\n\\begin{aligned}\n' + ' \\\\\n'.join(out) + '\n\\end{aligned}\n\\]\n'
    return '\n\\[\n' + out[0] + '\n\\]\n'
body = re.sub(r'\\begin\{(equation|align)\*?\}(.*?)\\end\{\1\*?\}', eq, body, flags=re.S)

body = re.sub(r'\\(?:auto|eq)?ref\{([^}]+)\}', lambda m: labels.get(m.group(1), '??'), body)
def cite(m):
    opt, keys = m.group(1), [k.strip() for k in m.group(2).split(',')]
    nums = ', '.join(cites.get(k, '?') for k in keys)
    return f'[{nums}, {opt[1:-1]}]' if opt else f'[{nums}]'
body = re.sub(r'\\cite[pt]?(\[[^]]*\])?\{([^}]+)\}', cite, body)
# bỏ các dòng định nghĩa macro số liệu (đã mở \input nên chúng nằm trong thân bài)
body = re.sub(r'(?m)^\s*\\(?:provide|new|renew)command\{?\\(' + '|'.join(map(re.escape, macros)) + r')\}?.*$', '', body)
body = expand_macros(body)
def listing(m):
    opts, f = m.group(1) or '', m.group(2)
    cap = re.search(r'caption=\{([^}]*)\}', opts); lab = re.search(r'label=\{([^}]*)\}', opts)
    head = f'\n\n\\noindent\\textbf{{Đoạn mã {labels.get(lab.group(1), "?") if lab else "?"}:}} {cap.group(1) if cap else ""}\n\n'
    return head + '\\begin{verbatim}\n' + read(f).rstrip() + '\n\\end{verbatim}\n'
body = re.sub(r'\\lstinputlisting(\[[^\]]*\])?\{([^}]+)\}', listing, body)
body = body.replace(r'\checkmark', '✓')

# chương, mục: đặt số như PDF; chương không số cho phần đầu
chap_n = [0]; app = [False]
def chapter(m):
    star, title = m.group(1), m.group(2)
    if star: return f'\\chapter*{{{title}}}'
    chap_n[0] += 1
    return f'\\chapter*{{{title}}}'
body = body.replace(r'\appendix', '')
body = re.sub(r'\\mychapter\{([^}]*)\}', r'\\chapter*{\1}', body)
# đánh số mục theo .aux: tìm \label ngay sau \section, \subsection
def heading(m):
    cmd, title, tail = m.group(1), m.group(2), m.group(3)
    lab = re.match(r'\s*\\label\{([^}]+)\}', tail)
    num = labels.get(lab.group(1)) if lab else None
    return f'\\{cmd}*{{{(num + ". ") if num else ""}{title}}}{tail}'
body = re.sub(r'\\(chapter|section|subsection)\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}(\s*(?:\\label\{[^}]+\})?)', heading, body)
# chương có số: "CHƯƠNG n." / "PHỤ LỤC A."
body = re.sub(r'\\chapter\*\{(\d+)\. ', r'\\chapter*{CHƯƠNG \1. ', body)
body = re.sub(r'\\chapter\*\{([A-Z])\. ', r'\\chapter*{PHỤ LỤC \1. ', body)

# bỏ phần đầu do LaTeX sinh (bìa, mục lục...): docx bắt đầu từ Tóm tắt; mục lục để Word tự sinh
body = re.sub(r'\\tableofcontents|\\listoffigures|\\listoftables', '', body)
for cmd in ['pagenumbering', 'setcounter', 'addcontentsline', 'phantomsection', 'clearpage', 'newpage',
            'FloatBarrier', 'fsize', 'setstretch', 'renewcommand\\{\\\\arraystretch\\}', 'rowcolor', 'vspace', 'hspace']:
    body = re.sub(r'\\' + cmd + r'(\[[^]]*\])?(\{[^}]*\})*', '', body)
body = re.sub(r'\\(small|footnotesize|scriptsize|tiny|normalsize)\b', '', body)
body = re.sub(r'\\(begingroup|endgroup)\b', '', body)
body = re.sub(r'\\providecommand\{\\uishot\}.*\n', '', body)

# tài liệu tham khảo: lấy từ .bbl, giữ đúng số
bbl = read('build/main.bbl')
items = re.split(r'\\bibitem', bbl)[1:]
refs = []
for it in items:
    km = re.match(r'(\[[^\]]*(?:\][^\]]*)?\])?\{([^}]+)\}', it)
    key = km.group(2); txt = it[km.end():]
    txt = txt.replace(r'\end{thebibliography}', '').replace(r'\newblock', ' ')
    txt = re.sub(r'\\url\{([^}]*)\}', r'\\url{\1}', txt)
    txt = re.sub(r'\\BIBentry(ALT|STD)interwordspacing\b', '', txt)  # macro của IEEEtran
    txt = re.sub(r'\\hskip[^\\]*\\relax', ' ', txt)
    refs.append((int(cites.get(key, 0)), re.sub(r'\s+', ' ', txt).strip()))
refs.sort()
bib = '\n\\chapter*{TÀI LIỆU THAM KHẢO}\n' + '\n\n'.join(f'[{n}] {t}' for n, t in refs) + '\n'
body = re.sub(r'\\bibliographystyle\{[^}]*\}.*?\\bibliography\{[^}]*\}', lambda m: bib, body, flags=re.S)

# bìa, trang phụ: giữ phần chữ, bỏ khung TikZ (đã không còn figure); bỏ tikzpicture còn sót ở bìa
body = re.sub(r'\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}', '', body, flags=re.S)

flat = r'''\documentclass{report}
\usepackage{graphicx,amsmath,amssymb,longtable,multirow}
\begin{document}
''' + body + '\n\\end{document}\n'
open(os.path.join(BUILD, 'flat.tex'), 'w', encoding='utf-8').write(flat)

# ---------- 4. mẫu docx và pandoc ----------
ref = os.path.join(BUILD, 'reference.docx')
subprocess.run(['pandoc', '-o', ref, '--print-default-data-file', 'reference.docx'], check=True, stdout=open(ref, 'wb'))
import docx
from docx.shared import Pt, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
d = docx.Document(ref)
def style(name, size=13, bold=None, italic=None, align=None, before=None, after=None, spacing=1.3):
    try: st = d.styles[name]
    except KeyError: return
    f = st.font; f.name = 'Times New Roman'; f.size = Pt(size)
    if bold is not None: f.bold = bold
    if italic is not None: f.italic = italic
    from docx.oxml.ns import qn
    rpr = st.element.get_or_add_rPr(); rf = rpr.find(qn('w:rFonts'))
    if rf is None: rf = rpr.makeelement(qn('w:rFonts'), {}); rpr.append(rf)
    for a in ['w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia']: rf.set(qn(a), 'Times New Roman')
    for a in ['w:asciiTheme', 'w:hAnsiTheme', 'w:cstheme', 'w:eastAsiaTheme']:
        if rf.get(qn(a)) is not None: del rf.attrib[qn(a)]
    pf = st.paragraph_format; pf.line_spacing = spacing
    if align is not None: pf.alignment = align
    if before is not None: pf.space_before = Pt(before)
    if after is not None: pf.space_after = Pt(after)
    try: f.color.rgb = docx.shared.RGBColor(0, 0, 0)
    except Exception: pass
for n in ['Normal', 'Body Text', 'First Paragraph', 'Compact']:
    style(n, 13, align=WD_ALIGN_PARAGRAPH.JUSTIFY, before=0, after=6)
style('Heading 1', 16, bold=True, before=0, after=12, spacing=1.15)
style('Heading 2', 14, bold=True, before=10, after=4, spacing=1.15)
style('Heading 3', 13, bold=True, before=6, after=2, spacing=1.15)
style('Caption', 12, italic=False, align=WD_ALIGN_PARAGRAPH.CENTER, before=3, after=6, spacing=1.15)
style('Image Caption', 12, italic=False, align=WD_ALIGN_PARAGRAPH.CENTER, before=3, after=6, spacing=1.15)
style('Table Caption', 12, italic=False, align=WD_ALIGN_PARAGRAPH.CENTER, before=3, after=3, spacing=1.15)
style('Bibliography', 13)
# liên kết: giữ bấm được nhưng chữ đen, không gạch chân (như hidelinks ở PDF)
try:
    hl = d.styles['Hyperlink'].font
    hl.color.rgb = docx.shared.RGBColor(0, 0, 0); hl.underline = False
except KeyError:
    pass
for sec in d.sections:
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    sec.top_margin, sec.bottom_margin, sec.left_margin, sec.right_margin = Cm(2.5), Cm(3), Cm(3), Cm(2)
# bảng: kẻ khung đủ nét trong kiểu "Table"
from docx.oxml.ns import qn
from docx.oxml import parse_xml
try:
    ts = d.styles['Table']
    tblPr = ts.element.find(qn('w:tblPr'))
    if tblPr is None: tblPr = parse_xml('<w:tblPr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>'); ts.element.append(tblPr)
    for old in tblPr.findall(qn('w:tblBorders')): tblPr.remove(old)
    tblPr.append(parse_xml('<w:tblBorders xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
        ''.join(f'<w:{e} w:val="single" w:sz="4" w:space="0" w:color="000000"/>' for e in ['top', 'left', 'bottom', 'right', 'insideH', 'insideV']) +
        '</w:tblBorders>'))
    rpr = ts.element.get_or_add_rPr()
    rpr.append(parse_xml('<w:sz xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" w:val="23"/>'))
except KeyError:
    pass
d.save(ref)

out = os.path.join(OUTDIR, NAME + '.docx')
os.makedirs(OUTDIR, exist_ok=True)
r = subprocess.run(['pandoc', 'flat.tex', '-f', 'latex', '-t', 'docx', '--reference-doc', 'reference.docx',
                    '--resource-path', f'.:{ROOT}', '-o', out], cwd=BUILD, capture_output=True, text=True)
if r.returncode: sys.exit(r.stderr)
# hậu xử lý: bảng kẻ đủ nét, chữ bảng 11,5pt; mọi đoạn Times New Roman, tiêu đề màu đen
W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
dd = docx.Document(out)
def fix_run(run, size=None, black=False):
    run.font.name = 'Times New Roman'
    rpr = run._element.get_or_add_rPr(); rf = rpr.find(qn('w:rFonts'))
    if rf is None: rf = rpr.makeelement(qn('w:rFonts'), {}); rpr.insert(0, rf)
    for a in ['w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia']: rf.set(qn(a), 'Times New Roman')
    if size: run.font.size = Pt(size)
    if black: run.font.color.rgb = docx.shared.RGBColor(0, 0, 0)
for para in dd.paragraphs:
    head = para.style.name.startswith('Heading')
    if para.style.name == 'Heading 1': para.paragraph_format.page_break_before = True
    for run in para.runs: fix_run(run, black=head)
for tbl in dd.tables:
    tblPr = tbl._tbl.tblPr
    for old in tblPr.findall(qn('w:tblBorders')): tblPr.remove(old)
    tblPr.append(parse_xml(f'<w:tblBorders xmlns:w="{W}">' + ''.join(
        f'<w:{e} w:val="single" w:sz="4" w:space="0" w:color="000000"/>' for e in ['top', 'left', 'bottom', 'right', 'insideH', 'insideV']) + '</w:tblBorders>'))
    # Kẻ viền ở từng ô: kiểu bảng của pandoc có định dạng riêng cho hàng đầu (firstRow) ghi đè viền
    # của bảng, làm hàng tiêu đề mất viền dọc trong Word; tắt định dạng đó và đặt viền tường minh.
    look = tblPr.find(qn('w:tblLook'))
    if look is not None:
        for a_ in ['w:firstRow', 'w:lastRow', 'w:firstColumn', 'w:lastColumn', 'w:noHBand', 'w:noVBand']:
            look.set(qn(a_), '0' if a_ in ('w:firstRow', 'w:lastRow', 'w:firstColumn', 'w:lastColumn') else '1')
        look.set(qn('w:val'), '0000')
    for row in tbl.rows:
        for cell in row.cells:
            tcPr = cell._tc.get_or_add_tcPr()
            for old in tcPr.findall(qn('w:tcBorders')): tcPr.remove(old)
            for old in tcPr.findall(qn('w:shd')): tcPr.remove(old)
            bd = parse_xml(f'<w:tcBorders xmlns:w="{W}">' + ''.join(
                f'<w:{e} w:val="single" w:sz="4" w:space="0" w:color="000000"/>' for e in ['top', 'left', 'bottom', 'right']) + '</w:tcBorders>')
            # đúng thứ tự lược đồ OOXML: tcBorders đứng trước shd, noWrap, tcMar, textDirection, tcFitText, vAlign, hideMark
            after = [c for c in tcPr if c.tag in {qn('w:' + t) for t in ('shd', 'noWrap', 'tcMar', 'textDirection', 'tcFitText', 'vAlign', 'hideMark', 'headers', 'cellIns', 'cellDel', 'cellMerge', 'tcPrChange')}]
            if after: after[0].addprevious(bd)
            else: tcPr.append(bd)
            for para in cell.paragraphs:
                para.paragraph_format.line_spacing = 1.0
                para.paragraph_format.space_after = Pt(0)
                for run in para.runs: fix_run(run, size=11.5)
dd.save(out)
warn = [l for l in r.stderr.splitlines() if l.strip()]
print(f'-> {out}  ({len(figs)} hình; cảnh báo pandoc: {len(warn)})')
for l in warn[:15]: print('  ', l)
