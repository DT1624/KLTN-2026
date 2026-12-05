"""Liệt kê tràn lề / cảnh báo trong log kèm tệp nguồn đang mở (theo ngăn xếp tệp của TeX) và trang."""
import re,sys
log=open(sys.argv[1] if len(sys.argv)>1 else 'build/main.log',encoding='utf-8',errors='ignore').read()
stack=[];page=0
tok=re.compile(r'\((\.?/?(?:chapters|frontmatter|figures|tables|listings|generated)/[\w./-]+)|\)|\[(\d+)|(Overfull \\hbox[^\n]*|LaTeX Warning:[^\n]*|Underfull \\vbox[^\n]*)')
for m in tok.finditer(log):
    if m.group(1): stack.append(m.group(1))
    elif m.group(0)==')':
        if stack: stack.pop()
    elif m.group(2): page=int(m.group(2))
    elif m.group(3) and not m.group(3).startswith('Underfull'):
        ctx=log[m.end():m.end()+160].replace('\n',' ')
        print(f'[{stack[-1] if stack else "?"} ~tr.{page+1}] {m.group(3)[:90]} :: {ctx[:150]}')
