"""Rà bảng kẻ đủ nét: đặc tả cột có viền trái/phải và giữa mọi cột; mỗi hàng kết thúc bằng \\hline (hoặc \\cline)."""
import re,glob,sys
files=['frontmatter/abbreviations.tex']+glob.glob('chapters/*.tex')+[f for d in ('tables','generated','figures/diagrams') for f in glob.glob(d+'/**/*.tex',recursive=True)]
used=set(re.findall(r'\\input\{([^}]+)\}',''.join(open(f,encoding='utf-8').read() for f in glob.glob('chapters/*.tex'))))
bad=0
for f in files:
    if f.startswith(('tables/','generated/','figures/')) and f[:-4] not in used: continue
    s=re.sub(r'(?<!\\)%.*','',open(f,encoding='utf-8').read())
    for m in re.finditer(r'\\begin\{(tabular|longtable)\}(\{[^{}]*(?:\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}[^{}]*)*\})',s):
        spec=re.sub(r'[>]\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}','',m.group(2)[1:-1])
        spec=re.sub(r'\{[^{}]*\}','',spec).replace(' ','')
        ok_spec=spec.startswith('|') and spec.endswith('|') and '||' not in spec and all(spec[i]=='|' for i in range(0,len(spec),2))
        body=s[m.end():s.find('\\end{'+m.group(1)+'}',m.end())]
        rows=[r for r in re.split(r'\\\\',body)[:-1]]
        nohl=sum(1 for i,r in enumerate(re.split(r'\\\\',body)[1:]) if not re.match(r'\s*\*?\s*(\[[^]]*\])?\s*(\\hline|\\cline|\\end)',r) and '\\caption' not in re.split(r'\\\\',body)[i])
        if not ok_spec or nohl:
            bad+=1; print(f'{f}: spec={spec!r} ok={ok_spec} hàng_thiếu_hline={nohl}')
print('bảng lỗi:',bad)
