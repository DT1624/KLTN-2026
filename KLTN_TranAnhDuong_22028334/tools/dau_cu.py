#!/usr/bin/env python3
"""Chuyển dấu kiểu mới -> kiểu cũ cho vần oa/oe/uy không có phụ âm cuối (hoá->hóa, khoẻ->khỏe, thuỷ->thủy).
Giữ nguyên khi có phụ âm/bán âm cuối (hoàn, ngoài) và sau q (quý, quá).
    python3 tools/dau_cu.py <tệp>...      # sửa tại chỗ, in số chỗ đổi mỗi tệp
"""
import re, sys, unicodedata as ud

PAT = re.compile(r'(?<![qQ\w])?(?<![qQ])([oOuU])([àáảãạÀÁẢÃẠèéẻẽẹÈÉẺẼẸỳýỷỹỵỲÝỶỸỴ])(?!\w)')
Y = 'ỳýỷỹỵỲÝỶỸỴ'

def fix_text(t):
    n = 0
    def rep(m):
        nonlocal n
        v1, v2 = m.group(1), m.group(2)
        if (v1 in 'oO') == (v2 in Y):      # o đi với a/e, u đi với y
            return m.group(0)
        d = ud.normalize('NFD', v2)
        n += 1
        return ud.normalize('NFC', v1 + d[1:]) + d[0]
    return PAT.sub(rep, t), n

if __name__ == '__main__':
    tot = 0
    for f in sys.argv[1:]:
        s = open(f, encoding='utf-8').read()
        s2, n = fix_text(s)
        if n:
            open(f, 'w', encoding='utf-8').write(s2)
            print(f, n)
            tot += n
    print('tổng', tot)
