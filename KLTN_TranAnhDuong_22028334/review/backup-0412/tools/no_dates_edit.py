# Theo yêu cầu 02/12: phần đánh giá không nêu thời gian thực tế (ngày đo, giờ đo, khoảng cách giữa các đợt).
import sys
def rep(p,o,n):
    s=open(p,encoding='utf-8').read(); c=s.count(o)
    if c==0 and n in s: return
    if c!=1: sys.exit(f'LỖI {p}: {c} lần: {o[:70]}')
    open(p,'w',encoding='utf-8').write(s.replace(o,n))
C4='chapters_v3/c4_danh_gia.tex'
rep(C4, r"\LvUiRuns{} lượt ngày 01/12/2026, trình duyệt tự động", r"\LvUiRuns{} lượt, trình duyệt tự động")
rep(C4, r"(\LvRoundsOld{} lượt ngày 30/11/2026 và \LvRoundsNew{} lượt ngày 01/12/2026)", r"(\LvRoundsOld{} lượt ở đợt thứ nhất và \LvRoundsNew{} lượt ở đợt thứ hai)")
rep(C4, r"một lượt bù ngày 01/12/2026 neo", r"một lượt bù neo")
rep(C4, r"chia thành hai đợt cách nhau khoảng tám giờ (chiều 30/11 và rạng sáng 01/12/2026), chạy trên", r"chia thành hai đợt, chạy trên")
rep('tools/plot_live.py', "{len(rounds_all)} lượt ngày 30/11 và 01/12/2026, mỗi lượt", "{len(rounds_all)} lượt thuộc hai đợt đo, mỗi lượt")
rep('tools/plot_live.py', "nối tiếp trên một đơn vị mới ngày 01/12/2026", "nối tiếp trên một đơn vị mới")
rep('chapters_v3/phu_luc.tex', r"hợp đồng trên Movement testnet) ngày 01/12/2026; ảnh", r"hợp đồng trên Movement testnet); ảnh")
print('OK')
