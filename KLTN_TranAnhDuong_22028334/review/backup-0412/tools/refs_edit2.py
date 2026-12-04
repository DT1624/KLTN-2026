# Giai đoạn 2b: giảm tin báo ít quan trọng, thay số liệu tuyển sinh bằng nguồn chính thức.
import re,sys
def rep(path, old, new):
    s=open(path,encoding='utf-8').read(); c=s.count(old)
    if c!=1: sys.exit(f'LỖI {path}: "{old[:60]}" xuất hiện {c} lần')
    open(path,'w',encoding='utf-8').write(s.replace(old,new))
C1,C2,KL='chapters_v3/c1_gioi_thieu.tex','chapters_v3/c2_co_so_ly_thuyet.tex','chapters_v3/ket_luan.tex'
# Bỏ hai con số không kiểm được; giữ phần đã xác nhận (chuyên án ở Hà Nội có giảng viên đại học tham gia).
rep(C1, r'Năm 2026, Công an thành phố Hà Nội triệt phá một ổ nhóm đã làm và bán ra hơn 1.500 văn bằng, chứng chỉ giả, thu lợi khoảng 3 tỉ đồng, với sự tham gia của cả cán bộ, giảng viên đại học \cite{ANTD_BangGia2026};',
        r'Năm 2026, một chuyên án của Công an thành phố Hà Nội về sản xuất, mua bán giấy tờ giả cho thấy có cả giảng viên đại học tham gia \cite{ANTD_BangGia2026};')
rep(C1, r'một pháp nhân có 12 trường cùng tuyển sinh, năm 2026 tuyển 22.060 chỉ tiêu đại học chính quy cho 190 chương trình đào tạo \cite{GDVN_DHQG2026}',
        r'một pháp nhân gồm nhiều trường thành viên cùng tuyển sinh, năm 2026 tuyển 21.380 chỉ tiêu đại học chính quy cho 166 chương trình đào tạo \cite{VNU_TuyenSinh2026}')
rep(C2, r' Ở tầm chiến lược, Quyết định 1236/QĐ-TTg ngày 22/10/2024 đặt mục tiêu củng cố và mở rộng hạ tầng chuỗi khối quốc gia tới năm 2030 \cite{QD1236_2024}.', '')
rep(KL, r'; và chiến lược quốc gia về chuỗi khối đặt mục tiêu củng cố, mở rộng hạ tầng chuỗi khối quốc gia tới năm 2030 \cite{QD1236_2024}.', '.')
rep(KL, r'Chuyển sang một hạ tầng trong nước \cite{VBSN2025} khi đó', r'Chuyển sang một hạ tầng trong nước khi đó')
B='references.bib'; s=open(B,encoding='utf-8').read()
for k in ['QD1236_2024','GDVN_DHQG2026']:
    s,c=re.subn(r'@\w+\{'+k+r',.*?\n\}\n*','',s,flags=re.S); assert c==1,k
s=s.rstrip()+'''

@misc{VNU_TuyenSinh2026,
  author       = {{Đại học Quốc gia Hà Nội}},
  title        = {{Những thông tin thí sinh cần biết về tuyển sinh đại học ĐHQGHN năm 2026}},
  howpublished = {Bản tin Đại học Quốc gia Hà Nội, số 414, tr.~6},
  year         = {2026},
  url          = {https://cdnportal.vnu.edu.vn/data/0/documents/2026/07/30/upload_9/414-p6.pdf},
  note         = {Truy cập ngày 02/12/2026}
}
'''
open(B,'w',encoding='utf-8').write(s)
print('OK', len(re.findall(r'^@(?!preamble)\w+\{',s,re.M)))
