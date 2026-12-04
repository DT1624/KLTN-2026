# Sửa tài liệu tham khảo (giai đoạn 2). Mỗi chuỗi thay thế phải xuất hiện đúng số lần dự kiến.
import re,sys
def rep(path, old, new, n=1):
    s=open(path,encoding='utf-8').read(); c=s.count(old)
    if c!=n: sys.exit(f'LỖI {path}: "{old[:60]}" xuất hiện {c} lần, cần {n}')
    open(path,'w',encoding='utf-8').write(s.replace(old,new))
C1,C2,C3='chapters_v3/c1_gioi_thieu.tex','chapters_v3/c2_co_so_ly_thuyet.tex','chapters_v3/c3_giai_phap.tex'
rep(C1,r'\cite{W3C_VC2News2025, W3C_VCDM2025}',r'\cite{W3C_VCDM2025}')
rep(C2,r'\cite{W3C_VC2News2025, W3C_VCDM2025, W3C_BitstringStatusList2025}',r'\cite{W3C_VCDM2025, W3C_BitstringStatusList2025}')
rep(C1,r' Ở Vương quốc Anh, dịch vụ xác minh Prospects Hedd đã nhận hơn hai triệu yêu cầu và phát hiện hơn 300 cơ sở mạo danh đại học \cite{Prospects_Hedd2026}.','')
rep(C2,r'Hệ thống dùng Ed25519 \cite{RFC8032}, đã có trong tiêu chuẩn chữ ký số của NIST \cite{NIST_FIPS186_5}. Lược đồ',r'Hệ thống dùng Ed25519 \cite{RFC8032}. Lược đồ')
rep(C2,r'chứng minh không tiết lộ thông tin \cite{Goldwasser1989}',r'chứng minh không tiết lộ thông tin')
rep(C2,r'\cite{RFC6962, Saramago2021}',r'\cite{RFC9162, Saramago2021}')
rep(C2,r'mạng cấp phép \cite{Androulaki2018}',r'mạng cấp phép')
rep(C2,r'\cite{NDAChain_VNPlus2025, NDAChain_TuoiTre2025}',r'\cite{NDAChain2025, NDAChain_TuoiTre2025}')
rep(C2,r' (các nguồn nêu số nút khác nhau theo thời điểm \cite{NDAChain_VNPlus2025})','')
rep(C2,r'\cite{eIDAS2014, eIDAS2_2024}',r'\cite{eIDAS2_2024}')
rep(C2,r'\cite{ToIP_Stack2022, ToIP_GovMetamodel2022}',r'\cite{ToIP_Stack2022}')
rep(C2,r' Trạng thái quản trị cũng phải ở dạng máy đọc được \cite{Weigl2025}.','')
rep(C2,r'Việc vận chuyển VP có thể dùng các giao thức như OpenID for Verifiable Presentations \cite{OpenID4VP2025} hay DIDComm \cite{DIDComm2021};',r'Việc vận chuyển VP có thể dùng giao thức chuẩn như OpenID for Verifiable Presentations \cite{OpenID4VP2025};')
rep(C3,r'Web Cryptography API \cite{W3C_WebCrypto}',r'Web Cryptography API')
rep(C3,r'IndexedDB \cite{W3C_IndexedDB}',r'IndexedDB')
rep(C3,r'ngoài ý muốn, và thực thi giao dịch song song nhờ Block-STM \cite{Gelashvili2023}; trên mạng',r'ngoài ý muốn; trên mạng')
rep('source/v3/table/gap-taxonomy.tex',r' \cite{SSI_Survey2025}','')
for f in [C2,'chapters_v3/ket_luan.tex']:
    s=open(f,encoding='utf-8').read(); open(f,'w',encoding='utf-8').write(s.replace(r'\cite[tr.~13, đoạn 52]{EDPB2025}',r'\cite[đoạn 52]{EDPB2025}'))
# --- references.bib ---
B='references.bib'; s=open(B,encoding='utf-8').read()
drop=['W3C_VC2News2025','W3C_WebCrypto','W3C_IndexedDB','NIST_FIPS186_5','RFC6962','Gelashvili2023','Androulaki2018','Goldwasser1989','eIDAS2014','ToIP_GovMetamodel2022','NDAChain_VNPlus2025','Prospects_Hedd2026','SSI_Survey2025','Weigl2025','DIDComm2021']
for k in drop:
    s,c=re.subn(r'@\w+\{'+k+r',.*?\n\}\n*', '', s, flags=re.S)
    if c!=1: sys.exit('LỖI bib '+k)
def entry(k,new):
    global s; s,c=re.subn(r'@\w+\{'+k+r',.*?\n\}', lambda m:new.strip(), s, flags=re.S)
    if c!=1: sys.exit('LỖI sửa '+k)
entry('W3C_DIDResolution',r'''@misc{W3C_DIDResolution,
  author       = {Sabadello, Markus and Jordan, Dmitri and Longley, Dave and Sporny, Manu},
  title        = {{Decentralized Identifier Resolution (DID Resolution) v1.0}},
  howpublished = {W3C Candidate Recommendation Draft, 30/11/2026},
  year         = {2026},
  url          = {https://www.w3.org/TR/did-resolution-1.0/},
  note         = {Truy cập ngày 02/12/2026}
}''')
entry('DIDKey2022',r'''@misc{DIDKey2022,
  author       = {Longley, Dave and Sporny, Manu and Steele, Orie},
  title        = {{The {did:key} Method v0.9}},
  howpublished = {W3C Credentials Community Group Report},
  year         = {2025},
  url          = {https://w3c-ccg.github.io/did-key-spec/},
  note         = {Truy cập ngày 02/12/2026}
}''')
entry('DIDEthr2023',r'''@misc{DIDEthr2023,
  author       = {Nistor, Mircea},
  title        = {{ETHR DID Method Specification}},
  howpublished = {Decentralized Identity Foundation, kho mã ethr-did-resolver},
  year         = {2026},
  url          = {https://github.com/decentralized-identity/ethr-did-resolver/blob/master/doc/did-method-spec.md},
  note         = {Truy cập ngày 02/12/2026}
}''')
entry('Zaeem2021',r'''@inproceedings{Zaeem2021,
  author    = {Nokhbeh Zaeem, Razieh and Chang, Kai Chih and Huang, Teng-Chieh and Liau, David and Song, Wenting and Tyagi, Aditya and Khalil, Manah and Lamison, Michael and Pandey, Siddharth and Barber, K. Suzanne},
  title     = {{Blockchain-Based Self-Sovereign Identity: Survey, Requirements, Use-Cases, and Comparative Study}},
  booktitle = {Proceedings of the IEEE/WIC/ACM International Conference on Web Intelligence and Intelligent Agent Technology (WI-IAT '21)},
  pages     = {128--135},
  publisher = {ACM},
  year      = {2021},
  doi       = {10.1145/3486622.3493917}
}''')
entry('Merkle1987',r'''@inproceedings{Merkle1987,
  author    = {Merkle, Ralph C.},
  title     = {{A Digital Signature Based on a Conventional Encryption Function}},
  booktitle = {Advances in Cryptology -- CRYPTO '87},
  series    = {Lecture Notes in Computer Science},
  volume    = {293},
  pages     = {369--378},
  publisher = {Springer},
  year      = {1988},
  doi       = {10.1007/3-540-48184-2_32}
}''')
entry('TT65_2026',r'''@misc{TT65_2026,
  author       = {{Bộ Giáo dục và Đào tạo}},
  title        = {{Thông tư số 65/2026/TT-BGDĐT ngày 11/08/2026 quy định điều kiện, trình tự, thủ tục, thẩm quyền công nhận văn bằng do cơ sở giáo dục nước ngoài cấp}},
  howpublished = {Văn bản quy phạm pháp luật, hiệu lực từ 26/09/2026 (Điều 5 khoản 5, Điều 10); bản dịch tiếng Anh trên LuatVietnam},
  year         = {2026},
  url          = {https://english.luatvietnam.vn/circular-no-65-2026-tt-bgddt-dated-august-11-2026-of-the-ministry-of-education-and-training-prescribing-the-conditions-order-procedures-and-compet-443793-doc1.html},
  note         = {Truy cập ngày 02/12/2026}
}''')
open(B,'w',encoding='utf-8').write(s)
# kiểm: không còn trích dẫn khoá đã xoá
src=''.join(open(f,encoding='utf-8').read() for f in __import__('glob').glob('chapters_v3/*.tex')+__import__('glob').glob('source/v3/**/*.tex',recursive=True))
for k in drop:
    if k in src: sys.exit('CÒN TRÍCH '+k)
print('OK; còn', len(re.findall(r'^@(?!preamble)\w+\{',s,re.M)),'mục')
