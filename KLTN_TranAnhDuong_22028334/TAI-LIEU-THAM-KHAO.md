# Tài liệu tham khảo của khoá luận — tóm tắt và đánh giá

> Lập ngày 20/11/2026. Phạm vi: các tài liệu được trích trong **bản v2** (`main_v2.tex` → `out_v2/main_v2.bbl`, **85 mục**)
> và **bản v3** (`main_v3.tex` → `out_v3/main_v3.bbl`, **67 mục**). Không xét thư mục `tham-khao/`.
> Thứ tự và cách chia nhóm (A–G) theo đúng `references.bib`.

## Cách đọc

- **Có trong:** `v2`, `v3`, hoặc `chỉ v2` (bản v3 đã bỏ).
- **Mức cần thiết** đối với khoá luận:

  | Mức | Ý nghĩa |
  |---|---|
  | ★★★★ **Cốt lõi** | Bỏ đi thì lập luận chính bị hổng: chuẩn mà hệ thống hiện thực, hệ thống đối chứng trực tiếp, nguồn của khoảng trống nghiên cứu hay của ràng buộc pháp lý định hình thiết kế. |
  | ★★★ **Quan trọng** | Chống đỡ một lựa chọn thiết kế, một tham số, hay một số liệu cụ thể trong bài. |
  | ★★ **Bổ trợ** | Bối cảnh hoặc so sánh; giữ thì tốt, có thể gộp hay thay bằng tài liệu khác. |
  | ★ **Có thể bỏ** | Trích một lần, trùng vai trò với tài liệu khác, hoặc v3 đã bỏ mà không mất gì. |

- **(tự ghi)**: nhận xét do tôi tự suy ra, không phải nội dung tài liệu tự nêu.
- **✔ đã kiểm**: thông tin xuất bản đã được đối chiếu trên mạng ngày 20/11/2026. Mục không có dấu này được tóm tắt
  theo hiểu biết chung về tài liệu và theo cách khoá luận dùng nó, **chưa** mở lại bản gốc.

---

## ⚠️ Cần sửa trước khi nộp

Khi đối chiếu trên mạng, có **4 mục ghi sai tác giả** trong `references.bib`. Ba trong số đó vẫn còn trong bản v3.

| # | Khoá bib | Sai ở đâu | Thông tin đúng | Có trong v3? |
|---|---|---|---|---|
| 1 | `SSI_Survey2025` | Tác giả: bib ghi *Ghaffari, Gilani, Bertin, Crespi* | **Efat Fathalla, Mohamed Azab, Chunsheng Xin, Hongyi Wu**. ACM Computing Surveys **58(7)**, bài 190, tr. 1–47, 2026 (đăng trực tuyến 12/2025). Tên bài và DOI `10.1145/3785466` thì đúng. | **Có** (bảng G2) |
| 2 | `Weigl2025` | Tác giả: bib ghi *Weigl, Barbereau, Sedlmeir, Zavolokina*, tập 35, 2025 | **Daniel Richter, Jürgen Anke**. *Electronic Markets* **36**, bài 17, **2026**. Tên bài và DOI `10.1007/s12525-025-00867-8` thì đúng. Bản v2 còn viết sai tên ngay trong câu: "Weigl và cộng sự nhấn mạnh…" (`chapters_v2/c2_co_so_ly_thuyet.tex` dòng 162 và 177). | **Có** (chỉ khoá trích dẫn, câu chữ không nêu tên) |
| 3 | `SSI_Adoption2025` | Tác giả: bib ghi *Alamri, Crowley, Richardson*; sai cả số bài và DOI | **Gabriella Laatikainen, Mekhail Mustak, Nicky Hickman**. *Technology in Society* 82, bài **102859**, DOI `10.1016/j.techsoc.2025.102859` | Không (chỉ v2) |
| 4 | `DeAlwis2025` | Tên riêng tác giả đầu: bib ghi *Chamitha* | **Anju** de Alwis. Discover Education **4**, bài **57** (2025) | **Có** |

Các lỗi siêu dữ liệu khác:

| Khoá bib | Vấn đề | Đề xuất |
|---|---|---|
| `W3C_DIDResolution` | Bib ghi biên tập viên "*Jordan, Dmitri*", năm 2024. Biên tập viên thật là **Markus Sabadello, Dmitri Zagidulin**. Bản Working Draft v0.3 xuất hiện lần đầu **03/2025**. Năm 2026 tài liệu này đã lên Candidate Recommendation "DID Resolution v1". | Sửa tác giả và năm, cân nhắc trích bản CR 2026 ✔ |
| `TT164_2016` | Tên văn bản trong bib ("phí xác minh giấy tờ, tài liệu theo yêu cầu của tổ chức, cá nhân trong nước") là tên của một thông tư khác. Tên thật: *"…phí xác minh giấy tờ, tài liệu để công nhận văn bằng do cơ sở giáo dục nước ngoài cấp cho người Việt Nam"*. Ban hành 25/10/2016, sửa đổi 22/12/2022. | Sửa tên; đối chiếu lại mức phí 250.000/500.000 đ với Điều 4, kể cả bản sửa đổi 2022 ✔ |
| `Turco2026` | Tên bài và tác giả có thật (kho lưu trữ ĐH Pisa ghi năm **2027**), nhưng **không xác nhận được** DOI `10.1016/j.cosrev.2026.100840` và tạp chí *Computer Science Review*. | Mở DOI để kiểm; sửa năm/tập theo trang nhà xuất bản |
| `Prospects_Hedd2026` | Con số "**chỉ khoảng 20 % nhà tuyển dụng đối chiếu bằng cấp**" **không tìm thấy** trong tài liệu công khai của HEDD. Hai con số còn lại (hơn 2 triệu yêu cầu xác minh, hơn 300 cơ sở mạo danh) thì đúng. Con số 20 % xuất hiện ở chương 1 **và cả hai bản tóm tắt** của v3 (`front_v3/abstract_vi.tex`, `abstract_en.tex`). | Tìm nguồn gốc của con số 20 %, hoặc bỏ nó ✔ |
| (không có khoá) | Câu "37.436 hồ sơ từ 01/2017 đến 11/2023, khoảng 4,7 % không được công nhận" ở chương 1 (v2, v3) **không có trích dẫn**. Trích dẫn đứng ngay sau là `TT13_2021`, một văn bản quy phạm, không chứa thống kê. (tự ghi) | Thêm nguồn (báo cáo hay bài báo của Cục Quản lý chất lượng) |
| `Zaeem2021` | Bib thiếu 5 đồng tác giả (Song, Tyagi, Khalil, Lamison, Pandey) và số trang (128–135). Đây là bài hội nghị nên phải là `@inproceedings`. Ngoài ra, câu trong v2 nói bài này cho thấy "người dùng khó hiểu bước khởi tạo và lo mất khoá", trong khi theo tóm tắt công khai, bài là **khảo sát và so sánh 31 giải pháp theo 22 yêu cầu**, không phải nghiên cứu người dùng. (tự ghi) | Sửa bib; kiểm lại câu ở v2 trước khi dùng lại ✔ |
| `Ambati2026` | Câu "chỉ 2/47 công trình có nghiên cứu người dùng" (bảng G5 của v3) chưa đối chiếu được với bản gốc. Một bản tóm tắt nói bài khảo sát **80 nguồn học thuật và 12 hệ thống**. | Mở bản PDF để kiểm con số 2/47 |
| `ToIP_TRQP2026` | Câu "TRQP 2.0 **hoãn truy vấn uỷ quyền nhiều cấp**" là nền cho định vị đóng góp (v3: chương 2 và Kết luận) nhưng chưa được đối chiếu với điều khoản cụ thể trong bản chính thức. (tự ghi) | Trích đúng mục trong bản chính thức để hội đồng kiểm được |
| `Baldi2019`, `Saramago2021`, `Eer2022` | Đang trích bản arXiv trong khi đã có bản đăng chính thức: Baldi → DLT Workshop @ ITASEC 2020 (CEUR-WS vol. 2580); Saramago → IEEE DAPPS 2021, tr. 101–110; Eer → *Blockchain and Applications*, LNNS 595 (Springer). | Nên trích bản chính thức ✔ |
| `Blackshear2019Move` | Liên kết `developers.diem.com` đã chết vì dự án Diem đóng cửa năm 2022. (tự ghi) | Thay bằng bản lưu trữ hoặc kho GitHub của Move |
| `RFC6962` | RFC 6962 (CT v1) đã có bản kế nhiệm RFC 9162 (CT 2.0, 12/2021). (tự ghi) | Giữ cũng được; có thể ghi chú thêm RFC 9162 |
| `NDAChain2025`, `MOET_Stats2025`, `VNU_Report2026`, các QĐ/TT | Không có URL hay số văn bản cụ thể nên người đọc khó kiểm. | Thêm link vbpl.vn, chinhphu.vn hoặc bài báo chính thống |

---

## Bảng tổng hợp

Số tài liệu theo mức: ★★★★ 13 · ★★★ 27 · ★★ 29 · ★ 16.

| # | Tài liệu | Khoá | v2 | v3 | Mức |
|---|---|---|:-:|:-:|:-:|
| 1 | DID Core v1.0 | `W3C_DIDCore2022` | ✓ | ✓ | ★★★★ |
| 2 | DID v1.1 (CR) | `W3C_DID11_2026` | ✓ | | ★ |
| 3 | DID Resolution | `W3C_DIDResolution` | ✓ | ✓ | ★★ ⚠️ |
| 4 | VC Data Model 2.0 | `W3C_VCDM2025` | ✓ | ✓ | ★★★★ |
| 5 | VC Data Integrity 1.0 | `W3C_VCDataIntegrity2025` | ✓ | | ★★ |
| 6 | Securing VC using JOSE/COSE | `W3C_VCJOSECOSE2025` | ✓ | | ★ |
| 7 | Bitstring Status List 1.0 | `W3C_BitstringStatusList2025` | ✓ | ✓ | ★★★ |
| 8 | JSON-LD 1.1 | `W3C_JSONLD2020` | ✓ | | ★ |
| 9 | RDF Dataset Canonicalization | `W3C_RDFC2024` | ✓ | | ★★ |
| 10 | Web Cryptography API | `W3C_WebCrypto` | ✓ | ✓ | ★★ |
| 11 | IndexedDB 3.0 | `W3C_IndexedDB` | ✓ | ✓ | ★ |
| 12 | did:web | `DIDWeb2023` | ✓ | ✓ | ★★★ |
| 13 | did:key | `DIDKey2022` | ✓ | ✓ | ★★ |
| 14 | did:ethr | `DIDEthr2023` | ✓ | ✓ | ★★ |
| 15 | Sidetree / ION | `DIDION2021` | ✓ | ✓ | ★★ |
| 16 | RFC 9901 SD-JWT | `RFC9901` | ✓ | ✓ | ★★★ |
| 17 | SD-JWT VC | `SDJWTVC2025` | ✓ | | ★ |
| 18 | OpenID4VP | `OpenID4VP2025` | ✓ | ✓ | ★★ |
| 19 | DIDComm v2 | `DIDComm2021` | ✓ | ✓ | ★★ |
| 20 | Open Badges 3.0 | `OpenBadges2024` | ✓ | ✓ | ★★ |
| 21 | ToIP Stack | `ToIP_Stack2022` | ✓ | ✓ | ★★ |
| 22 | ToIP TRQP v2.0 | `ToIP_TRQP2026` | ✓ | ✓ | ★★★★ ⚠️ |
| 23 | ToIP Governance Metamodel | `ToIP_GovMetamodel2022` | ✓ | ✓ | ★★ |
| 24 | EBSI Issuer Trust Model v4 | `EBSI_TrustModel` | ✓ | ✓ | ★★★★ |
| 25 | EDC / European Learning Model | `EDC_ELM` | ✓ | ✓ | ★★★ |
| 26 | RFC 8032 EdDSA | `RFC8032` | ✓ | ✓ | ★★★ |
| 27 | RFC 8785 JCS | `RFC8785` | ✓ | ✓ | ★★★ |
| 28 | FIPS 202 SHA-3 | `NIST_FIPS202` | ✓ | ✓ | ★★★ |
| 29 | FIPS 186-5 DSS | `NIST_FIPS186_5` | ✓ | ✓ | ★★ |
| 30 | SP 800-38D GCM | `NIST_SP800_38D` | ✓ | ✓ | ★★ |
| 31 | SP 800-132 PBKDF | `NIST_SP800_132` | ✓ | ✓ | ★★★ |
| 32 | SP 800-63-3 | `NIST_SP800_63_3` | ✓ | | ★ |
| 33 | OWASP Password Storage | `OWASP_PasswordStorage` | ✓ | ✓ | ★★★ |
| 34 | BIP-39 | `BIP39` | ✓ | ✓ | ★★★ |
| 35 | SLIP-0010 | `SLIP0010` | ✓ | ✓ | ★★ |
| 36 | BBS Signature Scheme | `Looker_BBS2025` | ✓ | ✓ | ★★ |
| 37 | Goldwasser–Micali–Rackoff (ZK) | `Goldwasser1989` | ✓ | ✓ | ★ |
| 38 | Hevner et al. — Design Science | `Hevner2004` | ✓ | | ★★ |
| 39 | Peffers et al. — DSRM | `Peffers2007` | ✓ | | ★★ |
| 40 | Mühle et al. — SSI components | `Muhle2018` | ✓ | ✓ | ★★★ |
| 41 | Schardong & Custódio — SSI review | `Schardong2022` | ✓ | ✓ | ★★★ |
| 42 | Sedlmeir et al. — Digital IDs & VCs | `Sedlmeir2021` | ✓ | ✓ | ★★★ |
| 43 | EduCTX | `Turkanovic2018` | ✓ | ✓ | ★★★ |
| 44 | De Alwis et al. — governance SLR | `DeAlwis2025` | ✓ | ✓ | ★★★★ ⚠️ |
| 45 | Block-STM | `Gelashvili2023` | ✓ | ✓ | ★ |
| 46 | Move language | `Blackshear2019Move` | ✓ | ✓ | ★★ |
| 47 | Hyperledger Fabric | `Androulaki2018` | ✓ | ✓ | ★★ |
| 48 | IPFS | `Benet2014` | ✓ | ✓ | ★★★ |
| 49 | Preukschat & Reed — SSI (sách) | `Preukschat2021` | ✓ | ✓ | ★★★ |
| 50 | Windley — Learning Digital Identity | `Windley2023` | ✓ | | ★ |
| 51 | Ezell & Bear — Degree Mills | `EzellBear2012` | ✓ | | ★ |
| 52 | Allen — Path to SSI | `Allen2016` | ✓ | ✓ | ★★★ |
| 53 | Cavoukian — Privacy by Design | `Cavoukian2009` | ✓ | | ★ |
| 54 | Grech & Camilleri — Blockchain in Education (JRC) | `Grech2017` | ✓ | | ★★ |
| 55 | Blockcerts | `Blockcerts2016` | ✓ | ✓ | ★★★★ |
| 56 | Aptos whitepaper | `Aptos2022` | ✓ | | ★ |
| 57 | Movement Network docs | `Movement2024` | ✓ | ✓ | ★★★ |
| 58 | eIDAS (910/2014) | `eIDAS2014` | ✓ | ✓ | ★★ |
| 59 | eIDAS 2 (2024/1183) | `eIDAS2_2024` | ✓ | ✓ | ★★ |
| 60 | NDAChain / NDA DID | `NDAChain2025` | ✓ | ✓ | ★★★ |
| 61 | Prospects HEDD | `Prospects_Hedd2026` | ✓ | ✓ | ★★★ ⚠️ |
| 62 | QĐ 749/QĐ-TTg | `QD749_2020` | ✓ | | ★ |
| 63 | QĐ 131/QĐ-TTg | `QD131_2022` | ✓ | | ★ |
| 64 | QĐ 452/QĐ-TTg | `QD452_2025` | ✓ | | ★ |
| 65 | TT 13/2021/TT-BGDĐT | `TT13_2021` | ✓ | ✓ | ★★★ |
| 66 | TT 10/2026/TT-BGDĐT | `TT10_2026` | ✓ | ✓ | ★★★★ |
| 67 | TT 164/2016/TT-BTC | `TT164_2016` | ✓ | ✓ | ★★ ⚠️ |
| 68 | Luật Giao dịch điện tử 2023 | `LuatGDDT2023` | ✓ | ✓ | ★★★ |
| 69 | Luật Bảo vệ dữ liệu cá nhân 2025 | `LuatBVDLCN2025` | ✓ | ✓ | ★★★★ |
| 70 | Thống kê GDĐH của Bộ GD&ĐT | `MOET_Stats2025` | ✓ | ✓ | ★★ |
| 71 | Báo cáo ĐHQGHN | `VNU_Report2026` | ✓ | ✓ | ★★★ |
| 72 | Krul et al. — SoK Trusting SSI | `Krul2024` | ✓ | ✓ | ★★★★ |
| 73 | Ambati et al. — SoK SSDI | `Ambati2026` | ✓ | ✓ | ★★★★ ⚠️ |
| 74 | Turco et al. — trust models survey | `Turco2026` | ✓ | ✓ | ★★★ ⚠️ |
| 75 | De Salve et al. — multi-layer trust | `DeSalve2023` | ✓ | ✓ | ★★★ |
| 76 | Eer et al. — bottom-up trust registry | `Eer2022` | ✓ | ✓ | ★★★ |
| 77 | Richter & Anke — SSI framework (bib ghi "Weigl") | `Weigl2025` | ✓ | ✓ | ★★ ⚠️ |
| 78 | Laatikainen et al. — SSI adoption (bib ghi "Alamri") | `SSI_Adoption2025` | ✓ | | ★ ⚠️ |
| 79 | Fathalla et al. — SSI survey (bib ghi "Ghaffari") | `SSI_Survey2025` | ✓ | ✓ | ★★ ⚠️ |
| 80 | Zaeem et al. — SSI survey | `Zaeem2021` | ✓ | ✓ | ★★ ⚠️ |
| 81 | Baldi et al. — Blockcerts attack | `Baldi2019` | ✓ | ✓ | ★★★★ |
| 82 | Zonneveld et al. — Block.co attack | `Zonneveld2026` | ✓ | ✓ | ★★★★ |
| 83 | Saramago et al. — verifiable diplomas | `Saramago2021` | ✓ | ✓ | ★★★ |
| 84 | EDPB Guidelines 02/2025 | `EDPB2025` | ✓ | ✓ | ★★★★ |
| 85 | RFC 6962 Certificate Transparency | `RFC6962` | ✓ | ✓ | ★★ |

---

## (A) Đặc tả và tiêu chuẩn kỹ thuật

### 1. Decentralized Identifiers (DIDs) v1.0 — ★★★★
- **Khoá:** `W3C_DIDCore2022` · W3C Recommendation, 07/2022 · **Có trong:** v2, v3
- **Link:** https://www.w3.org/TR/did-core/
- **Tóm tắt:** Định nghĩa cú pháp `did:<method>:<id>`, mô hình dữ liệu DID Document (khoá công khai, `verificationMethod`, `authentication`, `service`), khái niệm phương thức DID, và yêu cầu về bảo mật, quyền riêng tư. Đặc tả không quy định phương thức cụ thể nào.
- **Đóng góp:** Lần đầu có một chuẩn cho định danh không phụ thuộc cơ quan đăng ký tập trung; bên kiểm soát định danh là người giữ khoá.
- **Hạn chế:** Khả năng liên thông phụ thuộc vào từng phương thức, và hiện có hàng trăm phương thức. Quá trình lên Recommendation từng gặp phản đối chính thức vì lo ngại về sự phân mảnh đó (tự ghi).
- **Trong KLTN:** Nền của toàn bộ phần định danh, `did:vnu`, và bảng yêu cầu phi chức năng.
- **Lý do mức:** Hệ thống hiện thực trực tiếp chuẩn này.

### 2. Decentralized Identifiers (DIDs) v1.1 — ★
- **Khoá:** `W3C_DID11_2026` · W3C Candidate Recommendation Snapshot, 05/03/2026 ✔ · **Có trong:** chỉ v2
- **Link:** https://www.w3.org/TR/2026/CR-did-1.1-20260305
- **Tóm tắt:** Bản chỉnh sửa và làm rõ của v1.0, không đổi cấu trúc. Muốn rời giai đoạn CR thì đặc tả DID Resolution cũng phải đạt tiêu chí của nó.
- **Trong KLTN:** v2 chỉ nhắc rằng v1.1 đang ở giai đoạn CR.
- **Lý do mức:** Không ảnh hưởng tới thiết kế; v3 bỏ là hợp lý.

### 3. Decentralized Identifier Resolution (DID Resolution) — ★★ ⚠️
- **Khoá:** `W3C_DIDResolution` · W3C Working Draft v0.3 (từ 03/2025); năm 2026 có CR "DID Resolution v1" ✔ · **Có trong:** v2, v3
- **Link:** https://www.w3.org/TR/did-resolution/
- **Tóm tắt:** Định nghĩa hàm `resolve(did, options)` trả về DID Document kèm siêu dữ liệu phân giải và siêu dữ liệu tài liệu. Đặc tả cũng quy định cách giải tham chiếu (dereference) DID URL và bộ mã lỗi chuẩn.
- **Hạn chế:** Phương thức `did:vnu` chưa đăng ký nên bộ phân giải phổ dụng (Universal Resolver) không phân giải được (tự ghi).
- **Trong KLTN:** Định nghĩa thuật ngữ "phân giải" ở chương 2.
- **⚠️ Cần sửa:** tác giả (Sabadello, **Zagidulin**) và năm (2025). Xem bảng sửa lỗi ở đầu tệp.

### 4. Verifiable Credentials Data Model v2.0 — ★★★★
- **Khoá:** `W3C_VCDM2025` · W3C Recommendation, 05/2025 · **Có trong:** v2, v3
- **Link:** https://www.w3.org/TR/vc-data-model-2.0/
- **Tóm tắt:** Mô hình ba bên issuer–holder–verifier; cấu trúc VC/VP; `@context`, `validFrom`/`validUntil`, `credentialStatus`, `credentialSchema`. Bản 2.0 tách phần "bảo đảm" (Data Integrity hoặc JOSE/COSE) ra khỏi mô hình dữ liệu.
- **Đóng góp:** Định dạng chung cho chứng thực có thể xác minh, dùng được cho nhiều ngành.
- **Hạn chế:** Đặc tả để việc "tin issuer nào" cho bên xác minh tự quyết; sổ đăng ký tin cậy nằm ngoài phạm vi. Đây chính là khoảng trống khoá luận nhắm tới (tự ghi).
- **Trong KLTN:** Định nghĩa VC và VP, ba thuộc tính của văn bằng số. Bản thử nghiệm dùng `@context` v1.1 và không có `credentialStatus`; cả hai đều được ghi là điểm chưa tuân thủ chuẩn.
- **Lý do mức:** Chuẩn dữ liệu cốt lõi của hệ thống.

### 5. Verifiable Credential Data Integrity v1.0 — ★★
- **Khoá:** `W3C_VCDataIntegrity2025` · W3C Recommendation, 05/2025 · **Có trong:** chỉ v2
- **Link:** https://www.w3.org/TR/vc-data-integrity/
- **Tóm tắt:** Bằng chứng nhúng (thuộc tính `proof`) và khái niệm *cryptosuite*. Quy trình gồm chuẩn hoá, băm, rồi ký.
- **Gợi ý (tự ghi):** Có cryptosuite `eddsa-jcs-2022` (Ed25519 + JCS) trùng gần như hoàn toàn với cách hệ thống đang làm. Nhắc đến nó sẽ cho thấy đường chuyển sang tuân thủ chuẩn rất ngắn.
- **Trong KLTN:** v2 dùng để phân biệt bằng chứng nhúng với bằng chứng bao bọc, và ghi điểm chưa tuân thủ "bằng chứng lưu tách rời".
- **Lý do mức:** Nên đưa lại nếu v3 có đoạn "điểm chưa tuân thủ chuẩn".

### 6. Securing Verifiable Credentials using JOSE and COSE — ★
- **Khoá:** `W3C_VCJOSECOSE2025` · W3C Recommendation, 05/2025 · **Có trong:** chỉ v2
- **Link:** https://www.w3.org/TR/vc-jose-cose/
- **Tóm tắt:** Bảo đảm VC bằng cách bao bọc trong JWS/JWT hoặc COSE, có kiểu phương tiện riêng.
- **Trong KLTN:** Chỉ nhắc như phương án thứ hai bên cạnh Data Integrity.

### 7. Bitstring Status List v1.0 — ★★★
- **Khoá:** `W3C_BitstringStatusList2025` · W3C Recommendation, 05/2025 · **Có trong:** v2, v3
- **Link:** https://www.w3.org/TR/vc-bitstring-status-list/
- **Tóm tắt:** Issuer công bố một chuỗi bit nén (tối thiểu 131.072 vị trí) dưới dạng một VC. Mỗi VC trỏ tới một vị trí trong chuỗi; `statusPurpose` có thể là revocation, suspension hoặc message. Quyền riêng tư dựa vào "đám đông": bên kiểm tra tải cả danh sách nên issuer không biết VC nào đang được kiểm.
- **Hạn chế:** Danh sách do chính issuer lưu giữ, nên issuer phải sẵn sàng phục vụ; danh sách cũng không biểu diễn được thẩm quyền của issuer (tự ghi).
- **Trong KLTN:** Một trong ba họ cơ chế trạng thái được so sánh trong bảng; hệ thống chọn bản ghi trên chuỗi, và đây được ghi là điểm chưa tuân thủ.
- **Lý do mức:** Là phương án thay thế mà hội đồng dễ hỏi tới.

### 8. JSON-LD 1.1 — ★
- **Khoá:** `W3C_JSONLD2020` · W3C Recommendation, 07/2020 · **Có trong:** chỉ v2
- **Link:** https://www.w3.org/TR/json-ld11/
- **Tóm tắt:** JSON cho dữ liệu liên kết; `@context` ánh xạ thuật ngữ sang IRI; các phép expansion, compaction và framing.
- **Hạn chế:** Phức tạp; nạp context từ xa là một bề mặt tấn công (tự ghi).
- **Trong KLTN:** v2 lý giải vì sao chọn JSON-LD. Hệ thống thực tế chuẩn hoá bằng JCS chứ không theo JSON-LD.

### 9. RDF Dataset Canonicalization (RDFC-1.0) — ★★
- **Khoá:** `W3C_RDFC2024` · W3C Recommendation, 05/2024 · **Có trong:** chỉ v2
- **Link:** https://www.w3.org/TR/rdf-canon/
- **Tóm tắt:** Thuật toán gán nhãn tất định cho các nút trống, tạo N-Quads chuẩn tắc. Kết quả tương đương về ngữ nghĩa, khác với JCS chỉ tương đương về cú pháp.
- **Hạn chế:** Trường hợp xấu tốn nhiều tính toán (có giới hạn chống "đồ thị độc"); bắt buộc xử lý JSON-LD đầy đủ.
- **Trong KLTN:** Đối chiếu RDFC với JCS; v2 nêu "chuẩn hoá bằng JSON thay vì RDF" như một điểm chưa tuân thủ.

### 10. Web Cryptography API — ★★
- **Khoá:** `W3C_WebCrypto` · W3C Recommendation, 2017 · **Có trong:** v2, v3
- **Link:** https://www.w3.org/TR/WebCryptoAPI/
- **Tóm tắt:** API `SubtleCrypto` của trình duyệt: sinh khoá, ký, mã hoá AES-GCM, dẫn xuất khoá PBKDF2, khoá không trích xuất được. Chỉ chạy trong ngữ cảnh an toàn (HTTPS).
- **Hạn chế:** Ed25519 mới được các trình duyệt hỗ trợ gần đây và chưa có trong bản Recommendation 2017; đó là lý do dự án phải dùng thêm `@noble` (tự ghi).
- **Trong KLTN:** Ví sinh khoá, mã hoá và ký hoàn toàn trên máy khách.

### 11. Indexed Database API 3.0 — ★
- **Khoá:** `W3C_IndexedDB` · W3C Working Draft · **Có trong:** v2, v3
- **Link:** https://www.w3.org/TR/IndexedDB/
- **Tóm tắt:** Kho khoá–giá trị có giao dịch trong trình duyệt, bất đồng bộ, cô lập theo origin.
- **Hạn chế:** Trình duyệt có thể tự xoá dữ liệu; mã độc XSS cùng origin đọc được kho. Đó là lý do khoá phải được mã hoá trước khi lưu (tự ghi).
- **Trong KLTN:** Nơi lưu bản mã của khoá ví.

### 12. did:web Method Specification — ★★★
- **Khoá:** `DIDWeb2023` · W3C CCG Report · **Có trong:** v2, v3
- **Link:** https://w3c-ccg.github.io/did-method-web/
- **Tóm tắt:** DID phân giải thành `https://<tên miền>/.well-known/did.json`; dựa vào DNS và TLS.
- **Đóng góp:** Rất dễ triển khai cho tổ chức đã có tên miền; Microsoft Entra Verified ID và nhiều hệ thống khác dùng phương thức này.
- **Hạn chế:** Chủ tên miền hoặc bên lưu trữ sửa được DID Document mà không để lại lịch sử; mất tên miền là mất định danh.
- **Trong KLTN:** Bảng so sánh phương thức DID, dùng để lý giải vì sao cần `did:vnu`.
- **Lý do mức:** Một trường đại học tự nhiên sẽ nghĩ tới `did:web` trước, nên hội đồng dễ hỏi "sao không dùng did:web" (tự ghi).

### 13. The did:key Method v0.7 — ★★
- **Khoá:** `DIDKey2022` · W3C CCG Report · **Có trong:** v2, v3
- **Link:** https://w3c-ccg.github.io/did-key-spec/
- **Tóm tắt:** DID mã hoá trực tiếp khoá công khai (multicodec + multibase); DID Document được sinh tất định từ khoá, không cần sổ đăng ký.
- **Hạn chế:** Không xoay khoá, không vô hiệu hoá được.
- **Trong KLTN:** Bảng so sánh phương thức DID.

### 14. did:ethr Method Specification — ★★
- **Khoá:** `DIDEthr2023` · DIF · **Có trong:** v2, v3
- **Link:** https://github.com/decentralized-identity/ethr-did-resolver
- **Tóm tắt:** Định danh là địa chỉ Ethereum; thay đổi được ghi qua sự kiện của hợp đồng ERC-1056; DID Document dựng lại từ nhật ký sự kiện.
- **Hạn chế:** Phụ thuộc phí gas và hệ sinh thái Ethereum; phân giải phải quét nhật ký.
- **Trong KLTN:** Bảng so sánh phương thức DID. Đây là phương án "DID trên hợp đồng" gần với `did:vnu` nhất (tự ghi).

### 15. Sidetree Protocol và mạng ION — ★★
- **Khoá:** `DIDION2021` · DIF Ratified Specification · **Có trong:** v2, v3
- **Link:** https://identity.foundation/sidetree/spec/
- **Tóm tắt:** Giao thức lớp 2: gom lô các thao tác DID thành tệp trên IPFS rồi neo vào Bitcoin; dùng cơ chế commit–reveal cho thao tác khoá.
- **Hạn chế:** Độ trễ cao, chạy nút tốn kém. Microsoft đã ngừng ưu tiên ION, chuyển Entra Verified ID sang `did:web` (tự ghi).
- **Trong KLTN:** Bảng so sánh phương thức DID.

### 16. RFC 9901: Selective Disclosure for JSON Web Tokens (SD-JWT) — ★★★
- **Khoá:** `RFC9901` · IETF Proposed Standard, 19/11/2025 ✔ · **Có trong:** v2, v3
- **Link:** https://www.rfc-editor.org/rfc/rfc9901
- **Tóm tắt:** Mỗi trường được băm kèm **một muối riêng** và để ngoài phần đã ký; holder chọn tiết lộ những trường nào. Có thêm Key Binding JWT để ràng buộc bản trình bày với khoá của holder.
- **Hạn chế:** Không bảo đảm tính không liên kết được: cùng một chữ ký xuất hiện qua nhiều lần trình bày, trừ khi cấp theo lô (tự ghi).
- **Trong KLTN:** Mức 2 của tiết lộ chọn lọc. **Thí nghiệm B** dựa vào nó để giải thích vì sao băm không muối để lộ trường bị ẩn. Hướng phát triển.
- **Lý do mức:** Trực tiếp chống đỡ một phát hiện thực nghiệm của bài.

### 17. SD-JWT-based Verifiable Credentials (SD-JWT VC) — ★
- **Khoá:** `SDJWTVC2025` · IETF Internet-Draft · **Có trong:** chỉ v2
- **Link:** https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/
- **Tóm tắt:** Hồ sơ VC trên SD-JWT (`vct`, `iss`, `status`, type metadata); là định dạng chính của Ví Định danh số Châu Âu (EUDI Wallet).
- **Hạn chế:** Không theo mô hình W3C VCDM, nên hiện có hai hệ sinh thái VC song song (tự ghi).

### 18. OpenID for Verifiable Presentations (OpenID4VP) — ★★
- **Khoá:** `OpenID4VP2025` · OpenID Foundation, bản 1.0 năm 2025 · **Có trong:** v2, v3
- **Link:** https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
- **Tóm tắt:** Giao thức xây trên OAuth 2.0: bên xác minh gửi yêu cầu mô tả thuộc tính cần xem (bản 1.0 dùng ngôn ngữ truy vấn DCQL), ví dựng bản trình bày rồi gửi lại.
- **Trong KLTN:** Phương án chuẩn cho việc vận chuyển VP; khoá luận chọn liên kết chia sẻ có thời hạn để giảm độ phức tạp.

### 19. DIDComm Messaging v2.0 — ★★
- **Khoá:** `DIDComm2021` · DIF · **Có trong:** v2, v3
- **Link:** https://identity.foundation/didcomm-messaging/spec/
- **Tóm tắt:** Thông điệp mã hoá giữa hai tác nhân có DID; độc lập với tầng vận chuyển; có cơ chế định tuyến qua mediator.
- **Hạn chế:** Phức tạp, mức áp dụng còn hạn chế (tự ghi).
- **⚠️ Nên kiểm:** danh sách tác giả trong bib. Theo trí nhớ, biên tập viên của bản v2 là Sam Curran, Tobias Looker, Oliver Terbu (tự ghi, chưa kiểm trên mạng).

### 20. Open Badges Specification v3.0 — ★★
- **Khoá:** `OpenBadges2024` · 1EdTech, 05/2024 · **Có trong:** v2, v3
- **Link:** https://www.imsglobal.org/spec/ob/v3p0/
- **Tóm tắt:** Huy hiệu học tập biểu diễn dưới dạng W3C VC (`OpenBadgeCredential`, `Achievement`, hồ sơ issuer).
- **Hạn chế:** Không có khung quản trị thống nhất; giá trị huy hiệu dựa vào uy tín của bên cấp.
- **Trong KLTN:** Một dòng trong bảng khảo sát ba tầng niềm tin.

### 21. Evolution of the ToIP Stack — ★★
- **Khoá:** `ToIP_Stack2022` · Trust over IP Foundation, v1.0, 11/2022 · **Có trong:** v2, v3
- **Link:** https://trustoverip.org/permalink/Evolution-of-the-ToIP-Stack-V1.0-2022-11-14.pdf
- **Tóm tắt:** Kiến trúc "ngăn xếp kép" gồm bốn tầng công nghệ và một ngăn xếp quản trị song song; bản 2022 đưa Trust Spanning Protocol vào tầng 2.
- **Hạn chế:** Chỉ là kiến trúc tham chiếu, không có mô hình triển khai cho giáo dục.
- **Trong KLTN:** Khảo sát; Krul 2024 (mục 72) rút ba mô hình niềm tin từ kiến trúc này.

### 22. Trust Registry Query Protocol (TRQP) v2.0 — ★★★★ ⚠️
- **Khoá:** `ToIP_TRQP2026` · ToIP Approved Deliverable, bản lưu trữ 23/04/2026, DOI 10.5281/zenodo.18789010 ✔ · **Có trong:** v2, v3
- **Link:** https://trustoverip.org/wp-content/uploads/TRQPv2.0-Archival-PDF-2026.04.23.pdf
- **Tóm tắt:** Giao thức **chỉ đọc** để truy vấn sổ đăng ký tin cậy, hình dung như DNS cho niềm tin số. Có hai loại truy vấn chuẩn; loại *authorization* hỏi "thực thể X có được thẩm quyền Y cho phép làm hành động A trên tài nguyên R không". Lõi tách khỏi tầng vận chuyển; ràng buộc đầu tiên là HTTPS.
- **Hạn chế:** Theo khoá luận, đặc tả hoãn truy vấn uỷ quyền nhiều cấp sang phiên bản sau.
- **Trong KLTN:** Khoảng trống **G1**; câu định vị đóng góp chính ở chương 2 và Kết luận: "đây là loại truy vấn mà đặc tả còn hoãn".
- **⚠️ Cần làm:** trích đúng mục trong bản chính thức có nói về việc hoãn này, vì toàn bộ định vị đóng góp dựa vào đó (tự ghi).

### 23. ToIP Governance Architecture Specification và Governance Metamodel — ★★
- **Khoá:** `ToIP_GovMetamodel2022` · ToIP, 2022 · **Có trong:** v2, v3
- **Link:** https://trustoverip.org/our-work/specifications/
- **Tóm tắt:** Khuôn mẫu cho một khung quản trị: tài liệu chính cùng các tài liệu được kiểm soát (thuật ngữ, đánh giá rủi ro, quy tắc quản trị, quy tắc kỹ thuật, thoả thuận pháp lý…).
- **Hạn chế:** Quy tắc nằm trên văn bản, không được máy thi hành. Khoá luận đi tiếp bước này bằng cách để hợp đồng thi hành quy tắc (tự ghi).

### 24. EBSI Verifiable Credentials Framework — Issuer Trust Model v4 — ★★★★
- **Khoá:** `EBSI_TrustModel` · European Commission, 2024 · **Có trong:** v2, v3
- **Link:** https://hub.ebsi.eu/vc-framework/trust-model/issuer-trust-model-v4
- **Tóm tắt:** Chuỗi công nhận phân cấp Root TAO → TAO (Trusted Accreditation Organisation) → Trusted Issuer. Quyền được cấp bằng chính các VC công nhận, giới hạn theo loại chứng thực; Trusted Issuers Registry nằm trên sổ cái EBSI.
- **Đóng góp:** Hệ thống triển khai thật gần nhất có đủ ba tầng niềm tin. Khoá luận kế thừa hai nguyên tắc của nó: sổ cái ghi nhận quyết định chứ không tạo ra quyết định, và bên xác minh tự chọn gốc niềm tin.
- **Hạn chế:** Phụ thuộc hạ tầng cấp phép và khung pháp lý eIDAS của EU.
- **Lưu ý (tự ghi):** Chuỗi TAO → TI của EBSI **cũng là uỷ quyền nhiều cấp có giới hạn phạm vi**. Hội đồng dễ hỏi điểm mới so với EBSI, nên cần nói rõ khác biệt: ràng buộc "tập con, không vượt hạn, không truyền tiếp" do hợp đồng thi hành trên chuỗi công khai, cùng các nguyên tắc về thu hồi.

### 25. European Digital Credentials for Learning và European Learning Model — ★★★
- **Khoá:** `EDC_ELM` · European Commission (Europass), 2023 · **Có trong:** v2, v3
- **Link:** https://europass.europa.eu/en/european-digital-credentials-learning
- **Tóm tắt:** Hạ tầng miễn phí của EU để cấp văn bằng số chống giả, ký bằng con dấu điện tử theo eIDAS; dữ liệu theo ontology ELM, nay đã tương thích VC.
- **Hạn chế:** Dựa vào con dấu điện tử đủ điều kiện và hạ tầng tập trung của EU (tự ghi).
- **Trong KLTN:** Cặp EDC/EBSI là đối chứng "đủ ba tầng" trong bảng khảo sát.

---

## (B) Tiêu chuẩn mật mã và hướng dẫn an toàn

### 26. RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA) — ★★★
- **Khoá:** `RFC8032` · IETF, 01/2017 · **Có trong:** v2, v3
- **Link:** https://www.rfc-editor.org/rfc/rfc8032
- **Tóm tắt:** Đặc tả Ed25519 và Ed448: nonce tất định, có bộ véc-tơ kiểm thử.
- **Trong KLTN:** Lược đồ chữ ký của ví và của giao dịch trên chuỗi Move; một cặp khoá dùng cho cả hai việc.

### 27. RFC 8785: JSON Canonicalization Scheme (JCS) — ★★★
- **Khoá:** `RFC8785` · IETF, 06/2020 · **Có trong:** v2, v3
- **Link:** https://www.rfc-editor.org/rfc/rfc8785
- **Tóm tắt:** JSON chuẩn tắc: tập con I-JSON, số theo cách tuần tự hoá của ECMAScript, khoá sắp theo đơn vị mã UTF-16, không khoảng trắng.
- **Hạn chế:** Không chuẩn hoá Unicode, nên hai chuỗi trông giống nhau vẫn ra hai dãy byte khác nhau. Khoá luận đã ghi điều này ở phần hạn chế.
- **Trong KLTN:** Bất biến "tuần tự hoá tất định" mà cả ba nơi (hai backend và giao diện) phải giữ giống nhau. Khoá luận viết "theo nguyên tắc của JCS"; cách diễn đạt này đúng mực vì bản cài đặt sắp khoá và bỏ khoảng trắng nhưng chưa chắc đã theo đúng quy tắc định dạng số của JCS (tự ghi).

### 28. FIPS PUB 202: SHA-3 Standard — ★★★
- **Khoá:** `NIST_FIPS202` · NIST, 08/2015 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.6028/NIST.FIPS.202
- **Tóm tắt:** Họ hàm băm Keccak: SHA3-224/256/384/512, SHAKE128/256.
- **Trong KLTN:** Băm `contentHash` bằng SHA3-256. Thư viện chuẩn của Move có sẵn `sha3_256`, nên trên chuỗi cũng tính lại được (tự ghi).

### 29. FIPS PUB 186-5: Digital Signature Standard — ★★
- **Khoá:** `NIST_FIPS186_5` · NIST, 02/2023 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.6028/NIST.FIPS.186-5
- **Tóm tắt:** Bản 186-5 đưa EdDSA (Ed25519, Ed448) vào tiêu chuẩn và bỏ DSA khỏi việc tạo chữ ký mới.
- **Trong KLTN:** Chứng minh Ed25519 là lược đồ đã được chuẩn hoá chính thức.

### 30. NIST SP 800-38D: Galois/Counter Mode (GCM) — ★★
- **Khoá:** `NIST_SP800_38D` · NIST, 11/2007 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.6028/NIST.SP.800-38D
- **Tóm tắt:** Chế độ mã hoá có xác thực AES-GCM. IV 96 bit không được lặp lại với cùng khoá; nếu dùng IV ngẫu nhiên thì có giới hạn số lần gọi.
- **Trong KLTN:** Mã hoá khoá riêng tại thiết bị và mã hoá phong bì văn bằng.

### 31. NIST SP 800-132: Password-Based Key Derivation — ★★★
- **Khoá:** `NIST_SP800_132` · NIST, 12/2010 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.6028/NIST.SP.800-132
- **Tóm tắt:** PBKDF2: muối tối thiểu 128 bit, số vòng lặp càng lớn càng tốt (mức tối thiểu năm 2010 là 1.000).
- **Hạn chế:** Đã cũ; ngày nay hàm "tốn bộ nhớ" như Argon2id được ưu tiên hơn. Hệ thống dùng PBKDF2 vì WebCrypto hỗ trợ sẵn (tự ghi).
- **Trong KLTN:** Dẫn xuất khoá mã hoá ví; thí nghiệm đo chi phí 600.000 vòng ở phía người dùng và phía kẻ tấn công.

### 32. NIST SP 800-63-3: Digital Identity Guidelines — ★
- **Khoá:** `NIST_SP800_63_3` · NIST, 2017 · **Có trong:** chỉ v2
- **Link:** https://doi.org/10.6028/NIST.SP.800-63-3
- **Tóm tắt:** Định nghĩa danh tính số; các mức đảm bảo IAL, AAL, FAL.
- **Ghi chú (tự ghi, nên kiểm):** đã có SP 800-63-4 (2025). Nếu đưa lại thì trích bản mới.

### 33. OWASP Password Storage Cheat Sheet — ★★★
- **Khoá:** `OWASP_PasswordStorage` · OWASP · **Có trong:** v2, v3
- **Link:** https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- **Tóm tắt:** Thứ tự khuyến nghị: Argon2id → scrypt → bcrypt → PBKDF2-HMAC-SHA256 với **600.000 vòng** (khi cần tuân thủ FIPS).
- **Trong KLTN:** Nguồn trực tiếp của tham số 600.000 vòng.
- **Lý do mức:** Tham số bảo mật cụ thể cần có nguồn.

### 34. BIP-39: Mnemonic Code for Generating Deterministic Keys — ★★★
- **Khoá:** `BIP39` · Bitcoin Improvement Proposal, 2013 · **Có trong:** v2, v3
- **Link:** https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
- **Tóm tắt:** 128–256 bit entropy cộng checksum, ánh xạ thành 12–24 từ trong danh sách 2.048 từ. Hạt giống được dẫn xuất bằng PBKDF2-HMAC-SHA512 với 2.048 vòng.
- **Hạn chế:** Ai có cụm từ là có toàn quyền với ví; dễ bị lừa lấy mất (tự ghi).
- **Trong KLTN:** Đăng nhập trên thiết bị khác và khôi phục ví.

### 35. SLIP-0010: Universal Private Key Derivation — ★★
- **Khoá:** `SLIP0010` · SatoshiLabs, 2016 · **Có trong:** v2, v3
- **Link:** https://github.com/satoshilabs/slips/blob/master/slip-0010.md
- **Tóm tắt:** Mở rộng BIP-32 cho ed25519 (chỉ cho phép dẫn xuất hardened).
- **Trong KLTN:** Đường dẫn `m/44'/637'/0'/0'/0'`, tương thích ví Aptos/Petra.

### 36. The BBS Signature Scheme — ★★
- **Khoá:** `Looker_BBS2025` · IETF CFRG Internet-Draft · **Có trong:** v2, v3
- **Link:** https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/
- **Tóm tắt:** Chữ ký nhiều thông điệp trên đường cong ghép cặp BLS12-381; tiết lộ chọn lọc kèm bằng chứng không liên kết được.
- **Hạn chế:** Chưa thành RFC; đường cong ghép cặp chưa có trong FIPS; không kháng lượng tử (tự ghi).
- **Trong KLTN:** Phương án thứ hai cho tiết lộ chọn lọc mức thuộc tính; hướng phát triển.

---

## (C) Công trình học thuật

### 37. The Knowledge Complexity of Interactive Proof Systems — ★
- **Khoá:** `Goldwasser1989` · *SIAM J. Computing* 18(1), 1989 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.1137/0218012
- **Tóm tắt:** Đưa ra khái niệm hệ chứng minh tương tác và chứng minh không tiết lộ thông tin (zero-knowledge).
- **Trong KLTN:** Mức 3 của tiết lộ chọn lọc; khoá luận chỉ nhắc tên, không dùng.
- **Lý do mức:** Mang tính kinh điển, nhưng một câu nhắc thì có thể bỏ.

### 38. Design Science in Information Systems Research — ★★
- **Khoá:** `Hevner2004` · *MIS Quarterly* 28(1):75–105 · **Có trong:** chỉ v2
- **Link:** https://doi.org/10.2307/25148625
- **Tóm tắt:** Nghiên cứu khoa học thiết kế: tri thức hình thành qua việc dựng và đánh giá hiện vật; bảy nguyên tắc (hiện vật, tính liên quan, đánh giá, đóng góp, tính chặt chẽ, thiết kế như quá trình tìm kiếm, truyền đạt).
- **Trong KLTN:** Mục "Phương pháp nghiên cứu" của v2.
- **Lý do mức:** Nếu v3 có mục phương pháp nghiên cứu thì nên đưa lại; hội đồng thường hỏi về phương pháp luận (tự ghi).

### 39. A Design Science Research Methodology for Information Systems Research — ★★
- **Khoá:** `Peffers2007` · *J. Management Information Systems* 24(3):45–77 · **Có trong:** chỉ v2
- **Link:** https://doi.org/10.2753/MIS0742-1222240302
- **Tóm tắt:** Quy trình DSRM sáu bước: xác định vấn đề → mục tiêu → thiết kế → trình diễn → đánh giá → truyền đạt.
- **Trong KLTN:** v2 ánh xạ sáu bước này sang các chương. Lý do mức giống mục 38.

### 40. A survey on essential components of a self-sovereign identity — ★★★
- **Khoá:** `Muhle2018` · *Computer Science Review* 30:80–86 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.1016/j.cosrev.2018.10.002
- **Tóm tắt:** Phân tích các thành phần cốt lõi của SSI (định danh, xác thực, tuyên bố khả kiểm, chứng thực, thu hồi) và quá trình tiến hoá từ mô hình tập trung, liên kết, hướng người dùng tới SSI.
- **Hạn chế:** Viết năm 2018, trước khi có chuẩn VC 1.0 (tự ghi).
- **Trong KLTN:** Phân loại các mô hình quản lý định danh ở chương 2.

### 41. Self-Sovereign Identity: A Systematic Review, Mapping and Taxonomy — ★★★
- **Khoá:** `Schardong2022` · *Sensors* 22(15):5641 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.3390/s22155641
- **Tóm tắt:** Tổng quan hệ thống và lập bản đồ tài liệu SSI, đề xuất phân loại; không giới hạn ở SSI trên blockchain. Ghi nhận các vấn đề mở như khôi phục khoá, thiết lập niềm tin và tính khả dụng.
- **Trong KLTN:** Cùng Sedlmeir 2021, là nguồn của nhận định "thiết lập niềm tin ở mức hệ sinh thái là vấn đề ít được giải quyết nhất" (khoảng trống ở chương 1).

### 42. Digital Identities and Verifiable Credentials — ★★★
- **Khoá:** `Sedlmeir2021` · *Business & Information Systems Engineering* 63(5):603–613 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.1007/s12599-021-00722-y
- **Tóm tắt:** Bài định nghĩa khái niệm (catchword) về danh tính số, VC, ví và SSI; bàn về khung tin cậy, quản trị và rào cản áp dụng.
- **Trong KLTN:** Ba thuộc tính của văn bằng số đáng tin; khoảng trống về niềm tin ở mức hệ sinh thái.

### 43. EduCTX: A Blockchain-Based Higher Education Credit Platform — ★★★
- **Khoá:** `Turkanovic2018` · *IEEE Access* 6:5112–5127 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.1109/ACCESS.2018.2789929
- **Tóm tắt:** Nền tảng tín chỉ đại học theo ECTS, chạy trên một nhánh của blockchain Ark; tín chỉ biểu diễn bằng token, mạng lưới các cơ sở giáo dục đại học cùng tham gia.
- **Hạn chế:** Không xử lý thẩm quyền cấp phát, không có cơ chế thu hồi thẩm quyền; token tín chỉ nằm công khai (tự ghi).
- **Trong KLTN:** Hạn chế "người học không có định danh liên thông" ở chương 1; một dòng trong bảng khảo sát.
- **Lý do mức:** Hệ thống giáo dục trên blockchain được trích nhiều nhất, đối chứng tự nhiên.

### 44. Exploring governance for accreditation in the education sector using blockchain technology: a systematic literature review — ★★★★ ⚠️
- **Khoá:** `DeAlwis2025` · *Discover Education* 4:57 (2025) ✔ · **Có trong:** v2, v3
- **Link:** https://doi.org/10.1007/s44217-025-00449-y
- **Tóm tắt:** Tổng quan hệ thống theo PRISMA trên **63 bài báo** từ bốn cơ sở dữ liệu. Kết luận: khoảng trống chính là **thiếu một khung quản trị toàn diện** cho việc kiểm định chứng chỉ giáo dục trên blockchain.
- **Trong KLTN:** Câu mở đầu khoảng trống nghiên cứu ở chương 1: hầu như không công trình nào đề xuất khung quản trị.
- **Lý do mức:** Bằng chứng trực tiếp nhất cho động lực của đề tài.
- **⚠️ Cần sửa:** tên tác giả đầu là **Anju**, không phải Chamitha; thêm số bài 57.

### 45. Block-STM: Scaling Blockchain Execution… — ★
- **Khoá:** `Gelashvili2023` · PPoPP '23, tr. 232–244 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.1145/3572848.3577524
- **Tóm tắt:** Bộ thực thi song song dùng điều khiển tương tranh lạc quan với thứ tự định trước (software transactional memory); là nền của Aptos và các chuỗi Move.
- **Trong KLTN:** Lý do có thời gian xác nhận dưới một giây.
- **Lý do mức:** Chỉ chống đỡ một câu về hiệu năng nền tảng; khoá luận đã có số đo thật của riêng mình.

### 46. Move: A Language With Programmable Resources — ★★
- **Khoá:** `Blackshear2019Move` · Diem Technical Report, 2019 · **Có trong:** v2, v3
- **Link:** (liên kết trong bib đã chết, xem bảng sửa lỗi)
- **Tóm tắt:** Ngôn ngữ hợp đồng với kiểu *tài nguyên* tuyến tính (không sao chép, không huỷ ngầm), có bộ kiểm bytecode và hướng tới kiểm chứng hình thức (Move Prover).
- **Trong KLTN:** Lý do chọn Move: bản ghi thẩm quyền không bị nhân bản hay huỷ ngoài ý muốn; cơ chế `friend` giữa các mô-đun.

### 47. Hyperledger Fabric: A Distributed Operating System for Permissioned Blockchains — ★★
- **Khoá:** `Androulaki2018` · EuroSys '18 · **Có trong:** v2, v3
- **Link:** https://doi.org/10.1145/3190508.3190538
- **Tóm tắt:** Kiến trúc execute–order–validate cho chuỗi cấp phép; chaincode viết bằng ngôn ngữ phổ thông; chính sách xác nhận (endorsement policy).
- **Trong KLTN:** Đại diện cho mạng cấp phép khi so sánh các loại mạng.

### 48. IPFS — Content Addressed, Versioned, P2P File System — ★★★
- **Khoá:** `Benet2014` · arXiv:1407.3561 · **Có trong:** v2, v3
- **Link:** https://arxiv.org/abs/1407.3561
- **Tóm tắt:** Lưu trữ định địa chỉ theo nội dung: Merkle DAG, DHT, BitSwap.
- **Hạn chế:** Không bảo đảm dữ liệu còn tồn tại nếu không có ai ghim (pin) (tự ghi). Bản thử nghiệm hiện chạy kho IPFS giả lập trong CSDL; nếu khoá luận chưa nói rõ thì nên nêu (tự ghi).
- **Trong KLTN:** Nơi lưu DID Document và phong bì văn bằng đã mã hoá.

### 49. Self-Sovereign Identity: Decentralized Digital Identity and Verifiable Credentials — ★★★
- **Khoá:** `Preukschat2021` · Manning, 2021 (sách) · **Có trong:** v2, v3
- **Tóm tắt:** Sách tổng quan đầy đủ nhất về SSI: khái niệm, công nghệ (DID, VC, ví, agent, DIDComm), khung quản trị, trường hợp kinh doanh.
- **Trong KLTN:** Mô hình ba bên; ba thuộc tính của văn bằng số.

### 50. Learning Digital Identity — ★
- **Khoá:** `Windley2023` · O'Reilly, 2023 (sách) · **Có trong:** chỉ v2
- **Tóm tắt:** Kiến trúc danh tính số, xác thực, liên kết danh tính, SSI; quan điểm "danh tính là tập thuộc tính theo ngữ cảnh".
- **Trong KLTN:** v2 dùng cho luận điểm sinh viên liên thông chỉ cần trình bày đúng thuộc tính ngữ cảnh đòi hỏi.

### 51. Degree Mills: The Billion-Dollar Industry… — ★
- **Khoá:** `EzellBear2012` · Prometheus Books, 2012 (sách) · **Có trong:** chỉ v2
- **Tóm tắt:** Điều tra ngành "lò bằng": hơn một triệu văn bằng giả đã được bán, quy mô hàng tỷ USD.
- **Hạn chế:** Mang tính báo chí điều tra, tập trung vào Mỹ, số liệu đã cũ (tự ghi).
- **Trong KLTN:** Động lực ở chương 1 của v2; v3 dùng HEDD thay.

### 52. The Path to Self-Sovereign Identity — ★★★
- **Khoá:** `Allen2016` · Blog *Life with Alacrity*, 04/2016 · **Có trong:** v2, v3
- **Link:** http://www.lifewithalacrity.com/2016/04/the-path-to-self-soverereign-identity.html
- **Tóm tắt:** Lịch sử danh tính số (tập trung → liên kết → hướng người dùng → SSI) và **mười nguyên tắc SSI**: tồn tại, kiểm soát, truy cập, minh bạch, bền vững, khả chuyển, liên thông, đồng ý, tối thiểu hoá, bảo vệ.
- **Hạn chế:** Bài blog, không qua bình duyệt; các nguyên tắc có lúc xung đột nhau, ví dụ kiểm soát với khả năng khôi phục (v2 đã phân tích điểm này).
- **Trong KLTN:** Nguồn gốc của khái niệm SSI.

### 53. Privacy by Design: The 7 Foundational Principles — ★
- **Khoá:** `Cavoukian2009` · IPC Ontario, 2009 · **Có trong:** chỉ v2
- **Tóm tắt:** Bảy nguyên tắc: chủ động, mặc định riêng tư, nhúng vào thiết kế, đủ chức năng, bảo mật trọn vòng đời, minh bạch, tôn trọng người dùng. GDPR Điều 25 tiếp nhận các nguyên tắc này.
- **Trong KLTN:** Một mục tiêu thiết kế của v2 ("bảo vệ quyền riêng tư từ gốc").

### 54. Blockchain in Education (JRC Science for Policy Report) — ★★
- **Khoá:** `Grech2017` · Publications Office of the EU, EUR 28778 EN · **Có trong:** chỉ v2
- **Link:** https://doi.org/10.2760/60649
- **Tóm tắt:** Báo cáo chính sách của Trung tâm Nghiên cứu Chung (JRC) về các ứng dụng blockchain trong giáo dục. Kết luận: rào cản chính nằm ở quản trị và chuẩn hoá, không phải ở công nghệ.
- **Lý do mức:** Củng cố luận điểm "khoảng trống là quản trị" từ một nguồn chính sách độc lập; nên cân nhắc đưa lại vào chương 1 của v3 (tự ghi).

---

## (D) Hệ thống và hạ tầng triển khai

### 55. Blockcerts — ★★★★
- **Khoá:** `Blockcerts2016` · MIT Media Lab và Learning Machine · **Có trong:** v2, v3
- **Link:** https://www.blockcerts.org/
- **Tóm tắt:** Chuẩn mở cho văn bằng trên blockchain: issuer ký, gốc Merkle của lô văn bằng được neo lên Bitcoin hoặc Ethereum; hồ sơ issuer (khoá công khai, danh sách thu hồi) được công bố ở một URL.
- **Đóng góp:** Chứng minh từ sớm rằng xác minh độc lập là khả thi.
- **Hạn chế:** Không có sổ đăng ký tin cậy; danh tính issuer dựa vào hồ sơ không được xác thực, và Baldi 2019 đã khai thác điểm này.
- **Trong KLTN:** Đối chứng chính trong bảng khảo sát và trong lập luận "chữ ký đúng chưa đủ".

### 56. The Aptos Blockchain (whitepaper) — ★
- **Khoá:** `Aptos2022` · Aptos Labs, 2022 · **Có trong:** chỉ v2
- **Link:** https://aptosfoundation.org/whitepaper
- **Tóm tắt:** Move, Block-STM, đồng thuận AptosBFT, khả năng nâng cấp và xoay khoá tài khoản.
- **Trong KLTN:** v2 dùng cho câu về thời gian xác nhận dưới một giây.

### 57. Movement Network — Technical Documentation — ★★★
- **Khoá:** `Movement2024` · Movement Labs · **Có trong:** v2, v3
- **Link:** https://docs.movementnetwork.xyz/
- **Tóm tắt:** Tài liệu của mạng dùng Move, tương thích ngăn xếp Aptos; mạng thử nghiệm có chain id 250.
- **Hạn chế:** Là trang tài liệu, không phải bài báo; tiêu đề trong bib ("A Move-based Modular Blockchain Framework") có vẻ do người viết tự đặt (tự ghi). Phụ thuộc mạng thử nghiệm của một công ty khởi nghiệp.
- **Trong KLTN:** Nền tảng chạy hợp đồng thật. Nên ghi kèm ngày truy cập.

### 58. eIDAS — Regulation (EU) No 910/2014 — ★★
- **Khoá:** `eIDAS2014` · OJ L 257, 2014 · **Có trong:** v2, v3
- **Tóm tắt:** Công nhận lẫn nhau về định danh điện tử giữa các nước EU; dịch vụ tin cậy (chữ ký, con dấu, dấu thời gian); nhà cung cấp đủ điều kiện và danh sách tin cậy.
- **Trong KLTN:** Khung pháp lý mà EBSI và EDC phụ thuộc vào.

### 59. eIDAS 2 — Regulation (EU) 2024/1183 — ★★
- **Khoá:** `eIDAS2_2024` · 04/2024 · **Có trong:** v2, v3
- **Tóm tắt:** Bắt buộc các nước EU cung cấp Ví Định danh số Châu Âu; đưa ra chứng thực thuộc tính điện tử đủ điều kiện (QEAA).
- **Trong KLTN:** Như mục 58.

### 60. NDAChain — Nền tảng blockchain quốc gia và giải pháp NDA DID — ★★★
- **Khoá:** `NDAChain2025` · Trung tâm Dữ liệu quốc gia và Hiệp hội Dữ liệu quốc gia, 2025 ✔ · **Có trong:** v2, v3
- **Link gợi ý:** https://www.vietnamplus.vn/nen-tang-blockchain-quoc-gia-ha-tang-moi-cua-chu-quyen-so-viet-nam-post1047045.vnp
- **Tóm tắt:** Ra mắt 07/2025. Blockchain lớp 1 **cấp phép**, đồng thuận PoA, các nút xác thực do cơ quan nhà nước và doanh nghiệp lớn vận hành; có giải pháp định danh phi tập trung NDA DID theo W3C DID/VC. Kế hoạch mở rộng tới địa phương và trường đại học từ 2026.
- **Trong KLTN:** Bối cảnh Việt Nam; đích chuyển đổi khi triển khai thật; hướng phát triển.
- **Lý do mức:** Liên hệ thực tiễn trong nước, hội đồng dễ hỏi tới.

### 61. Higher Education Degree Datacheck (HEDD) — ★★★ ⚠️
- **Khoá:** `Prospects_Hedd2026` · Prospects Luminate (Jisc) ✔ · **Có trong:** v2, v3
- **Link:** https://luminate.prospects.ac.uk/prospects-hedd-reaches-landmark-two-million-verification-enquiries
- **Tóm tắt:** Dịch vụ xác minh văn bằng chính thức của Vương quốc Anh (từ 2011). Đã xử lý **hơn 2 triệu** yêu cầu và nhận diện **hơn 300** cơ sở mạo danh đại học (85 cơ sở đã bị đóng, theo tin 08/2026).
- **Trong KLTN:** Động lực ở chương 1 và trong cả hai bản tóm tắt của v3.
- **⚠️ Cần làm:** con số "**20 % nhà tuyển dụng**" không tìm thấy trong nguồn của HEDD. Khảo sát 2019 của Prospects nói "một nửa nhà tuyển dụng ở Anh từng gặp gian lận bằng cấp", một chỉ số khác hẳn.

---

## (E) Văn bản pháp quy và báo cáo ngành của Việt Nam

### 62. Quyết định 749/QĐ-TTg (03/06/2020) — ★
- **Khoá:** `QD749_2020` · **Có trong:** chỉ v2
- **Tóm tắt:** Chương trình Chuyển đổi số quốc gia đến 2025, định hướng 2030; giáo dục là một lĩnh vực ưu tiên.
- **Trong KLTN:** "Hành lang pháp lý đã sẵn sàng" ở v2. v3 thay bằng TT 10/2026, cụ thể hơn.

### 63. Quyết định 131/QĐ-TTg (25/01/2022) — ★
- **Khoá:** `QD131_2022` · **Có trong:** chỉ v2
- **Tóm tắt:** Đề án tăng cường ứng dụng CNTT và chuyển đổi số trong giáo dục và đào tạo giai đoạn 2022–2025, định hướng 2030.
- **Trong KLTN:** Như mục 62.

### 64. Quyết định 452/QĐ-TTg (2025) — ★
- **Khoá:** `QD452_2025` · **Có trong:** chỉ v2
- **Tóm tắt:** Quy hoạch mạng lưới cơ sở giáo dục đại học và sư phạm 2021–2030, tầm nhìn 2050; mục tiêu trên 3 triệu người học vào năm 2030.
- **Trong KLTN:** Số liệu quy mô ở v2.

### 65. Thông tư 13/2021/TT-BGDĐT — ★★★ ⚠️
- **Khoá:** `TT13_2021` · Bộ GD&ĐT, 04/2021 · **Có trong:** v2, v3
- **Tóm tắt:** Điều kiện, trình tự và thẩm quyền công nhận văn bằng do cơ sở giáo dục nước ngoài cấp. Thời hạn giải quyết 20 ngày làm việc, tối đa 45 ngày khi cần xác minh.
- **Trong KLTN:** Chi phí thời gian của cách xác minh hiện nay (chương 1).
- **⚠️ Lưu ý:** con số 37.436 hồ sơ đứng cạnh trích dẫn này nhưng không đến từ thông tư (xem bảng sửa lỗi).

### 66. Thông tư 10/2026/TT-BGDĐT — Quy chế văn bằng, chứng chỉ — ★★★★
- **Khoá:** `TT10_2026` · ban hành 26/02/2026, hiệu lực 15/04/2026 ✔ · **Có trong:** v2, v3
- **Link:** https://vbpl.moj.gov.vn/TW/Lists/vbpq/Attachments/187552/10_2026_TT-BGDDT_696155.doc
- **Tóm tắt:** Thay TT 21/2019, TT 27/2019, TT 16/2020 và một số văn bản khác. **Văn bằng số có giá trị pháp lý như văn bằng giấy**; cấp văn bằng số tối đa trong 05 ngày; tra cứu trên nền tảng định danh có thể thay bản sao từ sổ gốc.
- **Trong KLTN:** Cơ sở pháp lý trực tiếp cho văn bằng số (chương 1, chương 2, Kết luận).
- **Lý do mức:** Văn bản pháp lý quan trọng nhất của đề tài.

### 67. Thông tư 164/2016/TT-BTC — ★★ ⚠️
- **Khoá:** `TT164_2016` · Bộ Tài chính, ban hành 25/10/2016, hiệu lực 01/01/2017 ✔ · **Có trong:** v2, v3
- **Link:** https://thuvienphapluat.vn/van-ban/thue-phi-le-phi/thong-tu-164-2016-tt-btc-phi-xac-minh-giay-to-tai-lieu-cong-nhan-van-bang-co-so-giao-duc-nuoc-ngoai-cap-327930.aspx
- **Tóm tắt:** Mức thu, chế độ thu nộp **phí xác minh giấy tờ, tài liệu để công nhận văn bằng nước ngoài** (trích lại 60 %, nộp ngân sách 40 %); sửa đổi lần 1 ngày 22/12/2022.
- **Trong KLTN:** Mức phí 250.000/500.000 đ mỗi văn bằng.
- **⚠️ Cần sửa:** tên văn bản trong bib; kiểm lại mức phí theo Điều 4 và bản sửa đổi 2022.

### 68. Luật Giao dịch điện tử số 20/2023/QH15 — ★★★
- **Khoá:** `LuatGDDT2023` · 06/2023 · **Có trong:** v2, v3
- **Tóm tắt:** Thông điệp dữ liệu và chữ ký điện tử có giá trị pháp lý; quy định dịch vụ tin cậy.
- **Trong KLTN:** Nền pháp lý cho chữ ký số trên văn bằng.

### 69. Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 — ★★★★
- **Khoá:** `LuatBVDLCN2025` · 06/2025 · **Có trong:** v2, v3
- **Tóm tắt:** Phân loại dữ liệu cá nhân cơ bản và nhạy cảm; nguyên tắc sự đồng ý; quyền của chủ thể dữ liệu, trong đó có quyền xoá.
- **Trong KLTN:** Ràng buộc kiến trúc: không đặt dữ liệu học tập lên hạ tầng công khai và bất biến. Đây là lý do có thiết kế mã hoá văn bằng (P3) và phần hạn chế "không bảo đảm quyền xoá".
- **Lý do mức:** Định hình trực tiếp thiết kế.

### 70. Số liệu thống kê giáo dục đại học năm học 2024–2025 — ★★
- **Khoá:** `MOET_Stats2025` · Bộ GD&ĐT · **Có trong:** v2, v3
- **Tóm tắt:** Năm 2024 cả nước có 243 cơ sở giáo dục đại học và khoảng 2,36 triệu sinh viên.
- **Trong KLTN:** Quy mô bài toán.
- **Gợi ý:** thêm link hoặc tên hội nghị và ngày cụ thể.

### 71. Báo cáo tổng kết nhiệm kỳ và số liệu quy mô đào tạo của ĐHQGHN — ★★★
- **Khoá:** `VNU_Report2026` · ĐHQGHN · **Có trong:** v2, v3
- **Link:** https://www.vnu.edu.vn/ (trang chủ, chưa trỏ tới bài cụ thể)
- **Tóm tắt:** ĐHQGHN gồm 9 trường đại học thành viên, 3 trường trực thuộc và 483 chương trình đào tạo.
- **Trong KLTN:** Lý do chọn ĐHQGHN làm trường hợp nghiên cứu: cấu trúc một gốc uỷ quyền cho nhiều đơn vị.
- **Gợi ý:** trỏ tới bài hoặc văn bản cụ thể; đây là số liệu nền của cả mô hình uỷ quyền.

---

## (F) Khảo sát về niềm tin trong SSI và công trình gần nhất

### 72. SoK: Trusting Self-Sovereign Identity — ★★★★
- **Khoá:** `Krul2024` · *PoPETs* 2024(3):297–313 ✔ · **Có trong:** v2, v3
- **Link:** https://petsymposium.org/popets/2024/popets-2024-0079.php
- **Tóm tắt:** Hệ thống hoá **niềm tin trong SSI** theo từng thành phần (DID, VC, ví, sổ cái, sổ đăng ký tin cậy) và theo mối đe doạ từ từng tác nhân; rút ra **ba mô hình niềm tin** từ kiến trúc ToIP.
- **Trong KLTN:** Cách phân **ba tầng niềm tin** (lăng kính khảo sát của chương 2); một nguồn để dựng mô hình mối đe doạ.

### 73. SoK: Self-Sovereign Digital Identities — ★★★★ ⚠️
- **Khoá:** `Ambati2026` · arXiv:2603.06896, 03/2026 ✔ · **Có trong:** v2, v3
- **Link:** https://arxiv.org/abs/2603.06896
- **Tóm tắt:** Hệ thống hoá các rào cản áp dụng SSI trong thực tế; tổng quan tài liệu học thuật và đánh giá **12 hệ thống đang vận hành**. Phát hiện chính: **tính tự chủ là một phổ, không phải thuộc tính có/không**. Kèm lộ trình nghiên cứu (ZKP, mã hoá đồng cấu…).
- **Hạn chế:** Mới ở dạng bản thảo, chưa qua bình duyệt (tự ghi).
- **Trong KLTN:** Khoảng trống **G5** (thiếu nghiên cứu người dùng); hạn chế "gốc niềm tin không phi tập trung hoàn toàn"; mô hình mối đe doạ.
- **⚠️ Cần làm:** kiểm con số "2/47 công trình" với bản PDF.

### 74. A survey charting trust models and systems in self-sovereign identity — ★★★ ⚠️
- **Khoá:** `Turco2026` · (theo bib) *Computer Science Review*, 2026 · **Có trong:** v2, v3
- **Link:** https://arpi.unipi.it/handle/11568/1367387 (kho lưu trữ ĐH Pisa)
- **Tóm tắt:** Khảo sát mô hình niềm tin và hệ quản lý niềm tin trong SSI: các loại quan hệ tin cậy giữa các tác nhân và cách biểu diễn chúng. Nêu năm thách thức mở: niềm tin khả chuyển giữa các chuỗi, mô hình lai giữa web-of-trust và phân cấp, tác nhân không đồng nhất (IoT), phản hồi bảo vệ quyền riêng tư, liên thông với tác nhân AI được uỷ quyền.
- **Trong KLTN:** Ba tầng niềm tin; v2 nói bài "hợp nhất 24 cách tiếp cận theo 16 đặc tính" (chưa đối chiếu).
- **⚠️ Cần làm:** kiểm DOI, tập và năm (kho lưu trữ ghi 2027).

### 75. A multi-layer trust framework for Self Sovereign Identity on blockchain — ★★★
- **Khoá:** `DeSalve2023` · *Online Social Networks and Media* 37–38:100265 ✔ · **Có trong:** v2, v3
- **Link:** https://doi.org/10.1016/j.osnem.2023.100265
- **Tóm tắt:** Khung niềm tin ba lớp (issuers, contexts, entrypoints) tạo thành web-of-trust có hướng, có trọng số. Cài bằng hợp đồng Solidity trên cả mạng riêng lẫn mạng công khai, đánh giá bằng tập dữ liệu đánh giá rác (spam review).
- **Hạn chế:** Hướng uy tín phân tán, phù hợp khi không có cơ quan quản trị. Giáo dục đại học thì luôn có cơ quan quản trị (lập luận của khoá luận).
- **Trong KLTN:** Công trình gần nhất về **phương pháp kiểm chứng** (cũng dựng hợp đồng và chạy trên chuỗi thật).

### 76. Bottom-up Trust Registry in Self Sovereign Identity — ★★★
- **Khoá:** `Eer2022` · arXiv:2208.04624; bản chính thức trong *Blockchain and Applications*, LNNS 595 ✔ · **Có trong:** v2, v3
- **Link:** https://arxiv.org/abs/2208.04624
- **Tóm tắt:** Sổ đăng ký tin cậy dựng **từ dưới lên**: đồ thị có hướng trong đó các issuer chứng nhận lẫn nhau. Đồ thị giữ kín trên chuỗi riêng do các bên duy trì độc lập vận hành; có cơ chế khuyến khích tham gia trung thực. Phù hợp khi không có một nguồn sự thật duy nhất.
- **Trong KLTN:** Đối lập với hướng uỷ quyền thể chế của khoá luận (khoảng trống G2).

### 77. Self-sovereign identity: A conceptual framework and research agenda — ★★ ⚠️
- **Khoá:** `Weigl2025` · **Tác giả thật: Daniel Richter, Jürgen Anke** · *Electronic Markets* 36, bài 17 (2026) ✔ · **Có trong:** v2, v3
- **Link:** https://link.springer.com/article/10.1007/s12525-025-00867-8
- **Tóm tắt:** Hợp nhất định nghĩa SSI; khung khái niệm năm mức phân tích; chương trình nghiên cứu cho ngành hệ thống thông tin.
- **Trong KLTN:** "Trạng thái quản trị phải ở dạng máy đọc được."
- **⚠️ Cần sửa:** bib ghi sai toàn bộ tác giả. **Cần kiểm thêm** bài này có thực sự nói ý "máy đọc được" không, vì ý đó có thể đến từ một bài khác của nhóm Weigl/Sedlmeir (tự ghi).

### 78. Self-sovereign identity adoption: Antecedents and potential outcomes — ★ ⚠️
- **Khoá:** `SSI_Adoption2025` · **Tác giả thật: Laatikainen, Mustak, Hickman** · *Technology in Society* 82:102859 ✔ · **Có trong:** chỉ v2
- **Link:** https://doi.org/10.1016/j.techsoc.2025.102859
- **Tóm tắt:** Nghiên cứu định tính (phỏng vấn chuyên gia SSI, quan sát tham dự, phân tích tài liệu). Nêu bốn nhóm tiền đề của việc áp dụng (tổ chức, cá nhân…) và các kết quả: hiệu quả, quyền riêng tư, hợp tác trong hệ sinh thái.
- **Trong KLTN:** v2 dùng để nói "mức độ chấp nhận không suy ra được từ tính khả thi kỹ thuật".
- **⚠️ Cần sửa** tác giả và DOI nếu đưa lại.

### 79. Self-Sovereign Identity as a Secure and Trustworthy Approach to Digital Identity Management: A Comprehensive Survey — ★★ ⚠️
- **Khoá:** `SSI_Survey2025` · **Tác giả thật: Fathalla, Azab, Xin, Wu** · *ACM Computing Surveys* 58(7), bài 190 ✔ · **Có trong:** v2, v3
- **Link:** https://dl.acm.org/doi/10.1145/3785466
- **Tóm tắt:** Khảo sát toàn diện về SSI: khái niệm, cấu trúc, thành phần; khả năng mở rộng, tính khả dụng, tấn công lượng tử, lưu trữ dữ liệu, quản trị; khoảng trống nghiên cứu. Phạm vi tài liệu 2002–2025.
- **Trong KLTN:** Khoảng trống **G2** (sổ đăng ký là CSDL của một tổ chức, chỉ di chuyển sự phụ thuộc).
- **⚠️ Cần sửa:** bib ghi sai toàn bộ tác giả.

### 80. Blockchain-Based Self-Sovereign Identity: Survey, Requirements, Use-Cases, and Comparative Study — ★★ ⚠️
- **Khoá:** `Zaeem2021` · WI-IAT '21, tr. 128–135 ✔ · **Có trong:** v2, v3
- **Link:** https://identity.utexas.edu/blockchain-based-self-sovereign-identity-survey-requirements-use-cases-and-comparative-study
- **Tóm tắt:** Liệt kê **22 yêu cầu phi chức năng** của giải pháp SSI và so sánh **31 giải pháp** quản lý định danh trên blockchain theo các yêu cầu đó; kèm các trường hợp sử dụng.
- **Trong KLTN:** Đi cùng Ambati 2026 cho khoảng trống G5.
- **⚠️ Lưu ý (tự ghi):** v2 gán cho bài này kết quả về trải nghiệm người dùng, nhưng tóm tắt công khai của bài không nói vậy.

---

## (G) Phân tích an toàn hệ thống đã triển khai, thiết kế thay thế, quy định về dữ liệu

### 81. Security analysis of a blockchain-based protocol for the certification of academic credentials — ★★★★
- **Khoá:** `Baldi2019` · arXiv:1910.04622; bản chính thức: DLT Workshop @ ITASEC 2020, CEUR-WS vol. 2580 ✔ · **Có trong:** v2, v3
- **Link:** https://arxiv.org/abs/1910.04622
- **Tóm tắt:** Phân tích Blockcerts: bước xác minh đối chiếu issuer với một **hồ sơ trực tuyến không được xác thực**. Kẻ tấn công tự sinh cặp khoá và dựng hồ sơ giả là làm ra được văn bằng qua mọi bước kiểm của Blockcerts. Đề xuất khắc phục bằng PKI truyền thống hoặc định danh phi tập trung.
- **Trong KLTN:** Bằng chứng thực nghiệm cho luận điểm trung tâm: **chữ ký hợp lệ ≠ có thẩm quyền**. Dùng ở chương 2, bảng khảo sát và Kết luận.

### 82. A forgery attack on the Block.co blockchain-based digital credential certification system — ★★★★
- **Khoá:** `Zonneveld2026` · arXiv:2606.31462 (30/06/2026); BlockDLT 2026 ✔ · **Có trong:** v2, v3
- **Link:** https://arxiv.org/abs/2606.31462
- **Tóm tắt:** Cùng nhóm với Baldi, bảy năm sau: tấn công giả mạo trên hệ thống thương mại Block.co, tạo được chứng chỉ giả mà hệ thống công nhận là hợp lệ. Nhóm cho rằng đây là **giới hạn cố hữu** của cách tiếp cận này, nên có thể mở rộng sang các hệ thống tương tự.
- **Trong KLTN:** Cho thấy lỗ hổng thẩm quyền vẫn còn ở hệ thống thương mại năm 2026; củng cố hạn chế "một khoá mỗi issuer".
- **Lý do mức:** Cùng với mục 81 tạo thành cặp bằng chứng mạnh nhất cho động lực của đề tài.

### 83. A Tree-based Construction for Verifiable Diplomas with Issuer Transparency — ★★★
- **Khoá:** `Saramago2021` · arXiv:2109.11590; bản chính thức: IEEE DAPPS 2021, tr. 101–110 ✔ · **Có trong:** v2, v3
- **Link:** https://arxiv.org/abs/2109.11590
- **Tóm tắt:** Văn bằng là một tập chứng thực bất biến lớn dần, tổ chức thành cây với dấu thời gian liên kết, các phần nằm trên một cây hợp đồng thông minh (đánh giá trên Ethereum). Mục tiêu là minh bạch quy trình của issuer và giúp lộ ra các lò bằng.
- **Hạn chế:** Ghi nhận chứ không thi hành quy tắc thẩm quyền (nhận xét của khoá luận); chi phí gas trên Ethereum (tự ghi).
- **Trong KLTN:** Phương án thay thế kiểu "sổ minh bạch"; ví dụ cho giới hạn chung của mọi hệ chữ ký đơn khi khoá issuer bị lộ.

### 84. EDPB Guidelines 02/2025 on processing of personal data through blockchain technologies — ★★★★
- **Khoá:** `EDPB2025` · EDPB, bản lấy ý kiến 04/2025 · **Có trong:** v2, v3
- **Link:** https://www.edpb.europa.eu/
- **Tóm tắt:** Băm không phải là ẩn danh hoá: dữ liệu đã băm vẫn có thể là dữ liệu cá nhân, và băm không muối thường không đủ trên chuỗi công khai. Nên tránh lưu dữ liệu cá nhân trên chuỗi; cần đánh giá tác động (DPIA); quyền xoá phải được tính tới ngay từ thiết kế.
- **Trong KLTN:** Lý do mã hoá văn bằng; **thí nghiệm B** (khôi phục trường bị ẩn từ băm không muối); hạn chế "không bảo đảm quyền xoá".
- **Gợi ý:** trỏ link tới đúng trang hướng dẫn thay vì trang chủ EDPB.

### 85. RFC 6962: Certificate Transparency — ★★
- **Khoá:** `RFC6962` · IETF Experimental, 06/2013 · **Có trong:** v2, v3
- **Link:** https://www.rfc-editor.org/rfc/rfc6962
- **Tóm tắt:** Nhật ký chỉ-thêm dạng cây Merkle cho chứng thư TLS; bằng chứng bao hàm và bằng chứng nhất quán; vai trò monitor và auditor.
- **Trong KLTN:** Phương án "sổ ghi chỉ-thêm" rẻ hơn blockchain, dùng để trả lời câu hỏi "blockchain có thực sự cần không".
- **Ghi chú (tự ghi):** đã có RFC 9162 (CT 2.0).

---

## Nguồn đã dùng để kiểm (20/11/2026)

- Ambati 2026: https://arxiv.org/abs/2603.06896
- Zonneveld 2026: https://arxiv.org/abs/2606.31462
- Baldi 2019/2020: https://arxiv.org/abs/1910.04622 · https://researchr.org/publication/BaldiCKS20
- Turco: https://arpi.unipi.it/handle/11568/1367387
- TRQP v2.0: https://trustoverip.org/wp-content/uploads/TRQPv2.0-Archival-PDF-2026.04.23.pdf
- De Alwis 2025: https://research.usq.edu.au/download/f80f25837a34bb705e67a2b2c6fa46e5c47e26ae2b76a51f15973664003d8fdc/1082085/s44217-025-00449-y%20%281%29.pdf
- Richter & Anke 2026 (bib `Weigl2025`): https://link.springer.com/article/10.1007/s12525-025-00867-8 · https://ideas.repec.org/a/spr/elmark/v36y2026i1d10.1007_s12525-025-00867-8.html
- Laatikainen et al. 2025 (bib `SSI_Adoption2025`): https://ideas.repec.org/a/eee/teinso/v82y2025ics0160791x25000491.html
- Fathalla et al. (bib `SSI_Survey2025`): https://dl.acm.org/doi/10.1145/3785466
- Krul 2024: https://petsymposium.org/popets/2024/popets-2024-0079.php
- De Salve 2023: https://arpi.unipi.it/handle/11568/1240407
- Eer 2022: https://arxiv.org/abs/2208.04624
- Saramago 2021: https://arxiv.org/abs/2109.11590
- Zaeem 2021: https://identity.utexas.edu/blockchain-based-self-sovereign-identity-survey-requirements-use-cases-and-comparative-study · https://researchr.org/publication/ZaeemCHLSTKLPB21
- DID 1.1 CR: https://www.w3.org/TR/2026/CR-did-1.1-20260305
- DID Resolution: https://www.w3.org/TR/2026/WD-did-resolution-20260117/
- RFC 9901: https://www.rfc-editor.org/info/rfc9901
- TT 10/2026: https://thuvienphapluat.vn/phap-luat-nha-dat/toan-van-thong-tu-102026ttbgddt-ve-quy-che-van-bang-chung-chi-cua-he-thong-giao-duc-quoc-dan-15892.html
- TT 164/2016: https://caselaw.vn/van-ban-phap-luat/262147-thong-tu-164-2016-tt-btc-quy-dinh-muc-thu-che-do-thu-nop-quan-ly-va-su-dung-phi-xac-minh-giay-to-tai-lieu-de-cong-nhan-van-bang-do-co-so-giao-duc-nuoc-ngoai-cap-cho-nguoi-viet-nam-do-bo-truong-bo-tai-chinh-ban-hanh
- HEDD: https://luminate.prospects.ac.uk/prospects-hedd-reaches-landmark-two-million-verification-enquiries · https://prospects.ac.uk/prospects-press-office/half-of-uk-employers-have-been-victims-of-degree-fraud
- NDAChain: https://www.vietnamplus.vn/nen-tang-blockchain-quoc-gia-ha-tang-moi-cua-chu-quyen-so-viet-nam-post1047045.vnp · https://tuoitre.vn/viet-nam-co-nen-tang-blockchain-quoc-gia-xuyen-suot-tu-trung-uong-den-dia-phuong-2025101317482419.htm
