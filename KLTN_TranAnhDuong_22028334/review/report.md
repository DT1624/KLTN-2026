# Báo cáo phản biện tổng hợp (03/12/2026)

Nguồn: `role1256.md` (vai 1, 2, 5, 6; phiên chính), `role3.md` (vai 3, subagent đối chiếu mã), `role4.md` (vai 4, subagent
tính lại số liệu từ dữ liệu thô: 35 con số, 34 khớp, 1 lệch). Các lỗi A của vai 3 và vai 4 đã được phiên chính kiểm lại tại
đúng `tệp:dòng`: `backend-go/internal/services/inbox.go:53-84`, `handlers/router.go:59-61`, `frontend/src/lib/verify.ts:247-311`,
`contracts-v2/sources/vc_anchor.move:54-61`, `frontend/src/pages/Verify.tsx:245`, `tools/plot_v3.py` (sắp tệp theo thứ tự chữ).

Ký hiệu vai: V1 phản biện, V2 chủ tịch, V3 kiến trúc/bảo mật, V4 thực nghiệm, V5 biên tập, V6 thể thức.
Cột "Loại sửa": **BC** = chỉ sửa báo cáo; **MÃ** = cần sửa mã trong `vnu-trust/` (ngoài phạm vi tự sửa, ghi todo);
**ĐO** = cần đo lại (todo, không tự tạo số); **QĐ** = cần người dùng quyết.

## Mức A: hội đồng có thể bắt, đụng tới tuyên bố trọng tâm

| ID | Vai | Vị trí | Vấn đề | Đề xuất | Loại sửa |
|---|---|---|---|---|---|
| A1 | V3 | c4:84–88, c3:176, D11; inbox.go:53-84 | Hộp thư không cần đăng nhập trả `vcId`, `contentHash` (băm từng VC), `proofValue`, `merkleProof` cho mọi thẻ (danh sách thẻ công khai qua `/inbox/scan`). Ai cũng lấy được băm từng văn bằng, đúng điều kiện của tấn công dò mà thí nghiệm C nói đã loại bỏ (ở tầng dịch vụ thay vì tầng chuỗi). Bảng `credentials` giữ `content_hash` vĩnh viễn | BC: thu hẹp tuyên bố ở C, 3.5.2 và D11 ("chuỗi không là máy xác nhận; siêu dữ liệu hộp thư hiện còn lộ băm"), thêm vào Hạn chế. MÃ: bỏ các trường đó khỏi `InboxMeta` (chúng đã có trong phong bì), không lưu `content_hash` sau khi nhận | BC + MÃ |
| A2 | V1, V2 | c1:29, c1:31, c3:225, tab:v3-goals; Verify.tsx:245 | Mỗi lần xác minh, trình duyệt luôn gửi bản trình bày dạng rõ lên dịch vụ để chạy báo cáo đối chiếu. Dịch vụ thấy nội dung và người trình bày, mâu thuẫn với "không máy chủ trung gian nào biết" | BC: nêu rõ trong mô hình đe doạ, Hạn chế và Bảng mục tiêu; sửa c1:29 về phạm vi "bước cấp và lưu giữ". MÃ: để báo cáo máy chủ thành tuỳ chọn, mặc định tắt | BC + MÃ |
| A3 | V3 | c3:96, c3:206, c3:290, tab:v3-checks, D16; verify.ts:247-251, 306-311 | Phép "DID đơn vị cấp còn hoạt động" là phép lõi, không phải cảnh báo: chỉ cần khoá hoặc thu hồi DID đơn vị cấp (kể cả kẻ giữ khoá lộ tự gọi `suspend_own_did`) là mọi văn bằng thật đã cấp đều trượt. Mâu thuẫn với nguyên tắc "thu hồi không vô hiệu văn bằng đã cấp" và vượt rào D16 | BC: mô tả đúng hành vi; thêm hàng đe doạ "tự khoá DID đơn vị cấp", và quy trình lộ khoá ở 3.8.2 phải nói hệ quả. MÃ: hạ phép này xuống cảnh báo hoặc xét theo thời điểm neo | BC + MÃ |
| A4 | V3 | c3:145, c3:200, tab:v3-exposure; vc_anchor.move:54-61; verify.ts:227 | Tham số `anchor_batch` và sự kiện neo công khai toàn bộ chỉ số của lô; bộ xác minh gọi `get_root(R)` theo từng văn bằng. Tập ẩn danh thực tế là **lô (≤256)**, không phải cả dải 131.072; lý do "chỉ số ngẫu nhiên để không suy ra văn bằng cùng đợt" không đứng | BC: sửa 3.4.3, 3.6.2, Bảng 3.6 cho đúng mức ẩn danh. MÃ (hướng phát triển): bỏ `indices` khỏi sự kiện, đọc gốc qua bộ đệm hoặc gốc mồi | BC |
| A5 | V1 (+V3 C) | c1:31, sec:xac-minh-tb, tab:v3-threat | "Không phải tin vào máy chủ của bất kỳ bên nào" là nói quá: bộ xác minh tin câu trả lời của một nút đầy đủ công khai, không có bằng chứng trạng thái | BC: thêm giả định tin cậy; thêm hàng D17 "nút đầy đủ trả sai" (giảm nhẹ: nhiều nút, so ledger_version) và D18 "lộ khoá gốc kiêm quyền nâng cấp" | BC |
| A6 | V1 | sec:vi-sao-lo, sec:tn-oracle | Mốc so sánh của C là băm **không muối**; băm có muối từng văn bằng (biện pháp EDPB đoạn 52) cũng chặn dò | BC: thêm đoạn so sánh: ưu thế của lô là chi phí và không có bản ghi theo từng văn bằng | BC |
| A7 | V4 | c4:84–88, tab-oracle, c4:167, kl:18 | Cả 20 lượt dò **cùng một mục tiêu** (luôn 7.145 lần thử), nên "20/20" và "659 ms" là 20 lần đo giờ của một phép tìm tất định; dò hết không gian mất khoảng 1,7 s, nên "chưa tới một giây" là nói quá | BC: mô tả đúng (một mục tiêu, 20 lần đo); thay "chưa tới một giây" bằng "dưới hai giây cho toàn bộ không gian". ĐO: chạy lại với mục tiêu ngẫu nhiên mỗi lượt | BC + ĐO |
| A8 | V4 | c4:118–123 (eq:gas) | Khoảng tin cậy coi 70 giao dịch là độc lập, nhưng dữ liệu là 12 cụm; hệ số chặn chỉ xác định nhờ một lượt bù trên một đơn vị. Theo phân tích bỏ từng cụm (jackknife), câu "hệ số chặn khác 0 có ý nghĩa" không đứng; các hệ số k, c và cận 114 gas/VC thì ổn định | BC: bỏ câu "có ý nghĩa", nêu giới hạn độc lập; giữ các hệ số và R² (đã khớp). Tuỳ chọn: thêm sai số theo cụm vào `plot_live.py` | BC (+ script) |

## Mức B: nên sửa

| ID | Vai | Vị trí | Vấn đề → đề xuất | Loại |
|---|---|---|---|---|
| B1 | V3 | c3:145; status.go:270-289 | Chỉ số "ngẫu nhiên" do **dịch vụ** chọn (dịch vụ bị chiếm có thể chọn tuần tự) → ghi rõ; MÃ: trình duyệt tự chọn | BC + MÃ |
| B2 | V3 | tab:v3-checks; vc_anchor.move:27-37 | Không phép nào kiểm chỉ số thuộc đúng lô của R; bảng nói bắt được "trỏ sang bit văn bằng khác" là quá → sửa cột "phát hiện được" | BC |
| B3 | V3 | c3:151, kl:54 | DID Document "ghim Pinata, phụ thuộc cổng IPFS", nhưng thực tế chạy kho mô phỏng `mock` trong Postgres → mô tả đúng, chuyển IPFS thật sang hướng phát triển | BC |
| B4 | V3 | c3:151 | "Khi xoay khoá…" nhưng bộ xác minh suy địa chỉ từ khoá; không hỗ trợ xoay khoá → nói rõ: mất/lộ khoá thì cấp DID mới và cấp lại | BC |
| B5 | V3 | D11, c3:176 | Bước tải phong bì và ack theo thẻ vẫn lộ nhịp và IP → ghi vào D11 và Hạn chế | BC |
| B6 | V1 | sec:khao-sat, sec:dong-gop | Tính mới so với EBSI Trust Chains chưa tách rõ → thêm 2–3 câu so sánh | BC |
| B7 | V1 | c1:62 | "được chứng minh bằng thực nghiệm" → "thực nghiệm cho thấy, dưới mô hình kẻ tấn công …" | BC |
| B8 | V1 | sec:mo-hinh-du-lieu | Chuỗi lộ tập địa chỉ người học và loại thực thể → thừa nhận, nêu hướng xử lý | BC |
| B9 | V1 | sec:bai-toan, sec:de-doa | Thiếu giả định gắn DID ↔ sinh viên ngoài hệ thống → thêm | BC |
| B10 | V2 | kl §Điểm mới | Đối chiếu lại đúng 4 đóng góp của Ch.1 | BC |
| B11 | V2 | tab:v3-goals | Mục tiêu 1 thêm ngoại lệ A1, A2, A4 | BC |
| B12 | V2 | đầu Ch.4 | Ánh xạ các bước Peffers (trình diễn, đánh giá) | BC |
| B13 | V4 | c4:66; plot_v3.py | `\ADRIFT` = 7,0 % do sắp tệp theo thứ tự chữ; đúng là 5,6 % → sửa sắp xếp, sinh lại (số do script tính từ dữ liệu, không gõ tay) | BC + script, QĐ |
| B14 | V4 | c4:73–77 | Thí nghiệm B đo k theo thứ tự cố định, không khởi động; giải thích "k=1 chậm vì 7 lời gọi" chưa có căn cứ → hạ thành giả thuyết. ĐO: đảo thứ tự k | BC + ĐO |
| B15 | V4 | c4:77, kl:18 | Đối chứng 4,7× đo ở đợt khác, phiên bản khác, k≤16, cài đặt tuần tự → nêu rõ trong "yếu tố sai lệch" | BC |
| B16 | V4 | eval-env3 | Thiếu thông tin tái lập: hệ điều hành, Chromium/Playwright, CLI Move, vùng Render/Neon, RTT máy đo, commit, địa chỉ gói → bổ sung (lấy từ repo) | BC |
| B17 | V4 | c4:156 | F, G không có hình/bảng (`fig-sweep`, `fig-scale` đã sinh mà không dùng) → đưa vào Phụ lục B | BC |
| B18 | V4 | kl:18 | "45 gas/VC" thiếu điều kiện "dải bit đã có phần lớn khối" → ghi 45–114 | BC |
| B19 | V4 | c4:62 | 8,21 ms là trung vị lớn nhất của một lượt, không phải mẫu lớn nhất; có một lượt p95 = 13,8 ms > 10 ms → sửa câu, nói N7 xét theo trung vị | BC |
| B20 | V4 | c4:57 | UI: 2 trong 10 lượt khoảng 10 s, văn bản chỉ nói lượt đầu → nêu min–max | BC |
| B21 | V5 | c4 §4.7.1–4.7.2 | Câu dồn 5–8 con số → tách câu | BC |
| B22 | V5 | toàn bài | "chứng thực" lẫn "văn bằng"; "bên phát hành" lẫn "đơn vị cấp" → quy ước, rà | BC |
| B23 | V6 | frontmatter/ | Phần đầu viết "khóa", thân bài "khoá" → thống nhất | BC |
| B24 | V6 | main.tex | Giãn dòng thực ≈ 1,3 × cỡ chữ, chặt hơn kiểu Word; đổi thì nội dung khoảng 77 trang | QĐ |
| B25 | Người dùng | references.bib | Giảm còn 40–45 tài liệu, giữ cái quan trọng: phương án bỏ 25 mục → **45** (danh sách ở cuối tệp) | BC |

## Mức C: góp ý nhỏ (sẽ sửa cùng nếu đụng tới đoạn đó)

V3: phong bì chưa nhận không có hạn xoá; X25519 dùng chung với khoá Ed25519 (thêm một câu + nguồn nếu có); phạm vi lan truyền
thu hồi chỉ qua đơn vị cha (không qua QTV); đơn vị cha hết hạn mất quyền đổi trạng thái vai trò cấp dưới; chú thích
`wallet.ts:5-6` còn nhắc Aptos SDK. V4: hai định nghĩa trung vị (123,1 so với 121,6 ms); R² "gần trọn vẹn" (sai số phần dư
khoảng 335 gas); bảng chi phí trộn mô hình và số đo; cột chồng là tổng các trung vị; chỉ 9 ca hỏng được chạy lại. V1: siêu dữ liệu
thời điểm neo. V2: thêm "dữ liệu tổng hợp" vào phạm vi; tóm tắt hạn chế. V5: định nghĩa "lượt bù"; dạng "Điều kiện/Rủi ro" lặp.
V6: `tocdepth`; rà định dạng tài liệu tham khảo sau khi giảm.

## Mâu thuẫn giữa các vai
- V1 (A6) muốn thêm so sánh với băm có muối; V3 (A1) cho thấy chính dịch vụ đang lộ băm từng VC. Không mâu thuẫn mà cộng dồn: sửa
  tuyên bố C theo cả hai, tách rõ "tầng chuỗi" (đúng) và "tầng dịch vụ" (hiện chưa đúng).
- V4 đề xuất thêm hình F, G (tăng trang) và V6 nhắc giới hạn 75 trang: đưa F, G vào **phụ lục**, không tính vào phần nội dung.
- A1–A4 có thể sửa ở mã thay vì sửa lời. Em chọn mặc định **sửa báo cáo cho trung thực** (trong phạm vi được giao). Sửa mã, kiểm
  thử và đo lại (nếu muốn) ghi vào `todo.md`, vì đó là việc trong `vnu-trust/` theo quy trình riêng.

## Chấm điểm (thang 10, theo trạng thái trước khi sửa)

| Tiêu chí | Điểm | Lý do |
|---|---|---|
| Đóng góp | 7,5 | Khung quản trị thi hành trên chuỗi và hệ thống chạy thật là rõ; tính mới so với EBSI và tuyên bố riêng tư cần thu hẹp |
| Phương pháp | 7,0 | Khoa học thiết kế, kiểm thử đột biến, tiêu chí đặt trước là điểm mạnh; mô hình đe doạ thiếu D16-bis, D17, D18 |
| Thực nghiệm | 6,5 | 34/35 số khớp dữ liệu; nhưng C dò một mục tiêu, khoảng tin cậy gas giả định độc lập, B có hiệu ứng thứ tự, thiếu thông tin tái lập |
| Trình bày | 8,0 | Văn phong học thuật, hình bảng rõ; vài đoạn dồn số, thuật ngữ chưa thống nhất |
| Thể thức | 8,0 | Phông, cỡ, bảng đủ nét, đánh số đúng; còn chính tả "khoá/khóa" và giãn dòng chờ quyết định |

**Nếu bảo vệ hôm nay, rủi ro ở đâu.** Rủi ro lớn nhất là **tuyên bố riêng tư** (A1–A4). Một thành viên hội đồng mở giao diện hoặc
đọc mã có thể chỉ ra: dịch vụ trả băm từng văn bằng qua hộp thư công khai, nhận bản rõ khi xác minh, và tập ẩn danh chỉ là lô.
Đây đúng là các điểm khoá luận dùng để phân biệt mình với Blockcerts. Rủi ro thứ hai là thí nghiệm C và khoảng tin cậy gas (A7, A8):
số đúng nhưng cách diễn giải mạnh hơn dữ liệu. Sửa lời cho đúng (mặc định) giảm phần lớn rủi ro; sửa mã thì tốt hơn nhưng cần đo lại.

## Phụ lục: phương án giảm tài liệu tham khảo (B25), 70 → 45

Giữ (45): chuẩn và tài liệu chính thức (20): W3C_DIDCore2022, W3C_VCDM2025, W3C_BitstringStatusList2025, RFC8032, RFC8785,
RFC9162, RFC5869, RFC7748, RFC9901, NIST_FIPS202, NIST_SP800_38D, NIST_SP800_132, OWASP_PasswordStorage, BIP39, SLIP0010,
EBSI_TrustModel, EDC_ELM, ToIP_TRQP2026, EDPB2025, Blockcerts2016. Khoa học (15): Allen2016, Preukschat2021, Sedlmeir2021,
Krul2024, Ambati2026, DeAlwis2025, Hevner2004, Peffers2007, Baldi2019, Zonneveld2026, Saramago2021, Merkle1987, Benet2014,
Blackshear2019Move, Turkanovic2018. Việt Nam (10): LuatBVDLCN2025, TT10_2026, ND88_2026, HEMIS_DDK2026, VNeID_LSVN2026,
DNCChain2026, NDAChain2025, TT65_2026, DDK_CongNhan2023, BLC_BacNinh2026.

Bỏ (25), kèm bỏ hoặc viết lại câu chỉ dựa vào nguồn đó: ANTD_BangGia2026, GDVN_DaiHoc2026 (bỏ "226 cơ sở, 2,78 triệu"),
VNU_TuyenSinh2026 (bỏ số chỉ tiêu), TT164_2016 (bỏ câu phí), LuatGDDT2023, VBSN2025 (bỏ khỏi khảo sát, Bảng 2.3),
NDAChain_TuoiTre2025 (bỏ "12 nút", NDADID chỉ nêu tên), Movement2024, W3C_DIDResolution, DIDWeb2023, DIDKey2022,
DIDEthr2023, DIDION2021 (Bảng 2.1 giữ, dẫn chung W3C_DIDCore), OpenID4VP2025, Looker_BBS2025, RFC9180 (HPKE nêu tên),
eIDAS2_2024, EBSI_Diploma, ToIP_Stack2022, OpenBadges2024, Eer2022, DeSalve2023, Zaeem2021, Muhle2018, Schardong2022.
