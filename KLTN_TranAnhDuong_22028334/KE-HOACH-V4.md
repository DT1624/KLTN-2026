# Kế hoạch cập nhật khoá luận (bản v4, soạn 30/11/2026) — CHỜ NGƯỜI DÙNG DUYỆT

Nguồn: soát v3 (DECISION_LOG vòng 74.2), tra cứu bối cảnh `nghien-cuu/boi-canh-vn-2026-11-30.md`,
quy tắc viết (memory feedback-viet-khoa-luan). Sửa trên bản sao `main_v4.tex` + `chapters_v4/`, giữ v3 nguyên.

## 0. Trạng thái sản phẩm làm căn cứ (đã kiểm 30/11)
- Hợp đồng: gói object 0x162ce…4541e (đang chạy), 302/302 test (aptos + movement), 4 module.
- Backend Go: unit + tích hợp phủ 84,3 %; đột biến; rào cấu hình NODE_ENV/VERIFY_ONCHAIN khớp TS.
- Giao diện: e2e trình duyệt 35 + 44 ca (fullnode giả có trạng thái); xác minh đọc cả dải bit (không lộ chỉ số);
  timeout fullnode 8 s/20 s; thông báo lỗi giao dịch dịch sang tiếng Việt.
- Đo sống 30/11 (eval-live/2026-11-30): 6 lượt, 18 loại giao dịch, 222 ca luồng trên chuỗi thật.

## 1. Văn phong (mọi chương)
- Bỏ giọng nhật ký: c3:122, 227, 274, 295; c4:52, 65, 93, 97; kl:44, 53; caption test-results "lần chạy gần nhất".
- Bảng review-findings (R1–R8) → bảng "rào chắn ↔ phép kiểm ↔ đột biến bắt được".
- Mã N/F/G/T giữ nếu có bảng chú giải; bỏ địa chỉ gói thử, tên tệp mã nguồn không cần thiết.
- "Đọc từng bit" đã giải quyết → chuyển từ Hạn chế/Hướng phát triển sang Giải pháp (c3) + đo lại.

## 2. Trích dẫn
- Sửa/bỏ URL trang chủ: VNU_Report2026, Prospects_Hedd2026, EDPB2025, ToIP_TRQP2026, ToIP_GovMetamodel2022,
  Blockcerts2016, Movement2024, Allen2016 (URL sai). Không tìm được link cụ thể ⇒ bỏ câu dẫn.
- Thêm URL cho văn bản pháp luật: TT10/2026 (vqa.moet.gov.vn…), TT13/2021, TT164/2016 (kiểm còn hiệu lực),
  Luật GDĐT 2023, Luật BVDLCN 2025, NĐ 88/2026, QĐ 1236/QĐ-TTg.
- Sửa c1:10: số liệu 2017–11/2023 đang gán nhầm cho TT13/2021 → nguồn đúng hoặc bỏ.
- Thay số cũ: "243 cơ sở, 2,3 triệu SV" → 226 cơ sở, ~2,78 triệu người học (GDVN 02/10/2026);
  vụ Đông Đô (không nguồn) → vụ 2026 có nguồn (Hà Nội >1.500 VBCC giả; Bắc Ninh 53 trường).
- Xoá 16 mục .bib không cite hoặc dùng QD749/QD131 nếu có chỗ hợp lý.

## 3. Chương 4 — đánh giá (đề xuất giữ/bỏ/đo lại)
| Phần | Đề xuất | Số liệu |
|---|---|---|
| A crypto máy khách | giữ | data/eval-v2 client-r* (20 lượt) |
| Ma trận giả mạo 15×600 | giữ, ghi rõ là phủ lớp không phải mẫu | như cũ |
| C máy xác nhận (riêng tư) | giữ — điểm khác biệt | như cũ |
| D Merkle + dải bit | giữ | như cũ |
| B + E2 độ trễ xác minh | ĐO LẠI trên chuỗi thật với verify.ts mới (chỉ đọc view, không tốn gas): k = 1, 4, 16, 64; ≥ 5 lượt; trung vị + IQR | mới |
| E1 gas neo lô + bảng live | THAY bằng eval-live 30/11 (gói đang dùng): anchor k=1/4/16/64, revoke lô, register_did… | có sẵn; thêm k=256 cần tx thật (hỏi) |
| Chi phí quy tiền / VC cho một đợt tốt nghiệp | THÊM, công thức + giá gas thật | tính từ eval-live |
| F/G tải dịch vụ cục bộ | rút gọn thành 1 đoạn | như cũ |
| Kiểm thử | THÊM: e2e trình duyệt, độ phủ Go 84,3 %, đột biến (Move 42, Go 28+22, giao diện), 222 ca luồng chuỗi thật | mới |
| So sánh giải pháp khác | THÊM bảng định lượng ước tính chi phí/VC: neo lẻ (kiểu Blockcerts) vs neo lô vs CSDL tập trung (TT10) | ước tính, ghi rõ |

## 4. Ảnh giao diện (chụp lại)
Trang chủ, ví (tạo/mở), két văn bằng, cấp lô (issuer), quản trị đơn vị cấp, xác minh 3 nhóm (đạt / bị thu hồi /
chuỗi không trả lời), lịch sử xác minh. Cách chụp: xem câu hỏi ở mục 6.

## 5. Bối cảnh & định hướng VN
- c1 Động lực: TT10/2026 (VBCC số, CSDL quốc gia), HEMIS (3,9/7 triệu văn bằng số hoá), VNeID (>900.000 văn bằng),
  bằng giả 2026 → khoảng trống: xác minh độc lập về mật mã, không phụ thuộc một CSDL trung tâm, quyền riêng tư.
- c2 Giải pháp liên quan: CSDL VBCC quốc gia, Đà Nẵng DNC-Chain ("lớp hỗ trợ xác minh"), NDAChain (permissioned PoA,
  NDADID), VBSN, EBSI/EDC, W3C VC 2.0 (Rec 15/05/2025).
- Kết luận / Hướng phát triển: lộ trình 6 hướng (bổ trợ CSDL VBCC; bộ chuyển đổi HEMIS → VC 2.0; tham chiếu số hiệu
  văn bằng để đối chiếu VNeID; lớp neo cắm được Movement/NDAChain; chuẩn VC 2.0 + BSL; ánh xạ ELM) — ghi là hướng
  nghiên cứu vì chưa có API công khai được xác minh.

## 6. Câu hỏi cần người dùng quyết
1. Ảnh giao diện: (a) commit + deploy bản mới lên Vercel/Render rồi chụp trên hệ thống thật; (b) chụp bản cục bộ
   nối chuỗi thật (chỉ đọc, ví thử sẵn có); (c) chụp môi trường e2e (fullnode giả).
2. Đo gas anchor_batch k=256 trên chuỗi thật (tốn ~0,05 MOVE/lượt, ví thử) hay dừng ở k=64?
3. Bản v4 riêng (main_v4.tex) hay sửa thẳng v3?

## 7. Thứ tự làm sau khi duyệt
Đo lại (B/E2) → chụp ảnh → c4 → c3 → c1/c2 → kết luận → bib → build + soát trích dẫn từng URL → báo cáo khác biệt.
