# Digest khoá luận v3 (03/12/2026)

Đề tài: *Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN*.
Báo cáo: `main_v3.tex` → `out/KLTN_TranAnhDuong_22028334.pdf` (97 tr.; chương 1–5 = 67 tr.). Mã: `../vnu-trust/`
(hợp đồng `contracts-v2/`, dịch vụ `backend-go/`, giao diện `frontend/`). Số liệu: `data/eval-v2/` (cục bộ),
`../vnu-trust/eval-live/` (chuỗi thật), sinh macro qua `tools/plot_v3.py`, `tools/plot_live.py` → `source/v3/chart3/`,
`source/v3/live/`. Tham chiếu dưới dạng `tệp:dòng` (thư mục `chapters_v3/`) hoặc nhãn LaTeX.

## Ch.1 Giới thiệu (`c1_gioi_thieu.tex`, 5 tr.)
- Động lực (c1:10–20): xác minh là thủ tục hành chính (37.436 hồ sơ, 4,74 % không công nhận 2017–11/2023; TT65/2026 tối đa
  30 ngày làm việc; phí 250–500 nghìn đồng); bằng giả 2026 (chuyên án Hà Nội có giảng viên; Bắc Ninh 110 cơ quan, 53 trường);
  hạ tầng số: TT10/2026, NĐ88/2026, HEMIS 3,9/7 triệu, VNeID >900.000, 226 cơ sở, 2,78 triệu người học.
- Ba giới hạn mô hình tra cứu (c1:14): không tự kiểm; để lại dấu vết; không biểu diễn thẩm quyền. Vị trí: lớp bổ trợ như
  DNC-Chain (c1:16). Khoảng trống: de Alwis (63 bài), Schardong, Sedlmeir.
- Bài toán (sec:bai-toan, c1:22–33): 4 tác nhân; luồng cấp và luồng xác minh; ĐHQGHN 21.380 chỉ tiêu, 166 chương trình.
- Mục tiêu (sec:cau-hoi, c1:35–46): MT1 kiến trúc trọn vòng đời, chuỗi không chứa người nhận/băm từng VC; MT2 khung quản trị
  (phạm vi, thời hạn, ≤2 cấp uỷ quyền, thu hồi), mỗi quy tắc có phép kiểm; MT3 hiện thực + đánh giá (kịch bản đầu cuối,
  gian lận bị phát hiện đúng nguyên nhân, đo lặp được). Phạm vi: không tiết lộ chọn lọc thuộc tính/ZKP; testnet; không người dùng thật.
- Phương pháp (sec:phuong-phap): khoa học thiết kế (Hevner, Peffers). Đóng góp (sec:dong-gop): 4 mục, có tự đánh giá mức độ.

## Ch.2 Cơ sở lý thuyết (`c2_co_so_ly_thuyet.tex`, 10 tr.)
- Ba thuộc tính tin cậy (sec:thuoc-tinh), SSI (sec:ssi), DID/VC/ví (sec:ha-tang; Bảng tab:v2-did-method, tab:v2-status —
  chọn dải bit đặt trên chuỗi), mật mã (sec:mat-ma: Ed25519, SHA3, Merkle + tiền tố RFC9162, X25519/HKDF/AES-GCM, PBKDF2
  600k, BIP39/SLIP10, tiết lộ chọn lọc), blockchain (sec:blockchain: vì sao cần; EDPB 02/2025 đoạn 52; NDAChain PoA).
- Ba tầng niềm tin (sec:ba-tang, Krul 2024; Hình fig:v2-trust-propagation; TRQP 2.0 hoãn truy vấn uỷ quyền).
- Khảo sát (sec:khao-sat): Blockcerts/Baldi/Zonneveld; EBSI/EDC; Open Badges, ToIP, EduCTX, Saramago, Eer, De Salve; VN:
  CSDL quốc gia, NDAChain, DNC-Chain, VBSN. Bảng tab:v3-vn-compare, tab:v3-survey. Khoảng trống G1–G7 (tab:v3-gap;
  G2–G5 xử lý trực tiếp; G6 người dùng: Ambati 2/47).

## Ch.3 Giải pháp (`c3_giai_phap.tex`, 25 tr.)
- Yêu cầu F/N (tab:v3-func, tab:v3-nonfunc; N2 dữ liệu tối thiểu, N7 ngưỡng mở ví 1 s/niêm phong 10 ms, N9 gas). Nguyên tắc (sec:nguyen-tac).
- Kiến trúc: 7 luồng (Hình 3.1), ba lớp theo "bị chiếm thì mất gì" (sec:ba-lop): chuỗi (4 mô-đun Move), dịch vụ Go (không trên
  đường tin cậy), trình duyệt (khoá + bản rõ).
- Quản trị (sec:khung-quan-tri): 4 mức, mặt nạ bit (tab:v2-mask), uỷ quyền 2 cấp 3 ràng buộc (tab:v2-delegation), thu hồi lan
  xuống không vô hiệu VC đã cấp, chuyển gốc 2 bước, bất đối xứng cấp/thu hồi (sec:bat-doi-xung), phiên bản bản ghi, phân quyền (tab:v3-role).
- Dữ liệu (sec:mo-hinh-du-lieu): neo lô N≤256 (eq:la, eq:nut), anchor_batch, bằng chứng ≤8 nút; 3 dải bit 131.072 (64 khối),
  chỉ số ngẫu nhiên; reissue nguyên tử; did:vnu; VC 2.0 (Đoạn mã 3.1).
- Giao nhận (sec:ma-hoa): phong bì 2 người nhận ECIES; hộp thư mù (eq:the, eq:bimat), xoá 30 ngày; két IndexedDB mã hoá.
- Chia sẻ/xác minh (sec:xac-minh): liên kết có hạn, khoá trong fragment, 410 khi hết hạn; 3 nhóm phép kiểm (tab:v3-checks),
  ma trận kết luận (tab:v3-matrix); đọc cả dải bit get_status_list (7 lời gọi); timeout 8 s/20 s; báo cáo máy chủ chỉ tham khảo.
- Đánh đổi (tab:v3-tradeoff). Hiện thực (sec:hien-thuc): ~1.950 dòng Move; dịch vụ kiểm 5 điều + hỏi lại trạng thái; ví
  không SDK (gói ~410 KB vs 4,98 MB); 2 ảnh UI, còn lại Phụ lục A. Kịch bản (tab:v3-scenarios), khôi phục khoá (sec:khoi-phuc),
  mô hình đe doạ D1–D16 (tab:v3-threat).

## Ch.4 Thực nghiệm (`c4_danh_gia.tex`, 19 tr.)
- Thiết lập (sec:thiet-ke-dg; tab:v3-eval-design, tab:v3-eval-env): 5 nguyên tắc (đột biến; nhiều lượt độc lập, trung vị+IQR;
  cô lập/ghim CPU; ví mới mỗi lượt trên chuỗi; …).
- Kiểm thử (tab:v3-tests): Move 302/302 (197 phép vi phạm), đột biến Move 42/42, Go 28/28 + 22/22, đối chiếu giao dịch 249/249,
  parity 296/296, giao diện; độ phủ Go 84,3 %; rào chắn ↔ phép kiểm (tab:v3-barriers). Ma trận giả mạo 15 lớp × 600 = 9.000 đúng
  (tab:v3-tamper). Luồng chuỗi thật 222 = 206 ca + 16 khung; 9 ca chỉ ghi nhận; UI thật 10/12 lượt hợp lệ, trung vị 4,97 s.
- A (tab:v3-crypto, 20 lượt): mở ví 83 ms; niêm phong 4,6 ms; phong bì 2.388 B vs VC 1.321 B; drift nửa lượt ≤7 %.
- B (fig:live-verify): đọc cả dải 2,4–3,9 s (k=1…256, gồm nghỉ 250 ms), trừ nghỉ 0,94–2,42 s; đọc từng chỉ số chậm 4,7× ở k=16.
- C (tab:v3-oracle): băm từng VC khôi phục 20/20 trong 659 ms; lô N≥2: 0/20 (17.644 thử); N=1 khôi phục được.
- D (fig:v3-merkle, fig:v3-statuslist): dựng cây 256 ~3 ms; dải nén ~281 B ở 10k VC, 1 % thu hồi.
- E (186 giao dịch, 11 lượt; fig:live-anchor-gas, fig:live-storage, eq:gas R²=0,995, tab:live-anchor-fit, fig:live-pervc,
  tab:live-cost, tab:live-tx-gas, fig:live-txlat): lô 256 = 45 gas/VC (đo), ≤114 (mô hình, dải trống); lẻ 518; đợt 5.000 người
  ≤0,14 MOVE vs 2,59; giao dịch khác <600 gas; độ trễ ghi 1,31 s (gửi→xác nhận 0,68 s).
- F/G (sec:tn-load): cục bộ, 490.000 yêu cầu, 0 lỗi, p95 max 123 ms.
- Thảo luận (sec:thao-luan): kết luận được/không được; yếu tố sai lệch (khái niệm, nội tại, ngoại tại, vận hành).

## Ch.5 Kết luận (`ket_luan.tex`, 8 tr.)
- Đối chiếu MT1–MT3 (tab:v3-goals: Đạt trừ lô 1; Đạt; Đạt ở mức kiểm chứng khái niệm). Điểm mới: cách ghép trả lời 3 câu hỏi.
- 10 hạn chế (gốc tập trung + quyền nâng cấp; một khoá/đơn vị; lô 1; giữ khoá; phụ thuộc nút công khai/IPFS; chưa tích hợp CSDL
  quốc gia; giới hạn cấu hình; độ chắc số đo; 2 hành vi dịch vụ chưa đặc tả; did:vnu chưa đăng ký, chưa người dùng).
- Hướng ngắn hạn 6, dài hạn 6 (danh sách đánh số).

## Phụ lục A (`phu_luc.tex`): 8 hình UI theo vai trò.
## Tài liệu tham khảo: 70 mục (34 chuẩn/tài liệu chính thức, 19 khoa học, 17 nguồn VN). Mục tiêu mới: 40–45.
