# Tình trạng khoá luận bản v3

**Bản đang dùng:** `main.tex` → `./build.sh` → `build/main.pdf` (73 trang, 0 tràn lề, 0 tham chiếu hỏng).
Mô tả hệ thống mới (hợp đồng v2 neo Merkle + dải bit, hộp thư mù, két, xác minh trong trình duyệt); chỉ trình bày backend Go.

## Cấu trúc

| Chương | Tệp | Nội dung chính |
|---|---|---|
| 1 | `chapters/c1_gioi_thieu.tex` | Động lực, bài toán, mục tiêu, phương pháp, đóng góp chính |
| 2 | `c2_co_so_ly_thuyet.tex` | SSI, DID/VC, mật mã (Merkle, mã hoá lai), blockchain, ba tầng niềm tin, khoảng trống |
| 3 | `c3_giai_phap.tex` | Kiến trúc ba lớp, quản trị niềm tin, neo lô + dải bit, hộp thư mù, xác minh, đánh đổi, hiện thực (ngắn) |
| 4 | `c4_danh_gia.tex` | Kiểm thử, ma trận giả mạo, 7 thí nghiệm đo nhiều lượt |
| 5 | `ket_luan.tex` | Kết quả theo mục tiêu, hạn chế, hướng phát triển |

## Nguồn hình, bảng, số liệu

- Hình TikZ mới: `figures/diagrams/{kien-truc,luong-v3,neo-lo,cap-lo,xac-minh-v3,vong-doi-did}.tex`.
- Bảng: `tables/`. Không sửa `source/v2/table/` (bản v2 dùng chung).
- Số liệu thô: `data/eval-v2/` → `python3 tools/plot_v3.py` → `generated/eval/` (biểu đồ, bảng, `numbers.tex`).
  Mọi con số trong văn bản Chương 4–5 là macro lấy từ dữ liệu; số kiểm thử chỉ phía Go ở `tables/testnums.tex`.
- Ảnh giao diện: `images/giao-dien/v3-*.png`, chụp bằng `vnu-trust/frontend/scripts/thesis-shots.mjs` (môi trường kiểm thử).
- Bản v3 trước khi cập nhật: `backup_v3_truoc_cap_nhat/`.

## Còn có thể làm

- Chạy lại vòng đời trên chuỗi thật để Bảng 4.7 có số mới (hiện là 6 lượt ngày 25/11). Gửi giao dịch thật: cần người dùng đồng ý.
- Triển khai bản demo theo `vnu-trust/deploy/HUONG-DAN-TRIEN-KHAI-V2.md`.

## Đợt sửa 04/12 theo nhận xét phản biện tự động

- Chương 3 thêm Mục 3.3 "Định danh số": vai trò định danh, cú pháp `did:vnu:<địa chỉ>`, DID Document (Đoạn mã 3.1),
  bốn thao tác (Bảng 3.3), định danh trong phép xác minh, xoay khoá chỉ nêu như hướng (chưa hiện thực), an ninh/riêng tư.
- Sửa: chữ ký VP không chống chuyển tiếp (Ch2, Ch3, Ch5); nơi phục vụ mã giao diện thành D21; lịch sử xác minh vào D11;
  ba điểm còn phải tin lên tóm tắt, Ch1, Ch5; Đóng góp 2/3 viết lại (neo lô không mới, Blockcerts đã có); mức tuân thủ
  VC 2.0 (chữ ký tách rời, credentialStatus không ký, VP còn ngữ cảnh 1.1); gói xuất bản không kèm mã nguồn.
- Hình 2.1 vẽ lại bằng TikZ (`figures/diagrams/lan-truyen-niem-tin.tex`); "Bit 4" → bit 2; nhãn Mục 3.8 sửa; 0,13 → 0,14 MOVE
  (làm tròn lên); bảng kiểm thử gộp theo lớp; MOVE quy cho 1.000 văn bằng; bỏ cột MOVE ở bảng gas giao dịch.
- Bảng: bỏ tô nền hàng tiêu đề (người dùng muốn nền trắng), ô `p{}` căn trái; DOCX kẻ viền từng ô.
- Chuyển sang Phụ lục B: bảng thành phần hệ thống, kịch bản, rào chắn, môi trường đo; hai ảnh giao diện sang Phụ lục A.
- Chương 1–5: 73 trang (giới hạn 75). Bổ sung tham khảo DDK_TraCuuVB2023 (phần mềm tra cứu của Cục QLCL).

## Đợt sửa 04/12 (lần 2) theo nhận xét phản biện
- Cú pháp did:vnu: ghi rõ ví/dịch vụ sinh `did:vnu:<địa chỉ>` (bản triển khai a84795a; dữ liệu eval-live/2026-12-04 chỉ có dạng này),
  hợp đồng chỉ kiểm tiền tố + hậu tố địa chỉ (≤128 byte) nên còn nhận dạng cũ `did:vnu:issuer:<địa chỉ>`.
- Liên kết địa chỉ ↔ tên tổ chức: viết lại đúng hiện trạng (tên là nhãn tự khai trong chỉ mục; chứng thư phê duyệt chỉ có
  địa chỉ, phạm vi, thời hạn, bộ xác minh không đọc) → thành hướng phát triển. Bit 5 đổi tên "Quyền uỷ quyền lại".
- Thêm đối chứng VN: hệ thống tra cứu VBCC trên TomoChain (2021, TNCK_NQA2021), bằng sáng chế US11886557 của ĐHQG-HCM (Tran2024Patent).
- Bảng 3.8, ma trận, D8 bỏ "người khác trình bày"; thêm D22 (chuyển tiếp/phát lại liên kết). DID Document: ghi hai chỗ lệch
  (publicKeyHex, created) cạnh Đoạn mã 3.1. Bỏ "cùng loại thực thể" ở Ch5.
- "Hình~\ref" (dấu cách không ngắt) toàn văn; trang chỉ có hình/bảng canh từ trên. Bảng mô hình đe doạ chuyển sang Phụ lục B,
  Mục 3.9 có đoạn gom 22 hành vi thành 5 nhóm. Chương 1–5: 74 trang.

## Đợt viết lại 04/12 (lần 3) theo nhận xét "đọc như báo cáo kiểm toán"
- Bằng chứng cú pháp DID: `review/bang-chung-did-eval-live.md` (66/66 giao dịch register_did của đợt đo, đọc lại từ fullnode).
- Viết lại Ch3 (văn bằng xuyên suốt của Nguyen Van A), Ch4, Ch5; Ch1/Ch2 mở chương bằng câu hỏi; Mục 5.2 bỏ khuôn "Hệ quả:".
- Bảng: gộp 2.3+2.4 (`related-compare.tex`), gộp 3.2+4.10+5.1 (`req-evidence.tex`); bỏ bảng môi trường đo, thành phần hệ thống,
  kịch bản, Bảng 3.7 (giữ Hình neo-lo); chuyển tab-anchor-fit, tab-tx-gas sang Phụ lục C; bỏ cột "Lặp lại" Bảng 4.1. Còn 24 bảng.
- Ngoại lệ "lô một văn bằng" nêu đầy đủ ở Mục 4.5 và 5.2; số chủ chốt (11,5 lần, <2 s, 107 gas) chỉ ở tóm tắt và Ch4.
- Chương 1–5: 62 trang; toàn văn 99 trang. Sao lưu trước khi viết lại: `review/backup-0412-truoc-viet-lai/`.

## 04/12 — vòng phản biện 4 (gọn giọng biên tập)
- Tóm tắt VI/EN đoạn 3: bỏ cận trên 107 gas; "băm không muối"; "13 lớp giả mạo trong ma trận kiểm thử"; "mạng thử nghiệm Movement"; hạn chế rút còn 1 câu (đủ ở 5.2); EN dùng "11.5".
- Mở chương: chỉ Ch3, Ch4 còn câu hỏi; Ch1, Ch2, Ch5 viết lại 2–3 câu.
- Xoá 3 câu ghi chú biên tập (cuối 4.5, đầu 4.9.3, đầu 5.2).
- Khôi phục hạn chế: phong bì chưa nhận chưa có hạn xoá (đã kiểm: purge_after chỉ đặt khi ack).
- 2.3: "Theo nhận định của khoá luận" cho Open Badges/ToIP. Phụ lục A: câu mở mới, bỏ câu 12 mục/trang. Bớt vài "của A" ở 3.5–3.7.
- Kho github.com/DT1624/KLTN-2026 trả 404 khi truy cập ẩn danh (đang riêng tư).

## 04/12 — vòng phản biện 5 (văn phong, liên kết, lập luận)
- TN C: nói rõ kẻ tấn công (định danh UUID 122 bit trong nội dung băm = muối; neo từng VB thì định danh nằm trên chuỗi; lô 1 VB chỉ lộ với người biết định danh; tách trường hợp nắm CSDL dịch vụ). Sửa §3.5, §4.5, §4.9.2–3, §5.2, tóm tắt VI/EN. Đã kiểm eval-client.mts (B), vcBuild.ts:163, lookup.go.
- §1.3 thêm đoạn phân biệt giá trị pháp lý (TT10) và bằng chứng kỹ thuật; §5.3.3 hướng 1 thêm gắn chứng thư chữ ký số.
- Ch5: mở chương gọn; §5.1.1 mở bằng ba giới hạn ở §1.1, rút các mục tiêu; §5.1.2 bỏ nhắc lại từng hệ thống.
- Câu nối: sau Bảng G1–G7; đầu §3.4 (G3, N1); §3.7.2 ba nhóm ↔ thuộc tính; đầu §3.9; đầu TN A, B, D, E, F/G nêu yêu cầu.
- §1.1 đưa luận điểm lên trước; §2.1.4 câu chủ đề, rút định nghĩa Merkle; §4.1 cấu hình máy đo xuống chú thích; §4.4 mốc so sánh, không đặt ngưỡng; §4.6 câu kết về trần 256 (hằng số MAX_BATCH của status_list); §4.7.4 chuyển định nghĩa vào văn, bảng bỏ 2 cột n và IQR tổng.
- Lập luận thêm: chi phí quét hộp thư (con trỏ localStorage) + hạn chế ở §5.2; mặt nạ theo loại, không theo ngành + hạn chế; đơn vị sâu hơn khoa; lý do Move vs EVM, chạy cả Aptos/Movement (lý do chọn Movement thay Aptos: CHỜ TÁC GIẢ).
- Bảng ma trận giả mạo thêm cột "Đe doạ" (T↔D), câu về D không kiểm bằng ma trận.
- 99 trang, chương 62 trang, 0 tràn lề, 0 tham chiếu hỏng.
- 05/12: bảng nới đúng khổ chữ (đo bằng tools tạm, lệch ≤1,5pt); lề đã đúng quy định; rà chính tả (âm tiết hợp lệ 100%, kiểu bỏ dấu cũ thống nhất, không cách kép/dấu câu sai trong DOCX); bỏ nhấn mạnh thừa (đậm số liệu Ch4, nghiêng vai trò/bước ở Ch3); danh mục viết tắt 44→28 mục (bỏ API, CID, CORS, HTTP, KiB, REST, TRQP, CPU, IP, JSON, PDF, QR, Ed25519, X25519, ECIES, MOVE); MOVE giải thích tại chỗ ở §4.6.
- 05/12: vẽ lại 8 sơ đồ (Hình 2.1, 3.1–3.7) theo một bảng màu (sdNen/sdChuoi/sdDV/sdNhan trong main.tex); sơ đồ tuần tự dùng dải giai đoạn, đường đời ở lớp nền, nhãn nền trắng, ghi chú dưới hình; Hình 3.2 tiêu đề lớp trong vùng nền, hai hành lang mũi tên; Hình 3.5 chỉ số tách rời, bỏ đường chấm. Biểu đồ số liệu và ảnh chụp màn hình giữ nguyên.
- 05/12: rút chú thích hình còn ý chính (dài nhất ~110 ký tự thay vì ~490); chi tiết đọc hình chuyển vào chú giải biểu đồ, một câu chung ở §4.1 (điểm = trung vị, thanh = độ phân tán) và văn bản quanh Hình 3.2, 3.5.
