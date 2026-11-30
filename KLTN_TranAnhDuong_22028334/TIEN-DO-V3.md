# Tình trạng khoá luận bản v3

**Bản đang dùng:** `main_v3.tex` → `./build_v3.sh` → `out_v3/main_v3.pdf` (73 trang, 0 tràn lề, 0 tham chiếu hỏng).
Mô tả hệ thống mới (hợp đồng v2 neo Merkle + dải bit, hộp thư mù, két, xác minh trong trình duyệt); chỉ trình bày backend Go.

## Cấu trúc

| Chương | Tệp | Nội dung chính |
|---|---|---|
| 1 | `chapters_v3/c1_gioi_thieu.tex` | Động lực, bài toán, mục tiêu, phương pháp, đóng góp chính |
| 2 | `c2_co_so_ly_thuyet.tex` | SSI, DID/VC, mật mã (Merkle, mã hoá lai), blockchain, ba tầng niềm tin, khoảng trống |
| 3 | `c3_giai_phap.tex` | Kiến trúc ba lớp, quản trị niềm tin, neo lô + dải bit, hộp thư mù, xác minh, đánh đổi, hiện thực (ngắn) |
| 4 | `c4_danh_gia.tex` | Kiểm thử, ma trận giả mạo, 7 thí nghiệm đo nhiều lượt |
| 5 | `ket_luan.tex` | Kết quả theo mục tiêu, hạn chế, hướng phát triển |

## Nguồn hình, bảng, số liệu

- Hình TikZ mới: `source/v3/fig/{kien-truc,luong-v3,neo-lo,cap-lo,xac-minh-v3,vong-doi-did}.tex`.
- Bảng: `source/v3/table/`. Không sửa `source/v2/table/` (bản v2 dùng chung).
- Số liệu thô: `data/eval-v2/` → `python3 tools/plot_v3.py` → `source/v3/chart3/` (biểu đồ, bảng, `numbers.tex`).
  Mọi con số trong văn bản Chương 4–5 là macro lấy từ dữ liệu; số kiểm thử chỉ phía Go ở `source/v3/table/testnums.tex`.
- Ảnh giao diện: `images/giao-dien/v3-*.png`, chụp bằng `vnu-trust/frontend/scripts/thesis-shots.mjs` (môi trường kiểm thử).
- Bản v3 trước khi cập nhật: `backup_v3_truoc_cap_nhat/`.

## Còn có thể làm

- Chạy lại vòng đời trên chuỗi thật để Bảng 4.7 có số mới (hiện là 6 lượt ngày 25/11). Gửi giao dịch thật: cần người dùng đồng ý.
- Triển khai bản demo theo `vnu-trust/deploy/HUONG-DAN-TRIEN-KHAI-V2.md`.
