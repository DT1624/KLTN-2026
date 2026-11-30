# Slide bảo vệ khoá luận

Bộ slide 25 trang (21 trang trình bày, khoảng 22 phút, và 4 trang dự phòng cho phần hỏi đáp), bám theo
khoá luận bản v3 (`main_v3.tex`). Phong cách đơn giản: nền trắng, chữ đen, một màu nhấn xanh UET, bảng
ba đường kẻ, không thẻ số liệu hay hiệu ứng. Slide được dựng bằng mã để mọi con số truy được về dữ liệu
đo thô.

Bản cũ (31 trang, nhiều màu, ngày 14/11) vẫn giữ: `build/deck_cu.js` + `build/kit_cu.js`, đầu ra ở `out/cu/`.

| Tệp | Nội dung |
|---|---|
| `out/KLTN_bao_ve.pptx` | Bộ slide PowerPoint, có ghi chú lời nói ở từng trang |
| `out/KLTN_bao_ve.pdf` | Bản PDF vector, phông nhúng, chữ chọn được |
| `KICH-BAN.md` | Kịch bản nói theo từng slide (sinh từ ghi chú), câu hỏi dự kiến |
| `data/` | Dữ liệu đo thô (JSON) chép từ `vnu-trust/.bench/`; `data/giao-dien/` là ảnh giao diện đã cắt |
| `build/` | `deck.js` (nội dung từng slide), `kit.js` (theme, bố cục, bảng, sơ đồ), `data.js` (đọc số liệu) |
| `tools/` | `preview.py` (vẽ lại và kiểm chữ tràn, chồng lấn), `export_pdf.py` (xuất PDF) |

## Dựng lại

```bash
cd slides/build
npm install            # lần đầu: cài pptxgenjs (node_modules không đưa vào git)
node deck.js           # -> out/KLTN_bao_ve.pptx, out/trace.json, ../KICH-BAN.md
cd ..
python3 tools/preview.py      # -> out/render/slide-NN.png, out/render/qa.txt (cần Pillow, matplotlib)
python3 tools/export_pdf.py   # -> out/KLTN_bao_ve.pdf
```

Phông Calibri được đọc từ `/mnt/c/Windows/Fonts` (WSL). Bản PDF do `export_pdf.py` dựng lại theo cùng
toạ độ với `.pptx`. Muốn PDF giống hệt PowerPoint: mở `.pptx` rồi chọn *Lưu thành PDF*.

## Nguồn của các con số

| Slide | Số liệu | Nguồn | Ngày đo |
|---|---|---|---|
| 15 | 288 phép kiểm hợp đồng, độ phủ 99,61%, đột biến 25/25 + 11/11, các bộ kiểm | `./scripts/test.sh` (TẤT CẢ ĐẠT) | 13/11/2026 |
| 16 | Ma trận giả mạo: 390 biến thể, 8 kịch bản | `data/eval-ts/tamper.json` ← `scripts/eval/tamper-matrix.mjs` | 13/11/2026 |
| 17 | Xác minh 8 VC theo quy mô dữ liệu: 354 → 42 → 17 ms; quét tải 175.000 yêu cầu, 0 lỗi | `data/eval/scale.json`, `data/eval-ts/scale.json`, `data/eval-ts/sweep.json` | 11/11, 13/11 |
| 18 | Đọc theo lô 772 ms; ghi ≈ 1,0 s (26/26 giao dịch thật); 171–428 gas; thời gian khôi phục giá trị băm | `data/eval-ts/chain-batch.json`, `data/eval-ts/write-latency.json`, `data/eval/oracle.json` | 11/11, 13/11 |
| 24 | Thời gian vét cạn mật khẩu | `data/eval/crypto.json` (bảng trong Chương 4 khoá luận) | 11/11/2026 |
| 25 | Số lần gọi view trước/sau khi đọc theo lô | `data/perf-views-{before,after}.json` | 13/11/2026 |

Các giao dịch ghi được gửi từ 4 ví thử mới tạo, chỉ gọi các hàm định danh của chính ví đó; địa chỉ và mã
giao dịch nằm trong `write-latency.json`.

## Đổi giao diện

- **Màu và phông:** `THEME` và `HEX` trong `build/kit.js`. Màu nhấn duy nhất là `HEX.accent` (xanh UET);
  `HEX.red` chỉ dùng cho "không hợp lệ / bị từ chối".
- **Khung trang:** ba bố cục trong `makePres()`: `TIEU_DE` (bìa), `NOI_DUNG` (tiêu đề cùng vị trí, vạch
  nhấn dưới tiêu đề, chân trang, số trang), `KET_THUC`.
- **Thành phần:** `bullets()`, `table()` (ba đường kẻ, không tô nền), `node()` (ô sơ đồ viền mảnh).

## Tự kiểm đã làm

- `tools/preview.py`: **0 vấn đề** (chữ tràn ô, từ bị cắt, chồng chữ, vượt mép).
- Đối chiếu số liệu với khoá luận v3 (Chương 4 và Kết luận).
