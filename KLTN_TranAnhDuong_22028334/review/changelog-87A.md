# Nhật ký TASK 87.A — Chương 3, Chương 4, bảng/hình, phụ lục

Phạm vi đã sửa: `chapters_v3/c3_giai_phap.tex`, `c4_danh_gia.tex`, `phu_luc.tex`, `source/v3/table/*`, `source/v3/fig/xac-minh-v3.tex`,
`tools/plot_v3.py`, `tools/plot_live.py` (+ tệp sinh lại `source/v3/chart3/*`, `source/v3/live/numbers-live.tex`). Không build.
Bản trước khi sửa: `/tmp/claude-1001/s/028154346616/scratchpad/` (có thể mất khi khởi động lại máy).

## Mức A
- A1 (hộp thư lộ băm): c3:31, c3:53, c3:176 (thêm câu); D11 trong `threat-model.tex`; c4:90 (tầng chuỗi so với tầng dịch vụ); c4:169; c4:183 (phạm vi tuyên bố).
- A2 (báo cáo máy chủ tuỳ chọn, mặc định tắt): c3:53, c3:225, c3:264; c4:55 (các lần đo bật báo cáo để so sánh); `nonfunctional.tex` N4; `fig/xac-minh-v3.tex` nhãn pha "Đối chiếu (tuỳ chọn, mặc định tắt)".
- A3 (DID đơn vị cấp là cảnh báo): c3:206, c3:221 (ma trận), c3:290 (lộ khoá: văn bằng cũ vẫn hợp lệ kèm cảnh báo); `verify-checks.tex` dời phép DID đơn vị sang hàng cảnh báo; `threat-model.tex` thêm D19.
- A4 (ẩn danh mức lô): c3:145, c3:200, c3:235; `onchain-exposure.tex` hàng Trạng thái; `design-tradeoff.tex` hai ô; c4:79, c4:169.
- A5 (tin nút đầy đủ): c3:14, c3:198, c3:295; `threat-model.tex` thêm D17, D18 (D18 gồm cả khoá QTV thu hồi vĩnh viễn được DID và gốc); c4:167.
- A6 (băm có muối): đoạn mới c4:90, dẫn `EDPB2025`.
- A7 (một mục tiêu, 20 lần đo): c4:88, c4:169 ("dưới hai giây cho toàn bộ không gian"); chú thích `tab-oracle` sinh từ `plot_v3.py`.
- A8 (độc lập của hồi quy): c4:125 bỏ "khác 0 có ý nghĩa", nêu dữ liệu gom cụm theo lượt, kết luận dựa vào hệ số k, c; c4:177.
- M-1 (thu hồi cả lô hai bước + lý do): c3:96; c3:295 ("bằng hai giao dịch").
- C-1 (so loại với chuỗi): c3:198; `verify-checks.tex` hàng "Loại khai trong văn bằng khớp loại neo cùng R".

## Mức B
- B1: c3:145 (dịch vụ chọn chỉ số, trình duyệt không kiểm); c4:183.
- B2: `verify-checks.tex` cột "Phát hiện được" hàng chỉ số; c4:183.
- B3: c3:151 viết trung tính ("kho tài liệu đánh địa chỉ theo nội dung, có thể ghim lên IPFS"), bỏ Pinata. Ghi chú: dữ liệu đo
  `vnu-trust/eval-live/2026-12-01/raw/round-9.json` có bước "POST /ipfs/pin (Pinata that)", còn `config.go` mặc định `mock`;
  không xác định được cấu hình hiện tại nên viết trung tính.
- B4: c3:151 (không hỗ trợ xoay khoá); `requirements.tex` F1 "Đăng ký và cập nhật định danh".
- B5: c3:176; D11.
- B12: c4:10 (Peffers, `Peffers2007`).
- B13: `tools/plot_v3.py` `load_all` sắp theo số lượt (`_natkey`); chạy lại ⇒ `\ADRIFT` 7,0 → 5,6. Các tệp chart3 khác không đổi.
- B14: c4:77 (thứ tự k cố định, không khởi động; "bảy lời gọi" thành giả thuyết); c4:177; `eval-env3.tex`.
- B15: c4:77 (gộp \LvOldRatio=4,7× và đã trừ nghỉ \LvOldNetRatio=7,1×); c4:177 (đợt khác, phiên bản khác, k≤16, tuần tự).
- B16: `eval-env3.tex` thêm gói 0x162ce175…4541e, Render/Neon vùng Singapore (theo `deploy/render.yaml`, hướng dẫn triển khai), RTT \LvVerRtt=273 ms,
  thứ tự k, Ubuntu 24.04/WSL2, Playwright 1.65 (`e2e-ui/package-lock.json`), aptos CLI 7.11 / movement CLI 7.4, hàng "Dữ liệu và script".
  Bỏ: commit (dữ liệu đợt hai ghi `dirty: true`), phiên bản nút đầy đủ, script kiểm giao diện thật (không tìm thấy).
- B17: Phụ lục B mới trong `phu_luc.tex` (`chap:phu-luc-do`) gồm `fig-sweep`, `fig-scale`; c4:158 trỏ tới.
- B18: c4:171 (45–114 gas/VC kèm điều kiện); ket_luan thuộc agent khác.
- B19: c4:62 (N7 theo trung vị; macro mới \ASEALMAXP=8,21, \ASEALPNF=13,8, \ASEALMAX=17,4); `nonfunctional.tex` N7 "Trung vị".
- B20: c4:57 (hai đỉnh; \LvUiSlowN=2 lượt ~10 s: \LvUiMax=10,5 và \LvUiSecond=9,8 chưa rõ nguyên nhân).
- B21: tách câu ở c4:57, c4:62, c4:169, c4:171.
- B22: `vc-type-mask.tex` "Loại chứng thực" → "Loại văn bằng"; `trust-layer-survey.tex` "bên phát hành" → "đơn vị cấp".
  Không còn "khóa" trong các tệp thuộc phạm vi. Giữ nguyên chuỗi giao diện "Tất cả chứng chỉ còn hiệu lực" (trích nguyên văn).
- Phạm vi/hạn chế (A1, A4, A5, B1, B2, L-8, số đo trên gói đang triển khai): c4:179, c4:183.
- C (kèm khi đụng đoạn): phong bì chưa nhận chưa có hạn xoá c3:180; R² "gần trọn vẹn" → "phần lớn biến thiên" + sai số phần dư c4:171.

## Script và số
- `plot_v3.py`: sắp tự nhiên; thêm 3 macro niêm phong; chú thích tab-oracle. `plot_live.py`: thêm \LvOldNetRatio, \LvUiSecond, \LvUiSlowN.
- Số đổi: \ADRIFT 7,0 → 5,6 (tự sinh). Số mới đều là macro sinh từ dữ liệu; các số gõ tay mới: "dưới hai giây" (tab-oracle 1.740 ms),
  "quanh 5 ms, tăng ≤ 1,5 ms" (fig-scale: 5,017 ms lớn nhất; 3,199→4,650 ms), "khoảng 10 s".
- \cite dùng thêm: `Peffers2007`, `EDPB2025` (đã có trong references.bib, nằm trong danh sách giữ của B25).

## Bỏ qua
- B6–B11, B23–B25: ngoài phạm vi (c1, c2, ket_luan, front, main_v3, references.bib).
- Sai số theo cụm trong `plot_live.py` (A8 tuỳ chọn): không làm; chỉ sửa lời.
- C khác (X25519 dùng chung khoá, lan truyền qua QTV, cha hết hạn, định nghĩa trung vị 123,1/121,6, cột chồng): không đụng các đoạn đó.
