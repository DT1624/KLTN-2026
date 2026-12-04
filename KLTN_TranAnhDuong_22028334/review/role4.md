# Vai 4: Chuyên gia thực nghiệm (03/12/2026)

Phạm vi: `chapters_v3/c4_danh_gia.tex`, `ket_luan.tex`, các macro `numbers.tex`, `numbers-live.tex`, `testnums.tex`, bảng `eval-design3`, `eval-env3`.
Mọi con số đã được tính lại độc lập từ dữ liệu thô (`data/eval-v2/`, `../vnu-trust/eval-live/`) bằng script chỉ đọc
`/tmp/claude-1001/-home-tad-KLTN/59f807f8-bfac-4fc1-a9d0-bc06a40eb482/scratchpad/role4/{recompute,jack}.py`; thời gian xác minh tính từ `raw/round-*.json`, không lấy từ `summary.json`.

## (a) Phát hiện

1. [A] c4:118–123 (eq:gas, khoảng tin cậy), c4:123 "hệ số chặn … khác 0 có ý nghĩa" | Khoảng tin cậy OLS giả định 70 giao dịch độc lập, nhưng dữ liệu thực chất là 12 cụm (11 lượt + 1 lượt bù, các lô nối tiếp trên cùng một đơn vị). Hệ số chặn chỉ được xác định nhờ 21 giao dịch của **một** đơn vị trong **một** lượt bù, và chỉ số của lượt này dồn vào khối 0, không ngẫu nhiên. Jackknife bỏ từng cụm cho sai số chuẩn của hệ số chặn ≈318 (OLS ghi 60; khoảng biến thiên 64–420) và của f ≈337 (OLS ghi 113); hệ số k, c và cận 114 gas/VC thì ổn định (113–116) | Báo sai số chuẩn bền theo cụm hoặc jackknife theo lượt (tính được trên dữ liệu hiện có); bỏ câu "hệ số chặn khác 0 có ý nghĩa"; ghi rõ kết luận chỉ dựa vào hệ số k, c. Đề xuất thêm ≥3 lượt bù trên các đơn vị khác nhau, dùng chỉ số ngẫu nhiên.
2. [A] c4:84–88, tab-oracle, c4:167, ket_luan:18 "chưa tới một giây" | Cả 20 lượt của thí nghiệm C dò **cùng một** mục tiêu (Giỏi/2026/3,27, luôn 7.145 lần thử). Vì vậy "20/20" và "659 ms" chỉ là 20 lần đo giờ của một phép tìm tất định, và thời gian phụ thuộc vị trí của mục tiêu trong thứ tự dò. Dò hết 17.644 tổ hợp mất trung vị ≈1,74 s (số đo ở lô N≥2), và lượt chậm nhất của chính cấu hình v1 đã là 1.059 ms | Viết lại: "luôn khôi phục được (dò vét cạn tất định), tối đa bằng thời gian dò hết không gian, cỡ 2 s"; bỏ "chưa tới một giây" hoặc ghi rõ là cho mục tiêu đã chọn. Đề xuất chọn mục tiêu ngẫu nhiên ở mỗi lượt.
3. [B] c4:66 (\ADRIFT = 7,0 %), tools/plot_v3.py:36, 424–429 | Phép so "10 lượt đầu với 10 lượt sau" dùng `sorted(glob)`, tức thứ tự từ điển (r1, r10–r18 với r19, r2, r20, r3–r9), không theo thời gian. Chia theo thứ tự thời gian thì độ lệch lớn nhất là 5,6 % (share_decrypt) | Sắp tệp theo số lượt (`key=int`) rồi sinh lại macro; kết luận vẫn giữ nhưng con số đổi.
4. [B] c4:73–77, fig-verify, eval-design3 | Ở thí nghiệm B, mỗi lượt đo k theo thứ tự cố định 1→4→16→64→256, không có lượt khởi động. Đường đọc cả dải bit không đơn điệu (k=1: 3,91 s > k=16: 2,43 s), phù hợp với hiệu ứng thứ tự hoặc khởi động lạnh. Văn bản lại quy nguyên nhân k=1 chậm cho "bảy lời gọi thay vì năm", trong khi ba lời gọi get_status_list chạy song song | Nêu rõ thứ tự đo và việc không có lượt khởi động; chuyển câu giải thích thành giả thuyết. Đề xuất xáo thứ tự k và bỏ 1 lượt khởi động.
5. [B] c4:77, c4:175, ket_luan:18 (4,7×) | Phép đối chứng đọc từng chỉ số đo ở đợt khác (30/11 so với 01/12), trên phiên bản dịch vụ và giao diện khác (commit 1fa3779), với n=6 so với 5, chỉ tới k≤16, và là bản hiện thực tuần tự (k+4 lời gọi nối tiếp, mỗi lời gọi chịu 250 ms nghỉ) chứ không phải cách đọc từng chỉ số tốt nhất có thể (song song). Tỉ số phụ thuộc quy tắc nghỉ: sau khi trừ khoảng nghỉ thì là 7,1× (6,65 so với 0,94 s), nên "không phụ thuộc khoảng nghỉ" chỉ đúng về chiều | Báo cả hai tỉ số (gộp 4,7×, đã trừ nghỉ 7,1×); gọi đây là "so với bản hiện thực tuần tự cũ". Đề xuất đo cặp trong cùng phiên, thêm biến thể đọc từng chỉ số song song, đo tới k=64.
6. [B] source/v3/table/eval-env3.tex | Bảng thiếu thông tin để lặp lại thí nghiệm: hệ điều hành/bản phân phối và nhân WSL; phiên bản Chromium/Playwright (kiểm giao diện); phiên bản aptos/movement CLI và trình biên dịch Move; phiên bản nút đầy đủ; gói và vùng Render, vùng Neon; vị trí mạng và RTT của máy đo (\LvVerRtt = 273 ms đã tính nhưng không dùng); ngày giờ từng đợt; commit và địa chỉ gói hợp đồng; chính sách khởi động và thứ tự k | Thêm các dòng này vào tab:v3-eval-env, kèm đường dẫn dữ liệu thô và tên script (eval-client.mts, scripts/live-eval/01-round.mjs, 05-anchor-small.mjs, eval-load-go.mjs).
7. [B] c4:156 (F, G) | Chương không có hình hay bảng nào cho F, G: `fig-sweep.tex` và `fig-scale.tex` được sinh nhưng không được `\input`. Do đó người đọc không kiểm được các số 490.000 yêu cầu, 123 ms, "bão hoà từ 8" và "gần như không đổi". Theo scale-go, trung vị /inbox/scan tăng 0,54→0,80 ms (+48 %) và verify k=1 tăng 3,2→4,65 ms ở 10^4 | Đưa fig-sweep vào (hoặc một bảng p95 ở mức đồng thời 1/8/64); đổi "gần như không đổi" thành "đều dưới 5 ms, tăng < 1,5 ms".
8. [B] ket_luan:18, c4:135–137 (45 gas/VC) | Con số 45 gas/VC đo khi khoảng 47/63 khối đã được các lô trước trong cùng lượt tạo sẵn (c = 12–18, n = 5), tức phụ thuộc lịch sử của dải bit. Kết luận lại nêu 45 mà không kèm điều kiện này | Ở ket_luan ghi "45 khi dải bit đã có phần lớn khối, ≤114 khi còn trống", hoặc nêu khoảng 45–114.
9. [B] c4:62 "giá trị lớn nhất giữa các lượt (8,21 ms)" | 8,21 ms là trung vị lớn nhất của một lượt. Mẫu đơn lẻ lên tới 17,4 ms, và một lượt có p95 = 13,8 ms, vượt ngưỡng 10 ms | Ghi "trung vị lớn nhất của một lượt"; nêu rõ N7 được xét theo trung vị; thêm cột p95 vào tab-crypto (dữ liệu đã có).
10. [B] c4:57 (4,97 s, IQR 0,15 s) | 2 trong 10 lượt hợp lệ mất khoảng 10 s (lượt 1: 10,5 s; lượt 4: 9,8 s), nhưng văn bản chỉ giải thích lượt đầu là khởi động lạnh. IQR nhỏ che mất phân bố hai đỉnh | Nêu cả hai lượt chậm và báo min–max (4,88–10,5 s); ghi lượt 4 là chưa rõ nguyên nhân.
11. [C] numbers.tex \SWMAX = 123,1; c4:156 | 123,1 ms là trung vị "hạng gần nhất, lấy phía trên" của 10 giá trị p95 (`q()` trong eval-load-go.mjs); trung vị chuẩn (nội suy) là 121,6 ms. Hai script dùng hai định nghĩa trung vị khác nhau (plot_live.py có nội suy) | Thống nhất một định nghĩa hoặc ghi chú; ảnh hưởng không đáng kể.
12. [C] c4:169 "giải thích gần trọn vẹn (R² = 0,995)" | R² chủ yếu đến từ biên độ của k (1–256) và biến f (≈2.772 gas). Sai số chuẩn phần dư 335 gas, bằng khoảng 65 % gas của một giao dịch neo lẻ (518 gas) | Thêm "xét trên biến thiên tổng; sai số khoảng ±335 gas, không dùng cho lô nhỏ".
13. [C] c4:137, tab-cost (0,14 so với 2,59 MOVE; CSDL tập trung = 0) | Phép so trộn mô hình (neo lô, gồm c = 64 ngoại suy vượt cmax = 34) với số đo (neo lẻ, không tính phí tạo khối và khởi tạo). Đường cơ sở CSDL tập trung chỉ định tính; chưa có mốc độ trễ của tra cứu tập trung, dù báo cáo máy chủ (≈1,4 s) dùng được làm mốc | Ghi rõ "mô hình so với đo, tỉ số là ước lượng thận trọng"; có thể dùng \LvSrvMax làm mốc độ trễ của tra cứu tập trung.
14. [C] fig-anchor-gas, fig-verify | Cột chồng là tổng các trung vị thành phần, lệch trung vị của tổng tới 41 gas (k = 16), và thanh min–max của tổng lại đặt tâm ở tổng đó. fig-verify không vẽ đường đã trừ khoảng nghỉ cho cách đọc từng chỉ số, nên không so được cận dưới với cận dưới | Ghi chú trong chú thích hình (hoặc chồng thành phần của giao dịch trung vị); thêm đường đứt đã trừ nghỉ cho cách đọc từng chỉ số.
15. [C] c4:53 (222 ca, "chín ca được chạy lại") | Chỉ 9 ca hỏng được chạy lại (pha A2) sau khi sửa bộ khung; 101 ca đã đạt không được chạy lại với bộ khung đã sửa (README 30/11:146–147) | Nêu rõ điều này, hoặc đề xuất chạy lại sạch toàn bộ pha A.

## (b) Đối chiếu con số

| Con số | Vị trí | Nguồn dữ liệu | Giá trị tính lại | Khớp? |
|---|---|---|---|---|
| 83 ms (mở ví) | c4:62, ket_luan:18 | client-r1..20 `A.pbkdf2_600k.p50` | 82,50 | Khớp |
| 4,6 ms (niêm phong) | c4:62 | client `A.envelope_seal.p50` | 4,611 | Khớp |
| 8,21 ms (lớn nhất) | c4:62 | như trên, max của các p50 | 8,208 (mẫu đơn lẻ max 17,45) | Khớp số, cách diễn đạt sai (#9) |
| 2.388 / 1.321 B, ×1,8 | c4:62 | client `envelope_bytes`, `vc_bytes` | 2.388 / 1.321 / 1,81 | Khớp |
| 7,0 % (độ lệch nửa lượt) | c4:66 | client, so hai nửa | 7,0 (thứ tự từ điển), **5,6** (theo thời gian) | **Không khớp** (#3) |
| 36,1 ms (kiểm 20 VC) | c4:71 | client `V[k=20].cpuMs.p50` | 36,06 | Khớp |
| 9.000 (15 × 600) | c4:44,48; ket_luan:14 | client `H` | 9.000/9.000 đúng, 15 lớp | Khớp |
| 17.644 | c4:84 | client `B.space` | 17.644 | Khớp |
| 659 ms; 20/20; 0/20 | c4:88 | client `B.cases` | 659 (610–1.059); 20/20; 0/20, cùng một mục tiêu | Khớp số, diễn giải quá (#2) |
| 3,0 ms (cây 256); <0,1 ms | c4:93 | client `M[256]` | 2,995; 0,073 | Khớp |
| 281 B; <5.000 B | c4:97 | client `S` (10k, 1 %, ngẫu nhiên) | 281; max 4.850,5 | Khớp |
| 2,4–3,9 s | c4:77; ket_luan:18 | raw/round-7..11 `verify.ms` | 2,431–3,912 | Khớp |
| 0,94–2,42 s | c4:77 | như trên, `netMs` | 0,936–2,420 | Khớp |
| 4,7× (k=16) | c4:77; ket_luan:18 | round-1..6 (30/11) so với round-7..11 | 11,309/2,431 = 4,65 (đã trừ nghỉ: 7,11) | Khớp (#5) |
| 7 lời gọi; k+4 | c4:71 | raw `views` | {7}; 5/8/20 | Khớp |
| 33 lần kết luận trùng | c4:55 | summary 30/11 + 01/12 | không tính lại từ raw | Truy được qua summary.json |
| 4,97 s; IQR 0,15; 10/12; 10,5 s | c4:57 | extra/ui-runs/run-*.json | 4,972; 0,15; 10/12; 10,501 (lượt 4: 9,801) | Khớp (#10) |
| 186 giao dịch; 11 lượt; 0 thất bại | c4:104 | fee-breakdown-all.json (241 dòng, trừ 55 aptos_account::transfer) | 186; 11; 0 | Khớp |
| 45 gas/VC (lô 256) | c4:135; ket_luan:18 | fee-breakdown, k=256 (n=5) | 11.629/256 = 45,4 | Khớp |
| 3.340 (k=1), 1/6 | c4:112 | như trên | 3.340; 518/3.340 = 0,155 | Khớp |
| 518 (IQR 475–521, n=10) | c4:112,137 | anchor-small.json, k=1, c=0, f=0 | 518; n=10 | Khớp |
| 11,4× | c4:137; ket_luan:18 | 518 / (11.629/256) | 11,40 | Khớp |
| R² = 0,995; hệ số 399 / 21,3 / 370 / 2.772 | c4:120 | OLS độc lập, n=70 | 0,99469; 399,4 / 21,26 / 370,3 / 2.771,6 | Khớp (nhưng xem #1 về sai số chuẩn) |
| Khoảng tin cậy 279–520, 19,9–22,6, 361–379, 2.547–2.997; s = 335; df = 66 | c4:123 | OLS + t(66) = 1,997 | 278,7–520,1; 19,9–22,6; 361,2–379,4; 2.546,8–2.996,5; 334,6 | Khớp (giả định độc lập, #1) |
| "gấp ~17 lần" (c/k) | c4:123 | 370,3/21,26 | 17,4 | Khớp |
| ≤114 gas/VC; 29.119; 62,9 khối; ~15 % của 200.000 | c4:135 | mô hình + 64(1−(63/64)^256) | 113,7; 29.119; 62,86; 14,6 % | Khớp |
| 36–85 % phí lưu trữ | c4:108 | fee-breakdown, các lần neo có c>0 | 36,2–85,5 | Khớp |
| 63 khối chạm / 15 khối mới | c4:112 | k=256 `chunksTouched` / `chunksNew` | 63 / 15 | Khớp |
| 0,14 so với 2,59 MOVE; ×18 | c4:137 | mô hình (19×256 + 136; c = 64; f = 1) so với 5.000 × 518 | 0,1407; 2,59; 18,4 | Khớp (#13) |
| 15.719 gas (lớn nhất) | c4:135 | fee-breakdown, trừ giao dịch chuyển | 15.719 | Khớp |
| 1,31 s / 0,68 s | c4:151; ket_luan:18 | raw/round-*.json `ms` / `msPost` (186 giao dịch) | 1,311 / 0,681 | Khớp |
| 222 / 206 / 16 / 9 | c4:53,55; ket_luan:20 | 2026-11-30/flows-summary.json | 222 / 222−16 / 16 / 9 | Khớp (#15) |
| 490.000 yêu cầu, 0 lỗi | c4:156 | sweep-go.json (7 tuyến × 7 mức × 10 × 1.000) | 490.000; 0 | Khớp |
| p95 lớn nhất 123,1 ms (verify k=8, đồng thời 64) | c4:156 | sweep-go.json, các p95 theo lượt | 123,1 (hạng gần nhất) / 121,6 (nội suy) | Khớp với script; lệch định nghĩa (#11) |
| 302/302; 197 phép vi phạm | c4:28 | đếm `#[test]` và `#[expected_failure]` trong contracts-v2 | 302; 197 | Khớp (CLAUDE.md còn ghi 303, đã lỗi thời) |

Tổng: 35 dòng đối chiếu; 34 khớp với dữ liệu thô (5 trong số đó khớp số nhưng diễn giải hoặc cách tính có vấn đề: #1, #2, #5, #9, #11), 1 không khớp (\ADRIFT: 7,0 so với 5,6 % do sắp tệp theo thứ tự từ điển). Mọi con số đều truy được nguồn; riêng 33 lần kết luận trùng chỉ truy tới `summary.json`, chưa đối chiếu tới raw.
