# Changelog 100: cập nhật theo trang-thai-ma-0412.md và đợt đo eval-live/2026-12-04

Sao lưu trước khi sửa: `review/backup-0412/` (chapters_v3, front_v3, tools, main_v3.tex, source/v3/{table,live,chart3,fig}).

## Build
- `python3 tools/plot_live.py` → 249 macro; `python3 tools/plot_v3.py` (source/v3/chart3 không đổi so với bản sao lưu).
- `./build_v3.sh`: 103 trang (trước: 101); tràn lề 0, thiếu ký tự 0, tham chiếu/trích dẫn hỏng 0, "Float too large" 0; `tools/check_tables.py`: 0 bảng lỗi.
- Chương 1–5: trang 1–73, tài liệu tham khảo bắt đầu trang 74, tức **73 trang** (trước: 71). Ch.4 bắt đầu trang 43, Ch.5 trang 65.
- Bản nộp được build_v3.sh chép sang `out/KLTN_TranAnhDuong_22028334.pdf`.
- Quét ngày trong PDF (pypdf): không có ngày đo nào. Chỉ còn ngày "Truy cập ngày 01/12/2026" trong tài liệu tham khảo và "Tính đến ngày 03/11/2026" (số liệu HEMIS ở Ch.1); đây là ngày truy cập nguồn hoặc mốc bối cảnh, không phải ngày đo nên giữ. Không thấy "??", "TypeScript", "hai backend", "đợt thứ".

## Tệp đã sửa
- `tools/plot_live.py`: đọc `eval-live/2026-12-04` (biến `EVAL_LIVE`, mặc định 2026-12-04): fee-breakdown.json, summary.json, raw/round-*.json, raw/flows-*.json, raw/newapi.json, extra/anchor-small.json, extra/extra-tx-run*.json, ui/runs/run-*.json, gas-total.json. Bỏ đối chứng "đọc từng chỉ số" (đợt cũ) và các macro LvOld*, LvRoundsOld/New, LvUiSlowN/Second. Hình fig-verify chỉ còn đường đọc cả dải; trục x là k, ghi số văn bằng trong bản trình bày khi khác k. Bảng mới `tab-e2e.tex` (phát hành đầu-cuối + hộp thư, tính từ raw/round-*.json và summary.json inbox). tab-tx-gas thêm 3 dòng từ extra-tx (gia hạn, cấp lại, tạm ngưng lô 64). fig-txlat bỏ admin_revoke_root (root ký qua CLI, thời gian không so được). Bỏ mọi câu "hai nhóm lượt", "lượt sau" trong chú thích. Sửa assert: lọc giao dịch không đột biến theo c = 0 (dữ liệu mới có c = 1 với phí 16.720 octa); LvSpikeOf đếm theo c = 0; LvFitSmallLo/Hi in có dấu (phần dư nay hai chiều).
- `source/v3/live/*` (sinh lại), `source/v3/table/testnums.tex`, `test-results.tex` (viết lại), `threat-model.tex` (D11, D18, thêm D20), `verify-checks.tex` (thêm phép "chỉ số thuộc lô"), `role-permission.tex` (thu hồi lô/DID chỉ gốc; tạm ngưng lô; gia hạn), `onchain-exposure.tex`, `barriers.tex`, `scenarios.tex` (kịch bản 7: gốc), `eval-design3.tex`, `eval-env3.tex` (gói 0x9ef94ab3…bb630, script live-eval).
- `source/v3/fig/cap-lo.tex`: bước nhận "mở phong bì khớp kèm bí mật nhận".
- `chapters_v3/c3_giai_phap.tex`: gia hạn đơn vị cấp; chặn cấp quyền cho địa chỉ đang được đề cử làm gốc; bản ghi gốc lưu danh sách chỉ số + `get_root_indices`; thu hồi cả lô chỉ gốc, một giao dịch, lật bit mọi chỉ số, xoá bit tạm ngưng; quản trị viên tạm ngưng cả lô; thu hồi DID chỉ gốc; hộp thư mở/xác nhận theo lô ≤ 50 mục kèm bí mật nhận; phép chỉ số thuộc lô; 8 lời gọi view; chịu lỗi nút (3 lời gọi đồng thời, thử lại 300/700/1.500 ms, lỗi mạng do 429 thiếu CORS, cầu dao 2 s); QR ngắn ở Mục chia sẻ có hạn (no-store, mỗi lần chia sẻ khoá mới); phân trang (mặc định 50, trần 100); mọi danh sách giao diện 12 mục/trang, két cắt trang trong trình duyệt (theo tin nhắn bổ sung của điều phối); dịch vụ kiểm người gửi admin_revoke_root là gốc, đọc lại hạn sau gia hạn.
- `chapters_v3/c4_danh_gia.tex`: số kiểm thử; đột biến (2 mẫu tương đương); bộ 24 ca chức năng quản trị theo lô; 9 ca ghi nhận mô tả theo dữ liệu mới; giao diện thật 12/12 lượt (bỏ đoạn 429, bỏ phân bố hai đỉnh); Thí nghiệm B viết lại (không còn đối chứng, bản trình bày 22/86 văn bằng đi qua kho chia sẻ); C: tuyên bố tầng dịch vụ theo hộp thư có bí mật nhận; E: 10 lượt cùng cấu hình, thêm extra-tx, tổng 714 giao dịch / 1,18 MOVE / 3 thất bại; mục mới 4.7.4 "Phát hành và nhận đầu-cuối" (Bảng 4.11); F,G thêm tuyến đọc công khai trên dịch vụ thật; thảo luận và yếu tố sai lệch (bỏ đối chứng, bỏ hai nhóm lượt, thêm số đo mỏng k = 2/4/8, bốn giới hạn tuyên bố + giới hạn quản trị viên + chưa xét thời điểm neo; bỏ câu bộ đếm tạm ngưng).
- `chapters_v3/ket_luan.tex`: các câu A1 (kl:14, 31, 44, 61, 97); bỏ ý "hợp đồng thế hệ kế tiếp chưa triển khai" (đoạn kl:86 xoá, mục đổi thành "Các thay đổi hợp đồng đã thiết kế" giữ 4 hướng chưa hiện thực); hạn chế "chưa ràng buộc chỉ số với lô" thay bằng "chưa xét đơn vị cấp theo thời điểm neo"; hạn chế khoá quản trị viên viết đúng; 429 theo số mới; mục tiêu 2 thêm 24 ca; mục tiêu 3 bỏ tỉ số đối chứng.
- `front_v3/abstract_vi.tex`, `abstract_en.tex`: hạn chế thứ ba; đột biến tương đương; hộp thư bí mật nhận; "more than 11 times".

## Số chính đổi (macro → giá trị → nguồn, đều trong eval-live/2026-12-04)
| Macro | Giá trị | Nguồn |
|---|---|---|
| LvRoundsAll / LvAncen | 10 / 10 | fee-breakdown.json |
| LvTotA, K, C, F; R² | 577; 19,6; 345; 2.863; 0,989 (71 giao dịch, df 67) | fee-breakdown.json + extra/anchor-small.json |
| LvAnca…e | 3.618 / 1.582 / 5.452 / 12.185 / 10.790 | fee-breakdown.json (trung vị nội suy; SO-LIEU.md ghi 1.583, 10.791 do làm tròn khác) |
| LvPere, LvWcPere, LvBcPere | 42 / 107 / 22 gas mỗi văn bằng | như trên + mô hình |
| LvSingle, LvRatioMeas | 485 gas; 11,5 lần | extra/anchor-small.json |
| LvCohortBatchMove / SingleMove / Ratio | 0,13 / 2,42 MOVE / 18 lần | mô hình + anchor-small |
| LvMaxGasAll, LvWce | 15.675; 27.284 (≈ 14 % của 200.000) | fee-breakdown.json, mô hình |
| LvVera…e | 4,09 / 3,41 / 3,49 / 3,43 / 2,89 s; 8 lời gọi; 10 lượt | summary.json verify |
| LvVerVcd, LvVerVce, LvPaye | 22, 86 văn bằng; 204 KiB | summary.json, raw/round-*.json |
| LvUiVer / Warm / Down | 3,75 / 2,70 / 3,35 s; 12/12 lượt | ui/runs/run-*.json |
| LvIssa…e | 1,54 / 1,82 / 1,99 / 3,49 / 7,52 s | raw/round-*.json (bước T5 + anchor_batch) |
| LvInba…e | 80 / 84 / 78 / 454 / 620 ms | summary.json inbox |
| LvRt* (p50/p95) | health 80/105; status 79/543; share 119/140; did 303/331; ipfs 79/93 ms; 300 mẫu | summary.json publicRoutes |
| LvLatP / Post | 0,95 / 0,48 s | raw/round-*.json |
| LvRootRev, LvRenew, LvReissue, LvSus a–d | 510; 356; 594; 382/464/804/2.166 | fee-breakdown.json, extra/extra-tx-run*.json |
| LvFlowBiz / Harness / Obs | 220 / 11 / 9 | raw/flows-A..D.json |
| LvNewPass/N | 24/24 | raw/newapi.json |
| LvAllTx / Fail / Move | 714 / 3 / 1,18 | gas-total.json |
| LvAgreeN | 30 | summary.json verify |
| MOVEN / MOVEVIOL | 357 / 230 | đếm `#[test]`, `#[expected_failure]` trong vnu-trust/contracts-v2/tests |
| MUTMOVE, MUTGO, MUTUI, GOTXB, ABICHECK | 50/51, 98/98, 24/25, 655/655, 55/55 | trang-thai-ma-0412.md mục 3 |
| Các số giao diện/Go khác trong test-results | theo mục 3 | trang-thai-ma-0412.md |

## Còn băn khoăn
1. **Băm nội dung "tới khi nhận hoặc tối đa 30 ngày"** (trang-thai mục 2, 5): đối chiếu mã thì phong bì (vc_envelopes) bị xoá 30 ngày *sau khi nhận* (`backend-go/internal/services/inbox.go:119-136`), còn bảng `credentials` có cột `content_hash TEXT NOT NULL` (`db/schema.sql:76`) và không thấy chỗ xoá. Văn bản vì vậy viết: "chỉ mục của dịch vụ vẫn lưu giá trị băm từng văn bằng; phong bì cùng siêu dữ liệu còn tới 30 ngày sau khi nhận" thay vì "tối đa 30 ngày". Cần người dùng xác nhận.
2. Các hàng test-results cũ mà mục 3 không có số mới ("Chế độ nghiêm ngặt 13/13; rào cấu hình 16/16", "Độ phủ mã Go 84,3 %", "Đột biến G-* 22/22") đã được bỏ khỏi bảng để khỏi lệch với hệ thống hiện tại. "Kiểm toán 31/31" được hiểu là bộ kiểm nhật ký chuỗi băm, cần xác nhận.
3. Đối chứng "đọc từng chỉ số" đã bỏ vì chỉ có ở đợt cũ; Thí nghiệm B giờ chỉ lập luận bằng số lời gọi.
4. Bản trình bày ở k = 64/256 chứa 22/86 văn bằng (phần một người học giữ), vượt giới hạn 20 của giao diện; văn bản ghi rõ là do bộ đo dựng.
5. Câu "bộ đếm mục tạm ngưng đếm cả mục đã thu hồi" đã bỏ (không rõ còn đúng không với hợp đồng mới).
6. Giải thích độ phân tán hộp thư ở k ≥ 64 và điểm k=1 chậm nhất ở B: chỉ ghi là chưa kiểm/ chưa tách được.
7. Ảnh giao diện chụp lại sau khi deploy (12 mục/trang); vị trí cần thay:
   - Ch.3: Hình 3.8 `fig:v3-ui-holder` (`ui-03-vault`, c3_giai_phap.tex ~d.268), Hình 3.9 `fig:v3-ui-verify` (`ui-05-verify-ok`, ~d.275).
   - Phụ lục A (`chapters_v3/phu_luc.tex`): `ui-01-home` (d.16), `ui-02-wallet` (d.23), `ui-04-present` (d.34), `ui-06a-vault-revoked` (d.41), `ui-08-issuer-batch` Hình A.5 (d.52), `ui-09-admin-issuers` Hình A.6 (d.59), `ui-10-history` (d.66), `ui-06-verify-revoked` (d.77–78), `ui-07-verify-chain-down` Hình A.8 (d.80). Ảnh nằm ở `images/ui-live/`; tham số trim/clip phải chỉnh lại theo ảnh mới.
8. Chưa làm: slide, DOCX (theo yêu cầu).
