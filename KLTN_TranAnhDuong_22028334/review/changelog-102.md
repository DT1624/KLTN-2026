# Changelog 102: thay ảnh giao diện (bản phân trang 12 mục), dựng lại PDF, slide, DOCX

Nguồn ảnh: `vnu-trust/eval-live/2026-12-04/ui-final/` (12 ảnh, cao tối đa 2.880 px, liên kết và QR đã che).
Sao lưu: ảnh cũ ở `review/backup-0412/images/ui-live/`; các tệp .tex trước khi sửa ở `review/backup-0412/truoc-102/`
(`c3_giai_phap.tex`, `phu_luc.tex`, `ket_luan.tex`, `verify-checks.tex`); ảnh slide cũ ở `slide/backup-0412/assets/`.

## Ảnh đã thay (cùng tên tệp trong `images/ui-live/`, chỉ đổi tham số trim/clip)
| Vị trí | Ảnh | Vùng hiển thị (px, ảnh mới) | Chú thích mới |
|---|---|---|---|
| Hình 3.8 `fig:v3-ui-holder` (c3) | ui-03-vault | đầu trang, số tóm tắt, 2 thẻ văn bằng, khung chia sẻ; width 0,92 → 0,80 | Két … 12 văn bằng mỗi trang, số liệu tóm tắt tính trên trang đang xem, nhãn trạng thái hỏi từ chuỗi |
| Hình 3.9 `fig:v3-ui-verify` (c3) | ui-05-verify-ok | từ kết luận tới hết ảnh; height 0,70 → 0,66 textheight | … hai phép "(tham khảo)" không quyết định kết luận; dòng "Neo lúc" cho biết thời điểm neo lô |
| Hình A.1 | ui-01-home | phần mở đầu + ô số liệu | giữ |
| Hình A.2 | ui-02-wallet | khối "Ví của bạn" | giữ |
| Hình A.3 | ui-04-present | 3 thẻ + khung "Liên kết đã sẵn sàng" | Tạo liên kết chia sẻ có hạn; liên kết và mã QR đã được che trong ảnh |
| Hình A.4 | ui-06a-vault-revoked | đầu trang + 2 thẻ đã thu hồi | Két văn bằng sau khi đơn vị cấp thu hồi các văn bằng trên chuỗi |
| Hình A.5 | ui-08-issuer-batch | biểu mẫu "Lô văn bằng mới" | giữ |
| Hình A.6 | ui-09-admin-issuers | hai vùng ghép: thanh thẻ + bảng đơn vị cấp | Các thẻ của trang quản trị và bảng đơn vị cấp, cột "Trên chuỗi" đọc từ hợp đồng |
| Hình A.7 | ui-10-history | tab "Nhật ký và truy vết" đủ 12 dòng + phân trang + kiểm toàn vẹn | … 12 bản ghi mỗi trang |
| Hình A.8 (a) | ui-06-verify-revoked | ba vùng: kết luận; phép tham khảo "Cần lưu ý"; tiêu đề nhóm hiệu lực "Không đạt" | (a) … kết luận, phép tham khảo "Cần lưu ý" và nhóm hiệu lực |
| Hình A.8 (b) | ui-07-verify-chain-down | kết luận + nhóm đơn vị cấp | giữ |
| **Hình A.9 (mới)** `fig:pl-ui-verifier-history` | ui-11-verifier-history | toàn bộ trang | Lịch sử xác minh của bên xác minh, 12 lần mỗi trang |

## Văn bản sửa theo giao diện mới
- c3 (đoạn hai màn hình đại diện): nhãn "Đạt" màu xanh, hai phép "(tham khảo)", phép "Gốc Merkle do đúng đơn vị cấp neo" ghi thời điểm neo và loại văn bằng chuỗi đã kiểm lúc neo.
- c3 (mục xác minh): "mọi phép không mang nhãn cảnh báo" → "không mang nhãn (tham khảo)"; hai phép tin cậy/DID đơn vị "chỉ để tham khảo; khi không đạt hiện nhãn Cần lưu ý, không ảnh hưởng kết luận chính"; ma trận kết luận: "Chỉ cảnh báo" → "Chỉ phép tham khảo không đạt".
- `source/v3/table/verify-checks.tex`: "(chỉ cảnh báo)" → "(chỉ tham khảo)".
- ket_luan: hai chỗ "chỉ là cảnh báo" → "phép tham khảo".
- Phụ lục A: két 12 văn bằng mỗi trang, số "(trang này)" tính trên trang đang xem; sao chép liên kết hoặc tải mã QR; nhật ký 12 bản ghi mỗi trang, lọc theo nhóm; mục "Bên xác minh" giải thích phép tham khảo "Cần lưu ý" trong ảnh văn bằng thu hồi và thêm đoạn + Hình A.9 lịch sử xác minh.
- Giữ nguyên: "giới hạn 20 văn bằng" (giới hạn chọn trong một bản trình bày, không phải phân trang); "bước cuối chỉ là cảnh báo" của báo cáo máy chủ.
- Không ghi ngày giờ nào trong chú thích, văn bản. Ngày giờ hiển thị bên trong ảnh (thời điểm neo, ngày cấp, cột thời điểm) là dữ liệu giao diện.

## Build
- `./build_v3.sh`: 104 trang (trước: 103); tràn lề 0, thiếu ký tự 0, tham chiếu/trích dẫn hỏng 0, "??" 0. Đã chép sang `out/KLTN_TranAnhDuong_22028334.pdf` (4,77 MB).
- Chương 1–5: trang 1–73, tài liệu tham khảo bắt đầu trang 74 → **73 trang** (không đổi). Phụ lục A trang 80–86, B trang 87.
- Quét văn bản PDF (pypdf): không có ngày đo. Các ngày còn lại là ngày truy cập/đăng tài liệu tham khảo, ngày ban hành/hiệu lực văn bản pháp lý, mốc HEMIS (03/11/2026) và `validFrom` trong ví dụ JSON, như bản trước. Không có "TypeScript", "(cảnh báo)".

## Slide
- `slide/tools/crop_ui.py`: khung cắt mới theo ảnh mới, giữ đúng tỉ lệ ô của `deck.js`; hỗ trợ ghép dọc nhiều vùng (dùng cho `admin.png`).
- `slide/build/deck.js`: bỏ ghi chú "ảnh tạm giữ"; ghi chú nói của slide bộ xác minh và bảng hạn chế đổi "chỉ là cảnh báo" → "chỉ để tham khảo".
- Dựng: `NODE_PATH=../slides/build/node_modules node build/deck.js` → 24 slide, `script.md` 18,25 phút; PDF bằng LibreOffice 26.2.7 (giải nén vào scratchpad). `slides.pptx` 1,01 MB, `slides.pdf` 0,80 MB.
- Kiểm tràn (`preview.py` với trace): 24 slide, 0 vấn đề. Đã xem ảnh trang 10, 11: ảnh khớp khung, không méo.
- `slide/README.md`: mục "Ảnh cần thay" đổi thành "Ảnh giao diện" (nguồn, vùng cắt từng ảnh).

## DOCX
- `tools/make_docx.py`: ảnh trim/clip vẫn báo khung bao của cả ảnh gốc nên hình trong DOCX có khoảng trắng lớn; thêm bước cắt bỏ hàng trắng tinh trên/dưới khi khoảng trắng > 25 % chiều cao (hình khác không đổi).
- `out/KLTN_TranAnhDuong_22028334.docx` (3,89 MB): python-docx mở được; 13 đề mục cấp 1 (5 phần đầu, Chương 1–5, Tài liệu tham khảo, Phụ lục A, B); 32 ảnh (4 logo + 28 hình, khớp 28 mục trong danh sách hình của PDF), chú thích Hình 3.8, 3.9, A.1–A.9 đúng; không còn "??", "(cảnh báo)"; quét ngày cho cùng kết quả như PDF.
- Thư mục làm việc `build_docx/` đã xoá sau khi xuất.

## Còn lưu ý
1. Ảnh `ui-06-verify-revoked` dừng ở tiêu đề nhóm hiệu lực, không thấy dòng "Văn bằng chưa bị thu hồi"; dòng kết luận ở đầu ("Văn bằng chưa bị thu hồi: Văn bằng đã bị thu hồi.") vẫn nêu phép hỏng.
2. Trong lượt chụp, đơn vị cấp của văn bằng thu hồi đã bị tạm ngưng nên phép tham khảo hiện "Cần lưu ý"; văn bản Phụ lục A đã giải thích. Slide 11 vẫn ghi "chỉ phép 'chưa bị thu hồi' hỏng" (đúng với nhóm quyết định kết luận).
3. Ảnh `ui-09-admin-issuers` chỉ thấy 2 dòng đơn vị cấp, không thấy nút phân trang. Ảnh `issuer.png` (slide 10) có khối số dư "Sắp hết phí giao dịch" vì khung 5,9 × 4,89 in cần vùng cao hơn biểu mẫu.
