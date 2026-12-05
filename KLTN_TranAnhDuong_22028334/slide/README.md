# Slide bảo vệ

27 trang: 22 trang trình bày (khoảng 20 phút) và 5 trang dự phòng cho phần hỏi đáp. Bản 06/12: rút gọn cho giống slide tự làm (tiêu đề ngắn theo mục, bỏ câu chốt và chú thích xám, chữ thân bài từ 16pt, lời dẫn chuyển vào ghi chú người nói), dấu kiểu cũ (khóa, hóa), nội dung khớp khóa luận đã sửa. Khuôn trang giữ nhận diện UET (logo, xanh `034EA1`, vạch vàng `FFB606`). Bản trước ở `backup-0612/` (05/12) và `backup-0512/`. Mọi con số đọc
qua `build/data.js` từ các tệp mà `tools/plot_v3.py` (data/eval-v2) và `tools/plot_live.py` (vnu-trust/eval/results) sinh
ra cho báo cáo (`generated/eval/`, `generated/live/`, `tables/testnums.tex`), nên slide và báo cáo cùng một
nguồn. Biểu đồ là biểu đồ native của PowerPoint.

| Tệp | Nội dung |
|---|---|
| `slides.pptx`, `slides.pdf` | Bộ slide và bản PDF (xuất bằng LibreOffice) |
| `script.md` | Kịch bản nói theo từng slide (sinh từ ghi chú trong `build/deck.js`) và 15 câu hỏi dự kiến (`build/hoi-dap.md`) |
| `build/deck.js`, `build/kit.js`, `build/data.js`, `build/hoi-dap.md` | Nội dung, bố cục, nguồn số liệu, phần hỏi đáp |
| `assets/` | Ảnh giao diện đã cắt (`tools/crop_ui.py` từ `../figures/screenshots/`) |
| `backup-0612/`, `backup-0512/` | Bản sao `deck.js`, `data.js`, `hoi-dap.md`, `slides.pptx`, `slides.pdf` trước đợt cập nhật theo khóa luận sửa xong |

Dựng lại (dùng `node_modules` của bộ cũ):

```bash
cd slide
node build/deck.js                                           # -> slides.pptx, script.md (thư viện ở build/node_modules)
soffice --headless --convert-to pdf slides.pptx               # -> slides.pdf
```

Máy không cài sẵn LibreOffice: tải `LibreOffice_<phiên bản>_Linux_x86-64_deb.tar.gz` từ download.documentfoundation.org,
giải nén các gói `.deb` bằng `dpkg-deb -x` vào thư mục tạm, rồi gọi `<thư mục>/opt/libreoffice*/program/soffice`.

Kiểm tràn chữ: đặt `TRACE_OUT=<tệp>.json` khi chạy `deck.js` để ghi vết bố cục, chép tệp đó thành `out/trace.json`
cạnh một bản sao `tools/preview.py` rồi chạy (cần Pillow, matplotlib; biểu đồ native không được vẽ lại).

## Ảnh giao diện

Ảnh trong `assets/` cắt từ bộ chụp trên hệ thống thật (bản giao diện phân trang 12 mục mỗi trang, liên kết và QR đã
che), chép ở `../figures/screenshots/`. Ảnh bị kéo giãn theo đúng ô trong `deck.js`, nên khung cắt ở `tools/crop_ui.py`
phải giữ tỉ lệ của ô; một khung có thể là danh sách nhiều vùng, ghép dọc theo thứ tự. Bộ ảnh cũ ở `backup-0412/assets/`.

| Slide | Ảnh | Khung trong `deck.js` (x, y, w, h, inch) | Nguồn, vùng cắt |
|---|---|---|---|
| 10 | `assets/issuer.png` | 0,6; 1,55; 5,9; 4,89 | `ui-08-issuer-batch`: thẻ "Cấp văn bằng mới", số dư, biểu mẫu lô |
| 10 | `assets/admin.png` | 6,85; 1,55; 5,9; 3,07 | `ui-09-admin-issuers`: thanh thẻ + điều kiện phê duyệt + bảng đơn vị cấp (ghép ba vùng) |
| 11 | `assets/vault.png` | 0,6; 1,55; 5,9; 3,75 | `ui-04-present`: thẻ văn bằng và khung chia sẻ có nút sao chép liên kết / tải mã QR |
| 11 | `assets/verify-ok.png` | 6,85; 1,55; 3,45; 2,86 | `ui-05-verify-ok`: kết luận, nhóm đơn vị cấp (nhãn "(tham khảo)", dòng "Neo lúc …") |
| 11 | `assets/verify-revoked-top.png` | 6,85; 4,55; 5,9; 0,81 | `ui-06-verify-revoked`: dải "Không xác minh được" |

Các ảnh `home.png`, `present.png`, `verify-down.png`, `verify-revoked-grp.png` cũng được cắt nhưng không slide nào dùng.
