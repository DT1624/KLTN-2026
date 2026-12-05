# Khoá luận tốt nghiệp — Trần Ánh Dương (22028334)

**Đề tài:** Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN.
Trường Đại học Công nghệ, ĐHQGHN.

Mã nguồn hệ thống trình bày trong khoá luận: [`../vnu-trust/`](../vnu-trust/) (VNU-Trust).

## Bản nộp

| Tệp | Nội dung |
|---|---|
| `out/KLTN_TranAnhDuong_22028334.pdf` | Khoá luận bản PDF (bản nộp) |
| `out/KLTN_TranAnhDuong_22028334.docx` | Bản Word sinh từ cùng nguồn |
| `slide/slides.pdf`, `slide/slides.pptx` | Slide bảo vệ (`slide/script.md`: lời thuyết trình) |

`out/` và `build/` không đưa lên git — dựng lại bằng các lệnh dưới.

## Dựng lại

```bash
python3 tools/plot_v3.py     # biểu đồ, bảng từ số đo data/eval-v2/      → generated/eval/
python3 tools/plot_live.py   # số đo hệ thống thật (../vnu-trust/eval/results/) → generated/live/
./build.sh                   # main.tex → build/main.pdf, chép bản nộp sang out/
python3 tools/make_docx.py   # bản Word → out/
```

Cần Tectonic (XeLaTeX) ở `~/.local/bin/tectonic` và phông Times New Roman (`build.sh` báo cách cài nếu thiếu); bản Word cần
thêm `pandoc` và chạy `build.sh` trước.

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `main.tex`, `references.bib` | Tệp chính, tài liệu tham khảo |
| `frontmatter/` | Bìa, lời cam đoan, lời cảm ơn, tóm tắt, viết tắt |
| `chapters/` | Chương 1 Giới thiệu · 2 Cơ sở lý thuyết · 3 Giải pháp · 4 Đánh giá · Kết luận · Phụ lục |
| `figures/` | Sơ đồ TikZ (`diagrams/`), ảnh giao diện (`screenshots/`), logo |
| `tables/`, `listings/` | Bảng viết tay, đoạn JSON minh hoạ |
| `generated/` | Biểu đồ, bảng, số liệu **sinh tự động** — đừng sửa tay |
| `data/eval-v2/` | Số đo thô (nhiều lượt độc lập) cho Chương 4 |
| `tools/` | Sinh biểu đồ, bản Word, kiểm bảng, xem trang |
| `slide/` | Slide bảo vệ và mã dựng slide |
| `docs/` | Quy định trình bày của trường, ghi chép tiến độ |
| `review/`, `tham-khao/` | Ghi chép rà soát; báo cáo tham khảo |
