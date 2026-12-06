# Số đo trên bản mã đang triển khai (06/12/2026, sau commit eb20bf9 + ff92f10)

- raw/round-11..20.json: CHÉP NGUYÊN từ ../2026-12-06/raw (10 lượt vòng đời chạy 06/12 trên gói 0x9ef94ab3…, giao diện/dịch vụ bản mới).
- raw/api-11..20.json: 10 phiên đo tuyến đọc công khai (02-latency.mjs, 30 mẫu/tuyến, ≤ 3 yêu cầu/giây), chạy 06/12 sau phiên U×B.
- summary.json: summarize.mjs trên đúng các tệp trên.
Lý do tách: 10 lượt 04/12 chạy trên mã cũ (bộ xác minh 8 lời gọi, chữ ký văn bằng chưa theo Data Integrity, dịch vụ trước khi tách hẳn sang Go);
thời gian phụ thuộc mã ứng dụng (xác minh theo k, các chặng phát hành, hộp thư, tuyến công khai) lấy ở đây. Gas/phí (hợp đồng không đổi) gộp 20 lượt ở ../2026-12-06.
