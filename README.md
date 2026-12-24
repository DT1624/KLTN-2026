# KLTN 2026 — Định danh số và văn bằng số cho sinh viên ĐHQGHN

Khoá luận tốt nghiệp của **Trần Ánh Dương** (22028334), Trường Đại học Công nghệ, ĐHQGHN.

**Đề tài:** Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN.

Repo gồm hai phần: **báo cáo khoá luận** và **hệ thống VNU-Trust** được xây dựng, triển khai và đánh giá trong khoá luận.

| Thư mục | Nội dung | Bắt đầu từ |
|---|---|---|
| [`KLTN_TranAnhDuong_22028334/`](KLTN_TranAnhDuong_22028334/) | Báo cáo LaTeX, số liệu, biểu đồ, slide bảo vệ | [README](KLTN_TranAnhDuong_22028334/README.md) |
| [`vnu-trust/`](vnu-trust/) | Mã nguồn: hợp đồng Move, dịch vụ Go, giao diện React, kiểm thử | [README](vnu-trust/README.md) |

## VNU-Trust trong một đoạn

Trường ký và cấp văn bằng số, neo **gốc Merkle của cả lô** lên blockchain Aptos (testnet); sinh viên nhận văn bằng về **ví của
mình** trong trình duyệt và chia sẻ bằng liên kết hoặc mã QR có hạn; nhà tuyển dụng mở liên kết là **tự kiểm** được văn bằng
thật hay giả, còn hiệu lực hay đã thu hồi — không cần tài khoản và không phải tin máy chủ. Chuỗi và máy chủ không biết văn
bằng nào của ai.

- Dùng thử: <https://vnu-trust.vercel.app>
- Kịch bản demo từng bước: [`vnu-trust/docs/DEMO.md`](vnu-trust/docs/DEMO.md)