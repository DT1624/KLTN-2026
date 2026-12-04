# Trạng thái mã sau đợt sửa 03/12/2026 (nguồn: vnu-trust/DECISION_LOG.md vòng 84–86)

Dùng để viết lại các mục A/B trong report.md. Không kể lịch sử ("trước đây…/đợt sửa…") trong khoá luận: mô tả hệ thống như nó LÀ.

## Đã sửa trong giao diện (frontend), có test + đột biến, test.sh TẤT CẢ ĐẠT
- A2: báo cáo đối chiếu của máy chủ là TUỲ CHỌN, mặc định TẮT (ô "Gửi bản trình bày lên máy chủ để lấy báo cáo tham khảo"). Mặc định trình duyệt không gửi bản trình bày nào lên dịch vụ.
- A3: phép "DID đơn vị cấp còn hoạt động" là CẢNH BÁO (advisory) như "Đơn vị cấp còn được tin cậy"; không làm kết luận chung thành không đạt. Chuỗi không trả lời vẫn không bao giờ tính là đạt.
- C-1 (mới, không có trong report.md): loại văn bằng (cử nhân/thạc sĩ/tiến sĩ…) hiển thị lấy từ vcType neo trên chuỗi; bộ xác minh so loại khai trong bằng chứng với loại trên chuỗi, lệch thì không đạt.
- Két/xác minh đọc chuỗi: gom get_root theo gốc, tối đa 3 lời gọi đồng thời, thử lại ≤3 lần khi gặp 429 hoặc lỗi mạng đến nhanh (<2 s); nút treo thì không thử lại. Thông báo tách "nút không trả lời" và "bản ghi thiếu dữ liệu neo".
- M-1 (mới): thu hồi cả lô ở trang quản trị gồm hai giao dịch: (1) thu hồi bit trạng thái mọi chỉ số của lô (status_list::revoke), (2) thu hồi gốc Merkle. Lý do: hợp đồng đang triển khai chỉ đánh dấu gốc, không đụng bit; nếu chỉ thu hồi gốc thì đơn vị cấp còn quyền có thể neo lại các lá cũ vào gốc mới.

## Chưa sửa (thu hẹp tuyên bố + Hạn chế)
- A1: hộp thư công khai theo thẻ vẫn trả vcId, contentHash, proofValue ⇒ ai thu thẻ đều có băm từng văn bằng (tấn công dò ở tầng dịch vụ). Chuỗi vẫn không có băm từng văn bằng.
- A4: đối số giao dịch anchor_batch và sự kiện neo công khai danh sách chỉ số của lô ⇒ tập ẩn danh = lô (1–256), không phải cả dải 131.072. Bỏ chỉ số khỏi sự kiện không đủ vì đối số giao dịch đã công khai.
- A5: bộ xác minh tin câu trả lời của một nút đầy đủ công khai.
- B1: chỉ số "ngẫu nhiên" do dịch vụ chọn.
- B2: hợp đồng đang triển khai không kiểm chỉ số thuộc đúng lô của gốc.
- Admin (khoá lộ) thu hồi vĩnh viễn được DID và gốc Merkle trên gói đang triển khai.
- L-8: bộ đếm suspended_count vẫn đếm mục tạm ngưng đã bị thu hồi (chỉ số liệu).
- Kho DID Document: kiểm cấu hình thật trước khi viết (B3); nếu không chắc thì viết trung tính.

## Hợp đồng thế hệ kế tiếp: ĐÃ HIỆN THỰC và kiểm trên môi trường kiểm thử, CHƯA triển khai lên chuỗi
(viết vào Hướng phát triển / hoặc mục ngắn "thiết kế đã kiểm thử, chưa triển khai")
- Bản ghi gốc lưu danh sách chỉ số của lô (vector<u32>, ≤1 KB/lô); thu hồi gốc lật bit mọi chỉ số; view index_in_root(root, idx). Đóng B2 và kịch bản neo lại lá cũ.
- Thu hồi vĩnh viễn DID và gốc Merkle chỉ root; admin chỉ tạm ngưng DID.
- Khởi tạo từ chối root 0x0.
- Kiểm thử: 315/315 ca Move trên cả aptos và movement CLI; 6 đột biến gỡ rào đều bị bắt.
- Chưa làm (thiết kế sẵn): xét đơn vị cấp theo thời điểm neo (cửa sổ bất tín nhiệm valid_from/invalid_from/invalid_until, view issuer_valid_at — gỡ tận gốc A3), tạm ngưng/mở lại gốc Merkle, admin không còn thu hồi vĩnh viễn ở revoke_issuer/status_list, chuyển quyền nâng cấp (không làm được trong Move thuần ⇒ quy trình vận hành), giấu chỉ số lô (A4) đòi đổi cơ chế neo (cam kết chỉ số trong lá, mâu thuẫn với kiểm tính duy nhất trên chuỗi).
- Số đo Chương 4 lấy trên gói đang triển khai 0x162ce…; lưu thêm chỉ số làm tăng phí neo (chưa đo) — nói rõ.
