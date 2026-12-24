# Kế hoạch kiểm và quay video demo trên production (Aptos)

Yêu cầu người dùng (24/12): làm xong **mọi** tính năng đã, rồi mới kiểm và quay. Video giống bộ 10/12 (tốc độ, nội dung, cỡ chữ),
thật chi tiết; ít chờ giữa các phần, chuột đi nhanh và nhìn rõ; bấm vào ô chọn thì hiện các lựa chọn.

## 1. Đánh giá hiện trạng

| Mục | Bộ 10/12 | Nay | Việc phải làm |
|---|---|---|---|
| Chuỗi | Movement, một ví gốc | Aptos, hội đồng 3/5 | viết lại pha 0, 1 và mọi thao tác của gốc: đề xuất, bỏ phiếu, thực thi |
| Phí | faucet, hay bị 429 | vòi phí của dịch vụ | quay nút xin phí thật; kiểm hạn mức vòi theo mạng/ngày trước khi tạo 10 ví |
| Tính năng | tới 09/12 | thêm yêu cầu xác minh, tiết lộ chọn lọc, đổi khoá, tạm giữ lô, bất tín nhiệm, khẳng định, Excel, ghép ví, song ngữ | thêm pha mới |
| Ô chọn | danh sách thả xuống không lên hình | như cũ (quay ẩn không ghi được danh sách của hệ điều hành) | vẽ lớp danh sách các lựa chọn, rê chuột tới mục rồi mới chọn |
| Script | `tests/e2e-ui/out/demo2/` | dùng lại thư viện, viết lại kịch bản | `out/demo3/`, dữ liệu ở `~/flow-demo-aptos` (không đụng bộ cũ) |

## 2. Quy cách video

- 1600×900, 25 hình/giây; phụ đề 21 px dưới màn hình, thẻ chuyển ví 52 px, thẻ đầu pha 64 px: **giữ nguyên bộ cũ**.
- Con trỏ to có vòng sáng khi bấm; di chuyển khoảng 0,3 giây. Đoạn chờ chuỗi trên 4 giây cắt còn khoảng 2,4 giây; không tua nhanh phần thao tác.
- Màn hình đứng yên không quá khoảng 3 giây, riêng kết luận và thông báo lỗi khoảng 3,5 giây để kịp đọc.
- Ô chọn: hiện danh sách khoảng 1 giây, mục được chọn tô sáng. Ô ngày giờ: thấy giá trị được điền.
- Sau mỗi lần ký: cuộn tới kết quả, phụ đề không che. Không cảnh nào dừng khi trang còn đang tải.
- Khoá riêng, 12 từ của hội đồng và khoá deployer: làm mờ. Kết quả: `Pha-N.mp4` từng pha và một tệp gộp.

## 3. Bảng kiểm và phân cảnh

Mỗi dòng vừa là ca kiểm vừa là cảnh quay. "Âm" = ca phải bị từ chối. Kết quả ghi vào `~/flow-demo-aptos/chung/ket-qua.tsv`.

| Pha | Ví | Nội dung | Kết quả mong đợi | Âm |
|---|---|---|---|---|
| 0 Chuẩn bị | mọi ví | tạo ví, chép 12 từ, xin phí từ vòi, đăng ký DID, sao lưu khoá; 1 ví quay đủ, ví sau rút gọn | số dư tăng, DID "còn hoạt động" | mật khẩu sai |
| 1 Hội đồng | HĐ1–HĐ3 | đề xuất cấp quản trị viên, 3 phiếu, thực thi; xem hàng đợi và lịch sử | sau phiếu 3 mới thực thi được, AD1 có quyền | thực thi khi mới 2 phiếu; đề xuất bị bác |
| 2 Đơn vị cấp | AD1 | phê duyệt IS1, IS3 với phạm vi, hạn, chứng thư uỷ quyền | đơn vị hoạt động, chứng thư mở được | địa chỉ chưa có DID |
| 3 Uỷ quyền | IS1, IS2 | IS1 uỷ quyền IS2 chỉ chứng chỉ ngắn hạn | IS2 chỉ thấy đúng một loại | vượt phạm vi của cha |
| 4 Ghép mã SV | IS1, HV1–3 | tạo đợt, tải tệp liên kết, sinh viên mở liên kết và ký, đơn vị đọc bảng ghép | địa chỉ ví tự vào danh sách cấp | dùng lại liên kết; liên kết quá hạn |
| 5 Cấp | IS1–IS3 | nhập Excel, điền từ bảng ghép, cấp lô; danh mục ngành; xem theo văn bằng và theo lô | một giao dịch mỗi lô, đủ chỉ mục | mã sinh viên mất số 0; thiếu trường |
| 6 Nhận | HV1–3 | kiểm hộp thư, nhận vào két, xem trạng thái, sao lưu két, in kèm mã QR | đủ văn bằng, ba nhóm đạt | |
| 7 Chia sẻ, xác minh | HV1, ẩn danh | liên kết có hạn, tiết lộ chọn lọc, xác minh; chuyển Việt/Anh | "thật"; thuộc tính bị giấu không hiện; hai ngôn ngữ cùng kết luận | sửa liên kết; liên kết đã thu hồi |
| 8 Yêu cầu | XM, HV1 | yêu cầu "xếp loại từ Khá trở lên", ví trả lời, bên hỏi mở | đáp ứng, **không lộ** xếp loại thật | văn bằng không đạt điều kiện; trả lời lần hai |
| 9 Vòng đời | IS1, AD1, HV | cấp lại cho người sai ngành, thu hồi, tạm ngưng rồi mở lại, hết hạn | xác minh đổi đúng theo từng trạng thái | đơn vị khác thu hồi |
| 10 Sự cố lô, đơn vị | AD1, hội đồng | tạm giữ và mở lại lô, cửa sổ bất tín nhiệm, tạm ngưng/thu hồi đơn vị, thu hồi cả lô | văn bằng liên quan không đạt, văn bằng khác không ảnh hưởng | đơn vị bị ngưng vẫn cấp |
| 11 Danh tính | HV2, HV3, hội đồng | đổi khoá giữ DID, chuyển sang ví mới, khôi phục trên thiết bị khác, thu hồi DID | văn bằng cũ vẫn thật; khoá cũ không đăng nhập được | mở lại DID đã thu hồi |
| 12 Kiểm toán | AD1 | danh sách quản trị đọc từ chuỗi, bộ lọc trạng thái, nhật ký, dọn quyền | khớp chuỗi, nhật ký nguyên vẹn | |

Video **không** làm được cảnh "chuỗi không trả lời" và "dịch vụ mất kết nối" trên production; hai ca này kiểm ở môi trường cách ly.

## 4. Thứ tự công việc

| Bước | Việc | Cổng qua | Trạng thái |
|---|---|---|---|
| A | PR #8 (khẳng định, Excel) lên production | CI xanh, thử lại luồng thật | xong (18/18 bước) |
| B | Ghép mã sinh viên với ví | ca kiểm và đột biến xanh | xong |
| C | Trang xác minh song ngữ | hai ngôn ngữ cùng kết luận | xong |
| D | PR đợt 2, người dùng duyệt bảng CSDL mới, deploy | luồng thật đạt | đang làm |
| E | Kiểm hết bảng ở mục 3 bằng script không quay, sửa lỗi lộ ra | mọi dòng đạt | chờ D |
| F | Viết `demo3`, quay thử một pha ngắn, tự soát theo mục 2 | đạt quy cách | chờ E |
| G | Quay đủ 13 pha, soát từng video, quay lại pha hỏng, ghép | bảng kết quả đủ | chờ F |

Không sửa mã sản phẩm giữa lúc quay; gặp lỗi thì dừng pha đó, sửa, kiểm lại rồi quay lại từ đầu pha.
