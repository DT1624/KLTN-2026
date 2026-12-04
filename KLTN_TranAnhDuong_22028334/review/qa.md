# Câu hỏi hội đồng có thể hỏi (từ vai 1 và vai 2) và hướng trả lời

Các câu 1–10 là câu khó nhất của vai phản biện; 11–15 từ góc nhìn chủ tịch hội đồng. Hướng trả lời bám nội dung báo cáo
(mục, bảng) và không thêm số liệu mới. Bộ 12 câu phổ thông hơn có ở `slide/script.md`.

## Phản biện chuyên môn

**1. Em nói dịch vụ không biết ai nhận văn bằng nào, nhưng khi xác minh, giao diện gửi bản trình bày dạng rõ lên máy chủ?**
Đúng: báo cáo đối chiếu 7 bước của máy chủ chạy trên bản rõ (không lưu) để so với kết luận của trình duyệt (Mục 3.6.2).
Thiết kế "mù" áp cho bước cấp và lưu giữ (hộp thư mù, két); ở bước xác minh, người học đã chủ động chia sẻ cho bên xác minh.
Kết luận không phụ thuộc máy chủ. Nhận đây là điểm cần nêu rõ trong mô hình đe doạ; hướng sửa là để báo cáo máy chủ thành tuỳ chọn.

**2. Bên xác minh "không phải tin máy chủ nào", vậy còn nút đầy đủ?**
Bộ xác minh tin câu trả lời của nút đầy đủ, không kiểm bằng chứng trạng thái. Đây là giả định tin cậy của mọi ứng dụng đọc chuỗi
qua RPC. Giảm nhẹ: nút riêng hoặc hỏi nhiều nút độc lập; về lâu dài là light client. Chuỗi không trả lời thì không bao giờ tính là đạt (Mục 3.6.2).

**3. Băm có muối từng văn bằng (như EDPB khuyến nghị) cũng chặn được tấn công dò. Vậy neo lô hơn ở đâu?**
Băm có muối cũng chặn dò, nhưng mỗi văn bằng vẫn là một giao dịch và một bản ghi công khai, nên chuỗi vẫn thấy thời điểm và số lượng
văn bằng theo đơn vị, và chi phí tỉ lệ với số văn bằng (neo lẻ 518 gas so với 45 gas mỗi văn bằng ở lô 256, Bảng tab:live-cost).
Neo lô cho cả hai lợi ích; lô một phần tử thì cần lá đệm (Hạn chế).

**4. EBSI đã có chuỗi công nhận và uỷ quyền bên phát hành. Khung của em mới ở đâu?**
Khác ở cách thi hành: phạm vi (mặt nạ bit), thời hạn và chặn uỷ quyền tiếp được hợp đồng kiểm ngay lúc cấp, nên đơn vị không có
quyền thất bại khi gọi hàm; bên xác minh đọc không cần xin phép; sổ thẩm quyền cùng miền với neo văn bằng nên một lần tra trả lời cả
"khoá nào" và "có quyền gì". TRQP 2.0 của ToIP còn hoãn loại truy vấn uỷ quyền (Mục 2.2).

**5. Chuỗi có biết danh sách sinh viên không?**
Sổ định danh công khai địa chỉ và loại thực thể của những người đã đăng ký DID. Chuỗi không biết ai nhận văn bằng nào, nhưng biết tập
định danh. Hướng xử lý: bỏ nhãn loại thực thể, hoặc không bắt người học đăng ký trên chuỗi (dùng did:key cho người học).

**6. Làm sao đơn vị cấp biết địa chỉ ví đúng là của sinh viên đó?**
Liên kết DID ↔ sinh viên được xác lập ngoài hệ thống (qua hệ thống đào tạo của trường). Báo cáo hiện chưa ghi điều này thành giả định
(nhận xét B của vai 1); sau khi sửa, câu trả lời dẫn tới mô hình đe doạ ở Mục 3.9: bị chiếm ở bước này nằm ngoài phạm vi.

**7. Khoá gốc kiêm quyền nâng cấp hợp đồng: vậy "phi tập trung" ở đâu?**
Thừa nhận ở Hạn chế thứ nhất: niềm tin cuối cùng vẫn ở một cơ quan có thẩm quyền, đúng với thực tế giáo dục. Hướng: ví đa chữ ký, khoá
bất biến gói khi ổn định. Điều phi tập trung là việc **kiểm**, không phải việc **cấp quyền**.

**8. Ma trận giả mạo 9.000 biến thể do chính em định nghĩa, có ý nghĩa gì?**
Đo mức nhất quán giữa thiết kế và kiểm chứng: mỗi lớp tấn công lấy từ mô hình đe doạ bị bắt đúng nhóm, kể cả T2 và T5. Không phải tỉ lệ
phát hiện thống kê và không thay kiểm thử xâm nhập độc lập (Mục 4.9.2).

**9. Mô hình hồi quy gas R² = 0,995 với một lô 256 chỉ có 5 lượt, có tin được không?**
Mô hình dùng 70 giao dịch, có khoảng tin cậy cho từng hệ số; nó lệch có hệ thống ở lô nhỏ nên chi phí lô nhỏ luôn lấy từ số đo
(Bảng tab:live-anchor-fit). Cận trên ở lô 256 là ngoại suy theo số khối mới và được nêu là hạn chế.

**10. Vì sao dùng chuỗi công khai mà không dùng chuỗi liên minh như NDAChain?**
Lập luận chỉ cần một môi trường thi hành quy tắc; chuỗi liên minh cũng đáp ứng. Bản thử dùng mạng công khai để kiểm tính chất "xác minh
không cần xin phép"; thiết kế độc lập với nền tảng neo, chuyển chuỗi chỉ viết lại bốn mô-đun neo (Mục 2.1.5, Hướng phát triển).

## Nhìn tổng thể

**11. Mục tiêu nào chưa đạt trọn?**
Mục tiêu 1 trừ lô một phần tử (và điểm bản rõ ở báo cáo máy chủ khi xác minh); mục tiêu 3 chỉ ở mức kiểm chứng khái niệm, chưa có
người dùng thật (Bảng tab:v3-goals).

**12. Đóng góp nào là của riêng em, đóng góp nào là ghép kỹ thuật có sẵn?**
Mục 1.5 tự phân loại: khung quản trị là cơ chế mới ở mức mô hình; cách neo là kết hợp có chủ đích; kiến trúc là tích hợp; hệ thống và
bộ đánh giá là đóng góp thực nghiệm.

**13. Kết quả có áp dụng được cho cả nước không?**
Cấu trúc "một gốc uỷ quyền cho nhiều đơn vị cấp" giống hệ thống giáo dục quốc gia. Nhưng tích hợp thật cần API của CSDL văn bằng quốc
gia, HEMIS, VNeID, hiện chưa xác minh được (Hạn chế).

**14. Chi phí thật bằng tiền là bao nhiêu?**
Chỉ có gas trên mạng thử nghiệm; quy ra MOVE theo giá gas 100 octa. Giá trên mạng chính khác, nhưng cấu trúc chi phí theo khối mới
không đổi (Mục 4.9.2). Không kết luận về chi phí vận hành bằng tiền.

**15. Nếu chỉ còn 3 phút, em muốn hội đồng nhớ gì?**
Bên xác minh tự kiểm được nội dung **và** thẩm quyền của nơi cấp; chuỗi không ghi lại ai nhận văn bằng nào; tính chất riêng tư không phải
trả bằng thời gian xác minh hay chi phí.
