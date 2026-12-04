## Câu hỏi hội đồng có thể hỏi và hướng trả lời

**1. Tại sao cần blockchain? Một cơ sở dữ liệu có chữ ký số là đủ?**
Chữ ký số trả lời được "nội dung có bị sửa không", nhưng không ràng buộc khoá với tổ chức có thẩm quyền và không có thu hồi. Sổ ghi chỉ-thêm thì ghi nhận cái đã công bố mà không từ chối được thao tác sai lúc nó xảy ra. Hợp đồng thông minh cho một môi trường thi hành quy tắc mà ai cũng đọc được. Lập luận này không đòi chuỗi công khai: chuỗi liên minh như NDAChain cũng đáp ứng (slide dự phòng 1).

**2. Hệ thống khác gì Blockcerts?**
Blockcerts cũng neo gốc Merkle theo lô, nhưng không có sổ đăng ký bên phát hành, nên bị mạo danh (Baldi 2019). VNU-Trust thêm sổ thẩm quyền trên chuỗi (phạm vi, thời hạn, uỷ quyền), và lớp mạo danh T5 trong ma trận giả mạo bị bắt đúng ở phép hỏi chuỗi "gốc do ai neo".

**3. Khác gì cơ sở dữ liệu văn bằng quốc gia hay VNeID?**
Không thay thế mà bổ trợ. CSDL quốc gia là nguồn thẩm quyền nhưng là mô hình tra cứu: bên xác minh tin hệ thống trả lời, và mỗi lần tra để lại dấu vết. VNU-Trust cho bên xác minh tự kiểm bằng mật mã trên máy mình. Hướng tích hợp: mỗi văn bằng số kèm một bằng chứng tự kiểm được, giống vị trí "lớp hỗ trợ xác minh" của DNC-Chain Đà Nẵng.

**4. Nếu khoá của một đơn vị cấp bị lộ thì sao?**
Kẻ giữ khoá cấp được văn bằng hợp lệ trong phạm vi của đơn vị cho tới khi bị phát hiện, như mọi hệ thống chữ ký đơn. Giảm nhẹ: thẩm quyền có phạm vi và thời hạn; quản trị viên tạm ngưng vai trò (khi đó chính khoá lộ không thu hồi hàng loạt văn bằng thật được) và thu hồi cả lô bằng một giao dịch. Hướng phát triển: ký ngưỡng nhiều khoá.

**5. Người học mất khoá thì mất văn bằng?**
Mất máy: khôi phục ví bằng 12 từ và két bằng tệp sao lưu. Mất hết: đơn vị cấp (người nhận thứ hai của phong bì) cấp lại sang ví mới bằng giao dịch nguyên tử. Chỉ khi cả hai bên cùng mất khoá mới không khôi phục được; đây là đánh đổi có chủ đích để trường không giữ khoá đọc được mọi văn bằng.

**6. Giá trị băm lên chuỗi có phải dữ liệu cá nhân không?**
Theo hướng dẫn 02/2025 của EDPB (đoạn 52), băm không muối của dữ liệu cá nhân nhìn chung không đủ bảo vệ. Vì vậy hệ thống không ghi băm từng văn bằng mà chỉ ghi gốc của lô; thí nghiệm C cho thấy băm từng văn bằng bị dò ra trong dưới một giây còn gốc lô từ hai văn bằng thì không. Ngoại lệ lô một phần tử được nêu thẳng là hạn chế, kèm cách khắc phục.

**7. Đọc cả dải bit 16 KiB có tốn băng thông không?**
Khoảng 96 KiB dữ liệu thập lục phân cho mỗi đơn vị cấp mỗi lần xác minh; nhỏ so với độ trễ mạng. Đổi lại nút đầy đủ không biết văn bằng nào đang được kiểm, và từ bốn văn bằng trở lên còn nhanh hơn đọc từng chỉ số.

**8. Vì sao chỉ số trạng thái chọn ngẫu nhiên mà không cấp liên tiếp?**
Cấp liên tiếp làm chỉ số tiết lộ thứ tự cấp. Cái giá là phí lưu trữ khi tạo khối mới, đã đo được (khoảng 370 gas mỗi khối). Phương án trung gian: chọn ngẫu nhiên một khối rồi ngẫu nhiên trong khối.

**9. Số liệu đo có tin được không? Đo bao nhiêu lượt?**
Mọi con số dùng để kết luận là trung vị nhiều lượt độc lập kèm độ phân tán; trên chuỗi thật là 11 lượt chạy trọn vòng đời. Hạn chế: mạng thử nghiệm, nút đầy đủ công khai, mô hình gas lệch có hệ thống vài chục tới vài trăm gas ở lô nhỏ; điểm lô 256 chỉ có 5 lượt (slide dự phòng 4).

**10. Ma trận giả mạo 9.000 biến thể có nói lên tỉ lệ phát hiện không?**
Không. Đó là phủ các lớp tấn công đã định nghĩa từ mô hình đe doạ, mỗi lớp nhiều cách biến đổi; nó đo mức nhất quán giữa thiết kế và kiểm chứng, không thay được kiểm thử xâm nhập độc lập.

**11. Có thể chuyển sang NDAChain không? Tốn bao nhiêu công?**
Trên chuỗi chỉ có gốc Merkle, dải bit và sổ thẩm quyền, khớp nguyên tắc chỉ lưu giá trị băm của NDAChain. Chuyển chuỗi là viết lại bốn mô-đun neo; ví, dịch vụ và bộ xác minh giữ nguyên vì dùng VC 2.0 và Bitstring Status List. Điều kiện: bên xác minh bên ngoài phải đọc được trạng thái mà không cần xin phép.

**12. Đã thử với người dùng thật chưa?**
Chưa; đây là hạn chế được nêu và cũng là khoảng trống chung của lĩnh vực (chỉ 2 trong 47 công trình được Ambati và cộng sự phân loại có đánh giá với người dùng). Hướng phát triển đầu tiên là đánh giá quy trình tạo ví, sao lưu, nhận và chia sẻ với người học và nhà tuyển dụng.
