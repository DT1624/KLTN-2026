## Câu hỏi hội đồng có thể hỏi và hướng trả lời

**1. Tại sao cần blockchain? Một cơ sở dữ liệu có chữ ký số là đủ?**
Chữ ký số trả lời được "nội dung có bị sửa không", nhưng không ràng buộc khóa với tổ chức có thẩm quyền và không có thu hồi. Sổ ghi chỉ-thêm thì ghi nhận cái đã công bố mà không từ chối được thao tác sai lúc nó xảy ra. Hợp đồng thông minh cho một môi trường thi hành quy tắc mà ai cũng đọc được. Lập luận này không đòi chuỗi công khai: chuỗi liên minh như NDAChain cũng đáp ứng (slide dự phòng 1).

**2. Hệ thống khác gì Blockcerts?**
Blockcerts cũng neo gốc Merkle theo lô, nhưng không có sổ đăng ký bên phát hành, nên bị mạo danh (Baldi 2019). VNU-Trust thêm sổ thẩm quyền trên chuỗi (phạm vi, thời hạn, ủy quyền), và lớp mạo danh T5 trong ma trận giả mạo bị bắt đúng ở phép hỏi chuỗi "gốc do ai neo".

**3. Khác gì cơ sở dữ liệu văn bằng quốc gia hay VNeID?**
Không thay thế mà bổ trợ. CSDL quốc gia là nguồn thẩm quyền nhưng là mô hình tra cứu: bên xác minh tin hệ thống trả lời, và mỗi lần tra để lại dấu vết. VNU-Trust cho bên xác minh tự kiểm bằng mật mã trên máy mình. Hướng tích hợp: mỗi văn bằng số kèm một bằng chứng tự kiểm được, giống vị trí "lớp hỗ trợ xác minh" của DNC-Chain Đà Nẵng.

**4. Nếu khóa của một đơn vị cấp bị lộ thì sao?**
Kẻ giữ khóa cấp được văn bằng hợp lệ trong phạm vi của đơn vị cho tới khi bị phát hiện, như mọi hệ thống chữ ký đơn. Giảm nhẹ: thẩm quyền có phạm vi và thời hạn; quản trị viên tạm ngưng vai trò (khi đó chính khóa lộ không thu hồi hàng loạt văn bằng thật được) và tạm ngưng cả lô nghi vấn; thực thể gốc thu hồi cả lô bằng một giao dịch, lật bit mọi chỉ số của lô. Hệ thống chưa xét đơn vị cấp theo thời điểm neo, nên phân biệt lô neo trước và sau lúc lộ khóa vẫn do con người quyết định. Hướng phát triển: ký ngưỡng nhiều khóa, cửa sổ bất tín nhiệm.

**5. Người học mất khóa thì mất văn bằng?**
Mất máy: khôi phục ví bằng 12 từ và két bằng tệp sao lưu. Mất hết: đơn vị cấp (người nhận thứ hai của phong bì) cấp lại sang ví mới bằng giao dịch nguyên tử. Chỉ khi cả hai bên cùng mất khóa mới không khôi phục được; đây là đánh đổi có chủ đích để trường không giữ khóa đọc được mọi văn bằng.

**6. Giá trị băm lên chuỗi có phải dữ liệu cá nhân không?**
Theo hướng dẫn 02/2025 của EDPB (đoạn 52), băm không muối của dữ liệu cá nhân nhìn chung không đủ bảo vệ. Vì vậy hệ thống không ghi băm từng văn bằng mà chỉ ghi gốc của lô; thí nghiệm C cho thấy băm từng văn bằng bị dò ra trong dưới một giây còn gốc lô từ hai văn bằng thì không. Ngoại lệ lô một phần tử được nêu thẳng là hạn chế, kèm cách khắc phục. Ở tầng dịch vụ, mở phong bì phải kèm bí mật nhận nên người chỉ biết thẻ không lấy được băm; nhưng chỉ mục của dịch vụ vẫn lưu băm từng văn bằng, đây là hạn chế còn lại.

**7. Đọc cả dải bit 16 KiB có tốn băng thông không?**
Khoảng 96 KiB dữ liệu thập lục phân cho mỗi đơn vị cấp mỗi lần xác minh; nhỏ so với độ trễ mạng. Số lời gọi cố định là 8 dù bản trình bày có bao nhiêu văn bằng, và thời gian xác minh trên nút công khai là 2,9–4,1 s, không tăng theo số văn bằng (kể cả bản trình bày 86 văn bằng). Đổi lại nút đầy đủ không biết văn bằng nào đang được kiểm: trình duyệt chỉ gửi gốc để lấy danh sách chỉ số của lô. Đọc từng chỉ số sẽ cần thêm một lời gọi mỗi văn bằng và lộ chỉ số đang kiểm.

**8. Vì sao chỉ số trạng thái chọn ngẫu nhiên mà không cấp liên tiếp?**
Cấp liên tiếp làm chỉ số tiết lộ thứ tự cấp. Cái giá là phí lưu trữ khi tạo khối mới, đã đo được (theo mô hình gas, khoảng 345 gas mỗi khối mới, gần gấp mười tám lần thêm một văn bằng). Phương án trung gian: chọn ngẫu nhiên một khối rồi ngẫu nhiên trong khối.

**9. Số liệu đo có tin được không? Đo bao nhiêu lượt?**
Mọi con số dùng để kết luận là trung vị nhiều lượt độc lập kèm độ phân tán; trên chuỗi thật là 10 lượt chạy trọn vòng đời, mỗi lượt có đơn vị cấp, người học, bên xác minh mới. Hạn chế: mạng thử nghiệm, nút đầy đủ công khai; mô hình gas lệch tới vài trăm gas ở lô nhỏ, nơi các nhóm k = 2, 4, 8 chỉ có hai, ba giao dịch; số đo neo lẻ trên đơn vị đã có dải bit chỉ từ một lượt (slide dự phòng 4).

**10. Ma trận giả mạo 9.000 biến thể có nói lên tỉ lệ phát hiện không?**
Không. Đó là phủ các lớp tấn công đã định nghĩa từ mô hình đe dọa, mỗi lớp nhiều cách biến đổi; nó đo mức nhất quán giữa thiết kế và kiểm chứng, không thay được kiểm thử xâm nhập độc lập.

**11. Có thể chuyển sang NDAChain không? Tốn bao nhiêu công?**
Trên chuỗi chỉ có gốc Merkle, dải bit và sổ thẩm quyền, khớp nguyên tắc chỉ lưu giá trị băm của NDAChain. Chuyển chuỗi là viết lại bốn mô-đun neo; ví, dịch vụ và bộ xác minh giữ nguyên vì dùng VC 2.0 và Bitstring Status List. Điều kiện: bên xác minh bên ngoài phải đọc được trạng thái mà không cần xin phép.

**12. Đã thử với người dùng thật chưa?**
Chưa; đây là hạn chế được nêu và cũng là khoảng trống chung của lĩnh vực (chỉ 2 trong 47 công trình được Ambati và cộng sự phân loại có đánh giá với người dùng). Hướng phát triển đầu tiên là đánh giá quy trình tạo ví, sao lưu, nhận và chia sẻ với người học và nhà tuyển dụng.

**13. Có thể "hồi sinh" một văn bằng đã thu hồi bằng cách neo lại lá cũ không?**
Không. Bản ghi gốc lưu danh sách chỉ số của lô (đọc bằng get_root_indices), và thu hồi cả lô là một giao dịch của thực thể gốc lật bit thu hồi của mọi chỉ số trong lô, kể cả chỉ số đang tạm ngưng. Bộ xác minh có phép "chỉ số thuộc đúng lô đã neo" thuộc nhóm hiệu lực, nên gắn văn bằng với chỉ số của lô khác cũng không đạt.

**14. Vì sao chỉ thực thể gốc thu hồi lô và DID? Quản trị viên còn quyền gì?**
Thao tác không lùi được nên giao cho bên ít người giữ khóa nhất. Quản trị viên chỉ tạm ngưng hoặc kích hoạt lại DID và lô. Giới hạn còn lại: quản trị viên vẫn thu hồi vĩnh viễn được từng chỉ số (tối đa 256 mỗi giao dịch) và cả đơn vị cấp, nên khóa quản trị viên bị lộ vẫn gây hại không lùi được ở mức đó; hướng đã thiết kế là tạm ngưng, mở lại cả gốc thay cho thu hồi vĩnh viễn.

**15. Nút đầy đủ công khai giới hạn tần suất thì bên xác minh có kết luận sai không?**
Không bao giờ thành "hợp lệ" sai: chuỗi không trả lời thì kết luận là chưa xác minh được. Bộ xác minh gọi tối đa 3 lời gọi đồng thời, thử lại có giới hạn với 429 và lỗi mạng (phản hồi 429 của nút công khai thiếu tiêu đề CORS), có cầu dao trong một lần xác minh. Trên giao diện công khai thật, cả 12 lượt đều có kết luận đúng; khi chặn hẳn nút đầy đủ, giao diện báo chưa xác minh được sau khoảng 3,35 s.

**16. Bộ xác minh không dùng DID Document thì giá trị băm DID Document trên chuỗi để làm gì?**
Với luồng văn bằng hiện tại, bộ xác minh suy địa chỉ trực tiếp từ khóa công khai nên không cần tải DID Document; vai trò này là phụ. DID Document phục vụ phân giải định danh theo DID Core cho bên thứ ba (tra khóa, điểm dịch vụ); giá trị băm và phiên bản trên chuỗi để kho tài liệu không sửa được nội dung mà không bị phát hiện.

**17. Dải bit của một đơn vị đầy thì sao?**
Mỗi đơn vị có 131.072 chỉ số, không tái sử dụng (tái sử dụng sẽ làm văn bằng cũ mang trạng thái của văn bằng mới). Với 5.000 văn bằng mỗi năm thì đủ khoảng 26 năm. Khi đầy, hợp đồng từ chối cấp tiếp; đơn vị được phê duyệt một địa chỉ ký mới có dải riêng, văn bằng cũ vẫn kiểm theo dải của địa chỉ cũ.

**18. Khóa gốc kiêm quyền nâng cấp: trong mô hình ĐHQGHN ai giữ?**
Bản thử dùng một khóa do người triển khai giữ, đây là hạn chế đã nêu. Hướng đề xuất: chuyển quyền gốc và quyền nâng cấp sang ví đa chữ ký do nhiều bên của ĐHQGHN cùng giữ, chuyển gốc qua hai bước (đã có trong hợp đồng), và khóa bất biến gói khi hợp đồng ổn định.

**19. 13 lớp giả mạo do chính tác giả định nghĩa, làm sao biết không bỏ sót?**
Không khẳng định được là đủ. Các lớp lấy từ mô hình đe dọa (Phụ lục B), mỗi lớp nối với một hành vi; các hành vi nhắm vào hợp đồng và dịch vụ được kiểm ở tầng đó. Ma trận chứng minh các lớp đã định nghĩa bị bắt đúng nhóm, không thay được kiểm thử xâm nhập độc lập.

**20. Đột biến được chọn thế nào? 51 mẫu có đại diện không?**
Viết tay theo từng rào chắn: mỗi đột biến gỡ đúng một rào chắn, rồi đòi phải có phép kiểm chuyển sang thất bại; mẫu sống sót được xem lại và là đột biến tương đương. Vì không sinh tự động, con số không phải điểm đột biến tổng quát của toàn bộ mã; nó cho biết mọi rào chắn đều có phép kiểm bảo vệ.

**21. Khác gì sổ bên phát hành tin cậy của EBSI hay vai endorser của Indy?**
EBSI: tổ chức kiểm định công nhận bên phát hành, bên xác minh lần ngược chuỗi công nhận khi kiểm; việc cấp không đi qua sổ cái. Indy: endorser chỉ là quyền ghi vào sổ, còn quyền cấp loại văn bằng nào nằm ngoài sổ. Khóa luận: phạm vi theo loại, thời hạn, giới hạn ủy quyền được hợp đồng kiểm ngay lúc neo, nên đơn vị vượt quyền bị từ chối từ đầu.

**22. Quét hộp thư mù có chậm khi hệ thống lớn không?**
Có, đây là giới hạn thực. Mỗi phong bì tốn khoảng 1 ms (một phép X25519, hai phép HKDF) trên máy tính; ví khôi phục trên thiết bị mới với 100.000 phong bì mất khoảng 95 s tính toán, 501 lời gọi, 11 MB tải về (đo 10 lượt bằng chính mã của ví). Lần đồng bộ thường chỉ quét phong bì mới từ con trỏ trước, và phong bì đã nhận bị xóa sau 30 ngày, nên tập phải quét chủ yếu là phong bì chưa nhận. Hướng giảm: đặt hạn cho phong bì chưa nhận, hoặc chỉ quét từ thời điểm định danh của ví được tạo. Chia hộp thư theo đơn vị cấp sẽ nhanh hơn nhưng lộ thêm ví nào nhận từ đơn vị nào.
