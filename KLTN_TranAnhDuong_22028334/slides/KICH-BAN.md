# Kịch bản thuyết trình

> Sinh tự động từ `build/deck.js` (ghi chú của từng slide). Sửa lời nói thì sửa trong `deck.js` rồi dựng lại.
> Bản cũ (31 slide) ở `out/cu/KICH-BAN-cu.md`.

Phần trình bày chính: 21 slide, khoảng 22,1 phút. Phần dự phòng: 4 slide.


## Mở đầu

### Slide 1. Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN  _(≈ 0,5 phút)_

Em xin chào thầy cô và Hội đồng. Em là Trần Ánh Dương, khoá luận của em đề xuất một khung quản trị niềm tin và một kiến trúc định danh số cho văn bằng số, lấy Đại học Quốc gia Hà Nội làm trường hợp nghiên cứu.

### Slide 2. Nội dung trình bày  _(≈ 0,3 phút)_

Phần trình bày gồm năm phần, đúng theo cấu trúc của khoá luận: giới thiệu bài toán, cơ sở lý thuyết, giải pháp đề xuất, thực nghiệm và đánh giá, cuối cùng là kết luận.


## Giới thiệu

### Slide 3. Văn bằng giả tồn tại vì kiểm chứng tốn kém  _(≈ 1,2 phút)_

Hiện nay muốn xác minh một văn bằng thì phải hỏi lại nơi cấp. Với hồ sơ công nhận văn bằng nước ngoài, thời hạn là 20 ngày làm việc và có thể tới 45 ngày, phí 250 đến 500 nghìn đồng mỗi văn bằng. Ở Anh, chỉ khoảng 20% nhà tuyển dụng thực sự đối chiếu. Tức là văn bằng giả tồn tại vì kiểm tra đắt, chứ không phải vì không phát hiện được. Về pháp lý, Thông tư 10/2026 đã công nhận văn bằng số, nhưng Luật Bảo vệ dữ liệu cá nhân đặt thêm ràng buộc khi đưa dữ liệu lên hạ tầng công khai.

### Slide 4. Ba hạn chế của mô hình xác minh tập trung  _(≈ 1,2 phút)_

Các nền tảng tập trung đã số hoá dữ liệu, nhưng bên xác minh vẫn tin vào tổ chức vận hành chứ không tin vào dữ liệu. Từ đó có ba hạn chế. Hai hạn chế đầu được giải quyết bằng chữ ký số và blockchain. Hạn chế thứ ba thì chưa: Blockcerts năm 2019 và Block.co năm 2026 đều bị tấn công mạo danh bên phát hành, dù chữ ký hợp lệ và giá trị băm được neo đúng. Khoảng trống nằm ở quản trị thẩm quyền, không ở mật mã.

### Slide 5. Phát biểu bài toán  _(≈ 1,3 phút)_

Trường hợp nghiên cứu là ĐHQGHN: một pháp nhân, 12 đơn vị đào tạo cùng cấp văn bằng dưới thẩm quyền của cấp trên. Hệ thống có bốn tác nhân. Bài toán có hai luồng. Khi cấp: đầu vào là nội dung văn bằng, đầu ra là chứng thực đã ký, giá trị băm và trạng thái neo trên chuỗi, nội dung chỉ người học và đơn vị cấp đọc được; đơn vị không có thẩm quyền thì bị từ chối ngay lúc cấp. Khi xác minh: đầu vào là bản trình bày người học gửi, đầu ra là báo cáo từng điều kiện, không cần hỏi nơi cấp. Ngoài ra, thực thể gốc phải uỷ quyền, giới hạn và thu hồi được thẩm quyền.

### Slide 6. Mục tiêu và phạm vi  _(≈ 0,8 phút)_

Khoá luận có ba mục tiêu, mỗi mục tiêu có tiêu chí hoàn thành kiểm tra được. Phần kết luận sẽ đối chiếu lại từng mục tiêu. Phạm vi dừng ở mức kiểm chứng khái niệm trên mạng thử nghiệm.


## Cơ sở lý thuyết

### Slide 7. Định danh tự chủ: dữ liệu ở người học, niềm tin do bên xác minh tự tra  _(≈ 1,2 phút)_

Mô hình định danh tự chủ có ba bên. Bên phát hành ký chứng thực, người học giữ và quyết định trình bày, bên xác minh tự tra cứu sổ đăng ký công khai. Dữ liệu và niềm tin đi hai đường khác nhau. Về kỹ thuật, khoá luận dùng Ed25519 để ký, SHA3-256 để băm, AES-GCM với PBKDF2 để bảo vệ khoá. Blockchain chỉ giữ giá trị băm và trạng thái. Điểm quan trọng: mật mã giải quyết niềm tin kỹ thuật, nhưng niềm tin thể chế và quản trị cần một khung quản trị riêng.

### Slide 8. Các hệ thống hiện có còn trống ở tầng thẩm quyền  _(≈ 1 phút)_

Bảng tổng hợp năm hệ thống theo ba tầng niềm tin. Blockcerts đủ tầng kỹ thuật nhưng không có tầng thể chế và đã bị khai thác. EBSI của châu Âu đủ cả ba tầng nhưng phụ thuộc hạ tầng của Liên minh. Đặc tả giao thức sổ đăng ký tin cậy TRQP 2.0 ra tháng 4/2026 vẫn hoãn phần uỷ quyền nhiều cấp. Đó là khoảng trống khoá luận nhắm tới.


## Giải pháp đề xuất

### Slide 9. Kiến trúc tổng thể: chuỗi là nguồn sự thật, người làm là người ký  _(≈ 1,2 phút)_

Hệ thống có bốn thực thể. Mỗi thực thể tự ký giao dịch bằng ví của mình: cơ quan quản trị phê duyệt và thu hồi đơn vị cấp, đơn vị cấp neo giá trị băm và trạng thái văn bằng, người học đăng ký định danh. Bên xác minh chỉ đọc chuỗi, không cần tài khoản. Hợp đồng có ba sổ: thẩm quyền, văn bằng, định danh. IPFS giữ DID Document và bản mã văn bằng. Tầng dịch vụ chỉ là chỉ mục, không giữ khoá của ai, nên không tự thay đổi được trạng thái.

### Slide 10. Khung quản trị: thẩm quyền trở thành dữ liệu kiểm được  _(≈ 1,5 phút)_

Thẩm quyền là một chuỗi bốn mức. Phạm vi của mỗi đơn vị là một mặt nạ bit, mỗi loại văn bằng một bit, nên kiểm tra quyền chỉ là một phép AND. Khi uỷ quyền lại có ba ràng buộc do hợp đồng thi hành: phạm vi con là tập con, hạn không vượt cấp trên, và bit uỷ quyền không truyền tiếp nên chuỗi tối đa hai cấp. Ví dụ: Trường Đại học Công nghệ có phạm vi 43, hạn 2028. Xin uỷ quyền cử nhân và bảng điểm thì chấp nhận; thêm tiến sĩ, hạn vượt 2028, kèm bit uỷ quyền, hay vô thời hạn đều bị từ chối. Dòng cuối là trường hợp biên: số 0 nghĩa là vô hạn, nếu so sánh số học thông thường sẽ lọt qua.

### Slide 11. Hai nguyên tắc thiết kế rút ra từ kịch bản thất bại  _(≈ 1,3 phút)_

Hai nguyên tắc này có được nhờ dựng kịch bản làm hệ thống thất bại. Nguyên tắc thứ nhất: thu hồi phải dễ hơn cấp. Nếu thiết kế đối xứng, một trường hết thẩm quyền năm 2026 mà năm 2027 phát hiện văn bằng gian lận thì không thu hồi được. Nguyên tắc thứ hai: thao tác không hoàn tác phải được bên bị ảnh hưởng chứng minh. Chuyển quyền gốc một bước thì gõ nhầm một ký tự là mất quyền quản trị vĩnh viễn; tách thành đề cử và ký nhận thì chữ ký nhận chứng minh người nhận giữ khoá.

### Slide 12. Xác minh bảy bước, báo kết quả từng bước  _(≈ 1,3 phút)_

Mỗi bước kiểm một tính chất và báo kết quả riêng. Bốn bước đầu là nhóm kỹ thuật, ba bước sau là thẩm quyền và trạng thái. Bước 6 là điểm khác biệt: đối chiếu nội dung với giá trị băm đã neo. Nếu người học tự sửa điểm rồi ký lại, chữ ký và trạng thái vẫn đạt, chỉ bước 6 phát hiện. Bước 7 chỉ là cảnh báo: thu hồi một đơn vị không làm mất hiệu lực văn bằng thật mà đơn vị đó đã cấp đúng thẩm quyền. Ảnh bên phải là biên bản xác minh trên giao diện.

### Slide 13. Hiện thực hoá hệ thống VNU-Trust  _(≈ 1,2 phút)_

Hệ thống gồm năm phần. Hợp đồng Move ba mô-đun đã xuất bản và nâng cấp hai lần trên testnet. Tầng dịch vụ TypeScript chỉ là chỉ mục; trước khi ghi, nó kiểm bốn điều của giao dịch với nút đầy đủ và hỏi lại chuỗi để chống phát lại. Ví chạy trong trình duyệt, tự ký và gửi giao dịch mà không cần bộ công cụ của nền tảng, nên gói giao diện chỉ khoảng 410 KB thay vì gần 5 MB. Nội dung văn bằng được mã hoá cho đúng người học và đơn vị cấp.

### Slide 14. Giao diện theo vai trò  _(≈ 0,8 phút)_

Giao diện có hai vùng. Vùng công khai gồm tra cứu và xác minh, không cần ví: nhà tuyển dụng chỉ dán liên kết người học gửi. Ảnh trái là trang chủ khi nối với testnet thật, số liệu đọc từ hợp đồng. Khi mở ví, thanh bên chia mục theo ba nhóm, nhóm Nhà trường chỉ hiện khi ví có quyền tương ứng trên chuỗi. Ảnh phải là ví của người học, chụp ở môi trường kiểm thử nên có băng cảnh báo vàng.


## Thực nghiệm và đánh giá

### Slide 15. Thiết lập đánh giá và kết quả kiểm thử chức năng  _(≈ 1 phút)_

Mọi bộ kiểm chạy trong môi trường cách ly với cơ sở dữ liệu và cổng riêng. Nguyên tắc chính: mỗi rào chắn phải có ít nhất một phép kiểm được viết để làm nó thất bại, vì một bước luôn báo đạt không chứng minh được gì. 196 trong 288 phép kiểm hợp đồng là phép dựng hành vi vi phạm. Kiểm thử đột biến gỡ từng rào chắn và xác nhận có phép kiểm chuyển sang đỏ. Ngoài kiểm thử chức năng có bảy thí nghiệm định lượng từ A đến G.

### Slide 16. Ma trận giả mạo: 390 biến thể, kết luận đúng ở mọi kịch bản  _(≈ 1,2 phút)_

Ma trận giả mạo gồm tám kịch bản, 390 biến thể sinh ngẫu nhiên với hạt giống cố định. Mọi tấn công đều bị chặn, mọi trường hợp hợp lệ đều được chấp nhận. Kịch bản S1 quan trọng nhất: người học tự sửa rồi ký lại, chỉ bước 6 phát hiện. S3 cho thấy đổi thứ tự khoá không bị coi là sửa. S4 là phát hiện cần lưu ý: chuỗi giống hệt khi hiển thị nhưng khác dạng chuẩn hoá Unicode bị coi là nội dung khác, nên cần quy định chuẩn hoá NFC trước khi băm và ký.

### Slide 17. Hiệu năng: một chỉ mục còn thiếu quan trọng hơn mọi phép mật mã  _(≈ 1,3 phút)_

Bảng trái: khi dữ liệu tăng tới 10 mũ 5 bản ghi, xác minh tám văn bằng ở phiên bản tra từng văn bằng mất 354 mili giây ngay với một yêu cầu, do truy vấn trạng thái quét tuần tự. Đọc theo lô đưa về 42,0, thêm chỉ mục còn 17,2. Bên phải: dưới tải, tới 32 yêu cầu đồng thời p95 của mọi tuyến dưới 240 mili giây. Ở 64 đồng thời, tuyến hồ sơ đăng nhập vượt ngưỡng 500, hiện tượng lặp lại ở hai lần đo cách nhau một tháng. Phép mật mã của ví thì rất rẻ: mở ví 85 mili giây.

### Slide 18. Trên chuỗi thật: xác minh khoảng 0,8 giây, ghi khoảng 1 giây  _(≈ 1,3 phút)_

Bảng trái đo trên Movement testnet. Một lời gọi view mất khoảng 250 đến 330 mili giây, chủ yếu là độ trễ mạng. Đọc theo lô đưa một lần xác minh về ba lời gọi, đo thật 772 mili giây. Về ghi, 26 giao dịch thật từ ví thử đều thành công, trung vị khoảng 1 giây, phí dưới 0,0005 MOVE. Bảng phải là thí nghiệm quyền riêng tư: giá trị băm không muối trên chuỗi an toàn với người chỉ đọc chuỗi, nhưng ai biết định danh văn bằng thì khôi phục điểm và năm tốt nghiệp trong 16 mili giây. Khắc phục rẻ: thêm một trường muối 128 bit.


## Kết luận

### Slide 19. Kết luận: ba mục tiêu đều đạt, hiệu năng có điều kiện  _(≈ 1,2 phút)_

Tóm lại, khoá luận đạt cả ba mục tiêu. Kiến trúc chạy trọn vòng đời văn bằng và bước đối chiếu nội dung được chứng minh là cần thiết. Khung quản trị với uỷ quyền nhiều cấp và hai nguyên tắc thiết kế được hợp đồng thi hành và kiểm bằng 288 phép kiểm. Hệ thống chạy được trên testnet với thời gian xác minh khoảng 0,8 giây. Hai phát hiện có thể áp dụng cho các hệ thống cùng loại: giá trị băm không muối khôi phục được khi biết định danh văn bằng, và một chỉ mục thiếu làm thời gian xác minh tăng tuyến tính.

### Slide 20. Hạn chế và hướng phát triển  _(≈ 1,1 phút)_

Về hạn chế: gốc niềm tin vẫn dựa vào công nhận pháp lý; người dùng phải tự giữ khoá; mỗi đơn vị cấp ký bằng một khoá; kiến trúc giảm phơi nhiễm dữ liệu nhưng không bảo đảm quyền xoá; và chưa có nghiên cứu với người dùng thật. Về hướng phát triển, ba việc chi phí thấp có thể làm ngay: thêm muối, chuẩn hoá Unicode, và tìm nguyên nhân tuyến hồ sơ đăng nhập chậm khi tải cao. Xa hơn là quản trị nhiều tổ chức, tích hợp NDAChain và định danh điện tử công dân, và tiết lộ chọn lọc.

### Slide 21. Em xin cảm ơn thầy cô và Hội đồng đã lắng nghe  _(≈ 0,2 phút)_

Em xin cảm ơn thầy cô và Hội đồng đã lắng nghe. Em rất mong nhận được câu hỏi và góp ý.


## Dự phòng

### Slide 22. Dự phòng: vì sao cần blockchain

Nếu Hội đồng hỏi vì sao không chỉ ký số. Ký số rồi công bố khoá trên website thì vẫn phải lấy khoá từ nơi cấp, không có thu hồi, và không ràng buộc khoá với tổ chức có thẩm quyền. Sổ ghi chỉ-thêm thì đủ cho ba thuộc tính tin cậy nhưng chỉ ghi nhận, không chặn được việc cấp sai ngay lúc cấp. Hợp đồng thông minh làm được điều đó. Chuỗi liên minh như NDAChain cũng đáp ứng; testnet công khai được dùng để kiểm chứng tính chất xác minh không cần xin phép.

### Slide 23. Dự phòng: khi người dùng mất hoặc lộ khoá

Còn mười hai từ thì khôi phục được trên máy bất kỳ. Lộ khoá thì người dùng tự đình chỉ định danh; nếu kẻ trộm mở lại thì quản trị viên đình chỉ đè. Mất hết khoá thì lập ví mới, quản trị viên xác minh danh tính ngoài hệ thống, đơn vị cấp giải mã văn bằng cũ và cấp lại có liên kết. Hệ thống cố ý không có khoá lưu giữ của nhà trường, vì người giữ khoá đó đọc được mọi văn bằng.

### Slide 24. Dự phòng: thời gian vét cạn mật khẩu ví

PBKDF2 600.000 vòng làm mỗi lần đoán mật khẩu tốn khoảng 85 mili giây trên một lõi. Dòng đầu là dòng quan trọng nhất: một mật khẩu phổ biến chỉ chịu được vài giờ, nên số vòng lặp không bù được mật khẩu yếu. Giao diện bắt buộc mật khẩu ít nhất 10 ký tự và ba trong bốn loại ký tự.

### Slide 25. Dự phòng: số lần gọi nút đầy đủ trước và sau khi đọc theo lô

Đo trên nút đầy đủ giả lập có bộ đếm, độ trễ cố định 30 mili giây. Danh sách hai mươi văn bằng từ hai mươi lời gọi xuống một. Xác minh tám văn bằng từ hai mươi lăm xuống ba. Tuyến danh sách đơn vị cấp dưới vẫn hai mươi hai lời gọi vì chuỗi không có hàm liệt kê theo bên uỷ quyền, nhưng chạy song song nên nhanh hơn khoảng sáu lần.


## Câu hỏi dự kiến và slide trả lời

| Câu hỏi | Trả lời ngắn | Slide |
|---|---|---|
| Vì sao cần blockchain, ký số là đủ? | Ký số và công bố khoá không có thu hồi, không ràng buộc khoá với tổ chức có thẩm quyền; sổ chỉ-thêm không chặn cấp sai lúc cấp; chuỗi liên minh cũng đáp ứng. | 22 |
| Đưa giá trị băm lên chuỗi có vi phạm dữ liệu cá nhân? | Có rủi ro, đã định lượng ở thí nghiệm B; lộ trình: thêm muối, cam kết có khoá, rồi tiết lộ chọn lọc. | 18, 20 |
| Người học mất khoá thì sao? | Còn 12 từ thì khôi phục trên máy khác; mất hết thì ví mới và đơn vị cấp cấp lại có liên kết. | 23 |
| Khoá của một trường bị lộ? | Đình chỉ ngay, cấp dưới mất quyền theo; kẻ giữ khoá không tự thu hồi được văn bằng thật; xem xét theo lô tối đa 100 văn bằng. | 10, 11 |
| Số liệu hiệu năng có tin được không? | Đã kiểm độ lặp lại; chỉ kết luận chênh lệch lớn hơn 20–30% và hình dạng hành vi; 0 lỗi là phép đếm. | 17 |
| Ghi lên chuỗi mất bao lâu, tốn bao nhiêu? | Đo thật 26 giao dịch: khoảng 1 giây tới khi xác nhận, 171–428 gas, dưới 0,0005 MOVE. | 18 |
| Vì sao Movement mà không phải NDAChain? | Để kiểm chứng việc tra cứu không cần tài khoản; triển khai thật nên dùng chuỗi cấp phép, kiến trúc cho phép chuyển. | 22 |
| Đóng góp mới là gì? | Uỷ quyền nhiều cấp với ba ràng buộc do hợp đồng thi hành (TRQP 2.0 còn hoãn) và hai nguyên tắc thiết kế. | 10, 11, 19 |
| Hệ thống đã có người dùng thật chưa? | Chưa; kết luận chỉ về khả thi kỹ thuật, đây là hạn chế nêu rõ. | 20 |
