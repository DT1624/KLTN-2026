# Kịch bản trình bày bảo vệ khóa luận

Sinh tự động từ `build/deck.js` (ghi chú người nói trong từng slide). 22 slide chính, dự kiến khoảng 20 phút; 5 slide dự phòng chỉ mở khi được hỏi.

Nguyên tắc: mỗi slide một thông điệp (chính là tiêu đề). Nếu bị giới hạn thời gian, đi theo dòng "Nếu thiếu thời gian".

## Slide 1. Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN (khoảng 0,5 phút)

- **Ý chính:** Chào hội đồng, giới thiệu tên đề tài và người hướng dẫn. Một câu tóm tắt: em xây một lớp xác minh văn bằng bằng mật mã, trong đó bên xác minh tự kiểm được cả nội dung lẫn thẩm quyền của nơi cấp, mà chuỗi khối không ghi lại ai nhận văn bằng nào.
- **Nhấn vào:** Hai ý 'thẩm quyền' và 'không lộ người nhận' sẽ quay lại suốt bài.
- **Nếu còn thời gian:** Hệ thống tên là VNU-Trust, đã chạy trên mạng thử nghiệm Movement với dịch vụ và giao diện công khai.
- **Nếu thiếu thời gian:** Chỉ chào và đọc tên đề tài.
- **Chuyển sang slide sau:** Trình tự bài trình bày.

## Slide 2. Nội dung trình bày (khoảng 0,25 phút)

- **Ý chính:** Bài gồm bốn phần, theo đúng cấu trúc khóa luận.
- **Nhấn vào:** Phần giải pháp và phần đánh giá là trọng tâm.
- **Chuyển sang slide sau:** Bắt đầu từ việc xác minh văn bằng hiện nay.

## Slide 3. Bối cảnh (khoảng 0,75 phút)

- **Ý chính:** Mỗi lần kiểm một văn bằng là một lần hỏi lại nơi cấp hoặc một hệ thống trung tâm, tốn thời gian, nên văn bằng giả vẫn có thị trường. Hạ tầng quốc gia đang số hóa rất nhanh, nhưng về bản chất vẫn là tra cứu: bên xác minh phải tin hệ thống trả lời.
- **Nhấn vào:** Tra cứu thì bên xác minh phải tin hệ thống trả lời, không tự kiểm được dữ liệu.
- **Nếu còn thời gian:** Đà Nẵng (DNC-Chain) cũng xác định blockchain là 'lớp hỗ trợ xác minh', đúng vị trí của khóa luận.
- **Nếu thiếu thời gian:** Chỉ đọc ba gạch đầu dòng bên trái và dòng cuối bên phải.
- **Chuyển sang slide sau:** Vậy mô hình tra cứu còn thiếu những gì?

## Slide 4. Vấn đề và khoảng trống nghiên cứu (khoảng 1 phút)

- **Ý chính:** Ba giới hạn của mô hình tra cứu. Mật mã giải quyết hai giới hạn đầu: bên xác minh tự kiểm, không qua trung tâm. Giới hạn thứ ba là thẩm quyền: một chữ ký hợp lệ chỉ chứng minh người giữ khóa đã ký, không chứng minh người đó có quyền cấp.
- **Nhấn vào:** Ví dụ Blockcerts: mọi thứ mật mã đều đúng mà vẫn bị mạo danh.
- **Nếu còn thời gian:** EBSI: bên xác minh lần ngược chuỗi công nhận, việc cấp không đi qua sổ cái. Indy: vai endorser chỉ là quyền ghi sổ, không phải quyền cấp theo loại văn bằng. EUDI: danh sách tin cậy cấp quốc gia, không mô tả cơ cấu ủy quyền trong một trường. Rà soát 63 bài (de Alwis 2025): vấn đề chính là thiếu khung quản trị.
- **Nếu thiếu thời gian:** Chỉ nói dòng 'Chưa' của bảng và dòng khoảng trống.
- **Chuyển sang slide sau:** Từ đó, khóa luận đặt ra ba mục tiêu.

## Slide 5. Mục tiêu, phạm vi và phương pháp (khoảng 0,75 phút)

- **Ý chính:** Ba mục tiêu tương ứng ba câu hỏi: kiến trúc có trọn vòng đời mà tối thiểu dữ liệu không; thẩm quyền có viết thành mã được không; và có khả thi về chi phí, hiệu năng không. Chưa tích hợp hệ thống đào tạo thật, chưa nghiên cứu với người dùng.
- **Nhấn vào:** Tiêu chí được đặt trước khi thiết kế, để cuối bài đối chiếu lại.
- **Nếu còn thời gian:** Chọn ĐHQGHN vì cấu trúc một gốc nhiều đơn vị cấp giống hệ thống giáo dục cấp quốc gia.
- **Nếu thiếu thời gian:** Chỉ đọc cột mục tiêu.
- **Chuyển sang slide sau:** Sang giải pháp, bắt đầu từ kiến trúc tổng thể.

## Slide 6. Kiến trúc hệ thống (khoảng 1,25 phút)

- **Ý chính:** Ba lớp được tách theo câu hỏi: nếu bị chiếm thì mất gì. Chuỗi giữ quy tắc; dịch vụ chỉ là chỉ mục và hộp thư, không giữ khóa, không đọc nội dung; trình duyệt giữ khóa và bản rõ. Hai mũi tên bên phải: trình duyệt nói chuyện thẳng với chuỗi, không qua dịch vụ.
- **Nhấn vào:** Dịch vụ bị chiếm chỉ từ chối phục vụ được, không biến được văn bằng giả thành hợp lệ.
- **Nếu còn thời gian:** Chuỗi là nguồn sự thật, CSDL chỉ là chỉ mục: mọi ghi phải kèm mã giao dịch; dịch vụ kiểm giao dịch đúng hàm, đúng người gửi, đúng tham số rồi hỏi lại trạng thái hiện tại để chống phát lại.
- **Nếu thiếu thời gian:** Chỉ chỉ vào ba lớp và hai mũi tên.
- **Chuyển sang slide sau:** Mỗi thực thể bắt đầu bằng một định danh số.

## Slide 7. Định danh số did:vnu (khoảng 1 phút)

- **Ý chính:** Phương thức did:vnu được đặc tả theo DID Core với đủ bốn thao tác. Định danh gắn với địa chỉ ví, nên hợp đồng tự kiểm được người đăng ký là chủ địa chỉ. Tài liệu DID nằm ngoài chuỗi, chuỗi chỉ giữ băm; bên tra cứu tự tải tài liệu, tính lại băm, khớp mới dùng khóa.
- **Nhấn vào:** Sổ định danh và sổ thẩm quyền cùng một hợp đồng: một lần đọc chuỗi trả lời cả 'khóa này của ai' lẫn 'đơn vị này có quyền gì'.
- **Nếu còn thời gian:** Thừa nhận: tên đơn vị cấp hiện là nhãn tự khai, chưa được xác nhận trên chuỗi; DID chưa đăng ký với W3C; xoay khóa chưa hiện thực nên lộ khóa phải chuyển sang định danh mới.
- **Nếu thiếu thời gian:** Chỉ đọc cú pháp và gạch đầu dòng thứ nhất.
- **Chuyển sang slide sau:** Định danh cho biết khóa của ai; khung quản trị cho biết người đó được làm gì.

## Slide 8. Khung quản trị thẩm quyền (khoảng 1 phút)

- **Ý chính:** Chuỗi thẩm quyền bốn vai trò. Phạm vi là mặt nạ bit theo loại văn bằng; kiểm tập con chỉ là một phép AND. Bảng là ví dụ thật của hợp đồng: dòng cuối là trường hợp biên dễ bỏ sót vì 0 nghĩa là vô hạn.
- **Nhấn vào:** Câu 'đơn vị này có đang được ủy quyền cấp loại văn bằng này không' trở thành câu hỏi bên xác minh tự tra được.
- **Nếu còn thời gian:** Thu hồi lan xuống cấp dưới nhưng không vô hiệu hóa văn bằng đã cấp đúng thẩm quyền. Thu hồi dễ hơn cấp, nhưng vai trò đang bị tạm ngưng thì không tự thu hồi được. Thao tác không lùi được chỉ thực thể gốc làm; chuyển quyền gốc qua hai bước. Phạm vi theo loại văn bằng, chưa theo ngành.
- **Nếu thiếu thời gian:** Bỏ bảng, chỉ nói chuỗi bốn vai trò và ba ràng buộc.
- **Chuyển sang slide sau:** Văn bằng được ghi lên chuỗi thế nào mà không lộ người nhận?

## Slide 9. Neo văn bằng theo lô (khoảng 1,25 phút)

- **Ý chính:** Đơn vị cấp gom tối đa 256 văn bằng cùng loại thành một cây Merkle và chỉ ghi gốc lên chuỗi, cùng danh sách chỉ số trạng thái của lô. Trạng thái dùng dải bit theo chuẩn W3C, mỗi đơn vị 131.072 chỉ số, không tái sử dụng. Người học giữ bằng chứng (các nút viền đỏ, tối đa 8 nút); bên xác minh cần cả văn bằng lẫn bằng chứng mới kiểm được.
- **Nhấn vào:** Chuỗi không còn là 'máy xác nhận' nội dung. Thí nghiệm C sẽ đo điều này.
- **Nếu còn thời gian:** Hai byte tiền tố tách miền lá và nút trong; chỉ số chọn ngẫu nhiên để không lộ thứ tự cấp; cái giá là danh sách chỉ số công khai nên tập ẩn danh của một văn bằng là lô. Thực thể gốc thu hồi cả lô bằng một giao dịch. Dải đầy (5.000 văn bằng/năm thì khoảng 26 năm) thì phê duyệt địa chỉ ký mới.
- **Nếu thiếu thời gian:** Chỉ nói cây và hai khối 'trên chuỗi / không có'.
- **Chuyển sang slide sau:** Văn bằng được giao tới người học qua đâu?

## Slide 10. Hộp thư mù (khoảng 0,75 phút)

- **Ý chính:** Văn bằng được mã hóa đầu cuối cho người học và đơn vị cấp (X25519, HKDF). Thay vì ghi địa chỉ người học, phong bì mang một thẻ chỉ hai bên tính được. Ví tải cả danh sách thẻ và tự so trên máy, rồi mở các phong bì của mình kèm bí mật nhận mà dịch vụ chỉ giữ giá trị băm.
- **Nhấn vào:** Trả cả danh sách thẻ là có chủ đích: nếu ví hỏi 'thẻ này có phong bì không', nhịp truy vấn đã lộ ví nào nhận bao nhiêu văn bằng.
- **Nếu còn thời gian:** Cái giá: chi phí quét tăng theo tổng số phong bì của hệ thống, khoảng 0,95 ms mỗi phong bì; khôi phục ví với 100.000 phong bì mất khoảng 95 s trên máy tính. Phong bì đã nhận bị xóa sau 30 ngày, nhưng phong bì chưa nhận chưa có hạn xóa. Không có khóa lưu giữ của trường: mất khóa thì đơn vị cấp cấp lại.
- **Nếu thiếu thời gian:** Chỉ nói sơ đồ trên và cột giữa.
- **Chuyển sang slide sau:** Cuối vòng đời là xác minh.

## Slide 11. Xác minh trong trình duyệt (khoảng 1 phút)

- **Ý chính:** Bộ xác minh chạy trên máy bên xác minh, chỉ cần nút đầy đủ của chuỗi. Ba nhóm phép kiểm cho biết văn bằng hỏng vì sao: sửa nội dung, mạo danh, hay đã bị thu hồi.
- **Nhấn vào:** Không trả lời thì không đạt; đọc cả dải bit nên nút đầy đủ không biết văn bằng nào đang được kiểm; báo cáo của máy chủ chỉ để tham khảo, mặc định tắt.
- **Nếu còn thời gian:** Phép 'đơn vị còn được tin cậy' chỉ là cảnh báo: đơn vị bị tạm ngưng sau khi cấp thì văn bằng thật vẫn hợp lệ. Bản trình bày chưa gắn với bên xác minh nên liên kết bị chuyển tiếp vẫn hợp lệ (nêu ở hạn chế).
- **Nếu thiếu thời gian:** Chỉ nói ba nhóm và dòng 'không trả lời thì không đạt'.
- **Chuyển sang slide sau:** Hệ thống chạy thật trông như thế nào.

## Slide 12. Giao diện: đơn vị cấp và quản trị viên (khoảng 1 phút)

- **Ý chính:** Ảnh chụp trên hệ thống đang chạy, nối mạng thử nghiệm Movement. Bên trái: đơn vị cấp lập một lô, một loại văn bằng, tối đa 256 người nhận, một lần ký. Bên phải: quản trị viên xem đơn vị cấp, cột trạng thái đọc thẳng từ hợp đồng.
- **Nhấn vào:** Không có ô 'dán mã giao dịch': ví trong trình duyệt ký và gửi; dịch vụ chỉ ghi chỉ mục sau khi đối chiếu giao dịch với chuỗi.
- **Nếu còn thời gian:** Nếu có máy, mở trang công khai để chạy luồng thật (cần mạng; nút đầy đủ công khai có giới hạn tần suất).
- **Nếu thiếu thời gian:** Chỉ chỉ vào ảnh bên trái.
- **Chuyển sang slide sau:** Ở đầu bên kia, người học và nhà tuyển dụng thấy gì.

## Slide 13. Giao diện: người học và bên xác minh (khoảng 1 phút)

- **Ý chính:** Người học mở két, chọn văn bằng, tạo liên kết có hạn hoặc mã QR. Nhà tuyển dụng mở liên kết hay quét mã, không cần tài khoản; trình duyệt tự xác minh và hiện kết luận cùng nhóm phép kiểm. Ảnh dưới: văn bằng đã bị thu hồi.
- **Nhấn vào:** Với văn bằng bị thu hồi, chữ ký vẫn hợp lệ về toán học; chỉ trạng thái trên chuỗi khác. Đây là lý do cần cả ba nhóm.
- **Nếu còn thời gian:** Khi nút đầy đủ không trả lời: các phép cần chuỗi hiện 'không kiểm được', kết luận là chưa xác minh được (ảnh ở phụ lục báo cáo).
- **Nếu thiếu thời gian:** Chỉ chỉ hai ảnh.
- **Chuyển sang slide sau:** Hệ thống chạy được; câu hỏi tiếp theo là nó có đúng và có đắt không.

## Slide 14. Đánh giá tính đúng (khoảng 1,25 phút)

- **Ý chính:** Tính đúng kiểm theo hai tầng. Trong môi trường cách ly: ma trận giả mạo (13 lớp giả mạo, 2 lớp đối chứng, mỗi lớp 600 biến thể) trên bộ xác minh với một bản giả của chuỗi, kiểm thử hợp đồng (230 phép dựng hành vi vi phạm), và kiểm thử đột biến ở cả ba lớp. Trên mạng thử nghiệm: luồng nghiệp vụ bằng giao dịch thật, quản trị theo lô và giao diện công khai.
- **Nhấn vào:** Mỗi lớp bị từ chối ở đúng nhóm phép kiểm. Hai lớp khó nhất: sửa điểm rồi tự ký lại (chỉ bị bắt ở bằng chứng Merkle và chữ ký đơn vị cấp) và mạo danh đơn vị cấp bằng khóa tự sinh (chỉ bị bắt khi hỏi chuỗi gốc do ai neo).
- **Nếu còn thời gian:** Đột biến viết tay, gỡ từng rào chắn một rồi đòi phải có phép kiểm chuyển sang thất bại; mẫu sống sót là đột biến tương đương. 9.000 biến thể phủ các lớp đã định nghĩa, không phải tỉ lệ phát hiện; chưa kiểm thử xâm nhập độc lập. Ngoài ra có 9 hành vi chỉ ghi nhận.
- **Nếu thiếu thời gian:** Chỉ đọc dòng đầu, dòng đột biến và dòng luồng nghiệp vụ.
- **Chuyển sang slide sau:** Chuỗi có lộ gì về văn bằng không?

## Slide 15. Thí nghiệm C: tấn công dò trên dữ liệu chuỗi (khoảng 1 phút)

- **Ý chính:** Thí nghiệm C dựng một tấn công dò thật. Với cách neo từng văn bằng, bản ghi trên chuỗi có sẵn định danh cạnh giá trị băm, nên kẻ biết mẫu khôi phục đúng các thuộc tính dưới một giây. Với gốc của lô từ hai văn bằng trở lên, thử hết không gian vẫn thất bại, vì thiếu các nút anh em.
- **Nhấn vào:** Khác biệt là định tính, không phải mức độ.
- **Nếu còn thời gian:** Lô một văn bằng gồm cả mọi lần cấp lại; khắc phục bằng lá đệm ngẫu nhiên, không đổi hợp đồng. Hướng dẫn EDPB 02/2025 coi băm không muối của dữ liệu cá nhân là nhìn chung không đủ. Kết quả không áp dụng cho bên nắm CSDL dịch vụ, vì chỉ mục còn lưu định danh và băm.
- **Nếu thiếu thời gian:** Chỉ so dòng đầu và dòng N=2.
- **Chuyển sang slide sau:** Giữ kín như vậy có làm chậm xác minh không?

## Slide 16. Thí nghiệm B: thời gian xác minh (khoảng 1 phút)

- **Ý chính:** Thí nghiệm B đo trên hợp đồng đang chạy, 10 lượt mỗi điểm. Bộ xác minh tải cả ba dải bit một lần và hỏi gốc cùng danh sách chỉ số của lô, nên luôn là 8 lời gọi dù bản trình bày có 1 hay 86 văn bằng; đường gần như phẳng.
- **Nhấn vào:** Tính chất riêng tư không phải trả bằng thời gian. Chặn nút đầy đủ thì sau khoảng 3,35 s kết luận là chưa xác minh được, không bao giờ là hợp lệ.
- **Nếu còn thời gian:** Đường xám (1,14–2,34 s) là cận dưới; bộ đo chèn khoảng nghỉ để không chạm hạn mức của nút công khai. Tải lại giao diện 2,70 s. Điểm k = 1 chậm nhất có thể do khởi động lạnh kết nối, chưa kiểm.
- **Nếu thiếu thời gian:** Chỉ đọc hai dòng đầu bên phải.
- **Chuyển sang slide sau:** Còn chi phí ghi lên chuỗi thì sao?

## Slide 17. Thí nghiệm E: chi phí gas (khoảng 1 phút)

- **Ý chính:** Thí nghiệm E dùng 180 giao dịch thật của 10 lượt chạy trọn vòng đời. Gas mỗi văn bằng giảm mạnh khi lô lớn: neo lẻ 485 gas, lô 256 chỉ 42 gas. Một đợt 5.000 người neo lẻ cần 5.000 giao dịch, khoảng 2,42 MOVE.
- **Nhấn vào:** Phần đắt là phí lưu trữ khi tạo khối dải bit mới, do chỉ số chọn ngẫu nhiên; đó là cái giá đo được của việc không lộ thứ tự cấp. Mô hình gas: 577 + 19,6·k + 345·c + 2.863·f, R² = 0,989 trên 71 giao dịch.
- **Nếu còn thời gian:** Theo mô hình, lô 256 không quá khoảng 107 gas mỗi văn bằng ngay cả khi dải bit còn trống (ngoại suy). MOVE trên mạng thử nghiệm không có giá, nên khóa luận không quy ra tiền.
- **Nếu thiếu thời gian:** Chỉ đọc dòng lô 256 và dòng đợt 5.000 người.
- **Chuyển sang slide sau:** Từ góc người dùng: phát hành mất bao lâu.

## Slide 18. Thời gian phát hành một lô (khoảng 0,75 phút)

- **Ý chính:** Phát hành một văn bằng mất 1,54 giây, một lô 256 văn bằng 7,52 giây. Dựng lô: ký, dựng cây, niêm phong trong trình duyệt. Neo: từ lúc ký tới khi chuỗi xác nhận. Hộp thư: tới khi ví người học thấy phong bì đầu tiên.
- **Nhấn vào:** Mọi thao tác ghi mất trung vị 0,95 s từ lúc ví chuẩn bị tới khi chuỗi xác nhận. Với lô lớn, phần lớn thời gian nằm ở bước dịch vụ kiểm và ghi chỉ mục.
- **Nếu còn thời gian:** Với lô 64 và 256, thời gian tới khi ví thấy phong bì phân tán lớn (trung vị 454 và 620 ms), chưa tách được nguyên nhân.
- **Nếu thiếu thời gian:** Chỉ đọc cột Tổng.
- **Chuyển sang slide sau:** Tổng hợp lại so với mục tiêu ban đầu.

## Slide 19. Đối chiếu mục tiêu (khoảng 1 phút)

- **Ý chính:** Đối chiếu với tiêu chí đặt từ đầu. Mục tiêu một đạt ở tầng chuỗi; tầng dịch vụ còn lộ siêu dữ liệu. Mục tiêu hai đạt. Mục tiêu ba đạt ở mức kiểm chứng khái niệm.
- **Nhấn vào:** Điểm mới không phải một nguyên thủy mật mã mới, mà là cách ghép để trả lời cùng lúc: nội dung có bị sửa không, đơn vị có thẩm quyền không, hạ tầng công khai có biết ai nhận văn bằng nào không.
- **Nếu còn thời gian:** Truy vấn ủy quyền là phần mà TRQP 2.0 của Trust over IP còn để cho phiên bản sau. Khoảng trống G6 (nghiên cứu với người dùng) còn để ngỏ.
- **Nếu thiếu thời gian:** Chỉ đọc cột mức độ.
- **Chuyển sang slide sau:** Những gì chưa làm được.

## Slide 20. Hạn chế (khoảng 1 phút)

- **Ý chính:** Các hạn chế sắp theo mức ảnh hưởng tới luận điểm. Lớn nhất là ba điểm còn phải tin: kết luận của bên xác minh chỉ đứng vững khi nút đầy đủ, khóa gốc và nơi phục vụ mã giao diện không bị chiếm.
- **Nhấn vào:** Tên đơn vị cấp: chuỗi đã có chỗ lưu băm chứng thư phê duyệt, phần còn thiếu là quy trình xác nhận tên của ĐHQGHN. Ngày sinh: chữ ký phủ toàn bộ nội dung nên muốn ẩn trường phải đổi cách ký từ lúc cấp.
- **Nếu còn thời gian:** Thêm: chỉ mục dịch vụ còn băm từng văn bằng; phong bì chưa nhận chưa có hạn xóa; quét hộp thư khoảng 1 ms mỗi phong bì, khôi phục ví với 100.000 phong bì mất khoảng 1,5 phút; DID chưa xoay khóa được; phạm vi thẩm quyền theo loại văn bằng, chưa theo ngành; số đo mật mã chạy bằng Node.js trên máy tính.
- **Nếu thiếu thời gian:** Đọc ba dòng đầu.
- **Chuyển sang slide sau:** Hướng phát triển.

## Slide 21. Hướng phát triển (khoảng 0,75 phút)

- **Ý chính:** Ba nhóm hướng: các sửa đổi ngắn hạn trong tầm tay hệ thống; các thay đổi hợp đồng đã thiết kế nhưng chưa hiện thực; và dài hạn là đặt VNU-Trust thành lớp xác minh bổ trợ cho CSDL văn bằng quốc gia.
- **Nhấn vào:** Hạ tầng nhà nước giữ thẩm quyền; lớp mật mã làm cho quyết định đó kiểm chứng được mà không để lại dấu vết ai đang được kiểm.
- **Nếu còn thời gian:** Văn bằng trong ví là bằng chứng kỹ thuật, không thay bản gốc hay thông tin trích xuất từ CSDL quốc gia (TT 10/2026). OpenID4VCI làm kênh nhận song song hộp thư mù để ví của bên thứ ba dùng được. Chuyển sang chuỗi cấp phép như NDAChain là viết lại bốn mô-đun neo. eKYC qua VNeID lúc tạo ví thay cho giả định tài khoản đào tạo; ZKP cho mệnh đề như 'loại khá trở lên' mà không lộ điểm; khung thẩm quyền áp được cho chứng chỉ khác và chứng chỉ hành nghề.
- **Nếu thiếu thời gian:** Chỉ đọc cột dài hạn.
- **Chuyển sang slide sau:** Kết thúc và cảm ơn.

## Slide 22. Em xin cảm ơn hội đồng và thầy hướng dẫn (khoảng 0,25 phút)

- **Ý chính:** Nhắc lại câu tóm tắt: bên xác minh tự kiểm được nội dung và thẩm quyền, còn chuỗi không biết ai nhận văn bằng nào. Cảm ơn và sẵn sàng nhận câu hỏi.
- **Nhấn vào:** Câu tóm tắt.
- **Nếu còn thời gian:** Mời hội đồng xem trực tiếp hệ thống nếu có mạng.
- **Nếu thiếu thời gian:** Chỉ cảm ơn.
- **Chuyển sang slide sau:** Các slide dự phòng chỉ mở khi được hỏi.

## Slide 23. Dự phòng: vì sao dùng blockchain (dự phòng)

- **Ý chính:** Dùng khi hội đồng hỏi 'có cần blockchain không', 'vì sao chuỗi công khai'.
- **Nhấn vào:** Lập luận biện minh cho một môi trường thi hành quy tắc, chưa biện minh cho chuỗi công khai; không khuyến nghị mạng công khai cho vận hành thật.
- **Chuyển sang slide sau:** Quay lại slide đang thảo luận.

## Slide 24. Dự phòng: so sánh với EBSI, Indy/Sovrin, ví EUDI (dự phòng)

- **Ý chính:** Dùng khi hỏi 'khác gì EBSI, Indy, EUDI'.
- **Nhấn vào:** Khác ở thời điểm thi hành và độ mịn: phạm vi, thời hạn, giới hạn ủy quyền được hợp đồng kiểm ngay lúc neo, nên đơn vị vượt quyền bị từ chối từ đầu thay vì bị phát hiện về sau.
- **Chuyển sang slide sau:** Quay lại.

## Slide 25. Dự phòng: chi phí mật mã phía người dùng (dự phòng)

- **Ý chính:** Dùng khi hỏi về hiệu năng phía trình duyệt hoặc vì sao 600.000 vòng.
- **Nhấn vào:** Mở ví chậm nhất (83 ms) gần như toàn bộ là 600.000 vòng PBKDF2 có chủ đích (khuyến nghị OWASP). Đo bằng Node.js trên máy tính, chưa đo trên điện thoại.
- **Chuyển sang slide sau:** Quay lại.

## Slide 26. Dự phòng: mất khóa, lộ khóa (dự phòng)

- **Ý chính:** Dùng khi hỏi về gánh nặng giữ khóa của người học hoặc lộ khóa đơn vị cấp.
- **Nhấn vào:** Khi vai trò bị tạm ngưng, khóa lộ không tự thu hồi được văn bằng thật. Không có khóa lưu giữ của trường là lựa chọn có chủ đích. Xoay khóa DID chưa hiện thực.
- **Chuyển sang slide sau:** Quay lại.

## Slide 27. Dự phòng: phạm vi kết luận của đánh giá (dự phòng)

- **Ý chính:** Dùng khi hỏi về độ tin cậy của đánh giá.
- **Nhấn vào:** Kiểm thử là bằng chứng có phạm vi hữu hạn, không phải chứng minh hình thức; mô hình đe dọa do chính nghiên cứu định nghĩa.
- **Chuyển sang slide sau:** Quay lại.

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
