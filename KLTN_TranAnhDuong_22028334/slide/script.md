# Kịch bản trình bày bảo vệ khoá luận

Sinh tự động từ `build/deck.js` (ghi chú người nói trong từng slide). 20 slide chính, dự kiến khoảng 18 phút; 4 slide dự phòng chỉ mở khi được hỏi.

Nguyên tắc: mỗi slide một thông điệp (chính là tiêu đề). Nếu bị giới hạn thời gian, đi theo dòng "Nếu thiếu thời gian".

## Slide 1. Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN (khoảng 0,5 phút)

- **Ý chính:** Chào hội đồng, giới thiệu tên đề tài và người hướng dẫn. Một câu tóm tắt: em xây một lớp xác minh văn bằng bằng mật mã, trong đó bên xác minh tự kiểm được cả nội dung lẫn thẩm quyền của nơi cấp, mà chuỗi khối không ghi lại ai nhận văn bằng nào.
- **Nhấn vào:** Hai chữ 'thẩm quyền' và 'không lộ người nhận' là hai điểm khác biệt sẽ quay lại suốt bài.
- **Nếu còn thời gian:** Nói thêm hệ thống tên là VNU-Trust, đã chạy trên mạng thử nghiệm Movement với dịch vụ và giao diện công khai.
- **Nếu thiếu thời gian:** Chỉ chào và đọc tên đề tài.
- **Chuyển sang slide sau:** Bắt đầu từ việc xác minh văn bằng hiện nay diễn ra thế nào.

## Slide 2. Xác minh văn bằng hôm nay vẫn là một thủ tục hành chính (khoảng 0,75 phút)

- **Ý chính:** Mỗi lần kiểm một văn bằng là một lần hỏi lại nơi cấp hoặc một hệ thống trung tâm, tốn thời gian và tiền, nên văn bằng giả vẫn có thị trường. Hạ tầng quốc gia đang số hoá rất nhanh, nhưng về bản chất vẫn là tra cứu.
- **Nhấn vào:** Câu cuối khung phải: tra cứu thì bên xác minh phải tin hệ thống trả lời.
- **Nếu còn thời gian:** Nêu ví dụ Đà Nẵng (DNC-Chain) cũng xác định blockchain là 'lớp hỗ trợ xác minh', đúng vị trí của khoá luận.
- **Nếu thiếu thời gian:** Chỉ đọc ba gạch đầu dòng bên trái và câu kết luận bên phải.
- **Chuyển sang slide sau:** Vậy mô hình tra cứu còn thiếu những gì?

## Slide 3. Chữ ký số trả lời “có bị sửa không”, chưa trả lời “ai có quyền cấp” (khoảng 1 phút)

- **Ý chính:** Ba giới hạn của mô hình tra cứu. Mật mã giải quyết hai giới hạn đầu: bên xác minh tự kiểm, không qua trung tâm. Giới hạn thứ ba là thẩm quyền: một chữ ký hợp lệ chỉ chứng minh người giữ khoá đã ký, không chứng minh người đó có quyền cấp.
- **Nhấn vào:** Ví dụ Blockcerts: mọi thứ mật mã đều đúng mà vẫn bị mạo danh. Đó là khoảng trống khoá luận nhắm vào.
- **Nếu còn thời gian:** Kể ngắn cách tấn công Baldi: bên xác minh đối chiếu danh tính với một hồ sơ do chính bên phát hành tự công bố.
- **Nếu thiếu thời gian:** Bỏ khung dưới, chỉ nói ba ô và câu màu xanh.
- **Chuyển sang slide sau:** Từ đó, khoá luận đặt ra ba mục tiêu.

## Slide 4. Ba mục tiêu, mỗi mục tiêu có tiêu chí kiểm được đặt trước khi thiết kế (khoảng 0,75 phút)

- **Ý chính:** Ba mục tiêu tương ứng ba câu hỏi: kiến trúc có trọn vòng đời mà tối thiểu dữ liệu không; thẩm quyền có viết thành mã được không; và có khả thi về chi phí, hiệu năng không.
- **Nhấn vào:** Tiêu chí được đặt trước khi thiết kế, đúng yêu cầu của khoa học thiết kế, để cuối bài đối chiếu lại.
- **Nếu còn thời gian:** Giải thích vì sao chọn ĐHQGHN: cấu trúc một gốc nhiều đơn vị cấp giống hệ thống giáo dục cấp quốc gia.
- **Nếu thiếu thời gian:** Chỉ đọc cột mục tiêu.
- **Chuyển sang slide sau:** Sang giải pháp, bắt đầu từ kiến trúc tổng thể.

## Slide 5. Kiến trúc ba lớp: dịch vụ trung gian không nằm trên đường tin cậy (khoảng 1,25 phút)

- **Ý chính:** Ba lớp được tách theo câu hỏi: nếu bị chiếm thì mất gì. Chuỗi giữ quy tắc; dịch vụ chỉ là chỉ mục và hộp thư; trình duyệt giữ khoá và bản rõ. Đường xanh: trình duyệt nói chuyện thẳng với chuỗi, nên dịch vụ thay thế được.
- **Nhấn vào:** Dịch vụ bị chiếm cũng không biến được văn bằng giả thành hợp lệ.
- **Nếu còn thời gian:** Nhắc nguyên tắc 'chuỗi là nguồn sự thật, CSDL chỉ là chỉ mục': mọi ghi phải kèm mã giao dịch, dịch vụ kiểm giao dịch đúng hàm, đúng người gửi, đúng tham số rồi hỏi lại trạng thái hiện tại để chống phát lại. Các danh sách đều phân trang (giao diện 12 mục mỗi trang).
- **Nếu thiếu thời gian:** Chỉ chỉ vào ba lớp và đường xanh.
- **Chuyển sang slide sau:** Lớp chuỗi giữ thứ quan trọng nhất: sổ thẩm quyền.

## Slide 6. Thẩm quyền được viết thành quy tắc mà hợp đồng thi hành (khoảng 1 phút)

- **Ý chính:** Chuỗi thẩm quyền bốn mức. Phạm vi là mặt nạ bit theo loại văn bằng; kiểm tập con chỉ là một phép AND. Bảng bên phải là ví dụ thật của hợp đồng: dòng cuối là trường hợp biên dễ bỏ sót vì 0 nghĩa là vô hạn.
- **Nhấn vào:** Câu 'đơn vị này có đang được uỷ quyền cấp loại văn bằng này không' trở thành câu hỏi bên xác minh tự tra được.
- **Nếu còn thời gian:** Nói về bất đối xứng: thu hồi dễ hơn cấp, nhưng vai trò đang bị tạm ngưng thì không tự thu hồi được, để kẻ giữ khoá lộ không thu hồi hàng loạt văn bằng thật. Thao tác không lùi được (thu hồi cả lô, thu hồi DID) chỉ thực thể gốc làm; quản trị viên chỉ tạm ngưng. Quản trị viên gia hạn đơn vị cấp, đơn vị cha gia hạn cấp dưới trong hạn của mình.
- **Nếu thiếu thời gian:** Bỏ bảng, chỉ nói chuỗi bốn mức và ba ràng buộc.
- **Chuyển sang slide sau:** Còn văn bằng thì được ghi lên chuỗi thế nào mà không lộ người nhận?

## Slide 7. Neo theo lô: chuỗi chỉ thấy một gốc Merkle cho cả đợt cấp (khoảng 1,25 phút)

- **Ý chính:** Đơn vị cấp gom tối đa 256 văn bằng cùng loại thành một cây Merkle và chỉ ghi gốc lên chuỗi, cùng danh sách chỉ số trạng thái của lô. Trạng thái dùng dải bit theo chuẩn W3C. Người học giữ bằng chứng; bên xác minh cần cả văn bằng lẫn bằng chứng mới kiểm được.
- **Nhấn vào:** Đảo ngược so với neo từng văn bằng: chuỗi không còn là 'máy xác nhận' nội dung. Thí nghiệm C sẽ đo điều này.
- **Nếu còn thời gian:** Giải thích hai byte tiền tố tách miền lá và nút trong (như Certificate Transparency), vì sao chỉ số chọn ngẫu nhiên (không lộ thứ tự cấp), và cái giá: danh sách chỉ số công khai nên tập ẩn danh của một văn bằng là lô, không phải cả dải. Thực thể gốc thu hồi cả lô bằng một giao dịch, xoá luôn bit tạm ngưng.
- **Nếu thiếu thời gian:** Chỉ nói cây và hai khối 'có / không có'.
- **Chuyển sang slide sau:** Văn bằng được giao tới người học qua đâu?

## Slide 8. Hộp thư mù: dịch vụ giữ phong bì mà không biết ai là người nhận (khoảng 0,75 phút)

- **Ý chính:** Văn bằng được mã hoá đầu cuối cho người học và đơn vị cấp. Thay vì ghi địa chỉ người học, phong bì mang một thẻ chỉ hai bên tính được. Ví tự dò hộp thư, rồi mở các phong bì của mình theo lô, mỗi mục kèm bí mật nhận mà dịch vụ chỉ giữ giá trị băm.
- **Nhấn vào:** Thiết kế 'mù' phải mù cả ở đường truy vấn, không chỉ ở dữ liệu lưu; và ai thu được thẻ cũng không đọc được phong bì.
- **Nếu còn thời gian:** Nói về két văn bằng: IndexedDB mã hoá cả siêu dữ liệu, xuất được tệp sao lưu; khôi phục bằng 12 từ và tệp đó. Giới hạn còn lại: chỉ mục của dịch vụ vẫn lưu băm từng văn bằng (slide hạn chế).
- **Nếu thiếu thời gian:** Chỉ nói bước 2 và bước 4.
- **Chuyển sang slide sau:** Cuối vòng đời là xác minh.

## Slide 9. Bên xác minh tự kết luận trong trình duyệt, theo ba nhóm phép kiểm (khoảng 1 phút)

- **Ý chính:** Bộ xác minh chạy trên máy bên xác minh, chỉ cần nút đầy đủ của chuỗi. Ba nhóm phép kiểm cho biết văn bằng hỏng vì sao: sửa nội dung, mạo danh, hay đã bị thu hồi. Phép 'chỉ số thuộc đúng lô' chặn việc gắn văn bằng với một chỉ số trạng thái của lô khác.
- **Nhấn vào:** Không trả lời thì không đạt; đọc cả dải bit và chỉ gửi gốc nên nút không biết văn bằng nào đang được kiểm; máy chủ chỉ tham khảo.
- **Nếu còn thời gian:** Chi tiết chịu lỗi: thử lại tối đa 3 lần sau 300, 700, 1.500 ms; phải thử lại cả lỗi mạng vì phản hồi 429 của nút công khai thiếu tiêu đề CORS. Phép 'đơn vị còn được tin cậy' chỉ để tham khảo (giao diện ghi nhãn '(tham khảo)'): thu hồi một đơn vị không làm mất hiệu lực văn bằng thật đã cấp.
- **Nếu thiếu thời gian:** Chỉ nói ba ô và nguyên tắc đầu tiên.
- **Chuyển sang slide sau:** Hệ thống chạy thật trông như thế nào.

## Slide 10. Mỗi vai trò chỉ thấy thao tác mình được phép, và tự ký trên chuỗi (khoảng 1 phút)

- **Ý chính:** Ảnh chụp trên hệ thống đang chạy, nối Movement testnet. Bên trái: đơn vị cấp lập một lô; bên phải: quản trị viên xem đơn vị cấp, trạng thái đọc thẳng từ hợp đồng.
- **Nhấn vào:** Người thực hiện thao tác là người ký; dịch vụ không giữ khoá nào. Giao diện chỉ hiện thao tác vai trò đó được phép.
- **Nếu còn thời gian:** Nếu có máy, mở trang công khai để chạy luồng thật (cần mạng; nút đầy đủ công khai có giới hạn tần suất, trang quản trị có thể báo lỗi tạm thời).
- **Nếu thiếu thời gian:** Chỉ chỉ vào ảnh bên trái.
- **Chuyển sang slide sau:** Ở đầu bên kia, người học và nhà tuyển dụng thấy gì.

## Slide 11. Người học giữ văn bằng trong két; nhà tuyển dụng thấy kết luận và lý do (khoảng 1 phút)

- **Ý chính:** Người học mở két, chọn văn bằng, tạo liên kết hoặc mã QR. Nhà tuyển dụng mở liên kết hay quét mã, không cần tài khoản; trình duyệt tự xác minh và hiện kết luận cùng nhóm phép kiểm.
- **Nhấn vào:** Với văn bằng bị thu hồi, chữ ký vẫn hợp lệ về toán học; chỉ trạng thái trên chuỗi khác. Đây là lý do cần cả ba nhóm.
- **Nếu còn thời gian:** QR không đổi gì trên chuỗi; mỗi lần chia sẻ sinh khoá mới. Kể tình huống nút đầy đủ không trả lời: các phép cần chuỗi hiện 'không kiểm được', kết luận là chưa xác minh được (ảnh ở phụ lục báo cáo).
- **Nếu thiếu thời gian:** Chỉ chỉ hai ảnh và đọc chú thích.
- **Chuyển sang slide sau:** Hệ thống chạy được; câu hỏi tiếp theo là nó có đúng và có đắt không.

## Slide 12. Mọi lớp giả mạo bị từ chối đúng nguyên nhân, kể cả trên hệ thống thật (khoảng 1,25 phút)

- **Ý chính:** Tính đúng đắn kiểm theo hai tầng. Trong môi trường cách ly: ma trận giả mạo trên bộ xác minh, kiểm thử hợp đồng, và kiểm thử đột biến ở cả ba lớp để chứng minh mỗi phép kiểm thật sự chặn được gì. Trên hệ thống thật: luồng nghiệp vụ bằng giao dịch thật, các chức năng quản trị theo lô, và giao diện công khai.
- **Nhấn vào:** Một phép kiểm luôn xanh không cho biết gì; đột biến trả lời câu hỏi đó. Mọi ca âm trên chuỗi thật ra đúng mã abort hoặc mã HTTP.
- **Nếu còn thời gian:** Giải thích 9.000 biến thể là phủ các lớp tấn công đã định nghĩa, không phải mẫu thống kê về tỉ lệ phát hiện. Mẫu đột biến hợp đồng sống sót tương đương vì trạng thái 'vừa tạm ngưng vừa thu hồi' không thể xảy ra. Ngoài ra có 9 hành vi chỉ ghi nhận, chưa quy thành tiêu chí.
- **Nếu thiếu thời gian:** Chỉ đọc dòng đầu, dòng đột biến và dòng luồng nghiệp vụ.
- **Chuyển sang slide sau:** Chuyển sang câu hỏi quyền riêng tư: chuỗi có lộ gì không.

## Slide 13. Băm từng văn bằng trên chuỗi để lộ nội dung; gốc của lô thì không (khoảng 1 phút)

- **Ý chính:** Thí nghiệm C dựng một tấn công dò thật. Với băm công khai của từng văn bằng, kẻ biết mẫu khôi phục đúng cả ba thuộc tính dưới một giây. Với gốc của lô từ hai văn bằng trở lên, thử hết không gian vẫn thất bại, vì thiếu các nút anh em.
- **Nhấn vào:** Khác biệt là định tính, không phải mức độ. Hướng dẫn EDPB 02/2025 cũng coi băm không muối của dữ liệu cá nhân là không đủ.
- **Nếu còn thời gian:** Nói thẳng phạm vi: kết luận đúng ở tầng chuỗi; hạn chế lô một phần tử và cách sửa không cần đổi hợp đồng. Ở tầng dịch vụ, mở phong bì phải kèm bí mật nhận nên thẻ không dẫn tới băm qua giao diện công khai.
- **Nếu thiếu thời gian:** Chỉ so dòng đầu và dòng N=2.
- **Chuyển sang slide sau:** Quyền riêng tư phía đọc có làm chậm xác minh không?

## Slide 14. Xác minh giữ kín văn bằng đang kiểm và không chậm đi khi số văn bằng tăng (khoảng 1 phút)

- **Ý chính:** Thí nghiệm B đo trên hợp đồng đang chạy. Bộ xác minh tải cả ba dải bit một lần và hỏi gốc cùng danh sách chỉ số của lô, nên luôn là 8 lời gọi; đường gần như phẳng theo k. Qua giao diện công khai thật, lần đầu 3,75 giây; khi chặn nút đầy đủ, sau 3,35 giây giao diện báo chưa xác minh được.
- **Nhấn vào:** Tính chất riêng tư không phải trả bằng thời gian: thời gian không tăng theo số văn bằng, kể cả bản trình bày 86 văn bằng.
- **Nếu còn thời gian:** Con số đã trừ khoảng nghỉ (1,14–2,34 s) là cận dưới. Điểm k = 1 chậm nhất có thể do khởi động lạnh kết nối, chưa kiểm. Bản trình bày 22 và 86 văn bằng do bộ đo dựng để thử quy mô, vượt giới hạn 20 văn bằng của giao diện. Đọc từng chỉ số sẽ cần thêm một lời gọi mỗi văn bằng và lộ chỉ số đang kiểm.
- **Nếu thiếu thời gian:** Chỉ đọc con số bên phải và dòng chặn nút đầy đủ.
- **Chuyển sang slide sau:** Còn chi phí ghi lên chuỗi thì sao?

## Slide 15. Neo theo lô rẻ hơn neo từng văn bằng khoảng 11,5 lần (khoảng 1 phút)

- **Ý chính:** Thí nghiệm E dùng 180 giao dịch thật của 10 lượt chạy trọn vòng đời. Gas mỗi văn bằng giảm mạnh khi lô lớn: neo lẻ trên đơn vị đã có dải bit 485 gas, lô 256 chỉ 42 gas, rẻ hơn khoảng 11,5 lần.
- **Nhấn vào:** Phần đắt là phí lưu trữ khi tạo khối dải bit mới, do chỉ số chọn ngẫu nhiên; đó là cái giá đo được của việc không lộ thứ tự cấp.
- **Nếu còn thời gian:** Mô hình là một hồi quy trên 71 giao dịch neo; khớp tốt lô lớn, lệch tới vài trăm gas ở lô nhỏ nên chi phí lô nhỏ luôn lấy từ số đo. Lô 256 trường hợp xấu nhất khoảng 27.284 gas, khoảng 14 % hạn mức 200.000 gas của ví. Phương án trung gian: chọn ngẫu nhiên một khối rồi ngẫu nhiên trong khối, mỗi lô tạo tối đa một khối mới.
- **Nếu thiếu thời gian:** Chỉ đọc cột lô 256 và câu một đợt 5.000 người.
- **Chuyển sang slide sau:** Từ góc người dùng: phát hành và các thao tác ghi mất bao lâu.

## Slide 16. Phát hành một lô 256 văn bằng mất 7,52 s, từ dựng lô tới ghi xong chỉ mục (khoảng 0,75 phút)

- **Ý chính:** Phát hành một văn bằng mất 1,54 giây, một lô 256 văn bằng 7,52 giây. Lô nhỏ thì giao dịch neo chiếm phần lớn; lô 256 thì phần lớn là bước dịch vụ kiểm và ghi chỉ mục, giao dịch neo vẫn khoảng một rưỡi giây.
- **Nhấn vào:** Người dùng chờ khoảng một tới hai giây cho mọi thao tác ghi; mọi thao tác trên một văn bằng hay một đơn vị cấp dưới 600 gas.
- **Nếu còn thời gian:** Ví thấy phong bì sau khoảng 80 ms với lô tới 16 văn bằng; với lô 64 và 256 trung vị tăng lên 454 và 620 ms, phân tán lớn giữa các người học, chưa tách được nguyên nhân. 3 giao dịch thất bại của cả đợt đều có chủ đích hoặc đã giải thích.
- **Nếu thiếu thời gian:** Chỉ đọc cột Tổng và dòng 'mọi thao tác ghi'.
- **Chuyển sang slide sau:** Tổng hợp lại so với mục tiêu ban đầu.

## Slide 17. Ba mục tiêu đạt ở mức kiểm chứng khái niệm (khoảng 1 phút)

- **Ý chính:** Đối chiếu với tiêu chí đặt từ đầu: mục tiêu một đạt ở tầng chuỗi trừ lô một phần tử, với tập ẩn danh là lô; ở tầng dịch vụ chỉ mục còn lưu băm từng văn bằng. Mục tiêu hai đạt. Mục tiêu ba đạt ở mức kiểm chứng khái niệm.
- **Nhấn vào:** Đóng góp nằm ở cách ghép: thẩm quyền kiểm chứng được cộng với lớp neo không biết người nhận.
- **Nếu còn thời gian:** Liên hệ khoảng trống G2–G5 đã nêu ở chương 2; G6 (nghiên cứu với người dùng) còn để ngỏ.
- **Nếu thiếu thời gian:** Chỉ đọc cột mức độ.
- **Chuyển sang slide sau:** Những gì chưa làm được.

## Slide 18. Hạn chế được nêu kèm hệ quả, và đều có hướng khắc phục (khoảng 1 phút)

- **Ý chính:** Các hạn chế sắp theo mức ảnh hưởng tới luận điểm. Lớn nhất là thẩm quyền tập trung: khoá gốc cũng là khoá nâng cấp, và quản trị viên vẫn thu hồi vĩnh viễn được từng chỉ số và đơn vị cấp, dù thu hồi cả lô và DID chỉ thuộc gốc.
- **Nhấn vào:** Không hạn chế nào làm một văn bằng không hợp lệ được chấp nhận; chúng ảnh hưởng tới quyền riêng tư ở tầng dịch vụ, tính sẵn sàng, hoặc phạm vi chứng minh.
- **Nếu còn thời gian:** Mỗi đơn vị cấp ký bằng một khoá: lộ khoá thì cấp được văn bằng hợp lệ tới khi bị phát hiện; thu hồi cả lô chỉ giới hạn thiệt hại sau đó, hướng xử lý là ký ngưỡng. Phong bì còn trong CSDL tới 30 ngày sau khi nhận.
- **Nếu thiếu thời gian:** Đọc ba dòng đầu.
- **Chuyển sang slide sau:** Hướng phát triển gắn với hạ tầng Việt Nam.

## Slide 19. Hướng phát triển: bổ trợ, không thay thế, hạ tầng văn bằng quốc gia (khoảng 0,75 phút)

- **Ý chính:** Ba nhóm hướng: các thay đổi hợp đồng đã thiết kế nhưng chưa hiện thực; các sửa đổi ngắn hạn trong tầm tay hệ thống; và dài hạn là đặt VNU-Trust thành lớp xác minh bổ trợ cho CSDL văn bằng quốc gia.
- **Nhấn vào:** Hướng dài hạn là hướng nghiên cứu, mỗi hướng phụ thuộc một điều kiện ngoài khoá luận (chưa có API công khai được xác minh).
- **Nếu còn thời gian:** Giấu chỉ số của lô mâu thuẫn với phép kiểm tính duy nhất của chỉ số trên chuỗi, nên phải chọn một trong hai. Nói về đánh đổi khi chuyển sang chuỗi cấp phép như NDAChain: dễ được công nhận pháp lý, nhưng niềm tin vào lớp neo quay về các bên vận hành nút.
- **Nếu thiếu thời gian:** Chỉ đọc câu nguyên tắc cuối.
- **Chuyển sang slide sau:** Kết thúc và cảm ơn.

## Slide 20. Em xin cảm ơn hội đồng và thầy hướng dẫn (khoảng 0,25 phút)

- **Ý chính:** Nhắc lại câu tóm tắt và cảm ơn. Sẵn sàng nhận câu hỏi.
- **Nhấn vào:** Câu tóm tắt.
- **Nếu còn thời gian:** Mời hội đồng xem trực tiếp hệ thống nếu có mạng.
- **Nếu thiếu thời gian:** Chỉ cảm ơn.
- **Chuyển sang slide sau:** Các slide dự phòng chỉ mở khi được hỏi.

## Slide 21. Dự phòng: vì sao cần blockchain, và vì sao chuỗi công khai (dự phòng)

- **Ý chính:** Dùng khi hội đồng hỏi 'có cần blockchain không'.
- **Nhấn vào:** Câu cuối: không khuyến nghị mạng công khai cho vận hành thật.
- **Chuyển sang slide sau:** Quay lại slide đang thảo luận.

## Slide 22. Dự phòng: chi phí mật mã phía người dùng nhỏ hơn ngưỡng đặt ra (dự phòng)

- **Ý chính:** Dùng khi hỏi về hiệu năng phía trình duyệt hoặc vì sao 600.000 vòng.
- **Nhấn vào:** Khuyến nghị OWASP; đánh đổi có chủ đích.
- **Chuyển sang slide sau:** Quay lại.

## Slide 23. Dự phòng: mất khoá, lộ khoá được xử lý ra sao (dự phòng)

- **Ý chính:** Dùng khi hỏi về gánh nặng giữ khoá của người học hoặc lộ khoá đơn vị cấp.
- **Nhấn vào:** Không có khoá lưu giữ là lựa chọn có chủ đích; thao tác không lùi được chỉ thực thể gốc làm.
- **Chuyển sang slide sau:** Quay lại.

## Slide 24. Dự phòng: kết quả đo cho phép và không cho phép kết luận gì (dự phòng)

- **Ý chính:** Dùng khi hỏi về độ tin cậy của đánh giá.
- **Nhấn vào:** Kiểm thử là bằng chứng có phạm vi hữu hạn, không phải chứng minh hình thức.
- **Chuyển sang slide sau:** Quay lại.

## Câu hỏi hội đồng có thể hỏi và hướng trả lời

**1. Tại sao cần blockchain? Một cơ sở dữ liệu có chữ ký số là đủ?**
Chữ ký số trả lời được "nội dung có bị sửa không", nhưng không ràng buộc khoá với tổ chức có thẩm quyền và không có thu hồi. Sổ ghi chỉ-thêm thì ghi nhận cái đã công bố mà không từ chối được thao tác sai lúc nó xảy ra. Hợp đồng thông minh cho một môi trường thi hành quy tắc mà ai cũng đọc được. Lập luận này không đòi chuỗi công khai: chuỗi liên minh như NDAChain cũng đáp ứng (slide dự phòng 1).

**2. Hệ thống khác gì Blockcerts?**
Blockcerts cũng neo gốc Merkle theo lô, nhưng không có sổ đăng ký bên phát hành, nên bị mạo danh (Baldi 2019). VNU-Trust thêm sổ thẩm quyền trên chuỗi (phạm vi, thời hạn, uỷ quyền), và lớp mạo danh T5 trong ma trận giả mạo bị bắt đúng ở phép hỏi chuỗi "gốc do ai neo".

**3. Khác gì cơ sở dữ liệu văn bằng quốc gia hay VNeID?**
Không thay thế mà bổ trợ. CSDL quốc gia là nguồn thẩm quyền nhưng là mô hình tra cứu: bên xác minh tin hệ thống trả lời, và mỗi lần tra để lại dấu vết. VNU-Trust cho bên xác minh tự kiểm bằng mật mã trên máy mình. Hướng tích hợp: mỗi văn bằng số kèm một bằng chứng tự kiểm được, giống vị trí "lớp hỗ trợ xác minh" của DNC-Chain Đà Nẵng.

**4. Nếu khoá của một đơn vị cấp bị lộ thì sao?**
Kẻ giữ khoá cấp được văn bằng hợp lệ trong phạm vi của đơn vị cho tới khi bị phát hiện, như mọi hệ thống chữ ký đơn. Giảm nhẹ: thẩm quyền có phạm vi và thời hạn; quản trị viên tạm ngưng vai trò (khi đó chính khoá lộ không thu hồi hàng loạt văn bằng thật được) và tạm ngưng cả lô nghi vấn; thực thể gốc thu hồi cả lô bằng một giao dịch, lật bit mọi chỉ số của lô. Hệ thống chưa xét đơn vị cấp theo thời điểm neo, nên phân biệt lô neo trước và sau lúc lộ khoá vẫn do con người quyết định. Hướng phát triển: ký ngưỡng nhiều khoá, cửa sổ bất tín nhiệm.

**5. Người học mất khoá thì mất văn bằng?**
Mất máy: khôi phục ví bằng 12 từ và két bằng tệp sao lưu. Mất hết: đơn vị cấp (người nhận thứ hai của phong bì) cấp lại sang ví mới bằng giao dịch nguyên tử. Chỉ khi cả hai bên cùng mất khoá mới không khôi phục được; đây là đánh đổi có chủ đích để trường không giữ khoá đọc được mọi văn bằng.

**6. Giá trị băm lên chuỗi có phải dữ liệu cá nhân không?**
Theo hướng dẫn 02/2025 của EDPB (đoạn 52), băm không muối của dữ liệu cá nhân nhìn chung không đủ bảo vệ. Vì vậy hệ thống không ghi băm từng văn bằng mà chỉ ghi gốc của lô; thí nghiệm C cho thấy băm từng văn bằng bị dò ra trong dưới một giây còn gốc lô từ hai văn bằng thì không. Ngoại lệ lô một phần tử được nêu thẳng là hạn chế, kèm cách khắc phục. Ở tầng dịch vụ, mở phong bì phải kèm bí mật nhận nên người chỉ biết thẻ không lấy được băm; nhưng chỉ mục của dịch vụ vẫn lưu băm từng văn bằng, đây là hạn chế còn lại.

**7. Đọc cả dải bit 16 KiB có tốn băng thông không?**
Khoảng 96 KiB dữ liệu thập lục phân cho mỗi đơn vị cấp mỗi lần xác minh; nhỏ so với độ trễ mạng. Số lời gọi cố định là 8 dù bản trình bày có bao nhiêu văn bằng, và thời gian xác minh trên nút công khai là 2,9–4,1 s, không tăng theo số văn bằng (kể cả bản trình bày 86 văn bằng). Đổi lại nút đầy đủ không biết văn bằng nào đang được kiểm: trình duyệt chỉ gửi gốc để lấy danh sách chỉ số của lô. Đọc từng chỉ số sẽ cần thêm một lời gọi mỗi văn bằng và lộ chỉ số đang kiểm.

**8. Vì sao chỉ số trạng thái chọn ngẫu nhiên mà không cấp liên tiếp?**
Cấp liên tiếp làm chỉ số tiết lộ thứ tự cấp. Cái giá là phí lưu trữ khi tạo khối mới, đã đo được (theo mô hình gas, khoảng 345 gas mỗi khối mới, gần gấp mười tám lần thêm một văn bằng). Phương án trung gian: chọn ngẫu nhiên một khối rồi ngẫu nhiên trong khối.

**9. Số liệu đo có tin được không? Đo bao nhiêu lượt?**
Mọi con số dùng để kết luận là trung vị nhiều lượt độc lập kèm độ phân tán; trên chuỗi thật là 10 lượt chạy trọn vòng đời, mỗi lượt có đơn vị cấp, người học, bên xác minh mới. Hạn chế: mạng thử nghiệm, nút đầy đủ công khai; mô hình gas lệch tới vài trăm gas ở lô nhỏ, nơi các nhóm k = 2, 4, 8 chỉ có hai, ba giao dịch; số đo neo lẻ trên đơn vị đã có dải bit chỉ từ một lượt (slide dự phòng 4).

**10. Ma trận giả mạo 9.000 biến thể có nói lên tỉ lệ phát hiện không?**
Không. Đó là phủ các lớp tấn công đã định nghĩa từ mô hình đe doạ, mỗi lớp nhiều cách biến đổi; nó đo mức nhất quán giữa thiết kế và kiểm chứng, không thay được kiểm thử xâm nhập độc lập.

**11. Có thể chuyển sang NDAChain không? Tốn bao nhiêu công?**
Trên chuỗi chỉ có gốc Merkle, dải bit và sổ thẩm quyền, khớp nguyên tắc chỉ lưu giá trị băm của NDAChain. Chuyển chuỗi là viết lại bốn mô-đun neo; ví, dịch vụ và bộ xác minh giữ nguyên vì dùng VC 2.0 và Bitstring Status List. Điều kiện: bên xác minh bên ngoài phải đọc được trạng thái mà không cần xin phép.

**12. Đã thử với người dùng thật chưa?**
Chưa; đây là hạn chế được nêu và cũng là khoảng trống chung của lĩnh vực (chỉ 2 trong 47 công trình được Ambati và cộng sự phân loại có đánh giá với người dùng). Hướng phát triển đầu tiên là đánh giá quy trình tạo ví, sao lưu, nhận và chia sẻ với người học và nhà tuyển dụng.

**13. Có thể "hồi sinh" một văn bằng đã thu hồi bằng cách neo lại lá cũ không?**
Không. Bản ghi gốc lưu danh sách chỉ số của lô (đọc bằng get_root_indices), và thu hồi cả lô là một giao dịch của thực thể gốc lật bit thu hồi của mọi chỉ số trong lô, kể cả chỉ số đang tạm ngưng. Bộ xác minh có phép "chỉ số thuộc đúng lô đã neo" thuộc nhóm hiệu lực, nên gắn văn bằng với chỉ số của lô khác cũng không đạt.

**14. Vì sao chỉ thực thể gốc thu hồi lô và DID? Quản trị viên còn quyền gì?**
Thao tác không lùi được nên giao cho bên ít người giữ khoá nhất. Quản trị viên chỉ tạm ngưng hoặc kích hoạt lại DID và lô. Giới hạn còn lại: quản trị viên vẫn thu hồi vĩnh viễn được từng chỉ số (tối đa 256 mỗi giao dịch) và cả đơn vị cấp, nên khoá quản trị viên bị lộ vẫn gây hại không lùi được ở mức đó; hướng đã thiết kế là tạm ngưng, mở lại cả gốc thay cho thu hồi vĩnh viễn.

**15. Nút đầy đủ công khai giới hạn tần suất thì bên xác minh có kết luận sai không?**
Không bao giờ thành "hợp lệ" sai: chuỗi không trả lời thì kết luận là chưa xác minh được. Bộ xác minh gọi tối đa 3 lời gọi đồng thời, thử lại có giới hạn với 429 và lỗi mạng (phản hồi 429 của nút công khai thiếu tiêu đề CORS), có cầu dao trong một lần xác minh. Trên giao diện công khai thật, cả 12 lượt đều có kết luận đúng; khi chặn hẳn nút đầy đủ, giao diện báo chưa xác minh được sau khoảng 3,35 s.
