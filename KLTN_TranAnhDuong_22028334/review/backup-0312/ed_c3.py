import sys
p='chapters_v3/c3_giai_phap.tex'
s=open(p,encoding='utf8').read()
R=[
# A5 line 14
("cần một kết luận rõ ràng mà không phải tạo tài khoản, liên hệ nơi cấp hay tin vào máy chủ của bất kỳ bên nào.",
 "cần một kết luận rõ ràng mà không phải tạo tài khoản, liên hệ nơi cấp hay tin vào máy chủ dịch vụ của nhà trường; điều bên xác minh còn phải tin là câu trả lời của nút đầy đủ mà mình hỏi."),
# line 31 service keeps
("Dịch vụ là nơi dễ bị xâm nhập nhất, nên chỉ giữ bản mã tạm thời và không có cột người nhận.",
 "Dịch vụ là nơi dễ bị xâm nhập nhất, nên chỉ giữ bản mã tạm thời cùng siêu dữ liệu lập chỉ mục và không có cột người nhận."),
# line 53 A2 + A1
("ghi nhật ký kiểm toán dạng chuỗi băm; và chạy một báo cáo xác minh để đối chiếu.",
 "ghi nhật ký kiểm toán dạng chuỗi băm; và, khi bên xác minh chủ động bật, chạy một báo cáo xác minh để tham khảo."),
("nếu nó bị chiếm, kẻ tấn công không đọc được nội dung văn bằng (chỉ có bản mã), không biết ai nhận văn bằng nào (hộp thư mù),",
 "nếu nó bị chiếm, kẻ tấn công không đọc được nội dung văn bằng (chỉ có bản mã, dù siêu dữ liệu hộp thư còn kèm giá trị băm của từng văn bằng, xem D11 ở Bảng \\ref{tab:v3-threat}), không biết ai nhận văn bằng nào (hộp thư mù),"),
# line 96 M-1
("Văn bằng cụ thể được xử lý theo lô: quản trị viên hoặc đơn vị cha thu hồi, tạm ngưng tới 256 chỉ số trong một giao dịch, hoặc thu hồi cả một gốc Merkle khi khoá của đơn vị cấp bị lộ.",
 "Văn bằng cụ thể được xử lý theo lô: quản trị viên hoặc đơn vị cha thu hồi, tạm ngưng tới 256 chỉ số trong một giao dịch, hoặc thu hồi cả một lô khi khoá của đơn vị cấp bị lộ. Thu hồi cả lô gồm hai giao dịch: lật bit thu hồi của mọi chỉ số trong lô, rồi đánh dấu gốc Merkle. Bước đầu là cần thiết vì hợp đồng đang triển khai chỉ đánh dấu gốc mà không đụng tới bit và không lưu chỉ số nào thuộc gốc nào; nếu chỉ thu hồi gốc, kẻ còn giữ khoá đơn vị cấp có thể neo lại chính các lá cũ dưới một gốc mới, và văn bằng cũ lại qua được bộ xác minh. Khi bit đã lật, văn bằng bị từ chối bất kể nó được trình kèm gốc nào."),
# line 145 A4, B1
("Hai quyết định chi tiết có lý do riêng. Chỉ số được chọn \\emph{ngẫu nhiên} trong các vị trí còn trống, không cấp theo thứ tự: nếu cấp theo thứ tự, chỉ số tiết lộ thứ tự cấp, và ai biết một văn bằng cấp đầu đợt sẽ suy ra được các văn bằng cùng đợt.",
 "Hai quyết định chi tiết có lý do riêng. Chỉ số được chọn \\emph{ngẫu nhiên} trong các vị trí còn trống, không cấp theo thứ tự: nếu cấp theo thứ tự, chỉ số tiết lộ thứ tự cấp và quy mô của đơn vị qua thời gian. Việc chọn do dịch vụ đảm nhận (để tránh hai lô đang chờ trùng chỉ số), và trình duyệt của đơn vị cấp không kiểm tính ngẫu nhiên; dịch vụ bị chiếm có thể cấp chỉ số tuần tự mà không bị phát hiện. Tính chất này cũng chỉ có \\emph{giữa các lô}: tham số của \\texttt{anchor\\_batch} và sự kiện neo công khai danh sách chỉ số của cả lô, nên biết một chỉ số là biết các chỉ số cùng lô."),
("Đặc tả W3C gọi đây là ``quyền riêng tư theo đám đông'': mọi văn bằng của một đơn vị dùng chung một dải bit, nên tải cả dải không cho biết bên xác minh đang quan tâm tới văn bằng nào.",
 "Đặc tả W3C gọi đây là ``quyền riêng tư theo đám đông'': mọi văn bằng của một đơn vị dùng chung một dải bit, nên tải cả dải không cho biết bên xác minh đang quan tâm tới chỉ số nào. Vì bộ xác minh còn hỏi gốc $R$, đám đông thực tế là lô (1--256 văn bằng), không phải cả dải 131.072 chỉ số."),
# line 151 B3, B4
("Phân giải gồm bốn bước: tách địa chỉ; đọc hợp đồng lấy định danh nội dung, giá trị băm, phiên bản và trạng thái; tải DID Document; tính lại giá trị băm và đối chiếu với giá trị đã neo. Khi xoay khoá, chủ thể gọi thao tác cập nhật kèm phiên bản kỳ vọng để phát hiện hai cập nhật đồng thời ghi đè nhau.",
 "Phân giải gồm bốn bước: tách địa chỉ; đọc hợp đồng lấy định danh nội dung, giá trị băm, phiên bản và trạng thái; tải DID Document; tính lại giá trị băm và đối chiếu với giá trị đã neo. Cập nhật DID Document kèm phiên bản kỳ vọng để phát hiện hai cập nhật đồng thời ghi đè nhau. Bộ xác minh không đi qua bước phân giải: nó suy địa chỉ từ khoá công khai rồi so với địa chỉ trong định danh, nên khoá gắn cứng với định danh và hệ thống không hỗ trợ xoay khoá; mất hoặc lộ khoá được xử lý bằng định danh mới và cấp lại (Mục \\ref{sec:khoi-phuc})."),
("DID Document được ghim lên IPFS \\cite{Benet2014} qua dịch vụ ghim Pinata, và dịch vụ giữ kèm một bản sao nội dung trong cơ sở dữ liệu để vẫn phân giải được khi cổng IPFS công cộng giới hạn tần suất; hệ thống không tự vận hành nút IPFS. Môi trường kiểm thử cách ly dùng một kho mô phỏng trong cơ sở dữ liệu với cùng giao diện và cùng cách tính định danh nội dung.",
 "DID Document được lưu qua dịch vụ vào một kho tài liệu đánh địa chỉ theo nội dung, có thể ghim lên IPFS \\cite{Benet2014}; dịch vụ giữ kèm một bản sao trong cơ sở dữ liệu, và môi trường kiểm thử dùng một kho mô phỏng trong cơ sở dữ liệu với cùng cách tính định danh nội dung."),
# line 176 B5, A1
("Trả kèm thẻ không lộ thêm gì, vì thẻ chỉ có nghĩa với người tính được nó.",
 "Trả kèm thẻ không lộ thêm gì, vì thẻ chỉ có nghĩa với người tính được nó. Tính mù chỉ phủ bước so khớp: bước tải và xác nhận sau đó đi theo từng thẻ, nên dịch vụ vẫn thấy nhịp truy vấn và địa chỉ IP gắn với từng phong bì. Ngoài ra, siêu dữ liệu công khai của mỗi phong bì hiện còn kèm định danh, giá trị băm và chữ ký của văn bằng; hai giới hạn này được ghi ở D11 (Bảng \\ref{tab:v3-threat})."),
("rồi đặt hạn xoá phong bì sau 30 ngày.",
 "rồi đặt hạn xoá phong bì sau 30 ngày; phong bì chưa được nhận hiện chưa có hạn xoá."),
# line 198 A5, C-1
("Trình duyệt của bên xác minh giải mã gói bằng $K$ rồi tự kiểm, chỉ dùng nút đầy đủ của chuỗi.",
 "Trình duyệt của bên xác minh giải mã gói bằng $K$ rồi tự kiểm, chỉ dùng nút đầy đủ của chuỗi; câu trả lời của nút đầy đủ được tin như nó trả về, không kèm bằng chứng trạng thái (D17 ở Bảng \\ref{tab:v3-threat})."),
("Nhóm \\emph{đơn vị cấp} hỏi chuỗi gốc $R$ có tồn tại, do đúng đơn vị neo, đúng loại không.",
 "Nhóm \\emph{đơn vị cấp} hỏi chuỗi gốc $R$ có tồn tại, do đúng đơn vị neo không, và so loại khai trong văn bằng với loại đã neo cùng $R$; loại văn bằng hiển thị cho người dùng cũng lấy từ chuỗi."),
# line 200 A4
("nên nhà vận hành nút đầy đủ chỉ biết bên xác minh đang kiểm \\emph{một} văn bằng nào đó của đơn vị, không biết văn bằng nào.",
 "nên nhà vận hành nút đầy đủ không biết chỉ số nào đang được kiểm; qua lời gọi \\texttt{get\\_root}$(R)$, nó biết lô (tối đa 256 văn bằng) nhưng không biết văn bằng nào trong lô."),
# line 206 A3
("Kết luận là hợp lệ khi và chỉ khi mọi phép không mang nhãn cảnh báo đều đạt. Phép ``đơn vị còn được tin cậy'' chỉ là cảnh báo: nếu thu hồi một đơn vị làm mọi văn bằng nó từng cấp mất hiệu lực, việc đó trái với nguyên tắc lan truyền ở Mục \\ref{sec:uy-quyen}.",
 "Kết luận là hợp lệ khi và chỉ khi mọi phép không mang nhãn cảnh báo đều đạt. Hai phép ``đơn vị còn được tin cậy'' và ``DID đơn vị cấp còn hoạt động'' chỉ là cảnh báo: nếu thu hồi hay khoá một đơn vị làm mọi văn bằng nó từng cấp mất hiệu lực, việc đó trái với nguyên tắc lan truyền ở Mục \\ref{sec:uy-quyen}, và kẻ giữ khoá đơn vị bị lộ chỉ cần tự tạm ngưng định danh của đơn vị là vô hiệu được mọi văn bằng thật trong một giao dịch."),
("Đạt & Chỉ cảnh báo & Đạt & Hợp lệ, kèm lưu ý & Đơn vị mất thẩm quyền sau khi cấp; chờ cấp trên xem xét \\\\ \\hline",
 "Đạt & Chỉ cảnh báo & Đạt & Hợp lệ, kèm lưu ý & Đơn vị mất thẩm quyền hoặc định danh bị khoá sau khi cấp; chờ cấp trên xem xét \\\\ \\hline"),
# line 225 A2
("Dịch vụ cũng chạy một báo cáo bảy bước (bước cuối là cảnh báo) trên bản trình bày dạng rõ mà trình duyệt gửi lên (không lưu), dùng chỉ mục để đi nhanh hơn. Báo cáo này chỉ để đối chiếu: kết luận hiển thị là của trình duyệt, và hai kết luận lệch nhau thì giao diện cảnh báo.",
 "Khi bên xác minh chủ động bật một tuỳ chọn (mặc định tắt), trình duyệt gửi bản trình bày dạng rõ lên dịch vụ để chạy một báo cáo bảy bước (bước cuối là cảnh báo, không lưu bản trình bày). Mặc định không bản trình bày nào rời trình duyệt của bên xác minh; bật tuỳ chọn thì dịch vụ thấy nội dung và người trình bày. Báo cáo này chỉ để tham khảo: kết luận hiển thị là của trình duyệt, và hai kết luận lệch nhau thì giao diện cảnh báo."),
# line 235
("Tải cả dải bit giữ số lời gọi cố định và đồng thời không để lộ văn bằng đang được kiểm,",
 "Tải cả dải bit giữ số lời gọi cố định và đồng thời không để lộ chỉ số đang được kiểm,"),
# line 264
("báo cáo của máy chủ chỉ nằm ở mục thu gọn cuối trang để tham khảo.",
 "báo cáo của máy chủ chỉ có khi bên xác minh bật tuỳ chọn và nằm ở mục thu gọn cuối trang."),
# line 290 lộ khoá
("Khi \\textit{lộ khoá}, chủ thể tự tạm ngưng định danh của mình; mọi vai trò của địa chỉ đó ngừng hiệu lực.",
 "Khi \\textit{lộ khoá}, chủ thể tự tạm ngưng định danh của mình; mọi vai trò của địa chỉ đó ngừng hiệu lực. Với đơn vị cấp, việc này chặn cấp mới, còn văn bằng đã cấp vẫn được kết luận hợp lệ kèm cảnh báo; lô nào do kẻ giữ khoá neo thì quản trị viên thu hồi theo hai bước ở Mục \\ref{sec:uy-quyen}."),
# line 295
("Mô hình \\emph{không} giả định kẻ tấn công chiếm được khoá của người khác, chạy được mã trong trình duyệt của người khác, hay làm sai lệch trạng thái chuỗi.",
 "Mô hình \\emph{không} giả định kẻ tấn công chiếm được khoá của người khác, chạy được mã trong trình duyệt của người khác, hay làm sai lệch trạng thái chuỗi; nút đầy đủ mà bên xác minh hỏi được giả định trả lời trung thực. Hai giả định nặng nhất được ghi thành hàng riêng để thấy rõ hệ thống chưa có rào chắn: nút đầy đủ trả sai (D17) và lộ khoá gốc, vốn kiêm quyền nâng cấp gói hợp đồng (D18)."),
("thiết kế giảm nhẹ nhờ thẩm quyền có hạn, có phạm vi, và quản trị viên thu hồi được cả lô trong một giao dịch.",
 "thiết kế giảm nhẹ nhờ thẩm quyền có hạn, có phạm vi, và quản trị viên thu hồi được cả lô bằng hai giao dịch."),
]
for a,b in R:
    n=s.count(a)
    if n!=1: print("MISS",n,a[:70]); sys.exit(1)
    s=s.replace(a,b)
open(p,'w',encoding='utf8').write(s); print("ok",len(R))
