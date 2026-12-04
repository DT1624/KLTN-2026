# Giai đoạn 3: sửa văn phong (không đổi số liệu, kết quả hay kết luận kỹ thuật).
import sys
def rep(p,o,n):
    s=open(p,encoding='utf-8').read(); c=s.count(o)
    if c==0 and n in s: return            # đã sửa ở lần chạy trước
    if c!=1: sys.exit(f'LỖI {p}: {c} lần: {o[:70]}')
    open(p,'w',encoding='utf-8').write(s.replace(o,n))
C1,C2,C3,C4='chapters_v3/c1_gioi_thieu.tex','chapters_v3/c2_co_so_ly_thuyet.tex','chapters_v3/c3_giai_phap.tex','chapters_v3/c4_danh_gia.tex'
# Ch.1: cấu trúc khoá luận thành một đoạn
rep(C1, r'''Chương \ref{chap:gioi-thieu} trình bày động lực, bài toán, mục tiêu và phạm vi nghiên cứu.

Chương \ref{chap:co-so} trình bày''', r'''Ngoài chương mở đầu này, khoá luận gồm bốn chương. Chương \ref{chap:co-so} trình bày''')
rep(C1, r'''khoảng trống mà khoá luận giải quyết.

Chương \ref{chap:giai-phap} trình bày giải pháp đề xuất:''', r'''khoảng trống mà khoá luận giải quyết. Chương \ref{chap:giai-phap} trình bày giải pháp đề xuất:''')
rep(C1, r'''ví định danh và giao diện.

Chương \ref{chap:danh-gia} trình bày''', r'''ví định danh và giao diện. Chương \ref{chap:danh-gia} trình bày''')
rep(C1, r'''hiệu năng của dịch vụ.

Chương \ref{chap:ket-luan} tổng kết''', r'''hiệu năng của dịch vụ. Chương \ref{chap:ket-luan} tổng kết''')
# Ch.1: nguyên tắc đánh giá chỉ nêu ý, chi tiết để Mục 4.1 (tránh lặp)
rep(C1, r'''Phần đánh giá dựa trên hai nguyên tắc chính (chi tiết ở Mục \ref{sec:thiet-ke-dg}). Thứ nhất, mỗi rào chắn phải đi kèm ít nhất một phép kiểm được viết để làm rào chắn đó thất bại, vì một phép kiểm luôn cho kết quả đạt không cho biết nó chặn được gì. Thứ hai, một con số chỉ được dùng để kết luận khi đã được đo lặp lại thành nhiều lượt độc lập và độ phân tán giữa các lượt đủ nhỏ; phép đo nào thực hiện được trên chuỗi thật thì đo trên chuỗi thật.''',
 r'''Phần đánh giá đi theo hai nguyên tắc, được trình bày cụ thể ở Mục \ref{sec:thiet-ke-dg}: mỗi rào chắn phải có một phép kiểm được viết để làm nó thất bại, và mỗi con số dùng để kết luận phải được đo lặp lại thành nhiều lượt độc lập, trên chuỗi thật khi có thể.''')
# Ch.2: danh sách 3 thuộc tính thành đoạn văn
rep(C2, r''', một văn bằng số đáng tin cần đồng thời ba thuộc tính:

\begin{itemize}
    \item \textbf{Xác thực nguồn gốc}: chứng minh được văn bằng do một thực thể xác định phát hành, mà không cần liên hệ thực thể đó.
    \item \textbf{Toàn vẹn nội dung}: mọi thay đổi sau khi phát hành, dù chỉ một ký tự, đều bị phát hiện.
    \item \textbf{Trạng thái hiệu lực theo thời gian}: phản ánh đúng trạng thái tại thời điểm xác minh, kể cả khi đã bị thu hồi, tạm ngưng hay hết hạn.
\end{itemize}''', r''', một văn bằng số đáng tin cần đồng thời ba thuộc tính. Thuộc tính thứ nhất là \emph{xác thực nguồn gốc}: chứng minh được văn bằng do một thực thể xác định phát hành mà không cần liên hệ thực thể đó. Thuộc tính thứ hai là \emph{toàn vẹn nội dung}: mọi thay đổi sau khi phát hành, dù chỉ một ký tự, đều bị phát hiện. Thuộc tính thứ ba là \emph{trạng thái hiệu lực theo thời gian}: kết quả phản ánh đúng trạng thái tại thời điểm xác minh, kể cả khi văn bằng đã bị thu hồi, tạm ngưng hay hết hạn.''')
# Ch.2, Ch.3: bỏ câu hỏi tu từ
rep(C2, r'Blockchain có thực sự cần thiết không? Phương án đơn giản nhất', r'Cần xét liệu blockchain có thực sự cần thiết. Phương án đơn giản nhất')
rep(C3, r'Nếu mọi niềm tin đều cần cấp trên xác nhận thì cấp cao nhất lấy niềm tin từ đâu? Câu trả lời nằm ngoài hệ thống kỹ thuật:', r'Khi mọi niềm tin đều cần cấp trên xác nhận, niềm tin của cấp cao nhất phải đến từ bên ngoài hệ thống kỹ thuật:')
# Ch.3: câu phòng thủ ở mục đánh đổi
rep(C3, r"Cột ``phải trả'' không phải danh sách khuyết điểm cần che: mỗi mục ở cột này đều được đo hoặc phân tích lại ở Chương \ref{chap:danh-gia} và Chương \ref{chap:ket-luan}.", r"Mỗi mục ở cột ``phải trả'' đều được đo hoặc phân tích lại ở Chương \ref{chap:danh-gia} và Chương \ref{chap:ket-luan}.")
# Ch.4: không nhắc lại lập luận quyền riêng tư đã có ở Mục 3.6.2
rep(C4, r'Lợi ích quan trọng hơn của cách đọc cả dải không nằm ở thời gian. Khi đọc từng chỉ số, nhà vận hành nút đầy đủ thấy chính xác chỉ số đang được kiểm, tức biết bên xác minh quan tâm tới văn bằng nào; khi tải cả dải, mọi lần xác minh mọi văn bằng của cùng một đơn vị cấp đều gửi đúng ba lời gọi đọc dải giống hệt nhau. Bộ kiểm của giao diện',
 r'Lợi ích chính của cách đọc cả dải là không để lộ văn bằng đang được kiểm (Mục \ref{sec:xac-minh-tb}); kết quả trên cho thấy lợi ích này không phải trả bằng thời gian. Bộ kiểm của giao diện')
# Ch.4: bỏ chi tiết kiểu nhật ký kho mã
rep(C4, r'chạy trên hai phiên bản mã khác nhau của hệ thống; hai phiên bản dùng cùng gói hợp đồng, nhưng cả hai đều có thay đổi chưa ghi vào lịch sử mã nguồn tại thời điểm đo.', r'chạy trên hai phiên bản liền kề của dịch vụ và giao diện nhưng cùng một gói hợp đồng.')
print('OK')
