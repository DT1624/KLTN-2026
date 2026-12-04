p='chapters_v3/ket_luan.tex'
s=open(p,encoding='utf-8').read()
R=[]
def r(a,b): R.append((a,b))
r(r"""Vì bên xác minh tự kết luận trong trình duyệt bằng cách đọc thẳng nút đầy đủ, một dịch vụ bị chiếm không biến được văn bằng giả thành hợp lệ, không đọc được nội dung và không biết ai nhận văn bằng nào.""",
  r"""Vì bên xác minh tự kết luận trong trình duyệt bằng cách đọc thẳng nút đầy đủ và mặc định không gửi bản trình bày lên dịch vụ, một dịch vụ bị chiếm không biến được văn bằng giả thành hợp lệ, không đọc được nội dung và không biết ai nhận văn bằng nào.""")
r(r"""Về dữ liệu tối thiểu, không tham số, sự kiện hay trạng thái nào trên chuỗi chứa người nhận hay giá trị băm của từng văn bằng, với một ngoại lệ nêu ở Mục \ref{sec:kl-han-che}. Mục tiêu thứ nhất vì vậy được đáp ứng, trừ ngoại lệ lô một phần tử.""",
  r"""Về dữ liệu tối thiểu, không tham số, sự kiện hay trạng thái nào trên chuỗi chứa người nhận hay giá trị băm của từng văn bằng, trừ lô một phần tử. Mục tiêu thứ nhất vì vậy được đáp ứng ở tầng chuỗi; ở tầng dịch vụ còn hai ngoại lệ nêu ở Mục \ref{sec:kl-han-che}: siêu dữ liệu hộp thư lộ giá trị băm của từng văn bằng, và tập ẩn danh của một văn bằng là lô của nó chứ không phải cả dải bit.""")
r(r"""kẻ biết mẫu văn bằng khôi phục được xếp loại, năm tốt nghiệp và điểm trong chưa tới một giây, còn với gốc""",
  r"""kẻ biết mẫu văn bằng khôi phục được xếp loại, năm tốt nghiệp và điểm, và dò hết không gian phỏng đoán mất dưới hai giây; còn với gốc""")
r(r"""lô 256 văn bằng tốn \LvPere{} gas mỗi văn bằng, rẻ hơn""", r"""lô 256 văn bằng tốn \LvPere{} gas mỗi văn bằng khi dải bit đã có sẵn khối, rẻ hơn""")
r(r"""\begin{tabular}{|p{2.2cm}|p{4.4cm}|p{5.2cm}|p{1.7cm}|}""", r"""\begin{tabular}{|p{2.2cm}|p{4.0cm}|p{4.8cm}|p{2.5cm}|}""")
r(r"""(Bảng \ref{tab:v3-oracle}) & Đạt, trừ lô một phần tử \\ \hline""", r"""(Bảng \ref{tab:v3-oracle}) & Đạt ở tầng chuỗi, trừ lô một phần tử; ngoại lệ: hộp thư lộ băm từng văn bằng, tập ẩn danh là lô \\ \hline""")
# Diem moi (B10)
i=s.index(r"""So với các hướng đã khảo sát (Bảng""")
j=s.index(r"""\section{Hạn chế}""")
s=s[:i]+r"""Bốn đóng góp nêu ở Mục \ref{sec:dong-gop} được đối chiếu lại theo đúng thứ tự, mỗi đóng góp kèm bằng chứng và giới hạn của nó.

\begin{enumerate}[leftmargin=1cm, itemsep=2pt]
    \item \textbf{Khung quản trị niềm tin viết thành mã thi hành.} Mỗi quy tắc có phép kiểm dựng hành vi vi phạm và mọi đột biến gỡ rào chắn đều bị bắt (Bảng \ref{tab:v3-barriers}). Khác với chuỗi công nhận của EBSI \cite{EBSI_TrustModel}, nơi bên xác minh kiểm lại thẩm quyền sau khi văn bằng đã cấp, ở đây đơn vị vượt quyền bị từ chối ngay tại lúc neo; khung cũng cho một cách biểu diễn chạy được cho truy vấn uỷ quyền mà TRQP còn hoãn \cite{ToIP_TRQP2026}.
    \item \textbf{Cách neo văn bằng không để lại dấu vết người nhận trên chuỗi.} Thí nghiệm dò cho thấy, dưới mô hình kẻ tấn công biết mẫu văn bằng và chỉ đọc chuỗi, gốc của lô từ hai văn bằng không còn là máy xác nhận (Bảng \ref{tab:v3-oracle}), với chi phí mỗi văn bằng thấp hơn neo lẻ (Bảng \ref{tab:live-cost}). Giới hạn: lô một văn bằng, và tập ẩn danh là lô.
    \item \textbf{Kiến trúc trong đó dịch vụ trung gian không nằm trên đường tin cậy.} Ma trận giả mạo cho kết luận đúng mà không dựa vào dịch vụ (Bảng \ref{tab:v3-tamper}); bộ xác minh mặc định không gửi bản trình bày lên dịch vụ. Giới hạn: siêu dữ liệu hộp thư còn lộ giá trị băm của từng văn bằng.
    \item \textbf{Hệ thống chạy được và bộ đánh giá lặp lại được.} Vòng đời đầy đủ trên mạng thử nghiệm, \LvFlowPass{} phép kiểm luồng trên hệ thống thật, và các thí nghiệm đo nhiều lượt kèm dữ liệu thô (Chương \ref{chap:danh-gia}).
\end{enumerate}

So với các hướng đã khảo sát (Bảng \ref{tab:v3-vn-compare}, \ref{tab:v3-survey}), điểm khác biệt không nằm ở một nguyên thuỷ mật mã mới mà ở cách ghép chúng: Blockcerts trả lời được ``nội dung có bị sửa không'' nhưng không chứng nhận ánh xạ từ khoá tới tổ chức \cite{Blockcerts2016}; cơ sở dữ liệu văn bằng quốc gia trả lời được ``bản ghi có tồn tại không'' nhưng bên xác minh phải tin hệ thống trả lời; EDC và EBSI giải quyết cả ba tầng niềm tin nhưng gắn với hạ tầng của Liên minh châu Âu \cite{EDC_ELM, EBSI_TrustModel}. Theo Bảng \ref{tab:v3-gap}, các khoảng trống G2--G4 được xử lý trực tiếp, G5 được xử lý ở tầng chuỗi, G1 và G7 được xử lý một phần, còn G6, nghiên cứu với người dùng, vẫn để ngỏ.

"""+s[j:]
r(r"""chuyển quyền gốc hai bước không lấy đi quyền nâng cấp.""",
  r"""chuyển quyền gốc hai bước không lấy đi quyền nâng cấp. Trên gói đang triển khai, quản trị viên cũng thu hồi vĩnh viễn được DID và gốc Merkle, nên khoá của một quản trị viên bị lộ đủ để vô hiệu hoá không lùi được các văn bằng đã cấp.""")
r(r"""\textbf{Gánh nặng giữ khoá đặt lên người học.}""",
  r"""\textbf{Siêu dữ liệu còn lộ ở tầng dịch vụ và tầng chuỗi.} Hộp thư theo thẻ không đòi đăng nhập và trả kèm mã văn bằng, giá trị băm nội dung và chữ ký của từng văn bằng; vì danh sách thẻ là công khai, ai thu thập thẻ đều có giá trị băm của từng văn bằng, tức chính điều kiện của tấn công dò, chỉ là ở tầng dịch vụ thay vì tầng chuỗi. Nhịp tải phong bì, xác nhận theo thẻ và địa chỉ IP cũng lộ với dịch vụ. Trên chuỗi, đối số của giao dịch neo và sự kiện neo công khai danh sách chỉ số của lô, nên tập ẩn danh của một văn bằng là lô (1--256 văn bằng) chứ không phải cả dải 131.072 chỉ số; các chỉ số ``ngẫu nhiên'' lại do dịch vụ chọn, nên dịch vụ bị chiếm có thể chọn tuần tự. Sổ định danh cũng công khai địa chỉ của mọi người học đã đăng ký cùng loại thực thể, tức chuỗi biết danh sách người học dù không biết ai nhận văn bằng nào. Khi người dùng bật báo cáo tham khảo phía máy chủ, dịch vụ nhận bản trình bày dạng rõ. \emph{Hệ quả:} kết luận của thí nghiệm dò thuộc tính chỉ đúng ở tầng chuỗi; tuyên bố ``dịch vụ không biết gì'' đúng với người nhận và nội dung, chưa đúng với giá trị băm và nhịp truy cập.

\textbf{Hợp đồng đang triển khai chưa ràng buộc chỉ số với lô.} Hợp đồng không kiểm một chỉ số có thuộc đúng lô của gốc Merkle hay không, và thu hồi gốc không đụng tới các bit trạng thái. \emph{Hệ quả:} một đơn vị cấp có thể cho văn bằng trỏ tới bit của văn bằng khác mà bộ xác minh không phát hiện; thu hồi cả lô vì vậy phải gồm hai giao dịch, thu hồi mọi bit của lô rồi mới thu hồi gốc, nếu không đơn vị còn quyền có thể neo lại các lá cũ vào gốc mới. Ngoài ra, bộ đếm số mục tạm ngưng vẫn tính cả mục đã bị thu hồi; sai lệch này chỉ ảnh hưởng số liệu thống kê.

\textbf{Gánh nặng giữ khoá đặt lên người học.}""")
r(r"""Bộ xác minh đọc qua nút đầy đủ công khai, vốn giới hạn tần suất và có lúc không trả lời;""",
  r"""Bộ xác minh tin câu trả lời của nút đầy đủ mà nó đọc và không kiểm bằng chứng trạng thái, nên một nút trả sai sẽ dẫn tới kết luận sai. Nút đầy đủ công khai còn giới hạn tần suất và có lúc không trả lời;""")
r(r"""DID Document được ghim lên IPFS qua một dịch vụ ghim thương mại, có bản sao trong cơ sở dữ liệu chỉ mục; hệ thống chưa tự vận hành nút IPFS, nên việc tải tài liệu phụ thuộc cổng IPFS công khai và độ trễ lan truyền của nó.""",
  r"""DID Document được lưu theo địa chỉ nội dung qua một kho bên ngoài do dịch vụ cấu hình (dịch vụ ghim IPFS, hoặc kho mô phỏng trong cơ sở dữ liệu khi chạy cục bộ); hệ thống chưa tự vận hành nút IPFS.""")
r(r"""Các hướng dưới đây được chia theo hai tầm. Hướng ngắn hạn khắc phục hạn chế đã biết và nằm trong tầm tay của chính hệ thống. Hướng dài hạn""",
  r"""Các hướng dưới đây được chia thành ba phần. Phần đầu là hợp đồng thế hệ kế tiếp, một phần đã hiện thực và kiểm thử. Hướng ngắn hạn khắc phục các hạn chế còn lại trong tầm tay của chính hệ thống. Hướng dài hạn""")
r(r"""\subsection{Ngắn hạn: khắc phục hạn chế đã biết}""",
  r"""\subsection{Hợp đồng thế hệ kế tiếp}

Một thế hệ hợp đồng mới đã được hiện thực và kiểm thử trên môi trường kiểm thử nhưng chưa triển khai lên chuỗi; mọi số đo ở Chương \ref{chap:danh-gia} lấy trên gói đang triển khai. Phần đã hiện thực gồm ba thay đổi. Bản ghi gốc Merkle lưu danh sách chỉ số của lô (không quá khoảng 1\,KB mỗi lô), thu hồi gốc lật bit của mọi chỉ số đó, và một hàm đọc trả lời ``chỉ số này có thuộc gốc này không''; thay đổi này đóng lỗ hổng chỉ số không thuộc lô và kịch bản neo lại lá cũ. Quyền thu hồi vĩnh viễn DID và gốc Merkle chỉ còn ở thực thể gốc; quản trị viên chỉ tạm ngưng được DID. Bước khởi tạo từ chối địa chỉ gốc rỗng. Bộ kiểm hợp đồng mới gồm 315 ca, đạt trên cả hai bộ công cụ Aptos và Movement, và cả 6 đột biến gỡ rào chắn mới đều bị bắt. Lưu thêm chỉ số làm tăng phí neo, mức tăng chưa được đo.

Phần đã thiết kế nhưng chưa hiện thực gồm bốn hướng. \textit{Xét đơn vị cấp theo thời điểm neo:} mỗi đơn vị có cửa sổ bất tín nhiệm (từ lúc nào, tới lúc nào) và một hàm đọc cho biết đơn vị có hợp lệ tại một thời điểm hay không; khi đó phép ``DID đơn vị cấp còn hoạt động'', hiện chỉ là cảnh báo, có thể trở thành phép lõi mà không làm trượt văn bằng cấp trước khi đơn vị bị bất tín nhiệm. \textit{Tạm ngưng và mở lại một gốc Merkle,} để xử lý nghi vấn mà không phải thu hồi vĩnh viễn cả lô; cùng hướng đó, quản trị viên không còn thu hồi vĩnh viễn ở sổ thẩm quyền và dải bit. \textit{Giấu chỉ số của lô} đòi đổi cơ chế neo, chẳng hạn cam kết chỉ số bên trong lá; cách này mâu thuẫn với phép kiểm tính duy nhất của chỉ số mà hợp đồng hiện thi hành trên chuỗi, nên cần chọn một trong hai. \textit{Chuyển quyền nâng cấp} khỏi khoá gốc không làm được trong Move thuần, nên phải là một quy trình vận hành, chẳng hạn chuyển gói sang ví đa chữ ký.

\subsection{Ngắn hạn: khắc phục hạn chế đã biết}""")
r(r"""\item \textbf{Bớt phụ thuộc nút đầy đủ công khai.} Đơn vị vận hành tự chạy một nút đầy đủ riêng cho bộ xác minh, hoặc bộ xác minh thử lại với thời gian chờ tăng dần khi gặp mã 429 hay lỗi mạng, vẫn giữ nguyên tắc chưa có trả lời thì không tính là đạt. \emph{Rủi ro:} nút riêng tốn chi phí vận hành và bên xác minh phải tin nút đó trả đúng trạng thái chuỗi; thử lại kéo dài thời gian chờ của người dùng.""",
  r"""\item \textbf{Bớt phụ thuộc vào một nút đầy đủ.} Bộ xác minh đối chiếu câu trả lời của nhiều nút (so cả phiên bản sổ cái), hoặc đơn vị vận hành tự chạy nút riêng, vẫn giữ nguyên tắc chưa có trả lời thì không tính là đạt. \emph{Rủi ro:} đọc nhiều nút làm chậm xác minh; nút riêng tốn chi phí vận hành.
    \item \textbf{Thu hẹp siêu dữ liệu ở tầng dịch vụ.} Bỏ giá trị băm, chữ ký và bằng chứng Merkle khỏi phần siêu dữ liệu hộp thư trả theo thẻ (chúng đã có trong phong bì mã hoá), không giữ giá trị băm nội dung trong chỉ mục sau khi người học đã nhận, và để trình duyệt của đơn vị cấp tự chọn chỉ số ngẫu nhiên. \emph{Điều kiện:} chỉ đổi dịch vụ và giao diện, không đổi hợp đồng.""")
r(r"""hoặc chữ ký BBS \cite{Looker_BBS2025};""", r"""hoặc chữ ký BBS;""")
r(r"""\textbf{Lớp neo cắm được: Movement, NDAChain, VBSN.}""", r"""\textbf{Lớp neo cắm được: Movement, NDAChain.}""")
r(r"""định danh đơn vị cấp có thể ánh xạ sang NDADID \cite{NDAChain_TuoiTre2025}.""", r"""định danh đơn vị cấp có thể ánh xạ sang NDADID.""")
r(r"""\textbf{Ánh xạ sang European Learning Model và EDC} \cite{EDC_ELM, EBSI_Diploma}.""", r"""\textbf{Ánh xạ sang European Learning Model và EDC} \cite{EDC_ELM}.""")
for a,b in R:
    assert s.count(a)==1,a[:80]
    s=s.replace(a,b)
open(p,'w',encoding='utf-8').write(s)
