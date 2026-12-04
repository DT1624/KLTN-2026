import sys
p='chapters_v3/c4_danh_gia.tex'
s=open(p,encoding='utf8').read()
R=[
# B12 Peffers
("Chương này đánh giá hệ thống theo mục tiêu thứ ba ở Mục \\ref{sec:cau-hoi}.",
 "Chương này đánh giá hệ thống theo mục tiêu thứ ba ở Mục \\ref{sec:cau-hoi}, ứng với hai bước \\emph{trình diễn} và \\emph{đánh giá} trong quy trình khoa học thiết kế của Peffers và cộng sự \\cite{Peffers2007}: bước trình diễn là các luồng nghiệp vụ chạy trên chuỗi thật, bước đánh giá là các bộ kiểm thử và thí nghiệm định lượng."),
# B20/B21 UI line 57
("Mở một liên kết chia sẻ, trình duyệt tự xác minh ba nhóm trong trung vị \\LvUiVer\\,s (khoảng tứ phân vị \\LvUiIqr\\,s; \\LvUiN{} lượt hợp lệ trên \\LvUiRuns{} lượt, trình duyệt tự động trên một máy đo, gồm cả tải trang và mạng tới máy chủ dịch vụ, nút đầy đủ); lượt đầu tiên, khi trang và dịch vụ còn khởi động lạnh, mất \\LvUiMax\\,s.",
 "Mở một liên kết chia sẻ, trình duyệt tự xác minh ba nhóm trong trung vị \\LvUiVer\\,s, gồm cả tải trang và mạng tới máy chủ dịch vụ, nút đầy đủ (\\LvUiN{} lượt hợp lệ trên \\LvUiRuns{} lượt, trình duyệt tự động trên một máy đo). Phân bố có hai đỉnh: phần lớn lượt nằm sát trung vị (khoảng tứ phân vị \\LvUiIqr\\,s), nhưng \\LvUiSlowN{} lượt mất khoảng 10\\,s. Lượt đầu (\\LvUiMax\\,s) rơi vào lúc trang và dịch vụ còn khởi động lạnh; lượt kia (\\LvUiSecond\\,s) chưa rõ nguyên nhân."),
# agreement: report on during measurement
("Ở mọi lần xác minh đủ điều kiện so sánh (\\LvAgreeN{} lần, gồm cả phép đối chứng ở Mục \\ref{sec:tn-verify}),",
 "Các lần đo bật báo cáo tham khảo của máy chủ (mặc định tắt, Mục \\ref{sec:xac-minh-tb}) để so sánh. Ở mọi lần xác minh đủ điều kiện so sánh (\\LvAgreeN{} lần, gồm cả phép đối chứng ở Mục \\ref{sec:tn-verify}),"),
# B19 line 62
("Yêu cầu N7 đạt, với dư địa khác nhau: mở ví nhanh hơn ngưỡng 1\\,s khoảng 12 lần, còn niêm phong chỉ nhanh hơn ngưỡng 10\\,ms khoảng 2 lần, và giá trị lớn nhất giữa các lượt (8,21\\,ms) vẫn dưới ngưỡng.",
 "Yêu cầu N7, xét theo trung vị, đạt với dư địa khác nhau: mở ví nhanh hơn ngưỡng 1\\,s khoảng 12 lần, còn niêm phong chỉ nhanh hơn ngưỡng 10\\,ms khoảng 2 lần. Trung vị lớn nhất của một lượt niêm phong là \\ASEALMAXP\\,ms, vẫn dưới ngưỡng; nhưng một lượt có p95 \\ASEALPNF\\,ms và mẫu đơn lẻ lớn nhất là \\ASEALMAX\\,ms, tức ở đuôi phân bố ngưỡng 10\\,ms có lúc bị vượt."),
# B14, B15 line 77
("Ở $k=16$, cách đọc từng chỉ số chậm hơn \\LvOldRatio{} lần (\\LvOldRounds{} lượt). Chỉ ở $k=1$, cách đọc cả dải chậm hơn một chút vì cần bảy lời gọi thay vì năm; từ $k=4$ trở đi nó luôn nhanh hơn. Kết luận so sánh không phụ thuộc khoảng nghỉ, vì cả hai cách chịu cùng quy tắc nghỉ.",
 "Ở $k=16$, cách đọc từng chỉ số chậm hơn \\LvOldRatio{} lần (\\LvOldRounds{} lượt), và \\LvOldNetRatio{} lần nếu trừ khoảng nghỉ ở cả hai cách; chiều so sánh không phụ thuộc khoảng nghỉ, độ lớn thì có. Chỉ ở $k=1$, cách đọc cả dải chậm hơn; đường của nó cũng không đơn điệu ($k=1$ mất \\LvVera\\,s, $k=16$ chỉ \\LvVerc\\,s). Mỗi lượt đo $k$ theo thứ tự cố định từ nhỏ tới lớn và không có lượt khởi động, nên điểm $k=1$ có thể chịu hiệu ứng khởi động lạnh; giải thích bằng số lời gọi (bảy thay vì năm) chỉ là giả thuyết, vì ba lời gọi tải dải chạy song song."),
("Lợi ích chính của cách đọc cả dải là không để lộ văn bằng đang được kiểm (Mục \\ref{sec:xac-minh-tb});",
 "Lợi ích chính của cách đọc cả dải là không để lộ chỉ số đang được kiểm (Mục \\ref{sec:xac-minh-tb});"),
# A7, A6, A1 line 88
("Bảng \\ref{tab:v3-oracle} cho thấy khác biệt là định tính chứ không phải mức độ. Với cách neo từng văn bằng, kẻ tấn công khôi phục đúng cả ba thuộc tính ở mọi lượt, trong khoảng \\BMSa{}\\,ms.",
 "Bảng \\ref{tab:v3-oracle} cho thấy khác biệt là định tính chứ không phải mức độ. Cả hai mươi lượt dò cùng một mục tiêu, nên chúng là hai mươi lần đo giờ của một phép dò vét cạn tất định, không phải hai mươi mẫu độc lập. Với cách neo từng văn bằng, kẻ tấn công khôi phục đúng cả ba thuộc tính của mục tiêu đó sau trung vị \\BMSa{}\\,ms. Vì dò hết không gian chỉ mất chưa tới hai giây (các dòng còn lại của bảng), mọi mục tiêu trong không gian này đều khôi phục được trong dưới hai giây."),
("cả hai không đổi hợp đồng.\n",
 "cả hai không đổi hợp đồng.\n\nMốc so sánh của thí nghiệm là băm \\emph{không muối}. Neo băm có muối ngẫu nhiên của từng văn bằng, biện pháp mà hướng dẫn của EDPB nêu cho dữ liệu trên blockchain \\cite{EDPB2025}, cũng chặn được tấn công dò, vì muối chỉ đi theo văn bằng tới tay người học như bằng chứng Merkle. Ưu thế của neo theo lô so với cách đó vì vậy không nằm ở việc chặn dò, mà ở chi phí (một giao dịch cho tới 256 văn bằng, Mục \\ref{sec:tn-chain}) và ở chỗ chuỗi không có bản ghi nào theo từng văn bằng. Kết quả cũng chỉ đúng ở tầng chuỗi: siêu dữ liệu công khai của hộp thư hiện còn trả giá trị băm và định danh của từng văn bằng (D11 ở Bảng \\ref{tab:v3-threat}), nên ai thu được danh sách thẻ vẫn dò được như ở dòng đầu bảng, lần này ở tầng dịch vụ.\n"),
# A8 line 123
("sai số chuẩn của phần dư là khoảng \\LvRegS{} gas. Nhờ lượt bù có lô $c = 0$, $f = 0$, hệ số chặn được ước lượng từ chính các giao dịch không khởi tạo và khác 0 có ý nghĩa, còn $f$ không còn trùng với chỉ báo ``lô $k=1$''.",
 "sai số chuẩn của phần dư là khoảng \\LvRegS{} gas. Khoảng tin cậy này giả định các giao dịch độc lập, trong khi các lô của cùng một lượt được neo nối tiếp trên cùng một đơn vị, nên dữ liệu thực chất là \\LvRoundsAll{} cụm cộng một lượt bù và khoảng tin cậy thật rộng hơn. Hệ số chặn chỉ xác định được nhờ các giao dịch $c = 0$, $f = 0$ của một lượt bù trên một đơn vị, nên không được dùng để kết luận riêng; nhờ lượt bù, $f$ không còn trùng với chỉ báo ``lô $k=1$''. Các kết luận về chi phí trong chương dựa vào hệ số của $k$ và $c$."),
# B17, role4 #7 line 156
("Thí nghiệm G nạp thêm tới $10^5$ văn bằng cùng phong bì vào chỉ mục: mọi tuyến giữ trung vị gần như không đổi khi dữ liệu tăng ba bậc, vì mọi truy vấn trên đường xác minh và đường hộp thư đều đi qua chỉ mục.",
 "Thí nghiệm G nạp thêm tới $10^5$ văn bằng cùng phong bì vào chỉ mục: khi dữ liệu tăng ba bậc, trung vị của mọi tuyến vẫn quanh 5\\,ms trở xuống và tăng không quá khoảng 1,5\\,ms, vì mọi truy vấn trên đường xác minh và đường hộp thư đều đi qua chỉ mục. Hình chi tiết của hai thí nghiệm nằm ở Phụ lục \\ref{chap:phu-luc-do} (Hình \\ref{fig:v3-sweep}, \\ref{fig:v3-scale})."),
# thảo luận line 165
("Bộ xác minh chạy trên thiết bị của bên xác minh, nên kết luận này không phụ thuộc vào việc dịch vụ có trung thực hay không.",
 "Bộ xác minh chạy trên thiết bị của bên xác minh, nên kết luận này không phụ thuộc vào việc dịch vụ có trung thực hay không; nó vẫn phụ thuộc vào việc nút đầy đủ được hỏi trả lời đúng."),
# line 167
("\\textit{Về quyền riêng tư:} kẻ chỉ đọc chuỗi không khôi phục được thuộc tính của văn bằng nào trong lô từ hai phần tử trở lên, trong khi với cách neo từng văn bằng thì khôi phục được trong chưa tới một giây; ngoại lệ lô một phần tử là hạn chế thật, có cách khắc phục rẻ. Ở phía đọc, nút đầy đủ không biết bên xác minh đang kiểm văn bằng nào, và tính chất này hầu như không tốn gì: từ bản trình bày bốn văn bằng trở lên, xác minh còn nhanh hơn cách đọc từng chỉ số.",
 "\\textit{Về quyền riêng tư:} kẻ chỉ đọc chuỗi không khôi phục được thuộc tính của văn bằng nào trong lô từ hai phần tử trở lên. Với cách neo từng văn bằng, mọi mục tiêu trong không gian dò khôi phục được trong dưới hai giây. Ngoại lệ lô một phần tử là hạn chế thật, có cách khắc phục rẻ. Tuyên bố này dừng ở tầng chuỗi, vì hộp thư của dịch vụ còn lộ băm từng văn bằng. Ở phía đọc, nút đầy đủ không biết chỉ số nào đang được kiểm, chỉ biết lô, và tính chất này hầu như không tốn gì: từ bản trình bày bốn văn bằng trở lên, xác minh còn nhanh hơn cách đọc từng chỉ số."),
# line 169 B18, C12, B21
("\\textit{Về chi phí:} mở ví nhanh hơn ngưỡng của yêu cầu N7 khoảng 12 lần, niêm phong phong bì khoảng 2 lần; xác minh trên chuỗi thật mất khoảng hai tới bốn giây kể cả khoảng nghỉ của bộ đo, không phụ thuộc số văn bằng tới 256; gas của neo lô được giải thích gần trọn vẹn bằng ba biến ($R^2 = \\LvTotRsq$), và mỗi văn bằng trong lô 256 tốn không quá \\LvWcPere{} gas ngay cả trong trường hợp xấu nhất theo mô hình.",
 "\\textit{Về chi phí:} mở ví nhanh hơn ngưỡng của yêu cầu N7 khoảng 12 lần, niêm phong phong bì khoảng 2 lần (theo trung vị). Xác minh trên chuỗi thật mất khoảng hai tới bốn giây kể cả khoảng nghỉ của bộ đo, không tăng theo số văn bằng tới 256. Ba biến số khối mới, số văn bằng và lần khởi tạo giải thích phần lớn biến thiên gas của neo lô ($R^2 = \\LvTotRsq$), với sai số phần dư khoảng \\LvRegS{} gas, nên mô hình không dùng cho lô nhỏ. Mỗi văn bằng trong lô 256 tốn từ \\LvPere{} gas, khi dải bit đã có phần lớn khối, tới không quá \\LvWcPere{} gas khi dải còn trống."),
# sai lệch: nội tại
("Phép đối chứng đọc từng chỉ số chỉ có ở $k \\le 16$ và đo ở một đợt khác.",
 "Mỗi lượt đo $k$ theo thứ tự cố định, không có lượt khởi động. Phép đối chứng đọc từng chỉ số chỉ có ở $k \\le 16$, đo ở một đợt khác trên phiên bản dịch vụ và giao diện khác, và là bản hiện thực gọi tuần tự chứ không phải cách đọc từng chỉ số nhanh nhất có thể (gọi song song). Ở thí nghiệm C, mọi lượt dò cùng một mục tiêu."),
("lô 256 chỉ có \\LvAncen{} giao dịch.\n",
 "lô 256 chỉ có \\LvAncen{} giao dịch; khoảng tin cậy của hồi quy coi các giao dịch là độc lập dù chúng gom thành cụm theo lượt.\n"),
# ngoại tại: package
("Hợp đồng được đo là gói do khoá luận tự xuất bản và vận hành trên mạng thử nghiệm, chưa phải một triển khai do nhà trường vận hành.",
 "Hợp đồng được đo là gói do khoá luận tự xuất bản và vận hành trên mạng thử nghiệm, chưa phải một triển khai do nhà trường vận hành. Mọi số đo lấy trên gói đang triển khai; thiết kế hợp đồng lưu thêm danh sách chỉ số của lô (Chương \\ref{chap:ket-luan}) sẽ làm tăng phí neo và chưa được đo."),
# new: phạm vi tuyên bố
("Các kết luận không được kết quả chống đỡ gồm",
 "\\textbf{Về phạm vi tuyên bố.} Với gói hợp đồng và dịch vụ đang triển khai, các kết luận về quyền riêng tư có năm giới hạn đã biết: siêu dữ liệu công khai của hộp thư còn kèm băm từng văn bằng, và nhịp tải phong bì theo thẻ lộ địa chỉ IP (D11); danh sách chỉ số của lô công khai trong giao dịch neo, nên ẩn danh chỉ ở mức lô; chỉ số do dịch vụ chọn mà trình duyệt không kiểm tính ngẫu nhiên; chuỗi không lưu chỉ số thuộc gốc nào, nên bộ xác minh không bắt được văn bằng do đơn vị ký với chỉ số của lô khác; và bộ xác minh tin câu trả lời của một nút đầy đủ (D17). Ngoài ra, bộ đếm mục tạm ngưng trên chuỗi còn đếm cả mục đã bị thu hồi; sai lệch này chỉ ảnh hưởng số liệu thống kê, không ảnh hưởng kết luận xác minh.\n\nCác kết luận không được kết quả chống đỡ gồm"),
]
for a,b in R:
    n=s.count(a)
    if n!=1: print("MISS",n,a[:80]); sys.exit(1)
    s=s.replace(a,b)
open(p,'w',encoding='utf8').write(s); print("ok",len(R))
