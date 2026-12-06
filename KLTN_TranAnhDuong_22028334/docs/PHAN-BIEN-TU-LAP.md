# Sổ phản biện tự lập và cách trả lời

Mỗi mục: phản biện (như hội đồng sẽ nói) → cách trả lời. **Đã sửa** = văn bản khoá luận đã chỉnh để không còn sơ hở;
**Trả lời miệng** = văn bản đã đúng, chuẩn bị câu trả lời. Căn cứ mã ở `vnu-trust/`.

Đợt 1 nhận xét phản biện (bản 98 trang) đã xử lý trước: quyền riêng tư dịch vụ (siêu dữ liệu), mức tương thích W3C,
quyền riêng tư Merkle theo mô hình tấn công, cây Merkle số lá lẻ, thứ tự bit dải trạng thái + 48/96 KiB, ngữ nghĩa thu
hồi, chuyển khoá Ed25519→X25519 (không tuân thủ RFC 9180), giới hạn số đo và ma trận 9.000 biến thể, ba điểm phải tin.
Kiểm thử độc lập thêm: véc-tơ Merkle 3/5 lá tính bằng Python, véc-tơ RFC 8032 cho chuyển khoá, tài liệu dải bit nén W3C (Go).

## 1. Tóm tắt, Chương 1–2

| Mã | Phản biện | Trả lời |
|---|---|---|
| PB-1.1 | "Hạ tầng neo bất biến" trong khi khoá gốc nâng cấp được gói | Đã sửa: "lịch sử giao dịch không sửa được"; quy tắc đổi được bằng nâng cấp gói (điểm phải tin) |
| PB-1.2 | Tiêu chí "trên chuỗi không có băm từng văn bằng" bị lô một văn bằng vi phạm | Đã sửa: tiêu chí ghi rõ ngoại lệ lô một văn bằng (Mục tn-oracle đo) |
| PB-1.3 | Số liệu văn bằng nước ngoài dùng làm động lực; "thủ tục chậm ⇒ văn bằng giả" không có nguồn | Đã sửa: không khẳng định nhân quả; số liệu chỉ minh hoạ gánh nặng thủ tục; tóm tắt bỏ "hàng tuần" |
| PB-1.4 | "Từ chối từ đầu" phóng đại: đơn vị vượt quyền vẫn ký được ngoài chuỗi | Đã sửa: thi hành ở điểm neo; văn bằng không có neo hợp lệ bị bộ xác minh từ chối |
| PB-1.5 | "gas" không giải thích; tóm tắt dài | Đã sửa: chú thích đơn vị gas; tóm tắt EN rút cho vừa 1 trang |
| PB-1.6 | Trích nguyên văn quyết định Đà Nẵng qua bài báo; nguồn pháp lý thứ cấp (hoatieu.vn) | Đã sửa câu Đà Nẵng ("theo mô tả của…"). **Còn mở**: thay link TT65 bằng nguồn chính thức (vbpl.vn) |
| PB-1.7 | Sedlmeir 2021 là bài ngắn, không xếp hạng vấn đề; "Allen đề xuất SSI" | Đã sửa: dẫn Krul 2024 ("trust in SSI remains complex and fragmented"); "Allen hệ thống hoá" |
| PB-1.8 | Vì sao Movement? | Đã sửa: thêm lý do (mô hình tài nguyên khớp sổ thẩm quyền, mạng thử công khai), không so sánh thực nghiệm. Hợp đồng không tự kiểm chữ ký/băm (việc đó ở trình duyệt), nên không nêu Ed25519/SHA3 của Move làm lý do |
| PB-1.9 | "Chuỗi liên minh phù hợp nhất" mâu thuẫn "xác minh không cần xin phép" | Đã sửa: hướng nhiều khả năng được chấp nhận, đánh đổi quyền đọc; chưa so sánh |
| PB-1.10 | DID/địa chỉ người học trên chuỗi cũng là dữ liệu cá nhân | Đã sửa: định danh bí danh, không gắn với văn bằng; chưa đánh giá tuân thủ Luật BVDLCN |
| PB-1.11 | Không có câu hỏi nghiên cứu | Đã sửa: thêm CH1–CH3 ứng với ba mục tiêu; mục tiêu 3 không đặt ngưỡng hiệu năng cứng |
| PB-1.12 | Baldi 2019 có đúng tấn công Blockcerts? | Đã kiểm (arXiv 1910.04622): đúng Blockcerts, mạo danh bên phát hành. Giữ nguyên |
| PB-1.13 | Khoảng trống nói rộng: EBSI đã có thẩm quyền | Đã sửa: từng nửa đã có (EBSI, Blockcerts), phần ghép là đóng góp |
| PB-1.14 | "Cơ chế mới" chưa so với ủy quyền theo năng lực | Đã sửa: "cách ghép mới cho văn bằng đại học" |
| PB-1.15 | Viết tắt thiếu (VNeID, CSDL, VBCC, QLCL, VP) | Đã sửa: thêm vào danh mục viết tắt |
| PB-1.16 | "Không bị giới hạn ở ĐHQGHN" chưa kiểm | Đã sửa: áp dụng được về nguyên tắc, chưa khảo sát quy trình thật |
| PB-1.17 | "Văn bằng số đã có giá trị pháp lý" mâu thuẫn mục Phạm vi | Đã sửa: khung pháp lý công nhận văn bằng số và thông tin trích xuất CSDL (TT10/2026) |
| PB-1.18 | Bảng phương thức DID: cột bất biến chủ quan | Đã sửa: chú thích "nhận định của khoá luận" |

## 2. Chương 3

| Mã | Phản biện | Trả lời |
|---|---|---|
| PB-3.1/3.2 | Luồng nhận viết "giải mã, tự kiểm rồi cất két" lệch mã (mục chờ nhận) | Đã sửa: cất mục chờ (chưa giải mã), xác nhận ngay; kiểm đầy đủ khi người học bấm nhận (`inbox.ts`, `PendingCredentials.tsx`) |
| PB-3.2 | Mốc 30 ngày tính từ đâu? | Đã sửa: từ lần xác nhận gần nhất; bật giữ hộ thì không xoá (`services/inbox.go:121-127`) |
| PB-3.3 | Khoá đơn vị lộ: trước khi bị tạm ngưng vẫn thu hồi hàng loạt văn bằng thật | Đã sửa: nêu rõ, thu hồi không đảo ngược, chỉ cấp lại từng văn bằng; giảm thiểu bằng phát hiện sớm |
| PB-3.4 | Chỉ số "ngẫu nhiên" do ai chọn? | Đã sửa: dịch vụ chọn (`crypto/rand`), hợp đồng không ép; dịch vụ bị chiếm mất tính này nhưng không sai kết luận |
| PB-3.5 | Vì sao không ZKP/BBS/SD-JWT | Đã sửa: thêm dòng bảng đánh đổi (phải quyết định lúc ký, không áp cho văn bằng đã cấp) |
| PB-3.6 | "Thiệt hại tối đa là từ chối phục vụ" quá tuyệt đối | Đã sửa: kể cả xoá phong bì chưa nhận; điều kiện mã giao diện phục vụ độc lập |
| PB-3.7 | "Chỉ A tính được bí mật nhận" — trường cũng tính được | Đã sửa: A và trường |
| PB-3.8 | Mô hình không giả định chiếm khoá nhưng lại phân tích lộ khoá đơn vị | Đã sửa: ghi ngoại lệ |
| PB-3.9 | Hết hạn theo đồng hồ nào? `validFrom` lùi trước thời điểm neo? | Đã sửa: đồng hồ bên xác minh; thời điểm neo chỉ hiển thị, không ép |
| PB-3.10 | Ai cấp bit ủy quyền | Đã sửa: chỉ gốc; ủy quyền lại/cấp bit ủy quyền phải kèm chứng thư; chỉ cho địa chỉ chưa từng là đơn vị cấp |
| PB-3.11 | Đơn vị cha cấp lại mà không đọc được nội dung cũ | Đã sửa: cha chỉ làm giao dịch; nội dung phải từ đơn vị cấp dưới |
| PB-3.12 | Mất thiết bị + sao lưu sau 30 ngày | Đã sửa: phải nhờ trường cấp lại |
| PB-3.14 | Trang xác minh giả/tên miền giả | Đã sửa: điểm phải tin gồm cả tên miền và kênh phân phối |
| PB-3.15 | "Xoá thật" kho chia sẻ | Trả lời miệng: xoá khỏi dịch vụ; không thu hồi được bản bên xác minh đã tải; dùng hạn ngắn |
| PB-3.16/3.17 | Ký hiệu info rút gọn; bit đánh số; thu hồi DID kéo theo vai trò | Đã sửa |

## 3. Chương 4, Kết luận, Phụ lục

| Mã | Phản biện | Trả lời |
|---|---|---|
| PB-4.1 | Số đo cục bộ (A–D, F, G) đo trên mã cũ hơn bản khai ở phụ lục | **Chờ**: đo lại trên bản mã cuối (eval-client 20 lượt, run-go 10 lượt) rồi `plot_v3.py`; phụ lục ghi commit của số đo thật (a84795a) |
| PB-4.2 | Nút đầy đủ thấy địa chỉ người trình bày (hỏi DID còn hoạt động) + gốc lô | Đã sửa: tập ẩn danh là lô; thêm hạn chế + hướng phát triển |
| PB-4.3 | N8 đo ở chế độ không gọi chuỗi; dịch vụ thật có tuyến p95 543 ms | Đã sửa: nêu điều kiện; N8 đạt ở phép đo cục bộ; nêu tuyến vượt ngưỡng |
| PB-4.4 | Danh sách hành vi không kiểm mâu thuẫn bảng (D20) | Đã sửa; D10 phủ gián tiếp |
| PB-4.5/4.6 | "Mọi phép đo lặp nhiều lượt" bị chính chương phá; lượt hỏng chạy lại không nêu | Đã sửa |
| PB-4.7 | Kích thước dải nén lệch hình | Đã sửa theo số thật |
| PB-4.8 | "Không chậm khi thêm văn bằng" chỉ đúng trong một lô | Đã sửa |
| PB-4.9 | "Một tới hai giây" cho mọi thao tác ghi | Đã sửa: xác nhận giao dịch ~1–1,5 s; đường phát hành lô 256 tách riêng |
| PB-4.10/4.11/4.12 | Kết quả dò là hệ quả cấu trúc; "cận" gas là kỳ vọng; thí nghiệm B không đổi kích thước dải | Đã sửa |
| PB-4.13 | Lệnh phụ lục tái lập không chạy được (thiếu biến môi trường, `tsx`) | Phụ lục tái lập đã gỡ (người dùng thấy thừa); lệnh đầy đủ ở `vnu-trust/docs/TAI-LAP.md`. Trả lời miệng nếu được hỏi |
| PB-4.14–4.20 | Mô tả máy đo lệch; CV; quy mô phong bì; M3; nhóm "ngắn hạn"; đệm lô chưa đo | Đã sửa / trả lời miệng (M3 = 15 lớp ma trận; D17, D18, D21, D22 chưa chặn) |

## 4. Câu hỏi bảo vệ dự kiến

1. **Vì sao blockchain, không phải CSDL có ký số?** Cần nơi *thi hành* quy tắc "ai được công bố cái gì" mà bên ngoài
   đọc được không cần xin phép; nếu chỉ cần nhật ký chỉ-thêm thì sổ minh bạch (RFC 9162) là đủ — khoá luận tự nhận.
2. **Vì sao Movement?** Mô hình tài nguyên của Move khớp sổ thẩm quyền (bản ghi không bị nhân bản/huỷ ngoài ý muốn), mạng thử công khai cho bên ngoài kiểm chứng; hợp đồng không tự kiểm chữ ký hay băm văn bằng. Không so
   sánh thực nghiệm; thiết kế chỉ cần lớp neo có lưu trữ chỉ-thêm và mã thi hành quy tắc.
3. **Vì sao không dùng VNeID/CSDL quốc gia?** Không thay thế mà bổ trợ: CSDL là nguồn thẩm quyền; điều nó không cho là
   bằng chứng bên xác minh tự kiểm và quy tắc thẩm quyền tra cứu độc lập.
4. **Khác gì Blockcerts/EBSI?** Blockcerts có neo lô nhưng không có sổ bên phát hành (Baldi 2019 mạo danh được); EBSI có
   chuỗi công nhận nhưng việc cấp từng văn bằng không qua sổ cái. VNU-Trust thi hành thẩm quyền ở điểm neo + dải trạng thái.
5. **Văn bằng số này có giá trị pháp lý?** Không. Giá trị pháp lý thuộc thông tin trích xuất CSDL quốc gia (TT10/2026);
   khoá ký do ví sinh, chưa gắn chứng thư số của tổ chức chứng thực.
6. **Ai vận hành nút, bên xác minh tin nút nào?** Bản thử dùng nút công khai Movement — một trong ba điểm phải tin; chưa
   đối chiếu nhiều nút; chuỗi không trả lời thì không bao giờ tính là đạt.
7. **Chi phí bằng tiền?** MOVE trên mạng thử không có giá; báo bằng gas/MOVE (độc lập tỉ giá). Đợt 5.000 người ≈ 0,14 MOVE
   neo theo lô, so với 2,42 MOVE neo từng văn bằng (≈18×). Lịch phí mạng chính có thể khác; cấu trúc chi phí giữ nguyên.
8. **Dịch vụ thấy gì, chuỗi thấy gì, nút đầy đủ thấy gì?** Dịch vụ: bản mã, thẻ, chỉ mục, IP, nhịp truy vấn — không đọc
   nội dung. Chuỗi: gốc Merkle, dải bit, sổ thẩm quyền; lô một văn bằng là ngoại lệ. Nút đầy đủ: gốc lô, chỉ số của lô,
   địa chỉ người trình bày và đơn vị cấp — tập ẩn danh là lô.
9. **Khoá gốc lộ?** Gốc của sổ thẩm quyền và quyền nâng cấp gói — điểm phải tin. Có chuyển gốc hai bước; đa chữ ký và khoá
   bất biến gói là hướng phát triển.
10. **Khoá đơn vị cấp lộ?** Cấp được trong phạm vi và, trước khi bị tạm ngưng, thu hồi được văn bằng thật (không đảo
    ngược, chỉ cấp lại). Sau tạm ngưng mất cả hai quyền; gốc thu hồi cả lô nghi vấn.
11. **13/15 lớp giả mạo bị từ chối có phải tự đánh giá?** Đúng: ma trận do tác giả định nghĩa từ mô hình đe doạ, có lớp
    đối chứng phải được chấp nhận, có kiểm thử đột biến chứng minh test nhạy. Không phải chứng minh hình thức hay kiểm
    thử xâm nhập độc lập.
12. **Mất khoá người học?** 12 từ dựng lại ví, tệp sao lưu dựng lại két; mất cả hai sau khi phong bì hết hạn thì trường
    cấp lại bằng giao dịch nguyên tử.
13. **Bản trình bày bị chuyển tiếp?** Không có nonce của bên xác minh nên liên kết chuyển tiếp vẫn hợp lệ; giảm bằng thời
    hạn và thu hồi liên kết; thách thức–đáp ứng (OpenID4VP) là hướng phát triển.
14. **Vì sao xác nhận nhận phong bì trước khi người học kiểm?** Rút ngắn thời gian bản mã nằm ở dịch vụ; văn bằng giả bị
    chặn ở mục chờ nhận trước khi vào két. Đánh đổi: mất thiết bị + sao lưu sau 30 ngày thì phải nhờ trường cấp lại.
15. **Đồng hồ nào quyết định hết hạn?** Đồng hồ trình duyệt bên xác minh (giả định chuẩn của xác minh ngoại tuyến);
    thời điểm neo trên chuỗi hiển thị để đối chiếu.
16. **N8 có chứng minh chịu tải production?** Không: đo cục bộ phần xử lý dịch vụ; trên dịch vụ thật một tuyến có đuôi
    p95 vượt 500 ms — báo thẳng.
17. **Số đo cục bộ có đúng bản mã nộp?** (sau khi đo lại) Có, đo lại trên bản cuối; nếu chưa: các bất biến mật mã và phép
    kiểm giả mạo không đổi, bộ kiểm xác minh chạy lại trên bản cuối đều đạt.

18. **Bên xác minh có kiểm đơn vị cấp được ai ủy quyền, có truy về gốc không?** Không đi lại từng bước, vì hợp đồng
    đã thi hành: chỉ neo được khi đơn vị còn quyền đúng loại văn bằng, chưa hết hạn, và (nếu được ủy quyền) đơn vị cha
    còn hợp lệ; quản trị viên chỉ do gốc tạo. Gốc neo bởi đúng địa chỉ + loại khớp ⇒ tại thời điểm neo đơn vị có quyền và
    chuỗi thẩm quyền nối về gốc của gói. Gốc tin cậy là địa chỉ gói (điểm phải tin về khoá gốc). Người phê duyệt hiện
    trong chi tiết phép tên đơn vị; hiển thị cả chuỗi thẩm quyền là hướng phát triển (thêm vài lời gọi view).

## 5. Còn mở

- PB-4.1: đo lại số liệu cục bộ trên bản mã cuối (sau vòng 117) — chờ người dùng duyệt thời điểm.
- PB-1.6: thay link Thông tư 65/2026 sang nguồn chính thức; mở lại các nguồn 2026 (arXiv, báo) trước khi nộp.
- Bảng U×B thời gian xác minh, `LvVerViews` 8→9, số ca kiểm thử mới, ảnh sau vòng 117, mã commit phụ lục.
- Ngày cam đoan (đang ghi 06/12/2026).

## 6. Nhận xét bản 12 (05/12/2026, 107 trang)

| # | Nội dung | Xử lý |
|---|---|---|
| I.1 | Khôi phục Phụ lục D | **Không làm** (người dùng: giữ gỡ). Trả lời miệng: commit, gói, lệnh ở `vnu-trust/docs/TAI-LAP.md` |
| I.2 | Phép tên đơn vị vào Bảng 3.7; kết quả khi không khớp; có so `vnu:faculty`? | Bảng 3.7 thêm dòng; Mục 3.7.2 thêm đoạn (nguồn tên, 4 bước kiểm, không đạt ⇒ "Cần lưu ý", không hiện tên, kết luận không đổi; KHÔNG so `vnu:faculty`). Ca mới `verify-check` 152→162 (khai trường khác; chứng thư sửa mã), đột biến đỏ. Ảnh màn hình chứng thư bị sửa: chưa có |
| I.3 | Từ vựng kết luận hai mức | Bảng 3.8 thay bằng bảng từ vựng (Hợp lệ / kèm lưu ý / Từ chối / Chưa xác minh được × văn bằng / bản trình bày, kèm chữ giao diện); Phụ lục A sửa câu thu hồi |
| I.4 | Điều kiện "3–4 giây" | Tóm tắt/Abstract ghi U=1, B=1 + U=4,B=4 (10 s/21 s); Ch4 thêm đoạn điều kiện + gộp lời gọi view; Ch5 hướng phát triển "gộp lời gọi đọc" |
| I.5 | "điều phải tin chỉ còn là khóa gốc" | Sửa "về thẩm quyền, …" + dẫn hai điểm còn lại |
| II | Ch1 CH thứ tự; ngưỡng hiệu năng; Hình 3.6; M=11/43; hạn 2026/2028; `vnu:faculty`; muối; điện thoại; Ch5 theo CH + bốn việc rẻ; tóm tắt ~500 chữ; "11.5 times"; "1–1,5 s"; TLTK Báo Lào Cai; dấu cách; "chứ không" 31→9; tách ~10 câu dài | Đã sửa (lỗi báo cáo máy chủ và bốn việc rẻ: chỉ ghi rõ là chưa làm) |

## 7. Nhận xét bổ sung sau bản 12 (người dùng: chỉ sửa nội dung chưa chính xác)
- Sửa: chú thích Hình 3.6 "không biết người nhận" → "không lưu định danh người nhận"; 3.2.2 "chỉ có bản mã" → "bản mã và siêu dữ liệu chỉ mục".
- Thêm (3.6.2 + 5.2): lúc cấp, trình duyệt đơn vị cấp hỏi nút (has_active_did, get_did_by_owner — Issuer.tsx recipientChainProblem) và dịch vụ (/entities/by-address — vcStore.ts sealCredential) cho từng người nhận ngay trước khi neo ⇒ nút và dịch vụ ghép được người nhận với lô. Giảm nhẹ: nút riêng, tải danh bạ theo đợt, kiểm sau.
- Bỏ Bảng 3.5 (chính sách theo thời gian, cột tên hàm test) → một đoạn văn. Hình 3.1 "Cơ quan quản trị" → "Thực thể gốc".
- Không làm (người dùng): URL/ngày truy cập TLTK, [47] thiếu năm, nguồn gốc pháp lý, cỡ chữ hình, mục B (NFC, Move Prover, validFrom, phiên bản gói, khả dụng), số đo.
- Trả lời miệng Ed25519/X25519 dùng chung khoá: an toàn khi X25519 chỉ dùng trong KEM kiểu ECIES và khoá không dùng cho giao thức khác (Thormarker, ePrint 2021/509 — kiểm lại trước khi dẫn).
