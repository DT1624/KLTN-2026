# Changelog TASK 87.B: Ch.1, Ch.2, Kết luận, phần đầu, tài liệu tham khảo

Chưa build. Bản bib trước khi sửa: `/tmp/claude-1001/s/028154346616/scratchpad/references.bib.before` (tạm, có thể mất).

## B25: tài liệu tham khảo
- Số mục trước: 70. Số mục sau: **46** (45 theo phương án + RFC9180 còn giữ tạm).
- Đã xoá 24 mục: ANTD_BangGia2026, GDVN_DaiHoc2026, VNU_TuyenSinh2026, TT164_2016, LuatGDDT2023, VBSN2025,
  NDAChain_TuoiTre2025, Movement2024, W3C_DIDResolution, DIDWeb2023, DIDKey2022, DIDEthr2023, DIDION2021, OpenID4VP2025,
  Looker_BBS2025, eIDAS2_2024, EBSI_Diploma, ToIP_Stack2022, OpenBadges2024, Eer2022, DeSalve2023, Zaeem2021, Muhle2018,
  Schardong2022.
- Kiểm: mọi `\cite` trong chapters_v3/, source/v3/, front_v3/ đều có trong bib; mọi mục bib đều còn được cite.
- **Cần 87.A bỏ cite:** `RFC9180` ở `chapters_v3/c3_giai_phap.tex:164` (mục mã hoá nội dung). Bỏ xong thì xoá mục
  `RFC9180` khỏi references.bib, khi đó còn 45. (Tệp cũ `source/table/gap-taxonomy.tex` còn cite OpenBadges2024 và DeSalve2023,
  nhưng main_v3.tex không nạp tệp này.)
- Câu viết lại hoặc bỏ do mất nguồn: c1:10 (bỏ câu phí TT164, chuyên án Hà Nội); c1:12 (bỏ Luật GDĐT 2023, bỏ "226 cơ sở,
  2,78 triệu"); c1:14 ("Các vụ việc năm 2026…" thành "Vì vậy, …"); c1:25 (bỏ số chỉ tiêu); c1:18 (chỉ còn Sedlmeir2021);
  c2:20 (Muhle2018 → Preukschat2021); c2:29, 48, 50, 82, 86 (DID Resolution, did:*, OpenID4VP, HPKE, BBS chỉ nêu tên);
  c2:97 (bỏ Tuổi Trẻ, Movement2024); c2:120 (bỏ EBSI_Diploma, eIDAS); c2:122 (bỏ Eer, DeSalve, ToIP stack, Open Badges
  chỉ nêu tên); c2:126 (bỏ "12 nút", bỏ VBSN, "Bốn" → "Ba hạ tầng"); c2 Bảng 2.3 bỏ dòng VBSN; c2:152 bỏ Zaeem2021;
  kl:110 bỏ VBSN và cite Tuổi Trẻ; kl:112 bỏ EBSI_Diploma; kl:101 bỏ Looker_BBS2025; front_v3/abbreviations bỏ VBSN.
- Bảng 2.5 (`source/v3/table/gap-taxonomy.tex`) dòng G2: thêm "(nhận định của khoá luận)", không trích dẫn.

## A/B trong phạm vi
- **A1, A2** c1:29 phạm vi: chuỗi không ghi người nhận hay băm từng văn bằng; dịch vụ chỉ giữ tạm bản mã, không đọc nội
  dung, không biết người nhận (bỏ "bất kỳ máy chủ trung gian nào"). c1:31 "không phải tin máy chủ của nơi cấp hay dịch vụ,
  mặc định không gửi bản trình bày". c1:65 đóng góp 3 thêm "mặc định không gửi bản trình bày lên dịch vụ".
- **A5, B9** c1:35 đoạn mới "hai giả định": gắn DID với người học ngoài hệ thống; tin nút đầy đủ (giảm nhẹ: nhiều nút, nút riêng).
- **B6** c2:120 đoạn so sánh với chuỗi công nhận EBSI (thi hành tại lúc neo, cùng miền với neo); c1:63 thêm 1 câu.
- **B7** c1:64 "thực nghiệm cho thấy, dưới mô hình kẻ tấn công biết mẫu văn bằng và chỉ đọc chuỗi…"; thêm tập ẩn danh là lô (A4).
- **B8** kl:61 (chuỗi công khai địa chỉ người học đã đăng ký và loại thực thể). **B9** c1:35.
- **B10** kl:39–46: Điểm mới đối chiếu đúng 4 đóng góp theo thứ tự Ch.1, mỗi cái có bằng chứng và giới hạn.
- **B11** kl:31 Bảng mục tiêu: "Đạt ở tầng chuỗi, trừ lô một phần tử; ngoại lệ: hộp thư lộ băm từng văn bằng, tập ẩn danh
  là lô" (A2 không còn là ngoại lệ vì mặc định tắt); kl:14 mục tiêu 1 tách tầng chuỗi/tầng dịch vụ.
- **A7, B18** kl:18 "dò hết không gian dưới hai giây"; "45 gas khi dải bit đã có sẵn khối".
- G5 thành "xử lý ở tầng chuỗi": c2:152, Bảng 2.5 dòng G5, kl:48.
- C (V2) c1:48 thêm "dữ liệu văn bằng trong thí nghiệm là dữ liệu tổng hợp".

## Kết luận: Hạn chế và Hướng phát triển
- kl:55 thêm: admin thu hồi vĩnh viễn được DID và gốc Merkle trên gói đang triển khai.
- kl:61 mục mới "Siêu dữ liệu còn lộ…": A1 (hộp thư theo thẻ lộ băm), B5 (nhịp, IP), A4 (tập ẩn danh là lô), B1 (dịch vụ
  chọn chỉ số), B8, A2 (chỉ khi bật báo cáo máy chủ).
- kl:63 mục mới "Hợp đồng đang triển khai chưa ràng buộc chỉ số với lô": B2, thu hồi lô hai giao dịch (M-1), L-8.
- kl:57 bỏ "bằng một giao dịch". kl:67 A5 (tin nút đầy đủ) và B3 viết trung tính (kho ngoài: ghim IPFS hoặc kho mô phỏng).
  Không có ý "két hàng trăm VC" trong ket_luan.tex nên không phải bỏ gì.
- kl:84–88 mục mới "Hợp đồng thế hệ kế tiếp": phần đã hiện thực (danh sách chỉ số trong gốc, chỉ root thu hồi vĩnh viễn,
  từ chối root 0x0; 315 ca trên Aptos và Movement; 6 đột biến bị bắt; chưa triển khai; phí neo tăng chưa đo) và phần thiết kế
  (xét theo thời điểm neo, tạm ngưng gốc, giấu chỉ số lô và đánh đổi với kiểm tính duy nhất, chuyển quyền nâng cấp bằng quy
  trình vận hành). kl:82 lời dẫn "ba phần".
- kl:96 viết lại mục nút đầy đủ (thử lại khi 429 đã có trong mã, nên bỏ khỏi hướng; còn đối chiếu nhiều nút/nút riêng).
  kl:97 mục mới thu hẹp siêu dữ liệu ở tầng dịch vụ (A1, B1). Định hướng VN giữ nguyên.

## B22, B23, tóm tắt
- B23: đổi kiểu dấu cũ (óa, ủy, …) sang kiểu thân bài trong front/*, front_v3/*, c1, c2, ket_luan, hai bảng chương 2;
  còn 0 chỗ "khóa".
- B22: c2:22 thêm quy ước chứng thực/văn bằng, bên phát hành/đơn vị cấp; c1:27, 29 và kl:108–111 dùng "văn bằng"/"đơn vị cấp".
- Tóm tắt vi/en: bỏ "phí theo từng văn bằng" (mất nguồn TT164); đoạn kết quả còn 4 số (256, 45, 11, 114), "dưới hai giây",
  thêm mặc định không gửi bản trình bày, hạn chế A1 và A4; bỏ 2,4–3,9 s, 11,3 s, 9.000.
