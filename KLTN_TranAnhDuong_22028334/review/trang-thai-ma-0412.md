# Trạng thái hệ thống để viết lại khoá luận (bản thay cho trang-thai-ma-0312.md)

Nguồn: vnu-trust/DECISION_LOG.md vòng 89–99, .run/agent/89-spec.md, 92-spec.md, 96-spec.md, 98-spec.md, eval-live/2026-12-04/.

Quy ước viết: mô tả hệ thống như nó LÀ. Không kể lịch sử ("trước đây", "đợt sửa", "vòng 92", "gói cũ"). Không ghi ngày giờ đo hay thời lượng đo. Chỉ trình bày backend Go và hợp đồng v2; không nhắc bản TypeScript dưới bất kỳ hình thức nào, kể cả số kiểm thử.

## 1. Hợp đồng đang triển khai: đúng bản đã kiểm thử
Gói đang chạy trên Movement testnet (chain id 250): object `0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630`, xuất bản dạng object, không kèm mã nguồn (`--included-artifacts none`; bytecode vẫn công khai). Root là ví triển khai. Chính sách nâng cấp: compatible.

Mục "hợp đồng thế hệ kế tiếp, chưa triển khai" trong bản cũ nay ĐÃ triển khai. Hướng phát triển phải bỏ các ý đó.

So với bản mô tả cũ, hợp đồng đang chạy có thêm:
- **Bản ghi gốc Merkle lưu danh sách chỉ số của lô** (vector<u32>, tối đa 256 phần tử). View `vc_anchor::get_root_indices(root)` trả danh sách đó; gốc chưa neo trả rỗng. Không còn view `index_in_root`.
- **Thu hồi gốc Merkle (`admin_revoke_root`) chỉ root được gọi.** Một giao dịch vừa đánh dấu gốc vừa lật bit thu hồi của MỌI chỉ số trong lô, kể cả bit đang tạm ngưng. Đánh dấu thu hồi thì xoá bit tạm ngưng. Hệ quả: lá cũ không thể được neo lại để "hồi sinh" văn bằng đã thu hồi.
- **Thu hồi vĩnh viễn DID (`admin_revoke_did`) chỉ root.** Admin chỉ tạm ngưng hoặc kích hoạt lại DID.
- Admin vẫn tạm ngưng được cả lô bằng `status_list::suspend`, với chỉ số đọc từ `get_root_indices`.
- **Giới hạn còn lại, phải ghi đúng:** admin vẫn có thể thu hồi vĩnh viễn từng chỉ số bằng `status_list::revoke` (≤256 chỉ số mỗi giao dịch) và thu hồi đơn vị cấp bằng `revoke_issuer`. Khoá admin bị lộ vẫn gây hại không lùi được ở mức đó.
- **Gia hạn đơn vị cấp:** `authority::renew_issuer(issuer, new_expires_at)`. Admin gia hạn đơn vị cấp; đơn vị cha gia hạn cấp dưới trong hạn của chính mình. Có sự kiện IssuerRenewed.
- **Chặn cấp quyền khi đang chuyển root:** `approve_issuer` và `grant_admin` từ chối địa chỉ đang được đề cử làm root (mã 1016).
- **Mỗi văn bằng đúng một loại:** loại văn bằng phải là đúng một bit trong {1,2,4,8,16}; giá trị 32 bị từ chối.
- Khởi tạo từ chối root 0x0 (mã 1023).
- Bỏ view `get_dids` và `get_owners`: không phân trang, có thể abort khi nhiều. Giữ `get_dids_paginated`, `get_did`, `get_did_by_owner`.
- **Kiểm thử hợp đồng:**
  - 357/357 ca Move trên cả aptos CLI và movement CLI;
  - đột biến hợp đồng: 50/51 mẫu bị bắt; mẫu còn lại tương đương, vì trạng thái "vừa tạm ngưng vừa thu hồi" không thể xảy ra;
  - mẫu gỡ rào "thu hồi DID chỉ root" bị bắt.

## 2. Dịch vụ (Go) và giao diện: điểm mới phải phản ánh
- **Hộp thư mù mở và xác nhận theo lô, khoá bằng bí mật nhận.** Không còn tuyến đọc phong bì chỉ bằng thẻ.
  - `POST /api/inbox/open-batch` và `POST /api/inbox/ack-batch`, mỗi lần tối đa 50 mục.
  - Mỗi mục phải kèm ackSecret; dịch vụ so SHA3-256(ackSecret) với ack_hash.
  - Người chỉ biết thẻ không đọc được phong bì hay meta. Điều này đóng điểm yếu "ai thu thẻ cũng có băm từng văn bằng" trên đường API công khai.
  - Chỉ mục của dịch vụ (bảng credentials) vẫn lưu băm từng văn bằng; phong bì và siêu dữ liệu hộp thư bị xoá 30 ngày sau khi người học nhận. Đây là giới hạn còn lại ở tầng dịch vụ.
- **Bộ xác minh trong trình duyệt:**
  - Thêm phép "Chỉ số thuộc đúng lô đã neo", thuộc nhóm hiệu lực, không phải cảnh báo. Trình duyệt chỉ gửi GỐC cho nút đầy đủ (get_root_indices), không gửi chỉ số của văn bằng đang xác minh, nên nút không biết văn bằng nào đang được kiểm.
  - So loại văn bằng khai trong bằng chứng với loại neo trên chuỗi; lệch thì không đạt.
  - Phép "DID đơn vị cấp còn hoạt động" là cảnh báo.
  - Báo cáo đối chiếu của máy chủ là tuỳ chọn, mặc định tắt.
  - Chuỗi không trả lời thì không bao giờ tính là đạt.
- **Chịu lỗi nút công khai:**
  - Mỗi lần xác minh có tối đa 3 lời gọi view đồng thời, gom lời gọi theo gốc.
  - Lỗi đến nhanh (429 hoặc lỗi mạng) thì thử lại tối đa 3 lần (300/700/1.500 ms). Phải thử lại cả lỗi mạng, vì phản hồi 429 của nút công khai thiếu header CORS nên trình duyệt chỉ thấy lỗi mạng.
  - Có "cầu dao": một lời gọi đã thử hết lượt hoặc treo quá 2 s thì các lời gọi sau trong cùng lần xác minh chỉ thử một lần. Nút treo hẳn thì mỗi tầng vẫn chờ một lần hết giờ của client.
- **Quản trị:**
  - Thu hồi cả lô là MỘT giao dịch, chỉ root; nút chỉ hiện với root.
  - Admin có "Tạm ngưng cả lô".
  - Dịch vụ xác minh giao dịch thu hồi gốc, đúng người gửi là root, rồi đánh dấu mọi văn bằng của lô trong chỉ mục.
  - Tuyến gia hạn đơn vị cấp và cấp dưới đều xác minh giao dịch renew_issuer rồi đọc lại hạn trên chuỗi.
- **Phân trang:**
  - Các danh sách (văn bằng của đơn vị cấp, theo gốc, chia sẻ của người học, lịch sử xác minh, hàng chờ duyệt) dùng `?limit=&offset=`; mặc định 50, trần 100; khoá truy vấn lạ trả 400.
  - Mọi danh sách giao diện hiện 12 mục mỗi trang (két, chia sẻ, văn bằng đã cấp, hàng chờ duyệt, quản trị viên, đơn vị cấp, nhật ký, lịch sử xác minh, văn bằng trong bản trình bày); két; chỉ giải mã và đọc chuỗi cho trang đang xem.
  - Đồng bộ hộp thư dừng khi tab bị ẩn.
- **Chia sẻ bằng mã QR:**
  - Người học sao chép liên kết chia sẻ hoặc tải ảnh mã QR. Bên xác minh bấm "Quét mã QR" bằng camera hoặc chọn ảnh, rồi trang tự mở liên kết và xác minh.
  - Mỗi lần chia sẻ sinh khoá mới, nên cùng một bản trình bày chia sẻ hai lần cho hai liên kết khác nhau.
  - Tuyến chia sẻ trả `Cache-Control: no-store`.
  - QR không đổi gì trên chuỗi. Chỉ cần nêu ngắn ở Chương 3, không đánh giá sâu.

## 3. Kiểm thử tự động (chỉ phần Go và giao diện; KHÔNG nêu số của bản TypeScript)
Đều đạt trong bộ test.sh, trên CSDL và cổng cách ly:
- Đối chiếu tên hàm hợp đồng ↔ dịch vụ ↔ giao diện: 55/55.
- Xác minh giao dịch đủ tham số: 655/655. Bộ này chạy trên cả hai backend; nếu cần số chỉ của Go thì ghi trung tính "655 ca".
- **Giao diện:**
  - két 55/55;
  - xác minh trình duyệt 57/57;
  - dải bit 61/61;
  - chỉ số thuộc lô 22/22;
  - chuỗi bị chặn 17/17;
  - QR chia sẻ 46/46;
  - hộp thư 60/60;
  - dịch vm_status 118/118;
  - Merkle 62/62;
  - giới hạn thời gian fullnode 19/19.
- **Go:**
  - luồng 44/44, E2E 19/19, sửa nội dung 17/17;
  - chia sẻ có hạn 48/48;
  - hộp thư 96/96, phân trang 87/87;
  - kiểm toán 31/31, bảo mật 42/42.
- **E2E giao diện trên trình duyệt thật, chuỗi giả có trạng thái:** 4 pha, 104 ca, 0 hỏng.
- **Đột biến:**
  - tầng dịch vụ: 98/98 bị bắt (con số này gồm cả hai backend; nếu viết thì ghi trung tính);
  - giao diện: 24/25 bị bắt, mẫu sống sót tương đương có lập luận.
Nguồn: vnu-trust/.run/92-12/test-full.log, .run/96-5/test-full.log, DECISION_LOG vòng 99.

## 4. Thực nghiệm trên hệ thống thật (gói ở mục 1, dịch vụ Render, giao diện Vercel, CSDL Neon)
Dữ liệu: vnu-trust/eval-live/2026-12-04/.
- summary.json và live-v2-compatible.json dùng cùng khoá với các đợt trước.
- SO-LIEU.md: bảng n, trung vị, IQR, CV, có so với đợt trước.
- fee-breakdown.json, extra/anchor-small.json, extra/extra-tx-run*.json.
- ui/runs/run-1..12.json: xác minh qua giao diện thật.
- raw/flows-*.json: luồng nghiệp vụ.
- tx-table.md.

**Tóm tắt** (trung vị; mỗi số có n và CV ở SO-LIEU.md):
- **Quy mô:**
  - 10 lượt độc lập; mỗi lượt có đơn vị cấp, người học, bên xác minh mới;
  - 714 giao dịch thật, 3 giao dịch thất bại có chủ đích hoặc đã giải thích;
  - tổng phí khoảng 1,18 MOVE.
- **Gas anchor_batch theo k:**
  - k=1: 3.618 (lô đầu của đơn vị, mở dải bit); k=4: 1.583; k=16: 5.452; k=64: 12.185; k=256: 10.791;
  - lô nhỏ trên đơn vị đã có dải bit: k=1 ≈ 485;
  - phân tầng theo số khối dải bit mới mở.
- **Gas các giao dịch khác:**
  - register_did 463 (phân hai mức theo số dòng bảng ghi mới);
  - approve_issuer 468, revoke_issuer 300;
  - suspend 514, reinstate 368, revoke k=1 517;
  - renew_issuer 356 (n=24); reissue 594;
  - admin_revoke_root (root, lật bit cả lô) 510;
  - suspend/reinstate theo k=1/4/16/64: 382/464/804/2.166.
- Độ trễ xác nhận giao dịch (ký → xác nhận): khoảng 0,9–0,95 s với giao dịch đơn giản; khoảng 1,45 s với lô 64/256.
- **Phát hành đầu-cuối** (dựng lô + giao dịch neo + ghi chỉ mục): k=1: 1,54 s; k=4: 1,82 s; k=16: 1,99 s; k=64: 3,49 s; k=256: 7,52 s.
- Hộp thư, thấy mục đầu: khoảng 80 ms với k ≤ 16. Với k=64/256: 0,45–0,62 s, phân tán lớn theo từng người học.
- **Xác minh trong trình duyệt qua nút công khai:**
  - k=1: 4,09 s; k=4: 3,41 s; k=16: 3,50 s; k=64: 3,43 s; k=256: 2,89 s;
  - 8 lời gọi view mỗi lần, có get_root_indices.
- **Qua giao diện công khai thật, 12 lượt:**
  - xác minh lần đầu 3,75 s; tải lại 2,70 s;
  - chuỗi bị chặn ⇒ kết luận "không đạt" kèm thông báo sau 3,35 s, 12/12 lượt.
- **Tuyến đọc công khai của dịch vụ** (300 mẫu mỗi tuyến, không có 429), p50/p95 ms:
  - /health 80/105;
  - /ipfs/:cid 79/93;
  - /status/:issuer/revocation 79/543;
  - /verify/share/:token 119/140;
  - /did/resolve 303/331.
- Cổng IPFS công khai thấy CID: p50 khoảng 6 s.
- **Tính đúng trên hệ thống thật:**
  - luồng nghiệp vụ đầy đủ: 4 pha, 231 ca đạt (107 + 94 + 26 + 4);
  - chức năng mới: 24/24, gồm gia hạn, chỉ root thu hồi lô và DID, admin tạm ngưng cả lô, get_root_indices khớp đúng tập chỉ số;
  - mọi ca âm ra đúng mã abort hoặc mã HTTP.
- Số đo mỏng, phải nói thẳng nếu dùng: điểm neo lô nhỏ k=2/4/8 trên đơn vị đã có dải bit chỉ có 2–3 mẫu.

## 5. Hạn chế còn lại (giữ, viết đúng)
- **A4:** đối số giao dịch neo và bản ghi gốc công khai danh sách chỉ số của lô. Tập ẩn danh là lô (1–256), không phải cả dải 131.072.
- A5: bộ xác minh tin câu trả lời của một nút đầy đủ công khai.
- B1: chỉ số do dịch vụ chọn.
- Admin vẫn thu hồi vĩnh viễn được từng chỉ số và đơn vị cấp (mục 1).
- **Chưa xét đơn vị cấp theo thời điểm neo:** cửa sổ bất tín nhiệm, view issuer_valid_at. Là hướng phát triển.
- Chỉ mục dịch vụ lưu băm từng văn bằng (credentials.content_hash); phong bì xoá 30 ngày sau khi nhận.
- Nút công khai giới hạn tần suất: trang quản trị có thể báo lỗi tạm thời khi nút trả 429.
