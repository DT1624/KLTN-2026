# Thiết kế VNU-Trust v3 (chốt cuối P0, 22/12/2026)

Nguồn: kế hoạch `KE-HOACH-2026-12-22.md`; báo cáo P0 ở `.run/145/p0{a,b,c}-*.md`. Đổi điều gì ở đây thì Supervisor ghi lý do vào mục 9
và báo các nhóm. Số gas, số lời gọi là MỤC TIÊU, phải đo lại (nhiều lượt, trung vị + min–max).

## 1. Nguyên tắc

1. Gói MỚI trên chuỗi mới, không tương thích ngược: bỏ mọi hàm lý do dạng chữ, `init_delegation_registry`, mọi đường rơi về hàm cũ
   (`isFunctionMissing`, `codedMissing`, chứng thư JSON phẳng, quy tắc "địa chỉ suy từ khoá" khi thiếu `key_history`).
2. Lý do luôn là mã `u8` 0..8 ở mọi nơi (struct, sự kiện, API `reasonCode`). Bỏ trường `reason` chữ ở API.
3. Giữ các bất biến ở `../CLAUDE.md` mục 3 (chuỗi là nguồn sự thật, hỏi lại trạng thái sau giao dịch, ví phi lưu ký, không Aptos SDK,
   Merkle/băm/hộp thư mù, xác minh trong trình duyệt ba nhóm).
4. Mọi đọc theo danh sách: số lời gọi không tăng theo số mục (có ca đếm).

## 2. Hội đồng gốc (đa chữ ký)

- Phương án A: dùng `0x1::multisig_account` của khung (có sẵn trên Movement testnet). Hợp đồng giữ `assert_root` so `signer` với
  `root_admin`; root = địa chỉ multisig. Quyền nâng cấp gói: chuyển chủ object gói sang multisig (`0x1::object::transfer`).
- Khởi tạo: publish với ví triển khai làm root → `propose_root(multisig)` → `accept_root` thực thi qua multisig (đi đúng đường thật).
  Multisig phải là địa chỉ mới (không giữ vai trò). Tạo bằng `create_with_owners_then_remove_bootstrapper`.
- Một quyết định = `create_transaction` (người tạo tự tính 1 phiếu) + (k−1) `approve_transaction` + 1 giao dịch thực thi `multisig_payload`.
- Đề xuất không có hạn ở khung: giao diện hiện `creation_time_secs`; quy ước đề xuất quá 7 ngày hiện cảnh báo "cũ, nên từ chối".
- **Spike bắt buộc trên localnet trước khi viết dịch vụ** (rủi ro P0c): (R1) JSON giao dịch thực thi có mang hàm/tham số không;
  (R2) `encode_submission` nhận `multisig_payload`; (R3) lỗi bên trong có làm giao dịch ngoài `success=false` không hay chỉ phát
  `TransactionExecutionFailedEvent`. Kết quả spike thành khuôn cho fullnode giả (bài học 21, 31).
- Dịch vụ: tuyến của Hội đồng nhận giao dịch THỰC THI multisig; kiểm `payload.type == multisig_payload`, `multisig_address == root`
  trên chuỗi, `sender ∈ owners(multisig)`, có `TransactionExecutionSucceededEvent` (và không có Failed), hàm + tham số đúng
  (lấy từ `transaction_payload` hoặc từ đề xuất theo `sequence_number` của sự kiện), rồi hỏi lại trạng thái. Người gửi yêu cầu HTTP là
  chủ sở hữu hội đồng đăng nhập bằng ví của mình (multisig không có khoá nên không đăng nhập).
- Gói dev: hội đồng 2/3 ví thử. Production: k/n do người dùng chọn (đề xuất 3/5).

## 3. Hợp đồng v3

### 3.1 Quyền (khớp ma trận ở kế hoạch mục 2)

| Thay đổi | Chi tiết |
|---|---|
| Quản trị viên có trạng thái tạm ngưng | `suspend_admin(target, code)`: root hoặc quản trị viên đang hoạt động khác; đích không là root, không là chính mình. `reactivate_admin(target, code)`, `revoke_admin(target, code)`: chỉ root. `admin_error` chặn mọi trạng thái khác ACTIVE |
| Quản trị viên không thu hồi văn bằng của đơn vị khác | `status_list` revoke: đơn vị tự thu hồi (vai trò ACTIVE, không xét hạn), cha hiện hành, hoặc root. Quản trị viên chỉ tạm ngưng, kích hoạt lại |
| Cửa sổ bất tín nhiệm lùi về quá khứ chỉ root | `add_window(issuer, from, to, code)`: `from == 0` nghĩa là "bây giờ" (quản trị viên dùng); `from < now` thì chỉ root. Đóng: chỉ root |
| Giữ | approve/renew/suspend/reactivate/revoke issuer; DID suspend/reactivate (quản trị viên), revoke (root); root_hold; link_successor; uỷ quyền 1 tầng |

### 3.2 Cấp phát chỉ số theo dải liên tục

- `IssuerList` có `next_index: u64`; bỏ dải `used`. `anchor_batch(root, vc_type, start, count)`: chuỗi kiểm `start == next_index`
  (đơn vị cấp đọc `next_index` bằng view trước khi dựng văn bằng, vì chỉ số nằm trong nội dung được băm), `1 ≤ count ≤ 1024`,
  `start + count ≤ LIST_SIZE` (131072); đặt `next_index += count`. Lệch (tranh chấp) → abort mã riêng, giao diện đọc lại và dựng lại.
- `RootRecord` kích thước cố định: `{issuer, vc_type, start, count, anchored_at, revoked, revoked_at, revoked_by, reason: u8}`.
  Sự kiện neo chỉ mang `start, count`. Chỉ số hợp lệ của lô: `start ≤ i < start + count` (mạnh hơn bit "used").
- `reissue(new_root, vc_type, start, old_issuer, old_index, code)`: cấp 1 chỉ số theo cùng luật.
- Bảng `revoked`/`suspended` tạo lười (khi có thay đổi đầu tiên). Khối giữ 256 byte trừ khi số đo P1 chỉ ra 512/1024 rẻ hơn.

### 3.3 Đổi trạng thái văn bằng

- `revoke_one/suspend_one/reinstate_one(issuer, index, code)`: không vector, abort nếu không áp được (luồng phổ biến "thu hồi một văn bằng").
- `revoke_many/suspend_many/reinstate_many(issuer, indices, code)`: ≤ 1024, tăng nghiêm ngặt, bỏ qua mục không áp được; sự kiện mang
  `changed` (dịch vụ dùng để cập nhật chỉ mục).
- Thu hồi cả lô (`revoke_root`, root): lặp theo dải `[start, start+count)` theo byte, sự kiện mang `count` thay vì danh sách.

### 3.4 View mới (bỏ trùng: `resolve_*`/`get_*`, `get_info`/`get_role`, `get_issuers`, `get_admins`, `get_lists`)

| View | Trả về | Thay cho |
|---|---|---|
| `get_identity(addr)` | có DID + DID active, là root, trạng thái admin, trạng thái issuer + mask + hạn + cha, `can_delegate`, khoá hiện hành | 9 lời gọi lúc đăng nhập + `/auth/me` |
| `get_recipients(vector<address>)` (≤ 64) | mỗi địa chỉ: DID active, chuỗi DID, khoá xác thực hiện hành | 2N lời gọi khi cấp lô |
| `get_verify_bundle_multi(holder, roots, …)` (≤ 16 gốc) | mỗi gốc: bản ghi lô, tạm giữ gốc, lát bit revoked/suspended chỉ phủ dải của lô; mỗi đơn vị phân biệt: DID, vai trò, mask, hạn, cửa sổ, kế nhiệm, khoá lúc neo | m lời gọi × 48 KB |
| `get_batch_status(roots)` (≤ 64) | lát bit + bản ghi + tạm giữ | két: 3n + m |
| `get_issuer_dashboard(issuer)` | vai trò, `next_index`, bộ đếm, số cửa sổ, kế nhiệm, `version` | nhiều lời gọi trang đơn vị cấp |
| `get_overview()` | bộ đếm O(1) theo trạng thái (admin, issuer, DID, lô), root, root đang đề cử, `roster_version` | `/stats` 5 lời gọi; roster đệm theo version |
| `get_roles(vector<address>)` (≤ 64) | vai trò + cha | cấp dưới 2 + 2T |
| `get_status_list(issuer, purpose)` | GIỮ (16 KB) chỉ cho dịch vụ dựng danh sách có chữ ký | |

Giới hạn kích thước trả về ghi trong chú thích, vượt thì abort `result_too_large`.

## 4. Dịch vụ Go

1. ABI mới, bỏ đường cũ; `reasonCode` duy nhất; thêm tuyến `suspend_admin`.
2. Đối chiếu giao dịch multisig (mục 2). Tuyến Hội đồng: thực thể đăng nhập phải ∈ owners.
3. Đăng nhập/`/auth/me`: `get_identity` + đệm `roleCache` dùng chung. Đệm ảnh chụp danh sách theo `roster_version`; trạng thái lô theo
   `version` của danh sách. Bỏ hỏi trùng `get_root` (`verify.go` + `credential.go`).
4. Lô 1024: tách đăng ký lô và tải phong bì. `POST /issuer/batches` (txHash, root, start, count, vcType) → đối chiếu giao dịch;
   `POST /issuer/batches/{root}/items` theo phần ≤ 128 mục, mỗi mục kiểm bằng chứng Merkle với gốc và chỉ số trong dải. Đo kích thước
   phong bì thật trước khi chốt 128 (thân tối đa 2 MB).
5. CSDL lược đồ mới (không migration từ bản cũ). Bảng danh mục ngành của đơn vị (mục 6).

## 5. Giao diện

1. Trang Hội đồng (thay trang Root): thành viên, ngưỡng, đề xuất đang chờ (giải mã hàm + tham số, tuổi đề xuất), tạo đề xuất cho mọi việc
   của root, phê duyệt, từ chối, thực thi. BCS: payload `Multisig` (biến thể 3) và payload lồng của `create_transaction`; so từng byte với
   `encode_submission` như hiện nay.
2. Quản trị viên: thêm "Tạm ngưng quản trị viên"; bỏ thu hồi văn bằng của đơn vị khác; cửa sổ bất tín nhiệm chỉ "từ bây giờ". Gọn màn hình.
3. Đơn vị cấp: đọc `next_index`, lô 1024, `get_recipients` theo phần 64, tải phong bì theo phần; T4 nhập CSV (xem trước, lỗi theo dòng);
   T2 ô chọn xếp loại và ngành theo danh mục; T5 trang in có QR.
4. Bên xác minh/két: `get_verify_bundle_multi`, `get_batch_status`; cầu dao dùng chung cấp module; giao dịch: đệm số dư, chờ giãn dần.
5. T3: yêu cầu xác minh phiên bản 2 có điều kiện (mục 7).

## 6. Danh mục (T2)

- Xếp loại: danh sách cố định có thứ bậc `Xuất sắc > Giỏi > Khá > Trung bình` (đại học); văn bằng sau đại học có thể bỏ trống.
  Văn bằng lưu `vnu:classification` đúng một giá trị trong danh sách.
- Ngành: mã ngành theo danh mục giáo dục quốc gia (7 chữ số) + tên. Văn bằng lưu `vnu:majorCode` + `vnu:major`. Đơn vị cấp quản lý danh mục
  của mình qua API (đăng nhập), đọc công khai. So điều kiện theo mã, không theo tên.

## 7. Yêu cầu xác minh phiên bản 2 (T3)

- Nhãn ký `vnu-trust/vp-request/v2`; thêm `conditions?: [{field, op, value}]`, `op ∈ {in, gte, between}`:
  đơn vị cấp `in` [DID]; `majorCode in` [mã]; `classification gte` mức; `graduationYear between` [a, b].
- Mỗi điều kiện tự thêm thuộc tính tương ứng vào danh sách cần tiết lộ. Ví kiểm trước, báo "không đáp ứng" (không chặn gửi);
  bộ xác minh kiểm lại, trong ngữ cảnh "trả lời yêu cầu của tôi" là phép CHÍNH. Không so được (giá trị ngoài danh mục) = không đạt.
- Người học phải lộ giá trị thật (băm có muối không chứng minh "≥" mà không lộ); ghi rõ trên màn hình người học. Riêng xếp loại, từ 24/12/2026
  đơn vị cấp ký sẵn các mục "từ mức X trở lên" nên không phải lộ (docs/API.md, "Khẳng định ký sẵn").

## 8. Thứ tự làm và cổng

- P1a hợp đồng (fixer trong `~/KLTN-wt/v3-move`) song song P1b spike multisig + đo gas mốc của gói hiện tại trên localnet (lệnh nặng).
- P1 xong: Move xanh ở cả hai CLI, đột biến bị bắt, gas đo lại so với mốc. Sau đó P2 dịch vụ, P3 giao diện (T2–T5 trong P3).
- Mỗi thay đổi lớn một commit tiếng Việt, không dấu vết Claude. Không push khi chưa hỏi.

## 9. Thay đổi so với bản chốt

- 22/12, sau spike 145.6 (localnet, JSON thật ở `~/KLTN-wt/v3-spike/vnu-trust/tests/fixtures/multisig/`):
  - R3: lời gọi bên trong abort thì giao dịch thực thi VẪN `success: true`, chỉ có sự kiện `0x1::multisig_account::TransactionExecutionFailed`
    (`execution_error`). ⇒ Dịch vụ BẮT BUỘC kiểm có `TransactionExecutionSucceeded` và không có `...Failed`; không tin `success`.
  - R1: thực thi không kèm payload thì `transaction_payload: null`; hàm chỉ có trong sự kiện (BCS). ⇒ CHỐT: giao diện LUÔN thực thi kèm payload
    tường minh (chuỗi tự từ chối nếu khác đề xuất: `MULTISIG_TRANSACTION_PAYLOAD_DOES_NOT_MATCH`); dịch vụ từ chối giao dịch thực thi có
    `transaction_payload` null, rồi kiểm hàm + tham số như giao dịch thường. Không cần giải BCS trong Go.
  - R2: `encode_submission` nhận `multisig_payload` (có và không payload).
  - Người thực thi tự bỏ một phiếu (sự kiện `Vote` trong giao dịch thực thi): 2/3 chỉ cần tạo + thực thi bởi người khác. Giao diện hiển thị
    "thiếu n phiếu" theo `num_signatures_required` trừ phiếu hiện có trừ 1 nếu người xem chưa bỏ phiếu và sẽ thực thi.
  - Địa chỉ trong sự kiện/view bị bỏ số 0 đầu: dịch vụ và giao diện chuẩn hoá về 64 hex trước khi so.
  - Gas mốc gói hiện tại (p50, đơn vị gas): neo lô đầu của đơn vị k=1 2803, k=256 3385; lô sau cùng khối k=256 661; thu hồi 1 chỉ số khối mới 130,
    khối đã có 19; thu hồi 256 chỉ số 314–425; thu hồi cả lô 256 là 444; register_did 674; approve_issuer 85. Phí lưu trữ chiếm phần lớn khi tạo slot
    mới ⇒ mục tiêu v3: giảm số slot tạo mới ở lần neo đầu (lazy bảng) và kích thước bản ghi lô.
- 22/12, sau rà soát 145.9 và bản đồ Go 145.14 (chi tiết `.run/145/p1-ra-soat-hop-dong.md`, `.run/145/p2-ban-do-go.md`):
  - `reissue(new_root, vc_type, start, old_issuer, old_index)` KHÔNG nhận mã lý do; chỉ số cũ thu hồi với mã cố định 5 (cấp lại).
  - Cửa sổ bất tín nhiệm do người không phải root tạo: tối đa 2/đơn vị (1036); kế nhiệm: old phải có vai trò (1037), chỉ root ghi đè (1038).
  - Chỉ số tuần tự lộ thứ tự cấp: chấp nhận (lô và dải vốn công khai trên chuỗi).
  - Dịch vụ: `GET /issuer/status-list/next` thay `/free`; cấp lô = `POST /issuer/batches` + `POST /issuer/batches/{root}/items`; quyền Hội đồng
    là kind `council` đọc từ chuỗi; quản trị viên bị từ chối thu hồi văn bằng của đơn vị khác ở API; lô bị tạm giữ gốc báo `suspended` + `held`.
