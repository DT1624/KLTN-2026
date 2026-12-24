# VNU-Trust trên production — tổng quan

> Tài liệu này **không chứa khoá**. Kịch bản demo: `docs/DEMO.md`. Bộ tài khoản demo (kèm khoá riêng) nằm ngoài repo, ở
> thư mục `~/flow-demo-aptos/`.

## 1. Dự án là gì

VNU-Trust là hệ thống **danh tính tự chủ (DID)** và **văn bằng khả kiểm (VC)** theo chuẩn W3C cho ĐHQGHN, chạy trên
Aptos testnet. Nó giải quyết bài toán: *đơn vị đào tạo cấp văn bằng số, người học tự giữ và tự chia sẻ, bất kỳ ai
cũng tự kiểm được văn bằng thật hay giả, còn hiệu lực hay không* — mà không cần tin vào một máy chủ trung tâm, và
không đưa thông tin cá nhân lên chuỗi.

Ý tưởng cốt lõi:

| Ai | Giữ gì |
|---|---|
| **Chuỗi khối** (nguồn sự thật) | Ai có quyền gì (Hội đồng gốc → quản trị viên → đơn vị cấp), DID, **gốc Merkle của mỗi lô** văn bằng cùng dải chỉ số của lô, **dải bit trạng thái** (thu hồi / tạm ngưng). Không có tên người học, không có nội dung, không có băm từng văn bằng. |
| **Dịch vụ** (chỉ là chỉ mục) | Chỉ mục, **hộp thư mù** (phong bì mã hoá, không biết của ai), kho liên kết chia sẻ có hạn, nhật ký kiểm toán chuỗi băm. Không giữ khoá của người dùng, không đọc được nội dung. |
| **Trình duyệt người dùng** | Ví (khoá riêng mã hoá trong máy), két văn bằng, tự ký và tự gửi giao dịch, tự xác minh. |

## 2. Thành phần production

| Phần | Địa chỉ |
|---|---|
| Giao diện (Vercel) | <https://vnu-trust.vercel.app> |
| Dịch vụ Go (Render, gói free — ngủ sau 15 phút, lần gọi đầu chờ 30–60 s) | <https://vnu-trust-go.onrender.com/api/health> → `{"status":"ok","verifyOnChain":true}` |
| CSDL | Neon Postgres (nhánh `prod-v3-20261224`, CSDL `vnutrust_v3`) |
| Kho tài liệu DID / chứng thư | Pinata IPFS |
| Chuỗi | Aptos testnet, fullnode `https://api.testnet.aptoslabs.com/v1`, chain id 2 |
| Gói hợp đồng | `0x6d9b64dc728b78814222f1fa295f98317f720fdc4caaf1f15f4a2143b476ac14` (publish 24/12/2026, tx `0x90227f82…6883`) |
| Quản trị gốc và quyền nâng cấp gói | Hội đồng 3/5 (`0x1::multisig_account`) `0x75caec3f4d20f042628bbba67f52e2b4c0b52f49f243f3fef2153b9a8a775a3b` |
| Trình duyệt khối | `https://explorer.aptoslabs.com/txn/<mã giao dịch>?network=testnet` |
| Mã nguồn đang chạy | nhánh `main` (tag `deployed`) |

Module hợp đồng: `did_registry`, `key_history`, `authority`, `status_list`, `vc_anchor`, `root_hold`, `trust_window`,
`verifier_view`.

Dịch vụ còn có **vòi phí giao dịch** (`POST /api/gas/drip`, ví vòi riêng) vì Aptos testnet không có faucet gọi bằng máy.

## 3. Vai trò và quyền

Chuỗi tin cậy: **Hội đồng gốc → Quản trị viên → Đơn vị cấp bằng → (đơn vị con) → Người học → Bên xác minh**.

| Vai trò | Trang | Làm được | Không làm được |
|---|---|---|---|
| **Hội đồng gốc** (root, 5 thành viên, cần 3 phiếu) | `/council` (Đề xuất chờ · Tạo đề xuất · Quản trị viên · Giám sát) | Cấp, tạm ngưng, kích hoạt lại, thu hồi quản trị viên; **thu hồi DID** (vĩnh viễn); **thu hồi cả lô** (gốc Merkle); thu hồi văn bằng của bất kỳ đơn vị nào; cấp bit "Chứng chỉ uỷ quyền" cho đơn vị; mở cửa sổ bất tín nhiệm lùi về quá khứ và đóng cửa sổ; chuyển gốc | Làm một mình một phiếu |
| **Quản trị viên** (admin) | `/admin` (Tổng quan · Giám sát · Đơn vị cấp bằng [Danh sách đơn vị · Phê duyệt mới] · Danh tính [Danh sách DID · Kiểm duyệt DID · Quản trị viên · Tra cứu · Chuyển ví] · Văn bằng · Nhật ký và truy vết) | Phê duyệt đơn vị cấp (loại văn bằng, hạn, chứng thư); tạm ngưng / kích hoạt lại / gia hạn / thu hồi đơn vị; tạm ngưng / mở lại DID; tạm ngưng quản trị viên khác; tạm ngưng văn bằng bất kỳ hoặc cả lô; **kích hoạt lại** văn bằng đang tạm ngưng; mở cửa sổ bất tín nhiệm từ thời điểm hiện tại | Cấp hay thu hồi quản trị viên; thu hồi DID; thu hồi văn bằng của đơn vị khác; thu hồi cả lô; cấp bit uỷ quyền |
| **Đơn vị cấp bằng** (issuer) | `/issuer` (Cấp văn bằng mới · Văn bằng đã cấp · Ghép mã sinh viên · Uỷ quyền) | Cấp văn bằng theo lô (1–1024/lô, 1 giao dịch neo 1 gốc Merkle) đúng các loại được phép; lập danh mục ngành; thu hồi, tạm ngưng, **cấp lại** văn bằng của mình; nếu có bit uỷ quyền thì uỷ quyền cho đơn vị con (con không vượt cha và không uỷ quyền tiếp) | Cấp loại văn bằng ngoài mặt nạ quyền; kích hoạt lại văn bằng tạm ngưng; cấp khi đang bị tạm ngưng/hết hạn |
| **Người học** (holder — mọi ví có DID) | `/holder` (Văn bằng của tôi) | Nhận văn bằng qua hộp thư mù vào két; tải tệp sao lưu; tạo/thu hồi liên kết chia sẻ có hạn (≤ 7 ngày) kèm QR; khoá khẩn cấp DID của mình | — |
| **Bên xác minh** | `/verify` (không cần tài khoản); `/verifier` nếu đăng nhập | Xác minh liên kết/QR ngay trong trình duyệt; gửi yêu cầu xác minh; xem lịch sử xác minh của mình | — |

Mặt nạ loại văn bằng: 1 Bằng cử nhân · 2 Bằng thạc sĩ · 4 Bằng tiến sĩ · 8 Bảng điểm · 16 Chứng chỉ ngắn hạn ·
32 Chứng chỉ uỷ quyền (chỉ Hội đồng cấp được). Lý do của mọi thao tác trên chuỗi là mã số 0..8.

## 4. Tính năng chính và cách làm

### 4.1 Ví phi lưu ký, đăng nhập bằng chữ ký
- Tạo ví: khoá Ed25519 sinh từ **12 từ BIP-39** (SLIP-0010). Khôi phục bằng 12 từ, khoá riêng, hoặc tệp khoá (.json, mã hoá bằng mật khẩu). 12 từ chỉ hiện một lần lúc tạo ví.
- Sao lưu ở **Tài khoản → Sao lưu ví**: *Sao lưu khoá* (nút **Tải tệp khoá (.json)**, ô kiểm lại 12 từ) và *Sao lưu văn bằng* (nút **Tải tệp sao lưu văn bằng (.vnuvault)**, mờ khi két trống).
- Phí giao dịch (APT, 1 APT = 100.000.000 octas): khi ký, nếu số dư < 0,2 APT thì giao diện xin vòi của dịch vụ cấp 0,3 APT cho **chính ví** (có hạn mức) rồi mới ký — ví mới không cần bấm gì vẫn đăng ký DID được. Có thể bấm trước **Nhận phí giao dịch**.
- Khoá lưu trong IndexedDB, mã hoá **AES-256-GCM**, khoá mã hoá dẫn từ mật khẩu bằng **PBKDF2-SHA256 600.000 vòng**.
- "Đăng nhập" = ký một chuỗi thử thách (nonce) do dịch vụ phát; không có mật khẩu nào trên máy chủ.
- Mọi giao dịch do trình duyệt **tự ký, tự gửi** (BCS hoá qua `/transactions/encode_submission` của fullnode, ký bằng
  thư viện `@noble`). Không có ô "dán mã giao dịch".

### 4.2 DID
- `did:vnu:0x<địa chỉ ví>`; DID Document ghim lên IPFS, chuỗi giữ CID + băm.
- Người dùng tự **khoá khẩn cấp** / mở khoá DID của mình; admin tạm ngưng / mở lại; chỉ Hội đồng thu hồi (vĩnh viễn).

### 4.3 Cấp văn bằng theo lô
1. Đơn vị cấp nhập người nhận (gõ tay hoặc nhập từ tệp Excel/CSV): địa chỉ ví + DID + các trường của loại văn bằng.
   Giao diện chặn trước khi ký nếu thiếu trường hoặc DID không khớp địa chỉ.
2. Trình duyệt đọc chỉ số trạng thái kế tiếp, dựng VC, ký **W3C Data Integrity (eddsa-jcs-2022)**, tính băm nội dung
   SHA3-256, dựng cây Merkle (lá `H(0x00‖contentHash)`, nút `H(0x01‖min‖max)`).
3. Một giao dịch `vc_anchor::anchor_batch` neo **gốc 32 byte + dải chỉ số liên tục** (bắt đầu, số lượng).
4. Nội dung mã hoá đầu cuối (AES-256-GCM, khoá gói bằng X25519 cho **người học + đơn vị cấp**), gửi vào hộp thư mù
   kèm **thẻ mù** (HKDF trên X25519). Dịch vụ kiểm giao dịch thật trên chuỗi (đúng hàm, đúng người gửi, đúng tham số,
   trạng thái hiện tại) rồi mới ghi chỉ mục.

### 4.4 Người học nhận, giữ, chia sẻ
- **Kiểm tra hộp thư ngay** → ví tự nhận ra phong bì của mình theo thẻ mù, giải mã, đưa vào danh sách *Văn bằng mới*
  kèm kết quả tự kiểm với chuỗi → người học bấm **Nhận** (cất vào két) hoặc **Từ chối**. Ví gửi xác nhận, dịch vụ xoá
  phong bì **30 ngày sau** lần nhận (bật *Cho máy chủ giữ hộ bản mã* thì giữ vô thời hạn — vẫn là bản mã, máy chủ không
  đọc được).
- **Két nằm trên thiết bị** (IndexedDB, mã hoá bằng khoá dẫn từ khoá ví). Khôi phục ví trên máy khác thì két ban đầu
  trống; lấy lại văn bằng bằng một trong ba cách: **Nhập tệp sao lưu** két; **Kiểm tra hộp thư ngay** (được nếu phong bì
  còn trên máy chủ — trong 30 ngày hoặc đang giữ hộ); hoặc nhờ đơn vị cấp **Cấp lại văn bằng** (đơn vị cấp cũng là
  người nhận của phong bì nên giải mã được bản cũ).
- **Tải tệp sao lưu văn bằng** (đã mã hoá).
- **Chia sẻ có hạn**: chọn văn bằng → **Tạo liên kết chia sẻ** → liên kết + QR. Khoá giải mã nằm sau `#k=` (phần
  fragment, trình duyệt không bao giờ gửi lên máy chủ). Có thể **Thu hồi liên kết**.

### 4.5 Xác minh trong trình duyệt (3 nhóm)

| Nhóm | Phép kiểm |
|---|---|
| **Toàn vẹn dữ liệu** | Chữ ký người trình bày · Cấu trúc bản trình bày · Cấu trúc văn bằng và bằng chứng · Văn bằng khớp gốc Merkle |
| **Đúng đơn vị cấp** | Chữ ký của đơn vị cấp · Gốc Merkle do đơn vị cấp neo trên chuỗi · Loại văn bằng khớp loại đã neo · Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo · *(tham khảo)* Đơn vị cấp còn được tin cậy · *(tham khảo)* Tên đơn vị cấp đã được phê duyệt |
| **Hiệu lực văn bằng** | DID người trình bày còn hoạt động · Gốc Merkle chưa bị thu hồi · Gốc Merkle không bị tạm ngưng · Chỉ số trạng thái hợp lệ · Văn bằng chưa bị thu hồi · Văn bằng không bị tạm ngưng · Văn bằng trong thời hạn hiệu lực · Văn bằng cấp cho đúng người giữ |

Kết luận: **Văn bằng thật** / **N văn bằng đều thật** khi mọi phép chính đạt; nếu không: **Không xác minh được** kèm nhãn
từng văn bằng (*Bị sửa hoặc bằng chứng sai*, *Không do đơn vị có quyền cấp*, *Đã bị thu hồi*, *Đang bị tạm ngưng*,
*Đã hết hạn*, *Không cấp cho người trình bày*). Chuỗi không trả lời ⇒ *Chưa kiểm được với chuỗi*, **không bao giờ** tính là
đạt. Bên xác minh đọc bit trạng thái của **cả dải chỉ số của lô**, nên chuỗi không biết đang kiểm văn bằng nào. Báo cáo
của máy chủ chỉ là tham khảo (mặc định tắt).

### 4.6 Thu hồi, tạm ngưng, cấp lại
- Đơn vị cấp: **Đổi trạng thái văn bằng** → **Ký và tạm ngưng** / **Ký và thu hồi** (lý do bắt buộc); **Cấp lại văn bằng**
  → **Ký và cấp lại** (một giao dịch nguyên tử: thu hồi cũ + neo mới).
- Admin: tra văn bằng, tạm ngưng, kích hoạt lại, tạm ngưng cả lô. Hội đồng: thu hồi văn bằng của đơn vị khác, **thu hồi
  cả lô**.
- Thu hồi/tạm ngưng một văn bằng chỉ đổi một **bit** trên chuỗi; xác minh lại thấy ngay.

### 4.7 Quản trị và kiểm toán
- `/admin` → **Nhật ký và truy vết**: nhật ký chuỗi băm (mỗi hàng băm cả hàng trước, sửa một hàng là lộ).
- Mọi thay đổi quyền lấy **từ chuỗi**; giao diện chỉ hiển thị.

## 5. Production và nhánh `dev`

Production triển khai từ `main`, gói `0x6d9b64dc…ac14`. Nhánh `dev` dùng gói thử riêng (`chain.dev.env`) và CSDL riêng;
những gì mới chỉ có trên `dev` thì đừng demo trên bản thật.

## 6. Kiểm tra nhanh production còn sống

```bash
curl -s https://vnu-trust-go.onrender.com/api/health          # status ok, verifyOnChain true
cd vnu-trust && WEB_URL=https://vnu-trust.vercel.app GO_URL=https://vnu-trust-go.onrender.com bash deploy/check.sh
# kỳ vọng: "Kết quả: 5 đạt, 0 hỏng"
```

Tài liệu liên quan: `docs/DEMO.md` (kịch bản demo đầy đủ trên production), `docs/API.md`, `deploy/README.md`,
`docs/VI-SAO-APTOS.md`.
