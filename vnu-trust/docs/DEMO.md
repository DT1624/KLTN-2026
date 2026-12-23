# Kịch bản demo VNU-Trust (luyện tập trước buổi bảo vệ)

Tài liệu này đi lần lượt từng bước bấm trên giao diện, đúng tên nút và nhãn ô như trên màn hình. Tên nút lấy từ chính
giao diện (và bộ kiểm thử trình duyệt `tests/e2e-ui/` bấm đúng các nút này), nên đọc tới đâu bấm tới đó được.

- **Bản thật (production):** giao diện <https://vnu-trust.vercel.app>, dịch vụ <https://vnu-trust-go.onrender.com>,
  gói hợp đồng `0x9ef94ab3…bb630` trên Movement testnet.
- **Lưu ý phiên bản:** các tính năng mới (dành cho, mốc hộp thư, chứng thư uỷ quyền có chữ ký, thời hạn hiệu lực ở máy
  chủ, chỉ số cấp theo dải liên tục, …) hiện **chỉ có trên nhánh `dev` / bản local**; bản thật (`main`) chưa có cho tới khi
  merge. Bước nào dùng tính năng này thì chỉ luyện/làm ở local.
- **Phiên bản v3 (nhánh `f/v3-*`, chưa lên production):** gói hợp đồng mới trên Movement testnet; quyền gốc là **Hội đồng**
  (tài khoản đa chữ ký `0x1::multisig_account`, trang `/council`, `/root` chuyển hướng sang đó), lô tối đa **1024** văn bằng
  với chỉ số cấp **tuần tự theo dải liên tục**, lý do thu hồi luôn là **mã 0..8**. Một số tên nút dưới đây (nhất là các bước của quyền
  gốc và cấp lô) khác ở v3: đối chiếu `docs/THIET-KE-V3.md` và `docs/API.md`. Địa chỉ gói v3 testnet / production sẽ cập nhật sau
  khi publish (P4/P5); quy trình publish và biến môi trường: `.run/145/p5-env-va-hotfix-main.md`.
- **Bản luyện tập (local):** `make up` → <http://localhost:5173>, gói local `0x4dea68fe…06231`, ví gốc local.
  Luyện ở local trước cho quen: thao tác giống hệt, sai không ảnh hưởng bản thật.

Mọi giao dịch đều do trình duyệt **tự ký và tự gửi**; không có ô "dán mã giao dịch". Mỗi bước có giao dịch hiện liên kết
tới trình duyệt khối (explorer) — nên mở một lần cho hội đồng thấy giao dịch là thật.

---

## 0. Chuẩn bị (một ngày trước và 15 phút trước)

### 0.1 Mỗi vai trò một cửa sổ trình duyệt riêng

Ví nằm trong trình duyệt (két mã hoá ở IndexedDB), **một hồ sơ trình duyệt chỉ giữ một ví**. Dùng 4 hồ sơ Chrome
(hoặc Chrome + Edge + Firefox + một cửa sổ ẩn danh), đặt tên dễ nhận:

| Cửa sổ | Vai trò | Ghi chú |
|---|---|---|
| A | Quản trị gốc (root) → sau đó quản trị viên | Khôi phục từ khoá riêng |
| B | Đơn vị cấp bằng (issuer) | |
| C | Người học (holder) | Nên mở trên điện thoại để quét QR cho đẹp |
| D | Bên xác minh (verifier) | Cửa sổ ẩn danh: chứng minh **không cần tài khoản** vẫn xác minh được |

### 0.2 Đánh thức dịch vụ (bản thật)

Render gói miễn phí ngủ sau 15 phút. **15 phút trước buổi demo** mở <https://vnu-trust-go.onrender.com/api/health>, chờ
thấy `"status":"ok","verifyOnChain":true`. Hoặc chạy cả bộ kiểm sau triển khai:

```bash
cd vnu-trust && WEB_URL=https://vnu-trust.vercel.app GO_URL=https://vnu-trust-go.onrender.com bash deploy/check.sh
# kỳ vọng: "Kết quả: 5 đạt, 0 hỏng"
```

### 0.3 Gas (phí giao dịch)

Ví mới có 0 MOVE. Trên trang **Tài khoản** có ô gas với nút **Nhận token thử nghiệm** (faucet testnet). Faucet hay trả
lỗi quá tải (429) — **tạo sẵn các ví "mới" từ hôm trước và nạp gas sẵn**, lúc demo chỉ cần đăng ký/ký. Số dư thay
đổi theo từng buổi nên không ghi cứng ở đây; trước buổi demo đọc số dư các ví ở bảng 0.5 (chia 10⁸ ra MOVE):

```bash
curl -s https://testnet.movementnetwork.xyz/v1/accounts/<địa chỉ>/balance/0x1::aptos_coin::AptosCoin
```

Đơn vị cấp cần gas cho vài lô cấp; người học hầu như không cần gas (chỉ đăng ký DID); ví thiếu gas thì cấp từ ví `bank`
hoặc faucet trước buổi demo.

### 0.4 Lấy khoá riêng của các ví có sẵn (tự làm trên máy, KHÔNG chiếu lên màn hình)

Khoá dán vào ô **Khoá riêng Ed25519** (ô kiểu mật khẩu). Ô này nhận được cả dạng `0x…`, 64 hex, hay `ed25519-priv-0x…`.

```bash
# Root của gói production (ví deployer). Chỉ đọc trên máy bạn; đừng dán vào chat/tài liệu.
grep private_key ~/.vnu-trust-deployer/.movement/config.yaml

# Root của gói local (bản luyện tập)
cat ~/.vnu-trust-local/key.hex

# Ví đo trên production (admin, issuer, holder…): thay TEN bằng tên ví ở bảng 0.5
python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/.vnu-trust-prod-9ef9/wallets.json')))['TEN']['privateKeyHex'])"
```

### 0.5 Tài khoản demo trên gói production (đã tạo ngày 06/12/2026)

| Vai trò | Tên trong `wallets.json` | Địa chỉ |
|---|---|---|
| Quản trị gốc | (ví deployer) | `0x0ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3` |
| Quản trị viên | `admin` | `0x633bf30e3715a79036c3911956d61f93f3a2cb9bd686fc81695cf97d3b0dd360` |
| Đơn vị cấp "Đơn vị cấp thử nghiệm VNU-Trust (demo)", mã DEMO-01, quyền 25 | `demo-20261205234340-issuer` | `0xa9c2e26e09a252257f69e3cfb17c48bb964d8859e7f450fcb02e75a0e073c0f5` |
| Người học 1 | `demo-20261205234340-holder` | `0xe73be76183af6b80874c01ea6711bd57f57b1a57de536c814eb6855f513a0e1c` |
| Người học 2 | `demo-20261205235150-holder2` | `0x3f1f982df83c318870132ced3578d870ee39eac5f981872292762fe9f1fd552b` |
| Bên xác minh | `demo-20261205235150-verifier` | `0x30ed611177aea28ec635286cfcc22c93a5b80a7331706b2d1fa8afeb3ff2b408` |
| Ví cấp gas | `bank` | `0x216e0960115fa239f64ef8e0b60816accf346224a0ef13b75ace0f74cd19c3e2` |

Các ví `fl-…` và `r…-…` là ví của đợt đo, **không dùng cho demo** (các issuer `r1…r10-…-issuer` còn bị thu hồi quyền
sau đợt đo). Trước buổi demo kiểm lại vai trò (đọc chuỗi, không ghi):

```bash
P=0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630; A=<địa chỉ>
for f in is_active_admin is_active_issuer; do curl -s -X POST https://testnet.movementnetwork.xyz/v1/view \
  -H 'content-type: application/json' -d "{\"function\":\"$P::authority::$f\",\"type_arguments\":[],\"arguments\":[\"$A\"]}"; echo " $f"; done
```

Bản local là gói mới tinh: chỉ có root, mọi admin/issuer/holder phải tạo trong lúc luyện (đúng các bước "mới" ở dưới).

---

## 1. Mở đầu: kiến trúc trong 30 giây (không bấm gì)

Nói ngắn: chuỗi giữ **gốc Merkle của lô** và **dải bit trạng thái** (không có tên người học, không có nội dung); dịch vụ
chỉ là chỉ mục + **hộp thư mù**; người học giữ văn bằng trong **két trên thiết bị**; bên xác minh **tự kiểm trong trình
duyệt**. Sau đó đi theo chuỗi tin cậy: gốc → quản trị viên → đơn vị cấp → người học → bên xác minh.

---

## 2. Quản trị gốc: khôi phục từ khoá riêng (cửa sổ A)

1. Mở `/wallet` → tab **Khôi phục ví**.
2. Ở **Cách khôi phục** chọn **Từ khoá riêng**. Màn hình cảnh báo *"Chỉ nhập khoá riêng trên thiết bị bạn tin tưởng"* —
   nói câu này với hội đồng: khoá chỉ ở trong trình duyệt, máy chủ không bao giờ thấy.
3. Dán khoá vào **Khoá riêng Ed25519**; **Tên hiển thị (không bắt buộc)** ghi "Quản trị gốc ĐHQGHN"; đặt
   **Mật khẩu mới cho ví** (và ô nhập lại).
4. Bấm **Khôi phục ví** → thấy **Ví đang mở** → **Vào khu vực làm việc**.
5. Mở trang **Tài khoản**: thấy hoa văn danh tính, DID, vai trò lấy **từ chuỗi**. Nếu báo *"Quản trị gốc chưa có DID trên
   chuỗi"* thì bấm **Ký và đăng ký DID** (ví gốc có sẵn gas) → **Đã đăng ký DID**.
6. Mở `/root` (trang **Quản trị gốc**): dòng *Quản trị gốc hiện tại* khớp địa chỉ ví đang mở.

> Điểm nhấn: không có tài khoản/mật khẩu nào trên máy chủ. "Đăng nhập" = ký một chuỗi thử thách bằng khoá trong ví.

---

## 3. Quản trị viên

### 3a. Tạo quản trị viên mới (cần một ví mới đã có DID)

Ở cửa sổ khác (ví dụ B, trước khi dùng làm issuer) tạo ví mới theo **mục 7.1**, chép **địa chỉ ví** ở trang Tài khoản.
Quay lại cửa sổ A (root), trang `/root`:

1. Mục **Cấp quyền quản trị viên** → điền **Địa chỉ ví** → **Ký và cấp quyền quản trị viên**.
   Điều kiện giao diện kiểm trước: ví *đã đăng ký DID và DID còn hoạt động*, *không đang là đơn vị cấp bằng*.
2. Thấy **Đã cấp quyền quản trị viên** kèm liên kết giao dịch; danh sách quản trị viên có địa chỉ mới (cột *Trên chuỗi*).
3. Bên ví vừa được cấp: tải lại trang → menu có **Quản trị**, trang Tài khoản ghi **Quản trị viên đang hoạt động**.

### 3b. Dùng quản trị viên có sẵn

Cửa sổ A: **Khoá ví** (góc trên) → `/wallet` → **Khôi phục ví** → **Từ khoá riêng** → dán khoá của `admin` (mục 0.4)
→ đặt **Mật khẩu mới cho ví** → **Khôi phục ví**. Mở `/admin`, các tab: **Tổng quan · Đơn vị cấp bằng · Danh tính · Văn bằng · Nhật ký và truy vết**.

> Muốn giữ cả root lẫn admin trên màn hình thì dùng thêm một hồ sơ trình duyệt thay vì khoá/mở lại.

---

## 4. Đơn vị cấp bằng (issuer)

### 4a. Phê duyệt đơn vị cấp mới (quản trị viên, cửa sổ A)

Ví issuer mới: tạo ở cửa sổ B theo **mục 7.1** (tên hiển thị kiểu "Trường ĐH Công nghệ"), chép địa chỉ.

1. Cửa sổ A (admin) → `/admin` → tab **Đơn vị cấp bằng** → mục **Phê duyệt đơn vị cấp bằng**.
2. **Địa chỉ ví đơn vị** → dán địa chỉ; tích loại văn bằng được cấp (**Bằng cử nhân**, **Bằng thạc sĩ**, **Bảng điểm**,
   **Chứng chỉ ngắn hạn**; tích **Chứng chỉ uỷ quyền** nếu muốn đơn vị này uỷ quyền tiếp). Dòng *Quyền hiện tại:* đổi theo.
2b. Điền **Tên đơn vị** (bắt buộc) và **Mã** (tuỳ chọn). Khi **Ký và phê duyệt**, giao diện dựng chứng thư uỷ quyền VC 2.0
   có chữ ký của quản trị viên (khoá nhúng dạng `did:key`, tự chứng thực), ghim lên IPFS, rồi neo CID + băm lên chuỗi qua
   `approve_issuer`.
3. Chọn **Hạn uỷ quyền** → **Ký và phê duyệt** → **Đã phê duyệt đơn vị cấp bằng**.
4. Cửa sổ B tải lại: menu có trang đơn vị cấp (`/issuer`).

Thao tác thêm ở tab **Đơn vị cấp bằng** (tuỳ thời gian): **Đổi trạng thái của &lt;tên&gt;** (tạm ngưng đơn vị →
*Đã tạm ngưng đơn vị*), **Gia hạn của &lt;tên&gt;** → **Hạn mới** → **Ký và gia hạn**.

### 4b. Dùng đơn vị cấp có sẵn

Cửa sổ B → **Khôi phục ví** → **Từ khoá riêng** → khoá của `demo-20261205234340-issuer` (mục 0.4) → **Khôi phục ví**. Mở `/issuer`: tab
**Cấp văn bằng mới · Văn bằng đã cấp · Uỷ quyền**, thẻ số liệu *Còn hiệu lực / Tạm ngưng / Đã thu hồi / Tổng đã cấp*.

### 4c. (Tuỳ chọn) Uỷ quyền cho đơn vị con

Đơn vị có quyền **Chứng chỉ uỷ quyền**: tab **Uỷ quyền** → **Địa chỉ ví đơn vị được uỷ quyền** → tích loại văn bằng (chỉ
trong phạm vi của mình) → **Ký và uỷ quyền** → **Đã uỷ quyền**. Nói: uỷ quyền tối đa hai cấp, con không vượt quyền cha.

---

## 5. Người học (holder)

### 5a. Người học mới

Cửa sổ C (nên dùng điện thoại): tạo ví theo **mục 7.1** với tên người học. Ở trang **Tài khoản** chép **địa chỉ ví** và
**DID** (`did:vnu:0x…`) — gửi cho issuer (dán qua Zalo/ghi chú; khi luyện thì chép tay).

### 5b. Người học có sẵn

Cửa sổ C → **Khôi phục ví** → **Từ khoá riêng** → khoá của `demo-20261205234340-holder` → **Khôi phục ví**. Két trên thiết bị mới sẽ **trống**
(két nằm ở thiết bị cũ) — đó là điểm để nói về **sao lưu**: khôi phục két bằng tệp sao lưu (mục 5d) hoặc chờ văn bằng mới
qua hộp thư. Trong demo, cấp thêm một văn bằng mới cho người học này ở bước 6.

---

## 6. Cấp văn bằng (issuer, cửa sổ B)

1. `/issuer` → tab **Cấp văn bằng mới** → chọn loại văn bằng (ví dụ *Bằng cử nhân*).
2. Khối **Người nhận 1**: **Địa chỉ ví người nhận**, **DID người nhận** (phải kết thúc bằng địa chỉ ví), **Họ và tên**,
   và các trường của loại văn bằng (bằng cử nhân: **Ngày sinh**, **Mã sinh viên**, **Ngành**, **Khoa hoặc trường**;
   bảng điểm: **Mã sinh viên**, **Điểm trung bình**, **Tổng số tín chỉ**; chứng chỉ ngắn hạn: **Tên chứng chỉ**, **Kết quả**).
3. Cấp **theo lô**: **Thêm người nhận** → điền người nhận 2 (người học mới + người học cũ). Nút đổi thành
   **Ký và cấp 2 văn bằng**.
4. Bấm → **Đã cấp 2 văn bằng**, có liên kết giao dịch `anchor_batch`. Nói: *một giao dịch neo một gốc Merkle cho cả lô*;
   mở explorer cho thấy giao dịch chỉ có gốc 32 byte và dải chỉ số (`start`, `count`; v3: tối đa 1024 văn bằng một lô), **không có tên, không có nội dung**.

Ca âm nên diễn (30 giây): bỏ trống **Ngành** → nút ký tắt và ghi *"Còn trường bắt buộc chưa điền"*; dán DID không khớp địa
chỉ → *"DID người nhận phải kết thúc bằng địa chỉ…"*. Giao diện chặn **trước khi ký**, không tốn gas.

---

## 7. Người học nhận văn bằng, sao lưu, chia sẻ (cửa sổ C)

### 7.1 (Dùng chung) Tạo ví mới + đăng ký DID

1. `/wallet` → tab **Tạo ví mới** → **Tên hiển thị**, **Mật khẩu ví**, **Nhập lại mật khẩu** → **Tạo ví**.
2. **Bấm để hiện 12 từ** → chép lại → **Tôi đã chép xong** → điền lại các từ được hỏi → **Xác nhận và vào hệ thống**.
   Nói: 12 từ là thứ duy nhất đăng nhập được ở máy khác; mật khẩu chỉ mở ví trên máy này.
3. Trang **Tài khoản** → ô gas → **Nhận token thử nghiệm** (đã làm sẵn từ hôm trước nếu faucet chậm).
4. **Ký và đăng ký DID** → **Đã đăng ký DID**.

### 7.2 Nhận văn bằng qua hộp thư mù

1. `/holder` (**Văn bằng của tôi**) → mục **Hộp thư nhận văn bằng** → **Kiểm tra hộp thư ngay**.
2. Thấy văn bằng vào **Két văn bằng trên thiết bị** (*"N văn bằng trong két"*), mỗi văn bằng có **Hoa văn đối chiếu** và
   trạng thái đọc từ chuỗi.
3. Ví khôi phục (thiết bị mới) quét hộp thư từ mốc theo tháng (`GET /api/inbox/marks`) thay vì từ đầu; nếu lấy mốc lỗi
   thì quét từ đầu.
4. Nói: máy chủ chỉ giữ **phong bì mã hoá** gắn **thẻ mù** — không biết phong bì nào của ai; ví tự nhận ra phong bì của
   mình, giải mã, tự kiểm với gốc trên chuỗi, rồi xác nhận để máy chủ xoá phong bì.

### 7.3 Sao lưu

**Tải tệp sao lưu văn bằng** → *"Đã tải tệp sao lưu văn bằng. Hãy cất tệp này ở nơi an toàn."* (tệp đã mã hoá).

### 7.4 Chia sẻ có hạn

1. Tab **Chia sẻ** → tích **Chọn để chia sẻ** ở 1–2 văn bằng → **Tạo liên kết chia sẻ**.
1b. Tuỳ chọn: ô **Dành cho (DID hoặc tên bên xác minh, tuỳ chọn)** và mã dùng một lần.
2. Hiện **Liên kết chia sẻ** + **Mã QR của liên kết chia sẻ**. Khoá giải mã nằm sau dấu `#k=` — phần này **không bao giờ
   gửi lên máy chủ**.
3. Mục **Liên kết đã chia sẻ**: có **Thu hồi liên kết** (dùng ở bước 9).

---

## 8. Bên xác minh (cửa sổ D, ẩn danh — không cần tài khoản)

1. Quét QR bằng điện thoại, hoặc mở `/verify` (**Xác minh văn bằng**) → dán liên kết → **Xác minh**
   (hoặc **Quét mã QR**).
2. Kết quả ba nhóm: **Đúng đơn vị cấp**, **Toàn vẹn dữ liệu**, **Hiệu lực văn bằng** → tiêu đề **Văn bằng thật**.
   Bung từng nhóm cho thấy các phép kiểm (chữ ký người trình bày, gốc Merkle trên chuỗi, bit trạng thái…).
3. Nói: *"Trình duyệt của bạn đã tự kiểm chữ ký, cây Merkle và hỏi thẳng chuỗi"* — máy chủ không quyết định kết quả.
   Ô **Gửi bản trình bày lên máy chủ để lấy báo cáo tham khảo** mặc định **tắt**.
2b. Hai phép tham khảo: **dành cho** (liên kết ghi bên được nhận) và **mã dùng một lần**. Mở lại cùng liên kết trên cùng
   thiết bị → báo "đã được xác minh trên thiết bị này". Nói rõ: các phép này chỉ để tham khảo, **không ngăn được việc
   chuyển tiếp** liên kết.
2c. Phép **Văn bằng trong thời hạn hiệu lực** (kiểm `validFrom`/`validUntil` của từng văn bằng).

**Bên xác minh có tài khoản** (tuỳ chọn): đăng nhập một ví bất kỳ (mục 7.1, không cần vai trò) → xác minh với ô trên
**bật** → trang **Lịch sử xác minh của tôi** (`/verifier`) có bản ghi mới.

---

## 8b. Bộ liên kết mẫu (chuẩn bị sẵn cho buổi demo)

`eval/live/demo-links.mjs` dựng sẵn các liên kết chia sẻ mẫu để mở nhanh khi demo.

- Mặc định **chạy khô** (chỉ in kế hoạch, không gửi gì). Thêm `--go` mới chạy thật: tối đa 3 giao dịch, ký bằng ví
  `demo-20261205234340-issuer`.
- Idempotent: trạng thái ở `.run/demo-links/state.json`, chạy lại không cấp trùng.
- Kết quả: mở `.run/demo-links/index.html` để bấm từng liên kết.
- Liên kết sống tối đa 7 ngày → **làm mới vào sáng hôm demo**.

---

## 9. Thu hồi, tạm ngưng, cấp lại — và xác minh lại

1. Issuer (cửa sổ B) → tab **Văn bằng đã cấp** → ở một văn bằng bấm **Đổi trạng thái** → nhập **Lý do** →
   **Ký và tạm ngưng** (*Đã tạm ngưng văn bằng*) hoặc **Ký và thu hồi** (*Đã thu hồi văn bằng*).
2. Cửa sổ D: bấm **Xác minh** lại cùng liên kết → nhóm **Hiệu lực văn bằng** không còn đạt. Nói: chỉ một **bit** trên chuỗi
   đổi; bên xác minh đọc **cả dải bit** nên chuỗi không biết đang kiểm văn bằng nào.
3. (Tuỳ chọn) **Cấp lại**: **Cấp lại** → **Ký và cấp lại** → *Đã cấp lại văn bằng* (giao dịch nguyên tử: văn bằng cũ thu
   hồi, văn bằng mới thay thế).
4. Người học thu hồi liên kết (cửa sổ C, **Thu hồi liên kết**) → cửa sổ D mở lại liên kết → báo liên kết không dùng được.

### Quản trị viên xử lý sự cố (cửa sổ A, tuỳ thời gian)

- Tab **Văn bằng** → **Mã văn bằng** → **Tra văn bằng** → xem *Gốc Merkle*, *Giao dịch neo gốc*, *Chỉ số trạng thái*;
  thu hồi với lý do bắt buộc (**Ký và thu hồi**; v3: chọn mã lý do 0..8; quản trị viên chỉ tạm ngưng / kích hoạt lại văn bằng của đơn vị
  khác, thu hồi là việc của đơn vị cấp, cấp trên hoặc Hội đồng).
- Cả lô: admin thường chỉ có **tạm ngưng cả lô**; **thu hồi cả lô** chỉ quản trị gốc (v3: Hội đồng, giao dịch thực thi multisig), phải **gõ lại 8 ký tự đầu của gốc** →
  **Ký và thu hồi cả lô** (một giao dịch duy nhất).
- Tab **Danh tính** → **Kiểm duyệt DID** → **Tra DID** → **Ký và khoá DID** / **Ký và thu hồi DID** (thu hồi là vĩnh viễn).
- Tab **Nhật ký và truy vết**: nhật ký chuỗi băm — mỗi hàng băm cả hàng trước, sửa một hàng là lộ.

---

## 10. Câu hỏi hay gặp — chỗ để bấm minh hoạ

| Câu hỏi | Minh hoạ |
|---|---|
| Mất máy thì sao? | Cửa sổ mới → **Khôi phục ví** → **Bằng 12 từ** → **Kiểm tra cụm từ** → **Khôi phục và đăng nhập**; két lấy lại bằng **Từ tệp sao lưu** |
| Máy chủ sập thì xác minh được không? | Phần kiểm ở trình duyệt + chuỗi; báo cáo máy chủ chỉ tham khảo |
| Chuỗi không trả lời? | Kết luận **Chưa xác minh được đầy đủ với chuỗi** — không bao giờ tính là đạt |
| Có ai giữ khoá hộ không? | Không: khoá chỉ trong trình duyệt (mã hoá AES-256-GCM, PBKDF2 600.000 vòng) |
| Lộ khoá? | Trang **Tài khoản** → **Khoá khẩn cấp** (**Ký và khoá DID của tôi**); mở lại bằng **Ký và mở khoá DID** |

---

## 11. KHÔNG làm trên bản thật

- **Chuyển quyền quản trị gốc** (trang `/root`; v3: trang `/council`, đề cử bằng đề xuất multisig → người được đề cử **Ký nhận quyền quản trị gốc** ở trang Tài khoản):
  chỉ luyện trên **bản local**. Trên production làm nhầm là mất quyền gốc.
- **Thu hồi DID** của các ví trong bảng 0.5 (vĩnh viễn, mất tài khoản demo).
- **Thu hồi cả lô** trên các lô của đợt đo ngày 04/12 (số liệu khoá luận lấy từ đó).
- **Thu hồi lại mẫu đã thu hồi** của bộ liên kết mẫu (mục 8b); và **đừng chạy `eval/live/reapprove-names.mjs --go`**
  (đổi chứng thư phê duyệt trên bản thật cần revoke + approve, công khai, không lùi được).

Sau buổi luyện ở local: `make down` (giữ dữ liệu) — hoặc dựng lại sạch như lúc tạo gói local (xem `~/.vnu-trust-local/README.md`).
/u