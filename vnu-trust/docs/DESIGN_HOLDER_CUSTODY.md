# Thiết kế: holder tự giữ văn bằng (mô hình "hộp thư")

> **Ghi chú 05/12/2026:** backend TypeScript và `scripts/parity.mjs` nhắc trong tài liệu này đã gỡ; hệ thống chỉ còn backend Go
> (`backend-go/`), các bộ kiểm ở `tests/api/`. Phần thân giữ nguyên làm đặc tả gốc.

> **Ghi chú v3 (23/12/2026):** thiết kế hộp thư mù giữ nguyên ở v3. Chỗ khác: lô tối đa 1024 văn bằng (tải phong bì theo phần ≤ 128 qua
> `POST /issuer/batches/{root}/items`), chỉ số cấp tuần tự theo dải liên tục, không còn nhắc `get_verify_bundle` (nay `get_verify_bundle_multi`). Hợp đồng API hiện hành: `API.md`.

> **Trạng thái (26/11/2026):** **ĐÃ TRIỂN KHAI** GĐ1–GĐ5 (phụ lục B–E); tiết lộ chọn lọc (A5) làm sau, 12/12/2026. Bằng chứng: `./scripts/test.sh` TẤT CẢ
> ĐẠT (parity 266/266, tx-binding 495/495), đột biến frontend + backend đều bị bắt. Nhật ký chi tiết: `DECISION_LOG.md` vòng 58–59.
> **Chưa áp lược đồ mới lên CSDL dev/Neon** (DROP cột `holder_*` làm mất liên kết dữ liệu cũ — chờ người dùng quyết). Không đổi hợp đồng.
> Phần thân dưới đây là bản thiết kế gốc; chỗ nào đã đổi khi làm (scan trả `tag`, trần 20 VC, A7 thu hẹp thành đối soát) ghi ở phụ lục.

## 1. Bối cảnh

Từ đợt P3 (quyết định #21) nội dung văn bằng đã được mã hoá đầu-cuối: issuer niêm phong
bằng AES-256-GCM và bọc khoá nội dung cho holder và issuer (X25519 + HKDF-SHA256). Máy chủ
**không đọc được** nội dung. Tuy vậy máy chủ vẫn là **nơi lưu duy nhất**:

| Dữ liệu | Nơi lưu hiện nay | Bằng chứng |
|---|---|---|
| Phong bì văn bằng (bản mã) | bảng `vc_envelopes`, vĩnh viễn | `db/schema.sql:213`, `frontend/src/lib/vcStore.ts:1-8` |
| Bản sao trong ví holder | **không có**. Mỗi lần xem là tải phong bì từ máy chủ | `vcStore.ts` `loadEnvelope` (chỉ đệm trong RAM) |
| Bản trình bày khi chia sẻ | bản mã **ghim lên IPFS**, không xoá được | `vcStore.ts` `sealPresentation` → `POST /ipfs/pin` |
| Thông tin cá nhân | `entities.label`, `entities.email` (rõ) | `db/schema.sql:26-35` |
| Kết quả xác minh | 7 bước chạy **trên máy chủ** | quyết định #13, #21 |

## 2. Vấn đề cần giải quyết

| # | Vấn đề | Hậu quả |
|---|---|---|
| P1 | Máy chủ giữ bản mã **duy nhất** | Xoá `vc_envelopes` (do sự cố, vận hành sai, kẻ xâm nhập) thì mọi holder **mất nội dung văn bằng**, chỉ còn đường issuer cấp lại |
| P2 | Holder không thật sự "sở hữu" văn bằng | Muốn xem hay chia sẻ đều phải có máy chủ còn sống và còn hợp tác. Trái tinh thần SSI |
| P3 | Bản trình bày nằm trên IPFS vĩnh viễn | Không thực hiện được quyền xoá dữ liệu cá nhân; khoá trong `#k=` lộ (lịch sử trình duyệt, ảnh chụp QR) thì bản mã đọc được mãi mãi |
| P4 | Người xác minh tin kết quả do máy chủ tính | Máy chủ bị chiếm có thể trả `overallValid: true` cho văn bằng giả |
| P5 | Máy chủ giữ thông tin cá nhân không cần thiết | `email`, `label` lộ khi CSDL bị lộ |

**Không phải vấn đề:** người ngoài biết CID hay chiếm được bản mã thì vẫn **không đọc được**
nội dung (thiếu khoá riêng của holder hoặc issuer). Rủi ro của bản mã công khai nằm ở tính
vĩnh viễn (P3), siêu dữ liệu (`recipients[].kid` lộ địa chỉ ví) và nguy cơ khoá lộ về sau.
Vì vậy thiết kế này **không** đưa phong bì văn bằng lên IPFS công khai.

## 3. Mục tiêu và ngoài phạm vi

**Mục tiêu**

- G1. Holder giữ bản văn bằng của mình trên thiết bị, xem được khi máy chủ không phản hồi.
- G2. Máy chủ chỉ là **bưu điện**: giữ phong bì tới khi holder nhận, rồi xoá (trừ khi holder chọn giữ hộ).
- G3. Holder tự sao lưu và khôi phục được, chỉ bằng 12 từ + một tệp, không cần máy chủ.
- G4. Bản trình bày có hạn và **xoá thật** khi hết hạn hoặc khi holder thu hồi.
- G5. Người xác minh tự kiểm với fullnode, không phải tin máy chủ.
- G6. Máy chủ chỉ giữ dữ liệu tối thiểu để vận hành.

**Ngoài phạm vi**

- Tiết lộ chọn lọc: không thuộc đợt này; đã làm riêng 12/12/2026, xem phụ lục A, mục A5.
- Đổi hợp đồng: không cần. Chuỗi vẫn chỉ có gốc Merkle và bitstring trạng thái.
- Kho dữ liệu cá nhân bên ngoài (Solid pod, Google Drive…): để sau, đã có tệp sao lưu thay thế.

## 4. Kiến trúc đề xuất

```
          (1) cấp lô: phong bì mã hoá cho holder + issuer
Issuer ─────────────────────────────────────────────►  HỘP THƯ (máy chủ)
                                                         vc_envelopes
                                                         + delivered_at, purge_after
                                                              │
                         (2) tải phong bì chưa nhận            │
Holder (ví) ◄──────────────────────────────────────────────────┘
   │ (3) giải mã + tự kiểm (contentHash, Merkle, gốc trên chuỗi)
   │ (4) cất vào KÉT (IndexedDB, mã hoá bằng khoá dẫn từ ví)
   │ (5) ký "đã nhận" ──────────────────────────────►  máy chủ đặt delivered_at;
   │                                                   xoá sau N ngày nếu holder không chọn giữ hộ
   │ (6) xuất TỆP SAO LƯU két (.vnuvault) → holder tự cất
   │
   │ (7) chia sẻ: VP mã hoá, khoá trong #k=
   └──────────────────────────────────────────────►  KHO CHIA SẺ CÓ HẠN (thay IPFS)
                                                         share_blobs: xoá khi hết hạn / thu hồi
Người xác minh (trình duyệt)
   (8) giải mã VP → TỰ KIỂM với fullnode: chữ ký holder, chữ ký issuer, Merkle → get_root,
       bit trạng thái, quyền issuer, DID. Báo cáo của máy chủ chỉ để tham khảo.
```

## 5. Thiết kế chi tiết

### 5.1 Két trong ví (G1)

- **Kho:** IndexedDB riêng `vnu-trust-vault`, khoá chính `address + vcId`. Tách khỏi kho keystore
  (`wallet.ts`) và kho phiên (`session.ts`).
- **Nội dung mỗi bản ghi:** `{ vcId, envelope, meta }`, trong đó `meta` = `{ issuerAddress, issuerDid,
  vcType, issuedAt, expiresAt, statusIndex, merkleRoot, merkleProof, contentHash, proofValue,
  anchorTxHash }`. Giữ **nguyên phong bì** (đã mã hoá cho holder) thay vì bản rõ: không cần thêm
  sơ đồ mã hoá cho nội dung, và hàm `openCredential` dùng lại được.
- **Mã hoá cả bản ghi:** `meta` cũng là dữ liệu nhạy cảm (ai cấp, loại gì, khi nào), nên cả
  bản ghi được mã hoá AES-256-GCM bằng
  `vaultKey = HKDF-SHA256(privateKey, salt = address, info = "vnu-trust/vault/v1")`,
  AAD = `address || vcId`. Không thêm mật khẩu: ví đang mở thì két đọc được, ví khoá thì không.
- **Tự kiểm khi cất:** chạy đúng `checkCredential` + `verifyProof` như `openCredential` hiện nay,
  **cộng thêm** `get_root(merkleRoot)` trên fullnode (gốc phải tồn tại và đúng issuer). Hỏng thì
  không cất, không ký "đã nhận".
- **Xem văn bằng:** đọc két trước. Trạng thái hiệu lực vẫn hỏi chuỗi (bitstring), không đệm.

### 5.2 Hộp thư (G2)

**Lược đồ** (thêm cột, không phá dữ liệu cũ):

```sql
ALTER TABLE vc_envelopes ADD COLUMN IF NOT EXISTS delivered_at  TIMESTAMPTZ;
ALTER TABLE vc_envelopes ADD COLUMN IF NOT EXISTS purge_after   TIMESTAMPTZ;
ALTER TABLE entities     ADD COLUMN IF NOT EXISTS keep_escrow   BOOLEAN NOT NULL DEFAULT TRUE;
```

**Tuyến mới** (làm giống hệt ở hai backend, cùng thứ tự kiểm, cùng mã lỗi; thêm vào `parity.mjs`):

| Tuyến | Việc |
|---|---|
| `GET /api/holder/inbox` | danh sách vcId có phong bì **chưa nhận** của holder đang đăng nhập |
| `POST /api/holder/inbox/{vcId}/ack` | thân `{ contentHash, signature }`. Chữ ký Ed25519 trên chuỗi tất định `VNU-Trust xac nhan nhan van bang\nvcId: <id>\ncontentHash: <hash>`. Máy chủ kiểm chữ ký bằng khoá công khai trong `entities`, kiểm `contentHash` khớp `credentials`, rồi đặt `delivered_at = now()`, `purge_after = now() + RETENTION` (nếu `keep_escrow = false`) |
| `PUT /api/holder/escrow` | thân `{ keep: boolean, signature }`, holder bật/tắt giữ hộ. Tắt thì mọi phong bì đã nhận được đặt `purge_after` |

- Chuỗi ký "đã nhận" trở thành **bất biến thứ tư** phải giống nhau ở ba nơi (xem quyết định #5).
- **Dọn:** tiến trình định kỳ (đã có `purgeTimer` ở `backend/src/server.ts:24`; bên Go cần thêm tương
  đương) xoá hàng `vc_envelopes` có `purge_after < now()`. Hàng `credentials` (siêu dữ liệu) giữ nguyên.
- **`RETENTION`** đọc từ cấu hình, mặc định 30 ngày: đủ để holder kịp sao lưu sau khi nhận.
- **Mặc định `keep_escrow = TRUE`** trong giai đoạn chuyển đổi, để không ai mất văn bằng vì chưa
  quen sao lưu. Holder chủ động tắt. Có thể đổi mặc định khi két và sao lưu đã ổn định (câu hỏi mở Q1).

### 5.3 Sao lưu và khôi phục (G3)

- **Tệp `.vnuvault`:** `{ v: 1, address, createdAt, iv, ct }`, `ct` = AES-256-GCM của toàn bộ két,
  khoá `HKDF-SHA256(privateKey, salt = address, info = "vnu-trust/vault-backup/v1")`.
  Không mật khẩu riêng: ai có 12 từ thì dẫn ra được khoá. Tệp lọt ra ngoài mà không có 12 từ thì vô dụng.
- **Khôi phục trên máy mới:** nhập 12 từ (đã có, `mnemonic.ts`) → nhập tệp → ví giải mã, kiểm lại từng
  văn bằng như 5.1 → cất vào két.
- **Nhắc sao lưu:** mở rộng `backup.ts` (P4.3) thêm trạng thái `vaultAt`. Có văn bằng mới chưa nằm trong
  bản sao lưu gần nhất thì nhắc.
- **Chuyển máy trực tiếp qua QR:** để giai đoạn sau, cần kênh mã hoá giữa hai thiết bị.

### 5.4 Kho chia sẻ có hạn (G4)

- Bảng mới `share_blobs(token PK, blob JSONB, expires_at, created_at)`. Thay `POST /ipfs/pin` trong
  `sealPresentation` bằng gửi blob kèm yêu cầu tạo bản trình bày.
- Hết hạn hoặc holder thu hồi (`DELETE /holder/shares/{token}`, đã có) thì **xoá hàng blob**, tuyến đọc trả 410.
- `GET /api/ipfs/{cid}` chỉ còn phục vụ DID Document (công khai theo thiết kế).
- Bản trình bày đã ghim IPFS trước đây: không xoá được. Ghi rõ trong tài liệu và báo cáo.

### 5.5 Xác minh trong trình duyệt người xác minh (G5)

Trình duyệt người xác minh đã giải mã VP (fragment `#k=`). Bổ sung tự kiểm trực tiếp với fullnode
bằng `chain.ts` (`view`, không cần SDK):

1. Chữ ký holder trên VP (khoá công khai từ DID Document của holder, đối chiếu băm document trên chuỗi).
2. Chữ ký issuer trên VC (`proofValue`), khoá từ DID Document của issuer.
3. `contentHash` → lá → `merkleProof` → gốc; `vc_anchor::get_root(gốc)` tồn tại, đúng issuer, chưa bị thu hồi.
4. `status_list::get_status_list(issuer, 0/1)`: bit thu hồi và tạm ngưng tại `statusIndex`.
5. Quyền issuer với loại văn bằng (`authority`), DID issuer và holder ACTIVE.
6. Hạn (`validUntil` trong nội dung).

Kết quả hiển thị là của **trình duyệt**. Báo cáo 7 bước của máy chủ hiện cạnh bên, lệch thì cảnh báo.
Logic kiểm nằm ở một mô-đun dùng chung (đề xuất `frontend/src/lib/verify.ts`). Bộ parity cần đối chiếu
kết quả mô-đun này với hai backend trên cùng bộ ca, gồm cả ca bị sửa của `tamper-check.mjs`.

### 5.6 Tối thiểu hoá dữ liệu máy chủ (G6)

- `entities` chỉ bắt buộc `address`, `public_key_hex`, `did`, `role`. `label` thành tuỳ chọn; `email`
  (đã nullable) không thu thập từ giao diện holder.
- Tên hiển thị của holder nằm trong ví, và chỉ xuất hiện khi holder trình bày văn bằng.
- **Còn lại có chủ đích:** `credentials` vẫn giữ `holder_did`, `issuer_did`, loại, ngày để issuer quản lý
  và thu hồi. Về lâu dài phần này thuộc hệ thống của đơn vị cấp (câu hỏi mở Q3).

### 5.7 Phía issuer

Issuer vẫn là người nhận thứ hai trong phong bì. Hai lựa chọn (câu hỏi mở Q2):

- (a) Issuer có két riêng, dùng đúng cơ chế 5.1 và 5.3; máy chủ xoá phong bì khi **cả hai** đã nhận
  (hoặc holder đã nhận và issuer tắt giữ hộ).
- (b) Đơn vị cấp lưu bản của mình trong hệ thống nội bộ (sổ gốc văn bằng); máy chủ chỉ chờ holder nhận.

## 6. Các luồng

| Tình huống | Luồng |
|---|---|
| Cấp | Không đổi tới bước ghi chỉ mục. `vc_envelopes` mới có `delivered_at = NULL` |
| Holder đăng nhập | Ví gọi `/holder/inbox` → tải từng phong bì → kiểm (5.1) → cất két → ký ack → nhắc sao lưu nếu có văn bằng mới |
| Xem | Đọc két; trạng thái hỏi chuỗi. Máy chủ tắt: vẫn xem được nội dung, trạng thái hỏi thẳng fullnode |
| Chia sẻ | Như hiện nay, nhưng blob vào `share_blobs` có hạn thay vì IPFS |
| Đổi máy | 12 từ + `.vnuvault`. Thiếu tệp nhưng máy chủ còn giữ hộ thì tải lại từ hộp thư |
| Mất máy, không sao lưu, đã tắt giữ hộ | Mất nội dung. Issuer cấp lại (`vc_anchor::reissue`, đã có) sang ví mới |

## 7. Mô hình đe doạ: trước và sau

| Kẻ tấn công chiếm máy chủ | Hiện nay | Sau thiết kế |
|---|---|---|
| Đọc nội dung văn bằng | Không | Không |
| Xoá văn bằng của holder | **Có, toàn bộ** | Chỉ phong bì chưa nhận; bản trong két + tệp sao lưu còn nguyên |
| Đọc lại bản trình bày cũ khi có khoá | Mãi mãi (IPFS) | Chỉ trong hạn chia sẻ |
| Làm người xác minh tin văn bằng giả | **Có** (sửa báo cáo 7 bước) | Không: trình duyệt tự kiểm với fullnode |
| Lộ email, tên | Có | Gần như không còn để lộ |
| Lộ siêu dữ liệu cấp (ai, loại, khi nào) | Có | **Vẫn có** (5.6, Q3) |
| Sửa mã giao diện để đánh cắp khoá | Có | **Vẫn có**. Cần biện pháp riêng: build tái lập được, công bố băm, phục vụ tĩnh (phụ lục A, mục A9) |
| Tắt máy chủ | Không xem, không chia sẻ, không xác minh | Xem được; xác minh được nếu có VP; chia sẻ mới cần máy chủ hoặc kênh khác |

## 8. Tương thích và chuyển đổi

- **Hợp đồng:** không đổi. Bất biến #5 (tuần tự hoá, SHA3-256, chuỗi đăng nhập) không đổi.
- **Quyết định #21:** mở rộng thành "máy chủ giữ bản mã **tạm thời**; bản lâu dài nằm trong ví holder".
- **Dữ liệu cũ:** mọi `vc_envelopes` hiện có coi như chưa nhận. Holder đăng nhập lần đầu sau nâng cấp
  thì ví tự kéo về két. `keep_escrow` mặc định TRUE nên không ai mất gì trong giai đoạn chuyển.
- **`VERIFY_ONCHAIN=false`:** bước `get_root` khi cất két và mô-đun 5.5 phải theo cùng cờ (bài học #6):
  ở chế độ này dùng chỉ mục CSDL và **ghi rõ nguồn** là `db-index`, không nói là `chain`.

## 9. Phạm vi sửa và giai đoạn

| GĐ | Nội dung | Nơi sửa | Máy chủ đổi? |
|---|---|---|---|
| 1 | Két + tệp sao lưu + nhắc sao lưu | `frontend/src/lib/vault.ts` (mới), `vcStore.ts`, `backup.ts`, `pages/Holder.tsx`, `pages/Account.tsx` | Không |
| 2 | Hộp thư: inbox, ack, giữ hộ, dọn | `db/schema.sql`; TS `routes/holder.routes.ts`, `services/vc.service.ts`, `server.ts`; Go `handlers/router.go`, `handlers/credential.go`, tiến trình dọn; `scripts/parity.mjs` | Có, cả hai |
| 3 | Kho chia sẻ có hạn | `db/schema.sql`, `vcStore.ts` `sealPresentation`/`openPresentation`, tuyến chia sẻ hai backend, `parity.mjs` | Có, cả hai |
| 4 | Xác minh trong trình duyệt | `frontend/src/lib/verify.ts` (mới), trang xác minh, `parity.mjs` (đối chiếu ba nơi) | Không |
| 5 | Tối thiểu hoá `entities` | biểu mẫu tạo ví, `entities` (bỏ bắt buộc `label`) | Nhỏ, cả hai |

GĐ 1 và 4 độc lập với máy chủ, nên làm trước được và lợi ích thấy ngay.

## 10. Kiểm thử và tiêu chí xong

- **Két** (`frontend/tests/vault-check.ts`, mới): cất rồi đọc khớp; sai AAD hoặc sai địa chỉ thì không
  mở được; sao lưu rồi khôi phục trên "máy mới" (IndexedDB giả) bằng 12 từ khớp từng văn bằng; tệp bị sửa
  1 byte thì bị từ chối; phong bì có Merkle sai thì không cất, không ack.
- **Hộp thư:** ack sai chữ ký → 401/400 (cùng mã ở hai backend); ack đúng → `delivered_at` đặt; dọn chỉ xoá
  hàng quá `purge_after`; holder khác không thấy inbox của nhau. Đột biến: gỡ kiểm chữ ký ack thì test đỏ.
- **Chia sẻ có hạn:** quá hạn hoặc thu hồi thì blob **không còn trong CSDL** (kiểm bằng truy vấn, không chỉ mã 410).
- **Xác minh trình duyệt:** chạy trên toàn bộ ca của `tamper-check.mjs` và `full-flow.mjs` mục 5b; kết
  quả trùng hai backend; máy chủ giả trả `overallValid: true` cho văn bằng bị sửa thì trình duyệt vẫn báo đỏ.
- `./scripts/test.sh` in `TẤT CẢ ĐẠT`.

## 11. Câu hỏi mở cho người dùng

- **Q1.** Mặc định giữ hộ (`keep_escrow`) là bật hay tắt sau giai đoạn chuyển đổi? `RETENTION` bao nhiêu ngày?
- **Q2.** Phía issuer theo (a) két riêng hay (b) hệ thống nội bộ của đơn vị?
- **Q3.** Có muốn tiến xa hơn: bỏ `holder_did` khỏi `credentials` (máy chủ không biết ai nhận gì), đổi lại
  issuer tự quản danh sách người nhận?
- **Q4.** Làm theo thứ tự GĐ 1 → 4 → 2 → 3 → 5 (ưu tiên phần không đụng máy chủ) có ổn không?

---

## Phụ lục A. Các đề xuất khác nêu trong phiên 26/11/2026

| # | Đề xuất | Trạng thái |
|---|---|---|
| A1 | Gộp `did_registry::get_active_did_string` vào `assert_owner_active` (v2) | **Đã làm**; test 303/303 × 2 (`DECISION_LOG.md` vòng 57) |
| A2 | Backend kiểm DID holder còn **ACTIVE trên chuỗi** khi cấp lô (`has_active_did`), cả hai backend + parity | Chưa xác minh lỗ hổng; ghi ở `contracts-v2/README.md` bất biến 10 |
| A3 | Kiểm khô `/issuer/credentials/check` trả **toàn bộ** lỗi theo dòng thay vì lỗi đầu; gắn số dòng cho lỗi `sealCredential`; kiểm holder ngay khi nhập; cho bỏ dòng lỗi và cấp phần còn lại | Đề xuất |
| A4 | Ghi rõ đánh đổi kích thước lô (gas, tất-cả-hoặc-không, phạm vi `admin_revoke_root`, quyền riêng tư) | Đề xuất, đưa vào tài liệu và khoá luận |
| A5 | Tiết lộ chọn lọc từng thuộc tính bằng **băm có muối** (nhãn `vnu-trust/sd/v1`, SHA3-256; không đổi hợp đồng). Không tuyên bố tương thích SD-JWT. Chống phát lại bằng `domain`/`challenge` trong chữ ký bản trình bày; BBS+ để ở hướng phát triển | **Đã làm** 12/12/2026 trên nhánh `dev`: `KE-HOACH-2026-12-12.md` mục 2.B, `API.md` (`vnu:sd`) |
| A6 | Sửa chú thích cũ `vcCrypto.ts:37` ("thứ DUY NHẤT được ghim lên IPFS"), từ v2 phong bì nằm trong `vc_envelopes` | Đề xuất (nhỏ) |
| A7 | Bộ lập chỉ mục từ sự kiện chuỗi + đối soát, để CSDL dựng lại được từ chuỗi | Đề xuất |
| A8 | Neo băm `audit_log` định kỳ, hoặc dựa vào sự kiện chuỗi | Đề xuất |
| A9 | Giao diện build tái lập được, công bố băm, phục vụ tĩnh | Đề xuất |
| A10 | Hạn văn bằng: kiểm `validUntil` trong nội dung khi xác minh, không chỉ `credentials.expires_at` | Chưa kiểm mã |

---

## Phụ lục B. Đặc tả triển khai GĐ1: két và tệp sao lưu (chốt 26/11, vòng 58)

Tệp mới `frontend/src/lib/vault.ts`. Không đổi máy chủ.

**Kiểu**

```ts
export type VaultSide = "holder" | "issuer";
export interface VaultMeta {
  issuerAddress: string; issuerDid: string;
  holderDid: string; holderAddress: string | null;   // holderAddress: issuer biết, holder = chính mình
  vcType: number; issuedAt: string; expiresAt: string | null;
  statusIndex: number | null; merkleRoot: string | null; merkleProof: string[];
  contentHash: string; proofValue: string; anchorTxHash: string | null;
}
export interface VaultRecord { vcId: string; side: VaultSide; envelope: VcEnvelope; meta: VaultMeta; storedAt: string }
/** Hàng lưu trong kho: chỉ bản mã. */
export interface VaultRow { id: string; address: string; iv: string; ct: string }
export interface VaultStore {
  put(row: VaultRow): Promise<void>; get(id: string): Promise<VaultRow | null>;
  list(address: string): Promise<VaultRow[]>; delete(id: string): Promise<void>;
}
export function memoryVaultStore(): VaultStore;   // cho test
export function idbVaultStore(): VaultStore;      // IndexedDB "vnu-trust-vault", store "records", keyPath "id", index "address"
```

**Khoá và mã hoá** (`@noble/hashes` hkdf + sha256, AES-256-GCM như `vcCrypto.ts`)

- `id = normAddr(address) + ":" + side + ":" + vcId`
- `vaultKey = HKDF-SHA256(ikm = privateKey, salt = utf8(normAddr(address)), info = "vnu-trust/vault/v1", 32)`
- Mỗi hàng: iv 12 byte ngẫu nhiên; AAD = `utf8(id)`; `ct` = AES-GCM(`JSON.stringify(record)`). Hàng bị chép sang id khác thì không mở được.
- `backupKey = HKDF-SHA256(privateKey, salt = utf8(normAddr(address)), info = "vnu-trust/vault-backup/v1", 32)`

**API**

```ts
export function openVault(wallet: { address; did; publicKeyHex; keyPair: { privateKey } }, store?: VaultStore): Vault;
interface Vault {
  /** Tự kiểm rồi mới cất: giải mã phong bì bằng ví (vai side), checkCredential(plain,
   *  {vcId, contentHash, holderDid, vcIdHash: vcIdHash(vcId), statusIndex}, envelope),
   *  và nếu merkleRoot != null thì verifyProof(leafOf(contentHash), merkleProof, merkleRoot).
   *  Hỏng ⇒ ném Error kèm danh sách vấn đề, KHÔNG ghi gì. Ghi đè bản cũ cùng id. */
  put(side, vcId, envelope, meta): Promise<VaultRecord>;
  get(side, vcId): Promise<VaultRecord | null>;
  list(side): Promise<VaultRecord[]>;          // chỉ của ví này; hàng không giải mã được bị bỏ qua và đếm vào `skipped`
  remove(side, vcId): Promise<void>;
  latestStoredAt(): Promise<string | null>;
  exportBackup(): Promise<VaultBackupFile>;    // mọi bản ghi cả hai side
  importBackup(file): Promise<{ imported: number; rejected: { vcId: string; reason: string }[] }>; // chạy lại put() cho từng bản
}
export interface VaultBackupFile { v: 1; kind: "vnu-vault"; address: string; createdAt: string; iv: string; ct: string }
// ct = AES-GCM(backupKey, JSON VaultRecord[]), AAD = utf8("vnu-vault|" + normAddr(address))
```

- `importBackup` từ chối tệp có `address` khác ví đang mở, `kind`/`v` sai, hoặc bị sửa (GCM hỏng), với thông điệp tiếng Việt.
- Lỗi IndexedDB (chế độ riêng tư, bị chặn) ⇒ `idbVaultStore` ném lỗi có thông điệp rõ; giao diện báo "Thiết bị không cho lưu két", không làm hỏng trang.

**Nhắc sao lưu** (`backup.ts`): thêm `vaultAt?: string` vào `BackupState`, `markBackup(address, "vaultAt")`; `BackupNeed` thêm `"vault"`;
`backupNeed(address, now, latestVaultAt?: string | null)`: các luật cũ giữ nguyên thứ tự; sau đó nếu `latestVaultAt` > `vaultAt` (hoặc chưa có
`vaultAt`) ⇒ `"vault"`.

**Nối giao diện**

- Holder (`pages/Holder.tsx`): mỗi văn bằng giải mã + tự kiểm đạt ⇒ `vault.put("holder", …)` (meta lấy từ bản ghi máy chủ). Máy chủ lỗi hoặc
  không trả ⇒ hiển thị từ két (ghi rõ "đang xem bản trên thiết bị"). Khu "Két văn bằng trên thiết bị": số bản, nút **Tải tệp sao lưu** (.vnuvault,
  gọi `markBackup(…,"vaultAt")`) và **Nhập tệp sao lưu** (hiện số nhập / số bị từ chối + lý do).
- Issuer (`pages/Issuer.tsx`): sau khi ghi chỉ mục lô thành công ⇒ `vault.put("issuer", …)` cho từng mục (meta gồm `holderAddress`,
  `holderDid`, `merkleRoot`, `merkleProof`, `anchorTxHash`). Lỗi cất két chỉ cảnh báo, không làm hỏng việc cấp.
- `BackupBanner.tsx`, `Account.tsx`: truyền `latestVaultAt`, hiển thị nhắc `"vault"`.
- A6: sửa chú thích `vcCrypto.ts:37`.

---

## Phụ lục C. Đặc tả GĐ2 + GĐ3: chia sẻ có hạn và xác minh trong trình duyệt (chốt 26/11, vòng 58)

### C1. Nội dung blob chia sẻ (mã hoá bằng khoá trong `#k=`, như hiện nay)

```ts
interface SharePayload {
  v: 2;
  vp: Record<string, unknown>;          // như hiện nay: @context, type, holder (DID), verifiableCredential[], created
  holderProof: string;                  // = proofValue holder gửi backend: signMessage(wallet, canonicalize(vp))
  holderPublicKeyHex: string;
  evidence: Array<{                     // một mục cho mỗi VC, cùng thứ tự verifiableCredential
    vcId: string; issuerAddress: string; issuerPublicKeyHex: string; vcType: number;
    statusIndex: number; merkleRoot: string; merkleProof: string[]; proofValue: string;  // chữ ký issuer trên canonicalize(vc)
  }>;
}
```

`evidence` lấy từ két hoặc bản ghi máy chủ của holder. Khoá công khai issuer lấy từ `/entities/by-address`. Không cần tin máy chủ, vì người
xác minh kiểm `địa chỉ dẫn từ khoá == địa chỉ trong DID`. Người xác minh vẫn gửi riêng `{vp}` lên máy chủ như hiện nay, nên báo cáo 7 bước
của máy chủ giữ nguyên làm ý kiến thứ hai.

### C2. `frontend/src/lib/verify.ts` (mới): xác minh không cần máy chủ

```ts
export interface ChainViews {
  getRoot(root: string): Promise<{ exists: boolean; issuer: string; vcType: number; revoked: boolean } | null>; // null = không đọc được chuỗi
  getStatus(issuer: string, index: number): Promise<{ used: boolean; revoked: boolean; suspended: boolean } | null>;
  hasActiveDid(address: string): Promise<boolean | null>;
  isActiveIssuer(address: string): Promise<boolean | null>;
}
export type CheckGroup = "integrity" | "issuer" | "validity";
export interface ClientCheck { group: CheckGroup; name: string; passed: boolean | null; detail: string; advisory?: boolean; vcId?: string }
export interface ClientReport { overallValid: boolean | null; checks: ClientCheck[] }  // null = có phép kiểm chuỗi không đọc được
export function verifyPayload(p: SharePayload, views: ChainViews, now?: number): Promise<ClientReport>;
export function chainViews(): ChainViews;   // bọc chain.ts view(); thêm VIEW.getRoot, VIEW.getStatus (cập nhật abi-check)
```

Các phép kiểm, theo nhóm (`passed: null` khi chuỗi không trả lời, **không bao giờ** coi là đạt):

- **integrity (toàn vẹn)**
  - Chữ ký holder trên `canonicalize(vp)`, và `addressFromPublicKeyHex(holderPublicKeyHex)` khớp địa chỉ ở đuôi `vp.holder`.
  - Với từng VC: `evidence` cùng số lượng và `vc.id == evidence.vcId`; `leafOf(sha3_256Hex(vc))` qua `merkleProof` ra đúng `merkleRoot`.
- **issuer (đúng đơn vị cấp)**
  - Chữ ký issuer `proofValue` trên `canonicalize(vc)`; khoá dẫn ra `evidence.issuerAddress`, và địa chỉ này khớp đuôi `vc.issuer`.
  - `getRoot(merkleRoot)`: tồn tại, `issuer == issuerAddress`, `vcType` khớp loại trong `vc.type` (qua bảng loại của `vcBuild.ts`).
  - DID issuer ACTIVE (`hasActiveDid`).
  - `isActiveIssuer`: **cảnh báo** (`advisory`), không quyết định kết quả (giữ quyết định #13 / C2).
- **Thuộc tính được tiết lộ khớp văn bằng** (nhóm toàn vẹn, phép chính, chỉ với văn bằng có `vnu:sd` hoặc có `vnu:disclosures`): mọi
  mục đi kèm có băm nằm trong `credentialSubject["vnu:sd"].digests` đã ký; mục giả, trùng tên, đè khoá, sai kiểu, quá số lượng ⇒ không
  đạt. Số thuộc tính không được tiết lộ chỉ là thông tin. Định dạng và luật: `docs/API.md`, cùng tên bước. Băm nội dung và chữ ký đơn vị cấp
  tính trên VC bỏ `proof` và bỏ `vnu:disclosures`; chữ ký bản trình bày phủ cả các mục được lộ.
  - Két và hộp thư đòi ĐỦ mục (`checkCredential`): thiếu mục là mất hẳn thuộc tính nên không nhận. Chỉ bản chia sẻ được bỏ mục
    (`selectDisclosures`, trước khi ký bản trình bày). Mặc định không lộ thuộc tính nào.
  - `name`, `description`, `vnu:salt`, loại, đơn vị cấp, thời hạn, chỉ số trạng thái, số thuộc tính và DID người học luôn lộ. Các lần chia
    sẻ của cùng một văn bằng liên kết được với nhau (cùng mã, cùng băm): đây không phải cơ chế chống liên kết.
- **validity (hiệu lực)**
  - Gốc chưa bị thu hồi.
  - `getStatus(issuer, statusIndex)`: `used`, chưa `revoked`, chưa `suspended`.
  - Mọi `credentialStatus[].statusListIndex` == `statusIndex`.
  - `validFrom <= now`, và nếu có `validUntil` thì `now < validUntil` (A10 phía trình duyệt).
  - `credentialSubject.id == vp.holder`, `credentialSubject.id != vc.issuer`, DID holder ACTIVE.
- `overallValid` = mọi phép **không advisory** đều đạt; có phép không advisory `null` ⇒ `null`; có phép hỏng ⇒ `false`.

### C3. Trang `/verify/:token` (công khai, không đăng nhập)

- Tải blob, giải mã bằng `#k=`, chạy `verifyPayload(p, chainViews())`, hiển thị **ba nhóm** (Đúng đơn vị cấp · Toàn vẹn dữ liệu · Hiệu lực văn
  bằng) kèm nội dung văn bằng.
- Đồng thời gửi `{vp}` lên `POST /verify/share/:token`. Báo cáo máy chủ hiện ở khối phụ; kết luận khác báo cáo trình duyệt thì hiện cảnh báo
  "Máy chủ và trình duyệt cho kết luận khác nhau — tin kết quả của trình duyệt".
- Hết hạn hoặc bị thu hồi (410): "Liên kết đã hết hạn hoặc đã bị người giữ văn bằng thu hồi; nội dung đã bị xoá khỏi máy chủ."
- Chế độ `VERIFY_ONCHAIN=false` hoặc chưa cấu hình chuỗi: các phép kiểm chuỗi là `null`, ghi rõ "không kiểm được với chuỗi" (bài học #6).

### C4. Kho chia sẻ có hạn (GĐ3): hai backend như nhau

- Lược đồ:
  - `CREATE TABLE IF NOT EXISTS share_blobs (token TEXT PRIMARY KEY REFERENCES share_tokens(token) ON DELETE CASCADE, blob JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`, kèm chỉ mục `expires_at`.
  - `presentations.ipfs_cid` và `share_tokens.ipfs_cid` thành `DROP NOT NULL` (giữ cột cho dữ liệu cũ).
- `POST /holder/presentations`: thay `ipfsCid` bằng `blob` (đúng cấu trúc `{v, alg, iv, ct}`, dùng lại `assertShareBlob` theo đối tượng,
  `ct` ≤ 256 KiB); ghi `share_blobs` cùng giao dịch. Thứ tự kiểm giữ như cũ.
- `GET /verify/share/:token`: trả `blob` thay `ipfsCid`. Hết hạn hoặc thu hồi ⇒ **xoá `share_blobs`** (nếu còn) rồi trả 410.
- `DELETE /holder/shares/:token`: đặt `revoked_at` và **xoá `share_blobs`** trong cùng giao dịch.
- Dọn định kỳ (cùng ticker 1 giờ đã có ở hai backend): `DELETE FROM share_blobs WHERE expires_at < now()`.
- `GET /ipfs/:cid` **không phục vụ** hình dạng blob chia sẻ và phong bì văn bằng nữa, chỉ phục vụ DID Document và các tài liệu công khai khác
  đang dùng (giấy uỷ quyền sub-issuer).
- Phép 7 bước ở máy chủ: bước 1 đọc `share_blobs` thay vì `ipfs_objects`.
- Holder (`Holder.tsx`): dựng `SharePayload` v2, `encryptShare(payload)`, gửi `blob`; liên kết `/verify/<token>#k=<key>` và QR như cũ; danh sách
  chia sẻ có nút thu hồi (đã có).

### C5. Kiểm thử

- `frontend/tests/verify-check.ts` (mới, `ChainViews` giả có trạng thái): bộ ca hợp lệ ⇒ `overallValid=true`. Mỗi ca hỏng làm đúng nhóm/phép
  đỏ: sửa 1 trường VC; sửa `merkleProof`; chữ ký issuer giả; khoá issuer của địa chỉ khác; gốc không tồn tại; gốc của issuer khác; gốc bị thu hồi;
  bit revoked; bit suspended; `validUntil` đã qua; VC của người khác trong VP; chữ ký holder sai; issuer hết quyền ⇒ chỉ cảnh báo; chuỗi
  trả `null` ⇒ `overallValid=null`.
- Backend (`tests/api/share-ttl.mjs` mới, chạy trên cả hai backend): tạo chia sẻ ⇒ blob có trong `share_blobs`; thu hồi ⇒ hàng **không còn**
  (truy vấn CSDL) + 410; hết hạn (ttl nhỏ hoặc sửa `expires_at` trong CSDL test) ⇒ GET trả 410 và hàng bị xoá; `GET /ipfs/<cid>` không trả blob
  chia sẻ. `parity.mjs` thêm các phép tương ứng; sửa `full-flow`, `tamper-check`, `security-regression`, `tx-binding` theo thân mới.

---

## Phụ lục D. Đặc tả GĐ4: hộp thư mù, bỏ `holder_*` khỏi máy chủ (chốt 26/11, vòng 58)

Quyết định người dùng: giữ hộ **mặc định tắt**, xoá 30 ngày sau khi nhận · issuer **có két riêng** · **bỏ `holder_did`/`holder_address`** · người
xác minh không đăng nhập.

### D1. Phong bì v1 với mục holder bị làm mù

- Mục `role: "holder"` không còn mang địa chỉ ví. `kid` = **thẻ hộp thư**:
  - `shared = X25519(ephPriv, holderX25519Pub)` (đã có, dùng để bọc khoá)
  - `tag = "0x" + hex(HKDF-SHA256(shared, salt = epk, info = "vnu-trust/inbox-tag/v1", 16))`
  - `ackSecret = HKDF-SHA256(shared, salt = epk, info = "vnu-trust/inbox-ack/v1", 32)`. Chỉ issuer (lúc cấp) và holder tính được.
- KEK và AAD bọc khoá dùng `kid` như cũ (giờ là `tag` với mục holder).
- Mục `role: "issuer"` giữ `kid` = địa chỉ issuer (issuer vốn công khai trên chuỗi).
- `decryptCredential`:
  - issuer tìm mục theo địa chỉ như cũ;
  - holder thử từng mục `role: "holder"`: tính `shared` bằng khoá riêng của mình + `epk`, ra `tag`, so với `kid`.
- Thêm `inboxTagOf(env, wallet)` và `ackSecretOf(env, wallet)` để giao diện dùng.

### D2. Thân cấp lô và lược đồ

- `items[]`: **bỏ** `holderDid`, `holderAddress`; **thêm** `inboxTag` (bằng `kid` của mục holder) và `ackHash` (= `sha3_256Hex` của `ackSecret`).
- `assertEnvelope(env, vcIdHash, issuer)`: đúng 1 mục holder với `kid` dạng `^0x[0-9a-f]{32}$` và bằng `inboxTag`; đúng 1 mục issuer với
  `kid == issuer`; 2..4 mục; các trường khác như cũ. Máy chủ không còn biết người nhận.
- `db/schema.sql` (thêm, idempotent):
  - `vc_envelopes`: thêm `seq BIGSERIAL`, `inbox_tag TEXT UNIQUE`, `ack_hash TEXT`, `delivered_at TIMESTAMPTZ`, `purge_after TIMESTAMPTZ`,
    kèm chỉ mục `seq` và `purge_after`.
  - `credentials`: `DROP COLUMN IF EXISTS holder_did, holder_address` (chỉ mục đi theo).
  - `presentations`: `DROP COLUMN IF EXISTS vc_ids`.
  - ⚠️ Chạy lên CSDL **dev/Neon** làm mất liên kết holder của dữ liệu cũ, nên phải **hỏi người dùng trước**. CSDL test do `test.sh` tạo thì tự do.
- Audit `vc.issue` bỏ `holderDid`. Lookup bỏ `holderDid`. `held` ở `/admin/authority/role/{address}` bị bỏ (trường trả `null`, giao diện ẩn).

### D3. Tuyến hộp thư: **không đăng nhập**, hai backend như nhau, có hạn mức

| Tuyến | Việc |
|---|---|
| `GET /api/inbox/scan?after=<seq>&limit=<1..500>` | `{items: [{seq, epk, tag}], next}` của phong bì **chưa xoá**, `seq > after`, tăng dần. Holder tự tính tag từ `epk` rồi so **cục bộ**, chỉ tải bản khớp (sửa 26/11: bản đầu chỉ trả `{seq, epk}` buộc holder gọi N lần, lộ nhịp truy vấn; thẻ không lộ danh tính) |
| `GET /api/inbox/{tag}` | `{envelope, meta}`, với meta = `{vcId, issuerAddress, issuerDid, vcType, issuedAt, expiresAt, statusIndex, merkleRoot, merkleProof, contentHash, proofValue, anchorTxHash}`; không có ⇒ 404 |
| `POST /api/inbox/{tag}/ack` thân `{ackSecret, keep}` | `sha3_256Hex(ackSecret) == ack_hash`, sai ⇒ 403. Đúng ⇒ `delivered_at = coalesce(delivered_at, now)`, `purge_after = keep ? NULL : now + INBOX_RETENTION_DAYS` (mặc định 30). Gọi lại được (idempotent) |

- Thứ tự kiểm (rẻ trước): định dạng tag/thân → tồn tại → băm.
- Dọn định kỳ (ticker 1 giờ có sẵn): `DELETE FROM vc_envelopes WHERE purge_after < now()`.
- **Bỏ** `GET /holder/credentials`, `/holder/credentials/:id`, `/holder/credentials/:id/envelope`. Tuyến issuer `/issuer/credentials/:id/envelope`
  còn tới khi phong bì bị dọn; sau đó issuer đọc từ két của mình.

### D4. Các phép kiểm chuyển chỗ

| Phép kiểm | Trước (máy chủ) | Sau |
|---|---|---|
| M-1: DID người nhận khớp ví | `vc.service.ts:98-105`, `credential.go:573-577` | Trình duyệt issuer trước khi niêm phong: `holderDid` có đuôi `holderAddress`; `getDidByOwner(holderAddress)` trên chuỗi == `holderDid` |
| A2: DID holder ACTIVE trên chuỗi | chưa có | Trình duyệt issuer: `hasActiveDid(holderAddress)` == true. Lúc xác minh: DID holder ACTIVE (C2) |
| Không tự cấp cho mình | máy chủ | Trình duyệt issuer (`localIndexProblem` đã có) + xác minh: `credentialSubject.id != vc.issuer` (C2, và bước 5b máy chủ) |
| VC thuộc holder khi tạo VP | `vp.service.ts:49-61` | Xác minh: `credentialSubject.id == vp.holder` (C2; bước 5b máy chủ so với `presentations.holder_did`) |
| Cấp lại: ví cũ còn DID ACTIVE ⇒ chặn | `review.service.ts:290`, `review.go:429-437` | Trình duyệt issuer: lấy địa chỉ ví cũ từ két issuer, `hasActiveDid(ví cũ)` ⇒ chặn khi đổi người nhận |
| `issuedToHolder` (xem liên kết chuyển ví) | so `credentials.holder_address` | Chỉ issuer đang hoạt động; mỗi lần tra ghi `audit_log` (`holder.migration.lookup`). **Hạn chế**: không còn chặn theo "đã cấp cho ví đó" |

- `POST /holder/presentations` bỏ `vcIds` và kiểm sở hữu; máy chủ lấy vcId từ `vp.verifiableCredential[].id` khi chạy 7 bước.
- `presentations.holder_did` và `share_tokens.holder_did` **giữ lại**, để holder liệt kê và thu hồi chia sẻ của mình. Hạn chế đã biết: máy chủ
  biết holder X có tạo một chia sẻ lúc T, nhưng không biết nội dung.

### D5. Giao diện

- **Holder:** khi mở trang (và mỗi 5 phút khi đang mở):
  1. Quét từ con trỏ (`localStorage vnu-inbox:<addr>`), tính `tag` cho từng `epk`.
  2. Khớp ⇒ tải, `vault.put("holder", …)` (tự kiểm như phụ lục B).
  3. Ack với `keep` theo công tắc "Cho máy chủ giữ hộ bản mã (dự phòng mất máy)", **mặc định tắt**.
  4. Danh sách văn bằng chỉ đọc từ két; trạng thái hỏi chuỗi bằng `chainViews()` (`getRoot`/`getStatus`).
  5. Bật/tắt giữ hộ ⇒ ack lại mọi bản trong két còn trên máy chủ.
- **Issuer:**
  - Niêm phong theo D1, tính `inboxTag`/`ackHash`, chạy các phép D4 trước khi ký `anchor_batch`.
  - Bảng "Văn bằng đã cấp" ghép cột người nhận từ két issuer (không có trong két ⇒ "không có trên thiết bị này").
  - Cấp lại lấy người nhận cũ từ két.
- **Admin / ReviewPanel:** bỏ cột người nhận.

### D6. Kiểm thử

- `frontend/tests/inbox-check.ts`: tag/ackSecret khớp giữa issuer và holder; ví khác không khớp tag; decrypt theo tag; phong bì không lộ địa chỉ
  holder (không chứa chuỗi địa chỉ ở bất kỳ trường nào).
- `tests/api/inbox.mjs` (cả hai backend): cấp ⇒ quét thấy `epk`; tải theo tag; ack sai bí mật 403; ack đúng ⇒ `delivered_at`/`purge_after`
  đúng; `keep=true` ⇒ `purge_after` NULL; dọn xoá đúng hàng quá hạn (sửa `purge_after` bằng SQL rồi gọi hàm dọn hoặc chờ ticker có cấu hình ngắn);
  `credentials` không còn cột holder (`information_schema`); không tuyến nào trả `holder_did`/`holder_address`.
- Sửa `full-flow`, `e2e`, `tamper-check`, `security-regression` (B8-T3 thay bằng "thẻ sai ⇒ 404"), `tx-binding` (14 phép M-1 chuyển sang kiểm
  cấu trúc tag/ackHash), `strict-mode`, `parity.mjs`, `backend-mutation.py` (đột biến M-1 / reissue-holder thay bằng đột biến kiểm ackHash và
  kiểm tag trong `assertEnvelope`), `tests/api/wallet-login.mjs`.

---

## Phụ lục E. Đặc tả GĐ5 (chốt 26/11, vòng 59)

### E1. A3: kiểm khô gom mọi lỗi

`POST /issuer/credentials/check` (hai backend):
- Lỗi **hình dạng thân** (zod / DecodeJSON) và **lỗi cấp lô** (chỉ số không tăng, vcId trùng trong lô) vẫn trả 400 như cũ.
- Hình dạng đúng ⇒ trả **200** `{ ok: boolean, problems: [{ index, vcId, message }] }`. Lỗi từng mục được gom **toàn bộ**: Merkle, phong bì,
  hạn, vcId đã tồn tại, chỉ số đã dùng; gốc đã tồn tại có `index: null`. `message` dùng đúng thông điệp của tuyến cấp thật, thứ tự mục tăng dần,
  trong một mục theo thứ tự kiểm cũ.
- Tuyến cấp thật `POST /issuer/credentials` giữ hành vi dừng ở lỗi đầu (400).
- `Issuer.tsx`: gọi kiểm khô, `ok=false` ⇒ hiện **mọi** dòng lỗi gắn số dòng (`index + 1`) ngay tại dòng đó, không ký giao dịch.

### E2. A7 (thu hẹp): đối soát chỉ mục ↔ chuỗi

Fullnode REST không liệt kê được module event (`#[event]`) theo loại, nên dựng lại toàn bộ chỉ mục từ sự kiện cần một indexer (GraphQL), ngoài
phạm vi. Thay vào đó:
- `GET /api/admin/reconcile` (admin, đối chiếu quyền trên chuỗi như mọi tuyến admin):
  - Với mọi issuer có văn bằng trong CSDL: đọc `get_status_list` (revoked, suspended) và `get_root` cho các gốc.
  - Trả `{ checked, drift: [{ vcId, db, chain }], unreadable: [...] }`. **Không ghi gì.**
  - Chế độ `VERIFY_ONCHAIN=false` ⇒ 409 "Đối soát cần chế độ on-chain" (không nói dối nguồn, bài học #6).
- Tab "Nhật ký & truy vết" của admin: nút "Đối soát với chuỗi" hiện bảng lệch.

### E3. A8: chuỗi băm `audit_log`

- Lược đồ: `audit_log` thêm `prev_hash TEXT`, `row_hash TEXT`.
- Mỗi lần ghi, trong một giao dịch có `pg_advisory_xact_lock(727274)`:
  - đọc `row_hash` của hàng `id` lớn nhất (không có ⇒ `"0x" + 64 số 0`);
  - `row_hash = sha3_256Hex(canonical({prev: prev_hash, actor, action, target, detail, at: created_at ISO mili giây UTC}))`, theo tuần tự hoá
    tất định của bất biến #5, **giống hệt** ở hai backend;
  - `created_at` do backend đặt (không dùng `now()` của CSDL) để băm được trước khi ghi.
- `GET /api/admin/audit/verify` (admin) ⇒ `{ ok, checked, brokenAt: id | null }`. Hàng cũ chưa có băm (trước GĐ5) được bỏ qua và đếm vào `legacy`.
- Bị sửa hoặc xoá một hàng ⇒ `brokenAt` = hàng đầu tiên lệch.

### E4. A9: manifest băm của bản build giao diện

- `scripts/build-manifest.sh`: `vite build`, rồi ghi `frontend/dist/MANIFEST.sha256` (sha256 từng tệp, sắp xếp theo đường dẫn) và in "mã bản
  build" = sha256 của chính manifest.
- Kiểm: build hai lần ⇒ cùng mã (tái lập được); sửa 1 byte trong dist ⇒ `sha256sum -c` báo lệch.
- Tài liệu ghi cách công bố mã bản build (README, khoá luận) để người dùng tự đối chiếu.

### E5. A4: tài liệu

Thêm mục "Đánh đổi kích thước lô" (gas đo được, tất-cả-hoặc-không khi cấp, bỏ qua mục hỏng khi thu hồi, phạm vi `admin_revoke_root`, quyền riêng
tư của `count`/chỉ số) vào `contracts-v2/README.md`.
