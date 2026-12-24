# Hợp đồng API — VNU-Trust

Backend Go (`backend-go/`, `net/http` + `pgx`, cổng mặc định 4001) trên lược đồ `db/schema.sql`. Giao diện gọi
backend qua `VITE_API_GO_URL` (vd `https://<dịch-vụ>.onrender.com/api`; máy nhà: proxy `/api-go` của Vite).
Mã trạng thái và thông điệp của các luật chính được kiểm giá trị tuyệt đối ở `tests/api/contract.mjs`.
(Bản TypeScript cùng API đã gỡ ngày 05/12/2026.)

## Định dạng phản hồi

Mọi phản hồi đều dùng chung một phong bì:

```json
{ "success": true,  "data": { }, "error": null,       "timestamp": "2026-09-14T…" }
{ "success": false, "data": null, "error": "Mô tả",   "timestamp": "2026-09-14T…" }
```

## Mã trạng thái

| Mã | Khi nào |
|---|---|
| `400` | Dữ liệu vào không hợp lệ, hash không khớp, giao dịch không tồn tại trên chuỗi |
| `401` | Chưa đăng nhập, JWT hỏng/hết hạn, chữ ký sai, challenge đã dùng |
| `403` | Sai vai trò, hoặc không có quyền thật trên chuỗi |
| `404` | Không tìm thấy |
| `409` | Trùng dữ liệu, hoặc chuyển trạng thái không hợp lệ |
| `410` | Liên kết chia sẻ đã hết hạn hoặc bị thu hồi; yêu cầu xác minh đã hết hạn |
| `413` | Thân yêu cầu quá 2 MB, hoặc nội dung ghim IPFS quá 32 KiB (`PIN_MAX_BYTES`) |
| `429` | Người dùng vượt hạn mức (tần suất hoặc số lượng). Có tiêu đề `Retry-After` |
| `502` | Fullnode hoặc IPFS gateway lỗi. Phép kiểm quyền/vai trò trên chuỗi không đọc được ⇒ 502 "Không đọc được quyền trên chuỗi, thử lại sau" (không bao giờ thành 403 hay được coi là có quyền) |
| `503` | Hệ thống bận hoặc đầy (`code` = `BUSY`, có `Retry-After`); không bao giờ thay bằng "không tồn tại" |

## Trần chống gọi spam

Mọi trần là biến môi trường (`backend-go/.env.example`). `Retry-After` (giây, ≥ 1) kèm mọi 429/503 do hạn mức; CORS khai
`Access-Control-Expose-Headers: Retry-After`. Địa chỉ IPv6 được gộp theo /64.

**Lớp nền** (mọi tuyến). Cả trường có thể chung một IP nên lưới IP đặt rộng, chặn từng người bằng ví:

- Lưới IP: `RATE_LIMIT_PER_MIN` 6000/phút, bùng phát `RATE_LIMIT_BURST` (0 = một phần năm, tức 1200).
- Yêu cầu mang token hợp lệ (chỉ kiểm HMAC và hạn, không chạm CSDL) thêm xô theo ví `WALLET_RATE_PER_MIN` 120/phút,
  bùng phát `WALLET_BURST` 40; ví vượt mức bị chặn trước, không tiêu lượt của lưới IP. Token sai hoặc không có token:
  chỉ lưới IP.

**Xô theo tuyến** (cộng thêm vào lớp nền, kiểm trước xác thực; `<TÊN>_RATE_PER_MIN` = 0 thì tắt; bùng phát không vượt
số lượt mỗi phút). Trả 429 "Quá nhiều yêu cầu, thử lại sau".

| Tuyến | Khoá | Mỗi phút (bùng phát) | Biến |
|---|---|---|---|
| `auth/challenge` + `auth/verify` (chung) | IP | 2000 (600) | `AUTH_RATE_LIMIT_PER_MIN`, `AUTH_RATE_BURST` |
| `auth/challenge` | IP + địa chỉ ví trong thân | 10 (6) | `AUTH_ADDR_*` |
| `GET ipfs/{cid}` + `approvals/{cid}` | IP | 600 (150) | `IPFS_READ_*` |
| `vp-requests/{id}/read`, `pairings/{id}/read` | IP + mã hộp | 30 (10) | `BOX_READ_*` |
| `POST vp-requests` + `issuer/pairings` | ví | 10 (5) | `BOX_CREATE_*` |
| `vp-requests/{id}/answer` + `pairings/{id}/answer` | IP | 1200 (300) | `ANSWER_*` |
| `POST ipfs/pin` | ví | 10 (5) | `PIN_*` |
| `POST holder/presentations` | ví | 10 (5) | `PRESENTATION_*` |
| `POST verify/share/{token}` + `…/record` | IP | 60 (20) | `SHARE_VERIFY_*` |
| `POST verify/share/{token}/record` | ví | 20 (10) | `VERIFY_RECORD_*` |
| `did/save`, `did/update`, `did/self-status`, `POST issuer/batches`, `…/reissue` | ví | 30 (20) | `WRITE_*` |
| `issuer/batches/{root}/items` | ví | 60 (30) | `ITEMS_*` |
| `POST gas/drip` | ví / IP | 3 (2) / 120 (40) | `GAS_DRIP_*`, `GAS_DRIP_IP_*` |

Các tuyến đọc rẻ (`health`, `stats`, `catalog`, `majors`, `GET verify/share`, `entities/by-address`, `inbox/*`) chỉ chịu
lớp nền.

**Trần khác**

| Tuyến | Trần | Trả về |
|---|---|---|
| `GET /api/status/…`, `/api/did/resolve`, `/api/did/by-address/…`, `/api/lookup` | `PUBLIC_CHAIN_*`: 900/phút/IP (bùng phát 200); tổng 1800/phút (bùng phát 400); 3 yêu cầu xử lý đồng thời, 200 chờ | 429 "Quá nhiều yêu cầu, thử lại sau"; 503 "Hệ thống đang bận, thử lại sau" |
| `POST /api/entities/register` | 300/phút/IP (bùng phát 100, `REGISTER_BURST`); tổng 600/phút; 5000 lượt thành công/ngày (`REGISTER_DAILY_TOTAL`) | 429 "Quá nhiều yêu cầu, thử lại sau"; 503 "Hệ thống đang nhận quá nhiều đăng ký, thử lại sau" |
| `POST /api/ipfs/pin` | chỉ DID Document có `id` = DID người đăng nhập, hoặc chứng thư uỷ quyền do chính người đăng nhập ký | 403 "Chỉ ghim được DID Document của chính tài khoản đang đăng nhập" / "Chỉ ghim được chứng thư uỷ quyền do chính bạn ký" |
| `POST /api/ipfs/pin` | 60 lần/ngày/ví, 3000/ngày toàn hệ thống; ghim lại đúng nội dung đã có không tính | 429 "Bạn đã ghim quá nhiều nội dung hôm nay (tối đa 60), hãy thử lại vào ngày mai"; 503 "Hệ thống đã đạt giới hạn ghim trong ngày, thử lại sau" |
| `POST /api/ipfs/pin`, `GET /api/ipfs/…`, `/api/approvals/…` | lỗi Pinata/cổng chỉ trả câu chung; nội dung cổng tối đa 256 KiB; 4 lượt tải cổng đồng thời | 502 "Không ghim được nội dung lên IPFS, thử lại sau" / "Không đọc được nội dung từ IPFS, thử lại sau" / "Nội dung CID … vượt quá … byte"; 503 "Hệ thống đang bận đọc nội dung IPFS, thử lại sau" |
| `POST /api/holder/presentations` | `proofValue`, `verifierDid`, `challenge` ≤ 256 ký tự | 400 "<trường>: tối đa 256 ký tự" |
| `POST /api/holder/presentations` | 50 liên kết còn hạn/ví; 200 MiB bản mã toàn hệ thống | 429 "Bạn đang có quá nhiều liên kết chia sẻ còn hạn (tối đa 50), hãy thu hồi bớt hoặc chờ hết hạn"; 503 "Kho chia sẻ đang đầy, thử lại sau" |
| `POST /api/verify/share/{token}` và `…/record` | `id` mỗi văn bằng ≤ 256 ký tự | 400 "id văn bằng: tối đa 256 ký tự" |
| `POST /api/verify/share/{token}/record` | 200 báo cáo/24 giờ/ví | 429 "Bạn đã lưu quá nhiều kết quả xác minh hôm nay (tối đa 200), thử lại sau" |
| `POST /api/vp-requests` | 2000 hộp toàn hệ thống | 503 "Hệ thống đang có quá nhiều yêu cầu xác minh đang mở, thử lại sau" |
| `POST /api/vp-requests/{id}/answer` | 100 MiB bản mã toàn hệ thống | 503 "Kho trả lời đang đầy, thử lại sau" |

## Bảng tuyến

### Công khai

| Phương thức | Đường dẫn | Mô tả |
|---|---|---|
| `GET` | `/health` · `/api/health` | Kiểm tra sống: `{status, backend, verifyOnChain, gasTap: {enabled, amountOctas, minBalanceOctas}}`. `gasTap.enabled` = vòi phí giao dịch có bật không (xem mục "Vòi phí giao dịch"); cố ý không có địa chỉ ví vòi |
| `GET` | `/api/stats` | gói v3, một lời gọi `verifier_view::get_overview` (bộ đếm O(1), đệm 5 s): `admins`/`issuers` = **tổng ba trạng thái** (active + suspended + revoked), `activeAdmins`/`activeIssuers`/`activeDids` = số **đang hoạt động** theo bộ đếm, `dids` = tổng ba trạng thái DID, `rootAdmin` = root (địa chỉ multisig của hội đồng, `null` nếu chưa có), `rosterVersion` = `roster_version` (tăng khi danh sách vai trò đổi); `credentials` là số VC trong **chỉ mục** (`credentialsSource: "db-index"`), `batches` là số gốc Merkle đã neo (`batch_count`, `batchesSource: "chain"` hoặc `"db-index"` khi offline) |
| `GET` | `/api/status/{issuer}/{purpose}` | Danh sách trạng thái W3C Bitstring Status List của một issuer — xem mục "Cấp lô và danh sách trạng thái" bên dưới. `purpose` = `revocation` \| `suspension`, khác → 400. Trả **thẳng** tài liệu, không bọc phong bì |
| `GET` | `/api/lookup?q=` | Tra cứu hợp nhất: DID, địa chỉ ví, CID, mã VC, mã giao dịch. CID chỉ trả `content` khi là DID Document đã ghi nhận; nội dung văn bằng trả `content: null, private: true` (dữ liệu cá nhân). Tra theo mã VC trả `merkleRoot`, `anchorTxHash`, `txHash` (không còn `ipfsCid`) |
| `GET` | `/api/did/resolve?did=` | Resolve DID (chuỗi là nguồn sự thật) |
| `GET` | `/api/did/by-address/{address}` | Resolve DID theo địa chỉ chủ sở hữu. Fullnode không đọc được (429, 5xx, mất mạng) không bị hiểu là "chưa có DID": trả bản chỉ mục (`source: "cache"`) nếu có, không thì 502 "Không đọc được DID trên chuỗi, thử lại sau" (áp cho cả `/did/resolve`, `lookup` và phép hỏi lại chuỗi của các tuyến ghi DID) |
| `POST` | `/api/entities/register` | Ghi danh tài khoản mới (một kiểu đăng ký duy nhất). Thân `.strict()` `{address, publicKeyHex, did, label, email?}`, **không có `role`** (gửi → 400 trường lạ); vai trò chèn vào CSDL luôn `holder`, vai trò thật do chuỗi quyết định lúc đăng nhập. Địa chỉ phải suy ra từ khoá công khai; ví đã đổi khoá thì khoá phải là khoá hiện hành của địa chỉ theo chuỗi (không đọc được chuỗi → 502). DID phải đúng `did:vnu:<địa chỉ ví chuẩn hoá>` (400 "DID phải đúng dạng did:vnu:<địa chỉ ví>"); `label` cắt khoảng trắng hai đầu rồi dài 2..120 **ký tự** (400 "label: tên hiển thị phải dài 2..120 ký tự"); `email` nếu có phải đúng định dạng (400 "email: email không hợp lệ"). Thứ tự: địa chỉ → khoá công khai → DID định dạng → label → email → địa chỉ khớp khoá → DID đúng `did:vnu:<địa chỉ>` → địa chỉ đã có (409) → DID đã có (409) → khoá phải bằng `auth_key` hiện hành trên chuỗi khi địa chỉ có DID hoạt động (lệch → 400 "Khoá công khai không phải khoá hiện hành của địa chỉ này trên chuỗi …"; không đọc được chuỗi → 502) → ghi |
| `GET` | `/api/entities/by-address/{address}` | Hồ sơ công khai (`email` và `label` luôn `null`) — dùng khi khôi phục ví trên máy khác |
| `POST` | `/api/entities/by-address` | Tra gộp hồ sơ công khai, **không đăng nhập** như tuyến đơn (một yêu cầu = một lần tính hạn mức, không theo số địa chỉ). Thân `.strict()` `{addresses: [...]}`, 1..128 địa chỉ (400 "addresses: cần 1..128 địa chỉ"; địa chỉ sai dạng → 400 "addresses[i]: địa chỉ ví không hợp lệ"). Địa chỉ được chuẩn hoá, trùng bị bỏ (giữ thứ tự xuất hiện đầu). MỘT truy vấn CSDL. 200 `{items: [{id, address, public_key_hex, did, role, label, email, created_at, updated_at}]}` — cùng khoá và giá trị như tuyến đơn (`label`, `email` luôn `null`); địa chỉ chưa ghi danh vẫn có mục `{address, còn lại null}` (không 404 cả lô) |
| `POST` | `/api/auth/challenge` | Xin nonce để ký — *giới hạn: xem "Trần chống gọi spam"* |
| `POST` | `/api/auth/verify` | Nộp chữ ký, nhận JWT — *giới hạn: xem "Trần chống gọi spam"*. Thân: `address`, `nonce`, `signature`, `publicKeyHex` (không bắt buộc; khoá ví đang dùng, cần khi ví vừa đổi khoá). Chuỗi trả lời thì chỉ khoá hiện hành được vào (401 "Khoá này đã được thay: …"), khoá mới được ghi vào chỉ mục và mọi phiên của khoá cũ hết hiệu lực; khoá hiện hành lấy từ MỘT lời gọi `get_identity` đọc **tươi** (bỏ đệm, không tăng theo số lần thử; kết quả ghi lại vào đệm 5 s cho bước tính vai trò và `/auth/me` dùng lại); không đọc được chuỗi (429/5xx, chuỗi im lặng, `auth_key` rỗng, gói thiếu hàm) ⇒ 502 "Không đọc được …", **kể cả khi khoá khớp chỉ mục** (chưa xác nhận được khoá thì không mở phiên). Vai trò trong JWT và `entity` là **vai trò hiệu lực theo chuỗi** (ưu tiên `root` > `admin` > `issuer` > `holder`), khác CSDL thì ghi đệm vào CSDL; chuỗi lỗi thì đăng nhập với vai trò CSDL (không nâng, không ghi); `VERIFY_ONCHAIN=false` giữ vai trò CSDL |
| `GET` | `/api/verify/share/{token}` | Xem nhanh liên kết chia sẻ — trả `{vpId, holderDid, blob, expiresAt, viewCount}` (GD4: **bỏ `vcIds`** — máy chủ không còn lưu danh sách VC của VP; C4: `blob` = bản trình bày đã mã hoá `{v, alg, iv, ct}` từ `share_blobs`, **không còn `ipfsCid`**). Không có token → 404; thu hồi / hết hạn → 410 **và xoá blob**; blob không còn (chia sẻ kiểu cũ, đã dọn) → 410 |
| `POST` | `/api/verify/share/{token}` | Chạy đủ 7 bước xác minh — thân `{vp}` bắt buộc (P3). GD4: danh sách VC lấy từ `vp.verifiableCredential[].id` (VC không có `id` chuỗi ⇒ bước 5 và 5b đỏ); bước 5b so `credentialSubject.id` với `holder_did` của VP và từ chối khi trùng DID issuer. Sau bước 5 có bước **"Văn bằng trong thời hạn hiệu lực"** (không advisory): trên chính bản `vp`, `validFrom` phải đọc được và ≤ bây giờ, nếu có `validUntil` thì phải đọc được và > bây giờ (giống `verify.ts`); trạng thái `expired` theo CSDL cũng làm bước đỏ. `detail` = `"N/M trong thời hạn"` kèm `" — hết hạn: <vcId>"` / `" — chưa tới ngày hiệu lực: <vcId>"` cho từng văn bằng lỗi |
| `GET` | `/api/inbox/marks` | **Hộp thư mù, không đăng nhập, không nhận tham số** (tham số lạ → 400 "Tham số không được nhận: …"). 200 `{marks: [{month: "YYYY-MM", seq}]}` theo tháng UTC tăng dần: `seq` = số thứ tự nhỏ nhất của phong bì (có `inbox_tag`) tạo trong tháng đó **trừ 1**, tức giá trị `after` để `GET /api/inbox/scan` bắt đầu từ đầu tháng đó (holder khôi phục ví quét từ tháng mình quan tâm thay vì từ 0). Kết quả giống nhau cho mọi người gọi và đệm 5 phút; cố ý không nhận tham số riêng của ví (địa chỉ, thẻ…) để máy chủ vẫn "mù" |
| `GET` | `/api/inbox/scan?after=&limit=` | **Hộp thư mù (GD4), không đăng nhập.** `after` số nguyên ≥ 0 (mặc định 0), `limit` 1..500 (mặc định 200), chỉ chữ số thập phân, tham số lạ → 400. 200 `{items: [{seq, epk, tag}], next}`: `epk` của mục holder trong phong bì và `tag` = `inbox_tag` của hàng (holder tự tính tag từ `epk`, so cục bộ, chỉ `POST /api/inbox/open-batch` mục khớp, kèm `ackSecret` tự tính từ `epk`), chỉ các hàng `vc_envelopes` còn tồn tại có `inbox_tag`, `seq > after`, tăng dần; `next` = `seq` cuối (hoặc `after` nếu rỗng) |
| `POST` | `/api/inbox/open-batch` | **Không đăng nhập.** Mở phong bì phải có `ackSecret` (chỉ biết `tag` thì không đọc được meta/contentHash). Thân `.strict()` `{items: [{tag: ^0x[0-9a-f]{32}$, ackSecret: ^0x[0-9a-f]{64}$}]}`, 1..50 mục. Thứ tự kiểm: thân/trường lạ/`items` không phải mảng (400) → số mục 0 hoặc > 50 (400) → mục sai định dạng hoặc có trường lạ (400 cả yêu cầu) → `tag` trùng trong yêu cầu (400 "items: có tag trùng lặp trong cùng yêu cầu"). Sau đó từng mục độc lập, đúng thứ tự gửi, luôn HTTP 200: `{items: [{tag, status: "ok", envelope, meta: {vcId, issuerAddress, issuerDid, vcType, issuedAt, expiresAt, statusIndex, merkleRoot, merkleProof, contentHash, proofValue, anchorTxHash}} \| {tag, status: "not_found"} \| {tag, status: "forbidden"}]}`. `not_found` = tag không có; `forbidden` = `SHA3-256(32 byte thô của ackSecret)` ≠ `ack_hash` (so hằng thời gian); hai trạng thái này không có `envelope`/`meta`. Không đổi trạng thái; không chứa gì về holder. Tính như 1 lời gọi khi giới hạn tần suất |
| `POST` | `/api/inbox/ack-batch` | **Không đăng nhập.** Thân `.strict()` `{items: [{tag, ackSecret, keep: boolean}]}`, 1..50 mục, cùng thứ tự kiểm định dạng như `open-batch` (`keep` bắt buộc như ack đơn). Từng mục có ngữ nghĩa của `/inbox/{tag}/ack`, luôn HTTP 200: `{items: [{tag, status: "ok", deliveredAt, purgeAfter} \| {tag, status: "not_found"} \| {tag, status: "forbidden"}]}`, đúng thứ tự gửi |
| `POST` | `/api/inbox/{tag}/ack` | **Không đăng nhập.** Thân `.strict()` `{ackSecret: ^0x[0-9a-f]{64}$, keep: boolean}`. Thứ tự: định dạng `tag` (400) → thân (400) → `tag` tồn tại (404) → `SHA3-256(32 byte thô của ackSecret)` = `ack_hash` (403 "Bí mật xác nhận không đúng") → `delivered_at = coalesce(delivered_at, now())`, `purge_after = keep ? NULL : now() + INBOX_RETENTION_DAYS` (mặc định 30 ngày; mỗi lần ack đặt lại). 200 `{deliveredAt, purgeAfter}`. Ticker (`PURGE_INTERVAL_SEC`, mặc định 3600) xoá `vc_envelopes` có `purge_after < now()`, và (nếu `INBOX_UNCLAIMED_TTL_DAYS` > 0, mặc định 90, `0` = tắt; âm hoặc không phải số → lỗi cấu hình lúc khởi động) xoá phong bì **chưa ai nhận** (`delivered_at IS NULL`) tạo quá số ngày đó; phong bì đã nhận / giữ hộ không bị đụng |
| `POST` | `/api/vp-requests/{id}/answer` | **Yêu cầu xác minh, không đăng nhập.** Thân `.strict()` `{blob: {v:1, alg:"A256GCM", epk (32 byte), iv (12 byte), ct (16 byte..256 KiB)}}` (base64). 201 `{id}`. Nộp được đúng MỘT lần: không có / đã đọc → 404, hết hạn → 410, đã có trả lời → 409. Xem mục "Yêu cầu xác minh" |
| `POST` | `/api/vp-requests/{id}/read` | **Yêu cầu xác minh, không đăng nhập.** Thân `.strict()` `{readSecret: ^0x[0-9a-f]{64}$}`. 200 `{blob, inTime}`: `blob = null` khi chưa có trả lời; có thì trả **và xoá hàng** trong cùng câu lệnh, `inTime = true` (đã nộp trong hạn). Trả lời nộp trong hạn còn đọc được thêm **10 phút** sau hạn. Không có → 404, bí mật sai → 403, hết hạn mà không có gì để lấy (hoặc quá ân hạn) → 410 |
| `POST` | `/api/pairings/{id}/answer` | **Ghép mã sinh viên, không đăng nhập.** `{id}` là mã HỘP. Thân `.strict()` `{blob}` cùng dạng với trả lời yêu cầu xác minh, bản mã ≤ 2048 byte. 201 `{id}`. Nộp được đúng MỘT lần: không có / đã huỷ → 404, hết hạn → 410, đã có trả lời → 409. Xem mục "Ghép mã sinh viên với ví" |
| `POST` | `/api/pairings/{id}/read` | **Ghép mã sinh viên, không đăng nhập.** `{id}` là mã ĐỢT. Thân `.strict()` `{readSecret (^0x[0-9a-f]{64}$), after ("" hoặc mã hộp cuối của trang trước)}` → 200 `{items: [{id, blob}], next}`: mỗi trang tối đa 128 hộp đã có trả lời, `next = ""` khi hết. Đọc **không** xoá. Bí mật sai → 403, đợt không còn → 404 |
| `POST` | `/api/pairings/{id}/close` | **Ghép mã sinh viên, không đăng nhập.** Thân `.strict()` `{readSecret, ids (1..1024 mã hộp)}` → 200 `{closed}`. Xoá hộp đã lưu xong trả lời, hoặc huỷ liên kết chưa dùng; chỉ xoá hộp thuộc đúng đợt |
| `GET` | `/api/ipfs/{cid}` | Gateway: chỉ trả DID Document; JSON khác → 404. Từ C4 **không** phát lại phong bì văn bằng `{aad,alg,ct,iv,recipients,v}` và bản trình bày đã mã hoá `{alg,ct,iv,v}` (→ 404) |
| `GET` | `/api/approvals/{cid}` | Công khai, không cần token: chỉ trả chứng thư `VNUDelegationCredential` (`type` chỉ nhận dạng mảng chứa nó; `type` là chuỗi ⇒ 404 như JSON loại khác) (để trình duyệt tự băm và so với `get_info` trên chuỗi). CID sai dạng → 400; không có CID / JSON loại khác → 404 "Không có chứng thư phê duyệt tại CID này" |

### Cần đăng nhập

Tuyến **ghi** (`POST`/`PUT`/`PATCH`/`DELETE`) còn so khoá của phiên với `auth_key` hiện hành trên chuỗi (`get_identity`, đệm 5 s, dùng chung với bước kiểm quyền): lệch (chủ ví đã đổi khoá trực tiếp trên chuỗi) → 401 "Khoá của phiên đã bị thay trên chuỗi — hãy đăng nhập lại bằng khoá mới"; không đọc được chuỗi → 502. Tuyến đọc không đổi; `VERIFY_ONCHAIN=false` bỏ qua bước này.

| Phương thức | Đường dẫn | Vai trò |
|---|---|---|
| `GET` | `/api/auth/me` | mọi vai trò — vai trò hiệu lực tính theo chuỗi như `/auth/verify` (ghi đệm CSDL; chuỗi lỗi hoặc offline giữ vai trò CSDL). Gói v3: một lời gọi `get_identity` (đệm 5 s, dùng chung với `/auth/verify` và middleware) cho `onChain: {hasActiveDid, isActiveAdmin, isActiveIssuer, canDelegate, isRoot, adminStatus, issuerStatus}` (`*Status`: `""`/`active`/`suspended`/`revoked`); `isRoot` = địa chỉ chính là root dạng ví đơn. Thành viên hội đồng KHÔNG mang vai trò `root` trong chỉ mục: xem `isOwner` ở `GET /api/authority/root` |
| `POST` | `/api/ipfs/pin` | mọi vai trò — chỉ ghim được (a) DID Document: `id` là chuỗi bắt đầu `did:` và có `@context`, hoặc (b) chứng thư uỷ quyền: `type` là mảng chứa `"VNUDelegationCredential"` (VC 2.0; gói v3 không còn nhận dạng JSON phẳng cũ, `type` là chuỗi); khác → 400 "Chỉ ghim DID Document hoặc chứng thư uỷ quyền" (kiểm sau `json`, `name` và giới hạn kích thước). Chế độ `pinata`: gọi `PINATA_API_URL` (mặc định API Pinata), CID trả về phải đúng dạng CIDv1 (`b` + 58 ký tự `[a-z2-7]`), sai → 502 "Pinata trả CID không hợp lệ"; Pinata lỗi 401/429/5xx → 502. Đọc (`/api/ipfs/{cid}`, `/did/resolve`): chế độ `pinata` đọc bảng `ipfs_objects` trước rồi mới gateway, nên DID ghi ở chế độ `mock` vẫn đọc được |
| `POST` | `/api/did/save` | mọi vai trò — sau kiểm băm khớp, kiểm NGHIÊM `docJson` (400, trước khi hỏi CSDL/chuỗi) như `/did/update`: `id == did`, `@context` là mảng có phần tử đầu `https://www.w3.org/ns/did/v1` (dùng `Multikey` thì phải có `https://w3id.org/security/multikey/v1`), khoá cấp cao nhất ∈ tập cho phép, `verificationMethod` có đúng MỘT phần tử (id `<did>#key-1`, controller = did), `authentication` và `assertionMethod` đúng `["<did>#key-1"]`, type `Ed25519VerificationKey2020` hoặc `Multikey` với đúng một trong `publicKeyHex`/`publicKeyMultibase` (multibase dài > 60 ký tự bị từ chối trước khi giải), `vnu:profile` (nếu có) đúng lược đồ; khoá của `verificationMethod[0]` phải **bằng khoá công khai của tài khoản đang đăng nhập** |
| `POST` | `/api/did/update` | chủ DID — ghi chỉ mục sau khi TỰ ký `did_registry::update_did_document(cid, hash, expected_version)`. Thân đúng 6 trường `{did, documentCid, documentHash, docJson, txHash, expectedVersion}` (trường lạ → 400; `expectedVersion` số nguyên 1..2147483646). Thứ tự kiểm: định dạng (did, CID, hash, txHash, expectedVersion) → `docJson` bắt buộc → `did` = DID của người đăng nhập → băm tất định của `docJson` = `documentHash` → cấu trúc `docJson` (400): `id == did`, `@context` là mảng, [bản ghi DID chưa có → 404 "Chưa có DID để cập nhật"], `verificationMethod` cùng id/type/controller/khoá với bản trước (cho đổi `publicKeyHex` ↔ `publicKeyMultibase` của CÙNG khoá), `authentication`/`assertionMethod` y nguyên, khoá cấp cao nhất ∈ {`@context`,`id`,`controller`,`verificationMethod`,`authentication`,`assertionMethod`,`created`,`updated`,`vnu:profile`}, `vnu:profile` đúng lược đồ (name 1..120, code ≤ 40, role admin\|issuer, grantedBy `0x`+64 hex thường, grantedByRole root\|admin\|issuer, grantedAt ≥ 0, roleVersion ≥ 1, approvalCid là CID), canonical ≤ 256 KiB → giao dịch (tồn tại, thành công, đúng hàm, đúng người gửi, đúng tham số `[cid, hash, expectedVersion]`) → hỏi lại chuỗi: `active`, phiên bản ≥ `expectedVersion+1`, cid/hash hiện hành = thân, nếu không 409 "Tài liệu DID đã được cập nhật bởi giao dịch khác". Offline (`VERIFY_ONCHAIN=false`): bản ghi chỉ mục phải `active` (nếu không 400 "DID trên chuỗi đang ở trạng thái …") và phiên bản trong chỉ mục phải = `expectedVersion`, nếu không 409. 200 trả bản ghi DID; nhật ký `did.update`. `/did/save` vẫn chỉ nhận `register_did` |
| `GET` | `/api/issuer/stats` · `/api/issuer/credentials` · `/api/issuer/credentials/{vcId}` | issuer — `stats` gồm số theo trạng thái, `byMonth` (12 tháng), `byType`; số đếm theo trạng thái dùng trạng thái ĐẾM: văn bằng đã hết hạn (`expires_at <= now()`) tính `expired`, thắng mọi trạng thái khác (nên `active`/`suspended`/`revoked` không gồm văn bằng hết hạn). Vòng 143: thêm `unclaimed` (số văn bằng còn phong bì chưa được người học nhận, trạng thái đếm `active`/`suspended`) và `roleExpiresAt` (số giây unix hạn uỷ quyền của chính đơn vị đọc bằng MỘT lời gọi `authority::get_info`; `0` = không thời hạn; offline hoặc chuỗi không đọc được ⇒ `null`, vẫn 200). `GET /issuer/credentials?status=` lọc theo cùng trạng thái đếm (`expired` trả văn bằng đã hết hạn); thêm `?merkleRoot=` (`^0x[0-9a-f]{64}$`, sai → 400 "merkleRoot: phải là 0x + 64 ký tự hex chữ thường") lọc trong VC của chính issuer, vẫn trả mảng; mỗi VC trả kèm `effective` (xem mục "Cấp lô và danh sách trạng thái") |
| `GET` | `/api/issuer/batches?limit=&offset=` | issuer — xem theo lô: `{items, total}` (`total` = số lô đã đăng ký, bảng `vc_batches`). Mới nhất trước (`anchored_at` giảm dần, rồi gốc). Mỗi mục `{merkleRoot, vcType, label, start, count, received, issuedAt (= thời điểm neo), anchorTxHash, sampleVcId (null nếu chưa tải mục nào), held, revoked, counts: {active, suspended, expired, revoked, unknown}}`: `count` = số văn bằng đã đăng ký, `received` = số đã tải phong bì; `counts` chỉ tính các văn bằng ĐÃ TẢI, bằng `effective` một lượt (MỘT `get_batch_status` cho ≤ 20 lô của trang, không tăng theo tổng số lô); `held`/`revoked` đọc từ chuỗi (`false` khi offline hoặc không đọc được); chuỗi không đọc được ⇒ văn bằng vào `unknown` (không 5xx); offline theo chỉ mục + hết hạn. `limit` 1..20 (mặc định 10, vượt → 400), `offset` 0..2147483647, khoá lạ → 400 "Tham số không được nhận: …" |
| `POST` | `/api/issuer/batches` | issuer **+ quyền thật trên chuỗi** — bước 1 của cấp lô: đăng ký lô đã neo (`vc_anchor::anchor_batch(root, vcType, start, count)`), xem mục "Cấp lô 2 bước" |
| `POST` | `/api/issuer/batches/check` | issuer **+ quyền thật trên chuỗi** — **kiểm khô tiền neo**: chạy trước khi tốn gas neo gốc, không ghi CSDL, không gửi gì lên chuỗi; xem mục "Cấp lô 2 bước" |
| `POST` | `/api/issuer/batches/{root}/items` · `/items/check` | issuer **+ quyền thật trên chuỗi** — bước 2: tải ≤ 128 phong bì của lô / kiểm khô cùng luật, xem mục "Cấp lô 2 bước" |
| `GET` | `/api/issuer/credentials/{vcId}/envelope` | issuer đã cấp VC đó (người khác → 404) — `{envelope}` |
| `GET` · `POST` | `/api/issuer/status-list/signed` | issuer — tình trạng và nộp bản ký của danh sách trạng thái, xem mục "Cấp lô và danh sách trạng thái". `POST` đòi thêm quyền thật trên chuỗi |
| `GET` | `/api/issuer/status-list/next` | issuer — `{nextIndex}`: chỉ số tự do kế tiếp của đơn vị (online `status_list::next_index`, offline `max(start + count)` của các lô đã đăng ký). Đơn vị cấp đọc giá trị này TRƯỚC khi dựng văn bằng vì chỉ số nằm trong nội dung được băm, rồi neo lô với `start = nextIndex`. Không đọc được chuỗi → 502; tham số query lạ → 400. Chỉ số cấp tuần tự theo dải liên tục; thứ tự cấp lộ ra là chấp nhận được vì lô và dải vốn công khai trên chuỗi |
| `POST` | `/api/issuer/credentials/{vcId}/reissue/check` | issuer **+ quyền thật trên chuỗi** — **kiểm khô** cấp lại (H-1): thân như cấp lại nhưng **không có `txHash`** (`.strict()`); chạy đúng các phép kiểm của tuyến thật TRƯỚC bước xác minh giao dịch, không ghi gì: 200 `{ok: true}`, lỗi cùng mã/thông điệp như tuyến thật. |
| `POST` | `/api/issuer/credentials/{vcId}/revoke` · `/suspend` | issuer (chính đơn vị đã cấp hoặc cấp trên của đơn vị đó) — `status_list::revoke_one` / `suspend_one`; thân `{reasonCode, txHash}` (xem mục "Đổi trạng thái văn bằng"). Quản trị viên / hội đồng dùng tuyến `/admin/credentials/{vcId}/…` |
| `GET` | `/api/issuer/delegation` | issuer — quyền uỷ quyền của mình (`canDelegate`, `delegableMask`, `expiresAt`) và các sub-issuer đã cấp |
| `POST` | `/api/issuer/sub-issuers` | issuer **có bit uỷ quyền trên chuỗi** — `authority::approve_issuer`; offline trả 403 |
| `POST` | `/api/issuer/sub-issuers/{address}/status` | issuer **là cha của địa chỉ đó trên chuỗi** (`get_delegator`) — `status` chỉ `suspended` / `revoked`; offline trả 403 |
| `GET` | `/api/holder/presentations` · `/shares` | mọi tài khoản đã đăng nhập (holder, issuer, admin, root; mọi tuyến `/holder/*` cùng quy tắc). Holder không có tuyến đọc văn bằng: nhận văn bằng qua `/api/inbox/*` |
| `POST` | `/api/holder/presentations` | holder — thân `{vpId, verifierDid?, blob, vpHash, proofValue, challenge?, ttlSeconds?}`. C4: `blob` **thay** `ipfsCid` (gửi `ipfsCid` → 400, trường lạ): đối tượng đúng 4 khoá `v, alg, iv, ct`, `v = 1`, `alg = "A256GCM"`, `iv` 12 byte, `ct` 16 byte..256 KiB (base64); thiếu/thừa khoá hay sai → 400. GD4: **bỏ `vcIds`** (gửi → 400, trường lạ) và bỏ kiểm sở hữu / trạng thái VC; bảng `presentations` không còn cột `vc_ids`. `proofValue` = chữ ký của holder: VP có `proof` Data Integrity (`proofPurpose = authentication`, `verificationMethod = <holder_did>#key-1`) thì là bản sao `proof.proofValue` (`z`+base58btc), VP cũ thì hex; `vpHash` vẫn băm cả VP kể cả `proof`. Thứ tự kiểm: schema → ttl → cấu trúc `blob` → ghi. Blob nằm ở bảng `share_blobs` (hạn = hạn chia sẻ), ghi cùng giao dịch với VP và token |
| `DELETE` | `/api/holder/shares/{token}` | holder — đặt `revoked_at` **và xoá blob** cùng giao dịch; không có → 404, của holder khác → 403 |
| `POST` | `/api/vp-requests` | mọi tài khoản đã đăng nhập — mở hộp trả lời cho một yêu cầu xác minh. Thân `.strict()` `{id (22 ký tự base64url), readHash (^0x[0-9a-f]{64}$), ttlSeconds (60..3600)}` → 201 `{id, expiresAt}`; `id` đã có → 409; tài khoản đang có 50 hộp còn hạn chưa đọc → 429 (đếm trong bộ nhớ tiến trình, không ghi ai tạo vào CSDL) |
| `POST` | `/api/issuer/pairings` | đơn vị cấp còn hiệu lực (kiểm trên chuỗi) — mở một đợt ghép mã sinh viên. Thân `.strict()` `{id, readHash, days (1..30), ids (1..1024 mã hộp, không trùng)}` → 201 `{id, count, expiresAt}`; mã đã có → 409; đang có 20 đợt còn hạn → 429 (đếm trong bộ nhớ tiến trình, không ghi ai tạo vào CSDL) |
| `POST` | `/api/gas/drip` | mọi tài khoản đã đăng nhập — xin phí giao dịch (APT) cho CHÍNH ví đang đăng nhập; xem mục "Vòi phí giao dịch" |
| `GET` | `/api/admin/gas-tap` | `staff` — tình trạng ví vòi: xem mục "Vòi phí giao dịch" |
| `GET` | `/api/admin/metrics?range=15m\|1h\|24h\|7d\|30d` | `staff` — số đo vận hành: xem mục "Giám sát" |
| `POST` | `/api/verify/share/{token}/record` | mọi tài khoản đã đăng nhập |
| `GET` | `/api/verify/history?limit=&offset=` | mọi tài khoản đã đăng nhập — chỉ lịch sử của chính mình; phân trang như mục "Phân trang danh sách (S2)" ở mục "Cấp lô và danh sách trạng thái" (ORDER BY `created_at` giảm dần, rồi `id`) |
| `GET` | `/api/admin/overview` · `/analytics` · `/issuers` · `/admins` · `/check/{address}` · `/audit` | `staff` (`/admins`: `council`) — `overview.onChain` = `{admins, issuers (tổng ba trạng thái), activeAdmins, activeIssuers, rootAdmin, rosterVersion}` từ MỘT lời gọi `get_overview`; `analytics` là số liệu biểu đồ: `credentials` (như `issuer/stats`, theo trạng thái đếm có `expired`), `topIssuers` (5 mục `{did, label, count, revoked, suspended}`, đếm theo cùng trạng thái đếm), `verifications`. `overview.roster.issuers` có thêm `expiringSoon` = số đơn vị `active` có `0 < expiresAt <= now + 30 ngày`, tính trên ảnh chụp sẵn có (không thêm lời gọi chuỗi) |
| `GET` | `/api/admin/roster/{kind}?status=&limit=&offset=` | `staff`; `kind=admins` **chỉ hội đồng** (403 "Chỉ quản trị gốc xem được danh sách quản trị viên"; thêm `root` vào thân trả về) — danh sách đọc từ chuỗi (`get_roles_paginated`, `get_dids_paginated`), đệm theo `roster_version` của `get_overview` (quá 5 s chỉ tốn một lời gọi nhỏ để so version và bộ đếm DID; khớp thì dựng lại phân loại, lệch mới đọc lại danh sách); `expired`/`parent_lost` tính lại theo giờ hiện tại và bản ghi cha trong CÙNG ảnh chụp (không gọi `is_active_issuer` từng đơn vị); admin có thêm `suspended`; mỗi mục theo bản ghi hiện hành kèm `status` = `active` · `suspended` · `revoked` · `expired` · `parent_lost` (đơn vị uỷ quyền đã mất quyền) · `did_inactive` (DID: `active` · `suspended` · `revoked`), lý do, người cấp; tên lấy từ chỉ mục (`registered`). Trả `{items, total, counts}`. Thứ tự kiểm: `kind` (404 "Không có danh sách này") → quyền xem → `status` (400) → `limit` 1..100 → `offset`. Chuỗi không trả lời ⇒ 502 (không trả danh sách thiếu). Đệm 5 s, xoá ngay sau mọi yêu cầu ghi thành công. `/admin/overview` có thêm `roster.{admins,issuers,dids} = {active,total,byStatus}`; `/admin/admins` (bản cũ, từ chỉ mục) chỉ còn cho root |
| `GET` | `/api/admin/audit/verify` | admin, root **+ quyền thật trên chuỗi** (GĐ5 E3) — duyệt chuỗi băm `audit_log` theo `id` tăng (`prev_hash`, `row_hash` = SHA3-256 tuần tự hoá tất định của `{prev, actor, action, target, detail, at}`, `at` = `created_at` ISO mili giây UTC); 200 `{ok, checked, legacy, brokenAt}` — `legacy` = số hàng cũ chưa có băm, `brokenAt` = `id` hàng lệch đầu tiên hoặc `null` |
| `GET` | `/api/admin/reconcile` | admin, root **+ quyền thật trên chuỗi** (GĐ5 E2) — đối soát chỉ mục ↔ chuỗi, chỉ đọc: 200 `{checked, drift: [{vcId, db, chain}], unreadable: [vcId]}` (`chain` = trạng thái hiệu lực đọc từ chuỗi; `unreadable` = không đọc được chuỗi). `VERIFY_ONCHAIN=false` ⇒ 409 "Đối soát cần chế độ on-chain". Thứ tự: xác thực → vai trò → quyền trên chuỗi → kiểm chế độ |
| `GET` | `/api/admin/chain-alerts` | `staff` — lô lạ (có trên chuỗi, không có trong chỉ mục), xem mục "Phát hiện lô lạ" |
| `GET` | `/api/issuer/chain-alerts` | issuer — như trên nhưng chỉ của chính mình, thêm `indexedRoots`, xem mục "Phát hiện lô lạ" |
| `GET` | `/api/admin/credentials/{vcId}` | admin, root **+ quyền thật trên chuỗi** — kèm `batch: {root, start, count, revoked, revokedAt} \| null`: `root` = `merkle_root`; `start`/`count` = dải chỉ số đã đăng ký của lô (bảng `vc_batches`); `revoked`/`revokedAt` đọc `get_root` (offline: `false`/`null`; không đọc được hoặc gốc không có trên chuỗi: `null`/`null` — KHÔNG phải "chưa thu hồi"; chưa thu hồi: `false`/`null`); VC không có `merkle_root` ⇒ `batch: null` |
| `POST` | `/api/admin/batches/{root}/revoke` | **chỉ hội đồng** (thành viên owners của root; giao dịch thực thi multisig) — `vc_anchor::revoke_root(root, code)`. Thân `{reasonCode, txHash}` (strict); `root` = `0x`+64 hex (sai ⇒ 400). Thứ tự: hình dạng → người gọi thuộc hội đồng (403 "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác này", TRƯỚC 404 và xác minh giao dịch) → lô có trong `vc_batches` (404 "Không tìm thấy lô văn bằng") → giao dịch thực thi multisig `[root, code]` (400) → (online) `RootRevokedEvent` + `StatusRangeRevokedEvent` khớp gốc, đơn vị, mã lý do và `start`/`count` của `get_root` (400 "Sự kiện thu hồi trên chuỗi không khớp …") → `get_root(root).revoked` phải `true` (409 "Trên chuỗi gốc này chưa bị thu hồi — giao dịch đã cũ"; không đọc được ⇒ 502) → `UPDATE credentials SET status='revoked'` mọi hàng ĐÃ TẢI có `merkle_root` đó → audit `vc.revoke_root` (target = root, detail `{reason: "RCnn", txHash, count}`). 200 `{root, revoked: true, count}` (`count` = số văn bằng đã đăng ký của lô). |
| `POST` | `/api/admin/credentials/{vcId}/revoke` · `/suspend` · `/reinstate` | `staff` — `status_list::*_one` theo ma trận quyền (mục "Đổi trạng thái văn bằng"): quản trị viên chỉ `suspend`/`reinstate`; `revoke` của VC đơn vị khác chỉ hội đồng (quản trị viên ⇒ 403 "Quản trị viên không thu hồi được văn bằng của đơn vị khác — hãy trình Hội đồng") |
| `POST` | `/api/admin/dids/{address}/status` | quản trị viên đang hoạt động **hoặc thành viên hội đồng** (quyền thật trên chuỗi) — thân `{status, reasonCode, txHash}`, `status` = `suspended` / `active` / `revoked` → `suspend_did` / `reactivate_did` / `revoke_did(target, code)`; thu hồi DID hạ vai trò admin/issuer về `holder` (M-01). **`status = revoked` chỉ hội đồng**: quản trị viên thường ⇒ 403 "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác này", sau kiểm hình dạng (400) và TRƯỚC xác minh giao dịch; `suspended`/`active` vẫn cho quản trị viên. Giao dịch hội đồng là giao dịch **thực thi multisig** (xem mục "Hội đồng") |

Từ 13/11/2026, **mọi** tuyến `/api/admin/*` (kể cả tuyến chỉ đọc) đối chiếu quyền admin
trên chuỗi, không chỉ vai trò trong CSDL (V1): admin bị thu hồi ngoài ứng dụng không đọc
tiếp được nhật ký và toàn văn văn bằng. Gói v3: tuyến `/api/admin/*` kiểm kind **`staff`** (quản trị viên
đang hoạt động theo `get_identity`, hoặc thành viên hội đồng) hoặc **`council`** (chỉ thành viên hội đồng);
KHÔNG còn đòi `entities.role` (thành viên hội đồng là người dùng thường, multisig không có khoá nên không
có hàng nào mang vai trò root). Người không đủ quyền ⇒ 403 "Địa chỉ này không phải admin đang hoạt động hay
thành viên hội đồng trên chuỗi" (`staff`) hoặc "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác
này" (`council`); không đọc được chuỗi ⇒ 502. `GET /api/admin/admins` và `POST /api/admin/batches/{root}/revoke`
là `council`.

Mọi tuyến đổi trạng thái (VC, issuer, admin, DID) sau khi xác minh giao dịch còn **hỏi
chuỗi trạng thái hiện tại** phải đúng là trạng thái sắp ghi — giao dịch có thật nhưng
cũ (phát lại) bị từ chối `409` (V2).

### Quản trị quyền hạn trên chuỗi

Cấp và thu hồi vai trò **không phải** là thao tác của backend: chính người quản
trị ký giao dịch từ ví của mình, backend chỉ **xác minh giao dịch đó có thật**
rồi cập nhật chỉ mục. Contract mới là bên quyết định ai được làm gì.

| Phương thức | Đường dẫn | Vai trò | Hàm entry được xác minh |
|---|---|---|---|
| `GET` | `/api/admin/authority/root` | `staff` | — (xem "Hội đồng" bên dưới về thân trả về) |
| `GET` | `/api/admin/authority/role/{address}` | `staff` | — (`isActiveAdmin`/`isActiveIssuer`/`canDelegate` từ MỘT lời gọi `get_identity`; thêm `isRoot`, `adminStatus`, `issuerStatus`) |
| `POST` | `/api/admin/authority/admins` | `council` | `authority::grant_admin` — thân `{address, txHash}` |
| `POST` | `/api/admin/authority/admins/{address}/status` | `staff`; `suspended`: quản trị viên đang hoạt động (không phải chính mình — chỉ chặn giao dịch thường, thực thi multisig của hội đồng thì không tính là "tự đổi" — và không phải root) hoặc hội đồng; `active`/`revoked`: **chỉ hội đồng** | `suspend_admin` / `reactivate_admin` / `revoke_admin(target, code)` — thân strict `{status, reasonCode, txHash}` |
| `POST` | `/api/admin/authority/issuers` | `staff`; `vcTypeMask` có bit uỷ quyền (32) thì **chỉ hội đồng** (403) | `authority::approve_issuer` |
| `POST` | `/api/admin/authority/issuers/{address}/status` | `staff` | `suspend_issuer` / `reactivate_issuer` / `revoke_issuer(issuer, code)` — thân `{status, reasonCode, txHash}` |
| `POST` | `/api/admin/authority/issuers/{address}/renew` | `staff` — `authority::renew_issuer(issuer, expires_at)`; thân `{expiresAt (giây Unix ≥ 1), txHash}` (strict). Thứ tự: zod → `expiresAt` ở tương lai (400 "Thời điểm hết hạn phải ở tương lai") → xác minh giao dịch (hàm, người gửi, `[issuer, expires_at]`) → `get_roles`: bản ghi `active` và hạn == `expiresAt` (409 "… không khớp thao tác — giao dịch đã cũ") → audit `issuer.renew` (detail `{expiresAt, txHash}`; CSDL không có cột hạn nên không ghi hạn). Hợp đồng quyết định người được gia hạn. 200 như tuyến `status` |
| `POST` | `/api/issuer/sub-issuers/{address}/renew` | issuer **+ quyền thật trên chuỗi**, chỉ cha hiện hành (`parent` trong `get_roles` == người gọi; không phải ⇒ 403 "Địa chỉ này không phải sub-issuer do bạn cấp"; offline ⇒ 403 "Chế độ không nối chuỗi không xác định được quan hệ uỷ quyền") — cùng thân, thứ tự và lỗi như tuyến admin sau bước 403 |
| `POST` | `/api/admin/authority/root/propose` | `council` | `authority::propose_root` — địa chỉ đề cử là tài khoản multisig mới, **không cần đã ghi danh** (offline vẫn cần); trùng root hiện tại ⇒ 400; hỏi lại chuỗi: `get_pending_root` == địa chỉ (409) |
| `POST` | `/api/admin/authority/root/cancel` | `council` | `authority::cancel_root_transfer` — hỏi lại chuỗi: không còn đề cử chờ (409) |
| `GET` | `/api/authority/root` | **mọi vai trò đã đăng nhập** | — |
| `POST` | `/api/authority/root/accept` | **mọi vai trò đã đăng nhập** | `authority::accept_root` — qua giao dịch thực thi của hội đồng mới (hoặc giao dịch thường nếu bên nhận là ví đơn); hỏi lại chuỗi: không còn đề cử chờ (409) |

Hai tuyến cuối **cố ý không chặn theo vai trò**: bên được đề cử làm root, tại
đúng thời điểm ký nhận, chưa phải root trên chuỗi (và hội đồng mới chưa phải root nên "thuộc hội đồng" chưa
đúng). Rào chắn thật vẫn còn nguyên — `accept_root` chỉ thành công trên chuỗi nếu bên ký đúng là địa chỉ
đang được đề cử, giao dịch được xác minh SAU khi chạy (root hiện tại phải là multisig của giao dịch và người
gửi ∈ owners), và backend từ chối nếu không xác minh được giao dịch.

### Hội đồng (root là tài khoản multisig)

Root gói v3 là tài khoản `0x1::multisig_account` (k/n chủ sở hữu). Quyền hội đồng (kind `council`) =
người đăng nhập ∈ `owners(root)` đọc từ chuỗi (`get_root_admin` rồi `multisig_account::owners`, chủ sở hữu
đệm 5 s) — không bao giờ từ `entities.role`. Root còn là ví đơn (trước khi chuyển cho hội đồng) thì chính root
được tính. Mọi tuyến việc của root (cấp/kích hoạt lại/thu hồi admin, đề cử/huỷ/nhận root, cấp bit uỷ quyền,
thu hồi DID, thu hồi cả lô…) nhận `txHash` của giao dịch **thực thi** multisig do chính người đăng nhập gửi,
rồi kiểm theo thứ tự rẻ trước, đắt sau: giao dịch có thật và `success` → `payload.type == multisig_payload` và
`transaction_payload` không rỗng (thực thi không kèm payload bị từ chối 400) → người gửi == người đăng nhập →
không có `TransactionExecutionFailed` (lỗi bên trong vẫn cho `success = true`) và có `TransactionExecutionSucceeded`
của đúng multisig, `executor` == người đăng nhập → hàm + tham số của payload khớp → từ chuỗi: multisig == root
hiện tại và người đăng nhập ∈ owners (hai lời gọi chuỗi để cuối). Sau đó hỏi lại trạng thái hiện tại (409 nếu cũ).
Người không thuộc hội đồng ⇒ 403 trước khi xác minh giao dịch; không đọc được hội đồng ⇒ 502. Offline
(`VERIFY_ONCHAIN=false`) giữ `actor.Role == "root"`.

`GET /api/admin/authority/root` và `GET /api/authority/root` trả `{root, owners, threshold, isOwner, rootAdmin,
pendingRoot, callerIsRoot, callerIsPendingRoot, source}`: `root`/`rootAdmin` = địa chỉ root (`null` nếu chưa có),
`owners` = mảng địa chỉ 64 hex và `threshold` = `num_signatures_required` (cả hai `null` khi không đọc được, vd. root
còn là ví đơn; offline cũng `null` vì không có chuỗi để đọc), `isOwner` = người gọi thuộc hội đồng, `callerIsRoot` = người gọi chính là địa chỉ root.
Phần đọc chuỗi được đệm `AUTHORITY_ROOT_CACHE_SEC` (30) giây, xoá sau thao tác ghi về quyền/DID; chỉ để hiển thị, phép kiểm quyền không dùng đệm này.
`GET /api/admin/roster/admins` (chỉ hội đồng) thêm `root` (root không có bản ghi vai trò nên không nằm trong `items`).

**Ảnh hưởng tới vai trò trong CSDL** (chỉ mục, không phải nguồn sự thật):

| Thao tác | Vai trò sau đó |
|---|---|
| `grant_admin` | `admin` |
| `suspend_admin` | `holder` (không còn quyền admin; chỉ mục hạ về holder) |
| `reactivate_admin` | `admin` |
| `revoke_admin` | `holder` — vẫn giữ DID và văn bằng của mình |
| `approve_issuer` | `issuer` |
| `issuer status = suspended` / `active` | **không đổi** — quyền còn đó, chỉ bị khoá |
| `issuer status = revoked` | `holder` |
| `accept_root` | bên nhận là ví đơn: `root`; bên nhận là multisig: không hàng nào mang `root`. Mọi hàng `root` khác hạ xuống `holder` — trên chuỗi root cũ không có bản ghi admin nào |
| `admin_revoke_did` (`/admin/dids/{address}/status`, `revoked`) | `holder` nếu đang là admin/issuer — hợp đồng thu hồi luôn vai trò (M-01) |

### Xem xét theo lô, cấp lại, chuyển ví, tự khoá DID

Thứ tự kiểm rẻ trước, đắt sau; kiểm ở `tests/api/tx-binding.mjs` (chế độ nghiêm ngặt, fullnode giả).

| Phương thức | Đường dẫn | Vai trò | Hàm entry được xác minh | Ghi chú |
|---|---|---|---|---|
| `GET` | `/api/admin/issuers/{address}/credentials` | admin, root **+ admin trên chuỗi** | — | Mọi VC do một issuer cấp, mới nhất trước (phân trang `limit`/`offset`, lọc `merkleRoot`) |
| `GET` | `/api/admin/issuers/{address}/batches?limit=&offset=` | admin, root **+ admin trên chuỗi** | — | Các lô của một issuer, cùng nội dung và giới hạn như `GET /issuer/batches`; `address` sai → 400 "địa chỉ ví không hợp lệ" trước mọi truy vấn |
| `POST` | `/api/admin/credentials/batch` | `staff` | `status_list::{suspend,revoke,reinstate}_one` (1 VC) / `_many` (2..1024 VC) | Thân `{action ∈ suspend\|revoke\|reinstate, vcIds[1..1024], reasonCode (0..8), txHash}` (`reason` chữ không còn: trường lạ → 400); mọi VC cùng một issuer; action sai → 400 "action: phải là suspend, revoke hoặc reinstate". Quyền theo ma trận ("Đổi trạng thái văn bằng"). `reinstate` (sự kiện `StatusChangedEvent` action 2): đích `active`, chỉ áp lên văn bằng đang `suspended`, mục không nằm trong `changed` ⇒ `skipped`, cả lô đã cũ ⇒ 409; nhật ký `vc.reinstate` |
| `GET` | `/api/issuer/review/{address}/credentials` | issuer | — | Chỉ khi `address` là sub-issuer của mình (offline: 403); phân trang `limit`/`offset` (tham số sai → 400 trước 403) |
| `POST` | `/api/issuer/review/batch` | issuer | `status_list::revoke_one\|many` / `suspend_one\|many` | Như tuyến admin nhưng KHÔNG nhận `reinstate` (400 "action: phải là suspend hoặc revoke", ở bước hình dạng); người gọi là chính đơn vị đã cấp hoặc cấp trên hiện hành của đơn vị đó (403 nếu không) |
| `POST` | `/api/issuer/credentials/{vcId}/reissue` | issuer **+ issuer trên chuỗi** | `vc_anchor::reissue(root, vcType, start, old_issuer, old_index)` | Thân `{txHash, root, vcType, item}` với `item.statusIndex` = `start` của lô một văn bằng; lý do thu hồi chỉ số cũ cố định mã 5 (không có tham số lý do); 201 trả VC mới |
| `POST` | `/api/admin/identity-migrations` | admin, root **+ admin trên chuỗi** | — (hồ sơ hành chính) | Thân `{oldAddress, newAddress, note}` |
| `GET` | `/api/admin/identity-migrations/{address}` | admin, root **+ admin trên chuỗi** | — | `null` nếu chưa chuyển |
| `GET` | `/api/issuer/holders/{address}/migration` | issuer | — | Chỉ issuer đang hoạt động trên chuỗi (GD4: máy chủ không biết đã cấp cho ví nào); mỗi lần tra ghi audit `holder.migration.lookup` |
| `POST` | `/api/did/self-status` | mọi vai trò đã đăng nhập | `suspend_own_did` / `reactivate_own_did` | Thân `{status: suspended\|active, txHash}` |

**Lô (C2).** Kết quả `{changed, skipped, stale}`. Mọi `vcIds` phải cùng một issuer (khác
→ 400) và có chỉ số trạng thái. Backend sắp theo `status_index` tăng dần (hợp đồng đòi),
đối chiếu tham số `(issuer, indices | index, code)`, rồi ghi **theo
`StatusChangedEvent.changed` của chính giao dịch** (mục gửi mà không nằm trong `changed` ⇒ `skipped`) — không theo danh sách client gửi.
Mục đã đổi trên chuỗi nhưng trạng thái hiện tại đã khác (có thao tác chen vào) vào
`stale` và không ghi; mọi mục đều `stale` thì 409 (chống phát lại, quyết định #19). Mỗi
VC đổi ghi một dòng `vc.suspend`/`vc.revoke` với `batch: true`.

**Cấp lại (C3).** VC cũ phải đang `active` (kể cả đã hết hạn), chưa bị thay, cùng
loại; người gọi là issuer gốc hoặc issuer cha. GD4: bỏ kiểm "DID holder cũ không còn
ACTIVE" (máy chủ không biết holder; việc này chuyển sang trình duyệt issuer). Giao dịch `reissue(new_root, vc_type, start, old_issuer, old_index)` có đúng 5 tham số (lý do thu hồi chỉ số cũ cố định mã 5); `start` = `item.statusIndex`. Backend đối chiếu `VCBatchAnchoredEvent` (start = chỉ số mới, count 1), `VCReissuedEvent`, `get_root(root)`
và `get_status(old)` (đã thu hồi) trên chuỗi (fullnode lỗi mạng/429/5xx → 502 "Không đọc được danh sách trạng thái trên chuỗi, thử lại sau", không ghi gì và không bị hiểu là giao dịch vô hiệu), rồi ghi lô một văn bằng (`vc_batches`), VC mới (`replaces_vc_id`) và thu hồi VC
cũ (`status_reason = "replaced"`, `replaced_by_vc_id`) trong **một** giao dịch CSDL.
Chuỗi không lưu liên kết cũ → mới nên báo cáo xác minh `credentials[].replacedBy` chỉ báo
khi chuỗi xác nhận VC cũ đã thu hồi.

**Chuyển ví (P4.2).** Không ghi lên chuỗi: mối nối hai ví của một người là thông
tin cá nhân. Rào: ví cũ không còn DID hoạt động, ví mới có DID hoạt động, mỗi ví cũ
chuyển một lần. Nhật ký: `did.migrate`.

### Cấp lô và danh sách trạng thái (v3) — neo gốc Merkle theo lô

Chuỗi (`vc_anchor`, `status_list`) không biết holder, CID hay hash từng VC: chỉ gốc Merkle
của lô và bitstring thu hồi / tạm ngưng theo **chỉ số** trong danh sách của issuer.

**Cấp lô 2 bước (v3).** Chuỗi cấp chỉ số TUẦN TỰ theo dải liên tục: đơn vị cấp đọc `GET /issuer/status-list/next`
(`nextIndex`), dựng văn bằng (chỉ số nằm trong nội dung được băm), neo MỘT gốc Merkle cho `[start, start+count)` với
`start = nextIndex`, `1 ≤ count ≤ 1024`, rồi đăng ký lô và tải phong bì theo phần ≤ 128 mục. Mọi phản hồi trả lô
(`GET /issuer/batches`, `GET /admin/issuers/{address}/batches`) có `issuedAt` dạng ISO 8601 UTC đúng 3 chữ số mili giây
(`2026-12-22T10:00:00.000Z`). Đọc giao dịch bị lỗi đọc chuỗi (429 sau khi hết thử lại, 5xx, mạng) khi xác minh `txHash` ⇒ 502
"Fullnode trả <mã>" / "Không gọi được fullnode …", không bao giờ là 400 "Không tìm thấy giao dịch này trên chuỗi" (chỉ 404 thật của fullnode mới là 400);
`GET /lookup` với mã giao dịch cũng vậy. Tham số query lạ của `GET /issuer/status-list/next` ⇒ 400 "Tham số không được nhận: <khoá>".

*Bước 1 — `POST /api/issuer/batches`* (issuer + quyền thật trên chuỗi), thân `.strict()`
`{txHash, root, vcType, start, count}` (`vcType` đúng một bit 1..32; `start`, `count` số nguyên JSON, bắt buộc). Thứ tự kiểm
(mã): schema (400) → `1 ≤ count ≤ 1024`, `start ≥ 0`, `start + count ≤ 131072` (400) → gốc chưa đăng ký (409 "Gốc Merkle này
đã được ghi nhận") → giao dịch `vc_anchor::anchor_batch(root, vcType, start, count)`, đúng người gửi (400) →
`VCBatchAnchoredEvent` khớp gốc, đơn vị, loại, `start`, `count` (400) → hỏi lại `get_root`: tồn tại, đúng đơn vị / loại / dải,
chưa thu hồi (409; không đọc được ⇒ 502) → **offline** (`VERIFY_ONCHAIN=false`, không có chuỗi tự kiểm): `start` phải bằng chỉ số kế tiếp của đơn vị
(cùng nguồn với `/issuer/status-list/next`), lệch ⇒ 409 "Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là N, không phải S" → `INSERT vc_batches` (trùng gốc hoặc trùng `start` của đơn vị → 409) → audit `vc.issue`
(target = gốc, detail `{vcType, txHash, root, start, count}`; không còn một dòng mỗi VC). 201 `{root, start, count}`.

*Bước 2 — `POST /api/issuer/batches/{root}/items`* (issuer + quyền thật trên chuỗi), thân `.strict()`:

```json
{ "items": [ { "vcId": "urn:uuid:…", "inboxTag": "0x…32", "ackHash": "0x…64",
               "statusIndex": 0, "contentHash": "0x…64", "proofValue": "z… (bản sao proof.proofValue) hoặc hex cũ, ≥16 ký tự",
               "merkleProof": ["0x…64"], "envelope": { }, "issuedAt": "ISO", "expiresAt": "ISO|null" } ] }
```

`items` 1..128 (`chain.MaxItemsPerUpload`; thân tối đa 2 MB); `statusIndex` 0..131071; `merkleProof` ≤ 20 phần tử; `inboxTag`
(`^0x[0-9a-f]{32}$`), `ackHash` (`^0x[0-9a-f]{64}$`, = SHA3-256 của bí mật xác nhận 32 byte thô). Gốc sai dạng → 400; lô không có hoặc
của đơn vị khác → 404 "Không tìm thấy lô văn bằng". Mỗi mục kiểm RẺ TRƯỚC ĐẮT SAU, mỗi mục tối đa một lỗi, lỗi đầu tiên (theo
thứ tự mục) làm cả yêu cầu thất bại và không ghi gì: `vcId`/`statusIndex` không trùng trong yêu cầu (400) → `statusIndex` ∈
`[start, start+count)` của lô (400) → lá + bằng chứng ⇒ gốc của lô (400) → cấu trúc phong bì (`aad = "vnu-vc:" + "0x"+SHA3-256(vcId)`,
đúng 1 mục `holder` có `kid` = `inboxTag`, đúng 1 mục `issuer` có `kid` = địa chỉ issuer, 2..4 mục) (400) → hạn sau ngày cấp (400) → rồi
MỘT truy vấn CSDL: `vcId` đã tải mà KHÔNG cùng `(gốc, statusIndex, contentHash)` → 409 "VC này đã được ghi nhận: …"; cùng bộ đó ⇒
**không đổi** (đếm vào `unchanged`); chỉ số đã tải cho `vcId` khác → 409 "Chỉ số trạng thái N đã được cấp cho một văn bằng khác"; còn lại là mục
mới, ghi MỘT giao dịch CSDL (`credentials` + `vc_envelopes` kèm `inbox_tag`, `ack_hash`; `inbox_tag` trùng → 409). Phản hồi
`{root, inserted, unchanged}`: **201** nếu `inserted > 0`, **200** nếu mọi mục đã có. Không audit từng mục. Tải lại cả phần là an toàn (lặp lại được).

*Kiểm khô tiền neo — `POST /api/issuer/batches/check`* (issuer + quyền thật trên chuỗi; không ghi, không gửi giao dịch), thân `.strict()`
`{root, vcType, start, count, items}` (`items` 1..128, từng mục như bước 2). Thứ tự kiểm: schema và dải (400: `1 ≤ count ≤ 1024`, `start ≥ 0`,
`start + count ≤ 131072`) → hình dạng `items` (400, như bước 2) → `vcType` thuộc mặt nạ của đơn vị (403 "Đơn vị không được cấp loại văn bằng này …"; chỉ khi có
chuỗi, offline không biết mặt nạ) → `start` bằng chỉ số kế tiếp (cùng nguồn `/issuer/status-list/next`; lệch ⇒ 409 "Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị:
kế tiếp là N, không phải S"; không đọc được chuỗi ⇒ 502) → gốc chưa từng ghi nhận trong `vc_batches` (409 "Gốc Merkle này đã được ghi nhận"; chuỗi không được hỏi —
neo lại cùng gốc thì chính chuỗi từ chối) → từng mục bằng ĐÚNG luật của `/items/check` (cùng hàm; chỉ bỏ điều kiện "lô đã đăng ký": dải lấy từ thân). 200
`{ok, problems: [{index, vcId, message}]}` (`index` theo `items` của yêu cầu; không có `new`/`unchanged`).

*Kiểm khô — `POST /api/issuer/batches/{root}/items/check`*: cùng thân, cùng luật, **không ghi**; gom MỌI lỗi: 200
`{ok, problems: [{index, vcId, message}], new, unchanged}` (`ok` = `problems` rỗng; thứ tự `problems`: lỗi ngoài chuỗi theo `index`, rồi xung đột CSDL theo
`index`; `message` đúng thông điệp tuyến thật ném). Lỗi hình dạng thân, gốc sai dạng (400), lô không có (404) vẫn như tuyến thật.

Bản ghi VC không có `onChainVcId`, `ipfsCid`, `vcIdHash`, `holderDid`, `holderAddress`.
`UnclaimedCount` (`/issuer/stats.unclaimed`) chỉ tính mục ĐÃ TẢI.

**Phân trang danh sách (S2).** `GET /issuer/credentials` (giữ `status=`), `/admin/issuers/{address}/credentials` (thêm
`merkleRoot=` = `^0x[0-9a-f]{64}$`, sai → 400 "merkleRoot phải là 0x + 64 ký tự hex thường"), `/issuer/review/{address}/credentials`,
`/holder/shares`, `/verify/history` nhận `?limit=&offset=`: `limit` 1..100 (mặc định 50), `offset` 0..2147483647 (mặc định 0);
chỉ chữ số thập phân (rỗng, âm, thập phân, ngoài khoảng → 400, thông điệp nhắc tên khoá `limit`/`offset`); khoá truy vấn lạ → 400.
Thứ tự: thời gian giảm dần (`issued_at` / `created_at`), hoà thì `vc_id` / `token` / `id`. Phản hồi vẫn là mảng; còn trang sau khi độ dài = `limit`.
Tuyến review: kiểm tham số TRƯỚC kiểm quyền (400 trước 403).

**`effective` (M-2).** `GET /issuer/credentials`, `/issuer/credentials/{vcId}`, `/admin/credentials/{vcId}`,
`/admin/issuers/{address}/credentials`, `/issuer/review/{address}/credentials` (như holder) trả mỗi VC kèm
`effective: {status, source, drift, held?}`, tính MỘT lượt cho cả danh sách bằng `verifier_view::get_batch_status`
(≤ 64 gốc mỗi lời gọi, tự chia cụm; lát bit chỉ phủ dải của lô; không hỏi từng VC, không đọc 16 KB danh sách đầy đủ). `status` ∈
`active|suspended|revoked|expired|unknown` (`unknown` khi không đọc được chuỗi, lô chưa neo hoặc chỉ số ngoài dải của lô — không bao giờ là
`active`); thứ tự: hết hạn → lô/chỉ số thu hồi → lô bị tạm giữ gốc (`root_hold`) hoặc chỉ số tạm ngưng → `active`. Lô bị tạm giữ gốc ⇒ `status = "suspended"` kèm
`held: true` (khoá `held` chỉ có khi `true`; báo cáo xác minh của máy chủ `credentials[]` luôn có `held`); `held` không tính là `drift`.
`source` ∈ `chain|db-index|db`; `drift = true` khi trạng thái trên chuỗi khác cột `status` của chỉ mục.

**Kiểm khô (H-1).** `POST /issuer/batches/{root}/items/check` và `/credentials/{vcId}/reissue/check` chạy: schema (`.strict()`) → kiểm
ngoài chuỗi (lá/bằng chứng, phong bì, hạn, dải, `vcId`/chỉ số chưa có) — với cấp lại
thêm VC cũ tồn tại, quyền, trạng thái, loại, chỉ số, gốc chưa đăng ký — và dừng trước `verifyTransaction`.
`vcType` chỉ nhận số nguyên JSON (chuỗi `"4"` → 400, không coerce).

**Bước xác minh "Nội dung văn bằng khớp bản neo" (M-3)** thêm, cho mỗi VC (sai một điều ⇒ VC không đạt,
lý do nối vào `detail` dạng ` — không đạt: <vcId>: <lý do>; …`): `issuer` (chuỗi hoặc `{id}`) = `issuer_did`;
`credentialSubject.id` = `holder_did` của VP (GD4: không còn người nhận theo từng VC) và khác DID issuer; `credentialStatus` có đủ hai mục `statusPurpose` `revocation` và
`suspension`, `statusListCredential` kết thúc bằng `/status/<issuer_address>/<purpose>`; `proof.proofValue`
(nếu có) = `proof_value` đã ghi. VC có `proof.type = "DataIntegrityProof"` (W3C Data Integrity, `eddsa-jcs-2022`)
BẮT BUỘC đi đường này: `cryptosuite = eddsa-jcs-2022`, `created` đúng RFC 3339, `proofPurpose = assertionMethod`,
`verificationMethod = <issuer_did>#key-1`, `proofValue` = `z` + base58btc(64 byte), chữ ký Ed25519 của
`entities.public_key_hex` trên `SHA-256(JCS(proof bỏ proofValue + @context)) ‖ SHA-256(JCS(nội dung))`, trong đó **nội dung** = VC bỏ `proof` và bỏ `vnu:disclosures`. VC không có
proof (hoặc proof khác) đi đường cũ: `proof_value` (hex) hợp lệ trên `canonicalize(nội dung)`. Lá Merkle luôn tính
trên `SHA3-256(canonicalize(nội dung))`; hạn: `expires_at` null ⇔ VC không có khoá `validUntil`, có thì cùng thời điểm.

**Bước xác minh "Thuộc tính được tiết lộ khớp văn bằng"** (không advisory; chỉ có khi bản trình bày chứa văn bằng dạng tiết lộ
chọn lọc hoặc có khoá `vnu:disclosures`). Văn bằng dạng này có `credentialSubject = {id, "vnu:sd": {alg: "sha3-256", digests}}`,
`digests` là `0x` + 64 hex thường, tăng dần nghiêm ngặt, tối đa 64. Mỗi thuộc tính là một mục `[muối, tên, giá trị]` (muối 16 byte
base64url; tên `vnu:` + chữ và số ASCII; giá trị khác `null`), băm mục = `SHA3-256("vnu-trust/sd/v1" ‖ 0x00 ‖ JCS(mục))`. Các mục nằm ở khoá
`vnu:disclosures` cấp cao nhất của văn bằng, NGOÀI phần băm và ký của đơn vị cấp, nhưng được chữ ký bản trình bày và `vpHash` phủ. Bước
đỏ khi một văn bằng bất kỳ có: băm mục không nằm trong `digests`, hai mục trùng tên, tên bị cấm hoặc đè thuộc tính sẵn có, mục sai
cấu trúc, nhiều mục hơn số băm, hoặc văn bằng dạng cũ bị gắn mục. Thiếu mục là hợp lệ (người học không tiết lộ). Báo cáo được lưu lại
nên `detail` = `"N/M văn bằng có thuộc tính khớp băm đã ký."` + `" Văn bằng thứ i: <lý do>"`, không nêu tên, giá trị hay số thuộc tính
bị giấu. Cài đặt: `backend-go/internal/disclosure` ↔ `frontend/src/lib/selectiveDisclosure.ts`, vector chung
`frontend/tests/fixtures/selective-disclosure-vectors.json`.

**Merkle** (`backend-go/internal/merkle`, phải giống hệt giao diện `frontend/src/lib/merkle.ts`): lá =
`SHA3-256(0x00 ‖ contentHash 32 byte)`; nút = `SHA3-256(0x01 ‖ min(a,b) ‖ max(a,b))` (so byte); nút
lẻ đẩy lên nguyên; một lá thì gốc = lá. Thứ tự bit danh sách trạng thái: chỉ số `i` ở byte `i/8`,
mặt nạ `0x80 >> (i%8)`.

**Phong bì** nằm trong thân cấp và bảng `vc_envelopes` (không còn IPFS): holder đọc qua
`POST /inbox/open-batch` (GD4, không đăng nhập, khoá bằng `ackSecret`), issuer qua `/issuer/credentials/{vcId}/envelope` → `{envelope}`
(không phải issuer đã cấp → 404). Trường của bản ghi VC trả ra: **thêm** `status_index`, `merkle_root`,
`merkle_proof`, `anchor_tx_hash`; **bỏ** `on_chain_vc_id`, `ipfs_cid`, `vc_id_hash`.

**Đổi trạng thái:** xem mục "Đổi trạng thái văn bằng (v3)" (hàm `*_one` / `*_many`, `reasonCode`).

**Xác minh (báo cáo của máy chủ, chỉ để tham khảo):** các bước "còn hiệu lực" và "nội dung khớp bản neo trên chuỗi" dùng MỘT
lượt `verifier_view::get_batch_status` cho mọi gốc của các văn bằng trong bản trình bày (≤ 64 gốc mỗi lời gọi; không hỏi từng
văn bằng, không đọc 16 KB danh sách đầy đủ, không `get_root` riêng từng gốc): hết hạn → lô/chỉ số thu hồi → tạm giữ gốc hoặc chỉ số tạm
ngưng; `credentialStatus.statusListIndex` = `status_index` và nằm trong dải của lô, SHA3-256(VC) ⇒ lá ⇒ bằng chứng ⇒ gốc lưu, gốc có
trên chuỗi, cùng issuer, cùng loại. Không đệm.

**`GET /api/status/{issuer}/{purpose}`** (công khai, đệm 5 giây) — `BitstringStatusListCredential`
theo W3C Bitstring Status List v1.0, một trong hai dạng:

- **bản do đơn vị cấp ký** khi có bản ký đã tới `validFrom`, còn hạn và dải bit của nó bằng đúng dải bit vừa đọc trên chuỗi
  (mục dưới); không có `vnu:chainAnchor`;
- **bản không ký** trong mọi trường hợp khác: `@context`, `id`, `type`, `issuer` (DID của issuer,
  không có thì `did:vnu:<địa chỉ>`), `validFrom`, `credentialSubject{id, type: "BitstringStatusList",
  statusPurpose, encodedList}` (`"u" + base64url(gzip(16384 byte))`, không padding) và
  `vnu:chainAnchor{contract, version, updatedAt, source: "chain"|"db-index"}`.

Việc so dải bit nằm trong cùng mục đệm với lần đọc chuỗi, nên bản ký không bao giờ cũ hơn bản không ký:
thu hồi mới hiện ra sau tối đa 5 giây, bằng cách rơi về bản không ký cho tới khi đơn vị ký lại.
Dải bit không gồm tạm giữ cả lô (`root_hold`) và cửa sổ bất tín nhiệm (`trust_window`).

Fullnode lỗi khi đọc `get_list_meta`: phục vụ lại bản đệm đã đọc từ chuỗi chưa quá 5 phút (và chưa bị bỏ do đơn vị
vừa nộp bản ký), không thì 502 "Không đọc được danh sách trạng thái trên chuỗi, thử lại sau"; không trả `version: 0`
thay cho số thật. `GET /api/admin/authority/role/{address}` cũng vậy với `liveCredentials.issued`: dùng số đọc được
trong 5 phút gần nhất, không thì 502.

**Bản ký của đơn vị cấp** (`/api/issuer/status-list/signed`, vai trò issuer). Dịch vụ không giữ khoá nên không
tự ký; trình duyệt đơn vị cấp đọc dải bit từ chuỗi, ký Data Integrity `eddsa-jcs-2022` rồi gửi lên.

- `GET` → `{items: [{purpose, state, validFrom, validUntil}]}` cho cả hai mục đích. `state`: `none` chưa có;
  `current` khớp chuỗi và còn hạn; `stale` lệch chuỗi hoặc khoá đơn vị đã đổi; `expired` hết hạn. Đọc thẳng
  chuỗi, không qua đệm; chuỗi không trả lời → 502.
- `POST {document}` → 201, một mục như trên. `document` chỉ gồm `@context` (đúng một ngữ cảnh VC 2.0), `id` (URL kết thúc
  `/status/<địa chỉ đơn vị>/<mục đích>`), `type`, `issuer`, `validFrom`, `validUntil`, `credentialSubject{id: "<id>#list",
  type, statusPurpose, encodedList, ttl: 5000}`, `proof`; trường lạ ở mọi cấp → 400.

Thứ tự kiểm khi `POST`, không chạm chuỗi: hình dạng và định danh → hạn (tối đa 30 ngày) → chữ ký bằng khoá đã đăng
ký của đơn vị → giải nén ra đúng 16384 byte (dừng ở byte thứ 16385) → chưa hết hạn, không ký ở tương lai quá 5 phút (400).
Rồi hỏi chuỗi: còn quyền cấp bằng (403) → đọc được dải bit (502) → dải bit bằng nhau (409). So trên dải bit đã giải
nén vì GZIP của trình duyệt và của Go cho byte khác nhau.

Đơn vị mất quyền thì không ký lại được; bản đã ký vẫn được phục vụ khi còn khớp chuỗi và còn hạn. Bộ xác minh của hệ
thống không dùng tài liệu này mà đọc thẳng chuỗi. Bên ngoài lấy khoá đơn vị từ DID Document
(`GET /api/did/by-address/{address}`); ví dụ kiểm độc lập: `tests/lib/external-status-verifier.mjs`.

### P3 (13/11/2026) — nội dung văn bằng chỉ đọc được trên thiết bị của người được phép

> Phong bì nằm ở bảng `vc_envelopes` (xem trên), không lên IPFS.

Máy chủ **không giữ nội dung văn bằng dạng rõ**. Không có cột `vc_json`; thân tải phong bì
và `.../reissue` **không có `vcJson`** (gửi kèm → 400, trường lạ). Lược đồ mã hoá ở `frontend/src/lib/vcCrypto.ts`.

| Thứ | Ở đâu | Ai đọc được |
|---|---|---|
| Nội dung văn bằng | phong bì ở `vc_envelopes`: AES-256-GCM, CEK bọc ECIES (X25519 dẫn từ khoá Ed25519 + HKDF-SHA256) cho từng người nhận | holder, issuer |
| Bản trình bày gửi người xác minh | bản mã trong bảng `share_blobs` (C4: có hạn, xoá khi thu hồi / hết hạn / dọn mỗi giờ; không lên IPFS), khoá ngẫu nhiên trong **fragment** liên kết `#k=…` | ai có liên kết đầy đủ, còn hạn |
| Loại, ngày, trạng thái, `content_hash` | CSDL (chỉ mục); chuỗi chỉ giữ gốc Merkle và bit trạng thái | mọi người |

**Máy chủ kiểm gì khi cấp** (không tính lại `contentHash`): phong bì đúng
cấu trúc — đúng 6 trường `v, alg, aad, iv, ct, recipients`, `aad = "vnu-vc:" + vcIdHash`,
2..4 người nhận mỗi người đúng 5 trường, có **đúng** holder và issuer, kích thước hợp lệ.
Trường lạ bị từ chối (chặn nhét bản rõ cạnh bản mã). Ví holder tự kiểm hash + DID sau khi
giải mã; bước xác minh 7 đối chiếu bản rõ người xác minh nhận được với hash trên chuỗi.

**Xác minh** (người dùng chọn "máy chủ, không lưu"): trình duyệt người xác minh tải bản mã,
giải mã bằng khoá trong fragment, gửi `{ vp }` lên `POST /verify/share/{token}`. Máy chủ chạy
các bước xác minh (kèm bước thời hạn hiệu lực) trên chính bản đó (bước 2: hash `vp` = `vp_hash` đã ghi lúc chia sẻ; bước 7: hash từng
văn bằng **trong** `vp` = bản neo) và chỉ lưu báo cáo. Bản rõ có mặt trong RAM máy chủ đúng
lúc xác minh — giới hạn đã chấp nhận.

### Yêu cầu xác minh (12/12/2026)

Bên xác minh phát yêu cầu có mã một lần, người học ký bản trình bày cho đúng yêu cầu đó. Cài đặt ở `frontend/src/lib/vpRequest.ts`.

1. **Yêu cầu** `{v:2, id, aud, nonce, epk, types?, fields?, conditions?, note?, exp}` nằm trọn trong phần `#` của liên kết `/request#r=…` (cũng là nội
   dung mã QR), nên máy chủ không thấy. `aud` = DID bên xác minh, `nonce` = 16 byte ngẫu nhiên, `epk` = khoá công khai X25519 tạm, `exp` = giây
   Unix lấy theo `expiresAt` máy chủ trả. Chữ ký Ed25519 của ví bên xác minh trên `"vnu-trust/vp-request/v2\n"` + tuần tự hoá tất định;
   khoá công khai đi kèm và phải là khoá hiện hành trên chuỗi của địa chỉ trong `aud`.
   `conditions` (tối đa 6) = `[{field, op, value}]`, phép so cố định theo trường: `issuer` `in` [DID, ≤ 5], `majorCode` `in` [mã ngành, ≤ 10],
   `classification` `gte` mức xếp loại, `graduationYear` `between` [từ, đến]; mọi điều kiện phải thoả đồng thời trên cùng một văn bằng, mỗi điều kiện
   tự thêm thuộc tính cần tiết lộ tương ứng. **Dịch vụ không đọc và không lưu `conditions`** (cũng như cả yêu cầu): chỉ giữ hộp trả lời mù bên dưới;
   điều kiện do ví người học và bộ xác minh trong trình duyệt kiểm.
   **Khẳng định ký sẵn:** văn bằng có xếp loại mang thêm đủ bốn mục tiết lộ `vnu:classificationGte1..4` (từ Trung bình, Khá, Giỏi, Xuất sắc trở lên),
   giá trị `true`/`false`; luôn đủ bốn mục để số băm không lộ xếp loại. Điều kiện xếp loại chỉ cần mục đúng bậc (`true` = đạt), không cần lộ
   `vnu:classification`; văn bằng cấp trước khi có mục này thì phải lộ xếp loại thật và ví báo rõ. Giới hạn: hỏi nhiều lần với nhiều mức vẫn
   khoanh được xếp loại; văn bằng đã cấp không thêm được mục mới (phải cấp lại).
   Người học không đọc được chuỗi thì yêu cầu là "chưa kiểm được": chưa gửi trả lời được, bấm Kiểm lại để thử lại.
2. **Trả lời** = bản trình bày Data Integrity với `domain = aud`, `challenge = nonce`, mã hoá cho `epk`: X25519 → HKDF-SHA256 (salt = khoá tạm người
   gửi ‖ `epk`) → AES-256-GCM; `info` và `aad` = `"vnu-trust/vp-answer/v1|"` + SHA3-256 của yêu cầu, nên bản mã gắn với toàn bộ nội dung yêu cầu.
3. **Máy chủ** chỉ giữ hộp trả lời mù (bảng `vp_requests`: `id`, `read_hash` = SHA3-256 của 32 byte bí mật đọc, `blob`, `expires_at`); không lưu ai hỏi,
   ai trả lời, không ghi nhật ký kiểm toán. Hàng bị xoá khi đọc xong; phần còn lại được dọn mỗi phút (bảng trống thì không hỏi CSDL), khi đã quá hạn 10 phút. Mọi phản hồi `no-store`.
   Bên xác minh giữ trong `sessionStorage` liên kết, một `seed` ngẫu nhiên riêng của yêu cầu, độ lệch đồng hồ và bản mã vừa nhận. Khoá tạm và bí mật đọc
   dẫn từ khoá ví + `seed` (HKDF-SHA256) nên không nằm ở đó: ví đang khoá thì kho này không mở được gì. Xoá khi người hỏi đã thấy kết quả (tab đang hiện), huỷ, quá hạn 10 phút (đã nhận
   trả lời thì 1 giờ kể từ lúc nhận) hoặc khi người dùng tự bấm khoá ví; ví **tự** khoá do để yên thì giữ lại để mở ví xong nhận tiếp. Đổi khoá ví thì yêu cầu đang chờ không mở được nữa, giao diện báo và cho tạo lại.
   Mọi so hạn ở bên xác minh dùng giờ máy chủ (độ lệch đo lúc tạo); phía người học đồng hồ máy chỉ để cảnh báo, máy chủ quyết bằng 410.
4. **Xác minh**: khi mở trả lời cho yêu cầu của mình, `verifyPayload` nhận `ctx.request` và thêm phép **chính** "Bản trình bày đáp ứng đúng yêu cầu" (chữ ký Data
   Integrity của người trình bày, `domain`, `challenge`, nhận trong hạn hoặc trong ân hạn khi máy chủ báo `inTime`). Không có `ctx.request` thì hai trường này vẫn chỉ là cảnh báo như trước.
5. **Đối chiếu với yêu cầu** (`frontend/src/lib/requestMatch.ts`, chạy ở trình duyệt bên hỏi), tách bạch với tính thật của văn bằng. Nhiều loại trong `types` = cần ĐỦ
   mỗi loại ít nhất một văn bằng. Loại lấy từ chuỗi; chỉ văn bằng qua mọi phép chính và người trình bày đạt mới được tính là đã nhận; thuộc tính chỉ tính ở văn bằng đúng loại đã
   nhận. "Đáp ứng đủ yêu cầu" đòi: đúng người nhận và mã một lần, mọi văn bằng gửi về hợp lệ, đủ loại, không thừa loại, đủ thuộc tính, mọi `conditions` thoả đồng thời trên cùng một văn bằng (không so được, vd. giá trị ngoài danh mục xếp loại = không đạt).
   Chuỗi chưa trả lời ⇒ chưa kết luận. Ví người học kiểm điều kiện trước, báo "không đáp ứng" nhưng không chặn gửi; người học phải lộ giá trị thật
   (băm có muối không chứng minh "≥" mà không lộ) và màn hình nói rõ điều đó.
   Màn người học tích sẵn đúng phần được hỏi (yêu cầu không nêu `fields` thì không lộ thuộc tính nào; mỗi điều kiện tự thêm thuộc tính của nó) và báo trước phần còn thiếu; gửi thiếu vẫn được.

Làm theo tinh thần OpenID4VP, **không tuyên bố tương thích**. Giới hạn đã biết:

- Không chặn được kẻ đứng giữa chuyển tiếp **chính yêu cầu thật** của bên khác cho người học. Vì vậy màn hình trả lời luôn hiện DID bên hỏi; chỉ hiện tên
  khi đơn vị đang hoạt động và chứng thư phê duyệt khớp chuỗi, còn lại cảnh báo và bắt người học tự xác nhận đã đối chiếu DID.
- Ai thấy mã QR cũng nộp được một trả lời rác và chiếm lượt nộp duy nhất (bên xác minh thấy "không mở được", tạo yêu cầu mới).
- Mọi lời gọi từ trang trả lời tới dịch vụ đều không kèm phiên đăng nhập (trừ `/auth/*`), nhưng máy chủ vẫn thấy địa chỉ IP, thời điểm và kích thước bản mã.
- Nút chuỗi công khai thấy IP của người học hỏi về địa chỉ bên hỏi (để kiểm DID và tên), cùng gốc Merkle và dải bit của các văn bằng đang hiện để chọn.
- `fields` là lời đề nghị, không phải ràng buộc: người học tự quyết đưa gì. Với văn bằng dạng cũ (không tiết lộ chọn lọc) thì phải đưa cả văn bằng.

### Ghép mã sinh viên với ví (24/12/2026)

Đơn vị cấp phát cho mỗi mã sinh viên một liên kết riêng, trường tự gửi (vd. email); sinh viên mở bằng ví, ký, đơn vị cấp nhận được cặp {mã sinh viên,
địa chỉ ví, DID}. Dịch vụ không biết cặp nào. Cài đặt ở `frontend/src/lib/pairing.ts`.

1. **Liên kết** `/pair#p=1.batch.epk.exp.iss.student.code.pk.sig`: nằm trọn trong phần `#`. `epk` = khoá X25519 của đợt, `code` = 16 byte ngẫu nhiên riêng từng
   sinh viên, `sig` = Ed25519 của ví đơn vị cấp trên `"vnu-trust/pair-link/v1\n"` + tuần tự hoá tất định; khoá ký phải là khoá hiện hành trên chuỗi của `iss`.
2. **Mã hộp** = 16 byte đầu của SHA3-256(`"vnu-trust/pair-box/v1|" + code`), base64url: không có liên kết thì không nộp được.
3. **Trả lời**: ví ký {nội dung liên kết, DID, địa chỉ} (nhãn `vnu-trust/pair/v1`), mã hoá cho `epk` như trả lời yêu cầu xác minh, ngữ cảnh
   `"vnu-trust/pair-answer/v1|"` + băm liên kết.
4. **Máy chủ** giữ bảng `pair_boxes` (`id`, `batch_id`, `read_hash`, `blob`, `expires_at`): không ghi ai tạo, không nhật ký kiểm toán. Trả lời nộp trong hạn còn đọc được
   thêm 14 ngày, sau đó bị dọn.
5. **Đơn vị cấp** giải mã trong trình duyệt, kiểm chữ ký theo khoá **hiện hành trên chuỗi** của ví; chuỗi không trả lời thì để nguyên hộp cho lần sau. Lưu bảng ghép
   (mã hoá, trên máy) xong mới đóng hộp. Một mã hai ví, hoặc một ví hai mã: không tự chọn, cán bộ quyết. Khi nhập danh sách người nhận, tệp không ghi địa chỉ ví
   thì điền từ bảng ghép; tệp ghi ví khác ví đã ghép là lỗi.

Giới hạn đã biết: chỉ chứng minh "người cầm liên kết sở hữu ví này", gốc tin cậy là kênh gửi; liên kết bị chuyển cho người khác thì không chống được. Dịch vụ thấy
số hộp mỗi đợt, giờ nộp và địa chỉ mạng. Bảng ghép chỉ nằm trên máy của đơn vị cấp: mất máy thì dùng tệp CSV đã tải về, hoặc phát lại liên kết.

### Vòi phí giao dịch (Aptos testnet)

Aptos testnet không có faucet gọi bằng máy nên giao dịch đầu tiên của ví mới (`register_did`) thiếu gas. Dịch vụ giữ khoá MỘT ví vòi riêng (không phải ví triển khai) và gửi một lượng APT nhỏ cho **chính ví đang đăng nhập** bằng `0x1::aptos_account::transfer`. Không có trường người nhận hay số lượng ở bất kỳ tầng nào (không có chức năng chuyển token giữa người dùng): người nhận luôn là địa chỉ trong JWT, số lượng là cấu hình. Vòi tắt (thiếu `GAS_TAP_KEY`) thì dịch vụ vẫn chạy bình thường.

`POST /api/gas/drip` (đăng nhập; `Cache-Control: no-store`). Thân rỗng hoặc `{}`; trường lạ → 400 như các tuyến khác. Thứ tự kiểm (rẻ trước, đắt sau):

| # | Điều kiện | Mã | Thông điệp |
|---|---|---|---|
| 1 | JWT | 401 | như mọi tuyến đăng nhập |
| 2 | Thân | 400 | "Thân yêu cầu không đọc được: …" |
| 3 | Vòi tắt | 503 (`GAS_TAP_DISABLED`) | "Dịch vụ chưa bật cấp phí giao dịch; hãy xin token ở trang faucet của Aptos testnet rồi thử lại" |
| 4 | Hạn mức tức thời trong bộ nhớ: theo IP (120/phút, bùng phát 40) rồi theo ví (3/phút, bùng phát 2) | 429 | "Quá nhiều yêu cầu, thử lại sau" |
| 5 | Số dư của ví ≥ `GAS_TAP_MIN_BALANCE_OCTAS` (đọc từ chuỗi; ví chưa tồn tại = 0; không đọc được ⇒ 502) | 409 (`GAS_TAP_NOT_NEEDED`) | "Ví đã đủ phí giao dịch" |
| 6 | Hạn mức mỗi ngày UTC (giữ chỗ nguyên tử trong CSDL, chỉ đếm lần cấp `pending` + `sent`): ví đang có một lần cấp chưa xong, ví quá `GAS_TAP_PER_ADDR_DAY`, mạng quá `GAS_TAP_PER_IP_DAY`, tổng quá `GAS_TAP_DAILY_MAX` | 429 (`GAS_TAP_LIMIT`) | "Ví này đang được cấp phí giao dịch, thử lại sau 10 giây" · "Ví này đã nhận đủ số lần cấp phí giao dịch trong ngày, thử lại sau N giây" · "Địa chỉ mạng này đã nhận đủ số lần cấp phí giao dịch trong ngày, thử lại sau N giây" · "Vòi cấp phí giao dịch đã hết lượt trong ngày, thử lại sau N giây". Kèm tiêu đề `Retry-After: N` (giây tới 00:00 UTC kế tiếp; riêng "đang được cấp" là 10) |
| 7 | Số dư ví vòi < `GAS_TAP_FLOOR_OCTAS` + lượng cấp (lần giữ chỗ bị đánh dấu `failed`, không trừ hạn mức; ghi log cảnh báo) | 503 (`GAS_TAP_EMPTY`) | "Vòi cấp phí giao dịch tạm hết; hãy xin token ở trang faucet của Aptos testnet rồi thử lại" |
| 8 | Quá `GAS_TAP_MAX_INFLIGHT` (20) giao dịch đang bay và hàng đợi `GAS_TAP_QUEUE` (100) đã đầy, hoặc chờ lượt quá 10 s: chưa gửi gì (`failed`), `Retry-After: 5` | 503 | "Vòi cấp phí giao dịch đang bận, thử lại sau" |
| 9 | Gửi và chờ giao dịch lên chuỗi lỗi (`failed`; riêng kết quả không rõ thì để `pending` tới khi quá 5 phút) | 502 (`GAS_TAP_SEND_FAILED`) | "Không cấp được phí giao dịch, thử lại sau" |

Mã trong ngoặc là `Code` nội bộ của lỗi; phong bì JSON chỉ mang thông điệp, nên giao diện phân biệt bằng mã HTTP và thông điệp. Thành công: 200 `{txHash, amountOctas, balanceBefore}` (`balanceBefore` = số dư octas trước khi cấp) và nhật ký kiểm toán `gas.drip` (người thực hiện = ví nhận, target = `txHash`, detail `{amountOctas, ipHash}`).

Cấu hình (đọc cùng chỗ với `JWT_SECRET`): `GAS_TAP_KEY` (seed Ed25519 32 byte hex; không bao giờ log), `GAS_TAP_AMOUNT_OCTAS` (30000000), `GAS_TAP_MIN_BALANCE_OCTAS` (20000000, phải ≥ 20000000 vì giao diện coi ví đủ gas từ mức này), `GAS_TAP_PER_ADDR_DAY` (3), `GAS_TAP_PER_IP_DAY` (600), `GAS_TAP_DAILY_MAX` (1000), `GAS_TAP_MAX_INFLIGHT` (20), `GAS_TAP_QUEUE` (100), `GAS_TAP_FLOOR_OCTAS` (500000000, số vòi giữ lại cho gas của chính nó). Có `GAS_TAP_KEY` mà `VERIFY_ONCHAIN=false`, số ≤ 0, `GAS_TAP_MIN_BALANCE_OCTAS` < 20000000, `CHAIN_ID` hoặc chain id thật của fullnode không thuộc {2, 4} (cấm 1 = mainnet), hoặc ví vòi trùng root hiện hành ⇒ dịch vụ từ chối khởi động.

`ip_hash` = HMAC-SHA256(khoá suy từ `JWT_SECRET` + ngày UTC, IP) cắt 16 byte hex; không lưu IP gốc; sổ `gas_drips` quá 7 ngày bị dọn.

`GET /api/admin/gas-tap` (`staff`): vòi tắt → 200 `{enabled: false}`; bật → 200 `{enabled: true, address, balanceOctas (null nếu không đọc được), dripsToday, dailyMax, amountOctas, minBalanceOctas, floorOctas}`.

### Giám sát

`GET /api/admin/metrics?range=15m|1h|24h|7d|30d` (`staff`, `Cache-Control: no-store`; thiếu `range` = `24h`; giá trị khác
hay tham số lạ → 400). Chỉ có con số gộp: không IP, ví, đường dẫn hay token. Cả câu trả lời đệm 10 s. Trả 200

`{status, generatedAt, from, to, since, bucketMinutes, points, totals, events, now}`

- Ô: `15m`, `1h` = 1 phút (chỉ trong bộ nhớ tiến trình, mất khi khởi động lại); `24h` = 15 phút; `7d` = 120 phút;
  `30d` = 1440 phút theo ngày Việt Nam. Ô dài đọc bảng `metrics_15m` cộng phần chưa ghi (ghi mỗi 5 phút và khi tắt,
  chỉ khi có yêu cầu mới; giữ 30 ngày).
- `from`, `to`: biên khoảng. `since`: mốc sớm nhất có số đo trong khoảng (`null` nếu chưa có); với `15m`, `1h` là
  `from` hoặc lúc tiến trình khởi động nếu muộn hơn.
- `points: [{at, requests, clientErrors, limited, serverErrors, p50Ms, p95Ms, activeWallets, chainCalls, chainErrors}]`:
  chỉ ô có số đo, tăng dần. `clientErrors` = 4xx trừ 429; `limited` = 429. Không tính `/health`, `OPTIONS` và chính
  tuyến này. `p50Ms`, `p95Ms` nội suy từ histogram (`null` khi ô không có yêu cầu; trên 10000 ms báo 10000).
  `activeWallets` = số ví khác nhau trong ô lưu (15 phút, hoặc 1 phút với khoảng ngắn); ô gộp lấy lớn nhất. Khởi động
  lại giữa ô thì lấy lớn nhất của hai phần, không cộng.
- `totals: {requests, clientErrors, limited, serverErrors, p50Ms, p95Ms, peakWallets, chainCalls, chainErrors}` tính
  trên cả khoảng; phân vị tính từ histogram gộp.
- `events: [{day, registered, issued, revoked, verified, gasDrips}]` theo ngày Việt Nam, đủ 7 ngày (30 với `30d`), đệm
  60 s. `gasDrips` = lần cấp phí thành công (đếm từ `audit_log`, hành động `gas.drip`). `verified` = lần xác minh có lưu.
- `now: {uptimeSec, chain: {ok, calls, errors, lastOkAt}, db: {ok, sizeBytes}, gasTap: {enabled, balanceOctas,
  dripsLeft, dripsToday, dailyMax}, openAlerts}`. `chain` tính trên 15 phút gần nhất (lỗi = mạng, 429, 5xx; `ok` khi
  chưa tới một nửa bị lỗi). `balanceOctas` là chuỗi hoặc `null`, đệm 60 s; `dripsLeft` = số lần cấp số dư còn đủ trả
  sau khi chừa phần sàn (`null` khi không biết số dư). `openAlerts` là `null` khi CSDL thiếu bảng cảnh báo.
- `status`: `ok` · `unavailable` (CSDL chưa áp `db/migrations/2026-12-24-metrics.sql`; `points` chỉ còn phần trong bộ
  nhớ, `now` và `events` vẫn có). Khoảng `15m`, `1h` không đọc bảng nên luôn `ok`.

### Danh mục ngành và xếp loại (v3)

Danh mục chỉ để tra cứu và gợi ý khi lập văn bằng; không nằm trong nội dung văn bằng, không phải nguồn sự thật về quyền. Bảng `issuer_majors`.

| Phương thức, đường | Quyền | Thân / truy vấn | Kết quả |
|---|---|---|---|
| `GET /api/issuers/{address}/majors` | công khai | `?limit=&offset=` (mặc định 50, trần 100; tham số lạ → 400) | 200 `{items:[{code,name}], total}`, sắp theo `code` |
| `PUT /api/issuer/majors` | đơn vị cấp đang hoạt động trên chuỗi (vai trò chỉ mục `issuer`) | `{majors:[{code,name}]}` (chặt, trường lạ → 400) | 200 `{count}` |
| `GET /api/catalog/classifications` | công khai | không | 200 `[{value,rank}]`: Xuất sắc 4, Giỏi 3, Khá 2, Trung bình 1 |

`PUT` thay TOÀN BỘ danh mục của người gọi trong một giao dịch CSDL. Thứ tự kiểm: hình dạng (`majors` bắt buộc, mảng, 0..200 mục) → từng mục
(`code` đúng 7 chữ số; `name` sau khi cắt khoảng trắng đầu/cuối dài 2..200 ký tự, đếm theo rune) → trùng `code`; đều trả 400. Chưa đăng nhập 401;
không phải đơn vị cấp hoạt động 403. Nhật ký kiểm toán `issuer.majors.update` chỉ ghi `{count}`, không ghi tên ngành.

### Phát hiện lô lạ

Dịch vụ quét nền (ngay khi khởi động, rồi mỗi `CHAIN_WATCH_INTERVAL_SEC` giây, mặc định 600, `0` = tắt; tắt cả khi
`VERIFY_ONCHAIN=false`): dải chỉ số trong `[0, next_index)` của một đơn vị mà không lô nào trong `vc_batches` phủ là lô
lạ. `batch_count` không đổi và không còn cảnh báo mở thì lượt quét chỉ tốn một lời gọi. Lời gọi chuỗi nào lỗi thì cả
lượt thất bại, cảnh báo cũ giữ nguyên. Đây là phát hiện, không ngăn chặn.

`GET /api/admin/chain-alerts` (`staff`) và `GET /api/issuer/chain-alerts` (issuer, chỉ hàng của địa chỉ trong phiên):
không nhận tham số (400 "Tham số không được nhận: …"), chỉ đọc CSDL, trả 200

`{status, scannedAt, items: [{issuerAddress, issuerLabel?, start, count, root, txHash, anchoredAt, firstSeen}]}`

- `status`: `ok` · `never_scanned` · `stale` (lượt cuối quá 3 chu kỳ) · `failed` (lượt cuối lỗi) · `offline` (tắt quét,
  `items` rỗng) · `unavailable` (CSDL chưa áp `db/migrations/2026-12-24-chain-alerts.sql`). Chỉ `ok` mới cho phép hiểu
  `items` rỗng là không thấy lô lạ.
- `scannedAt`: giờ lượt quét gần nhất (cả lượt lỗi), `null` nếu chưa có.
- `items`: chỉ hàng còn mở và đã quá `CHAIN_WATCH_GRACE_SEC` (mặc định 900) kể từ lần đầu thấy; tối đa 500. `root`,
  `txHash`, `anchoredAt` là `null` khi chưa tìm được giao dịch neo. `issuerLabel` chỉ ở tuyến quản trị.
- Tuyến issuer thêm `indexedRoots: [{root, anchoredAt}]` (500 lô mới nhất của mình), trả ở mọi `status`.

## Ba bất biến phải giữ giữa backend và giao diện

Đây là những chỗ mà chỉ cần một bên lệch là cả hệ thống hỏng, nên đều có test riêng.

**1. Chuỗi được ký khi đăng nhập** — phải giống nhau từng ký tự ở backend Go và giao diện:

```
VNU-Trust xac thuc dang nhap
dia chi: <địa chỉ ví>
nonce: <nonce>
```

**2. Tuần tự hoá tất định** — khoá đối tượng sắp xếp tăng dần, không khoảng trắng
thừa, số nguyên in không có phần thập phân. Đây là đầu vào của mọi phép băm.
Kiểm bằng `backend-go/internal/auth/canonical_test.go` (7 trường hợp, có tiếng
Việt và cấu trúc lồng sâu).

**3. Hàm băm** — SHA3-256 trên bản tuần tự hoá tất định, trả về `0x` + 64 hex.
Các cài đặt đã được đối chiếu cho cùng kết quả:
`node:crypto` (bài kiểm) ≡ `@noble/hashes` (giao diện) ≡ `golang.org/x/crypto/sha3` (Go).
`vcIdHash` = SHA3-256 trên **byte UTF-8 thô** của chuỗi `vcId` (không qua tuần tự hoá tất định), `0x` + 64 hex — giống Go `auth.SHA3256String` và giao diện `src/lib/vcid.ts`.

## Lý do thu hồi / tạm ngưng / kích hoạt lại: chỉ `reasonCode`

Gói v3 bỏ lý do dạng chữ: mọi tuyến đổi trạng thái chỉ nhận `reasonCode` (số nguyên JSON 0..8). Trường
`reason` không còn — thân yêu cầu từ chối trường lạ ⇒ 400. Tuyến của quyền hạn và DID:
`/api/admin/dids/{address}/status`, `/api/admin/authority/admins/{address}/status`,
`/api/admin/authority/issuers/{address}/status`, `/api/issuer/sub-issuers/{address}/status`
(tuyến văn bằng, lô và thu hồi cả lô theo cùng quy tắc, xem các mục của chúng).

Hàm entry gọi trên chuỗi nhận mã ở tham số cuối (`u8`): `authority::{suspend_admin,reactivate_admin,revoke_admin,
suspend_issuer,reactivate_issuer,revoke_issuer,suspend_did,reactivate_did,revoke_did}(target, code)`. Giá trị lưu
vào nhật ký / cột `reason`: `RCnn` (nn = hai chữ số, vd. 4 → `RC04`), đúng chuỗi hợp đồng ghi trên chuỗi.

Mã lý do: 0 khác, 1 lộ khoá, 2 sai dữ liệu, 3 chủ văn bằng yêu cầu, 4 gian lận, 5 cấp lại, 6 hết hạn,
7 quyết định quản trị, 8 lệnh pháp lý.

Kiểm theo thứ tự rẻ trước: hình dạng thân (kể cả trường lạ) → giá trị `reasonCode` (cả hai bước trả 400) → quyền
→ giao dịch. Thiếu `reasonCode`, hoặc không phải số nguyên 0..8 (kể cả `1.5`, `"1"`, `9`, `-1`, `null`) đều là 400:

- `Thiếu reasonCode (số nguyên 0..8)`
- `reasonCode: phải là số nguyên trong khoảng 0..8`

Giao dịch phải gọi đúng hàm và tham số `u8` cuối bằng đúng mã. Bước hỏi lại trạng thái hiện tại trên chuỗi
(409) giữ nguyên.

`root_hold` (tạm giữ gốc) và `trust_window` (cửa sổ bất tín nhiệm / kế nhiệm) không có tuyến của dịch vụ:
giao diện gửi giao dịch thẳng lên chuỗi, bộ xác minh trong trình duyệt đọc trạng thái từ chuỗi. Mã lỗi
mới của hợp đồng (1030–1035 cửa sổ bất tín nhiệm / kế nhiệm, 3030 gốc đã tạm ngưng, 3031 gốc chưa tạm
ngưng, 3032 mã lý do không hợp lệ) chỉ xuất hiện trong `vm_status` của giao dịch thất bại do giao diện
gửi; dịch vụ không có bảng dịch mã lỗi nên không cần đổi.

## Đổi trạng thái văn bằng (v3)

Tuyến: `POST /api/{issuer|admin}/credentials/{vcId}/{revoke|suspend}`, `POST /api/admin/credentials/{vcId}/reinstate`
(một VC; thân `{reasonCode, txHash}`; 200 trả bản ghi VC), `POST /api/admin/credentials/batch` và `POST /api/issuer/review/batch`
(nhiều VC; thân `{action, vcIds, reasonCode, txHash}`; 200 `{changed, skipped, stale}`), `POST /api/admin/batches/{root}/revoke` (cả lô).
Một chỉ số → `status_list::{revoke,suspend,reinstate}_one(issuer, index, code)` (tuyến nhiều VC mà `vcIds` chỉ có một mã cũng dùng `_one`),
nhiều chỉ số (≤ 1024, tăng dần) → `*_many(issuer, indices, code)`. `_one` abort khi không áp được; `_many` bỏ qua mục không áp được.

Ma trận quyền (kiểm trước khi xác minh giao dịch, 403; quyền root KHÔNG suy từ `entities.role`):

| Hành động | Đơn vị đã cấp | Cấp trên hiện hành | Quản trị viên (`get_identity.AdminActive`) | Hội đồng (`IsCouncil`) |
|---|---|---|---|---|
| `revoke` | ✔ | ✔ | ✘ (403 "Quản trị viên không thu hồi được văn bằng của đơn vị khác — hãy trình Hội đồng") | ✔ giao dịch thực thi multisig |
| `suspend` | ✔ | ✔ | ✔ | ✔ |
| `reinstate` | ✘ | ✘ | ✔ | ✔ |

**Đường ký được chọn theo `payload.type` của giao dịch** (đọc giao dịch MỘT lần, không theo vai trò người gọi): `multisig_payload` ⇒ giao dịch
**thực thi multisig** của hội đồng (người gọi phải thuộc hội đồng, nếu không 403 "Giao dịch thực thi của hội đồng chỉ dành cho thành viên hội
đồng"; xác minh `VerifyMultisigTx`, chỉ hội đồng làm được mọi hành động, kể cả `revoke`); loại khác ⇒ giao dịch thường của chính người gọi
(quản trị viên, đơn vị cấp, cấp trên). Người vừa là quản trị viên vừa thuộc hội đồng dùng được cả hai. Cùng cách chọn áp cho tuyến quyền hạn
`staff` (`/admin/authority/*`, `/admin/dids/{a}/status`); tuyến `council` của root: root là ví đơn trùng người gọi ⇒ giao dịch thường, còn lại
⇒ thực thi multisig.

**Root là ví đơn (chưa chuyển cho hội đồng):** `multisig_account::owners/num_signatures_required` trên địa chỉ root trả HTTP 400 `MISSING_DATA`
"Failed to borrow global resource from <đúng địa chỉ root>" (chuỗi thật ở `tests/fixtures/multisig/40-view-owners-not-multisig.json`) — chỉ chuỗi
đó (đúng mã 400, `error_code` `invalid_input`, module `multisig_account`, đúng địa chỉ đang hỏi) mới được hiểu là "không phải multisig"
(`chain.ErrNotMultisig`, không đệm); mọi lỗi khác (mạng, 429, 5xx, 400 dạng khác, địa chỉ khác) vẫn là 502. Khi đó chính root là hội đồng
duy nhất, người khác (kể cả quản trị viên) gọi tuyến `council` nhận 403 "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác
này" (không phải 502; cùng câu ở middleware, kiểm trong handler, online lẫn offline) và không đọc giao dịch; giao dịch thực thi multisig gửi lên lúc root còn là ví đơn ⇒ 400 "… root hiện tại không phải
tài khoản đa chữ ký …" (ưu tiên hơn "Tài khoản multisig của giao dịch không phải root hiện tại trên chuỗi", vốn dùng khi owners đọc được mà
multisig của giao dịch ≠ root). Thứ tự: hình dạng (400) → VC tồn tại (404) → cùng
một đơn vị cấp, có chỉ số (400) → quyền (403) → [một VC: luật chuyển trạng thái theo chỉ mục: đã thu hồi / chỉ tạm ngưng được VC `active` / chỉ
kích hoạt lại được VC `suspended` (409)] → giao dịch (400) → `StatusChangedEvent` khớp đơn vị, hành động, mã lý do (400) → trạng thái hiện
tại trên chuỗi theo `get_batch_status` (cả lô đã cũ ⇒ 409) → ghi. Audit `vc.revoke|suspend|reinstate` với `byAdmin`, `byParent`, `byCouncil`
(và `batch: true` ở tuyến nhiều VC). Thu hồi cả lô (chỉ hội đồng): `revoke_root(root, code)`, xem hàng của tuyến ở bảng trên.

## Xác minh giao dịch on-chain

Mọi tuyến ghi có tham chiếu on-chain đều yêu cầu `txHash`, và backend kiểm năm
điều trước khi ghi CSDL:

1. Giao dịch **tồn tại** trên fullnode
2. `success == true`
3. `payload.function` **đúng hàm entry** mong đợi — so **sau khi chuẩn hoá địa
   chỉ module**, vì fullnode in địa chỉ ở dạng rút gọn (`0x0ede7f…` hiện ra là
   `0xede7f…`)
4. `sender` **khớp** tài khoản đang đăng nhập (sau khi chuẩn hoá địa chỉ)
5. **Tham số** của giao dịch khớp đúng bản ghi đang ghi: DID/CID/hash của
   `register_did` / `update_did_document`; gốc, loại, `start`, `count` của `anchor_batch` (kèm `VCBatchAnchoredEvent`);
   đơn vị, chỉ số và mã lý do của các giao dịch đổi trạng thái (kèm `StatusChangedEvent`); địa chỉ đích, mặt nạ, hạn và mã lý do
   của các giao dịch quyền hạn. `accept_root` không có tham số nên backend hỏi
   thêm chuỗi: người gửi phải đúng là root **hiện tại**.

Ở chế độ nghiêm ngặt, `/did/save` còn bắt buộc đọc được DID trên chuỗi và so cả
CID lẫn hash tài liệu. Đăng ký thực thể bắt buộc `address = SHA3-256(khoá công
khai ‖ 0x00)`, và mọi địa chỉ được chuẩn hoá về `0x` + 64 hex chữ thường.

Đặt `VERIFY_ONCHAIN=false` sẽ bỏ qua bước này — **chỉ dùng cho test tự động**,
backend ghi cảnh báo mức WARN khi cờ này tắt (production thì từ chối khởi động).

### `txHash` đến từ đâu

Từ chính giao diện. Trình duyệt giữ khoá riêng nên nó **tự ký và tự gửi** giao
dịch tới fullnode (`frontend/src/lib/chain.ts`), chờ xác nhận, rồi đưa mã giao
dịch nhận được vào thân yêu cầu gửi lên backend. Người dùng không nhập gì cả.

Giao diện không có ô "Mã giao dịch" để người dùng tự dán.

Khi backend chạy `VERIFY_ONCHAIN=false`, giao diện **không** gửi giao dịch lên
chuỗi (gói trên chuỗi có thể là bản cũ hoặc chưa có): ví vẫn ký đúng nội dung
giao dịch đó, và tham chiếu gửi lên backend là băm SHA3-256 của bản đã ký. Giao
diện hiển thị rõ đây là *tham chiếu cục bộ*, không phải mã giao dịch.

## Thông số chuỗi dùng chung

`CONTRACT_ADDRESS` và các thông số chuỗi khác có **một nguồn duy nhất**:
`chain.env` ở gốc dự án cho production (`./scripts/sync-chain-env.sh` đẩy sang các
`.env.example` và kiểm `deploy/render.yaml`), `chain.local.env` cho môi trường local
(`make sync-env` đẩy sang `backend-go/.env`, `frontend/.env`, frontend dưới
tiền tố `VITE_`). `./scripts/deploy.sh` publish gói Move rồi tự cập nhật `chain.env` và gọi
script đồng bộ; `make deploy-contract` làm điều tương tự cho gói local. Đừng sửa địa chỉ trong các `.env` bằng tay:
backend và giao diện trỏ hai gói khác nhau thì mọi giao dịch bị từ chối mà không báo rõ lý do.

## Chạy kiểm thử

```bash
./scripts/test.sh                                   # toàn bộ, CSDL + cổng riêng, tự dọn
./scripts/test.sh --only api                        # cả tầng api (17 bộ tests/api; bước cũ "5" = --only step:api, chỉ profile offline)
cd tests && API_BASE=http://localhost:4011/api node api/contract.mjs   # một bộ, lên backend kiểm thử đang chạy
cd backend-go && go test ./...
node tests/repo/abi-check.mjs                       # tên hàm contract ↔ backend Go ↔ giao diện
```

## Đổi API mà không phá hợp đồng

| Sửa gì | Ở đâu | Bài kiểm bắt lỗi |
|---|---|---|
| Thêm/đổi tuyến, mã lỗi, thông điệp | `internal/handlers/*.go` + `router.go` | `tests/api/contract.mjs` + bộ chuyên đề (`full-flow`, `inbox`, `share-ttl`…) |
| Tên hàm on-chain | `internal/chain/registry.go` | `tests/repo/abi-check.mjs` |
| Tên hành động kiểm toán | `internal/services/audit.go` | `full-flow.mjs` mục 8 |

Thứ tự kiểm tra đầu vào cũng là một phần của hợp đồng. Nguyên tắc đã chốt là **rẻ trước, đắt sau** —
kiểm định dạng và dữ liệu trong bộ nhớ trước, truy vấn CSDL sau, gọi fullnode sau cùng. Mỗi luật mới cần
một mục đột biến trong `tests/mutation/core.py` (loại go; thêm bằng `make mut` để chạy riêng cho tệp đã đổi) làm bộ kiểm tương ứng đỏ.
