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
| `413` | Thân yêu cầu quá 2 MB, hoặc nội dung ghim IPFS quá 256 KB |
| `429` | Vượt giới hạn tần suất |
| `502` | Fullnode hoặc IPFS gateway lỗi. Phép kiểm quyền/vai trò trên chuỗi không đọc được ⇒ 502 "Không đọc được quyền trên chuỗi, thử lại sau" (không bao giờ thành 403 hay được coi là có quyền) |

## Bảng tuyến

### Công khai

| Phương thức | Đường dẫn | Mô tả |
|---|---|---|
| `GET` | `/health` | Kiểm tra sống |
| `GET` | `/api/stats` | `admins`/`issuers` là số địa chỉ **từng** được cấp (`authority::stats`, không giảm khi thu hồi), `dids` là tổng DID; `activeAdmins`/`activeIssuers`/`activeDids` là số **đang hoạt động** đọc từ danh sách trên chuỗi (đệm 60 s, `null` khi chuỗi không trả lời); gói v2: `credentials` là số VC trong **chỉ mục** (`credentialsSource: "db-index"`), `batches` là số gốc Merkle đã neo (`vc_anchor::root_count`, `batchesSource: "chain"` hoặc `"db-index"` khi offline) |
| `GET` | `/api/status/{issuer}/{purpose}` | Danh sách trạng thái W3C Bitstring Status List của một issuer — xem mục "Gói v2" bên dưới. `purpose` = `revocation` \| `suspension`, khác → 400. Trả **thẳng** tài liệu, không bọc phong bì |
| `GET` | `/api/lookup?q=` | Tra cứu hợp nhất: DID, địa chỉ ví, CID, mã VC, mã giao dịch. CID chỉ trả `content` khi là DID Document đã ghi nhận; nội dung văn bằng trả `content: null, private: true` (dữ liệu cá nhân). Tra theo mã VC trả `merkleRoot`, `anchorTxHash`, `txHash` (không còn `ipfsCid`) |
| `GET` | `/api/did/resolve?did=` | Resolve DID (chuỗi là nguồn sự thật) |
| `GET` | `/api/did/by-address/{address}` | Resolve DID theo địa chỉ chủ sở hữu |
| `POST` | `/api/entities/register` | Ghi danh tài khoản mới (một kiểu đăng ký duy nhất). Thân `.strict()` `{address, publicKeyHex, did, label, email?}`, **không có `role`** (gửi → 400 trường lạ); vai trò chèn vào CSDL luôn `holder`, vai trò thật do chuỗi quyết định lúc đăng nhập. Địa chỉ phải suy ra từ khoá công khai; ví đã đổi khoá thì khoá phải là khoá hiện hành của địa chỉ theo chuỗi (không đọc được chuỗi → 502). DID phải đúng `did:vnu:<địa chỉ ví chuẩn hoá>` (400 "DID phải đúng dạng did:vnu:<địa chỉ ví>"); `label` cắt khoảng trắng hai đầu rồi dài 2..120 **ký tự** (400 "label: tên hiển thị phải dài 2..120 ký tự"); `email` nếu có phải đúng định dạng (400 "email: email không hợp lệ"). Thứ tự: địa chỉ → khoá công khai → DID định dạng → label → email → địa chỉ khớp khoá → DID đúng `did:vnu:<địa chỉ>` → địa chỉ đã có (409) → DID đã có (409) → ghi |
| `GET` | `/api/entities/by-address/{address}` | Hồ sơ công khai (`email` và `label` luôn `null`) — dùng khi khôi phục ví trên máy khác |
| `POST` | `/api/auth/challenge` | Xin nonce để ký — *giới hạn 20/phút* |
| `POST` | `/api/auth/verify` | Nộp chữ ký, nhận JWT — *giới hạn 20/phút*. Thân: `address`, `nonce`, `signature`, `publicKeyHex` (không bắt buộc; khoá ví đang dùng, cần khi ví vừa đổi khoá). Chuỗi có `key_history` thì chỉ khoá hiện hành được vào (401 "Khoá này đã được thay"), khoá mới được ghi vào chỉ mục và mọi phiên của khoá cũ hết hiệu lực; không đọc được chuỗi thì chỉ khoá đã ghi danh được vào. Vai trò trong JWT và `entity` là **vai trò hiệu lực theo chuỗi** (ưu tiên `root` > `admin` > `issuer` > `holder`), khác CSDL thì ghi đệm vào CSDL; chuỗi lỗi thì đăng nhập với vai trò CSDL (không nâng, không ghi); `VERIFY_ONCHAIN=false` giữ vai trò CSDL |
| `GET` | `/api/verify/share/{token}` | Xem nhanh liên kết chia sẻ — trả `{vpId, holderDid, blob, expiresAt, viewCount}` (GD4: **bỏ `vcIds`** — máy chủ không còn lưu danh sách VC của VP; C4: `blob` = bản trình bày đã mã hoá `{v, alg, iv, ct}` từ `share_blobs`, **không còn `ipfsCid`**). Không có token → 404; thu hồi / hết hạn → 410 **và xoá blob**; blob không còn (chia sẻ kiểu cũ, đã dọn) → 410 |
| `POST` | `/api/verify/share/{token}` | Chạy đủ 7 bước xác minh — thân `{vp}` bắt buộc (P3). GD4: danh sách VC lấy từ `vp.verifiableCredential[].id` (VC không có `id` chuỗi ⇒ bước 5 và 5b đỏ); bước 5b so `credentialSubject.id` với `holder_did` của VP và từ chối khi trùng DID issuer. Sau bước 5 có bước **"Văn bằng trong thời hạn hiệu lực"** (không advisory): trên chính bản `vp`, `validFrom` phải đọc được và ≤ bây giờ, nếu có `validUntil` thì phải đọc được và > bây giờ (giống `verify.ts`); trạng thái `expired` theo CSDL cũng làm bước đỏ. `detail` = `"N/M trong thời hạn"` kèm `" — hết hạn: <vcId>"` / `" — chưa tới ngày hiệu lực: <vcId>"` cho từng văn bằng lỗi |
| `GET` | `/api/inbox/marks` | **Hộp thư mù, không đăng nhập, không nhận tham số** (tham số lạ → 400 "Tham số không được nhận: …"). 200 `{marks: [{month: "YYYY-MM", seq}]}` theo tháng UTC tăng dần: `seq` = số thứ tự nhỏ nhất của phong bì (có `inbox_tag`) tạo trong tháng đó **trừ 1**, tức giá trị `after` để `GET /api/inbox/scan` bắt đầu từ đầu tháng đó (holder khôi phục ví quét từ tháng mình quan tâm thay vì từ 0). Kết quả giống nhau cho mọi người gọi và đệm 5 phút; cố ý không nhận tham số riêng của ví (địa chỉ, thẻ…) để máy chủ vẫn "mù" |
| `GET` | `/api/inbox/scan?after=&limit=` | **Hộp thư mù (GD4), không đăng nhập.** `after` số nguyên ≥ 0 (mặc định 0), `limit` 1..500 (mặc định 200), chỉ chữ số thập phân, tham số lạ → 400. 200 `{items: [{seq, epk, tag}], next}`: `epk` của mục holder trong phong bì và `tag` = `inbox_tag` của hàng (holder tự tính tag từ `epk`, so cục bộ, chỉ `POST /api/inbox/open-batch` mục khớp, kèm `ackSecret` tự tính từ `epk`), chỉ các hàng `vc_envelopes` còn tồn tại có `inbox_tag`, `seq > after`, tăng dần; `next` = `seq` cuối (hoặc `after` nếu rỗng) |
| `POST` | `/api/inbox/open-batch` | **Không đăng nhập.** Thay `GET /api/inbox/{tag}` (đã bỏ → 404 "Không có tuyến"; ai biết tag cũng đọc được meta/contentHash nên nay phải có `ackSecret`). Thân `.strict()` `{items: [{tag: ^0x[0-9a-f]{32}$, ackSecret: ^0x[0-9a-f]{64}$}]}`, 1..50 mục. Thứ tự kiểm: thân/trường lạ/`items` không phải mảng (400) → số mục 0 hoặc > 50 (400) → mục sai định dạng hoặc có trường lạ (400 cả yêu cầu) → `tag` trùng trong yêu cầu (400 "items: có tag trùng lặp trong cùng yêu cầu"). Sau đó từng mục độc lập, đúng thứ tự gửi, luôn HTTP 200: `{items: [{tag, status: "ok", envelope, meta: {vcId, issuerAddress, issuerDid, vcType, issuedAt, expiresAt, statusIndex, merkleRoot, merkleProof, contentHash, proofValue, anchorTxHash}} \| {tag, status: "not_found"} \| {tag, status: "forbidden"}]}`. `not_found` = tag không có; `forbidden` = `SHA3-256(32 byte thô của ackSecret)` ≠ `ack_hash` (so hằng thời gian); hai trạng thái này không có `envelope`/`meta`. Không đổi trạng thái; không chứa gì về holder. Tính như 1 lời gọi khi giới hạn tần suất |
| `POST` | `/api/inbox/ack-batch` | **Không đăng nhập.** Thân `.strict()` `{items: [{tag, ackSecret, keep: boolean}]}`, 1..50 mục, cùng thứ tự kiểm định dạng như `open-batch` (`keep` bắt buộc như ack đơn). Từng mục có ngữ nghĩa của `/inbox/{tag}/ack`, luôn HTTP 200: `{items: [{tag, status: "ok", deliveredAt, purgeAfter} \| {tag, status: "not_found"} \| {tag, status: "forbidden"}]}`, đúng thứ tự gửi |
| `POST` | `/api/inbox/{tag}/ack` | **Không đăng nhập.** Thân `.strict()` `{ackSecret: ^0x[0-9a-f]{64}$, keep: boolean}`. Thứ tự: định dạng `tag` (400) → thân (400) → `tag` tồn tại (404) → `SHA3-256(32 byte thô của ackSecret)` = `ack_hash` (403 "Bí mật xác nhận không đúng") → `delivered_at = coalesce(delivered_at, now())`, `purge_after = keep ? NULL : now() + INBOX_RETENTION_DAYS` (mặc định 30 ngày; mỗi lần ack đặt lại). 200 `{deliveredAt, purgeAfter}`. Ticker (`PURGE_INTERVAL_SEC`, mặc định 3600) xoá `vc_envelopes` có `purge_after < now()`, và (nếu `INBOX_UNCLAIMED_TTL_DAYS` > 0, mặc định 90, `0` = tắt; âm hoặc không phải số → lỗi cấu hình lúc khởi động) xoá phong bì **chưa ai nhận** (`delivered_at IS NULL`) tạo quá số ngày đó; phong bì đã nhận / giữ hộ không bị đụng |
| `POST` | `/api/vp-requests/{id}/answer` | **Yêu cầu xác minh, không đăng nhập.** Thân `.strict()` `{blob: {v:1, alg:"A256GCM", epk (32 byte), iv (12 byte), ct (16 byte..256 KiB)}}` (base64). 201 `{id}`. Nộp được đúng MỘT lần: không có / đã đọc → 404, hết hạn → 410, đã có trả lời → 409. Xem mục "Yêu cầu xác minh" |
| `POST` | `/api/vp-requests/{id}/read` | **Yêu cầu xác minh, không đăng nhập.** Thân `.strict()` `{readSecret: ^0x[0-9a-f]{64}$}`. 200 `{blob, inTime}`: `blob = null` khi chưa có trả lời; có thì trả **và xoá hàng** trong cùng câu lệnh, `inTime = true` (đã nộp trong hạn). Trả lời nộp trong hạn còn đọc được thêm **10 phút** sau hạn. Không có → 404, bí mật sai → 403, hết hạn mà không có gì để lấy (hoặc quá ân hạn) → 410 |
| `GET` | `/api/ipfs/{cid}` | Gateway: chỉ trả DID Document; JSON khác → 404. Từ C4 **không** phát lại phong bì văn bằng `{aad,alg,ct,iv,recipients,v}` và bản trình bày đã mã hoá `{alg,ct,iv,v}` (→ 404) |
| `GET` | `/api/approvals/{cid}` | Công khai, không cần token: chỉ trả chứng thư `VNUDelegationCredential` (`type` là chuỗi hoặc mảng chứa nó) (để trình duyệt tự băm và so với `get_info` trên chuỗi). CID sai dạng → 400; không có CID / JSON loại khác → 404 "Không có chứng thư phê duyệt tại CID này" |

### Cần đăng nhập

| Phương thức | Đường dẫn | Vai trò |
|---|---|---|
| `GET` | `/api/auth/me` | mọi vai trò — vai trò hiệu lực tính theo chuỗi như `/auth/verify` (ghi đệm CSDL; chuỗi lỗi hoặc offline giữ vai trò CSDL) |
| `POST` | `/api/ipfs/pin` | mọi vai trò — chỉ ghim được (a) DID Document: `id` là chuỗi bắt đầu `did:` và có `@context`, hoặc (b) chứng thư uỷ quyền: `type` là `"VNUDelegationCredential"` (dạng cũ) hay mảng chứa nó (VC 2.0); khác → 400 "Chỉ ghim DID Document hoặc chứng thư uỷ quyền" (kiểm sau `json`, `name` và giới hạn kích thước). Chế độ `pinata`: gọi `PINATA_API_URL` (mặc định API Pinata), CID trả về phải đúng dạng CIDv1 (`b` + 58 ký tự `[a-z2-7]`), sai → 502 "Pinata trả CID không hợp lệ"; Pinata lỗi 401/429/5xx → 502. Đọc (`/api/ipfs/{cid}`, `/did/resolve`): chế độ `pinata` đọc bảng `ipfs_objects` trước rồi mới gateway, nên DID ghi ở chế độ `mock` vẫn đọc được |
| `POST` | `/api/did/save` | mọi vai trò — sau kiểm băm khớp, kiểm NGHIÊM `docJson` (400, trước khi hỏi CSDL/chuỗi) như `/did/update`: `id == did`, `@context` là mảng có phần tử đầu `https://www.w3.org/ns/did/v1` (dùng `Multikey` thì phải có `https://w3id.org/security/multikey/v1`), khoá cấp cao nhất ∈ tập cho phép, `verificationMethod` có đúng MỘT phần tử (id `<did>#key-1`, controller = did), `authentication` và `assertionMethod` đúng `["<did>#key-1"]`, type `Ed25519VerificationKey2020` hoặc `Multikey` với đúng một trong `publicKeyHex`/`publicKeyMultibase` (multibase dài > 60 ký tự bị từ chối trước khi giải), `vnu:profile` (nếu có) đúng lược đồ; khoá của `verificationMethod[0]` phải **bằng khoá công khai của tài khoản đang đăng nhập** |
| `POST` | `/api/did/update` | chủ DID — ghi chỉ mục sau khi TỰ ký `did_registry::update_did_document(cid, hash, expected_version)`. Thân đúng 6 trường `{did, documentCid, documentHash, docJson, txHash, expectedVersion}` (trường lạ → 400; `expectedVersion` số nguyên 1..2147483646). Thứ tự kiểm: định dạng (did, CID, hash, txHash, expectedVersion) → `docJson` bắt buộc → `did` = DID của người đăng nhập → băm tất định của `docJson` = `documentHash` → cấu trúc `docJson` (400): `id == did`, `@context` là mảng, [bản ghi DID chưa có → 404 "Chưa có DID để cập nhật"], `verificationMethod` cùng id/type/controller/khoá với bản trước (cho đổi `publicKeyHex` ↔ `publicKeyMultibase` của CÙNG khoá), `authentication`/`assertionMethod` y nguyên, khoá cấp cao nhất ∈ {`@context`,`id`,`controller`,`verificationMethod`,`authentication`,`assertionMethod`,`created`,`updated`,`vnu:profile`}, `vnu:profile` đúng lược đồ (name 1..120, code ≤ 40, role admin\|issuer, grantedBy `0x`+64 hex thường, grantedByRole root\|admin\|issuer, grantedAt ≥ 0, roleVersion ≥ 1, approvalCid là CID), canonical ≤ 256 KiB → giao dịch (tồn tại, thành công, đúng hàm, đúng người gửi, đúng tham số `[cid, hash, expectedVersion]`) → hỏi lại chuỗi: `active`, phiên bản ≥ `expectedVersion+1`, cid/hash hiện hành = thân, nếu không 409 "Tài liệu DID đã được cập nhật bởi giao dịch khác". Offline (`VERIFY_ONCHAIN=false`): bản ghi chỉ mục phải `active` (nếu không 400 "DID trên chuỗi đang ở trạng thái …") và phiên bản trong chỉ mục phải = `expectedVersion`, nếu không 409. 200 trả bản ghi DID; nhật ký `did.update`. `/did/save` vẫn chỉ nhận `register_did` |
| `GET` | `/api/issuer/stats` · `/api/issuer/credentials` · `/api/issuer/credentials/{vcId}` | issuer — `stats` gồm số theo trạng thái, `byMonth` (12 tháng), `byType`; số đếm theo trạng thái dùng trạng thái ĐẾM: văn bằng đã hết hạn (`expires_at <= now()`) tính `expired`, thắng mọi trạng thái khác (nên `active`/`suspended`/`revoked` không gồm văn bằng hết hạn). Vòng 143: thêm `unclaimed` (số văn bằng còn phong bì chưa được người học nhận, trạng thái đếm `active`/`suspended`) và `roleExpiresAt` (số giây unix hạn uỷ quyền của chính đơn vị đọc bằng MỘT lời gọi `authority::get_info`; `0` = không thời hạn; offline hoặc chuỗi không đọc được ⇒ `null`, vẫn 200). `GET /issuer/credentials?status=` lọc theo cùng trạng thái đếm (`expired` trả văn bằng đã hết hạn); thêm `?merkleRoot=` (`^0x[0-9a-f]{64}$`, sai → 400 "merkleRoot: phải là 0x + 64 ký tự hex chữ thường") lọc trong VC của chính issuer, vẫn trả mảng; mỗi VC trả kèm `effective` (xem mục Gói v2) |
| `GET` | `/api/issuer/batches?limit=&offset=` | issuer — xem theo lô (vòng 143): `{items, total}` (`total` = số lô). Nhóm theo `merkle_root` (bỏ hàng không có gốc), mới nhất trước (`min(issued_at)` giảm dần, rồi gốc). Mỗi mục `{merkleRoot, vcType, label, count, issuedAt, anchorTxHash, sampleVcId, counts: {active, suspended, expired, revoked, unknown}}`; `counts` tính bằng `effective` trên MỌI văn bằng của các lô trong trang, một lượt (≤ 2 `get_status_list` + ≤ 1 `get_root` mỗi lô của trang, không tăng theo tổng số lô); chuỗi không đọc được ⇒ vào `unknown` (không 5xx); offline theo chỉ mục + hết hạn. `limit` 1..20 (mặc định 10, vượt → 400), `offset` 0..2147483647, khoá lạ → 400 "Tham số không được nhận: …" |
| `POST` | `/api/issuer/credentials` | issuer **+ quyền thật trên chuỗi** — cấp **lô** 1..256 văn bằng, một gốc Merkle (`vc_anchor::anchor_batch`) |
| `GET` | `/api/issuer/credentials/{vcId}/envelope` | issuer đã cấp VC đó (người khác → 404) — `{envelope}` |
| `GET` · `POST` | `/api/issuer/status-list/signed` | issuer — tình trạng và nộp bản ký của danh sách trạng thái, xem mục "Gói v2". `POST` đòi thêm quyền thật trên chuỗi |
| `GET` | `/api/issuer/status-list/free?count=N` | issuer — `{indices, capacity, used, source}`: N (1..256, mặc định 1) chỉ số trạng thái NGẪU NHIÊN chưa dùng, tăng dần (gợi ý). Online đọc bitstring "đã dùng" `get_status_list(issuer, 2)` trên chuỗi: loại mọi chỉ số có bit bật, `used = max(đếm CSDL, số bit bật)`; không đọc được chuỗi → 502 (không chọn mù); offline chỉ CSDL. `count` chỉ nhận chuỗi chữ số thập phân `^[0-9]+$` (`0x10`, `1e2`, rỗng → 400); 400 nếu `count` ngoài 1..256 hoặc tham số lạ; 409 "Danh sách trạng thái đã đầy" nếu `capacity − used < N` |
| `POST` | `/api/issuer/credentials/check` · `/credentials/{vcId}/reissue/check` | issuer **+ quyền thật trên chuỗi** — **kiểm khô** (H-1): thân như cấp lô / cấp lại nhưng **không có `txHash`** (`.strict()`); chạy đúng các phép kiểm của tuyến thật TRƯỚC bước xác minh giao dịch, không ghi gì. `reissue/check`: 200 `{ok: true}`, lỗi cùng mã/thông điệp như tuyến thật. **`credentials/check` gom MỌI lỗi (GĐ5 E1):** sai hình dạng thân hoặc lỗi cấp lô (chỉ số không tăng, vcId trùng trong lô) vẫn 400; hình dạng đúng ⇒ 200 `{ok, problems: [{index, vcId, message}]}` (`ok` = `problems` rỗng). Thứ tự `problems`: (1) mỗi mục theo `index` tăng, tối đa MỘT lỗi ngoài chuỗi đầu tiên (Merkle → phong bì → hạn); (2) vcId đã tồn tại (theo `index`); (3) gốc đã tồn tại (`index: null`, `vcId: null`); (4) chỉ số đã dùng (theo `index`). `message` đúng thông điệp tuyến cấp thật ném cho lỗi đó. Tuyến cấp thật vẫn dừng ở lỗi đầu (400/409) |
| `POST` | `/api/issuer/credentials/{vcId}/revoke` · `/suspend` | issuer — `status_list::revoke` / `suspend` |
| `GET` | `/api/issuer/delegation` | issuer — quyền uỷ quyền của mình (`canDelegate`, `delegableMask`, `expiresAt`) và các sub-issuer đã cấp |
| `POST` | `/api/issuer/sub-issuers` | issuer **có bit uỷ quyền trên chuỗi** — `authority::approve_issuer`; offline trả 403 |
| `POST` | `/api/issuer/sub-issuers/{address}/status` | issuer **là cha của địa chỉ đó trên chuỗi** (`get_delegator`) — `status` chỉ `suspended` / `revoked`; offline trả 403 |
| `GET` | `/api/holder/presentations` · `/shares` | mọi tài khoản đã đăng nhập (holder, issuer, admin, root; mọi tuyến `/holder/*` cùng quy tắc). GD4: **đã bỏ** `GET /holder/credentials`, `/credentials/{vcId}`, `/credentials/{vcId}/envelope` (→ 404 "Không có tuyến"); holder nhận văn bằng qua `/api/inbox/*` |
| `POST` | `/api/holder/presentations` | holder — thân `{vpId, verifierDid?, blob, vpHash, proofValue, challenge?, ttlSeconds?}`. C4: `blob` **thay** `ipfsCid` (gửi `ipfsCid` → 400, trường lạ): đối tượng đúng 4 khoá `v, alg, iv, ct`, `v = 1`, `alg = "A256GCM"`, `iv` 12 byte, `ct` 16 byte..256 KiB (base64); thiếu/thừa khoá hay sai → 400. GD4: **bỏ `vcIds`** (gửi → 400, trường lạ) và bỏ kiểm sở hữu / trạng thái VC; bảng `presentations` không còn cột `vc_ids`. `proofValue` = chữ ký của holder: VP có `proof` Data Integrity (`proofPurpose = authentication`, `verificationMethod = <holder_did>#key-1`) thì là bản sao `proof.proofValue` (`z`+base58btc), VP cũ thì hex; `vpHash` vẫn băm cả VP kể cả `proof`. Thứ tự kiểm: schema → ttl → cấu trúc `blob` → ghi. Blob nằm ở bảng `share_blobs` (hạn = hạn chia sẻ), ghi cùng giao dịch với VP và token |
| `DELETE` | `/api/holder/shares/{token}` | holder — đặt `revoked_at` **và xoá blob** cùng giao dịch; không có → 404, của holder khác → 403 |
| `POST` | `/api/vp-requests` | mọi tài khoản đã đăng nhập — mở hộp trả lời cho một yêu cầu xác minh. Thân `.strict()` `{id (22 ký tự base64url), readHash (^0x[0-9a-f]{64}$), ttlSeconds (60..3600)}` → 201 `{id, expiresAt}`; `id` đã có → 409; tài khoản đang có 50 hộp còn hạn chưa đọc → 429 (đếm trong bộ nhớ tiến trình, không ghi ai tạo vào CSDL) |
| `POST` | `/api/verify/share/{token}/record` | mọi tài khoản đã đăng nhập |
| `GET` | `/api/verify/history?limit=&offset=` | mọi tài khoản đã đăng nhập — chỉ lịch sử của chính mình; phân trang như mục "Phân trang danh sách (S2)" ở phần Gói v2 (ORDER BY `created_at` giảm dần, rồi `id`) |
| `GET` | `/api/admin/overview` · `/analytics` · `/issuers` · `/admins` · `/check/{address}` · `/audit` | admin, root **+ quyền thật trên chuỗi** — `analytics` là số liệu biểu đồ: `credentials` (như `issuer/stats`, theo trạng thái đếm có `expired`), `topIssuers` (5 mục `{did, label, count, revoked, suspended}`, đếm theo cùng trạng thái đếm), `verifications`. `overview.roster.issuers` có thêm `expiringSoon` = số đơn vị `active` có `0 < expiresAt <= now + 30 ngày`, tính trên ảnh chụp sẵn có (không thêm lời gọi chuỗi) |
| `GET` | `/api/admin/roster/{kind}?status=&limit=&offset=` | admin, root **+ quyền thật trên chuỗi**; `kind=admins` **chỉ root** (403 "Chỉ quản trị gốc xem được danh sách quản trị viên") — danh sách đọc từ chuỗi (`get_issuers`/`get_admins` + `get_role`, `get_dids_paginated`), mỗi mục theo bản ghi hiện hành kèm `status` = `active` · `suspended` · `revoked` · `expired` · `parent_lost` (đơn vị uỷ quyền đã mất quyền) · `did_inactive` (DID: `active` · `suspended` · `revoked`), lý do, người cấp; tên lấy từ chỉ mục (`registered`). Trả `{items, total, counts}`. Thứ tự kiểm: `kind` (404 "Không có danh sách này") → quyền xem → `status` (400) → `limit` 1..100 → `offset`. Chuỗi không trả lời ⇒ 502 (không trả danh sách thiếu). Đệm 5 s, xoá ngay sau mọi yêu cầu ghi thành công. `/admin/overview` có thêm `roster.{admins,issuers,dids} = {active,total,byStatus}`; `/admin/admins` (bản cũ, từ chỉ mục) chỉ còn cho root |
| `GET` | `/api/admin/audit/verify` | admin, root **+ quyền thật trên chuỗi** (GĐ5 E3) — duyệt chuỗi băm `audit_log` theo `id` tăng (`prev_hash`, `row_hash` = SHA3-256 tuần tự hoá tất định của `{prev, actor, action, target, detail, at}`, `at` = `created_at` ISO mili giây UTC); 200 `{ok, checked, legacy, brokenAt}` — `legacy` = số hàng cũ chưa có băm, `brokenAt` = `id` hàng lệch đầu tiên hoặc `null` |
| `GET` | `/api/admin/reconcile` | admin, root **+ quyền thật trên chuỗi** (GĐ5 E2) — đối soát chỉ mục ↔ chuỗi, chỉ đọc: 200 `{checked, drift: [{vcId, db, chain}], unreadable: [vcId]}` (`chain` = trạng thái hiệu lực đọc từ chuỗi; `unreadable` = không đọc được chuỗi). `VERIFY_ONCHAIN=false` ⇒ 409 "Đối soát cần chế độ on-chain". Thứ tự: xác thực → vai trò → quyền trên chuỗi → kiểm chế độ |
| `GET` | `/api/admin/credentials/{vcId}` | admin, root **+ quyền thật trên chuỗi** — kèm `batch: {root, count, revoked, revokedAt} \| null`: `root` = `merkle_root`; `count` = số VC cùng gốc trong CSDL; `revoked`/`revokedAt` đọc `get_root` (offline: `false`/`null`; không đọc được hoặc gốc không có trên chuỗi: `null`/`null` — KHÔNG phải "chưa thu hồi"; chưa thu hồi: `false`/`null`); VC không có `merkle_root` ⇒ `batch: null` |
| `POST` | `/api/admin/batches/{root}/revoke` | **chỉ root** trên chuỗi — `vc_anchor::admin_revoke_root(root, reason)`. Thân `{reason (≤ 64 byte), txHash}` (strict); `root` = `0x`+64 hex (sai ⇒ 400). Thứ tự: zod → người gọi phải là root_admin trên chuỗi (403 "Chỉ root_admin trên chuỗi mới thực hiện được thao tác này"; admin thường bị chặn ở đây, TRƯỚC 404 và xác minh giao dịch, không gọi fullnode để tra giao dịch) → gốc có trong `credentials.merkle_root` (404 "Không tìm thấy lô văn bằng") → xác minh giao dịch (hàm, người gửi, `[root, reason]`) → (online) `RootRevokedEvent.root` khớp (400 "Giao dịch không phát RootRevokedEvent" / "Gốc Merkle không khớp sự kiện trên chuỗi") → `get_root(root).revoked` phải `true` (409 "Trên chuỗi gốc này chưa bị thu hồi — giao dịch đã cũ"; không đọc được ⇒ 502) → `UPDATE credentials SET status='revoked'` mọi hàng có `merkle_root` đó (chưa `revoked`; `status_reason`/`status_tx_hash` ghi theo yêu cầu) → audit `vc.revoke_root` (target = root, detail `{reason, txHash, count}`). 200 `{root, revoked: true, count}`. Admin thường vẫn thu hồi/tạm ngưng được từng chỉ số qua `status_list` (giới hạn đã biết). |
| `POST` | `/api/admin/credentials/{vcId}/revoke` · `/suspend` · `/reinstate` | admin, root **+ quyền thật trên chuỗi** — `status_list::revoke` / `suspend` / `reinstate` |
| `POST` | `/api/admin/dids/{address}/status` | admin, root **+ quyền thật trên chuỗi** — `status` = `suspended` / `active` / `revoked` → `admin_suspend_did` / `admin_reactivate_did` / `admin_revoke_did`; thu hồi DID hạ vai trò admin/issuer về `holder` (M-01). **`status = revoked` chỉ root**: admin thường ⇒ 403 "Chỉ root_admin trên chuỗi mới thực hiện được thao tác này", sau kiểm hình dạng (400) và TRƯỚC xác minh giao dịch; `suspended`/`active` vẫn cho admin |

Từ 13/11/2026, **mọi** tuyến `/api/admin/*` (kể cả tuyến chỉ đọc) đối chiếu quyền admin
trên chuỗi, không chỉ vai trò trong CSDL (V1): admin bị thu hồi ngoài ứng dụng không đọc
tiếp được nhật ký và toàn văn văn bằng.

Mọi tuyến đổi trạng thái (VC, issuer, admin, DID) sau khi xác minh giao dịch còn **hỏi
chuỗi trạng thái hiện tại** phải đúng là trạng thái sắp ghi — giao dịch có thật nhưng
cũ (phát lại) bị từ chối `409` (V2).

### Quản trị quyền hạn trên chuỗi

Cấp và thu hồi vai trò **không phải** là thao tác của backend: chính người quản
trị ký giao dịch từ ví của mình, backend chỉ **xác minh giao dịch đó có thật**
rồi cập nhật chỉ mục. Contract mới là bên quyết định ai được làm gì.

| Phương thức | Đường dẫn | Vai trò | Hàm entry được xác minh |
|---|---|---|---|
| `GET` | `/api/admin/authority/root` | admin, root | — |
| `GET` | `/api/admin/authority/role/{address}` | admin, root | — |
| `POST` | `/api/admin/authority/admins` | admin, root **+ là root trên chuỗi** | `authority::grant_admin` |
| `POST` | `/api/admin/authority/admins/{address}/revoke` | admin, root **+ là root trên chuỗi** | `authority::revoke_admin` |
| `POST` | `/api/admin/authority/issuers` | admin, root **+ quyền thật trên chuỗi** | `authority::approve_issuer` |
| `POST` | `/api/admin/authority/issuers/{address}/status` | admin, root **+ quyền thật trên chuỗi** | `suspend_issuer` / `reactivate_issuer` / `revoke_issuer` |
| `POST` | `/api/admin/authority/issuers/{address}/renew` | admin, root **+ quyền thật trên chuỗi** — `authority::renew_issuer(issuer, expires_at)`; thân `{expiresAt (giây Unix ≥ 1), txHash}` (strict). Thứ tự: zod → `expiresAt` ở tương lai (400 "Thời điểm hết hạn phải ở tương lai") → xác minh giao dịch (hàm, người gửi, `[issuer, expires_at]`) → `get_info`: bản ghi `active` và hạn == `expiresAt` (409 "… không khớp thao tác — giao dịch đã cũ") → audit `issuer.renew` (detail `{expiresAt, txHash}`; CSDL không có cột hạn nên không ghi hạn). Hợp đồng quyết định người được gia hạn. 200 như tuyến `status` |
| `POST` | `/api/issuer/sub-issuers/{address}/renew` | issuer **+ quyền thật trên chuỗi**, chỉ cha hiện hành (`get_delegator` == người gọi; không phải ⇒ 403 "Địa chỉ này không phải sub-issuer do bạn cấp"; offline ⇒ 403 "Chế độ không nối chuỗi không xác định được quan hệ uỷ quyền") — cùng thân, thứ tự và lỗi như tuyến admin sau bước 403 |
| `POST` | `/api/admin/authority/root/propose` | admin, root **+ là root trên chuỗi** | `authority::propose_root` |
| `POST` | `/api/admin/authority/root/cancel` | admin, root **+ là root trên chuỗi** | `authority::cancel_root_transfer` |
| `GET` | `/api/authority/root` | **mọi vai trò đã đăng nhập** | — |
| `POST` | `/api/authority/root/accept` | **mọi vai trò đã đăng nhập** | `authority::accept_root` |

Hai tuyến cuối **cố ý không chặn theo vai trò**: người được đề cử làm root, tại
đúng thời điểm ký nhận, vẫn chưa phải root trong CSDL. Chặn theo vai trò ở đó sẽ
khoá đúng bước duy nhất chứng minh được họ giữ khoá riêng. Rào chắn thật vẫn còn
nguyên — `accept_root` chỉ thành công trên chuỗi nếu người ký đúng là địa chỉ
đang được đề cử, và backend từ chối nếu không xác minh được giao dịch.

**Ảnh hưởng tới vai trò trong CSDL** (chỉ mục, không phải nguồn sự thật):

| Thao tác | Vai trò sau đó |
|---|---|
| `grant_admin` | `admin` |
| `revoke_admin` | `holder` — vẫn giữ DID và văn bằng của mình |
| `approve_issuer` | `issuer` |
| `issuer status = suspended` / `active` | **không đổi** — quyền còn đó, chỉ bị khoá |
| `issuer status = revoked` | `holder` |
| `accept_root` | `root`, và mọi hàng `root` khác hạ xuống `holder` — trên chuỗi root cũ không có bản ghi admin nào |
| `admin_revoke_did` (`/admin/dids/{address}/status`, `revoked`) | `holder` nếu đang là admin/issuer — hợp đồng thu hồi luôn vai trò (M-01) |

### Nâng cấp hợp đồng 13/11/2026 — xem xét theo lô, cấp lại, chuyển ví, tự khoá DID

Thứ tự kiểm rẻ trước, đắt sau; kiểm ở `tests/api/tx-binding.mjs` (chế độ nghiêm ngặt, fullnode giả).

| Phương thức | Đường dẫn | Vai trò | Hàm entry được xác minh | Ghi chú |
|---|---|---|---|---|
| `GET` | `/api/admin/issuers/{address}/credentials` | admin, root **+ admin trên chuỗi** | — | Mọi VC do một issuer cấp, mới nhất trước (phân trang `limit`/`offset`, lọc `merkleRoot`) |
| `GET` | `/api/admin/issuers/{address}/batches?limit=&offset=` | admin, root **+ admin trên chuỗi** | — | Các lô của một issuer, cùng nội dung và giới hạn như `GET /issuer/batches`; `address` sai → 400 "địa chỉ ví không hợp lệ" trước mọi truy vấn |
| `POST` | `/api/admin/credentials/batch` | admin, root **+ admin trên chuỗi** | `status_list::revoke` / `suspend` / `reinstate` | Thân `{action ∈ suspend\|revoke\|reinstate, vcIds[1..256], reason (≤ 64 byte) \| reasonCode (0..8), txHash}` (đúng một trong `reason`/`reasonCode`, kể cả `reinstate`; `reasonCode` ⇒ hàm `status_list::{suspend,revoke,reinstate}_coded`); mọi VC cùng một issuer; action sai → 400 "action: phải là suspend, revoke hoặc reinstate". `reinstate` (sự kiện `StatusChangedEvent` action 2): đích `active`, chỉ áp lên văn bằng đang `suspended`, mục không áp được ⇒ `skipped`, cả lô đã cũ ⇒ 409; nhật ký `vc.reinstate` |
| `GET` | `/api/issuer/review/{address}/credentials` | issuer | — | Chỉ khi `address` là sub-issuer của mình (offline: 403); phân trang `limit`/`offset` (tham số sai → 400 trước 403) |
| `POST` | `/api/issuer/review/batch` | issuer | `status_list::revoke` / `suspend` | Như tuyến admin nhưng KHÔNG nhận `reinstate` (400 "action: phải là suspend hoặc revoke", ở bước hình dạng); offline: 403 |
| `POST` | `/api/issuer/credentials/{vcId}/reissue` | issuer **+ issuer trên chuỗi** | `vc_anchor::reissue` | Thân `{txHash, root, vcType, item}`; 201 trả VC mới |
| `POST` | `/api/admin/identity-migrations` | admin, root **+ admin trên chuỗi** | — (hồ sơ hành chính) | Thân `{oldAddress, newAddress, note}` |
| `GET` | `/api/admin/identity-migrations/{address}` | admin, root **+ admin trên chuỗi** | — | `null` nếu chưa chuyển |
| `GET` | `/api/issuer/holders/{address}/migration` | issuer | — | Chỉ issuer đang hoạt động trên chuỗi (GD4: máy chủ không biết đã cấp cho ví nào); mỗi lần tra ghi audit `holder.migration.lookup` |
| `POST` | `/api/did/self-status` | mọi vai trò đã đăng nhập | `suspend_own_did` / `reactivate_own_did` | Thân `{status: suspended\|active, txHash}` |

**Lô (C2).** Kết quả `{changed, skipped, stale}`. Mọi `vcIds` phải cùng một issuer (khác
→ 400) và có chỉ số trạng thái. Backend sắp theo `status_index` tăng dần (hợp đồng đòi),
đối chiếu tham số `(issuer, vector<u64>, reason)`, rồi ghi **theo
`StatusChangedEvent.changed` của chính giao dịch** — không theo danh sách client gửi.
Mục đã đổi trên chuỗi nhưng trạng thái hiện tại đã khác (có thao tác chen vào) vào
`stale` và không ghi; mọi mục đều `stale` thì 409 (chống phát lại, quyết định #19). Mỗi
VC đổi ghi một dòng `vc.suspend`/`vc.revoke` với `batch: true`.

**Cấp lại (C3).** VC cũ phải đang `active` (kể cả đã hết hạn), chưa bị thay, cùng
loại; người gọi là issuer gốc hoặc issuer cha. GD4: bỏ kiểm "DID holder cũ không còn
ACTIVE" (máy chủ không biết holder; việc này chuyển sang trình duyệt issuer). Backend đối chiếu `VCBatchAnchoredEvent`, `VCReissuedEvent`, `get_root(root)`
và `get_status(old)` (đã thu hồi) trên chuỗi, rồi ghi VC mới (`replaces_vc_id`) và thu hồi VC
cũ (`status_reason = "replaced"`, `replaced_by_vc_id`) trong **một** giao dịch CSDL.
Chuỗi không lưu liên kết cũ → mới nên báo cáo xác minh `credentials[].replacedBy` chỉ báo
khi chuỗi xác nhận VC cũ đã thu hồi. Tuyến admin nối liên kết (`/replacement`) đã bỏ.

**Chuyển ví (P4.2).** Không ghi lên chuỗi: mối nối hai ví của một người là thông
tin cá nhân. Rào: ví cũ không còn DID hoạt động, ví mới có DID hoạt động, mỗi ví cũ
chuyển một lần. Nhật ký: `did.migrate`.

### Gói v2 (25/11/2026) — neo gốc Merkle theo lô + danh sách trạng thái

Chuỗi (`vc_anchor`, `status_list`) không còn biết holder, CID hay hash từng VC: chỉ gốc Merkle
của lô và bitstring thu hồi / tạm ngưng theo **chỉ số** trong danh sách của issuer.

**Cấp lô** — `POST /api/issuer/credentials`, thân (mọi đối tượng `.strict()`, trường lạ → 400):

```json
{ "txHash": "0x…64", "root": "0x…64", "vcType": 1,
  "items": [ { "vcId": "urn:uuid:…", "inboxTag": "0x…32", "ackHash": "0x…64",
               "statusIndex": 0, "contentHash": "0x…64", "proofValue": "z… (bản sao proof.proofValue) hoặc hex cũ, ≥16 ký tự",
               "merkleProof": ["0x…64"], "envelope": { }, "issuedAt": "ISO", "expiresAt": "ISO|null" } ] }
```

`items` 1..256; `statusIndex` 0..131071; `merkleProof` ≤ 20 phần tử. Không còn `onChainVcId`,
`ipfsCid`, `vcIdHash`. GD4 (hộp thư mù): **bỏ `holderDid`, `holderAddress`** (gửi → 400, trường lạ), thêm
`inboxTag` (`^0x[0-9a-f]{32}$`) và `ackHash` (`^0x[0-9a-f]{64}$`, = SHA3-256 của bí mật xác nhận 32 byte thô).
Thứ tự kiểm (mã): schema (400) → `statusIndex` tăng nghiêm ngặt và `vcId`
không trùng trong lô (400) → mỗi lá + bằng chứng ⇒ gốc (400) → cấu trúc phong bì, `aad = "vnu-vc:" +
"0x"+SHA3-256(vcId)`, đúng 1 mục `holder` có `kid` = `inboxTag` (dạng tag) và đúng 1 mục `issuer` có `kid` = địa chỉ issuer,
2..4 mục (400) → hạn sau ngày cấp (400; bỏ M-1 và kiểm tự cấp) → `vcId` đã có (409) → gốc đã có (409)
→ chỉ số đã cấp cho issuer (409) → giao dịch `vc_anchor::anchor_batch(root, vcType, indices)`, đúng
người gửi (400) → `VCBatchAnchoredEvent` khớp gốc + issuer (400) → hỏi lại `get_root`: tồn tại, đúng
issuer / loại / số lượng, chưa thu hồi (409) → ghi một giao dịch CSDL (`credentials` + `vc_envelopes` kèm `inbox_tag`, `ack_hash`; `inbox_tag` trùng → 409)
→ audit `vc.issue` mỗi VC (không còn `holderDid`). 201 `{root, count, vcIds}`.

**Phân trang danh sách (S2).** `GET /issuer/credentials` (giữ `status=`), `/admin/issuers/{address}/credentials` (thêm
`merkleRoot=` = `^0x[0-9a-f]{64}$`, sai → 400 "merkleRoot phải là 0x + 64 ký tự hex thường"), `/issuer/review/{address}/credentials`,
`/holder/shares`, `/verify/history` nhận `?limit=&offset=`: `limit` 1..100 (mặc định 50), `offset` 0..2147483647 (mặc định 0);
chỉ chữ số thập phân (rỗng, âm, thập phân, ngoài khoảng → 400, thông điệp nhắc tên khoá `limit`/`offset`); khoá truy vấn lạ → 400.
Thứ tự: thời gian giảm dần (`issued_at` / `created_at`), hoà thì `vc_id` / `token` / `id`. Phản hồi vẫn là mảng; còn trang sau khi độ dài = `limit`.
Tuyến review: kiểm tham số TRƯỚC kiểm quyền (400 trước 403).

**`effective` (M-2).** `GET /issuer/credentials`, `/issuer/credentials/{vcId}`, `/admin/credentials/{vcId}`,
`/admin/issuers/{address}/credentials`, `/issuer/review/{address}/credentials` (như holder) trả mỗi VC kèm
`effective: {status, source, drift}`, tính MỘT lượt cho cả danh sách (một `get_status_list` mỗi issuer × mục
đích, một `get_root` mỗi gốc; không hỏi từng VC). `status` ∈ `active|suspended|revoked|expired|unknown`
(`unknown` khi không đọc được chuỗi — không bao giờ là `active`); `source` ∈ `chain|db-index|db`;
`drift = true` khi trạng thái trên chuỗi khác cột `status` của chỉ mục.

**Kiểm khô (H-1).** Hai tuyến `.../check` ở bảng trên chạy: schema (`.strict()`) → hình dạng lô → kiểm
ngoài chuỗi (lá/bằng chứng, phong bì, hạn, `vcId`/gốc/chỉ số chưa có) — với cấp lại
thêm VC cũ tồn tại, quyền, trạng thái, loại, chỉ số — và dừng trước `verifyTransaction`.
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

**Đổi trạng thái** (giữ đường dẫn): giao dịch phải là `status_list::revoke|suspend|reinstate` với
`(issuer của VC, [status_index], reason)`, đúng người gửi; `reason` ≤ 64 byte UTF-8 (400 ở schema).
Hỏi lại chuỗi: trạng thái chỉ số phải đúng trạng thái sắp ghi, lệch → 409.

**Xác minh**: bước "còn hiệu lực" đọc `get_status_list(issuer, 0|1)` MỘT lần mỗi issuer (không
hỏi đích danh từng VC) + hết hạn + gốc chưa bị thu hồi; bước "nội dung khớp bản neo trên chuỗi":
`credentialStatus.statusListIndex` = `status_index`, SHA3-256(VC) ⇒ lá ⇒ bằng chứng ⇒ gốc lưu, và
`get_root(gốc)` tồn tại, cùng issuer, cùng loại. Không đệm.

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

> Gói v2: phong bì không còn ở IPFS mà ở bảng `vc_envelopes` (xem trên); các dòng bên dưới về
> `ipfs_cid` và hash trên chuỗi là của gói v1.

Máy chủ và IPFS **không còn giữ nội dung văn bằng dạng rõ**. Cột `credentials.vc_json`
đã bị bỏ hẳn; thân `POST /issuer/credentials` và `.../reissue` **không còn `vcJson`**
(gửi kèm → 400, trường lạ). Lược đồ mã hoá ở `frontend/src/lib/vcCrypto.ts`.

| Thứ | Ở đâu | Ai đọc được |
|---|---|---|
| Nội dung văn bằng | phong bì tại `ipfs_cid`: AES-256-GCM, CEK bọc ECIES (X25519 dẫn từ khoá Ed25519 + HKDF-SHA256) cho từng người nhận | holder, issuer |
| Bản trình bày gửi người xác minh | bản mã trong bảng `share_blobs` (C4: có hạn, xoá khi thu hồi / hết hạn / dọn mỗi giờ; không lên IPFS), khoá ngẫu nhiên trong **fragment** liên kết `#k=…` | ai có liên kết đầy đủ, còn hạn |
| Loại, ngày, trạng thái, CID, `content_hash` | CSDL + chuỗi | mọi người |

**Máy chủ kiểm gì khi cấp** (thay cho phép tính lại `contentHash` đã bỏ): phong bì đúng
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

1. **Yêu cầu** `{v:1, id, aud, nonce, epk, types?, fields?, note?, exp}` nằm trọn trong phần `#` của liên kết `/request#r=…` (cũng là nội
   dung mã QR), nên máy chủ không thấy. `aud` = DID bên xác minh, `nonce` = 16 byte ngẫu nhiên, `epk` = khoá công khai X25519 tạm, `exp` = giây
   Unix lấy theo `expiresAt` máy chủ trả. Chữ ký Ed25519 của ví bên xác minh trên `"vnu-trust/vp-request/v1\n"` + tuần tự hoá tất định;
   khoá công khai đi kèm và phải là khoá hiện hành trên chuỗi của địa chỉ trong `aud` (gói chưa có đổi khoá: phải dẫn ra đúng địa chỉ đó).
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
   nhận. "Đáp ứng đủ yêu cầu" đòi: đúng người nhận và mã một lần, mọi văn bằng gửi về hợp lệ, đủ loại, không thừa loại, đủ thuộc tính. Chuỗi chưa trả lời ⇒ chưa kết luận.
   Màn người học tích sẵn đúng phần được hỏi (yêu cầu không nêu `fields` thì không lộ thuộc tính nào) và báo trước phần còn thiếu; gửi thiếu vẫn được.

Làm theo tinh thần OpenID4VP, **không tuyên bố tương thích**. Giới hạn đã biết:

- Không chặn được kẻ đứng giữa chuyển tiếp **chính yêu cầu thật** của bên khác cho người học. Vì vậy màn hình trả lời luôn hiện DID bên hỏi; chỉ hiện tên
  khi đơn vị đang hoạt động và chứng thư phê duyệt khớp chuỗi, còn lại cảnh báo và bắt người học tự xác nhận đã đối chiếu DID.
- Ai thấy mã QR cũng nộp được một trả lời rác và chiếm lượt nộp duy nhất (bên xác minh thấy "không mở được", tạo yêu cầu mới).
- Mọi lời gọi từ trang trả lời tới dịch vụ đều không kèm phiên đăng nhập (trừ `/auth/*`), nhưng máy chủ vẫn thấy địa chỉ IP, thời điểm và kích thước bản mã.
- Nút chuỗi công khai thấy IP của người học hỏi về địa chỉ bên hỏi (để kiểm DID và tên), cùng gốc Merkle và dải bit của các văn bằng đang hiện để chọn.
- `fields` là lời đề nghị, không phải ràng buộc: người học tự quyết đưa gì. Với văn bằng dạng cũ (không tiết lộ chọn lọc) thì phải đưa cả văn bằng.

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

## Lý do thu hồi / tạm ngưng / kích hoạt lại: `reason` hoặc `reasonCode`

Mọi tuyến nhận lý do: `POST /api/{issuer|admin}/credentials/{vcId}/{revoke|suspend}` và
`/api/admin/credentials/{vcId}/reinstate` (một văn bằng), `/api/admin/credentials/batch`,
`/api/issuer/review/batch` (theo lô), `/api/admin/batches/{root}/revoke` (cả lô gốc),
`/api/admin/dids/{address}/status`,
`/api/admin/authority/admins/{address}/revoke`, `/api/admin/authority/issuers/{address}/status`,
`/api/issuer/sub-issuers/{address}/status`. Thân yêu cầu phải có **đúng một** trong hai trường:

| Trường | Kiểu | Hàm entry gọi trên chuỗi | Giá trị lưu ở cột `reason` |
|---|---|---|---|
| `reason` | chuỗi, quy tắc cũ của từng tuyến | hàm cũ (`revoke`, `suspend_issuer`, `admin_revoke_root`…) | nguyên văn chuỗi |
| `reasonCode` | số nguyên JSON 0..8 | hàm `*_coded` tương ứng (`status_list::{revoke,suspend,reinstate}_coded`, `vc_anchor::admin_revoke_root_coded`, `authority::{suspend_issuer,reactivate_issuer,revoke_issuer,revoke_admin,admin_suspend_did,admin_reactivate_did,admin_revoke_did}_coded`) | `RCnn` (nn = hai chữ số, vd. 4 → `RC04`), đúng chuỗi hợp đồng ghi trên chuỗi |

Mã lý do: 0 khác, 1 lộ khoá, 2 sai dữ liệu, 3 chủ văn bằng yêu cầu, 4 gian lận, 5 cấp lại, 6 hết hạn,
7 quyết định quản trị, 8 lệnh pháp lý.

Kiểm theo thứ tự rẻ trước: hình dạng thân → giá trị lý do (cả hai bước trả 400) → giao dịch. Thiếu cả hai
trường, có cả hai, hoặc `reasonCode` không phải số nguyên 0..8 (kể cả `1.5`, `"1"`, `9`, `-1`) đều là 400:

- `Thiếu lý do: cần đúng một trong hai trường reason (chuỗi) hoặc reasonCode (số nguyên 0..8)`
- `Chỉ được gửi một trong hai trường reason hoặc reasonCode, không được gửi cả hai`
- `reasonCode: phải là số nguyên trong khoảng 0..8`

Có `reasonCode` thì giao dịch phải gọi đúng hàm `*_coded` và tham số u8 ở cuối bằng đúng mã (ngoài các
tham số địa chỉ / chỉ số / gốc như hàm cũ); gọi hàm cũ kèm `reasonCode` (hoặc ngược lại) bị từ chối ở bước
đối chiếu hàm (400). Bước hỏi lại trạng thái hiện tại trên chuỗi (409) giữ nguyên.

`root_hold` (tạm giữ gốc) và `trust_window` (cửa sổ bất tín nhiệm / kế nhiệm) không có tuyến của dịch vụ:
giao diện gửi giao dịch thẳng lên chuỗi, bộ xác minh trong trình duyệt đọc trạng thái từ chuỗi. Mã lỗi
mới của hợp đồng (1030–1035 cửa sổ bất tín nhiệm / kế nhiệm, 3030 gốc đã tạm ngưng, 3031 gốc chưa tạm
ngưng, 3032 mã lý do không hợp lệ) chỉ xuất hiện trong `vm_status` của giao dịch thất bại do giao diện
gửi; dịch vụ không có bảng dịch mã lỗi nên không cần đổi.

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
   `register_did`; holder/loại/vc_id_hash/CID/content_hash/hạn của `issue_vc`
   (số hiệu on-chain và DID holder lấy từ `VCIssuedEvent` của chính giao dịch);
   số hiệu VC của các giao dịch đổi trạng thái; địa chỉ đích (và mặt nạ, hạn)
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

Trước đây mọi biểu mẫu đều có ô "Mã giao dịch" bắt người dùng tự gọi hàm bằng ví
ngoài rồi chép hash dán vào — đẩy phần khó nhất sang cho người dùng, và vì giao
diện không đọc được phản hồi giao dịch nên `onChainVcId` bị ghi cứng bằng 0.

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
./scripts/test.sh --only api                        # chỉ API tích hợp (bước 5)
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
một đột biến trong `tests/mutation/backend.py` làm bộ kiểm tương ứng đỏ.
