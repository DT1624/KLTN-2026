# Đổi khoá giữ nguyên địa chỉ và DID

Chặng C1 (đợt 12/12/2026, nhánh `f/c-doi-khoa`): khả thi, hợp đồng, test Move. Chặng C2 (dịch vụ, ví, bộ xác minh, màn hình): mục 8 tới 10.
Hợp đồng: `contracts-v2/sources/key_history.move`, `verifier_view::get_verify_bundle_with_keys`, `did_registry::has_did`.

> **Ghi chú v3 (23/12/2026):** gói v3 thay `get_verify_bundle`/`get_verify_bundle_with_keys` bằng `verifier_view::get_verify_bundle_multi(holder, roots)`
> (≤ 16 gốc, mang cả khoá lúc neo của đơn vị) và đọc khoá hiện hành qua `get_identity`; không còn đường "thiếu hàm thì về hàm/quy tắc cũ"
> (`isFunctionMissing`) mà các mục dưới nhắc tới. Phần thân là thiết kế gốc của chặng C1/C2.

## 1. Khả thi

Kết luận: làm được. `0x1::account::rotate_authentication_key` là `public entry` nên module khác gọi được; địa chỉ không đổi nên DID, vai trò,
gốc Merkle, dải bit giữ nguyên.

| Điểm | Framework dùng để biên dịch (`~/.move`, `rev = movement`, `8c50fc06`) | Framework chạy trên Movement testnet (chain 250, đọc 12/12/2026) |
|---|---|---|
| Chữ ký `rotate_authentication_key` | `(&signer, u8, vector<u8>, u8, vector<u8>, vector<u8>, vector<u8>)`, `public entry` | giống hệt |
| `RotationProofChallenge` | `sequence_number: u64, originator: address, current_auth_key: address, new_public_key: vector<u8>` | giống hệt |
| `ed25519::signature_verify_strict_t` | ký `BCS(SignedMessage{type_info, inner})` | giống hệt (chỉ khác cú pháp) |
| Khoá mới trùng khoá đang dùng | đi tiếp | abort `ENEW_AUTH_KEY_SAME_AS_CURRENT` (22) |
| Khoá mới đã có trong `OriginatingAddress` | abort của `table::add` | abort `ENEW_AUTH_KEY_ALREADY_MAPPED` (21) |
| `originating_address(auth_key): Option<address>` | không có | có (view) |
| `rotate_authentication_key_from_public_key` | không có | có, `entry` riêng tư (không cần chứng minh) |
| `get_authentication_key` khi chưa có tài khoản | abort | trả chính địa chỉ (cờ 91 `DEFAULT_ACCOUNT_RESOURCE` bật) |
| Sự kiện | `KeyRotation` + `KeyRotationEvent` | `KeyRotation` + `KeyRotationToPublicKey` |
| Quyền signer | không | `check_rotation_permission`; cờ 84/85/88 (signer hạn quyền, account abstraction) đang TẮT |

Không cờ tính năng nào chặn đường này. Mã nguồn framework thật lấy từ `0x1::code::PackageRegistry` trên chuỗi. Module không gọi hàm chỉ có ở một
bên (`originating_address`), và tự bọc `exists_at` nên chạy đúng ở cả hai.

**Thông điệp chứng minh** (khoá cũ và khoá mới cùng ký, đúng byte):

```
0x00…01 (32 byte)                      TypeInfo.account_address
07 "account"                           TypeInfo.module_name
16 "RotationProofChallenge"            TypeInfo.struct_name   (0x16 = 22)
sequence_number  u64 little-endian     = số thứ tự của CHÍNH giao dịch đổi khoá
originator       32 byte               địa chỉ ví
current_auth_key 32 byte               khoá xác thực hiện hành trên chuỗi (đã đổi trước đó thì KHÁC địa chỉ)
20 new_public_key 32 byte              (0x20 = 32)
```

Test Move tự ghép chuỗi byte này thay vì dùng hàm của framework; `scripts/lib/localnet.mjs` ghép lại bằng JavaScript và được nút thật chấp nhận.

**Thử trên nút thật chạy ở máy** (`scripts/localnet.sh`, `movement` CLI 7.4.0, một nút, không faucet, không indexer, không ra mạng): nút sẵn sàng sau
15 giây, đỉnh RAM của nút 258 MB; publish gói 36.663 byte. Framework của nút có cùng các hàm mới như testnet. Kết quả: đổi khoá hai lần liên tiếp
(576 và 510 đơn vị gas), địa chỉ giữ nguyên, khoá cũ bị nút từ chối (`INVALID_AUTH_KEY`), quay lại khoá cũ bị từ chối (2021), DID vẫn dùng được.
Nâng cấp từ bản `ebd377b` lên bản này được chấp nhận và `KeyHistories` được tạo. Chưa thử trên testnet.

```bash
scripts/localnet.sh up && scripts/localnet.sh publish && scripts/localnet.sh check-rotation; scripts/localnet.sh down
```

## 2. Mô hình đe doạ

Giả định: kẻ tấn công có khoá riêng `K0` (máy bị xâm nhập, lộ 12 từ).

| Tình huống | Hệ quả | Cách xử lý |
|---|---|---|
| Chủ đổi khoá trước | `K0` không ký được giao dịch, không đăng nhập, không trình bày được nữa | `rotate_key`; văn bằng, DID, vai trò giữ nguyên |
| Kẻ tấn công đổi khoá trước | Chủ mất quyền điều khiển địa chỉ. Không tệ hơn việc lộ khoá vốn có | Quản trị viên thu hồi DID/vai trò, mở cửa sổ bất tín nhiệm, cấp lại sang ví mới (quy trình hiện có) |
| Kẻ tấn công đã neo lô giả trước khi chủ đổi khoá | Lô giả vẫn "đúng khoá đúng lúc" | `trust_window::add_window(đơn vị, lúc lộ, …)`; root đóng cửa sổ tại thời điểm đổi khoá. Đổi khoá KHÔNG tự làm việc này |
| Kẻ tấn công đặt sẵn uỷ nhiệm `offer_rotation_capability` / `offer_signer_capability` | Vẫn điều khiển được tài khoản SAU khi chủ đổi khoá | `rotate_key` gỡ cả hai trong cùng giao dịch |
| Ký nội dung bằng `K0` sau khi đã đổi, ghi lùi ngày | `proof.created` do người ký tự khai, không đáng tin | Chỉ xét khoá cũ ở thời điểm có mốc trên chuỗi (neo, phê duyệt); mọi chữ ký khác so với khoá hiện hành |
| Giải mã bằng `K0` phong bì đã gửi trước đó | Không cứu được: ai có bản mã + khoá là đọc được | Phong bì trên máy chủ bị xoá theo hạn; từ lúc đổi, niêm phong cho khoá mới |
| Mất khoá (không lộ) | Không có chữ ký khoá cũ nên không đổi được | Cấp lại như hiện nay. Đổi khoá không thay thế sao lưu 12 từ |

Quan hệ với `trust_window`: đổi khoá chặn tương lai, cửa sổ xử lý quá khứ. Đơn vị đổi khoá giữ nguyên địa chỉ nên không cần `link_successor`;
liên kết kế nhiệm chỉ còn dùng khi phải lập địa chỉ mới.

`rotate_key` đòi DID đang hoạt động: DID bị quản trị viên khoá thì không đổi khoá qua hệ thống được. Root của gói production không có DID nên phải đăng ký DID
trước khi dùng (hoặc đổi sang đa chữ ký, xem `VAN-HANH-DA-CHU-KY.md`).

## 3. Khoá hợp lệ theo thời gian

1. Chưa có lịch sử và khoá xác thực trên chuỗi = địa chỉ: khoá duy nhất là khoá suy ra địa chỉ, `sha3_256(khoá ‖ 0x00)`. Hợp lệ mọi thời điểm.
2. Có lịch sử: mỗi khoá hợp lệ trong `[from, to]` của nó (`from = 0`: từ đầu; `to = 0`: đang dùng). Hai đầu đều tính vì giao dịch neo và giao
   dịch đổi khoá có thể cùng một giây. `get_key_at` trả đúng một khoá nên dùng `[from, to)`.
3. Khoá đã dùng không quay lại được, kể cả với chính địa chỉ đó; khoá mới không được là khoá (hiện tại, đã thôi dùng, hay khoá gốc có DID) của
   địa chỉ khác. Tối đa 32 khoảng, tức 31 lần đổi.
4. Giới hạn biết trước: đổi ra ngoài rồi quay về khoá gốc trước khi module ghi lần đầu thì module không thấy được. Hệ quả chỉ là văn bằng
   ký bằng khoá ở giữa không xác minh được, không có văn bằng giả nào được nhận.

### Đổi khoá ngoài module

Chủ tài khoản luôn gọi thẳng framework được, module không chặn nổi. Khi đó khoá trên chuỗi khác lịch sử (`state = 2`). Module không biết
thời điểm nên không khẳng định: mọi khoảng liên quan có `exact = false`, và lần `rotate_key` sau ghi cả khoá cũ lẫn khoá xen giữa dạng không chắc chắn.

| Việc cần kiểm | Dữ liệu | Quy tắc của bộ xác minh |
|---|---|---|
| Chữ ký đơn vị cấp trên văn bằng | `check_key_at(đơn vị, khoá, lúc neo)` | 1: đạt. 2: đạt kèm cảnh báo "đơn vị đổi khoá ngoài hệ thống". 0: KHÔNG đạt. Không đọc được chuỗi: chưa kiểm được |
| Chữ ký người trình bày, đăng nhập, người nhận khi niêm phong, chữ ký đơn vị trên tài liệu dải bit | `auth_key` của `get_current_key` | `sha3_256(khoá ‖ 0x00)` phải bằng `auth_key`. Không dùng lịch sử, không dùng trạng thái 2 |
| Chứng thư uỷ quyền (`approvedBy`) | `check_key_at(người phê duyệt, khoá, approvedAt theo chuỗi)` | như chữ ký đơn vị cấp |

Vì sao trạng thái 2 được coi là đạt: chữ ký chỉ được xét khi gốc Merkle chứa băm nội dung ĐÃ do đúng địa chỉ đó neo, mà giao dịch neo
được chuỗi xác thực bằng khoá lúc ấy. Kẻ chỉ có khoá cũ ký được nội dung mới nhưng không neo được. Với chữ ký không có mốc trên chuỗi thì lập luận
này không đúng, nên phải dùng khoá hiện hành.

Gói chưa có module (production): hàm gộp báo thiếu (`isFunctionMissing`) thì quay về quy tắc cũ "địa chỉ suy từ khoá". Lỗi khác không quay về.

## 4. Giao diện hợp đồng

```move
// key_history
public entry fun rotate_key(owner: &signer, old_public_key: vector<u8>, new_public_key: vector<u8>,
                            proof_by_old: vector<u8>, proof_by_new: vector<u8>)
#[view] public fun get_key_history(owner: address): vector<KeyPeriod>            // [] = chưa có lịch sử
#[view] public fun get_current_key(owner: address): (u8, vector<u8>, vector<u8>) // (state 0 gốc|1 khớp|2 lệch, khoá, khoá xác thực)
#[view] public fun get_key_at(owner: address, t: u64): (bool, u8, vector<u8>)    // (có lịch sử, 0|1|2, khoá)
#[view] public fun check_key_at(owner: address, public_key: vector<u8>, t: u64): u8  // 0 không | 1 có | 2 không chắc
#[view] public fun find_owner_by_key(public_key: vector<u8>): (bool, address, bool)  // (có trong lịch sử, địa chỉ, đang dùng)
struct KeyPeriod { public_key: vector<u8>, from: u64, to: u64, exact: bool }
#[event] struct KeyRotatedEvent { owner, old_public_key, new_public_key, drifted: bool, at }
// verifier_view: thay get_verify_bundle, vẫn 1 lời gọi mỗi lô
#[view] public fun get_verify_bundle_with_keys(issuer: address, holder: address, root: vector<u8>, issuer_public_key: vector<u8>)
    : VerifyBundleWithKeys { bundle: VerifyBundle, issuer_key_status: u8, holder_auth_key: vector<u8> }
// did_registry
#[view] public fun has_did(owner: address): bool                                 // mọi trạng thái
```

| Mã | Ý nghĩa |
|---|---|
| 2020 | Khoá công khai không đúng 32 byte |
| 2021 | Khoá mới đã hoặc đang là khoá của chính địa chỉ này |
| 2022 | Khoá mới là khoá của địa chỉ khác |
| 2023 | Hết 32 khoảng khoá |
| 2024 | Khoá trên chuỗi sau khi đổi khác khoá mới (phòng thủ) |
| 2003 | DID không hoạt động |
| `0x1::account` 0x40007 / 0x10008 | Khoá cũ không phải khoá hiện hành / chữ ký chứng minh sai |

Nâng cấp tương thích: chỉ thêm module, struct, hàm và mã lỗi. Resource `KeyHistories` tạo ở `init_module` như `trust_window`. Trước khi resource có, mọi
view trả "chưa có lịch sử".

## 5. Bản đồ nơi giả định "địa chỉ = suy ra từ khoá", và đề xuất sửa

Đường dẫn tính từ `vnu-trust/`. Số dòng theo `ebd377b`.

### Dịch vụ (`backend-go/internal/`)

| Nơi | Giả định | Đề xuất | Rủi ro |
|---|---|---|---|
| `handlers/auth.go:61-102` `AuthVerify` | Kiểm chữ ký bằng `entities.public_key_hex` lưu lúc ghi danh | Nhận thêm `publicKeyHex` (tuỳ chọn). Kiểm chữ ký bằng khoá gửi lên (CPU) rồi mới hỏi chuỗi: khoá xác thực phải khớp. Khớp thì cập nhật `public_key_hex`. Áp cho MỌI lần đăng nhập, nếu không khoá lộ vẫn vào được. Chuỗi không trả lời: từ chối, không nhận tạm | Cao |
| `handlers/auth.go:225-230` `RegisterEntity` | `DeriveAddress(pub) == address` | Đúng thì nhận như cũ; sai thì chỉ nhận khi khoá xác thực trên chuỗi của `address` = khoá suy từ `pub` | Cao |
| `auth/jwt.go`, `config.go:143` (8 giờ) | Phiên gắn địa chỉ, sống tiếp sau khi đổi khoá | Thêm dấu vết khoá vào JWT, so với `public_key_hex` (tuyến có vai trò đã đọc CSDL ở `router.go:24-30`, tuyến chỉ cần đăng nhập thì chưa). Mọi ghi quan trọng vẫn cần giao dịch trên chuỗi nên phần lộ chỉ là đọc | Vừa |
| `handlers/did.go:137` + `did_update.go:102-168` `validateNewDIDDoc` | Khoá trong tài liệu = `public_key_hex` | Không sửa: cột đã là khoá hiện hành sau khi đăng nhập | Thấp |
| `handlers/did_update.go:181-226`, `:344` `sameVerificationMethods` | Cấm đổi khoá `#key-1` | Cho phép khi khoá mới = khoá hiện hành trên chuỗi; các trường khác vẫn cấm đổi | Vừa |
| `handlers/verify.go:105`, `:164-177` `bindingProblem` | Một khoá duy nhất cho mỗi đơn vị, cả văn bằng cũ | Lấy lịch sử khoá của đơn vị (một lần mỗi đơn vị, cạnh `issuerEntity` `:482-493`), chọn khoá phủ thời điểm neo | Cao |
| `handlers/verify.go:322-343` | Khoá người trình bày từ CSDL | Giữ `public_key_hex`, thêm đối chiếu khoá xác thực trên chuỗi | Vừa |
| `auth/crypto.go:42` `DeriveAddress` | Công thức địa chỉ | Giữ; chính là công thức khoá xác thực | Không |
| `chain/*.go` | Kiểm người gửi giao dịch theo địa chỉ | Không sửa; thêm `GetCurrentKey`, `GetKeyHistory`, đăng ký `EntryRotateKey` cho `abi-check` | Thấp |
| `db/schema.sql:24-29` | Chú thích "khoá để xác minh chữ ký" | Không đổi cột. Không sửa chú thích (đổi `schema.sql` chặn deploy) | Không |

### Giao diện (`frontend/src/`)

| Nơi | Giả định | Đề xuất | Rủi ro |
|---|---|---|---|
| `lib/wallet.ts:58-64` `keyPairFromPrivate` | Địa chỉ luôn suy từ khoá riêng | Thêm tham số địa chỉ; hàm suy địa chỉ chỉ dùng khi tạo ví mới | Cao |
| `lib/wallet.ts:292` `unlockWallet` | Địa chỉ khác khoá là tệp hỏng | Chỉ kiểm khoá công khai khớp khoá riêng. Địa chỉ ↔ khoá do chuỗi quyết định lúc đăng nhập | Cao |
| `lib/wallet.ts:71-85` `StoredKeystore` | Một khoá mỗi ví | Thêm `retired[]` (khoá cũ, mã hoá cùng mật khẩu) và `next` (khoá mới đã ghi trước khi gửi giao dịch). Tệp sao lưu cũ không có hai trường vẫn đọc được | Cao |
| `lib/wallet.ts:318-326` `buildImported`, `:360-395` `restoreFromMnemonic`, `:397` `previewFromMnemonic` | 12 từ → địa chỉ suy ra | Hỏi `find_owner_by_key`: có trong lịch sử thì dùng địa chỉ đó; `is_current = false` thì báo "khoá này đã được thay, cần 12 từ mới". Không có thì hỏi thêm `originating_address` của framework (đổi ngoài module) | Cao |
| `pages/Wallet.tsx:361-372`, `:442-514` | Như trên, rồi `ensureRegistered` | Dùng địa chỉ đã tra; không tự đăng ký tài khoản cho địa chỉ suy ra khi khoá thuộc địa chỉ khác | Cao |
| `pages/Account.tsx:317` | Kiểm 12 từ bằng so địa chỉ | So khoá công khai với khoá của ví đang mở | Thấp |
| `lib/session.ts:82-110` | Lưu một khoá riêng | Mang theo khoá cũ để giải mã; vẫn so khoá công khai với khoá riêng như hiện nay | Vừa |
| `hooks/useWallet.tsx:78` | Xoá một khoá riêng khỏi bộ nhớ khi khoá ví | Xoá cả khoá cũ | Vừa |
| `lib/auth.ts:36-70` `login` | Máy chủ biết sẵn khoá | Gửi `publicKeyHex` | Vừa |
| `lib/verify.ts:612-631` người trình bày | `addressFromPublicKeyHex == địa chỉ trong DID` | So với `holder_auth_key`; chuỗi không trả lời thì phép này là "chưa kiểm được" | Cao |
| `lib/verify.ts:728-746` đơn vị cấp | Như trên | Theo `issuer_key_status` (mục 3). Phép "địa chỉ trong bằng chứng = địa chỉ trong DID" giữ nguyên | Cao |
| `lib/verify.ts:571-591` `primeBundle` | Gói gọn không có khoá | Gọi `get_verify_bundle_with_keys`, thiếu hàm thì về `get_verify_bundle`. Số lời gọi không tăng; khoá đơn vị vào khoá đệm | Vừa |
| `lib/verify.ts:523-533`, `lib/didProfile.ts:292-335` `approvalVcProblem` | Địa chỉ suy từ khoá = `approvedBy` | Đúng thì đạt như cũ khi người phê duyệt chưa từng đổi khoá; còn lại hỏi `check_key_at` tại `approvedAt` trên chuỗi | Vừa |
| `lib/verify.ts:60-90` `presentationPayload`, `pages/Holder.tsx:38-42`, `components/PendingCredentials.tsx:31-34` | Danh bạ trả đúng khoá đã ký văn bằng | Sau khi đơn vị đổi khoá, danh bạ trả khoá MỚI. Phải chọn khoá phủ `anchoredAt` từ `get_key_history` (một lời gọi mỗi đơn vị) | Cao |
| `lib/vcStore.ts:50-61` `sealCredential` | Khoá danh bạ phải dẫn ra địa chỉ người nhận | Khoá danh bạ phải khớp `auth_key` hiện hành. Không đọc được chuỗi hoặc lệch thì không niêm phong (gửi cho khoá lộ là rò nội dung) | Cao |
| `lib/vcCrypto.ts:160-172`, `:180-206`, `:212-239` | Một khoá riêng để mở phong bì | Nhận danh sách khoá (hiện hành trước, rồi khoá cũ). Mục đơn vị cấp có `kid` = địa chỉ nên phải thử từng khoá tới khi GCM mở được | Cao |
| `lib/inbox.ts:129-190` `syncInbox`, `reackAll` | Một khoá tính thẻ mù | Tính thẻ theo từng khoá còn giữ. Chi phí quét nhân theo số khoá (một phép X25519 mỗi mục mỗi khoá); truy vấn gửi đi không đổi nên không lộ thêm | Vừa |
| `lib/vault.ts:150-176` `openVault` | Khoá két dẫn từ khoá riêng | Đổi khoá thì mã hoá lại mọi hàng bằng khoá mới; hàng chưa kịp chuyển vẫn mở bằng khoá cũ | Cao |
| `lib/vault.ts:251-283` sao lưu `.vnuvault` | Như trên | Tệp mới kèm khoá cũ (nằm trong phần đã mã hoá). Nhập tệp cũ thử cả khoá cũ | Cao |
| `lib/recoverIssued.ts:38` | Một khoá | Theo `vcCrypto` | Thấp |
| `components/DidCard.tsx:48`, `:108-130`, `lib/didProfile.ts:341-356` `didUpdateGuards` | Khoá trong tài liệu DID = khoá ví | Thêm nhánh "vừa đổi khoá": cho thay `#key-1` khi khoá ví = khoá hiện hành trên chuỗi | Vừa |
| `lib/chain.ts:449-490` | Người gửi = địa chỉ, khoá riêng bất kỳ | Không sửa. Dịch `INVALID_AUTH_KEY` thành "khoá của ví này đã được thay" | Thấp |
| `lib/chain.ts:577`, `:598-600`, `:604` | Danh sách module và mã lỗi | Thêm `key_history` và 2020-2024 | Thấp |
| `lib/backup.ts:18` | Trạng thái sao lưu theo địa chỉ | Đổi khoá thì xoá trạng thái cũ: 12 từ và tệp sao lưu cũ hết tác dụng | Vừa |

Nơi đúng sẵn, không sửa: `dataIntegrity.ts` (nhận khoá từ bên gọi), `approvalVc.ts` (`did:key` tự mang khoá), dải bit trạng thái, gốc Merkle, hoa văn.

Công cụ kiểm thử phải có trạng thái khoá xác thực: `tests/fakes/fake-chain-v3-http.mjs` và các fullnode giả trong `frontend/tests/support/`, `tests/api/`.

### Tính năng cùng đợt

- A (yêu cầu xác minh): chữ ký của bên xác minh trên yêu cầu phải so với khoá hiện hành của `aud`.
- D (tài liệu dải bit có chữ ký): khoá hiện hành lúc đọc. Đơn vị đổi khoá thì tài liệu cũ hết giá trị, phải ký lại; dịch vụ rơi về bản không ký.
- B: không ảnh hưởng.

## 6. Dữ liệu cũ phải còn dùng được

| Dữ liệu | Vì sao còn dùng được |
|---|---|
| Văn bằng đơn vị đã cấp trước khi đơn vị đổi khoá | Khoá cũ phủ thời điểm neo (`check_key_at` = 1) |
| Văn bằng của người học đổi khoá | Chủ thể là DID, không đổi; người học ký bản trình bày bằng khoá mới |
| Liên kết chia sẻ tạo trước khi người học đổi khoá | KHÔNG: người trình bày xét theo khoá hiện hành, nếu không khoá lộ vẫn giả mạo được. Giao diện phải báo tạo lại liên kết |
| Phong bì trong hộp thư niêm phong cho khoá cũ | Ví còn giữ khoá cũ để giải mã |
| Phong bì trong két | Như trên, và tệp sao lưu mới mang theo khoá cũ |
| Máy mới chỉ có 12 từ MỚI, không có tệp sao lưu | Phong bì cho khoá cũ KHÔNG mở được. 12 từ mới không dẫn ra khoá cũ. Vì vậy quy trình đổi khoá phải đồng bộ hộp thư trước và bắt tải tệp sao lưu sau khi đổi |

## 7. Thứ tự đề xuất cho chặng C2

Ghép A, B, D trước (kế hoạch đã định), vì chúng cũng kiểm chữ ký.

1. **Nền**: hàm đọc khoá ở Go và giao diện; mã lỗi; vector thông điệp chứng minh dùng chung (`frontend/tests/fixtures/`); fullnode giả có khoá xác thực.
2. **Bộ xác minh**: người trình bày, đơn vị cấp, chứng thư, chọn khoá khi dựng bản trình bày; Go `bindingProblem`. Ca bắt buộc: văn bằng trước/sau khi đổi,
   khoá cũ ký sau khi đổi, đổi ngoài module, gói chưa có hàm, chuỗi im lặng, số lời gọi không tăng.
3. **Đăng nhập, ghi danh**: khoá hiện hành theo chuỗi; khoá cũ bị từ chối; phiên cũ hết hiệu lực.
4. **Niêm phong và giải mã nhiều khoá**: `vcCrypto`, hộp thư, két, sao lưu.
5. **Ví và màn hình đổi khoá**: đồng bộ hộp thư → tạo 12 từ mới và xác nhận đã chép → ghi khoá mới vào `next` (chưa xoá khoá cũ) → gửi giao dịch →
   đối chiếu khoá trên chuỗi → chuyển `next` thành khoá chính → mã hoá lại két → đăng nhập lại → cập nhật tài liệu DID → bắt tải tệp sao lưu. Đứt giữa chừng thì lần mở ví sau
   hỏi chuỗi xem khoá nào hiện hành rồi đi tiếp. Đây là bước dễ làm mất tài khoản nhất.
6. **Khôi phục** từ 12 từ mới, 12 từ cũ, tệp sao lưu; rồi E2E trên chuỗi giả và `scripts/localnet.sh`.

Bước 2 và 3 phải phát hành cùng hoặc trước bước 5: đổi khoá khi bộ xác minh chưa biết đọc lịch sử sẽ làm văn bằng hợp lệ bị báo sai.

Việc cần Supervisor quyết:

- Đổi khoá và cập nhật tài liệu DID đang là hai giao dịch. Gộp vào một (`rotate_key` nhận thêm CID, băm, phiên bản) thì không có khoảng tài liệu DID ghi khoá cũ,
  nhưng phải thêm một hàm vào. Bộ xác minh không lấy khoá từ tài liệu DID (trừ chứng thư dạng `#key-1`) nên đề xuất giữ hai giao dịch.
- Trạng thái 2 (đổi ngoài module) coi là đạt kèm cảnh báo, hay coi là không đạt.

## 8. Chặng C2, phần dịch vụ, ví và phiên (đã làm)

Supervisor đã quyết hai việc ở cuối mục 7: giữ hai giao dịch; trạng thái 2 là đạt kèm cảnh báo, chỉ cho chữ ký có mốc neo.

### Ví trên máy (`frontend/src/lib/wallet.ts`, `keyRotation.ts`)

Bản ghi ví thêm ba trường, đều không bắt buộc nên tệp sao lưu cũ vẫn đọc được: `rotated` (địa chỉ không suy ra từ khoá chính), `next` (khoá mới
chưa xong, kèm 12 từ, đều mã hoá bằng mật khẩu ví; `sentUntil` = hạn của giao dịch đã hoặc sắp gửi), `retired[]` (khoá cũ, chỉ để giải mã).

Quy tắc:

1. Khoá mới ghi xuống đĩa (`durability: "strict"`), đọc lại và giải mã được rồi mới đưa 12 từ cho người dùng.
2. `sentUntil` ghi TRƯỚC khi gửi và chính là hạn ghi trong giao dịch, nên biết chắc lúc nào giao dịch không thể vào khối nữa.
3. Khoá nào đang dùng luôn hỏi chuỗi (`/accounts/<địa chỉ>`), không suy từ việc giao dịch báo lỗi hay hết giờ chờ.
4. Không bước nào xoá khoá cũ. `next` chỉ bị bỏ khi người dùng huỷ, sau khi giờ chuỗi vượt hạn giao dịch 60 giây và chuỗi vẫn dùng khoá cũ.
5. Mọi lần sửa bản ghi là một giao dịch IndexedDB đọc rồi ghi, nên hai thẻ không đè nhau.
6. Giao dịch chỉ gửi cho đúng khoá của 12 từ người dùng vừa xác nhận (`executeRotation` nhận khoá công khai đó).

| Đứt ở đâu | Lần mở sau | Ca (`frontend/tests/key-rotation-check.ts`) |
|---|---|---|
| Ghi khoá mới xuống máy hỏng, hoặc đọc lại không được | Không đưa 12 từ / không gửi; khoá cũ | C2, C3 |
| Đóng tab sau khi sinh khoá, chưa gửi | Khoá cũ, kể cả khi mất mạng; làm tiếp với đúng 12 từ đã chép | C1, C1b, C1c |
| Đóng tab sau khi ghi dấu, trước khi gửi | Khoá cũ; làm tiếp được | C4, C4b |
| Mất mạng lúc gửi | Khoá cũ; gửi lại được | C5 |
| Giao dịch vào khối, đóng tab trước khi nhận trả lời | Tự hoàn tất sang khoá mới | C6 |
| Giao dịch vào khối, mất phản hồi | Hoàn tất ngay tại chỗ | C7 |
| Quá hạn chờ, giao dịch vào khối sau | Lúc đầu khoá cũ; khi đã vào thì khoá mới, phiên F5 cũ bị bỏ | C8, C8b, C8c |
| Giao dịch thất bại trên chuỗi | Khoá cũ, nói rõ lý do | C9 |
| Hết gas | Khoá cũ, khoá mới còn giữ | C10 |
| Chuỗi đã áp, không hỏi lại được | Không mở bừa; có mạng thì hoàn tất | C11, C11b, C11c |
| Chuỗi đã áp, ghi xuống máy hỏng hoặc đóng tab trước khi chuyển khoá | Khoá mới | C12, C13, C13b |
| Đổi xong, chưa đăng nhập lại được | Khoá ví; mở lại là đăng nhập bằng khoá mới | C14, C14b |
| Hai thẻ cùng đổi; một thẻ huỷ rồi làm lại | Chỉ một khoá mới; không đổi sang khoá chưa chép | D1 tới D6 |
| Huỷ khi giao dịch còn hạn, hoặc chuỗi đã áp | Không cho huỷ | E1 tới E4 |
| Nạp tệp sao lưu cũ, tệp chụp giữa chừng, tệp mang khoá dở khác | Không đè khoá đang có | F7, F9, F10 |
| Quên mật khẩu giữa chừng | Đặt lại bằng 12 từ; khoá dở còn nguyên, phải huỷ rồi làm lại | F12, F12b |

Khôi phục từ 12 từ hay khoá riêng hỏi `find_owner_by_key`, khoá chưa có trong lịch sử thì hỏi thêm `originating_address`. Khoá đã bị thay: từ chối và nói
rõ. Chuỗi im lặng: chỉ khôi phục khi dịch vụ đang ghi đúng khoá đó cho địa chỉ suy ra từ nó, còn lại báo thử lại, không tự lập tài khoản.

Phiên giữ qua F5 bọc cả khoá cũ trong phần mã hoá; không dùng lại phiên khi khoá chính trên máy đã đổi.

Chi phí với tài khoản chưa đổi khoá: mở ví và F5 không thêm lời gọi chuỗi nào (G2); đăng nhập vẫn 3 lời gọi (A3 ở `tests/api/key-rotation.mjs`);
khôi phục thêm 2 lời gọi, gói chưa có module thì 1 (G4, G5).

### Khoảng hở đã biết: chuỗi im lặng ngay sau khi đổi khoá

`confirmLoginKey` hỏi chuỗi ở mọi lần đăng nhập. Khi không đọc được chuỗi, khoá đã ghi danh trong chỉ mục vẫn được vào, nếu không thì mỗi lần fullnode sập
là cả hệ thống không đăng nhập được. Hệ quả: từ lúc đổi khoá tới lần đăng nhập ĐẦU TIÊN bằng khoá mới, chỉ mục còn ghi khoá cũ, nên

- chuỗi sập thì khoá cũ đăng nhập được (C4);
- phiên mở bằng khoá cũ trước đó vẫn sống, kể cả khi chuỗi bình thường.

Phần lộ chỉ là ĐỌC và những tuyến không cần giao dịch (chia sẻ, hộp thư của địa chỉ đó); mọi ghi có tham chiếu chuỗi đều cần giao dịch ký bằng khoá mới.

Cách đóng: ví đăng nhập ngay trong `executeRotation` (B7). Lần đó ghi khoá mới vào chỉ mục, cắt mọi phiên của khoá cũ và từ đó khoá cũ bị từ chối cả khi
chuỗi sập (C5, C6). Không đăng nhập được thì ví tự khoá và nhắc mở lại. Cột `public_key_hex` đổi ngay cả khi người dùng đổi khoá ngoài hệ thống rồi đăng nhập.

Dịch vụ nhớ "gói chưa có module" 10 phút. Sau khi nâng cấp gói phải khởi động lại dịch vụ, hoặc chờ 10 phút rồi mới đổi khoá.

## 9. Chặng C2, bộ xác minh và giải mã nhiều khoá (đã làm)

### Bộ xác minh trong trình duyệt

Một lời gọi gộp `get_verify_bundle_with_keys` thay `get_verify_bundle`, số lời gọi không tăng (A2, B4). Thiếu hàm thì về `get_verify_bundle`; thiếu cả
module thì bỏ qua cả hai, nên gói production cũng không tốn thêm lời gọi (F2).

| Chữ ký | Khoá được chấp nhận | Chuỗi không trả lời |
|---|---|---|
| Đơn vị cấp | `issuer_key_status` tại lúc neo: 1 đạt, 2 đạt kèm phép tham khảo "Thời điểm dùng khoá của đơn vị cấp được ghi nhận", 0 không đạt | Chưa kiểm được |
| Người trình bày | Khoá hiện hành (`holder_auth_key`). Khoá cũ: không đạt, báo tạo lại bản trình bày | Chưa kiểm được |
| Trả lời yêu cầu xác minh | Như người trình bày | Chưa kiểm được, không kết luận là trả lời sai |
| Chứng thư phê duyệt | Khoá suy ra địa chỉ người phê duyệt, hoặc khoá họ từng dùng theo `get_key_history` | Chưa kiểm được (phép tham khảo) |

- Khoá người trình bày lấy từ bằng chứng ĐẦU TIÊN hỏi được, không phải `evidence[0]`: nếu không, cố ý làm hỏng bằng chứng đầu là khoá cũ lọt qua (C1b).
  Không bằng chứng nào hỏi được (vd. gốc viết `0X…`) thì khoá hiện hành là "chưa kiểm được", không rơi về quy tắc cũ (C1c).
- Chứng thư phê duyệt không xét thời điểm (khác mục 3): băm của chứng thư do chính địa chỉ người phê duyệt neo, nên chuỗi đã kiểm khoá lúc phê duyệt.
  Chỉ hỏi lịch sử khi khoá ký không suy ra địa chỉ của họ.
- Dựng bản trình bày: ví lấy khoá danh bạ, đơn vị đã đổi khoá thì thêm các khoá cũ theo chuỗi (một lời gọi mỗi đơn vị), rồi chọn khoá khớp chữ ký của
  từng văn bằng. Không đọc được lịch sử thì báo lỗi, không dựng bản sai khoá.

### Dịch vụ (`verify.go`, chỉ để tham khảo)

Đơn vị đã đổi khoá (khoá trong chỉ mục không suy ra địa chỉ): `GetKeyHistory` một lần mỗi đơn vị, chọn khoá theo đúng các nhánh
của `check_key_at` (phủ lúc neo; khoá gốc trước mốc đầu tiên; khoá hiện hành mà lịch sử chưa biết, chỉ khi đó mới hỏi thêm `get_current_key`). Người trình bày: thêm
`get_current_key`, tức một lời gọi mỗi lượt `/verify` ở gói có module.

### Niêm phong và mở

- Niêm phong cho người nhận đòi khoá danh bạ là khoá hiện hành trên chuỗi; lệch hoặc không đọc được thì không niêm phong. Vẫn hai lời gọi mỗi
  người nhận như trước khi có đổi khoá, ở mọi gói (`recipient.ts`): bản ghi DID (chuỗi DID và trạng thái) và khoá của tài khoản, đều thử lại khi nút bận. Gói gọn
  không giúp được ở đây: nó không trả chuỗi DID, và ở gói chưa có hàm thì thành ba (G7, G8).
- Mở phong bì, quét hộp thư, khôi phục của đơn vị cấp thử lần lượt khoá đang dùng rồi các khoá cũ. Lời gọi gửi tới dịch vụ không đổi.
- Két **niêm phong lại** cho khoá mới, khác đề xuất ban đầu ở mục 5 (tệp sao lưu mang theo khoá cũ). `rekey()` chạy nền sau mỗi lần mở ví còn khoá cũ, chuyển cả khoá
  của hàng lẫn phong bì bên trong; `put` cũng chuyển ngay phong bì về sau. Xuất tệp sao lưu chờ `rekey()` xong, gồm cả ngăn chờ; không chuyển được thì báo lỗi, không
  xuất tệp thiếu ruột (H21-H24). Đổi khoá lần hai giữ nguyên thẻ hộp thư gốc (H25). Nhờ vậy két và tệp sao lưu két mới chỉ cần khoá mới: máy mới có 12 từ mới và tệp
  `.vnuvault` là đọc được hết (H7), và không khoá riêng cũ nào nằm trong tệp sao lưu két. Thẻ và bí mật xác nhận của phong bì gốc giữ kèm trong bản ghi vì máy chủ
  chỉ biết thẻ đó (H12, H13). Đứt giữa chừng thì lần sau làm tiếp, hàng chưa chuyển vẫn mở bằng khoá cũ (H3).
- Giới hạn: hàng trong ngăn chờ nhận về SAU khi đổi khoá mà niêm phong cho khoá cũ thì chỉ được chuyển khi nhận hoặc ở lần mở ví sau.

Ca kiểm: `frontend/tests/verify-key-rotation-check.ts` (mọi văn bằng, chứng thư, lần đổi khoá là giao dịch trên fullnode giả có trạng thái).

## 10. Chặng C2, màn hình, khôi phục và yêu cầu xác minh (đã làm)

### Màn hình (`components/KeyRotation.tsx`, trang Tài khoản)

Hiện khi gói có `key_history`; chỉ ẩn khi fullnode báo thiếu hàm. Không hỏi được chuỗi thì báo và cho thử lại; lần đổi dở đọc từ máy nên vẫn hiện (K9). Thứ tự: nhận hết văn bằng đang chờ, mật khẩu, 12 từ mới và nhập lại ba từ, kiểm phí, gửi, đăng nhập lại. Lần đổi dở
thì nút thành "Làm tiếp" (đúng 12 từ lần trước) và có nút huỷ.

Việc còn lại sau khi đổi được nối tiếp từ trạng thái thật, không từ việc trang còn mở:

| Việc | Nhận ra bằng | Đứt thì |
|---|---|---|
| Chuyển khoá trên máy | Khoá dở trong bản ghi ví + khoá xác thực trên chuỗi | Mở ví lại là hoàn tất (E2E K5) |
| Dịch vụ ghi khoá mới (`entities.public_key_hex`) | Mọi lần đăng nhập | Ví tự khoá và nhắc mở lại |
| Ghi khoá mới vào tài liệu DID | Khoá trong tài liệu khác khoá ví (`DidCard`) | Vẫn nhắc sau F5 (K2); ví và văn bằng vẫn dùng được |
| Ký lại danh sách trạng thái (đơn vị cấp) | Bản ký không còn kiểm được bằng khoá hiện hành | Dịch vụ phát bản không ký (K4c) |
| Sao lưu lại, tạo lại liên kết chia sẻ | Lời nhắc giữ trên máy tới khi người dùng ẩn | |

Tài liệu DID chỉ được ghi đè khoá khi chuỗi xác nhận khoá ví là khoá hiện hành (`didUpdateGuards`).

### Khoá cũ trên máy khác

12 từ mới không dẫn ra khoá cũ. Mục "Khoá cũ để mở văn bằng trước khi đổi khoá" nhận 12 từ cũ (hỏi chuỗi khoá đó từng thuộc ví), hoặc mật khẩu trước nếu máy còn khoá cũ
mã hoá bằng mật khẩu đã đặt lại. Thêm khoá xong thì quét lại hộp thư từ đầu. Khoá này chỉ để đọc.
Vì vậy giao diện dặn giữ 12 từ cũ tới khi đã tải tệp sao lưu văn bằng mới và chuyển xong các thiết bị khác (K9a).

### Yêu cầu xác minh

- Chữ ký yêu cầu so với khoá hiện hành của bên hỏi. `lookupAsker` lấy khoá, DID và quyền trong MỘT lời gọi gộp (trước là ba). Chuỗi im lặng thì LUÔN "chưa kiểm
  được": chưa cho gửi, có nút Kiểm lại, không nói là giả. Khoá suy ra đúng địa chỉ không đủ để cho qua, vì khoá gốc đã lộ và đã bị thay vẫn suy ra địa chỉ đó.
  Gói chưa có đổi khoá (fullnode báo thiếu hàm): quy tắc cũ, địa chỉ suy từ khoá.
- Yêu cầu đang chờ dẫn khoá tạm từ khoá ví, và người học sẽ từ chối yêu cầu ký bằng khoá cũ, nên đổi khoá thì HUỶ: báo trước khi đổi, và nhắc tạo lại sau khi đổi (K6).

### Riêng tư

Tra khoá danh bạ của đơn vị cấp (xem văn bằng chờ nhận, chia sẻ, trả lời) và của người nhận (niêm phong) không kèm phiên đăng nhập: `directoryKey` ở `vcStore.ts`.

### Vận hành

Dịch vụ nhớ "gói chưa có module" 10 phút: nâng cấp gói xong phải khởi động lại dịch vụ. Triển khai dịch vụ trước giao diện: giao diện mới gửi `publicKeyHex` khi đăng nhập, dịch vụ cũ từ
chối trường lạ.

E2E: `PHASES=dk ./tests/e2e-ui/run.sh`. Nút thật trên máy: `scripts/localnet.sh check-rotation`, `check-wallet`.
