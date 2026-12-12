# Đổi khoá giữ nguyên địa chỉ và DID

Chặng C1 (đợt 12/12/2026, nhánh `f/c-doi-khoa`): khả thi, hợp đồng, test Move. Chặng C2: dịch vụ, ví, bộ xác minh.
Hợp đồng: `contracts-v2/sources/key_history.move`, `verifier_view::get_verify_bundle_with_keys`, `did_registry::has_did`.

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

Công cụ kiểm thử phải có trạng thái khoá xác thực: `tests/e2e-ui/fake-chain.mjs` và các fullnode giả trong `frontend/tests/`, `tests/api/`.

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
