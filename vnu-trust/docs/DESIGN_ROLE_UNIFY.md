# Đặc tả: một kiểu đăng ký, vai trò theo chuỗi, DID không tiền tố vai trò

> **Ghi chú 05/12/2026:** phần "Go + TS" nay chỉ còn Go (backend TS đã gỡ); các luật S1–S3 được kiểm giá trị tuyệt đối ở
> `tests/api/contract.mjs`.

> **Ghi chú v3 (23/12/2026):** vai trò hiệu lực nay tính từ MỘT lời gọi `get_identity` (đệm 5 s dùng chung với `/auth/me` và middleware); `root`
> là ví đơn chỉ khi chưa chuyển cho Hội đồng, thành viên Hội đồng không mang vai trò `root` trong chỉ mục (xem `API.md`, mục "Hội đồng").

> **ĐÃ TRIỂN KHAI 30/11/2026.** Ghi chú: khoá riêng nhập vào được lưu dạng `0x` + 64 hex (định dạng keystore sẵn có),
> sau khi chuẩn hoá từ `0x`+64 hex, 64 hex hoặc tiền tố `ed25519-priv-`.

Nguồn: yêu cầu người dùng 30/11/2026, `DECISION_LOG.md` vòng 61–62. Đặc tả này là hợp đồng chung cho
tester và fixer; Go và TS phải giống nhau từng điểm (quyết định #7).

## S1. Đăng ký `POST /entities/register` (Go + TS)

- Thân: `{address, publicKeyHex, did, label, email?}`. **Không có `role`**: gửi `role` ⇒ 400 trường lạ
  (Go `DisallowUnknownFields`, TS `.strict()`), giống mọi trường lạ khác.
- DID phải **đúng bằng** `<DID_METHOD>:<địa chỉ chuẩn hoá>` (vd `did:vnu:0x` + 64 hex thường). Dạng có đoạn giữa
  (`did:vnu:holder:0x…`), chữ hoa, địa chỉ ngắn, địa chỉ khác ⇒ 400 "DID phải đúng dạng did:vnu:<địa chỉ ví>".
- Vai trò chèn vào CSDL luôn `holder`. Bỏ nhánh kiểm chuỗi admin/issuer khi đăng ký, bỏ ca cấm `root`.
- Thứ tự kiểm: địa chỉ → khoá công khai → DID định dạng → label → email (nếu có) → địa chỉ khớp khoá → DID đúng
  `did:vnu:<addr>` → địa chỉ đã tồn tại (409) → DID đã tồn tại (409) → insert.
- `label`: cả hai bên `trim()` rồi đếm **ký tự** (rune / code point), 2..120. `email`: cả hai kiểm định dạng
  (sửa lệch hiện có: Go đếm byte, không trim, không kiểm email).

## S2. Vai trò hiệu lực (Go + TS)

`resolveRole(entity)` gọi ở `AuthVerify` (trước khi ký JWT) và `AuthMe`/`/auth/me`:

- `VERIFY_ONCHAIN=false` (offline): trả `entity.role` của CSDL, không ghi gì.
- Online: `GetRootAdmin() == addr` ⇒ `root`; ngược lại `IsActiveAdmin` ⇒ `admin`; ngược lại `IsActiveIssuer` ⇒
  `issuer`; ngược lại `holder`. (Root xét trước vì `is_active_admin(root)` = true; không kiểm DID riêng vì
  `is_active_admin/issuer` đã đòi DID hoạt động, còn root không cần DID — authority.move:491-498.)
- Khác CSDL ⇒ `UpdateEntityRole` (ghi đệm); JWT và `entity` trả về mang vai trò mới.
- Chuỗi lỗi khi đăng nhập ⇒ vẫn đăng nhập với vai trò CSDL, **không nâng, không ghi**, ghi log cảnh báo.
  Tuyến admin/issuer vẫn có `RequireOnChainRole` chặn lần hai.
- Giữ `applyAuthorityTxArgs`, `DemoteOtherRoots` (chỉ mục tức thời khi cấp quyền qua ứng dụng).
- Giá trị CSDL `verifier` cũ: online thành `holder` ở lần đăng nhập kế; giữ giá trị enum trong schema.

## S3. Quyền tuyến

- `/holder/*` (két, bản trình bày, chia sẻ…): mọi tài khoản đã đăng nhập (holder, issuer, admin, root, verifier cũ).
- `POST /verify/share/{token}/record`, `GET /verify/history`: mọi tài khoản đã đăng nhập; lịch sử chỉ của chính mình.
- Còn lại giữ nguyên.

## S4. Giao diện

- Chỉ dùng backend Go: xoá bộ chọn backend; API base = `VITE_API_GO_URL` (mặc định `/api-go`).
- Màn tạo ví: không chọn vai trò; nhãn chung "Tài khoản" thay "Người học" (khoá nội bộ vẫn `holder`).
  Thứ tự: dựng ví trong bộ nhớ → đăng ký → mới ghi IndexedDB → hiện 12 từ (lỗi đăng ký không để keystore mồ côi).
- Nhập khoá riêng: không chọn vai trò; tên hiển thị tuỳ chọn (trống ⇒ client điền `Tài khoản 0x1234…abcd`);
  khoá nhận `0x`+64 hex, 64 hex, tiền tố `ed25519-priv-` (không phân biệt hoa thường), khoảng trắng hai đầu;
  lưu khoá đã chuẩn hoá.
- Khôi phục 12 từ / nhập khoá / mở ví cho địa chỉ chưa ghi danh: có bước "Đăng ký tài khoản" (holder) rồi đăng nhập.
- Sau đăng nhập và mỗi lần `/auth/me`: ví lấy `role` **và `did`** từ máy chủ (ưu tiên máy chủ), cập nhật keystore.
- DID dựng ở client luôn `did:vnu:<địa chỉ>`.
- Trường bắt buộc có `*` đỏ (kèm chữ "bắt buộc" cho trình đọc màn hình).
- Menu: két ("Văn bằng của tôi") và "Xác minh / lịch sử" cho mọi tài khoản; issuer/admin/root thêm trang quản lý;
  "Quản trị gốc" theo `callerIsRoot`. Bỏ vai trò verifier khỏi menu theo vai trò.
- Root chưa có DID: chỉ gợi ý đăng ký DID.

## S5. IPFS

- Chế độ `pinata`: `FetchJSON` thử bảng `ipfs_objects` trước rồi mới gateway (DID ghi ở chế độ mock vẫn đọc được).
- Có test bằng máy chủ Pinata giả (pin thành công trả CIDv1 `b…`, lỗi 401/429/5xx ⇒ 502).

## S6. Dữ liệu cũ

- Đường đọc (`/did/resolve`, `/did/save`, `/lookup`, verify) vẫn nhận DID cũ có đoạn giữa.
- CSDL dev: chỉ đổi khi người dùng duyệt.

## Đường vào của root (sau thay đổi)

1. Tạo tài khoản bằng CLI (hoặc ví khác), publish gói, cập nhật `chain.env` → `sync-chain-env.sh`.
2. Giao diện → Khôi phục ví → Từ khoá riêng → dán khoá → đặt mật khẩu → Đăng ký tài khoản.
3. Đăng nhập: backend thấy `get_root_admin == địa chỉ` ⇒ vai trò `root`, hiện trang quản trị và "Quản trị gốc".
