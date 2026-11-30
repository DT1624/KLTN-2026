# VNU-Trust

Hệ thống **danh tính tự chủ (SSI)** và **văn bằng khả kiểm** của ĐHQGHN theo chuẩn W3C DID / Verifiable
Credentials, chạy trên Movement testnet. Sản phẩm của khoá luận tốt nghiệp.

## Kiến trúc

| Lớp | Thành phần | Giữ gì |
|---|---|---|
| Neo niềm tin (chuỗi) | `contracts-v2/`: `did_registry`, `authority`, `vc_anchor`, `status_list` | Định danh, thẩm quyền, **gốc Merkle của từng lô** văn bằng, **dải bit trạng thái** (kiểu W3C Bitstring Status List). Không có người nhận, nội dung hay băm từng văn bằng |
| Dịch vụ | `backend-go/` (chính, :4001), `backend/` TypeScript (:4000), Postgres | Chỉ mục, **hộp thư mù** (phong bì mã hoá theo thẻ, xoá sau khi nhận), kho chia sẻ có hạn, nhật ký chuỗi băm. Không giữ khoá, không đọc được nội dung, không biết người nhận |
| Biên (trình duyệt) | `frontend/` React (:5173) | Ví phi lưu ký, **két văn bằng** mã hoá, tự ký giao dịch, **bộ xác minh** chạy ngay trên máy bên xác minh |

Hai backend cài đặt cùng một API trên cùng lược đồ `db/schema.sql`; khoá luận và bản triển khai dùng bản Go.
`archive/contracts-v1/` là gói v1 cũ (mỗi văn bằng một bản ghi), chỉ giữ để tham chiếu; gói đang dùng là `contracts-v2/`.

## Luồng chính

1. Mọi thực thể tạo ví trong trình duyệt và tự ký `register_did`.
2. Gốc/quản trị viên phê duyệt đơn vị cấp (phạm vi bằng mặt nạ bit, thời hạn, uỷ quyền tối đa hai cấp).
3. Đơn vị cấp ký các văn bằng, dựng cây Merkle, ký `anchor_batch` (1–256 văn bằng một giao dịch), gửi phong bì
   mã hoá cho người học + chính mình vào hộp thư.
4. Ví người học quét hộp thư không cần đăng nhập, nhận ra phong bì của mình, tự kiểm, cất vào két.
5. Người học chia sẻ bản trình bày mã hoá, khoá nằm trong `#k=` của liên kết; bản mã bị xoá khi hết hạn.
6. Bên xác minh mở liên kết: trình duyệt tự kiểm chữ ký, bằng chứng Merkle, gốc và bit trạng thái với nút đầy đủ.

## Chạy

```bash
make install            # lần đầu
make up                 # Postgres + hai backend + giao diện → http://localhost:5173
make status | make down
./scripts/test.sh       # toàn bộ kiểm thử, CSDL và cổng riêng, tự dọn → dòng cuối "TẤT CẢ ĐẠT"
```

Lần đầu cần `backend-go/.env` (chép `.env.example`, `JWT_SECRET` ≥ 32 ký tự). Địa chỉ hợp đồng chỉ sửa ở
`chain.env` rồi chạy `./scripts/sync-chain-env.sh`.

## Tài liệu

| Tệp | Nội dung |
|---|---|
| [contracts-v2/README.md](contracts-v2/README.md) | Hợp đồng v2: bất biến, mã lỗi, kiểm thử |
| [docs/API.md](docs/API.md) | API của dịch vụ |
| [docs/DESIGN_HOLDER_CUSTODY.md](docs/DESIGN_HOLDER_CUSTODY.md) | Thiết kế két, hộp thư mù, chia sẻ có hạn, xác minh trong trình duyệt |
| [docs/CONTRACT_FLOWS.md](docs/CONTRACT_FLOWS.md) | Các luồng gọi hợp đồng |
| [deploy/HUONG-DAN-TRIEN-KHAI-V2.md](deploy/HUONG-DAN-TRIEN-KHAI-V2.md) | Triển khai: GitHub, xuất bản hợp đồng, Neon, Render, Vercel |
| [frontend/DESIGN.md](frontend/DESIGN.md) | Nhận diện giao diện |
