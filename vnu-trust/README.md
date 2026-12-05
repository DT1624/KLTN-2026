# VNU-Trust

Hệ thống **danh tính tự chủ (SSI)** và **văn bằng khả kiểm** của ĐHQGHN theo chuẩn W3C DID / Verifiable
Credentials, chạy trên Movement testnet. Sản phẩm của khoá luận tốt nghiệp.

## Kiến trúc

| Lớp | Thành phần | Giữ gì |
|---|---|---|
| Neo niềm tin (chuỗi) | `contracts-v2/`: `did_registry`, `authority`, `vc_anchor`, `status_list` | Định danh, thẩm quyền, **gốc Merkle của từng lô** văn bằng, **dải bit trạng thái** (kiểu W3C Bitstring Status List). Không có người nhận, nội dung hay băm từng văn bằng |
| Dịch vụ | `backend-go/` (Go, :4001), Postgres | Chỉ mục, **hộp thư mù** (phong bì mã hoá theo thẻ, xoá sau khi nhận), kho chia sẻ có hạn, nhật ký chuỗi băm. Không giữ khoá, không đọc được nội dung, không biết người nhận |
| Biên (trình duyệt) | `frontend/` React (:5173) | Ví phi lưu ký, **két văn bằng** mã hoá, tự ký giao dịch, **bộ xác minh** chạy ngay trên máy bên xác minh |


## Thư mục

```
contracts-v2/     hợp đồng Move (sources/, tests/)
backend-go/       dịch vụ Go; *_test.go nằm cạnh mã
frontend/         giao diện React
  tests/          kiểm thư viện giao diện (ví, két, xác minh, Merkle, hộp thư…); fixtures/ dùng chung với Go
  tools/          chain-probe, view-probe (chuỗi thật, chỉ mô phỏng), eval-client (đo)
tests/            gói kiểm thử tích hợp (node_modules riêng)
  api/            kiểm API trên backend Go; lib/ dùng chung
  e2e-ui/         kiểm giao diện bằng trình duyệt thật (run.sh)
  mutation/       đột biến: contracts, backend, frontend, ui
  repo/           abi-check, deploy-check, manifest-check
  tools/          eval-load-go.mjs (bộ tạo tải của eval/v2)
scripts/          vận hành: dev, test, clean, deploy, simulate-upgrade, build-manifest, sync-*
eval/             đo hiệu năng: v2/ (số đo khoá luận), live/ (hệ thống thật), results/ (kết quả)
db/  deploy/  docs/
```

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

Lần đầu cần `backend-go/.env` và `frontend/.env` (chép `.env.example`, `JWT_SECRET` ≥ 32 ký tự). Địa chỉ hợp đồng:
production ở `chain.env` (`./scripts/sync-chain-env.sh` chỉ cập nhật các `.env.example` và kiểm `deploy/render.yaml`);
local ở `chain.local.env` (không commit), đẩy sang hai tệp `.env` bằng `make sync-env`. `make` liệt kê mọi lệnh.

## Tài liệu

| Tệp | Nội dung |
|---|---|
| [docs/API.md](docs/API.md) | API của dịch vụ |
| [docs/DESIGN_HOLDER_CUSTODY.md](docs/DESIGN_HOLDER_CUSTODY.md) | Thiết kế két, hộp thư mù, chia sẻ có hạn, xác minh trong trình duyệt |
| [docs/DESIGN_ROLE_UNIFY.md](docs/DESIGN_ROLE_UNIFY.md) | Đặc tả một kiểu đăng ký, vai trò theo chuỗi |
| [deploy/README.md](deploy/README.md) | Các tệp trong thư mục triển khai |
| [contracts-v2/README.md](contracts-v2/README.md) | Hợp đồng v2: module, hàm, luồng gọi (sơ đồ ở `contracts-v2/docs/diagrams/`) |
| [deploy/HUONG-DAN-TRIEN-KHAI-V2.md](deploy/HUONG-DAN-TRIEN-KHAI-V2.md) | Triển khai: GitHub, xuất bản hợp đồng, Neon, Render, Vercel |
| [frontend/DESIGN.md](frontend/DESIGN.md) | Nhận diện giao diện |
