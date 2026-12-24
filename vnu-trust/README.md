# VNU-Trust

Hệ thống **định danh số và văn bằng số** cho sinh viên ĐHQGHN, theo chuẩn W3C DID và Verifiable Credentials, chạy trên
blockchain Aptos (testnet). Đây là sản phẩm của khoá luận tốt nghiệp (thư mục `../KLTN_TranAnhDuong_22028334/`).

**Dùng thử:** <https://vnu-trust.vercel.app>

## Hệ thống làm gì

- **Trường** (đơn vị cấp) ký và cấp văn bằng số, nhiều văn bằng chỉ cần **một giao dịch** trên chuỗi.
- **Sinh viên** nhận văn bằng về **ví của mình** trong trình duyệt, tự giữ, tự chia sẻ bằng liên kết hoặc mã QR có hạn.
- **Nhà tuyển dụng** mở liên kết là **tự kiểm** được văn bằng thật hay giả, còn hiệu lực hay đã bị thu hồi — không cần tài
  khoản, không phải tin máy chủ.

Ba nguyên tắc: **chuỗi là nguồn sự thật** (máy chủ chỉ là chỉ mục); **không ai giữ khoá hộ** (ví tự ký, tự gửi giao dịch);
**chuỗi và máy chủ không biết văn bằng nào của ai** (chuỗi chỉ giữ gốc Merkle của lô và dải bit trạng thái; nội dung mã hoá
đầu cuối, chỉ người học và đơn vị cấp đọc được).

## Kiến trúc

```
Trình duyệt (frontend/, React)          ví, két văn bằng, tự ký giao dịch, tự xác minh
     │  REST                 │ gọi thẳng
     ▼                       ▼
Dịch vụ (backend-go/, Go) ──► Aptos testnet (contracts-v2/, Move)
     │                          did_registry · authority · vc_anchor · status_list · …
     ▼
Postgres (db/schema.sql)     chỉ mục, hộp thư mù, liên kết chia sẻ có hạn, nhật ký chuỗi băm
```

Vai trò: **Hội đồng gốc (đa chữ ký 3/5) → quản trị viên → đơn vị cấp bằng (uỷ quyền một cấp cho đơn vị con) → người học
→ bên xác minh**.

## Chạy trên máy

Cần: Docker, Node 22+, Go 1.25+, aptos CLI (để kiểm thử hợp đồng).

```bash
make install     # lần đầu: cài phụ thuộc
make up          # Postgres + backend Go (:4001) + giao diện → http://localhost:5173
make status      # xem đang chạy gì;  make down để tắt (giữ dữ liệu)
make test        # toàn bộ kiểm thử trên CSDL và cổng riêng, tự dọn → dòng cuối "TẤT CẢ ĐẠT"
make             # liệt kê mọi lệnh
```

Lần đầu: chép `backend-go/.env.example` → `backend-go/.env` (đặt `DB_PASSWORD`, `JWT_SECRET` ≥ 32 ký tự) và
`frontend/.env.example` → `frontend/.env`.

**Địa chỉ hợp đồng** có hai nơi, tách biệt: `chain.env` là gói **production**; `chain.local.env` (không commit) là gói riêng
cho máy nhà, đẩy sang các `.env` bằng `make sync-env`. Mọi lệnh `make deploy-*` chỉ tác động gói local.

## Thư mục

| Thư mục | Nội dung |
|---|---|
| `contracts-v2/` | Hợp đồng Move và test Move |
| `backend-go/` | Dịch vụ Go (unit test `*_test.go` nằm cạnh mã) |
| `frontend/` | Giao diện; `tests/` kiểm thư viện giao diện, `tools/` thăm dò chuỗi thật và đo |
| `tests/` | Kiểm thử tích hợp: `api/` (API), `e2e-ui/` (trình duyệt thật), `mutation/` (đột biến), `repo/` (kiểm repo) |
| `scripts/` | Vận hành: `dev.sh`, `test.sh`, `deploy.sh`, `clean.sh`, đồng bộ địa chỉ |
| `eval/` | Đo hiệu năng cho khoá luận và kết quả đo trên hệ thống thật |
| `db/`, `deploy/`, `docs/` | Lược đồ CSDL; triển khai Vercel + Render + Neon; tài liệu |

## Kiểm thử

`./scripts/test.sh` chạy 6 bước, có thể chọn riêng: `./scripts/test.sh --only api,chain` (hoặc `make test-step S=…`).

| Bước | Kiểm gì |
|---|---|
| contract | Test Move; tên hàm hợp đồng khớp backend và giao diện |
| service | gofmt, go vet, go test; cấu hình xấu bị từ chối |
| frontend | Ví, mã hoá, Merkle, két, hộp thư, xác minh trong trình duyệt |
| deploy | Kịch bản publish với CLI giả; bản build giao diện tái lập được |
| api | API trên CSDL riêng: luồng nghiệp vụ, bảo mật, hộp thư, chia sẻ, hợp đồng API |
| chain | Chế độ nghiêm ngặt với fullnode thật/giả, Pinata giả |

CI (`.github/workflows/`): `ci-dev.yml` kiểm mỗi lần push nhánh khác `main` và mỗi PR; `ci-main.yml` kiểm đầy đủ khi push `main`, xanh mới tự deploy Render và Vercel; `ci-dinh-ky.yml` chạy đầy đủ kèm đột biến hằng tuần.

## Tài liệu

| Tệp | Nội dung |
|---|---|
| [docs/DEMO.md](docs/DEMO.md) | Kịch bản demo từng bước |
| [docs/VI-SAO-APTOS.md](docs/VI-SAO-APTOS.md) | Vì sao chạy trên Aptos |
| [docs/API.md](docs/API.md) | API của dịch vụ |
| [contracts-v2/README.md](contracts-v2/README.md) | Hợp đồng: module, hàm, luồng gọi, sơ đồ |
| [deploy/README.md](deploy/README.md) | Triển khai Vercel + Render + Neon |
| [docs/DESIGN_HOLDER_CUSTODY.md](docs/DESIGN_HOLDER_CUSTODY.md) | Thiết kế két, hộp thư mù, chia sẻ có hạn |
| [docs/DESIGN_ROLE_UNIFY.md](docs/DESIGN_ROLE_UNIFY.md) | Một kiểu đăng ký, vai trò đọc từ chuỗi |
| [frontend/DESIGN.md](frontend/DESIGN.md) | Nhận diện giao diện |
