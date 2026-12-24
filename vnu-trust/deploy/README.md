# Triển khai VNU-Trust

```
Giao diện (Vercel) ──► Dịch vụ Go (Render) ──► Postgres (Neon)
        └── tự ký giao dịch, gọi view ──► Aptos testnet (gói hợp đồng v3; chưa publish, xem docs/HUONG-DAN-TRIEN-KHAI-V3.md)
```

| Phần | Host | Gói free |
|---|---|---|
| Giao diện | Vercel | Không ngủ, có HTTPS (ví bắt buộc HTTPS) |
| Dịch vụ Go | Render Web Service | Ngủ sau 15 phút không dùng; lần gọi đầu chờ 30–60 giây |
| CSDL | Neon | 0,5 GB, không hết hạn |
| Kho tài liệu DID | Pinata (`IPFS_PROVIDER=pinata`, cần `PINATA_JWT`); đặt `mock` thì lưu trong Postgres | Cần tài khoản Pinata nếu dùng `pinata` |

**Hướng dẫn từng bước: [HUONG-DAN-TRIEN-KHAI-V2.md](HUONG-DAN-TRIEN-KHAI-V2.md).**

## Tệp trong thư mục

| Tệp | Dùng để |
|---|---|
| `HUONG-DAN-TRIEN-KHAI-V2.md` | Hướng dẫn đầy đủ: tài khoản, GitHub, xuất bản hợp đồng v2, Neon, Render, Vercel |
| `init-db.sh` | Nạp `db/schema.sql` vào Postgres trên host |
| `check.sh` | Kiểm sau triển khai: backend sống, đúng chế độ chuỗi, CORS, giao diện |
| `.env.example` | Mẫu `deploy/.env` cho hai tập lệnh trên (không đưa lên GitHub) |
| `vercel/vercel.json` | Cấu hình build giao diện trên Vercel |
| `render.yaml` | Blueprint Render, CHỈ dịch vụ Go `vnu-trust-go` (không có backend TS, không có trang tĩnh), trỏ gói hợp đồng mới; các biến `sync:false` (DB_*, PINATA_JWT, GAS_TAP_KEY, IPFS_GATEWAY, FRONTEND_ORIGIN) điền trên Render; `GAS_TAP_KEY` = khoá ví VÒI GAS (không phải deployer), thiếu thì vòi tắt |

Render chỉ chạy backend Go. Giao diện ở Vercel, đặt biến `VITE_API_GO_URL=https://<dịch-vụ>.onrender.com/api` (không phải `VITE_API_BASE`) cùng `VITE_CONTRACT_ADDRESS`, `VITE_CHAIN_*`. Neon là CSDL mới, chỉ cần áp `db/schema.sql` (`init-db.sh`).

Vercel: đặt Node.js Version = 24 (khớp `engines` ở `frontend/package.json`).

Đối chiếu bản giao diện: `curl https://vnu-trust.vercel.app/MANIFEST.sha256` (do `scripts/manifest-of-dist.sh` sinh trong lúc build), rồi so với manifest dựng ở cùng commit bằng `scripts/build-manifest.sh` với cùng các biến `VITE_*` (`frontend/dist/MANIFEST.sha256`; mã bản build là dòng cuối stdout).

Lưu ý: `scripts/deploy.sh` xuất bản `contracts-v2/` theo object (`check|simulate|publish|upgrade|verify`); chi tiết ở bước 2 của hướng dẫn.
