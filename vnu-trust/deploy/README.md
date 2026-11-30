# Triển khai VNU-Trust

```
Giao diện (Vercel) ──► Dịch vụ Go (Render) ──► Postgres (Neon)
        └── tự ký giao dịch, gọi view ──► Movement testnet (gói hợp đồng v2)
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
| `render.yaml` | Blueprint Render, CHỈ dịch vụ Go `vnu-trust-go` (không có backend TS, không có trang tĩnh), trỏ gói hợp đồng mới; các biến `sync:false` (DB_*, PINATA_JWT, IPFS_GATEWAY, FRONTEND_ORIGIN) điền trên Render |

Render chỉ chạy backend Go. Giao diện ở Vercel, đặt biến `VITE_API_GO_URL=https://<dịch-vụ>.onrender.com/api` (không phải `VITE_API_BASE`) cùng `VITE_CONTRACT_ADDRESS`, `VITE_CHAIN_*`. Neon là CSDL mới, chỉ cần áp `db/schema.sql` (`init-db.sh`).

Lưu ý: `scripts/deploy.sh` xuất bản `contracts-v2/` theo object (`check|simulate|publish|upgrade|verify`); chi tiết ở bước 2 của hướng dẫn.
