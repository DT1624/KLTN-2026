> LỖI THỜI: mạng Movement, xem `docs/HUONG-DAN-TRIEN-KHAI-V3.md`. Lý do đổi mạng: [VI-SAO-APTOS.md](../docs/VI-SAO-APTOS.md).

# Hướng dẫn triển khai VNU-Trust (gói hợp đồng v2, chỉ backend Go)

Mục tiêu: một địa chỉ web HTTPS cố định mà ai cũng mở được, chạy đúng hệ thống mô tả trong khoá luận.

```
Người dùng ──HTTPS──► Giao diện (Vercel, trang tĩnh, không ngủ)
                          │  REST                     │ ký + gửi giao dịch, gọi view
                          ▼                           ▼
                Dịch vụ Go (Render, free)      Movement testnet (gói v2 của bạn)
                          │
                          ▼
                Postgres (Neon, free)
```

Thứ tự làm (mỗi bước dùng kết quả của bước trước):

| # | Việc | Kết quả cần ghi lại |
|---|---|---|
| 0 | Tạo tài khoản: GitHub, Neon, Render, Vercel | — |
| 1 | Đẩy mã lên GitHub | URL repo |
| 2 | Xuất bản hợp đồng v2 lên Movement testnet | **địa chỉ gói** (= ví gốc) |
| 3 | Cập nhật biến môi trường cục bộ, chạy thử | — |
| 4 | Tạo CSDL trên Neon, nạp lược đồ | host, db, user, password |
| 5 | Tạo dịch vụ Go trên Render | URL backend, vd. `https://vnu-trust-go.onrender.com` |
| 6 | Tạo giao diện trên Vercel | URL web, vd. `https://vnu-trust.vercel.app` |
| 7 | Nối hai đầu (CORS), kiểm tra, cấp quyền ban đầu | — |

Thời gian: khoảng 1–2 giờ cho lần đầu.

> ⚠️ Ba thứ **không bao giờ** được đưa lên GitHub: thư mục `.movement/` (khoá riêng),
> các tệp `.env`, `deploy/.env`. `.gitignore` gốc đã chặn chúng — bước 1 có lệnh kiểm lại.

---

## Bước 0. Tạo tài khoản

1. **GitHub** — đã có (`DT1624`). Repo hiện tại: `https://github.com/DT1624/KLTN-2026`.
2. **Neon** — <https://neon.tech> → *Sign up* → đăng nhập bằng GitHub. Gói Free: 0,5 GB, không hết hạn.
3. **Render** — <https://render.com> → *Get Started* → đăng nhập bằng GitHub. Không cần thẻ.
4. **Vercel** — <https://vercel.com> → *Sign Up* → *Continue with GitHub* → chọn gói *Hobby*.

Khi Render và Vercel hỏi quyền truy cập GitHub, cho phép **chỉ repo `KLTN-2026`** (*Only select repositories*).

---

## Bước 1. Đẩy mã lên GitHub

Repo gốc `~/KLTN` chỉ theo dõi `KLTN_TranAnhDuong_22028334/` và `vnu-trust/` (`.gitignore` dạng danh sách trắng).

### 1.1 Kiểm không có bí mật trước khi commit

```bash
cd ~/KLTN
git status --short | grep -E '\.env$|\.movement|config\.yaml|\.pem|\.key' && echo "DỪNG: có tệp bí mật" || echo "sạch"
git check-ignore -v vnu-trust/backend-go/.env vnu-trust/chain.env deploy/.env 2>/dev/null
```

`chain.env` **được phép** commit (chỉ có địa chỉ công khai). Các `.env` phải hiện là bị bỏ qua.

### 1.2 Nên để repo ở chế độ riêng tư

Repo đang chứa mã nguồn và khoá luận. Trên GitHub: *Settings → General → Danger Zone → Change visibility → Private*.
Render và Vercel vẫn đọc được repo riêng tư nhờ quyền đã cấp ở bước 0.

### 1.3 Commit và đẩy

```bash
cd ~/KLTN
git add KLTN_TranAnhDuong_22028334 vnu-trust
git commit -m "Cập nhật hệ thống v2 và khoá luận"
# WSL không có trình lưu mật khẩu; dùng Git Credential Manager của Windows cho riêng lệnh này:
git -c credential.helper="/mnt/c/Program\ Files/Git/mingw64/bin/git-credential-manager.exe" push origin main
```

Lần đầu, một cửa sổ đăng nhập GitHub hiện lên trên Windows. Kiểm lại: `git log origin/main -1`.

---

## Bước 2. Xuất bản hợp đồng v2 lên Movement testnet

> Gói v2 (`contracts-v2/`) được xuất bản bằng `./scripts/deploy.sh` theo kiểu **object code deployment**
> (gói nằm ở một địa chỉ object mới, không nằm ở địa chỉ ví). Gói thử cũ `0x1fce...` bỏ.
>
> Xuất bản là **không lùi được** và tạo hiện vật công khai. Khoá của ví xuất bản là **chủ object**, tức
> **quyền nâng cấp duy nhất** của gói (không dùng `freeze`). `root_admin` (quyền gốc trong hợp đồng) mặc định
> là địa chỉ ví xuất bản, đổi được bằng `--root-admin 0x...` (cấm `0x0`); đổi sau này bằng `propose_root`/`accept_root`,
> việc đó **không** chuyển quyền nâng cấp.

### 2.1 Tạo ví xuất bản, đặt NGOÀI mọi repo

```bash
mkdir -p ~/.vnu-trust-root && chmod 700 ~/.vnu-trust-root
cd ~/.vnu-trust-root          # Movement CLI đọc/ghi .movement/ theo thư mục đang đứng
movement init --profile vnu-root --network custom \
  --rest-url https://testnet.movementnetwork.xyz/v1 \
  --faucet-url https://faucet.testnet.movementnetwork.xyz --assume-yes
chmod 600 .movement/config.yaml
movement config show-profiles --profile vnu-root | grep account    # địa chỉ ví gốc
```

Ghi lại địa chỉ, gọi là `ROOT_ADDR` (dạng `0x` + 64 ký tự hex). **Sao lưu** `~/.vnu-trust-root/.movement/config.yaml`
sang USB hoặc trình quản lý mật khẩu. Mất tệp này là mất quyền gốc và quyền nâng cấp vĩnh viễn.

### 2.2 Nạp token thử nghiệm

```bash
ROOT_ADDR=0x...   # địa chỉ ở bước 2.1
curl -X POST "https://faucet.testnet.movementnetwork.xyz/mint?amount=500000000&address=$ROOT_ADDR"
curl -s "https://testnet.movementnetwork.xyz/v1/accounts/$ROOT_ADDR/balance/0x1::aptos_coin::AptosCoin"   # ≥ 100000000
```

Faucet giới hạn tần suất theo IP. Nếu bị từ chối (429), chờ 30 phút rồi thử lại.

### 2.3 Kiểm thử trước khi xuất bản

```bash
cd ~/KLTN/vnu-trust/contracts-v2
movement move test --skip-fetch-latest-git-deps          # phải: Total tests: 303; passed: 303
grep -rnP '[^\x00-\x7F]' sources tests || echo "ASCII sạch"   # Movement CLI từ chối ký tự có dấu
```

### 2.4 Xuất bản

```bash
cd ~/KLTN/vnu-trust
./scripts/deploy.sh check                 # công cụ, chain id, ASCII, abi-check; không gửi gì
./scripts/deploy.sh simulate publish      # kiểm số dư + biên dịch thử + tóm tắt; không gửi gì
./scripts/deploy.sh publish               # nhập khoá riêng (ẩn) khi được hỏi, rồi gõ đúng chữ: publish
```

Khoá riêng: nhập ẩn khi chạy (hoặc `--key-file PATH`, quyền 600). Script chỉ ghi khoá vào một tệp tạm trong
`~/.vnu-trust-deployer/` (quyền 600) và xoá ngay khi kết thúc; khoá không được in và không nằm trên dòng lệnh.
CLI mặc định là `movement` (`VNU_CLI=aptos` để dùng aptos). Script tự: chạy `aptos move test` và `movement move test`
(bỏ bằng `--skip-tests`), kiểm số dư (thiếu thì dừng, **không** tự gọi faucet; xem 2.2), biên dịch thử, tóm tắt, hỏi xác nhận,
gửi, lấy địa chỉ object từ output CLI, **verify**, rồi mới ghi `CONTRACT_ADDRESS` vào `chain.env` và chạy `sync-chain-env.sh`.

> **Sự cố 30/11/2026:** với movement CLI 3.5.0, `create-object-and-publish-package ... --local` **không mô phỏng mà gửi
> giao dịch thật** (đã tạo một object trên chuỗi khi chạy `simulate publish`). CLI hiện không có chế độ mô phỏng an toàn
> cho object publish, nên `deploy.sh` không dùng `--local` (có rào trong `build_cmd`); `simulate` chỉ biên dịch thử.

Trước khi gửi, script đọc `sequence_number` của người gửi và in "địa chỉ object dự kiến (tính trước, chưa đối chiếu)"
(`scripts/lib/object-address.mjs`: `sha3_256(người gửi ‖ seed ‖ 0xFE)`, seed = bcs("aptos_framework::object_code_deployment") ‖
bcs(u64 sequence_number+1); công thức suy từ mã khung, chưa đối chiếu với chuỗi thật). Địa chỉ lấy từ output CLI luôn được ưu tiên;
địa chỉ dự kiến chỉ dùng khi không tách được địa chỉ từ output, và chỉ khi verify xanh. `chain.env` không bao giờ được ghi khi verify chưa xanh.

Đường lùi nếu giao dịch publish đã gửi mà script không tách được địa chỉ object (lấy địa chỉ từ output CLI hoặc trình xem chuỗi):

```bash
./scripts/deploy.sh verify --object <địa chỉ object> --root-admin $ROOT_ADDR --write   # verify xanh thì ghi chain.env và sync
```

Lệnh CLI bên dưới script (tham khảo):

```bash
movement move create-object-and-publish-package --address-name vnu \
  --named-addresses root_admin=$ROOT_ADDR --package-dir contracts-v2 \
  --included-artifacts none --skip-fetch-latest-git-deps \
  --url https://testnet.movementnetwork.xyz/v1 --private-key-file <tệp> --encoding hex --assume-yes
```

- Không đưa `vnu=` vào `--named-addresses`: `--address-name vnu` tự gán địa chỉ object.
- `--included-artifacts none`: không đưa mã nguồn lên chuỗi (bytecode vẫn công khai).
- `init_module` chạy một lần lúc publish, với `root_admin` truyền vào. Với gói object,
  `init_delegation_registry` **không gọi được** (nó đòi người ký là `@vnu`, mà `@vnu` là object, không có khoá);
  không cần, vì `init_module` đã tạo `DelegationRegistry`.

Nâng cấp sau này (cùng khoá chủ object; `root_admin` không đổi vì `init_module` không chạy lại):

```bash
./scripts/deploy.sh upgrade               # object = CONTRACT_ADDRESS trong chain.env; verify kiểm upgrade_number tăng 1
```

### 2.5 Kiểm lại trên chuỗi

`deploy.sh` đã tự verify; chạy lại bất cứ lúc nào bằng `./scripts/deploy.sh verify --root-admin $ROOT_ADDR`.
Kiểm tay, với `OBJ_ADDR` = địa chỉ object (`CONTRACT_ADDRESS` mới trong `chain.env`):

```bash
F=https://testnet.movementnetwork.xyz/v1
curl -s "$F/accounts/$OBJ_ADDR/modules" | grep -o '"name":"[a-z_]*"' | sort -u
#   phải có: authority, constants, did_registry, errors, status_list, vc_anchor
curl -s -X POST "$F/view" -H 'content-type: application/json' \
  -d "{\"function\":\"$OBJ_ADDR::authority::get_root_admin\",\"type_arguments\":[],\"arguments\":[]}"
#   phải trả về ROOT_ADDR (root_admin truyền vào lúc publish), KHÔNG phải OBJ_ADDR
cd ~/KLTN/vnu-trust && CONTRACT_ADDRESS=$OBJ_ADDR node frontend/tools/chain-probe.mjs   # phải 22/22 PASS (chỉ mô phỏng)
```

Trên trình xem chuỗi: <https://explorer.movementnetwork.xyz> → chọn mạng **Testnet** → dán mã giao dịch hoặc `OBJ_ADDR`.

### 2.6 Đưa ví gốc vào giao diện

Ví gốc cần mở được trên giao diện web để cấp quyền quản trị viên và đơn vị cấp.

1. Lấy khoá riêng: `grep private_key ~/.vnu-trust-root/.movement/config.yaml` (**không** dán vào chat hay tệp nào khác).
2. Trên giao diện (cục bộ ở bước 3, hoặc bản web ở bước 7): *Mở ví* → tab **Khôi phục ví** → **Từ khoá riêng** → dán khoá,
   chọn vai trò *Quản trị viên* (giao diện không có lựa chọn "gốc": nó tự nhận ra ví gốc bằng cách hỏi chuỗi), đặt mật khẩu. Khoá chỉ được mã hoá và lưu trên trình duyệt của máy đó.
3. Chỉ làm việc này trên máy của bạn.

---

## Bước 3. Cập nhật biến môi trường cục bộ

`chain.env` là nguồn duy nhất của địa chỉ hợp đồng. `./scripts/deploy.sh publish` đã tự ghi `CONTRACT_ADDRESS`
(địa chỉ object) và chạy `sync-chain-env.sh` sau khi verify xanh. Nếu phải làm tay:

```bash
cd ~/KLTN/vnu-trust
cp chain.env chain.env.bak-v1                                   # giữ lại địa chỉ cũ
sed -i -E "s|^CONTRACT_ADDRESS=.*$|CONTRACT_ADDRESS=$OBJ_ADDR|" chain.env
./scripts/sync-chain-env.sh                                     # đẩy sang các .env.example, kiểm deploy/render.yaml (không ghi .env local)
grep -h CONTRACT_ADDRESS backend-go/.env.example frontend/.env.example   # cả hai phải là OBJ_ADDR
grep VERIFY_ONCHAIN backend-go/.env                             # phải là true
```

### 3.1 Áp lược đồ CSDL mới lên CSDL dev (nếu chưa)

Đã áp ngày 26/11 (sao lưu ở `.run/backup/`). Bỏ qua nếu không đổi gì thêm.

### 3.2 Chạy thử cục bộ

```bash
./scripts/dev.sh up go        # Postgres + backend Go (:4001)
./scripts/dev.sh up ui        # giao diện (:5173)
```

Mở <http://localhost:5173>, ở bộ chọn máy chủ dưới cùng chọn **Bản Go**. Mở ví gốc (bước 2.6) → mục *Quản trị gốc* hiện ra là đúng.
Xong thì `./scripts/dev.sh down`.

---

## Bước 4. Tạo CSDL trên Neon

1. Neon → **New Project** → tên `vnu-trust`, Postgres 16, **Region: AWS Asia Pacific (Singapore)** → *Create*.
2. Trang **Dashboard → Connection Details**:
   - **Tắt** *Connection pooling* (lấy host **không** có `-pooler`).
   - Ghi lại `host`, `database` (thường `neondb`), `user` (thường `neondb_owner`), `password`.
3. Nạp lược đồ từ máy bạn:

```bash
cd ~/KLTN/vnu-trust
cp deploy/.env.example deploy/.env       # tệp này bị .gitignore chặn
nano deploy/.env                         # điền DB_HOST, DB_NAME, DB_USER, DB_PASSWORD; giữ DB_SSLMODE=require
./deploy/init-db.sh                      # in "Xong." là đúng (cần psql hoặc docker trên máy)
```

Lược đồ `db/schema.sql` đã gồm phần hộp thư mù và két (26/11); với CSDL mới tinh thì không mất gì.

---

## Bước 5. Tạo dịch vụ Go trên Render

Tạo **thủ công một Web Service** (hoặc dùng Blueprint `deploy/render.yaml`, nay chỉ tạo dịch vụ Go `vnu-trust-go`; các biến `sync:false` vẫn phải điền tay).

1. Render Dashboard → **New → Web Service** → *Build and deploy from a Git repository* → chọn `KLTN-2026`.
2. Điền:

| Mục | Giá trị |
|---|---|
| Name | `vnu-trust-go` |
| Region | Singapore |
| Branch | `main` |
| Root Directory | `vnu-trust/backend-go` |
| Runtime | Go |
| Build Command | `go build -o bin/server ./cmd/server` |
| Start Command | `./bin/server` |
| Instance Type | **Free** |
| Health Check Path (mục *Advanced*) | `/health` |

3. **Environment Variables** (mục *Advanced → Add Environment Variable*):

| Biến | Giá trị |
|---|---|
| `NODE_ENV` | `production` |
| `VERIFY_ONCHAIN` | `true` (bắt buộc ở production; đặt `false` thì dịch vụ từ chối khởi động) |
| `CONTRACT_ADDRESS` | `ROOT_ADDR` ở bước 2 |
| `CHAIN_FULLNODE` | `https://testnet.movementnetwork.xyz/v1` |
| `CHAIN_ID` | `250` |
| `JWT_SECRET` | chuỗi ngẫu nhiên ≥ 32 ký tự: chạy `openssl rand -hex 32` trên máy bạn |
| `JWT_EXPIRY` | `8h` |
| `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | giá trị Neon ở bước 4 |
| `DB_PORT` | `5432` |
| `DB_SSLMODE` | `require` |
| `DB_POOL_MAX` | `5` |
| `TRUST_PROXY_HOPS` | `1` (Render đặt đúng một proxy phía trước) |
| `IPFS_PROVIDER` | `mock` (DID Document lưu trong Postgres) |
| `FRONTEND_ORIGIN` | tạm để `https://example.com`, sửa ở bước 7 |

4. **Create Web Service**. Build lần đầu khoảng 3–5 phút. Khi log có dòng lắng nghe cổng và trạng thái *Live*:

```bash
curl -s https://vnu-trust-go.onrender.com/health      # phải có "verifyOnChain":true
```

Nếu tên `vnu-trust-go` đã có người dùng, Render thêm hậu tố (vd. `vnu-trust-go-a1b2.onrender.com`). Ghi lại URL thật, gọi là `GO_URL`.

> Gói Free **ngủ sau 15 phút** không có yêu cầu; lần truy cập đầu sau đó chờ 30–60 giây. Muốn tránh, dùng
> một dịch vụ gọi định kỳ miễn phí (vd. UptimeRobot, 5 phút/lần tới `GO_URL/health`), hoặc nâng lên gói trả phí.

---

## Bước 6. Tạo giao diện trên Vercel

1. Vercel → **Add New → Project** → *Import* repo `KLTN-2026`.
2. **Root Directory**: bấm *Edit* → chọn `vnu-trust/deploy/vercel` (Vercel đọc `vercel.json` ở đó; nó tự vào `frontend/` để build).
3. **Framework Preset**: *Other*. Giữ nguyên Build/Output Command (đã có trong `vercel.json`).
4. **Environment Variables**:

| Biến | Giá trị |
|---|---|
| `VITE_API_GO_URL` | `GO_URL` + `/api`, vd. `https://vnu-trust-go.onrender.com/api` — **ghim giao diện vào backend Go**, ẩn bộ chọn máy chủ |
| `VITE_CONTRACT_ADDRESS` | `ROOT_ADDR` |
| `VITE_CHAIN_FULLNODE` | `https://testnet.movementnetwork.xyz/v1` |
| `VITE_CHAIN_ID` | `250` |
| `VITE_CHAIN_FAUCET` | `https://faucet.testnet.movementnetwork.xyz` |
| `VITE_CHAIN_EXPLORER` | `https://explorer.movementnetwork.xyz/txn` |

5. **Deploy**. Khoảng 1–2 phút. Ghi lại URL, gọi là `WEB_URL` (vd. `https://kltn-2026.vercel.app`; đổi tên được ở
   *Settings → Domains*).

Biến `VITE_*` được nhúng **lúc build**: sửa biến nào thì phải *Deployments → … → Redeploy*.

---

## Bước 7. Nối hai đầu, kiểm tra, cấp quyền ban đầu

### 7.1 Cho phép giao diện gọi dịch vụ (CORS)

Render → `vnu-trust-go` → **Environment** → sửa `FRONTEND_ORIGIN` = `WEB_URL` (không có `/` ở cuối) → *Save Changes*
(Render tự khởi động lại).

```bash
curl -s -o /dev/null -D - -H "Origin: $WEB_URL" "$GO_URL/api/health" | grep -i access-control-allow-origin
#   phải in đúng WEB_URL
```

### 7.2 Kiểm tra thủ công

1. Mở `WEB_URL` trên điện thoại hoặc máy khác (phải là HTTPS thì ví mới chạy).
2. Không có dải cảnh báo vàng "Chế độ thử" — nghĩa là dịch vụ đang ở chế độ đọc chuỗi.
3. *Mở ví → Khôi phục ví → Từ khoá riêng* với khoá gốc (bước 2.6) → mục **Quản trị gốc** hiện ra.

### 7.3 Dựng tổ chức ban đầu (mỗi bước là một giao dịch thật, người thực hiện tự ký)

| Ai | Làm gì | Ở đâu |
|---|---|---|
| Quản trị viên, đơn vị cấp, người học | Tạo ví, *Nhận token thử nghiệm*, *Ký và đăng ký DID* | trang *Tài khoản* |
| Gốc | Cấp quyền quản trị viên cho ví quản trị | *Quản trị gốc* |
| Gốc hoặc quản trị viên | Phê duyệt đơn vị cấp: loại văn bằng, hạn | *Quản trị → Đơn vị cấp bằng* |
| Đơn vị cấp | Cấp lô văn bằng cho người học | *Cấp văn bằng* |
| Người học | Mở *Văn bằng của tôi* (tự nhận từ hộp thư), sao lưu két, tạo liên kết chia sẻ | *Văn bằng của tôi* |
| Bất kỳ ai | Mở liên kết, xem biên bản xác minh | không cần ví |

---

## Cập nhật về sau

| Thay đổi | Làm gì |
|---|---|
| Sửa mã backend Go hoặc giao diện | `git push` — Render và Vercel tự build lại |
| Đổi lược đồ CSDL | sao lưu Neon (*Branches → Create branch* là bản chụp nhanh), rồi `./deploy/init-db.sh` |
| Đổi địa chỉ hợp đồng | sửa `CONTRACT_ADDRESS` ở **ba nơi**: `chain.env` (+ `sync-chain-env.sh`), Render (`CONTRACT_ADDRESS`), Vercel (`VITE_CONTRACT_ADDRESS` + Redeploy) |
| Nâng cấp hợp đồng tại chỗ | chỉ được thêm hàm/struct; chạy lại lệnh 2.4 cùng `ROOT_ADDR`, cùng profile |

## Sự cố thường gặp

| Triệu chứng | Nguyên nhân thường gặp | Cách xử lý |
|---|---|---|
| Tạo ví báo lỗi mật mã | Mở bằng `http://` (không HTTPS) | Dùng `WEB_URL` HTTPS của Vercel |
| Mọi yêu cầu lỗi mạng, console có "CORS" | `FRONTEND_ORIGIN` sai | Bước 7.1 |
| Lần đầu mở rất chậm | Render Free đang ngủ | Chờ 30–60 s; hoặc UptimeRobot |
| Render không khởi động, log "JWT_SECRET phải dài…" | Khoá JWT quá ngắn | `openssl rand -hex 32` |
| Render log "connection refused/timeout" tới DB | Dùng host `-pooler` hoặc thiếu `DB_SSLMODE=require` | Bước 4 |
| Giao dịch bị hợp đồng từ chối "không phải đơn vị cấp" | Chưa được phê duyệt, hoặc chưa đăng ký DID | Bước 7.3 theo đúng thứ tự |
| Cấp văn bằng lỗi lạ ngay sau khi đổi gói | Một trong ba nơi còn địa chỉ cũ | Kiểm cả ba nơi ở bảng "Cập nhật về sau" |
| Faucet trả 429 | Giới hạn tần suất theo IP | Chờ 30 phút |
