# Hướng dẫn triển khai production v3 (runbook P5)

> Trạng thái: **SOẠN, CHƯA CHẠY.** Mọi lệnh dưới đây đụng chuỗi công khai, Neon, Render, Vercel hoặc khoá. Mỗi lệnh đánh dấu
> **[DUYỆT TỪNG LỆNH]**: người dùng duyệt riêng từng lệnh trước khi chạy; không chạy gộp.
> Không ghi khoá, mật khẩu, JWT vào tệp này. Chỗ `<...>` là giá trị điền lúc chạy.

Quyết định của người dùng (DECISION_LOG, 23/12):
- Hội đồng production **3/5**, bằng **5 ví MỚI** do người dùng giữ ở `~/.vnu-trust-council/` (quyền 600).
- Neon **nhánh mới** với schema v3; **giữ nhánh cũ** để lùi.
- Soạn kịch bản dựng demo thật và test production.

## Mục lục

0. Mạng Aptos testnet và nạp vòi gas
1. Công cụ còn thiếu (làm TRƯỚC P5)
2. Quy ước và biến dùng chung
3. Các bước (a)–(k)
4. Lùi bản
5. Rủi ro
6. Danh sách địa chỉ cũ cần dọn

---

## 0. Mạng: Aptos testnet (thay Movement testnet)

Movement testnet đã **khoá publish** từ 10/12/2026 14:02 (giao dịch quản trị của `0xa550c18…`, ledger 272993469), nên gói v3
**không publish được ở đó**. Hệ thống chuyển sang **Aptos testnet**: fullnode `https://api.testnet.aptoslabs.com/v1`, chain id **2**,
token **APT** (8 chữ số thập phân, 1 APT = 100.000.000 octas), explorer `https://explorer.aptoslabs.com/txn?network=testnet`.
Gói v3 **không nâng cấp từ gói `0x9ef94ab3…` được** (gói đó ở Movement; bố cục cũng khác v2) nên **bắt buộc publish gói mới**;
`chain.env` giữ `CONTRACT_ADDRESS=TBD` cho tới khi publish xong.

- CLI: `aptos` (mặc định của `deploy.sh`, `VNU_CLI` đổi được). Rào công cụ chỉ cho `api.testnet.aptoslabs.com` hoặc 127.0.0.1,
  chain id 2; chain id 1 (mainnet, token thật) bị từ chối.
- **Aptos testnet không có faucet API** (chỉ trang web): không có bước tự xin token bằng lệnh. Gas lấy từ trang faucet web
  vào ví nguồn, rồi chuyển đi bằng công cụ dòng lệnh (xem "Nạp vòi gas" dưới).

### Nạp vòi gas (làm trước khi mở giao diện cho người dùng)

Giao diện/dịch vụ cấp gas qua vòi `POST /api/gas/drip`, ký bằng ví vòi (`GAS_TAP_KEY` trên Render; **không phải khoá deployer**).
Ví vòi cần có APT: chuyển từ ví nguồn (vd. deployer) bằng công cụ, mặc định chỉ mô phỏng:

```bash
# tệp khoá hex quyền 600 ngoài repo; --to là địa chỉ ví vòi (công khai)
make gas-tap-fund KEY_FILE=<TEP_KHOA_NGUON> TO=<DIA_CHI_VOI> AMOUNT_APT=100          # khô (mô phỏng, in số dư trước)
make gas-tap-fund KEY_FILE=<TEP_KHOA_NGUON> TO=<DIA_CHI_VOI> AMOUNT_APT=100 GO=1     # gửi thật, in số dư trước và sau
```

Công cụ không in khoá, trần 1000 APT một lần. Đây là công cụ vận hành cấp gas cho ví vòi của dự án; sản phẩm không có chức năng chuyển token.

## 1. Công cụ còn thiếu (làm TRƯỚC P5, bằng task fixer riêng)

Phát hiện khi đọc `scripts/council-setup.mjs`, `scripts/lib/chain-tx.mjs`, `scripts/deploy.sh`:

| # | Thiếu | Bằng chứng | Việc cần bổ sung |
|---|---|---|---|
| T1 | **Chưa hỗ trợ 3/5.** Cố định 3 ví, ngưỡng 2 | `council-setup.mjs`: `COUNCIL = ["council-1","council-2","council-3"]`, `THRESHOLD = 2` | Thêm tham số `--owners 5 --threshold 3` (mặc định giữ 3/2 cho P4). `wallets` tạo `council-1..5`; `create` truyền 5 chủ sở hữu + ngưỡng; `viaCouncil` đã lặp phê duyệt theo `THRESHOLD` (c1 tạo, c3.. phê duyệt đến khi đủ, c2 thực thi) nên chỉ cần đọc mảng ví theo `--owners`. |
| T2 | **Rào chặn production.** Công cụ từ chối `chain.env`, `chain.local.env`, `0xd46f…`, `0x1fce…` | `chain-tx.mjs:78-115` | Rào so địa chỉ gói với `chain.env` **hiện tại**. Nên: (i) trước bước (e) `chain.env` còn trỏ `0x9ef9…` nên gói mới LỌT rào nếu dùng tệp env riêng (xem mục 2) — không cần sửa rào; (ii) sau bước (e) mọi công cụ dev (council-setup, dev-flow, dev-chain-seed) **bị rào chặn** với gói production ⇒ bước (k) cần biến thể có duyệt riêng (xem (k)). Sửa rào là việc của fixer **sau khi người dùng duyệt**, không tự mở. |
| T3 | `council-setup fund` lấy gas từ "ví local" (faucet rồi chuyển từ ví local) | `council-setup.mjs` `fund()` | Production: ví deployer là bootstrapper, 5 ví hội đồng cần gas. Nguồn gas: faucet testnet (`CHAIN_FAUCET`) cho ví hội đồng; hoặc người dùng tự nạp. Không dùng chuyển token từ sản phẩm (sản phẩm không có chức năng đó; đây là công cụ dòng lệnh). Cần duyệt riêng. |
| T4 | Khoá "ví local" của council-setup đọc từ `--root-key <tệp hex>` | `localWallet()` | Với production, bootstrapper/chủ object ban đầu là **deployer**. Người dùng tự chuẩn bị tệp khoá hex quyền 600 ngoài repo và truyền `--root-key`; agent không đọc/in khoá. Hoặc dùng `deploy.sh` cho phần publish (nhập ẩn). |
| T5 | Payload nâng cấp qua hội đồng giới hạn ~55 KB | `viaCouncil`: `bytes.length > 55_000` ⇒ DỪNG | Gói v3 ~41 KB: vừa. Nếu lớn hơn thì cần đường chia nhỏ (chưa có). |
| T6 | `HUONG-DAN-TRIEN-KHAI-V2.md` (trong `deploy/`) và `deploy/README.md` còn nói gói v2 | `deploy/README.md` dòng 5, 15, 21 | Sau khi chạy xong, đổi tham chiếu sang tệp này (không thuộc P5 soạn). |

Các việc T1 và (nếu cần) T2(ii) phải xong và được tester kiểm trên localnet trước khi chạy (c).

## 2. Quy ước và biến dùng chung

Dùng **tệp env riêng** cho giai đoạn publish + hội đồng, chưa đụng `chain.env`:

```bash
cd /home/tad/KLTN/vnu-trust            # hoặc cây tích hợp đã gộp
mkdir -p .run/prod-v3 && chmod 700 .run/prod-v3
cp chain.env .run/prod-v3/chain.env     # bản sao; CONTRACT_ADDRESS sẽ bị ghi đè khi publish
export PROD_ENV=$PWD/.run/prod-v3/chain.env
export COUNCIL_WALLETS=$HOME/.vnu-trust-council/wallets.json
```

Lý do: `deploy.sh publish` ghi `CONTRACT_ADDRESS` vào tệp trong `CHAIN_ENV_FILE`, chỉ chạy `sync-chain-env.sh` khi tệp đó là
`chain.env` thật. Dùng bản sao ⇒ `chain.env`, `.env.example`, `render.yaml` giữ nguyên cho đến (e). `.run/` không commit.

Địa chỉ giữ chỗ dùng bên dưới: `<DEPLOYER>` (`0x0ede7f6b…`, 64 hex), `<GOI_V3>` (object gói mới), `<HOI_DONG>` (multisig),
`<C1>..<C5>` (địa chỉ 5 ví hội đồng, công khai). Khoá không bao giờ đi qua argv, tệp trong repo, hay log.

## 3. Các bước

### (a) Tạo 5 ví hội đồng — [DUYỆT TỪNG LỆNH] — ví ký: không (sinh khoá cục bộ)

Mục đích: 5 khoá MỚI, do người dùng giữ, quyền 600, ngoài repo.
Điều kiện: T1 xong (hiện chỉ sinh 3 ví council-1..3).

```bash
mkdir -p ~/.vnu-trust-council && chmod 700 ~/.vnu-trust-council
# khô (không ghi):
node scripts/council-setup.mjs wallets --env "$PROD_ENV" --wallets "$COUNCIL_WALLETS" --owners 5
# ghi thật:
node scripts/council-setup.mjs wallets --env "$PROD_ENV" --wallets "$COUNCIL_WALLETS" --owners 5 --go
chmod 600 "$COUNCIL_WALLETS"
```

(`--owners` là tham số cần bổ sung ở T1.) Kiểm: lệnh in `council-1..5` + địa chỉ (công khai); `stat -c %a` = 600; **sao lưu
tệp ra nơi an toàn ngoài máy** (mất 3 trong 5 khoá = kẹt, xem mục 5). Lùi: chưa có gì trên chuỗi; xoá tệp nếu muốn làm lại
(chỉ khi người dùng cho phép xoá).

Cấp gas cho 5 ví (≥ 0,25 APT/ví; upgrade qua hội đồng trần gas 2.000.000 đơn vị) — [DUYỆT TỪNG LỆNH], cần duyệt riêng về nguồn gas (T3):

```bash
node scripts/council-setup.mjs fund --env "$PROD_ENV" --wallets "$COUNCIL_WALLETS" --root-key <TEP_KHOA_DEPLOYER_HEX> --owners 5          # khô
node scripts/council-setup.mjs fund --env "$PROD_ENV" --wallets "$COUNCIL_WALLETS" --root-key <TEP_KHOA_DEPLOYER_HEX> --owners 5 --go
```

Ví ký: ví deployer (Aptos testnet không có faucet API; `CHAIN_FAUCET` trống nên công cụ bỏ bước faucet). Kiểm: `status` in số dư. Không lùi được (token đã chuyển; số lượng nhỏ).

### (b) Publish gói production — [DUYỆT TỪNG LỆNH] — ví ký: deployer (`~/.vnu-trust-deployer`)

Mục đích: tạo object gói v3 MỚI, `root_admin` = deployer lúc đầu.

Trước hết kiểm deployer có APT trên Aptos testnet (mục 0). Rồi (CLI `aptos`):

```bash
# 1) không gửi gì: công cụ, chain id, ASCII, abi-check, số dư, biên dịch thử
CHAIN_ENV_FILE=$PROD_ENV scripts/deploy.sh simulate publish
# 2) gửi thật; khoá nhập ẩn từ bàn phím (hoặc --key-file <TEP_HEX_600>); gõ 'publish' để xác nhận
CHAIN_ENV_FILE=$PROD_ENV scripts/deploy.sh publish --skip-tests
```

- `--skip-tests` chỉ khi `aptos move test` đã xanh ở cùng commit (P1/P4); bỏ cờ nếu muốn chạy lại.
- Công cụ tự `verify` (root_admin, module `authority`, `upgrade_policy`=1 compatible, source rỗng) và ghi `CONTRACT_ADDRESS=<GOI_V3>`
  vào `$PROD_ENV` (không đụng `chain.env`).
- Lưu ý script: `simulate` chỉ biên dịch thử, **không** mô phỏng thực thi (`--local` của CLI, đã gặp ở movement 3.5.0, gửi thật); không dùng `--local`.
- Nếu không tách được địa chỉ: `CHAIN_ENV_FILE=$PROD_ENV scripts/deploy.sh verify --object <GOI_V3> --root-admin <DEPLOYER> --write`.
- Kiểm thêm: `node frontend/tools/chain-probe.mjs` với `CONTRACT_ADDRESS=<GOI_V3>`; `cd frontend && ../tests/node_modules/.bin/tsx tests/bcs-check.ts --live`.
- Lùi: không lùi được (hiện vật công khai). Gói bỏ lại, không ảnh hưởng gói cũ (mục 4).

### (c) Hội đồng 3/5 làm root và chủ object — [DUYỆT TỪNG LỆNH] — từng lệnh dưới đây đều có "khô" rồi `--go`

Chung: `--env $PROD_ENV --wallets $COUNCIL_WALLETS --owners 5 --threshold 3 --root-key <TEP_KHOA_DEPLOYER_HEX>` (gọi tắt `$CS`).
`$CS` cần T1 (`--owners/--threshold`) và rào T2(i) cho phép (gói mới ≠ `chain.env` hiện tại).

| Bước | Lệnh | Ví ký | Kiểm | Lùi |
|---|---|---|---|---|
| c1 | `node scripts/council-setup.mjs create $CS [--go]` | deployer (bootstrapper, gửi `create_with_owners_then_remove_bootstrapper`) | in `owners` khớp 5 địa chỉ, `num_signatures_required` = 3; ghi `COUNCIL_ADDRESS=<HOI_DONG>` vào `$PROD_ENV` | Bỏ `<HOI_DONG>` (chưa giữ quyền gì); tạo lại bằng `--force-new` |
| c2 | `node scripts/council-setup.mjs propose-root $CS [--go]` | deployer (root hiện tại) | `get_pending_root` = `<HOI_DONG>` | Chưa mất root: root vẫn là deployer; đề cử lại hoặc bỏ |
| c3 | `node scripts/council-setup.mjs accept-root $CS [--go]` | council-1 tạo, council-3 phê duyệt, council-2 thực thi (đủ 3 phiếu) | `get_root_admin` = `<HOI_DONG>` | **Không tự lùi**: root nay thuộc hội đồng; muốn đổi thì phải qua hội đồng (3/5) đề cử root khác |
| c4 | `node scripts/council-setup.mjs transfer-object $CS [--go]` | deployer (chủ object hiện tại) | mô phỏng trước (abort ⇒ **DỪNG hỏi**); đọc lại `ObjectCore.owner` = `<HOI_DONG>` | Sau khi chuyển, quyền nâng cấp thuộc hội đồng; không tự lùi |
| c5 | `node scripts/council-setup.mjs upgrade-noop $CS --root-admin <DEPLOYER> [--go]` | hội đồng (3/5) qua `object_code_deployment::upgrade` | `upgrade_number` +1; kiểm cỡ payload (<55 KB, gói ≈ 41 KB) | Bytecode không đổi nên không cần lùi; chỉ chứng minh hội đồng nâng cấp được |
| c6 | `node scripts/council-setup.mjs status --env $PROD_ENV --wallets $COUNCIL_WALLETS` ; `CHAIN_ENV_FILE=$PROD_ENV scripts/deploy.sh verify --object <GOI_V3> --root-admin <HOI_DONG>` | không ký | `root_admin` = `<HOI_DONG>`, chủ object = `<HOI_DONG>`, compatible, source rỗng | — |

Lưu ý: `--root-admin <DEPLOYER>` ở c5 là giá trị `root_admin` lúc build gói (trùng lúc publish) để payload nâng cấp trùng bytecode.
Nếu mô phỏng `transfer-object` hay `accept-root` abort ⇒ DỪNG, báo (không thử tiếp). Thứ tự c1→c5 là bắt buộc; **chỉ chuyển
chủ object (c4) sau khi c3 xong** để hội đồng giữ quyền gốc trước.

Sau (c): giữ nguyên hội đồng cho mọi thao tác quản trị root từ nay; ví deployer không còn quyền gốc hay nâng cấp gói v3.

### (d) Neon: nhánh mới, áp schema v3 — [DUYỆT TỪNG LỆNH] — ví ký: không (CSDL)

- Tạo nhánh mới trên Neon (bảng điều khiển; tên theo mẫu `prod-v3-<ngày>`), **không xoá/sửa nhánh cũ** (`prod-20261204`).
  Dùng host KHÔNG có `-pooler` (kết nối trực tiếp).
- Điền `deploy/.env` (không commit): `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_SSLMODE=require` của nhánh MỚI.
- Áp lược đồ v3 **bằng `init-db.sh`, KHÔNG migration**:

```bash
./deploy/init-db.sh
```

- Kiểm: dòng cuối in `N bảng` (đối chiếu số bảng trong `db/schema.sql`); `psql` đọc thử vài bảng v3 (vd. bảng mới của
  schema v3) tồn tại. Không áp lên CSDL nhánh cũ.
- Lùi: bỏ nhánh Neon mới; nhánh cũ nguyên vẹn.

### (e) Cập nhật địa chỉ gói trong repo — [DUYỆT TỪNG LỆNH] — ví ký: không

`chain.env` chỉ `deploy.sh` được sửa; đường chính thức:

```bash
scripts/deploy.sh verify --object <GOI_V3> --root-admin <HOI_DONG> --write
```

Lệnh này verify xanh thì ghi `CONTRACT_ADDRESS=<GOI_V3>` vào `chain.env` và chạy `scripts/sync-chain-env.sh` (ghi
`backend-go/.env.example`, `frontend/.env.example`). Kiểm: sync in cảnh báo nếu `deploy/render.yaml` khác.

Sửa tay **`deploy/render.yaml`** (vùng cấm, cần duyệt): thay giá trị ngay sau `- key: CONTRACT_ADDRESS` bằng `<GOI_V3>`.
Kiểm: `grep -c <GOI_V3> deploy/render.yaml` = 1 (đúng như `deploy/check.sh` mục 1); `_kiem-thu.yml` kiểm `frontend/.env.example` khớp `chain.env`.

Commit: `chain.env`, hai `.env.example`, `render.yaml` + dọn địa chỉ cũ (mục 6) theo quy tắc ít commit. Lùi: đảo các dòng đã sửa bằng Edit/`git revert` của commit này.

### (f) Gộp dev → main — [DUYỆT TỪNG LỆNH] — ví ký: không

- Gộp `origin/main` vào dev trong **worktree riêng** (không ở cây chính đang bẩn): 3 hotfix main (e9a7704/12dead3, 4ff5641, 5aba0ad)
  đã có tương đương trên dev qua cherry-pick, nên đây chỉ là nối lịch sử. `git rm .github/workflows/ci.yml`
  (tương đương ở `ci-dinh-ky.yml`, `_kiem-thu.yml`); xung đột nội dung giữ bản dev/v3; chạy `mutation-anchors-check`.
- Push `main`. `ci-main` chạy kiểm thử; job `plan` thấy `db/schema.sql` đổi so với tag `deployed` ⇒ **dừng ở rào schema
  (exit 1) — đúng thiết kế**, không deploy.
- Cảnh báo `chain.env đã đổi` cũng xuất hiện (đúng).
- Lùi: nếu CI đỏ, sửa trên dev rồi push lại; chưa có gì được deploy.

### (g) Biến môi trường trên Render và Vercel — [DUYỆT TỪNG LỆNH] — ví ký: không

Render (bảng điều khiển dịch vụ `vnu-trust-go`):

| Biến | Giá trị |
|---|---|
| `CHAIN_FULLNODE`, `CHAIN_ID` | `https://api.testnet.aptoslabs.com/v1`, `2` (đổi từ Movement) |
| `GAS_TAP_KEY` | khoá ví vòi gas (mới; không phải deployer; thiếu thì vòi tắt) |
| `CHAIN_API_KEY` | khoá API Aptos, tuỳ chọn (tạo ở tài khoản Geomi/Aptos Build, khoá cho testnet); nâng hạn mức gọi fullnode, tránh 429 ẩn danh 40.000 đơn vị/300 giây/IP |
| `CONTRACT_ADDRESS` | `<GOI_V3>` (đổi) |
| `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | của nhánh Neon MỚI (đổi) |
| `JWT_SECRET` | đề xuất xoay (dữ liệu mới, đăng xuất mọi phiên cũ) |
| `VERIFY_ONCHAIN` | giữ `true` (production từ chối `false`) |
| `NODE_ENV`, `DID_METHOD`, `JWT_EXPIRY`, `TRUST_PROXY_HOPS`, `IPFS_PROVIDER`, `PINATA_JWT`, `IPFS_GATEWAY`, `FRONTEND_ORIGIN` | giữ nguyên (Go v3 không thêm/bỏ biến) |

Vercel (Root Directory `vnu-trust/deploy/vercel`, Node 24): đổi `VITE_CONTRACT_ADDRESS` = `<GOI_V3>` và `VITE_CHAIN_*` sang Aptos
(`VITE_CHAIN_FULLNODE`, `VITE_CHAIN_ID=2`, `VITE_CHAIN_EXPLORER=https://explorer.aptoslabs.com/txn`, `VITE_CHAIN_FAUCET` để trống); giữ `VITE_API_GO_URL`; tuỳ chọn `VITE_CHAIN_API_KEY` (khoá loại frontend tạo ở Geomi/Aptos Build, giới hạn origin `https://vnu-trust.vercel.app`); **kiểm `VITE_IPFS_GATEWAY` có đặt**. Đổi biến Vercel chưa đủ: phải build lại (bước h gọi hook).

Kiểm: đọc lại từng biến trên bảng điều khiển (không in `PINATA_JWT`, `DB_PASSWORD`, `JWT_SECRET`). Lùi: mục 4.

### (h) Triển khai đúng SHA — [DUYỆT TỪNG LỆNH] — ví ký: không

GitHub Actions → workflow **CI main** → Run workflow trên `main`, `trien_khai = true`. Hành vi (từ `ci-main.yml` / `_trien-khai.yml`):
chạy kiểm thử đầy đủ + e2e; xanh thì gọi Render hook với `ref=$GITHUB_SHA`, rồi Vercel hook; thành công thì đẩy tag `deployed`
đến SHA này. Kiểm: log in `Mốc deployed = <sha>`; Render báo build xong + health check xanh; Vercel build xanh. Lùi: mục 4.

### (i) Kiểm sau triển khai — [DUYỆT TỪNG LỆNH] — ví ký: không

```bash
WEB_URL=<URL_VERCEL> GO_URL=<URL_RENDER> ./deploy/check.sh
```

Gồm: `render.yaml` khớp `chain.env`, `/health` `verifyOnChain:true`, CORS đúng `WEB_URL`, giao diện trả 200 ở `/`, `/verify`.
Đối chiếu tay **ba nơi một địa chỉ**: `chain.env` = Render `CONTRACT_ADDRESS` = Vercel `VITE_CONTRACT_ADDRESS` (= `<GOI_V3>`).
Đối chiếu bản giao diện: `curl https://vnu-trust.vercel.app/MANIFEST.sha256` với manifest dựng lại (`scripts/build-manifest.sh`).

### (j) Test production (danh sách kiểm, thủ công + chỉ đọc nếu có thể)

Mỗi mục: ghi kết quả đạt/hỏng + ảnh/log; không dùng khoá deployer. Giao dịch ghi dùng ví thử của người dùng (có gas).

1. Đăng nhập bằng ví (ký nonce) — dải vàng `VERIFY_ONCHAIN=false` KHÔNG hiện.
2. Hội đồng: đề xuất một thao tác (vd. thêm quản trị viên) bằng council-1, phê duyệt đủ 3/5, thực thi; giao diện hiển thị đúng trạng thái; thiếu phiếu thì thực thi bị từ chối.
3. Quản trị viên: cấp quyền đơn vị cấp; danh sách quản trị đọc từ chuỗi (roster) đúng; đếm lời gọi fullnode không tăng theo số mục.
4. Cấp lô nhỏ (1–5 văn bằng) và lô lớn (đến 256; kiểm hạn mức payload) — txHash, gốc Merkle trên chuỗi.
5. Nhận qua hộp thư mù: ví người học nhận phong bì, giải mã, vào két.
6. Xác minh: ba nhóm (toàn vẹn, đơn vị cấp, hiệu lực) đạt; ngắt mạng chuỗi ⇒ `passed: null`, không "đạt".
7. Thu hồi một văn bằng ⇒ xác minh lại báo thu hồi; tạm ngưng/kích hoạt lại (chỉ quản trị viên); khối bit thu hồi mới khi bảng đã có.
8. Yêu cầu xác minh có điều kiện (`/request#r=…`): tạo, người học trả lời, phép "đáp ứng đúng yêu cầu".
9. In mã QR từ giao diện, quét lại mở đúng trang xác minh.
10. Tần suất fullnode: theo dõi 429 trong log Render khi mở danh sách quản trị và khi cấp lô; phải có thử lại, không lỗi người dùng.
11. Kiểm DB: nhánh Neon MỚI có dữ liệu thử; nhánh cũ **không** thay đổi.

### (k) Dựng demo thật trên production — [DUYỆT TỪNG LỆNH, CẦN BIẾN THỂ ĐƯỢC DUYỆT RIÊNG]

`scripts/dev-chain-seed.mjs` và `eval/live/dev-flow.mjs` **không dùng được** với gói production: sau (e) `chain.env` đã
chứa `<GOI_V3>` nên rào `chain-tx.mjs` tự từ chối (địa chỉ gói = `chain.env`). Hai hướng, chọn một, đều cần duyệt riêng:

1. **Biến thể "production có duyệt"**: fixer thêm công tắc rõ ràng (vd. `ALLOW_PRODUCTION_PACKAGE=<GOI_V3>` khớp đúng địa chỉ,
   in cảnh báo, chỉ chế độ `--dry` rồi `--go` từng bước). Rào hiện tại cố ý chặn để dev không chạm production; chỉ nới sau khi
   người dùng duyệt thiết kế.
2. **Dựng bằng giao diện thật** theo `docs/DEMO.md` (không script): tạo ví, đăng nhập, cấp quyền qua hội đồng, cấp văn bằng.

Dù chọn hướng nào: dùng ví demo riêng (không phải khoá hội đồng/deployer), không thu hẹp bất biến "không chuyển token"
(faucet chỉ cấp gas), và ghi lại mọi giao dịch (txHash) cho khoá luận.

## 4. Lùi bản

Chuỗi không lùi được, nhưng gói/hội đồng mới **bỏ lại** không ảnh hưởng gói cũ `0x9ef94ab3…` (vẫn nguyên).

1. Render: đặt lại `CONTRACT_ADDRESS`, `DB_HOST/NAME/USER/PASSWORD`, `JWT_SECRET` về giá trị cũ (nhánh Neon cũ `prod-20261204`).
2. Vercel: đặt lại `VITE_CONTRACT_ADDRESS` = `0x9ef94ab3…`.
3. Deploy lại **commit của tag `deployed` cũ** (đọc SHA trước khi làm bước h: `git rev-parse refs/tags/deployed` và lưu lại). Cách: Render
   Manual Deploy theo commit đó, Vercel Redeploy bản production cũ; hoặc chạy hook với `ref=<SHA cũ>` (chỉ khi người dùng duyệt).
4. Nếu đã đẩy tag `deployed` mới: đưa lại tag về SHA cũ (`git tag -f deployed <SHA cũ>` rồi push — cần duyệt).
5. Trong repo: `git revert` commit (e) để `chain.env`/`render.yaml` về `0x9ef9…`; CI chặn rào schema, deploy bằng bước (h) với SHA cũ.
6. Hội đồng, gói v3, nhánh Neon mới: để nguyên hoặc bỏ; không ảnh hưởng.
7. Dữ liệu phát sinh sau chuyển (văn bằng trên gói v3) **không** sang gói cũ: người dùng được báo trước.

## 5. Rủi ro

- **Tần suất fullnode.** Nút công khai giới hạn tần suất (production từng bị 429 và phải lùi bản). Chạy kiểm tuần tự, nghỉ giữa các lệnh;
  không chạy hai phiên đo chuỗi cùng lúc; mỗi bước (j) 10 theo dõi 429.
- **Khoá hội đồng một người giữ.** 5 khoá cùng một người giữ ở `~/.vnu-trust-council/` nghĩa là 3/5 **chỉ có hình thức**:
  không có tách quyền thật giữa các bên. Khi trình bày phải nói rõ đây là mô hình và nền cho việc phân phối khoá về sau.
  Kẻ lấy được tệp ví có 5 khoá ⇒ có quyền gốc + nâng cấp gói. Quyền 600, sao lưu ngoại tuyến, không chép vào repo/đám mây.
- **Gas.** Publish cần số dư deployer ≥ 0,5 APT (`VNU_MIN_BALANCE`, mặc định 50.000.000 octas); mỗi ví hội đồng ≥ 0,25 APT
  (create ~, phê duyệt, thực thi); nâng cấp qua hội đồng trần 2.000.000 đơn vị gas. Aptos testnet không có faucet API: token lấy
  qua trang faucet web (có hạn mức) rồi chuyển bằng công cụ; vòi gas của dịch vụ (`GAS_TAP_KEY`) cần nạp trước.
- **Nâng cấp qua hội đồng (~41 KB).** Công cụ giới hạn ~55 KB cho giao dịch thực thi (trần giao dịch 64 KB);
  gói lớn hơn cần đường chia nhỏ hoặc `create_transaction_with_hash` (đã dùng `withHash`); chưa kiểm trên Aptos testnet.
- **Mất ngưỡng = kẹt.** Mất 3 trong 5 khoá thì không còn ai đề cử root, thêm quản trị viên cấp cao, hay nâng cấp gói; không có
  đường cứu trong hợp đồng. Sao lưu cả 5 khoá ở hai nơi.
- **Multisig phải là địa chỉ mới** (công cụ đã kiểm: địa chỉ dự đoán chưa tồn tại).
- **Thứ tự c3 → c4:** chuyển object trước khi chấp nhận root khiến hội đồng giữ quyền nâng cấp mà chưa có root; làm đúng thứ tự.
- **Publish hỏng giữa chừng:** `verify --object` rồi mới ghi `CONTRACT_ADDRESS`.
- **Rào schema CI** dừng deploy ở (f) là đúng thiết kế; đừng "sửa" bằng cách bỏ rào.
- **Máy 3 GB RAM:** không chạy `aptos move test`/bộ đo song song khi làm các bước này.

## 6. Địa chỉ cũ cần dọn (sau (e), một commit)

Theo kiểm kê: `backend-go/` `keys_test.go`, `contracts-v2/README.md`, `docs/DEMO.md`, `docs/TAI-LAP.md`,
`eval/live/{config,demo-links,demo-share,reapprove-names}.mjs`; `deploy/HUONG-DAN-TRIEN-KHAI-V2.md` cần bản v3 (tệp này là bản v3).
