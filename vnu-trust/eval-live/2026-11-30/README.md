# Đo trên hệ thống thật (30/11/2026)

Bộ script `scripts/live-eval/` đo hệ thống **đã triển khai**, không đo bản dev:

| Thành phần | Địa chỉ |
|---|---|
| Backend Go | `https://vnu-trust-go.onrender.com/api` (`VERIFY_ONCHAIN=true`, Pinata thật, giới hạn `/auth/*` 20/phút/IP, chung 300/phút burst 60) |
| Giao diện | `https://vnu-trust.vercel.app` |
| CSDL | Neon (Postgres) |
| Hợp đồng (object) | `0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e` |
| Root (grant_admin) | `0x0ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3` |
| Fullnode | `https://testnet.movementnetwork.xyz/v1`, chain id 250 |

Script **không có khoá root**. `grant_admin` do người dùng chạy bằng CLI (lệnh được script in ra).
Mọi giao dịch ký trong tiến trình bằng `@noble` qua `/transactions/encode_submission`, không dùng Aptos SDK.
Mã tái dùng nguyên văn từ giao diện (`frontend/src/lib/{wallet,vcCrypto,merkle,verify,bcs,vcid}.ts`).

## Rào an toàn

- Từ chối chạy nếu `API_BASE` trỏ `localhost:4000/4001` (trừ khi `ALLOW_DEV=1`).
- Trước mọi việc: `/health` phải trả `backend=go`, `verifyOnChain=true`, và view `get_root_admin` phải bằng root ở trên.
- Ví sinh ngẫu nhiên, lưu ở `~/.vnu-trust-live/wallets.json` (thư mục 700, tệp 600, **ngoài repo**). Khoá không bao giờ
  được in; mọi tệp kết quả được lọc khoá/JWT/ackSecret/khoá chia sẻ trước khi ghi.
- Đăng nhập cách nhau ≥ 6,5 s (đồng hồ đơn điệu trong tiến trình, mốc `~/.vnu-trust-live/last-login` giữa các tiến trình).
- 429 tự thử lại; số 429 được đếm và **không** tính vào độ trễ. Render ngủ đông: GET gặp 502/503/504 thử lại tối đa 3 lần.

## Thứ tự chạy

Tất cả chạy từ `vnu-trust/frontend` (để `tsx` nạp được mã TypeScript của giao diện):

```bash
cd ~/KLTN/vnu-trust/frontend
TSX=../backend/node_modules/.bin/tsx
```

1. **Chuẩn bị ví** (in địa chỉ bank/admin và lệnh nạp tiền):
   `$TSX ../scripts/live-eval/00-prepare.mjs`
   Người dùng chạy lệnh in ra:
   `cd ~/.vnu-trust-deployer && movement account transfer --account <BANK> --amount 800000000 --profile deployer --url https://testnet.movementnetwork.xyz/v1 --assume-yes`
2. **(tuỳ chọn, đúng một lần) thử faucet**: `$TSX ../scripts/live-eval/00-prepare.mjs --faucet-test`
   → `raw/faucet-test.json` (từ chối chạy lại nếu tệp đã có; `FORCE=1` để ghi đè).
3. **Cấp gas cho admin + DID của admin**: `$TSX ../scripts/live-eval/00-prepare.mjs --fund`
   (chờ bank có ≥ 3 MOVE, tối đa `WAIT_MIN` phút). Script in lệnh người dùng chạy:
   `cd ~/.vnu-trust-deployer && movement move run --function-id <PKG>::authority::grant_admin --args address:<ADMIN> --profile deployer --url https://testnet.movementnetwork.xyz/v1 --assume-yes`
4. **Kiểm quyền admin**: `$TSX ../scripts/live-eval/00-prepare.mjs --check-admin`
   (`is_active_admin` trên chuỗi + `/auth/me` trả vai trò `admin`).
5. **Các lượt đo độc lập** (mỗi lượt: issuer + 3 holder + verifier mới; bank cấp issuer 1,0, holder 0,1, verifier 0,05 MOVE):
   `ROUND=1 $TSX ../scripts/live-eval/01-round.mjs` rồi `ROUND=2 …`, `ROUND=3 …` (tối thiểu 3, nên 5 lượt).
   Mỗi lượt tốn ~1,6 MOVE từ bank và ~10 phút (đăng nhập có nhịp, chờ liên kết hết hạn 62 s). `K256=1` thêm lô 256 (gas > 200000; chỉ khi cần).
6. **Độ trễ tuyến đọc công khai** (30 mẫu/tuyến, ≤ 3 yêu cầu/giây):
   `ROUND=1 $TSX ../scripts/live-eval/02-latency.mjs`. Để có mẫu "lạnh" của Render, chạy sau ≥ 15 phút không gọi
   (yêu cầu đầu của tiến trình được gắn `cold`); cần mã chia sẻ còn hạn (TTL 3600 s) thì chạy trong 1 giờ sau lượt tương ứng.
7. **Tổng hợp** (không cần mạng): `node ../scripts/live-eval/summarize.mjs`
   → `summary.json` và `live-v2-compatible.json` (khoá `runs`, `tx`, `verify` như `tools/plot_v3.py`).
   Với `verify`, `ms` là **netMs** (đã trừ 250 ms nghỉ giữa các view); thời gian thực nằm ở `msWall`.

Kết quả thô: `raw/round-<n>.json`, `raw/api-<n>.json`, `raw/prepare-*.json`. **Không** ignore: số liệu cần giữ.

## Luồng đầy đủ (03-flows)

`03-flows.mjs` kiểm các luồng ngoài đường chính (F1 DID, F2 nhiều admin, F3 vòng đời issuer, F4 uỷ quyền hai cấp,
F5 văn bằng + trạng thái, F6 bản trình bày, F7 mất khoá, F8 biên giới backend, F9 chuyển root). Mỗi **ca** ghi
`{id, group, desc, expect, actual, ok}` vào `raw/flows-<PHASE>.json`; ca âm khẳng định **mã abort hex + tên hằng số**
(bảng ở `lib.mjs`, đối chiếu `contracts-v2/sources/utils/errors.move`) hoặc **mã HTTP + thông điệp**. Ca loại
`observe` chỉ ghi nhận hành vi thật (không đạt/hỏng). Dòng cuối mỗi pha: `N/M ca đạt, K quan sát`.

Một số thao tác chỉ **root** làm được (`grant_admin`, `approve_issuer` mask 33, `revoke_admin`, `admin_*_did`,
`propose_root`/`cancel_root_transfer`) và script không có khoá root, nên luồng chia **pha**. Cuối pha có thao tác root,
script ghi `eval-live/2026-11-30/root-plan.jsonl` rồi dừng; người dùng chạy `root-ops.sh`; pha sau đọc
`root-result.json` **nhưng không tin tệp đó một mình**: từng giao dịch được đọc lại bằng `/transactions/by_hash`
(thành công, người gửi = root, đúng hàm, đúng tham số) và bằng view trên chuỗi.

Từ `vnu-trust/frontend` (cùng `TSX` như trên):

| Pha | Việc | Thao tác root sau pha |
|---|---|---|
| `PHASE=A` | gom vốn (`04-sweep` nếu bank < 3 MOVE), sinh ~22 ví + DID, F1, F3, F5, F6, F8, F4 (cấp lại âm), F3 issuer hết hạn | R1–R5: `grant_admin` A2/A3/A4/A5, `approve_issuer` P mask 33 |
| `PHASE=B` | kiểm R1–R5; F2 (đa admin), F4 (uỷ quyền), F7 (mất khoá) | R6–R8: `revoke_admin` A3, `admin_suspend_did` A4, `admin_revoke_did` A5 |
| `PHASE=C` | kiểm R6–R8; F2 phần mất quyền | R9: `admin_reactivate_did` A4 (+ R10 `propose_root` nếu `ROOT_TRANSFER=1`) |
| `PHASE=D` | kiểm R9; A4 có lại quyền; tổng kết (`ROOT_TRANSFER=1`: F9 phần 1) | (`ROOT_TRANSFER=1`) R11: `cancel_root_transfer` |
| `PHASE=E` | chỉ khi `ROOT_TRANSFER=1`: kiểm R11; F9 phần 2 | không |

```bash
cd ~/KLTN/vnu-trust/frontend
TSX=../backend/node_modules/.bin/tsx
PHASE=A $TSX ../scripts/live-eval/03-flows.mjs      # in ra "THAO TAC ROOT can nguoi dung ..."
cd .. && bash scripts/live-eval/root-ops.sh --dry   # xem trước các lệnh (không gửi)
! bash scripts/live-eval/root-ops.sh                # NGƯỜI DÙNG chạy: gửi giao dịch bằng khoá root
cd frontend && PHASE=B $TSX ../scripts/live-eval/03-flows.mjs   # rồi C, D (E)
```

- Bật F9: thêm `ROOT_TRANSFER=1` cho **mọi** pha (A đến E). F9 chỉ đề cử rồi huỷ; **không bao giờ** gửi `accept_root`
  (`lib.mjs` từ chối, chỉ mô phỏng).
- `root-ops.sh` chỉ chạy tối đa 20 dòng một lần, chỉ 8 hàm trong danh sách cho phép, chỉ địa chỉ ví thử trong
  `raw/flows-state.json` (mục `wallets`) và khác root; cấm transfer/publish/upgrade/`accept_root`/`init_*`; gọi
  `(cd ~/.vnu-trust-deployer && movement move run --profile deployer --assume-yes --function-id <PKG>::<fn> --args …)`,
  ghi `root-result.json` (id đã `ok` thì bỏ qua khi chạy lại; id lỗi được chạy lại).
- Trạng thái liên pha: `raw/flows-state.json` (tên + địa chỉ ví, **không** khoá/JWT). Khoá ở `~/.vnu-trust-live/wallets.json`.
  Chạy lại pha A cần `FORCE=1` (tạo bộ ví mới, cất kế hoạch cũ thành `*.bak-<stamp>`).
- Gom vốn thủ công: `$TSX ../scripts/live-eval/04-sweep.mjs [--dry]` (chuyển số dư > 0,02 MOVE của mọi ví thử, trừ
  bank và admin A1, về bank; ghi `raw/sweep.json`).
- Vốn ước tính cho một lần chạy đầy đủ: ~1,5 MOVE cấp cho ví thử + ~0,3 MOVE cho admin A1; phí thật ~0,1–0,2 MOVE.
- Ba chỗ ghi nhận thực tế (`observe`, không phải đạt/hỏng): phát lại `approve_issuer` cùng `txHash` (nghi 201 lần hai);
  `POST /issuer/credentials/{id}/revoke` của issuer **hết hạn** (nghi lệch: CSDL còn vai trò issuer); cửa sổ đệm vai trò
  5 s sau khi admin bị thu hồi.
- Thay đổi so với đề bài: `admin_revoke_did` thử trên A5 (không phải A4) để A4 chỉ bị khoá rồi mở lại; A3 sau khi bị
  thu hồi nhận `NOT_AUTHORIZED` (0x3f3) ở `approve_issuer` (không phải 0x3f2), nên 0x3f2 được kiểm ở `suspend_issuer`,
  `admin_revoke_root` và `reinstate`.

## Tên khoá giao dịch (tương thích `plot_v3.py`)

`register_did`, `approve_issuer`, `anchor_batch(<k>)` (k = 1, 4, 16, 64; +256), `status_list::suspend`,
`status_list::reinstate`, `status_list::revoke` (1 chỉ số, issuer), `status_list::revoke(16) issuer`,
`status_list::revoke(64) admin`, `admin_revoke_root`, `revoke_issuer`. `grant_admin` **không** có (do người dùng chạy).
`reissue` chưa được đo trong bộ này. `bank_transfer(...)` là phí cấp gas của bộ đo, không phải thao tác của ứng dụng.

## Ghi chú

- `grant_admin` không vào `audit_log`: tuyến `POST /admin/authority/admins` cần token root; ví root nằm ở máy người dùng
  nên không có lượt ghi chỉ mục. Chuỗi mới là nguồn sự thật (`is_active_admin`); `/auth/me` đồng bộ vai trò theo chuỗi.
- `update_did_document` không có tuyến chỉ mục phía backend, nên không đo.
- Dữ liệu thử **tồn tại vĩnh viễn** trên chuỗi (DID, gốc Merkle, trạng thái) và trên Pinata (DID doc). Mỗi lượt để lại
  ~4 DID, 4–5 lô neo, hàng trăm bit trạng thái đã dùng/thu hồi, và vài MOVE dư trong ví lượt (khoá ở `wallets.json`).
- "Nhóm đơn vị cấp đỏ" sau `revoke_issuer`: kiểm tra *"Đơn vị cấp còn được tin cậy"* là **cảnh báo** (`advisory`), không
  làm `overallValid` đổi; script ghi riêng `overallValid` và danh sách cảnh báo đỏ.
- Mỗi lượt dùng lô k = 1/4/16 cho h1 (để xác minh nhiều văn bằng một người) và k = 64 (+256) chia vòng cho 3 holder
  (chỉ xử lý 3 phong bì đầu mỗi holder để khỏi vượt hạn mức 300 yêu cầu/phút).
- Thời điểm xác minh phía trình duyệt gồm cả khoảng nghỉ 250 ms giữa các view (`VIEW_GAP_MS`, mặc định 250) để không
  bị fullnode công khai giới hạn tần suất; `netMs` đã trừ khoảng nghỉ đó.
- Giả định chưa kiểm khi viết (không chạy được lệnh): định dạng `/mint` của faucet, mã lỗi chính xác của liên kết hết hạn
  (mong đợi 410), TTL tối thiểu 60 s của `ttlSeconds`, và giới hạn kích thước thân yêu cầu của Render với lô 256.

## Kết quả chạy (30/11/2026)

- Lượt 1 (09:08–09:12 UTC, commit cccbb09): 97/103 bước. 6 bước hỏng: 4 bước `/did/resolve` (gateway công cộng
  trả 429 cho IP Render, đã sửa ở commit 1fa3779: chế độ pinata lưu kèm bản sao vào `ipfs_objects`) và 2 bước T10
  (lỗi script, mở liên kết sớm 1 s trước hạn, đã sửa). Số đo giao dịch của lượt 1 vẫn hợp lệ.
- Lượt 2–6 (09:29–09:55 UTC, commit 1fa3779): mỗi lượt 103/103 bước, 21 giao dịch, 0 lần 429.
- `summary.json` gộp cả 6 lượt cho giao dịch (n = 6, `register_did` n = 24); bước API và xác minh chỉ tính mẫu đạt.
- `anchor_batch(1)` tốn gas hơn `anchor_batch(4)` vì là lần neo đầu tiên của một issuer mới (khởi tạo tài nguyên
  danh sách trạng thái); các lần sau không tốn phần này.
- Phí thật toàn đợt ≈ 6 × 0,053 MOVE (giá gas 100 octa).

## Kết quả kiểm luồng đầy đủ (03-flows, 30/11/2026)

- Pha A 101/110 → 9 ca hỏng do bộ test (simulate không hạ trần gas theo số dư, fullnode trả INSUFFICIENT_BALANCE trước khi
  chạy tới abort); sửa `lib.mjs`, chạy lại ở pha A2: 14/14. Pha B 83/83, C 26/26, D 4/4.
- Root chạy 9 thao tác qua `root-ops.sh` (R1–R9, đều thành công, hash ở `root-result.json`). Không chạy F9 (chuyển root).
- Tổng hợp theo nhóm ở `flows-summary.json`: **222 ca đạt, 0 hỏng, 9 quan sát** (ca "quan sát" ghi hành vi thực tế
  ở chỗ đặc tả không quy định cứng, vd phát lại `approve_issuer` cùng txHash ⇒ 201, idempotent).
