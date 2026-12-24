# Tái lập kết quả VNU-Trust

Tài liệu này liệt kê phiên bản mã, môi trường, lệnh và dữ liệu thô để dựng lại các kết quả trong khoá luận. Mọi lệnh chạy từ `vnu-trust/` (ký hiệu `$K` là `../KLTN_TranAnhDuong_22028334/`) trừ khi ghi khác. Chỗ ghi "(cần kiểm)" là chưa xác nhận được bằng đọc mã.

## 1. Phiên bản mã

| Mục | Giá trị |
|---|---|
| Commit | `fd9bdef` (nhánh `main`) |
| Kho | https://github.com/DT1624/KLTN-2026 (nhánh `main`) |

> **Ghi chú v3:** các số đo ở đây là của gói v2 trên Movement testnet (lô tối đa 256, chỉ số chọn ngẫu nhiên trong khối,
> `get_verify_bundle`, `get_root_indices`, root là ví đơn). Gói v3 đang chạy trên Aptos testnet đổi các điểm đó: lô tối đa 1024 với dải
> chỉ số liên tục (`next_index`), root là Hội đồng đa chữ ký, lý do chỉ là mã (`reason_code`/`reasonCode`), đọc gộp
> `get_verify_bundle_multi`, `get_batch_status`, `get_identity`. Số đo v3 phải đo lại, không dùng lệnh `eval/v2`, `eval/live` cũ nguyên văn.

## 2. Mạng và gói hợp đồng

| Mục | Giá trị | Nguồn |
|---|---|---|
| Mạng | Aptos testnet, chain id 2 (số đo cũ ở Movement testnet, chain id 250) | `chain.env` |
| Fullnode | `https://api.testnet.aptoslabs.com/v1` | `chain.env` |
| Gói production (v3) | `0x6d9b64dc728b78814222f1fa295f98317f720fdc4caaf1f15f4a2143b476ac14` | `chain.env` |
| Gói dev (nhánh `dev`) | `0x4dea68fe63040bd4b38fcf0aa894e0ce025ac8a7b96c25a13afc0a0366406231` | `chain.dev.env` |
| Gói production cũ (số đo `eval/results`, Movement testnet) | `0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630` | |
| Gói v2 thử (số đo Chương 4, `data/eval-v2`, Movement testnet) | `0x1fce8a069d49911a3421d882eff46da74be5c83d08072dc14b96b61cddd4779c` | `../CLAUDE.md` (không có trong `.env`) |

Lưu ý: `eval/live/config.mjs` có giá trị mặc định `CONTRACT_ADDRESS` là một gói cũ; khi chạy bộ đo `eval/live` luôn đặt `CONTRACT_ADDRESS` tường minh (gói của đợt đo). Biến `EVAL_DATE` cũng phải đặt (mặc định của script là một thư mục khác), vì nó chọn thư mục `eval/results/<EVAL_DATE>/`.

## 3. Môi trường

| Thành phần | Yêu cầu | Nguồn |
|---|---|---|
| Go | `go 1.25.0`, `toolchain go1.26.12` (tự tải khi `GOTOOLCHAIN=auto`); đặt `GOFLAGS=-mod=mod` | `backend-go/go.mod`, `../CLAUDE.md` |
| Node | 22 trở lên (`package.json` không khai `engines`) | `README.md` |
| Postgres | 16 (`postgres:16-alpine`), container `vnu_trust_postgres`, DB/user `vnu_trust` | `docker-compose.yml` |
| Docker | cần cho CSDL và `test.sh` | `README.md` |
| Move | `aptos` CLI (framework ghim commit `be243488`); chỉ ASCII trong mã Move | `contracts-v2/README.md` |
| Gói npm | `npm install --cache <thư mục tạm>` nếu cache npm có tệp của root; `tests/` có `node_modules` riêng (kèm `tsx`) | `../CLAUDE.md` |
| Khoá luận | Tectonic (XeLaTeX) ở `~/.local/bin/tectonic`, phông Times New Roman, Python 3; bản Word cần thêm `pandoc` | `$K/README.md` |
| Máy đo | 3 GB RAM, 4 lõi (bộ đo ghim CPU: dịch vụ và Postgres ở lõi 0,1; bộ sinh tải ở lõi 2,3) | `eval/v2/run-go.sh` |

## 4. Lệnh tái lập

### 4.1 Kiểm thử và đột biến

Các lệnh chạy tuần tự, không song song (cổng và CSDL cố định).

| Mục đích | Lệnh | Đầu ra / tiêu chí |
|---|---|---|
| Toàn bộ kiểm thử (CSDL, cổng riêng, tự dọn) | `./scripts/test.sh` | dòng cuối `TẤT CẢ ĐẠT`, exit 0 |
| Chỉ phần tĩnh | `./scripts/test.sh --quick` | dòng cuối `TẤT CẢ ĐẠT` |
| Chỉ một tầng / một bộ | `./scripts/test.sh --tier api` · `--only api/contract` · `--changed` (theo tệp đã đổi) | bảng tổng kết cuối lượt; `--only api` = cả tầng api (bước cũ: `--only step:api`) |
| Giao diện bằng trình duyệt thật | `./tests/e2e-ui/run.sh` | ghi `tests/e2e-ui/out/report-phase1.json`; các pha sau (cần kiểm: cách chọn pha) |
| Neo đột biến (vài giây, có trong `test.sh --quick`) | `python3 tests/repo/mutation-anchors-check.py`; riêng lõi: `python3 tests/mutation/core.py --kiem-mau` | mọi mẫu còn áp được; mục lệch in `LỆCH` |
| Đột biến lõi theo tệp đã đổi | `make mut` (hoặc `python3 tests/mutation/core.py --files <tệp đổi>`); chọn loại: `make mut K=ts` | mọi mục bị bắt (exit 0); 1 = có mục sống; 2 = vỡ |
| Đột biến lõi toàn bộ (133 mục: Move 24, Go 65, TS 40, UI 4) | `make mut-all` (hoặc `python3 tests/mutation/core.py --all [--kind move\|go\|ts\|ui]`) | mọi mục bị bắt; chạy tuần tự |
| Danh sách mục lõi | `python3 tests/mutation/core.py --list [--all\|--files …] [--json]` | mỗi mục: id, loại, nhóm, tệp nguồn, bộ test bắt |
| Test Move | `cd contracts-v2 && aptos move test --skip-fetch-latest-git-deps` | xanh |

### 4.2 Số đo Chương 4 (gói v2 thử, không ghi lên chuỗi)

| Mục đích | Lệnh | Đầu ra / tiêu chí |
|---|---|---|
| Tải và quy mô dữ liệu, backend Go (E: mức đồng thời × tuyến; D: 10^3..10^5 văn bằng) | `OUT_DIR=<thư mục> ROUNDS=10 N=1000 ./eval/v2/run-go.sh [sweep\|scale\|all]` | `sweep-go.json`, `scale-go.json` trong `OUT_DIR`. Tự dựng CSDL `vnu_trust_eval`, cổng 4021, `VERIFY_ONCHAIN=false`, tự dọn. Ghi `state-go.json` (có token) rồi xoá |
| Chi phí phía chuỗi: độ trễ view, gas mô phỏng `anchor_batch` | `CONTRACT_ADDRESS=0x1fce… ISSUER=0x… ISSUER_PUB=0x… OUT_DIR=<thư mục> node eval/v2/chain-sim.mjs` | `chain-sim-r*.json`. Chỉ đọc và mô phỏng, không gửi giao dịch. Biến tuỳ chọn `N_VIEW` (30), `GAP_MS` (250). Chạy một phiên một lúc (nút công khai giới hạn tần suất) |
| Chi phí máy khách: mật mã, Merkle, xác minh, ma trận giả mạo, máy xác nhận, dải bit | `cd frontend && OUT_DIR=<thư mục> ../tests/node_modules/.bin/tsx tools/eval-client.mts` | `client-r*.json`. Mỗi lần chạy là một lượt độc lập; `REPS` (30), `VIEW_MS` (250). Không cần dịch vụ |
| Quét hộp thư mù phía ví | `cd frontend && OUT_DIR=<thư mục> ROUNDS=10 SIZES=1000,10000,100000 ../tests/node_modules/.bin/tsx tools/eval-inbox.mts` | `inbox-scan.json` (cần kiểm: tên tệp đầu ra; `data/eval-v2/inbox-scan.json` đã có) |
| Số lời gọi chuỗi của bộ xác minh theo U×B | `cd frontend && ../tests/node_modules/.bin/tsx ../eval/v2/verify-calls.mts [--out <tệp>]` | kiểm `views = 1 + 2B + 6U`, `http = U`; mặc định ghi `$K/data/eval-v2/verify-calls.json`; exit 1 nếu có ô thường không đạt. Không cần mạng. |

### 4.3 Số đo hệ thống thật (production, có giao dịch thật)

Bộ lệnh ở mục 4.3 và 4.4 viết cho gói v2 trên Movement testnet (gói production cũ ở mục 2); chưa chuyển sang v3.

Cần ví đo ở `$LIVE_HOME` (ngoài repo, quyền 700/600; khoá không được in) và đặt `EVAL_DATE`, `CONTRACT_ADDRESS`. Mặc định API là dịch vụ Render, giao diện là Vercel, fullnode là testnet. Giao dịch thật là công khai và không lùi được: mỗi lần chạy cần được người dùng duyệt. Chạy từ `frontend/` bằng `../tests/node_modules/.bin/tsx ../eval/live/<tệp>` (trừ khi ghi khác).

| Bước | Tệp | Gửi giao dịch? | Việc làm / đầu ra |
|---|---|---|---|
| 00 | `00-prepare.mjs [--faucet-test \| --fund \| --check-admin]` | `--fund` có (cấp gas, đăng ký đơn vị, `register_did`); `--faucet-test` gọi faucet một lần; mặc định chỉ in | Chuẩn bị ví bank và admin. Việc cần khoá root (nạp tiền, `grant_admin`) script chỉ in lệnh cho người dùng chạy |
| 01 | `01-round.mjs` (`ROUND`, `K_LIST`, `BIG_HOLDER`, `REVOKE_BIG`) | Có | Một lượt đo độc lập: đơn vị cấp, 3 người học, bên xác minh; neo lô k=1..256, thu hồi, xác minh. Ghi `raw/round-<ROUND>.json` |
| 02 | `02-latency.mjs` (`ROUND`, `N=30`) | Không (chỉ GET) | Độ trễ tuyến đọc công khai, tuần tự, dưới 3 yêu cầu/giây. Ghi `raw/api-<ROUND>.json` |
| 03 | `03-flows.mjs` (`PHASE=A..E`, `ROOT_TRANSFER`, `FORCE`) | Có | Luồng đầy đủ: vòng đời vai trò, uỷ quyền, trạng thái văn bằng, mất khoá, chuyển gốc. Pha có thao tác root thì dừng và ghi `root-plan.jsonl`; người dùng chạy `bash eval/live/root-ops.sh` rồi chạy pha kế |
| 04 | `04-sweep.mjs [--dry]` | Có (chuyển số dư ví đo về bank để dùng lại; không phải chức năng ứng dụng) | Gom số dư, ghi `raw/sweep.json` |
| 05 | `05-anchor-small.mjs` (`PLAN`, `MAX_TX`, `MAX_SPEND_OCTAS`, `DRY=1`) | Có (trừ `DRY=1`) | Neo lô nhỏ trên đơn vị đã có dải bit; ghi `extra/anchor-small.json` |
| 06 | `06-newapi.mjs` (sau 03 pha D) | Có | Ca `get_root_indices`, `renew_issuer`, tạm ngưng cả lô; ghi `raw/newapi.json` |
| 08 | `08-extra-tx.mjs` (`N=12`, `RUN`) | Có | Lặp `renew_issuer`, `reissue`, suspend/reinstate theo lô; ghi `extra/extra-tx-<RUN>.json` |
| 09 | `node eval/live/09-txtable.mjs` (`EVAL_DATE`, `LIVE_HOME`, `CONTRACT_ADDRESS`, `SINCE`) | Không (chỉ GET fullnode) | Bảng giao dịch đầy đủ: `tx-table.json`, `tx-table.md`, `gas-total.json` |
| 10 | `node eval/live/10-report.mjs` (`EVAL_DATE`) | Không, không mạng | Gộp số liệu chính: `SO-LIEU.md`, `so-lieu.json` |
| 11 | `cd frontend && CONTRACT_ADDRESS=<…> ../tests/node_modules/.bin/tsx ../eval/live/11-verify-scale.mjs --go [--runs 9] [--combos 1x1,1x4,2x4,4x4,2x8]` | Không (chỉ view và GET). Không có `--go` thì chỉ in kế hoạch, chạy được bằng `node` | Thời gian xác minh trong trình duyệt theo (U đơn vị × B lô) trên dữ liệu đã neo thật; ghi `eval/results/2026-12-05-a3/raw/verify-scale.json`, không ghi đè nếu đã có; dùng `--out-dir` để ghi thư mục mới. Khi đo đặt `VIEW_GAP_MS=250` |
| Phụ | `fee-breakdown.mjs`, `summarize.mjs`, `stats.mjs`, `selftest.mjs`, `demo-probe.mjs` | (cần kiểm: cách chạy và đầu vào) | `fee-breakdown.json`, `summary.json` của mỗi đợt; `selftest.mjs` là tự kiểm của bộ đo |
| UI | xác minh qua giao diện công khai, 12 lượt | (cần kiểm: tệp sinh `ui/runs/run-*.json`) | `ui/runs/run-*.json` |

### 4.4 Demo liên kết xác minh

| Mục đích | Lệnh | Đầu ra / tiêu chí |
|---|---|---|
| Xem kế hoạch | `cd frontend && CONTRACT_ADDRESS=0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630 ../tests/node_modules/.bin/tsx ../eval/live/demo-share.mjs` | chỉ in kế hoạch, không gửi gì |
| Chạy thật | cùng lệnh, thêm `--go` | Giao dịch thật trên gói production (cấp gas, `register_did`, `approve_issuer`, 3 `anchor_batch`, một lần thu hồi). Tạo 4 liên kết: L1 hợp lệ; L2 sửa điểm; L3 bị thu hồi; L4 đơn vị giả. Liên kết và QR ghi vào `.run/demo-<ngày>/` trong repo |

Script từ chối chạy nếu `CONTRACT_ADDRESS` không phải gói production cũ ghi trong lệnh, nên chưa dùng được với gói đang chạy.

### 4.5 Dựng khoá luận

```bash
cd ../KLTN_TranAnhDuong_22028334
python3 tools/plot_v3.py     # đọc data/eval-v2/            -> generated/eval/
python3 tools/plot_live.py   # đọc ../vnu-trust/eval/results/<EVAL_LIVE> -> generated/live/ (EVAL_LIVE mặc định 2026-12-04)
./build.sh                   # main.tex -> build/main.pdf, sao bản nộp sang out/
python3 tools/make_docx.py   # bản Word (chạy build.sh trước; cần pandoc)
```

Tiêu chí: `build.sh` ra PDF; `generated/` chỉ sinh bằng công cụ, không sửa tay.

## 5. Dữ liệu thô

### 5.1 `$K/data/eval-v2/` (số đo Chương 4, gói v2 thử)

| Nhóm tệp | Số lượng | Sinh bởi |
|---|---|---|
| `client-r1.json` … `client-r20.json` | 20 lượt | `frontend/tools/eval-client.mts` |
| `chain-sim-r1.json` … `chain-sim-r3.json`, `chain-r3.log` | 3 lượt | `eval/v2/chain-sim.mjs` |
| `sweep-go.json`, `scale-go.json` | 1 + 1 | `eval/v2/run-go.sh` (qua `tests/tools/eval-load-go.mjs`) |
| `inbox-scan.json`, `inbox-scan.log` | 1 + 1 | `frontend/tools/eval-inbox.mts` |
| `live-v2.json` | 1 | giao dịch thật trên gói thử, làn Go (trích từ nhật ký; chỉ `plot_v3.py` đọc, bảng `tab-live` hiện không dùng) |
| `mutation-move.log`, `mutation-go.log` | 1 + 1 | `tests/mutation/engine/contracts.py`, `engine/backend.py` (nay gộp vào `core.py`) |
| `verify-calls.json` | 1 | `eval/v2/verify-calls.mts` |

### 5.2 `vnu-trust/eval/results/` (hệ thống thật)

| Thư mục | Nội dung chính |
|---|---|
| `2026-12-04/` (đợt chính, `plot_live.py` đọc mặc định) | `raw/round-1..10.json`, `raw/api-1..10.json`, `raw/flows-A..D.json`, `raw/newapi.json`, `extra/anchor-small.json`, `extra/extra-tx-run1,2.json`, `ui/runs/run-1..12.json`, `fee-breakdown.json`, `gas-total.json`, `tx-table.{json,md}`, `summary.json`, `so-lieu.json`, `SO-LIEU.md`, `PROGRESS.md`, `root-plan.jsonl`, `root-result.json`. Có `extra/failed-*` (lượt 10 hỏng đã loại, `plot_live.py` đọc `raw/round-*.json`) |
| `2026-12-01/` (đợt đối chiếu, gói trước) | `summary.json`, `fee-breakdown.json`, `fee-breakdown-all.json`, `live-v2-compatible.json`, `raw/round-7..11.json`, `extra/ui-runs/`, `extra/anchor-small*.json` |
| `2026-12-05-a3-gap250/`, `2026-12-05-a3-gap250-b/` | `raw/verify-scale.json` của `11-verify-scale.mjs --go` (giãn 250 ms giữa các lời gọi view để tránh 429), gộp 18 lượt. Thư mục `2026-12-05-a3/` (không giãn, đa số mẫu 429) không dùng, không đưa vào repo |

`eval/results/` là số đo thật, chỉ đọc; đợt đo mới ghi vào thư mục mới.

### 5.3 Ánh xạ tệp dữ liệu → hình/bảng (`$K/generated/`)

`tools/plot_v3.py` (đầu vào `data/eval-v2/`; cũng ghi `generated/eval/numbers.tex`, `summary.json`):

| Đầu vào | Tệp sinh | Nhãn LaTeX |
|---|---|---|
| `client-r*.json` | `tab-crypto.tex` | `tab:v3-crypto` |
| `client-r*.json` | `fig-merkle.tex` | `fig:v3-merkle` |
| `client-r*.json` | `tab-tamper.tex` | `tab:v3-tamper` |
| `client-r*.json` | `tab-oracle.tex` | `tab:v3-oracle` |
| `client-r*.json` | `fig-statuslist.tex` | `fig:v3-statuslist` |
| `sweep-go.json` | `fig-sweep.tex` | `fig:v3-sweep` |
| `scale-go.json` | `fig-scale.tex` | `fig:v3-scale` |
| `inbox-scan.json` | `tab-inbox.tex` | `tab:v3-inbox` |
| `chain-sim-r*.json` | `fig-gas.tex` | `fig:v3-gas` (không còn dùng trong `main.tex`, `plot_v3.py` không ghi tệp) |
| `client-r*.json` + `chain-sim` | `fig-verify-k.tex`, `fig-verifypath.tex` | `fig:v3-verify-k`, `fig:v3-verifypath` (không còn dùng) |

`tools/plot_live.py` (đầu vào `eval/results/<EVAL_LIVE>/`; cũng ghi `generated/live/numbers-live.tex`):

| Đầu vào | Tệp sinh | Nhãn LaTeX |
|---|---|---|
| `fee-breakdown.json` + `extra/anchor-small.json` | `tab-anchor-fit.tex` | `tab:live-anchor-fit` |
| `fee-breakdown.json` | `fig-anchor-gas.tex` | `fig:live-anchor-gas` |
| `fee-breakdown.json` + `extra/anchor-small.json` | `fig-pervc.tex`, `fig-storage.tex`, `tab-cost.tex` | `fig:live-pervc`, `fig:live-storage`, `tab:live-cost` |
| `summary.json` | `fig-verify.tex` | `fig:live-verify` |
| `raw/round-*.json` + `summary.json` | `tab-e2e.tex` | `tab:live-e2e` |
| `raw/round-*.json` | `fig-txlat.tex` | `fig:live-txlat` |
| `fee-breakdown.json`, `extra/extra-tx-run*.json` | `tab-tx-gas.tex` | `tab:live-tx-gas` |
| `raw/flows-*.json`, `raw/newapi.json`, `ui/runs/run-*.json`, `gas-total.json` | số trong `numbers-live.tex` | (macro, không phải hình) |

## 6. Giới hạn khi tái lập

- Nút công khai giới hạn tần suất: chỉ chạy một phiên đo hoặc thăm dò chuỗi mỗi lúc, đo tuần tự, có thử lại; tách mã 429 ra khỏi số đo (nâng hạn mức khi đo tải dịch vụ cục bộ, như `run-go.sh`).
- Máy 3 GB RAM, 4 lõi: không chạy song song nhiều `aptos move test`, đột biến hay bộ đo. `test.sh`, `eval/v2/run-go.sh`, `tests/e2e-ui/run.sh` dùng cổng cố định nên không chạy cùng lúc.
- Số báo cáo là trung vị và độ phân tán của nhiều lượt độc lập; kết quả của một lượt đơn lẻ có thể lệch.
- Giao dịch thật trên testnet công khai, không lùi được; số đo hệ thống thật cần ví có gas riêng và quyền admin/root trên chuỗi mà script không có (root chạy bước riêng).
