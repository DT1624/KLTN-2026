# Kế hoạch tái cấu trúc kiểm thử theo tầng — bản triển khai

> Trạng thái: **ĐÃ TRIỂN KHAI PHẦN LÕI, một phần HOÃN** (cập nhật 24/12/2026, vòng 147.5). Kế hoạch gốc (23/12, vòng 146) dựa trên
> kiểm kê thật; mục 8b chốt phạm vi lần này. Các mục 3.1, 3.2, 3.3, 4, 6, 7.0, 8, 8b dưới đây đã sửa cho khớp THỰC TẾ trên nhánh
> `f/v3-kiem-thu` (worktree `~/KLTN-wt/v3-go`); chỗ nào còn là dự kiến thì ghi rõ **HOÃN**.

## 1. Vấn đề (số đo thật 23/12)

| Khâu | Hiện tại | Nguyên nhân |
|---|---|---|
| `test.sh` đầy đủ | 62 bộ, ~10' | danh sách bộ viết tay, tuần tự, cổng/CSDL cố định |
| Đột biến | 935 mục: Move 271 (89'), Go 165 (58' song song), TS 423 (~60'), UI 76 (~4–7'/mục ⇒ ~5 h) | ~80 % là trùng với ca đã kiểm đúng thông điệp |
| e2e | 7 pha, 312 ca, ~25' | 263 chỗ `sleep` cứng, pha sau dựa trạng thái pha trước ⇒ chập chờn |
| Khung kiểm thử | 4 kiểu tự viết (`check`, `record`, `PASS/FAIL`, `rec`) | `test.sh` đếm ca bằng regex dòng cuối: đổi định dạng là gãy đếm mà vẫn xanh |
| Rác | fullnode giả v2 (`tests/e2e-ui/fake-chain.mjs`), `api/e2e.mjs` trùng `full-flow.mjs`, `tools/multisig-spike.mjs`, 3 bộ mồ côi không ai chạy (`vault-key-check.ts`, `fake-chain-v3-http.check.mjs`, `repo/ci-plan-check.sh`) | thêm bộ phải nhớ sửa `test.sh` |
| Cùng hành vi kiểm ở nhiều tầng | đổi khoá: 5 tầng; yêu cầu xác minh, hộp thư: 4 tầng; mã lỗi API: ~950 ca qua dịch vụ thật | không có quy tắc "một hành vi, một tầng chính" |

## 2. Quyết định chính: DÙNG LẠI NỘI DUNG, DỰNG LẠI CẤU TRÚC

Không viết lại từ đầu. Giá trị nằm ở các ca có **giá trị kỳ vọng tuyệt đối đo từ nguồn độc lập** (contract.mjs 681,
tx-binding 268, hơn 3.000 ca TS, 653 ca Move, fixture chuỗi thật `tests/fixtures/v3-chain`, véc-tơ chung Go↔TS); viết
lại là mất độ phủ và lặp lại lỗi "bịa kỳ vọng" (bài học 1). Cái làm lại: **tầng = thư mục**, harness chung, làn cổng/CSDL,
`impact.map`, CI theo tầng, đột biến lõi.

Quy tắc chuyển: **test mới viết theo cấu trúc mới ngay; test cũ chỉ chuyển khi chạm tới** (hoặc trong đợt dọn có kế hoạch).
Một ca cũ chỉ được bỏ khi ca thay thế ở tầng giữ **đã đỏ khi gỡ rào** (biên bản trong `tests/MIGRATION.md`).

## 3. Phân loại: mỗi tầng một thư mục, mỗi hành vi một tầng chính

### 3.1. Tầng ↔ thư mục ↔ lệnh ↔ CI (THỰC TẾ)

`test.sh` **duyệt thư mục và hậu tố**, không liệt kê tên bộ. Thêm tệp vào đúng thư mục là được chạy; bộ kiểm mồ côi
(`tests/static/orphan-check.mjs`) đỏ nếu có tệp test không bộ nào chạy. Có **năm tầng**, không có tầng `chain`/`IC`:

| Tầng | Thư mục / glob | Lệnh | Job CI | Chặn |
|---|---|---|---|---|
| `static` | gofmt + vet, tsc, `tests/static/*`, `tests/fakes/*.check.mjs`, abi-check, neo đột biến | `test.sh --tier static` | `static` (cùng `repo`) | push |
| `unit` | Move (`contracts-v2/tests`, `aptos move test`), Go (`go test -json`, đếm cả skip), TS (`frontend/tests/*.ts` + `frontend/tests/unit/**/*.test.ts`) | `test.sh --tier unit` | `unit` | push |
| `repo` | `tests/repo/*-check.*` (deploy.sh CLI giả, cách ly IPFS, manifest build, kế hoạch CI, Move chỉ ASCII, địa chỉ hợp đồng, cấu hình Vercel) | `test.sh --tier repo` | `static` | push |
| `api` | `tests/api/*.mjs` trên CSDL riêng; **dòng đầu `// PROFILE: offline\|strict-live\|strict-fake\|pinata-fake`** nói bộ cần dịch vụ Go nào (thay cho tầng `IC`/thư mục `api/chain/`); tuỳ chọn `// NEEDS: network\|build`, `// ORDER: n` | `test.sh --tier api` | `api` (MỘT job; **không có `--shard` cho api**) | push |
| `system` | `tests/e2e-ui/*` (giữ tên thư mục, **không** đổi thành `tests/system`); pha khai ở `tests/e2e-ui/phases.tsv` | `tests/e2e-ui/run.sh [--shard E1..E4]` (hoặc `test.sh --tier system`) | `system` ×4 (E1 = 1 a2, E2 = 2, E3 = 3, E4 = v3 yc dk) | **PR vào main** |
| đột biến lõi | `tests/mutation/core.py` (133 mục: Move 24, Go 65, TS 40, UI 4); bản cũ ở `tests/mutation/engine/` | `core.py --files …` / `--all` / `make mut` | `dot-bien-loi` (job `chon` + `dot-bien-move\|go\|ts\|ui`) | **PR vào main** |
| chạy tay | `tests/tools/` (đo, thăm dò), `eval/` | tay / định kỳ | `dinh-ky` | không |

`--shard` chỉ tồn tại ở `tests/e2e-ui/run.sh`. `test.sh --only` nhận `<tầng>/<bộ>`, tên tầng (`api` = cả 17 bộ api), tên bộ không trùng,
và bước cũ qua `step:<tên>` (`step:api` = chỉ profile offline; `contract service frontend deploy chain` và số 1–6 vẫn dùng được).

Hỗ trợ dùng chung (không phải tầng): `tests/lib/` (harness.mjs, batch-builder.mjs, v3svc, seed, envelope, impact.sh, gojson.mjs),
`tests/fakes/` (MỘT fullnode giả v3, hai cửa: trong tiến trình + HTTP), `tests/fixtures/`, `frontend/tests/support/`.

### 3.2. Quy ước tên (THỰC TẾ)

- Tệp theo **chức năng**, không theo đợt: Go `<tệp mã>_test.go` cạnh tệp mã; TS `frontend/tests/<tên>-check.ts` (cũ, giữ) hoặc
  `frontend/tests/unit/<module>.test.ts` (mới, `node:test`); API `tests/api/<tính-năng>.mjs`; Move `<module>_<chủ đề>_tests.move`.
  Mã đợt (P4, 145.x) chỉ ở chú thích.
- Bộ được gọi bằng `<tầng>/<tên bộ>` (`api/contract`, `unit/verify-check`, `static/guard-check`, `repo/ci-plan-check`).
  Mã ca do harness in: `<tầng>.<bộ>-<nn>` (vd `static.harness-selfcheck-07`). Các nhãn `UG/UT/IA/IC/S<NN>` của bản kế hoạch gốc **không dùng**.
- Pha hệ thống: tên trong `tests/e2e-ui/phases.tsv` (`1 2 3 v3 yc a2 dk`); vùng S01–S10 và `tests/SYSTEM-TESTS.md` **HOÃN** (chưa có).

### 3.3. Thêm tính năng thì thêm test ở đâu (MỘT chỗ chính + tối đa một ca khói)

| Thay đổi | Chỗ chính (tầng) | Ca khói được phép | Dòng `impact.map` |
|---|---|---|---|
| Rào quyền / bất biến Move | `unit/move` (ca `expected_failure(abort_code)`) | abi-check tự đối chiếu | `sources/x.move -> move,abi` |
| Hàm thuần Go | `unit/go-test`: bảng ca cạnh tệp mã | — | `internal/<gói>/x.go -> go` |
| Tuyến API mới / đổi | `unit/go-test` httptest: mã + thông điệp + thứ tự kiểm rẻ→đắt | 1 dòng `api/contract` | `handlers/x.go -> go,api:contract` |
| Đối chiếu giao dịch (txHash, người gửi, tham số) | `unit/go-test` với fullnode giả | 1 ca `api/tx-binding` (profile `strict-fake`) | `chain/* -> go,chain:tx-binding` |
| Hàm thuần TS (lib) | `unit/<module>-check` hoặc `frontend/tests/unit/<module>.test.ts` | — | `src/lib/x.ts -> ts:x` |
| Bất biến Go ↔ TS | véc-tơ chung `frontend/tests/fixtures` + 1 test mỗi phía | — | `fixtures/* -> go,ts ; SENSITIVE` |
| Luồng nhiều dịch vụ + CSDL | tầng `api`: `tests/api/<tính-năng>.mjs` | — | `handlers/x.go -> api:x` |
| Phụ thuộc cấu hình / chế độ (VERIFY_ONCHAIN, Pinata giả) | tầng `api`, profile `strict-live` / `strict-fake` / `pinata-fake` | — | `config/* -> chain` |
| Trang / luồng người dùng | tách logic xuống `unit` TS; phần luồng = 1 ca ở một pha `system` | — | `pages/x.tsx -> system:<pha>` |
| Script triển khai, CLI, cấu hình triển khai | tầng `repo` (`tests/repo/<tên>-check.sh`) | — | `scripts/* -> repo` |
| Rào **"lặng lẽ đạt"** (gỡ rào mà kết quả vẫn ra đạt) | ca ở tầng chính + **1 mục `core.py`** gắn tệp nguồn | — | cột đột biến |
| **Thêm một bộ `api`** | thêm tệp `tests/api/<tên>.mjs` có dòng đầu `// PROFILE: …` (không sửa `test.sh`) | — | thêm dòng `tests/impact.map` nếu có tệp nguồn riêng |
| **Thêm một pha e2e** | thêm MỘT dòng vào `tests/e2e-ui/phases.tsv` + tệp kịch bản (không sửa `run.sh`, `_kiem-thu.yml`) | — | `pages/x.tsx -> system:<id pha>` |

Quy trình một tính năng: viết test → ĐỎ (bằng chứng, thay cho viết mục đột biến) → viết mã → XANH →
`test.sh --changed` (tự nâng lên cả nhóm + abi khi đụng vùng nhạy cảm, và GỢI Ý `make mut`; không tự chạy đột biến) → push (hook `--pre-push`) → CI.

### 3.4. Ca đang trùng tầng: giữ ở đâu, co ở đâu (định hướng; nhãn tầng đọc theo 3.1 — **HOÃN**, làm khi chạm)

| Hành vi | Giữ (tầng chính) | Co lại |
|---|---|---|
| Mã + thông điệp lỗi từng tuyến (contract 681 + tx-binding 268) | `unit/go-test` bảng ca httptest | `api` còn 1 ca khói/tuyến (~30); tx-binding còn khói ở profile `strict-fake` — **HOÃN** (làm khi chạm; hiện contract/tx-binding vẫn giữ nguyên) |
| Đổi khoá (5 tầng) | `UT` key-rotation + verify-key-rotation; `UG` login_rotate_cache | `IA` 1 mạch khói; `S08` 1–2 ca người dùng |
| Yêu cầu xác minh (4 tầng) | `UG` vprequest (nộp 1 lần, đọc xong xoá); `UT` ký/đối chiếu | `IA` 1 mạch khói (đồng hồ giả bỏ 52 s); `S09` luồng |
| Hộp thư mù | `UG` checkBatch*/ack; `UT` quét/mở | `IA` giữ mạch đầu-cuối + kiểm đường truy vấn mù (bài học 24) |
| Phát hiện sửa văn bằng | `UT` verify-check | tamper-check còn 3–5 ca khói |
| Merkle / tiết lộ chọn lọc | véc-tơ chung + mỗi phía 1 bộ | batch-builder giữ làm cài đặt độc lập duy nhất phía API |
| Hiển thị trang xác minh | `UT` verify-view-check | ca `S04` chỉ kiểm chuỗi nhãn đã có ở verifyView ⇒ bỏ (lập bảng ca↔ca trước) |
| Cấp lô ngắt giữa chừng | `UT` issue-batch-check | `S02` 1 ca "Ghi tiếp chỉ mục" |
| Phân trang (120 ca) | `UG` services.Store | `IA` 5–10 ca |
| `api/e2e.mjs` ≡ `api/full-flow.mjs` | full-flow | bỏ e2e.mjs |

## 4. Đột biến: 935 → 133 mục lõi (đã làm; 78 mục A + mục C giữ tạm)

Thực tế `core.py --list --all` = **133 mục**: Move 24, Go 65, TS 40, UI 4 (gồm nhóm A "rào lặng lẽ đạt" và nhóm C giữ tạm; con số kế hoạch gốc
~78 chỉ là nhóm A). Bảng dưới là kiểm kê kế hoạch gốc.

| Bộ | Tổng | A giữ (→ core.py) | B bỏ | C viết 1 ca rồi bỏ |
|---|---|---|---|---|
| Move | 271 | 20 | 247 | 4 |
| Go | 165 | 27 | 105 | 33 (gom 9 ca) |
| TS | 423 | 26 | 385 (ước) | 12 (ước) |
| UI | 76 | 5 → chuyển thành đột biến TS ở `verifyView.ts` | 71 (bố cục/nhãn, không phải rào) | — |

- **A** = rào "lặng lẽ đạt" / quyền cốt lõi: hỏi lại trạng thái chuỗi (chống phát lại), người gửi + tham số giao dịch,
  hội đồng (owners, success thật), khoá lúc neo / khoá hiện hành, ma trận thu hồi, chữ ký + bit danh sách trạng thái,
  bước Merkle, "chuỗi không trả lời ⇒ không đạt", vault AAD, tiết lộ chọn lọc, Data Integrity. Danh sách đủ trong
  `DECISION_LOG.md` vòng 146 / `tests/mutation/core.py` khi viết. Mỗi mục gắn **tệp nguồn** để chọn theo diff PR.
- **B** = đã bị bắt bởi ca nêu đúng rào (Move: 393 `expected_failure` đều có `abort_code`; Go/TS: ca kiểm đúng mã +
  thông điệp). Biên bản "mục X bị ca Y bắt": log Move/Go lượt 23/12 dùng được ngay; TS chạy lại một lượt in tên ca.
- **C** = 49 mục chỉ bị bắt gián tiếp: viết ca riêng (Move 4 ca giá trị tuyệt đối; Go tách subtest trong 9 test có sẵn;
  TS 12 ca) → đỏ khi gỡ rào → bỏ mục.
- Thời gian `core.py`: ước kế hoạch ~26' cho ~78 mục; với 133 mục **chưa đo lượt `--all` đầy đủ ở bản này** (đo bằng `make mut-all`, ghi vào `DECISION_LOG.md`); theo diff PR dùng `make mut` / `core.py --files`.
- Đột biến tự động (Stryker, gremlins): **không dùng** cho toàn bộ (tests TS là script, không có phân tích độ phủ theo
  đột biến ⇒ hàng chục giờ; Go phải build lại từng mục). Có thể thử theo diff ở định kỳ sau này, chỉ báo cáo.
- `tests/mutation/{contracts,backend,frontend,ui}.py` đã chuyển vào `tests/mutation/engine/` (`engine/` = bộ máy đột biến theo loại do `core.py` nạp, kèm biên bản `engine/BIEN-BAN.md`; thêm mục mới vào `core.py`, không vào `engine/`); `_guard.py` giữ,
  `mutation-anchors-check.py` sửa theo `core.py` (bài học 36). 49 ca C **HOÃN** (viết dần; xong ca nào thì gỡ mục C tương ứng).

## 5. Ca tồn đọng: quyết định

| Ca | Quyết định | Việc |
|---|---|---|
| **X2.3** (401 sau "Khoá ví") | **Giữ ca, sửa SẢN PHẨM** | Lỗi nhỏ, không phải lỗ bảo mật, không dính rào P4: `lock()` xoá phiên + cache, nhưng `useQuery(["holder","shares"])` ở `Holder.tsx:112` thiếu `enabled` ⇒ tải lại không token ⇒ 401. Sửa: query cần đăng nhập phải `enabled` theo ví/phiên; rà mọi `useQuery` cùng kiểu; `request()` không gửi tuyến cần phiên khi không có phiên. Ca: unit TS (đỏ trước) + e2e chờ URL `/wallet` thay `sleep(300)` |
| **X2.2** (ERR_ABORTED/EMPTY_RESPONSE ~190 s sau điều hướng) | Giữ ca, sửa hạ tầng test | fullnode giả: `keepAliveTimeout ≥ 65 s`; `cleanup()` chờ mảnh chạy xong mới tắt dịch vụ |
| **SEG-KN** (checkbox còn khoá sau 90 s, chỉ khi chạy gộp) | Giữ ca, sửa test | mảnh/seed riêng, không dựa két/ví của pha trước; chờ trạng thái chuỗi thay vì thời gian |
| **Y31** | Xong | đã chờ có hạn |
| Lượt mốc `ui.py` đỏ | Bỏ cùng `ui.py` | 5 mục A chuyển sang TS; còn lại hết là đột biến bố cục |
| 3 bộ mồ côi | Đưa vào tầng (vault-key-check → `UT`; fake-chain-v3-http.check → `IC`; ci-plan-check → `R`) | bước kiểm mồ côi chặn tái diễn |

## 6. CI theo tầng (sửa `.github/workflows/`, giữ nguyên cơ chế deploy)

| Tệp | Việc | Nội dung |
|---|---|---|
| `ci-dev.yml` | SỬA → **T1** | push ≠ main + PR vào dev: `static` · `unit` (Move, Go, TS) · `api` (1 job gộp, chia 3 mảnh khi cần). Không e2e, không deploy, không đột biến |
| `ci-pr-main.yml` | **MỚI → T2** | PR vào main, KHÔNG lọc `paths`: job `plan` (git diff có/không `vnu-trust`) → `T2` (static, unit, api, system E1–E4) + `dot-bien-loi` (job `chon` rồi `core.py --files <diff>` theo loại mã có mục) có `if:`; `khoi-chuoi-that` **chỉ báo cáo** (chưa chạy chuỗi thật: cần gói v3 đã publish); job `ket-qua` luôn chạy và tổng hợp. **Bắt buộc đạt: `ket-qua`** |
| `ci-main.yml` | SỬA nhẹ | push main: static + unit + api + system → `_trien-khai.yml` (giữ `if:` và `permissions` hiện có) |
| `ci-dinh-ky.yml` | SỬA → **T3** | 2 tuần/lần + chạy tay: `core.py --all`, chuỗi thật đủ, đo, quét phụ thuộc; đỏ ⇒ tự mở issue kèm khoảng commit |
| `_kiem-thu.yml` | SỬA | tách job `static` / `unit` / `api` (MỘT job, không matrix) / `system` (matrix mảnh E1..E4); gọi `test.sh --tier …`; `STRICT_COUNT`, `FAIL_ON_SKIP` đặt ở env |
| `_dot-bien.yml` | SỬA | job `chon` (`core.py --list … --json` → loại nào có mục) + 4 job theo loại, mỗi job gọi `core.py --kind <loại>` (`--files` hoặc `--all`) thay 4 tệp cũ |
| `_trien-khai.yml` | **GIỮ NGUYÊN** | so tag `deployed`, rào `db/schema.sql`, ghi tag |
| `scripts/ci-plan.sh` | SỬA | đọc `tests/impact.map` (một nguồn sự thật cho máy và CI) |

- **Không job `continue-on-error` trong `_kiem-thu.yml`** (che lỗi điều kiện deploy `needs.kiem-thu.result == 'success'`).
- **Required check** cho PR vào main: **chỉ `ket-qua`** (job tổng hợp luôn chạy; các tên cũ `T2 / static`, `T2 / unit`, `T2 / api`,
  `T2 / system (E1..E4)`, `dot-bien-loi / dot-bien-*` KHÔNG bắt buộc từng cái vì job con bị bỏ qua khi PR chỉ đổi tài liệu). **Người
  dùng tự bật** ở GitHub → Settings → Branches → Require status checks.
- Phút CI (repo riêng, 2.000/tháng, ước, đo lại sau đợt 2): T1 ~15'/push × 40 ≈ 600 · T2 ~80' × 6 PR ≈ 480 · push main
  ~50' × 6 ≈ 300 · T3 ~120' × 2 ≈ 240 ⇒ **~1.600**. Nếu vượt: T1 bỏ chia mảnh API, T3 một tháng/lần.

## 7. Máy (L1–L3)

### 7.0. Chỉ ba lệnh phải nhớ (một điểm vào: `make test…`)

| Khi nào | Lệnh | Làm gì (tự chọn, không phải nhớ bộ nào) |
|---|---|---|
| Đang viết mã, muốn biết có hỏng gì | `make test` | = `test.sh --changed`: đọc tệp đã đổi so với nhánh gốc → `impact.map` → chạy đúng bộ liên quan; đụng vùng nhạy cảm tự thêm cả nhóm + abi và **gợi ý** `make mut` (không tự chạy đột biến); không khớp luật nào ⇒ tĩnh + unit; không có gì để chạy ⇒ in `KHÔNG CÓ GÌ ĐỂ CHẠY (so với <mốc>)`, không in `TẤT CẢ ĐẠT` |
| Trước khi push | (tự động) | hook pre-push gọi `test.sh --pre-push` (tĩnh + mọi unit, ~3–4'); không phải gõ |
| Muốn chạy hết như CI (hiếm) | `make test-all` | = `test.sh` đầy đủ mọi tầng kể cả hệ thống, tự dọn |

Mọi lệnh khác (`--tier`, `core.py --files`, `tests/e2e-ui/run.sh --shard`) là **lệnh nội bộ cho CI**, không
phải nhớ; `make help` liệt kê. Gộp: 4 tệp đột biến → 1 `core.py` (CI tự gọi theo diff); `tests/e2e-ui/run.sh` chạy qua
`test.sh --tier system`; `frontend/tests/*.ts` chạy qua `--tier unit` (không gọi từng tệp); bước kiểm mồ côi bảo đảm
tệp mới tự được nhặt. Cuối lượt luôn in một bảng: tầng, số bộ, số ca, thời gian, và **lệnh để chạy lại riêng bộ đỏ**; bộ unit/api thoát 0 mà không đếm được ca hiện cột `KHÔNG ĐẾM ĐƯỢC` (đỏ khi `STRICT_COUNT=1`); dòng cuối liệt kê bộ BỎ kèm lý do.

- `test.sh --changed`: đọc `tests/impact.map` (bản nháp trong log 146.1), chạy bộ ứng với tệp đổi; đụng vùng nhạy cảm
  (`contracts-v2/sources`, `internal/{auth,chain,merkle,disclosure}`, `src/lib/{verify,merkle,bcs,vcCrypto,selectiveDisclosure,dataIntegrity,keyRotation}`,
  `db/schema.sql`, fixtures chung) ⇒ thêm cả nhóm + abi + mục `core.py` của tệp đó; không khớp dòng nào ⇒ `--quick`.
- Hook `--pre-push` = `--tier static,unit` (~3–4'). Tự bỏ qua (exit 0, in lý do) khi mọi commit sắp đẩy không đụng `vnu-trust/` (ca kiểm `tests/repo/prepush-hook-check.sh`).
- Làn (**HOÃN**, chưa làm): `LANE=i` ⇒ `PORT_BASE=4200+20·i`, `DB_NAME=vnu_trust_test_i`, `UI_DB=vnu_trust_ui_i`; mọi bộ đọc cổng từ môi trường
  (bỏ 4011/4096/4099/4180… ghi cứng). Cho phép chạy song song có kiểm soát RAM, và CI chia mảnh.
- Harness `tests/lib/harness.mjs` (check/section/finish, in `a/b DAT|LOI`, JSON, exit code đúng) thay 4 kiểu cũ; `test.sh`
  đọc JSON thay vì regex dòng cuối. Unit TS mới dùng `node:test` (Node 24 có sẵn, không thêm phụ thuộc).
- e2e: hàm `until(cond, {timeout, label})` có sẵn; lint `tests/static/no-hard-sleep.mjs` chỉ cho số `sleep`/`waitForTimeout`/`new Promise(…setTimeout…)` GIẢM so với `sleep.baseline.json` (baseline hiện 293 chỗ, luật quét mới); mỗi mảnh tự seed **HOÃN**.

## 8. Các đợt (mỗi đợt kết thúc bằng `test.sh` đầy đủ xanh + CI xanh trên nhánh)

| Đợt | Việc | Ước | Rủi ro |
|---|---|---|---|
| 0 | Sửa X2.3 (sản phẩm), X2.2, SEG-KN, Y31 đã xong; một lượt e2e trọn xanh | 0,5 ngày | thấp |
| 1 | harness.mjs; `test.sh` duyệt thư mục + `--tier/--changed/--shard` (giữ `--quick/--only/--integration` cũ); `impact.map`; hook pre-push; kiểm mồ côi; xoá rác v2 + đổi tên v2.mjs/gd5; dời live-* vào tools | 2 ngày | thấp: bộ không đổi nội dung |
| 2 | Làn cổng/CSDL; `tests/fakes/` một fullnode giả; e2e → `tests/system` 4 mảnh, `until()`, seed riêng; **CI theo tầng** (6 tệp workflow + ci-plan.sh) | 3 ngày | trung bình |
| 3 | Đột biến: biên bản B (TS chạy 1 lượt in tên ca); viết 49 ca C; `core.py` 78 mục; chuyển 4 tệp cũ vào `engine/`; sửa anchors | 2 ngày | thấp |
| 4 | Hạ dần xuống unit: bảng ca Go cho mã lỗi tuyến (thay phần lớn contract.mjs, tx-binding), đồng hồ giả cho 5 bộ TS chậm, co ca trùng theo 3.4 (có bảng ca↔ca) | làm dần khi chạm | cao nếu bỏ ca API trước khi ca Go đỏ→xanh tương đương |

Trạng thái các đợt (24/12): đợt 1 **xong** (trừ dời `legacy/`: KHÔNG làm); đợt 2: `tests/fakes/` xong, CI theo tầng xong, làn cổng/CSDL và đổi `e2e-ui`→`system` **HOÃN/KHÔNG**;
đợt 3: `core.py` (133 mục) + `engine/` xong, 49 ca C **HOÃN**; đợt 4 **HOÃN** (làm khi chạm).

Sau đợt 3 cập nhật `vnu-trust/CLAUDE.md` (tiêu chí "xong" mục 2 điểm 4–5: bỏ "mọi rào mới có đột biến", thay bằng
"đỏ trước khi sửa"; chỉ thêm mục `core.py` cho rào lặng lẽ đạt) và đề xuất sửa `../CLAUDE.md` mục 4–5 cho người dùng duyệt.

## 8b. Phạm vi LẦN NÀY (rút gọn theo giá trị, 23/12 tối)

Tiêu chí chọn: chỉ làm cái trực tiếp phục vụ 5 mong muốn — (1) phân loại rõ, biết thêm test ở đâu; (2) ít lệnh;
(3) CI chạy đúng; (4) dọn tệp rối; (5) bớt thời gian chờ — với ít xáo trộn nhất (mỗi lần dời tệp là phải sửa neo đột
biến, CI, docs và chứng minh số ca không đổi).

| Việc | Làm? | Lý do |
|---|---|---|
| `test.sh` nhặt theo thư mục/hậu tố + `--tier/--changed/--pre-push/--list`, bảng cuối có lệnh chạy lại | **LÀM** | lõi của (1)(2): thêm tệp là chạy, hết danh sách tay |
| `make test` / `make test-all` / hook pre-push / `make help` | **LÀM** | (2) |
| `tests/impact.map` + `repo/ci-plan-check.sh` kiểm nó | **LÀM** | (2)(5) |
| Kiểm mồ côi + nối 3 bộ mồ côi; `guard-check` tự nhặt (đang sót 5 bộ) | **LÀM** | lỗ thật |
| Harness chung | **LÀM** tệp `harness.mjs`; chỉ chuyển bộ MỚI + bộ chạm tới; `test.sh` đọc JSON nếu có, không thì regex cũ | tránh sửa ~100 tệp một lúc |
| Dời `frontend/tests/*.ts` vào `legacy/` | **KHÔNG** | 150+ dòng import đổi, không thêm giá trị: phân loại bằng hậu tố (`*-check.ts`, `*.test.ts` = bộ; helper → `support/`) |
| 5 helper TS → `frontend/tests/support/` | **LÀM** | ~20 dòng import; để kiểm mồ côi phân biệt helper/bộ |
| Đổi `tests/e2e-ui` → `tests/system` | **KHÔNG** | đụng CI, `ui.py`, docs, eval; tên hiện tại đã rõ. Ghi trong bảng tầng: `e2e-ui` = tầng hệ thống |
| Tách `tests/api/chain/` | **KHÔNG** — dùng dòng đầu `// PROFILE: …` | `test.sh` cần biết dịch vụ nào, không cần thư mục |
| `tests/fakes/` (một fullnode giả v3) + xoá fake-chain v2 | **LÀM** | 2 bản fullnode giả gây nhầm |
| Xoá `api/e2e.mjs` (chuyển ~6 ca thiếu sang security-regression), `tools/multisig-spike.mjs`; đổi tên `v2.mjs`→`batch-builder.mjs`, `gd5.mjs`→`batch-check-audit.mjs` | **LÀM** | (4) |
| Dọn tệp rối: `test.sh` (viết lại), `e2e-ui/run.sh` (bảng pha thay if/elif, bỏ biến chết), `phase3.mjs` (mã chết DEPS/closure, sql riêng), `strict-mode.mjs` (SKIP không tính) | **LÀM** | (4), rủi ro thấp |
| Dọn tệp rối khác (`contract.mjs` dbq*, `spawn-backend`, `bundle.ts`, `phase1` harness) | **HOÃN** — làm khi chạm | lợi ích nhỏ so với công kiểm |
| Đột biến: `core.py` = 78 mục A **+ 49 mục C giữ tạm** (đánh dấu "chờ ca"); 4 tệp cũ → `engine/` | **LÀM** | (5): từ ~6 h còn ~40'; không mất độ phủ vì C chưa bỏ |
| Viết 49 ca C | **HOÃN** — viết dần, mỗi ca xong thì gỡ mục C | |
| CI: sửa đường dẫn/lệnh theo `test.sh` mới; `ci-pr-main.yml` (T2: e2e + đột biến lõi theo diff, bắt buộc); thêm pha `v3` vào ma trận e2e; định kỳ 2 tuần | **LÀM** | (3) |
| Làn cổng/CSDL, chia e2e 4 mảnh độc lập, thay 263 `sleep` | **HOÃN** (đợt sau) | phục vụ song song hoá; CI đã chia 2 mảnh. Riêng SEG-KN/X2.2 sửa tối thiểu nếu còn đỏ |
| Hạ ca API xuống unit Go, co ca trùng 5 tầng | **HOÃN** — làm khi chạm (quy tắc 3.3 áp cho mã mới) | rủi ro mất độ phủ cao nếu làm gấp |

Trạng thái HOÃN (24/12): dọn tệp rối khác; 49 ca C (mục C của `core.py` còn giữ); làn cổng/CSDL; e2e độc lập từng mảnh + thay `sleep` (chỉ có lint
chặn tăng, baseline 293); hạ ca API xuống unit Go. Đã làm thêm ngoài bảng: bộ `repo` cho Move chỉ ASCII, địa chỉ hợp đồng, cấu hình Vercel
(thay bước inline ở CI); `STRICT_COUNT`; job `plan`/`ket-qua` ở `ci-pr-main.yml`; job `chon` ở `_dot-bien.yml`.

Ước: 5–7 giờ (gồm kiểm). Thứ tự: (a) `test.sh`+make+impact.map+mồ côi+guard-check+harness → (b) dời/xoá/đổi tên + dọn
tệp rối → (c) `core.py` → (d) CI → (e) rà soát độc lập → (f) `make test-all` + `core.py --all` một lượt.

## 9. Cần người dùng quyết

1. Duyệt bản này (đặc biệt: dùng lại + chuẩn hoá, bỏ 737 mục B + 71 mục UI sau khi có biên bản).
2. Bật required checks ở GitHub khi T2 chạy được (sau đợt 2).
3. T3 hai tuần/lần (thay thứ Hai hằng tuần) để vừa hạn mức phút CI.
4. Thứ tự với việc gộp: làm trên `f/v3-kiem-thu` rồi gộp chung với v3 vào `dev`, hay gộp v3 trước (cần xử lý
   `vnu-trust/docs/DEMO.md` chưa commit ở cây chính).
