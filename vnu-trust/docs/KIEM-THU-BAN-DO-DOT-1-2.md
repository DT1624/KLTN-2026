> Mảnh e2e đã chốt (E4 = v3 yc dk; E1 = 1 a2, E2 = 2, E3 = 3): nguồn thật là `tests/e2e-ui/phases.tsv`, bảng A1 dưới đây (E4 = `yc dk v3`) đã cũ.

# Bản đồ thực thi đợt 1–2 (tái cấu trúc kiểm thử)
> **Phạm vi đã rút gọn (KE-HOACH mục 8b) ĐÈ lên bản đồ này**: KHÔNG dời `legacy/`, KHÔNG đổi `e2e-ui`→`system`, KHÔNG tách `api/chain/` (dùng `// PROFILE:`), HOÃN làn cổng/CSDL (4 mảnh e2e E1..E4 ĐÃ có, theo `phases.tsv`). Phần còn lại dùng như hướng dẫn.
>

> Nguồn: phân tích 147.1a (chỉ đọc). Kế hoạch: `docs/KE-HOACH-KIEM-THU-TANG.md`. Số dòng là tại 691cdc2 — luôn `grep`
> lại trước khi sửa. Đường dẫn tính từ `vnu-trust/`; workflow ở `../.github/workflows/`.

## 0. Quyết định Supervisor cho các điểm mở

| # | Điểm | Quyết định |
|---|---|---|
| A1 | CI không chạy pha `v3` | mảnh E4 = `v3 yc dk` (theo `phases.tsv`) |
| A2 | 3 bộ mồ côi (`vault-key-check.ts`, `fake-chain-v3-http.check.mjs`, `repo/ci-plan-check.sh`) | chạy riêng lấy đường cơ sở TRƯỚC khi nối; đỏ ⇒ báo, không nới |
| A3 | `deploy.sh:202` gọi `tests/repo/abi-check.mjs` | KHÔNG dời `tests/repo/` |
| A4 | `guard-check.mjs` TARGETS thiếu 5 bộ | nhặt theo thư mục `tests/api/**/*.mjs` |
| A5 | `go test` SKIP im lặng khi thiếu PG | `go test -json`, đếm skip; `FAIL_ON_SKIP=1` trên CI |
| A6 | mã ngoài tests import tệp test (`scripts/lib/localnet-wallet.mts:18`, `eval/live/dev-flow.mjs:37`, `eval/live/demo-links.mjs:262-264`) | sửa cùng lúc; `eval/live/measure-verify-ui.mjs` (đường tuyệt đối cây chính) ghi nhận, sửa khi gộp |
| A7 | định kỳ hằng tuần | đổi 2 tuần/lần (đã chốt) |
| A8 | làn đụng cổng `song-song.py` | `LANE ≤ 3` ở đợt 2; `core.py` dùng LANE ở đợt 3 |
| — | `movement move test` trên CI | CI chỉ `aptos`; máy chạy cả hai khi đổi `contracts-v2/` (L2) |
| — | `e2e-ui` → `system` | đổi thư mục, GIỮ tên pha; thêm `tests/system/phases.tsv` (id, tệp, env, cần khởi động lại go, mảnh) làm nguồn duy nhất cho `run.sh` + kiểm mồ côi. Mảnh: E1=`1 a2`, E2=`2`, E3=`3`, E4=`yc dk v3` (kiểm `PHASES=3` và `PHASES=v3` chạy độc lập) |

## 1. Di chuyển

- `frontend/tests/*-check.ts` (37) + `vc-salt.ts`, `recover-issued.ts`, `wallet-restore.ts` → `frontend/tests/legacy/`. Sửa
  đường dẫn tương đối +1 cấp (`../src/`→`../../src/`, `../../tests|backend-go|contracts-v2/`→`../../../…`,
  `./fixtures/`→`../fixtures/`, `bcs-check.ts:15` `new URL("../../")`→`"../../../"`), helper `./fake-idb|fake-views-v3|clock-jump|rotation-harness`→`../support/…`.
- Helper `fake-idb.ts, fake-views-v3.ts, rotation-harness.ts, clock-jump.ts, real-fullnode-errors.ts` → `frontend/tests/support/` (sửa `../src`→`../../src`; `rotation-harness.ts:36` esbuild `resolveDir` kiểm tay).
- `frontend/tests/fixtures/` GIỮ (13 tệp Go đọc `../../../frontend/tests/fixtures/`).
- `frontend/tests/wallet-e2e.mjs` → `tests/api/wallet-login.mjs`; `cross-device.mjs` → `tests/api/cross-device.mjs`.
- `tests/api/{config-guard,guard-check}.mjs` → `tests/static/`; `guard-check` thay TARGETS bằng nhặt thư mục, dòng 65 dùng `full-flow.mjs`.
- `tests/api/{tx-binding,status-signed,key-rotation,pinata-check,strict-mode}.mjs` → `tests/api/chain/` (`../lib`→`../../lib`; fake-chain → `../../fakes/`; `tx-binding.mjs:31` fixtures +1 cấp). Ba bộ đầu dùng chung một backend: cùng mảnh, đúng thứ tự.
- `tests/api/gd5.mjs` → `tests/api/batch-check-audit.mjs` (giữ khoá `gd5` trong `mutation/backend.py`, chỉ đổi giá trị tệp).
- `tests/api/e2e.mjs`: XOÁ sau khi chuyển ca thiếu sang `security-regression.mjs` (chắc thiếu: dòng 88 challenge dùng một lần, 131 JWT bị sửa, 140 offline txHash bịa 201, 175/181/186 `/lookup` theo địa chỉ + không nhận diện 400; các ca còn lại kiểm trùng bằng grep endpoint+mã+thông điệp). Ca chuyển phải đỏ khi gỡ rào.
- `tests/lib/fake-chain-v3.mjs`, `fake-chain-v3.check.mjs`, `tests/e2e-ui/fake-chain-v3-http.mjs`, `fake-chain-v3-http.check.mjs`, `e2e-ui/config.mjs` → `tests/fakes/` (config bỏ PORTS/DB → `tests/lib/lane.mjs`).
- `tests/lib/v2.mjs` → `tests/lib/batch-builder.mjs` (importers: 9 bộ api, `status-signed`, `tools/eval-load-go.mjs:19`); `v3svc.mjs:5` → `../fakes/`.
- `tests/e2e-ui/` → `tests/system/` (`git mv` cả thư mục); `live-audit.mjs, live-check.mjs, live-shot-verify-detail.mjs` → `tests/tools/live/`.
- XOÁ: `tests/e2e-ui/fake-chain.mjs` (v2), `tests/tools/multisig-spike.mjs`; sửa chú thích nhắc tới.
- Nơi phải sửa theo: `scripts/test.sh` (viết lại), `tests/system/run.sh`, `tests/mutation/backend.py` (683-684, 724, 738-741, 620, 752 thêm `LOI`), `frontend.py:521` (`legacy/`), `ui.py:361,382`, `ipfs_isolation.py:10-11`, `repo/ipfs-isolation-check.sh:41`, `repo/ci-plan-check.sh:30`, `scripts/ci-plan.sh:12-16`, `scripts/clean.sh:19,21,27`, `Makefile:12,15`, `_kiem-thu.yml` (e2e: cache path, npm ci, playwright key, working-directory, run.sh, artifact), `_dot-bien.yml:224-266`, docs (`API.md`, `TAI-LAP.md`, `DESIGN_KEY_ROTATION.md`, `DESIGN_HOLDER_CUSTODY.md`, `README.md:58` — README chỉ sửa đường dẫn lệnh).

## 2. Harness `tests/lib/harness.mjs`

`suite({tier,name})` → `check(name, ok, detail?)`, `section`, `skip(name, reason)`, `refuse(msg)` (exit 2), `finish()`; `rows`
để tương thích. In `  DAT  <mã>  <tên>` / `  LOI  <mã>  <tên>  -> <detail>` / `  BO   …`; dòng cuối `a/b DAT|LOI (…)`. Mã
thoát 0 đạt / 1 hỏng / 2 từ chối / 3 vỡ (ngoại lệ, quên finish, 0 ca). JSON nguyên tử `$TEST_REPORT_DIR/<tier>__<name>.json`
(schema, total/passed/failed/skipped, durationMs, crashed, cases hỏng). Mã ca `<tier>.<name>-<nn>`.
Chuyển 4 họ khung (V1 `rows/PASS`, V2 `pass/fail DAT/LOI`, V3 `failed/total finish`, V4 `rec`) — e2e `createHarness` giữ
nguyên dòng in `DAT|HONG <id>` (neo `ui.py`) và `report-phase*.json`, bên trong gọi thêm `t.check`. `phase1.mjs` chuyển sang
`createHarness(1)`. `strict-mode.mjs` viết thành `t.check`. Thêm `tests/static/harness-selfcheck.mjs` (4 bộ giả ⇒ mã 0/1/3/3).

## 3. `scripts/test.sh`

- (Thực tế: tầng chỉ có static|unit|repo|api|system; không có tầng `chain`, `--shard` chỉ ở `tests/e2e-ui/run.sh`.) Cờ dự kiến: `--tier static|unit|api|chain|system|repo`, `--only <tầng>/<bộ>`, `--shard i/n` (băm sha256 tên, theo NHÓM profile ở
  `chain`), `--changed`, `--pre-push`, `--list`; giữ `--quick` (=static,unit,repo), `--integration` (=repo:manifest,api,chain), `--only <bước cũ>` qua bảng ánh xạ.
- Khám phá theo thư mục: static = `tests/static/*`, `tests/fakes/*.check.mjs`, gofmt/vet, tsc, abi-check, anchors;
  unit = Move + `go test -json` + `frontend/tests/legacy/*.ts` + `frontend/tests/unit/**/*.test.ts`; api = `tests/api/*.mjs`;
  chain = `tests/api/chain/*.mjs`; repo = `tests/repo/*-check.*`; system = `phases.tsv`.
- Dòng đầu mỗi bộ api/chain: `// PROFILE: offline|strict-fake|pinata-fake|self`, tuỳ chọn `// NEEDS: network|build`.
- Đọc JSON harness thay `count_of` (bộ chưa chuyển: regex cũ, đánh dấu `~`). Bảng cuối: tầng | bộ | ca | giây | lệnh chạy lại.
- Kiểm mồ côi `tests/static/orphan-check.mjs` + `tests/ORPHAN-EXEMPT` (glob + lý do; mục thừa cũng đỏ; tự kiểm bằng tệp tạm).
- `tests/static/no-hard-sleep.sh` + `sleep.baseline` (chỉ cho giảm).
- `psql EXPLAIN` inline (`test.sh:197`) → `tests/api/db-indexes.mjs`.
- `Makefile`: `test` (= `--changed`), `test-all`, `hooks` (cài pre-push gọi `--pre-push`), `help`.

## 4. `tests/impact.map`

Cú pháp `<glob> -> đích[,đích] [; SENSITIVE]`, cộng dồn, không khớp ⇒ `--quick`, `docs/*` ⇒ `none`. Bản nháp đầy đủ: báo cáo
147.1a mục 3.4 (chép từ `DECISION_LOG` vòng 147 nếu cần) — viết lại theo đường dẫn mới rồi kiểm bằng `repo/ci-plan-check.sh`
(mỗi vùng nhạy cảm ⇒ SENSITIVE; docs ⇒ none; không khớp ⇒ --quick). `--changed`: base = merge-base với upstream → origin/dev → dev → main; tệp đổi gồm cả chưa theo dõi.

## 5. Làn (đợt 2)

`LANE` ⇒ `PORT_BASE=4200+20·LANE`; offset: +0 api, +1 strict, +2 mock-go, +3 fake-chain, +4 pinata-go, +5 pinata-fake,
+6 inbox spawn, +7 config-guard, +8 deploy-check, +10 vite, +11 go hệ thống, +12 go2, +13 fake-chain hệ thống.
CSDL `vnu_trust_test_<LANE>`, `vnu_trust_ui_<LANE>`; pid `-L<LANE>`; log `$LOGDIR/lane<LANE>/`. Bộ đọc cổng từ môi trường, thiếu
thì `refuse`. `guard.mjs`/`seed.mjs` nhận `vnu_trust_(test|ui)(_\d+)?`.

## 6. Tệp rối cần sắp lại (tối thiểu, không đổi hành vi)

1. `system/phase3.mjs`: bỏ `sql()/sqlq()` riêng → `seed.mjs`; xoá `DEPS/closure` chết; cổng → lane.
2. `system/phase2.mjs`: cổng ghi cứng (600, 602, 941, 975) → lane.
3. `system/phase1.mjs`: dùng `createHarness(1)` + `findChrome` chung (giữ nhánh `chromium-`, giữ trường báo cáo `mobile/txLog`).
4. `fake-chain.mjs` v2: xoá.
5. `scripts/test.sh`: viết lại (mục 3).
6. `api/contract.mjs`: 4 helper `dbq*` → `seed.mjs sqlTest`; không tách tệp.
7. `api/tx-binding.mjs`: chỉ dời + harness.
8. `api/inbox.mjs` + `static/config-guard.mjs`: rút `tests/lib/spawn-backend.mjs` (build + start + wait + stop).
9. 10 khối `buildSync` bó `verify.ts`/`chain.ts` trong `legacy/*.ts` → `frontend/tests/support/bundle.ts`.
10. `system/run.sh`: đọc `phases.tsv`, `--shard E1..E4`, bỏ `PORTS_ALL` chết; DB qua `lib.sh`.

Bảo toàn: mọi đổi phải giữ số ca của từng bộ (so `--list` + tổng ca trước/sau), neo đột biến khớp (`mutation-anchors-check`),
dòng in mà `ui.py`/`frontend.py`/`backend.py` đọc.

## Phụ lục: nháp `tests/impact.map` (147.1a, tin cậy ts ~70 %, go/api ~60 % — soát khi viết thật)

```
contracts-v2/sources/*                  -> move,abi ; SENSITIVE
contracts-v2/tests/*                    -> move
contracts-v2/Move.toml                  -> move,abi
backend-go/internal/auth/*              -> go,api:security-regression,api:full-flow ; SENSITIVE
backend-go/internal/chain/*             -> go,abi,chain ; SENSITIVE
backend-go/internal/merkle/*            -> go,api:tamper-check ; SENSITIVE
backend-go/internal/disclosure/*        -> go,api:tamper-check ; SENSITIVE
backend-go/internal/dataintegrity/*     -> go,api:tamper-check
backend-go/internal/middleware/*        -> go,api:security-regression,chain:key-rotation ; SENSITIVE
backend-go/internal/handlers/router.go  -> go,api:contract
backend-go/internal/handlers/{batch,credential,envelope}.go -> go,api:full-flow,api:batch-check-audit,api:contract
backend-go/internal/handlers/inbox.go   -> go,api:inbox
backend-go/internal/handlers/vprequest.go -> go,api:vp-request
backend-go/internal/handlers/status*.go -> go,chain:status-signed
backend-go/internal/handlers/vcstatus.go -> go,api:full-flow
backend-go/internal/handlers/{auth,accountkey}.go -> go,chain:key-rotation,api:security-regression
backend-go/internal/handlers/txroute.go -> go,chain:tx-binding
backend-go/internal/handlers/{did,did_update,lookup,verify}.go -> go,api:full-flow,api:tamper-check
backend-go/internal/handlers/{admin,authority,roster,review,role,delegation}.go -> go,api:contract
backend-go/internal/handlers/catalog.go -> go,api:pagination
backend-go/internal/handlers/*          -> go,api:contract
backend-go/internal/services/*          -> go,api
backend-go/internal/config/*            -> go,static,chain
db/schema.sql                           -> api,chain,system,repo ; SENSITIVE
frontend/src/lib/verify.ts              -> ts:verify-check,ts:verify-v3-check,ts:verify-audit85-check,ts:verify-chaindown-check,ts:verify-batch-index-check,ts:verify-bitstring-check,ts:pending-scale-check,ts:did-profile-check ; SENSITIVE
frontend/src/lib/verifyView.ts          -> ts:verify-view-check,ts:selective-disclosure-check,system:2
frontend/src/lib/merkle.ts              -> ts:merkle-check,ts:inbox-check,ts:vault-check ; SENSITIVE
frontend/src/lib/bcs.ts                 -> ts:bcs-check,ts:council-check,abi ; SENSITIVE
frontend/src/lib/vcCrypto.ts            -> ts:vc-crypto-check,ts:inbox-check,ts:vault-check,ts:qr-share-check ; SENSITIVE
frontend/src/lib/{selectiveDisclosure,dataIntegrity}.ts -> ts:selective-disclosure-check,ts:data-integrity-check,ts:vc-salt ; SENSITIVE
frontend/src/lib/keyRotation.ts         -> ts:key-rotation-check,ts:verify-key-rotation-check ; SENSITIVE
frontend/src/lib/api.ts                 -> ts:api-session,ts:session-check,system
frontend/src/lib/{accountKey,session,wallet,mnemonic,auth}.ts -> ts:session-check,ts:wallet-unify-check,ts:wallet-restore,ts:key-rotation-check,ts:api-session
frontend/src/lib/chain.ts               -> ts:chain-timeout-check,ts:multisig-wait-check,ts:vmstatus-check,abi
frontend/src/lib/{vpRequest,vpAnswer,requestMatch}.ts -> ts:vp-request-check,ts:request-match-check,system:yc
frontend/src/lib/{vault,inbox,recoverIssued,vcStore,backup}.ts -> ts:vault-check,ts:inbox-check,ts:recover-issued,ts:backup-check
frontend/src/lib/{issueBatch,vcBuild,pendingIndex,recipient,csvImport,catalog,constants}.ts -> ts:issue-batch-check,ts:issue-form-check,ts:pending-check,ts:csv-import-check,ts:catalog-check
frontend/src/lib/{council,councilChain,approvalVc}.ts -> ts:council-check,system:v3
frontend/src/lib/*                      -> ts
frontend/src/pages/*                    -> ts,system
frontend/src/components/*               -> ts
frontend/src/hooks/*                    -> ts,system
frontend/tests/fixtures/*               -> go,ts ; SENSITIVE
tests/fixtures/*                        -> go,static,chain,ts:council-check,ts:did-profile-check,ts:verify-bitstring-check ; SENSITIVE
tests/lib/*                             -> api,chain
tests/fakes/*                           -> static,chain,system,ts:pending-scale-check,ts:key-rotation-check,ts:verify-key-rotation-check
frontend/tests/support/*                -> ts
tests/system/*                          -> system
tests/mutation/*                        -> static
scripts/{deploy.sh,simulate-upgrade.mjs,lib/*} -> repo
scripts/{test.sh,ci-plan.sh,lib.sh}     -> static,repo:ci-plan-check
.github/*                               -> static,repo:ci-plan-check
docs/*                                  -> none
```
