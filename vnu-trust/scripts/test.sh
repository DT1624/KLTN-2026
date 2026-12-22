#!/usr/bin/env bash
# Chạy toàn bộ bộ kiểm thử trong môi trường CÁCH LY rồi dọn sạch. Sáu bước, chạy theo thứ tự:
#
#   [1] contract    Hợp đồng Move; tên hàm hợp đồng khớp với mã dịch vụ và giao diện
#   [2] service     Dịch vụ, kiểm tĩnh: Go (gofmt, vet, go test), rào cấu hình, rào kịch bản kiểm thử, neo đột biến
#   [3] frontend    Thư viện giao diện: ví, mật mã và Merkle, xác minh trong trình duyệt, két / hộp thư / QR, gọi fullnode
#   [4] deploy      Triển khai: deploy.sh với CLI giả; manifest băm bản build giao diện (cần build, bỏ qua ở --quick)
#   [5] api         API tích hợp trên CSDL riêng (backend Go): luồng, bảo mật, hộp thư, chia sẻ, phân trang, hợp đồng API
#   [6] chain       Chế độ nghiêm ngặt: fullnode thật (SKIP_LIVE_CHAIN=1 để bỏ), fullnode giả đối chiếu giao dịch, Pinata giả
#
#   ./scripts/test.sh                      cả sáu bước
#   ./scripts/test.sh --quick              phần tĩnh: bước 1–3 và deploy.sh của bước 4 (không cần CSDL, không build)
#   ./scripts/test.sh --integration        phần cần CSDL + dịch vụ: manifest của bước 4, bước 5, 6 (CI chạy phần tĩnh ở job riêng)
#   ./scripts/test.sh --only api,chain     chỉ các bước nêu tên (tên hoặc số: --only 5,6)
#
#   SKIP_LIVE_CHAIN=1  bỏ "Chế độ nghiêm ngặt — fullnode thật" (bộ DUY NHẤT gọi fullnode testnet thật; CI dùng khi push/PR
#                      để tránh đỏ ngẫu nhiên vì hạn mức tần suất). Mọi bộ khác dùng fullnode giả hoặc offline.
#
# Cách ly: CSDL riêng `vnu_trust_test` (tạo mới mỗi lượt, xoá khi xong) và cổng riêng của backend Go:
# 4011 (nghiêm ngặt: 4098; nghiêm ngặt với fullnode giả: 4096 + 4099; Pinata giả: 4013 + 4192).
# Mã kiểm thử tích hợp ở tests/ (gói riêng, có node_modules), bài kiểm thư viện giao diện ở frontend/tests/.
# Bản dev đang chạy và dữ liệu dev không bị đụng tới; Postgres chỉ bị tắt lại nếu trước đó nó chưa chạy.
#
# Kết thúc bằng bảng tổng kết (bước, bộ, kết quả, số ca, thời gian); dòng cuối là "TẤT CẢ ĐẠT" hoặc "THẤT BẠI: …".
# Tên bộ mô tả chức năng; mã đợt sửa (GĐ, P, S, vòng) chỉ ghi trong chú thích.
. "$(dirname "$0")/lib.sh"

TEST_DB=vnu_trust_test
GO=http://localhost:4011/api
fail=0
LOGDIR="$ROOT/.run/test-logs"; mkdir -p "$LOGDIR"; rm -f "$LOGDIR"/*.log "$LOGDIR"/*.full
STEP_NAMES=(_ contract service frontend deploy api chain)
STEP_TITLES=(_ "Hợp đồng" "Dịch vụ (kiểm tĩnh)" "Thư viện giao diện" "Triển khai" "API tích hợp (CSDL riêng, backend Go)" "Chế độ nghiêm ngặt (fullnode thật/giả, Pinata giả)")
CUR_STEP=0
ROWS=()    # bước|bộ|kết quả|số ca|giây
FAILED=()

step() { CUR_STEP=$1; echo; echo "════ [$1/6] ${STEP_TITLES[$1]}"; }

# Số ca của một bộ, lấy từ log: "a/b" đầu tiên ở dòng cuối có số; Move: "passed: N"; go test: số gói "ok".
count_of() {
  local lf=$1 full=$2 c
  c=$(grep -aoE '[0-9]+/[0-9]+' "$lf" | tail -1)
  [ -n "$c" ] || { c=$(cat "$full" "$lf" 2>/dev/null | grep -aoE 'passed: [0-9]+' | tail -1 | grep -oE '[0-9]+$'); [ -n "$c" ] && c="$c ca"; }
  [ -n "$c" ] || { c=$(grep -acE '^ok\s' "$lf"); [ "$c" != 0 ] && c="$c gói" || c="—"; }
  echo "$c"
}

# Hiển thị: in ra màn hình phần cuối mà lệnh tự `tail`, GHI log đầy đủ của từng bộ vào $LOGDIR và, khi bộ đỏ,
# in thêm các dòng FAIL/LỆCH. $FULL (.full) là toàn bộ output trước `tail` của bộ.
run() { local name=$1; shift; echo; echo "── $name"; local lf="$LOGDIR/$(echo "$name" | tr -c 'A-Za-z0-9\n' '_').log" rc t0; export FULL="$LOGDIR/$(basename "$lf" .log).full"; : > "$FULL"
  t0=$(date +%s)
  bash -o pipefail -c "$*" 2>&1 | tee "$lf"; rc=${PIPESTATUS[0]}
  ROWS+=("$CUR_STEP|$name|$([ $rc = 0 ] && echo ĐẠT || echo ĐỎ)|$(count_of "$lf" "$FULL")|$(( $(date +%s) - t0 ))")
  [ $rc = 0 ] || { fail=1; FAILED+=("$name"); echo "  [đỏ: log $lf; các dòng FAIL:]"; grep -a -E "FAIL|LỆCH" "$FULL" "$lf" | head -20; }; }
# Bộ không chạy được vì dịch vụ không lên: ghi đỏ vào bảng.
not_up() { fail=1; FAILED+=("$1"); ROWS+=("$CUR_STEP|$1|ĐỎ (dịch vụ không lên)|—|0"); }

# pad <chuỗi> <độ rộng>: căn theo SỐ KÝ TỰ (printf %-Ns của bash đếm byte, lệch với chữ có dấu); dài quá thì cắt, thêm "…".
pad() { local s=$1 w=$2; [ ${#s} -gt $w ] && s="${s:0:$((w-1))}…"; printf '%s%*s' "$s" $((w - ${#s})) ''; }
summary() {
  echo; echo "════ Tổng kết"
  echo "  $(pad Bước 5) $(pad Bộ 64) $(pad KQ 5) $(pad 'Số ca' 10) Giây"
  local r s n k c t
  for r in "${ROWS[@]}"; do IFS='|' read -r s n k c t <<<"$r"; echo "  $(pad "$s" 5) $(pad "$n" 64) $(pad "$k" 5) $(pad "$c" 10) $t"; done
  echo "  log từng bộ: $LOGDIR"
}

# Độ phủ tích hợp backend Go (tuỳ chọn): GO_COVER=1 ./scripts/test.sh. Mặc định TẮT, hành vi không đổi.
# Bản Go chạy trong các bộ tích hợp được build với -cover (GOFLAGS trong run.sh), ghi dữ liệu vào $COVDIR/int khi nhận SIGTERM
# (stop_svc gửi SIGTERM trước, kill -9 sau 5 s). Phần go test ghi vào $COVDIR/unit; cuối lượt gộp hai bên và chỉ IN số liệu.
GOCOV=()
if [ "${GO_COVER:-0}" = 1 ]; then
  COVDIR="$ROOT/.run/cover-go"; rm -rf "$COVDIR"; mkdir -p "$COVDIR/int" "$COVDIR/unit"
  GOCOV=("GOFLAGS=-mod=mod -cover -covermode=atomic -coverpkg=./..." "GOCOVERDIR=$COVDIR/int")
  GO_COVER_TEST="-count=1 -cover -covermode=atomic -coverpkg=./... ./... -args -test.gocoverdir=$COVDIR/unit"
else GO_COVER_TEST="./..."; fi

TSX="../tests/node_modules/.bin/tsx"   # chạy các bài kiểm .ts của giao diện (cwd = frontend/)

# ───────────────────────── [1] Hợp đồng ─────────────────────────
step_contract() {
  step 1
  run "Hợp đồng Move: aptos move test (contracts-v2)" "cd '$ROOT/contracts-v2' && aptos move test --skip-fetch-latest-git-deps 2>&1 | tee \$FULL | tail -3"
  run "Tên hàm hợp đồng khớp mã backend Go và giao diện" "cd '$ROOT' && node tests/repo/abi-check.mjs | tee \$FULL | tail -2"
}

# ───────────────────────── [2] Dịch vụ (kiểm tĩnh) ─────────────────────────
step_service() {
  step 2
  run "Go: gofmt + go vet + go test" "cd '$ROOT/backend-go' && test -z \"\$(gofmt -l .)\" && go vet ./... && go test $GO_COVER_TEST 2>&1 | grep -v 'no test files'"
  run "Fullnode giả v3: từng view và giao dịch khớp JSON thật của chuỗi" "cd '$ROOT/tests' && node lib/fake-chain-v3.check.mjs | tee \$FULL | tail -1"
  run "Cấu hình xấu: backend từ chối khởi động (NODE_ENV, VERIFY_ONCHAIN)" "cd '$ROOT/tests' && node api/config-guard.mjs | tee \$FULL | tail -1"
  run "Rào kịch bản kiểm thử: không chạy vào dev, không biến trống" "cd '$ROOT/tests' && node api/guard-check.mjs | tee \$FULL | tail -1"
  run "Đột biến: mọi neo còn áp được vào mã hiện tại (không chạy đột biến)" "cd '$ROOT' && python3 tests/repo/mutation-anchors-check.py | tee \$FULL | tail -1"
}

# ───────────────────────── [3] Thư viện giao diện ─────────────────────────
step_frontend() {
  step 3
  run "Giao diện: typecheck" "cd '$ROOT/frontend' && npx tsc --noEmit"
  # Ví
  run "Ví: bảng kiểu BCS khớp tham số hàm Move"       "cd '$ROOT/frontend' && $TSX tests/bcs-check.ts | tee \$FULL | tail -1"
  run "Ví: khôi phục từ cụm từ khôi phục"              "cd '$ROOT/frontend' && $TSX tests/wallet-restore.ts | tee \$FULL | tail -1"
  run "Ví: một kiểu đăng ký, vai trò đọc từ chuỗi"     "cd '$ROOT/frontend' && $TSX tests/wallet-unify-check.ts | tee \$FULL | tail -1"   # DESIGN_ROLE_UNIFY
  run "Ví: giữ phiên qua tải lại trang"                "cd '$ROOT/frontend' && $TSX tests/session-check.ts | tee \$FULL | tail -1"
  run "Ví: đổi khoá, đứt ở bước nào cũng không mất tài khoản" "cd '$ROOT/frontend' && $TSX tests/key-rotation-check.ts | tee \$FULL | tail -1"
  run "Đổi khoá: xác minh, niêm phong, két, hộp thư" "cd '$ROOT/frontend' && $TSX tests/verify-key-rotation-check.ts | tee \$FULL | tail -1"
  run "Ví: nhắc sao lưu"                               "cd '$ROOT/frontend' && $TSX tests/backup-check.ts | tee \$FULL | tail -1"          # P4.3
  run "Hồ sơ DID: multibase, dựng tài liệu, đối chiếu quyền với chuỗi" "cd '$ROOT/frontend' && $TSX tests/did-profile-check.ts | tee \$FULL | tail -1"   # vòng 121
  run "Data Integrity eddsa-jcs-2022: véc-tơ W3C, vòng ký/kiểm, từ chối" "cd '$ROOT/frontend' && $TSX tests/data-integrity-check.ts | tee \$FULL | tail -1"   # vòng 121
  run "Danh sách trạng thái có chữ ký: ký, kiểm độc lập bên ngoài" "cd '$ROOT/frontend' && $TSX tests/status-list-doc-check.ts | tee \$FULL | tail -1"
  # Mật mã và Merkle
  run "Merkle: giao diện khớp cài đặt tham chiếu và vector chung với Go" "cd '$ROOT/frontend' && $TSX tests/merkle-check.ts | tee \$FULL | tail -1"
  run "Mã hoá văn bằng (phong bì, bọc khoá)"           "cd '$ROOT/frontend' && $TSX tests/vc-crypto-check.ts | tee \$FULL | tail -1"     # P3
  run "Hoa văn đối chiếu (rosette)"                    "cd '$ROOT/frontend' && $TSX tests/rosette-check.ts | tee \$FULL | tail -1"
  # Xác minh trong trình duyệt
  run "Xác minh: ba nhóm toàn vẹn, đơn vị cấp, hiệu lực"     "cd '$ROOT/frontend' && $TSX tests/verify-check.ts | tee \$FULL | tail -1"                 # GĐ2
  run "Muối văn bằng: băm, ký, Merkle, chống dò"              "cd '$ROOT/frontend' && $TSX tests/vc-salt.ts | tee \$FULL | tail -1"
  run "Tiết lộ chọn lọc: vector chung với Go, bản chia sẻ không lộ, mục giả" "cd '$ROOT/frontend' && $TSX tests/selective-disclosure-check.ts | tee \$FULL | tail -1"
  run "Đối chiếu trả lời với yêu cầu: đủ loại, đủ thuộc tính" "cd '$ROOT/frontend' && $TSX tests/request-match-check.ts | tee \$FULL | tail -1"
  run "Xác minh: nội dung văn bằng thành dòng có nhãn tiếng Việt" "cd '$ROOT/frontend' && $TSX tests/vc-display-check.ts | tee \$FULL | tail -1"
  run "Xác minh: đọc cả dải bit, không lộ chỉ số"            "cd '$ROOT/frontend' && $TSX tests/verify-bitstring-check.ts | tee \$FULL | tail -1"
  run "Xác minh: chỉ số thuộc đúng dải (start,count) của lô đã neo" "cd '$ROOT/frontend' && $TSX tests/verify-batch-index-check.ts | tee \$FULL | tail -1"  # v3: không còn get_root_indices
  run "Xác minh: loại văn bằng neo, DID đơn vị cấp chỉ cảnh báo, fullnode 429" "cd '$ROOT/frontend' && $TSX tests/verify-audit85-check.ts | tee \$FULL | tail -1"  # đợt kiểm 85
  run "Xác minh: chuỗi bị chặn thì vẫn kết luận nhanh"       "cd '$ROOT/frontend' && $TSX tests/verify-chaindown-check.ts | tee \$FULL | tail -1"       # 96.2
  run "Xác minh: phạm vi phép kiểm, trạng thái từng văn bằng, gộp hiển thị" "cd '$ROOT/frontend' && $TSX tests/verify-view-check.ts | tee \$FULL | tail -1"   # 117
  run "Xác minh: nhiều mục chờ nhận, cầu dao, ⌈m/16⌉ lời gọi gói gọn" "cd '$ROOT/frontend' && $TSX tests/pending-scale-check.ts | tee \$FULL | tail -1"
  run "Xác minh v3: gói gọn ⌈m/16⌉, trạng thái két ⌈m/64⌉, khoá lúc neo, cửa sổ, tạm giữ" "cd '$ROOT/frontend' && $TSX tests/verify-v3-check.ts | tee \$FULL | tail -1" # v3
  # Két, hộp thư, chia sẻ
  run "Két văn bằng"                                   "cd '$ROOT/frontend' && $TSX tests/vault-check.ts | tee \$FULL | tail -1"       # GĐ1
  run "Khôi phục người nhận cho đơn vị cấp"            "cd '$ROOT/frontend' && $TSX tests/recover-issued.ts | tee \$FULL | tail -1"    # vòng 143
  run "Trang cấp: loại theo quyền, năm tốt nghiệp; két tự hỏi lại trạng thái" "cd '$ROOT/frontend' && $TSX tests/issue-form-check.ts | tee \$FULL | tail -1"   # vòng 144
  run "Hộp thư mù: quét, mở, xác nhận"                 "cd '$ROOT/frontend' && $TSX tests/inbox-check.ts | tee \$FULL | tail -1"       # GĐ4
  run "QR chia sẻ quét lại đúng liên kết"              "cd '$ROOT/frontend' && $TSX tests/qr-share-check.ts | tee \$FULL | tail -1"    # vòng 99
  run "Yêu cầu xác minh: ký, mã hoá gọn, trả lời, phép chính" "cd '$ROOT/frontend' && $TSX tests/vp-request-check.ts | tee \$FULL | tail -1"
  # Gọi fullnode
  run "Fullnode: giới hạn thời gian mỗi lần gọi"       "cd '$ROOT/frontend' && $TSX tests/chain-timeout-check.ts | tee \$FULL | tail -1"
  run "Fullnode: dịch vm_status thành câu đọc được"    "cd '$ROOT/frontend' && $TSX tests/vmstatus-check.ts | tee \$FULL | tail -1"
  run "Hội đồng gốc: mẫu đề xuất, nhận diện, đếm phiếu, hàng đợi, tuyến dịch vụ" "cd '$ROOT/frontend' && $TSX tests/council-check.ts | tee \$FULL | tail -1" # v3 P3d
  run "Đa chữ ký: giao dịch ngoài thành công mà hàm trong abort thì không báo xong" "cd '$ROOT/frontend' && $TSX tests/multisig-wait-check.ts | tee \$FULL | tail -1" # v3 P3b
  run "Cấp lô: ⌈N/64⌉ lời gọi người nhận, thử lại 3033, kiểm cục bộ, cắt phần, kiểm khô" "cd '$ROOT/frontend' && $TSX tests/issue-batch-check.ts | tee \$FULL | tail -1" # v3 P3f
  run "Danh mục ngành và xếp loại: phân trang, luật, PUT kèm Bearer" "cd '$ROOT/frontend' && $TSX tests/catalog-check.ts | tee \$FULL | tail -1" # v3 T2
  run "Nhập CSV người nhận: RFC 4180, ánh xạ cột, lỗi từng dòng, CSV mẫu" "cd '$ROOT/frontend' && $TSX tests/csv-import-check.ts | tee \$FULL | tail -1" # v3 T4
  run "Giao dịch chờ ghi: chỉ số trạng thái tạm"       "cd '$ROOT/frontend' && $TSX tests/pending-check.ts | tee \$FULL | tail -1"
}

# ───────────────────────── [4] Triển khai ─────────────────────────
step_deploy_static() {
  step 4
  # CLI giả + fullnode giả (cổng 4191); không giao dịch thật, không faucet, không sửa chain.env thật.
  # KHÔNG đặt TMPDIR trong repo (như .run): deploy.sh từ chối KEY_DIR nằm trong repo git (deploy.sh:116), 20 ca sẽ đỏ vì lý do đó.
  run "deploy.sh và simulate-upgrade với CLI giả" "DC_PORT=4191 '$ROOT/tests/repo/deploy-check.sh' | tee \$FULL | tail -2"
  run "Cách ly IPFS: mọi lệnh khởi động backend ép kho giả, không JWT thật" "'$ROOT/tests/repo/ipfs-isolation-check.sh' | tee \$FULL | tail -2"   # S1
}
step_deploy_build() {
  [ "$CUR_STEP" = 4 ] || step 4
  # GĐ5 E4: manifest băm của bản build giao diện. Build 2 lần (~1 phút, ~1 GB RAM mỗi lần): chạy TRƯỚC khi bật dịch vụ nào.
  run "Manifest băm bản build giao diện (build hai lần, so khớp)" "'$ROOT/tests/repo/manifest-check.sh' | tee \$FULL | tail -2"
}

# ───────────────────────── Môi trường tích hợp (cho bước 5, 6) ─────────────────────────
cleanup() {
  for s in t-go t-go-strict t-go-mock t-go-pin; do stop_svc "$s" 2>/dev/null; done
  if docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U "$DB_USER" >/dev/null 2>&1; then
    psql_c -d postgres -c "DROP DATABASE IF EXISTS $TEST_DB WITH (FORCE)" >/dev/null 2>&1 && ok "đã xoá CSDL $TEST_DB"
    [ "${DB_WAS_UP:-1}" = 0 ] && (cd "$ROOT" && docker compose stop >/dev/null 2>&1) && ok "đã tắt lại Postgres"
  fi
  rm -f "$RUN"/t-*.log "$ROOT"/frontend/.tmp-*.mjs
}
setup_db() {
  echo; echo "── Dựng môi trường kiểm thử cách ly"
  docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U "$DB_USER" >/dev/null 2>&1 && DB_WAS_UP=1 || DB_WAS_UP=0
  trap cleanup EXIT
  start_db || exit 1
  psql_c -d postgres -c "DROP DATABASE IF EXISTS $TEST_DB WITH (FORCE)" -c "CREATE DATABASE $TEST_DB" >/dev/null || exit 1
  psql_c -d "$TEST_DB" <"$ROOT/db/schema.sql" >/dev/null || exit 1
  ok "CSDL $TEST_DB đã nạp lược đồ"
  # Hạn mức nâng cao: không bộ nào khẳng định hành vi 429, để mặc định thì dính 429 ngẫu nhiên.
  # JWT_SECRET dùng chung cho mọi dịch vụ kiểm thử: không phụ thuộc .env của máy chạy. Biến môi trường thắng .env.
  TEST_JWT=$(openssl rand -hex 48)
  # Địa chỉ hợp đồng của bộ thử: gói v3 mà fullnode giả (tests/lib/fake-chain-v3.mjs, REAL_PKG) dựng theo JSON thật ở
  # tests/fixtures/v3-chain/world.json. KHÔNG lấy từ chain.env (gói production cũ, v2) hay backend-go/.env (môi trường local):
  # tx-binding.mjs dựng fullnode giả theo REAL_PKG; dịch vụ đọc địa chỉ khác thì mọi giao dịch giả bị từ chối "gọi hàm 0x…, cần 0x…".
  # Ép bằng TEST_CONTRACT_ADDRESS=0x… khi cần thử gói khác.
  TEST_CONTRACT=${TEST_CONTRACT_ADDRESS:-$(cd "$ROOT/tests" && node --input-type=module -e 'import { REAL_PKG } from "./lib/fake-chain-v3.mjs"; console.log(REAL_PKG)')}
  [[ "$TEST_CONTRACT" =~ ^0x[0-9a-f]{64}$ ]] || { err "không xác định được địa chỉ gói v3 của fullnode giả (REAL_PKG): '$TEST_CONTRACT'"; exit 1; }
  export DB_NAME=$TEST_DB
  # Mật khẩu CSDL: worktree không có backend-go/.env (run.sh đọc ở đó); lấy từ $ROOT/.env (đã gitignore) nếu môi trường chưa đặt.
  if [ -z "${DB_PASSWORD:-}" ]; then DB_PASSWORD=$(grep -sE '^DB_PASSWORD=' "$ROOT/.env" | cut -d= -f2); [ -n "$DB_PASSWORD" ] && export DB_PASSWORD; fi
}

# ───────────────────────── [5] API tích hợp ─────────────────────────
step_api() {
  step 5
  # Truy vấn đường offline (v2) tra theo (issuer_address, status_index) và merkle_root: thiếu chỉ mục thì quét toàn bảng credentials.
  run "Lược đồ: truy vấn trạng thái dùng đúng chỉ mục" ". '$ROOT/scripts/lib.sh' && { chk() { echo \"SET enable_seqscan = off; EXPLAIN SELECT status FROM credentials WHERE \$2;\" | psql_c -d '$TEST_DB' -At | grep -q \"\$1\" || { echo \"thiếu chỉ mục \$1 cho: \$2\"; exit 1; }; }; chk uq_vc_issuer_status_index \"issuer_address = '0x1' AND status_index = 1\"; chk uq_vc_issuer_status_index \"issuer_address = '0x1' AND status_index = ANY('{1,2}'::int[])\"; chk idx_vc_merkle_root \"merkle_root = '0x1'\"; echo 'chỉ mục uq_vc_issuer_status_index + idx_vc_merkle_root được dùng (3/3)'; }"

  local ENV="CONTRACT_ADDRESS=$TEST_CONTRACT JWT_SECRET=$TEST_JWT DB_NAME=$TEST_DB RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000 VERIFY_ONCHAIN=false LOG_LEVEL=warn IPFS_PROVIDER=mock PINATA_JWT="
  start_svc t-go "$ROOT/backend-go" env "${GOCOV[@]}" $ENV PORT=4011 ./run.sh
  wait_up "$GO/health" "backend Go (:4011)" 120 || exit 1

  local T="cd '$ROOT/tests' && API_BASE=$GO node api"
  run "Luồng nghiệp vụ đầu-cuối"                       "$T/full-flow.mjs | tee \$FULL | tail -2"
  run "E2E: đăng nhập, DID, cấp, chia sẻ"              "$T/e2e.mjs | tee \$FULL | tail -2"
  run "Phát hiện sửa nội dung văn bằng"                "$T/tamper-check.mjs | tee \$FULL | tail -2"
  run "Chia sẻ có hạn"                                 "$T/share-ttl.mjs | tee \$FULL | tail -2"
  run "Yêu cầu xác minh: nộp một lần, đọc xong xoá"    "$T/vp-request.mjs | tee \$FULL | tail -2"
  run "Hộp thư mù"                                     "$T/inbox.mjs | tee \$FULL | tail -2"          # GĐ4
  run "Phân trang"                                     "$T/pagination.mjs | tee \$FULL | tail -2"     # S2
  run "Kiểm khô lô cấp + chuỗi băm nhật ký kiểm toán"  "$T/gd5.mjs | tee \$FULL | tail -2"            # GĐ5
  run "Hồi quy bảo mật"                                "$T/security-regression.mjs | tee \$FULL | tail -2"
  run "Hợp đồng API: mã trạng thái và thông điệp"      "$T/contract.mjs | tee \$FULL | tail -2"       # thay parity.mjs (05/12/2026)
  run "Ví trong trình duyệt: tạo, đăng nhập, ký"       "cd '$ROOT/frontend' && API_BASE=$GO node tests/wallet-e2e.mjs | tee \$FULL | tail -2"
  run "Đăng nhập trên máy khác"                        "cd '$ROOT/frontend' && API_BASE=$GO node tests/cross-device.mjs | tee \$FULL | tail -2"
}

# ───────────────────────── [6] Chế độ nghiêm ngặt ─────────────────────────
step_chain() {
  step 6
  local side
  # Chế độ nghiêm ngặt cần fullnode thật (mạng) để hỏi quyền trên chuỗi.
  if [ "${SKIP_LIVE_CHAIN:-0}" = 1 ]; then
    echo; echo "── Chế độ nghiêm ngặt — fullnode thật: BỎ QUA vì SKIP_LIVE_CHAIN=1"
  else
    local STRICT="CONTRACT_ADDRESS=$TEST_CONTRACT JWT_SECRET=$TEST_JWT DB_NAME=$TEST_DB VERIFY_ONCHAIN=true LOG_LEVEL=warn IPFS_PROVIDER=mock PINATA_JWT="
    start_svc t-go-strict "$ROOT/backend-go" env "${GOCOV[@]}" $STRICT PORT=4098 ./run.sh
    if wait_up "http://localhost:4098/health" "Go nghiêm ngặt (:4098)" 120; then
      run "Chế độ nghiêm ngặt — fullnode thật" "cd '$ROOT/tests' && API_BASE=http://localhost:4098/api node api/strict-mode.mjs | tee \$FULL | tail -2"
    else not_up "Chế độ nghiêm ngặt — fullnode thật"; fi
  fi

  # Xác minh giao dịch ở chế độ nghiêm ngặt, với fullnode GIẢ (tx-binding.mjs tự bật
  # ở :4099): chứng minh backend đối chiếu đủ tham số mà không phải ghi gì lên chuỗi.
  local MOCK="CONTRACT_ADDRESS=$TEST_CONTRACT JWT_SECRET=$TEST_JWT DB_NAME=$TEST_DB VERIFY_ONCHAIN=true CHAIN_FULLNODE=http://localhost:4099/v1 LOG_LEVEL=warn RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000 IPFS_PROVIDER=mock PINATA_JWT="
  start_svc t-go-mock "$ROOT/backend-go" env "${GOCOV[@]}" $MOCK PORT=4096 ./run.sh
  if wait_up "http://localhost:4096/health" "Go nghiêm ngặt-giả (:4096)" 120; then
    run "Fullnode giả: đối chiếu giao dịch đủ tham số" "cd '$ROOT/tests' && GO_BASE=http://localhost:4096/api node api/tx-binding.mjs | tee \$FULL | tail -2"
    run "Fullnode giả: bản ký của danh sách trạng thái" "cd '$ROOT/tests' && API_BASE=http://localhost:4096/api node api/status-signed.mjs | tee \$FULL | tail -2"
    run "Fullnode giả: đăng nhập, ghi danh, phiên sau khi đổi khoá" "cd '$ROOT/tests' && API_BASE=http://localhost:4096/api node api/key-rotation.mjs | tee \$FULL | tail -2"
  else not_up "Fullnode giả: đối chiếu giao dịch đủ tham số"; fi

  # S5 (DESIGN_ROLE_UNIFY): IPFS_PROVIDER=pinata với Pinata + gateway GIẢ (pinata-check.mjs tự bật máy chủ giả ở :4192, không gọi Pinata thật).
  local PIN="IPFS_PROVIDER=pinata PINATA_JWT=fake-jwt-test PINATA_API_URL=http://127.0.0.1:4192 IPFS_GATEWAY=http://127.0.0.1:4192/ipfs"
  local PINENV="CONTRACT_ADDRESS=$TEST_CONTRACT JWT_SECRET=$TEST_JWT DB_NAME=$TEST_DB RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000 VERIFY_ONCHAIN=false LOG_LEVEL=warn $PIN"
  start_svc t-go-pin "$ROOT/backend-go" env "${GOCOV[@]}" $PINENV PORT=4013 ./run.sh
  if wait_up "http://localhost:4013/api/health" "Go pinata-giả (:4013)" 120; then
    run "Lưu tài liệu DID qua Pinata giả" "cd '$ROOT/tests' && DB_NAME=$TEST_DB PINATA_PORT=4192 API_BASE=http://localhost:4013/api node api/pinata-check.mjs | tee \$FULL | tail -2"
  else not_up "Lưu tài liệu DID qua Pinata giả"; fi
}

# ───────────────────────── Chọn bước ─────────────────────────
declare -A WANT=()
case "${1:-}" in
  "")            for i in 1 2 3 4 5 6; do WANT[$i]=1; done; BUILD=1 ;;
  --quick)       for i in 1 2 3 4; do WANT[$i]=1; done; BUILD=0 ;;
  --integration) WANT[4]=1; WANT[5]=1; WANT[6]=1; BUILD=1; NO_DEPLOY_STATIC=1 ;;
  --only)
    [ -n "${2:-}" ] || { err "--only cần danh sách bước, vd: --only api,chain hoặc --only 5,6"; exit 2; }
    BUILD=1
    for x in ${2//,/ }; do
      hit=0; for i in 1 2 3 4 5 6; do [ "$x" = "$i" ] || [ "$x" = "${STEP_NAMES[$i]}" ] && { WANT[$i]=1; hit=1; }; done
      [ $hit = 1 ] || { err "bước lạ: $x (dùng: ${STEP_NAMES[*]:1} hoặc 1–6)"; exit 2; }
    done ;;
  *) err "đối số lạ: $1 (dùng --quick, --integration hoặc --only <bước,...>)"; exit 2 ;;
esac

echo "Kho IPFS: mock (ép cho kiểm thử)"
[ -n "${WANT[1]:-}" ] && step_contract
[ -n "${WANT[2]:-}" ] && step_service
[ -n "${WANT[3]:-}" ] && step_frontend
if [ -n "${WANT[4]:-}" ]; then
  [ -n "${NO_DEPLOY_STATIC:-}" ] || step_deploy_static
  [ "$BUILD" = 1 ] && step_deploy_build
fi
if [ -n "${WANT[5]:-}" ] || [ -n "${WANT[6]:-}" ]; then
  setup_db
  [ -n "${WANT[5]:-}" ] && step_api
  [ -n "${WANT[6]:-}" ] && step_chain
  echo; echo "── Dọn dẹp"
  cleanup; trap - EXIT
fi

if [ "${GO_COVER:-0}" = 1 ]; then
  echo; echo "── Độ phủ Go (chỉ in, không ảnh hưởng kết quả)"
  rm -f "$ROOT/backend-go/bin/server"   # bản -cover: để dev.sh/run.sh build lại bản thường
  echo "số lần khởi động Go: 4; tệp covmeta: $(ls "$COVDIR/int" | grep -c '^covmeta'), covcounters: $(ls "$COVDIR/int" | grep -c '^covcounters')"
  echo "[tích hợp]"; go tool covdata percent -i="$COVDIR/int"
  echo "[unit]";     go tool covdata percent -i="$COVDIR/unit"
  echo "[gộp]";      go tool covdata percent -i="$COVDIR/int,$COVDIR/unit"
  go tool covdata textfmt -i="$COVDIR/int,$COVDIR/unit" -o "$COVDIR/all.txt" \
    && (cd "$ROOT/backend-go" && go tool cover -func="$COVDIR/all.txt" > "$COVDIR/func.txt"; tail -1 "$COVDIR/func.txt"
        echo "[40 hàm phủ thấp nhất (>0 câu lệnh) trong handlers/services/chain]"
        grep -E '/(handlers|services|chain)/' "$COVDIR/func.txt" | sort -t$'\t' -k3 -n -k3 | awk '{p=$NF; sub("%","",p); print p+0, $0}' | sort -n | head -40 | cut -d' ' -f2-)
fi
summary
echo; [ $fail = 0 ] && echo "TẤT CẢ ĐẠT" || echo "THẤT BẠI: ${FAILED[*]}"
exit $fail
