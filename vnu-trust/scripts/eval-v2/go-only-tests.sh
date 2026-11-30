#!/usr/bin/env bash
# Chạy lại các bộ kiểm chỉ trên dịch vụ Go (cho số liệu khoá luận). Cách ly: CSDL vnu_trust_gotest, cổng 4031 (offline)
# và 4036 (nghiêm ngặt + fullnode giả :4099 do tx-binding.mjs tự bật). Dọn sạch khi thoát.
. "$(dirname "$0")/../lib.sh"
DBN=vnu_trust_gotest
DB_WAS_UP=0; docker exec "$PG_CONTAINER" pg_isready -U "$DB_USER" >/dev/null 2>&1 && DB_WAS_UP=1
cleanup() {
  for s in g-off g-mock; do stop_svc "$s" 2>/dev/null; done; for p in 4031 4036 4099; do stop_port $p 2>/dev/null; done
  psql_c -d postgres -c "DROP DATABASE IF EXISTS $DBN WITH (FORCE)" >/dev/null 2>&1 && ok "đã xoá CSDL $DBN"
  [ "$DB_WAS_UP" = 0 ] && (cd "$ROOT" && docker compose stop >/dev/null 2>&1)
  rm -f "$RUN"/g-*.log "$ROOT"/frontend/.tmp-*.mjs
}
trap cleanup EXIT
start_db || exit 1
psql_c -d postgres -c "DROP DATABASE IF EXISTS $DBN WITH (FORCE)" -c "CREATE DATABASE $DBN" >/dev/null || exit 1
psql_c -d "$DBN" <"$ROOT/db/schema.sql" >/dev/null || exit 1
ENV="DB_NAME=$DBN RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000 VERIFY_ONCHAIN=false LOG_LEVEL=warn"
start_svc g-off "$ROOT/backend-go" env $ENV PORT=4031 ./run.sh
wait_up "http://localhost:4031/api/health" "Go offline (:4031)" 120 || exit 1
export DB_NAME=$DBN
echo "── Ví trong trình duyệt — Go"; (cd "$ROOT/frontend" && API_BASE=http://localhost:4031/api node scripts/wallet-e2e.mjs | tail -2)
echo "── Đăng nhập máy khác — Go"; (cd "$ROOT/frontend" && API_BASE=http://localhost:4031/api node scripts/cross-device.mjs | tail -2)
MOCK="DB_NAME=$DBN VERIFY_ONCHAIN=true CHAIN_FULLNODE=http://localhost:4099/v1 LOG_LEVEL=warn RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000"
start_svc g-mock "$ROOT/backend-go" env $MOCK PORT=4036 ./run.sh
wait_up "http://localhost:4036/health" "Go nghiêm ngặt-giả (:4036)" 120 || exit 1
echo "── Xác minh giao dịch đủ tham số — chỉ Go"; (cd "$ROOT/backend" && TS_BASE=skip GO_BASE=http://localhost:4036/api node scripts/tx-binding.mjs | grep -E "FAIL|PASS  --|/[0-9]+ PASS" | tail -8)
