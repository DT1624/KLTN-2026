#!/usr/bin/env bash
# Thí nghiệm tải (E) và quy mô dữ liệu (D) cho khoá luận — chỉ backend Go, gói v2.
#   OUT_DIR=<thư mục> ROUNDS=10 N=1000 ./eval/v2/run-go.sh [sweep|scale|all]
# Cách ly: CSDL riêng vnu_trust_eval (tạo mới, xoá khi xong), cổng 4021, VERIFY_ONCHAIN=false.
# Ghim CPU: Postgres + dịch vụ ở {0,1}, bộ sinh tải ở {2,3}; trả cpuset của Postgres khi thoát.
. "$(dirname "$0")/../../scripts/lib.sh"
EVAL_DB=vnu_trust_eval
OUT="${OUT_DIR:?cần OUT_DIR}"; mkdir -p "$OUT"
GO=http://localhost:4021/api
SVC_CPUS=0,1; LOAD_CPUS=2,3
WHAT=${1:-all}
DB_WAS_UP=0; docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U "$DB_USER" >/dev/null 2>&1 && DB_WAS_UP=1
CPUSET_BEFORE=""
cleanup() {
  echo "── Dọn dẹp"
  stop_svc e-go 2>/dev/null; stop_port 4021 2>/dev/null
  if docker ps -q --filter name=$PG_CONTAINER | grep -q .; then
    docker update --cpuset-cpus "${CPUSET_BEFORE:-0-$(($(nproc) - 1))}" "$PG_CONTAINER" >/dev/null 2>&1 && ok "trả lại cpuset Postgres"
    psql_c -d postgres -c "DROP DATABASE IF EXISTS $EVAL_DB WITH (FORCE)" >/dev/null 2>&1 && ok "đã xoá CSDL $EVAL_DB"
    [ "$DB_WAS_UP" = 0 ] && (cd "$ROOT" && docker compose stop >/dev/null 2>&1) && ok "đã tắt lại Postgres"
  fi
  rm -f "$OUT/state-go.json" "$RUN"/e-go.log; rm -rf "$ROOT/backend-go/bin"
}
trap cleanup EXIT
start_db || exit 1
CPUSET_BEFORE=$(docker inspect -f '{{.HostConfig.CpusetCpus}}' "$PG_CONTAINER")
psql_c -d postgres -c "DROP DATABASE IF EXISTS $EVAL_DB WITH (FORCE)" -c "CREATE DATABASE $EVAL_DB" >/dev/null || exit 1
psql_c -d "$EVAL_DB" <"$ROOT/db/schema.sql" >/dev/null || exit 1
(cd "$ROOT/backend-go" && go build -o ./bin/server ./cmd/server) || exit 1
docker update --cpuset-cpus "$SVC_CPUS" "$PG_CONTAINER" >/dev/null || exit 1
ENV="DB_NAME=$EVAL_DB RATE_LIMIT_PER_MIN=100000000 AUTH_RATE_LIMIT_PER_MIN=1000000 WALLET_RATE_PER_MIN=0 AUTH_ADDR_RATE_PER_MIN=0 IPFS_READ_RATE_PER_MIN=0 BOX_READ_RATE_PER_MIN=0 BOX_CREATE_RATE_PER_MIN=0 ANSWER_RATE_PER_MIN=0 PIN_RATE_PER_MIN=0 PRESENTATION_RATE_PER_MIN=0 SHARE_VERIFY_RATE_PER_MIN=0 VERIFY_RECORD_RATE_PER_MIN=0 WRITE_RATE_PER_MIN=0 ITEMS_RATE_PER_MIN=0 REGISTER_DAILY_TOTAL=0 REGISTER_RATE_PER_MIN=0 REGISTER_TOTAL_PER_MIN=0 PUBLIC_CHAIN_RATE_PER_MIN=0 PUBLIC_CHAIN_TOTAL_PER_MIN=0 PUBLIC_CHAIN_CONCURRENCY=0 PIN_DAILY_PER_WALLET=0 PIN_DAILY_TOTAL=0 SHARE_MAX_ACTIVE_PER_WALLET=0 SHARE_MAX_TOTAL_BYTES=0 VERIFY_RECORD_DAILY_PER_WALLET=0 VERIFY_ONCHAIN=false LOG_LEVEL=warn IPFS_PROVIDER=mock PINATA_JWT="
echo "Kho IPFS: mock (ép cho kiểm thử)"
start_svc e-go "$ROOT/backend-go" taskset -c "$SVC_CPUS" env $ENV PORT=4021 ./run.sh
wait_up "$GO/health" "backend Go (:4021)" 120 || exit 1
export API_BASE=$GO OUT_DIR="$OUT" EVAL_DB DB_USER PG_CONTAINER CPUSET_SVC=$SVC_CPUS CPUSET_LOAD=$LOAD_CPUS
cd "$ROOT/tests"
taskset -c $LOAD_CPUS node tools/eval-load-go.mjs setup || exit 1
if [ "$WHAT" = all ] || [ "$WHAT" = sweep ]; then taskset -c $LOAD_CPUS node tools/eval-load-go.mjs sweep || exit 1; fi
if [ "$WHAT" = all ] || [ "$WHAT" = scale ]; then taskset -c $LOAD_CPUS node tools/eval-load-go.mjs scale || exit 1; fi
