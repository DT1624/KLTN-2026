#!/usr/bin/env bash
# Dung he thong CUC BO tro vao chuoi THAT va goi hop dong moi (doc .run/publish-next/chain.next.env).
#   ./scripts/live-local.sh up        CSDL vnu_trust_live (tao neu chua co) + Go :4031 + TS :4030 + Vite :5183
#   ./scripts/live-local.sh status
#   ./scripts/live-local.sh down      dung theo PID, GIU CSDL
#   ./scripts/live-local.sh down --drop   nhu tren va XOA CSDL vnu_trust_live
# Cau hinh chi bang bien moi truong (thang .env); khong sua .env, khong dung CSDL vnu_trust.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
LIVE_DB=vnu_trust_live
NEXT_ENV="$ROOT/.run/publish-next/chain.next.env"
GO_PORT=4031; TS_PORT=4030; UI_PORT=5183
[ "$LIVE_DB" = vnu_trust_live ] || { echo "ten CSDL sai"; exit 2; }

nextv() { grep -E "^$1=" "$NEXT_ENV" | head -1 | cut -d= -f2-; }
SVCS="live-ui live-ts live-go"

up() {
  [ -f "$NEXT_ENV" ] || { err "khong co $NEXT_ENV"; return 2; }
  local p
  for p in $GO_PORT $TS_PORT $UI_PORT; do
    [ -z "$(port_pid $p)" ] || { err "cong $p dang bi chiem, dung lai"; return 2; }
  done
  local CONTRACT NODE CID
  CONTRACT=$(nextv CONTRACT_ADDRESS); NODE=$(nextv CHAIN_FULLNODE); CID=$(nextv CHAIN_ID)
  [[ "$CONTRACT" =~ ^0x[0-9a-f]{64}$ ]] || { err "CONTRACT_ADDRESS sai dinh dang"; return 2; }
  start_db || return 1
  if [ "$(psql_c -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$LIVE_DB'")" != 1 ]; then
    psql_c -d postgres -c "CREATE DATABASE $LIVE_DB" >/dev/null || return 1
    psql_c -d "$LIVE_DB" <"$ROOT/db/schema.sql" >/dev/null || return 1
    ok "da tao CSDL $LIVE_DB tu db/schema.sql"
  else info "CSDL $LIVE_DB da co (giu nguyen)"; fi
  local JWT; JWT=$(head -c 48 /dev/urandom | base64 | tr -d '/+=' | head -c 48)
  local COMMON=(CONTRACT_ADDRESS="$CONTRACT" CHAIN_FULLNODE="$NODE" VERIFY_ONCHAIN=true JWT_SECRET="$JWT"
    FRONTEND_ORIGIN="http://localhost:$UI_PORT" DB_NAME=$LIVE_DB LOG_LEVEL=warn
    RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000)
  start_svc live-go "$ROOT/backend-go" env "${COMMON[@]}" PORT=$GO_PORT ./run.sh
  wait_up "http://localhost:$GO_PORT/api/health" "backend Go (:$GO_PORT)" 120 || return 1
  start_svc live-ts "$ROOT/backend" env "${COMMON[@]}" PORT=$TS_PORT ./node_modules/.bin/tsx src/server.ts
  wait_up "http://localhost:$TS_PORT/api/health" "backend TS (:$TS_PORT)" 90 || return 1
  start_svc live-ui "$ROOT/frontend" env VITE_API_GO_URL="http://localhost:$GO_PORT/api" VITE_API_TS_URL="http://localhost:$TS_PORT/api" \
    VITE_CHAIN_FULLNODE="$NODE" VITE_CHAIN_ID="$CID" VITE_CONTRACT_ADDRESS="$CONTRACT" ./node_modules/.bin/vite --port $UI_PORT --strictPort
  wait_up "http://localhost:$UI_PORT/" "Vite (:$UI_PORT)" 60 || return 1
  echo "  Goi hop dong: $CONTRACT"; echo "  Giao dien http://localhost:$UI_PORT  Go :$GO_PORT  TS :$TS_PORT  CSDL $LIVE_DB"
}

down() {
  local s p
  for s in $SVCS; do stop_svc "$s" && ok "da dung $s" || info "$s khong chay (theo PID)"; done
  if [ "${1:-}" = "--drop" ]; then
    docker exec "$PG_CONTAINER" pg_isready -U "$DB_USER" >/dev/null 2>&1 && psql_c -d postgres -c "DROP DATABASE IF EXISTS $LIVE_DB WITH (FORCE)" >/dev/null && ok "da xoa CSDL $LIVE_DB"
  else info "giu CSDL $LIVE_DB"; fi
  for p in $GO_PORT $TS_PORT $UI_PORT; do [ -z "$(port_pid $p)" ] || err "cong $p van mo"; done
}

status() {
  local p
  for p in "$GO_PORT Go" "$TS_PORT TS" "$UI_PORT Vite"; do set -- $p; pid=$(port_pid "$1")
    [ -n "$pid" ] && echo "  ● :$1 $2 (pid $pid)" || echo "  ○ :$1 $2"; done
  docker ps --filter name=$PG_CONTAINER --format '  ● {{.Names}} {{.Status}}' | grep . || echo "  ○ Postgres"
  is_up "http://localhost:$GO_PORT/api/health" && curl -s "http://localhost:$GO_PORT/api/health"; echo
}

case "${1:-}" in
  up) up ;; down) down "${2:-}" ;; status) status ;;
  *) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
