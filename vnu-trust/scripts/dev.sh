#!/usr/bin/env bash
# Bật / tắt từng thành phần hoặc cả hệ thống.
#
#   ./scripts/dev.sh up   [all|db|go|ui]   bật (mặc định: all)
#   ./scripts/dev.sh down [all|db|go|ui]   tắt (mặc định: all, giữ volume dữ liệu)
#   ./scripts/dev.sh restart [thành phần]
#   ./scripts/dev.sh status
#   ./scripts/dev.sh logs <go|ui>
#
# Backend duy nhất là bản Go (:4001); giao diện (:5173) gọi qua proxy /api-go của Vite.
. "$(dirname "$0")/lib.sh"

up() {
  case $1 in
    db) start_db ;;
    go) is_up http://localhost:4001/api/health && { info "backend Go đã chạy"; return; }
        start_svc go "$ROOT/backend-go" ./run.sh
        wait_up http://localhost:4001/api/health "backend Go (:4001)" 120 ;;
    ui) is_up http://localhost:5173/ && { info "frontend đã chạy"; return; }
        start_svc ui "$ROOT/frontend" npm run dev
        wait_up http://localhost:5173/ "frontend   (:5173)" ;;
    all) up db && up go && up ui || return 1
         echo; echo "  Giao diện   http://localhost:5173"
         echo "  Backend Go  http://localhost:4001/health" ;;
    *) err "thành phần lạ: $1"; return 1 ;;
  esac
}

down() {
  case $1 in
    db) (cd "$ROOT" && docker compose stop >/dev/null 2>&1) && ok "đã dừng Postgres (dữ liệu giữ trong volume)" ;;
    go|ui)
      local port; case $1 in go) port=4001 ;; ui) port=5173 ;; esac
      if stop_svc "$1" || stop_port "$port"; then ok "đã dừng $1 (:$port)"; else info "$1 không chạy"; fi ;;
    all) down ui; down go; down db ;;
    *) err "thành phần lạ: $1"; return 1 ;;
  esac
}

case "${1:-}" in
  up)      up "${2:-all}" ;;
  down)    down "${2:-all}" ;;
  restart) down "${2:-all}"; sleep 1; up "${2:-all}" ;;
  status)
    for p in "5173 frontend" "4001 backend Go"; do
      set -- $p; pid=$(port_pid "$1")
      [ -n "$pid" ] && echo "  ● :$1  ${*:2}  (pid $pid)" || echo "  ○ :$1  ${*:2}"
    done
    docker ps --filter name=$PG_CONTAINER --format '  ● {{.Names}}  {{.Status}}' 2>/dev/null | grep . || echo "  ○ Postgres" ;;
  logs)    tail -n 80 -f "$RUN/${2:?chọn go|ui}.log" ;;
  *)       sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
