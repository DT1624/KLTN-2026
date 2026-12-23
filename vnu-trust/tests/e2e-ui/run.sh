#!/usr/bin/env bash
# Bo test trinh duyet cach ly: Postgres (CSDL vnu_trust_ui) + backend Go :4181 + fullnode gia :4189 + Vite :4180.
#   ./tests/e2e-ui/run.sh            chay pha 1, ghi tests/e2e-ui/out/report-phase1.json
# Don dau ra (trap EXIT): dung tung dich vu theo PID/nhom tien trinh da bat (khong pkill -f), xoa CSDL vnu_trust_ui.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$HERE/../../scripts/lib.sh"   # ROOT, start_svc, stop_svc, wait_up, psql_c, start_db
set +e   # lib.sh bat -u/pipefail; tu xu ly loi

UI_DB=vnu_trust_ui
[ "$UI_DB" = vnu_trust_ui ] || { echo "ten CSDL sai"; exit 2; }
OUT="$HERE/out"; mkdir -p "$OUT"
PORTS_ALL="4180 4181 4182 4183 4184 4185 4186 4187 4188 4189"
for p in 4180 4181 4189; do
  [ -z "$(port_pid $p)" ] || { echo "cong $p dang bi chiem, dung lai"; exit 2; }
done
DB_WAS_UP=1; docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U "$DB_USER" >/dev/null 2>&1 || DB_WAS_UP=0

cleanup() {
  set +e
  for s in ui-chrome ui-vite ui-go2 ui-go ui-chain; do stop_svc "$s" 2>/dev/null; done
  if docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U "$DB_USER" >/dev/null 2>&1; then
    [ "$UI_DB" = vnu_trust_ui ] && psql_c -d postgres -c "DROP DATABASE IF EXISTS $UI_DB WITH (FORCE)" >/dev/null 2>&1 && ok "da xoa CSDL $UI_DB"
    [ "$DB_WAS_UP" = 0 ] && (cd "$ROOT" && docker compose stop >/dev/null 2>&1) && ok "da tat lai Postgres"
  fi
  echo "--- ss -ltnp (4180-4189)"; ss -ltnp 2>/dev/null | grep -E ":418[0-9] " || echo "(khong cong nao mo)"
}
trap cleanup EXIT

echo "Kho IPFS: mock (ép cho kiểm thử)"
start_db || exit 1
psql_c -d postgres -c "DROP DATABASE IF EXISTS $UI_DB WITH (FORCE)" -c "CREATE DATABASE $UI_DB" >/dev/null || exit 1
psql_c -d "$UI_DB" <"$ROOT/db/schema.sql" >/dev/null || exit 1
ok "CSDL $UI_DB da nap luoc do"

# Goi v3: dia chi cua fullnode gia v3 (REAL_PKG, dung theo JSON that o tests/fixtures/v3-chain/world.json), giong scripts/test.sh.
# KHONG doc chain.env (goi production cu) hay backend-go/.env: dich vu doc dia chi khac thi moi giao dich gia bi tu choi.
CONTRACT=$(cd "$ROOT/tests" && node --input-type=module -e 'import { REAL_PKG } from "./lib/fake-chain-v3.mjs"; console.log(REAL_PKG)')
[[ "$CONTRACT" =~ ^0x[0-9a-f]{64}$ ]] || { echo "khong xac dinh duoc dia chi goi v3 (REAL_PKG): '$CONTRACT'"; exit 1; }
# Mat khau CSDL: bien moi truong > .env goc (worktree khong co backend-go/.env) > backend-go/.env; giong scripts/test.sh
if [ -z "${DB_PASSWORD:-}" ]; then
  DB_PASSWORD=$(grep -shE '^DB_PASSWORD=' "$ROOT/.env" "$ROOT/backend-go/.env" | head -1 | cut -d= -f2)
  [ -n "$DB_PASSWORD" ] && export DB_PASSWORD
fi
JWT=$(head -c 48 /dev/urandom | base64 | tr -d '/+=' | head -c 48)

# 1) fullnode gia v3 (engine tests/lib/fake-chain-v3.mjs + tuyen cua giao dien; tsx de import mnemonic.ts). Goc = hoi dong multisig 2/3
start_svc ui-chain "$ROOT" env CONTRACT_ADDRESS="$CONTRACT" PORT=4189 "$ROOT/tests/node_modules/.bin/tsx" "$HERE/fake-chain-v3-http.mjs"
wait_up "http://127.0.0.1:4189/v1/" "fullnode gia (:4189)" 30 || exit 1

# 2) backend Go (VERIFY_ONCHAIN=true tro vao fullnode gia)
start_go() { start_svc ui-go "$ROOT/backend-go" env DB_NAME=$UI_DB PORT=4181 FRONTEND_ORIGIN=http://localhost:4180 \
  CHAIN_FULLNODE=http://localhost:4189/v1 VERIFY_ONCHAIN=true RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000 \
  LOG_LEVEL=warn IPFS_PROVIDER=mock PINATA_JWT= CONTRACT_ADDRESS="$CONTRACT" JWT_SECRET="$JWT" ./run.sh
  wait_up "http://localhost:4181/api/health" "backend Go (:4181)" 120; }
start_go || exit 1

# 2b) backend Go thu hai chi de thu 429 dang nhap (AUTH_RATE_LIMIT_PER_MIN thap). Dung binary da build o buoc 2.
DBPW=${DB_PASSWORD:-}
start_svc ui-go2 "$ROOT/backend-go" env ${DBPW:+DB_PASSWORD=$DBPW} DB_NAME=$UI_DB PORT=4182 FRONTEND_ORIGIN=http://localhost:4180 \
  CHAIN_FULLNODE=http://localhost:4189/v1 VERIFY_ONCHAIN=true RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=3 \
  LOG_LEVEL=warn IPFS_PROVIDER=mock PINATA_JWT= CONTRACT_ADDRESS="$CONTRACT" JWT_SECRET="$JWT" ./bin/server
wait_up "http://localhost:4182/api/health" "backend Go #2 (:4182, han muc dang nhap thap)" 60 || exit 1

# 3) Vite dev server; bien shell thang frontend/.env; khong dat VITE_API_BASE
start_svc ui-vite "$ROOT/frontend" env VITE_API_GO_URL=http://localhost:4181/api VITE_CHAIN_FULLNODE=http://127.0.0.1:4189/v1 \
  VITE_CHAIN_FAUCET=http://127.0.0.1:4189 VITE_CHAIN_ID=250 VITE_CONTRACT_ADDRESS="$CONTRACT" \
  ./node_modules/.bin/vite --config "$HERE/vite.e2e.config.mjs" --port 4180 --strictPort
wait_up "http://localhost:4180/" "Vite (:4180)" 60 || exit 1

# 4) kich ban: pha 1, 2, 3 roi a2 (moi pha tu bao cao; exit cua run.sh != 0 neu bat ky ca nao hong)
cd "$HERE"
export CHAIN_BASE=http://127.0.0.1:4189 UI_BASE=http://localhost:4180 CONTRACT_ADDRESS="$CONTRACT"
PHASES=${PHASES:-"1 2 3 v3 yc a2 dk"}  # v3: hanh vi rieng cua goi v3 (v3.mjs)  # yc: yeu cau xac minh (request.mjs); dk: doi khoa vi (rotate.mjs); a2: A2 (85.6) mac dinh khong POST ban trinh bay; chi can Vite, moi /api bi gia lap
rc=0
for ph in $PHASES; do
  rm -f "$OUT/report-phase$ph.json"  # tranh doc bao cao cu
  if [ "$ph" = 2 ]; then GO2_BASE=http://localhost:4182/api node phase2.mjs
  elif [ "$ph" = 3 ]; then node phase3.mjs   # 90.6: phan trang, giam goi nen, thu hoi lo >100; du lieu gieo vao CSDL + fullnode gia
  elif [ "$ph" = yc ]; then node request.mjs
  elif [ "$ph" = v3 ]; then node v3.mjs
  elif [ "$ph" = dk ]; then
    # Backend nho "goi chua co key_history" 10 phut tu cac pha truoc: bat lai. tsx: kich ban doc frontend/src/lib/mnemonic.ts.
    stop_svc ui-go; start_go || exit 1
    "$ROOT/tests/node_modules/.bin/tsx" rotate.mjs
  elif [ "$ph" = a2 ]; then node a2-verify-default.mjs
  else node phase1.mjs; fi
  r=$?
  # phase1/2 luon thoat 0 (ca hong la ket qua). 85.8: exit cua run.sh phai phan anh ca HONG/FATAL; thieu bao cao cung la loi.
  if [ "$ph" = 1 ] || [ "$ph" = 2 ] || [ "$ph" = 3 ] || [ "$ph" = yc ] || [ "$ph" = v3 ] || [ "$ph" = dk ]; then
    bad=$(node -e 'try{const r=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));console.log((r.cases||[]).filter(c=>!c.ok).length)}catch(e){console.log("NOREPORT")}' "$OUT/report-phase$ph.json")
    echo "phase$ph: ca hong=$bad"
    if [ "$bad" = NOREPORT ] || [ "$bad" != 0 ]; then [ $r != 0 ] || r=1; fi
  fi
  echo "phase$ph exit=$r"; [ $r = 0 ] || rc=$r
done
# anh man hinh (khong commit): .run/e2e-shots/
mkdir -p "$ROOT/.run/e2e-shots" && cp -f "$OUT"/*.png "$ROOT/.run/e2e-shots/" 2>/dev/null
exit $rc
