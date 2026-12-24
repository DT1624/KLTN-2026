#!/usr/bin/env bash
# Bo test trinh duyet cach ly: Postgres (CSDL vnu_trust_ui) + backend Go :4181 (+ :4182 han muc dang nhap thap) + fullnode gia :4189 + Vite :4180.
#   ./tests/e2e-ui/run.sh                  chay moi pha theo tests/e2e-ui/phases.tsv (nguon duy nhat cua danh sach pha)
#   ./tests/e2e-ui/run.sh --shard E4       chi cac pha cua manh E4 (v3 yc dk; E1 = 1 a2 b2, E2 = 2, E3 = 3) -- CI goi theo manh
#   ./tests/e2e-ui/run.sh --list           in bang pha, khong chay
#   PHASES="1 a2" ./tests/e2e-ui/run.sh   chon pha bang bien moi truong (tuong thich ban cu)
# Moi pha ghi tests/e2e-ui/out/report-phase<id>.json; ma thoat != 0 neu co ca HONG.
# Don dau ra (trap EXIT): dung tung dich vu theo PID/nhom tien trinh da bat (khong pkill -f), xoa CSDL vnu_trust_ui.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$HERE/../../scripts/lib.sh"   # ROOT, start_svc, stop_svc, wait_up, psql_c, start_db
set +e   # lib.sh bat -u/pipefail; tu xu ly loi

# --- Bang pha: tests/e2e-ui/phases.tsv (id script runner report needs shard mo ta) ---
PH_ID=(); PH_SCRIPT=(); PH_RUNNER=(); PH_REPORT=(); PH_NEEDS=(); PH_SHARD=()
while IFS=$'\t' read -r id script runner report needs shard _; do
  case "$id" in ""|\#*) continue ;; esac
  PH_ID+=("$id"); PH_SCRIPT+=("$script"); PH_RUNNER+=("$runner"); PH_REPORT+=("$report"); PH_NEEDS+=("$needs"); PH_SHARD+=("$shard")
done <"$HERE/phases.tsv"
[ ${#PH_ID[@]} -gt 0 ] || { echo "phases.tsv rong hoac khong doc duoc"; exit 2; }
SHARD=""
while [ $# -gt 0 ]; do
  case "$1" in
    --shard) SHARD="${2:-}"; [ -n "$SHARD" ] || { echo "--shard can ten manh (E1..E4)"; exit 2; }; shift ;;
    --list) for i in "${!PH_ID[@]}"; do printf '%-4s %-24s %-5s manh %s  %s\n' "${PH_ID[$i]}" "${PH_SCRIPT[$i]}" "${PH_RUNNER[$i]}" "${PH_SHARD[$i]}" "${PH_NEEDS[$i]}"; done; exit 0 ;;
    *) echo "doi so la: $1 (dung --shard E1..E4 | --list)"; exit 2 ;;
  esac
  shift
done
if [ -n "$SHARD" ]; then
  PHASES=""; for i in "${!PH_ID[@]}"; do [ "${PH_SHARD[$i]}" = "$SHARD" ] && PHASES="$PHASES ${PH_ID[$i]}"; done
  [ -n "$PHASES" ] || { echo "manh '$SHARD' khong co pha nao trong phases.tsv"; exit 2; }
else PHASES=${PHASES:-"${PH_ID[*]}"}; fi
for ph in $PHASES; do   # kiem truoc khi bat dich vu: pha la phai bao loi som
  found=0; for i in "${!PH_ID[@]}"; do [ "${PH_ID[$i]}" = "$ph" ] && found=1; done
  [ $found = 1 ] || { echo "pha '$ph' khong co trong phases.tsv (co: ${PH_ID[*]})"; exit 2; }
done

UI_DB=vnu_trust_ui
[ "$UI_DB" = vnu_trust_ui ] || { echo "ten CSDL sai"; exit 2; }
OUT="$HERE/out"; mkdir -p "$OUT"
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
CONTRACT=$(cd "$ROOT/tests" && node --input-type=module -e 'import { REAL_PKG } from "./fakes/fake-chain-v3.mjs"; console.log(REAL_PKG)')
[[ "$CONTRACT" =~ ^0x[0-9a-f]{64}$ ]] || { echo "khong xac dinh duoc dia chi goi v3 (REAL_PKG): '$CONTRACT'"; exit 1; }
# Mat khau CSDL: bien moi truong > .env goc (worktree khong co backend-go/.env) > backend-go/.env; giong scripts/test.sh
if [ -z "${DB_PASSWORD:-}" ]; then
  DB_PASSWORD=$(grep -shE '^DB_PASSWORD=' "$ROOT/.env" "$ROOT/backend-go/.env" | head -1 | cut -d= -f2)
  [ -n "$DB_PASSWORD" ] && export DB_PASSWORD
fi
JWT=$(head -c 48 /dev/urandom | base64 | tr -d '/+=' | head -c 48)

# 1) fullnode gia v3 (engine tests/fakes/fake-chain-v3.mjs + tuyen cua giao dien; tsx de import mnemonic.ts). Goc = hoi dong multisig 2/3
start_svc ui-chain "$ROOT" env CONTRACT_ADDRESS="$CONTRACT" PORT=4189 "$ROOT/tests/node_modules/.bin/tsx" "$ROOT/tests/fakes/fake-chain-v3-http.mjs"
wait_up "http://127.0.0.1:4189/v1/" "fullnode gia (:4189)" 30 || exit 1

# 1b) Voi phi giao dich (POST /api/gas/drip): khoa thu NGAU NHIEN sinh luc chay (seed 32 byte hex, khong commit, khong ghi dia),
# dia chi voi = SHA3-256(khoa cong khai || 0x00), nap san APT cho dia chi do qua /mint cua fullnode gia (khong goi mang that).
TAP_KEY=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
TAP_ADDR=$(cd "$ROOT/tests" && TAP_KEY=$TAP_KEY node --input-type=module -e 'import { ed25519 } from "@noble/curves/ed25519"; import { sha3_256 } from "@noble/hashes/sha3";
  const pub = ed25519.getPublicKey(Buffer.from(process.env.TAP_KEY, "hex")); console.log("0x" + Buffer.from(sha3_256(new Uint8Array([...pub, 0]))).toString("hex"))')
[[ "$TAP_ADDR" =~ ^0x[0-9a-f]{64}$ ]] || { echo "khong suy ra duoc dia chi voi"; exit 1; }
export TAP_ADDR
curl -fsS -X POST "http://127.0.0.1:4189/v1/mint?address=$TAP_ADDR&amount=100000000000" >/dev/null || { echo "khong nap duoc cho voi"; exit 1; }
ok "voi gas: dia chi $TAP_ADDR da nap san (khoa thu ngau nhien)"

# Tran chong spam: bo e2e dan moi thao tac tu mot IP nen mac dinh nang/tat. E2E_DEFAULT_LIMITS=1 chay voi GIA TRI MAC DINH cua
# dich vu (chi giu han muc dang nhap/chung cua bo) de chac nguoi dung giao dien khong dinh 429.
if [ "${E2E_DEFAULT_LIMITS:-0}" = 1 ]; then E2E_LIMITS=(); else E2E_LIMITS=(REGISTER_RATE_PER_MIN=100000 PUBLIC_CHAIN_RATE_PER_MIN=100000 PUBLIC_CHAIN_BURST=100000 PUBLIC_CHAIN_TOTAL_PER_MIN=1000000 WALLET_RATE_PER_MIN=0 AUTH_ADDR_RATE_PER_MIN=0 IPFS_READ_RATE_PER_MIN=0 BOX_READ_RATE_PER_MIN=0 BOX_CREATE_RATE_PER_MIN=0 ANSWER_RATE_PER_MIN=0 PIN_RATE_PER_MIN=0 PRESENTATION_RATE_PER_MIN=0 SHARE_VERIFY_RATE_PER_MIN=0 VERIFY_RECORD_RATE_PER_MIN=0 WRITE_RATE_PER_MIN=0 ITEMS_RATE_PER_MIN=0 REGISTER_DAILY_TOTAL=0); fi
# 2) backend Go (VERIFY_ONCHAIN=true tro vao fullnode gia)
start_go() { start_svc ui-go "$ROOT/backend-go" env GAS_TAP_KEY="$TAP_KEY" CHAIN_ID=2 GAS_TAP_PER_IP_DAY=1000 GAS_TAP_DAILY_MAX=1000 DB_NAME=$UI_DB PORT=4181 FRONTEND_ORIGIN=http://localhost:4180 \
  CHAIN_FULLNODE=http://localhost:4189/v1 VERIFY_ONCHAIN=true RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000 ${E2E_LIMITS[@]+"${E2E_LIMITS[@]}"} \
  LOG_LEVEL=warn IPFS_PROVIDER=mock PINATA_JWT= CONTRACT_ADDRESS="$CONTRACT" JWT_SECRET="$JWT" ./run.sh
  wait_up "http://localhost:4181/api/health" "backend Go (:4181)" 120; }
start_go || exit 1

# 2b) backend Go thu hai chi de thu 429 dang nhap (AUTH_RATE_LIMIT_PER_MIN thap). Dung binary da build o buoc 2.
DBPW=${DB_PASSWORD:-}
start_svc ui-go2 "$ROOT/backend-go" env ${DBPW:+DB_PASSWORD=$DBPW} DB_NAME=$UI_DB PORT=4182 FRONTEND_ORIGIN=http://localhost:4180 \
  CHAIN_FULLNODE=http://localhost:4189/v1 VERIFY_ONCHAIN=true RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=3 ${E2E_LIMITS[@]+"${E2E_LIMITS[@]}"} \
  LOG_LEVEL=warn IPFS_PROVIDER=mock PINATA_JWT= CONTRACT_ADDRESS="$CONTRACT" JWT_SECRET="$JWT" ./bin/server
wait_up "http://localhost:4182/api/health" "backend Go #2 (:4182, han muc dang nhap thap)" 60 || exit 1

# 3) Vite dev server; bien shell thang frontend/.env; khong dat VITE_API_BASE
start_svc ui-vite "$ROOT/frontend" env VITE_API_GO_URL=http://localhost:4181/api VITE_CHAIN_FULLNODE=http://127.0.0.1:4189/v1 VITE_CHAIN_FULLNODES= \
  VITE_CHAIN_ID=2 VITE_CONTRACT_ADDRESS="$CONTRACT" \
  ./node_modules/.bin/vite --config "$HERE/vite.e2e.config.mjs" --port 4180 --strictPort
wait_up "http://localhost:4180/" "Vite (:4180)" 60 || exit 1

# 4) kich ban theo phases.tsv (moi pha tu bao cao; exit cua run.sh != 0 neu bat ky ca nao hong)
cd "$HERE"
export CHAIN_BASE=http://127.0.0.1:4189 UI_BASE=http://localhost:4180 CONTRACT_ADDRESS="$CONTRACT"
rc=0
for ph in $PHASES; do
  for i in "${!PH_ID[@]}"; do [ "${PH_ID[$i]}" = "$ph" ] && idx=$i; done
  script=${PH_SCRIPT[$idx]}; runner=${PH_RUNNER[$idx]}; needs=${PH_NEEDS[$idx]}
  rm -f "$OUT/report-phase$ph.json"  # tranh doc bao cao cu
  [ "$needs" = restart-go ] && { stop_svc ui-go; start_go || exit 1; }   # backend nho "goi chua co key_history" 10 phut tu cac pha truoc: bat lai
  [ "$needs" = go2 ] && export GO2_BASE=http://localhost:4182/api
  case "$runner" in
    tsx) "$ROOT/tests/node_modules/.bin/tsx" "$script" ;;   # tsx: kich ban doc frontend/src/lib/mnemonic.ts
    *)   node "$script" ;;
  esac
  r=$?
  # Pha co bao cao luon thoat 0 (ca hong la ket qua). 85.8: exit cua run.sh phai phan anh ca HONG/FATAL; thieu bao cao cung la loi.
  if [ "${PH_REPORT[$idx]}" = 1 ]; then
    bad=$(node -e 'try{const r=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));console.log((r.cases||[]).filter(c=>!c.ok).length)}catch(e){console.log("NOREPORT")}' "$OUT/report-phase$ph.json")
    echo "phase$ph: ca hong=$bad"
    if [ "$bad" = NOREPORT ] || [ "$bad" != 0 ]; then [ $r != 0 ] || r=1; fi
  fi
  echo "phase$ph exit=$r"; [ $r = 0 ] || rc=$r
done
# anh man hinh (khong commit): .run/e2e-shots/
mkdir -p "$ROOT/.run/e2e-shots" && cp -f "$OUT"/*.png "$ROOT/.run/e2e-shots/" 2>/dev/null
exit $rc
