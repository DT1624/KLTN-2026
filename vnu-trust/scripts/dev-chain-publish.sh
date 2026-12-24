#!/usr/bin/env bash
# Publish GÓI RIÊNG CHO NHÁNH dev (chain.dev.env), root_admin + chủ object = ví local ~/.vnu-trust-local/.
#
#   make dev-chain-publish               mô phỏng publish trên fullnode (POST /transactions/simulate), in gas, DỪNG
#   make dev-chain-publish CONFIRM=1     như trên rồi publish THẬT qua scripts/deploy.sh, ghi CONTRACT_ADDRESS vào chain.dev.env
#
# Biến: LOCAL_DIR (khoá ví local), DEV_CHAIN (mặc định chain.dev.env), CONFIRM=1, FORCE=1 (publish lại dù đã có địa chỉ),
#       DEPLOY_FLAGS (cờ thêm cho deploy.sh, vd. "--skip-tests" khi Move đã được kiểm riêng).
# Khoá riêng không bao giờ được in; chỉ truyền cho deploy.sh bằng --key-file (tệp), không qua argv/biến môi trường.
# Gói local cũ (chain.local.env) KHÔNG bị đụng: mọi ghi đi vào $DEV_CHAIN.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)

KEY_DIR=${LOCAL_DIR:-$HOME/.vnu-trust-local}
KEY_FILE=$KEY_DIR/key.hex
DEV_CHAIN=${DEV_CHAIN:-$REPO/chain.dev.env}
CLI=${VNU_CLI:-aptos}
MAX_GAS=2000000   # trần mặc định của CLI vượt giới hạn mạng (bài học: phải đặt tay)

die() { echo "LỖI: $*" >&2; exit 1; }
cfg() { grep -E "^$1=" "$DEV_CHAIN" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d "\r\"' " || true; }
pad64() { local h=${1#0[xX]}; h=${h,,}; printf '0x%064s' "$h" | tr ' ' 0; }

for t in "$CLI" node curl jq; do command -v "$t" >/dev/null || die "Không tìm thấy lệnh '$t'."; done
[ -f "$DEV_CHAIN" ] || die "Thiếu $DEV_CHAIN"
[ -f "$KEY_FILE" ] || die "Thiếu khoá ví local $KEY_FILE"
[ -f "$KEY_DIR/address.txt" ] || die "Thiếu $KEY_DIR/address.txt"

CUR=$(cfg CONTRACT_ADDRESS)
if [[ $CUR =~ ^0[xX][0-9a-fA-F]{1,64}$ ]] && [ "${FORCE:-}" != 1 ]; then
  die "$DEV_CHAIN đã có CONTRACT_ADDRESS=$CUR. Không publish lại (FORCE=1 nếu thật sự muốn gói mới)."
fi

FULLNODE=$(cfg CHAIN_FULLNODE); FULLNODE=${FULLNODE%/}
CHAIN_ID=$(cfg CHAIN_ID)
[ -n "$FULLNODE" ] && [ -n "$CHAIN_ID" ] || die "$DEV_CHAIN thiếu CHAIN_FULLNODE/CHAIN_ID"
LIVE=$(curl -fsS --max-time 20 "$FULLNODE/" | jq -r '.chain_id // empty') || die "Không gọi được $FULLNODE"
[ "$LIVE" = "$CHAIN_ID" ] || die "CHAIN_ID=$CHAIN_ID nhưng fullnode báo $LIVE"

ADDR=$(pad64 "$(<"$KEY_DIR/address.txt")")
# Đối chiếu địa chỉ suy từ khoá với address.txt (khoá đi qua stdin, không in). Khoá dạng lạ thì chỉ cảnh báo:
# deploy.sh tự chuẩn hoá khoá và dùng địa chỉ suy ra làm root_admin.
if KEYADDR=$(node scripts/lib/key-address.mjs <"$KEY_FILE" 2>/dev/null); then
  [ "$KEYADDR" = "$ADDR" ] || die "Địa chỉ suy từ khoá ($KEYADDR) khác $KEY_DIR/address.txt ($ADDR)."
else
  echo "CẢNH BÁO: không suy được địa chỉ từ khoá để đối chiếu address.txt (deploy.sh sẽ tự chuẩn hoá khoá)." >&2
fi

SEQ=$(curl -fsS --max-time 20 "$FULLNODE/accounts/$ADDR" | jq -r '.sequence_number // empty') || die "Không đọc được tài khoản $ADDR (cần có gas; ví local đã dùng nên phải có)."
[[ $SEQ =~ ^[0-9]+$ ]] || die "sequence_number lạ: '$SEQ'"
EXPECTED=$(node scripts/lib/object-address.mjs --sender "$ADDR" --seq "$SEQ") || die "Không tính được địa chỉ object dự kiến."
BAL=$(curl -fsS --max-time 20 "$FULLNODE/accounts/$ADDR/balance/0x1::aptos_coin::AptosCoin" || echo "?")

echo "== mô phỏng publish gói dev (không ghi gì lên chuỗi) =="
echo "  Ví gốc / chủ object : $ADDR   (số dư $BAL octas, sequence $SEQ)"
echo "  Object dự kiến      : $EXPECTED  (tính trước; deploy.sh sẽ đối chiếu với chuỗi)"
echo "  Tệp ghi kết quả     : $DEV_CHAIN"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# Build với vnu = địa chỉ object sẽ sinh ra, root_admin = ví local: bytecode giống hệt lần publish thật.
( cd contracts-v2 && "$CLI" move build-publish-payload --skip-fetch-latest-git-deps \
    --named-addresses "vnu=$EXPECTED,root_admin=$ADDR" --included-artifacts none \
    --json-output-file "$TMP/payload.json" ) || die "build-publish-payload thất bại."

# Chữ ký toàn 0 + khoá công khai thật: fullnode từ chối chữ ký hợp lệ khi mô phỏng. Khoá công khai suy từ tệp khoá
# (ví mới trên mạng mới chưa có giao dịch nào để đọc lại khoá công khai).
PUBKEY=$(node scripts/lib/key-address.mjs --public-key <"$KEY_FILE") || die "Không suy được khoá công khai."
node scripts/simulate-upgrade.mjs "$TMP/payload.json" --mode publish --sender "$ADDR" --max-gas "$MAX_GAS" --public-key "$PUBKEY" \
  || die "Mô phỏng publish KHÔNG thành công. Không publish."

if [ "${CONFIRM:-}" != 1 ]; then
  echo
  echo "Mô phỏng đạt. DỪNG ở đây (chưa gửi gì). Publish thật (không lùi được, tạo hiện vật công khai):"
  echo "  make dev-chain-publish CONFIRM=1"
  exit 0
fi

echo
echo "== publish THẬT (CONFIRM=1) =="
# deploy.sh: kiểm, move test (trừ khi DEPLOY_FLAGS có --skip-tests), biên dịch, gửi, verify, rồi ghi $DEV_CHAIN.
# shellcheck disable=SC2086
CHAIN_ENV_FILE=$DEV_CHAIN VNU_KEY_DIR=$KEY_DIR \
  "$REPO/scripts/deploy.sh" publish --key-file "$KEY_FILE" --max-gas "$MAX_GAS" --yes ${DEPLOY_FLAGS:-}

NEW=$(cfg CONTRACT_ADDRESS)
[[ $NEW =~ ^0[xX][0-9a-fA-F]{1,64}$ ]] || die "Sau publish $DEV_CHAIN không có địa chỉ hợp lệ (xem output deploy.sh)."
echo
echo "Gói dev: $NEW  (đã ghi vào $DEV_CHAIN)"
echo "Bước tiếp:"
echo "  node scripts/council-setup.mjs ...   (dựng hội đồng 2/3 làm root; xem đầu tệp, ghi COUNCIL_ADDRESS vào $DEV_CHAIN)"
echo "  make dev-chain-seed GO=1     (dữ liệu thử)"
echo "  cd frontend && CHAIN_ENV=$DEV_CHAIN LIVE_HOME=\$HOME/.vnu-trust-dev ../tests/node_modules/.bin/tsx ../eval/live/dev-flow.mjs --go"
echo "  make down && make sync-env && make up"
