#!/usr/bin/env bash
# Chuỗi giả lập trên máy (một nút, không faucet, không indexer, không ra mạng) để thử hợp đồng trước khi publish.
#
#   scripts/localnet.sh up               bật nút (dữ liệu mới mỗi lần), chờ API sẵn sàng
#   scripts/localnet.sh publish          publish gói hiện tại bằng ví sinh mới; ghi .run/localnet/chain.env
#   scripts/localnet.sh check-rotation   đổi khoá thật qua key_history::rotate_key rồi đối chiếu
#   scripts/localnet.sh check-wallet     như trên nhưng bằng mã thật của ví (frontend/src/lib): đổi khoá, khôi phục
#   scripts/localnet.sh status
#   scripts/localnet.sh down             tắt nút (theo PID/scope của chính nó) và xoá .run/localnet
#
# Bật nút và publish đều là lệnh nặng: trong đợt làm nhiều nhóm, gọi qua ~/KLTN-wt/nang.
# Biến: LOCALNET_CLI (mặc định movement), LOCALNET_PORT (18080), LOCALNET_MEM (trần RAM của nút, 1G).
# Ví trên chuỗi này sinh tại chỗ trong .run/localnet, không dùng lại khoá nào khác.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
DIR=$REPO/.run/localnet
CLI=${LOCALNET_CLI:-movement}
PORT=${LOCALNET_PORT:-18080}
MEM=${LOCALNET_MEM:-1G}
NODE_URL=http://127.0.0.1:$PORT
UNIT=vnu-localnet-$PORT

die() { echo "LỖI: $*" >&2; exit 1; }
alive() { systemctl --user is-active --quiet "$UNIT.service"; }
ledger() { curl -fsS --max-time 3 "$NODE_URL/v1/" 2>/dev/null; }

up() {
  alive && die "Nút đang chạy ($NODE_URL). Tắt trước: scripts/localnet.sh down"
  for t in "$CLI" systemd-run curl jq; do command -v "$t" >/dev/null || die "Không tìm thấy lệnh '$t'."; done
  if ledger >/dev/null; then die "Cổng $PORT đang có dịch vụ khác."; fi
  rm -rf "$DIR"; mkdir -p "$DIR"
  # Cổng riêng (không đụng 4001/5173/5432/8080), chỉ nghe trên máy.
  cat > "$DIR/override.yaml" <<YAML
api:
  enabled: true
  address: "127.0.0.1:$PORT"
inspection_service:
  address: "127.0.0.1"
  port: $((PORT + 1))
admin_service:
  port: $((PORT + 4))
storage:
  backup_service_address: "127.0.0.1:$((PORT + 2))"
YAML
  systemd-run --user --quiet --collect --unit "$UNIT" -p MemoryMax="$MEM" -p MemorySwapMax=256M \
    --working-directory="$DIR" -E HOME="$HOME" -E PATH="$PATH" \
    bash -c "exec '$(command -v "$CLI")' node run-localnet --test-dir '$DIR/node' --test-config-override '$DIR/override.yaml' \
      --no-faucet --no-txn-stream --bind-to 127.0.0.1 --ready-server-listen-port $((PORT + 3)) --assume-yes >'$DIR/node.log' 2>&1"
  for _ in $(seq 1 150); do
    if [ "$(ledger | jq -r '.block_height // 0')" -ge 2 ] 2>/dev/null; then
      ledger | jq -c '{chain_id, block_height}'
      echo "Nút sẵn sàng: $NODE_URL/v1"
      return
    fi
    alive || { tail -20 "$DIR/node.log" >&2; die "Nút dừng khi khởi động (xem trên)."; }
    sleep 1
  done
  tail -20 "$DIR/node.log" >&2
  down
  die "Nút không sẵn sàng sau 150 giây."
}

publish() {
  alive || die "Nút chưa chạy: scripts/localnet.sh up"
  node scripts/lib/localnet.mjs new-account "$NODE_URL/v1" "$DIR"          # ghi root.key (0600), root.address
  local addr seq pkg
  addr=$(<"$DIR/root.address")
  seq=$(curl -fsS "$NODE_URL/v1/accounts/$addr" | jq -r .sequence_number)
  pkg=$(node scripts/lib/object-address.mjs --sender "$addr" --seq "$seq")
  ( cd contracts-v2 && "$CLI" move create-object-and-publish-package --address-name vnu \
      --named-addresses "root_admin=$addr" --skip-fetch-latest-git-deps --included-artifacts none \
      --url "$NODE_URL" --private-key-file "$DIR/root.key" --max-gas 2000000 --assume-yes ) | tail -15
  curl -fsS "$NODE_URL/v1/accounts/$pkg/module/key_history" >/dev/null || die "Không thấy gói tại $pkg."
  printf 'CONTRACT_ADDRESS=%s\nROOT_ADMIN_ADDRESS=%s\nCHAIN_FULLNODE=%s\nCHAIN_ID=%s\n' \
    "$pkg" "$addr" "$NODE_URL/v1" "$(ledger | jq -r .chain_id)" > "$DIR/chain.env"
  echo "Gói: $pkg (ghi $DIR/chain.env)"
}

check_rotation() {
  [ -f "$DIR/chain.env" ] || die "Chưa publish: scripts/localnet.sh publish"
  node scripts/lib/localnet.mjs check-rotation "$NODE_URL/v1" "$DIR"
}

check_wallet() {
  [ -f "$DIR/chain.env" ] || die "Chưa publish: scripts/localnet.sh publish"
  tests/node_modules/.bin/tsx scripts/lib/localnet-wallet.mts "$NODE_URL/v1" "$DIR"
}

status() {
  if ! alive; then echo "Nút tắt."; return; fi
  ledger | jq -c '{chain_id, block_height}' || true
  systemctl --user show "$UNIT.service" -p MainPID -p MemoryCurrent -p MemoryPeak
}

down() {
  if alive; then systemctl --user stop "$UNIT.service"; fi
  systemctl --user reset-failed "$UNIT.service" 2>/dev/null || true
  rm -rf "$DIR"
  echo "Đã tắt nút và xoá $DIR."
}

case "${1:-}" in
  up) up ;;
  publish) publish ;;
  check-rotation) check_rotation ;;
  check-wallet) check_wallet ;;
  status) status ;;
  down) down ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
