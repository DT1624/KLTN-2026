#!/usr/bin/env bash
# LUỒNG PRODUCTION: đẩy thông số trong chain.env (gói production) sang các tệp
# cấu hình mẫu được commit: backend-go/.env.example,
# frontend/.env.example (frontend dưới tiền tố VITE_ vì Vite chỉ lộ biến có tiền tố này).
#
# KHÔNG ghi backend-go/.env, frontend/.env: hai tệp đó chỉ dùng cho môi
# trường LOCAL (production đọc biến trên bảng điều khiển Render/Vercel) và do
# `make sync-env` (scripts/sync-local-env.sh, nguồn chain.local.env) quản lý.
#
# deploy/render.yaml chỉ được KIỂM, không ghi: lệch với chain.env thì in cảnh báo để
# người triển khai tự sửa (dịch vụ tạo bằng Blueprint có thể tự áp tệp này khi push).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)

[ -f chain.env ] || { echo "Thiếu chain.env ở $ROOT"; exit 1; }
# shellcheck disable=SC1091
set -a; . ./chain.env; set +a

: "${CONTRACT_ADDRESS:?chain.env thiếu CONTRACT_ADDRESS}"
: "${CHAIN_FULLNODE:?chain.env thiếu CHAIN_FULLNODE}"
: "${CHAIN_ID:?chain.env thiếu CHAIN_ID}"
[[ $CONTRACT_ADDRESS =~ ^0x[0-9a-fA-F]{1,64}$ ]] || { echo "LỖI: chain.env có CONTRACT_ADDRESS=$CONTRACT_ADDRESS (chưa publish trên Aptos testnet?). Từ chối đồng bộ." >&2; exit 1; }
# Aptos testnet không có faucet API: CHAIN_FAUCET tuỳ chọn (rỗng = không có).
: "${CHAIN_FAUCET:=}"
: "${CHAIN_EXPLORER:=https://explorer.aptoslabs.com/txn}"

# put <tệp> <khoá> <giá trị> — có thì sửa tại chỗ, chưa có thì thêm vào cuối.
put() {
  local file=$1 key=$2 val=$3
  touch "$file"
  if grep -qE "^${key}=" "$file"; then
    # Dùng | làm dấu phân cách vì giá trị có chứa dấu /
    sed -i -E "s|^${key}=.*$|${key}=${val}|" "$file"
  else
    printf '%s=%s\n' "$key" "$val" >>"$file"
  fi
}

for f in backend-go/.env.example; do
  [ -f "$f" ] || continue
  put "$f" CONTRACT_ADDRESS "$CONTRACT_ADDRESS"
  put "$f" CHAIN_FULLNODE   "$CHAIN_FULLNODE"
  put "$f" CHAIN_ID         "$CHAIN_ID"
  echo "  ✓ $f"
done

for f in frontend/.env.example; do
  [ -f "$f" ] || continue
  put "$f" VITE_CONTRACT_ADDRESS "$CONTRACT_ADDRESS"
  put "$f" VITE_CHAIN_FULLNODE   "$CHAIN_FULLNODE"
  put "$f" VITE_CHAIN_ID         "$CHAIN_ID"
  put "$f" VITE_CHAIN_FAUCET     "$CHAIN_FAUCET"
  put "$f" VITE_CHAIN_EXPLORER   "$CHAIN_EXPLORER"
  echo "  ✓ $f"
done
echo "  · bỏ qua backend-go/.env, frontend/.env (môi trường local: make sync-env)"

# Kiểm (không ghi) deploy/render.yaml: giá trị ngay sau "- key: CONTRACT_ADDRESS".
norm() { local h=${1#0[xX]}; h=${h,,}; printf '%064s' "$h" | tr ' ' 0; }
RENDER=deploy/render.yaml
if [ -f "$RENDER" ]; then
  r=$(awk '/-[[:space:]]*key:[[:space:]]*CONTRACT_ADDRESS[[:space:]]*$/ {f=1; next}
           f && /value:/ {v=$0; sub(/.*value:[[:space:]]*/, "", v); gsub(/["'"'"'[:space:]]/, "", v); print v; exit}' "$RENDER")
  if [ -z "$r" ]; then
    echo "CẢNH BÁO: không đọc được CONTRACT_ADDRESS trong $RENDER; hãy kiểm tay." >&2
  elif [ "$(norm "$r")" != "$(norm "$CONTRACT_ADDRESS")" ]; then
    echo "CẢNH BÁO: $RENDER có CONTRACT_ADDRESS=$r, KHÁC chain.env ($CONTRACT_ADDRESS)." >&2
    echo "          Script không tự sửa. Sửa tay nếu muốn đồng bộ (lưu ý: dịch vụ Blueprint có thể tự áp khi push)." >&2
  else
    echo "  ✓ $RENDER khớp chain.env (chỉ kiểm, không ghi)"
  fi
fi

echo
echo "CONTRACT_ADDRESS (production) = $CONTRACT_ADDRESS"
echo "Production thật đọc biến trên bảng điều khiển: đổi Render CONTRACT_ADDRESS và Vercel VITE_CONTRACT_ADDRESS (+ Redeploy)."
