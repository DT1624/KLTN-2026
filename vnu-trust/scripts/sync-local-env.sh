#!/usr/bin/env bash
# Đẩy thông số chuỗi của MÔI TRƯỜNG LOCAL (chain.local.env) sang hai tệp .env:
# backend-go/.env, frontend/.env (frontend dưới tiền tố VITE_).
#
# Khác sync-chain-env.sh (luồng production, đọc chain.env):
#   - KHÔNG ghi các tệp *.env.example (được commit);
#   - từ chối khi CONTRACT_ADDRESS rỗng hoặc TRÙNG địa chỉ trong chain.env (gói production),
#     để môi trường local không bao giờ trỏ vào gói production.
#
#   scripts/sync-local-env.sh [tệp]     (mặc định: chain.local.env)
set -euo pipefail
cd "$(dirname "$0")/.."

SRC=${1:-chain.local.env}
[ -f "$SRC" ] || { echo "LỖI: thiếu $SRC (tạo theo mẫu trong README hoặc chạy make deploy-contract)." >&2; exit 1; }

val() { grep -E "^$1=" "$2" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d "\r\"' " || true; }

CONTRACT_ADDRESS=$(val CONTRACT_ADDRESS "$SRC")
CHAIN_FULLNODE=$(val CHAIN_FULLNODE "$SRC")
CHAIN_ID=$(val CHAIN_ID "$SRC")
CHAIN_FAUCET=$(val CHAIN_FAUCET "$SRC")
CHAIN_EXPLORER=$(val CHAIN_EXPLORER "$SRC")
: "${CHAIN_EXPLORER:=https://explorer.aptoslabs.com/txn}"
# CSDL riêng cho từng tệp chuỗi (tuỳ chọn); không khai thì dùng vnu_trust như cũ.
LOCAL_DB_NAME=$(val LOCAL_DB_NAME "$SRC")
: "${LOCAL_DB_NAME:=vnu_trust}"
[[ $LOCAL_DB_NAME =~ ^[a-z0-9_]+$ ]] || { echo "LỖI: LOCAL_DB_NAME trong $SRC chỉ gồm [a-z0-9_]." >&2; exit 1; }

[[ $CONTRACT_ADDRESS =~ ^0x[0-9a-fA-F]{1,64}$ ]] || { echo "LỖI: $SRC chưa có CONTRACT_ADDRESS hợp lệ (chưa publish gói local?)." >&2; exit 1; }
# CHAIN_FAUCET tuỳ chọn: Aptos testnet không có faucet API.
[ -n "$CHAIN_FULLNODE" ] && [ -n "$CHAIN_ID" ] || { echo "LỖI: $SRC thiếu CHAIN_FULLNODE/CHAIN_ID." >&2; exit 1; }

PROD=$(val CONTRACT_ADDRESS chain.env)
norm() { local h=${1#0[xX]}; h=${h,,}; printf '%064s' "$h" | tr ' ' 0; }
if [ -n "$PROD" ] && [ "$(norm "$PROD")" = "$(norm "$CONTRACT_ADDRESS")" ]; then
  echo "LỖI: CONTRACT_ADDRESS của $SRC trùng gói production trong chain.env ($PROD). Từ chối." >&2
  exit 1
fi

put() {
  local file=$1 key=$2 v=$3
  touch "$file"
  if grep -qE "^${key}=" "$file"; then
    sed -i -E "s|^${key}=.*$|${key}=${v}|" "$file"
  else
    printf '%s=%s\n' "$key" "$v" >>"$file"
  fi
}

for f in backend-go/.env; do
  put "$f" CONTRACT_ADDRESS "$CONTRACT_ADDRESS"
  put "$f" CHAIN_FULLNODE   "$CHAIN_FULLNODE"
  put "$f" CHAIN_ID         "$CHAIN_ID"
  # DB_NAME giữ vnu_trust trong .env dùng chung (đúng cho main); CSDL của dev do dev.sh/Makefile truyền qua môi trường.
  put "$f" DB_NAME          vnu_trust
  echo "  ✓ $f"
done
f=frontend/.env
put "$f" VITE_CONTRACT_ADDRESS "$CONTRACT_ADDRESS"
put "$f" VITE_CHAIN_FULLNODE   "$CHAIN_FULLNODE"
put "$f" VITE_CHAIN_ID         "$CHAIN_ID"
put "$f" VITE_CHAIN_FAUCET     "$CHAIN_FAUCET"
put "$f" VITE_CHAIN_EXPLORER   "$CHAIN_EXPLORER"
echo "  ✓ $f"

echo
echo "LOCAL CONTRACT_ADDRESS = $CONTRACT_ADDRESS  (nguồn: $SRC)"
echo "CSDL (make up) = $LOCAL_DB_NAME"
echo "Dịch vụ đang chạy thì khởi động lại (make restart) để nạp .env mới."
