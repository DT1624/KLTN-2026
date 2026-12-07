#!/usr/bin/env bash
# Xuất bản / nâng cấp gói contracts-v2 theo "object code deployment".
#
#   scripts/deploy.sh <check|simulate|publish|upgrade|verify> [tuỳ chọn]
#
#   check                  kiểm công cụ, chain.env, chain id, ASCII, abi-check. Không gửi gì.
#   simulate [publish|upgrade]   check + kiểm số dư + biên dịch thử (move compile) + tóm tắt. Không gửi gì.
#                          LƯU Ý: CLI hiện không có chế độ mô phỏng an toàn cho object publish;
#                          `--local` của movement 3.5.0 GỬI THẬT (sự cố 30/11/2026), nên script không dùng.
#   publish                tạo object MỚI chứa gói; verify; ghi CONTRACT_ADDRESS vào chain.env.
#   upgrade                nâng cấp object hiện tại (CONTRACT_ADDRESS, hoặc --object).
#   verify                 kiểm object trên chuỗi (root_admin, module, chính sách, source rỗng).
#
#   --key-file PATH        khoá riêng (hex) trong tệp; bỏ qua thì nhập ẩn từ bàn phím
#   --root-admin 0x...     root_admin ghi đè (mặc định: địa chỉ suy từ khoá; cấm 0x0)
#   --object 0x...         object đích cho upgrade/verify (mặc định CONTRACT_ADDRESS)
#   --write                (chỉ với verify, cần --object) verify xanh thì ghi CONTRACT_ADDRESS vào chain.env
#                          và sync; đường lùi khi publish đã gửi mà script không tách được địa chỉ object:
#                          scripts/deploy.sh verify --object <địa chỉ> --root-admin <addr> --write
#   --max-gas N            trần gas truyền cho CLI
#   --included-artifacts X none (mặc định) | sparse | all: hiện vật đưa lên chuỗi (cũng đặt được bằng
#                          biến INCLUDED_ARTIFACTS). Khác none thì mã nguồn công khai trên chuỗi.
#   --skip-tests         bỏ `aptos|movement move test` (có cảnh báo)
#   -y, --yes              không hỏi xác nhận
#
# Biến môi trường: VNU_CLI (mặc định movement), VNU_KEY_DIR (nơi đặt tệp khoá tạm, ngoài repo),
#   CHAIN_ENV_FILE (mặc định <repo>/chain.env), VNU_DEPLOY_TEST=1 (cho phép CHAIN_FULLNODE/CHAIN_ID
#   trong môi trường đè chain.env), VNU_MIN_BALANCE (octas, mặc định 50000000),
#   VNU_VERIFY_TRIES (10) và VNU_VERIFY_SLEEP (3).
#
# QUYỀN: khoá dùng ở đây là chủ object => quyền nâng cấp DUY NHẤT của gói. root_admin chỉ là
# người giữ quyền gốc trong hợp đồng (đổi được bằng propose_root/accept_root; quyền nâng cấp thì không).
# Khoá không bao giờ được in, không nằm trong biến môi trường xuất ra, không nằm trên argv.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed -E 's/^# ?//' >&2
}
die() { echo "LỖI: $*" >&2; exit 1; }
warn() { echo "CẢNH BÁO: $*" >&2; }

# ---------- tham số ----------
CMD_NAME=""; SUB=""; KEY_FILE=""; ROOT_ARG=""; OBJ_ARG=""; MAX_GAS=""; SKIP_TESTS=0; ASSUME_YES=0; WRITE=0
INCLUDED_ARTIFACTS=${INCLUDED_ARTIFACTS:-none}
while [ $# -gt 0 ]; do
  case "$1" in
    --included-artifacts) [ $# -ge 2 ] || die "--included-artifacts cần giá trị"; INCLUDED_ARTIFACTS=$2; shift 2 ;;
    --key-file)   [ $# -ge 2 ] || die "--key-file cần giá trị"; KEY_FILE=$2; shift 2 ;;
    --root-admin) [ $# -ge 2 ] || die "--root-admin cần giá trị"; ROOT_ARG=$2; shift 2 ;;
    --object)     [ $# -ge 2 ] || die "--object cần giá trị"; OBJ_ARG=$2; shift 2 ;;
    --max-gas)    [ $# -ge 2 ] || die "--max-gas cần giá trị"; MAX_GAS=$2; shift 2 ;;
    --write)      WRITE=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    -y|--yes)     ASSUME_YES=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    -*)           echo "Tham số lạ: $1" >&2; usage; exit 2 ;;
    *)
      if [ -z "$CMD_NAME" ]; then CMD_NAME=$1
      elif [ -z "$SUB" ]; then SUB=$1
      else echo "Thừa tham số: $1" >&2; usage; exit 2; fi
      shift ;;
  esac
done
case "$CMD_NAME" in
  check|simulate|publish|upgrade|verify) ;;
  "") usage; exit 2 ;;
  *) echo "Lệnh lạ: $CMD_NAME" >&2; usage; exit 2 ;;
esac
case "$INCLUDED_ARTIFACTS" in none|sparse|all) ;; *) die "--included-artifacts chỉ nhận none, sparse hoặc all" ;; esac
if [ "$WRITE" = 1 ]; then
  [ "$CMD_NAME" = verify ] || die "--write chỉ hợp lệ với lệnh verify."
  [ -n "$OBJ_ARG" ] || die "--write cần --object <địa chỉ>."
fi
if [ "$CMD_NAME" = simulate ]; then
  SUB=${SUB:-publish}
  case "$SUB" in publish|upgrade) ;; *) die "simulate chỉ nhận publish hoặc upgrade" ;; esac
elif [ -n "$SUB" ]; then
  echo "Thừa tham số: $SUB" >&2; usage; exit 2
fi

CLI=${VNU_CLI:-movement}
KEY_DIR=${VNU_KEY_DIR:-$HOME/.vnu-trust-deployer}
CHAIN_ENV_FILE=${CHAIN_ENV_FILE:-$REPO/chain.env}
MIN_BALANCE=${VNU_MIN_BALANCE:-50000000}
TRIES=${VNU_VERIFY_TRIES:-10}
NAP=${VNU_VERIFY_SLEEP:-3}
ENV_FULLNODE=${CHAIN_FULLNODE:-}
ENV_CHAIN_ID=${CHAIN_ID:-}

# ---------- tiện ích ----------
pad64() { local h=${1#0[xX]}; h=${h,,}; printf '0x%064s' "$h" | tr ' ' 0; }
is_addr() { [[ ${1:-} =~ ^0[xX][0-9a-fA-F]{1,64}$ ]]; }
is_zero_addr() { [[ $(pad64 "$1") =~ ^0x0{64}$ ]]; }
cfg() { grep -E "^$1=" "$CHAIN_ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d "\r\"' " || true; }

KEYTMP=""
cleanup() {
  if [ -n "$KEYTMP" ] && [ -f "$KEYTMP" ]; then
    shred -u "$KEYTMP" 2>/dev/null || rm -f "$KEYTMP"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Chuẩn hoá khoá: bỏ khoảng trắng, tiền tố ed25519-priv- (không phân biệt hoa thường), 0x; kiểm 64 hex.
# In khoá chuẩn ra stdout (builtin printf, không qua argv của tiến trình con).
normalize_key() {
  local k=$1
  k=${k//[[:space:]]/}
  [[ ${k,,} == ed25519-priv-* ]] && k=${k:13}
  [[ ${k,,} == 0x* ]] && k=${k:2}
  [[ $k =~ ^[0-9a-fA-F]{64}$ ]] || return 1
  printf '%s' "${k,,}"
}

SENDER=""
ensure_key() {
  [ -z "$KEYTMP" ] || return 0
  mkdir -p "$KEY_DIR" && chmod 700 "$KEY_DIR"
  if git -C "$KEY_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    die "KEY_DIR=$KEY_DIR nằm trong một repo git; từ chối để khoá riêng không bị commit."
  fi
  local raw norm old
  if [ -n "$KEY_FILE" ]; then
    [ -f "$KEY_FILE" ] || die "Không thấy --key-file $KEY_FILE"
    local mode; mode=$(stat -c %a "$KEY_FILE")
    if (( (8#$mode & 8#077) != 0 )); then warn "$KEY_FILE có quyền $mode, rộng hơn 600; nên chmod 600."; fi
    raw=$(<"$KEY_FILE")
  else
    printf 'Nhập khoá riêng Ed25519 (64 hex, ẩn): ' >&2
    IFS= read -rs raw || true
    printf '\n' >&2
  fi
  norm=$(normalize_key "$raw") || { unset raw; die "Khoá không hợp lệ (cần 64 ký tự hex, có thể kèm 0x hoặc ed25519-priv-)."; }
  unset raw
  old=$(umask); umask 077
  KEYTMP=$(mktemp "$KEY_DIR/.vnu-key.XXXXXX")
  umask "$old"
  printf '%s' "$norm" >"$KEYTMP"
  unset norm
  SENDER=$(node "$REPO/scripts/lib/key-address.mjs" <"$KEYTMP") || die "Không suy được địa chỉ từ khoá."
  [[ $SENDER =~ ^0x[0-9a-f]{64}$ ]] || die "Địa chỉ suy ra không đúng dạng: $SENDER"
}

# ---------- cấu hình ----------
FULLNODE=""; CFG_CHAIN_ID=""; CONTRACT_ADDR=""; PKG_NAME=""; ROOT_ADMIN=""; OBJ=""
load_cfg() {
  [ -f "$CHAIN_ENV_FILE" ] || die "Thiếu $CHAIN_ENV_FILE"
  FULLNODE=$(cfg CHAIN_FULLNODE); CFG_CHAIN_ID=$(cfg CHAIN_ID); CONTRACT_ADDR=$(cfg CONTRACT_ADDRESS)
  if [ "${VNU_DEPLOY_TEST:-0}" = 1 ]; then
    [ -z "$ENV_FULLNODE" ] || FULLNODE=$ENV_FULLNODE
    [ -z "$ENV_CHAIN_ID" ] || CFG_CHAIN_ID=$ENV_CHAIN_ID
  fi
  FULLNODE=${FULLNODE%/}
  [ -n "$FULLNODE" ] || die "chain.env thiếu CHAIN_FULLNODE"
  [ -n "$CFG_CHAIN_ID" ] || die "chain.env thiếu CHAIN_ID"
  PKG_NAME=$(sed -n -E '/^\[package\]/,/^\[/ s/^name[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$REPO/contracts-v2/Move.toml" | head -1)
  [ -n "$PKG_NAME" ] || die "Không đọc được tên gói trong contracts-v2/Move.toml"
}

fetch() { curl -fsS --max-time 20 "$FULLNODE$1"; }

resolve_root() {
  if [ -n "$ROOT_ARG" ]; then
    is_addr "$ROOT_ARG" || die "--root-admin không đúng dạng địa chỉ: $ROOT_ARG"
    ROOT_ADMIN=$(pad64 "$ROOT_ARG")
  else
    [ -n "$SENDER" ] || die "Cần khoá hoặc --root-admin để biết root_admin."
    ROOT_ADMIN=$SENDER
  fi
  if is_zero_addr "$ROOT_ADMIN"; then die "root_admin không được là 0x0."; fi
}

resolve_object() {
  OBJ=${OBJ_ARG:-$CONTRACT_ADDR}
  is_addr "$OBJ" || die "Không có object đích hợp lệ (--object hoặc CONTRACT_ADDRESS): '$OBJ'"
  OBJ=$(pad64 "$OBJ")
}

# ---------- check ----------
do_check() {
  echo "== check =="
  local t
  for t in "$CLI" node curl jq; do command -v "$t" >/dev/null || die "Không tìm thấy lệnh '$t'."; done
  load_cfg
  local live
  live=$(fetch "/" | jq -r '.chain_id // empty') || die "Không gọi được $FULLNODE"
  [ -n "$live" ] || die "Fullnode $FULLNODE không trả chain_id."
  [ "$live" = "$CFG_CHAIN_ID" ] || die "CHAIN_ID=$CFG_CHAIN_ID nhưng fullnode báo chain_id=$live."
  resolve_root
  echo "  CLI        : $CLI"
  echo "  Fullnode   : $FULLNODE (chain id $live)"
  echo "  Gói        : $PKG_NAME"
  echo "  root_admin : $ROOT_ADMIN"
  if LC_ALL=C grep -rnP '[^\x00-\x7F]' "$REPO/contracts-v2/sources" "$REPO/contracts-v2/tests"; then
    die "Có ký tự ngoài ASCII trong mã Move (Movement CLI sẽ từ chối)."
  fi
  echo "  ASCII      : sạch"
  node "$REPO/tests/repo/abi-check.mjs" || die "abi-check không khớp."
  echo "  check      : đạt"
}

run_tests() {
  if [ "$SKIP_TESTS" = 1 ]; then warn "bỏ qua kiểm thử Move (--skip-tests)."; return 0; fi
  local t
  for t in aptos movement; do
    command -v "$t" >/dev/null || die "Không tìm thấy '$t' để chạy move test (hoặc dùng --skip-tests)."
  done
  for t in aptos movement; do
    echo "== $t move test =="
    ( cd "$REPO/contracts-v2" && "$t" move test --skip-fetch-latest-git-deps ) || die "$t move test thất bại."
  done
}

check_balance() {
  local bal
  bal=$(fetch "/accounts/$SENDER/balance/0x1::aptos_coin::AptosCoin") || die "Không đọc được số dư của $SENDER (tài khoản chưa có? cần gas; script không tự gọi faucet)."
  [[ $bal =~ ^[0-9]+$ ]] || die "Số dư trả về lạ: $bal"
  echo "  Số dư      : $bal octas"
  if (( bal < MIN_BALANCE )); then die "Số dư $bal < $MIN_BALANCE octas. Nạp gas rồi chạy lại (script không tự gọi faucet)."; fi
}

# Dựng lệnh CLI vào mảng CMD. $1 = publish|upgrade; phần còn lại là cờ thêm.
CMD=()
build_cmd() {
  local mode=$1; shift
  CMD=("$CLI" move)
  if [ "$mode" = publish ]; then
    CMD+=(create-object-and-publish-package --address-name vnu)
  else
    CMD+=(upgrade-object-package --object-address "$OBJ")
  fi
  # Nâng cấp: CLI không tự gán `vnu` = object đích (chỉ create-object-and-publish-package có --address-name),
  # thiếu thì "Unresolved addresses ... vnu" (gặp 07/12/2026 khi nâng cấp gói dev).
  local named="root_admin=$ROOT_ADMIN"
  if [ "$mode" != publish ]; then named="vnu=$OBJ,$named"; fi
  CMD+=(--named-addresses "$named" --package-dir "$REPO/contracts-v2"
    --included-artifacts "$INCLUDED_ARTIFACTS" --skip-fetch-latest-git-deps
    --url "$FULLNODE" --private-key-file "$KEYTMP" --encoding hex --assume-yes)
  if [ -n "$MAX_GAS" ]; then CMD+=(--max-gas "$MAX_GAS"); fi
  if [ $# -gt 0 ]; then CMD+=("$@"); fi
  # RÀO: tuyệt đối không có --local. Với movement 3.5.0, `--local` của create-object-and-publish-package
  # KHÔNG mô phỏng mà GỬI giao dịch thật (sự cố 30/11/2026).
  local a
  for a in "${CMD[@]}"; do
    case "$a" in --local|--local=*) die "build_cmd: cấm --local (movement 3.5.0 gửi giao dịch thật)." ;; esac
  done
}

# Biên dịch thử, không gửi gì. CLI hiện không có chế độ mô phỏng an toàn cho object publish:
# `--local` của movement 3.5.0 gửi thật (sự cố 30/11/2026), nên script không dùng nó.
# $1 = publish|upgrade. Địa chỉ vnu: object dự kiến (publish) hoặc object đích (upgrade).
do_compile_check() {
  local mode=$1 vnu out rc=0
  echo "== biên dịch thử ($mode; không gửi giao dịch) =="
  if [ "$mode" = upgrade ]; then
    vnu=$OBJ
  else
    [ -n "$EXPECTED_OBJ" ] || compute_expected_obj
    vnu=$EXPECTED_OBJ
    if [ -z "$vnu" ]; then
      warn "không có địa chỉ object dự kiến; biên dịch thử với vnu=$SENDER (chỉ để kiểm cú pháp)."
      vnu=$SENDER
    fi
  fi
  out=$("$CLI" move compile --package-dir "$REPO/contracts-v2" \
    --named-addresses "vnu=$vnu,root_admin=$ROOT_ADMIN" --skip-fetch-latest-git-deps 2>&1) || rc=$?
  printf '%s\n' "$out"
  [ "$rc" = 0 ] || die "Biên dịch thử thất bại (exit $rc)."
}

# Tách địa chỉ object từ output CLI. Dạng dự đoán (cần tester xác nhận):
#   "Code was successfully deployed to object address 0x<64 hex>"
# Chấp nhận 0x + 1..64 hex (CLI có thể bỏ số 0 đầu) rồi đệm đủ 64. Dừng nếu không có hoặc có nhiều địa chỉ khác nhau.
extract_object() {
  local out=$1 found n
  found=$(printf '%s\n' "$out" | grep -oiE 'object[ _]address"?[: ]+"?0x[0-9a-f]{1,64}' | grep -oiE '0x[0-9a-f]{1,64}$' || true)
  if [ -z "$found" ]; then
    found=$(printf '%s\n' "$out" | grep -iE 'object' | grep -oiE '0x[0-9a-f]{40,64}' || true)
  fi
  [ -n "$found" ] || return 1
  found=$(while IFS= read -r a; do pad64 "$a"; echo; done <<<"$found" | grep -v '^$' | sort -u)
  n=$(printf '%s\n' "$found" | wc -l)
  [ "$n" = 1 ] || { echo "Thấy $n địa chỉ object khác nhau trong output CLI:" >&2; printf '%s\n' "$found" >&2; return 1; }
  printf '%s\n' "$found"
}

# Địa chỉ object dự kiến của lần publish kế tiếp (tính trước, chưa đối chiếu với chuỗi thật).
# Đặt EXPECTED_OBJ; để rỗng nếu không tính được. Tài khoản chưa có => sequence_number 0.
EXPECTED_OBJ=""
compute_expected_obj() {
  local acc seq
  EXPECTED_OBJ=""
  if acc=$(fetch "/accounts/$SENDER" 2>/dev/null); then
    seq=$(jq -r '.sequence_number // empty' <<<"$acc") || seq=""
  else
    seq=0
  fi
  if ! [[ $seq =~ ^[0-9]+$ ]]; then warn "không đọc được sequence_number của $SENDER; bỏ địa chỉ object dự kiến."; return 0; fi
  EXPECTED_OBJ=$(node "$REPO/scripts/lib/object-address.mjs" --sender "$SENDER" --seq "$seq" 2>/dev/null) || EXPECTED_OBJ=""
  if [[ $EXPECTED_OBJ =~ ^0x[0-9a-f]{64}$ ]]; then return 0; fi
  warn "không tính được địa chỉ object dự kiến."
  EXPECTED_OBJ=""
}

# ---------- verify ----------
VERR=""
registry_pkg() {
  local reg
  reg=$(fetch "/accounts/$1/resource/0x1::code::PackageRegistry") || return 1
  jq -c --arg n "$PKG_NAME" '[.data.packages[] | select(.name == $n)][0] // empty' <<<"$reg"
}

verify_once() {
  local obj=$1 root=$2 expect_upg=$3 view got pkg pol upg nonempty
  VERR=""
  view=$(curl -fsS --max-time 20 -X POST "$FULLNODE/view" -H 'content-type: application/json' \
    -d "{\"function\":\"$obj::authority::get_root_admin\",\"type_arguments\":[],\"arguments\":[]}") \
    || { VERR="view get_root_admin thất bại"; return 1; }
  got=$(jq -r '.[0] // empty' <<<"$view")
  is_addr "$got" || { VERR="view get_root_admin trả giá trị lạ: $view"; return 1; }
  [ "$(pad64 "$got")" = "$(pad64 "$root")" ] || { VERR="get_root_admin=$got, mong đợi $root"; return 1; }
  fetch "/accounts/$obj/module/authority" >/dev/null || { VERR="không thấy module authority tại $obj"; return 1; }
  pkg=$(registry_pkg "$obj") || { VERR="không đọc được 0x1::code::PackageRegistry tại $obj"; return 1; }
  [ -n "$pkg" ] || { VERR="PackageRegistry không có gói tên '$PKG_NAME'"; return 1; }
  pol=$(jq -r '.upgrade_policy.policy | tostring' <<<"$pkg")
  [ "$pol" = 1 ] || { VERR="upgrade_policy=$pol, mong đợi 1 (compatible)"; return 1; }
  nonempty=$(jq '[.modules[] | select(((.source // "0x") | ascii_downcase) as $s | ($s != "0x" and $s != ""))] | length' <<<"$pkg")
  [ "$INCLUDED_ARTIFACTS" != none ] || [ "$nonempty" = 0 ] || { VERR="$nonempty module còn mã nguồn trên chuỗi (included-artifacts none không có hiệu lực)"; return 1; }
  if [ -n "$expect_upg" ]; then
    upg=$(jq -r '.upgrade_number' <<<"$pkg")
    [ "$upg" = "$expect_upg" ] || { VERR="upgrade_number=$upg, mong đợi $expect_upg"; return 1; }
  fi
  return 0
}

verify_retry() {
  local i
  echo "== verify $1 =="
  for ((i = 1; i <= TRIES; i++)); do
    if verify_once "$@"; then echo "  verify     : đạt (root_admin, module, compatible$([ "$INCLUDED_ARTIFACTS" = none ] && echo ', source rỗng')${3:+, upgrade_number=$3})"; return 0; fi
    echo "  lần $i/$TRIES: $VERR" >&2
    if (( i < TRIES )); then sleep "$NAP"; fi
  done
  return 1
}

confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  local ans
  read -r -p "Gõ '$1' để xác nhận: " ans || ans=""
  [ "$ans" = "$1" ] || die "Đã huỷ."
}

summary() {
  local mode=$1
  echo
  echo "================ TÓM TẮT ($mode) ================"
  echo "  CLI              : $CLI"
  echo "  Fullnode         : $FULLNODE (chain id $CFG_CHAIN_ID)"
  echo "  Người gửi (chủ)  : $SENDER"
  echo "  root_admin       : $ROOT_ADMIN"
  [ "$mode" != upgrade ] || echo "  Object đích      : $OBJ"
  if [ "$mode" = publish ] && [ -n "$EXPECTED_OBJ" ]; then
    echo "  Địa chỉ object dự kiến (tính trước, chưa đối chiếu): $EXPECTED_OBJ"
  fi
  echo "  included-artifacts: $INCLUDED_ARTIFACTS"
  echo "  KHÔNG LÙI ĐƯỢC: giao dịch tạo hiện vật công khai trên chuỗi."
  echo "  Khoá của người gửi = quyền nâng cấp DUY NHẤT của gói (chủ object)."
  echo "  Bytecode vẫn công khai (none chỉ bỏ mã nguồn)."
  echo "================================================="
}

set_chain_env() {
  local obj=$1 k extra=""
  grep -qE '^CONTRACT_ADDRESS=' "$CHAIN_ENV_FILE" || die "$CHAIN_ENV_FILE không có dòng CONTRACT_ADDRESS="
  sed -i -E "s|^CONTRACT_ADDRESS=.*\$|CONTRACT_ADDRESS=$obj|" "$CHAIN_ENV_FILE"
  echo "Đã ghi CONTRACT_ADDRESS=$obj vào $CHAIN_ENV_FILE"
  for k in $(grep -oE '^[A-Za-z_][A-Za-z0-9_]*' "$CHAIN_ENV_FILE" | sort -u); do
    case "$k" in CONTRACT_ADDRESS|CHAIN_FULLNODE|CHAIN_ID|CHAIN_FAUCET|CHAIN_EXPLORER) ;; *) extra="$extra $k" ;; esac
  done
  [ -z "$extra" ] || warn "chain.env còn khoá khác, hãy xem lại tay:$extra"
  if [ "$CHAIN_ENV_FILE" = "$REPO/chain.env" ]; then
    "$REPO/scripts/sync-chain-env.sh"
  else
    echo "CHAIN_ENV_FILE không phải $REPO/chain.env: bỏ qua sync-chain-env.sh."
  fi
}

# ---------- các lệnh ----------
case "$CMD_NAME" in
  check)
    [ -n "$ROOT_ARG" ] || ensure_key
    do_check
    ;;
  simulate)
    ensure_key
    do_check
    if [ "$SUB" = upgrade ]; then resolve_object; fi
    check_balance
    do_compile_check "$SUB"
    echo
    echo "================ TÓM TẮT simulate ($SUB) ================"
    echo "  Người gửi (chủ)  : $SENDER"
    echo "  root_admin       : $ROOT_ADMIN"
    if [ "$SUB" = upgrade ]; then
      echo "  Object đích      : $OBJ"
    else
      echo "  Địa chỉ object dự kiến (tính trước, chưa đối chiếu): ${EXPECTED_OBJ:-không tính được}"
    fi
    echo "  CẢNH BÁO: CLI không có chế độ mô phỏng an toàn cho object publish; --local của movement 3.5.0 gửi thật."
    echo "  Đã kiểm: công cụ, chain id, ASCII, abi-check, số dư, biên dịch thử. Chưa kiểm: thực thi trên chuỗi."
    echo "========================================================"
    echo "(simulate không ghi chain.env, không gửi giao dịch.)"
    ;;
  verify)
    load_cfg
    command -v jq >/dev/null || die "Cần jq."
    [ -n "$ROOT_ARG" ] || ensure_key
    resolve_root
    resolve_object
    verify_retry "$OBJ" "$ROOT_ADMIN" "" || die "verify thất bại: $VERR"
    if [ "$WRITE" = 1 ]; then set_chain_env "$OBJ"; fi
    ;;
  publish|upgrade)
    ensure_key
    do_check
    if [ "$CMD_NAME" = upgrade ]; then
      resolve_object
      prev_pkg=$(registry_pkg "$OBJ") || die "Không đọc được PackageRegistry của $OBJ."
      [ -n "$prev_pkg" ] || die "Object $OBJ không có gói '$PKG_NAME'."
      prev_upg=$(jq -r '.upgrade_number' <<<"$prev_pkg")
      [[ $prev_upg =~ ^[0-9]+$ ]] || die "upgrade_number lạ: $prev_upg"
      expect_upg=$((prev_upg + 1))
      echo "  upgrade_number hiện tại: $prev_upg"
    else
      expect_upg=0
    fi
    run_tests
    check_balance
    if [ "$CMD_NAME" = publish ]; then compute_expected_obj; fi
    do_compile_check "$CMD_NAME"
    summary "$CMD_NAME"
    confirm "$CMD_NAME"
    echo "== gửi giao dịch =="
    build_cmd "$CMD_NAME"
    rc=0
    out=$("${CMD[@]}" 2>&1) || rc=$?
    printf '%s\n' "$out"
    [ "$rc" = 0 ] || die "CLI thất bại (exit $rc)."
    if [ "$CMD_NAME" = publish ]; then
      if OBJ=$(extract_object "$out"); then
        if [ -n "$EXPECTED_OBJ" ] && [ "$OBJ" != "$EXPECTED_OBJ" ]; then
          warn "địa chỉ từ CLI ($OBJ) khác địa chỉ dự kiến ($EXPECTED_OBJ); dùng địa chỉ từ CLI (công thức tính trước có thể sai)."
        fi
      else
        OBJ=""
        [ -n "$EXPECTED_OBJ" ] || die "Không tách được MỘT địa chỉ object từ output CLI. Xem output ở trên rồi chạy: scripts/deploy.sh verify --object <địa chỉ> --root-admin $ROOT_ADMIN --write"
        warn "không tách được địa chỉ object từ output CLI; thử địa chỉ dự kiến $EXPECTED_OBJ (phải verify xanh mới dùng)."
        if verify_retry "$EXPECTED_OBJ" "$ROOT_ADMIN" "$expect_upg"; then
          OBJ=$EXPECTED_OBJ
        else
          die "Không tách được MỘT địa chỉ object từ output CLI và địa chỉ dự kiến $EXPECTED_OBJ không verify được ($VERR). CHƯA ghi chain.env. Xem output ở trên rồi chạy: scripts/deploy.sh verify --object <địa chỉ> --root-admin $ROOT_ADMIN --write"
        fi
      fi
      echo "Object mới: $OBJ"
    fi
    verify_retry "$OBJ" "$ROOT_ADMIN" "$expect_upg" || die "verify thất bại: $VERR. CHƯA ghi chain.env."
    if [ "$CMD_NAME" = publish ]; then
      set_chain_env "$OBJ"
      cat <<EOF

XONG. Bước tiếp theo:
  1. Khởi động lại backend:  ./scripts/dev.sh down && ./scripts/dev.sh up all
  2. CONTRACT_ADDRESS=$OBJ node frontend/tools/chain-probe.mjs
  3. CONTRACT_ADDRESS=$OBJ node frontend/tools/view-probe.mjs   (nếu có)
  4. Mở ví của root_admin ($ROOT_ADMIN) trên giao diện để cấp quản trị viên.
  Gói cũ 0x1fce... bỏ. Quyền nâng cấp thuộc $SENDER (chủ object).
EOF
    else
      echo "Nâng cấp xong tại $OBJ (upgrade_number=$expect_upg). chain.env giữ nguyên."
      echo "init_module KHÔNG chạy lại; resource mới cần entry khởi tạo riêng."
    fi
    ;;
esac
