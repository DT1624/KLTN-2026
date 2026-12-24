#!/usr/bin/env bash
# ENV: DC_PORT=4191   (fullnode gia + CLI gia cua deploy-check)
# Bo kiem scripts/deploy.sh, scripts/lib/key-address.mjs, scripts/simulate-upgrade.mjs, Makefile deploy-*.
# KHONG gui giao dich that, KHONG goi faucet, KHONG dung khoa that, KHONG sua chain.env that:
#   - CLI gia (bash, ghi argv/env/su kien ra tep), fullnode gia co trang thai (node http, cong DC_PORT).
#   - chain.env la ban sao trong thu muc tam; khoa la ngau nhien moi sinh (khong co tien).
#   - luon --skip-tests, khong chay aptos/movement move test|compile that (CLI gia chi ghi argv).
# DAC TA DOI (su co 30/11/2026, tx 0xbc390401...): movement CLI 3.5.0 `--local` GUI GIAO DICH THAT.
#   deploy.sh bo han --local; simulate/publish/upgrade chay `move compile` (vnu=<object>,root_admin=<ROOT>)
#   truoc, roi publish/upgrade moi gui DUNG MOT lan. Cac ca cu ky vong "--local" da doi tuong ung; ca 5j them
#   rao: khong CLI nao co --local, simulate chi compile, va dot bien (go rao / ep --local) phai lam ca do.
# Dung:  tests/repo/deploy-check.sh            (exit != 0 neu co ca FAIL)
# Bien:  DC_PORT (mac dinh 4191), TMPDIR.
set -uo pipefail
cd "$(dirname "$0")/../.."
REPO=$(pwd)
PORT=${DC_PORT:-4191}  # 4190 nam trong danh sach cong bi fetch/undici chan ("bad port")
T=$(mktemp -d "${TMPDIR:-/tmp}/vnu-deploy-check.XXXXXX")
SRV_PID=""
cleanup() {
  [ -z "$SRV_PID" ] || kill "$SRV_PID" 2>/dev/null
  wait "$SRV_PID" 2>/dev/null
  rm -rf "$T" "$REPO/.deploy-check-keydir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if ss -ltn 2>/dev/null | grep -qE "[:.]$PORT\b"; then echo "Cong $PORT dang ban; dat DC_PORT khac." >&2; exit 3; fi

EV=$T/events; ARGV=$T/argv; ENVLOG=$T/envlog; OUT=$T/out; KEYS=$T/keys
DEPLOY_SHA0=$(sha256sum <"$REPO/scripts/deploy.sh")
BASE_ENV_SHA=$(sha256sum "$REPO"/chain.env "$REPO"/backend-go/.env "$REPO"/frontend/.env 2>/dev/null)

# ---------------- fullnode gia ----------------
cat >"$T/fullnode.mjs" <<'EOF'
import http from "node:http";
import { appendFileSync } from "node:fs";
const EV = process.env.EV, PKG = process.env.PKG, PORT = Number(process.env.PORT);
const fresh = () => ({ chain_id: 250, balance: 1000000000, object: null, root: null, upg: 0, policy: 1, source: "0x", hasModule: true });
let s = fresh();
const pad = (a) => "0x" + a.replace(/^0[xX]/, "").toLowerCase().padStart(64, "0");
const ev = (m) => appendFileSync(EV, m + "\n");
const send = (res, code, body) => { res.writeHead(code, { "content-type": "application/json" }); res.end(typeof body === "string" ? body : JSON.stringify(body)); };
http.createServer((req, res) => {
  let b = ""; req.on("data", (c) => b += c); req.on("end", () => {
    const u = req.url.replace(/^\/v1/, "") || "/";
    if (/faucet|fund/i.test(u)) { ev("FAUCET " + u); return send(res, 200, {}); }
    if (u === "/_ctl") { s = b === "reset" ? fresh() : { ...s, ...JSON.parse(b) }; if (s.object) s.object = pad(s.object); return send(res, 200, s); }
    if (u === "/_state") return send(res, 200, s);
    if (u === "/") return send(res, 200, { chain_id: s.chain_id, ledger_version: "1" });
    let m;
    if ((m = u.match(/^\/accounts\/([^/]+)\/balance\//))) {
      ev("GET balance");
      return s.balance === null ? send(res, 404, { message: "account not found" }) : send(res, 200, String(s.balance));
    }
    if ((m = u.match(/^\/accounts\/([^/]+)\/module\/authority$/)))
      return s.object === pad(m[1]) && s.hasModule ? send(res, 200, { abi: {} }) : send(res, 404, { message: "no module" });
    if ((m = u.match(/^\/accounts\/([^/]+)\/resource\/0x1::code::PackageRegistry$/)))
      return s.object === pad(m[1]) ? send(res, 200, { data: { packages: [{ name: PKG, upgrade_policy: { policy: s.policy }, upgrade_number: String(s.upg), modules: [{ name: "authority", source: s.source }] }] } }) : send(res, 404, { message: "no resource" });
    if ((m = u.match(/^\/accounts\/([^/]+)$/))) return send(res, 200, { sequence_number: "7" });
    if (u === "/estimate_gas_price") return send(res, 200, { gas_estimate: 100 });
    if (u === "/view" && req.method === "POST") {
      const j = JSON.parse(b); const a = j.function.split("::")[0];
      return s.object === pad(a) && j.function.endsWith("::authority::get_root_admin") ? send(res, 200, [s.root]) : send(res, 404, { message: "no view" });
    }
    if (u === "/transactions/simulate") { appendFileSync(process.env.EV + ".sim", b + "\n"); return send(res, 200, [{ success: true, vm_status: "Executed successfully", gas_used: "10" }]); }
    if (/^\/transactions/.test(u) && req.method === "POST") { ev("SUBMIT " + u); return send(res, 200, {}); }
    send(res, 404, { message: "unknown " + u });
  });
}).listen(PORT, "127.0.0.1");
EOF

# ---------------- CLI gia ----------------
cat >"$T/fakecli" <<'EOF'
#!/usr/bin/env bash
{ echo "--- call"; printf '%s\n' "$@"; } >>"$ARGV_LOG"
# tach argv: .c = lenh `move compile`, .s = lenh gui (create-object-and-publish-package / upgrade-object-package)
case "${2:-}" in compile) printf '%s\n' "$@" >>"$ARGV_LOG.c" ;; *) printf '%s\n' "$@" >>"$ARGV_LOG.s" ;; esac
env >>"$ENV_LOG"
local=0 root="" kf="" obj="" na="" vnuaddr="" sub=${2:-}
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[i]}" in
    --local) local=1 ;;
    --named-addresses) na=${args[i+1]}; root=${na##*root_admin=}; vnuaddr=""; case "$na" in vnu=*) vnuaddr=${na#vnu=}; vnuaddr=${vnuaddr%%,*} ;; esac ;;
    --private-key-file) kf=${args[i+1]} ;;
    --object-address) obj=${args[i+1]} ;;
  esac
done
ksha=none; kmode=none; dmode=none
if [ -n "$kf" ] && [ -f "$kf" ]; then
  ksha=$(sha256sum "$kf" | cut -d' ' -f1); kmode=$(stat -c %a "$kf"); dmode=$(stat -c %a "$(dirname "$kf")")
fi
echo "CLI sub=$sub local=$local keysha=$ksha keymode=$kmode dirmode=$dmode" >>"$EV"
[ -z "${FAKE_SLEEP:-}" ] || sleep "$FAKE_SLEEP"
ctl() { curl -fsS -X POST "http://127.0.0.1:$FAKE_PORT/_ctl" -d "$1" >/dev/null; }
if [ "$sub" = compile ]; then
  echo "COMPILE vnu=$vnuaddr root=$root" >>"$EV"
  [ -z "${FAKE_FAIL_COMPILE:-}" ] || { echo "compile failed: boom"; exit 1; }
  echo '{"Result":["vnu::authority"]}'; exit 0
fi
[ -z "${FAKE_FAIL_SEND:-}" ] || { echo "send failed"; exit 1; }
# CLI that: upgrade-object-package KHONG tu gan `vnu` (chi create-object-and-publish-package co --address-name) => thieu vnu= thi loi
# "Unresolved addresses" (gap 07/12/2026 khi nang cap goi dev; deploy.sh tung thieu vnu= o nhanh upgrade).
if [ "$sub" = upgrade-object-package ] && [ -z "$vnuaddr" ]; then echo "Error: Unresolved addresses found: vnu"; exit 1; fi
if [ "$sub" = create-object-and-publish-package ]; then
  src="0x"; pol=1; r=$root
  [ -z "${FAKE_SOURCE:-}" ] || src=0x636f6465
  [ -z "${FAKE_POLICY:-}" ] || pol=$FAKE_POLICY
  [ -z "${FAKE_ROOT_WRONG:-}" ] || r=0x00000000000000000000000000000000000000000000000000000000000000ee
  ctl "{\"object\":\"$FAKE_OBJ\",\"root\":\"$r\",\"upg\":0,\"policy\":$pol,\"source\":\"$src\"}"
  echo "Transaction submitted: https://explorer.example/txn/0x$(printf 'ab%.0s' {1..32})?network=testnet"
  case "${FAKE_OUT:-good}" in
    good)  echo "Code was successfully deployed to object address $FAKE_OBJ" ;;
    short) echo "Code was successfully deployed to object address 0x$(echo "${FAKE_OBJ#0x}" | sed 's/^0*//')" ;;
    json)  echo "{\"Result\":{\"deployed_object_address\": \"$FAKE_OBJ\"}}" ;;
    none)  echo "Done." ;;
    two)   echo "Code was successfully deployed to object address $FAKE_OBJ"
           echo "Code was successfully deployed to object address 0x$(printf 'cd%.0s' {1..32})" ;;
  esac
else
  cur=$(curl -fsS "http://127.0.0.1:$FAKE_PORT/_state" | jq .upg)
  [ -n "${FAKE_NOINC:-}" ] || ctl "{\"upg\":$((cur + 1))}"
  echo '{"Result":{"success":true}}'
fi
exit 0
EOF
chmod +x "$T/fakecli"

# ---------------- khung ca ----------------
NOK=0; NCASE=0; NFAIL=0; FAILS=(); CUR=""; CF=0
begin() { CUR=$1; CF=0; NCASE=$((NCASE + 1)); }
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then :; else CF=1; echo "    [x] $CUR :: $d"; [ -z "${DC_DEBUG:-}" ] || sed 's/^/        | /' "$OUT" | head -${DC_DEBUG}; fi; }
finish() { if [ "$CF" = 0 ]; then NOK=$((NOK + 1)); echo "PASS  $CUR"; else NFAIL=$((NFAIL + 1)); FAILS+=("$CUR"); echo "FAIL  $CUR"; fi; }
has() { grep -qE -- "$1" "$2"; }
hasnt() { ! grep -qE -- "$1" "$2"; }
eq() { [ "$1" = "$2" ]; }

ctl() { curl -fsS -X POST "http://127.0.0.1:$PORT/_ctl" -d "$1" >/dev/null; }
reset() {
  curl -fsS -X POST "http://127.0.0.1:$PORT/_ctl" -d reset >/dev/null
  : >"$EV"; : >"$ARGV"; : >"$ARGV.c"; : >"$ARGV.s"; : >"$ENVLOG"; : >"$EV.sim"; rm -rf "$KEYS"
  cat >"$T/chain.env" <<EOF2
CONTRACT_ADDRESS=0x00000000000000000000000000000000000000000000000000000000000000a1
CHAIN_FULLNODE=http://127.0.0.1:$PORT/v1
CHAIN_ID=250
CHAIN_FAUCET=http://127.0.0.1:$PORT/faucet
EOF2
  cp "$T/chain.env" "$T/chain.env.orig"
}
# run_deploy <stdin-file|-> args... ; ket qua: RC, $OUT (stdout+stderr)
RC=0
run_deploy() {
  local in=$1; shift
  [ "$in" = - ] && in=/dev/null
  env -u CHAIN_FULLNODE -u CHAIN_ID VNU_CLI="$T/fakecli" VNU_KEY_DIR="${KEY_DIR_OVERRIDE:-$KEYS}" CHAIN_ENV_FILE="$T/chain.env" \
    VNU_DEPLOY_TEST=1 VNU_VERIFY_TRIES=2 VNU_VERIFY_SLEEP=0 ARGV_LOG="$ARGV" ENV_LOG="$ENVLOG" EV="$EV" FAKE_PORT="$PORT" \
    FAKE_OBJ="${FAKE_OBJ:-0x00000000000000000000000000000000000000000000000000000000000000b2}" \
    ${FAKE_OUT:+FAKE_OUT=$FAKE_OUT} ${FAKE_SOURCE:+FAKE_SOURCE=$FAKE_SOURCE} ${FAKE_POLICY:+FAKE_POLICY=$FAKE_POLICY} \
    ${FAKE_ROOT_WRONG:+FAKE_ROOT_WRONG=1} ${FAKE_NOINC:+FAKE_NOINC=1} ${FAKE_FAIL_COMPILE:+FAKE_FAIL_COMPILE=1} \
    ${FAKE_FAIL_SEND:+FAKE_FAIL_SEND=1} ${FAKE_SLEEP:+FAKE_SLEEP=$FAKE_SLEEP} \
    "${DEPLOY_BIN:-$REPO/scripts/deploy.sh}" "$@" <"$in" >"$OUT" 2>&1
  RC=$?
}
# so lan GUI that (khong tinh `move compile`); dac ta moi: compile khong gui gi
sends() { grep -cE 'CLI sub=(create-object-and-publish-package|upgrade-object-package)' "$EV"; }
ncompile() { grep -c 'CLI sub=compile' "$EV"; }
nolockfiles() { ! ls "$KEYS"/.vnu-key.* >/dev/null 2>&1; }

# khoa thu: ngau nhien moi sinh
KEYHEX=$(openssl rand -hex 32)
printf '%s' "$KEYHEX" >"$T/key.txt"; chmod 600 "$T/key.txt"
hex2bin() { python3 -c 'import sys;sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$1"; }
# dia chi doc lap qua openssl (khong dung @noble): pub = ed25519(seed); addr = sha3_256(pub||0x00)
oss_addr() {
  local pub
  pub=$( { hex2bin 302e020100300506032b657004220420; hex2bin "$1"; } | openssl pkey -inform DER -pubout -outform DER 2>/dev/null | tail -c 32 | xxd -p -c64)
  echo "0x$( { hex2bin "$pub"; printf '\x00'; } | openssl dgst -sha3-256 -binary | xxd -p -c64)"
}
oss_pub() { { hex2bin 302e020100300506032b657004220420; hex2bin "$1"; } | openssl pkey -inform DER -pubout -outform DER 2>/dev/null | tail -c 32 | xxd -p -c64; }
ADDR=$(oss_addr "$KEYHEX")

# ---- khoi dong fullnode gia ----
EV=$EV PKG=$(sed -n -E '/^\[package\]/,/^\[/ s/^name[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' contracts-v2/Move.toml | head -1) PORT=$PORT \
  node "$T/fullnode.mjs" >"$T/fullnode.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do curl -fsS "http://127.0.0.1:$PORT/_state" >/dev/null 2>&1 && break; sleep 0.1; done
curl -fsS "http://127.0.0.1:$PORT/_state" >/dev/null 2>&1 || { echo "Fullnode gia khong len"; cat "$T/fullnode.log"; exit 3; }
reset

# ================= 1. cu phap / tham so =================
begin "1a bash -n deploy.sh, deploy-check.sh, key-address.mjs"
chk "bash -n deploy.sh" bash -n scripts/deploy.sh
chk "bash -n deploy-check.sh" bash -n tests/repo/deploy-check.sh
chk "node --check key-address" node --check scripts/lib/key-address.mjs
chk "node --check simulate-upgrade" node --check scripts/simulate-upgrade.mjs
chk "node --check object-address" node --check scripts/lib/object-address.mjs
finish

begin "1b khong doi so => exit 2"
run_deploy -; chk "rc=2" eq "$RC" 2; chk "co usage" has 'deploy.sh' "$OUT"; finish
begin "1c lenh la => exit 2"
run_deploy - foo; chk "rc=2" eq "$RC" 2; chk "thong diep" has 'Lệnh lạ: foo' "$OUT"; finish
begin "1d -h => exit 0, --help => 0"
run_deploy - -h; chk "rc=0" eq "$RC" 0; chk "usage" has 'check' "$OUT"
run_deploy - --help; chk "--help rc=0" eq "$RC" 0; finish
begin "1e tham so la / thua tham so => exit 2"
run_deploy - check --bogus; chk "--bogus rc=2" eq "$RC" 2
run_deploy - check extra; chk "thua rc=2" eq "$RC" 2
run_deploy - simulate publish extra; chk "thua2 rc=2" eq "$RC" 2
finish
begin "1f simulate <lenh la> => loi (exit 1), --key-file thieu gia tri"
run_deploy - simulate foo --key-file "$T/key.txt"; chk "rc=1" eq "$RC" 1; chk "thong diep" has 'simulate chỉ nhận' "$OUT"
run_deploy - check --key-file; chk "thieu gia tri rc!=0" test "$RC" -ne 0
finish

# ================= 2. key-address.mjs =================
begin "2a RFC 8032 test 1: seed 9d61... => pub d75a... (openssl) va dia chi == key-address.mjs"
SEED1=9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
chk "pub RFC8032" eq "$(oss_pub $SEED1)" d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
EXP1=$(oss_addr $SEED1)
chk "dia chi openssl dang 0x+64hex" test "$(printf %s "$EXP1" | grep -cE '^0x[0-9a-f]{64}$')" = 1
GOT=$(printf '%s' "$SEED1" | node scripts/lib/key-address.mjs); chk "khop (khong 0x)" eq "$GOT" "$EXP1"
GOT=$(printf '0x%s\n' "$SEED1" | node scripts/lib/key-address.mjs); chk "khop (0x, newline)" eq "$GOT" "$EXP1"
GOT=$(printf '0X%s' "$SEED1" | node scripts/lib/key-address.mjs 2>&1); chk "0X hoa" eq "$GOT" "$EXP1"
finish
begin "2b khoa ngau nhien: key-address.mjs == openssl"
GOT=$(node scripts/lib/key-address.mjs <"$T/key.txt"); chk "khop" eq "$GOT" "$ADDR"
finish
begin "2c khoa sai => exit != 0, khong in dia chi"
for bad in "" "abcd" "$(printf 'z%.0s' {1..64})" "${KEYHEX}00" "${KEYHEX:0:63}" "ED25519-PRIV-0x$KEYHEX"; do
  o=$(printf '%s' "$bad" | node scripts/lib/key-address.mjs 2>&1); r=$?
  chk "rc!=0 voi '${bad:0:12}...'" test "$r" -ne 0
  chk "khong in dia chi" eval "! printf '%s' \"\$o\" | grep -qE '^0x[0-9a-f]{64}$'"
  chk "khong lo khoa" eval "! printf '%s' \"\$o\" | grep -q '${bad:0:20}' || [ -z '${bad:0:20}' ]"
done
finish

# ================= 3. chuan hoa khoa / vong doi tep tam =================
begin "3a --key-file: tien to/khoang trang chap nhan, dia chi dung"
reset
for form in "$KEYHEX" "0x$KEYHEX" "ED25519-PRIV-0X$KEYHEX" "ed25519-priv-$KEYHEX" "  0x${KEYHEX:0:32} ${KEYHEX:32}  "; do
  printf '%s\n' "$form" >"$T/k2.txt"; chmod 600 "$T/k2.txt"
  run_deploy - check --key-file "$T/k2.txt"
  chk "rc=0 voi '${form:0:16}'" eq "$RC" 0
  chk "root_admin = dia chi suy ra" has "root_admin : $ADDR" "$OUT"
done
finish
begin "3b khoa qua stdin (ong)"
reset
printf '%s\n' "ED25519-PRIV-0x$KEYHEX" >"$T/in.txt"
run_deploy "$T/in.txt" check
chk "rc=0" eq "$RC" 0; chk "root_admin" has "root_admin : $ADDR" "$OUT"
finish
begin "3c khoa sai do dai / ky tu / rong => tu choi, khong tao tep"
reset
for bad in "${KEYHEX:0:62}" "${KEYHEX}ab" "$(printf 'g%.0s' {1..64})" ""; do
  printf '%s\n' "$bad" >"$T/in.txt"
  run_deploy "$T/in.txt" check
  chk "rc=1 '${bad:0:10}'" eq "$RC" 1
  chk "thong diep" has 'Khoá không hợp lệ' "$OUT"
  chk "khong tep tam" nolockfiles
done
printf '%s' "${KEYHEX:0:62}" >"$T/k3.txt"; chmod 600 "$T/k3.txt"
run_deploy - check --key-file "$T/k3.txt"; chk "key-file sai rc=1" eq "$RC" 1
run_deploy - check --key-file "$T/khong-co"; chk "key-file thieu rc=1" eq "$RC" 1; chk "thong diep thieu" has 'Không thấy --key-file' "$OUT"
finish
begin "3d tep tam: quyen 600, thu muc 700, bi xoa sau khi thoat (thanh cong, loi, SIGINT)"
reset; ctl '{"balance":1000000000}'
run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "publish rc=0" eq "$RC" 0
chk "CLI thay keymode=600" has 'keymode=600' "$EV"
chk "CLI thay dirmode=700" has 'dirmode=700' "$EV"
chk "keysha == sha256(khoa)" has "keysha=$(printf '%s' "$KEYHEX" | sha256sum | cut -d' ' -f1)" "$EV"
chk "tep tam da xoa (thanh cong)" nolockfiles
reset; ctl '{"balance":5}'
run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "so du thap rc!=0" test "$RC" -ne 0
chk "tep tam da xoa (loi)" nolockfiles
reset
( env -u CHAIN_FULLNODE VNU_CLI="$T/fakecli" VNU_KEY_DIR="$KEYS" CHAIN_ENV_FILE="$T/chain.env" VNU_DEPLOY_TEST=1 ARGV_LOG="$ARGV" ENV_LOG="$ENVLOG" EV="$EV" FAKE_PORT=$PORT FAKE_SLEEP=3 \
  perl -e '$SIG{INT}="DEFAULT"; $SIG{TERM}="DEFAULT"; exec @ARGV' "$REPO/scripts/deploy.sh" publish --key-file "$T/key.txt" --skip-tests -y >"$OUT" 2>&1 & echo $! >"$T/pid"; wait ) &
BG=$!
for _ in $(seq 1 40); do grep -q 'CLI sub=compile' "$EV" 2>/dev/null && break; sleep 0.1; done
chk "tep tam ton tai khi dang chay" eval "ls '$KEYS'/.vnu-key.* >/dev/null 2>&1"
kill -INT "$(cat "$T/pid")" 2>/dev/null; wait "$BG"
sleep 0.3
chk "tep tam da xoa (SIGINT)" nolockfiles
chk "khong gui sau SIGINT" eval "[ \"\$(sends)\" = 0 ]"
finish
begin "3e VNU_KEY_DIR trong repo git => tu choi"
reset
KEY_DIR_OVERRIDE="$REPO/.deploy-check-keydir" run_deploy - check --key-file "$T/key.txt"
chk "rc=1" eq "$RC" 1; chk "thong diep" has 'nằm trong một repo git' "$OUT"
chk "khong tep khoa trong repo" eval "! ls '$REPO'/.deploy-check-keydir/.vnu-key.* >/dev/null 2>&1"
rm -rf "$REPO/.deploy-check-keydir"
finish
begin "3f khoa khong lo ra output, argv CLI, env tien trinh con"
reset
run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "publish rc=0" eq "$RC" 0
chk "khong o output" hasnt "$KEYHEX" "$OUT"
chk "khong o argv" hasnt "$KEYHEX" "$ARGV"
chk "khong o env con" hasnt "$KEYHEX" "$ENVLOG"
reset; printf '%s\n' "0x$KEYHEX" >"$T/in.txt"; run_deploy "$T/in.txt" publish --skip-tests -y
chk "stdin: khong o output" hasnt "$KEYHEX" "$OUT"
chk "stdin: khong o argv" hasnt "$KEYHEX" "$ARGV"
chk "stdin: khong o env con" hasnt "$KEYHEX" "$ENVLOG"
finish

# ================= 4. check =================
begin "4a chain_id lech => dung"
reset; ctl '{"chain_id":1}'
run_deploy - check --key-file "$T/key.txt"
chk "rc=1" eq "$RC" 1; chk "thong diep" has 'CHAIN_ID=250 nhưng fullnode báo chain_id=1' "$OUT"
finish
begin "4b CHAIN_FULLNODE/CHAIN_ID trong env bi bo qua khi khong co VNU_DEPLOY_TEST"
reset
env VNU_CLI="$T/fakecli" VNU_KEY_DIR="$KEYS" CHAIN_ENV_FILE="$T/chain.env" CHAIN_FULLNODE=http://127.0.0.1:9/v1 CHAIN_ID=999 \
  "$REPO/scripts/deploy.sh" check --key-file "$T/key.txt" >"$OUT" 2>&1; RC=$?
chk "rc=0 (dung chain.env, khong dung env)" eq "$RC" 0
finish
begin "4c --root-admin 0x0 / 0x000..0 => tu choi (co va khong co khoa)"
reset
for z in 0x0 0x00 "0x$(printf '0%.0s' {1..64})" 0X0; do
  run_deploy - check --root-admin "$z"; chk "khong khoa rc=1 ($z)" eq "$RC" 1; chk "thong diep" has 'không được là 0x0' "$OUT"
  run_deploy - check --root-admin "$z" --key-file "$T/key.txt"; chk "co khoa rc=1 ($z)" eq "$RC" 1
  run_deploy - publish --root-admin "$z" --key-file "$T/key.txt" --skip-tests -y; chk "publish rc=1 ($z)" eq "$RC" 1; chk "publish khong gui" eq "$(sends)" 0
done
run_deploy - check --root-admin zzz; chk "dang la rc=1" eq "$RC" 1
finish
begin "4d check voi --root-admin khong doi khoa (stdin trong)"
reset
run_deploy - check --root-admin 0xabc
chk "rc=0" eq "$RC" 0; chk "khong hoi khoa" hasnt 'Nhập khoá' "$OUT"
chk "root_admin duoc dem 64" has "root_admin : 0x0{61}abc" "$OUT"
chk "khong tao tep khoa" nolockfiles
finish
begin "4e ASCII dirty: KHONG KIEM DUOC (duong dan mã Move cung nhu REPO co dinh) - ghi chu, khong tinh"
NCASE=$((NCASE - 1))
echo "SKIP  4e (deploy.sh khong cho doi thu muc nguon; khong sua mã thật)"

# ================= 5. publish =================
begin "5a publish: thu tu so du -> move compile -> xac nhan -> gui (1 lan); argv dung"
reset
run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "rc=0" eq "$RC" 0
chk "thu tu: so du truoc compile truoc gui" eval "awk '/GET balance/{a=NR} /CLI sub=compile/{b=NR} /CLI sub=create-object/{c=NR} END{exit !(a&&b&&c&&a<b&&b<c)}' '$EV'"
chk "dung 2 lan goi CLI: 1 compile, 1 gui" eval "[ \"\$(ncompile)\" = 1 ] && [ \"\$(sends)\" = 1 ] && [ \"\$(grep -c '^CLI' '$EV')\" = 2 ]"
chk "compile: vnu=<dia chi du kien>,root_admin=<dia chi suy tu khoa>" has "^vnu=0x[0-9a-f]{64},root_admin=$ADDR\$" "$ARGV.c"
chk "compile: khong gui, khong --private-key-file" hasnt '^--private-key-file$' "$ARGV.c"
chk "argv gui: --address-name vnu" eval "grep -A1 -x -- '--address-name' '$ARGV.s' | grep -qx vnu"
chk "argv gui: root_admin=<dia chi suy tu khoa>" has "^root_admin=$ADDR\$" "$ARGV.s"
chk "argv gui: --included-artifacts none" eval "grep -A1 -x -- '--included-artifacts' '$ARGV.s' | grep -qx none"
chk "argv gui: --package-dir .../contracts-v2" has "^$REPO/contracts-v2\$" "$ARGV.s"
chk "argv gui: --private-key-file" has '^--private-key-file$' "$ARGV.s"
chk "argv gui: khong vnu= (vnu chi o lenh compile)" hasnt '(^|,)vnu=' "$ARGV.s"
chk "khong --local o bat ky lenh nao" hasnt '^--local' "$ARGV"
chk "argv: khong --private-key tran" hasnt '^--private-key$' "$ARGV"
chk "argv: khong --faucet / fund" hasnt 'faucet|fund' "$ARGV"
chk "chain.env cap nhat dung dong CONTRACT_ADDRESS" has '^CONTRACT_ADDRESS=0x0{62}b2$' "$T/chain.env"
chk "diff chi 1 dong" eval "[ \"\$(diff '$T/chain.env.orig' '$T/chain.env' | grep -c '^>')\" = 1 ] && [ \"\$(diff '$T/chain.env.orig' '$T/chain.env' | grep -c '^<')\" = 1 ]"
chk "bo qua sync-chain-env" has 'bỏ qua sync-chain-env.sh' "$OUT"
chk "khong goi faucet/submit that" eval "! grep -qE 'FAUCET|SUBMIT' '$EV'"
finish
begin "5b dia chi object dang ngan / json duoc dem 64 va chap nhan"
for o in short json; do
  reset; FAKE_OUT=$o run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
  chk "$o: rc=0" eq "$RC" 0
  chk "$o: chain.env dung" has '^CONTRACT_ADDRESS=0x0{62}b2$' "$T/chain.env"
done
finish
begin "5c go sai chu xac nhan => huy, khong gui"
reset; printf 'yes\n' >"$T/in.txt"
run_deploy "$T/in.txt" publish --key-file "$T/key.txt" --skip-tests
chk "rc!=0" test "$RC" -ne 0; chk "thong diep huy" has 'Đã huỷ' "$OUT"; chk "khong gui" eq "$(sends)" 0
chk "chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
reset; printf 'publish\n' >"$T/in.txt"
run_deploy "$T/in.txt" publish --key-file "$T/key.txt" --skip-tests
chk "go dung chu => rc=0" eq "$RC" 0; chk "gui 1 lan" eq "$(sends)" 1
reset; : >"$T/in.txt"
run_deploy "$T/in.txt" publish --key-file "$T/key.txt" --skip-tests
chk "EOF => huy" test "$RC" -ne 0; chk "EOF khong gui" eq "$(sends)" 0
finish
begin "5d so du thap / tai khoan khong ton tai => dung, khong faucet, khong CLI"
reset; ctl '{"balance":49999999}'
run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "rc!=0" test "$RC" -ne 0; chk "thong diep" has 'Số dư 49999999 < 50000000' "$OUT"; chk "khong goi CLI" eq "$(grep -c '^CLI' "$EV")" 0
chk "khong faucet" eval "! grep -q FAUCET '$EV'"; chk "chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
reset; ctl '{"balance":50000000}'
run_deploy - publish --key-file "$T/key.txt" --skip-tests -y; chk "ngưỡng bang => di tiep rc=0" eq "$RC" 0
reset; ctl '{"balance":null}'
run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "khong co tai khoan rc!=0" test "$RC" -ne 0; chk "thong diep" has 'không tự gọi faucet' "$OUT"; chk "khong faucet" eval "! grep -q FAUCET '$EV'"; chk "khong CLI" eq "$(grep -c '^CLI' "$EV")" 0
finish
begin "5e output khong co / 2 dia chi object => dung, chain.env khong doi"
for o in none two; do
  reset; FAKE_OUT=$o run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
  chk "$o: rc!=0" test "$RC" -ne 0
  chk "$o: thong diep" has 'Không tách được MỘT địa chỉ object' "$OUT"
  chk "$o: chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
done
finish
begin "5f verify do (root sai / source khong rong / policy sai) => chain.env khong doi"
reset; FAKE_ROOT_WRONG=1 run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "root sai rc!=0" test "$RC" -ne 0; chk "root sai msg" has 'get_root_admin=' "$OUT"; chk "root sai: chain.env" cmp -s "$T/chain.env" "$T/chain.env.orig"
reset; FAKE_SOURCE=1 run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "source rc!=0" test "$RC" -ne 0; chk "source msg" has 'còn mã nguồn' "$OUT"; chk "source: chain.env" cmp -s "$T/chain.env" "$T/chain.env.orig"
reset; FAKE_POLICY=0 run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "policy rc!=0" test "$RC" -ne 0; chk "policy msg" has 'upgrade_policy=0' "$OUT"; chk "policy: chain.env" cmp -s "$T/chain.env" "$T/chain.env.orig"
finish
begin "5g compile that bai / gui that bai => dung, khong ghi chain.env"
reset; FAKE_FAIL_COMPILE=1 run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "compile fail rc!=0" test "$RC" -ne 0; chk "msg" has 'Biên dịch thử thất bại' "$OUT"; chk "khong gui" eq "$(sends)" 0; chk "chain.env" cmp -s "$T/chain.env" "$T/chain.env.orig"
reset; FAKE_FAIL_SEND=1 run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "send fail rc!=0" test "$RC" -ne 0; chk "chain.env" cmp -s "$T/chain.env" "$T/chain.env.orig"
finish
begin "5h simulate publish: chi 1 lan move compile, khong gui, khong ghi chain.env"
reset
run_deploy - simulate publish --key-file "$T/key.txt" --skip-tests
chk "rc=0" eq "$RC" 0; chk "chi 1 lan CLI" eq "$(grep -c '^CLI' "$EV")" 1; chk "la compile" has 'CLI sub=compile' "$EV"; chk "khong gui" eq "$(sends)" 0
chk "chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
reset; run_deploy - simulate --key-file "$T/key.txt" --skip-tests; chk "mac dinh simulate=publish: compile voi vnu du kien" has 'COMPILE vnu=0x[0-9a-f]{64} root=' "$EV"
finish
# Dac ta doi: simulate chi compile (khong gui) nen --max-gas chi con y nghia o lenh gui that.
begin "5i --max-gas duoc truyen xuong lenh gui, khong vao compile"
reset; run_deploy - publish --key-file "$T/key.txt" --skip-tests -y --max-gas 777
chk "argv gui --max-gas 777" eval "grep -A1 -x -- '--max-gas' '$ARGV.s' | grep -qx 777"
chk "compile khong --max-gas" hasnt '^--max-gas$' "$ARGV.c"
finish

# ================= 6. upgrade =================
OBJA=0x00000000000000000000000000000000000000000000000000000000000000a1
begin "6a upgrade: --object-address = CONTRACT_ADDRESS, upgrade_number +1, chain.env khong doi"
reset; ctl "{\"object\":\"$OBJA\",\"root\":\"$ADDR\",\"upg\":3}"
run_deploy - upgrade --key-file "$T/key.txt" --skip-tests -y
chk "rc=0" eq "$RC" 0
chk "argv upgrade-object-package" has '^upgrade-object-package$' "$ARGV.s"
chk "argv --object-address <a1>" eval "grep -A1 -x -- '--object-address' '$ARGV.s' | grep -qx '$OBJA'"
chk "khong --address-name" hasnt '^--address-name$' "$ARGV"
chk "compile voi vnu=<object dich>,root_admin=<ROOT>" has "^vnu=$OBJA,root_admin=$ADDR\$" "$ARGV.c"
chk "thong diep" has 'upgrade_number=4' "$OUT"
chk "chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
chk "thu tu compile roi gui (1 + 1)" eval "awk '/CLI sub=compile/{b=NR} /CLI sub=upgrade-object-package/{c=NR} END{exit !(b&&c&&b<c)}' '$EV' && [ \"\$(ncompile)\" = 1 ] && [ \"\$(sends)\" = 1 ]"
finish
begin "6a2 argv gui cua upgrade: --named-addresses = vnu=<object dich>,root_admin=<ROOT>; publish: khong vnu= (dung --address-name vnu)"
reset; ctl "{\"object\":\"$OBJA\",\"root\":\"$ADDR\",\"upg\":3}"
run_deploy - upgrade --key-file "$T/key.txt" --skip-tests -y
chk "upgrade rc=0 (CLI gia bao 'Unresolved addresses ... vnu' neu thieu vnu=)" eq "$RC" 0
chk "upgrade: gia tri ngay sau --named-addresses (lenh gui) = vnu=$OBJA,root_admin=$ADDR" eval "grep -A1 -x -- '--named-addresses' '$ARGV.s' | grep -qx 'vnu=$OBJA,root_admin=$ADDR'"
chk "upgrade: khong --address-name trong lenh gui" hasnt '^--address-name$' "$ARGV.s"
reset
run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "publish rc=0" eq "$RC" 0
chk "publish: --named-addresses chi root_admin=$ADDR (khong vnu=)" eval "grep -A1 -x -- '--named-addresses' '$ARGV.s' | grep -qx 'root_admin=$ADDR'"
chk "publish: co --address-name vnu" eval "grep -A1 -x -- '--address-name' '$ARGV.s' | grep -qx vnu"
finish

begin "6b upgrade --object ghi de CONTRACT_ADDRESS"
reset; OBJC=0x00000000000000000000000000000000000000000000000000000000000000c3
ctl "{\"object\":\"$OBJC\",\"root\":\"$ADDR\",\"upg\":0}"
run_deploy - upgrade --key-file "$T/key.txt" --skip-tests -y --object 0xc3
chk "rc=0" eq "$RC" 0; chk "argv --object-address c3" eval "grep -A1 -x -- '--object-address' '$ARGV.s' | grep -qx '$OBJC'"
finish
begin "6c upgrade_number khong tang => do, rc!=0"
reset; ctl "{\"object\":\"$OBJA\",\"root\":\"$ADDR\",\"upg\":3}"
FAKE_NOINC=1 run_deploy - upgrade --key-file "$T/key.txt" --skip-tests -y
chk "rc!=0" test "$RC" -ne 0; chk "thong diep" has 'upgrade_number=3, mong đợi 4' "$OUT"; chk "chain.env" cmp -s "$T/chain.env" "$T/chain.env.orig"
finish
begin "6d upgrade: object khong ton tai / CONTRACT_ADDRESS rong"
reset
run_deploy - upgrade --key-file "$T/key.txt" --skip-tests -y
chk "object chua co goi rc!=0" test "$RC" -ne 0; chk "khong gui" eq "$(sends)" 0
reset; sed -i 's/^CONTRACT_ADDRESS=.*/CONTRACT_ADDRESS=/' "$T/chain.env"
run_deploy - upgrade --key-file "$T/key.txt" --skip-tests -y
chk "address rong rc!=0" test "$RC" -ne 0; chk "msg" has 'Không có object đích hợp lệ' "$OUT"
finish
begin "6e upgrade huy khi go sai"
reset; ctl "{\"object\":\"$OBJA\",\"root\":\"$ADDR\",\"upg\":3}"; printf 'publish\n' >"$T/in.txt"
run_deploy "$T/in.txt" upgrade --key-file "$T/key.txt" --skip-tests
chk "go 'publish' khi upgrade => huy" test "$RC" -ne 0; chk "khong gui" eq "$(sends)" 0
finish
begin "6f verify (lenh rieng): khop / sai root"
reset; ctl "{\"object\":\"$OBJA\",\"root\":\"$ADDR\",\"upg\":3}"
run_deploy - verify --root-admin "$ADDR"; chk "verify khop rc=0" eq "$RC" 0
run_deploy - verify --root-admin 0xdead; chk "verify sai rc!=0" test "$RC" -ne 0
finish

# ================= 7. simulate-upgrade.mjs =================
SU=$T/su; mkdir -p "$SU/scripts"
cp scripts/simulate-upgrade.mjs "$SU/scripts/"
printf 'CONTRACT_ADDRESS=%s\nCHAIN_FULLNODE=http://127.0.0.1:%s/v1\nCHAIN_ID=250\n' "$OBJA" "$PORT" >"$SU/chain.env"
printf '{"function_id":"0x1::code::publish_package_txn","args":[{"value":"0x01"},{"value":["0xaa","0xbb"]}]}' >"$SU/payload.json"
su() { ( cd "$SU" && node scripts/simulate-upgrade.mjs "$@" ) >"$OUT" 2>&1; RC=$?; }
begin "7a khong --mode: giu cach cu + canh bao, khong sai khac"
reset; su payload.json --public-key 0x$(printf 'aa%.0s' {1..32})
chk "rc=0" eq "$RC" 0; chk "canh bao" has 'không có --mode' "$OUT"
chk "ham cu" eval "tail -1 '$EV.sim' | jq -e '.payload.function==\"0x1::code::publish_package_txn\" and .sender==\"$OBJA\"'"
chk "chu ky 0" eval "tail -1 '$EV.sim' | jq -e '.signature.signature==\"0x\"+(\"00\"*64)'"
chk "khong submit that" eval "! grep -q SUBMIT '$EV'"
finish
begin "7b --mode upgrade day du: ham object_code_deployment::upgrade, arg thu 3 la object"
reset; su payload.json --mode upgrade --sender 0xbeef --object "$OBJA" --public-key 0x$(printf 'aa%.0s' {1..32})
chk "rc=0" eq "$RC" 0; chk "khong canh bao cu" hasnt 'không có --mode' "$OUT"
chk "ham" eval "tail -1 '$EV.sim' | jq -e '.payload.function==\"0x1::object_code_deployment::upgrade\" and .sender==\"0xbeef\" and .payload.arguments[2]==\"$OBJA\" and (.payload.arguments|length)==3'"
finish
begin "7c --mode publish: 2 doi so"
reset; su payload.json --mode publish --sender 0xbeef --public-key 0x$(printf 'aa%.0s' {1..32})
chk "rc=0" eq "$RC" 0
chk "ham" eval "tail -1 '$EV.sim' | jq -e '.payload.function==\"0x1::object_code_deployment::publish\" and (.payload.arguments|length)==2'"
finish
begin "7d --mode upgrade thieu --sender / --object, mode la, thieu tep => exit 2"
reset
su payload.json --mode upgrade --object "$OBJA"; chk "thieu sender rc=2" eq "$RC" 2
su payload.json --mode upgrade --sender 0xbeef; chk "thieu object rc=2" eq "$RC" 2; chk "msg" has 'mode upgrade cần --object' "$OUT"
su payload.json --mode foo --sender 0xbeef; chk "mode la rc=2" eq "$RC" 2
su; chk "thieu tep rc=2" eq "$RC" 2
su payload.json --mode publish; chk "publish thieu sender rc=2" eq "$RC" 2
chk "khong co yeu cau mang nao" eq "$(wc -c <"$EV.sim")" 0
finish
begin "7e --mode khong co gia tri (cuoi dong lenh) khong duoc am tham chay che do cu"
reset; su payload.json --sender 0xbeef --mode --public-key 0x$(printf 'aa%.0s' {1..32})
chk "rc != 0 (mong doi tu choi)" test "$RC" -ne 0
finish

begin "7f --mode la doi so CUOI dong lenh (thieu gia tri) => phai exit 2, khong am tham chay che do cu"
reset; su payload.json --sender 0xbeef --public-key 0x$(printf 'aa%.0s' {1..32}) --mode
chk "rc=2" eq "$RC" 2
finish

# ---- 7g. simulate-upgrade: moi co can gia tri deu bao "thieu gia tri" (exit 2) ----
PK=0x$(printf 'aa%.0s' {1..32})
begin "7g simulate-upgrade: --mode/--sender/--object/--public-key thieu gia tri => exit 2 + thong diep"
reset
su payload.json --mode upgrade --sender 0xbeef --object "$OBJA" --public-key; chk "--public-key cuoi: rc=2" eq "$RC" 2; chk "msg public-key" has 'thiếu giá trị cho --public-key' "$OUT"
su payload.json --mode upgrade --sender 0xbeef --public-key "$PK" --object; chk "--object cuoi: rc=2" eq "$RC" 2; chk "msg object" has 'thiếu giá trị cho --object' "$OUT"
su payload.json --mode upgrade --object "$OBJA" --public-key "$PK" --sender; chk "--sender cuoi: rc=2" eq "$RC" 2; chk "msg sender" has 'thiếu giá trị cho --sender' "$OUT"
su payload.json --sender 0xbeef --mode --public-key "$PK"; chk "--mode giua (ke la co): rc=2" eq "$RC" 2; chk "msg mode" has 'thiếu giá trị cho --mode' "$OUT"
su payload.json --mode upgrade --sender --object "$OBJA" --public-key "$PK"; chk "--sender ke la co: rc=2" eq "$RC" 2; chk "msg sender2" has 'thiếu giá trị cho --sender' "$OUT"
chk "khong co yeu cau mang nao" eq "$(wc -c <"$EV.sim")" 0
finish

# ================= 7h. scripts/lib/object-address.mjs =================
OA=scripts/lib/object-address.mjs
# Tinh doc lap bang python3 hashlib (khong chep ma san pham): sha3_256(sender32 || ULEB(len tag) || tag || u64LE(seq+1) || 0xFE)
py_oa() { python3 -I - "$1" "$2" <<'PYEOF'
import hashlib, struct, sys
sender, seq = sys.argv[1], int(sys.argv[2])
tag = b"aptos_framework::object_code_deployment"
assert len(tag) < 128
b = bytes.fromhex(sender[2:].rjust(64, "0")) + bytes([len(tag)]) + tag + struct.pack("<Q", seq + 1) + b"\xfe"
print("0x" + hashlib.sha3_256(b).hexdigest())
PYEOF
}
begin "7h object-address.mjs: doi so loi => exit 2"
oa() { node "$OA" "$@" >"$OUT" 2>&1; RC=$?; }
oa; chk "khong co co: rc=2" eq "$RC" 2
oa --sender 0xbeef; chk "thieu --seq: rc=2" eq "$RC" 2
oa --seq 3; chk "thieu --sender: rc=2" eq "$RC" 2
oa --sender 0xbeef --seq; chk "--seq cuoi (thieu gia tri): rc=2" eq "$RC" 2; chk "msg" has 'thiếu giá trị cho --seq' "$OUT"
oa --sender --seq 3; chk "--sender ke la co: rc=2" eq "$RC" 2
oa --sender 0xbeef --seq abc; chk "seq khong so: rc=2" eq "$RC" 2; chk "msg seq" has '--seq phải là số' "$OUT"
oa --sender 0xbeef --seq -1; chk "seq am: rc=2" eq "$RC" 2
oa --sender 0xbeef --seq 1.5; chk "seq thap phan: rc=2" eq "$RC" 2
oa --sender 0xbeef --seq 18446744073709551615; chk "seq=u64max (seq+1 tran): rc=2" eq "$RC" 2
oa --sender zzz --seq 1; chk "sender sai dang: rc=2" eq "$RC" 2
oa --sender "0x$(printf 'a%.0s' {1..65})" --seq 1; chk "sender 65 hex: rc=2" eq "$RC" 2
finish
begin "7i object-address.mjs: tat dinh, doi seq doi dia chi, khop python3 hashlib doc lap"
A1=$(node "$OA" --sender 0xbeef --seq 7); A2=$(node "$OA" --sender 0xbeef --seq 7); A3=$(node "$OA" --sender 0xbeef --seq 8)
chk "dang 0x+64 hex" test "$(printf %s "$A1" | grep -cE '^0x[0-9a-f]{64}$')" = 1
chk "tat dinh" eq "$A1" "$A2"
chk "doi seq => doi dia chi" test "$A1" != "$A3"
chk "doi sender => doi dia chi" test "$A1" != "$(node "$OA" --sender 0xbef0 --seq 7)"
for pair in "0xbeef 0" "0xbeef 7" "$ADDR 0" "$ADDR 7" "$ADDR 123456789" "0x1 18446744073709551614" "0xBEEF 7"; do
  set -- $pair
  chk "khop python seq=$2 sender=${1:0:10}" eq "$(node "$OA" --sender "$1" --seq "$2")" "$(py_oa "$(echo "$1" | sed 's/^0X/0x/;s/[A-F]/\L&/g')" "$2")"
done
chk "sender ngan == sender dem 64" eq "$(node "$OA" --sender 0xbeef --seq 7)" "$(node "$OA" --sender 0x$(printf '0%.0s' {1..60})beef --seq 7)"
finish

# ================= 7j. publish: dia chi du kien (EXPECTED_OBJ) =================
# fullnode gia tra sequence_number=7 cho moi tai khoan => dia chi du kien = f(ADDR, 7), tinh doc lap bang python.
EXPO=$(py_oa "$ADDR" 7)
OBJB2=0x00000000000000000000000000000000000000000000000000000000000000b2
begin "7j CLI in dia chi KHAC du kien => canh bao + dung dia chi CLI"
reset; run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "rc=0" eq "$RC" 0
chk "in dia chi du kien dung (python doc lap)" has "dự kiến.*: $EXPO" "$OUT"
chk "canh bao khac" has 'địa chỉ từ CLI \(0x0{62}b2\) khác địa chỉ dự kiến' "$OUT"
chk "chain.env = dia chi CLI" has '^CONTRACT_ADDRESS=0x0{62}b2$' "$T/chain.env"
chk "chain.env khong phai du kien" hasnt "$EXPO" "$T/chain.env"
chk "bo qua sync" has 'bỏ qua sync-chain-env' "$OUT"
finish
begin "7k CLI khong in dia chi + fullnode co goi o EXPECTED => dung EXPECTED"
reset; FAKE_OBJ=$EXPO FAKE_OUT=none run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "rc=0" eq "$RC" 0
chk "canh bao thu dia chi du kien" has 'không tách được địa chỉ object từ output CLI; thử địa chỉ dự kiến' "$OUT"
chk "chain.env = EXPECTED" has "^CONTRACT_ADDRESS=$EXPO\$" "$T/chain.env"
chk "diff chain.env: dung 1 dong doi" eval "[ \"\$(diff '$T/chain.env.orig' '$T/chain.env' | grep -c '^>')\" = 1 ] && [ \"\$(diff '$T/chain.env.orig' '$T/chain.env' | grep -c '^<')\" = 1 ]"
chk "bo qua sync" has 'bỏ qua sync-chain-env' "$OUT"
chk "khong submit that" eval "! grep -qE 'FAUCET|SUBMIT' '$EV'"
finish
begin "7l CLI khong in dia chi + fullnode KHONG co goi o EXPECTED => die, chain.env khong doi"
reset; FAKE_OBJ=$OBJB2 FAKE_OUT=none run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
SHA_B=$(sha256sum <"$T/chain.env.orig"); SHA_A=$(sha256sum <"$T/chain.env")
chk "rc!=0" test "$RC" -ne 0
chk "thong diep" has 'địa chỉ dự kiến .* không verify được' "$OUT"
chk "huong dan verify --write" has 'verify --object <địa chỉ> --root-admin .* --write' "$OUT"
chk "chain.env sha256 khong doi" eq "$SHA_B" "$SHA_A"
chk "khong in 'Object moi'" hasnt '^Object mới' "$OUT"
finish
begin "7m EXPECTED co goi nhung root_admin sai => khong nhan (verify do)"
reset; FAKE_OBJ=$EXPO FAKE_OUT=none FAKE_ROOT_WRONG=1 run_deploy - publish --key-file "$T/key.txt" --skip-tests -y
chk "rc!=0" test "$RC" -ne 0; chk "chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
finish

# ================= 7n. verify --write =================
OBJD=0x00000000000000000000000000000000000000000000000000000000000000d4
begin "7n verify --object X --root-admin R --write xanh => ghi CONTRACT_ADDRESS=X vao ban sao, khong sync"
reset; ctl "{\"object\":\"$OBJD\",\"root\":\"$ADDR\",\"upg\":0}"
run_deploy - verify --object 0xd4 --root-admin "$ADDR" --write
chk "rc=0" eq "$RC" 0
chk "chain.env = d4" has '^CONTRACT_ADDRESS=0x0{62}d4$' "$T/chain.env"
chk "diff 1 dong" eval "[ \"\$(diff '$T/chain.env.orig' '$T/chain.env' | grep -c '^>')\" = 1 ]"
chk "bo qua sync" has 'bỏ qua sync-chain-env' "$OUT"
chk "khong gui giao dich" eq "$(sends)" 0
run_deploy - verify --object 0xd4 --root-admin "$ADDR" ; cp "$T/chain.env.orig" "$T/chain.env"
chk "verify khong --write: khong ghi" cmp -s "$T/chain.env" "$T/chain.env.orig"
finish
begin "7o --write thieu --object / voi lenh khac => die, khong ghi"
reset; ctl "{\"object\":\"$OBJD\",\"root\":\"$ADDR\",\"upg\":0}"
run_deploy - verify --root-admin "$ADDR" --write
chk "thieu --object: rc!=0" test "$RC" -ne 0; chk "msg" has '--write cần --object' "$OUT"; chk "chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
for c in check upgrade publish simulate; do
  run_deploy - $c --key-file "$T/key.txt" --skip-tests -y --object 0xd4 --write
  chk "$c --write: rc!=0" test "$RC" -ne 0; chk "$c msg" has '--write chỉ hợp lệ với lệnh verify' "$OUT"
  chk "$c chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
  chk "$c khong goi CLI" eq "$(grep -c '^CLI' "$EV")" 0
done
finish
begin "7p verify DO + --write => khong ghi"
reset; ctl "{\"object\":\"$OBJD\",\"root\":\"$ADDR\",\"upg\":0}"
run_deploy - verify --object 0xd4 --root-admin 0xdead --write
chk "root sai: rc!=0" test "$RC" -ne 0; chk "chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
run_deploy - verify --object 0xe5 --root-admin "$ADDR" --write
chk "object khong co goi: rc!=0" test "$RC" -ne 0; chk "chain.env khong doi (2)" cmp -s "$T/chain.env" "$T/chain.env.orig"
finish

# ================= 7q. rao --local (su co 30/11/2026) =================
# Dac ta doi: movement 3.5.0 `--local` GUI GIAO DICH THAT => khong lenh CLI nao (publish/upgrade/simulate) duoc chua --local;
# simulate chi goi `move compile` voi vnu=<dia chi du kien|object dich>,root_admin=<ROOT>, khong bao gio goi
# create-object-and-publish-package / upgrade-object-package.
NOLOCAL_RE='(^|[ =])--local($|=)'
begin "7q-a khong lenh CLI nao (publish, upgrade, simulate publish/upgrade) chua --local"
for m in "publish -y" "upgrade -y" "simulate publish" "simulate upgrade"; do
  reset; ctl "{\"object\":\"$OBJA\",\"root\":\"$ADDR\",\"upg\":3}"
  run_deploy - $m --key-file "$T/key.txt" --skip-tests
  chk "[$m] rc=0" eq "$RC" 0
  chk "[$m] argv khong co --local" hasnt "$NOLOCAL_RE" "$ARGV"
  chk "[$m] su kien khong co local=1" hasnt 'local=1' "$EV"
  chk "[$m] co goi CLI (khong rong ket)" test "$(grep -c '^CLI' "$EV")" -ge 1
done
finish
begin "7q-b simulate chi move compile (vnu=<dia chi du kien>,root_admin=<ROOT>), khong gui"
reset
run_deploy - simulate publish --key-file "$T/key.txt" --skip-tests
chk "rc=0" eq "$RC" 0
chk "dung 1 lan CLI = compile" eval "[ \"\$(grep -c '^CLI' '$EV')\" = 1 ] && [ \"\$(ncompile)\" = 1 ]"
chk "argv compile: 'move' 'compile'" eval "sed -n '2,3p' '$ARGV' | paste -sd' ' | grep -qx 'move compile'"
chk "vnu=<EXPECTED (python doc lap)> + root_admin=<ROOT>" has "^vnu=$EXPO,root_admin=$ADDR\$" "$ARGV.c"
chk "su kien COMPILE cung gia tri" has "COMPILE vnu=$EXPO root=$ADDR" "$EV"
chk "compile co --skip-fetch-latest-git-deps" has '^--skip-fetch-latest-git-deps$' "$ARGV.c"
chk "KHONG create-object-and-publish-package" hasnt 'create-object-and-publish-package' "$ARGV"
chk "KHONG upgrade-object-package" hasnt 'upgrade-object-package' "$ARGV"
chk "khong private-key-file (khong ky)" hasnt '^--private-key-file$' "$ARGV"
chk "khong gui" eq "$(sends)" 0
chk "khong SUBMIT/FAUCET" eval "! grep -qE 'SUBMIT|FAUCET' '$EV'"
chk "chain.env khong doi" cmp -s "$T/chain.env" "$T/chain.env.orig"
reset; ctl "{\"object\":\"$OBJA\",\"root\":\"$ADDR\",\"upg\":3}"
run_deploy - simulate upgrade --key-file "$T/key.txt" --skip-tests
chk "upgrade: rc=0" eq "$RC" 0
chk "upgrade: vnu=<object dich>,root_admin=<ROOT>" has "^vnu=$OBJA,root_admin=$ADDR\$" "$ARGV.c"
chk "upgrade: chi compile" eq "$(grep -c '^CLI' "$EV")" 1
chk "upgrade: khong upgrade-object-package" hasnt 'upgrade-object-package|create-object-and-publish-package' "$ARGV"
finish
begin "7q-c rao build_cmd: --local bi chan (die), khong goi CLI gui"
# Ban that CO rao trong build_cmd (hanh vi cua rao duoc chung minh bang dot bien 7q-d2).
chk "deploy.sh that co rao case --local" eval "grep -qE -- '--local\\|--local=\\*\\) die' '$REPO/scripts/deploy.sh'"
chk "khong con CMD+=(--local) trong deploy.sh that" eval "! grep -qE 'CMD\\+=\\(.*--local' '$REPO/scripts/deploy.sh'"
finish

# ---- 7q-d. DOT BIEN tren ban sao: go rao --local + ep them --local => ca 7q-a (probe) phai DO ----
# Khong sua deploy.sh that: tao repo gia trong $T/mut, deploy.sh sao chep + dot bien, cac thu con lai symlink ve repo that.
MUT=$T/mut; mkdir -p "$MUT/scripts"
for f in lib sync-chain-env.sh; do ln -s "$REPO/scripts/$f" "$MUT/scripts/$f"; done
for d in contracts-v2 backend-go frontend tests; do ln -s "$REPO/$d" "$MUT/$d"; done
ln -s "$REPO/chain.env" "$MUT/chain.env"
# probe: 0 = sach (khong --local o dau, rc=0); 1 = co --local hoac loi. $1 = publish|simulate
probe_nolocal() {
  reset
  case "$1" in
    publish)  DEPLOY_BIN=$MUT/scripts/deploy.sh run_deploy - publish --key-file "$T/key.txt" --skip-tests -y ;;
    simulate) DEPLOY_BIN=$MUT/scripts/deploy.sh run_deploy - simulate publish --key-file "$T/key.txt" --skip-tests ;;
  esac
  [ "$RC" = 0 ] || return 1
  grep -qE "$NOLOCAL_RE" "$ARGV" && return 1
  grep -q 'local=1' "$EV" && return 1
  return 0
}
mutate() { # $1 = ten, $2 = python expr thao tac tren s ; ket qua: $MUT/scripts/deploy.sh
  cp "$REPO/scripts/deploy.sh" "$MUT/scripts/deploy.sh"
  python3 -I - "$MUT/scripts/deploy.sh" "$2" <<'PYEOF'
import sys
p, kind = sys.argv[1], sys.argv[2]
s = open(p, encoding="utf-8").read()
guard_start = s.index("  local a\n  for a in \"${CMD[@]}\"; do\n    case \"$a\" in --local")
guard_end = s.index("  done\n", guard_start) + len("  done\n")
if kind in ("rao+local", "rao"):
    s = s[:guard_start] + s[guard_end:]
if kind in ("rao+local", "local-chi"):
    s = s.replace('  if [ -n "$MAX_GAS" ]; then CMD+=(--max-gas "$MAX_GAS"); fi\n', '  CMD+=(--local)\n  if [ -n "$MAX_GAS" ]; then CMD+=(--max-gas "$MAX_GAS"); fi\n', 1)
if kind == "compile+local":
    a = '--named-addresses "vnu=$vnu,root_admin=$ROOT_ADMIN" --skip-fetch-latest-git-deps 2>&1)'
    assert a in s
    s = s.replace(a, '--named-addresses "vnu=$vnu,root_admin=$ROOT_ADMIN" --skip-fetch-latest-git-deps --local 2>&1)', 1)
open(p, "w", encoding="utf-8").write(s)
PYEOF
}
begin "7q-d0 doi chung: ban sao KHONG dot bien => probe sach (publish + simulate)"
cp "$REPO/scripts/deploy.sh" "$MUT/scripts/deploy.sh"
chk "sha ban sao == ban that" eq "$(sha256sum <"$MUT/scripts/deploy.sh")" "$(sha256sum <"$REPO/scripts/deploy.sh")"
chk "publish sach" probe_nolocal publish
chk "simulate sach" probe_nolocal simulate
finish
begin "7q-d1 DOT BIEN: go rao + ep --local trong build_cmd => ca 7q-a phai DO (probe publish = 1)"
mutate m1 rao+local
chk "ban dot bien khac ban that (sha)" test "$(sha256sum <"$MUT/scripts/deploy.sh")" != "$(sha256sum <"$REPO/scripts/deploy.sh")"
chk "ban dot bien khong con rao" eval "! grep -qE -- '--local\\|--local=\\*\\) die' '$MUT/scripts/deploy.sh'"
chk "ban dot bien co CMD+=(--local)" has 'CMD\+=\(--local\)' "$MUT/scripts/deploy.sh"
if probe_nolocal publish; then chk "DOT BIEN SONG: probe van xanh (ca khong bat duoc --local)" false; fi
chk "argv lenh gui co --local (ca do dung ly do)" has '^--local$' "$ARGV.s"
finish
begin "7q-d2 DOT BIEN: chi ep --local (con rao) => rao die, khong gui; probe = 1 voi thong diep rao"
mutate m2 local-chi
if probe_nolocal publish; then chk "DOT BIEN SONG" false; fi
chk "thong diep rao" has 'build_cmd: cấm --local' "$OUT"
chk "khong gui giao dich" eq "$(sends)" 0
finish
begin "7q-d3 DOT BIEN: simulate/compile them --local => probe simulate = 1"
mutate m3 compile+local
if probe_nolocal simulate; then chk "DOT BIEN SONG" false; fi
chk "argv compile co --local" has '^--local$' "$ARGV.c"
finish
begin "7q-d4 khoi phuc: deploy.sh that khong bi dot bien (sha256 == luc bat dau)"
chk "sha256 deploy.sh khong doi" eq "$(sha256sum <"$REPO/scripts/deploy.sh")" "$DEPLOY_SHA0"
finish

# ================= 8. make -n =================
begin "8 make -n deploy-*"
chk "deploy-check" eval "make -n deploy-check | grep -q 'deploy.sh check'"
chk "deploy-simulate" eval "make -n deploy-simulate | grep -q 'deploy.sh simulate publish'"
chk "deploy-contract" eval "make -n deploy-contract | grep -q 'deploy.sh publish'"
chk "deploy-upgrade" eval "make -n deploy-upgrade | grep -q 'deploy.sh upgrade'"
chk "khai bao .PHONY" eval "sed -n '/^\.PHONY/,/^\$/p' Makefile | grep -q deploy-upgrade"
finish

# ================= tong ket =================
echo
AFTER=$(sha256sum "$REPO"/chain.env "$REPO"/backend-go/.env "$REPO"/frontend/.env 2>/dev/null)
begin "9 chain.env va .env that khong doi"
chk "sha256 khong doi" eq "$BASE_ENV_SHA" "$AFTER"
chk "khong tep khoa trong repo" eval "! ls '$REPO'/.deploy-check-keydir >/dev/null 2>&1"
finish
echo "TONG KET: $NOK/$NCASE ca PASS, $NFAIL FAIL"
[ "$NFAIL" = 0 ] || { printf '  FAIL: %s\n' "${FAILS[@]}"; exit 1; }
exit 0
