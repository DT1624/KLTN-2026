#!/usr/bin/env bash
# Thao tac ROOT cho bo do luong day du (03-flows.mjs). NGUOI DUNG chay, vi khoa root chi nam o may nguoi dung.
#
#   bash scripts/live-eval/root-ops.sh          # chay cac dong chua lam trong root-plan.jsonl
#   bash scripts/live-eval/root-ops.sh --dry    # chi in lenh, khong gui
#
# Doc eval-live/<ngay>/root-plan.jsonl (moi dong {"id","fn","args":["address:0x..","u64:..","hex:0x.."],"why"}),
# bo qua id da co ket qua THANH CONG trong root-result.json (id ghi ok=false thi chay lai).
# Rao cung: fn chi thuoc danh sach cho phep; moi dia chi trong args phai la vi thu trong raw/flows-state.json
# va khac root; cam transfer/publish/upgrade/accept_root/init_*; toi da 20 dong moi lan. In tung lenh truoc khi chay.
# Moi giao dich: (cd ~/.vnu-trust-deployer && movement move run --profile deployer --assume-yes ...), khong truyen --url.
# Ket qua {id: {ok, hash, success, vm_status, gas_used, fn, at}} ghi vao root-result.json (tep tam roi mv).
# Script KHONG doc gi khac trong ~/.vnu-trust-deployer.
set -euo pipefail

DRY=0
for a in "$@"; do
  case "$a" in
    --dry) DRY=1 ;;
    *) echo "tham so la: $a (chi nhan --dry)" >&2; exit 2 ;;
  esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
DATE="${EVAL_DATE:-2026-11-30}"
OUT="$REPO/eval-live/$DATE"
PLAN="$OUT/root-plan.jsonl"
RESULT="$OUT/root-result.json"
STATE="$OUT/raw/flows-state.json"
PKG="${CONTRACT_ADDRESS:-0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e}"  # doi goi: CONTRACT_ADDRESS=0x...
[[ "$PKG" =~ ^0x[0-9a-fA-F]{64}$ ]] || { echo "CONTRACT_ADDRESS sai dinh dang" >&2; exit 2; }
ROOT="0x0ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3"
MAX_LINES=20

[ -f "$PLAN" ] || { echo "khong co $PLAN (chay 03-flows.mjs truoc)" >&2; exit 2; }
[ -f "$STATE" ] || { echo "khong co $STATE (chay 03-flows.mjs PHASE=A truoc)" >&2; exit 2; }
command -v movement >/dev/null || { echo "khong tim thay lenh movement" >&2; exit 2; }
command -v python3 >/dev/null || { echo "can python3" >&2; exit 2; }

# Kiem va in cac dong can chay: "id<TAB>fn<TAB>arg arg arg". Loi kiem => thoat != 0, khong chay gi.
validate() {
python3 -I - "$PLAN" "$RESULT" "$STATE" "$ROOT" "$MAX_LINES" <<'PY'
import json, os, re, sys
plan_f, result_f, state_f, root, max_lines = sys.argv[1:6]
max_lines = int(max_lines)
ALLOWED = {
    "authority::grant_admin", "authority::revoke_admin", "authority::approve_issuer",
    "authority::propose_root", "authority::cancel_root_transfer",
    "authority::admin_suspend_did", "authority::admin_reactivate_did", "authority::admin_revoke_did",
    "vc_anchor::admin_revoke_root",  # 04/12: goi 0xb791, chi root thu hoi ca lo (vong 96)
}
BANNED = re.compile(r"transfer|publish|upgrade|accept_root|init_", re.I)
def norm(a):
    h = a.lower()
    h = h[2:] if h.startswith("0x") else h
    return "0x" + h.rjust(64, "0")
def die(msg):
    print("TU CHOI: " + msg, file=sys.stderr)
    sys.exit(3)
try:
    state = json.load(open(state_f))
    wallets = {norm(v["address"]) for v in state["wallets"].values()}
except Exception as e:
    die("khong doc duoc danh sach vi thu o %s: %s" % (state_f, e))
root_n = norm(root)
if root_n in wallets:
    die("root nam trong danh sach vi thu")
try:
    done = json.load(open(result_f))
except FileNotFoundError:
    done = {}
except Exception as e:
    die("root-result.json hong: %s" % e)
seen, out = set(), []
for ln, line in enumerate(open(plan_f), 1):
    line = line.strip()
    if not line:
        continue
    try:
        r = json.loads(line)
    except Exception as e:
        die("dong %d khong phai JSON: %s" % (ln, e))
    rid, fn, args = r.get("id"), r.get("fn"), r.get("args", [])
    if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", rid):
        die("dong %d: id khong hop le" % ln)
    if rid in seen:
        die("dong %d: id %s lap" % (ln, rid))
    seen.add(rid)
    if fn not in ALLOWED:
        die("dong %d (%s): ham %r khong nam trong danh sach cho phep" % (ln, rid, fn))
    # fn da nam trong ALLOWED (co ca cancel_root_transfer); chi quet id, args va ghi chu
    if BANNED.search(json.dumps([rid, args, r.get("why", "")])):
        die("dong %d (%s): chua tu bi cam (transfer/publish/upgrade/accept_root/init_)" % (ln, rid))
    if not isinstance(args, list) or len(args) > 8:
        die("dong %d (%s): args khong hop le" % (ln, rid))
    for a in args:
        if not isinstance(a, str):
            die("dong %d (%s): arg khong phai chuoi" % (ln, rid))
        m = re.fullmatch(r"(address|u64|hex):(.*)", a)
        if not m:
            die("dong %d (%s): arg %r phai la address:|u64:|hex:" % (ln, rid, a))
        kind, val = m.groups()
        if kind == "address":
            if not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", val):
                die("dong %d (%s): dia chi %r sai dinh dang" % (ln, rid, val))
            n = norm(val)
            if n == root_n:
                die("dong %d (%s): dia chi la root" % (ln, rid))
            if n not in wallets:
                die("dong %d (%s): dia chi %s khong thuoc vi thu cua flows-state.json" % (ln, rid, n))
        elif kind == "u64":
            if not re.fullmatch(r"[0-9]{1,20}", val):
                die("dong %d (%s): u64 sai" % (ln, rid))
        else:
            if not re.fullmatch(r"0x([0-9a-fA-F]{2})*", val):
                die("dong %d (%s): hex sai (0x + so chan chu so)" % (ln, rid))
    if done.get(rid, {}).get("ok") is True:
        continue
    out.append((rid, fn, args))
if len(out) > max_lines:
    die("%d dong cho chay > toi da %d moi lan" % (len(out), max_lines))
for rid, fn, args in out:
    print("%s\t%s\t%s" % (rid, fn, " ".join(args)))
PY
}
PENDING="$(validate)"

if [ -z "$PENDING" ]; then
  echo "Khong co dong nao can chay (moi id trong root-plan.jsonl da ok trong root-result.json)."
  exit 0
fi

# Ghi mot ket qua vao root-result.json (tep tam trong cung thu muc roi doi ten).
record() { # id fn ok  (OUT_TEXT = dau ra cua CLI)
  python3 -I - "$RESULT" "$1" "$2" "$3" <<'PY'
import json, os, sys, tempfile, datetime
result_f, rid, fn, ok = sys.argv[1:5]
text = os.environ.get("OUT_TEXT", "")
rec = {"ok": False, "hash": None, "success": None, "vm_status": None, "gas_used": None, "fn": fn,
       "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
i = text.find("{")
if i >= 0:
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[i:])
        res = obj.get("Result", obj) if isinstance(obj, dict) else {}
        if isinstance(res, dict):
            rec["hash"] = res.get("transaction_hash")
            rec["success"] = res.get("success")
            rec["vm_status"] = res.get("vm_status")
            g = res.get("gas_used")
            rec["gas_used"] = int(g) if g is not None and str(g).isdigit() else g
        elif isinstance(obj, dict) and "Error" in obj:
            rec["vm_status"] = str(obj["Error"])[:300]
    except Exception:
        pass
rec["ok"] = bool(rec["hash"]) and rec["success"] is True and ok == "1"
if not rec["hash"] and not rec["vm_status"]:
    rec["vm_status"] = text.strip()[-300:]
try:
    data = json.load(open(result_f))
except FileNotFoundError:
    data = {}
data[rid] = rec
d = os.path.dirname(os.path.abspath(result_f))
fd, tmp = tempfile.mkstemp(prefix=".root-result.", dir=d)
with os.fdopen(fd, "w") as f:
    json.dump(data, f, indent=1)
os.replace(tmp, result_f)
print("  -> %s: ok=%s hash=%s success=%s vm=%s" % (rid, rec["ok"], rec["hash"], rec["success"], rec["vm_status"]))
PY
}

N=0; BAD=0
while IFS=$'\t' read -r ID FN ARGS; do
  [ -n "$ID" ] || continue
  CMD=(movement move run --profile deployer --assume-yes --function-id "$PKG::$FN")
  if [ -n "$ARGS" ]; then
    read -r -a ARGV <<<"$ARGS"
    CMD+=(--args "${ARGV[@]}")
  fi
  echo "[$ID] cd ~/.vnu-trust-deployer && ${CMD[*]}"
  [ "$DRY" = 1 ] && continue
  N=$((N + 1))
  set +e
  TXT="$(cd "$HOME/.vnu-trust-deployer" && "${CMD[@]}" 2>&1 </dev/null)"
  RC=$?
  set -e
  if [ "$RC" -eq 0 ]; then OK=1; else OK=0; fi
  OUT_TEXT="$TXT" record "$ID" "$FN" "$OK"
  if [ "$OK" != 1 ]; then BAD=$((BAD + 1)); fi
done <<<"$PENDING"

if [ "$DRY" = 1 ]; then
  echo "(--dry: chua gui gi)"
else
  echo "Da chay $N dong, loi $BAD. Ket qua: $RESULT"
  echo "Tiep theo: chay lai 03-flows.mjs voi PHASE ke tiep (xem README)."
fi
