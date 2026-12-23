#!/usr/bin/env bash
# KIEM TINH (S1): kiem thu KHONG BAO GIO ghi len Pinata that. backend-go/.env cua may dev co the mang IPFS_PROVIDER=pinata + PINATA_JWT
# that; moi lenh KHOI DONG backend trong bo kiem thu phai ep kho gia ngay tren dong lenh.
#
#   ./tests/repo/ipfs-isolation-check.sh            (tep: scripts/test.sh, tests/e2e-ui/run.sh, eval/v2/run-go.sh, tests/mutation/engine/backend.py)
#   IPFS_CHECK_ROOT=<thu muc> ...                   (dung cay khac, de thu)
#
# Rao (moi rao mot ket qua FAIL co ten tep:dong; harness tests/mutation/ipfs_isolation.py go tung rao de chung minh check do):
#   1. moi lenh khoi dong backend (`./run.sh` / `./bin/server`) trong 3 tep .sh co IPFS_PROVIDER=mock va PINATA_JWT= (rong); bien lenh
#      ($ENV, $STRICT, $MOCK, $PIN, ...) duoc tra ve dong dinh nghia, lan theo bien long nhau;
#   2. ngoai le DUY NHAT: nhanh t-go-pin chi tro Pinata + gateway GIA 127.0.0.1 voi JWT gia (fake-jwt-test);
#   3. khong tep nao co PINATA_JWT= mang gia tri that (khac rong va khac fake-jwt-test);
#   4. backend.py: start() ep env["IPFS_PROVIDER"]="mock" va env["PINATA_JWT"]="" TRUOC `if extra:`; nhanh pin chi dung Pinata gia 127.0.0.1.
set -o pipefail
ROOT="${IPFS_CHECK_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
pass=0; failn=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; failn=$((failn+1)); }

# expand <tep> <dong>: noi dung dong + dinh nghia cua moi bien $VAR/${VAR} dung trong dong (toi da 4 tang)
expand() {
  local f=$1 line=$2 out=$2 depth var def
  for depth in 1 2 3 4; do
    local vars; vars=$(grep -oE '\$\{?[A-Za-z_][A-Za-z_0-9]*' <<<"$out" | tr -d '${' | sort -u)
    local more=""
    for var in $vars; do
      def=$(grep -E "^[[:space:]]*(local[[:space:]]+)?${var}=" "$f" | head -1)
      [ -n "$def" ] && more+=" $def"
    done
    [ -z "$more" ] && break
    out="$line$more"
  done
  printf '%s' "$out"
}

has_mock()  { grep -qE '(^|[[:space:]"])IPFS_PROVIDER=mock([[:space:]"]|$)' <<<"$1" && grep -qE '(^|[[:space:]"])PINATA_JWT=([[:space:]"]|$)' <<<"$1"; }
has_fakepin() { grep -qE 'IPFS_PROVIDER=pinata' <<<"$1" && grep -qE 'PINATA_JWT=fake-jwt-test' <<<"$1" \
  && grep -qE 'PINATA_API_URL=http://127\.0\.0\.1:[0-9]+' <<<"$1" && grep -qE 'IPFS_GATEWAY=http://127\.0\.0\.1:[0-9]+' <<<"$1"; }

echo "=== Cach ly IPFS cua bo kiem thu (S1) ==="
for rel in scripts/test.sh tests/e2e-ui/run.sh eval/v2/run-go.sh; do
  f="$ROOT/$rel"
  if [ ! -f "$f" ]; then bad "$rel: khong thay tep"; continue; fi
  n=0
  while IFS=: read -r ln text; do
    case "$text" in [[:space:]]*"#"*|"#"*) continue;; esac
    grep -qE '(\./run\.sh|\./bin/server)' <<<"$text" || continue
    grep -qE 'go build' <<<"$text" && continue   # bien dich (-o ./bin/server), khong phai khoi dong
    n=$((n+1))
    full=$(expand "$f" "$text")
    # test.sh moi: MOT lenh khoi dong cho moi profile api, env lay tu $PF_ENV (moi profile mot dong `PF_ENV=...` trong profile_conf, kiem o duoi)
    if grep -q '\$PF_ENV' <<<"$text"; then ok "$rel:$ln lenh khoi dong dung \$PF_ENV (moi profile kiem ben duoi)"; continue; fi
    if grep -q 'start_svc t-go-pin' <<<"$text"; then
      if has_fakepin "$full"; then ok "$rel:$ln nhanh t-go-pin chi Pinata gia 127.0.0.1 + JWT gia"; else bad "$rel:$ln t-go-pin phai la pinata + PINATA_JWT=fake-jwt-test + PINATA_API_URL/IPFS_GATEWAY=http://127.0.0.1:<cong>"; fi
    elif has_mock "$full"; then ok "$rel:$ln co IPFS_PROVIDER=mock va PINATA_JWT= (rong)"
    else bad "$rel:$ln lenh khoi dong backend THIEU IPFS_PROVIDER=mock hoac PINATA_JWT= (rong)"; fi
  done < <(grep -nE '(\./run\.sh|\./bin/server)' "$f")
  [ "$n" -gt 0 ] || bad "$rel: khong tim thay lenh khoi dong backend nao (mau nhan dang da doi?)"
  # scripts/test.sh: moi dong PF_ENV= (mot cho moi profile api): chi profile pinata-fake duoc dung Pinata, va chi Pinata GIA 127.0.0.1
  if [ "$rel" = scripts/test.sh ]; then
    npf=0; npin=0
    while IFS=: read -r ln text; do
      case "$text" in [[:space:]]*"#"*) continue;; esac
      npf=$((npf+1))
      if grep -q 'IPFS_PROVIDER=pinata' <<<"$text"; then
        npin=$((npin+1))
        if has_fakepin "$text"; then ok "$rel:$ln PF_ENV pinata-fake chi Pinata gia 127.0.0.1 + JWT gia"; else bad "$rel:$ln PF_ENV pinata phai la PINATA_JWT=fake-jwt-test + PINATA_API_URL/IPFS_GATEWAY=http://127.0.0.1:<cong>"; fi
      elif has_mock "$text"; then ok "$rel:$ln PF_ENV co IPFS_PROVIDER=mock va PINATA_JWT= (rong)"
      else bad "$rel:$ln PF_ENV THIEU IPFS_PROVIDER=mock hoac PINATA_JWT= (rong)"; fi
    done < <(grep -nE '^[[:space:]]*PF_ENV=' "$f")
    if [ "$npf" -ge 4 ] && [ "$npin" = 1 ]; then ok "$rel: $npf profile PF_ENV, dung 1 profile Pinata (gia)"; else bad "$rel: can >= 4 dong PF_ENV va dung 1 dong Pinata (co $npf / $npin; mau nhan dang da doi?)"; fi
  fi
  # JWT that: moi PINATA_JWT=<gia tri> khac rong / fake-jwt-test / bien $...
  real=$(grep -vE '^[[:space:]]*#' "$f" | grep -oE 'PINATA_JWT=[^[:space:]"]+' | grep -vE '^PINATA_JWT=(fake-jwt-test|\$.*)$' | head -1)
  if [ -n "$real" ]; then bad "$rel: co gia tri PINATA_JWT khong phai gia ($real)"; else ok "$rel: khong co PINATA_JWT that"; fi
done

py="$ROOT/tests/mutation/engine/backend.py"
if [ ! -f "$py" ]; then bad "tests/mutation/engine/backend.py: khong thay tep"; else
  a=$(grep -nE 'env\["IPFS_PROVIDER"\] = "mock"' "$py" | head -1 | cut -d: -f1)
  b=$(grep -nE 'env\["PINATA_JWT"\] = ""' "$py" | head -1 | cut -d: -f1)
  x=$(grep -nE '^[[:space:]]+if extra:' "$py" | head -1 | cut -d: -f1)
  if [ -n "$a" ] && [ -n "$b" ] && [ -n "$x" ] && [ "$a" -lt "$x" ] && [ "$b" -lt "$x" ]; then ok "backend.py:$a,$b start() ep mock + JWT rong truoc 'if extra:' ($x)"
  else bad "backend.py start() phai ep env[\"IPFS_PROVIDER\"]=\"mock\" va env[\"PINATA_JWT\"]=\"\" TRUOC 'if extra:'"; fi
  if grep -qE 'fake = f?"http://127\.0\.0\.1:([0-9]+|\{[^}]+\})"' "$py" && grep -qE '"PINATA_JWT": "fake-jwt-test"' "$py" \
     && grep -qE '"PINATA_API_URL": fake' "$py" && grep -qE '"IPFS_GATEWAY": fake' "$py"; then ok "backend.py: nhanh pin chi dung Pinata gia 127.0.0.1"
  else bad "backend.py: nhanh pin phai dung fake=http://127.0.0.1:<cong>, JWT gia, PINATA_API_URL va IPFS_GATEWAY tro fake"; fi
  if grep -qE '"PINATA_JWT": "[^"]+"' "$py" && grep -E '"PINATA_JWT": "[^"]+"' "$py" | grep -qv 'fake-jwt-test'; then bad "backend.py: co PINATA_JWT khac gia"; else ok "backend.py: khong co PINATA_JWT that"; fi
fi
echo "ipfs-isolation-check: $pass dat, $failn hong"
echo "$pass/$((pass+failn)) DAT"   # dong cuoi test.sh doc de dem ca
[ "$failn" = 0 ] && exit 0 || exit 1
