#!/usr/bin/env bash
# NEEDS: build   (build giao dien 2 lan, ~1 phut, ~1 GB RAM: bo qua o --quick)
# KIEM DAC TA docs/DESIGN_HOLDER_CUSTODY.md muc E4 (A9): manifest bam cua ban build giao dien.
#
#   ./tests/repo/manifest-check.sh
#
# Can scripts/build-manifest.sh (vite build -> frontend/dist/MANIFEST.sha256 + in "ma ban build" = sha256 cua manifest).
# Luu y: CHAY BUILD HAI LAN, moi lan ~1 phut va ~1 GB RAM (3 GB may) -> khong chay song song voi test.sh/Move/eval.
# Cac phep kiem:
#   1. build-manifest.sh ton tai va chay duoc (exit 0), in ra mot ma 64 hex
#   2. MANIFEST.sha256 dung dinh dang `sha256sum`, sap xep theo duong dan, KHONG liet ke chinh no
#   3. build HAI LAN -> cung ma ban build (tai lap duoc), ma in ra == sha256 cua manifest do ta tu tinh
#   4. `cd frontend/dist && sha256sum -c MANIFEST.sha256` dat
#   5. sua 1 byte mot tep TRONG BAN SAO dist -> sha256sum -c bao LECH (va dist that van sach)
set -o pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIST="$ROOT/frontend/dist"
SCRIPT="$ROOT/scripts/build-manifest.sh"
pass=0; failn=0
chk() { # chk <ten> <lenh...>
  local name=$1; shift
  if "$@"; then echo "  PASS  $name"; pass=$((pass+1)); else echo "  FAIL  $name"; failn=$((failn+1)); fi
}
done_() { echo "manifest-check: $pass dat, $failn hong"; [ "$failn" = 0 ] && exit 0 || exit 1; }

echo "node: $(node -v 2>&1)"
echo "=== Manifest ban build giao dien (E4) ==="
if [ ! -f "$SCRIPT" ]; then
  echo "  FAIL  thieu scripts/build-manifest.sh (E4 chua cai dat)"; failn=$((failn+1)); done_
fi
chk "build-manifest.sh co the thuc thi hoac chay duoc bang bash" test -s "$SCRIPT"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
run_build() { bash "$SCRIPT" >"$TMP/out$1.log" 2>&1; echo $? >"$TMP/rc$1"; }
run_build 1
rc1=$(cat "$TMP/rc1")
chk "build lan 1: exit 0 (rc=$rc1)" test "$rc1" = 0
code1=$(grep -oE '[0-9a-f]{64}' "$TMP/out1.log" | tail -1)
chk "build lan 1: in ra mot ma ban build 64 hex (${code1:-khong co})" test -n "$code1"
[ -f "$DIST/MANIFEST.sha256" ] || { echo "  FAIL  khong co $DIST/MANIFEST.sha256"; tail -5 "$TMP/out1.log"; failn=$((failn+1)); done_; }
cp "$DIST/MANIFEST.sha256" "$TMP/manifest1"
own1=$(sha256sum "$DIST/MANIFEST.sha256" | cut -d' ' -f1)
chk "ma in ra == sha256sum cua chinh MANIFEST.sha256 (tinh doc lap)" test "$code1" = "$own1"
chk "manifest dung dinh dang '<64 hex>  <duong dan>', khong rong" bash -c "test -s '$TMP/manifest1' && ! grep -vqE '^[0-9a-f]{64}  .+$' '$TMP/manifest1'"
chk "manifest KHONG liet ke chinh MANIFEST.sha256" bash -c "! grep -q 'MANIFEST.sha256' '$TMP/manifest1'"
chk "manifest sap xep theo duong dan (LC_ALL=C)" bash -c "awk '{print \$2}' '$TMP/manifest1' | LC_ALL=C sort -c"
chk "manifest co index.html" grep -qE '(^|[ /])index\.html$' "$TMP/manifest1"
listed=$(wc -l <"$TMP/manifest1")
actual=$(cd "$DIST" && find . -type f ! -name MANIFEST.sha256 | wc -l)
chk "manifest liet ke DU tep trong dist ($listed/$actual)" test "$listed" = "$actual"
chk "sha256sum -c MANIFEST.sha256 (trong dist) dat" bash -c "cd '$DIST' && sha256sum -c MANIFEST.sha256 >'$TMP/c1.log' 2>&1"

run_build 2
rc2=$(cat "$TMP/rc2")
code2=$(grep -oE '[0-9a-f]{64}' "$TMP/out2.log" | tail -1)
chk "build lan 2: exit 0 (rc=$rc2)" test "$rc2" = 0
chk "build hai lan cho CUNG ma ban build ($code1 vs ${code2:-khong co})" test -n "$code2" -a "$code1" = "$code2"
chk "manifest lan 2 giong het lan 1" cmp -s "$TMP/manifest1" "$DIST/MANIFEST.sha256"

# Sua 1 byte trong BAN SAO (khong dung vao dist that).
cp -r "$DIST" "$TMP/dist-copy"
target=$(awk '{print $2}' "$TMP/manifest1" | head -1)
if [ -n "$target" ] && [ -s "$TMP/dist-copy/$target" ]; then
  orig=$(head -c1 "$TMP/dist-copy/$target" | od -An -tx1 | tr -d ' ')
  new=$([ "$orig" = "ff" ] && echo 00 || echo ff)
  printf "\x$new" | dd of="$TMP/dist-copy/$target" bs=1 count=1 conv=notrunc 2>/dev/null
  (cd "$TMP/dist-copy" && sha256sum -c MANIFEST.sha256 >"$TMP/c2.log" 2>&1); crc=$?
  chk "sua 1 byte '$target' trong ban sao -> sha256sum -c exit != 0 (rc=$crc)" test "$crc" != 0
  chk "sha256sum -c bao dung tep bi sua la LECH ('$target: FAILED')" grep -qF "$target: FAILED" "$TMP/c2.log"
else
  echo "  FAIL  khong chon duoc tep de sua"; failn=$((failn+1))
fi
chk "dist that van sach sau phep thu (sha256sum -c dat)" bash -c "cd '$DIST' && sha256sum -c MANIFEST.sha256 >/dev/null 2>&1"
done_
