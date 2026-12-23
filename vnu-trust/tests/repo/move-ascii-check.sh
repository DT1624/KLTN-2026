#!/usr/bin/env bash
# Move chi chua ASCII (bai hoc 19): Movement CLI tu choi ky tu ngoai ASCII ke ca trong chu thich (aptos 7.x thi nhan).
# Truoc day la buoc inline o .github/workflows/_kiem-thu.yml; nay la mot bo cua test.sh (tang repo) de chay duoc o may va co ca do chung minh.
#   A. cay that: contracts-v2/sources va contracts-v2/tests khong co byte ngoai ASCII
#   B. tu kiem: cung ham quet, tren cay GIA co mot chu "a" co dau trong chu thich => PHAI bao ban; cay ASCII => sach
# In "move-ascii-check: a/b DAT"; thoat 1 neu co HONG.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dat=0; hong=0
ok()  { echo "DAT  $1"; dat=$((dat + 1)); }
bad() { echo "HONG $1"; hong=$((hong + 1)); }

# quet <thu muc goc chua sources/ va tests/>: in cac dong vi pham; thoat 0 neu SACH, 1 neu co ky tu ngoai ASCII, 2 neu khong co thu muc nao de quet
quet() {
	local d=$1 n=0 out
	for sub in sources tests; do [ -d "$d/$sub" ] && n=$((n + 1)); done
	[ "$n" -gt 0 ] || return 2
	out=$(cd "$d" && LC_ALL=C grep -rnP '[^\x00-\x7F]' sources tests 2>/dev/null)
	[ -z "$out" ] || { printf '%s\n' "$out"; return 1; }
}

# --- A. cay that ---
out=$(quet "$ROOT/contracts-v2"); rc=$?
case $rc in
	0) ok "contracts-v2/sources + tests chi chua ASCII" ;;
	1) bad "co ky tu ngoai ASCII trong ma Move (Movement CLI se tu choi): $(head -3 <<<"$out" | tr '\n' '|')" ;;
	*) bad "khong tim thay contracts-v2/sources hay tests de quet" ;;
esac

# --- B. tu kiem tren cay gia ---
T=$(mktemp -d "${TMPDIR:-/tmp}/vnu-move-ascii.XXXXXX"); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/sources" "$T/tests"
printf 'module vnu::x { /// ban chat ASCII\n}\n' >"$T/sources/a.move"
printf '#[test]\nfun t() {}\n' >"$T/tests/a_tests.move"
quet "$T" >/dev/null; [ $? = 0 ] && ok "cay gia ASCII -> sach" || bad "cay gia ASCII bi bao ban"
printf 'module vnu::y { /// ch\xe1\xbb\xa7 th\xc3\xadch ti\xe1\xba\xbfng Vi\xe1\xbb\x87t\n}\n' >"$T/sources/b.move"
out=$(quet "$T"); rc=$?
{ [ $rc = 1 ] && grep -q "sources/b.move:1:" <<<"$out"; } && ok "ky tu ngoai ASCII trong chu thich sources/ -> bi bat (chi ra tep:dong)" || bad "chu thich co dau o sources/ KHONG bi bat (rc=$rc)"
rm -f "$T/sources/b.move"
printf '// \xc4\x91\n' >"$T/tests/c_tests.move"
out=$(quet "$T"); rc=$?
{ [ $rc = 1 ] && grep -q "tests/c_tests.move:1:" <<<"$out"; } && ok "ky tu ngoai ASCII o tests/ -> bi bat" || bad "ky tu ngoai ASCII o tests/ KHONG bi bat (rc=$rc)"
mkdir -p "$T/rong"; quet "$T/rong" >/dev/null; [ $? = 2 ] && ok "thu muc khong co sources/tests -> bao loi (khong xanh gia)" || bad "thu muc rong dang ra 'sach'"

echo "move-ascii-check: $dat/$((dat + hong)) DAT"
exit $([ "$hong" = 0 ] && echo 0 || echo 1)
