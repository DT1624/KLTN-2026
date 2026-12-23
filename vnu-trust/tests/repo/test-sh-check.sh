#!/usr/bin/env bash
# Kiem hanh vi cua chinh scripts/test.sh (bo dieu khien cung can duoc kiem: bai hoc 12), tren MOT CAY GIA trong thu muc tam
# (ban sao test.sh + lib + impact.map, vai bo gia): khong dung CSDL, khong dung dich vu, khong cham cay that.
#   V4  bo unit thoat 0 ma khong dem duoc ca nao => cot KHONG DEM DUOC + canh bao; STRICT_COUNT=1 => DO
#   V5  bo BO (cho mang, SKIP_LIVE_CHAIN=1) => dong cuoi liet ke bo BO kem ly do; tren CI in ::warning::; khong lam do
#   L1  `--only api` = ca TANG api (moi bo tests/api), buoc cu qua `--only step:api` (chi profile offline)
#   L6  dem ca e2e chi doc bao cao cua cac pha VUA CHAY (bao cao cu con trong out/ khong duoc tinh)
# In "test-sh-check: a/b DAT"; thoat 1 neu co HONG.
set -uo pipefail
REAL="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dat=0; hong=0
ok()  { echo "DAT  $1"; dat=$((dat + 1)); }
bad() { echo "HONG $1"; hong=$((hong + 1)); }

T=$(mktemp -d "${TMPDIR:-/tmp}/vnu-test-sh.XXXXXX"); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/scripts" "$T/tests/lib" "$T/tests/static" "$T/tests/repo" "$T/tests/api" "$T/tests/e2e-ui/out" "$T/frontend/tests" "$T/backend-go" "$T/contracts-v2" "$T/db"
cp "$REAL/scripts/test.sh" "$REAL/scripts/lib.sh" "$T/scripts/"
cp "$REAL/tests/lib/impact.sh" "$REAL/tests/lib/gojson.mjs" "$T/tests/lib/"; cp "$REAL/tests/impact.map" "$T/tests/"
ln -s "$REAL/tests/node_modules" "$T/tests/node_modules"
# bo gia (unit TS chay bang tsx): khong dem duoc / dem duoc / can mang
printf 'console.log("khong in so ca");\n' >"$T/frontend/tests/zz-nocount-check.ts"
printf 'console.log("3/3 DAT");\n' >"$T/frontend/tests/zz-counted-check.ts"
printf '// NEEDS: network\nconsole.log("1/1 DAT");\n' >"$T/frontend/tests/zz-net-check.ts"
# api gia (chi de LIET KE): offline + strict-fake
printf '// PROFILE: offline\n' >"$T/tests/api/zz-a.mjs"; printf '// PROFILE: offline\n' >"$T/tests/api/zz-b.mjs"; printf '// PROFILE: strict-fake\n' >"$T/tests/api/zz-c.mjs"
# e2e gia: chi pha "7" chay (ghi 2 ca DAT); bao cao cu cua pha "9" (3 ca) con trong out/ tu truoc
cat >"$T/tests/e2e-ui/run.sh" <<'RUN'
#!/usr/bin/env bash
cd "$(dirname "$0")" && printf '{"cases":[\n{"ok": true},\n{"ok": true}\n]}\n' >out/report-phase7.json
RUN
chmod +x "$T/tests/e2e-ui/run.sh"
printf '{"cases":[\n{"ok": true},\n{"ok": true},\n{"ok": false}\n]}\n' >"$T/tests/e2e-ui/out/report-phase9.json"; touch -d '2 days ago' "$T/tests/e2e-ui/out/report-phase9.json"
# t [BIEN=gia-tri ...] <doi so test.sh...>: chay test.sh cua cay gia, XOA cac bien moi truong cua lan chay ngoai truoc, roi dat bien rieng cua ca
t() {
	local ev=()
	while [[ "${1:-}" == [A-Z_]*=* ]]; do ev+=("$1"); shift; done
	env -u STRICT_COUNT -u FAIL_ON_SKIP -u SKIP_LIVE_CHAIN -u GITHUB_ACTIONS -u TEST_REPORT_DIR -u TEST_SUITES_FILE "${ev[@]+"${ev[@]}"}" bash "$T/scripts/test.sh" "$@"
}

# --- V4 ---
out=$(t --only unit/zz-nocount-check,unit/zz-counted-check 2>&1); rc=$?
{ [ $rc = 0 ] && grep -q "CẢNH BÁO: unit/zz-nocount-check thoát 0 nhưng không đếm được" <<<"$out" && grep -qE "zz-nocount-check +ĐẠT +KHÔNG ĐẾM ĐƯỢC" <<<"$out" \
	&& grep -qE "zz-counted-check +ĐẠT +~3/3" <<<"$out" && ! grep -q "CẢNH BÁO: unit/zz-counted" <<<"$out"; } \
	&& ok "V4: bộ unit thoát 0 không đếm được ca -> cột KHÔNG ĐẾM ĐƯỢC + cảnh báo, bộ có số ca thì không bị cảnh báo, vẫn thoát 0" || bad "V4 (mặc định) sai rc=$rc: $(grep -E 'zz-|CẢNH' <<<"$out" | tr '\n' '|')"
out=$(t STRICT_COUNT=1 --only unit/zz-nocount-check 2>&1); rc=$?
{ [ $rc != 0 ] && grep -q "STRICT_COUNT=1 coi bộ không đếm được ca là đỏ" <<<"$out" && tail -1 <<<"$out" | grep -q "^THẤT BẠI: unit/zz-nocount-check"; } \
	&& ok "V4: STRICT_COUNT=1 -> bộ không đếm được ca là ĐỎ (THẤT BẠI: unit/zz-nocount-check, thoát $rc)" || bad "V4 (STRICT_COUNT=1) sai rc=$rc: $(tail -2 <<<"$out" | tr '\n' '|')"
out=$(t STRICT_COUNT=1 --only unit/zz-counted-check 2>&1); rc=$?
{ [ $rc = 0 ] && tail -1 <<<"$out" | grep -q "^TẤT CẢ ĐẠT"; } && ok "V4: STRICT_COUNT=1 không làm đỏ bộ đếm được ca" || bad "V4: STRICT_COUNT=1 làm đỏ bộ có số ca (rc=$rc)"

# --- V5 ---
out=$(t SKIP_LIVE_CHAIN=1 --only unit/zz-net-check,unit/zz-counted-check 2>&1); rc=$?
{ [ $rc = 0 ] && tail -1 <<<"$out" | grep -qF "TẤT CẢ ĐẠT (BỎ 1 bộ: unit/zz-net-check: cần mạng/fullnode thật, SKIP_LIVE_CHAIN=1)"; } \
	&& ok "V5: dòng cuối liệt kê bộ BỎ kèm lý do, không làm đỏ" || bad "V5: dòng cuối sai (rc=$rc): $(tail -1 <<<"$out")"
out=$(t GITHUB_ACTIONS=true SKIP_LIVE_CHAIN=1 --only unit/zz-net-check 2>&1)
grep -q "^::warning::bộ BỎ unit/zz-net-check: cần mạng" <<<"$out" && ok "V5: trên CI in ::warning:: cho mỗi bộ BỎ" || bad "V5: thiếu ::warning:: ($(grep -c warning <<<"$out") dòng)"
out=$(t --only unit/zz-counted-check 2>&1); tail -1 <<<"$out" | grep -qx "TẤT CẢ ĐẠT" && ok "V5: không bộ nào BỎ -> dòng cuối đúng 'TẤT CẢ ĐẠT'" || bad "V5: dòng cuối không phải 'TẤT CẢ ĐẠT': $(tail -1 <<<"$out")"

# --- L1 ---
tier=$(t --only api --list --porcelain 2>&1 | cut -f1,2 | sort); all=$(t --tier api --list --porcelain 2>&1 | cut -f1,2 | sort)
old=$(t --only step:api --list --porcelain 2>&1 | cut -f1,2 | sort)
{ [ -n "$tier" ] && [ "$tier" = "$all" ] && [ "$(wc -l <<<"$tier")" = 3 ]; } && ok "L1: --only api = cả tầng api (3/3 bộ giả, cả profile strict-fake)" || bad "L1: --only api không bằng --tier api: '$(tr '\n' ' ' <<<"$tier")' vs '$(tr '\n' ' ' <<<"$all")'"
{ [ "$(wc -l <<<"$old")" = 2 ] && ! grep -q zz-c <<<"$old"; } && ok "L1: --only step:api = bước cũ (chỉ profile offline: 2/3 bộ)" || bad "L1: --only step:api sai: '$(tr '\n' ' ' <<<"$old")'"
t --only step:khong-co --list >/dev/null 2>&1; [ $? = 2 ] && ok "L1: step:<lạ> -> thoát 2" || bad "L1: step:<lạ> không thoát 2"

# --- L6 ---
out=$(t --only system/e2e-ui 2>&1); rc=$?
{ [ $rc = 0 ] && grep -qE "system +e2e-ui +ĐẠT +~2/2 " <<<"$out"; } && ok "L6: dem ca e2e chi tinh bao cao pha vua chay (2/2, bo qua report-phase9.json cu 3 ca)" || bad "L6: sai (rc=$rc): $(grep -E 'e2e-ui' <<<"$out" | tail -1)"

echo "test-sh-check: $dat/$((dat + hong)) DAT"
exit $([ "$hong" = 0 ] && echo 0 || echo 1)
