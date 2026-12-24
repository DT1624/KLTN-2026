#!/usr/bin/env bash
# Kiem tests/impact.map va hai noi dung no: scripts/ci-plan.sh (CI chon dot bien) va `scripts/test.sh --changed` (may chon bo).
# In DAT/HONG tung ca va dong cuoi "a/b DAT"; thoat 1 neu co HONG.
#   A. ci-plan.sh: anh xa tep doi -> nhom chay (cac ca cu giu nguyen: ket qua phai y het truoc khi doc tu impact.map)
#   B. moi vung NHAY CAM cho ra SENSITIVE; docs/* cho ra "none"; tep khong khop luat nao => UNMATCHED va --changed roi ve --quick
#   C. moi dich trong impact.map (ts:<bo>, api:<bo>, repo:<bo>, ...) la mot bo CO THAT (test.sh --list); dich la khong bi bat
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PLAN="$ROOT/scripts/ci-plan.sh"
TEST="$ROOT/scripts/test.sh"
MAP="$ROOT/tests/impact.map"
# shellcheck source=../lib/impact.sh
. "$ROOT/tests/lib/impact.sh"
impact_load "$MAP" || { echo "HONG impact.map khong doc duoc"; exit 1; }
hong=0; dat=0
ok()  { echo "DAT  $1"; dat=$((dat + 1)); }
bad() { echo "HONG $1"; hong=$((hong + 1)); }

# ca <tên> <FULL> <kỳ vọng: run,contracts,backend,frontend,ui> <tệp...>
ca() {
	local ten="$1" full="$2" kv="$3"
	shift 3
	local out got
	out=$(printf '%s' "$(printf '%s\n' "$@")" | FULL="$full" bash "$PLAN" 2>/dev/null)
	got=$(printf '%s\n' "$out" | grep -E '^(run|mut_contracts|mut_backend|mut_frontend|mut_ui)=' | sed -E 's/^[a-z_]+=//' | paste -sd, -)
	if [ "$got" = "$kv" ]; then ok "$ten"; else bad "$ten: nhận $got, cần $kv"; fi
}

# --- A. ci-plan.sh ---
# Thứ tự khoá: run,mut_contracts,mut_backend,mut_frontend,mut_ui
ca "chỉ backend-go" 0 "true,false,true,false,false" "vnu-trust/backend-go/x.go"
ca "chỉ docs" 0 "false,false,false,false,false" "vnu-trust/docs/API.md" "vnu-trust/eval/results/a.json" "vnu-trust/DECISION_LOG.md"
ca ".github -> tất cả" 0 "true,true,true,true,true" ".github/workflows/ci.yml"
ca "frontend/src" 0 "true,false,false,true,true" "vnu-trust/frontend/src/lib/verify.ts"
ca "contracts-v2" 0 "true,true,false,false,false" "vnu-trust/contracts-v2/sources/authority.move"
ca "tests/e2e-ui" 0 "true,false,false,false,true" "vnu-trust/tests/e2e-ui/run.sh"
ca "FULL=1" 1 "true,true,true,true,true"
ca "rỗng" 0 "false,false,false,false,false"
ca "ngoài vnu-trust" 0 "false,false,false,false,false" "KLTN_TranAnhDuong_22028334/chapters/c1.tex"
ca "package-lock tests -> tất cả" 0 "true,true,true,true,true" "vnu-trust/tests/package-lock.json"
ca "hỗn hợp docs + backend" 0 "true,false,true,false,false" "vnu-trust/docs/API.md" "vnu-trust/db/schema.sql"
# Tệp kiểm thử ở vị trí mới (sau tái cấu trúc) vẫn kéo đúng nhóm đột biến
ca "tests/api -> backend" 0 "true,false,true,false,false" "vnu-trust/tests/api/contract.mjs"
ca "tests/fakes -> backend + ui" 0 "true,false,true,false,true" "vnu-trust/tests/fakes/fake-chain-v3.mjs"
ca "frontend/tests/support -> frontend" 0 "true,false,false,true,false" "vnu-trust/frontend/tests/support/fake-idb.ts"
ca "tests/static chỉ chạy kiểm thử" 0 "true,false,false,false,false" "vnu-trust/tests/static/orphan-check.mjs"
ca "tệp lạ trong vnu-trust (không khớp) -> chỉ chạy kiểm thử, không đột biến" 0 "true,false,false,false,false" "vnu-trust/zz-khong-co-luat/x.bin"
ca "impact.map đổi -> chạy kiểm thử, không đột biến" 0 "true,false,false,false,false" "vnu-trust/tests/impact.map"

# mut_files / mut_all: đưa cho core.py --files / --all
mf() { printf '%s\n' "$@" | FULL=0 bash "$PLAN" 2>/dev/null | sed -n 's/^mut_files=//p'; }
[ "$(mf vnu-trust/frontend/src/lib/verify.ts vnu-trust/backend-go/internal/handlers/review.go vnu-trust/docs/API.md)" = "frontend/src/lib/verify.ts backend-go/internal/handlers/review.go" ] \
	&& ok "mut_files: chỉ tệp có luật mut:*, bỏ tiền tố vnu-trust/, bỏ docs" || bad "mut_files sai: $(mf vnu-trust/frontend/src/lib/verify.ts vnu-trust/backend-go/internal/handlers/review.go vnu-trust/docs/API.md)"
[ -z "$(mf KLTN_X/c.tex vnu-trust/docs/API.md)" ] && ok "mut_files rỗng khi không có tệp nào cần đột biến" || bad "mut_files đáng ra rỗng"
[ "$(printf '' | FULL=1 bash "$PLAN" 2>/dev/null | sed -n 's/^mut_all=//p')" = true ] && ok "FULL=1 -> mut_all=true" || bad "FULL=1 đáng ra mut_all=true"

# --- B. SENSITIVE / none / UNMATCHED ---
sens() { # sens <tệp> : phải có dòng SENSITIVE
	if impact_resolve "$1" | grep -qx SENSITIVE; then ok "nhạy cảm -> SENSITIVE: $1"; else bad "vùng nhạy cảm KHÔNG ra SENSITIVE: $1"; fi
}
for f in contracts-v2/sources/authority.move contracts-v2/sources/vc_anchor.move \
	backend-go/internal/auth/jwt.go backend-go/internal/chain/client.go backend-go/internal/merkle/merkle.go backend-go/internal/disclosure/disclosure.go \
	backend-go/internal/middleware/middleware.go \
	frontend/src/lib/verify.ts frontend/src/lib/merkle.ts frontend/src/lib/bcs.ts frontend/src/lib/vcCrypto.ts frontend/src/lib/selectiveDisclosure.ts \
	frontend/src/lib/dataIntegrity.ts frontend/src/lib/keyRotation.ts \
	db/schema.sql frontend/tests/fixtures/x.json tests/fixtures/v3-chain/world.json; do sens "$f"; done
none() { if [ "$(impact_resolve "$1")" = none ]; then ok "tài liệu -> none: $1"; else bad "không ra none: $1 (là $(impact_resolve "$1" | tr '\n' ' '))"; fi; }
for f in docs/API.md docs/sub/x.md docs/KE-HOACH-KIEM-THU-TANG.md eval/results/2026-12-04/PROGRESS.md DECISION_LOG.md; do none "$f"; done
unm() { if [ "$(impact_resolve "$1")" = UNMATCHED ]; then ok "không khớp luật -> UNMATCHED: $1"; else bad "đáng ra UNMATCHED: $1 (là $(impact_resolve "$1" | tr '\n' ' '))"; fi; }
unm zz-khong-co-luat/x.bin; unm tai-lieu-la.bin

# test.sh --changed: docs -> không chạy gì; không khớp -> đúng tập --quick; vùng nhạy cảm -> thêm cả nhóm + abi
listing() { env CHANGED_FILES="$1" bash "$TEST" --changed --list --porcelain 2>/dev/null | cut -f1,2 | sort; }
quick=$(bash "$TEST" --quick --list --porcelain 2>/dev/null | cut -f1,2 | sort)
[ -n "$quick" ] && ok "--quick liệt kê được bộ ($(wc -l <<<"$quick") bộ)" || bad "--quick không liệt kê được bộ"
[ -z "$(listing docs/API.md)" ] && ok "--changed: chỉ đổi docs -> không chạy bộ nào" || bad "--changed: docs đáng ra không chạy gì: $(listing docs/API.md | tr '\n' ' ')"
[ "$(listing zz-khong-co-luat/x.bin)" = "$quick" ] && ok "--changed: tệp không khớp luật nào -> rơi về đúng tập --quick" || bad "--changed: tệp lạ phải = --quick"
v=$(listing frontend/src/lib/verify.ts)
{ grep -q "^unit	verify-check$" <<<"$v" && grep -q "^static	abi-check$" <<<"$v" && grep -q "^unit	vault-check$" <<<"$v"; } \
	&& ok "--changed: verify.ts (nhạy cảm) -> verify-check + cả nhóm TS (vault-check) + abi-check" || bad "--changed: verify.ts thiếu nhóm/abi: $(tr '\n' ' ' <<<"$v")"
g=$(listing backend-go/internal/handlers/inbox.go)
{ grep -q "^unit	go-test$" <<<"$g" && grep -q "^api	inbox$" <<<"$g" && ! grep -q "^api	contract$" <<<"$g"; } \
	&& ok "--changed: handlers/inbox.go -> go-test + api/inbox (không kéo cả api)" || bad "--changed: inbox.go chọn sai: $(tr '\n' ' ' <<<"$g")"

# --- B2. sửa theo rà soát 147.4 (mỗi ca đỏ trước khi sửa) ---
# V1: luật "->" chỉ có đích tsc KHÔNG được che luật mặc định "=>" (vcid.ts từng chỉ ra tsc, không ra unit TS)
r=$(impact_resolve frontend/src/lib/vcid.ts)
{ grep -qx tsc <<<"$r" && grep -qx ts <<<"$r"; } && ok "V1: frontend/src/lib/vcid.ts -> tsc + ts (luật => vẫn áp)" || bad "V1: vcid.ts phải ra tsc và ts, nhận: $(tr '\n' ' ' <<<"$r")"
v=$(listing frontend/src/lib/vcid.ts)
{ grep -q "^static	tsc$" <<<"$v" && grep -q "^unit	verify-check$" <<<"$v"; } && ok "V1: --changed vcid.ts -> static/tsc + unit TS" || bad "V1: --changed vcid.ts thiếu tsc/unit TS: $(tr '\n' ' ' <<<"$v")"
ca "V1: ci-plan vcid.ts -> chạy + đột biến frontend/ui" 0 "true,false,false,true,true" "vnu-trust/frontend/src/lib/vcid.ts"
# V2/V3: lược đồ kéo cả Go; thư viện test kéo static + api; hai tệp nguồn của kế hoạch kéo ci-plan-check
has_t() { local r; r=$(impact_resolve "$1"); grep -qx "$2" <<<"$r"; }   # không dùng ống + grep -q: pipefail + SIGPIPE cho kết quả ngẫu nhiên
has_t db/schema.sql go && ok "V2: db/schema.sql -> go" || bad "V2: db/schema.sql thiếu đích go"
{ has_t tests/lib/envelope.mjs static && has_t tests/lib/envelope.mjs api; } && ok "V3: tests/lib/* -> static + api" || bad "V3: tests/lib/* thiếu static/api"
has_t tests/lib/impact.sh repo:ci-plan-check && ok "V3: tests/lib/impact.sh -> repo:ci-plan-check" || bad "V3: tests/lib/impact.sh thiếu repo:ci-plan-check"
has_t tests/e2e-ui/phases.tsv repo:ci-plan-check && ok "V3: tests/e2e-ui/phases.tsv -> repo:ci-plan-check" || bad "V3: phases.tsv thiếu repo:ci-plan-check"
for f in KLTN_TranAnhDuong_22028334/chapters/c1.tex KLTN_TranAnhDuong_22028334/build/main.pdf x/y.tex x/y.pdf; do none "$f"; done
has_t docker-compose.yml repo && ok "V3: docker-compose.yml -> repo" || bad "V3: docker-compose.yml thiếu repo"
has_t deploy/render.yaml repo && ok "V3: deploy/* -> repo" || bad "V3: deploy/* thiếu repo"

# V9: bộ máy đột biến đổi tên archive/ -> engine/: sửa nó phải chạy lại mọi đột biến; thư mục cũ không còn
ca "V9: tests/mutation/engine/* -> mọi đột biến" 0 "true,true,true,true,true" "vnu-trust/tests/mutation/engine/backend.py"
[ ! -e "$ROOT/tests/mutation/archive" ] && [ -d "$ROOT/tests/mutation/engine" ] && ok "V9: tests/mutation/engine/ có, archive/ không còn" || bad "V9: archive/ còn hoặc engine/ thiếu"
! grep -rIl "mutation/archive" "$ROOT/tests" "$ROOT/scripts" "$ROOT/Makefile" "$ROOT/../.github" 2>/dev/null | grep -v "ci-plan-check.sh" | grep -q . && ok "V9: không còn tham chiếu mutation/archive trong tests, scripts, Makefile, .github" || bad "V9: còn tham chiếu mutation/archive: $(grep -rIl 'mutation/archive' "$ROOT/tests" "$ROOT/scripts" "$ROOT/Makefile" "$ROOT/../.github" 2>/dev/null | grep -v ci-plan-check.sh | tr '\n' ' ')"

# N1: tệp CHƯA THEO DÕI trong vnu-trust (không dùng CHANGED_FILES, đi qua git thật) phải thành bộ được chọn
tmp_api="$ROOT/tests/api/zz-ci-plan-tmp.mjs"
printf '// PROFILE: offline\n' >"$tmp_api"
trap 'rm -f "$tmp_api"' EXIT
n1=$(bash "$TEST" --changed --list 2>&1)
# Lỗi cũ: git ls-files --full-name rồi thêm tiền tố vnu-trust/ lần nữa => "vnu-trust/vnu-trust/tests/api/…" => "không khớp luật nào".
# (Cây làm việc thật có thể đã kéo cả nhóm api bởi tệp khác, nên bắt dấu hiệu của lỗi chứ không chỉ bắt "có bộ api".)
{ grep -q "api  *zz-ci-plan-tmp " <<<"$n1" && ! grep -q "zz-ci-plan-tmp.mjs: không khớp" <<<"$n1"; } \
	&& ok "N1: tệp api chưa theo dõi -> --changed nhận đúng đường dẫn (không nhân đôi tiền tố vnu-trust/)" || bad "N1: tệp api chưa theo dõi bị đọc sai đường dẫn: $(grep zz- <<<"$n1" | tr '\n' '|')"
rm -f "$tmp_api"; trap - EXIT

# N2: không có gì để chạy => nói thẳng, KHÔNG in TẤT CẢ ĐẠT, thoát 0; mọi lượt --changed nêu mốc so sánh
n2=$(CHANGED_FILES=docs/API.md bash "$TEST" --changed 2>&1); rc=$?
{ [ $rc = 0 ] && grep -q "^KHÔNG CÓ GÌ ĐỂ CHẠY (so với " <<<"$n2" && ! grep -q "TẤT CẢ ĐẠT" <<<"$n2"; } \
	&& ok "N2: --changed không có gì để chạy -> KHÔNG CÓ GÌ ĐỂ CHẠY, không TẤT CẢ ĐẠT, thoát 0" || bad "N2: sai ($rc): $(tail -3 <<<"$n2" | tr '\n' '|')"
n2b=$(CHANGED_FILES=frontend/src/lib/vcid.ts bash "$TEST" --changed --list 2>&1)
grep -q "so với: " <<<"$n2b" && ok "N2: --changed --list in mốc so sánh" || bad "N2: --changed không in mốc so sánh"

# --- B3. 151.2b: tệp A1 và gpaProof kéo đúng bộ (impact_resolve, không chỉ "có luật nào đó") ---
{ has_t backend-go/internal/handlers/chainwatch.go api:chain-watch && has_t backend-go/internal/handlers/chainwatch.go api:contract; } \
	&& ok "A1: handlers/chainwatch.go -> api:chain-watch + api:contract" || bad "A1: chainwatch.go thiếu đích: $(impact_resolve backend-go/internal/handlers/chainwatch.go | tr '\n' ' ')"
has_t frontend/src/lib/gpaProof.ts ts:verify-check && ok "gpaProof.ts -> ts:verify-check" || bad "gpaProof.ts thiếu ts:verify-check: $(impact_resolve frontend/src/lib/gpaProof.ts | tr '\n' ' ')"

# --- C. mọi đích trong impact.map có thật ---
all=$(bash "$TEST" --list --porcelain --all 2>/dev/null)
has() { cut -f1,2 <<<"$all" | grep -qx "$1	$2"; }
bad_t=0
for i in "${!IMPACT_TARGETS[@]}"; do
	IFS=',' read -ra ts <<<"${IMPACT_TARGETS[$i]}"
	for t in "${ts[@]}"; do
		case "$t" in
			none|quick|move|go|abi|tsc|static|ts|api|chain|repo|system) ;;
			mut:contracts|mut:backend|mut:frontend|mut:ui|mut:all) ;;
			ts:*)       has unit "${t#ts:}" || { bad "impact.map '${IMPACT_GLOBS[$i]}': đích $t không có bộ unit/${t#ts:}"; bad_t=1; } ;;
			api:*|chain:*) has api "${t#*:}" || { bad "impact.map '${IMPACT_GLOBS[$i]}': đích $t không có bộ api/${t#*:}"; bad_t=1; } ;;
			repo:*)     { has repo "${t#repo:}" || has static "${t#repo:}"; } || { bad "impact.map '${IMPACT_GLOBS[$i]}': đích $t không có bộ repo/${t#repo:}"; bad_t=1; } ;;
			system:*)   grep -qE "^${t#system:}	" "$ROOT/tests/e2e-ui/phases.tsv" || { bad "impact.map '${IMPACT_GLOBS[$i]}': đích $t không có pha trong phases.tsv"; bad_t=1; } ;;
			*)          bad "impact.map '${IMPACT_GLOBS[$i]}': đích lạ '$t'"; bad_t=1 ;;
		esac
	done
done
[ $bad_t = 0 ] && ok "mọi đích trong impact.map (${#IMPACT_TARGETS[@]} dòng luật) đều là bộ/pha/nhóm có thật"

echo "ci-plan-check: $dat/$((dat + hong)) DAT"
exit $([ "$hong" = 0 ] && echo 0 || echo 1)
