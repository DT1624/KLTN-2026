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
	got=$(printf '%s\n' "$out" | sed -E 's/^[a-z_]+=//' | paste -sd, -)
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
