#!/usr/bin/env bash
# Lập kế hoạch CI định kỳ: từ danh sách tệp đổi (stdin, mỗi dòng một đường dẫn tương đối gốc repo)
# quyết định chạy kiểm thử thường và job đột biến của nhóm mã nào.
# Vào : stdin = tệp đổi; FULL=1 = chạy tất cả.
# Ra  : stdout = dòng key=value (run, mut_contracts, mut_backend, mut_frontend, mut_ui);
#       stderr = bảng lý do (nhóm <- tệp đầu tiên khớp).
# Không dùng git để test được độc lập.
set -euo pipefail

FULL="${FULL:-0}"

RE_TATCA='^\.github/|^vnu-trust/tests/package(-lock)?\.json|^vnu-trust/frontend/package(-lock)?\.json|^vnu-trust/tests/mutation/_guard\.py'
RE_CONTRACTS='^vnu-trust/contracts-v2/|^vnu-trust/tests/mutation/contracts\.py'
RE_BACKEND='^vnu-trust/backend-go/|^vnu-trust/db/schema\.sql|^vnu-trust/tests/(api|lib)/|^vnu-trust/chain\.env|^vnu-trust/tests/mutation/backend\.py'
RE_FRONTEND='^vnu-trust/frontend/(src|tests)/|^vnu-trust/tests/mutation/(frontend|ipfs_isolation)\.py'
RE_UI='^vnu-trust/frontend/src/|^vnu-trust/tests/e2e-ui/|^vnu-trust/tests/mutation/ui\.py'
# Không ảnh hưởng kiểm thử; tệp ngoài vnu-trust/ và .github/ cũng không tính.
RE_BOQUA='^vnu-trust/(docs|eval)/|\.md$|^vnu-trust/DECISION_LOG'
RE_TRONG='^vnu-trust/|^\.github/'

run=false
mut_contracts=false
mut_backend=false
mut_frontend=false
mut_ui=false
w_run=""
w_contracts=""
w_backend=""
w_frontend=""
w_ui=""

khop() { printf '%s\n' "$2" | grep -Eq "$1"; }

while IFS= read -r f || [ -n "$f" ]; do
	[ -n "$f" ] || continue
	if khop "$RE_TATCA" "$f"; then
		run=true
		mut_contracts=true
		mut_backend=true
		mut_frontend=true
		mut_ui=true
		[ -n "$w_run" ] || w_run="$f"
		[ -n "$w_contracts" ] || w_contracts="$f"
		[ -n "$w_backend" ] || w_backend="$f"
		[ -n "$w_frontend" ] || w_frontend="$f"
		[ -n "$w_ui" ] || w_ui="$f"
		continue
	fi
	if khop "$RE_TRONG" "$f" && ! khop "$RE_BOQUA" "$f"; then
		run=true
		[ -n "$w_run" ] || w_run="$f"
	fi
	if khop "$RE_CONTRACTS" "$f"; then
		mut_contracts=true
		[ -n "$w_contracts" ] || w_contracts="$f"
	fi
	if khop "$RE_BACKEND" "$f"; then
		mut_backend=true
		[ -n "$w_backend" ] || w_backend="$f"
	fi
	if khop "$RE_FRONTEND" "$f"; then
		mut_frontend=true
		[ -n "$w_frontend" ] || w_frontend="$f"
	fi
	if khop "$RE_UI" "$f"; then
		mut_ui=true
		[ -n "$w_ui" ] || w_ui="$f"
	fi
done

if [ "$FULL" = 1 ]; then
	run=true
	mut_contracts=true
	mut_backend=true
	mut_frontend=true
	mut_ui=true
	w_run="FULL=1"
	w_contracts="FULL=1"
	w_backend="FULL=1"
	w_frontend="FULL=1"
	w_ui="FULL=1"
fi

{
	echo "| nhóm | chạy | lý do (tệp đầu tiên khớp) |"
	echo "|---|---|---|"
	echo "| kiem-thu | $run | ${w_run:--} |"
	echo "| mut_contracts | $mut_contracts | ${w_contracts:--} |"
	echo "| mut_backend | $mut_backend | ${w_backend:--} |"
	echo "| mut_frontend | $mut_frontend | ${w_frontend:--} |"
	echo "| mut_ui | $mut_ui | ${w_ui:--} |"
} >&2

echo "run=$run"
echo "mut_contracts=$mut_contracts"
echo "mut_backend=$mut_backend"
echo "mut_frontend=$mut_frontend"
echo "mut_ui=$mut_ui"
