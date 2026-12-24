#!/usr/bin/env bash
# Lập kế hoạch CI định kỳ: từ danh sách tệp đổi (stdin, mỗi dòng một đường dẫn tương đối gốc repo)
# quyết định chạy kiểm thử thường và job đột biến của nhóm mã nào.
# Luật nằm ở MỘT nơi: tests/impact.map (dùng chung với `test.sh --changed`); các đích `mut:<nhóm>` quyết định đột biến.
# Vào : stdin = tệp đổi; FULL=1 = chạy tất cả; IMPACT_MAP=<tệp> để thử bản map khác.
# Ra  : stdout = dòng key=value:
#         run, mut_contracts, mut_backend, mut_frontend, mut_ui   (khoá cũ, GIỮ để tương thích; workflow hiện không đọc mut_*)
#         mut_all=true|false   FULL=1 ⇒ chạy mọi mục:  tests/mutation/core.py --all
#         mut_files=<tệp ...>  tệp đổi (đường dẫn tính từ vnu-trust/, cách nhau dấu cách) có luật mut:*;
#                              đưa nguyên cho:  tests/mutation/core.py --files "$mut_files"  (core.py tự chọn mục, rỗng ⇒ "không có mục nào")
#       Không khoá nào bị bỏ. stderr = bảng lý do (nhóm <- tệp đầu tiên khớp).
# Không dùng git để test được độc lập.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FULL="${FULL:-0}"
MAP="${IMPACT_MAP:-$HERE/../tests/impact.map}"
# shellcheck source=../tests/lib/impact.sh
. "$HERE/../tests/lib/impact.sh"
impact_load "$MAP"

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
mut_files=""

while IFS= read -r f || [ -n "$f" ]; do
	[ -n "$f" ] || continue
	# Chỉ tính tệp trong vnu-trust/ và .github/; tệp ngoài (khoá luận...) bỏ qua.
	case "$f" in
		vnu-trust/*) rel="${f#vnu-trust/}" ;;
		.github/*) rel="$f" ;;
		*) continue ;;
	esac
	res=$(impact_resolve "$rel")
	targets=$(grep -vxE 'SENSITIVE' <<<"$res" || true)
	if grep -qx UNMATCHED <<<"$targets"; then
		# Tệp trong vnu-trust/ mà không luật nào khớp: chạy kiểm thử thường (--quick), không đột biến.
		run=true
		[ -n "$w_run" ] || w_run="$f"
		continue
	fi
	if [ -n "$targets" ] && [ "$targets" != none ]; then
		run=true
		[ -n "$w_run" ] || w_run="$f"
	fi
	grep -qE '^mut:' <<<"$targets" && mut_files="${mut_files:+$mut_files }$rel"
	grep -qxE 'mut:(contracts|all)' <<<"$targets" && { mut_contracts=true; [ -n "$w_contracts" ] || w_contracts="$f"; }
	grep -qxE 'mut:(backend|all)' <<<"$targets" && { mut_backend=true; [ -n "$w_backend" ] || w_backend="$f"; }
	grep -qxE 'mut:(frontend|all)' <<<"$targets" && { mut_frontend=true; [ -n "$w_frontend" ] || w_frontend="$f"; }
	grep -qxE 'mut:(ui|all)' <<<"$targets" && { mut_ui=true; [ -n "$w_ui" ] || w_ui="$f"; }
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
echo "mut_all=$([ "$FULL" = 1 ] && echo true || echo false)"
echo "mut_files=$mut_files"
