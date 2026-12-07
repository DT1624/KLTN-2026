#!/usr/bin/env bash
# Kiểm scripts/ci-plan.sh: ánh xạ tệp đổi -> nhóm chạy. In DAT/HONG từng ca, thoát 1 nếu có HONG.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PLAN="$ROOT/scripts/ci-plan.sh"
hong=0

# ca <tên> <FULL> <kỳ vọng: run,contracts,backend,frontend,ui> <tệp...>
ca() {
	local ten="$1" full="$2" kv="$3"
	shift 3
	local out got
	out=$(printf '%s' "$(printf '%s\n' "$@")" | FULL="$full" bash "$PLAN" 2>/dev/null)
	got=$(printf '%s\n' "$out" | sed -E 's/^[a-z_]+=//' | paste -sd, -)
	if [ "$got" = "$kv" ]; then
		echo "DAT  $ten"
	else
		echo "HONG $ten: nhận $got, cần $kv"
		hong=1
	fi
}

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

exit "$hong"
