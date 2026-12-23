#!/usr/bin/env bash
# Hook pre-push do `scripts/test.sh --install-hooks` (make hooks) cai: tren kho git TAM (khong cham kho that, khong chay kiem thu that):
#   - cac commit sap day KHONG dung vnu-trust/ (chi khoa luan...) => exit 0, in ly do, KHONG goi test.sh
#   - co commit dung vnu-trust/ => goi test.sh --pre-push (test.sh gia ghi dau vet)
#   - nhanh moi (sha xa = 0): chi xet commit chua co tren remote; xoa nhanh xa: bo qua; SKIP_PREPUSH=1: bo qua
# Bien: HOOK_TESTSH=<test.sh> de thu mot ban test.sh khac (dung de chung minh ca do tren ban cu).
# In "prepush-hook-check: a/b DAT"; thoat 1 neu co HONG.
set -uo pipefail
REAL="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC=${HOOK_TESTSH:-$REAL/scripts/test.sh}
dat=0; hong=0
ok()  { echo "DAT  $1"; dat=$((dat + 1)); }
bad() { echo "HONG $1"; hong=$((hong + 1)); }
T=$(mktemp -d "${TMPDIR:-/tmp}/vnu-prepush.XXXXXX"); trap 'rm -rf "$T"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
G() { git -C "$T/work" -c user.name=t -c user.email=t@t "$@"; }

git init -q --bare "$T/remote.git"; git init -q -b main "$T/work"
mkdir -p "$T/work/vnu-trust/scripts" "$T/work/KLTN"
# test.sh gia: cho install-hooks dung ban that (qua HOOKS_DIR), con khi hook goi thi chi ghi dau vet
HOOKS_DIR="$T/hooks" bash "$SRC" --install-hooks >/dev/null 2>&1 || { bad "install-hooks that bai"; echo "prepush-hook-check: $dat/$((dat + hong)) DAT"; exit 1; }
cp "$T/hooks/pre-push" "$T/work/.git/hooks/pre-push"; chmod +x "$T/work/.git/hooks/pre-push"
printf '#!/usr/bin/env bash\necho "$*" >>"%s/ran"\n' "$T" >"$T/work/vnu-trust/scripts/test.sh"; chmod +x "$T/work/vnu-trust/scripts/test.sh"
echo a >"$T/work/vnu-trust/a.txt"; echo a >"$T/work/KLTN/a.tex"; G add -A; G commit -q -m base
G remote add origin "$T/remote.git"; G push -q origin main 2>/dev/null
BASE=$(G rev-parse HEAD); ZERO=0000000000000000000000000000000000000000

hook() { # hook <sha xa> <sha cuc bo> [bien=gia-tri...]: chay hook voi dong stdin cua git; ghi mau ra $T/out, ma ra $T/rc
	local r=$1 l=$2; shift 2; rm -f "$T/ran"
	( cd "$T/work" && printf 'refs/heads/main %s refs/heads/main %s\n' "$l" "$r" | env "$@" .git/hooks/pre-push origin "$T/remote.git" ) >"$T/out" 2>&1; echo $? >"$T/rc"
}
echo b >"$T/work/KLTN/b.tex"; G add -A; G commit -q -m "chi khoa luan"; DOC=$(G rev-parse HEAD)
hook "$BASE" "$DOC" X=1
{ [ "$(cat "$T/rc")" = 0 ] && [ ! -e "$T/ran" ] && grep -q "không commit nào sắp đẩy đụng vnu-trust" "$T/out"; } \
	&& ok "chỉ đổi ngoài vnu-trust/ -> exit 0, in lý do, KHÔNG gọi test.sh" || bad "commit ngoài vnu-trust vẫn chạy kiểm thử (rc=$(cat "$T/rc"), ran=$([ -e "$T/ran" ] && echo có || echo không))"
echo c >"$T/work/vnu-trust/c.txt"; G add -A; G commit -q -m "dung vnu-trust"; CODE=$(G rev-parse HEAD)
hook "$DOC" "$CODE" X=1
{ [ -e "$T/ran" ] && grep -qx -- "--pre-push" "$T/ran"; } && ok "commit đụng vnu-trust/ -> gọi test.sh --pre-push" || bad "commit đụng vnu-trust/ KHÔNG chạy test.sh --pre-push"
hook "$BASE" "$CODE" X=1
[ -e "$T/ran" ] && ok "khoảng gồm cả commit ngoài lẫn trong vnu-trust/ -> chạy" || bad "khoảng hỗn hợp bị bỏ qua"
# nhánh mới (sha xa = 0): chỉ xét commit chưa có trên remote
G push -q origin "$CODE:refs/heads/main" 2>/dev/null; G checkout -q -b nhanh-moi; echo d >"$T/work/KLTN/d.tex"; G add -A; G commit -q -m "nhanh moi chi khoa luan"; NEW=$(G rev-parse HEAD)
hook "$ZERO" "$NEW" X=1
{ [ "$(cat "$T/rc")" = 0 ] && [ ! -e "$T/ran" ] && grep -q "bỏ qua kiểm thử" "$T/out"; } && ok "nhánh mới chỉ có commit ngoài vnu-trust/ (sha xa 0) -> bỏ qua" || bad "nhánh mới chỉ khoa luan vẫn chạy kiểm thử"
hook "$ZERO" "$NEW" SKIP_PREPUSH=1; { [ "$(cat "$T/rc")" = 0 ] && [ ! -e "$T/ran" ]; } && ok "SKIP_PREPUSH=1 -> bỏ qua" || bad "SKIP_PREPUSH=1 không bỏ qua"
hook "$BASE" "$ZERO" X=1; { [ "$(cat "$T/rc")" = 0 ] && [ ! -e "$T/ran" ]; } && ok "xoá nhánh xa -> không chạy kiểm thử" || bad "xoá nhánh xa lại chạy kiểm thử"

echo "prepush-hook-check: $dat/$((dat + hong)) DAT"
exit $([ "$hong" = 0 ] && echo 0 || echo 1)
