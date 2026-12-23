#!/usr/bin/env bash
# Cau hinh deploy Vercel (deploy/vercel/vercel.json): deploy CHI qua hook sau khi CI xanh. Phai tat tu deploy theo commit
# ("git": {"deploymentEnabled": false}) va KHONG duoc co "github": {"enabled": false} (co cu do chan luon ca deploy hook theo tai lieu Vercel).
# Truoc day la buoc inline o .github/workflows/_kiem-thu.yml.
#   A. cay that: deploy/vercel/vercel.json dat ca hai dieu kien
#   B. tu kiem: cung ham kiem tren cac JSON gia: thieu git.deploymentEnabled=false => do; github.enabled=false => do; dung => dat; JSON hong => do
# In "vercel-config-check: a/b DAT"; thoat 1 neu co HONG.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dat=0; hong=0
ok()  { echo "DAT  $1"; dat=$((dat + 1)); }
bad() { echo "HONG $1"; hong=$((hong + 1)); }

# kiem <tep json>: in tung loi; thoat 0 neu dat
kiem() {
	python3 - "$1" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"khong doc duoc JSON: {e}"); sys.exit(2)
bad = []
if (d.get("git") or {}).get("deploymentEnabled") is not False:
    bad.append('thieu "git": {"deploymentEnabled": false} (Vercel se tu deploy moi commit, ke ca khi CI do)')
if (d.get("github") or {}).get("enabled") is False:
    bad.append('"github": {"enabled": false} chan ca VERCEL_DEPLOY_HOOK')
for b in bad:
    print(b)
sys.exit(1 if bad else 0)
PY
}

out=$(kiem "$ROOT/deploy/vercel/vercel.json"); rc=$?
[ $rc = 0 ] && ok "vercel.json: git.deploymentEnabled=false, khong tat github.enabled (chi deploy qua hook)" || bad "vercel.json sai (rc=$rc): $out"

T=$(mktemp -d "${TMPDIR:-/tmp}/vnu-vercel.XXXXXX"); trap 'rm -rf "$T"' EXIT
echo '{"git":{"deploymentEnabled":false}}' >"$T/ok.json";                       kiem "$T/ok.json" >/dev/null;  [ $? = 0 ] && ok "json gia dung -> dat" || bad "json gia dung bi bao sai"
echo '{"buildCommand":"x"}' >"$T/nogit.json";                                   out=$(kiem "$T/nogit.json");  rc=$?
{ [ $rc = 1 ] && grep -q "deploymentEnabled" <<<"$out"; } && ok "thieu git.deploymentEnabled -> bi bat" || bad "thieu git.deploymentEnabled KHONG bi bat (rc=$rc)"
echo '{"git":{"deploymentEnabled":true}}' >"$T/on.json";                        out=$(kiem "$T/on.json");     rc=$?
{ [ $rc = 1 ] && grep -q "deploymentEnabled" <<<"$out"; } && ok "git.deploymentEnabled=true -> bi bat" || bad "deploymentEnabled=true KHONG bi bat (rc=$rc)"
echo '{"git":{"deploymentEnabled":false},"github":{"enabled":false}}' >"$T/gh.json"; out=$(kiem "$T/gh.json"); rc=$?
{ [ $rc = 1 ] && grep -q "VERCEL_DEPLOY_HOOK" <<<"$out" && ! grep -q "deploymentEnabled" <<<"$out"; } && ok "github.enabled=false -> bi bat dung ly do (chan deploy hook)" || bad "github.enabled=false KHONG bi bat dung (rc=$rc: $out)"
echo '{ khong phai json' >"$T/hong.json";                                       kiem "$T/hong.json" >/dev/null; [ $? = 2 ] && ok "JSON hong -> bao loi (khong xanh gia)" || bad "JSON hong van duoc chap nhan"

echo "vercel-config-check: $dat/$((dat + hong)) DAT"
exit $([ "$hong" = 0 ] && echo 0 || echo 1)
