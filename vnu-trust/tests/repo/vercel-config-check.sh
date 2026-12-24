#!/usr/bin/env bash
# Cau hinh deploy Vercel (deploy/vercel/vercel.json): deploy CHI qua hook sau khi CI xanh. Phai tat tu deploy theo commit
# ("git": {"deploymentEnabled": false}) va KHONG duoc co "github": {"enabled": false} (co cu do chan luon ca deploy hook theo tai lieu Vercel).
# Truoc day la buoc inline o .github/workflows/_kiem-thu.yml.
#   A. cay that: deploy/vercel/vercel.json dat ca hai dieu kien
#   A2. CSP connect-src co https://api.testnet.aptoslabs.com (fullnode Aptos testnet; thieu => trinh duyet chan moi giao dich/doc chuoi tren production)
#   A3. CSP connect-src DUNG BANG danh sach cho phep (co nut phu Alchemy de doi chieu hai nguon; khong them nguon hay ky tu dai dien moi)
#   A4. khong khoa API that nao (Alchemy, Aptos Build) trong ma nguon git theo doi hoac se duoc them (khong tinh tep bi .gitignore)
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

# kiemcsp <tep json>: thoat 0 neu CSP (Content-Security-Policy) co connect-src chua dung host fullnode Aptos testnet
kiemcsp() {
	python3 - "$1" <<'PY'
import json, sys, re
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"khong doc duoc JSON: {e}"); sys.exit(2)
csp = [h.get("value", "") for r in d.get("headers", []) for h in r.get("headers", []) if h.get("key", "").lower() == "content-security-policy"]
if not csp:
    print("khong co header Content-Security-Policy"); sys.exit(1)
ok = all(re.search(r"connect-src[^;]*(?<![\w.])https://api\.testnet\.aptoslabs\.com(?![\w.])", c) for c in csp)
if not ok:
    print("connect-src thieu https://api.testnet.aptoslabs.com"); sys.exit(1)
PY
}

# kiemds <tep json>: connect-src cua moi CSP dung bang danh sach cho phep
kiemds() {
	python3 - "$1" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
want = {"'self'", "https://*.onrender.com", "https://api.testnet.aptoslabs.com", "https://aptos-testnet.g.alchemy.com"}
csp = [h.get("value", "") for r in d.get("headers", []) for h in r.get("headers", []) if h.get("key", "").lower() == "content-security-policy"]
if not csp:
    print("khong co header Content-Security-Policy"); sys.exit(1)
for c in csp:
    ds = [x.split() for x in c.split(";") if x.split()[:1] == ["connect-src"]]
    if len(ds) != 1:
        print(f"can dung mot chi thi connect-src, co {len(ds)}"); sys.exit(1)
    got = set(ds[0][1:])
    if got != want:
        print(f"connect-src sai: thua={sorted(got - want)} thieu={sorted(want - got)}"); sys.exit(1)
PY
}

# kiemkhoa (danh sach duong dan tren stdin, phan cach NUL): in tep:dong co khoa API that (khong in khoa); thoat 1 neu co
kiemkhoa() {
	python3 -c '
import re, sys
P = [re.compile(rb"g\.alchemy\.com/(?:aptos-testnet/)?v[12]/([A-Za-z0-9_-]{16,})"), re.compile(rb"\b(aptoslabs_[A-Za-z0-9]{8,}_[A-Za-z0-9]{8,})"),
     re.compile(rb"\b(AG-[A-Z0-9]{24,})\b")]
GIA = re.compile(rb"(?i)gia|fake|example|your|khoa|xxxx|placeholder")
bad = 0
for f in sys.stdin.buffer.read().split(b"\0"):
    if not f: continue
    try: data = open(f, "rb").read()
    except OSError: continue
    for p in P:
        for m in p.finditer(data):
            if not GIA.search(m.group(1)):
                bad = 1
                print(f.decode(errors="replace") + ":" + str(data[:m.start()].count(b"\n") + 1) + " co khoa API that")
sys.exit(bad)
'
}

out=$(kiemds "${VERCEL_JSON:-$ROOT/deploy/vercel/vercel.json}"); rc=$?
[ $rc = 0 ] && ok "vercel.json: connect-src dung danh sach cho phep (co aptos-testnet.g.alchemy.com, khong dai dien moi)" || bad "vercel.json connect-src sai (rc=$rc): $out"

TOP=$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null || echo "$ROOT")
n=$(cd "$TOP" && git ls-files -co --exclude-standard | wc -l)
out=$(cd "$TOP" && git ls-files -co --exclude-standard -z | kiemkhoa); rc=$?
{ [ $rc = 0 ] && [ "$n" -gt 100 ]; } && ok "khong co khoa API that trong $n tep nguon (git theo doi hoac chua theo doi)" || bad "khoa API trong ma nguon (rc=$rc, $n tep): $out"

out=$(kiemcsp "${VERCEL_JSON:-$ROOT/deploy/vercel/vercel.json}"); rc=$?
[ $rc = 0 ] && ok "vercel.json: CSP connect-src co https://api.testnet.aptoslabs.com" || bad "vercel.json CSP sai (rc=$rc): $out"

out=$(kiem "${VERCEL_JSON:-$ROOT/deploy/vercel/vercel.json}"); rc=$?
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

CSPOK='{"headers":[{"source":"/(.*)","headers":[{"key":"Content-Security-Policy","value":"default-src '"'"'self'"'"'; connect-src '"'"'self'"'"' https://*.onrender.com https://api.testnet.aptoslabs.com; frame-ancestors '"'"'none'"'"'"}]}]}'
echo "$CSPOK" >"$T/cspok.json";                                                  kiemcsp "$T/cspok.json" >/dev/null; [ $? = 0 ] && ok "CSP gia co host Aptos -> dat" || bad "CSP gia dung bi bao sai"
echo "${CSPOK//https:\/\/api.testnet.aptoslabs.com/}" >"$T/cspno.json";         out=$(kiemcsp "$T/cspno.json"); rc=$?
{ [ $rc = 1 ] && grep -q "aptoslabs" <<<"$out"; } && ok "CSP bo host api.testnet.aptoslabs.com -> bi bat" || bad "CSP thieu host Aptos KHONG bi bat (rc=$rc: $out)"
echo "${CSPOK//https:\/\/api.testnet.aptoslabs.com/https://api.testnet.aptoslabs.com.evil.example}" >"$T/cspevil.json"; out=$(kiemcsp "$T/cspevil.json"); rc=$?
{ [ $rc = 1 ] && grep -q "aptoslabs" <<<"$out"; } && ok "CSP host giong chi la tien to (…aptoslabs.com.evil.example) -> bi bat" || bad "CSP host gia mao tien to KHONG bi bat (rc=$rc: $out)"
echo '{"headers":[]}' >"$T/nocsp.json";                                          out=$(kiemcsp "$T/nocsp.json"); rc=$?
{ [ $rc = 1 ] && grep -q "Content-Security-Policy" <<<"$out"; } && ok "khong co CSP -> bi bat" || bad "khong co CSP KHONG bi bat (rc=$rc)"

REAL_JSON=$ROOT/deploy/vercel/vercel.json
sed 's#https://aptos-testnet.g.alchemy.com#https://*.g.alchemy.com#' "$REAL_JSON" >"$T/wild.json"; out=$(kiemds "$T/wild.json"); rc=$?
{ [ $rc = 1 ] && grep -qF '*.g.alchemy.com' <<<"$out"; } && ok "connect-src doi Alchemy thanh dai dien *.g.alchemy.com -> bi bat" || bad "dai dien moi KHONG bi bat (rc=$rc: $out)"
sed 's# https://aptos-testnet.g.alchemy.com##' "$REAL_JSON" >"$T/noal.json"; out=$(kiemds "$T/noal.json"); rc=$?
{ [ $rc = 1 ] && grep -q "thieu=\['https://aptos-testnet.g.alchemy.com'\]" <<<"$out"; } && ok "connect-src thieu Alchemy -> bi bat" || bad "thieu Alchemy KHONG bi bat (rc=$rc: $out)"
# khoa thu GHEP luc chay (chuoi trong tep nay khong khop mau vi tep nay cung nam trong pham vi quet)
printf 'VITE_CHAIN_FULLNODES=https://aptos-testnet.g.alchemy.com/v2/%s\n' "Zq7Wm2Rt9Lp4Xc6Vb1Nd8H" >"$T/lo.env"; out=$(printf '%s\0' "$T/lo.env" | kiemkhoa); rc=$?
{ [ $rc = 1 ] && grep -q "lo.env:1" <<<"$out" && ! grep -q "Zq7Wm2" <<<"$out"; } && ok "tep co khoa Alchemy dang that -> bi bat (khong in khoa)" || bad "khoa Alchemy KHONG bi bat (rc=$rc: $out)"
printf 'K=%s_%s_%s\n' aptoslabs Zq7Wm2Rt9Lp4 Xc6Vb1Nd8Hs >"$T/lo2.env"; printf '%s\0' "$T/lo2.env" | kiemkhoa >/dev/null; [ $? = 1 ] && ok "tep co khoa Aptos Build dang that -> bi bat" || bad "khoa Aptos KHONG bi bat"
printf 'U=https://aptos-testnet.g.alchemy.com/v2/%s\n' "KHOA_GIA_CHI_DE_KIEM_THU" >"$T/gia.env"; printf '%s\0' "$T/gia.env" | kiemkhoa >/dev/null; [ $? = 0 ] && ok "khoa gia (co chu GIA) khong bi bao" || bad "khoa gia bi bao nham"

echo "vercel-config-check: $dat/$((dat + hong)) DAT"
exit $([ "$hong" = 0 ] && echo 0 || echo 1)
