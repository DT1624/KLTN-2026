#!/usr/bin/env bash
# Dia chi hop dong nhat quan: chain.env la NGUON DUY NHAT cua CONTRACT_ADDRESS; deploy/render.yaml, backend-go/.env.example va
# frontend/.env.example (VITE_CONTRACT_ADDRESS) phai khop. Truoc day la buoc inline o .github/workflows/_kiem-thu.yml.
#   A. cay that: chain.env co dia chi dung dang 0x + 64 hex; ba tep kia khop
#   B. tu kiem: cung ham so khop, tren ban sao trong thu muc tam: mot tep lech => PHAI bao dung tep do; thieu dia chi => bao
# In "contract-address-check: a/b DAT"; thoat 1 neu co HONG.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dat=0; hong=0
ok()  { echo "DAT  $1"; dat=$((dat + 1)); }
bad() { echo "HONG $1"; hong=$((hong + 1)); }

# kiem <goc>: in "OK <dia chi>" hoac moi dong "LECH <tep> <gia tri>"; thoat 0 khop, 1 lech/thieu, 2 chain.env khong dung
kiem() {
	local d=$1 want n=0 got
	want=$(grep -E '^CONTRACT_ADDRESS=' "$d/chain.env" 2>/dev/null | head -1 | cut -d= -f2)
	[[ "$want" =~ ^0x[0-9a-f]{64}$ ]] || { echo "chain.env: CONTRACT_ADDRESS khong phai 0x+64 hex ('$want')"; return 2; }
	one() { # one <tep> <gia tri doc duoc>
		if [ "$2" = "$want" ]; then :; else echo "LECH $1 '${2:-<trong>}' (chain.env: $want)"; n=$((n + 1)); fi
	}
	one deploy/render.yaml "$(grep -A1 'key: CONTRACT_ADDRESS' "$d/deploy/render.yaml" 2>/dev/null | grep -oE '0x[0-9a-f]{64}' | head -1)"
	one backend-go/.env.example "$(grep -E '^CONTRACT_ADDRESS=' "$d/backend-go/.env.example" 2>/dev/null | head -1 | cut -d= -f2)"
	one frontend/.env.example "$(grep -E '^VITE_CONTRACT_ADDRESS=' "$d/frontend/.env.example" 2>/dev/null | head -1 | cut -d= -f2)"
	[ "$n" = 0 ] && { echo "OK $want"; return 0; }
	return 1
}

# --- A. cay that ---
out=$(kiem "$ROOT"); rc=$?
case $rc in
	0) ok "chain.env, render.yaml, backend-go/.env.example, frontend/.env.example cung dia chi ($(cut -c4-13 <<<"$out")...)" ;;
	2) bad "$out" ;;
	*) bad "dia chi hop dong lech chain.env: $(tr '\n' '|' <<<"$out")" ;;
esac

# --- B. tu kiem tren ban sao ---
T=$(mktemp -d "${TMPDIR:-/tmp}/vnu-addr.XXXXXX"); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/deploy" "$T/backend-go" "$T/frontend"
A=0x$(printf 'a%.0s' $(seq 64)); B=0x$(printf 'b%.0s' $(seq 64))
mk() { # mk <dia chi render> <backend> <frontend>
	printf 'CONTRACT_ADDRESS=%s\n' "$A" >"$T/chain.env"
	printf 'services:\n  - envVars:\n      - key: CONTRACT_ADDRESS\n        value: "%s"\n' "$1" >"$T/deploy/render.yaml"
	printf 'CONTRACT_ADDRESS=%s\n' "$2" >"$T/backend-go/.env.example"
	printf 'VITE_CONTRACT_ADDRESS=%s\n' "$3" >"$T/frontend/.env.example"
}
mk "$A" "$A" "$A"; kiem "$T" >/dev/null; [ $? = 0 ] && ok "ban sao khop -> sach" || bad "ban sao khop bi bao lech"
mk "$B" "$A" "$A"; out=$(kiem "$T"); rc=$?
{ [ $rc = 1 ] && grep -q "^LECH deploy/render.yaml" <<<"$out" && [ "$(grep -c '^LECH' <<<"$out")" = 1 ]; } && ok "render.yaml lech -> bi bat, chi ra dung tep do" || bad "render.yaml lech KHONG bi bat dung (rc=$rc: $out)"
mk "$A" "$B" "$A"; out=$(kiem "$T"); rc=$?
{ [ $rc = 1 ] && grep -q "^LECH backend-go/.env.example" <<<"$out"; } && ok "backend-go/.env.example lech -> bi bat" || bad "backend-go/.env.example lech KHONG bi bat (rc=$rc)"
mk "$A" "$A" "$B"; out=$(kiem "$T"); rc=$?
{ [ $rc = 1 ] && grep -q "^LECH frontend/.env.example" <<<"$out"; } && ok "frontend/.env.example (VITE_CONTRACT_ADDRESS) lech -> bi bat" || bad "frontend/.env.example lech KHONG bi bat (rc=$rc)"
mk "$A" "" "$A"; out=$(kiem "$T"); rc=$?
{ [ $rc = 1 ] && grep -q "^LECH backend-go/.env.example '<trong>'" <<<"$out"; } && ok "thieu dia chi o mot tep -> bi bat (khong coi rong la khop)" || bad "dia chi rong KHONG bi bat (rc=$rc)"
printf 'CONTRACT_ADDRESS=0x1234\n' >"$T/chain.env"; kiem "$T" >/dev/null; [ $? = 2 ] && ok "chain.env sai dang (khong phai 0x+64 hex) -> bao loi" || bad "chain.env sai dang van duoc chap nhan"

echo "contract-address-check: $dat/$((dat + hong)) DAT"
exit $([ "$hong" = 0 ] && echo 0 || echo 1)
