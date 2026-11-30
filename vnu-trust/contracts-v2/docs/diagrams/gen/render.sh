#!/usr/bin/env bash
# Render moi ../mmd/*.mmd thanh ../svg/*.svg
# Can mermaid-cli + Chromium. Chay TUAN TU: may chi co 3 GB RAM (bai hoc #34).
#   MMDC=/duong/dan/node_modules/.bin/mmdc PPTR=/duong/dan/pptr.json ./render.sh
# Khong truyen tham so  -> render tat ca (va xoa svg mo coi khong con .mmd tuong ung).
# Truyen ten (khong duoi) -> chi render nhung tep do, vd: ./render.sh 00-overview
#
# Cau hinh: gen/mermaid.json (htmlLabels:false, font monospace 12px). Nhan la <text>
# SVG chu khong phai <foreignObject>, nen KHONG con can gen/fixsvg.py.
set -o pipefail
GEN="$(cd "$(dirname "$0")" && pwd)"
CFG="$GEN/mermaid.json"
cd "$GEN/.." || exit 1                     # -> docs/diagrams
mkdir -p svg

MMDC="${MMDC:-mmdc}"
PPTR_ARG=()
[ -n "$PPTR" ] && PPTR_ARG=(-p "$PPTR")

if [ $# -gt 0 ]; then
  list=(); for n in "$@"; do list+=("mmd/${n%.mmd}.mmd"); done
else
  list=(mmd/*.mmd)
  # svg mo coi (vd. so do cua module da bo) se bi html.py nhung nham vao trang xem.
  for s in svg/*.svg; do
    [ -e "$s" ] || continue
    [ -e "mmd/$(basename "${s%.svg}").mmd" ] || { echo "XOA svg mo coi: $s"; rm -f "$s"; }
  done
fi

ERR="${TMPDIR:-/tmp}/mmdc-err.$$"
ok=0; fail=0; failed=()
for f in "${list[@]}"; do
  out="svg/$(basename "${f%.mmd}").svg"
  if timeout 240 "$MMDC" "${PPTR_ARG[@]}" -c "$CFG" -i "$f" -o "$out" -b white >/dev/null 2>"$ERR"; then
    if grep -qE 'Syntax error|Parse error|class="error-icon|class="error-text' "$out" 2>/dev/null; then
      echo "LOI CU PHAP: $f"; sed -n '1,5p' "$ERR"
      grep -m5 -E "Syntax error|Parse error" "$out" | sed -n '1,5p'
      failed+=("$f"); fail=$((fail+1))
    else
      echo "OK  $out"; ok=$((ok+1))
    fi
  else
    echo "THAT BAI: $f"; sed -n '1,5p' "$ERR"; failed+=("$f"); fail=$((fail+1))
  fi
done
rm -f "$ERR"
echo "----- dat $ok / loi $fail"

[ "$fail" -gt 0 ] && { printf 'Tep loi: %s\n' "${failed[@]}"; exit 1; }
exit 0
