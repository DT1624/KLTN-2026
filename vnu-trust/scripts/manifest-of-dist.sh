#!/usr/bin/env bash
# Tinh manifest sha256 cua mot thu muc dist da build (KHONG build).
#
#   bash scripts/manifest-of-dist.sh <thu-muc-dist>
#
# Ghi <dist>/MANIFEST.sha256 (sha256 tung tep, duong dan tuong doi dist, sap xep LC_ALL=C, khong liet ke chinh no)
# va in "ma ban build" = sha256 cua manifest (dong cuoi cua stdout).
# Dung chung boi scripts/build-manifest.sh va buildCommand cua deploy/vercel/vercel.json.
# Ghi chu: can `chmod +x` neu muon chay truc tiep; goi bang `bash` thi khong can.
set -euo pipefail

[ $# -eq 1 ] || { echo "dung: manifest-of-dist.sh <thu-muc-dist>" >&2; exit 2; }
[ -d "$1" ] || { echo "manifest-of-dist: khong co thu muc $1" >&2; exit 1; }

cd "$1"
rm -f MANIFEST.sha256
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
find . -type f -printf '%P\n' | LC_ALL=C sort | while IFS= read -r f; do
  sha256sum -- "$f"
done >"$TMP"
[ -s "$TMP" ] || { echo "manifest-of-dist: dist rong" >&2; exit 1; }
cp "$TMP" MANIFEST.sha256

code="$(sha256sum MANIFEST.sha256 | cut -d' ' -f1)"
echo "Ma ban build (sha256 cua MANIFEST.sha256):" >&2
echo "$code"
