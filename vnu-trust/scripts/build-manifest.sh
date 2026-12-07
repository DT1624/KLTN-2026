#!/usr/bin/env bash
# A9 (docs/DESIGN_HOLDER_CUSTODY.md muc E4): build giao dien + manifest sha256 cua ban build.
#
#   ./scripts/build-manifest.sh
#
# Viec lam: `vite build` (khong chay tsc; typecheck la viec cua test.sh) -> ghi frontend/dist/MANIFEST.sha256
# (sha256 tung tep, duong dan tuong doi dist, sap xep LC_ALL=C) -> in "ma ban build" = sha256 cua chinh manifest
# (dong cuoi cua stdout).
# Luu y: ton ~1 phut va ~1 GB RAM (may chi co 3 GB) -> KHONG chay song song voi test.sh / aptos move test / eval
# (bai hoc #34). Khong chay npm install; can frontend/node_modules da co san.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FE="$ROOT/frontend"
DIST="$FE/dist"

cd "$FE"
if [ -x "$FE/node_modules/.bin/vite" ]; then
  "$FE/node_modules/.bin/vite" build >&2
else
  npx --no-install vite build >&2
fi

[ -d "$DIST" ] || { echo "build-manifest: khong co $DIST sau khi build" >&2; exit 1; }

# Phan tinh manifest tach sang manifest-of-dist.sh (Vercel dung chung); in ma ban build o dong cuoi stdout.
exec bash "$ROOT/scripts/manifest-of-dist.sh" "$DIST"
