#!/usr/bin/env bash
# Kiểm thử VNU-Trust: nhặt bộ theo THƯ MỤC và hậu tố (thêm tệp vào đúng chỗ là được chạy, không có danh sách bộ viết tay),
# chạy trong môi trường CÁCH LY (CSDL riêng, cổng riêng), dọn sạch, in một bảng tổng kết.
#
# Năm tầng (mỗi hành vi một tầng chính; xem docs/KE-HOACH-KIEM-THU-TANG.md mục 3):
#   static  gofmt/vet, tsc, tests/static/*, tests/fakes/*.check.mjs, abi-check, neo đột biến          không cần CSDL
#   unit    Move (aptos), Go (go test -json, đếm skip), frontend/tests/*.ts, frontend/tests/unit/**/*.test.ts
#   repo    tests/repo/*-check.* (deploy.sh CLI giả, cách ly IPFS, manifest băm bản build, kế hoạch CI)
#   api     tests/api/*.mjs trên CSDL riêng; dòng đầu mỗi bộ: `// PROFILE: offline|strict-live|strict-fake|pinata-fake`
#           (dịch vụ Go nào cần bật), tuỳ chọn `// NEEDS: network|build`, `// ORDER: n` (thứ tự trong cùng profile)
#   system  tests/e2e-ui/run.sh (trình duyệt thật, ~25 phút): KHÔNG nằm trong mặc định; thêm bằng --all hoặc --tier system
#
# Lệnh hay dùng (phần lớn không cần nhớ: `make test`, `make test-all`):
#   ./scripts/test.sh                  mọi tầng trừ system (như trước đây)           make test-all = --all (thêm system)
#   ./scripts/test.sh --changed        chỉ bộ liên quan tệp đã đổi (tests/impact.map)  make test
#   ./scripts/test.sh --pre-push       static + unit (hook pre-push, make hooks)
#   ./scripts/test.sh --quick          static + unit + repo, không build, không CSDL  (CI job tĩnh)
#   ./scripts/test.sh --integration    manifest build + api                           (CI job tích hợp)
#   ./scripts/test.sh --tier static,unit        chọn tầng
#   ./scripts/test.sh --only api/contract       một bộ (tầng/bộ, hoặc tên bộ nếu không trùng); nhiều bộ cách nhau dấu phẩy
#   ./scripts/test.sh --only api                `api` = TẦNG api (mọi bộ tests/api, 17 bộ). Bước cũ: contract service frontend deploy chain (hoặc 1–6),
#                                               riêng bước cũ "api" (chỉ profile offline) gọi bằng `step:api`
#                                               (cũ: api = các bộ profile offline; chain = các bộ còn lại của api)
#   ./scripts/test.sh --list [--porcelain]      in tập bộ sẽ chạy (kết hợp được với các cờ chọn), không chạy gì
#   ./scripts/test.sh --install-hooks           cài hook pre-push vào .git (make hooks); không commit
#
#   SKIP_LIVE_CHAIN=1  bỏ các bộ `// NEEDS: network` (gọi fullnode testnet thật; CI dùng khi push/PR tránh 429)
#   FAIL_ON_SKIP=1     go test có test bị bỏ qua (thiếu PostgreSQL) thì ĐỎ (CI)
#   STRICT_COUNT=1     bộ unit/api thoát 0 mà không đếm được ca nào (hoặc 0 ca) thì ĐỎ (mặc định: chỉ cảnh báo + cột KHÔNG ĐẾM ĐƯỢC) (CI)
#   GO_COVER=1         in độ phủ Go (tích hợp + unit); chỉ in, không đổi kết quả
#
# Cách ly: CSDL `vnu_trust_test` (tạo mới mỗi lượt, xoá khi xong); cổng: offline 4011, strict-live 4098, strict-fake 4096 (+4099 fullnode
# giả), pinata-fake 4013 (+4192). Bản dev đang chạy và dữ liệu dev không bị đụng tới.
# Kết thúc bằng bảng: tầng, bộ, kết quả, số ca, giây, và lệnh chạy lại riêng bộ đỏ; dòng cuối "TẤT CẢ ĐẠT" hoặc "THẤT BẠI: …".
# Số ca: đọc JSON của khung tests/lib/harness.mjs (chính xác); bộ chưa chuyển khung thì đoán bằng regex dòng cuối (đánh dấu ~).
. "$(dirname "$0")/lib.sh"
. "$ROOT/tests/lib/impact.sh"

TEST_DB=vnu_trust_test
fail=0
LOGDIR="$ROOT/.run/test-logs"; mkdir -p "$LOGDIR"
REPORTS="$LOGDIR/reports"
TIERS=(static unit repo api system)
API_PROFILES=(offline strict-live strict-fake pinata-fake)

# ───────────────────────── Khám phá bộ ─────────────────────────
# Mỗi bộ: S_TIER, S_ID, S_FILE (tương đối ROOT, "-" nếu dựng sẵn), S_PROFILE, S_NEEDS, S_ENV, S_CMD (lệnh chạy, chạy trong bash -c).
S_TIER=(); S_ID=(); S_FILE=(); S_PROFILE=(); S_NEEDS=(); S_ENV=(); S_CMD=(); S_KEY=()

# header_of <tệp> <KHOÁ>: giá trị của dòng `// KHOÁ: …` hoặc `# KHOÁ: …` trong 15 dòng đầu ("" nếu không có)
header_of() { head -15 "$1" 2>/dev/null | grep -m1 -oP "^(//|#)\s*$2:\s*\K.*" | sed -E 's/[[:space:]]{2,}\(.*$//; s/[[:space:]]+$//'; }

add_suite() { # tier id file profile needs env cmd [key]
  S_TIER+=("$1"); S_ID+=("$2"); S_FILE+=("$3"); S_PROFILE+=("$4"); S_NEEDS+=("$5"); S_ENV+=("$6"); S_CMD+=("$7"); S_KEY+=("${8:-50}")
}

runner_cmd() { # runner_cmd <tệp tương đối ROOT> <thư mục chạy tương đối ROOT> -> lệnh (chưa kèm biến môi trường)
  local f=$1 cwd=$2 rel runner
  rel=$(realpath --relative-to="$ROOT/$cwd" "$ROOT/$f")
  runner=$(header_of "$ROOT/$f" RUNNER)
  case "$f" in
    *.mjs|*.mts) if [ "$runner" = tsx ]; then echo "cd '$ROOT/$cwd' && '$ROOT/tests/node_modules/.bin/tsx' '$rel'"; else echo "cd '$ROOT/$cwd' && node '$rel'"; fi ;;
    *.ts)        echo "cd '$ROOT/$cwd' && '$ROOT/tests/node_modules/.bin/tsx' '$rel'" ;;
    *.sh)        echo "cd '$ROOT/$cwd' && bash '$rel'" ;;
    *.py)        echo "cd '$ROOT/$cwd' && python3 '$rel'" ;;
    *) echo "false # không biết chạy $f" ;;
  esac
}

# add_file_suite <tầng mặc định> <tệp> <thư mục chạy> [tên bộ]: tầng có thể bị đè bằng dòng `// TIER: static`
add_file_suite() {
  local tier=$1 f=$2 cwd=$3 id=${4:-} ov
  ov=$(header_of "$ROOT/$f" TIER); [ -n "$ov" ] && tier=$ov
  [ -n "$id" ] || { id=$(basename "$f"); id=${id%.*}; }
  add_suite "$tier" "$id" "$f" "$(header_of "$ROOT/$f" PROFILE)" "$(header_of "$ROOT/$f" NEEDS)" "$(header_of "$ROOT/$f" ENV)" "$(runner_cmd "$f" "$cwd")" "$(header_of "$ROOT/$f" ORDER)"
}

discover() {
  local f
  # --- static ---
  add_suite static go-lint - - - "" "cd '$ROOT/backend-go' && test -z \"\$(gofmt -l .)\" && go vet ./..." 10
  add_suite static tsc - - - "" "cd '$ROOT/frontend' && npx tsc --noEmit" 11
  for f in "$ROOT"/tests/static/*.{mjs,sh,py}; do [ -f "$f" ] || continue; add_file_suite static "tests/static/$(basename "$f")" tests; done
  for f in "$ROOT"/tests/fakes/*.check.mjs; do [ -f "$f" ] || continue; local b; b=$(basename "$f"); add_file_suite static "tests/fakes/$b" tests "${b%.check.mjs}"; done
  # --- unit ---
  add_suite unit move - - - "" "cd '$ROOT/contracts-v2' && aptos move test --skip-fetch-latest-git-deps" 10
  add_suite unit go-test - - - "" "cd '$ROOT/backend-go' && go test -json $GO_TEST_ARGS | node '$ROOT/tests/lib/gojson.mjs'" 11
  for f in "$ROOT"/frontend/tests/*.ts; do [ -f "$f" ] || continue; add_file_suite unit "frontend/tests/$(basename "$f")" frontend; done
  while IFS= read -r f; do
    local rel=${f#"$ROOT"/} b; b=$(basename "$f" .test.ts)
    add_suite unit "$b" "$rel" - - "" "cd '$ROOT/frontend' && node --import '$ROOT/tests/node_modules/tsx/dist/esm/index.mjs' --test --test-reporter=tap '${rel#frontend/}'" 60
  done < <(find "$ROOT/frontend/tests/unit" -name '*.test.ts' 2>/dev/null | sort)
  # --- repo (tests/repo/*-check.*; dòng `# TIER: static` đưa bộ sang tầng static) ---
  for f in "$ROOT"/tests/repo/*-check.*; do [ -f "$f" ] || continue; add_file_suite repo "tests/repo/$(basename "$f")" .; done
  # --- api ---
  for f in "$ROOT"/tests/api/*.mjs; do [ -f "$f" ] || continue; add_file_suite api "tests/api/$(basename "$f")" tests; done
  # --- system ---
  add_suite system e2e-ui tests/e2e-ui/run.sh - - "" "'$ROOT/tests/e2e-ui/run.sh'" 50
}

tier_rank() { local i; for i in "${!TIERS[@]}"; do [ "${TIERS[$i]}" = "$1" ] && { echo "$i"; return; }; done; echo 9; }
prof_rank() { local i; for i in "${!API_PROFILES[@]}"; do [ "${API_PROFILES[$i]}" = "$1" ] && { echo "$i"; return; }; done; echo 9; }

# Sắp xếp: tầng, (api: profile), thứ tự, tên. IDX = chỉ số đã sắp.
sort_suites() {
  local i; local -a lines=()
  for i in "${!S_ID[@]}"; do
    lines+=("$(tier_rank "${S_TIER[$i]}")|$(prof_rank "${S_PROFILE[$i]}")|$(printf '%03d' "${S_KEY[$i]:-50}")|${S_ID[$i]}|$i")
  done
  IDX=(); while IFS='|' read -r _ _ _ _ i; do IDX+=("$i"); done < <(printf '%s\n' "${lines[@]}" | LC_ALL=C sort -t'|' -k1,1n -k2,2n -k3,3n -k4,4)
}

# Kiểm hợp lệ khám phá: mọi bộ api phải khai PROFILE hợp lệ; tên bộ không trùng trong tầng.
validate_suites() {
  local i j bad=0
  for i in "${!S_ID[@]}"; do
    if [ "${S_TIER[$i]}" = api ]; then
      case " ${API_PROFILES[*]} " in *" ${S_PROFILE[$i]} "*) ;; *) err "${S_FILE[$i]}: thiếu/sai dòng đầu \`// PROFILE: ${API_PROFILES[*]// /|}\` (là '${S_PROFILE[$i]}')"; bad=1 ;; esac
    fi
    for ((j = i + 1; j < ${#S_ID[@]}; j++)); do
      [ "${S_TIER[$i]}/${S_ID[$i]}" = "${S_TIER[$j]}/${S_ID[$j]}" ] && { err "trùng bộ ${S_TIER[$i]}/${S_ID[$i]}: ${S_FILE[$i]} và ${S_FILE[$j]}"; bad=1; }
    done
  done
  [ $bad = 0 ]
}

# ───────────────────────── Chọn bộ ─────────────────────────
declare -A WANT=()
want_idx() { WANT[$1]=1; }
old_step_has() { # old_step_has <bước cũ> <chỉ số bộ>
  local s=$1 i=$2 t=${S_TIER[$2]} id=${S_ID[$2]}
  case "$s" in
    contract) [ "$t/$id" = unit/move ] || [ "$t/$id" = static/abi-check ] ;;
    service)  { [ "$t" = static ] && [ "$id" != tsc ] && [ "$id" != abi-check ]; } || [ "$t/$id" = unit/go-test ] ;;
    frontend) [ "$t/$id" = static/tsc ] || { [ "$t" = unit ] && [ "$id" != move ] && [ "$id" != go-test ]; } ;;
    deploy)   [ "$t" = repo ] ;;
    api)      [ "$t" = api ] && [ "${S_PROFILE[$i]}" = offline ] ;;
    chain)    [ "$t" = api ] && [ "${S_PROFILE[$i]}" != offline ] ;;
    *) return 1 ;;
  esac
}
select_token() { # select_token <token của --only>
  local tok=$1 i hit=0 name n
  # `api` trùng tên giữa TẦNG (mọi bộ tests/api, 17 bộ) và BƯỚC CŨ (chỉ profile offline): ưu tiên nghĩa TẦNG. Bước cũ: `step:api`
  # (số 5 vẫn là bước cũ). Các bước cũ khác (contract service frontend deploy chain) không trùng tên tầng nên giữ nguyên.
  case "$tok" in 1) tok=step:contract ;; 2) tok=step:service ;; 3) tok=step:frontend ;; 4) tok=step:deploy ;; 5) tok=step:api ;; 6) tok=step:chain ;;
    contract|service|frontend|deploy|chain) tok=step:$tok ;; esac
  case "$tok" in
    step:*)
      tok=${tok#step:}
      case "$tok" in contract|service|frontend|deploy|api|chain) ;; *) err "bước cũ lạ: $tok (contract service frontend deploy api chain)"; exit 2 ;; esac
      for i in "${!S_ID[@]}"; do old_step_has "$tok" "$i" && { want_idx "$i"; hit=1; }; done ;;
    static|unit|repo|system|api)
      for i in "${!S_ID[@]}"; do [ "${S_TIER[$i]}" = "$tok" ] && { want_idx "$i"; hit=1; }; done ;;
    */*)
      for i in "${!S_ID[@]}"; do [ "${S_TIER[$i]}/${S_ID[$i]}" = "$tok" ] && { want_idx "$i"; hit=1; }; done ;;
    *)
      n=0; for i in "${!S_ID[@]}"; do [ "${S_ID[$i]}" = "$tok" ] && { want_idx "$i"; hit=1; n=$((n + 1)); }; done
      [ $n -le 1 ] || { err "tên bộ '$tok' trùng ở $n tầng: dùng <tầng>/$tok (xem --list)"; exit 2; } ;;
  esac
  [ $hit = 1 ] || { err "không có bộ/bước '$tok' (xem ./scripts/test.sh --list)"; exit 2; }
}
select_tier() { # select_tier <tầng> [bỏ bộ cần build]
  local tok=$1 i hit=0
  case " ${TIERS[*]} " in *" $tok "*) ;; *) err "tầng lạ: $tok (dùng: ${TIERS[*]})"; exit 2 ;; esac
  for i in "${!S_ID[@]}"; do [ "${S_TIER[$i]}" = "$tok" ] && { [ "${2:-}" = nobuild ] && [ "${S_NEEDS[$i]}" = build ] && continue; want_idx "$i"; hit=1; }; done
}

# --changed: tệp đã đổi -> đích (tests/impact.map) -> bộ.
CHANGED_NOTES=()
CHANGED_BASE_REF=""; CHANGED_BASE_LABEL=""
pick_base() { # đặt CHANGED_BASE_REF (commit so sánh) và CHANGED_BASE_LABEL (tên để in)
  local up b
  CHANGED_BASE_REF=""; CHANGED_BASE_LABEL=""
  if [ -n "${CHANGED_FILES:-}" ]; then CHANGED_BASE_LABEL="CHANGED_FILES (danh sách đưa vào)"; return; fi
  for up in "@{upstream}" origin/dev dev main; do
    git -C "$ROOT" rev-parse --verify -q "$up" >/dev/null 2>&1 || continue
    b=$(git -C "$ROOT" merge-base HEAD "$up" 2>/dev/null) && [ -n "$b" ] || continue
    CHANGED_BASE_REF=$b; CHANGED_BASE_LABEL="$up (${b:0:9})"; return
  done
  CHANGED_BASE_REF=HEAD; CHANGED_BASE_LABEL="HEAD (không tìm thấy nhánh gốc)"
}
changed_files() {
  if [ -n "${CHANGED_FILES:-}" ]; then tr ' ' '\n' <<<"$CHANGED_FILES"; return; fi
  local top prefix
  top=$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null) || { err "không phải kho git"; return 1; }
  prefix=$(realpath --relative-to="$top" "$ROOT")/; [ "$prefix" = "./" ] && prefix=""
  # Tệp đã theo dõi: git diff cho đường dẫn tính từ gốc kho, bỏ tiền tố vnu-trust/. Tệp CHƯA theo dõi: `ls-files -o` chạy trong ROOT
  # đã cho đường dẫn tính từ ROOT (KHÔNG thêm tiền tố nữa: lỗi cũ làm "vnu-trust/vnu-trust/…" thành tệp lạ); .github ở gốc kho lấy riêng.
  # node_modules là liên kết tượng trưng (gitignore dấu "/" không khớp) nên lọc ra.
  {
    git -C "$ROOT" diff --name-only "${CHANGED_BASE_REF:-HEAD}" -- 2>/dev/null | sed "s|^$prefix||"
    git -C "$ROOT" ls-files -o --exclude-standard 2>/dev/null
    git -C "$top" ls-files -o --exclude-standard -- .github 2>/dev/null
  } | sed '/^$/d' | grep -vE '(^|/)node_modules(/|$)' | sort -u
}
print_notes() { # in ghi chú --changed, bỏ dòng trùng (giữ thứ tự)
  [ ${#CHANGED_NOTES[@]} -gt 0 ] || return 0
  printf '%s\n' "${CHANGED_NOTES[@]}" | awk '!seen[$0]++ { print "  · " $0 }'
}
select_changed() {
  local f res tgt sens=0 anyunmatched=0 any=0 i
  local -a groups=() hints=()
  impact_load "$ROOT/tests/impact.map" || exit 2
  pick_base
  CHANGED_NOTES+=("so với: $CHANGED_BASE_LABEL")
  local files; files=$(changed_files) || exit 2
  [ -n "$files" ] || { CHANGED_NOTES+=("không có tệp nào đổi so với nhánh gốc"); return; }
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    # tệp chính là một bộ -> chạy bộ đó
    for i in "${!S_FILE[@]}"; do [ "${S_FILE[$i]}" = "$f" ] && { want_idx "$i"; any=1; }; done
    res=$(impact_resolve "$f")
    while IFS= read -r tgt; do
      case "$tgt" in
        SENSITIVE) sens=1 ;;
        none) ;;
        UNMATCHED) anyunmatched=1; CHANGED_NOTES+=("$f: không khớp luật nào trong tests/impact.map -> chạy --quick") ;;
        quick) anyunmatched=1 ;;
        mut:*) hints+=("${tgt#mut:}") ;;
        *) groups+=("$tgt") ;;
      esac
    done <<<"$res"
  done <<<"$files"
  [ $anyunmatched = 1 ] && for i in "${!S_ID[@]}"; do case "${S_TIER[$i]}" in static|unit) want_idx "$i" ;; repo) [ "${S_NEEDS[$i]}" = build ] || want_idx "$i" ;; esac; done
  local g kind name
  [ $sens = 1 ] && { groups+=(abi); CHANGED_NOTES+=("SENSITIVE: nâng cấp lên cả nhóm + abi"); }
  for g in "${groups[@]+"${groups[@]}"}"; do
    kind=${g%%:*}; name=""; [[ "$g" == *:* ]] && name=${g#*:}
    if [ $sens = 1 ] && [ -n "$name" ]; then name=""; fi   # nhạy cảm: cả nhóm thay vì từng bộ
    for i in "${!S_ID[@]}"; do
      case "$kind" in
        move)   [ "${S_TIER[$i]}/${S_ID[$i]}" = unit/move ] && want_idx "$i" ;;
        go)     { [ "${S_TIER[$i]}/${S_ID[$i]}" = unit/go-test ] || [ "${S_TIER[$i]}/${S_ID[$i]}" = static/go-lint ]; } && want_idx "$i" ;;
        abi)    [ "${S_TIER[$i]}/${S_ID[$i]}" = static/abi-check ] && want_idx "$i" ;;
        tsc)    [ "${S_TIER[$i]}/${S_ID[$i]}" = static/tsc ] && want_idx "$i" ;;
        static) [ "${S_TIER[$i]}" = static ] && want_idx "$i" ;;
        ts)     if [ "${S_TIER[$i]}" = unit ] && [ "${S_ID[$i]}" != move ] && [ "${S_ID[$i]}" != go-test ]; then
                  { [ -z "$name" ] || [ "${S_ID[$i]}" = "$name" ]; } && want_idx "$i"; fi ;;
        api|chain)
                if [ "${S_TIER[$i]}" = api ]; then
                  if [ -n "$name" ]; then [ "${S_ID[$i]}" = "$name" ] && want_idx "$i"
                  elif [ "$kind" = api ] || [ "${S_PROFILE[$i]}" != offline ]; then want_idx "$i"; fi
                fi ;;
        repo)   [ "${S_TIER[$i]}" = repo ] && { [ -z "$name" ] || [ "${S_ID[$i]}" = "$name" ]; } && [ "${S_NEEDS[$i]}" != build ] && want_idx "$i" ;;
        system) ;;  # e2e ~25 phút: chỉ gợi ý (xem dưới)
        *) CHANGED_NOTES+=("đích lạ trong impact.map: $g") ;;
      esac
    done
    [ "$kind" = system ] && CHANGED_NOTES+=("gợi ý chạy tay (không tự chạy, ~25 phút): PHASES=\"${name:-1 2 3 v3 yc a2 dk}\" ./tests/e2e-ui/run.sh   hoặc --tier system")
  done
  [ ${#hints[@]} -gt 0 ] && [ $sens = 1 ] && CHANGED_NOTES+=("SENSITIVE: nên chạy đột biến nhóm: $(printf '%s\n' "${hints[@]}" | sort -u | tr '\n' ' ')-> make mut   (hoặc python3 tests/mutation/core.py --files <tệp đổi>)")
  [ $any = 0 ] && [ ${#WANT[@]} -eq 0 ] && CHANGED_NOTES+=("không có bộ nào cần chạy (tệp đổi không ảnh hưởng kiểm thử)")
  return 0
}

# ───────────────────────── Chạy ─────────────────────────
ROWS=()       # tầng|bộ|kết quả|đạt|tổng|mốc|giây|bỏ|lệnh chạy lại
SKIPPED=()    # "tầng/bộ: lý do" của mọi bộ BỎ (in ở dòng cuối; CI in ::warning::)
UNCOUNTED=()  # bộ unit/api thoát 0 mà không đếm được ca nào
STRICT_COUNT=${STRICT_COUNT:-0}   # 1 = bộ unit/api thoát 0 mà đếm được 0 ca (hoặc không đếm được) => ĐỎ
FAILED=()
RERUN=()

# Số ca của một bộ: JSON của khung (chính xác) > regex dòng cuối (~). Ghi vào CNT_P CNT_T CNT_S CNT_MODE.
count_of() { # count_of <tầng> <bộ> <log>
  local rep="$REPORTS/$1__$2.json" c
  CNT_P=""; CNT_T=""; CNT_S=0; CNT_MODE=""
  if [ -f "$rep" ]; then
    CNT_T=$(grep -oP '"total":\s*\K[0-9]+' "$rep" | head -1); CNT_P=$(grep -oP '"passed":\s*\K[0-9]+' "$rep" | head -1)
    CNT_S=$(grep -oP '"skipped":\s*\K[0-9]+' "$rep" | head -1); CNT_S=${CNT_S:-0}
    [ -n "$CNT_T" ] && return
  fi
  local tail3; tail3=$(tail -n 4 "$3" 2>/dev/null)
  if [ "$1/$2" = system/e2e-ui ]; then
    # Chỉ báo cáo của các pha VỪA CHẠY ở lượt này (mới hơn mốc ghi trước khi chạy): run.sh có thể chạy một phần, tệp cũ còn trong out/.
    CNT_T=0; CNT_P=0; local r
    for r in "$ROOT"/tests/e2e-ui/out/report-phase*.json; do [ -f "$r" ] || continue
      [ -f "$LOGDIR/.system-start" ] && [ ! "$r" -nt "$LOGDIR/.system-start" ] && continue
      CNT_T=$((CNT_T + $(grep -c '"ok":' "$r"))); CNT_P=$((CNT_P + $(grep -c '"ok": true' "$r"))); done
    [ "$CNT_T" != 0 ] && { CNT_MODE="~"; return; }
  fi
  c=$(grep -aoE '[0-9]+/[0-9]+' <<<"$tail3" | tail -1)
  if [ -n "$c" ]; then CNT_P=${c%/*}; CNT_T=${c#*/}; CNT_MODE="~"; return; fi
  c=$(grep -aoE 'Total tests: [0-9]+; passed: [0-9]+' <<<"$tail3" | tail -1)
  if [ -n "$c" ]; then CNT_T=$(grep -oE 'Total tests: [0-9]+' <<<"$c" | grep -oE '[0-9]+$'); CNT_P=$(grep -oE 'passed: [0-9]+' <<<"$c" | grep -oE '[0-9]+$'); CNT_MODE="~"; return; fi
  c=$(grep -aoE '^# pass [0-9]+' "$3" | tail -1 | grep -oE '[0-9]+$')   # node --test (tap)
  if [ -n "$c" ]; then CNT_P=$c; CNT_T=$(grep -aoE '^# tests [0-9]+' "$3" | tail -1 | grep -oE '[0-9]+$'); CNT_S=$(grep -aoE '^# skipped [0-9]+' "$3" | tail -1 | grep -oE '[0-9]+$'); CNT_S=${CNT_S:-0}; CNT_MODE="~"; return; fi
}

rerun_cmd() { echo "./scripts/test.sh --only $1/$2"; }

run_suite() { # run_suite <chỉ số>
  local i=$1 tier=${S_TIER[$1]} id=${S_ID[$1]} lf rc t0 sec kq envs
  lf="$LOGDIR/${tier}__${id}.log"
  echo; echo "── $tier/$id"
  # Bộ không chạy được ở lượt này: ghi rõ BỎ (không im lặng)
  if [ "${S_NEEDS[$i]}" = network ] && [ "${SKIP_LIVE_CHAIN:-0}" = 1 ]; then
    echo "  BỎ QUA: cần mạng/fullnode thật, SKIP_LIVE_CHAIN=1"; ROWS+=("$tier|$id|BỎ|0|0||0|1|")
    SKIPPED+=("$tier/$id: cần mạng/fullnode thật, SKIP_LIVE_CHAIN=1"); return
  fi
  envs=""; [ -n "${S_ENV[$i]}" ] && envs="export ${S_ENV[$i]}; "   # biến môi trường của bộ (dòng `# ENV:` + profile api)
  rm -f "$REPORTS/${tier}__${id}.json"
  [ "$tier" = system ] && : >"$LOGDIR/.system-start"
  t0=$(date +%s)
  if [ "$tier" = system ]; then
    bash -o pipefail -c "$envs${S_CMD[$i]} 2>&1" 2>&1 | tee "$lf"; rc=${PIPESTATUS[0]}
  else
    bash -o pipefail -c "$envs${S_CMD[$i]} 2>&1" >"$lf" 2>&1 < /dev/null; rc=$?
    tail -n 3 "$lf"
  fi
  sec=$(( $(date +%s) - t0 ))
  count_of "$tier" "$id" "$lf"
  # Ở tầng unit/api, thoát 0 mà số ca là 0 hoặc không đọc được thì "đạt" không có bằng chứng (bộ rỗng/đổi định dạng dòng cuối).
  if [ $rc = 0 ] && { [ "$tier" = unit ] || [ "$tier" = api ]; } && { [ -z "${CNT_T:-}" ] || [ "${CNT_T:-0}" = 0 ]; }; then
    UNCOUNTED+=("$tier/$id")
    echo "  CẢNH BÁO: $tier/$id thoát 0 nhưng không đếm được ca nào (số ca: '${CNT_T:-}')"
    [ "${GITHUB_ACTIONS:-}" = true ] && echo "::warning::$tier/$id thoát 0 nhưng không đếm được ca nào"
    if [ "$STRICT_COUNT" = 1 ]; then rc=97; echo "  ĐỎ: STRICT_COUNT=1 coi bộ không đếm được ca là đỏ"; fi
  fi
  if [ $rc = 0 ]; then ROWS+=("$tier|$id|ĐẠT|${CNT_P:-}|${CNT_T:-}|$CNT_MODE|$sec|$CNT_S|")
  else
    fail=1; FAILED+=("$tier/$id"); RERUN+=("$(rerun_cmd "$tier" "$id")")
    ROWS+=("$tier|$id|ĐỎ|${CNT_P:-}|${CNT_T:-}|$CNT_MODE|$sec|$CNT_S|$(rerun_cmd "$tier" "$id")")
    echo "  [đỏ: log $lf; các dòng lỗi:]"; grep -a -E "FAIL|LỆCH|LOI |HONG|✗" "$lf" | head -20
  fi
}
not_up() { # not_up <tầng/bộ...>: bộ không chạy được vì dịch vụ không lên
  local i
  for i in "$@"; do fail=1; FAILED+=("${S_TIER[$i]}/${S_ID[$i]}"); ROWS+=("${S_TIER[$i]}|${S_ID[$i]}|ĐỎ||||0|0|$(rerun_cmd "${S_TIER[$i]}" "${S_ID[$i]}")"); RERUN+=("$(rerun_cmd "${S_TIER[$i]}" "${S_ID[$i]}")"); echo "  ĐỎ: dịch vụ không lên cho ${S_ID[$i]}"; done
}

pad() { local s=$1 w=$2; [ ${#s} -gt $w ] && s="${s:0:$((w-1))}…"; printf '%s%*s' "$s" $((w - ${#s})) ''; }
summary() {
  echo; echo "════ Tổng kết"
  echo "  $(pad Tầng 7) $(pad Bộ 34) $(pad KQ 6) $(pad 'Số ca' 16) $(pad Giây 5) Chạy lại bộ đỏ"
  local r tr id kq p t m s bo rr cell
  for r in "${ROWS[@]}"; do
    IFS='|' read -r tr id kq p t m s bo rr <<<"$r"
    if [ -n "$t" ]; then cell="$p/$t"; [ "${bo:-0}" != 0 ] && cell="$cell (+$bo bỏ)"; cell="$m$cell"; else cell="—"; fi
    case " ${UNCOUNTED[*]:-} " in *" $tr/$id "*) cell="KHÔNG ĐẾM ĐƯỢC" ;; esac   # chỉ bộ thoát 0 mà không đếm được (bộ đỏ vì lý do khác giữ "—")
    [ "$kq" = BỎ ] && cell="bỏ"
    echo "  $(pad "$tr" 7) $(pad "$id" 34) $(pad "$kq" 6) $(pad "$cell" 16) $(pad "$s" 5) $rr"
  done
  echo "  ── theo tầng (ca đếm theo khung/regex; bộ không có số ca không tính)"
  local ti nb nc ncf nr ns
  for ti in "${TIERS[@]}"; do
    nb=0; nc=0; nr=0; ns=0
    for r in "${ROWS[@]}"; do IFS='|' read -r tr id kq p t m s bo rr <<<"$r"; [ "$tr" = "$ti" ] || continue
      nb=$((nb + 1)); [ -n "$t" ] && nc=$((nc + t)); case "$kq" in ĐẠT|BỎ) ;; *) nr=$((nr + 1)) ;; esac; ns=$((ns + ${s:-0})); done
    [ $nb = 0 ] || echo "  $(pad "$ti" 7) $nb bộ, $nc ca, $nr đỏ, ${ns}s"
  done
  echo "  log từng bộ: $LOGDIR  (JSON khung: $REPORTS)"
  [ ${#RERUN[@]} -eq 0 ] || { echo "  Chạy lại riêng bộ đỏ:"; printf '    %s\n' "${RERUN[@]}"; }
  [ ${#UNCOUNTED[@]} -eq 0 ] || echo "  CẢNH BÁO: ${#UNCOUNTED[@]} bộ unit/api không đếm được ca (cột KHÔNG ĐẾM ĐƯỢC; STRICT_COUNT=1 thì đỏ): ${UNCOUNTED[*]}"
}

# ───────────────────────── Môi trường tích hợp (cho api) ─────────────────────────
SVCS=(t-go t-go-strict t-go-mock t-go-pin)
cleanup() {
  for s in "${SVCS[@]}"; do stop_svc "$s" 2>/dev/null; done
  if docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U "$DB_USER" >/dev/null 2>&1; then
    psql_c -d postgres -c "DROP DATABASE IF EXISTS $TEST_DB WITH (FORCE)" >/dev/null 2>&1 && ok "đã xoá CSDL $TEST_DB"
    [ "${DB_WAS_UP:-1}" = 0 ] && (cd "$ROOT" && docker compose stop >/dev/null 2>&1) && ok "đã tắt lại Postgres"
  fi
  rm -f "$RUN"/t-*.log "$ROOT"/frontend/.tmp-*.mjs
}
setup_db() {
  echo; echo "── Dựng môi trường kiểm thử cách ly"
  docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U "$DB_USER" >/dev/null 2>&1 && DB_WAS_UP=1 || DB_WAS_UP=0
  trap cleanup EXIT
  start_db || exit 1
  psql_c -d postgres -c "DROP DATABASE IF EXISTS $TEST_DB WITH (FORCE)" -c "CREATE DATABASE $TEST_DB" >/dev/null || exit 1
  psql_c -d "$TEST_DB" <"$ROOT/db/schema.sql" >/dev/null || exit 1
  ok "CSDL $TEST_DB đã nạp lược đồ"
  # JWT_SECRET dùng chung cho mọi dịch vụ kiểm thử: không phụ thuộc .env của máy chạy. Biến môi trường thắng .env.
  TEST_JWT=$(openssl rand -hex 48)
  # Địa chỉ hợp đồng của bộ thử: gói v3 mà fullnode giả (tests/fakes/fake-chain-v3.mjs, REAL_PKG) dựng theo JSON thật ở
  # tests/fixtures/v3-chain/world.json. KHÔNG lấy từ chain.env (gói production cũ, v2) hay backend-go/.env (môi trường local):
  # tx-binding.mjs dựng fullnode giả theo REAL_PKG; dịch vụ đọc địa chỉ khác thì mọi giao dịch giả bị từ chối "gọi hàm 0x…, cần 0x…".
  # Ép bằng TEST_CONTRACT_ADDRESS=0x… khi cần thử gói khác.
  TEST_CONTRACT=${TEST_CONTRACT_ADDRESS:-$(cd "$ROOT/tests" && node --input-type=module -e 'import { REAL_PKG } from "./fakes/fake-chain-v3.mjs"; console.log(REAL_PKG)')}
  [[ "$TEST_CONTRACT" =~ ^0x[0-9a-f]{64}$ ]] || { err "không xác định được địa chỉ gói v3 của fullnode giả (REAL_PKG): '$TEST_CONTRACT'"; exit 1; }
  export DB_NAME=$TEST_DB
  # Mật khẩu CSDL: worktree không có backend-go/.env (run.sh đọc ở đó); lấy từ $ROOT/.env (đã gitignore) nếu môi trường chưa đặt.
  if [ -z "${DB_PASSWORD:-}" ]; then DB_PASSWORD=$(grep -sE '^DB_PASSWORD=' "$ROOT/.env" | cut -d= -f2); [ -n "$DB_PASSWORD" ] && export DB_PASSWORD; fi
}

# Dịch vụ Go cho từng profile: tên, cổng, biến môi trường dịch vụ, URL thăm dò, biến cho bộ kiểm thử.
# Hạn mức nâng cao: không bộ nào khẳng định hành vi 429, để mặc định thì dính 429 ngẫu nhiên.
profile_conf() { # profile_conf <profile> -> đặt PF_SVC PF_PORT PF_ENV PF_HEALTH PF_RUNENV PF_TITLE
  # CHAIN_WATCH_INTERVAL_SEC=0: dịch vụ chung không quét lô lạ nền (làm lệch các ca đếm lời gọi chuỗi); tests/api/chain-watch.mjs tự bật dịch vụ riêng.
  local base="CONTRACT_ADDRESS=$TEST_CONTRACT JWT_SECRET=$TEST_JWT DB_NAME=$TEST_DB LOG_LEVEL=warn CHAIN_WATCH_INTERVAL_SEC=0"
  # Trần chống spam theo IP (docs/API.md): mọi yêu cầu của bộ kiểm thử chung một IP nên nâng ở đây; hành vi ở giá trị MẶC ĐỊNH do tests/api/spam-limits.mjs kiểm.
  local lim="RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000 REGISTER_RATE_PER_MIN=100000 REGISTER_TOTAL_PER_MIN=1000000 PUBLIC_CHAIN_RATE_PER_MIN=100000 PUBLIC_CHAIN_BURST=100000 PUBLIC_CHAIN_TOTAL_PER_MIN=1000000 WALLET_RATE_PER_MIN=0 AUTH_ADDR_RATE_PER_MIN=0 IPFS_READ_RATE_PER_MIN=0 BOX_READ_RATE_PER_MIN=0 BOX_CREATE_RATE_PER_MIN=0 ANSWER_RATE_PER_MIN=0 PIN_RATE_PER_MIN=0 PRESENTATION_RATE_PER_MIN=0 SHARE_VERIFY_RATE_PER_MIN=0 VERIFY_RECORD_RATE_PER_MIN=0 WRITE_RATE_PER_MIN=0 ITEMS_RATE_PER_MIN=0 REGISTER_DAILY_TOTAL=0"
  case "$1" in
    offline)      PF_SVC=t-go;        PF_PORT=4011; PF_TITLE="Go offline (:4011)"
                  PF_ENV="$base $lim VERIFY_ONCHAIN=false IPFS_PROVIDER=mock PINATA_JWT=" ;;
    strict-live)  PF_SVC=t-go-strict; PF_PORT=4098; PF_TITLE="Go nghiêm ngặt (:4098, fullnode thật)"
                  # Chuỗi thật nên phải hỏi gói thật (chain.env), không phải địa chỉ của fullnode giả: gói không tồn tại thì mọi lần đọc quyền trả 502.
                  local live; live=$(grep -E '^(CONTRACT_ADDRESS|CHAIN_FULLNODE|CHAIN_ID)=' "$ROOT/chain.env" | tr '\n' ' ')
                  PF_ENV="$base $live VERIFY_ONCHAIN=true IPFS_PROVIDER=mock PINATA_JWT=" ;;
    strict-fake)  PF_SVC=t-go-mock;   PF_PORT=4096; PF_TITLE="Go nghiêm ngặt-giả (:4096, fullnode giả :4099)"
                  PF_ENV="$base $lim VERIFY_ONCHAIN=true CHAIN_FULLNODE=http://localhost:4099/v1 IPFS_PROVIDER=mock PINATA_JWT=" ;;
    pinata-fake)  PF_SVC=t-go-pin;    PF_PORT=4013; PF_TITLE="Go pinata-giả (:4013, Pinata giả :4192)"
                  # IPFS_PROVIDER=pinata với Pinata + gateway GIẢ (pinata-check.mjs tự bật máy chủ giả ở :4192, không gọi Pinata thật).
                  PF_ENV="$base $lim VERIFY_ONCHAIN=false IPFS_PROVIDER=pinata PINATA_JWT=fake-jwt-test PINATA_API_URL=http://127.0.0.1:4192 IPFS_GATEWAY=http://127.0.0.1:4192/ipfs" ;;
  esac
  PF_HEALTH="http://localhost:$PF_PORT/api/health"
  PF_RUNENV="API_BASE=http://localhost:$PF_PORT/api GO_BASE=http://localhost:$PF_PORT/api DB_NAME=$TEST_DB PINATA_PORT=4192 JWT_SECRET=$TEST_JWT"
}

run_api_group() { # run_api_group <profile> <chỉ số bộ...>
  local prof=$1; shift
  profile_conf "$prof"
  start_svc "$PF_SVC" "$ROOT/backend-go" env "${GOCOV[@]}" $PF_ENV PORT=$PF_PORT ./run.sh
  if wait_up "$PF_HEALTH" "$PF_TITLE" 120; then
    local i
    for i in "$@"; do S_ENV[$i]="${S_ENV[$i]} $PF_RUNENV"; run_suite "$i"; done
  else not_up "$@"; fi
  stop_svc "$PF_SVC" 2>/dev/null
}

# ───────────────────────── Tham số ─────────────────────────
MODE=default; BUILD=1; LIST=0; PORCELAIN=0; ALL=0; CHANGED=0; INSTALL_HOOKS=0
ONLY=""; TIERSEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --quick)       MODE=quick ;;
    --integration) MODE=integration ;;
    --pre-push)    MODE=prepush ;;
    --changed)     CHANGED=1 ;;
    --all)         ALL=1 ;;
    --list)        LIST=1 ;;
    --install-hooks) INSTALL_HOOKS=1 ;;
    --porcelain)   PORCELAIN=1 ;;
    --only)        [ -n "${2:-}" ] || { err "--only cần danh sách: tầng/bộ, tên bộ hoặc bước cũ (contract service frontend deploy api chain)"; exit 2; }; ONLY="$2"; shift ;;
    --tier)        [ -n "${2:-}" ] || { err "--tier cần danh sách tầng: ${TIERS[*]}"; exit 2; }; TIERSEL="$2"; shift ;;
    -h|--help)     sed -n '2,35p' "$0"; exit 0 ;;
    *) err "đối số lạ: $1 (xem ./scripts/test.sh --help)"; exit 2 ;;
  esac
  shift
done

# make hooks: cài hook pre-push (gọi `test.sh --pre-push` = static + unit). Chỉ ghi vào .git (thư mục hooks), KHÔNG commit.
# HOOKS_DIR=<thư mục> để thử mà không đụng .git. Bỏ qua một lần: `git push --no-verify` hoặc SKIP_PREPUSH=1.
if [ $INSTALL_HOOKS = 1 ]; then
  hd=${HOOKS_DIR:-$(git -C "$ROOT" rev-parse --git-path hooks 2>/dev/null)}
  [ -n "$hd" ] || { err "không tìm thấy thư mục hooks của git"; exit 1; }
  case "$hd" in /*) ;; *) hd="$ROOT/$hd" ;; esac
  mkdir -p "$hd"
  cat >"$hd/pre-push" <<'HOOK'
#!/usr/bin/env bash
# pre-push cài bởi `make hooks` (vnu-trust/scripts/test.sh --install-hooks): chạy static + unit (~3-4 phút) trước khi đẩy.
# Bỏ qua một lần: git push --no-verify   hoặc   SKIP_PREPUSH=1 git push
# Tự bỏ qua (exit 0, in lý do) khi mọi commit sắp đẩy KHÔNG đụng vnu-trust/ (vd chỉ sửa khoá luận): kiểm thử không liên quan.
[ "${SKIP_PREPUSH:-0}" = 1 ] && exit 0
top=$(git rev-parse --show-toplevel) || exit 0
zero=0000000000000000000000000000000000000000
touched=0; seen=0
while read -r lref lsha rref rsha; do   # stdin của pre-push: <ref cục bộ> <sha cục bộ> <ref xa> <sha xa>
  [ -n "${lsha:-}" ] || continue
  seen=1                                # có ít nhất một ref được đẩy
  [ "$lsha" = "$zero" ] && continue     # xoá nhánh xa: không có commit nào được đẩy
  if [ "$rsha" = "$zero" ]; then range=("$lsha" --not --remotes); else range=("$rsha..$lsha"); fi
  files=$(git log --name-only --pretty=format: "${range[@]}" 2>/dev/null) || { touched=1; continue; }   # không xác định được khoảng => cứ chạy
  if [ -d "$top/vnu-trust" ]; then grep -q '^vnu-trust/' <<<"$files" && touched=1
  else grep -q . <<<"$files" && touched=1; fi
done
if [ $seen = 1 ] && [ $touched = 0 ]; then echo "pre-push: bỏ qua kiểm thử, không commit nào sắp đẩy đụng vnu-trust/"; exit 0; fi
for d in vnu-trust .; do
  [ -x "$top/$d/scripts/test.sh" ] && exec "$top/$d/scripts/test.sh" --pre-push
done
exit 0
HOOK
  chmod +x "$hd/pre-push"
  ok "đã cài $hd/pre-push (gọi test.sh --pre-push)"
  exit 0
fi

GOCOV=()
GO_TEST_ARGS="./..."
if [ "${GO_COVER:-0}" = 1 ]; then
  COVDIR="$ROOT/.run/cover-go"; rm -rf "$COVDIR"; mkdir -p "$COVDIR/int" "$COVDIR/unit"
  GOCOV=("GOFLAGS=-mod=mod -cover -covermode=atomic -coverpkg=./..." "GOCOVERDIR=$COVDIR/int")
  GO_TEST_ARGS="-count=1 -cover -covermode=atomic -coverpkg=./... ./... -args -test.gocoverdir=$COVDIR/unit"
fi

discover
validate_suites || exit 2
sort_suites

# Chọn bộ
if [ -n "$ONLY" ]; then for tok in ${ONLY//,/ }; do select_token "$tok"; done
elif [ -n "$TIERSEL" ]; then for tok in ${TIERSEL//,/ }; do select_tier "$tok"; done
elif [ $CHANGED = 1 ]; then select_changed
else
  case "$MODE" in
    quick)       select_tier static; select_tier unit; select_tier repo nobuild; BUILD=0 ;;
    prepush)     select_tier static; select_tier unit; BUILD=0 ;;
    integration) for i in "${!S_ID[@]}"; do [ "${S_TIER[$i]}" = api ] || { [ "${S_TIER[$i]}" = repo ] && [ "${S_NEEDS[$i]}" = build ]; } && want_idx "$i"; done ;;
    default)     select_tier static; select_tier unit; select_tier repo; select_tier api; [ $ALL = 1 ] && select_tier system ;;
  esac
fi
[ $CHANGED = 1 ] && [ -n "${ONLY}${TIERSEL}" ] && { err "--changed không đi cùng --only/--tier"; exit 2; }

# Danh sách chọn theo thứ tự đã sắp
SEL=(); for i in "${IDX[@]}"; do [ -n "${WANT[$i]:-}" ] && SEL+=("$i"); done

if [ $LIST = 1 ]; then
  for i in "${SEL[@]}"; do
    if [ $PORCELAIN = 1 ]; then printf '%s\t%s\t%s\t%s\t%s\n' "${S_TIER[$i]}" "${S_ID[$i]}" "${S_FILE[$i]}" "${S_PROFILE[$i]:--}" "${S_NEEDS[$i]:--}"
    else printf '  %-7s %-34s %-12s %s\n' "${S_TIER[$i]}" "${S_ID[$i]}" "${S_PROFILE[$i]:-}" "${S_FILE[$i]}"; fi
  done
  [ $PORCELAIN = 1 ] || { print_notes; echo "  ${#SEL[@]} bộ"; }
  exit 0
fi

# Không chọn được bộ nào: nói thẳng, KHÔNG in "TẤT CẢ ĐẠT" (chưa chạy gì thì chưa đạt gì). Đặt TRƯỚC khi dọn log/báo cáo để một lượt rỗng
# (kể cả test.sh --changed do ci-plan-check gọi từ trong một lượt đang chạy) không xoá nhật ký của lượt khác.
if [ ${#SEL[@]} -eq 0 ]; then
  [ $CHANGED = 1 ] && print_notes
  if [ $CHANGED = 1 ]; then echo "KHÔNG CÓ GÌ ĐỂ CHẠY (so với $CHANGED_BASE_LABEL)"; else echo "KHÔNG CÓ GÌ ĐỂ CHẠY (không chọn được bộ nào)"; fi
  exit 0
fi

# Bảng tất cả bộ đã khám phá (không phụ thuộc lựa chọn): bộ kiểm mồ côi (tests/static/orphan-check.mjs) đọc.
mkdir -p "$LOGDIR" "$REPORTS"; rm -f "$LOGDIR"/*.log "$LOGDIR"/*.full "$REPORTS"/*.json
ALL_LIST="$LOGDIR/suites.tsv"; : >"$ALL_LIST"
for i in "${IDX[@]}"; do printf '%s\t%s\t%s\n' "${S_TIER[$i]}" "${S_ID[$i]}" "${S_FILE[$i]}" >>"$ALL_LIST"; done
export TEST_REPORT_DIR="$REPORTS" TEST_SUITES_FILE="$ALL_LIST"

[ $CHANGED = 1 ] && print_notes
echo "Kho IPFS: mock (ép cho kiểm thử). Chạy ${#SEL[@]} bộ."

# Phân loại theo nhu cầu hạ tầng, giữ thứ tự
NEED_DB=0; for i in "${SEL[@]}"; do [ "${S_TIER[$i]}" = api ] && NEED_DB=1; done

for ti in static unit repo; do
  for i in "${SEL[@]}"; do
    [ "${S_TIER[$i]}" = "$ti" ] || continue
    if [ "${S_NEEDS[$i]}" = build ] && [ "$BUILD" = 0 ]; then continue; fi
    run_suite "$i"
  done
done

if [ $NEED_DB = 1 ]; then
  setup_db
  for prof in "${API_PROFILES[@]}"; do
    grp=(); for i in "${SEL[@]}"; do [ "${S_TIER[$i]}" = api ] && [ "${S_PROFILE[$i]}" = "$prof" ] && grp+=("$i"); done
    [ ${#grp[@]} -gt 0 ] || continue
    # bộ cần mạng khi SKIP_LIVE_CHAIN=1: ghi BỎ, không dựng dịch vụ chỉ để bỏ
    if [ "$prof" = strict-live ] && [ "${SKIP_LIVE_CHAIN:-0}" = 1 ]; then for i in "${grp[@]}"; do run_suite "$i"; done; continue; fi
    run_api_group "$prof" "${grp[@]}"
  done
  echo; echo "── Dọn dẹp"
  cleanup; trap - EXIT
fi

for i in "${SEL[@]}"; do [ "${S_TIER[$i]}" = system ] && run_suite "$i"; done

if [ "${GO_COVER:-0}" = 1 ]; then
  echo; echo "── Độ phủ Go (chỉ in, không ảnh hưởng kết quả)"
  rm -f "$ROOT/backend-go/bin/server"   # bản -cover: để dev.sh/run.sh build lại bản thường
  echo "số lần khởi động Go: 4; tệp covmeta: $(ls "$COVDIR/int" | grep -c '^covmeta'), covcounters: $(ls "$COVDIR/int" | grep -c '^covcounters')"
  echo "[tích hợp]"; go tool covdata percent -i="$COVDIR/int"
  echo "[unit]";     go tool covdata percent -i="$COVDIR/unit"
  echo "[gộp]";      go tool covdata percent -i="$COVDIR/int,$COVDIR/unit"
  go tool covdata textfmt -i="$COVDIR/int,$COVDIR/unit" -o "$COVDIR/all.txt" \
    && (cd "$ROOT/backend-go" && go tool cover -func="$COVDIR/all.txt" > "$COVDIR/func.txt"; tail -1 "$COVDIR/func.txt"
        echo "[40 hàm phủ thấp nhất (>0 câu lệnh) trong handlers/services/chain]"
        grep -E '/(handlers|services|chain)/' "$COVDIR/func.txt" | sort -t$'\t' -k3 -n -k3 | awk '{p=$NF; sub("%","",p); print p+0, $0}' | sort -n | head -40 | cut -d' ' -f2-)
fi
summary
# Bộ BỎ không im lặng: CI in ::warning:: cho từng bộ (không làm đỏ); dòng cuối liệt kê bộ BỎ kèm lý do.
if [ "${GITHUB_ACTIONS:-}" = true ]; then for n in "${SKIPPED[@]+"${SKIPPED[@]}"}"; do echo "::warning::bộ BỎ $n"; done; fi
skipnote=""; [ ${#SKIPPED[@]} -eq 0 ] || skipnote=" (BỎ ${#SKIPPED[@]} bộ: $(IFS=';'; echo "${SKIPPED[*]}" | sed 's/;/; /g'))"
echo; [ $fail = 0 ] && echo "TẤT CẢ ĐẠT$skipnote" || echo "THẤT BẠI: ${FAILED[*]}$skipnote"
exit $fail
