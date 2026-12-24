# Doc tests/impact.map: tep doi -> dich can chay. Dung chung boi scripts/test.sh (--changed) va scripts/ci-plan.sh.
# Nap bang:  . tests/lib/impact.sh ; impact_load tests/impact.map
# Dung:
#   impact_resolve <tep tuong doi vnu-trust/ hoac .github/...>   -> in "<dich>" moi dong mot dich; dong "SENSITIVE" neu nhay cam;
#                                                                  khong khop luat nao: in "UNMATCHED"
# Cu phap tep map (moi dong): <glob>  ->|=>  dich[,dich...]  [; SENSITIVE]
#   "->" cong don: moi dong khop deu duoc cong. "=>" mac dinh: chi dung khi KHONG co dong "->" nao khop tep do.
#   NGOAI LE: dong "->" chi co dich `tsc` la LOP KIEM KIEU, khong tinh la "da khop": luat "=>" van ap (frontend/src/lib/vcid.ts ra tsc + ts).
#   glob theo `[[ == ]]` cua bash: "*" khop ca dau "/"; nhieu glob noi bang "|". Dong trong va dong bat dau bang "#" bi bo qua.
IMPACT_GLOBS=(); IMPACT_OPS=(); IMPACT_TARGETS=(); IMPACT_SENS=()

impact_load() {
  IMPACT_GLOBS=(); IMPACT_OPS=(); IMPACT_TARGETS=(); IMPACT_SENS=()
  local line glob op rest sens re='^([^[:space:]]+)[[:space:]]+(->|=>)[[:space:]]+(.*)$'
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%%#*}"; line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
    [ -n "$line" ] || continue
    if [[ "$line" =~ $re ]]; then
      glob=${BASH_REMATCH[1]}; op=${BASH_REMATCH[2]}; rest=${BASH_REMATCH[3]}; sens=0
      if [[ "$rest" == *";"* ]]; then
        [[ "$rest" =~ \;[[:space:]]*SENSITIVE ]] && sens=1
        rest=${rest%%;*}
      fi
      rest="${rest//[[:space:]]/}"
      IMPACT_GLOBS+=("$glob"); IMPACT_OPS+=("$op"); IMPACT_TARGETS+=("$rest"); IMPACT_SENS+=("$sens")
    else
      echo "impact.map: dong sai cu phap: $line" >&2; return 1
    fi
  done <"$1"
}

_impact_match() { # _impact_match <tep> <glob|glob...>
  local g IFS='|' rc=1
  set -f   # khong de bash mo rong "*" thanh ten tep that
  for g in $2; do
    # shellcheck disable=SC2053
    [[ "$1" == $g ]] && { rc=0; break; }
  done
  set +f
  return $rc
}

impact_resolve() {
  local f=$1 i hit=0 sens=0 t
  local -a add=() dflt=()
  for i in "${!IMPACT_GLOBS[@]}"; do
    _impact_match "$f" "${IMPACT_GLOBS[$i]}" || continue
    if [ "${IMPACT_OPS[$i]}" = "->" ]; then
      [ "${IMPACT_TARGETS[$i]}" = tsc ] || hit=1   # luat chi-tsc la lop phu, khong che luat "=>" mac dinh
      add+=("${IMPACT_TARGETS[$i]}")
    else dflt+=("${IMPACT_TARGETS[$i]}"); fi
    [ "${IMPACT_SENS[$i]}" = 1 ] && sens=1
  done
  [ $hit = 1 ] || { [ ${#dflt[@]} -gt 0 ] && add+=("${dflt[@]}"); }   # += : giữ cả đích chi-tsc đã gom ở trên
  [ ${#add[@]} -gt 0 ] || { echo UNMATCHED; return 0; }
  for t in "${add[@]}"; do tr ',' '\n' <<<"$t"; done | sort -u
  [ $sens = 1 ] && echo SENSITIVE
  return 0
}
