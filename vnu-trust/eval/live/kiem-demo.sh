#!/usr/bin/env bash
# Bộ lệnh KIỂM CHỈ ĐỌC cho buổi demo VNU-Trust trên production (không gửi giao dịch, không cần khoá).
# Dùng:  source eval/live/kiem-demo.sh   rồi gọi:  kiem_giup   (tài liệu: docs/DEMO.md mục C)
# Bộ tài khoản đọc từ bảng tổng quan của tệp TAI-KHOAN.md (BO=…; mặc định bộ mới ~/flow-demo-aptos,
# bộ cũ dùng lại: BO=~/vnu-trust-demo/TAI-KHOAN.md). Chỉ đọc cột địa chỉ, không đọc ô bí mật.
# Mỗi lời gọi chuỗi nghỉ 1 giây (fullnode công khai giới hạn tần suất).

FN=${FN:-https://api.testnet.aptoslabs.com/v1}
API=${API:-https://vnu-trust-go.onrender.com/api}
P=${P:-0x6d9b64dc728b78814222f1fa295f98317f720fdc4caaf1f15f4a2143b476ac14}
_KD=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
NOBLE=${NOBLE:-$_KD/frontend/node_modules/@noble/hashes/sha3.js}
BO=${BO:-$HOME/flow-demo-aptos/TAI-KHOAN.md}

# --- tiện ích chung ---------------------------------------------------------
view(){ # view <module::hàm> '<đối số JSON, cách nhau dấu phẩy>'
  curl -s -X POST "$FN/view" -H 'content-type: application/json' \
    -d "{\"function\":\"$P::$1\",\"type_arguments\":[],\"arguments\":[${2:-}]}"; echo; sleep 1; }
unhex(){ local h=${1#0x}; [ -z "$h" ] && { echo "(rỗng)"; return; }; echo "$h" | xxd -r -p; echo; }
tohex(){ printf '0x%s\n' "$(printf %s "$1" | xxd -p -c999)"; }
ngay(){ [ "${1:-0}" = 0 ] && echo "không hạn" || date -d "@$1" '+%H:%M:%S %d/%m/%Y'; }
so_du(){ # so_du <địa chỉ>  → APT
  local o; o=$(curl -s "$FN/accounts/$1/balance/0x1::aptos_coin::AptosCoin" | tr -d '"')
  [[ "$o" =~ ^[0-9]+$ ]] && echo "$o octas = $(awk "BEGIN{printf \"%.4f\", $o/1e8}") APT" || echo "chưa có tài khoản trên chuỗi (0 APT)"; }
mat_na(){ # mat_na <số> → tên các loại văn bằng
  local m=$1 o=""; local -a T=("Bằng cử nhân" "Bằng thạc sĩ" "Bằng tiến sĩ" "Bảng điểm" "Chứng chỉ ngắn hạn" "Chứng chỉ uỷ quyền")
  for i in 0 1 2 3 4 5; do (( (m >> i) & 1 )) && o+="${T[$i]}, "; done; echo "${o%, }"; }
bam_json(){ # đọc JSON từ stdin, in 0x + SHA3-256(JSON tất định: khoá sắp xếp, không khoảng trắng)
  node -e '
const {sha3_256}=require(process.argv[1]);
const c=v=>v===null||typeof v!=="object"?JSON.stringify(v):Array.isArray(v)?"["+v.map(c).join(",")+"]":"{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+c(v[k])).join(",")+"}";
let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);const d=j&&j.success!==undefined&&j.data!==undefined?j.data:j;
console.log("0x"+Buffer.from(sha3_256(new TextEncoder().encode(c(d)))).toString("hex"))})' "$NOBLE"; }

# --- số liệu toàn hệ thống --------------------------------------------------
so_lieu(){ curl -s "$API/stats" | jq '(.data // .) | {
  "Quản trị viên đang hoạt động / từng cấp": "\(.activeAdmins) / \(.admins)",
  "Đơn vị cấp đang hoạt động / từng phê duyệt": "\(.activeIssuers) / \(.issuers)",
  "DID đang hoạt động / tổng trên chuỗi": "\(.activeDids) / \(.dids)",
  "Số lô (gốc Merkle) trên chuỗi": .batches,
  "Văn bằng (chỉ mục CSDL)": .credentials,
  "Phiên bản sổ cái": .ledgerVersion }'; }

# --- danh tính (DID) --------------------------------------------------------
did(){ # did <địa chỉ>: bản ghi DID trên chuỗi + tải tài liệu từ IPFS + tự băm và so
  local a=$1 r; r=$(view did_registry::get_did_by_owner "\"$a\"")   # trả MỘT struct DIDRecord
  if ! echo "$r" | jq -e '.[0].did_string' >/dev/null 2>&1; then echo "Chưa có DID trên chuỗi: $r"; return 1; fi
  local d c h s v; d=$(echo "$r" | jq -r '.[0].did_string'); c=$(echo "$r" | jq -r '.[0].document_cid'); h=$(echo "$r" | jq -r '.[0].document_hash')
  s=$(echo "$r" | jq -r '.[0].status'); v=$(echo "$r" | jq -r '.[0].version')
  local cid; cid=$(unhex "$c")
  echo "DID           : $(unhex "$d")"
  echo "Trạng thái    : $s ($( case $s in 1) echo 'đang hoạt động';; 2) echo 'bị khoá';; 3) echo 'đã thu hồi';; esac))   Phiên bản: $v"
  echo "CID tài liệu  : $cid"
  echo "Băm trên chuỗi: $h"
  local mine; mine=$(curl -s "$API/ipfs/$cid" | bam_json)
  echo "Băm tự tính   : $mine   → $([ "$mine" = "$h" ] && echo KHỚP || echo 'KHÔNG KHỚP')"
  echo "Dịch vụ tự kiểm: $(curl -s "$API/did/by-address/$a" | jq -c '(.data // .) | {integrityOk, source, status, version}')"
}
tai_lieu_did(){ curl -s "$API/ipfs/$1" | jq '(.data // .)'; }   # tai_lieu_did <CID>: in nguyên tài liệu DID

# --- vai trò ----------------------------------------------------------------
vai_tro(){ # vai_tro <địa chỉ>
  local a=$1
  echo "Quản trị viên đang hoạt động: $(view authority::is_active_admin "\"$a\"")"
  echo "Đơn vị cấp đang hoạt động   : $(view authority::is_active_issuer "\"$a\"")"
  echo "Được uỷ quyền tiếp          : $(view authority::can_delegate "\"$a\"")"
  echo "Đơn vị cha (0x0 = không có) : $(view authority::get_delegator "\"$a\"")"
  local r; r=$(view authority::get_role "\"$a\"")   # trả MỘT struct RoleRecord
  if echo "$r" | jq -e '.[0].owner' >/dev/null 2>&1; then
    local m e st; m=$(echo "$r" | jq -r '.[0].vc_type_mask|tonumber'); e=$(echo "$r" | jq -r '.[0].expires_at'); st=$(echo "$r" | jq -r '.[0].status')
    echo "Bản ghi vai trò (get_role)  : $r"
    echo "  người duyệt : $(echo "$r" | jq -r '.[0].approved_by')"
    echo "  mặt nạ $m   : $( [ "$m" = 0 ] && echo 'quản trị viên (mặt nạ 0)' || mat_na "$m")"
    echo "  CID chứng thư: $(unhex "$(echo "$r" | jq -r '.[0].delegation_vc_cid')")"
    echo "  hạn         : $(ngay "$e")"
    echo "  trạng thái  : $st ($( case $st in 1) echo 'đang hoạt động';; 2) echo 'đã thu hồi';; 3) echo 'tạm ngưng';; esac))"
  else echo "Chưa từng có vai trò (get_role: $r)"; fi
}

# --- văn bằng ---------------------------------------------------------------
danh_sach_tt(){ # danh_sach_tt <địa chỉ đơn vị cấp>: đếm bit của đơn vị
  local r; r=$(view status_list::get_list_meta "\"$1\"")
  echo "$r" | jq -r '"có danh sách: \(.[0]) · đã cấp (chỉ số kế tiếp): \(.[1]) · thu hồi: \(.[2]) · tạm ngưng: \(.[3]) · phiên bản: \(.[4]) · cập nhật: \(.[5])"'; }
trang_thai(){ # trang_thai <địa chỉ đơn vị cấp> <chỉ số>
  view status_list::get_status "\"$1\",\"$2\"" | jq -r '"đã cấp: \(.[0]) · thu hồi: \(.[1]) · tạm ngưng: \(.[2])"'; }
goc(){ # goc <gốc Merkle 0x…64>: bản ghi lô
  local r; r=$(view vc_anchor::get_root "\"$1\"")
  # get_root: (tồn tại, người neo, loại, bắt đầu, số lượng, lúc neo, thu hồi, lúc thu hồi, người thu hồi, mã lý do)
  echo "$r" | jq -r '"tồn tại: \(.[0]) · người neo: \(.[1]) · loại (bit): \(.[2]) · số văn bằng: \(.[4]) · thu hồi cả lô: \(.[6])"'
  local th; th=$(echo "$r" | jq -r '.[7]')
  echo "neo lúc: $(ngay "$(echo "$r" | jq -r '.[5]')")   thu hồi lúc: $([ "$th" = 0 ] && echo 'chưa thu hồi' || ngay "$th")"
  echo "$r" | jq -r '"chỉ số trạng thái của lô: từ \(.[3]), gồm \(.[4]) chỉ số liên tiếp"'; }
van_bang(){ # van_bang <urn:uuid:…>: tra chỉ mục công khai (không có nội dung) rồi đối chiếu chuỗi
  local r; r=$(curl -s --get "$API/lookup" --data-urlencode "q=$1")
  echo "$r" | jq '(.data // .)'
  local root; root=$(echo "$r" | jq -r '(.data // .).result.merkleRoot // empty')
  [ -n "$root" ] && { echo "--- đối chiếu chuỗi cho gốc $root"; goc "$root"; }; }
giao_dich(){ # giao_dich <mã giao dịch 0x…>
  curl -s "$FN/transactions/by_hash/$1" | jq '{thanh_cong: .success, vm_status, nguoi_gui: .sender, ham: .payload.function, tham_so: .payload.arguments, phi_gas: .gas_used, thoi_diem: ((.timestamp|tonumber)/1e6|floor|todate)}'; }

# --- cả bộ tài khoản (bảng tổng quan trong $BO: | MÃ | TÊN | VAI TRÒ | `0x…` | …) ---
ds_vi(){ # in "MÃ<TAB>TÊN<TAB>ĐỊA CHỈ" cho mọi dòng bảng có địa chỉ đầy đủ (chỉ đọc bảng tổng quan: dừng ở dòng --- hoặc khối mã đầu tiên)
  [ -f "$BO" ] || { echo "Thiếu $BO" >&2; return 1; }
  awk -F'|' '/^(```|---$)/{exit} /^\| *[A-Za-z0-9]+ *\|/ && match($0,/0x[0-9a-fA-F]{64}/){
    ma=$2; ten=$3; gsub(/^ +| +$/,"",ma); gsub(/^ +| +$/,"",ten); print ma "\t" ten "\t" substr($0,RSTART,RLENGTH)}' "$BO"; }
kiem_ca_bo(){
  local n=0
  while IFS=$'\t' read -r ma ten dc; do
    n=$((n+1)); echo "=== $ma · $ten · $dc"
    echo "Số dư : $(so_du "$dc")"
    echo "DID   : $(view did_registry::has_active_did "\"$dc\"") (has_active_did)"
  done < <(ds_vi)
  [ "$n" -gt 0 ] || echo "Chưa có ví nào có địa chỉ trong bảng tổng quan của $BO"; }

kiem_giup(){ cat <<'EOF'
so_lieu                         số liệu toàn hệ thống (/api/stats)
so_du <địa chỉ>                 số dư APT
did <địa chỉ>                   DID + CID + tự băm tài liệu và so với chuỗi
tai_lieu_did <CID>              in tài liệu DID
vai_tro <địa chỉ>               quyền trên chuỗi (admin/issuer, mặt nạ, hạn, trạng thái, đơn vị cha)
danh_sach_tt <đơn vị cấp>       đếm đã cấp / thu hồi / tạm ngưng của đơn vị
trang_thai <đơn vị cấp> <số>    bit của một chỉ số trạng thái
goc <gốc Merkle>                bản ghi lô + các chỉ số của lô
van_bang <urn:uuid:…>           tra mã văn bằng (chỉ mục công khai) rồi đối chiếu chuỗi
giao_dich <mã giao dịch>        hàm, người gửi, tham số, thành công
ds_vi                           liệt kê MÃ / TÊN / ĐỊA CHỈ đọc từ bảng tổng quan của $BO
kiem_ca_bo                      số dư + DID của mọi ví trong bảng đó
view <module::hàm> '<đối số>'   gọi thẳng một hàm view bất kỳ
EOF
}
