# -*- coding: utf-8 -*-
"""vnu::status_list - danh sach trang thai kieu W3C Bitstring Status List.

Doc truc tiep sources/status_list.move. Dan `[:dong]` trong flow la dong trong
sources/status_list.move luc viet bo sinh.
"""
from model import F, S, M

BAD_BATCH = ("E_INVALID_BATCH", 3011, "lo rong, qua 256 chi so (MAX_BATCH), hoac chi so khong tang nghiem ngat")
REASON_LONG = ("E_REASON_TOO_LONG", 3024, "ly do dai qua 64 byte (MAX_REASON_BYTES)")
LIST_NF = ("E_LIST_NOT_FOUND", 3022, "issuer chua co danh sach trang thai")
NOT_STATUS_AUTH = ("E_NOT_STATUS_AUTHORITY", 3025, "nguoi goi khong phai chinh issuer, admin, hay issuer cha hien hanh cua issuer")
OUT_OF_RANGE = ("E_INDEX_OUT_OF_RANGE", 3020, "chi so >= LIST_SIZE = 131072")
INDEX_USED = ("E_INDEX_USED", 3021, "chi so da cap (ke ca trung trong cung lo)")
INDEX_NOT_USED = ("E_INDEX_NOT_USED", 3026, "chi so chua cap cho VC nao, hoac issuer chua co danh sach")
VC_REVOKED = ("E_VC_ALREADY_REVOKED", 3004, "chi so da thu hoi")
VC_SUSP = ("E_VC_SUSPENDED", 3027, "chi so dang tam ngung")
BAD_PURPOSE = ("E_INVALID_PURPOSE", 3023, "purpose ngoai {0, 1, 2}")

ADMIN_GATE = [
    ("E_DID_NOT_ACTIVE", 2003, "DID cua nguoi goi khong ACTIVE (qua authority)"),
    ("E_ADMIN_NOT_ACTIVE", 1010, "khong co ban ghi admin ACTIVE va khong phai root"),
]
# authority::assert_can_manage_own_vcs: did_registry::assert_owner_active + ban ghi issuer ACTIVE.
OWN_GATE = [
    ("E_OWNER_NOT_EXISTS", 2006, "nguoi goi chua co DID (qua did_registry)"),
    ("E_DID_NOT_ACTIVE", 2003, "DID cua nguoi goi khong ACTIVE"),
    ("E_ISSUER_NOT_ACTIVE", 1006, "ban ghi issuer cua nguoi goi dang SUSPENDED hoac REVOKED (M-06)"),
]

CHANGE_ERRORS = [BAD_BATCH, REASON_LONG, LIST_NF, NOT_STATUS_AUTH] + OWN_GATE


COMMON_CHECKS = [
    ["check", "assert_batch: 1..256 chi so, tang nghiem ngat", "E_INVALID_BATCH (3011)   [:286]"],
    ["check", "assert_reason: len(reason) <= 64", "E_REASON_TOO_LONG (3024)   [:287]"],
    ["check", "issuer co danh sach", "E_LIST_NOT_FOUND (3022)   [:289]"],
]
OWN_OR_PARENT_CHECKS = [
    ["check", "quyen (assert_can_change): caller == issuer -> assert_can_manage_own_vcs; admin/root -> duoc; con lai phai la issuer cha hien hanh roi assert_can_manage_own_vcs",
     "E_NOT_STATUS_AUTHORITY (3025) / E_OWNER_NOT_EXISTS (2006) / E_DID_NOT_ACTIVE (2003) / E_ISSUER_NOT_ACTIVE (1006)   [:290, :324-336]"],
]
ADMIN_ONLY_CHECKS = [
    ["check", "quyen (assert_can_change): CHI root hoac admin ACTIVE",
     "E_DID_NOT_ACTIVE (2003) / E_ADMIN_NOT_ACTIVE (1010)   [:290, :325-328]"],
]
APPLY_STEPS = [
    ["step", "voi tung chi so: can_apply -> doi bit va dua vao changed, khong thi dua vao skipped (KHONG abort)   [:297-315]"],
    ["write", "version += 1; updated_at = now   [:317-318]"],
    ["event", "StatusChangedEvent{issuer, action, changed, skipped, reason, by = caller, at}   [:319]"],
]


def _entry(name, action_const, lines, errors, flow, note):
    return F(name, "entry", params="caller: &signer, issuer: address, indices: vector<u64>, reason: vector<u8>",
             acq="StatusRegistry", errors=errors, events=["StatusChangedEvent"],
             reads=["StatusRegistry.lists", "Authority", "DelegationRegistry", "DIDRegistry"],
             writes=["IssuerList.revoked / suspended (bit)", "IssuerList.*_count",
                     "IssuerList.version", "IssuerList.updated_at"],
             calls=["std::signer::address_of", "status_list::change"],
             flow=[["step", "change(address_of(caller), issuer, indices, reason, %s)   [status_list.move:%s]" % (action_const, lines)]]
                  + flow,
             note=note)


FUNCTIONS = [
    F("init_module", "private", params="publisher: &signer",
      creates=["StatusRegistry @vnu"],
      calls=["aptos_std::smart_table::new", "std::move_to"],
      flow=[["step", "move_to(publisher, StatusRegistry{lists: rong})"]],
      note="status_list.move:92. Chay o lan PUBLISH dau cua goi v2."),

    # ---------- entry ----------
    _entry("revoke", "ACTION_REVOKE", "99-105",
           CHANGE_ERRORS, COMMON_CHECKS + OWN_OR_PARENT_CHECKS + APPLY_STEPS,
           "Thu hoi VINH VIEN cac chi so cua `issuer`. Quyen: issuer tu xu ly, admin/root, hoac issuer cha hien hanh. "
           "Chi so khong thu hoi duoc thi bi BO QUA (skipped), khong abort ca lo."),
    _entry("suspend", "ACTION_SUSPEND", "109-115",
           CHANGE_ERRORS, COMMON_CHECKS + OWN_OR_PARENT_CHECKS + APPLY_STEPS,
           "Tam ngung cac chi so cua `issuer` (mo lai duoc, nhung CHI admin/root). Cung luat quyen voi revoke."),
    _entry("reinstate", "ACTION_REINSTATE", "120-126",
           [BAD_BATCH, REASON_LONG, LIST_NF] + ADMIN_GATE,
           COMMON_CHECKS + ADMIN_ONLY_CHECKS + APPLY_STEPS,
           "Mo lai cac chi so dang tam ngung. CHI admin dang hoat dong hoac root: issuer tu ngung roi tu mo "
           "la ne kiem toan. Chi so da thu hoi khong mo lai duoc (bi bo qua)."),

    # ---------- friend ----------
    F("assert_batch", "friend", params="indices: &vector<u64>",
      errors=[BAD_BATCH],
      calls=["std::vector::length", "std::vector::borrow"],
      flow=[["check", "1 <= len(indices) <= 256 (MAX_BATCH)", "E_INVALID_BATCH (3011)   [:134]"],
            ["check", "moi chi so > chi so truoc (tang NGHIEM NGAT, chan trung lap o O(n))", "E_INVALID_BATCH (3011)   [:137]"]],
      note=("Ben goi: vc_anchor::anchor_batch; status_list::change. Tran la 256 (MAX_BATCH), "
            "khong phai 100 nhu chu thich cu trong errors.move.")),
    F("assert_reason", "friend", params="reason: &vector<u8>",
      errors=[REASON_LONG],
      calls=["std::vector::length"],
      flow=[["check", "len(reason) <= 64 (MAX_REASON_BYTES)", "E_REASON_TOO_LONG (3024)   [:144]"]],
      note="Ben goi: vc_anchor::admin_revoke_root; status_list::change."),
    F("mark_used", "friend", params="issuer: address, indices: &vector<u64>", acq="StatusRegistry",
      errors=[OUT_OF_RANGE, INDEX_USED],
      reads=["StatusRegistry.lists"],
      writes=["StatusRegistry.lists[issuer] (tao neu chua co)", "IssuerList.used (bit)",
              "IssuerList.used_count", "IssuerList.version", "IssuerList.updated_at"],
      creates=["IssuerList (khi issuer chua co danh sach)"],
      calls=["aptos_std::smart_table::contains", "aptos_std::smart_table::add",
             "aptos_std::smart_table::new", "aptos_std::smart_table::borrow_mut",
             "std::vector::length", "std::vector::borrow", "status_list::get_bit",
             "status_list::set_bit", "aptos_framework::timestamp::now_seconds"],
      flow=[["write", "NEU issuer chua co danh sach thi tao IssuerList{used, revoked, suspended: rong; 3 bo dem = 0; version = 0}   [:152-163]"],
            ["step", "voi tung chi so trong lo   [:167]"],
            ["check", "index < LIST_SIZE (131072)", "E_INDEX_OUT_OF_RANGE (3020)   [:169]"],
            ["check", "bit used cua index dang tat", "E_INDEX_USED (3021)   [:170]"],
            ["write", "set_bit(used, index, true)   [:171]"],
            ["write", "used_count += n; version += 1; updated_at = now   [:174-176]"]],
      note=("Ben goi: vc_anchor::anchor_batch, vc_anchor::reissue. Abort giua vong lap thi ca giao "
            "dich hoan nguyen. Tao danh sach lan dau o day, khong co entry khoi tao rieng.")),
    F("revoke_for_reissue", "friend",
      params="old_issuer: address, old_index: u64, by: address", acq="StatusRegistry",
      errors=[INDEX_NOT_USED, VC_REVOKED, VC_SUSP],
      events=["StatusChangedEvent"],
      reads=["StatusRegistry.lists"],
      writes=["IssuerList.revoked (bit)", "IssuerList.revoked_count", "IssuerList.version",
              "IssuerList.updated_at"],
      calls=["aptos_std::smart_table::contains", "aptos_std::smart_table::borrow_mut",
             "status_list::get_bit", "status_list::set_bit",
             "aptos_framework::timestamp::now_seconds", "aptos_framework::event::emit"],
      flow=[["check", "old_issuer da co danh sach", "E_INDEX_NOT_USED (3026)   [:185]"],
            ["check", "bit used cua old_index dang bat", "E_INDEX_NOT_USED (3026)   [:187]"],
            ["check", "bit revoked dang tat", "E_VC_ALREADY_REVOKED (3004)   [:188]"],
            ["check", "bit suspended dang tat", "E_VC_SUSPENDED (3027)   [:189]"],
            ["write", "set_bit(revoked, old_index, true); revoked_count += 1   [:191-192]"],
            ["write", "version += 1; updated_at = now   [:194-195]"],
            ["event", "StatusChangedEvent{action = 0, changed = [old_index], skipped = [], reason = 'replaced', by}   [:196]"]],
      note=("Ben goi: vc_anchor::reissue. KHONG kiem quyen (reissue da kiem). Thu hoi MOT chi so, ly do "
            "'replaced'. Chi so dang tam ngung bi tu choi (3027).")),
    F("is_used", "public", params="issuer: address, index: u64", ret="bool", acq="StatusRegistry",
      reads=["StatusRegistry.lists", "IssuerList.used"],
      calls=["aptos_std::smart_table::contains", "aptos_std::smart_table::borrow", "status_list::get_bit"],
      flow=[["branch", "StatusRegistry khong ton tai, hoac issuer chua co danh sach -> false   [:209-211]"],
            ["ret", "get_bit(used, index)   [:212]"]],
      note="`public` (khong phai view). Khong abort. vc_anchor::is_index_used chuyen tiep sang day."),

    # ---------- view ----------
    F("get_status_list", "view", params="issuer: address, purpose: u8", ret="vector<u8>", acq="StatusRegistry",
      errors=[BAD_PURPOSE],
      reads=["StatusRegistry.lists", "IssuerList.revoked / suspended / used"],
      calls=["status_list::zero_chunk", "aptos_std::smart_table::contains",
             "aptos_std::smart_table::borrow", "std::vector::empty", "std::vector::append"],
      flow=[["check", "purpose thuoc {0, 1, 2}", "E_INVALID_PURPOSE (3023)   [:223]"],
            ["branch", "issuer chua co danh sach?   [:231]"],
            ["ret", "16384 byte 0 (64 khoi zero_chunk noi lai)"],
            ["step", "chon bang: 0 -> revoked, 1 -> suspended, 2 -> used   [:240]"],
            ["step", "voi k = 0..63: noi khoi k, khoi vang mat thi noi zero_chunk   [:248]"],
            ["ret", "bitstring dai DUNG 16384 byte"]],
      note=("purpose 0 = thu hoi, 1 = tam ngung, 2 = da dung (chi so da cap); gia tri khac abort 3023. "
            "Thu tu bit theo W3C Bitstring Status List: chi so i o byte i/8, mat na 0x80 >> (i%8), "
            "nghia la chi so 0 la bit TRAI NHAT cua byte 0.")),
    F("get_status", "view", params="issuer: address, index: u64", ret="bool, bool, bool", acq="StatusRegistry",
      reads=["StatusRegistry.lists"],
      calls=["aptos_std::smart_table::contains", "aptos_std::smart_table::borrow", "status_list::get_bit"],
      flow=[["branch", "StatusRegistry khong ton tai, hoac issuer chua co danh sach -> (false, false, false)   [:263-265]"],
            ["ret", "(used, revoked, suspended) cua chi so   [:267]"]],
      note="(used, revoked, suspended). Khong abort; chi so >= LIST_SIZE -> (false, false, false)."),
    F("get_list_meta", "view", params="issuer: address", ret="bool, u64, u64, u64, u64, u64", acq="StatusRegistry",
      reads=["StatusRegistry.lists"],
      calls=["aptos_std::smart_table::contains", "aptos_std::smart_table::borrow"],
      flow=[["branch", "StatusRegistry khong ton tai, hoac issuer chua co danh sach -> (false, 0, 0, 0, 0, 0)   [:273-275]"],
            ["ret", "(true, used_count, revoked_count, suspended_count, version, updated_at)   [:277]"]],
      note="(exists, used_count, revoked_count, suspended_count, version, updated_at). Khong abort."),

    # ---------- private ----------
    F("change", "private",
      params="caller: address, issuer: address, indices: vector<u64>, reason: vector<u8>, action: u8",
      acq="StatusRegistry",
      errors=[BAD_BATCH, REASON_LONG, LIST_NF, NOT_STATUS_AUTH] + ADMIN_GATE + OWN_GATE,
      events=["StatusChangedEvent"],
      reads=["StatusRegistry.lists"],
      writes=["IssuerList.revoked / suspended (bit)", "IssuerList.revoked_count",
              "IssuerList.suspended_count", "IssuerList.version", "IssuerList.updated_at"],
      calls=["status_list::assert_batch", "status_list::assert_reason",
             "aptos_std::smart_table::contains", "status_list::assert_can_change",
             "aptos_std::smart_table::borrow_mut", "std::vector::empty", "std::vector::length",
             "std::vector::borrow", "status_list::can_apply", "status_list::set_bit",
             "std::vector::push_back", "aptos_framework::timestamp::now_seconds",
             "aptos_framework::event::emit"],
      flow=[["call", "assert_batch(indices)   [:286]"],
            ["check", "1..256 chi so, tang nghiem ngat", "E_INVALID_BATCH (3011)"],
            ["call", "assert_reason(reason)   [:287]"],
            ["check", "len(reason) <= 64", "E_REASON_TOO_LONG (3024)"],
            ["check", "issuer co danh sach", "E_LIST_NOT_FOUND (3022)   [:289]"],
            ["call", "assert_can_change(caller, issuer, action)   [:290]"],
            ["check", "dung quyen theo action", "xem assert_can_change: 2003 / 1010 / 2006 / 1006 / 3025"],
            ["write", "voi tung chi so: NEU can_apply(list, action, index) thi bat/tat bit va chinh bo dem (revoke bat revoked, suspend bat suspended, reinstate tat suspended) va them vao changed; NGUOC LAI them vao skipped (KHONG abort)   [:299-313]"],
            ["write", "version += 1; updated_at = now   [:317-318]"],
            ["event", "StatusChangedEvent{issuer, action, changed, skipped, reason, by = caller, at}   [:319]"]],
      note=("Than chung cua revoke / suspend / reinstate. Thu tu kiem: lo, ly do, danh sach ton tai, "
            "quyen, roi moi toi tung chi so. Version tang ke ca khi changed rong.")),
    F("assert_can_change", "private", params="caller: address, issuer: address, action: u8",
      errors=ADMIN_GATE + OWN_GATE + [NOT_STATUS_AUTH],
      calls=["authority::assert_is_active_admin", "authority::assert_can_manage_own_vcs",
             "authority::is_active_admin", "authority::is_current_parent"],
      # `fork` = `if (...) { ...; return }`: canh "co" ve DONE, canh "khong" xuong buoc ke tiep.
      flow=[["fork", "action == REINSTATE?   [:325]", [
                ["check", "authority::assert_is_active_admin(caller): root hoac admin ACTIVE",
                 "E_DID_NOT_ACTIVE (2003) / E_ADMIN_NOT_ACTIVE (1010)   [:326]"]]],
            ["fork", "caller == issuer?   [:329]", [
                ["check", "authority::assert_can_manage_own_vcs(caller): DID ACTIVE + ban ghi issuer ACTIVE (KHONG xet han)",
                 "E_OWNER_NOT_EXISTS (2006) / E_DID_NOT_ACTIVE (2003) / E_ISSUER_NOT_ACTIVE (1006)   [:330]"]]],
            ["fork", "authority::is_active_admin(caller)?   [:333]", []],
            ["check", "authority::is_current_parent(caller, issuer)", "E_NOT_STATUS_AUTHORITY (3025)   [:334]"],
            ["check", "authority::assert_can_manage_own_vcs(caller) (cha cung phai con ACTIVE)",
             "E_OWNER_NOT_EXISTS (2006) / E_DID_NOT_ACTIVE (2003) / E_ISSUER_NOT_ACTIVE (1006)   [:335]"]],
      note=("reinstate: chi admin/root. revoke, suspend: issuer tu xu ly danh sach cua minh (het han uy quyen "
            "van duoc, quyet dinh #12; bi tam ngung/thu hoi thi khong, M-06), admin/root, hoac issuer cha "
            "HIEN HANH cua sub-issuer. Sub-issuer KHONG tu mo lai.")),
    F("can_apply", "private", params="list: &IssuerList, action: u8, index: u64", ret="bool",
      calls=["status_list::get_bit"],
      flow=[["fork", "bit used dang tat?   [:341]", [["ret", "false"]]],
            ["fork", "action == REVOKE?   [:343]", [["ret", "!revoked"]]],
            ["fork", "action == SUSPEND?   [:345]", [["ret", "!revoked && !suspended"]]],
            ["ret", "REINSTATE: suspended && !revoked   [:346]"]],
      note="Khong abort. Chi so >= LIST_SIZE khong bao gio 'used' nen luon false."),
    F("zero_chunk", "private", ret="vector<u8>",
      calls=["std::vector::empty", "std::vector::push_back"],
      note="256 byte 0 (CHUNK_BYTES). status_list.move:349."),
    F("bit_mask", "private", params="index: u64", ret="u8",
      note="128 >> (index % 8): chi so 0 -> 0x80, chi so 7 -> 0x01 (bit trai nhat truoc, theo BSL). status_list.move:360."),
    F("get_bit", "private", params="table: &SmartTable<u64, vector<u8>>, index: u64", ret="bool",
      calls=["status_list::bit_mask", "aptos_std::smart_table::contains", "aptos_std::smart_table::borrow",
             "std::vector::borrow"],
      flow=[["step", "chunk = index / 2048   [:366]"],
            ["branch", "khoi chua ghi -> false   [:367]"],
            ["ret", "bytes[(index % 2048) / 8] & bit_mask(index) != 0   [:369-370]"]],
      note="Khong abort: khoi vang mat la toan 0."),
    F("set_bit", "private", params="table: &mut SmartTable<u64, vector<u8>>, index: u64, on: bool",
      calls=["status_list::zero_chunk", "status_list::bit_mask", "aptos_std::smart_table::contains",
             "aptos_std::smart_table::add", "aptos_std::smart_table::borrow_mut",
             "std::vector::borrow_mut"],
      writes=["IssuerList.used / revoked / suspended (mot bit)"],
      flow=[["step", "chunk = index / 2048   [:375]"],
            ["branch", "khoi chua co -> them zero_chunk()   [:376]"],
            ["write", "on: byte |= mask | tat: byte &= 255 ^ mask   [:382-386]"]],
      note="Goi voi index < LIST_SIZE (ben goi da kiem: mark_used kiem truoc, can_apply loai chi so chua 'used')."),
]

STRUCTS = [
    S("IssuerList", "store", [
        ("used", "SmartTable<u64, vector<u8>>", "khoi -> 256 byte; khoi vang mat = toan 0. Bit bat = chi so da cap"),
        ("revoked", "SmartTable<u64, vector<u8>>", "bit bat = chi so da thu hoi vinh vien"),
        ("suspended", "SmartTable<u64, vector<u8>>", "bit bat = chi so dang tam ngung (mo lai duoc)"),
        ("used_count", "u64", ""),
        ("revoked_count", "u64", ""),
        ("suspended_count", "u64", ""),
        ("version", "u64", "tang moi lan danh sach doi (cap cho moi hoac doi trang thai)"),
        ("updated_at", "u64", "giay"),
    ], note=("Nam trong bang StatusRegistry.lists, MOT danh sach moi issuer, tao luc mark_used dau tien. "
             "Moi bitstring dai 131072 bit = 16384 byte = 64 khoi x 256 byte.")),
    S("StatusRegistry", "key", [
        ("lists", "SmartTable<address, IssuerList>", "issuer -> danh sach trang thai"),
    ], note="Resource tai @vnu. Tao boi init_module."),
]

EVENTS = [
    S("StatusChangedEvent", "drop, store", [
        ("issuer", "address", ""), ("action", "u8", "0 revoke, 1 suspend, 2 reinstate"),
        ("changed", "vector<u64>", "chi so thuc su doi"), ("skipped", "vector<u64>", "chi so bi bo qua"),
        ("reason", "vector<u8>", ""), ("by", "address", ""), ("at", "u64", "")],
      note="Khong chua thong tin holder."),
]

MODULE = M("status_list", "sources/status_list.move",
    ["std::signer", "std::vector", "aptos_std::smart_table", "aptos_framework::event",
     "aptos_framework::timestamp", "vnu::authority", "vnu::errors"],
    ["vnu::vc_anchor"],
    STRUCTS, EVENTS,
    [{"name": "LIST_SIZE", "type": "u64", "value": "131072"},
     {"name": "CHUNK_BYTES", "type": "u64", "value": "256"},
     {"name": "CHUNK_BITS", "type": "u64", "value": "2048"},
     {"name": "CHUNK_COUNT", "type": "u64", "value": "64"},
     {"name": "PURPOSE_REVOCATION", "type": "u8", "value": "0"},
     {"name": "PURPOSE_SUSPENSION", "type": "u8", "value": "1"},
     {"name": "PURPOSE_USED", "type": "u8", "value": "2"},
     {"name": "MAX_BATCH", "type": "u64", "value": "256"},
     {"name": "MAX_REASON_BYTES", "type": "u64", "value": "64"},
     {"name": "ACTION_REVOKE", "type": "u8", "value": "0"},
     {"name": "ACTION_SUSPEND", "type": "u8", "value": "1"},
     {"name": "ACTION_REINSTATE", "type": "u8", "value": "2"}],
    FUNCTIONS,
    note=("Danh sach trang thai VC kieu W3C Bitstring Status List, moi issuer mot danh sach 3 bitstring "
          "(used / revoked / suspended). Chi so khong truy ra nguoi giu VC. Thu hoi luon de hon cap "
          "(quyet dinh #12, M-06): revoke/suspend can issuer tu xu ly, admin/root hoac issuer cha "
          "hien hanh; reinstate chi admin/root. Muc khong chuyen duoc thi bi bo qua, khong abort ca lo."))
