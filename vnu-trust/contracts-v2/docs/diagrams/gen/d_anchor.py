# -*- coding: utf-8 -*-
"""vnu::vc_anchor - neo van bang theo lo (goc Merkle). Doc truc tiep sources/vc_anchor.move.

Dan `tep:dong` trong ghi chu la dong trong sources/vc_anchor.move luc viet bo sinh.
"""
from model import F, S, M

HASH_LEN = ("E_HASH_WRONG_LENGTH", 4001, "goc Merkle khong dung 32 byte (ROOT_BYTES)")
BAD_TYPE = ("E_INVALID_VC_TYPE", 1020, "vc_type khong phai DUNG MOT bit da dinh nghia (constants::is_single_vc_type)")
BAD_BATCH = ("E_INVALID_BATCH", 3011, "lo rong, qua 256 chi so, hoac chi so khong tang nghiem ngat (status_list::assert_batch)")
ROOT_EXISTS = ("E_ROOT_EXISTS", 3017, "goc Merkle da duoc neo")
ROOT_NOT_FOUND = ("E_ROOT_NOT_FOUND", 3018, "goc Merkle chua tung duoc neo")
ROOT_REVOKED = ("E_ROOT_ALREADY_REVOKED", 3019, "goc Merkle da bi thu hoi")
REASON_LONG = ("E_REASON_TOO_LONG", 3024, "ly do dai qua 64 byte (status_list::assert_reason)")
OUT_OF_RANGE = ("E_INDEX_OUT_OF_RANGE", 3020, "chi so >= LIST_SIZE = 131072 (status_list::mark_used)")
INDEX_USED = ("E_INDEX_USED", 3021, "chi so da cap (ke ca trung trong cung lo) (status_list::mark_used)")
NOT_STATUS_AUTH = ("E_NOT_STATUS_AUTHORITY", 3025, "old_issuer khac nguoi ky va nguoi ky khong phai issuer cha hien hanh cua old_issuer")
INDEX_NOT_USED = ("E_INDEX_NOT_USED", 3026, "chi so cu chua cap cho VC nao, hoac old_issuer chua co danh sach (status_list::revoke_for_reissue)")
VC_REVOKED = ("E_VC_ALREADY_REVOKED", 3004, "chi so cu da thu hoi (status_list::revoke_for_reissue)")
VC_SUSP = ("E_VC_SUSPENDED", 3027, "chi so cu dang tam ngung (status_list::revoke_for_reissue)")

# Chuoi loi cua authority::assert_is_active_issuer (issuer_error + mask).
ISSUER_GATE = [
    ("E_DID_NOT_ACTIVE", 2003, "DID cua issuer khong ACTIVE (qua authority)"),
    ("E_ISSUER_NOT_FOUND", 1005, "nguoi ky chua tung la issuer"),
    ("E_ISSUER_NOT_ACTIVE", 1006, "ban ghi issuer SUSPENDED hoac REVOKED"),
    ("E_ISSUER_CAP_EXPIRED", 1012, "uy quyen issuer da het han"),
    ("E_DELEGATOR_NOT_ACTIVE", 1019, "issuer cha khong con hop le"),
    ("E_UNAUTHORIZED_VC_TYPE", 1013, "vc_type khong nam trong mask cua issuer"),
]
ADMIN_GATE = [
    ("E_DID_NOT_ACTIVE", 2003, "DID cua admin khong ACTIVE (qua authority)"),
    ("E_ADMIN_NOT_ACTIVE", 1010, "khong co ban ghi admin ACTIVE va khong phai root"),
]

FUNCTIONS = [
    F("init_module", "private", params="publisher: &signer",
      creates=["AnchorRegistry @vnu"],
      calls=["aptos_std::smart_table::new", "std::move_to"],
      flow=[["step", "move_to(publisher, AnchorRegistry{roots: rong, root_count: 0})"]],
      note=("vc_anchor.move:85. Chay o lan PUBLISH dau cua goi v2. Goi v2 la goi MOI o "
            "dia chi moi, nen khong can entry khoi tao rieng.")),

    # ---------- entry ----------
    F("anchor_batch", "entry",
      params="issuer: &signer, root: vector<u8>, vc_type: u64, indices: vector<u64>",
      acq="AnchorRegistry",
      errors=[HASH_LEN, BAD_TYPE, BAD_BATCH, ROOT_EXISTS] + ISSUER_GATE + [OUT_OF_RANGE, INDEX_USED],
      events=["VCBatchAnchoredEvent"],
      reads=["AnchorRegistry.roots", "Authority", "DelegationRegistry", "DIDRegistry", "StatusRegistry"],
      writes=["AnchorRegistry.roots[root]", "AnchorRegistry.root_count",
              "StatusRegistry.lists[issuer].used", "IssuerList.used_count",
              "IssuerList.version", "IssuerList.updated_at"],
      calls=["std::signer::address_of", "std::vector::length", "vnu::constants::is_single_vc_type",
             "status_list::assert_batch", "aptos_std::smart_table::contains",
             "authority::assert_is_active_issuer", "status_list::mark_used",
             "aptos_framework::timestamp::now_seconds", "aptos_std::smart_table::add",
             "aptos_framework::event::emit"],
      flow=[["step", "issuer_addr = signer::address_of(issuer)   (vc_anchor.move:103)"],
            ["check", "len(root) == 32", "E_HASH_WRONG_LENGTH (4001)   [:104]"],
            ["check", "constants::is_single_vc_type(vc_type)", "E_INVALID_VC_TYPE (1020)   [:105]"],
            ["check", "status_list::assert_batch(indices): 1..256 chi so, tang nghiem ngat",
             "E_INVALID_BATCH (3011)   [:106]"],
            ["check", "roots chua chua `root`", "E_ROOT_EXISTS (3017)   [:109]"],
            ["call", "authority::assert_is_active_issuer(issuer, vc_type)   [:111]"],
            ["check", "DID ACTIVE, ban ghi ACTIVE, chua het han, cha con hop le, vc_type trong mask",
             "2003 / 1005 / 1006 / 1012 / 1019 / 1013"],
            ["call", "status_list::mark_used(issuer, indices)   [:112]"],
            ["check", "moi chi so < 131072 va chua cap", "E_INDEX_OUT_OF_RANGE (3020) / E_INDEX_USED (3021)"],
            ["write", "roots[root] = RootRecord{issuer, vc_type, count = len(indices), anchored_at = now, revoked = false}   [:116]"],
            ["write", "root_count += 1   [:126]"],
            ["event", "VCBatchAnchoredEvent{root, issuer, vc_type, count, indices, at}   [:128]"]],
      note=("Issuer neo MOT lo 1..256 van bang. Chuoi chi nhan goc Merkle + cac chi so: khong co "
            "holder, khong co CID, khong co hash tung VC. Thu tu kiem la RE truoc DAT sau: "
            "do dai root, loai, lo, root da ton tai, quyen issuer, chi so. Mot giao dich: "
            "abort o buoc nao thi khong ghi gi.")),

    F("reissue", "entry",
      params=("issuer: &signer, root: vector<u8>, vc_type: u64, new_index: u64, "
              "old_issuer: address, old_index: u64"),
      acq="AnchorRegistry",
      errors=[HASH_LEN, BAD_TYPE, ROOT_EXISTS] + ISSUER_GATE
             + [NOT_STATUS_AUTH, INDEX_NOT_USED, VC_REVOKED, VC_SUSP, OUT_OF_RANGE, INDEX_USED],
      events=["VCBatchAnchoredEvent", "VCReissuedEvent"],
      reads=["AnchorRegistry.roots", "Authority", "DelegationRegistry", "DIDRegistry", "StatusRegistry"],
      writes=["AnchorRegistry.roots[root]", "AnchorRegistry.root_count",
              "IssuerList(old_issuer).revoked", "IssuerList(old_issuer).revoked_count",
              "IssuerList(issuer).used", "IssuerList.version", "IssuerList.updated_at"],
      calls=["std::signer::address_of", "std::vector::length", "vnu::constants::is_single_vc_type",
             "aptos_std::smart_table::contains", "authority::assert_is_active_issuer",
             "authority::is_current_parent", "status_list::revoke_for_reissue",
             "status_list::mark_used", "aptos_framework::timestamp::now_seconds",
             "aptos_std::smart_table::add", "aptos_framework::event::emit"],
      flow=[["step", "issuer_addr = signer::address_of(issuer)   (vc_anchor.move:147)"],
            ["check", "len(root) == 32", "E_HASH_WRONG_LENGTH (4001)   [:148]"],
            ["check", "constants::is_single_vc_type(vc_type)", "E_INVALID_VC_TYPE (1020)   [:149]"],
            ["check", "roots chua chua `root`", "E_ROOT_EXISTS (3017)   [:152]"],
            ["call", "authority::assert_is_active_issuer(issuer, vc_type)   [:154]"],
            ["check", "DID ACTIVE, ban ghi ACTIVE, chua het han, cha con hop le, vc_type trong mask",
             "2003 / 1005 / 1006 / 1012 / 1019 / 1013"],
            ["check", "old_issuer == nguoi ky, HOAC authority::is_current_parent(nguoi ky, old_issuer)",
             "E_NOT_STATUS_AUTHORITY (3025)   [:155-158] - admin KHONG dung duong nay"],
            ["call", "status_list::revoke_for_reissue(old_issuer, old_index, by = nguoi ky)   [:159]"],
            ["check", "VC cu da cap, chua thu hoi, khong tam ngung",
             "E_INDEX_NOT_USED (3026) / E_VC_ALREADY_REVOKED (3004) / E_VC_SUSPENDED (3027)"],
            ["write", "bat revoked cua chi so cu, ly do 'replaced'; StatusChangedEvent (action 0)"],
            ["call", "status_list::mark_used(issuer, [new_index])   [:161]"],
            ["check", "new_index < 131072 va chua cap", "E_INDEX_OUT_OF_RANGE (3020) / E_INDEX_USED (3021)"],
            ["write", "roots[root] = RootRecord{issuer, vc_type, count = 1, anchored_at = now}   [:164]"],
            ["write", "root_count += 1   [:174]"],
            ["event", "VCBatchAnchoredEvent{count = 1, indices = [new_index]}   [:176]"],
            ["event", "VCReissuedEvent{root, issuer, new_index, old_issuer, old_index, at}   [:177]"]],
      note=("Cap lai NGUYEN TU trong mot giao dich: thu hoi chi so cu va neo goc moi cho DUNG mot "
            "chi so moi. Chuoi KHONG luu lien ket cu -> moi (chi co su kien VCReissuedEvent); "
            "indexer dung lai. revoke_for_reissue KHONG kiem quyen (reissue da kiem o buoc "
            "truoc); chi so cu dang TAM NGUNG thi bi tu choi (3027): phai admin mo lai truoc.")),

    F("admin_revoke_root", "entry",
      params="caller: &signer, root: vector<u8>, reason: vector<u8>",
      acq="AnchorRegistry",
      errors=ADMIN_GATE + [REASON_LONG, ROOT_NOT_FOUND, ROOT_REVOKED],
      events=["RootRevokedEvent"],
      reads=["AnchorRegistry.roots", "Authority", "DIDRegistry"],
      writes=["RootRecord.revoked", "RootRecord.revoked_at", "RootRecord.revoked_by", "RootRecord.reason"],
      calls=["std::signer::address_of", "authority::assert_is_active_admin",
             "status_list::assert_reason", "aptos_std::smart_table::contains",
             "aptos_std::smart_table::borrow_mut", "aptos_framework::timestamp::now_seconds",
             "aptos_framework::event::emit"],
      flow=[["step", "caller_addr = signer::address_of(caller)   (vc_anchor.move:186)"],
            ["call", "authority::assert_is_active_admin(caller)   [:187]"],
            ["check", "la root, HOAC DID ACTIVE + ban ghi admin ACTIVE",
             "E_DID_NOT_ACTIVE (2003) / E_ADMIN_NOT_ACTIVE (1010)"],
            ["call", "status_list::assert_reason(reason)   [:188]"],
            ["check", "len(reason) <= 64", "E_REASON_TOO_LONG (3024)"],
            ["check", "roots chua chua `root`", "E_ROOT_NOT_FOUND (3018)   [:191]"],
            ["check", "ban ghi chua bi thu hoi", "E_ROOT_ALREADY_REVOKED (3019)   [:193]"],
            ["write", "revoked = true; revoked_at = now; revoked_by = caller; reason   [:196-199]"],
            ["event", "RootRevokedEvent{root, issuer, by, reason, at}   [:200]"]],
      note=("Admin dang hoat dong (hoac root) thu hoi CA LO, vinh vien (vd. issuer gian lan). "
            "KHONG dung toi bitstring cua status_list: trang thai cua tung chi so doc lap voi "
            "viec lo bi thu hoi. Nguoi xac minh phai doi chieu CA hai.")),

    # ---------- view ----------
    F("get_root", "view", params="root: vector<u8>",
      ret="bool, address, u64, u64, u64, bool, u64", acq="AnchorRegistry",
      reads=["AnchorRegistry.roots"],
      calls=["aptos_std::smart_table::contains", "aptos_std::smart_table::borrow"],
      flow=[["branch", "roots co chua `root`?"],
            ["ret", "khong -> (false, 0x0, 0, 0, 0, false, 0)"],
            ["ret", "co -> (true, issuer, vc_type, count, anchored_at, revoked, revoked_at)"]],
      note="(exists, issuer, vc_type, count, anchored_at, revoked, revoked_at). Khong abort. vc_anchor.move:208."),
    F("root_count", "view", ret="u64", acq="AnchorRegistry", reads=["AnchorRegistry.root_count"],
      note="So goc da neo (tinh ca goc da thu hoi). vc_anchor.move:216."),
    F("is_index_used", "view", params="issuer: address, index: u64", ret="bool",
      calls=["status_list::is_used"],
      note="Chi so da duoc cap trong danh sach cua issuer chua. Chuyen tiep sang status_list::is_used. vc_anchor.move:222."),
]

STRUCTS = [
    S("RootRecord", "copy, drop, store", [
        ("issuer", "address", "issuer neo lo"),
        ("vc_type", "u64", "DUNG MOT bit loai van bang"),
        ("count", "u64", "so chi so lo nay chiem (1..256)"),
        ("anchored_at", "u64", "giay"),
        ("revoked", "bool", "true khi admin thu hoi ca lo"),
        ("revoked_at", "u64", "0 neu chua thu hoi"),
        ("revoked_by", "address", "0x0 neu chua thu hoi"),
        ("reason", "vector<u8>", "ly do thu hoi, <= 64 byte; rong neu chua thu hoi"),
    ], note="Nam trong bang AnchorRegistry.roots, khoa la goc Merkle 32 byte. Khong co holder."),
    S("AnchorRegistry", "key", [
        ("roots", "SmartTable<vector<u8>, RootRecord>", "goc Merkle -> ban ghi; khong bao gio xoa"),
        ("root_count", "u64", "so goc da neo"),
    ], note="Resource tai @vnu. Tao boi init_module."),
]

EVENTS = [
    S("VCBatchAnchoredEvent", "drop, store", [
        ("root", "vector<u8>", ""), ("issuer", "address", ""), ("vc_type", "u64", ""),
        ("count", "u64", ""),
        ("indices", "vector<u64>", "chi so lo chiem; khong truy ra nguoi giu VC"),
        ("at", "u64", "")]),
    S("RootRevokedEvent", "drop, store", [
        ("root", "vector<u8>", ""), ("issuer", "address", ""), ("by", "address", ""),
        ("reason", "vector<u8>", ""), ("at", "u64", "")]),
    S("VCReissuedEvent", "drop, store", [
        ("root", "vector<u8>", ""), ("issuer", "address", ""), ("new_index", "u64", ""),
        ("old_issuer", "address", ""), ("old_index", "u64", ""), ("at", "u64", "")],
      note="Cap lai nguyen tu. Khong co holder."),
]

MODULE = M("vc_anchor", "sources/vc_anchor.move",
    ["std::signer", "std::vector", "aptos_std::smart_table", "aptos_framework::event",
     "aptos_framework::timestamp", "vnu::authority", "vnu::constants", "vnu::errors",
     "vnu::status_list"],
    [],
    STRUCTS, EVENTS,
    [{"name": "ROOT_BYTES", "type": "u64", "value": "32"}],
    FUNCTIONS,
    note=("Neo van bang theo lo (goc Merkle), thay vc_registry cua goi v1. Tren chuoi chi co goc, "
          "issuer, loai, so luong va cac chi so trong status_list - khong co holder, CID hay hash "
          "tung VC. Trang thai tung VC nam o vnu::status_list; admin thu hoi ca lo bang "
          "admin_revoke_root."))
