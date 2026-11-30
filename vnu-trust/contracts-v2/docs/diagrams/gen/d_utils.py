# -*- coding: utf-8 -*-
"""vnu::errors va vnu::constants - hai module khong co storage, khong goi ai."""
from model import F, M

ERROR_TABLE = [
    # (hang so, ma, nhom, accessor)
    ("E_NOT_ROOT_ADMIN", 1001, "authority", "not_root_admin"),
    ("E_NOT_ADMIN", 1002, "authority", "not_admin"),
    ("E_ADMIN_ALREADY_EXISTS", 1003, "authority", "admin_already_exists"),
    ("E_ISSUER_ALREADY_EXISTS", 1004, "authority", "issuer_already_exists"),
    ("E_ISSUER_NOT_FOUND", 1005, "authority", "issuer_not_found"),
    ("E_ISSUER_NOT_ACTIVE", 1006, "authority", "issuer_not_active"),
    ("E_ISSUER_NOT_SUSPENDED", 1007, "authority", "issuer_not_suspended"),
    ("E_ISSUER_ALREADY_REVOKED", 1008, "authority", "issuer_already_revoked"),
    ("E_ADMIN_ALREADY_REVOKED", 1009, "authority", "admin_already_revoked"),
    ("E_ADMIN_NOT_ACTIVE", 1010, "authority", "admin_not_active"),
    ("E_NOT_AUTHORIZED", 1011, "authority", "not_authorized"),
    ("E_ISSUER_CAP_EXPIRED", 1012, "authority", "issuer_cap_expired"),
    ("E_UNAUTHORIZED_VC_TYPE", 1013, "authority", "unauthorized_vc_type"),
    ("E_NO_PENDING_ROOT", 1014, "authority", "no_pending_root"),
    ("E_NOT_PENDING_ROOT", 1015, "authority", "not_pending_root"),
    ("E_ROLE_CONFLICT", 1016, "authority", "role_conflict"),
    ("E_CANNOT_DELEGATE", 1017, "authority", "cannot_delegate"),
    ("E_PROTECTED_TARGET", 1018, "authority", "protected_target"),
    ("E_DELEGATOR_NOT_ACTIVE", 1019, "authority", "delegator_not_active"),
    ("E_INVALID_VC_TYPE", 1020, "authority", "invalid_vc_type"),
    ("E_INVALID_ROOT_CANDIDATE", 1021, "authority", "invalid_root_candidate"),
    ("E_DID_ALREADY_REGISTERED", 2001, "identity", "did_already_registered"),
    ("E_DID_NOT_FOUND", 2002, "identity", "did_not_found"),
    ("E_DID_NOT_ACTIVE", 2003, "identity", "did_not_active"),
    ("E_DID_NOT_SUSPENDED", 2004, "identity", "did_not_suspended"),
    ("E_DID_ALREADY_REVOKED", 2005, "identity", "did_already_revoked"),
    ("E_OWNER_NOT_EXISTS", 2006, "identity", "owner_not_exists"),
    ("E_OWNER_HAS_DID", 2007, "identity", "owner_has_did"),
    ("E_INVALID_CID", 2008, "identity", "invalid_cid"),
    ("E_STABLE_DID_VERSION", 2009, "identity", "stable_did_version"),
    ("E_NOT_SELF_SUSPENDED", 2010, "identity", "not_self_suspended"),
    ("E_DID_NOT_BOUND_TO_OWNER", 2011, "identity", "did_not_bound_to_owner"),
    ("E_OWNER_LOCKED", 2012, "identity", "owner_locked"),
    ("E_DID_PERMANENTLY_REVOKED", 2013, "identity", "did_permanently_revoked"),
    ("E_VC_ALREADY_REVOKED", 3004, "credential", "vc_already_revoked"),
    ("E_INVALID_BATCH", 3011, "credential", "invalid_batch"),
    ("E_ROOT_EXISTS", 3017, "credential", "root_exists"),
    ("E_ROOT_NOT_FOUND", 3018, "credential", "root_not_found"),
    ("E_ROOT_ALREADY_REVOKED", 3019, "credential", "root_already_revoked"),
    ("E_INDEX_OUT_OF_RANGE", 3020, "credential", "index_out_of_range"),
    ("E_INDEX_USED", 3021, "credential", "index_used"),
    ("E_LIST_NOT_FOUND", 3022, "credential", "list_not_found"),
    ("E_INVALID_PURPOSE", 3023, "credential", "invalid_purpose"),
    ("E_REASON_TOO_LONG", 3024, "credential", "reason_too_long"),
    ("E_NOT_STATUS_AUTHORITY", 3025, "credential", "not_status_authority"),
    ("E_INDEX_NOT_USED", 3026, "credential", "index_not_used"),
    ("E_VC_SUSPENDED", 3027, "credential", "vc_suspended"),
    ("E_HASH_WRONG_LENGTH", 4001, "utils", "hash_wrong_length"),
    ("E_INVALID_PAGE", 4004, "utils", "invalid_page"),
    ("E_RESULT_TOO_LARGE", 4005, "utils", "result_too_large"),
    ("E_ALREADY_INITIALIZED", 4006, "utils", "already_initialized"),
]

ERRORS = M(
    "errors", "sources/utils/errors.move", [], [], [], [],
    [{"name": c, "type": "u64", "value": str(n)} for (c, n, _g, _a) in ERROR_TABLE],
    [F(a, "public", ret="u64",
       note="Tra ve %s = %d. Chi doc hang so, khong doc storage." % (c, n))
     for (c, n, _g, a) in ERROR_TABLE],
    note=("Toan bo ma abort cua goi: %d hang so, %d accessor public. "
          "Giao dien dich ma theo SO (frontend/src/lib/chain.ts) vi vm_status chi "
          "kem ma hex, khong kem ten hang so (bai hoc #27).") % (len(ERROR_TABLE), len(ERROR_TABLE)),
)

# Y nghia cua ma v2, doc theo MA.
ERROR_NOTE = {
    "E_INVALID_BATCH": "lo rong, qua 256 chi so (MAX_BATCH), hoac chi so khong tang nghiem ngat",
    "E_ROOT_EXISTS": "goc Merkle da duoc neo",
    "E_ROOT_NOT_FOUND": "goc Merkle chua tung duoc neo",
    "E_ROOT_ALREADY_REVOKED": "goc Merkle da bi thu hoi",
    "E_INDEX_OUT_OF_RANGE": "chi so >= LIST_SIZE (131072)",
    "E_INDEX_USED": "chi so da cap (ke ca trung trong cung lo)",
    "E_LIST_NOT_FOUND": "issuer chua co danh sach trang thai",
    "E_INVALID_PURPOSE": "purpose ngoai {0, 1, 2} (0 thu hoi, 1 tam ngung, 2 da dung)",
    "E_REASON_TOO_LONG": "ly do dai qua 64 byte (MAX_REASON_BYTES)",
    "E_NOT_STATUS_AUTHORITY": "nguoi goi khong phai issuer cha hien hanh cua issuer dich (va khong phai admin / chinh issuer); hoac reissue: khong phai issuer cu / issuer cha cua issuer cu",
    "E_INDEX_NOT_USED": "chi so chua cap cho VC nao (hoac issuer chua co danh sach)",
    "E_VC_SUSPENDED": "reissue: chi so cu dang tam ngung",
}

CONSTANTS = M(
    "constants", "sources/utils/constants.move", [], [], [], [],
    [
        {"name": "VC_TYPE_DELEGATION", "type": "u64", "value": "32"},
        {"name": "ALL_VC_TYPES", "type": "u64", "value": "63"},
    ],
    [
        F("VC_TYPE_DELEGATION", "public", ret="u64",
          note="inline; bit 32 = quyen cap sub-issuer. Chi root cap duoc bit nay."),
        F("ALL_VC_TYPES", "public", ret="u64", note="inline; hop cua moi bit = 63."),
        F("REASON_TYPE_OTHER", "public", ret="vector<u8>", note='inline; b"Other" - ly do mac dinh khi chu tu khoa/mo DID.'),
        F("is_valid_mask", "public", params="mask: u64", ret="bool",
          calls=["constants::ALL_VC_TYPES"],
          note="inline; mask != 0 va khong co bit la."),
        F("is_single_vc_type", "public", params="vc_type: u64", ret="bool",
          calls=["constants::is_valid_mask"],
          note="inline; dung MOT bit da dinh nghia (vc_type & (vc_type-1) == 0)."),
    ],
    note="Toan bo la `public inline fun`: duoc nhung tai cho goi, khong sinh lenh CALL.",
)
