/// Toan bo ma abort cua goi. Giao dien dich ma theo SO (frontend/src/lib/chain.ts),
/// vi vm_status chi kem ma hex, khong kem ten hang so.
/// Cac ma chi co o v1 da bi xoa; so hieu cac ma con lai giu nguyen nen trong
/// moi dai co cho trong.
module vnu::errors {
    // ========== Authority ==========

    const E_NOT_ROOT_ADMIN:             u64 = 1001;
    const E_NOT_ADMIN:                  u64 = 1002;
    const E_ADMIN_ALREADY_EXISTS:       u64 = 1003;
    const E_ISSUER_ALREADY_EXISTS:      u64 = 1004;
    const E_ISSUER_NOT_FOUND:           u64 = 1005;
    const E_ISSUER_NOT_ACTIVE:          u64 = 1006;
    const E_ISSUER_NOT_SUSPENDED:       u64 = 1007;
    const E_ISSUER_ALREADY_REVOKED:     u64 = 1008;
    const E_ADMIN_ALREADY_REVOKED:      u64 = 1009;
    const E_ADMIN_NOT_ACTIVE:           u64 = 1010;
    const E_NOT_AUTHORIZED:             u64 = 1011;
    const E_ISSUER_CAP_EXPIRED:         u64 = 1012;
    const E_UNAUTHORIZED_VC_TYPE:       u64 = 1013;
    const E_NO_PENDING_ROOT:            u64 = 1014;
    const E_NOT_PENDING_ROOT:           u64 = 1015;
    const E_ROLE_CONFLICT:              u64 = 1016;
    const E_CANNOT_DELEGATE:            u64 = 1017;
    /// Admin thuong khong duoc tac dong len DID cua root hoac admin dang hoat dong.
    const E_PROTECTED_TARGET:           u64 = 1018;
    /// Sub-issuer duoc cap qua uy quyen ma issuer cha khong con hop le.
    const E_DELEGATOR_NOT_ACTIVE:       u64 = 1019;
    /// vc_type_mask phai khac 0 va chi gom cac bit da dinh nghia; vc_type phai dung MOT bit.
    const E_INVALID_VC_TYPE:            u64 = 1020;
    /// De cu root khong hop le: dia chi 0x0 hoac chinh root hien tai.
    const E_INVALID_ROOT_CANDIDATE:     u64 = 1021;
    /// Khoi tao authority voi root = 0x0 (khong hop le).
    const E_INVALID_ROOT_ADMIN:         u64 = 1023;
    /// v3 (authority::reactivate_admin): quan tri vien khong dang tam ngung.
    const E_ADMIN_NOT_SUSPENDED:        u64 = 1024;

    // ========== Trust window (module trust_window, dai 1030-1039) ==========

    /// Cua so tin cay: from > now, hoac to khac 0 ma to <= from (hoac to > now khi dong).
    const E_WINDOW_INVALID_RANGE:       u64 = 1030;
    /// Don vi da co toi da 8 cua so.
    const E_WINDOW_LIMIT_REACHED:       u64 = 1031;
    /// Chi so cua so khong ton tai.
    const E_WINDOW_NOT_FOUND:           u64 = 1032;
    /// Cua so da dong, khong dong lai duoc.
    const E_WINDOW_NOT_OPEN:            u64 = 1033;
    /// Don vi chua tung co vai tro issuer.
    const E_WINDOW_ISSUER_NO_ROLE:      u64 = 1034;
    /// Ke nhiem khong hop le: trung chinh no, hoac tao vong.
    const E_SUCCESSOR_INVALID:          u64 = 1035;
    /// Cua so do nguoi khong phai root tao: toi da 2 moi don vi (phan con lai danh cho root).
    const E_WINDOW_ADMIN_LIMIT:         u64 = 1036;
    /// link_successor: don vi cu chua tung co vai tro issuer.
    const E_SUCCESSOR_OLD_NO_ROLE:      u64 = 1037;
    /// link_successor: don vi cu da co ke nhiem, chi root ghi de.
    const E_SUCCESSOR_EXISTS:           u64 = 1038;

    // ========== Identity ==========

    const E_DID_ALREADY_REGISTERED:     u64 = 2001;
    const E_DID_NOT_FOUND:              u64 = 2002;
    const E_DID_NOT_ACTIVE:             u64 = 2003;
    const E_DID_NOT_SUSPENDED:          u64 = 2004;
    const E_DID_ALREADY_REVOKED:        u64 = 2005;
    const E_OWNER_NOT_EXISTS:           u64 = 2006;
    const E_OWNER_HAS_DID:              u64 = 2007;
    const E_INVALID_CID:                u64 = 2008;
    const E_STABLE_DID_VERSION:         u64 = 2009;
    const E_NOT_SELF_SUSPENDED:         u64 = 2010;
    /// Chuoi DID phai co dang "did:..." va ket thuc bang dia chi chu so huu.
    const E_DID_NOT_BOUND_TO_OWNER:     u64 = 2011;
    /// DID do chinh chu tu khoa thi chi chu moi mo lai.
    const E_OWNER_LOCKED:               u64 = 2012;
    /// C1: DID da thu hoi la vinh vien - dia chi do khong dang ky lai duoc.
    const E_DID_PERMANENTLY_REVOKED:    u64 = 2013;

    // ========== Key history (module key_history, dai 2020-2029) ==========

    /// Khoa cong khai Ed25519 phai dung 32 byte.
    const E_KEY_WRONG_LENGTH:           u64 = 2020;
    /// Khoa moi da hoac dang la khoa cua chinh dia chi nay.
    const E_KEY_ALREADY_USED:           u64 = 2021;
    /// Khoa moi da la khoa cua mot dia chi khac.
    const E_KEY_OF_OTHER_ADDRESS:       u64 = 2022;
    /// Dia chi da dung het so khoang khoa (32).
    const E_KEY_LIMIT_REACHED:          u64 = 2023;
    /// Framework khong ap khoa moi vao tai khoan (khong the xay ra neu framework dung).
    const E_KEY_NOT_APPLIED:            u64 = 2024;

    // ========== Credential ==========

    const E_VC_ALREADY_REVOKED:         u64 = 3004;
    /// Lo rong, qua 1024 muc (MAX_BATCH), hoac danh sach chi so khong tang nghiem ngat.
    const E_INVALID_BATCH:              u64 = 3011;
    /// v2 (vc_anchor): goc Merkle da duoc neo.
    const E_ROOT_EXISTS:                u64 = 3017;
    /// v2 (vc_anchor): goc Merkle chua tung duoc neo.
    const E_ROOT_NOT_FOUND:             u64 = 3018;
    /// v2 (vc_anchor): goc Merkle da bi thu hoi.
    const E_ROOT_ALREADY_REVOKED:       u64 = 3019;
    /// status_list::allocate: start + count > LIST_SIZE (131072).
    const E_INDEX_OUT_OF_RANGE:         u64 = 3020;
    /// (3021 da bo o v3: khong con dai "used".)
    /// status_list: issuer chua co danh sach trang thai.
    const E_LIST_NOT_FOUND:             u64 = 3022;
    /// status_list::get_status_list: purpose khac 0, 1 (thu hoi, tam ngung).
    const E_INVALID_PURPOSE:            u64 = 3023;
    /// (3024 da bo o v3: ly do chi la ma u8.)
    /// status_list: nguoi goi khong phai issuer, issuer cha hien hanh, hay admin/root dung quyen.
    const E_NOT_STATUS_AUTHORITY:       u64 = 3025;
    /// status_list, vc_anchor::reissue: chi so chua duoc cap (>= next_index cua don vi).
    const E_INDEX_NOT_USED:             u64 = 3026;
    /// status_list, vc_anchor::reissue: VC dang tam ngung (tam ngung lai, hoac cap lai qua duong nay).
    const E_VC_SUSPENDED:               u64 = 3027;
    /// v2 (root_hold): goc Merkle da bi tam giu.
    const E_ROOT_ALREADY_SUSPENDED:     u64 = 3030;
    /// v2 (root_hold): goc Merkle khong dang bi tam giu.
    const E_ROOT_NOT_SUSPENDED:         u64 = 3031;
    /// Ma ly do u8 > MAX_REASON_CODE (8); kiem truoc moi kiem khac.
    const E_INVALID_REASON_CODE:        u64 = 3032;
    /// v3 (status_list::allocate): start khac next_index cua don vi (tranh chap chi so:
    /// doc lai next_index va dung lai van bang).
    const E_START_MISMATCH:             u64 = 3033;
    /// v3 (status_list::reinstate_*): VC khong dang tam ngung.
    const E_VC_NOT_SUSPENDED:           u64 = 3034;

    // ========== Utils ==========
    const E_HASH_WRONG_LENGTH:          u64 = 4001;
    const E_INVALID_PAGE:               u64 = 4004;
    const E_RESULT_TOO_LARGE:           u64 = 4005;
    /// (4006 da bo o v3: khong con entry khoi tao bo sung.)

    // ========== Public accessors ==========

    // === Authority ===
    public fun not_root_admin(): u64            { E_NOT_ROOT_ADMIN }
    public fun not_admin(): u64                 { E_NOT_ADMIN }
    public fun admin_already_exists(): u64      { E_ADMIN_ALREADY_EXISTS }
    public fun issuer_already_exists(): u64     { E_ISSUER_ALREADY_EXISTS }
    public fun issuer_not_found(): u64          { E_ISSUER_NOT_FOUND }
    public fun issuer_not_active(): u64         { E_ISSUER_NOT_ACTIVE }
    public fun issuer_not_suspended(): u64      { E_ISSUER_NOT_SUSPENDED }
    public fun issuer_already_revoked(): u64    { E_ISSUER_ALREADY_REVOKED }
    public fun admin_already_revoked(): u64     { E_ADMIN_ALREADY_REVOKED }
    public fun admin_not_active(): u64          { E_ADMIN_NOT_ACTIVE }
    public fun not_authorized(): u64            { E_NOT_AUTHORIZED }
    public fun issuer_cap_expired(): u64        { E_ISSUER_CAP_EXPIRED }
    public fun unauthorized_vc_type(): u64      { E_UNAUTHORIZED_VC_TYPE }
    public fun no_pending_root(): u64           { E_NO_PENDING_ROOT }
    public fun not_pending_root(): u64          { E_NOT_PENDING_ROOT }
    public fun role_conflict(): u64             { E_ROLE_CONFLICT }
    public fun cannot_delegate(): u64           { E_CANNOT_DELEGATE }
    public fun protected_target(): u64          { E_PROTECTED_TARGET }
    public fun delegator_not_active(): u64      { E_DELEGATOR_NOT_ACTIVE }
    public fun invalid_vc_type(): u64           { E_INVALID_VC_TYPE }
    public fun invalid_root_candidate(): u64    { E_INVALID_ROOT_CANDIDATE }
    public fun invalid_root_admin(): u64        { E_INVALID_ROOT_ADMIN }
    public fun admin_not_suspended(): u64       { E_ADMIN_NOT_SUSPENDED }

    // === Trust window ===
    public fun window_invalid_range(): u64      { E_WINDOW_INVALID_RANGE }
    public fun window_limit_reached(): u64      { E_WINDOW_LIMIT_REACHED }
    public fun window_not_found(): u64          { E_WINDOW_NOT_FOUND }
    public fun window_not_open(): u64           { E_WINDOW_NOT_OPEN }
    public fun window_issuer_no_role(): u64     { E_WINDOW_ISSUER_NO_ROLE }
    public fun successor_invalid(): u64         { E_SUCCESSOR_INVALID }
    public fun window_admin_limit(): u64        { E_WINDOW_ADMIN_LIMIT }
    public fun successor_old_no_role(): u64     { E_SUCCESSOR_OLD_NO_ROLE }
    public fun successor_exists(): u64          { E_SUCCESSOR_EXISTS }

    // === Identity ===
    public fun did_already_registered(): u64    { E_DID_ALREADY_REGISTERED }
    public fun did_not_found(): u64             { E_DID_NOT_FOUND }
    public fun did_not_active(): u64            { E_DID_NOT_ACTIVE }
    public fun did_not_suspended(): u64         { E_DID_NOT_SUSPENDED }
    public fun did_already_revoked(): u64       { E_DID_ALREADY_REVOKED }
    public fun owner_not_exists(): u64          { E_OWNER_NOT_EXISTS }
    public fun owner_has_did(): u64             { E_OWNER_HAS_DID }
    public fun invalid_cid(): u64               { E_INVALID_CID }
    public fun stable_did_version(): u64        { E_STABLE_DID_VERSION }
    public fun not_self_suspended(): u64        { E_NOT_SELF_SUSPENDED }
    public fun did_not_bound_to_owner(): u64    { E_DID_NOT_BOUND_TO_OWNER }
    public fun owner_locked(): u64              { E_OWNER_LOCKED }
    public fun did_permanently_revoked(): u64   { E_DID_PERMANENTLY_REVOKED }

    // === Key history ===
    public fun key_wrong_length(): u64          { E_KEY_WRONG_LENGTH }
    public fun key_already_used(): u64          { E_KEY_ALREADY_USED }
    public fun key_of_other_address(): u64      { E_KEY_OF_OTHER_ADDRESS }
    public fun key_limit_reached(): u64         { E_KEY_LIMIT_REACHED }
    public fun key_not_applied(): u64           { E_KEY_NOT_APPLIED }

    // === Credential ===
    public fun vc_already_revoked(): u64        { E_VC_ALREADY_REVOKED }
    public fun invalid_batch(): u64             { E_INVALID_BATCH }
    public fun root_exists(): u64               { E_ROOT_EXISTS }
    public fun root_not_found(): u64            { E_ROOT_NOT_FOUND }
    public fun root_already_revoked(): u64      { E_ROOT_ALREADY_REVOKED }
    public fun index_out_of_range(): u64        { E_INDEX_OUT_OF_RANGE }
    public fun list_not_found(): u64            { E_LIST_NOT_FOUND }
    public fun invalid_purpose(): u64           { E_INVALID_PURPOSE }
    public fun not_status_authority(): u64      { E_NOT_STATUS_AUTHORITY }
    public fun index_not_used(): u64            { E_INDEX_NOT_USED }
    public fun vc_suspended(): u64              { E_VC_SUSPENDED }
    public fun root_already_suspended(): u64    { E_ROOT_ALREADY_SUSPENDED }
    public fun root_not_suspended(): u64        { E_ROOT_NOT_SUSPENDED }
    public fun invalid_reason_code(): u64       { E_INVALID_REASON_CODE }
    public fun start_mismatch(): u64            { E_START_MISMATCH }
    public fun vc_not_suspended(): u64          { E_VC_NOT_SUSPENDED }

    // === Utils ===

    public fun hash_wrong_length(): u64         { E_HASH_WRONG_LENGTH }
    public fun invalid_page(): u64              { E_INVALID_PAGE }
    public fun result_too_large(): u64          { E_RESULT_TOO_LARGE }
}