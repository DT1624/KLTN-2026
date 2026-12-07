/// Neo van bang theo lo (goc Merkle) - thay vc_registry cua goi v1.
///
/// Mot lan cap = mot lo 1..256 van bang. Tren chuoi chi co:
///   - goc Merkle 32 byte cua lo (la hash cua cac la; la = hash VC, tinh ngoai chuoi),
///   - issuer, loai van bang (mot bit), so van bang, thoi diem neo,
///   - cac chi so ma lo nay chiem trong danh sach trang thai cua issuer.
/// KHONG co holder, KHONG co CID noi dung, KHONG co hash tung VC: nhin vao chuoi
/// khong truy ra ai nhan van bang gi. Nguoi xac minh nhan tu holder bang chung
/// Merkle + chi so, roi doi chieu goc va bitstring tren chuoi.
///
/// Trang thai tung VC nam o vnu::status_list (thu hoi / tam ngung theo chi so).
/// Ngoai ra root co the thu hoi CA LO (admin_revoke_root), vi du khi issuer gian lan;
/// thu hoi lo lat bit thu hoi cua moi chi so trong lo (RootRecord.indices).
module vnu::vc_anchor {

    use std::signer;
    use std::vector;
    use aptos_std::smart_table::{Self, SmartTable};
    use aptos_framework::event;
    use aptos_framework::timestamp;
    use vnu::authority;
    use vnu::constants;
    use vnu::errors;
    use vnu::status_list;

    // ========== Constants ==========

    /// Goc Merkle: SHA3-256 = 32 byte.
    const ROOT_BYTES: u64 = 32;

    // ========== Structs ==========

    struct RootRecord has copy, drop, store {
        issuer: address,
        /// Dung MOT bit loai van bang.
        vc_type: u64,
        count: u64,
        anchored_at: u64,
        revoked: bool,
        revoked_at: u64,
        revoked_by: address,
        reason: vector<u8>,
        /// Cac chi so cua lo trong danh sach trang thai cua issuer, tang nghiem ngat.
        indices: vector<u32>,
    }

    struct AnchorRegistry has key {
        roots: SmartTable<vector<u8>, RootRecord>,
        root_count: u64,
    }

    // ========== Events ==========

    #[event]
    /// `indices`: cac chi so trong danh sach trang thai cua issuer. Chi so khong
    /// truy ra nguoi giu van bang; phat ra de indexer dung lai anh xa goc -> chi so.
    struct VCBatchAnchoredEvent has drop, store {
        root: vector<u8>,
        issuer: address,
        vc_type: u64,
        count: u64,
        indices: vector<u64>,
        at: u64,
    }

    #[event]
    struct RootRevokedEvent has drop, store {
        root: vector<u8>,
        issuer: address,
        by: address,
        reason: vector<u8>,
        at: u64,
    }

    #[event]
    /// Cap lai nguyen tu: neo goc moi cho 1 chi so va thu hoi chi so cu. KHONG co holder.
    struct VCReissuedEvent has drop, store {
        root: vector<u8>,
        issuer: address,
        new_index: u64,
        old_issuer: address,
        old_index: u64,
        at: u64,
    }

    // ========== Init ==========

    fun init_module(publisher: &signer) {
        move_to(publisher, AnchorRegistry { roots: smart_table::new(), root_count: 0 });
    }

    // ========== Entry functions ==========

    /// Issuer neo mot lo van bang.
    /// - `root` dung 32 byte, chua tung neo;
    /// - `vc_type` dung MOT bit hop le va nam trong mask cua issuer; issuer phai
    ///   dang cap duoc (DID ACTIVE, vai tro ACTIVE, chua het han, cha con hop le);
    /// - `indices`: 1..256 chi so tang nghiem ngat, chua cap cho VC nao, < 131072.
    /// Thu tu kiem: do dai root, vc_type, lo, root da ton tai, quyen issuer, chi so.
    public entry fun anchor_batch(
        issuer: &signer,
        root: vector<u8>,
        vc_type: u64,
        indices: vector<u64>,
    ) acquires AnchorRegistry {
        let issuer_addr = signer::address_of(issuer);
        assert!(vector::length(&root) == ROOT_BYTES, errors::hash_wrong_length());
        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());
        status_list::assert_batch(&indices);

        let reg = borrow_global_mut<AnchorRegistry>(@vnu);
        assert!(!smart_table::contains(&reg.roots, root), errors::root_exists());

        authority::assert_is_active_issuer(issuer_addr, vc_type);
        status_list::mark_used(issuer_addr, &indices);

        let now = timestamp::now_seconds();
        let count = vector::length(&indices);
        smart_table::add(&mut reg.roots, root, RootRecord {
            issuer: issuer_addr,
            vc_type,
            count,
            anchored_at: now,
            revoked: false,
            revoked_at: 0,
            revoked_by: @0x0,
            reason: b"",
            indices: to_u32s(&indices),
        });
        reg.root_count = reg.root_count + 1;

        event::emit(VCBatchAnchoredEvent { root, issuer: issuer_addr, vc_type, count, indices, at: now });
    }

    /// Cap lai nguyen tu: neo goc `root` voi DUNG mot chi so `new_index` cua nguoi ky
    /// va thu hoi (ly do "replaced") chi so `old_index` trong danh sach `old_issuer`.
    /// Quyen voi VC cu: `old_issuer` la nguoi ky, hoac nguoi ky la issuer cha hien hanh
    /// cua `old_issuer`; con lai abort E_NOT_STATUS_AUTHORITY (admin khong dung duong nay).
    /// VC cu phai da cap (E_INDEX_NOT_USED), chua thu hoi (E_VC_ALREADY_REVOKED), khong
    /// tam ngung (E_VC_SUSPENDED).
    /// Thu tu kiem: do dai root, vc_type, root da ton tai, quyen cap, quyen voi VC cu,
    /// trang thai VC cu, chi so moi. Mot giao dich: abort thi khong ghi gi.
    public entry fun reissue(
        issuer: &signer,
        root: vector<u8>,
        vc_type: u64,
        new_index: u64,
        old_issuer: address,
        old_index: u64,
    ) acquires AnchorRegistry {
        let issuer_addr = signer::address_of(issuer);
        assert!(vector::length(&root) == ROOT_BYTES, errors::hash_wrong_length());
        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());

        let reg = borrow_global_mut<AnchorRegistry>(@vnu);
        assert!(!smart_table::contains(&reg.roots, root), errors::root_exists());

        authority::assert_is_active_issuer(issuer_addr, vc_type);
        assert!(
            old_issuer == issuer_addr || authority::is_current_parent(issuer_addr, old_issuer),
            errors::not_status_authority(),
        );
        status_list::revoke_for_reissue(old_issuer, old_index, issuer_addr);
        let indices = vector[new_index];
        status_list::mark_used(issuer_addr, &indices);

        let now = timestamp::now_seconds();
        smart_table::add(&mut reg.roots, root, RootRecord {
            issuer: issuer_addr,
            vc_type,
            count: 1,
            anchored_at: now,
            revoked: false,
            revoked_at: 0,
            revoked_by: @0x0,
            reason: b"",
            indices: to_u32s(&indices),
        });
        reg.root_count = reg.root_count + 1;

        event::emit(VCBatchAnchoredEvent { root, issuer: issuer_addr, vc_type, count: 1, indices, at: now });
        event::emit(VCReissuedEvent { root, issuer: issuer_addr, new_index, old_issuer, old_index, at: now });
    }

    /// CHI root thu hoi CA LO. Vinh vien; lat bit "thu hoi" cua moi chi so trong lo.
    /// Thu tu kiem: root, do dai ly do, goc ton tai, goc chua thu hoi.
    public entry fun admin_revoke_root(
        caller: &signer,
        root: vector<u8>,
        reason: vector<u8>,
    ) acquires AnchorRegistry {
        revoke_root_inner(caller, root, reason);
    }

    /// Nhu `admin_revoke_root` nhung ly do la ma 0..8 (constants::reason_bytes).
    /// Ma > 8 abort E_INVALID_REASON_CODE, kiem truoc moi kiem khac.
    public entry fun admin_revoke_root_coded(
        caller: &signer,
        root: vector<u8>,
        reason_code: u8,
    ) acquires AnchorRegistry {
        let reason = constants::coded_reason(reason_code);
        revoke_root_inner(caller, root, reason);
    }

    /// Than chung cua admin_revoke_root va admin_revoke_root_coded.
    fun revoke_root_inner(caller: &signer, root: vector<u8>, reason: vector<u8>) acquires AnchorRegistry {
        let caller_addr = signer::address_of(caller);
        authority::assert_is_root(caller_addr);
        status_list::assert_reason(&reason);

        let reg = borrow_global_mut<AnchorRegistry>(@vnu);
        assert!(smart_table::contains(&reg.roots, root), errors::root_not_found());
        let record = smart_table::borrow_mut(&mut reg.roots, root);
        assert!(!record.revoked, errors::root_already_revoked());

        let now = timestamp::now_seconds();
        record.revoked = true;
        record.revoked_at = now;
        record.revoked_by = caller_addr;
        record.reason = reason;
        let issuer = record.issuer;
        let indices = record.indices;
        event::emit(RootRevokedEvent { root, issuer, by: caller_addr, reason, at: now });
        status_list::revoke_batch_for_root(issuer, &indices, caller_addr, reason);
    }

    // ========== Views ==========

    #[view]
    /// (exists, issuer, vc_type, count, anchored_at, revoked, revoked_at).
    /// Goc chua neo -> (false, @0x0, 0, 0, 0, false, 0).
    public fun get_root(root: vector<u8>): (bool, address, u64, u64, u64, bool, u64) acquires AnchorRegistry {
        let reg = borrow_global<AnchorRegistry>(@vnu);
        if (!smart_table::contains(&reg.roots, root)) return (false, @0x0, 0, 0, 0, false, 0);
        let r = smart_table::borrow(&reg.roots, root);
        (true, r.issuer, r.vc_type, r.count, r.anchored_at, r.revoked, r.revoked_at)
    }

    #[view]
    public fun root_count(): u64 acquires AnchorRegistry {
        borrow_global<AnchorRegistry>(@vnu).root_count
    }

    #[view]
    /// Chi so da duoc cap trong danh sach cua issuer chua.
    public fun is_index_used(issuer: address, index: u64): bool {
        status_list::is_used(issuer, index)
    }

    #[view]
    /// Cac chi so cua lo `root` trong danh sach cua issuer, dung thu tu da neo.
    /// Goc chua neo -> []. Tra ca danh sach, khong co phep hoi tung chi so.
    public fun get_root_indices(root: vector<u8>): vector<u64> acquires AnchorRegistry {
        let reg = borrow_global<AnchorRegistry>(@vnu);
        if (!smart_table::contains(&reg.roots, root)) return vector[];
        let list = &smart_table::borrow(&reg.roots, root).indices;
        let out = vector::empty<u64>();
        let n = vector::length(list);
        let i = 0;
        while (i < n) {
            vector::push_back(&mut out, (*vector::borrow(list, i) as u64));
            i = i + 1;
        };
        out
    }

    // ========== Internal ==========

    /// Chi so lo da qua mark_used nen < 131072: doi sang u32 khong mat gia tri.
    fun to_u32s(indices: &vector<u64>): vector<u32> {
        let out = vector::empty<u32>();
        let n = vector::length(indices);
        let i = 0;
        while (i < n) {
            vector::push_back(&mut out, (*vector::borrow(indices, i) as u32));
            i = i + 1;
        };
        out
    }

    // ========== Test-only ==========

    #[test_only]
    public fun initialize_for_test(publisher: &signer) {
        init_module(publisher);
    }

    #[test_only]
    public fun vc_batch_anchored_event(
        root: vector<u8>, issuer: address, vc_type: u64, count: u64, indices: vector<u64>, at: u64,
    ): VCBatchAnchoredEvent {
        VCBatchAnchoredEvent { root, issuer, vc_type, count, indices, at }
    }

    #[test_only]
    public fun root_revoked_event(root: vector<u8>, issuer: address, by: address, reason: vector<u8>, at: u64): RootRevokedEvent {
        RootRevokedEvent { root, issuer, by, reason, at }
    }
}
