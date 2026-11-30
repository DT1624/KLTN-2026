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
/// Ngoai ra admin co the thu hoi CA LO (admin_revoke_root), vi du khi issuer gian lan.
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
        });
        reg.root_count = reg.root_count + 1;

        event::emit(VCBatchAnchoredEvent { root, issuer: issuer_addr, vc_type, count: 1, indices, at: now });
        event::emit(VCReissuedEvent { root, issuer: issuer_addr, new_index, old_issuer, old_index, at: now });
    }

    /// Admin dang hoat dong (hoac root) thu hoi CA LO. Vinh vien.
    public entry fun admin_revoke_root(
        caller: &signer,
        root: vector<u8>,
        reason: vector<u8>,
    ) acquires AnchorRegistry {
        let caller_addr = signer::address_of(caller);
        authority::assert_is_active_admin(caller_addr);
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
        event::emit(RootRevokedEvent { root, issuer: record.issuer, by: caller_addr, reason, at: now });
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
