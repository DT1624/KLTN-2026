/// Neo van bang theo lo (goc Merkle) - thay vc_registry cua goi v1.
///
/// Mot lan cap = mot lo 1..1024 van bang. Tren chuoi chi co:
///   - goc Merkle 32 byte cua lo (la hash cua cac la; la = hash VC, tinh ngoai chuoi),
///   - issuer, loai van bang (mot bit), dai chi so [start, start + count), thoi diem neo.
/// KHONG co holder, KHONG co CID noi dung, KHONG co hash tung VC: nhin vao chuoi
/// khong truy ra ai nhan van bang gi. Nguoi xac minh nhan tu holder bang chung
/// Merkle + chi so, roi doi chieu goc va bitstring tren chuoi.
///
/// Chi so cua lo la dai LIEN TUC bat dau tai next_index cua issuer luc neo (chuoi kiem
/// start == next_index), nen RootRecord co kich thuoc co dinh; chi so hop le cua lo la
/// start <= i < start + count.
///
/// Trang thai tung VC nam o vnu::status_list (thu hoi / tam ngung theo chi so).
/// Ngoai ra root co the thu hoi CA LO (revoke_root), vi du khi issuer gian lan;
/// thu hoi lo lat bit thu hoi cua moi chi so trong dai [start, start + count).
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
        /// Chi so dau cua lo trong danh sach trang thai cua issuer.
        start: u64,
        count: u64,
        anchored_at: u64,
        revoked: bool,
        revoked_at: u64,
        revoked_by: address,
        /// Ma ly do 0..8 khi thu hoi lo (0 khi chua thu hoi).
        reason: u8,
    }

    struct AnchorRegistry has key {
        roots: SmartTable<vector<u8>, RootRecord>,
        root_count: u64,
    }

    // ========== Events ==========

    #[event]
    /// Dai chi so [start, start + count) trong danh sach trang thai cua issuer. Chi so khong
    /// truy ra nguoi giu van bang; phat ra de indexer dung lai anh xa goc -> dai chi so.
    struct VCBatchAnchoredEvent has drop, store {
        root: vector<u8>,
        issuer: address,
        vc_type: u64,
        start: u64,
        count: u64,
        at: u64,
    }

    #[event]
    struct RootRevokedEvent has drop, store {
        root: vector<u8>,
        issuer: address,
        start: u64,
        count: u64,
        by: address,
        reason_code: u8,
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
    /// - `start` phai bang next_index cua issuer (doc bang view next_index truoc khi dung van
    ///   bang); `count` 1..1024; start + count <= 131072.
    /// Thu tu kiem: do dai root, vc_type, count, root da ton tai, quyen issuer,
    /// start (E_START_MISMATCH), khong vuot danh sach (E_INDEX_OUT_OF_RANGE).
    public entry fun anchor_batch(
        issuer: &signer,
        root: vector<u8>,
        vc_type: u64,
        start: u64,
        count: u64,
    ) acquires AnchorRegistry {
        let issuer_addr = signer::address_of(issuer);
        assert!(vector::length(&root) == ROOT_BYTES, errors::hash_wrong_length());
        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());
        status_list::assert_count(count);

        let reg = borrow_global_mut<AnchorRegistry>(@vnu);
        assert!(!smart_table::contains(&reg.roots, root), errors::root_exists());

        authority::assert_is_active_issuer(issuer_addr, vc_type);
        status_list::allocate(issuer_addr, start, count);

        let now = timestamp::now_seconds();
        add_root(reg, root, issuer_addr, vc_type, start, count, now);

        event::emit(VCBatchAnchoredEvent { root, issuer: issuer_addr, vc_type, start, count, at: now });
    }

    /// Cap lai nguyen tu: neo goc `new_root` voi DUNG mot chi so `start` (= next_index) cua
    /// nguoi ky va thu hoi (ly do 5, cap lai) chi so `old_index` trong danh sach `old_issuer`.
    /// Quyen voi VC cu: `old_issuer` la nguoi ky, hoac nguoi ky la issuer cha hien hanh
    /// cua `old_issuer`; con lai abort E_NOT_STATUS_AUTHORITY (admin khong dung duong nay).
    /// VC cu phai da cap (E_INDEX_NOT_USED), chua thu hoi (E_VC_ALREADY_REVOKED), khong
    /// tam ngung (E_VC_SUSPENDED).
    /// Thu tu kiem: do dai root, vc_type, root da ton tai, quyen cap, quyen voi VC cu,
    /// trang thai VC cu, chi so moi. Mot giao dich: abort thi khong ghi gi.
    public entry fun reissue(
        issuer: &signer,
        new_root: vector<u8>,
        vc_type: u64,
        start: u64,
        old_issuer: address,
        old_index: u64,
    ) acquires AnchorRegistry {
        let issuer_addr = signer::address_of(issuer);
        assert!(vector::length(&new_root) == ROOT_BYTES, errors::hash_wrong_length());
        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());

        let reg = borrow_global_mut<AnchorRegistry>(@vnu);
        assert!(!smart_table::contains(&reg.roots, new_root), errors::root_exists());

        authority::assert_is_active_issuer(issuer_addr, vc_type);
        assert!(
            old_issuer == issuer_addr || authority::is_current_parent(issuer_addr, old_issuer),
            errors::not_status_authority(),
        );
        status_list::revoke_for_reissue(old_issuer, old_index, issuer_addr);
        status_list::allocate(issuer_addr, start, 1);

        let now = timestamp::now_seconds();
        add_root(reg, new_root, issuer_addr, vc_type, start, 1, now);

        event::emit(VCBatchAnchoredEvent { root: new_root, issuer: issuer_addr, vc_type, start, count: 1, at: now });
        event::emit(VCReissuedEvent { root: new_root, issuer: issuer_addr, new_index: start, old_issuer, old_index, at: now });
    }

    /// CHI root thu hoi CA LO. Vinh vien; lat bit "thu hoi" cua moi chi so trong dai
    /// [start, start + count) (lap theo byte). Ly do la ma 0..8.
    /// Thu tu kiem: ma ly do, root, goc ton tai, goc chua thu hoi.
    public entry fun revoke_root(
        caller: &signer,
        root: vector<u8>,
        reason_code: u8,
    ) acquires AnchorRegistry {
        constants::assert_reason_code(reason_code);
        let caller_addr = signer::address_of(caller);
        authority::assert_is_root(caller_addr);

        let reg = borrow_global_mut<AnchorRegistry>(@vnu);
        assert!(smart_table::contains(&reg.roots, root), errors::root_not_found());
        let record = smart_table::borrow_mut(&mut reg.roots, root);
        assert!(!record.revoked, errors::root_already_revoked());

        let now = timestamp::now_seconds();
        record.revoked = true;
        record.revoked_at = now;
        record.revoked_by = caller_addr;
        record.reason = reason_code;
        let issuer = record.issuer;
        let start = record.start;
        let count = record.count;
        event::emit(RootRevokedEvent { root, issuer, start, count, by: caller_addr, reason_code, at: now });
        status_list::revoke_range(issuer, start, count, caller_addr, reason_code);
    }

    // ========== Views ==========

    #[view]
    /// (exists, issuer, vc_type, start, count, anchored_at, revoked, revoked_at, revoked_by,
    /// reason_code) = cac truong cua RootRecord. Goc chua neo -> (false, @0x0, 0, 0, 0, 0, false, 0, @0x0, 0).
    public fun get_root(root: vector<u8>): (bool, address, u64, u64, u64, u64, bool, u64, address, u8) acquires AnchorRegistry {
        let reg = borrow_global<AnchorRegistry>(@vnu);
        if (!smart_table::contains(&reg.roots, root)) return (false, @0x0, 0, 0, 0, 0, false, 0, @0x0, 0);
        let r = smart_table::borrow(&reg.roots, root);
        (true, r.issuer, r.vc_type, r.start, r.count, r.anchored_at, r.revoked, r.revoked_at, r.revoked_by, r.reason)
    }

    #[view]
    public fun root_count(): u64 acquires AnchorRegistry {
        borrow_global<AnchorRegistry>(@vnu).root_count
    }

    // ========== Internal ==========

    fun add_root(
        reg: &mut AnchorRegistry,
        root: vector<u8>,
        issuer: address,
        vc_type: u64,
        start: u64,
        count: u64,
        now: u64,
    ) {
        smart_table::add(&mut reg.roots, root, RootRecord {
            issuer,
            vc_type,
            start,
            count,
            anchored_at: now,
            revoked: false,
            revoked_at: 0,
            revoked_by: @0x0,
            reason: 0,
        });
        reg.root_count = reg.root_count + 1;
    }

    // ========== Test-only ==========

    #[test_only]
    public fun initialize_for_test(publisher: &signer) {
        init_module(publisher);
    }

    #[test_only]
    public fun vc_batch_anchored_event(
        root: vector<u8>, issuer: address, vc_type: u64, start: u64, count: u64, at: u64,
    ): VCBatchAnchoredEvent {
        VCBatchAnchoredEvent { root, issuer, vc_type, start, count, at }
    }

    #[test_only]
    public fun root_revoked_event(
        root: vector<u8>, issuer: address, start: u64, count: u64, by: address, reason_code: u8, at: u64,
    ): RootRevokedEvent {
        RootRevokedEvent { root, issuer, start, count, by, reason_code, at }
    }

    #[test_only]
    public fun vc_reissued_event(
        root: vector<u8>, issuer: address, new_index: u64, old_issuer: address, old_index: u64, at: u64,
    ): VCReissuedEvent {
        VCReissuedEvent { root, issuer, new_index, old_issuer, old_index, at }
    }
}
