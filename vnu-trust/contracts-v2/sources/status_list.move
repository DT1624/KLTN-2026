/// Danh sach trang thai VC kieu W3C Bitstring Status List, moi issuer mot danh sach.
///
/// Moi chi so (0..LIST_SIZE-1) la mot "cho" ma issuer cap cho mot VC khi neo lo
/// (vc_anchor::anchor_batch). Tren chuoi KHONG co thong tin ai nam o chi so nao:
/// chi so khong truy ra nguoi giu VC.
///
/// Ba bitstring cho moi issuer: used (da cap), revoked (thu hoi vinh vien),
/// suspended (tam ngung, mo lai duoc). Moi bitstring dai LIST_SIZE bit = 16384 byte,
/// luu thanh 64 khoi 256 byte, khoi chua ghi la toan 0 (tao luoi khi ghi).
///
/// Thu tu bit theo BSL: chi so i nam o byte i/8, mat na (0x80 >> (i % 8)), tuc
/// chi so 0 la bit TRAI NHAT cua byte 0. Khoi k chua byte [k*256, k*256+256).
///
/// Luat quyen (thu hoi luon de hon cap, quyet dinh #12; M-06):
///   revoke / suspend: issuer tu xu ly danh sach cua minh (DID ACTIVE, vai tro
///     khong bi tam ngung/thu hoi; HET HAN uy quyen van duoc), hoac issuer cha
///     HIEN HANH cua sub-issuer, hoac admin dang hoat dong / root.
///   reinstate: chi admin dang hoat dong / root.
/// Muc khong chuyen duoc thi BO QUA (skipped), khong abort ca lo. Thu hoi de len
/// tam ngung: bit suspended cua muc bi xoa va suspended_count giam 1 (muc da
/// thu hoi khong con "tam ngung").
module vnu::status_list {

    use std::signer;
    use std::vector;
    use aptos_std::smart_table::{Self, SmartTable};
    use aptos_framework::event;
    use aptos_framework::timestamp;
    use vnu::authority;
    use vnu::constants;
    use vnu::errors;

    friend vnu::vc_anchor;

    // ========== Constants ==========

    /// So chi so moi danh sach (16384 byte).
    const LIST_SIZE:            u64 = 131072;
    /// Moi khoi 256 byte = 2048 bit; 64 khoi.
    const CHUNK_BYTES:          u64 = 256;
    const CHUNK_BITS:           u64 = 2048;
    const CHUNK_COUNT:          u64 = 64;

    const PURPOSE_REVOCATION:   u8 = 0;
    const PURPOSE_SUSPENSION:   u8 = 1;
    /// Chi dung cho view get_status_list: bitstring "da dung" (chi so da cap).
    const PURPOSE_USED:         u8 = 2;

    /// Tran so chi so moi lo (anchor_batch, revoke, suspend, reinstate).
    const MAX_BATCH:            u64 = 256;
    /// Tran do dai ly do (byte).
    const MAX_REASON_BYTES:     u64 = 64;

    const ACTION_REVOKE:        u8 = 0;
    const ACTION_SUSPEND:       u8 = 1;
    const ACTION_REINSTATE:     u8 = 2;

    // ========== Structs ==========

    struct IssuerList has store {
        /// khoi -> 256 byte; khoi vang mat = toan 0.
        used: SmartTable<u64, vector<u8>>,
        revoked: SmartTable<u64, vector<u8>>,
        suspended: SmartTable<u64, vector<u8>>,
        used_count: u64,
        revoked_count: u64,
        suspended_count: u64,
        /// Tang moi lan danh sach doi (cap cho moi, hoac doi trang thai).
        version: u64,
        updated_at: u64,
    }

    struct StatusRegistry has key {
        lists: SmartTable<address, IssuerList>,
    }

    // ========== Events ==========

    #[event]
    /// action: 0 revoke, 1 suspend, 2 reinstate. Khong chua thong tin holder.
    struct StatusChangedEvent has drop, store {
        issuer: address,
        action: u8,
        changed: vector<u64>,
        skipped: vector<u64>,
        reason: vector<u8>,
        by: address,
        at: u64,
    }

    // ========== Init ==========

    fun init_module(publisher: &signer) {
        move_to(publisher, StatusRegistry { lists: smart_table::new() });
    }

    // ========== Entry functions ==========

    /// Thu hoi (vinh vien) cac chi so cua `issuer`. Xem luat quyen o dau tep.
    public entry fun revoke(
        caller: &signer,
        issuer: address,
        indices: vector<u64>,
        reason: vector<u8>,
    ) acquires StatusRegistry {
        change(signer::address_of(caller), issuer, indices, reason, ACTION_REVOKE);
    }

    /// Tam ngung cac chi so cua `issuer`.
    public entry fun suspend(
        caller: &signer,
        issuer: address,
        indices: vector<u64>,
        reason: vector<u8>,
    ) acquires StatusRegistry {
        change(signer::address_of(caller), issuer, indices, reason, ACTION_SUSPEND);
    }

    /// Mo lai cac chi so dang tam ngung. CHI admin dang hoat dong hoac root:
    /// issuer tu ngung roi tu mo la ne kiem toan.
    public entry fun reinstate(
        caller: &signer,
        issuer: address,
        indices: vector<u64>,
        reason: vector<u8>,
    ) acquires StatusRegistry {
        change(signer::address_of(caller), issuer, indices, reason, ACTION_REINSTATE);
    }

    /// Nhu `revoke` nhung ly do la ma 0..8 (constants::reason_bytes). Ma > 8 abort
    /// E_INVALID_REASON_CODE, kiem truoc moi kiem khac.
    public entry fun revoke_coded(
        caller: &signer,
        issuer: address,
        indices: vector<u64>,
        reason_code: u8,
    ) acquires StatusRegistry {
        let reason = constants::coded_reason(reason_code);
        change(signer::address_of(caller), issuer, indices, reason, ACTION_REVOKE);
    }

    /// Nhu `suspend` nhung ly do la ma 0..8.
    public entry fun suspend_coded(
        caller: &signer,
        issuer: address,
        indices: vector<u64>,
        reason_code: u8,
    ) acquires StatusRegistry {
        let reason = constants::coded_reason(reason_code);
        change(signer::address_of(caller), issuer, indices, reason, ACTION_SUSPEND);
    }

    /// Nhu `reinstate` nhung ly do la ma 0..8.
    public entry fun reinstate_coded(
        caller: &signer,
        issuer: address,
        indices: vector<u64>,
        reason_code: u8,
    ) acquires StatusRegistry {
        let reason = constants::coded_reason(reason_code);
        change(signer::address_of(caller), issuer, indices, reason, ACTION_REINSTATE);
    }

    // ========== Friend (vc_anchor) ==========

    /// Lo hop le: 1..MAX_BATCH chi so, tang nghiem ngat (chan trung lap khong ton O(n^2)).
    public(friend) fun assert_batch(indices: &vector<u64>) {
        let n = vector::length(indices);
        assert!(n > 0 && n <= MAX_BATCH, errors::invalid_batch());
        let i = 1;
        while (i < n) {
            assert!(*vector::borrow(indices, i) > *vector::borrow(indices, i - 1), errors::invalid_batch());
            i = i + 1;
        };
    }

    /// Ly do khong qua MAX_REASON_BYTES byte.
    public(friend) fun assert_reason(reason: &vector<u8>) {
        assert!(vector::length(reason) <= MAX_REASON_BYTES, errors::reason_too_long());
    }

    /// Danh dau cac chi so la "da cap" cho `issuer`; tao danh sach neu chua co.
    /// Abort E_INDEX_OUT_OF_RANGE neu chi so >= LIST_SIZE, E_INDEX_USED neu da cap
    /// (ke ca trung trong cung lo).
    public(friend) fun mark_used(issuer: address, indices: &vector<u64>) acquires StatusRegistry {
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) {
            smart_table::add(&mut reg.lists, issuer, IssuerList {
                used: smart_table::new(),
                revoked: smart_table::new(),
                suspended: smart_table::new(),
                used_count: 0,
                revoked_count: 0,
                suspended_count: 0,
                version: 0,
                updated_at: 0,
            });
        };
        let list = smart_table::borrow_mut(&mut reg.lists, issuer);
        let n = vector::length(indices);
        let i = 0;
        while (i < n) {
            let index = *vector::borrow(indices, i);
            assert!(index < LIST_SIZE, errors::index_out_of_range());
            assert!(!get_bit(&list.used, index), errors::index_used());
            set_bit(&mut list.used, index, true);
            i = i + 1;
        };
        list.used_count = list.used_count + n;
        list.version = list.version + 1;
        list.updated_at = timestamp::now_seconds();
    }

    /// Thu hoi MOT chi so cua `old_issuer` cho vc_anchor::reissue, ly do "replaced".
    /// KHONG kiem quyen (reissue da kiem). Abort E_INDEX_NOT_USED neu chua cap (hoac
    /// issuer chua co danh sach), E_VC_ALREADY_REVOKED neu da thu hoi, E_VC_SUSPENDED
    /// neu dang tam ngung. Phat StatusChangedEvent (action 0).
    public(friend) fun revoke_for_reissue(old_issuer: address, old_index: u64, by: address) acquires StatusRegistry {
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        assert!(smart_table::contains(&reg.lists, old_issuer), errors::index_not_used());
        let list = smart_table::borrow_mut(&mut reg.lists, old_issuer);
        assert!(get_bit(&list.used, old_index), errors::index_not_used());
        assert!(!get_bit(&list.revoked, old_index), errors::vc_already_revoked());
        assert!(!get_bit(&list.suspended, old_index), errors::vc_suspended());

        set_bit(&mut list.revoked, old_index, true);
        list.revoked_count = list.revoked_count + 1;
        let now = timestamp::now_seconds();
        list.version = list.version + 1;
        list.updated_at = now;
        event::emit(StatusChangedEvent {
            issuer: old_issuer,
            action: ACTION_REVOKE,
            changed: vector[old_index],
            skipped: vector[],
            reason: b"replaced",
            by,
            at: now,
        });
    }

    /// Thu hoi (vinh vien) cac chi so cua mot lo cho vc_anchor::admin_revoke_root.
    /// KHONG kiem quyen (nguoi goi da kiem). Chi so da thu hoi -> skipped. Chi so dang
    /// tam ngung -> thanh thu hoi, bit tam ngung xoa va suspended_count giam 1.
    /// Phat StatusChangedEvent (action 0).
    public(friend) fun revoke_batch_for_root(
        issuer: address, indices: &vector<u32>, by: address, reason: vector<u8>,
    ) acquires StatusRegistry {
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        let list = smart_table::borrow_mut(&mut reg.lists, issuer);
        let changed = vector::empty<u64>();
        let skipped = vector::empty<u64>();
        let n = vector::length(indices);
        let i = 0;
        while (i < n) {
            let index = (*vector::borrow(indices, i) as u64);
            if (can_apply(list, ACTION_REVOKE, index)) {
                apply_revoke(list, index);
                vector::push_back(&mut changed, index);
            } else {
                vector::push_back(&mut skipped, index);
            };
            i = i + 1;
        };
        let now = timestamp::now_seconds();
        list.version = list.version + 1;
        list.updated_at = now;
        event::emit(StatusChangedEvent { issuer, action: ACTION_REVOKE, changed, skipped, reason, by, at: now });
    }

    /// Chi so da cap chua (false neu issuer chua co danh sach).
    public fun is_used(issuer: address, index: u64): bool acquires StatusRegistry {
        if (!exists<StatusRegistry>(@vnu)) return false;
        let reg = borrow_global<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) return false;
        get_bit(&smart_table::borrow(&reg.lists, issuer).used, index)
    }

    // ========== Views ==========

    #[view]
    /// Bitstring dai DUNG 16384 byte (64 khoi noi lai, khoi thieu = 0).
    /// purpose 0 = thu hoi, 1 = tam ngung, 2 = da dung (chi so da cap, cung thu tu
    /// bit BSL: chi so i = byte i/8, mask 0x80 >> (i%8)); gia tri khac abort
    /// E_INVALID_PURPOSE. Issuer chua co danh sach -> 16384 byte 0.
    public fun get_status_list(issuer: address, purpose: u8): vector<u8> acquires StatusRegistry {
        status_bits(issuer, purpose)
    }

    /// (used, revoked, suspended): ba dai bit day du 16384 byte moi dai, issuer chua
    /// co danh sach -> toan 0. Khong nhan chi so (verifier_view dung de giu "mu").
    public fun get_lists(issuer: address): (vector<u8>, vector<u8>, vector<u8>) acquires StatusRegistry {
        (
            status_bits(issuer, PURPOSE_USED),
            status_bits(issuer, PURPOSE_REVOCATION),
            status_bits(issuer, PURPOSE_SUSPENSION),
        )
    }

    /// Than cua get_status_list, tach ra de get_lists dung chung.
    fun status_bits(issuer: address, purpose: u8): vector<u8> acquires StatusRegistry {
        assert!(
            purpose == PURPOSE_REVOCATION || purpose == PURPOSE_SUSPENSION || purpose == PURPOSE_USED,
            errors::invalid_purpose()
        );
        let zero = zero_chunk();
        let out = vector::empty<u8>();
        let has_list = exists<StatusRegistry>(@vnu)
            && smart_table::contains(&borrow_global<StatusRegistry>(@vnu).lists, issuer);
        if (!has_list) {
            let k = 0;
            while (k < CHUNK_COUNT) {
                vector::append(&mut out, copy zero);
                k = k + 1;
            };
            return out
        };
        let list = smart_table::borrow(&borrow_global<StatusRegistry>(@vnu).lists, issuer);
        let table = if (purpose == PURPOSE_REVOCATION) {
            &list.revoked
        } else if (purpose == PURPOSE_SUSPENSION) {
            &list.suspended
        } else {
            &list.used
        };
        let k = 0;
        while (k < CHUNK_COUNT) {
            if (smart_table::contains(table, k)) {
                vector::append(&mut out, *smart_table::borrow(table, k));
            } else {
                vector::append(&mut out, copy zero);
            };
            k = k + 1;
        };
        out
    }

    #[view]
    /// (used, revoked, suspended) cua mot chi so. Chi so >= LIST_SIZE hoac issuer
    /// chua co danh sach -> (false, false, false).
    public fun get_status(issuer: address, index: u64): (bool, bool, bool) acquires StatusRegistry {
        if (!exists<StatusRegistry>(@vnu)) return (false, false, false);
        let reg = borrow_global<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) return (false, false, false);
        let list = smart_table::borrow(&reg.lists, issuer);
        (get_bit(&list.used, index), get_bit(&list.revoked, index), get_bit(&list.suspended, index))
    }

    #[view]
    /// (exists, used_count, revoked_count, suspended_count, version, updated_at).
    public fun get_list_meta(issuer: address): (bool, u64, u64, u64, u64, u64) acquires StatusRegistry {
        if (!exists<StatusRegistry>(@vnu)) return (false, 0, 0, 0, 0, 0);
        let reg = borrow_global<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) return (false, 0, 0, 0, 0, 0);
        let l = smart_table::borrow(&reg.lists, issuer);
        (true, l.used_count, l.revoked_count, l.suspended_count, l.version, l.updated_at)
    }

    // ========== Internal ==========

    /// Than chung cua revoke / suspend / reinstate. Thu tu kiem va ma loi:
    /// lo (E_INVALID_BATCH), ly do (E_REASON_TOO_LONG), danh sach ton tai
    /// (E_LIST_NOT_FOUND), quyen (ma cua authority hoac E_NOT_STATUS_AUTHORITY).
    fun change(caller: address, issuer: address, indices: vector<u64>, reason: vector<u8>, action: u8) acquires StatusRegistry {
        assert_batch(&indices);
        assert_reason(&reason);
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        assert!(smart_table::contains(&reg.lists, issuer), errors::list_not_found());
        assert_can_change(caller, issuer, action);

        let list = smart_table::borrow_mut(&mut reg.lists, issuer);
        let changed = vector::empty<u64>();
        let skipped = vector::empty<u64>();
        let n = vector::length(&indices);
        let i = 0;
        while (i < n) {
            let index = *vector::borrow(&indices, i);
            if (can_apply(list, action, index)) {
                if (action == ACTION_REVOKE) {
                    apply_revoke(list, index);
                } else if (action == ACTION_SUSPEND) {
                    set_bit(&mut list.suspended, index, true);
                    list.suspended_count = list.suspended_count + 1;
                } else {
                    set_bit(&mut list.suspended, index, false);
                    list.suspended_count = list.suspended_count - 1;
                };
                vector::push_back(&mut changed, index);
            } else {
                vector::push_back(&mut skipped, index);
            };
            i = i + 1;
        };
        let now = timestamp::now_seconds();
        list.version = list.version + 1;
        list.updated_at = now;
        event::emit(StatusChangedEvent { issuer, action, changed, skipped, reason, by: caller, at: now });
    }

    /// reinstate: chi admin / root. revoke, suspend: issuer tu xu ly (khong xet
    /// han uy quyen), admin / root, hoac issuer cha hien hanh cua sub-issuer.
    fun assert_can_change(caller: address, issuer: address, action: u8) {
        if (action == ACTION_REINSTATE) {
            authority::assert_is_active_admin(caller);
            return
        };
        if (caller == issuer) {
            authority::assert_can_manage_own_vcs(caller);
            return
        };
        if (authority::is_active_admin(caller)) return;
        assert!(authority::is_current_parent(caller, issuer), errors::not_status_authority());
        authority::assert_can_manage_own_vcs(caller);
    }

    /// Chi so da cap; revoke: chua thu hoi; suspend: chua thu hoi va chua ngung;
    /// reinstate: dang ngung va chua thu hoi. Chi so >= LIST_SIZE khong bao gio "used".
    fun can_apply(list: &IssuerList, action: u8, index: u64): bool {
        if (!get_bit(&list.used, index)) return false;
        let revoked = get_bit(&list.revoked, index);
        if (action == ACTION_REVOKE) return !revoked;
        let suspended = get_bit(&list.suspended, index);
        if (action == ACTION_SUSPEND) return !revoked && !suspended;
        suspended && !revoked
    }

    /// Dat bit thu hoi cua mot chi so da cap va chua thu hoi. Chi so dang tam ngung:
    /// xoa bit tam ngung, suspended_count - 1 (thu hoi de len tam ngung).
    fun apply_revoke(list: &mut IssuerList, index: u64) {
        if (get_bit(&list.suspended, index)) {
            set_bit(&mut list.suspended, index, false);
            list.suspended_count = list.suspended_count - 1;
        };
        set_bit(&mut list.revoked, index, true);
        list.revoked_count = list.revoked_count + 1;
    }

    fun zero_chunk(): vector<u8> {
        let v = vector::empty<u8>();
        let i = 0;
        while (i < CHUNK_BYTES) {
            vector::push_back(&mut v, 0u8);
            i = i + 1;
        };
        v
    }

    /// Mat na bit theo BSL: chi so 0 -> 0x80, chi so 7 -> 0x01.
    fun bit_mask(index: u64): u8 {
        let shift = ((index % 8) as u8);
        128u8 >> shift
    }

    fun get_bit(table: &SmartTable<u64, vector<u8>>, index: u64): bool {
        let chunk = index / CHUNK_BITS;
        if (!smart_table::contains(table, chunk)) return false;
        let bytes = smart_table::borrow(table, chunk);
        let pos = (index % CHUNK_BITS) / 8;
        (*vector::borrow(bytes, pos) & bit_mask(index)) != 0
    }

    /// Dat / xoa mot bit; tao khoi 256 byte 0 neu chua co. Goi voi index < LIST_SIZE.
    fun set_bit(table: &mut SmartTable<u64, vector<u8>>, index: u64, on: bool) {
        let chunk = index / CHUNK_BITS;
        if (!smart_table::contains(table, chunk)) {
            smart_table::add(table, chunk, zero_chunk());
        };
        let bytes = smart_table::borrow_mut(table, chunk);
        let b = vector::borrow_mut(bytes, (index % CHUNK_BITS) / 8);
        let mask = bit_mask(index);
        if (on) {
            *b = *b | mask;
        } else {
            *b = *b & (255u8 ^ mask);
        };
    }

    // ========== Test-only ==========

    #[test_only]
    public fun initialize_for_test(publisher: &signer) {
        init_module(publisher);
    }

    #[test_only]
    public fun mark_used_for_test(issuer: address, indices: vector<u64>) acquires StatusRegistry {
        mark_used(issuer, &indices);
    }

    #[test_only]
    public fun status_changed_event(
        issuer: address, action: u8, changed: vector<u64>, skipped: vector<u64>,
        reason: vector<u8>, by: address, at: u64,
    ): StatusChangedEvent {
        StatusChangedEvent { issuer, action, changed, skipped, reason, by, at }
    }
}
