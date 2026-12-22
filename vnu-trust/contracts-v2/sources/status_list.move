/// Danh sach trang thai VC kieu W3C Bitstring Status List, moi issuer mot danh sach.
///
/// Moi chi so (0..LIST_SIZE-1) la mot "cho" ma issuer cap cho mot VC khi neo lo
/// (vc_anchor::anchor_batch / reissue). Chi so duoc cap THEO DAI LIEN TUC: danh sach
/// giu `next_index` (so chi so da cap), moi lan cap lay [next_index, next_index + count).
/// Chi so hop le = index < next_index. Tren chuoi KHONG co thong tin ai nam o chi so
/// nao: chi so khong truy ra nguoi giu VC.
///
/// Hai bitstring cho moi issuer: revoked (thu hoi vinh vien) va suspended (tam ngung,
/// mo lai duoc), moi cai dai LIST_SIZE bit = 16384 byte, luu thanh 64 khoi 256 byte.
/// Ca bang lan khoi deu TAO LUOI: bang tao khi co thay doi dau tien, khoi tao khi ghi
/// bit dau tien vao khoi; thieu = toan 0.
///
/// Thu tu bit theo BSL: chi so i nam o byte i/8, mat na (0x80 >> (i % 8)), tuc
/// chi so 0 la bit TRAI NHAT cua byte 0. Khoi k chua byte [k*256, k*256+256).
///
/// Luat quyen (thu hoi luon de hon cap, quyet dinh #12; M-06):
///   revoke:    issuer tu xu ly (DID ACTIVE, vai tro ACTIVE; HET HAN uy quyen van duoc),
///              hoac issuer cha HIEN HANH cua sub-issuer, hoac root. Admin KHONG thu hoi
///              van bang cua don vi khac.
///   suspend:   nhu revoke, them admin dang hoat dong.
///   reinstate: chi admin dang hoat dong / root.
/// `*_one`: abort neu khong ap duoc. `*_many`: bo qua muc khong ap duoc (khong abort ca
/// lo), su kien chi mang cac chi so DA DOI. Thu hoi de len tam ngung: bit suspended cua
/// muc bi xoa va suspended_count giam 1.
module vnu::status_list {

    use std::option::{Self, Option};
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

    /// Tran so chi so moi lo (anchor_batch, *_many).
    const MAX_BATCH:            u64 = 1024;

    const ACTION_REVOKE:        u8 = 0;
    const ACTION_SUSPEND:       u8 = 1;
    const ACTION_REINSTATE:     u8 = 2;

    /// Ma ly do "cap lai" (constants: 5) cho chi so cu bi thay trong vc_anchor::reissue.
    const REASON_REISSUED:      u8 = 5;

    // ========== Structs ==========

    struct IssuerList has store {
        /// So chi so da cap; cung la chi so dau cua lan cap ke tiep.
        next_index: u64,
        /// khoi -> 256 byte; bang chua co (none) hoac khoi vang mat = toan 0.
        revoked: Option<SmartTable<u64, vector<u8>>>,
        suspended: Option<SmartTable<u64, vector<u8>>>,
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
    /// action: 0 revoke, 1 suspend, 2 reinstate. `changed` = cac chi so DA DOI (khong chua
    /// thong tin holder). `*_one` phat voi changed = [index].
    struct StatusChangedEvent has drop, store {
        issuer: address,
        action: u8,
        changed: vector<u64>,
        reason_code: u8,
        by: address,
        at: u64,
    }

    #[event]
    /// Thu hoi ca lo (vc_anchor::revoke_root): dai [start, start + count); `changed_count` la
    /// so chi so thuc su doi (da thu hoi tu truoc thi khong tinh).
    struct StatusRangeRevokedEvent has drop, store {
        issuer: address,
        start: u64,
        count: u64,
        changed_count: u64,
        reason_code: u8,
        by: address,
        at: u64,
    }

    // ========== Init ==========

    fun init_module(publisher: &signer) {
        move_to(publisher, StatusRegistry { lists: smart_table::new() });
    }

    // ========== Entry functions: mot chi so ==========

    /// Thu hoi (vinh vien) MOT chi so cua `issuer`. Abort neu khong ap duoc. Thu tu kiem:
    /// ma ly do, danh sach ton tai (E_LIST_NOT_FOUND), quyen (ma cua authority hoac
    /// E_NOT_STATUS_AUTHORITY), chi so da cap (E_INDEX_NOT_USED), chua thu hoi
    /// (E_VC_ALREADY_REVOKED).
    public entry fun revoke_one(caller: &signer, issuer: address, index: u64, reason_code: u8) acquires StatusRegistry {
        change_one(signer::address_of(caller), issuer, index, reason_code, ACTION_REVOKE);
    }

    /// Tam ngung MOT chi so. Them: chua dang tam ngung (E_VC_SUSPENDED).
    public entry fun suspend_one(caller: &signer, issuer: address, index: u64, reason_code: u8) acquires StatusRegistry {
        change_one(signer::address_of(caller), issuer, index, reason_code, ACTION_SUSPEND);
    }

    /// Mo lai MOT chi so dang tam ngung (E_VC_NOT_SUSPENDED neu khong). Chi admin / root.
    public entry fun reinstate_one(caller: &signer, issuer: address, index: u64, reason_code: u8) acquires StatusRegistry {
        change_one(signer::address_of(caller), issuer, index, reason_code, ACTION_REINSTATE);
    }

    // ========== Entry functions: nhieu chi so ==========

    /// Thu hoi (vinh vien) cac chi so cua `issuer`. 1..1024 chi so tang nghiem ngat.
    /// Thu tu kiem: ma ly do, lo (E_INVALID_BATCH), danh sach ton tai, quyen.
    public entry fun revoke_many(caller: &signer, issuer: address, indices: vector<u64>, reason_code: u8) acquires StatusRegistry {
        change_many(signer::address_of(caller), issuer, indices, reason_code, ACTION_REVOKE);
    }

    /// Tam ngung cac chi so cua `issuer`.
    public entry fun suspend_many(caller: &signer, issuer: address, indices: vector<u64>, reason_code: u8) acquires StatusRegistry {
        change_many(signer::address_of(caller), issuer, indices, reason_code, ACTION_SUSPEND);
    }

    /// Mo lai cac chi so dang tam ngung. CHI admin dang hoat dong hoac root:
    /// issuer tu ngung roi tu mo la ne kiem toan.
    public entry fun reinstate_many(caller: &signer, issuer: address, indices: vector<u64>, reason_code: u8) acquires StatusRegistry {
        change_many(signer::address_of(caller), issuer, indices, reason_code, ACTION_REINSTATE);
    }

    // ========== Friend (vc_anchor) ==========

    /// So chi so moi lan cap: 1..MAX_BATCH (E_INVALID_BATCH).
    public(friend) fun assert_count(count: u64) {
        assert!(count > 0 && count <= MAX_BATCH, errors::invalid_batch());
    }

    /// Cap dai [start, start + count) cho `issuer`; tao danh sach neu chua co. Abort
    /// E_START_MISMATCH neu start != next_index (tranh chap: nguoi goi doc lai next_index),
    /// E_INDEX_OUT_OF_RANGE neu start + count > LIST_SIZE. `count` da qua assert_count.
    public(friend) fun allocate(issuer: address, start: u64, count: u64) acquires StatusRegistry {
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) {
            smart_table::add(&mut reg.lists, issuer, IssuerList {
                next_index: 0,
                revoked: option::none(),
                suspended: option::none(),
                revoked_count: 0,
                suspended_count: 0,
                version: 0,
                updated_at: 0,
            });
        };
        let list = smart_table::borrow_mut(&mut reg.lists, issuer);
        assert!(start == list.next_index, errors::start_mismatch());
        // next_index <= LIST_SIZE nen start + count khong tran u64.
        assert!(start + count <= LIST_SIZE, errors::index_out_of_range());
        list.next_index = start + count;
        list.version = list.version + 1;
        list.updated_at = timestamp::now_seconds();
    }

    /// Thu hoi MOT chi so cua `old_issuer` cho vc_anchor::reissue, ly do ma 5 (cap lai).
    /// KHONG kiem quyen (reissue da kiem). Abort E_INDEX_NOT_USED neu chua cap (hoac
    /// issuer chua co danh sach), E_VC_ALREADY_REVOKED neu da thu hoi, E_VC_SUSPENDED
    /// neu dang tam ngung. Phat StatusChangedEvent (action 0).
    public(friend) fun revoke_for_reissue(old_issuer: address, old_index: u64, by: address) acquires StatusRegistry {
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        assert!(smart_table::contains(&reg.lists, old_issuer), errors::index_not_used());
        let list = smart_table::borrow_mut(&mut reg.lists, old_issuer);
        assert!(old_index < list.next_index, errors::index_not_used());
        assert!(!get_bit_opt(&list.revoked, old_index), errors::vc_already_revoked());
        assert!(!get_bit_opt(&list.suspended, old_index), errors::vc_suspended());

        apply_revoke(list, old_index);
        finish(list);
        event::emit(StatusChangedEvent {
            issuer: old_issuer,
            action: ACTION_REVOKE,
            changed: vector[old_index],
            reason_code: REASON_REISSUED,
            by,
            at: list.updated_at,
        });
    }

    /// Thu hoi (vinh vien) ca dai [start, start + count) cua `issuer` cho vc_anchor::revoke_root,
    /// lap theo BYTE (moi khoi chi muon mot lan). KHONG kiem quyen (nguoi goi da kiem). Chi so da
    /// thu hoi thi giu nguyen; chi so dang tam ngung thanh thu hoi (xoa bit tam ngung,
    /// suspended_count giam). Dai nam tron trong [0, next_index). Phat StatusRangeRevokedEvent.
    public(friend) fun revoke_range(
        issuer: address, start: u64, count: u64, by: address, reason_code: u8,
    ) acquires StatusRegistry {
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        let list = smart_table::borrow_mut(&mut reg.lists, issuer);
        if (option::is_none(&list.revoked)) {
            option::fill(&mut list.revoked, smart_table::new<u64, vector<u8>>());
        };
        let end = start + count;
        let newly = 0u64;
        let cleared = 0u64;
        let i = start;
        while (i < end) {
            let chunk = i / CHUNK_BITS;
            let chunk_end = (chunk + 1) * CHUNK_BITS;
            let seg_end = if (end < chunk_end) end else chunk_end;

            let rt = option::borrow_mut(&mut list.revoked);
            if (!smart_table::contains(rt, chunk)) {
                smart_table::add(rt, chunk, zero_chunk());
            };
            newly = newly + fill_range(smart_table::borrow_mut(rt, chunk), i, seg_end, true);

            // Bit tam ngung trong dai (neu co) phai bi xoa: thu hoi de len tam ngung.
            if (option::is_some(&list.suspended)) {
                let st = option::borrow_mut(&mut list.suspended);
                if (smart_table::contains(st, chunk)) {
                    cleared = cleared + fill_range(smart_table::borrow_mut(st, chunk), i, seg_end, false);
                };
            };
            i = seg_end;
        };
        list.revoked_count = list.revoked_count + newly;
        list.suspended_count = list.suspended_count - cleared;
        finish(list);
        event::emit(StatusRangeRevokedEvent {
            issuer, start, count, changed_count: newly, reason_code, by, at: list.updated_at,
        });
    }

    // ========== Doc gop (public, khong abort) ==========

    /// Hai lat bit cua dai [start, start + count): (revoked, suspended), moi lat dai
    /// ceil(count / 8) byte, bit j cua lat = chi so start + j, dong goi MSB-first (bit 0 =
    /// 0x80 cua byte 0). Issuer chua co danh sach -> hai lat toan 0. verifier_view dung de
    /// khong phai tra ca 16 KB.
    public fun bit_slices(issuer: address, start: u64, count: u64): (vector<u8>, vector<u8>) acquires StatusRegistry {
        let reg = borrow_global<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) {
            return (zero_bytes((count + 7) / 8), zero_bytes((count + 7) / 8))
        };
        let list = smart_table::borrow(&reg.lists, issuer);
        (slice_of(&list.revoked, start, count), slice_of(&list.suspended, start, count))
    }

    // ========== Views ==========

    #[view]
    /// Bitstring dai DUNG 16384 byte (64 khoi noi lai, khoi thieu = 0), cho dich vu dung
    /// danh sach co chu ky. purpose 0 = thu hoi, 1 = tam ngung (thu tu bit BSL: chi so i =
    /// byte i/8, mask 0x80 >> (i%8)); gia tri khac abort E_INVALID_PURPOSE. Issuer chua co
    /// danh sach -> 16384 byte 0. KICH THUOC TRA VE: 16 KB.
    public fun get_status_list(issuer: address, purpose: u8): vector<u8> acquires StatusRegistry {
        assert!(purpose == PURPOSE_REVOCATION || purpose == PURPOSE_SUSPENSION, errors::invalid_purpose());
        let zero = zero_chunk();
        let out = vector::empty<u8>();
        let reg = borrow_global<StatusRegistry>(@vnu);
        let k = 0;
        if (smart_table::contains(&reg.lists, issuer)) {
            let list = smart_table::borrow(&reg.lists, issuer);
            let opt = if (purpose == PURPOSE_REVOCATION) { &list.revoked } else { &list.suspended };
            while (k < CHUNK_COUNT) {
                if (has_chunk(opt, k)) {
                    vector::append(&mut out, *smart_table::borrow(option::borrow(opt), k));
                } else {
                    vector::append(&mut out, copy zero);
                };
                k = k + 1;
            };
        } else {
            while (k < CHUNK_COUNT) {
                vector::append(&mut out, copy zero);
                k = k + 1;
            };
        };
        out
    }

    #[view]
    /// (issued, revoked, suspended) cua mot chi so; issued = index < next_index. Issuer chua
    /// co danh sach -> (false, false, false).
    public fun get_status(issuer: address, index: u64): (bool, bool, bool) acquires StatusRegistry {
        let reg = borrow_global<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) return (false, false, false);
        let list = smart_table::borrow(&reg.lists, issuer);
        (index < list.next_index, get_bit_opt(&list.revoked, index), get_bit_opt(&list.suspended, index))
    }

    #[view]
    /// (exists, next_index, revoked_count, suspended_count, version, updated_at).
    public fun get_list_meta(issuer: address): (bool, u64, u64, u64, u64, u64) acquires StatusRegistry {
        let reg = borrow_global<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) return (false, 0, 0, 0, 0, 0);
        let l = smart_table::borrow(&reg.lists, issuer);
        (true, l.next_index, l.revoked_count, l.suspended_count, l.version, l.updated_at)
    }

    #[view]
    /// Chi so dau tien se cap cho `issuer` (= so chi so da cap); 0 neu chua co danh sach.
    /// Don vi cap doc gia tri nay truoc khi dung van bang (chi so nam trong noi dung duoc bam).
    public fun next_index(issuer: address): u64 acquires StatusRegistry {
        let reg = borrow_global<StatusRegistry>(@vnu);
        if (!smart_table::contains(&reg.lists, issuer)) return 0;
        smart_table::borrow(&reg.lists, issuer).next_index
    }

    // ========== Internal ==========

    /// lo hop le cho *_many: 1..MAX_BATCH chi so, tang nghiem ngat (chan trung lap khong ton O(n^2)).
    fun assert_batch(indices: &vector<u64>) {
        let n = vector::length(indices);
        assert_count(n);
        let i = 1;
        while (i < n) {
            assert!(*vector::borrow(indices, i) > *vector::borrow(indices, i - 1), errors::invalid_batch());
            i = i + 1;
        };
    }

    /// Than cua revoke_one / suspend_one / reinstate_one.
    fun change_one(caller: address, issuer: address, index: u64, reason_code: u8, action: u8) acquires StatusRegistry {
        constants::assert_reason_code(reason_code);
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        assert!(smart_table::contains(&reg.lists, issuer), errors::list_not_found());
        assert_can_change(caller, issuer, action);

        let list = smart_table::borrow_mut(&mut reg.lists, issuer);
        assert!(index < list.next_index, errors::index_not_used());
        let revoked = get_bit_opt(&list.revoked, index);
        let suspended = get_bit_opt(&list.suspended, index);
        assert!(!revoked, errors::vc_already_revoked());
        if (action == ACTION_SUSPEND) {
            assert!(!suspended, errors::vc_suspended());
        } else if (action == ACTION_REINSTATE) {
            assert!(suspended, errors::vc_not_suspended());
        };
        apply_action(list, action, index);
        finish(list);
        event::emit(StatusChangedEvent {
            issuer, action, changed: vector[index], reason_code, by: caller, at: list.updated_at,
        });
    }

    /// Than cua revoke_many / suspend_many / reinstate_many. Thu tu kiem va ma loi:
    /// ma ly do (E_INVALID_REASON_CODE), lo (E_INVALID_BATCH), danh sach ton tai
    /// (E_LIST_NOT_FOUND), quyen (ma cua authority hoac E_NOT_STATUS_AUTHORITY).
    fun change_many(caller: address, issuer: address, indices: vector<u64>, reason_code: u8, action: u8) acquires StatusRegistry {
        constants::assert_reason_code(reason_code);
        assert_batch(&indices);
        let reg = borrow_global_mut<StatusRegistry>(@vnu);
        assert!(smart_table::contains(&reg.lists, issuer), errors::list_not_found());
        assert_can_change(caller, issuer, action);

        let list = smart_table::borrow_mut(&mut reg.lists, issuer);
        let changed = vector::empty<u64>();
        let n = vector::length(&indices);
        let i = 0;
        while (i < n) {
            let index = *vector::borrow(&indices, i);
            if (can_apply(list, action, index)) {
                apply_action(list, action, index);
                vector::push_back(&mut changed, index);
            };
            i = i + 1;
        };
        // Khong co gi doi thi khong phat su kien, khong tang version, khong doi updated_at.
        if (vector::is_empty(&changed)) return;
        finish(list);
        event::emit(StatusChangedEvent { issuer, action, changed, reason_code, by: caller, at: list.updated_at });
    }

    /// reinstate: chi admin / root. suspend: issuer tu xu ly (khong xet han uy quyen),
    /// issuer cha hien hanh cua sub-issuer, hoac admin / root. revoke: nhu suspend nhung
    /// chi root (KHONG admin).
    fun assert_can_change(caller: address, issuer: address, action: u8) {
        if (action == ACTION_REINSTATE) {
            authority::assert_is_active_admin(caller);
            return
        };
        if (caller == issuer) {
            authority::assert_can_manage_own_vcs(caller);
            return
        };
        if (action == ACTION_SUSPEND && authority::is_active_admin(caller)) return;
        if (action == ACTION_REVOKE && caller == authority::get_root_admin()) return;
        assert!(authority::is_current_parent(caller, issuer), errors::not_status_authority());
        authority::assert_can_manage_own_vcs(caller);
    }

    /// Chi so da cap (< next_index); revoke: chua thu hoi; suspend: chua thu hoi va chua ngung;
    /// reinstate: dang ngung va chua thu hoi.
    fun can_apply(list: &IssuerList, action: u8, index: u64): bool {
        if (index >= list.next_index) return false;
        let revoked = get_bit_opt(&list.revoked, index);
        if (action == ACTION_REVOKE) return !revoked;
        let suspended = get_bit_opt(&list.suspended, index);
        if (action == ACTION_SUSPEND) return !revoked && !suspended;
        suspended && !revoked
    }

    /// Ghi thay doi (can_apply da dung hoac *_one da kiem).
    fun apply_action(list: &mut IssuerList, action: u8, index: u64) {
        if (action == ACTION_REVOKE) {
            apply_revoke(list, index);
        } else if (action == ACTION_SUSPEND) {
            set_bit_opt(&mut list.suspended, index, true);
            list.suspended_count = list.suspended_count + 1;
        } else {
            set_bit_opt(&mut list.suspended, index, false);
            list.suspended_count = list.suspended_count - 1;
        };
    }

    /// Dat bit thu hoi cua mot chi so chua thu hoi. Chi so dang tam ngung:
    /// xoa bit tam ngung, suspended_count - 1 (thu hoi de len tam ngung).
    fun apply_revoke(list: &mut IssuerList, index: u64) {
        if (get_bit_opt(&list.suspended, index)) {
            set_bit_opt(&mut list.suspended, index, false);
            list.suspended_count = list.suspended_count - 1;
        };
        set_bit_opt(&mut list.revoked, index, true);
        list.revoked_count = list.revoked_count + 1;
    }

    /// Danh sach vua doi: tang version, ghi moc thoi gian.
    fun finish(list: &mut IssuerList) {
        list.version = list.version + 1;
        list.updated_at = timestamp::now_seconds();
    }

    /// Dat (on = true) hoac xoa cac bit co chi so tuyet doi trong [from, to) cua MOT khoi
    /// (`bytes` la khoi chua dai do), lap theo byte. Tra ve so bit THUC SU doi.
    fun fill_range(bytes: &mut vector<u8>, from: u64, to: u64, on: bool): u64 {
        let changed = 0u64;
        let i = from;
        while (i < to) {
            let base = i / 8 * 8;
            let byte_end = base + 8;
            let hi = if (to < byte_end) to else byte_end;
            // Bit i..hi-1 cua byte nay, MSB-first: vi tri p <-> 0x80 >> p.
            let lo_off = ((i - base) as u8);
            let hi_off = ((hi - base) as u8);
            let mask = (((255u64 >> lo_off) & (255u64 ^ (255u64 >> hi_off))) as u8);
            let b = vector::borrow_mut(bytes, (i % CHUNK_BITS) / 8);
            let old = *b;
            if (on) {
                changed = changed + popcount(mask & (255u8 ^ old));
                *b = old | mask;
            } else {
                changed = changed + popcount(mask & old);
                *b = old & (255u8 ^ mask);
            };
            i = hi;
        };
        changed
    }

    fun popcount(x: u8): u64 {
        let n = 0u64;
        let v = x;
        while (v != 0) {
            n = n + ((v & 1) as u64);
            v = v >> 1;
        };
        n
    }

    /// Lat bit [start, start + count) cua mot bang (none / khoi vang = 0), bit j = chi so start + j.
    fun slice_of(opt: &Option<SmartTable<u64, vector<u8>>>, start: u64, count: u64): vector<u8> {
        let n_out = (count + 7) / 8;
        let out = zero_bytes(n_out);
        if (count == 0 || option::is_none(opt)) return out;
        let table = option::borrow(opt);

        // Buoc 1: sao chep NGUYEN BYTE nguon [first, last + 1] vao `src` (moi khoi muon mot lan;
        // khoi vang = 0; them mot byte de ghep khi start khong chia het cho 8).
        let first = start / 8;
        let last = (start + count - 1) / 8;
        let src = vector::empty<u8>();
        let b = first;
        while (b <= last + 1) {
            let chunk = b / CHUNK_BYTES;
            let chunk_last = (chunk + 1) * CHUNK_BYTES - 1;
            let seg_last = if (last + 1 < chunk_last) last + 1 else chunk_last;
            if (smart_table::contains(table, chunk)) {
                let bytes = smart_table::borrow(table, chunk);
                while (b <= seg_last) {
                    vector::push_back(&mut src, *vector::borrow(bytes, b % CHUNK_BYTES));
                    b = b + 1;
                };
            } else {
                while (b <= seg_last) {
                    vector::push_back(&mut src, 0u8);
                    b = b + 1;
                };
            };
        };

        // Buoc 2: moi byte ra = ghep hai byte nguon lien ke, dich s = start % 8 bit (MSB-first).
        let s = start % 8;
        let k = 0;
        while (k < n_out) {
            let hi = (*vector::borrow(&src, k) as u64);
            let v = if (s == 0) {
                hi
            } else {
                let lo = (*vector::borrow(&src, k + 1) as u64);
                ((hi << (s as u8)) | (lo >> ((8 - s) as u8))) & 255
            };
            *vector::borrow_mut(&mut out, k) = (v as u8);
            k = k + 1;
        };

        // Bit le o duoi: xoa cac bit vuot qua count o byte cuoi.
        let r = count % 8;
        if (r != 0) {
            let last_byte = vector::borrow_mut(&mut out, n_out - 1);
            *last_byte = *last_byte & (((255u64 << ((8 - r) as u8)) & 255) as u8);
        };
        out
    }

    fun zero_bytes(n: u64): vector<u8> {
        let v = vector::empty<u8>();
        let i = 0;
        while (i < n) {
            vector::push_back(&mut v, 0u8);
            i = i + 1;
        };
        v
    }

    fun zero_chunk(): vector<u8> {
        zero_bytes(CHUNK_BYTES)
    }

    /// Mat na bit theo BSL: chi so 0 -> 0x80, chi so 7 -> 0x01.
    fun bit_mask(index: u64): u8 {
        let shift = ((index % 8) as u8);
        128u8 >> shift
    }

    fun has_chunk(opt: &Option<SmartTable<u64, vector<u8>>>, chunk: u64): bool {
        option::is_some(opt) && smart_table::contains(option::borrow(opt), chunk)
    }

    fun get_bit_opt(opt: &Option<SmartTable<u64, vector<u8>>>, index: u64): bool {
        if (option::is_none(opt)) return false;
        get_bit(option::borrow(opt), index)
    }

    /// Dat / xoa mot bit; bang tao luoi khi dat bit dau tien (xoa bit tren bang chua co thi bo qua).
    fun set_bit_opt(opt: &mut Option<SmartTable<u64, vector<u8>>>, index: u64, on: bool) {
        if (option::is_none(opt)) {
            if (!on) return;
            option::fill(opt, smart_table::new<u64, vector<u8>>());
        };
        set_bit(option::borrow_mut(opt), index, on);
    }

    fun get_bit(table: &SmartTable<u64, vector<u8>>, index: u64): bool {
        let chunk = index / CHUNK_BITS;
        if (!smart_table::contains(table, chunk)) return false;
        let bytes = smart_table::borrow(table, chunk);
        let pos = (index % CHUNK_BITS) / 8;
        (*vector::borrow(bytes, pos) & bit_mask(index)) != 0
    }

    /// Dat / xoa mot bit; tao khoi 256 byte 0 neu chua co (xoa bit tren khoi vang thi bo qua).
    /// Goi voi index < LIST_SIZE.
    fun set_bit(table: &mut SmartTable<u64, vector<u8>>, index: u64, on: bool) {
        let chunk = index / CHUNK_BITS;
        if (!smart_table::contains(table, chunk)) {
            if (!on) return;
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
    public fun allocate_for_test(issuer: address, start: u64, count: u64) acquires StatusRegistry {
        allocate(issuer, start, count);
    }

    #[test_only]
    public fun status_changed_event(
        issuer: address, action: u8, changed: vector<u64>, reason_code: u8, by: address, at: u64,
    ): StatusChangedEvent {
        StatusChangedEvent { issuer, action, changed, reason_code, by, at }
    }

    #[test_only]
    public fun status_range_revoked_event(
        issuer: address, start: u64, count: u64, changed_count: u64, reason_code: u8, by: address, at: u64,
    ): StatusRangeRevokedEvent {
        StatusRangeRevokedEvent { issuer, start, count, changed_count, reason_code, by, at }
    }
}
