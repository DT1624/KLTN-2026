/// Cua so "khong tin cay" cua mot don vi cap: khoang thoi gian [from, to) ma cac van
/// bang do don vi ky TRONG khoang do khong duoc coi la hop le (vd. khoa bi lo tu
/// thoi diem `from`). Giup ben xac minh phan biet van bang cap truoc / sau su co
/// ma khong thu hoi hang loat. Them lien ket ke nhiem (don vi cu -> don vi moi) khi
/// don vi doi khoa.
///
/// Module moi them khi nang cap: resource TrustWindows tao o init_module (chay voi
/// signer cua object goi). Chuoi chi cung cap du lieu; ket luan "van bang hop le
/// luc t" do ben xac minh tinh bang `issuer_valid_at`.
///
/// Quyen: them cua so va noi ke nhiem: admin dang hoat dong hoac root. Dong cua so
/// (mo lai niem tin tu mot thoi diem): CHI root.
module vnu::trust_window {

    use std::signer;
    use std::vector;
    use aptos_std::smart_table::{Self, SmartTable};
    use aptos_framework::event;
    use aptos_framework::timestamp;
    use vnu::authority;
    use vnu::constants;
    use vnu::errors;

    // ========== Constants ==========

    /// Toi da so cua so moi don vi.
    const MAX_WINDOWS: u64 = 8;
    /// Gia tri tra ve cua issuer_valid_at khi khong cua so nao khop.
    const NO_WINDOW: u64 = 18446744073709551615;

    // ========== Structs ==========

    struct TrustWindow has copy, drop, store {
        from: u64,
        /// 0 = chua dong (vo han).
        to: u64,
        set_by: address,
        set_at: u64,
        reason_code: u8,
    }

    struct TrustWindows has key {
        by_issuer: SmartTable<address, vector<TrustWindow>>,
        /// Don vi cu -> don vi ke nhiem.
        successor: SmartTable<address, address>,
    }

    // ========== Events ==========

    #[event]
    struct TrustWindowAddedEvent has drop, store {
        issuer: address,
        index: u64,
        from: u64,
        to: u64,
        by: address,
        reason_code: u8,
        at: u64,
    }

    #[event]
    struct TrustWindowClosedEvent has drop, store {
        issuer: address,
        index: u64,
        to: u64,
        by: address,
        at: u64,
    }

    #[event]
    struct SuccessorLinkedEvent has drop, store {
        old: address,
        new: address,
        by: address,
        at: u64,
    }

    // ========== Init ==========

    fun init_module(sender: &signer) {
        move_to(sender, TrustWindows { by_issuer: smart_table::new(), successor: smart_table::new() });
    }

    // ========== Entry functions ==========

    /// Them cua so [from, to) cho `issuer` (to = 0: chua dong). Thu tu kiem: ma ly do
    /// (E_INVALID_REASON_CODE), quyen (E_NOT_ADMIN), issuer co vai tro
    /// (E_WINDOW_ISSUER_NO_ROLE), khoang (E_WINDOW_INVALID_RANGE: from <= now,
    /// to = 0 hoac to > from), gioi han 8 cua so (E_WINDOW_LIMIT_REACHED).
    public entry fun add_window(
        caller: &signer,
        issuer: address,
        from: u64,
        to: u64,
        reason_code: u8,
    ) acquires TrustWindows {
        constants::coded_reason(reason_code);
        let caller_addr = signer::address_of(caller);
        assert!(authority::is_active_admin(caller_addr), errors::not_admin());
        assert!(authority::has_issuer_role(issuer), errors::window_issuer_no_role());
        let now = timestamp::now_seconds();
        assert!(from <= now && (to == 0 || to > from), errors::window_invalid_range());

        let tw = borrow_global_mut<TrustWindows>(@vnu);
        if (!smart_table::contains(&tw.by_issuer, issuer)) {
            smart_table::add(&mut tw.by_issuer, issuer, vector::empty<TrustWindow>());
        };
        let list = smart_table::borrow_mut(&mut tw.by_issuer, issuer);
        let index = vector::length(list);
        assert!(index < MAX_WINDOWS, errors::window_limit_reached());
        vector::push_back(list, TrustWindow { from, to, set_by: caller_addr, set_at: now, reason_code });
        event::emit(TrustWindowAddedEvent { issuer, index, from, to, by: caller_addr, reason_code, at: now });
    }

    /// Dong cua so dang mo tai `to`. CHI root. Thu tu kiem: quyen (E_NOT_ROOT_ADMIN),
    /// cua so ton tai (E_WINDOW_NOT_FOUND), dang mo (E_WINDOW_NOT_OPEN), khoang
    /// (E_WINDOW_INVALID_RANGE: to > from va to <= now).
    public entry fun close_window(caller: &signer, issuer: address, index: u64, to: u64) acquires TrustWindows {
        let caller_addr = signer::address_of(caller);
        assert!(caller_addr == authority::get_root_admin(), errors::not_root_admin());
        let tw = borrow_global_mut<TrustWindows>(@vnu);
        assert!(smart_table::contains(&tw.by_issuer, issuer), errors::window_not_found());
        let list = smart_table::borrow_mut(&mut tw.by_issuer, issuer);
        assert!(index < vector::length(list), errors::window_not_found());
        let w = vector::borrow_mut(list, index);
        assert!(w.to == 0, errors::window_not_open());
        let now = timestamp::now_seconds();
        assert!(to > w.from && to <= now, errors::window_invalid_range());
        w.to = to;
        event::emit(TrustWindowClosedEvent { issuer, index, to, by: caller_addr, at: now });
    }

    /// Noi don vi cu `old` voi don vi ke nhiem `new` (ghi de neu da co). Thu tu kiem:
    /// quyen (E_NOT_ADMIN), old != new va khong tao vong 1 buoc (E_SUCCESSOR_INVALID),
    /// `new` co vai tro (E_WINDOW_ISSUER_NO_ROLE).
    public entry fun link_successor(caller: &signer, old: address, new: address) acquires TrustWindows {
        let caller_addr = signer::address_of(caller);
        assert!(authority::is_active_admin(caller_addr), errors::not_admin());
        assert!(old != new, errors::successor_invalid());
        assert!(authority::has_issuer_role(new), errors::window_issuer_no_role());
        let tw = borrow_global_mut<TrustWindows>(@vnu);
        // Vong 1 buoc: `new` da tro nguoc ve `old`.
        assert!(
            !smart_table::contains(&tw.successor, new) || *smart_table::borrow(&tw.successor, new) != old,
            errors::successor_invalid(),
        );
        smart_table::upsert(&mut tw.successor, old, new);
        event::emit(SuccessorLinkedEvent { old, new, by: caller_addr, at: timestamp::now_seconds() });
    }

    // ========== Views ==========

    #[view]
    /// (valid, window_index): valid = false neu `t` thuoc [from, to) cua mot cua so nao
    /// (to = 0 la vo han), kem chi so cua so dau tien khop; khong khop -> (true, u64::MAX).
    public fun issuer_valid_at(issuer: address, t: u64): (bool, u64) acquires TrustWindows {
        if (!exists<TrustWindows>(@vnu)) return (true, NO_WINDOW);
        let tw = borrow_global<TrustWindows>(@vnu);
        if (!smart_table::contains(&tw.by_issuer, issuer)) return (true, NO_WINDOW);
        let list = smart_table::borrow(&tw.by_issuer, issuer);
        let n = vector::length(list);
        let i = 0;
        while (i < n) {
            let w = vector::borrow(list, i);
            if (t >= w.from && (w.to == 0 || t < w.to)) return (false, i);
            i = i + 1;
        };
        (true, NO_WINDOW)
    }

    #[view]
    /// Moi cua so cua `issuer`, theo thu tu them. Chua co -> [].
    public fun get_windows(issuer: address): vector<TrustWindow> acquires TrustWindows {
        if (!exists<TrustWindows>(@vnu)) return vector[];
        let tw = borrow_global<TrustWindows>(@vnu);
        if (!smart_table::contains(&tw.by_issuer, issuer)) return vector[];
        *smart_table::borrow(&tw.by_issuer, issuer)
    }

    #[view]
    /// Don vi ke nhiem cua `issuer`; @0x0 neu khong co.
    public fun get_successor(issuer: address): address acquires TrustWindows {
        if (!exists<TrustWindows>(@vnu)) return @0x0;
        let tw = borrow_global<TrustWindows>(@vnu);
        if (!smart_table::contains(&tw.successor, issuer)) return @0x0;
        *smart_table::borrow(&tw.successor, issuer)
    }

    // ========== Test-only ==========

    #[test_only]
    public fun initialize_for_test(publisher: &signer) {
        init_module(publisher);
    }
}
