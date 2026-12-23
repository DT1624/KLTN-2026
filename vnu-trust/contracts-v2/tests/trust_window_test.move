// Dac ta vnu::trust_window: cua so khong tin cay [from, to) cua don vi cap + lien ket ke nhiem.
// add_window: ma ly do 3032, quyen admin 1002, issuer co vai tro 1034, khoang 1030, toi da 8 (1031).
// close_window: CHI root 1001, ton tai 1032, dang mo 1033, khoang (to > from, to <= now) 1030.
// link_successor: quyen 1002, old != new va khong vong 1 buoc 1035, new co vai tro 1034.
// issuer_valid_at(t): false <=> t thuoc [from, to) (to = 0 vo han); bien: t == from -> false, t == to -> true.
#[test_only]
module vnu::trust_window_test {
    use std::vector;
    use aptos_framework::event;
    use vnu::authority;
    use vnu::errors;
    use vnu::trust_window;
    use vnu::test_utils as t;

    const NO_WINDOW: u64 = 18446744073709551615;

    /// Root, admin1, issuer1/2/3 (khong het han). Dong ho o T0 + 1000.
    fun world(): (signer, signer) {
        let root = t::setup_all();
        let admin = t::admin(&root, t::admin1_addr());
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::issuer(&root, t::issuer3_addr(), t::bachelor(), 0);
        t::advance(1000);
        (root, admin)
    }

    fun nwin(a: address): u64 { vector::length(&trust_window::get_windows(a)) }

    // ===================== issuer_valid_at =====================

    #[test]
    fun no_window_means_valid_with_sentinel_index() {
        let (root, admin) = world();
        let (v, idx) = trust_window::issuer_valid_at(t::issuer1_addr(), t::t0());
        assert!(v && idx == NO_WINDOW, 0);
        // Dia chi khong co vai tro cung khong abort.
        let (v2, idx2) = trust_window::issuer_valid_at(t::random1_addr(), 5);
        assert!(v2 && idx2 == NO_WINDOW, 1);
        assert!(nwin(t::issuer1_addr()) == 0, 2);
    }

    #[test]
    fun no_resource_view_defaults_without_abort() {
        let _root = t::setup();
        let (v, idx) = trust_window::issuer_valid_at(t::issuer1_addr(), 5);
        assert!(v && idx == NO_WINDOW, 0);
        assert!(nwin(t::issuer1_addr()) == 0, 1);
        assert!(trust_window::get_successor(t::issuer1_addr()) == @0x0, 2);
    }

    #[test]
    fun closed_window_boundaries_from_inclusive_to_exclusive() {
        let (root, admin) = world();
        let from = t::t0() + 100;
        let to = t::t0() + 500;
        trust_window::add_window(&root, t::issuer1_addr(), from, to, 1);
        let a = t::issuer1_addr();
        let (v0, _) = trust_window::issuer_valid_at(a, from - 1);
        assert!(v0, 0);
        let (v1, i1) = trust_window::issuer_valid_at(a, from);
        assert!(!v1 && i1 == 0, 1);
        let (v2, _) = trust_window::issuer_valid_at(a, to - 1);
        assert!(!v2, 2);
        let (v3, i3) = trust_window::issuer_valid_at(a, to);
        assert!(v3 && i3 == NO_WINDOW, 3);
        let (v4, _) = trust_window::issuer_valid_at(a, to + 1000);
        assert!(v4, 4);
        // Don vi khac khong bi anh huong.
        let (v5, _) = trust_window::issuer_valid_at(t::issuer2_addr(), from + 10);
        assert!(v5, 5);
    }

    #[test]
    fun open_ended_window_is_infinite() {
        let (root, admin) = world();
        let from = t::t0() + 100;
        trust_window::add_window(&root, t::issuer1_addr(), from, 0, 1);
        let a = t::issuer1_addr();
        let (v0, _) = trust_window::issuer_valid_at(a, from - 1);
        assert!(v0, 0);
        let (v1, _) = trust_window::issuer_valid_at(a, from);
        assert!(!v1, 1);
        let (v2, _) = trust_window::issuer_valid_at(a, 18446744073709551614);
        assert!(!v2, 2);
    }

    #[test]
    fun two_windows_each_matches_with_its_own_index() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0() + 100, t::t0() + 200, 1);
        trust_window::add_window(&root, a, t::t0() + 300, 0, 2);
        let (v_gap, i_gap) = trust_window::issuer_valid_at(a, t::t0() + 250);
        assert!(v_gap && i_gap == NO_WINDOW, 0);
        let (v_a, i_a) = trust_window::issuer_valid_at(a, t::t0() + 150);
        assert!(!v_a && i_a == 0, 1);
        let (v_b, i_b) = trust_window::issuer_valid_at(a, t::t0() + 300);
        assert!(!v_b && i_b == 1, 2);
        let (v_end, _) = trust_window::issuer_valid_at(a, t::t0() + 200);
        assert!(v_end, 3);
    }

    #[test]
    fun overlapping_windows_report_first_matching_index() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0() + 100, t::t0() + 400, 1);
        trust_window::add_window(&root, a, t::t0() + 200, t::t0() + 600, 2);
        let (v, i) = trust_window::issuer_valid_at(a, t::t0() + 300);
        assert!(!v && i == 0, 0);
        let (v2, i2) = trust_window::issuer_valid_at(a, t::t0() + 500);
        assert!(!v2 && i2 == 1, 1);
    }

    // ===================== add_window =====================

    #[test]
    fun add_window_stores_all_fields_and_emits_event() {
        let (root, admin) = world();
        let from = t::t0() + 100;
        trust_window::add_window(&root, t::issuer1_addr(), from, 0, 1);
        // Cung tham so, cung nguoi, cung thoi diem: hai vector bang nhau; doi 1 truong thi khac.
        trust_window::add_window(&root, t::issuer2_addr(), from, 0, 1);
        trust_window::add_window(&root, t::issuer3_addr(), from, 0, 2);
        assert!(trust_window::get_windows(t::issuer1_addr()) == trust_window::get_windows(t::issuer2_addr()), 0);
        assert!(trust_window::get_windows(t::issuer1_addr()) != trust_window::get_windows(t::issuer3_addr()), 1);
        assert!(nwin(t::issuer1_addr()) == 1, 2);
        assert!(vector::length(&event::emitted_events<trust_window::TrustWindowAddedEvent>()) == 3, 3);
    }

    #[test]
    fun root_can_add_window_and_from_equal_now_is_allowed() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::now(), 0, 0);
        assert!(nwin(t::issuer1_addr()) == 1, 0);
        let (v, _) = trust_window::issuer_valid_at(t::issuer1_addr(), t::now());
        assert!(!v, 1);
    }

    #[test]
    fun window_for_revoked_issuer_is_allowed_role_record_remains() {
        let (root, admin) = world();
        authority::revoke_issuer(&root, t::issuer1_addr(), 0);
        trust_window::add_window(&root, t::issuer1_addr(), t::t0(), 0, 1);
        assert!(nwin(t::issuer1_addr()) == 1, 0);
    }

    #[test]
    fun to_greater_than_now_is_allowed_on_add() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0(), t::now() + 5000, 1);
        assert!(nwin(t::issuer1_addr()) == 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun add_window_code_9_aborts_before_permission() {
        let (root, admin) = world();
        let s = t::account(t::random1_addr());
        trust_window::add_window(&s, t::issuer1_addr(), t::t0(), 0, 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = vnu::trust_window)]
    fun ordinary_user_cannot_add_window_even_for_issuer_without_role() {
        let (root, admin) = world();
        let u = t::user(t::holder1_addr());
        // Dia chi khong co vai tro + from > now: quyen phai duoc kiem truoc.
        trust_window::add_window(&u, t::random1_addr(), t::now() + 1, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = vnu::trust_window)]
    fun issuer_cannot_add_window_for_itself() {
        let (root, admin) = world();
        let i = t::signer_of(t::issuer1_addr());
        let _ = root;
        trust_window::add_window(&i, t::issuer1_addr(), t::t0(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_ISSUER_NO_ROLE, location = vnu::trust_window)]
    fun add_window_for_address_without_role_aborts_1034_before_range() {
        let (root, admin) = world();
        // from > now cung sai khoang: ma 1034 chung to kiem vai tro truoc kiem khoang.
        trust_window::add_window(&root, t::random1_addr(), t::now() + 1, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun add_window_from_in_future_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::now() + 1, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun add_window_to_equal_from_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, t::t0() + 100, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun add_window_to_before_from_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, t::t0() + 50, 1);
    }

    #[test]
    fun add_window_to_just_above_from_is_allowed() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, t::t0() + 101, 1);
        assert!(nwin(t::issuer1_addr()) == 1, 0);
    }

    #[test]
    fun eight_windows_allowed_per_issuer_and_limit_is_per_issuer() {
        let (root, admin) = world();
        let k = 0;
        while (k < 8) {
            trust_window::add_window(&root, t::issuer1_addr(), t::t0() + k * 10, t::t0() + k * 10 + 5, 1);
            k = k + 1;
        };
        assert!(nwin(t::issuer1_addr()) == 8, 0);
        trust_window::add_window(&root, t::issuer2_addr(), t::t0(), 0, 1);
        assert!(nwin(t::issuer2_addr()) == 1, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_LIMIT_REACHED, location = vnu::trust_window)]
    fun ninth_window_aborts_1031() {
        let (root, admin) = world();
        let k = 0;
        while (k < 9) {
            trust_window::add_window(&root, t::issuer1_addr(), t::t0() + k * 10, t::t0() + k * 10 + 5, 1);
            k = k + 1;
        };
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun range_check_precedes_limit_check() {
        let (root, admin) = world();
        let k = 0;
        while (k < 8) {
            trust_window::add_window(&root, t::issuer1_addr(), t::t0() + k * 10, t::t0() + k * 10 + 5, 1);
            k = k + 1;
        };
        trust_window::add_window(&root, t::issuer1_addr(), t::now() + 1, 0, 1);
    }

    // ===================== close_window =====================

    #[test]
    fun root_closes_open_window_and_validity_resumes() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        let from = t::t0() + 100;
        trust_window::add_window(&root, a, from, 0, 1);
        trust_window::close_window(&root, a, 0, t::t0() + 600);
        let (v_in, _) = trust_window::issuer_valid_at(a, t::t0() + 599);
        assert!(!v_in, 0);
        let (v_at, _) = trust_window::issuer_valid_at(a, t::t0() + 600);
        assert!(v_at, 1);
        // Cung ket qua nhu them thang cua so dong [from, to) cung luc (so khop moi truong).
        trust_window::add_window(&root, t::issuer2_addr(), from, t::t0() + 600, 1);
        assert!(trust_window::get_windows(a) == trust_window::get_windows(t::issuer2_addr()), 2);
        assert!(vector::length(&event::emitted_events<trust_window::TrustWindowClosedEvent>()) == 1, 3);
    }

    #[test]
    fun close_to_equal_now_is_allowed_and_second_window_index_works() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0() + 10, t::t0() + 20, 1);
        trust_window::add_window(&root, a, t::t0() + 30, 0, 2);
        trust_window::close_window(&root, a, 1, t::now());
        let (v, _) = trust_window::issuer_valid_at(a, t::now());
        assert!(v, 0);
        let (v2, i2) = trust_window::issuer_valid_at(a, t::now() - 1);
        assert!(!v2 && i2 == 1, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun admin_cannot_close_window() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&admin, t::issuer1_addr(), 0, t::t0() + 200);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun close_permission_precedes_window_lookup() {
        let (root, admin) = world();
        trust_window::close_window(&admin, t::issuer1_addr(), 5, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_NOT_FOUND, location = vnu::trust_window)]
    fun close_for_issuer_without_windows_aborts_1032() {
        let (root, admin) = world();
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 200);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_NOT_FOUND, location = vnu::trust_window)]
    fun close_index_out_of_range_aborts_1032() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 1, t::t0() + 200);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_NOT_OPEN, location = vnu::trust_window)]
    fun closing_twice_aborts_1033() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 200);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 300);
    }

    // Dac ta moi (145.79 muc 1): root RUT NGAN duoc cua so da dong co w.to > to; 1033 chi khi w.to <= to
    // (khong rut ngan). Ca cu (to = 1 -> 1033) khoa hanh vi cu; nay to = 1 <= from la khoang sai (1030).
    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun closing_window_added_closed_with_to_not_after_from_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, t::t0() + 200, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun close_to_in_future_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::now() + 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun close_to_equal_from_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 100);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun close_to_before_from_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 50);
    }

    // ===================== link_successor =====================

    #[test]
    fun admin_links_successor_and_view_reports_it() {
        let (root, admin) = world();
        assert!(trust_window::get_successor(t::issuer1_addr()) == @0x0, 0);
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        assert!(trust_window::get_successor(t::issuer1_addr()) == t::issuer2_addr(), 1);
        // Chieu nguoc khong tu co.
        assert!(trust_window::get_successor(t::issuer2_addr()) == @0x0, 2);
        assert!(vector::length(&event::emitted_events<trust_window::SuccessorLinkedEvent>()) == 1, 3);
    }

    #[test]
    fun root_links_and_relinking_overwrites() {
        let (root, admin) = world();
        trust_window::link_successor(&root, t::issuer1_addr(), t::issuer2_addr());
        trust_window::link_successor(&root, t::issuer1_addr(), t::issuer3_addr());
        assert!(trust_window::get_successor(t::issuer1_addr()) == t::issuer3_addr(), 0);
        assert!(vector::length(&event::emitted_events<trust_window::SuccessorLinkedEvent>()) == 2, 1);
    }

    // DOI KY VONG (145.12, quyet dinh N1): truoc day `old` khong can vai tro; nay link_successor dong
    // vai tro issuer cua old (1037 successor_old_no_role).
    #[test]
    #[expected_failure(abort_code = 1037, location = vnu::trust_window)]
    fun old_issuer_must_have_role_too() {
        let (_root, admin) = world();
        trust_window::link_successor(&admin, t::random1_addr(), t::issuer2_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = vnu::trust_window)]
    fun ordinary_user_cannot_link_and_permission_precedes_old_eq_new() {
        let (root, admin) = world();
        let u = t::user(t::holder1_addr());
        trust_window::link_successor(&u, t::issuer1_addr(), t::issuer1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_SUCCESSOR_INVALID, location = vnu::trust_window)]
    fun link_to_itself_aborts_1035() {
        let (root, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_SUCCESSOR_INVALID, location = vnu::trust_window)]
    fun old_eq_new_checked_before_role_check() {
        let (root, admin) = world();
        // Dia chi khong vai tro: neu kiem vai tro truoc se ra 1034.
        trust_window::link_successor(&admin, t::random1_addr(), t::random1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_SUCCESSOR_INVALID, location = vnu::trust_window)]
    fun one_step_cycle_aborts_1035() {
        let (root, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        trust_window::link_successor(&admin, t::issuer2_addr(), t::issuer1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_ISSUER_NO_ROLE, location = vnu::trust_window)]
    fun new_without_role_aborts_1034() {
        let (root, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::random1_addr());
    }

    #[test]
    fun chain_a_to_b_to_c_is_allowed() {
        let (root, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        trust_window::link_successor(&admin, t::issuer2_addr(), t::issuer3_addr());
        assert!(trust_window::get_successor(t::issuer2_addr()) == t::issuer3_addr(), 0);
    }

    // ===================== v3: quyen them / dong cua so (ma tran quyen) =====================
    // from = 0 nghia "bay gio" (quan tri vien dung); from < now (lui ve qua khu) CHI root (1001);
    // from > now: 1030 cho moi nguoi (kiem khoang TRUOC kiem quyen lui); dong cua so CHI root (1001).

    fun window_bytes(from: u64, to: u64, by: address, at: u64, rc: u8): vector<u8> {
        let out = vector[1u8];
        vector::append(&mut out, std::bcs::to_bytes(&from));
        vector::append(&mut out, std::bcs::to_bytes(&to));
        vector::append(&mut out, std::bcs::to_bytes(&by));
        vector::append(&mut out, std::bcs::to_bytes(&at));
        vector::append(&mut out, std::bcs::to_bytes(&rc));
        out
    }

    #[test]
    fun admin_add_window_from_zero_stores_now_and_all_fields() {
        let (_root, admin) = world();
        let now = t::now();
        trust_window::add_window(&admin, t::issuer1_addr(), 0, 0, 2);
        // Absolute: from = now (khong phai 0), to = 0 (mo), set_by = admin1, set_at = now, ma 2.
        assert!(std::bcs::to_bytes(&trust_window::get_windows(t::issuer1_addr()))
            == window_bytes(now, 0, t::admin1_addr(), now, 2), 0);
        let (v_now, idx) = trust_window::issuer_valid_at(t::issuer1_addr(), now);
        let (v_before, _) = trust_window::issuer_valid_at(t::issuer1_addr(), now - 1);
        assert!(!v_now && idx == 0 && v_before, 1);
        assert!(vector::length(&event::emitted_events<trust_window::TrustWindowAddedEvent>()) == 1, 2);
        assert!(event::was_event_emitted(&trust_window::trust_window_added_event(t::issuer1_addr(), 0, now, 0, t::admin1_addr(), 2, now)), 3);
    }

    #[test]
    fun admin_add_window_from_equal_now_is_allowed() {
        let (_root, admin) = world();
        let now = t::now();
        // Dac ta moi (145.79 muc 1): nguoi khong phai root chi duoc to == 0 (mo), nen dung to = 0.
        trust_window::add_window(&admin, t::issuer1_addr(), now, 0, 1);
        assert!(std::bcs::to_bytes(&trust_window::get_windows(t::issuer1_addr()))
            == window_bytes(now, 0, t::admin1_addr(), now, 1), 0);
    }

    #[test]
    fun root_add_window_from_zero_also_means_now() {
        let (root, _admin) = world();
        let now = t::now();
        trust_window::add_window(&root, t::issuer1_addr(), 0, 0, 0);
        assert!(std::bcs::to_bytes(&trust_window::get_windows(t::issuer1_addr()))
            == window_bytes(now, 0, t::root_addr(), now, 0), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun admin_add_window_in_the_past_aborts_1001() {
        let (_root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun admin_add_window_one_second_in_the_past_aborts_1001() {
        let (_root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::now() - 1, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun admin_add_window_from_one_aborts_1001() {
        let (_root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), 1, 0, 1);
    }

    #[test]
    fun root_can_add_window_back_to_from_1_covering_everything_before() {
        let (root, _admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), 1, t::t0() + 10, 4);
        let (v0, _) = trust_window::issuer_valid_at(t::issuer1_addr(), 0);
        let (v1, i1) = trust_window::issuer_valid_at(t::issuer1_addr(), 1);
        let (v_in, _) = trust_window::issuer_valid_at(t::issuer1_addr(), t::t0());
        let (v_end, _) = trust_window::issuer_valid_at(t::issuer1_addr(), t::t0() + 10);
        assert!(v0 && !v1 && i1 == 0 && !v_in && v_end, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun admin_add_window_from_in_future_aborts_1030_not_1001() {
        let (_root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::now() + 1, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun admin_add_window_with_to_not_after_past_from_aborts_1030_before_permission() {
        let (_root, admin) = world();
        // from < now (se la 1001) nhung to <= from: khoang sai duoc kiem truoc.
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, t::t0() + 100, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun admin_add_window_from_zero_with_to_not_after_now_aborts_1030() {
        let (_root, admin) = world();
        // from = 0 -> now; to = now khong lon hon from.
        trust_window::add_window(&admin, t::issuer1_addr(), 0, t::now(), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = vnu::trust_window)]
    fun plain_user_add_window_from_zero_aborts_1002() {
        let (_root, _admin) = world();
        let u = t::user(t::holder1_addr());
        trust_window::add_window(&u, t::issuer1_addr(), 0, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun admin_cannot_close_a_root_added_window_1001() {
        let (root, admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&admin, t::issuer1_addr(), 0, t::t0() + 300);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun close_window_permission_precedes_existence() {
        let (_root, admin) = world();
        trust_window::close_window(&admin, t::issuer1_addr(), 5, t::t0() + 300);
    }

    #[test]
    fun admin_window_from_now_is_closed_by_root_only_and_then_validity_resumes() {
        let (root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), 0, 0, 1);
        t::advance(60);
        let end = t::now();
        trust_window::close_window(&root, t::issuer1_addr(), 0, end);
        let (v_inside, _) = trust_window::issuer_valid_at(t::issuer1_addr(), end - 1);
        let (v_end, _) = trust_window::issuer_valid_at(t::issuer1_addr(), end);
        assert!(!v_inside && v_end, 0);
    }
}

// ===== 145.79 muc 1: nguoi khong phai root chi duoc to == 0; root rut ngan cua so co to xa =====
#[test_only]
module vnu::trust_window_p4_test {
    use std::vector;
    use vnu::errors;
    use vnu::trust_window;
    use vnu::test_utils as t;

    fun world(): (signer, signer) {
        let root = t::setup_all();
        let admin = t::admin(&root, t::admin1_addr());
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::advance(1000);
        (root, admin)
    }

    /// admin dat to xa -> khong ai dong duoc -> phai bi chan (E_NOT_ROOT_ADMIN 1001).
    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun p4_admin_add_window_with_far_to_aborts_1001() {
        let (_root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), 0, 4000000000, 1);
    }

    /// admin dat to = now + 1 cung bi chan (moi to != 0).
    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun p4_admin_add_window_with_any_nonzero_to_aborts_1001() {
        let (_root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), 0, t::now() + 1, 1);
    }

    /// admin to = 0 van duoc.
    #[test]
    fun p4_admin_add_window_open_ended_still_allowed() {
        let (_root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), 0, 0, 1);
        assert!(vector::length(&trust_window::get_windows(t::issuer1_addr())) == 1, 0);
    }

    /// root tao cua so [t0+100, to xa) (from qua khu), roi root rut ngan ve now: duoc, issuer_valid_at sau now = hop le.
    #[test]
    fun p4_root_shortens_far_window_to_now() {
        let (root, _admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0() + 100, 4000000000, 1);
        let now = t::now();
        trust_window::close_window(&root, a, 0, now);
        let ws = trust_window::get_windows(a);
        assert!(vector::length(&ws) == 1, 0);
        let (v_in, i_in) = trust_window::issuer_valid_at(a, now - 1);
        assert!(!v_in && i_in == 0, 1);
        let (v_after, _) = trust_window::issuer_valid_at(a, now);
        assert!(v_after, 2);
    }

    /// Rut ngan khong duoc keo dai: w.to = t0+200 <= to = t0+300 -> 1033.
    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_NOT_OPEN, location = vnu::trust_window)]
    fun p4_root_cannot_extend_closed_window() {
        let (root, _admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0() + 100, t::t0() + 200, 1);
        trust_window::close_window(&root, a, 0, t::t0() + 300);
    }

    /// Rut ngan van phai to > from (1030).
    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun p4_shorten_to_not_after_from_aborts_1030() {
        let (root, _admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0() + 100, 4000000000, 1);
        trust_window::close_window(&root, a, 0, t::t0() + 100);
    }

    /// Rut ngan van phai to <= now (1030).
    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun p4_shorten_to_in_future_aborts_1030() {
        let (root, _admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0() + 100, 4000000000, 1);
        trust_window::close_window(&root, a, 0, t::now() + 1);
    }
}
