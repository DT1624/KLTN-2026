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
        let (_r, _a) = world();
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
        let (_r, admin) = world();
        let from = t::t0() + 100;
        let to = t::t0() + 500;
        trust_window::add_window(&admin, t::issuer1_addr(), from, to, 1);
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
        let (_r, admin) = world();
        let from = t::t0() + 100;
        trust_window::add_window(&admin, t::issuer1_addr(), from, 0, 1);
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
        let (_r, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&admin, a, t::t0() + 100, t::t0() + 200, 1);
        trust_window::add_window(&admin, a, t::t0() + 300, 0, 2);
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
        let (_r, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&admin, a, t::t0() + 100, t::t0() + 400, 1);
        trust_window::add_window(&admin, a, t::t0() + 200, t::t0() + 600, 2);
        let (v, i) = trust_window::issuer_valid_at(a, t::t0() + 300);
        assert!(!v && i == 0, 0);
        let (v2, i2) = trust_window::issuer_valid_at(a, t::t0() + 500);
        assert!(!v2 && i2 == 1, 1);
    }

    // ===================== add_window =====================

    #[test]
    fun add_window_stores_all_fields_and_emits_event() {
        let (_r, admin) = world();
        let from = t::t0() + 100;
        trust_window::add_window(&admin, t::issuer1_addr(), from, 0, 1);
        // Cung tham so, cung nguoi, cung thoi diem: hai vector bang nhau; doi 1 truong thi khac.
        trust_window::add_window(&admin, t::issuer2_addr(), from, 0, 1);
        trust_window::add_window(&admin, t::issuer3_addr(), from, 0, 2);
        assert!(trust_window::get_windows(t::issuer1_addr()) == trust_window::get_windows(t::issuer2_addr()), 0);
        assert!(trust_window::get_windows(t::issuer1_addr()) != trust_window::get_windows(t::issuer3_addr()), 1);
        assert!(nwin(t::issuer1_addr()) == 1, 2);
        assert!(vector::length(&event::emitted_events<trust_window::TrustWindowAddedEvent>()) == 3, 3);
    }

    #[test]
    fun root_can_add_window_and_from_equal_now_is_allowed() {
        let (root, _a) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::now(), 0, 0);
        assert!(nwin(t::issuer1_addr()) == 1, 0);
        let (v, _) = trust_window::issuer_valid_at(t::issuer1_addr(), t::now());
        assert!(!v, 1);
    }

    #[test]
    fun window_for_revoked_issuer_is_allowed_role_record_remains() {
        let (root, admin) = world();
        authority::revoke_issuer(&root, t::issuer1_addr(), b"x");
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0(), 0, 1);
        assert!(nwin(t::issuer1_addr()) == 1, 0);
    }

    #[test]
    fun to_greater_than_now_is_allowed_on_add() {
        let (_r, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0(), t::now() + 5000, 1);
        assert!(nwin(t::issuer1_addr()) == 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun add_window_code_9_aborts_before_permission() {
        let (_r, _a) = world();
        let s = t::account(t::random1_addr());
        trust_window::add_window(&s, t::issuer1_addr(), t::t0(), 0, 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = vnu::trust_window)]
    fun ordinary_user_cannot_add_window_even_for_issuer_without_role() {
        let (_r, _a) = world();
        let u = t::user(t::holder1_addr());
        // Dia chi khong co vai tro + from > now: quyen phai duoc kiem truoc.
        trust_window::add_window(&u, t::random1_addr(), t::now() + 1, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = vnu::trust_window)]
    fun issuer_cannot_add_window_for_itself() {
        let (root, _a) = world();
        let i = t::signer_of(t::issuer1_addr());
        let _ = root;
        trust_window::add_window(&i, t::issuer1_addr(), t::t0(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_ISSUER_NO_ROLE, location = vnu::trust_window)]
    fun add_window_for_address_without_role_aborts_1034_before_range() {
        let (_r, admin) = world();
        // from > now cung sai khoang: ma 1034 chung to kiem vai tro truoc kiem khoang.
        trust_window::add_window(&admin, t::random1_addr(), t::now() + 1, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun add_window_from_in_future_aborts_1030() {
        let (_r, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::now() + 1, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun add_window_to_equal_from_aborts_1030() {
        let (_r, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, t::t0() + 100, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun add_window_to_before_from_aborts_1030() {
        let (_r, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, t::t0() + 50, 1);
    }

    #[test]
    fun add_window_to_just_above_from_is_allowed() {
        let (_r, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, t::t0() + 101, 1);
        assert!(nwin(t::issuer1_addr()) == 1, 0);
    }

    #[test]
    fun eight_windows_allowed_per_issuer_and_limit_is_per_issuer() {
        let (_r, admin) = world();
        let k = 0;
        while (k < 8) {
            trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + k * 10, t::t0() + k * 10 + 5, 1);
            k = k + 1;
        };
        assert!(nwin(t::issuer1_addr()) == 8, 0);
        trust_window::add_window(&admin, t::issuer2_addr(), t::t0(), 0, 1);
        assert!(nwin(t::issuer2_addr()) == 1, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_LIMIT_REACHED, location = vnu::trust_window)]
    fun ninth_window_aborts_1031() {
        let (_r, admin) = world();
        let k = 0;
        while (k < 9) {
            trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + k * 10, t::t0() + k * 10 + 5, 1);
            k = k + 1;
        };
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun range_check_precedes_limit_check() {
        let (_r, admin) = world();
        let k = 0;
        while (k < 8) {
            trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + k * 10, t::t0() + k * 10 + 5, 1);
            k = k + 1;
        };
        trust_window::add_window(&admin, t::issuer1_addr(), t::now() + 1, 0, 1);
    }

    // ===================== close_window =====================

    #[test]
    fun root_closes_open_window_and_validity_resumes() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        let from = t::t0() + 100;
        trust_window::add_window(&admin, a, from, 0, 1);
        trust_window::close_window(&root, a, 0, t::t0() + 600);
        let (v_in, _) = trust_window::issuer_valid_at(a, t::t0() + 599);
        assert!(!v_in, 0);
        let (v_at, _) = trust_window::issuer_valid_at(a, t::t0() + 600);
        assert!(v_at, 1);
        // Cung ket qua nhu them thang cua so dong [from, to) cung luc (so khop moi truong).
        trust_window::add_window(&admin, t::issuer2_addr(), from, t::t0() + 600, 1);
        assert!(trust_window::get_windows(a) == trust_window::get_windows(t::issuer2_addr()), 2);
        assert!(vector::length(&event::emitted_events<trust_window::TrustWindowClosedEvent>()) == 1, 3);
    }

    #[test]
    fun close_to_equal_now_is_allowed_and_second_window_index_works() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&admin, a, t::t0() + 10, t::t0() + 20, 1);
        trust_window::add_window(&admin, a, t::t0() + 30, 0, 2);
        trust_window::close_window(&root, a, 1, t::now());
        let (v, _) = trust_window::issuer_valid_at(a, t::now());
        assert!(v, 0);
        let (v2, i2) = trust_window::issuer_valid_at(a, t::now() - 1);
        assert!(!v2 && i2 == 1, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun admin_cannot_close_window() {
        let (_r, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&admin, t::issuer1_addr(), 0, t::t0() + 200);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::trust_window)]
    fun close_permission_precedes_window_lookup() {
        let (_r, admin) = world();
        trust_window::close_window(&admin, t::issuer1_addr(), 5, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_NOT_FOUND, location = vnu::trust_window)]
    fun close_for_issuer_without_windows_aborts_1032() {
        let (root, _a) = world();
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 200);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_NOT_FOUND, location = vnu::trust_window)]
    fun close_index_out_of_range_aborts_1032() {
        let (root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 1, t::t0() + 200);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_NOT_OPEN, location = vnu::trust_window)]
    fun closing_twice_aborts_1033() {
        let (root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 200);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 300);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_NOT_OPEN, location = vnu::trust_window)]
    fun closing_window_added_closed_aborts_1033_before_range_check() {
        let (root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, t::t0() + 200, 1);
        // to = 1 vua <= from vua sai khoang: 1033 phai den truoc 1030.
        trust_window::close_window(&root, t::issuer1_addr(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun close_to_in_future_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::now() + 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun close_to_equal_from_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 100);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_INVALID_RANGE, location = vnu::trust_window)]
    fun close_to_before_from_aborts_1030() {
        let (root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), t::t0() + 100, 0, 1);
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 50);
    }

    // ===================== link_successor =====================

    #[test]
    fun admin_links_successor_and_view_reports_it() {
        let (_r, admin) = world();
        assert!(trust_window::get_successor(t::issuer1_addr()) == @0x0, 0);
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        assert!(trust_window::get_successor(t::issuer1_addr()) == t::issuer2_addr(), 1);
        // Chieu nguoc khong tu co.
        assert!(trust_window::get_successor(t::issuer2_addr()) == @0x0, 2);
        assert!(vector::length(&event::emitted_events<trust_window::SuccessorLinkedEvent>()) == 1, 3);
    }

    #[test]
    fun root_links_and_relinking_overwrites() {
        let (root, _a) = world();
        trust_window::link_successor(&root, t::issuer1_addr(), t::issuer2_addr());
        trust_window::link_successor(&root, t::issuer1_addr(), t::issuer3_addr());
        assert!(trust_window::get_successor(t::issuer1_addr()) == t::issuer3_addr(), 0);
        assert!(vector::length(&event::emitted_events<trust_window::SuccessorLinkedEvent>()) == 2, 1);
    }

    #[test]
    fun old_issuer_need_not_have_role_only_new_must() {
        let (_r, admin) = world();
        trust_window::link_successor(&admin, t::random1_addr(), t::issuer2_addr());
        assert!(trust_window::get_successor(t::random1_addr()) == t::issuer2_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = vnu::trust_window)]
    fun ordinary_user_cannot_link_and_permission_precedes_old_eq_new() {
        let (_r, _a) = world();
        let u = t::user(t::holder1_addr());
        trust_window::link_successor(&u, t::issuer1_addr(), t::issuer1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_SUCCESSOR_INVALID, location = vnu::trust_window)]
    fun link_to_itself_aborts_1035() {
        let (_r, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_SUCCESSOR_INVALID, location = vnu::trust_window)]
    fun old_eq_new_checked_before_role_check() {
        let (_r, admin) = world();
        // Dia chi khong vai tro: neu kiem vai tro truoc se ra 1034.
        trust_window::link_successor(&admin, t::random1_addr(), t::random1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_SUCCESSOR_INVALID, location = vnu::trust_window)]
    fun one_step_cycle_aborts_1035() {
        let (_r, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        trust_window::link_successor(&admin, t::issuer2_addr(), t::issuer1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_WINDOW_ISSUER_NO_ROLE, location = vnu::trust_window)]
    fun new_without_role_aborts_1034() {
        let (_r, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::random1_addr());
    }

    #[test]
    fun chain_a_to_b_to_c_is_allowed() {
        let (_r, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        trust_window::link_successor(&admin, t::issuer2_addr(), t::issuer3_addr());
        assert!(trust_window::get_successor(t::issuer2_addr()) == t::issuer3_addr(), 0);
    }
}
