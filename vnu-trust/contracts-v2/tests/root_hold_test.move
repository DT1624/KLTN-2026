// Dac ta vnu::root_hold: tam giu lo van bang (khong thu hoi, bit trang thai khong doi).
// Thu tu kiem suspend_root: ma ly do 3032, quyen 1002, goc ton tai 3018, chua thu hoi
// 3019, chua bi giu 3030. reinstate_root: quyen, dang bi giu 3031.
// DOI KY VONG (145.12, Supervisor chot): quyen root_hold dung authority::assert_is_active_admin nen ma quyen
// la 1010 (khong phai admin ACTIVE) / 2003 (DID khong active), location vnu::authority, thay cho 1002 cu.
#[test_only]
module vnu::root_hold_test {
    use std::vector;
    use aptos_framework::event;
    use vnu::authority;
    use vnu::errors;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::vc_anchor;
    use vnu::test_utils as t;

    /// Issuer1 da neo lo hash(1) = chi so 0..2. Tra ve (root, issuer).
    fun world(): (signer, signer) {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        (root, i)
    }

    #[test]
    fun view_for_unheld_root_is_default() {
        let (_r, _i) = world();
        let (held, by, at, rc) = root_hold::is_root_suspended(t::hash(1));
        assert!(!held && by == @0x0 && at == 0 && rc == 0, 0);
        // Goc chua tung neo cung khong abort.
        let (held2, _, _, _) = root_hold::is_root_suspended(t::hash(77));
        assert!(!held2, 1);
    }

    #[test]
    fun view_for_unheld_root_without_resource_is_default() {
        // Chua chay init_module (goi truoc khi nang cap): view khong abort.
        let _root = t::setup();
        let (held, by, at, rc) = root_hold::is_root_suspended(t::hash(1));
        assert!(!held && by == @0x0 && at == 0 && rc == 0, 0);
    }

    #[test]
    fun admin_suspends_then_view_shows_who_when_why() {
        let (root, i) = world();
        let admin = t::admin(&root, t::admin1_addr());
        t::advance(33);
        root_hold::suspend_root(&admin, t::hash(1), 1);
        let (held, by, at, rc) = root_hold::is_root_suspended(t::hash(1));
        assert!(held && by == t::admin1_addr() && at == t::t0() + 33 && rc == 1, 0);
        assert!(vector::length(&event::emitted_events<root_hold::RootSuspendedEvent>()) == 1, 1);
        // Lo khac khong bi giu.
        t::anchor(&i, t::bachelor(), 2);
        let (h2, _, _, _) = root_hold::is_root_suspended(t::hash(2));
        assert!(!h2, 2);
    }

    #[test]
    fun root_can_suspend_and_reinstate() {
        let (root, _i) = world();
        root_hold::suspend_root(&root, t::hash(1), 0);
        let (held, by, _, rc) = root_hold::is_root_suspended(t::hash(1));
        assert!(held && by == t::root_addr() && rc == 0, 0);
        root_hold::reinstate_root(&root, t::hash(1));
        let (held2, by2, at2, rc2) = root_hold::is_root_suspended(t::hash(1));
        assert!(!held2 && by2 == @0x0 && at2 == 0 && rc2 == 0, 1);
        assert!(vector::length(&event::emitted_events<root_hold::RootReinstatedEvent>()) == 1, 2);
    }

    #[test]
    fun admin_can_reinstate_root_held_by_root() {
        let (root, _i) = world();
        let admin = t::admin(&root, t::admin1_addr());
        root_hold::suspend_root(&root, t::hash(1), 3);
        root_hold::reinstate_root(&admin, t::hash(1));
        let (held, _, _, _) = root_hold::is_root_suspended(t::hash(1));
        assert!(!held, 0);
    }

    #[test]
    fun hold_does_not_touch_status_bits_or_revoked_flag() {
        let (root, _i) = world();
        status_list::suspend_one(&root, t::issuer1_addr(), 1, 0);
        let (_, _, rv0, sp0, _, _) = status_list::get_list_meta(t::issuer1_addr());
        root_hold::suspend_root(&root, t::hash(1), 1);
        let (_, _, rv1, sp1, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv0 == rv1 && sp0 == sp1, 0);
        let (u, r, s) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(u && !r && !s, 1);
        let (_, _, _, _, _, _, revoked, _, _, _) = vc_anchor::get_root(t::hash(1));
        assert!(!revoked, 2);
    }

    #[test]
    fun reinstate_then_suspend_again_is_allowed() {
        let (root, _i) = world();
        t::advance(1);
        root_hold::suspend_root(&root, t::hash(1), 1);
        t::advance(1);
        root_hold::reinstate_root(&root, t::hash(1));
        t::advance(1);
        root_hold::suspend_root(&root, t::hash(1), 2);
        let (held, _, at, rc) = root_hold::is_root_suspended(t::hash(1));
        assert!(held && at == t::t0() + 3 && rc == 2, 0);
    }

    #[test]
    fun held_root_can_still_be_revoked_and_stays_held_in_view() {
        let (root, _i) = world();
        root_hold::suspend_root(&root, t::hash(1), 1);
        vc_anchor::revoke_root(&root, t::hash(1), 0);
        let (_, _, _, _, _, _, revoked, _, _, _) = vc_anchor::get_root(t::hash(1));
        assert!(revoked, 0);
        let (held, _, _, _) = root_hold::is_root_suspended(t::hash(1));
        assert!(held, 1);
        // Go co giu cua lo da thu hoi van duoc.
        root_hold::reinstate_root(&root, t::hash(1));
        let (held2, _, _, _) = root_hold::is_root_suspended(t::hash(1));
        assert!(!held2, 2);
    }

    #[test]
    fun reason_codes_0_to_8_accepted_and_stored() {
        let (root, i) = world();
        let c = 0u8;
        while (c <= 8) {
            // Moi ma mot lo rieng (hash(10 + c)).
            t::anchor(&i, t::bachelor(), 10 + c);
            root_hold::suspend_root(&root, t::hash(10 + c), c);
            let (held, _, _, rc) = root_hold::is_root_suspended(t::hash(10 + c));
            assert!(held && rc == c, (c as u64));
            c = c + 1;
        };
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun reason_code_9_aborts_before_permission_check() {
        let (_r, _i) = world();
        let stranger = t::account(t::random1_addr());
        root_hold::suspend_root(&stranger, t::hash(99), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = vnu::authority)]
    fun ordinary_user_cannot_suspend() {
        let (_r, _i) = world();
        let u = t::user(t::holder1_addr());
        root_hold::suspend_root(&u, t::hash(1), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = vnu::authority)]
    fun issuer_cannot_suspend_own_root() {
        let (_r, i) = world();
        root_hold::suspend_root(&i, t::hash(1), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = vnu::authority)]
    fun revoked_admin_cannot_suspend() {
        let (root, _i) = world();
        let admin = t::admin(&root, t::admin1_addr());
        authority::revoke_admin(&root, t::admin1_addr(), 0);
        root_hold::suspend_root(&admin, t::hash(1), 1);
    }

    // Nguoi la khong co DID: admin_error kiem DID truoc (2003, authority); van truoc kiem ton tai goc.
    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = vnu::authority)]
    fun permission_is_checked_before_root_existence() {
        let (_r, _i) = world();
        let stranger = t::account(t::random1_addr());
        root_hold::suspend_root(&stranger, t::hash(99), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_NOT_FOUND, location = vnu::root_hold)]
    fun suspending_nonexistent_root_aborts_3018() {
        let (root, _i) = world();
        root_hold::suspend_root(&root, t::hash(99), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_ALREADY_REVOKED, location = vnu::root_hold)]
    fun suspending_revoked_root_aborts_3019() {
        let (root, _i) = world();
        vc_anchor::revoke_root(&root, t::hash(1), 0);
        root_hold::suspend_root(&root, t::hash(1), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_ALREADY_REVOKED, location = vnu::root_hold)]
    fun revoked_check_precedes_already_held_check() {
        let (root, _i) = world();
        root_hold::suspend_root(&root, t::hash(1), 1);
        vc_anchor::revoke_root(&root, t::hash(1), 0);
        root_hold::suspend_root(&root, t::hash(1), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_ALREADY_SUSPENDED, location = vnu::root_hold)]
    fun suspending_twice_aborts_3030() {
        let (root, _i) = world();
        root_hold::suspend_root(&root, t::hash(1), 1);
        root_hold::suspend_root(&root, t::hash(1), 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_NOT_SUSPENDED, location = vnu::root_hold)]
    fun reinstating_unheld_root_aborts_3031() {
        let (root, _i) = world();
        root_hold::reinstate_root(&root, t::hash(1));
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_NOT_SUSPENDED, location = vnu::root_hold)]
    fun reinstating_twice_aborts_3031() {
        let (root, _i) = world();
        root_hold::suspend_root(&root, t::hash(1), 1);
        root_hold::reinstate_root(&root, t::hash(1));
        root_hold::reinstate_root(&root, t::hash(1));
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = vnu::authority)]
    fun ordinary_user_cannot_reinstate_and_permission_precedes_not_held() {
        let (_r, _i) = world();
        let u = t::user(t::holder1_addr());
        // Lo chua bi giu: neu kiem quyen khong dung truoc se abort 3031.
        root_hold::reinstate_root(&u, t::hash(1));
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = vnu::authority)]
    fun issuer_cannot_reinstate_held_root() {
        let (root, i) = world();
        root_hold::suspend_root(&root, t::hash(1), 1);
        root_hold::reinstate_root(&i, t::hash(1));
    }
}
