// Dac ta v3 (THIET-KE-V3 muc 3.1, KE-HOACH-2026-12-22 muc 2): quan tri vien co trang thai TAM NGUNG.
//   suspend_admin(caller, target, code): root hoac quan tri vien DANG HOAT DONG khac; dich khong la root,
//     khong la chinh minh (1018). Thu tu kiem: ma ly do 3032, quyen (1010), dich khong la root/chinh minh
//     (1018), dich la admin (1002), chua thu hoi (1009), dang hoat dong (1010).
//   reactivate_admin / revoke_admin: CHI root (1001). reactivate admin khong tam ngung: 1024.
//   Admin tam ngung mat MOI quyen admin nhung van la vai tro "con song" (khong cap lai, khong bi admin khac
//   kiem duyet DID).
// Moi test abort kiem DUNG ma loi VA module noi abort xay ra.
#[test_only]
module vnu::admin_suspend_test {
    use aptos_framework::event;
    use vnu::authority;
    use vnu::errors;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::trust_window;
    use vnu::vc_anchor;
    use vnu::did_registry;
    use vnu::test_utils as t;

    /// Root, admin1, admin2 (hoat dong), issuer1 (bachelor) da neo 3 chi so (hash(1)), holder1 co DID.
    fun world(): (signer, signer, signer) {
        let root = t::setup_all();
        let a1 = t::admin(&root, t::admin1_addr());
        let a2 = t::admin(&root, t::admin2_addr());
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        t::user(t::holder1_addr());
        (root, a1, a2)
    }

    fun status_of_admin(a: address): u8 {
        let (_, _, _, _, _, _, _, _, st, _, _) = authority::record_fields(&authority::admin_record(a));
        st
    }

    fun reason_of_admin(a: address): u8 {
        let (_, _, _, _, _, _, _, _, _, rc, _) = authority::record_fields(&authority::admin_record(a));
        rc
    }

    // ===================== ai duoc tam ngung =====================

    #[test]
    fun another_active_admin_can_suspend_an_admin() {
        let (_root, a1, _a2) = world();
        t::advance(9);
        authority::suspend_admin(&a1, t::admin2_addr(), 1);
        assert!(status_of_admin(t::admin2_addr()) == t::role_suspended(), 0);
        assert!(reason_of_admin(t::admin2_addr()) == 1, 1);
        assert!(!authority::is_active_admin(t::admin2_addr()), 2);
        assert!(authority::is_active_admin(t::admin1_addr()), 3);
        assert!(event::was_event_emitted(&authority::admin_status_changed_event(
            t::admin2_addr(), t::admin1_addr(), t::role_suspended(), 1, t::t0() + 9)), 4);
    }

    #[test]
    fun root_can_suspend_an_admin_and_records_root_as_actor() {
        let (root, _a1, _a2) = world();
        authority::suspend_admin(&root, t::admin1_addr(), 7);
        assert!(status_of_admin(t::admin1_addr()) == t::role_suspended(), 0);
        assert!(event::was_event_emitted(&authority::admin_status_changed_event(
            t::admin1_addr(), t::root_addr(), t::role_suspended(), 7, t::t0())), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_PROTECTED_TARGET, location = authority)]
    fun admin_cannot_suspend_itself_1018() {
        let (_root, a1, _a2) = world();
        authority::suspend_admin(&a1, t::admin1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_PROTECTED_TARGET, location = authority)]
    fun admin_cannot_suspend_root_1018() {
        let (_root, a1, _a2) = world();
        authority::suspend_admin(&a1, t::root_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_PROTECTED_TARGET, location = authority)]
    fun root_cannot_suspend_itself_1018() {
        let (root, _a1, _a2) = world();
        authority::suspend_admin(&root, t::root_addr(), 0);
    }

    // Nguoi goi khong phai admin dang hoat dong: 1010 (kiem quyen TRUOC kiem dich, nen dich la root van nhan 1010).
    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun plain_user_cannot_suspend_admin_and_permission_precedes_target() {
        let (_root, _a1, _a2) = world();
        let u = t::user(t::random1_addr());
        authority::suspend_admin(&u, t::root_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun issuer_cannot_suspend_admin() {
        let (_root, _a1, _a2) = world();
        let i = t::signer_of(t::issuer1_addr());
        authority::suspend_admin(&i, t::admin1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun revoked_admin_cannot_suspend_admin() {
        let (root, a1, _a2) = world();
        authority::revoke_admin(&root, t::admin1_addr(), 0);
        authority::suspend_admin(&a1, t::admin2_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_suspend_another_admin() {
        let (root, a1, _a2) = world();
        authority::suspend_admin(&root, t::admin1_addr(), 0);
        authority::suspend_admin(&a1, t::admin2_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = authority)]
    fun suspend_target_without_admin_record_aborts_1002() {
        let (root, _a1, _a2) = world();
        authority::suspend_admin(&root, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspend_already_suspended_admin_aborts_1010() {
        let (root, _a1, _a2) = world();
        authority::suspend_admin(&root, t::admin2_addr(), 0);
        authority::suspend_admin(&root, t::admin2_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_ALREADY_REVOKED, location = authority)]
    fun suspend_revoked_admin_aborts_1009() {
        let (root, _a1, _a2) = world();
        authority::revoke_admin(&root, t::admin2_addr(), 0);
        authority::suspend_admin(&root, t::admin2_addr(), 0);
    }

    // ===================== reactivate / revoke: chi root =====================

    #[test]
    fun root_reactivates_suspended_admin_and_powers_return() {
        let (root, a1, _a2) = world();
        authority::suspend_admin(&root, t::admin1_addr(), 1);
        t::advance(3);
        authority::reactivate_admin(&root, t::admin1_addr(), 3);
        assert!(status_of_admin(t::admin1_addr()) == t::role_active(), 0);
        assert!(reason_of_admin(t::admin1_addr()) == 3, 1);
        assert!(authority::is_active_admin(t::admin1_addr()), 2);
        assert!(event::was_event_emitted(&authority::admin_status_changed_event(
            t::admin1_addr(), t::root_addr(), t::role_active(), 3, t::t0() + 3)), 3);
        // Quyen tra lai: cap duoc don vi cap moi.
        t::user(t::issuer2_addr());
        authority::approve_issuer(&a1, t::issuer2_addr(), t::master(), b"", b"", 0);
        assert!(authority::is_active_issuer(t::issuer2_addr()), 4);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun admin_cannot_reactivate_admin() {
        let (root, a1, _a2) = world();
        authority::suspend_admin(&root, t::admin2_addr(), 0);
        authority::reactivate_admin(&a1, t::admin2_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun suspended_admin_cannot_reactivate_itself() {
        let (root, a1, _a2) = world();
        authority::suspend_admin(&root, t::admin1_addr(), 0);
        authority::reactivate_admin(&a1, t::admin1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_SUSPENDED, location = authority)]
    fun reactivate_active_admin_aborts_1024() {
        let (root, _a1, _a2) = world();
        authority::reactivate_admin(&root, t::admin1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_SUSPENDED, location = authority)]
    fun reactivate_twice_aborts_1024() {
        let (root, _a1, _a2) = world();
        authority::suspend_admin(&root, t::admin1_addr(), 0);
        authority::reactivate_admin(&root, t::admin1_addr(), 0);
        authority::reactivate_admin(&root, t::admin1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_ALREADY_REVOKED, location = authority)]
    fun reactivate_revoked_admin_aborts_1009() {
        let (root, _a1, _a2) = world();
        authority::revoke_admin(&root, t::admin1_addr(), 0);
        authority::reactivate_admin(&root, t::admin1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = authority)]
    fun reactivate_address_without_admin_record_aborts_1002() {
        let (root, _a1, _a2) = world();
        authority::reactivate_admin(&root, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun admin_cannot_revoke_admin() {
        let (_root, a1, _a2) = world();
        authority::revoke_admin(&a1, t::admin2_addr(), 0);
    }

    #[test]
    fun root_revokes_suspended_admin_directly_and_counters_move_3_to_2() {
        let (root, _a1, _a2) = world();
        authority::suspend_admin(&root, t::admin2_addr(), 1);
        let (aa, asu, ar, _, _, _, _) = authority::role_counters();
        assert!(aa == 1 && asu == 1 && ar == 0, 0);
        authority::revoke_admin(&root, t::admin2_addr(), 4);
        let (aa, asu, ar, _, _, _, _) = authority::role_counters();
        assert!(aa == 1 && asu == 0 && ar == 1, 1);
        assert!(status_of_admin(t::admin2_addr()) == t::role_revoked() && reason_of_admin(t::admin2_addr()) == 4, 2);
    }

    // ===================== admin tam ngung mat moi quyen admin =====================

    fun suspended_world(): (signer, signer) {
        let (root, a1, _a2) = world();
        authority::suspend_admin(&root, t::admin1_addr(), 1);
        (root, a1)
    }

    #[test]
    fun suspended_admin_is_not_active_and_cannot_delegate_views() {
        let (_root, _a1) = suspended_world();
        assert!(!authority::is_active_admin(t::admin1_addr()), 0);
        assert!(!authority::can_delegate(t::admin1_addr()), 1);
        assert!(authority::is_active_admin(t::admin2_addr()), 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_approve_issuer() {
        let (_root, a1) = suspended_world();
        t::user(t::issuer2_addr());
        authority::approve_issuer(&a1, t::issuer2_addr(), t::bachelor(), b"", b"", 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_suspend_issuer() {
        let (_root, a1) = suspended_world();
        authority::suspend_issuer(&a1, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_revoke_issuer() {
        let (_root, a1) = suspended_world();
        authority::revoke_issuer(&a1, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_reactivate_issuer() {
        let (root, a1) = suspended_world();
        authority::suspend_issuer(&root, t::issuer1_addr(), 0);
        authority::reactivate_issuer(&a1, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_renew_issuer() {
        let (_root, a1) = suspended_world();
        // Quyen duoc kiem truoc moi kiem khac (ke ca han cu vo han cua issuer1).
        authority::renew_issuer(&a1, t::issuer1_addr(), t::t0() + 100);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_suspend_did() {
        let (_root, a1) = suspended_world();
        authority::suspend_did(&a1, t::holder1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_reactivate_did() {
        let (root, a1) = suspended_world();
        authority::suspend_did(&root, t::holder1_addr(), 0);
        authority::reactivate_did(&a1, t::holder1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun suspended_admin_cannot_revoke_did_root_only() {
        let (_root, a1) = suspended_world();
        authority::revoke_did(&a1, t::holder1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun suspended_admin_cannot_grant_admin() {
        let (_root, a1) = suspended_world();
        t::user(t::random1_addr());
        authority::grant_admin(&a1, t::random1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun suspended_admin_cannot_suspend_one_vc() {
        let (_root, a1) = suspended_world();
        status_list::suspend_one(&a1, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun suspended_admin_cannot_suspend_many_vcs() {
        let (_root, a1) = suspended_world();
        status_list::suspend_many(&a1, t::issuer1_addr(), vector[0, 1], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_reinstate_one_vc() {
        let (root, a1) = suspended_world();
        status_list::suspend_one(&root, t::issuer1_addr(), 0, 0);
        status_list::reinstate_one(&a1, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_hold_root() {
        let (_root, a1) = suspended_world();
        root_hold::suspend_root(&a1, t::hash(1), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_release_a_held_root() {
        let (root, a1) = suspended_world();
        root_hold::suspend_root(&root, t::hash(1), 0);
        root_hold::reinstate_root(&a1, t::hash(1));
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = trust_window)]
    fun suspended_admin_cannot_add_window() {
        let (_root, a1) = suspended_world();
        trust_window::add_window(&a1, t::issuer1_addr(), 0, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ADMIN, location = trust_window)]
    fun suspended_admin_cannot_link_successor() {
        let (root, a1) = suspended_world();
        t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        trust_window::link_successor(&a1, t::issuer1_addr(), t::issuer2_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun suspended_admin_still_cannot_revoke_root_batches() {
        let (_root, a1) = suspended_world();
        vc_anchor::revoke_root(&a1, t::hash(1), 0);
    }

    // ===================== admin tam ngung van la vai tro "con song" =====================

    // Admin tam ngung KHONG bi admin khac kiem duyet DID (bao ve nhu admin dang hoat dong): 1018.
    #[test]
    #[expected_failure(abort_code = errors::E_PROTECTED_TARGET, location = authority)]
    fun other_admin_cannot_suspend_did_of_a_suspended_admin() {
        let (_root, _a1) = suspended_world();
        let a2 = t::signer_of(t::admin2_addr());
        authority::suspend_did(&a2, t::admin1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_PROTECTED_TARGET, location = authority)]
    fun other_admin_cannot_reactivate_did_of_a_suspended_admin() {
        let (root, _a1) = suspended_world();
        authority::suspend_did(&root, t::admin1_addr(), 0);
        let a2 = t::signer_of(t::admin2_addr());
        authority::reactivate_did(&a2, t::admin1_addr(), 0);
    }

    #[test]
    fun root_can_still_moderate_the_did_of_a_suspended_admin() {
        let (root, _a1) = suspended_world();
        authority::suspend_did(&root, t::admin1_addr(), 1);
        assert!(did_registry::status_of(t::admin1_addr()) == t::did_suspended(), 0);
        authority::reactivate_did(&root, t::admin1_addr(), 1);
        assert!(did_registry::status_of(t::admin1_addr()) == t::did_active(), 1);
    }

    #[test]
    fun root_revoking_did_of_a_suspended_admin_revokes_the_role_too() {
        let (root, _a1) = suspended_world();
        authority::revoke_did(&root, t::admin1_addr(), 4);
        assert!(status_of_admin(t::admin1_addr()) == t::role_revoked(), 0);
        assert!(reason_of_admin(t::admin1_addr()) == 4, 1);
        let (aa, asu, ar, _, _, _, _) = authority::role_counters();
        assert!(aa == 1 && asu == 0 && ar == 1, 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_ALREADY_EXISTS, location = authority)]
    fun suspended_admin_cannot_be_granted_again_in_place() {
        let (root, _a1) = suspended_world();
        authority::grant_admin(&root, t::admin1_addr());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROLE_CONFLICT, location = authority)]
    fun suspended_admin_cannot_be_made_issuer() {
        let (root, _a1) = suspended_world();
        authority::approve_issuer(&root, t::admin1_addr(), t::bachelor(), b"", b"", 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROLE_CONFLICT, location = authority)]
    fun suspended_admin_cannot_become_pending_root() {
        let (root, _a1) = suspended_world();
        authority::propose_root(&root, t::admin1_addr());
    }

    // Quyen tu quan KHONG bi anh huong: admin tam ngung van tu quan DID cua minh.
    #[test]
    fun suspended_admin_can_still_manage_its_own_did() {
        let (_root, a1) = suspended_world();
        did_registry::suspend_own_did(&a1);
        assert!(did_registry::status_of(t::admin1_addr()) == t::did_suspended(), 0);
        did_registry::reactivate_own_did(&a1);
        assert!(did_registry::status_of(t::admin1_addr()) == t::did_active(), 1);
    }
}
