// Dac ta 03/12/2026 (C4, L-2): approve_issuer va grant_admin abort neu dia chi dang la
// pending_root (de cu chuyen root dang cho). Truoc day issuer uy quyen co the cap vai tro cho
// ung vien, lam accept_root abort (E_ROLE_CONFLICT) va ket viec chuyen root.
// Ma loi CHON: E_ROLE_CONFLICT (1016) - da co, cung nghia voi kiem tra o accept_root;
// khong them ma moi. Fixer theo ma nay.
#[test_only]
module vnu::pending_root_test {
    use vnu::authority;
    use vnu::errors;
    use vnu::test_utils as t;

    #[test]
    #[expected_failure(abort_code = errors::E_ROLE_CONFLICT, location = authority)]
    fun root_cannot_approve_issuer_for_pending_root() {
        let root = t::setup();
        t::user(t::random1_addr());
        authority::propose_root(&root, t::random1_addr());
        authority::approve_issuer(&root, t::random1_addr(), t::bachelor(), b"", b"", 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROLE_CONFLICT, location = authority)]
    fun admin_cannot_approve_issuer_for_pending_root() {
        let root = t::setup();
        let a = t::admin(&root, t::admin1_addr());
        t::user(t::random1_addr());
        authority::propose_root(&root, t::random1_addr());
        authority::approve_issuer(&a, t::random1_addr(), t::bachelor(), b"", b"", 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROLE_CONFLICT, location = authority)]
    fun delegator_cannot_approve_sub_issuer_for_pending_root() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::user(t::random1_addr());
        authority::propose_root(&root, t::random1_addr());
        authority::approve_issuer(&d, t::random1_addr(), t::bachelor(), t::cid(), t::hash(8), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROLE_CONFLICT, location = authority)]
    fun grant_admin_rejects_pending_root() {
        let root = t::setup();
        t::user(t::random1_addr());
        authority::propose_root(&root, t::random1_addr());
        authority::grant_admin(&root, t::random1_addr());
    }

    #[test]
    fun after_cancel_the_address_can_get_issuer_and_admin_roles() {
        let root = t::setup();
        t::user(t::random1_addr());
        t::user(t::holder1_addr());
        authority::propose_root(&root, t::random1_addr());
        authority::cancel_root_transfer(&root);
        authority::approve_issuer(&root, t::random1_addr(), t::bachelor(), b"", b"", 0);
        assert!(authority::is_active_issuer(t::random1_addr()), 0);
        // De cu ung vien khac roi huy, dia chi cu van cap duoc.
        t::user(t::holder2_addr());
        authority::propose_root(&root, t::holder2_addr());
        authority::cancel_root_transfer(&root);
        authority::grant_admin(&root, t::holder1_addr());
        assert!(authority::is_active_admin(t::holder1_addr()), 1);
    }

    #[test]
    fun other_addresses_can_still_be_granted_while_a_transfer_is_pending() {
        let root = t::setup();
        t::user(t::random1_addr());
        authority::propose_root(&root, t::random1_addr());
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::admin(&root, t::admin1_addr());
        assert!(authority::is_active_issuer(t::issuer1_addr()) && authority::is_active_admin(t::admin1_addr()), 0);
        // Chuyen root van chot duoc.
        let n = t::signer_of(t::random1_addr());
        authority::accept_root(&n);
        assert!(authority::get_root_admin() == t::random1_addr(), 1);
    }

    #[test]
    fun accept_root_succeeds_and_new_root_can_grant() {
        let root = t::setup();
        t::user(t::random1_addr());
        t::user(t::holder1_addr());
        authority::propose_root(&root, t::random1_addr());
        let n = t::signer_of(t::random1_addr());
        authority::accept_root(&n);
        assert!(authority::get_pending_root() == @0x0, 0);
        authority::grant_admin(&n, t::holder1_addr());
        assert!(authority::is_active_admin(t::holder1_addr()), 1);
    }
}
