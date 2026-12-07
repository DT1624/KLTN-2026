// Dac ta C3 (fixer 138.8): cac ham *_coded nhan ma ly do 0..8 (constants::MAX_REASON_CODE).
//   - ly do ghi vao su kien/trang thai la "RC" + hai chu so (RC00..RC08), giong het
//     ham cu khi goi bang chinh chuoi do;
//   - ma > 8 abort E_INVALID_REASON_CODE (3032, module constants) TRUOC moi kiem khac
//     (ke ca kiem quyen), de dich vu/giao dien khong phu thuoc thu tu kiem quyen.
#[test_only]
module vnu::reason_code_test {
    use std::vector;
    use aptos_framework::event;
    use vnu::authority;
    use vnu::constants;
    use vnu::did_registry;
    use vnu::errors;
    use vnu::status_list;
    use vnu::vc_anchor;
    use vnu::test_utils as t;

    fun root_signer(): signer { t::signer_of(t::root_addr()) }

    /// Issuer1 (bachelor) da neo cac chi so 0..9 (goc hash(1)). Tra ve signer issuer.
    fun world(): signer {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, t::seq(0, 10));
        i
    }

    // ===================== constants =====================

    #[test]
    fun reason_bytes_is_rc_plus_two_decimal_digits() {
        assert!(constants::reason_bytes(0) == b"RC00", 0);
        assert!(constants::reason_bytes(1) == b"RC01", 1);
        assert!(constants::reason_bytes(4) == b"RC04", 2);
        assert!(constants::reason_bytes(8) == b"RC08", 3);
        // Hai chu so that su: 10 -> "RC10", 25 -> "RC25" (khong chan o 8, chi coded_reason chan).
        assert!(constants::reason_bytes(10) == b"RC10", 4);
        assert!(constants::reason_bytes(25) == b"RC25", 5);
    }

    #[test]
    fun coded_reason_accepts_0_to_8_and_returns_rc_bytes() {
        let c = 0u8;
        while (c <= 8) {
            let r = constants::coded_reason(c);
            assert!(vector::length(&r) == 4, (c as u64));
            assert!(r == constants::reason_bytes(c), 100 + (c as u64));
            c = c + 1;
        };
        assert!(constants::MAX_REASON_CODE() == 8, 200);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun coded_reason_9_aborts_3032() {
        constants::coded_reason(9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun coded_reason_255_aborts_3032() {
        constants::coded_reason(255);
    }

    // ===================== status_list =====================

    #[test]
    fun revoke_coded_every_valid_code_writes_rc_reason_in_event() {
        let i = world();
        let c = 0u8;
        while (c <= 8) {
            t::advance(1);
            status_list::revoke_coded(&i, t::issuer1_addr(), vector[(c as u64)], c);
            assert!(event::was_event_emitted(&status_list::status_changed_event(
                t::issuer1_addr(), 0, vector[(c as u64)], vector[], constants::reason_bytes(c),
                t::issuer1_addr(), t::now())), (c as u64));
            let (_, r, _) = status_list::get_status(t::issuer1_addr(), (c as u64));
            assert!(r, 100 + (c as u64));
            c = c + 1;
        };
    }

    #[test]
    fun revoke_coded_same_state_and_event_as_revoke_with_rc_string() {
        let i = world();
        status_list::revoke_coded(&i, t::issuer1_addr(), vector[0], 3);
        status_list::revoke(&i, t::issuer1_addr(), vector[1], b"RC03");
        let (u0, r0, s0) = status_list::get_status(t::issuer1_addr(), 0);
        let (u1, r1, s1) = status_list::get_status(t::issuer1_addr(), 1);
        assert!(u0 == u1 && r0 == r1 && s0 == s1 && r0, 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 2 && sp == 0, 1);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[0], vector[], b"RC03", t::issuer1_addr(), t::t0())), 2);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[1], vector[], b"RC03", t::issuer1_addr(), t::t0())), 3);
    }

    #[test]
    fun suspend_then_reinstate_coded_use_their_own_actions() {
        let i = world();
        let root = root_signer();
        status_list::suspend_coded(&i, t::issuer1_addr(), vector[2], 1);
        let (_, r, s) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(!r && s, 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 1, vector[2], vector[], b"RC01", t::issuer1_addr(), t::t0())), 1);
        status_list::reinstate_coded(&root, t::issuer1_addr(), vector[2], 6);
        let (_, r2, s2) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(!r2 && !s2, 2);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 2, vector[2], vector[], b"RC06", t::root_addr(), t::t0())), 3);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun revoke_coded_code_9_aborts_before_authority_check() {
        t::setup();
        // Nguoi la, issuer chua co danh sach: neu kiem ma ly do khong dung dau thi se
        // abort ma khac (khong co quyen / chua co danh sach).
        let stranger = t::account(t::random1_addr());
        status_list::revoke_coded(&stranger, t::issuer1_addr(), vector[0], 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun suspend_coded_code_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        status_list::suspend_coded(&stranger, t::issuer1_addr(), vector[0], 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun reinstate_coded_code_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        status_list::reinstate_coded(&stranger, t::issuer1_addr(), vector[0], 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = vnu::status_list)]
    fun revoke_coded_valid_code_by_stranger_aborts_not_status_authority() {
        let _i = world();
        let stranger = t::account(t::random1_addr());
        status_list::revoke_coded(&stranger, t::issuer1_addr(), vector[0], 8);
    }

    // ===================== authority =====================

    #[test]
    fun issuer_coded_lifecycle_writes_rc_reason() {
        let root = t::setup();
        let admin = t::admin(&root, t::admin1_addr());
        let a = t::issuer1_addr();
        t::issuer(&root, a, t::bachelor(), 0);
        authority::suspend_issuer_coded(&admin, a, 1);
        assert!(authority::role_status(&authority::issuer_record(a)) == t::role_suspended(), 0);
        assert!(event::was_event_emitted(&authority::issuer_status_changed_event(
            a, t::admin1_addr(), t::role_suspended(), b"RC01", t::t0())), 1);
        authority::reactivate_issuer_coded(&admin, a, 7);
        assert!(authority::is_active_issuer(a), 2);
        assert!(event::was_event_emitted(&authority::issuer_status_changed_event(
            a, t::admin1_addr(), t::role_active(), b"RC07", t::t0())), 3);
        authority::revoke_issuer_coded(&admin, a, 4);
        assert!(authority::role_status(&authority::issuer_record(a)) == t::role_revoked(), 4);
        assert!(event::was_event_emitted(&authority::issuer_status_changed_event(
            a, t::admin1_addr(), t::role_revoked(), b"RC04", t::t0())), 5);
    }

    #[test]
    fun revoke_admin_coded_writes_rc_reason() {
        let root = t::setup();
        t::admin(&root, t::admin1_addr());
        authority::revoke_admin_coded(&root, t::admin1_addr(), 5);
        let (_, _, _, _, _, _, _, _, status, reason, _) =
            authority::record_fields(&authority::admin_record(t::admin1_addr()));
        assert!(status == t::role_revoked() && reason == b"RC05", 0);
        assert!(event::was_event_emitted(&authority::admin_revoked_event(
            t::admin1_addr(), t::root_addr(), b"RC05", t::t0())), 1);
    }

    #[test]
    fun admin_did_coded_lifecycle_writes_rc_reason() {
        let root = t::setup();
        let admin = t::admin(&root, t::admin1_addr());
        let a = t::holder1_addr();
        t::user(a);
        let id = did_registry::did_id_of(a);
        authority::admin_suspend_did_coded(&admin, a, 2);
        assert!(did_registry::status_of(a) == t::did_suspended(), 0);
        assert!(event::was_event_emitted(&did_registry::did_status_changed_event(
            id, a, t::admin1_addr(), t::did_suspended(), b"RC02", t::t0())), 1);
        authority::admin_reactivate_did_coded(&admin, a, 3);
        assert!(did_registry::status_of(a) == t::did_active(), 2);
        assert!(event::was_event_emitted(&did_registry::did_status_changed_event(
            id, a, t::admin1_addr(), t::did_active(), b"RC03", t::t0())), 3);
        authority::admin_revoke_did_coded(&root, a, 8);
        assert!(did_registry::status_of(a) == t::did_revoked(), 4);
        assert!(event::was_event_emitted(&did_registry::did_status_changed_event(
            id, a, t::root_addr(), t::did_revoked(), b"RC08", t::t0())), 5);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun suspend_issuer_coded_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        authority::suspend_issuer_coded(&stranger, t::issuer1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun reactivate_issuer_coded_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        authority::reactivate_issuer_coded(&stranger, t::issuer1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun revoke_issuer_coded_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        authority::revoke_issuer_coded(&stranger, t::issuer1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun revoke_admin_coded_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        authority::revoke_admin_coded(&stranger, t::admin1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun admin_suspend_did_coded_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        authority::admin_suspend_did_coded(&stranger, t::holder1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun admin_reactivate_did_coded_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        authority::admin_reactivate_did_coded(&stranger, t::holder1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun admin_revoke_did_coded_9_aborts_before_authority_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        authority::admin_revoke_did_coded(&stranger, t::holder1_addr(), 9);
    }

    // ===================== vc_anchor =====================

    #[test]
    fun admin_revoke_root_coded_writes_rc_reason_and_matches_old() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1]);
        t::anchor_many(&i, t::bachelor(), 2, vector[2, 3]);
        t::advance(10);
        vc_anchor::admin_revoke_root_coded(&root, t::hash(1), 7);
        vc_anchor::admin_revoke_root(&root, t::hash(2), b"RC07");
        let (_, _, _, c1, _, rv1, at1) = vc_anchor::get_root(t::hash(1));
        let (_, _, _, c2, _, rv2, at2) = vc_anchor::get_root(t::hash(2));
        assert!(rv1 && rv2 && c1 == c2 && at1 == at2, 0);
        assert!(event::was_event_emitted(&vc_anchor::root_revoked_event(
            t::hash(1), t::issuer1_addr(), t::root_addr(), b"RC07", t::t0() + 10)), 1);
        assert!(event::was_event_emitted(&vc_anchor::root_revoked_event(
            t::hash(2), t::issuer1_addr(), t::root_addr(), b"RC07", t::t0() + 10)), 2);
        // Chi so cua lo bi thu hoi that (ham chung than voi ham cu).
        let (_, r0, _) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(r0, 3);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun admin_revoke_root_coded_9_aborts_before_root_check() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        vc_anchor::admin_revoke_root_coded(&stranger, t::hash(1), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = vnu::authority)]
    fun admin_revoke_root_coded_valid_code_by_stranger_aborts_not_root() {
        t::setup();
        let stranger = t::account(t::random1_addr());
        vc_anchor::admin_revoke_root_coded(&stranger, t::hash(1), 8);
    }
}
