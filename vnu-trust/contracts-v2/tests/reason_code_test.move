// Dac ta v3 (THIET-KE-V3, abi-v3): MOI ham doi trang thai nhan ma ly do u8 0..8
// (constants::MAX_REASON_CODE); ma > 8 abort E_INVALID_REASON_CODE (3032, module
// vnu::constants) TRUOC moi kiem khac (kiem quyen, ton tai, do dai lo, khoang thoi gian),
// de dich vu/giao dien khong phu thuoc thu tu kiem quyen. Khong con ham ly do chu (*_coded da bo).
// Moi ca duoi day dung nguoi la khong co quyen gi va doi so sai: neu kiem ma ly do khong
// dung dau thi se abort bang ma KHAC.
#[test_only]
module vnu::reason_code_test {
    use std::bcs;
    use aptos_framework::event;
    use vnu::authority;
    use vnu::constants;
    use vnu::did_registry;
    use vnu::errors;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::trust_window;
    use vnu::vc_anchor;
    use vnu::test_utils as t;

    fun stranger(): signer { t::account(t::random1_addr()) }

    /// Issuer1 (bachelor) da neo 10 chi so (goc hash(1)). Tra ve signer issuer.
    fun world(): signer {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 10);
        i
    }

    // ===================== constants =====================

    #[test]
    fun max_reason_code_is_8_and_0_to_8_all_accepted() {
        assert!(constants::MAX_REASON_CODE() == 8, 0);
        let c = 0u8;
        while (c <= 8) { constants::assert_reason_code(c); c = c + 1; };
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun assert_reason_code_9_aborts_3032() { constants::assert_reason_code(9); }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun assert_reason_code_255_aborts_3032() { constants::assert_reason_code(255); }

    // ===================== ma 9 bi chan TRUOC moi kiem khac =====================

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun status_list_revoke_one_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        status_list::revoke_one(&s, t::issuer1_addr(), 999999, 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun status_list_suspend_one_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        status_list::suspend_one(&s, t::issuer1_addr(), 999999, 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun status_list_reinstate_one_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        status_list::reinstate_one(&s, t::issuer1_addr(), 999999, 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun status_list_revoke_many_empty_batch_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        status_list::revoke_many(&s, t::issuer1_addr(), vector[], 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun status_list_suspend_many_unsorted_batch_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        status_list::suspend_many(&s, t::issuer1_addr(), vector[5, 1], 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun status_list_reinstate_many_empty_batch_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        status_list::reinstate_many(&s, t::issuer1_addr(), vector[], 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_suspend_admin_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::suspend_admin(&s, t::admin1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_reactivate_admin_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::reactivate_admin(&s, t::admin1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_revoke_admin_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::revoke_admin(&s, t::admin1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_suspend_issuer_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::suspend_issuer(&s, t::issuer1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_reactivate_issuer_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::reactivate_issuer(&s, t::issuer1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_revoke_issuer_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::revoke_issuer(&s, t::issuer1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_suspend_did_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::suspend_did(&s, t::holder1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_reactivate_did_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::reactivate_did(&s, t::holder1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun authority_revoke_did_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        authority::revoke_did(&s, t::holder1_addr(), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun vc_anchor_revoke_root_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        vc_anchor::revoke_root(&s, t::hash(1), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun root_hold_suspend_root_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        root_hold::suspend_root(&s, t::hash(1), 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun trust_window_add_window_bad_range_code_9_aborts_3032_first() {
        t::setup_all();
        let s = stranger();
        trust_window::add_window(&s, t::issuer1_addr(), 5, 3, 9);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_REASON_CODE, location = vnu::constants)]
    fun code_255_also_aborts_3032_on_a_representative_function() {
        t::setup_all();
        let s = stranger();
        authority::revoke_issuer(&s, t::issuer1_addr(), 255);
    }

    // Ma 8 (bien tren) hop le: cung nguoi la chi con bi chan boi KIEM QUYEN (ma khac 3032).
    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = vnu::status_list)]
    fun code_8_passes_reason_check_and_stranger_is_stopped_by_authority() {
        let _i = world();
        let s = stranger();
        status_list::revoke_one(&s, t::issuer1_addr(), 0, 8);
    }

    // ===================== ma hop le duoc ghi dung =====================

    #[test]
    fun revoke_one_every_valid_code_is_in_event_and_marks_bit() {
        let i = world();
        let c = 0u8;
        while (c <= 8) {
            t::advance(1);
            status_list::revoke_one(&i, t::issuer1_addr(), (c as u64), c);
            assert!(event::was_event_emitted(&status_list::status_changed_event(
                t::issuer1_addr(), 0, vector[(c as u64)], c, t::issuer1_addr(), t::now())), (c as u64));
            let (issued, r, _) = status_list::get_status(t::issuer1_addr(), (c as u64));
            assert!(issued && r, 100 + (c as u64));
            c = c + 1;
        };
    }

    #[test]
    fun suspend_then_reinstate_many_use_own_actions_and_codes() {
        let i = world();
        let root = t::signer_of(t::root_addr());
        status_list::suspend_many(&i, t::issuer1_addr(), vector[2], 1);
        let (_, r, s) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(!r && s, 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 1, vector[2], 1, t::issuer1_addr(), t::t0())), 1);
        status_list::reinstate_many(&root, t::issuer1_addr(), vector[2], 6);
        let (_, r2, s2) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(!r2 && !s2, 2);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 2, vector[2], 6, t::root_addr(), t::t0())), 3);
    }

    #[test]
    fun issuer_lifecycle_stores_code_in_record_and_event() {
        let root = t::setup_all();
        let admin = t::admin(&root, t::admin1_addr());
        let a = t::issuer1_addr();
        t::issuer(&root, a, t::bachelor(), 0);
        authority::suspend_issuer(&admin, a, 1);
        let (_, _, _, _, _, _, _, _, st, rc, _) = authority::record_fields(&authority::issuer_record(a));
        assert!(st == t::role_suspended() && rc == 1, 0);
        assert!(event::was_event_emitted(&authority::issuer_status_changed_event(
            a, t::admin1_addr(), t::role_suspended(), 1, t::t0())), 1);
        authority::reactivate_issuer(&admin, a, 7);
        let (_, _, _, _, _, _, _, _, st2, rc2, _) = authority::record_fields(&authority::issuer_record(a));
        assert!(st2 == t::role_active() && rc2 == 7, 2);
        assert!(event::was_event_emitted(&authority::issuer_status_changed_event(
            a, t::admin1_addr(), t::role_active(), 7, t::t0())), 3);
        authority::revoke_issuer(&admin, a, 4);
        let (_, _, _, _, _, _, _, _, st3, rc3, _) = authority::record_fields(&authority::issuer_record(a));
        assert!(st3 == t::role_revoked() && rc3 == 4, 4);
        assert!(event::was_event_emitted(&authority::issuer_status_changed_event(
            a, t::admin1_addr(), t::role_revoked(), 4, t::t0())), 5);
    }

    #[test]
    fun admin_lifecycle_stores_code_in_record_and_events() {
        let root = t::setup_all();
        t::admin(&root, t::admin1_addr());
        authority::suspend_admin(&root, t::admin1_addr(), 1);
        assert!(event::was_event_emitted(&authority::admin_status_changed_event(
            t::admin1_addr(), t::root_addr(), t::role_suspended(), 1, t::t0())), 0);
        authority::reactivate_admin(&root, t::admin1_addr(), 3);
        assert!(event::was_event_emitted(&authority::admin_status_changed_event(
            t::admin1_addr(), t::root_addr(), t::role_active(), 3, t::t0())), 1);
        authority::revoke_admin(&root, t::admin1_addr(), 5);
        let (_, _, _, _, _, _, _, _, status, reason, _) =
            authority::record_fields(&authority::admin_record(t::admin1_addr()));
        assert!(status == t::role_revoked() && reason == 5, 2);
        assert!(event::was_event_emitted(&authority::admin_revoked_event(
            t::admin1_addr(), t::root_addr(), 5, t::t0())), 3);
    }

    #[test]
    fun did_moderation_lifecycle_writes_code_in_events() {
        let root = t::setup_all();
        let admin = t::admin(&root, t::admin1_addr());
        let a = t::holder1_addr();
        t::user(a);
        let id = did_registry::did_id_of(a);
        authority::suspend_did(&admin, a, 2);
        assert!(did_registry::status_of(a) == t::did_suspended(), 0);
        assert!(event::was_event_emitted(&did_registry::did_status_changed_event(
            id, a, t::admin1_addr(), t::did_suspended(), 2, t::t0())), 1);
        authority::reactivate_did(&admin, a, 3);
        assert!(did_registry::status_of(a) == t::did_active(), 2);
        assert!(event::was_event_emitted(&did_registry::did_status_changed_event(
            id, a, t::admin1_addr(), t::did_active(), 3, t::t0())), 3);
        authority::revoke_did(&root, a, 8);
        assert!(did_registry::status_of(a) == t::did_revoked(), 4);
        assert!(event::was_event_emitted(&did_registry::did_status_changed_event(
            id, a, t::root_addr(), t::did_revoked(), 8, t::t0())), 5);
    }

    #[test]
    fun revoke_root_writes_code_in_record_and_event() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 2);
        t::anchor_n(&i, t::bachelor(), 2, 2);
        t::advance(10);
        vc_anchor::revoke_root(&root, t::hash(1), 7);
        let (_, _, _, _, _, _, rv, at, by, rc) = vc_anchor::get_root(t::hash(1));
        assert!(rv && at == t::t0() + 10 && by == t::root_addr() && rc == 7, 0);
        assert!(event::was_event_emitted(&vc_anchor::root_revoked_event(
            t::hash(1), t::issuer1_addr(), 0, 2, t::root_addr(), 7, t::t0() + 10)), 1);
        // Lo thu hai (chi so 2..3) khong bi anh huong.
        let (_, r2, _) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(!r2, 2);
    }

    #[test]
    fun root_hold_and_trust_window_store_code() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        root_hold::suspend_root(&root, t::hash(1), 6);
        let (held, by, at, rc) = root_hold::is_root_suspended(t::hash(1));
        assert!(held && by == t::root_addr() && at == t::t0() && rc == 6, 0);
        trust_window::add_window(&root, t::issuer1_addr(), 0, 0, 1);
        // bcs(vector<TrustWindow>) = [1 phan tu] ++ from ++ to ++ set_by ++ set_at ++ reason_code.
        let expect = vector[1u8];
        std::vector::append(&mut expect, bcs::to_bytes(&t::t0()));
        std::vector::append(&mut expect, bcs::to_bytes(&0u64));
        std::vector::append(&mut expect, bcs::to_bytes(&t::root_addr()));
        std::vector::append(&mut expect, bcs::to_bytes(&t::t0()));
        std::vector::append(&mut expect, bcs::to_bytes(&1u8));
        assert!(bcs::to_bytes(&trust_window::get_windows(t::issuer1_addr())) == expect, 1);
    }
}
