// Dac ta vnu::status_list: danh sach trang thai kieu W3C Bitstring Status List.
// Thu tu bit BSL: chi so i -> byte i/8, mat na (0x80 >> (i % 8)).
// Moi test abort kiem DUNG ma loi VA module noi abort xay ra.
#[test_only]
module vnu::status_list_test {
    use std::vector;
    use aptos_framework::event;
    use vnu::authority;
    use vnu::did_registry;
    use vnu::errors;
    use vnu::status_list;
    use vnu::test_utils as t;

    const LIST_BYTES: u64 = 16384;

    /// Moi byte cua `list` bang 0 tru byte `pos` (neu co) bang `mask`.
    fun only_byte(list: &vector<u8>, pos: u64, mask: u8): bool {
        let n = vector::length(list);
        let k = 0;
        while (k < n) {
            let want = if (k == pos) mask else 0;
            if (*vector::borrow(list, k) != want) return false;
            k = k + 1;
        };
        true
    }

    fun all_zero(list: &vector<u8>): bool {
        only_byte(list, LIST_BYTES, 0)
    }

    /// Issuer1 (bachelor) da neo cac chi so 0..9 (goc hash(1)). Tra ve signer issuer.
    fun world(): signer {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, t::seq(0, 10));
        i
    }

    fun root_signer(): signer { t::signer_of(t::root_addr()) }

    // ===================== thu tu bit BSL =====================

    fun check_bsl(index: u64, mask: u8) {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, index);
        status_list::revoke(&i, t::issuer1_addr(), vector[index], b"x");
        let list = status_list::get_status_list(t::issuer1_addr(), 0);
        assert!(vector::length(&list) == LIST_BYTES, 0);
        assert!(only_byte(&list, index / 8, mask), 1);
        // Danh sach tam ngung khong bi dong vao.
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 1)), 2);
    }

    #[test] fun bsl_bit_order_index_0() { check_bsl(0, 0x80); }
    #[test] fun bsl_bit_order_index_1() { check_bsl(1, 0x40); }
    #[test] fun bsl_bit_order_index_7() { check_bsl(7, 0x01); }
    #[test] fun bsl_bit_order_index_8() { check_bsl(8, 0x80); }
    #[test] fun bsl_bit_order_index_2047_last_of_chunk_0() { check_bsl(2047, 0x01); }
    #[test] fun bsl_bit_order_index_2048_first_of_chunk_1() { check_bsl(2048, 0x80); }
    #[test] fun bsl_bit_order_index_131071_last() { check_bsl(131071, 0x01); }

    #[test]
    fun bsl_two_bits_in_same_byte_combine() {
        let i = world();
        status_list::revoke(&i, t::issuer1_addr(), vector[0, 7], b"x");
        let list = status_list::get_status_list(t::issuer1_addr(), 0);
        assert!(only_byte(&list, 0, 0x81), 0);
    }

    #[test]
    fun suspension_list_is_purpose_1_and_revocation_list_untouched() {
        let i = world();
        status_list::suspend(&i, t::issuer1_addr(), vector[9], b"x");
        let sus = status_list::get_status_list(t::issuer1_addr(), 1);
        assert!(vector::length(&sus) == LIST_BYTES, 0);
        assert!(only_byte(&sus, 1, 0x40), 1);
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 0)), 2);
    }

    // Dac ta doi o TASK 43.1: purpose 2 (da dung) nay HOP LE; ca "sai" cu doi sang purpose 3.
    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_PURPOSE, location = status_list)]
    fun get_status_list_rejects_purpose_3() {
        world();
        status_list::get_status_list(t::issuer1_addr(), 3);
    }

    fun check_used(index: u64, mask: u8) {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, index);
        let used = status_list::get_status_list(t::issuer1_addr(), 2);
        assert!(vector::length(&used) == LIST_BYTES, 0);
        assert!(only_byte(&used, index / 8, mask), 1);
        // Hai danh sach con lai khong bi dong vao.
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 0)), 2);
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 1)), 3);
    }

    #[test] fun used_list_bit_index_0() { check_used(0, 0x80); }
    #[test] fun used_list_bit_index_7() { check_used(7, 0x01); }
    #[test] fun used_list_bit_index_8() { check_used(8, 0x80); }
    #[test] fun used_list_bit_index_2048() { check_used(2048, 0x80); }
    #[test] fun used_list_bit_index_131071() { check_used(131071, 0x01); }

    #[test]
    fun used_list_matches_world_indices_0_to_9() {
        let _i = world();
        let used = status_list::get_status_list(t::issuer1_addr(), 2);
        // Chi so 0..7 -> byte 0 = 0xFF; chi so 8,9 -> byte 1 = 0xC0.
        assert!(*vector::borrow(&used, 0) == 0xFF, 0);
        assert!(*vector::borrow(&used, 1) == 0xC0, 1);
        let k = 2;
        while (k < LIST_BYTES) {
            assert!(*vector::borrow(&used, k) == 0, 3);
            k = k + 1;
        };
    }

    #[test]
    fun used_list_unchanged_by_revoke_and_suspend() {
        let i = world();
        let before = status_list::get_status_list(t::issuer1_addr(), 2);
        status_list::revoke(&i, t::issuer1_addr(), vector[0, 3], b"x");
        status_list::suspend(&i, t::issuer1_addr(), vector[5], b"x");
        assert!(status_list::get_status_list(t::issuer1_addr(), 2) == before, 0);
        // Con hai danh sach kia thi doi that (de test khong PASS rong).
        assert!(!all_zero(&status_list::get_status_list(t::issuer1_addr(), 0)), 1);
        assert!(!all_zero(&status_list::get_status_list(t::issuer1_addr(), 1)), 2);
    }

    #[test]
    fun used_list_for_issuer_without_list_is_16384_zero_bytes() {
        t::setup();
        let l2 = status_list::get_status_list(t::issuer2_addr(), 2);
        assert!(vector::length(&l2) == LIST_BYTES, 0);
        assert!(all_zero(&l2), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_PURPOSE, location = status_list)]
    fun get_status_list_rejects_purpose_255_even_without_list() {
        t::setup();
        status_list::get_status_list(t::issuer2_addr(), 255);
    }

    #[test]
    fun view_for_issuer_without_list_is_16384_zero_bytes() {
        t::setup();
        let l0 = status_list::get_status_list(t::issuer2_addr(), 0);
        let l1 = status_list::get_status_list(t::issuer2_addr(), 1);
        assert!(vector::length(&l0) == LIST_BYTES && vector::length(&l1) == LIST_BYTES, 0);
        assert!(all_zero(&l0) && all_zero(&l1), 1);
        let (u, r, s) = status_list::get_status(t::issuer2_addr(), 0);
        assert!(!u && !r && !s, 2);
        let (ex, a, b, c, v, at) = status_list::get_list_meta(t::issuer2_addr());
        assert!(!ex && a == 0 && b == 0 && c == 0 && v == 0 && at == 0, 3);
    }

    #[test]
    fun get_status_out_of_range_is_all_false() {
        world();
        let (u, r, s) = status_list::get_status(t::issuer1_addr(), 131072);
        assert!(!u && !r && !s, 0);
    }

    // ===================== issuer chua co danh sach =====================

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun revoke_without_list_aborts() {
        let root = t::setup();
        status_list::revoke(&root, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun suspend_without_list_aborts() {
        let root = t::setup();
        status_list::suspend(&root, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun reinstate_without_list_aborts() {
        let root = t::setup();
        status_list::reinstate(&root, t::issuer1_addr(), vector[0], b"x");
    }

    // ===================== quyen: revoke / suspend =====================

    #[test]
    fun issuer_revokes_own_vc_and_event_lists_changed_and_skipped() {
        let i = world();
        t::advance(7);
        status_list::revoke(&i, t::issuer1_addr(), vector[2, 3, 500], b"diploma error");
        let (u, r, s) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(u && r && !s, 0);
        // 500 chua cap -> skipped, khong abort ca lo.
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[2, 3], vector[500], b"diploma error", t::issuer1_addr(), t::t0() + 7)), 1);
    }

    #[test]
    fun issuer_with_expired_delegation_can_still_revoke() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 100);
        t::anchor(&i, t::bachelor(), 1, 0);
        t::advance(1000);
        status_list::revoke(&i, t::issuer1_addr(), vector[0], b"x");
        let (_, r, _) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(r, 0);
    }

    #[test]
    fun issuer_with_expired_delegation_can_still_suspend() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 100);
        t::anchor(&i, t::bachelor(), 1, 0);
        t::advance(1000);
        status_list::suspend(&i, t::issuer1_addr(), vector[0], b"x");
        let (_, _, s) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(s, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun admin_suspended_issuer_cannot_revoke_own_vc_m06() {
        let i = world();
        authority::suspend_issuer(&root_signer(), t::issuer1_addr(), b"key leak");
        status_list::revoke(&i, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun admin_revoked_issuer_cannot_revoke_own_vc_m06() {
        let i = world();
        authority::revoke_issuer(&root_signer(), t::issuer1_addr(), b"fraud");
        status_list::revoke(&i, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun admin_suspended_issuer_cannot_suspend_own_vc_m06() {
        let i = world();
        authority::suspend_issuer(&root_signer(), t::issuer1_addr(), b"key leak");
        status_list::suspend(&i, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = did_registry)]
    fun issuer_with_suspended_did_cannot_revoke() {
        let i = world();
        did_registry::suspend_own_did(&i);
        status_list::revoke(&i, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    fun admin_cleans_up_after_suspending_issuer() {
        let i = world();
        let _ = &i;
        let a = t::admin(&root_signer(), t::admin1_addr());
        authority::suspend_issuer(&a, t::issuer1_addr(), b"key leak");
        status_list::revoke(&a, t::issuer1_addr(), vector[4], b"cleanup");
        let (_, r, _) = status_list::get_status(t::issuer1_addr(), 4);
        assert!(r, 0);
    }

    #[test]
    fun root_can_revoke_and_suspend_any_list() {
        world();
        let root = root_signer();
        status_list::suspend(&root, t::issuer1_addr(), vector[1], b"x");
        status_list::revoke(&root, t::issuer1_addr(), vector[2], b"x");
        let (_, _, s1) = status_list::get_status(t::issuer1_addr(), 1);
        let (_, r2, _) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(s1 && r2, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun revoked_admin_loses_status_authority() {
        world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        authority::revoke_admin(&root_signer(), t::admin1_addr(), b"x");
        status_list::revoke(&a, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun stranger_user_cannot_revoke() {
        world();
        let u = t::user(t::random1_addr());
        status_list::revoke(&u, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun stranger_user_cannot_suspend() {
        world();
        let u = t::user(t::random1_addr());
        status_list::suspend(&u, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun other_issuer_cannot_revoke_someone_elses_list() {
        world();
        let b = t::issuer(&root_signer(), t::issuer2_addr(), t::bachelor(), 0);
        status_list::revoke(&b, t::issuer1_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun sub_issuer_cannot_revoke_parents_list() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&d, t::bachelor(), 1, 0);
        status_list::revoke(&s, t::issuer1_addr(), vector[0], b"x");
    }

    // ===================== quyen: issuer cha =====================

    #[test]
    fun current_parent_can_revoke_and_suspend_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor_many(&s, t::bachelor(), 1, vector[0, 1]);
        status_list::revoke(&d, t::issuer2_addr(), vector[0], b"x");
        status_list::suspend(&d, t::issuer2_addr(), vector[1], b"x");
        let (_, r0, _) = status_list::get_status(t::issuer2_addr(), 0);
        let (_, _, s1) = status_list::get_status(t::issuer2_addr(), 1);
        assert!(r0 && s1, 0);
    }

    #[test]
    fun parent_with_expired_delegation_can_still_revoke_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 1000);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), t::t0() + 500);
        t::anchor(&s, t::bachelor(), 1, 0);
        t::advance(5000);
        status_list::revoke(&d, t::issuer2_addr(), vector[0], b"x");
        let (_, r, _) = status_list::get_status(t::issuer2_addr(), 0);
        assert!(r, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun reapproved_parent_loses_authority_over_old_sub_issuer() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1, 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), b"fraud");
        authority::approve_issuer(&root, t::issuer1_addr(), t::bachelor() | t::delegation(), t::cid(), t::hash(9), 0);
        status_list::revoke(&d, t::issuer2_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun suspended_parent_cannot_revoke_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1, 0);
        authority::suspend_issuer(&root, t::issuer1_addr(), b"audit");
        status_list::revoke(&d, t::issuer2_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = did_registry)]
    fun parent_with_suspended_did_cannot_revoke_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1, 0);
        did_registry::suspend_own_did(&d);
        status_list::revoke(&d, t::issuer2_addr(), vector[0], b"x");
    }

    // ===================== reinstate: chi admin / root =====================

    #[test]
    fun admin_reinstates_suspended_index() {
        let i = world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        status_list::suspend(&i, t::issuer1_addr(), vector[3], b"x");
        status_list::reinstate(&a, t::issuer1_addr(), vector[3], b"resolved");
        let (_, r, s) = status_list::get_status(t::issuer1_addr(), 3);
        assert!(!r && !s, 0);
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 1)), 1);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 0 && sp == 0, 2);
    }

    #[test]
    fun root_reinstates_suspended_index() {
        let i = world();
        status_list::suspend(&i, t::issuer1_addr(), vector[3], b"x");
        status_list::reinstate(&root_signer(), t::issuer1_addr(), vector[3], b"x");
        let (_, _, s) = status_list::get_status(t::issuer1_addr(), 3);
        assert!(!s, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun issuer_cannot_reinstate_own_suspension() {
        let i = world();
        status_list::suspend(&i, t::issuer1_addr(), vector[3], b"x");
        status_list::reinstate(&i, t::issuer1_addr(), vector[3], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun parent_cannot_reinstate_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1, 0);
        status_list::suspend(&d, t::issuer2_addr(), vector[0], b"x");
        status_list::reinstate(&d, t::issuer2_addr(), vector[0], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun stranger_cannot_reinstate() {
        let i = world();
        let u = t::user(t::random1_addr());
        status_list::suspend(&i, t::issuer1_addr(), vector[3], b"x");
        status_list::reinstate(&u, t::issuer1_addr(), vector[3], b"x");
    }

    // ===================== skipped va tinh mot chieu =====================

    #[test]
    fun unused_index_is_skipped_for_every_action() {
        let i = world();
        let root = root_signer();
        status_list::revoke(&i, t::issuer1_addr(), vector[50], b"x");
        status_list::suspend(&i, t::issuer1_addr(), vector[50], b"x");
        status_list::reinstate(&root, t::issuer1_addr(), vector[50], b"x");
        // Chi so ngoai pham vi cung chi bi bo qua, khong abort.
        status_list::revoke(&i, t::issuer1_addr(), vector[131072], b"x");
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 0 && sp == 0, 0);
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 0)), 1);
    }

    #[test]
    fun already_revoked_index_is_skipped() {
        let i = world();
        status_list::revoke(&i, t::issuer1_addr(), vector[1], b"x");
        t::advance(5);
        status_list::revoke(&i, t::issuer1_addr(), vector[1, 2], b"again");
        let (_, _, rv, _, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 2, 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[2], vector[1], b"again", t::issuer1_addr(), t::t0() + 5)), 1);
    }

    #[test]
    fun suspend_skips_already_suspended_and_revoked() {
        let i = world();
        status_list::suspend(&i, t::issuer1_addr(), vector[1], b"x");
        status_list::revoke(&i, t::issuer1_addr(), vector[2], b"x");
        status_list::suspend(&i, t::issuer1_addr(), vector[1, 2, 3], b"x");
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 1 && sp == 2, 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 1, vector[3], vector[1, 2], b"x", t::issuer1_addr(), t::t0())), 1);
        let (_, r2, s2) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(r2 && !s2, 2);
    }

    #[test]
    fun reinstate_skips_not_suspended_and_revoked_entries() {
        let i = world();
        let root = root_signer();
        status_list::suspend(&i, t::issuer1_addr(), vector[1, 2], b"x");
        status_list::revoke(&i, t::issuer1_addr(), vector[2], b"x");
        // 1 dang ngung -> mo lai; 2 da thu hoi -> bo qua; 3 khong ngung -> bo qua.
        status_list::reinstate(&root, t::issuer1_addr(), vector[1, 2, 3], b"x");
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 2, vector[1], vector[2, 3], b"x", t::root_addr(), t::t0())), 0);
        let (_, r2, s2) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(r2 && s2, 1);
    }

    #[test]
    fun revocation_is_one_way() {
        let i = world();
        let root = root_signer();
        status_list::revoke(&i, t::issuer1_addr(), vector[4], b"x");
        status_list::suspend(&i, t::issuer1_addr(), vector[4], b"x");
        status_list::reinstate(&root, t::issuer1_addr(), vector[4], b"x");
        status_list::revoke(&root, t::issuer1_addr(), vector[4], b"x");
        let (u, r, s) = status_list::get_status(t::issuer1_addr(), 4);
        assert!(u && r && !s, 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 1 && sp == 0, 1);
    }

    #[test]
    fun revoking_a_suspended_index_keeps_suspended_bit_and_counts() {
        let i = world();
        status_list::suspend(&i, t::issuer1_addr(), vector[5], b"x");
        status_list::revoke(&i, t::issuer1_addr(), vector[5], b"x");
        let (_, r, s) = status_list::get_status(t::issuer1_addr(), 5);
        assert!(r && s, 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 1 && sp == 1, 1);
    }

    // ===================== bo dem, version, updated_at =====================

    #[test]
    fun counters_version_and_updated_at_track_changes() {
        let i = world();
        let (ex, used, rv, sp, ver, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(ex && used == 10 && rv == 0 && sp == 0 && ver == 1 && upd == t::t0(), 0);
        t::advance(30);
        status_list::revoke(&i, t::issuer1_addr(), vector[0, 1], b"x");
        let (_, used, rv, sp, ver, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(used == 10 && rv == 2 && sp == 0 && ver == 2 && upd == t::t0() + 30, 1);
        t::advance(30);
        status_list::suspend(&i, t::issuer1_addr(), vector[2], b"x");
        let (_, _, rv, sp, ver, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 2 && sp == 1 && ver == 3 && upd == t::t0() + 60, 2);
        t::advance(30);
        status_list::reinstate(&root_signer(), t::issuer1_addr(), vector[2], b"x");
        let (_, _, rv, sp, ver, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 2 && sp == 0 && ver == 4 && upd == t::t0() + 90, 3);
    }

    // ===================== tham so dau vao =====================

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun revoke_rejects_empty_batch() {
        let i = world();
        status_list::revoke(&i, t::issuer1_addr(), vector[], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun revoke_rejects_batch_of_257() {
        let i = world();
        status_list::revoke(&i, t::issuer1_addr(), t::seq(0, 257), b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun suspend_rejects_non_increasing_indices() {
        let i = world();
        status_list::suspend(&i, t::issuer1_addr(), vector[3, 3], b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun reinstate_rejects_descending_indices() {
        world();
        status_list::reinstate(&root_signer(), t::issuer1_addr(), vector[4, 3], b"x");
    }

    #[test]
    fun revoke_accepts_batch_of_exactly_256() {
        let i = world();
        // Chi 10 chi so da cap -> 246 bi bo qua, khong abort.
        status_list::revoke(&i, t::issuer1_addr(), t::seq(0, 256), b"x");
        let (_, _, rv, _, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 10, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_REASON_TOO_LONG, location = status_list)]
    fun revoke_rejects_reason_of_65_bytes() {
        let i = world();
        status_list::revoke(&i, t::issuer1_addr(), vector[0], t::bytes(65, 1));
    }

    #[test]
    fun revoke_accepts_reason_of_64_bytes_and_empty_reason() {
        let i = world();
        status_list::revoke(&i, t::issuer1_addr(), vector[0], t::bytes(64, 1));
        status_list::revoke(&i, t::issuer1_addr(), vector[1], b"");
        let (_, _, rv, _, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 2, 1);
        let (_, r1b, _) = status_list::get_status(t::issuer1_addr(), 1);
        assert!(r1b, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun batch_is_checked_before_reason() {
        let i = world();
        status_list::revoke(&i, t::issuer1_addr(), vector[], t::bytes(65, 1));
    }

    #[test]
    #[expected_failure(abort_code = errors::E_REASON_TOO_LONG, location = status_list)]
    fun reason_is_checked_before_list_exists() {
        let root = t::setup();
        status_list::revoke(&root, t::issuer1_addr(), vector[0], t::bytes(65, 1));
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun list_existence_is_checked_before_permission() {
        t::setup();
        let u = t::user(t::random1_addr());
        status_list::revoke(&u, t::issuer1_addr(), vector[0], b"x");
    }
}
