// Dac ta vnu::status_list (v3): danh sach trang thai kieu W3C Bitstring Status List.
// Thu tu bit BSL: chi so i -> byte i/8, mat na (0x80 >> (i % 8)).
// Chi so cua don vi cap theo DAI LIEN TUC [0, next_index); bang bit revoked/suspended tao luoi.
// Quyen (THIET-KE-V3 muc 3.1, ma tran quyen KE-HOACH-2026-12-22 muc 2):
//   revoke    : don vi tu xu ly, cha hien hanh, ROOT; quan tri vien KHONG (3025)
//   suspend   : nhu revoke + quan tri vien dang hoat dong
//   reinstate : chi quan tri vien dang hoat dong / root (khac: 1010)
// *_one abort neu khong ap duoc; *_many bo qua muc khong ap duoc va su kien chi mang muc DA DOI.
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

    fun all_zero(list: &vector<u8>): bool { only_byte(list, LIST_BYTES, 0) }

    /// Issuer1 (bachelor) da neo 10 chi so 0..9 (goc hash(1)). Tra ve signer issuer.
    fun world(): signer {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 10);
        i
    }

    fun root_signer(): signer { t::signer_of(t::root_addr()) }

    fun meta(a: address): (u64, u64, u64, u64, u64) {
        let (_, next, rv, sp, ver, _) = status_list::get_list_meta(a);
        (next, rv, sp, ver, 0)
    }

    // ===================== thu tu bit BSL =====================

    /// Don vi co `index + 1` chi so da cap (cap truc tiep, khong neo): thu hoi `index`.
    fun check_bsl(index: u64, mask: u8) {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        status_list::allocate_for_test(t::issuer1_addr(), 0, index + 1);
        status_list::revoke_one(&i, t::issuer1_addr(), index, 0);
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
        status_list::revoke_many(&i, t::issuer1_addr(), vector[0, 7], 0);
        let list = status_list::get_status_list(t::issuer1_addr(), 0);
        assert!(only_byte(&list, 0, 0x81), 0);
    }

    #[test]
    fun suspension_list_is_purpose_1_and_revocation_list_untouched() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 9, 0);
        let sus = status_list::get_status_list(t::issuer1_addr(), 1);
        assert!(vector::length(&sus) == LIST_BYTES, 0);
        assert!(only_byte(&sus, 1, 0x40), 1);
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 0)), 2);
    }

    // ===================== bang luoi / khong co danh sach =====================

    #[test]
    fun lazy_tables_issued_but_nothing_changed_reads_zero_everywhere() {
        let _i = world();
        let a = t::issuer1_addr();
        // 10 chi so da cap nhung chua thu hoi / tam ngung gi: moi bit doc la 0, hai danh sach 16384 byte toan 0.
        let k = 0;
        while (k < 10) {
            let (issued, r, s) = status_list::get_status(a, k);
            assert!(issued && !r && !s, k);
            k = k + 1;
        };
        let rev = status_list::get_status_list(a, 0);
        let sus = status_list::get_status_list(a, 1);
        assert!(vector::length(&rev) == LIST_BYTES && all_zero(&rev), 20);
        assert!(vector::length(&sus) == LIST_BYTES && all_zero(&sus), 21);
        let (exists, next, rv, sp, ver, upd) = status_list::get_list_meta(a);
        assert!(exists && next == 10 && rv == 0 && sp == 0 && ver == 1 && upd == t::t0(), 22);
    }

    #[test]
    fun issuer_without_list_reads_zero_not_issued_and_meta_default() {
        let _root = t::setup();
        let a = t::issuer1_addr();
        let (issued, r, s) = status_list::get_status(a, 0);
        assert!(!issued && !r && !s, 0);
        let rev = status_list::get_status_list(a, 0);
        let sus = status_list::get_status_list(a, 1);
        assert!(vector::length(&rev) == LIST_BYTES && all_zero(&rev), 1);
        assert!(vector::length(&sus) == LIST_BYTES && all_zero(&sus), 2);
        let (exists, next, rv, sp, ver, upd) = status_list::get_list_meta(a);
        assert!(!exists && next == 0 && rv == 0 && sp == 0 && ver == 0 && upd == 0, 3);
        assert!(status_list::next_index(a) == 0, 4);
    }

    #[test]
    fun get_status_distinguishes_issued_from_beyond_next_index() {
        let _i = world();
        let a = t::issuer1_addr();
        let (i9, _, _) = status_list::get_status(a, 9);
        let (i10, _, _) = status_list::get_status(a, 10);
        let (imax, _, _) = status_list::get_status(a, 18446744073709551615);
        assert!(i9 && !i10 && !imax, 0);
        assert!(status_list::next_index(a) == 10, 1);
    }

    // purpose 2 ("da dung") BO o v3 (khong con dai used): chi con 0 va 1.
    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_PURPOSE, location = status_list)]
    fun get_status_list_rejects_purpose_2_removed_in_v3() {
        world();
        status_list::get_status_list(t::issuer1_addr(), 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_PURPOSE, location = status_list)]
    fun get_status_list_rejects_purpose_3() {
        world();
        status_list::get_status_list(t::issuer1_addr(), 3);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_PURPOSE, location = status_list)]
    fun get_status_list_rejects_purpose_255_even_without_list() {
        t::setup();
        status_list::get_status_list(t::random1_addr(), 255);
    }

    // ===================== chua co danh sach: 3022 =====================

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun revoke_one_without_list_aborts() {
        let root = t::setup();
        status_list::revoke_one(&root, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun suspend_one_without_list_aborts() {
        let root = t::setup();
        status_list::suspend_one(&root, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun reinstate_one_without_list_aborts() {
        let root = t::setup();
        status_list::reinstate_one(&root, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun revoke_many_without_list_aborts() {
        let root = t::setup();
        status_list::revoke_many(&root, t::issuer1_addr(), vector[0], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun suspend_many_without_list_aborts() {
        let root = t::setup();
        status_list::suspend_many(&root, t::issuer1_addr(), vector[0], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun reinstate_many_without_list_aborts() {
        let root = t::setup();
        status_list::reinstate_many(&root, t::issuer1_addr(), vector[0], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_LIST_NOT_FOUND, location = status_list)]
    fun list_existence_is_checked_before_permission() {
        t::setup();
        let u = t::user(t::random1_addr());
        status_list::revoke_one(&u, t::issuer1_addr(), 0, 0);
    }

    // ===================== quyen: don vi tu xu ly =====================

    #[test]
    fun issuer_revokes_own_vc_event_lists_index_and_reason() {
        let i = world();
        t::advance(7);
        status_list::revoke_one(&i, t::issuer1_addr(), 2, 2);
        let (issued, r, s) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(issued && r && !s, 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[2], 2, t::issuer1_addr(), t::t0() + 7)), 1);
    }

    #[test]
    fun issuer_with_expired_delegation_can_still_revoke_and_suspend() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 100);
        t::anchor_n(&i, t::bachelor(), 1, 2);
        t::advance(1000);
        status_list::revoke_one(&i, t::issuer1_addr(), 0, 0);
        status_list::suspend_one(&i, t::issuer1_addr(), 1, 0);
        let (_, r, _) = status_list::get_status(t::issuer1_addr(), 0);
        let (_, _, s) = status_list::get_status(t::issuer1_addr(), 1);
        assert!(r && s, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun admin_suspended_issuer_cannot_revoke_own_vc() {
        let i = world();
        authority::suspend_issuer(&root_signer(), t::issuer1_addr(), 0);
        status_list::revoke_one(&i, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun admin_revoked_issuer_cannot_revoke_own_vc() {
        let i = world();
        authority::revoke_issuer(&root_signer(), t::issuer1_addr(), 0);
        status_list::revoke_one(&i, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun admin_suspended_issuer_cannot_suspend_own_vc() {
        let i = world();
        authority::suspend_issuer(&root_signer(), t::issuer1_addr(), 0);
        status_list::suspend_one(&i, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun admin_suspended_issuer_cannot_revoke_many_own_vcs() {
        let i = world();
        authority::suspend_issuer(&root_signer(), t::issuer1_addr(), 0);
        status_list::revoke_many(&i, t::issuer1_addr(), vector[0, 1], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = did_registry)]
    fun issuer_with_suspended_did_cannot_revoke() {
        let i = world();
        did_registry::suspend_own_did(&i);
        status_list::revoke_one(&i, t::issuer1_addr(), 0, 0);
    }

    // ===================== quyen: quan tri vien / root =====================

    // THIET-KE-V3 3.1: quan tri vien KHONG thu hoi van bang cua don vi khac.
    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun admin_cannot_revoke_one_of_another_issuers_vc() {
        let _i = world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        status_list::revoke_one(&a, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun admin_cannot_revoke_many_of_another_issuers_vcs() {
        let _i = world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        status_list::revoke_many(&a, t::issuer1_addr(), vector[0, 1, 2], 0);
    }

    #[test]
    fun admin_can_suspend_but_state_is_untouched_by_denied_revoke() {
        let _i = world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        status_list::suspend_one(&a, t::issuer1_addr(), 3, 7);
        status_list::suspend_many(&a, t::issuer1_addr(), vector[4, 5], 7);
        let (_, r3, s3) = status_list::get_status(t::issuer1_addr(), 3);
        let (_, r5, s5) = status_list::get_status(t::issuer1_addr(), 5);
        assert!(!r3 && s3 && !r5 && s5, 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 0 && sp == 3, 1);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 1, vector[3], 7, t::admin1_addr(), t::t0())), 2);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 1, vector[4, 5], 7, t::admin1_addr(), t::t0())), 3);
    }

    #[test]
    fun root_can_revoke_one_revoke_many_and_suspend() {
        let _i = world();
        let root = root_signer();
        status_list::suspend_one(&root, t::issuer1_addr(), 1, 0);
        status_list::revoke_one(&root, t::issuer1_addr(), 2, 0);
        status_list::revoke_many(&root, t::issuer1_addr(), vector[3, 4], 0);
        let (_, _, s1) = status_list::get_status(t::issuer1_addr(), 1);
        let (_, r2, _) = status_list::get_status(t::issuer1_addr(), 2);
        let (_, r4, _) = status_list::get_status(t::issuer1_addr(), 4);
        assert!(s1 && r2 && r4, 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[3, 4], 0, t::root_addr(), t::t0())), 1);
    }

    #[test]
    fun root_cleans_up_after_admin_suspended_the_issuer() {
        let _i = world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        authority::suspend_issuer(&a, t::issuer1_addr(), 1);
        status_list::revoke_one(&root_signer(), t::issuer1_addr(), 4, 4);
        let (_, r, _) = status_list::get_status(t::issuer1_addr(), 4);
        assert!(r, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun revoked_admin_loses_status_authority() {
        world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        authority::revoke_admin(&root_signer(), t::admin1_addr(), 0);
        status_list::suspend_one(&a, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun suspended_admin_loses_suspend_authority() {
        world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        authority::suspend_admin(&root_signer(), t::admin1_addr(), 1);
        status_list::suspend_one(&a, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun stranger_user_cannot_revoke_one() {
        world();
        let u = t::user(t::random1_addr());
        status_list::revoke_one(&u, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun stranger_user_cannot_suspend_one() {
        world();
        let u = t::user(t::random1_addr());
        status_list::suspend_one(&u, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun stranger_user_cannot_revoke_many() {
        world();
        let u = t::user(t::random1_addr());
        status_list::revoke_many(&u, t::issuer1_addr(), vector[0], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun other_issuer_cannot_revoke_someone_elses_list() {
        world();
        let b = t::issuer(&root_signer(), t::issuer2_addr(), t::bachelor(), 0);
        status_list::revoke_one(&b, t::issuer1_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun sub_issuer_cannot_revoke_parents_list() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&d, t::bachelor(), 1);
        status_list::revoke_one(&s, t::issuer1_addr(), 0, 0);
    }

    // Quyen duoc kiem TRUOC chi so: nguoi la voi chi so khong hop le van nhan 3025, khong lo trang thai danh sach.
    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun permission_is_checked_before_index_range() {
        world();
        let u = t::user(t::random1_addr());
        status_list::revoke_one(&u, t::issuer1_addr(), 999999, 0);
    }

    // ===================== quyen: issuer cha =====================

    #[test]
    fun current_parent_can_revoke_and_suspend_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor_n(&s, t::bachelor(), 1, 3);
        status_list::revoke_one(&d, t::issuer2_addr(), 0, 0);
        status_list::suspend_one(&d, t::issuer2_addr(), 1, 0);
        status_list::revoke_many(&d, t::issuer2_addr(), vector[2], 0);
        let (_, r0, _) = status_list::get_status(t::issuer2_addr(), 0);
        let (_, _, s1) = status_list::get_status(t::issuer2_addr(), 1);
        let (_, r2, _) = status_list::get_status(t::issuer2_addr(), 2);
        assert!(r0 && s1 && r2, 0);
    }

    #[test]
    fun parent_with_expired_delegation_can_still_revoke_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 1000);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), t::t0() + 500);
        t::anchor(&s, t::bachelor(), 1);
        t::advance(5000);
        status_list::revoke_one(&d, t::issuer2_addr(), 0, 0);
        let (_, r, _) = status_list::get_status(t::issuer2_addr(), 0);
        assert!(r, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = status_list)]
    fun reapproved_parent_loses_authority_over_old_sub_issuer() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1);
        authority::revoke_issuer(&root, t::issuer1_addr(), 0);
        authority::approve_issuer(&root, t::issuer1_addr(), t::bachelor() | t::delegation(), t::cid(), t::hash(9), 0);
        status_list::revoke_one(&d, t::issuer2_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun suspended_parent_cannot_revoke_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1);
        authority::suspend_issuer(&root, t::issuer1_addr(), 0);
        status_list::revoke_one(&d, t::issuer2_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = did_registry)]
    fun parent_with_suspended_did_cannot_revoke_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1);
        did_registry::suspend_own_did(&d);
        status_list::revoke_one(&d, t::issuer2_addr(), 0, 0);
    }

    // ===================== reinstate: chi admin / root =====================

    #[test]
    fun admin_reinstates_suspended_index() {
        let i = world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        status_list::suspend_one(&i, t::issuer1_addr(), 3, 0);
        status_list::reinstate_one(&a, t::issuer1_addr(), 3, 3);
        let (_, r, s) = status_list::get_status(t::issuer1_addr(), 3);
        assert!(!r && !s, 0);
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 1)), 1);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 0 && sp == 0, 2);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 2, vector[3], 3, t::admin1_addr(), t::t0())), 3);
    }

    #[test]
    fun root_reinstates_suspended_index_one_and_many() {
        let i = world();
        status_list::suspend_many(&i, t::issuer1_addr(), vector[3, 4], 0);
        status_list::reinstate_one(&root_signer(), t::issuer1_addr(), 3, 0);
        status_list::reinstate_many(&root_signer(), t::issuer1_addr(), vector[4], 0);
        let (_, _, s3) = status_list::get_status(t::issuer1_addr(), 3);
        let (_, _, s4) = status_list::get_status(t::issuer1_addr(), 4);
        assert!(!s3 && !s4, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun issuer_cannot_reinstate_own_suspension() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 3, 0);
        status_list::reinstate_one(&i, t::issuer1_addr(), 3, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun parent_cannot_reinstate_sub_issuer_vc() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1);
        status_list::suspend_one(&d, t::issuer2_addr(), 0, 0);
        status_list::reinstate_one(&d, t::issuer2_addr(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun stranger_cannot_reinstate() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 3, 0);
        let u = t::user(t::random1_addr());
        status_list::reinstate_one(&u, t::issuer1_addr(), 3, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun suspended_admin_cannot_reinstate() {
        let i = world();
        let a = t::admin(&root_signer(), t::admin1_addr());
        status_list::suspend_one(&i, t::issuer1_addr(), 3, 0);
        authority::suspend_admin(&root_signer(), t::admin1_addr(), 1);
        status_list::reinstate_one(&a, t::issuer1_addr(), 3, 0);
    }

    // ===================== *_one: khong ap duoc thi abort =====================

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun revoke_one_index_equal_next_index_aborts_3026() {
        let i = world();
        status_list::revoke_one(&i, t::issuer1_addr(), 10, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun suspend_one_beyond_next_index_aborts_3026() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 50, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun reinstate_one_beyond_next_index_aborts_3026() {
        let _i = world();
        status_list::reinstate_one(&root_signer(), t::issuer1_addr(), 10, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun revoke_one_u64_max_index_aborts_3026() {
        let i = world();
        status_list::revoke_one(&i, t::issuer1_addr(), 18446744073709551615, 0);
    }

    #[test]
    fun revoke_one_last_issued_index_is_accepted() {
        let i = world();
        status_list::revoke_one(&i, t::issuer1_addr(), 9, 0);
        let (_, r, _) = status_list::get_status(t::issuer1_addr(), 9);
        assert!(r, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_ALREADY_REVOKED, location = status_list)]
    fun revoke_one_twice_aborts_3004() {
        let i = world();
        status_list::revoke_one(&i, t::issuer1_addr(), 1, 0);
        status_list::revoke_one(&i, t::issuer1_addr(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_ALREADY_REVOKED, location = status_list)]
    fun suspend_one_on_revoked_aborts_3004() {
        let i = world();
        status_list::revoke_one(&i, t::issuer1_addr(), 1, 0);
        status_list::suspend_one(&i, t::issuer1_addr(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_ALREADY_REVOKED, location = status_list)]
    fun reinstate_one_on_revoked_aborts_3004() {
        let i = world();
        status_list::revoke_one(&i, t::issuer1_addr(), 1, 0);
        status_list::reinstate_one(&root_signer(), t::issuer1_addr(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_SUSPENDED, location = status_list)]
    fun suspend_one_twice_aborts_3027() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 1, 0);
        status_list::suspend_one(&i, t::issuer1_addr(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_NOT_SUSPENDED, location = status_list)]
    fun reinstate_one_when_not_suspended_aborts_3034() {
        let _i = world();
        status_list::reinstate_one(&root_signer(), t::issuer1_addr(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_NOT_SUSPENDED, location = status_list)]
    fun reinstate_one_twice_aborts_3034() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 1, 0);
        status_list::reinstate_one(&root_signer(), t::issuer1_addr(), 1, 0);
        status_list::reinstate_one(&root_signer(), t::issuer1_addr(), 1, 0);
    }

    #[test]
    fun revoke_one_on_suspended_index_clears_suspended_bit_and_counts() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 5, 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 0 && sp == 1, 0);
        status_list::revoke_one(&i, t::issuer1_addr(), 5, 0);
        let (issued, r, s) = status_list::get_status(t::issuer1_addr(), 5);
        assert!(issued && r && !s, 1);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 1 && sp == 0, 2);
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 1)), 3);
    }

    // ===================== *_many: bo qua muc khong ap duoc =====================

    #[test]
    fun revoke_many_skips_beyond_next_index_and_event_lists_only_changed() {
        let i = world();
        t::advance(7);
        status_list::revoke_many(&i, t::issuer1_addr(), vector[2, 3, 500, 131072], 0);
        let (_, r2, _) = status_list::get_status(t::issuer1_addr(), 2);
        let (_, r3, _) = status_list::get_status(t::issuer1_addr(), 3);
        assert!(r2 && r3, 0);
        let (_, next, rv, _, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(next == 10 && rv == 2, 1);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[2, 3], 0, t::issuer1_addr(), t::t0() + 7)), 2);
    }

    #[test]
    fun many_on_only_unusable_entries_changes_nothing_and_emits_nothing() {
        let i = world();
        let root = root_signer();
        status_list::revoke_many(&i, t::issuer1_addr(), vector[50], 0);
        status_list::suspend_many(&i, t::issuer1_addr(), vector[50], 0);
        status_list::reinstate_many(&root, t::issuer1_addr(), vector[3, 50], 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 0 && sp == 0, 0);
        assert!(all_zero(&status_list::get_status_list(t::issuer1_addr(), 0)), 1);
        // DOI KY VONG (145.12, N3): changed rong -> khong phat su kien, khong tang version.
        assert!(!event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 2, vector[], 0, t::root_addr(), t::t0())), 2);
        let (_, _, _, _, ver, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(ver == 1, 3);
    }

    #[test]
    fun already_revoked_index_is_skipped_in_many() {
        let i = world();
        status_list::revoke_one(&i, t::issuer1_addr(), 1, 0);
        t::advance(5);
        status_list::revoke_many(&i, t::issuer1_addr(), vector[1, 2], 4);
        let (_, _, rv, _, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 2, 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[2], 4, t::issuer1_addr(), t::t0() + 5)), 1);
    }

    #[test]
    fun suspend_many_skips_already_suspended_and_revoked() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 1, 0);
        status_list::revoke_one(&i, t::issuer1_addr(), 2, 0);
        status_list::suspend_many(&i, t::issuer1_addr(), vector[1, 2, 3], 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 1 && sp == 2, 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 1, vector[3], 0, t::issuer1_addr(), t::t0())), 1);
        let (_, r2, s2) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(r2 && !s2, 2);
    }

    #[test]
    fun reinstate_many_skips_not_suspended_and_revoked_entries() {
        let i = world();
        let root = root_signer();
        status_list::suspend_many(&i, t::issuer1_addr(), vector[1, 2], 0);
        status_list::revoke_one(&i, t::issuer1_addr(), 2, 0);
        // 1 dang ngung -> mo lai; 2 da thu hoi -> bo qua; 3 khong ngung -> bo qua.
        status_list::reinstate_many(&root, t::issuer1_addr(), vector[1, 2, 3], 0);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 2, vector[1], 0, t::root_addr(), t::t0())), 0);
        // Thu hoi mot chi so dang tam ngung xoa bit tam ngung: chi so 2 la revoked && !suspended.
        let (_, r2, s2) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(r2 && !s2, 1);
    }

    #[test]
    fun revocation_is_one_way() {
        let i = world();
        let root = root_signer();
        status_list::revoke_one(&i, t::issuer1_addr(), 4, 0);
        status_list::suspend_many(&i, t::issuer1_addr(), vector[4], 0);
        status_list::reinstate_many(&root, t::issuer1_addr(), vector[4], 0);
        status_list::revoke_many(&root, t::issuer1_addr(), vector[4], 0);
        let (u, r, s) = status_list::get_status(t::issuer1_addr(), 4);
        assert!(u && r && !s, 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 1 && sp == 0, 1);
    }

    #[test]
    fun revoke_many_mixed_suspended_and_active_indices_counts_each_once() {
        let i = world();
        status_list::suspend_many(&i, t::issuer1_addr(), vector[1, 2, 3], 0);
        status_list::revoke_many(&i, t::issuer1_addr(), vector[2, 3, 4], 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 3 && sp == 1, 0);
        let (_, r1, s1) = status_list::get_status(t::issuer1_addr(), 1);
        let (_, r2, s2) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(!r1 && s1 && r2 && !s2, 1);
    }

    #[test]
    fun many_and_one_paths_give_same_counters() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 10);
        let j = t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor_n(&j, t::bachelor(), 2, 10);
        status_list::suspend_many(&i, t::issuer1_addr(), vector[0, 1], 0);
        status_list::revoke_many(&i, t::issuer1_addr(), t::seq(0, 10), 0);
        status_list::suspend_one(&j, t::issuer2_addr(), 0, 0);
        status_list::suspend_one(&j, t::issuer2_addr(), 1, 0);
        let k = 0;
        while (k < 10) { status_list::revoke_one(&j, t::issuer2_addr(), k, 0); k = k + 1; };
        let (_, _, rv_a, sp_a, _, _) = status_list::get_list_meta(t::issuer1_addr());
        let (_, _, rv_b, sp_b, _, _) = status_list::get_list_meta(t::issuer2_addr());
        assert!(rv_a == 10 && sp_a == 0 && rv_b == 10 && sp_b == 0, 0);
        assert!(status_list::get_status_list(t::issuer1_addr(), 0) == status_list::get_status_list(t::issuer2_addr(), 0), 1);
    }

    // ===================== bo dem, version, updated_at =====================

    #[test]
    fun counters_version_and_updated_at_track_changes() {
        let i = world();
        let (ex, next, rv, sp, ver, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(ex && next == 10 && rv == 0 && sp == 0 && ver == 1 && upd == t::t0(), 0);
        t::advance(30);
        status_list::revoke_many(&i, t::issuer1_addr(), vector[0, 1], 0);
        let (_, next, rv, sp, ver, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(next == 10 && rv == 2 && sp == 0 && ver == 2 && upd == t::t0() + 30, 1);
        t::advance(30);
        status_list::suspend_one(&i, t::issuer1_addr(), 2, 0);
        let (_, _, rv, sp, ver, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 2 && sp == 1 && ver == 3 && upd == t::t0() + 60, 2);
        t::advance(30);
        status_list::reinstate_one(&root_signer(), t::issuer1_addr(), 2, 0);
        let (_, _, rv, sp, ver, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 2 && sp == 0 && ver == 4 && upd == t::t0() + 90, 3);
        // meta() la ham giup rut gon: dung it nhat mot lan de khong thanh ma chet.
        let (n2, r2, _, v2, _) = meta(t::issuer1_addr());
        assert!(n2 == 10 && r2 == 2 && v2 == 4, 4);
    }

    // ===================== lo *_many: 1..1024, tang nghiem ngat =====================

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun revoke_many_rejects_empty_batch() {
        let i = world();
        status_list::revoke_many(&i, t::issuer1_addr(), vector[], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun revoke_many_rejects_batch_of_1025() {
        let i = world();
        status_list::revoke_many(&i, t::issuer1_addr(), t::seq(0, 1025), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun suspend_many_rejects_batch_of_1025() {
        let i = world();
        status_list::suspend_many(&i, t::issuer1_addr(), t::seq(0, 1025), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun reinstate_many_rejects_batch_of_1025() {
        let _i = world();
        status_list::reinstate_many(&root_signer(), t::issuer1_addr(), t::seq(0, 1025), 0);
    }

    #[test]
    fun revoke_many_accepts_batch_of_exactly_1024_and_marks_them_all() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 1024);
        status_list::revoke_many(&i, t::issuer1_addr(), t::seq(0, 1024), 0);
        let (_, next, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(next == 1024 && rv == 1024 && sp == 0, 0);
        // 1024 chi so = 128 byte 0xFF dau danh sach, phan con lai 0.
        let list = status_list::get_status_list(t::issuer1_addr(), 0);
        let k = 0;
        while (k < LIST_BYTES) {
            let want = if (k < 128) 0xFF else 0;
            assert!(*vector::borrow(&list, k) == want, k);
            k = k + 1;
        };
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun suspend_many_rejects_non_increasing_indices() {
        let i = world();
        status_list::suspend_many(&i, t::issuer1_addr(), vector[2, 2], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun reinstate_many_rejects_descending_indices() {
        let _i = world();
        status_list::reinstate_many(&root_signer(), t::issuer1_addr(), vector[3, 2], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun revoke_many_rejects_descending_pair_inside_longer_batch() {
        let i = world();
        status_list::revoke_many(&i, t::issuer1_addr(), vector[0, 1, 5, 4], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun batch_is_checked_before_list_exists() {
        // Danh sach chua co + lo rong: neu kiem lo khong dung truoc se abort 3022.
        let root = t::setup();
        status_list::revoke_many(&root, t::issuer1_addr(), vector[], 0);
    }
}
