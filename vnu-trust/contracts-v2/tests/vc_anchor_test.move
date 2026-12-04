// Dac ta vnu::vc_anchor: neo lo (anchor_batch), cap lai (reissue), thu hoi ca lo
// (admin_revoke_root). Moi test abort kiem DUNG ma loi VA module noi abort xay ra.
// Ma loi: errors.move (1xxx authority, 3011/3017-3027 lo/danh sach, 4001 do dai).
#[test_only]
module vnu::vc_anchor_test {
    use std::signer;
    use std::vector;
    use aptos_framework::event;
    use vnu::authority;
    use vnu::did_registry;
    use vnu::errors;
    use vnu::status_list;
    use vnu::vc_anchor;
    use vnu::test_utils as t;

    // ===================== anchor_batch: thanh cong =====================

    #[test]
    fun anchor_records_root_marks_indices_and_emits_event_without_holder() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::advance(50);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), vector[3, 5, 9]);

        let (exists, issuer, vc_type, count, at, revoked, revoked_at) = vc_anchor::get_root(t::hash(1));
        assert!(exists, 0);
        assert!(issuer == t::issuer1_addr(), 1);
        assert!(vc_type == t::bachelor(), 2);
        assert!(count == 3, 3);
        assert!(at == t::t0() + 50, 4);
        assert!(!revoked && revoked_at == 0, 5);
        assert!(vc_anchor::root_count() == 1, 6);

        assert!(vc_anchor::is_index_used(t::issuer1_addr(), 3), 7);
        assert!(vc_anchor::is_index_used(t::issuer1_addr(), 5), 8);
        assert!(vc_anchor::is_index_used(t::issuer1_addr(), 9), 9);
        assert!(!vc_anchor::is_index_used(t::issuer1_addr(), 4), 10);
        let (ex, used, rv, sp, version, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(ex && used == 3 && rv == 0 && sp == 0 && version == 1 && upd == t::t0() + 50, 11);

        // Su kien chi co root, issuer, loai, so luong, chi so, thoi diem (khong holder).
        assert!(event::was_event_emitted(&vc_anchor::vc_batch_anchored_event(
            t::hash(1), t::issuer1_addr(), t::bachelor(), 3, vector[3, 5, 9], t::t0() + 50)), 12);
    }

    #[test]
    fun get_root_of_unknown_root_is_all_zero() {
        t::setup();
        let (exists, issuer, vc_type, count, at, revoked, revoked_at) = vc_anchor::get_root(t::hash(77));
        assert!(!exists && issuer == @0x0 && vc_type == 0 && count == 0 && at == 0 && !revoked && revoked_at == 0, 0);
        assert!(vc_anchor::root_count() == 0, 1);
    }

    #[test]
    fun two_batches_get_distinct_roots_and_share_one_list() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor() | t::master(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1]);
        t::anchor_many(&i, t::master(), 2, vector[2]);
        assert!(vc_anchor::root_count() == 2, 0);
        let (_, _, ty, count, _, _, _) = vc_anchor::get_root(t::hash(2));
        assert!(ty == t::master() && count == 1, 1);
        let (_, used, _, _, version, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(used == 3 && version == 2, 2);
    }

    #[test]
    fun two_issuers_have_independent_index_spaces() {
        let root = t::setup();
        let a = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let b = t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&a, t::bachelor(), 1, 0);
        t::anchor(&b, t::bachelor(), 2, 0);
        assert!(vc_anchor::is_index_used(t::issuer1_addr(), 0) && vc_anchor::is_index_used(t::issuer2_addr(), 0), 0);
    }

    #[test]
    fun batch_of_256_indices_is_accepted_up_to_last_valid_index() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        // 256 chi so, chi so cuoi = 131071 (chi so hop le lon nhat).
        let idx = t::seq(131071 - 255, 256);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), idx);
        let (_, _, _, count, _, _, _) = vc_anchor::get_root(t::hash(1));
        assert!(count == 256, 0);
        assert!(vc_anchor::is_index_used(t::issuer1_addr(), 131071), 1);
        assert!(!vc_anchor::is_index_used(t::issuer1_addr(), 131071 - 256), 2);
    }

    // ===================== anchor_batch: tu choi =====================

    #[test]
    #[expected_failure(abort_code = errors::E_HASH_WRONG_LENGTH, location = vc_anchor)]
    fun anchor_rejects_root_of_31_bytes() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::bytes(31, 1), t::bachelor(), vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_HASH_WRONG_LENGTH, location = vc_anchor)]
    fun anchor_rejects_root_of_33_bytes() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::bytes(33, 1), t::bachelor(), vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_HASH_WRONG_LENGTH, location = vc_anchor)]
    fun anchor_rejects_empty_root() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, b"", t::bachelor(), vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_multi_bit_vc_type() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor() | t::master(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor() | t::master(), vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_zero_vc_type() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), 0, vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_undefined_vc_type_bit() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), 64, vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_UNAUTHORIZED_VC_TYPE, location = authority)]
    fun anchor_rejects_vc_type_outside_issuer_mask() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::master(), vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun anchor_rejects_empty_batch() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), vector[]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun anchor_rejects_batch_of_257() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), t::seq(0, 257));
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun anchor_rejects_duplicate_index_in_batch() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), vector[4, 4]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun anchor_rejects_descending_indices() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), vector[5, 4]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_EXISTS, location = vc_anchor)]
    fun anchor_rejects_duplicate_root_same_issuer() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 0);
        t::anchor(&i, t::bachelor(), 1, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_EXISTS, location = vc_anchor)]
    fun anchor_rejects_root_already_anchored_by_another_issuer() {
        let root = t::setup();
        let a = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let b = t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&a, t::bachelor(), 1, 0);
        t::anchor(&b, t::bachelor(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_OUT_OF_RANGE, location = status_list)]
    fun anchor_rejects_index_131072() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 131072);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_OUT_OF_RANGE, location = status_list)]
    fun anchor_rejects_out_of_range_index_at_end_of_batch() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), vector[0, 1, 131072]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_USED, location = status_list)]
    fun anchor_rejects_index_already_used() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 7);
        t::anchor_many(&i, t::bachelor(), 2, vector[6, 7]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_USED, location = status_list)]
    fun anchor_does_not_reuse_index_even_after_revoke() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 7);
        status_list::revoke(&i, t::issuer1_addr(), vector[7], b"x");
        t::anchor(&i, t::bachelor(), 2, 7);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_FOUND, location = authority)]
    fun anchor_rejects_user_without_issuer_role() {
        let root = t::setup();
        let u = t::user(t::random1_addr());
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&u, t::bachelor(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_account_without_did() {
        t::setup();
        let u = t::account(t::random1_addr());
        t::anchor(&u, t::bachelor(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_suspended_issuer() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        authority::suspend_issuer(&root, t::issuer1_addr(), b"audit");
        t::anchor(&i, t::bachelor(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_revoked_issuer() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), b"fraud");
        t::anchor(&i, t::bachelor(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun anchor_rejects_issuer_whose_delegation_expired() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 100);
        t::advance(100);
        t::anchor(&i, t::bachelor(), 1, 0);
    }

    #[test]
    fun anchor_still_works_just_before_expiry() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 100);
        t::advance(99);
        t::anchor(&i, t::bachelor(), 1, 0);
        assert!(vc_anchor::root_count() == 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_issuer_whose_did_is_suspended() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        did_registry::suspend_own_did(&i);
        t::anchor(&i, t::bachelor(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DELEGATOR_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_sub_issuer_when_parent_revoked() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), b"fraud");
        t::anchor(&s, t::bachelor(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DELEGATOR_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_sub_issuer_when_parent_suspended() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        authority::suspend_issuer(&root, t::issuer1_addr(), b"audit");
        t::anchor(&s, t::bachelor(), 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DELEGATOR_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_sub_issuer_when_parent_reapproved() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), b"fraud");
        authority::approve_issuer(&root, t::issuer1_addr(), t::bachelor() | t::delegation(), t::cid(), t::hash(9), 0);
        t::anchor(&s, t::bachelor(), 1, 0);
    }

    #[test]
    fun anchor_works_for_sub_issuer_with_healthy_parent() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1, 0);
        // Chi so thuoc danh sach cua sub-issuer, khong phai cua cha.
        assert!(vc_anchor::is_index_used(t::issuer2_addr(), 0), 0);
        assert!(!vc_anchor::is_index_used(t::issuer1_addr(), 0), 1);
    }

    // ===================== admin_revoke_root =====================

    // Dac ta doi 03/12/2026: thu hoi vinh vien chi root (truoc: admin); thu hoi lo
    // nay lat bit revoked cua moi chi so trong lo (truoc: khong dong vao bitstring).
    #[test]
    fun root_revokes_whole_root_and_view_shows_it() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1]);
        t::advance(10);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"fraud");
        let (exists, issuer, _, count, _, revoked, revoked_at) = vc_anchor::get_root(t::hash(1));
        assert!(exists && issuer == t::issuer1_addr() && count == 2, 0);
        assert!(revoked && revoked_at == t::t0() + 10, 1);
        assert!(event::was_event_emitted(&vc_anchor::root_revoked_event(
            t::hash(1), t::issuer1_addr(), t::root_addr(), b"fraud", t::t0() + 10)), 2);
        let (used, rv, _) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(used && rv, 3);
    }

    #[test]
    fun root_admin_can_revoke_root() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 0);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"");
        let (_, _, _, _, _, revoked, _) = vc_anchor::get_root(t::hash(1));
        assert!(revoked, 0);
    }

    #[test]
    fun revoke_root_accepts_reason_of_exactly_64_bytes() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 0);
        vc_anchor::admin_revoke_root(&root, t::hash(1), t::bytes(64, 3));
        let (_, _, _, _, _, revoked, _) = vc_anchor::get_root(t::hash(1));
        assert!(revoked, 0);
    }

    #[test]
    // Dac ta doi 03/12/2026: admin_revoke_root chi root; moi nguoi khac -> E_NOT_ROOT_ADMIN.
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun revoke_root_rejects_issuer_even_for_own_root() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 0);
        vc_anchor::admin_revoke_root(&i, t::hash(1), b"x");
    }

    #[test]
    // Dac ta doi 03/12/2026: admin_revoke_root chi root; moi nguoi khac -> E_NOT_ROOT_ADMIN.
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun revoke_root_rejects_ordinary_user() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let u = t::user(t::random1_addr());
        t::anchor(&i, t::bachelor(), 1, 0);
        vc_anchor::admin_revoke_root(&u, t::hash(1), b"x");
    }

    #[test]
    // Dac ta doi 03/12/2026: admin_revoke_root chi root; moi nguoi khac -> E_NOT_ROOT_ADMIN.
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun revoke_root_rejects_revoked_admin() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let a = t::admin(&root, t::admin1_addr());
        t::anchor(&i, t::bachelor(), 1, 0);
        authority::revoke_admin(&root, t::admin1_addr(), b"x");
        vc_anchor::admin_revoke_root(&a, t::hash(1), b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_NOT_FOUND, location = vc_anchor)]
    fun revoke_root_rejects_unknown_root() {
        let root = t::setup();
        vc_anchor::admin_revoke_root(&root, t::hash(5), b"x");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_ALREADY_REVOKED, location = vc_anchor)]
    fun revoke_root_twice_aborts() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 0);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"x");
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"y");
    }

    #[test]
    #[expected_failure(abort_code = errors::E_REASON_TOO_LONG, location = status_list)]
    fun revoke_root_rejects_reason_of_65_bytes() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 0);
        vc_anchor::admin_revoke_root(&root, t::hash(1), t::bytes(65, 3));
    }

    // ===================== reissue =====================

    /// Issuer1 (bachelor) da neo goc hash(1) tai chi so 0 va goc hash(2) tai chi so 1.
    fun world(): signer {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 0);
        t::anchor(&i, t::bachelor(), 2, 1);
        i
    }

    #[test]
    fun reissue_replaces_old_index_and_anchors_new_root() {
        let i = world();
        t::advance(20);
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 5, t::issuer1_addr(), 0);

        let (exists, issuer, vc_type, count, at, revoked, _) = vc_anchor::get_root(t::hash(9));
        assert!(exists && issuer == t::issuer1_addr() && vc_type == t::bachelor(), 0);
        assert!(count == 1 && at == t::t0() + 20 && !revoked, 1);
        assert!(vc_anchor::root_count() == 3, 2);

        let (used0, revoked0, suspended0) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(used0 && revoked0 && !suspended0, 3);
        let (used5, revoked5, _) = status_list::get_status(t::issuer1_addr(), 5);
        assert!(used5 && !revoked5, 4);
        let (_, used, rv, sp, version, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(used == 3 && rv == 1 && sp == 0, 5);
        // version: 2 lan neo + 1 lan danh dau chi so moi + 1 lan thu hoi chi so cu.
        assert!(version == 4 && upd == t::t0() + 20, 6);

        // Ba su kien: neo lo (count 1), doi trang thai "replaced", cap lai.
        assert!(event::was_event_emitted(&vc_anchor::vc_batch_anchored_event(
            t::hash(9), t::issuer1_addr(), t::bachelor(), 1, vector[5], t::t0() + 20)), 7);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[0], vector[], b"replaced", t::issuer1_addr(), t::t0() + 20)), 8);
        assert!(vector::length(&event::emitted_events<vc_anchor::VCReissuedEvent>()) == 1, 9);
    }

    #[test]
    fun reissue_by_parent_replaces_sub_issuer_vc_into_parents_own_list() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1, 0);
        vc_anchor::reissue(&d, t::hash(9), t::bachelor(), 0, t::issuer2_addr(), 0);
        let (_, revoked_old, _) = status_list::get_status(t::issuer2_addr(), 0);
        assert!(revoked_old, 0);
        // Chi so moi nam trong danh sach cua NGUOI KY (cha), khong phai cua sub-issuer.
        assert!(vc_anchor::is_index_used(t::issuer1_addr(), 0), 1);
        let (_, _, _, count, _, _, _) = vc_anchor::get_root(t::hash(9));
        assert!(count == 1, 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = vc_anchor)]
    fun reissue_rejects_parent_that_was_reapproved() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1, 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), b"fraud");
        authority::approve_issuer(&root, t::issuer1_addr(), t::bachelor() | t::delegation(), t::cid(), t::hash(9), 0);
        vc_anchor::reissue(&d, t::hash(9), t::bachelor(), 0, t::issuer2_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_HASH_WRONG_LENGTH, location = vc_anchor)]
    fun reissue_rejects_root_of_wrong_length() {
        let i = world();
        vc_anchor::reissue(&i, t::bytes(31, 9), t::bachelor(), 5, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun reissue_rejects_multi_bit_vc_type() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor() | t::master(), 5, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_EXISTS, location = vc_anchor)]
    fun reissue_rejects_root_already_anchored() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(2), t::bachelor(), 5, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_FOUND, location = authority)]
    fun reissue_rejects_signer_who_is_not_an_issuer() {
        let i = world();
        let u = t::user(t::random1_addr());
        vc_anchor::reissue(&u, t::hash(9), t::bachelor(), 5, signer::address_of(&i), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun reissue_rejects_suspended_signer() {
        let i = world();
        let root = t::signer_of(t::root_addr());
        authority::suspend_issuer(&root, t::issuer1_addr(), b"audit");
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 5, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_UNAUTHORIZED_VC_TYPE, location = authority)]
    fun reissue_rejects_vc_type_outside_signer_mask() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::master(), 5, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = vc_anchor)]
    fun reissue_rejects_old_issuer_that_is_a_stranger() {
        let root = t::setup();
        let a = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let b = t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&a, t::bachelor(), 1, 0);
        vc_anchor::reissue(&b, t::hash(9), t::bachelor(), 0, t::issuer1_addr(), 0);
    }

    // SAI KHAC DAC TA (bao cao): task ghi "admin goi -> 3025", nhung vc_anchor::reissue
    // goi authority::assert_is_active_issuer TRUOC kiem quyen voi VC cu, nen admin
    // (khong co vai tro issuer) abort E_ISSUER_NOT_FOUND (1005). Test khang dinh hanh vi
    // thuc cua ma nguon va chi ra admin KHONG di duoc duong nay.
    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_FOUND, location = authority)]
    fun reissue_rejects_admin_caller() {
        let i = world();
        let root = t::signer_of(t::root_addr());
        let a = t::admin(&root, t::admin1_addr());
        vc_anchor::reissue(&a, t::hash(9), t::bachelor(), 5, signer::address_of(&i), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun reissue_rejects_old_index_never_used() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 5, t::issuer1_addr(), 77);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun reissue_rejects_old_issuer_without_list() {
        let root = t::setup();
        let a = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        // Chua neo gi: khong co danh sach nao.
        vc_anchor::reissue(&a, t::hash(9), t::bachelor(), 0, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_ALREADY_REVOKED, location = status_list)]
    fun reissue_rejects_old_vc_already_revoked() {
        let i = world();
        status_list::revoke(&i, t::issuer1_addr(), vector[0], b"x");
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 5, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_SUSPENDED, location = status_list)]
    fun reissue_rejects_old_vc_suspended() {
        let i = world();
        status_list::suspend(&i, t::issuer1_addr(), vector[0], b"x");
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 5, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_USED, location = status_list)]
    fun reissue_rejects_new_index_already_used() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 1, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_OUT_OF_RANGE, location = status_list)]
    fun reissue_rejects_new_index_131072() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 131072, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_ALREADY_REVOKED, location = status_list)]
    fun reissue_second_time_on_same_old_vc_aborts() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 5, t::issuer1_addr(), 0);
        vc_anchor::reissue(&i, t::hash(10), t::bachelor(), 6, t::issuer1_addr(), 0);
    }

    // ===================== Gan chi so vao lo (dac ta 03/12/2026) =====================

    #[test]
    fun revoke_root_flips_all_batch_bits() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1, 2]);
        t::anchor(&i, t::bachelor(), 2, 3);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"fraud");
        let k = 0;
        while (k < 3) {
            let (used, rv, sp) = status_list::get_status(t::issuer1_addr(), k);
            assert!(used && rv && !sp, (k as u64));
            k = k + 1;
        };
        // Chi so cua lo khac khong bi dong vao.
        let (used3, rv3, _) = status_list::get_status(t::issuer1_addr(), 3);
        assert!(used3 && !rv3, 10);
        let (_, used, rvc, spc, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(used == 4 && rvc == 3 && spc == 0, 11);
    }

    // revoked_count khong dem doi chi so da thu hoi truoc do.
    #[test]
    fun revoke_root_skips_already_revoked_index() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1, 2]);
        status_list::revoke(&i, t::issuer1_addr(), vector[1], b"x");
        let (_, _, rv_before, _, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv_before == 1, 0);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"fraud");
        let (_, _, rv_after, sp_after, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv_after == 3 && sp_after == 0, 1);
    }

    #[test]
    fun revoke_root_flips_suspended_index() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1]);
        status_list::suspend(&i, t::issuer1_addr(), vector[0], b"x");
        let (_, _, _, sp_before, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(sp_before == 1, 0);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"fraud");
        let (used, rv, sp) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(used && rv && !sp, 1);
        let (_, _, rvc, spc, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rvc == 2 && spc == 0, 2);
    }

    // La cu sau khi thu hoi lo A: bit van revoked, neo lo B khong "an" lai chi so 0,
    // va chi so 0 khong the neo lai.
    #[test]
    fun reanchor_old_leaf_after_root_revoke_keeps_bit_revoked() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1, 2]);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"fraud");
        t::anchor(&i, t::bachelor(), 2, 3);
        let (used, rv, _) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(used && rv, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_USED, location = status_list)]
    fun reanchor_revoked_batch_index_aborts_index_used() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1, 2]);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"fraud");
        t::anchor(&i, t::bachelor(), 2, 0);
    }

    // ===================== Chi root thu hoi lo (dac ta 03/12/2026) =====================

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun admin_cannot_revoke_root() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let a = t::admin(&root, t::admin1_addr());
        t::anchor(&i, t::bachelor(), 1, 0);
        vc_anchor::admin_revoke_root(&a, t::hash(1), b"x");
    }

    #[test]
    fun root_can_revoke_root() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1, 0);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"fraud");
        let (_, _, _, _, _, revoked, _) = vc_anchor::get_root(t::hash(1));
        assert!(revoked, 0);
    }
}
