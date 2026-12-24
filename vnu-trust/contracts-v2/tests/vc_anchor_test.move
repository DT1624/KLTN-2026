// Dac ta vnu::vc_anchor (v3): neo lo (anchor_batch: start == next_index, count 1..1024),
// cap lai (reissue 1 chi so, thu hoi chi so cu voi ly do 5), thu hoi ca lo (revoke_root, chi root,
// lat bit theo dai [start, start + count)).
// Thu tu kiem anchor_batch: do dai root 4001, vc_type 1020, count 3011, root da ton tai 3017, quyen
// issuer (1005/1006/1012/1013/1019/2003), start 3033, vuot danh sach 3020.
// Moi test abort kiem DUNG ma loi VA module noi abort xay ra.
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

    /// Byte `k` cua danh sach 16384 byte neu dung cac bit trong [from, to) duoc bat; tinh TUNG BIT,
    /// khong dung phep dich theo byte (nguon doi chieu doc lap voi status_list).
    fun expected_bytes(sets: vector<vector<u64>>): vector<u8> {
        // Moi phan tu cua `sets` la [from, to).
        let out = vector[];
        let k = 0u64;
        while (k < 16384) {
            let byte = 0u8;
            let b = 0u64;
            while (b < 8) {
                let idx = k * 8 + b;
                let n = vector::length(&sets);
                let j = 0;
                while (j < n) {
                    let r = vector::borrow(&sets, j);
                    if (idx >= *vector::borrow(r, 0) && idx < *vector::borrow(r, 1)) {
                        byte = byte | ((128u64 >> (b as u8)) as u8);
                    };
                    j = j + 1;
                };
                b = b + 1;
            };
            vector::push_back(&mut out, byte);
            k = k + 1;
        };
        out
    }

    // ===================== anchor_batch: thanh cong =====================

    #[test]
    fun anchor_records_root_range_and_emits_event_without_holder() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::advance(50);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 3);
        let (exists, issuer, vc_type, start, count, at, revoked, revoked_at, revoked_by, rc) = vc_anchor::get_root(t::hash(1));
        assert!(exists, 0);
        assert!(issuer == t::issuer1_addr() && vc_type == t::bachelor(), 1);
        assert!(start == 0 && count == 3 && at == t::t0() + 50, 2);
        assert!(!revoked && revoked_at == 0 && revoked_by == @0x0 && rc == 0, 3);
        assert!(vc_anchor::root_count() == 1, 4);
        // Chi so 0..2 da cap, 3 chua.
        let (u2, _, _) = status_list::get_status(t::issuer1_addr(), 2);
        let (u3, _, _) = status_list::get_status(t::issuer1_addr(), 3);
        assert!(u2 && !u3, 5);
        assert!(status_list::next_index(t::issuer1_addr()) == 3, 6);
        assert!(event::was_event_emitted(&vc_anchor::vc_batch_anchored_event(
            t::hash(1), t::issuer1_addr(), t::bachelor(), 0, 3, t::t0() + 50)), 7);
    }

    #[test]
    fun get_root_of_unknown_root_is_all_zero() {
        t::setup();
        let (exists, issuer, vc_type, start, count, at, revoked, revoked_at, revoked_by, rc) = vc_anchor::get_root(t::hash(9));
        assert!(!exists && issuer == @0x0 && vc_type == 0 && start == 0 && count == 0 && at == 0, 0);
        assert!(!revoked && revoked_at == 0 && revoked_by == @0x0 && rc == 0, 1);
        assert!(vc_anchor::root_count() == 0, 2);
    }

    #[test]
    fun two_consecutive_batches_get_adjacent_ranges_and_share_one_list() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 2);
        vc_anchor::anchor_batch(&i, t::hash(2), t::bachelor(), 2, 3);
        let (_, _, _, s1, c1, _, _, _, _, _) = vc_anchor::get_root(t::hash(1));
        let (_, _, _, s2, c2, _, _, _, _, _) = vc_anchor::get_root(t::hash(2));
        assert!(s1 == 0 && c1 == 2 && s2 == 2 && c2 == 3, 0);
        assert!(vc_anchor::root_count() == 2, 1);
        let (exists, next, rv, sp, ver, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(exists && next == 5 && rv == 0 && sp == 0 && ver == 2, 2);
    }

    #[test]
    fun two_issuers_have_independent_index_spaces() {
        let root = t::setup();
        let a = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let b = t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&a, t::hash(1), t::bachelor(), 0, 4);
        vc_anchor::anchor_batch(&b, t::hash(2), t::bachelor(), 0, 4);
        assert!(status_list::next_index(t::issuer1_addr()) == 4, 0);
        assert!(status_list::next_index(t::issuer2_addr()) == 4, 1);
    }

    #[test]
    fun batch_of_256_and_batch_of_1024_are_accepted_back_to_back() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 256);
        vc_anchor::anchor_batch(&i, t::hash(2), t::bachelor(), 256, 1024);
        let (_, _, _, s, c, _, _, _, _, _) = vc_anchor::get_root(t::hash(2));
        assert!(s == 256 && c == 1024, 0);
        assert!(status_list::next_index(t::issuer1_addr()) == 1280, 1);
        let (issued_last, _, _) = status_list::get_status(t::issuer1_addr(), 1279);
        assert!(issued_last, 2);
        let (u1280, _, _) = status_list::get_status(t::issuer1_addr(), 1280);
        assert!(!u1280, 3);
    }

    #[test]
    fun batch_of_exactly_1024_fills_blocks_up_to_131072_at_the_boundary() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        // 127 khoi 1024 = 130048 chi so; khoi cuoi 1024 cham dung 131072.
        let k = 0;
        while (k < 127) { status_list::allocate_for_test(t::issuer1_addr(), k * 1024, 1024); k = k + 1; };
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 130048, 1024);
        assert!(status_list::next_index(t::issuer1_addr()) == 131072, 0);
        let (_, _, _, s, c, _, _, _, _, _) = vc_anchor::get_root(t::hash(1));
        assert!(s == 130048 && c == 1024, 1);
    }

    // ===================== anchor_batch: tham so =====================

    #[test]
    #[expected_failure(abort_code = errors::E_HASH_WRONG_LENGTH, location = vc_anchor)]
    fun anchor_rejects_root_of_31_bytes() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::bytes(31, 0), t::bachelor(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_HASH_WRONG_LENGTH, location = vc_anchor)]
    fun anchor_rejects_root_of_33_bytes() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::bytes(33, 0), t::bachelor(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_HASH_WRONG_LENGTH, location = vc_anchor)]
    fun anchor_rejects_empty_root() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, vector[], t::bachelor(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_multi_bit_vc_type() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor() | t::master(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor() | t::master(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_zero_vc_type() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), 0, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_undefined_vc_type_bit() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), 64, 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_UNAUTHORIZED_VC_TYPE, location = authority)]
    fun anchor_rejects_vc_type_outside_issuer_mask() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::master(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun anchor_rejects_count_0() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun anchor_rejects_count_1025() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 1025);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun count_is_checked_before_start_mismatch() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        // start sai VA count sai: count (3011) phai ra truoc start (3033).
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 77, 1025);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_EXISTS, location = vc_anchor)]
    fun anchor_rejects_duplicate_root_same_issuer() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 1);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 1, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_EXISTS, location = vc_anchor)]
    fun anchor_rejects_root_already_anchored_by_another_issuer() {
        let root = t::setup();
        let a = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let b = t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&a, t::hash(1), t::bachelor(), 0, 1);
        vc_anchor::anchor_batch(&b, t::hash(1), t::bachelor(), 0, 1);
    }

    // ----- start phai bang next_index (3033) -----

    #[test]
    #[expected_failure(abort_code = errors::E_START_MISMATCH, location = status_list)]
    fun first_batch_must_start_at_0() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 1, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_START_MISMATCH, location = status_list)]
    fun start_above_next_index_leaves_a_gap_and_aborts_3033() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 3);
        vc_anchor::anchor_batch(&i, t::hash(2), t::bachelor(), 4, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_START_MISMATCH, location = status_list)]
    fun start_below_next_index_overlaps_and_aborts_3033() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 3);
        vc_anchor::anchor_batch(&i, t::hash(2), t::bachelor(), 2, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_START_MISMATCH, location = status_list)]
    fun reusing_start_0_after_first_batch_aborts_3033() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 0, 1);
        vc_anchor::anchor_batch(&i, t::hash(2), t::bachelor(), 0, 1);
    }

    #[test]
    fun failed_anchor_with_wrong_start_leaves_next_index_and_roots_unchanged() {
        // Hai ben cung doc next_index = 0 roi neo: ben thua nhan 3033, doc lai va dung lai van bang.
        let root = t::setup();
        let a = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        vc_anchor::anchor_batch(&a, t::hash(1), t::bachelor(), 0, 2);
        assert!(status_list::next_index(t::issuer1_addr()) == 2, 0);
        // Sau khi doc lai next_index = 2, lan neo thu hai thanh cong.
        vc_anchor::anchor_batch(&a, t::hash(2), t::bachelor(), status_list::next_index(t::issuer1_addr()), 2);
        assert!(status_list::next_index(t::issuer1_addr()) == 4 && vc_anchor::root_count() == 2, 1);
    }

    // ----- start + count <= 131072 (3020) -----

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_OUT_OF_RANGE, location = status_list)]
    fun anchor_past_list_size_aborts_3020() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        status_list::allocate_for_test(t::issuer1_addr(), 0, 131071);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 131071, 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_OUT_OF_RANGE, location = status_list)]
    fun anchor_when_list_is_full_aborts_3020() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let k = 0;
        while (k < 128) { status_list::allocate_for_test(t::issuer1_addr(), k * 1024, 1024); k = k + 1; };
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 131072, 1);
    }

    #[test]
    fun anchor_last_single_index_131071_is_accepted() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        status_list::allocate_for_test(t::issuer1_addr(), 0, 131071);
        vc_anchor::anchor_batch(&i, t::hash(1), t::bachelor(), 131071, 1);
        assert!(status_list::next_index(t::issuer1_addr()) == 131072, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_FOUND, location = authority)]
    fun authority_is_checked_before_start() {
        // Khong co vai tro + start sai: phai ra loi vai tro (1005) truoc 3033.
        t::setup();
        let u = t::user(t::random1_addr());
        vc_anchor::anchor_batch(&u, t::hash(1), t::bachelor(), 9, 1);
    }

    // ===================== anchor_batch: quyen =====================

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_FOUND, location = authority)]
    fun anchor_rejects_user_without_issuer_role() {
        t::setup();
        let u = t::user(t::random1_addr());
        t::anchor(&u, t::bachelor(), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_account_without_did() {
        t::setup();
        let u = t::account(t::random1_addr());
        t::anchor(&u, t::bachelor(), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_suspended_issuer() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        authority::suspend_issuer(&root, t::issuer1_addr(), 0);
        t::anchor(&i, t::bachelor(), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_revoked_issuer() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), 0);
        t::anchor(&i, t::bachelor(), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun anchor_rejects_issuer_whose_delegation_expired() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 100);
        t::advance(100);
        t::anchor(&i, t::bachelor(), 1);
    }

    #[test]
    fun anchor_still_works_just_before_expiry() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 100);
        t::advance(99);
        t::anchor(&i, t::bachelor(), 1);
        assert!(vc_anchor::root_count() == 1, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_issuer_whose_did_is_suspended() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        did_registry::suspend_own_did(&i);
        t::anchor(&i, t::bachelor(), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DELEGATOR_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_sub_issuer_when_parent_revoked() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), 0);
        t::anchor(&s, t::bachelor(), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DELEGATOR_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_sub_issuer_when_parent_suspended() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        authority::suspend_issuer(&root, t::issuer1_addr(), 0);
        t::anchor(&s, t::bachelor(), 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DELEGATOR_NOT_ACTIVE, location = authority)]
    fun anchor_rejects_sub_issuer_when_parent_reapproved() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), 0);
        authority::approve_issuer(&root, t::issuer1_addr(), t::bachelor() | t::delegation(), t::cid(), t::hash(9), 0);
        t::anchor(&s, t::bachelor(), 1);
    }

    #[test]
    fun anchor_works_for_sub_issuer_with_healthy_parent_in_its_own_list() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1);
        // Chi so thuoc danh sach cua sub-issuer, khong phai cua cha.
        assert!(status_list::next_index(t::issuer2_addr()) == 1, 0);
        assert!(status_list::next_index(t::issuer1_addr()) == 0, 1);
    }

    // ===================== reissue =====================

    /// Issuer1 (bachelor) da neo goc hash(1) tai chi so 0 va goc hash(2) tai chi so 1 (next_index = 2).
    fun world(): signer {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        t::anchor(&i, t::bachelor(), 2);
        i
    }

    #[test]
    fun reissue_takes_one_index_revokes_old_with_reason_5_and_anchors_new_root() {
        let i = world();
        t::advance(20);
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 0);

        let (exists, issuer, vc_type, start, count, at, revoked, _, _, _) = vc_anchor::get_root(t::hash(9));
        assert!(exists && issuer == t::issuer1_addr() && vc_type == t::bachelor(), 0);
        assert!(start == 2 && count == 1 && at == t::t0() + 20 && !revoked, 1);
        assert!(vc_anchor::root_count() == 3, 2);

        let (issued0, revoked0, suspended0) = status_list::get_status(t::issuer1_addr(), 0);
        assert!(issued0 && revoked0 && !suspended0, 3);
        let (issued2, revoked2, _) = status_list::get_status(t::issuer1_addr(), 2);
        assert!(issued2 && !revoked2, 4);
        let (_, next, rv, sp, version, upd) = status_list::get_list_meta(t::issuer1_addr());
        assert!(next == 3 && rv == 1 && sp == 0, 5);
        // version: 2 lan neo + 1 lan thu hoi chi so cu + 1 lan cap chi so moi.
        assert!(version == 4 && upd == t::t0() + 20, 6);

        // Ba su kien: neo lo (count 1), thu hoi chi so cu voi ly do 5 (cap lai), cap lai.
        assert!(event::was_event_emitted(&vc_anchor::vc_batch_anchored_event(
            t::hash(9), t::issuer1_addr(), t::bachelor(), 2, 1, t::t0() + 20)), 7);
        assert!(event::was_event_emitted(&status_list::status_changed_event(
            t::issuer1_addr(), 0, vector[0], 5, t::issuer1_addr(), t::t0() + 20)), 8);
        assert!(event::was_event_emitted(&vc_anchor::vc_reissued_event(
            t::hash(9), t::issuer1_addr(), 2, t::issuer1_addr(), 0, t::t0() + 20)), 9);
        assert!(vector::length(&event::emitted_events<vc_anchor::VCReissuedEvent>()) == 1, 10);
    }

    #[test]
    fun reissue_by_parent_replaces_sub_issuer_vc_into_parents_own_list() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1);
        vc_anchor::reissue(&d, t::hash(9), t::bachelor(), 0, t::issuer2_addr(), 0);
        let (_, revoked_old, _) = status_list::get_status(t::issuer2_addr(), 0);
        assert!(revoked_old, 0);
        // Chi so moi nam trong danh sach cua NGUOI KY (cha), khong phai cua sub-issuer.
        assert!(status_list::next_index(t::issuer1_addr()) == 1, 1);
        assert!(status_list::next_index(t::issuer2_addr()) == 1, 2);
        let (_, _, _, start, count, _, _, _, _, _) = vc_anchor::get_root(t::hash(9));
        assert!(start == 0 && count == 1, 3);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = vc_anchor)]
    fun reissue_rejects_parent_that_was_reapproved() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        let s = t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&s, t::bachelor(), 1);
        authority::revoke_issuer(&root, t::issuer1_addr(), 0);
        authority::approve_issuer(&root, t::issuer1_addr(), t::bachelor() | t::delegation(), t::cid(), t::hash(9), 0);
        vc_anchor::reissue(&d, t::hash(9), t::bachelor(), 0, t::issuer2_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_HASH_WRONG_LENGTH, location = vc_anchor)]
    fun reissue_rejects_root_of_wrong_length() {
        let i = world();
        vc_anchor::reissue(&i, t::bytes(31, 0), t::bachelor(), 2, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun reissue_rejects_multi_bit_vc_type() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), 3, 2, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_EXISTS, location = vc_anchor)]
    fun reissue_rejects_root_already_anchored() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(1), t::bachelor(), 2, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_FOUND, location = authority)]
    fun reissue_rejects_signer_who_is_not_an_issuer() {
        let i = world();
        let u = t::user(t::random1_addr());
        vc_anchor::reissue(&u, t::hash(9), t::bachelor(), 0, signer::address_of(&i), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun reissue_rejects_suspended_signer() {
        let i = world();
        authority::suspend_issuer(&t::signer_of(t::root_addr()), t::issuer1_addr(), 0);
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_UNAUTHORIZED_VC_TYPE, location = authority)]
    fun reissue_rejects_vc_type_outside_signer_mask() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::master(), 2, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_STATUS_AUTHORITY, location = vc_anchor)]
    fun reissue_rejects_old_issuer_that_is_a_stranger() {
        let root = t::setup();
        let a = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let b = t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor(&a, t::bachelor(), 1);
        vc_anchor::reissue(&b, t::hash(9), t::bachelor(), 0, t::issuer1_addr(), 0);
    }

    // Admin khong di duong cap lai: assert_is_active_issuer chay TRUOC kiem quyen voi VC cu,
    // nen admin (khong co vai tro issuer) abort E_ISSUER_NOT_FOUND (1005).
    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_FOUND, location = authority)]
    fun reissue_rejects_admin_caller() {
        let i = world();
        let root = t::signer_of(t::root_addr());
        let a = t::admin(&root, t::admin1_addr());
        vc_anchor::reissue(&a, t::hash(9), t::bachelor(), 0, signer::address_of(&i), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun reissue_rejects_old_index_never_issued() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 77);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun reissue_rejects_old_index_equal_next_index() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_NOT_USED, location = status_list)]
    fun reissue_rejects_old_issuer_without_list() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::sub_issuer(&d, t::issuer2_addr(), t::bachelor(), 0);
        // Sub-issuer chua tung neo: khong co danh sach.
        vc_anchor::reissue(&d, t::hash(9), t::bachelor(), 0, t::issuer2_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_ALREADY_REVOKED, location = status_list)]
    fun reissue_rejects_old_vc_already_revoked() {
        let i = world();
        status_list::revoke_one(&i, t::issuer1_addr(), 0, 0);
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_SUSPENDED, location = status_list)]
    fun reissue_rejects_old_vc_suspended() {
        let i = world();
        status_list::suspend_one(&i, t::issuer1_addr(), 0, 0);
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_START_MISMATCH, location = status_list)]
    fun reissue_rejects_start_not_equal_next_index() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 5, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_START_MISMATCH, location = status_list)]
    fun reissue_rejects_start_that_overlaps_existing_indices() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 1, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_OUT_OF_RANGE, location = status_list)]
    fun reissue_rejects_new_index_131072() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let k = 0;
        while (k < 128) { status_list::allocate_for_test(t::issuer1_addr(), k * 1024, 1024); k = k + 1; };
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 131072, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_VC_ALREADY_REVOKED, location = status_list)]
    fun reissue_second_time_on_same_old_vc_aborts() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 0);
        vc_anchor::reissue(&i, t::hash(10), t::bachelor(), 3, t::issuer1_addr(), 0);
    }

    // Mot giao dich: abort thi khong ghi gi (3033 sau khi thu hoi chi so cu van phai quay lai).
    // Move khong cho kiem tra "quay lai" trong cung test sau abort, nen kiem thu tu thay:
    // lan reissue thanh cong dau tien dung start dung, chi so cu bi thu hoi DUNG MOT lan.
    #[test]
    fun reissue_chain_each_old_index_revoked_once_and_counts_exact() {
        let i = world();
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 0);
        vc_anchor::reissue(&i, t::hash(10), t::bachelor(), 3, t::issuer1_addr(), 2);
        let (_, next, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(next == 4 && rv == 2 && sp == 0, 0);
        let (_, r0, _) = status_list::get_status(t::issuer1_addr(), 0);
        let (_, r1, _) = status_list::get_status(t::issuer1_addr(), 1);
        let (_, r2, _) = status_list::get_status(t::issuer1_addr(), 2);
        let (_, r3, _) = status_list::get_status(t::issuer1_addr(), 3);
        assert!(r0 && !r1 && r2 && !r3, 1);
    }

    // ===================== revoke_root: lat bit theo dai =====================

    #[test]
    fun root_revokes_whole_root_record_event_and_view() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        t::anchor_n(&i, t::bachelor(), 2, 2);
        t::advance(11);
        vc_anchor::revoke_root(&root, t::hash(1), 4);
        let (_, _, _, start, count, _, revoked, at, by, rc) = vc_anchor::get_root(t::hash(1));
        assert!(revoked && at == t::t0() + 11 && by == t::root_addr() && rc == 4, 0);
        assert!(start == 0 && count == 3, 1);
        assert!(event::was_event_emitted(&vc_anchor::root_revoked_event(
            t::hash(1), t::issuer1_addr(), 0, 3, t::root_addr(), 4, t::t0() + 11)), 2);
        assert!(event::was_event_emitted(&status_list::status_range_revoked_event(
            t::issuer1_addr(), 0, 3, 3, 4, t::root_addr(), t::t0() + 11)), 3);
        // Chi so 0..2 thu hoi; 3..4 (lo khac) khong.
        let k = 0;
        while (k < 5) {
            let (_, r, _) = status_list::get_status(t::issuer1_addr(), k);
            assert!(r == (k < 3), k);
            k = k + 1;
        };
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(t::issuer1_addr());
        assert!(rv == 3 && sp == 0, 10);
    }

    // Dai KHONG can byte: start = 5, count = 1019 -> [5, 1024). Truoc do: chi so ngoai dai co trang thai
    // rieng (3 thu hoi, 4 tam ngung, 1024 thu hoi, 1025 tam ngung), trong dai co 7 thu hoi san va
    // 5, 6, 100, 1023 dang tam ngung.
    #[test]
    fun revoke_root_unaligned_range_flips_range_clears_suspended_and_spares_the_rest() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let a = t::issuer1_addr();
        t::anchor_n(&i, t::bachelor(), 1, 5);      // [0, 5)
        t::anchor_n(&i, t::bachelor(), 2, 1019);   // [5, 1024)
        t::anchor_n(&i, t::bachelor(), 3, 10);     // [1024, 1034)
        status_list::revoke_many(&i, a, vector[3, 7, 1024], 0);
        status_list::suspend_many(&i, a, vector[4, 5, 6, 100, 1023, 1025], 0);
        let (_, _, rv0, sp0, _, _) = status_list::get_list_meta(a);
        assert!(rv0 == 3 && sp0 == 6, 0);

        t::advance(9);
        vc_anchor::revoke_root(&root, t::hash(2), 7);

        // 7 da thu hoi san: chi 1018 chi so doi; 4 bit tam ngung trong dai bi xoa.
        let (_, next, rv, sp, _, _) = status_list::get_list_meta(a);
        assert!(next == 1034 && rv == 3 + 1018 && sp == 2, 1);
        assert!(event::was_event_emitted(&status_list::status_range_revoked_event(
            a, 5, 1019, 1018, 7, t::root_addr(), t::t0() + 9)), 2);
        assert!(event::was_event_emitted(&vc_anchor::root_revoked_event(
            t::hash(2), a, 5, 1019, t::root_addr(), 7, t::t0() + 9)), 3);

        // Doi chieu TUNG BIT voi tap mong doi: revoked = {3} U [5, 1024) U {1024}; suspended = {4, 1025}.
        let want_rev = expected_bytes(vector[vector[3, 4], vector[5, 1024], vector[1024, 1025]]);
        let want_sus = expected_bytes(vector[vector[4, 5], vector[1025, 1026]]);
        assert!(status_list::get_status_list(a, 0) == want_rev, 4);
        assert!(status_list::get_status_list(a, 1) == want_sus, 5);
        // Byte 0 viet tay: chi so 3 -> 0x10, chi so 5, 6, 7 -> 0x07.
        assert!(*vector::borrow(&status_list::get_status_list(a, 0), 0) == 0x17, 6);
        assert!(*vector::borrow(&status_list::get_status_list(a, 1), 0) == 0x08, 7);
    }

    // Dai nam vat qua ranh gioi khoi 2048 bit: [1500, 2524) (khoi 0 va khoi 1).
    #[test]
    fun revoke_root_range_crossing_a_2048_bit_block_boundary() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let a = t::issuer1_addr();
        status_list::allocate_for_test(a, 0, 1500);
        t::anchor_n(&i, t::bachelor(), 1, 1024);
        status_list::suspend_many(&i, a, vector[1499, 1500, 2047, 2048, 2523], 0);
        vc_anchor::revoke_root(&root, t::hash(1), 0);
        let (_, next, rv, sp, _, _) = status_list::get_list_meta(a);
        assert!(next == 2524 && rv == 1024 && sp == 1, 0);
        assert!(status_list::get_status_list(a, 0) == expected_bytes(vector[vector[1500, 2524]]), 1);
        // Chi con chi so 1499 (ngoai dai, truoc dai) dang tam ngung.
        assert!(status_list::get_status_list(a, 1) == expected_bytes(vector[vector[1499, 1500]]), 2);
        let (_, r_before, s_before) = status_list::get_status(a, 1499);
        let (_, r_first, s_first) = status_list::get_status(a, 1500);
        let (_, r_last, s_last) = status_list::get_status(a, 2523);
        assert!(!r_before && s_before && r_first && !s_first && r_last && !s_last, 3);
    }

    #[test]
    fun revoke_root_of_single_index_batch_touches_exactly_that_bit() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let a = t::issuer1_addr();
        t::anchor_n(&i, t::bachelor(), 1, 9);
        t::anchor(&i, t::bachelor(), 2);      // chi so 9: byte 1, mat na 0x40
        t::anchor_n(&i, t::bachelor(), 3, 3);
        vc_anchor::revoke_root(&root, t::hash(2), 0);
        assert!(status_list::get_status_list(a, 0) == expected_bytes(vector[vector[9, 10]]), 0);
        let (_, _, rv, sp, _, _) = status_list::get_list_meta(a);
        assert!(rv == 1 && sp == 0, 1);
    }

    #[test]
    fun revoke_root_of_already_fully_revoked_range_changes_zero_and_event_says_so() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let a = t::issuer1_addr();
        t::anchor_n(&i, t::bachelor(), 1, 4);
        status_list::revoke_many(&i, a, vector[0, 1, 2, 3], 0);
        vc_anchor::revoke_root(&root, t::hash(1), 0);
        let (_, _, rv, _, _, _) = status_list::get_list_meta(a);
        assert!(rv == 4, 0);
        assert!(event::was_event_emitted(&status_list::status_range_revoked_event(
            a, 0, 4, 0, 0, t::root_addr(), t::t0())), 1);
        let (_, _, _, _, _, _, revoked, _, _, _) = vc_anchor::get_root(t::hash(1));
        assert!(revoked, 2);
    }

    #[test]
    fun revoke_root_does_not_free_indices_next_batch_continues_after_it() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        vc_anchor::revoke_root(&root, t::hash(1), 0);
        t::anchor(&i, t::bachelor(), 2);
        let (_, _, _, s2, c2, _, _, _, _, _) = vc_anchor::get_root(t::hash(2));
        assert!(s2 == 3 && c2 == 1, 0);
        let (_, r0, _) = status_list::get_status(t::issuer1_addr(), 0);
        let (_, r3, _) = status_list::get_status(t::issuer1_addr(), 3);
        assert!(r0 && !r3, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_START_MISMATCH, location = status_list)]
    fun reanchoring_a_revoked_batchs_indices_aborts_3033() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        vc_anchor::revoke_root(&root, t::hash(1), 0);
        vc_anchor::anchor_batch(&i, t::hash(2), t::bachelor(), 0, 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun admin_cannot_revoke_root() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        let a = t::admin(&root, t::admin1_addr());
        vc_anchor::revoke_root(&a, t::hash(1), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun revoke_root_rejects_issuer_even_for_own_root() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        vc_anchor::revoke_root(&i, t::hash(1), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun revoke_root_rejects_ordinary_user() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        let u = t::user(t::random1_addr());
        vc_anchor::revoke_root(&u, t::hash(1), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun revoke_root_rejects_suspended_admin() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        let a = t::admin(&root, t::admin1_addr());
        authority::suspend_admin(&root, t::admin1_addr(), 1);
        vc_anchor::revoke_root(&a, t::hash(1), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_NOT_ROOT_ADMIN, location = authority)]
    fun revoke_root_checks_root_before_existence() {
        let _root = t::setup();
        let u = t::user(t::random1_addr());
        vc_anchor::revoke_root(&u, t::hash(99), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_NOT_FOUND, location = vc_anchor)]
    fun revoke_root_rejects_unknown_root() {
        let root = t::setup();
        vc_anchor::revoke_root(&root, t::hash(99), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ROOT_ALREADY_REVOKED, location = vc_anchor)]
    fun revoke_root_twice_aborts() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        vc_anchor::revoke_root(&root, t::hash(1), 0);
        vc_anchor::revoke_root(&root, t::hash(1), 0);
    }
}
