// Ca DO truoc khi sua (145.10): cac quyet dinh o .run/145/p1-ra-soat-hop-dong.md.
// Ma loi moi: 1032-1034 DA DUNG trong errors.move (window_not_found, window_not_open,
// window_issuer_no_role), so trong ke tiep la 1036 (1035 = successor_invalid). Dung hang so duoi day;
// doi mot cho neu Supervisor chon so khac.
#[test_only]
module vnu::p1_review_test {
    use std::bcs;
    use std::vector;
    use aptos_framework::event;
    use vnu::authority;
    use vnu::did_registry;
    use vnu::errors;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::trust_window;
    use vnu::verifier_view;
    use vnu::test_utils as t;

    const E_WINDOW_ADMIN_LIMIT: u64 = 1036;
    const E_SUCCESSOR_OLD_NO_ROLE: u64 = 1037;
    const E_SUCCESSOR_EXISTS: u64 = 1038;

    fun world(): (signer, signer) {
        let root = t::setup_all();
        let admin = t::admin(&root, t::admin1_addr());
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::issuer(&root, t::issuer3_addr(), t::bachelor(), 0);
        t::advance(1000);
        (root, admin)
    }

    /// roster_version = 8 byte little-endian o vi tri 64..72 cua bcs(Overview) (root, pending_root, roster_version, ...).
    fun rv(): u64 {
        let b = bcs::to_bytes(&verifier_view::get_overview());
        let v = 0u64;
        let k = 8;
        while (k > 0) { k = k - 1; v = v * 256 + (*vector::borrow(&b, 64 + k) as u64); };
        v
    }

    // ===================== V1: admin toi da 2 cua so / don vi =====================

    #[test]
    #[expected_failure(abort_code = 1036, location = vnu::trust_window)]
    fun v1_admin_third_window_for_same_issuer_aborts() {
        let (_root, admin) = world();
        trust_window::add_window(&admin, t::issuer1_addr(), 0, t::now() + 10, 1);
        trust_window::add_window(&admin, t::issuer1_addr(), 0, t::now() + 20, 1);
        trust_window::add_window(&admin, t::issuer1_addr(), 0, t::now() + 30, 1);
    }

    #[test]
    fun v1_admin_limit_is_per_issuer_and_root_fills_up_to_8_after_admin_made_2() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&admin, a, 0, t::now() + 10, 1);
        trust_window::add_window(&admin, a, 0, t::now() + 20, 1);
        // Don vi khac: admin van tao duoc.
        trust_window::add_window(&admin, t::issuer2_addr(), 0, 0, 1);
        let k = 0;
        while (k < 6) {
            trust_window::add_window(&root, a, t::t0() + k * 10, t::t0() + k * 10 + 5, 1);
            k = k + 1;
        };
        assert!(vector::length(&trust_window::get_windows(a)) == 8, 0);
    }

    /// 145.13: cua so cua ROOT khong tinh vao han muc 2 cua admin (dot bien TW-add-admin-limit-count).
    /// Root tao 1 cua so truoc; admin van tao du 2, cai thu 3 moi bi 1036.
    #[test]
    fun v1_root_made_window_does_not_count_against_admin_limit() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0(), t::t0() + 5, 1);
        trust_window::add_window(&admin, a, 0, t::now() + 10, 1);
        trust_window::add_window(&admin, a, 0, t::now() + 20, 1);
        assert!(vector::length(&trust_window::get_windows(a)) == 3, 0);
    }

    #[test]
    #[expected_failure(abort_code = 1036, location = vnu::trust_window)]
    fun v1_admin_third_window_after_root_window_still_aborts() {
        let (root, admin) = world();
        let a = t::issuer1_addr();
        trust_window::add_window(&root, a, t::t0(), t::t0() + 5, 1);
        trust_window::add_window(&admin, a, 0, t::now() + 10, 1);
        trust_window::add_window(&admin, a, 0, t::now() + 20, 1);
        trust_window::add_window(&admin, a, 0, t::now() + 30, 1);
    }

    // ===================== V2: roster_version =====================

    #[test]
    fun v2_propose_root_bumps_roster_version() {
        let root = t::setup_all();
        let before = rv();
        authority::propose_root(&root, t::random1_addr());
        assert!(rv() > before, 0);
    }

    #[test]
    fun v2_accept_root_bumps_roster_version() {
        let root = t::setup_all();
        authority::propose_root(&root, t::random1_addr());
        let before = rv();
        authority::accept_root(&t::account(t::random1_addr()));
        assert!(rv() > before, 0);
    }

    #[test]
    fun v2_cancel_root_transfer_bumps_roster_version() {
        let root = t::setup_all();
        authority::propose_root(&root, t::random1_addr());
        let before = rv();
        authority::cancel_root_transfer(&root);
        assert!(rv() > before, 0);
    }

    #[test]
    fun v2_update_did_document_bumps_roster_version() {
        let _root = t::setup_all();
        let h = t::user(t::holder1_addr());
        let before = rv();
        did_registry::update_did_document(&h, t::cid_v2(), t::hash(2), 1);
        assert!(rv() > before, 0);
    }

    #[test]
    fun v2_add_window_bumps_roster_version() {
        let (_root, admin) = world();
        let before = rv();
        trust_window::add_window(&admin, t::issuer1_addr(), 0, 0, 1);
        assert!(rv() > before, 0);
    }

    #[test]
    fun v2_close_window_bumps_roster_version() {
        let (root, _admin) = world();
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 100, 0, 1);
        let before = rv();
        trust_window::close_window(&root, t::issuer1_addr(), 0, t::t0() + 200);
        assert!(rv() > before, 0);
    }

    #[test]
    fun v2_link_successor_bumps_roster_version() {
        let (_root, admin) = world();
        let before = rv();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        assert!(rv() > before, 0);
    }

    // ===================== N1: link_successor =====================

    #[test]
    #[expected_failure(abort_code = 1037, location = vnu::trust_window)]
    fun n1_link_successor_old_without_issuer_role_aborts() {
        let (_root, admin) = world();
        t::user(t::random1_addr());
        trust_window::link_successor(&admin, t::random1_addr(), t::issuer1_addr());
    }

    #[test]
    #[expected_failure(abort_code = 1038, location = vnu::trust_window)]
    fun n1_admin_cannot_overwrite_existing_successor() {
        let (_root, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer3_addr());
    }

    #[test]
    fun n1_root_can_overwrite_existing_successor() {
        let (root, admin) = world();
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        trust_window::link_successor(&root, t::issuer1_addr(), t::issuer3_addr());
        assert!(trust_window::get_successor(t::issuer1_addr()) == t::issuer3_addr(), 0);
    }

    // ===================== N2: bit_slices dai can byte (khong phai do) =====================

    fun bits_by_get_status(issuer: address, start: u64, count: u64, purpose: u8): vector<u8> {
        let out = vector[];
        let k = 0;
        while (k < (count + 7) / 8) { vector::push_back(&mut out, 0u8); k = k + 1; };
        let j = 0;
        while (j < count) {
            let (_, r, s) = status_list::get_status(issuer, start + j);
            if (if (purpose == 0) r else s) {
                let b = vector::borrow_mut(&mut out, j / 8);
                *b = *b | ((128u64 >> ((j % 8) as u8)) as u8);
            };
            j = j + 1;
        };
        out
    }

    /// Thu hoi chi so [start + k] voi k % 3 == 0, tam ngung k % 3 != 0 && k % 5 == 0.
    fun mark(i: &signer, a: address, start: u64, count: u64) {
        let rev = vector[];
        let sus = vector[];
        let k = 0;
        while (k < count) {
            if (k % 3 == 0) vector::push_back(&mut rev, start + k)
            else if (k % 5 == 0) vector::push_back(&mut sus, start + k);
            k = k + 1;
        };
        if (!vector::is_empty(&sus)) status_list::suspend_many(i, a, sus, 0);
        if (!vector::is_empty(&rev)) status_list::revoke_many(i, a, rev, 0);
    }

    fun check_slice(root: vector<u8>, a: address, start: u64, count: u64) {
        let batches = verifier_view::get_batch_status(vector[root]);
        let want_r = bits_by_get_status(a, start, count, 0);
        let want_s = bits_by_get_status(a, start, count, 1);
        // BatchStatus: ... ++ bv(revoked_bits) ++ bv(suspended_bits) o cuoi bcs.
        let got = bcs::to_bytes(vector::borrow(&batches, 0));
        let tail = vector[];
        vector::append(&mut tail, bcs::to_bytes(&want_r));
        vector::append(&mut tail, bcs::to_bytes(&want_s));
        let n = vector::length(&got);
        let m = vector::length(&tail);
        let j = 0;
        while (j < m) { assert!(*vector::borrow(&got, n - m + j) == *vector::borrow(&tail, j), 900 + j); j = j + 1; };
    }

    #[test]
    fun n2_slice_start_1024_count_1024_matches_per_bit_reads() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        status_list::allocate_for_test(t::issuer1_addr(), 0, 1024);
        t::anchor_n(&i, t::bachelor(), 1, 1024);
        mark(&i, t::issuer1_addr(), 1024, 1024);
        check_slice(t::hash(1), t::issuer1_addr(), 1024, 1024);
    }

    #[test]
    fun n2_slice_start_0_count_8_matches_per_bit_reads() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 8);
        mark(&i, t::issuer1_addr(), 0, 8);
        check_slice(t::hash(1), t::issuer1_addr(), 0, 8);
    }

    #[test]
    fun n2_slice_start_8_count_17_matches_per_bit_reads() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 8);
        t::anchor_n(&i, t::bachelor(), 2, 17);
        mark(&i, t::issuer1_addr(), 8, 17);
        check_slice(t::hash(2), t::issuer1_addr(), 8, 17);
    }

    // 145.13: start KHONG chia het cho 8 (dot bien SL-slice-extra-byte / SL-slice-shift): lat dung tung bit.
    #[test]
    fun n2_slice_start_4_count_3_unaligned_span_one_byte() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 4);
        t::anchor_n(&i, t::bachelor(), 2, 3);
        mark(&i, t::issuer1_addr(), 4, 3);
        check_slice(t::hash(2), t::issuer1_addr(), 4, 3);
    }

    #[test]
    fun n2_slice_start_5_count_20_unaligned_matches_per_bit_reads() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 5);
        t::anchor_n(&i, t::bachelor(), 2, 20);
        mark(&i, t::issuer1_addr(), 5, 20);
        check_slice(t::hash(2), t::issuer1_addr(), 5, 20);
    }

    /// Lat KHONG chia het cho 8 ma byte ghep ke tiep nam o KHOI KE (byte 255 -> 256; dot bien SL-slice-extra-byte).
    #[test]
    fun n2_slice_start_2045_count_3_next_byte_in_next_chunk() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 1024);
        t::anchor_n(&i, t::bachelor(), 2, 1021);
        t::anchor_n(&i, t::bachelor(), 3, 3);
        mark(&i, t::issuer1_addr(), 2045, 3);
        check_slice(t::hash(3), t::issuer1_addr(), 2045, 3);
    }

    #[test]
    fun n2_slice_start_2045_count_20_crosses_chunk_unaligned() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 1024);
        t::anchor_n(&i, t::bachelor(), 2, 1021);
        t::anchor_n(&i, t::bachelor(), 3, 20);
        mark(&i, t::issuer1_addr(), 2045, 20);
        check_slice(t::hash(3), t::issuer1_addr(), 2045, 20);
    }

    /// bit_slices cua don vi chua co danh sach: hai lat toan 0, moi lat ceil(count/8) byte (dot bien SL-slice-nolist-len).
    #[test]
    fun n2_bit_slices_for_issuer_without_list_are_zero_and_sized_by_bytes() {
        let _root = t::setup_all();
        let (r, s) = status_list::bit_slices(t::issuer1_addr(), 5, 20);
        assert!(vector::length(&r) == 3 && vector::length(&s) == 3, 0);
        assert!(*vector::borrow(&r, 0) == 0 && *vector::borrow(&r, 1) == 0 && *vector::borrow(&r, 2) == 0, 1);
        assert!(*vector::borrow(&s, 0) == 0 && *vector::borrow(&s, 1) == 0 && *vector::borrow(&s, 2) == 0, 2);
    }

    // ===================== N3: *_many khong ap duoc muc nao -> khong su kien, khong doi version =====================

    fun world3(): signer {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 10);
        i
    }

    fun events(): u64 { vector::length(&event::emitted_events<status_list::StatusChangedEvent>()) }

    fun version(): u64 { let (_, _, _, _, v, _) = status_list::get_list_meta(t::issuer1_addr()); v }

    #[test]
    fun n3_revoke_many_with_nothing_applicable_emits_nothing_and_keeps_version() {
        let i = world3();
        status_list::revoke_one(&i, t::issuer1_addr(), 1, 0);
        let (e0, v0) = (events(), version());
        status_list::revoke_many(&i, t::issuer1_addr(), vector[1, 50], 0);
        assert!(events() == e0, 0);
        assert!(version() == v0, 1);
    }

    #[test]
    fun n3_suspend_many_with_nothing_applicable_emits_nothing_and_keeps_version() {
        let i = world3();
        status_list::suspend_one(&i, t::issuer1_addr(), 1, 0);
        let (e0, v0) = (events(), version());
        status_list::suspend_many(&i, t::issuer1_addr(), vector[1, 50], 0);
        assert!(events() == e0, 0);
        assert!(version() == v0, 1);
    }

    #[test]
    fun n3_reinstate_many_with_nothing_applicable_emits_nothing_and_keeps_version() {
        let _i = world3();
        let root = t::signer_of(t::root_addr());
        let (e0, v0) = (events(), version());
        status_list::reinstate_many(&root, t::issuer1_addr(), vector[3, 50], 0);
        assert!(events() == e0, 0);
        assert!(version() == v0, 1);
    }

    #[test]
    fun n3_many_with_at_least_one_applicable_still_emits_and_bumps_version() {
        let i = world3();
        let (e0, v0) = (events(), version());
        status_list::revoke_many(&i, t::issuer1_addr(), vector[1, 50], 0);
        assert!(events() == e0 + 1 && version() == v0 + 1, 0);
    }

    // ===================== N4: dia chi tung la admin khong lam cap duoi qua uy quyen =====================

    #[test]
    #[expected_failure(abort_code = errors::E_ROLE_CONFLICT, location = vnu::authority)]
    fun n4_delegator_cannot_make_a_former_admin_a_sub_issuer() {
        let root = t::setup_all();
        t::admin(&root, t::admin1_addr());
        authority::revoke_admin(&root, t::admin1_addr(), 0);
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        authority::approve_issuer(&d, t::admin1_addr(), t::bachelor(), t::cid(), t::hash(8), 0);
    }

    #[test]
    fun n4_root_and_admin_can_still_approve_a_former_admin_as_issuer() {
        let root = t::setup_all();
        let admin2 = t::admin(&root, t::admin2_addr());
        t::admin(&root, t::admin1_addr());
        authority::revoke_admin(&root, t::admin1_addr(), 0);
        authority::approve_issuer(&admin2, t::admin1_addr(), t::bachelor(), b"", b"", 0);
        assert!(authority::is_active_issuer(t::admin1_addr()), 0);
    }

    // ===================== N7: root_hold quyen thong nhat voi admin_error =====================

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = vnu::authority)]
    fun n7_suspended_admin_suspend_root_aborts_1010() {
        let root = t::setup_all();
        let a = t::admin(&root, t::admin1_addr());
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        authority::suspend_admin(&root, t::admin1_addr(), 0);
        root_hold::suspend_root(&a, t::hash(1), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = vnu::authority)]
    fun n7_suspended_admin_reinstate_root_aborts_1010() {
        let root = t::setup_all();
        let a = t::admin(&root, t::admin1_addr());
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        root_hold::suspend_root(&root, t::hash(1), 0);
        authority::suspend_admin(&root, t::admin1_addr(), 0);
        root_hold::reinstate_root(&a, t::hash(1));
    }

    // DOI KY VONG (Supervisor chot 145.12): truoc 145.10 la 1002 (E_NOT_ADMIN, root_hold); nay quyen root_hold
    // thong nhat voi admin_error nen nguoi khong phai admin nhan 1010 tu authority.
    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = vnu::authority)]
    fun n7_non_admin_gets_1010_from_authority_on_suspend_root() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor(&i, t::bachelor(), 1);
        root_hold::suspend_root(&i, t::hash(1), 0);
    }
}
