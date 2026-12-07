// Dac ta vnu::verifier_view + status_list::get_lists.
// Truong cua IssuerSnapshot/BatchSnapshot la rieng cua module, nen test so khop theo
// BCS: ghep tung truong (lay tu cac view CU, nguon doc lap) theo DUNG thu tu khai
// bao roi so voi bcs(snapshot). Cach nay cung khoa luon thu tu truong ma client giai ma.
#[test_only]
module vnu::verifier_view_test {
    use std::bcs;
    use std::vector;
    use vnu::authority;
    use vnu::did_registry;
    use vnu::errors;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::trust_window;
    use vnu::vc_anchor;
    use vnu::verifier_view;
    use vnu::test_utils as t;

    const LIST_BYTES: u64 = 16384;

    fun root_signer(): signer { t::signer_of(t::root_addr()) }

    fun zeros(): vector<u8> { let v = vector[]; let k = 0; while (k < LIST_BYTES) { vector::push_back(&mut v, 0); k = k + 1; }; v }

    /// 16384 byte 0, rieng byte 0 = b0.
    fun first_byte(b0: u8): vector<u8> {
        let v = zeros();
        *vector::borrow_mut(&mut v, 0) = b0;
        v
    }

    fun cat(parts: vector<vector<u8>>): vector<u8> {
        let out = vector[];
        let n = vector::length(&parts);
        let k = 0;
        while (k < n) { vector::append(&mut out, *vector::borrow(&parts, k)); k = k + 1; };
        out
    }

    /// bcs(IssuerSnapshot) dung tu cac view cu.
    fun expected_issuer(a: address): vector<u8> {
        let has_role = authority::has_issuer_role(a);
        let (by, mask, cid, hash, exp, st) = if (has_role) authority::get_info(a)
            else (@0x0, 0, vector[], vector[], 0, 0u8);
        cat(vector[
            bcs::to_bytes(&did_registry::has_active_did(a)),
            bcs::to_bytes(&has_role),
            bcs::to_bytes(&authority::is_active_issuer(a)),
            bcs::to_bytes(&by),
            bcs::to_bytes(&mask),
            bcs::to_bytes(&exp),
            bcs::to_bytes(&st),
            bcs::to_bytes(&cid),
            bcs::to_bytes(&hash),
            bcs::to_bytes(&status_list::get_status_list(a, 2)),
            bcs::to_bytes(&status_list::get_status_list(a, 0)),
            bcs::to_bytes(&status_list::get_status_list(a, 1)),
        ])
    }

    /// bcs(BatchSnapshot) dung tu cac view cu.
    fun expected_batch(root: vector<u8>): vector<u8> {
        let (found, issuer, vc_type, count, at, revoked, revoked_at) = vc_anchor::get_root(root);
        let (held, hby, hat, hrc) = root_hold::is_root_suspended(root);
        cat(vector[
            bcs::to_bytes(&found),
            bcs::to_bytes(&issuer),
            bcs::to_bytes(&vc_type),
            bcs::to_bytes(&count),
            bcs::to_bytes(&at),
            bcs::to_bytes(&revoked),
            bcs::to_bytes(&revoked_at),
            bcs::to_bytes(&vc_anchor::get_root_indices(root)),
            bcs::to_bytes(&held),
            bcs::to_bytes(&hby),
            bcs::to_bytes(&hat),
            bcs::to_bytes(&hrc),
        ])
    }

    fun issuer_snap(a: address): vector<u8> { bcs::to_bytes(&verifier_view::get_issuer_snapshot(a)) }
    fun batch_snap(r: vector<u8>): vector<u8> { bcs::to_bytes(&verifier_view::get_batch_snapshot(r)) }

    /// Issuer1 (bachelor, het han T0 + 5000) da neo hash(1) = chi so 0..2.
    fun world(): (signer, signer) {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 5000);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1, 2]);
        (root, i)
    }

    // ===================== status_list::get_lists =====================

    #[test]
    fun get_lists_equals_get_status_list_per_purpose() {
        let (root, i) = world();
        status_list::revoke(&i, t::issuer1_addr(), vector[1], b"x");
        status_list::suspend(&i, t::issuer1_addr(), vector[2], b"x");
        let _ = root;
        let (used, rev, sus) = status_list::get_lists(t::issuer1_addr());
        assert!(used == status_list::get_status_list(t::issuer1_addr(), 2), 0);
        assert!(rev == status_list::get_status_list(t::issuer1_addr(), 0), 1);
        assert!(sus == status_list::get_status_list(t::issuer1_addr(), 1), 2);
        // Gia tri tuyet doi (bit BSL: chi so 0 = 0x80, 1 = 0x40, 2 = 0x20) de khong bi hoan vi.
        assert!(used == first_byte(0xE0), 3);
        assert!(rev == first_byte(0x40), 4);
        assert!(sus == first_byte(0x20), 5);
    }

    #[test]
    fun get_lists_for_issuer_without_list_is_three_zero_lists() {
        let _root = t::setup_all();
        let (u, r, s) = status_list::get_lists(t::issuer1_addr());
        assert!(vector::length(&u) == LIST_BYTES && u == zeros(), 0);
        assert!(vector::length(&r) == LIST_BYTES && r == zeros(), 1);
        assert!(vector::length(&s) == LIST_BYTES && s == zeros(), 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_PURPOSE, location = vnu::status_list)]
    fun get_status_list_purpose_3_still_aborts_3023() {
        let (_r, _i) = world();
        status_list::get_status_list(t::issuer1_addr(), 3);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_PURPOSE, location = vnu::status_list)]
    fun get_status_list_invalid_purpose_aborts_even_for_issuer_without_list() {
        let _root = t::setup_all();
        status_list::get_status_list(t::random1_addr(), 9);
    }

    // ===================== get_issuer_snapshot =====================

    #[test]
    fun active_issuer_snapshot_matches_old_views_and_absolute_values() {
        let (_r, _i) = world();
        let a = t::issuer1_addr();
        assert!(issuer_snap(a) == expected_issuer(a), 0);
        // Gia tri tuyet doi doc lap voi view cu.
        let want = cat(vector[
            bcs::to_bytes(&true), bcs::to_bytes(&true), bcs::to_bytes(&true),
            bcs::to_bytes(&t::root_addr()), bcs::to_bytes(&t::bachelor()), bcs::to_bytes(&(t::t0() + 5000)),
            bcs::to_bytes(&1u8), bcs::to_bytes(&vector<u8>[]), bcs::to_bytes(&vector<u8>[]),
            bcs::to_bytes(&first_byte(0xE0)), bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()),
        ]);
        assert!(issuer_snap(a) == want, 1);
    }

    #[test]
    fun snapshot_tracks_revoked_and_suspended_bits() {
        let (_r, i) = world();
        let a = t::issuer1_addr();
        status_list::revoke(&i, a, vector[0], b"x");
        status_list::suspend(&i, a, vector[2], b"x");
        assert!(issuer_snap(a) == expected_issuer(a), 0);
        let want = cat(vector[
            bcs::to_bytes(&true), bcs::to_bytes(&true), bcs::to_bytes(&true),
            bcs::to_bytes(&t::root_addr()), bcs::to_bytes(&t::bachelor()), bcs::to_bytes(&(t::t0() + 5000)),
            bcs::to_bytes(&1u8), bcs::to_bytes(&vector<u8>[]), bcs::to_bytes(&vector<u8>[]),
            bcs::to_bytes(&first_byte(0xE0)), bcs::to_bytes(&first_byte(0x80)), bcs::to_bytes(&first_byte(0x20)),
        ]);
        assert!(issuer_snap(a) == want, 1);
    }

    #[test]
    fun suspended_issuer_snapshot_status_3_not_active_role_exists() {
        let (root, _i) = world();
        authority::suspend_issuer(&root, t::issuer1_addr(), b"x");
        let a = t::issuer1_addr();
        assert!(issuer_snap(a) == expected_issuer(a), 0);
        let (_, _, _, _, _, st) = authority::get_info(a);
        assert!(st == 3, 1);
        assert!(!authority::is_active_issuer(a), 2);
    }

    #[test]
    fun revoked_issuer_snapshot_status_2_keeps_role_record() {
        let (root, _i) = world();
        authority::revoke_issuer(&root, t::issuer1_addr(), b"x");
        let a = t::issuer1_addr();
        assert!(issuer_snap(a) == expected_issuer(a), 0);
        // Khac voi "khong co vai tro": role_exists = true, status = 2.
        assert!(issuer_snap(a) != issuer_snap(t::random1_addr()), 1);
        let (_, _, _, _, _, st) = authority::get_info(a);
        assert!(st == 2, 2);
    }

    #[test]
    fun expired_issuer_snapshot_active_false_status_still_1() {
        let (_r, _i) = world();
        t::advance(5001);
        let a = t::issuer1_addr();
        assert!(!authority::is_active_issuer(a), 0);
        assert!(issuer_snap(a) == expected_issuer(a), 1);
        let (_, _, _, _, _, st) = authority::get_info(a);
        assert!(st == 1, 2);
    }

    #[test]
    fun sub_issuer_snapshot_carries_parent_and_delegation_evidence() {
        let root = t::setup_all();
        let p = t::delegator(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 5000);
        t::sub_issuer(&p, t::issuer2_addr(), t::bachelor(), t::t0() + 4000);
        let s = t::issuer2_addr();
        assert!(issuer_snap(s) == expected_issuer(s), 0);
        let want = cat(vector[
            bcs::to_bytes(&true), bcs::to_bytes(&true), bcs::to_bytes(&true),
            bcs::to_bytes(&t::issuer1_addr()), bcs::to_bytes(&t::bachelor()), bcs::to_bytes(&(t::t0() + 4000)),
            bcs::to_bytes(&1u8), bcs::to_bytes(&t::cid()), bcs::to_bytes(&t::hash(8)),
            bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()),
        ]);
        assert!(issuer_snap(s) == want, 1);
    }

    #[test]
    fun issuer_with_suspended_did_snapshot_did_active_false() {
        let (root, _i) = world();
        authority::admin_suspend_did(&root, t::issuer1_addr(), b"x");
        let a = t::issuer1_addr();
        assert!(!did_registry::has_active_did(a), 0);
        assert!(issuer_snap(a) == expected_issuer(a), 1);
    }

    #[test]
    fun issuer_who_is_also_admin_snapshot_uses_issuer_record() {
        let root = t::setup_all();
        t::issuer(&root, t::issuer1_addr(), t::bachelor() | t::master(), t::t0() + 5000);
        authority::revoke_issuer(&root, t::issuer1_addr(), b"x");
        authority::grant_admin(&root, t::issuer1_addr());
        // get_info uu tien ban admin con song (status 1); snapshot phai luon la ban issuer (status 2).
        let a = t::issuer1_addr();
        let (_, _, _, _, _, info_status) = authority::get_info(a);
        assert!(info_status == 1, 10);
        let want = cat(vector[
            bcs::to_bytes(&true), bcs::to_bytes(&true), bcs::to_bytes(&false),
            bcs::to_bytes(&t::root_addr()), bcs::to_bytes(&(t::bachelor() | t::master())),
            bcs::to_bytes(&(t::t0() + 5000)),
            bcs::to_bytes(&2u8), bcs::to_bytes(&vector<u8>[]), bcs::to_bytes(&vector<u8>[]),
            bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()),
        ]);
        assert!(issuer_snap(a) == want, 0);
    }

    #[test]
    fun address_without_role_snapshot_defaults_and_does_not_abort() {
        let _root = t::setup_all();
        let a = t::random1_addr();
        let want = cat(vector[
            bcs::to_bytes(&false), bcs::to_bytes(&false), bcs::to_bytes(&false),
            bcs::to_bytes(&@0x0), bcs::to_bytes(&0u64), bcs::to_bytes(&0u64),
            bcs::to_bytes(&0u8), bcs::to_bytes(&vector<u8>[]), bcs::to_bytes(&vector<u8>[]),
            bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()),
        ]);
        assert!(issuer_snap(a) == want, 0);
        assert!(issuer_snap(a) == expected_issuer(a), 1);
    }

    #[test]
    fun admin_only_address_has_role_exists_false() {
        let root = t::setup_all();
        t::admin(&root, t::admin1_addr());
        let a = t::admin1_addr();
        assert!(!authority::has_issuer_role(a), 0);
        // DID active nhung khong co ban ghi issuer: role_exists = false, khong lay nham ban admin.
        let want = cat(vector[
            bcs::to_bytes(&true), bcs::to_bytes(&false), bcs::to_bytes(&false),
            bcs::to_bytes(&@0x0), bcs::to_bytes(&0u64), bcs::to_bytes(&0u64),
            bcs::to_bytes(&0u8), bcs::to_bytes(&vector<u8>[]), bcs::to_bytes(&vector<u8>[]),
            bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()), bcs::to_bytes(&zeros()),
        ]);
        assert!(issuer_snap(a) == want, 1);
    }

    // ===================== get_batch_snapshot =====================

    #[test]
    fun batch_snapshot_matches_old_views_and_absolute_values() {
        let (_r, _i) = world();
        let r = t::hash(1);
        assert!(batch_snap(r) == expected_batch(r), 0);
        let want = cat(vector[
            bcs::to_bytes(&true), bcs::to_bytes(&t::issuer1_addr()), bcs::to_bytes(&t::bachelor()),
            bcs::to_bytes(&3u64), bcs::to_bytes(&t::t0()), bcs::to_bytes(&false), bcs::to_bytes(&0u64),
            bcs::to_bytes(&vector<u64>[0, 1, 2]),
            bcs::to_bytes(&false), bcs::to_bytes(&@0x0), bcs::to_bytes(&0u64), bcs::to_bytes(&0u8),
        ]);
        assert!(batch_snap(r) == want, 1);
    }

    #[test]
    fun unanchored_root_snapshot_is_default_with_empty_indices() {
        let (_r, _i) = world();
        let r = t::hash(77);
        let want = cat(vector[
            bcs::to_bytes(&false), bcs::to_bytes(&@0x0), bcs::to_bytes(&0u64),
            bcs::to_bytes(&0u64), bcs::to_bytes(&0u64), bcs::to_bytes(&false), bcs::to_bytes(&0u64),
            bcs::to_bytes(&vector<u64>[]),
            bcs::to_bytes(&false), bcs::to_bytes(&@0x0), bcs::to_bytes(&0u64), bcs::to_bytes(&0u8),
        ]);
        assert!(batch_snap(r) == want, 0);
        assert!(batch_snap(r) == expected_batch(r), 1);
    }

    #[test]
    fun revoked_root_snapshot_shows_revoked_and_time() {
        let (root, _i) = world();
        t::advance(9);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"x");
        let r = t::hash(1);
        assert!(batch_snap(r) == expected_batch(r), 0);
        let want = cat(vector[
            bcs::to_bytes(&true), bcs::to_bytes(&t::issuer1_addr()), bcs::to_bytes(&t::bachelor()),
            bcs::to_bytes(&3u64), bcs::to_bytes(&t::t0()), bcs::to_bytes(&true), bcs::to_bytes(&(t::t0() + 9)),
            bcs::to_bytes(&vector<u64>[0, 1, 2]),
            bcs::to_bytes(&false), bcs::to_bytes(&@0x0), bcs::to_bytes(&0u64), bcs::to_bytes(&0u8),
        ]);
        assert!(batch_snap(r) == want, 1);
    }

    #[test]
    fun held_root_snapshot_reflects_root_hold_and_reinstate_clears_it() {
        let (root, _i) = world();
        let admin = t::admin(&root, t::admin1_addr());
        let r = t::hash(1);
        let before = batch_snap(r);
        t::advance(4);
        root_hold::suspend_root(&admin, r, 4);
        assert!(batch_snap(r) == expected_batch(r), 0);
        let want = cat(vector[
            bcs::to_bytes(&true), bcs::to_bytes(&t::issuer1_addr()), bcs::to_bytes(&t::bachelor()),
            bcs::to_bytes(&3u64), bcs::to_bytes(&t::t0()), bcs::to_bytes(&false), bcs::to_bytes(&0u64),
            bcs::to_bytes(&vector<u64>[0, 1, 2]),
            bcs::to_bytes(&true), bcs::to_bytes(&t::admin1_addr()), bcs::to_bytes(&(t::t0() + 4)), bcs::to_bytes(&4u8),
        ]);
        assert!(batch_snap(r) == want, 1);
        root_hold::reinstate_root(&root_signer(), r);
        assert!(batch_snap(r) == before, 2);
    }

    #[test]
    fun hold_on_one_root_does_not_leak_into_another_snapshot() {
        let (root, i) = world();
        t::anchor(&i, t::bachelor(), 2, 5);
        root_hold::suspend_root(&root, t::hash(1), 1);
        assert!(batch_snap(t::hash(2)) == expected_batch(t::hash(2)), 0);
        let (held, _, _, _) = root_hold::is_root_suspended(t::hash(2));
        assert!(!held, 1);
    }

    // ===================== get_verify_bundle =====================

    const NO_WIN: u64 = 18446744073709551615;

    fun bundle(issuer: address, holder: address, root: vector<u8>): vector<u8> {
        bcs::to_bytes(&verifier_view::get_verify_bundle(issuer, holder, root))
    }

    /// bcs(VerifyBundle) dung tu cac view le (nguon doc lap), dung thu tu khai bao.
    fun expected_bundle(issuer: address, holder: address, root: vector<u8>): vector<u8> {
        let (found, _bi, _ty, _c, at, _r, _ra) = vc_anchor::get_root(root);
        let (valid, idx) = if (found) trust_window::issuer_valid_at(issuer, at) else (true, NO_WIN);
        cat(vector[
            expected_issuer(issuer),
            expected_batch(root),
            bcs::to_bytes(&did_registry::has_active_did(holder)),
            bcs::to_bytes(&valid),
            bcs::to_bytes(&idx),
            bcs::to_bytes(&trust_window::get_successor(issuer)),
        ])
    }

    /// Gia tri tuyet doi: ghep issuer/batch snapshot + 3 truong cuoi viet tay.
    fun abs_bundle(issuer: address, root: vector<u8>, holder_active: bool, valid: bool, idx: u64, succ: address): vector<u8> {
        cat(vector[
            issuer_snap(issuer), batch_snap(root),
            bcs::to_bytes(&holder_active), bcs::to_bytes(&valid), bcs::to_bytes(&idx), bcs::to_bytes(&succ),
        ])
    }

    #[test]
    fun bundle_matches_individual_views_no_window() {
        let (_r, _i) = world();
        t::user(t::holder1_addr());
        let a = t::issuer1_addr();
        let h = t::holder1_addr();
        assert!(bundle(a, h, t::hash(1)) == expected_bundle(a, h, t::hash(1)), 0);
        assert!(bundle(a, h, t::hash(1)) == abs_bundle(a, t::hash(1), true, true, NO_WIN, @0x0), 1);
    }

    #[test]
    fun bundle_unanchored_root_is_true_and_max_even_with_window_from_zero() {
        let (root, _i) = world();
        let admin = t::admin(&root, t::admin1_addr());
        // Cua so mo tu 0: moi moc deu roi vao cua so.
        trust_window::add_window(&admin, t::issuer1_addr(), 0, 0, 1);
        let (v, idx) = trust_window::issuer_valid_at(t::issuer1_addr(), t::t0());
        assert!(!v && idx == 0, 0);
        let a = t::issuer1_addr();
        let h = t::holder1_addr();
        let r = t::hash(99);
        assert!(bundle(a, h, r) == expected_bundle(a, h, r), 1);
        assert!(bundle(a, h, r) == abs_bundle(a, r, false, true, NO_WIN, @0x0), 2);
    }

    #[test]
    fun bundle_anchor_inside_window_is_false_with_index() {
        let (root, _i) = world();
        let admin = t::admin(&root, t::admin1_addr());
        let a = t::issuer1_addr();
        // Cua so 0 dong truoc moc neo (khong khop), cua so 1 mo bao trum moc neo.
        trust_window::add_window(&admin, a, t::t0() - 100, t::t0() - 50, 1);
        trust_window::add_window(&admin, a, t::t0() - 10, 0, 1);
        let h = t::holder1_addr();
        assert!(bundle(a, h, t::hash(1)) == expected_bundle(a, h, t::hash(1)), 0);
        assert!(bundle(a, h, t::hash(1)) == abs_bundle(a, t::hash(1), false, false, 1, @0x0), 1);
    }

    #[test]
    fun bundle_anchor_outside_or_before_closed_window_is_true() {
        let (root, _i) = world();
        let admin = t::admin(&root, t::admin1_addr());
        let a = t::issuer1_addr();
        let h = t::holder1_addr();
        // Cua so da dong truoc moc neo.
        trust_window::add_window(&admin, a, t::t0() - 100, t::t0() - 50, 1);
        assert!(bundle(a, h, t::hash(1)) == abs_bundle(a, t::hash(1), false, true, NO_WIN, @0x0), 0);
        // Cua so mo SAU moc neo (to-cuoi tuyen: from > anchored_at).
        t::advance(1000);
        trust_window::add_window(&admin, a, t::t0() + 500, 0, 1);
        assert!(bundle(a, h, t::hash(1)) == abs_bundle(a, t::hash(1), false, true, NO_WIN, @0x0), 1);
        assert!(bundle(a, h, t::hash(1)) == expected_bundle(a, h, t::hash(1)), 2);
        // Dong cua so 1 truoc moc neo khong ap dung; cua so [from,to) loai tru to: moc neo = to -> hop le.
        trust_window::add_window(&admin, a, t::t0() - 30, t::t0(), 1);
        assert!(bundle(a, h, t::hash(1)) == abs_bundle(a, t::hash(1), false, true, NO_WIN, @0x0), 3);
    }

    #[test]
    fun bundle_without_trust_window_module_defaults_true_and_zero_address() {
        let root = t::setup(); // khong setup_all: root_hold/trust_window chua init
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 5000);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1, 2]);
        let a = t::issuer1_addr();
        // root_hold cung chua init nen chi so sanh phan trust_window va did.
        let b = verifier_view::get_verify_bundle(a, t::holder1_addr(), t::hash(1));
        let got = bcs::to_bytes(&b);
        assert!(got == abs_bundle(a, t::hash(1), false, true, NO_WIN, @0x0), 0);
    }

    #[test]
    fun bundle_uses_issuer_parameter_not_batch_issuer() {
        let (root, i1) = world();
        let _i2 = t::issuer(&root, t::issuer2_addr(), t::master(), 0);
        let admin = t::admin(&root, t::admin1_addr());
        let b2 = t::issuer2_addr();
        // Cua so + ke nhiem chi o issuer2; lo hash(1) do issuer1 neo.
        trust_window::add_window(&admin, b2, t::t0() - 10, 0, 1);
        t::issuer(&root, t::issuer3_addr(), t::bachelor(), 0);
        trust_window::link_successor(&admin, b2, t::issuer3_addr());
        let _ = i1;
        let h = t::holder1_addr();
        let got = bundle(b2, h, t::hash(1));
        assert!(got == expected_bundle(b2, h, t::hash(1)), 0);
        assert!(got == abs_bundle(b2, t::hash(1), false, false, 0, t::issuer3_addr()), 1);
        // issuer-snapshot la cua tham so (issuer2), batch.issuer van la issuer1.
        assert!(issuer_snap(b2) != issuer_snap(t::issuer1_addr()), 2);
        let (_f, bi, _a, _b, _c, _d, _e) = vc_anchor::get_root(t::hash(1));
        assert!(bi == t::issuer1_addr(), 3);
        // Goi bang issuer1 khong thay cua so cua issuer2.
        assert!(bundle(t::issuer1_addr(), h, t::hash(1)) == abs_bundle(t::issuer1_addr(), t::hash(1), false, true, NO_WIN, @0x0), 4);
    }

    #[test]
    fun bundle_holder_and_issuer_have_independent_did_state() {
        let (root, _i) = world();
        t::user(t::holder1_addr());
        let a = t::issuer1_addr();
        let h = t::holder1_addr();
        // Holder bi thu hoi, issuer con active.
        authority::admin_revoke_did(&root, h, b"x");
        assert!(bundle(a, h, t::hash(1)) == expected_bundle(a, h, t::hash(1)), 0);
        assert!(bundle(a, h, t::hash(1)) == abs_bundle(a, t::hash(1), false, true, NO_WIN, @0x0), 1);
        assert!(bundle(a, a, t::hash(1)) == abs_bundle(a, t::hash(1), true, true, NO_WIN, @0x0), 2);
        // Doi nguoc: tam ngung DID issuer, holder 2 active.
        t::user(t::holder2_addr());
        authority::admin_suspend_did(&root, a, b"x");
        let h2 = t::holder2_addr();
        assert!(bundle(a, h2, t::hash(1)) == expected_bundle(a, h2, t::hash(1)), 3);
        assert!(bundle(a, h2, t::hash(1)) == abs_bundle(a, t::hash(1), true, true, NO_WIN, @0x0), 4);
        assert!(bundle(a, h, t::hash(1)) == abs_bundle(a, t::hash(1), false, true, NO_WIN, @0x0), 5);
    }

    #[test]
    fun bundle_reports_successor_of_issuer_param_only() {
        let (root, _i) = world();
        let admin = t::admin(&root, t::admin1_addr());
        t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        trust_window::link_successor(&admin, t::issuer1_addr(), t::issuer2_addr());
        let h = t::holder1_addr();
        let a = t::issuer1_addr();
        assert!(bundle(a, h, t::hash(1)) == expected_bundle(a, h, t::hash(1)), 0);
        assert!(bundle(a, h, t::hash(1)) == abs_bundle(a, t::hash(1), false, true, NO_WIN, t::issuer2_addr()), 1);
        // Holder khong co successor; issuer2 cung khong (chi tro mot chieu).
        assert!(bundle(t::issuer2_addr(), h, t::hash(1)) == abs_bundle(t::issuer2_addr(), t::hash(1), false, true, NO_WIN, @0x0), 2);
    }

    #[test]
    fun bundle_unknown_addresses_do_not_abort() {
        let _root = t::setup_all();
        let r = t::hash(77);
        let a = t::random1_addr();
        let h = @0xdeadbeef;
        assert!(bundle(a, h, r) == expected_bundle(a, h, r), 0);
        assert!(bundle(a, h, r) == abs_bundle(a, r, false, true, NO_WIN, @0x0), 1);
        // Goc rong / dai khong dung dang cung khong abort.
        assert!(bundle(@0x0, @0x0, vector[]) == expected_bundle(@0x0, @0x0, vector[]), 2);
    }
}
