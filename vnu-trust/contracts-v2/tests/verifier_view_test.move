// Dac ta vnu::verifier_view (v3): get_batch_status, get_verify_bundle_multi, get_identity,
// get_recipients, get_roles, get_issuer_dashboard, get_overview.
// Truong cua cac struct tra ve la rieng cua module, nen test so khop theo BCS: ghep tung truong
// theo DUNG thu tu khai bao (gia tri tuyet doi viet tay, hoac tinh tu cac view/duong khac doc lap,
// vi du lat bit tinh TUNG BIT bang get_status) roi so voi bcs(ket qua). Cach nay cung khoa luon
// thu tu truong ma client giai ma.
// Gioi han: get_verify_bundle_multi <= 16 goc; get_batch_status / get_recipients / get_roles <= 64 (4005).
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

    const NO_WINDOW: u64 = 18446744073709551615;

    fun root_signer(): signer { t::signer_of(t::root_addr()) }

    fun cat(parts: vector<vector<u8>>): vector<u8> {
        let out = vector[];
        let n = vector::length(&parts);
        let k = 0;
        while (k < n) { vector::append(&mut out, *vector::borrow(&parts, k)); k = k + 1; };
        out
    }

    fun bv(v: vector<u8>): vector<u8> { bcs::to_bytes(&v) }

    /// bcs cua vector<T> gom cac phan tu da duoc bcs hoa (do dai < 128 nen tien to 1 byte).
    fun vec_of(items: vector<vector<u8>>): vector<u8> {
        let out = vector[(vector::length(&items) as u8)];
        vector::append(&mut out, cat(items));
        out
    }

    /// Lat bit [start, start + count) cua mot danh sach, dung TUNG BIT qua get_status (khong dung
    /// bit_slices): bit j = chi so start + j, MSB-first. purpose 0 = thu hoi, 1 = tam ngung.
    fun bits_by_get_status(issuer: address, start: u64, count: u64, purpose: u8): vector<u8> {
        let out = vector[];
        let n = (count + 7) / 8;
        let k = 0;
        while (k < n) { vector::push_back(&mut out, 0u8); k = k + 1; };
        let j = 0;
        while (j < count) {
            let (_, r, s) = status_list::get_status(issuer, start + j);
            let on = if (purpose == 0) r else s;
            if (on) {
                let b = vector::borrow_mut(&mut out, j / 8);
                *b = *b | ((128u64 >> ((j % 8) as u8)) as u8);
            };
            j = j + 1;
        };
        out
    }

    fun batch_b(
        exists: bool, issuer: address, vc_type: u64, start: u64, count: u64, at: u64,
        revoked: bool, rat: u64, rby: address, rc: u8,
        held: bool, hby: address, hat: u64, hrc: u8,
        rbits: vector<u8>, sbits: vector<u8>,
    ): vector<u8> {
        cat(vector[
            bcs::to_bytes(&exists), bcs::to_bytes(&issuer), bcs::to_bytes(&vc_type),
            bcs::to_bytes(&start), bcs::to_bytes(&count), bcs::to_bytes(&at),
            bcs::to_bytes(&revoked), bcs::to_bytes(&rat), bcs::to_bytes(&rby), bcs::to_bytes(&rc),
            bcs::to_bytes(&held), bcs::to_bytes(&hby), bcs::to_bytes(&hat), bcs::to_bytes(&hrc),
            bv(rbits), bv(sbits),
        ])
    }

    fun empty_batch_b(): vector<u8> {
        batch_b(false, @0x0, 0, 0, 0, 0, false, 0, @0x0, 0, false, @0x0, 0, 0, vector[], vector[])
    }

    /// Issuer1 (bachelor, het han T0 + 5000) da neo hash(1) = chi so 0..9.
    fun world(): signer {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 5000);
        t::anchor_n(&i, t::bachelor(), 1, 10);
        i
    }

    // ===================== get_batch_status =====================

    #[test]
    fun batch_status_absolute_values_for_fresh_batch() {
        let _i = world();
        let want = vec_of(vector[batch_b(
            true, t::issuer1_addr(), t::bachelor(), 0, 10, t::t0(),
            false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0, 0], vector[0, 0])]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(vector[t::hash(1)])) == want, 0);
    }

    // Hai lo lien tiep [0, 10) va [10, 20); thu hoi chi so 3 va 12, tam ngung chi so 5.
    // Lo 1: chi so 3 (j = 3 -> 0x10) thu hoi, chi so 5 (j = 5 -> 0x04) tam ngung; 12 nam ngoai lo.
    // Lo 2 (start = 10): chi so 12 (j = 2 -> 0x20) thu hoi; khong co bit tam ngung.
    #[test]
    fun batch_status_second_batch_slice_is_relative_to_its_own_start() {
        let i = world();
        t::anchor_n(&i, t::bachelor(), 2, 10);
        status_list::revoke_many(&i, t::issuer1_addr(), vector[3, 12], 0);
        status_list::suspend_one(&i, t::issuer1_addr(), 5, 0);
        let want1 = batch_b(true, t::issuer1_addr(), t::bachelor(), 0, 10, t::t0(),
            false, 0, @0x0, 0, false, @0x0, 0, 0, vector[0x10, 0], vector[0x04, 0]);
        let want2 = batch_b(true, t::issuer1_addr(), t::bachelor(), 10, 10, t::t0(),
            false, 0, @0x0, 0, false, @0x0, 0, 0, vector[0x20, 0], vector[0, 0]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(vector[t::hash(1), t::hash(2)]))
            == vec_of(vector[want1, want2]), 0);
    }

    // Lo [3, 13) viet tay day du: dung 3 chi so truoc roi lo 10 chi so.
    #[test]
    fun batch_status_offset_3_count_10_hand_computed() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        t::anchor_n(&i, t::bachelor(), 2, 10);
        status_list::revoke_many(&i, t::issuer1_addr(), vector[3, 12], 0);
        status_list::suspend_one(&i, t::issuer1_addr(), 5, 0);
        let want = vec_of(vector[batch_b(
            true, t::issuer1_addr(), t::bachelor(), 3, 10, t::t0(),
            false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0x80, 0x40], vector[0x20, 0x00])]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(vector[t::hash(2)])) == want, 0);
        // Cung ket qua khi ghep bang tung get_status (nguon doc lap).
        assert!(bits_by_get_status(t::issuer1_addr(), 3, 10, 0) == vector[0x80, 0x40], 1);
        assert!(bits_by_get_status(t::issuer1_addr(), 3, 10, 1) == vector[0x20, 0x00], 2);
    }

    #[test]
    fun batch_status_slice_length_is_ceil_count_over_8() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 1);
        t::anchor_n(&i, t::bachelor(), 2, 8);
        t::anchor_n(&i, t::bachelor(), 3, 9);
        t::anchor_n(&i, t::bachelor(), 4, 1024);
        let want = vec_of(vector[
            batch_b(true, t::issuer1_addr(), t::bachelor(), 0, 1, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
                vector[0], vector[0]),
            batch_b(true, t::issuer1_addr(), t::bachelor(), 1, 8, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
                vector[0], vector[0]),
            batch_b(true, t::issuer1_addr(), t::bachelor(), 9, 9, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
                vector[0, 0], vector[0, 0]),
            batch_b(true, t::issuer1_addr(), t::bachelor(), 18, 1024, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
                bytes_zero(128), bytes_zero(128)),
        ]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(
            vector[t::hash(1), t::hash(2), t::hash(3), t::hash(4)])) == want, 0);
    }

    fun bytes_zero(n: u64): vector<u8> {
        let v = vector[];
        let k = 0;
        while (k < n) { vector::push_back(&mut v, 0u8); k = k + 1; };
        v
    }

    // Lat vat qua ranh gioi khoi 2048 bit: lo [2040, 2056): chi so 2047 (j=7 -> 0x01) va 2048 (j=8 -> 0x80 byte 1).
    #[test]
    fun batch_status_slice_across_a_2048_block_boundary() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        status_list::allocate_for_test(t::issuer1_addr(), 0, 2040);
        t::anchor_n(&i, t::bachelor(), 1, 16);
        status_list::revoke_many(&i, t::issuer1_addr(), vector[2047, 2048], 0);
        let want = vec_of(vector[batch_b(
            true, t::issuer1_addr(), t::bachelor(), 2040, 16, t::t0(),
            false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0x01, 0x80], vector[0, 0])]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(vector[t::hash(1)])) == want, 0);
    }

    #[test]
    fun batch_status_unknown_root_is_default_with_empty_slices() {
        let _i = world();
        let want = vec_of(vector[empty_batch_b()]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(vector[t::hash(77)])) == want, 0);
    }

    #[test]
    fun batch_status_keeps_input_order_and_mixes_known_and_unknown() {
        let i = world();
        t::anchor(&i, t::bachelor(), 2);
        let b1 = batch_b(true, t::issuer1_addr(), t::bachelor(), 0, 10, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0, 0], vector[0, 0]);
        let b2 = batch_b(true, t::issuer1_addr(), t::bachelor(), 10, 1, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0], vector[0]);
        let want = vec_of(vector[b2, empty_batch_b(), b1]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(
            vector[t::hash(2), t::hash(77), t::hash(1)])) == want, 0);
    }

    #[test]
    fun batch_status_empty_input_gives_empty_vector() {
        let _i = world();
        assert!(vector::is_empty(&verifier_view::get_batch_status(vector[])), 0);
    }

    #[test]
    fun batch_status_shows_hold_and_root_revocation() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 4);
        t::anchor_n(&i, t::bachelor(), 2, 4);
        let admin = t::admin(&root, t::admin1_addr());
        t::advance(5);
        root_hold::suspend_root(&admin, t::hash(1), 3);
        t::advance(5);
        vc_anchor::revoke_root(&root, t::hash(2), 8);
        let held = batch_b(true, t::issuer1_addr(), t::bachelor(), 0, 4, t::t0(),
            false, 0, @0x0, 0, true, t::admin1_addr(), t::t0() + 5, 3, vector[0], vector[0]);
        // Lo hash(2) = [4, 8): thu hoi ca lo -> bit j = 0..3 -> byte 0xF0.
        let revoked = batch_b(true, t::issuer1_addr(), t::bachelor(), 4, 4, t::t0(),
            true, t::t0() + 10, t::root_addr(), 8, false, @0x0, 0, 0, vector[0xF0], vector[0]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(vector[t::hash(1), t::hash(2)]))
            == vec_of(vector[held, revoked]), 0);
    }

    #[test]
    fun batch_status_after_root_revoke_counts_cleared_suspended_bits() {
        let i = world();
        status_list::suspend_many(&i, t::issuer1_addr(), vector[1, 2], 0);
        vc_anchor::revoke_root(&root_signer(), t::hash(1), 0);
        // 10 chi so: byte 0 = 0xFF, byte 1 = 0xC0; khong con bit tam ngung.
        let want = vec_of(vector[batch_b(
            true, t::issuer1_addr(), t::bachelor(), 0, 10, t::t0(),
            true, t::t0(), t::root_addr(), 0, false, @0x0, 0, 0,
            vector[0xFF, 0xC0], vector[0, 0])]);
        assert!(bcs::to_bytes(&verifier_view::get_batch_status(vector[t::hash(1)])) == want, 0);
    }

    #[test]
    fun batch_status_accepts_exactly_64_roots() {
        let _i = world();
        let roots = vector[];
        let k = 0;
        while (k < 64) { vector::push_back(&mut roots, t::hash(1)); k = k + 1; };
        assert!(vector::length(&verifier_view::get_batch_status(roots)) == 64, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_RESULT_TOO_LARGE, location = verifier_view)]
    fun batch_status_rejects_65_roots() {
        let _i = world();
        let roots = vector[];
        let k = 0;
        while (k < 65) { vector::push_back(&mut roots, t::hash(1)); k = k + 1; };
        verifier_view::get_batch_status(roots);
    }

    // ===================== get_verify_bundle_multi =====================

    fun issuer_info_b(
        issuer: address, did_active: bool, did_string: vector<u8>, role_exists: bool, active: bool,
        role_status: u8, mask: u64, exp: u64, by: address, parent: address,
        cid: vector<u8>, hash: vector<u8>, windows: vector<u8>, successor: address,
    ): vector<u8> {
        cat(vector[
            bcs::to_bytes(&issuer), bcs::to_bytes(&did_active), bv(did_string),
            bcs::to_bytes(&role_exists), bcs::to_bytes(&active), bcs::to_bytes(&role_status),
            bcs::to_bytes(&mask), bcs::to_bytes(&exp), bcs::to_bytes(&by), bcs::to_bytes(&parent),
            bv(cid), bv(hash), windows, bcs::to_bytes(&successor),
        ])
    }

    fun root_b(batch: vector<u8>, valid: bool, idx: u64, has_hist: bool, kstatus: u8, key: vector<u8>): vector<u8> {
        cat(vector[
            batch, bcs::to_bytes(&valid), bcs::to_bytes(&idx),
            bcs::to_bytes(&has_hist), bcs::to_bytes(&kstatus), bv(key),
        ])
    }

    fun bundle_b(
        holder_active: bool, hstate: u8, hauth: vector<u8>,
        roots: vector<vector<u8>>, issuers: vector<vector<u8>>,
    ): vector<u8> {
        cat(vector[
            bcs::to_bytes(&holder_active), bcs::to_bytes(&hstate), bv(hauth),
            vec_of(roots), vec_of(issuers),
        ])
    }

    /// Chi tiet dung nhat cua issuer1 trong `world()` (khong cua so, khong ke nhiem).
    fun issuer1_info(): vector<u8> {
        issuer_info_b(t::issuer1_addr(), true, t::did_for(t::issuer1_addr()), true, true, 1,
            t::bachelor(), t::t0() + 5000, t::root_addr(), @0x0, vector[], vector[], vector[0u8], @0x0)
    }

    fun native_auth(a: address): vector<u8> { bcs::to_bytes(&a) }

    fun b1(): vector<u8> {
        batch_b(true, t::issuer1_addr(), t::bachelor(), 0, 10, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0, 0], vector[0, 0])
    }

    #[test]
    fun bundle_absolute_values_for_one_root_and_native_keys() {
        let _i = world();
        t::user(t::holder1_addr());
        // Khoa don vi luc neo: chua co lich su, khoa goc -> (false, 1 = chac chan, []).
        let want = bundle_b(true, 0, native_auth(t::holder1_addr()),
            vector[root_b(b1(), true, NO_WINDOW, false, 1, vector[])],
            vector[issuer1_info()]);
        assert!(bcs::to_bytes(&verifier_view::get_verify_bundle_multi(t::holder1_addr(), vector[t::hash(1)])) == want, 0);
    }

    // Nhieu goc cung don vi -> issuers CHI MOT muc.
    #[test]
    fun bundle_many_roots_of_one_issuer_lists_that_issuer_once() {
        let i = world();
        t::anchor(&i, t::bachelor(), 2);
        t::anchor(&i, t::bachelor(), 3);
        let b2 = batch_b(true, t::issuer1_addr(), t::bachelor(), 10, 1, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0], vector[0]);
        let b3 = batch_b(true, t::issuer1_addr(), t::bachelor(), 11, 1, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0], vector[0]);
        let want = bundle_b(false, 0, native_auth(t::holder1_addr()),
            vector[
                root_b(b3, true, NO_WINDOW, false, 1, vector[]),
                root_b(b1(), true, NO_WINDOW, false, 1, vector[]),
                root_b(b2, true, NO_WINDOW, false, 1, vector[]),
            ],
            vector[issuer1_info()]);
        let got = verifier_view::get_verify_bundle_multi(t::holder1_addr(), vector[t::hash(3), t::hash(1), t::hash(2)]);
        assert!(bcs::to_bytes(&got) == want, 0);
    }

    // Hai don vi: issuers theo thu tu goc dau tien cua tung don vi.
    #[test]
    fun bundle_two_issuers_listed_in_first_seen_order() {
        let _i1 = world();
        let root = root_signer();
        let i2 = t::issuer(&root, t::issuer2_addr(), t::master(), 0);
        t::anchor_n(&i2, t::master(), 2, 2);
        t::anchor(&_i1, t::bachelor(), 3);
        let b2 = batch_b(true, t::issuer2_addr(), t::master(), 0, 2, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0], vector[0]);
        let b3 = batch_b(true, t::issuer1_addr(), t::bachelor(), 10, 1, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0], vector[0]);
        let issuer2_info = issuer_info_b(t::issuer2_addr(), true, t::did_for(t::issuer2_addr()), true, true, 1,
            t::master(), 0, t::root_addr(), @0x0, vector[], vector[], vector[0u8], @0x0);
        let want = bundle_b(false, 0, native_auth(t::holder2_addr()),
            vector[
                root_b(b2, true, NO_WINDOW, false, 1, vector[]),
                root_b(b3, true, NO_WINDOW, false, 1, vector[]),
                root_b(b1(), true, NO_WINDOW, false, 1, vector[]),
            ],
            vector[issuer2_info, issuer1_info()]);
        let got = verifier_view::get_verify_bundle_multi(t::holder2_addr(), vector[t::hash(2), t::hash(3), t::hash(1)]);
        assert!(bcs::to_bytes(&got) == want, 0);
    }

    // Goc khong ton tai: mot phan tu mac dinh o `roots`, KHONG co muc nao o `issuers`, khong abort.
    #[test]
    fun bundle_unknown_root_has_default_entry_and_no_issuer() {
        let _i = world();
        let want = bundle_b(false, 0, native_auth(t::holder1_addr()),
            vector[root_b(empty_batch_b(), true, NO_WINDOW, false, 0, vector[])],
            vector[]);
        assert!(bcs::to_bytes(&verifier_view::get_verify_bundle_multi(t::holder1_addr(), vector[t::hash(77)])) == want, 0);
    }

    #[test]
    fun bundle_mixed_unknown_and_known_roots_issuer_only_for_known() {
        let _i = world();
        let want = bundle_b(false, 0, native_auth(t::holder1_addr()),
            vector[
                root_b(empty_batch_b(), true, NO_WINDOW, false, 0, vector[]),
                root_b(b1(), true, NO_WINDOW, false, 1, vector[]),
            ],
            vector[issuer1_info()]);
        let got = verifier_view::get_verify_bundle_multi(t::holder1_addr(), vector[t::hash(77), t::hash(1)]);
        assert!(bcs::to_bytes(&got) == want, 0);
    }

    #[test]
    fun bundle_empty_roots_gives_only_holder_part() {
        let _i = world();
        t::user(t::holder1_addr());
        let want = bundle_b(true, 0, native_auth(t::holder1_addr()), vector[], vector[]);
        assert!(bcs::to_bytes(&verifier_view::get_verify_bundle_multi(t::holder1_addr(), vector[])) == want, 0);
    }

    // Cua so bat tin nhiem + ke nhiem: valid_at_anchor tinh theo thoi diem NEO cua tung goc.
    #[test]
    fun bundle_carries_windows_successor_and_valid_at_anchor_per_root() {
        let i = world();                           // hash(1) neo luc T0
        let root = root_signer();
        t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::advance(100);
        t::anchor(&i, t::bachelor(), 2);           // hash(2) neo luc T0 + 100
        // Cua so [T0 + 50, mo): root lui ve qua khu.
        trust_window::add_window(&root, t::issuer1_addr(), t::t0() + 50, 0, 1);
        trust_window::link_successor(&root, t::issuer1_addr(), t::issuer2_addr());
        let win = vector[1u8];
        vector::append(&mut win, bcs::to_bytes(&(t::t0() + 50)));
        vector::append(&mut win, bcs::to_bytes(&0u64));
        vector::append(&mut win, bcs::to_bytes(&t::root_addr()));
        vector::append(&mut win, bcs::to_bytes(&(t::t0() + 100)));
        vector::append(&mut win, bcs::to_bytes(&1u8));
        let info = issuer_info_b(t::issuer1_addr(), true, t::did_for(t::issuer1_addr()), true, true, 1,
            t::bachelor(), t::t0() + 5000, t::root_addr(), @0x0, vector[], vector[], win, t::issuer2_addr());
        let b2 = batch_b(true, t::issuer1_addr(), t::bachelor(), 10, 1, t::t0() + 100, false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0], vector[0]);
        let want = bundle_b(false, 0, native_auth(t::holder1_addr()),
            vector[
                root_b(b1(), true, NO_WINDOW, false, 1, vector[]),
                root_b(b2, false, 0, false, 1, vector[]),
            ],
            vector[info]);
        let got = verifier_view::get_verify_bundle_multi(t::holder1_addr(), vector[t::hash(1), t::hash(2)]);
        assert!(bcs::to_bytes(&got) == want, 0);
    }

    #[test]
    fun bundle_shows_issuer_state_after_suspension_and_did_lock() {
        let _i = world();
        let root = root_signer();
        authority::suspend_issuer(&root, t::issuer1_addr(), 1);
        did_registry::suspend_own_did(&_i);
        let info = issuer_info_b(t::issuer1_addr(), false, t::did_for(t::issuer1_addr()), true, false, 3,
            t::bachelor(), t::t0() + 5000, t::root_addr(), @0x0, vector[], vector[], vector[0u8], @0x0);
        let want = bundle_b(false, 0, native_auth(t::holder1_addr()),
            vector[root_b(b1(), true, NO_WINDOW, false, 1, vector[])], vector[info]);
        assert!(bcs::to_bytes(&verifier_view::get_verify_bundle_multi(t::holder1_addr(), vector[t::hash(1)])) == want, 0);
    }

    #[test]
    fun bundle_sub_issuer_carries_parent_and_delegation_evidence() {
        let root = t::setup_all();
        let p = t::delegator(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 5000);
        let s = t::sub_issuer(&p, t::issuer2_addr(), t::bachelor(), t::t0() + 4000);
        t::anchor(&s, t::bachelor(), 1);
        let info = issuer_info_b(t::issuer2_addr(), true, t::did_for(t::issuer2_addr()), true, true, 1,
            t::bachelor(), t::t0() + 4000, t::issuer1_addr(), t::issuer1_addr(), t::cid(), t::hash(8), vector[0u8], @0x0);
        let b = batch_b(true, t::issuer2_addr(), t::bachelor(), 0, 1, t::t0(), false, 0, @0x0, 0, false, @0x0, 0, 0,
            vector[0], vector[0]);
        let want = bundle_b(false, 0, native_auth(t::holder1_addr()),
            vector[root_b(b, true, NO_WINDOW, false, 1, vector[])], vector[info]);
        assert!(bcs::to_bytes(&verifier_view::get_verify_bundle_multi(t::holder1_addr(), vector[t::hash(1)])) == want, 0);
    }

    #[test]
    fun bundle_accepts_exactly_16_roots_and_lists_the_issuer_once() {
        let _i = world();
        let roots = vector[];
        let items = vector[];
        let k = 0;
        while (k < 16) {
            vector::push_back(&mut roots, t::hash(1));
            vector::push_back(&mut items, root_b(b1(), true, NO_WINDOW, false, 1, vector[]));
            k = k + 1;
        };
        let want = bundle_b(false, 0, native_auth(t::holder1_addr()), items, vector[issuer1_info()]);
        assert!(bcs::to_bytes(&verifier_view::get_verify_bundle_multi(t::holder1_addr(), roots)) == want, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_RESULT_TOO_LARGE, location = verifier_view)]
    fun bundle_rejects_17_roots() {
        let _i = world();
        let roots = vector[];
        let k = 0;
        while (k < 17) { vector::push_back(&mut roots, t::hash(1)); k = k + 1; };
        verifier_view::get_verify_bundle_multi(t::holder1_addr(), roots);
    }

    // ===================== get_identity =====================

    fun identity_b(
        has_did: bool, did_status: u8, did_active: bool, did_string: vector<u8>, is_root: bool,
        admin_status: u8, admin_active: bool, issuer_status: u8, issuer_active: bool,
        mask: u64, exp: u64, parent: address, can_delegate: bool,
        key_state: u8, public_key: vector<u8>, auth_key: vector<u8>,
    ): vector<u8> {
        cat(vector[
            bcs::to_bytes(&has_did), bcs::to_bytes(&did_status), bcs::to_bytes(&did_active), bv(did_string),
            bcs::to_bytes(&is_root), bcs::to_bytes(&admin_status), bcs::to_bytes(&admin_active),
            bcs::to_bytes(&issuer_status), bcs::to_bytes(&issuer_active),
            bcs::to_bytes(&mask), bcs::to_bytes(&exp), bcs::to_bytes(&parent), bcs::to_bytes(&can_delegate),
            bcs::to_bytes(&key_state), bv(public_key), bv(auth_key),
        ])
    }

    fun id_of(a: address): vector<u8> { bcs::to_bytes(&verifier_view::get_identity(a)) }

    #[test]
    fun identity_of_unknown_address_is_all_default_and_does_not_abort() {
        let _root = t::setup_all();
        let a = t::random1_addr();
        assert!(id_of(a) == identity_b(false, 0, false, vector[], false, 0, false, 0, false, 0, 0, @0x0, false,
            0, vector[], native_auth(a)), 0);
    }

    #[test]
    fun identity_of_root_without_did_is_root_active_admin_and_can_delegate() {
        let _root = t::setup_all();
        let a = t::root_addr();
        assert!(id_of(a) == identity_b(false, 0, false, vector[], true, 0, true, 0, false, 0, 0, @0x0, true,
            0, vector[], native_auth(a)), 0);
    }

    #[test]
    fun identity_of_root_with_did_adds_did_fields() {
        let root = t::setup_all();
        t::register(&root);
        let a = t::root_addr();
        assert!(id_of(a) == identity_b(true, 1, true, t::did_for(a), true, 0, true, 0, false, 0, 0, @0x0, true,
            0, vector[], native_auth(a)), 0);
    }

    #[test]
    fun identity_of_plain_user_has_did_but_no_roles() {
        let _root = t::setup_all();
        t::user(t::holder1_addr());
        let a = t::holder1_addr();
        assert!(id_of(a) == identity_b(true, 1, true, t::did_for(a), false, 0, false, 0, false, 0, 0, @0x0, false,
            0, vector[], native_auth(a)), 0);
    }

    #[test]
    fun identity_of_admin_across_active_suspended_revoked() {
        let root = t::setup_all();
        t::admin(&root, t::admin1_addr());
        let a = t::admin1_addr();
        assert!(id_of(a) == identity_b(true, 1, true, t::did_for(a), false, 1, true, 0, false, 0, 0, @0x0, true,
            0, vector[], native_auth(a)), 0);
        authority::suspend_admin(&root, a, 1);
        assert!(id_of(a) == identity_b(true, 1, true, t::did_for(a), false, 3, false, 0, false, 0, 0, @0x0, false,
            0, vector[], native_auth(a)), 1);
        authority::revoke_admin(&root, a, 1);
        assert!(id_of(a) == identity_b(true, 1, true, t::did_for(a), false, 2, false, 0, false, 0, 0, @0x0, false,
            0, vector[], native_auth(a)), 2);
    }

    #[test]
    fun identity_of_issuer_delegator_and_sub_issuer() {
        let root = t::setup_all();
        t::issuer(&root, t::issuer1_addr(), t::bachelor() | t::master(), t::t0() + 900);
        let d = t::delegator(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::sub_issuer(&d, t::issuer3_addr(), t::bachelor(), t::t0() + 500);
        let a1 = t::issuer1_addr();
        let a2 = t::issuer2_addr();
        let a3 = t::issuer3_addr();
        assert!(id_of(a1) == identity_b(true, 1, true, t::did_for(a1), false, 0, false, 1, true,
            t::bachelor() | t::master(), t::t0() + 900, @0x0, false, 0, vector[], native_auth(a1)), 0);
        // Delegator: mask co bit uy quyen 32, can_delegate = true.
        assert!(id_of(a2) == identity_b(true, 1, true, t::did_for(a2), false, 0, false, 1, true,
            t::bachelor() | t::delegation(), 0, @0x0, true, 0, vector[], native_auth(a2)), 1);
        // Sub-issuer: parent = delegator, khong the uy quyen tiep.
        assert!(id_of(a3) == identity_b(true, 1, true, t::did_for(a3), false, 0, false, 1, true,
            t::bachelor(), t::t0() + 500, a2, false, 0, vector[], native_auth(a3)), 2);
    }

    #[test]
    fun identity_of_issuer_when_expired_suspended_revoked_or_did_locked() {
        let root = t::setup_all();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 100);
        let a = t::issuer1_addr();
        t::advance(100);
        // Het han: trang thai ban ghi van 1 nhung issuer_active = false.
        assert!(id_of(a) == identity_b(true, 1, true, t::did_for(a), false, 0, false, 1, false,
            t::bachelor(), t::t0() + 100, @0x0, false, 0, vector[], native_auth(a)), 0);
        authority::renew_issuer(&root, a, t::now() + 1000);
        authority::suspend_issuer(&root, a, 0);
        assert!(id_of(a) == identity_b(true, 1, true, t::did_for(a), false, 0, false, 3, false,
            t::bachelor(), t::now() + 1000, @0x0, false, 0, vector[], native_auth(a)), 1);
        authority::reactivate_issuer(&root, a, 0);
        did_registry::suspend_own_did(&i);
        // DID tam ngung: did_status 2, did_active false, vai tro van 1 nhung khong dung duoc.
        assert!(id_of(a) == identity_b(true, 2, false, t::did_for(a), false, 0, false, 1, false,
            t::bachelor(), t::now() + 1000, @0x0, false, 0, vector[], native_auth(a)), 2);
        did_registry::reactivate_own_did(&i);
        authority::revoke_did(&root, a, 4);
        // DID bi thu hoi keo theo vai tro issuer bi thu hoi.
        assert!(id_of(a) == identity_b(true, 3, false, t::did_for(a), false, 0, false, 2, false,
            t::bachelor(), t::now() + 1000, @0x0, false, 0, vector[], native_auth(a)), 3);
    }

    // ===================== get_recipients =====================

    fun recipient_b(a: address, active: bool, did: vector<u8>): vector<u8> {
        cat(vector[bcs::to_bytes(&a), bcs::to_bytes(&active), bv(did), bv(native_auth(a))])
    }

    #[test]
    fun recipients_report_did_state_per_address_in_input_order() {
        let root = t::setup_all();
        t::user(t::holder1_addr());
        let h2 = t::user(t::holder2_addr());
        did_registry::suspend_own_did(&h2);
        t::user(t::admin1_addr());
        authority::revoke_did(&root, t::admin1_addr(), 0);
        let addrs = vector[t::holder2_addr(), t::random1_addr(), t::holder1_addr(), t::admin1_addr()];
        let want = vec_of(vector[
            recipient_b(t::holder2_addr(), false, t::did_for(t::holder2_addr())),   // tam ngung
            recipient_b(t::random1_addr(), false, vector[]),                        // chua co DID
            recipient_b(t::holder1_addr(), true, t::did_for(t::holder1_addr())),
            recipient_b(t::admin1_addr(), false, t::did_for(t::admin1_addr())),     // da thu hoi
        ]);
        assert!(bcs::to_bytes(&verifier_view::get_recipients(addrs)) == want, 0);
    }

    #[test]
    fun recipients_empty_input_gives_empty_vector() {
        let _root = t::setup_all();
        assert!(vector::is_empty(&verifier_view::get_recipients(vector[])), 0);
    }

    #[test]
    fun recipients_accepts_exactly_64_addresses() {
        let _root = t::setup_all();
        let addrs = vector[];
        let k = 0;
        while (k < 64) { vector::push_back(&mut addrs, t::random1_addr()); k = k + 1; };
        assert!(vector::length(&verifier_view::get_recipients(addrs)) == 64, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_RESULT_TOO_LARGE, location = verifier_view)]
    fun recipients_rejects_65_addresses() {
        let _root = t::setup_all();
        let addrs = vector[];
        let k = 0;
        while (k < 65) { vector::push_back(&mut addrs, t::random1_addr()); k = k + 1; };
        verifier_view::get_recipients(addrs);
    }

    // ===================== get_roles =====================

    fun role_b(a: address, exists: bool, is_admin: bool, status: u8, mask: u64, exp: u64, by: address, parent: address)
        : vector<u8> {
        cat(vector[
            bcs::to_bytes(&a), bcs::to_bytes(&exists), bcs::to_bytes(&is_admin), bcs::to_bytes(&status),
            bcs::to_bytes(&mask), bcs::to_bytes(&exp), bcs::to_bytes(&by), bcs::to_bytes(&parent),
        ])
    }

    #[test]
    fun roles_cover_admin_issuer_sub_issuer_and_unknown() {
        let root = t::setup_all();
        t::admin(&root, t::admin1_addr());
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), t::t0() + 700);
        let d = t::delegator(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::sub_issuer(&d, t::issuer3_addr(), t::bachelor(), 0);
        t::user(t::random1_addr());
        let addrs = vector[t::issuer3_addr(), t::admin1_addr(), t::random1_addr(), t::issuer1_addr(), t::issuer2_addr()];
        let want = vec_of(vector[
            role_b(t::issuer3_addr(), true, false, 1, t::bachelor(), 0, t::issuer2_addr(), t::issuer2_addr()),
            role_b(t::admin1_addr(), true, true, 1, 0, 0, t::root_addr(), @0x0),
            role_b(t::random1_addr(), false, false, 0, 0, 0, @0x0, @0x0),
            role_b(t::issuer1_addr(), true, false, 1, t::bachelor(), t::t0() + 700, t::root_addr(), @0x0),
            role_b(t::issuer2_addr(), true, false, 1, t::bachelor() | t::delegation(), 0, t::root_addr(), @0x0),
        ]);
        assert!(bcs::to_bytes(&verifier_view::get_roles(addrs)) == want, 0);
    }

    // Chon vai tro nhu authority::get_role: admin con song uu tien; admin da thu hoi + co issuer -> issuer;
    // chi co admin da thu hoi -> ban admin.
    #[test]
    fun roles_pick_live_admin_over_dead_issuer_and_dead_admin_over_nothing() {
        let root = t::setup_all();
        // issuer1: issuer -> thu hoi -> admin (con song): tra ve admin.
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), 0);
        authority::grant_admin(&root, t::issuer1_addr());
        // admin2: admin da thu hoi, khong co issuer -> ban admin (status 2).
        t::admin(&root, t::admin2_addr());
        authority::revoke_admin(&root, t::admin2_addr(), 0);
        // admin1: admin thu hoi roi thanh issuer -> ban issuer.
        t::admin(&root, t::admin1_addr());
        authority::revoke_admin(&root, t::admin1_addr(), 0);
        authority::approve_issuer(&root, t::admin1_addr(), t::phd(), b"", b"", 0);
        let want = vec_of(vector[
            role_b(t::issuer1_addr(), true, true, 1, 0, 0, t::root_addr(), @0x0),
            role_b(t::admin2_addr(), true, true, 2, 0, 0, t::root_addr(), @0x0),
            role_b(t::admin1_addr(), true, false, 1, t::phd(), 0, t::root_addr(), @0x0),
        ]);
        assert!(bcs::to_bytes(&verifier_view::get_roles(vector[t::issuer1_addr(), t::admin2_addr(), t::admin1_addr()]))
            == want, 0);
    }

    #[test]
    fun roles_report_suspended_admin_as_status_3_and_live() {
        let root = t::setup_all();
        t::admin(&root, t::admin1_addr());
        authority::suspend_admin(&root, t::admin1_addr(), 1);
        let want = vec_of(vector[role_b(t::admin1_addr(), true, true, 3, 0, 0, t::root_addr(), @0x0)]);
        assert!(bcs::to_bytes(&verifier_view::get_roles(vector[t::admin1_addr()])) == want, 0);
    }

    #[test]
    fun roles_accepts_exactly_64_addresses() {
        let _root = t::setup_all();
        let addrs = vector[];
        let k = 0;
        while (k < 64) { vector::push_back(&mut addrs, t::random1_addr()); k = k + 1; };
        assert!(vector::length(&verifier_view::get_roles(addrs)) == 64, 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_RESULT_TOO_LARGE, location = verifier_view)]
    fun roles_rejects_65_addresses() {
        let _root = t::setup_all();
        let addrs = vector[];
        let k = 0;
        while (k < 65) { vector::push_back(&mut addrs, t::random1_addr()); k = k + 1; };
        verifier_view::get_roles(addrs);
    }

    // ===================== get_issuer_dashboard =====================

    fun dash_b(
        did_active: bool, did: vector<u8>, role_exists: bool, role_status: u8, active: bool,
        mask: u64, exp: u64, by: address, parent: address,
        list_exists: bool, next_index: u64, rv: u64, sp: u64, window_count: u64, successor: address,
        version: u64, updated_at: u64,
    ): vector<u8> {
        cat(vector[
            bcs::to_bytes(&did_active), bv(did), bcs::to_bytes(&role_exists), bcs::to_bytes(&role_status),
            bcs::to_bytes(&active), bcs::to_bytes(&mask), bcs::to_bytes(&exp), bcs::to_bytes(&by),
            bcs::to_bytes(&parent), bcs::to_bytes(&list_exists), bcs::to_bytes(&next_index),
            bcs::to_bytes(&rv), bcs::to_bytes(&sp), bcs::to_bytes(&window_count), bcs::to_bytes(&successor),
            bcs::to_bytes(&version), bcs::to_bytes(&updated_at),
        ])
    }

    #[test]
    fun dashboard_of_unknown_address_is_default() {
        let _root = t::setup_all();
        assert!(bcs::to_bytes(&verifier_view::get_issuer_dashboard(t::random1_addr()))
            == dash_b(false, vector[], false, 0, false, 0, 0, @0x0, @0x0, false, 0, 0, 0, 0, @0x0, 0, 0), 0);
    }

    #[test]
    fun dashboard_tracks_next_index_counters_windows_successor_and_version() {
        let i = world();
        let root = root_signer();
        let a = t::issuer1_addr();
        let want0 = dash_b(true, t::did_for(a), true, 1, true, t::bachelor(), t::t0() + 5000, t::root_addr(), @0x0,
            true, 10, 0, 0, 0, @0x0, 1, t::t0());
        assert!(bcs::to_bytes(&verifier_view::get_issuer_dashboard(a)) == want0, 0);

        t::advance(40);
        status_list::revoke_many(&i, a, vector[0, 1], 0);
        status_list::suspend_one(&i, a, 2, 0);
        t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        trust_window::add_window(&root, a, t::t0() + 10, 0, 1);
        trust_window::link_successor(&root, a, t::issuer2_addr());
        let want1 = dash_b(true, t::did_for(a), true, 1, true, t::bachelor(), t::t0() + 5000, t::root_addr(), @0x0,
            true, 10, 2, 1, 1, t::issuer2_addr(), 3, t::t0() + 40);
        assert!(bcs::to_bytes(&verifier_view::get_issuer_dashboard(a)) == want1, 1);
    }

    #[test]
    fun dashboard_for_issuer_without_batches_has_list_exists_false() {
        let root = t::setup_all();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let a = t::issuer1_addr();
        assert!(bcs::to_bytes(&verifier_view::get_issuer_dashboard(a))
            == dash_b(true, t::did_for(a), true, 1, true, t::bachelor(), 0, t::root_addr(), @0x0,
                false, 0, 0, 0, 0, @0x0, 0, 0), 0);
    }

    #[test]
    fun dashboard_after_suspension_shows_role_status_3_inactive() {
        let _i = world();
        authority::suspend_issuer(&root_signer(), t::issuer1_addr(), 0);
        let a = t::issuer1_addr();
        assert!(bcs::to_bytes(&verifier_view::get_issuer_dashboard(a))
            == dash_b(true, t::did_for(a), true, 3, false, t::bachelor(), t::t0() + 5000, t::root_addr(), @0x0,
                true, 10, 0, 0, 0, @0x0, 1, t::t0()), 0);
    }

    // ===================== get_overview =====================

    fun ov_b(
        pending: address, rv: u64, aa: u64, asu: u64, ar: u64, ia: u64, isu: u64, ir: u64,
        da: u64, ds: u64, dr: u64, batches: u64,
    ): vector<u8> {
        cat(vector[
            bcs::to_bytes(&t::root_addr()), bcs::to_bytes(&pending), bcs::to_bytes(&rv),
            bcs::to_bytes(&aa), bcs::to_bytes(&asu), bcs::to_bytes(&ar),
            bcs::to_bytes(&ia), bcs::to_bytes(&isu), bcs::to_bytes(&ir),
            bcs::to_bytes(&da), bcs::to_bytes(&ds), bcs::to_bytes(&dr), bcs::to_bytes(&batches),
        ])
    }

    fun ov(): vector<u8> { bcs::to_bytes(&verifier_view::get_overview()) }

    #[test]
    fun overview_of_empty_world_is_all_zero() {
        let _root = t::setup_all();
        assert!(ov() == ov_b(@0x0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), 0);
    }

    // Moi buoc: roster_version tang dung 1 (dang ky DID, cap vai tro, doi trang thai vai tro/DID, gia han);
    // thu hoi DID cua issuer dang hoat dong tang 2 (DID + vai tro). Dem theo DIA CHI (ban ghi hien hanh).
    #[test]
    fun overview_counters_and_roster_version_follow_a_chain_of_operations() {
        let root = t::setup_all();
        // 5 DID moi -> rv 5.
        let ad1 = t::user(t::admin1_addr());
        t::user(t::admin2_addr());
        let i1 = t::user(t::issuer1_addr());
        t::user(t::issuer2_addr());
        t::user(t::holder1_addr());
        let _ = ad1;
        assert!(ov() == ov_b(@0x0, 5, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0), 0);
        // 2 quan tri vien -> rv 7.
        authority::grant_admin(&root, t::admin1_addr());
        authority::grant_admin(&root, t::admin2_addr());
        assert!(ov() == ov_b(@0x0, 7, 2, 0, 0, 0, 0, 0, 5, 0, 0, 0), 1);
        // 2 don vi cap -> rv 9; neo mot lo khong doi roster_version, batch_count = 1.
        authority::approve_issuer(&root, t::issuer1_addr(), t::bachelor(), b"", b"", t::t0() + 1000);
        authority::approve_issuer(&root, t::issuer2_addr(), t::bachelor(), b"", b"", 0);
        t::anchor_n(&i1, t::bachelor(), 1, 3);
        assert!(ov() == ov_b(@0x0, 9, 2, 0, 0, 2, 0, 0, 5, 0, 0, 1), 2);
        // Gia han: +1 -> 10.
        authority::renew_issuer(&root, t::issuer1_addr(), t::t0() + 2000);
        assert!(ov() == ov_b(@0x0, 10, 2, 0, 0, 2, 0, 0, 5, 0, 0, 1), 3);
        // Tam ngung quan tri vien 2 (+1 -> 11), don vi 2 (+1 -> 12), DID holder1 (+1 -> 13).
        authority::suspend_admin(&root, t::admin2_addr(), 1);
        authority::suspend_issuer(&root, t::issuer2_addr(), 1);
        authority::suspend_did(&root, t::holder1_addr(), 1);
        assert!(ov() == ov_b(@0x0, 13, 1, 1, 0, 1, 1, 0, 4, 1, 0, 1), 4);
        // Thu hoi tu trang thai tam ngung: admin2 (+1), issuer2 (+1), DID holder1 (+1) -> 16.
        authority::revoke_admin(&root, t::admin2_addr(), 1);
        authority::revoke_issuer(&root, t::issuer2_addr(), 1);
        authority::revoke_did(&root, t::holder1_addr(), 1);
        assert!(ov() == ov_b(@0x0, 16, 1, 0, 1, 1, 0, 1, 4, 0, 1, 1), 5);
        // Thu hoi DID cua issuer1 dang hoat dong: DID (+1) + vai tro issuer (+1) -> 18.
        authority::revoke_did(&root, t::issuer1_addr(), 4);
        assert!(ov() == ov_b(@0x0, 18, 1, 0, 1, 0, 0, 2, 3, 0, 2, 1), 6);
        // Cap nhat tai lieu DID khong doi roster_version; de cu root hien o pending_root.
        t::user(t::random1_addr());
        authority::propose_root(&root, t::random1_addr());
        // V2 (145.11): propose_root cung tang roster_version -> 20.
        assert!(ov() == ov_b(t::random1_addr(), 20, 1, 0, 1, 0, 0, 2, 4, 0, 2, 1), 7);
    }

    #[test]
    fun overview_self_suspend_and_takeover_move_counters_and_bump_version_each_time() {
        let root = t::setup_all();
        let h = t::user(t::holder1_addr());
        assert!(ov() == ov_b(@0x0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0), 0);
        did_registry::suspend_own_did(&h);
        assert!(ov() == ov_b(@0x0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0), 1);
        // Admin tiep quan khoa: van 1 DID tam ngung, nhung roster_version van tang.
        authority::suspend_did(&root, t::holder1_addr(), 7);
        assert!(ov() == ov_b(@0x0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0), 2);
        authority::reactivate_did(&root, t::holder1_addr(), 0);
        assert!(ov() == ov_b(@0x0, 4, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0), 3);
    }

    #[test]
    fun overview_reapproved_issuer_counts_only_current_record_per_address() {
        let root = t::setup_all();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        authority::revoke_issuer(&root, t::issuer1_addr(), 0);
        assert!(ov() == ov_b(@0x0, 3, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0), 0);
        authority::approve_issuer(&root, t::issuer1_addr(), t::master(), b"", b"", 0);
        // Ban ghi cu (thu hoi) khong con tinh: 1 dia chi, hien hanh = hoat dong.
        assert!(ov() == ov_b(@0x0, 4, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0), 1);
    }

    #[test]
    fun overview_transfer_of_root_is_reflected() {
        let root = t::setup_all();
        t::user(t::random1_addr());
        authority::propose_root(&root, t::random1_addr());
        authority::accept_root(&t::signer_of(t::random1_addr()));
        let want = cat(vector[
            // roster_version = 3: dang ky DID + propose_root + accept_root (V2).
            bcs::to_bytes(&t::random1_addr()), bcs::to_bytes(&@0x0), bcs::to_bytes(&3u64),
            bcs::to_bytes(&0u64), bcs::to_bytes(&0u64), bcs::to_bytes(&0u64),
            bcs::to_bytes(&0u64), bcs::to_bytes(&0u64), bcs::to_bytes(&0u64),
            bcs::to_bytes(&1u64), bcs::to_bytes(&0u64), bcs::to_bytes(&0u64), bcs::to_bytes(&0u64),
        ]);
        assert!(ov() == want, 0);
    }
}
