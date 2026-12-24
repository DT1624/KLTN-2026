// Dac ta vnu::key_history: doi khoa tai khoan giu nguyen dia chi, ghi lich su khoa.
// Chu ky chung minh la ed25519 THAT. Thong diep ky duoc test tu ghep tung byte BCS (khong goi
// ham cua framework), nen test cung khoa dinh dang ma vi phai dung:
//   address(0x1) | len "account" | len "RotationProofChallenge"           <- TypeInfo
//   | u64 sequence_number | address originator | address current_auth_key | len new_public_key
// Moc: dong ho T0; tai khoan o dia chi that suy tu khoa (khong phai dia chi gia).
#[test_only]
module vnu::key_history_test {
    use std::bcs;
    use std::signer;
    use std::vector;
    use aptos_std::ed25519::{Self, SecretKey};
    use aptos_std::from_bcs;
    use aptos_framework::account;
    use aptos_framework::event;
    use aptos_framework::genesis;
    use aptos_framework::timestamp;
    use vnu::authority;
    use vnu::did_registry;
    use vnu::key_history;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::trust_window;
    use vnu::vc_anchor;
    use vnu::verifier_view;
    use vnu::test_utils as t;

    const NATIVE: u8 = 0;
    const TRACKED: u8 = 1;
    const DRIFTED: u8 = 2;
    const NO: u8 = 0;
    const YES: u8 = 1;
    const UNCERTAIN: u8 = 2;

    struct Key has drop { sk: SecretKey, pk: vector<u8> }

    // ===================== Fixture =====================

    /// Genesis that (co bang OriginatingAddress) + goi vnu; dong ho o T0.
    fun world() {
        genesis::setup();
        timestamp::set_time_has_started_for_testing(&t::signer_of(@aptos_framework));
        timestamp::fast_forward_seconds(t::t0());
        let deployer = account::create_account_for_test(@vnu);
        did_registry::initialize_for_test(&deployer);
        authority::initialize_for_test(&deployer);
        status_list::initialize_for_test(&deployer);
        vc_anchor::initialize_for_test(&deployer);
        root_hold::initialize_for_test(&deployer);
        trust_window::initialize_for_test(&deployer);
        key_history::initialize_for_test(&deployer);
        account::create_account_for_test(@root_admin);
    }

    fun new_key(): Key {
        let (sk, pk) = ed25519::generate_keys();
        Key { sk, pk: ed25519::validated_public_key_to_bytes(&pk) }
    }

    /// sha3_256(khoa | 0x00), tinh doc lap voi module va voi ed25519 cua framework.
    fun auth_of(pk: vector<u8>): vector<u8> {
        vector::push_back(&mut pk, 0);
        std::hash::sha3_256(pk)
    }

    fun addr_of(k: &Key): address { from_bcs::to_address(auth_of(k.pk)) }

    /// Tai khoan o dung dia chi suy tu `k`, chua co DID.
    fun bare(k: &Key): signer { account::create_account_from_ed25519_public_key(k.pk) }

    /// Nhu `bare`, co DID ACTIVE.
    fun user(k: &Key): signer {
        let s = bare(k);
        t::register(&s);
        s
    }

    fun message(seq: u64, originator: address, current_auth: address, new_pk: vector<u8>): vector<u8> {
        let m = bcs::to_bytes(&@0x1);
        vector::append(&mut m, bcs::to_bytes(&b"account"));
        vector::append(&mut m, bcs::to_bytes(&b"RotationProofChallenge"));
        vector::append(&mut m, bcs::to_bytes(&seq));
        vector::append(&mut m, bcs::to_bytes(&originator));
        vector::append(&mut m, bcs::to_bytes(&current_auth));
        vector::append(&mut m, bcs::to_bytes(&new_pk));
        m
    }

    fun sign(k: &Key, m: vector<u8>): vector<u8> {
        ed25519::signature_to_bytes(&ed25519::sign_arbitrary_bytes(&k.sk, m))
    }

    /// Hai chu ky chung minh dung cho lan doi from -> to cua `a` o so thu tu hien tai.
    fun proofs(a: address, from: &Key, to: &Key): (vector<u8>, vector<u8>) {
        let m = message(account::get_sequence_number(a), a, addr_of(from), to.pk);
        (sign(from, m), sign(to, m))
    }

    fun rotate(s: &signer, from: &Key, to: &Key) {
        let (p1, p2) = proofs(signer::address_of(s), from, to);
        key_history::rotate_key(s, from.pk, to.pk, p1, p2);
    }

    /// Doi khoa NGOAI module: goi thang framework.
    fun rotate_outside(s: &signer, from: &Key, to: &Key) {
        let (p1, p2) = proofs(signer::address_of(s), from, to);
        account::rotate_authentication_key(s, 0, from.pk, 0, to.pk, p1, p2);
    }

    fun assert_period(a: address, i: u64, pk: vector<u8>, from: u64, to: u64, exact: bool) {
        let h = key_history::get_key_history(a);
        let (p, f, e, x) = key_history::period_fields(vector::borrow(&h, i));
        assert!(p == pk, 100);
        assert!(f == from, 101);
        assert!(e == to, 102);
        assert!(x == exact, 103);
    }

    fun periods(a: address): u64 { vector::length(&key_history::get_key_history(a)) }

    fun assert_current(a: address, state: u8, pk: vector<u8>, auth: vector<u8>) {
        let (s, p, k) = key_history::get_current_key(a);
        assert!(s == state, 110);
        assert!(p == pk, 111);
        assert!(k == auth, 112);
    }

    fun assert_key_at(a: address, time: u64, has: bool, status: u8, pk: vector<u8>) {
        let (h, s, p) = key_history::get_key_at(a, time);
        assert!(h == has, 120);
        assert!(s == status, 121);
        assert!(p == pk, 122);
    }

    fun check(a: address, k: &Key, time: u64): u8 { key_history::check_key_at(a, k.pk, time) }

    // ===================== Chua co lich su =====================

    #[test]
    fun no_history_native_key_is_valid_at_any_time() {
        world();
        let (k0, other) = (new_key(), new_key());
        let a = signer::address_of(&user(&k0));
        assert!(periods(a) == 0, 0);
        assert_current(a, NATIVE, vector[], auth_of(k0.pk));
        assert_key_at(a, 0, false, YES, vector[]);
        assert!(check(a, &k0, 0) == YES && check(a, &k0, t::now()) == YES, 1);
        assert!(check(a, &other, t::now()) == NO, 2);
    }

    #[test]
    fun no_history_unknown_address_never_aborts() {
        world();
        let k = new_key();
        let a = addr_of(&k);
        assert_current(a, NATIVE, vector[], bcs::to_bytes(&a));
        assert!(check(a, &k, 5) == YES, 0);
        let (found, owner, current) = key_history::find_owner_by_key(k.pk);
        assert!(!found && owner == a && current, 1);
    }

    #[test]
    fun no_resource_views_default() {
        // Truoc khi nang cap goi: chua co KeyHistories.
        genesis::setup();
        let k = new_key();
        let a = signer::address_of(&bare(&k));
        assert!(periods(a) == 0, 0);
        assert_current(a, NATIVE, vector[], auth_of(k.pk));
        assert!(check(a, &k, 1) == YES, 1);
        let (found, owner, current) = key_history::find_owner_by_key(k.pk);
        assert!(!found && owner == a && current, 2);
    }

    // ===================== Doi khoa thanh cong =====================

    #[test]
    fun rotate_changes_auth_key_keeps_address_and_did() {
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        rotate(&s, &k0, &k1);
        assert!(account::get_authentication_key(a) == auth_of(k1.pk), 0);
        assert!(did_registry::has_active_did(a), 1);
        assert_current(a, TRACKED, k1.pk, auth_of(k1.pk));
        assert!(periods(a) == 2, 2);
        assert_period(a, 0, k0.pk, 0, t::t0(), true);
        assert_period(a, 1, k1.pk, t::t0(), 0, true);
        assert!(event::was_event_emitted(&key_history::key_rotated_event(a, k0.pk, k1.pk, false, t::t0())), 3);
    }

    #[test]
    fun rotate_three_keys_each_valid_only_in_its_period() {
        world();
        let (k0, k1, k2) = (new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        let t1 = t::t0() + 100;
        let t2 = t::t0() + 300;
        t::advance(100);
        rotate(&s, &k0, &k1);
        t::advance(200);
        rotate(&s, &k1, &k2);
        t::advance(50);
        assert!(periods(a) == 3, 0);
        assert_period(a, 0, k0.pk, 0, t1, true);
        assert_period(a, 1, k1.pk, t1, t2, true);
        assert_period(a, 2, k2.pk, t2, 0, true);

        // get_key_at: nua mo, dung giay doi thi khoa moi.
        assert_key_at(a, 0, true, YES, k0.pk);
        assert_key_at(a, t1 - 1, true, YES, k0.pk);
        assert_key_at(a, t1, true, YES, k1.pk);
        assert_key_at(a, t2 - 1, true, YES, k1.pk);
        assert_key_at(a, t2, true, YES, k2.pk);
        assert_key_at(a, t2 + 1000, true, YES, k2.pk);

        // check_key_at: hai dau khoang deu tinh, ngoai khoang thi khong.
        assert!(check(a, &k0, t1) == YES && check(a, &k0, t1 + 1) == NO, 1);
        assert!(check(a, &k1, t1 - 1) == NO && check(a, &k1, t1) == YES, 2);
        assert!(check(a, &k1, t2) == YES && check(a, &k1, t2 + 1) == NO, 3);
        assert!(check(a, &k2, t2 - 1) == NO && check(a, &k2, t2) == YES, 4);
    }

    #[test]
    fun rotate_twice_in_same_second_both_keys_match_that_second() {
        world();
        let (k0, k1, k2) = (new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        rotate(&s, &k0, &k1);
        rotate(&s, &k1, &k2);
        assert_period(a, 1, k1.pk, t::t0(), t::t0(), true);
        assert!(check(a, &k1, t::t0()) == YES && check(a, &k1, t::t0() + 1) == NO, 0);
        assert_key_at(a, t::t0(), true, YES, k2.pk);
    }

    #[test]
    fun proof_is_bound_to_current_sequence_number() {
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        account::set_sequence_number(a, 7);
        rotate(&s, &k0, &k1); // proofs() ky voi so thu tu 7
        assert_current(a, TRACKED, k1.pk, auth_of(k1.pk));
    }

    #[test]
    fun rotate_revokes_rotation_capability_offer() {
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        account::set_rotation_capability_offer(a, t::random1_addr());
        rotate(&s, &k0, &k1);
        assert!(!account::is_rotation_capability_offered(a), 0);
    }

    #[test]
    fun rotate_revokes_signer_capability_offer() {
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        account::set_signer_capability_offer(a, t::random1_addr());
        rotate(&s, &k0, &k1);
        assert!(!account::is_signer_capability_offered(a), 0);
    }

    #[test]
    fun other_address_is_not_affected() {
        world();
        let (k0, k1, b0) = (new_key(), new_key(), new_key());
        let s = user(&k0);
        let b = signer::address_of(&user(&b0));
        rotate(&s, &k0, &k1);
        assert!(periods(b) == 0 && check(b, &b0, t::now()) == YES, 0);
        assert!(check(b, &k1, t::now()) == NO && check(b, &k0, t::now()) == NO, 1);
    }

    // ===================== Khoi phuc vi: khoa -> dia chi =====================

    #[test]
    fun find_owner_after_rotation() {
        world();
        let (k0, k1, stranger) = (new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        rotate(&s, &k0, &k1);
        let (f1, o1, c1) = key_history::find_owner_by_key(k1.pk);
        assert!(f1 && o1 == a && c1, 0);
        // 12 tu cu: van ra dung dia chi nhung bao khoa da bi thay.
        let (f0, o0, c0) = key_history::find_owner_by_key(k0.pk);
        assert!(f0 && o0 == a && !c0, 1);
        let (f2, o2, _) = key_history::find_owner_by_key(stranger.pk);
        assert!(!f2 && o2 == addr_of(&stranger), 2);
    }

    #[test]
    #[expected_failure(abort_code = 2020, location = vnu::key_history)]
    fun find_owner_wrong_length() {
        world();
        key_history::find_owner_by_key(t::bytes(31, 1));
    }

    // ===================== Tu choi =====================

    #[test]
    #[expected_failure(abort_code = 2020, location = vnu::key_history)]
    fun rotate_new_key_wrong_length() {
        world();
        let k0 = new_key();
        // Chua co DID: do dai phai duoc kiem TRUOC DID.
        key_history::rotate_key(&bare(&k0), k0.pk, t::bytes(33, 1), vector[], vector[]);
    }

    #[test]
    #[expected_failure(abort_code = 2020, location = vnu::key_history)]
    fun rotate_old_key_wrong_length() {
        world();
        let k0 = new_key();
        key_history::rotate_key(&bare(&k0), t::bytes(31, 1), k0.pk, vector[], vector[]);
    }

    #[test]
    #[expected_failure(abort_code = 2003, location = vnu::key_history)]
    fun rotate_without_did() {
        world();
        let (k0, k1) = (new_key(), new_key());
        rotate(&bare(&k0), &k0, &k1);
    }

    #[test]
    #[expected_failure(abort_code = 2003, location = vnu::key_history)]
    fun rotate_with_suspended_did() {
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        did_registry::suspend_own_did(&s);
        rotate(&s, &k0, &k1);
    }

    #[test]
    #[expected_failure(abort_code = 2021, location = vnu::key_history)]
    fun rotate_to_same_key() {
        world();
        let k0 = new_key();
        rotate(&user(&k0), &k0, &k0);
    }

    #[test]
    #[expected_failure(abort_code = 2021, location = vnu::key_history)]
    fun rotate_to_same_key_after_outside_rotation() {
        // Khoa dang dung khong co trong lich su va khong phai khoa goc: chi phep so voi khoa cu chan.
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        rotate_outside(&s, &k0, &k1);
        rotate(&s, &k1, &k1);
    }

    #[test]
    #[expected_failure(abort_code = 2021, location = vnu::key_history)]
    fun rotate_back_to_previous_key() {
        world();
        let (k0, k1, k2) = (new_key(), new_key(), new_key());
        let s = user(&k0);
        rotate(&s, &k0, &k1);
        rotate(&s, &k1, &k2);
        rotate(&s, &k2, &k1);
    }

    #[test]
    #[expected_failure(abort_code = 2021, location = vnu::key_history)]
    fun rotate_back_to_native_key_after_outside_rotation() {
        // Lich su chua he biet k0; van phai tu choi vi k0 la khoa suy ra dia chi.
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        rotate_outside(&s, &k0, &k1);
        rotate(&s, &k1, &k0);
    }

    #[test]
    #[expected_failure(abort_code = 2022, location = vnu::key_history)]
    fun rotate_to_key_in_history_of_other_address() {
        world();
        let (a0, b0, b1, b2) = (new_key(), new_key(), new_key(), new_key());
        let b = user(&b0);
        rotate(&b, &b0, &b1);
        rotate(&b, &b1, &b2); // b1 da bi thay: framework KHONG con giu anh xa, chi module chan
        rotate(&user(&a0), &a0, &b1);
    }

    #[test]
    #[expected_failure(abort_code = 2022, location = vnu::key_history)]
    fun rotate_to_native_key_of_other_did() {
        world();
        let (a0, b0) = (new_key(), new_key());
        user(&b0);
        rotate(&user(&a0), &a0, &b0);
    }

    #[test]
    #[expected_failure(abort_code = 2022, location = vnu::key_history)]
    fun rotate_to_native_key_of_suspended_did() {
        world();
        let (a0, b0) = (new_key(), new_key());
        did_registry::suspend_own_did(&user(&b0));
        rotate(&user(&a0), &a0, &b0);
    }

    #[test]
    fun rotate_up_to_limit_then_refused() {
        world();
        let k = new_key();
        let s = user(&k);
        let a = signer::address_of(&s);
        let i = 0;
        while (i < 31) {
            let next = new_key();
            rotate(&s, &k, &next);
            k = next;
            i = i + 1;
        };
        assert!(periods(a) == 32, 0);
        assert_current(a, TRACKED, k.pk, auth_of(k.pk));
    }

    #[test]
    #[expected_failure(abort_code = 2023, location = vnu::key_history)]
    fun rotate_over_limit() {
        world();
        let k = new_key();
        let s = user(&k);
        let i = 0;
        while (i < 31) {
            let next = new_key();
            rotate(&s, &k, &next);
            k = next;
            i = i + 1;
        };
        rotate(&s, &k, &new_key());
    }

    // --- framework chan: khoa cu sai, chu ky sai, phat lai ---

    #[test]
    #[expected_failure(abort_code = 262151, location = aptos_framework::account)]
    fun rotate_with_wrong_old_key() {
        world();
        let (k0, k1, x) = (new_key(), new_key(), new_key());
        rotate(&user(&k0), &x, &k1);
    }

    #[test]
    #[expected_failure(abort_code = 65544, location = aptos_framework::account)]
    fun rotate_without_consent_of_old_key() {
        world();
        let (k0, k1, x) = (new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        let m = message(0, a, addr_of(&k0), k1.pk);
        key_history::rotate_key(&s, k0.pk, k1.pk, sign(&x, m), sign(&k1, m));
    }

    #[test]
    #[expected_failure(abort_code = 65544, location = aptos_framework::account)]
    fun rotate_without_proof_of_new_key() {
        // Chiem khoa cong khai cua nguoi khac: khong co khoa rieng thi khong ghi duoc.
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        let m = message(0, a, addr_of(&k0), k1.pk);
        key_history::rotate_key(&s, k0.pk, k1.pk, sign(&k0, m), sign(&k0, m));
    }

    #[test]
    #[expected_failure(abort_code = 65544, location = aptos_framework::account)]
    fun rotate_with_stale_sequence_number() {
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        let (p1, p2) = proofs(signer::address_of(&s), &k0, &k1);
        account::set_sequence_number(signer::address_of(&s), 1);
        key_history::rotate_key(&s, k0.pk, k1.pk, p1, p2);
    }

    #[test]
    fun applied_check_passes_for_real_key() {
        world();
        let k0 = new_key();
        key_history::assert_applied_for_test(signer::address_of(&user(&k0)), k0.pk);
    }

    #[test]
    #[expected_failure(abort_code = 2024, location = vnu::key_history)]
    fun applied_check_aborts_when_chain_key_differs() {
        world();
        let (k0, k1) = (new_key(), new_key());
        key_history::assert_applied_for_test(signer::address_of(&user(&k0)), k1.pk);
    }

    // ===================== Doi khoa ngoai module (lich su lech khoa that) =====================

    #[test]
    fun outside_rotation_without_history_is_reported_as_drift() {
        world();
        let (k0, k1, x) = (new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        rotate_outside(&s, &k0, &k1);
        assert_current(a, DRIFTED, vector[], auth_of(k1.pk));
        assert_key_at(a, t::now(), false, UNCERTAIN, vector[]);
        assert!(check(a, &k0, 5) == UNCERTAIN && check(a, &k1, 5) == UNCERTAIN && check(a, &x, 5) == NO, 0);
        let (found, _, current) = key_history::find_owner_by_key(k0.pk);
        assert!(!found && !current, 1);
    }

    #[test]
    fun outside_rotation_after_history_is_reported_as_drift() {
        world();
        let (k0, k1, k2, x) = (new_key(), new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        rotate(&s, &k0, &k1);
        t::advance(100);
        rotate_outside(&s, &k1, &k2);
        let now = t::now();
        assert_current(a, DRIFTED, vector[], auth_of(k2.pk));
        assert_key_at(a, now, true, UNCERTAIN, k1.pk);
        assert!(check(a, &k1, now) == UNCERTAIN && check(a, &k2, now) == UNCERTAIN, 0);
        assert!(check(a, &k2, t::t0() - 1) == NO && check(a, &x, now) == NO, 1);
        // Khoang da dong truoc do khong bi anh huong.
        assert!(check(a, &k0, t::t0() - 1) == YES && check(a, &k0, now) == NO, 2);
        assert_key_at(a, t::t0() - 1, true, YES, k0.pk);
    }

    #[test]
    fun rotate_after_outside_rotation_records_uncertain_periods() {
        world();
        let (k0, k1, k2, k3) = (new_key(), new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        rotate(&s, &k0, &k1);
        t::advance(100);
        rotate_outside(&s, &k1, &k2);
        t::advance(100);
        let now = t::now();
        rotate(&s, &k2, &k3);
        assert!(event::was_event_emitted(&key_history::key_rotated_event(a, k2.pk, k3.pk, true, now)), 0);
        assert!(periods(a) == 4, 1);
        assert_period(a, 0, k0.pk, 0, t::t0(), true);
        assert_period(a, 1, k1.pk, t::t0(), now, false);
        assert_period(a, 2, k2.pk, t::t0(), now, false);
        assert_period(a, 3, k3.pk, now, 0, true);
        assert!(check(a, &k1, now - 1) == UNCERTAIN && check(a, &k2, now - 1) == UNCERTAIN, 2);
        assert!(check(a, &k1, now + 1) == NO && check(a, &k2, now + 1) == NO, 3);
        assert!(check(a, &k3, now) == YES && check(a, &k3, now - 1) == NO, 4);
        assert_current(a, TRACKED, k3.pk, auth_of(k3.pk));
        let (found, owner, current) = key_history::find_owner_by_key(k2.pk);
        assert!(found && owner == a && !current, 5);
    }

    #[test]
    fun first_rotate_after_outside_rotation_keeps_native_key_uncertain() {
        world();
        let (k0, k1, k2, x) = (new_key(), new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        rotate_outside(&s, &k0, &k1);
        t::advance(10);
        let now = t::now();
        rotate(&s, &k1, &k2);
        assert!(periods(a) == 2, 0);
        assert_period(a, 0, k1.pk, 0, now, false);
        assert_period(a, 1, k2.pk, now, 0, true);
        assert!(check(a, &k0, now) == UNCERTAIN && check(a, &k0, now + 1) == NO, 1);
        assert!(check(a, &k1, now) == UNCERTAIN && check(a, &x, 5) == NO, 2);
    }

    #[test]
    fun outside_return_to_recorded_key_clears_drift() {
        // Doi ra ngoai roi quay lai dung khoa lich su ghi: chuoi lai khop lich su.
        world();
        let (k0, k1, k2) = (new_key(), new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        rotate(&s, &k0, &k1);
        rotate_outside(&s, &k1, &k2);
        rotate_outside(&s, &k2, &k1);
        assert_current(a, TRACKED, k1.pk, auth_of(k1.pk));
    }

    #[test]
    fun outside_rotation_to_retired_key_of_other_address_keeps_index_owner() {
        // a doi ngoai module sang khoa da thoi dung cua b, roi doi tiep qua module: chi muc khong cuop khoa cua b.
        world();
        let (a0, a1, b0, b1) = (new_key(), new_key(), new_key(), new_key());
        let sb = user(&b0);
        rotate(&sb, &b0, &b1);
        let sa = user(&a0);
        let a = signer::address_of(&sa);
        rotate_outside(&sa, &a0, &b0);
        rotate(&sa, &b0, &a1);
        let (_, owner, _) = key_history::find_owner_by_key(b0.pk);
        assert!(owner == signer::address_of(&sb), 0);
        assert_current(a, TRACKED, a1.pk, auth_of(a1.pk));
    }

    // ===================== did_registry::has_did =====================

    #[test]
    fun has_did_covers_every_status() {
        world();
        let (k0, k1) = (new_key(), new_key());
        let s = user(&k0);
        let a = signer::address_of(&s);
        assert!(did_registry::has_did(a) && !did_registry::has_did(addr_of(&k1)), 0);
        did_registry::suspend_own_did(&s);
        assert!(did_registry::has_did(a) && !did_registry::has_active_did(a), 1);
    }

    // ===================== verifier_view::get_verify_bundle_multi: khoa =====================

    fun tail_from(v: &vector<u8>, from: u64): vector<u8> {
        let out = vector[];
        let i = from;
        while (i < vector::length(v)) { vector::push_back(&mut out, *vector::borrow(v, i)); i = i + 1; };
        out
    }

    fun head(v: &vector<u8>, n: u64): vector<u8> {
        let out = vector[];
        let i = 0;
        while (i < n) { vector::push_back(&mut out, *vector::borrow(v, i)); i = i + 1; };
        out
    }

    /// Phan dau cua bcs(VerifyBundleMulti) cho MOT goc: holder (did active, trang thai khoa, khoa xac thuc)
    /// ++ [1 goc] ++ BatchStatus ++ valid_at_anchor ++ window_index ++ khoa don vi luc neo (co lich su,
    /// trang thai, khoa). Ghep tu cac view doc lap (key_history, get_batch_status), khong tu bundle.
    fun expected_prefix(holder: address, root: vector<u8>): vector<u8> {
        let (hstate, _, hauth) = key_history::get_current_key(holder);
        let batches = bcs::to_bytes(&verifier_view::get_batch_status(vector[root]));
        let (found, issuer, _, _, _, anchored_at, _, _, _, _) = vc_anchor::get_root(root);
        // Goc chua neo: dac ta ghi (valid = true, window_index = u64::MAX, khong co khoa: false, 0, []).
        let (valid, idx, has_h, kstatus, kpk) = if (found) {
            let (v, ix) = trust_window::issuer_valid_at(issuer, anchored_at);
            let (hh, ks, pk) = key_history::get_key_at(issuer, anchored_at);
            (v, ix, hh, ks, pk)
        } else {
            (true, 18446744073709551615, false, 0u8, vector[])
        };
        let out = bcs::to_bytes(&did_registry::has_active_did(holder));
        vector::append(&mut out, bcs::to_bytes(&hstate));
        vector::append(&mut out, bcs::to_bytes(&hauth));
        vector::push_back(&mut out, 1u8);
        vector::append(&mut out, tail_from(&batches, 1));
        vector::append(&mut out, bcs::to_bytes(&valid));
        vector::append(&mut out, bcs::to_bytes(&idx));
        vector::append(&mut out, bcs::to_bytes(&has_h));
        vector::append(&mut out, bcs::to_bytes(&kstatus));
        vector::append(&mut out, bcs::to_bytes(&kpk));
        out
    }

    fun assert_bundle_prefix(holder: address, root: vector<u8>, code: u64) {
        let want = expected_prefix(holder, root);
        let got = bcs::to_bytes(&verifier_view::get_verify_bundle_multi(holder, vector[root]));
        assert!(head(&got, vector::length(&want)) == want, code);
    }

    #[test]
    fun bundle_multi_uses_anchor_time_for_issuer_key_and_now_for_holder_key() {
        world();
        let (i0, i1, h0, h1) = (new_key(), new_key(), new_key(), new_key());
        let issuer = user(&i0);
        let holder = user(&h0);
        let (ia, ha) = (signer::address_of(&issuer), signer::address_of(&holder));
        authority::approve_issuer(&t::signer_of(t::root_addr()), ia, t::bachelor(), b"", b"", 0);
        t::anchor(&issuer, t::bachelor(), 5);
        t::advance(100);
        rotate(&issuer, &i0, &i1);
        rotate(&holder, &h0, &h1);
        t::advance(100);

        // Van bang neo truoc khi doi khoa: khoa don vi luc neo la khoa CU i0; khoa nguoi giu la khoa MOI h1.
        let root = t::hash(5);
        let (_, _, _, _, _, at5, _, _, _, _) = vc_anchor::get_root(root);
        let (_, _, k5) = key_history::get_key_at(ia, at5);
        assert!(k5 == i0.pk, 0);
        let (_, hpk, hauth) = key_history::get_current_key(ha);
        assert!(hpk == h1.pk && hauth == auth_of(h1.pk), 1);
        assert_bundle_prefix(ha, root, 2);

        // Van bang neo sau khi doi khoa: khoa luc neo la khoa MOI i1. Quyen cap van con sau khi doi khoa.
        t::anchor(&issuer, t::bachelor(), 6);
        root = t::hash(6);
        let (_, _, _, _, _, at6, _, _, _, _) = vc_anchor::get_root(root);
        let (_, _, k6) = key_history::get_key_at(ia, at6);
        assert!(k6 == i1.pk, 3);
        assert_bundle_prefix(ha, root, 4);

        // Goc la: khong abort, phan khoa don vi = (false, 0, []).
        root = t::hash(7);
        assert_bundle_prefix(ha, root, 5);
        let got = verifier_view::get_verify_bundle_multi(ha, vector[root]);
        let bytes = bcs::to_bytes(&got);
        // holder: true, state, khoa; 1 goc khong ton tai; 0 don vi o cuoi (bcs vector rong = 0x00).
        assert!(*vector::borrow(&bytes, vector::length(&bytes) - 1) == 0u8, 6);
    }
}
