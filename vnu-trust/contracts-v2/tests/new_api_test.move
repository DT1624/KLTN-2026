// Dac ta 03/12/2026, muc C5 (L-3): entry authority::renew_issuer(caller, issuer, expires_at).
// Tep rieng vi goi ham chua ton tai. Quy uoc (fixer theo, mirror set_issuer_status):
//   - nguoi goi khong phai admin/root (ke ca issuer tu gia han): E_ADMIN_NOT_ACTIVE 1010
//     voi tai khoan co DID (did_not_active 2003 neu khong co DID);
//   - issuer cap duoi: chi cha hien hanh (hoac root/admin tuy fixer; test chi kiem cha) gia han;
//   - suspended: E_ISSUER_NOT_ACTIVE 1006; revoked: E_ISSUER_ALREADY_REVOKED 1008;
//   - han moi == 0, <= now, <= han cu, hoac cap duoi vuot han cha: E_ISSUER_CAP_EXPIRED 1012;
//   - issuer khong ton tai: E_ISSUER_NOT_FOUND 1005;
//   - su kien: authority::issuer_renewed_event(issuer, by, expires_at, at) (ham test_only
//     fixer them, giong issuer_approved_event).
#[test_only]
module vnu::new_api_test {
    use aptos_framework::event;
    use vnu::authority;
    use vnu::errors;
    use vnu::vc_anchor;
    use vnu::test_utils as t;

    fun exp(): u64 { t::t0() + 100 }

    fun expires_of(addr: address): u64 {
        let (_, _, _, _, _, _, _, e, _, _, _) = authority::record_fields(&authority::issuer_record(addr));
        e
    }

    #[test]
    fun admin_renews_expired_issuer_keeps_record_and_mask() {
        let root = t::setup();
        let _ = t::admin(&root, t::admin1_addr());
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor() | t::master(), exp());
        let (_, ver0, by0, at0, mask0, _, _, _, _, _, _) = authority::record_fields(&authority::issuer_record(t::issuer1_addr()));
        let roles0 = authority::total_roles();
        t::advance(200);
        let adm = t::signer_of(t::admin1_addr());
        authority::renew_issuer(&adm, t::issuer1_addr(), t::now() + 1000);
        let (_, ver1, by1, at1, mask1, _, _, e1, st, _, _) = authority::record_fields(&authority::issuer_record(t::issuer1_addr()));
        // Cung ban ghi: khong them ban ghi, phien ban, nguoi cap, thoi diem cap, mat na giu nguyen.
        assert!(authority::total_roles() == roles0, 0);
        assert!(ver1 == ver0 && by1 == by0 && at1 == at0 && mask1 == mask0, 1);
        assert!(e1 == t::now() + 1000 && st == t::role_active(), 2);
        assert!(authority::is_active_issuer(t::issuer1_addr()), 3);
        vc_anchor::anchor_batch(&i, t::hash(1), t::master(), vector[0]);
    }

    #[test]
    fun root_renews_live_issuer_and_emits_event() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        t::advance(10);
        authority::renew_issuer(&root, t::issuer1_addr(), exp() + 500);
        assert!(expires_of(t::issuer1_addr()) == exp() + 500, 0);
        assert!(event::was_event_emitted(&authority::issuer_renewed_event(
            t::issuer1_addr(), t::root_addr(), exp() + 500, t::t0() + 10)), 1);
    }

    #[test]
    fun parent_renews_sub_issuer_and_sub_stays_usable() {
        let root = t::setup();
        let p = t::delegator(&root, t::issuer1_addr(), t::bachelor(), exp());
        let s = t::sub_issuer(&p, t::issuer2_addr(), t::bachelor(), exp());
        t::advance(200);
        // Ca cha lan con deu het han: gia han cha (root) roi con (cha).
        authority::renew_issuer(&root, t::issuer1_addr(), t::now() + 1000);
        authority::renew_issuer(&p, t::issuer2_addr(), t::now() + 900);
        assert!(expires_of(t::issuer2_addr()) == t::now() + 900, 0);
        // Lien ket cha con nguyen (id ban ghi cha khong doi): con neo duoc.
        vc_anchor::anchor_batch(&s, t::hash(1), t::bachelor(), vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun parent_cannot_renew_sub_beyond_own_expiry() {
        let root = t::setup();
        let p = t::delegator(&root, t::issuer1_addr(), t::bachelor(), exp());
        t::sub_issuer(&p, t::issuer2_addr(), t::bachelor(), exp() - 50);
        authority::renew_issuer(&p, t::issuer2_addr(), exp() + 1);
    }

    #[test]
    fun parent_may_renew_sub_up_to_own_expiry() {
        let root = t::setup();
        let p = t::delegator(&root, t::issuer1_addr(), t::bachelor(), exp());
        t::sub_issuer(&p, t::issuer2_addr(), t::bachelor(), exp() - 50);
        authority::renew_issuer(&p, t::issuer2_addr(), exp());
        assert!(expires_of(t::issuer2_addr()) == exp(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun outsider_cannot_renew() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        let o = t::user(t::random1_addr());
        authority::renew_issuer(&o, t::issuer1_addr(), exp() + 10);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun issuer_cannot_renew_itself() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        authority::renew_issuer(&i, t::issuer1_addr(), exp() + 10);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun other_issuer_cannot_renew_issuer() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        let j = t::issuer(&root, t::issuer2_addr(), t::bachelor(), exp());
        authority::renew_issuer(&j, t::issuer1_addr(), exp() + 10);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ADMIN_NOT_ACTIVE, location = authority)]
    fun delegator_cannot_renew_issuer_it_did_not_grant() {
        let root = t::setup();
        let d = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::issuer(&root, t::issuer2_addr(), t::bachelor(), exp());
        authority::renew_issuer(&d, t::issuer2_addr(), exp() + 10);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_ACTIVE, location = authority)]
    fun cannot_renew_suspended_issuer() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        authority::suspend_issuer(&root, t::issuer1_addr(), b"x");
        authority::renew_issuer(&root, t::issuer1_addr(), exp() + 10);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_ALREADY_REVOKED, location = authority)]
    fun cannot_renew_revoked_issuer() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        authority::revoke_issuer(&root, t::issuer1_addr(), b"x");
        authority::renew_issuer(&root, t::issuer1_addr(), exp() + 10);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_NOT_FOUND, location = authority)]
    fun cannot_renew_unknown_issuer() {
        let root = t::setup();
        t::user(t::issuer1_addr());
        authority::renew_issuer(&root, t::issuer1_addr(), exp() + 10);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun renew_rejects_expiry_not_after_now() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        t::advance(500);
        // Han moi == now: khong con hieu luc.
        authority::renew_issuer(&root, t::issuer1_addr(), t::now());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun renew_rejects_expiry_not_after_old() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp() + 1000);
        // Han moi > now nhung < han cu: khong phai gia han.
        authority::renew_issuer(&root, t::issuer1_addr(), exp());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun renew_rejects_expiry_equal_to_old() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        authority::renew_issuer(&root, t::issuer1_addr(), exp());
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun renew_rejects_zero_expiry() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        // Quy uoc: gia han luon la mot thoi diem cu the; 0 (vinh vien) khong hop le (han moi > now).
        authority::renew_issuer(&root, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun renew_rejects_when_old_expiry_is_unlimited() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        // Han cu = vo han: moi han huu han deu ngan hon, khong phai gia han.
        authority::renew_issuer(&root, t::issuer1_addr(), t::now() + 1000);
    }

    // --- Bo sung 92.4: admin vuot han cha, cha da thu hoi, nguoi la co/khong DID ---

    #[test]
    #[expected_failure(abort_code = errors::E_ISSUER_CAP_EXPIRED, location = authority)]
    fun admin_cannot_renew_sub_beyond_parent_expiry() {
        let root = t::setup();
        let _ = t::admin(&root, t::admin1_addr());
        let p = t::delegator(&root, t::issuer1_addr(), t::bachelor(), exp());
        t::sub_issuer(&p, t::issuer2_addr(), t::bachelor(), exp() - 50);
        let adm = t::signer_of(t::admin1_addr());
        // Han moi > han cu (dung ly do 1012 la "vuot han cha", khong phai "<= han cu").
        authority::renew_issuer(&adm, t::issuer2_addr(), exp() + 1);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DELEGATOR_NOT_ACTIVE, location = authority)]
    fun cannot_renew_sub_whose_parent_is_revoked() {
        let root = t::setup();
        let p = t::delegator(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::sub_issuer(&p, t::issuer2_addr(), t::bachelor(), exp());
        authority::revoke_issuer(&root, t::issuer1_addr(), b"x");
        authority::renew_issuer(&root, t::issuer2_addr(), exp() + 10);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_DID_NOT_ACTIVE, location = authority)]
    fun stranger_without_did_cannot_renew() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        let o = t::signer_of(t::random1_addr());
        authority::renew_issuer(&o, t::issuer1_addr(), exp() + 10);
    }

    #[test]
    fun renew_cannot_change_mask() {
        let root = t::setup();
        t::issuer(&root, t::issuer1_addr(), t::bachelor(), exp());
        authority::renew_issuer(&root, t::issuer1_addr(), exp() + 10);
        let (_, _, _, _, mask, _, _, e, _, _, _) = authority::record_fields(&authority::issuer_record(t::issuer1_addr()));
        assert!(mask == t::bachelor() && e == exp() + 10, 0);
    }
}
