// Dac ta 03/12/2026 (C3, L-4): anchor_batch va reissue chi nhan DUNG MOT trong
// 1,2,4,8,16. Bit 32 chi la quyen uy quyen trong mat na vai tro, khong phai loai van bang.
// Ma loi: E_INVALID_VC_TYPE (1020) tai vc_anchor (da co san).
#[test_only]
module vnu::vc_type_single_test {
    use vnu::authority;
    use vnu::errors;
    use vnu::vc_anchor;
    use vnu::test_utils as t;

    /// Issuer co du 5 loai + bit uy quyen 32 (do root cap).
    fun full_delegator(root: &signer): signer {
        t::delegator(root, t::issuer1_addr(), 1 | 2 | 4 | 8 | 16, 0)
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_delegation_bit_32_even_if_issuer_holds_it() {
        let root = t::setup();
        let d = full_delegator(&root);
        vc_anchor::anchor_batch(&d, t::hash(1), 32, vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_vc_type_0() {
        let root = t::setup();
        let d = full_delegator(&root);
        vc_anchor::anchor_batch(&d, t::hash(1), 0, vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_vc_type_3() {
        let root = t::setup();
        let d = full_delegator(&root);
        vc_anchor::anchor_batch(&d, t::hash(1), 3, vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_vc_type_64() {
        let root = t::setup();
        let d = full_delegator(&root);
        vc_anchor::anchor_batch(&d, t::hash(1), 64, vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun anchor_rejects_vc_type_33_bit_32_plus_another() {
        let root = t::setup();
        let d = full_delegator(&root);
        vc_anchor::anchor_batch(&d, t::hash(1), 33, vector[0]);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun reissue_rejects_delegation_bit_32() {
        let root = t::setup();
        let d = full_delegator(&root);
        t::anchor(&d, 1, 1, 0);
        vc_anchor::reissue(&d, t::hash(2), 32, 1, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun reissue_rejects_vc_type_0() {
        let root = t::setup();
        let d = full_delegator(&root);
        t::anchor(&d, 1, 1, 0);
        vc_anchor::reissue(&d, t::hash(2), 0, 1, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun reissue_rejects_vc_type_3() {
        let root = t::setup();
        let d = full_delegator(&root);
        t::anchor(&d, 1, 1, 0);
        vc_anchor::reissue(&d, t::hash(2), 3, 1, t::issuer1_addr(), 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_VC_TYPE, location = vc_anchor)]
    fun reissue_rejects_vc_type_64() {
        let root = t::setup();
        let d = full_delegator(&root);
        t::anchor(&d, 1, 1, 0);
        vc_anchor::reissue(&d, t::hash(2), 64, 1, t::issuer1_addr(), 0);
    }

    #[test]
    fun each_of_the_five_real_types_anchors_and_reissues() {
        let root = t::setup();
        let d = full_delegator(&root);
        let types = vector[1u64, 2, 4, 8, 16];
        let k = 0;
        while (k < 5) {
            let ty = *std::vector::borrow(&types, k);
            // Chi so 2k: neo; 2k+1: cap lai chi so 2k.
            vc_anchor::anchor_batch(&d, t::hash((k as u8) + 10), ty, vector[2 * k]);
            vc_anchor::reissue(&d, t::hash((k as u8) + 50), ty, 2 * k + 1, t::issuer1_addr(), 2 * k);
            k = k + 1;
        };
        let (e1, _, _, _, _, _, _) = vc_anchor::get_root(t::hash(10));
        let (e2, _, _, _, _, _, _) = vc_anchor::get_root(t::hash(54));
        assert!(e1 && e2, 0);
    }

    #[test]
    fun delegation_bit_still_delegates_as_before() {
        let root = t::setup();
        let d = full_delegator(&root);
        let s = t::sub_issuer(&d, t::issuer2_addr(), 1 | 2, 0);
        assert!(authority::can_delegate(t::issuer1_addr()), 0);
        assert!(!authority::can_delegate(t::issuer2_addr()), 1);
        vc_anchor::anchor_batch(&s, t::hash(1), 2, vector[0]);
        t::anchor(&d, 16, 2, 1);
    }
}
