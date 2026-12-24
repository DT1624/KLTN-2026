// Dac ta v3 (THIET-KE-V3 muc 3.2): RootRecord co kich thuoc co dinh {issuer, vc_type, start, count,...};
// chi so cua lo la dai lien tuc [start, start + count) bat dau tai next_index luc neo.
// Tep nay thay cho get_root_indices (v2, da bo): doc dai bang vc_anchor::get_root.
#[test_only]
module vnu::batch_index_test {
    use vnu::errors;
    use vnu::status_list;
    use vnu::vc_anchor;
    use vnu::test_utils as t;

    /// (start, count) cua goc, doc tu get_root.
    fun range_of(root: vector<u8>): (u64, u64) {
        let (_, _, _, start, count, _, _, _, _, _) = vc_anchor::get_root(root);
        (start, count)
    }

    #[test]
    fun root_range_exact_and_unknown_root_is_all_default() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        let (start, count) = range_of(t::hash(1));
        assert!(start == 0 && count == 3, 0);
        // Goc chua neo -> bo mac dinh, khong abort.
        let (found, who, ty, s, c, at, rev, rat, rby, rc) = vc_anchor::get_root(t::hash(77));
        assert!(!found && who == @0x0 && ty == 0 && s == 0 && c == 0 && at == 0, 1);
        assert!(!rev && rat == 0 && rby == @0x0 && rc == 0, 2);
    }

    #[test]
    fun consecutive_batches_get_contiguous_ranges_and_next_index_follows() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        t::anchor_n(&i, t::bachelor(), 2, 5);
        t::anchor_n(&i, t::bachelor(), 3, 1);
        let (s1, c1) = range_of(t::hash(1));
        let (s2, c2) = range_of(t::hash(2));
        let (s3, c3) = range_of(t::hash(3));
        assert!(s1 == 0 && c1 == 3, 0);
        assert!(s2 == 3 && c2 == 5, 1);
        assert!(s3 == 8 && c3 == 1, 2);
        assert!(status_list::next_index(t::issuer1_addr()) == 9, 3);
    }

    #[test]
    fun ranges_are_per_issuer_not_global() {
        let root = t::setup();
        let i1 = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let i2 = t::issuer(&root, t::issuer2_addr(), t::bachelor(), 0);
        t::anchor_n(&i1, t::bachelor(), 1, 4);
        t::anchor_n(&i2, t::bachelor(), 2, 2);
        let (s2, c2) = range_of(t::hash(2));
        assert!(s2 == 0 && c2 == 2, 0);
        assert!(status_list::next_index(t::issuer1_addr()) == 4, 1);
        assert!(status_list::next_index(t::issuer2_addr()) == 2, 2);
    }

    #[test]
    fun reissue_root_has_exactly_one_index_at_next_index() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 2);
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 2, t::issuer1_addr(), 0);
        let (s, c) = range_of(t::hash(9));
        assert!(s == 2 && c == 1, 0);
        // Lo goc khong bi anh huong; next_index = 3.
        let (s1, c1) = range_of(t::hash(1));
        assert!(s1 == 0 && c1 == 2, 1);
        assert!(status_list::next_index(t::issuer1_addr()) == 3, 2);
    }

    #[test]
    fun range_survives_root_revoke_and_next_batch_continues_after_it() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_n(&i, t::bachelor(), 1, 3);
        vc_anchor::revoke_root(&root, t::hash(1), 4);
        let (s1, c1) = range_of(t::hash(1));
        assert!(s1 == 0 && c1 == 3, 0);
        // Chi so khong bao gio duoc dung lai: lo ke tiep bat dau o 3.
        t::anchor(&i, t::bachelor(), 2);
        let (s2, c2) = range_of(t::hash(2));
        assert!(s2 == 3 && c2 == 1, 1);
    }

    #[test]
    fun last_valid_index_can_be_anchored_and_next_index_reaches_list_size() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let k = 0;
        while (k < 127) { status_list::allocate_for_test(t::issuer1_addr(), k * 1024, 1024); k = k + 1; };
        status_list::allocate_for_test(t::issuer1_addr(), 127 * 1024, 1023);
        assert!(status_list::next_index(t::issuer1_addr()) == 131071, 0);
        t::anchor(&i, t::bachelor(), 1);
        let (s, c) = range_of(t::hash(1));
        assert!(s == 131071 && c == 1, 1);
        assert!(status_list::next_index(t::issuer1_addr()) == 131072, 2);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INDEX_OUT_OF_RANGE, location = status_list)]
    fun list_full_rejects_any_further_index() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        let k = 0;
        while (k < 128) { status_list::allocate_for_test(t::issuer1_addr(), k * 1024, 1024); k = k + 1; };
        t::anchor(&i, t::bachelor(), 1);
    }
}
