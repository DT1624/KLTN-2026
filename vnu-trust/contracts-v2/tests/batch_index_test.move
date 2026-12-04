// Dac ta 03/12/2026 (C1): view get_root_indices(root): vector<u64> thay index_in_root.
// Ly do: hoi tung chi so lam lo van bang cu the cho nut day du; tra ca danh sach
// thi khong. Tep rieng vi goi ham chua ton tai (se do bien dich o ban cu).
// Thay cho cac ca index_in_root cu (cung kich ban, ky vong doi tu bool sang vector).
#[test_only]
module vnu::batch_index_test {
    use std::vector;
    use vnu::errors;
    use vnu::status_list;
    use vnu::vc_anchor;
    use vnu::test_utils as t;

    #[test]
    fun root_indices_exact_order_and_unknown_root_is_empty() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[3, 5, 9]);
        // Dung thu tu da neo, du ba phan tu, khong co chi so khac.
        assert!(vc_anchor::get_root_indices(t::hash(1)) == vector[3, 5, 9], 0);
        // Goc chua neo -> [] (khong abort).
        assert!(vector::is_empty(&vc_anchor::get_root_indices(t::hash(77))), 1);
    }

    // Doi 03/12/2026: ca cu "giu thu tu nguoi goi, khong sap xep" truyen lo {9,2,131071,0}
    // trai bat bien cua status_list::assert_batch (chi so phai tang ngat, E_INVALID_BATCH).
    // Supervisor quyet GIU hop dong: lo hop le luon tang ngat, nen get_root_indices tra
    // dung danh sach tang ngat, cach quang, gom ca bien 0 va 131071; lo khong tang ngat abort.
    #[test]
    fun root_indices_strictly_increasing_gapped_batch_with_bounds() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 2, 9, 131071]);
        assert!(vc_anchor::get_root_indices(t::hash(1)) == vector[0, 2, 9, 131071], 0);
    }

    #[test]
    #[expected_failure(abort_code = errors::E_INVALID_BATCH, location = status_list)]
    fun root_indices_non_increasing_batch_aborts() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[9, 2, 131071, 0]);
    }

    #[test]
    fun reissue_root_has_exactly_one_index() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1]);
        vc_anchor::reissue(&i, t::hash(9), t::bachelor(), 5, t::issuer1_addr(), 0);
        assert!(vc_anchor::get_root_indices(t::hash(9)) == vector[5], 0);
        // Lo goc khong bi anh huong.
        assert!(vc_anchor::get_root_indices(t::hash(1)) == vector[0, 1], 1);
    }

    #[test]
    fun indices_survive_root_revoke_and_new_root_lists_only_its_own() {
        let root = t::setup();
        let i = t::issuer(&root, t::issuer1_addr(), t::bachelor(), 0);
        t::anchor_many(&i, t::bachelor(), 1, vector[0, 1, 2]);
        vc_anchor::admin_revoke_root(&root, t::hash(1), b"fraud");
        // Lo A van nho danh sach chi so cua no sau khi bi thu hoi.
        assert!(vc_anchor::get_root_indices(t::hash(1)) == vector[0, 1, 2], 0);
        // Neo lai la cu (chi so 0..2 da dung) vao goc moi: chi so 0 khong duoc
        // lap lai (E_INDEX_USED) nen goc moi chi mang chi so moi.
        t::anchor(&i, t::bachelor(), 2, 3);
        assert!(vc_anchor::get_root_indices(t::hash(2)) == vector[3], 1);
        assert!(vc_anchor::get_root_indices(t::hash(1)) == vector[0, 1, 2], 2);
    }
}
