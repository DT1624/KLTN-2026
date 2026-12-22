/// Bit loai van bang. Mot issuer duoc cap mot MASK (hop cua nhieu bit);
/// moi VC mang DUNG MOT bit va bit do phai nam trong mask cua issuer.
module vnu::constants {

    use vnu::errors;

    // Y nghia cac bit: 1 cu nhan, 2 thac si, 4 tien si, 8 bang diem,
    // 16 chung chi ngan han, 32 uy quyen. ALL_VC_TYPES = 63 la hop cua chung.
    // Client giu hang tuong ung o backend-go va frontend/src/lib/constants.ts.

    /// Quyen uy quyen: issuer co bit nay duoc cap sub-issuer. Chi root cap duoc.
    public inline fun VC_TYPE_DELEGATION(): u64 { 32 }
    /// Hop cua moi bit da dinh nghia.
    public inline fun ALL_VC_TYPES():       u64 { 63 }

    // Ma ly do (u8, moi ham doi trang thai deu nhan ma, khong co ly do chu):
    // 0 khac, 1 lo khoa, 2 sai du lieu, 3 chu van bang yeu cau, 4 gian lan,
    // 5 cap lai, 6 het han, 7 quyet dinh quan tri, 8 lenh phap ly.

    /// Ma ly do lon nhat hop le.
    public inline fun MAX_REASON_CODE(): u8 { 8 }

    /// Abort E_INVALID_REASON_CODE neu `code` > MAX_REASON_CODE. Moi entry goi
    /// ham nay TRUOC moi kiem tra khac.
    public fun assert_reason_code(code: u8) {
        assert!(code <= MAX_REASON_CODE(), errors::invalid_reason_code());
    }

    /// Mask hop le: khac 0 va khong co bit la.
    public inline fun is_valid_mask(mask: u64): bool {
        mask != 0 && (mask & ALL_VC_TYPES()) == mask
    }

    /// Loai van bang hop le: dung MOT bit da dinh nghia, tru bit uy quyen (32):
    /// bit 32 chi la quyen trong mat na vai tro, khong phai loai van bang.
    public inline fun is_single_vc_type(vc_type: u64): bool {
        is_valid_mask(vc_type) && (vc_type & (vc_type - 1)) == 0 && vc_type != VC_TYPE_DELEGATION()
    }
}
