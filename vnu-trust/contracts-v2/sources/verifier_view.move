/// Anh chup chi-doc cho ben xac minh: gom trang thai don vi cap va lo van bang vao
/// MOT lan goi view, thay cho nhieu lan goi le. Khong co resource, khong ghi gi.
///
/// "Mu": cac ham khong nhan chi so van bang; dai bit tra ve DAY DU 16384 byte moi
/// dai (used / revoked / suspended) nen nguoi goi tu soi chi so cua minh, chuoi
/// khong biet ho hoi chi so nao.
module vnu::verifier_view {

    use vnu::authority;
    use vnu::did_registry;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::vc_anchor;

    // ========== Structs ==========

    struct IssuerSnapshot has copy, drop, store {
        did_active: bool,
        /// Co ban ghi issuer (ke ca da thu hoi / het han).
        role_exists: bool,
        /// Dang cap duoc ngay luc nay (authority::is_active_issuer).
        active: bool,
        approved_by: address,
        vc_type_mask: u64,
        expires_at: u64,
        /// 1 hoat dong, 2 thu hoi, 3 tam ngung; 0 neu chua co vai tro.
        status: u8,
        delegation_vc_cid: vector<u8>,
        delegation_vc_hash: vector<u8>,
        used: vector<u8>,
        revoked: vector<u8>,
        suspended: vector<u8>,
    }

    struct BatchSnapshot has copy, drop, store {
        exists: bool,
        issuer: address,
        vc_type: u64,
        count: u64,
        anchored_at: u64,
        revoked: bool,
        revoked_at: u64,
        indices: vector<u64>,
        held: bool,
        held_by: address,
        held_at: u64,
        held_reason: u8,
    }

    // ========== Views ==========

    #[view]
    /// Anh chup don vi cap: DID, vai tro va ba dai bit trang thai. Don vi chua co
    /// vai tro -> role_exists = false, truong vai tro mac dinh (0 / @0x0 / rong);
    /// chua co danh sach trang thai -> ba dai toan 0.
    public fun get_issuer_snapshot(issuer: address): IssuerSnapshot {
        let role_exists = authority::has_issuer_role(issuer);
        let approved_by = @0x0;
        let vc_type_mask = 0;
        let expires_at = 0;
        let status = 0u8;
        let delegation_vc_cid = vector[];
        let delegation_vc_hash = vector[];
        if (role_exists) {
            (approved_by, vc_type_mask, delegation_vc_cid, delegation_vc_hash, expires_at, status) =
                authority::get_issuer_info(issuer);
        };
        let (used, revoked, suspended) = status_list::get_lists(issuer);
        IssuerSnapshot {
            did_active: did_registry::has_active_did(issuer),
            role_exists,
            active: authority::is_active_issuer(issuer),
            approved_by,
            vc_type_mask,
            expires_at,
            status,
            delegation_vc_cid,
            delegation_vc_hash,
            used,
            revoked,
            suspended,
        }
    }

    #[view]
    /// Anh chup lo van bang theo goc Merkle: ban ghi neo, cac chi so cua lo va co
    /// tam giu (root_hold). Goc chua neo -> exists = false, moi truong con lai mac dinh.
    public fun get_batch_snapshot(root: vector<u8>): BatchSnapshot {
        let (found, issuer, vc_type, count, anchored_at, revoked, revoked_at) = vc_anchor::get_root(root);
        let (held, held_by, held_at, held_reason) = root_hold::is_root_suspended(root);
        BatchSnapshot {
            exists: found,
            issuer,
            vc_type,
            count,
            anchored_at,
            revoked,
            revoked_at,
            indices: vc_anchor::get_root_indices(root),
            held,
            held_by,
            held_at,
            held_reason,
        }
    }
}
