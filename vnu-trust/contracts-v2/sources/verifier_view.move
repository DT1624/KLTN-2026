/// Anh chup chi-doc cho ben xac minh: gom trang thai don vi cap va lo van bang vao
/// MOT lan goi view, thay cho nhieu lan goi le. Khong co resource, khong ghi gi.
///
/// "Mu": cac ham khong nhan chi so van bang; dai bit tra ve DAY DU 16384 byte moi
/// dai (used / revoked / suspended) nen nguoi goi tu soi chi so cua minh, chuoi
/// khong biet ho hoi chi so nao.
module vnu::verifier_view {

    use vnu::authority;
    use vnu::did_registry;
    use vnu::key_history;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::trust_window;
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

    /// Goi gon cho ben xac minh: thay 5 loi goi view le bang mot.
    struct VerifyBundle has copy, drop, store {
        /// = get_issuer_snapshot(issuer)
        issuer: IssuerSnapshot,
        /// = get_batch_snapshot(root)
        batch: BatchSnapshot,
        /// = did_registry::has_active_did(holder)
        holder_did_active: bool,
        /// = trust_window::issuer_valid_at(issuer, batch.anchored_at).0; goc chua neo -> true.
        valid_at_anchor: bool,
        /// Chi so cua so khop; khong khop hoac goc chua neo -> u64::MAX.
        window_index: u64,
        /// = trust_window::get_successor(issuer); @0x0 neu khong co.
        successor: address,
    }

    /// VerifyBundle kem khoa (key_history): du de kiem chu ky don vi cap luc neo va chu ky
    /// nguoi trinh bay luc nay ma khong goi them view nao.
    struct VerifyBundleWithKeys has copy, drop, store {
        /// = get_verify_bundle(issuer, holder, root)
        bundle: VerifyBundle,
        /// = key_history::check_key_at(issuer, issuer_public_key, batch.anchored_at); goc chua neo -> 0.
        issuer_key_status: u8,
        /// Khoa xac thuc hien hanh cua holder = key_history::get_current_key(holder).2
        holder_auth_key: vector<u8>,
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

    #[view]
    /// Gop get_issuer_snapshot, get_batch_snapshot, has_active_did(holder),
    /// issuer_valid_at(issuer, anchored_at) va get_successor(issuer) vao mot lan goi.
    /// `issuer` la don vi cap ma van bang khai (khong lay tu batch) de ben xac minh
    /// tu so voi batch.issuer. Khong abort voi dia chi / goc la.
    public fun get_verify_bundle(issuer: address, holder: address, root: vector<u8>): VerifyBundle {
        let batch = get_batch_snapshot(root);
        // Goc chua neo thi khong co moc thoi gian de xet cua so: coi la hop le.
        let (valid_at_anchor, window_index) = if (batch.exists) {
            trust_window::issuer_valid_at(issuer, batch.anchored_at)
        } else {
            (true, 18446744073709551615)
        };
        VerifyBundle {
            issuer: get_issuer_snapshot(issuer),
            batch,
            holder_did_active: did_registry::has_active_did(holder),
            valid_at_anchor,
            window_index,
            successor: trust_window::get_successor(issuer),
        }
    }

    #[view]
    /// Nhu get_verify_bundle, them trang thai khoa don vi cap tai thoi diem neo va khoa xac
    /// thuc hien hanh cua nguoi giu. Khong abort voi dia chi / goc / khoa la.
    public fun get_verify_bundle_with_keys(
        issuer: address,
        holder: address,
        root: vector<u8>,
        issuer_public_key: vector<u8>,
    ): VerifyBundleWithKeys {
        let bundle = get_verify_bundle(issuer, holder, root);
        let issuer_key_status = if (bundle.batch.exists) {
            key_history::check_key_at(issuer, issuer_public_key, bundle.batch.anchored_at)
        } else {
            0
        };
        let (_, _, holder_auth_key) = key_history::get_current_key(holder);
        VerifyBundleWithKeys { bundle, issuer_key_status, holder_auth_key }
    }
}
