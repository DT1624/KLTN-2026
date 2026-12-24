/// Doc gop chi-doc cho ben xac minh, giao dien va dich vu: gom nhieu truy van vao MOT
/// lan goi view, so loi goi khong tang theo so muc. Khong co resource, khong ghi gi.
///
/// "Mu": cac ham khong nhan chi so van bang. Voi lo, tra lat bit CHI phu dai cua lo
/// ([start, start + count), bit j = chi so start + j, dong goi MSB-first nhu BSL), nen
/// kich thuoc theo kich thuoc lo, khong theo 16 KB cua ca danh sach. Chuoi khong biet
/// nguoi hoi quan tam chi so nao trong lo.
///
/// Gioi han (vuot -> abort E_RESULT_TOO_LARGE): get_verify_bundle_multi <= 16 goc;
/// get_batch_status, get_recipients, get_roles <= 64 muc.
///
/// Ma trang thai vai tro: 1 hoat dong, 2 thu hoi, 3 tam ngung; 0 = chua tung co vai tro.
module vnu::verifier_view {

    use std::vector;
    use vnu::authority;
    use vnu::did_registry;
    use vnu::errors;
    use vnu::key_history;
    use vnu::root_hold;
    use vnu::status_list;
    use vnu::trust_window::{Self, TrustWindow};
    use vnu::vc_anchor;

    // ========== Constants ==========

    const MAX_VERIFY_ROOTS:     u64 = 16;
    const MAX_ITEMS:            u64 = 64;
    /// Gia tri window_index khi khong cua so nao khop (= u64::MAX).
    const NO_WINDOW:            u64 = 18446744073709551615;

    // ========== Structs ==========

    /// Trang thai mot lo van bang: ban ghi neo + tam giu (root_hold) + lat bit.
    /// Goc chua neo -> exists = false, moi truong con lai mac dinh, hai lat rong.
    struct BatchStatus has copy, drop, store {
        exists: bool,
        issuer: address,
        vc_type: u64,
        start: u64,
        count: u64,
        anchored_at: u64,
        revoked: bool,
        revoked_at: u64,
        revoked_by: address,
        reason_code: u8,
        held: bool,
        held_by: address,
        held_at: u64,
        held_reason: u8,
        /// ceil(count / 8) byte; bit j = chi so start + j da thu hoi.
        revoked_bits: vector<u8>,
        /// Nhu revoked_bits, cho trang thai tam ngung.
        suspended_bits: vector<u8>,
    }

    /// Mot goc trong get_verify_bundle_multi.
    struct RootBundle has copy, drop, store {
        batch: BatchStatus,
        /// = trust_window::issuer_valid_at(batch.issuer, batch.anchored_at); goc chua neo -> (true, u64::MAX).
        valid_at_anchor: bool,
        window_index: u64,
        /// = key_history::get_key_at(batch.issuer, batch.anchored_at); goc chua neo -> (false, 0, []).
        issuer_key_has_history: bool,
        issuer_key_status: u8,
        issuer_key: vector<u8>,
    }

    /// Thong tin MOT don vi cap (moi don vi phan biet mot lan, theo thu tu goc dau tien).
    struct IssuerInfo has copy, drop, store {
        issuer: address,
        did_active: bool,
        did_string: vector<u8>,
        role_exists: bool,
        /// authority::is_active_issuer.
        active: bool,
        role_status: u8,
        vc_type_mask: u64,
        expires_at: u64,
        approved_by: address,
        /// Chu ban ghi issuer cha (@0x0 neu khong qua uy quyen).
        parent: address,
        delegation_vc_cid: vector<u8>,
        delegation_vc_hash: vector<u8>,
        windows: vector<TrustWindow>,
        successor: address,
    }

    struct VerifyBundleMulti has copy, drop, store {
        /// = did_registry::has_active_did(holder)
        holder_did_active: bool,
        /// key_history::get_current_key(holder): trang thai (0 goc, 1 co lich su, 2 lech) va khoa xac thuc.
        holder_key_state: u8,
        holder_auth_key: vector<u8>,
        /// Mot phan tu moi goc, dung thu tu dau vao.
        roots: vector<RootBundle>,
        /// Chi cac don vi cua goc DA NEO, moi don vi mot lan.
        issuers: vector<IssuerInfo>,
    }

    struct IdentityInfo has copy, drop, store {
        has_did: bool,
        /// 1 hoat dong, 2 tam ngung, 3 thu hoi; 0 = chua co DID.
        did_status: u8,
        did_active: bool,
        did_string: vector<u8>,
        is_root: bool,
        /// Trang thai ban ghi admin hien hanh (0 = chua tung la admin).
        admin_status: u8,
        /// authority::is_active_admin (root cung true).
        admin_active: bool,
        issuer_status: u8,
        /// authority::is_active_issuer.
        issuer_active: bool,
        vc_type_mask: u64,
        expires_at: u64,
        parent: address,
        can_delegate: bool,
        /// key_history::get_current_key.
        key_state: u8,
        public_key: vector<u8>,
        auth_key: vector<u8>,
    }

    struct RecipientInfo has copy, drop, store {
        addr: address,
        did_active: bool,
        did_string: vector<u8>,
        /// Khoa xac thuc hien hanh tren chuoi.
        auth_key: vector<u8>,
    }

    /// Vai tro hien hanh cua mot dia chi (cung luat chon voi authority::get_role); kem cha.
    struct RoleBrief has copy, drop, store {
        addr: address,
        exists: bool,
        is_admin: bool,
        status: u8,
        vc_type_mask: u64,
        expires_at: u64,
        approved_by: address,
        parent: address,
    }

    struct IssuerDashboard has copy, drop, store {
        did_active: bool,
        did_string: vector<u8>,
        role_exists: bool,
        role_status: u8,
        active: bool,
        vc_type_mask: u64,
        expires_at: u64,
        approved_by: address,
        parent: address,
        list_exists: bool,
        next_index: u64,
        revoked_count: u64,
        suspended_count: u64,
        window_count: u64,
        successor: address,
        /// Version cua danh sach trang thai: doi thi dich vu lam moi bo nho dem.
        version: u64,
        updated_at: u64,
    }

    struct Overview has copy, drop, store {
        root: address,
        pending_root: address,
        /// = authority + did_registry + trust_window roster_version (tang don dieu).
        roster_version: u64,
        admin_active: u64,
        admin_suspended: u64,
        admin_revoked: u64,
        issuer_active: u64,
        issuer_suspended: u64,
        issuer_revoked: u64,
        did_active: u64,
        did_suspended: u64,
        did_revoked: u64,
        batch_count: u64,
    }

    // ========== Views ==========

    #[view]
    /// Gop cho ben xac minh: moi goc -> ban ghi lo, tam giu, lat bit revoked/suspended phu dai
    /// cua lo, cua so bat tin nhiem tai luc neo, khoa don vi luc neo; moi don vi phan biet
    /// -> DID, vai tro (mask, han, cha, trang thai), cua so, ke nhiem; nguoi giu -> DID
    /// active + khoa hien hanh. Khong abort voi dia chi / goc la. <= 16 goc.
    /// KICH THUOC: ~ (16 x 1024 / 8 x 2) byte lat bit + 1 ban ghi/goc + 1 ban ghi/don vi.
    public fun get_verify_bundle_multi(holder: address, roots: vector<vector<u8>>): VerifyBundleMulti {
        let n = vector::length(&roots);
        assert!(n <= MAX_VERIFY_ROOTS, errors::result_too_large());
        let out_roots = vector::empty<RootBundle>();
        let issuers = vector::empty<IssuerInfo>();
        let seen = vector::empty<address>();
        let i = 0;
        while (i < n) {
            let batch = batch_status(*vector::borrow(&roots, i));
            let (valid_at_anchor, window_index, key_has_history, key_status, key) = if (batch.exists) {
                let (valid, index) = trust_window::issuer_valid_at(batch.issuer, batch.anchored_at);
                let (has_history, status, public_key) = key_history::get_key_at(batch.issuer, batch.anchored_at);
                (valid, index, has_history, status, public_key)
            } else {
                (true, NO_WINDOW, false, 0u8, vector::empty<u8>())
            };
            if (batch.exists && !vector::contains(&seen, &batch.issuer)) {
                vector::push_back(&mut seen, batch.issuer);
                vector::push_back(&mut issuers, issuer_info_of(batch.issuer));
            };
            vector::push_back(&mut out_roots, RootBundle {
                batch,
                valid_at_anchor,
                window_index,
                issuer_key_has_history: key_has_history,
                issuer_key_status: key_status,
                issuer_key: key,
            });
            i = i + 1;
        };
        let (holder_key_state, _, holder_auth_key) = key_history::get_current_key(holder);
        VerifyBundleMulti {
            holder_did_active: did_registry::has_active_did(holder),
            holder_key_state,
            holder_auth_key,
            roots: out_roots,
            issuers,
        }
    }

    #[view]
    /// Trang thai nhieu lo (ban ghi + tam giu + lat bit), cho ket van bang. <= 64 goc.
    public fun get_batch_status(roots: vector<vector<u8>>): vector<BatchStatus> {
        let n = vector::length(&roots);
        assert!(n <= MAX_ITEMS, errors::result_too_large());
        let out = vector::empty<BatchStatus>();
        let i = 0;
        while (i < n) {
            vector::push_back(&mut out, batch_status(*vector::borrow(&roots, i)));
            i = i + 1;
        };
        out
    }

    #[view]
    /// Mot lan goi luc dang nhap: DID, vai tro admin / issuer, quyen uy quyen, khoa hien hanh.
    /// Khong abort voi dia chi la.
    public fun get_identity(addr: address): IdentityInfo {
        let (has_did, did_status, did_string) = did_registry::did_brief(addr);
        let (admin_status, _) = authority::admin_info(addr);
        let (issuer_status, vc_type_mask, expires_at, _, parent, _, _) = authority::issuer_info(addr);
        let (key_state, public_key, auth_key) = key_history::get_current_key(addr);
        IdentityInfo {
            has_did,
            did_status,
            did_active: did_registry::has_active_did(addr),
            did_string,
            is_root: addr == authority::get_root_admin(),
            admin_status,
            admin_active: authority::is_active_admin(addr),
            issuer_status,
            issuer_active: authority::is_active_issuer(addr),
            vc_type_mask,
            expires_at,
            parent,
            can_delegate: authority::can_delegate(addr),
            key_state,
            public_key,
            auth_key,
        }
    }

    #[view]
    /// Nguoi nhan khi cap lo: DID active, chuoi DID, khoa xac thuc hien hanh. <= 64 dia chi.
    public fun get_recipients(addrs: vector<address>): vector<RecipientInfo> {
        let n = vector::length(&addrs);
        assert!(n <= MAX_ITEMS, errors::result_too_large());
        let out = vector::empty<RecipientInfo>();
        let i = 0;
        while (i < n) {
            let addr = *vector::borrow(&addrs, i);
            let (_, _, did_string) = did_registry::did_brief(addr);
            let (_, _, auth_key) = key_history::get_current_key(addr);
            vector::push_back(&mut out, RecipientInfo {
                addr,
                did_active: did_registry::has_active_did(addr),
                did_string,
                auth_key,
            });
            i = i + 1;
        };
        out
    }

    #[view]
    /// Vai tro hien hanh cua tung dia chi (admin con song uu tien, nhu authority::get_role) kem
    /// cha. Dia chi chua tung co vai tro -> exists = false. <= 64 dia chi.
    public fun get_roles(addrs: vector<address>): vector<RoleBrief> {
        let n = vector::length(&addrs);
        assert!(n <= MAX_ITEMS, errors::result_too_large());
        let out = vector::empty<RoleBrief>();
        let i = 0;
        while (i < n) {
            vector::push_back(&mut out, role_brief(*vector::borrow(&addrs, i)));
            i = i + 1;
        };
        out
    }

    #[view]
    /// Trang don vi cap: vai tro, next_index, bo dem thu hoi / tam ngung, so cua so, ke nhiem,
    /// version cua danh sach. Khong abort voi dia chi la.
    public fun get_issuer_dashboard(issuer: address): IssuerDashboard {
        let (_, did_status, did_string) = did_registry::did_brief(issuer);
        let (role_status, vc_type_mask, expires_at, approved_by, parent, _, _) = authority::issuer_info(issuer);
        let (list_exists, next_index, revoked_count, suspended_count, version, updated_at) =
            status_list::get_list_meta(issuer);
        let windows = trust_window::get_windows(issuer);
        IssuerDashboard {
            did_active: did_status == 1,
            did_string,
            role_exists: role_status != 0,
            role_status,
            active: authority::is_active_issuer(issuer),
            vc_type_mask,
            expires_at,
            approved_by,
            parent,
            list_exists,
            next_index,
            revoked_count,
            suspended_count,
            window_count: vector::length(&windows),
            successor: trust_window::get_successor(issuer),
            version,
            updated_at,
        }
    }

    #[view]
    /// Tong quan O(1): bo dem quan tri vien / don vi cap / DID theo trang thai, root, root dang
    /// de cu, roster_version, tong so lo.
    public fun get_overview(): Overview {
        let (admin_active, admin_suspended, admin_revoked, issuer_active, issuer_suspended, issuer_revoked, role_version) =
            authority::role_counters();
        let (did_active, did_suspended, did_revoked, did_version) = did_registry::counters();
        Overview {
            root: authority::get_root_admin(),
            pending_root: authority::get_pending_root(),
            roster_version: role_version + did_version + trust_window::roster_version(),
            admin_active,
            admin_suspended,
            admin_revoked,
            issuer_active,
            issuer_suspended,
            issuer_revoked,
            did_active,
            did_suspended,
            did_revoked,
            batch_count: vc_anchor::root_count(),
        }
    }

    // ========== Internal ==========

    fun batch_status(root: vector<u8>): BatchStatus {
        let (found, issuer, vc_type, start, count, anchored_at, revoked, revoked_at, revoked_by, reason_code) =
            vc_anchor::get_root(root);
        let (held, held_by, held_at, held_reason) = root_hold::is_root_suspended(root);
        let (revoked_bits, suspended_bits) = if (found) {
            status_list::bit_slices(issuer, start, count)
        } else {
            (vector::empty<u8>(), vector::empty<u8>())
        };
        BatchStatus {
            exists: found,
            issuer,
            vc_type,
            start,
            count,
            anchored_at,
            revoked,
            revoked_at,
            revoked_by,
            reason_code,
            held,
            held_by,
            held_at,
            held_reason,
            revoked_bits,
            suspended_bits,
        }
    }

    fun issuer_info_of(issuer: address): IssuerInfo {
        let (_, _, did_string) = did_registry::did_brief(issuer);
        let (role_status, vc_type_mask, expires_at, approved_by, parent, delegation_vc_cid, delegation_vc_hash) =
            authority::issuer_info(issuer);
        IssuerInfo {
            issuer,
            did_active: did_registry::has_active_did(issuer),
            did_string,
            role_exists: role_status != 0,
            active: authority::is_active_issuer(issuer),
            role_status,
            vc_type_mask,
            expires_at,
            approved_by,
            parent,
            delegation_vc_cid,
            delegation_vc_hash,
            windows: trust_window::get_windows(issuer),
            successor: trust_window::get_successor(issuer),
        }
    }

    /// Cung luat chon voi authority::get_role: admin con song (khac thu hoi) uu tien, neu khong
    /// thi ban issuer; chi co admin da thu hoi va khong co issuer -> ban admin.
    fun role_brief(addr: address): RoleBrief {
        let (admin_status, admin_by) = authority::admin_info(addr);
        let (issuer_status, vc_type_mask, expires_at, issuer_by, parent, _, _) = authority::issuer_info(addr);
        if (admin_status != 0 && (issuer_status == 0 || admin_status != 2)) {
            return RoleBrief {
                addr, exists: true, is_admin: true, status: admin_status,
                vc_type_mask: 0, expires_at: 0, approved_by: admin_by, parent: @0x0,
            }
        };
        RoleBrief {
            addr, exists: issuer_status != 0, is_admin: false, status: issuer_status,
            vc_type_mask, expires_at, approved_by: issuer_by, parent,
        }
    }
}
