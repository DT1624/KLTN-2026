/// Doi khoa tai khoan ma giu nguyen dia chi (va DID, vai tro, van bang), kem lich su khoa.
///
/// `rotate_key` goi `0x1::account::rotate_authentication_key` (framework tu kiem hai chu ky
/// chung minh: khoa cu va khoa moi cung ky RotationProofChallenge), doi chieu khoa xac thuc
/// tren chuoi = khoa moi, go moi uy nhiem dieu khien tai khoan con sot (rotation / signer
/// capability offer), roi ghi lich su. Tat ca trong mot giao dich.
///
/// Quy uoc doc:
///   - Dia chi CHUA co lich su: khoa duy nhat la khoa suy ra dia chi, sha3_256(khoa | 0x00).
///   - Mot khoang {public_key, from, to}: `from` = 0 la tu dau, `to` = 0 la dang dung.
///   - exact = false: bien thoi gian khong chac chan, vi tai khoan tung doi khoa NGOAI module
///     nay (goi thang framework). Module khong thay thoi diem do nen khong bao gio khang dinh.
/// Chuoi chi cung cap du lieu; ket luan do ben xac minh rut ra. Lich su chi dung cho viec co
/// moc thoi gian tren chuoi (neo goc Merkle, phe duyet); chu ky "bay gio" phai so voi khoa
/// xac thuc hien hanh (`get_current_key`).
///
/// Module them khi nang cap: resource KeyHistories tao o init_module.
module vnu::key_history {

    use std::bcs;
    use std::signer;
    use std::vector;
    use aptos_std::ed25519;
    use aptos_std::from_bcs;
    use aptos_std::smart_table::{Self, SmartTable};
    use aptos_framework::account;
    use aptos_framework::event;
    use aptos_framework::timestamp;
    use vnu::did_registry;
    use vnu::errors;

    // ========== Constants ==========

    const ED25519_SCHEME: u8 = 0;
    const PUBLIC_KEY_BYTES: u64 = 32;
    /// Toi da so khoang khoa moi dia chi (lan doi dau ghi 2 khoang, cac lan sau ghi 1).
    const MAX_PERIODS: u64 = 32;

    /// get_current_key: chua co lich su va khoa tren chuoi van la khoa suy ra dia chi.
    const STATE_NATIVE: u8 = 0;
    /// get_current_key: khoa dang dung trong lich su khop khoa xac thuc tren chuoi.
    const STATE_TRACKED: u8 = 1;
    /// get_current_key: khoa xac thuc tren chuoi khac lich su (da doi khoa ngoai module).
    const STATE_DRIFTED: u8 = 2;

    /// check_key_at / get_key_at: khong phai khoa cua dia chi luc t (get_key_at: khong biet khoa nao).
    const KEY_NO: u8 = 0;
    /// Chac chan la khoa cua dia chi luc t.
    const KEY_YES: u8 = 1;
    /// Tung la khoa cua dia chi, nhung bien thoi gian khong chac chan.
    const KEY_UNCERTAIN: u8 = 2;

    // ========== Structs ==========

    struct KeyPeriod has copy, drop, store {
        public_key: vector<u8>,
        /// 0 = tu khi co tai khoan.
        from: u64,
        /// 0 = dang dung.
        to: u64,
        exact: bool,
    }

    struct KeyHistories has key {
        by_owner: SmartTable<address, vector<KeyPeriod>>,
        /// Khoa cong khai -> dia chi da dung no (khong bao gio xoa).
        owner_of_key: SmartTable<vector<u8>, address>,
    }

    // ========== Events ==========

    #[event]
    struct KeyRotatedEvent has drop, store {
        owner: address,
        old_public_key: vector<u8>,
        new_public_key: vector<u8>,
        /// true: truoc lan nay tai khoan da doi khoa ngoai module.
        drifted: bool,
        at: u64,
    }

    // ========== Init ==========

    fun init_module(sender: &signer) {
        move_to(sender, KeyHistories { by_owner: smart_table::new(), owner_of_key: smart_table::new() });
    }

    // ========== Entry functions ==========

    /// Doi khoa Ed25519 cua nguoi ky sang `new_public_key`. `proof_by_old`, `proof_by_new`: chu
    /// ky cua khoa cu / khoa moi tren BCS(SignedMessage<RotationProofChallenge>), trong do
    /// sequence_number = so thu tu cua chinh giao dich nay.
    /// Thu tu kiem: do dai khoa (E_KEY_WRONG_LENGTH), DID ACTIVE (E_DID_NOT_ACTIVE), khoa moi
    /// chua tung la khoa cua dia chi nay (E_KEY_ALREADY_USED) hay dia chi khac
    /// (E_KEY_OF_OTHER_ADDRESS), gioi han (E_KEY_LIMIT_REACHED), roi framework kiem khoa cu dung
    /// la khoa hien hanh va hai chu ky, cuoi cung doi chieu khoa tren chuoi (E_KEY_NOT_APPLIED).
    public entry fun rotate_key(
        owner: &signer,
        old_public_key: vector<u8>,
        new_public_key: vector<u8>,
        proof_by_old: vector<u8>,
        proof_by_new: vector<u8>,
    ) acquires KeyHistories {
        let addr = signer::address_of(owner);
        assert!(
            vector::length(&old_public_key) == PUBLIC_KEY_BYTES && vector::length(&new_public_key) == PUBLIC_KEY_BYTES,
            errors::key_wrong_length()
        );
        assert!(did_registry::has_active_did(addr), errors::did_not_active());

        let h = borrow_global_mut<KeyHistories>(@vnu);
        assert_fresh_key(h, addr, &old_public_key, &new_public_key);
        if (!smart_table::contains(&h.by_owner, addr)) {
            smart_table::add(&mut h.by_owner, addr, vector::empty<KeyPeriod>());
        };
        let list = smart_table::borrow_mut(&mut h.by_owner, addr);

        let now = timestamp::now_seconds();
        let drifted = close_current(list, addr, &old_public_key, now);
        vector::push_back(list, KeyPeriod { public_key: new_public_key, from: now, to: 0, exact: true });
        assert!(vector::length(list) <= MAX_PERIODS, errors::key_limit_reached());

        // Khoa cu da thuoc dia chi khac (doi ngoai module) thi giu nguyen chu cua no.
        if (!smart_table::contains(&h.owner_of_key, old_public_key)) {
            smart_table::add(&mut h.owner_of_key, old_public_key, addr);
        };
        smart_table::add(&mut h.owner_of_key, new_public_key, addr);

        account::rotate_authentication_key(
            owner, ED25519_SCHEME, old_public_key, ED25519_SCHEME, new_public_key, proof_by_old, proof_by_new,
        );
        assert_applied(addr, &new_public_key);
        revoke_offers(owner, addr);

        event::emit(KeyRotatedEvent { owner: addr, old_public_key, new_public_key, drifted, at: now });
    }

    // ========== Views ==========

    #[view]
    /// Moi khoang khoa cua `owner`, theo thu tu ghi. [] = CHUA co lich su: khoa duy nhat la khoa
    /// suy ra dia chi (xem get_current_key de biet co doi ngoai module khong).
    public fun get_key_history(owner: address): vector<KeyPeriod> acquires KeyHistories {
        if (!exists<KeyHistories>(@vnu)) return vector[];
        let h = borrow_global<KeyHistories>(@vnu);
        if (!smart_table::contains(&h.by_owner, owner)) return vector[];
        *smart_table::borrow(&h.by_owner, owner)
    }

    #[view]
    /// (state, public_key, auth_key). auth_key luon la khoa xac thuc that tren chuoi; moi chu ky
    /// "bay gio" phai thoa sha3_256(khoa | 0x00) == auth_key. public_key chi co khi state =
    /// STATE_TRACKED (1); STATE_NATIVE (0): khoa suy ra dia chi; STATE_DRIFTED (2): khong ro khoa.
    public fun get_current_key(owner: address): (u8, vector<u8>, vector<u8>) acquires KeyHistories {
        let auth = chain_auth_key(owner);
        let list = get_key_history(owner);
        let n = vector::length(&list);
        if (n == 0) {
            let state = if (auth == bcs::to_bytes(&owner)) STATE_NATIVE else STATE_DRIFTED;
            return (state, vector[], auth)
        };
        let last = vector::borrow(&list, n - 1);
        if (auth_key_of(&last.public_key) != auth) return (STATE_DRIFTED, vector[], auth);
        (STATE_TRACKED, last.public_key, auth)
    }

    #[view]
    /// (has_history, status, public_key) cua khoa dung luc `t`, khoang nua mo [from, to) nen dung
    /// giay doi khoa thi tra khoa MOI. has_history = false: khoa suy ra dia chi, public_key = [],
    /// status = 1 (chua tung doi) hoac 2 (da doi ngoai module).
    public fun get_key_at(owner: address, t: u64): (bool, u8, vector<u8>) acquires KeyHistories {
        let (state, _, _) = get_current_key(owner);
        let list = get_key_history(owner);
        let i = vector::length(&list);
        if (i == 0) {
            return (false, if (state == STATE_NATIVE) KEY_YES else KEY_UNCERTAIN, vector[])
        };
        while (i > 0) {
            i = i - 1;
            let p = vector::borrow(&list, i);
            if (t >= p.from && (p.to == 0 || t < p.to)) {
                let sure = p.exact && (p.to != 0 || state == STATE_TRACKED);
                return (true, if (sure) KEY_YES else KEY_UNCERTAIN, p.public_key)
            };
        };
        (true, KEY_NO, vector[])
    }

    #[view]
    /// `public_key` co phai khoa cua `owner` luc `t`: 0 khong, 1 co, 2 khong chac chan (doi khoa
    /// ngoai module). Hai dau khoang deu tinh, vi giao dich neo va giao dich doi khoa co the cung
    /// mot giay.
    public fun check_key_at(owner: address, public_key: vector<u8>, t: u64): u8 acquires KeyHistories {
        if (vector::length(&public_key) != PUBLIC_KEY_BYTES) return KEY_NO;
        let auth = auth_key_of(&public_key);
        let is_native = auth == bcs::to_bytes(&owner);
        let on_chain = auth == chain_auth_key(owner);
        let (state, _, _) = get_current_key(owner);
        let list = get_key_history(owner);
        let n = vector::length(&list);
        if (n == 0) {
            if (state == STATE_NATIVE) return if (is_native) KEY_YES else KEY_NO;
            return if (is_native || on_chain) KEY_UNCERTAIN else KEY_NO
        };

        let best = KEY_NO;
        let i = 0;
        while (i < n) {
            let p = vector::borrow(&list, i);
            if (p.public_key == public_key && t >= p.from && (p.to == 0 || t <= p.to)) {
                if (p.exact && (p.to != 0 || state == STATE_TRACKED)) return KEY_YES;
                best = KEY_UNCERTAIN;
            };
            i = i + 1;
        };
        // Khoa suy ra dia chi cua tai khoan da doi ngoai module truoc lan ghi dau tien.
        let first = vector::borrow(&list, 0);
        if (is_native && t <= first.to) best = KEY_UNCERTAIN;
        // Khoa dang dung tren chuoi nhung lich su chua biet.
        if (on_chain && t >= vector::borrow(&list, n - 1).from) best = KEY_UNCERTAIN;
        best
    }

    #[view]
    /// Tim dia chi tu khoa cong khai, de khoi phuc vi tu 12 tu: (in_history, owner, is_current).
    /// in_history = false: khoa chua tung xuat hien trong lich su, owner la dia chi suy ra tu khoa.
    /// is_current = false: khoa da bi thay, khong ky duoc giao dich nua (chi con dung de giai ma).
    public fun find_owner_by_key(public_key: vector<u8>): (bool, address, bool) acquires KeyHistories {
        assert!(vector::length(&public_key) == PUBLIC_KEY_BYTES, errors::key_wrong_length());
        let auth = auth_key_of(&public_key);
        if (exists<KeyHistories>(@vnu)) {
            let h = borrow_global<KeyHistories>(@vnu);
            if (smart_table::contains(&h.owner_of_key, public_key)) {
                let owner = *smart_table::borrow(&h.owner_of_key, public_key);
                return (true, owner, chain_auth_key(owner) == auth)
            };
        };
        let owner = from_bcs::to_address(auth);
        (false, owner, chain_auth_key(owner) == auth)
    }

    // ========== Internal ==========

    /// Khoa moi phai chua tung thuoc ve ai: khac khoa dang dung, khac khoa suy ra dia chi nay,
    /// chua co trong lich su, va khong phai khoa goc cua mot dia chi da co DID.
    fun assert_fresh_key(h: &KeyHistories, addr: address, old_public_key: &vector<u8>, new_public_key: &vector<u8>) {
        let natural = from_bcs::to_address(auth_key_of(new_public_key));
        assert!(new_public_key != old_public_key && natural != addr, errors::key_already_used());
        if (smart_table::contains(&h.owner_of_key, *new_public_key)) {
            assert!(*smart_table::borrow(&h.owner_of_key, *new_public_key) == addr, errors::key_of_other_address());
            abort errors::key_already_used()
        };
        assert!(!did_registry::has_did(natural), errors::key_of_other_address());
    }

    /// Dong khoang cua khoa dang dung tai `now`; tra ve true neu tai khoan da doi khoa ngoai
    /// module (khoa dang dung khong phai khoa lich su ghi, hoac khong phai khoa suy ra dia chi).
    /// Khi do ca khoa cu trong lich su lan khoa dang dung deu chi duoc ghi exact = false.
    fun close_current(list: &mut vector<KeyPeriod>, addr: address, current: &vector<u8>, now: u64): bool {
        let n = vector::length(list);
        let (drifted, from) = if (n == 0) {
            (auth_key_of(current) != bcs::to_bytes(&addr), 0)
        } else {
            let last = vector::borrow_mut(list, n - 1);
            last.to = now;
            if (last.public_key == *current) return false;
            last.exact = false;
            (true, last.from)
        };
        vector::push_back(list, KeyPeriod { public_key: *current, from, to: now, exact: !drifted });
        drifted
    }

    /// Khoa xac thuc tren chuoi phai dung la khoa vua doi.
    fun assert_applied(addr: address, public_key: &vector<u8>) {
        assert!(chain_auth_key(addr) == auth_key_of(public_key), errors::key_not_applied());
    }

    /// Uy nhiem dat truoc do van con hieu luc sau khi doi khoa: ke tung giu khoa lo co the da
    /// dat san de lay lai tai khoan. Go het, vi he thong nay khong dung den chung.
    fun revoke_offers(owner: &signer, addr: address) {
        if (account::is_rotation_capability_offered(addr)) account::revoke_any_rotation_capability(owner);
        if (account::is_signer_capability_offered(addr)) account::revoke_any_signer_capability(owner);
    }

    /// Khoa xac thuc cua so do mot chu ky Ed25519: sha3_256(khoa | 0x00).
    fun auth_key_of(public_key: &vector<u8>): vector<u8> {
        let pk = ed25519::new_unvalidated_public_key_from_bytes(*public_key);
        ed25519::unvalidated_public_key_to_authentication_key(&pk)
    }

    /// Khoa xac thuc that tren chuoi; tai khoan chua tao thi la chinh dia chi.
    fun chain_auth_key(addr: address): vector<u8> {
        if (account::exists_at(addr)) account::get_authentication_key(addr) else bcs::to_bytes(&addr)
    }

    // ========== Test-only ==========

    #[test_only]
    public fun initialize_for_test(publisher: &signer) {
        init_module(publisher);
    }

    #[test_only]
    public fun assert_applied_for_test(addr: address, public_key: vector<u8>) {
        assert_applied(addr, &public_key);
    }

    #[test_only]
    public fun period_fields(p: &KeyPeriod): (vector<u8>, u64, u64, bool) {
        (p.public_key, p.from, p.to, p.exact)
    }

    #[test_only]
    public fun key_rotated_event(
        owner: address, old_public_key: vector<u8>, new_public_key: vector<u8>, drifted: bool, at: u64,
    ): KeyRotatedEvent {
        KeyRotatedEvent { owner, old_public_key, new_public_key, drifted, at }
    }
}
