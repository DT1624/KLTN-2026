/// Tam giu mot lo van bang (goc Merkle) ma KHONG thu hoi: bit trang thai tung chi so
/// khong doi, chi dat mot co "dang giu" o cap lo. Dung khi nghi ngo (vd. khoa issuer
/// bi lo) can ben xac minh canh bao trong luc dieu tra; mo lai duoc.
///
/// Module moi them khi nang cap: resource RootHolds tao o init_module (chay voi signer
/// cua object goi, vi module moi) - khong can entry khoi tao rieng.
///
/// Quyen: admin dang hoat dong hoac root, ca tam giu lan mo lai (khong co duong
/// mot chieu "issuer tu mo"). Thu hoi lo that su la vc_anchor::revoke_root (chi root).
module vnu::root_hold {

    use std::signer;
    use aptos_std::smart_table::{Self, SmartTable};
    use aptos_framework::event;
    use aptos_framework::timestamp;
    use vnu::authority;
    use vnu::constants;
    use vnu::errors;
    use vnu::vc_anchor;

    // ========== Structs ==========

    struct RootHold has copy, drop, store {
        by: address,
        at: u64,
        reason_code: u8,
    }

    struct RootHolds has key {
        held: SmartTable<vector<u8>, RootHold>,
    }

    // ========== Events ==========

    #[event]
    struct RootSuspendedEvent has drop, store {
        root: vector<u8>,
        by: address,
        reason_code: u8,
        at: u64,
    }

    #[event]
    struct RootReinstatedEvent has drop, store {
        root: vector<u8>,
        by: address,
        at: u64,
    }

    // ========== Init ==========

    fun init_module(sender: &signer) {
        move_to(sender, RootHolds { held: smart_table::new() });
    }

    // ========== Entry functions ==========

    /// Tam giu lo `root`. Thu tu kiem: ma ly do (E_INVALID_REASON_CODE), quyen
    /// (E_DID_NOT_ACTIVE / E_ADMIN_NOT_ACTIVE nhu moi module khac), goc ton tai (E_ROOT_NOT_FOUND), chua thu hoi
    /// (E_ROOT_ALREADY_REVOKED), chua bi giu (E_ROOT_ALREADY_SUSPENDED).
    public entry fun suspend_root(caller: &signer, root: vector<u8>, reason_code: u8) acquires RootHolds {
        constants::assert_reason_code(reason_code);
        let caller_addr = signer::address_of(caller);
        authority::assert_is_active_admin(caller_addr);
        let (found, _, _, _, _, _, revoked, _, _, _) = vc_anchor::get_root(root);
        assert!(found, errors::root_not_found());
        assert!(!revoked, errors::root_already_revoked());

        let holds = borrow_global_mut<RootHolds>(@vnu);
        assert!(!smart_table::contains(&holds.held, root), errors::root_already_suspended());
        let now = timestamp::now_seconds();
        smart_table::add(&mut holds.held, root, RootHold { by: caller_addr, at: now, reason_code });
        event::emit(RootSuspendedEvent { root, by: caller_addr, reason_code, at: now });
    }

    /// Mo lai lo dang bi giu. Cung quyen voi suspend_root. Khong xet lo da thu hoi:
    /// go co "giu" luon duoc (thu hoi/mo de hon cap).
    /// Thu tu kiem: quyen (nhu suspend_root), dang bi giu (E_ROOT_NOT_SUSPENDED).
    public entry fun reinstate_root(caller: &signer, root: vector<u8>) acquires RootHolds {
        let caller_addr = signer::address_of(caller);
        authority::assert_is_active_admin(caller_addr);
        let holds = borrow_global_mut<RootHolds>(@vnu);
        assert!(smart_table::contains(&holds.held, root), errors::root_not_suspended());
        smart_table::remove(&mut holds.held, root);
        event::emit(RootReinstatedEvent { root, by: caller_addr, at: timestamp::now_seconds() });
    }

    // ========== Views ==========

    #[view]
    /// (held, by, at, reason_code). Chua giu (hoac chua co RootHolds) -> (false, @0x0, 0, 0).
    public fun is_root_suspended(root: vector<u8>): (bool, address, u64, u8) acquires RootHolds {
        if (!exists<RootHolds>(@vnu)) return (false, @0x0, 0, 0);
        let holds = borrow_global<RootHolds>(@vnu);
        if (!smart_table::contains(&holds.held, root)) return (false, @0x0, 0, 0);
        let h = smart_table::borrow(&holds.held, root);
        (true, h.by, h.at, h.reason_code)
    }

    // ========== Test-only ==========

    #[test_only]
    public fun initialize_for_test(publisher: &signer) {
        init_module(publisher);
    }
}
