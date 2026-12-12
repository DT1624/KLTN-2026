#!/usr/bin/env python3
"""Kiem thu dot bien cho cac rao chan cua goi contracts-v2 (status_list, vc_anchor).

Moi dot bien go hoac lam yeu MOT rao, chay tren BAN SAO tam cua goi (ma that
khong bao gio bi sua), roi doi phai co it nhat mot test chuyen do. Rao nao
"song sot" nghia la chua co test that su kiem no (bai hoc #15, #29).
Dau/cuoi lan chay in sha256 cua cac tep nguon that va doi chieu: phai khop.

    python3 tests/mutation/contracts.py              # chay het, TUAN TU
    python3 tests/mutation/contracts.py SL-bsl-order # chay mot so dot bien
    python3 tests/mutation/contracts.py --list

CHAY TUAN TU co chu y: may 3 GB RAM, moi `aptos move test` ~1 GB; chay song song
lam sap WSL (bai hoc #34).
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
import _guard

PKG = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "contracts-v2")
S = "sources/status_list.move"
V = "sources/vc_anchor.move"
A = "sources/authority.move"
CN = "sources/utils/constants.move"
R = "sources/root_hold.move"
W = "sources/trust_window.move"
VV = "sources/verifier_view.move"
K = "sources/key_history.move"
DR = "sources/did_registry.move"
RC = "reason_code_test"
RHT = "root_hold_test"
TWT = "trust_window_test"
VT = "verifier_view_test"
KHT = "key_history_test"
SL = "status_list_test"
VA = "vc_anchor_test"

ANCHOR_ROOT_LEN = (
    "        assert!(vector::length(&root) == ROOT_BYTES, errors::hash_wrong_length());\n"
    "        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n"
    "        status_list::assert_batch(&indices);")
REISSUE_ROOT_LEN = (
    "        assert!(vector::length(&root) == ROOT_BYTES, errors::hash_wrong_length());\n"
    "        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n"
    "\n        let reg = borrow_global_mut<AnchorRegistry>(@vnu);\n"
    "        assert!(!smart_table::contains(&reg.roots, root), errors::root_exists());\n"
    "\n        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        assert!(")
ANCHOR_DUP = (
    "        assert!(!smart_table::contains(&reg.roots, root), errors::root_exists());\n"
    "\n        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        status_list::mark_used")
ANCHOR_ISSUER = (
    "        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        status_list::mark_used")
REISSUE_ISSUER = (
    "        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        assert!(\n            old_issuer")

# (id, tep, nguyen van, thay bang, --filter cho aptos move test)
MUTATIONS = [
    # --- lo chi so ---
    ("SL-batch-empty", S, "assert!(n > 0 && n <= MAX_BATCH, errors::invalid_batch());",
     "assert!(n <= MAX_BATCH, errors::invalid_batch());", SL),
    ("SL-batch-max", S, "assert!(n > 0 && n <= MAX_BATCH, errors::invalid_batch());",
     "assert!(n > 0, errors::invalid_batch());", SL),
    ("SL-batch-increasing", S,
     "assert!(*vector::borrow(indices, i) > *vector::borrow(indices, i - 1), errors::invalid_batch());",
     "assert!(*vector::borrow(indices, i) >= *vector::borrow(indices, i - 1), errors::invalid_batch());", SL),
    ("SL-batch-order-removed", S,
     "assert!(*vector::borrow(indices, i) > *vector::borrow(indices, i - 1), errors::invalid_batch());", "", SL),
    ("SL-index-range", S, "assert!(index < LIST_SIZE, errors::index_out_of_range());", "", VA),
    ("SL-index-used", S, "assert!(!get_bit(&list.used, index), errors::index_used());", "", VA),
    ("SL-reason-len", S, "assert!(vector::length(reason) <= MAX_REASON_BYTES, errors::reason_too_long());", "", SL),
    ("SL-purpose", S,
     "purpose == PURPOSE_REVOCATION || purpose == PURPOSE_SUSPENSION || purpose == PURPOSE_USED,", "true,", SL),
    ("SL-purpose-used-allowed", S,
     "purpose == PURPOSE_REVOCATION || purpose == PURPOSE_SUSPENSION || purpose == PURPOSE_USED,",
     "purpose == PURPOSE_REVOCATION || purpose == PURPOSE_SUSPENSION,", SL),
    ("SL-purpose-used-table", S,
     "        } else {\n            &list.used\n        };", "        } else {\n            &list.revoked\n        };", SL),
    # --- thu tu bit BSL ---
    ("SL-bsl-order", S, "128u8 >> shift", "1u8 << shift", SL),
    # --- quyen revoke / suspend / reinstate ---
    ("SL-own-state", S,
     "        if (caller == issuer) {\n            authority::assert_can_manage_own_vcs(caller);\n            return",
     "        if (caller == issuer) {\n            return", SL),
    ("SL-admin-bypass", S, "if (authority::is_active_admin(caller)) return;", "", SL),
    ("SL-parent-check", S,
     "assert!(authority::is_current_parent(caller, issuer), errors::not_status_authority());", "", SL),
    ("SL-parent-state", S,
     "        authority::assert_can_manage_own_vcs(caller);\n    }\n\n    /// Chi so da cap;",
     "    }\n\n    /// Chi so da cap;", SL),
    ("SL-reinstate-admin-only", S,
     "            authority::assert_is_active_admin(caller);\n            return",
     "            return", SL),
    ("AU-current-parent", A, "owner == parent && *smart_table::borrow(&a.issuers, owner) == id",
     "owner == parent", "reapproved"),
    # --- bo qua (skipped) va mot chieu ---
    ("SL-skip-unused", S, "if (!get_bit(&list.used, index)) return false;", "", SL),
    ("SL-skip-revoked", S, "if (action == ACTION_REVOKE) return !revoked;", "if (action == ACTION_REVOKE) return true;", SL),
    ("SL-suspend-revoked", S, "if (action == ACTION_SUSPEND) return !revoked && !suspended;",
     "if (action == ACTION_SUSPEND) return !suspended;", SL),
    ("SL-suspend-twice", S, "if (action == ACTION_SUSPEND) return !revoked && !suspended;",
     "if (action == ACTION_SUSPEND) return !revoked;", SL),
    # SL-reinstate-revoked (can_apply: `suspended && !revoked` -> `suspended`) KHONG khai bao: dot bien TUONG DUONG.
    # Bat bien revoked => !suspended: suspend chi bat bit khi can_apply(SUSPEND) = !revoked (status_list.move:332);
    # apply_revoke xoa bit tam ngung (:381); revoke_for_reissue tu choi chi so dang tam ngung (:189).
    # Rao that do dot bien e2-revoke-keeps-suspended-bit canh.
    ("SL-version", S,
     "        list.version = list.version + 1;\n        list.updated_at = now;\n        event::emit(StatusChangedEvent { issuer, action,",
     "        list.updated_at = now;\n        event::emit(StatusChangedEvent { issuer, action,", SL),
    # --- revoke_for_reissue ---
    ("SL-reissue-suspended", S, "assert!(!get_bit(&list.suspended, old_index), errors::vc_suspended());", "", VA),
    ("SL-reissue-revoked", S, "assert!(!get_bit(&list.revoked, old_index), errors::vc_already_revoked());", "", VA),
    ("SL-reissue-used", S, "assert!(get_bit(&list.used, old_index), errors::index_not_used());", "", VA),
    ("SL-reissue-nolist", S,
     "assert!(smart_table::contains(&reg.lists, old_issuer), errors::index_not_used());", "", VA),
    # --- anchor_batch ---
    ("VA-root-len", V, ANCHOR_ROOT_LEN,
     "        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n"
     "        status_list::assert_batch(&indices);", VA),
    ("VA-vc-type", V, ANCHOR_ROOT_LEN,
     "        assert!(vector::length(&root) == ROOT_BYTES, errors::hash_wrong_length());\n"
     "        status_list::assert_batch(&indices);", VA),
    ("VA-vc-type-multibit", V, "constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n        status_list::assert_batch",
     "constants::is_valid_mask(vc_type), errors::invalid_vc_type());\n        status_list::assert_batch", VA),
    ("VA-root-dup", V, ANCHOR_DUP,
     "\n        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        status_list::mark_used", VA),
    ("VA-issuer-active", V, ANCHOR_ISSUER, "        status_list::mark_used", VA),
    # --- reissue ---
    ("VA-reissue-root-len", V, REISSUE_ROOT_LEN,
     "        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n"
     "\n        let reg = borrow_global_mut<AnchorRegistry>(@vnu);\n"
     "        assert!(!smart_table::contains(&reg.roots, root), errors::root_exists());\n"
     "\n        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        assert!(", VA),
    ("VA-reissue-root-dup", V, REISSUE_ROOT_LEN,
     "        assert!(vector::length(&root) == ROOT_BYTES, errors::hash_wrong_length());\n"
     "        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n"
     "\n        let reg = borrow_global_mut<AnchorRegistry>(@vnu);\n"
     "\n        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        assert!(", VA),
    ("VA-reissue-issuer-active", V, REISSUE_ISSUER, "        assert!(\n            old_issuer", VA),
    ("VA-reissue-old-authority", V,
     "old_issuer == issuer_addr || authority::is_current_parent(issuer_addr, old_issuer),", "true,", VA),
    ("VA-reissue-old-parent", V,
     "old_issuer == issuer_addr || authority::is_current_parent(issuer_addr, old_issuer),",
     "old_issuer == issuer_addr,", VA),
    ("VA-reissue-revoke-old", V, "status_list::revoke_for_reissue(old_issuer, old_index, issuer_addr);", "", VA),
    # --- admin_revoke_root ---
    # Doi 03/12/2026 (D1): admin_revoke_root chi cho root nen mau tim doi sang assert_is_root.
    ("VA-revoke-root-admin", V, "authority::assert_is_root(caller_addr);", "", VA),
    ("VA-revoke-root-reason", V, "status_list::assert_reason(&reason);", "", VA),
    ("VA-revoke-root-notfound", V, "assert!(smart_table::contains(&reg.roots, root), errors::root_not_found());", "", VA),
    ("VA-revoke-root-twice", V, "assert!(!record.revoked, errors::root_already_revoked());", "", VA),
    # --- Dac ta 03/12/2026 (92): C1-C5, e1-e9 ---
    ("e1-root-indices-revoked-empty", V, "        let list = &smart_table::borrow(&reg.roots, root).indices;\n        let out = vector::empty<u64>();",
     "        if (smart_table::borrow(&reg.roots, root).revoked) return vector[];\n"
     "        let list = &smart_table::borrow(&reg.roots, root).indices;\n        let out = vector::empty<u64>();", "batch_index_test"),
    ("e2-revoke-keeps-suspended-bit", S,
     "        if (get_bit(&list.suspended, index)) {\n            set_bit(&mut list.suspended, index, false);\n"
     "            list.suspended_count = list.suspended_count - 1;\n        };\n        set_bit(&mut list.revoked, index, true);",
     "        set_bit(&mut list.revoked, index, true);", SL),
    ("e3-vc-type-32-allowed", "sources/utils/constants.move",
     " && (vc_type & (vc_type - 1)) == 0 && vc_type != VC_TYPE_DELEGATION()",
     " && (vc_type & (vc_type - 1)) == 0", "vc_type_single_test"),
    ("e4-approve-pending-root", A,
     "            issuer != a.root_admin && issuer != a.pending_root && !is_live(&a.admins, &a.roles, issuer),",
     "            issuer != a.root_admin && !is_live(&a.admins, &a.roles, issuer),", "pending_root_test"),
    ("e5-grant-admin-pending-root", A,
     "            admin != a.root_admin && admin != a.pending_root && !is_live(&a.issuers, &a.roles, admin),",
     "            admin != a.root_admin && !is_live(&a.issuers, &a.roles, admin),", "pending_root_test"),
    ("e6-renew-no-authority", A,
     "        assert!(e == OK, e);\n        assert!(smart_table::contains(&a.issuers, issuer), errors::issuer_not_found());\n        let old = current(",
     "        assert!(smart_table::contains(&a.issuers, issuer), errors::issuer_not_found());\n        let old = current(", "new_api_test"),
    ("e7-renew-no-parent-expiry", A,
     "            assert!(parent_expiry == 0 || expires_at <= parent_expiry, errors::issuer_cap_expired());\n        };\n        current_mut(&a.issuers, &mut a.roles, issuer).expires_at = expires_at;",
     "            let _ = parent_expiry;\n        };\n        current_mut(&a.issuers, &mut a.roles, issuer).expires_at = expires_at;", "new_api_test"),
    ("e8-renew-suspended-allowed", A,
     "        assert!(old.status == ROLE_ACTIVE, errors::issuer_not_active());\n        assert!(expires_at > now, errors::issuer_cap_expired());",
     "        assert!(expires_at > now, errors::issuer_cap_expired());", "new_api_test"),
    ("e9-renew-shorten-allowed", A,
     "assert!(old.expires_at != 0 && expires_at > old.expires_at, errors::issuer_cap_expired());",
     "assert!(old.expires_at != 0, errors::issuer_cap_expired());", "new_api_test"),
    # --- Dac ta 03/12/2026 (D1): admin_revoke_did chi root (TASK 96.2) ---
    ("AU-revoke-did-root", A,
     "        assert_root(borrow_global<Authority>(@vnu), admin_addr);\n        assert_can_moderate_did(admin_addr, target_owner);\n        did_registry::admin_revoke_did(",
     "        assert_can_moderate_did(admin_addr, target_owner);\n        did_registry::admin_revoke_did(", "admin_cannot_revoke_did"),
    # --- Dac ta 138.8: ma ly do, root_hold, trust_window, verifier_view (TASK 138.15) ---
    ("RC-max-code", CN, "assert!(code <= MAX_REASON_CODE(), errors::invalid_reason_code());",
     "assert!(code < MAX_REASON_CODE(), errors::invalid_reason_code());", RC),
    ("RC-max-code-removed", CN, "assert!(code <= MAX_REASON_CODE(), errors::invalid_reason_code());", "", RC),
    ("RC-digits-swapped", CN, "48u8 + code / 10, 48u8 + code % 10]", "48u8 + code % 10, 48u8 + code / 10]", RC),
    ("RC-sl-revoke-action", S,
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_REVOKE);",
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_SUSPEND);", RC),
    ("RC-sl-suspend-action", S,
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_SUSPEND);",
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_REVOKE);", RC),
    ("RC-sl-reinstate-action", S,
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_REINSTATE);",
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_SUSPEND);", RC),
    ("RC-sl-revoke-nocheck", S,
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_REVOKE);",
     "        let reason = constants::reason_bytes(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_REVOKE);", RC),
    ("RC-sl-suspend-nocheck", S,
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_SUSPEND);",
     "        let reason = constants::reason_bytes(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_SUSPEND);", RC),
    ("RC-sl-reinstate-nocheck", S,
     "        let reason = constants::coded_reason(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_REINSTATE);",
     "        let reason = constants::reason_bytes(reason_code);\n        change(signer::address_of(caller), issuer, indices, reason, ACTION_REINSTATE);", RC),
    ("RC-va-revoke-root-nocheck", V,
     "let reason = constants::coded_reason(reason_code);\n        revoke_root_inner", "let reason = constants::reason_bytes(reason_code);\n        revoke_root_inner", RC),
    ("RC-va-revoke-root-nocode", V,
     "        let reason = constants::coded_reason(reason_code);\n        revoke_root_inner(caller, root, reason);",
     "        let reason = b\"RC00\";\n        revoke_root_inner(caller, root, reason);", RC),
    ("RC-au-suspend-issuer-nocheck", A, "suspend_issuer(caller, issuer, constants::coded_reason(reason_code))", "suspend_issuer(caller, issuer, constants::reason_bytes(reason_code))", RC),
    ("RC-au-reactivate-issuer-nocheck", A, "reactivate_issuer(admin, issuer, constants::coded_reason(reason_code))", "reactivate_issuer(admin, issuer, constants::reason_bytes(reason_code))", RC),
    ("RC-au-revoke-issuer-nocheck", A, "revoke_issuer(caller, issuer, constants::coded_reason(reason_code))", "revoke_issuer(caller, issuer, constants::reason_bytes(reason_code))", RC),
    ("RC-au-revoke-admin-nocheck", A, "revoke_admin(root, admin, constants::coded_reason(reason_code))", "revoke_admin(root, admin, constants::reason_bytes(reason_code))", RC),
    ("RC-au-suspend-did-nocheck", A, "admin_suspend_did(admin, target_owner, constants::coded_reason(reason_code))", "admin_suspend_did(admin, target_owner, constants::reason_bytes(reason_code))", RC),
    ("RC-au-reactivate-did-nocheck", A, "admin_reactivate_did(admin, target_owner, constants::coded_reason(reason_code))", "admin_reactivate_did(admin, target_owner, constants::reason_bytes(reason_code))", RC),
    ("RC-au-revoke-did-nocheck", A, "admin_revoke_did(admin, target_owner, constants::coded_reason(reason_code))", "admin_revoke_did(admin, target_owner, constants::reason_bytes(reason_code))", RC),
    ("RC-au-revoke-issuer-nocode", A, "revoke_issuer(caller, issuer, constants::coded_reason(reason_code))", "revoke_issuer(caller, issuer, b\"RC00\")", RC),
    ("VV-get-lists-swapped", S,
     "            status_bits(issuer, PURPOSE_REVOCATION),\n            status_bits(issuer, PURPOSE_SUSPENSION),",
     "            status_bits(issuer, PURPOSE_SUSPENSION),\n            status_bits(issuer, PURPOSE_REVOCATION),", VT),
    ("VV-get-lists-used-as-revoked", S,
     "            status_bits(issuer, PURPOSE_USED),\n            status_bits(issuer, PURPOSE_REVOCATION),",
     "            status_bits(issuer, PURPOSE_REVOCATION),\n            status_bits(issuer, PURPOSE_REVOCATION),", VT),
    # --- root_hold ---
    ("RH-suspend-perm", R,
     "        assert!(authority::is_active_admin(caller_addr), errors::not_admin());\n        let (found",
     "        let (found", RHT),
    ("RH-reinstate-perm", R,
     "        assert!(authority::is_active_admin(caller_addr), errors::not_admin());\n        let holds = borrow_global_mut<RootHolds>(@vnu);\n        assert!(smart_table::contains(&holds.held, root), errors::root_not_suspended());",
     "        let holds = borrow_global_mut<RootHolds>(@vnu);\n        assert!(smart_table::contains(&holds.held, root), errors::root_not_suspended());", RHT),
    ("RH-suspend-notfound", R, "assert!(found, errors::root_not_found());", "", RHT),
    ("RH-suspend-revoked", R, "assert!(!revoked, errors::root_already_revoked());", "", RHT),
    ("RH-suspend-twice", R, "assert!(!smart_table::contains(&holds.held, root), errors::root_already_suspended());", "", RHT),
    ("RH-reinstate-not-held", R, "assert!(smart_table::contains(&holds.held, root), errors::root_not_suspended());", "", RHT),
    ("RH-reinstate-no-remove", R, "        smart_table::remove(&mut holds.held, root);\n", "", RHT),
    ("RH-suspend-code-not-stored", R, "RootHold { by: caller_addr, at: now, reason_code }", "RootHold { by: caller_addr, at: now, reason_code: 0 }", RHT),
    ("RH-suspend-by-wrong", R, "RootHold { by: caller_addr, at: now, reason_code }", "RootHold { by: @0x0, at: now, reason_code }", RHT),
    ("RH-suspend-code-check", R, "        constants::coded_reason(reason_code);\n        let caller_addr", "        let caller_addr", RHT),
    # --- trust_window ---
    ("TW-valid-to-inclusive", W, "(w.to == 0 || t < w.to)", "(w.to == 0 || t <= w.to)", TWT),
    ("TW-valid-from-exclusive", W, "t >= w.from && (w.to", "t > w.from && (w.to", TWT),
    ("TW-valid-to-zero-closed", W, "(w.to == 0 || t < w.to)", "(t < w.to)", TWT),
    ("TW-add-from-le-now", W, "from <= now && (to == 0 || to > from)", "from < now && (to == 0 || to > from)", TWT),
    ("TW-add-from-unbounded", W, "from <= now && (to == 0 || to > from)", "(to == 0 || to > from)", TWT),
    ("TW-add-to-gt-from", W, "(to == 0 || to > from)", "(to == 0 || to >= from)", TWT),
    ("TW-add-to-unchecked", W, "(to == 0 || to > from)", "true", TWT),
    ("TW-max-windows", W, "assert!(index < MAX_WINDOWS, errors::window_limit_reached());", "assert!(index <= MAX_WINDOWS, errors::window_limit_reached());", TWT),
    ("TW-max-windows-removed", W, "assert!(index < MAX_WINDOWS, errors::window_limit_reached());", "", TWT),
    ("TW-add-perm", W,
     "        assert!(authority::is_active_admin(caller_addr), errors::not_admin());\n        assert!(authority::has_issuer_role(issuer), errors::window_issuer_no_role());",
     "        assert!(authority::has_issuer_role(issuer), errors::window_issuer_no_role());", TWT),
    ("TW-add-role", W, "        assert!(authority::has_issuer_role(issuer), errors::window_issuer_no_role());\n        let now", "        let now", TWT),
    ("TW-add-code-check", W, "        constants::coded_reason(reason_code);\n        let caller_addr", "        let caller_addr", TWT),
    ("TW-close-root-only", W, "        assert!(caller_addr == authority::get_root_admin(), errors::not_root_admin());\n", "", TWT),
    ("TW-close-root-or-admin", W, "assert!(caller_addr == authority::get_root_admin(), errors::not_root_admin());",
     "assert!(caller_addr == authority::get_root_admin() || authority::is_active_admin(caller_addr), errors::not_root_admin());", TWT),
    ("TW-close-open-check", W, "assert!(w.to == 0, errors::window_not_open());", "", TWT),
    ("TW-close-to-le-now", W, "to > w.from && to <= now", "to > w.from", TWT),
    ("TW-close-to-lt-now", W, "to > w.from && to <= now", "to > w.from && to < now", TWT),
    ("TW-close-to-gt-from", W, "to > w.from && to <= now", "to >= w.from && to <= now", TWT),
    ("TW-close-index", W, "assert!(index < vector::length(list), errors::window_not_found());", "", TWT),
    ("TW-close-issuer-found", W, "assert!(smart_table::contains(&tw.by_issuer, issuer), errors::window_not_found());", "", TWT),
    ("TW-link-perm", W,
     "        assert!(authority::is_active_admin(caller_addr), errors::not_admin());\n        assert!(old != new, errors::successor_invalid());",
     "        assert!(old != new, errors::successor_invalid());", TWT),
    ("TW-link-old-ne-new", W, "assert!(old != new, errors::successor_invalid());", "", TWT),
    ("TW-link-role", W, "        assert!(authority::has_issuer_role(new), errors::window_issuer_no_role());\n", "", TWT),
    ("TW-link-cycle", W,
     "            !smart_table::contains(&tw.successor, new) || *smart_table::borrow(&tw.successor, new) != old,",
     "            true,", TWT),
    ("TW-link-no-overwrite", W, "smart_table::upsert(&mut tw.successor, old, new);",
     "if (!smart_table::contains(&tw.successor, old)) smart_table::add(&mut tw.successor, old, new);", TWT),
    # --- verifier_view ---
    ("VV-held-false", VV, "            held,\n            held_by,", "            held: false,\n            held_by,", VT),
    ("VV-held-by-zero", VV, "            held_by,\n", "            held_by: @0x0,\n", VT),
    ("VV-exists-true", VV, "            exists: found,", "            exists: true,", VT),
    ("VV-indices-empty", VV, "            indices: vc_anchor::get_root_indices(root),", "            indices: vector[],", VT),
    ("VV-role-exists-true", VV, "            role_exists,\n            active", "            role_exists: true,\n            active", VT),
    ("VV-active-true", VV, "            active: authority::is_active_issuer(issuer),", "            active: true,", VT),
    ("VV-did-active-true", VV, "did_active: did_registry::has_active_did(issuer),", "did_active: true,", VT),
    ("VV-info-admin-first", VV, "authority::get_issuer_info(issuer);", "authority::get_info(issuer);", VT),
    ("VV-role-guard", VV, "        if (role_exists) {", "        if (true) {", VT),
    ("VV-suspended-list", VV, "            revoked,\n            suspended,\n        }", "            revoked,\n            suspended: revoked,\n        }", VT),
    # --- verifier_view: get_verify_bundle (TASK 139.5) ---
    ("VV-bundle-valid-at-zero", VV, "issuer_valid_at(issuer, batch.anchored_at)\n", "issuer_valid_at(issuer, 0)\n", VT),
    ("VV-bundle-valid-at-held", VV, "issuer_valid_at(issuer, batch.anchored_at)\n", "issuer_valid_at(issuer, batch.held_at)\n", VT),
    ("VV-bundle-no-unanchored-branch", VV, "if (batch.exists) {", "if (true) {", VT),
    ("VV-bundle-default-false", VV, "(true, 18446744073709551615)", "(false, 18446744073709551615)", VT),
    ("VV-bundle-index-default-zero", VV, "(true, 18446744073709551615)", "(true, 0)", VT),
    ("VV-bundle-holder-is-issuer", VV, "holder_did_active: did_registry::has_active_did(holder),", "holder_did_active: did_registry::has_active_did(issuer),", VT),
    ("VV-bundle-snapshot-of-holder", VV, "issuer: get_issuer_snapshot(issuer),", "issuer: get_issuer_snapshot(holder),", VT),
    ("VV-bundle-successor-of-holder", VV, "successor: trust_window::get_successor(issuer),", "successor: trust_window::get_successor(holder),", VT),
    ("VV-bundle-successor-zero", VV, "successor: trust_window::get_successor(issuer),", "successor: @0x0,", VT),
    ("VV-bundle-valid-at-batch-issuer", VV, "issuer_valid_at(issuer, batch.anchored_at)\n", "issuer_valid_at(batch.issuer, batch.anchored_at)\n", VT),
    ("VV-bundle-snapshot-batch-issuer", VV, "issuer: get_issuer_snapshot(issuer),", "issuer: get_issuer_snapshot(batch.issuer),", VT),
    ("VV-bundle-successor-batch-issuer", VV, "successor: trust_window::get_successor(issuer),", "successor: trust_window::get_successor(batch.issuer),", VT),
    # --- key_history: rotate_key ---
    ("KH-len-old", K, "vector::length(&old_public_key) == PUBLIC_KEY_BYTES && ", "", KHT),
    ("KH-len-new", K, " && vector::length(&new_public_key) == PUBLIC_KEY_BYTES", "", KHT),
    ("KH-did-required", K, "        assert!(did_registry::has_active_did(addr), errors::did_not_active());\n", "", KHT),
    ("KH-did-any-status", K, "assert!(did_registry::has_active_did(addr),", "assert!(did_registry::has_did(addr),", KHT),
    ("KH-fresh-removed", K, "        assert_fresh_key(h, addr, &old_public_key, &new_public_key);\n", "", KHT),
    ("KH-same-key", K, "new_public_key != old_public_key && natural != addr", "natural != addr", KHT),
    ("KH-native-key", K, "new_public_key != old_public_key && natural != addr", "new_public_key != old_public_key", KHT),
    ("KH-key-of-other", K,
     "            assert!(*smart_table::borrow(&h.owner_of_key, *new_public_key) == addr, errors::key_of_other_address());\n", "", KHT),
    ("KH-other-did", K, "        assert!(!did_registry::has_did(natural), errors::key_of_other_address());\n", "", KHT),
    ("KH-other-did-active-only", K, "!did_registry::has_did(natural)", "!did_registry::has_active_did(natural)", KHT),
    ("KH-limit-removed", K, "        assert!(vector::length(list) <= MAX_PERIODS, errors::key_limit_reached());\n", "", KHT),
    ("KH-limit-off-by-one", K, "vector::length(list) <= MAX_PERIODS", "vector::length(list) < MAX_PERIODS", KHT),
    ("KH-index-old-missing", K, "            smart_table::add(&mut h.owner_of_key, old_public_key, addr);\n", "", KHT),
    ("KH-index-old-steal", K, "        if (!smart_table::contains(&h.owner_of_key, old_public_key)) {\n            smart_table::add(",
     "        {\n            smart_table::upsert(", KHT),
    ("KH-index-new-missing", K, "        smart_table::add(&mut h.owner_of_key, new_public_key, addr);\n", "", KHT),
    ("KH-framework-not-called", K,
     "        account::rotate_authentication_key(\n            owner, ED25519_SCHEME, old_public_key, ED25519_SCHEME, new_public_key, proof_by_old, proof_by_new,\n        );\n",
     "", KHT),
    ("KH-applied-check", K, "chain_auth_key(addr) == auth_key_of(public_key)", "true", KHT),
    ("KH-offer-rotation", K,
     "        if (account::is_rotation_capability_offered(addr)) account::revoke_any_rotation_capability(owner);\n", "", KHT),
    ("KH-offer-signer", K,
     "        if (account::is_signer_capability_offered(addr)) account::revoke_any_signer_capability(owner);\n", "", KHT),
    ("KH-event-drift", K, "new_public_key, drifted, at: now }", "new_public_key, drifted: false, at: now }", KHT),
    # --- key_history: lich su khi doi khoa ngoai module ---
    ("KH-drift-last-exact", K, "            last.exact = false;\n", "", KHT),
    ("KH-drift-current-exact", K, "to: now, exact: !drifted }", "to: now, exact: true }", KHT),
    ("KH-drift-current-from", K, "(true, last.from)", "(true, now)", KHT),
    ("KH-no-drift-return", K, "            if (last.public_key == *current) return false;\n", "", KHT),
    # --- key_history: ham doc ---
    ("KH-state-native", K, "if (auth == bcs::to_bytes(&owner)) STATE_NATIVE else STATE_DRIFTED", "STATE_NATIVE", KHT),
    ("KH-state-drifted", K, "        if (auth_key_of(&last.public_key) != auth) return (STATE_DRIFTED, vector[], auth);\n", "", KHT),
    ("KH-at-from", K, "if (t >= p.from && (p.to == 0 || t < p.to)) {", "if (t > p.from && (p.to == 0 || t < p.to)) {", KHT),
    ("KH-at-sure", K, "let sure = p.exact && (p.to != 0 || state == STATE_TRACKED);", "let sure = p.exact;", KHT),
    ("KH-check-to-removed", K, "t >= p.from && (p.to == 0 || t <= p.to)) {", "t >= p.from) {", KHT),
    ("KH-check-to-exclusive", K, "(p.to == 0 || t <= p.to)", "(p.to == 0 || t < p.to)", KHT),
    ("KH-check-from-removed", K, "p.public_key == public_key && t >= p.from && ", "p.public_key == public_key && ", KHT),
    ("KH-check-sure", K, "if (p.exact && (p.to != 0 || state == STATE_TRACKED)) return KEY_YES;", "if (p.exact) return KEY_YES;", KHT),
    ("KH-check-inexact-yes", K, "if (p.exact && (p.to != 0 || state == STATE_TRACKED)) return KEY_YES;", "return KEY_YES;", KHT),
    ("KH-check-native-missing", K, "        if (is_native && t <= first.to) best = KEY_UNCERTAIN;\n", "", KHT),
    ("KH-check-native-forever", K, "if (is_native && t <= first.to)", "if (is_native)", KHT),
    ("KH-check-onchain-missing", K, "        if (on_chain && t >= vector::borrow(&list, n - 1).from) best = KEY_UNCERTAIN;\n", "", KHT),
    ("KH-check-onchain-always", K, "if (on_chain && t >= vector::borrow(&list, n - 1).from)", "if (on_chain)", KHT),
    ("KH-check-len", K, "        if (vector::length(&public_key) != PUBLIC_KEY_BYTES) return KEY_NO;\n", "", KHT),
    ("KH-find-current-history", K, "return (true, owner, chain_auth_key(owner) == auth)", "return (true, owner, true)", KHT),
    ("KH-find-current-native", K, "(false, owner, chain_auth_key(owner) == auth)", "(false, owner, true)", KHT),
    ("KH-account-missing", K, "if (account::exists_at(addr)) account::get_authentication_key(addr) else bcs::to_bytes(&addr)",
     "account::get_authentication_key(addr)", KHT),
    ("KH-history-no-resource", K, "        if (!exists<KeyHistories>(@vnu)) return vector[];\n", "", KHT),
    ("KH-find-no-resource", K, "        if (exists<KeyHistories>(@vnu)) {", "        if (true) {", KHT),
    ("DR-has-did-active-only", DR, "        smart_table::contains(&borrow_global<DIDRegistry>(@vnu).owner_to_id, owner)\n    }",
     "        has_active_did(owner)\n    }", KHT),
    # --- verifier_view: get_verify_bundle_with_keys ---
    ("VV-keys-at-now", VV, "issuer_public_key, bundle.batch.anchored_at)", "issuer_public_key, 18446744073709551615)", KHT),
    ("VV-keys-unanchored", VV, "if (bundle.batch.exists) {", "if (true) {", KHT),
    ("VV-keys-holder-is-issuer", VV, "= key_history::get_current_key(holder);", "= key_history::get_current_key(issuer);", KHT),
]


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def snapshot():
    return {p: sha(os.path.join(PKG, p)) for p in (S, V, A, DR, "sources/utils/constants.move", R, W, VV, K)}


def run_one(mid, path, old, new, flt, base):
    d = os.path.join(base, mid)
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(PKG, d, ignore=shutil.ignore_patterns("scripts", "build"))
    try:
        p = os.path.join(d, path)
        src, why = _guard.mutated_text(p, [(old, new)])
        if why:
            return "KHONG-AP-DUNG", why
        open(p, "w", encoding="utf-8").write(src)
        r = subprocess.run(["aptos", "move", "test", "--skip-fetch-latest-git-deps", "--filter", flt],
                           cwd=d, capture_output=True, text=True)
        out = r.stdout + r.stderr
        fails = [l.split("::")[-1].strip() for l in out.splitlines() if l.startswith("[ FAIL")]
        if fails:
            return "BI-BAT", f"{len(fails)} test do: {', '.join(fails[:3])}"
        if "Test result" not in out:
            return "KHONG-BIEN-DICH", out.strip().splitlines()[-1][:120] if out.strip() else ""
        return "SONG-SOT", "khong test nao do"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def shard(chosen):
    """MUT_SHARD=i/n (i tu 0): chi chay chosen[i::n]; khong dat hoac n=1 => giu nguyen."""
    v = os.environ.get("MUT_SHARD", "").strip()
    if not v:
        return chosen
    try:
        i, n = (int(x) for x in v.split("/"))
        if n < 1 or not 0 <= i < n:
            raise ValueError
    except ValueError:
        sys.exit(f"MUT_SHARD sai: {v!r} (dung i/n, n >= 1, 0 <= i < n)")
    return chosen[i::n]


def eta(done, total, elapsed_sum):
    return f"{elapsed_sum / done * (total - done) / 60:.1f}"


def main():
    if "--kiem-mau" in sys.argv[1:]:
        return _guard.kiem_mau("contracts", [(m[0], os.path.join(PKG, m[1]), [(m[2], m[3])]) for m in MUTATIONS])
    _guard.startup()   # contracts.py chi sua BAN SAO trong thu muc tam; van quet danh dau sot + don thu muc tam khi bi TERM/HUP/INT
    sys.stdout.reconfigure(line_buffering=True)
    args = [a for a in sys.argv[1:] if a != "--list"]
    chosen = shard([m for m in MUTATIONS if not args or m[0] in args])
    if "--list" in sys.argv[1:]:
        print("\n".join(m[0] for m in chosen))
        return 0
    before = snapshot()
    for k, v in before.items():
        print(f"sha256 truoc {k} = {v}")
    base = tempfile.mkdtemp(prefix="vnu-mut2-", dir=os.environ.get("MUT_TMP"))
    bad = 0
    spent = 0.0
    try:
        for i, (mid, path, old, new, flt) in enumerate(chosen, 1):
            t0 = time.time()
            verdict, detail = run_one(mid, path, old, new, flt, base)
            dt = time.time() - t0
            spent += dt
            bad += verdict != "BI-BAT"
            print(f"[{i}/{len(chosen)}] {mid:26} {verdict:16} {detail} | {dt:.0f}s — ước còn ~{eta(i, len(chosen), spent)} phút", flush=True)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    after = snapshot()
    same = before == after
    for k, v in after.items():
        print(f"sha256 sau   {k} = {v}")
    print("sha256 nguon that: " + ("KHOP (khong bi sua)" if same else "LECH!!"))
    print(f"\n{len(chosen) - bad}/{len(chosen)} dot bien bi bat")
    return 1 if (bad or not same) else 0


if __name__ == "__main__":
    sys.exit(main())
