#!/usr/bin/env python3
"""Kiem thu dot bien cho cac rao chan cua goi contracts-v2 v3 (status_list, vc_anchor, authority, trust_window, root_hold, verifier_view, key_history).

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
import os as _o, sys as _s; _s.path.insert(0, _o.path.dirname(_o.path.dirname(_o.path.abspath(__file__))))  # _guard.py nam o tests/mutation/
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
import _guard

PKG = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), "contracts-v2")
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
TWALL = "trust_window"  # gom ca module trust_window_test va trust_window_p4_test (145.80)
VT = "verifier_view_test"
KHT = "key_history_test"
ADT = "admin_suspend_test"
SL = "status_list_test"
VA = "vc_anchor_test"

REISSUE_ISSUER = (
    "        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        assert!(\n            old_issuer")

# (id, tep, nguyen van, thay bang, --filter cho aptos move test)
MUTATIONS = [
    # --- lo chi so ---
    ("SL-batch-increasing", S,
     "assert!(*vector::borrow(indices, i) > *vector::borrow(indices, i - 1), errors::invalid_batch());",
     "assert!(*vector::borrow(indices, i) >= *vector::borrow(indices, i - 1), errors::invalid_batch());", SL),
    ("SL-batch-order-removed", S,
     "assert!(*vector::borrow(indices, i) > *vector::borrow(indices, i - 1), errors::invalid_batch());", "", SL),
    # --- thu tu bit BSL ---
    ("SL-bsl-order", S, "128u8 >> shift", "1u8 << shift", SL),
    # --- quyen revoke / suspend / reinstate ---
    ("SL-own-state", S,
     "        if (caller == issuer) {\n            authority::assert_can_manage_own_vcs(caller);\n            return",
     "        if (caller == issuer) {\n            return", SL),
    ("SL-parent-check", S,
     "assert!(authority::is_current_parent(caller, issuer), errors::not_status_authority());", "", SL),
    ("SL-reinstate-admin-only", S,
     "            authority::assert_is_active_admin(caller);\n            return",
     "            return", SL),
    ("AU-current-parent", A, "owner == parent && *smart_table::borrow(&a.issuers, owner) == id",
     "owner == parent", "reapproved"),
    # --- bo qua (skipped) va mot chieu ---
    ("SL-skip-revoked", S, "if (action == ACTION_REVOKE) return !revoked;", "if (action == ACTION_REVOKE) return true;", SL),
    ("SL-suspend-revoked", S, "if (action == ACTION_SUSPEND) return !revoked && !suspended;",
     "if (action == ACTION_SUSPEND) return !suspended;", SL),
    ("SL-suspend-twice", S, "if (action == ACTION_SUSPEND) return !revoked && !suspended;",
     "if (action == ACTION_SUSPEND) return !revoked;", SL),
    # SL-reinstate-revoked (can_apply: `suspended && !revoked` -> `suspended`) KHONG khai bao: dot bien TUONG DUONG.
    # Bat bien revoked => !suspended: suspend chi bat bit khi can_apply(SUSPEND) = !revoked (status_list.move:332);
    # apply_revoke xoa bit tam ngung (:381); revoke_for_reissue tu choi chi so dang tam ngung (:189).
    # Rao that do dot bien e2-revoke-keeps-suspended-bit canh.
    # --- revoke_for_reissue ---
    ("SL-reissue-nolist", S,
     "assert!(smart_table::contains(&reg.lists, old_issuer), errors::index_not_used());", "", VA),
    # --- anchor_batch ---
    # --- reissue ---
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
    ("VA-revoke-root-notfound", V, "assert!(smart_table::contains(&reg.roots, root), errors::root_not_found());", "", VA),
    ("VA-revoke-root-twice", V, "assert!(!record.revoked, errors::root_already_revoked());", "", VA),
    # --- Dac ta 03/12/2026 (92): C1-C5, e1-e9 ---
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
    # --- root_hold ---
    ("RH-suspend-notfound", R, "assert!(found, errors::root_not_found());", "", RHT),
    ("RH-suspend-revoked", R, "assert!(!revoked, errors::root_already_revoked());", "", RHT),
    ("RH-suspend-twice", R, "assert!(!smart_table::contains(&holds.held, root), errors::root_already_suspended());", "", RHT),
    ("RH-reinstate-not-held", R, "assert!(smart_table::contains(&holds.held, root), errors::root_not_suspended());", "", RHT),
    ("RH-reinstate-no-remove", R, "        smart_table::remove(&mut holds.held, root);\n", "", RHT),
    ("RH-suspend-code-not-stored", R, "RootHold { by: caller_addr, at: now, reason_code }", "RootHold { by: caller_addr, at: now, reason_code: 0 }", RHT),
    ("RH-suspend-by-wrong", R, "RootHold { by: caller_addr, at: now, reason_code }", "RootHold { by: @0x0, at: now, reason_code }", RHT),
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
    ("TW-close-root-only", W, "        assert!(caller_addr == authority::get_root_admin(), errors::not_root_admin());\n", "", TWT),
    ("TW-close-root-or-admin", W, "assert!(caller_addr == authority::get_root_admin(), errors::not_root_admin());",
     "assert!(caller_addr == authority::get_root_admin() || authority::is_active_admin(caller_addr), errors::not_root_admin());", TWT),
    # Doi 145.80: dong cua so cho phep ca RUT NGAN cua so da dong (to moi < to cu), khong bao gio keo dai.
    ("TW-close-open-check", W, "assert!(w.to == 0 || w.to > to, errors::window_not_open());", "", TWALL),
    ("TW-close-narrow-removed", W, "assert!(w.to == 0 || w.to > to, errors::window_not_open());",
     "assert!(w.to == 0, errors::window_not_open());", TWALL),
    ("TW-close-extend-allowed", W, "assert!(w.to == 0 || w.to > to, errors::window_not_open());",
     "assert!(true, errors::window_not_open());", TWALL),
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
    ("VV-did-active-true", VV, "did_active: did_registry::has_active_did(issuer),", "did_active: true,", VT),
    # --- verifier_view: get_verify_bundle (TASK 139.5) ---
    ("VV-bundle-no-unanchored-branch", VV, "if (batch.exists) {", "if (true) {", VT),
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
    # KH-check-len (bo `length != 32 => KEY_NO` o check_key_at) KHONG khai bao: dot bien TUONG DUONG. Khoa sai do dai khong the
    # trung `p.public_key` (luon 32 byte) va auth_key_of(khoa sai do dai) khong the bang khoa xac thuc cua tai khoan (SHA3-256 + scheme) => van KEY_NO.
    ("KH-find-current-history", K, "return (true, owner, chain_auth_key(owner) == auth)", "return (true, owner, true)", KHT),
    ("KH-find-current-native", K, "(false, owner, chain_auth_key(owner) == auth)", "(false, owner, true)", KHT),
    ("KH-account-missing", K, "if (account::exists_at(addr)) account::get_authentication_key(addr) else bcs::to_bytes(&addr)",
     "account::get_authentication_key(addr)", KHT),
    ("KH-history-no-resource", K, "        if (!exists<KeyHistories>(@vnu)) return vector[];\n", "", KHT),
    ("KH-find-no-resource", K, "        if (exists<KeyHistories>(@vnu)) {", "        if (true) {", KHT),
    ("DR-has-did-active-only", DR, "        smart_table::contains(&borrow_global<DIDRegistry>(@vnu).owner_to_id, owner)\n    }",
     "        has_active_did(owner)\n    }", KHT),
    # --- verifier_view: get_verify_bundle_with_keys ---
    ("VV-keys-holder-zero", VV, "= key_history::get_current_key(holder);", "= key_history::get_current_key(@0x0);", KHT),
    # =====================================================================
    # HOP DONG V3 (145.13): thay cac dot bien tro ma da bo (mark_used, used, *_coded, assert_reason,
    # MAX_BATCH 256, get_verify_bundle, get_lists...) bang dot bien tuong duong tren ma v3.
    # =====================================================================
    # --- status_list: lo, cap dai, start == next_index ---
    ("SL-batch-empty", S, "assert!(count > 0 && count <= MAX_BATCH, errors::invalid_batch());",
     "assert!(count <= MAX_BATCH, errors::invalid_batch());", VA),
    ("SL-batch-max", S, "assert!(count > 0 && count <= MAX_BATCH, errors::invalid_batch());",
     "assert!(count > 0, errors::invalid_batch());", VA),
    ("SL-max-batch-256", S, "const MAX_BATCH:            u64 = 1024;", "const MAX_BATCH:            u64 = 256;", VA),
    ("SL-max-batch-2048", S, "const MAX_BATCH:            u64 = 1024;", "const MAX_BATCH:            u64 = 2048;", VA),
    ("SL-index-range", S, "assert!(start + count <= LIST_SIZE, errors::index_out_of_range());", "", VA),
    ("SL-index-range-edge", S, "assert!(start + count <= LIST_SIZE, errors::index_out_of_range());",
     "assert!(start + count < LIST_SIZE, errors::index_out_of_range());", VA),
    ("SL-start-mismatch", S, "assert!(start == list.next_index, errors::start_mismatch());", "", VA),
    ("SL-start-le-next", S, "assert!(start == list.next_index, errors::start_mismatch());",
     "assert!(start <= list.next_index, errors::start_mismatch());", VA),
    ("SL-start-ge-next", S, "assert!(start == list.next_index, errors::start_mismatch());",
     "assert!(start >= list.next_index, errors::start_mismatch());", VA),
    ("SL-next-index-update", S, "list.next_index = start + count;", "list.next_index = count;", VA),
    ("SL-allocate-version", S, "list.next_index = start + count;\n        list.version = list.version + 1;\n", "list.next_index = start + count;\n", VA),
    ("SL-finish-version", S, "fun finish(list: &mut IssuerList) {\n        list.version = list.version + 1;\n", "fun finish(list: &mut IssuerList) {\n", SL),
    # --- status_list: view ---
    ("SL-purpose", S, "assert!(purpose == PURPOSE_REVOCATION || purpose == PURPOSE_SUSPENSION, errors::invalid_purpose());", "", SL),
    ("SL-purpose-swapped", S, "if (purpose == PURPOSE_REVOCATION) { &list.revoked } else { &list.suspended }",
     "if (purpose == PURPOSE_REVOCATION) { &list.suspended } else { &list.revoked }", SL),
    ("SL-status-issued", S, "(index < list.next_index, get_bit_opt(&list.revoked, index)", "(true, get_bit_opt(&list.revoked, index)", SL),
    # --- status_list: quyen (revoke = tu/cha/ROOT, admin KHONG; suspend them admin) ---
    ("SL-revoke-admin-allowed", S, "if (action == ACTION_SUSPEND && authority::is_active_admin(caller)) return;",
     "if (authority::is_active_admin(caller)) return;", SL),
    ("SL-suspend-admin-removed", S, "        if (action == ACTION_SUSPEND && authority::is_active_admin(caller)) return;\n", "", SL),
    ("SL-revoke-root-removed", S, "        if (action == ACTION_REVOKE && caller == authority::get_root_admin()) return;\n", "", SL),
    ("SL-parent-state", S,
     "errors::not_status_authority());\n        authority::assert_can_manage_own_vcs(caller);\n    }",
     "errors::not_status_authority());\n    }", SL),
    # --- status_list: _one / _many ---
    ("SL-one-unused", S, "let list = smart_table::borrow_mut(&mut reg.lists, issuer);\n        assert!(index < list.next_index, errors::index_not_used());",
     "let list = smart_table::borrow_mut(&mut reg.lists, issuer);", SL),
    ("SL-one-already-revoked", S, "        assert!(!revoked, errors::vc_already_revoked());\n", "", SL),
    ("SL-one-suspend-twice", S, "            assert!(!suspended, errors::vc_suspended());\n", "", SL),
    ("SL-one-reinstate-not-suspended", S, "            assert!(suspended, errors::vc_not_suspended());\n", "", SL),
    ("SL-one-list-not-found", S,
     "        assert!(smart_table::contains(&reg.lists, issuer), errors::list_not_found());\n        assert_can_change(caller, issuer, action);\n\n        let list = smart_table::borrow_mut(&mut reg.lists, issuer);\n        assert!(index",
     "        assert_can_change(caller, issuer, action);\n\n        let list = smart_table::borrow_mut(&mut reg.lists, issuer);\n        assert!(index", SL),
    ("SL-many-list-not-found", S,
     "        assert!(smart_table::contains(&reg.lists, issuer), errors::list_not_found());\n        assert_can_change(caller, issuer, action);\n\n        let list = smart_table::borrow_mut(&mut reg.lists, issuer);\n        let changed",
     "        assert_can_change(caller, issuer, action);\n\n        let list = smart_table::borrow_mut(&mut reg.lists, issuer);\n        let changed", SL),
    ("SL-one-reason-code", S, "        constants::assert_reason_code(reason_code);\n        let reg = borrow_global_mut<StatusRegistry>(@vnu);\n        assert!(smart_table::contains(&reg.lists, issuer), errors::list_not_found());\n        assert_can_change(caller, issuer, action);\n\n        let list = smart_table::borrow_mut(&mut reg.lists, issuer);\n        assert!(index",
     "        let reg = borrow_global_mut<StatusRegistry>(@vnu);\n        assert!(smart_table::contains(&reg.lists, issuer), errors::list_not_found());\n        assert_can_change(caller, issuer, action);\n\n        let list = smart_table::borrow_mut(&mut reg.lists, issuer);\n        assert!(index", RC),
    ("SL-many-reason-code", S, "        constants::assert_reason_code(reason_code);\n        assert_batch(&indices);", "        assert_batch(&indices);", RC),
    ("SL-many-batch-check", S, "        assert_batch(&indices);\n        let reg", "        let reg", SL),
    ("SL-many-empty-no-event", S, "        if (vector::is_empty(&changed)) return;\n", "", SL),
    ("SL-many-event-reason", S, "event::emit(StatusChangedEvent { issuer, action, changed, reason_code, by: caller, at: list.updated_at });",
     "event::emit(StatusChangedEvent { issuer, action, changed, reason_code: 0, by: caller, at: list.updated_at });", SL),
    ("SL-one-event-changed", S, "issuer, action, changed: vector[index], reason_code, by: caller", "issuer, action, changed: vector[], reason_code, by: caller", SL),
    ("SL-skip-unused", S, "        if (index >= list.next_index) return false;\n", "", SL),
    # --- status_list: revoke_for_reissue (ly do ma 5) ---
    ("SL-reissue-reason-5", S, "const REASON_REISSUED:      u8 = 5;", "const REASON_REISSUED:      u8 = 0;", VA),
    ("SL-reissue-suspended", S, "assert!(!get_bit_opt(&list.suspended, old_index), errors::vc_suspended());", "", VA),
    ("SL-reissue-revoked", S, "assert!(!get_bit_opt(&list.revoked, old_index), errors::vc_already_revoked());", "", VA),
    ("SL-reissue-used", S, "        assert!(old_index < list.next_index, errors::index_not_used());\n", "", VA),
    # --- status_list: revoke_range (lap theo byte) ---
    ("SL-range-suspended-not-cleared", S, "if (smart_table::contains(st, chunk)) {\n                    cleared", "if (false) {\n                    cleared", VA),
    ("SL-range-suspended-count", S, "list.suspended_count = list.suspended_count - cleared;", "", VA),
    ("SL-range-revoked-count", S, "list.revoked_count = list.revoked_count + newly;", "", VA),
    ("SL-range-changed-count", S, "issuer, start, count, changed_count: newly,", "issuer, start, count, changed_count: count,", VA),
    ("SL-range-chunk-boundary", S, "let seg_end = if (end < chunk_end) end else chunk_end;", "let seg_end = end;", VA),
    ("SL-range-newly-total", S, "newly = newly + fill_range(smart_table::borrow_mut(rt, chunk), i, seg_end, true);",
     "newly = newly + (seg_end - i) + 0 * fill_range(smart_table::borrow_mut(rt, chunk), i, seg_end, true);", VA),
    ("SL-fill-popcount", S, "changed = changed + popcount(mask & (255u8 ^ old));", "changed = changed + popcount(mask);", VA),
    ("SL-fill-clear-popcount", S, "changed = changed + popcount(mask & old);", "changed = changed + popcount(mask);", VA),
    ("SL-fill-mask-tail", S, "(255u64 ^ (255u64 >> hi_off))", "(255u64 ^ (255u64 >> (hi_off - 1)))", VA),
    ("SL-fill-clear-op", S, "*b = old & (255u8 ^ mask);", "*b = old;", VA),
    # --- status_list: bit_slices ---
    ("SL-slice-shift", S, "(hi << (s as u8)) | (lo >> ((8 - s) as u8))", "(hi << (s as u8)) | (lo >> (s as u8))", VT),
    ("SL-slice-trailing-bits", S, "            *last_byte = *last_byte & (((255u64 << ((8 - r) as u8)) & 255) as u8);\n", "", VT),
    ("SL-slice-extra-byte", S, "while (b <= last + 1) {", "while (b <= last) {", VT),
    ("SL-slice-nolist-len", S, "return (zero_bytes((count + 7) / 8), zero_bytes((count + 7) / 8))", "return (zero_bytes(count), zero_bytes(count))", VT),
    ("SL-slice-swapped", S, "(slice_of(&list.revoked, start, count), slice_of(&list.suspended, start, count))",
     "(slice_of(&list.suspended, start, count), slice_of(&list.revoked, start, count))", VT),
    ("SL-slice-chunk-seg", S, "let seg_last = if (last + 1 < chunk_last) last + 1 else chunk_last;", "let seg_last = last + 1;", VT),
    # --- vc_anchor ---
    ("VA-root-len", V, "        assert!(vector::length(&root) == ROOT_BYTES, errors::hash_wrong_length());\n", "", VA),
    ("VA-vc-type", V, "        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n        status_list::assert_count(count);",
     "        status_list::assert_count(count);", VA),
    ("VA-vc-type-multibit", V, "constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n        status_list::assert_count",
     "constants::is_valid_mask(vc_type), errors::invalid_vc_type());\n        status_list::assert_count", VA),
    ("VA-count-check", V, "        status_list::assert_count(count);\n", "", VA),
    ("VA-root-dup", V, "        assert!(!smart_table::contains(&reg.roots, root), errors::root_exists());\n", "", VA),
    ("VA-issuer-active", V, "        authority::assert_is_active_issuer(issuer_addr, vc_type);\n        status_list::allocate(issuer_addr, start, count);",
     "        status_list::allocate(issuer_addr, start, count);", VA),
    ("VA-allocate-removed", V, "        status_list::allocate(issuer_addr, start, count);\n", "", VA),
    ("VA-root-count", V, "reg.root_count = reg.root_count + 1;", "", VA),
    ("VA-reissue-root-len", V, "        assert!(vector::length(&new_root) == ROOT_BYTES, errors::hash_wrong_length());\n", "", VA),
    ("VA-reissue-vc-type", V, "        assert!(constants::is_single_vc_type(vc_type), errors::invalid_vc_type());\n\n        let reg", "\n        let reg", VA),
    ("VA-reissue-root-dup", V, "        assert!(!smart_table::contains(&reg.roots, new_root), errors::root_exists());\n", "", VA),
    ("VA-reissue-count-one", V, "status_list::allocate(issuer_addr, start, 1);", "status_list::allocate(issuer_addr, start, 2);", VA),
    ("VA-revoke-root-reason", V, "        constants::assert_reason_code(reason_code);\n        let caller_addr", "        let caller_addr", RC),
    ("VA-revoke-root-no-range", V, "        status_list::revoke_range(issuer, start, count, caller_addr, reason_code);\n", "", VA),
    ("VA-revoke-root-range-short", V, "status_list::revoke_range(issuer, start, count, caller_addr, reason_code);",
     "status_list::revoke_range(issuer, start, count - 1, caller_addr, reason_code);", VA),
    ("VA-revoke-root-range-start", V, "status_list::revoke_range(issuer, start, count, caller_addr, reason_code);",
     "status_list::revoke_range(issuer, start + 1, count, caller_addr, reason_code);", VA),
    ("VA-revoke-root-record-reason", V, "        record.reason = reason_code;\n", "", VA),
    ("VA-revoke-root-record-by", V, "        record.revoked_by = caller_addr;\n", "", VA),
    ("VA-get-root-swapped", V, "r.start, r.count, r.anchored_at", "r.count, r.start, r.anchored_at", VA),
    ("e2-revoke-keeps-suspended-bit", S,
     "        if (get_bit_opt(&list.suspended, index)) {\n            set_bit_opt(&mut list.suspended, index, false);\n"
     "            list.suspended_count = list.suspended_count - 1;\n        };\n        set_bit_opt(&mut list.revoked, index, true);",
     "        set_bit_opt(&mut list.revoked, index, true);", SL),
    # --- authority: admin ---
    ("AU-suspend-admin-self", A, "assert!(target != a.root_admin && target != caller_addr, errors::protected_target());",
     "assert!(target != a.root_admin, errors::protected_target());", ADT),
    ("AU-suspend-admin-root", A, "assert!(target != a.root_admin && target != caller_addr, errors::protected_target());",
     "assert!(target != caller_addr, errors::protected_target());", ADT),
    ("AU-suspend-admin-not-active", A, "        assert!(record.status == ROLE_ACTIVE, errors::admin_not_active());\n        set_admin_record_status(record, caller_addr, ROLE_SUSPENDED",
     "        set_admin_record_status(record, caller_addr, ROLE_SUSPENDED", ADT),
    ("AU-reactivate-admin-1024", A, "        assert!(record.status == ROLE_SUSPENDED, errors::admin_not_suspended());\n", "", ADT),
    ("AU-approve-admin-suspended", A,
     "            assert!(current(&a.admins, &a.roles, approver).status == ROLE_ACTIVE, errors::admin_not_active());\n", "", ADT),
    ("AU-approve-delegation-admin-record", A,
     "        assert!(!by_delegation || !smart_table::contains(&a.admins, issuer), errors::role_conflict());\n", "", ""),
    ("AU-code-suspend-admin", A, "suspend_admin(caller: &signer, target: address, reason_code: u8) acquires Authority {\n        constants::assert_reason_code(reason_code);\n",
     "suspend_admin(caller: &signer, target: address, reason_code: u8) acquires Authority {\n", RC),
    ("AU-code-reactivate-admin", A, "reactivate_admin(root: &signer, target: address, reason_code: u8) acquires Authority {\n        constants::assert_reason_code(reason_code);\n",
     "reactivate_admin(root: &signer, target: address, reason_code: u8) acquires Authority {\n", RC),
    ("AU-code-revoke-admin", A, "revoke_admin(root: &signer, target: address, reason_code: u8) acquires Authority {\n        constants::assert_reason_code(reason_code);\n",
     "revoke_admin(root: &signer, target: address, reason_code: u8) acquires Authority {\n", RC),
    ("AU-code-set-issuer-status", A, "new_status: u8, reason_code: u8) acquires Authority {\n        constants::assert_reason_code(reason_code);\n",
     "new_status: u8, reason_code: u8) acquires Authority {\n", RC),
    ("AU-code-suspend-did", A, "suspend_did(admin: &signer, target_owner: address, reason_code: u8) acquires Authority {\n        constants::assert_reason_code(reason_code);\n",
     "suspend_did(admin: &signer, target_owner: address, reason_code: u8) acquires Authority {\n", RC),
    ("AU-code-reactivate-did", A, "reactivate_did(admin: &signer, target_owner: address, reason_code: u8) acquires Authority {\n        constants::assert_reason_code(reason_code);\n",
     "reactivate_did(admin: &signer, target_owner: address, reason_code: u8) acquires Authority {\n", RC),
    ("AU-code-revoke-did", A, "revoke_did(admin: &signer, target_owner: address, reason_code: u8) acquires Authority {\n        constants::assert_reason_code(reason_code);\n",
     "revoke_did(admin: &signer, target_owner: address, reason_code: u8) acquires Authority {\n", RC),
    ("AU-page-limit-zero", A, "assert!(limit > 0 && limit <= MAX_PAGE_LIMIT, errors::invalid_page());",
     "assert!(limit <= MAX_PAGE_LIMIT, errors::invalid_page());", ""),
    ("AU-page-limit-max", A, "assert!(limit > 0 && limit <= MAX_PAGE_LIMIT, errors::invalid_page());",
     "assert!(limit > 0, errors::invalid_page());", ""),
    # --- bo dem O(1) + roster_version (V2) ---
    ("AU-roster-propose-root", A, "a.pending_root = new_root;\n        a.roster_version = a.roster_version + 1;", "a.pending_root = new_root;", ""),
    ("AU-roster-accept-root", A, "a.pending_root = NO_PENDING_ROOT;\n        a.roster_version = a.roster_version + 1;\n        event::emit(RootTransferredEvent",
     "a.pending_root = NO_PENDING_ROOT;\n        event::emit(RootTransferredEvent", ""),
    ("AU-roster-cancel-root", A, "a.pending_root = NO_PENDING_ROOT;\n        a.roster_version = a.roster_version + 1;\n        event::emit(RootTransferCancelledEvent",
     "a.pending_root = NO_PENDING_ROOT;\n        event::emit(RootTransferCancelledEvent", ""),
    ("AU-roster-renew", A, "expires_at = expires_at;\n        a.roster_version = a.roster_version + 1;", "expires_at = expires_at;", ""),
    ("AU-roster-shift-status", A, "        };\n        a.roster_version = a.roster_version + 1;\n    }\n\n    fun move_count", "        };\n    }\n\n    fun move_count", ""),
    ("AU-count-from-not-decremented", A, "*f = *f - 1;", "*f = *f;", ""),
    ("AU-count-to-not-incremented", A, "*t = *t + 1;", "*t = *t;", ""),
    ("AU-shift-did-vs-issuer", A, "            move_count(&mut a.admin_by_status, from, to);\n        } else {\n            move_count(&mut a.issuer_by_status, from, to);",
     "            move_count(&mut a.issuer_by_status, from, to);\n        } else {\n            move_count(&mut a.admin_by_status, from, to);", ""),
    ("DR-roster-register", DR, "*active = *active + 1;\n        reg.roster_version = reg.roster_version + 1;", "*active = *active + 1;", ""),
    ("DR-roster-update", DR, "        reg.roster_version = reg.roster_version + 1;\n\n        event::emit(DIDDocumentUpdatedEvent", "        event::emit(DIDDocumentUpdatedEvent", ""),
    ("DR-roster-status", DR, "*to = *to + 1;\n        reg.roster_version = reg.roster_version + 1;", "*to = *to + 1;", ""),
    ("DR-count-from-not-decremented", DR, "*from = *from - 1;", "*from = *from;", ""),
    ("TW-roster-add", W, "set_at: now, reason_code });\n        tw.roster_version = tw.roster_version + 1;", "set_at: now, reason_code });", ""),
    ("TW-roster-close", W, "w.to = to;\n        tw.roster_version = tw.roster_version + 1;", "w.to = to;", ""),
    ("TW-roster-link", W, "smart_table::upsert(&mut tw.successor, old, new);\n        tw.roster_version = tw.roster_version + 1;", "smart_table::upsert(&mut tw.successor, old, new);", ""),
    ("VV-overview-no-trust-window", VV, "role_version + did_version + trust_window::roster_version()", "role_version + did_version", VT),
    ("VV-overview-no-did-version", VV, "role_version + did_version + trust_window::roster_version()", "role_version + trust_window::roster_version()", VT),
    ("VV-overview-no-role-version", VV, "role_version + did_version + trust_window::roster_version()", "did_version + trust_window::roster_version()", VT),
    ("VV-overview-admin-swapped", VV, "            admin_suspended,\n            admin_revoked,\n            issuer_active,",
     "            admin_suspended: admin_revoked,\n            admin_revoked: admin_suspended,\n            issuer_active,", VT),
    ("VV-overview-batch-count", VV, "batch_count: vc_anchor::root_count(),", "batch_count: 0,", VT),
    # --- trust_window (V1, N1) ---
    # Doi 145.80: nguoi khong phai root chi mo cua so tu bay gio VA khong han (to = 0).
    ("TW-add-non-root-from", W,
     "        assert!(\n            caller_addr == authority::get_root_admin() || (from == now && to == 0),\n            errors::not_root_admin(),\n        );\n",
     "", TWALL),
    ("TW-add-admin-to-zero", W, "caller_addr == authority::get_root_admin() || (from == now && to == 0),",
     "caller_addr == authority::get_root_admin() || from == now,", TWALL),
    ("TW-add-admin-from-now", W, "caller_addr == authority::get_root_admin() || (from == now && to == 0),",
     "caller_addr == authority::get_root_admin() || to == 0,", TWALL),
    ("TW-add-from-zero-now", W, "let from = if (from == 0) now else from;", "", TWT),
    ("TW-add-admin-limit", W, "assert!(made < MAX_NON_ROOT_WINDOWS, errors::window_admin_limit());", "", TWT),
    ("TW-add-admin-limit-3", W, "const MAX_NON_ROOT_WINDOWS: u64 = 2;", "const MAX_NON_ROOT_WINDOWS: u64 = 3;", TWT),
    ("TW-add-admin-limit-root-counted", W, "if (caller_addr != root_addr) {", "if (false) {", TWT),
    ("TW-add-admin-limit-count", W, "if (vector::borrow(list, i).set_by != root_addr) made = made + 1;", "made = made + 1;", TWT),
    ("TW-link-old-role", W, "        assert!(authority::has_issuer_role(old), errors::successor_old_no_role());\n", "", TWT),
    ("TW-link-overwrite-admin", W, "!smart_table::contains(&tw.successor, old) || caller_addr == authority::get_root_admin(),", "true,", TWT),
    ("TW-link-overwrite-nobody", W, "!smart_table::contains(&tw.successor, old) || caller_addr == authority::get_root_admin(),",
     "!smart_table::contains(&tw.successor, old),", TWT),
    # --- root_hold (N7: ma loi quyen thong nhat voi admin_error) ---
    ("RH-suspend-perm", R, "        authority::assert_is_active_admin(caller_addr);\n        let (found", "        let (found", RHT),
    ("RH-reinstate-perm", R, "        authority::assert_is_active_admin(caller_addr);\n        let holds", "        let holds", RHT),
    ("RH-suspend-error-code", R, "        authority::assert_is_active_admin(caller_addr);\n        let (found",
     "        assert!(authority::is_active_admin(caller_addr), errors::not_admin());\n        let (found", RHT),
    ("RH-reinstate-error-code", R, "        authority::assert_is_active_admin(caller_addr);\n        let holds",
     "        assert!(authority::is_active_admin(caller_addr), errors::not_admin());\n        let holds", RHT),
    ("RH-suspend-code-check", R, "        constants::assert_reason_code(reason_code);\n", "", RHT),
    ("TW-add-code-check", W, "        constants::assert_reason_code(reason_code);\n        let caller_addr", "        let caller_addr", TWT),
    # --- verifier_view: get_verify_bundle_multi ---
    ("VV-multi-roots-limit", VV, "        assert!(n <= MAX_VERIFY_ROOTS, errors::result_too_large());\n", "", VT),
    ("VV-multi-roots-limit-17", VV, "const MAX_VERIFY_ROOTS:     u64 = 16;", "const MAX_VERIFY_ROOTS:     u64 = 17;", VT),
    ("VV-batch-limit", VV, "let n = vector::length(&roots);\n        assert!(n <= MAX_ITEMS, errors::result_too_large());\n        let out = vector::empty<BatchStatus>();",
     "let n = vector::length(&roots);\n        let out = vector::empty<BatchStatus>();", VT),
    ("VV-recipients-limit", VV, "assert!(n <= MAX_ITEMS, errors::result_too_large());\n        let out = vector::empty<RecipientInfo>();",
     "let out = vector::empty<RecipientInfo>();", VT),
    ("VV-roles-limit", VV, "assert!(n <= MAX_ITEMS, errors::result_too_large());\n        let out = vector::empty<RoleBrief>();",
     "let out = vector::empty<RoleBrief>();", VT),
    ("VV-multi-dedupe-issuer", VV, "if (batch.exists && !vector::contains(&seen, &batch.issuer)) {", "if (batch.exists) {", VT),
    ("VV-multi-dedupe-seen", VV, "                vector::push_back(&mut seen, batch.issuer);\n", "", VT),
    ("VV-multi-unanchored-issuer", VV, "if (batch.exists && !vector::contains(&seen, &batch.issuer)) {", "if (!vector::contains(&seen, &batch.issuer)) {", VT),
    ("VV-multi-issuer-of-holder", VV, "issuer_info_of(batch.issuer)", "issuer_info_of(holder)", VT),
    ("VV-multi-valid-at-zero", VV, "(valid, index) = trust_window::issuer_valid_at(batch.issuer, batch.anchored_at);", "(valid, index) = trust_window::issuer_valid_at(batch.issuer, 0);", VT),
    ("VV-multi-valid-at-held", VV, "(valid, index) = trust_window::issuer_valid_at(batch.issuer, batch.anchored_at);", "(valid, index) = trust_window::issuer_valid_at(batch.issuer, batch.held_at);", VT),
    ("VV-multi-valid-at-holder", VV, "(valid, index) = trust_window::issuer_valid_at(batch.issuer, batch.anchored_at);", "(valid, index) = trust_window::issuer_valid_at(holder, batch.anchored_at);", VT),
    ("VV-multi-key-at-now", VV, "(has_history, status, public_key) = key_history::get_key_at(batch.issuer, batch.anchored_at);", "(has_history, status, public_key) = key_history::get_key_at(batch.issuer, 18446744073709551615);", VT),
    ("VV-multi-key-of-holder", VV, "(has_history, status, public_key) = key_history::get_key_at(batch.issuer, batch.anchored_at);", "(has_history, status, public_key) = key_history::get_key_at(holder, batch.anchored_at);", VT),
    ("VV-multi-unanchored-default", VV, "(true, NO_WINDOW, false, 0u8, vector::empty<u8>())", "(false, NO_WINDOW, false, 0u8, vector::empty<u8>())", VT),
    ("VV-multi-unanchored-window", VV, "(true, NO_WINDOW, false, 0u8, vector::empty<u8>())", "(true, 0, false, 0u8, vector::empty<u8>())", VT),
    ("VV-multi-holder-active", VV, "holder_did_active: did_registry::has_active_did(holder),", "holder_did_active: true,", VT),
    ("VV-multi-key-history-flag", VV, "issuer_key_has_history: key_has_history,", "issuer_key_has_history: false,", VT),
    ("VV-batch-bits-swapped", VV, "let (revoked_bits, suspended_bits) = if (found) {", "let (suspended_bits, revoked_bits) = if (found) {", VT),
    ("VV-batch-bits-empty", VV, "status_list::bit_slices(issuer, start, count)", "(vector::empty<u8>(), vector::empty<u8>())", VT),
    # VV-info-role-exists (`role_exists: true` trong issuer_info_of) KHONG khai bao: TUONG DUONG. issuer_info_of chi duoc goi cho don vi cua goc DA NEO;
    # neo can vai tro, ma bang issuers khong bao gio xoa phan tu => role_exists luon true o day. (Nhanh dashboard co dot bien rieng VV-dashboard-role-exists.)
    ("VV-info-active", VV, "            role_exists: role_status != 0,\n            active: authority::is_active_issuer(issuer),\n            role_status,",
     "            role_exists: role_status != 0,\n            active: true,\n            role_status,", VT),
    ("VV-info-windows", VV, "windows: trust_window::get_windows(issuer),", "windows: vector[],", VT),
    ("VV-info-successor-of-holder", VV, "windows: trust_window::get_windows(issuer),\n            successor: trust_window::get_successor(issuer),",
     "windows: trust_window::get_windows(issuer),\n            successor: @0x0,", VT),
    ("VV-info-delegation-hash", VV, "delegation_vc_cid,\n            delegation_vc_hash,\n            windows", "delegation_vc_cid,\n            delegation_vc_hash: delegation_vc_cid,\n            windows", VT),
    ("VV-identity-is-root", VV, "is_root: addr == authority::get_root_admin(),", "is_root: false,", VT),
    ("VV-identity-can-delegate", VV, "can_delegate: authority::can_delegate(addr),", "can_delegate: false,", VT),
    ("VV-identity-issuer-active", VV, "issuer_active: authority::is_active_issuer(addr),", "issuer_active: authority::is_active_admin(addr),", VT),
    ("VV-identity-admin-active", VV, "admin_active: authority::is_active_admin(addr),", "admin_active: true,", VT),
    ("VV-identity-did-active", VV, "did_status,\n            did_active: did_registry::has_active_did(addr),", "did_status,\n            did_active: true,", VT),
    ("VV-recipients-did-active", VV, "addr,\n                did_active: did_registry::has_active_did(addr),", "addr,\n                did_active: true,", VT),
    ("VV-role-brief-admin-first", VV, "if (admin_status != 0 && (issuer_status == 0 || admin_status != 2)) {", "if (admin_status != 0) {", VT),
    ("VV-role-brief-issuer-first", VV, "if (admin_status != 0 && (issuer_status == 0 || admin_status != 2)) {", "if (false) {", VT),
    ("VV-dashboard-did-active", VV, "did_active: did_status == 1,", "did_active: true,", VT),
    ("VV-dashboard-role-exists", VV, "role_exists: role_status != 0,\n            role_status,", "role_exists: true,\n            role_status,", VT),
    ("VV-dashboard-window-count", VV, "window_count: vector::length(&windows),", "window_count: 0,", VT),
    ("VV-dashboard-successor", VV, "window_count: vector::length(&windows),\n            successor: trust_window::get_successor(issuer),",
     "window_count: vector::length(&windows),\n            successor: @0x0,", VT),
    ("VV-dashboard-counts", VV, "revoked_count,\n            suspended_count,\n            window_count", "revoked_count: suspended_count,\n            suspended_count: revoked_count,\n            window_count", VT),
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
        # Loc theo module truoc (nhanh); neu song sot thi chay lai KHONG loc (moi test) de biet co test nao bat o noi khac.
        wide = ""
        for f in ([flt, ""] if flt else [""]):
            cmd = ["aptos", "move", "test", "--skip-fetch-latest-git-deps"] + (["--filter", f] if f else [])
            r = subprocess.run(cmd, cwd=d, capture_output=True, text=True)
            out = r.stdout + r.stderr
            fails = [l.split("::")[-1].strip() for l in out.splitlines() if l.startswith("[ FAIL")]
            if fails:
                return "BI-BAT", f"{len(fails)} test do{wide}: {', '.join(fails[:3])}"
            if "Test result" not in out:
                return "KHONG-BIEN-DICH", out.strip().splitlines()[-1][:120] if out.strip() else ""
            wide = " [bo loc]"
        return "SONG-SOT", "khong test nao do (ke ca khong loc)"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def baseline(base):
    """Luot moc: MOI test Move tren ban sao KHONG sua cua goi. Tra ve (xanh?, dong cuoi)."""
    d = os.path.join(base, "_moc")
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(PKG, d, ignore=shutil.ignore_patterns("scripts", "build"))
    try:
        r = subprocess.run(["aptos", "move", "test", "--skip-fetch-latest-git-deps"], cwd=d, capture_output=True, text=True)
        out = (r.stdout + r.stderr).strip()
        fails = [l for l in out.splitlines() if l.startswith("[ FAIL")]
        ok = r.returncode == 0 and "Test result: OK" in out and not fails
        return ok, (out.splitlines() or ["?"])[-1] if ok else " | ".join(fails[:3] or out.splitlines()[-3:])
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
