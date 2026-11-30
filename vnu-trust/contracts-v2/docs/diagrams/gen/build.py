# -*- coding: utf-8 -*-
"""Dung inventory.json tu cac tep d_*.py, roi TU KIEM so ham bang grep."""
import json, os, re, subprocess, sys

import d_auth, d_did, d_anchor, d_status, d_utils

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

MODULES = [d_auth.MODULE, d_did.MODULE, d_anchor.MODULE, d_status.MODULE,
           d_utils.ERRORS, d_utils.CONSTANTS]

# So ham #[test_only] moi module, dem luc tu kiem (khong ghi cung).
TEST_ONLY = {}


def move_toml():
    """Doc ten goi / phien ban / dia chi co ten tu Move.toml (khong ghi cung)."""
    src = open(os.path.join(ROOT, "Move.toml"), encoding="utf-8").read()

    def section(name):
        m = re.search(r"^\[%s\]\s*\n(.*?)(?=^\[|\Z)" % re.escape(name), src, re.S | re.M)
        return m.group(1) if m else ""

    def kv(body):
        return {k: v for k, v in re.findall(r'^\s*([A-Za-z0-9_]+)\s*=\s*"([^"]*)"', body, re.M)}

    pkg = kv(section("package"))
    return {"name": pkg.get("name", "?"), "version": pkg.get("version", "?"),
            "addresses": kv(section("addresses")),
            "dev_addresses": kv(section("dev-addresses")),
            "dep": kv(section("dependencies.AptosFramework"))}

# Nhom nghiep vu, de tach call graph khi module qua ~25 ham.
GROUPS = {
    "authority": [
        ("khoi-tao-va-root", "Khoi tao va chuyen quyen root", [
            "init_module", "init_authority", "init_delegation_registry",
            "propose_root", "accept_root", "cancel_root_transfer",
            "get_root_admin", "get_pending_root", "assert_root", "holds_live_role", "is_live", "current"]),
        ("admin", "Cap va thu hoi admin, kiem duyet DID", [
            "grant_admin", "revoke_admin", "admin_suspend_did", "admin_reactivate_did", "admin_revoke_did",
            "assert_can_moderate_did", "admin_error", "revoke_admin_record", "set_issuer_record_status",
            "set_role_status", "new_role_record", "add_record", "next_version", "current", "current_mut", "is_live"]),
        ("issuer-va-uy-quyen", "Issuer, sub-issuer va uy quyen", [
            "approve_issuer", "suspend_issuer", "reactivate_issuer", "revoke_issuer",
            "approver_parent_role", "assert_delegation_proof", "set_issuer_status", "is_delegator_of",
            "parent_role_of", "set_parent", "issuer_error", "delegator_error", "own_issuer_error",
            "parent_error", "is_current_parent", "next_version", "new_role_record", "add_record",
            "set_issuer_record_status", "set_role_status", "current", "current_mut", "is_live"]),
        ("rao-va-view", "Rao quyen cho vc_anchor / status_list va cac view", [
            "assert_is_active_admin", "assert_is_active_issuer", "assert_can_manage_own_vcs",
            "is_active_issuer", "is_active_admin", "can_delegate", "get_info", "get_role",
            "get_delegator", "stats", "total_roles", "get_issuers", "get_admins", "get_roles_paginated",
            "admin_error", "issuer_error", "delegator_error", "own_issuer_error", "parent_error",
            "parent_role_of", "current", "is_live"]),
    ],
    "did_registry": [
        ("vong-doi", "Vong doi DID: dang ky, cap nhat, khoa, thu hoi", [
            "init_module", "register_did", "update_did_document", "suspend_own_did",
            "reactivate_own_did", "admin_suspend_did", "admin_reactivate_did", "admin_revoke_did",
            "set_status", "record_of", "record_of_mut", "assert_valid_did_string", "address_hex",
            "assert_valid_cid", "assert_owner_active"]),
        ("view", "Cac view tra cuu DID", [
            "resolve_did", "resolve_did_by_owner", "get_did", "get_did_by_owner", "has_active_did",
            "total_dids", "get_dids", "get_owners", "get_dids_paginated", "record_of"]),
    ],
    # vc_anchor chi co 7 ham: mot nhom la du doc.
    "vc_anchor": [
        ("neo-lo", "Neo lo, cap lai, thu hoi lo va view", None),
    ],
    "status_list": [
        ("doi-trang-thai", "Doi trang thai (entry + change)", [
            "revoke", "suspend", "reinstate", "change", "assert_can_change", "can_apply",
            "revoke_for_reissue", "assert_batch", "assert_reason", "get_bit", "set_bit"]),
        ("rao-va-bitstring", "Rao quyen va bitstring", [
            "init_module", "mark_used", "assert_batch", "assert_reason", "assert_can_change",
            "can_apply", "is_used", "zero_chunk", "bit_mask", "get_bit", "set_bit"]),
        ("view", "View", [
            "get_status_list", "get_status", "get_list_meta", "is_used",
            "zero_chunk", "get_bit", "bit_mask"]),
    ],
    "errors": [("accessor", "Accessor ma loi (khong goi ai, khong ai goi trong goi)", None)],
    "constants": [("accessor", "Hang so va vi tu inline", None)],
}

# Ham noi bo dang co so do luong rieng du khong phai entry.
EXTRA_FLOWS = ["did_registry::set_status",
               "authority::set_issuer_status", "authority::approver_parent_role",
               "authority::admin_error", "authority::own_issuer_error",
               "status_list::change", "status_list::assert_can_change",
               "status_list::can_apply", "status_list::mark_used",
               "status_list::revoke_for_reissue"]


def qualify(mod, fn):
    return "%s::%s" % (mod, fn)


def build():
    index = {}
    for m in MODULES:
        for f in m["functions"]:
            index[qualify(m["name"], f["name"])] = (m, f)

    # Chuan hoa `calls`: ham cung module viet tat van quy ve dang module::ham.
    for m in MODULES:
        for f in m["functions"]:
            norm = []
            for c in f["calls"]:
                c = c.strip()
                if "::" not in c:
                    c = qualify(m["name"], c)
                # `vnu::x::y` -> `x::y` cho dong nhat voi key noi bo
                if c.startswith("vnu::") and c.count("::") == 2:
                    c = c[len("vnu::"):]
                norm.append(c)
            f["calls"] = sorted(set(norm))

    # called_by = dao chieu cua calls, chi tinh ham trong goi.
    for m in MODULES:
        for f in m["functions"]:
            for c in f["calls"]:
                if c in index:
                    index[c][1]["called_by"].append(qualify(m["name"], f["name"]))
    for m in MODULES:
        for f in m["functions"]:
            f["called_by"] = sorted(set(f["called_by"]))
            f["qualified"] = qualify(m["name"], f["name"])
            f["module"] = m["name"]
            # Loi goi ra ngoai goi (framework / std)
            f["external_calls"] = sorted(c for c in f["calls"] if c not in index)
            f["internal_calls"] = sorted(c for c in f["calls"] if c in index)

    # Gan nhom
    for m in MODULES:
        groups = GROUPS[m["name"]]
        for f in m["functions"]:
            gs = [g[0] for g in groups if g[2] is None or f["name"] in g[2]]
            f["groups"] = gs or [groups[0][0]]

    return index


def self_check():
    """Dem `fun` thuc trong source, tru #[test_only], doi chieu voi inventory."""
    problems = []
    for m in MODULES:
        path = os.path.join(ROOT, m["file"])
        src = open(path, encoding="utf-8").read()
        lines = src.split("\n")
        found, test_only, n_test = [], False, 0
        pat = re.compile(r"^\s*(?:public\s*(?:\([a-z]+\)\s*)?|friend\s+)?(?:entry\s+)?(?:inline\s+)?fun\s+([A-Za-z0-9_]+)")
        for ln in lines:
            if "#[test_only]" in ln:
                test_only = True
                continue
            mt = pat.match(ln)
            if mt:
                if test_only:
                    test_only = False
                    n_test += 1
                else:
                    found.append(mt.group(1))
        TEST_ONLY[m["name"]] = n_test
        have = [f["name"] for f in m["functions"]]
        missing = sorted(set(found) - set(have))
        extra = sorted(set(have) - set(found))
        if missing:
            problems.append("%s: THIEU trong inventory: %s" % (m["name"], missing))
        if extra:
            problems.append("%s: CO trong inventory ma khong co trong source: %s" % (m["name"], extra))
        if len(found) != len(have):
            problems.append("%s: so luong lech %d (source) vs %d (inventory)"
                            % (m["name"], len(found), len(have)))
        print("  %-14s source=%-3d inventory=%-3d %s"
              % (m["name"], len(found), len(have), "OK" if not missing and not extra else "LECH"))
    return problems


def main():
    index = build()
    print("Tu kiem so ham (grep source vs inventory):")
    problems = self_check()
    if problems:
        print("\n".join("  !! " + p for p in problems))
        sys.exit(1)

    entries = [f for m in MODULES for f in m["functions"] if f["kind"] == "entry"]
    views = [f for m in MODULES for f in m["functions"] if f["kind"] == "view"]
    total = sum(len(m["functions"]) for m in MODULES)

    toml = move_toml()
    inv = {
        "meta": {
            "package": toml["name"],
            "version": toml["version"],
            "named_addresses": {k: ("%s (dien luc publish)" % v) for k, v in toml["addresses"].items()},
            "dev_addresses": toml["dev_addresses"],
            "dependencies": [{
                "name": "AptosFramework",
                "git": toml["dep"].get("git", "?"),
                "rev": toml["dep"].get("rev", "?"),
                "subdir": toml["dep"].get("subdir", "?"),
            }],
            "chain": "Movement testnet, chain id 250 (muc tieu; goi v2 publish o dia chi rieng)",
            "upgrade_policy": "compatible",
            "test_only": dict(TEST_ONLY),
            "nguon": "sources/*.move - KHONG lay tu tests/ hay tu ham #[test_only]",
            "thong_ke": {
                "modules": len(MODULES),
                "functions": total,
                "entry_functions": len(entries),
                "view_functions": len(views),
                "structs": sum(len(m["structs"]) for m in MODULES),
                "events": sum(len(m["events"]) for m in MODULES),
                "error_codes": len(d_utils.ERRORS["constants"]),
            },
        },
        "modules": MODULES,
    }
    with open(os.path.join(OUT, "inventory.json"), "w", encoding="utf-8") as fh:
        json.dump(inv, fh, ensure_ascii=False, indent=1, sort_keys=False)
    print("\n-> %s" % os.path.join(OUT, "inventory.json"))
    print("   module=%d ham=%d entry=%d view=%d struct=%d event=%d ma-loi=%d"
          % (len(MODULES), total, len(entries), len(views),
             inv["meta"]["thong_ke"]["structs"], inv["meta"]["thong_ke"]["events"],
             inv["meta"]["thong_ke"]["error_codes"]))


if __name__ == "__main__":
    main()
