#!/usr/bin/env python3
"""Dot bien cho vault.ts / verify.ts. Chay TUAN TU. Moi dot bien: sua tam tren tep that,
chay test, khooi phuc tu ban sao trong bo nho, doi chieu sha256. Dung: python3 frontend/scripts/frontend-mutation.py [ten...]"""
import hashlib, os, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(ROOT, "src", "lib")
TSX = os.path.join(ROOT, "..", "backend", "node_modules", ".bin", "tsx")
M = [
 ("a_vault_no_verifyProof", "vault.ts", "vault-check", [("if (meta.merkleRoot != null && !verifyProof(", "if (false && !verifyProof(")]),
 ("b_vault_fixed_aad", "vault.ts", "vault-check", [('enc.encode(JSON.stringify(rec)), id);', 'enc.encode(JSON.stringify(rec)), "x");'), ('fromB64url(row.ct), row.id);', 'fromB64url(row.ct), "x");')]),
 # b2: AAD co dinh BI CHE boi phep so idOf(rec)!==row.id trong unseal (hai lop rao); bo ca hai thi test phai do.
 ("b2_vault_no_aad_no_idcheck", "vault.ts", "vault-check", [('enc.encode(JSON.stringify(rec)), id);', 'enc.encode(JSON.stringify(rec)), "x");'), ('fromB64url(row.ct), row.id);', 'fromB64url(row.ct), "x");'), ("if (idOf(rec.side, rec.vcId) !== row.id) return null;", "")]),
 ("c_verify_no_issuer_sig", "verify.ts", "verify-check", [("return verifySignature(e.issuerPublicKeyHex, canonicalize(vc), e.proofValue);", "return true;")]),
 ("d_verify_null_is_ok", "verify.ts", "verify-check", [("core.some((c) => c.passed === null)", "false")]),
 ("e_verify_no_subject_eq", "verify.ts", "verify-check", [("subj === holderDid && ", "")]),
 ("f_verify_no_revoked_bit", "verify.ts", "verify-check", [('add("validity", "Văn bằng chưa bị thu hồi", !st.revoked,', 'add("validity", "Văn bằng chưa bị thu hồi", true,')]),
 # GD4 (hop thu mu). g: muc holder dung dia chi lam kid; h: bo so tag cuc bo; i1/i2: ack khong sau put thanh cong; j: keep co dinh true.
 ("g_seal_holder_kid_is_address", "vcCrypto.ts", "inbox-check", [("      kid = k.tag;", "      kid = normAddr(r.address);")]),
 ("h_inbox_no_local_tag_match", "inbox.ts", "inbox-check", [("if (!tag || inboxTagFromEpk(it.epk, key) !== tag) return true;", "if (!tag) return true;")]),
 ("i1_inbox_ack_ignores_put_failure", "inbox.ts", "inbox-check", [('await vault.put("holder", meta.vcId, envelope, vm);', 'await vault.put("holder", meta.vcId, envelope, vm).catch(() => {});')]),
 ("i2_inbox_ack_before_put", "inbox.ts", "inbox-check", [('    try {\n      if (!(await vault.get("holder", meta.vcId))) {', '    await fetchJson("POST", `/inbox/${tag}/ack`, { ackSecret, keep: opts.keep }).catch(() => {});\n    try {\n      if (!(await vault.get("holder", meta.vcId))) {')]),
 ("j_inbox_keep_always_true", "inbox.ts", "inbox-check", [("{ ackSecret, keep: opts.keep }", "{ ackSecret, keep: true }")]),
 # TASK 76 (xac minh doc ca dai bit). k1: quay ve get_status tung chi so (lo chi so cho fullnode); k2: dai sai do dai van duoc nhan;
 # k3: bo dem (moi van bang goi lai dai bit).
 ("k1_verify_back_to_get_status", "verify.ts", "verify-bitstring-check", [("(V.getStatusList ?? V.getStatus!.replace(/::get_status$/, \"::get_status_list\"))", "V.getStatus!")]),
 ("k2_verify_accept_wrong_length", "verify.ts", "verify-bitstring-check", [("if (h.length !== 32768 || !/^[0-9a-fA-F]+$/.test(h)) return null;", "if (!/^[0-9a-fA-F]*$/.test(h)) return null;"), ("lRev.length > index >> 3 && lSus.length > index >> 3 && lUsed.length > index >> 3", "true"), ("const out = new Uint8Array(16384);\n      for (let i = 0; i < out.length; i++)", "const out = new Uint8Array(h.length >> 1);\n      for (let i = 0; i < out.length; i++)")]),
 ("k3_verify_no_list_cache", "verify.ts", "verify-bitstring-check", [("let v = listCache.get(k);", "let v: Promise<Uint8Array | null> | undefined;")]),
 # TASK 76 (gioi han thoi gian fullnode). l1: bo race (chi dua vao abort); l2: bo timer.
 ("l1_chain_no_race_only_abort", "chain.ts", "chain-timeout-check", [("      timedOut = true;\n      finish();\n      ctl.abort();\n      reject(new ChainTimeout(`${who} không phản hồi sau ${Number((ms / 1000).toFixed(1))} giây`));", "      timedOut = true;\n      ctl.abort();")]),
 ("l2_chain_no_timer", "chain.ts", "chain-timeout-check", [("    }, ms);\n    if (outer) {", "    }, 1e9);\n    if (outer) {")]),
]
sha = lambda b: hashlib.sha256(b).hexdigest()
want = sys.argv[1:]
bad = 0
for name, f, test, subs in M:
    if want and name not in want: continue
    p = os.path.join(LIB, f); orig = open(p, "rb").read(); h0 = sha(orig); s = orig.decode()
    for a, b in subs:
        if s.count(a) != 1: print(f"{name}: KHONG TIM THAY mau ({s.count(a)}): {a}"); bad += 1; break
        s = s.replace(a, b)
    else:
        try:
            open(p, "w").write(s)
            r = subprocess.run([TSX, f"scripts/{test}.ts"], cwd=ROOT, capture_output=True, text=True)
            out = r.stdout + r.stderr
            fails = [l.strip() for l in out.splitlines() if l.strip().startswith(("FAIL", "SAI", "X ", "LOI"))]
            red = r.returncode != 0
        finally:
            open(p, "wb").write(orig)
        ok = sha(open(p, "rb").read()) == h0
        print(f"{name}: {'DO (tot)' if red else 'XANH (SONG SOT!)'} exit={r.returncode} khoiphuc_sha={'khop' if ok else 'LECH'}")
        for l in fails[:4]: print("   ", l)
        if not red or not ok: bad += 1
sys.exit(1 if bad else 0)
