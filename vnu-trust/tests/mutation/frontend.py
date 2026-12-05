#!/usr/bin/env python3
"""Dot bien cho vault.ts / verify.ts / chain.ts / inbox.ts / vcCrypto.ts. Chay TUAN TU. Moi dot bien: sua tam tren tep that,
chay test, khooi phuc tu ban sao trong bo nho, doi chieu sha256. Dung: python3 tests/mutation/frontend.py [ten...]"""
import hashlib, os, subprocess, sys
ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "frontend")
LIB = os.path.join(ROOT, "src", "lib")
TSX = os.path.join(ROOT, "..", "tests", "node_modules", ".bin", "tsx")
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
 ("h_inbox_no_local_tag_match", "inbox.ts", "inbox-check", [("if (!tag || inboxTagFromEpk(it.epk, key) !== tag) return; // không phải của ví này: không gọi mạng", "if (!tag) return;")]),
 ("i1_inbox_ack_ignores_put_failure", "inbox.ts", "inbox-check", [('await vault.put(into, meta.vcId, envelope, vm);', 'await vault.put("holder", meta.vcId, envelope, vm).catch(() => {});')]),
 ("i2_inbox_ack_before_put", "inbox.ts", "inbox-check", [('            await vault.put(into, meta.vcId, envelope, vm);', '            await fetchJson("POST", "/inbox/ack-batch", { items: [{ tag: c.tag, ackSecret: c.ackSecret, keep: opts.keep }] }).catch(() => {});\n            await vault.put(into, meta.vcId, envelope, vm);')]),
 ("j_inbox_keep_always_true", "inbox.ts", "inbox-check", [("{ tag: c.tag, ackSecret: c.ackSecret, keep: opts.keep }", "{ tag: c.tag, ackSecret: c.ackSecret, keep: true }")]),
 # TASK 76 (xac minh doc ca dai bit). k1: quay ve get_status tung chi so (lo chi so cho fullnode); k2: dai sai do dai van duoc nhan;
 # k3: bo dem (moi van bang goi lai dai bit).
 ("k1_verify_back_to_get_status", "verify.ts", "verify-bitstring-check", [("(V.getStatusList ?? V.getStatus!.replace(/::get_status$/, \"::get_status_list\"))", "V.getStatus!")]),
 ("k2_verify_accept_wrong_length", "verify.ts", "verify-bitstring-check", [("if (h.length !== 32768 || !/^[0-9a-fA-F]+$/.test(h)) return null;", "if (!/^[0-9a-fA-F]*$/.test(h)) return null;"), ("lRev.length > index >> 3 && lSus.length > index >> 3 && lUsed.length > index >> 3", "true"), ("const out = new Uint8Array(16384);\n      for (let i = 0; i < out.length; i++)", "const out = new Uint8Array(h.length >> 1);\n      for (let i = 0; i < out.length; i++)")]),
 ("k3_verify_no_list_cache", "verify.ts", "verify-bitstring-check", [("let v = listCache.get(k);", "let v: Promise<Uint8Array | null> | undefined;")]),
 # TASK 76 (gioi han thoi gian fullnode). l1: bo race (chi dua vao abort); l2: bo timer.
 ("l1_chain_no_race_only_abort", "chain.ts", "chain-timeout-check", [("      timedOut = true;\n      finish();\n      ctl.abort();\n      reject(new ChainTimeout(`${who} không phản hồi sau ${Number((ms / 1000).toFixed(1))} giây`));", "      timedOut = true;\n      ctl.abort();")]),
 ("l2_chain_no_timer", "chain.ts", "chain-timeout-check", [("    }, ms);\n    if (outer) {", "    }, 1e9);\n    if (outer) {")]),
 # TASK 90.9 (hop thu theo lo, verify). m1: bo kiem ackSecretOf(envelope)===ackSecret sau khi mo; m2: BATCH 50 -> 1; m3: bo so evidence.vcType voi root.vcType;
 # m4: phep DID don vi cap thanh bat buoc (bo advisory); m5: bo FAST_FAIL_MS (o day chi duoc ghi neu audit85/verify-check bat).
 ("m1_inbox_no_ackSecret_recheck", "inbox.ts", "inbox-check", [("if (ackSecretOf(envelope, key) !== c.ackSecret) {", "if (false) {")]),
 ("m2_inbox_batch_1", "inbox.ts", "inbox-check", [("const BATCH = 50;", "const BATCH = 1;")]),
 ("m3_verify_no_evidence_vctype_eq", "verify.ts", "verify-audit85-check", [("const evOk = Number(e.vcType) === Number(root.vcType);", "const evOk = true;")]),
 ("m4_verify_issuer_did_not_advisory", "verify.ts", "verify-audit85-check", [('"DID đơn vị cấp còn hoạt động", t.passed, t.detail, { advisory: true, ...exI });', '"DID đơn vị cấp còn hoạt động", t.passed, t.detail, { ...exI });')]),
 ("m5_verify_no_fast_fail", "verify.ts", "verify-audit85-check", [("const FAST_FAIL_MS = 2000;", "const FAST_FAIL_MS = 1e9;")]),
 # 92.8 (spec F3): phep "Chi so thuoc dung lo da neo" (nhom validity, KHONG advisory, doc get_root_indices MOT lan moi goc, KHONG gui chi so cho nut).
 # n1: go phep (luon dat); n2: thanh advisory (khong anh huong overallValid); n3: gui chi so van bang cho nut (goi get_status_list voi
 # purpose = chi so: moi doi so /view bi quet trong W1); n4: khong dem theo goc (moi van bang goi lai).
 ("n1_verify_indices_always_in_root", "verify.ts", "verify-batch-index-check", [("const inRoot = rootIdx.includes(sIdx);", "const inRoot = true;")]),
 ("n2_verify_indices_advisory", "verify.ts", "verify-batch-index-check", [('{ ...ex, facts: txt("Số chỉ số của lô (theo chuỗi)", rootIdx.length) });', '{ ...ex, advisory: true, facts: txt("Số chỉ số của lô (theo chuỗi)", rootIdx.length) });'), ('"Không đọc được chuỗi để kiểm chỉ số thuộc lô đã neo.", ex);', '"Không đọc được chuỗi để kiểm chỉ số thuộc lô đã neo.", { ...ex, advisory: true });')]),
 ("n3_verify_sends_index_to_node", "verify.ts", "verify-batch-index-check", [("const rootIdx = await getIndices(e.merkleRoot);", "const rootIdx = await getIndices(e.merkleRoot);\n    await views.getStatusList(issuerAddr, sIdx as 0).catch(() => null);")]),
 ("n4_verify_no_indices_cache", "verify.ts", "verify-batch-index-check", [("let v = indicesCache.get(r);", "let v: Promise<number[] | null> | undefined;")]),
 ("n5_verify_indices_null_is_ok", "verify.ts", "verify-batch-index-check", [('add("validity", "Chỉ số thuộc đúng lô đã neo", null, "Không đọc được chuỗi để kiểm chỉ số thuộc lô đã neo.", ex);', 'add("validity", "Chỉ số thuộc đúng lô đã neo", true, "Không đọc được chuỗi để kiểm chỉ số thuộc lô đã neo.", ex);')]),
 # 96.4 (cau dao chainDown trong chainViews). o1: bo thoat sau sleep; o2: khong bat cau dao khi het luot thu (chi khi nut treo);
 # o3: bat cau dao ngay o loi dau tien (ca doi chung 429 phai do); o4: khong tat cau dao khi co loi goi thanh cong.
 ("o1_chaindown_no_exit_after_sleep", "verify.ts", "verify-chaindown-check", [("        if (chainDown) return null; // lời gọi khác đã kết luận chuỗi bị chặn: không gọi thêm\n", "")]),
 ("o2_chaindown_not_on_exhausted_retries", "verify.ts", "verify-chaindown-check", [("if (slow || (retry && attempt >= RETRY_WAIT_MS.length)) chainDown = true;", "if (slow) chainDown = true;")]),
 ("o3_chaindown_on_first_error", "verify.ts", "verify-chaindown-check", [("if (slow || (retry && attempt >= RETRY_WAIT_MS.length)) chainDown = true;", "chainDown = true;")]),
 ("o4_chaindown_never_reset", "verify.ts", "verify-chaindown-check", [("          chainDown = false; // nút đã trả lời: các lời gọi sau thử lại bình thường\n", "")]),
 # 99.4 (QR chia se). q1: link khong co #k; q2: bo kiem .. / %2f; q3: doc k tu query (url.search); q4: bo kiem /verify/; q5: ten tep khong loc;
 # q6: encryptShare dung khoa co dinh (test F1/F2/F3/F5 phai do).
 ("q1_qr_link_no_key", "qrShare.ts", "qr-share-check", [("#k=${key}`;", "`;")]),
 ("q2_qr_no_traversal_check", "qrShare.ts", "qr-share-check", [('if (!raw || /[/\\\\]|%2f|%5c/i.test(raw)) throw new Error(NOT_SHARE);', 'if (!raw) throw new Error(NOT_SHARE);'), ('t.length > 0 && !/[/\\\\%\\s?#]/.test(t) && !t.includes("..") && t !== "."', 't.length > 0')]),
 ("q3_qr_key_from_query", "qrShare.ts", "qr-share-check", [("const key = keyOf(url.hash);", "const key = keyOf(url.search || url.hash);")]),
 ("q4_qr_no_verify_prefix", "qrShare.ts", "qr-share-check", [('if (!url.pathname.startsWith(prefix)) throw new Error(NOT_SHARE);\n    const raw = url.pathname.slice(prefix.length);', 'const raw = url.pathname.slice(url.pathname.lastIndexOf("/") + 1);')]),
 ("q5_qr_filename_no_filter", "qrShare.ts", "qr-share-check", [('token.slice(0, 8).replace(/[^A-Za-z0-9._-]/g, "")', "token.slice(0, 8)")]),
 ("q6_share_fixed_key", "vcCrypto.ts", "qr-share-check", [("  const k = randomBytes(32);\n  const iv = randomBytes(12);\n  const ct = await gcm(\"encrypt\", k, iv, enc.encode(canonicalize(vp)), \"vnu-vp\");", "  const k = new Uint8Array(32).fill(7);\n  const iv = new Uint8Array(12).fill(9);\n  const ct = await gcm(\"encrypt\", k, iv, enc.encode(canonicalize(vp)), \"vnu-vp\");")]),
 # 111 (trang xac minh hien noi dung). r1: noi dung "xac thuc" bo qua nhom don vi cap; r2: bo loi cap VP; r3: chuoi null coi la xac thuc;
 # r4: count doc sai vi tri trong get_root; r5: ma bam hien tren doi tuong sai.
 ("r1_verify_authentic_ignores_issuer", "verify.ts", "verify-check", [('(c.group === "integrity" || c.group === "issuer")', 'c.group === "integrity"')]),
 ("r2_verify_authentic_ignores_vp", "verify.ts", "verify-check", [("vpIntegrity === false || own === false", "own === false")]),
 ("r3_verify_authentic_null_is_true", "verify.ts", "verify-check", [("vpIntegrity === null || own === null ? null : true", "true")]),
 ("r4_verify_getroot_count_wrong_slot", "verify.ts", "verify-chaindown-check", [("count: toU(r[3])", "count: toU(r[4])")]),
 ("r5_verify_fact_hash_wrong_object", "verify.ts", "verify-check", [("contentHash = sha3_256Hex(vc);", "contentHash = sha3_256Hex(vc.credentialSubject);")]),
 # 112 (van bang cho nhan). s1: nhan khong kiem; s2: khong doc duoc ngan cho; s3: cat holder khong don muc cho; s4: bo danh sach tu choi;
 # s5: bo qua che do pending; s6: nhan doi vao ngan cho; s7: reackAll bo ngan cho.
 ("s1_vault_accept_without_check", "vault.ts", "vault-check", [('return vault.put("holder", vcId, p.envelope, p.meta);', 'const rec = { ...p, side: "holder" as const }; await store.put(await seal(rec)); await store.delete(idOf("pending", vcId)); return rec;')]),
 ("s2_vault_pending_unreadable", "vault.ts", "vault-check", [("!SIDES.includes(rec.side)", '(rec.side !== "holder" && rec.side !== "issuer")')]),
 ("s3_vault_holder_keeps_pending", "vault.ts", "vault-check", [('      if (side === "holder") await store.delete(idOf("pending", vcId));\n', "")]),
 ("s4_inbox_ignores_declined", "inbox.ts", "inbox-check", [('(declined.has(meta.vcId) || !!(await vault.get("pending", meta.vcId)))', '!!(await vault.get("pending", meta.vcId))')]),
 ("s5_inbox_ignores_into", "inbox.ts", "inbox-check", [('const into: SyncInto = opts.into ?? "holder";', 'const into: SyncInto = "holder";')]),
 ("s6_inbox_duplicate_pending", "inbox.ts", "inbox-check", [('(declined.has(meta.vcId) || !!(await vault.get("pending", meta.vcId)))', "declined.has(meta.vcId)")]),
 ("s7_inbox_reack_skips_pending", "inbox.ts", "inbox-check", [('[...await vault.list("holder"), ...await vault.list("pending")]', 'await vault.list("holder")')]),
 # presentationPayload dung chung chia se + kiem van bang cho nhan. t1: bo khoa cong khai don vi cap; t2: holder ky sai noi dung.
 ("t1_present_drops_issuer_key", "verify.ts", "verify-check", [('issuerPublicKeyHex: issuerKeys.get(m.issuerAddress) ?? "",', 'issuerPublicKeyHex: "",')]),
 ("t2_present_signs_wrong_content", "verify.ts", "verify-check", [("    holderProof: signMessage(wallet, canonicalize(vp)),", "    holderProof: signMessage(wallet, canonicalize({ ...vp, created: \"x\" })),")]),
 # 116 (A1): phep "Ten don vi cap da duoc phe duyet". Moi rao trong checkIssuerName/verifyPayload mot dot bien; ca bat o verify-check.ts
 # (muc "116 (A1)": cac ca "ten don vi: ..."). Nguyen van doi chieu voi verify.ts cua fixer.
 ("u1_name_no_hash_compare", "verify.ts", "verify-check", [("if (docHash !== info.hash) return bad(", "if (false && docHash !== info.hash) return bad(")]),
 ("u2_name_no_subject_compare", "verify.ts", "verify-check", [(" || normAddr(doc.subject) !== addr) return bad(", ") return bad(")]),
 ("u2b_name_no_type_compare", "verify.ts", "verify-check", [('if (doc.type !== "VNUDelegationCredential" || normAddr(doc.subject)', "if (normAddr(doc.subject)")]),
 ("u3_name_no_approvedBy_compare", "verify.ts", "verify-check", [("if (normAddr(doc.issuerAddress) !== info.approvedBy) return bad(", "if (false && normAddr(doc.issuerAddress) !== info.approvedBy) return bad(")]),
 ("u4_name_empty_ok", "verify.ts", "verify-check", [('if (typeof doc.name !== "string" || doc.name.trim() === "") return bad(', 'if (typeof doc.name !== "string") return bad(')]),
 ("u4b_name_missing_ok", "verify.ts", "verify-check", [('if (typeof doc.name !== "string" || doc.name.trim() === "") return bad(', 'if (false) return bad(')]),
 ("u5_name_info_null_is_true", "verify.ts", "verify-check", [('return { passed: null, detail: "Không đọc được chuỗi để kiểm chứng thư phê duyệt đơn vị cấp."', 'return { passed: true, detail: "Không đọc được chuỗi để kiểm chứng thư phê duyệt đơn vị cấp."')]),
 ("u5b_name_doc_null_is_true", "verify.ts", "verify-check", [('return { passed: null, detail: "Không tải được chứng thư phê duyệt để đối chiếu."', 'return { passed: true, detail: "Không tải được chứng thư phê duyệt để đối chiếu."')]),
 ("u6_name_not_only_if_anchored_by_issuer", "verify.ts", "verify-check", [("if (anchoredByIssuer && typeof views.getIssuerInfo", "if (typeof views.getIssuerInfo")]),
 ("u7_name_no_info_cache", "verify.ts", "verify-check", [("let v = infoCache.get(a);", "let v: Promise<any> | undefined;")]),
 ("u7b_name_no_doc_cache", "verify.ts", "verify-check", [("let v = docCache.get(cid);", "let v: Promise<any> | undefined;")]),
 ("u8_name_no_empty_cid_check", "verify.ts", "verify-check", [('if (info.cid === "" || info.hash === "") return bad(', 'if (false) return bad(')]),
 ("u9_name_without_optional_views_guard", "verify.ts", "verify-check", [('typeof views.getIssuerInfo === "function" && typeof views.getApprovalDoc === "function"', "true")]),
 ("u10_name_not_advisory", "verify.ts", "verify-check", [('n.passed, n.detail, { advisory: true, ...exI, facts: n.facts }', 'n.passed, n.detail, { ...exI, facts: n.facts }')]),
 ("u11_info_cid_not_utf8_decoded", "verify.ts", "verify-batch-index-check", [('cid = new TextDecoder("utf-8", { fatal: true }).decode(hexToBytes(String(r[2])));', 'cid = String(r[2]);')]),
 ("u12_info_hash_not_lowercased", "verify.ts", "verify-batch-index-check", [('const h = String(r[3]).toLowerCase();', 'const h = String(r[3]);')]),
 # 117 (trang xac minh the theo van bang). Bat o verify-view-check (statusOf/scope/mergeChecks/summarizeStates dung du lieu verifyPayload).
 ("v117_s1_revoked_before_wrong_holder", "verify.ts", "verify-view-check", [('  c = pick(named("Văn bằng cấp cho đúng người giữ", false));\n  if (c) return res("wrong-holder", "Không cấp cho người trình bày", c);\n', ""), ('  c = pick((x) => x.passed === false && (x.name === "Văn bằng chưa bị thu hồi" || x.name === "Gốc Merkle chưa bị thu hồi"));\n  if (c) return res("revoked", "Đã bị thu hồi", c);\n', '  c = pick((x) => x.passed === false && (x.name === "Văn bằng chưa bị thu hồi" || x.name === "Gốc Merkle chưa bị thu hồi"));\n  if (c) return res("revoked", "Đã bị thu hồi", c);\n  c = pick(named("Văn bằng cấp cho đúng người giữ", false));\n  if (c) return res("wrong-holder", "Không cấp cho người trình bày", c);\n')]),
 ("v117_s2_tampered_own_only", "verify.ts", "verify-view-check", [('let c = pick((x) => x.group === "integrity" && x.passed === false);', 'let c = ownC.find((x) => x.group === "integrity" && x.passed === false);')]),
 ("v117_s3a_unauthorized_includes_vp", "verify.ts", "verify-view-check", [('c = ownC.find((x) => x.group === "issuer" && x.passed === false);', 'c = pick((x) => x.group === "issuer" && x.passed === false);')]),
 ("v117_s3b_no_unknown_branch", "verify.ts", "verify-view-check", [('c = pick((x) => (x.group === "integrity" || x.group === "issuer") && x.passed === null);', 'c = undefined;')]),
 ("v117_s4a_root_missing_no_batch_scope", "verify.ts", "verify-view-check", [('"Gốc Merkle không có trên chuỗi: văn bằng chưa từng được neo.", exB);', '"Gốc Merkle không có trên chuỗi: văn bằng chưa từng được neo.", ex);')]),
 ("v117_s4b_root_anchor_no_batch_scope", "verify.ts", "verify-view-check", [('{ ...exB, facts: [...hex("Người neo (theo chuỗi)"', '{ ...ex, facts: [...hex("Người neo (theo chuỗi)"')]),
 ("v117_s4c_root_exists_no_batch_scope", "verify.ts", "verify-view-check", [('{ ...exB, facts: [...hex("Gốc Merkle", e.merkleRoot)', '{ ...ex, facts: [...hex("Gốc Merkle", e.merkleRoot)')]),
 ("v117_s5_issuer_trusted_no_issuer_scope", "verify.ts", "verify-view-check", [('"Đơn vị cấp còn được tin cậy", a.passed, a.detail, { advisory: true, ...exI }', '"Đơn vị cấp còn được tin cậy", a.passed, a.detail, { advisory: true, ...ex }')]),
 ("v117_s6a_batch_key_no_issuer", "verify.ts", "verify-view-check", [('scopeKey: `${String(e.merkleRoot).toLowerCase()}|${issuerAddr}` };', 'scopeKey: `${String(e.merkleRoot).toLowerCase()}` };')]),
 ("v117_s6b_batch_key_not_lowercased", "verify.ts", "verify-view-check", [('scopeKey: `${String(e.merkleRoot).toLowerCase()}|${issuerAddr}` };', 'scopeKey: `${String(e.merkleRoot)}|${issuerAddr}` };')]),
 ("v117_s7_merge_ignores_detail", "verifyView.ts", "verify-view-check", [(" && c.detail === first.detail", "")]),
 ("v117_s8_summary_counts_all_valid", "verifyView.ts", "verify-view-check", [('const valid = all.filter((s) => s.state === "valid").length;', 'const valid = all.length;')]),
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
            r = subprocess.run([TSX, f"tests/{test}.ts"], cwd=ROOT, capture_output=True, text=True)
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
