#!/usr/bin/env python3
"""Dot bien cho vault.ts / verify.ts / chain.ts / inbox.ts / vcCrypto.ts. Chay TUAN TU. Moi dot bien: sua tam tren tep that,
chay test, khooi phuc tu ban sao trong bo nho, doi chieu sha256. Dung: python3 tests/mutation/frontend.py [ten...]"""
import os as _o, sys as _s; _s.path.insert(0, _o.path.dirname(_o.path.dirname(_o.path.abspath(__file__))))  # _guard.py nam o tests/mutation/
import hashlib, os, re, subprocess, sys, time
sys.stdout.reconfigure(line_buffering=True)
import _guard
ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), "frontend")
LIB = os.path.join(ROOT, "src", "lib")
TSX = os.path.join(ROOT, "..", "tests", "node_modules", ".bin", "tsx")
M = [
 ("a_vault_no_verifyProof", "vault.ts", "vault-check", [("if (meta.merkleRoot != null && !verifyProof(", "if (false && !verifyProof(")]),
 ("b_vault_fixed_aad", "vault.ts", "vault-check", [('enc.encode(JSON.stringify(rec)), id);', 'enc.encode(JSON.stringify(rec)), "x");'), ("await openWith(vaultKeys, row, row.id);", 'await openWith(vaultKeys, row, "x");')]),
 # b2: AAD co dinh BI CHE boi phep so idOf(rec)!==row.id trong unseal (hai lop rao); bo ca hai thi test phai do.
 ("b2_vault_no_aad_no_idcheck", "vault.ts", "vault-check", [('enc.encode(JSON.stringify(rec)), id);', 'enc.encode(JSON.stringify(rec)), "x");'), ("await openWith(vaultKeys, row, row.id);", 'await openWith(vaultKeys, row, "x");'), ("if (idOf(rec.side, rec.vcId) !== row.id) return null;", "")]),
 ("c_verify_no_issuer_sig", "verify.ts", "verify-check", [("return verifySignature(publicKeyHex, canonicalize(credentialContent(vc)), proofValue) ? null : \"\";", "return null;")]),
 ("d_verify_null_is_ok", "verify.ts", "verify-check", [("core.some((c) => c.passed === null)", "false")]),
 ("e_verify_no_subject_eq", "verify.ts", "verify-check", [("subj === holderDid && ", "")]),
 ("f_verify_no_revoked_bit", "verify.ts", "verify-check", [('add("validity", "Văn bằng chưa bị thu hồi", !st.revoked,', 'add("validity", "Văn bằng chưa bị thu hồi", true,')]),
 # GD4 (hop thu mu). g: muc holder dung dia chi lam kid; h: bo so tag cuc bo; i1/i2: ack khong sau put thanh cong; j: keep co dinh true.
 ("g_seal_holder_kid_is_address", "vcCrypto.ts", "inbox-check", [("      kid = k.tag;", "      kid = normAddr(r.address);")]),
 ("h_inbox_no_local_tag_match", "inbox.ts", "inbox-check", [("keys.find((k) => inboxTagFromEpk(it.epk, k) === tag) : undefined;", "keys[0] : undefined;")]),
 ("i1_inbox_ack_ignores_put_failure", "inbox.ts", "inbox-check", [('await vault.put(into, meta.vcId, envelope, vm);', 'await vault.put("holder", meta.vcId, envelope, vm).catch(() => {});')]),
 ("i2_inbox_ack_before_put", "inbox.ts", "inbox-check", [('            await vault.put(into, meta.vcId, envelope, vm);', '            await fetchJson("POST", "/inbox/ack-batch", { items: [{ tag: c.tag, ackSecret: c.ackSecret, keep: opts.keep }] }).catch(() => {});\n            await vault.put(into, meta.vcId, envelope, vm);')]),
 ("j_inbox_keep_always_true", "inbox.ts", "inbox-check", [("{ tag: c.tag, ackSecret: c.ackSecret, keep: opts.keep }", "{ tag: c.tag, ackSecret: c.ackSecret, keep: true }")]),
 # TASK 76 (gioi han thoi gian fullnode). l1: bo race (chi dua vao abort); l2: bo timer.
 ("l1_chain_no_race_only_abort", "chain.ts", "chain-timeout-check", [("      timedOut = true;\n      finish();\n      ctl.abort();\n      reject(new ChainTimeout(`${who} không phản hồi sau ${Number((ms / 1000).toFixed(1))} giây`));", "      timedOut = true;\n      ctl.abort();")]),
 ("l2_chain_no_timer", "chain.ts", "chain-timeout-check", [("    }, ms);\n    if (outer) {", "    }, 1e9);\n    if (outer) {")]),
 # TASK 90.9 (hop thu theo lo, verify). m1: bo kiem ackSecretOf(envelope)===ackSecret sau khi mo; m2: BATCH 50 -> 1; m3: bo so evidence.vcType voi root.vcType;
 # m4: phep DID don vi cap thanh bat buoc (bo advisory); m5: bo FAST_FAIL_MS (o day chi duoc ghi neu audit85/verify-check bat).
 ("m1_inbox_no_ackSecret_recheck", "inbox.ts", "inbox-check", [("if (firstOf(keys, (k) => ackSecretOf(envelope, k)) !== c.ackSecret) {", "if (false) {")]),
 ("m2_inbox_batch_1", "inbox.ts", "inbox-check", [("const BATCH = 50;", "const BATCH = 1;")]),
 ("m3_verify_no_evidence_vctype_eq", "verify.ts", "verify-audit85-check", [("const evOk = Number(e.vcType) === Number(root.vcType);", "const evOk = true;")]),
 ("m4_verify_issuer_did_not_advisory", "verify.ts", "verify-audit85-check", [('t.detail, {\n        advisory: true, ...exI,\n', 't.detail, {\n        ...exI,\n')]),   # 138.18: lenh goi nhieu dong (them facts ke nhiem); 126: phep gop 'tin cay' (DID + quyen) van la tham khao
 ("m5_verify_no_fast_fail", "verify.ts", "verify-audit85-check", [("const FAST_FAIL_MS = 2000;", "const FAST_FAIL_MS = 1e9;")]),
 # 92.8 (spec F3): phep "Chi so thuoc dung lo da neo" (nhom validity, KHONG advisory, doc get_root_indices MOT lan moi goc, KHONG gui chi so cho nut).
 # n1: go phep (luon dat); n2: thanh advisory (khong anh huong overallValid); n3: gui chi so van bang cho nut (goi get_status_list voi
 # purpose = chi so: moi doi so /view bi quet trong W1); n4: khong dem theo goc (moi van bang goi lai).
 ("n2_verify_indices_advisory", "verify.ts", "verify-batch-index-check", [('add("validity", "Chỉ số trạng thái hợp lệ", idxCheck.passed, idxCheck.detail,\n      { ...ex, facts: [', 'add("validity", "Chỉ số trạng thái hợp lệ", idxCheck.passed, idxCheck.detail,\n      { ...ex, advisory: true, facts: [')]),
 # 96.4 (cau dao chainDown trong chainViews). o1: bo thoat sau sleep; o2: khong bat cau dao khi het luot thu (chi khi nut treo);
 # o3: bat cau dao ngay o loi dau tien (ca doi chung 429 phai do); o4: khong tat cau dao khi co loi goi thanh cong.
 ("o2_chaindown_not_on_exhausted_retries", "verify.ts", "verify-chaindown-check", [("if (slow || (retry && attempt >= RETRY_WAIT_MS.length)) {", "if (slow) {")]),
 ("o3_chaindown_on_first_error", "verify.ts", "verify-chaindown-check", [("if (slow || (retry && attempt >= RETRY_WAIT_MS.length)) {", "if (true) {")]),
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
 ("r5_verify_fact_hash_wrong_object", "verify.ts", "verify-check", [("contentHash = sha3_256Hex(credentialContent(vc));", "contentHash = sha3_256Hex(vc.credentialSubject);")]),
 # 112 (van bang cho nhan). s1: nhan khong kiem; s2: khong doc duoc ngan cho; s3: cat holder khong don muc cho; s4: bo danh sach tu choi;
 # s5: bo qua che do pending; s6: nhan doi vao ngan cho; s7: reackAll bo ngan cho.
 ("s1_vault_accept_without_check", "vault.ts", "vault-check", [('return vault.put("holder", vcId, p.envelope, p.meta, p.inbox);', 'const rec = { ...p, side: "holder" as const }; await store.put(await seal(rec)); await store.delete(idOf("pending", vcId)); return rec;')]),
 ("s2_vault_pending_unreadable", "vault.ts", "vault-check", [("!SIDES.includes(rec.side)", '(rec.side !== "holder" && rec.side !== "issuer")')]),
 ("s3_vault_holder_keeps_pending", "vault.ts", "vault-check", [('      if (side === "holder") await store.delete(idOf("pending", vcId));\n', "")]),
 ("s4_inbox_ignores_declined", "inbox.ts", "inbox-check", [('(declined.has(meta.vcId) || !!(await vault.get("pending", meta.vcId)))', '!!(await vault.get("pending", meta.vcId))')]),
 ("s5_inbox_ignores_into", "inbox.ts", "inbox-check", [('const into: SyncInto = opts.into ?? "holder";', 'const into: SyncInto = "holder";')]),
 ("s6_inbox_duplicate_pending", "inbox.ts", "inbox-check", [('(declined.has(meta.vcId) || !!(await vault.get("pending", meta.vcId)))', "declined.has(meta.vcId)")]),
 ("s7_inbox_reack_skips_pending", "inbox.ts", "inbox-check", [('[...await vault.list("holder"), ...await vault.list("pending")]', 'await vault.list("holder")')]),
 # presentationPayload dung chung chia se + kiem van bang cho nhan. t1: bo khoa cong khai don vi cap; t2: holder ky sai noi dung.
 ("t1_present_drops_issuer_key", "verify.ts", "verify-check", [('issuerPublicKeyHex: signerOf(items[i]!),', 'issuerPublicKeyHex: "",')]),
 ("t2_present_holderproof_wrong_value", "verify.ts", "verify-check", [("    holderProof: (vp.proof as { proofValue: string }).proofValue,", "    holderProof: items[0]?.meta.proofValue ?? \"\",")]),
 # 116 (A1): phep "Ten don vi cap da duoc phe duyet". Moi rao trong checkIssuerName/verifyPayload mot dot bien; ca bat o verify-check.ts
 # (muc "116 (A1)": cac ca "ten don vi: ..."). Nguyen van doi chieu voi verify.ts cua fixer.
 ("u1_name_no_hash_compare", "didProfile.ts", "verify-check", [('if (docHash === "" || docHash !== info.hash.toLowerCase()) return', 'if (false) return')]),   # logic dung chung approvalDocProblem (A7)
 ("u2_name_no_subject_compare", "didProfile.ts", "verify-check", [(' || normAddress(doc.subject) !== normAddress(addr)) return "Chứng thư', ') return "Chứng thư')]),
 ("u2b_name_no_type_compare", "didProfile.ts", "verify-check", [('if (doc.type !== "VNUDelegationCredential" || normAddress(doc.subject)', "if (normAddress(doc.subject)")]),
 ("u3_name_no_approvedBy_compare", "didProfile.ts", "verify-check", [("if (normAddress(doc.issuerAddress) !== normAddress(info.approvedBy)) return", "if (false) return")]),
 ("u4_name_empty_ok", "didProfile.ts", "verify-check", [('if (typeof doc.name !== "string" || doc.name.trim() === "") return "Chứng', 'if (typeof doc.name !== "string") return "Chứng')]),
 ("u4b_name_missing_ok", "didProfile.ts", "verify-check", [('if (typeof doc.name !== "string" || doc.name.trim() === "") return "Chứng', 'if (false) return "Chứng')]),
 ("u5_name_info_null_is_true", "verify.ts", "verify-check", [('return { passed: null, detail: "Không đọc được chuỗi để kiểm chứng thư phê duyệt đơn vị cấp."', 'return { passed: true, detail: "Không đọc được chuỗi để kiểm chứng thư phê duyệt đơn vị cấp."')]),
 ("u5b_name_doc_null_is_true", "verify.ts", "verify-check", [('return { passed: null, detail: "Không tải được chứng thư phê duyệt để đối chiếu."', 'return { passed: true, detail: "Không tải được chứng thư phê duyệt để đối chiếu."')]),
 ("u7b_name_no_doc_cache", "verify.ts", "verify-check", [("let v = docCache.get(cid);", "let v: Promise<any> | undefined;")]),
 ("u8_name_no_empty_cid_check", "verify.ts", "verify-check", [('if (info.cid === "" || info.hash === "") return bad(', 'if (false) return bad(')]),
 # 117 (trang xac minh the theo van bang). Bat o verify-view-check (statusOf/scope/mergeChecks/summarizeStates dung du lieu verifyPayload).
 ("v117_s1_revoked_before_wrong_holder", "verify.ts", "verify-view-check", [('  c = pick(named("Văn bằng cấp cho đúng người giữ", false));\n  if (c) return res("wrong-holder", "Không cấp cho người trình bày", c);\n', ""), ('  c = pick((x) => x.passed === false && (x.name === "Văn bằng chưa bị thu hồi" || x.name === "Gốc Merkle chưa bị thu hồi"));\n  if (c) return res("revoked", "Đã bị thu hồi", c);\n', '  c = pick((x) => x.passed === false && (x.name === "Văn bằng chưa bị thu hồi" || x.name === "Gốc Merkle chưa bị thu hồi"));\n  if (c) return res("revoked", "Đã bị thu hồi", c);\n  c = pick(named("Văn bằng cấp cho đúng người giữ", false));\n  if (c) return res("wrong-holder", "Không cấp cho người trình bày", c);\n')]),
 ("v117_s2_tampered_own_only", "verify.ts", "verify-view-check", [('let c = pick((x) => x.group === "integrity" && x.passed === false);', 'let c = ownC.find((x) => x.group === "integrity" && x.passed === false);')]),
 ("v117_s3a_unauthorized_includes_vp", "verify.ts", "verify-view-check", [('c = ownC.find((x) => x.group === "issuer" && x.passed === false);', 'c = pick((x) => x.group === "issuer" && x.passed === false);')]),
 ("v117_s3b_no_unknown_branch", "verify.ts", "verify-view-check", [('c = pick((x) => (x.group === "integrity" || x.group === "issuer") && x.passed === null);', 'c = undefined;')]),
 ("v117_s4a_root_missing_no_batch_scope", "verify.ts", "verify-view-check", [('"Gốc Merkle không có trên chuỗi: văn bằng chưa từng được neo.", exB);', '"Gốc Merkle không có trên chuỗi: văn bằng chưa từng được neo.", ex);')]),
 ("v117_s4b_root_anchor_no_batch_scope", "verify.ts", "verify-view-check", [('{ ...exB, facts: [\n          ...hex("Gốc Merkle", e.merkleRoot)', '{ ...ex, facts: [\n          ...hex("Gốc Merkle", e.merkleRoot)')]),   # 126: phep gop neo + co tren chuoi
 ("v117_s4c_root_revoked_no_batch_scope", "verify.ts", "verify-view-check", [('{ ...exB, facts: root.exists && root.revoked', '{ ...ex, facts: root.exists && root.revoked')]),   # 126: doi ten: nay la phep "Goc Merkle chua bi thu hoi"
 ("v117_s5_issuer_trusted_no_issuer_scope", "verify.ts", "verify-view-check", [('t.detail, {\n        advisory: true, ...exI,\n', 't.detail, {\n        advisory: true, ...ex,\n')]),
 ("v117_s6a_batch_key_no_issuer", "verify.ts", "verify-view-check", [('scopeKey: `${String(e.merkleRoot).toLowerCase()}|${issuerAddr}` };', 'scopeKey: `${String(e.merkleRoot).toLowerCase()}` };')]),
 ("v117_s6b_batch_key_not_lowercased", "verify.ts", "verify-view-check", [('scopeKey: `${String(e.merkleRoot).toLowerCase()}|${issuerAddr}` };', 'scopeKey: `${String(e.merkleRoot)}|${issuerAddr}` };')]),
 ("v117_s7_merge_ignores_detail", "verifyView.ts", "verify-view-check", [(" && c.detail === first.detail", "")]),
 ("v117_s8_summary_counts_all_valid", "verifyView.ts", "verify-view-check", [('const valid = all.filter((s) => s.state === "valid").length;', 'const valid = all.length;')]),
 # p120_b (go `if (hardDown) return null;` dau vong thu) BO KHOI DANH SACH (124.3B): TUONG DUONG. Dong ngay sau acquire() da co `if (hardDown || ...) { release(); return null; }`,
 # nen khi hardDown moi loi goi van tra null va khong goi fetch; khac biet chi la THOI DIEM (dong cu khong cho acquire, dong sau co the cho xep hang roi moi tra null). Khong quan sat duoc qua dem fetch.
 ("p120_d_no_did_memo", "verify.ts", "pending-scale-check", [("      let v = didMemo.get(k);", "      let v: Promise<boolean | null> | undefined;")]),
 ("p120_f_cache_null_did", "verify.ts", "pending-scale-check", [("        void v.then((x) => { if (x === null && didMemo.get(k) === v) didMemo.delete(k); });\n", "")]),
 ("p120_g_cache_null_list", "verify.ts", "pending-scale-check", [("        void v.then((x) => { if (x === null && listMemo.get(k) === v) listMemo.delete(k); });\n", "")]),
 # 121 (ho so DID, did-profile-check): luong "doi chieu ho so voi chuoi" va "suy ra ho so tu chuoi". Moi rao mot dot bien.
 ("r121_a_check_error_is_match", "didProfile.ts", "did-profile-check", [("  } catch {\n    return unknown;\n  }", '  } catch {\n    return { role: "match", grantedBy: "match", grantedAt: "match", roleVersion: "match" };\n  }')]),   # ca C4: chuoi loi => unknown
 ("r121_b_grantedby_from_other_input", "didProfile.ts", "did-profile-check", [("const grantedBy = normAddress(record.approvedBy);", "const grantedBy = normAddress(inp.rootAdmin ?? record.approvedBy);")]),   # ca D2: grantedBy chi tu get_role
 ("r121_d_noRole_abort_not_null", "didProfile.ts", "did-profile-check", [("if (isNoRoleAbort(e)) return null;", "")]),   # ca C0/C3: abort 2006 => khong co vai tro
 ("r121_e_needs_ignores_grantedAt", "didProfile.ts", "did-profile-check", [("if (p.grantedAt !== facts.grantedAt || p.roleVersion !== facts.roleVersion) return true;", "if (p.roleVersion !== facts.roleVersion) return true;")]),   # ca N3: lech grantedAt => can cap nhat
 # 121 (Data Integrity eddsa-jcs-2022). Moi rao mot dot bien; ca bat o ghi sau dau #.
 ("di_a_verify_merkle_no_strip", "verify.ts", "verify-check", [("contentHash = sha3_256Hex(credentialContent(vc));", "contentHash = sha3_256Hex(vc);")]),   # DI to hop VC moi: la Merkle phai tren VC bo proof
 ("di_b_checkcredential_no_strip", "vcCrypto.ts", "vc-crypto-check", [("if (sha3_256Hex(credentialContent(plain)) !== expected.contentHash.toLowerCase())", "if (sha3_256Hex(plain) !== expected.contentHash.toLowerCase())")]),   # ca 'VC co proof nhung'
 ("di_c_hashdata_order_swapped", "dataIntegrity.ts", "data-integrity-check", [("out.set(sha256(enc.encode(jcs(proofConfig))), 0);\n  out.set(sha256(enc.encode(jcs(stripProof(unsecured)))), 32);", "out.set(sha256(enc.encode(jcs(proofConfig))), 32);\n  out.set(sha256(enc.encode(jcs(stripProof(unsecured)))), 0);")]),   # V2 hashData == combinedHashJCS
 ("di_d_no_verificationmethod_check", "dataIntegrity.ts", "data-integrity-check", [("} else if (expected.controllerDid === \"\" || vm !== `${expected.controllerDid}#key-1`) {", "} else if (false) {")]),   # X5 (mau cap nhat 138.13: nhanh did:key tach rieng, vm = proof.verificationMethod)
 ("di_e_no_proofpurpose_check", "dataIntegrity.ts", "data-integrity-check", [("if (proof.proofPurpose !== expected.purpose) return", "if (false) return")]),   # X4, R2
 ("di_f_no_evidence_proofvalue_eq", "verify.ts", "verify-check", [("return proofValue === vc.proof.proofValue ? null :", "return true ? null :")]),   # DI evidence.proofValue != proof.proofValue
 ("di_g_no_holderproof_eq", "verify.ts", "verify-check", [("holderSigOk = r.ok && p.holderProof === (vp.proof as Record<string, unknown>).proofValue;", "holderSigOk = r.ok;")]),   # DI holderProof != vp.proof.proofValue
 ("di_h_vc_branch_never_di", "verify.ts", "verify-check", [('const vcHasProof = isObj(vc.proof) && vc.proof.type === "DataIntegrityProof";', "const vcHasProof = false;")]),   # DI ha cap / VC moi
 ("di_i_vc_branch_any_proof", "verify.ts", "verify-check", [('    if (isObj(vc.proof) && vc.proof.type === "DataIntegrityProof") {\n      const r = verifyDI(stripDisclosures(vc)', "    if (isObj(vc.proof)) {\n      const r = verifyDI(stripDisclosures(vc)")]),   # DI proof.type khac DI => duong cu
 ("di_k_no_created_check", "dataIntegrity.ts", "data-integrity-check", [("!DATE_TIME_STAMP.test(proof.created) || ", "")]),   # X3 created sai dang
 ("di_l_jcs_no_undefined_guard", "dataIntegrity.ts", "data-integrity-check", [("if (x === undefined) throw", "if (false) throw")]),   # J1
 ("vd_a_title_no_trusted_gate", "vcDisplay.ts", "vc-display-check", [("if (trusted && typeof plain?.name === \"string\"", "if (typeof plain?.name === \"string\"")]),   # 121.21: name chua xac thuc van hien
 ("vd_b_description_no_trusted_gate", "vcDisplay.ts", "vc-display-check", [("return trusted && typeof plain?.description", "return typeof plain?.description")]),   # description chua xac thuc van hien
 # 123.5: vaultTitle (tieu de ket = nhan + nganh/ten chung chi), credentialTitle trusted khong name = vaultTitle.
 ("vt_a_vaulttitle_no_extra", "vcDisplay.ts", "vc-display-check", [('const extra = vcType === 8 ? null : vcType === 16 ? subj["vnu:certificateName"] : subj["vnu:major"];', "const extra = null;")]),   # 'vaultTitle: chung chi/van bang'
 ("vt_b_vaulttitle_transcript_extra", "vcDisplay.ts", "vc-display-check", [('const extra = vcType === 8 ? null :', 'const extra = vcType === 8 ? subj["vnu:major"] :')]),   # 'vaultTitle: bang diem chi nhan'
 ("vt_c_title_trusted_not_vault", "vcDisplay.ts", "vc-display-check", [("  return vaultTitle(plain, vcType);\n}\n\n/** Tiêu đề trong két", "  return maskLabel(vcType);\n}\n\n/** Tiêu đề trong két")]),   # 'credentialTitle trusted khong name = vaultTitle'
 # 123 (T1/A12): the van bang tinh o verifyView.cardOf, bat o verify-view-check muc 2b (ca '2b-a..g', groupOf thuan, ownChecksOf thuan).
 ("t1_card_includes_presentation", "verifyView.ts", "verify-view-check", [('c.vcId === id && c.scope !== "presentation"', "c.vcId === id")]),   # ownChecksOf thuan
 ("t1_card_authentic_wiring", "verifyView.ts", "verify-view-check", [("const trusted = client?.authenticByVcId?.[id] === true;", "const trusted = client?.authenticByVcId?.[id] !== false;")]),   # 2b-c (null) + ca 'yes'
 ("t1_card_vponly_flag", "verifyView.ts", "verify-view-check", [('(["integrity", "issuer"] as CheckGroup[]).every((g) => groupOf(own, g).s !== false)', "true")]),   # 2b-b: van bang gia phai 'notAuthentic'
 ("t1_card_vponly_only_integrity", "verifyView.ts", "verify-view-check", [('(["integrity", "issuer"] as CheckGroup[]).every(', '(["integrity"] as CheckGroup[]).every(')]),   # 2b-b: nhom issuer cung phai xet
 ("t1_card_title_ignores_trusted", "verifyView.ts", "verify-view-check", [("credentialTitle(vc, t, trusted)", "credentialTitle(vc, t, true)")]),   # 2b-a/b/c: chua xac thuc khong hien name
 ("t1_card_verified_when_untrusted", "verifyView.ts", "verify-view-check", [(": trusted ? { kind: \"verified\"", ": true ? { kind: \"verified\"")]),   # 2b-a/b/c: dong don vi 'claimed'
 ("t1_groupof_no_bad_priority", "verifyView.ts", "verify-view-check", [("  if (bad) return { s: false, first: bad };\n", "")]),   # groupOf thuan: false > null
 # 123 (D1/D2): didProfile.ts, bat o did-profile-check. r121_f..k: multicodec, build giu id prev, context vnu, uu tien ten, role, root. a6/a9: delegator chi khi issuer; giu nhieu khoa. gd_*: tung rao didUpdateGuards.
 ("r121_f_multicodec_prefix_unchecked", "didProfile.ts", "did-profile-check", [("if (!raw || raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) return null;", "if (!raw || raw.length !== 34) return null;")]),   # M3 sai tien to multicodec
 ("r121_g_build_ignores_prev_id", "didProfile.ts", "did-profile-check", [("const keyId = typeof prevVm?.id === \"string\" ? prevVm.id : `${did}#key-1`;", "const keyId = `${did}#key-1`;")]),   # B2 giu key id
 ("r121_h_build_no_vnu_context", "didProfile.ts", "did-profile-check", [("if (profile) context.push(CONTEXT_VNU);", "")]),   # B2 @context vnu
 ("r121_i_name_prefers_prev_profile", "didProfile.ts", "did-profile-check", [("inp.approvalDoc?.name || inp.prevProfile?.name", "inp.prevProfile?.name || inp.approvalDoc?.name")]),   # D1
 ("r121_j_role_never_admin", "didProfile.ts", "did-profile-check", [('const role: ProfileRole = inp.isActiveAdmin ? "admin" :', 'const role: ProfileRole = false ? "admin" :')]),   # D4
 ("r121_k_root_not_detected", "didProfile.ts", "did-profile-check", [("inp.rootAdmin && grantedBy === normAddress(inp.rootAdmin)", "false && grantedBy === normAddress(inp.rootAdmin!)")]),   # D3
 ("a6_delegator_read_for_admin", "didProfile.ts", "did-profile-check", [('role === "issuer" && inp.delegator ?', "inp.delegator ?")]),   # D3 (A6)
 ("a9_build_drops_extra_keys", "didProfile.ts", "did-profile-check", [("...prevVms.slice(1).map(", "...prevVms.slice(1, 1).map(")]),   # B3 (A9) giu 3 khoa
 ("a9b_build_extra_ed_not_converted", "didProfile.ts", "did-profile-check", [('return { ...rest, type: "Multikey", publicKeyMultibase: publicKeyMultibase(k) };', "return vm;")]),   # B3 khoa phu doi Multikey
 ("a9c_build_unreadable_key_altered", "didProfile.ts", "did-profile-check", [("if (!k) return vm;", "if (!k) return { id: vm.id, type: vm.type };")]),   # B3 khoa la giu nguyen
 ("gd_a_no_status_guard", "didProfile.ts", "did-profile-check", [('if (fresh.status !== "active") return', "if (false) return")]),
 ("gd_b_no_integrity_guard", "didProfile.ts", "did-profile-check", [("if (fresh.integrityOk === false) return", "if (false) return")]),
 ("gd_c_array_doc_accepted", "didProfile.ts", "did-profile-check", [('if (typeof prev !== "object" || prev === null || Array.isArray(prev)) {', 'if (typeof prev !== "object" || prev === null) {')]),
 ("gd_d_no_wallet_key_check", "didProfile.ts", "did-profile-check", [("if (!oldKey || (oldKey !== cleanHex(walletPubHex).toLowerCase() && !walletIsCurrent)) {", "if (!oldKey) {")]),
 ("gd_e_no_roleversion_check", "didProfile.ts", "did-profile-check", [("if (base && (!rec || rec.version !== base.roleVersion || rec.approvedAt", "if (base && (!rec || rec.approvedAt")]),
 ("gd_f_no_approvedat_check", "didProfile.ts", "did-profile-check", [("|| rec.approvedAt !== base.grantedAt", "")]),
 ("gd_g_no_approvedby_check", "didProfile.ts", "did-profile-check", [("\n    || normAddress(rec.approvedBy) !== normAddress(base.grantedBy))) {", ")) {")]),
 ("gd_h_first_key_only_dropped", "didProfile.ts", "did-profile-check", [("const oldKey = didDocumentKey(prev);", "const pvm = (prev as Json).verificationMethod; const oldKey = (Array.isArray(pvm) ? pvm : []).map(keyFromVerificationMethod).find((k) => k === cleanHex(walletPubHex).toLowerCase()) ?? didDocumentKey(prev);")]),   # G4 chi xet khoa dau
 ("t1_groupof_no_null_priority", "verifyView.ts", "verify-view-check", [("  const unk = xs.find((c) => c.passed === null);\n  if (unk) return { s: null, first: unk };\n", "")]),   # groupOf thuan: null > true
 # 123 (A3): verifyMany bao muc nem loi qua onError; loi cua ben nhan khong bi coi la loi xac minh.
 ("a3_verifymany_no_onerror", "verify.ts", "pending-scale-check", [("      onError?.(it.id, e);\n      return;", "      return;")]),
 ("a3b_verifymany_receiver_error_propagates", "verify.ts", "pending-scale-check", [("try { onResult?.(it.id, rep); } catch { /* lỗi của bên nhận kết quả không được làm hỏng mục khác */ }", "onResult?.(it.id, rep);")]),
 ("a3c_verifymany_receiver_error_as_verify_error", "verify.ts", "pending-scale-check", [("try { onResult?.(it.id, rep); } catch { /* lỗi của bên nhận kết quả không được làm hỏng mục khác */ }", "try { onResult?.(it.id, rep); } catch (e) { onError?.(it.id, e); }")]),
 # 123 (E1): credentialNaming (vc-display-check) + fact 'Dang chu ky' (verify-check) + rao Data Integrity con lai (data-integrity-check). di_m: nhan theo nhanh da dung; di_n..di_q, di_s: tung rao verifyProof/configOf.
 ("cn_a_naming_wrong_label", "vcDisplay.ts", "vc-display-check", [("  const name = maskLabel(vcType);", "  const name = maskLabel(1);")]),
 ("cn_c_naming_description_wrong", "vcDisplay.ts", "vc-display-check", [("description: `${name}. Người học chọn từng thuộc tính để tiết lộ.`", "description: name")]),
 ("di_m_vc_form_label_follows_vp", "verify.ts", "verify-check", [('...txt("Dạng chữ ký", vcHasProof ? DI_LABEL : LEGACY_LABEL),', '...txt("Dạng chữ ký", vpHasProof ? DI_LABEL : LEGACY_LABEL),')]),
 ("di_m2_vp_form_label_always_di", "verify.ts", "verify-check", [('...txt("Dạng chữ ký", vpHasProof ? DI_LABEL : LEGACY_LABEL),', '...txt("Dạng chữ ký", DI_LABEL),')]),
 ("di_n_no_type_check", "dataIntegrity.ts", "data-integrity-check", [('if (proof.type !== "DataIntegrityProof") return', "if (false) return")]),   # X1
 ("di_o_no_cryptosuite_check", "dataIntegrity.ts", "data-integrity-check", [('if (proof.cryptosuite !== "eddsa-jcs-2022") return', "if (false) return")]),   # X2
 ("di_p_no_multibase_prefix_check", "dataIntegrity.ts", "data-integrity-check", [('typeof pv !== "string" || !pv.startsWith("z")', 'typeof pv !== "string"')]),   # X6 tien to 'u'
 ("di_q_no_sig_length_check", "dataIntegrity.ts", "data-integrity-check", [("if (!sig || sig.length !== 64) return", "if (!sig) return")]),   # X6 cat 2 ky tu
 ("di_s_proof_context_wins", "dataIntegrity.ts", "data-integrity-check", [('return { ...rest, "@context": doc["@context"] };', 'return { "@context": doc["@context"], ...rest };')]),   # X10 (A2)
 ("di_s2_context_from_proof_only", "dataIntegrity.ts", "data-integrity-check", [('return { ...rest, "@context": doc["@context"] };', "return rest;")]),   # X10 (A2): thieu @context cua tai lieu phai bi tu choi
 # 123 (A11): bang nhan nhat ky doi chieu voi nguon Go (vmstatus-check muc 8).
 ("a11_audit_key_typo", "constants.ts", "vmstatus-check", [('"did.update": { label: "Cập nhật hồ sơ DID"', '"did.updat": { label: "Cập nhật hồ sơ DID"')]),
 ("a11b_audit_label_wrong", "constants.ts", "vmstatus-check", [('"did.update": { label: "Cập nhật hồ sơ DID"', '"did.update": { label: "Cập nhật DID"')]),
 # 126 (gop phep, dac ta 06/12): mergeParts + code han. g1: bo nhanh false-thang-null (null thang false); g2: dao code expired/not-yet-valid.
 ("g1_merge_null_beats_false", "verify.ts", "verify-view-check", [("  const failed = parts.filter((x) => x.ok === false);\n  if (failed.length > 0)", "  const failed = parts.filter((x) => x.ok === false);\n  if (parts.some((x) => x.ok === null)) return { passed: null, detail: parts.find((x) => x.ok === null)!.unknown ?? parts.find((x) => x.ok === null)!.bad };\n  if (failed.length > 0)")]),
 # Tiet lo chon loc (selective-disclosure-check, vector chung voi Go). Moi rao mot dot bien.
 ("sd_a_label_dropped", "selectiveDisclosure.ts", "selective-disclosure-check", [('const SD_LABEL = "vnu-trust/sd/v1";', 'const SD_LABEL = "";')]),
 ("sd_b_digests_not_sorted", "selectiveDisclosure.ts", "selective-disclosure-check", [("disclosures.map(disclosureDigest).sort()", "disclosures.map(disclosureDigest)")]),
 ("sd_c_one_salt_for_all", "selectiveDisclosure.ts", "selective-disclosure-check", [("  const disclosures = Object.entries(attributes).map(([name, value]): Disclosure => [newSalt(), name, value]);", "  const one = newSalt();\n  const disclosures = Object.entries(attributes).map(([name, value]): Disclosure => [one, name, value]);")]),
 ("sd_w_lone_surrogate_ok", "selectiveDisclosure.ts", "selective-disclosure-check", [("  if (broken) throw", "  if (false && broken) throw")]),
 ("sd_x_nested_keys_unchecked", "selectiveDisclosure.ts", "selective-disclosure-check", [("Object.entries(x).flat().every(textOk)", "Object.values(x).every(textOk)")]),
 ("sd_d_no_digest_match", "selectiveDisclosure.ts", "selective-disclosure-check", [("if (!known.has(digest)) return bad(", "if (false) return bad(")]),
 ("sd_e_no_duplicate_name", "selectiveDisclosure.ts", "selective-disclosure-check", [("if (seen.has(it[1])) return bad(", "if (false) return bad(")]),
 ("sd_f_no_override_check", "selectiveDisclosure.ts", "selective-disclosure-check", [("if (Object.hasOwn(subj, it[1])) return bad(", "if (false) return bad(")]),
 ("sd_g_any_name", "selectiveDisclosure.ts", "selective-disclosure-check", [("const NAME_RE = /^vnu:[A-Za-z][A-Za-z0-9]{0,63}$/;", "const NAME_RE = /./;")]),
 ("sd_h_no_order_check", "selectiveDisclosure.ts", "selective-disclosure-check", [("(i === 0 || (digests[i - 1] as string) < x)", "true")]),
 ("sd_i_no_digest_limit", "selectiveDisclosure.ts", "selective-disclosure-check", [("  if (digests.length > MAX_ATTRIBUTES) return", "  if (false) return")]),
 ("sd_j_no_item_limit", "selectiveDisclosure.ts", "selective-disclosure-check", [("  if (items.length > digests.length) return", "  if (false) return")]),
 ("sd_k_legacy_with_items_ok", "selectiveDisclosure.ts", "selective-disclosure-check", [("    return has ? bad(", "    return has && false ? bad(")]),
 ("sd_l_select_sends_all", "selectiveDisclosure.ts", "selective-disclosure-check", [("usable(vc).filter((d) => names.includes(d[1]))", "usable(vc)")]),
 ("sd_m_hidden_count_zero", "selectiveDisclosure.ts", "selective-disclosure-check", [("hidden: digests.length - items.length, problem: null", "hidden: 0, problem: null")]),
 ("sd_n_content_keeps_items", "selectiveDisclosure.ts", "selective-disclosure-check", [("=> stripProof(stripDisclosures(vc));", "=> stripProof(vc);")]),
 ("sd_o_verify_check_advisory", "verify.ts", "selective-disclosure-check", [("{ ...ex, facts: sd.problem ? []", "{ ...ex, advisory: true, facts: sd.problem ? []")]),
 ("sd_p_verify_skips_legacy_items", "verify.ts", "selective-disclosure-check", [("if (sd.selective || sd.problem) {", "if (sd.selective) {")]),
 ("sd_q_issuer_sig_over_items", "verify.ts", "selective-disclosure-check", [("verifyDI(stripDisclosures(vc), publicKeyHex,", "verifyDI(vc, publicKeyHex,")]),
 ("sd_r_vault_accepts_missing", "vcCrypto.ts", "selective-disclosure-check", [("else if (sd.hidden > 0) problems.push(", "else if (false) problems.push(")]),
 ("sd_s_vault_accepts_forged", "vcCrypto.ts", "selective-disclosure-check", [("if (sd.problem) problems.push(sd.problem);", "if (false) problems.push(\"\");")]),
 ("sd_t_sign_over_items", "vcBuild.ts", "selective-disclosure-check", [("  const secured = createProof(vc, {", "  const secured = createProof({ ...vc, [DISCLOSURES_KEY]: disclosures }, {")]),
 ("sd_u_name_leaks_fullname", "vcBuild.ts", "selective-disclosure-check", [("    description: credDescription,", "    description: `${credDescription} ${r.fullName.trim()}`,")]),
 ("sd_v_subject_view_no_hidden", "vcDisplay.ts", "selective-disclosure-check", [("hidden: isObj(vc) ? checkDisclosures(vc).hidden : 0", "hidden: 0")]),
 # Doi chieu tra loi voi yeu cau (request-match-check). Moi rao mot dot bien.
 ("rm_a_invalid_counts", "requestMatch.ts", "request-match-check", [('state === "valid" ? true : state === "unknown" ? null : false;', 'state === "unknown" ? null : true;')]),
 ("rm_b_unknown_counts", "requestMatch.ts", "request-match-check", [('state === "unknown" ? null : false;', 'state === "unknown" ? true : false;')]),
 ("rm_c_presenter_ignored", "requestMatch.ts", "request-match-check", [("counted: presenter === true ? own : presenter === null && own !== false ? null : false", "counted: own")]),
 ("rm_d_off_type_ignored", "requestMatch.ts", "request-match-check", [("...(off.length > 0 ? [", "...(false ? [")]),
 ("rm_e_off_type_gives_fields", "requestMatch.ts", "request-match-check", [("on: !off.includes(id)", "on: true")]),
 ("rm_f_missing_type_ignored", "requestMatch.ts", "request-match-check", [('...(typesIn("missing").length > 0 ? [', "...(false ? [")]),
 ("rm_g_withheld_ignored", "requestMatch.ts", "request-match-check", [('...(fieldsIn("withheld").length > 0 ? [', "...(false ? [")]),
 ("rm_h_absent_ignored", "requestMatch.ts", "request-match-check", [('...(fieldsIn("absent").length > 0 ? [', "...(false ? [")]),
 ("rm_i_invalid_not_reported", "requestMatch.ts", "request-match-check", [("...(invalid > 0 ? [", "...(false ? [")]),
 ("rm_k_absent_as_withheld", "requestMatch.ts", "request-match-check", [(" && fieldsOfType(x.type!).includes(name));", ");")]),
 ("rm_p_unsure_as_withheld", "requestMatch.ts", "request-match-check", [("hiding.some((x) => isComplete(x.vc, x.type!))", "hiding.length > 0")]),
 ("rm_q_unclear_ignored", "requestMatch.ts", "request-match-check", [('...(fieldsIn("unclear").length > 0 ? [', "...(false ? [")]),
 ("rm_u_no_content_without_vc", "requestMatch.ts", "request-match-check", [("list.length > 0 && allHidden", "allHidden")]),
 ("rm_t_no_content_any", "requestMatch.ts", "request-match-check", [("const allHidden = list.every(", "const allHidden = list.some(")]),
 ("rm_n_pending_not_unknown", "requestMatch.ts", "request-match-check", [(': pending.length > 0 ? "unknown" as const', ': pending.some((x) => hasField(x.vc, name)) ? "unknown" as const')]),
 # rm_o_blank_as_withheld BO KHOI DANH SACH (P4 ra soat cuoi): TUONG DUONG. Mut: couldHide = hidden>0 (bo `&& !hasOwn(disclosedSubject, name)`). Nhanh chi quan trong khi VC vua co muc bi giau (hidden>0)
 # VUA co thuoc tinh trong nhung DA dua (hasOwn). Moi duong tao VC deu khong sinh ra tinh huong do: buildCredential/buildAttributes khong ghi truong rong (T2), VC dang phang cu (legacy) khong co muc giau (hidden=0).
 # Mot dieu kien phong ve thua, khong quan sat duoc qua dau vao hop le.
 ("rm_l_default_selects_all", "vpAnswer.ts", "request-match-check", [("attributeNames(vc).filter((n) => fields?.includes(n))", "attributeNames(vc)")]),
 ("rm_m_gap_types_ignored", "requestMatch.ts", "request-match-check", [("types: (req.types ?? []).filter((bit) => !items.some((x) => x.vcType === bit)),", "types: req.types ?? [],")]),
 # 126 (muoi van bang, 06/12): bo dong sinh muoi trong buildCredential -> vc-salt phai do (khong muoi, do duoc la anh em).
 ("s1_no_salt", "vcBuild.ts", "vc-salt", [("  vc[SALT_FIELD] = newSalt();\n", "")]),
# 133.3 (muoi van bang): s2 RNG yeu (khong qua crypto.getRandomValues); s3 muoi ngan 8 byte; s4 muoi dung chung (cache); s5 muoi them SAU khi ky.
 ("s2_salt_weak_rng", "vcBuild.ts", "vc-salt", [("crypto.getRandomValues(new Uint8Array(SALT_BYTES))", "Uint8Array.from({ length: SALT_BYTES }, () => Math.floor(Math.random() * 256))")]),
 ("s3_salt_short", "vcBuild.ts", "vc-salt", [("export const SALT_BYTES = 16;", "export const SALT_BYTES = 8;")]),
 ("s4_salt_cached", "vcBuild.ts", "vc-salt", [("const b = crypto.getRandomValues(new Uint8Array(SALT_BYTES));", "const b = ((globalThis as any).__mutSalt ??= crypto.getRandomValues(new Uint8Array(SALT_BYTES)));")]),
 ("s5_salt_after_sign", "vcBuild.ts", "vc-salt", [("  vc[SALT_FIELD] = newSalt();\n", ""), ('  const secured = createProof(vc, { wallet, purpose: "assertionMethod", created: issuedAt });\n', '  const secured = createProof(vc, { wallet, purpose: "assertionMethod", created: issuedAt });\n  vc[SALT_FIELD] = newSalt();\n')]),
 ("g2_merge_code_swapped", "verify.ts", "verify-view-check", [('...(!untilOk ? { code: "expired" } : !fromOk ? { code: "not-yet-valid" } : {})', '...(!untilOk ? { code: "not-yet-valid" } : !fromOk ? { code: "expired" } : {})')]),
 # 137.10 (A #4) VP co domain/challenge + hai phep advisory. w1/w2: bo truong khoi proof head (chu ky khong con phu chung); w3/w4: ha advisory;
 # w5: so DID phan biet hoa thuong; w6: seen luon rong; w7: bo rao did:; w8/w9: bo gioi han domain/challenge; w10: markSeen nem loi; w11: gioi han 501.
 ("w1_di_no_domain_in_head", "dataIntegrity.ts", "data-integrity-check", [("    ...(opts.domain !== undefined ? { domain: opts.domain } : {}),\n", "")]),
 ("w2_di_no_challenge_in_head", "dataIntegrity.ts", "data-integrity-check", [("    ...(opts.challenge !== undefined ? { challenge: opts.challenge } : {}),\n", "")]),
 ("w3_audience_not_advisory", "verify.ts", "verify-check", [('{ advisory: true, code: "audience-mismatch" }', '{ advisory: false, code: "audience-mismatch" }')]),
 ("w4_challenge_not_advisory", "verify.ts", "verify-check", [('{ advisory: true, code: "challenge-reused" }', '{ advisory: false, code: "challenge-reused" }')]),
 ("w5_audience_case_sensitive", "verify.ts", "verify-check", [("const same = domain.toLowerCase() === ctx.verifierDid.toLowerCase();", "const same = domain === ctx.verifierDid;")]),
 ("w6_seen_always_empty", "verify.ts", "verify-check", [("ctx.seenChallenges.get(challenge) :", "undefined :")]),
 ("w7_audience_no_did_prefix", "verify.ts", "verify-check", [("domain !== \"\" && /^did:/.test(domain) && ctx?.verifierDid", "domain !== \"\" && ctx?.verifierDid")]),
 ("w8_di_domain_no_max_len", "dataIntegrity.ts", "data-integrity-check", [("export const MAX_DOMAIN_LEN = 128;", "export const MAX_DOMAIN_LEN = 129;")]),
 ("w9_di_challenge_len_loose", "dataIntegrity.ts", "data-integrity-check", [("const CHALLENGE_RE = /^[A-Za-z0-9_-]{22}$/;", "const CHALLENGE_RE = /^[A-Za-z0-9_-]{21,}$/;")]),
 ("w10_seen_set_throws", "vpSeen.ts", "verify-check", [("catch { /* chế độ riêng tư có thể chặn */ }", "catch (e) { throw e; }")]),
 ("w11_seen_limit_501", "vpSeen.ts", "verify-check", [("const MAX_SEEN = 500;", "const MAX_SEEN = 501;")]),
 # 137.10 (B #3) moc quet ban dau theo thang tao DID. x1: lui 0 ngay; x2: loi => MAX_SAFE_INTEGER (bo sot phong bi); x3: bo loc month <= moc;
 # x4: con tro > 0 van goi marks; x5: ghi de con tro bang moc khi chua quet tien.
 ("x1_inbox_lookback_zero", "inbox.ts", "inbox-check", [("const LOOKBACK_SEC = 31 * 86400;", "const LOOKBACK_SEC = 0;")]),
 ("x2_inbox_error_skips_all", "inbox.ts", "inbox-check", [("    return best ? best.seq : 0;\n  } catch {\n    return 0;", "    return best ? best.seq : 0;\n  } catch {\n    return Number.MAX_SAFE_INTEGER;")]),
 ("x3_inbox_marks_no_month_filter", "inbox.ts", "inbox-check", [(" || m.month > month) continue;", ") continue;")]),
 ("x4_inbox_marks_even_with_cursor", "inbox.ts", "inbox-check", [("let after = cursor > 0\n", "let after = cursor > 5000\n")]),
 ("x5_inbox_cursor_overwritten_by_mark", "inbox.ts", "inbox-check", [("  let blocked = false;\n\n  /** Xử lý một trang scan", "  if (after > cursor) cursor = after;\n  let blocked = false;\n\n  /** Xử lý một trang scan")]),
 ("x6_inbox_no_created_at_null_guard", "inbox.ts", "inbox-check", [("if (createdAt === null || !Number.isFinite(createdAt) || createdAt <= 0) return 0;", "if (createdAt === null) return 0;")]),
 # 137.10 (C #6) chung thu phe duyet dang VC co chu ky. y1: bo kiem chu ky; y2: bo rang buoc khoa <-> approvedBy; y3: dang moi bo kiem bam;
 # y4: verify.ts khong truyen khoa; y5: khoa null => dat; y6: thieu getDidKey => chuoi rong (khong null); y7: thoi diem chi theo approvedAt; y8: approvalNameOf bo credentialSubject.
 ("y1_approval_vc_no_proof_check", "didProfile.ts", "did-profile-check", [("return rs.some((r) => r.ok) ? null :", "return true ? null :")]),
 ("y3_approval_vc_no_hash_check", "didProfile.ts", "did-profile-check", [('if (docHash === "" || docHash !== info.hash.toLowerCase()) return', 'if (!Array.isArray(doc.type) && (docHash === "" || docHash !== info.hash.toLowerCase())) return')]),
 ("y5_verify_null_key_is_pass", "verify.ts", "verify-check", [("if (k === null) return { passed: null,", "if (k === null) return { passed: true,")]),
 ("y6_verify_no_getDidKey_not_null", "verify.ts", "verify-check", [("await getKey(info.approvedBy) : null;", 'await getKey(info.approvedBy) : "";')]),   # bam doan sau '?' de khong phu thuoc khoang trang truoc 'views
 ("y7_verify_time_only_approvedAt", "verify.ts", "verify-check", [('time("Thời điểm phê duyệt", doc.approvedAt ?? doc.validFrom)', 'time("Thời điểm phê duyệt", doc.approvedAt)')]),
 ("y8_approval_name_ignores_subject", "approvalVc.ts", "verify-check", [("? (cs as Record<string, unknown>) : doc;", "? doc : doc;")]),
 ("y9_approval_vc_issuer_not_checked", "didProfile.ts", "did-profile-check", [('if (!m || normAddress(m[1]) !== normAddress(info.approvedBy)) return', 'if (!m) return')]),
 ("y10_approval_vc_subject_addr_not_checked", "didProfile.ts", "did-profile-check", [('if (typeof subj.address !== "string" || normAddress(subj.address) !== normAddress(addr)) {', 'if (typeof subj.address !== "string") {')]),
 ("y11_approval_vc_no_key_required", "didProfile.ts", "did-profile-check", [("if (!keyHex) return", "if (false) return")]),   # mau cap nhat 138.13: keyHex = khoa truyen vao hoac khoa lay tu did:key
 # 138.13 (1a): chung thu uy quyen did:key tu chung thuc. z1: verifyProof bo so khoa did:key voi khoa kiem; z2: bo so dia chi suy tu khoa did:key voi approvedBy;
 # z3: did:key sai multicodec van nhan; z4: verify.ts goi getDidKey ca khi chung thu la did:key; z5: bo so approverKeyHex voi khoa did:key;
 # z6: createProof bo qua vmDidKey; z7: buildApprovalVc khong yeu cau did:key; z8: keyFromDidKey chap nhan did:key:A#B.
 ("z1_di_didkey_no_key_compare", "dataIntegrity.ts", "data-integrity-check", [('if (k === null || k !== publicKeyHex.replace(/^0x/i, "").toLowerCase()) {', "if (k === null) {")]),
 ("z3_didkey_wrong_multicodec_ok", "dataIntegrity.ts", "did-profile-check", [("raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01)", "raw.length !== 34)")]),
 ("z4_verify_getDidKey_for_didkey", "verify.ts", "verify-check", [("if (Array.isArray(doc.type) && !selfCertified) {", "if (Array.isArray(doc.type)) {")]),
 ("z5_approval_no_approverKey_compare", "didProfile.ts", "did-profile-check", [('if (approverKeyHex && pastKeys.length === 0 && cleanHex(approverKeyHex).toLowerCase() !== k) return', "if (false) return")]),
 ("z6_createproof_ignores_vmdidkey", "dataIntegrity.ts", "data-integrity-check", [("verificationMethod: opts.vmDidKey\n", "verificationMethod: false\n")]),
 ("z7_approval_vc_not_didkey", "approvalVc.ts", "did-profile-check", [('created: inp.approvedAt, vmDidKey: true });', "created: inp.approvedAt });")]),
 ("z8_didkey_ab_accepted", "dataIntegrity.ts", "data-integrity-check", [("if (!m || m[1] !== m[2]) return null;", "if (!m) return null;")]),
 # 138.18 (goi nang cap: anh chup verifier_view, cua so trust_window, tam giu root_hold, ke nhiem, ma ly do). Moi rao mot dot bien.
 # aa*: verify.ts (verify-check muc "Anh chup..." S1-S8 va verify-bitstring-check muc F); bb*: chain.ts/bcs.ts/constants.ts; cc*: useChain.ts; dd*: statusPick.ts.
 # aa2_window_null_is_ok BO KHOI DANH SACH (P4 ra soat cuoi): TUONG DUONG. `rb.validAtAnchor` co kieu boolean (VerifyBundle, verify.ts:143), `rb !== null` da duoc kiem o dieu kien ben ngoai
 # (chuoi khong tra loi => rb = null, khong vao nhanh) nen `w === null` khong the xay ra: nhanh bi doi la ma chet theo kieu.
 # aa6a (chi issuerActive: null -> true) BO KHOI DANH SACH: TUONG DUONG. didActive va active cung suy ra tu MOT snapshot nen cung null; mergeParts cho null thang true,
 # nen 'Don vi cap con duoc tin cay' van null. Chi bat duoc khi ca hai doi cung luc (aa6).
 # P4 ra soat cuoi: aa12/aa16 tung SONG vi nham bo test (ca bat nam o verify-view-check "goi gon null" / verify-v3-check D1), khong phai thieu ca.
 ("aa12_held_null_is_ok", "verify.ts", "verify-view-check", [('add("validity", "Gốc Merkle không bị tạm ngưng", null, "Không đọc được chuỗi để kiểm tạm ngưng gốc Merkle.", exB);', 'add("validity", "Gốc Merkle không bị tạm ngưng", true, "Không đọc được chuỗi để kiểm tạm ngưng gốc Merkle.", exB);')]),
 ("aa15_status_no_root_held_branch", "verify.ts", "verify-v3-check", [('  c = pick((x) => x.passed === false && x.code === "root-held");\n  if (c) return res("suspended", "Lô đang tạm ngưng", c);\n', "")]),
 ("aa16_status_no_window_label", "verify.ts", "verify-v3-check", [('c.code === "issuer-untrusted-window" ? "Đơn vị cấp không được tin cậy khi cấp" : "Không do đơn vị có quyền cấp"', '"Không do đơn vị có quyền cấp"')]),
 # aa17_succ_no_step_limit BO KHOI DANH SACH (P4 ra soat cuoi): TUONG DUONG. Doi tran vong lap 5 -> 50 khong doi hanh vi: trong vong da co `if (i === 4 || !views.getSuccessor) break;`
 # nen tran thuc la 5 buoc o BAT KY gia tri nao >= 5 cua dieu kien vong (verify.ts:505).
 # aa19 (loi o buoc dau tra [] thay vi null) BO KHOI DANH SACH: TUONG DUONG. Noi goi chi dung `succ && succ.length > 0` nen null va [] cho cung ket qua (khong fact); khong quan sat duoc.
 ("bb7_abort_msg_3030_missing", "chain.ts", "vmstatus-check", [('  3030: "Gốc Merkle này đã bị tạm ngưng",\n', "")]),
 ("bb8_abort_msg_1035_wrong", "chain.ts", "vmstatus-check", [('1035: "Đơn vị kế nhiệm không hợp lệ: trùng chính nó hoặc tạo vòng"', '1035: "Đơn vị kế nhiệm không hợp lệ"')]),
 ("bb9_reasonLabel_no_fallback", "constants.ts", "verify-check", [("?? `Mã ${code}`;", '?? "";')]),
 ("bb10_reason4_label_changed", "constants.ts", "verify-check", [('{ code: 4, label: "Gian lận" }', '{ code: 4, label: "Gian lan" }')]),
 ("bb11_bcs_u8_no_range", "bcs.ts", "bcs-check", [("if (!Number.isInteger(n) || n < 0 || n > 255) throw", "if (!Number.isInteger(n)) throw")]),
 ("bb12_bcs_u8_no_upper", "bcs.ts", "bcs-check", [("|| n < 0 || n > 255) throw", "|| n < 0) throw")]),
 ("bb13_bcs_u8_no_lower", "bcs.ts", "bcs-check", [("|| n < 0 || n > 255) throw", "|| n > 255) throw")]),
 ("bb14_bcs_u8_no_integer", "bcs.ts", "bcs-check", [("if (!Number.isInteger(n) || n < 0 || n > 255) throw", "if (n < 0 || n > 255) throw")]),
 ("bb15_params_coded_wrong_kind", "bcs.ts", "bcs-check", [('"authority::revoke_admin": ["address", "u8"],', '"authority::revoke_admin": ["address", "u64"],')]),
 ("bb16_params_add_window_missing_arg", "bcs.ts", "bcs-check", [('"trust_window::add_window": ["address", "u64", "u64", "u8"],', '"trust_window::add_window": ["address", "u64", "u8"],')]),
 ("bb17_params_suspend_root_dropped", "bcs.ts", "bcs-check", [('  "root_hold::suspend_root": ["bytes", "u8"],\n', "")]),
 # ee7 (bo rao exists/anchoredAt luc nap dem validAt) da go: dot bien TUONG DUONG, cho doc (phep cua so) tu kiem cung dieu kien (vong 139).
 ("ee8_statusof_held_before_revoked", "verify.ts", "verify-v3-check", [("  c = pick((x) => x.passed === false && (x.name === \"Văn bằng chưa bị thu hồi\" || x.name === \"Gốc Merkle chưa bị thu hồi\"));\n  if (c) return res(\"revoked\", \"Đã bị thu hồi\", c);\n", ""), ("  c = pick((x) => x.passed === false && x.code === \"root-held\");\n  if (c) return res(\"suspended\", \"Lô đang tạm ngưng\", c);\n", "  c = pick((x) => x.passed === false && x.code === \"root-held\");\n  if (c) return res(\"suspended\", \"Lô đang tạm ngưng\", c);\n  c = pick((x) => x.passed === false && (x.name === \"Văn bằng chưa bị thu hồi\" || x.name === \"Gốc Merkle chưa bị thu hồi\"));\n  if (c) return res(\"revoked\", \"Đã bị thu hồi\", c);\n")]),
 # 143.7 (F7 recoverIssued): a: 404 (phong bi da het han giu) bi tinh la loi thay vi "missing"; b: bo qua kiem "da co trong ket" (goi API cho ca van bang da co).
 ("v143_a_recover_404_is_failed", "recoverIssued.ts", "recover-issued", [("if (e instanceof ApiError && e.status === 404) out.missing.push(c.vc_id);", "if (false as boolean) out.missing.push(c.vc_id);")]),
 ("v143_b_recover_no_skip_held", "recoverIssued.ts", "recover-issued", [('if (await vault.get("issuer", c.vc_id)) continue;', "")]),
 # 144 (gop y video demo): a: bo loc theo mat na (o chon lai du 5 loai); b: mat na loc ra rong thi tra rong (o chon trong);
 # c: nam dien san lai nam hien tai; d: bo kiem 4 chu so (lot "20262026"); e: het luot thu lai van hen gio (hoi chuoi mai mai).
 ("v144_a_no_mask_filter", "constants.ts", "issue-form-check", [("const types = ISSUABLE_VC_TYPES.filter((t) => (mask & t.bit) !== 0);", "const types = ISSUABLE_VC_TYPES;")]),
 ("v144_b_empty_list", "constants.ts", "issue-form-check", [("return types.length ? { types, filtered: true } : { types: ISSUABLE_VC_TYPES, filtered: false };", "return { types, filtered: true };")]),
 ("v144_c_year_prefilled", "vcBuild.ts", "issue-form-check", [('faculty: "", year: "", classification: ""', 'faculty: "", year: String(new Date().getFullYear()), classification: ""')]),
 ("v144_d_no_year_check", "vcBuild.ts", "issue-form-check", [("if (kind === \"degree\") {\n    const y = r.year.trim();", "if (false) {\n    const y = r.year.trim();")]),
 ("v144_e_retry_forever", "verify.ts", "issue-form-check", [("if (unknown <= 0 || fetches < 1 || fetches > STATUS_RETRY_MS.length) return false;", "if (unknown <= 0 || fetches < 1) return false;")]),
 # 12/12/2026 (statusListDoc.ts). sl1: nen sai dinh dang; sl2: bo rao do dai; sl3: loi thoi ma khong nhac; sl4: nham han 30 ngay; sl5: sap het han khong nhac.
 ("sl1_status_no_gzip", "statusListDoc.ts", "status-list-doc-check", [('new CompressionStream("gzip")', 'new CompressionStream("deflate")')]),
 ("sl2_status_any_length", "statusListDoc.ts", "status-list-doc-check", [("if (inp.bits.length * 8 !== STATUS_LIST_SIZE)", "if (false)")]),
 ("sl3_status_stale_no_reminder", "statusListDoc.ts", "status-list-doc-check", [('text: "Đã lỗi thời", resign: true', 'text: "Đã lỗi thời", resign: false')]),
 ("sl4_status_validity_30d", "statusListDoc.ts", "status-list-doc-check", [("const SIGN_DAYS = 14;", "const SIGN_DAYS = 30;")]),
 ("sl5_status_soon_never", "statusListDoc.ts", "status-list-doc-check", [("> SOON_DAYS * DAY_MS", "> 0")]),
 # 12/12/2026: yeu cau xac minh. a-d: bon dieu kien cua phep CHINH; e-h: kiem va nhan mien cua yeu cau; i: ban ma gan voi yeu cau;
 # j-l: don thiet bi, loi nhan, duong quay lai; m-n: phep chinh trong verify.ts; o-q: phia nguoi hoc.
 ("vpr_a_no_domain", "vpRequest.ts", "vp-request-check", [("proof.domain === want.aud ? []", "true ? []")]),
 ("vpr_b_no_nonce", "vpRequest.ts", "vp-request-check", [("proof.challenge === want.nonce ? []", "true ? []")]),
 ("vpr_c_no_expiry", "vpRequest.ts", "vp-request-check", [("(want.receivedAt ?? now) < want.exp * 1000 + (want.inTime ? ANSWER_GRACE_MS : 0) ? []", "true ? []")]),
 ("vpr_d_no_holder_sig", "vpRequest.ts", "vp-request-check", [("signedByHolder ? []", "true ? []")]),
 ("vpr_e_request_sig_ignored", "vpRequest.ts", "vp-request-check", [("if (!verifySignature(pk, signedText(req), sig))", "if (false)")]),
 ("vpr_f_owner_ignored", "vpRequest.ts", "vp-request-check", [("if (signer === \"\" || (authKey !== null && signer !== (authKey ?? address)))", "if (false)")]),
 ("vpr_g_request_expiry_ignored", "vpRequest.ts", "vp-request-check", [("if (now >= req.exp * 1000) return", "if (false) return")]),
 ("vpr_h_no_domain_label", "vpRequest.ts", "vp-request-check", [("`${REQUEST_LABEL}\\n${canonicalize(r)}`", "canonicalize(r)")]),
 ("vpr_i_answer_not_bound", "vpRequest.ts", "vp-request-check", [("`${ANSWER_LABEL}|${sha3_256Hex(req)}`", "ANSWER_LABEL")]),
 ("vpr_j_pending_not_purged", "vpRequest.ts", "vp-request-check", [("throw new Error(\"hết hạn\");", "{ continue; }")]),
 ("vpr_k_bidi_note", "vpRequest.ts", "vp-request-check", [(" && !NOTE_BAD_RE.test(r.note)", "")]),
 ("vpr_l_open_return", "vpRequest.ts", "vp-request-check", [("to.startsWith(`${REQUEST_PATH}#r=`)", "true")]),
 ("vpr_m_check_advisory", "verify.ts", "vp-request-check", [("r.passed ? {} : { code: \"request-mismatch\" });", "{ advisory: true });")]),
 ("vpr_n_legacy_sig_counts", "verify.ts", "vp-request-check", [("vpHasProof && holderCheck.passed !== false, ctx.request", "holderCheck.passed !== false, ctx.request")]),
 ("vpr_o_answer_without_check", "vpAnswer.ts", "vp-request-check", [("if (problem && problem.code !== \"expired\") throw new Error(problem.text);", "")]),
 # vong sua sau ra soat: r: an han khong can may chu xac nhan; s: tra loi den tre de len yeu cau khac; t: bo kiem kieu truong phu;
 # u: do lech dong ho luon 0; v: khoa tam chi dan tu seed (kho tam lo la lo khoa).
 ("vpr_r_grace_always", "vpRequest.ts", "vp-request-check", [("(want.inTime ? ANSWER_GRACE_MS : 0)", "ANSWER_GRACE_MS")]),
 ("vpr_s_late_answer_overwrites", "vpRequest.ts", "vp-request-check", [("if (cur?.req.id === id) savePending", "if (cur) savePending")]),
 ("vpr_y_answer_dies_with_request", "vpRequest.ts", "vp-request-check", [("const until = pending.answer ? pending.answer.at + ANSWER_KEEP_MS : ", "const until = ")]),
 ("vpr_z_answer_kept_forever", "vpRequest.ts", "vp-request-check", [("if (!(serverNow(pending, now) < until)) throw", "if (serverNow(pending, now) >= until) throw")]),
 ("vpr_t_note_type", "vpRequest.ts", "vp-request-check", [(" || (x.n !== undefined && typeof x.n !== \"string\")", "")]),
 ("vpr_u_no_skew", "vpRequest.ts", "vp-request-check", [("const skew = Math.round(expiresAt - opts.ttlSeconds * 1000 - (t0 + Date.now()) / 2);", "const skew = 0 * t0;")]),
 ("vpr_v_keys_without_wallet", "vpRequest.ts", "vp-request-check", [("hkdf(sha256, wallet.keyPair.privateKey, fromB64url(seed),", "hkdf(sha256, fromB64url(seed), fromB64url(seed),")]),
 # w: vi khoa giua luc tao van tra ra yeu cau chu ky hong; x: khong nhan ra khoa vi da doi.
 ("vpr_w_locked_mid_create", "vpRequest.ts", "vp-request-check", [("if (requestProblem(signed, 0, addressFromPublicKeyHex(wallet.publicKeyHex))) throw", "if (false) throw")]),
 ("vpr_x_rotated_key_unseen", "vpRequest.ts", "vp-request-check", [("=== req.epk ? k : null;", "=== req.epk ? k : k;")]),
 # 12/12/2026 (do khoang thoi gian): tro ve gio may. clk_a: han cho giao dich; clk_b: phan loai loi nhanh / nut treo cua cau dao.
 ("clk_a_wait_wall_clock", "chain.ts", "chain-timeout-check", [("const deadline = performance.now() + timeoutMs;", "const deadline = Date.now() + timeoutMs;"), ("if (performance.now() > deadline)", "if (Date.now() > deadline)")]),
 ("clk_b_breaker_wall_clock", "verify.ts", "verify-audit85-check", [("const t0 = performance.now(); // đồng hồ", "const t0 = Date.now(); // đồng hồ"), ("const slow = performance.now() - t0 > FAST_FAIL_MS;", "const slow = Date.now() - t0 > FAST_FAIL_MS;")]),
 # 12/12/2026 (don vi ke nhiem tren the van bang): a: lay nham buoc 2; b: ten khong theo dia chi ke nhiem; c: an khi van bang khong xac thuc; d: bo DID; e: bo cau "chi la thong tin".
 ("kn_a_second_hop", "verifyView.ts", "verify-view-check", [('.find((f) => f.label === "Đơn vị kế nhiệm")?.value;', '.find((f) => f.label === "Kế nhiệm tiếp theo")?.value;')]),
 ("kn_b_name_of_issuer", "verifyView.ts", "verify-view-check", [("client?.issuerNameByAddress?.[succ]?.name", 'client?.issuerNameByAddress?.[issuerAddr ?? ""]?.name')]),
 ("kn_c_hidden_when_unauthentic", "verifyView.ts", "verify-view-check", [("successor: succ ? {", "successor: succ && trusted ? {")]),
 ("kn_d_no_did", "../components/SuccessorNote.tsx", "verify-view-check", [("<Mono value={`did:vnu:${address}`} />", "<Mono value={name ?? \"\"} />")]),
 ("kn_e_no_info_note", "../components/SuccessorNote.tsx", "verify-view-check", [("(thông tin, không đổi kết luận xác minh)", "")]),
 # 12/12/2026 (doi khoa giu nguyen dia chi). Muc tieu so mot: khong bao gio mat tai khoan.
 ("kr_a_promote_before_chain", "keyRotation.ts", "key-rotation-check", [("if (authKey === addressFromPublicKeyHex(rec.next.publicKeyHex)) {", "if (rec.next.sentUntil !== undefined) {")]),   # C4, C5, C8
 ("kr_b_no_sent_mark", "keyRotation.ts", "key-rotation-check", [("  await markNextSent(address, newPublicKeyHex, expiresAt);\n", "")]),   # B6, C11b, E1
 ("kr_c_no_settle_on_open", "keyRotation.ts", "key-rotation-check", [("  try {\n    await settleRotation(address, deps);\n  } catch (e) {\n    if (e instanceof ForeignKeyError) throw e;", "  try {\n    void 0;\n  } catch (e) {\n    if (e instanceof ForeignKeyError) throw e;")]),   # C6, C13b
 ("kr_d_open_blindly_after_send", "keyRotation.ts", "key-rotation-check", [("?.next?.sentUntil !== undefined) {\n      throw", "?.next?.sentUntil === null) {\n      throw")]),   # C11b
 ("kr_e_rotate_to_unconfirmed_words", "keyRotation.ts", "key-rotation-check", [("if (next.publicKeyHex !== newPublicKeyHex) {", "if (false) {")]),   # D4
 ("kr_f_cancel_while_valid", "keyRotation.ts", "key-rotation-check", [("if (rec.next.sentUntil !== undefined && await", "if (false && await")]),   # E1
 ("kr_g_cancel_without_chain", "keyRotation.ts", "key-rotation-check", [("if (await deps.authKeyOf(address) !== addressFromPublicKeyHex(rec.publicKeyHex)) {\n    throw", "if (false) {\n    throw")]),   # E4
 ("kr_h_no_lock_when_login_fails", "keyRotation.ts", "key-rotation-check", [("    session.lock(); // không để phiên của khoá cũ sống tiếp\n", "")]),   # C14
 ("kr_i_session_outlives_key", "keyRotation.ts", "key-rotation-check", [("return !rec || rec.publicKeyHex === publicKeyHex;", "return true;")]),   # C8b
 ("kr_j_old_key_dropped", "wallet.ts", "key-rotation-check", [("retired: [...(old.retired ?? []), mainKeyOf(old)] };", "retired: old.retired ?? [] };")]),   # B5, B12
 ("kr_k_discard_racy", "wallet.ts", "key-rotation-check", [("if (next.sentUntil !== checked.sentUntil) throw", "if (false) throw")]),   # D5
 ("kr_l_stage_overwrites", "wallet.ts", "key-rotation-check", [("(present(old).next ? null : { ...old!, next })", "({ ...old!, next })")]),   # D1
 ("kr_m_import_stale_key", "wallet.ts", "key-rotation-check", [("if (!current) throw new Error(\"Tệp sao lưu này", "if (false) throw new Error(\"Tệp sao lưu này"), ("if (!isCurrent) throw new Error(\"Máy này đang giữ", "if (false) throw new Error(\"Máy này đang giữ")]),   # F7, F8
 ("kr_n_import_drops_pending", "wallet.ts", "key-rotation-check", [("if (before?.next && rec.next && before.next.publicKeyHex !== rec.next.publicKeyHex) {", "if (false) {"), ("const next = kept.next ?? rec.next;", "const next = rec.next;")]),   # F10, F10b
 ("kr_o_restore_replaced_key", "accountKey.ts", "key-rotation-check", [("if (!account.isCurrent) throw new Error(REPLACED_KEY);", "")]),   # F2, F3
 ("kr_p_restore_derived_address", "accountKey.ts", "key-rotation-check", [("if (inHistory) return { address: norm(owner), isCurrent };", "if (inHistory) return { address: native, isCurrent: true };")]),   # F1, F4
 ("kr_r_login_without_key", "auth.ts", "key-rotation-check", [("      publicKeyHex: wallet.publicKeyHex, // ví vừa đổi khoá thì máy chủ còn ghi khoá cũ\n", "")]),   # moi ca dang nhap
 ("kr_s_expiry_not_pinned", "chain.ts", "key-rotation-check", [("String(opts.expiresAt ?? Math.floor(Date.now() / 1000) + EXPIRY_SECONDS)", "String(Math.floor(Date.now() / 1000) + EXPIRY_SECONDS + 30)")]),   # B6
 ("kr_t_session_stores_retired_plain", "session.ts", "session-check", [("mnemonic: _m, retiredKeys: _rk, ...meta } = wallet;", "mnemonic: _m, ...meta } = wallet; const _rk = 0;")]),   # (viii)
 # Bo xac minh, niem phong, ket sau khi doi khoa.
 ("kv_a_holder_old_key_ok", "verify.ts", "verify-key-rotation-check", [("holderAuth === null ? null : holderKeyAddr === (holderAuth ?? holderAddr);", "holderKeyAddr === holderAddr || holderKeyAddr === holderAuth;")]),   # C1, C1b, C3
 ("kv_f_present_current_key_only", "verify.ts", "verify-key-rotation-check", [("return [...new Set([directoryKey.toLowerCase(), ...past])];", "return [directoryKey];")]),   # B2, B3
 ("kv_g_history_error_hidden", "verify.ts", "verify-key-rotation-check", [("if (past === null) throw new Error(\"Không đọc được lịch sử khoá của đơn vị cấp", "if (past === null) return [directoryKey]; if (past === null) throw new Error(\"Không đọc được lịch sử khoá của đơn vị cấp")]),   # B9
 ("kv_h_answer_false_when_silent", "verify.ts", "verify-key-rotation-check", [("if (r.passed && holderCheck.passed === null) add(", "if (false) add(")]),   # C5
 ("kv_i_approver_history_error_ok", "didProfile.ts", "verify-key-rotation-check", [("return r === null ? null : Array.isArray(r) ? r : [];", "return Array.isArray(r) ? r : [];")]),   # E3
 ("kv_j_approver_always_asks", "didProfile.ts", "verify-key-rotation-check", [("|| !key || keyDerives(key, approvedBy) ||", "|| !key ||")]),   # A2, E1
 ("kv_k_seal_to_replaced_key", "vcStore.ts", "verify-key-rotation-check", [("const expected = authKey ?? holderAddress.trim();", "const expected = holderAddress.trim();")]),   # G1, G2, G4
 ("kv_l_vault_no_reseal", "vault.ts", "verify-key-rotation-check", [("if (opened.key === keys[0]) return { envelope };", "if (opened.key) return { envelope };")]),   # H4, H7, H11
 ("kv_m_vault_writes_old_key", "vault.ts", "verify-key-rotation-check", [('gcm("encrypt", vaultKeys[0]!, iv,', 'gcm("encrypt", vaultKeys.at(-1)!, iv,')]),   # H4
 ("kv_n_rekey_resurrects", "vault.ts", "verify-key-rotation-check", [("if ((await store.get(row.id))?.ct !== row.ct) continue;", "")]),   # H9
 ("kv_o_reack_new_tag", "inbox.ts", "verify-key-rotation-check", [("const tag = rec.inbox?.tag ?? firstOf(", "const tag = firstOf("), ("const ackSecret = rec.inbox?.ackSecret ?? firstOf(", "const ackSecret = firstOf(")]),   # H12, H13
 ("kv_p_inbox_current_key_only", "inbox.ts", "verify-key-rotation-check", [("keys.find((k) => inboxTagFromEpk(it.epk, k) === tag)", "keys.slice(0, 1).find((k) => inboxTagFromEpk(it.epk, k) === tag)")]),   # H10
 # Yeu cau xac minh: khoa hien hanh cua ben hoi.
 ("kv_q_request_old_key_ok", "vpRequest.ts", "verify-key-rotation-check", [("if (authKey && authKey !== address && signer !== authKey) {", "if (false) {"), ("(authKey !== null && signer !== (authKey ?? address))", "(authKey !== null && signer !== (authKey ?? address) && signer !== address)")]),   # I2
 ("kv_r_request_unverified_ok", "vpRequest.ts", "verify-key-rotation-check", [("if (authKey === null) return", "if (authKey === null && signer !== address) return")]),   # I5, I5b
 ("kv_u_did_key_any_wallet", "didProfile.ts", "did-profile-check", [("toLowerCase() && !walletIsCurrent)) {", "toLowerCase() && false)) {")]),   # KR1
 ("kv_v_request_dropped_silently", "keyRotation.ts", "key-rotation-check", [("request = loadPending(sessionStorage, address) !== null;", "")]),   # B14
 ("kv_w_old_key_no_rescan", "inbox.ts", "verify-key-rotation-check", [("  try { localStorage.removeItem(cursorKey(address)); } catch { /* bỏ qua */ }", "")]),   # H17
 # Sau ra soat 13/12: tep sao luu chi can khoa dang dung; the hop thu la cua phong bi GOC.
 ("kv_x_export_hides_rekey_error", "vault.ts", "verify-key-rotation-check", [("try { await vault.rekey(); } catch (e) {", "try { await vault.rekey(); } catch (e) { if (false)")]),   # H21
 ("kv_ab_did_key_asks_did", "didProfile.ts", "verify-key-rotation-check", [("const needsDid = Array.isArray(doc.type) && didKeyOfProof(doc) === null;", "const needsDid = Array.isArray(doc.type);")]),   # E6
 ("rcp_a_no_retry", "recipient.ts", "verify-key-rotation-check", [("if (!busy || attempt >= RETRY_WAIT_MS.length) throw e;", "throw e;")]),   # G8
 ("rcp_d_suspended_ok", "recipient.ts", "verify-key-rotation-check", [("if (!rec.did_active) return noDid;", "")]),   # G12
 ("rcp_e_did_not_compared", "recipient.ts", "verify-key-rotation-check", [("if (utf8OfHex(rec.did_string) !== r.holderDid.trim()) {", "if (false) {")]),   # G13
 ("rcp_f_key_assumed", "recipient.ts", "verify-key-rotation-check", [("return { problem: null, authKey: rec.auth_key.toLowerCase() };", "return { problem: null, authKey: a };")]),   # G10, G14
 ("kv_y_export_raw_envelopes", "vault.ts", "verify-key-rotation-check", [("records.push((await readopt(rec)).rec);", "records.push(rec);")]),   # H24
 ("kv_z_second_rotation_new_tag", "vault.ts", "verify-key-rotation-check", [("    if (inbox) return { envelope: fresh, inbox };", "    if (false) return { envelope: fresh, inbox };")]),   # H25, H26
 ("kr_u_session_drops_retired", "session.ts", "session-check", [("...(retiredKeys.length ? { retiredKeys } : {}),", "")]),   # (viii)
 # --- P3: dot bien tay da chay o 145.50/145.56/145.58/145.66 (hoi dong, nguoi nhan, lo, tiep phan, csv, danh muc, yeu cau xac minh, doi chieu, bcs, chuoi, ho so DID, cau dao). ---
 ("p3_council_no_pkg_check", "council.ts", "council-check", [("  if (!same) return { ok: false, why: \"Hàm không thuộc gói hợp đồng của hệ thống này\" };", "  void same;")]),
 ("p3_council_exec_unrecognized", "council.ts", "council-check", [("canExecute: me !== null && isHead && item.rec.ok && readyForMe,", "canExecute: me !== null && isHead && readyForMe,")]),
 ("p3_council_no_self_vote", "council.ts", "council-check", [("item.yes.length + (me && myVote !== true ? 1 : 0)", "item.yes.length + 0")]),
 ("p3_council_not_head", "council.ts", "council-check", [("canExecute: me !== null && isHead && item.rec.ok && readyForMe,", "canExecute: me !== null && item.rec.ok && readyForMe,")]),
 ("p3_council_revoke_one_hint", "council.ts", "council-check", [("return h.vcIds?.length === 1 && id", "return id")]),
 ("p3_council_seq", "council.ts", "council-check", [("seq: lastResolved + 1 + i,", "seq: lastResolved + i,")]),
 ("p3_council_stale", "council.ts", "council-check", [("stale: nowSec - item.createdAt > STALE_SECONDS,", "stale: nowSec - item.createdAt >= STALE_SECONDS,")]),
 ("p3_council_call_arity", "council.ts", "council-check", [("label: \"Tạm ngưng quản trị viên\", kind: \"admin\", args: [A(\"Địa chỉ\", \"address\"), A(\"Lý do\", \"reason\")],", "label: \"Tạm ngưng quản trị viên\", kind: \"admin\", args: [A(\"Địa chỉ\", \"address\")],")]),
 ("p3_recipients_chunk_65", "recipient.ts", "issue-batch-check", [("export const RECIPIENTS_PER_CALL = 64;", "export const RECIPIENTS_PER_CALL = 65;")]),
 ("p3_recipients_no_dedupe", "recipient.ts", "issue-batch-check", [("const need = [...new Set(rs.filter((_, i) => out[i] === null).map((r) => normAddr(r.holderAddress)))];", "const need = rs.filter((_, i) => out[i] === null).map((r) => normAddr(r.holderAddress));")]),
 ("p3_recipients_unread_as_ok", "recipient.ts", "issue-batch-check", [("if (unread.has(a) || !rec) return { problem: NO_CHAIN_CHECK };", "if (unread.has(a) || !rec) return { problem: null, authKey: a };")]),
 ("p3_batch_retry_4", "issueBatch.ts", "issue-batch-check", [("export const MAX_START_RETRY = 3;", "export const MAX_START_RETRY = 4;")]),
 ("p3_batch_part_size", "issueBatch.ts", "issue-batch-check", [("if (cur.length > 0 && (cur.length >= ITEMS_PER_PART || bytes + b >= MAX_BODY_BYTES))", "if (cur.length > 0 && (bytes + b >= MAX_BODY_BYTES))")]),
 ("p3_batch_part_bytes", "issueBatch.ts", "issue-batch-check", [("if (cur.length > 0 && (cur.length >= ITEMS_PER_PART || bytes + b >= MAX_BODY_BYTES))", "if (cur.length > 0 && (cur.length >= ITEMS_PER_PART))")]),
 ("p3_batch_offset", "issueBatch.ts", "issue-batch-check", [("    offset += part.length;\n", "\n")]),
 ("p3_batch_self_issue", "issueBatch.ts", "issue-batch-check", [("if (h === self) add(i,", "if (false) add(i,")]),
 ("p3_batch_dup_holder", "issueBatch.ts", "issue-batch-check", [("else if (holders.has(h)) add(i,", "else if (false) add(i,")]),
 ("p3_batch_proof_check", "issueBatch.ts", "issue-batch-check", [("if (!verifyProof(leafOf(it.contentHash), it.merkleProof, b.root))", "if (false)")]),
 ("p3_batch_range_check", "issueBatch.ts", "issue-batch-check", [("if (b.start < 0 || b.start + b.count > STATUS_LIST_SIZE) {", "if (b.start < 0 || b.start + b.count > STATUS_LIST_SIZE + 1) {")]),
 ("p3_batch_404_not_skipped", "issueBatch.ts", "issue-batch-check", [("if (e instanceof ApiError && e.status === 404) return", "if (false) return")]),
 ("p3_batch_409_swallow", "issueBatch.ts", "issue-batch-check", [("export const isStartMismatchApi = (e: unknown): boolean =>\n  e instanceof ApiError && e.status === 409 && /chỉ số kế tiếp/.test(e.message);", "export const isStartMismatchApi = (e: unknown): boolean =>\n  e instanceof ApiError && /chỉ số kế tiếp/.test(e.message);")]),
 ("p3_batch_next_service_first", "issueBatch.ts", "issue-batch-check", [("if (live && chainConfigured()) {", "if (false) {")]),
 ("p3_pending_idb_v1", "pendingIndex.ts", "pending-check", [("indexedDB.open(DB_NAME, 2)", "indexedDB.open(DB_NAME, 1)")]),
 ("p3_pending_no_resume", "pendingIndex.ts", "pending-check", [("`/issuer/batches/${p.register.root}/items`, { items: p.parts[p.done] }", "`/issuer/batches/${p.register.root}/items`, { items: p.parts[0] }")]),
 ("p3_pending_409_all", "pendingIndex.ts", "pending-check", [("if (!(e instanceof ApiError && e.status === 409 && /Gốc Merkle này đã được ghi nhận/.test(e.message))) throw e;", "if (!(e instanceof ApiError && e.status === 409)) throw e;")]),
 ("p3_pending_no_save_progress", "pendingIndex.ts", "pending-check", [("      p.done++;\n      await savePendingBatch(p);", "      p.done++;")]),
 ("p3_pending_store_lost", "pendingIndex.ts", "pending-check", [("if (!req.result.objectStoreNames.contains(STORE_BATCH)) req.result.createObjectStore(STORE_BATCH, { keyPath: \"id\" });", "")]),
 ("p3_catalog_name_min_1", "catalog.ts", "catalog-check", [("export const MAJOR_NAME_MIN = 2;", "export const MAJOR_NAME_MIN = 1;")]),
 ("p3_catalog_no_total_stop", "catalog.ts", "catalog-check", [("if (p.items.length === 0 || out.length >= p.total) return out;", "if (p.items.length === 0) return out;")]),
 ("p3_catalog_put_as_post", "catalog.ts", "catalog-check", [("api.put<{ count: number } | undefined>", "api.post<{ count: number } | undefined>")]),
 ("p3_catalog_authed_read", "catalog.ts", "catalog-check", [("const p = await api.getAnonymous<{ items: Major[]; total: number }>(", "const p = await api.get<{ items: Major[]; total: number }>(")]),
 ("p3_catalog_dup_code", "catalog.ts", "catalog-check", [("    if (seen.has(m.code)) return `Dòng ${i + 1}: mã ngành ${m.code} bị trùng`;", "")]),
 ("p3_catalog_bytes_len", "catalog.ts", "catalog-check", [("const n = [...m.name.trim()].length;", "const n = new TextEncoder().encode(m.name.trim()).length;")]),
 ("p3_catalog_401_no_clear", "api.ts", "catalog-check", [("if (res.status === 401 && !anonymous) session.clear();", "")]),
 ("p3_csv_delim", "csvImport.ts", "csv-import-check", [("return semis > commas ? \";\" : \",\";", "return \",\";")]),
 ("p3_csv_bom", "csvImport.ts", "csv-import-check", [("const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;", "const src = text;")]),
 ("p3_csv_dup", "csvImport.ts", "csv-import-check", [("      if (first !== undefined) problems.push(`Người nhận trùng với dòng ${first}`);\n      else if (existing.has(a))", "      if (false) problems.push(`Người nhận trùng với dòng ${first}`);\n      else if (existing.has(a))")]),
 ("p3_csv_max_1023", "csvImport.ts", "csv-import-check", [("if (data.length > CSV_MAX_ROWS)", "if (data.length >= CSV_MAX_ROWS)")]),
 ("p3_csv_quote", "csvImport.ts", "csv-import-check", [("if (src[i + 1] === '\"') { cell += '\"'; i++; } else inQ = false;", "inQ = false;")]),
 ("p3_csv_date_future", "csvImport.ts", "csv-import-check", [("if (y < 1900 || dt.getTime() > Date.now()) return null;", "if (y < 1900) return null;")]),
 ("p3_csv_template_valid", "csvImport.ts", "csv-import-check", [("holderAddress: \"0x(địa chỉ ví 64 ký tự hex)\"", "holderAddress: \"0x\" + \"11\".repeat(32)")]),
 ("p3_csv_class_canon", "csvImport.ts", "csv-import-check", [("return hit.length === 1 ? hit[0]! : t;", "return t;")]),
 ("p3_qr_shortlink_leak", "../pages/PrintCredential.tsx", "qr-share-check", [("  const i = link.indexOf(\"#\");\n  const base = i < 0 ? link : link.slice(0, i);", "  const base = link;")]),
 ("p3_qr_shortlink_fulltoken", "../pages/PrintCredential.tsx", "qr-share-check", [("(m[2] ?? \"\").slice(0, 8)", "(m[2] ?? \"\")")]),
 ("p3_vcdisplay_no_majorcode", "vcDisplay.ts", "vc-display-check", [("  [\"vnu:majorCode\", \"Mã ngành\"],\n", "")]),
 ("p3_vcbuild_major_re", "vcBuild.ts", "issue-form-check", [("if (!MAJOR_CODE_RE.test(code)) return \"Mã ngành phải đúng 7 chữ số\";", "")]),
 ("p3_vcbuild_postgrad", "vcBuild.ts", "issue-form-check", [("if (!opts.postgrad) return \"Còn trường bắt buộc chưa điền\";", "return \"Còn trường bắt buộc chưa điền\";")]),
 ("p3_vcbuild_class_list", "vcBuild.ts", "issue-form-check", [("if (list && !list.includes(c)) return", "if (false) return")]),
 ("p3_vcbuild_major_catalog", "vcBuild.ts", "issue-form-check", [("if (majors && majors.length > 0 && !majors.some((m) => m.code === code)) return", "if (false) return")]),
 ("p3_vpreq_label_v1", "vpRequest.ts", "vp-request-check", [("export const REQUEST_LABEL = \"vnu-trust/vp-request/v2\";", "export const REQUEST_LABEL = \"vnu-trust/vp-request/v1\";")]),
 ("p3_vpreq_v1_accepted_msg", "vpRequest.ts", "vp-request-check", [("  if (p[0] === \"1\") throw new Error(BAD_OLD);\n", "\n")]),
 ("p3_vpreq_op_free", "vpRequest.ts", "vp-request-check", [("if (!CONDITION_FIELDS.includes(f) || x.op !== CONDITION_OP[f]) return false;", "if (!CONDITION_FIELDS.includes(f)) return false;")]),
 ("p3_vpreq_year_order", "vpRequest.ts", "vp-request-check", [("&& (v[0] as number) <= (v[1] as number);", ";")]),
 ("p3_vpreq_max_cond", "vpRequest.ts", "vp-request-check", [("export const MAX_CONDITIONS = 6;", "export const MAX_CONDITIONS = 7;")]),
 ("p3_vpreq_sig_no_cond", "vpRequest.ts", "vp-request-check", [("const signedText = (r: VpRequest) => `${REQUEST_LABEL}\\n${canonicalize(r)}`;", "const signedText = (r: VpRequest) => `${REQUEST_LABEL}\\n${canonicalize({ ...r, conditions: undefined })}`;")]),
 ("p3_vpreq_major_len", "vpRequest.ts", "vp-request-check", [("const MAJOR_RE = /^\\d{7}$/;", "const MAJOR_RE = /^\\d{6,8}$/;")]),
 ("p3_match_year_excl", "requestMatch.ts", "request-match-check", [("year >= c.value[0] && year <= c.value[1]", "year >= c.value[0] && year < c.value[1]")]),
 ("p3_match_gte_strict", "requestMatch.ts", "request-match-check", [("return have.rank >= need.rank ?", "return have.rank > need.rank ?")]),
 ("p3_match_together", "requestMatch.ts", "request-match-check", [("together: per.some((r) => r.every((x) => x.ok)) };", "together: items.every((i) => i.met) };")]),
 ("p3_match_undisclosed_ok", "requestMatch.ts", "request-match-check", [("return { ok: false, why: couldHide(vc, key) ?", "return { ok: true, why: couldHide(vc, key) ?")]),
 ("p3_match_pending_unmet", "requestMatch.ts", "request-match-check", [("pending.length > 0 ? { text, state: \"unknown\" as const, why: it.why }", "false ? { text, state: \"unknown\" as const, why: it.why }")]),
 ("p3_match_majorcode_field", "requestMatch.ts", "request-match-check", [("\"vnu:studentId\", \"vnu:majorCode\", \"vnu:major\", \"vnu:faculty\"", "\"vnu:studentId\", \"vnu:major\", \"vnu:faculty\"")]),
 ("p3_match_issuer_from_vc", "requestMatch.ts", "request-match-check", [("return c.value.some((d) => addressIn(d) === a && a !== \"\")", "return c.value.some((d) => a !== \"\")")]),
 ("p3_match_null_state", "requestMatch.ts", "request-match-check", [("report.overallValid === true && pending.length === 0 && answer?.passed === true ? true : null;", "report.overallValid === true && pending.length === 0 && answer?.passed === true ? true : false;")]),
 ("p3_bcs_utf8_throw", "bcs.ts", "bcs-check", [("catch { throw bad(\"tên không phải UTF-8\"); }", "catch (e) { throw e; }")]),
 ("p3_bcs_drop_rejected", "bcs.ts", "bcs-check", [("  \"multisig_account::execute_rejected_transaction\": [\"address\"],\n", "")]),
 ("p3_chain_no_verifier_view", "chain.ts", "vmstatus-check", [("const PKG_MODULES = Object.values(MODULE).filter((m) => !m.startsWith(\"0x1::\")).map((m) => m.split(\"::\")[1]).join(\"|\");", "const PKG_MODULES = Object.values(MODULE).filter((m) => !m.startsWith(\"0x1::\") && !m.includes(\"verifier_view\")).map((m) => m.split(\"::\")[1]).join(\"|\");")]),
 ("p3_chain_no_1007", "chain.ts", "vmstatus-check", [("  1007: \"Quyền cấp bằng này đang không bị tạm ngưng\",\n", "")]),
 ("p3_chain_0x1_any", "chain.ts", "vmstatus-check", [("const PKG_MODULES = Object.values(MODULE).filter((m) => !m.startsWith(\"0x1::\"))", "const PKG_MODULES = Object.values(MODULE)")]),
 ("p3_did_former_signer", "didProfile.ts", "did-profile-check", [("formerSigner: p2 === null && !members.includes(signer) };", "formerSigner: false };")]),
 ("p3_did_owners_null_pass", "didProfile.ts", "did-profile-check", [("if (owners === null) return { problem, unread: true, formerSigner: false };", "if (owners === null) return { problem: null, unread: false, formerSigner: false };")]),
 ("p3_did_always_ask_owners", "didProfile.ts", "did-profile-check", [("if (problem !== SIGNER_NOT_APPROVER || !views.getMultisigOwners) return", "if (!views.getMultisigOwners) return")]),
 ("p3_did_single_pass", "didProfile.ts", "did-profile-check", [("if (owners === \"single\") return { problem, unread: false, formerSigner: false };", "if (owners === \"single\") return { problem: null, unread: false, formerSigner: false };")]),
 ("p3_verify_notmultisig_anyaddr", "verify.ts", "did-profile-check", [("    && msg.includes(`Failed to borrow global resource from ${addr.toLowerCase().replace(/^0x/, \"\")}\"`)\n", "\n")]),
 ("p3_verify_notmultisig_500", "verify.ts", "did-profile-check", [("return x?.status === 400 && d?.error_code === \"invalid_input\"", "return d?.error_code === \"invalid_input\" || x?.status === 500")]),
 ("p3_verify_maxinflight_4", "verify.ts", "pending-scale-check", [("const MAX_INFLIGHT = 3;", "const MAX_INFLIGHT = 4;")]),
 ("p3_verify_chunk_17", "verify.ts", "pending-scale-check", [("export const BUNDLE_CHUNK = 16;", "export const BUNDLE_CHUNK = 17;")]),
 ("p3_verify_reset_noop", "verify.ts", "pending-scale-check", [("export function resetChainBreaker(): void {\n  chainDown = false;\n  hardDownUntil = 0;\n}", "export function resetChainBreaker(): void {\n}")]),
 ("p3_verify_fastfail_20000", "verify.ts", "pending-scale-check", [("const FAST_FAIL_MS = 2000;", "const FAST_FAIL_MS = 20000;")]),
 ("p3_holder_no_reset", "../pages/Holder.tsx", "verify-v3-check", [("onClick={() => { resetChainBreaker(); void statuses.refetch(); }}", "onClick={() => { void statuses.refetch(); }}")]),
 ("p3_acctkey_native", "accountKey.ts", "key-rotation-check", [("if (inHistory) return { address: norm(owner), isCurrent };", "if (inHistory) return { address: native, isCurrent };")]),
 # --- P3 (giao dien v3): rao moi cua verify.ts v3 (goi gon get_verify_bundle_multi). ---
 ("p3_bits_not_msb", "verify.ts", "verify-v3-check", [("(x[j >> 3]! & (0x80 >> (j & 7))) !== 0", "(x[j >> 3]! & (1 << (j & 7))) !== 0")]),
 ("p3_bits_slice_len_unchecked", "verify.ts", "verify-v3-check", [("return b !== null && b.length === Math.ceil(count / 8) ? b : null;", "return b;"), ("if (!rev || !sus || rev.length !== n || sus.length !== n) return null;", "if (!rev || !sus) return null;")]),
 ("p3_batch_chunk_65", "verify.ts", "verify-v3-check", [("export const BATCH_CHUNK = 64;", "export const BATCH_CHUNK = 65;")]),
 ("p3_held_ignored", "verify.ts", "verify-v3-check", [('add("validity", "Gốc Merkle không bị tạm ngưng", !root.held,', 'add("validity", "Gốc Merkle không bị tạm ngưng", true,')]),
 ("p3_key_status0_accepted", "verify.ts", "verify-v3-check", [("keyOk = rb.issuerKeyStatus !== 0 && keyHex(rb.issuerKey)", "keyOk = keyHex(rb.issuerKey)")]),
 ("p3_key_at_anchor_not_compared", "verify.ts", "verify-v3-check", [('keyHex(rb.issuerKey) !== "" && keyHex(rb.issuerKey) === keyHex(e.issuerPublicKeyHex);', 'keyHex(rb.issuerKey) !== "";')]),
 ("p3_key_status2_no_warning", "verify.ts", "verify-v3-check", [("keyHex(e.issuerPublicKeyHex);\n      keyUncertain = keyOk && rb.issuerKeyStatus === 2;", "keyHex(e.issuerPublicKeyHex);\n      keyUncertain = false;")]),
 ("p3_key_status2_identity_any_status", "verify.ts", "verify-v3-check", [("if (!keyOk && rb.issuerKeyStatus === 2 && views.getIdentity) {", "if (!keyOk && views.getIdentity) {")]),
 # chain.ts: waitForTx cho giao dich da chu ky.
 ("p3_wait_failed_tx_ok", "chain.ts", "multisig-wait-check", [("      if (!tx.success) {", "      if (false) {")]),
 ("p3_wait_pending_returned", "chain.ts", "multisig-wait-check", [('if (tx && tx.type !== "pending_transaction") {', "if (tx) {")]),
 ("p3_wait_exec_failed_ignored", "chain.ts", "multisig-wait-check", [("  if (failed) {", "  if (false) {")]),
 ("p3_wait_no_succeeded_ok", "chain.ts", "multisig-wait-check", [("  if (!ok) {\n    throw new ChainError(\"Giao dịch đa chữ ký không có sự kiện", "  if (false) {\n    throw new ChainError(\"Giao dịch đa chữ ký không có sự kiện")]),
 ("p3_wait_executor_unchecked", "chain.ts", "multisig-wait-check", [("    if (!executor) return true;\n", "    return true;\n")]),
 # bcs.ts: BCS giao dich da chu ky (framework 0x1) + giai ma de xuat.
 ("p3_ms_bcs_variant", "bcs.ts", "bcs-check", [("payloadBytes = [...uleb(3), ...address(p.multisig_address), 1, 0,", "payloadBytes = [...uleb(2), ...address(p.multisig_address), 1, 0,")]),
 ("p3_ms_bcs_payload_tag", "bcs.ts", "bcs-check", [("...address(p.multisig_address), 1, 0, ...entryFunctionBytes", "...address(p.multisig_address), 1, 1, ...entryFunctionBytes")]),
 ("p3_ms_bcs_payload_optional", "bcs.ts", "bcs-check", [('    if (!p.transaction_payload) throw new Error("Giao dịch đa chữ ký phải kèm transaction_payload — từ chối ký");\n', "")]),
 ("p3_ms_bcs_0x1_unchecked", "bcs.ts", "bcs-check", [('if (mod === "multisig_account" && a.join(",") !== ADDR_0X1) throw', 'if (false) throw')]),
 ("p3_ms_decode_unknown_fn", "bcs.ts", "bcs-check", [("  if (!kinds) throw bad(`hàm ${mod}::${name} lạ`);\n", "")]),
 ("p3_ms_decode_arg_count", "bcs.ts", "bcs-check", [('  if (ulebR() !== kinds.length) throw bad("số đối số lệch");', "  ulebR();")]),
 ("p3_ms_decode_trailing", "bcs.ts", "bcs-check", [('  if (i !== b.length) throw bad("thừa byte");', "")]),
 ("p3_vault_identity_key_retired_ignored", "vault.ts", "vault-key-check", [("${wallet.retiredKeys?.length ?? 0}`", "0}`")]),
 ("p3_vault_identity_key_pub_ignored", "vault.ts", "vault-key-check", [("`${wallet.address}:${wallet.publicKeyHex}:", "`${wallet.address}:")]),
 ("p3_issuable_types_unfiltered", "constants.ts", "issue-form-check", [("const types = ISSUABLE_VC_TYPES.filter((t) => (mask & t.bit) !== 0);", "const types = ISSUABLE_VC_TYPES.filter(() => true);")]),   # thay ui v144a (dot bien ui lam ngat doan tien quyet, khong toi ca g1)
 # --- 145.82 (ra soat doc lap): rao moi cua council.ts / catalog.ts / Holder.tsx. ---
 ("rv_council_canapprove_unrecognized", "council.ts", "council-check", [("canApprove: me !== null && myVote !== true && item.rec.ok,", "canApprove: me !== null && myVote !== true,")]),
 ("rv_approval_no_hash_eq", "council.ts", "council-check", [('if (hash !== String(args[3] ?? "").toLowerCase()) return', "if (false) return")]),
 ("rv_approval_no_addr_eq", "council.ts", "council-check", [('if (!same) return { ok: false, why: "Địa chỉ đơn vị trong chứng thư khác địa chỉ trong đề xuất" };', "void same;")]),
 ("rv_approval_no_mask_eq", "council.ts", "council-check", [("if (mask === null || mask !== num(args[1])) return", "if (mask === null) return")]),
 ("rv_approval_no_exp_eq", "council.ts", "council-check", [("if (exp === null || exp !== num(args[4])) return", "if (exp === null) return")]),
 ("rv_ranks_flipped", "catalog.ts", "request-match-check", [('{ value: "Xuất sắc", rank: 4 }, { value: "Giỏi", rank: 3 }, { value: "Khá", rank: 2 }, { value: "Trung bình", rank: 1 }', '{ value: "Xuất sắc", rank: 1 }, { value: "Giỏi", rank: 2 }, { value: "Khá", rank: 3 }, { value: "Trung bình", rank: 4 }')]),
 ("rv_ranks_cmp_strict", "requestMatch.ts", "request-match-check", [("return have.rank >= need.rank ?", "return have.rank > need.rank ?")]),
 ("rv_status_missing_batch_revoked", "../pages/Holder.tsx", "verify-v3-check", [('if (!b.exists) return "unknown";', 'if (!b.exists) return "revoked";')]),
]

# Dau hieu ca TRUOT that, lay tu ma nguon cac bo frontend/tests/*.ts: dong (sau strip) bat dau "FAIL " (vault, inbox, vc-crypto, did-profile,
# data-integrity, vc-salt, selective-disclosure, request-match, chain-timeout, vmstatus) hoac "LOI " (verify*, pending-scale, qr-share, vc-display; ham check() in "LOI  <ten>").
# Dong "LOI  ngoai le:" (ngoai le bat o khoi cuoi bo) KHONG tinh la ca truot: bo test chua chay het cac ca. Dong tong ket ("3/5 LOI") bat dau bang so.
# Bo *-check.ts cu in "FAIL ..."/"LOI ..."; bo node:test (frontend/tests/unit/*.test.ts) in "\u2716 ten ca" (spec) hoac "not ok N - ten ca" (TAP).
FAIL_RE = re.compile(r"^((FAIL|LOI)\s+(?!ngoai le)\S|not ok \d+ - (?!\S*\.test\.ts\b)\S|\u2716 (?!failing tests)(?!\S*\.test\.ts\b)\S)")  # node:test: TAP "not ok", spec "\u2716 <ca>"; bo dong cap tep va dong tom tat
def case_fails(out):
    return [l.strip() for l in out.splitlines() if FAIL_RE.match(l.strip())]
def run_suite(test):
    r = subprocess.run([TSX, f"tests/{test}.ts"], cwd=ROOT, capture_output=True, text=True)
    return r, r.stdout + r.stderr, case_fails(r.stdout + r.stderr)
def classify(r, fails):
    """DO = chay toi noi, co >=1 ca truot that; LOI-CHAY = exit != 0 ma khong co ca truot (loi bien dich/nap/ngoai le); XANH = exit 0."""
    if r.returncode == 0: return "XANH"
    return "DO" if fails else "LOI-CHAY"
sha = lambda b: hashlib.sha256(b).hexdigest()


def baseline_suite(test):
    """Luot moc MOT bo test tren ma goc. Tra ve (xanh?, dong giai thich)."""
    r, out, fails = run_suite(test)
    ok_b = r.returncode == 0 and not fails
    why = "" if ok_b else " | ".join((fails or out.strip().splitlines()[-6:])[:6])
    return ok_b, f"exit={r.returncode} {why}".strip()


def run_item(name, f, test, subs):
    """Dot bien MOT muc (dung chung voi core.py). Tra ve (ket qua, ca bat, chi tiet):
    ket qua = BI-BAT | SONG-SOT | LOI-CHAY | KHONG-AP-DUNG | LOI-KHOI-PHUC; ca bat = cac dong FAIL/LOI dau tien."""
    p = os.path.join(LIB, f); h0 = sha(open(p, "rb").read())
    s, why = _guard.mutated_text(p, subs)
    if why: return "KHONG-AP-DUNG", [], why
    with _guard.mutate("frontend", p, s.encode()) as _m:
        r, out, fails = run_suite(test)
        kind = classify(r, fails)
    if not (_m.ok and sha(open(p, "rb").read()) == h0): return "LOI-KHOI-PHUC", fails[:4], p
    if kind == "DO": return "BI-BAT", fails[:4], f"exit={r.returncode}"
    if kind == "XANH": return "SONG-SOT", [], "bo test van xanh"
    return "LOI-CHAY", out.strip().splitlines()[-6:], "khong co ca truot: loi nap/bien dich"


def main():
    if "--kiem-mau" in sys.argv[1:]: sys.exit(_guard.kiem_mau("frontend", [(m[0], os.path.join(LIB, m[1]), m[3]) for m in M]))
    if "--list" in sys.argv[1:]: print("\n".join(m[0] for m in M)); sys.exit(0)   # song-song.py: liet ke ten muc (khong dong vao ma, khong quet danh dau)
    _guard.startup()   # quet danh dau sot (--recover-only), cai bat SIGTERM/SIGHUP/SIGINT
    want = sys.argv[1:]
    # Chap nhan ten day du hoac tien to (vd "r121_b" -> "r121_b_grantedby_from_other_input"; "k3" -> "k3_verify_no_list_cache").
    sel = [m for m in M if not want or any(m[0] == w or m[0].startswith(w + "_") for w in want)]
    unknown = [w for w in want if not any(m[0] == w or m[0].startswith(w + "_") for m in M)]
    if unknown: print("KHONG CO muc:", ", ".join(unknown)); sys.exit(2)
    # Luot moc: moi bo test duoc dung chay MOT lan tren ma goc; do o moc thi dung (exit 2), khong tinh dot bien.
    base_bad = 0
    for t in sorted({m[2] for m in sel}):
        ok_b, why = baseline_suite(t)
        print(f"Luot moc {t}: {'XANH' if ok_b else 'DO (moc hong)'} {why if not ok_b else ''}")
        if not ok_b: base_bad += 1
    if base_bad: print(f"{base_bad} bo test do tren ma goc: dung, khong chay dot bien."); sys.exit(2)
    bad = 0
    T0 = time.time(); done = 0
    for name, f, test, subs in sel:
        t_item = time.time()
        kq, ca, det = run_item(name, f, test, subs)
        print(f"{name}: {kq} {det}")
        for l in ca: print("   ", l)
        if kq != "BI-BAT": bad += 1
        done += 1
        el = time.time() - T0; per = el / done; left = per * (len(sel) - done) / 60
        print(f"[{done}/{len(sel)}] {name} {'DO' if kq == 'BI-BAT' else kq} {time.time() - t_item:.0f}s -- uoc con ~{left:.1f} phut")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
