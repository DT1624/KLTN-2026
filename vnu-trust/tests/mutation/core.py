#!/usr/bin/env python3
"""Dot bien LOI: MOT diem vao cho moi dot bien con giu (nhom A = rao "lang le dat"/quyen cot loi; nhom C = chi bi bat gian tiep,
giu tam cho toi khi co ca rieng). 
tests/mutation/engine/ la BO MAY dot bien theo loai (contracts.py = Move, backend.py = Go, frontend.py = TS, ui.py = giao dien; core.py nap khi can)
kem bang 935 muc cu; bien ban muc nao bi bo/giu: engine/BIEN-BAN.md. KHONG chay truc tiep cac tep trong engine/.

    python3 tests/mutation/core.py --all [--kind move|go|ts|ui]
    python3 tests/mutation/core.py --files <tep doi, cach nhau dau cach hoac xuong dong> [--kind ...]
    python3 tests/mutation/core.py [--kind ...] <id> [<id> ...]      # chon theo ten muc
    python3 tests/mutation/core.py --list [--all|--files ...|--kind ...] [--json]
    python3 tests/mutation/core.py --recover-only

--files nhan duong dan tinh tu vnu-trust/ HOAC tu goc repo (tien to "vnu-trust/" duoc bo); tep ngoai vnu-trust (.github, khoa luan...) bo qua.
Mot muc duoc chon khi tep doi la TEP NGUON bi dot bien, hoac la tep cua bo test bat no (vd frontend/tests/verify-check.ts).
Khong chon duoc muc nao (--files rong, --kind khong co muc) => in "không có mục nào", exit 0, KHONG chay luot moc.

Ma thoat: 0 = moi muc bi bat; 1 = co muc SONG (khong ca nao do); 2 = vo (luot moc do, neo lech, khong bien dich/khoi dong, loi khoi phuc, ngoai le).
Luot moc tren ma goc la BAT BUOC va chi chay cho cac bo test ma cac muc da chon can (bai hoc #29). Moi dot bien di qua _guard.py
(ban goc + danh dau, tu khoi phuc khi khoi dong, SIGTERM/HUP/INT). CHAY TUAN TU (may 3 GB RAM).

THEM MUC MOI: them vao core.py (khong them vao engine/): mot dong vao NEW (id, nhom A|C, loai, du lieu) o duoi, hoac them id co san cua engine/ vao REG. Moi rao moi mot muc.
"""
import hashlib, json, os, re, shutil, sys, tempfile, time, traceback
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "engine"))
import _guard  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
KINDS = ("move", "go", "ts", "ui")

# --- Nhom A (rao cot loi, giu) va nhom C (chua co ca rieng, giu tam; gom id cu cua engine/) ---------------------------------------
REG = {
    "move": dict(
        A="SL-parent-check SL-own-state SL-reinstate-admin-only SL-parent-state SL-suspend-revoked SL-skip-revoked AU-current-parent "
          "e6-renew-no-authority e7-renew-no-parent-expiry AU-approve-admin-suspended AU-suspend-admin-root VA-reissue-issuer-active "
          "VA-reissue-old-authority VA-issuer-active VA-revoke-root-admin VA-root-dup e3-vc-type-32-allowed TW-close-root-only TW-add-perm "
          "KH-index-old-steal",
        C="AU-count-to-not-incremented VA-allocate-removed KH-framework-not-called SL-next-index-update"),
    "go": dict(
        A="G-self-recheck G-renew-recheck M17-reissue-bo-CA-HAI-kiem-chuoi G-didupd-version-lt G-batch-recheck G-p2-revokeroot-recheck "
          "G-u64s-arg G-renew-sender V3-ms-sender V3-ms-args V3-ms-success V3-ms-owners-cached G-step7-merkle G-step7-root G-sl-signature "
          "G-sl-post-bits G-kr-issuer-any-time P4-write-key-compare P4-register-current-key P4-login-down-known-ok V3-vc-admin-revoke "
          "V3-vc-parent-reinstate V3-vc-council-only V3-vc-event-issuer G-holder-only G-envelope-issuer G-gateway-guard "
          "G-mig-challenge-once G-mig-auth-signature G-mig-jwt-signature G-mig-didsave-owner G-mig-offline-issuer-blocked",
        C="V3-vc-one-arg V3-fn-revoke-one V3-vc-strict-revoked G-rc-arg-bytes V3-assert-root V3-assert-admin-status V3-admin-status-mode "
          "V3-suspend-admin-mode V3-admin-self V3-expectrole V3-staff-council V3-route-verify V3-route-type G-rc-stored-text "
          "V3-assert-delegation-bit V3-up-dup-id V3-up-range-high V3-up-merkle V3-reg-end-bound V3-up-count-max V3-reg-count-max "
          "V3-up-index-used V3-up-problems V3-reg-dup V3-reg-onchain-missing V3-reg-onchain-revoked V3-roster-version-key "
          "V3-roster-admin-kind V3-roster-key-compare G-roster-per-address G-gd5-e1-first-only V3-up-envelope V3-up-dup-index"),
    "ts": dict(
        A="c_verify_no_issuer_sig d_verify_null_is_ok e_verify_no_subject_eq f_verify_no_revoked_bit r2_verify_authentic_ignores_vp "
          "r5_verify_fact_hash_wrong_object u1_name_no_hash_compare a_vault_no_verifyProof b2_vault_no_aad_no_idcheck "
          "o3_chaindown_on_first_error p3_verify_maxinflight_4 p3_match_null_state p3_match_undisclosed_ok rm_b_unknown_counts "
          "vpr_d_no_holder_sig vpr_r_grace_always kv_f_present_current_key_only kv_j_approver_always_asks kv_r_request_unverified_ok "
          "rcp_e_did_not_compared sd_d_no_digest_match sd_p_verify_skips_legacy_items di_d_no_verificationmethod_check "
          "di_p_no_multibase_prefix_check gd_g_no_approvedby_check z5_approval_no_approverKey_compare y1_approval_vc_no_proof_check",
        C="a11_audit_key_typo sd_b_digests_not_sorted sd_l_select_sends_all rm_t_no_content_any rm_k_absent_as_withheld w10_seen_set_throws "
          "x3_inbox_marks_no_month_filter s4_salt_cached kn_b_name_of_issuer vpr_t_note_type kr_a_promote_before_chain "
          "kv_x_export_hides_rekey_error"),
    "ui": dict(
        A="v2 y3 n2 yc1 rv1",   # z1 da chuyen sang TS (z1_card_trusted_not_false, bat boi verify-view-check); 4 muc con lai o thanh phan .tsx khong co ca TS
        C=""),
}

# Muc MOI (khong co trong engine/): (id, nhom, loai, tham so). ts: (tep trong frontend/src/lib, bo test frontend/tests/<bo>.ts, [(nguyen van, thay bang)]).
# go: (loai test cua engine/backend.py vd "unit-Go", tep tu vnu-trust/, nguyen van (xuat hien DUNG MOT lan), thay bang, [tep test chon theo --files]).
_TAP = "backend-go/internal/chain/tap.go"
_GAS_H = "backend-go/internal/handlers/gas.go"
_GAS_S = "backend-go/internal/services/gasdrip.go"
_GAS_T = ["backend-go/internal/chain/tap_test.go", "backend-go/internal/handlers/gas_test.go", "backend-go/internal/config/gastap_test.go"]
NEW = [
    ("z1_card_trusted_not_false", "A", "ts",
     ("verifyView.ts", "verify-view-check",
      [("const trusted = client?.authenticByVcId?.[id] === true;", "const trusted = client?.authenticByVcId?.[id] !== false;")])),
    # 24/12/2026: voi phi giao dich (Aptos testnet) + khoa API fullnode. Moi rao mot muc; ca bat nam o tap_test.go, gas_test.go, gastap_test.go.
    ("GAS-tap-no-mutex", "A", "go",
     ("unit-Go", _TAP, "\tt.mu.Lock()\n\tdefer t.mu.Unlock()\n", "", _GAS_T)),                                           # TestTapDripConcurrentUniqueSeq
    ("GAS-tap-max-gas-too-low", "A", "go",
     ("unit-Go", _TAP, "\tTapMaxGas = 20_000\n", "\tTapMaxGas = 2000\n", _GAS_T)),                                      # TestTapDripHappyPathReadsFreshSeq (loi that tren production 24/12)
    ("GAS-tap-post-unknown-no-cooldown", "A", "go",
     ("unit-Go", _TAP, "\t\t\tt.coolUntil = time.Unix(int64(expiry), 0).Add(time.Second)\n\t\t\tslog.Warn(\"vòi: POST giao dịch không rõ kết quả",
      "\t\t\tslog.Warn(\"vòi: POST giao dịch không rõ kết quả", _GAS_T)),                                              # TestTapDripPostTimeoutCoolsDown
    ("GAS-reserve-no-advisory-lock", "A", "go",
     ("unit-Go", _GAS_S, "\tif _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727276)`); err != nil {\n\t\treturn 0, \"\", err\n\t}\n", "", _GAS_T)),   # TestReserveGasDripConcurrentTotalLimit
    ("GAS-balance-threshold-gt", "A", "go",
     ("unit-Go", _GAS_H, "if before >= uint64(cfg.GasTapMinBalanceOctas) {", "if before > uint64(cfg.GasTapMinBalanceOctas) {", _GAS_T)),   # TestGasDripBalanceThreshold
    ("GAS-recipient-from-query", "A", "go",
     ("unit-Go", _GAS_H, "\tto, err := chain.NormalizeAddress(claims.Address)\n",
      "\twho := claims.Address\n\tif q := r.URL.Query().Get(\"to\"); q != \"\" {\n\t\twho = q\n\t}\n\tto, err := chain.NormalizeAddress(who)\n", _GAS_T)),   # TestGasDripRecipientIsAlwaysJWTAddress
    ("GAS-failed-counts-quota", "A", "go",
     ("unit-Go", _GAS_S, "WHERE status IN ('pending', 'sent') AND created_at >=", "WHERE status IN ('pending', 'sent', 'failed') AND created_at >=", _GAS_T)),   # TestGasDripTapEmptyAndSendFailureDoNotChargeQuota
    ("GAS-tap-floor-le", "A", "go",
     ("unit-Go", _GAS_H, "if tapBal < uint64(cfg.GasTapFloorOctas)+amount {", "if tapBal <= uint64(cfg.GasTapFloorOctas)+amount {", _GAS_T)),   # cung ca, dung nguong FLOOR + amount
    ("GAS-allow-mainnet-chain-id", "A", "go",
     ("unit-Go", "backend-go/internal/config/config.go", "func GasTapChainAllowed(id int) bool { return id == 2 || id == 4 }",
      "func GasTapChainAllowed(id int) bool { return id == 1 || id == 2 || id == 4 }", _GAS_T)),                          # TestGasTapGuards "chain id 1 (mainnet)"
    # 24/12/2026: voi phi giao dich phia giao dien (chain.ts requestGas/ensureGas); ca bat o frontend/tests/unit/gas.test.ts (UT.gas-01..08).
    # 24/12/2026: nut chuoi 429 tren duong gui giao dich; ca bat o frontend/tests/unit/tx-busy.test.ts (UT.busy-01..05).
    ("BUSY-ui-no-retry", "A", "ts", ("chain.ts", "unit/tx-busy.test", [("|| attempt >= BUSY_WAIT_MS.length) throw e;", "|| true) throw e;")])),
    ("BUSY-ui-retry-any-error", "A", "ts", ("chain.ts", "unit/tx-busy.test", [("!(e instanceof ChainError && e.status === 429) || attempt", "attempt")])),
    ("BUSY-ui-sequence-guess-zero", "A", "ts", ("chain.ts", "unit/tx-busy.test", [('if (e instanceof ChainError && e.status === 404) return "0";', 'return "0";')])),
    ("BUSY-ui-poll-hammer", "A", "ts", ("chain.ts", "unit/tx-busy.test", [("limited = e instanceof ChainError && e.status === 429;", "limited = false;")])),
    ("BUSY-ui-poll-no-cap", "A", "ts", ("chain.ts", "unit/tx-busy.test", [("const BUSY_POLL_MAX = 12;", "const BUSY_POLL_MAX = 13;")])),
    ("BUSY-ui-profile-no-recheck", "A", "ts", ("didProfile.ts", "did-profile-check", [('  c?.grantedBy === "unknown" && asked < 5 ? 5000 : false;', '  false;')])),
    ("GAS-ui-cap-localnet", "A", "ts", ("chain.ts", "multisig-wait-check", [('return String(afford < 200_000n ? afford : 200_000n);', 'return "20000";')])),
    ("GAS-ui-cap-ignores-price", "A", "ts", ("chain.ts", "multisig-wait-check", [('return String(afford < 200_000n ? afford : 200_000n);', 'return "200000";')])),
    ("GAS-ui-409-not-success", "A", "ts", ("chain.ts", "unit/gas.test", [("    if (e.status === 409) return before;\n", "")])),
    ("GAS-ui-503-no-faucet-page", "A", "ts", ("chain.ts", "unit/gas.test", [("throw new ChainError(`${e.message}. Trang faucet: ${FAUCET_PAGE}`);", "throw new ChainError(e.message);")])),
    ("GAS-ui-body-has-recipient", "A", "ts", ("chain.ts", "unit/gas.test", [('("/gas/drip", {});', '("/gas/drip", { to: address });')])),
    ("GAS-ui-ensure-always-drip", "A", "ts", ("chain.ts", "unit/gas.test", [("  if (bal >= min) return bal;\n  return requestGas(address);", "  return requestGas(address);")])),
    ("GAS-ui-ensure-gt", "A", "ts", ("chain.ts", "unit/gas.test", [("  if (bal >= min) return bal;\n  return requestGas(address);", "  if (bal > min) return bal;\n  return requestGas(address);")])),
    ("GAS-ui-wrap-429-502", "A", "ts", ("chain.ts", "unit/gas.test", [("    if (e.status === 503) throw new ChainError(`${e.message}. Trang faucet: ${FAUCET_PAGE}`);\n    throw e;", "    if (e.status === 503) throw new ChainError(`${e.message}. Trang faucet: ${FAUCET_PAGE}`);\n    throw new ChainError(e.message);")])),
    ("GAS-ui-no-balance-poll", "A", "ts", ("chain.ts", "unit/gas.test", [("  for (let i = 0; i < 20; i++) {\n    const now = await getBalance(address);\n    if (now > before) return now;\n    await sleep(700);\n  }\n  return before;", "  return before;")])),
    # 24/12/2026: khang dinh ky san (xep loai tu muc X tro len, khong lo xep loai that). Ca bat: request-match-check "có .., hỏi từ ..".
    ("SDC-drop-false-claims", "A", "ts", ("catalog.ts", "request-match-check", [("CLASSIFICATION_RANKS.map((r) => [thresholdName(r.rank), have.rank >= r.rank])", "CLASSIFICATION_RANKS.filter((r) => have.rank >= r.rank).map((r) => [thresholdName(r.rank), true])")])),
    ("SDC-gte-strict", "A", "ts", ("catalog.ts", "request-match-check", [("have.rank >= r.rank]", "have.rank > r.rank]")])),
    ("SDC-false-is-met", "A", "ts", ("requestMatch.ts", "request-match-check", [("if (claim === true) return", "if (claim !== undefined) return")])),
    ("SDC-ask-real-rank", "A", "ts", ("requestMatch.ts", "request-match-check", [('? thresholdName(need.rank) : "vnu:classification"]', '? "vnu:classification" : "vnu:classification"]')])),
    ("SDC-no-legacy-fallback", "A", "ts", ("requestMatch.ts", "request-match-check", [('? thresholdName(need.rank) : "vnu:classification"]', '? thresholdName(need.rank) : thresholdName(need!.rank)]')])),
    # 24/12/2026: ghep ma sinh vien voi vi. Dich vu: tests/api/pairing.mjs; giao dien: pairing-check.
    ("PAIR-answer-twice", "A", "go", ("pair-Go", "backend-go/internal/services/pairing.go", "WHERE id = $1 AND blob IS NULL AND expires_at > now()`", "WHERE id = $1 AND expires_at > now()`", ["tests/api/pairing.mjs"])),
    ("PAIR-answer-expired", "A", "go", ("pair-Go", "backend-go/internal/services/pairing.go", "WHERE id = $1 AND blob IS NULL AND expires_at > now()`", "WHERE id = $1 AND blob IS NULL`", ["tests/api/pairing.mjs"])),
    ("PAIR-close-other-batch", "A", "go", ("pair-Go", "backend-go/internal/services/pairing.go", "DELETE FROM pair_boxes WHERE batch_id = $1 AND id = ANY($2)", "DELETE FROM pair_boxes WHERE $1::text <> '' AND id = ANY($2)", ["tests/api/pairing.mjs"])),
    ("PAIR-batch-race", "A", "go", ("pair-Go", "backend-go/internal/services/pairing.go", "`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`", "`SELECT length($1)`", ["tests/api/pairing.mjs"])),
    ("PAIR-secret-ignored", "A", "go", ("pair-Go", "backend-go/internal/handlers/pairing.go", "if !ackSecretMatches(secret, want) {", "if false && !ackSecretMatches(secret, want) {", ["tests/api/pairing.mjs"])),
    ("PAIR-create-any-user", "A", "go", ("pair-Go", "backend-go/internal/handlers/router.go", 'noStore(onchain(a.CreatePairing, "issuer", "issuer"))', "noStore(authed(a.CreatePairing))", ["tests/api/pairing.mjs"])),
    ("PAIR-sig-ignored", "A", "ts", ("pairing.ts", "pairing-check", [("|| !verifySignature(a.pk, signedClaim(claim), a.sig)) return", "|| false) return")])),
    ("PAIR-old-key-ok", "A", "ts", ("pairing.ts", "pairing-check", [("else if (addressFromPublicKeyHex(answer.pk) !== c.authKey.toLowerCase())", "else if (false)")])),
    ("PAIR-chain-down-is-pass", "A", "ts", ("pairing.ts", "pairing-check", [("if (!c || c.unread) { unread++; return; }", "if (!c) { unread++; return; }"), ("if (c.problem !== null) reject(row, c.problem);", "if (c.problem !== null && !c.unread) reject(row, c.problem);"), ("else if (!c.authKey) { unread++; return; }", "else if (!c.authKey) Object.assign(row, { state: \"paired\", address: answer.address, did: answer.did });")])),
    ("PAIR-close-before-save", "A", "ts", ("pairing.ts", "pairing-check", [("      await save(cur);\n      await api.close(batch.id, { readSecret, ids: close });", "      await api.close(batch.id, { readSecret, ids: close });\n      await save(cur);")])),
    ("PAIR-link-sig-ignored", "A", "ts", ("pairing.ts", "pairing-check", [("if (!verifySignature(pk, signedLink(link), sig)) return", "if (false) return")])),
    ("PAIR-link-owner-ignored", "A", "ts", ("pairing.ts", "pairing-check", [("if (addressFromPublicKeyHex(pk) !== authKey.toLowerCase()) return", "if (false) return")])),
    ("PAIR-conflict-auto-pick", "A", "ts", ("pairing.ts", "pairing-check", [("entries.filter((e) => !clash(e)).map", "entries.map")])),
    ("PAIR-answer-with-session", "A", "ts", ("../pages/PairWallet.tsx", "unit/api-session.test", [("api.postAnonymous(`/pairings/", "api.post(`/pairings/")])),
    ("PAIR-csv-wallet-mismatch-ok", "A", "ts", ("csvImport.ts", "pairing-check", [("normAddr(form.holderAddress) !== pair.address)", "false)")])),
    # 24/12/2026: trang xac minh song ngu; ket luan khong phu thuoc chu hien thi. Ca bat: verify-lang-check.
    ("LANG-fail-shown-as-pass", "A", "ts", ("verifyEn.ts", "verify-lang-check", [("c.passed === false ? t.fail : t.unknown);", "c.passed === false ? t.fail : \"Chưa rõ\");")])),
    ("LANG-status-by-name", "A", "ts", ("verify.ts", "verify-lang-check", [('(x.id === "vc-not-revoked" || x.id === "root-not-revoked")', '(x.name === "Văn bằng chưa bị thu hồi" || x.name === "Gốc Merkle chưa bị thu hồi")')])),
    ("LANG-unknown-lang-en", "A", "ts", ("../hooks/useLang.tsx", "verify-lang-check", [('(x === "vi" || x === "en" ? x : null)', '(x === "vi" ? x : x ? "en" : null)')])),
    ("LANG-verdict-null-as-genuine", "A", "ts", ("../pages/Verify.tsx", "verify-lang-check", [('"Not fully verified with the blockchain yet")', '"Genuine credential")')])),
    ("LANG-label-untranslated", "A", "ts", ("../pages/Verify.tsx", "verify-lang-check", [('t("Người xuất trình", "Presenter")', '"Người xuất trình"')])),
    # 24/12/2026: nhap Excel. Ca bat: xlsx-import-check.
    ("XLS-numeric-id-ok", "A", "ts", ("csvImport.ts", "xlsx-import-check", [('colField[c] === "studentId"', 'colField[c] === "holderDid"')])),
    ("XLS-error-cell-ok", "A", "ts", ("csvImport.ts", "xlsx-import-check", [("for (const e of rec.errors ?? [])", "for (const e of [] as { col: number; text: string }[])")])),
    ("XLS-no-inflate-cap", "A", "ts", ("xlsx.ts", "xlsx-import-check", [("if (left < 0) {", "if (left < -Infinity) {")])),
    ("XLS-doctype-ok", "A", "ts", ("xlsx.ts", "xlsx-import-check", [("if (/<!DOCTYPE/i.test(text))", "if (/<!DOCTYPE-/i.test(text))")])),
    ("XLS-date-off-by-one", "A", "ts", ("xlsx.ts", "xlsx-import-check", [("n < 60 ? 1 : 0", "1")])),
    ("XLS-1904-ignored", "A", "ts", ("xlsx.ts", "xlsx-import-check", [("(date1904 ? 1462 :", "(date1904 ? 0 :")])),
    ("XLS-hidden-sheet", "A", "ts", ("xlsx.ts", "xlsx-import-check", [('if (s.state === "hidden" ||', 'if (s.state === "an" ||')])),
    ("XLS-macro-ok", "A", "ts", ("xlsx.ts", "xlsx-import-check", [('entries.has("xl/vbaproject.bin")', 'entries.has("xl/vba")')])),
    # 24/12/2026: A1 phat hien lo la. Dich vu: tests/api/chain-watch.mjs (tu bat dich vu); giao dien: foreign-batches-check.
    ("WATCH-no-grace", "A", "go", ("watch-Go", "backend-go/internal/services/chainalert.go", "first_seen <= now() - make_interval(secs => $2)", "$2::float8 >= 0", ["tests/api/chain-watch.mjs"])),
    ("WATCH-issuer-filter-off", "A", "go", ("watch-Go", "backend-go/internal/services/chainalert.go", "($3::text = '' OR issuer_address = $3::text)", "($3::text = '' OR true)", ["tests/api/chain-watch.mjs"])),
    ("WATCH-no-tail-gap", "A", "go", ("watch-Go", "backend-go/internal/handlers/chainwatch.go", "if covered < next {", "if false && covered < next {", ["tests/api/chain-watch.mjs"])),
    ("WATCH-failed-scan-is-ok", "A", "go", ("watch-Go", "backend-go/internal/handlers/chainwatch.go", "a.Store.TouchChainWatch(wctx, contract, false)", "a.Store.TouchChainWatch(wctx, contract, true)", ["tests/api/chain-watch.mjs"])),
    ("WATCH-no-batch-count-gate", "A", "go", ("watch-Go", "backend-go/internal/handlers/chainwatch.go", "if watch != nil && watch.BatchCount == ov.BatchCount && !hasOpen {", "if false && watch != nil && watch.BatchCount == ov.BatchCount && !hasOpen {", ["tests/api/chain-watch.mjs"])),
    ("WATCH-ui-empty-vault-flags", "A", "ts", ("foreignBatches.ts", "foreign-batches-check", [("if (!records.length) return [];\n  const first = Math.min(", "const first = !records.length ? 0 : Math.min(")])),
    # 24/12/2026 (TASK 150.13): tran chong spam. spam-Go = tests/api/spam-limits.mjs (tu bat dich vu); unit-Go = go test.
    ('SPAM-pin-other-did', "A", "go", ('spam-Go', 'backend-go/internal/handlers/handlers.go', 'id != e.DID {', 'id == "" {', ['tests/api/spam-limits.mjs'])),
    ('SPAM-pin-any-signer', "A", "go", ('spam-Go', 'backend-go/internal/handlers/handlers.go', 'isDelegationCredential(body.JSON) && !signedByKey(body.JSON, e.PublicKeyHex)', 'false && !signedByKey(body.JSON, e.PublicKeyHex)', ['tests/api/spam-limits.mjs'])),
    ('SPAM-pin-no-dedup', "A", "go", ('spam-Go', 'backend-go/internal/handlers/handlers.go', 'if res := a.IPFS.Pinned(r.Context(), body.JSON); res != nil {', 'if res := a.IPFS.Pinned(r.Context(), body.JSON); res != nil && false {', ['tests/api/spam-limits.mjs'])),
    ('SPAM-pin-no-release', "A", "go", ('spam-Go', 'backend-go/internal/handlers/handlers.go', 'a.pinQuota.release(e.Address)', '_ = e.Address', ['tests/api/spam-limits.mjs'])),
    ('SPAM-pin-no-quota', "A", "go", ('unit-Go', 'backend-go/internal/handlers/limits.go', 'if perKey > 0 && q.used[key] >= perKey {', 'if false && perKey > 0 && q.used[key] >= perKey {', ['backend-go/internal/handlers/spam_limits_test.go'])),
    ('SPAM-ipfs-cache-uncapped', "A", "go", ('unit-Go', 'backend-go/internal/services/ipfscache.go', 'for c.bytes > c.maxBytes || c.order.Len() > c.maxEntries {', 'for false && (c.bytes > c.maxBytes || c.order.Len() > c.maxEntries) {', ['backend-go/internal/services/spam_limits_test.go'])),
    ('SPAM-ipfs-cache-private', "A", "go", ('spam-Go', 'backend-go/internal/handlers/handlers.go', 'return ok && (isPublicPinned(m) || isDelegationCredential(m))', '_ = m\n\t\t\treturn ok || !ok', ['tests/api/spam-limits.mjs'])),
    ('SPAM-ipfs-no-coalesce', "A", "go", ('unit-Go', 'backend-go/internal/services/ipfscache.go', 's.flights[cid] = f\n', '_ = f\n', ['backend-go/internal/services/spam_limits_test.go'])),
    ('SPAM-ipfs-scrub-off', "A", "go", ('unit-Go', 'backend-go/internal/services/ipfs.go', 'msg = strings.ReplaceAll(msg, v, "[ẩn]")', '_ = v', ['backend-go/internal/services/spam_limits_test.go'])),
    ('SPAM-no-ipv6-64', "A", "go", ('unit-Go', 'backend-go/internal/middleware/middleware.go', 'p, err := a.Prefix(64)', 'p, err := a.Prefix(128)', ['backend-go/internal/middleware/spam_limits_test.go'])),
    ('SPAM-xff-first', "A", "go", ('unit-Go', 'backend-go/internal/middleware/middleware.go', 'return max(n-hops, 0)', 'return 0', ['backend-go/internal/middleware/spam_limits_test.go'])),
    ('SPAM-public-gate-off', "A", "go", ('unit-Go', 'backend-go/internal/handlers/limits.go', 'if g.slots != nil {\n', 'if false && g.slots != nil {\n', ['backend-go/internal/handlers/spam_limits_test.go'])),
    ('SPAM-no-retry-after', "A", "go", ('unit-Go', 'backend-go/internal/httpx/httpx.go', 'w.Header().Set("Retry-After", strconv.Itoa(he.RetryAfter))', '_ = strconv.Itoa(he.RetryAfter)', ['backend-go/internal/httpx/safepath_test.go'])),
    ('SPAM-log-token', "A", "go", ('unit-Go', 'backend-go/internal/httpx/httpx.go', 'parts[i] = parts[i][:6] + "…"', 'parts[i] = parts[i] + ""', ['backend-go/internal/httpx/safepath_test.go'])),
    ('SPAM-share-no-cap', "A", "go", ('spam-Go', 'backend-go/internal/handlers/credential.go', 'if n >= lim.ShareMaxActivePerWallet {', 'if false && n >= lim.ShareMaxActivePerWallet {', ['tests/api/spam-limits.mjs'])),
    ('SPAM-share-no-field-len', "A", "go", ('spam-Go', 'backend-go/internal/handlers/credential.go', 'if f.value != nil && len(*f.value) > maxStoredField {', 'if false && f.value != nil && len(*f.value) > maxStoredField {', ['tests/api/spam-limits.mjs'])),
    ('SPAM-challenge-key-no-ip', "A", "go", ('spam-Go', 'backend-go/internal/handlers/auth.go', 'rl.AllowKey(a.ipKey(r)+"|"+address)', 'rl.AllowKey(address)', ['tests/api/spam-limits.mjs'])),
    ('SPAM-box-key-no-ip', "A", "go", ('spam-Go', 'backend-go/internal/handlers/limits.go', 'return a.ipKey(r) + "|" + kind + id', 'return kind + id', ['tests/api/spam-limits.mjs'])),
    ('SPAM-wallet-limit-off', "A", "go", ('unit-Go', 'backend-go/internal/middleware/middleware.go', 'if a := TokenWallet(r, secret); a != "" && !rl.allow(a) {', 'if a := TokenWallet(r, secret); a != "" && !rl.allow(a) && false {', ['backend-go/internal/middleware/spam_limits_test.go'])),
    ('SPAM-root-cache-stale', "A", "go", ('unit-Go', 'backend-go/internal/handlers/roster.go', 'a.rootView.invalidate()', '_ = 0', ['backend-go/internal/handlers/spam_limits_test.go'])),
    ('SPAM-status-stale-forever', "A", "go", ('unit-Go', 'backend-go/internal/handlers/status.go', 'time.Since(at) < chain.StaleListMax', 'time.Since(at) < chain.StaleListMax*100000', ['backend-go/internal/handlers/stale_status_test.go'])),
    ('SPAM-status-stale-invalidated', "A", "go", ('unit-Go', 'backend-go/internal/handlers/status.go', 'prev != nil && k.stillValid(key)', 'prev != nil && (k.stillValid(key) || true)', ['backend-go/internal/handlers/stale_status_test.go'])),
    ('SPAM-live-stale-forever', "A", "go", ('unit-Go', 'backend-go/internal/chain/cache.go', 'return c.n, time.Since(c.at) < StaleListMax', 'return c.n, time.Since(c.at) >= 0', ['backend-go/internal/chain/stale_live_test.go'])),
    ('SPAM-reissue-status-err-409', "A", "go", ('mock-Go', 'backend-go/internal/handlers/review.go', 'st, err := a.Chain.GetStatus(ctx, old.IssuerAddress, *old.StatusIndex)\n\t\tif err != nil {', 'st, err := a.Chain.GetStatus(ctx, old.IssuerAddress, *old.StatusIndex)\n\t\tif err != nil && false {', ['tests/api/tx-binding.mjs'])),
    ('SPAM-did-unreadable-404', "A", "go", ('spam-Go', 'backend-go/internal/chain/registry.go', 'return nil, httpx.Upstream("%s", msgDIDUnreadable)', 'return nil, nil', ['tests/api/spam-limits.mjs'])),
    ('SPAM-tap-nextseq-stuck', "A", "go", ('unit-Go', 'backend-go/internal/chain/tap.go', 't.nextSeq = seq + 1', 't.nextSeq = seq', ['backend-go/internal/chain/tap_parallel_test.go'])),
    ('SPAM-tap-no-drain', "A", "go", ('unit-Go', 'backend-go/internal/chain/tap.go', 'if stale && inflight > 0 {', 'if false && stale && inflight > 0 {', ['backend-go/internal/chain/tap_parallel_test.go'])),
    ('SPAM-tap-unknown-no-cool', "A", "go", ('unit-Go', 'backend-go/internal/chain/tap.go', 't.coolUntil = time.Unix(int64(expiry), 0).Add(time.Second)\n\t\t\tslog.Warn', '_ = expiry\n\t\t\tslog.Warn', ['backend-go/internal/chain/tap_parallel_test.go'])),
    ('SPAM-tap-hold-ignored', "A", "go", ('unit-Go', 'backend-go/internal/chain/tap.go', 'avail := bal - min(bal, t.held)', 'avail := bal', ['backend-go/internal/chain/tap_parallel_test.go'])),
    ('SPAM-tap-queue-unbounded', "A", "go", ('unit-Go', 'backend-go/internal/chain/tap.go', 'default:\n\t\treturn false\n\t}\n\tselect {\n\tcase t.slots', 'case <-ctx.Done():\n\t\treturn false\n\t}\n\tselect {\n\tcase t.slots', ['backend-go/internal/chain/tap_parallel_test.go'])),
    ("GAS-chain-api-key-header", "A", "go",
     ("unit-Go", "backend-go/internal/chain/client.go", "\t\treq.Header.Set(\"Authorization\", \"Bearer \"+k)\n", "\t\t_ = k\n", _GAS_T)),   # TestChainAPIKeyHeader
    # 150.11: A2 doi chieu hai nut chuoi (chain-sources-check) va B2 xac minh hang loat (bulk-verify-check).
    ("XNODE-no-compare", "A", "ts", ("verify.ts", "chain-sources-check", [("if (stable(a) === stable(b)) return", "if (stable(a) !== \"\") return")])),
    ("XNODE-no-skew-cap", "A", "ts", ("verify.ts", "chain-sources-check", [("Math.abs(ha.timestamp - hb.timestamp) <= MAX_LEDGER_SKEW_S", "Number.isFinite(ha.timestamp + hb.timestamp + MAX_LEDGER_SKEW_S)")])),
    ("XNODE-diverged-loaded", "A", "ts", ("verify.ts", "chain-sources-check", [('if (r?.sources === "diverged") continue;', "")])),
    ("XNODE-single-as-two", "A", "ts", ("verify.ts", "chain-sources-check", [('return one === null ? null : { ...one, sources: "single" };', 'return one === null ? null : { ...one, sources: "two" };')])),
    ("XNODE-secondary-auth", "A", "ts", ("chain.ts", "chain-sources-check", [("await fetch(SECONDARY_URL + path, { ...init, signal });", "await fetch(SECONDARY_URL + path, { ...init, signal, headers: { \"content-type\": \"application/json\", Authorization: `Bearer ${CHAIN.apiKey}` } });")])),
    ("BULK-csv-formula", "A", "ts", ("csvImport.ts", "bulk-verify-check", [("const v = /^\\s*[=+\\-@]|^[\\t\\r]/.test(s) ?", "const v = /(?!)/.test(s) ?")])),
    ("BULK-no-cap", "A", "ts", ("bulkVerify.ts", "bulk-verify-check", [("over: links.length > BULK_MAX };", "over: false };")])),
    ("BULK-unknown-passed", "A", "ts", ("bulkVerify.ts", "bulk-verify-check", [('s.state === "unknown" ? "unchecked" : "failed"', 's.state === "unknown" ? "passed" : "failed"')])),
    ("BULK-api-retry-on", "A", "ts", ("../components/BulkVerify.tsx", "bulk-verify-check", [("`/verify/share/${encodeURIComponent(token)}`, { retry: false }),", "`/verify/share/${encodeURIComponent(token)}`),")])),
    ("API-retry-no-cap", "A", "ts", ("api.ts", "unit/api-retry.test", [("e.retryAfter > MAX_WAIT_S", "false")])),
    ("API-retry-any-post", "A", "ts", ("api.ts", "unit/api-retry.test", [('method === "POST" && RETRY_POSTS.includes(path)', 'method === "POST"')])),
]


# 24/12/2026: B1 (nguong GPA) va C2 buoc 1 (bang chung GPA >= t), canh bao GPA khi nhap tep. Ca bat: gpa-range-check, gpa-answer-check, gpa-import-check.
# sendsFlatGpa (canh bao lo diem cua van bang phang): ca "bang diem ... khong" trong gpa-answer-check.
NEW += [
    ('GPA-flat-warn-selective', "A", "ts", ('requestMatch.ts', 'gpa-answer-check', [('!isSelective(vc) && hasField(vc, "vnu:gpa");', 'hasField(vc, "vnu:gpa");')])),
    ('GPA-flat-warn-never', "A", "ts", ('requestMatch.ts', 'gpa-answer-check', [('!isSelective(vc) && hasField(vc, "vnu:gpa");', 'false;')])),
]
# KHONG co muc "bo kiem vo huong < L" trong gpaProof.scalar(): tuong duong, vi noble multiply tu tu choi vo huong >= bac nhom (da thu).
NEW += [
    ('GPA-prove-gte-strict', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('if (g < t) throw', 'if (g <= t) throw')])),
    ('GPA-claim-gte-strict', "A", "ts", ('catalog.ts', 'gpa-range-check', [('[gpaClaimName(m), g >= m]', '[gpaClaimName(m), g > m]')])),
    ('GPA-claim-covers-strict', "A", "ts", ('requestMatch.ts', 'gpa-answer-check', [('claim === true && mark >= t', 'claim === true && mark > t')])),
    ('GPA-value-gte-strict', "A", "ts", ('requestMatch.ts', 'gpa-answer-check', [('return g >= t ? met : below;', 'return g > t ? met : below;')])),
    ('GPA-way-gte-strict', "A", "ts", ('requestMatch.ts', 'gpa-answer-check', [('open.g >= t ? "proof"', 'open.g > t ? "proof"')])),
    ('GPA-answer-gte-strict', "A", "ts", ('vpAnswer.ts', 'gpa-answer-check', [('open.g >= t)', 'open.g > t)')])),
    ('GPA-drop-false-claims', "A", "ts", ('catalog.ts', 'gpa-range-check', [('Object.fromEntries(GPA_MARKS.map((m) => [gpaClaimName(m), g >= m]))', 'Object.fromEntries(GPA_MARKS.filter((m) => g >= m).map((m) => [gpaClaimName(m), true]))')])),
    ('GPA-fs-no-C', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('H.toBytes(), C.toBytes(), ', 'H.toBytes(), ')])),
    ('GPA-fs-no-t', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('utf8ToBytes(String(t)),', '')])),
    ('GPA-fs-no-contentHash', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('...[ctx.contentHash, ctx.vcId, ctx.aud, ctx.nonce].map', '...[ctx.vcId, ctx.aud, ctx.nonce].map')])),
    ('GPA-fs-no-vcId', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('...[ctx.contentHash, ctx.vcId, ctx.aud, ctx.nonce].map', '...[ctx.contentHash, ctx.aud, ctx.nonce].map')])),
    ('GPA-fs-no-aud', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('...[ctx.contentHash, ctx.vcId, ctx.aud, ctx.nonce].map', '...[ctx.contentHash, ctx.vcId, ctx.nonce].map')])),
    ('GPA-fs-no-nonce', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('...[ctx.contentHash, ctx.vcId, ctx.aud, ctx.nonce].map', '...[ctx.contentHash, ctx.vcId, ctx.aud].map')])),
    ('GPA-fs-no-Ci', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('...points.map((P) => P.toBytes()),', '...points.filter((_, i) => i >= BITS).map((P) => P.toBytes()),')])),
    ('GPA-fs-no-A0', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('...points.map((P) => P.toBytes()),', '...points.filter((_, i) => i < BITS || i >= 2 * BITS).map((P) => P.toBytes()),')])),
    ('GPA-fs-no-A1', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('...points.map((P) => P.toBytes()),', '...points.filter((_, i) => i < 2 * BITS).map((P) => P.toBytes()),')])),
    ('GPA-no-sum-check', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('return sum.equals(C.subtract(mul(G, BigInt(t))));', 'return true;')])),
    ('GPA-no-or-branch0', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('if (!mul(H, b.z0).equals(b.a0.add(mul(b.c, b.e0)))) return false;', '')])),
    ('GPA-no-or-branch1', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('if (!mul(H, b.z1).equals(b.a1.add(mul(b.c.subtract(G), e1)))) return false;', '')])),
    ('GPA-extra-field-ok', "A", "ts", ('gpaProof.ts', 'gpa-range-check', [('isObj(x) && Object.keys(x).length === keys.length && keys.every', 'isObj(x) && keys.every')])),
    ('GPA-vp-keeps-openings', "A", "ts", ('verify.ts', 'gpa-answer-check', [('verifiableCredential: items.map((x) => stripOpenings(x.plain)),', 'verifiableCredential: items.map((x) => x.plain),')])),
    ('GPA-verify-openings-ok', "A", "ts", ('verify.ts', 'gpa-answer-check', [('const sd = Object.hasOwn(vc, OPENINGS_KEY)', 'const sd = false')])),
    ('GPA-t-from-proof', "A", "ts", ('verify.ts', 'gpa-answer-check', [('x.vcId === vcId && isObj(x.proof) && x.proof.t === t);', 'x.vcId === vcId && isObj(x.proof));'), ('{ commit, t, ctx: { contentHash', '{ commit, t: mine[0]!.proof.t, ctx: { contentHash')])),
    ('GPA-duplicate-proof-ok', "A", "ts", ('verify.ts', 'gpa-answer-check', [('const ok = mine.length === 1 && verifyGpaAtLeast', 'const ok = verifyGpaAtLeast')])),
    ('GPA-nothing-is-met', "A", "ts", ('requestMatch.ts', 'gpa-answer-check', [('return { ok: false, why: `không xác định được GPA: ${couldHide', 'return { ok: true, why: `không xác định được GPA: ${couldHide')])),
    ('GPA-bad-proof-ignored', "A", "ts", ('requestMatch.ts', 'gpa-answer-check', [('if (own.some((p) => !p.ok)) return { ok: false, why: "bằng chứng GPA kèm theo không hợp lệ" };', '')])),
    ('GPA-import-no-warning', "A", "ts", ('csvImport.ts', 'gpa-import-check', [('gpaTo100(r.form.gpa) === null).map', 'false).map')])),
    ('GPA-xlsx-no-round', "A", "ts", ('xlsx.ts', 'gpa-import-check', [('s = String(Math.abs(n - r) < 1e-6 ? r : n);', 's = String(n);')])),
    ('GPA-xlsx-round-all', "A", "ts", ('xlsx.ts', 'gpa-import-check', [('s = String(Math.abs(n - r) < 1e-6 ? r : n);', 's = String(r);')])),
]


# 24/12/2026 (TASK 150.16): trang giam sat. Ca bat: Go metrics_test.go (middleware, handlers), frontend/tests/metrics-check.ts.
_MON_T = ["backend-go/internal/middleware/metrics_test.go", "backend-go/internal/handlers/metrics_test.go", "tests/api/metrics.mjs"]
NEW += [
    ('MON-429-as-4xx', "A", "go", ("unit-Go", "backend-go/internal/middleware/metrics.go",
     "\tcase status == http.StatusTooManyRequests:\n\t\tone.Limited = 1\n", "", _MON_T)),      # TestMetricsStatusClasses, TestMetrics429FromBothLimiters
    ('MON-p95-average', "A", "go", ("unit-Go", "backend-go/internal/handlers/metrics.go",
     "P95Ms:        services.Percentile(all.Hist, 0.95),",
     "P95Ms: func() *int64 { var s, n int64; for _, p := range points { if p.P95Ms != nil { s += *p.P95Ms; n++ } }; if n == 0 { return nil }; v := s / n; return &v }(),", _MON_T)),   # TestMetricsSummarizeMergesHistogram
    ('MON-route-no-staff', "A", "go", ("unit-Go", "backend-go/internal/handlers/router.go",
     "noStore(staff(a.AdminMetrics))", "noStore(httpx.Handler(a.AdminMetrics))", _MON_T)),         # TestMetricsRouteStaffOnly
    ('MON-upsert-overwrite', "A", "go", ("unit-Go", "backend-go/internal/services/metrics.go",
     "requests       = m.requests + EXCLUDED.requests,", "requests       = EXCLUDED.requests,", _MON_T)),   # TestMetricsSaveUpsertAtomicRetry
    ('MON-gap-bridged', "A", "ts", ('metrics.ts', 'metrics-check', [('else if (run.length) { out.push(run); run = []; }', '')])),   # "chia doan tai null"
]

class Item:
    def __init__(self, id, bo, nhom, src, tests, subs):
        self.id, self.bo, self.nhom, self.src, self.tests, self.subs = id, bo, nhom, src, tests, subs
        self.run = None          # run(ctx) -> (ket qua, ca bat [str], chi tiet)

    def selected_by(self, files):
        for f in files:
            if f == self.src:
                return True
            for t in self.tests:
                if f == t or (t.endswith("/") and f.startswith(t)):
                    return True
        return False


def rel(p):
    return os.path.relpath(os.path.normpath(p), ROOT)


def _lazy():
    """Nap cac may chay cu (engine/) khi can. Chi nap luc dung (backend/ui kiem tra bien moi truong khi nap)."""
    import contracts, backend, frontend, ui  # noqa: E402
    return contracts, backend, frontend, ui


def build_items():
    contracts, backend, frontend, ui = _lazy()
    nhom_of = {bo: {i: n for n in ("A", "C") for i in REG[bo][n].split()} for bo in REG}
    items, seen = [], set()

    def add(it):
        assert it.id not in seen, f"trung id {it.id}"
        seen.add(it.id)
        items.append(it)

    api_tests = {"mock": "tx-binding.mjs", "signed": "status-signed.mjs", "rotate": "key-rotation.mjs", "pin": "pinata-check.mjs"}
    for m in contracts.MUTATIONS:
        mid, path, old, new, flt = m
        if mid not in nhom_of["move"]:
            continue
        tests = [f"contracts-v2/tests/{flt}.move"] if flt and os.path.exists(os.path.join(ROOT, f"contracts-v2/tests/{flt}.move")) else ["contracts-v2/tests/"]
        it = Item(mid, "move", nhom_of["move"][mid], "contracts-v2/" + path, tests, [(old, new)])
        it.run = (lambda ctx, m=m: _move(contracts, m, ctx))
        add(it)
    for m in backend.MUTATIONS:
        mid, kind, path, old, new = m
        if mid not in nhom_of["go"]:
            continue
        tests = []
        for k in kind.split("+"):
            g = k.split("-")[0]
            s = backend.SCRIPTS.get(g) or api_tests.get(g)
            if s:
                tests.append("tests/api/" + s)
        it = Item(mid, "go", nhom_of["go"][mid], path, tests, [(old, new)])
        it.run = (lambda ctx, m=m: backend.run_item(*m))
        add(it)
    for (i, n, k, p) in NEW:
        if k == "go":
            it = Item(i, "go", n, p[1], list(p[4]), [(p[2], p[3])])
            it.run = (lambda ctx, a=(i, p[0], p[1], p[2], p[3]): backend.run_item(*a))
            it.kind_go = p[0]
            add(it)
    ts_defs = [(m[0], m[1], m[2], m[3]) for m in frontend.M if m[0] in nhom_of["ts"]]
    for (i, n, k, p) in NEW:
        if k == "ts":
            nhom_of["ts"][i] = n
            ts_defs.append((i, p[0], p[1], p[2]))
    for (mid, f, test, subs) in ts_defs:
        it = Item(mid, "ts", nhom_of["ts"][mid], rel(os.path.join(frontend.LIB, f)), [f"frontend/tests/{test}.ts"], subs)
        it.suite = test
        it.run = (lambda ctx, a=(mid, f, test, subs): frontend.run_item(*a))
        add(it)
    for name, m in ui.MUT.items():
        if name not in nhom_of["ui"]:
            continue
        it = Item(name, "ui", nhom_of["ui"][name], m["file"], ["tests/e2e-ui/"], [(m["old"], m["new"])])
        it.run = (lambda ctx, n=name: _ui(ui, n))
        add(it)
    thieu = [(bo, i) for bo in REG for n in ("A", "C") for i in REG[bo][n].split() if i not in seen]
    assert not thieu, f"id trong REG khong co o engine/ hoac NEW: {thieu}"
    order = {k: n for n, k in enumerate(KINDS)}
    items.sort(key=lambda it: order[it.bo])   # on dinh: giu thu tu trong bang
    return items


def _move(contracts, m, ctx):
    v, d = contracts.run_one(*m, ctx["base"])
    return v, ([d] if v == "BI-BAT" else []), d


def _ui(ui, name):
    r = ui.run(name)
    if r is None:
        return "KHONG-AP-DUNG", [], "neo lech"
    return ("BI-BAT" if r else "SONG-SOT"), list(getattr(ui.run, "last", [])), ""


# --- chon muc -------------------------------------------------------------------------------------------------------------------
def norm_files(tokens):
    out = []
    for t in tokens:
        for f in re.split(r"[\s]+", t.strip()):
            if not f:
                continue
            f = f[2:] if f.startswith("./") else f
            if f.startswith("vnu-trust/"):
                f = f[len("vnu-trust/"):]
            out.append(f)
    return out


def parse(argv):
    o = dict(all=False, files=None, kind=None, list=False, json=False, ids=[], kiem_mau=False, mau_json=False, shard=None)
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--all": o["all"] = True
        elif a == "--list": o["list"] = True
        elif a == "--json": o["json"] = True
        elif a == "--kiem-mau": o["kiem_mau"] = True
        elif a == "--mau-json": o["mau_json"] = True
        elif a == "--kind":
            i += 1
            if i >= len(argv) or argv[i] not in KINDS:
                sys.exit(f"--kind can mot trong: {'|'.join(KINDS)}")
            o["kind"] = argv[i]
        elif a == "--shard":            # i/n: chi manh thu i trong n manh (CI chay song song); xem select()
            i += 1
            m = re.fullmatch(r"([1-9]\d?)/([1-9]\d?)", argv[i] if i < len(argv) else "")
            if not m or int(m[1]) > int(m[2]):
                sys.exit("--shard can dang i/n voi 1 <= i <= n")
            o["shard"] = (int(m[1]), int(m[2]))
        elif a == "--files":
            toks = []
            while i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                i += 1
                toks.append(argv[i])
            o["files"] = norm_files(toks)
        elif a.startswith("--"):
            sys.exit(f"tuy chon la: {a}")
        else:
            o["ids"].append(a)
        i += 1
    return o


def select(items, o):
    sel = items
    if o["ids"]:
        unknown = [x for x in o["ids"] if not any(it.id == x for it in items)]
        if unknown:
            sys.exit(f"KHONG CO muc: {', '.join(unknown)}")
        sel = [it for it in sel if it.id in o["ids"]]
    elif o["files"] is not None:
        # May chay doi (core.py, _guard.py, engine/*.py) => moi muc co the khac: chon het. Biên bản .md, ipfs_isolation.py thi khong.
        may = any(f.startswith("tests/mutation/") and f.endswith(".py") and not f.endswith("ipfs_isolation.py") for f in o["files"])
        sel = sel if may else [it for it in sel if it.selected_by(o["files"])]
    elif not o["all"]:
        sys.exit("can --all, --files <tep...> hoac id muc (xem --list)")
    if o["kind"]:
        sel = [it for it in sel if it.bo == o["kind"]]
    if o["shard"]:
        # Xoay vong theo thu tu muc: cac muc canh nhau cung bo test nen ton thoi gian gan bang nhau, chia the nay cac manh deu nhau.
        i, n = o["shard"]
        sel = sel[i - 1::n]
    return sel


# --- chay -----------------------------------------------------------------------------------------------------------------------
BROKEN = {"KHONG-AP-DUNG", "KHONG-BIEN-DICH", "KHONG-KHOI-DONG", "LOI-CHAY", "LOI-KHOI-PHUC", "VO", "MOC-DO"}


def baseline(bo, its, ctx):
    """Luot moc tren ma goc cho bo `bo`, chi cac bo test ma `its` can. Tra ve (xanh?, dong giai thich)."""
    contracts, backend, frontend, ui = _lazy()
    print(f"== Luot moc {bo} ({len(its)} muc) ==", flush=True)
    if bo == "move":
        return contracts.baseline(ctx["base"])
    if bo == "go":
        ids = {i.id for i in its}
        return backend.baseline([m[1] for m in backend.MUTATIONS if m[0] in ids] + [i.kind_go for i in its if hasattr(i, "kind_go")])
    if bo == "ts":
        for t in sorted({i.suite for i in its}):
            ok, why = frontend.baseline_suite(t)
            print(f"  {t}: {'XANH' if ok else 'DO'}", flush=True)
            if not ok:
                return False, f"{t}: {why}"
        return True, ""
    try:
        ui.baseline([i.id for i in its])
        return True, ""
    except SystemExit as e:
        return False, f"ui.baseline exit {e.code} (log .run/agent/90-6-mut-baseline.log)"


def run_all(sel):
    rows = []
    started_pg = False
    base = tempfile.mkdtemp(prefix="vnu-mut-core-", dir=os.environ.get("MUT_TMP"))
    ctx = {"base": base}
    contracts, backend, frontend, ui = _lazy()
    try:
        for bo in KINDS:
            its = [i for i in sel if i.bo == bo]
            if not its:
                continue
            # Luot moc ma NEM NGOAI LE / thoat bang SystemExit cung la "moc hong" (exit 2), khong duoc roi ra Python exit 1 ("co muc song")
            # hay 0: ket qua dot bien tren mot ma goc khong xac nhan duoc la vo nghia (L7).
            try:
                if bo == "go":
                    started_pg = backend.ensure_db()
                ok, why = baseline(bo, its, ctx)
            except SystemExit as e:
                ok, why = False, f"luot moc {bo} thoat som (exit {e.code})"
            except Exception as e:  # noqa: BLE001
                traceback.print_exc()
                ok, why = False, f"luot moc {bo} nem ngoai le {type(e).__name__}: {e}"
            if not ok:
                print(f"Moc {bo} DO: {why}\nDung lai: ket qua dot bien {bo} se vo nghia.", flush=True)
                rows += [(i, "MOC-DO", [], 0.0, why) for i in its]
                continue
            for n, it in enumerate(its, 1):
                t0 = time.time()
                try:
                    v, ca, det = it.run(ctx)
                except SystemExit:
                    raise
                except Exception as e:  # noqa: BLE001
                    traceback.print_exc()
                    v, ca, det = "VO", [], f"ngoai le {type(e).__name__}: {e}"
                dt = time.time() - t0
                rows.append((it, v, ca, dt, det))
                print(f"[{bo} {n}/{len(its)}] {it.id:42} {v:14} {dt:5.0f}s  {(ca[0] if ca else det)[:110]}", flush=True)
    finally:
        shutil.rmtree(base, ignore_errors=True)
        if "go" in {i.bo for i in sel}:
            try:
                backend.psql(f"DROP DATABASE IF EXISTS {backend.DB} WITH (FORCE)")
            except Exception:  # noqa: BLE001
                pass
            if started_pg:
                import subprocess
                subprocess.run(["docker", "compose", "stop"], cwd=ROOT, capture_output=True)
                print("da tat lai Postgres", flush=True)
    return rows


def table(rows):
    print("\n| id | loai | nhom | ket qua | ca bat | giay |\n|---|---|---|---|---|---|")
    for it, v, ca, dt, det in rows:
        c = (ca[0] if ca else det).replace("|", "/").replace("\n", " ")[:90]
        print(f"| {it.id} | {it.bo} | {it.nhom} | {v} | {c} | {dt:.0f} |")
    tot = {k: sum(1 for r in rows if r[0].bo == k) for k in KINDS}
    bat = sum(1 for r in rows if r[1] == "BI-BAT")
    print(f"\n{bat}/{len(rows)} muc bi bat (" + ", ".join(f"{k} {n}" for k, n in tot.items() if n) + f"), tong {sum(r[3] for r in rows) / 60:.1f} phut")


def main():
    argv = sys.argv[1:]
    if "--recover-only" in argv or not any(a in ("--list", "--kiem-mau", "--mau-json") for a in argv):
        _guard.startup()            # --recover-only thoat o day; chay that thi quet danh dau sot + cai tin hieu
    o = parse([a for a in argv if a != "--recover-only"])
    items = build_items()
    if o["kiem_mau"]:
        return _guard.kiem_mau("core", [(i.id, os.path.join(ROOT, i.src), i.subs) for i in items])
    if o["mau_json"]:
        print(json.dumps([(i.id, i.src, i.subs) for i in items]))
        return 0
    sel = select(items, o)
    if o["list"]:
        if o["json"]:
            print(json.dumps([dict(id=i.id, kind=i.bo, nhom=i.nhom, src=i.src, tests=i.tests) for i in sel], ensure_ascii=False))
        else:
            for i in sel:
                print(f"{i.id}\t{i.bo}\t{i.nhom}\t{i.src}")
            print(f"{len(sel)} muc ({', '.join(f'{k} {sum(1 for i in sel if i.bo == k)}' for k in KINDS)})", file=sys.stderr)
        return 0
    if not sel:
        print("không có mục nào")
        return 0
    sys.stdout.reconfigure(line_buffering=True)
    t0 = time.time()
    rows = run_all(sel)
    table(rows)
    print(f"thoi gian: {(time.time() - t0) / 60:.1f} phut")
    if any(r[1] in BROKEN for r in rows):
        return 2
    return 1 if any(r[1] != "BI-BAT" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
