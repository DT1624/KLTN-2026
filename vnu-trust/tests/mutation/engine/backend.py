#!/usr/bin/env python3
"""Go tung rao chan MOI o backend Go roi doi phai co test chuyen do (rang buoc #5,
bai hoc #15/#29). Chay TUAN TU — may 3 GB RAM (bai hoc #34).

    GOFLAGS=-mod=mod GOPATH=... python3 tests/mutation/backend.py          # tat ca
    python3 tests/mutation/backend.py G-batch-event G-self-recheck           # mot vai

Moi dot bien:
  1. ghi sha256 tep;  2. sua tep;  3. dung backend can thiet tren CSDL rieng
  (vnu_trust_mut);  4. chay bo test;  5. khoi phuc;  6. doi chieu sha256 = ban dau.
Truoc het chay MOT LUOT MOC chua sua: moc phai xanh thi "do" moi co nghia.

Loai test (bo test o tests/api/):
  mock-Go     : backend nghiem ngat + fullnode GIA (tx-binding.mjs).
  signed-Go   : nhu mock-Go nhung chay status-signed.mjs (ban ky cua danh sach trang thai).
  rotate-Go   : nhu mock-Go nhung chay key-rotation.mjs (dang nhap, ghi danh, phien sau khi doi khoa).
  unit-Go     : go test ./... cua backend-go.
  contract-Go : backend offline + contract.mjs (ma trang thai, thong diep tung tuyen). Truoc 05/12/2026 la
                "parity" (doi chieu voi backend TS); backend TS da go, cac dot bien do chuyen sang contract.mjs.
  flow/sec/tamper/ttl/inbox/gd5-Go, pin-Go : cac bo cung ten tren backend offline (pin: Pinata gia).
"""
import os as _o, sys as _s; _s.path.insert(0, _o.path.dirname(_o.path.dirname(_o.path.abspath(__file__))))  # _guard.py nam o tests/mutation/
import hashlib, os, re, signal, subprocess, sys, time, urllib.request
import _guard

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
DB = os.environ.get("MUT_DB", "vnu_trust_mut")   # song-song.py: moi manh mot CSDL rieng (vnu_trust_mut_s<i>)
PO = int(os.environ.get("MUT_PORT_OFFSET", "0"))  # song-song.py: moi manh dich cong +100*(i+1); mac dinh 0 = cong cu
assert re.fullmatch(r"vnu_trust_mut[a-z0-9_]*", DB), f"MUT_DB sai: {DB!r}"
GO_REVIEW = "backend-go/internal/handlers/review.go"
GO_CLIENT = "backend-go/internal/chain/client.go"

# (id, loai test, tep, nguyen van, thay bang)
MUTATIONS = [
    # Goi v2 (25/11/2026): cac muc nham ma v1 (VCBatchProcessedEvent, VCReplacedEvent, on_chain_vc_id, noi lien
    # ket /replacement) da duoc thay bang muc tuong duong v2 (StatusChangedEvent theo chi so, VCReissuedEvent,
    # get_status_list, get_status cua chi so cu); muc "link-recheck" bo vi tuyen /replacement khong con.
    ("G-u64s-arg", "mock-Go", GO_CLIENT,
     '\t\treturn strings.Join(got, ",") == want.Val', "\t\treturn true"),
    ("G-self-recheck", "mock-Go", GO_REVIEW,
     "\t\tif d == nil || d.Status != body.Status {", "\t\tif false {"),
    # Offline: sua MOT phia, phia kia giu dung -> doi chieu phai LECH.
    # Da GO (59.3): TS-reissue-holder, G-reissue-holder (rao "doi holder chi khi DID cu khong con hoat dong" trong
    # reissueVc) va TS-m1-holder-did (M-1: DID nguoi nhan khop vi) -- ca ba doan ma da bi xoa o GD4 (D2/D4, may chu khong
    # con biet nguoi nhan), nguyen van khong con xuat hien => khong con doi tuong de dot bien. Rao thay the nam o
    # phong bi (GD4-* ben duoi) va buoc 5b (GD4-5b-*).
    # Buoc 6 thanh CANH BAO (C2): hoan tac thi full-flow muc 5b phai do.
    ("G-step6-advisory", "flow-Go", "backend-go/internal/handlers/verify.go",
     "if !c.Passed && !c.Advisory {", "if !c.Passed {"),
    # P3: rao phong bi, rao gateway, buoc 7 dung van bang TRONG ban trinh bay.
    # Buoc 7 (v2): moi lop phai co mot kich ban CHI lop do bat duoc (tamper-check.mjs kich ban 6, 7).
    ("G-envelope-issuer", "sec-Go", "backend-go/internal/handlers/envelope.go",
     '\tif issuers != 1 {\n\t\treturn httpx.BadRequest("Phong bì không hợp lệ: issuer không nằm trong danh sách người nhận")\n\t}\n', ""),
    # 137.9: /ipfs/pin khong con nhan blob/phong bi nen security-regression khong con duong toi gateway; share-ttl.mjs (5) chen thang ipfs_objects.
    ("G-gateway-guard", "ttl-Go", "backend-go/internal/handlers/handlers.go",
     "\tif !isPublicPinned(v) {", "\tif false {"),
    ("G-step7-merkle", "tamper-Go", "backend-go/internal/handlers/verify.go",
     "if err != nil || !merkle.VerifyProof(leaf, vc.MerkleProof, *vc.MerkleRoot) {",
     "if err != nil || (false && !merkle.VerifyProof(leaf, vc.MerkleProof, *vc.MerkleRoot)) {"),
    ("G-step7-root", "mock-Go", "backend-go/internal/handlers/verify.go",
     "intact[i] = rec != nil && rec.Issuer == vc.IssuerAddress && rec.VCType == vc.VCType",
     "intact[i] = true || (rec != nil && rec.Issuer == vc.IssuerAddress && rec.VCType == vc.VCType)"),
    # Vong 44 (ban sua ra soat v2): moi rao M-1 / M-3 / L-1 phai co ca tx-binding chuyen do khi go rao.
    # Vong 51: P-1 (loi fullnode o phep kiem quyen -> 502, khong 403 nham, khong dem loi; buoc 6 bao khong doc duoc)
    # va P-2 (thu hoi ca lo: V2 hoi lai chuoi; batch.revoked null khi khong doc duoc, khong noi doi la false).
    # Vong 52 (P-3): chiu duoc 429/503 cua fullnode cong khai. Khong co muc "thu lai ca ghi" vi backend khong gui
    # POST /transactions (giao dich do trinh duyet gui) nen khong co duong ghi nao qua rpc de test dung toi.
    ("G-p3-no-retry", "mock-Go", GO_CLIENT,
     "\tmaxAttempts = 3\n", "\tmaxAttempts = 1\n"),
    ("G-p3-sem-cap", "mock-Go", GO_CLIENT,
     "maxConcurrentRPC = 4", "maxConcurrentRPC = 64"),
    # GD3 (DESIGN_HOLDER_CUSTODY C4/C5): kho chia se co han. share-ttl.mjs phai do khi go tung rao.
    ("G-share-revoke-delete", "ttl-Go", "backend-go/internal/services/presentation.go",
     '\tif _, err := tx.Exec(ctx, `DELETE FROM share_blobs WHERE token = $1`, token); err != nil {\n\t\treturn "", err\n\t}\n', ""),
    # 12/12/2026: yeu cau xac minh (hop tra loi mu). vp-request.mjs / vprequest_test.go phai do khi go tung rao.
    ("VPR-once", "vpr-Go", "backend-go/internal/services/vprequest.go", "WHERE id = $1 AND blob IS NULL AND expires_at > now()`", "WHERE id = $1 AND expires_at > now()`"),
    ("VPR-read-keeps-row", "vpr-Go", "backend-go/internal/services/vprequest.go",
     "`DELETE FROM vp_requests WHERE id = $1 AND read_hash = $2 AND blob IS NOT NULL AND expires_at > $3\n\t\t RETURNING blob`",
     "`SELECT blob FROM vp_requests WHERE id = $1 AND read_hash = $2 AND blob IS NOT NULL AND expires_at > $3`"),
    ("VPR-open-cap", "vpr-Go", "backend-go/internal/handlers/vprequest.go", "if n >= maxOpenVPRequests {", "if false && n >= maxOpenVPRequests {"),
    ("SL-serve-before-valid", "unit-Go", "backend-go/internal/handlers/status_signed.go", "&& !now.Before(s.validFrom)", ""),
    ("VPR-create-auth", "vpr-Go", "backend-go/internal/handlers/router.go", "noStore(authed(a.CreateVPRequest))", "noStore(httpx.Handler(a.CreateVPRequest))"),
    # Vong 99: Cache-Control no-store cho tuyen chia se (share-ttl.mjs ca 1, 2c, 3, 4 phai do).
    ("G-share-nostore-get", "ttl-Go", "backend-go/internal/handlers/router.go",
     'mux.Handle("GET /api/verify/share/{token}", noStore(httpx.Handler(a.OpenShare)))',
     'mux.Handle("GET /api/verify/share/{token}", httpx.Handler(a.OpenShare))'),
    # GD4 (59.3): hop thu mu, phong bi theo thu tu Go, 5b khong tu cap, tran 20 VC cua ban trinh bay.
    ("G-gd4-ack-hash", "inbox-Go", "backend-go/internal/handlers/inbox.go",
     "\tif !ackSecretMatches(secret, want) {",
     "\tif !ackSecretMatches(secret, want) && false {"),  # vong 90: ack don dung ackSecretMatches
    ("G-gd4-vp-cap20", "contract-Go", "backend-go/internal/handlers/verify.go",
     " || len(vcList) > 20 {", " {"),
    # GD5 (59.7): E1 gom MOI loi (khong dung o loi dau), E3 chuoi bam audit (prev_hash, khoa tu van, bam detail),
    # E2 doi soat offline -> 409. batch-check-audit.mjs (truoc la gd5.mjs; khoa dot bien van la 'gd5') la bo kiem rieng; "parity" cho phep so TS/Go xen ke.
    ("G-gd5-e3-no-prevcheck", "gd5-Go", "backend-go/internal/services/audit.go",
     "prevHash != nil && rowHash != nil && *prevHash == expected &&", "prevHash != nil && rowHash != nil && (*prevHash == expected || true) &&"),  # giu `expected` dung de Go bien dich
    # DESIGN_ROLE_UNIFY (62.10). Kind "pin-*": backend IPFS_PROVIDER=pinata + Pinata gia (pinata-check.mjs, cong 4012/4013, may chu gia :4192).
    # 62.13: thong diep loi Pinata phai co than (nhu Go ipfs.go:139); ca 401/429/500 trong pinata-check so chinh xac.
    # S2 resolveRole: tx-binding (fullnode gia) T-A..T-E.
    ("G-role-err-promote", "unit-Go+mock-Go", "backend-go/internal/handlers/role.go",
     'giữ vai trò CSDL", "address", e.Address, "err", err)\n\t\treturn e.Role\n\t}\n\twant := "holder"',   # is_active_admin loi
     'giữ vai trò CSDL", "address", e.Address, "err", err)\n\t\t_, _ = a.Store.UpdateEntityRole(ctx, e.Address, "issuer")\n\t\te.Role = "issuer"\n\t\treturn e.Role\n\t}\n\twant := "holder"'),
    # S1: DID phai DUNG BANG did:vnu:<dia chi>; ban dot bien nhan them doan giua. parity muc M.
    # S3: /holder/* cho moi tai khoan da dang nhap; ban dot bien chi con holder.
    ("G-holder-only", "contract-Go", "backend-go/internal/handlers/router.go",
     'mux.Handle("GET /api/holder/shares", authed(a.HolderShares))', 'mux.Handle("GET /api/holder/shares", role(a.HolderShares, "holder"))'),
    # H2: nhan dem KY TU (khong dem byte) va kiem email (Go).
    # 66.3: pin kieu pinata phai ghi them ipfs_objects + dem (write-through); go khoi INSERT+dem thi pinata-check do.
    # 92.8 (04/12/2026): D1 (thu hoi lo / DID->revoked chi root), D2 (UPDATE credentials khi thu hoi goc), tuyen gia han (C5/F4).
    # Rao nao cung phai co ca tx-binding (fullnode gia co trang thai) chuyen do khi go rao.
    ("G-d2-update", "mock-Go", "backend-go/internal/services/review.go",
     "\t\t  WHERE merkle_root = $1 AND status <> 'revoked'`, root, reason, txHash)", "\t\t  WHERE merkle_root = $1 AND false`, root, reason, txHash)"),
    # Tuyen gia han: sua RIENG cho renew_issuer (ham chung giu nguyen) nen chi ca gia han cua tx-binding bat duoc.
    # Vong 116 (A1): GET /approvals/{cid} (GetApproval, handlers.go); nguyen van da doi chieu voi ma cua fixer.
    ("G-approval-type-guard", "contract-Go", "backend-go/internal/handlers/handlers.go",
     "\tif !ok || !isDelegationCredential(obj) {", "\tif !ok || obj == nil {"),  # 137.5: type chuoi HOAC mang; giu obj duoc dung de bien dich. Ca: 'JSON khac type -> 404' (chen thang CSDL)
    # Vong 121: POST /did/update (did_update.go, Store.UpdateDID). Moi rao mot dot bien; ca bat: contract.mjs muc "/did/update", tx-binding.mjs khoi "/did/update".
    ("G-didupd-did-match", "contract-Go", "backend-go/internal/handlers/did_update.go",
     "\tif did != e.DID {", "\tif false && did != e.DID {"),                       # ca 'DID cua nguoi khac -> DID khong khop'
    # (Da GO G-didupd-multikey-nohex: tuong duong — Multikey co ca publicKeyHex lan publicKeyMultibase da bi validateNewDIDDoc
    # (~dong 153) va vmKeyBytes chan truoc; ca contract.mjs:208, :259. Khong con dot bien song sot.)
    # (Khong dot bien dong `mb["publicKeyMultibase"]; !has`: tuong duong — publicKeyHex da bi chan o tren va vmKeyBytes buoc DUNG MOT trong hai.)
    ("G-didupd-version-lt", "mock-Go", "backend-go/internal/services/credential.go",
     "WHERE did=$1 AND entity_id=$2 AND version < $7 RETURNING", "WHERE did=$1 AND entity_id=$2 RETURNING"),   # ca 'phat lai cung giao dich -> 409'
    # Vong 121 (Data Integrity eddsa-jcs-2022). Moi rao mot dot bien.
    # Tiet lo chon loc: bam va chu ky don vi cap tren ban khong co muc; phep 5c la phep chinh cho MOI van bang.
    ("G-sd-digest-match", "unit-Go", "backend-go/internal/disclosure/disclosure.go",
     "if d, err := Digest(item); err != nil || !known[d] {", "if _, err := Digest(item); err != nil {"),
    ("G-di-vm-check", "unit-Go", "backend-go/internal/dataintegrity/dataintegrity.go",
     'controllerDID == "" || vm != controllerDID+"#key-1"', 'false && (controllerDID == "" || vm != controllerDID+"#key-1")'),   # TestVerifyRejects 'verificationMethod khac DID'
    # Vong 123: rao /did/update + /did/save (B1/B2/B3) va tung truong proof Data Integrity; moi rao mot dot bien.
    ('G-didupd-allowed-keys', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'docJson.assertionMethod: không được đổi so với bản trước")\n\t}\n\tfor k, v := range doc {\n\t\tif !didDocAllowedKeys[k] {',
     'docJson.assertionMethod: không được đổi so với bản trước")\n\t}\n\tfor k, v := range doc {\n\t\tif false && !didDocAllowedKeys[k] {'),   # contract.mjs 'khoa cap cao la (service)' o /did/update
    # 137.9 (137.5 #1): buoc "Van bang trong thoi han hieu luc" (verify.go timeProblem). Unit: TestTimeProblem; flow: full-flow.mjs muc 5c.
    ("G-time-until-eq", "unit-Go", "backend-go/internal/handlers/verify.go",
     "if t, ok := parseVCTime(until); !ok || !now.Before(t) {", "if t, ok := parseVCTime(until); !ok || now.After(t) {"),   # TestTimeProblem 'validUntil dung bang now => het han'
    # 137.9 (137.5 #2): don phong bi CHUA NHAN (INBOX_UNCLAIMED_TTL_DAYS). inbox.mjs muc (7) tu chay hai tien trinh rieng (tick 1 s).
    ("G-unclaimed-disable", "inbox-Go", "backend-go/cmd/server/main.go",
     "if cfg.InboxUnclaimedTTLDays > 0 {", "if true {"),   # inbox (7a) 'TTL=0 => tat'
    # 137.9 (137.5 #3): GET /inbox/marks.
    ("G-marks-seq", "inbox-Go", "backend-go/internal/services/inbox.go",
     "min(seq) - 1", "min(seq)"),   # inbox (6) 'seq = min(seq) - 1' + 'quet after=seq tra hang dau thang'
    # 137.9 (137.5 #6A): /ipfs/pin chi nhan DID Document hoac chung thu uy quyen.
    # 138.13 (1c): don phong bi xoa them content_hash (= '') cua van bang, giu proof_value. inbox.mjs muc (7) (hai duong: het han giu ho + chua nhan) va (8) (luoc do).
    ("G-purge-unc-no-clear", "inbox-Go", "backend-go/internal/services/inbox.go",
     "RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '' WHERE vc_id IN (SELECT vc_id FROM del)`, days)",
     "RETURNING vc_id)\n\t\t SELECT 1 FROM del`, days)"),
    ("G-purge-exp-clears-all", "inbox-Go", "backend-go/internal/services/inbox.go",
     "purge_after < now() RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '' WHERE vc_id IN (SELECT vc_id FROM del)`)",
     "purge_after < now() RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = ''`)"),
    ("G-schema-unclaimed-idx", "inbox-Go", "db/schema.sql",
     "CREATE INDEX IF NOT EXISTS idx_vc_envelopes_unclaimed ON vc_envelopes(created_at) WHERE delivered_at IS NULL;\n", ""),   # inbox (8)
    # 138.19 (138.16): reasonCode u8 + ham *_coded. Bat boi contract.mjs (than/thu tu), unit (parseReasonFields, argMatches u8), tx-binding (ham coded, RCnn).
    ('G-rc-u8-nocompare', 'unit-Go', 'backend-go/internal/chain/client.go',
     '\tif want.Kind == "u8" {\n\t\tswitch v := actual.(type) {', '\tif want.Kind == "u8" {\n\t\treturn true\n\t\tswitch v := actual.(type) {'),   # TestArgMatchesU8
    ('G-rc-u8-string-reject', 'unit-Go', 'backend-go/internal/chain/client.go',
     '\t\tcase string:\n\t\t\treturn v == want.Val\n\t\t}\n\t\treturn false', '\t\tcase string:\n\t\t\treturn false\n\t\t}\n\t\treturn false'),   # TestArgMatchesU8 (u8 dạng chuỗi)
    # Vong 140 (09/12/2026): danh sach vai tro / DID doc tu chuoi (chain/roster.go, handlers/roster.go). Moi rao mot ca
    # tx-binding R140 (mock) hoac contract.mjs "Vong 140" (offline) phai do. Chay nhanh rieng nhom nay:
    #   ONLY_ROLE_UNIFY=1 python3 tests/mutation/backend.py G-roster-parent-lost G-roster-expired ...
    # 140b: danh sach phai dung ban ghi gop (get_roles_paginated), khong hoi get_role tung dia chi (429 tren production).
    # 140b: don vi do root/admin phe duyet khong co cha => khong hoi is_active_issuer; bo nhanh nay thi rao so loi goi do.
    ("G-roster-filter", "mock-Go", "backend-go/internal/handlers/roster.go",
     'if want == "all" || status(it) == want {', "if true {"),
    ("G-roster-active-is-total", "mock-Go", "backend-go/internal/handlers/roster.go",
     'out := map[string]any{"active": counts["active"], "total": counts["all"]', 'out := map[string]any{"active": counts["all"], "total": counts["all"]'),
    ("G-roster-no-invalidate", "mock-Go", "backend-go/internal/handlers/roster.go",
     "\t\tif rec.status < 400 {\n\t\t\ta.rosters().invalidate()", "\t\tif false && rec.status < 400 {\n\t\t\ta.rosters().invalidate()"),
    # Vong 143 (B2 lo theo trang, B3 kich hoat lai theo lo, B4 het han uy quyen, B5 roleExpiresAt): moi rao mot dot bien.
    ("G-r143-expired-case", "contract-Go", "backend-go/internal/services/credential.go",
     "expires_at <= now() THEN 'expired'", "expires_at <= now() AND false THEN 'expired'"),   # dem trang thai: het han thang
    # B2': trang lo KHONG goi get_root (effectiveStatusesOpt withRoots=false); chi tiet van goi (withRoots=true).
    # 143.17 (ghep main vao dev): lo reinstate + reasonCode phai doi giao dich reinstate_coded; chon suspend_coded => tx-binding 'rc-batch-rein-ok' (reinstate_coded) do.
    ("G-r143-roleexp-500", "mock-Go", "backend-go/internal/handlers/credential.go",
     "info := a.Chain.RoleInfo(r.Context(), c.Address); info != nil {\n\t\t\troleExpiresAt = info.ExpiresAt\n\t\t}",
     "info := a.Chain.RoleInfo(r.Context(), c.Address); info != nil {\n\t\t\troleExpiresAt = info.ExpiresAt\n\t\t} else {\n\t\t\treturn context.DeadlineExceeded\n\t\t}"),
    ("G-r143-batch-limit-cap", "pagination-Go", "backend-go/internal/handlers/credential.go",
     'queryInt(r, "limit", 10, 1, 20)', 'queryInt(r, "limit", 10, 1, 1000)'),
    # 12/12/2026: ban ky cua danh sach trang thai. signed-Go = status-signed.mjs (fullnode gia co trang thai); unit-Go = status_signed_test.go.
    ("G-sl-signature", "unit-Go", "backend-go/internal/handlers/status_signed.go",
     'if err := dataintegrity.Verify(m, pub, "assertionMethod", ent.DID); err != nil {',
     'if err := dataintegrity.Verify(m, pub, "assertionMethod", ent.DID); err != nil && false {'),   # ca "nguoi khac ky"
    ("G-sl-bomb", "unit-Go", "backend-go/internal/handlers/status_signed.go", "io.ReadAll(io.LimitReader(zr, chain.StatusListBytes+1))", "io.ReadAll(zr)"),   # TestInflateStatusListBounded
    ("G-sl-post-bits", "signed-Go", "backend-go/internal/handlers/status_signed.go", "if !bytes.Equal(bits, s.bits) {", "if false {"),                            # C1, E4
    ("G-sl-stale-served", "signed-Go", "backend-go/internal/handlers/status_signed.go",
     "if !s.servable(chainBits, time.Now()) {", "if s == nil || s.bits == nil {"),                              # E2: ban ky cu che thu hoi moi
    ("G-sl-no-invalidate", "signed-Go", "backend-go/internal/handlers/status_signed.go",
     'a.statusCache().Invalidate(ent.Address + "|" + purpose)', "_ = a.statusCache()"),                                  # D3
    # 12/12/2026: doi khoa giu nguyen dia chi. rotate-Go = key-rotation.mjs (fullnode gia co trang thai khoa); unit-Go = accountkey_test, keys_test, middleware_test.
    ("G-kr-old-session-lives", "rotate-Go", "backend-go/internal/middleware/middleware.go",
     'if pub != "" && !sessionKeyOK(claims, pub) {', 'if false && pub != "" && !sessionKeyOK(claims, pub) {'),                                     # B4, B5, C5
    ("G-kr-register-any-key", "rotate-Go", "backend-go/internal/handlers/accountkey.go",
     "return derived == strings.ToLower(cur.AuthKey), nil", "return true, nil"),                                                                 # D1
    ("G-kr-issuer-any-time", "unit-Go", "backend-go/internal/handlers/accountkey.go",
     "if anchoredAt >= p.From && (p.To == 0 || anchoredAt <= p.To) {", "if true {"),                                                           # TestIssuerKeysAt, TestBindingProblem_RotatedIssuer
    # ================= Goi v3 (22/12/2026, TASK 145.39): ban do ~/KLTN/vnu-trust/.run/145/p2-dot-bien-backend.md =================
    # kind co dau "+" = chay lan luot cac bo (re truoc), BI-BAT khi MOT bo do. Ghi chu tuong duong o cuoi danh sach.
    ('G-batch-event', 'mock-Go+unit-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\t\tif changedIdx != nil {\n\t\t\tchanged = changedIdx[idx]\n\t\t}\n',
     ''),  # StatusChangedEvent.Changed khong con quyet dinh chi so nao doi (v3: vcstatus.go runVCStatus)
    ('G-batch-recheck', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     'if bs != nil && vcBitState(bs[*row.MerkleRoot], idx) != target {',
     'if bs != nil && vcBitState(bs[*row.MerkleRoot], idx) != target && false {'),
    ('G-free-used-bit', 'unit-Go+contract-Go', 'backend-go/internal/handlers/status.go',
     '"nextIndex": next}',
     '"nextIndex": next + 1}'),  # v3: chi so tu do ke tiep = status_list::next_index (khong con bitmap 'taken')
    ('G-p1-role-cache-err', 'unit-Go+mock-Go', 'backend-go/internal/chain/views.go',
     '\traw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("verifier_view")+"::get_identity", addr)\n\tif err != nil {\n\t\treturn nil, err\n\t}',
     '\traw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("verifier_view")+"::get_identity", addr)\n\tif err != nil {\n\t\treturn &Identity{}, nil\n\t}'),  # P-1 v3: loi get_identity -> 502, khong 403 nham (dem quyen nam o chain.GetIdentity)
    ('G-p2-revokeroot-recheck', 'unit-Go', 'backend-go/internal/handlers/vcstatus.go',
     'if !onChain.Revoked {',
     'if false {'),  # TestAdminRevokeRootRequiresRevokedOnChain (v3_145_35_test.go)
    ('G-batch-skip-revoked', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tcase vc.Status == "revoked":\n\t\treturn false\n\tcase target == "revoked":',
     '\tcase target == "revoked":'),
    ('G-gd5-e1-first-only', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     'plan, err := a.planItems(ctx, b, items)\n\tif err != nil {\n\t\treturn err\n\t}\n\tproblems := make([]issueProblem, len(plan.problems))\n\tfor i, p := range plan.problems {',
     'plan, err := a.planItems(ctx, b, items)\n\tif err != nil {\n\t\treturn err\n\t}\n\tproblems := make([]issueProblem, min(len(plan.problems), 1))\n\tfor i, p := range plan.problems[:min(len(plan.problems), 1)] {'),  # E1 v3: kiem kho tai lo gom MOI loi (CheckBatchItems)
    ('G-role-no-root', 'unit-Go+mock-Go+contract-Go', 'backend-go/internal/handlers/role.go',
     '\tcase id.IsRoot:\n\t\twant = "root"\n',
     ''),  # v3: vai tro root suy tu get_identity.is_root
    ('G-d1-did-root', 'unit-Go+mock-Go+contract-Go', 'backend-go/internal/handlers/delegation.go',
     '\tif mode == txCouncil {\n\t\tif err := a.assertRootAuthority(ctx, actor); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\tentity, _ := a.Store.EntityByAddress(ctx, address)',
     '\tentity, _ := a.Store.EntityByAddress(ctx, address)'),
    ('G-renew-sender', 'unit-Go+mock-Go', 'backend-go/internal/chain/client.go',
     '\tif err := sameAddress(tx.Sender, expectedSender); err != nil {\n\t\treturn nil, err\n\t}\n\tif err := checkArgs(tx.Payload.Arguments, args)',
     '\tif err := checkArgs(tx.Payload.Arguments, args)'),  # v3: nguoi gui giao dich thuong (VerifyTxArgs) phai la nguoi dang nhap
    ('G-renew-recheck', 'unit-Go+mock-Go', 'backend-go/internal/handlers/authority.go',
     'if !rb.Exists || rb.IsAdmin || rb.Status != "active" || rb.ExpiresAt != expiresAt {',
     'if false && (!rb.Exists || rb.IsAdmin || rb.Status != "active" || rb.ExpiresAt != expiresAt) {'),
    ('G-pin-deleg-array', 'unit-Go+contract-Go', 'backend-go/internal/handlers/handlers.go',
     'if s, ok := e.(string); ok && s == "VNUDelegationCredential" {',
     'if s, ok := e.(string); ok && s != "" {'),
    ('G-rc-upper', 'contract-Go+unit-Go', 'backend-go/internal/handlers/authority.go',
     'n < 0 || n > maxReasonCodeV3',
     'n < 0 || n > 255'),
    ('G-rc-lower', 'contract-Go+unit-Go', 'backend-go/internal/handlers/authority.go',
     'n < 0 || n > maxReasonCodeV3',
     'n > maxReasonCodeV3'),
    ('G-rc-stored-text', 'mock-Go+unit-Go', 'backend-go/internal/handlers/authority.go',
     'func reasonAudit(code int) string { return fmt.Sprintf("RC%02d", code) }',
     'func reasonAudit(code int) string { return fmt.Sprintf("RC%d", code) }'),
    ('G-rc-arg-bytes', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     'chain.ArgAddress(issuerAddr), chain.ArgU64s(indices), chain.ArgU8(code)}',
     'chain.ArgAddress(issuerAddr), chain.ArgU64s(indices), chain.ArgU64(int64(code))}'),
    ('G-roster-parent-lost', 'unit-Go+mock-Go', 'backend-go/internal/handlers/roster.go',
     '\t\tcase visiting[addr]:\n\t\t\ts = chain.RosterParentLost\n',
     '\t\tcase visiting[addr]:\n\t\t\ts = chain.RosterActive\n'),
    ('G-roster-per-address', 'unit-Go+mock-Go', 'backend-go/internal/handlers/roster.go',
     '\tconst pageSize = 200\n',
     '\tconst pageSize = 1\n'),  # K6: danh sach doc gop 200/lan; pageSize=1 lam so loi goi tang theo so muc
    ('G-roster-expired', 'unit-Go+mock-Go', 'backend-go/internal/handlers/roster.go',
     'case r.entry.ExpiresAt != 0 && r.entry.ExpiresAt <= now:',
     'case false && r.entry.ExpiresAt != 0 && r.entry.ExpiresAt <= now:'),
    ('G-roster-list-err', 'unit-Go+mock-Go', 'backend-go/internal/handlers/roster.go',
     '\t\t\treturn nil, httpx.Upstream("Không đọc được danh sách vai trò trên chuỗi, thử lại sau")\n\t\t}\n\t\tfor i := range page {',
     '\t\t\tbreak\n\t\t}\n\t\tfor i := range page {'),
    ('G-roster-admins-open', 'unit-Go+contract-Go+mock-Go', 'backend-go/internal/handlers/roster.go',
     '\t\tif !ok {\n\t\t\treturn httpx.Forbidden("Chỉ quản trị gốc xem được danh sách quản trị viên")',
     '\t\tif !ok && false {\n\t\t\treturn httpx.Forbidden("Chỉ quản trị gốc xem được danh sách quản trị viên")'),
    ('G-r143-batch-per-vc-calls', 'unit-Go+mock-Go', 'backend-go/internal/handlers/credential.go',
     '\t\tif !seen[r] {',
     '\t\tif true {'),  # K3-K5: moi goc get_batch_status chi mot lan (dedupe goc)
    ('G-r143-rein-coded-suspendfn', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tcase one:\n\t\treturn a.Chain.EntryStatusReinstateOne()',
     '\tcase one:\n\t\treturn a.Chain.EntryStatusSuspendOne()'),
    ('G-kr-old-key-logs-in', 'unit-Go+rotate-Go', 'backend-go/internal/handlers/accountkey.go',
     'if auth.DeriveAddress(pub) != strings.ToLower(id.AuthKey) {',
     'if !known && auth.DeriveAddress(pub) != strings.ToLower(id.AuthKey) {'),
    ('G-kr-holder-old-key', 'unit-Go', 'backend-go/internal/handlers/accountkey.go',
     'if auth.DeriveAddress(e.PublicKeyHex) != strings.ToLower(id.AuthKey) {',
     'if false {'),
    ('V3-fn-revoke-one', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tcase action == "revoke" && one:\n\t\treturn a.Chain.EntryStatusRevokeOne()',
     '\tcase action == "revoke" && one:\n\t\treturn a.Chain.EntryStatusSuspendOne()'),
    ('V3-fn-suspend-many', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tcase action == "suspend":\n\t\treturn a.Chain.EntryStatusSuspendMany()',
     '\tcase action == "suspend":\n\t\treturn a.Chain.EntryStatusRevokeMany()'),
    ('V3-fn-revoke-root', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     'txHash, a.Chain.EntryRevokeRoot(),',
     'txHash, a.Chain.EntryStatusRevokeMany(),'),
    ('V3-ms-success', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tif !tx.Success {\n\t\treturn nil, httpx.BadRequest("Giao dịch thất bại trên chuỗi: %s", tx.VMStatus)\n\t}\n\tif tx.Payload.Type != multisigPayloadType {',
     '\tif tx.Payload.Type != multisigPayloadType {'),
    ('V3-ms-type', 'mock-Go+unit-Go', 'backend-go/internal/chain/multisig.go',
     '\tif tx.Payload.Type != multisigPayloadType {',
     '\tif false && tx.Payload.Type != multisigPayloadType {'),
    ('V3-ms-sender', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tif err := sameAddress(tx.Sender, actor); err != nil {\n\t\treturn nil, err\n\t}\n\t// Lỗi bên trong',
     '\t// Lỗi bên trong'),
    ('V3-ms-failed-event', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tif FindEvent(tx, multisigFailed) != nil {',
     '\tif false && FindEvent(tx, multisigFailed) != nil {'),
    ('V3-ms-succeeded-missing', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tif ok == nil {\n\t\treturn nil, httpx.BadRequest("Giao dịch hội đồng không có sự kiện TransactionExecutionSucceeded")\n\t}\n',
     '\tif ok == nil {\n\t\tok = map[string]any{"multisig_account": ms, "executor": actor}\n\t}\n'),
    ('V3-ms-event-account', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tif evMS != ms {',
     '\tif false && evMS != ms {'),
    ('V3-ms-fn', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tif err := checkFunction(inner.Function, expectedFn); err != nil {',
     '\tif err := error(nil); err != nil {'),
    ('V3-ms-args', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tif err := checkArgs(inner.Arguments, args); err != nil {',
     '\tif err := error(nil); err != nil {'),
    ('V3-ms-notms', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tif errors.Is(err, ErrNotMultisig) {\n\t\treturn nil, httpx.BadRequest("Giao dịch hội đồng không có hiệu lực',
     '\tif false && errors.Is(err, ErrNotMultisig) {\n\t\treturn nil, httpx.BadRequest("Giao dịch hội đồng không có hiệu lực'),
    ('V3-ms-invalidate', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\tc.invalidateCaches()\n\treturn tx, nil\n}',
     '\treturn tx, nil\n}'),
    ('V3-ms-owners-cached', 'unit-Go+mock-Go', 'backend-go/internal/chain/multisig.go',
     '\towners, err := c.multisigOwnersFresh(ctx, root)\n\tif errors.Is(err, ErrNotMultisig) {',
     '\towners, err := c.GetMultisigOwners(ctx, root)\n\tif errors.Is(err, ErrNotMultisig) {'),
    ('V3-ms-errorcode', 'unit-Go', 'backend-go/internal/chain/multisig.go',
     '|| r.ErrorCode != "invalid_input" {',
     '|| false {'),
    ('V3-ms-view-502', 'unit-Go', 'backend-go/internal/chain/multisig.go',
     '\t\tslog.Warn(msgMultisigUnreadable, "fn", fn, "err", err)\n\t\treturn nil, httpx.Upstream("%s", msgMultisigUnreadable)',
     '\t\tslog.Warn(msgMultisigUnreadable, "fn", fn, "err", err)\n\t\treturn nil, ErrNotMultisig'),
    ('V3-council-root-self', 'mock-Go+unit-Go', 'backend-go/internal/middleware/middleware.go',
     '\tif root == me {\n\t\treturn true, nil\n\t}',
     '\tif root == me && false {\n\t\treturn true, nil\n\t}'),
    ('V3-council-notms', 'mock-Go+unit-Go', 'backend-go/internal/middleware/middleware.go',
     '\tif errors.Is(err, chain.ErrNotMultisig) {',
     '\tif false && errors.Is(err, chain.ErrNotMultisig) {'),
    ('V3-staff-council', 'mock-Go+unit-Go', 'backend-go/internal/middleware/middleware.go',
     '\t\treturn IsCouncil(ctx, cc, addr)\n\t}\n\treturn false, nil',
     '\t\treturn false, nil\n\t}\n\treturn false, nil'),
    ('V3-council-msg', 'unit-Go+contract-Go', 'backend-go/internal/middleware/middleware.go',
     '\t\t\tcase KindCouncil:\n\t\t\t\treturn httpx.Forbidden(CouncilDeniedMsg)',
     '\t\t\tcase KindCouncil:\n\t\t\t\treturn httpx.Forbidden("Khong co quyen")'),
    ('V3-assert-root', 'unit-Go+mock-Go+contract-Go', 'backend-go/internal/handlers/authority.go',
     '\tif !ok {\n\t\treturn httpx.Forbidden(middleware.CouncilDeniedMsg)\n\t}',
     '\tif !ok && false {\n\t\treturn httpx.Forbidden(middleware.CouncilDeniedMsg)\n\t}'),
    ('V3-assert-admin-status', 'unit-Go+mock-Go+contract-Go', 'backend-go/internal/handlers/authority.go',
     '\tif mode == txCouncil {\n\t\tif err := a.assertRootAuthority(ctx, actor); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\tself, err',
     '\tself, err'),
    ('V3-assert-delegation-bit', 'unit-Go+mock-Go+contract-Go', 'backend-go/internal/handlers/authority.go',
     '\t\tif err := a.assertRootAuthority(r.Context(), actor); err != nil {\n\t\t\treturn err\n\t\t}\n\t\tmode = txCouncil',
     '\t\tmode = txCouncil'),
    ('V3-suspend-admin-mode', 'unit-Go+mock-Go', 'backend-go/internal/handlers/authority.go',
     'services.AuditAdminSuspended, "holder", txStaff',
     'services.AuditAdminSuspended, "holder", txCouncil'),
    ('V3-admin-status-mode', 'unit-Go+mock-Go', 'backend-go/internal/handlers/authority.go',
     '\tvar expectedFn, action, newRole string\n\tmode := txCouncil',
     '\tvar expectedFn, action, newRole string\n\tmode := txStaff'),
    # Doi 145.81 (muc 7): chi chan "tu doi" khi giao dich THUONG; thuc thi multisig nham chinh nguoi thuc thi thi khong.
    ('V3-admin-self', 'unit-Go+contract-Go+mock-Go', 'backend-go/internal/handlers/authority.go',
     '\tif address == self {\n\t\t// Chỉ chặn giao dịch THƯỜNG',
     '\tif false && address == self {\n\t\t// Chỉ chặn giao dịch THƯỜNG'),
    ('V3-admin-self-multisig', 'unit-Go', 'backend-go/internal/handlers/authority.go',
     '\t\tif !multisig {\n\t\t\treturn httpx.BadRequest("Không thể tự đổi trạng thái quản trị viên của chính mình")',
     '\t\tif !multisig || true {\n\t\t\treturn httpx.BadRequest("Không thể tự đổi trạng thái quản trị viên của chính mình")'),
    # 145.81 (muc 5b): tuyen GHI so khoa phien voi auth_key hien hanh tren chuoi.
    ('P4-write-key-compare', 'unit-Go', 'backend-go/internal/middleware/middleware.go',
     'if auth.DeriveAddress(pub) != strings.ToLower(id.AuthKey) {', 'if false {'),
    # 145.81 (muc 5a): khong xac nhan duoc khoa voi chuoi thi khong mo phien, ke ca khi khoa khop chi muc.
    ('P4-login-down-known-ok', 'unit-Go', 'backend-go/internal/handlers/accountkey.go',
     'return err // không xác nhận được khoá với chuỗi thì không mở phiên, kể cả khi khoá khớp chỉ mục',
     'if known {\n\t\t\treturn nil\n\t\t}\n\t\treturn err'),
    # 145.81 (muc 6): RegisterEntity so khoa dang ky voi auth_key hien hanh cua DID hoat dong.
    ('P4-register-current-key', 'unit-Go', 'backend-go/internal/handlers/auth.go',
     'if auth.DeriveAddress(pub) != strings.ToLower(id.AuthKey) {', 'if false {'),
    ('V3-expectrole', 'unit-Go+mock-Go', 'backend-go/internal/handlers/authority.go',
     '\t\tif !rb.Exists || rb.IsAdmin != admin || rb.Status != status || (mask >= 0 && rb.VCTypeMask != mask) {',
     '\t\tif false {'),
    ('V3-route-type', 'unit-Go+mock-Go', 'backend-go/internal/handlers/txroute.go',
     'return tx, tx != nil && tx.Payload.Type == "multisig_payload", nil',
     'return tx, false, nil'),
    ('V3-route-verify', 'unit-Go+mock-Go', 'backend-go/internal/handlers/txroute.go',
     '\tif multisig {\n\t\treturn a.Chain.VerifyMultisigTx(',
     '\tif false && multisig {\n\t\treturn a.Chain.VerifyMultisigTx('),
    ('V3-route-read-twice', 'unit-Go+mock-Go', 'backend-go/internal/handlers/txroute.go',
     '\treturn a.Chain.VerifyTxArgs(tx, fn, actor.Address, args)',
     '\treturn a.Chain.VerifyTransactionArgs(ctx, txHash, fn, actor.Address, args)'),
    ('V3-route-council-mode', 'unit-Go+mock-Go', 'backend-go/internal/handlers/authority.go',
     '\t\t\tmultisig = !(err1 == nil && err2 == nil && rootN == me)',
     '\t\t\tmultisig = !(err1 == nil && err2 == nil && rootN == me) || true'),
    ('V3-root-offline-null', 'unit-Go', 'backend-go/internal/handlers/authority.go',
     '\t\tif a.Chain.Offline() {\n\t\t\t// Offline: không đọc được hội đồng',
     '\t\tif false {\n\t\t\t// Offline: không đọc được hội đồng'),
    ('V3-root-single-owner', 'mock-Go+unit-Go', 'backend-go/internal/handlers/authority.go',
     '\t\tisOwner = callerIsRoot // root còn là ví đơn',
     '\t\tisOwner = false // root còn là ví đơn'),
    ('V3-vc-council-only', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\t\tif !council {\n\t\t\treturn w, httpx.Forbidden("Giao dịch thực thi',
     '\t\tif !council && false {\n\t\t\treturn w, httpx.Forbidden("Giao dịch thực thi'),
    ('V3-vc-self-reinstate', 'mock-Go+unit-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tif action != "reinstate" && actor.Address == issuerAddr {',
     '\tif actor.Address == issuerAddr {'),
    ('V3-vc-admin-revoke', 'mock-Go+unit-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tif isAdmin && action != "revoke" {',
     '\tif isAdmin {'),
    ('V3-vc-parent-any', 'mock-Go+unit-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\t\tif parent != "" && parent == actor.Address {',
     '\t\tif parent != "" {'),
    ('V3-vc-parent-reinstate', 'mock-Go+unit-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tif action != "reinstate" {\n\t\tparent, err := a.Chain.GetDelegator',
     '\tif true {\n\t\tparent, err := a.Chain.GetDelegator'),
    ('V3-vc-root-signer', 'mock-Go+unit-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\t} else if rootSelf {\n\t\treturn w, nil\n\t}',
     '\t} else if rootSelf && false {\n\t\treturn w, nil\n\t}'),
    ('V3-vc-event-issuer', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     'if ev.Issuer != issuerAddr || ev.Action != vcActionCode[action] || ev.ReasonCode != code {',
     'if ev.Action != vcActionCode[action] || ev.ReasonCode != code {'),
    ('V3-vc-strict-revoked', 'mock-Go+unit-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\t\tcase vc.Status == "revoked":\n\t\t\treturn nil, httpx.Conflict("VC đã bị thu hồi',
     '\t\tcase false:\n\t\t\treturn nil, httpx.Conflict("VC đã bị thu hồi'),
    ('V3-vc-strict-suspend', 'mock-Go+unit-Go+contract-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\t\tcase action == "suspend" && vc.Status != "active":',
     '\t\tcase false:'),
    ('V3-vc-strict-reinstate', 'mock-Go+unit-Go+contract-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\t\tcase action == "reinstate" && vc.Status != "suspended":',
     '\t\tcase false:'),
    ('V3-vc-sort', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tsort.SliceStable(rows, func(i, j int) bool { return *rows[i].StatusIndex < *rows[j].StatusIndex })\n',
     '\tsort.SliceStable(rows, func(i, j int) bool { return false })\n'),
    ('V3-vc-one-arg', 'unit-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\tif len(rows) == 1 {\n\t\targs[1] = chain.ArgU64(indices[0])\n\t}',
     ''),
    ('V3-vc-max1024', 'unit-Go+contract-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     'len(b.VCIDs) > chain.MaxBatchSize {',
     'len(b.VCIDs) > 2*chain.MaxBatchSize {'),
    ('V3-vc-one-issuer', 'unit-Go+contract-Go+mock-Go', 'backend-go/internal/handlers/vcstatus.go',
     '\t\t\tif row.IssuerAddress != issuerAddr {',
     '\t\t\tif false && row.IssuerAddress != issuerAddr {'),
    ('V3-reg-count-max', 'unit-Go+contract-Go+mock-Go', 'backend-go/internal/handlers/batch.go',
     '*countP < 1 || *countP > chain.MaxBatchSize',
     '*countP < 1 || *countP > chain.MaxBatchSize+1'),
    ('V3-reg-end-bound', 'unit-Go+contract-Go+mock-Go', 'backend-go/internal/handlers/batch.go',
     '\tif start+count > chain.StatusListSize {',
     '\tif start+count > chain.StatusListSize+1 {'),
    ('V3-reg-dup', 'unit-Go+contract-Go+mock-Go', 'backend-go/internal/handlers/batch.go',
     '\t} else if existing != nil {\n\t\treturn httpx.Conflict("Gốc Merkle này đã được ghi nhận")\n\t}\n\ttx, err := a.Chain.VerifyTransactionArgs(',
     '\t} else if existing != nil && false {\n\t\treturn httpx.Conflict("Gốc Merkle này đã được ghi nhận")\n\t}\n\ttx, err := a.Chain.VerifyTransactionArgs('),
    ('V3-reg-event-range', 'unit-Go+mock-Go', 'backend-go/internal/chain/events.go',
     'e.Start != start || e.Count != count {',
     'e.Count != count {'),
    ('V3-reg-event-root', 'unit-Go+mock-Go', 'backend-go/internal/chain/events.go',
     'if e.Root != strings.ToLower(root) || e.Issuer != iss ||',
     'if e.Issuer != iss ||'),
    ('V3-reg-onchain-missing', 'unit-Go+mock-Go', 'backend-go/internal/handlers/batch.go',
     '\tcase r == nil:\n\t\treturn time.Time{}, httpx.Conflict("Trên chuỗi chưa có gốc Merkle này',
     '\tcase r == nil && false:\n\t\treturn time.Time{}, httpx.Conflict("Trên chuỗi chưa có gốc Merkle này'),
    ('V3-reg-onchain-issuer', 'unit-Go+mock-Go', 'backend-go/internal/handlers/batch.go',
     '\tcase r.Issuer != issuerAddr:',
     '\tcase false:'),
    ('V3-reg-onchain-revoked', 'unit-Go+mock-Go', 'backend-go/internal/handlers/batch.go',
     '\tcase r.Revoked:\n\t\treturn time.Time{}, httpx.Conflict("Gốc Merkle này đã bị thu hồi',
     '\tcase false:\n\t\treturn time.Time{}, httpx.Conflict("Gốc Merkle này đã bị thu hồi'),
    ('V3-reg-offline-next', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     '\tif int64(start) != next {',
     '\tif false && int64(start) != next {'),
    ('V3-up-count-max', 'unit-Go+contract-Go+mock-Go', 'backend-go/internal/handlers/batch.go',
     'len(bodies) < 1 || len(bodies) > chain.MaxItemsPerUpload',
     'len(bodies) < 1 || len(bodies) > chain.MaxItemsPerUpload+1'),
    ('V3-up-dup-id', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     '\t\tcase seenID[it.vcID]:',
     '\t\tcase false:'),
    ('V3-up-dup-index', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     '\t\tcase seenIdx[it.statusIndex]:',
     '\t\tcase false:'),
    ('V3-up-range-high', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     '\t\tcase it.statusIndex < b.Start || it.statusIndex >= b.Start+b.Count:',
     '\t\tcase it.statusIndex < b.Start || it.statusIndex > b.Start+b.Count:'),
    ('V3-up-merkle', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     'itemMerkleError(i, it, b.MerkleRoot), itemEnvelopeError(it, b.IssuerAddress), itemExpiryError(it)}',
     'itemEnvelopeError(it, b.IssuerAddress), itemExpiryError(it)}'),
    ('V3-up-envelope', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     'itemMerkleError(i, it, b.MerkleRoot), itemEnvelopeError(it, b.IssuerAddress), itemExpiryError(it)}',
     'itemMerkleError(i, it, b.MerkleRoot), itemExpiryError(it)}'),
    ('V3-up-index-used', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     '\t\tif _, used := byIndex[it.statusIndex]; used {\n\t\t\tadd(i,',
     '\t\tif _, used := byIndex[it.statusIndex]; used && false {\n\t\t\tadd(i,'),
    ('V3-up-own-batch', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     '\tif b == nil || b.IssuerAddress != issuerAddr {',
     '\tif b == nil {'),
    ('V3-up-problems', 'unit-Go+contract-Go', 'backend-go/internal/handlers/batch.go',
     '\tif len(plan.problems) > 0 {\n\t\treturn plan.problems[0].err\n\t}',
     ''),
    ('V3-roster-version-key', 'unit-Go+mock-Go', 'backend-go/internal/handlers/roster.go',
     '\treturn [4]int64{ov.RosterVersion, ov.DIDActive, ov.DIDSuspended, ov.DIDRevoked}',
     '\treturn [4]int64{0, ov.DIDActive, ov.DIDSuspended, ov.DIDRevoked}'),  # roster_version doi (vai tro doi) ma so DID khong doi: ban dem phai bi bo
    ('V3-roster-key-compare', 'unit-Go+mock-Go', 'backend-go/internal/handlers/roster.go',
     'c.raw == nil || c.raw.key != rosterKey(ov) || time.Since(c.raw.at) > rosterRawMaxAge',
     'c.raw == nil || time.Since(c.raw.at) > rosterRawMaxAge'),
    ('V3-roster-admin-kind', 'unit-Go+mock-Go', 'backend-go/internal/handlers/roster.go',
     '\t\t\tif r.VCTypeMask == "0" {\n\t\t\t\tkind = "admins"',
     '\t\t\tif r.VCTypeMask == "999" {\n\t\t\t\tkind = "admins"'),
    ('V3-batchstatus-chunk', 'unit-Go+mock-Go', 'backend-go/internal/chain/views.go',
     'chunk := norm[start:min(start+maxViewBatch, len(norm))]',
     'chunk := norm[start:min(start+1, len(norm))]'),
    ('V3-identity-nocache', 'unit-Go+mock-Go', 'backend-go/internal/chain/views.go',
     '\tc.identities.put(addr, id)\n',
     ''),
    ('V3-status-version-cache', 'contract-Go+unit-Go+signed-Go', 'backend-go/internal/handlers/status.go',
     'if v, _ := prev["version"].(int64); v == meta.Version {',
     'if v, _ := prev["version"].(int64); v >= 0 {'),
    ('V3-gettx-502', 'unit-Go', 'backend-go/internal/chain/client.go',
     '\t\tif status == http.StatusNotFound {\n\t\t\treturn nil, nil',
     '\t\tif status >= 400 {\n\t\t\treturn nil, nil'),
    ('V3-lookup-502', 'unit-Go+mock-Go+contract-Go', 'backend-go/internal/handlers/lookup.go',
     '\t\t\treturn txErr // không đọc được chuỗi (502)',
     '\t\t\treturn httpx.BadRequest("Chuỗi này không phải địa chỉ ví có DID, cũng không phải mã giao dịch có thật") // x'),
    ('V3-catalog-delete-where', 'contract-Go+unit-Go', 'backend-go/internal/services/catalog.go',
     '`DELETE FROM issuer_majors WHERE issuer_address = $1`, issuer)',
     '`DELETE FROM issuer_majors WHERE $1 = $1`, issuer)'),
    ('V3-catalog-max', 'contract-Go+unit-Go', 'backend-go/internal/handlers/catalog.go',
     '\tmaxMajors       = 200',
     '\tmaxMajors       = 2000'),
    ('V3-catalog-code', 'contract-Go+unit-Go', 'backend-go/internal/handlers/catalog.go',
     'regexp.MustCompile(`^[0-9]{7}$`)',
     'regexp.MustCompile(`^[0-9]+$`)'),
    ('M17-reissue-bo-CA-HAI-kiem-chuoi', 'unit-Go+mock-Go', 'backend-go/internal/handlers/review.go',
     '\tanchoredAt, err := a.assertRootOnChain(ctx, in.root, issuer.Address, in.vcType, item.statusIndex, 1)\n\tif err != nil {\n\t\treturn err\n\t}\n\tif !a.Chain.Offline() {\n\t\tst, err := a.Chain.GetStatus(ctx, old.IssuerAddress, *old.StatusIndex)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t\tif st == nil || !st.Revoked {\n\t\t\treturn httpx.Conflict("Trên chuỗi chỉ số của văn bằng cũ chưa bị thu hồi — giao dịch cấp lại không có hiệu lực")\n\t\t}\n\t}\n\n',
     '\tanchoredAt, _ := a.assertRootOnChain(ctx, in.root, issuer.Address, in.vcType, item.statusIndex, 1)\n\n'),
    # --- Da GO khoi danh sach (TASK 145.39, tinh gon): tuong duong hoac trung y, khong dang ky ---
    #   V3-council-offline: IsCouncil offline: GetMultisigOwners offline tra [] nen ket qua nhu nhau (tuong duong)
    #   V3-route-revoke-root: route council + assertRootAuthority trong handler: rao kep, go mot lop khong doi hanh vi (tuong duong)
    #   V3-route-propose-root: rao kep route + handler (tuong duong)
    #   V3-route-cancel-root: rao kep route + handler (tuong duong)
    #   V3-route-self-mode: duong txSelf khong co tuyen nao dung giao dich multisig; chua co ca, ghi nhan khoang trong (khong dang ky)
    #   V3-root-ev-missing: AdminRevokeRoot: su kien do chuoi phat luon khop get_root; fullnode gia co trang thai khong dung duoc lech (tuong duong tren chuoi trung thuc)
    #   V3-root-ev-start: nt (nhom V3-root-ev-*)
    #   V3-root-ev-count: nt
    #   V3-root-ev-code: nt
    #   V3-root-ev-issuer: nt
    #   V3-root-ev-root: nt
    #   V3-root-sev-range: nt
    #   V3-roster-did-counts: khoa dem roster: V3-roster-version-key la dai dien, bien the con lai trung y
    #   V3-roster-latest-version: giu ban ghi phien ban cao nhat: khong co ca dung duoc voi fullnode gia, chi la phong thu
    #   V3-status-version-zero: rao version>0 chi cho che do khong noi chuoi, trung V3-status-version-cache
    #   V3-up-same-root: trung y V3-up-same-content
    #   M17-reissue-old-revoked: hoi lai chi so cu da thu hoi: reissue la giao dich nguyen tu nen khong co trang thai chuoi nao toi dung duoc rao nay rieng (tuong duong); M17-reissue-bo-CA-HAI-kiem-chuoi giu
    #   V3-reg-end-ge: bien thua, trung V3-reg-end-bound
    #   V3-reg-offline-next-lt: bien thua, trung V3-reg-offline-next
    #   V3-batchstatus-chunk-step: trung V3-batchstatus-chunk
    #   V3-vc-strict-nochange: chi toi duoc khi su kien changed rong cho mot van bang: fullnode gia khong phat su kien (khong dung duoc), tuong duong
    #   V3-vc-no-index: moi hang van bang trong CSDL deu co chi so trang thai (khong dung duoc), tuong duong
    #   V3-up-same-content: can dung lo thu hai noi dung khac nhung bang chung Merkle hop le; B18 da phu nhanh 409 chung, chua co ca rieng cho tung dieu kien
    #   V3-reissue-offchain-dup: 409 vcId trung khi cap lai: chua co ca; rao thay the la rang buoc duy nhat cua CSDL (khong dang ky)
    # --- TASK 145.39 tinh gon: moi rao giu 1-2 dai dien; cac bien the sau da GO (trung y / bien thua), khong dang ky:
    #   G-di-created, G-di-cryptosuite, G-di-merkle-strip, G-di-purpose, G-di-pv-len, G-di-pv-z, G-di-save-key, G-di-type, G-di-vc-branch, G-di-vc-purpose, G-di-vp-branch, G-di-vp-purpose, G-di-vp-pv, G-didsave-auth-keyid, G-didsave-mb-len, G-didsave-vm-id, G-didupd-active, G-didupd-args, G-didupd-assert-same, G-didupd-auth-same, G-didupd-cid-current, G-didupd-hash-first, G-didupd-key-same, G-didupd-multikey-ctx, G-didupd-offline-active, G-didupd-offline-version, G-didupd-profile-grantedby, G-didupd-profile-name, G-didupd-profile-version, G-didupd-readable, G-didupd-size, G-kr-diddoc-any-key, G-kr-down-accepts-any, G-kr-issuer-current-unchecked, G-kr-issuer-current-unknown, G-kr-issuer-native-first, G-kr-sign-key-ignored, G-kr-view-err-silent, G-marks-cache, G-marks-param, G-p3-after-cap, G-p3-wait-cap, G-purge-exp-clears-proof, G-purge-exp-no-clear, G-purge-unc-clears-all, G-purge-unc-clears-proof, G-r143-admin-batches-addr, G-rc-u8-float-reject, G-rc-u8-nocompare-mock, G-roster-old-admins-open, G-schema-unclaimed-idx-full, G-sd-check-not-called, G-sd-issuer-sig-items, G-sd-label, G-sd-legacy-items, G-sd-limit, G-sd-merkle-items, G-sd-order, G-sd-override, G-sl-exact-bytes, G-sl-expiry-in-cache, G-sl-id-owner, G-sl-issuer, G-sl-max-30d, G-sl-old-key-served, G-sl-post-active, G-sl-post-expired, G-sl-post-future, G-time-db-expired, G-time-empty-ids, G-time-from-eq, G-time-from-parse, G-time-until-parse, G-unclaimed-cfg-neg, G-unclaimed-delivered, V3-catalog-count, V3-catalog-dup, V3-catalog-order, V3-council-kind, V3-fn-admin-revoke, V3-fn-did-revoke, V3-fn-reinstate-many, V3-fn-revoke-many, V3-fn-suspend-one, V3-gettx-nil-err, V3-ms-addr-match, V3-ms-executor, V3-ms-missingdata, V3-ms-module-match, V3-ms-owners-nocache, V3-ms-payload-nil, V3-ms-status400, V3-reg-count-min, V3-reg-event-count, V3-reg-event-issuer, V3-reg-event-type, V3-reg-onchain-range, V3-reg-onchain-type, V3-reg-start-neg, V3-root-owner-contains, V3-roster-overview-version, V3-roster-raw-age, V3-route-any, V3-route-grant-admin, V3-up-count-min, V3-up-expiry, V3-up-range-low, V3-up-status-200, V3-vc-admin-msg, V3-vc-event-action, V3-vc-event-code, V3-vc-idlen, V3-vc-min1, V3-vc-root-me, VPR-conflict-frees-slot, VPR-create-fail-keeps-slot, VPR-epk-len, VPR-grace-forever, VPR-no-grace, VPR-purge-in-grace, VPR-purge-never-wakes, VPR-purge-slow, VPR-read-expiry, VPR-read-keeps-slot, VPR-roster-cache, VPR-ttl-max
    #   (them, vong 2): G-gd4-kid-not-tag, G-gd4-5b-self, G-gd4-vp-min1, G-gd4-kid-eq-tag, G-share-nostore-record, G-share-expire-delete, G-step7-statusidx, G-envelope-extra-keys, G-pin-objects-read, G-pin-cid-check, G-pin-writethrough, G-pin-type-guard, G-approval-cid-check, G-approval-404-map, G-label-bytes, G-email-unchecked, G-reg-did-prefix, G-gd5-e3-no-lock, G-gd5-e2-offline, G-reissue-old-revoked, G-p1-step6-catch, G-roster-parent-lost-chain, G-r143-canapply-active, G-r143-reinstate-action1, G-r143-expiring-30d, G-rc-missing, G-r143-parent-reinstate, G-roster-status-unchecked, G-time-from-future, G-sd-dup-name, G-didsave-one-vm, G-di-sig-len, G-kr-index-not-updated, VPR-answer-expiry, VPR-read-secret, V3-ms-owner, V3-ms-root, V3-council-owner, V3-vc-stale-409, V3-reg-const-1024, V3-up-const-128, V3-batchstatus-bitlen, V3-vc-reinstate-action, V3-vc-parent-action, V3-vc-dup-ids
    #   G-reissue-event: VCReissuedEvent phat luon khop tham so da doi chieu (khong dung duoc lech voi fullnode gia co trang thai)
    #   V3-root-batch-404: thu tu 404 truoc giao dich: chuoi tu choi giao dich cho goc khong ton tai; chua co ca phan biet thong diep
    #   G-m3-signature: chu ky VC trong bao cao /verify cua may chu chi de tham khao (quyet dinh #5: xac minh that o trinh duyet); tamper-Go/tx-binding khong con ca doc lap
    # 145.61 P3o: kiem kho TIEN NEO (POST /issuer/batches/check) va tra gop (POST /entities/by-address).
    # Ca bat: contract.mjs muc "v3. POST /issuer/batches/check" / "v3. POST /entities/by-address" + batch_check_p3o_test.go.
    ("P3o-check-no-start", "unit-Go+contract-Go", "backend-go/internal/handlers/batch.go",
     "\tif err := a.assertStartIsNext(ctx, issuer.Address, start); err != nil {\n\t\treturn err\n\t}\n\tif existing, err := a.Store.BatchByRoot(ctx, root); err != nil {",
     "\tif err := a.assertStartIsNext(ctx, issuer.Address, start); false && err != nil {\n\t\treturn err\n\t}\n\tif existing, err := a.Store.BatchByRoot(ctx, root); err != nil {"),
    ("P3o-check-no-mask", "unit-Go", "backend-go/internal/handlers/batch.go",
     "\t\tif id.VCTypeMask&vcType == 0 {\n\t\t\treturn httpx.Forbidden(\"Đơn vị không được cấp loại văn bằng này (vcType %d nằm ngoài mặt nạ %d)\", vcType, id.VCTypeMask)\n\t\t}\n\t}\n\tif err := a.assertStartIsNext(ctx, issuer.Address, start); err != nil {\n\t\treturn err\n\t}\n\tif existing",
     "\t\tif id.VCTypeMask&vcType == 0 && false {\n\t\t\treturn httpx.Forbidden(\"Đơn vị không được cấp loại văn bằng này (vcType %d nằm ngoài mặt nạ %d)\", vcType, id.VCTypeMask)\n\t\t}\n\t}\n\tif err := a.assertStartIsNext(ctx, issuer.Address, start); err != nil {\n\t\treturn err\n\t}\n\tif existing"),
    ("P3o-check-writes-db", "unit-Go+contract-Go", "backend-go/internal/handlers/batch.go",
     "\t// Lô tổng hợp chỉ để planItems đọc dải, gốc và đơn vị; không bao giờ được ghi.\n",
     "\tif err := a.Store.InsertBatch(ctx, &db.VCBatch{MerkleRoot: root, IssuerAddress: issuer.Address, IssuerDID: issuer.DID, VCType: vcType,\n\t\tStart: start, Count: count, AnchorTxHash: \"0x\" + strings.Repeat(\"00\", 32), AnchoredAt: time.Now()}); err != nil {\n\t\treturn err\n\t}\n"),
    ("P3o-ba-no-dedupe", "unit-Go+contract-Go", "backend-go/internal/handlers/auth.go",
     "\t\tif !seen[addr] {\n", "\t\tif true || !seen[addr] {\n"),
    ("P3o-ba-per-address-query", "unit-Go", "backend-go/internal/handlers/auth.go",
     "\tfound, err := a.Store.EntitiesByAddresses(r.Context(), addrs)\n\tif err != nil {\n\t\treturn err\n\t}\n",
     "\tfound := map[string]*db.Entity{}\n\tfor _, one := range addrs {\n\t\tm, err := a.Store.EntitiesByAddresses(r.Context(), []string{one})\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t\tfor k, v := range m {\n\t\t\tfound[k] = v\n\t\t}\n\t}\n"),
    ("P3o-ba-cap-129", "unit-Go+contract-Go", "backend-go/internal/handlers/auth.go",
     "const maxEntityLookup = 128\n", "const maxEntityLookup = 129\n"),
    # 145.66 (xac nhan 145.64/145.65): dang nhap doc get_identity TUOI; Fresh ghi lai dem.
    ("V3-login-cached-read", "unit-Go+rotate-Go", "backend-go/internal/handlers/accountkey.go",
     "a.Chain.GetIdentityFresh(ctx, e.Address)", "a.Chain.GetIdentity(ctx, e.Address)"),
    ("V3-identity-fresh-uses-cache", "unit-Go+rotate-Go", "backend-go/internal/chain/views.go",
     "\tif c.offline != nil {\n\t\treturn c.offline.identity(ctx, addr), nil\n\t}\n\treturn c.fetchIdentity(ctx, addr)\n}\n\n// fetchIdentity",
     "\tif c.offline != nil {\n\t\treturn c.offline.identity(ctx, addr), nil\n\t}\n\tif v, ok := c.identities.get(addr); ok {\n\t\tcp := *v.(*Identity)\n\t\treturn &cp, nil\n\t}\n\treturn c.fetchIdentity(ctx, addr)\n}\n\n// fetchIdentity"),
    ("V3-identity-fresh-no-cache-write", "unit-Go+rotate-Go", "backend-go/internal/chain/views.go",
     "\treturn c.fetchIdentity(ctx, addr)\n}\n\n// fetchIdentity",
     "\tid, err := c.fetchIdentity(ctx, addr)\n\tc.identities.clear()\n\treturn id, err\n}\n\n// fetchIdentity"),
    # 23/12/2026: ca chuyen tu api/e2e.mjs (da xoa) sang security-regression.mjs; moi ca do khi go dung rao cua no.
    ("G-mig-challenge-once", "sec-Go", "backend-go/internal/services/store.go",
     "WHERE nonce = $1 AND used = FALSE AND expires_at > now()", "WHERE nonce = $1 AND expires_at > now()"),
    ("G-mig-auth-signature", "sec-Go", "backend-go/internal/handlers/auth.go",
     "\tif !auth.VerifySignature(pub, auth.ChallengeMessage(address, body.Nonce), signature) {",
     "\tif false && !auth.VerifySignature(pub, auth.ChallengeMessage(address, body.Nonce), signature) {"),
    ("G-mig-jwt-signature", "sec-Go", "backend-go/internal/auth/jwt.go",
     "\t_, err := jwt.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {\n\t\tif _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {\n\t\t\treturn nil, httpx.Unauthorized(\"Thuật toán ký token không được chấp nhận\")\n\t\t}\n\t\treturn []byte(secret), nil\n\t}, jwt.WithValidMethods([]string{\"HS256\"}))\n",
     "\t_, _, err := jwt.NewParser(jwt.WithValidMethods([]string{\"HS256\"})).ParseUnverified(token, &c)\n\t_ = secret\n"),
    ("G-mig-lookup-address", "sec-Go", "backend-go/internal/handlers/lookup.go",
     "\tcase reLookupAddr.MatchString(q):", "\tcase false && reLookupAddr.MatchString(q):"),
    ("G-mig-lookup-unknown", "sec-Go", "backend-go/internal/handlers/lookup.go",
     'Không nhận diện được định danh — hãy nhập DID, địa chỉ ví, CID hoặc mã VC', 'Không nhận diện được định danh'),
    ("G-mig-stats-dids", "sec-Go", "backend-go/internal/handlers/handlers.go",
     '"dids":              ov.DIDActive + ov.DIDSuspended + ov.DIDRevoked,', '"dids":              ov.DIDSuspended + ov.DIDRevoked,'),
    ("G-mig-didsave-owner", "sec-Go", "backend-go/internal/handlers/did.go",
     "\tif did != e.DID {\n\t\treturn httpx.BadRequest(\"DID không khớp với tài khoản đang đăng nhập\")",
     "\tif false && did != e.DID {\n\t\treturn httpx.BadRequest(\"DID không khớp với tài khoản đang đăng nhập\")"),
    # Ca "offline: quyen issuer doc tu CSDL nen KHONG bi chan 403, than hop le nhan 201" cua e2e.mjs da co o full-flow.mjs
    # ("Issuer cap lo 1 VC ... 201"); muc nay chung minh full-flow do khi offline van chan issuer.
    ("G-mig-offline-issuer-blocked", "flow-Go", "backend-go/internal/middleware/middleware.go",
     "\t\tif !ok {\n\t\t\tswitch kind {", "\t\tif true || !ok {\n\t\t\tswitch kind {"),
    ("G-mig-cid-nonempty", "sec-Go", "backend-go/internal/httpx/validate.go",
     '\tif v == "" {\n\t\treturn "", BadRequest("%s: CID không được rỗng", field)\n\t}\n', ""),
]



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


def sha(path):
    return hashlib.sha256(open(os.path.join(ROOT, path), "rb").read()).hexdigest()


def psql(sql):
    subprocess.run(["docker", "exec", "-i", "vnu_trust_postgres", "psql", "-q", "-v", "ON_ERROR_STOP=1",
                    "-U", "vnu_trust", "-d", "postgres", "-c", sql], check=True, capture_output=True)


def fresh_db():
    psql(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
    psql(f"CREATE DATABASE {DB}")
    with open(os.path.join(ROOT, "db/schema.sql"), "rb") as f:
        subprocess.run(["docker", "exec", "-i", "vnu_trust_postgres", "psql", "-q", "-v", "ON_ERROR_STOP=1",
                        "-U", "vnu_trust", "-d", DB], stdin=f, check=True, capture_output=True)


def contract_address():
    """Dia chi goi v3 cua fullnode gia (tests/fakes/fake-chain-v3.mjs, REAL_PKG) giong scripts/test.sh; ep bang TEST_CONTRACT_ADDRESS."""
    v = os.environ.get("TEST_CONTRACT_ADDRESS", "").strip()
    if not v:
        r = subprocess.run(["node", "--input-type=module", "-e",
                            'import { REAL_PKG } from "./fakes/fake-chain-v3.mjs"; console.log(REAL_PKG)'],
                           cwd=os.path.join(ROOT, "tests"), capture_output=True, text=True)
        v = r.stdout.strip()
    if not re.fullmatch(r"0x[0-9a-f]{64}", v):
        sys.exit(f"khong xac dinh duoc dia chi goi v3 (REAL_PKG): {v!r} {r.stderr.strip()[-200:] if not os.environ.get('TEST_CONTRACT_ADDRESS') else ''}")
    return v


def db_password():
    """Nhu scripts/test.sh: worktree khong co backend-go/.env nen run.sh khong tu doc duoc; lay tu $ROOT/.env neu moi truong chua dat."""
    if os.environ.get("DB_PASSWORD"):
        return os.environ["DB_PASSWORD"]
    try:
        for line in open(os.path.join(ROOT, ".env")):
            if line.startswith("DB_PASSWORD="):
                return line.strip().split("=", 1)[1]
    except OSError:
        pass
    return ""


def start(port, strict_mock, extra=None):
    env = dict(os.environ, DB_NAME=DB, PORT=str(port), LOG_LEVEL="warn",
               RATE_LIMIT_PER_MIN="100000", AUTH_RATE_LIMIT_PER_MIN="5000",
               REGISTER_RATE_PER_MIN="100000", REGISTER_TOTAL_PER_MIN="1000000", PUBLIC_CHAIN_RATE_PER_MIN="100000", PUBLIC_CHAIN_BURST="100000", PUBLIC_CHAIN_TOTAL_PER_MIN="1000000",
               **{f"{n}_RATE_PER_MIN": "0" for n in "WALLET AUTH_ADDR IPFS_READ BOX_READ BOX_CREATE ANSWER PIN PRESENTATION SHARE_VERIFY VERIFY_RECORD WRITE ITEMS".split()}, REGISTER_DAILY_TOTAL="0",
               VERIFY_ONCHAIN="true" if strict_mock else "false")
    # Vong 110 (tai cai o 116): dich vu doc backend-go/.env (goi local) con fullnode gia theo chain.env;
    # phai truyen CONTRACT_ADDRESS tu chain.env nhu scripts/test.sh, neu khong luot moc mock do 2/14.
    env["CONTRACT_ADDRESS"] = contract_address()
    if db_password():
        env["DB_PASSWORD"] = db_password()
    # worktree khong co backend-go/.env nen khong co JWT_SECRET: dat ngau nhien nhu scripts/test.sh (tx-binding/key-rotation tu doc qua DB, khong can biet bi mat).
    env.setdefault("JWT_SECRET", os.urandom(48).hex())
    # Vong 121: backend-go/.env nay co the mang IPFS_PROVIDER=pinata + PINATA_JWT THAT (nguoi dung chep tu Render);
    # moi luot dot bien phai dung kho gia, neu khong /ipfs/pin se ghi len Pinata that. Muc "pin-*" ghi de qua `extra`.
    env["IPFS_PROVIDER"] = "mock"
    env["PINATA_JWT"] = ""
    if strict_mock:
        env["CHAIN_FULLNODE"] = f"http://localhost:{4099 + PO}/v1"
    if extra:
        env.update(extra)
    p = subprocess.Popen(["./run.sh"], cwd=os.path.join(ROOT, "backend-go"), env=env, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    for _ in range(240):
        try:
            urllib.request.urlopen(f"http://localhost:{port}/health", timeout=1)
            return p
        except Exception:
            if p.poll() is not None:
                return None  # khong bien dich / khong khoi dong duoc
            time.sleep(0.5)
    stop(p)
    return None


def stop(p):
    if p and p.poll() is None:
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)


SCRIPTS = {"flow": "full-flow.mjs", "sec": "security-regression.mjs", "tamper": "tamper-check.mjs", "ttl": "share-ttl.mjs", "vpr": "vp-request.mjs", "pair": "pairing.mjs",
           "inbox": "inbox.mjs", "gd5": "batch-check-audit.mjs", "contract": "contract.mjs", "pagination": "pagination.mjs"}
TESTS = os.path.join(ROOT, "tests")


KIND_ORDER = ["unit", "contract", "pagination", "signed", "rotate", "mock", "flow", "sec", "tamper", "ttl", "vpr", "pair", "watch", "spam", "inbox", "gd5", "pin"]


def run_tests(kind):
    """True = bo test XANH. kind co "+" (vd. "unit-Go+mock-Go"): chay lan luot (re truoc); do o bo nao thi dung ngay."""
    if "+" in kind:
        parts = sorted(kind.split("+"), key=lambda k: KIND_ORDER.index(k.split("-")[0]))
        last = ""
        for k in parts:
            ok = run_tests(k)
            last = f"[{k}] " + getattr(run_tests, "last", "")
            if ok is None:
                run_tests.last = last
                return None
            if not ok:
                run_tests.last = last
                return False
        run_tests.last = last
        return True
    return _run_one(kind)


def _run_one(kind):
    fresh_db()
    p = None
    try:
        group = kind.split("-")[0]
        if group == "unit":  # go test cua chinh backend Go (vd. TestCanApply), khong can dich vu
            r = subprocess.run(["go", "test", "-count=1", "./..."], cwd=os.path.join(ROOT, "backend-go"),
                               env=dict(os.environ, GOFLAGS="-mod=mod"), capture_output=True, text=True)
        elif group == "watch":  # chain-watch.mjs tu bat dich vu (ban build tu cay dang bi dot bien) tren CSDL rieng <DB>_cw
            pw = db_password()
            r = subprocess.run(["node", "api/chain-watch.mjs"], cwd=TESTS, env=dict(os.environ, DB_NAME=DB, MUT_PORT_OFFSET=str(PO), **({"DB_PASSWORD": pw} if pw else {})),
                               capture_output=True, text=True)
        elif group == "spam":  # spam-limits.mjs tu bat dich vu tren CSDL rieng <DB>_sp (bo pha E: cho luot don moi phut)
            pw = db_password()
            r = subprocess.run(["node", "api/spam-limits.mjs", "A", "B", "C", "D", "F", "G"], cwd=TESTS, env=dict(os.environ, DB_NAME=DB, MUT_PORT_OFFSET=str(PO), **({"DB_PASSWORD": pw} if pw else {})),
                               capture_output=True, text=True)
        elif group == "pin":
            fake = f"http://127.0.0.1:{4192 + PO}"
            p = start(4013 + PO, False, {"IPFS_PROVIDER": "pinata", "PINATA_JWT": "fake-jwt-test",
                                    "PINATA_API_URL": fake, "IPFS_GATEWAY": fake + "/ipfs"})
            if not p:
                return None
            r = subprocess.run(["node", "api/pinata-check.mjs"], cwd=TESTS,
                               env=dict(os.environ, API_BASE=f"http://localhost:{4013 + PO}/api", DB_NAME=DB, PINATA_PORT=str(4192 + PO)),
                               capture_output=True, text=True)
        elif group in SCRIPTS:
            p = start(4011 + PO, False)
            if not p:
                return None
            r = subprocess.run(["node", f"api/{SCRIPTS[group]}"], cwd=TESTS,
                               env=dict(os.environ, API_BASE=f"http://localhost:{4011 + PO}/api", DB_NAME=DB),
                               capture_output=True, text=True)
        elif group in ("mock", "signed", "rotate"):
            p = start(4096 + PO, True)
            if not p:
                return None
            script, base = {"mock": ("tx-binding.mjs", "GO_BASE"), "signed": ("status-signed.mjs", "API_BASE"),
                            "rotate": ("key-rotation.mjs", "API_BASE")}[group]
            r = subprocess.run(["node", f"api/{script}"], cwd=TESTS,
                               env={**os.environ, "MOCK_PORT": str(4099 + PO), "DB_NAME": DB, base: f"http://localhost:{4096 + PO}/api"},
                               capture_output=True, text=True)
        else:
            raise SystemExit(f"loai test la: {kind}")
        tail = [l for l in r.stdout.splitlines() if "FAIL" in l or "LỆCH" in l][:3]
        run_tests.last = (r.stdout.strip().splitlines() or ["?"])[-1] + (" | " + " | ".join(tail) if tail else "")
        return r.returncode == 0
    finally:
        stop(p)


def main():
    if db_password():   # bo kiem thu node (vd. inbox.mjs tu dung backend rieng) can DB_PASSWORD nhu scripts/test.sh
        os.environ.setdefault("DB_PASSWORD", db_password())
    if "--kiem-mau" in sys.argv[1:]:
        return _guard.kiem_mau("backend", [(m[0], os.path.join(ROOT, m[2]), [(m[3], m[4])]) for m in MUTATIONS])
    _guard.startup()
    sys.stdout.reconfigure(line_buffering=True)
    args = [a for a in sys.argv[1:] if a != "--list"]
    chosen = shard([m for m in MUTATIONS if not args or m[0] in args])
    if "--list" in sys.argv[1:]:
        print("\n".join(m[0] for m in chosen))
        return 0
    started = ensure_db()
    try:
        return run(chosen)
    finally:
        if started:
            # Chi tat khi CHINH script nay da bat; docker compose stop (khong down, khong -v): giu nguyen volume/CSDL.
            subprocess.run(["docker", "compose", "stop"], cwd=ROOT, capture_output=True)
            print("da tat lai Postgres", flush=True)


def pg_ready():
    r = subprocess.run(["docker", "exec", "vnu_trust_postgres", "pg_isready", "-h", "127.0.0.1", "-U", "vnu_trust"], capture_output=True)
    return r.returncode == 0


def ensure_db():
    """Postgres khong chay -> `docker compose up -d` trong ROOT, cho pg_isready <= 120 s. Tra ve True neu CHINH script nay vua bat.
    Chi dung toi CSDL vnu_trust_mut (fresh_db/psql), khong bao gio xoa volume."""
    if pg_ready():
        return False
    if os.environ.get("MUT_NO_COMPOSE"):   # song-song.py: ban sao cay KHONG duoc docker compose (bai hoc #37/#39); Postgres do nguoi goi bat
        sys.exit("Postgres chua chay va MUT_NO_COMPOSE dat: khong tu bat tu ban sao cay")
    print("Postgres chua chay: bat bang docker compose up -d ...", flush=True)
    r = subprocess.run(["docker", "compose", "up", "-d"], cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"khong bat duoc Postgres (Docker chay chua?): {r.stderr.strip()[-300:]}")
    for _ in range(120):
        if pg_ready():
            print("Postgres san sang", flush=True)
            return True
        time.sleep(1)
    subprocess.run(["docker", "compose", "stop"], cwd=ROOT, capture_output=True)
    sys.exit("Postgres khong san sang sau 120 s (da tat lai)")


def baseline(kinds):
    """Luot moc cac loai test tren ma goc (chua sua). Tra ve (True, "") hoac (False, ten loai do + dong cuoi). Co thu lai MOT lan (dong ho WSL, bai hoc #35)."""
    kinds = sorted({k for kk in kinds for k in kk.split('+')}, key=lambda k: KIND_ORDER.index(k.split('-')[0]))
    print("== Luot moc (chua sua) ==", flush=True)
    for k in kinds:
        ok = run_tests(k)
        if ok is False:   # ca thoi gian (full-flow 5c cho 3,5 s) lech theo dong ho WSL (bai hoc #35): thu lai MOT lan
            print(f"  {k:8} do lan 1 ({run_tests.last[:100]}) -> thu lai mot lan", flush=True)
            ok = run_tests(k)
        print(f"  {k:8} {'XANH' if ok else 'DO/LOI'}  {run_tests.last if ok is not None else 'khong khoi dong'}", flush=True)
        if not ok:
            return False, f"{k}: {run_tests.last if ok is not None else 'khong khoi dong'}"
    return True, ""


def run_item(mid, kind, path, old, new):
    """Dot bien MOT muc (dung chung voi core.py). Tra ve (ket qua, ca bat, chi tiet); ca bat = cac dong FAIL dau tien cua bo test."""
    full = os.path.join(ROOT, path)
    before = sha(path)
    src, why = _guard.mutated_text(full, [(old, new)])
    if why:
        return "KHONG-AP-DUNG", [], why
    with _guard.mutate("backend", full, src.encode("utf-8")):
        ok = run_tests(kind)
    last = run_tests.last if ok is not None else ""
    if sha(path) != before:
        return "LOI-KHOI-PHUC", [], path
    if ok is None:
        return "KHONG-KHOI-DONG", [], "dich vu khong khoi dong"
    if ok:
        return "SONG-SOT", [], last
    if "[build failed]" in last:
        return "KHONG-BIEN-DICH", [], last      # dot bien viet hong, khong co ca nao truot: khong tinh la bi bat
    return "BI-BAT", [x.strip() for x in last.split(" | ")[1:]] or [last], last


def run(chosen):
    ok, why = baseline([m[1] for m in chosen])
    if not ok:
        print("Moc khong xanh — dung lai, ket qua dot bien se vo nghia.")
        return 2
    bad = 0
    spent = 0.0
    print("\n== Dot bien ==", flush=True)
    for i, (mid, kind, path, old, new) in enumerate(chosen, 1):
        t0 = time.time()
        verdict, ca, det = run_item(mid, kind, path, old, new)
        bad += verdict != "BI-BAT"
        dt = time.time() - t0
        spent += dt
        print(f"[{i}/{len(chosen)}] {mid:22} {verdict:15} sha {sha(path)[:12]} = khoi phuc  {det} | {dt:.0f}s — ước còn ~{eta(i, len(chosen), spent)} phút", flush=True)
    psql(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
    print(f"\n{len(chosen) - bad}/{len(chosen)} dot bien bi bat")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
