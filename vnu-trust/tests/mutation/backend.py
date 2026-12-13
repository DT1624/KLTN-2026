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
import hashlib, os, signal, subprocess, sys, time, urllib.request
import _guard

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DB = "vnu_trust_mut"
GO_REVIEW = "backend-go/internal/handlers/review.go"
GO_CLIENT = "backend-go/internal/chain/client.go"

# (id, loai test, tep, nguyen van, thay bang)
MUTATIONS = [
    # Goi v2 (25/11/2026): cac muc nham ma v1 (VCBatchProcessedEvent, VCReplacedEvent, on_chain_vc_id, noi lien
    # ket /replacement) da duoc thay bang muc tuong duong v2 (StatusChangedEvent theo chi so, VCReissuedEvent,
    # get_status_list, get_status cua chi so cu); muc "link-recheck" bo vi tuyen /replacement khong con.
    ("G-batch-event", "mock-Go", GO_REVIEW,
     "if changedIdx, err = a.batchChangedIndices(tx, issuerAddr, b.Action); err != nil {",
     "if changedIdx, err = func() (map[int]bool, error) { _ = tx; return nil, nil }(); err != nil {"),
    ("G-u64s-arg", "mock-Go", GO_CLIENT,
     '\t\treturn strings.Join(got, ",") == want.Val', "\t\treturn true"),
    ("G-batch-recheck", "mock-Go", GO_REVIEW,
     "if !a.Chain.Offline() && chainStateOf(rev, sus, idx) != target {",
     "if !a.Chain.Offline() && chainStateOf(rev, sus, idx) != target && false {"),
    ("G-reissue-event", "mock-Go", GO_REVIEW,
     'return httpx.BadRequest("Giao dịch không phát VCReissuedEvent khớp văn bằng cũ và mới")', "_ = 0"),
    ("G-reissue-old-revoked", "mock-Go", GO_REVIEW,
     "if st := a.Chain.GetStatus(ctx, old.IssuerAddress, *old.StatusIndex); st == nil || !st.Revoked {", "if false {"),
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
    ("G-envelope-extra-keys", "sec-Go", "backend-go/internal/handlers/envelope.go",
     '\tif strings.Join(got, ",") != strings.Join(want, ",") {', "\tif false {"),
    # 137.9: /ipfs/pin khong con nhan blob/phong bi nen security-regression khong con duong toi gateway; share-ttl.mjs (5) chen thang ipfs_objects.
    ("G-gateway-guard", "ttl-Go", "backend-go/internal/handlers/handlers.go",
     "\tif !isPublicPinned(v) {", "\tif false {"),
    ("G-step7-merkle", "tamper-Go", "backend-go/internal/handlers/verify.go",
     "if err != nil || !merkle.VerifyProof(leaf, vc.MerkleProof, *vc.MerkleRoot) {",
     "if err != nil || (false && !merkle.VerifyProof(leaf, vc.MerkleProof, *vc.MerkleRoot)) {"),
    ("G-step7-statusidx", "tamper-Go", "backend-go/internal/handlers/verify.go",
     "\t\t\tif !statusEntriesMatch(doc, *vc.StatusIndex) {\n\t\t\t\treturn\n\t\t\t}\n", ""),
    ("G-step7-root", "mock-Go", "backend-go/internal/handlers/verify.go",
     "intact[i] = rec != nil && rec.Issuer == vc.IssuerAddress && rec.VCType == vc.VCType",
     "intact[i] = true || (rec != nil && rec.Issuer == vc.IssuerAddress && rec.VCType == vc.VCType)"),
    # Vong 44 (ban sua ra soat v2): moi rao M-1 / M-3 / L-1 phai co ca tx-binding chuyen do khi go rao.
    ("G-m3-signature", "mock-Go", "backend-go/internal/handlers/verify.go",
     "if !auth.VerifySignature(key, auth.CanonicalJSON(disclosure.Content(doc)), vc.ProofValue) {", "if false && !auth.VerifySignature(key, auth.CanonicalJSON(disclosure.Content(doc)), vc.ProofValue) {"),
    ("G-free-used-bit", "mock-Go", "backend-go/internal/handlers/status.go",
     "\t\t\t\ttaken[i] = true\n\t\t\t\tsetBits++", "\t\t\t\tsetBits++"),
    # Vong 51: P-1 (loi fullnode o phep kiem quyen -> 502, khong 403 nham, khong dem loi; buoc 6 bao khong doc duoc)
    # va P-2 (thu hoi ca lo: V2 hoi lai chuoi; batch.revoked null khi khong doc duoc, khong noi doi la false).
    ("G-p1-role-cache-err", "mock-Go", "backend-go/internal/middleware/middleware.go",
     "\tif err != nil {\n\t\treturn false, err\n\t}\n\troleCache.Store(key, roleEntry{ok: ok, at: time.Now()})",
     "\tif err != nil {\n\t\tok = false\n\t}\n\troleCache.Store(key, roleEntry{ok: ok, at: time.Now()})"),
    ("G-p2-revokeroot-recheck", "mock-Go", GO_REVIEW,
     "if onChain == nil || !onChain.Revoked {", "if (onChain == nil || !onChain.Revoked) && false {"),
    ("G-p1-step6-catch", "mock-Go", "backend-go/internal/handlers/verify.go",
     "\t\t\tif ierr != nil {\n\t\t\t\tissuerReadFailed = true\n\t\t\t}\n",
     "\t\t\t_ = ierr\n"),
    # Vong 52 (P-3): chiu duoc 429/503 cua fullnode cong khai. Khong co muc "thu lai ca ghi" vi backend khong gui
    # POST /transactions (giao dich do trinh duyet gui) nen khong co duong ghi nao qua rpc de test dung toi.
    ("G-p3-no-retry", "mock-Go", GO_CLIENT,
     "\tmaxAttempts = 3\n", "\tmaxAttempts = 1\n"),
    ("G-p3-sem-cap", "mock-Go", GO_CLIENT,
     "maxConcurrentRPC = 4", "maxConcurrentRPC = 64"),
    ("G-p3-wait-cap", "mock-Go", GO_CLIENT,
     "maxRetryWait = 3 * time.Second", "maxRetryWait = 30 * time.Second"),
    ("G-p3-after-cap", "mock-Go", GO_CLIENT,
     "maxRetryAfter = 2 * time.Second", "maxRetryAfter = 20 * time.Second"),
    ("G-batch-skip-revoked", "unit-Go", GO_REVIEW,
     '\tif vc.Status == "revoked" {\n\t\treturn false\n\t}\n\tif target == "revoked" {',
     '\tif target == "revoked" {'),
    # GD3 (DESIGN_HOLDER_CUSTODY C4/C5): kho chia se co han. share-ttl.mjs phai do khi go tung rao.
    ("G-share-revoke-delete", "ttl-Go", "backend-go/internal/services/presentation.go",
     '\tif _, err := tx.Exec(ctx, `DELETE FROM share_blobs WHERE token = $1`, token); err != nil {\n\t\treturn "", err\n\t}\n', ""),
    ("G-share-expire-delete", "ttl-Go", "backend-go/internal/services/presentation.go",
     '\tif _, err := s.DB.Pool.Exec(ctx, `DELETE FROM share_blobs WHERE token = $1`, token); err != nil {\n\t\treturn nil, nil, err\n\t}\n', ""),
    # 12/12/2026: yeu cau xac minh (hop tra loi mu). vp-request.mjs / vprequest_test.go phai do khi go tung rao.
    ("VPR-once", "vpr-Go", "backend-go/internal/services/vprequest.go", "WHERE id = $1 AND blob IS NULL AND expires_at > now()`", "WHERE id = $1 AND expires_at > now()`"),
    ("VPR-answer-expiry", "vpr-Go", "backend-go/internal/services/vprequest.go", "AND blob IS NULL AND expires_at > now()`", "AND blob IS NULL`"),
    ("VPR-read-keeps-row", "vpr-Go", "backend-go/internal/services/vprequest.go",
     "`DELETE FROM vp_requests WHERE id = $1 AND read_hash = $2 AND blob IS NOT NULL AND expires_at > $3\n\t\t RETURNING blob`",
     "`SELECT blob FROM vp_requests WHERE id = $1 AND read_hash = $2 AND blob IS NOT NULL AND expires_at > $3`"),
    ("VPR-read-secret", "vpr-Go", "backend-go/internal/handlers/vprequest.go", "if !ackSecretMatches(secret, want) {", "if false && !ackSecretMatches(secret, want) {"),
    ("VPR-read-expiry", "vpr-Go", "backend-go/internal/handlers/vprequest.go", "if blob == nil && expired {", "if false && expired {"),
    ("VPR-no-grace", "vpr-Go", "backend-go/internal/services/vprequest.go", "id, readHash, time.Now().Add(-vpAnswerGrace)).Scan", "id, readHash, time.Now()).Scan"),
    ("VPR-grace-forever", "vpr-Go", "backend-go/internal/services/vprequest.go", "id, readHash, time.Now().Add(-vpAnswerGrace)).Scan", "id, readHash, time.Now().Add(-24*vpAnswerGrace)).Scan"),
    ("VPR-purge-in-grace", "vpr-Go", "backend-go/internal/services/vprequest.go", "expires_at < $1`, time.Now().Add(-vpAnswerGrace))", "expires_at < $1`, time.Now())"),
    ("VPR-purge-slow", "vpr-Go", "backend-go/cmd/server/main.go", "time.NewTicker(time.Minute)", "time.NewTicker(time.Hour)"),
    ("VPR-open-cap", "vpr-Go", "backend-go/internal/handlers/vprequest.go", "if n >= maxOpenVPRequests {", "if false && n >= maxOpenVPRequests {"),
    ("VPR-read-keeps-slot", "vpr-Go", "backend-go/internal/handlers/vprequest.go", "\t\ta.vpOpen.release(id)\n\t\tout = blob\n", "\t\tout = blob\n"),
    ("VPR-create-fail-keeps-slot", "unit-Go", "backend-go/internal/handlers/vprequest.go", "\t\t\ta.vpOpen.release(id)\n", "\t\t\t_ = id\n"),
    ("VPR-conflict-frees-slot", "unit-Go", "backend-go/internal/handlers/vprequest.go", "if !errors.As(err, &he) || he.Status != http.StatusConflict {", "if !errors.As(err, &he) || he != nil {"),
    ("VPR-purge-never-wakes", "unit-Go", "backend-go/internal/services/vprequest.go", "\tdefer s.vpEmpty.Store(false)", "\t_ = s.vpEmpty.Load()"),
    ("SL-serve-before-valid", "unit-Go", "backend-go/internal/handlers/status_signed.go", "&& !now.Before(s.validFrom)", ""),
    ("VPR-create-auth", "vpr-Go", "backend-go/internal/handlers/router.go", "noStore(authed(a.CreateVPRequest))", "noStore(httpx.Handler(a.CreateVPRequest))"),
    ("VPR-ttl-max", "unit-Go", "backend-go/internal/handlers/vprequest.go", "maxVPRequestTTL = 3600", "maxVPRequestTTL = 86400"),
    ("VPR-epk-len", "unit-Go", "backend-go/internal/handlers/vprequest.go", "} else if n != 32 {", "} else if n < 1 {"),
    ("VPR-roster-cache", "unit-Go", "backend-go/internal/handlers/roster.go", "strings.HasPrefix(r.URL.Path, vpRequestsPath)", "strings.HasPrefix(r.URL.Path, vpRequestsPath+\"-x\")"),
    # Vong 99: Cache-Control no-store cho tuyen chia se (share-ttl.mjs ca 1, 2c, 3, 4 phai do).
    ("G-share-nostore-get", "ttl-Go", "backend-go/internal/handlers/router.go",
     'mux.Handle("GET /api/verify/share/{token}", noStore(httpx.Handler(a.OpenShare)))',
     'mux.Handle("GET /api/verify/share/{token}", httpx.Handler(a.OpenShare))'),
    ("G-share-nostore-record", "ttl-Go", "backend-go/internal/handlers/router.go",
     'noStore(authed(a.VerifyAndRecord))', 'authed(a.VerifyAndRecord)'),
    # GD4 (59.3): hop thu mu, phong bi theo thu tu Go, 5b khong tu cap, tran 20 VC cua ban trinh bay.
    ("G-gd4-ack-hash", "inbox-Go", "backend-go/internal/handlers/inbox.go",
     "\tif !ackSecretMatches(secret, want) {",
     "\tif !ackSecretMatches(secret, want) && false {"),  # vong 90: ack don dung ackSecretMatches
    ("G-gd4-kid-not-tag", "mock-Go", "backend-go/internal/handlers/envelope.go",
     "\t		if !reInboxKid.MatchString(s) {", "\t		if false && !reInboxKid.MatchString(s) {"),
    ("G-gd4-kid-eq-tag", "mock-Go", "backend-go/internal/handlers/envelope.go",
     '\t	if role == "holder" && kid == inboxTag {', '\t	if role == "holder" {'),
    ("G-gd4-5b-self", "ttl-Go", "backend-go/internal/handlers/verify.go",
     "\t} else if s == vc.IssuerDID {", "\t} else if false && s == vc.IssuerDID {"),
    ("G-gd4-vp-cap20", "contract-Go", "backend-go/internal/handlers/verify.go",
     " || len(vcList) > 20 {", " {"),
    ("G-gd4-vp-min1", "contract-Go", "backend-go/internal/handlers/verify.go",
     "|| len(vcList) < 1 ", ""),
    # GD5 (59.7): E1 gom MOI loi (khong dung o loi dau), E3 chuoi bam audit (prev_hash, khoa tu van, bam detail),
    # E2 doi soat offline -> 409. gd5.mjs la bo kiem rieng; "parity" cho phep so TS/Go xen ke.
    ("G-gd5-e1-first-only", "gd5-Go", "backend-go/internal/handlers/credential.go",
     "\treturn problems, nil\n}\n\n// evString",
     "\tif len(problems) > 1 {\n\t\tproblems = problems[:1]\n\t}\n\treturn problems, nil\n}\n\n// evString"),
    ("G-gd5-e3-no-prevcheck", "gd5-Go", "backend-go/internal/services/audit.go",
     "prevHash != nil && rowHash != nil && *prevHash == expected &&", "prevHash != nil && rowHash != nil && (*prevHash == expected || true) &&"),  # giu `expected` dung de Go bien dich
    ("G-gd5-e3-no-lock", "gd5-Go", "backend-go/internal/services/audit.go",
     "\tif _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727274)`); err != nil {\n\t\treturn err\n\t}\n", ""),
    ("G-gd5-e2-offline", "contract-Go", "backend-go/internal/handlers/admin.go",
     "\tif a.Chain.Offline() {\n\t\treturn httpx.Conflict(\"Đối soát cần chế độ on-chain\")\n\t}\n\tctx := r.Context()\n\trows, err := a.Store.IndexedVCs(ctx)",
     "\tctx := r.Context()\n\trows, err := a.Store.IndexedVCs(ctx)"),
    # DESIGN_ROLE_UNIFY (62.10). Kind "pin-*": backend IPFS_PROVIDER=pinata + Pinata gia (pinata-check.mjs, cong 4012/4013, may chu gia :4192).
    ("G-pin-objects-read", "pin-Go", "backend-go/internal/services/ipfs.go",
     "\tif s.pool != nil {\n\t\tvar stored []byte", "\tif false && s.pool != nil {\n\t\tvar stored []byte"),
    ("G-pin-cid-check", "pin-Go", "backend-go/internal/services/ipfs.go",
     'if _, err := httpx.CID(pr.IpfsHash, "IpfsHash"); err != nil {', "if false {"),
    # 62.13: thong diep loi Pinata phai co than (nhu Go ipfs.go:139); ca 401/429/500 trong pinata-check so chinh xac.
    # S2 resolveRole: tx-binding (fullnode gia) T-A..T-E.
    ("G-role-no-root", "mock-Go", "backend-go/internal/handlers/role.go",
     "if root != \"\" && rootErr == nil && selfErr == nil && gotRoot == self {", "if false && root != \"\" && rootErr == nil && selfErr == nil && gotRoot == self {"),
    ("G-role-err-promote", "mock-Go", "backend-go/internal/handlers/role.go",
     'giữ vai trò CSDL", "address", e.Address, "err", err)\n\t\treturn e.Role\n\t}\n\twant := "holder"',   # is_active_admin loi
     'giữ vai trò CSDL", "address", e.Address, "err", err)\n\t\t_, _ = a.Store.UpdateEntityRole(ctx, e.Address, "issuer")\n\t\te.Role = "issuer"\n\t\treturn e.Role\n\t}\n\twant := "holder"'),
    # S1: DID phai DUNG BANG did:vnu:<dia chi>; ban dot bien nhan them doan giua. parity muc M.
    ("G-reg-did-prefix", "contract-Go", "backend-go/internal/handlers/auth.go",
     'if did != a.Cfg.DIDMethod+":"+address {',
     'if !(strings.HasPrefix(did, a.Cfg.DIDMethod+":") && strings.HasSuffix(did, ":"+address)) {'),
    # S3: /holder/* cho moi tai khoan da dang nhap; ban dot bien chi con holder.
    ("G-holder-only", "contract-Go", "backend-go/internal/handlers/router.go",
     'mux.Handle("GET /api/holder/shares", authed(a.HolderShares))', 'mux.Handle("GET /api/holder/shares", role(a.HolderShares, "holder"))'),
    # H2: nhan dem KY TU (khong dem byte) va kiem email (Go).
    ("G-label-bytes", "contract-Go", "backend-go/internal/handlers/auth.go",
     "if n := utf8.RuneCountInString(label); n < 2 || n > 120 {", "if n := len(label) + 0*utf8.RuneCountInString(label); n < 2 || n > 120 {"),
    ("G-email-unchecked", "contract-Go", "backend-go/internal/handlers/auth.go",
     "if body.Email != nil && !httpx.ValidEmail(*body.Email) {", "if false {"),
    # 66.3: pin kieu pinata phai ghi them ipfs_objects + dem (write-through); go khoi INSERT+dem thi pinata-check do.
    ("G-pin-writethrough", "pin-Go", "backend-go/internal/services/ipfs.go",
     '\ts.mu.Lock()\n\ts.cache[pr.IpfsHash] = cacheEntry{at: time.Now(), body: content}\n\ts.mu.Unlock()\n\tif s.pool != nil {\n\t\tif _, err := s.pool.Exec(ctx,\n\t\t\t`INSERT INTO ipfs_objects (cid, content) VALUES ($1, $2) ON CONFLICT (cid) DO NOTHING`,\n\t\t\tpr.IpfsHash, raw); err != nil {\n\t\t\tslog.Warn("không lưu được bản sao nội dung đã ghim vào CSDL", "err", err, "cid", pr.IpfsHash)\n\t\t}\n\t}\n\treturn &PinResult{CID: pr.IpfsHash, URL', '\treturn &PinResult{CID: pr.IpfsHash, URL'),
    # 92.8 (04/12/2026): D1 (thu hoi lo / DID->revoked chi root), D2 (UPDATE credentials khi thu hoi goc), tuyen gia han (C5/F4).
    # Rao nao cung phai co ca tx-binding (fullnode gia co trang thai) chuyen do khi go rao.
    ("G-d1-batch-root", "mock-Go", GO_REVIEW,
     "\tif err := a.assertRootAuthority(ctx, actor); err != nil {\n\t\treturn err\n\t}\n\tcount, err := a.Store.CountByMerkleRoot",
     "\tcount, err := a.Store.CountByMerkleRoot"),
    ("G-d1-did-root", "mock-Go", "backend-go/internal/handlers/delegation.go",
     '\tif body.Status == "revoked" {\n\t\tif err := a.assertRootAuthority(ctx, actor); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n', ""),
    ("G-d2-update", "mock-Go", "backend-go/internal/services/review.go",
     "\t\t  WHERE merkle_root = $1 AND status <> 'revoked'`, root, reason, txHash)", "\t\t  WHERE merkle_root = $1 AND false`, root, reason, txHash)"),
    # Tuyen gia han: sua RIENG cho renew_issuer (ham chung giu nguyen) nen chi ca gia han cua tx-binding bat duoc.
    ("G-renew-sender", "mock-Go", GO_CLIENT,
     "\tif got != want {\n\t\treturn nil, httpx.BadRequest(\"Người gửi giao dịch không khớp",
     "\tif got != want && !strings.HasSuffix(expectedFn, \"::renew_issuer\") {\n\t\treturn nil, httpx.BadRequest(\"Người gửi giao dịch không khớp"),
    ("G-renew-recheck", "mock-Go", "backend-go/internal/handlers/authority.go",
     'if info == nil || info.Status != "active" || info.ExpiresAt != expiresAt {', "if false {"),
    # Vong 116 (A1): GET /approvals/{cid} (GetApproval, handlers.go); nguyen van da doi chieu voi ma cua fixer.
    ("G-approval-type-guard", "contract-Go", "backend-go/internal/handlers/handlers.go",
     "\tif !ok || !isDelegationCredential(obj) {", "\tif !ok || obj == nil {"),  # 137.5: type chuoi HOAC mang; giu obj duoc dung de bien dich. Ca: 'JSON khac type -> 404' (chen thang CSDL)
    ("G-approval-cid-check", "contract-Go", "backend-go/internal/handlers/handlers.go",
     'func (a *API) GetApproval(w http.ResponseWriter, r *http.Request) error {\n\tcid, err := httpx.CID(r.PathValue("cid"), "cid")\n\tif err != nil {\n\t\treturn err\n\t}\n',
     'func (a *API) GetApproval(w http.ResponseWriter, r *http.Request) error {\n\tcid := r.PathValue("cid")\n\tvar err error\n'),
    ("G-approval-404-map", "contract-Go", "backend-go/internal/handlers/handlers.go",
     "he.Status >= 400 && he.Status < 500 {\n\t\t\treturn httpx.NotFound(notFound)", "he.Status >= 400 && he.Status < 500 && false {\n\t\t\treturn httpx.NotFound(notFound)"),
    # Vong 121: POST /did/update (did_update.go, Store.UpdateDID). Moi rao mot dot bien; ca bat: contract.mjs muc "/did/update", tx-binding.mjs khoi "/did/update".
    ("G-didupd-did-match", "contract-Go", "backend-go/internal/handlers/did_update.go",
     "\tif did != e.DID {", "\tif false && did != e.DID {"),                       # ca 'DID cua nguoi khac -> DID khong khop'
    ("G-didupd-key-same", "contract-Go", "backend-go/internal/handlers/did_update.go",
     "if !bytes.Equal(ka, kb) {", "if false && !bytes.Equal(ka, kb) {"),             # ca 'doi khoa -> khong duoc doi khoa'
    ("G-didupd-multikey-ctx", "contract-Go", "backend-go/internal/handlers/did_update.go",
     "if s, _ := c.(string); s == contextMultikey {", 'if s, _ := c.(string); s != "" {'),   # ca 'Multikey nhung thieu multikey/v1'
    # (Da GO G-didupd-multikey-nohex: tuong duong — Multikey co ca publicKeyHex lan publicKeyMultibase da bi validateNewDIDDoc
    # (~dong 153) va vmKeyBytes chan truoc; ca contract.mjs:208, :259. Khong con dot bien song sot.)
    # (Khong dot bien dong `mb["publicKeyMultibase"]; !has`: tuong duong — publicKeyHex da bi chan o tren va vmKeyBytes buoc DUNG MOT trong hai.)
    ("G-didupd-offline-version", "contract-Go", "backend-go/internal/handlers/did_update.go",
     "\t\tif int64(existing.Version) != expected {", "\t\tif false {"),   # ca 'expectedVersion lech chi muc -> 409'
    ("G-didupd-cid-current", "mock-Go", "backend-go/internal/handlers/did_update.go",
     "if oc.DocumentCID != cid || strings.ToLower(oc.DocumentHash) != hash {", "if false {"),   # ca 'giao dich cu khi chuoi co ban moi hon -> 409'
    ("G-didupd-version-lt", "mock-Go", "backend-go/internal/services/credential.go",
     "WHERE did=$1 AND entity_id=$2 AND version < $7 RETURNING", "WHERE did=$1 AND entity_id=$2 RETURNING"),   # ca 'phat lai cung giao dich -> 409'
    # Vong 121 (Data Integrity eddsa-jcs-2022). Moi rao mot dot bien.
    ("G-di-merkle-strip", "mock-Go", "backend-go/internal/handlers/verify.go",
     "merkle.LeafOf(auth.SHA3256Hex(disclosure.Content(doc)))", "merkle.LeafOf(auth.SHA3256Hex(doc))"),   # tx-binding 'DI VC nhung proof ... xanh' (la Merkle tren VC bo proof)
    # Tiet lo chon loc: bam va chu ky don vi cap tren ban khong co muc; phep 5c la phep chinh cho MOI van bang.
    ("G-sd-merkle-items", "tamper-Go", "backend-go/internal/handlers/verify.go",
     "merkle.LeafOf(auth.SHA3256Hex(disclosure.Content(doc)))", "merkle.LeafOf(auth.SHA3256Hex(dataintegrity.StripProof(doc)))"),
    ("G-sd-issuer-sig-items", "unit-Go", "backend-go/internal/handlers/verify.go",
     'dataintegrity.Verify(disclosure.Strip(doc), pub, "assertionMethod", vc.IssuerDID)', 'dataintegrity.Verify(doc, pub, "assertionMethod", vc.IssuerDID)'),
    ("G-sd-check-not-called", "tamper-Go", "backend-go/internal/handlers/verify.go",
     "if c, has := checkDisclosures(vpDoc); has {", "if c, has := checkDisclosures(vpDoc); has && false {"),
    ("G-sd-legacy-items", "unit-Go", "backend-go/internal/handlers/verify.go",
     'if !r.Selective && r.Problem == "" {', "if !r.Selective {"),
    ("G-sd-label", "unit-Go", "backend-go/internal/disclosure/disclosure.go",
     '[]byte(label + "\\x00" + s)', "[]byte(label + s)"),
    ("G-sd-digest-match", "unit-Go", "backend-go/internal/disclosure/disclosure.go",
     "if d, err := Digest(item); err != nil || !known[d] {", "if _, err := Digest(item); err != nil {"),
    ("G-sd-dup-name", "unit-Go", "backend-go/internal/disclosure/disclosure.go",
     "if seen[name] {", "if false {"),
    ("G-sd-override", "unit-Go", "backend-go/internal/disclosure/disclosure.go",
     "if _, dup := subj[name]; dup {", "if _, dup := subj[name]; dup && false {"),
    ("G-sd-order", "unit-Go", "backend-go/internal/disclosure/disclosure.go",
     "if !digestRe.MatchString(s) || s <= prev {", "if !digestRe.MatchString(s) || (false && s <= prev) {"),
    ("G-sd-limit", "unit-Go", "backend-go/internal/disclosure/disclosure.go",
     "if len(digests) > maxAttributes {", "if false {"),
    ("G-di-vm-check", "unit-Go", "backend-go/internal/dataintegrity/dataintegrity.go",
     'controllerDID == "" || vm != controllerDID+"#key-1"', 'false && (controllerDID == "" || vm != controllerDID+"#key-1")'),   # TestVerifyRejects 'verificationMethod khac DID'
    ("G-di-save-key", "contract-Go", "backend-go/internal/handlers/did_update.go",
     "|| !bytes.Equal(first, want)", "|| (false && !bytes.Equal(first, want))"),   # contract.mjs '/did/save: khoa VM[0] khac khoa tai khoan'
    # Vong 123: rao /did/update + /did/save (B1/B2/B3) va tung truong proof Data Integrity; moi rao mot dot bien.
    ('G-didupd-auth-same', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if !reflect.DeepEqual(existing.DocJSON["authentication"], doc["authentication"]) {',
     'if false {'),   # contract.mjs 'authentication doi -> khong duoc doi'
    ('G-didupd-assert-same', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if !reflect.DeepEqual(existing.DocJSON["assertionMethod"], doc["assertionMethod"]) {',
     'if false {'),   # contract.mjs 'assertionMethod doi'
    ('G-didupd-allowed-keys', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'docJson.assertionMethod: không được đổi so với bản trước")\n\t}\n\tfor k, v := range doc {\n\t\tif !didDocAllowedKeys[k] {',
     'docJson.assertionMethod: không được đổi so với bản trước")\n\t}\n\tfor k, v := range doc {\n\t\tif false && !didDocAllowedKeys[k] {'),   # contract.mjs 'khoa cap cao la (service)' o /did/update
    ('G-didupd-size', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if len(canon) > maxDIDDocBytes {',
     'if false {'),   # contract.mjs 'tai lieu > 256 KiB'
    ('G-didupd-profile-name', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if n := utf8.RuneCountInString(name); !ok || n < 1 || n > 120 {',
     'if n := utf8.RuneCountInString(name); false && (!ok || n < 1 || n > 120) {'),   # contract.mjs 'vnu:profile name rong / 121 ky tu'
    ('G-didupd-profile-grantedby', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if s, ok := p["grantedBy"].(string); !ok || !reLowerAddr.MatchString(s) {',
     'if s, ok := p["grantedBy"].(string); !ok || (false && !reLowerAddr.MatchString(s)) {'),   # contract.mjs 'vnu:profile grantedBy chu hoa'
    ('G-didupd-profile-version', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if _, ok := wholeNumber(p["roleVersion"], 1); !ok {',
     'if false {'),   # contract.mjs 'vnu:profile roleVersion 0'
    ('G-didupd-hash-first', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if got := auth.SHA3256String(canon); got != hash {',
     'if got := auth.SHA3256String(canon); false && got != hash {'),   # contract.mjs 'bam sai' + 'bam sai + id sai'
    ('G-didupd-args', 'mock-Go', 'backend-go/internal/handlers/did_update.go',
     'chain.ArgBytes(hash), chain.ArgU64(expected)}); err != nil {',
     'chain.ArgBytes(hash)}); err != nil {'),   # tx-binding 'expected_version trong giao dich khac -> tham so 3'
    ('G-didupd-readable', 'mock-Go', 'backend-go/internal/handlers/did_update.go',
     '\tif oc == nil {\n\t\treturn httpx.BadRequest("Không đọc được DID này trên chuỗi — không thể đối chiếu bản cập nhật")\n\t}',
     '\tif oc == nil {\n\t\toc = &chain.OnChainDID{Status: "active", Version: int(expected) + 1}\n\t}'),   # tx-binding 'resolve_did loi -> 400 Khong doc duoc DID'
    ('G-didupd-active', 'mock-Go', 'backend-go/internal/handlers/did_update.go',
     '\t\tif oc.Status != "active" {',
     '\t\tif false {'),   # tx-binding 'DID tren chuoi dang suspended'
    ('G-didupd-offline-active', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if existing.Status != "active" {',
     'if false {'),   # contract.mjs B3 'DID suspended -> 400'
    ('G-didsave-mb-len', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     '|| len(mb) > 60 {',
     '{'),   # contract.mjs B1 'multibase 200.000 ky tu: trung vi < 500 ms' (thong diep trung, chi thoi gian)
    ('G-didsave-one-vm', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if len(vms) != 1 {',
     'if false {'),   # contract.mjs B2 'VM 2 phan tu'
    ('G-didsave-auth-keyid', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if !reflect.DeepEqual(doc[k], []any{keyID}) {',
     'if false {'),   # contract.mjs B2 'authentication/assertionMethod khac [did#key-1]'
    ('G-didsave-vm-id', 'contract-Go', 'backend-go/internal/handlers/did_update.go',
     'if m["id"] != keyID || m["controller"] != did {',
     'if false {'),   # contract.mjs B2 'VM.id / VM.controller sai'
    ('G-di-vp-branch', 'mock-Go', 'backend-go/internal/handlers/verify.go',
     'if vpProof != nil && vpProof["type"] == dataintegrity.ProofType {',
     'if false && vpProof != nil && vpProof["type"] == dataintegrity.ProofType {'),   # tx-binding 'DI VP nhung proof authentication ... xanh'
    ('G-di-vp-pv', 'mock-Go', 'backend-go/internal/handlers/verify.go',
     'if pv, _ := vpProof["proofValue"].(string); pv != vp.ProofValue {',
     'if pv, _ := vpProof["proofValue"].(string); pv != vp.ProofValue && false {'),   # tx-binding 'DI VP proofValue != CSDL'
    ('G-di-vp-purpose', 'mock-Go', 'backend-go/internal/handlers/verify.go',
     'dataintegrity.Verify(vpDoc, pub, "authentication", vp.HolderDID)',
     'dataintegrity.Verify(vpDoc, pub, "assertionMethod", vp.HolderDID)'),   # tx-binding 'DI VP ... xanh' (purpose authentication bi doi)
    ('G-di-vc-branch', 'unit-Go', 'backend-go/internal/handlers/verify.go',
     'if proof != nil && proof["type"] == dataintegrity.ProofType {',
     'if false && proof != nil && proof["type"] == dataintegrity.ProofType {'),   # TestBindingProblem_DataIntegrity
    ('G-di-vc-purpose', 'mock-Go', 'backend-go/internal/handlers/verify.go',
     'dataintegrity.Verify(disclosure.Strip(doc), pub, "assertionMethod", vc.IssuerDID)',
     'dataintegrity.Verify(disclosure.Strip(doc), pub, "authentication", vc.IssuerDID)'),   # tx-binding 'DI VC ... xanh'
    ('G-di-type', 'unit-Go', 'backend-go/internal/dataintegrity/dataintegrity.go',
     'if proof["type"] != ProofType {',
     'if false {'),   # TestVerifyRejects 'type sai'
    ('G-di-cryptosuite', 'unit-Go', 'backend-go/internal/dataintegrity/dataintegrity.go',
     'if proof["cryptosuite"] != Cryptosuite {',
     'if false {'),   # TestVerifyRejects 'cryptosuite sai'
    ('G-di-created', 'unit-Go', 'backend-go/internal/dataintegrity/dataintegrity.go',
     'if _, err := time.Parse(time.RFC3339, created); err != nil {',
     'if false {'),   # TestVerifyRejects 'created sai dang'
    ('G-di-purpose', 'unit-Go', 'backend-go/internal/dataintegrity/dataintegrity.go',
     'if proof["proofPurpose"] != purpose {',
     'if false {'),   # TestVerifyRejects 'purpose sai'
    ('G-di-pv-z', 'unit-Go', 'backend-go/internal/dataintegrity/dataintegrity.go',
     'if !strings.HasPrefix(pv, "z") {',
     'if false {'),   # TestVerifyRejects "proofValue khong 'z'"
    ('G-di-sig-len', 'unit-Go', 'backend-go/internal/dataintegrity/dataintegrity.go',
     'if !ok || len(sig) != ed25519.SignatureSize {',
     'if !ok {'),   # TestVerifyRejects 'proofValue sai do dai'
    ('G-di-pv-len', 'unit-Go', 'backend-go/internal/dataintegrity/dataintegrity.go',
     'if len(pv) > 100 {',
     'if false {'),   # TestVerifyRejects 'proofValue > 100 ky tu' (B1)
    # 137.9 (137.5 #1): buoc "Van bang trong thoi han hieu luc" (verify.go timeProblem). Unit: TestTimeProblem; flow: full-flow.mjs muc 5c.
    ("G-time-until-parse", "unit-Go", "backend-go/internal/handlers/verify.go",
     "if t, ok := parseVCTime(until); !ok || !now.Before(t) {", "if t, ok := parseVCTime(until); ok && !now.Before(t) {"),   # TestTimeProblem 'validUntil sai/null' (+ 5c 'validUntil = null / sai dinh dang')
    ("G-time-until-eq", "unit-Go", "backend-go/internal/handlers/verify.go",
     "if t, ok := parseVCTime(until); !ok || !now.Before(t) {", "if t, ok := parseVCTime(until); !ok || now.After(t) {"),   # TestTimeProblem 'validUntil dung bang now => het han'
    ("G-time-from-parse", "unit-Go", "backend-go/internal/handlers/verify.go",
     'if t, ok := parseVCTime(doc["validFrom"]); !ok || t.After(now) {', 'if t, ok := parseVCTime(doc["validFrom"]); ok && t.After(now) {'),   # TestTimeProblem 'thieu/sai validFrom' (+ 5c 'thieu validFrom')
    ("G-time-from-future", "flow-Go", "backend-go/internal/handlers/verify.go",
     'if t, ok := parseVCTime(doc["validFrom"]); !ok || t.After(now) {', 'if t, ok := parseVCTime(doc["validFrom"]); !ok || (false && t.After(now)) {'),   # full-flow 5c 'validFrom o tuong lai' (Go unit cung do; chon flow de chung minh duong HTTP)
    ("G-time-from-eq", "unit-Go", "backend-go/internal/handlers/verify.go",
     'if t, ok := parseVCTime(doc["validFrom"]); !ok || t.After(now) {', 'if t, ok := parseVCTime(doc["validFrom"]); !ok || !t.Before(now) {'),   # TestTimeProblem 'validFrom dung bang now => dat'
    ("G-time-db-expired", "flow-Go", "backend-go/internal/handlers/verify.go",
     'effs[fetched[i].VCID].Status == "expired"', 'false'),   # full-flow 5c 'han theo CSDL da qua'
    ("G-time-empty-ids", "flow-Go", "backend-go/internal/handlers/verify.go",
     "len(ids) > 0 && timeOK == len(ids)", "timeOK == len(ids)"),   # full-flow 5c 'VC khong co id => 0/0 do'
    # 137.9 (137.5 #2): don phong bi CHUA NHAN (INBOX_UNCLAIMED_TTL_DAYS). inbox.mjs muc (7) tu chay hai tien trinh rieng (tick 1 s).
    ("G-unclaimed-delivered", "inbox-Go", "backend-go/internal/services/inbox.go",
     "WHERE delivered_at IS NULL AND created_at < now() - make_interval(days => $1)", "WHERE created_at < now() - make_interval(days => $1)"),   # inbox (7) 'da nhan / giu ho KHONG bi xoa'
    ("G-unclaimed-disable", "inbox-Go", "backend-go/cmd/server/main.go",
     "if cfg.InboxUnclaimedTTLDays > 0 {", "if true {"),   # inbox (7a) 'TTL=0 => tat'
    ("G-unclaimed-cfg-neg", "unit-Go", "backend-go/internal/config/config.go",
     "if err != nil || unclaimedDays < 0 {", "if err != nil {"),   # TestUnclaimedTTLDays 'am bi tu choi'
    # 137.9 (137.5 #3): GET /inbox/marks.
    ("G-marks-seq", "inbox-Go", "backend-go/internal/services/inbox.go",
     "min(seq) - 1", "min(seq)"),   # inbox (6) 'seq = min(seq) - 1' + 'quet after=seq tra hang dau thang'
    ("G-marks-param", "contract-Go", "backend-go/internal/handlers/inbox.go",
     '\tfor k := range r.URL.Query() {\n\t\treturn httpx.BadRequest("Tham số không được nhận: %s", k)\n\t}\n', ""),   # contract.mjs '/inbox/marks?x=1 -> 400' (+ TestInboxMarksRejectsUnknownParam)
    ("G-marks-cache", "inbox-Go", "backend-go/internal/handlers/inbox.go",
     "time.Since(inboxMarksAt) > inboxMarksTTL", "true"),   # inbox (6) 'bo dem 5 phut'
    # 137.9 (137.5 #6A): /ipfs/pin chi nhan DID Document hoac chung thu uy quyen.
    ("G-pin-type-guard", "contract-Go", "backend-go/internal/handlers/handlers.go",
     "if !isPublicPinned(body.JSON) && !isDelegationCredential(body.JSON) {", "if false {"),   # contract.mjs 'ghim JSON la / VC dang ro -> 400'
    ("G-pin-deleg-array", "contract-Go", "backend-go/internal/handlers/handlers.go",
     "\tcase []any:\n\t\tfor _, e := range t {", "\tcase []any:\n\t\tfor _, e := range t[:0] {"),   # contract.mjs 'ghim chung thu type dang mang -> 201' + TestIsDelegationCredential
    # 138.13 (1c): don phong bi xoa them content_hash (= '') cua van bang, giu proof_value. inbox.mjs muc (7) (hai duong: het han giu ho + chua nhan) va (8) (luoc do).
    ("G-purge-exp-no-clear", "inbox-Go", "backend-go/internal/services/inbox.go",
     "purge_after < now() RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '' WHERE vc_id IN (SELECT vc_id FROM del)`)",
     "purge_after < now() RETURNING vc_id)\n\t\t SELECT 1 FROM del`)"),
    ("G-purge-unc-no-clear", "inbox-Go", "backend-go/internal/services/inbox.go",
     "RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '' WHERE vc_id IN (SELECT vc_id FROM del)`, days)",
     "RETURNING vc_id)\n\t\t SELECT 1 FROM del`, days)"),
    ("G-purge-exp-clears-proof", "inbox-Go", "backend-go/internal/services/inbox.go",
     "purge_after < now() RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '' WHERE",
     "purge_after < now() RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '', proof_value = '' WHERE"),
    ("G-purge-unc-clears-proof", "inbox-Go", "backend-go/internal/services/inbox.go",
     "make_interval(days => $1) RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '' WHERE",
     "make_interval(days => $1) RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '', proof_value = '' WHERE"),
    ("G-purge-exp-clears-all", "inbox-Go", "backend-go/internal/services/inbox.go",
     "purge_after < now() RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '' WHERE vc_id IN (SELECT vc_id FROM del)`)",
     "purge_after < now() RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = ''`)"),
    ("G-purge-unc-clears-all", "inbox-Go", "backend-go/internal/services/inbox.go",
     "RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = '' WHERE vc_id IN (SELECT vc_id FROM del)`, days)",
     "RETURNING vc_id)\n\t\t UPDATE credentials SET content_hash = ''`, days)"),
    ("G-schema-unclaimed-idx", "inbox-Go", "db/schema.sql",
     "CREATE INDEX IF NOT EXISTS idx_vc_envelopes_unclaimed ON vc_envelopes(created_at) WHERE delivered_at IS NULL;\n", ""),   # inbox (8)
    ("G-schema-unclaimed-idx-full", "inbox-Go", "db/schema.sql",
     "ON vc_envelopes(created_at) WHERE delivered_at IS NULL;", "ON vc_envelopes(created_at);"),   # inbox (8): mat vi tu 'WHERE delivered_at IS NULL'
    # 138.19 (138.16): reasonCode u8 + ham *_coded. Bat boi contract.mjs (than/thu tu), unit (parseReasonFields, argMatches u8), tx-binding (ham coded, RCnn).
    ('G-rc-both', 'contract-Go', 'backend-go/internal/handlers/credential.go',
     'case f.Reason != nil && hasCode:', 'case f.Reason != nil && hasCode && false:'),   # contract.mjs 138.19 'cả hai trường -> 400'
    ('G-rc-none', 'contract-Go', 'backend-go/internal/handlers/credential.go',
     'case f.Reason == nil && !hasCode:', 'case f.Reason == nil && !hasCode && false:'),   # contract.mjs 138.19 'thiếu cả hai -> 400 Thiếu lý do'
    ('G-rc-upper', 'contract-Go', 'backend-go/internal/handlers/credential.go',
     'n < 0 || n > maxReasonCode', 'n < 0 || n > 255'),   # contract.mjs 138.19 'reasonCode 9 / 256 -> 400'
    ('G-rc-lower', 'contract-Go', 'backend-go/internal/handlers/credential.go',
     'n < 0 || n > maxReasonCode', 'n > maxReasonCode'),   # contract.mjs 138.19 'reasonCode -1 -> 400'
    ('G-rc-stored-text', 'contract-Go', 'backend-go/internal/handlers/credential.go',
     'if c.coded {\n\t\treturn fmt.Sprintf("RC%02d", c.code)\n\t}', 'if c.coded {\n\t\treturn c.text\n\t}'),   # contract.mjs 138.19 'stored() = RCnn'
    ('G-rc-both-unit', 'unit-Go', 'backend-go/internal/handlers/credential.go',
     'case f.Reason != nil && hasCode:', 'case f.Reason != nil && hasCode && false:'),   # TestParseReasonFields 'cả hai trường -> 400'
    ('G-rc-none-unit', 'unit-Go', 'backend-go/internal/handlers/credential.go',
     'case f.Reason == nil && !hasCode:', 'case f.Reason == nil && !hasCode && false:'),   # TestParseReasonFields 'thiếu cả hai -> 400 Thiếu lý do'
    ('G-rc-upper-unit', 'unit-Go', 'backend-go/internal/handlers/credential.go',
     'n < 0 || n > maxReasonCode', 'n < 0 || n > 255'),   # TestParseReasonFields 'reasonCode 9 / 256 -> 400'
    ('G-rc-lower-unit', 'unit-Go', 'backend-go/internal/handlers/credential.go',
     'n < 0 || n > maxReasonCode', 'n > maxReasonCode'),   # TestParseReasonFields 'reasonCode -1 -> 400'
    ('G-rc-stored-text-unit', 'unit-Go', 'backend-go/internal/handlers/credential.go',
     'if c.coded {\n\t\treturn fmt.Sprintf("RC%02d", c.code)\n\t}', 'if c.coded {\n\t\treturn c.text\n\t}'),   # TestParseReasonFields 'stored() = RCnn'
    ('G-rc-arg-bytes', 'mock-Go', 'backend-go/internal/handlers/credential.go',
     'return chain.ArgU8(c.code)', 'return chain.ArgBytes(chain.UTF8ToHex(fmt.Sprintf("RC%02d", c.code)))'),   # tx-binding 138.19 (giao dịch u8 dạng số không khớp kỳ vọng bytes)
    ('G-rc-stored-text-mock', 'mock-Go', 'backend-go/internal/handlers/credential.go',
     'if c.coded {\n\t\treturn fmt.Sprintf("RC%02d", c.code)\n\t}', 'if c.coded {\n\t\treturn c.text\n\t}'),   # tx-binding 138.19 'status_reason = RC03'
    ('G-rc-u8-nocompare', 'unit-Go', 'backend-go/internal/chain/client.go',
     '\tif want.Kind == "u8" {\n\t\tswitch v := actual.(type) {', '\tif want.Kind == "u8" {\n\t\treturn true\n\t\tswitch v := actual.(type) {'),   # TestArgMatchesU8
    ('G-rc-u8-nocompare-mock', 'mock-Go', 'backend-go/internal/chain/client.go',
     '\tif want.Kind == "u8" {\n\t\tswitch v := actual.(type) {', '\tif want.Kind == "u8" {\n\t\treturn true\n\t\tswitch v := actual.(type) {'),   # tx-binding 138.19 'ma giao dich khac reasonCode -> Tham số thứ N'
    ('G-rc-u8-string-reject', 'unit-Go', 'backend-go/internal/chain/client.go',
     '\t\tcase string:\n\t\t\treturn v == want.Val\n\t\t}\n\t\treturn false', '\t\tcase string:\n\t\t\treturn false\n\t\t}\n\t\treturn false'),   # TestArgMatchesU8 (u8 dạng chuỗi)
    ('G-rc-u8-float-reject', 'unit-Go', 'backend-go/internal/chain/client.go',
     "\t\t\treturn strconv.FormatFloat(v, 'f', -1, 64) == want.Val", '\t\t\treturn false'),   # TestArgMatchesU8 (u8 dạng số)
    ('G-rc-oldfn-vc-suspend', 'mock-Go', 'backend-go/internal/handlers/credential.go',
     'expectedFn = a.Chain.EntryStatusSuspendCoded()', 'expectedFn = a.Chain.EntryStatusSuspend()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-vc-reinstate', 'mock-Go', 'backend-go/internal/handlers/credential.go',
     'expectedFn = a.Chain.EntryStatusReinstateCoded()', 'expectedFn = a.Chain.EntryStatusReinstate()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-vc-revoke', 'mock-Go', 'backend-go/internal/handlers/credential.go',
     'expectedFn = a.Chain.EntryStatusRevokeCoded()', 'expectedFn = a.Chain.EntryStatusRevoke()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-batch-suspend', 'mock-Go', 'backend-go/internal/handlers/review.go',
     'fn = a.Chain.EntryStatusSuspendCoded()', 'fn = a.Chain.EntryStatusSuspend()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-batch-revoke', 'mock-Go', 'backend-go/internal/handlers/review.go',
     'fn = a.Chain.EntryStatusRevokeCoded()', 'fn = a.Chain.EntryStatusRevoke()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-root', 'mock-Go', 'backend-go/internal/handlers/review.go',
     'rootFn = a.Chain.EntryAdminRevokeRootCoded()', 'rootFn = a.Chain.EntryAdminRevokeRoot()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-did-suspend', 'mock-Go', 'backend-go/internal/handlers/delegation.go',
     'expectedFn = a.Chain.EntryAdminSuspendDIDCoded()', 'expectedFn = a.Chain.EntryAdminSuspendDID()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-did-revoke', 'mock-Go', 'backend-go/internal/handlers/delegation.go',
     'expectedFn = a.Chain.EntryAdminRevokeDIDCoded()', 'expectedFn = a.Chain.EntryAdminRevokeDID()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-issuer-suspend', 'mock-Go', 'backend-go/internal/handlers/authority.go',
     'expectedFn = a.Chain.EntrySuspendIssuerCoded()', 'expectedFn = a.Chain.EntrySuspendIssuer()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-issuer-revoke', 'mock-Go', 'backend-go/internal/handlers/authority.go',
     'expectedFn = a.Chain.EntryRevokeIssuerCoded()', 'expectedFn = a.Chain.EntryRevokeIssuer()'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    ('G-rc-oldfn-admin-revoke', 'mock-Go', 'backend-go/internal/handlers/authority.go',
     'fn, args = a.Chain.EntryRevokeAdminCoded(),', 'fn, args = a.Chain.EntryRevokeAdmin(),'),   # tx-binding 138.19 'ham cu + reasonCode / coded dung -> 200'
    # Vong 140 (09/12/2026): danh sach vai tro / DID doc tu chuoi (chain/roster.go, handlers/roster.go). Moi rao mot ca
    # tx-binding R140 (mock) hoac contract.mjs "Vong 140" (offline) phai do. Chay nhanh rieng nhom nay:
    #   ONLY_ROLE_UNIFY=1 python3 tests/mutation/backend.py G-roster-parent-lost G-roster-expired ...
    ("G-roster-parent-lost", "mock-Go", "backend-go/internal/chain/roster.go",
     "\treturn RosterParentLost, nil\n}", "\treturn RosterActive, nil\n}"),
    # 140b: danh sach phai dung ban ghi gop (get_roles_paginated), khong hoi get_role tung dia chi (429 tren production).
    ("G-roster-per-address", "mock-Go", "backend-go/internal/chain/roster.go",
     "if r, ok := recs[roleKey{addr, kind}]; ok {", "if r, ok := recs[roleKey{addr, kind}]; ok && false {"),
    # 140b: don vi do root/admin phe duyet khong co cha => khong hoi is_active_issuer; bo nhanh nay thi rao so loi goi do.
    ("G-roster-ask-all", "mock-Go", "backend-go/internal/chain/roster.go",
     "\tif !isIssuer[approver] {\n\t\treturn RosterActive, nil\n\t}", "\tif false && !isIssuer[approver] {\n\t\treturn RosterActive, nil\n\t}"),
    ("G-roster-expired", "mock-Go", "backend-go/internal/chain/roster.go",
     "if exp := atoi64(r.ExpiresAt); exp != 0 && exp <= now {", "if exp := atoi64(r.ExpiresAt); false && exp != 0 && exp <= now {"),
    ("G-roster-list-err", "mock-Go", "backend-go/internal/chain/roster.go",
     "\traw, err := c.viewStrict(ctx, msgRoleUnreadable, fn)\n\tif err != nil {\n\t\treturn nil, err\n\t}",
     "\traw, err := c.viewStrict(ctx, msgRoleUnreadable, fn)\n\tif err != nil {\n\t\treturn []string{}, nil\n\t}"),
    ("G-roster-filter", "mock-Go", "backend-go/internal/handlers/roster.go",
     'if want == "all" || status(it) == want {', "if true {"),
    ("G-roster-active-is-total", "mock-Go", "backend-go/internal/handlers/roster.go",
     'out := map[string]any{"active": counts["active"], "total": counts["all"]', 'out := map[string]any{"active": counts["all"], "total": counts["all"]'),
    ("G-roster-no-invalidate", "mock-Go", "backend-go/internal/handlers/roster.go",
     "\t\tif rec.status < 400 {\n\t\t\ta.rosters().invalidate()", "\t\tif false && rec.status < 400 {\n\t\t\ta.rosters().invalidate()"),
    ("G-roster-admins-open", "contract-Go", "backend-go/internal/handlers/roster.go",
     'if c := middleware.ClaimsFrom(r.Context()); c == nil || c.Role != "root" {', 'if c := middleware.ClaimsFrom(r.Context()); c == nil {'),
    ("G-roster-status-unchecked", "contract-Go", "backend-go/internal/handlers/roster.go",
     'if r.URL.Query().Has("status") && status != "all" && !contains(chain.RosterStatuses[kind], status) {', "if false {"),
    ("G-roster-old-admins-open", "contract-Go", "backend-go/internal/handlers/router.go",
     'mux.Handle("GET /api/admin/admins", onchain(a.AdminAdmins(), "admin", "root"))', 'mux.Handle("GET /api/admin/admins", onchain(a.AdminAdmins(), "admin", "admin", "root"))'),
    # Vong 143 (B2 lo theo trang, B3 kich hoat lai theo lo, B4 het han uy quyen, B5 roleExpiresAt): moi rao mot dot bien.
    ("G-r143-expired-case", "contract-Go", "backend-go/internal/services/credential.go",
     "expires_at <= now() THEN 'expired'", "expires_at <= now() AND false THEN 'expired'"),   # dem trang thai: het han thang
    # B2': trang lo KHONG goi get_root (effectiveStatusesOpt withRoots=false); chi tiet van goi (withRoots=true).
    ("G-r143-batch-per-vc-calls", "mock-Go", "backend-go/internal/handlers/credential.go",
     "a.effectiveStatusesOpt(ctx, ptrs, false)", "a.effectiveStatusesOpt(ctx, ptrs, true)"),   # trang lo goi lai get_root
    ("G-r143-detail-no-root", "mock-Go", "backend-go/internal/handlers/credential.go",
     "return a.effectiveStatusesOpt(ctx, rows, true)", "return a.effectiveStatusesOpt(ctx, rows, false)"),   # chi tiet mat luat goc thu hoi
    ("G-r143-parent-reinstate", "mock-Go", "backend-go/internal/handlers/review.go",
     "parseBatchBody(r, !parent)", "parseBatchBody(r, true)"),
    ("G-r143-canapply-active", "unit-Go", "backend-go/internal/handlers/review.go",
     '\tif target == "active" {\n\t\treturn vc.Status == "suspended"', '\tif target == "active" {\n\t\treturn vc.Status == "suspended" || vc.Status == "active"'),
    ("G-r143-reinstate-action1", "mock-Go", "backend-go/internal/handlers/review.go",
     "want = chain.ActionReinstate", "want = chain.ActionSuspend"),
    # 143.17 (ghep main vao dev): lo reinstate + reasonCode phai doi giao dich reinstate_coded; chon suspend_coded => tx-binding 'rc-batch-rein-ok' (reinstate_coded) do.
    ("G-r143-rein-coded-suspendfn", "mock-Go", "backend-go/internal/handlers/review.go",
     "fn = a.Chain.EntryStatusReinstateCoded()", "fn = a.Chain.EntryStatusSuspendCoded()"),
    ("G-r143-expiring-30d", "mock-Go", "backend-go/internal/handlers/roster.go",
     "e.ExpiresAt > 0 && e.ExpiresAt <= limit {", "e.ExpiresAt > 0 && e.ExpiresAt <= limit*1000 {"),
    ("G-r143-roleexp-500", "mock-Go", "backend-go/internal/handlers/credential.go",
     "info := a.Chain.RoleInfo(r.Context(), c.Address); info != nil {\n\t\t\troleExpiresAt = info.ExpiresAt\n\t\t}",
     "info := a.Chain.RoleInfo(r.Context(), c.Address); info != nil {\n\t\t\troleExpiresAt = info.ExpiresAt\n\t\t} else {\n\t\t\treturn context.DeadlineExceeded\n\t\t}"),
    ("G-r143-admin-batches-addr", "pagination-Go", "backend-go/internal/handlers/review.go",
     'func (a *API) AdminIssuerBatches(w http.ResponseWriter, r *http.Request) error {\n\taddr, err := httpx.Address(r.PathValue("address"), "address")\n\tif err != nil {\n\t\treturn err\n\t}\n',
     'func (a *API) AdminIssuerBatches(w http.ResponseWriter, r *http.Request) error {\n\taddr := r.PathValue("address")\n\tvar err error\n'),
    ("G-r143-batch-limit-cap", "pagination-Go", "backend-go/internal/handlers/credential.go",
     'queryInt(r, "limit", 10, 1, 20)', 'queryInt(r, "limit", 10, 1, 1000)'),
    # 12/12/2026: ban ky cua danh sach trang thai. signed-Go = status-signed.mjs (fullnode gia co trang thai); unit-Go = status_signed_test.go.
    ("G-sl-signature", "unit-Go", "backend-go/internal/handlers/status_signed.go",
     'if err := dataintegrity.Verify(m, pub, "assertionMethod", ent.DID); err != nil {',
     'if err := dataintegrity.Verify(m, pub, "assertionMethod", ent.DID); err != nil && false {'),   # ca "nguoi khac ky"
    ("G-sl-issuer", "unit-Go", "backend-go/internal/handlers/status_signed.go", "if doc.Issuer != ent.DID {", "if false {"),
    ("G-sl-id-owner", "unit-Go", "backend-go/internal/handlers/status_signed.go",
     '!strings.HasSuffix(doc.ID, "/status/"+ent.Address+"/"+s.StatusPurpose)', "false"),
    ("G-sl-max-30d", "unit-Go", "backend-go/internal/handlers/status_signed.go", " || until.Sub(from) > maxSignedValidity {", " {"),
    ("G-sl-bomb", "unit-Go", "backend-go/internal/handlers/status_signed.go", "io.ReadAll(io.LimitReader(zr, chain.StatusListBytes+1))", "io.ReadAll(zr)"),   # TestInflateStatusListBounded
    ("G-sl-exact-bytes", "unit-Go", "backend-go/internal/handlers/status_signed.go", "if err != nil || len(bits) != chain.StatusListBytes {", "if err != nil || len(bits) > chain.StatusListBytes {"),
    ("G-sl-post-bits", "signed-Go", "backend-go/internal/handlers/status_signed.go", "if !bytes.Equal(bits, s.bits) {", "if false {"),                            # C1, E4
    ("G-sl-post-active", "signed-Go", "backend-go/internal/handlers/status_signed.go", "if !active {", "if !active && false {"),                                  # C2, F3
    ("G-sl-post-expired", "signed-Go", "backend-go/internal/handlers/status_signed.go", "if !now.Before(s.validUntil) {", "if false {"),                          # B5
    ("G-sl-post-future", "signed-Go", "backend-go/internal/handlers/status_signed.go", "if s.validFrom.After(now.Add(signedClockSkew)) {", "if false {"),         # B6
    ("G-sl-stale-served", "signed-Go", "backend-go/internal/handlers/status_signed.go",
     "if !s.servable(chainBits, time.Now()) {", "if s == nil || s.bits == nil {"),                              # E2: ban ky cu che thu hoi moi
    ("G-sl-no-invalidate", "signed-Go", "backend-go/internal/handlers/status_signed.go",
     'a.statusCache().Invalidate(ent.Address + "|" + purpose)', "_ = a.statusCache()"),                                  # D3
    ("G-sl-old-key-served", "signed-Go", "backend-go/internal/handlers/status_signed.go",
     "if err != nil || doc.Subject.StatusPurpose != purpose {\n\t\treturn &signedStatus{}, nil\n\t}",
     'if err != nil || doc.Subject.StatusPurpose != purpose {\n\t\tb, _ := inflateStatusList(doc.Subject.EncodedList)\n\t\tu, _ := httpx.Datetime(doc.ValidUntil)\n\t\treturn &signedStatus{doc: doc, bits: b, validUntil: u}, nil\n\t}'),   # F5, F6
    ("G-sl-expiry-in-cache", "signed-Go", "backend-go/internal/handlers/status.go",
     "s != nil && time.Now().Before(s.validUntil) {", "s != nil {"),                                                     # F2
    # 12/12/2026: doi khoa giu nguyen dia chi. rotate-Go = key-rotation.mjs (fullnode gia co trang thai khoa); unit-Go = accountkey_test, keys_test, middleware_test.
    ("G-kr-old-key-logs-in", "rotate-Go", "backend-go/internal/handlers/accountkey.go",
     "if auth.DeriveAddress(pub) != strings.ToLower(cur.AuthKey) {", "if !known && auth.DeriveAddress(pub) != strings.ToLower(cur.AuthKey) {"),   # B1, B2
    ("G-kr-index-not-updated", "rotate-Go", "backend-go/internal/handlers/accountkey.go",
     "if err := a.Store.UpdateEntityKey(ctx, e.Address, pub); err != nil {", "if err := error(nil); err != nil {"),                                # B3, C5, C6
    ("G-kr-down-accepts-any", "rotate-Go", "backend-go/internal/handlers/accountkey.go",
     "\tif err != nil {\n\t\tif known {", "\tif err != nil {\n\t\tif true {"),                                                                    # C2, C3, C6
    ("G-kr-old-session-lives", "rotate-Go", "backend-go/internal/middleware/middleware.go",
     'if pub != "" && !sessionKeyOK(claims, pub) {', 'if false && pub != "" && !sessionKeyOK(claims, pub) {'),                                     # B4, B5, C5
    ("G-kr-register-any-key", "rotate-Go", "backend-go/internal/handlers/accountkey.go",
     "return derived == strings.ToLower(cur.AuthKey), nil", "return true, nil"),                                                                 # D1
    ("G-kr-sign-key-ignored", "rotate-Go", "backend-go/internal/handlers/auth.go",
     "if !auth.VerifySignature(pub, auth.ChallengeMessage(address, body.Nonce), signature) {", "if !auth.VerifySignature(pub, auth.ChallengeMessage(address, body.Nonce), signature) && false {"),                                    # A7
    ("G-kr-missing-any-error", "unit-Go", "backend-go/internal/chain/keys.go",
     "reFunctionMissing.MatchString(e.Message) {", "true {"),                                                                                    # TestKeyView_OtherErrorsAreNotMissing
    ("G-kr-missing-not-remembered", "unit-Go", "backend-go/internal/chain/keys.go",
     "c.keyHistoryMissingUntil.Store(time.Now().Add(keyHistoryRecheck).UnixNano())", "_ = keyHistoryRecheck"),                                   # TestKeyView_PackageWithoutModule
    ("G-kr-issuer-any-time", "unit-Go", "backend-go/internal/handlers/accountkey.go",
     "if anchoredAt >= p.From && (p.To == 0 || anchoredAt <= p.To) {", "if true {"),                                                           # TestIssuerKeysAt, TestBindingProblem_RotatedIssuer
    ("G-kr-issuer-native-first", "unit-Go", "backend-go/internal/handlers/accountkey.go",
     "if anchoredAt <= history[0].To && auth.DeriveAddress(p.PublicKey) ==", "if false && auth.DeriveAddress(p.PublicKey) =="),               # TestIssuerKeysAt_RotatedOutside
    ("G-kr-issuer-current-unknown", "unit-Go", "backend-go/internal/handlers/accountkey.go",
     "if anchoredAt >= history[len(history)-1].From && current != \"\" &&", "if false && current != \"\" &&"),                                   # TestIssuerKeysAt_RotatedOutside
    ("G-kr-issuer-current-unchecked", "unit-Go", "backend-go/internal/handlers/accountkey.go",
     "current != \"\" && auth.DeriveAddress(e.PublicKeyHex) == current {", "current != \"\" {"),                                                # TestIssuerKeysAt_RotatedOutside
    ("G-kr-holder-old-key", "unit-Go", "backend-go/internal/handlers/accountkey.go",
     "if cur != nil && auth.DeriveAddress(e.PublicKeyHex) != strings.ToLower(cur.AuthKey) {", "if cur != nil && false {"),                                   # TestHolderKeyProblem
    ("G-kr-diddoc-any-key", "unit-Go", "backend-go/internal/handlers/did_update.go",
     "if i != 0 || err != nil || !bytes.Equal(kb, acct) {", "if i != 0 || err != nil || (false && !bytes.Equal(kb, acct)) {"),                   # TestSameVerificationMethods_KeyChange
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
    path = os.path.join(ROOT, "chain.env")
    try:
        for line in open(path):
            if line.startswith("CONTRACT_ADDRESS="):
                v = line.strip().split("=", 1)[1]
                if v:
                    return v
    except OSError as e:
        sys.exit(f"khong doc duoc {path}: {e}")
    sys.exit(f"thieu CONTRACT_ADDRESS trong {path}")


def start(port, strict_mock, extra=None):
    env = dict(os.environ, DB_NAME=DB, PORT=str(port), LOG_LEVEL="warn",
               RATE_LIMIT_PER_MIN="100000", AUTH_RATE_LIMIT_PER_MIN="5000",
               VERIFY_ONCHAIN="true" if strict_mock else "false")
    # Vong 110 (tai cai o 116): dich vu doc backend-go/.env (goi local) con fullnode gia theo chain.env;
    # phai truyen CONTRACT_ADDRESS tu chain.env nhu scripts/test.sh, neu khong luot moc mock do 2/14.
    env["CONTRACT_ADDRESS"] = contract_address()
    # Vong 121: backend-go/.env nay co the mang IPFS_PROVIDER=pinata + PINATA_JWT THAT (nguoi dung chep tu Render);
    # moi luot dot bien phai dung kho gia, neu khong /ipfs/pin se ghi len Pinata that. Muc "pin-*" ghi de qua `extra`.
    env["IPFS_PROVIDER"] = "mock"
    env["PINATA_JWT"] = ""
    if strict_mock:
        env["CHAIN_FULLNODE"] = "http://localhost:4099/v1"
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


SCRIPTS = {"flow": "full-flow.mjs", "sec": "security-regression.mjs", "tamper": "tamper-check.mjs", "ttl": "share-ttl.mjs", "vpr": "vp-request.mjs",
           "inbox": "inbox.mjs", "gd5": "gd5.mjs", "contract": "contract.mjs", "pagination": "pagination.mjs"}
TESTS = os.path.join(ROOT, "tests")


def run_tests(kind):
    """True = bo test XANH."""
    fresh_db()
    p = None
    try:
        group = kind.split("-")[0]
        if group == "unit":  # go test cua chinh backend Go (vd. TestCanApply), khong can dich vu
            r = subprocess.run(["go", "test", "-count=1", "./..."], cwd=os.path.join(ROOT, "backend-go"),
                               env=dict(os.environ, GOFLAGS="-mod=mod"), capture_output=True, text=True)
        elif group == "pin":
            fake = "http://127.0.0.1:4192"
            p = start(4013, False, {"IPFS_PROVIDER": "pinata", "PINATA_JWT": "fake-jwt-test",
                                    "PINATA_API_URL": fake, "IPFS_GATEWAY": fake + "/ipfs"})
            if not p:
                return None
            r = subprocess.run(["node", "api/pinata-check.mjs"], cwd=TESTS,
                               env=dict(os.environ, API_BASE="http://localhost:4013/api", DB_NAME=DB, PINATA_PORT="4192"),
                               capture_output=True, text=True)
        elif group in SCRIPTS:
            p = start(4011, False)
            if not p:
                return None
            r = subprocess.run(["node", f"api/{SCRIPTS[group]}"], cwd=TESTS,
                               env=dict(os.environ, API_BASE="http://localhost:4011/api", DB_NAME=DB),
                               capture_output=True, text=True)
        elif group in ("mock", "signed", "rotate"):
            p = start(4096, True)
            if not p:
                return None
            script, base = {"mock": ("tx-binding.mjs", "GO_BASE"), "signed": ("status-signed.mjs", "API_BASE"),
                            "rotate": ("key-rotation.mjs", "API_BASE")}[group]
            r = subprocess.run(["node", f"api/{script}"], cwd=TESTS,
                               env={**os.environ, "MOCK_PORT": "4099", "DB_NAME": DB, base: "http://localhost:4096/api"},
                               capture_output=True, text=True)
        else:
            raise SystemExit(f"loai test la: {kind}")
        tail = [l for l in r.stdout.splitlines() if "FAIL" in l or "LỆCH" in l][:3]
        run_tests.last = (r.stdout.strip().splitlines() or ["?"])[-1] + (" | " + " | ".join(tail) if tail else "")
        return r.returncode == 0
    finally:
        stop(p)


def main():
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


def run(chosen):
    kinds = sorted({m[1] for m in chosen})
    print("== Luot moc (chua sua) ==", flush=True)
    for k in kinds:
        ok = run_tests(k)
        print(f"  {k:8} {'XANH' if ok else 'DO/LOI'}  {run_tests.last if ok is not None else 'khong khoi dong'}", flush=True)
        if not ok:
            print("Moc khong xanh — dung lai, ket qua dot bien se vo nghia.")
            return 2
    bad = 0
    spent = 0.0
    print("\n== Dot bien ==", flush=True)
    for i, (mid, kind, path, old, new) in enumerate(chosen, 1):
        t0 = time.time()
        full = os.path.join(ROOT, path)
        before = sha(path)
        src, why = _guard.mutated_text(full, [(old, new)])
        if why:
            print(f"[{i}/{len(chosen)}] {mid:22} KHONG-AP-DUNG ({why})"
                  f" {time.time() - t0:.0f}s", flush=True)
            spent += time.time() - t0
            bad += 1
            continue
        with _guard.mutate("backend", full, src.encode("utf-8")):
            ok = run_tests(kind)
        restored = sha(path) == before
        verdict = "KHONG-KHOI-DONG" if ok is None else ("SONG-SOT" if ok else "BI-BAT")
        if verdict == "BI-BAT" and "[build failed]" in run_tests.last:
            verdict = "KHONG-BIEN-DICH"     # dot bien viet hong, khong co ca nao truot: khong tinh la bi bat
        bad += verdict != "BI-BAT" or not restored
        dt = time.time() - t0
        spent += dt
        print(f"[{i}/{len(chosen)}] {mid:22} {verdict:15} sha {before[:12]} {'= khoi phuc' if restored else '!= LOI KHOI PHUC'}"
              f"  {run_tests.last if ok is not None else ''} | {dt:.0f}s — ước còn ~{eta(i, len(chosen), spent)} phút", flush=True)
    psql(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
    print(f"\n{len(chosen) - bad}/{len(chosen)} dot bien bi bat")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
