#!/usr/bin/env python3
"""Go tung rao chan MOI o hai backend roi doi phai co test chuyen do (rang buoc #5,
bai hoc #15/#29). Chay TUAN TU — may 3 GB RAM (bai hoc #34).

    GOFLAGS=-mod=mod GOPATH=... python3 scripts/backend-mutation.py          # tat ca
    python3 scripts/backend-mutation.py TS-batch-event G-self-recheck          # mot vai

Moi dot bien:
  1. ghi sha256 tep;  2. sua tep;  3. dung backend can thiet tren CSDL rieng
  (vnu_trust_mut);  4. chay bo test;  5. khoi phuc;  6. doi chieu sha256 = ban dau.
Truoc het chay MOT LUOT MOC chua sua: moc phai xanh thi "do" moi co nghia.

Loai test:
  mock-TS / mock-Go : backend nghiem ngat + fullnode GIA (tx-binding.mjs), mot phia.
  parity            : hai backend offline (parity.mjs) — sua mot phia thi phai LECH.
"""
import hashlib, os, signal, subprocess, sys, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = "vnu_trust_mut"
TS_REVIEW = "backend/src/services/review.service.ts"
TS_CLIENT = "backend/src/chain/client.ts"
GO_REVIEW = "backend-go/internal/handlers/review.go"
GO_CLIENT = "backend-go/internal/chain/client.go"

# (id, loai test, tep, nguyen van, thay bang)
MUTATIONS = [
    # Goi v2 (25/11/2026): cac muc nham ma v1 (VCBatchProcessedEvent, VCReplacedEvent, on_chain_vc_id, noi lien
    # ket /replacement) da duoc thay bang muc tuong duong v2 (StatusChangedEvent theo chi so, VCReissuedEvent,
    # get_status_list, get_status cua chi so cu); muc "link-recheck" bo vi tuyen /replacement khong con.
    ("TS-batch-event", "mock-TS", TS_REVIEW,
     "const changedIdx = OFFLINE ? null : batchChangedIndices(tx, issuerAddr, action);", "const changedIdx = null;"),
    ("TS-u64s-arg", "mock-TS", TS_CLIENT,
     "      return Array.isArray(actual) && actual.length === spec.u64s.length\n"
     "        && actual.every((v, i) => String(v) === String(spec.u64s[i]));",
     "      return true;"),
    ("TS-batch-recheck", "mock-TS", TS_REVIEW,
     "if (lists && chainStateOf(lists, idx) !== target) {", "if (false) {"),
    ("TS-reissue-event", "mock-TS", TS_REVIEW,
     'throw badRequest("Giao dịch không phát VCReissuedEvent khớp văn bằng cũ và mới");', "void 0;"),
    ("TS-reissue-old-revoked", "mock-TS", TS_REVIEW,
     "if (!oldState || !oldState.revoked) {", "if (false) {"),
    ("TS-self-recheck", "mock-TS", TS_REVIEW,
     "    if (!onChain || onChain.status !== next) {", "    if (false) {"),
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
    ("TS-migration-olddid", "parity", TS_REVIEW,
     "  if (await hasActiveDid(oldAddr)) {", "  if (false) {"),
    # Buoc 6 thanh CANH BAO (C2): hoan tac thi full-flow muc 5b phai do.
    ("TS-step6-advisory", "flow-TS", "backend/src/services/vp.service.ts",
     "overallValid: normalized.every((c) => c.passed || c.advisory),", "overallValid: normalized.every((c) => c.passed),"),
    ("G-step6-advisory", "flow-Go", "backend-go/internal/handlers/verify.go",
     "if !c.Passed && !c.Advisory {", "if !c.Passed {"),
    # P3: rao phong bi, rao gateway, buoc 7 dung van bang TRONG ban trinh bay.
    ("TS-envelope-issuer", "sec-TS", "backend/src/services/envelope.service.ts",
     '  if (issuers !== 1) throw badRequest("Phong bì không hợp lệ: issuer không nằm trong danh sách người nhận");\n', ""),
    ("TS-envelope-extra-keys", "sec-TS", "backend/src/services/envelope.service.ts",
     '  if (got !== [...keys].sort().join(",")) {', "  if (false) {"),
    ("TS-gateway-guard", "sec-TS", "backend/src/routes/public.routes.ts",
     '    if (!isPublicPinned(content)) throw notFound("Không có nội dung công khai tại CID này");\n', ""),
    # Buoc 7 (v2): moi lop phai co mot kich ban CHI lop do bat duoc (tamper-check.mjs kich ban 6, 7).
    ("TS-step7-merkle", "tamper-TS", "backend/src/services/vp.service.ts",
     "      if (!verifyProof(leafOf(sha3_256Hex(doc)), row.merkle_proof, row.merkle_root)) return { ok: false, reason: null };\n", ""),
    ("TS-step7-statusidx", "tamper-TS", "backend/src/services/vp.service.ts",
     "      if (!statusEntriesMatch(doc, row.status_index)) return { ok: false, reason: null };\n", ""),
    ("TS-step7-root", "mock-TS", "backend/src/services/vp.service.ts",
     "return { ok: rec !== null && rec.issuer === row.issuer_address && rec.vcType === row.vc_type, reason: null };",
     "return { ok: true, reason: null };"),
    ("G-envelope-issuer", "sec-Go", "backend-go/internal/handlers/envelope.go",
     '\tif issuers != 1 {\n\t\treturn httpx.BadRequest("Phong bì không hợp lệ: issuer không nằm trong danh sách người nhận")\n\t}\n', ""),
    ("G-envelope-extra-keys", "sec-Go", "backend-go/internal/handlers/envelope.go",
     '\tif strings.Join(got, ",") != strings.Join(want, ",") {', "\tif false {"),
    ("G-gateway-guard", "sec-Go", "backend-go/internal/handlers/handlers.go",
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
     "if !auth.VerifySignature(issuer.PublicKeyHex, auth.CanonicalJSON(unsigned), vc.ProofValue) {", "if false {"),
    ("TS-m3-validuntil", "mock-TS", "backend/src/services/vp.service.ts",
     '  const hasUntil = "validUntil" in doc;\n', '  return null;\n  const hasUntil = "validUntil" in doc;\n'),
    ("G-free-used-bit", "mock-Go", "backend-go/internal/handlers/status.go",
     "\t\t\t\ttaken[i] = true\n\t\t\t\tsetBits++", "\t\t\t\tsetBits++"),
    # Vong 51: P-1 (loi fullnode o phep kiem quyen -> 502, khong 403 nham, khong dem loi; buoc 6 bao khong doc duoc)
    # va P-2 (thu hoi ca lo: V2 hoi lai chuoi; batch.revoked null khi khong doc duoc, khong noi doi la false).
    ("TS-p1-role-ornull", "mock-TS", "backend/src/chain/registry.ts",
     "const r = await viewStrict<[boolean]>(VIEW.isActiveAdmin, [normalizeAddress(address)]);",
     "const r = await viewOrNull<[boolean]>(VIEW.isActiveAdmin, [normalizeAddress(address)]);"),
    ("G-p1-role-cache-err", "mock-Go", "backend-go/internal/middleware/middleware.go",
     "\tif err != nil {\n\t\treturn false, err\n\t}\n\troleCache.Store(key, roleEntry{ok: ok, at: time.Now()})",
     "\tif err != nil {\n\t\tok = false\n\t}\n\troleCache.Store(key, roleEntry{ok: ok, at: time.Now()})"),
    ("TS-p2-revokeroot-recheck", "mock-TS", TS_REVIEW,
     "if (!onChain || !onChain.revoked) {", "if (false) {"),
    ("G-p2-revokeroot-recheck", "mock-Go", GO_REVIEW,
     "if onChain == nil || !onChain.Revoked {", "if (onChain == nil || !onChain.Revoked) && false {"),
    ("TS-p2-batch-swallow", "mock-TS", TS_REVIEW,
     "  } catch {\n    return { root, count, revoked: null, revokedAt: null };",
     "  } catch {\n    return { root, count, revoked: false, revokedAt: null };"),
    ("G-p1-step6-catch", "mock-Go", "backend-go/internal/handlers/verify.go",
     "\t\t\tif ierr != nil {\n\t\t\t\tissuerReadFailed = true\n\t\t\t}\n",
     "\t\t\t_ = ierr\n"),
    # Vong 52 (P-3): chiu duoc 429/503 cua fullnode cong khai. Khong co muc "thu lai ca ghi" vi backend khong gui
    # POST /transactions (giao dich do trinh duyet gui) nen khong co duong ghi nao qua rpc de test dung toi.
    ("TS-p3-no-retry", "mock-TS", TS_CLIENT,
     "const RETRY_MAX_ATTEMPTS = 3;", "const RETRY_MAX_ATTEMPTS = 1;"),
    ("G-p3-no-retry", "mock-Go", GO_CLIENT,
     "\tmaxAttempts = 3\n", "\tmaxAttempts = 1\n"),
    ("G-p3-sem-cap", "mock-Go", GO_CLIENT,
     "maxConcurrentRPC = 4", "maxConcurrentRPC = 64"),
    ("TS-p3-wait-cap", "mock-TS", TS_CLIENT,
     "RETRY_TOTAL_WAIT_CAP_MS = 3_000;", "RETRY_TOTAL_WAIT_CAP_MS = 30_000;"),
    ("G-p3-wait-cap", "mock-Go", GO_CLIENT,
     "maxRetryWait = 3 * time.Second", "maxRetryWait = 30 * time.Second"),
    ("TS-p3-after-cap", "mock-TS", TS_CLIENT,
     "RETRY_AFTER_CAP_MS = 2_000;", "RETRY_AFTER_CAP_MS = 20_000;"),
    ("G-p3-after-cap", "mock-Go", GO_CLIENT,
     "maxRetryAfter = 2 * time.Second", "maxRetryAfter = 20 * time.Second"),
    ("G-batch-skip-revoked", "parity", GO_REVIEW,
     '\tif vc.Status == "revoked" {\n\t\treturn false\n\t}\n\tif target == "revoked" {',
     '\tif target == "revoked" {'),
    # GD3 (DESIGN_HOLDER_CUSTODY C4/C5): kho chia se co han. share-ttl.mjs phai do khi go tung rao.
    ("TS-share-revoke-delete", "ttl-TS", "backend/src/services/vp.service.ts",
     '    await c.query("DELETE FROM share_blobs WHERE token = $1", [token]);\n', ""),
    ("G-share-revoke-delete", "ttl-Go", "backend-go/internal/services/presentation.go",
     '\tif _, err := tx.Exec(ctx, `DELETE FROM share_blobs WHERE token = $1`, token); err != nil {\n\t\treturn "", err\n\t}\n', ""),
    ("TS-share-expire-delete", "ttl-TS", "backend/src/services/vp.service.ts",
     '  if (row.expires_at.getTime() <= Date.now()) {\n    await query("DELETE FROM share_blobs WHERE token = $1", [token]);\n',
     '  if (row.expires_at.getTime() <= Date.now()) {\n'),
    ("G-share-expire-delete", "ttl-Go", "backend-go/internal/services/presentation.go",
     '\tif _, err := s.DB.Pool.Exec(ctx, `DELETE FROM share_blobs WHERE token = $1`, token); err != nil {\n\t\treturn nil, nil, err\n\t}\n', ""),
    # Vong 99: Cache-Control no-store cho tuyen chia se (share-ttl.mjs ca 1, 2c, 3, 4 phai do).
    ("G-share-nostore-get", "ttl-Go", "backend-go/internal/handlers/router.go",
     'mux.Handle("GET /api/verify/share/{token}", noStore(httpx.Handler(a.OpenShare)))',
     'mux.Handle("GET /api/verify/share/{token}", httpx.Handler(a.OpenShare))'),
    ("G-share-nostore-record", "ttl-Go", "backend-go/internal/handlers/router.go",
     'noStore(authed(a.VerifyAndRecord))', 'authed(a.VerifyAndRecord)'),
    ("TS-share-nostore", "ttl-TS", "backend/src/routes/verify.routes.ts",
     'router.use("/share", (_req, res, next) => {\n  res.set("Cache-Control", "no-store");\n  next();\n});\n', ""),
    ("TS-gateway-serves-share-blob", "ttl-TS", "backend/src/services/envelope.service.ts",
     '  if (keys === "aad,alg,ct,iv,recipients,v" || keys === "alg,ct,iv,v") return false;\n',
     '  if (keys === "alg,ct,iv,v") return true;\n  if (keys === "aad,alg,ct,iv,recipients,v") return false;\n'),
    # GD4 (59.3): hop thu mu, phong bi theo thu tu Go, 5b khong tu cap, tran 20 VC cua ban trinh bay.
    ("TS-gd4-ack-hash", "inbox-TS", "backend/src/services/inbox.service.ts",
     "  if (!ackMatches(row.ack_hash, ackSecret)) {", "  if (false) {"),  # vong 90: ack don dung ackMatches (so hang thoi gian)
    ("G-gd4-ack-hash", "inbox-Go", "backend-go/internal/handlers/inbox.go",
     "\tif !ackSecretMatches(secret, want) {",
     "\tif !ackSecretMatches(secret, want) && false {"),  # vong 90: ack don dung ackSecretMatches
    ("TS-gd4-kid-not-tag", "mock-TS", "backend/src/services/envelope.service.ts",
     '      if (!INBOX_TAG_RE.test(rawKid)) throw badRequest("Phong bì không hợp lệ: kid phải là địa chỉ hoặc nhãn hộp thư");',
     "      void 0;"),
    ("G-gd4-kid-not-tag", "mock-Go", "backend-go/internal/handlers/envelope.go",
     "\t		if !reInboxKid.MatchString(s) {", "\t		if false && !reInboxKid.MatchString(s) {"),
    ("TS-gd4-kid-eq-tag", "mock-TS", "backend/src/services/envelope.service.ts",
     'if (r.role === "holder" && kid === inboxTag) holders++;', 'if (r.role === "holder") holders++;'),
    ("G-gd4-kid-eq-tag", "mock-Go", "backend-go/internal/handlers/envelope.go",
     '\t	if role == "holder" && kid == inboxTag {', '\t	if role == "holder" {'),
    ("TS-gd4-5b-self", "ttl-TS", "backend/src/services/vp.service.ts",
     '  if (subjId === row.issuer_did) return "credentialSubject.id trùng đơn vị cấp (tự cấp)";\n', ""),
    ("G-gd4-5b-self", "ttl-Go", "backend-go/internal/handlers/verify.go",
     "\t} else if s == vc.IssuerDID {", "\t} else if false && s == vc.IssuerDID {"),
    ("TS-gd4-vp-cap20", "parity", "backend/src/services/vp.service.ts",
     " || vpDoc.verifiableCredential.length > 20) {", ") {"),
    ("G-gd4-vp-cap20", "parity", "backend-go/internal/handlers/verify.go",
     " || len(vcList) > 20 {", " {"),
    ("TS-gd4-vp-min1", "parity", "backend/src/services/vp.service.ts",
     "|| vpDoc.verifiableCredential.length < 1 ", ""),
    ("G-gd4-vp-min1", "parity", "backend-go/internal/handlers/verify.go",
     "|| len(vcList) < 1 ", ""),
    # GD5 (59.7): E1 gom MOI loi (khong dung o loi dau), E3 chuoi bam audit (prev_hash, khoa tu van, bam detail),
    # E2 doi soat offline -> 409. gd5.mjs la bo kiem rieng; "parity" cho phep so TS/Go xen ke.
    ("TS-gd5-e1-first-only", "gd5-TS", "backend/src/services/vc.service.ts",
     "  });\n  return problems;\n}", "  });\n  return problems.slice(0, 1);\n}"),
    ("G-gd5-e1-first-only", "gd5-Go", "backend-go/internal/handlers/credential.go",
     "\treturn problems, nil\n}\n\n// evString",
     "\tif len(problems) > 1 {\n\t\tproblems = problems[:1]\n\t}\n\treturn problems, nil\n}\n\n// evString"),
    ("TS-gd5-e3-no-prevcheck", "gd5-TS", "backend/src/services/audit.service.ts",
     "if (r.prev_hash !== expected || r.row_hash !== again) {", "if (r.row_hash !== again) {"),
    ("G-gd5-e3-no-prevcheck", "gd5-Go", "backend-go/internal/services/audit.go",
     "prevHash != nil && rowHash != nil && *prevHash == expected &&", "prevHash != nil && rowHash != nil && (*prevHash == expected || true) &&"),  # giu `expected` dung de Go bien dich
    ("TS-gd5-e3-no-lock", "gd5-TS", "backend/src/services/audit.service.ts",
     '      await c.query("SELECT pg_advisory_xact_lock(727274)");\n', ""),
    ("G-gd5-e3-no-lock", "gd5-Go", "backend-go/internal/services/audit.go",
     "\tif _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727274)`); err != nil {\n\t\treturn err\n\t}\n", ""),
    ("TS-gd5-e3-detail-null", "parity", "backend/src/services/audit.service.ts",
     "detail: detailObj ?? {}, at });", "detail: null, at });"),
    ("TS-gd5-e2-offline", "parity", "backend/src/services/vc.service.ts",
     '  if (OFFLINE) throw conflict("Đối soát cần chế độ on-chain");\n', ""),
    ("G-gd5-e2-offline", "parity", "backend-go/internal/handlers/admin.go",
     "\tif a.Chain.Offline() {\n\t\treturn httpx.Conflict(\"Đối soát cần chế độ on-chain\")\n\t}\n\tctx := r.Context()\n\trows, err := a.Store.IndexedVCs(ctx)",
     "\tctx := r.Context()\n\trows, err := a.Store.IndexedVCs(ctx)"),
    # DESIGN_ROLE_UNIFY (62.10). Kind "pin-*": backend IPFS_PROVIDER=pinata + Pinata gia (pinata-check.mjs, cong 4012/4013, may chu gia :4192).
    ("TS-pin-objects-read", "pin-TS", "backend/src/services/ipfs.service.ts",
     '  if (cfg.IPFS_PROVIDER === "pinata") {\n    // Thử bảng ipfs_objects trước', '  if (false) {\n    // Thử bảng ipfs_objects trước'),
    ("G-pin-objects-read", "pin-Go", "backend-go/internal/services/ipfs.go",
     "\tif s.pool != nil {\n\t\tvar stored []byte", "\tif false && s.pool != nil {\n\t\tvar stored []byte"),
    ("TS-pin-cid-check", "pin-TS", "backend/src/services/ipfs.service.ts",
     "|| !PINATA_CID.test(data.IpfsHash.trim())) {", ") {"),
    ("G-pin-cid-check", "pin-Go", "backend-go/internal/services/ipfs.go",
     'if _, err := httpx.CID(pr.IpfsHash, "IpfsHash"); err != nil {', "if false {"),
    # 62.13: thong diep loi Pinata phai co than (nhu Go ipfs.go:139); ca 401/429/500 trong pinata-check so chinh xac.
    ("TS-pin-err-body", "pin-TS", "backend/src/services/ipfs.service.ts",
     "throw upstream(`Pinata trả ${res.status}: ${text}`, text.slice(0, 300));", "throw upstream(`Pinata trả ${res.status}`, text.slice(0, 300));"),
    ("TS-pin-gw-nonjson-msg", "pin-TS", "backend/src/services/ipfs.service.ts",
     "throw upstream(`Nội dung CID ${cid} không phải JSON hợp lệ`);", "throw upstream(`Gateway IPFS lỗi`);"),
    # S2 resolveRole: tx-binding (fullnode gia) T-A..T-E.
    ("TS-role-no-root", "mock-TS", "backend/src/services/role.service.ts",
     'if (root && normalizeAddress(root) === normalizeAddress(entity.address)) role = "root";', 'if (false) role = "root";'),
    ("G-role-no-root", "mock-Go", "backend-go/internal/handlers/role.go",
     "if root != \"\" && rootErr == nil && selfErr == nil && gotRoot == self {", "if false && root != \"\" && rootErr == nil && selfErr == nil && gotRoot == self {"),
    ("TS-role-err-promote", "mock-TS", "backend/src/services/role.service.ts",
     '      "Chuỗi lỗi lúc xác định vai trò, giữ vai trò trong CSDL",\n    );\n    return entity;',
     '      "Chuỗi lỗi lúc xác định vai trò, giữ vai trò trong CSDL",\n    );\n    role = "issuer";'),
    ("G-role-err-promote", "mock-Go", "backend-go/internal/handlers/role.go",
     'giữ vai trò CSDL", "address", e.Address, "err", err)\n\t\treturn e.Role\n\t}\n\twant := "holder"',
     'giữ vai trò CSDL", "address", e.Address, "err", err)\n\t\t_, _ = a.Store.UpdateEntityRole(ctx, e.Address, "issuer")\n\t\te.Role = "issuer"\n\t\treturn e.Role\n\t}\n\twant := "holder"'),
    # S1: DID phai DUNG BANG did:vnu:<dia chi>; ban dot bien nhan them doan giua. parity muc M.
    ("TS-reg-did-prefix", "parity", "backend/src/services/entity.service.ts",
     "if (input.did !== `${cfg.DID_METHOD}:${input.address}`) {",
     "if (!(input.did.startsWith(`${cfg.DID_METHOD}:`) && input.did.endsWith(`:${input.address}`))) {"),
    ("G-reg-did-prefix", "parity", "backend-go/internal/handlers/auth.go",
     'if did != a.Cfg.DIDMethod+":"+address {',
     'if !(strings.HasPrefix(did, a.Cfg.DIDMethod+":") && strings.HasSuffix(did, ":"+address)) {'),
    # S3: /holder/* cho moi tai khoan da dang nhap; ban dot bien chi con holder.
    ("TS-holder-only", "parity", "backend/src/routes/holder.routes.ts",
     "router.use(requireAuth);\n",
     'router.use(requireAuth, (req, res, next) => (req.user!.role === "holder" ? next() : void res.status(403).json({ success: false, data: null, error: "Không đủ quyền" })));\n'),
    ("G-holder-only", "parity", "backend-go/internal/handlers/router.go",
     'mux.Handle("GET /api/holder/shares", authed(a.HolderShares))', 'mux.Handle("GET /api/holder/shares", role(a.HolderShares, "holder"))'),
    # H2: nhan dem KY TU (khong dem byte) va kiem email (Go).
    ("G-label-bytes", "parity", "backend-go/internal/handlers/auth.go",
     "if n := utf8.RuneCountInString(label); n < 2 || n > 120 {", "if n := len(label) + 0*utf8.RuneCountInString(label); n < 2 || n > 120 {"),
    ("G-email-unchecked", "parity", "backend-go/internal/handlers/auth.go",
     "if body.Email != nil && !httpx.ValidEmail(*body.Email) {", "if false {"),
    # 66.3: pin kieu pinata phai ghi them ipfs_objects + dem (write-through); go khoi INSERT+dem thi pinata-check do.
    ("TS-pin-writethrough", "pin-TS", "backend/src/services/ipfs.service.ts",
     '    remember(result.cid, json);\n    try {\n      await query(\n        "INSERT INTO ipfs_objects (cid, content) VALUES ($1, $2) ON CONFLICT (cid) DO NOTHING",\n        [result.cid, JSON.stringify(json)],\n      );\n    } catch (err) {\n      logger.warn({ err, cid: result.cid }, "Không lưu được bản sao nội dung đã ghim vào CSDL");\n    }\n', "    void result;\n"),
    ("G-pin-writethrough", "pin-Go", "backend-go/internal/services/ipfs.go",
     '\ts.mu.Lock()\n\ts.cache[pr.IpfsHash] = cacheEntry{at: time.Now(), body: content}\n\ts.mu.Unlock()\n\tif s.pool != nil {\n\t\tif _, err := s.pool.Exec(ctx,\n\t\t\t`INSERT INTO ipfs_objects (cid, content) VALUES ($1, $2) ON CONFLICT (cid) DO NOTHING`,\n\t\t\tpr.IpfsHash, raw); err != nil {\n\t\t\tslog.Warn("không lưu được bản sao nội dung đã ghim vào CSDL", "err", err, "cid", pr.IpfsHash)\n\t\t}\n\t}\n\treturn &PinResult{CID: pr.IpfsHash, URL', '\treturn &PinResult{CID: pr.IpfsHash, URL'),
    # 92.8 (04/12/2026): D1 (thu hoi lo / DID->revoked chi root), D2 (UPDATE credentials khi thu hoi goc), tuyen gia han (C5/F4).
    # Rao nao cung phai co ca tx-binding (fullnode gia co trang thai) chuyen do khi go rao.
    ("TS-d1-batch-root", "mock-TS", TS_REVIEW,
     "  await assertRootAuthority(actor);\n  const cnt = await queryOne", "  const cnt = await queryOne"),
    ("G-d1-batch-root", "mock-Go", GO_REVIEW,
     "\tif err := a.assertRootAuthority(ctx, actor); err != nil {\n\t\treturn err\n\t}\n\tcount, err := a.Store.CountByMerkleRoot",
     "\tcount, err := a.Store.CountByMerkleRoot"),
    ("TS-d1-did-root", "mock-TS", "backend/src/services/authority.service.ts",
     '  if (next === "revoked") await assertRootAuthority(actor);\n', ""),
    ("G-d1-did-root", "mock-Go", "backend-go/internal/handlers/delegation.go",
     '\tif body.Status == "revoked" {\n\t\tif err := a.assertRootAuthority(ctx, actor); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n', ""),
    ("TS-d2-update", "mock-TS", TS_REVIEW,
     "      WHERE merkle_root = $1 AND status <> 'revoked'`,\n    [root, reason, txHash],", "      WHERE merkle_root = $1 AND false`,\n    [root, reason, txHash],"),
    ("G-d2-update", "mock-Go", "backend-go/internal/services/review.go",
     "\t\t  WHERE merkle_root = $1 AND status <> 'revoked'`, root, reason, txHash)", "\t\t  WHERE merkle_root = $1 AND false`, root, reason, txHash)"),
    # Tuyen gia han: sua RIENG cho renew_issuer (ham chung giu nguyen) nen chi ca gia han cua tx-binding bat duoc.
    ("TS-renew-sender", "mock-TS", TS_CLIENT,
     "  if (normalizeAddress(tx.sender) !== normalizeAddress(opts.expectedSender)) {",
     '  if (!opts.expectedFunction.endsWith("::renew_issuer") && normalizeAddress(tx.sender) !== normalizeAddress(opts.expectedSender)) {'),
    ("G-renew-sender", "mock-Go", GO_CLIENT,
     "\tif got != want {\n\t\treturn nil, httpx.BadRequest(\"Người gửi giao dịch không khớp",
     "\tif got != want && !strings.HasSuffix(expectedFn, \"::renew_issuer\") {\n\t\treturn nil, httpx.BadRequest(\"Người gửi giao dịch không khớp"),
    ("TS-renew-recheck", "mock-TS", "backend/src/services/authority.service.ts",
     'if (!info || info.status !== "active" || info.expiresAt !== expiresAt) {', "if (false) {"),
    ("G-renew-recheck", "mock-Go", "backend-go/internal/handlers/authority.go",
     'if info == nil || info.Status != "active" || info.ExpiresAt != expiresAt {', "if false {"),
]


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


def start(lang, port, strict_mock, extra=None):
    env = dict(os.environ, DB_NAME=DB, PORT=str(port), LOG_LEVEL="warn",
               RATE_LIMIT_PER_MIN="100000", AUTH_RATE_LIMIT_PER_MIN="5000",
               VERIFY_ONCHAIN="true" if strict_mock else "false")
    if strict_mock:
        env["CHAIN_FULLNODE"] = "http://localhost:4099/v1"
    if extra:
        env.update(extra)
    if lang == "TS":
        cmd, cwd = ["npx", "tsx", "src/server.ts"], os.path.join(ROOT, "backend")
    else:
        cmd, cwd = ["./run.sh"], os.path.join(ROOT, "backend-go")
    p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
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


def run_tests(kind):
    """True = bo test XANH."""
    fresh_db()
    procs = []
    try:
        if kind.startswith("pin-"):
            lang = kind[4:]
            port = 4012 if lang == "TS" else 4013
            fake = "http://127.0.0.1:4192"
            p = start(lang, port, False, {"IPFS_PROVIDER": "pinata", "PINATA_JWT": "fake-jwt-test",
                                          "PINATA_API_URL": fake, "IPFS_GATEWAY": fake + "/ipfs"})
            if not p:
                return None
            procs.append(p)
            r = subprocess.run(["node", "scripts/pinata-check.mjs"], cwd=os.path.join(ROOT, "backend"),
                               env=dict(os.environ, API_BASE=f"http://localhost:{port}/api", DB_NAME=DB, PINATA_PORT="4192"),
                               capture_output=True, text=True)
        elif kind.split("-")[0] in ("flow", "sec", "tamper", "ttl", "inbox", "gd5"):
            script = {"flow": "full-flow.mjs", "sec": "security-regression.mjs", "tamper": "tamper-check.mjs", "ttl": "share-ttl.mjs", "inbox": "inbox.mjs", "gd5": "gd5.mjs"}[kind.split("-")[0]]
            lang = kind.split("-")[1]
            port = 4010 if lang == "TS" else 4011
            p = start(lang, port, False)
            if not p:
                return None
            procs.append(p)
            r = subprocess.run(["node", f"scripts/{script}"], cwd=os.path.join(ROOT, "backend"),
                               env=dict(os.environ, API_BASE=f"http://localhost:{port}/api", DB_NAME=DB),
                               capture_output=True, text=True)
        elif kind.startswith("mock-"):
            lang = kind[5:]
            port = 4095 if lang == "TS" else 4096
            p = start(lang, port, True)
            if not p:
                return None
            procs.append(p)
            env = dict(os.environ, MOCK_PORT="4099", DB_NAME=DB,
                       TS_BASE=f"http://localhost:4095/api" if lang == "TS" else "skip",
                       GO_BASE=f"http://localhost:4096/api" if lang == "Go" else "skip")
            r = subprocess.run(["node", "scripts/tx-binding.mjs"], cwd=os.path.join(ROOT, "backend"),
                               env=env, capture_output=True, text=True)
        else:
            for lang, port in (("TS", 4010), ("Go", 4011)):
                p = start(lang, port, False)
                if not p:
                    return None
                procs.append(p)
            r = subprocess.run(["bash", "-c", f". '{ROOT}/scripts/lib.sh' && TS_BASE=http://localhost:4010/api "
                                f"GO_BASE=http://localhost:4011/api node_noble '{ROOT}/scripts/parity.mjs'"],
                               env=dict(os.environ, DB_NAME=DB), capture_output=True, text=True)  # 59.7: parity GD5 E3 doc audit_log tu DB_NAME
        tail = [l for l in r.stdout.splitlines() if "FAIL" in l or "LỆCH" in l][:3]
        run_tests.last = (r.stdout.strip().splitlines() or ["?"])[-1] + (" | " + " | ".join(tail) if tail else "")
        return r.returncode == 0
    finally:
        for p in procs:
            stop(p)


def main():
    chosen = [m for m in MUTATIONS if len(sys.argv) < 2 or m[0] in sys.argv[1:]]
    kinds = sorted({m[1] for m in chosen})
    print("== Luot moc (chua sua) ==", flush=True)
    for k in kinds:
        ok = run_tests(k)
        print(f"  {k:8} {'XANH' if ok else 'DO/LOI'}  {run_tests.last if ok is not None else 'khong khoi dong'}", flush=True)
        if not ok:
            print("Moc khong xanh — dung lai, ket qua dot bien se vo nghia.")
            return 2
    bad = 0
    print("\n== Dot bien ==", flush=True)
    for i, (mid, kind, path, old, new) in enumerate(chosen, 1):
        full = os.path.join(ROOT, path)
        before = sha(path)
        src = open(full, encoding="utf-8").read()
        if src.count(old) != 1:
            print(f"[{i}/{len(chosen)}] {mid:22} KHONG-AP-DUNG (nguyen van xuat hien {src.count(old)} lan)", flush=True)
            bad += 1
            continue
        try:
            open(full, "w", encoding="utf-8").write(src.replace(old, new))
            ok = run_tests(kind)
        finally:
            open(full, "w", encoding="utf-8").write(src)
        restored = sha(path) == before
        verdict = "KHONG-KHOI-DONG" if ok is None else ("SONG-SOT" if ok else "BI-BAT")
        bad += verdict != "BI-BAT" or not restored
        print(f"[{i}/{len(chosen)}] {mid:22} {verdict:15} sha {before[:12]} {'= khoi phuc' if restored else '!= LOI KHOI PHUC'}"
              f"  {run_tests.last if ok is not None else ''}", flush=True)
    psql(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
    print(f"\n{len(chosen) - bad}/{len(chosen)} dot bien bi bat")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
