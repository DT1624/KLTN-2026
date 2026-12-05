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
  unit-Go     : go test ./... cua backend-go.
  contract-Go : backend offline + contract.mjs (ma trang thai, thong diep tung tuyen). Truoc 05/12/2026 la
                "parity" (doi chieu voi backend TS); backend TS da go, cac dot bien do chuyen sang contract.mjs.
  flow/sec/tamper/ttl/inbox/gd5-Go, pin-Go : cac bo cung ten tren backend offline (pin: Pinata gia).
"""
import hashlib, os, signal, subprocess, sys, time, urllib.request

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
     'giữ vai trò CSDL", "address", e.Address, "err", err)\n\t\treturn e.Role\n\t}\n\twant := "holder"',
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
     '\tif !ok || obj["type"] != "VNUDelegationCredential" {', "\tif !ok || obj == nil {"),  # giu obj duoc dung de bien dich
    ("G-approval-cid-check", "contract-Go", "backend-go/internal/handlers/handlers.go",
     'func (a *API) GetApproval(w http.ResponseWriter, r *http.Request) error {\n\tcid, err := httpx.CID(r.PathValue("cid"), "cid")\n\tif err != nil {\n\t\treturn err\n\t}\n',
     'func (a *API) GetApproval(w http.ResponseWriter, r *http.Request) error {\n\tcid := r.PathValue("cid")\n\tvar err error\n'),
    ("G-approval-404-map", "contract-Go", "backend-go/internal/handlers/handlers.go",
     "he.Status >= 400 && he.Status < 500 {\n\t\t\treturn httpx.NotFound(notFound)", "he.Status >= 400 && he.Status < 500 && false {\n\t\t\treturn httpx.NotFound(notFound)"),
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


SCRIPTS = {"flow": "full-flow.mjs", "sec": "security-regression.mjs", "tamper": "tamper-check.mjs", "ttl": "share-ttl.mjs",
           "inbox": "inbox.mjs", "gd5": "gd5.mjs", "contract": "contract.mjs"}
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
        elif group == "mock":
            p = start(4096, True)
            if not p:
                return None
            r = subprocess.run(["node", "api/tx-binding.mjs"], cwd=TESTS,
                               env=dict(os.environ, MOCK_PORT="4099", DB_NAME=DB, GO_BASE="http://localhost:4096/api"),
                               capture_output=True, text=True)
        else:
            raise SystemExit(f"loai test la: {kind}")
        tail = [l for l in r.stdout.splitlines() if "FAIL" in l or "LỆCH" in l][:3]
        run_tests.last = (r.stdout.strip().splitlines() or ["?"])[-1] + (" | " + " | ".join(tail) if tail else "")
        return r.returncode == 0
    finally:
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
