package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Gói v3: chuỗi giữ GỐC MERKLE của lô (vc_anchor, dải chỉ số liên tục [start, start+count)) và
// bitstring thu hồi / tạm ngưng theo CHỈ SỐ (status_list). CSDL giữ phần còn lại: lô (vc_batches),
// chỉ số, bằng chứng Merkle và phong bì mã hoá của từng văn bằng đã tải. Cấp lô và tải phong bì ở
// batch.go; đổi trạng thái ở vcstatus.go.

// effective là trạng thái hiệu lực của một VC kèm nguồn: "chain" | "db-index" | "db".
// Status có thể là "unknown" khi không đọc được chuỗi (KHÔNG BAO GIỜ là "active"). Held = true: lô bị
// tạm giữ gốc (root_hold) nên Status là "suspended" dù bit của chỉ số chưa bật.
type effective struct {
	Status string `json:"status"`
	Source string `json:"source"`
	Drift  bool   `json:"drift"`
	Held   bool   `json:"held,omitempty"`
}

// baseEffective là phần KHÔNG cần chuỗi: hết hạn (theo CSDL, vì chuỗi không đo hạn); hàng thiếu chỉ số
// hoặc gốc lấy trạng thái trong CSDL; chế độ offline lấy trạng thái trong chỉ mục. needChain = true:
// phải hỏi chuỗi (get_batch_status).
func baseEffective(vc *db.Credential, now time.Time, offline bool) (e effective, needChain bool) {
	switch {
	case vc.ExpiresAt != nil && !vc.ExpiresAt.After(now):
		return effective{Status: "expired", Source: "db"}, false
	case vc.StatusIndex == nil || vc.MerkleRoot == nil || *vc.MerkleRoot == "":
		return effective{Status: vc.Status, Source: "db"}, false
	case offline:
		return effective{Status: vc.Status, Source: "db-index"}, false
	}
	return effective{}, true
}

// chainEffective là trạng thái của một VC theo get_batch_status của lô: lô đã thu hồi hoặc bit thu hồi
// → revoked; lô bị tạm giữ gốc hoặc bit tạm ngưng → suspended; còn lại active. Lô không có trên chuỗi
// hoặc chỉ số ngoài dải của lô → unknown (không bao giờ active).
func chainEffective(vc *db.Credential, bs *chain.BatchStatus) effective {
	idx := int64(*vc.StatusIndex)
	status, held := "unknown", false
	switch {
	case bs == nil || !bs.Contains(idx):
	case bs.Revoked || bs.IndexRevoked(idx):
		status = "revoked"
	case bs.Held:
		status, held = "suspended", true
	case bs.IndexSuspended(idx):
		status = "suspended"
	default:
		status = "active"
	}
	return effective{Status: status, Source: "chain", Drift: status != "unknown" && !held && status != vc.Status, Held: held}
}

// loadBatchStatuses đọc trạng thái các lô bằng get_batch_status (≤ 64 gốc mỗi lời gọi, tự chia cụm; thay
// cho 2 × 16 KB get_status_list mỗi đơn vị và get_root từng gốc). Không đọc được → lỗi, người gọi coi
// mọi VC của các lô đó là "unknown". Không đệm: trạng thái đổi theo giao dịch.
func (a *API) loadBatchStatuses(ctx context.Context, roots []string) (map[string]*chain.BatchStatus, error) {
	if len(roots) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(roots))
	uniq := make([]string, 0, len(roots))
	for _, r := range roots {
		if !seen[r] {
			seen[r] = true
			uniq = append(uniq, r)
		}
	}
	list, err := a.Chain.GetBatchStatuses(ctx, uniq)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*chain.BatchStatus, len(list))
	for i := range list {
		out[list[i].Root] = &list[i]
	}
	return out, nil
}

// effectiveFrom là trạng thái hiệu lực của NHIỀU VC từ trạng thái lô đã đọc (bs, hoặc bsErr khác nil khi
// không đọc được). Luật: hết hạn → thu hồi → tạm ngưng/tạm giữ → active; không đọc được thì "unknown".
func (a *API) effectiveFrom(rows []*db.Credential, bs map[string]*chain.BatchStatus, bsErr error) map[string]effective {
	out := make(map[string]effective, len(rows))
	now := time.Now()
	offline := a.Chain.Offline()
	for _, vc := range rows {
		e, needChain := baseEffective(vc, now, offline)
		if needChain {
			var st *chain.BatchStatus
			if bsErr == nil {
				st = bs[*vc.MerkleRoot]
			}
			e = chainEffective(vc, st)
		}
		out[vc.VCID] = e
	}
	return out
}

// effectiveStatuses là trạng thái hiệu lực của NHIỀU VC, đọc từ trạng thái lô trên chuỗi: MỘT lời gọi
// get_batch_status cho ≤ 64 lô, không hỏi đích danh từng VC. Không đệm.
func (a *API) effectiveStatuses(ctx context.Context, rows []*db.Credential) map[string]effective {
	now := time.Now()
	offline := a.Chain.Offline()
	var roots []string
	for _, vc := range rows {
		if _, need := baseEffective(vc, now, offline); need {
			roots = append(roots, *vc.MerkleRoot)
		}
	}
	bs, err := a.loadBatchStatuses(ctx, roots)
	return a.effectiveFrom(rows, bs, err)
}

// effectiveOne là effectiveStatuses cho một VC.
func (a *API) effectiveOne(ctx context.Context, c *db.Credential) effective {
	return a.effectiveStatuses(ctx, []*db.Credential{c})[c.VCID]
}

func (a *API) withStatus(r *http.Request, c *db.Credential) credentialWithStatus {
	return credentialWithStatus{Credential: c, Effective: a.effectiveOne(r.Context(), c)}
}

// withEffective (M-2) gắn effective {status, source, drift} cho cả danh sách bằng MỘT lượt
// effectiveStatuses.
func (a *API) withEffective(ctx context.Context, rows []db.Credential) []credentialWithStatus {
	ptrs := make([]*db.Credential, len(rows))
	for i := range rows {
		ptrs[i] = &rows[i]
	}
	effs := a.effectiveStatuses(ctx, ptrs)
	out := make([]credentialWithStatus, 0, len(rows))
	for _, c := range ptrs {
		out = append(out, credentialWithStatus{Credential: c, Effective: effs[c.VCID]})
	}
	return out
}

// withTypeLabels gắn nhãn tiếng Việt cho từng loại văn bằng trong số liệu biểu đồ.
func withTypeLabels(m map[string]any) map[string]any {
	if types, ok := m["byType"].([]services.TypeCount); ok {
		for i := range types {
			types[i].Label = vcTypeLabel(types[i].VCType)
		}
	}
	return m
}

func (a *API) IssuerStats(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	stats, err := a.Store.CredentialBreakdown(r.Context(), c.DID)
	if err != nil {
		return err
	}
	// Vòng 143 (B5): số văn bằng người học chưa nhận (chỉ mục CSDL, chỉ tính mục đã tải) và hạn uỷ quyền của chính đơn vị.
	unclaimed, err := a.Store.UnclaimedCount(r.Context(), c.DID)
	if err != nil {
		return err
	}
	stats["unclaimed"] = unclaimed
	// roleExpiresAt: MỘT lời gọi get_role; 0 = không hạn; offline hoặc chuỗi lỗi ⇒ null, không làm hỏng 200.
	var roleExpiresAt any
	if !a.Chain.Offline() {
		if info := a.Chain.RoleInfo(r.Context(), c.Address); info != nil {
			roleExpiresAt = info.ExpiresAt
		}
	}
	stats["roleExpiresAt"] = roleExpiresAt
	httpx.OK(w, http.StatusOK, withTypeLabels(stats))
	return nil
}

// batchPageParams: như pageParams nhưng cho tuyến theo lô: limit mặc định 10, trần 20 (mỗi lô kéo theo
// mọi văn bằng đã tải của nó để tính trạng thái). Khoá lạ → 400 trước khi kiểm limit/offset.
func batchPageParams(r *http.Request) (limit, offset int, err error) {
	for k := range r.URL.Query() {
		if k != "limit" && k != "offset" {
			return 0, 0, httpx.BadRequest("Tham số không được nhận: %s", k)
		}
	}
	if limit, err = queryInt(r, "limit", 10, 1, 20); err != nil {
		return 0, 0, err
	}
	if offset, err = queryInt(r, "offset", 0, 0, math.MaxInt32); err != nil {
		return 0, 0, err
	}
	return limit, offset, nil
}

// batchItem là một lô kèm số văn bằng ĐÃ TẢI theo trạng thái hiệu lực. count/received của BatchGroup:
// số đã đăng ký / số đã tải phong bì. Held/Revoked đọc từ chuỗi (false khi offline hoặc không đọc được).
type batchItem struct {
	services.BatchGroup
	Counts  map[string]int `json:"counts"`
	Held    bool           `json:"held"`
	Revoked bool           `json:"revoked"`
}

// batchPage dựng trang lô: một truy vấn lấy trạng thái của mọi văn bằng đã tải của các lô trong trang, rồi
// MỘT lời gọi get_batch_status (≤ 20 lô; không tăng theo tổng số lô). Không đọc được chuỗi ⇒ văn bằng
// vào "unknown", không 5xx.
func (a *API) batchPage(ctx context.Context, byAddress bool, key string, limit, offset int) (map[string]any, error) {
	groups, total, err := a.Store.BatchGroups(ctx, byAddress, key, limit, offset)
	if err != nil {
		return nil, err
	}
	items := make([]batchItem, len(groups))
	pos := make(map[string]int, len(groups))
	roots := make([]string, len(groups))
	for i, g := range groups {
		g.Label = vcTypeLabel(g.VCType)
		items[i] = batchItem{BatchGroup: g, Counts: map[string]int{"active": 0, "suspended": 0, "expired": 0, "revoked": 0, "unknown": 0}}
		pos[g.MerkleRoot] = i
		roots[i] = g.MerkleRoot
	}
	if len(roots) > 0 {
		rows, err := a.Store.BatchVCStates(ctx, roots)
		if err != nil {
			return nil, err
		}
		ptrs := make([]*db.Credential, len(rows))
		for i := range rows {
			ptrs[i] = &rows[i]
		}
		var bs map[string]*chain.BatchStatus
		var bsErr error
		if !a.Chain.Offline() {
			bs, bsErr = a.loadBatchStatuses(ctx, roots)
			for root, st := range bs {
				items[pos[root]].Held, items[pos[root]].Revoked = st.Held, st.Revoked
			}
		}
		effs := a.effectiveFrom(ptrs, bs, bsErr)
		for _, vc := range ptrs {
			i, ok := pos[*vc.MerkleRoot]
			if !ok {
				continue
			}
			st := effs[vc.VCID].Status
			if _, known := items[i].Counts[st]; !known {
				st = "unknown"
			}
			items[i].Counts[st]++
		}
	}
	return map[string]any{"items": items, "total": total}, nil
}

// IssuerBatches: các lô do chính đơn vị cấp đã đăng ký, mới nhất trước.
func (a *API) IssuerBatches(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	limit, offset, err := batchPageParams(r)
	if err != nil {
		return err
	}
	out, err := a.batchPage(r.Context(), false, c.DID, limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, out)
	return nil
}

func (a *API) IssuerCredentials(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	limit, offset, err := pageParams(r, "status", "merkleRoot")
	if err != nil {
		return err
	}
	merkleRoot := ""
	if r.URL.Query().Has("merkleRoot") {
		merkleRoot = r.URL.Query().Get("merkleRoot")
		if !reLowerRoot.MatchString(merkleRoot) {
			return httpx.BadRequest("merkleRoot: phải là 0x + 64 ký tự hex chữ thường")
		}
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", "active", "suspended", "expired", "revoked":
	default:
		return httpx.BadRequest("status: phải là active, suspended, expired hoặc revoked")
	}
	rows, err := a.Store.VCsByIssuer(r.Context(), c.DID, status, merkleRoot, limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, a.withEffective(r.Context(), rows))
	return nil
}

// IssuerCredential — một VC do chính issuer này cấp.
func (a *API) IssuerCredential(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	vc, err := a.Store.RequireVC(r.Context(), r.PathValue("vcId"))
	if err != nil {
		return err
	}
	if vc.IssuerDID != c.DID {
		return httpx.Forbidden("VC này không do bạn cấp")
	}
	httpx.OK(w, http.StatusOK, a.withStatus(r, vc))
	return nil
}

// IssuerEnvelope — phong bì mã hoá của một văn bằng, chỉ issuer đã cấp; người khác nhận 404
// (không lộ tồn tại).
func (a *API) IssuerEnvelope(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	env, err := a.Store.EnvelopeFor(r.Context(), r.PathValue("vcId"), c.DID)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{"envelope": env})
	return nil
}

// AdminCredential — một VC theo mã, cho màn hình quản trị.
//
// Admin cần địa chỉ issuer + chỉ số trạng thái (issuer_address, status_index) để ký được
// status_list::suspend_one|reinstate_one — hàm trên chuỗi nhận địa chỉ và chỉ số chứ không
// nhận chuỗi urn:uuid.
func (a *API) AdminCredential(w http.ResponseWriter, r *http.Request) error {
	vc, err := a.Store.RequireVC(r.Context(), r.PathValue("vcId"))
	if err != nil {
		return err
	}
	batch, err := a.batchInfoOf(r.Context(), vc)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, adminCredentialView{credentialWithStatus: a.withStatus(r, vc), Batch: batch})
	return nil
}

// batchInfo là trạng thái lô chứa một văn bằng (trường `batch` của GET /admin/credentials/{vcId}).
// Revoked == nil: không đọc được trên chuỗi (KHÔNG phải "chưa thu hồi"); offline luôn false.
type batchInfo struct {
	Root      string `json:"root"`
	Start     int    `json:"start"`
	Count     int    `json:"count"`
	Revoked   *bool  `json:"revoked"`
	RevokedAt *int64 `json:"revokedAt"`
}

// adminCredentialView = văn bằng + trạng thái hiệu lực + `batch`.
type adminCredentialView struct {
	credentialWithStatus
	Batch *batchInfo `json:"batch"`
}

// batchInfoOf: trạng thái lô chứa một văn bằng, cho màn hình admin. start/count = dải đã đăng ký của lô
// (bảng vc_batches). revoked/revokedAt đọc get_root trên chuỗi; offline: false/null; view lỗi hoặc gốc
// không có trên chuỗi: null/null (nuốt lỗi). Hàng không có merkle_root hoặc lô ⇒ nil (null).
func (a *API) batchInfoOf(ctx context.Context, vc *db.Credential) (*batchInfo, error) {
	if vc.MerkleRoot == nil || *vc.MerkleRoot == "" {
		return nil, nil
	}
	root := *vc.MerkleRoot
	b, err := a.Store.BatchByRoot(ctx, root)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, nil
	}
	if a.Chain.Offline() {
		f := false
		return &batchInfo{Root: root, Start: b.Start, Count: b.Count, Revoked: &f}, nil
	}
	rec, err := a.Chain.GetRootStrict(ctx, root)
	if err != nil || rec == nil {
		return &batchInfo{Root: root, Start: b.Start, Count: b.Count}, nil
	}
	revoked := rec.Revoked
	info := &batchInfo{Root: root, Start: b.Start, Count: b.Count, Revoked: &revoked}
	if rec.Revoked {
		at := rec.RevokedAt
		info.RevokedAt = &at
	}
	return info, nil
}

// evString đọc một trường sự kiện như String(ev.x ?? "") của JavaScript.
func evString(ev map[string]any, key string) string {
	v, ok := ev[key]
	if !ok || v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// ---------- Holder ----------

type credentialWithStatus struct {
	*db.Credential
	Effective effective `json:"effective"`
}

// GĐ4 (D3): các tuyến /holder/credentials* đã bỏ — holder đọc văn bằng qua hộp thư (inbox.go).

func (a *API) HolderPresentations(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	rows, err := a.Store.VPsByHolder(r.Context(), c.DID)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, rows)
	return nil
}

func (a *API) CreatePresentation(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		VPID        string         `json:"vpId"`
		VerifierDID *string        `json:"verifierDid"`
		Blob        map[string]any `json:"blob"`
		VPHash      string         `json:"vpHash"`
		ProofValue  string         `json:"proofValue"`
		Challenge   *string        `json:"challenge"`
		TTLSeconds  int            `json:"ttlSeconds"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if len(body.VPID) < 8 || len(body.VPID) > 200 {
		return httpx.BadRequest("vpId: phải dài 8..200 ký tự")
	}
	if body.Blob == nil {
		return httpx.BadRequest("blob: bắt buộc, phải là một đối tượng")
	}
	vpHash, err := httpx.Hash32(body.VPHash, "vpHash")
	if err != nil {
		return err
	}
	if len(body.ProofValue) < 16 {
		return httpx.BadRequest("proofValue: chữ ký quá ngắn")
	}
	// Các trường này được lưu lại nguyên văn: không trần thì mỗi chia sẻ ghi được tới ~2 MB.
	for _, f := range []struct {
		name  string
		value *string
	}{{"proofValue", &body.ProofValue}, {"verifierDid", body.VerifierDID}, {"challenge", body.Challenge}} {
		if f.value != nil && len(*f.value) > maxStoredField {
			return httpx.BadRequest("%s: tối đa %d ký tự", f.name, maxStoredField)
		}
	}
	if body.TTLSeconds == 0 {
		body.TTLSeconds = 3600
	}
	if body.TTLSeconds < 60 || body.TTLSeconds > 604800 {
		return httpx.BadRequest("ttlSeconds: thời hạn phải trong khoảng 60..604800 giây")
	}

	claims := middleware.ClaimsFrom(r.Context())

	// GĐ4 (D4): máy chủ không còn biết VC nào của ai nên bỏ kiểm sở hữu/trạng thái ở đây; lúc
	// xác minh, bước 5b so credentialSubject.id với holder của bản trình bày.
	// P3/C4: chỉ giữ bản trình bày ĐÃ MÃ HOÁ (khoá nằm trong fragment liên kết), trong bảng
	// share_blobs có hạn — không còn ghim IPFS.
	if err := assertShareBlob(body.Blob); err != nil {
		return err
	}

	lim := a.Cfg.Limits
	if lim.ShareMaxActivePerWallet > 0 {
		n, err := a.Store.CountActiveShares(r.Context(), claims.DID)
		if err != nil {
			return err
		}
		if n >= lim.ShareMaxActivePerWallet {
			return httpx.TooMany(3600, "Bạn đang có quá nhiều liên kết chia sẻ còn hạn (tối đa %d), hãy thu hồi bớt hoặc chờ hết hạn", lim.ShareMaxActivePerWallet)
		}
	}
	ct, _ := body.Blob["ct"].(string)
	if lim.ShareMaxTotalBytes > 0 {
		total, err := a.shareBytes.get(r.Context(), a.Store.ShareBlobBytes)
		if err != nil {
			return err
		}
		if total+int64(len(ct)) > int64(lim.ShareMaxTotalBytes) {
			return httpx.Busy(3600, "Kho chia sẻ đang đầy, thử lại sau")
		}
	}

	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)

	vp, share, err := a.Store.CreateVP(r.Context(), services.CreateVPInput{
		VPID: body.VPID, HolderDID: claims.DID, VerifierDID: body.VerifierDID,
		Blob: body.Blob, VPHash: vpHash, ProofValue: body.ProofValue,
		Challenge: body.Challenge, TTL: time.Duration(body.TTLSeconds) * time.Second,
		ShareToken: token,
	})
	if err != nil {
		return err
	}
	a.shareBytes.add(int64(len(ct)))
	a.Store.Audit(r.Context(), claims.Address, services.AuditShareCreate, &body.VPID,
		map[string]any{"ttlSeconds": body.TTLSeconds})
	httpx.OK(w, http.StatusCreated, map[string]any{
		"vp":    vp,
		"share": map[string]any{"token": share.Token, "expiresAt": share.ExpiresAt},
	})
	return nil
}

func (a *API) HolderShares(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	limit, offset, err := pageParams(r)
	if err != nil {
		return err
	}
	rows, err := a.Store.SharesByHolder(r.Context(), c.DID, limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, rows)
	return nil
}

func (a *API) RevokeShare(w http.ResponseWriter, r *http.Request) error {
	token := r.PathValue("token")
	if token == "" {
		return httpx.BadRequest("Thiếu mã chia sẻ trên đường dẫn")
	}
	c := middleware.ClaimsFrom(r.Context())
	vpID, err := a.Store.RevokeShareToken(r.Context(), token, c.DID)
	if err != nil {
		return err
	}
	a.Store.Audit(r.Context(), c.Address, services.AuditShareRevoke, &vpID, nil)
	httpx.OK(w, http.StatusOK, map[string]any{"revoked": true})
	return nil
}
