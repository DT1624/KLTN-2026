package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/merkle"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Gói v2 (25/11/2026): chuỗi chỉ giữ GỐC MERKLE của lô (vc_anchor) và bitstring thu hồi /
// tạm ngưng theo CHỈ SỐ (status_list). CSDL giữ phần còn lại: chỉ số, bằng chứng Merkle và
// phong bì mã hoá của từng văn bằng. Mọi handler ở đây phải giống hệt backend TypeScript
// (backend/src/services/vc.service.ts, routes/issuer.routes.ts): cùng thứ tự kiểm, cùng
// mã lỗi, cùng thông điệp.

// effective là trạng thái hiệu lực của một VC kèm nguồn: "chain" | "db-index" | "db".
// Status có thể là "unknown" khi không đọc được chuỗi (KHÔNG BAO GIỜ là "active").
type effective struct {
	Status string `json:"status"`
	Source string `json:"source"`
	Drift  bool   `json:"drift"`
}

// effectiveStatuses là trạng thái hiệu lực của NHIỀU VC, đọc từ bitstring trên chuỗi: MỘT
// lần get_status_list mỗi issuer × mỗi mục đích (không hỏi đích danh từng VC) và MỘT lần
// get_root mỗi gốc. Luật: hết hạn (theo CSDL, vì chuỗi không đo hạn) → thu hồi (bit thu hồi
// hoặc gốc bị admin thu hồi) → tạm ngưng → active. Không đọc được chuỗi thì "unknown".
// Hàng không có chỉ số (dữ liệu gói v1) lấy trạng thái trong CSDL, nguồn "db". Không đệm.
// Giống backend TypeScript (vc.service.ts effectiveStatuses).
func (a *API) effectiveStatuses(ctx context.Context, rows []*db.Credential) map[string]effective {
	return a.effectiveStatusesOpt(ctx, rows, true)
}

// effectiveStatusesOpt: withRoots=false bỏ get_root và luật "gốc thu hồi" (chỉ đọc dải bit);
// dùng cho danh sách lô, nơi đếm theo lô không cần tra từng gốc.
func (a *API) effectiveStatusesOpt(ctx context.Context, rows []*db.Credential, withRoots bool) map[string]effective {
	out := make(map[string]effective, len(rows))
	live := []*db.Credential{}
	now := time.Now()
	for _, vc := range rows {
		switch {
		case vc.ExpiresAt != nil && !vc.ExpiresAt.After(now):
			out[vc.VCID] = effective{"expired", "db", false}
		case vc.StatusIndex == nil:
			out[vc.VCID] = effective{vc.Status, "db", false}
		default:
			live = append(live, vc)
		}
	}
	if len(live) == 0 {
		return out
	}
	if a.Chain.Offline() {
		for _, vc := range live {
			out[vc.VCID] = effective{vc.Status, "db-index", false}
		}
		return out
	}

	issuers := []string{}
	seenIssuer := map[string]bool{}
	roots := []string{}
	seenRoot := map[string]bool{}
	for _, vc := range live {
		if !seenIssuer[vc.IssuerAddress] {
			seenIssuer[vc.IssuerAddress] = true
			issuers = append(issuers, vc.IssuerAddress)
		}
		if vc.MerkleRoot != nil && *vc.MerkleRoot != "" && !seenRoot[*vc.MerkleRoot] {
			seenRoot[*vc.MerkleRoot] = true
			roots = append(roots, *vc.MerkleRoot)
		}
	}
	type pair struct{ rev, sus []byte }
	lists := make(map[string]pair, len(issuers))
	// rootRevoked: có khoá = đọc được; giá trị = gốc đã bị thu hồi. Không có khoá = không đọc được.
	rootRevoked := make(map[string]bool, len(roots))
	var mu sync.Mutex
	forEachLimit(len(issuers), 4, func(i int) {
		var p pair
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); p.rev = a.Chain.GetStatusList(ctx, issuers[i], chain.PurposeRevoke) }()
		go func() { defer wg.Done(); p.sus = a.Chain.GetStatusList(ctx, issuers[i], chain.PurposeSuspend) }()
		wg.Wait()
		mu.Lock()
		lists[issuers[i]] = p
		mu.Unlock()
	})
	if withRoots {
		forEachLimit(len(roots), 8, func(i int) {
			if rec := a.Chain.GetRoot(ctx, roots[i]); rec != nil {
				mu.Lock()
				rootRevoked[roots[i]] = rec.Revoked
				mu.Unlock()
			}
		})
	}

	for _, vc := range live {
		idx := *vc.StatusIndex
		l := lists[vc.IssuerAddress]
		rootKnown, rootRev := true, false // gốc rỗng (hàng không có merkle_root): coi là chưa thu hồi
		if withRoots && vc.MerkleRoot != nil && *vc.MerkleRoot != "" {
			rootRev, rootKnown = rootRevoked[*vc.MerkleRoot]
		}
		var status string
		switch {
		case l.rev != nil && merkle.BitAt(l.rev, idx):
			status = "revoked"
		case rootKnown && rootRev:
			status = "revoked"
		case l.rev == nil || l.sus == nil || !rootKnown:
			status = "unknown"
		case merkle.BitAt(l.sus, idx):
			status = "suspended"
		default:
			status = "active"
		}
		out[vc.VCID] = effective{status, "chain", status != "unknown" && status != vc.Status}
	}
	return out
}

// effectiveOne là effectiveStatuses cho một VC.
func (a *API) effectiveOne(ctx context.Context, c *db.Credential) effective {
	return a.effectiveStatuses(ctx, []*db.Credential{c})[c.VCID]
}

func (a *API) withStatus(r *http.Request, c *db.Credential) credentialWithStatus {
	return credentialWithStatus{Credential: c, Effective: a.effectiveOne(r.Context(), c)}
}

// withEffective (M-2) gắn effective {status, source, drift} cho cả danh sách bằng MỘT lượt
// effectiveStatuses — giống withEffective bên TypeScript.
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
	// Vòng 143 (B5): số văn bằng người học chưa nhận (chỉ mục CSDL) và hạn uỷ quyền của chính đơn vị.
	unclaimed, err := a.Store.UnclaimedCount(r.Context(), c.DID)
	if err != nil {
		return err
	}
	stats["unclaimed"] = unclaimed
	// roleExpiresAt: MỘT lời gọi get_info; 0 = không hạn; offline hoặc chuỗi lỗi ⇒ null, không làm hỏng 200.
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
// mọi văn bằng của nó để tính trạng thái). Khoá lạ → 400 trước khi kiểm limit/offset.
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

// batchItem là một lô kèm số văn bằng theo trạng thái hiệu lực.
type batchItem struct {
	services.BatchGroup
	Counts map[string]int `json:"counts"`
}

// batchPage dựng trang lô: một truy vấn lấy mọi văn bằng của các lô trong trang, rồi MỘT lượt
// effectiveStatusesOpt (≤ 2 get_status_list mỗi đơn vị, không get_root; không tăng
// theo tổng số lô). Không đọc được chuỗi ⇒ văn bằng vào "unknown", không 5xx.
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
		rows, err := a.Store.VCsOfRoots(ctx, roots)
		if err != nil {
			return nil, err
		}
		ptrs := make([]*db.Credential, len(rows))
		for i := range rows {
			ptrs[i] = &rows[i]
		}
		// Không đọc get_root: hợp đồng v2 lật bit thu hồi mọi chỉ số khi admin_revoke_root
		// (vc_anchor.move), nên dải bit đã đủ để đếm theo lô.
		effs := a.effectiveStatusesOpt(ctx, ptrs, false)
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

// IssuerBatches: các lô do chính đơn vị cấp đã cấp, mới nhất trước.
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
	// Bộ lọc ?status trước đây bị BỎ QUA ở bản Go (bản TS có lọc) — L-05.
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
// status_list::revoke|suspend|reinstate — hàm trên chuỗi nhận địa chỉ và chỉ số chứ không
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
	Count     int    `json:"count"`
	Revoked   *bool  `json:"revoked"`
	RevokedAt *int64 `json:"revokedAt"`
}

// adminCredentialView = văn bằng + trạng thái hiệu lực + `batch` (giống `{...row, batch}` bên TS).
type adminCredentialView struct {
	credentialWithStatus
	Batch *batchInfo `json:"batch"`
}

// batchInfoOf: trạng thái lô chứa một văn bằng, cho màn hình admin. count = số văn bằng cùng gốc
// trong chỉ mục CSDL. revoked/revokedAt đọc get_root trên chuỗi; offline: false/null; view lỗi
// hoặc gốc không có trên chuỗi: null/null (nuốt lỗi). Hàng không có merkle_root ⇒ nil (null).
// Giống batchInfoOf bên TypeScript (review.service.ts).
func (a *API) batchInfoOf(ctx context.Context, vc *db.Credential) (*batchInfo, error) {
	if vc.MerkleRoot == nil || *vc.MerkleRoot == "" {
		return nil, nil
	}
	root := *vc.MerkleRoot
	count, err := a.Store.CountByMerkleRoot(ctx, root)
	if err != nil {
		return nil, err
	}
	if a.Chain.Offline() {
		f := false
		return &batchInfo{Root: root, Count: count, Revoked: &f}, nil
	}
	rec, err := a.Chain.GetRootStrict(ctx, root)
	if err != nil || rec == nil {
		return &batchInfo{Root: root, Count: count}, nil
	}
	revoked := rec.Revoked
	info := &batchInfo{Root: root, Count: count, Revoked: &revoked}
	if rec.Revoked {
		at := rec.RevokedAt
		info.RevokedAt = &at
	}
	return info, nil
}

// ---------- Thân yêu cầu cấp ----------

// issueItemBody là một văn bằng trong thân yêu cầu cấp (zIssueItem bên TypeScript). Không còn
// onChainVcId / ipfsCid / vcIdHash: chuỗi chỉ biết gốc Merkle và chỉ số; phong bì mã hoá đi
// THẲNG trong thân. DecodeJSON từ chối trường lạ (DisallowUnknownFields).
type issueItemBody struct {
	VCID        string         `json:"vcId"`
	StatusIndex *int           `json:"statusIndex"`
	ContentHash string         `json:"contentHash"`
	ProofValue  string         `json:"proofValue"`
	MerkleProof *[]string      `json:"merkleProof"`
	Envelope    map[string]any `json:"envelope"`
	InboxTag    string         `json:"inboxTag"`
	AckHash     string         `json:"ackHash"`
	IssuedAt    string         `json:"issuedAt"`
	ExpiresAt   *string        `json:"expiresAt"`
}

// issueBody là thân POST /issuer/credentials: một lô 1..256 văn bằng, một gốc Merkle, một giao dịch.
type issueBody struct {
	TxHash string          `json:"txHash"`
	Root   string          `json:"root"`
	VCType int             `json:"vcType"`
	Items  []issueItemBody `json:"items"`
}

// reissueBody là thân POST /issuer/credentials/{vcId}/reissue (C3): đúng một văn bằng mới.
type reissueBody struct {
	TxHash string        `json:"txHash"`
	Root   string        `json:"root"`
	VCType int           `json:"vcType"`
	Item   issueItemBody `json:"item"`
}

// issueItem là issueItemBody đã qua kiểm định dạng.
type issueItem struct {
	vcID                    string
	statusIndex             int
	contentHash, proofValue string
	merkleProof             []string
	envelope                map[string]any
	inboxTag, ackHash       string
	issuedAt                time.Time
	expiresAt               *time.Time
}

// issueInput là thân cấp đã qua kiểm định dạng.
type issueInput struct {
	txHash, root string
	vcType       int
	items        []*issueItem
}

// parseItem kiểm định dạng một văn bằng (zod: trim, độ dài, regex). where là tiền tố thông báo lỗi.
func parseItem(b *issueItemBody, where string) (*issueItem, error) {
	var it issueItem
	it.vcID = strings.TrimSpace(b.VCID)
	if n := utf8.RuneCountInString(it.vcID); n < 8 || n > 200 {
		return nil, httpx.BadRequest("%svcId: phải dài 8..200 ký tự", where)
	}
	var err error
	if b.StatusIndex == nil {
		return nil, httpx.BadRequest("%sstatusIndex: bắt buộc", where)
	}
	if *b.StatusIndex < 0 || *b.StatusIndex > chain.StatusListSize-1 {
		return nil, httpx.BadRequest("%sstatusIndex: phải là số nguyên trong khoảng 0..%d", where, chain.StatusListSize-1)
	}
	it.statusIndex = *b.StatusIndex
	if it.contentHash, err = httpx.Hash32(b.ContentHash, where+"contentHash"); err != nil {
		return nil, err
	}
	it.proofValue = strings.TrimSpace(b.ProofValue)
	if utf8.RuneCountInString(it.proofValue) < 16 {
		return nil, httpx.BadRequest("%sproofValue: chữ ký quá ngắn", where)
	}
	if b.MerkleProof == nil {
		return nil, httpx.BadRequest("%smerkleProof: bắt buộc", where)
	}
	if len(*b.MerkleProof) > chain.MaxMerkleProof {
		return nil, httpx.BadRequest("%smerkleProof: tối đa %d phần tử", where, chain.MaxMerkleProof)
	}
	it.merkleProof = make([]string, 0, len(*b.MerkleProof))
	for _, p := range *b.MerkleProof {
		h, err := httpx.Hash32(p, where+"merkleProof")
		if err != nil {
			return nil, err
		}
		it.merkleProof = append(it.merkleProof, h)
	}
	if b.Envelope == nil {
		return nil, httpx.BadRequest("%senvelope: bắt buộc, phải là một đối tượng", where)
	}
	it.envelope = b.Envelope
	if it.inboxTag, err = httpx.InboxTag(b.InboxTag, where+"inboxTag"); err != nil {
		return nil, err
	}
	if it.ackHash, err = httpx.AckHex(b.AckHash, where+"ackHash"); err != nil {
		return nil, err
	}
	// Như z.string().datetime(): ISO 8601 kết thúc `Z`, không nhận offset (M-4).
	var ok bool
	if it.issuedAt, ok = httpx.Datetime(b.IssuedAt); !ok {
		return nil, httpx.BadRequest("%sissuedAt: phải theo định dạng ISO 8601 kết thúc bằng Z", where)
	}
	if b.ExpiresAt != nil {
		t, tok := httpx.Datetime(*b.ExpiresAt)
		if !tok {
			return nil, httpx.BadRequest("%sexpiresAt: phải theo định dạng ISO 8601 kết thúc bằng Z", where)
		}
		it.expiresAt = &t
	}
	return &it, nil
}

// parseHead kiểm txHash, root, vcType — phần chung của cấp lô và cấp lại.
func parseHead(txHash, root string, vcType int) (string, string, int, error) {
	tx, err := httpx.TxHash(txHash, "txHash")
	if err != nil {
		return "", "", 0, err
	}
	rt, vt, err := parseRootType(root, vcType)
	if err != nil {
		return "", "", 0, err
	}
	return tx, rt, vt, nil
}

// parseRootType kiểm root, vcType — phần của thân cấp không có txHash (tuyến kiểm khô).
func parseRootType(root string, vcType int) (string, int, error) {
	rt, err := httpx.Hash32(root, "root")
	if err != nil {
		return "", 0, err
	}
	vt, err := httpx.VCType(vcType, "vcType")
	if err != nil {
		return "", 0, err
	}
	return rt, vt, nil
}

// issueCheckBody là thân POST /issuer/credentials/check (H-1): thân cấp lô bỏ txHash —
// txHash gửi kèm là trường lạ nên bị từ chối (zIssueCheckBody .strict()).
type issueCheckBody struct {
	Root   string          `json:"root"`
	VCType int             `json:"vcType"`
	Items  []issueItemBody `json:"items"`
}

// reissueCheckBody là thân POST /issuer/credentials/{vcId}/reissue/check (H-1): thân cấp lại bỏ txHash.
type reissueCheckBody struct {
	Root   string        `json:"root"`
	VCType int           `json:"vcType"`
	Item   issueItemBody `json:"item"`
}

// parseItems kiểm định dạng mọi văn bằng của một lô.
func parseItems(bodies []issueItemBody) ([]*issueItem, error) {
	if len(bodies) < 1 || len(bodies) > chain.MaxBatchItems {
		return nil, httpx.BadRequest("items: cần 1..%d văn bằng", chain.MaxBatchItems)
	}
	items := make([]*issueItem, 0, len(bodies))
	for i := range bodies {
		it, err := parseItem(&bodies[i], fmt.Sprintf("items[%d].", i))
		if err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, nil
}

func parseIssueBody(r *http.Request) (*issueInput, error) {
	var body issueBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return nil, err
	}
	var in issueInput
	var err error
	if in.txHash, in.root, in.vcType, err = parseHead(body.TxHash, body.Root, body.VCType); err != nil {
		return nil, err
	}
	if in.items, err = parseItems(body.Items); err != nil {
		return nil, err
	}
	return &in, nil
}

// parseIssueCheckBody: như parseIssueBody nhưng không có txHash (in.txHash rỗng).
func parseIssueCheckBody(r *http.Request) (*issueInput, error) {
	var body issueCheckBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return nil, err
	}
	var in issueInput
	var err error
	if in.root, in.vcType, err = parseRootType(body.Root, body.VCType); err != nil {
		return nil, err
	}
	if in.items, err = parseItems(body.Items); err != nil {
		return nil, err
	}
	return &in, nil
}

func parseReissueBody(r *http.Request) (*issueInput, error) {
	var body reissueBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return nil, err
	}
	var in issueInput
	var err error
	if in.txHash, in.root, in.vcType, err = parseHead(body.TxHash, body.Root, body.VCType); err != nil {
		return nil, err
	}
	it, err := parseItem(&body.Item, "item.")
	if err != nil {
		return nil, err
	}
	in.items = []*issueItem{it}
	return &in, nil
}

// parseReissueCheckBody: như parseReissueBody nhưng không có txHash.
func parseReissueCheckBody(r *http.Request) (*issueInput, error) {
	var body reissueCheckBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return nil, err
	}
	var in issueInput
	var err error
	if in.root, in.vcType, err = parseRootType(body.Root, body.VCType); err != nil {
		return nil, err
	}
	it, err := parseItem(&body.Item, "item.")
	if err != nil {
		return nil, err
	}
	in.items = []*issueItem{it}
	return &in, nil
}

// vcIDHashOf = "0x" + SHA3-256(vcId UTF-8 thô) — khoá aad của phong bì; máy chủ tự tính.
func vcIDHashOf(vcID string) string { return auth.SHA3256String(vcID) }

// assertBatchShape: hình dạng của lô, kiểm TRƯỚC mọi thứ khác (rẻ nhất): chỉ số tăng nghiêm
// ngặt theo thứ tự items (đúng thứ tự hợp đồng đòi cho indices), vcId không trùng trong lô.
func assertBatchShape(items []*issueItem) error {
	for i := 1; i < len(items); i++ {
		if items[i].statusIndex <= items[i-1].statusIndex {
			return httpx.BadRequest("statusIndex phải tăng nghiêm ngặt theo thứ tự items")
		}
	}
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		if seen[it.vcID] {
			return httpx.BadRequest("items: có vcId trùng lặp trong lô")
		}
		seen[it.vcID] = true
	}
	return nil
}

// Ba phép kiểm ngoài chuỗi theo từng mục, dùng chung cho tuyến cấp thật (dừng ở lỗi đầu) và
// tuyến kiểm khô (gom lỗi) — một nguồn thông điệp duy nhất.
func itemMerkleError(i int, it *issueItem, root string) error {
	leaf, err := merkle.LeafOf(it.contentHash)
	if err != nil || !merkle.VerifyProof(leaf, it.merkleProof, root) {
		return httpx.BadRequest("items[%d] (%s): lá và bằng chứng Merkle không dẫn tới gốc %s", i, it.vcID, root)
	}
	return nil
}

func itemEnvelopeError(it *issueItem, issuerAddr string) error {
	return assertEnvelope(it.envelope, vcIDHashOf(it.vcID), issuerAddr, it.inboxTag)
}

func itemExpiryError(it *issueItem) error {
	if it.expiresAt != nil && !it.expiresAt.After(it.issuedAt) {
		return httpx.BadRequest("Thời điểm hết hạn phải sau thời điểm cấp")
	}
	return nil
}

// assertItemsOffChain: các phép kiểm ngoài chuỗi của một lô cấp (dùng chung cho cấp mới và
// cấp lại), đúng thứ tự backend TypeScript: lá + bằng chứng ⇒ gốc → cấu trúc phong bì (gồm
// inboxTag) → hạn → vcId chưa tồn tại (409) → gốc chưa ghi nhận (409) → chỉ số chưa dùng của
// issuer (409).
//
// P3: máy chủ KHÔNG thấy nội dung văn bằng nên không tính lại contentHash; rào thay thế: ví
// holder tự kiểm sau giải mã, bước xác minh "nội dung khớp bản neo" và cấu trúc phong bì.
func (a *API) assertItemsOffChain(ctx context.Context, issuerAddr, root string, items []*issueItem) error {
	for i, it := range items {
		if err := itemMerkleError(i, it, root); err != nil {
			return err
		}
	}
	for _, it := range items {
		if err := itemEnvelopeError(it, issuerAddr); err != nil {
			return err
		}
	}
	// GĐ4 (D4): M-1 và "không tự cấp" đã chuyển sang trình duyệt issuer; máy chủ không biết người nhận.
	for _, it := range items {
		if err := itemExpiryError(it); err != nil {
			return err
		}
	}
	ids := make([]string, len(items))
	idxs := make([]int, len(items))
	for i, it := range items {
		ids[i] = it.vcID
		idxs[i] = it.statusIndex
	}
	if dup, err := a.Store.FirstExistingVCID(ctx, ids); err != nil {
		return err
	} else if dup != "" {
		return httpx.Conflict("VC này đã được ghi nhận: %s", dup)
	}
	if ok, err := a.Store.MerkleRootRecorded(ctx, root); err != nil {
		return err
	} else if ok {
		return httpx.Conflict("Gốc Merkle này đã được ghi nhận")
	}
	if idx, used, err := a.Store.UsedStatusIndex(ctx, issuerAddr, idxs); err != nil {
		return err
	} else if used {
		return httpx.Conflict("Chỉ số trạng thái %d đã được cấp cho một văn bằng khác", idx)
	}
	return nil
}

// checkIssuedBatch: mọi phép kiểm của tuyến cấp lô TRƯỚC bước xác minh giao dịch (hình dạng lô →
// kiểm ngoài chuỗi). Dùng chung cho tuyến thật (IssueCredential) và tuyến kiểm khô (H-1) —
// không ghi gì. Giống checkIssuedBatch bên TypeScript.
func (a *API) checkIssuedBatch(ctx context.Context, issuerAddr, root string, items []*issueItem) error {
	if err := assertBatchShape(items); err != nil {
		return err
	}
	return a.assertItemsOffChain(ctx, issuerAddr, root, items)
}

// CheckIssueCredential: kiểm khô tuyến cấp lô (H-1) — chạy ĐÚNG các phép kiểm trước bước xác
// minh giao dịch, trước khi issuer tốn gas ký. Không ghi gì. 200 {ok:true}; lỗi cùng mã/thông điệp.
func (a *API) CheckIssueCredential(w http.ResponseWriter, r *http.Request) error {
	in, err := parseIssueCheckBody(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	issuer, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	if err := assertBatchShape(in.items); err != nil {
		return err
	}
	problems, err := a.collectIssueProblems(ctx, issuer.Address, in.root, in.items)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{"ok": len(problems) == 0, "problems": problems})
	return nil
}

// issueProblem là một lỗi của kiểm khô; index/vcId là null khi không gắn với một mục.
type issueProblem struct {
	Index   *int    `json:"index"`
	VCID    *string `json:"vcId"`
	Message string  `json:"message"`
}

// collectIssueProblems gom MỌI lỗi mà tuyến cấp thật sẽ gặp (nó dừng ở lỗi đầu), theo lượt:
// (1) từng mục tăng dần, tối đa một lỗi ngoài chuỗi đầu tiên (Merkle → phong bì → hạn);
// (2) vcId đã tồn tại; (3) gốc đã tồn tại (index null); (4) chỉ số đã dùng. Chỉ đọc.
func (a *API) collectIssueProblems(ctx context.Context, issuerAddr, root string, items []*issueItem) ([]issueProblem, error) {
	problems := []issueProblem{}
	add := func(i int, msg string) {
		idx, id := i, items[i].vcID
		problems = append(problems, issueProblem{Index: &idx, VCID: &id, Message: msg})
	}
	for i, it := range items {
		for _, err := range []error{itemMerkleError(i, it, root), itemEnvelopeError(it, issuerAddr), itemExpiryError(it)} {
			if err != nil {
				add(i, err.Error())
				break
			}
		}
	}
	ids := make([]string, len(items))
	idxs := make([]int, len(items))
	for i, it := range items {
		ids[i] = it.vcID
		idxs[i] = it.statusIndex
	}
	existing, err := a.Store.ExistingVCIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	for i, it := range items {
		if existing[it.vcID] {
			add(i, httpx.Conflict("VC này đã được ghi nhận: %s", it.vcID).Error())
		}
	}
	if ok, err := a.Store.MerkleRootRecorded(ctx, root); err != nil {
		return nil, err
	} else if ok {
		problems = append(problems, issueProblem{Message: httpx.Conflict("Gốc Merkle này đã được ghi nhận").Error()})
	}
	used, err := a.Store.UsedStatusIndexes(ctx, issuerAddr, idxs)
	if err != nil {
		return nil, err
	}
	for i, it := range items {
		if used[it.statusIndex] {
			add(i, httpx.Conflict("Chỉ số trạng thái %d đã được cấp cho một văn bằng khác", it.statusIndex).Error())
		}
	}
	return problems, nil
}

// evString đọc một trường sự kiện như String(ev.x ?? "") của JavaScript.
func evString(ev map[string]any, key string) string {
	v, ok := ev[key]
	if !ok || v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// assertAnchoredEvent: giao dịch neo phải phát VCBatchAnchoredEvent của đúng gốc và đúng
// issuer. Offline bỏ qua (không có giao dịch thật).
func (a *API) assertAnchoredEvent(tx *chain.Transaction, root, issuerAddr string) error {
	if a.Chain.Offline() {
		return nil
	}
	ev := chain.FindEvent(tx, a.Chain.Module("vc_anchor")+"::VCBatchAnchoredEvent")
	if ev == nil {
		return httpx.BadRequest("Giao dịch không phát VCBatchAnchoredEvent")
	}
	if strings.ToLower(evString(ev, "root")) != root {
		return httpx.BadRequest("Gốc Merkle không khớp sự kiện trên chuỗi")
	}
	if got, err := chain.NormalizeAddress(evString(ev, "issuer")); err != nil || got != issuerAddr {
		return httpx.BadRequest("Người neo trong sự kiện trên chuỗi không khớp người gửi giao dịch")
	}
	return nil
}

// assertRootOnChain: hỏi lại chuỗi sau khi xác minh giao dịch (quyết định #19, V2): gốc phải
// đang tồn tại, của đúng issuer, đúng loại, đúng số văn bằng và chưa bị thu hồi — nếu không
// thì giao dịch có thật nhưng không phải thứ sắp ghi → 409. Offline bỏ qua.
func (a *API) assertRootOnChain(ctx context.Context, root, issuerAddr string, vcType, count int) error {
	if a.Chain.Offline() {
		return nil
	}
	r := a.Chain.GetRoot(ctx, root)
	if r == nil {
		return httpx.Conflict("Trên chuỗi chưa có gốc Merkle này — giao dịch không neo gốc đó")
	}
	if r.Issuer != issuerAddr {
		return httpx.Conflict("Trên chuỗi gốc Merkle này thuộc về issuer khác")
	}
	if r.VCType != vcType {
		return httpx.Conflict("Trên chuỗi gốc Merkle có loại %d, không phải %d", r.VCType, vcType)
	}
	if r.Count != int64(count) {
		return httpx.Conflict("Trên chuỗi gốc Merkle neo %d văn bằng, không phải %d", r.Count, count)
	}
	if r.Revoked {
		return httpx.Conflict("Gốc Merkle này đã bị thu hồi trên chuỗi")
	}
	return nil
}

// batchInput dựng đầu vào lưu trữ từ thân đã kiểm.
func (in *issueInput) batchInput(issuer *db.Entity) services.SaveVCBatchInput {
	items := make([]services.SaveVCItem, len(in.items))
	for i, it := range in.items {
		items[i] = services.SaveVCItem{
			VCID:        it.vcID,
			StatusIndex: it.statusIndex,
			InboxTag:    it.inboxTag,
			AckHash:     it.ackHash,
			ContentHash: it.contentHash,
			ProofValue:  it.proofValue,
			MerkleProof: it.merkleProof,
			Envelope:    it.envelope,
			IssuedAt:    it.issuedAt,
			ExpiresAt:   it.expiresAt,
		}
	}
	return services.SaveVCBatchInput{
		IssuerDID: issuer.DID, IssuerAddress: issuer.Address, VCType: in.vcType,
		Root: in.root, TxHash: in.txHash, Items: items,
	}
}

func (in *issueInput) indices() []int64 {
	out := make([]int64, len(in.items))
	for i, it := range in.items {
		out[i] = int64(it.statusIndex)
	}
	return out
}

// IssueCredential: cấp lô văn bằng (vc_anchor::anchor_batch). Thứ tự (rẻ trước, đắt sau, giống
// hệt TypeScript): thân → hình dạng lô → kiểm ngoài chuỗi → giao dịch anchor_batch → sự kiện của
// CHÍNH giao dịch → hỏi lại chuỗi get_root → MỘT giao dịch CSDL → audit. 201 {root,count,vcIds}.
func (a *API) IssueCredential(w http.ResponseWriter, r *http.Request) error {
	in, err := parseIssueBody(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	claims := middleware.ClaimsFrom(ctx)
	issuer, err := a.Store.RequireEntity(ctx, claims.Address)
	if err != nil {
		return err
	}
	if err := a.checkIssuedBatch(ctx, issuer.Address, in.root, in.items); err != nil {
		return err
	}
	// Tham số giao dịch phải đúng là lô đang ghi (S-02): cùng gốc, loại và dãy chỉ số.
	tx, err := a.Chain.VerifyTransactionArgs(ctx, in.txHash, a.Chain.EntryAnchorBatch(), issuer.Address,
		[]chain.Arg{chain.ArgBytes(in.root), chain.ArgU64(int64(in.vcType)), chain.ArgU64s(in.indices())})
	if err != nil {
		return err
	}
	if err := a.assertAnchoredEvent(tx, in.root, issuer.Address); err != nil {
		return err
	}
	if err := a.assertRootOnChain(ctx, in.root, issuer.Address, in.vcType, len(in.items)); err != nil {
		return err
	}
	if err := a.Store.SaveVCBatch(ctx, in.batchInput(issuer)); err != nil {
		return err
	}
	vcIDs := make([]string, len(in.items))
	for i, it := range in.items {
		vcIDs[i] = it.vcID
		id := it.vcID
		a.Store.Audit(ctx, issuer.Address, services.AuditVCIssue, &id, map[string]any{
			"vcType": in.vcType, "txHash": in.txHash,
			"root": in.root, "statusIndex": it.statusIndex,
		})
	}
	httpx.OK(w, http.StatusCreated, map[string]any{"root": in.root, "count": len(in.items), "vcIds": vcIDs})
	return nil
}

// parseReason: lý do đổi trạng thái — trim, ≥ 2 ký tự, ≤ 64 BYTE UTF-8 (ghi nguyên văn lên
// chuỗi; hợp đồng từ chối quá 64 byte, E_REASON_TOO_LONG). Giống zStatusReason.
func parseReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if len(utf16.Encode([]rune(reason))) < 2 {
		return "", httpx.BadRequest("reason: lý do tối thiểu 2 ký tự")
	}
	if len(reason) > 64 {
		return "", httpx.BadRequest("reason: lý do dài tối đa 64 byte (UTF-8)")
	}
	return reason, nil
}

// maxReasonCode khớp constants::MAX_REASON_CODE của hợp đồng (0 khác … 8 lệnh pháp lý).
const maxReasonCode = 8

// reasonFields là cặp trường lý do của mọi tuyến đổi trạng thái: ĐÚNG MỘT trong `reason`
// (chuỗi tự do, hàm cũ) hoặc `reasonCode` (số 0..8, hàm *_coded). reasonCode giữ dạng thô để
// từ chối "1.5", "\"1\"", true… bằng một thông điệp rõ thay vì lỗi giải mã chung.
type reasonFields struct {
	Reason     *string         `json:"reason"`
	ReasonCode json.RawMessage `json:"reasonCode"`
}

// chainReason là lý do đã kiểm: text (hàm cũ) hoặc code (hàm *_coded).
type chainReason struct {
	text  string
	code  int
	coded bool
}

// arg là kỳ vọng cho tham số lý do của giao dịch (vector<u8> hoặc u8).
func (c chainReason) arg() chain.Arg {
	if c.coded {
		return chain.ArgU8(c.code)
	}
	return chain.ArgBytes(chain.UTF8ToHex(c.text))
}

// stored là giá trị ghi vào CSDL / audit: đúng chuỗi hợp đồng ghi trên chuỗi ("RCnn" với mã).
func (c chainReason) stored() string {
	if c.coded {
		return fmt.Sprintf("RC%02d", c.code)
	}
	return c.text
}

// parseReasonFields: thiếu cả hai, có cả hai, hoặc reasonCode không phải số nguyên 0..8 → 400.
// validate là quy tắc chuỗi cũ của từng tuyến (parseReason / validReason).
func parseReasonFields(f reasonFields, validate func(string) (string, error)) (chainReason, error) {
	hasCode := len(f.ReasonCode) > 0 && string(f.ReasonCode) != "null"
	switch {
	case f.Reason != nil && hasCode:
		return chainReason{}, httpx.BadRequest("Chỉ được gửi một trong hai trường reason hoặc reasonCode, không được gửi cả hai")
	case f.Reason == nil && !hasCode:
		return chainReason{}, httpx.BadRequest("Thiếu lý do: cần đúng một trong hai trường reason (chuỗi) hoặc reasonCode (số nguyên 0..8)")
	case hasCode:
		n, err := strconv.Atoi(string(f.ReasonCode))
		if err != nil || n < 0 || n > maxReasonCode {
			return chainReason{}, httpx.BadRequest("reasonCode: phải là số nguyên trong khoảng 0..%d", maxReasonCode)
		}
		return chainReason{code: n, coded: true}, nil
	}
	text, err := validate(*f.Reason)
	if err != nil {
		return chainReason{}, err
	}
	return chainReason{text: text}, nil
}

// stateOf là tên trạng thái VC theo (used, revoked, suspended) trên chuỗi: thu hồi đứng trên tạm ngưng.
func stateOf(s *chain.OnChainStatus) string {
	switch {
	case s == nil:
		return "không đọc được"
	case s.Revoked:
		return "revoked"
	case s.Suspended:
		return "suspended"
	case s.Used:
		return "active"
	}
	return "chưa cấp"
}

// ChangeVCStatus đổi trạng thái VC sau khi giao dịch tương ứng đã lên chuỗi (status_list).
// Hai đường, khớp contract (status_list::assert_can_change) và vc.service.ts changeStatus:
// admin/root: revoke / suspend / reinstate mọi danh sách; issuer đã cấp VC: revoke / suspend
// danh sách của mình, KHÔNG kích hoạt lại được. Luật chuyển trạng thái kiểm lại ở đây.
func (a *API) ChangeVCStatus(next string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		vcID := r.PathValue("vcId")
		if vcID == "" {
			return httpx.BadRequest("Thiếu mã VC trên đường dẫn")
		}
		var body struct {
			reasonFields
			TxHash string `json:"txHash"`
		}
		if err := httpx.DecodeJSON(r, &body); err != nil {
			return err
		}
		reason, err := parseReasonFields(body.reasonFields, parseReason)
		if err != nil {
			return err
		}
		txHash, err := httpx.TxHash(body.TxHash, "txHash")
		if err != nil {
			return err
		}

		ctx := r.Context()
		claims := middleware.ClaimsFrom(ctx)
		actor, err := a.Store.RequireEntity(ctx, claims.Address)
		if err != nil {
			return err
		}
		vc, err := a.Store.RequireVC(ctx, vcID)
		if err != nil {
			return err
		}

		isAdmin := actor.Role == "admin" || actor.Role == "root"
		isIssuer := vc.IssuerAddress == actor.Address
		if !isIssuer && !isAdmin {
			return httpx.Forbidden("Chỉ issuer đã cấp hoặc admin mới đổi được trạng thái")
		}
		if vc.Status == "revoked" {
			return httpx.Conflict("VC đã bị thu hồi, không đổi được nữa")
		}
		if next == "suspended" && vc.Status != "active" {
			return httpx.Conflict("Chỉ tạm ngưng được VC đang hoạt động")
		}
		if next == "active" && vc.Status != "suspended" {
			return httpx.Conflict("Chỉ kích hoạt lại được VC đang tạm ngưng")
		}
		// Contract chỉ cho admin kích hoạt lại, để tránh issuer tự ngưng/bật né kiểm toán.
		if next == "active" && !isAdmin {
			return httpx.Forbidden("Chỉ admin mới kích hoạt lại được VC đã tạm ngưng")
		}
		// M-06 (issuer bị tạm ngưng/thu hồi hoặc DID không ACTIVE thì không tự đổi trạng thái
		// VC) do contract chặn khi nối chuỗi. Chế độ offline không mô hình hoá điều đó.

		// Giao dịch phải nhắm đúng VC này (S-02): đúng danh sách của issuer, đúng chỉ số, đúng lý do.
		if vc.StatusIndex == nil {
			return httpx.BadRequest("VC này thuộc gói cũ, không có chỉ số trạng thái — không đối chiếu được giao dịch")
		}
		expectedFn := a.Chain.EntryStatusReinstate()
		if reason.coded {
			expectedFn = a.Chain.EntryStatusReinstateCoded()
		}
		switch next {
		case "revoked":
			expectedFn = a.Chain.EntryStatusRevoke()
			if reason.coded {
				expectedFn = a.Chain.EntryStatusRevokeCoded()
			}
		case "suspended":
			expectedFn = a.Chain.EntryStatusSuspend()
			if reason.coded {
				expectedFn = a.Chain.EntryStatusSuspendCoded()
			}
		}
		if _, err := a.Chain.VerifyTransactionArgs(ctx, txHash, expectedFn, actor.Address, []chain.Arg{
			chain.ArgAddress(vc.IssuerAddress),
			chain.ArgU64s([]int64{int64(*vc.StatusIndex)}),
			reason.arg(),
		}); err != nil {
			return err
		}

		// Chống phát lại: giao dịch có thật nhưng CŨ vẫn qua mọi phép kiểm trên. Chuỗi hiện
		// tại phải đúng là trạng thái sắp ghi, nếu không chỉ mục sẽ nói dối về văn bằng.
		if !a.Chain.Offline() {
			if onChain := stateOf(a.Chain.GetStatus(ctx, vc.IssuerAddress, *vc.StatusIndex)); onChain != next {
				return httpx.Conflict("Trên chuỗi VC đang \"%s\", không phải \"%s\" — giao dịch đã cũ", onChain, next)
			}
		}

		row, err := a.Store.UpdateVCStatus(ctx, vcID, next, reason.stored(), txHash)
		if err != nil {
			return err
		}
		action := services.AuditVCReinstate
		switch next {
		case "revoked":
			action = services.AuditVCRevoke
		case "suspended":
			action = services.AuditVCSuspend
		}
		a.Store.Audit(ctx, actor.Address, action, &vcID,
			map[string]any{"reason": reason.stored(), "txHash": txHash, "byAdmin": isAdmin})
		httpx.OK(w, http.StatusOK, row)
		return nil
	}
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
