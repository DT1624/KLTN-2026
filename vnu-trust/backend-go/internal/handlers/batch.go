package handlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/merkle"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Cấp lô 2 bước (gói v3, docs/THIET-KE-V3.md mục 4):
//  1. POST /issuer/batches: đối chiếu giao dịch neo (anchor_batch) rồi đăng ký lô (gốc + dải chỉ số).
//  2. POST /issuer/batches/{root}/items: tải phong bì + bằng chứng Merkle theo phần ≤ 128 mục; mỗi mục
//     kiểm lại với gốc và dải của lô. Tải lại cùng một mục là không đổi.
// POST /issuer/batches/{root}/items/check kiểm khô đúng luật của bước 2, không ghi.
// Cấp lại (reissue, review.go) dùng cùng bộ kiểm mục nhưng là lô một văn bằng, một giao dịch CSDL.

// issueItemBody là một văn bằng trong thân tải phong bì (và thân cấp lại). Không có onChainVcId / ipfsCid
// / vcIdHash: chuỗi chỉ biết gốc Merkle và chỉ số; phong bì mã hoá đi THẲNG trong thân. DecodeJSON từ
// chối trường lạ (DisallowUnknownFields).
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

// registerBatchBody là thân POST /issuer/batches. start, count dùng con trỏ để phân biệt "thiếu" với 0.
type registerBatchBody struct {
	TxHash string `json:"txHash"`
	Root   string `json:"root"`
	VCType int    `json:"vcType"`
	Start  *int   `json:"start"`
	Count  *int   `json:"count"`
}

// itemsBody là thân POST /issuer/batches/{root}/items và .../items/check.
type itemsBody struct {
	Items []issueItemBody `json:"items"`
}

// reissueBody là thân POST /issuer/credentials/{vcId}/reissue (C3): đúng một văn bằng mới; item.statusIndex
// là chỉ số bắt đầu (start) của lô một văn bằng.
type reissueBody struct {
	TxHash string        `json:"txHash"`
	Root   string        `json:"root"`
	VCType int           `json:"vcType"`
	Item   issueItemBody `json:"item"`
}

// reissueCheckBody là thân POST /issuer/credentials/{vcId}/reissue/check (H-1): thân cấp lại bỏ txHash.
type reissueCheckBody struct {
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

// issueInput là thân cấp lại đã qua kiểm định dạng.
type issueInput struct {
	txHash, root string
	vcType       int
	items        []*issueItem
}

// parseItem kiểm định dạng một văn bằng (trim, độ dài, regex). where là tiền tố thông báo lỗi.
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

// parseHead kiểm txHash, root, vcType — phần chung của đăng ký lô và cấp lại.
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

// parseRootType kiểm root, vcType — phần của thân không có txHash (tuyến kiểm khô).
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

// parseItems kiểm định dạng mọi văn bằng của một phần tải (1..MaxItemsPerUpload mục).
func parseItems(bodies []issueItemBody) ([]*issueItem, error) {
	if len(bodies) < 1 || len(bodies) > chain.MaxItemsPerUpload {
		return nil, httpx.BadRequest("items: cần 1..%d văn bằng", chain.MaxItemsPerUpload)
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

// Ba phép kiểm ngoài chuỗi theo từng mục, dùng chung cho tải thật (dừng ở lỗi đầu), tuyến kiểm khô (gom
// lỗi) và cấp lại — một nguồn thông điệp duy nhất.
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

// P3: máy chủ KHÔNG thấy nội dung văn bằng nên không tính lại contentHash; rào thay thế: ví holder tự kiểm
// sau giải mã, bước xác minh "nội dung khớp bản neo" và cấu trúc phong bì. GĐ4 (D4): M-1 và "không tự cấp"
// đã chuyển sang trình duyệt issuer; máy chủ không biết người nhận.

// assertRootOnChain: hỏi lại chuỗi sau khi xác minh giao dịch (quyết định #19, V2): gốc phải đang tồn
// tại, của đúng issuer, đúng loại, đúng dải [start, start+count) và chưa bị thu hồi — nếu không thì giao
// dịch có thật nhưng không phải thứ sắp ghi → 409. Không đọc được → 502. Trả thời điểm neo trên chuỗi.
// Offline bỏ qua (trả giờ hiện tại).
func (a *API) assertRootOnChain(ctx context.Context, root, issuerAddr string, vcType, start, count int) (time.Time, error) {
	if a.Chain.Offline() {
		return time.Now(), nil
	}
	r, err := a.Chain.GetRootStrict(ctx, root)
	if err != nil {
		return time.Time{}, err
	}
	switch {
	case r == nil:
		return time.Time{}, httpx.Conflict("Trên chuỗi chưa có gốc Merkle này — giao dịch không neo gốc đó")
	case r.Issuer != issuerAddr:
		return time.Time{}, httpx.Conflict("Trên chuỗi gốc Merkle này thuộc về issuer khác")
	case r.VCType != vcType:
		return time.Time{}, httpx.Conflict("Trên chuỗi gốc Merkle có loại %d, không phải %d", r.VCType, vcType)
	case r.Start != int64(start) || r.Count != int64(count):
		return time.Time{}, httpx.Conflict("Trên chuỗi gốc Merkle phủ chỉ số [%d, %d), không phải [%d, %d)",
			r.Start, r.Start+r.Count, start, start+count)
	case r.Revoked:
		return time.Time{}, httpx.Conflict("Gốc Merkle này đã bị thu hồi trên chuỗi")
	}
	if r.AnchoredAt > 0 {
		return time.Unix(r.AnchoredAt, 0), nil
	}
	return time.Now(), nil
}

// ---------- Bước 1: đăng ký lô ----------

func parseRegisterBatchBody(r *http.Request) (txHash, root string, vcType, start, count int, err error) {
	var body registerBatchBody
	if err = httpx.DecodeJSON(r, &body); err != nil {
		return
	}
	if txHash, root, vcType, err = parseHead(body.TxHash, body.Root, body.VCType); err != nil {
		return
	}
	start, count, err = parseBatchRange(body.Start, body.Count)
	return
}

// parseBatchRange kiểm dải [start, start+count) của lô — dùng chung cho đăng ký lô và kiểm khô tiền neo.
func parseBatchRange(startP, countP *int) (start, count int, err error) {
	if countP == nil || *countP < 1 || *countP > chain.MaxBatchSize {
		return 0, 0, httpx.BadRequest("count: phải là số nguyên trong khoảng 1..%d", chain.MaxBatchSize)
	}
	if startP == nil || *startP < 0 {
		return 0, 0, httpx.BadRequest("start: phải là số nguyên không âm")
	}
	start, count = *startP, *countP
	if start+count > chain.StatusListSize {
		return 0, 0, httpx.BadRequest("start + count không được vượt quá %d", chain.StatusListSize)
	}
	return start, count, nil
}

// assertStartIsNext: lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị (cùng nguồn với GET /issuer/status-list/next).
func (a *API) assertStartIsNext(ctx context.Context, issuerAddr string, start int) error {
	next, err := a.Chain.GetNextIndex(ctx, issuerAddr)
	if err != nil {
		return err
	}
	if int64(start) != next {
		return httpx.Conflict("Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là %d, không phải %d", next, start)
	}
	return nil
}

// RegisterBatch: đăng ký lô (vc_anchor::anchor_batch). Thứ tự (rẻ trước, đắt sau): thân → gốc chưa đăng ký
// (409) → giao dịch anchor_batch(root, vc_type, start, count) của đúng người gửi → sự kiện neo của CHÍNH
// giao dịch khớp gốc, đơn vị, loại, dải → hỏi lại chuỗi get_root (409) → INSERT vc_batches (trùng → 409)
// → audit. 201 {root, start, count}.
func (a *API) RegisterBatch(w http.ResponseWriter, r *http.Request) error {
	txHash, root, vcType, start, count, err := parseRegisterBatchBody(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	issuer, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	if existing, err := a.Store.BatchByRoot(ctx, root); err != nil {
		return err
	} else if existing != nil {
		return httpx.Conflict("Gốc Merkle này đã được ghi nhận")
	}
	tx, err := a.Chain.VerifyTransactionArgs(ctx, txHash, a.Chain.EntryAnchorBatch(), issuer.Address, []chain.Arg{
		chain.ArgBytes(root), chain.ArgU64(int64(vcType)), chain.ArgU64(int64(start)), chain.ArgU64(int64(count)),
	})
	if err != nil {
		return err
	}
	ev, err := a.Chain.BatchAnchoredEvent(tx)
	if err != nil {
		return err
	}
	if ev != nil {
		if err := ev.Check(root, issuer.Address, int64(vcType), int64(start), int64(count)); err != nil {
			return err
		}
	}
	anchoredAt, err := a.assertRootOnChain(ctx, root, issuer.Address, vcType, start, count)
	if err != nil {
		return err
	}
	// Online: chuỗi tự từ chối start != next_index (abort 0xbd9) trước khi tới dịch vụ. Offline không có chuỗi
	// nên chỉ mục phải tự giữ đúng luật đó, cùng nguồn với GET /issuer/status-list/next.
	if a.Chain.Offline() {
		if err := a.assertStartIsNext(ctx, issuer.Address, start); err != nil {
			return err
		}
	}
	batch := &db.VCBatch{
		MerkleRoot: root, IssuerAddress: issuer.Address, IssuerDID: issuer.DID, VCType: vcType,
		Start: start, Count: count, AnchorTxHash: txHash, AnchoredAt: anchoredAt,
	}
	if err := a.Store.InsertBatch(ctx, batch); err != nil {
		return err
	}
	a.Store.Audit(ctx, issuer.Address, services.AuditVCIssue, &root, map[string]any{
		"vcType": vcType, "txHash": txHash, "root": root, "start": start, "count": count,
	})
	httpx.OK(w, http.StatusCreated, map[string]any{"root": root, "start": start, "count": count})
	return nil
}

// ---------- Bước 2: tải phong bì theo phần ----------

// itemProblem là một lỗi của một mục khi tải (err mang mã trạng thái: 400 hình dạng, 409 trùng).
type itemProblem struct {
	index int
	vcID  string
	err   error
}

// itemPlan là kết quả phân loại một phần tải: mục mới cần ghi, số mục tải lại không đổi, các lỗi.
type itemPlan struct {
	fresh     []*issueItem
	unchanged int
	problems  []itemProblem
}

// planItems phân loại từng mục của một phần tải, mỗi mục tối đa MỘT lỗi, rẻ trước đắt sau: trùng trong
// yêu cầu → chỉ số trong dải của lô → bằng chứng Merkle với gốc → phong bì → hạn (đều 400) → rồi một lượt
// truy vấn CSDL: vcId đã tải và KHÔNG cùng (gốc, chỉ số, contentHash) → 409; vcId đã tải và cùng bộ đó →
// không đổi; chỉ số đã tải cho vcId khác → 409. Chỉ đọc.
func (a *API) planItems(ctx context.Context, b *db.VCBatch, items []*issueItem) (*itemPlan, error) {
	plan := &itemPlan{}
	add := func(i int, err error) {
		plan.problems = append(plan.problems, itemProblem{index: i, vcID: items[i].vcID, err: err})
	}
	seenID := make(map[string]bool, len(items))
	seenIdx := make(map[int]bool, len(items))
	ok := make([]bool, len(items))
	for i, it := range items {
		var err error
		switch {
		case seenID[it.vcID]:
			err = httpx.BadRequest("items[%d]: vcId trùng lặp trong yêu cầu: %s", i, it.vcID)
		case seenIdx[it.statusIndex]:
			err = httpx.BadRequest("items[%d] (%s): chỉ số trạng thái %d trùng lặp trong yêu cầu", i, it.vcID, it.statusIndex)
		case it.statusIndex < b.Start || it.statusIndex >= b.Start+b.Count:
			err = httpx.BadRequest("items[%d] (%s): chỉ số trạng thái %d nằm ngoài dải [%d, %d) của lô",
				i, it.vcID, it.statusIndex, b.Start, b.Start+b.Count)
		default:
			for _, e := range []error{itemMerkleError(i, it, b.MerkleRoot), itemEnvelopeError(it, b.IssuerAddress), itemExpiryError(it)} {
				if e != nil {
					err = e
					break
				}
			}
		}
		seenID[it.vcID], seenIdx[it.statusIndex] = true, true
		if err != nil {
			add(i, err)
			continue
		}
		ok[i] = true
	}

	ids := make([]string, len(items))
	idxs := make([]int, len(items))
	for i, it := range items {
		ids[i], idxs[i] = it.vcID, it.statusIndex
	}
	byID, byIndex, err := a.Store.ItemRefs(ctx, b.IssuerAddress, ids, idxs)
	if err != nil {
		return nil, err
	}
	for i, it := range items {
		if !ok[i] {
			continue
		}
		if ref, dup := byID[it.vcID]; dup {
			if ref.MerkleRoot == b.MerkleRoot && ref.StatusIndex == it.statusIndex && ref.ContentHash == it.contentHash {
				plan.unchanged++
			} else {
				add(i, httpx.Conflict("VC này đã được ghi nhận: %s", it.vcID))
			}
			continue
		}
		if _, used := byIndex[it.statusIndex]; used {
			add(i, httpx.Conflict("Chỉ số trạng thái %d đã được cấp cho một văn bằng khác", it.statusIndex))
			continue
		}
		plan.fresh = append(plan.fresh, it)
	}
	return plan, nil
}

// ownBatch trả lô theo gốc nếu thuộc về đơn vị đang đăng nhập; không có hoặc của người khác → 404 (không
// lộ tồn tại).
func (a *API) ownBatch(ctx context.Context, root, issuerAddr string) (*db.VCBatch, error) {
	b, err := a.Store.BatchByRoot(ctx, root)
	if err != nil {
		return nil, err
	}
	if b == nil || b.IssuerAddress != issuerAddr {
		return nil, httpx.NotFound("Không tìm thấy lô văn bằng")
	}
	return b, nil
}

// parseItemsRequest đọc gốc trên đường dẫn và thân {items} của hai tuyến tải: hình dạng trước, rồi mới
// tra lô (400 trước 404).
func parseItemsRequest(r *http.Request) (string, []*issueItem, error) {
	root, err := httpx.Hash32(r.PathValue("root"), "root")
	if err != nil {
		return "", nil, err
	}
	var body itemsBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return "", nil, err
	}
	items, err := parseItems(body.Items)
	if err != nil {
		return "", nil, err
	}
	return root, items, nil
}

// UploadBatchItems: tải một phần (≤ 128 mục) phong bì + bằng chứng của lô đã đăng ký. Lô phải thuộc người
// gọi (404). Mục đã tải với cùng (gốc, chỉ số, vcId, contentHash) là không đổi; khác → 409. Lỗi đầu tiên
// làm cả yêu cầu thất bại (không ghi gì). 201 nếu có mục mới, 200 nếu mọi mục đã có: {root, inserted, unchanged}.
func (a *API) UploadBatchItems(w http.ResponseWriter, r *http.Request) error {
	root, items, err := parseItemsRequest(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	issuer, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	b, err := a.ownBatch(ctx, root, issuer.Address)
	if err != nil {
		return err
	}
	plan, err := a.planItems(ctx, b, items)
	if err != nil {
		return err
	}
	if len(plan.problems) > 0 {
		return plan.problems[0].err
	}
	save := make([]services.SaveVCItem, len(plan.fresh))
	for i, it := range plan.fresh {
		save[i] = it.saveItem()
	}
	if len(save) > 0 {
		if err := a.Store.SaveBatchItems(ctx, b, save); err != nil {
			return err
		}
	}
	status := http.StatusOK
	if len(save) > 0 {
		status = http.StatusCreated
	}
	httpx.OK(w, status, map[string]any{"root": root, "inserted": len(save), "unchanged": plan.unchanged})
	return nil
}

// issueProblem là một lỗi của kiểm khô; index/vcId là null khi không gắn với một mục.
type issueProblem struct {
	Index   *int    `json:"index"`
	VCID    *string `json:"vcId"`
	Message string  `json:"message"`
}

// CheckBatchItems: kiểm khô tuyến tải (H-1) — đúng luật của UploadBatchItems nhưng gom MỌI lỗi và không
// ghi gì, trước khi issuer tốn công tải. 200 {ok, problems, new, unchanged}.
func (a *API) CheckBatchItems(w http.ResponseWriter, r *http.Request) error {
	root, items, err := parseItemsRequest(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	issuer, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	b, err := a.ownBatch(ctx, root, issuer.Address)
	if err != nil {
		return err
	}
	plan, err := a.planItems(ctx, b, items)
	if err != nil {
		return err
	}
	problems := make([]issueProblem, len(plan.problems))
	for i, p := range plan.problems {
		idx, id := p.index, p.vcID
		problems[i] = issueProblem{Index: &idx, VCID: &id, Message: p.err.Error()}
	}
	httpx.OK(w, http.StatusOK, map[string]any{
		"ok": len(problems) == 0, "problems": problems, "new": len(plan.fresh), "unchanged": plan.unchanged,
	})
	return nil
}

// checkBatchBody là thân POST /issuer/batches/check: dải của lô + các mục như tuyến tải.
type checkBatchBody struct {
	Root   string          `json:"root"`
	VCType int             `json:"vcType"`
	Start  *int            `json:"start"`
	Count  *int            `json:"count"`
	Items  []issueItemBody `json:"items"`
}

// CheckBatch: kiểm khô TIỀN NEO — chạy trước khi đơn vị tốn gas neo gốc. Không ghi CSDL, không gửi gì lên
// chuỗi. Thứ tự (rẻ trước, đắt sau): thân và dải (400) → hình dạng items (400) → vcType ∈ mặt nạ của đơn vị
// (403; chỉ khi có chuỗi, offline không biết mặt nạ) → start = chỉ số kế tiếp (409) → gốc chưa ghi nhận
// (409) → từng mục bằng đúng planItems của tuyến tải (lô tổng hợp, bỏ điều kiện "lô đã đăng ký").
// 200 {ok, problems: [{index, vcId, message}]}.
func (a *API) CheckBatch(w http.ResponseWriter, r *http.Request) error {
	var body checkBatchBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	root, vcType, err := parseRootType(body.Root, body.VCType)
	if err != nil {
		return err
	}
	start, count, err := parseBatchRange(body.Start, body.Count)
	if err != nil {
		return err
	}
	items, err := parseItems(body.Items)
	if err != nil {
		return err
	}
	ctx := r.Context()
	issuer, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	if !a.Chain.Offline() {
		id, err := a.Chain.GetIdentity(ctx, issuer.Address)
		if err != nil {
			return err
		}
		if id.VCTypeMask&vcType == 0 {
			return httpx.Forbidden("Đơn vị không được cấp loại văn bằng này (vcType %d nằm ngoài mặt nạ %d)", vcType, id.VCTypeMask)
		}
	}
	if err := a.assertStartIsNext(ctx, issuer.Address, start); err != nil {
		return err
	}
	if existing, err := a.Store.BatchByRoot(ctx, root); err != nil {
		return err
	} else if existing != nil {
		return httpx.Conflict("Gốc Merkle này đã được ghi nhận")
	}
	// Lô tổng hợp chỉ để planItems đọc dải, gốc và đơn vị; không bao giờ được ghi.
	plan, err := a.planItems(ctx, &db.VCBatch{MerkleRoot: root, IssuerAddress: issuer.Address, VCType: vcType,
		Start: start, Count: count}, items)
	if err != nil {
		return err
	}
	problems := make([]issueProblem, len(plan.problems))
	for i, p := range plan.problems {
		idx, id := p.index, p.vcID
		problems[i] = issueProblem{Index: &idx, VCID: &id, Message: p.err.Error()}
	}
	httpx.OK(w, http.StatusOK, map[string]any{"ok": len(problems) == 0, "problems": problems})
	return nil
}

// saveItem đổi mục đã kiểm sang dạng lưu trữ.
func (it *issueItem) saveItem() services.SaveVCItem {
	return services.SaveVCItem{
		VCID: it.vcID, StatusIndex: it.statusIndex, InboxTag: it.inboxTag, AckHash: it.ackHash,
		ContentHash: it.contentHash, ProofValue: it.proofValue, MerkleProof: it.merkleProof,
		Envelope: it.envelope, IssuedAt: it.issuedAt, ExpiresAt: it.expiresAt,
	}
}

// assertReissueOffChain: các phép kiểm ngoài chuỗi của văn bằng mới trong cấp lại, rẻ trước đắt sau:
// bằng chứng Merkle (lô một văn bằng) → phong bì → hạn (400) → vcId chưa tồn tại → gốc chưa đăng ký →
// chỉ số chưa dùng của issuer (409).
func (a *API) assertReissueOffChain(ctx context.Context, issuerAddr, root string, it *issueItem) error {
	for _, err := range []error{itemMerkleError(0, it, root), itemEnvelopeError(it, issuerAddr), itemExpiryError(it)} {
		if err != nil {
			return err
		}
	}
	byID, byIndex, err := a.Store.ItemRefs(ctx, issuerAddr, []string{it.vcID}, []int{it.statusIndex})
	if err != nil {
		return err
	}
	if _, dup := byID[it.vcID]; dup {
		return httpx.Conflict("VC này đã được ghi nhận: %s", it.vcID)
	}
	if b, err := a.Store.BatchByRoot(ctx, root); err != nil {
		return err
	} else if b != nil {
		return httpx.Conflict("Gốc Merkle này đã được ghi nhận")
	}
	if _, used := byIndex[it.statusIndex]; used {
		return httpx.Conflict("Chỉ số trạng thái %d đã được cấp cho một văn bằng khác", it.statusIndex)
	}
	return nil
}
