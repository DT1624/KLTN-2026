package handlers

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/merkle"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Xem xét văn bằng theo lô (C2), cấp lại (C3) và chuyển ví (P4.2), ở gói v2:
//   - C2: admin xử lý mọi VC; issuer cha xử lý VC của sub-issuer của mình. Một lô thuộc
//     đúng MỘT danh sách trạng thái (một issuer) vì status_list::revoke/suspend nhận một
//     địa chỉ issuer. Thu hồi issuer không làm VC mất hiệu lực.
//   - C3: cấp lại là một giao dịch nguyên tử vc_anchor::reissue (neo gốc mới + thu hồi chỉ
//     số cũ lý do "replaced"). Chuỗi KHÔNG lưu liên kết cũ → mới; liên kết nằm ở CSDL.
//   - P4.2: ghi liên kết ví cũ → ví mới khi holder mất khoá (chỉ ở CSDL).
//
// Mọi handler ở đây phải giống hệt backend TypeScript (backend/src/services/review.service.ts):
// cùng thứ tự kiểm, cùng mã lỗi.

// BatchResult giống hệt bản TypeScript.
type BatchResult struct {
	// Đã đổi trạng thái trên chuỗi và đã ghi chỉ mục.
	Changed []string `json:"changed"`
	// Hợp đồng bỏ qua (đã ở trạng thái đích, đã thu hồi, hoặc đang không active khi tạm ngưng).
	Skipped []string `json:"skipped"`
	// Đã đổi trên chuỗi nhưng trạng thái HIỆN TẠI đã khác (có thao tác khác chen vào) — không ghi.
	Stale []string `json:"stale"`
}

type batchBody struct {
	Action string   `json:"action"`
	VCIDs  []string `json:"vcIds"`
	reasonFields
	TxHash string `json:"txHash"`
	// Lý do đã kiểm (điền ở parseBatchBody, không đọc từ JSON).
	reason chainReason
}

// parseBatchBody: allowReinstate chỉ bật ở tuyến admin (kích hoạt lại là quyền của admin); tuyến
// issuer cha vẫn chỉ nhận suspend | revoke, thông điệp cũ, ngay ở bước hình dạng.
func parseBatchBody(r *http.Request, allowReinstate bool) (*batchBody, string, error) {
	var b batchBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return nil, "", err
	}
	if allowReinstate {
		if b.Action != "suspend" && b.Action != "revoke" && b.Action != "reinstate" {
			return nil, "", httpx.BadRequest("action: phải là suspend, revoke hoặc reinstate")
		}
	} else if b.Action != "suspend" && b.Action != "revoke" {
		return nil, "", httpx.BadRequest("action: phải là suspend hoặc revoke")
	}
	if len(b.VCIDs) < 1 || len(b.VCIDs) > chain.MaxBatchItems {
		return nil, "", httpx.BadRequest("vcIds: cần 1..%d văn bằng", chain.MaxBatchItems)
	}
	ids := make([]string, len(b.VCIDs))
	for i, id := range b.VCIDs {
		id = strings.TrimSpace(id)
		if n := utf8.RuneCountInString(id); n < 8 || n > 200 {
			return nil, "", httpx.BadRequest("vcIds: mỗi mã phải dài 8..200 ký tự")
		}
		ids[i] = id
	}
	b.VCIDs = ids
	reason, err := parseReasonFields(b.reasonFields, parseReason)
	if err != nil {
		return nil, "", err
	}
	b.reason = reason
	txHash, err := httpx.TxHash(b.TxHash, "txHash")
	if err != nil {
		return nil, "", err
	}
	return &b, txHash, nil
}

// canApply là luật bỏ qua của hợp đồng (status_list::can_apply), áp lên chỉ mục khi offline.
func canApply(vc *db.Credential, target string) bool {
	if vc.Status == "revoked" {
		return false
	}
	if target == "revoked" {
		return true
	}
	// Kích hoạt lại chỉ áp lên văn bằng đang tạm ngưng.
	if target == "active" {
		return vc.Status == "suspended"
	}
	return vc.Status == "active"
}

// chainStateOf là trạng thái của một chỉ số theo cặp bitstring (thu hồi, tạm ngưng); nil =
// không đọc được.
func chainStateOf(rev, sus []byte, idx int) string {
	if rev == nil || sus == nil {
		return "không đọc được"
	}
	if merkle.BitAt(rev, idx) {
		return "revoked"
	}
	if merkle.BitAt(sus, idx) {
		return "suspended"
	}
	return "active"
}

// anyToInt đọc số nguyên từ trường sự kiện (u8/u64: fullnode trả số hoặc chuỗi thập phân).
func anyToInt(v any) (int64, bool) {
	switch t := v.(type) {
	case float64:
		return int64(t), true
	case string:
		n, err := strconv.ParseInt(t, 10, 64)
		return n, err == nil
	}
	return 0, false
}

// batchChangedIndices: tập chỉ số đã đổi theo StatusChangedEvent của CHÍNH giao dịch — không
// tin danh sách client gửi. Sự kiện phải thuộc đúng danh sách issuer và đúng hành động.
func (a *API) batchChangedIndices(tx *chain.Transaction, issuerAddr, action string) (map[int]bool, error) {
	ev := chain.FindEvent(tx, a.Chain.Module("status_list")+"::StatusChangedEvent")
	list, ok := ev["changed"].([]any)
	if ev == nil || !ok {
		return nil, httpx.BadRequest("Giao dịch không phát StatusChangedEvent")
	}
	want := int64(chain.ActionSuspend)
	switch action {
	case "revoke":
		want = chain.ActionRevoke
	case "reinstate":
		want = chain.ActionReinstate
	}
	got, gotOK := anyToInt(ev["action"])
	evIssuer, err := chain.NormalizeAddress(evString(ev, "issuer"))
	if err != nil || evIssuer != issuerAddr || !gotOK || got != want {
		return nil, httpx.BadRequest("StatusChangedEvent không khớp danh sách issuer hoặc hành động của giao dịch")
	}
	out := make(map[int]bool, len(list))
	for _, v := range list {
		if n, ok := anyToInt(v); ok {
			out[int(n)] = true
		}
	}
	return out, nil
}

// batchChange ghi chỉ mục sau một giao dịch xử lý theo lô. Thứ tự (rẻ trước, đắt sau; mã lỗi):
// hình dạng lô 1..256, không trùng (400) → VC tồn tại (404) → cùng một issuer (400) → có chỉ
// số trạng thái (400) → quyền issuer cha (403) → giao dịch status_list::revoke|suspend(issuer,
// indices tăng dần, reason) → sự kiện StatusChangedEvent của CHÍNH giao dịch (400) → trạng
// thái hiện tại trên chuỗi (409 nếu cả lô đã cũ) → ghi.
func (a *API) batchChange(parent bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		b, txHash, err := parseBatchBody(r, !parent)
		if err != nil {
			return err
		}
		ctx := r.Context()
		actor, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, id := range b.VCIDs {
			if seen[id] {
				return httpx.BadRequest("vcIds: có mã văn bằng trùng lặp")
			}
			seen[id] = true
		}
		rows, err := a.Store.VCsByIDs(ctx, b.VCIDs)
		if err != nil {
			return err
		}
		if len(rows) != len(b.VCIDs) {
			found := map[string]bool{}
			for _, row := range rows {
				found[row.VCID] = true
			}
			for _, id := range b.VCIDs {
				if !found[id] {
					return httpx.NotFound("Không tìm thấy VC %s", id)
				}
			}
		}
		// Danh sách trạng thái là của MỘT issuer: hàm entry nhận một địa chỉ issuer.
		issuerAddr := rows[0].IssuerAddress
		for _, row := range rows {
			if row.IssuerAddress != issuerAddr {
				return httpx.BadRequest("Tất cả văn bằng trong lô phải do cùng một đơn vị cấp")
			}
		}
		for _, row := range rows {
			if row.StatusIndex == nil {
				return httpx.BadRequest("Có VC thuộc gói cũ, không có chỉ số trạng thái — không đối chiếu được giao dịch")
			}
		}
		if parent {
			delegator, err := a.Chain.GetDelegator(ctx, issuerAddr)
			if err != nil {
				return err
			}
			if delegator != actor.Address {
				return httpx.Forbidden("Các VC này không do sub-issuer của bạn cấp")
			}
		}

		// Hợp đồng đòi chỉ số TĂNG DẦN NGHIÊM NGẶT; giao diện sắp xếp giống hệt.
		sort.SliceStable(rows, func(i, j int) bool { return *rows[i].StatusIndex < *rows[j].StatusIndex })
		target := map[string]string{"suspend": "suspended", "revoke": "revoked", "reinstate": "active"}[b.Action]
		fn := a.Chain.EntryStatusSuspend()
		switch b.Action {
		case "suspend":
			fn = a.Chain.EntryStatusSuspend()
			if b.reason.coded {
				fn = a.Chain.EntryStatusSuspendCoded()
			}
		case "revoke":
			fn = a.Chain.EntryStatusRevoke()
			if b.reason.coded {
				fn = a.Chain.EntryStatusRevokeCoded()
			}
		case "reinstate":
			fn = a.Chain.EntryStatusReinstate()
			if b.reason.coded {
				fn = a.Chain.EntryStatusReinstateCoded()
			}
		}
		indices := make([]int64, len(rows))
		for i := range rows {
			indices[i] = int64(*rows[i].StatusIndex)
		}
		tx, err := a.Chain.VerifyTransactionArgs(ctx, txHash, fn, actor.Address, []chain.Arg{
			chain.ArgAddress(issuerAddr), chain.ArgU64s(indices), b.reason.arg(),
		})
		if err != nil {
			return err
		}

		var changedIdx map[int]bool
		var rev, sus []byte
		if !a.Chain.Offline() {
			if changedIdx, err = a.batchChangedIndices(tx, issuerAddr, b.Action); err != nil {
				return err
			}
			// Trạng thái hiện tại trên chuỗi: MỘT cặp view cho cả lô (không phải một view mỗi VC).
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); rev = a.Chain.GetStatusList(ctx, issuerAddr, chain.PurposeRevoke) }()
			go func() { defer wg.Done(); sus = a.Chain.GetStatusList(ctx, issuerAddr, chain.PurposeSuspend) }()
			wg.Wait()
		}
		res := BatchResult{Changed: []string{}, Skipped: []string{}, Stale: []string{}}
		for i := range rows {
			row := &rows[i]
			idx := *row.StatusIndex
			changed := canApply(row, target)
			if changedIdx != nil {
				changed = changedIdx[idx]
			}
			if !changed {
				res.Skipped = append(res.Skipped, row.VCID)
				continue
			}
			// Chống phát lại (quyết định #19), áp từng VC: giao dịch có thật nhưng có thể
			// đã cũ, hoặc có thao tác khác chen vào giữa lúc lên chuỗi và lúc ghi chỉ mục.
			if !a.Chain.Offline() && chainStateOf(rev, sus, idx) != target {
				res.Stale = append(res.Stale, row.VCID)
				continue
			}
			res.Changed = append(res.Changed, row.VCID)
		}
		if len(res.Changed) == 0 && len(res.Stale) > 0 {
			return httpx.Conflict("Trạng thái trên chuỗi đã khác trạng thái giao dịch này đặt — giao dịch đã cũ")
		}
		if len(res.Changed) > 0 {
			if err := a.Store.SetVCsStatus(ctx, res.Changed, target, b.reason.stored(), txHash); err != nil {
				return err
			}
		}
		action := services.AuditVCSuspend
		switch b.Action {
		case "revoke":
			action = services.AuditVCRevoke
		case "reinstate":
			action = services.AuditVCReinstate
		}
		for _, id := range res.Changed {
			id := id
			a.Store.Audit(ctx, actor.Address, action, &id, map[string]any{
				"reason": b.reason.stored(), "txHash": txHash, "batch": true, "byAdmin": !parent, "byParent": parent,
			})
		}
		httpx.OK(w, http.StatusOK, res)
		return nil
	}
}

// AdminBatch: status_list::revoke / suspend theo lô — mọi VC trong lô phải cùng một issuer.
func (a *API) AdminBatch(w http.ResponseWriter, r *http.Request) error {
	return a.batchChange(false)(w, r)
}

// AdminRevokeRoot: admin thu hồi CẢ LÔ (vc_anchor::admin_revoke_root). Thứ tự (mã lỗi): gốc trên
// đường dẫn (400) → thân {reason, txHash} (400) → actor → gốc có trong CSDL (404) → giao dịch
// (hàm, người gửi, đối số) → sự kiện RootRevokedEvent khớp gốc (400) → V2: trên chuỗi gốc phải
// đã thu hồi (409) → UPDATE credentials.status='revoked' mọi hàng cùng gốc (D2) → audit
// vc.revoke_root. D1: chỉ root (403) ngay sau actor, trước 404. Giống adminRevokeRoot bên TypeScript (review.service.ts).
func (a *API) AdminRevokeRoot(w http.ResponseWriter, r *http.Request) error {
	root, err := httpx.Hash32(r.PathValue("root"), "root")
	if err != nil {
		return err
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
	actor, err := a.actor(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	// D1: chỉ root thu hồi được cả lô; 403 sau kiểm hình dạng, trước 404 và xác minh giao dịch.
	if err := a.assertRootAuthority(ctx, actor); err != nil {
		return err
	}
	count, err := a.Store.CountByMerkleRoot(ctx, root)
	if err != nil {
		return err
	}
	if count == 0 {
		return httpx.NotFound("Không tìm thấy lô văn bằng")
	}
	rootFn := a.Chain.EntryAdminRevokeRoot()
	if reason.coded {
		rootFn = a.Chain.EntryAdminRevokeRootCoded()
	}
	tx, err := a.Chain.VerifyTransactionArgs(ctx, txHash, rootFn, actor.Address, []chain.Arg{
		chain.ArgBytes(root), reason.arg(),
	})
	if err != nil {
		return err
	}
	if !a.Chain.Offline() {
		ev := chain.FindEvent(tx, a.Chain.Module("vc_anchor")+"::RootRevokedEvent")
		if ev == nil {
			return httpx.BadRequest("Giao dịch không phát RootRevokedEvent")
		}
		if strings.ToLower(evString(ev, "root")) != root {
			return httpx.BadRequest("Gốc Merkle không khớp sự kiện trên chuỗi")
		}
		onChain, err := a.Chain.GetRootStrict(ctx, root)
		if err != nil {
			return err
		}
		if onChain == nil || !onChain.Revoked {
			return httpx.Conflict("Trên chuỗi gốc này chưa bị thu hồi — giao dịch đã cũ")
		}
	}
	// D2: gốc đã thu hồi trên chuỗi thì mọi hàng cùng gốc trong chỉ mục cũng 'revoked'.
	if err := a.Store.RevokeByMerkleRoot(ctx, root, reason.stored(), txHash); err != nil {
		return err
	}
	a.Store.Audit(ctx, actor.Address, services.AuditVCRevokeRoot, &root,
		map[string]any{"reason": reason.stored(), "txHash": txHash, "count": count})
	httpx.OK(w, http.StatusOK, map[string]any{"root": root, "revoked": true, "count": count})
	return nil
}

// ParentBatch: issuer cha xử lý VC của sub-issuer (cùng hàm entry; hợp đồng tự phân quyền).
func (a *API) ParentBatch(w http.ResponseWriter, r *http.Request) error {
	return a.batchChange(true)(w, r)
}

// AdminIssuerCredentials: mọi VC do một issuer cấp — để xem xét (C2).
func (a *API) AdminIssuerCredentials(w http.ResponseWriter, r *http.Request) error {
	addr, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	limit, offset, err := pageParams(r, "merkleRoot")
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
	rows, err := a.Store.VCsByIssuerAddress(r.Context(), addr, merkleRoot, limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, a.withEffective(r.Context(), rows))
	return nil
}

// AdminIssuerBatches: các lô của một đơn vị cấp (vòng 143, B2) — địa chỉ sai ⇒ 400 trước mọi truy vấn.
func (a *API) AdminIssuerBatches(w http.ResponseWriter, r *http.Request) error {
	addr, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	limit, offset, err := batchPageParams(r)
	if err != nil {
		return err
	}
	out, err := a.batchPage(r.Context(), true, addr, limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, out)
	return nil
}

// ParentReviewCredentials: issuer cha xem VC của sub-issuer của mình.
func (a *API) ParentReviewCredentials(w http.ResponseWriter, r *http.Request) error {
	addr, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	// Tham số bị kiểm TRƯỚC quyền (400 trước 403): rẻ trước, đắt sau.
	limit, offset, err := pageParams(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	actor, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	delegator, err := a.Chain.GetDelegator(ctx, addr)
	if err != nil {
		return err
	}
	if delegator != actor.Address {
		return httpx.Forbidden("Địa chỉ này không phải sub-issuer do bạn cấp")
	}
	rows, err := a.Store.VCsByIssuerAddress(ctx, addr, "", limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, a.withEffective(ctx, rows))
	return nil
}

// checkReissue: mọi phép kiểm của tuyến cấp lại TRƯỚC bước xác minh giao dịch (H-1: tuyến kiểm
// khô dùng chung với tuyến thật, không ghi gì). Trả VC cũ và cờ "người gọi là issuer gốc".
// Giống checkReissue bên TypeScript (review.service.ts).
func (a *API) checkReissue(ctx context.Context, oldID string, issuer *db.Entity, in *issueInput) (*db.Credential, bool, error) {
	if err := a.assertItemsOffChain(ctx, issuer.Address, in.root, in.items); err != nil {
		return nil, false, err
	}
	old, err := a.Store.RequireVC(ctx, oldID)
	if err != nil {
		return nil, false, err
	}
	isOwner := old.IssuerAddress == issuer.Address
	if !isOwner {
		delegator, err := a.Chain.GetDelegator(ctx, old.IssuerAddress)
		if err != nil {
			return nil, false, err
		}
		if delegator != issuer.Address {
			return nil, false, httpx.Forbidden("Chỉ issuer đã cấp văn bằng cũ (hoặc issuer cha của họ) mới cấp lại được")
		}
	}
	// Văn bằng đang tạm ngưng / đã thu hồi thì không tự cấp lại được — nếu không, issuer
	// "làm mềm" được quyết định của admin (hợp đồng: 3004 / 3027).
	if old.Status == "revoked" {
		return nil, false, httpx.Conflict("Văn bằng cũ đã bị thu hồi — không cấp lại được")
	}
	if old.Status != "active" {
		return nil, false, httpx.Conflict("Chỉ cấp lại được văn bằng đang hoạt động (kể cả đã hết hạn)")
	}
	if old.ReplacedByVCID != nil && *old.ReplacedByVCID != "" {
		return nil, false, httpx.Conflict("Văn bằng cũ đã có bản thay thế")
	}
	if in.vcType != old.VCType {
		return nil, false, httpx.BadRequest("Văn bằng thay thế phải cùng loại với văn bằng cũ")
	}
	// GĐ4 (D4): kiểm "ví cũ còn DID ACTIVE" đã chuyển sang trình duyệt issuer (két issuer giữ người nhận cũ).
	if old.StatusIndex == nil {
		return nil, false, httpx.BadRequest("Văn bằng cũ thuộc gói cũ, không có chỉ số trạng thái — không đối chiếu được giao dịch")
	}
	return old, isOwner, nil
}

// CheckReissueCredential: kiểm khô tuyến cấp lại (H-1) — mọi phép kiểm trước bước xác minh giao
// dịch, không ghi gì. 200 {ok:true}.
func (a *API) CheckReissueCredential(w http.ResponseWriter, r *http.Request) error {
	oldID := r.PathValue("vcId")
	in, err := parseReissueCheckBody(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	issuer, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	if _, _, err := a.checkReissue(ctx, oldID, issuer, in); err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

// ReissueCredential: cấp lại văn bằng (vc_anchor::reissue: neo gốc mới + thu hồi chỉ số cũ,
// một giao dịch). Thứ tự (mã lỗi): thân → kiểm ngoài chuỗi của văn bằng mới (400/409) → VC
// cũ tồn tại (404) → quyền: issuer gốc hoặc issuer cha (403) → VC cũ đang ACTIVE trong CSDL,
// chưa có bản thay (409) → cùng loại (400) → VC cũ có chỉ số (400) → giao dịch → sự kiện VCBatchAnchoredEvent +
// VCReissuedEvent (400) → hỏi lại chuỗi: gốc tồn tại (409) và chỉ số cũ ĐÃ thu hồi (409) →
// ghi cả hai bản ghi trong một giao dịch CSDL. 201 trả bản ghi VC mới.
func (a *API) ReissueCredential(w http.ResponseWriter, r *http.Request) error {
	oldID := r.PathValue("vcId")
	in, err := parseReissueBody(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	claims := middleware.ClaimsFrom(ctx)
	issuer, err := a.Store.RequireEntity(ctx, claims.Address)
	if err != nil {
		return err
	}
	item := in.items[0]
	old, isOwner, err := a.checkReissue(ctx, oldID, issuer, in)
	if err != nil {
		return err
	}

	tx, err := a.Chain.VerifyTransactionArgs(ctx, in.txHash, a.Chain.EntryReissue(), issuer.Address, []chain.Arg{
		chain.ArgBytes(in.root),
		chain.ArgU64(int64(in.vcType)),
		chain.ArgU64(int64(item.statusIndex)),
		chain.ArgAddress(old.IssuerAddress),
		chain.ArgU64(int64(*old.StatusIndex)),
	})
	if err != nil {
		return err
	}
	if err := a.assertAnchoredEvent(tx, in.root, issuer.Address); err != nil {
		return err
	}
	if !a.Chain.Offline() {
		ev := chain.FindEvent(tx, a.Chain.Module("vc_anchor")+"::VCReissuedEvent")
		evIssuer, ierr := chain.NormalizeAddress(evString(ev, "issuer"))
		evOld, oerr := chain.NormalizeAddress(evString(ev, "old_issuer"))
		if ev == nil ||
			strings.ToLower(evString(ev, "root")) != in.root ||
			ierr != nil || evIssuer != issuer.Address ||
			evString(ev, "new_index") != strconv.Itoa(item.statusIndex) ||
			oerr != nil || evOld != old.IssuerAddress ||
			evString(ev, "old_index") != strconv.Itoa(*old.StatusIndex) {
			return httpx.BadRequest("Giao dịch không phát VCReissuedEvent khớp văn bằng cũ và mới")
		}
		// Chống phát lại (quyết định #19): gốc mới phải còn nguyên và chỉ số cũ phải đang thu hồi.
		if err := a.assertRootOnChain(ctx, in.root, issuer.Address, in.vcType, 1); err != nil {
			return err
		}
		if st := a.Chain.GetStatus(ctx, old.IssuerAddress, *old.StatusIndex); st == nil || !st.Revoked {
			return httpx.Conflict("Trên chuỗi chỉ số của văn bằng cũ chưa bị thu hồi — giao dịch cấp lại không có hiệu lực")
		}
	}

	row, err := a.Store.ReissueVC(ctx, in.batchInput(issuer), old.VCID)
	if err != nil {
		return err
	}
	a.Store.Audit(ctx, issuer.Address, services.AuditVCReissue, &item.vcID, map[string]any{
		"replaces": old.VCID, "vcType": in.vcType, "txHash": in.txHash,
		"root": in.root, "statusIndex": item.statusIndex, "byParent": !isOwner,
	})
	httpx.OK(w, http.StatusCreated, row)
	return nil
}

// AdminRecordMigration (P4.2): ghi liên kết ví cũ → ví mới sau khi đã xác minh
// danh tính ngoài hệ thống. Không có giao dịch: đây là hồ sơ hành chính.
func (a *API) AdminRecordMigration(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		OldAddress string `json:"oldAddress"`
		NewAddress string `json:"newAddress"`
		Note       string `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	oldAddr, err := httpx.Address(body.OldAddress, "oldAddress")
	if err != nil {
		return err
	}
	newAddr, err := httpx.Address(body.NewAddress, "newAddress")
	if err != nil {
		return err
	}
	note := strings.TrimSpace(body.Note)
	if len(note) < 2 || len(note) > 500 {
		return httpx.BadRequest("note: ghi chú phải dài 2..500 ký tự")
	}
	if oldAddr == newAddr {
		return httpx.BadRequest("Ví mới phải khác ví cũ")
	}
	ctx := r.Context()
	oldEnt, err := a.Store.EntityByAddress(ctx, oldAddr)
	if err != nil {
		return err
	}
	newEnt, err := a.Store.EntityByAddress(ctx, newAddr)
	if err != nil {
		return err
	}
	if oldEnt == nil {
		return httpx.NotFound("Không tìm thấy ví cũ")
	}
	if newEnt == nil {
		return httpx.NotFound("Không tìm thấy ví mới")
	}
	if m, err := a.Store.MigrationOf(ctx, oldAddr); err != nil {
		return err
	} else if m != nil {
		return httpx.Conflict("Ví cũ này đã được chuyển sang một ví khác")
	}
	oldHasDID, err := a.Chain.HasActiveDID(ctx, oldAddr)
	if err != nil {
		return err
	}
	if oldHasDID {
		return httpx.Conflict("Ví cũ vẫn có DID hoạt động — khoá hoặc thu hồi DID cũ trước")
	}
	newHasDID, err := a.Chain.HasActiveDID(ctx, newAddr)
	if err != nil {
		return err
	}
	if !newHasDID {
		return httpx.Conflict("Ví mới chưa có DID hoạt động")
	}
	actor, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	m, err := a.Store.InsertMigration(ctx, services.Migration{
		OldAddress: oldAddr, NewAddress: newAddr, OldDID: oldEnt.DID, NewDID: newEnt.DID,
		RecordedBy: actor.Address, Note: note,
	})
	if err != nil {
		return err
	}
	a.Store.Audit(ctx, actor.Address, services.AuditDIDMigrate, &oldEnt.DID,
		map[string]any{"newDid": newEnt.DID, "note": note})
	httpx.OK(w, http.StatusCreated, m)
	return nil
}

// AdminMigration: ví mới của một ví cũ (null nếu chưa có).
func (a *API) AdminMigration(w http.ResponseWriter, r *http.Request) error {
	addr, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	m, err := a.Store.MigrationOf(r.Context(), addr)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, m)
	return nil
}

// IssuerHolderMigration: chỉ issuer ĐANG HOẠT ĐỘNG xem được; mỗi lần tra ghi audit
// holder.migration.lookup. GĐ4 (D4): máy chủ không còn biết "đã cấp cho ví đó" nên hết chặn theo đó.
func (a *API) IssuerHolderMigration(w http.ResponseWriter, r *http.Request) error {
	addr, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	ctx := r.Context()
	actor := middleware.ClaimsFrom(ctx).Address
	// Vai issuer đã được onchain("issuer") đối chiếu trên chuỗi ở router.
	a.Store.Audit(ctx, actor, services.AuditHolderMigrationLookup, &addr, nil)
	m, err := a.Store.MigrationOf(ctx, addr)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, m)
	return nil
}

// SelfDIDStatus (P4.1): chủ DID tự khoá (suspend_own_did) / tự mở (reactivate_own_did).
func (a *API) SelfDIDStatus(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Status string `json:"status"`
		TxHash string `json:"txHash"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if body.Status != "suspended" && body.Status != "active" {
		return httpx.BadRequest("status: phải là suspended hoặc active")
	}
	txHash, err := httpx.TxHash(body.TxHash, "txHash")
	if err != nil {
		return err
	}
	ctx := r.Context()
	actor, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	cur, err := a.Store.LatestDIDStatus(ctx, actor.Address)
	if err != nil {
		return err
	}
	switch {
	case cur == "":
		return httpx.NotFound("Bạn chưa có DID")
	case cur == "revoked":
		return httpx.Conflict("DID đã bị thu hồi vĩnh viễn")
	case body.Status == "suspended" && cur != "active":
		return httpx.Conflict("Chỉ khoá được DID đang hoạt động")
	case body.Status == "active" && cur != "suspended":
		return httpx.Conflict("Chỉ mở được DID đang bị khoá")
	}
	fn := a.Chain.EntrySuspendOwnDID()
	if body.Status == "active" {
		fn = a.Chain.EntryReactivateOwnDID()
	}
	if _, err := a.Chain.VerifyTransactionArgs(ctx, txHash, fn, actor.Address, nil); err != nil {
		return err
	}
	if !a.Chain.Offline() {
		d := a.Chain.ResolveDIDByOwner(ctx, actor.Address)
		if d == nil || d.Status != body.Status {
			st := "không có"
			if d != nil {
				st = d.Status
			}
			return httpx.Conflict("Trên chuỗi DID đang \"%s\", không khớp thao tác — giao dịch đã cũ", st)
		}
	}
	if err := a.Store.SetOwnDIDStatus(ctx, actor.Address, body.Status); err != nil {
		return err
	}
	action := services.AuditDIDSuspend
	if body.Status == "active" {
		action = services.AuditDIDReactivate
	}
	a.Store.Audit(ctx, actor.Address, action, &actor.Address, map[string]any{"txHash": txHash, "self": true})
	httpx.OK(w, http.StatusOK, map[string]any{"address": actor.Address, "status": body.Status, "txHash": txHash})
	return nil
}
