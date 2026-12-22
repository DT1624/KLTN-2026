package handlers

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Đổi trạng thái văn bằng (gói v3, ma trận quyền ở docs/KE-HOACH-2026-12-22.md mục 2):
//   - thu hồi (revoke): đơn vị cấp tự thu hồi, đơn vị cấp trên (cha hiện hành), hoặc HỘI ĐỒNG (root, giao dịch
//     thực thi multisig). Quản trị viên KHÔNG thu hồi được văn bằng của đơn vị khác;
//   - tạm ngưng (suspend): thêm quản trị viên;
//   - kích hoạt lại (reinstate): quản trị viên hoặc hội đồng.
// Một chỉ số → status_list::*_one(issuer, index, code), nhiều chỉ số (≤ 1024) → *_many(issuer, indices, code); lý do
// chỉ là mã reasonCode 0..8. Quyền root KHÔNG suy từ entities.role (thành viên hội đồng có thể chỉ là holder):
// dùng IsCouncil + readRoutedTx / VerifyMultisigTx.

// BatchResult là kết quả đổi trạng thái theo lô.
type BatchResult struct {
	// Đã đổi trạng thái trên chuỗi và đã ghi chỉ mục.
	Changed []string `json:"changed"`
	// Hợp đồng bỏ qua (gửi mà không nằm trong `changed` của StatusChangedEvent: đã ở trạng thái đích, đã thu
	// hồi, hoặc đang không active khi tạm ngưng).
	Skipped []string `json:"skipped"`
	// Đã đổi trên chuỗi nhưng trạng thái HIỆN TẠI đã khác (có thao tác khác chen vào) — không ghi.
	Stale []string `json:"stale"`
}

// vcWho là cách người gọi được phép đổi trạng thái: multisig = giao dịch thực thi của hội đồng; còn lại là
// giao dịch thường của chính người gọi.
type vcWho struct {
	multisig, admin, parent bool
}

// authorizeVCStatus áp ma trận quyền lên MỘT đơn vị cấp (issuerAddr) và hành động (revoke | suspend | reinstate).
// Rẻ trước: chính đơn vị → (quản trị viên) → cấp trên → hội đồng. Không đọc được chuỗi → 502, không coi là
// "không có quyền".
//
// multisig = giao dịch là thực thi của hội đồng (chọn theo payload.type, xem readRoutedTx): người gọi phải thuộc hội
// đồng, và hội đồng làm được mọi hành động. Giao dịch thường thì theo ma trận: thu hồi VC đơn vị khác bằng giao dịch
// thường (kể cả của thành viên hội đồng hay quản trị viên) bị từ chối, trừ root còn là ví đơn.
func (a *API) authorizeVCStatus(ctx context.Context, actor *db.Entity, issuerAddr, action string, multisig bool) (vcWho, error) {
	var w vcWho
	if multisig {
		council, err := a.isCouncilActor(ctx, actor)
		if err != nil {
			return w, err
		}
		if !council {
			return w, httpx.Forbidden("Giao dịch thực thi của hội đồng chỉ dành cho thành viên hội đồng")
		}
		w.multisig = true
		return w, nil
	}
	if action != "reinstate" && actor.Address == issuerAddr {
		return w, nil
	}
	id, err := a.Chain.GetIdentity(ctx, actor.Address)
	if err != nil {
		return w, err
	}
	// Quản trị viên chỉ tạm ngưng / kích hoạt lại (đọc get_identity, không suy từ entities.role).
	isAdmin := id.AdminActive
	if isAdmin && action != "revoke" {
		w.admin = true
		return w, nil
	}
	if action != "reinstate" {
		parent, err := a.Chain.GetDelegator(ctx, issuerAddr)
		if err != nil {
			return w, err
		}
		if parent != "" && parent == actor.Address {
			w.parent = true
			return w, nil
		}
	}
	// Root còn là ví đơn (hoặc offline: vai trò root) ký giao dịch thường; thành viên hội đồng phải gửi giao dịch multisig.
	if rootSelf, err := a.isRootSigner(ctx, actor); err != nil {
		return w, err
	} else if rootSelf {
		return w, nil
	}
	switch action {
	case "revoke":
		if isAdmin {
			return w, httpx.Forbidden("Quản trị viên không thu hồi được văn bằng của đơn vị khác — hãy trình Hội đồng")
		}
		return w, httpx.Forbidden("Chỉ đơn vị cấp, đơn vị cấp trên hoặc Hội đồng mới thu hồi được văn bằng")
	case "suspend":
		return w, httpx.Forbidden("Chỉ đơn vị cấp, đơn vị cấp trên, quản trị viên hoặc Hội đồng mới tạm ngưng được văn bằng")
	}
	return w, httpx.Forbidden("Chỉ quản trị viên hoặc Hội đồng mới kích hoạt lại được văn bằng đã tạm ngưng")
}

// isRootSigner: người gọi ký giao dịch THƯỜNG với quyền root — root còn là ví đơn (chưa chuyển cho hội đồng) hoặc
// chế độ offline với vai trò root. Thành viên hội đồng không thuộc loại này (họ gửi giao dịch multisig).
func (a *API) isRootSigner(ctx context.Context, actor *db.Entity) (bool, error) {
	if a.Chain.Offline() {
		return actor.Role == "root", nil
	}
	root, err := a.Chain.GetRootAdmin(ctx)
	if err != nil {
		return false, err
	}
	rootN, err1 := chain.NormalizeAddress(root)
	me, err2 := chain.NormalizeAddress(actor.Address)
	return err1 == nil && err2 == nil && rootN == me, nil
}

// vcStatusFn là hàm entry: một chỉ số → *_one, nhiều → *_many.
func (a *API) vcStatusFn(action string, one bool) string {
	switch {
	case action == "revoke" && one:
		return a.Chain.EntryStatusRevokeOne()
	case action == "revoke":
		return a.Chain.EntryStatusRevokeMany()
	case action == "suspend" && one:
		return a.Chain.EntryStatusSuspendOne()
	case action == "suspend":
		return a.Chain.EntryStatusSuspendMany()
	case one:
		return a.Chain.EntryStatusReinstateOne()
	}
	return a.Chain.EntryStatusReinstateMany()
}

// vcTarget là trạng thái đích trong CSDL của từng hành động.
var vcTarget = map[string]string{"suspend": "suspended", "revoke": "revoked", "reinstate": "active"}

// vcCanApply là luật bỏ qua của hợp đồng, áp lên chỉ mục khi offline (không có sự kiện để đọc).
func vcCanApply(vc *db.Credential, target string) bool {
	switch {
	case vc.Status == "revoked":
		return false
	case target == "revoked":
		return true
	case target == "active":
		return vc.Status == "suspended" // kích hoạt lại chỉ áp lên văn bằng đang tạm ngưng
	}
	return vc.Status == "active"
}

// vcBitState là trạng thái của một chỉ số theo lát bit của lô; không có lô hoặc chỉ số ngoài dải → không đọc được.
func vcBitState(bs *chain.BatchStatus, idx int) string {
	switch {
	case bs == nil || !bs.Contains(int64(idx)):
		return "không đọc được"
	case bs.IndexRevoked(int64(idx)):
		return "revoked"
	case bs.IndexSuspended(int64(idx)):
		return "suspended"
	}
	return "active"
}

var vcActionCode = map[string]int{"revoke": chain.ActionRevoke, "suspend": chain.ActionSuspend, "reinstate": chain.ActionReinstate}

// runVCStatus đổi trạng thái các văn bằng rows (cùng MỘT đơn vị cấp, đều có chỉ số) sau một giao dịch. Thứ tự
// (rẻ trước, đắt sau; mã lỗi): quyền (403) → [strict: luật chuyển trạng thái trong chỉ mục (409)] → giao dịch
// *_one|*_many(issuer, index|indices tăng dần, code) (400) → StatusChangedEvent của CHÍNH giao dịch khớp đơn vị,
// hành động, mã lý do (400) → trạng thái hiện tại trên chuỗi (409 nếu cả lô đã cũ) → ghi chỉ mục → audit.
// strict (một văn bằng): trả 409 thay vì bỏ qua khi chỉ mục nói không đổi được.
func (a *API) runVCStatus(ctx context.Context, actor *db.Entity, action string, rows []db.Credential, code int, txHash string, strict bool) (*BatchResult, error) {
	issuerAddr := rows[0].IssuerAddress
	rtx, multisig, err := a.readRoutedTx(ctx, txHash)
	if err != nil {
		return nil, err
	}
	who, err := a.authorizeVCStatus(ctx, actor, issuerAddr, action, multisig)
	if err != nil {
		return nil, err
	}
	target := vcTarget[action]
	if strict {
		vc := &rows[0]
		switch {
		case vc.Status == "revoked":
			return nil, httpx.Conflict("VC đã bị thu hồi, không đổi được nữa")
		case action == "suspend" && vc.Status != "active":
			return nil, httpx.Conflict("Chỉ tạm ngưng được VC đang hoạt động")
		case action == "reinstate" && vc.Status != "suspended":
			return nil, httpx.Conflict("Chỉ kích hoạt lại được VC đang tạm ngưng")
		}
	}

	// Hợp đồng đòi chỉ số TĂNG DẦN NGHIÊM NGẶT; giao diện sắp xếp giống hệt.
	sort.SliceStable(rows, func(i, j int) bool { return *rows[i].StatusIndex < *rows[j].StatusIndex })
	indices := make([]int64, len(rows))
	for i := range rows {
		indices[i] = int64(*rows[i].StatusIndex)
	}
	args := []chain.Arg{chain.ArgAddress(issuerAddr), chain.ArgU64s(indices), chain.ArgU8(code)}
	if len(rows) == 1 {
		args[1] = chain.ArgU64(indices[0])
	}
	tx, err := a.verifyRoutedTx(ctx, actor, rtx, who.multisig, txHash, a.vcStatusFn(action, len(rows) == 1), args)
	if err != nil {
		return nil, err
	}

	var changedIdx map[int]bool
	var bs map[string]*chain.BatchStatus
	if !a.Chain.Offline() {
		ev, err := a.Chain.StatusChangedEvent(tx)
		if err != nil {
			return nil, err
		}
		if ev != nil {
			if ev.Issuer != issuerAddr || ev.Action != vcActionCode[action] || ev.ReasonCode != code {
				return nil, httpx.BadRequest("StatusChangedEvent không khớp đơn vị cấp, hành động hoặc mã lý do của giao dịch")
			}
			changedIdx = make(map[int]bool, len(ev.Changed))
			for _, n := range ev.Changed {
				changedIdx[int(n)] = true
			}
		}
		// Trạng thái hiện tại trên chuỗi: MỘT lời gọi get_batch_status cho mọi lô của các văn bằng này.
		roots := make([]string, len(rows))
		for i := range rows {
			roots[i] = *rows[i].MerkleRoot
		}
		if bs, err = a.loadBatchStatuses(ctx, roots); err != nil {
			return nil, err
		}
	}

	res := &BatchResult{Changed: []string{}, Skipped: []string{}, Stale: []string{}}
	for i := range rows {
		row := &rows[i]
		idx := *row.StatusIndex
		changed := vcCanApply(row, target)
		if changedIdx != nil {
			changed = changedIdx[idx]
		}
		if !changed {
			res.Skipped = append(res.Skipped, row.VCID)
			continue
		}
		// Chống phát lại (quyết định #19), áp từng VC: giao dịch có thật nhưng có thể đã cũ, hoặc có thao
		// tác khác chen vào giữa lúc lên chuỗi và lúc ghi chỉ mục.
		if bs != nil && vcBitState(bs[*row.MerkleRoot], idx) != target {
			res.Stale = append(res.Stale, row.VCID)
			continue
		}
		res.Changed = append(res.Changed, row.VCID)
	}
	if len(res.Changed) == 0 && len(res.Stale) > 0 {
		return nil, httpx.Conflict("Trạng thái trên chuỗi đã khác trạng thái giao dịch này đặt — giao dịch đã cũ")
	}
	if strict && len(res.Changed) == 0 {
		return nil, httpx.Conflict("Giao dịch không đổi trạng thái của VC này")
	}
	reason := reasonAudit(code)
	if len(res.Changed) > 0 {
		if err := a.Store.SetVCsStatus(ctx, res.Changed, target, reason, txHash); err != nil {
			return nil, err
		}
	}
	auditAction := services.AuditVCSuspend
	switch action {
	case "revoke":
		auditAction = services.AuditVCRevoke
	case "reinstate":
		auditAction = services.AuditVCReinstate
	}
	for _, id := range res.Changed {
		id := id
		detail := map[string]any{
			"reason": reason, "txHash": txHash, "byAdmin": who.admin, "byParent": who.parent, "byCouncil": who.multisig,
		}
		if !strict {
			detail["batch"] = true
		}
		a.Store.Audit(ctx, actor.Address, auditAction, &id, detail)
	}
	return res, nil
}

// ChangeVCStatus đổi trạng thái MỘT VC sau khi giao dịch status_list::revoke_one | suspend_one | reinstate_one đã
// lên chuỗi. Thân {reasonCode, txHash} (trường lạ, kể cả `reason`, → 400). 200 trả bản ghi VC đã cập nhật.
func (a *API) ChangeVCStatus(next string) httpx.Handler {
	action := map[string]string{"revoked": "revoke", "suspended": "suspend", "active": "reinstate"}[next]
	return func(w http.ResponseWriter, r *http.Request) error {
		vcID := r.PathValue("vcId")
		if vcID == "" {
			return httpx.BadRequest("Thiếu mã VC trên đường dẫn")
		}
		var body struct {
			reasonCodeField
			TxHash string `json:"txHash"`
		}
		if err := httpx.DecodeJSON(r, &body); err != nil {
			return err
		}
		code, err := parseReasonCode(body.reasonCodeField)
		if err != nil {
			return err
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
		vc, err := a.Store.RequireVC(ctx, vcID)
		if err != nil {
			return err
		}
		if vc.StatusIndex == nil || vc.MerkleRoot == nil {
			return httpx.BadRequest("VC này không có chỉ số trạng thái — không đối chiếu được giao dịch")
		}
		if _, err := a.runVCStatus(ctx, actor, action, []db.Credential{*vc}, code, txHash, true); err != nil {
			return err
		}
		row, err := a.Store.RequireVC(ctx, vcID)
		if err != nil {
			return err
		}
		httpx.OK(w, http.StatusOK, row)
		return nil
	}
}

// vcManyBody là thân đổi trạng thái nhiều VC của MỘT đơn vị cấp (≤ 1024).
type vcManyBody struct {
	Action string   `json:"action"`
	VCIDs  []string `json:"vcIds"`
	reasonCodeField
	TxHash string `json:"txHash"`
}

// parseVCManyBody: allowReinstate chỉ bật ở tuyến quản trị (kích hoạt lại là quyền của quản trị viên và hội
// đồng); tuyến đơn vị cấp chỉ nhận suspend | revoke, ngay ở bước hình dạng.
func parseVCManyBody(r *http.Request, allowReinstate bool) (*vcManyBody, int, string, error) {
	var b vcManyBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return nil, 0, "", err
	}
	if allowReinstate {
		if b.Action != "suspend" && b.Action != "revoke" && b.Action != "reinstate" {
			return nil, 0, "", httpx.BadRequest("action: phải là suspend, revoke hoặc reinstate")
		}
	} else if b.Action != "suspend" && b.Action != "revoke" {
		return nil, 0, "", httpx.BadRequest("action: phải là suspend hoặc revoke")
	}
	if len(b.VCIDs) < 1 || len(b.VCIDs) > chain.MaxBatchSize {
		return nil, 0, "", httpx.BadRequest("vcIds: cần 1..%d văn bằng", chain.MaxBatchSize)
	}
	ids := make([]string, len(b.VCIDs))
	for i, id := range b.VCIDs {
		id = strings.TrimSpace(id)
		if n := utf8.RuneCountInString(id); n < 8 || n > 200 {
			return nil, 0, "", httpx.BadRequest("vcIds: mỗi mã phải dài 8..200 ký tự")
		}
		ids[i] = id
	}
	b.VCIDs = ids
	code, err := parseReasonCode(b.reasonCodeField)
	if err != nil {
		return nil, 0, "", err
	}
	txHash, err := httpx.TxHash(b.TxHash, "txHash")
	if err != nil {
		return nil, 0, "", err
	}
	return &b, code, txHash, nil
}

// vcManyChange xử lý nhiều VC của một đơn vị cấp. Thứ tự (mã lỗi): hình dạng 1..1024, không trùng (400) → VC
// tồn tại (404) → cùng một đơn vị cấp (400) → có chỉ số trạng thái (400) → phần còn lại của runVCStatus.
func (a *API) vcManyChange(allowReinstate bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		b, code, txHash, err := parseVCManyBody(r, allowReinstate)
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
			if row.StatusIndex == nil || row.MerkleRoot == nil {
				return httpx.BadRequest("Có VC không có chỉ số trạng thái — không đối chiếu được giao dịch")
			}
		}
		res, err := a.runVCStatus(ctx, actor, b.Action, rows, code, txHash, false)
		if err != nil {
			return err
		}
		httpx.OK(w, http.StatusOK, res)
		return nil
	}
}

// AdminBatch: đổi trạng thái nhiều VC của một đơn vị cấp, tuyến quản trị (suspend | revoke | reinstate; quyền
// theo ma trận: quản trị viên không thu hồi được).
func (a *API) AdminBatch(w http.ResponseWriter, r *http.Request) error {
	return a.vcManyChange(true)(w, r)
}

// ParentBatch: đơn vị cấp (hoặc cấp trên của đơn vị đó) tạm ngưng / thu hồi nhiều VC; không nhận reinstate.
func (a *API) ParentBatch(w http.ResponseWriter, r *http.Request) error {
	return a.vcManyChange(false)(w, r)
}

// AdminRevokeRoot: HỘI ĐỒNG thu hồi CẢ LÔ (vc_anchor::revoke_root(root, code), giao dịch thực thi multisig).
// Thứ tự (mã lỗi): gốc trên đường dẫn (400) → thân {reasonCode, txHash} (400) → thành viên hội đồng (403) → lô đã
// đăng ký (404) → giao dịch (400) → RootRevokedEvent + StatusRangeRevokedEvent khớp gốc, đơn vị, mã lý do và dải
// start/count của get_root (400) → hỏi lại chuỗi: gốc đã thu hồi (409) → UPDATE credentials.status='revoked' mọi
// hàng cùng gốc → audit vc.revoke_root.
func (a *API) AdminRevokeRoot(w http.ResponseWriter, r *http.Request) error {
	root, err := httpx.Hash32(r.PathValue("root"), "root")
	if err != nil {
		return err
	}
	var body struct {
		reasonCodeField
		TxHash string `json:"txHash"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	code, err := parseReasonCode(body.reasonCodeField)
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
	if err := a.assertRootAuthority(ctx, actor); err != nil {
		return err
	}
	b, err := a.Store.BatchByRoot(ctx, root)
	if err != nil {
		return err
	}
	if b == nil {
		return httpx.NotFound("Không tìm thấy lô văn bằng")
	}
	rtx, multisig, err := a.readRoutedTx(ctx, txHash)
	if err != nil {
		return err
	}
	tx, err := a.verifyRoutedTx(ctx, actor, rtx, multisig, txHash, a.Chain.EntryRevokeRoot(),
		[]chain.Arg{chain.ArgBytes(root), chain.ArgU8(code)})
	if err != nil {
		return err
	}
	if !a.Chain.Offline() {
		ev, err := a.Chain.RootRevokedEvent(tx)
		if err != nil {
			return err
		}
		sev, err := a.Chain.StatusRangeRevokedEvent(tx)
		if err != nil {
			return err
		}
		onChain, err := a.Chain.GetRootStrict(ctx, root)
		if err != nil {
			return err
		}
		if onChain == nil {
			return httpx.Conflict("Trên chuỗi chưa có gốc Merkle này — giao dịch đã cũ")
		}
		if ev != nil && sev != nil {
			if ev.Root != root || ev.Issuer != onChain.Issuer || ev.Start != onChain.Start || ev.Count != onChain.Count ||
				ev.ReasonCode != code || sev.Issuer != onChain.Issuer || sev.Start != onChain.Start || sev.Count != onChain.Count {
				return httpx.BadRequest("Sự kiện thu hồi trên chuỗi không khớp gốc, đơn vị cấp, mã lý do hoặc dải chỉ số của lô")
			}
		}
		if !onChain.Revoked {
			return httpx.Conflict("Trên chuỗi gốc này chưa bị thu hồi — giao dịch đã cũ")
		}
	}
	// D2: gốc đã thu hồi trên chuỗi thì mọi hàng cùng gốc trong chỉ mục cũng 'revoked'.
	reason := reasonAudit(code)
	if err := a.Store.RevokeByMerkleRoot(ctx, root, reason, txHash); err != nil {
		return err
	}
	a.Store.Audit(ctx, actor.Address, services.AuditVCRevokeRoot, &root,
		map[string]any{"reason": reason, "txHash": txHash, "count": b.Count})
	httpx.OK(w, http.StatusOK, map[string]any{"root": root, "revoked": true, "count": b.Count})
	return nil
}
