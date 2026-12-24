package handlers

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Xem xét văn bằng (C2), cấp lại (C3) và chuyển ví (P4.2), ở gói v3:
//   - C2: xem VC của một đơn vị (admin: mọi đơn vị; issuer cha: cấp dưới của mình). Đổi trạng thái theo
//     lô nằm ở vcstatus.go.
//   - C3: cấp lại là một giao dịch nguyên tử vc_anchor::reissue (neo gốc mới cho đúng một chỉ số + thu hồi chỉ
//     số cũ, lý do cố định mã 5). Chuỗi KHÔNG lưu liên kết cũ → mới; liên kết nằm ở CSDL.
//   - P4.2: ghi liên kết ví cũ → ví mới khi holder mất khoá (chỉ ở CSDL).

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
func (a *API) checkReissue(ctx context.Context, oldID string, issuer *db.Entity, in *issueInput) (*db.Credential, bool, error) {
	if err := a.assertReissueOffChain(ctx, issuer.Address, in.root, in.items[0]); err != nil {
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
	// "làm mềm" được quyết định của admin.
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
		return nil, false, httpx.BadRequest("Văn bằng cũ không có chỉ số trạng thái — không đối chiếu được giao dịch")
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

// ReissueCredential: cấp lại văn bằng (vc_anchor::reissue(new_root, vc_type, start, old_issuer, old_index):
// neo gốc mới cho đúng MỘT chỉ số + thu hồi chỉ số cũ với lý do cố định mã 5, một giao dịch). Thứ tự (mã
// lỗi): thân → kiểm ngoài chuỗi của văn bằng mới (400/409) → VC cũ tồn tại (404) → quyền: issuer gốc hoặc
// issuer cha (403) → VC cũ đang ACTIVE trong CSDL, chưa có bản thay (409) → cùng loại (400) → VC cũ có chỉ
// số (400) → giao dịch → sự kiện neo (gốc, đơn vị, loại, start = chỉ số mới, count 1) + VCReissuedEvent (400)
// → hỏi lại chuỗi: gốc tồn tại (409) và chỉ số cũ ĐÃ thu hồi (409) → ghi lô một văn bằng + văn bằng mới +
// thu hồi bản cũ trong một giao dịch CSDL. 201 trả bản ghi VC mới.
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
	ev, err := a.Chain.BatchAnchoredEvent(tx)
	if err != nil {
		return err
	}
	if ev != nil {
		if err := ev.Check(in.root, issuer.Address, int64(in.vcType), int64(item.statusIndex), 1); err != nil {
			return err
		}
		rev := chain.FindEvent(tx, a.Chain.Module("vc_anchor")+"::VCReissuedEvent")
		evIssuer, ierr := chain.NormalizeAddress(evString(rev, "issuer"))
		evOld, oerr := chain.NormalizeAddress(evString(rev, "old_issuer"))
		if rev == nil ||
			strings.ToLower(evString(rev, "root")) != in.root ||
			ierr != nil || evIssuer != issuer.Address ||
			evString(rev, "new_index") != strconv.Itoa(item.statusIndex) ||
			oerr != nil || evOld != old.IssuerAddress ||
			evString(rev, "old_index") != strconv.Itoa(*old.StatusIndex) {
			return httpx.BadRequest("Giao dịch không phát VCReissuedEvent khớp văn bằng cũ và mới")
		}
	}
	// Chống phát lại (quyết định #19): gốc mới phải còn nguyên và chỉ số cũ phải đang thu hồi.
	anchoredAt, err := a.assertRootOnChain(ctx, in.root, issuer.Address, in.vcType, item.statusIndex, 1)
	if err != nil {
		return err
	}
	if !a.Chain.Offline() {
		st, err := a.Chain.GetStatus(ctx, old.IssuerAddress, *old.StatusIndex)
		if err != nil {
			return err
		}
		if st == nil || !st.Revoked {
			return httpx.Conflict("Trên chuỗi chỉ số của văn bằng cũ chưa bị thu hồi — giao dịch cấp lại không có hiệu lực")
		}
	}

	batch := &db.VCBatch{
		MerkleRoot: in.root, IssuerAddress: issuer.Address, IssuerDID: issuer.DID, VCType: in.vcType,
		Start: item.statusIndex, Count: 1, AnchorTxHash: in.txHash, AnchoredAt: anchoredAt,
	}
	row, err := a.Store.ReissueVC(ctx, batch, item.saveItem(), old.VCID)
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
		d, err := a.Chain.ResolveDIDByOwnerStrict(ctx, actor.Address)
		if err != nil {
			return err
		}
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
