package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Quản trị vai trò TRÊN CHUỗI.
//
// Mô hình giống hệt phần còn lại của hệ thống: ví phi lưu ký nên chính người
// dùng ký và gửi giao dịch, backend chỉ XÁC MINH giao dịch đó có thật rồi cập
// nhật chỉ mục trong CSDL. Quyền hạn do contract quyết định — backend không tự
// ý phong ai làm gì.
//
// Gói v3: root là tài khoản multisig (hội đồng). Việc của root là giao dịch THỰC THI của hội đồng
// (readRoutedTx + VerifyMultisigTx), người gửi yêu cầu HTTP là chủ sở hữu hội đồng đăng nhập bằng ví của mình.
// Quyền hội đồng đọc từ chuỗi, không bao giờ từ entities.role. Lý do luôn là reasonCode (0..8).

type authorityResult struct {
	Address            string  `json:"address"`
	TxHash             string  `json:"txHash"`
	AppRole            *string `json:"appRole"`
	NotRegisteredInApp bool    `json:"notRegisteredInApp"`
}

// isCouncilActor: người đăng nhập có phải thành viên hội đồng (thuộc owners của root) không. Chế độ không nối
// chuỗi giữ hành vi cũ: actor.Role == "root".
func (a *API) isCouncilActor(ctx context.Context, actor *db.Entity) (bool, error) {
	if a.Chain.Offline() {
		return actor.Role == "root", nil
	}
	return middleware.IsCouncil(ctx, a.Chain, actor.Address)
}

// assertRootAuthority chặn các thao tác chỉ root (hội đồng) mới được làm.
//
// Khi còn nối chuỗi thì giao dịch thực thi của hội đồng đã là bằng chứng mạnh nhất (VerifyMultisigTx
// kiểm lại root và owners từ chuỗi); rào này trả 403 sớm cho người không thuộc hội đồng, và để chế độ
// VERIFY_ONCHAIN=false không trở thành cửa sau — lúc đó không có giao dịch nào để xác minh cả.
func (a *API) assertRootAuthority(ctx context.Context, actor *db.Entity) error {
	ok, err := a.isCouncilActor(ctx, actor)
	if err != nil {
		return err
	}
	if !ok {
		return httpx.Forbidden(middleware.CouncilDeniedMsg)
	}
	return nil
}

// txMode: ai là người ký giao dịch mà tuyến này nhận.
type txMode int

const (
	// txSelf: chính người đăng nhập ký giao dịch thường (đơn vị cấp cha quản lý đơn vị con…).
	txSelf txMode = iota
	// txStaff: quản trị viên đang hoạt động ký đơn; không phải quản trị viên thì phải là thành viên hội đồng thực thi.
	txStaff
	// txCouncil: chỉ việc của root — hội đồng thực thi (root còn là ví đơn thì chính root ký giao dịch thường).
	txCouncil
)

// verifyAuthorityTx xác minh giao dịch theo người ký tương ứng. Thứ tự rẻ trước, đắt sau nằm trong chain.
func (a *API) verifyAuthorityTx(ctx context.Context, actor *db.Entity, mode txMode, txHash, fn string, args []chain.Arg) error {
	// Giao dịch được đọc MỘT lần (readRoutedTx; offline: không có giao dịch để đọc), rồi chọn đường và xác minh trên chính nó.
	tx, multisig, err := a.readRoutedTx(ctx, txHash)
	if err != nil {
		return err
	}
	switch mode {
	case txStaff:
		// Chọn đường theo loại giao dịch (không theo vai trò): multisig_payload → hội đồng thực thi (người gửi
		// ∈ owners kiểm trong chain); còn lại → giao dịch thường của quản trị viên. Người vừa là quản trị viên
		// vừa thuộc hội đồng dùng được cả hai. Quyền của người gọi đã được middleware kiểm.
	case txCouncil:
		// Việc của root: root còn là ví đơn trùng người gọi thì ký giao dịch thường, còn lại là hội đồng thực thi.
		multisig = true
		if !a.Chain.Offline() {
			root, err := a.Chain.GetRootAdmin(ctx)
			if err != nil {
				return err
			}
			rootN, err1 := chain.NormalizeAddress(root)
			me, err2 := chain.NormalizeAddress(actor.Address)
			multisig = !(err1 == nil && err2 == nil && rootN == me)
		}
	default:
		multisig = false
	}
	_, err = a.verifyRoutedTx(ctx, actor, tx, multisig, txHash, fn, args)
	return err
}

// applyAuthorityTxArgs xác minh giao dịch rồi đồng bộ vai trò trong chỉ mục.
// newRole rỗng nghĩa là thao tác không đổi vai trò phía ứng dụng.
// Tham số đầu của giao dịch phải là địa chỉ đích (S-02). args nil = mặc định [địa chỉ đích]. Thiếu
// phép đối chiếu này thì một giao dịch approve_issuer thật phong được issuer cho địa chỉ BẤT KỲ,
// dùng lại bao nhiêu lần cũng được. beforeSync chạy sau khi giao dịch đã xác minh (đệm quyền đã bị
// xoá nên đọc lại là đọc chuỗi thật), trước khi đổi chỉ mục: nơi hỏi lại trạng thái hiện tại.
func (a *API) applyAuthorityTxArgs(
	r *http.Request, actor *db.Entity, mode txMode,
	target, txHash, expectedFn, newRole, auditAction string,
	detail map[string]any, args []chain.Arg, beforeSync func() error,
) (*authorityResult, error) {
	ctx := r.Context()
	addr, err := chain.NormalizeAddress(target)
	if err != nil {
		return nil, err
	}
	if args == nil {
		args = []chain.Arg{chain.ArgAddress(addr)}
	}
	if err := a.verifyAuthorityTx(ctx, actor, mode, txHash, expectedFn, args); err != nil {
		return nil, err
	}
	if beforeSync != nil {
		if err := beforeSync(); err != nil {
			return nil, err
		}
	}

	entity, _ := a.Store.EntityByAddress(ctx, addr)
	var appRole *string
	if entity != nil {
		role := entity.Role
		if newRole != "" {
			updated, err := a.Store.UpdateEntityRole(ctx, addr, newRole)
			if err != nil {
				return nil, err
			}
			role = updated
		}
		appRole = &role
	}

	if detail == nil {
		detail = map[string]any{}
	}
	detail["txHash"] = txHash
	a.Store.Audit(ctx, actor.Address, auditAction, &addr, detail)

	return &authorityResult{
		Address:            addr,
		TxHash:             txHash,
		AppRole:            appRole,
		NotRegisteredInApp: entity == nil,
	}, nil
}

func (a *API) actor(r *http.Request) (*db.Entity, error) {
	claims := middleware.ClaimsFrom(r.Context())
	return a.Store.RequireEntity(r.Context(), claims.Address)
}

// --- Ảnh chụp trạng thái ---

// rootSnapshot là phần HIỂN THỊ của GET authority/root. Phép kiểm quyền (IsCouncil, VerifyMultisigTx) không đọc đệm này.
type rootSnapshot struct {
	root, pendingRoot string
	owners            []string // nil = không đọc được hoặc root là ví đơn
	threshold         any      // int, hoặc nil khi không đọc được
}

// rootCache giữ khoá trong lúc đọc để các yêu cầu song song gộp chung một lần đọc chuỗi.
type rootCache struct {
	mu  sync.Mutex
	at  time.Time
	val *rootSnapshot
}

func (c *rootCache) get(ctx context.Context, cc *chain.Client, ttl time.Duration) (*rootSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.val != nil && time.Since(c.at) < ttl {
		return c.val, nil
	}
	ov, err := cc.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	v := &rootSnapshot{root: ov.Root, pendingRoot: ov.PendingRoot}
	keep := ttl > 0 && !cc.Offline()
	if ov.Root != "" && !cc.Offline() {
		owners, err := cc.GetMultisigOwners(ctx, ov.Root)
		switch {
		case errors.Is(err, chain.ErrNotMultisig):
			// Root ví đơn là câu trả lời ổn định: đệm được.
		case err != nil:
			slog.Debug("không đọc được chủ sở hữu hội đồng", "err", err)
			keep = false
		default:
			v.owners = owners
			if th, err := cc.GetMultisigThreshold(ctx, ov.Root); err == nil {
				v.threshold = th
			} else {
				keep = false
			}
		}
	}
	if keep {
		c.val, c.at = v, time.Now()
	}
	return v, nil
}

func (c *rootCache) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.val = nil
}

// AuthorityRoot trả root hiện tại (địa chỉ multisig của hội đồng), chủ sở hữu, ngưỡng và đề cử đang chờ ký nhận.
// owners/threshold là null khi không đọc được (root còn là ví đơn không có hội đồng, hoặc fullnode lỗi): người xem
// phải thấy "không đọc được", không phải "hội đồng rỗng".
func (a *API) AuthorityRoot(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	claims := middleware.ClaimsFrom(ctx)
	caller, err := chain.NormalizeAddress(claims.Address)
	if err != nil {
		return err
	}

	// Trả null (không phải chuỗi rỗng) khi chưa đọc được, để khớp đúng backend
	// TypeScript — đây là loại lệch mà bộ parity từng bắt được.
	var rootOut, pendingOut, ownersOut, thresholdOut any
	callerIsRoot, callerIsPending, isOwner := false, false, false
	ttl := time.Duration(a.Cfg.Limits.AuthorityRootCacheSec) * time.Second
	v, err := a.rootView.get(ctx, a.Chain, ttl)
	if err != nil {
		return err
	}
	if v.root != "" {
		rootOut = v.root
		callerIsRoot = v.root == caller
		isOwner = callerIsRoot // root còn là ví đơn: chính nó hành động như hội đồng
		if a.Chain.Offline() {
			// Offline: không đọc được hội đồng ⇒ owners/threshold để null (không phải [] / 0).
		} else if v.owners != nil {
			ownersOut = v.owners
			isOwner = isOwner || slices.Contains(v.owners, caller)
			thresholdOut = v.threshold
		}
	}
	if v.pendingRoot != "" {
		pendingOut = v.pendingRoot
		callerIsPending = v.pendingRoot == caller
	}

	httpx.OK(w, http.StatusOK, map[string]any{
		"root":                rootOut,
		"owners":              ownersOut,
		"threshold":           thresholdOut,
		"isOwner":             isOwner,
		"rootAdmin":           rootOut,
		"pendingRoot":         pendingOut,
		"callerIsRoot":        callerIsRoot,
		"callerIsPendingRoot": callerIsPending,
		"source":              a.chainSource(),
	})
	return nil
}

func (a *API) chainSource() string {
	if a.Chain.Offline() {
		return "db-index"
	}
	return "chain"
}

// AuthorityRole trả toàn bộ những gì chuỗi biết về quyền hạn của một địa chỉ.
func (a *API) AuthorityRole(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	address, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}

	entity, _ := a.Store.EntityByAddress(ctx, address)
	var appRole, appLabel any
	if entity != nil {
		appRole = entity.Role
		appLabel = entity.Label
	}
	var role any
	if info := a.Chain.RoleInfo(ctx, address); info != nil {
		role = info
	}

	// Cùng một địa chỉ ở cả hai vế: "đã cấp bao nhiêu" và "đang giữ bao nhiêu" trong một lượt gọi.
	// issued từ get_list_meta (offline: chỉ mục). Máy chủ không biết ai giữ văn bằng nên held luôn 0.
	issued, err := a.Chain.LiveIssuedStrict(ctx, address)
	if err != nil {
		return err
	}

	// Một lời gọi get_identity thay ba view lẻ (is_active_admin, is_active_issuer, can_delegate).
	id, err := a.Chain.GetIdentity(ctx, address)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{
		"address":        address,
		"isActiveAdmin":  id.AdminActive,
		"isActiveIssuer": id.IssuerActive,
		"canDelegate":    id.CanDelegate,
		"isRoot":         id.IsRoot,
		"adminStatus":    id.AdminStatus,
		"issuerStatus":   id.IssuerStatus,
		"role":           role,
		"appRole":        appRole,
		"appLabel":       appLabel,
		// Số văn bằng còn hiệu lực — cận trên, vì bộ đếm on-chain không trừ VC hết hạn.
		"liveCredentials": map[string]any{"issued": issued, "held": 0},
		"source":          a.chainSource(),
	})
	return nil
}

// --- Thao tác ghi ---

type addressTxBody struct {
	Address string `json:"address"`
	TxHash  string `json:"txHash"`
}

// maxReasonCodeV3 khớp constants::MAX_REASON_CODE của hợp đồng (0 khác … 8 lệnh pháp lý).
const maxReasonCodeV3 = 8

// reasonCodeField: lý do chỉ có dạng mã u8. Trường `reason` chữ không còn — decoder strict trả 400 "trường lạ".
// reasonCode giữ dạng thô để từ chối "1.5", "\"1\"", true… bằng một thông điệp rõ thay vì lỗi giải mã chung.
type reasonCodeField struct {
	ReasonCode json.RawMessage `json:"reasonCode"`
}

// statusReasonTxBody dành cho tuyến đổi trạng thái {status, reasonCode, txHash}.
type statusReasonTxBody struct {
	Status string `json:"status"`
	reasonCodeField
	TxHash string `json:"txHash"`
}

// parseReasonCode: thiếu hoặc không phải số nguyên 0..8 → 400.
func parseReasonCode(f reasonCodeField) (int, error) {
	raw := string(f.ReasonCode)
	if len(f.ReasonCode) == 0 || raw == "null" {
		return 0, httpx.BadRequest("Thiếu reasonCode (số nguyên 0..%d)", maxReasonCodeV3)
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > maxReasonCodeV3 {
		return 0, httpx.BadRequest("reasonCode: phải là số nguyên trong khoảng 0..%d", maxReasonCodeV3)
	}
	return n, nil
}

// reasonAudit là giá trị ghi vào nhật ký: đúng chuỗi hợp đồng lưu ("RCnn").
func reasonAudit(code int) string { return fmt.Sprintf("RC%02d", code) }

// expectRole chống phát lại: sau khi giao dịch đã xác minh, vai trò HIỆN TẠI trên chuỗi (get_roles, một lời gọi,
// đệm đã bị xoá bởi bước xác minh) phải đúng là trạng thái sắp ghi. mask < 0 = không kiểm mask; admin = bản ghi
// phải là quản trị viên (true) hay đơn vị cấp (false). Offline không có giao dịch để phát lại nên bỏ qua.
func (a *API) expectRole(ctx context.Context, target, status string, mask int, admin bool) func() error {
	return func() error {
		if a.Chain.Offline() {
			return nil
		}
		rows, err := a.Chain.GetRoles(ctx, []string{target})
		if err != nil {
			return err
		}
		rb := rows[0]
		if !rb.Exists || rb.IsAdmin != admin || rb.Status != status || (mask >= 0 && rb.VCTypeMask != mask) {
			got := "không có"
			if rb.Exists {
				got = rb.Status
			}
			return httpx.Conflict("Trên chuỗi vai trò của địa chỉ này đang \"%s\", không khớp thao tác — giao dịch đã cũ", got)
		}
		return nil
	}
}

// assertNoRoleConflictOffline: offline không có contract chặn xung đột vai trò
// (M-04, R-05) nên chặn ở đây — mỗi địa chỉ tối đa MỘT vai trò. Khớp TypeScript.
func (a *API) assertNoRoleConflictOffline(ctx context.Context, target, wanted string) error {
	if !a.Chain.Offline() {
		return nil
	}
	e, _ := a.Store.EntityByAddress(ctx, target)
	if e == nil {
		return nil
	}
	switch {
	case e.Role == "root":
		return httpx.Conflict("Root không được giữ thêm vai trò admin hay issuer")
	case wanted == "admin" && e.Role == "issuer":
		return httpx.Conflict("Địa chỉ đang là issuer — thu hồi quyền issuer trước")
	case wanted == "issuer" && e.Role == "admin":
		return httpx.Conflict("Địa chỉ đang là admin — thu hồi quyền admin trước")
	case e.Role == wanted:
		return httpx.Conflict("Địa chỉ đã là %s", wanted)
	}
	return nil
}

// AuthorityGrantAdmin — hội đồng cấp quyền admin.
func (a *API) AuthorityGrantAdmin(w http.ResponseWriter, r *http.Request) error {
	var body addressTxBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	address, err := httpx.Address(body.Address, "address")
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
	if err := a.assertRootAuthority(r.Context(), actor); err != nil {
		return err
	}
	if err := a.assertNoRoleConflictOffline(r.Context(), address, "admin"); err != nil {
		return err
	}
	res, err := a.applyAuthorityTxArgs(r, actor, txCouncil, address, txHash,
		a.Chain.EntryGrantAdmin(), "admin", services.AuditGrantAdmin, nil,
		nil, a.expectRole(r.Context(), address, "active", -1, true))
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusCreated, res)
	return nil
}

// AuthorityAdminStatus — tạm ngưng / kích hoạt lại / thu hồi quyền admin: {status, reasonCode, txHash}.
// suspended: quản trị viên đang hoạt động khác (không phải chính mình, không phải root) hoặc hội đồng;
// active, revoked: chỉ hội đồng. Hợp đồng quyết định cuối cùng; dịch vụ chặn sớm và hỏi lại trạng thái.
func (a *API) AuthorityAdminStatus(w http.ResponseWriter, r *http.Request) error {
	address, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	var body statusReasonTxBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	var expectedFn, action, newRole string
	mode := txCouncil
	switch body.Status {
	case "suspended":
		// Quản trị viên bị tạm ngưng không còn quyền admin: chỉ mục hạ về holder (kích hoạt lại thì trả về admin).
		expectedFn, action, newRole, mode = a.Chain.EntrySuspendAdmin(), services.AuditAdminSuspended, "holder", txStaff
	case "active":
		expectedFn, action, newRole = a.Chain.EntryReactivateAdmin(), services.AuditAdminActive, "admin"
	case "revoked":
		// Mất quyền admin thì quay về holder — vẫn giữ DID và văn bằng của mình.
		expectedFn, action, newRole = a.Chain.EntryRevokeAdmin(), services.AuditRevokeAdmin, "holder"
	default:
		return httpx.BadRequest("status: phải là suspended, active hoặc revoked")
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
	if mode == txCouncil {
		if err := a.assertRootAuthority(ctx, actor); err != nil {
			return err
		}
	}
	self, err := chain.NormalizeAddress(actor.Address)
	if err != nil {
		return err
	}
	if address == self {
		// Chỉ chặn giao dịch THƯỜNG tự nhắm vào mình. Thực thi multisig của hội đồng thì người thực thi chỉ là
		// một chủ sở hữu bấm gửi, đối tượng bị đổi là quyết định của cả hội đồng nên không phải "tự đổi".
		// Chỉ đọc giao dịch ở nhánh hiếm này (rẻ trước, đắt sau vẫn giữ cho mọi yêu cầu khác).
		_, multisig, err := a.readRoutedTx(ctx, txHash)
		if err != nil {
			return err
		}
		if !multisig {
			return httpx.BadRequest("Không thể tự đổi trạng thái quản trị viên của chính mình")
		}
	}
	if a.Chain.Offline() {
		if e, _ := a.Store.EntityByAddress(ctx, address); e != nil && e.Role == "root" {
			return httpx.Forbidden("Không được tác động lên quản trị viên là root")
		}
	}
	res, err := a.applyAuthorityTxArgs(r, actor, mode, address, txHash,
		expectedFn, newRole, action,
		map[string]any{"reason": reasonAudit(code)},
		[]chain.Arg{chain.ArgAddress(address), chain.ArgU8(code)},
		a.expectRole(ctx, address, body.Status, -1, true))
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, res)
	return nil
}

// AuthorityApproveIssuer — quản trị viên hoặc hội đồng phê duyệt issuer. Cấp bit uỷ quyền chỉ hội đồng.
func (a *API) AuthorityApproveIssuer(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Address    string `json:"address"`
		VCTypeMask int    `json:"vcTypeMask"`
		ExpiresAt  int64  `json:"expiresAt"`
		TxHash     string `json:"txHash"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	address, err := httpx.Address(body.Address, "address")
	if err != nil {
		return err
	}
	if body.VCTypeMask < 1 || body.VCTypeMask > 63 {
		return httpx.BadRequest("vcTypeMask: phải trong khoảng 1..63")
	}
	if body.ExpiresAt < 0 {
		return httpx.BadRequest("expiresAt: không được âm")
	}
	if body.ExpiresAt != 0 && body.ExpiresAt <= time.Now().Unix() {
		return httpx.BadRequest("Thời điểm hết hạn phải ở tương lai (0 = vĩnh viễn)")
	}
	txHash, err := httpx.TxHash(body.TxHash, "txHash")
	if err != nil {
		return err
	}
	actor, err := a.actor(r)
	if err != nil {
		return err
	}
	mode := txStaff
	if body.VCTypeMask&delegationBit != 0 {
		// Bit uỷ quyền cho phép đơn vị cấp tự phong đơn vị con: chỉ hội đồng.
		if err := a.assertRootAuthority(r.Context(), actor); err != nil {
			return err
		}
		mode = txCouncil
	}
	res, err := a.approveIssuer(r, actor, mode, address, body.VCTypeMask, body.ExpiresAt, txHash)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusCreated, res)
	return nil
}

// approveIssuer xác minh giao dịch approve_issuer rồi ghi chỉ mục. Dùng chung
// cho quản trị viên/hội đồng và cho issuer uỷ quyền cấp sub-issuer.
func (a *API) approveIssuer(r *http.Request, actor *db.Entity, mode txMode, address string, mask int, expiresAt int64, txHash string) (*authorityResult, error) {
	if err := a.assertNoRoleConflictOffline(r.Context(), address, "issuer"); err != nil {
		return nil, err
	}
	return a.applyAuthorityTxArgs(r, actor, mode, address, txHash,
		a.Chain.EntryApproveIssuer(), "issuer", services.AuditApproveIssuer,
		map[string]any{"vcTypeMask": mask, "expiresAt": expiresAt},
		[]chain.Arg{chain.ArgAddress(address), chain.ArgU64(int64(mask)), {}, {}, chain.ArgU64(expiresAt)},
		a.expectRole(r.Context(), address, "active", mask, false))
}

// AuthorityIssuerStatus — tạm ngưng / kích hoạt lại / thu hồi quyền issuer.
func (a *API) AuthorityIssuerStatus(w http.ResponseWriter, r *http.Request) error {
	address, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	var body statusReasonTxBody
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
	res, err := a.setIssuerStatus(r, actor, txStaff, address, body.Status, code, txHash)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, res)
	return nil
}

// setIssuerStatus xác minh giao dịch đổi trạng thái issuer rồi ghi chỉ mục.
// Dùng chung cho quản trị viên/hội đồng và cho issuer cha quản lý sub-issuer.
func (a *API) setIssuerStatus(r *http.Request, actor *db.Entity, mode txMode, address, status string, code int, txHash string) (*authorityResult, error) {
	var expectedFn, newRole, action string
	switch status {
	case "suspended":
		// Tạm ngưng thì vẫn là issuer: quyền còn đó, chỉ bị khoá.
		expectedFn, newRole, action = a.Chain.EntrySuspendIssuer(), "", services.AuditIssuerSuspended
	case "active":
		expectedFn, newRole, action = a.Chain.EntryReactivateIssuer(), "", services.AuditIssuerActive
	case "revoked":
		expectedFn, newRole, action = a.Chain.EntryRevokeIssuer(), "holder", services.AuditIssuerRevoked
	default:
		return nil, httpx.BadRequest("status: phải là suspended, active hoặc revoked")
	}
	return a.applyAuthorityTxArgs(r, actor, mode, address, txHash, expectedFn, newRole, action,
		map[string]any{"reason": reasonAudit(code)},
		[]chain.Arg{chain.ArgAddress(address), chain.ArgU8(code)},
		a.expectRole(r.Context(), address, status, -1, false))
}

type renewBody struct {
	ExpiresAt int64  `json:"expiresAt"`
	TxHash    string `json:"txHash"`
}

// parseRenewBody đọc thân strict {expiresAt, txHash}: expiresAt chỉ là số nguyên JSON, >= 1 (400).
func parseRenewBody(r *http.Request) (int64, string, error) {
	var body renewBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return 0, "", err
	}
	if body.ExpiresAt < 1 {
		return 0, "", httpx.BadRequest("expiresAt: phải là số nguyên giây Unix >= 1")
	}
	txHash, err := httpx.TxHash(body.TxHash, "txHash")
	if err != nil {
		return 0, "", err
	}
	return body.ExpiresAt, txHash, nil
}

// AuthorityIssuerRenew — gia hạn đơn vị cấp tại chỗ (authority::renew_issuer, C5). Ai được gia
// hạn do hợp đồng quyết định. Khớp TypeScript renewIssuer.
func (a *API) AuthorityIssuerRenew(w http.ResponseWriter, r *http.Request) error {
	address, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	expiresAt, txHash, err := parseRenewBody(r)
	if err != nil {
		return err
	}
	actor, err := a.actor(r)
	if err != nil {
		return err
	}
	res, err := a.renewIssuer(r, actor, txStaff, address, expiresAt, txHash)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, res)
	return nil
}

// renewIssuer: hạn ở tương lai (400) → xác minh giao dịch [issuer, expires_at] → hỏi lại chuỗi:
// vai trò phải active và hạn đúng bằng expiresAt (409) → audit issuer.renew.
// CSDL không có cột hạn của vai trò nên không ghi gì ngoài audit.
func (a *API) renewIssuer(r *http.Request, actor *db.Entity, mode txMode, address string, expiresAt int64, txHash string) (*authorityResult, error) {
	if expiresAt*1000 <= time.Now().UnixMilli() {
		return nil, httpx.BadRequest("Thời điểm hết hạn phải ở tương lai")
	}
	ctx := r.Context()
	return a.applyAuthorityTxArgs(r, actor, mode, address, txHash,
		a.Chain.EntryRenewIssuer(), "", services.AuditIssuerRenewed,
		map[string]any{"expiresAt": expiresAt},
		[]chain.Arg{chain.ArgAddress(address), chain.ArgU64(expiresAt)},
		func() error {
			if a.Chain.Offline() {
				return nil
			}
			rows, err := a.Chain.GetRoles(ctx, []string{address})
			if err != nil {
				return err
			}
			rb := rows[0]
			if !rb.Exists || rb.IsAdmin || rb.Status != "active" || rb.ExpiresAt != expiresAt {
				got, exp := "không có", int64(0)
				if rb.Exists {
					got, exp = rb.Status, rb.ExpiresAt
				}
				return httpx.Conflict("Trên chuỗi vai trò của địa chỉ này đang \"%s\", hạn %d, không khớp thao tác — giao dịch đã cũ", got, exp)
			}
			return nil
		})
}

// AuthorityProposeRoot — bước 1 của chuyển quyền root: hội đồng đề cử. Địa chỉ được đề cử thường là một tài khoản
// multisig mới (hội đồng mới): không có khoá nên không có hàng entities, không đòi đã ghi danh.
func (a *API) AuthorityProposeRoot(w http.ResponseWriter, r *http.Request) error {
	var body addressTxBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	address, err := httpx.Address(body.Address, "address")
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
	rootRaw, err := a.Chain.GetRootAdmin(ctx)
	if err != nil {
		return err
	}
	if root, err := chain.NormalizeAddress(rootRaw); err == nil && root == address {
		return httpx.BadRequest("Đề cử chính root hiện tại là thao tác vô nghĩa")
	}
	if a.Chain.Offline() {
		// Offline: nhận quyền root phải ghi vai trò vào chỉ mục nên cần tài khoản đã ghi danh.
		if e, _ := a.Store.EntityByAddress(ctx, address); e == nil {
			return httpx.BadRequest(
				"Địa chỉ được đề cử chưa đăng ký trong hệ thống — hãy để họ đăng ký DID trước khi đề cử")
		}
	}
	res, err := a.applyAuthorityTxArgs(r, actor, txCouncil, address, txHash,
		a.Chain.EntryProposeRoot(), "", services.AuditProposeRoot, nil, nil,
		func() error {
			if a.Chain.Offline() {
				return nil
			}
			pending, err := a.Chain.PendingRoot(ctx)
			if err != nil {
				return err
			}
			if pending != address {
				return httpx.Conflict("Trên chuỗi địa chỉ này không phải root đang được đề cử — giao dịch đã cũ")
			}
			return nil
		})
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, res)
	return nil
}

// AuthorityCancelRootTransfer — hội đồng huỷ đề cử đang chờ.
func (a *API) AuthorityCancelRootTransfer(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		TxHash string `json:"txHash"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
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
	res, err := a.applyAuthorityTxArgs(r, actor, txCouncil, actor.Address, txHash,
		a.Chain.EntryCancelRootTransfer(), "", services.AuditCancelRootTransfer, nil, []chain.Arg{},
		a.expectNoPendingRoot(ctx))
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, res)
	return nil
}

// expectNoPendingRoot hỏi lại chuỗi: không còn đề cử nào đang chờ (sau huỷ, hoặc sau khi nhận quyền).
func (a *API) expectNoPendingRoot(ctx context.Context) func() error {
	return func() error {
		if a.Chain.Offline() {
			return nil
		}
		pending, err := a.Chain.PendingRoot(ctx)
		if err != nil {
			return err
		}
		if pending != "" {
			return httpx.Conflict("Trên chuỗi vẫn còn đề cử root đang chờ — giao dịch đã cũ")
		}
		return nil
	}
}

// AuthorityAcceptRoot — bước 2: bên được đề cử nhận quyền root.
//
// Tuyến này KHÔNG đòi vai trò admin hay thuộc hội đồng. Lúc ký nhận, bên được đề cử là tài khoản multisig
// mới (giao dịch THỰC THI của hội đồng mới, người gửi là một chủ sở hữu của nó) hoặc, với root dạng ví đơn,
// chính người đăng nhập. Chặn theo vai trò ở đây sẽ khoá đúng bước duy nhất chứng minh được họ giữ khoá.
// Giao dịch được xác minh SAU khi chạy nên chuỗi đã chuyển root: VerifyMultisigTx kiểm multisig ==
// root hiện tại và người gửi ∈ owners; ví đơn thì root hiện tại phải là chính người gửi. Quyền thật vẫn do
// contract quyết định: accept_root chỉ thành công nếu người ký đúng là bên đang được đề cử.
func (a *API) AuthorityAcceptRoot(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		TxHash string `json:"txHash"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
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
	// accept_root không có tham số nên giao dịch CŨ cũng hợp lệ: hỏi lại chuỗi — đề cử đã được nhận (không còn
	// đang chờ) thì mới ghi, root cũ gửi lại hash cũ không giành lại được gì.
	res, err := a.applyAuthorityTxArgs(r, actor, txCouncil, actor.Address, txHash,
		a.Chain.EntryAcceptRoot(), "", services.AuditAcceptRoot, nil, []chain.Arg{},
		a.expectNoPendingRoot(ctx))
	if err != nil {
		return err
	}

	// Root là ví đơn (chính người đăng nhập, hoặc chế độ không nối chuỗi) thì chỉ mục ghi vai trò root; root là
	// multisig thì không hàng nào mang vai trò root. Chỉ có MỘT root: hạ mọi hàng role='root' khác về holder
	// (trên chuỗi root cũ không có bản ghi admin nào).
	keep := ""
	if a.Chain.Offline() {
		keep = res.Address
	} else if rootRaw, err := a.Chain.GetRootAdmin(ctx); err != nil {
		return err
	} else if root, err := chain.NormalizeAddress(rootRaw); err == nil && root == res.Address {
		keep = res.Address
	}
	if keep != "" {
		role, err := a.Store.UpdateEntityRole(ctx, keep, "root")
		if err != nil {
			return err
		}
		res.AppRole = &role
	}
	if err := a.Store.DemoteOtherRoots(ctx, keep); err != nil {
		return err
	}

	httpx.OK(w, http.StatusOK, res)
	return nil
}
