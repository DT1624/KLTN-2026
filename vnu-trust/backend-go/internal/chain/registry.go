package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Hằng của gói v2 — khớp status_list.move / vc_anchor.move và backend/src/chain/abi.ts.
const (
	// Số chỉ số mỗi danh sách và số byte của bitstring.
	StatusListSize  = 131072
	StatusListBytes = StatusListSize / 8
	// Số chỉ số tối đa mỗi lô (neo / thu hồi / tạm ngưng).
	MaxBatchItems = 256
	// Số anh em tối đa trong một bằng chứng Merkle.
	MaxMerkleProof = 20
	// purpose của get_status_list.
	PurposeRevoke  = 0
	PurposeSuspend = 1
	// PurposeUsed: bitstring "đã dùng" (mọi chỉ số đã cấp, bất kể trạng thái) — L-1.
	PurposeUsed = 2
	// StatusChangedEvent.action.
	ActionRevoke    = 0
	ActionSuspend   = 1
	ActionReinstate = 2
)

// Tên hàm entry và view — đối chiếu đúng ABI đã deploy. Gom về một chỗ vì đây
// chính là nơi đã sinh lỗi ở backend cũ: gọi vc_registry::issuer_vc trong khi
// contract tên là issue_vc.
func (c *Client) EntryRegisterDID() string {
	return c.Module("did_registry") + "::register_did"
}

// Chủ DID tự cập nhật tài liệu: (new_document_cid, new_document_hash, expected_version).
func (c *Client) EntryUpdateDID() string {
	return c.Module("did_registry") + "::update_did_document"
}

// Gói v2: cấp = neo MỘT gốc Merkle cho lô 1..256 văn bằng; cấp lại là một giao dịch
// nguyên tử (neo gốc mới + thu hồi chỉ số cũ). Trạng thái theo chỉ số, lô 1..256: issuer /
// issuer cha / admin dùng chung ba hàm của status_list (người được phép do hợp đồng quyết
// định); kích hoạt lại chỉ admin. Phải khớp backend/src/chain/abi.ts.
func (c *Client) EntryAnchorBatch() string {
	return c.Module("vc_anchor") + "::anchor_batch"
}

func (c *Client) EntryReissue() string {
	return c.Module("vc_anchor") + "::reissue"
}

// Admin thu hồi CẢ LÔ — khớp ENTRY.adminRevokeRoot ở backend/src/chain/abi.ts.
func (c *Client) EntryAdminRevokeRoot() string {
	return c.Module("vc_anchor") + "::admin_revoke_root"
}

func (c *Client) EntryStatusRevoke() string {
	return c.Module("status_list") + "::revoke"
}

func (c *Client) EntryStatusSuspend() string {
	return c.Module("status_list") + "::suspend"
}

func (c *Client) EntryStatusReinstate() string {
	return c.Module("status_list") + "::reinstate"
}

// Bản *_coded (P-06): cùng tham số, nhưng lý do là mã u8 0..8 thay cho chuỗi tự do; chuỗi ghi
// trên chuỗi là "RCnn". Tên khớp Move từng chữ (abi-check).
func (c *Client) EntryAdminRevokeRootCoded() string {
	return c.Module("vc_anchor") + "::admin_revoke_root_coded"
}

func (c *Client) EntryStatusRevokeCoded() string {
	return c.Module("status_list") + "::revoke_coded"
}

func (c *Client) EntryStatusSuspendCoded() string {
	return c.Module("status_list") + "::suspend_coded"
}

func (c *Client) EntryStatusReinstateCoded() string {
	return c.Module("status_list") + "::reinstate_coded"
}

func (c *Client) EntryAdminSuspendDIDCoded() string {
	return c.Module("authority") + "::admin_suspend_did_coded"
}

func (c *Client) EntryAdminReactivateDIDCoded() string {
	return c.Module("authority") + "::admin_reactivate_did_coded"
}

func (c *Client) EntryAdminRevokeDIDCoded() string {
	return c.Module("authority") + "::admin_revoke_did_coded"
}

func (c *Client) EntryRevokeAdminCoded() string {
	return c.Module("authority") + "::revoke_admin_coded"
}

func (c *Client) EntrySuspendIssuerCoded() string {
	return c.Module("authority") + "::suspend_issuer_coded"
}

func (c *Client) EntryReactivateIssuerCoded() string {
	return c.Module("authority") + "::reactivate_issuer_coded"
}

func (c *Client) EntryRevokeIssuerCoded() string {
	return c.Module("authority") + "::revoke_issuer_coded"
}

// Admin kiểm duyệt DID — nằm ở module authority vì cần kiểm quyền admin.
func (c *Client) EntryAdminSuspendDID() string { return c.Module("authority") + "::admin_suspend_did" }
func (c *Client) EntryAdminReactivateDID() string {
	return c.Module("authority") + "::admin_reactivate_did"
}
func (c *Client) EntryAdminRevokeDID() string { return c.Module("authority") + "::admin_revoke_did" }

// Quản trị quyền hạn. Tên phải khớp từng chữ với backend TypeScript
// (backend/src/chain/abi.ts), nếu không cùng một giao dịch sẽ được một bên
// chấp nhận và bên kia từ chối.
func (c *Client) EntryGrantAdmin() string    { return c.Module("authority") + "::grant_admin" }
func (c *Client) EntryRevokeAdmin() string   { return c.Module("authority") + "::revoke_admin" }
func (c *Client) EntryApproveIssuer() string { return c.Module("authority") + "::approve_issuer" }
func (c *Client) EntrySuspendIssuer() string { return c.Module("authority") + "::suspend_issuer" }
func (c *Client) EntryReactivateIssuer() string {
	return c.Module("authority") + "::reactivate_issuer"
}
func (c *Client) EntryRevokeIssuer() string { return c.Module("authority") + "::revoke_issuer" }
func (c *Client) EntryRenewIssuer() string  { return c.Module("authority") + "::renew_issuer" }

// Chuyển quyền root là HAI BƯỚC: root đề cử, người nhận tự ký chấp nhận. Hàm
// transfer_root một bước đã bị bỏ — chuyển nhầm sang địa chỉ không ai giữ khoá
// là khoá chết toàn bộ cây quyền lực (F-00).
func (c *Client) EntryProposeRoot() string { return c.Module("authority") + "::propose_root" }
func (c *Client) EntryAcceptRoot() string  { return c.Module("authority") + "::accept_root" }

// P4.1: chủ DID tự khoá / tự mở.
func (c *Client) EntrySuspendOwnDID() string { return c.Module("did_registry") + "::suspend_own_did" }
func (c *Client) EntryReactivateOwnDID() string {
	return c.Module("did_registry") + "::reactivate_own_did"
}

func (c *Client) EntryCancelRootTransfer() string {
	return c.Module("authority") + "::cancel_root_transfer"
}

// NoPendingRoot là địa chỉ rỗng contract dùng cho "không có đề cử nào".
const NoPendingRoot = "0x0000000000000000000000000000000000000000000000000000000000000000"

var roleStatus = map[int]string{1: "active", 2: "revoked", 3: "suspended"}

type OnChainDID struct {
	DID          string `json:"did"`
	DocumentCID  string `json:"documentCid"`
	DocumentHash string `json:"documentHash"`
	Status       string `json:"status"`
	Version      int    `json:"version"`
}

var didStatus = map[int]string{1: "active", 2: "suspended", 3: "revoked"}

// resolve_did trả về (did_string, document_cid, document_hash, status, version)
func parseDID(raw []json.RawMessage) *OnChainDID {
	if len(raw) < 5 {
		return nil
	}
	var didHex, cidHex, hashHex string
	var status int
	var version string
	if json.Unmarshal(raw[0], &didHex) != nil ||
		json.Unmarshal(raw[1], &cidHex) != nil ||
		json.Unmarshal(raw[2], &hashHex) != nil ||
		json.Unmarshal(raw[3], &status) != nil ||
		json.Unmarshal(raw[4], &version) != nil {
		return nil
	}
	st, ok := didStatus[status]
	if !ok {
		st = "revoked"
	}
	v, _ := strconv.Atoi(version)
	return &OnChainDID{DID: HexToUTF8(didHex), DocumentCID: HexToUTF8(cidHex),
		DocumentHash: hashHex, Status: st, Version: v}
}

func (c *Client) ResolveDID(ctx context.Context, did string) *OnChainDID {
	if c.offline != nil {
		return c.offline.resolveDID(ctx, did)
	}
	return parseDID(c.ViewOrNil(ctx, c.Module("did_registry")+"::resolve_did", UTF8ToHex(did)))
}

func (c *Client) ResolveDIDByOwner(ctx context.Context, address string) *OnChainDID {
	if c.offline != nil {
		return c.offline.resolveDIDByOwner(ctx, address)
	}
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil
	}
	return parseDID(c.ViewOrNil(ctx, c.Module("did_registry")+"::resolve_did_by_owner", addr))
}

// Thông điệp 502 khi view kiểm quyền/gốc lỗi — khớp backend/src/chain/client.ts viewStrict.
const (
	msgRoleUnreadable = "Không đọc được quyền trên chuỗi, thử lại sau"
	msgRootUnreadable = "Không đọc được gốc Merkle trên chuỗi, thử lại sau"
)

// viewStrict gọi view cho phép kiểm QUYỀN/VAI TRÒ: các view này không bao giờ abort khi dữ
// liệu hợp lệ, nên MỌI lỗi (timeout, 5xx, mất mạng, abort) nghĩa là "không đọc được" —
// trả 502, không được coi là "không có quyền" (ViewOrNil ⇒ false) và càng không là có quyền.
func (c *Client) viewStrict(ctx context.Context, msg, fn string, args ...any) ([]json.RawMessage, error) {
	out, err := c.View(ctx, fn, args...)
	if err != nil {
		slog.Warn(msg, "fn", fn, "err", err)
		return nil, httpx.Upstream("%s", msg)
	}
	return out, nil
}

func (c *Client) boolView(ctx context.Context, fn, address string) (bool, error) {
	addr, err := NormalizeAddress(address)
	if err != nil {
		return false, err
	}
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, fn, addr)
	if err != nil {
		return false, err
	}
	if len(raw) == 0 {
		return false, nil
	}
	var b bool
	return json.Unmarshal(raw[0], &b) == nil && b, nil
}

// Các hàm kiểm quyền dưới đây (HasActiveDID, IsActiveAdmin, IsActiveIssuer, GetRootAdmin,
// CanDelegate, PendingRoot, GetDelegator) trả lỗi 502 khi fullnode lỗi: chuỗi trả false khác
// với không đọc được. Khớp backend/src/chain/registry.ts.
func (c *Client) HasActiveDID(ctx context.Context, a string) (bool, error) {
	if c.offline != nil {
		return c.offline.hasActiveDID(ctx, a), nil
	}
	return c.boolView(ctx, c.Module("did_registry")+"::has_active_did", a)
}
func (c *Client) IsActiveAdmin(ctx context.Context, a string) (bool, error) {
	if c.offline != nil {
		return c.offline.isAdmin(ctx, a), nil
	}
	return c.boolView(ctx, c.Module("authority")+"::is_active_admin", a)
}
func (c *Client) IsActiveIssuer(ctx context.Context, a string) (bool, error) {
	if c.offline != nil {
		return c.offline.isIssuer(ctx, a), nil
	}
	return c.boolView(ctx, c.Module("authority")+"::is_active_issuer", a)
}

func (c *Client) GetRootAdmin(ctx context.Context) (string, error) {
	if c.offline != nil {
		return c.offline.rootFromDB(ctx), nil
	}
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("authority")+"::get_root_admin")
	if err != nil {
		return "", err
	}
	if len(raw) == 0 {
		return "", nil
	}
	var s string
	if json.Unmarshal(raw[0], &s) != nil {
		return "", nil
	}
	return s, nil
}

// ---------- Gói v2: neo gốc Merkle (vc_anchor) và danh sách trạng thái (status_list) ----------

// jsonInt đọc số nguyên từ giá trị view: fullnode trả u64 dạng chuỗi, u8/bool nhỏ dạng số.
func jsonInt(raw json.RawMessage) (int64, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		n, err := strconv.ParseInt(s, 10, 64)
		return n, err == nil
	}
	var f float64
	if json.Unmarshal(raw, &f) == nil {
		return int64(f), true
	}
	return 0, false
}

func jsonBool(raw json.RawMessage) bool {
	var b bool
	return json.Unmarshal(raw, &b) == nil && b
}

// OnChainRoot là bản ghi của một gốc Merkle.
type OnChainRoot struct {
	Issuer     string
	VCType     int
	Count      int64
	AnchoredAt int64
	Revoked    bool
	RevokedAt  int64
}

// GetRoot trả bản ghi của gốc (0x + 64 hex thường), hoặc nil nếu gốc chưa neo (hoặc view
// lỗi — người gọi coi cả hai là "chưa có", không bao giờ coi là hợp lệ).
func (c *Client) GetRoot(ctx context.Context, root string) *OnChainRoot {
	if c.offline != nil {
		return c.offline.root(ctx, root)
	}
	return parseRoot(c.ViewOrNil(ctx, c.Module("vc_anchor")+"::get_root", root))
}

// GetRootStrict như GetRoot nhưng PHÂN BIỆT "chưa neo" (nil, nil) với "không đọc được"
// (lỗi 502): dùng khi quyết định ghi (V2) hoặc báo trạng thái lô, nơi nil không được hiểu là
// "chưa thu hồi". Khớp backend/src/chain/registry.ts getRootStrict.
func (c *Client) GetRootStrict(ctx context.Context, root string) (*OnChainRoot, error) {
	if c.offline != nil {
		return c.offline.root(ctx, root), nil
	}
	raw, err := c.viewStrict(ctx, msgRootUnreadable, c.Module("vc_anchor")+"::get_root", root)
	if err != nil {
		return nil, err
	}
	return parseRoot(raw), nil
}

func parseRoot(raw []json.RawMessage) *OnChainRoot {
	if len(raw) < 7 || !jsonBool(raw[0]) {
		return nil
	}
	var issuer string
	if json.Unmarshal(raw[1], &issuer) != nil {
		return nil
	}
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil
	}
	vcType, _ := jsonInt(raw[2])
	count, _ := jsonInt(raw[3])
	at, _ := jsonInt(raw[4])
	revokedAt, _ := jsonInt(raw[6])
	return &OnChainRoot{Issuer: addr, VCType: int(vcType), Count: count, AnchoredAt: at,
		Revoked: jsonBool(raw[5]), RevokedAt: revokedAt}
}

// RootCount là số gốc đã neo: chuỗi root_count; offline đếm các gốc khác nhau trong chỉ mục.
// Lỗi view → lỗi (502), KHÔNG trả 0 gắn nguồn "chain" — giống anchoredBatches bên TypeScript.
func (c *Client) RootCount(ctx context.Context) (int, error) {
	if c.offline != nil {
		return c.offline.rootCount(ctx)
	}
	raw, err := c.View(ctx, c.Module("vc_anchor")+"::root_count")
	if err != nil {
		return 0, err
	}
	var s string
	if len(raw) == 0 || json.Unmarshal(raw[0], &s) != nil {
		return 0, httpx.Upstream("Phản hồi root_count không đúng định dạng")
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, httpx.Upstream("Phản hồi root_count không đúng định dạng")
	}
	return n, nil
}

// OnChainStatus là (đã cấp, thu hồi, tạm ngưng) của một chỉ số.
type OnChainStatus struct{ Used, Revoked, Suspended bool }

// GetStatus trả trạng thái một chỉ số; nil khi không đọc được.
func (c *Client) GetStatus(ctx context.Context, issuer string, index int) *OnChainStatus {
	if c.offline != nil {
		return c.offline.status(ctx, issuer, index)
	}
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil
	}
	raw := c.ViewOrNil(ctx, c.Module("status_list")+"::get_status", addr, strconv.Itoa(index))
	if len(raw) < 3 {
		return nil
	}
	return &OnChainStatus{Used: jsonBool(raw[0]), Revoked: jsonBool(raw[1]), Suspended: jsonBool(raw[2])}
}

// GetStatusList trả bitstring thu hồi (PurposeRevoke) hoặc tạm ngưng (PurposeSuspend) của một
// issuer — đúng StatusListBytes byte, thứ tự bit theo BSL (merkle.BitAt). Trả nil khi không
// đọc được hoặc độ dài sai: người gọi KHÔNG được coi nil là "không bị thu hồi".
func (c *Client) GetStatusList(ctx context.Context, issuer string, purpose int) []byte {
	if c.offline != nil {
		return c.offline.statusList(ctx, issuer, purpose)
	}
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil
	}
	raw := c.ViewOrNil(ctx, c.Module("status_list")+"::get_status_list", addr, purpose)
	if len(raw) == 0 {
		return nil
	}
	var s string
	if json.Unmarshal(raw[0], &s) != nil {
		return nil
	}
	bits, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	if err != nil || len(bits) != StatusListBytes {
		return nil
	}
	return bits
}

// OnChainListMeta là số liệu của danh sách trạng thái một issuer.
type OnChainListMeta struct {
	Exists    bool
	Used      int64
	Revoked   int64
	Suspended int64
	Version   int64
	UpdatedAt int64
}

func (c *Client) GetListMeta(ctx context.Context, issuer string) *OnChainListMeta {
	if c.offline != nil {
		return c.offline.listMeta(ctx, issuer)
	}
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil
	}
	raw := c.ViewOrNil(ctx, c.Module("status_list")+"::get_list_meta", addr)
	if len(raw) < 6 {
		return nil
	}
	m := &OnChainListMeta{Exists: jsonBool(raw[0])}
	m.Used, _ = jsonInt(raw[1])
	m.Revoked, _ = jsonInt(raw[2])
	m.Suspended, _ = jsonInt(raw[3])
	m.Version, _ = jsonInt(raw[4])
	m.UpdatedAt, _ = jsonInt(raw[5])
	return m
}

func (c *Client) countView(ctx context.Context, fn string) int {
	raw := c.ViewOrNil(ctx, fn)
	if len(raw) == 0 {
		return 0
	}
	var s string
	if json.Unmarshal(raw[0], &s) != nil {
		return 0
	}
	n, _ := strconv.Atoi(s)
	return n
}

func (c *Client) TotalDIDs(ctx context.Context) int {
	if c.offline != nil {
		return c.offline.counts(ctx).dids
	}
	return c.countView(ctx, c.Module("did_registry")+"::total_dids")
}

func (c *Client) AuthorityStats(ctx context.Context) (admins, issuers int) {
	if c.offline != nil {
		n := c.offline.counts(ctx)
		return n.admins, n.issuers
	}
	raw := c.ViewOrNil(ctx, c.Module("authority")+"::stats")
	if len(raw) < 2 {
		return 0, 0
	}
	var a, i string
	_ = json.Unmarshal(raw[0], &a)
	_ = json.Unmarshal(raw[1], &i)
	admins, _ = strconv.Atoi(a)
	issuers, _ = strconv.Atoi(i)
	return
}

// CanDelegate — địa chỉ này có được phép cấp quyền cho issuer khác không (F-02)?
func (c *Client) CanDelegate(ctx context.Context, a string) (bool, error) {
	if c.offline != nil {
		return c.offline.isAdmin(ctx, a), nil
	}
	return c.boolView(ctx, c.Module("authority")+"::can_delegate", a)
}

// GetDelegator trả issuer cha đã cấp issuer này qua uỷ quyền, hoặc "" nếu do
// root/admin cấp. Chế độ offline không biết quan hệ uỷ quyền (chỉ có trên chuỗi)
// nên trả "" — không ai được coi là cha, thay vì đoán bừa.
func (c *Client) GetDelegator(ctx context.Context, issuer string) (string, error) {
	if c.offline != nil {
		return "", nil
	}
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return "", err
	}
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("authority")+"::get_delegator", addr)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 {
		return "", nil
	}
	var s string
	if json.Unmarshal(raw[0], &s) != nil {
		return "", nil
	}
	parent, err := NormalizeAddress(s)
	if err != nil || parent == NoPendingRoot {
		return "", nil
	}
	return parent, nil
}

// PendingRoot trả địa chỉ đang được đề cử làm root nhưng chưa ký nhận.
// Chuỗi rỗng nghĩa là không có đề cử nào.
func (c *Client) PendingRoot(ctx context.Context) (string, error) {
	if c.offline != nil {
		return "", nil
	}
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("authority")+"::get_pending_root")
	if err != nil {
		return "", err
	}
	if len(raw) == 0 {
		return "", nil
	}
	var s string
	if json.Unmarshal(raw[0], &s) != nil {
		return "", nil
	}
	addr, err := NormalizeAddress(s)
	if err != nil || addr == NoPendingRoot {
		return "", nil
	}
	return addr, nil
}

// OnChainRole là bản ghi vai trò trả về từ authority::get_info.
type OnChainRole struct {
	ApprovedBy       string `json:"approvedBy"`
	VCTypeMask       int    `json:"vcTypeMask"`
	DelegationVCCID  string `json:"delegationVcCid"`
	DelegationVCHash string `json:"delegationVcHash"`
	ExpiresAt        int64  `json:"expiresAt"`
	Status           string `json:"status"`
}

// RoleInfo đọc bản ghi vai trò on-chain. get_info abort khi địa chỉ chưa từng
// được cấp vai trò nào — ở đây coi đó là "không có vai trò" thay vì lỗi.
func (c *Client) RoleInfo(ctx context.Context, address string) *OnChainRole {
	if c.offline != nil {
		return c.offline.roleInfo(ctx, address)
	}
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil
	}
	raw := c.ViewOrNil(ctx, c.Module("authority")+"::get_info", addr)
	if len(raw) < 6 {
		return nil
	}
	var approvedBy, mask, cidHex, hashHex, expires string
	var status int
	if json.Unmarshal(raw[0], &approvedBy) != nil ||
		json.Unmarshal(raw[1], &mask) != nil ||
		json.Unmarshal(raw[2], &cidHex) != nil ||
		json.Unmarshal(raw[3], &hashHex) != nil ||
		json.Unmarshal(raw[4], &expires) != nil ||
		json.Unmarshal(raw[5], &status) != nil {
		return nil
	}
	m, _ := strconv.Atoi(mask)
	e, _ := strconv.ParseInt(expires, 10, 64)
	st, ok := roleStatus[status]
	if !ok {
		st = "unknown"
	}
	return &OnChainRole{
		ApprovedBy:       approvedBy,
		VCTypeMask:       m,
		DelegationVCCID:  HexToUTF8(cidHex),
		DelegationVCHash: hashHex,
		ExpiresAt:        e,
		Status:           st,
	}
}

// LiveIssued là số VC còn hiệu lực của một issuer (F-11e): online = đã cấp trừ đã thu hồi
// (cận trên, vì bộ đếm không trừ phần đang tạm ngưng) từ get_list_meta; offline = đếm
// chỉ mục. GĐ4: số VC `held` của holder không còn (máy chủ không biết ai giữ văn bằng).
// Khớp backend TypeScript registry.ts liveCounts.
func (c *Client) LiveIssued(ctx context.Context, issuer string) int {
	if c.offline != nil {
		return c.offline.liveIssued(ctx, issuer)
	}
	meta := c.GetListMeta(ctx, issuer)
	if meta == nil || !meta.Exists {
		return 0
	}
	if n := meta.Used - meta.Revoked; n > 0 {
		return int(n)
	}
	return 0
}
