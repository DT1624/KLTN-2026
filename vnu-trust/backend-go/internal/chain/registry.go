package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Hằng của gói v3 — khớp status_list.move / vc_anchor.move (xem .run/145/abi-v3.md).
const (
	// Số chỉ số mỗi danh sách và số byte của bitstring.
	StatusListSize  = 131072
	StatusListBytes = StatusListSize / 8
	// Số văn bằng tối đa mỗi lô neo (anchor_batch count) và mỗi lời gọi *_many.
	MaxBatchSize = 1024
	// Số mục tối đa mỗi lần tải phong bì của một lô (POST /issuer/batches/{root}/items): phong bì ~ vài KB
	// mỗi mục, thân yêu cầu tối đa 2 MB nên tải theo phần.
	MaxItemsPerUpload = 128
	// Số anh em tối đa trong một bằng chứng Merkle.
	MaxMerkleProof = 20
	// purpose của get_status_list.
	PurposeRevoke  = 0
	PurposeSuspend = 1
	// StatusChangedEvent.action.
	ActionRevoke    = 0
	ActionSuspend   = 1
	ActionReinstate = 2
	// ReasonReissue là mã lý do cố định mà reissue dùng khi thu hồi chỉ số cũ.
	ReasonReissue = 5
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

// Gói v3: cấp = neo MỘT gốc Merkle cho dải chỉ số liên tục [start, start+count), count 1..1024:
// anchor_batch(root, vc_type, start, count); chuỗi bắt start == next_index. Cấp lại là một giao
// dịch nguyên tử: reissue(new_root, vc_type, start, old_issuer, old_index), lý do cố định mã 5.
func (c *Client) EntryAnchorBatch() string {
	return c.Module("vc_anchor") + "::anchor_batch"
}

func (c *Client) EntryReissue() string {
	return c.Module("vc_anchor") + "::reissue"
}

// Thu hồi CẢ LÔ — chỉ root (hội đồng): revoke_root(root, code).
func (c *Client) EntryRevokeRoot() string {
	return c.Module("vc_anchor") + "::revoke_root"
}

// Đổi trạng thái văn bằng. *_one(issuer, index, code) abort nếu không áp được; *_many(issuer,
// indices, code) bỏ qua mục không áp được (sự kiện mang `changed`). Quyền do hợp đồng quyết định:
// thu hồi = đơn vị tự cấp / cha / root (quản trị viên KHÔNG); tạm ngưng thêm quản trị viên;
// kích hoạt lại: quản trị viên / root.
func (c *Client) EntryStatusRevokeOne() string {
	return c.Module("status_list") + "::revoke_one"
}

func (c *Client) EntryStatusSuspendOne() string {
	return c.Module("status_list") + "::suspend_one"
}

func (c *Client) EntryStatusReinstateOne() string {
	return c.Module("status_list") + "::reinstate_one"
}

func (c *Client) EntryStatusRevokeMany() string {
	return c.Module("status_list") + "::revoke_many"
}

func (c *Client) EntryStatusSuspendMany() string {
	return c.Module("status_list") + "::suspend_many"
}

func (c *Client) EntryStatusReinstateMany() string {
	return c.Module("status_list") + "::reinstate_many"
}

// Kiểm duyệt DID (authority): (target, code). Tạm ngưng/kích hoạt lại: quản trị viên hoặc root;
// thu hồi: chỉ root.
func (c *Client) EntrySuspendDID() string { return c.Module("authority") + "::suspend_did" }
func (c *Client) EntryReactivateDID() string {
	return c.Module("authority") + "::reactivate_did"
}
func (c *Client) EntryRevokeDID() string { return c.Module("authority") + "::revoke_did" }

// Quản trị quyền hạn: lý do là mã u8 0..8 (tham số cuối), không còn bản *_coded.
func (c *Client) EntryGrantAdmin() string { return c.Module("authority") + "::grant_admin" }

// suspend_admin(target, code): root hoặc quản trị viên đang hoạt động khác; reactivate_admin và
// revoke_admin: chỉ root.
func (c *Client) EntrySuspendAdmin() string { return c.Module("authority") + "::suspend_admin" }
func (c *Client) EntryReactivateAdmin() string {
	return c.Module("authority") + "::reactivate_admin"
}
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
// là khoá chết toàn bộ cây quyền lực (F-00). Root là tài khoản multisig (hội đồng):
// các hàm root chạy qua giao dịch thực thi (VerifyMultisigTx).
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

// roleStatusName đổi mã trạng thái vai trò sang tên; 0 = chưa có vai trò → "".
func roleStatusName(n int) string {
	if n == 0 {
		return ""
	}
	if s, ok := roleStatus[n]; ok {
		return s
	}
	return "unknown"
}

type OnChainDID struct {
	DID          string `json:"did"`
	DocumentCID  string `json:"documentCid"`
	DocumentHash string `json:"documentHash"`
	Status       string `json:"status"`
	Version      int    `json:"version"`
}

var didStatus = map[int]string{1: "active", 2: "suspended", 3: "revoked"}

// parseDID đọc did_registry::get_did / get_did_by_owner: view trả MỘT struct DIDRecord (không
// phải tuple như resolve_did cũ).
func parseDID(raw []json.RawMessage) *OnChainDID {
	var d didRecord
	if len(raw) == 0 || json.Unmarshal(raw[0], &d) != nil || d.DIDString == "" {
		return nil
	}
	st, ok := didStatus[d.Status]
	if !ok {
		st = "revoked"
	}
	v, _ := strconv.Atoi(d.Version)
	return &OnChainDID{DID: HexToUTF8(d.DIDString), DocumentCID: HexToUTF8(d.DocumentCID),
		DocumentHash: d.DocumentHash, Status: st, Version: v}
}

// ResolveDID như ResolveDIDStrict nhưng bỏ lỗi: chỉ cho chỗ không cần phân biệt.
func (c *Client) ResolveDID(ctx context.Context, did string) *OnChainDID {
	d, _ := c.ResolveDIDStrict(ctx, did)
	return d
}

// ResolveDIDByOwner như ResolveDIDByOwnerStrict nhưng bỏ lỗi.
func (c *Client) ResolveDIDByOwner(ctx context.Context, address string) *OnChainDID {
	d, _ := c.ResolveDIDByOwnerStrict(ctx, address)
	return d
}

// ResolveDIDStrict phân biệt "không có DID" (nil, nil) với "không đọc được" (nil, lỗi 502).
func (c *Client) ResolveDIDStrict(ctx context.Context, did string) (*OnChainDID, error) {
	if c.offline != nil {
		return c.offline.resolveDID(ctx, did), nil
	}
	return c.didView(ctx, c.Module("did_registry")+"::get_did", UTF8ToHex(did))
}

// ResolveDIDByOwnerStrict: như ResolveDIDStrict, tra theo địa chỉ chủ sở hữu.
func (c *Client) ResolveDIDByOwnerStrict(ctx context.Context, address string) (*OnChainDID, error) {
	if c.offline != nil {
		return c.offline.resolveDIDByOwner(ctx, address), nil
	}
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil, nil
	}
	return c.didView(ctx, c.Module("did_registry")+"::get_did_by_owner", addr)
}

const msgDIDUnreadable = "Không đọc được DID trên chuỗi, thử lại sau"

// didView: fullnode trả 400 (abort của contract) hoặc 404 nghĩa là không có bản ghi; 429, 5xx, lỗi mạng, khoá
// API bị từ chối hay phản hồi hỏng là không đọc được, không bao giờ được hiểu là "không tồn tại".
func (c *Client) didView(ctx context.Context, fn, arg string) (*OnChainDID, error) {
	raw, status, err := c.rpcStatus(ctx, http.MethodPost, "/view",
		viewReq{Function: fn, TypeArguments: []string{}, Arguments: []any{arg}})
	if err != nil && (status == http.StatusBadRequest || status == http.StatusNotFound) {
		return nil, nil
	}
	var out []json.RawMessage
	if err != nil || json.Unmarshal(raw, &out) != nil {
		slog.Warn(msgDIDUnreadable, "fn", fn, "status", status, "err", err)
		return nil, httpx.Upstream("%s", msgDIDUnreadable)
	}
	return parseDID(out), nil
}

// Thông điệp 502 khi view kiểm quyền/gốc lỗi — khớp backend/src/chain/client.ts viewStrict.
const (
	msgRoleUnreadable = "Không đọc được quyền trên chuỗi, thử lại sau"
	msgRootUnreadable = "Không đọc được gốc Merkle trên chuỗi, thử lại sau"
	msgListUnreadable = "Không đọc được danh sách trạng thái trên chuỗi, thử lại sau"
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

// Các hàm kiểm quyền dưới đây (HasActiveDID, IsActiveIssuer, GetRootAdmin,
// CanDelegate, PendingRoot, GetDelegator) trả lỗi 502 khi fullnode lỗi: chuỗi trả false khác
// với không đọc được. Khớp backend/src/chain/registry.ts.
func (c *Client) HasActiveDID(ctx context.Context, a string) (bool, error) {
	if c.offline != nil {
		return c.offline.hasActiveDID(ctx, a), nil
	}
	return c.boolView(ctx, c.Module("did_registry")+"::has_active_did", a)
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

// ---------- Gói v3: neo gốc Merkle (vc_anchor) và danh sách trạng thái (status_list) ----------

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

// addrOrEmpty chuẩn hoá địa chỉ về 64 hex; địa chỉ không hợp lệ hoặc toàn 0 ("không có") → "".
func addrOrEmpty(s string) string {
	a, err := NormalizeAddress(s)
	if err != nil || a == NoPendingRoot {
		return ""
	}
	return a
}

// OnChainRoot là bản ghi của một gốc Merkle (vc_anchor::get_root, 10 trường). Dải chỉ số hợp lệ
// của lô là [Start, Start+Count). RevokedBy = "" khi chưa thu hồi.
type OnChainRoot struct {
	Issuer     string
	VCType     int
	Start      int64
	Count      int64
	AnchoredAt int64
	Revoked    bool
	RevokedAt  int64
	RevokedBy  string
	ReasonCode int
}

// GetRootStrict trả bản ghi của gốc (0x + 64 hex thường), PHÂN BIỆT "chưa neo" (nil, nil) với
// "không đọc được" (lỗi 502): dùng khi quyết định ghi (V2) hoặc báo trạng thái lô, nơi nil không
// được hiểu là "chưa thu hồi".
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

// parseRoot đọc tuple (exists, issuer, vc_type, start, count, anchored_at, revoked, revoked_at,
// revoked_by, reason_code). Gốc chưa neo: exists = false (các trường còn lại là 0).
func parseRoot(raw []json.RawMessage) *OnChainRoot {
	if len(raw) < 10 || !jsonBool(raw[0]) {
		return nil
	}
	var issuer, by string
	if json.Unmarshal(raw[1], &issuer) != nil || json.Unmarshal(raw[8], &by) != nil {
		return nil
	}
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil
	}
	vcType, _ := jsonInt(raw[2])
	start, _ := jsonInt(raw[3])
	count, _ := jsonInt(raw[4])
	at, _ := jsonInt(raw[5])
	revokedAt, _ := jsonInt(raw[7])
	reason, _ := jsonInt(raw[9])
	return &OnChainRoot{Issuer: addr, VCType: int(vcType), Start: start, Count: count, AnchoredAt: at,
		Revoked: jsonBool(raw[6]), RevokedAt: revokedAt, RevokedBy: addrOrEmpty(by), ReasonCode: int(reason)}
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

// GetStatus trả trạng thái một chỉ số. Chỉ dùng để hỏi lại chuỗi sau khi xác minh giao dịch (chống phát
// lại); trạng thái hàng loạt đọc bằng GetBatchStatuses. Không đọc được → 502: khác với "chuỗi nói chưa đổi".
func (c *Client) GetStatus(ctx context.Context, issuer string, index int) (*OnChainStatus, error) {
	if c.offline != nil {
		return c.offline.status(ctx, issuer, index), nil
	}
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil, err
	}
	raw, err := c.viewStrict(ctx, msgListUnreadable, c.Module("status_list")+"::get_status", addr, strconv.Itoa(index))
	if err != nil {
		return nil, err
	}
	if len(raw) < 3 {
		return nil, httpx.Upstream("%s", msgListUnreadable)
	}
	return &OnChainStatus{Used: jsonBool(raw[0]), Revoked: jsonBool(raw[1]), Suspended: jsonBool(raw[2])}, nil
}

// GetStatusList trả bitstring thu hồi (PurposeRevoke) hoặc tạm ngưng (PurposeSuspend) của một
// issuer — đúng StatusListBytes byte, thứ tự bit theo BSL (merkle.BitAt). Chỉ cho dịch vụ dựng danh
// sách có chữ ký (16 KB). Trả nil khi không đọc được hoặc độ dài sai: người gọi KHÔNG được coi nil
// là "không bị thu hồi".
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

// OnChainListMeta là số liệu của danh sách trạng thái một issuer. NextIndex là chỉ số tự do kế tiếp
// (anchor_batch đòi start == NextIndex).
type OnChainListMeta struct {
	Exists    bool
	NextIndex int64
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
	m.NextIndex, _ = jsonInt(raw[1])
	m.Revoked, _ = jsonInt(raw[2])
	m.Suspended, _ = jsonInt(raw[3])
	m.Version, _ = jsonInt(raw[4])
	m.UpdatedAt, _ = jsonInt(raw[5])
	return m
}

// GetNextIndex trả chỉ số tự do kế tiếp của đơn vị (0 khi chưa có danh sách). Đơn vị cấp đọc giá trị
// này TRƯỚC khi dựng văn bằng vì chỉ số nằm trong nội dung được băm. Không đọc được → 502.
func (c *Client) GetNextIndex(ctx context.Context, issuer string) (int64, error) {
	if c.offline != nil {
		m := c.offline.listMeta(ctx, issuer)
		if m == nil {
			return 0, httpx.Upstream("%s", msgListUnreadable)
		}
		return m.NextIndex, nil
	}
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return 0, err
	}
	raw, err := c.viewStrict(ctx, msgListUnreadable, c.Module("status_list")+"::next_index", addr)
	if err != nil {
		return 0, err
	}
	if len(raw) != 1 {
		return 0, httpx.Upstream("%s", msgListUnreadable)
	}
	n, ok := jsonInt(raw[0])
	if !ok {
		return 0, httpx.Upstream("%s", msgListUnreadable)
	}
	return n, nil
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

// AuthorityStats là số quản trị viên và đơn vị cấp, mỗi loại = tổng ba trạng thái (active +
// suspended + revoked) của get_overview (bộ đếm O(1); không còn view authority::stats). Lỗi đọc → 0, 0.
func (c *Client) AuthorityStats(ctx context.Context) (admins, issuers int) {
	if c.offline != nil {
		n := c.offline.counts(ctx)
		return n.admins, n.issuers
	}
	ov, err := c.GetOverview(ctx)
	if err != nil {
		return 0, 0
	}
	return int(ov.AdminActive + ov.AdminSuspended + ov.AdminRevoked),
		int(ov.IssuerActive + ov.IssuerSuspended + ov.IssuerRevoked)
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
	return addrOrEmpty(s), nil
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
	return addrOrEmpty(s), nil
}

// OnChainRole là bản ghi vai trò trả về từ authority::get_role.
type OnChainRole struct {
	ApprovedBy       string `json:"approvedBy"`
	VCTypeMask       int    `json:"vcTypeMask"`
	DelegationVCCID  string `json:"delegationVcCid"`
	DelegationVCHash string `json:"delegationVcHash"`
	ExpiresAt        int64  `json:"expiresAt"`
	Status           string `json:"status"`
	ReasonCode       int    `json:"reasonCode"`
}

// RoleInfo đọc bản ghi vai trò on-chain. get_role abort (2006) khi địa chỉ chưa từng
// được cấp vai trò nào — ở đây coi đó là "không có vai trò" thay vì lỗi.
func (c *Client) RoleInfo(ctx context.Context, address string) *OnChainRole {
	if c.offline != nil {
		return c.offline.roleInfo(ctx, address)
	}
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil
	}
	raw := c.ViewOrNil(ctx, c.Module("authority")+"::get_role", addr)
	var r roleRecord
	if len(raw) == 0 || json.Unmarshal(raw[0], &r) != nil {
		return nil
	}
	approvedBy, err := NormalizeAddress(r.ApprovedBy)
	if err != nil {
		approvedBy = r.ApprovedBy
	}
	m, _ := strconv.Atoi(r.VCTypeMask)
	return &OnChainRole{
		ApprovedBy:       approvedBy,
		VCTypeMask:       m,
		DelegationVCCID:  HexToUTF8(r.DelegationVCCID),
		DelegationVCHash: r.DelegationVCHash,
		ExpiresAt:        atoi64(r.ExpiresAt),
		Status:           roleStatusName(r.Status),
		ReasonCode:       r.StatusReason,
	}
}

// LiveIssued là số VC còn hiệu lực của một issuer (F-11e): online = đã cấp (next_index) trừ đã thu hồi
// (cận trên, vì bộ đếm không trừ phần đang tạm ngưng) từ get_list_meta; offline = đếm
// chỉ mục. GĐ4: số VC `held` của holder không còn (máy chủ không biết ai giữ văn bằng).
// Khớp backend TypeScript registry.ts liveCounts.
func (c *Client) LiveIssued(ctx context.Context, issuer string) int {
	n, _ := c.LiveIssuedStrict(ctx, issuer)
	return n
}

// LiveIssuedStrict như LiveIssued nhưng không coi "không đọc được" là 0: dùng lại số đọc được gần nhất
// (không quá StaleListMax), không có thì 502.
func (c *Client) LiveIssuedStrict(ctx context.Context, issuer string) (int, error) {
	if c.offline != nil {
		return c.offline.liveIssued(ctx, issuer), nil
	}
	meta := c.GetListMeta(ctx, issuer)
	if meta == nil {
		if n, ok := c.lastLive.get(issuer); ok {
			return n, nil
		}
		return 0, httpx.Upstream("%s", msgListUnreadable)
	}
	if !meta.Exists {
		return 0, nil
	}
	n := int(max(meta.NextIndex-meta.Revoked, 0))
	c.lastLive.put(issuer, n)
	return n, nil
}
