package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// View gộp của verifier_view (gói v3). Dạng dữ liệu lấy từ JSON thật ở tests/fixtures/v3-chain/:
// struct (không phải tuple), u64 là chuỗi, u8 là số, vector<u8> là hex ("0x" = rỗng), địa chỉ bị
// bỏ số 0 đầu ("0x0" = không có) nên chuẩn hoá về 64 hex trước khi so.

// maxViewBatch là số địa chỉ / gốc tối đa mỗi lời gọi get_roles / get_recipients / get_batch_status;
// danh sách dài hơn được tự chia cụm tuần tự (không dồn song song lên fullnode công khai).
const maxViewBatch = 64

func didStatusName(n int) string {
	if n == 0 {
		return ""
	}
	if s, ok := didStatus[n]; ok {
		return s
	}
	return "unknown"
}

// ---------- get_identity ----------

// Identity là kết quả verifier_view::get_identity — một lời gọi thay chín lời gọi lúc đăng nhập.
// Trạng thái dạng tên ("" = chưa có): active | suspended | revoked. Parent = "" nếu không do đơn vị cấp
// uỷ quyền. Root không có bản ghi vai trò: IsRoot = true, AdminActive = true, AdminStatus = "".
type Identity struct {
	HasDID       bool
	DIDStatus    string
	DIDActive    bool
	DID          string
	IsRoot       bool
	AdminStatus  string
	AdminActive  bool
	IssuerStatus string
	IssuerActive bool
	VCTypeMask   int
	ExpiresAt    int64
	Parent       string
	CanDelegate  bool
	// KeyState/PublicKey/AuthKey như key_history::get_current_key (xem CurrentKey).
	KeyState  int
	PublicKey string
	AuthKey   string
}

type identityJSON struct {
	HasDID       bool   `json:"has_did"`
	DIDStatus    int    `json:"did_status"`
	DIDActive    bool   `json:"did_active"`
	DIDString    string `json:"did_string"`
	IsRoot       bool   `json:"is_root"`
	AdminStatus  int    `json:"admin_status"`
	AdminActive  bool   `json:"admin_active"`
	IssuerStatus int    `json:"issuer_status"`
	IssuerActive bool   `json:"issuer_active"`
	VCTypeMask   string `json:"vc_type_mask"`
	ExpiresAt    string `json:"expires_at"`
	Parent       string `json:"parent"`
	CanDelegate  bool   `json:"can_delegate"`
	KeyState     int    `json:"key_state"`
	PublicKey    string `json:"public_key"`
	AuthKey      string `json:"auth_key"`
}

// GetIdentity đọc định danh + vai trò + khoá hiện hành của một địa chỉ bằng MỘT lời gọi, đệm 5 s theo
// địa chỉ (lỗi không vào đệm). Không đọc được → 502: không bao giờ coi là "không có quyền".
func (c *Client) GetIdentity(ctx context.Context, address string) (*Identity, error) {
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil, err
	}
	if c.offline != nil {
		return c.offline.identity(ctx, addr), nil
	}
	if v, ok := c.identities.get(addr); ok {
		cp := *v.(*Identity)
		return &cp, nil
	}
	return c.fetchIdentity(ctx, addr)
}

// GetIdentityFresh như GetIdentity nhưng BỎ QUA đệm khi đọc rồi ghi kết quả vào đệm. Dùng ở đăng nhập:
// rotate_key gửi thẳng fullnode không xoá đệm, đọc qua đệm 5 s thì khoá cũ vẫn vào được còn khoá mới bị
// từ chối. Ghi lại để /auth/me và middleware ngay sau dùng lại, không tốn thêm lời gọi.
func (c *Client) GetIdentityFresh(ctx context.Context, address string) (*Identity, error) {
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil, err
	}
	if c.offline != nil {
		return c.offline.identity(ctx, addr), nil
	}
	return c.fetchIdentity(ctx, addr)
}

// fetchIdentity gọi view get_identity (không đệm đọc), thành công thì ghi đệm.
func (c *Client) fetchIdentity(ctx context.Context, addr string) (*Identity, error) {
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("verifier_view")+"::get_identity", addr)
	if err != nil {
		return nil, err
	}
	var j identityJSON
	if len(raw) != 1 || json.Unmarshal(raw[0], &j) != nil {
		return nil, httpx.Upstream("%s", msgRoleUnreadable)
	}
	mask, _ := strconv.Atoi(j.VCTypeMask)
	id := &Identity{HasDID: j.HasDID, DIDStatus: didStatusName(j.DIDStatus), DIDActive: j.DIDActive,
		DID: HexToUTF8(j.DIDString), IsRoot: j.IsRoot, AdminStatus: roleStatusName(j.AdminStatus),
		AdminActive: j.AdminActive, IssuerStatus: roleStatusName(j.IssuerStatus), IssuerActive: j.IssuerActive,
		VCTypeMask: mask, ExpiresAt: atoi64(j.ExpiresAt), Parent: addrOrEmpty(j.Parent),
		CanDelegate: j.CanDelegate, KeyState: j.KeyState, PublicKey: j.PublicKey, AuthKey: j.AuthKey}
	c.identities.put(addr, id)
	cp := *id
	return &cp, nil
}

// ---------- get_roles ----------

// RoleBrief là một phần tử của verifier_view::get_roles. Exists = false: địa chỉ chưa từng có vai trò
// (root cũng vậy). Status theo tên ("" khi chưa có).
type RoleBrief struct {
	Address    string
	Exists     bool
	IsAdmin    bool
	Status     string
	VCTypeMask int
	ExpiresAt  int64
	ApprovedBy string
	Parent     string
}

type roleBriefJSON struct {
	Addr       string `json:"addr"`
	Exists     bool   `json:"exists"`
	IsAdmin    bool   `json:"is_admin"`
	Status     int    `json:"status"`
	VCTypeMask string `json:"vc_type_mask"`
	ExpiresAt  string `json:"expires_at"`
	ApprovedBy string `json:"approved_by"`
	Parent     string `json:"parent"`
}

// GetRoles trả vai trò của từng địa chỉ, ĐÚNG THỨ TỰ đầu vào. Danh sách dài tự chia cụm ≤ 64 địa chỉ
// mỗi lời gọi (tuần tự); mỗi địa chỉ đệm 5 s. Một cụm lỗi → 502 cho cả lời gọi.
func (c *Client) GetRoles(ctx context.Context, addrs []string) ([]RoleBrief, error) {
	norm := make([]string, len(addrs))
	for i, a := range addrs {
		n, err := NormalizeAddress(a)
		if err != nil {
			return nil, err
		}
		norm[i] = n
	}
	if c.offline != nil {
		return c.offline.roles(ctx, norm), nil
	}
	out := make([]RoleBrief, len(norm))
	var missing []int
	for i, n := range norm {
		if v, ok := c.roles.get("role:" + n); ok {
			out[i] = *v.(*RoleBrief)
			continue
		}
		missing = append(missing, i)
	}
	for start := 0; start < len(missing); start += maxViewBatch {
		part := missing[start:min(start+maxViewBatch, len(missing))]
		chunk := make([]string, len(part))
		for k, i := range part {
			chunk[k] = norm[i]
		}
		raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("verifier_view")+"::get_roles", chunk)
		if err != nil {
			return nil, err
		}
		var rows []roleBriefJSON
		if len(raw) != 1 || json.Unmarshal(raw[0], &rows) != nil || len(rows) != len(chunk) {
			return nil, httpx.Upstream("%s", msgRoleUnreadable)
		}
		for k, i := range part {
			if a, err := NormalizeAddress(rows[k].Addr); err != nil || a != norm[i] {
				return nil, httpx.Upstream("%s", msgRoleUnreadable)
			}
			mask, _ := strconv.Atoi(rows[k].VCTypeMask)
			rb := RoleBrief{Address: norm[i], Exists: rows[k].Exists, IsAdmin: rows[k].IsAdmin,
				Status: roleStatusName(rows[k].Status), VCTypeMask: mask, ExpiresAt: atoi64(rows[k].ExpiresAt),
				ApprovedBy: addrOrEmpty(rows[k].ApprovedBy), Parent: addrOrEmpty(rows[k].Parent)}
			out[i] = rb
			cp := rb
			c.roles.put("role:"+norm[i], &cp)
		}
	}
	return out, nil
}

// ---------- get_batch_status ----------

// BatchStatus là một phần tử của verifier_view::get_batch_status: bản ghi lô + tạm giữ gốc + lát bit
// chỉ phủ dải của lô. Bit j của lát ứng với chỉ số Start+j, MSB trước (xem BitAt); lát dài đúng
// ceil(Count/8) byte. Exists = false: gốc chưa neo (mọi trường khác zero). RevokedBy/HeldBy = "" nếu không có.
type BatchStatus struct {
	Root          string
	Exists        bool
	Issuer        string
	VCType        int
	Start         int64
	Count         int64
	AnchoredAt    int64
	Revoked       bool
	RevokedAt     int64
	RevokedBy     string
	ReasonCode    int
	Held          bool
	HeldBy        string
	HeldAt        int64
	HeldReason    int
	RevokedBits   []byte
	SuspendedBits []byte
}

type batchStatusJSON struct {
	AnchoredAt    string `json:"anchored_at"`
	Count         string `json:"count"`
	Exists        bool   `json:"exists"`
	Held          bool   `json:"held"`
	HeldAt        string `json:"held_at"`
	HeldBy        string `json:"held_by"`
	HeldReason    int    `json:"held_reason"`
	Issuer        string `json:"issuer"`
	ReasonCode    int    `json:"reason_code"`
	Revoked       bool   `json:"revoked"`
	RevokedAt     string `json:"revoked_at"`
	RevokedBits   string `json:"revoked_bits"`
	RevokedBy     string `json:"revoked_by"`
	Start         string `json:"start"`
	SuspendedBits string `json:"suspended_bits"`
	VCType        string `json:"vc_type"`
}

// BitAt trả bit thứ j (MSB trước) của lát bit; ngoài lát → false.
func BitAt(bits []byte, j int64) bool {
	if j < 0 || j>>3 >= int64(len(bits)) {
		return false
	}
	return bits[j>>3]&(0x80>>(uint(j)&7)) != 0
}

// Contains: chỉ số nằm trong dải [Start, Start+Count) của một lô đã neo.
func (b *BatchStatus) Contains(index int64) bool {
	return b.Exists && index >= b.Start && index < b.Start+b.Count
}

// IndexRevoked / IndexSuspended: bit của chỉ số tuyệt đối trong lát; chỉ số ngoài lô → false
// (người gọi phải kiểm Contains trước, không được hiểu false là "còn hiệu lực").
func (b *BatchStatus) IndexRevoked(index int64) bool {
	return b.Contains(index) && BitAt(b.RevokedBits, index-b.Start)
}

func (b *BatchStatus) IndexSuspended(index int64) bool {
	return b.Contains(index) && BitAt(b.SuspendedBits, index-b.Start)
}

func decodeBits(s string) ([]byte, bool) {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	return b, err == nil
}

// GetBatchStatuses trả trạng thái của nhiều lô, ĐÚNG THỨ TỰ đầu vào (mỗi gốc 0x + 64 hex). Tự chia
// cụm ≤ 64 gốc mỗi lời gọi (tuần tự). Không đệm: trạng thái đổi theo giao dịch. Không đọc được hoặc
// lát bit sai độ dài → 502, không bao giờ coi là "còn hiệu lực".
func (c *Client) GetBatchStatuses(ctx context.Context, roots []string) ([]BatchStatus, error) {
	norm := make([]string, len(roots))
	for i, r := range roots {
		if !reTx.MatchString(r) {
			return nil, httpx.BadRequest("Gốc Merkle không đúng định dạng (cần 0x + 64 ký tự hex)")
		}
		norm[i] = strings.ToLower(r)
	}
	if c.offline != nil {
		out := make([]BatchStatus, len(norm))
		for i, r := range norm {
			out[i] = c.offline.batchStatus(ctx, r)
		}
		return out, nil
	}
	out := make([]BatchStatus, 0, len(norm))
	for start := 0; start < len(norm); start += maxViewBatch {
		chunk := norm[start:min(start+maxViewBatch, len(norm))]
		raw, err := c.viewStrict(ctx, msgRootUnreadable, c.Module("verifier_view")+"::get_batch_status", chunk)
		if err != nil {
			return nil, err
		}
		var rows []batchStatusJSON
		if len(raw) != 1 || json.Unmarshal(raw[0], &rows) != nil || len(rows) != len(chunk) {
			return nil, httpx.Upstream("%s", msgRootUnreadable)
		}
		for k, j := range rows {
			b := BatchStatus{Root: chunk[k], Exists: j.Exists}
			if j.Exists {
				rev, ok1 := decodeBits(j.RevokedBits)
				sus, ok2 := decodeBits(j.SuspendedBits)
				b.Count = atoi64(j.Count)
				want := int((b.Count + 7) / 8)
				if !ok1 || !ok2 || len(rev) != want || len(sus) != want {
					return nil, httpx.Upstream("%s", msgRootUnreadable)
				}
				issuer, err := NormalizeAddress(j.Issuer)
				if err != nil {
					return nil, httpx.Upstream("%s", msgRootUnreadable)
				}
				b.Issuer, b.VCType, b.Start = issuer, int(atoi64(j.VCType)), atoi64(j.Start)
				b.AnchoredAt, b.Revoked, b.RevokedAt = atoi64(j.AnchoredAt), j.Revoked, atoi64(j.RevokedAt)
				b.RevokedBy, b.ReasonCode = addrOrEmpty(j.RevokedBy), j.ReasonCode
				b.Held, b.HeldBy, b.HeldAt, b.HeldReason = j.Held, addrOrEmpty(j.HeldBy), atoi64(j.HeldAt), j.HeldReason
				b.RevokedBits, b.SuspendedBits = rev, sus
			}
			out = append(out, b)
		}
	}
	return out, nil
}

// ---------- get_issuer_dashboard ----------

// IssuerDashboard là verifier_view::get_issuer_dashboard: vai trò, next_index, bộ đếm, số cửa sổ, kế
// nhiệm, version của danh sách — một lời gọi cho trang đơn vị cấp. Successor/Parent/ApprovedBy = "" nếu không có.
type IssuerDashboard struct {
	DIDActive      bool
	DID            string
	RoleExists     bool
	RoleStatus     string
	Active         bool
	VCTypeMask     int
	ExpiresAt      int64
	ApprovedBy     string
	Parent         string
	ListExists     bool
	NextIndex      int64
	RevokedCount   int64
	SuspendedCount int64
	WindowCount    int64
	Successor      string
	Version        int64
	UpdatedAt      int64
}

type issuerDashboardJSON struct {
	Active         bool   `json:"active"`
	ApprovedBy     string `json:"approved_by"`
	DIDActive      bool   `json:"did_active"`
	DIDString      string `json:"did_string"`
	ExpiresAt      string `json:"expires_at"`
	ListExists     bool   `json:"list_exists"`
	NextIndex      string `json:"next_index"`
	Parent         string `json:"parent"`
	RevokedCount   string `json:"revoked_count"`
	RoleExists     bool   `json:"role_exists"`
	RoleStatus     int    `json:"role_status"`
	Successor      string `json:"successor"`
	SuspendedCount string `json:"suspended_count"`
	UpdatedAt      string `json:"updated_at"`
	VCTypeMask     string `json:"vc_type_mask"`
	Version        string `json:"version"`
	WindowCount    string `json:"window_count"`
}

func (c *Client) GetIssuerDashboard(ctx context.Context, issuer string) (*IssuerDashboard, error) {
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil, err
	}
	if c.offline != nil {
		return c.offline.dashboard(ctx, addr), nil
	}
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("verifier_view")+"::get_issuer_dashboard", addr)
	if err != nil {
		return nil, err
	}
	var j issuerDashboardJSON
	if len(raw) != 1 || json.Unmarshal(raw[0], &j) != nil {
		return nil, httpx.Upstream("%s", msgRoleUnreadable)
	}
	mask, _ := strconv.Atoi(j.VCTypeMask)
	return &IssuerDashboard{DIDActive: j.DIDActive, DID: HexToUTF8(j.DIDString), RoleExists: j.RoleExists,
		RoleStatus: roleStatusName(j.RoleStatus), Active: j.Active, VCTypeMask: mask,
		ExpiresAt: atoi64(j.ExpiresAt), ApprovedBy: addrOrEmpty(j.ApprovedBy), Parent: addrOrEmpty(j.Parent),
		ListExists: j.ListExists, NextIndex: atoi64(j.NextIndex), RevokedCount: atoi64(j.RevokedCount),
		SuspendedCount: atoi64(j.SuspendedCount), WindowCount: atoi64(j.WindowCount),
		Successor: addrOrEmpty(j.Successor), Version: atoi64(j.Version), UpdatedAt: atoi64(j.UpdatedAt)}, nil
}

// ---------- get_overview ----------

// Overview là verifier_view::get_overview: bộ đếm O(1) theo trạng thái, root, root đang đề cử
// ("" nếu không có), roster_version (tăng mỗi khi danh sách vai trò đổi — khoá đệm danh sách).
type Overview struct {
	Root            string
	PendingRoot     string
	RosterVersion   int64
	AdminActive     int64
	AdminSuspended  int64
	AdminRevoked    int64
	IssuerActive    int64
	IssuerSuspended int64
	IssuerRevoked   int64
	DIDActive       int64
	DIDSuspended    int64
	DIDRevoked      int64
	BatchCount      int64
}

type overviewJSON struct {
	AdminActive     string `json:"admin_active"`
	AdminRevoked    string `json:"admin_revoked"`
	AdminSuspended  string `json:"admin_suspended"`
	BatchCount      string `json:"batch_count"`
	DIDActive       string `json:"did_active"`
	DIDRevoked      string `json:"did_revoked"`
	DIDSuspended    string `json:"did_suspended"`
	IssuerActive    string `json:"issuer_active"`
	IssuerRevoked   string `json:"issuer_revoked"`
	IssuerSuspended string `json:"issuer_suspended"`
	PendingRoot     string `json:"pending_root"`
	Root            string `json:"root"`
	RosterVersion   string `json:"roster_version"`
}

func (c *Client) GetOverview(ctx context.Context) (*Overview, error) {
	if c.offline != nil {
		return c.offline.overview(ctx), nil
	}
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("verifier_view")+"::get_overview")
	if err != nil {
		return nil, err
	}
	var j overviewJSON
	if len(raw) != 1 || json.Unmarshal(raw[0], &j) != nil {
		return nil, httpx.Upstream("%s", msgRoleUnreadable)
	}
	ov := &Overview{Root: addrOrEmpty(j.Root), PendingRoot: addrOrEmpty(j.PendingRoot), RosterVersion: atoi64(j.RosterVersion)}
	ov.AdminActive, ov.AdminSuspended, ov.AdminRevoked = atoi64(j.AdminActive), atoi64(j.AdminSuspended), atoi64(j.AdminRevoked)
	ov.IssuerActive, ov.IssuerSuspended, ov.IssuerRevoked = atoi64(j.IssuerActive), atoi64(j.IssuerSuspended), atoi64(j.IssuerRevoked)
	ov.DIDActive, ov.DIDSuspended, ov.DIDRevoked = atoi64(j.DIDActive), atoi64(j.DIDSuspended), atoi64(j.DIDRevoked)
	ov.BatchCount = atoi64(j.BatchCount)
	return ov, nil
}
