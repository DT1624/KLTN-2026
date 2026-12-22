package chain

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Danh sách vai trò và DID đọc thẳng từ chuỗi (vòng 140, 09/12/2026).
//
// Trước đây trang quản trị lấy danh sách quản trị viên / đơn vị cấp từ CSDL chỉ mục
// (entities.role) rồi chỉ hỏi chuỗi để tô cột "Trên chuỗi", còn số đếm lại lấy bộ đếm
// authority::stats (số địa chỉ TỪNG được cấp, không giảm khi thu hồi). Hai nguồn, hai định
// nghĩa: 35 đơn vị "trên chuỗi" nhưng danh sách 8 dòng, và ví bị thu hồi biến khỏi danh sách.
// Nay danh sách và số liệu lấy từ chuỗi, mỗi mục kèm trạng thái THẬT và lý do mất quyền; CSDL chỉ còn cấp tên.
//
// Gói v3: danh sách ONLINE do tầng handlers dựng (handlers/roster.go): đọc get_roles_paginated theo
// roster_version của get_overview, phân loại hết hạn / mất quyền theo cha từ chính ảnh chụp, không gọi
// is_active_issuer từng đơn vị. Root KHÔNG có bản ghi vai trò nên không nằm trong danh sách quản trị viên
// (get_overview.root nêu riêng). Ở đây chỉ còn kiểu dữ liệu, DIDRoster và bản ngoài chuỗi (Snapshot).

// Trạng thái của một mục trong danh sách vai trò.
const (
	RosterActive      = "active"       // đang dùng được quyền
	RosterSuspended   = "suspended"    // bản ghi bị tạm ngưng
	RosterRevoked     = "revoked"      // bản ghi bị thu hồi
	RosterExpired     = "expired"      // bản ghi còn "hoạt động" nhưng đã quá hạn uỷ quyền
	RosterParentLost  = "parent_lost"  // đơn vị con: đơn vị uỷ quyền (bản ghi cha lúc uỷ quyền) không còn hợp lệ
	RosterDIDInactive = "did_inactive" // DID của địa chỉ bị khoá hoặc thu hồi
)

// RosterStatuses là các trạng thái hợp lệ cho bộ lọc, theo loại danh sách.
var RosterStatuses = map[string][]string{
	"issuers": {RosterActive, RosterSuspended, RosterRevoked, RosterExpired, RosterParentLost, RosterDIDInactive},
	"admins":  {RosterActive, RosterSuspended, RosterRevoked, RosterDIDInactive},
	"dids":    {"active", "suspended", "revoked"},
}

// RosterEntry là một quản trị viên hoặc đơn vị cấp, theo bản ghi HIỆN HÀNH trên chuỗi.
type RosterEntry struct {
	Address         string `json:"address"`
	Status          string `json:"status"`
	ApprovedBy      string `json:"approvedBy"`
	ApprovedAt      int64  `json:"approvedAt"`
	StatusUpdatedAt int64  `json:"statusUpdatedAt"`
	ExpiresAt       int64  `json:"expiresAt"`
	VCTypeMask      int    `json:"vcTypeMask"`
	ReasonCode      int    `json:"reasonCode"`
	Version         int    `json:"version"`
}

// DIDEntry là một DID trên chuỗi.
type DIDEntry struct {
	Owner     string `json:"owner"`
	DID       string `json:"did"`
	Status    string `json:"status"`
	CreatedAt int64  `json:"createdAt"`
	UpdatedAt int64  `json:"updatedAt"`
	Version   int    `json:"version"`
}

// didPageSize = MAX_PAGE_LIMIT của get_dids_paginated / get_roles_paginated.
const didPageSize = 200

// roleRecord khớp struct RoleRecord do fullnode trả (u64 là chuỗi, u8 là số, vector<u8> là hex).
type roleRecord struct {
	Owner            string `json:"owner"`
	Version          string `json:"version"`
	ApprovedBy       string `json:"approved_by"`
	ApprovedAt       string `json:"approved_at"`
	VCTypeMask       string `json:"vc_type_mask"`
	DelegationVCCID  string `json:"delegation_vc_cid"`
	DelegationVCHash string `json:"delegation_vc_hash"`
	ExpiresAt        string `json:"expires_at"`
	Status           int    `json:"status"`
	StatusReason     int    `json:"status_reason"`
	StatusUpdatedAt  string `json:"status_updated_at"`
}

// didRecord khớp struct DIDRecord của did_registry (get_did, get_did_by_owner, get_dids_paginated).
type didRecord struct {
	DIDString    string `json:"did_string"`
	DocumentCID  string `json:"document_cid"`
	DocumentHash string `json:"document_hash"`
	Owner        string `json:"owner"`
	Status       int    `json:"status"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
	Version      string `json:"version"`
}

func atoi64(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

// RosterSnapshot là ảnh chụp mọi quản trị viên, đơn vị cấp và DID.
type RosterSnapshot struct {
	Admins  []RosterEntry
	Issuers []RosterEntry
	DIDs    []DIDEntry
}

// Snapshot là ảnh chụp theo CHỈ MỤC CSDL, chỉ cho chế độ không nối chuỗi (VERIFY_ONCHAIN=false). Ảnh chụp
// online do handlers/roster.go dựng (đệm theo roster_version); gọi ở chế độ online là lỗi lập trình nên trả lỗi.
func (c *Client) Snapshot(ctx context.Context) (*RosterSnapshot, error) {
	if c.offline == nil {
		return nil, httpx.Upstream("Ảnh chụp danh sách chỉ dùng ở chế độ không nối chuỗi")
	}
	ad, err := c.offline.roster(ctx, "admins")
	if err != nil {
		return nil, err
	}
	is, err := c.offline.roster(ctx, "issuers")
	if err != nil {
		return nil, err
	}
	ds, err := c.offline.didRoster(ctx)
	if err != nil {
		return nil, err
	}
	return &RosterSnapshot{Admins: ad, Issuers: is, DIDs: ds}, nil
}

// DIDRoster trả mọi DID trên chuỗi (get_dids_paginated, 200 mỗi lượt), mới tạo trước.
func (c *Client) DIDRoster(ctx context.Context) ([]DIDEntry, error) {
	if c.offline != nil {
		return c.offline.didRoster(ctx)
	}
	out := []DIDEntry{}
	for start := 0; ; start += didPageSize {
		raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("did_registry")+"::get_dids_paginated",
			strconv.Itoa(start), strconv.Itoa(didPageSize))
		if err != nil {
			return nil, err
		}
		var page []didRecord
		if len(raw) == 0 || json.Unmarshal(raw[0], &page) != nil {
			return nil, httpx.Upstream("%s", msgRoleUnreadable)
		}
		for _, d := range page {
			owner, err := NormalizeAddress(d.Owner)
			if err != nil {
				return nil, httpx.Upstream("%s", msgRoleUnreadable)
			}
			st, ok := didStatus[d.Status]
			if !ok {
				st = "revoked"
			}
			v, _ := strconv.Atoi(d.Version)
			out = append(out, DIDEntry{Owner: owner, DID: HexToUTF8(d.DIDString), Status: st,
				CreatedAt: atoi64(d.CreatedAt), UpdatedAt: atoi64(d.UpdatedAt), Version: v})
		}
		if len(page) < didPageSize {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}
