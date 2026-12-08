package chain

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Danh sách vai trò và DID đọc thẳng từ chuỗi (vòng 140, 09/12/2026).
//
// Trước đây trang quản trị lấy danh sách quản trị viên / đơn vị cấp từ CSDL chỉ mục
// (entities.role) rồi chỉ hỏi chuỗi để tô cột "Trên chuỗi", còn số đếm lại lấy bộ đếm
// authority::stats (số địa chỉ TỪNG được cấp, không giảm khi thu hồi). Hai nguồn, hai định
// nghĩa: 35 đơn vị "trên chuỗi" nhưng danh sách 8 dòng, và ví bị thu hồi biến khỏi danh sách.
// Nay danh sách và số liệu lấy từ chuỗi (get_admins / get_issuers / get_role /
// get_dids_paginated), mỗi mục kèm trạng thái THẬT và lý do mất quyền; CSDL chỉ còn cấp tên.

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
	"admins":  {RosterActive, RosterRevoked, RosterDIDInactive},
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
	Reason          string `json:"reason"`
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
	Owner           string `json:"owner"`
	Version         string `json:"version"`
	ApprovedBy      string `json:"approved_by"`
	ApprovedAt      string `json:"approved_at"`
	VCTypeMask      string `json:"vc_type_mask"`
	ExpiresAt       string `json:"expires_at"`
	Status          int    `json:"status"`
	StatusReason    string `json:"status_reason"`
	StatusUpdatedAt string `json:"status_updated_at"`
}

type didRecord struct {
	DIDString string `json:"did_string"`
	Owner     string `json:"owner"`
	Status    int    `json:"status"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
	Version   string `json:"version"`
}

func atoi64(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

// addressList đọc view trả vector<address> (get_admins / get_issuers).
func (c *Client) addressList(ctx context.Context, fn string) ([]string, error) {
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, fn)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return []string{}, nil
	}
	var list []string
	if json.Unmarshal(raw[0], &list) != nil {
		return nil, httpx.Upstream("%s", msgRoleUnreadable)
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		a, err := NormalizeAddress(s)
		if err != nil {
			return nil, httpx.Upstream("%s", msgRoleUnreadable)
		}
		out = append(out, a)
	}
	return out, nil
}

func (c *Client) roleRecordOf(ctx context.Context, addr string) (*roleRecord, error) {
	raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("authority")+"::get_role", addr)
	if err != nil {
		return nil, err
	}
	var r roleRecord
	if len(raw) == 0 || json.Unmarshal(raw[0], &r) != nil {
		return nil, httpx.Upstream("%s", msgRoleUnreadable)
	}
	return &r, nil
}

// RosterSnapshot là ảnh chụp mọi quản trị viên, đơn vị cấp và DID trên chuỗi.
type RosterSnapshot struct {
	Admins  []RosterEntry
	Issuers []RosterEntry
	DIDs    []DIDEntry
}

type roleKey struct{ owner, kind string }

// allRoleRecords đọc MỌI bản ghi vai trò (get_roles_paginated, 200 mỗi lượt, gồm cả phiên bản cũ) và giữ bản ghi
// phiên bản cao nhất của mỗi (địa chỉ, loại). Loại suy từ mặt nạ: bản ghi admin luôn có vc_type_mask = 0
// (grant_admin), bản ghi issuer luôn khác 0 (constants::is_valid_mask). Phiên bản tăng riêng theo từng bảng.
func (c *Client) allRoleRecords(ctx context.Context) (map[roleKey]*roleRecord, error) {
	out := map[roleKey]*roleRecord{}
	for start := 0; ; start += didPageSize {
		raw, err := c.viewStrict(ctx, msgRoleUnreadable, c.Module("authority")+"::get_roles_paginated",
			strconv.Itoa(start), strconv.Itoa(didPageSize))
		if err != nil {
			return nil, err
		}
		var page []roleRecord
		if len(raw) == 0 || json.Unmarshal(raw[0], &page) != nil {
			return nil, httpx.Upstream("%s", msgRoleUnreadable)
		}
		for i := range page {
			r := page[i]
			owner, err := NormalizeAddress(r.Owner)
			if err != nil {
				return nil, httpx.Upstream("%s", msgRoleUnreadable)
			}
			kind := "issuers"
			if r.VCTypeMask == "0" {
				kind = "admins"
			}
			k := roleKey{owner, kind}
			if cur, ok := out[k]; !ok || atoi64(r.Version) > atoi64(cur.Version) {
				out[k] = &r
			}
		}
		if len(page) < didPageSize {
			break
		}
	}
	return out, nil
}

// Snapshot đọc mọi danh sách bằng vài lời gọi TUẦN TỰ (vòng 140b). Bản đầu gọi get_role + is_active_* +
// has_active_did cho TỪNG địa chỉ, 4 luồng song song: khoảng 60 lời gọi dồn một lúc, fullnode công khai trả 429 và
// cả danh sách thành lỗi trên production (bài học #23). Nay: get_root_admin, get_admins, get_issuers,
// get_roles_paginated, get_dids_paginated (mỗi trang 200), rồi tính trạng thái tại chỗ theo đúng thứ tự kiểm của
// hợp đồng; chỉ hỏi is_active_issuer cho đơn vị do một ĐƠN VỊ CẤP khác phê duyệt (uỷ quyền) — chỉ nhánh đó còn
// phụ thuộc bản ghi cha (parent_error), thứ không đọc được bằng view gộp.
func (c *Client) Snapshot(ctx context.Context) (*RosterSnapshot, error) {
	if c.offline != nil {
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
	root, err := c.GetRootAdmin(ctx)
	if err != nil {
		return nil, err
	}
	root, _ = NormalizeAddress(root)
	admins, err := c.addressList(ctx, c.Module("authority")+"::get_admins")
	if err != nil {
		return nil, err
	}
	issuers, err := c.addressList(ctx, c.Module("authority")+"::get_issuers")
	if err != nil {
		return nil, err
	}
	recs, err := c.allRoleRecords(ctx)
	if err != nil {
		return nil, err
	}
	dids, err := c.DIDRoster(ctx)
	if err != nil {
		return nil, err
	}
	didStatusOf := make(map[string]string, len(dids))
	for _, d := range dids {
		didStatusOf[d.Owner] = d.Status
	}
	// DID còn hoạt động: lấy từ danh sách vừa đọc; địa chỉ không có DID trong danh sách thì hỏi riêng (hiếm).
	didActive := func(addr string) (bool, error) {
		if s, ok := didStatusOf[addr]; ok {
			return s == "active", nil
		}
		return c.HasActiveDID(ctx, addr)
	}
	// Bản ghi hiện hành: từ get_roles_paginated; thiếu (không nên xảy ra) thì hỏi get_role.
	recordOf := func(addr, kind string) (*roleRecord, error) {
		if r, ok := recs[roleKey{addr, kind}]; ok {
			return r, nil
		}
		return c.roleRecordOf(ctx, addr)
	}
	isIssuer := make(map[string]bool, len(issuers))
	for _, a := range issuers {
		isIssuer[a] = true
	}
	now := time.Now().Unix()
	entry := func(addr, st string, r *roleRecord) RosterEntry {
		approvedBy, _ := NormalizeAddress(r.ApprovedBy)
		v, _ := strconv.Atoi(r.Version)
		m, _ := strconv.Atoi(r.VCTypeMask)
		return RosterEntry{Address: addr, Status: st, ApprovedBy: approvedBy,
			ApprovedAt: atoi64(r.ApprovedAt), StatusUpdatedAt: atoi64(r.StatusUpdatedAt),
			ExpiresAt: atoi64(r.ExpiresAt), VCTypeMask: m, Reason: HexToUTF8(r.StatusReason), Version: v}
	}

	snap := &RosterSnapshot{DIDs: dids}
	for _, addr := range admins {
		r, err := recordOf(addr, "admins")
		if err != nil {
			return nil, err
		}
		did, err := didActive(addr)
		if err != nil {
			return nil, err
		}
		snap.Admins = append(snap.Admins, entry(addr, classifyAdmin(addr, root, r, did), r))
	}
	for _, addr := range issuers {
		r, err := recordOf(addr, "issuers")
		if err != nil {
			return nil, err
		}
		st, err := c.classifyIssuer(ctx, addr, r, now, didActive, isIssuer)
		if err != nil {
			return nil, err
		}
		snap.Issuers = append(snap.Issuers, entry(addr, st, r))
	}
	byNewest := func(l []RosterEntry) {
		sort.SliceStable(l, func(i, j int) bool { return l[i].ApprovedAt > l[j].ApprovedAt })
	}
	byNewest(snap.Admins)
	byNewest(snap.Issuers)
	return snap, nil
}

// classifyAdmin theo authority::admin_error: root luôn hoạt động; còn lại cần DID hoạt động VÀ bản ghi admin hiện hành
// ACTIVE. Không hoạt động: bản ghi admin bị thu hồi ⇒ revoked; DID không hoạt động ⇒ did_inactive; còn lại (bản ghi
// trả về là của vai trò issuer vì admin đã chết) ⇒ revoked.
func classifyAdmin(addr, root string, r *roleRecord, didActive bool) string {
	if addr == root || (didActive && r.VCTypeMask == "0" && r.Status == 1) {
		return RosterActive
	}
	if r.VCTypeMask == "0" && r.Status == 2 {
		return RosterRevoked
	}
	if !didActive {
		return RosterDIDInactive
	}
	return RosterRevoked
}

// classifyIssuer theo authority::issuer_error (own_issuer_error rồi parent_error): bản ghi revoked/suspended theo
// status; còn ACTIVE thì hết hạn ⇒ expired; DID không hoạt động ⇒ did_inactive; do ROOT hoặc ADMIN phê duyệt thì
// không có cha ⇒ active; do một đơn vị cấp phê duyệt (uỷ quyền) thì hỏi is_active_issuer: false ⇒ mất quyền theo cha.
func (c *Client) classifyIssuer(ctx context.Context, addr string, r *roleRecord, now int64,
	didActive func(string) (bool, error), isIssuer map[string]bool) (string, error) {
	switch r.Status {
	case 2:
		return RosterRevoked, nil
	case 3:
		return RosterSuspended, nil
	}
	if exp := atoi64(r.ExpiresAt); exp != 0 && exp <= now {
		return RosterExpired, nil
	}
	did, err := didActive(addr)
	if err != nil {
		return "", err
	}
	if !did {
		return RosterDIDInactive, nil
	}
	approver, _ := NormalizeAddress(r.ApprovedBy)
	if !isIssuer[approver] {
		return RosterActive, nil
	}
	ok, err := c.IsActiveIssuer(ctx, addr)
	if err != nil {
		return "", err
	}
	if ok {
		return RosterActive, nil
	}
	return RosterParentLost, nil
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
