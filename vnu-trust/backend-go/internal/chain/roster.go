package chain

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"sync"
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

// rosterConcurrency giới hạn số lời gọi view song song tới fullnode công khai (bài học #23).
const rosterConcurrency = 4

// didPageSize = MAX_PAGE_LIMIT của did_registry::get_dids_paginated.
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

// classify trả trạng thái của một địa chỉ trong danh sách `kind`, theo đúng thứ tự kiểm
// của hợp đồng (authority.move admin_error / issuer_error):
//   - admin: is_active_admin ⇒ active; bản ghi admin bị thu hồi ⇒ revoked; DID không hoạt
//     động ⇒ did_inactive; còn lại (bản ghi trả về là của vai trò issuer vì admin đã chết) ⇒ revoked.
//   - issuer: bản ghi revoked/suspended theo status; còn ACTIVE thì hết hạn ⇒ expired;
//     is_active_issuer ⇒ active; DID không hoạt động ⇒ did_inactive; còn lại ⇒ mất quyền theo
//     đơn vị cha (issuer_error chỉ còn nhánh parent_error).
func (c *Client) classify(ctx context.Context, kind, addr string, r *roleRecord, now int64) (string, error) {
	if kind == "admins" {
		ok, err := c.IsActiveAdmin(ctx, addr)
		if err != nil {
			return "", err
		}
		if ok {
			return RosterActive, nil
		}
		if r.VCTypeMask == "0" && r.Status == 2 {
			return RosterRevoked, nil
		}
		did, err := c.HasActiveDID(ctx, addr)
		if err != nil {
			return "", err
		}
		if !did {
			return RosterDIDInactive, nil
		}
		return RosterRevoked, nil
	}
	switch r.Status {
	case 2:
		return RosterRevoked, nil
	case 3:
		return RosterSuspended, nil
	}
	if exp := atoi64(r.ExpiresAt); exp != 0 && exp <= now {
		return RosterExpired, nil
	}
	ok, err := c.IsActiveIssuer(ctx, addr)
	if err != nil {
		return "", err
	}
	if ok {
		return RosterActive, nil
	}
	did, err := c.HasActiveDID(ctx, addr)
	if err != nil {
		return "", err
	}
	if !did {
		return RosterDIDInactive, nil
	}
	return RosterParentLost, nil
}

// Roster trả MỌI địa chỉ từng giữ vai trò `kind` ("admins" | "issuers"), mỗi địa chỉ một mục
// theo bản ghi hiện hành, mới phê duyệt trước. Lỗi đọc bất kỳ mục nào ⇒ lỗi 502 cho cả danh
// sách: không trả danh sách thiếu mà trông như đầy đủ.
func (c *Client) Roster(ctx context.Context, kind string) ([]RosterEntry, error) {
	if c.offline != nil {
		return c.offline.roster(ctx, kind)
	}
	fn := "::get_issuers"
	if kind == "admins" {
		fn = "::get_admins"
	}
	addrs, err := c.addressList(ctx, c.Module("authority")+fn)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	out := make([]RosterEntry, len(addrs))
	errs := make([]error, len(addrs))
	sem := make(chan struct{}, rosterConcurrency)
	var wg sync.WaitGroup
	for i, addr := range addrs {
		wg.Add(1)
		go func(i int, addr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, err := c.roleRecordOf(ctx, addr)
			if err != nil {
				errs[i] = err
				return
			}
			st, err := c.classify(ctx, kind, addr, r, now)
			if err != nil {
				errs[i] = err
				return
			}
			approvedBy, _ := NormalizeAddress(r.ApprovedBy)
			v, _ := strconv.Atoi(r.Version)
			m, _ := strconv.Atoi(r.VCTypeMask)
			out[i] = RosterEntry{
				Address: addr, Status: st, ApprovedBy: approvedBy,
				ApprovedAt: atoi64(r.ApprovedAt), StatusUpdatedAt: atoi64(r.StatusUpdatedAt),
				ExpiresAt: atoi64(r.ExpiresAt), VCTypeMask: m, Reason: HexToUTF8(r.StatusReason), Version: v,
			}
		}(i, addr)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return nil, e
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ApprovedAt > out[j].ApprovedAt })
	return out, nil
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
