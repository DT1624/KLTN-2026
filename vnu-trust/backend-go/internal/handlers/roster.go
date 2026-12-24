package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Danh sách vai trò / DID đọc từ chuỗi cho trang quản trị (vòng 140). Xem chain/roster.go.
//
// Gói v3: ảnh chụp đệm theo roster_version của get_overview. Trong maxAge thì dùng thẳng; quá maxAge chỉ
// tốn MỘT lời gọi nhỏ (get_overview) để so version (và bộ đếm DID, vì DID không nằm trong roster_version),
// khớp thì dựng lại phân loại từ dữ liệu đã đọc, lệch mới đọc lại toàn bộ danh sách.

// Tuổi tối đa của bản đệm: trang quản trị cần gần như tươi (thao tác ghi còn xoá đệm ngay,
// xem invalidateRostersOnWrite); số liệu công khai trên trang chủ chấp nhận chậm hơn để một
// lượt xem trang chủ không kéo theo vài chục lời gọi fullnode.
const (
	rosterAdminMaxAge = 5 * time.Second
	rosterStatsMaxAge = 60 * time.Second
	// Trần tuổi của dữ liệu thô dù version không đổi (bắt thay đổi DID không làm đổi bộ đếm, như cập nhật tài liệu).
	rosterRawMaxAge = 5 * time.Minute
)

// rawRole là bản ghi vai trò hiện hành của một (địa chỉ, loại); status là mã trên chuỗi: 1 active, 2 revoked, 3 suspended.
type rawRole struct {
	entry  chain.RosterEntry
	status int
}

// rosterRaw là dữ liệu thô của một lần đọc chuỗi. Phân loại (hết hạn, mất quyền theo cha) KHÔNG nằm ở đây vì
// phụ thuộc đồng hồ: classify tính lại mỗi lần từ chính dữ liệu này, không gọi is_active_issuer từng đơn vị.
type rosterRaw struct {
	key     [4]int64 // roster_version, số DID active/suspended/revoked
	root    string
	pending string
	admins  []rawRole
	issuers []rawRole
	dids    []chain.DIDEntry
	at      time.Time
}

// roleRow khớp RoleRecord do get_roles_paginated trả (u64 là chuỗi, u8 là số).
type roleRow struct {
	Owner           string `json:"owner"`
	Version         string `json:"version"`
	ApprovedBy      string `json:"approved_by"`
	ApprovedAt      string `json:"approved_at"`
	VCTypeMask      string `json:"vc_type_mask"`
	ExpiresAt       string `json:"expires_at"`
	Status          int    `json:"status"`
	StatusReason    int    `json:"status_reason"`
	StatusUpdatedAt string `json:"status_updated_at"`
}

func rosterAtoi(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

func rosterKey(ov *chain.Overview) [4]int64 {
	return [4]int64{ov.RosterVersion, ov.DIDActive, ov.DIDSuspended, ov.DIDRevoked}
}

// readRosterRaw đọc mọi bản ghi vai trò (get_roles_paginated, 200 mỗi lượt) và DID bằng vài lời gọi TUẦN TỰ,
// giữ bản ghi phiên bản cao nhất của mỗi (địa chỉ, loại). Loại suy từ mặt nạ: admin luôn vc_type_mask = 0.
func readRosterRaw(ctx context.Context, cc *chain.Client, ov *chain.Overview) (*rosterRaw, error) {
	const pageSize = 200
	type rk struct{ owner, kind string }
	recs := map[rk]*roleRow{}
	for start := 0; ; start += pageSize {
		out, err := cc.View(ctx, cc.Module("authority")+"::get_roles_paginated", strconv.Itoa(start), strconv.Itoa(pageSize))
		var page []roleRow
		if err != nil || len(out) == 0 || json.Unmarshal(out[0], &page) != nil {
			slog.Warn("không đọc được danh sách vai trò", "err", err)
			return nil, httpx.Upstream("Không đọc được danh sách vai trò trên chuỗi, thử lại sau")
		}
		for i := range page {
			r := page[i]
			owner, err := chain.NormalizeAddress(r.Owner)
			if err != nil {
				return nil, httpx.Upstream("Không đọc được danh sách vai trò trên chuỗi, thử lại sau")
			}
			kind := "issuers"
			if r.VCTypeMask == "0" {
				kind = "admins"
			}
			k := rk{owner, kind}
			if cur, ok := recs[k]; !ok || rosterAtoi(r.Version) > rosterAtoi(cur.Version) {
				recs[k] = &r
			}
		}
		if len(page) < pageSize {
			break
		}
	}
	dids, err := cc.DIDRoster(ctx)
	if err != nil {
		return nil, err
	}
	raw := &rosterRaw{key: rosterKey(ov), root: ov.Root, pending: ov.PendingRoot, dids: dids, at: time.Now()}
	for k, r := range recs {
		approvedBy, _ := chain.NormalizeAddress(r.ApprovedBy)
		mask, _ := strconv.Atoi(r.VCTypeMask)
		rr := rawRole{status: r.Status, entry: chain.RosterEntry{
			Address: k.owner, ApprovedBy: approvedBy, ApprovedAt: rosterAtoi(r.ApprovedAt),
			StatusUpdatedAt: rosterAtoi(r.StatusUpdatedAt), ExpiresAt: rosterAtoi(r.ExpiresAt), VCTypeMask: mask,
			ReasonCode: r.StatusReason, Version: int(rosterAtoi(r.Version))}}
		if k.kind == "admins" {
			raw.admins = append(raw.admins, rr)
		} else {
			raw.issuers = append(raw.issuers, rr)
		}
	}
	// Sắp theo địa chỉ để kết quả tất định trước khi sắp theo thời điểm phê duyệt.
	byAddr := func(l []rawRole) {
		sort.Slice(l, func(i, j int) bool { return l[i].entry.Address < l[j].entry.Address })
	}
	byAddr(raw.admins)
	byAddr(raw.issuers)
	return raw, nil
}

// classify dựng ảnh chụp có trạng thái theo đúng thứ tự kiểm của hợp đồng (admin_error, issuer_error): bản ghi
// thu hồi/tạm ngưng, rồi hết hạn (theo now), rồi DID không hoạt động, rồi mất quyền theo cha — cha là bản ghi
// đơn vị cấp đã phê duyệt đơn vị này, xét CÙNG ảnh chụp (đệ quy, chặn vòng). Người phê duyệt không phải đơn vị cấp
// (root/admin) thì không có cha. Root luôn hoạt động (không có bản ghi nên không nằm trong danh sách admin).
func (raw *rosterRaw) classify(now int64) *chain.RosterSnapshot {
	didOf := make(map[string]string, len(raw.dids))
	for _, d := range raw.dids {
		didOf[d.Owner] = d.Status
	}
	didActive := func(addr string) bool { return didOf[addr] == "active" }
	root, _ := chain.NormalizeAddress(raw.root)

	byAddr := make(map[string]*rawRole, len(raw.issuers))
	for i := range raw.issuers {
		byAddr[raw.issuers[i].entry.Address] = &raw.issuers[i]
	}
	memo := map[string]string{}
	visiting := map[string]bool{}
	var issuerStatus func(addr string) string
	issuerStatus = func(addr string) string {
		if s, ok := memo[addr]; ok {
			return s
		}
		r := byAddr[addr]
		var s string
		switch {
		case r.status == 2:
			s = chain.RosterRevoked
		case r.status == 3:
			s = chain.RosterSuspended
		case r.entry.ExpiresAt != 0 && r.entry.ExpiresAt <= now:
			s = chain.RosterExpired
		case !didActive(addr):
			s = chain.RosterDIDInactive
		case byAddr[r.entry.ApprovedBy] == nil:
			s = chain.RosterActive
		case visiting[addr]:
			s = chain.RosterParentLost
		default:
			visiting[addr] = true
			if issuerStatus(r.entry.ApprovedBy) == chain.RosterActive {
				s = chain.RosterActive
			} else {
				s = chain.RosterParentLost
			}
			delete(visiting, addr)
		}
		memo[addr] = s
		return s
	}

	snap := &chain.RosterSnapshot{DIDs: raw.dids}
	for _, r := range raw.admins {
		e := r.entry
		switch {
		case e.Address == root:
			e.Status = chain.RosterActive
		case r.status == 2:
			e.Status = chain.RosterRevoked
		case r.status == 3:
			e.Status = chain.RosterSuspended
		case !didActive(e.Address):
			e.Status = chain.RosterDIDInactive
		default:
			e.Status = chain.RosterActive
		}
		snap.Admins = append(snap.Admins, e)
	}
	for _, r := range raw.issuers {
		e := r.entry
		e.Status = issuerStatus(e.Address)
		snap.Issuers = append(snap.Issuers, e)
	}
	byNewest := func(l []chain.RosterEntry) {
		sort.SliceStable(l, func(i, j int) bool { return l[i].ApprovedAt > l[j].ApprovedAt })
	}
	byNewest(snap.Admins)
	byNewest(snap.Issuers)
	return snap
}

// snapshotCache giữ một ảnh chụp và thời điểm tính. Giữ khoá trong lúc tính để các yêu cầu song song gộp chung
// MỘT lần đọc chuỗi (như ttlCache): trang chủ, tổng quan và danh sách dùng chung ảnh chụp, không mỗi nơi tự đọc.
type snapshotCache struct {
	mu  sync.Mutex
	at  time.Time
	val *chain.RosterSnapshot
	raw *rosterRaw
	// root theo lần đọc get_overview gần nhất (chỉ để hiển thị; quyền luôn đọc lại từ chuỗi).
	root string
}

func (c *snapshotCache) get(ctx context.Context, cc *chain.Client, maxAge time.Duration) (*chain.RosterSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.val != nil && time.Since(c.at) <= maxAge {
		return c.val, nil
	}
	if cc.Offline() {
		// Chỉ mục không có roster_version đáng tin: giữ đệm theo tuổi như trước.
		v, err := cc.Snapshot(ctx)
		if err != nil {
			return nil, err
		}
		c.root, _ = cc.GetRootAdmin(ctx)
		c.val, c.at = v, time.Now()
		return v, nil
	}
	ov, err := cc.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	if c.raw == nil || c.raw.key != rosterKey(ov) || time.Since(c.raw.at) > rosterRawMaxAge {
		raw, err := readRosterRaw(ctx, cc, ov)
		if err != nil {
			return nil, err
		}
		c.raw = raw
	}
	c.root = ov.Root
	c.val, c.at = c.raw.classify(time.Now().Unix()), time.Now()
	return c.val, nil
}

// rootAddr trả root theo lần đọc gần nhất ("" nếu chưa có).
func (c *snapshotCache) rootAddr() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.root
}

func (c *snapshotCache) invalidate() {
	c.mu.Lock()
	c.val, c.raw = nil, nil
	c.mu.Unlock()
}

func (a *API) rosters() *snapshotCache {
	a.rosterOnce.Do(func() { a.roster = &snapshotCache{} })
	return a.roster
}

func (a *API) snapshot(ctx context.Context, maxAge time.Duration) (*chain.RosterSnapshot, error) {
	return a.rosters().get(ctx, a.Chain, maxAge)
}

// rosterWritePrefixes: các tuyến ghi thực sự đổi vai trò, DID hoặc root trên chuỗi.
var rosterWritePrefixes = []string{"/api/did/", "/api/admin/authority/", "/api/admin/dids/",
	"/api/admin/identity-migrations", "/api/issuer/sub-issuers", "/api/authority/"}

func changesRoster(path string) bool {
	return slices.ContainsFunc(rosterWritePrefixes, func(p string) bool { return strings.HasPrefix(path, p) })
}

// InvalidateRostersOnWrite bọc toàn bộ API: yêu cầu GHI thành công (không phải GET/HEAD/OPTIONS, mã < 400) ở
// tuyến đổi quyền hoặc DID thì xoá bản đệm danh sách và root, không thì người vừa bấm "thu hồi" vẫn thấy trạng
// thái cũ. Tuyến khác (đăng nhập, hộp thư, yêu cầu xác minh…) không xoá: gọi dồn sẽ làm đệm mất tác dụng và
// chạm 429 ở nút công khai.
func (a *API) InvalidateRostersOnWrite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions ||
			!changesRoster(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status < 400 {
			a.rosters().invalidate()
			a.rootView.invalidate()
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// rosterCounts đếm theo trạng thái, kèm "all".
func rosterCounts[T any](items []T, status func(T) string, kind string) map[string]int {
	c := map[string]int{"all": len(items)}
	for _, s := range chain.RosterStatuses[kind] {
		c[s] = 0
	}
	for _, it := range items {
		c[status(it)]++
	}
	return c
}

// AdminRoster: GET /api/admin/roster/{kind}?status=&limit=&offset=
// kind: issuers | admins (chỉ root) | dids. Thứ tự kiểm (rẻ trước): loại danh sách → quyền xem
// (admins chỉ root) → status → limit → offset → đọc chuỗi.
func (a *API) AdminRoster(w http.ResponseWriter, r *http.Request) error {
	kind := r.PathValue("kind")
	if _, ok := chain.RosterStatuses[kind]; !ok {
		return httpx.NotFound("Không có danh sách này")
	}
	if kind == "admins" {
		// Quyền hội đồng đọc từ chuỗi, không dựa entities.role (multisig không có hàng nào).
		c := middleware.ClaimsFrom(r.Context())
		if c == nil {
			return httpx.Unauthorized("")
		}
		actor, err := a.actor(r)
		if err != nil {
			return err
		}
		ok, err := a.isCouncilActor(r.Context(), actor)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.Forbidden("Chỉ quản trị gốc xem được danh sách quản trị viên")
		}
	}
	status := r.URL.Query().Get("status")
	if r.URL.Query().Has("status") && status != "all" && !contains(chain.RosterStatuses[kind], status) {
		return httpx.BadRequest("status: phải là all hoặc một trong %s", strings.Join(chain.RosterStatuses[kind], ", "))
	}
	if status == "" {
		status = "all"
	}
	limit, err := queryInt(r, "limit", 20, 1, 100)
	if err != nil {
		return err
	}
	offset, err := queryInt(r, "offset", 0, 0, math.MaxInt32)
	if err != nil {
		return err
	}
	ctx := r.Context()
	snap, err := a.snapshot(ctx, rosterAdminMaxAge)
	if err != nil {
		return err
	}

	if kind == "dids" {
		all := snap.DIDs
		counts := rosterCounts(all, func(d chain.DIDEntry) string { return d.Status }, kind)
		picked := filterPage(all, func(d chain.DIDEntry) string { return d.Status }, status, limit, offset)
		owners := make([]string, len(picked.items))
		for i, d := range picked.items {
			owners[i] = d.Owner
		}
		labels, err := a.Store.LabelsByAddresses(ctx, owners)
		if err != nil {
			return err
		}
		items := make([]map[string]any, 0, len(picked.items))
		for _, d := range picked.items {
			l, reg := labels[d.Owner]
			items = append(items, map[string]any{
				"owner": d.Owner, "did": d.DID, "status": d.Status, "createdAt": d.CreatedAt,
				"updatedAt": d.UpdatedAt, "version": d.Version, "label": l.Label, "role": l.Role, "registered": reg,
			})
		}
		httpx.OK(w, http.StatusOK, map[string]any{"items": items, "total": picked.total, "counts": counts})
		return nil
	}

	all := snap.Issuers
	if kind == "admins" {
		all = snap.Admins
	}
	// Root (hội đồng) không có bản ghi vai trò nên không nằm trong items: nêu riêng, lấy từ get_overview.
	var rootOut any
	if kind == "admins" {
		if root := a.rosters().rootAddr(); root != "" {
			rootOut = root
		}
	}
	counts := rosterCounts(all, func(e chain.RosterEntry) string { return e.Status }, kind)
	picked := filterPage(all, func(e chain.RosterEntry) string { return e.Status }, status, limit, offset)
	addrs := make([]string, 0, 2*len(picked.items))
	for _, e := range picked.items {
		addrs = append(addrs, e.Address, e.ApprovedBy)
	}
	labels, err := a.Store.LabelsByAddresses(ctx, addrs)
	if err != nil {
		return err
	}
	items := make([]map[string]any, 0, len(picked.items))
	for _, e := range picked.items {
		l, reg := labels[e.Address]
		items = append(items, map[string]any{
			"address": e.Address, "status": e.Status, "approvedBy": e.ApprovedBy,
			"approvedByLabel": labels[e.ApprovedBy].Label, "approvedAt": e.ApprovedAt,
			"statusUpdatedAt": e.StatusUpdatedAt, "expiresAt": e.ExpiresAt, "vcTypeMask": e.VCTypeMask,
			"reasonCode": e.ReasonCode, "version": e.Version, "label": l.Label, "did": l.DID, "registered": reg,
		})
	}
	out := map[string]any{"items": items, "total": picked.total, "counts": counts}
	if kind == "admins" {
		out["root"] = rootOut
	}
	httpx.OK(w, http.StatusOK, out)
	return nil
}

type page[T any] struct {
	items []T
	total int
}

func filterPage[T any](all []T, status func(T) string, want string, limit, offset int) page[T] {
	kept := make([]T, 0, len(all))
	for _, it := range all {
		if want == "all" || status(it) == want {
			kept = append(kept, it)
		}
	}
	p := page[T]{total: len(kept), items: []T{}}
	if offset < len(kept) {
		end := offset + limit
		if end > len(kept) {
			end = len(kept)
		}
		p.items = kept[offset:end]
	}
	return p
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// rosterSummary: {active, total, byStatus} của một danh sách; nil khi không đọc được chuỗi
// (không bịa số 0 — người xem phải thấy "không đọc được", không phải "không có ai").
func (a *API) rosterSummary(ctx context.Context, kind string, maxAge time.Duration) map[string]any {
	snap, err := a.snapshot(ctx, maxAge)
	if err != nil {
		slog.Warn("không đọc được danh sách vai trò / DID trên chuỗi", "kind", kind, "err", err)
		return nil
	}
	var counts map[string]int
	switch kind {
	case "dids":
		counts = rosterCounts(snap.DIDs, func(d chain.DIDEntry) string { return d.Status }, kind)
	case "admins":
		counts = rosterCounts(snap.Admins, func(e chain.RosterEntry) string { return e.Status }, kind)
	default:
		counts = rosterCounts(snap.Issuers, func(e chain.RosterEntry) string { return e.Status }, kind)
	}
	out := map[string]any{"active": counts["active"], "total": counts["all"], "byStatus": counts}
	if kind == "issuers" {
		// Đơn vị còn hiệu lực sắp hết hạn uỷ quyền (≤ 30 ngày), tính trên ảnh chụp sẵn có: không thêm lời gọi chuỗi.
		limit := time.Now().Add(30 * 24 * time.Hour).Unix()
		soon := 0
		for _, e := range snap.Issuers {
			if e.Status == "active" && e.ExpiresAt > 0 && e.ExpiresAt <= limit {
				soon++
			}
		}
		out["expiringSoon"] = soon
	}
	return out
}
