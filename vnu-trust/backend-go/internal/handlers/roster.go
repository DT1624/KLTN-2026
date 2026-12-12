package handlers

import (
	"context"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Danh sách vai trò / DID đọc từ chuỗi cho trang quản trị (vòng 140). Xem chain/roster.go.

// Tuổi tối đa của bản đệm: trang quản trị cần gần như tươi (thao tác ghi còn xoá đệm ngay,
// xem invalidateRostersOnWrite); số liệu công khai trên trang chủ chấp nhận chậm hơn để một
// lượt xem trang chủ không kéo theo vài chục lời gọi fullnode.
const (
	rosterAdminMaxAge = 5 * time.Second
	rosterStatsMaxAge = 60 * time.Second
)

// snapshotCache giữ một ảnh chụp và thời điểm tính. Giữ khoá trong lúc tính để các yêu cầu song song gộp chung
// MỘT lần đọc chuỗi (như ttlCache): trang chủ, tổng quan và danh sách dùng chung ảnh chụp, không mỗi nơi tự đọc.
type snapshotCache struct {
	mu  sync.Mutex
	at  time.Time
	val *chain.RosterSnapshot
}

func (c *snapshotCache) get(ctx context.Context, cc *chain.Client, maxAge time.Duration) (*chain.RosterSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.val != nil && time.Since(c.at) <= maxAge {
		return c.val, nil
	}
	v, err := cc.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	c.val, c.at = v, time.Now()
	return v, nil
}

func (c *snapshotCache) invalidate() {
	c.mu.Lock()
	c.val = nil
	c.mu.Unlock()
}

func (a *API) rosters() *snapshotCache {
	a.rosterOnce.Do(func() { a.roster = &snapshotCache{} })
	return a.roster
}

func (a *API) snapshot(ctx context.Context, maxAge time.Duration) (*chain.RosterSnapshot, error) {
	return a.rosters().get(ctx, a.Chain, maxAge)
}

// InvalidateRostersOnWrite bọc toàn bộ API: mọi yêu cầu GHI thành công (không phải GET/HEAD/
// OPTIONS, mã < 400) đều có thể đổi quyền hoặc DID trên chuỗi (cấp/thu hồi/tạm ngưng vai trò,
// đăng ký/khoá DID…), nên xoá bản đệm danh sách để lần xem kế tiếp đọc lại chuỗi. Không xoá
// thì người vừa bấm "thu hồi" vẫn thấy trạng thái cũ thêm vài giây. Trừ hộp trả lời yêu cầu xác minh: không đổi
// gì trên chuỗi, mà bên xác minh thăm dò mỗi vài giây sẽ khiến bản đệm mất tác dụng (429 ở nút công khai).
func (a *API) InvalidateRostersOnWrite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions ||
			strings.HasPrefix(r.URL.Path, vpRequestsPath) {
			next.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status < 400 {
			a.rosters().invalidate()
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
		if c := middleware.ClaimsFrom(r.Context()); c == nil || c.Role != "root" {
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
			"reason": e.Reason, "version": e.Version, "label": l.Label, "did": l.DID, "registered": reg,
		})
	}
	httpx.OK(w, http.StatusOK, map[string]any{"items": items, "total": picked.total, "counts": counts})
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
