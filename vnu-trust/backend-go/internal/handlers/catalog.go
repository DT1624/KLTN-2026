package handlers

import (
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

const (
	maxMajors       = 200
	minMajorNameLen = 2
	maxMajorNameLen = 200
)

var reMajorCode = regexp.MustCompile(`^[0-9]{7}$`)

// IssuerMajorsList: danh mục ngành công khai của một đơn vị cấp, phân trang.
func (a *API) IssuerMajorsList(w http.ResponseWriter, r *http.Request) error {
	addr, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	limit, offset, err := pageParams(r)
	if err != nil {
		return err
	}
	items, total, err := a.Store.IssuerMajors(r.Context(), addr, limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{"items": items, "total": total})
	return nil
}

// PutIssuerMajors thay toàn bộ danh mục của người gọi. Thứ tự kiểm: hình dạng → từng mục → trùng mã.
func (a *API) PutIssuerMajors(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Majors *[]services.Major `json:"majors"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if body.Majors == nil {
		return httpx.BadRequest("majors: bắt buộc, là một mảng")
	}
	majors := *body.Majors
	if len(majors) > maxMajors {
		return httpx.BadRequest("majors: tối đa %d mục", maxMajors)
	}
	clean := make([]services.Major, len(majors))
	for i, m := range majors {
		if !reMajorCode.MatchString(m.Code) {
			return httpx.BadRequest("majors[%d].code: phải đúng 7 chữ số", i)
		}
		name := strings.TrimSpace(m.Name)
		if n := utf8.RuneCountInString(name); n < minMajorNameLen || n > maxMajorNameLen {
			return httpx.BadRequest("majors[%d].name: dài %d..%d ký tự", i, minMajorNameLen, maxMajorNameLen)
		}
		clean[i] = services.Major{Code: m.Code, Name: name}
	}
	seen := make(map[string]struct{}, len(clean))
	for i, m := range clean {
		if _, dup := seen[m.Code]; dup {
			return httpx.BadRequest("majors[%d].code: mã ngành bị trùng", i)
		}
		seen[m.Code] = struct{}{}
	}

	ctx := r.Context()
	actor := middleware.ClaimsFrom(ctx).Address
	if err := a.Store.ReplaceIssuerMajors(ctx, actor, clean); err != nil {
		return err
	}
	a.Store.Audit(ctx, actor, services.AuditIssuerMajorsUpdate, &actor, map[string]any{"count": len(clean)})
	httpx.OK(w, http.StatusOK, map[string]any{"count": len(clean)})
	return nil
}

// Classifications: danh sách xếp loại cố định, có thứ bậc.
func (a *API) Classifications(w http.ResponseWriter, _ *http.Request) error {
	httpx.OK(w, http.StatusOK, services.Classifications)
	return nil
}
