package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Yêu cầu xác minh: nội dung yêu cầu nằm ở phần # của liên kết nên máy chủ không thấy; ở đây chỉ có hộp trả lời mù.
// Tạo cần đăng nhập; nộp và đọc KHÔNG đăng nhập (người học không lộ danh tính, bên xác minh chứng minh bằng bí mật đọc).

const (
	vpRequestsPath  = "/api/vp-requests"
	minVPRequestTTL = 60
	maxVPRequestTTL = 3600
	// maxOpenVPRequests: số yêu cầu còn hạn của một tài khoản. Mỗi hộp nhận được tới 256 KiB nên phải có trần.
	maxOpenVPRequests = 50
)

// vpOpenCount đếm hộp đang mở theo tài khoản, CHỈ trong bộ nhớ: bảng vp_requests cố ý không ghi ai tạo. Một hộp thôi chiếm chỗ
// khi trả lời được đọc hoặc khi hết hạn; khởi động lại thì đếm lại từ đầu.
type vpOpenCount struct {
	mu   sync.Mutex
	open map[string]vpOpenBox // theo mã yêu cầu
}

type vpOpenBox struct {
	address string
	until   time.Time
}

// reserve ghi thêm hộp `id` hết hạn lúc `until`; tài khoản đã đủ trần thì trả false. Dọn luôn hộp quá hạn của mọi tài khoản.
func (c *vpOpenCount) reserve(address, id string, now, until time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for k, b := range c.open {
		if !b.until.After(now) {
			delete(c.open, k)
		} else if b.address == address {
			n++
		}
	}
	if n >= maxOpenVPRequests {
		return false
	}
	if c.open == nil {
		c.open = map[string]vpOpenBox{}
	}
	if _, dup := c.open[id]; !dup { // mã trùng: Store sẽ trả 409, không được chiếm chỗ của người tạo trước
		c.open[id] = vpOpenBox{address, until}
	}
	return true
}

// release trả chỗ khi hộp đã được đọc hoặc không mở được (không có hàng trên CSDL).
func (c *vpOpenCount) release(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.open, id)
}

// reVPRequestID: 16 byte ngẫu nhiên, base64url không đệm.
var reVPRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

func vpRequestID(v string) (string, error) {
	if !reVPRequestID.MatchString(v) {
		return "", httpx.BadRequest("id: phải đúng 22 ký tự base64url")
	}
	return v, nil
}

// assertVPAnswer: trả lời đã mã hoá = phong bì chia sẻ {v, alg, iv, ct} (cùng giới hạn kích thước) thêm khoá tạm epk.
func assertVPAnswer(raw any) error {
	m, err := exactKeys(raw, []string{"v", "alg", "epk", "iv", "ct"}, "trả lời")
	if err != nil {
		return err
	}
	if n, err := b64len(m["epk"], "epk"); err != nil {
		return err
	} else if n != 32 {
		return httpx.BadRequest("Phong bì không hợp lệ: epk phải 32 byte")
	}
	return assertShareBlob(map[string]any{"v": m["v"], "alg": m["alg"], "iv": m["iv"], "ct": m["ct"]})
}

// CreateVPRequest: POST /api/vp-requests {id, readHash, ttlSeconds} → 201 {id, expiresAt}.
func (a *API) CreateVPRequest(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		ID         string `json:"id"`
		ReadHash   string `json:"readHash"`
		TTLSeconds int    `json:"ttlSeconds"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	id, err := vpRequestID(body.ID)
	if err != nil {
		return err
	}
	readHash, err := httpx.AckHex(body.ReadHash, "readHash")
	if err != nil {
		return err
	}
	if body.TTLSeconds < minVPRequestTTL || body.TTLSeconds > maxVPRequestTTL {
		return httpx.BadRequest("ttlSeconds: thời hạn phải trong khoảng %d..%d giây", minVPRequestTTL, maxVPRequestTTL)
	}
	ttl, now := time.Duration(body.TTLSeconds)*time.Second, time.Now()
	// Trần toàn hệ thống: trần theo tài khoản không chặn được người lập nhiều tài khoản.
	if max := a.Cfg.Limits.VPRequestMaxOpenTotal; max > 0 {
		boxes, _, err := a.Store.VPRequestUsage(r.Context())
		if err != nil {
			return err
		}
		if boxes >= max {
			return httpx.Busy(60, "Hệ thống đang có quá nhiều yêu cầu xác minh đang mở, thử lại sau")
		}
	}
	if !a.vpOpen.reserve(middleware.ClaimsFrom(r.Context()).Address, id, now, now.Add(ttl)) {
		return &httpx.Error{Status: http.StatusTooManyRequests, Code: "TOO_MANY", RetryAfter: 60,
			Message: fmt.Sprintf("Bạn đang mở quá nhiều yêu cầu (tối đa %d), hãy chờ yêu cầu cũ hết hạn", maxOpenVPRequests)}
	}
	expiresAt, err := a.Store.CreateVPRequest(r.Context(), id, readHash, ttl)
	if err != nil {
		// Hộp không mở được thì trả chỗ; riêng mã trùng (409) thì chỗ đó thuộc người tạo trước.
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusConflict {
			a.vpOpen.release(id)
		}
		return err
	}
	httpx.OK(w, http.StatusCreated, map[string]any{"id": id, "expiresAt": expiresAt})
	return nil
}

// AnswerVPRequest: POST /api/vp-requests/{id}/answer {blob} → 201. Một lần duy nhất (đã có → 409, hết hạn → 410).
func (a *API) AnswerVPRequest(w http.ResponseWriter, r *http.Request) error {
	id, err := vpRequestID(r.PathValue("id"))
	if err != nil {
		return err
	}
	var body struct {
		Blob map[string]any `json:"blob"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if body.Blob == nil {
		return httpx.BadRequest("blob: bắt buộc, phải là một đối tượng")
	}
	if err := assertVPAnswer(body.Blob); err != nil {
		return err
	}
	if max := a.Cfg.Limits.VPRequestMaxTotalBytes; max > 0 {
		_, used, err := a.Store.VPRequestUsage(r.Context())
		if err != nil {
			return err
		}
		if ct, _ := body.Blob["ct"].(string); used+int64(len(ct)) > int64(max) {
			return httpx.Busy(60, "Kho trả lời đang đầy, thử lại sau")
		}
	}
	if err := a.Store.AnswerVPRequest(r.Context(), id, body.Blob); err != nil {
		return err
	}
	httpx.OK(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

// ReadVPRequest: POST /api/vp-requests/{id}/read {readSecret} → 200 {blob, inTime}; blob null = chưa có trả lời, inTime = đã nộp
// trong hạn. Đọc xong hàng bị xoá. Hết hạn thì còn lấy được trả lời đã nộp trong ân hạn của Store.TakeVPAnswer; không có gì để lấy → 410.
// Bí mật nằm trong thân (không ở URL) để không vào nhật ký truy cập.
func (a *API) ReadVPRequest(w http.ResponseWriter, r *http.Request) error {
	id, err := vpRequestID(r.PathValue("id"))
	if err != nil {
		return err
	}
	var body struct {
		ReadSecret string `json:"readSecret"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	secret, err := httpx.AckHex(body.ReadSecret, "readSecret")
	if err != nil {
		return err
	}
	want, expired, err := a.Store.VPRequestState(r.Context(), id)
	if err != nil {
		return err
	}
	if !ackSecretMatches(secret, want) {
		return httpx.Forbidden("Bí mật đọc không đúng")
	}
	blob, err := a.Store.TakeVPAnswer(r.Context(), id, want)
	if err != nil {
		return err
	}
	if blob == nil && expired {
		return httpx.Gone("Yêu cầu đã hết hạn")
	}
	var out any
	if blob != nil {
		a.vpOpen.release(id)
		out = blob
	}
	httpx.OK(w, http.StatusOK, map[string]any{"blob": out, "inTime": blob != nil})
	return nil
}
