package handlers

import (
	"net/http"
	"regexp"
	"time"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Yêu cầu xác minh: nội dung yêu cầu nằm ở phần # của liên kết nên máy chủ không thấy; ở đây chỉ có hộp trả lời mù.
// Tạo cần đăng nhập; nộp và đọc KHÔNG đăng nhập (người học không lộ danh tính, bên xác minh chứng minh bằng bí mật đọc).

const (
	vpRequestsPath  = "/api/vp-requests"
	minVPRequestTTL = 60
	maxVPRequestTTL = 3600
)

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
	expiresAt, err := a.Store.CreateVPRequest(r.Context(), id, readHash, time.Duration(body.TTLSeconds)*time.Second)
	if err != nil {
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
	if err := a.Store.AnswerVPRequest(r.Context(), id, body.Blob); err != nil {
		return err
	}
	httpx.OK(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

// ReadVPRequest: POST /api/vp-requests/{id}/read {readSecret} → 200 {blob} (null = chưa có trả lời); đọc xong hàng bị xoá.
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
	if expired {
		return httpx.Gone("Yêu cầu đã hết hạn")
	}
	blob, err := a.Store.TakeVPAnswer(r.Context(), id, want)
	if err != nil {
		return err
	}
	var out any
	if blob != nil {
		out = blob
	}
	httpx.OK(w, http.StatusOK, map[string]any{"blob": out})
	return nil
}
