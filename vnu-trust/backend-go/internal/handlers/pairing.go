package handlers

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Ghép mã sinh viên với ví: liên kết của từng sinh viên nằm ở phần # nên máy chủ không thấy mã sinh viên; ở đây chỉ có hộp
// trả lời mù theo đợt. Mở đợt cần đơn vị cấp thật; nộp không đăng nhập; đọc và đóng hộp chứng minh bằng bí mật đọc của đợt.

const (
	pairingsPath   = "/api/pairings"
	maxPairBoxes   = 1024 // bằng số văn bằng tối đa của một lô
	maxPairDays    = 30
	pairPageSize   = 128
	maxPairCT      = 2048 // trả lời chỉ gồm mã, DID và chữ ký: khoảng 700 byte
	maxOpenPairing = 20   // số đợt còn hạn của một tài khoản
)

// pairOpenCount đếm đợt đang mở theo tài khoản, CHỈ trong bộ nhớ: bảng pair_boxes cố ý không ghi ai tạo.
type pairOpenCount struct {
	mu   sync.Mutex
	open map[string][]time.Time // địa chỉ → hạn của từng đợt
}

// reserve giữ chỗ cho một đợt hết hạn lúc `until`; đã đủ trần thì trả false.
func (c *pairOpenCount) reserve(address string, now, until time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	live := make([]time.Time, 0, len(c.open[address])+1)
	for _, t := range c.open[address] {
		if t.After(now) {
			live = append(live, t)
		}
	}
	ok := len(live) < maxOpenPairing
	if ok {
		live = append(live, until)
	}
	if c.open == nil {
		c.open = map[string][]time.Time{}
	}
	c.open[address] = live
	return ok
}

// release trả một chỗ khi đợt không mở được.
func (c *pairOpenCount) release(address string, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, t := range c.open[address] {
		if t.Equal(until) {
			c.open[address] = append(c.open[address][:i:i], c.open[address][i+1:]...)
			return
		}
	}
}

func pairBoxIDs(ids []string, max int) error {
	if len(ids) < 1 || len(ids) > max {
		return httpx.BadRequest("ids: phải có 1..%d mã hộp", max)
	}
	seen := make(map[string]struct{}, len(ids))
	for i, id := range ids {
		if !reVPRequestID.MatchString(id) {
			return httpx.BadRequest("ids[%d]: phải đúng 22 ký tự base64url", i)
		}
		if _, dup := seen[id]; dup {
			return httpx.BadRequest("ids[%d]: mã hộp bị trùng", i)
		}
		seen[id] = struct{}{}
	}
	return nil
}

// CreatePairing: POST /api/issuer/pairings {id, readHash, days, ids} → 201 {id, count, expiresAt}.
func (a *API) CreatePairing(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		ID       string   `json:"id"`
		ReadHash string   `json:"readHash"`
		Days     int      `json:"days"`
		IDs      []string `json:"ids"`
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
	if body.Days < 1 || body.Days > maxPairDays {
		return httpx.BadRequest("days: thời hạn phải trong khoảng 1..%d ngày", maxPairDays)
	}
	if err := pairBoxIDs(body.IDs, maxPairBoxes); err != nil {
		return err
	}
	ttl, now := time.Duration(body.Days)*24*time.Hour, time.Now()
	actor, until := middleware.ClaimsFrom(r.Context()).Address, now.Add(ttl)
	if !a.pairOpen.reserve(actor, now, until) {
		return &httpx.Error{Status: http.StatusTooManyRequests, Code: "TOO_MANY", RetryAfter: 60,
			Message: fmt.Sprintf("Bạn đang mở quá nhiều đợt ghép (tối đa %d), hãy chờ đợt cũ hết hạn", maxOpenPairing)}
	}
	expiresAt, err := a.Store.CreatePairBatch(r.Context(), id, readHash, body.IDs, ttl)
	if err != nil {
		a.pairOpen.release(actor, until)
		return err
	}
	httpx.OK(w, http.StatusCreated, map[string]any{"id": id, "count": len(body.IDs), "expiresAt": expiresAt})
	return nil
}

// AnswerPairing: POST /api/pairings/{id}/answer {blob} → 201. {id} là mã HỘP. Một lần duy nhất (đã dùng → 409, hết hạn → 410).
func (a *API) AnswerPairing(w http.ResponseWriter, r *http.Request) error {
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
	if n, _ := b64len(body.Blob["ct"], "ct"); n > maxPairCT {
		return httpx.BadRequest("Phong bì không hợp lệ: kích thước bản mã ngoài khoảng cho phép")
	}
	if err := a.Store.AnswerPairBox(r.Context(), id, body.Blob); err != nil {
		return err
	}
	httpx.OK(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

// pairBatch kiểm mã đợt và bí mật đọc. Bí mật nằm trong thân (không ở URL) để không vào nhật ký truy cập.
func (a *API) pairBatch(r *http.Request, readSecret string) (string, error) {
	id, err := vpRequestID(r.PathValue("id"))
	if err != nil {
		return "", err
	}
	secret, err := httpx.AckHex(readSecret, "readSecret")
	if err != nil {
		return "", err
	}
	want, err := a.Store.PairBatchReadHash(r.Context(), id)
	if err != nil {
		return "", err
	}
	if !ackSecretMatches(secret, want) {
		return "", httpx.Forbidden("Bí mật đọc không đúng")
	}
	return id, nil
}

// ReadPairing: POST /api/pairings/{id}/read {readSecret, after} → 200 {items: [{id, blob}], next}. {id} là mã ĐỢT; mỗi trang tối
// đa 128 hộp đã có trả lời; `next` = "" khi hết. Đọc không xoá.
func (a *API) ReadPairing(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		ReadSecret string `json:"readSecret"`
		After      string `json:"after"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if body.After != "" && !reVPRequestID.MatchString(body.After) {
		return httpx.BadRequest("after: phải đúng 22 ký tự base64url")
	}
	id, err := a.pairBatch(r, body.ReadSecret)
	if err != nil {
		return err
	}
	items, err := a.Store.PairAnswers(r.Context(), id, body.After, pairPageSize)
	if err != nil {
		return err
	}
	next := ""
	if len(items) == pairPageSize {
		next = items[len(items)-1].ID
	}
	httpx.OK(w, http.StatusOK, map[string]any{"items": items, "next": next})
	return nil
}

// ClosePairing: POST /api/pairings/{id}/close {readSecret, ids} → 200 {closed}. Xoá hộp đã lưu trả lời hoặc huỷ liên kết.
func (a *API) ClosePairing(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		ReadSecret string   `json:"readSecret"`
		IDs        []string `json:"ids"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if err := pairBoxIDs(body.IDs, maxPairBoxes); err != nil {
		return err
	}
	id, err := a.pairBatch(r, body.ReadSecret)
	if err != nil {
		return err
	}
	n, err := a.Store.ClosePairBoxes(r.Context(), id, body.IDs)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{"closed": n})
	return nil
}
