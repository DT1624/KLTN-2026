package handlers

import (
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"regexp"
	"strconv"

	"golang.org/x/crypto/sha3"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Hộp thư mù (GĐ4, docs/DESIGN_HOLDER_CUSTODY.md phụ lục D3). Ba tuyến KHÔNG đăng nhập: máy
// chủ không biết người nhận là ai, chỉ biết thẻ hộp thư (kid mục holder) và băm bí mật ack.
// Thứ tự kiểm (rẻ trước) và mã lỗi phải giống hệt backend TypeScript.

// maxSafeInt = Number.MAX_SAFE_INTEGER của JavaScript (2^53-1), để seq và after khớp bản TS.
const maxSafeInt = 9007199254740991

var reDigits = regexp.MustCompile(`^[0-9]+$`)

// InboxScan: GET /api/inbox/scan?after=&limit= → {items:[{seq, epk, tag}], next}.
func (a *API) InboxScan(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	for k := range q {
		if k != "after" && k != "limit" {
			return httpx.BadRequest("Tham số không được nhận: %s", k)
		}
	}
	var after int64
	if q.Has("after") {
		n, err := strconv.ParseInt(q.Get("after"), 10, 64)
		if !reDigits.MatchString(q.Get("after")) || err != nil || n > maxSafeInt {
			return httpx.BadRequest("after: phải là số nguyên không âm")
		}
		after = n
	}
	limit := 200
	if q.Has("limit") {
		n, err := strconv.Atoi(q.Get("limit"))
		if !reDigits.MatchString(q.Get("limit")) || err != nil || n < 1 || n > 500 {
			return httpx.BadRequest("limit: phải là số nguyên trong khoảng 1..500")
		}
		limit = n
	}
	items, err := a.Store.InboxScan(r.Context(), after, limit)
	if err != nil {
		return err
	}
	next := after
	if len(items) > 0 {
		next = items[len(items)-1].Seq
	}
	httpx.OK(w, http.StatusOK, map[string]any{"items": items, "next": next})
	return nil
}

// InboxGet: GET /api/inbox/{tag} → {envelope, meta}. Thẻ sai định dạng 400; không có 404.
func (a *API) InboxGet(w http.ResponseWriter, r *http.Request) error {
	tag, err := httpx.InboxTag(r.PathValue("tag"), "tag")
	if err != nil {
		return err
	}
	entry, err := a.Store.InboxByTag(r.Context(), tag)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, entry)
	return nil
}

// InboxAck: POST /api/inbox/{tag}/ack {ackSecret, keep}. Thứ tự: định dạng thẻ → thân →
// tồn tại (404) → SHA3-256(32 byte thô của ackSecret) == ack_hash (sai → 403) → ghi. Gọi lại được.
func (a *API) InboxAck(w http.ResponseWriter, r *http.Request) error {
	tag, err := httpx.InboxTag(r.PathValue("tag"), "tag")
	if err != nil {
		return err
	}
	var body struct {
		AckSecret string `json:"ackSecret"`
		Keep      *bool  `json:"keep"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	secret, err := httpx.AckHex(body.AckSecret, "ackSecret")
	if err != nil {
		return err
	}
	if body.Keep == nil {
		return httpx.BadRequest("keep: bắt buộc, phải là true hoặc false")
	}
	ctx := r.Context()
	want, err := a.Store.InboxAckHash(ctx, tag)
	if err != nil {
		return err
	}
	raw, _ := hex.DecodeString(secret[2:])
	sum := sha3.Sum256(raw)
	got := "0x" + hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return httpx.Forbidden("Bí mật xác nhận không đúng")
	}
	deliveredAt, purgeAfter, err := a.Store.InboxAck(ctx, tag, *body.Keep, a.Cfg.InboxRetentionDays)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{"deliveredAt": deliveredAt, "purgeAfter": purgeAfter})
	return nil
}
