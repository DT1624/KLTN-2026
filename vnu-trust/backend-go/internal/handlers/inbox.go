package handlers

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"

	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/services"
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

// Đệm kết quả InboxMarks 5 phút: giống nhau cho mọi người gọi, nên đệm chung không lộ gì và
// tránh gom nhóm cả bảng mỗi lượt.
const inboxMarksTTL = 5 * time.Minute

var (
	inboxMarksMu    sync.Mutex
	inboxMarksCache []services.InboxMark
	inboxMarksAt    time.Time
)

// InboxMarks: GET /api/inbox/marks → {marks:[{month:"YYYY-MM", seq}]}. Không nhận tham số nào
// (cố ý không nhận gì riêng của ví để giữ tính mù); holder bắt đầu quét với after=seq của tháng.
func (a *API) InboxMarks(w http.ResponseWriter, r *http.Request) error {
	for k := range r.URL.Query() {
		return httpx.BadRequest("Tham số không được nhận: %s", k)
	}
	inboxMarksMu.Lock()
	defer inboxMarksMu.Unlock()
	if inboxMarksCache == nil || time.Since(inboxMarksAt) > inboxMarksTTL {
		marks, err := a.Store.InboxMarks(r.Context())
		if err != nil {
			return err
		}
		inboxMarksCache, inboxMarksAt = marks, time.Now()
	}
	httpx.OK(w, http.StatusOK, map[string]any{"marks": inboxMarksCache})
	return nil
}

// maxInboxBatch: số phần tử tối đa của open-batch / ack-batch.
const maxInboxBatch = 50

// ackSecretMatches: SHA3-256(32 byte thô của secret) == want (so hằng thời gian). secret đã qua AckHex.
func ackSecretMatches(secret, want string) bool {
	raw, _ := hex.DecodeString(secret[2:])
	sum := sha3.Sum256(raw)
	got := "0x" + hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

type inboxOpenItem struct {
	Tag       string `json:"tag"`
	AckSecret string `json:"ackSecret"`
}

type inboxAckItem struct {
	Tag       string `json:"tag"`
	AckSecret string `json:"ackSecret"`
	Keep      *bool  `json:"keep"`
}

// checkBatchItem kiểm định dạng một phần tử (tag → ackSecret → keep nếu needKeep), giống thứ tự
// của ack đơn. idx chỉ dùng để nêu vị trí trong thông điệp.
func checkBatchItem(idx int, tag, secret string, keep *bool, needKeep bool) error {
	if _, err := httpx.InboxTag(tag, "items["+strconv.Itoa(idx)+"].tag"); err != nil {
		return err
	}
	if _, err := httpx.AckHex(secret, "items["+strconv.Itoa(idx)+"].ackSecret"); err != nil {
		return err
	}
	if needKeep && keep == nil {
		return httpx.BadRequest("items[%d].keep: bắt buộc, phải là true hoặc false", idx)
	}
	return nil
}

// checkBatchCount: số phần tử phải trong 1..50.
func checkBatchCount(n int) error {
	if n < 1 || n > maxInboxBatch {
		return httpx.BadRequest("items: phải có từ 1 đến %d phần tử", maxInboxBatch)
	}
	return nil
}

func checkBatchDup(tags []string) error {
	seen := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		if _, dup := seen[t]; dup {
			return httpx.BadRequest("items: có tag trùng lặp trong cùng yêu cầu")
		}
		seen[t] = struct{}{}
	}
	return nil
}

// InboxOpenBatch: POST /api/inbox/open-batch {items:[{tag, ackSecret}]} (1..50, không đăng nhập).
// Thứ tự: thân strict → số phần tử → định dạng từng phần tử → tag trùng (đều 400 cho CẢ yêu cầu);
// rồi từng phần tử độc lập: not_found | forbidden (SHA3-256(ackSecret) != ack_hash) | ok (+envelope, meta).
// Luôn 200. Không đổi trạng thái.
func (a *API) InboxOpenBatch(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Items []inboxOpenItem `json:"items"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if err := checkBatchCount(len(body.Items)); err != nil {
		return err
	}
	tags := make([]string, len(body.Items))
	for i, it := range body.Items {
		if err := checkBatchItem(i, it.Tag, it.AckSecret, nil, false); err != nil {
			return err
		}
		tags[i] = it.Tag
	}
	if err := checkBatchDup(tags); err != nil {
		return err
	}
	ctx := r.Context()
	out := make([]map[string]any, 0, len(body.Items))
	for _, it := range body.Items {
		entry, want, err := a.Store.InboxOpenRow(ctx, it.Tag)
		if err != nil {
			return err
		}
		switch {
		case entry == nil:
			out = append(out, map[string]any{"tag": it.Tag, "status": "not_found"})
		case !ackSecretMatches(it.AckSecret, want):
			out = append(out, map[string]any{"tag": it.Tag, "status": "forbidden"})
		default:
			out = append(out, map[string]any{"tag": it.Tag, "status": "ok", "envelope": entry.Envelope, "meta": entry.Meta})
		}
	}
	httpx.OK(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// InboxAckBatch: POST /api/inbox/ack-batch {items:[{tag, ackSecret, keep}]} (1..50, không đăng nhập).
// Cùng thứ tự kiểm như open-batch (keep bắt buộc như ack đơn). Từng phần tử = ack đơn:
// {tag, status: ok (+deliveredAt, purgeAfter) | not_found | forbidden}. Luôn 200.
func (a *API) InboxAckBatch(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Items []inboxAckItem `json:"items"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if err := checkBatchCount(len(body.Items)); err != nil {
		return err
	}
	tags := make([]string, len(body.Items))
	for i, it := range body.Items {
		if err := checkBatchItem(i, it.Tag, it.AckSecret, it.Keep, true); err != nil {
			return err
		}
		tags[i] = it.Tag
	}
	if err := checkBatchDup(tags); err != nil {
		return err
	}
	ctx := r.Context()
	out := make([]map[string]any, 0, len(body.Items))
	for _, it := range body.Items {
		want, err := a.Store.InboxAckHash(ctx, it.Tag)
		if err != nil {
			if notFoundErr(err) {
				out = append(out, map[string]any{"tag": it.Tag, "status": "not_found"})
				continue
			}
			return err
		}
		if !ackSecretMatches(it.AckSecret, want) {
			out = append(out, map[string]any{"tag": it.Tag, "status": "forbidden"})
			continue
		}
		deliveredAt, purgeAfter, err := a.Store.InboxAck(ctx, it.Tag, *it.Keep, a.Cfg.InboxRetentionDays)
		if err != nil {
			if notFoundErr(err) { // phong bì bị dọn giữa hai câu lệnh
				out = append(out, map[string]any{"tag": it.Tag, "status": "not_found"})
				continue
			}
			return err
		}
		out = append(out, map[string]any{"tag": it.Tag, "status": "ok", "deliveredAt": deliveredAt, "purgeAfter": purgeAfter})
	}
	httpx.OK(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

func notFoundErr(err error) bool {
	var he *httpx.Error
	return errors.As(err, &he) && he.Status == http.StatusNotFound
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
	if !ackSecretMatches(secret, want) {
		return httpx.Forbidden("Bí mật xác nhận không đúng")
	}
	deliveredAt, purgeAfter, err := a.Store.InboxAck(ctx, tag, *body.Keep, a.Cfg.InboxRetentionDays)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{"deliveredAt": deliveredAt, "purgeAfter": purgeAfter})
	return nil
}
