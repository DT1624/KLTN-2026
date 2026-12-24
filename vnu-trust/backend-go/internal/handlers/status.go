package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Danh sách trạng thái công khai kiểu W3C Bitstring Status List (gói v3) và chỉ số tự do kế tiếp
// cho lô cấp mới (GET /issuer/status-list/next).

// forEachLimit chạy fn(0..n-1) với tối đa limit lượt song song.
func forEachLimit(n, limit int, fn func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

// keyedCache là đệm sống ngắn THEO KHOÁ — cùng hành vi gộp lượt gọi song song như ttlCache,
// nhưng mỗi khoá một giá trị. Chỉ dùng cho câu hỏi chấp nhận được độ trễ vài giây; KHÔNG dùng
// cho phép kiểm trạng thái chống phát lại (quyết định #19). Khớp ttlKeyed bên TypeScript.
type keyedCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]*keyedEntry
	compute func(ctx context.Context, key string) (map[string]any, error)
	// max: trần số mục, 0 = 10000.
	max int
}

type keyedEntry struct {
	mu    sync.Mutex
	value map[string]any
	at    time.Time
	valid bool
}

func newKeyedCache(ttl time.Duration, compute func(ctx context.Context, key string) (map[string]any, error)) *keyedCache {
	return &keyedCache{ttl: ttl, entries: map[string]*keyedEntry{}, compute: compute}
}

func (k *keyedCache) Get(ctx context.Context, key string) (map[string]any, error) {
	k.mu.Lock()
	limit := k.max
	if limit <= 0 {
		limit = 10000
	}
	if len(k.entries) >= limit && k.entries[key] == nil { // chặn phình bộ nhớ, đơn giản và đủ
		k.entries = map[string]*keyedEntry{}
	}
	e := k.entries[key]
	if e == nil {
		e = &keyedEntry{}
		k.entries[key] = e
	}
	k.mu.Unlock()

	// Giữ khoá của riêng mục này suốt lúc tính để các lượt song song gộp chung một lần tính.
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.valid && time.Since(e.at) < k.ttl {
		return e.value, nil
	}
	v, err := k.compute(ctx, key)
	if err != nil {
		return nil, err
	}
	e.value, e.at, e.valid = v, time.Now(), true
	return v, nil
}

// previous trả giá trị đã tính LẦN TRƯỚC của khoá (kể cả đã hết hạn hay bị Invalidate), nil nếu chưa có.
// Chỉ gọi bên trong compute của chính khoá đó: lúc ấy Get đang giữ khoá của mục nên không ai khác ghi.
func (k *keyedCache) previous(key string) map[string]any {
	k.mu.Lock()
	e := k.entries[key]
	k.mu.Unlock()
	if e == nil {
		return nil
	}
	return e.value
}

// stillValid: giá trị previous chưa bị Invalidate. Cũng chỉ gọi bên trong compute của chính khoá đó.
func (k *keyedCache) stillValid(key string) bool {
	k.mu.Lock()
	e := k.entries[key]
	k.mu.Unlock()
	return e != nil && e.valid
}

// Invalidate bỏ giá trị đệm của một khoá; lượt tính đang chạy được chờ xong rồi mới bỏ.
func (k *keyedCache) Invalidate(key string) {
	k.mu.Lock()
	e := k.entries[key]
	k.mu.Unlock()
	if e == nil {
		return
	}
	e.mu.Lock()
	e.valid = false
	e.mu.Unlock()
}

// isoMillis là định dạng của Date.prototype.toISOString.
func isoMillis(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// loadStatusData là phần ĐẮT của danh sách trạng thái (đọc chuỗi, nén gzip): chỉ phụ thuộc
// (issuer, mục đích), KHÔNG phụ thuộc nguồn gốc URL (L-2) — id/validFrom dựng theo từng yêu cầu
// ở StatusList. encodedList = "u" + base64url(gzip(bitstring 16384 byte)), không padding.
// key = "<issuer>|<revocation|suspension>".
//
// Đệm theo get_list_meta.version: dải bit chỉ đổi khi version của danh sách đổi (mỗi giao dịch đổi trạng
// thái tăng version), nên hết hạn đệm 5 s mà version vẫn như lần trước thì dùng lại dải bit và bản đã nén
// (khỏi đọc 16 KB + nén lại). get_list_meta đọc TRƯỚC dải bit: version lưu không bao giờ mới hơn dải bit
// nên không thể dùng lại bản cũ cho dải bit mới. Offline không dùng (version là xấp xỉ).
func (a *API) loadStatusData(ctx context.Context, key string) (map[string]any, error) {
	parts := strings.Split(key, "|")
	addr, purposeName := parts[0], parts[1]
	meta := a.Chain.GetListMeta(ctx, addr)
	// Fullnode lỗi: dùng lại bản đệm còn mới và chưa bị Invalidate, không dựng version 0 như số thật.
	if meta == nil && !a.Chain.Offline() {
		k := a.statusCache()
		if prev := k.previous(key); prev != nil && k.stillValid(key) {
			if at, _ := prev["readAt"].(time.Time); time.Since(at) < chain.StaleListMax {
				return prev, nil
			}
		}
		return nil, httpx.Upstream("Không đọc được danh sách trạng thái trên chuỗi, thử lại sau")
	}
	ent, _ := a.Store.EntityByAddress(ctx, addr)
	issuer := a.Cfg.DIDMethod + ":" + addr
	if ent != nil {
		issuer = ent.DID
	}

	var bits []byte
	var encoded string
	if prev := a.statusCache().previous(key); prev != nil && meta != nil && meta.Version > 0 && !a.Chain.Offline() {
		if v, _ := prev["version"].(int64); v == meta.Version {
			bits, _ = prev["bits"].([]byte)
			encoded, _ = prev["encodedList"].(string)
		}
	}
	if bits == nil || encoded == "" {
		bits = a.Chain.GetStatusList(ctx, addr, chainPurpose(purposeName))
		if bits == nil {
			return nil, httpx.Upstream("Không đọc được danh sách trạng thái trên chuỗi")
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Header.OS = 3 // unix, như zlib của Node
		if _, err := zw.Write(bits); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		encoded = "u" + base64.RawURLEncoding.EncodeToString(buf.Bytes())
	}

	var version int64
	var updatedAt any
	if meta != nil {
		version = meta.Version
		if meta.UpdatedAt > 0 {
			updatedAt = isoMillis(time.Unix(meta.UpdatedAt, 0))
		}
	}
	return map[string]any{
		"encodedList": encoded,
		"bits":        bits, // giữ để dùng lại khi version không đổi (xem đầu hàm)
		"issuerDid":   issuer,
		"version":     version,
		"updatedAt":   updatedAt,
		"readAt":      time.Now(), // lúc chuỗi xác nhận lần cuối, để giới hạn việc dùng đỡ khi lỗi
		// Bản ký khớp ĐÚNG dải bit vừa đọc, đệm cùng một mục: bản ký không bao giờ cũ hơn bản không ký.
		"signed": a.servableSignedStatus(ctx, ent, purposeName, bits),
	}, nil
}

// statusCache là đệm 5 giây của GET /status, dựng ở lần dùng đầu.
func (a *API) statusCache() *keyedCache {
	a.statusOnce.Do(func() {
		a.statusDocs = newKeyedCache(5*time.Second, a.loadStatusData)
		if a.Cfg != nil { // mỗi mục giữ cả dải bit 16 KB
			a.statusDocs.max = a.Cfg.Limits.StatusCacheMaxEntries
		}
	})
	return a.statusDocs
}

// statusDocument dựng BitstringStatusListCredential KHÔNG ký (chuỗi là nguồn sự thật, chữ ký
// của máy chủ không thêm gì) từ phần đã đệm d và nguồn gốc URL của yêu cầu hiện tại. source nói
// rõ bitstring đọc từ chuỗi hay từ chỉ mục CSDL (offline).
func (a *API) statusDocument(origin, addr, purposeName string, d map[string]any) map[string]any {
	url := origin + "/api/status/" + addr + "/" + purposeName
	subject := map[string]any{
		"id":            url + "#list",
		"type":          "BitstringStatusList",
		"statusPurpose": purposeName,
		"encodedList":   d["encodedList"],
	}
	anchor := map[string]any{
		"contract":  a.Cfg.ContractAddress,
		"version":   d["version"],
		"updatedAt": d["updatedAt"],
		"source":    a.chainSource(),
	}
	return map[string]any{
		"@context":          []string{"https://www.w3.org/ns/credentials/v2"},
		"id":                url,
		"type":              []string{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer":            d["issuerDid"],
		"validFrom":         isoMillis(time.Now()),
		"credentialSubject": subject,
		"vnu:chainAnchor":   anchor,
	}
}

// requestOrigin là "<scheme>://<host>" như `${req.protocol}://${req.get("host")}` của Express
// (có tin X-Forwarded-Proto khi cấu hình tin proxy).
func (a *API) requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if a.Cfg.TrustProxyHops > 0 {
		if p := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); p != "" {
			scheme = p
		}
	}
	return scheme + "://" + r.Host
}

// StatusList: công khai, danh sách trạng thái của một issuer kiểu W3C Bitstring Status List —
// URL mà credentialStatus.statusListCredential của VC trỏ tới. purpose = revocation |
// suspension (khác → 400). Trả THẲNG tài liệu BitstringStatusListCredential, KHÔNG bọc trong
// phong bì {success,data}, để bên xác minh bất kỳ đọc được theo chuẩn: bản do đơn vị cấp ký nếu
// còn hạn và khớp dải bit trên chuỗi (status_signed.go), không thì bản không ký.
func (a *API) StatusList(w http.ResponseWriter, r *http.Request) error {
	issuer, err := httpx.Address(r.PathValue("issuer"), "issuer")
	if err != nil {
		return err
	}
	purpose := r.PathValue("purpose")
	if purpose != "revocation" && purpose != "suspension" {
		return httpx.BadRequest("purpose phải là \"revocation\" hoặc \"suspension\"")
	}
	// Đệm theo (issuer, mục đích) — KHÔNG theo origin; id/validFrom dựng theo từng yêu cầu.
	d, err := a.statusCache().Get(r.Context(), issuer+"|"+purpose)
	if err != nil {
		return err
	}
	var doc any = a.statusDocument(a.requestOrigin(r), issuer, purpose, d)
	// Mục đệm sống tới 5 giây nên hạn kiểm lại ở từng yêu cầu.
	if s, _ := d["signed"].(*signedStatus); s != nil && time.Now().Before(s.validUntil) {
		doc = s.doc
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	return json.NewEncoder(w).Encode(doc)
}

// IssuerStatusNext: GET /issuer/status-list/next — chỉ số tự do kế tiếp của đơn vị đang đăng nhập (online
// status_list::next_index; offline max(start + count) của các lô đã đăng ký). Gói v3 cấp chỉ số tuần tự theo
// dải liên tục nên đơn vị cấp đọc giá trị này TRƯỚC khi dựng văn bằng (chỉ số nằm trong nội dung được băm)
// và neo lô với start = nextIndex; tranh chấp (lô khác neo trước) thì chuỗi từ chối, đọc lại và dựng lại.
// Không đọc được chuỗi → 502 (không đoán). Tham số query lạ → 400. Trả {nextIndex}.
func (a *API) IssuerStatusNext(w http.ResponseWriter, r *http.Request) error {
	for k := range r.URL.Query() {
		return httpx.BadRequest("Tham số không được nhận: %s", k)
	}
	ctx := r.Context()
	next, err := a.Chain.GetNextIndex(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{"nextIndex": next})
	return nil
}
