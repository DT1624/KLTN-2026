package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/merkle"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Danh sách trạng thái công khai kiểu W3C Bitstring Status List (gói v2) và tiện ích chọn chỉ
// số cho lô cấp mới. Phải giống hệt backend TypeScript (backend/src/services/status.service.ts).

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
	if len(k.entries) > 10000 { // chặn phình bộ nhớ, đơn giản và đủ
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
// key = "<issuer>|<revocation|suspension>". Khớp load() của status.service.ts.
func (a *API) loadStatusData(ctx context.Context, key string) (map[string]any, error) {
	parts := strings.Split(key, "|")
	addr, purposeName := parts[0], parts[1]
	bits := a.Chain.GetStatusList(ctx, addr, chainPurpose(purposeName))
	meta := a.Chain.GetListMeta(ctx, addr)
	ent, _ := a.Store.EntityByAddress(ctx, addr)
	if bits == nil {
		return nil, httpx.Upstream("Không đọc được danh sách trạng thái trên chuỗi")
	}
	issuer := a.Cfg.DIDMethod + ":" + addr
	if ent != nil {
		issuer = ent.DID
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

	var version int64
	var updatedAt any
	if meta != nil {
		version = meta.Version
		if meta.UpdatedAt > 0 {
			updatedAt = isoMillis(time.Unix(meta.UpdatedAt, 0))
		}
	}
	return map[string]any{
		"encodedList": "u" + base64.RawURLEncoding.EncodeToString(buf.Bytes()),
		"issuerDid":   issuer,
		"version":     version,
		"updatedAt":   updatedAt,
		// Bản ký khớp ĐÚNG dải bit vừa đọc, đệm cùng một mục: bản ký không bao giờ cũ hơn bản không ký.
		"signed": a.servableSignedStatus(ctx, ent, purposeName, bits),
	}, nil
}

// statusCache là đệm 5 giây của GET /status, dựng ở lần dùng đầu.
func (a *API) statusCache() *keyedCache {
	a.statusOnce.Do(func() {
		a.statusDocs = newKeyedCache(5*time.Second, a.loadStatusData)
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

// reCount: count chỉ nhận chuỗi chữ số thập phân (`0x10`, `1e2`, `1.5`, `-1`, rỗng → 400);
// "001" là 1 hợp lệ. Giống zFreeQuery bên TypeScript (không coerce).
var reCount = regexp.MustCompile(`^[0-9]+$`)

// IssuerStatusFree: chọn count chỉ số trạng thái NGẪU NHIÊN chưa dùng cho lô cấp mới (không
// cấp tuần tự, để chỉ số không lộ thứ tự cấp). Tập đã dùng = mọi status_index của issuer trong
// CSDL; khi online thêm mọi bit bật của bitstring "đã dùng" (get_status_list(issuer, 2)) trên
// chuỗi, và used = max(đếm CSDL, số bit bật). Không đọc được chuỗi → 502 (không chọn mù).
// Offline: chỉ CSDL. Chỉ là GỢI Ý: chuỗi mới là nơi chặn trùng. Trả mảng tăng dần. count: số
// nguyên thập phân 1..256, mặc định 1; tham số query lạ → 400. Không đủ chỗ → 409; hết vòng thử
// (count*64) → 409. Giống freeStatusIndices bên TypeScript.
func (a *API) IssuerStatusFree(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	for k := range q {
		if k != "count" {
			return httpx.BadRequest("Tham số không hợp lệ: %s", k)
		}
	}
	count := 1
	if vals, ok := q["count"]; ok {
		n, err := strconv.Atoi(vals[0])
		if len(vals) != 1 || !reCount.MatchString(vals[0]) || err != nil || n < 1 || n > chain.MaxBatchItems {
			return httpx.BadRequest("count: phải là số nguyên thập phân trong khoảng 1..%d", chain.MaxBatchItems)
		}
		count = n
	}

	ctx := r.Context()
	addr := middleware.ClaimsFrom(ctx).Address
	rows, err := a.Store.StatusIndexesOf(ctx, addr)
	if err != nil {
		return err
	}
	taken := make(map[int]bool, len(rows))
	for _, i := range rows {
		taken[i] = true
	}
	used := len(taken)
	if !a.Chain.Offline() {
		bits := a.Chain.GetStatusList(ctx, addr, chain.PurposeUsed)
		if bits == nil {
			return httpx.Upstream("Không đọc được danh sách chỉ số đã dùng trên chuỗi")
		}
		setBits := 0
		for i := 0; i < chain.StatusListSize; i++ {
			if merkle.BitAt(bits, i) {
				taken[i] = true
				setBits++
			}
		}
		if setBits > used {
			used = setBits
		}
	}
	if chain.StatusListSize-used < count {
		return httpx.Conflict("Danh sách trạng thái đã đầy")
	}

	limit := big.NewInt(chain.StatusListSize)
	picked := make(map[int]bool, count)
	for tries := 0; len(picked) < count && tries < count*64; tries++ {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return err
		}
		if i := int(n.Int64()); !taken[i] {
			picked[i] = true
		}
	}
	if len(picked) < count {
		return httpx.Conflict("Không chọn đủ chỉ số trống, hãy thử lại")
	}
	indices := make([]int, 0, len(picked))
	for i := range picked {
		indices = append(indices, i)
	}
	sort.Ints(indices)
	httpx.OK(w, http.StatusOK, map[string]any{
		"indices":  indices,
		"capacity": chain.StatusListSize,
		"used":     used,
		"source":   a.chainSource(),
	})
	return nil
}
