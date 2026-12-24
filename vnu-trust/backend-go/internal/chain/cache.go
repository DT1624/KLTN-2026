package chain

import (
	"sync"
	"time"
)

// cacheTTL: thời hạn đệm get_identity / get_roles theo địa chỉ. Ngắn để đăng nhập và /auth/me không
// dồn nhiều lời gọi tới fullnode công khai (bài học #34) mà quyền vẫn gần thời gian thực.
const cacheTTL = 5 * time.Second

type ttlEntry struct {
	v   any
	exp time.Time
}

// ttlCache là đệm khoá chuỗi với hạn cố định. Giá trị zero dùng được ngay;
// chỉ ghi kết quả ĐỌC THÀNH CÔNG (lỗi không bao giờ vào đệm).
type ttlCache struct {
	mu sync.Mutex
	m  map[string]ttlEntry
	// max: trần số mục, 0 = defaultCacheMax. Khoá đến từ địa chỉ người gọi đưa nên phải có trần.
	max int
}

const defaultCacheMax = 10000

func (t *ttlCache) get(k string) (any, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[k]
	if !ok || time.Now().After(e.exp) {
		delete(t.m, k)
		return nil, false
	}
	return e.v, true
}

func (t *ttlCache) put(k string, v any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]ttlEntry{}
	}
	limit := t.max
	if limit <= 0 {
		limit = defaultCacheMax
	}
	if _, ok := t.m[k]; !ok && len(t.m) >= limit {
		// Đầy: bỏ mục hết hạn trước, còn đầy thì bỏ bớt một phần mười bất kỳ.
		now := time.Now()
		for key, e := range t.m {
			if now.After(e.exp) {
				delete(t.m, key)
			}
		}
		for key := range t.m {
			if len(t.m) <= limit-max(limit/10, 1) {
				break
			}
			delete(t.m, key)
		}
	}
	t.m[k] = ttlEntry{v: v, exp: time.Now().Add(cacheTTL)}
}

func (t *ttlCache) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m = nil
}

// StaleListMax: số liệu danh sách trạng thái cũ hơn mức này thì không dùng đỡ nữa (thà báo lỗi tạm thời).
const StaleListMax = 5 * time.Minute

type lastCount struct {
	n  int
	at time.Time
}

// lastCounts nhớ giá trị đọc được gần nhất theo địa chỉ. Chỉ ghi địa chỉ có danh sách trên chuỗi nên
// không phình theo địa chỉ người gọi bịa ra.
type lastCounts struct{ m sync.Map }

func (l *lastCounts) put(k string, n int) { l.m.Store(k, lastCount{n: n, at: time.Now()}) }

func (l *lastCounts) get(k string) (int, bool) {
	v, ok := l.m.Load(k)
	if !ok {
		return 0, false
	}
	c := v.(lastCount)
	return c.n, time.Since(c.at) < StaleListMax
}

// invalidateCaches bỏ mọi đệm quyền/định danh. Gọi sau khi một giao dịch ghi được chấp nhận.
func (c *Client) invalidateCaches() {
	c.identities.clear()
	c.roles.clear()
}

// InvalidateCaches cho tầng nghiệp vụ xoá đệm sau khi tự ghi thay đổi quyền (không qua VerifyTransaction*).
func (c *Client) InvalidateCaches() { c.invalidateCaches() }
