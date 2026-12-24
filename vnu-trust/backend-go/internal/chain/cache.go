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
}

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
	t.m[k] = ttlEntry{v: v, exp: time.Now().Add(cacheTTL)}
}

func (t *ttlCache) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m = nil
}

// invalidateCaches bỏ mọi đệm quyền/định danh. Gọi sau khi một giao dịch ghi được chấp nhận.
func (c *Client) invalidateCaches() {
	c.identities.clear()
	c.roles.clear()
}

// InvalidateCaches cho tầng nghiệp vụ xoá đệm sau khi tự ghi thay đổi quyền (không qua VerifyTransaction*).
func (c *Client) InvalidateCaches() { c.invalidateCaches() }
