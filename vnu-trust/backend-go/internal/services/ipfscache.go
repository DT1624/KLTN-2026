package services

import (
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Đệm LRU có trần tổng byte và số mục: tuyến đọc theo CID là công khai, đệm không trần thì người gọi
// làm đầy bộ nhớ bằng cách hỏi nhiều CID khác nhau.

const (
	defaultCacheBytes   = 16 << 20
	defaultCacheEntries = 1000
	defaultFetchBytes   = 256 << 10
)

type cacheItem struct {
	cid  string
	at   time.Time
	body any
	size int
}

type lruCache struct {
	mu         sync.Mutex
	order      *list.List // đầu = dùng gần nhất
	items      map[string]*list.Element
	bytes      int
	maxBytes   int
	maxEntries int
}

func newLRUCache(maxBytes, maxEntries int) *lruCache {
	if maxBytes <= 0 {
		maxBytes = defaultCacheBytes
	}
	if maxEntries <= 0 {
		maxEntries = defaultCacheEntries
	}
	return &lruCache{order: list.New(), items: map[string]*list.Element{}, maxBytes: maxBytes, maxEntries: maxEntries}
}

func (c *lruCache) drop(el *list.Element) {
	it := el.Value.(*cacheItem)
	c.order.Remove(el)
	delete(c.items, it.cid)
	c.bytes -= it.size
}

func (c *lruCache) get(cid string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[cid]
	if !ok {
		return nil, false
	}
	it := el.Value.(*cacheItem)
	if time.Since(it.at) >= cacheTTL {
		c.drop(el)
		return nil, false
	}
	c.order.MoveToFront(el)
	return it.body, true
}

func (c *lruCache) put(cid string, body any, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[cid]; ok {
		c.drop(el)
	}
	if size > c.maxBytes {
		return
	}
	c.items[cid] = c.order.PushFront(&cacheItem{cid: cid, at: time.Now(), body: body, size: size})
	c.bytes += size
	for c.bytes > c.maxBytes || c.order.Len() > c.maxEntries {
		c.drop(c.order.Back())
	}
}

// flight gộp các lượt đọc trùng CID đang tải thành một.
type flight struct {
	done chan struct{}
	body any
	err  error
}

func (s *IPFS) once(ctx context.Context, cid string, load func(context.Context) (any, error)) (any, error) {
	s.flightMu.Lock()
	if f, ok := s.flights[cid]; ok {
		s.flightMu.Unlock()
		select {
		case <-f.done:
			return f.body, f.err
		case <-ctx.Done():
			return nil, httpx.Upstream("Không đọc được nội dung từ IPFS, thử lại sau")
		}
	}
	f := &flight{done: make(chan struct{}), err: httpx.Upstream("Không đọc được nội dung từ IPFS, thử lại sau")}
	s.flights[cid] = f
	s.flightMu.Unlock()
	defer func() {
		s.flightMu.Lock()
		delete(s.flights, cid)
		s.flightMu.Unlock()
		close(f.done)
	}()
	// Người khác đang chờ cùng lượt này: người gọi đầu ngắt kết nối không được làm hỏng của họ.
	f.body, f.err = load(context.WithoutCancel(ctx))
	return f.body, f.err
}
