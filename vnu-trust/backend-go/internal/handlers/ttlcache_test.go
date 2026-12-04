package handlers

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- 8. ttlCache / keyedCache / forEachLimit (ttlcache.go, status.go:29-90) — chạy với -race ----

func TestTTLCache_CoalescesParallelCalls(t *testing.T) {
	var runs int32
	c := newTTLCache(time.Minute, func(context.Context) (int, error) {
		atomic.AddInt32(&runs, 1)
		time.Sleep(30 * time.Millisecond) // đủ lâu để mọi goroutine cùng xếp hàng
		return 42, nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v, err := c.Get(context.Background()); err != nil || v != 42 {
				t.Errorf("v=%d err=%v", v, err)
			}
		}()
	}
	wg.Wait()
	if runs != 1 {
		t.Fatalf("compute chay %d lan, mong dung 1", runs)
	}
}

func TestTTLCache_ExpiresAndDoesNotCacheErrors(t *testing.T) {
	var runs int32
	fail := true
	c := newTTLCache(20*time.Millisecond, func(context.Context) (int, error) {
		n := atomic.AddInt32(&runs, 1)
		if fail {
			return 0, errors.New("loi")
		}
		return int(n), nil
	})
	if _, err := c.Get(context.Background()); err == nil {
		t.Fatal("mong loi")
	}
	if _, err := c.Get(context.Background()); err == nil || runs != 2 {
		t.Fatalf("loi khong duoc dem: runs=%d", runs)
	}
	fail = false
	v1, err := c.Get(context.Background())
	if err != nil || v1 != 3 {
		t.Fatalf("v1=%d err=%v", v1, err)
	}
	if v2, _ := c.Get(context.Background()); v2 != 3 || runs != 3 {
		t.Fatalf("trong han phai dung dem: v=%d runs=%d", v2, runs)
	}
	time.Sleep(40 * time.Millisecond)
	if v3, _ := c.Get(context.Background()); v3 != 4 || runs != 4 {
		t.Fatalf("het han phai tinh lai: v=%d runs=%d", v3, runs)
	}
}

func TestKeyedCache(t *testing.T) {
	var runs int32
	var mu sync.Mutex
	perKey := map[string]int{}
	fail := false
	k := newKeyedCache(30*time.Millisecond, func(_ context.Context, key string) (map[string]any, error) {
		atomic.AddInt32(&runs, 1)
		mu.Lock()
		perKey[key]++
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		if fail {
			return nil, errors.New("loi")
		}
		return map[string]any{"key": key}, nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		for _, key := range []string{"a|revocation", "b|revocation"} {
			wg.Add(1)
			go func(key string) {
				defer wg.Done()
				v, err := k.Get(context.Background(), key)
				if err != nil || v["key"] != key {
					t.Errorf("key=%s v=%v err=%v", key, v, err)
				}
			}(key)
		}
	}
	wg.Wait()
	if perKey["a|revocation"] != 1 || perKey["b|revocation"] != 1 {
		t.Fatalf("moi khoa phai tinh dung 1 lan: %v", perKey)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := k.Get(context.Background(), "a|revocation"); err != nil || perKey["a|revocation"] != 2 {
		t.Fatalf("het han phai tinh lai: %v %v", err, perKey)
	}
	fail = true
	time.Sleep(50 * time.Millisecond)
	if _, err := k.Get(context.Background(), "a|revocation"); err == nil {
		t.Fatal("mong loi")
	}
	before := perKey["a|revocation"]
	if _, err := k.Get(context.Background(), "a|revocation"); err == nil || perKey["a|revocation"] != before+1 {
		t.Fatalf("loi khong duoc dem: %v", perKey)
	}
}

func TestForEachLimit(t *testing.T) {
	var cur, peak, total int32
	forEachLimit(40, 4, func(i int) {
		n := atomic.AddInt32(&cur, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		atomic.AddInt32(&total, 1)
		atomic.AddInt32(&cur, -1)
	})
	if total != 40 {
		t.Fatalf("chay %d/40", total)
	}
	if peak > 4 || peak < 2 {
		t.Fatalf("dong thoi toi da = %d, mong trong 2..4", peak)
	}
	forEachLimit(0, 4, func(int) { t.Fatal("khong duoc goi") })
}

// ---- 10. queryInt (handlers.go:35) ----

func TestQueryInt(t *testing.T) {
	get := func(q string) (int, error) {
		return queryInt(httptest.NewRequest("GET", "/x"+q, nil), "limit", 20, 1, 100)
	}
	for q, want := range map[string]int{"": 20, "?limit=1": 1, "?limit=100": 100, "?limit=50": 50, "?other=7": 20} {
		if n, err := get(q); err != nil || n != want {
			t.Errorf("%q: %d %v, mong %d", q, n, err, want)
		}
	}
	// Đặc tả đổi (vòng 89, S1/S2): "?limit=" rỗng nay là 400 ở cả hai backend (trước đây Go rơi về mặc định).
	// Sai hoặc ngoài khoảng ⇒ 400 (giống zod bên TypeScript, L-05), KHÔNG lặng lẽ thay bằng mặc định.
	for _, q := range []string{"?limit=", "?limit=0", "?limit=101", "?limit=100000", "?limit=-1", "?limit=abc", "?limit=1.5", "?limit=%201"} {
		_, err := get(q)
		mustErr(t, err, 400, "limit: phải là số nguyên trong khoảng 1..100")
	}
}
