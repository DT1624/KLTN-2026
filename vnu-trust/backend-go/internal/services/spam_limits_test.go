package services

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// TASK 150.13: đệm IPFS có trần byte và số mục.
func TestSpamLRUCaps(t *testing.T) {
	c := newLRUCache(100, 3)
	for i := 0; i < 10; i++ {
		c.put(fmt.Sprint(i), i, 10)
	}
	if len(c.items) != 3 || c.order.Len() != 3 || c.bytes != 30 {
		t.Fatalf("trần số mục: %d mục, %d byte", len(c.items), c.bytes)
	}
	c.put("to", 1, 90)
	if c.bytes > 100 {
		t.Fatalf("trần byte: %d", c.bytes)
	}
	if _, ok := c.get("to"); !ok {
		t.Fatal("mục vừa thêm phải còn")
	}
	c.put("qua", 1, 101)
	if _, ok := c.get("qua"); ok || c.bytes > 100 {
		t.Fatal("mục lớn hơn trần không được vào đệm")
	}
	c.put("to", 2, 5)
	sum := 0
	for _, el := range c.items {
		sum += el.Value.(*cacheItem).size
	}
	if sum != c.bytes {
		t.Fatalf("sổ byte lệch: %d != %d", c.bytes, sum)
	}
}

func spamIPFS(gw string, lim config.Limits) *IPFS {
	return NewIPFS(&config.Config{IPFSProvider: "pinata", IPFSGateway: gw, PinataAPIURL: gw, PinataJWT: "jwt-bi-mat", Limits: lim}, nil)
}

const spamCID = "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestSpamFetchCoalesceAndNotCacheable(t *testing.T) {
	var hits atomic.Int32
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(150 * time.Millisecond)
		fmt.Fprint(w, `{"a":1}`)
	}))
	defer gw.Close()
	s := spamIPFS(gw.URL, config.Limits{IPFSGatewayConcurrency: 4})
	s.Cacheable = func(any) bool { return false }
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.FetchJSON(context.Background(), spamCID); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := hits.Load(); n != 1 {
		t.Fatalf("trùng CID song song: %d lượt tải", n)
	}
	if _, err := s.FetchJSON(context.Background(), spamCID); err != nil || hits.Load() != 2 {
		t.Fatalf("nội dung không công khai đã vào đệm: hits=%d err=%v", hits.Load(), err)
	}
}

func TestSpamFetchBusyTooBigAndNoLeak(t *testing.T) {
	release := make(chan struct{})
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "big"):
			fmt.Fprintf(w, `{"a":"%s"}`, strings.Repeat("x", 300))
		case strings.HasSuffix(r.URL.Path, "err"):
			w.WriteHeader(500)
		default:
			<-release
			fmt.Fprint(w, `{}`)
		}
	}))
	defer gw.Close()
	s := spamIPFS(gw.URL, config.Limits{IPFSGatewayConcurrency: 1, IPFSFetchMaxBytes: 256})
	check := func(err error, status int) {
		t.Helper()
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != status {
			t.Fatalf("muốn %d, có %v", status, err)
		}
		if strings.Contains(he.Message, "127.0.0.1") || strings.Contains(he.Message, "jwt-bi-mat") {
			t.Fatalf("lỗi lộ URL/JWT: %s", he.Message)
		}
	}
	_, err := s.FetchJSON(context.Background(), "big")
	check(err, 502)
	_, err = s.FetchJSON(context.Background(), "err")
	check(err, 502)
	done := make(chan struct{})
	go func() { defer close(done); _, _ = s.FetchJSON(context.Background(), "slow") }()
	for i := 0; i < 200 && len(s.gateway) == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	_, err = s.FetchJSON(context.Background(), "other")
	check(err, 503)
	var he *httpx.Error
	if errors.As(err, &he); he.RetryAfter < 1 {
		t.Fatal("503 thiếu Retry-After")
	}
	close(release)
	<-done
	if got := s.scrub("Get " + gw.URL + "/x Bearer jwt-bi-mat"); strings.Contains(got, "127.0.0.1") || strings.Contains(got, "jwt-bi-mat") {
		t.Fatalf("scrub còn lộ: %s", got)
	}
}
