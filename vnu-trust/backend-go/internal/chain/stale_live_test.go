package chain

// TASK 150.13: get_list_meta lỗi thì dùng số đọc được gần nhất (≤ StaleListMax), không có thì 502, không bao giờ là 0.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

func TestSpamLiveIssuedStale(t *testing.T) {
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, `[true,"9","2","0","3","1"]`)
	}))
	defer srv.Close()
	c := New(&config.Config{ChainFullnode: srv.URL, ContractAddress: "0x1", VerifyOnChain: true})
	ctx := context.Background()
	const a, b = "0xa1", "0xb2"
	n, err := c.LiveIssuedStrict(ctx, a)
	if err != nil || n == 0 {
		t.Fatalf("đọc được: n=%d err=%v", n, err)
	}
	down.Store(true)
	if got, err := c.LiveIssuedStrict(ctx, a); err != nil || got != n {
		t.Fatalf("lỗi fullnode, đệm mới: %d %v, muốn %d", got, err, n)
	}
	var he *httpx.Error
	if _, err := c.LiveIssuedStrict(ctx, b); !errors.As(err, &he) || he.Status != 502 {
		t.Fatalf("không đệm phải 502, có %v", err)
	}
	c.lastLive.m.Range(func(k, v any) bool {
		e := v.(lastCount)
		e.at = time.Now().Add(-StaleListMax - time.Second)
		c.lastLive.m.Store(k, e)
		return true
	})
	if _, err := c.LiveIssuedStrict(ctx, a); !errors.As(err, &he) || he.Status != 502 {
		t.Fatalf("đệm quá %v phải 502, có %v", StaleListMax, err)
	}
}
