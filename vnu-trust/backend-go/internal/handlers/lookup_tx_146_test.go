package handlers

// Task 145.37: GET /api/lookup?q=<0x+64 hex> khi dia chi khong co DID roi tra sang giao dich.
// Dac ta (145.35 muc 7): fullnode 429/5xx = "khong doc duoc chuoi" => 502; chi 404 that (transaction_not_found)
// moi la 400 "Chuoi nay khong phai dia chi vi co DID, cung khong phai ma giao dich co that".

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
)

const lookupTxHash = "0x7a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"

func lookupEnv(t *testing.T, txStatus int) (*env, *int) {
	t.Helper()
	st := testStore(t)
	hits := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/transactions/by_hash/") {
			*hits++
			w.WriteHeader(txStatus)
			_, _ = w.Write([]byte(`{"message":"x","error_code":"transaction_not_found"}`))
			return
		}
		http.Error(w, `{"message":"function not found"}`, http.StatusNotFound) // moi view: 404 => khong co DID
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Config{ContractAddress: v3Pkg, ChainFullnode: srv.URL, VerifyOnChain: true, ChainID: 250,
		JWTSecret: strings.Repeat("s", 48), JWTExpiry: time.Hour, AuthRateLimit: 100000, RateLimitPerMin: 100000, DIDMethod: "did:vnu"}
	a := &API{Cfg: cfg, Store: st, Chain: chain.New(cfg)}
	return &env{t: t, a: a, h: a.Routes(), st: st, token: map[string]string{}}, hits
}

func TestLookupTxHashFullnodeErrorIs502(t *testing.T) {
	for _, code := range []int{429, 500, 503} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			e, hits := lookupEnv(t, code)
			got, msg, _ := e.do("GET", "/api/lookup?q="+lookupTxHash, "", "")
			if got != 502 {
				t.Fatalf("fullnode %d: lookup tra %d %q, mong 502 (khong doc duoc chuoi)", code, got, msg)
			}
			if strings.Contains(msg, "không phải địa chỉ ví") {
				t.Fatalf("fullnode %d bi nuot thanh 'khong phai ma giao dich': %q", code, msg)
			}
			if *hits == 0 {
				t.Fatalf("khong he goi fullnode theo ma giao dich")
			}
		})
	}
}

func TestLookupTxHashReal404Is400(t *testing.T) {
	e, hits := lookupEnv(t, 404)
	e.want(400, "Chuỗi này không phải địa chỉ ví có DID, cũng không phải mã giao dịch có thật", "GET", "/api/lookup?q="+lookupTxHash, "", "")
	if *hits != 1 {
		t.Fatalf("404 that: mong 1 lan hoi giao dich, thuc te %d", *hits)
	}
}
