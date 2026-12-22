package middleware

// IsCouncil khi root la VI DON: owners(root) tra HTTP 400 MISSING_DATA (body that: tests/fixtures/multisig/
// 40-view-owners-not-multisig.json, doi dia chi). Dac ta (Supervisor): root la vi don => "khong phai multisig":
// chinh root la hoi dong, nguoi khac KHONG (false, khong loi => 403 o tang tren). Loi mang / 5xx / 429 / 400 dang khac /
// thong diep nhac dia chi khac => loi (502), khong bao gio coi la dat hay "khong co quyen".

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

const fx40Addr = "0ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3"

func fx40(t *testing.T, addr string) (int, string) {
	t.Helper()
	b, err := os.ReadFile("../../../tests/fixtures/multisig/40-view-owners-not-multisig.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			HTTPStatus   int    `json:"http_status"`
			ResponseText string `json:"response_text"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) == 0 || !strings.Contains(f.Cases[0].ResponseText, fx40Addr) {
		t.Fatalf("fixture 40 hong: %v", err)
	}
	return f.Cases[0].HTTPStatus, strings.ReplaceAll(f.Cases[0].ResponseText, fx40Addr, strings.TrimPrefix(addr, "0x"))
}

// singleRootNode: get_root_admin = root; owners tra (status, body) cho truoc.
func singleRootNode(t *testing.T, root string, status int, body string) *chain.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Function string `json:"function"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch {
		case strings.HasSuffix(req.Function, "::get_root_admin"):
			_, _ = w.Write([]byte(`["` + root + `"]`))
		case strings.HasSuffix(req.Function, "::owners"):
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		default:
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"message":"could not find entry function by ` + req.Function + `"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return chain.New(&config.Config{ContractAddress: "0x" + strings.Repeat("a", 64), ChainFullnode: srv.URL, VerifyOnChain: true})
}

func TestIsCouncilRootIsSingleWallet(t *testing.T) {
	ctx := context.Background()
	st, body := fx40(t, addrRoot)
	cc := singleRootNode(t, addrRoot, st, body)
	if got, err := IsCouncil(ctx, cc, addrRoot); err != nil || !got {
		t.Errorf("root vi don: caller==root phai la hoi dong: got=%v err=%v", got, err)
	}
	// Dia chi khac (admin dang hoat dong): phai (false, nil) - hien tai nhan 502 vi owners(root) bao MISSING_DATA.
	if got, err := IsCouncil(ctx, cc, addrAdmin); err != nil || got {
		t.Errorf("root vi don, nguoi khac: mong (false, nil), nhan got=%v err=%v", got, err)
	}
	if got, err := IsCouncil(ctx, cc, addrOwner); err != nil || got {
		t.Errorf("root vi don, chu so huu cu: mong (false, nil), nhan got=%v err=%v", got, err)
	}
}

func TestIsCouncilRootSingleWalletOtherFailuresAreErrors(t *testing.T) {
	_, fx40Other := fx40(t, addrAdmin) // nhac dia chi KHAC root
	_, fx40Root := fx40(t, addrRoot)
	cases := map[string]struct {
		status int
		body   string
	}{
		"500":                   {500, `{"message":"Internal error"}`},
		"429":                   {429, `{"message":"Too many requests"}`},
		"400 dang khac":         {400, `{"message":"abort"}`},
		"400 nhac dia chi KHAC": {400, fx40Other},
		"400 khac major_status": {400, strings.Replace(fx40Root, "MISSING_DATA", "ABORTED", 1)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cc := singleRootNode(t, addrRoot, tc.status, tc.body)
			got, err := IsCouncil(context.Background(), cc, addrAdmin)
			var he *httpx.Error
			if got || !errors.As(err, &he) || he.Status != 502 {
				t.Fatalf("mong (false, 502), nhan got=%v err=%v", got, err)
			}
		})
	}
}
