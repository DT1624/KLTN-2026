package chain

// Root la VI DON (khong phai multisig): 0x1::multisig_account::owners / num_signatures_required tren dia chi do
// tra HTTP 400 MISSING_DATA "Failed to borrow global resource from <dia chi 64 hex khong 0x>". Body that chep tu
// tests/fixtures/multisig/40-view-owners-not-multisig.json (thay dia chi bang dia chi cua ca). Dac ta (Supervisor):
// dung phan hoi do CHO DUNG dia chi dang hoi => loi phan loai duoc ErrNotMultisig (errors.Is); moi loi khac
// (mang, 5xx, 429, 400 dang khac, thong diep nhac dia chi KHAC, JSON hong) van la 502, khong bao gio la "khong phai multisig".

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

const fx40Addr = "0ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3"

// fx40Body tra (ma HTTP, body) cua ca idx (0 = owners, 1 = num_signatures_required) cua fixture 40, doi dia chi.
func fx40Body(t *testing.T, idx int, addr string) (int, string) {
	t.Helper()
	b, err := os.ReadFile(fxDir + "/multisig/40-view-owners-not-multisig.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			HTTPStatus   int    `json:"http_status"`
			ResponseText string `json:"response_text"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) <= idx {
		t.Fatalf("fixture 40 hong: %v", err)
	}
	c := f.Cases[idx]
	if !strings.Contains(c.ResponseText, fx40Addr) {
		t.Fatal("fixture 40 khong con chua dia chi goc")
	}
	return c.HTTPStatus, strings.ReplaceAll(c.ResponseText, fx40Addr, strings.TrimPrefix(addr, "0x"))
}

func TestV3MultisigNotMultisigIsClassified(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	st, body := fx40Body(t, 0, fxRoot)
	n.setView("multisig_account::owners", st, body)
	st2, body2 := fx40Body(t, 1, fxRoot)
	n.setView("multisig_account::num_signatures_required", st2, body2)
	ctx := context.Background()

	_, err := c.GetMultisigOwners(ctx, fxRoot)
	if !errors.Is(err, ErrNotMultisig) {
		t.Errorf("owners tren vi don (fixture 40): mong ErrNotMultisig, nhan %T %v", err, err)
	}
	_, err = c.GetMultisigThreshold(ctx, fxRoot)
	if !errors.Is(err, ErrNotMultisig) {
		t.Errorf("num_signatures_required tren vi don (fixture 40): mong ErrNotMultisig, nhan %T %v", err, err)
	}
}

func TestV3MultisigOtherFailuresStay502(t *testing.T) {
	_, fx40 := fx40Body(t, 0, fxRoot)
	_, fx40Other := fx40Body(t, 0, fxIssuer1) // thong diep nhac dia chi KHAC dia chi dang hoi
	cases := map[string]struct {
		status int
		body   string
	}{
		"500":                   {500, `{"message":"Internal error"}`},
		"429":                   {429, `{"message":"Too many requests","error_code":"web_framework_error"}`},
		"400 dang khac (abort)": {400, `{"message":"abort"}`},
		"400 nhac dia chi KHAC": {400, fx40Other},
		"400 khac major_status": {400, strings.Replace(fx40, "MISSING_DATA", "ABORTED", 1)},
		"400 khac module":       {400, strings.Replace(fx40, "multisig_account", "other_module", 1)},
		// 145.35 (phu): dieu kien HTTP 400 va error_code cua isNotMultisigResponse phai co ca hai: cung than that cua fixture 40
		// nhung HTTP 500 (hoac 429) hoac error_code khac "invalid_input" => van 502.
		"500 cung than fixture 40":              {500, fx40},
		"429 cung than fixture 40":              {429, fx40},
		"400 than fixture 40, error_code khac":  {400, strings.Replace(fx40, `"error_code":"invalid_input"`, `"error_code":"internal_error"`, 1)},
		"400 than fixture 40, thieu error_code": {400, strings.Replace(fx40, `"error_code":"invalid_input"`, `"error_code":""`, 1)},
		"200 JSON hong":                         {200, `not json`},
		"200 khong phai mang":                   {200, `["x"]`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			n := newV3Node(t)
			c := n.client(v3Pkg)
			n.setView("multisig_account::owners", tc.status, tc.body)
			n.setView("multisig_account::num_signatures_required", tc.status, tc.body)
			for _, call := range []func() error{
				func() error { _, e := c.GetMultisigOwners(context.Background(), fxRoot); return e },
				func() error { _, e := c.GetMultisigThreshold(context.Background(), fxRoot); return e },
			} {
				err := call()
				if err == nil {
					t.Fatal("mong loi, nhan nil")
				}
				if errors.Is(err, ErrNotMultisig) {
					t.Fatalf("khong duoc coi la 'khong phai multisig': %v", err)
				}
				if he, ok := err.(*httpx.Error); !ok || he.Status != 502 {
					t.Errorf("mong 502, nhan %T %v", err, err)
				}
			}
		})
	}
}

func TestV3VerifyMultisigTxRootIsSingleWallet(t *testing.T) {
	e := newMsEnv(t, msValidTx(t), fxRoot, []string{msOwner1, msOwner2})
	st, body := fx40Body(t, 0, fxRoot)
	e.n.setView("multisig_account::owners", st, body)
	tx, err := e.verify(msOwner2)
	if tx != nil {
		t.Fatalf("root la vi don ma van chap nhan giao dich multisig: %+v", tx)
	}
	mustErr(t, err, 400, "root hiện tại không phải tài khoản đa chữ ký")
}
