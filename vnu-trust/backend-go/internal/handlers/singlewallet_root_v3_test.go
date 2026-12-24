package handlers

// Root la VI DON (khong phai multisig) - tuyen hoi dong. Dac ta (Supervisor): owners(root) tra 400 MISSING_DATA
// (body that tests/fixtures/multisig/40-view-owners-not-multisig.json, doi dia chi) => "khong phai multisig":
// admin thuong goi tuyen hoi dong nhan 403 (khong phai 502); loi mang/5xx/429/400 dang khac/dia chi khac => 502.
// Tuyen thu: POST /api/admin/authority/admins/{a}/status voi status active (chi hoi dong; quan tri vien dang
// hoat dong qua middleware staff roi toi assertRootAuthority).

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const fx40Addr = "0ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3"

func fx40Resp(t *testing.T, addr string) (int, string) {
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

// rawBody de fakeFullnode (ma hoa JSON) tra dung chuoi: fixture body la JSON nen giai ra roi ma hoa lai (cung noi dung).
func rawJSON(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("body khong phai JSON: %v", err)
	}
	return v
}

func singleRootEnv(t *testing.T, ownersCode int, ownersBody any) *env {
	t.Helper()
	v := adminStatusViews(t)
	v["get_root_admin"] = fixed(200, []any{fxRootAddr})
	v["owners"] = fixed(ownersCode, ownersBody)
	e := newEnv(t, v3Pkg, v)
	e.entity(fxAdminAddr, "admin")
	e.entity(fxAdmin2Sus, "admin")
	return e
}

func adminStatusViews(t *testing.T) map[string]viewFn {
	v := statusViews(t)
	v["get_roles"] = rolesViewFx(t, nil)
	return v
}

func TestCouncilRouteRootIsSingleWallet(t *testing.T) {
	h := "0x" + strings.Repeat("ab", 32)
	t.Run("admin thuong khi root la vi don => 403 (khong phai 502), khong doc giao dich", func(t *testing.T) {
		st, body := fx40Resp(t, fxRootAddr)
		e := singleRootEnv(t, st, rawJSON(t, body))
		// Doi dac ta 145.35 muc 5/6: cung cau cua council() (truoc day "Chỉ root_admin (hội đồng) trên chuỗi ..."). Cau uu tien "root hien tai
		// khong phai tai khoan da chu ky" (145.27) chi cho giao dich multisig o chain.VerifyMultisigTx, khong doi.
		e.want(403, councilMsg, "POST", adminURL(fxAdmin2Sus), fxAdminAddr, adminBody("active", 0, h))
		if e.f.count("tx") != 0 {
			t.Errorf("khong duoc doc giao dich: %d", e.f.count("tx"))
		}
	})
	t.Run("owners loi mang/5xx/429/400 dang khac/dia chi KHAC => 502", func(t *testing.T) {
		_, other := fx40Resp(t, fxIssuer1Addr)
		for name, tc := range map[string]struct {
			code int
			body any
		}{
			"500":                   {500, map[string]any{"message": "Internal error"}},
			"429":                   {429, map[string]any{"message": "Too many requests"}},
			"400 dang khac":         {400, map[string]any{"message": "abort"}},
			"400 nhac dia chi KHAC": {400, rawJSON(t, other)},
		} {
			t.Run(name, func(t *testing.T) {
				e := singleRootEnv(t, tc.code, tc.body)
				e.want(502, "", "POST", adminURL(fxAdmin2Sus), fxAdminAddr, adminBody("active", 0, h))
			})
		}
	})
}
