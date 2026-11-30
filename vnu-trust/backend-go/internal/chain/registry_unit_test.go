package chain

// Hinh dang view lay tu hop dong:
//   vc_anchor::get_root (contracts-v2/sources/vc_anchor.move:205-213)
//     (exists: bool, issuer: address, vc_type: u64, count: u64, anchored_at: u64, revoked: bool, revoked_at: u64)
//     goc chua neo -> (false, @0x0, 0, 0, 0, false, 0). Fullnode: u64 la chuoi, bool la bool, address rut gon.
//   status_list::get_status_list (contracts-v2/sources/status_list.move): LIST_SIZE = 131072 bit
//     = 16384 byte (dong 8 va 37); vector<u8> tra ve dang chuoi hex "0x...".

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func raws(t *testing.T, vals ...any) []json.RawMessage {
	t.Helper()
	out := make([]json.RawMessage, len(vals))
	for i, v := range vals {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = b
	}
	return out
}

// viewServer tra body cho moi POST /view, ghi lai tham so da nhan.
func viewServer(t *testing.T, status int, body string, got *map[string]any) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got != nil {
			_ = json.NewDecoder(r.Body).Decode(got)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return newTestClient(srv.URL, true)
}

func TestGetStatusListLengthAndHex(t *testing.T) {
	if StatusListBytes != 16384 { // 131072 bit / 8, theo status_list.move LIST_SIZE
		t.Fatalf("StatusListBytes = %d, hop dong la 16384", StatusListBytes)
	}
	full := make([]byte, 16384)
	full[0] = 0x80 // chi so 0 la bit TRAI NHAT cua byte 0 (BSL)
	full[16383] = 0x01
	view := func(s string) string { b, _ := json.Marshal([]string{s}); return string(b) }
	ctx := context.Background()
	issuer := "0xabc12"

	t.Run("dung 16384 byte => tra nguyen ven", func(t *testing.T) {
		var got map[string]any
		c := viewServer(t, 200, view("0x"+hex.EncodeToString(full)), &got)
		b := c.GetStatusList(ctx, issuer, PurposeRevoke)
		if len(b) != 16384 || b[0] != 0x80 || b[16383] != 0x01 {
			t.Fatalf("bitstring sai: len=%d", len(b))
		}
		if got["function"] != testContract+"::status_list::get_status_list" {
			t.Errorf("sai ham view: %v", got["function"])
		}
		args := got["arguments"].([]any)
		if args[0] != "0x"+strings.Repeat("0", 59)+"abc12" || args[1] != float64(PurposeRevoke) {
			t.Errorf("tham so view sai: %v (purpose phai gui dang so, bai hoc #17)", args)
		}
	})
	t.Run("khong tien to 0x van doc duoc", func(t *testing.T) {
		c := viewServer(t, 200, view(hex.EncodeToString(full)), nil)
		if b := c.GetStatusList(ctx, issuer, PurposeUsed); len(b) != 16384 {
			t.Fatalf("len=%d", len(b))
		}
	})
	t.Run("tien to 0X hoa", func(t *testing.T) {
		c := viewServer(t, 200, view("0X"+hex.EncodeToString(full)), nil)
		if b := c.GetStatusList(ctx, issuer, PurposeSuspend); len(b) != 16384 {
			t.Fatalf("len=%d", len(b))
		}
	})
	for name, s := range map[string]string{
		"ngan 1 byte":       "0x80",
		"ngan 16383 byte":   "0x" + hex.EncodeToString(full[:16383]),
		"dai 16385 byte":    "0x" + hex.EncodeToString(append(append([]byte{}, full...), 0)),
		"rong":              "0x",
		"khong phai hex":    "0x" + strings.Repeat("zz", 16384),
		"hex le (le ky tu)": "0x" + hex.EncodeToString(full) + "0",
	} {
		t.Run(name+" => nil", func(t *testing.T) {
			c := viewServer(t, 200, view(s), nil)
			if b := c.GetStatusList(ctx, issuer, PurposeRevoke); b != nil {
				t.Fatalf("mong nil, nhan len=%d", len(b))
			}
		})
	}
	t.Run("view abort (400) => nil", func(t *testing.T) {
		c := viewServer(t, 400, `{"message":"Move abort","vm_error_code":null}`, nil)
		if b := c.GetStatusList(ctx, issuer, PurposeRevoke); b != nil {
			t.Fatal("mong nil")
		}
	})
	t.Run("phan tu dau khong phai chuoi => nil", func(t *testing.T) {
		c := viewServer(t, 200, `[123]`, nil)
		if b := c.GetStatusList(ctx, issuer, PurposeRevoke); b != nil {
			t.Fatal("mong nil")
		}
	})
	t.Run("mang rong => nil", func(t *testing.T) {
		c := viewServer(t, 200, `[]`, nil)
		if b := c.GetStatusList(ctx, issuer, PurposeRevoke); b != nil {
			t.Fatal("mong nil")
		}
	})
	t.Run("issuer hong => nil, khong goi chuoi", func(t *testing.T) {
		c := viewServer(t, 200, view("0x"+hex.EncodeToString(full)), nil)
		if b := c.GetStatusList(ctx, "khong-phai-dia-chi", PurposeRevoke); b != nil {
			t.Fatal("mong nil")
		}
	})
}

func TestParseRootAndJSONHelpers(t *testing.T) {
	// Goc da neo: (true, issuer rut gon, "1", "3", "1700000000", false, "0")
	r := parseRoot(raws(t, true, "0xabc12", "1", "3", "1700000000", false, "0"))
	if r == nil {
		t.Fatal("mong ban ghi")
	}
	if r.Issuer != "0x"+strings.Repeat("0", 59)+"abc12" || r.VCType != 1 || r.Count != 3 ||
		r.AnchoredAt != 1700000000 || r.Revoked || r.RevokedAt != 0 {
		t.Errorf("parseRoot sai: %+v", r)
	}
	// Goc da thu hoi
	r = parseRoot(raws(t, true, "0xabc12", "2", "256", "5", true, "1700000009"))
	if r == nil || !r.Revoked || r.RevokedAt != 1700000009 || r.Count != 256 || r.VCType != 2 {
		t.Errorf("goc thu hoi sai: %+v", r)
	}
	// Goc chua neo: (false, @0x0, 0, 0, 0, false, 0) => nil
	if r := parseRoot(raws(t, false, "0x0", "0", "0", "0", false, "0")); r != nil {
		t.Errorf("goc chua neo phai la nil, nhan %+v", r)
	}
	// Thieu phan tu / issuer hong / exists khong phai bool => nil
	if parseRoot(raws(t, true, "0xabc12", "1", "3", "1", false)) != nil {
		t.Error("6 phan tu phai la nil")
	}
	if parseRoot(nil) != nil {
		t.Error("nil phai la nil")
	}
	if parseRoot(raws(t, true, "0xzz", "1", "3", "1", false, "0")) != nil {
		t.Error("issuer hong phai la nil")
	}
	if parseRoot(raws(t, true, 12, "1", "3", "1", false, "0")) != nil {
		t.Error("issuer khong phai chuoi phai la nil")
	}
	if parseRoot(raws(t, "true", "0xabc12", "1", "3", "1", false, "0")) != nil {
		t.Error("exists dang chuoi \"true\" khong duoc coi la true")
	}

	// jsonInt: u64 dang chuoi, u8 dang so
	for _, c := range []struct {
		in   string
		want int64
		ok   bool
	}{
		{`"41"`, 41, true}, {`41`, 41, true}, {`"-3"`, -3, true}, {`"abc"`, 0, false},
		{`""`, 0, false}, {`true`, 0, false}, {`null`, 0, false}, {`[1]`, 0, false},
		{`"18446744073709551615"`, 1<<63 - 1, false}, // vuot int64: ParseInt tra max kem loi, ok=false
	} {
		got, ok := jsonInt(json.RawMessage(c.in))
		if got != c.want || ok != c.ok {
			t.Errorf("jsonInt(%s) = (%d,%v), mong (%d,%v)", c.in, got, ok, c.want, c.ok)
		}
	}
	for in, want := range map[string]bool{`true`: true, `false`: false, `"true"`: false, `1`: false, `null`: false} {
		if got := jsonBool(json.RawMessage(in)); got != want {
			t.Errorf("jsonBool(%s) = %v, mong %v", in, got, want)
		}
	}
}
