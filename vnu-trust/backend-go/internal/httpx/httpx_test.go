package httpx

// Ky vong lay tu docs/API.md dong 32 ("413: Than yeu cau qua 2 MB"), tu comment
// DecodeJSON ("qua 2 MB -> 413, JSON hong hoac co NUL -> 400") va tu quy tac
// "zod bo qua truong la, encoding/json thi khong; ca hai dich vu phai nghiem ngat"
// (bai hoc #14, quyet dinh #7).

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type body struct {
	A string `json:"a"`
	N int    `json:"n"`
}

func decode(raw string) (body, error) {
	var b body
	r := httptest.NewRequest("POST", "/", strings.NewReader(raw))
	return b, DecodeJSON(r, &b)
}

func wantErr(t *testing.T, name string, err error, status int, contains string) {
	t.Helper()
	var he *Error
	if !errors.As(err, &he) {
		t.Errorf("%s: mong *Error %d, nhan %v", name, status, err)
		return
	}
	if he.Status != status || !strings.Contains(he.Message, contains) {
		t.Errorf("%s: mong %d chua %q, nhan %d %q", name, status, contains, he.Status, he.Message)
	}
}

func TestDecodeJSONStrict(t *testing.T) {
	// hop le
	for name, raw := range map[string]string{
		"co ban":                   `{"a":"x","n":1}`,
		"khoang trang thua o cuoi": "{\"a\":\"x\"}  \n\t ",
		"chuoi \\\\u0000 la backslash+u0000, hop le": `{"a":"\\u0000"}`,
		"unicode khac": `{"a":"é\u0001"}`,
		"tieng Viet":   `{"a":"Trần Anh Dương"}`,
	} {
		b, err := decode(raw)
		if err != nil {
			t.Errorf("%s: mong ok, nhan %v", name, err)
		}
		_ = b
	}
	if b, _ := decode(`{"a":"\\u0000"}`); b.A != `\u0000` {
		t.Errorf("chuoi \\\\u0000 phai giai ma thanh backslash+u0000, nhan %q", b.A)
	}

	// truong la -> 400
	_, err := decode(`{"a":"x","role":"admin"}`)
	wantErr(t, "truong la", err, 400, `unknown field "role"`)
	// hai doi tuong noi nhau -> 400 (express.json cung tu choi)
	_, err = decode(`{"a":"x"}{"a":"y"}`)
	wantErr(t, "hai doi tuong", err, 400, "dữ liệu thừa")
	_, err = decode(`{"a":"x"} x`)
	wantErr(t, "rac sau JSON", err, 400, "Thân yêu cầu không đọc được")
	// NUL
	for name, raw := range map[string]string{
		"NUL trong gia tri":            `{"a":"\u0000"}`,
		"NUL giua chuoi":               `{"a":"ab\u0000cd"}`,
		"NUL sau backslash da thoat":   `{"a":"\\\u0000"}`,
		"NUL sau 2 backslash da thoat": `{"a":"\\\\\u0000"}`,
		"NUL o dau chuoi":              `{"a":"\u0000x"}`,
		"NUL + so 0 theo sau":          `{"a":"\u00000"}`,
		"NUL trong khoa":               `{"\u0000":"x"}`,
	} {
		_, err := decode(raw)
		wantErr(t, name, err, 400, "NUL")
	}
	// JSON hong
	for name, raw := range map[string]string{
		"rong":            ``,
		"khong dong":      `{"a":"x"`,
		"khong phai JSON": `abc`,
		"sai kieu":        `{"a":1}`,
		"n la chuoi":      `{"n":"1"}`,
	} {
		_, err := decode(raw)
		wantErr(t, name, err, 400, "Thân yêu cầu không đọc được")
	}
}

func TestDecodeJSONSizeLimit(t *testing.T) {
	const limit = 2 << 20
	mk := func(total int) string {
		pre, post := `{"a":"`, `"}`
		return pre + strings.Repeat("x", total-len(pre)-len(post)) + post
	}
	// dung 2 MB: con duoc nhan
	if _, err := decode(mk(limit)); err != nil {
		t.Errorf("dung 2 MB phai ok, nhan %v", err)
	}
	// 2 MB + 1 byte: 413, khong phai 400
	_, err := decode(mk(limit + 1))
	wantErr(t, "2MB+1", err, 413, "2 MB")
	var he *Error
	if errors.As(err, &he) && he.Code != "PAYLOAD_TOO_LARGE" {
		t.Errorf("code = %q", he.Code)
	}
	// rat lon cung 413
	_, err = decode(mk(limit * 2))
	wantErr(t, "4MB", err, 413, "2 MB")
}

func TestHandlerEnvelope(t *testing.T) {
	serve := func(h Handler) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/x", nil))
		return w
	}
	w := serve(func(http.ResponseWriter, *http.Request) error { return Forbidden("cam %s", "doc") })
	if w.Code != 403 || !strings.Contains(w.Body.String(), `"success":false`) || !strings.Contains(w.Body.String(), `"error":"cam doc"`) {
		t.Errorf("Forbidden: %d %s", w.Code, w.Body.String())
	}
	// loi khong phai *Error => 500 + thong diep chung, khong ro ri noi dung loi
	w = serve(func(http.ResponseWriter, *http.Request) error { return errors.New("pq: mat khau=hunter2") })
	if w.Code != 500 || strings.Contains(w.Body.String(), "hunter2") || !strings.Contains(w.Body.String(), "Lỗi máy chủ") {
		t.Errorf("loi la: %d %s", w.Code, w.Body.String())
	}
	w = serve(func(w http.ResponseWriter, _ *http.Request) error { OK(w, 201, map[string]int{"k": 1}); return nil })
	if w.Code != 201 || !strings.Contains(w.Body.String(), `"success":true`) || !strings.Contains(w.Body.String(), `"error":null`) {
		t.Errorf("OK: %d %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content-type %q", ct)
	}
	for _, c := range []struct {
		e      *Error
		status int
		code   string
	}{
		{BadRequest("x"), 400, "BAD_REQUEST"}, {Unauthorized(""), 401, "UNAUTHORIZED"}, {Forbidden("x"), 403, "FORBIDDEN"},
		{NotFound("x"), 404, "NOT_FOUND"}, {Conflict("x"), 409, "CONFLICT"}, {Gone("x"), 410, "GONE"},
		{TooLarge("x"), 413, "PAYLOAD_TOO_LARGE"}, {Upstream("x"), 502, "UPSTREAM_ERROR"},
	} {
		if c.e.Status != c.status || c.e.Code != c.code {
			t.Errorf("%s: %d/%s, mong %d/%s", c.code, c.e.Status, c.e.Code, c.status, c.code)
		}
	}
	if Unauthorized("").Message != "Chưa xác thực" {
		t.Error("Unauthorized rong phai co thong diep mac dinh")
	}
}
