package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
)

const (
	vprID     = "AAAAAAAAAAAAAAAAAAAA-_"
	vprSecret = "0x1111111111111111111111111111111111111111111111111111111111111111"
)

func vpAnswer(edit func(map[string]any)) map[string]any {
	m := map[string]any{"v": float64(1), "alg": "A256GCM", "epk": b64n(32), "iv": b64n(12), "ct": b64n(96)}
	if edit != nil {
		edit(m)
	}
	return m
}

func TestAssertVPAnswer(t *testing.T) {
	if err := assertVPAnswer(vpAnswer(nil)); err != nil {
		t.Fatalf("trả lời đúng bị từ chối: %v", err)
	}
	if err := assertVPAnswer(vpAnswer(func(m map[string]any) { m["ct"] = b64n(maxShareCT) })); err != nil {
		t.Fatalf("đúng trần kích thước phải được nhận: %v", err)
	}
	cases := map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"thiếu epk":      {func(m map[string]any) { delete(m, "epk") }, "trả lời chỉ được có các trường"},
		"trường lạ":      {func(m map[string]any) { m["holder"] = "did:vnu:0x1" }, "trả lời chỉ được có các trường"},
		"epk 31 byte":    {func(m map[string]any) { m["epk"] = b64n(31) }, "epk phải 32 byte"},
		"epk không phải": {func(m map[string]any) { m["epk"] = "!!" }, "epk phải là base64"},
		"iv 11 byte":     {func(m map[string]any) { m["iv"] = b64n(11) }, "iv phải 12 byte"},
		"ct quá lớn":     {func(m map[string]any) { m["ct"] = b64n(maxShareCT + 1) }, "ngoài khoảng cho phép"},
		"v khác 1":       {func(m map[string]any) { m["v"] = float64(2) }, "v=1"},
		"alg lạ":         {func(m map[string]any) { m["alg"] = "none" }, "alg=A256GCM"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) { mustErr(t, assertVPAnswer(vpAnswer(c.edit)), 400, c.want) })
	}
}

// vpRequestServer: API không có CSDL; ca nào lọt qua phép kiểm đầu vào sẽ panic ở Store nil nên test này cũng giữ
// thứ tự "kiểm rẻ trước, CSDL sau".
func vpRequestServer(t *testing.T) (http.Handler, string) {
	t.Helper()
	cfg := &config.Config{JWTSecret: strings.Repeat("s", 48), AuthRateLimit: 1000}
	tok, err := auth.Sign(cfg.JWTSecret, time.Hour, issuerA, "did:vnu:"+issuerA, "holder")
	if err != nil {
		t.Fatal(err)
	}
	return (&API{Cfg: cfg, Chain: chain.New(cfg)}).Routes(), tok
}

func postJSON(t *testing.T, h http.Handler, path, token, body string) (int, string, http.Header) {
	t.Helper()
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var env struct {
		Error *string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	msg := ""
	if env.Error != nil {
		msg = *env.Error
	}
	return w.Code, msg, w.Header()
}

func TestVPRequestInputs(t *testing.T) {
	h, tok := vpRequestServer(t)
	base := vpRequestsPath
	good, _ := json.Marshal(vpAnswer(nil))
	cases := []struct {
		name, path, token, body string
		code                    int
		want                    string
	}{
		{"tạo khi chưa đăng nhập", base, "", `{}`, 401, "Chưa xác thực"},
		{"tạo: trường lạ", base, tok, `{"id":"` + vprID + `","readHash":"` + vprSecret + `","ttlSeconds":300,"aud":"did:vnu:0x1"}`, 400, "aud"},
		{"tạo: id ngắn", base, tok, `{"id":"abc","readHash":"` + vprSecret + `","ttlSeconds":300}`, 400, "id: phải đúng 22"},
		{"tạo: readHash sai", base, tok, `{"id":"` + vprID + `","readHash":"0x11","ttlSeconds":300}`, 400, "readHash"},
		{"tạo: quá 1 giờ", base, tok, `{"id":"` + vprID + `","readHash":"` + vprSecret + `","ttlSeconds":3601}`, 400, "60..3600"},
		{"tạo: dưới 60 giây", base, tok, `{"id":"` + vprID + `","readHash":"` + vprSecret + `","ttlSeconds":59}`, 400, "60..3600"},
		{"nộp: id sai", base + "/abc/answer", "", `{}`, 400, "id: phải đúng 22"},
		{"nộp: thiếu blob", base + "/" + vprID + "/answer", "", `{}`, 400, "blob: bắt buộc"},
		{"nộp: trường lạ", base + "/" + vprID + "/answer", "", `{"blob":` + string(good) + `,"holder":"x"}`, 400, "holder"},
		{"nộp: blob hỏng", base + "/" + vprID + "/answer", "", `{"blob":{"v":1}}`, 400, "trả lời chỉ được có"},
		{"đọc: bí mật sai dạng", base + "/" + vprID + "/read", "", `{"readSecret":"0x1"}`, 400, "readSecret"},
		{"đọc: trường lạ", base + "/" + vprID + "/read", "", `{"readSecret":"` + vprSecret + `","x":1}`, 400, "x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, msg, hd := postJSON(t, h, c.path, c.token, c.body)
			if code != c.code || !strings.Contains(msg, c.want) {
				t.Fatalf("HTTP %d %q, mong %d chứa %q", code, msg, c.code, c.want)
			}
			if hd.Get("Cache-Control") != "no-store" {
				t.Fatalf("thiếu Cache-Control: no-store (%q)", hd.Get("Cache-Control"))
			}
		})
	}
}

// Thăm dò trả lời không được xoá bản đệm danh sách quản trị (nếu không, mỗi vài giây lại đọc cả chuỗi); ghi khác thì có.
func TestVPRequestKeepsRosterCache(t *testing.T) {
	a := &API{}
	h := a.InvalidateRostersOnWrite(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	fill := func() { a.rosters().val = &chain.RosterSnapshot{} }
	fill()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", vpRequestsPath+"/"+vprID+"/read", nil))
	if a.rosters().val == nil {
		t.Fatal("đọc trả lời yêu cầu xác minh đã xoá bản đệm danh sách")
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/did/save", nil))
	if a.rosters().val != nil {
		t.Fatal("yêu cầu ghi khác phải xoá bản đệm danh sách")
	}
}
