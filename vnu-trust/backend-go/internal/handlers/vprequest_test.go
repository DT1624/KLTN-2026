package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/services"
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
	tok, err := auth.Sign(cfg.JWTSecret, time.Hour, issuerA, "did:vnu:"+issuerA, "holder", "")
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

func TestVPOpenCount(t *testing.T) {
	var c vpOpenCount
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	for i := range maxOpenVPRequests {
		if !c.reserve("a", fmt.Sprint("a", i), now, now.Add(time.Duration(i+1)*time.Minute)) {
			t.Fatalf("yêu cầu thứ %d phải được nhận", i+1)
		}
	}
	if c.reserve("a", "x", now, now.Add(time.Minute)) {
		t.Fatal("quá trần phải bị từ chối")
	}
	if !c.reserve("b", "b0", now, now.Add(time.Minute)) {
		t.Fatal("tài khoản khác không bị ảnh hưởng")
	}
	c.release("a49")
	if !c.reserve("a", "doc-xong", now, now.Add(time.Hour)) {
		t.Fatal("hộp đã đọc xong thì phải trả chỗ: người hỏi nhiều ứng viên không bị chặn nhầm")
	}
	if c.reserve("a", "x", now, now.Add(time.Hour)) {
		t.Fatal("chỉ trả đúng một chỗ")
	}
	if !c.reserve("a", "het-han", now.Add(time.Minute), now.Add(time.Hour)) {
		t.Fatal("một yêu cầu hết hạn thì phải có chỗ lại")
	}
	if _, ok := c.open["b0"]; ok {
		t.Fatal("hộp hết hạn của tài khoản khác phải được bỏ khỏi bộ nhớ")
	}
	if c.reserve("c", "doc-xong", now, now.Add(time.Minute)); c.open["doc-xong"].address != "a" {
		t.Fatal("mã trùng không được chiếm chỗ của người tạo trước")
	}
}

// fakePG: Postgres giả nói giao thức đơn giản, trả lời mọi câu lệnh bằng `reply`. Đủ để dựng nhánh "mã đã có" và "CSDL lỗi".
func fakePG(t *testing.T, reply func(sql string) pgproto3.BackendMessage) *services.Store {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := pgproto3.NewBackend(c, c)
				if _, err := b.ReceiveStartupMessage(); err != nil {
					return
				}
				b.Send(&pgproto3.AuthenticationOk{})
				b.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
				b.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
				for {
					b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
					if b.Flush() != nil {
						return
					}
					m, err := b.Receive()
					if err != nil {
						return
					}
					q, ok := m.(*pgproto3.Query)
					if !ok {
						return
					}
					b.Send(reply(q.String))
				}
			}()
		}
	}()
	pool, err := pgxpool.New(context.Background(), "postgres://x:x@"+ln.Addr().String()+"/x?sslmode=disable&default_query_exec_mode=simple_protocol")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close(); ln.Close() })
	return services.NewStore(&db.DB{Pool: pool})
}

func TestVPCreateFailureReleasesSlot(t *testing.T) {
	var reply pgproto3.BackendMessage
	// Chỉ lệnh tạo hộp nhận `reply`. Tra khoá phiên lúc xác thực luôn chạy được (không có hàng): lỗi ở đó thì yêu cầu dừng
	// trước khi giữ chỗ và ca này xanh vô nghĩa.
	var inserts atomic.Int32
	answer := func(sql string) pgproto3.BackendMessage {
		if !strings.Contains(sql, "INSERT INTO vp_requests") {
			return &pgproto3.CommandComplete{CommandTag: []byte("SELECT 0")}
		}
		inserts.Add(1)
		return reply
	}
	cfg := &config.Config{JWTSecret: strings.Repeat("s", 48), AuthRateLimit: 1000}
	a := &API{Cfg: cfg, Chain: chain.New(cfg), Store: fakePG(t, answer)}
	h := a.Routes()
	tok, err := auth.Sign(cfg.JWTSecret, time.Hour, issuerA, "did:vnu:"+issuerA, "holder", "")
	if err != nil {
		t.Fatal(err)
	}
	create := func(want int) {
		t.Helper()
		if code, msg, _ := postJSON(t, h, vpRequestsPath, tok, `{"id":"`+vprID+`","readHash":"`+vprSecret+`","ttlSeconds":300}`); code != want {
			t.Fatalf("HTTP %d %q, mong %d", code, msg, want)
		}
	}
	reply = &pgproto3.ErrorResponse{Severity: "ERROR", Code: "53100", Message: "day dia"}
	create(500)
	if inserts.Load() == 0 {
		t.Fatal("yêu cầu chưa tới lệnh tạo hộp: lỗi 500 đến từ chỗ khác")
	}
	if n := len(a.vpOpen.open); n != 0 {
		t.Fatalf("CSDL lỗi nên không có hộp nào được mở, vẫn còn chiếm %d chỗ", n)
	}
	reply = &pgproto3.CommandComplete{CommandTag: []byte("INSERT 0 1")}
	create(201)
	reply = &pgproto3.CommandComplete{CommandTag: []byte("INSERT 0 0")}
	create(409)
	if _, ok := a.vpOpen.open[vprID]; !ok {
		t.Fatal("mã trùng: chỗ của người tạo trước bị trả mất")
	}
}
