package handlers

// Moi truong test CO CSDL (Postgres tam, xem pg_test.go) di qua ROUTER that: RequireAuth -> RequireRole /
// RequireOnChainRole -> handler -> Store, voi fullnode gia (fakeFullnode) tra JSON THAT cua tests/fixtures.
// Dac ta: docs/API.md (G2/G3 v3), .run/145/p2-ban-do-go.md, docs/KE-HOACH-2026-12-22.md muc 2.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/services"
)

// v3Pkg: goi cua fixture v3-chain (world.json); msPkg: goi cua fixture multisig.
const (
	v3Pkg = "0xa955dd266babddd4d5a9415360eb2e796772d399aea8d67104f421028b9d4986"
	msPkg = "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01"
)

type env struct {
	t     *testing.T
	a     *API
	f     *fakeFullnode
	h     http.Handler
	st    *services.Store
	token map[string]string
	// keyed: dia chi da ghi danh bang e.entity (khoa cong khai gia, khong suy ra dia chi). Chuoi gia tra
	// auth_key = dia chi suy tu khoa gia do, nhu chuoi that cua tai khoan chua doi khoa (tuyen GHI nay so khoa phien
	// voi auth_key hien hanh, 145.81). Tai khoan ghi danh bang khoa that (p4Env, rotEnv) khong qua e.entity nen giu nguyen.
	keyed *sync.Map
}

// fakePub la khoa cong khai gia cua e.entity (xem entity).
func fakePub(addr string) string {
	return "0x" + hex.EncodeToString(append([]byte(addr), make([]byte, 32)...)[:32])
}

func newEnv(t *testing.T, pkg string, views map[string]viewFn) *env {
	t.Helper()
	st := testStore(t)
	keyed := &sync.Map{}
	if gi, ok := views["get_identity"]; ok {
		wrapped := map[string]viewFn{}
		for k, v := range views {
			wrapped[k] = v
		}
		wrapped["get_identity"] = func(args []any) (int, any) {
			code, body := gi(args)
			a, _ := args[0].(string)
			arr, isArr := body.([]any)
			if _, k := keyed.Load(a); code != 200 || !isArr || len(arr) != 1 || !k {
				return code, body
			}
			rec, ok := arr[0].(map[string]any)
			if !ok || rec["has_did"] != true {
				return code, body // dia chi la (khong DID): khong co auth_key de so
			}
			cp := map[string]any{}
			for k2, v := range rec {
				cp[k2] = v
			}
			cp["auth_key"] = auth.DeriveAddress(fakePub(a))
			return code, []any{cp}
		}
		views = wrapped
	}
	f := newFakeFullnode(t, views)
	cfg := &config.Config{ContractAddress: pkg, ChainFullnode: f.srv.URL, VerifyOnChain: true, ChainID: 250,
		JWTSecret: strings.Repeat("s", 48), JWTExpiry: time.Hour, AuthRateLimit: 100000, RateLimitPerMin: 100000, DIDMethod: "did:vnu"}
	a := &API{Cfg: cfg, Store: st, Chain: chain.New(cfg)}
	return &env{t: t, a: a, f: f, h: a.Routes(), st: st, token: map[string]string{}, keyed: keyed}
}

func asString(v any) string { s, _ := v.(string); return s }

// entity ghi mot tai khoan vao chi muc (khoa cong khai tuy y: phien dung dau van tay khoa, khong suy dia chi).
func (e *env) entity(addr, role string) *db.Entity {
	e.t.Helper()
	pub := fakePub(addr)
	if e.keyed != nil { // offlineEnv va moi truong khac khong co fullnode gia
		e.keyed.Store(addr, true)
	}
	en, err := e.st.RegisterEntity(ctx(), services.RegisterEntityInput{Address: addr, PublicKeyHex: pub,
		DID: "did:vnu:" + addr, Role: role, Label: "thu-" + addr[2:8]})
	if err != nil {
		e.t.Fatal(err)
	}
	tok, err := auth.Sign(e.a.Cfg.JWTSecret, time.Hour, addr, en.DID, role, pub)
	if err != nil {
		e.t.Fatal(err)
	}
	e.token[addr] = tok
	return en
}

// do goi mot tuyen voi tu cach `as` (rong = khong dang nhap). Tra ma, thong diep loi (rong neu thanh cong) va data.
func (e *env) do(method, path, as, body string) (int, string, json.RawMessage) {
	e.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if as != "" {
		tok, ok := e.token[as]
		if !ok {
			e.t.Fatalf("chua tao entity %s", as)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var env struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
		Error   *string         `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		e.t.Fatalf("than khong phai JSON (%d): %s", w.Code, w.Body.String())
	}
	msg := ""
	if env.Error != nil {
		msg = *env.Error
	}
	return w.Code, msg, env.Data
}

// want kiem ma + thong diep chua sub (bai hoc #2: khong chi ma).
func (e *env) want(code int, sub, method, path, as, body string) json.RawMessage {
	e.t.Helper()
	got, msg, data := e.do(method, path, as, body)
	if got != code || !strings.Contains(msg, sub) {
		e.t.Fatalf("%s %s: %d %q, mong %d chua %q", method, path, got, msg, code, sub)
	}
	return data
}

// fxTxJSON doc giao dich THAT (phan "response" neu co) o tests/fixtures/<rel> thanh map de sua.
func fxTxJSON(t *testing.T, rel string) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../../../tests/fixtures/" + rel)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if r, ok := m["response"].(map[string]any); ok {
		return r
	}
	return m
}

func putTx(t *testing.T, f *fakeFullnode, tx map[string]any) string {
	t.Helper()
	b, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	f.setTx(tx["hash"].(string), string(b))
	return tx["hash"].(string)
}

// eventOf tra du lieu cua su kien dau tien co hau to type.
func eventOf(t *testing.T, tx map[string]any, suffix string) map[string]any {
	t.Helper()
	for _, ev := range tx["events"].([]any) {
		m := ev.(map[string]any)
		if strings.HasSuffix(m["type"].(string), suffix) {
			return m["data"].(map[string]any)
		}
	}
	t.Fatalf("giao dich khong co su kien %s", suffix)
	return nil
}

var _ = bytes.NewReader
