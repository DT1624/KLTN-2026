package httpx

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TASK 150.13: log không để lộ token chia sẻ và thẻ hộp thư.
func TestSpamSafePath(t *testing.T) {
	const tok = "abcdefSECRETSECRETSECRET"
	for in, want := range map[string]string{
		"/api/verify/share/" + tok:             "/api/verify/share/abcdef…",
		"/api/verify/share/" + tok + "/record": "/api/verify/share/abcdef…/record",
		"/api/holder/shares/" + tok:            "/api/holder/shares/abcdef…",
		"/api/inbox/0x1234567890abcdef/ack":    "/api/inbox/0x1234…/ack",
		"/api/inbox/ack-batch":                 "/api/inbox/ack-batch",
		"/api/did/resolve":                     "/api/did/resolve",
	} {
		if got := SafePath(in); got != want {
			t.Errorf("SafePath(%q) = %q, muốn %q", in, got, want)
		}
	}
}

func TestSpamRetryAfterHeader(t *testing.T) {
	for _, e := range []*Error{TooMany(7, "x"), Busy(7, "y")} {
		w := httptest.NewRecorder()
		Handler(func(_ http.ResponseWriter, _ *http.Request) error { return e }).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != e.Status || w.Header().Get("Retry-After") != "7" {
			t.Errorf("status %d Retry-After %q", w.Code, w.Header().Get("Retry-After"))
		}
	}
}
