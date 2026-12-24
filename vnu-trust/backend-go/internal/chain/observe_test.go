package chain

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

type fakeTripper func(*http.Request) (*http.Response, error)

func (f fakeTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestObservedTransport(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name string
		code int
		err  error
		ctx  context.Context
		want []bool
	}{
		{"200", 200, nil, context.Background(), []bool{false}},
		{"400 không phải lỗi nút", 400, nil, context.Background(), []bool{false}},
		{"404 không phải lỗi nút", 404, nil, context.Background(), []bool{false}},
		{"429", 429, nil, context.Background(), []bool{true}},
		{"500", 500, nil, context.Background(), []bool{true}},
		{"503", 503, nil, context.Background(), []bool{true}},
		{"lỗi mạng", 0, errors.New("mạng"), context.Background(), []bool{true}},
		{"bên gọi tự huỷ: không đếm", 0, context.Canceled, canceled, nil},
	} {
		var seen []bool
		tr := observedTransport{
			next: fakeTripper(func(*http.Request) (*http.Response, error) {
				if c.err != nil {
					return nil, c.err
				}
				return &http.Response{StatusCode: c.code, Body: http.NoBody}, nil
			}),
			observe: func(failed bool) { seen = append(seen, failed) },
		}
		req, err := http.NewRequestWithContext(c.ctx, "GET", "http://x/v1", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.RoundTrip(req)
		if err == nil {
			res.Body.Close()
		}
		if len(seen) != len(c.want) || (len(seen) == 1 && seen[0] != c.want[0]) {
			t.Errorf("%s: đếm %v, mong %v", c.name, seen, c.want)
		}
	}
}
