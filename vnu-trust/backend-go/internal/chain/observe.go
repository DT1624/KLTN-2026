package chain

import (
	"context"
	"errors"
	"net/http"
)

// Đếm lời gọi fullnode cho trang giám sát bằng cách bọc transport: mỗi lần gọi HTTP thật (kể cả lần thử lại) đi qua
// đây một lần, không phải chạm vào đường rpc.

type observedTransport struct {
	next    http.RoundTripper
	observe func(failed bool)
}

func (t observedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.next.RoundTrip(req)
	switch {
	case err == nil:
		t.observe(res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500)
	case !errors.Is(req.Context().Err(), context.Canceled): // bên gọi tự huỷ thì không phải lỗi của fullnode
		t.observe(true)
	}
	return res, err
}

// ObserveRPC gắn bộ đếm; gọi một lần trước khi client được dùng song song.
func (c *Client) ObserveRPC(observe func(failed bool)) {
	next := c.http.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	c.http.Transport = observedTransport{next: next, observe: observe}
}
