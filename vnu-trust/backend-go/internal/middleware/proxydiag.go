package middleware

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

// Nhật ký chẩn đoán: xem proxy của nhà cung cấp thực sự gửi gì để chỉnh TRUST_PROXY_HOPS và
// CLIENT_IP_HEADER. Vài dòng cho mỗi "hình dạng" tiêu đề, có trần tổng, IP che bớt.

const diagPerShape = 3

type proxyDiag struct {
	mu    sync.Mutex
	seen  map[string]int
	lines int
}

// maskIP giữ hai nhóm đầu.
func maskIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "không phải IP"
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.x.x", b[0], b[1])
	}
	b := a.As16()
	return fmt.Sprintf("%x:%x::x", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]))
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func internalIP(s string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// matchIn: -2 không có tiêu đề, -1 không trùng phần tử XFF nào, còn lại là vị trí trùng (từ 0).
func matchIn(value string, parts []string) int {
	if value == "" {
		return -2
	}
	for i, p := range parts {
		if strings.TrimSpace(p) == strings.TrimSpace(value) {
			return i
		}
	}
	return -1
}

func (d *proxyDiag) note(r *http.Request, hops, maxLines int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lines >= maxLines {
		return
	}
	parts := forwardedParts(r)
	chosen := ""
	if len(parts) > 0 {
		chosen = parts[forwardedIndex(len(parts), hops)]
	}
	internal := internalIP(chosen)
	cf := matchIn(r.Header.Get("CF-Connecting-IP"), parts)
	tc := matchIn(r.Header.Get("True-Client-IP"), parts)
	shape := fmt.Sprint(len(parts), internal, cf, tc)
	if d.seen == nil {
		d.seen = map[string]int{}
	}
	if d.seen[shape] >= diagPerShape {
		return
	}
	d.seen[shape]++
	d.lines++
	slog.Info("chẩn đoán proxy", "soPhanTuXFF", len(parts), "hops", hops, "duocChon", maskIP(chosen),
		"duocChonNoiBo", internal, "cfConnectingIP", cf, "trueClientIP", tc)
}
