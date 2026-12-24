// Package httpx chứa kiểu lỗi có mã HTTP và các tiện ích ghi phản hồi,
// giữ đúng một định dạng phong bì JSON giống hệt backend TypeScript.
package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Envelope struct {
	Success   bool    `json:"success"`
	Data      any     `json:"data"`
	Error     *string `json:"error"`
	Timestamp string  `json:"timestamp"`
}

// Error là lỗi nghiệp vụ mang theo mã HTTP.
type Error struct {
	Status  int
	Message string
	Code    string
	// RetryAfter: số giây gợi ý thử lại (429/503); 0 = không gửi tiêu đề.
	RetryAfter int
}

func (e *Error) Error() string { return e.Message }

func newError(status int, msg, code string) *Error {
	return &Error{Status: status, Message: msg, Code: code}
}

func BadRequest(format string, a ...any) *Error {
	return newError(http.StatusBadRequest, fmt.Sprintf(format, a...), "BAD_REQUEST")
}
func Unauthorized(msg string) *Error {
	if msg == "" {
		msg = "Chưa xác thực"
	}
	return newError(http.StatusUnauthorized, msg, "UNAUTHORIZED")
}
func Forbidden(format string, a ...any) *Error {
	return newError(http.StatusForbidden, fmt.Sprintf(format, a...), "FORBIDDEN")
}
func NotFound(format string, a ...any) *Error {
	return newError(http.StatusNotFound, fmt.Sprintf(format, a...), "NOT_FOUND")
}
func Conflict(format string, a ...any) *Error {
	return newError(http.StatusConflict, fmt.Sprintf(format, a...), "CONFLICT")
}
func Gone(format string, a ...any) *Error {
	return newError(http.StatusGone, fmt.Sprintf(format, a...), "GONE")
}
func TooLarge(format string, a ...any) *Error {
	return newError(http.StatusRequestEntityTooLarge, fmt.Sprintf(format, a...), "PAYLOAD_TOO_LARGE")
}
func Upstream(format string, a ...any) *Error {
	return newError(http.StatusBadGateway, fmt.Sprintf(format, a...), "UPSTREAM_ERROR")
}

// TooMany: người dùng vượt mức (429). Busy: hệ thống bận hoặc chạm trần tổng (503).
func TooMany(retryAfter int, format string, a ...any) *Error {
	return &Error{Status: http.StatusTooManyRequests, Message: fmt.Sprintf(format, a...), Code: "RATE_LIMITED", RetryAfter: retryAfter}
}
func Busy(retryAfter int, format string, a ...any) *Error {
	return &Error{Status: http.StatusServiceUnavailable, Message: fmt.Sprintf(format, a...), Code: "BUSY", RetryAfter: retryAfter}
}

// SafePath che token chia sẻ và thẻ hộp thư trong đường dẫn trước khi ghi log (giữ 6 ký tự đầu).
func SafePath(path string) string {
	parts := strings.Split(path, "/")
	for i := 1; i < len(parts); i++ {
		secret := parts[i-1] == "share" || parts[i-1] == "shares" ||
			(parts[i-1] == "inbox" && strings.HasPrefix(parts[i], "0x"))
		if secret && len(parts[i]) > 6 {
			parts[i] = parts[i][:6] + "…"
		}
	}
	return strings.Join(parts, "/")
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func OK(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Envelope{Success: true, Data: data, Timestamp: now()})
}

func Fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Envelope{Success: false, Error: &msg, Timestamp: now()})
}

// Handler là handler có thể trả lỗi, để không phải lặp lại việc ghi lỗi ở mọi nơi.
type Handler func(http.ResponseWriter, *http.Request) error

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := h(w, r); err != nil {
		var he *Error
		if e, ok := err.(*Error); ok {
			he = e
		} else {
			slog.Error("lỗi không lường trước", "path", SafePath(r.URL.Path), "err", err)
			he = newError(http.StatusInternalServerError, "Lỗi máy chủ", "INTERNAL")
		}
		if he.Status >= 500 {
			slog.Error(he.Message, "path", SafePath(r.URL.Path))
		} else {
			slog.Debug("từ chối yêu cầu", "path", SafePath(r.URL.Path), "msg", he.Message)
		}
		if he.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(he.RetryAfter))
		}
		Fail(w, he.Status, he.Message)
	}
}

// reNUL bắt chuỗi thoát \u0000 (không tính "\\u0000" — dấu \ đã được thoát).
// Postgres từ chối ký tự NUL trong TEXT và JSONB; để lọt xuống CSDL là 500.
var reNUL = regexp.MustCompile(`(^|[^\\])(\\\\)*\\u0000`)

// DecodeJSON đọc thân yêu cầu, chặn trường lạ và giới hạn kích thước.
// Mã lỗi khớp bản TypeScript: quá 2 MB → 413, JSON hỏng hoặc có NUL → 400.
func DecodeJSON(r *http.Request, dst any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 2<<20)) // 2 MB
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return TooLarge("Thân yêu cầu vượt quá 2 MB")
		}
		return BadRequest("Thân yêu cầu không đọc được: %v", err)
	}
	if reNUL.Match(raw) {
		return BadRequest("Dữ liệu không được chứa ký tự NUL (\\u0000)")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return BadRequest("Thân yêu cầu không đọc được: %v", err)
	}
	// Dữ liệu thừa sau giá trị JSON đầu (vd. `{..}{..}`) bị từ chối như express.json (400).
	if _, err := dec.Token(); err != io.EOF {
		return BadRequest("Thân yêu cầu không đọc được: dữ liệu thừa sau giá trị JSON")
	}
	return nil
}
