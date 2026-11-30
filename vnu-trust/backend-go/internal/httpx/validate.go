package httpx

import (
	"regexp"
	"strings"
	"time"
)

// Các biểu thức kiểm tra phải khớp với src/utils/validate.ts của backend TypeScript,
// để hai backend từ chối cùng một tập dữ liệu xấu.
var (
	reAddress   = regexp.MustCompile(`^0x[0-9a-fA-F]{1,64}$`)
	reHash32    = regexp.MustCompile(`^(0x)?[0-9a-fA-F]{64}$`)
	reTxHash    = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)
	reSignature = regexp.MustCompile(`^(0x)?[0-9a-fA-F]{128}$`)
	reCID       = regexp.MustCompile(`^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{58,})$`)
	reDID       = regexp.MustCompile(`^did:[a-zA-Z0-9]+:[\w.:%-]+$`)

	// z.string().datetime() của zod 3.25 (mặc định): chỉ nhận kết thúc `Z` (không có offset),
	// giây và phần thập phân giây tuỳ chọn, có kiểm ngày theo năm nhuận.
	reDatetime = regexp.MustCompile(`^((\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|` +
		`\d{4}-((0[13578]|1[02])-(0[1-9]|[12]\d|3[01])|(0[469]|11)-(0[1-9]|[12]\d|30)|(02)-(0[1-9]|1\d|2[0-8])))` +
		`T([01]\d|2[0-3]):[0-5]\d(:[0-5]\d(\.\d+)?)?Z$`)

	// Dạng không có giây: "…T10:00Z" — Go cần giây nên chèn ":00" trước khi phân tích.
	reDatetimeNoSec = regexp.MustCompile(`T\d\d:\d\dZ$`)
)

// Datetime kiểm chuỗi thời điểm như z.string().datetime() bên TypeScript: ISO 8601 kết thúc
// `Z`. Offset (`+07:00`) bị từ chối. ok=false nếu sai định dạng.
func Datetime(v string) (time.Time, bool) {
	if !reDatetime.MatchString(v) {
		return time.Time{}, false
	}
	if reDatetimeNoSec.MatchString(v) {
		v = v[:len(v)-1] + ":00Z"
	}
	t, err := time.Parse(time.RFC3339, v)
	return t, err == nil
}

// Address chuẩn hoá về DẠNG DUY NHẤT 0x + 64 hex chữ thường, giống zAddress bên
// TypeScript. Chỉ hạ chữ thường là không đủ: "0xede7…" (rút gọn của root
// 0x0ede7…) lọt UNIQUE vì khác chuỗi, trong khi chuỗi lại coi nó là root (S-01).
func Address(v, field string) (string, error) {
	v = strings.TrimSpace(v)
	if !reAddress.MatchString(v) {
		return "", BadRequest("%s: địa chỉ ví không hợp lệ", field)
	}
	h := strings.ToLower(v[2:])
	return "0x" + strings.Repeat("0", 64-len(h)) + h, nil
}

func Hash32(v, field string) (string, error) {
	v = strings.TrimSpace(v)
	if !reHash32.MatchString(v) {
		return "", BadRequest("%s: hash phải là 32 byte (64 ký tự hex)", field)
	}
	v = strings.ToLower(v)
	if !strings.HasPrefix(v, "0x") {
		v = "0x" + v
	}
	return v, nil
}

var (
	reInboxTag = regexp.MustCompile(`^0x[0-9a-f]{32}$`)
	reAckHex   = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
)

// InboxTag: thẻ hộp thư "0x" + 32 hex chữ thường (D1), không chuẩn hoá.
func InboxTag(v, field string) (string, error) {
	if !reInboxTag.MatchString(v) {
		return "", BadRequest("%s: phải là 0x + 32 ký tự hex chữ thường", field)
	}
	return v, nil
}

// AckHex: bí mật ack hoặc băm của nó, "0x" + 64 hex chữ thường (D2/D3), không chuẩn hoá.
func AckHex(v, field string) (string, error) {
	if !reAckHex.MatchString(v) {
		return "", BadRequest("%s: phải là 0x + 64 ký tự hex chữ thường", field)
	}
	return v, nil
}

func TxHash(v, field string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if !reTxHash.MatchString(v) {
		return "", BadRequest("%s: txHash phải là 0x + 64 ký tự hex", field)
	}
	return v, nil
}

func PublicKey(v, field string) (string, error) { return Hash32(v, field) }

func Signature(v, field string) (string, error) {
	v = strings.TrimSpace(v)
	if !reSignature.MatchString(v) {
		return "", BadRequest("%s: chữ ký Ed25519 phải là 64 byte", field)
	}
	v = strings.ToLower(v)
	if !strings.HasPrefix(v, "0x") {
		v = "0x" + v
	}
	return v, nil
}

func CID(v, field string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", BadRequest("%s: CID không được rỗng", field)
	}
	if !reCID.MatchString(v) {
		return "", BadRequest("%s: CID không đúng định dạng IPFS", field)
	}
	return v, nil
}

func DID(v, field string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) == 0 || len(v) > 256 || !reDID.MatchString(v) {
		return "", BadRequest("%s: DID không đúng định dạng", field)
	}
	return v, nil
}

// reEmail: phần còn lại của biểu thức email của zod 3 (không phân biệt hoa thường); hai điều kiện
// nhìn trước của zod (không bắt đầu bằng '.', không có "..") được kiểm riêng trong ValidEmail vì RE2 không có lookahead.
var reEmail = regexp.MustCompile(`(?i)^[a-z0-9_'+\-.]*[a-z0-9_+\-]@([a-z0-9][a-z0-9\-]*\.)+[a-z]{2,}$`)

// ValidEmail kiểm định dạng email như z.string().email() bên TypeScript.
func ValidEmail(v string) bool {
	return !strings.HasPrefix(v, ".") && !strings.Contains(v, "..") && reEmail.MatchString(v)
}

var validRoles = map[string]bool{"root": true, "admin": true, "issuer": true, "holder": true, "verifier": true}

func Role(v, field string) (string, error) {
	v = strings.TrimSpace(strings.ToLower(v))
	if !validRoles[v] {
		return "", BadRequest("%s: vai trò phải là root, admin, issuer, holder hoặc verifier", field)
	}
	return v, nil
}

// VCType kiểm loại của MỘT văn bằng: đúng một bit trong 6 bit đã định nghĩa
// (1, 2, 4, …, 32). Contract từ chối vc_type nhiều bit (E_INVALID_VC_TYPE).
// Khác với vcTypeMask của issuer — mask được nhiều bit (1..63).
func VCType(v int, field string) (int, error) {
	if v < 1 || v > 32 || v&(v-1) != 0 {
		return 0, BadRequest("%s: vcType phải là đúng một loại văn bằng (1, 2, 4, 8, 16 hoặc 32)", field)
	}
	return v, nil
}
