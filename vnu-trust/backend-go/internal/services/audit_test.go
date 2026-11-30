package services

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ---- 9. auditRowHash (audit.go:92-107) ----
// Vector tính ĐỘC LẬP bằng backend TypeScript: sha3_256Hex({prev, actor, action, target, detail, at})
// của backend/src/services/ipfs.service.ts (canonicalize khoá sắp xếp + SHA3-256), gọi qua
//   backend/node_modules/.bin/tsx (import { sha3_256Hex } từ src/services/ipfs.service) ngày 30/11/2026.
// Không tính lại bằng Go: giá trị nhúng bên dưới là output của Node.

func TestAuditRowHashVectors(t *testing.T) {
	zero := auditZeroHash
	tgt := "vc-12345678"
	short := "t"
	cases := []struct {
		name   string
		prev   string
		actor  string
		action string
		target *string
		detail string // JSON; đi vòng unmarshal như Audit() trước khi băm
		at     time.Time
		want   string
	}{
		{"prev=zero, target nil, detail rong, ms=4", zero, "0xabc", "vc.issue", nil, `{}`,
			time.Date(2026, 11, 30, 1, 2, 3, 4_000_000, time.UTC),
			"0xfec70b2474e530240962b742bcf033bfe515028f4b11942efdda07d2f46f1e36"},
		{"prev khac, target co, detail long nhau khoa chua sap", "0x" + strings.Repeat("11", 32),
			"0xabc", "vc.revoke", &tgt, `{"b":2,"a":{"z":1,"y":[3,"x"]},"c":null}`,
			time.Date(2026, 11, 30, 1, 2, 3, 0, time.UTC),
			"0x7d5a206cee0091b3bf551038b2dc000d6247c13d0a4a614f9821ba229012c78c"},
		{"unicode, so thuc, bool, ms=120", zero, "0xdef", "x", &short, `{"tiếng":"Việt","n":1.5,"t":true}`,
			time.Date(2026, 1, 2, 0, 0, 0, 120_000_000, time.UTC),
			"0x6558aee4ecea964642f16c507d25c17cfa857edce582e71a3630e2a4ec85332b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var d any
			if err := json.Unmarshal([]byte(c.detail), &d); err != nil {
				t.Fatal(err)
			}
			if got := auditRowHash(c.prev, c.actor, c.action, c.target, d, c.at); got != c.want {
				t.Fatalf("got %s\nwant %s", got, c.want)
			}
		})
	}
}

func TestAuditRowHashSensitivity(t *testing.T) {
	at := time.Date(2026, 11, 30, 1, 2, 3, 4_000_000, time.UTC)
	base := auditRowHash(auditZeroHash, "a", "x", nil, map[string]any{}, at)
	tgt := "t"
	empty := ""
	if auditRowHash(auditZeroHash, "a", "x", &tgt, map[string]any{}, at) == base {
		t.Error("target phai anh huong")
	}
	// target nil ≠ target "" (Audit() đổi "" thành nil TRƯỚC khi băm; hàm này không làm).
	if auditRowHash(auditZeroHash, "a", "x", &empty, map[string]any{}, at) == base {
		t.Error("nil va chuoi rong phai khac nhau")
	}
	if auditRowHash(auditZeroHash, "a", "x", nil, map[string]any{}, at.Add(time.Millisecond)) == base {
		t.Error("lech 1 ms phai doi bam")
	}
	// Múi giờ không ảnh hưởng: luôn UTC.
	loc := time.FixedZone("x", 7*3600)
	if auditRowHash(auditZeroHash, "a", "x", nil, map[string]any{}, at.In(loc)) != base {
		t.Error("cung thoi diem khac mui gio phai ra cung bam")
	}
	// Dưới mili giây bị cắt khi định dạng (khớp Date#toISOString).
	if auditRowHash(auditZeroHash, "a", "x", nil, map[string]any{}, at.Add(900*time.Microsecond)) != base {
		t.Error("duoi mili giay khong duoc anh huong")
	}
	if auditRowHash("0x"+"1"+auditZeroHash[3:], "a", "x", nil, map[string]any{}, at) == base {
		t.Error("prev phai anh huong")
	}
	if auditRowHash(auditZeroHash, "b", "x", nil, map[string]any{}, at) == base || auditRowHash(auditZeroHash, "a", "y", nil, map[string]any{}, at) == base {
		t.Error("actor/action phai anh huong")
	}
	// Thứ tự khoá trong detail không ảnh hưởng (tuần tự hoá tất định).
	var d1, d2 any
	_ = json.Unmarshal([]byte(`{"a":1,"b":2}`), &d1)
	_ = json.Unmarshal([]byte(`{"b":2,"a":1}`), &d2)
	if auditRowHash(auditZeroHash, "a", "x", nil, d1, at) != auditRowHash(auditZeroHash, "a", "x", nil, d2, at) {
		t.Error("thu tu khoa detail khong duoc anh huong")
	}
	if !regexp.MustCompile(`^0x[0-9a-f]{64}$`).MatchString(base) {
		t.Errorf("dinh dang: %s", base)
	}
	if len(auditZeroHash) != 66 || auditTimeLayout != "2006-01-02T15:04:05.000Z" {
		t.Error("hang so audit doi")
	}
}
