package handlers

// 137.5 #1, #3, #6A: timeProblem / parseVCTime (thoi han VC), isDelegationCredential, InboxMarks tham so la.
// Ky vong lay tu dac ta docs/API.md (buoc "Van bang trong thoi han hieu luc") va frontend verify.ts:
// validFrom doc duoc && <= now; neu co validUntil (ke ca null) thi doc duoc && now < validUntil; "expired" uu tien.

import (
	"net/http/httptest"
	"testing"
	"time"
)

var tpNow = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

func TestParseVCTime(t *testing.T) {
	for _, c := range []struct {
		in   any
		ok   bool
		want time.Time
	}{
		{"2026-12-07T10:00:00Z", true, tpNow},
		{"2026-12-07T10:00:00.000Z", true, tpNow},
		{"2026-12-07T17:00:00+07:00", true, tpNow},
		{"2026-12-07", true, time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)},
		{"", false, time.Time{}},
		{"hom qua", false, time.Time{}},
		{"2026-13-45", false, time.Time{}},
		{nil, false, time.Time{}},
		{float64(1), false, time.Time{}},
	} {
		got, ok := parseVCTime(c.in)
		if ok != c.ok || (ok && !got.Equal(c.want)) {
			t.Errorf("parseVCTime(%#v) = %v,%v; mong %v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestTimeProblem(t *testing.T) {
	past := tpNow.Add(-24 * time.Hour).Format(time.RFC3339)
	future := tpNow.Add(24 * time.Hour).Format(time.RFC3339)
	nowS := tpNow.Format(time.RFC3339)
	for _, c := range []struct {
		name string
		doc  map[string]any
		want string
	}{
		{"validFrom qua khu, khong validUntil", map[string]any{"validFrom": past}, ""},
		{"validFrom dung bang now => dat", map[string]any{"validFrom": nowS}, ""},
		{"validFrom 1s sau now => chua toi ngay", map[string]any{"validFrom": tpNow.Add(time.Second).Format(time.RFC3339)}, "not-yet-valid"},
		{"validFrom tuong lai", map[string]any{"validFrom": future}, "not-yet-valid"},
		{"thieu validFrom", map[string]any{}, "not-yet-valid"},
		{"validFrom sai", map[string]any{"validFrom": "hom qua"}, "not-yet-valid"},
		{"validFrom khong phai chuoi", map[string]any{"validFrom": 123.0}, "not-yet-valid"},
		{"validFrom dang ngay thuan", map[string]any{"validFrom": "2026-12-07"}, ""},
		{"validUntil tuong lai", map[string]any{"validFrom": past, "validUntil": future}, ""},
		{"validUntil dang ngay thuan tuong lai", map[string]any{"validFrom": past, "validUntil": "2026-12-08"}, ""},
		{"validUntil dang ngay thuan da qua", map[string]any{"validFrom": past, "validUntil": "2026-12-07"}, "expired"},
		{"validUntil qua khu", map[string]any{"validFrom": past, "validUntil": past}, "expired"},
		{"validUntil dung bang now => het han", map[string]any{"validFrom": past, "validUntil": nowS}, "expired"},
		{"validUntil 1s sau now => dat", map[string]any{"validFrom": past, "validUntil": tpNow.Add(time.Second).Format(time.RFC3339)}, ""},
		{"validUntil null (co khoa) => het han", map[string]any{"validFrom": past, "validUntil": nil}, "expired"},
		{"validUntil sai => het han", map[string]any{"validFrom": past, "validUntil": "xxx"}, "expired"},
		{"validUntil khong phai chuoi => het han", map[string]any{"validFrom": past, "validUntil": 5.0}, "expired"},
		{"expired uu tien hon not-yet-valid", map[string]any{"validFrom": future, "validUntil": past}, "expired"},
		{"validUntil con han nhung thieu validFrom", map[string]any{"validUntil": future}, "not-yet-valid"},
	} {
		if got := timeProblem(c.doc, tpNow); got != c.want {
			t.Errorf("%s: timeProblem = %q, mong %q", c.name, got, c.want)
		}
	}
}

func TestIsDelegationCredential(t *testing.T) {
	for _, c := range []struct {
		name string
		obj  map[string]any
		want bool
	}{
		// Doi ky vong (THIET-KE-V3 muc 1: bo chung thu JSON phang): `type` la chuoi KHONG con duoc nhan.
		{"chuoi (dang cu, khong con doc)", map[string]any{"type": "VNUDelegationCredential"}, false},
		{"mang chi co no", map[string]any{"type": []any{"VNUDelegationCredential"}}, true},
		{"mang VC 2.0", map[string]any{"type": []any{"VerifiableCredential", "VNUDelegationCredential"}}, true},
		{"mang khong chua", map[string]any{"type": []any{"VerifiableCredential", "VNUDegreeCredential"}}, false},
		{"mang rong", map[string]any{"type": []any{}}, false},
		{"mang chua phan tu khong phai chuoi", map[string]any{"type": []any{1.0, nil}}, false},
		{"chuoi khac", map[string]any{"type": "VerifiableCredential"}, false},
		{"khac hoa/thuong", map[string]any{"type": "vnudelegationcredential"}, false},
		{"khong co type", map[string]any{"name": "x"}, false},
		{"type la so", map[string]any{"type": 5.0}, false},
		{"type la doi tuong", map[string]any{"type": map[string]any{"a": "VNUDelegationCredential"}}, false},
	} {
		if got := isDelegationCredential(c.obj); got != c.want {
			t.Errorf("%s: = %v, mong %v", c.name, got, c.want)
		}
	}
}

// Tham so la bi tu choi TRUOC khi cham CSDL (a.Store = nil o day: cham la panic).
func TestInboxMarksRejectsUnknownParam(t *testing.T) {
	a := &API{}
	for _, q := range []string{"?x=1", "?after=0", "?address=0xabc", "?="} {
		err := a.InboxMarks(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/inbox/marks"+q, nil))
		key := q[1:]
		if i := indexByte(key, '='); i >= 0 {
			key = key[:i]
		}
		mustErr(t, err, 400, "Tham số không được nhận: "+key)
	}
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}
