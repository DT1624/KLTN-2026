package handlers

import (
	"reflect"
	"testing"

	"github.com/vnu-trust/backend-go/internal/db"
)

// ---- 4. batchChangedIndices / anyToInt / canApply / chainStateOf (review.go:81-146) ----
// Nguồn kỳ vọng: contracts-v2/sources/status_list.move — StatusChangedEvent{issuer: address,
// action: u8, changed: vector<u64>, skipped, reason, by, at}; ACTION_REVOKE = 0, ACTION_SUSPEND = 1.

const statusEvType = "0xaa::status_list::StatusChangedEvent"

func TestBatchChangedIndicesFromEvent(t *testing.T) {
	a, _ := newChainAPI(t, nil)
	ev := func(issuer string, action any, changed any) map[string]any {
		return map[string]any{"issuer": issuer, "action": action, "changed": changed, "skipped": []any{}, "reason": "0x", "by": issuer, "at": "1"}
	}
	// Fullnode trả u64 dạng CHUỖI, u8 dạng SỐ; issuer có thể ở dạng rút gọn.
	got, err := a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", float64(0), []any{"3", "7", "131071"})), issuerA, "revoke")
	if err != nil {
		t.Fatal(err)
	}
	if want := map[int]bool{3: true, 7: true, 131071: true}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// suspend ⇒ action 1.
	if got, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", float64(1), []any{"9"})), issuerA, "suspend"); err != nil || !got[9] || len(got) != 1 {
		t.Fatalf("suspend: %v %v", got, err)
	}
	// action dạng chuỗi cũng được chấp nhận (anyToInt).
	if _, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", "0", []any{"1"})), issuerA, "revoke"); err != nil {
		t.Fatalf("action chuoi: %v", err)
	}
	// Danh sách rỗng: sự kiện hợp lệ, tập rỗng (cả lô bị bỏ qua) — không phải lỗi ở đây.
	if got, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", float64(0), []any{})), issuerA, "revoke"); err != nil || len(got) != 0 {
		t.Fatalf("rong: %v %v", got, err)
	}
	// Phần tử không phải số bị bỏ qua, không làm hỏng.
	if got, _ = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", float64(0), []any{"5", "abc", nil, true})), issuerA, "revoke"); len(got) != 1 || !got[5] {
		t.Fatalf("phan tu rac: %v", got)
	}

	const mismatch = "StatusChangedEvent không khớp danh sách issuer hoặc hành động của giao dịch"
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xb2", float64(0), []any{"3"})), issuerA, "revoke") // issuer khác
	mustErr(t, err, 400, mismatch)
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", float64(1), []any{"3"})), issuerA, "revoke") // action sai
	mustErr(t, err, 400, mismatch)
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", float64(0), []any{"3"})), issuerA, "suspend") // action sai chiều kia
	mustErr(t, err, 400, mismatch)
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", float64(2), []any{"3"})), issuerA, "revoke") // reinstate không được coi là revoke
	mustErr(t, err, 400, mismatch)
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", nil, []any{"3"})), issuerA, "revoke") // action không đọc được
	mustErr(t, err, 400, mismatch)
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("khong-hop-le", float64(0), []any{"3"})), issuerA, "revoke")
	mustErr(t, err, 400, mismatch)

	const none = "Giao dịch không phát StatusChangedEvent"
	_, err = a.batchChangedIndices(txWithEvent(t, "0xaa::status_list::Khac", ev("0xa1", float64(0), []any{"3"})), issuerA, "revoke")
	mustErr(t, err, 400, none)
	_, err = a.batchChangedIndices(txWithEvent(t, "0xbb::status_list::StatusChangedEvent", ev("0xa1", float64(0), []any{"3"})), issuerA, "revoke") // gói khác
	mustErr(t, err, 400, none)
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev("0xa1", float64(0), "khong-phai-mang")), issuerA, "revoke")
	mustErr(t, err, 400, none)
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, map[string]any{"issuer": "0xa1", "action": float64(0)}), issuerA, "revoke") // thiếu changed
	mustErr(t, err, 400, none)
}

func TestAnyToInt(t *testing.T) {
	ok := []struct {
		in   any
		want int64
	}{{float64(0), 0}, {float64(255), 255}, {"0", 0}, {"131071", 131071}, {"-3", -3}}
	for _, c := range ok {
		if n, good := anyToInt(c.in); !good || n != c.want {
			t.Errorf("anyToInt(%#v) = %d,%v", c.in, n, good)
		}
	}
	for _, in := range []any{nil, "", "abc", "1.5", true, []any{}, map[string]any{}} {
		if _, good := anyToInt(in); good {
			t.Errorf("anyToInt(%#v) lẽ ra không đọc được", in)
		}
	}
}

func TestCanApply(t *testing.T) {
	// status_list::can_apply: đã thu hồi thì bỏ qua mọi hành động; thu hồi áp được lên active VÀ
	// suspended; tạm ngưng chỉ áp lên active.
	cases := []struct {
		status, target string
		want           bool
	}{
		{"revoked", "revoked", false}, {"revoked", "suspended", false},
		{"active", "revoked", true}, {"suspended", "revoked", true},
		{"active", "suspended", true}, {"suspended", "suspended", false},
	}
	for _, c := range cases {
		if got := canApply(&db.Credential{Status: c.status}, c.target); got != c.want {
			t.Errorf("canApply(%s -> %s) = %v, mong %v", c.status, c.target, got, c.want)
		}
	}
}

func TestChainStateOf(t *testing.T) {
	clean := make([]byte, 16384)
	set := func(i int) []byte { b := make([]byte, 16384); b[i>>3] |= 0x80 >> (uint(i) & 7); return b }
	if got := chainStateOf(nil, clean, 3); got != "không đọc được" {
		t.Errorf("rev nil: %s", got)
	}
	if got := chainStateOf(clean, nil, 3); got != "không đọc được" {
		t.Errorf("sus nil: %s", got)
	}
	if got := chainStateOf(clean, clean, 3); got != "active" {
		t.Errorf("sach: %s", got)
	}
	if got := chainStateOf(set(3), clean, 3); got != "revoked" {
		t.Errorf("rev: %s", got)
	}
	if got := chainStateOf(clean, set(3), 3); got != "suspended" {
		t.Errorf("sus: %s", got)
	}
	if got := chainStateOf(set(3), set(3), 3); got != "revoked" {
		t.Errorf("revoked phai uu tien: %s", got)
	}
	if got := chainStateOf(set(4), clean, 3); got != "active" {
		t.Errorf("bit lang gieng khong duoc anh huong: %s", got)
	}
}
