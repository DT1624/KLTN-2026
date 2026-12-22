package handlers

import (
	"testing"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
)

// ---- 4. vcCanApply / vcBitState (vcstatus.go) ----
// Doi ky vong (v3): batchChangedIndices + anyToInt + chainStateOf bi go. Su kien StatusChangedEvent doc o
// chain.StatusChangedEvent (kiem bang giao dich that o chain/v3_fixture_test.go, TestV3EventsFromRealTransactions);
// trang thai chi so doc tu lat bit cua get_batch_status (vcBitState) thay vi get_status_list 16 KB.
// Dac ta: THIET-KE-V3 muc 3.3-3.4.

func TestCanApply(t *testing.T) {
	// status_list: da thu hoi thi bo qua moi hanh dong; thu hoi ap duoc len active VA suspended;
	// tam ngung chi ap len active.
	cases := []struct {
		status, target string
		want           bool
	}{
		{"revoked", "revoked", false}, {"revoked", "suspended", false},
		{"active", "revoked", true}, {"suspended", "revoked", true},
		{"active", "suspended", true}, {"suspended", "suspended", false},
	}
	for _, c := range cases {
		if got := vcCanApply(&db.Credential{Status: c.status}, c.target); got != c.want {
			t.Errorf("vcCanApply(%s -> %s) = %v, mong %v", c.status, c.target, got, c.want)
		}
	}
}

// batch dung lo [start, start+count) voi cac chi so tuyet doi duoc bat bit thu hoi / tam ngung.
func batchWith(start, count int64, rev, sus []int64) *chain.BatchStatus {
	n := int((count + 7) / 8)
	mk := func(idx []int64) []byte {
		b := make([]byte, n)
		for _, i := range idx {
			j := i - start
			b[j>>3] |= 0x80 >> (uint(j) & 7)
		}
		return b
	}
	return &chain.BatchStatus{Exists: true, Start: start, Count: count, RevokedBits: mk(rev), SuspendedBits: mk(sus)}
}

func TestVCBitState(t *testing.T) {
	const na = "không đọc được"
	if got := vcBitState(nil, 3); got != na {
		t.Errorf("khong co lo: %s", got)
	}
	if got := vcBitState(&chain.BatchStatus{Exists: false}, 3); got != na {
		t.Errorf("goc la: %s", got)
	}
	b := batchWith(10, 8, []int64{11}, []int64{12, 13})
	b.RevokedBits[0] |= 0x80 >> 3 // chi so 13 vua thu hoi vua tam ngung
	for idx, want := range map[int]string{10: "active", 11: "revoked", 12: "suspended", 13: "revoked", 17: "active"} {
		if got := vcBitState(b, idx); got != want {
			t.Errorf("chi so %d: %s, mong %s", idx, got, want)
		}
	}
	// ngoai dai [10, 18): khong bao gio "active"
	for _, idx := range []int{9, 18, 0} {
		if got := vcBitState(b, idx); got != na {
			t.Errorf("chi so %d ngoai dai: %s, mong %s", idx, got, na)
		}
	}
	// Bit cua chi so lang gieng khong anh huong.
	if got := vcBitState(batchWith(0, 8, []int64{4}, nil), 3); got != "active" {
		t.Errorf("bit lang gieng: %s", got)
	}
}
