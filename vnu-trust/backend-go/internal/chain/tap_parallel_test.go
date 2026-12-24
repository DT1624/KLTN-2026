package chain

// TASK 150.13/150.14b: voi gas gui SONG SONG. Fullnode gia co trang thai cua tap_test.go (accept chi nhan dung seq ke tiep).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// holdCommits: giao dich duoc NHAN ngay nhung by_hash con "pending" toi khi goi release().
func (n *tapNode) holdCommits() (release func()) {
	var open atomic.Bool
	n.byHashHook = func(_ int, h string, w http.ResponseWriter) bool {
		if open.Load() {
			return false
		}
		_, _ = fmt.Fprintf(w, `{"type":"pending_transaction","hash":"%s"}`, h)
		return true
	}
	return func() { open.Store(true) }
}

func (n *tapNode) limitedTap(t *testing.T, inflight, queue int) *Tap {
	tp, c := n.newTap(t, "")
	c.cfg.Limits.TapMaxInflight, c.cfg.Limits.TapMaxQueue = inflight, queue
	tp, err := NewTap(c, tapSeed(9))
	if err != nil {
		t.Fatal(err)
	}
	return tp
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("cho qua han: %s", what)
}

func dripMany(t *testing.T, tp *Tap, n int) (chan error, *sync.WaitGroup) {
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := tp.Drip(tctx(t, 40*time.Second), tapRecipient, 1)
			errs <- err
		}()
	}
	return errs, &wg
}

func contiguous(t *testing.T, posts []uint64, from uint64) {
	t.Helper()
	for i, s := range posts {
		if s != from+uint64(i) {
			t.Fatalf("seq gui phai lien tuc khong trung tu %d: %v", from, posts)
		}
	}
}

func TestTapParallelInflightNoGapNoDup(t *testing.T) {
	n := newTapNode(t)
	n.seq = 7
	tp := n.limitedTap(t, 8, 100)
	release := n.holdCommits()
	errs, wg := dripMany(t, tp, 25)
	waitFor(t, "8 giao dich cung bay", func() bool { return len(n.postSeqs()) == 8 })
	time.Sleep(200 * time.Millisecond)
	if got := len(n.postSeqs()); got != 8 {
		t.Fatalf("vuot tran giao dich bay: %d", got)
	}
	release()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	posts := n.postSeqs()
	if len(posts) != 25 {
		t.Fatalf("25 drip phai dung 25 POST (khong gui hai lan): %v", posts)
	}
	contiguous(t, posts, 7)
}

func TestTapParallelExternalSequenceJumpWhileInflight(t *testing.T) {
	n := newTapNode(t)
	tp := n.limitedTap(t, 4, 100)
	release := n.holdCommits()
	errs, wg := dripMany(t, tp, 1)
	waitFor(t, "giao dich dau bay", func() bool { return len(n.postSeqs()) == 1 })
	n.mu.Lock()
	n.seq = 10 // vi voi bi dung o noi khac trong luc con giao dich bay
	n.mu.Unlock()
	errs2, wg2 := dripMany(t, tp, 3)
	waitFor(t, "lan gui lech", func() bool { return len(n.postSeqs()) >= 2 })
	time.Sleep(200 * time.Millisecond)
	if got := len(n.postSeqs()); got != 2 {
		t.Fatalf("lech seq khi con bay phai doi het giao dich bay, khong gui tiep: %v", n.postSeqs())
	}
	release()
	wg.Wait()
	wg2.Wait()
	close(errs)
	close(errs2)
	for _, ch := range []chan error{errs, errs2} {
		for err := range ch {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	posts := n.postSeqs()
	if len(posts) != 5 || posts[0] != 0 || posts[1] != 1 {
		t.Fatalf("POST = %v, muon [0 1(bi tu choi) 10 11 12]", posts)
	}
	contiguous(t, posts[2:], 10)
}

func TestTapParallelRejectedMidwayLeavesNoGap(t *testing.T) {
	n := newTapNode(t)
	tp := n.limitedTap(t, 8, 100)
	release := n.holdCommits()
	n.postHook = func(k int, _ map[string]any, w http.ResponseWriter) bool {
		if k != 3 {
			return false
		}
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"vm_error_code":"INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE"}`))
		return true
	}
	errs, wg := dripMany(t, tp, 6)
	waitFor(t, "6 POST", func() bool { return len(n.postSeqs()) == 6 })
	release()
	wg.Wait()
	close(errs)
	bad := 0
	for err := range errs {
		if err != nil {
			bad++
			if errors.Is(err, ErrTapUnknown) {
				t.Fatalf("tu choi dut khoat khong phai 'chua ro': %v", err)
			}
		}
	}
	posts := n.postSeqs()
	if bad != 1 || len(posts) != 6 || posts[2] != 2 || posts[3] != 2 || posts[5] != 4 {
		t.Fatalf("loi=%d POST=%v: muon dung 1 loi va seq 2 duoc dung lai (0 1 2 2 3 4)", bad, posts)
	}
}

func TestTapParallelUnknownMidwayStopsSending(t *testing.T) {
	n := newTapNode(t)
	tp := n.limitedTap(t, 8, 100)
	release := n.holdCommits()
	n.postHook = func(k int, _ map[string]any, w http.ResponseWriter) bool {
		if k != 3 {
			return false
		}
		w.WriteHeader(502)
		return true
	}
	errs, wg := dripMany(t, tp, 7)
	waitFor(t, "3 POST", func() bool { return len(n.postSeqs()) == 3 })
	time.Sleep(300 * time.Millisecond)
	release()
	wg.Wait()
	close(errs)
	var ok, unknown, cooling int
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrTapUnknown):
			unknown++
		case errors.Is(err, ErrTapCooling):
			cooling++
		default:
			t.Fatalf("loi la: %v", err)
		}
	}
	if ok != 2 || unknown != 1 || cooling != 4 || len(n.postSeqs()) != 3 {
		t.Fatalf("ok=%d unknown=%d cooling=%d POST=%v (muon 2/1/4, khong gui them)", ok, unknown, cooling, n.postSeqs())
	}
}

func TestTapParallelFullQueueIsBusyWithoutSending(t *testing.T) {
	n := newTapNode(t)
	tp := n.limitedTap(t, 1, 1)
	release := n.holdCommits()
	errs, wg := dripMany(t, tp, 1)
	waitFor(t, "giao dich dau", func() bool { return len(n.postSeqs()) == 1 })
	errs2, wg2 := dripMany(t, tp, 5)
	busy := 0
	for busy < 4 {
		select {
		case err := <-errs2:
			if !errors.Is(err, ErrTapBusy) {
				t.Fatalf("muon ErrTapBusy, duoc %v", err)
			}
			busy++
		case <-time.After(5 * time.Second):
			t.Fatalf("hang doi day ma chi %d yeu cau bao ban", busy)
		}
	}
	if len(n.postSeqs()) != 1 {
		t.Fatalf("yeu cau bao ban khong duoc gui: %v", n.postSeqs())
	}
	release()
	wg.Wait()
	wg2.Wait()
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	if err := <-errs2; err != nil {
		t.Fatalf("nguoi trong hang doi phai duoc phuc vu: %v", err)
	}
	contiguous(t, n.postSeqs(), 0)
}

func TestTapParallelHoldNeverCrossesFloor(t *testing.T) {
	n := newTapNode(t)
	tp := n.limitedTap(t, 20, 100)
	const amount, floor = 100, 1000
	n.mu.Lock()
	n.balances[tp.Address()] = fmt.Sprintf(`"%d"`, floor+3*amount)
	n.mu.Unlock()
	var pass atomic.Int32
	var wg sync.WaitGroup
	gate := make(chan struct{})
	held := make(chan struct{}, 30)
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			avail, release, err := tp.Hold(context.Background(), amount, floor)
			if err != nil {
				t.Error(err)
				held <- struct{}{}
				return
			}
			ok := avail >= floor+amount // cung phep so nhu handler
			if ok {
				pass.Add(1)
			}
			if !ok {
				release(false)
			}
			held <- struct{}{}
			if ok {
				<-gate
				release(false)
			}
		}()
	}
	for i := 0; i < 30; i++ {
		<-held
	}
	got := pass.Load()
	close(gate)
	wg.Wait()
	if got != 3 {
		t.Fatalf("so du = san + 3 luot: %d yeu cau lot qua", got)
	}
}
