package services

import "testing"

func val(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

// hist dựng histogram từ cặp (khoảng, số mẫu).
func hist(pairs ...int64) (h [LatencyBins]int64) {
	for i := 0; i < len(pairs); i += 2 {
		h[pairs[i]] = pairs[i+1]
	}
	return h
}

func TestLatencyBounds(t *testing.T) {
	// Chú thích lược đồ (db/schema.sql) liệt kê đúng các cận này.
	want := []int64{5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}
	if len(LatencyBoundsMs) != len(want) || LatencyBins != len(want)+1 {
		t.Fatalf("số khoảng: %d cận, %d ô", len(LatencyBoundsMs), LatencyBins)
	}
	for i, w := range want {
		if LatencyBoundsMs[i] != w {
			t.Errorf("cận %d = %d, mong %d", i, LatencyBoundsMs[i], w)
		}
	}
}

func TestPercentile(t *testing.T) {
	if got := Percentile([LatencyBins]int64{}, 0.95); got != nil {
		t.Errorf("histogram rỗng phải trả nil, nhận %d", *got)
	}
	// Giá trị mong đợi tính tay: cận dưới + bề rộng * (q*tổng - số mẫu trước) / số mẫu trong khoảng.
	for _, c := range []struct {
		name string
		h    [LatencyBins]int64
		q    float64
		want int64
	}{
		{"19 mẫu <=5, 1 mẫu (5,10]: p95 đúng biên 5", hist(0, 19, 1, 1), 0.95, 5},
		{"18 mẫu <=5, 2 mẫu (50,100]: p95 = 75", hist(0, 18, 4, 2), 0.95, 75},
		{"1 mẫu (5,10]: p50 = 7,5 làm tròn 8", hist(1, 1), 0.5, 8},
		{"100 mẫu (100,250]: p95 = 242,5 làm tròn 243", hist(5, 100), 0.95, 243},
		{"quá 10 s: báo 10000", hist(11, 3), 0.95, 10000},
		{"quá 10 s: p50 cũng 10000", hist(11, 3), 0.5, 10000},
		{"nửa nhanh nửa quá 10 s: p50 = 5", hist(0, 1, 11, 1), 0.5, 5},
	} {
		if got := Percentile(c.h, c.q); got == nil || *got != c.want {
			t.Errorf("%s: nhận %v, mong %d", c.name, val(got), c.want)
		}
	}
}

func TestMetricCountsAddWalletsMax(t *testing.T) {
	a := MetricCounts{Requests: 1, ClientErrors: 2, Limited: 3, ServerErrors: 4, Hist: hist(0, 5), ActiveWallets: 7, ChainCalls: 8, ChainErrors: 9}
	b := MetricCounts{Requests: 10, ClientErrors: 20, Limited: 30, ServerErrors: 40, Hist: hist(0, 50, 11, 1), ActiveWallets: 3, ChainCalls: 80, ChainErrors: 90}
	a.Add(b)
	want := MetricCounts{Requests: 11, ClientErrors: 22, Limited: 33, ServerErrors: 44, Hist: hist(0, 55, 11, 1), ActiveWallets: 7, ChainCalls: 88, ChainErrors: 99}
	if a != want {
		t.Errorf("gộp = %+v, mong %+v (số ví lấy lớn nhất, còn lại cộng)", a, want)
	}
}
