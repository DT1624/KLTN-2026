package handlers

// Bai hoc 34: doc danh sach tu chuoi theo kieu "mot loi goi moi dia chi" xanh het o may (fullnode gia khong gioi han tan suat)
// nhung bi 429 tren production. Ca nay DEM loi goi view khi dung ao chup danh sach quan tri (readRosterRaw): so loi goi phai
// tang theo so TRANG (get_roles_paginated toi da 200 ban ghi/lan, MAX_PAGE_LIMIT cua hop dong), khong tang theo so dia chi.
// Co han gio ngan (context 5 s): khi mat rao (vd pageSize = 1 => N loi goi) ca nay DO nhanh bang so dem, khong doi timeout.
// Dot bien tuong ung: G-roster-per-address (tests/mutation/core.py), handlers/roster.go "const pageSize = 200".

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"
)

func TestRosterViewCallsGrowWithPagesNotAddresses(t *testing.T) {
	var ovFx struct{ Response []map[string]any }
	if err := json.Unmarshal(mustRead(t, "v3-chain/view-get_overview.json"), &ovFx); err != nil {
		t.Fatal(err)
	}
	roleTpl := map[string]any{}
	{
		var fx struct{ Response [][]map[string]any }
		if err := json.Unmarshal(mustRead(t, "v3-chain/view-get_roles_paginated.json"), &fx); err != nil {
			t.Fatal(err)
		}
		for k, v := range fx.Response[0][0] {
			roleTpl[k] = v
		}
	}
	// dia chi chu thu i duy nhat; i chan = admin (vc_type_mask "0" lay tu mau), i le = don vi cap (mask "5").
	owner := func(i int) string { return fmt.Sprintf("0x%064x", i+1) }
	build := func(n int) *API {
		views := map[string]viewFn{
			"get_overview": func([]any) (int, any) { return 200, []any{ovFx.Response[0]} },
			"get_roles_paginated": func(args []any) (int, any) {
				start, _ := strconv.Atoi(args[0].(string))
				limit, _ := strconv.Atoi(args[1].(string))
				page := []any{}
				for i := start; i < start+limit && i < n; i++ {
					r := map[string]any{}
					for k, v := range roleTpl {
						r[k] = v
					}
					r["owner"] = owner(i)
					if i%2 == 1 {
						r["vc_type_mask"] = "5"
					}
					page = append(page, r)
				}
				return 200, []any{page}
			},
			"get_dids_paginated": fxV3(t, "v3-chain/view-get_dids_paginated.json"),
		}
		a, f := newChainAPI(t, views)
		a.Cfg.ContractAddress = v3Pkg
		cx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		t0 := time.Now()
		snap, err := a.snapshot(cx, 0)
		if err != nil {
			t.Fatalf("n=%d: snapshot loi: %v", n, err)
		}
		if got := len(snap.Admins) + len(snap.Issuers); got != n {
			t.Fatalf("n=%d: ao chup co %d vai tro, mong %d", n, got, n)
		}
		pages := n/200 + 1 // trang cuoi ngan hon 200 (ke ca n = 0 hay boi cua 200: trang rong) moi dung vong lap
		if f.count("get_roles_paginated") != pages {
			t.Errorf("n=%d dia chi: get_roles_paginated bi goi %d lan, mong %d (200 ban ghi/lan)", n, f.count("get_roles_paginated"), pages)
		}
		other := f.count("get_overview") + f.count("get_dids_paginated")
		total := other + f.count("get_roles_paginated")
		if other != 2 || total != pages+2 {
			t.Errorf("n=%d: tong view=%d (overview=%d dids=%d roles=%d), mong %d (1 overview + 1 trang DID + %d trang vai tro; KHONG loi goi theo dia chi)",
				n, total, f.count("get_overview"), f.count("get_dids_paginated"), f.count("get_roles_paginated"), pages+2, pages)
		}
		if d := time.Since(t0); d > 4*time.Second {
			t.Errorf("n=%d: dung ao chup mat %v (> 4 s)", n, d)
		}
		return a
	}
	for _, n := range []int{50, 200, 450, 1250} {
		build(n)
	}
}
