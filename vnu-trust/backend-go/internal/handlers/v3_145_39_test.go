package handlers

// Task 145.39: ca bo sung de dot bien con SONG o lan chay dau bi bat (G-roster-parent-lost, G-roster-list-err,
// G-r143-batch-per-vc-calls). Moi ca ghi dac ta; xem tests/mutation/core.py (mục gốc ở tests/mutation/engine/backend.py).

import (
	"errors"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Dac ta (handlers/roster.go classify): "mat quyen theo cha" xet CUNG anh chup, dequy co CHAN VONG. Hai don vi phe duyet
// lan nhau (A <- B <- A), ca hai dang active va DID active: khong ai co cha con hieu luc => ca hai parent_lost.
func TestRosterClassifyCycleIsParentLost(t *testing.T) {
	mk := func(addr, by string) rawRole {
		return rawRole{status: 1, entry: chain.RosterEntry{Address: addr, ApprovedBy: by}}
	}
	raw := &rosterRaw{
		issuers: []rawRole{mk(fxIssuer1Addr, fxAdminAddr), mk(fxAdminAddr, fxIssuer1Addr)},
		dids:    []chain.DIDEntry{{Owner: fxIssuer1Addr, Status: "active"}, {Owner: fxAdminAddr, Status: "active"}},
	}
	snap := raw.classify(1)
	if len(snap.Issuers) != 2 {
		t.Fatalf("mong 2 don vi, nhan %d", len(snap.Issuers))
	}
	for _, e := range snap.Issuers {
		if e.Status != chain.RosterParentLost {
			t.Errorf("%s: %q, mong %q (vong phe duyet khong co goc hieu luc)", e.Address, e.Status, chain.RosterParentLost)
		}
	}
}

// Dac ta (readRosterRaw): khong doc duoc mot trang get_roles_paginated => 502 "Khong doc duoc danh sach vai tro", khong tra
// danh sach rong nhu "khong co ai".
func TestReadRosterRawUnreadablePageIsUpstream(t *testing.T) {
	a, _ := newChainAPI(t, map[string]viewFn{
		"get_roles_paginated": fixed(500, map[string]any{"message": "boom"}),
		"get_dids_paginated":  fixed(200, []any{[]any{}}),
	})
	raw, err := readRosterRaw(ctx(), a.Chain, &chain.Overview{})
	var he *httpx.Error
	if err == nil || !errors.As(err, &he) || he.Status != 502 || !strings.Contains(he.Message, "Không đọc được danh sách vai trò") {
		t.Fatalf("mong 502 'Không đọc được danh sách vai trò', nhan raw=%v err=%v", raw, err)
	}
}

// Dac ta (loadBatchStatuses, K3-K5): moi goc Merkle chi di vao get_batch_status MOT lan du nhieu van bang cung lo.
func TestLoadBatchStatusesDedupesRoots(t *testing.T) {
	var asked []int
	inner := batchStatusFx(t)["get_batch_status"]
	a, _ := newChainAPI(t, map[string]viewFn{"get_batch_status": func(args []any) (int, any) {
		asked = append(asked, len(args[0].([]any)))
		return inner(args)
	}})
	if _, err := a.loadBatchStatuses(ctx(), []string{fxRootB2, fxRootB2, fxRootB2, fxRootB1}); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != 2 {
		t.Fatalf("so goc gui di moi loi goi = %v, mong [2] (khong lap)", asked)
	}
}

// Dac ta (resolveRole): get_identity loi => GIU vai tro CSDL, khong ghi gi (khong "thang cap" theo loi). a.Store = nil nen mot
// lan ghi se panic => ca do.
func TestResolveRoleKeepsDBRoleOnIdentityError(t *testing.T) {
	a, _ := newChainAPI(t, map[string]viewFn{"get_identity": fixed(500, map[string]any{"message": "boom"})})
	e := &db.Entity{Address: fxHolderAddr, Role: "holder"}
	if got := a.resolveRole(ctx(), e); got != "holder" || e.Role != "holder" {
		t.Fatalf("got %q / %q, mong holder (giu vai tro CSDL khi khong doc duoc chuoi)", got, e.Role)
	}
}
