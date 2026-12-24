package chain

// Task 145.39: hai ca cho dot bien V3-ms-owners-cached va V3-ms-invalidate (tests/mutation/core.py; mục gốc ở tests/mutation/engine/backend.py).

import (
	"context"
	"encoding/json"
	"testing"
)

// Dac ta (VerifyMultisigTx buoc 6): chap nhan giao dich GHI phai doc owners(root) MOI tu chuoi, khong dung dem 5 s cua dang nhap.
// Nguoi thuc thi vua bi loai khoi hoi dong (owners doi) trong luc dem con hieu luc => van phai bi tu choi.
func TestV3VerifyMultisigTxIgnoresCachedOwners(t *testing.T) {
	e := newMsEnv(t, msValidTx(t), msAcct, []string{msOwner1, msOwner2})
	if _, err := e.c.GetMultisigOwners(context.Background(), msAcct); err != nil { // lam nong dem: [owner1, owner2]
		t.Fatal(err)
	}
	b, _ := json.Marshal([][]string{{msOwner1}})
	e.n.setView("multisig_account::owners", 200, string(b))
	tx, err := e.verify(msOwner2)
	if tx != nil {
		t.Fatalf("owner2 da bi loai khoi hoi dong tren chuoi nhung van duoc chap nhan (dung owners dem): %+v", tx)
	}
	mustErr(t, err, 400, "không thuộc hội đồng")
}

// Dac ta: giao dich ghi duoc chap nhan thi trang thai tren chuoi da doi => bo dem quyen/dinh danh (identities, roles).
func TestV3VerifyMultisigTxInvalidatesCaches(t *testing.T) {
	e := newMsEnv(t, msValidTx(t), msAcct, []string{msOwner1, msOwner2})
	e.c.identities.put("k", 1)
	e.c.roles.put("k", 1)
	if _, err := e.verify(msOwner2); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.c.identities.get("k"); ok {
		t.Error("dem identities con sau khi chap nhan giao dich hoi dong")
	}
	if _, ok := e.c.roles.get("k"); ok {
		t.Error("dem roles con sau khi chap nhan giao dich hoi dong")
	}
}
