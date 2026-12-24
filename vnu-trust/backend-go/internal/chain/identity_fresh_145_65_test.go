package chain

// Task 145.66 (xac nhan 145.65): GetIdentityFresh. Dac ta: doc TUOI (bo dem khi doc) vi rotate_key gui thang
// fullnode khong xoa dem 5 s; ket qua thanh cong ghi lai vao dem de GetIdentity ngay sau khong ton them loi goi;
// loi khong vao dem; che do offline khong goi fullnode.

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

const idKey = "verifier_view::get_identity"

func TestV3GetIdentityFreshBypassesWarmCache(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()
	n.setViewFx(t, idKey, "v3-chain/view-get_identity-issuer-active.json")
	if _, err := c.GetIdentity(ctx, fxIssuer1); err != nil { // lam am dem
		t.Fatal(err)
	}
	// chuoi doi sang nguoi hoc (khoa/vai tro khac) trong luc dem con hieu luc
	n.setViewFx(t, idKey, "v3-chain/view-get_identity-nguoi-hoc.json")
	cached, _ := c.GetIdentity(ctx, fxIssuer1)
	if !cached.IssuerActive {
		t.Fatal("tien de: GetIdentity phai tra ban dem cu")
	}
	before := n.count(idKey)
	fresh, err := c.GetIdentityFresh(ctx, fxIssuer1)
	if err != nil {
		t.Fatal(err)
	}
	if d := n.count(idKey) - before; d != 1 {
		t.Errorf("Fresh phai goi chuoi dung 1 lan du dem con am, goi %d", d)
	}
	if fresh.IssuerActive || fresh.AuthKey != fxHolder {
		t.Errorf("Fresh tra ban cu thay vi ban moi cua chuoi: %+v", *fresh)
	}
}

func TestV3GetIdentityFreshWritesCache(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()
	n.setViewFx(t, idKey, "v3-chain/view-get_identity-issuer-active.json")
	a, err := c.GetIdentityFresh(ctx, fxIssuer1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.GetIdentity(ctx, fxIssuer1)
	if err != nil || *a != *b {
		t.Fatalf("%v %+v %+v", err, a, b)
	}
	if got := n.count(idKey); got != 1 {
		t.Errorf("GetIdentity sau Fresh phai dung dem: %d loi goi, mong 1", got)
	}
	// ban sao: sua ket qua Fresh khong lam ban dem
	a.IssuerActive = false
	if c2, _ := c.GetIdentity(ctx, fxIssuer1); !c2.IssuerActive {
		t.Error("dem bi ghi de qua con tro tra ve cua Fresh")
	}
	// dia chi viet hoa/rut gon: chuan hoa truoc khi goi
	if _, err := c.GetIdentityFresh(ctx, "0xABC12"); err != nil {
		t.Fatal(err)
	}
	if a := n.lastArgs[idKey]; len(a) != 1 || a[0] != "0x"+"00000000000000000000000000000000000000000000000000000000000abc12" {
		t.Errorf("dia chi chua chuan hoa: %v", a)
	}
	before := n.count(idKey)
	_, err = c.GetIdentityFresh(ctx, "khong-phai-dia-chi")
	mustErr(t, err, 400, "Địa chỉ không hợp lệ")
	if n.count(idKey) != before {
		t.Error("dia chi hong van goi chuoi")
	}
}

func TestV3GetIdentityFreshErrorsAreNotCached(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()
	n.setViewFx(t, idKey, "v3-chain/view-get_identity-issuer-active.json")
	if _, err := c.GetIdentity(ctx, fxIssuer1); err != nil { // dem am
		t.Fatal(err)
	}
	n.setView(idKey, 500, `{"message":"boom"}`)
	id, err := c.GetIdentityFresh(ctx, fxIssuer1)
	if id != nil {
		t.Fatalf("loi phai tra nil, nhan %+v", id)
	}
	mustErr(t, err, 502, "Không đọc được quyền trên chuỗi")
	// loi khong ghi de dem cu (van la ban thanh cong truoc do) va khong tao muc moi: GetIdentity dung dem cu
	before := n.count(idKey)
	if got, e2 := c.GetIdentity(ctx, fxIssuer1); e2 != nil || !got.IssuerActive || n.count(idKey) != before {
		t.Errorf("sau Fresh loi, dem cu phai nguyen: %+v %v (%d->%d)", got, e2, before, n.count(idKey))
	}
	// dia chi khac chua tung doc: loi Fresh khong vao dem => lan sau van hoi chuoi
	for i := 1; i <= 2; i++ {
		b0 := n.count(idKey)
		if _, err := c.GetIdentityFresh(ctx, fxHolder); err == nil {
			t.Fatal("mong loi")
		}
		if _, err := c.GetIdentity(ctx, fxHolder); err == nil {
			t.Fatal("mong loi")
		}
		if d := n.count(idKey) - b0; d != 2 {
			t.Fatalf("lan %d: %d loi goi, mong 2 (loi khong vao dem)", i, d)
		}
	}
}

func TestV3GetIdentityFreshOfflineDoesNotCallFullnode(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	// ket noi lười, khong ai lang nghe: moi truy van that bai => vai tro rong, KHONG goi fullnode
	pool, err := pgxpool.New(context.Background(), "postgres://x:x@127.0.0.1:1/x?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	c.offline = &offlineDB{pool: pool}
	id, err := c.GetIdentityFresh(context.Background(), fxIssuer1)
	if err != nil || id == nil {
		t.Fatalf("%+v %v", id, err)
	}
	if got := n.count(idKey); got != 0 || n.total != 0 {
		t.Errorf("offline khong duoc goi fullnode: %d get_identity, %d tong", got, n.total)
	}
}
