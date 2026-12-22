package chain

// Test theo JSON THAT cua fullnode (tests/fixtures/v3-chain, tests/fixtures/multisig) - khong tu dat dang
// du lieu. Gia tri ky vong chep tu chinh tep fixture (doc bang mat/Python), khong suy tu ma san pham.
// Dac ta: docs/THIET-KE-V3.md muc 2 va 9; .run/145/abi-v3.md.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

const (
	fxDir = "../../../tests/fixtures"
	// Goi v3 cua cac fixture v3-chain (world.json) va goi cua fixture multisig (grant_admin trong tp).
	v3Pkg = "0xa955dd266babddd4d5a9415360eb2e796772d399aea8d67104f421028b9d4986"
	msPkg = "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01"

	fxRoot    = "0x4a9f91b05d253b59755f6a38a75f35f1e8d0d624b25746a9747fffcc55812265"
	fxAdmin1  = "0xcae69bb4265075ea0c6f33ebaa51ccfc121d5048a117dc3f6f3a2559221395f6"
	fxAdmin2S = "0x4231e3f5c507f6c8b4a927b12d8bec8ba2fe46dd570986c130406597fecd8d79"
	fxIssuer1 = "0xefc9c394d9c94ffe99c83be72f1a477ded06797a41c0c0d3fdcb7ebaa18d53c3"
	fxCha     = "0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c"
	fxCon     = "0xf520937fe000626686fc4838777521e1bee639e2ff4743ffb89e386247cfe3d8"
	fxHolder  = "0x18ddb510f7199de2230b507c64a8fdd11822ba090332e7b0a294e9489f71f4ba"
	fxStrange = "0xba449da5ba702c1eb999926c93a482db1203a49df1ad3120c7d6b87b73f99fd4"

	fxRoot1 = "0x83e241b309f4da531a5da40e493f0f51a2afd837f0df0f15572d72f0876b95b9"
	fxRoot2 = "0x0fd84c8b9d4387ef9ea511b8e245ef804f3f550a8bbbcaad73f9e525f1f79b5b"
	fxRoot3 = "0x41508b4d7f4588a7a7d293ce9f9095ce75445ef6f9a1667d17ef0fb52d6e757c"
	fxRootX = "0xff8a492fd9118dfcc7a27bd7d6cdc951c6604e2597ff7f6d967558d420713de0"

	// Hoi dong multisig (fixture multisig/*): owners cua 00-create-with-owners.json.
	msAcct   = "0x6049f76df9ef88704c260ccc282a1e09ce1f0972a3993df2d016d5489e7e3387"
	msOwner1 = "0xc3096fd0dfcf10f3479cbd4f77da92ff4a178667ae7737fb94841d196e6fe3dd"
	msOwner2 = "0xd618c3ea5100b20f77e62c7aa2aa004d056765304750ba33ffdd0c1a23b1a43f"
	msHash31 = "0x3ca7c312a45d13df65942abaa6b9f38fb3c69d87262c2045a1a1ef5f698b93aa"
	msTarget = "0x1f7107e028059a6a26ed0a2a3397a749c7c12e44a45358ae66cbdf318186c3c4"
)

// readFx doc mot tep fixture thanh map (neu la doi tuong) - tep co the la {request, http_status, response}
// (v3-chain) hoac chinh giao dich (multisig).
func readFx(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fxDir, rel))
	if err != nil {
		t.Fatalf("khong doc duoc fixture %s: %v", rel, err)
	}
	return b
}

// fxResponse tra phan "response" (ma HTTP, than) cua fixture v3-chain.
func fxResponse(t *testing.T, rel string) (int, string) {
	t.Helper()
	var f struct {
		HTTPStatus int             `json:"http_status"`
		Response   json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(readFx(t, rel), &f); err != nil || len(f.Response) == 0 {
		t.Fatalf("fixture %s hong: %v", rel, err)
	}
	return f.HTTPStatus, string(f.Response)
}

// fxTx doc fixture giao dich (v3-chain/tx-*.json co phong bi "response"; multisig/*.json la giao dich tran).
func fxTx(t *testing.T, rel string) *Transaction {
	t.Helper()
	raw := readFx(t, rel)
	var env struct {
		Response json.RawMessage `json:"response"`
	}
	if json.Unmarshal(raw, &env) == nil && len(env.Response) > 0 {
		raw = env.Response
	}
	var tx Transaction
	if err := json.Unmarshal(raw, &tx); err != nil {
		t.Fatalf("fixture %s khong phai giao dich: %v", rel, err)
	}
	return &tx
}

// v3Node la fullnode gia co dem: moi POST /view tra theo ham (hai thanh phan cuoi cua ten ham),
// GET /transactions/by_hash/<h> tra theo bang txs. Dem so loi goi va so loi goi dong thoi toi da.
type v3Node struct {
	mu       sync.Mutex
	views    map[string]func(args []any) (int, string)
	txs      map[string]string
	calls    map[string]int
	lastArgs map[string][]any
	inflight int
	maxPar   int
	total    int
	srv      *httptest.Server
}

func newV3Node(t *testing.T) *v3Node {
	t.Helper()
	n := &v3Node{views: map[string]func([]any) (int, string){}, txs: map[string]string{},
		calls: map[string]int{}, lastArgs: map[string][]any{}}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.inflight++
		n.maxPar = max(n.maxPar, n.inflight)
		n.total++
		n.mu.Unlock()
		defer func() { n.mu.Lock(); n.inflight--; n.mu.Unlock() }()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/transactions/by_hash/") {
			h := strings.TrimPrefix(r.URL.Path, "/transactions/by_hash/")
			n.mu.Lock()
			body, ok := n.txs[h]
			n.calls["tx"]++
			n.mu.Unlock()
			if !ok {
				w.WriteHeader(404)
				_, _ = w.Write([]byte(`{"message":"Transaction not found","error_code":"transaction_not_found"}`))
				return
			}
			_, _ = w.Write([]byte(body))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/view" {
			w.WriteHeader(404)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var req viewReq
		_ = json.Unmarshal(b, &req)
		parts := strings.Split(req.Function, "::")
		key := strings.Join(parts[max(0, len(parts)-2):], "::")
		n.mu.Lock()
		n.calls[key]++
		n.lastArgs[key] = req.Arguments
		h := n.views[key]
		n.mu.Unlock()
		if h == nil {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"message":"could not find entry function by ` + req.Function + `","error_code":"invalid_input"}`))
			return
		}
		st, body := h(req.Arguments)
		w.WriteHeader(st)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *v3Node) client(pkg string) *Client {
	return New(&config.Config{ContractAddress: pkg, ChainFullnode: n.srv.URL, VerifyOnChain: true})
}

func (n *v3Node) setView(key string, status int, body string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.views[key] = func([]any) (int, string) { return status, body }
}

func (n *v3Node) setViewFx(t *testing.T, key, rel string) {
	t.Helper()
	st, body := fxResponse(t, rel)
	n.setView(key, st, body)
}

func (n *v3Node) count(key string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.calls[key]
}

func mustErr(t *testing.T, err error, status int, sub string) {
	t.Helper()
	if err == nil {
		t.Fatalf("mong loi %d chua %q, nhan nil", status, sub)
	}
	he, ok := err.(*httpx.Error)
	if !ok {
		t.Fatalf("mong *httpx.Error, nhan %T %v", err, err)
	}
	if he.Status != status || !strings.Contains(he.Message, sub) {
		t.Fatalf("mong %d %q, nhan %d %q", status, sub, he.Status, he.Message)
	}
}

// ---------------------------------------------------------------- get_root, did, role

func TestV3GetRootFromFixture(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()

	n.setViewFx(t, "vc_anchor::get_root", "v3-chain/view-get_root.json")
	r, err := c.GetRootStrict(ctx, fxRoot1)
	if err != nil || r == nil {
		t.Fatalf("%+v %v", r, err)
	}
	want := OnChainRoot{Issuer: fxIssuer1, VCType: 1, Start: 0, Count: 4, AnchoredAt: 1797929038}
	if *r != want {
		t.Errorf("get_root (10 truong) sai:\n got %+v\nwant %+v", *r, want)
	}
	if a := n.lastArgs["vc_anchor::get_root"]; len(a) != 1 || a[0] != fxRoot1 {
		t.Errorf("tham so view: %v", a)
	}
	if g := c.GetRoot(ctx, fxRoot1); g == nil || *g != want {
		t.Errorf("GetRoot khac GetRootStrict: %+v", g)
	}

	n.setViewFx(t, "vc_anchor::get_root", "v3-chain/view-get_root-khong-ton-tai.json")
	if r, err := c.GetRootStrict(ctx, fxRootX); r != nil || err != nil {
		t.Errorf("goc khong ton tai phai la nil, nil; nhan %+v %v", r, err)
	}
	// Loi fullnode = khong doc duoc (502), khong phai "chua neo".
	n.setView("vc_anchor::get_root", 500, `{"message":"boom"}`)
	_, err = c.GetRootStrict(ctx, fxRoot1)
	mustErr(t, err, 502, "Không đọc được gốc Merkle trên chuỗi")
}

func TestV3GetDIDAndRoleFromFixture(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()
	// did_string/document_cid la hex cua chuoi; giai ma doc lap bang Python bytes.fromhex.
	wantDID := "did:vnu:" + fxHolder
	wantCID := "bafkreicecff3ebjgtmmi2ddmqs4ytrswan44yqhmoctexyozenyzzofcom"
	wantHash := "0x" + strings.Repeat("07", 32)

	n.setViewFx(t, "did_registry::get_did", "v3-chain/view-get_did.json")
	d := c.ResolveDID(ctx, wantDID)
	if d == nil || d.DID != wantDID || d.DocumentCID != wantCID || d.DocumentHash != wantHash || d.Status != "active" || d.Version != 1 {
		t.Errorf("get_did sai: %+v", d)
	}
	n.setViewFx(t, "did_registry::get_did_by_owner", "v3-chain/view-get_did_by_owner.json")
	if d := c.ResolveDIDByOwner(ctx, fxHolder); d == nil || d.DID != wantDID || d.Status != "active" {
		t.Errorf("get_did_by_owner sai: %+v", d)
	}
	n.setViewFx(t, "did_registry::get_did_by_owner", "v3-chain/view-get_did_by_owner-dia-chi-la-loi.json")
	if d := c.ResolveDIDByOwner(ctx, fxStrange); d != nil {
		t.Errorf("dia chi la (abort 2006) phai la nil, nhan %+v", d)
	}
	// Dang cu (tuple) khong con duoc chap nhan.
	n.setView("did_registry::get_did", 200, `["0x6469643a","0x62","0x07","1","1"]`)
	if d := c.ResolveDID(ctx, "did:x"); d != nil {
		t.Errorf("tuple cu phai la nil, nhan %+v", d)
	}

	n.setViewFx(t, "authority::get_role", "v3-chain/view-get_role-admin.json")
	r := c.RoleInfo(ctx, fxAdmin1)
	if r == nil || r.ApprovedBy != fxRoot || r.Status != "active" || r.VCTypeMask != 0 || r.ExpiresAt != 0 || r.DelegationVCCID != "" {
		t.Errorf("get_role admin sai: %+v", r)
	}
	n.setViewFx(t, "authority::get_role", "v3-chain/view-get_role-issuer.json")
	r = c.RoleInfo(ctx, fxIssuer1)
	if r == nil || r.ApprovedBy != fxRoot || r.Status != "active" || r.VCTypeMask != 3 {
		t.Errorf("get_role issuer sai: %+v", r)
	}
	n.setViewFx(t, "authority::get_role", "v3-chain/view-get_role-dia-chi-la-loi.json")
	if r := c.RoleInfo(ctx, fxStrange); r != nil {
		t.Errorf("dia chi la phai la nil, nhan %+v", r)
	}
}

// ---------------------------------------------------------------- get_identity

func TestV3GetIdentityFromFixtures(t *testing.T) {
	cases := []struct {
		file, addr string
		want       Identity
	}{
		{"view-get_identity-root.json", fxRoot, Identity{IsRoot: true, AdminActive: true, CanDelegate: true, AuthKey: fxRoot}},
		{"view-get_identity-admin-active.json", fxAdmin1, Identity{HasDID: true, DIDStatus: "active", DIDActive: true,
			DID: "did:vnu:" + fxAdmin1, AdminStatus: "active", AdminActive: true, CanDelegate: true, AuthKey: fxAdmin1}},
		{"view-get_identity-admin-suspended.json", fxAdmin2S, Identity{HasDID: true, DIDStatus: "active", DIDActive: true,
			DID: "did:vnu:" + fxAdmin2S, AdminStatus: "suspended", AuthKey: fxAdmin2S}},
		{"view-get_identity-issuer-active.json", fxIssuer1, Identity{HasDID: true, DIDStatus: "active", DIDActive: true,
			DID: "did:vnu:" + fxIssuer1, IssuerStatus: "active", IssuerActive: true, VCTypeMask: 3, AuthKey: fxIssuer1}},
		{"view-get_identity-issuer-cha.json", fxCha, Identity{HasDID: true, DIDStatus: "active", DIDActive: true,
			DID: "did:vnu:" + fxCha, IssuerStatus: "active", IssuerActive: true, VCTypeMask: 33, CanDelegate: true, AuthKey: fxCha}},
		{"view-get_identity-issuer-con-co-cha.json", fxCon, Identity{HasDID: true, DIDStatus: "active", DIDActive: true,
			DID: "did:vnu:" + fxCon, IssuerStatus: "active", IssuerActive: true, VCTypeMask: 1, Parent: fxCha, AuthKey: fxCon}},
		{"view-get_identity-nguoi-hoc.json", fxHolder, Identity{HasDID: true, DIDStatus: "active", DIDActive: true,
			DID: "did:vnu:" + fxHolder, AuthKey: fxHolder}},
		{"view-get_identity-dia-chi-la.json", fxStrange, Identity{AuthKey: fxStrange}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			n := newV3Node(t)
			n.setViewFx(t, "verifier_view::get_identity", "v3-chain/"+tc.file)
			id, err := n.client(v3Pkg).GetIdentity(context.Background(), tc.addr)
			if err != nil || id == nil {
				t.Fatalf("%v", err)
			}
			tc.want.PublicKey = "0x" // moi fixture get_identity deu co public_key "0x" (key_state 0: chua doi khoa)
			if *id != tc.want {
				t.Errorf("get_identity sai:\n got %+v\nwant %+v", *id, tc.want)
			}
			if a := n.lastArgs["verifier_view::get_identity"]; len(a) != 1 || a[0] != tc.addr {
				t.Errorf("tham so view: %v", a)
			}
		})
	}
}

func TestV3GetIdentityCountingAndNormalization(t *testing.T) {
	const key = "verifier_view::get_identity"
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()
	n.setViewFx(t, key, "v3-chain/view-get_identity-issuer-active.json")

	// Lan 2 trong 5 s khong goi them; dia chi viet khac (hoa, rut gon) cung khoa dem sau chuan hoa.
	a, err := c.GetIdentity(ctx, fxIssuer1)
	b, err2 := c.GetIdentity(ctx, strings.ToUpper(fxIssuer1[:2])+strings.ToUpper(fxIssuer1[2:]))
	if err != nil || err2 != nil || *a != *b {
		t.Fatalf("%v %v", err, err2)
	}
	if got := n.count(key); got != 1 {
		t.Errorf("GetIdentity lan 2 phai tu dem: %d loi goi, mong 1", got)
	}
	// Ban sao: sua ket qua tra ve khong lam ban dem.
	a.IssuerActive = false
	if c2, _ := c.GetIdentity(ctx, fxIssuer1); !c2.IssuerActive {
		t.Error("dem bi ghi de qua con tro tra ve")
	}

	// Chuan hoa: "0xABC12" gui chuoi dung 64 hex thuong; "0xabc12" lan sau dung dem.
	short := "0x" + strings.Repeat("0", 59) + "abc12"
	if _, err := c.GetIdentity(ctx, "0xABC12"); err != nil {
		t.Fatal(err)
	}
	if a := n.lastArgs[key]; len(a) != 1 || a[0] != short {
		t.Errorf("dia chi gui chuoi chua chuan hoa: %v, mong %s", a, short)
	}
	before := n.count(key)
	if _, err := c.GetIdentity(ctx, "0xabc12"); err != nil || n.count(key) != before {
		t.Errorf("cung dia chi sau chuan hoa phai dung dem (%d -> %d) %v", before, n.count(key), err)
	}
	// Dia chi hong: loi 400, khong goi chuoi.
	before = n.count(key)
	_, err = c.GetIdentity(ctx, "khong-phai-dia-chi")
	mustErr(t, err, 400, "Địa chỉ không hợp lệ")
	if n.count(key) != before {
		t.Error("dia chi hong van goi chuoi")
	}
}

func TestV3GetIdentityErrorsAreNotCached(t *testing.T) {
	const key = "verifier_view::get_identity"
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()
	n.setView(key, 400, `{"message":"Move abort","error_code":"invalid_input"}`)
	for i := 1; i <= 2; i++ {
		id, err := c.GetIdentity(ctx, fxHolder)
		if id != nil {
			t.Fatalf("loi phai tra nil, nhan %+v", id)
		}
		mustErr(t, err, 502, "Không đọc được quyền trên chuỗi")
		if got := n.count(key); got != i {
			t.Fatalf("lan %d: %d loi goi: loi khong duoc vao dem", i, got)
		}
	}
	// Phan hoi 200 nhung sai hinh dang (mang rong / chuoi) cung la 502 va khong vao dem.
	for _, bad := range []string{`[]`, `["x"]`, `[{"has_did":"yes"}]`} {
		n2 := newV3Node(t)
		n2.setView(key, 200, bad)
		c2 := n2.client(v3Pkg)
		_, err := c2.GetIdentity(ctx, fxHolder)
		mustErr(t, err, 502, "Không đọc được quyền trên chuỗi")
		_, _ = c2.GetIdentity(ctx, fxHolder)
		if n2.count(key) != 2 {
			t.Errorf("%s: phan hoi hong bi dem", bad)
		}
	}
	// Sau loi, khi chuoi tra loi lai thi doc thanh cong ngay.
	n.setViewFx(t, key, "v3-chain/view-get_identity-nguoi-hoc.json")
	id, err := c.GetIdentity(ctx, fxHolder)
	if err != nil || id == nil || !id.HasDID {
		t.Fatalf("%+v %v", id, err)
	}
}

func TestV3InvalidateCachesAfterVerifiedWrite(t *testing.T) {
	const key = "verifier_view::get_identity"
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()
	n.setViewFx(t, key, "v3-chain/view-get_identity-issuer-active.json")
	_, _ = c.GetIdentity(ctx, fxIssuer1)
	// Giao dich ghi duoc chap nhan (fixture that) => dem quyen bi bo, lan sau hoi lai chuoi.
	tx := fxTx(t, "v3-chain/tx-suspend_issuer.json")
	raw, _ := json.Marshal(tx)
	_ = raw
	n.mu.Lock()
	n.txs[tx.Hash] = string(readEnvelope(t, "v3-chain/tx-suspend_issuer.json"))
	n.mu.Unlock()
	if _, err := c.VerifyTransactionArgs(ctx, tx.Hash, v3Pkg+"::authority::suspend_issuer", fxAdmin1, nil); err != nil {
		t.Fatal(err)
	}
	_, _ = c.GetIdentity(ctx, fxIssuer1)
	if got := n.count(key); got != 2 {
		t.Errorf("sau giao dich ghi phai hoi lai chuoi: %d loi goi, mong 2", got)
	}
}

func readEnvelope(t *testing.T, rel string) []byte {
	t.Helper()
	var env struct {
		Response json.RawMessage `json:"response"`
	}
	raw := readFx(t, rel)
	if json.Unmarshal(raw, &env) == nil && len(env.Response) > 0 {
		return env.Response
	}
	return raw
}

// ---------------------------------------------------------------- get_roles

func TestV3GetRolesFromFixture(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	n.setViewFx(t, "verifier_view::get_roles", "v3-chain/view-get_roles.json")
	addrs := []string{fxRoot, fxAdmin1, fxAdmin2S, fxIssuer1, fxCon, fxHolder, fxStrange}
	got, err := c.GetRoles(context.Background(), addrs)
	if err != nil {
		t.Fatal(err)
	}
	want := []RoleBrief{
		{Address: fxRoot},
		{Address: fxAdmin1, Exists: true, IsAdmin: true, Status: "active", ApprovedBy: fxRoot},
		{Address: fxAdmin2S, Exists: true, IsAdmin: true, Status: "suspended", ApprovedBy: fxRoot},
		{Address: fxIssuer1, Exists: true, Status: "active", VCTypeMask: 3, ApprovedBy: fxRoot},
		{Address: fxCon, Exists: true, Status: "active", VCTypeMask: 1, ApprovedBy: fxCha, Parent: fxCha},
		{Address: fxHolder},
		{Address: fxStrange},
	}
	if len(got) != len(want) {
		t.Fatalf("%d phan tu, mong %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("get_roles[%d] sai:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
	if n.count("verifier_view::get_roles") != 1 {
		t.Errorf("7 dia chi phai 1 loi goi: %d", n.count("verifier_view::get_roles"))
	}
	// Phan hoi lech dia chi / thieu dong => 502, khong tin.
	n.setViewFx(t, "verifier_view::get_roles", "v3-chain/view-get_roles.json")
	_, err = n.client(v3Pkg).GetRoles(context.Background(), []string{fxStrange, fxRoot})
	mustErr(t, err, 502, "Không đọc được quyền trên chuỗi")
}

// echoRoles/echoBatches dung server tra du so dong cho moi cum, ghi kich thuoc tung cum.
func (n *v3Node) echoRoles(sizes *[]int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.views["verifier_view::get_roles"] = func(args []any) (int, string) {
		list := args[0].([]any)
		*sizes = append(*sizes, len(list))
		rows := make([]string, len(list))
		for i, a := range list {
			rows[i] = fmt.Sprintf(`{"addr":%q,"approved_by":"0x0","exists":false,"expires_at":"0","is_admin":false,"parent":"0x0","status":0,"vc_type_mask":"0"}`, a)
		}
		return 200, "[[" + strings.Join(rows, ",") + "]]"
	}
}

func manyAddrs(k int) []string {
	out := make([]string, k)
	for i := range out {
		out[i] = fmt.Sprintf("0x%064x", i+1000)
	}
	return out
}

func TestV3GetRoles130IsThreeSequentialCalls(t *testing.T) {
	n := newV3Node(t)
	var sizes []int
	n.echoRoles(&sizes)
	c := n.client(v3Pkg)
	addrs := manyAddrs(130)
	got, err := c.GetRoles(context.Background(), addrs)
	if err != nil || len(got) != 130 {
		t.Fatalf("%d %v", len(got), err)
	}
	for i := range got {
		if got[i].Address != addrs[i] {
			t.Fatalf("thu tu sai tai %d", i)
		}
	}
	if n.count("verifier_view::get_roles") != 3 || fmt.Sprint(sizes) != "[64 64 2]" {
		t.Errorf("130 dia chi phai la 3 loi goi cum 64/64/2: %d %v", n.count("verifier_view::get_roles"), sizes)
	}
	if n.maxPar != 1 {
		t.Errorf("cac cum phai tuan tu, dong thoi toi da %d", n.maxPar)
	}
	// Lan 2: moi dia chi da dem 5 s => khong goi them.
	if _, err := c.GetRoles(context.Background(), addrs); err != nil || n.count("verifier_view::get_roles") != 3 {
		t.Errorf("lan 2 phai dung dem: %d %v", n.count("verifier_view::get_roles"), err)
	}
	// Mot cum loi => 502 cho ca loi goi, khong dem phan loi.
	n2 := newV3Node(t)
	calls := 0
	n2.mu.Lock()
	n2.views["verifier_view::get_roles"] = func(args []any) (int, string) {
		calls++
		if calls == 2 {
			return 400, `{"message":"abort"}`
		}
		list := args[0].([]any)
		rows := make([]string, len(list))
		for i, a := range list {
			rows[i] = fmt.Sprintf(`{"addr":%q,"approved_by":"0x0","exists":false,"expires_at":"0","is_admin":false,"parent":"0x0","status":0,"vc_type_mask":"0"}`, a)
		}
		return 200, "[[" + strings.Join(rows, ",") + "]]"
	}
	n2.mu.Unlock()
	_, err = n2.client(v3Pkg).GetRoles(context.Background(), addrs)
	mustErr(t, err, 502, "Không đọc được quyền trên chuỗi")
}

// ---------------------------------------------------------------- get_batch_status + BitAt

func TestV3GetBatchStatusFromFixture(t *testing.T) {
	n := newV3Node(t)
	n.setViewFx(t, "verifier_view::get_batch_status", "v3-chain/view-get_batch_status-thu-hoi-tam-ngung-tam-giu-va-goc-la.json")
	c := n.client(v3Pkg)
	got, err := c.GetBatchStatuses(context.Background(), []string{fxRoot1, fxRoot2, fxRoot3, fxRootX})
	if err != nil || len(got) != 4 {
		t.Fatalf("%d %v", len(got), err)
	}
	// Lo 1: thu hoi 0,2,3 (0xb0), tam ngung 1 (0x40), tam giu goc.
	b := got[0]
	if b.Root != fxRoot1 || !b.Exists || b.Issuer != fxIssuer1 || b.VCType != 1 || b.Start != 0 || b.Count != 4 ||
		b.AnchoredAt != 1797929038 || b.Revoked || !b.Held || b.HeldBy != fxAdmin1 || b.HeldAt != 1797929041 ||
		b.RevokedBy != "" || string(b.RevokedBits) != "\xb0" || string(b.SuspendedBits) != "\x40" {
		t.Errorf("lo 1 sai: %+v", b)
	}
	for idx, want := range map[int64][2]bool{0: {true, false}, 1: {false, true}, 2: {true, false}, 3: {true, false}} {
		if b.IndexRevoked(idx) != want[0] || b.IndexSuspended(idx) != want[1] {
			t.Errorf("lo 1 chi so %d: thu hoi=%v tam ngung=%v, mong %v", idx, b.IndexRevoked(idx), b.IndexSuspended(idx), want)
		}
	}
	if b.IndexRevoked(4) || b.IndexRevoked(-1) || b.Contains(4) {
		t.Error("chi so ngoai lo khong duoc la thu hoi / thuoc lo")
	}
	// Lo 2: sach, bat dau o 4.
	b = got[1]
	if b.Start != 4 || b.Count != 3 || b.Held || b.Revoked || b.IndexRevoked(4) || b.IndexSuspended(5) || !b.Contains(6) || b.Contains(7) {
		t.Errorf("lo 2 sai: %+v", b)
	}
	// Lo 3: thu hoi ca lo (0xc0 => chi so 8, 9), by = goc.
	b = got[2]
	if !b.Revoked || b.RevokedAt != 1797929041 || b.RevokedBy != fxRoot || b.Start != 8 || b.Count != 2 ||
		!b.IndexRevoked(8) || !b.IndexRevoked(9) || b.IndexRevoked(10) || b.IndexRevoked(7) {
		t.Errorf("lo 3 sai: %+v", b)
	}
	// Goc la: exists=false, mac dinh zero, khong ai duoc coi la thu hoi.
	b = got[3]
	if b.Exists || b.Root != fxRootX || b.Issuer != "" || b.Count != 0 || len(b.RevokedBits) != 0 || b.IndexRevoked(0) || b.Contains(0) {
		t.Errorf("goc la sai: %+v", b)
	}
	// Cung ket qua voi hanh dong da biet tu giao dich that: revoke_one/revoke_many/reissue thu hoi 0,3,2.
	changed := map[int64]bool{}
	for _, f := range []string{"tx-revoke_one", "tx-revoke_many", "tx-reissue"} {
		e, err := c.StatusChangedEvent(fxTx(t, "v3-chain/"+f+".json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range e.Changed {
			changed[i] = true
		}
	}
	for i := int64(0); i < 4; i++ {
		if got[0].IndexRevoked(i) != changed[i] {
			t.Errorf("bit thu hoi %d lech su kien giao dich: %v / %v", i, got[0].IndexRevoked(i), changed[i])
		}
	}
}

func TestV3BitAtMSBFirst(t *testing.T) {
	bits := []byte{0xb0, 0x01}
	set := map[int64]bool{0: true, 2: true, 3: true, 15: true}
	for j := int64(-3); j < 24; j++ {
		if BitAt(bits, j) != set[j] {
			t.Errorf("BitAt(%d) = %v, mong %v", j, BitAt(bits, j), set[j])
		}
	}
	if BitAt(nil, 0) || BitAt([]byte{}, 0) || BitAt(bits, 16) || BitAt(bits, 1<<40) {
		t.Error("ngoai lat phai la false")
	}
	if !BitAt([]byte{0x80}, 0) || BitAt([]byte{0x01}, 0) || !BitAt([]byte{0x01}, 7) {
		t.Error("MSB-first sai: bit 0 phai la bit cao cua byte 0")
	}
}

func TestV3GetBatchStatuses130IsThreeSequentialCalls(t *testing.T) {
	n := newV3Node(t)
	var sizes []int
	n.mu.Lock()
	n.views["verifier_view::get_batch_status"] = func(args []any) (int, string) {
		list := args[0].([]any)
		sizes = append(sizes, len(list))
		rows := make([]string, len(list))
		for i := range list {
			rows[i] = `{"anchored_at":"0","count":"0","exists":false,"held":false,"held_at":"0","held_by":"0x0","held_reason":0,"issuer":"0x0","reason_code":0,"revoked":false,"revoked_at":"0","revoked_bits":"0x","revoked_by":"0x0","start":"0","suspended_bits":"0x","vc_type":"0"}`
		}
		return 200, "[[" + strings.Join(rows, ",") + "]]"
	}
	n.mu.Unlock()
	roots := make([]string, 130)
	for i := range roots {
		roots[i] = fmt.Sprintf("0x%064X", i+1) // chu hoa: phai ra chu thuong
	}
	got, err := n.client(v3Pkg).GetBatchStatuses(context.Background(), roots)
	if err != nil || len(got) != 130 {
		t.Fatalf("%d %v", len(got), err)
	}
	for i := range got {
		if got[i].Root != strings.ToLower(roots[i]) {
			t.Fatalf("thu tu/chuan hoa sai tai %d: %s", i, got[i].Root)
		}
	}
	if n.count("verifier_view::get_batch_status") != 3 || fmt.Sprint(sizes) != "[64 64 2]" || n.maxPar != 1 {
		t.Errorf("130 goc phai 3 loi goi tuan tu 64/64/2: %d %v song song %d", n.count("verifier_view::get_batch_status"), sizes, n.maxPar)
	}
	// Khong dem: lan 2 goi lai du 3 loi.
	if _, err := n.client(v3Pkg).GetBatchStatuses(context.Background(), roots); err != nil || n.count("verifier_view::get_batch_status") != 6 {
		t.Errorf("trang thai lo khong duoc dem: %d", n.count("verifier_view::get_batch_status"))
	}
	// Goc sai dinh dang: 400, khong goi chuoi.
	before := n.count("verifier_view::get_batch_status")
	_, err = n.client(v3Pkg).GetBatchStatuses(context.Background(), []string{"0x12"})
	mustErr(t, err, 400, "Gốc Merkle không đúng định dạng")
	if n.count("verifier_view::get_batch_status") != before {
		t.Error("goc hong van goi chuoi")
	}
}

func TestV3GetBatchStatusRejectsBadSlices(t *testing.T) {
	row := func(count, bits string) string {
		return `[[{"anchored_at":"1","count":"` + count + `","exists":true,"held":false,"held_at":"0","held_by":"0x0","held_reason":0,"issuer":"` + fxIssuer1 + `","reason_code":0,"revoked":false,"revoked_at":"0","revoked_bits":"` + bits + `","revoked_by":"0x0","start":"0","suspended_bits":"0x00","vc_type":"1"}]]`
	}
	for name, body := range map[string]string{
		"lat ngan hon ceil(count/8)": row("9", "0x00"),
		"lat dai hon":                row("4", "0x0000"),
		"lat khong phai hex":         row("4", "0xzz"),
		"so dong lech so goc":        `[[]]`,
		"khong phai mang":            `["x"]`,
	} {
		t.Run(name, func(t *testing.T) {
			n := newV3Node(t)
			n.setView("verifier_view::get_batch_status", 200, body)
			_, err := n.client(v3Pkg).GetBatchStatuses(context.Background(), []string{fxRoot1})
			mustErr(t, err, 502, "Không đọc được gốc Merkle trên chuỗi")
		})
	}
}

// ---------------------------------------------------------------- overview, dashboard, list meta, next_index

func TestV3OverviewDashboardListMetaNextIndex(t *testing.T) {
	n := newV3Node(t)
	c := n.client(v3Pkg)
	ctx := context.Background()

	n.setViewFx(t, "verifier_view::get_overview", "v3-chain/view-get_overview.json")
	ov, err := c.GetOverview(ctx)
	want := Overview{Root: fxRoot, RosterVersion: 23, AdminActive: 2, AdminSuspended: 1, IssuerActive: 4, IssuerSuspended: 1,
		DIDActive: 9, BatchCount: 5}
	if err != nil || ov == nil || *ov != want {
		t.Errorf("get_overview sai: %+v %v\nmong %+v", ov, err, want)
	}
	admins, issuers := c.AuthorityStats(ctx)
	if admins != 3 || issuers != 5 {
		t.Errorf("AuthorityStats = %d, %d; mong 3, 5 (tong ba trang thai)", admins, issuers)
	}

	n.setViewFx(t, "verifier_view::get_issuer_dashboard", "v3-chain/view-get_issuer_dashboard.json")
	d, err := c.GetIssuerDashboard(ctx, fxIssuer1)
	wd := IssuerDashboard{DIDActive: true, DID: "did:vnu:" + fxIssuer1, RoleExists: true, RoleStatus: "active", Active: true,
		VCTypeMask: 3, ApprovedBy: fxRoot, ListExists: true, NextIndex: 10, RevokedCount: 5, SuspendedCount: 1,
		WindowCount: 0, Version: 11, UpdatedAt: 1797929041}
	if err != nil || d == nil || *d != wd {
		t.Errorf("get_issuer_dashboard sai: %+v %v\nmong %+v", d, err, wd)
	}

	n.setViewFx(t, "status_list::next_index", "v3-chain/view-next_index.json")
	if ni, err := c.GetNextIndex(ctx, fxIssuer1); err != nil || ni != 10 {
		t.Errorf("next_index = %d %v, mong 10", ni, err)
	}
	n.setView("status_list::next_index", 500, `{"message":"x"}`)
	_, err = c.GetNextIndex(ctx, fxIssuer1)
	mustErr(t, err, 502, "Không đọc được danh sách trạng thái")

	n.setViewFx(t, "status_list::get_list_meta", "v3-chain/view-get_list_meta.json")
	m := c.GetListMeta(ctx, fxIssuer1)
	if m == nil || *m != (OnChainListMeta{Exists: true, NextIndex: 10, Revoked: 5, Suspended: 1, Version: 11, UpdatedAt: 1797929041}) {
		t.Errorf("get_list_meta sai: %+v", m)
	}
	if got := c.LiveIssued(ctx, fxIssuer1); got != 5 {
		t.Errorf("LiveIssued = %d, mong next_index - revoked = 5", got)
	}
}

// ---------------------------------------------------------------- su kien tu giao dich that

func TestV3EventsFromRealTransactions(t *testing.T) {
	c := New(&config.Config{ContractAddress: v3Pkg, VerifyOnChain: true})

	e, err := c.BatchAnchoredEvent(fxTx(t, "v3-chain/tx-anchor_batch.json"))
	if err != nil || e == nil || *e != (BatchAnchoredEvent{Root: fxRoot1, Issuer: fxIssuer1, VCType: 1, Start: 0, Count: 4}) {
		t.Errorf("tx-anchor_batch: %+v %v", e, err)
	}
	if err := e.Check(fxRoot1, fxIssuer1, 1, 0, 4); err != nil {
		t.Errorf("Check dung bi tu choi: %v", err)
	}
	for _, bad := range [][5]any{{fxRoot2, fxIssuer1, 1, 0, 4}, {fxRoot1, fxCon, 1, 0, 4}, {fxRoot1, fxIssuer1, 2, 0, 4},
		{fxRoot1, fxIssuer1, 1, 1, 4}, {fxRoot1, fxIssuer1, 1, 0, 5}} {
		mustErr(t, e.Check(bad[0].(string), bad[1].(string), int64(bad[2].(int)), int64(bad[3].(int)), int64(bad[4].(int))), 400, "Sự kiện neo trên chuỗi không khớp")
	}
	// reissue cung phat VCBatchAnchoredEvent (start 7, count 1).
	if e, err := c.BatchAnchoredEvent(fxTx(t, "v3-chain/tx-reissue.json")); err != nil || e.Start != 7 || e.Count != 1 {
		t.Errorf("tx-reissue: %+v %v", e, err)
	}

	// revoke_many: yeu cau [0,3,9999] nhung su kien chi ghi chi so THUC SU doi = [3] (khong con 'skipped').
	s, err := c.StatusChangedEvent(fxTx(t, "v3-chain/tx-revoke_many.json"))
	if err != nil || s == nil || s.Issuer != fxIssuer1 || s.By != fxIssuer1 || s.Action != ActionRevoke ||
		len(s.Changed) != 1 || s.Changed[0] != 3 || s.ReasonCode != 0 {
		t.Errorf("tx-revoke_many: %+v %v", s, err)
	}
	if s, err := c.StatusChangedEvent(fxTx(t, "v3-chain/tx-reinstate_one.json")); err != nil || s.Action != ActionReinstate || s.By != fxRoot || s.Changed[0] != 2 {
		t.Errorf("tx-reinstate_one: %+v %v", s, err)
	}
	if s, err := c.StatusChangedEvent(fxTx(t, "v3-chain/tx-suspend_one.json")); err != nil || s.Action != ActionSuspend || s.Changed[0] != 1 {
		t.Errorf("tx-suspend_one: %+v %v", s, err)
	}
	if s, err := c.StatusChangedEvent(fxTx(t, "v3-chain/tx-reissue.json")); err != nil || s.ReasonCode != ReasonReissue || s.Changed[0] != 2 {
		t.Errorf("tx-reissue (ly do co dinh 5): %+v %v", s, err)
	}

	rr, err := c.RootRevokedEvent(fxTx(t, "v3-chain/tx-revoke_root.json"))
	if err != nil || rr == nil || *rr != (RootRevokedEvent{Root: fxRoot3, Issuer: fxIssuer1, By: fxRoot, Start: 8, Count: 2}) {
		t.Errorf("tx-revoke_root: %+v %v", rr, err)
	}
	sr, err := c.StatusRangeRevokedEvent(fxTx(t, "v3-chain/tx-revoke_root.json"))
	if err != nil || sr == nil || *sr != (StatusRangeRevokedEvent{Issuer: fxIssuer1, By: fxRoot, Start: 8, Count: 2, ChangedCount: 2}) {
		t.Errorf("tx-revoke_root (dai): %+v %v", sr, err)
	}

	as, err := c.AdminStatusChangedEvent(fxTx(t, "v3-chain/tx-suspend_admin.json"))
	if err != nil || as == nil || *as != (AdminStatusChangedEvent{Admin: fxAdmin2S, By: fxRoot, Status: "suspended"}) {
		t.Errorf("tx-suspend_admin: %+v %v", as, err)
	}
	as, err = c.AdminStatusChangedEvent(fxTx(t, "v3-chain/tx-reactivate_admin.json"))
	if err != nil || as.Status != "active" || as.Admin != "0x231f8bf22f1cfd5faab27dafce0f3eb2e992346e53b62a0196ee7b0b5ef80114" {
		t.Errorf("tx-reactivate_admin: %+v %v", as, err)
	}

	// Thieu su kien => 400 (giao dich khac hang); tx == nil (VERIFY_ONCHAIN=false) => nil, nil.
	_, err = c.BatchAnchoredEvent(fxTx(t, "v3-chain/tx-revoke_one.json"))
	mustErr(t, err, 400, "Giao dịch không phát sự kiện VCBatchAnchoredEvent")
	if e, err := c.BatchAnchoredEvent(nil); e != nil || err != nil {
		t.Errorf("tx nil: %+v %v", e, err)
	}
	// Truong sai kieu => 400 (khong ghi chi muc voi gia tri zero).
	bad := fxTx(t, "v3-chain/tx-anchor_batch.json")
	for i := range bad.Events {
		if strings.HasSuffix(bad.Events[i].Type, "::VCBatchAnchoredEvent") {
			bad.Events[i].Data["count"] = "khong-phai-so"
		}
	}
	_, err = c.BatchAnchoredEvent(bad)
	mustErr(t, err, 400, "thiếu hoặc sai trường count")
}

// ---------------------------------------------------------------- multisig

// msValidTx dung giao dich THUC THI HOP LE tu fixture that multisig/31-execute-with-explicit-payload.json:
// 31 co payload tuong minh (grant_admin) nhung lenh ben trong that bai (TransactionExecutionFailed, abort
// 2006 do dia chi dich chua co DID). Ban dan xuat: bo su kien Failed, them TransactionExecutionSucceeded
// voi cung truong (executor, multisig_account, num_approvals, sequence_number, transaction_payload) - la
// dang cua su kien Succeeded that trong multisig/04-execute-accept-root.json. Moi thu khac giu nguyen.
func msValidTx(t *testing.T) map[string]any {
	t.Helper()
	var tx map[string]any
	if err := json.Unmarshal(readFx(t, "multisig/31-execute-with-explicit-payload.json"), &tx); err != nil {
		t.Fatal(err)
	}
	evs := tx["events"].([]any)
	out := make([]any, 0, len(evs))
	for _, e := range evs {
		em := e.(map[string]any)
		if em["type"] == "0x1::multisig_account::TransactionExecutionFailed" {
			d := em["data"].(map[string]any)
			delete(d, "execution_error")
			em["type"] = "0x1::multisig_account::TransactionExecutionSucceeded"
		}
		out = append(out, em)
	}
	tx["events"] = out
	return tx
}

func msEvent(tx map[string]any, typ string) map[string]any {
	for _, e := range tx["events"].([]any) {
		em := e.(map[string]any)
		if em["type"] == typ {
			return em["data"].(map[string]any)
		}
	}
	return nil
}

type msEnv struct {
	n    *v3Node
	c    *Client
	tx   map[string]any
	root string
}

// newMsEnv: fullnode gia voi giao dich (da sua), get_root_admin va owners.
func newMsEnv(t *testing.T, tx map[string]any, root string, owners []string) *msEnv {
	t.Helper()
	n := newV3Node(t)
	b, _ := json.Marshal(tx)
	n.txs[msHash31] = string(b)
	n.setView("authority::get_root_admin", 200, `["`+root+`"]`)
	ob, _ := json.Marshal([][]string{owners})
	n.setView("multisig_account::owners", 200, string(ob))
	return &msEnv{n: n, c: n.client(msPkg), tx: tx, root: root}
}

// verifyTx doc giao dich theo hash roi xac minh bang VerifyMultisigTx (duong that cua san pham: handlers/txroute.go doc MOT lan
// roi chon duong). Task 145.35 muc 8: ham chet da bi go khoi san pham; moi ca vi pham giu nguyen.
func (e *msEnv) verifyTx(hash, fn, actor string, args []Arg) (*Transaction, error) {
	tx, err := e.c.GetTransaction(context.Background(), hash)
	if err != nil {
		return nil, err
	}
	return e.c.VerifyMultisigTx(context.Background(), tx, fn, actor, args)
}

func (e *msEnv) verify(actor string) (*Transaction, error) {
	return e.verifyTx(msHash31, msPkg+"::authority::grant_admin", actor, []Arg{ArgAddress(msTarget)})
}

func TestV3MultisigAcceptsValidExecution(t *testing.T) {
	e := newMsEnv(t, msValidTx(t), msAcct, []string{msOwner1, msOwner2})
	tx, err := e.verify(msOwner2)
	if err != nil || tx == nil || tx.Hash != msHash31 {
		t.Fatalf("ban hop le bi tu choi: %+v %v", tx, err)
	}
	// Chuan hoa dia chi: actor viet hoa, owners viet hoa va rut gon van khop; root tren chuoi viet hoa.
	up := func(s string) string { return "0x" + strings.ToUpper(s[2:]) }
	e = newMsEnv(t, msValidTx(t), up(msAcct), []string{up(msOwner1), up(msOwner2)})
	if tx, err := e.verify(up(msOwner2)); err != nil || tx == nil {
		t.Errorf("dia chi viet hoa phai duoc chap nhan sau chuan hoa: %v", err)
	}
	// Ba lan doc chuoi: owners khong dem (chap nhan giao dich ghi phai doc moi).
	e = newMsEnv(t, msValidTx(t), msAcct, []string{msOwner1, msOwner2})
	_, _ = e.verify(msOwner2)
	_, _ = e.verify(msOwner2)
	if got := e.n.count("multisig_account::owners"); got != 2 {
		t.Errorf("owners phai doc moi moi lan chap nhan ghi: %d loi goi, mong 2", got)
	}
	// (Ca "VERIFY_ONCHAIN=false => nil, nil" cua ham da go bi bo: o san pham, che do khong noi chuoi
	// duoc chon o handlers.readRoutedTx/verifyRoutedTx, khong o VerifyMultisigTx; duoc kiem bang bo API offline va
	// handlers TestOfflineRegisterBatchStartMustBeNext/TestCouncilOnlyDeniedUsesCouncilMessage.)
}

func TestV3MultisigRejectsRealFixtures(t *testing.T) {
	// 31 nguyen ban: giao dich ngoai success=true nhung lenh ben trong Failed (spike R3).
	var raw map[string]any
	if err := json.Unmarshal(readFx(t, "multisig/31-execute-with-explicit-payload.json"), &raw); err != nil {
		t.Fatal(err)
	}
	if raw["success"] != true {
		t.Fatal("gia dinh fixture 31: success phai la true")
	}
	e := newMsEnv(t, raw, msAcct, []string{msOwner1, msOwner2})
	_, err := e.verify(msOwner2)
	mustErr(t, err, 400, "TransactionExecutionFailed")

	// 04: thuc thi KHONG kem payload (transaction_payload = null).
	if err := json.Unmarshal(readFx(t, "multisig/04-execute-accept-root.json"), &raw); err != nil {
		t.Fatal(err)
	}
	e = newMsEnv(t, raw, msAcct, []string{msOwner1, msOwner2})
	_, err = e.verify("0xd618c3ea5100b20f77e62c7aa2aa004d056765304750ba33ffdd0c1a23b1a43f")
	mustErr(t, err, 400, "không kèm payload tường minh")
	// 12 (execute grant-admin-no-did) cung co null payload.
	if err := json.Unmarshal(readFx(t, "multisig/12-execute-grant-admin-no-did.json"), &raw); err != nil {
		t.Fatal(err)
	}
	e = newMsEnv(t, raw, msAcct, []string{msOwner1, msOwner2})
	_, err = e.verify(msOwner2)
	mustErr(t, err, 400, "không kèm payload tường minh")
}

func TestV3MultisigRejectsDerivedViolations(t *testing.T) {
	owners := []string{msOwner1, msOwner2}
	cases := []struct {
		name   string
		mutate func(tx map[string]any)
		root   string
		owners []string
		actor  string
		fn     string
		args   []Arg
		status int
		msg    string
	}{
		{name: "sender khong thuoc owners", owners: []string{msOwner1, msStranger}, status: 400, msg: "không thuộc hội đồng"},
		{name: "owners rong", owners: []string{}, status: 400, msg: "không thuộc hội đồng"},
		{name: "multisig_address khac root tren chuoi", root: fxRoot, status: 400, msg: "không phải root hiện tại"},
		{name: "executor trong su kien khac actor", mutate: func(tx map[string]any) {
			msEvent(tx, "0x1::multisig_account::TransactionExecutionSucceeded")["executor"] = msOwner1
		}, status: 400, msg: "Người thực thi trong sự kiện không khớp"},
		{name: "sender giao dich khac actor", actor: msOwner1, status: 400, msg: "Người gửi giao dịch không khớp"},
		{name: "su kien Succeeded cua multisig khac", mutate: func(tx map[string]any) {
			msEvent(tx, "0x1::multisig_account::TransactionExecutionSucceeded")["multisig_account"] = fxRoot
		}, status: 400, msg: "tài khoản multisig khác"},
		{name: "khong co su kien Succeeded", mutate: func(tx map[string]any) {
			msEvent(tx, "0x1::multisig_account::TransactionExecutionSucceeded")["x"] = 1
			for _, e := range tx["events"].([]any) {
				em := e.(map[string]any)
				if em["type"] == "0x1::multisig_account::TransactionExecutionSucceeded" {
					em["type"] = "0x1::multisig_account::Vote"
				}
			}
		}, status: 400, msg: "không có sự kiện TransactionExecutionSucceeded"},
		{name: "co ca Succeeded lan Failed", mutate: func(tx map[string]any) {
			tx["events"] = append(tx["events"].([]any), map[string]any{"type": "0x1::multisig_account::TransactionExecutionFailed",
				"data": map[string]any{"executor": msOwner2, "multisig_account": msAcct}})
		}, status: 400, msg: "TransactionExecutionFailed"},
		{name: "giao dich ngoai that bai", mutate: func(tx map[string]any) {
			tx["success"] = false
			tx["vm_status"] = "Move abort in 0x1::multisig_account: ENOT_OWNER"
		}, status: 400, msg: "Giao dịch thất bại trên chuỗi"},
		{name: "khong phai multisig_payload", mutate: func(tx map[string]any) {
			tx["payload"].(map[string]any)["type"] = "entry_function_payload"
		}, status: 400, msg: "không phải giao dịch thực thi của hội đồng"},
		{name: "payload tuong minh rong", mutate: func(tx map[string]any) {
			tx["payload"].(map[string]any)["transaction_payload"] = nil
		}, status: 400, msg: "không kèm payload tường minh"},
		{name: "ham sai", fn: msPkg + "::authority::revoke_admin", status: 400, msg: "Giao dịch gọi hàm"},
		{name: "tham so sai", args: []Arg{ArgAddress(fxHolder)}, status: 400, msg: "Tham số thứ 1"},
		{name: "tham so sai kieu", args: []Arg{ArgU64(1)}, status: 400, msg: "Tham số thứ 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := msValidTx(t)
			if tc.mutate != nil {
				tc.mutate(tx)
			}
			root, own, actor, fn, args := tc.root, tc.owners, tc.actor, tc.fn, tc.args
			if root == "" {
				root = msAcct
			}
			if own == nil {
				own = owners
			}
			if actor == "" {
				actor = msOwner2
			}
			if fn == "" {
				fn = msPkg + "::authority::grant_admin"
			}
			if args == nil {
				args = []Arg{ArgAddress(msTarget)}
			}
			e := newMsEnv(t, tx, root, own)
			_, err := e.verifyTx(msHash31, fn, actor, args)
			mustErr(t, err, tc.status, tc.msg)
		})
	}
}

const msStranger = "0x00000000000000000000000000000000000000000000000000000000000fffff"

func TestV3MultisigChainReadFailureIsNeverAccept(t *testing.T) {
	for name, set := range map[string]func(e *msEnv){
		"owners loi":          func(e *msEnv) { e.n.setView("multisig_account::owners", 400, `{"message":"abort"}`) },
		"owners hinh sai":     func(e *msEnv) { e.n.setView("multisig_account::owners", 200, `["x"]`) },
		"owners dia chi hong": func(e *msEnv) { e.n.setView("multisig_account::owners", 200, `[["0xzz"]]`) },
		"get_root_admin loi":  func(e *msEnv) { e.n.setView("authority::get_root_admin", 500, `{"message":"x"}`) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newMsEnv(t, msValidTx(t), msAcct, []string{msOwner1, msOwner2})
			set(e)
			tx, err := e.verify(msOwner2)
			if tx != nil || err == nil {
				t.Fatalf("khong doc duoc chuoi ma van chap nhan: %+v %v", tx, err)
			}
			if he, ok := err.(*httpx.Error); !ok || he.Status != 502 {
				t.Errorf("mong 502, nhan %v", err)
			}
		})
	}
	// Giao dich khong ton tai tren chuoi.
	e := newMsEnv(t, msValidTx(t), msAcct, []string{msOwner1, msOwner2})
	_, err := e.verifyTx("0x"+strings.Repeat("ab", 32), "f", msOwner2, nil)
	mustErr(t, err, 400, "Không tìm thấy giao dịch này trên chuỗi")
}

func TestV3MultisigOwnersCachedAndThreshold(t *testing.T) {
	n := newV3Node(t)
	c := n.client(msPkg)
	n.setView("multisig_account::owners", 200, `[["`+msOwner1+`","`+msOwner2+`"]]`)
	n.setView("multisig_account::num_signatures_required", 200, `["2"]`)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		o, err := c.GetMultisigOwners(ctx, msAcct)
		if err != nil || len(o) != 2 || o[0] != msOwner1 || o[1] != msOwner2 {
			t.Fatalf("%v %v", o, err)
		}
	}
	if n.count("multisig_account::owners") != 1 {
		t.Errorf("GetMultisigOwners (dang nhap) phai dem 5 s: %d loi goi", n.count("multisig_account::owners"))
	}
	if th, err := c.GetMultisigThreshold(ctx, msAcct); err != nil || th != 2 {
		t.Errorf("threshold %d %v, mong 2", th, err)
	}
	n.setView("multisig_account::num_signatures_required", 400, `{"message":"x"}`)
	_, err := c.GetMultisigThreshold(ctx, msAcct)
	mustErr(t, err, 502, "Không đọc được hội đồng trên chuỗi")
}
