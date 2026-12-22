package chain

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Chế độ không phụ thuộc chuỗi (VERIFY_ONCHAIN=false).
//
// Chỉ dùng khi phát triển hoặc chạy kiểm thử tự động, lúc chưa có chuỗi thật
// hoặc chuỗi bị dựng lại. Khi đó các câu hỏi "địa chỉ này có phải issuer đang
// hoạt động không" được trả lời bằng CHỈ MỤC TRONG CSDL thay vì view function.
//
// Cố ý KHÔNG trả true vô điều kiện: luồng phân quyền vẫn phải có ý nghĩa —
// một holder vẫn bị chặn khỏi tuyến issuer — nếu không bài kiểm thử chẳng
// chứng minh được điều gì. Phải khớp từng hành vi với backend TypeScript
// (backend/src/chain/offline.ts), nếu không bộ đối chiếu parity sẽ báo lệch.
type offlineDB struct {
	pool *pgxpool.Pool
	once sync.Once
}

// UseOfflineSource trỏ client sang CSDL khi chạy không có chuỗi. Gọi sau khi
// đã mở kết nối Postgres; không gọi thì client vẫn hỏi fullnode như thường.
func (c *Client) UseOfflineSource(pool *pgxpool.Pool) {
	if c.cfg.VerifyOnChain {
		return
	}
	c.offline = &offlineDB{pool: pool}
}

// Offline cho biết client đang trả lời bằng CSDL thay vì chuỗi.
func (c *Client) Offline() bool { return c.offline != nil }

func (o *offlineDB) warnOnce() {
	o.once.Do(func() {
		slog.Warn("VERIFY_ONCHAIN=false — quyền và trạng thái DID đọc từ CSDL thay vì chuỗi. " +
			"TUYỆT ĐỐI không bật cấu hình này ở môi trường thật.")
	})
}

func (o *offlineDB) role(ctx context.Context, address string) string {
	o.warnOnce()
	addr, err := NormalizeAddress(address)
	if err != nil {
		return ""
	}
	var role string
	if o.pool.QueryRow(ctx, `SELECT role FROM entities WHERE address = $1`, addr).
		Scan(&role) != nil {
		return ""
	}
	return role
}

// rootFromDB trả hàng duy nhất có role='root' (accept_root giữ bất biến đó).
func (o *offlineDB) rootFromDB(ctx context.Context) string {
	o.warnOnce()
	var addr string
	_ = o.pool.QueryRow(ctx,
		`SELECT address FROM entities WHERE role = 'root' ORDER BY updated_at DESC LIMIT 1`).Scan(&addr)
	return addr
}

func (o *offlineDB) isAdmin(ctx context.Context, a string) bool {
	r := o.role(ctx, a)
	return r == "admin" || r == "root"
}

func (o *offlineDB) isIssuer(ctx context.Context, a string) bool {
	return o.role(ctx, a) == "issuer"
}

func (o *offlineDB) hasActiveDID(ctx context.Context, address string) bool {
	o.warnOnce()
	addr, err := NormalizeAddress(address)
	if err != nil {
		return false
	}
	var n int
	err = o.pool.QueryRow(ctx, `SELECT 1 FROM did_documents d
		  JOIN entities e ON e.id = d.entity_id
		 WHERE e.address = $1 AND d.status = 'active'`, addr).Scan(&n)
	return err == nil
}

const offlineDIDCols = `did, document_cid, document_hash, status, version`

func (o *offlineDB) scanDID(ctx context.Context, sql string, arg any) *OnChainDID {
	o.warnOnce()
	var d OnChainDID
	if o.pool.QueryRow(ctx, sql, arg).
		Scan(&d.DID, &d.DocumentCID, &d.DocumentHash, &d.Status, &d.Version) != nil {
		return nil
	}
	return &d
}

func (o *offlineDB) resolveDID(ctx context.Context, did string) *OnChainDID {
	return o.scanDID(ctx, `SELECT `+offlineDIDCols+` FROM did_documents WHERE did = $1`, did)
}

func (o *offlineDB) resolveDIDByOwner(ctx context.Context, address string) *OnChainDID {
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil
	}
	return o.scanDID(ctx, `SELECT d.did, d.document_cid, d.document_hash, d.status, d.version
		  FROM did_documents d JOIN entities e ON e.id = d.entity_id
		 WHERE e.address = $1`, addr)
}

// ---------- Gói v3: gốc Merkle và danh sách trạng thái theo CHỈ MỤC CSDL ----------
// Tương đương view của vc_anchor / status_list, dựng từ bảng vc_batches (gốc, đơn vị, loại, dải
// [start, start+count)) và credentials (trạng thái từng chỉ số). Không trả "true" vô điều kiện: chỉ số
// không có hàng nào thì used=false; gốc chưa đăng ký thì không tồn tại. Chỉ mục KHÔNG mô hình hoá việc
// root thu hồi cả gốc (revoke_root) hay tạm giữ gốc nên revoked/held luôn false ở đây.

func (o *offlineDB) root(ctx context.Context, root string) *OnChainRoot {
	o.warnOnce()
	var r OnChainRoot
	err := o.pool.QueryRow(ctx,
		`SELECT issuer_address, vc_type, start_index, item_count, floor(extract(epoch FROM anchored_at))::bigint
		   FROM vc_batches WHERE merkle_root = $1`, strings.ToLower(root)).
		Scan(&r.Issuer, &r.VCType, &r.Start, &r.Count, &r.AnchoredAt)
	if err != nil {
		return nil
	}
	return &r
}

func (o *offlineDB) rootCount(ctx context.Context) (int, error) {
	o.warnOnce()
	var n int
	if err := o.pool.QueryRow(ctx, `SELECT count(*) FROM vc_batches`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (o *offlineDB) status(ctx context.Context, issuer string, index int) *OnChainStatus {
	o.warnOnce()
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil
	}
	var st string
	err = o.pool.QueryRow(ctx,
		`SELECT status::text FROM credentials WHERE issuer_address = $1 AND status_index = $2`,
		addr, index).Scan(&st)
	if errors.Is(err, pgx.ErrNoRows) {
		// Không có hàng nào: chỉ số chưa dùng.
		return &OnChainStatus{}
	}
	if err != nil {
		// Lỗi truy vấn KHÔNG phải "chưa dùng": nil = không đọc được (người gọi không coi là used=false).
		return nil
	}
	return &OnChainStatus{Used: true, Revoked: st == "revoked", Suspended: st == "suspended"}
}

// statusList dựng bitstring từ chỉ mục: bit i = văn bằng có status_index i đang thu hồi / tạm ngưng.
func (o *offlineDB) statusList(ctx context.Context, issuer string, purpose int) []byte {
	o.warnOnce()
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil
	}
	want := "suspended"
	if purpose == PurposeRevoke {
		want = "revoked"
	}
	rows, err := o.pool.Query(ctx,
		`SELECT status_index FROM credentials
		  WHERE issuer_address = $1 AND status_index IS NOT NULL AND status::text = $2`, addr, want)
	if err != nil {
		return nil
	}
	defer rows.Close()
	bits := make([]byte, StatusListBytes)
	for rows.Next() {
		var i int
		if rows.Scan(&i) != nil {
			return nil
		}
		if i >= 0 && i < StatusListSize {
			bits[i>>3] |= 0x80 >> (uint(i) & 7)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return bits
}

// listMeta là số liệu danh sách theo chỉ mục. NextIndex = max(start + count) của các lô đã đăng ký
// (đúng cả khi phong bì của lô chưa tải hết). Version ở đây là xấp xỉ: next_index + revoked + suspended
// (chuỗi tăng version mỗi giao dịch, chỉ mục không biết ranh giới giao dịch) nên không dùng làm khoá
// đệm ở chế độ này.
func (o *offlineDB) listMeta(ctx context.Context, issuer string) *OnChainListMeta {
	o.warnOnce()
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return nil
	}
	var m OnChainListMeta
	err = o.pool.QueryRow(ctx,
		`SELECT COALESCE((SELECT max(start_index + item_count) FROM vc_batches WHERE issuer_address = $1), 0),
		        count(*) FILTER (WHERE status = 'revoked'),
		        count(*) FILTER (WHERE status = 'suspended'),
		        COALESCE(floor(extract(epoch FROM max(updated_at)))::bigint, 0)
		   FROM credentials WHERE issuer_address = $1`, addr).
		Scan(&m.NextIndex, &m.Revoked, &m.Suspended, &m.UpdatedAt)
	if err != nil {
		return nil
	}
	m.Exists = m.NextIndex > 0
	m.Version = m.NextIndex + m.Revoked + m.Suspended
	return &m
}

// ---------- View gộp của verifier_view theo CHỈ MỤC CSDL ----------
// Như mọi hàm offline: không bịa thứ chỉ có trên chuỗi (mặt nạ loại, hạn, cha, cửa sổ, tạm giữ gốc,
// khoá); lỗi truy vấn thì trả "không có / chưa neo" — hướng an toàn, không bao giờ "còn hiệu lực".

// didOf trả chuỗi DID và trạng thái ("active"…) của một địa chỉ đã chuẩn hoá; ok = false: chưa có DID.
func (o *offlineDB) didOf(ctx context.Context, addr string) (did, status string, ok bool) {
	o.warnOnce()
	err := o.pool.QueryRow(ctx, `SELECT d.did, d.status::text
		  FROM did_documents d JOIN entities e ON e.id = d.entity_id
		 WHERE e.address = $1`, addr).Scan(&did, &status)
	return did, status, err == nil
}

func (o *offlineDB) identity(ctx context.Context, addr string) *Identity {
	role := o.role(ctx, addr)
	did, st, has := o.didOf(ctx, addr)
	id := &Identity{HasDID: has, DIDStatus: st, DIDActive: has && st == "active", DID: did,
		IsRoot: role == "root", AdminActive: role == "admin" || role == "root"}
	id.CanDelegate = id.AdminActive
	if role == "admin" {
		id.AdminStatus = "active"
	}
	if role == "issuer" {
		id.IssuerStatus, id.IssuerActive = "active", true
	}
	return id
}

func (o *offlineDB) roles(ctx context.Context, addrs []string) []RoleBrief {
	out := make([]RoleBrief, len(addrs))
	for i, a := range addrs {
		out[i] = RoleBrief{Address: a}
		if r := o.role(ctx, a); r == "admin" || r == "issuer" {
			out[i].Exists, out[i].IsAdmin, out[i].Status = true, r == "admin", "active"
		}
	}
	return out
}

// sliceBits cắt dải [start, start+count) của bitstring đầy đủ thành lát bit của lô (bit j = chỉ số start+j).
func sliceBits(full []byte, start, count int64) []byte {
	out := make([]byte, (count+7)/8)
	for j := int64(0); j < count; j++ {
		if BitAt(full, start+j) {
			out[j>>3] |= 0x80 >> (uint(j) & 7)
		}
	}
	return out
}

func (o *offlineDB) batchStatus(ctx context.Context, root string) BatchStatus {
	b := BatchStatus{Root: root}
	r := o.root(ctx, root)
	if r == nil {
		return b
	}
	rev := o.statusList(ctx, r.Issuer, PurposeRevoke)
	sus := o.statusList(ctx, r.Issuer, PurposeSuspend)
	if rev == nil || sus == nil {
		return b
	}
	b.Exists, b.Issuer, b.VCType, b.Start, b.Count, b.AnchoredAt = true, r.Issuer, r.VCType, r.Start, r.Count, r.AnchoredAt
	b.RevokedBits, b.SuspendedBits = sliceBits(rev, r.Start, r.Count), sliceBits(sus, r.Start, r.Count)
	return b
}

func (o *offlineDB) dashboard(ctx context.Context, addr string) *IssuerDashboard {
	d := &IssuerDashboard{}
	did, st, has := o.didOf(ctx, addr)
	d.DID, d.DIDActive = did, has && st == "active"
	if o.role(ctx, addr) == "issuer" {
		d.RoleExists, d.RoleStatus, d.Active = true, "active", true
	}
	if m := o.listMeta(ctx, addr); m != nil {
		d.ListExists, d.NextIndex, d.RevokedCount, d.SuspendedCount = m.Exists, m.NextIndex, m.Revoked, m.Suspended
		d.Version, d.UpdatedAt = m.Version, m.UpdatedAt
	}
	return d
}

func (o *offlineDB) overview(ctx context.Context) *Overview {
	o.warnOnce()
	ov := &Overview{Root: o.rootFromDB(ctx)}
	_ = o.pool.QueryRow(ctx, `SELECT
		  (SELECT count(*) FROM entities WHERE role = 'admin'),
		  (SELECT count(*) FROM entities WHERE role = 'issuer'),
		  (SELECT count(*) FROM did_documents WHERE status::text = 'active'),
		  (SELECT count(*) FROM did_documents WHERE status::text = 'suspended'),
		  (SELECT count(*) FROM did_documents WHERE status::text = 'revoked'),
		  (SELECT count(*) FROM vc_batches)`).
		Scan(&ov.AdminActive, &ov.IssuerActive, &ov.DIDActive, &ov.DIDSuspended, &ov.DIDRevoked, &ov.BatchCount)
	return ov
}

type offlineCounts struct{ admins, issuers, dids int }

func (o *offlineDB) counts(ctx context.Context) offlineCounts {
	o.warnOnce()
	var c offlineCounts
	_ = o.pool.QueryRow(ctx, `SELECT
		  (SELECT count(*) FROM entities WHERE role IN ('admin','root')),
		  (SELECT count(*) FROM entities WHERE role = 'issuer'),
		  (SELECT count(*) FROM did_documents)`).
		Scan(&c.admins, &c.issuers, &c.dids)
	return c
}

// roleInfo — bản đối ứng ngoài chuỗi của authority::get_role. Không bịa ra
// vc_type_mask hay hạn uỷ quyền: những thứ đó chỉ tồn tại trên chuỗi, và trả
// về số liệu tưởng tượng còn tệ hơn trả về rỗng. Phải khớp hành vi của
// backend/src/chain/offline.ts, nếu không bộ đối chiếu parity sẽ báo lệch.
func (o *offlineDB) roleInfo(ctx context.Context, address string) *OnChainRole {
	r := o.role(ctx, address)
	if r != "admin" && r != "root" && r != "issuer" {
		return nil
	}
	return &OnChainRole{Status: "active"}
}

// liveIssued đếm VC đang ACTIVE của issuer theo chỉ mục (tạm ngưng không tính).
func (o *offlineDB) liveIssued(ctx context.Context, issuer string) int {
	o.warnOnce()
	addr, err := NormalizeAddress(issuer)
	if err != nil {
		return 0
	}
	var n int
	_ = o.pool.QueryRow(ctx,
		`SELECT count(*) FROM credentials WHERE issuer_address = $1 AND status = 'active'`, addr).Scan(&n)
	return n
}

// roster — bản ngoài chuỗi của Client.Roster: chỉ mục không biết bản ghi đã thu hồi, hết hạn
// hay quan hệ uỷ quyền (chỉ có trên chuỗi), nên chỉ liệt kê các tài khoản ĐANG mang vai trò
// trong CSDL, đều "active". Không bịa trạng thái khác.
func (o *offlineDB) roster(ctx context.Context, kind string) ([]RosterEntry, error) {
	o.warnOnce()
	role := "issuer"
	if kind == "admins" {
		role = "admin"
	}
	rows, err := o.pool.Query(ctx,
		`SELECT address, extract(epoch FROM created_at)::bigint FROM entities WHERE role = $1 ORDER BY created_at DESC`, role)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RosterEntry{}
	for rows.Next() {
		var e RosterEntry
		if err := rows.Scan(&e.Address, &e.ApprovedAt); err != nil {
			return nil, err
		}
		e.Status = RosterActive
		out = append(out, e)
	}
	return out, rows.Err()
}

// didRoster — bản ngoài chuỗi của Client.DIDRoster, từ bảng did_documents.
func (o *offlineDB) didRoster(ctx context.Context) ([]DIDEntry, error) {
	o.warnOnce()
	rows, err := o.pool.Query(ctx, `SELECT e.address, d.did, d.status::text,
		       extract(epoch FROM d.created_at)::bigint, extract(epoch FROM d.updated_at)::bigint, d.version
		  FROM did_documents d JOIN entities e ON e.id = d.entity_id
		 ORDER BY d.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DIDEntry{}
	for rows.Next() {
		var e DIDEntry
		if err := rows.Scan(&e.Owner, &e.DID, &e.Status, &e.CreatedAt, &e.UpdatedAt, &e.Version); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
