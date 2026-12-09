package services

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

const didCols = `id, entity_id, did, document_cid, document_hash, doc_json, version, status, tx_hash, created_at, updated_at`

func scanDID(row pgx.Row) (*db.DIDDocument, error) {
	var d db.DIDDocument
	err := row.Scan(&d.ID, &d.EntityID, &d.DID, &d.DocumentCID, &d.DocumentHash,
		&d.DocJSON, &d.Version, &d.Status, &d.TxHash, &d.CreatedAt, &d.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *Store) DIDByDID(ctx context.Context, did string) (*db.DIDDocument, error) {
	return scanDID(s.DB.Pool.QueryRow(ctx, `SELECT `+didCols+` FROM did_documents WHERE did = $1`, did))
}

// IsDIDDocumentCID — CID này có phải tài liệu của một DID đã ghi nhận không.
func (s *Store) IsDIDDocumentCID(ctx context.Context, cid string) (bool, error) {
	var ok bool
	err := s.DB.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM did_documents WHERE document_cid = $1)`, cid).Scan(&ok)
	return ok, err
}

func (s *Store) DIDByAddress(ctx context.Context, address string) (*db.DIDDocument, error) {
	return scanDID(s.DB.Pool.QueryRow(ctx,
		`SELECT d.`+`id, d.entity_id, d.did, d.document_cid, d.document_hash, d.doc_json,
		        d.version, d.status, d.tx_hash, d.created_at, d.updated_at
		   FROM did_documents d JOIN entities e ON e.id = d.entity_id
		  WHERE e.address = $1`, address))
}

type SaveDIDInput struct {
	EntityID, DID, DocumentCID, DocumentHash, TxHash string
	DocJSON                                          map[string]any
}

func (s *Store) SaveDID(ctx context.Context, in SaveDIDInput) (*db.DIDDocument, error) {
	d, err := scanDID(s.DB.Pool.QueryRow(ctx,
		`INSERT INTO did_documents (entity_id, did, document_cid, document_hash, doc_json, tx_hash)
		 VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+didCols,
		in.EntityID, in.DID, in.DocumentCID, in.DocumentHash, in.DocJSON, in.TxHash))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, httpx.Conflict("DID này đã được ghi nhận")
		}
		return nil, err
	}
	return d, nil
}

type UpdateDIDInput struct {
	EntityID, DID, DocumentCID, DocumentHash, TxHash string
	DocJSON                                          map[string]any
	Version                                          int
}

// UpdateDID đổi tài liệu của DID đã có. Điều kiện version < mới vừa chống phát lại
// cùng một giao dịch vừa chống ghi lùi phiên bản.
func (s *Store) UpdateDID(ctx context.Context, in UpdateDIDInput) (*db.DIDDocument, error) {
	d, err := scanDID(s.DB.Pool.QueryRow(ctx,
		`UPDATE did_documents SET document_cid=$3, document_hash=$4, doc_json=$5, tx_hash=$6,
		        version=$7, updated_at=now()
		  WHERE did=$1 AND entity_id=$2 AND version < $7 RETURNING `+didCols,
		in.DID, in.EntityID, in.DocumentCID, in.DocumentHash, in.DocJSON, in.TxHash, in.Version))
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, httpx.Conflict("Tài liệu DID đã được cập nhật bởi giao dịch khác")
	}
	return d, nil
}

// vcCols là các cột trả ra ngoài API — cố ý KHÔNG có on_chain_vc_id / ipfs_cid / vc_id_hash
// của gói v1. Thứ tự phải khớp scanVC; tên cột khớp CRED_COLS bên TypeScript.
const vcCols = `id, vc_id, issuer_did, issuer_address,
	vc_type, content_hash, proof_value, status, status_reason,
	issued_at, expires_at, tx_hash, status_tx_hash,
	replaces_vc_id, replaced_by_vc_id, status_index, merkle_root, merkle_proof, anchor_tx_hash,
	created_at, updated_at`

func scanVC(row pgx.Row) (*db.Credential, error) {
	var c db.Credential
	err := row.Scan(&c.ID, &c.VCID, &c.IssuerDID, &c.IssuerAddress,
		&c.VCType, &c.ContentHash,
		&c.ProofValue, &c.Status, &c.StatusReason, &c.IssuedAt, &c.ExpiresAt,
		&c.TxHash, &c.StatusTxHash, &c.ReplacesVCID, &c.ReplacedByVCID,
		&c.StatusIndex, &c.MerkleRoot, &c.MerkleProof, &c.AnchorTxHash, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) VCByID(ctx context.Context, vcID string) (*db.Credential, error) {
	return scanVC(s.DB.Pool.QueryRow(ctx, `SELECT `+vcCols+` FROM credentials WHERE vc_id = $1`, vcID))
}

func (s *Store) RequireVC(ctx context.Context, vcID string) (*db.Credential, error) {
	c, err := s.VCByID(ctx, vcID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, httpx.NotFound("Không tìm thấy VC")
	}
	return c, nil
}

func (s *Store) listVCs(ctx context.Context, where string, args ...any) ([]db.Credential, error) {
	return s.listVCsOrdered(ctx, where, "issued_at DESC", args...)
}

func (s *Store) listVCsOrdered(ctx context.Context, where, order string, args ...any) ([]db.Credential, error) {
	rows, err := s.DB.Pool.Query(ctx, `SELECT `+vcCols+` FROM credentials WHERE `+where+` ORDER BY `+order, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []db.Credential{}
	for rows.Next() {
		c, err := scanVC(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// listVCsPage: như listVCsOrdered nhưng có LIMIT/OFFSET, thứ tự ổn định (thời gian giảm dần, rồi vc_id).
// args được chép sang lát mới (không append vào lát của người gọi).
func (s *Store) listVCsPage(ctx context.Context, where string, limit, offset int, args ...any) ([]db.Credential, error) {
	n := len(args)
	all := make([]any, 0, n+2)
	all = append(all, args...)
	all = append(all, limit, offset)
	order := "issued_at DESC, vc_id LIMIT $" + strconv.Itoa(n+1) + " OFFSET $" + strconv.Itoa(n+2)
	return s.listVCsOrdered(ctx, where, order, all...)
}

// effStatusSQL là trạng thái đếm của một hàng: hết hạn thắng mọi trạng thái khác (khớp
// effectiveStatuses ở tầng handler). prefix là tiền tố bảng ("" hoặc "c.").
func effStatusSQL(prefix string) string {
	return `(CASE WHEN ` + prefix + `expires_at IS NOT NULL AND ` + prefix + `expires_at <= now() THEN 'expired' ELSE ` +
		prefix + `status::text END)`
}

// VCsByIssuer — status rỗng là mọi trạng thái (lọc theo trạng thái ĐẾM: expired = đã hết hạn;
// active/suspended/revoked loại văn bằng đã hết hạn). merkleRoot rỗng là mọi lô. Phân trang limit/offset.
func (s *Store) VCsByIssuer(ctx context.Context, did, status, merkleRoot string, limit, offset int) ([]db.Credential, error) {
	where := "issuer_did = $1"
	args := []any{did}
	if status != "" {
		args = append(args, status)
		where += " AND " + effStatusSQL("") + " = $" + strconv.Itoa(len(args))
	}
	if merkleRoot != "" {
		args = append(args, merkleRoot)
		where += " AND merkle_root = $" + strconv.Itoa(len(args))
	}
	return s.listVCsPage(ctx, where, limit, offset, args...)
}

// BatchGroup là một lô (cùng gốc Merkle) của một đơn vị cấp, chưa kèm số đếm theo trạng thái.
type BatchGroup struct {
	MerkleRoot   string    `json:"merkleRoot"`
	VCType       int       `json:"vcType"`
	Label        string    `json:"label"`
	Count        int       `json:"count"`
	IssuedAt     time.Time `json:"issuedAt"`
	AnchorTxHash *string   `json:"anchorTxHash"`
	SampleVCID   string    `json:"sampleVcId"`
}

// BatchGroups: một trang lô của đơn vị cấp (byAddress: khoá là địa chỉ, ngược lại là DID), mới nhất
// trước, kèm tổng số lô. Hàng không có gốc Merkle (gói cũ) bị bỏ.
func (s *Store) BatchGroups(ctx context.Context, byAddress bool, key string, limit, offset int) ([]BatchGroup, int, error) {
	col := "issuer_did"
	if byAddress {
		col = "issuer_address"
	}
	var total int
	if err := s.DB.Pool.QueryRow(ctx,
		`SELECT count(DISTINCT merkle_root) FROM credentials WHERE `+col+` = $1 AND merkle_root IS NOT NULL`,
		key).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT merkle_root, min(vc_type), count(*), min(issued_at), min(anchor_tx_hash), min(vc_id)
		   FROM credentials WHERE `+col+` = $1 AND merkle_root IS NOT NULL
		  GROUP BY merkle_root ORDER BY min(issued_at) DESC, merkle_root LIMIT $2 OFFSET $3`,
		key, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []BatchGroup{}
	for rows.Next() {
		var g BatchGroup
		if err := rows.Scan(&g.MerkleRoot, &g.VCType, &g.Count, &g.IssuedAt, &g.AnchorTxHash, &g.SampleVCID); err != nil {
			return nil, 0, err
		}
		out = append(out, g)
	}
	return out, total, rows.Err()
}

// VCsOfRoots: mọi văn bằng của các lô trong trang (MỘT truy vấn) — đầu vào của số đếm theo trạng thái.
func (s *Store) VCsOfRoots(ctx context.Context, roots []string) ([]db.Credential, error) {
	return s.listVCsOrdered(ctx, "merkle_root = ANY($1)", "vc_id", roots)
}

// UnclaimedCount: số văn bằng của đơn vị cấp còn phong bì chưa được người học nhận (delivered_at
// NULL) và đang hiệu lực hoặc tạm ngưng (không tính đã thu hồi, hết hạn).
func (s *Store) UnclaimedCount(ctx context.Context, issuerDID string) (int, error) {
	var n int
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM credentials c JOIN vc_envelopes e ON e.vc_id = c.vc_id
		  WHERE c.issuer_did = $1 AND e.delivered_at IS NULL
		    AND `+effStatusSQL("c.")+` IN ('active', 'suspended')`, issuerDID).Scan(&n)
	return n, err
}

// SaveVCItem là một văn bằng trong lô cấp (gói v2): chuỗi chỉ biết gốc Merkle và chỉ số;
// phong bì mã hoá đi THẲNG trong thân yêu cầu và lưu ở bảng vc_envelopes.
type SaveVCItem struct {
	VCID                    string
	StatusIndex             int
	ContentHash, ProofValue string
	MerkleProof             []string
	Envelope                map[string]any
	InboxTag, AckHash       string
	IssuedAt                time.Time
	ExpiresAt               *time.Time
}

// SaveVCBatchInput là một lô văn bằng của MỘT issuer, MỘT gốc Merkle, MỘT giao dịch neo.
type SaveVCBatchInput struct {
	IssuerDID, IssuerAddress string
	VCType                   int
	Root, TxHash             string
	Items                    []SaveVCItem
}

const errVCDuplicate = "Văn bằng, chỉ số trạng thái hoặc gốc Merkle này đã được ghi nhận"

// insertVC chèn một văn bằng và phong bì của nó (trong giao dịch tx). replacesVCID chỉ dùng
// khi cấp lại. anchor_tx_hash = tx_hash: giao dịch neo chính là giao dịch cấp.
func insertVC(ctx context.Context, tx pgx.Tx, in SaveVCBatchInput, it SaveVCItem, replacesVCID *string) (*db.Credential, error) {
	proof, err := json.Marshal(it.MerkleProof)
	if err != nil {
		return nil, err
	}
	env, err := json.Marshal(it.Envelope)
	if err != nil {
		return nil, err
	}
	c, err := scanVC(tx.QueryRow(ctx,
		`INSERT INTO credentials
		   (vc_id, issuer_did, issuer_address, vc_type, content_hash,
		    proof_value, issued_at, expires_at, tx_hash, anchor_tx_hash, replaces_vc_id,
		    status_index, merkle_root, merkle_proof)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11,$12,$13::jsonb)
		 RETURNING `+vcCols,
		it.VCID, in.IssuerDID, in.IssuerAddress, in.VCType, it.ContentHash,
		it.ProofValue, it.IssuedAt, it.ExpiresAt, in.TxHash, replacesVCID,
		it.StatusIndex, in.Root, string(proof)))
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO vc_envelopes (vc_id, envelope, inbox_tag, ack_hash) VALUES ($1, $2::jsonb, $3, $4)`,
		it.VCID, string(env), it.InboxTag, it.AckHash); err != nil {
		return nil, err
	}
	return c, nil
}

// SaveVCBatch ghi cả lô trong MỘT giao dịch CSDL. Trùng khoá (UNIQUE: vc_id, chỉ số, gốc) → 409.
func (s *Store) SaveVCBatch(ctx context.Context, in SaveVCBatchInput) error {
	err := pgx.BeginFunc(ctx, s.DB.Pool, func(tx pgx.Tx) error {
		for _, it := range in.Items {
			if _, err := insertVC(ctx, tx, in, it, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && isUniqueViolation(err) {
		return httpx.Conflict(errVCDuplicate)
	}
	return err
}

// FirstExistingVCID trả vc_id đầu tiên đã có trong CSDL, hoặc "" nếu không có cái nào.
func (s *Store) FirstExistingVCID(ctx context.Context, ids []string) (string, error) {
	var id string
	err := s.DB.Pool.QueryRow(ctx, `SELECT vc_id FROM credentials WHERE vc_id = ANY($1) LIMIT 1`, ids).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// MerkleRootRecorded: gốc này đã được ghi nhận cho một lô nào chưa.
func (s *Store) MerkleRootRecorded(ctx context.Context, root string) (bool, error) {
	var one int
	err := s.DB.Pool.QueryRow(ctx, `SELECT 1 FROM credentials WHERE merkle_root = $1 LIMIT 1`, root).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// CountByMerkleRoot: số văn bằng trong chỉ mục cùng một gốc Merkle (lô).
func (s *Store) CountByMerkleRoot(ctx context.Context, root string) (int, error) {
	var n int
	err := s.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE merkle_root = $1`, root).Scan(&n)
	return n, err
}

// UsedStatusIndex trả một chỉ số (trong số `indices`) đã cấp cho văn bằng của issuer này.
func (s *Store) UsedStatusIndex(ctx context.Context, issuer string, indices []int) (int, bool, error) {
	var idx int
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT status_index FROM credentials WHERE issuer_address = $1 AND status_index = ANY($2) LIMIT 1`,
		issuer, indices).Scan(&idx)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return idx, err == nil, err
}

// ExistingVCIDs trả tập các vcId (trong số `ids`) đã được ghi nhận. Chỉ đọc.
func (s *Store) ExistingVCIDs(ctx context.Context, ids []string) (map[string]bool, error) {
	rows, err := s.DB.Pool.Query(ctx, `SELECT vc_id FROM credentials WHERE vc_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// UsedStatusIndexes trả tập các chỉ số (trong số `indices`) đã cấp cho văn bằng của issuer này. Chỉ đọc.
func (s *Store) UsedStatusIndexes(ctx context.Context, issuer string, indices []int) (map[int]bool, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT status_index FROM credentials WHERE issuer_address = $1 AND status_index = ANY($2)`,
		issuer, indices)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]bool{}
	for rows.Next() {
		var i int
		if err := rows.Scan(&i); err != nil {
			return nil, err
		}
		out[i] = true
	}
	return out, rows.Err()
}

// IndexedVCs là mọi văn bằng có chỉ số trạng thái (gói v2) — đầu vào của đối soát. Chỉ đọc.
func (s *Store) IndexedVCs(ctx context.Context) ([]db.Credential, error) {
	return s.listVCsOrdered(ctx, "status_index IS NOT NULL", "id")
}

// StatusIndexesOf là mọi status_index của issuer đã ghi trong CSDL.
func (s *Store) StatusIndexesOf(ctx context.Context, issuer string) ([]int, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT status_index FROM credentials WHERE issuer_address = $1 AND status_index IS NOT NULL`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int{}
	for rows.Next() {
		var i int
		if err := rows.Scan(&i); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// EnvelopeFor là phong bì mã hoá của văn bằng, chỉ cho issuer CỦA văn bằng đó (so DID).
// Không phải chủ (hoặc phong bì đã bị dọn) thì 404 như văn bằng không tồn tại. GĐ4: holder
// không còn đọc qua tuyến có đăng nhập — dùng hộp thư (InboxOpenRow).
func (s *Store) EnvelopeFor(ctx context.Context, vcID, did string) (json.RawMessage, error) {
	var env []byte
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT e.envelope FROM vc_envelopes e JOIN credentials c ON c.vc_id = e.vc_id
		  WHERE e.vc_id = $1 AND c.issuer_did = $2`, vcID, did).Scan(&env)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("Không tìm thấy VC")
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(env), nil
}

// CredentialCount là số văn bằng trong chỉ mục CSDL (chuỗi gói v2 không đếm toàn cục).
func (s *Store) CredentialCount(ctx context.Context) int {
	var n int
	_ = s.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM credentials`).Scan(&n)
	return n
}

func (s *Store) UpdateVCStatus(ctx context.Context, vcID, status, reason, txHash string) (*db.Credential, error) {
	return scanVC(s.DB.Pool.QueryRow(ctx,
		`UPDATE credentials SET status = $2, status_reason = $3, status_tx_hash = $4, updated_at = now()
		  WHERE vc_id = $1 RETURNING `+vcCols, vcID, status, reason, txHash))
}

// MonthCount và TypeCount là các điểm dữ liệu cho biểu đồ.
type MonthCount struct {
	Month string `json:"month"`
	Count int    `json:"count"`
}

type TypeCount struct {
	VCType int    `json:"vcType"`
	Label  string `json:"label"`
	Count  int    `json:"count"`
}

type IssuerCount struct {
	DID   string  `json:"did"`
	Label *string `json:"label"`
	Count int     `json:"count"`

	// Số văn bằng thu hồi / tạm ngưng của đơn vị (hết hạn thắng, như số đếm trạng thái).
	Revoked   int `json:"revoked"`
	Suspended int `json:"suspended"`
}

// CredentialBreakdown đếm VC theo trạng thái, theo tháng (12 tháng gần nhất) và
// theo loại; issuerDID rỗng nghĩa là toàn hệ thống. Nhãn loại do tầng handler gắn.
func (s *Store) CredentialBreakdown(ctx context.Context, issuerDID string) (map[string]any, error) {
	where, args := "", []any{}
	if issuerDID != "" {
		where, args = "WHERE issuer_did = $1", []any{issuerDID}
	}
	monthWhere := "WHERE"
	if where != "" {
		monthWhere = where + " AND"
	}

	status := map[string]int{"active": 0, "suspended": 0, "expired": 0, "revoked": 0}
	total := 0
	if err := s.scanCounts(ctx, `SELECT `+effStatusSQL("")+`, count(*) FROM credentials `+where+` GROUP BY 1`,
		args, func(k string, n int) { status[k] = n; total += n }); err != nil {
		return nil, err
	}
	byMonth := []MonthCount{}
	if err := s.scanCounts(ctx, `SELECT to_char(date_trunc('month', issued_at), 'YYYY-MM'), count(*)
		  FROM credentials `+monthWhere+` issued_at >= date_trunc('month', now()) - interval '11 months'
		 GROUP BY 1 ORDER BY 1`, args, func(k string, n int) { byMonth = append(byMonth, MonthCount{k, n}) }); err != nil {
		return nil, err
	}
	byType := []TypeCount{}
	if err := s.scanCounts(ctx, `SELECT vc_type::text, count(*) FROM credentials `+where+` GROUP BY vc_type ORDER BY vc_type`,
		args, func(k string, n int) {
			t, _ := strconv.Atoi(k)
			byType = append(byType, TypeCount{VCType: t, Count: n})
		}); err != nil {
		return nil, err
	}

	out := map[string]any{"total": total, "byMonth": byMonth, "byType": byType}
	for k, v := range status {
		out[k] = v
	}
	return out, nil
}

// TopIssuers trả 5 đơn vị cấp nhiều văn bằng nhất.
func (s *Store) TopIssuers(ctx context.Context) ([]IssuerCount, error) {
	rows, err := s.DB.Pool.Query(ctx, `SELECT c.issuer_did, e.label, count(*),
		       count(*) FILTER (WHERE `+effStatusSQL("c.")+` = 'revoked'),
		       count(*) FILTER (WHERE `+effStatusSQL("c.")+` = 'suspended')
		  FROM credentials c LEFT JOIN entities e ON e.did = c.issuer_did
		 GROUP BY c.issuer_did, e.label ORDER BY count(*) DESC, c.issuer_did LIMIT 5`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IssuerCount{}
	for rows.Next() {
		var ic IssuerCount
		if err := rows.Scan(&ic.DID, &ic.Label, &ic.Count, &ic.Revoked, &ic.Suspended); err != nil {
			return nil, err
		}
		out = append(out, ic)
	}
	return out, rows.Err()
}

// VerificationCounts trả tổng số lượt xác minh và số lượt hợp lệ.
func (s *Store) VerificationCounts(ctx context.Context) (total, valid int, err error) {
	err = s.DB.Pool.QueryRow(ctx,
		`SELECT count(*), count(*) FILTER (WHERE overall_valid) FROM verifications`).Scan(&total, &valid)
	return
}

func (s *Store) scanCounts(ctx context.Context, sql string, args []any, fn func(string, int)) error {
	rows, err := s.DB.Pool.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return err
		}
		fn(k, n)
	}
	return rows.Err()
}
