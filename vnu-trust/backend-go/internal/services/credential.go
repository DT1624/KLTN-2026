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

// BatchGroup là một lô (bảng vc_batches) của một đơn vị cấp, chưa kèm số đếm theo trạng thái.
// Count là số văn bằng ĐÃ ĐĂNG KÝ của lô (item_count), Received là số đã tải phong bì (hàng credentials).
type BatchGroup struct {
	MerkleRoot   string  `json:"merkleRoot"`
	VCType       int     `json:"vcType"`
	Label        string  `json:"label"`
	Start        int     `json:"start"`
	Count        int     `json:"count"`
	Received     int     `json:"received"`
	IssuedAt     string  `json:"issuedAt"` // ISO 8601, 3 chữ số mili giây, UTC (không phụ thuộc múi giờ máy chủ)
	AnchorTxHash *string `json:"anchorTxHash"`
	SampleVCID   *string `json:"sampleVcId"`
}

// BatchGroups: một trang lô của đơn vị cấp (byAddress: khoá là địa chỉ, ngược lại là DID), mới nhất
// trước (theo thời điểm neo), kèm tổng số lô. Lô chưa tải mục nào vẫn hiện (received = 0).
func (s *Store) BatchGroups(ctx context.Context, byAddress bool, key string, limit, offset int) ([]BatchGroup, int, error) {
	col := "issuer_did"
	if byAddress {
		col = "issuer_address"
	}
	var total int
	if err := s.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM vc_batches WHERE `+col+` = $1`, key).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT b.merkle_root, b.vc_type, b.start_index, b.item_count, count(c.id), b.anchored_at,
		        b.anchor_tx_hash, min(c.vc_id)
		   FROM vc_batches b LEFT JOIN credentials c ON c.merkle_root = b.merkle_root
		  WHERE b.`+col+` = $1
		  GROUP BY b.merkle_root ORDER BY b.anchored_at DESC, b.merkle_root LIMIT $2 OFFSET $3`,
		key, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []BatchGroup{}
	for rows.Next() {
		var g BatchGroup
		var at time.Time
		if err := rows.Scan(&g.MerkleRoot, &g.VCType, &g.Start, &g.Count, &g.Received, &at,
			&g.AnchorTxHash, &g.SampleVCID); err != nil {
			return nil, 0, err
		}
		g.IssuedAt = at.UTC().Format("2006-01-02T15:04:05.000Z")
		out = append(out, g)
	}
	return out, total, rows.Err()
}

// BatchVCStates: các văn bằng đã tải của các lô trong trang (MỘT truy vấn, chỉ vài cột đủ tính trạng
// thái hiệu lực, không kéo bằng chứng Merkle) — đầu vào của số đếm theo trạng thái.
func (s *Store) BatchVCStates(ctx context.Context, roots []string) ([]db.Credential, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT vc_id, issuer_address, status, expires_at, status_index, merkle_root
		   FROM credentials WHERE merkle_root = ANY($1) ORDER BY vc_id`, roots)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []db.Credential{}
	for rows.Next() {
		var c db.Credential
		if err := rows.Scan(&c.VCID, &c.IssuerAddress, &c.Status, &c.ExpiresAt, &c.StatusIndex, &c.MerkleRoot); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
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

// SaveVCItem là một văn bằng trong phần tải của lô: chuỗi chỉ biết gốc Merkle và chỉ số;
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

const errVCDuplicate = "Văn bằng, chỉ số trạng thái hoặc hộp thư này đã được ghi nhận"

// insertVC chèn một văn bằng và phong bì của nó vào lô b (trong giao dịch tx). replacesVCID chỉ dùng
// khi cấp lại. anchor_tx_hash = tx_hash: giao dịch neo của lô chính là giao dịch cấp.
func insertVC(ctx context.Context, tx pgx.Tx, b *db.VCBatch, it SaveVCItem, replacesVCID *string) (*db.Credential, error) {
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
		it.VCID, b.IssuerDID, b.IssuerAddress, b.VCType, it.ContentHash,
		it.ProofValue, it.IssuedAt, it.ExpiresAt, b.AnchorTxHash, replacesVCID,
		it.StatusIndex, b.MerkleRoot, string(proof)))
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

// SaveBatchItems ghi một phần của lô (các mục MỚI) trong MỘT giao dịch CSDL. Trùng khoá (UNIQUE: vc_id,
// chỉ số, thẻ hộp thư) → 409: hai lượt tải song song cùng một mục không ghi đôi.
func (s *Store) SaveBatchItems(ctx context.Context, b *db.VCBatch, items []SaveVCItem) error {
	err := pgx.BeginFunc(ctx, s.DB.Pool, func(tx pgx.Tx) error {
		for _, it := range items {
			if _, err := insertVC(ctx, tx, b, it, nil); err != nil {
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

// ItemRef là một văn bằng đã tải, đủ để so với mục đang tải lại: cùng (gốc, chỉ số, vcId, contentHash)
// thì tải lại không đổi gì.
type ItemRef struct {
	VCID, MerkleRoot, ContentHash string
	StatusIndex                   int
}

// ItemRefs trả các văn bằng đã tải trùng vcId (toàn hệ thống) hoặc trùng chỉ số của đơn vị này. Chỉ đọc.
func (s *Store) ItemRefs(ctx context.Context, issuer string, ids []string, idxs []int) (byID map[string]ItemRef, byIndex map[int]ItemRef, err error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT vc_id, merkle_root, content_hash, status_index, issuer_address FROM credentials
		  WHERE vc_id = ANY($1) OR (issuer_address = $2 AND status_index = ANY($3))`, ids, issuer, idxs)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	byID, byIndex = map[string]ItemRef{}, map[int]ItemRef{}
	for rows.Next() {
		var r ItemRef
		var owner string
		if err := rows.Scan(&r.VCID, &r.MerkleRoot, &r.ContentHash, &r.StatusIndex, &owner); err != nil {
			return nil, nil, err
		}
		byID[r.VCID] = r
		if owner == issuer {
			byIndex[r.StatusIndex] = r
		}
	}
	return byID, byIndex, rows.Err()
}

// IndexedVCs là mọi văn bằng đã tải (mỗi hàng đều có chỉ số trạng thái) — đầu vào của đối soát. Chỉ đọc.
func (s *Store) IndexedVCs(ctx context.Context) ([]db.Credential, error) {
	return s.listVCsOrdered(ctx, "status_index IS NOT NULL", "id")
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
