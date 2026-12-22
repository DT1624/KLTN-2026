package services

import "context"

// AuditIssuerMajorsUpdate: đơn vị cấp thay toàn bộ danh mục ngành. Không ghi tên ngành vào detail, chỉ số mục.
const AuditIssuerMajorsUpdate = "issuer.majors.update"

// Major là một dòng danh mục ngành (mã 7 chữ số + tên).
type Major struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

// Classification là một xếp loại tốt nghiệp có thứ bậc (rank cao = xếp loại cao hơn).
type Classification struct {
	Value string `json:"value"`
	Rank  int    `json:"rank"`
}

// Classifications là danh sách xếp loại cố định, từ cao xuống thấp; chỗ khác trong mã dùng lại thay vì chép chuỗi.
var Classifications = []Classification{
	{Value: "Xuất sắc", Rank: 4},
	{Value: "Giỏi", Rank: 3},
	{Value: "Khá", Rank: 2},
	{Value: "Trung bình", Rank: 1},
}

// IssuerMajors trả một trang danh mục (sắp theo mã) và tổng số mục của đơn vị.
func (s *Store) IssuerMajors(ctx context.Context, issuer string, limit, offset int) ([]Major, int, error) {
	var total int
	if err := s.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM issuer_majors WHERE issuer_address = $1`, issuer).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT code, name FROM issuer_majors WHERE issuer_address = $1 ORDER BY code LIMIT $2 OFFSET $3`,
		issuer, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []Major{}
	for rows.Next() {
		var m Major
		if err := rows.Scan(&m.Code, &m.Name); err != nil {
			return nil, 0, err
		}
		items = append(items, m)
	}
	return items, total, rows.Err()
}

// ReplaceIssuerMajors thay TOÀN BỘ danh mục của đơn vị trong một giao dịch: hoặc đủ bộ mới, hoặc giữ nguyên bộ cũ.
func (s *Store) ReplaceIssuerMajors(ctx context.Context, issuer string, majors []Major) error {
	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // đã Commit thì Rollback là no-op
	if _, err := tx.Exec(ctx, `DELETE FROM issuer_majors WHERE issuer_address = $1`, issuer); err != nil {
		return err
	}
	for _, m := range majors {
		if _, err := tx.Exec(ctx,
			`INSERT INTO issuer_majors (issuer_address, code, name) VALUES ($1, $2, $3)`,
			issuer, m.Code, m.Name); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
