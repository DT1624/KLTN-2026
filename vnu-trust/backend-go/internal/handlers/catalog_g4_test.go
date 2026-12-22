package handlers

// G4: danh muc nganh cua don vi cap (issuer_majors) + danh sach xep loai. Dac ta (Supervisor, task 145.29):
// PUT /api/issuer/majors (issuer on-chain): than strict {majors:[{code 7 chu so, name 2..200 rune sau trim}]}, <= 200,
// khong trung ma, thay toan bo, tra {count}; GET /api/issuers/{address}/majors cong khai, phan trang limit/offset,
// tham so la => 400; GET /api/catalog/classifications = Xuat sac 4, Gioi 3, Kha 2, Trung binh 1.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func majorsEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, v3Pkg, statusViews(t))
	e.entity(fxIssuer1Addr, "issuer")
	e.entity(fxHolderAddr, "holder")
	e.entity(fxAdminAddr, "admin")
	return e
}

func majorsBody(n int) string {
	var sb strings.Builder
	sb.WriteString(`{"majors":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"code":"%07d","name":"Nganh %d"}`, 1000000+i, i)
	}
	sb.WriteString(`]}`)
	return sb.String()
}

func TestIssuerMajorsPutValidation(t *testing.T) {
	e := majorsEnv(t)
	const put = "/api/issuer/majors"
	bad := map[string]struct{ body, msg string }{
		"thieu majors":        {`{}`, "majors: bắt buộc"},
		"majors null":         {`{"majors":null}`, "majors: bắt buộc"},
		"truong la":           {`{"majors":[],"x":1}`, "x"},
		"truong la trong muc": {`{"majors":[{"code":"1234567","name":"Toan","y":1}]}`, "y"},
		"201 muc":             {majorsBody(201), "tối đa 200"},
		"code 6 chu so":       {`{"majors":[{"code":"123456","name":"Toan"}]}`, "majors[0].code: phải đúng 7 chữ số"},
		"code 8 chu so":       {`{"majors":[{"code":"12345678","name":"Toan"}]}`, "majors[0].code: phải đúng 7 chữ số"},
		"code co chu":         {`{"majors":[{"code":"12345a7","name":"Toan"}]}`, "majors[0].code: phải đúng 7 chữ số"},
		"name 1 ky tu":        {`{"majors":[{"code":"1234567","name":"A"}]}`, "majors[0].name"},
		"name toan khoang":    {`{"majors":[{"code":"1234567","name":"     "}]}`, "majors[0].name"},
		"name 201 rune":       {`{"majors":[{"code":"1234567","name":"` + strings.Repeat("é", 201) + `"}]}`, "majors[0].name"},
		"trung ma":            {`{"majors":[{"code":"1234567","name":"Toan"},{"code":"7654321","name":"Ly"},{"code":"1234567","name":"Hoa"}]}`, "majors[2].code: mã ngành bị trùng"},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			e.want(400, tc.msg, "PUT", put, fxIssuer1Addr, tc.body)
		})
	}
	t.Run("200 muc va name 200 rune (bien) => 200", func(t *testing.T) {
		d := e.want(200, "", "PUT", put, fxIssuer1Addr, majorsBody(200))
		if !strings.Contains(string(d), `"count":200`) {
			t.Errorf("than: %s", d)
		}
		d = e.want(200, "", "PUT", put, fxIssuer1Addr, `{"majors":[{"code":"1234567","name":"  `+strings.Repeat("é", 200)+`  "}]}`)
		if !strings.Contains(string(d), `"count":1`) {
			t.Errorf("than: %s", d)
		}
	})
}

func TestIssuerMajorsReplaceAllAndPublicList(t *testing.T) {
	e := majorsEnv(t)
	e.want(200, "", "PUT", "/api/issuer/majors", fxIssuer1Addr,
		`{"majors":[{"code":"7480201","name":"  Cong nghe thong tin  "},{"code":"7480101","name":"Khoa hoc may tinh"},{"code":"7460101","name":"Toan hoc"}]}`)
	list := func(q string) (int, []map[string]string) {
		code, _, d := e.do("GET", "/api/issuers/"+fxIssuer1Addr+"/majors"+q, "", "")
		var o struct {
			Items []map[string]string `json:"items"`
			Total int                 `json:"total"`
		}
		_ = json.Unmarshal(d, &o)
		if code == 200 && o.Total != 3 {
			t.Errorf("total = %d, mong 3", o.Total)
		}
		return code, o.Items
	}
	code, items := list("")
	if code != 200 || len(items) != 3 || items[0]["code"] != "7460101" || items[2]["code"] != "7480201" || items[2]["name"] != "Cong nghe thong tin" {
		t.Fatalf("danh sach (sap theo ma, name da trim): %d %v", code, items)
	}
	if _, p := list("?limit=1&offset=1"); len(p) != 1 || p[0]["code"] != "7480101" {
		t.Errorf("trang limit=1 offset=1: %v", p)
	}
	// Lan PUT thu hai THAY TOAN BO.
	d := e.want(200, "", "PUT", "/api/issuer/majors", fxIssuer1Addr, `{"majors":[{"code":"1111111","name":"Moi"}]}`)
	if !strings.Contains(string(d), `"count":1`) {
		t.Errorf("than: %s", d)
	}
	_, _, dd := e.do("GET", "/api/issuers/"+fxIssuer1Addr+"/majors", "", "")
	if !strings.Contains(string(dd), `"total":1`) || strings.Contains(string(dd), "7480201") {
		t.Errorf("PUT thu hai phai thay toan bo: %s", dd)
	}
	// Mang rong xoa het.
	e.want(200, "", "PUT", "/api/issuer/majors", fxIssuer1Addr, `{"majors":[]}`)
	_, _, dd = e.do("GET", "/api/issuers/"+fxIssuer1Addr+"/majors", "", "")
	if !strings.Contains(string(dd), `"total":0`) {
		t.Errorf("mang rong: %s", dd)
	}
	for _, q := range []string{"?x=1", "?page=2", "?limit=0", "?limit=101", "?offset=-1", "?limit=a"} {
		e.want(400, "", "GET", "/api/issuers/"+fxIssuer1Addr+"/majors"+q, "", "")
	}
	e.want(400, "", "GET", "/api/issuers/0xzz/majors", "", "")
}

func TestIssuerMajorsAuth(t *testing.T) {
	e := majorsEnv(t)
	ok := `{"majors":[{"code":"1234567","name":"Toan"}]}`
	e.want(401, "", "PUT", "/api/issuer/majors", "", ok)
	e.want(403, "", "PUT", "/api/issuer/majors", fxHolderAddr, ok)
	e.want(403, "", "PUT", "/api/issuer/majors", fxAdminAddr, ok)
	// Tung issuer chi sua danh muc cua chinh minh.
	e.want(200, "", "PUT", "/api/issuer/majors", fxIssuer1Addr, ok)
	_, _, d := e.do("GET", "/api/issuers/"+fxHolderAddr+"/majors", "", "")
	if !strings.Contains(string(d), `"total":0`) {
		t.Errorf("danh muc cua dia chi khac: %s", d)
	}
}

func TestClassificationsRoute(t *testing.T) {
	e := majorsEnv(t)
	code, _, d := e.do("GET", "/api/catalog/classifications", "", "")
	if code != 200 {
		t.Fatalf("ma %d", code)
	}
	want := `[{"value":"Xuất sắc","rank":4},{"value":"Giỏi","rank":3},{"value":"Khá","rank":2},{"value":"Trung bình","rank":1}]`
	var a, b any
	_ = json.Unmarshal(d, &a)
	_ = json.Unmarshal([]byte(want), &b)
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Errorf("got %s, mong %s", d, want)
	}
}
