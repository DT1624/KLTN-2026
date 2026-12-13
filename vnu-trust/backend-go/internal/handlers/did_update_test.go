package handlers

import "testing"

// Cập nhật tài liệu DID: khoá chỉ được thay ở #key-1 và chỉ bằng khoá hiện hành của tài khoản.
func TestSameVerificationMethods_KeyChange(t *testing.T) {
	vm := func(id, key string) map[string]any {
		return map[string]any{"id": id, "type": vmTypeEd2020, "controller": "did:vnu:" + addrOld, "publicKeyHex": key}
	}
	old := []any{vm("#key-1", keyOld), vm("#key-2", keyOld)}
	for name, c := range map[string]struct {
		cur     []any
		account string
		want    bool
	}{
		"không đổi":                     {[]any{vm("#key-1", keyOld), vm("#key-2", keyOld)}, keyOld, true},
		"key-1 thành khoá hiện hành":    {[]any{vm("#key-1", keyNew), vm("#key-2", keyOld)}, keyNew, true},
		"key-1 thành khoá lạ":           {[]any{vm("#key-1", keyNew), vm("#key-2", keyOld)}, keyOld, false},
		"đổi khoá ở phần tử khác":       {[]any{vm("#key-1", keyOld), vm("#key-2", keyNew)}, keyNew, false},
		"đổi khoá kèm đổi id":           {[]any{vm("#key-9", keyNew), vm("#key-2", keyOld)}, keyNew, false},
		"bớt phần tử":                   {[]any{vm("#key-1", keyNew)}, keyNew, false},
		"khoá tài khoản không đọc được": {[]any{vm("#key-1", keyNew), vm("#key-2", keyOld)}, "", false},
	} {
		if got := sameVerificationMethods(old, c.cur, c.account); got != c.want {
			t.Errorf("%s: %v, mong %v", name, got, c.want)
		}
	}
}
