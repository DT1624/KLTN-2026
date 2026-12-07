package config

// 137.5 #2: INBOX_UNCLAIMED_TTL_DAYS — mac dinh 90, 0 = tat, am/khong phai so = loi cau hinh.

import "testing"

func TestUnclaimedTTLDays(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want int
	}{{"", 90}, {"0", 0}, {"1", 1}, {"365", 365}} {
		baseEnv(t)
		t.Setenv("INBOX_UNCLAIMED_TTL_DAYS", c.raw)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("%q: %v", c.raw, err)
		}
		if cfg.InboxUnclaimedTTLDays != c.want {
			t.Errorf("INBOX_UNCLAIMED_TTL_DAYS=%q -> %d, mong %d", c.raw, cfg.InboxUnclaimedTTLDays, c.want)
		}
	}
	t.Run("am bi tu choi", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("INBOX_UNCLAIMED_TTL_DAYS", "-1")
		wantLoadErr(t, "INBOX_UNCLAIMED_TTL_DAYS phải là số nguyên không âm (0 = tắt)")
	})
	t.Run("khong phai so bi tu choi", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("INBOX_UNCLAIMED_TTL_DAYS", "abc")
		wantLoadErr(t, "INBOX_UNCLAIMED_TTL_DAYS phải là số nguyên không âm (0 = tắt)")
	})
}
