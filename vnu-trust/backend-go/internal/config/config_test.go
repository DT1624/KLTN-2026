package config

// Ky vong khoi dong lay tu bang zod cua backend TypeScript (backend/src/config/index.ts):
//   JWT_SECRET >= 32 ky tu (dong 29), CONTRACT_ADDRESS ^0x[0-9a-fA-F]{1,64}$ (dong 35),
//   NODE_ENV chi nhan development|test|production (dong 9: z.enum, moi gia tri khac -> thoat),
//   VERIFY_ONCHAIN=false + production -> thoat, DID_METHOD != did:vnu khi VERIFY_ONCHAIN -> thoat.
// Quyet dinh #7 (hai dich vu cung hanh vi) va #8 (VERIFY_ONCHAIN=false bi chan o production).

import (
	"os"
	"strings"
	"testing"
)

// baseEnv dat moi bien Load doc ve gia tri hop le, de moi ca chi doi dung mot bien.
func baseEnv(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{
		"NODE_ENV": "development", "PORT": "4001", "DB_PORT": "5432", "DB_POOL_MAX": "10",
		"CHAIN_ID": "250", "RATE_LIMIT_PER_MIN": "300", "AUTH_RATE_LIMIT_PER_MIN": "20",
		"TRUST_PROXY_HOPS": "0", "INBOX_RETENTION_DAYS": "30", "PURGE_INTERVAL_SEC": "3600",
		"DB_SSLMODE": "disable", "JWT_SECRET": strings.Repeat("s", 32),
		"CONTRACT_ADDRESS": "0x" + strings.Repeat("a", 64), "JWT_EXPIRY": "8h",
		"IPFS_PROVIDER": "mock", "PINATA_JWT": "", "VERIFY_ONCHAIN": "true", "DID_METHOD": "did:vnu",
	} {
		t.Setenv(k, v)
	}
}

func wantLoadErr(t *testing.T, contains string) {
	t.Helper()
	c, err := Load()
	if err == nil {
		t.Fatalf("mong loi chua %q, nhung Load thanh cong (Env=%q VerifyOnChain=%v)", contains, c.Env, c.VerifyOnChain)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("mong loi chua %q, nhan %q", contains, err.Error())
	}
}

func TestConfigLoadGuards(t *testing.T) {
	t.Run("hop le", func(t *testing.T) {
		baseEnv(t)
		c, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if !c.VerifyOnChain || c.Env != "development" || c.DIDMethod != "did:vnu" || c.Port != 4001 {
			t.Errorf("gia tri sai: %+v", c)
		}
	})
	t.Run("JWT_SECRET 31 ky tu bi tu choi", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("JWT_SECRET", strings.Repeat("s", 31))
		wantLoadErr(t, "JWT_SECRET phải dài ít nhất 32 ký tự (hiện 31)")
	})
	t.Run("JWT_SECRET 32 ky tu duoc", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
		if _, err := Load(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("CONTRACT_ADDRESS hong", func(t *testing.T) {
		for _, bad := range []string{"", "0x", "abc", "0xzz", "0x" + strings.Repeat("a", 65)} {
			baseEnv(t)
			t.Setenv("CONTRACT_ADDRESS", bad)
			wantLoadErr(t, "CONTRACT_ADDRESS không hợp lệ")
		}
	})
	t.Run("CONTRACT_ADDRESS rut gon/in hoa duoc", func(t *testing.T) {
		for _, ok := range []string{"0x1", "0xABCDEF", "0x" + strings.Repeat("F", 64)} {
			baseEnv(t)
			t.Setenv("CONTRACT_ADDRESS", ok)
			if _, err := Load(); err != nil {
				t.Errorf("%q: %v", ok, err)
			}
		}
	})
	t.Run("VERIFY_ONCHAIN=false + production bi chan", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VERIFY_ONCHAIN", "false")
		t.Setenv("NODE_ENV", "production")
		wantLoadErr(t, "VERIFY_ONCHAIN=false không được phép khi NODE_ENV=production")
	})
	t.Run("VERIFY_ONCHAIN=false + development/test duoc", func(t *testing.T) {
		for _, env := range []string{"development", "test"} {
			baseEnv(t)
			t.Setenv("VERIFY_ONCHAIN", "false")
			t.Setenv("NODE_ENV", env)
			c, err := Load()
			if err != nil || c.VerifyOnChain {
				t.Errorf("%s: err=%v", env, err)
			}
		}
	})
	t.Run("VERIFY_ONCHAIN=true + production duoc", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("NODE_ENV", "production")
		if _, err := Load(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("DID_METHOD khac bi chan khi VerifyOnChain", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("DID_METHOD", "did:web")
		wantLoadErr(t, `DID_METHOD=did:web`)
	})
	t.Run("DID_METHOD khac duoc khi VerifyOnChain=false", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VERIFY_ONCHAIN", "false")
		t.Setenv("DID_METHOD", "did:web")
		if _, err := Load(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("gom nhieu loi mot lan", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("JWT_SECRET", "ngan")
		t.Setenv("CONTRACT_ADDRESS", "x")
		t.Setenv("PORT", "abc")
		_, err := Load()
		if err == nil {
			t.Fatal("mong loi")
		}
		for _, s := range []string{"JWT_SECRET", "CONTRACT_ADDRESS", "PORT phải là số nguyên"} {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("thieu %q trong %q", s, err.Error())
			}
		}
	})
	t.Run("cac rang buoc khac", func(t *testing.T) {
		for k, v := range map[string]string{
			"DB_SSLMODE": "prefer", "TRUST_PROXY_HOPS": "-1", "INBOX_RETENTION_DAYS": "0",
			"PURGE_INTERVAL_SEC": "0", "IPFS_PROVIDER": "s3", "JWT_EXPIRY": "8 gio",
		} {
			baseEnv(t)
			t.Setenv(k, v)
			if _, err := Load(); err == nil {
				t.Errorf("%s=%s phai bi tu choi", k, v)
			}
		}
		baseEnv(t)
		t.Setenv("IPFS_PROVIDER", "pinata")
		wantLoadErr(t, "thiếu PINATA_JWT")
	})
}

// R5: TypeScript dung z.enum(["development","test","production"]) nen NODE_ENV="Production"
// (hoac PRODUCTION, prod) lam tien trinh TS thoat ngay. Go so sanh dung chu "production" nen
// "Production" + VERIFY_ONCHAIN=false lot qua, chay che do khong kiem chung o moi truong that.
// Ky vong theo quyet dinh #7 (cung hanh vi) va #8 (chan o production): Go PHAI tu choi khoi dong.
func TestConfigLoadRejectsProductionSpellingBypass(t *testing.T) {
	for _, env := range []string{"Production", "PRODUCTION", "prod"} {
		t.Run(env, func(t *testing.T) {
			baseEnv(t)
			t.Setenv("NODE_ENV", env)
			t.Setenv("VERIFY_ONCHAIN", "false")
			c, err := Load()
			if err == nil {
				t.Fatalf("NODE_ENV=%q + VERIFY_ONCHAIN=false: Load thanh cong (Env=%q VerifyOnChain=%v); "+
					"TS (z.enum) se tu choi khoi dong", env, c.Env, c.VerifyOnChain)
			}
			if !strings.Contains(err.Error(), "NODE_ENV") && !strings.Contains(err.Error(), "VERIFY_ONCHAIN") {
				t.Errorf("loi phai nhac ten bien (NODE_ENV/VERIFY_ONCHAIN), nhan %q", err.Error())
			}
		})
	}
}

func TestConfigDSN(t *testing.T) {
	c := &Config{DBHost: "h", DBPort: 5432, DBName: "db", DBUser: "u", DBPassword: "p@ss/w:rd%", DBSSLMode: "require", DBPoolMax: 7}
	got := c.DSN()
	want := "postgres://u:p%40ss%2Fw%3Ard%25@h:5432/db?pool_max_conns=7&sslmode=require"
	if got != want {
		t.Errorf("DSN = %s, mong %s", got, want)
	}
}

// R6: backend/src/config/index.ts:31-34 khai bao
//
//	VERIFY_ONCHAIN: z.enum(["true","false"]).default("true")
//
// zod chi ap .default cho gia tri undefined (bien khong dat). Chuoi rong "" da dat nhung khong
// thuoc enum nen TS TU CHOI khoi dong, giong "TRUE", "1", "yes", "False". Go hien so
// `== "true"` nen moi gia tri khac lang le thanh false (che do khong kiem chuoi).
// Ky vong theo quyet dinh #7 (cung hanh vi) va #8: Go PHAI tu choi, loi nhac ten bien.
func TestConfigLoadRejectsBadVerifyOnChainSpelling(t *testing.T) {
	for _, v := range []string{"TRUE", "1", "yes", "False", "True", "FALSE", " true", ""} {
		t.Run("["+v+"]", func(t *testing.T) {
			baseEnv(t)
			t.Setenv("VERIFY_ONCHAIN", v)
			c, err := Load()
			if err == nil {
				t.Fatalf("VERIFY_ONCHAIN=%q: Load thanh cong (VerifyOnChain=%v); TS (z.enum true|false) se tu choi khoi dong", v, c.VerifyOnChain)
			}
			if !strings.Contains(err.Error(), "VERIFY_ONCHAIN") {
				t.Errorf("loi phai nhac ten bien VERIFY_ONCHAIN, nhan %q", err.Error())
			}
		})
	}
}

// Doi chung xanh: "true" va "false" hop le, bien khong dat => mac dinh true (TS .default("true")).
func TestConfigLoadVerifyOnChainValid(t *testing.T) {
	for v, want := range map[string]bool{"true": true, "false": false} {
		baseEnv(t)
		t.Setenv("VERIFY_ONCHAIN", v)
		c, err := Load()
		if err != nil || c.VerifyOnChain != want {
			t.Errorf("VERIFY_ONCHAIN=%s: err=%v", v, err)
		}
	}
	baseEnv(t)
	os.Unsetenv("VERIFY_ONCHAIN")
	if c, err := Load(); err != nil || !c.VerifyOnChain {
		t.Errorf("bien khong dat phai mac dinh true: err=%v", err)
	}
}
