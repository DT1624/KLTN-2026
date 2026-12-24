package config

// Rao khoi dong cua voi phi giao dich (GAS_TAP_*) va khoa API fullnode (CHAIN_API_KEY).
// Dac ta: docs/API.md muc "Voi phi giao dich": co GAS_TAP_KEY ma VERIFY_ONCHAIN=false, so <= 0,
// MIN_BALANCE < 20000000, CHAIN_ID ngoai {2, 4} (cam 1 = mainnet) => tu choi khoi dong. Loi KHONG chua gia tri khoa.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const tapKeyHex = "0b1c2d3e4f5061728394a5b6c7d8e9f0011223344556677889aabbccddeeff00"

func tapEnv(t *testing.T) string {
	t.Helper()
	baseEnv(t)
	key := tapKeyHex
	t.Setenv("GAS_TAP_KEY", key)
	t.Setenv("CHAIN_ID", "2")
	return key
}

func TestGasTapGuards(t *testing.T) {
	cases := []struct {
		name, k, v, want string
	}{
		{"khoa 31 byte", "GAS_TAP_KEY", strings.Repeat("ab", 31), "GAS_TAP_KEY phải là seed Ed25519 32 byte dạng hex"},
		{"khoa khong hex", "GAS_TAP_KEY", strings.Repeat("zz", 32), "GAS_TAP_KEY phải là seed Ed25519 32 byte dạng hex"},
		{"verify off", "VERIFY_ONCHAIN", "false", "GAS_TAP_KEY cần VERIFY_ONCHAIN=true"},
		{"chain id 1 (mainnet)", "CHAIN_ID", "1", "chỉ dùng được với CHAIN_ID 2"},
		{"chain id 250", "CHAIN_ID", "250", "chỉ dùng được với CHAIN_ID 2"},
		{"min balance 19_999_999", "GAS_TAP_MIN_BALANCE_OCTAS", "19999999", "GAS_TAP_MIN_BALANCE_OCTAS phải ≥ 20000000"},
		{"amount 0", "GAS_TAP_AMOUNT_OCTAS", "0", "phải là số nguyên dương"},
		{"amount am", "GAS_TAP_AMOUNT_OCTAS", "-5", "phải là số nguyên dương"},
		{"per addr 0", "GAS_TAP_PER_ADDR_DAY", "0", "phải là số nguyên dương"},
		{"per ip 0", "GAS_TAP_PER_IP_DAY", "0", "phải là số nguyên dương"},
		{"daily 0", "GAS_TAP_DAILY_MAX", "0", "phải là số nguyên dương"},
		{"floor 0", "GAS_TAP_FLOOR_OCTAS", "0", "phải là số nguyên dương"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key := tapEnv(t)
			t.Setenv(c.k, c.v)
			cfg, err := Load()
			if err == nil {
				t.Fatalf("mong tu choi, Load thanh cong (GasTapKey set=%v)", cfg.GasTapKey != "")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("mong loi chua %q, nhan %q", c.want, err.Error())
			}
			// Loi khong duoc chua khoa vi, ke ca khi chinh khoa la thu bi tu choi.
			if c.k == "GAS_TAP_KEY" && strings.Contains(err.Error(), c.v) {
				t.Fatalf("loi chua gia tri khoa bi tu choi: %q", err.Error())
			}
			if strings.Contains(err.Error(), key) {
				t.Fatalf("loi chua khoa vi: %q", err.Error())
			}
		})
	}
}

func TestGasTapAcceptsBoundaries(t *testing.T) {
	for _, id := range []string{"2", "4"} {
		key := tapEnv(t)
		t.Setenv("CHAIN_ID", id)
		t.Setenv("GAS_TAP_MIN_BALANCE_OCTAS", "20000000") // dung nguong
		c, err := Load()
		if err != nil {
			t.Fatalf("chain %s: %v", id, err)
		}
		// Dac ta doi (TASK 150.14b, 300-1000 nguoi co the chung mot IP): mac dinh per-IP 10 -> 600, tong ngay 150 -> 1000.
		if c.GasTapKey.Reveal() != key || c.GasTapMinBalanceOctas != 20_000_000 || c.GasTapAmountOctas != 30_000_000 ||
			c.GasTapPerAddrDay != 3 || c.GasTapPerIPDay != 600 || c.GasTapDailyMax != 1000 || c.GasTapFloorOctas != 500_000_000 {
			t.Fatalf("mac dinh sai: %+v", c)
		}
	}
}

// Khong co khoa = voi tat: cac rao khong ap, dich vu van chay (CHAIN_ID 250, so <= 0 khong chan).
func TestGasTapOffDoesNotConstrain(t *testing.T) {
	baseEnv(t)
	t.Setenv("GAS_TAP_AMOUNT_OCTAS", "0")
	t.Setenv("GAS_TAP_MIN_BALANCE_OCTAS", "1")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.GasTapKey != "" {
		t.Fatal("khong khoa thi GasTapKey phai rong")
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	key := tapEnv(t)
	const api = "geomi-API-KEY-zzz-123456"
	t.Setenv("CHAIN_API_KEY", api)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.ChainAPIKey.Reveal() != api || c.GasTapKey.Reveal() != key {
		t.Fatal("Reveal phai tra gia tri that")
	}
	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	outs := map[string]string{
		"%v": fmt.Sprintf("%v", c), "%+v": fmt.Sprintf("%+v", c), "%#v": fmt.Sprintf("%#v", c),
		"json":       string(j),
		"%v gia tri": fmt.Sprintf("%v", *c), "%+v gia tri": fmt.Sprintf("%+v", *c), "%#v gia tri": fmt.Sprintf("%#v", *c),
		"khoa vi":  fmt.Sprintf("%v|%+v|%#v|%s", c.GasTapKey, c.GasTapKey, c.GasTapKey, c.GasTapKey),
		"khoa api": fmt.Sprintf("%v|%+v|%#v|%s", c.ChainAPIKey, c.ChainAPIKey, c.ChainAPIKey, c.ChainAPIKey),
	}
	for name, s := range outs {
		if strings.Contains(s, key) || strings.Contains(s, api) {
			t.Errorf("%s lo khoa: %.200s", name, s)
		}
	}
}

func TestChainAPIKeyOptional(t *testing.T) {
	baseEnv(t)
	c, err := Load()
	if err != nil || c.ChainAPIKey != "" {
		t.Fatalf("khong dat thi rong: %v %q", err, c.ChainAPIKey)
	}
	t.Setenv("CHAIN_API_KEY", "  k1  ")
	c, err = Load()
	if err != nil || c.ChainAPIKey.Reveal() != "k1" {
		t.Fatalf("phai cat khoang trang: %v %q", err, c.ChainAPIKey.Reveal())
	}
}
