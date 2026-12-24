package config

import (
	"os"
	"testing"
)

// Thieu CHAIN_FULLNODE va CHAIN_ID thi hai mac dinh phai cung mot mang (truoc 24/12/2026: chain id 2 nhung nut la Movement).
func TestDefaultFullnodeMatchesDefaultChainID(t *testing.T) {
	for _, k := range []string{"CHAIN_FULLNODE", "CHAIN_ID"} {
		t.Setenv(k, "") // de t.Setenv khoi phuc sau ca
		os.Unsetenv(k)
	}
	t.Setenv("NODE_ENV", "test")
	t.Setenv("CONTRACT_ADDRESS", "0x1")
	t.Setenv("JWT_SECRET", "0123456789abcdef0123456789abcdef")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.ChainID != 2 || c.ChainFullnode != "https://api.testnet.aptoslabs.com/v1" {
		t.Fatalf("mac dinh lech mang: chainId=%d fullnode=%s", c.ChainID, c.ChainFullnode)
	}
}
