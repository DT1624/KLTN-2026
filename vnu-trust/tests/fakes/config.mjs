// Cau hinh dung chung cho run.sh, fake-chain-v3-http.mjs va cac pha e2e-ui. Chi gia tri thu, khong bi mat.
export const PORTS = { ui: 4180, go: 4181, chain: 4189 };
export const DB = "vnu_trust_ui";
// Cum tu BIP-39 co dinh (vector kiem thu cong khai) lam ROOT cua fullnode gia.
export const ROOT_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
export const PASS = "Vnu-Trust!2026-xyz9";
// v3: goc cua goi la HOI DONG (multisig ng/n). Thanh vien lay tu 3 vector BIP-39 cong khai (khoa thu, khong bi mat).
// Dia chi hoi dong co dinh theo nhan (fullnode gia v3 tao tai khoan multisig tai dung dia chi nay).
import { createHash } from "node:crypto";
export const COUNCIL_MNEMONICS = [
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "legal winner thank year wave sausage worth useful legal winner thank yellow",
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
];
export const COUNCIL_THRESHOLD = 2;
export const COUNCIL_ADDRESS = "0x" + createHash("sha3-256").update("vnu-trust/e2e-ui/council/v1").digest("hex");
