// Kiem vaultIdentityKey (src/lib/vault.ts, task 145.65): khoa dinh danh cua ket dung lam phu thuoc useMemo/effect o Holder.tsx.
// Dac ta: chi doi khi dia chi, khoa hien hanh (publicKeyHex) hoac so khoa cu doi; /auth/me cap nhat role/did (ví doi tham
// chieu) KHONG duoc mo lai ket / quet lai hop thu. Khong co vi => "".
//   ../tests/node_modules/.bin/tsx tests/vault-key-check.ts
import { vaultIdentityKey, type VaultWallet } from "../src/lib/vault";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, d = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && d ? "  -> " + d : ""}`); };

const A = "0x" + "a1".repeat(32), K1 = "0x" + "11".repeat(32), K2 = "0x" + "22".repeat(32);
const base = (o: Record<string, unknown> = {}): VaultWallet => ({
  address: A, did: "did:vnu:" + A, publicKeyHex: K1, role: "holder", retiredKeys: [],
  privateKey: new Uint8Array(32), ...o,
} as unknown as VaultWallet);

check("khong co vi (null) => chuoi rong", vaultIdentityKey(null) === "");
check("khong co vi (undefined) => chuoi rong", vaultIdentityKey(undefined) === "");
const k = vaultIdentityKey(base());
check("co vi => khoa khong rong, chua dia chi", k !== "" && k.includes(A), k);
check("doi role => khoa giu nguyen", vaultIdentityKey(base({ role: "issuer" })) === k);
check("doi did => khoa giu nguyen", vaultIdentityKey(base({ did: "did:vnu:khac" })) === k);
check("tham chieu vi moi, noi dung y het => khoa giu nguyen", vaultIdentityKey({ ...base() }) === k);
check("doi publicKeyHex => khoa doi", vaultIdentityKey(base({ publicKeyHex: K2 })) !== k);
check("them 1 khoa cu => khoa doi", vaultIdentityKey(base({ retiredKeys: [{ privateKey: new Uint8Array(32) }] })) !== k);
check("khong co retiredKeys == mang rong", vaultIdentityKey(base({ retiredKeys: undefined })) === k);
check("doi dia chi => khoa doi", vaultIdentityKey(base({ address: "0x" + "b2".repeat(32) })) !== k);
const two = vaultIdentityKey(base({ retiredKeys: [{ privateKey: new Uint8Array(32) }, { privateKey: new Uint8Array(32) }] }));
const one = vaultIdentityKey(base({ retiredKeys: [{ privateKey: new Uint8Array(32) }] }));
check("1 vs 2 khoa cu => khac nhau", one !== two);

console.log(`\nvault-key-check: ${pass} dat, ${fail} loi`);
console.log(`${pass}/${pass + fail} DAT`);   // dong cuoi test.sh doc de dem ca
process.exit(fail ? 1 : 0);
