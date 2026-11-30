// Kiểm thử CHÍNH src/lib/wallet.ts (không mô phỏng lại) cho luồng khôi phục ví:
//   ../backend/node_modules/.bin/tsx scripts/wallet-restore.ts
//
// Hai lỗi thật đã sửa ngày 13/11/2026:
//  1. Quên mật khẩu trên chính máy cũ: khôi phục bằng 12 từ bị chặn "ví đã có sẵn,
//     hãy dùng Mở ví" — mà Mở ví cần đúng mật khẩu đã quên.
//  2. DID dựng lại theo vai trò HIỆN TẠI thay vì DID máy chủ đã ghi danh: holder
//     được phong issuer khôi phục ví thì mang DID sai.
//
// IndexedDB giả trong bộ nhớ: wallet.ts chỉ dùng open / một object store /
// get / put / getAll / delete, nên không cần thêm phụ thuộc nào.

type Req = { result?: unknown; error?: unknown; onsuccess?: () => void; onerror?: () => void; onupgradeneeded?: () => void };
const stores = new Map<string, Map<string, unknown>>();
const later = (f: () => void) => setTimeout(f, 0);
const request = (run: () => unknown): Req => {
  const r: Req = {};
  later(() => { r.result = run(); r.onsuccess?.(); });
  return r;
};
(globalThis as { indexedDB?: unknown }).indexedDB = {
  open() {
    const db = {
      objectStoreNames: { contains: (n: string) => stores.has(n) },
      createObjectStore: (n: string) => { stores.set(n, new Map()); },
      transaction: (n: string) => {
        const s = stores.get(n)!;
        const t: { oncomplete?: () => void; objectStore: () => unknown } = {
          objectStore: () => ({
            get: (k: string) => request(() => structuredClone(s.get(k))),
            getAll: () => request(() => [...s.values()].map((v) => structuredClone(v))),
            put: (v: { address: string }) => request(() => { s.set(v.address, structuredClone(v)); return v.address; }),
            delete: (k: string) => request(() => { s.delete(k); }),
          }),
        };
        later(() => later(() => t.oncomplete?.()));
        return t;
      },
      close() {},
    };
    const r: Req = {};
    later(() => { r.result = db; if (!stores.size) r.onupgradeneeded?.(); r.onsuccess?.(); });
    return r;
  },
};

// Kiem thu CHINH src/lib/wallet.ts theo docs/DESIGN_ROLE_UNIFY.md muc S4 (hop nhat vai tro):
//   ../backend/node_modules/.bin/tsx scripts/wallet-unify-check.ts
// API dich gia dinh (neu fixer chon khac thi sua o DAY va ghi ly do):
//   buildWallet({passphrase,label,mnemonic?}) dung vi trong bo nho, KHONG ghi IndexedDB
//   persistWallet(wallet, passphrase) ghi keystore
//   importWallet(privateKey, passphrase, label)      // khong con role/didMethod
//   createWallet({passphrase,label,mnemonic?})       // khong con role
//   restoreFromMnemonic(mnemonic, passphrase, label, serverDid?)
//   updateKeystoreMeta(address, {role, did})
// Chu y: cac ca duoi goi API dich; tren ma cu, kieu tham so lech nen ca do.
/* eslint-disable @typescript-eslint/no-explicit-any */
const W: any = await import("../src/lib/wallet");
const { newMnemonic } = await import("../src/lib/mnemonic");
const { privateKeyFromMnemonic } = await import("../src/lib/mnemonic");
const { ed25519 } = await import("@noble/curves/ed25519");
const { sha3_256 } = await import("@noble/hashes/sha3");
// Dia chi Aptos doc lap voi wallet.ts: sha3_256(pub || 0x00); doi chieu voi createWallet o T-J.
const addrOf = (priv: Uint8Array) => "0x" + Buffer.from(sha3_256(Uint8Array.from([...ed25519.getPublicKey(priv), 0]))).toString("hex");

let failed = 0, total = 0;
const check = (name: string, ok: boolean, detail = "") => {
  total++;
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};
const err = async (p: Promise<unknown>): Promise<string | null> => { try { await p; return null; } catch (e) { return (e as Error).message; } };
const PASS = "Mat-khau-cu-2026!";
const count = async () => (await W.listKeystores()).length;
const ADDR_RE = /^0x[0-9a-f]{64}$/;

// ---- T-H: dung vi trong bo nho, dang ky xong moi ghi ----
console.log("T-H");
check("co export buildWallet (dung vi KHONG ghi IndexedDB)", typeof W.buildWallet === "function", "thieu export buildWallet");
check("co export persistWallet (chi no moi ghi keystore)", typeof W.persistWallet === "function", "thieu export persistWallet");
if (typeof W.buildWallet === "function") {
  const n0 = await count();
  await W.buildWallet({ passphrase: PASS, label: "A", mnemonic: newMnemonic() });
  check("buildWallet khong de lai keystore", (await count()) === n0);
}
{
  // Hanh vi luong hien co: Wallet.tsx = createWallet roi registerEntity. registerEntity gia nem loi.
  const n0 = await count();
  const registerEntity = async () => { throw new Error("dang ky that bai (gia)"); };
  const flowErr = await err((async () => {
    const w = typeof W.buildWallet === "function"
      ? await W.buildWallet({ passphrase: PASS, label: "B", mnemonic: newMnemonic() })
      : await W.createWallet({ passphrase: PASS, label: "B", mnemonic: newMnemonic() });
    await registerEntity(); // loi o day => persistWallet khong duoc goi
    if (typeof W.persistWallet === "function") await W.persistWallet(w, PASS);
  })());
  check("tiền đề: đăng ký giả ném lỗi", flowErr?.includes("dang ky that bai") === true, String(flowErr));
  check("đăng ký thất bại không để lại keystore mồ côi", (await count()) === n0, `keystore tang ${(await count()) - n0}`);
}

// ---- T-I: nhap khoa rieng ----
console.log("T-I");
const mn = newMnemonic();
const hex32 = Buffer.from(privateKeyFromMnemonic(mn)).toString("hex");
const forms: [string, string][] = [
  ["0x+64hex", "0x" + hex32],
  ["64hex khong 0x", hex32],
  ["ed25519-priv-0x+64hex", "ed25519-priv-0x" + hex32],
  ["ed25519-priv-+64hex", "ed25519-priv-" + hex32],
  ["chu HOA", ("0x" + hex32).toUpperCase().replace(/^0X/, "0x")],
  ["ED25519-PRIV-0X HOA toan bo", ("ed25519-priv-0x" + hex32).toUpperCase()],
  ["khoang trang hai dau", "  \n0x" + hex32 + " \t"],
];
const expectAddr = addrOf(Uint8Array.from(Buffer.from(hex32, "hex")));
const { webcrypto } = await import("node:crypto");
async function storedPriv(address: string, pass: string): Promise<string> {
  const rec = await W.getKeystore(address);
  const b = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));
  const mat = await webcrypto.subtle.importKey("raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveKey"]);
  const key = await webcrypto.subtle.deriveKey({ name: "PBKDF2", salt: b(rec.salt), iterations: rec.kdf.iterations, hash: "SHA-256" }, mat, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  return new TextDecoder().decode(await webcrypto.subtle.decrypt({ name: "AES-GCM", iv: b(rec.iv) }, key, b(rec.ciphertext)));
}
for (const [name, form] of forms) {
  await W.deleteKeystore(expectAddr);
  const e = await err(W.importWallet(form, PASS, "Nhan"));
  let ok = e === null, detail = e ?? "";
  if (ok) {
    const u = await W.unlockWallet(expectAddr, PASS).catch((x: Error) => x);
    ok = !(u instanceof Error) && u.address === expectAddr;
    detail = u instanceof Error ? u.message : "";
    if (ok) {
      const stored = await storedPriv(expectAddr, PASS);
      // Doi ky vong (30/11/2026, supervisor chot): khoa luu chuan la "0x"+64 hex thuong, dung dinh dang
      // keystore san co cua createWallet; truoc day test doi hex tran khong 0x.
      ok = stored === "0x" + hex32; detail = "khoa luu: " + stored.slice(0, 24);
    }
  }
  check(`chap nhan ${name}; cung dia chi; unlock lai duoc; khoa luu la 0x+64hex thuong`, ok, detail);
}
// Them (30/11/2026): importWallet dung lai byte nen toLowerCase trong parsePrivateKey khong lo ra qua keystore;
// kiem truc tiep hop dong "tra ve 64 hex thuong" de dot bien bo toLowerCase bi bat.
check("parsePrivateKey tra 64 hex THUONG, bo tien to ed25519-priv-/0x (ca chu HOA)",
  W.parsePrivateKey("ED25519-PRIV-0X" + hex32.toUpperCase()) === hex32 && W.parsePrivateKey("0x" + hex32.toUpperCase()) === hex32);
for (const [name, bad] of [["ngan 63 hex", hex32.slice(1)], ["dai 66 hex", hex32 + "00"], ["ky tu la", "zz" + hex32.slice(2)], ["rong", ""]] as const) {
  const e = await err(W.importWallet(bad, PASS, "Nhan"));
  check(`${name} => "Khoá riêng không hợp lệ"`, e === "Khoá riêng không hợp lệ", String(e));
}

// ---- T-J: DID luon did:vnu:<addr>, khong role ----
console.log("T-J");
const m2 = newMnemonic();

const c = await W.createWallet({ passphrase: PASS, label: "C", mnemonic: m2 }).catch((x: Error) => x);
check("createWallet khong can role; DID = did:vnu:<addr>", !(c instanceof Error) && c.did === `did:vnu:${c.address}` && ADDR_RE.test(c.address), c instanceof Error ? c.message : c.did);

await W.deleteKeystore(expectAddr);
const im = await W.importWallet("0x" + hex32, PASS, "D").catch((x: Error) => x);
check("importWallet khong nhan role; DID = did:vnu:<addr>", !(im instanceof Error) && im.did === `did:vnu:${im.address}`, im instanceof Error ? im.message : im.did);
check("tien de: dia chi test doc lap khop dia chi createWallet", !(c instanceof Error) && c.address === addrOf(privateKeyFromMnemonic(m2)));
const rs = await W.restoreFromMnemonic(m2, PASS, "E").catch((x: Error) => x);
check("restoreFromMnemonic khong nhan role; DID du phong = did:vnu:<addr>", !(rs instanceof Error) && rs.did === `did:vnu:${rs.address}`, rs instanceof Error ? rs.message : rs.did);

// ---- T-K: serverDid ----
console.log("T-K");
if (!(rs instanceof Error)) {
  const sd = `did:vnu:${rs.address}`;
  const other = await W.restoreFromMnemonic(m2, PASS, "E", "did:vnu:0x" + "9".repeat(64)).catch((x: Error) => x);
  check("serverDid cua dia chi khac bi bo qua -> du phong", !(other instanceof Error) && other.did === sd, other instanceof Error ? other.message : other.did);
  const legacy = `did:vnu:holder:${rs.address}`;
  const used = await W.restoreFromMnemonic(m2, PASS, "E", legacy).catch((x: Error) => x);
  check("serverDid dung dia chi (dang cu) duoc dung nguyen van", !(used instanceof Error) && used.did === legacy, used instanceof Error ? used.message : used.did);
  const nw = await W.restoreFromMnemonic(m2, PASS, "E", sd).catch((x: Error) => x);
  check("serverDid dang moi duoc dung", !(nw instanceof Error) && nw.did === sd, nw instanceof Error ? nw.message : nw.did);
}

// ---- T-M: dong bo meta ----
console.log("T-M");
check("co export updateKeystoreMeta", typeof W.updateKeystoreMeta === "function", "thieu export updateKeystoreMeta");
if (typeof W.updateKeystoreMeta === "function" && !(rs instanceof Error)) {
  await W.updateKeystoreMeta(rs.address, { role: "issuer", did: `did:vnu:issuer:${rs.address}` });
  const rec = await W.getKeystore(rs.address);
  check("keystore cap nhat ca role va did", rec.role === "issuer" && rec.did === `did:vnu:issuer:${rs.address}`, `${rec.role} ${rec.did}`);
}

console.log(`\n${failed ? `${failed}/${total} FAIL` : `${total}/${total} PASS  -- hop nhat vai tro (vi)`}`);
process.exit(failed ? 1 : 0);
