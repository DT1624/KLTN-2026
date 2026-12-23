// DOI KHOA: dang nhap, ghi danh va phien dang nhap sau khi chu vi doi khoa ma giu nguyen dia chi (GOI V3).
//
//   cd tests && MOCK_PORT=4099 API_BASE=http://localhost:4096/api node api/key-rotation.mjs
//
// Backend chay VERIFY_ONCHAIN=true, CHAIN_FULLNODE=http://localhost:4099/v1, CONTRACT_ADDRESS = goi trong chain.env.
// Fullnode GIA CO TRANG THAI la tests/lib/fake-chain-v3.mjs: viec doi khoa duoc thuc hien bang giao dich THAT
// `key_history::rotate_key` ap vao trang thai gia (khong chinh tay khoa xac thuc), dang nhap doc khoa hien hanh qua
// verifier_view::get_identity (1 loi goi, dem 5 s theo dia chi, loi KHONG vao dem). Khoa xac thuc = sha3_256(khoa | 0x00).
//   A  tai khoan chua doi khoa    B  khoa lo khong dung tiep duoc    C  chuoi im lang    D  ghi danh tai khoan da doi khoa
//   C4-C6 la khoang ho da biet (docs/DESIGN_KEY_ROTATION.md muc 8): mo tu luc doi toi lan dang nhap dau bang khoa moi.
//
// Thong diep 502 khi chuoi im lang la "Khong doc duoc quyen tren chuoi" (cua get_identity, viewStrict): khoa hien hanh nay lay tu
// CHINH get_identity (accountkey.go: khong them loi goi), khong con thong diep rieng "Khong doc duoc khoa".
// Doi so voi ban goi v2: dang nhap TRUOC day ton 3 loi goi (get_root_admin, is_active_*, can_delegate...) nay chi con
// get_identity (THIET-KE-V3 muc 4.3), nen A3 kiem "chi get_identity, dung 1 lan trong cua so dem". Dem 5 s la that (khong
// the gia lap bang dong ho gia), nen moi lan doi trang thai chuoi phai doi het cua so dem truoc khi ky vong (expire()).
import { Account } from "@aptos-labs/ts-sdk";
import { readFileSync } from "node:fs";
import { guardBases } from "../lib/guard.mjs";
import { startFakeChain, hexOf, norm, REAL_PKG } from "../lib/fake-chain-v3.mjs";
guardBases(["API_BASE"]);

const BASE = process.env.API_BASE;
const PORT = Number(process.env.MOCK_PORT ?? 4099);
const CONTRACT = (process.env.TEST_CONTRACT_ADDRESS ?? REAL_PKG).toLowerCase(); // trung voi CONTRACT_ADDRESS ma scripts/test.sh dat cho dich vu

let total = 0, failed = 0;
const check = (name, ok, detail = "") => {
  total++; if (!ok) failed++;
  console.log(`${ok ? "  PASS" : "  FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};

const chain = await startFakeChain({ port: PORT, contract: CONTRACT, root: "0x1" });
const count = (n) => chain.state.calls.get(n) ?? 0;
const totalCalls = () => [...chain.state.calls.values()].reduce((a, b) => a + b, 0);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** Het cua so dem 5 s cua dich vu (chong 429, bai hoc 34): lan doc ke tiep that su hoi chuoi. */
const expire = () => sleep(5300);
const down = (on) => (on ? chain.state.failHttp.add("get_identity") : chain.state.failHttp.delete("get_identity"));

// ---------- goi API ----------
async function call(method, path, body, token) {
  const r = await fetch(BASE + path, {
    method, headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json();
  return { status: r.status, data: data?.data ?? data, error: data?.error ?? "" };
}
const pubOf = (k) => k.publicKey.toString();
const addrOf = (k) => k.accountAddress.toStringLong();
const register = (address, key) => call("POST", "/entities/register", { address, publicKeyHex: pubOf(key), did: `did:vnu:${address}`, label: "Kiem thu doi khoa" });
/** Dang nhap vao `address` bang `key`; withKey = false: than yeu cau kieu cu, khong gui publicKeyHex. */
async function login(address, key, { withKey = true, extra = {} } = {}) {
  const ch = await call("POST", "/auth/challenge", { address });
  const signature = key.sign(new TextEncoder().encode(ch.data.message)).toString();
  return call("POST", "/auth/verify", { address, nonce: ch.data.nonce, signature, ...(withKey ? { publicKeyHex: pubOf(key) } : {}), ...extra });
}
const me = async (token) => (await call("GET", "/auth/me", null, token)).status;
const indexKey = async (a) => (await call("GET", `/entities/by-address/${a}`)).data.public_key_hex;
const says = (r, status, want) => r.status === status && r.error.includes(want);
const show = (r) => `${r.status} ${r.error}`;
// Doi khoa tren chuoi bang giao dich that: DID phai con hoat dong (key_history::rotate_key, ham entry cua goi v3).
const cidHex = () => hexOf("b" + "a".repeat(58));
const hash32 = "0x" + "11".repeat(32);
const registerDidOnChain = (k) => chain.tx(addrOf(k), "did_registry::register_did", [hexOf(`did:vnu:${norm(addrOf(k))}`), cidHex(), hash32]);
const rotate = (address, oldKey, newKey) => chain.tx(address, "key_history::rotate_key", [pubOf(oldKey), pubOf(newKey), "0x00", "0x00"]);

try {
  const k0 = Account.generate(), k1 = Account.generate(), k2 = Account.generate(), stranger = Account.generate();
  const a = addrOf(k0);
  registerDidOnChain(k0);

  console.log("\n=== A. tai khoan chua doi khoa ===");
  { const c0 = totalCalls(); const r = await register(a, k0); check("A1 ghi danh khong hoi chuoi", r.status === 201 && totalCalls() === c0, show(r)); }
  const s0 = await login(a, k0, { withKey: false });
  check("A2 than yeu cau cu (khong publicKeyHex) van dang nhap duoc", s0.status === 200, show(s0));
  {
    // Dac ta doi (145.65, bao mat): rotate_key gui thang fullnode khong xoa dem 5 s cua dich vu, nen moi lan DANG NHAP doc
    // get_identity TUOI (bo dem khi doc, ghi lai vao dem); doc qua dem thi khoa cu van vao duoc con khoa moi bi tu choi.
    // (Truoc 145.65: 5 lan dang nhap trong cua so dem = 0 loi goi.) Chi dang nhap tra gia nay; /auth/me va middleware van dung dem.
    chain.resetCalls();
    for (let i = 0; i < 5; i++) await login(a, k0);
    const names = [...chain.state.calls.keys()];
    check("A3 5 lan dang nhap trong cua so dem: moi lan DUNG 1 get_identity (doc tuoi, khong tin dem), tong 5, khong view nao khac", count("get_identity") === 5 && totalCalls() === 5 && names.length === 1, `${totalCalls()} loi goi: ${names}`);
    await expire();
    chain.resetCalls();
    await login(a, k0);
    const only = [...chain.state.calls.keys()];
    check("A3b het cua so dem: 1 lan dang nhap = DUNG 1 loi goi get_identity va khong view nao khac (truoc v3: 3)",
      count("get_identity") === 1 && only.length === 1, `${totalCalls()} loi goi: ${only}`);
    const tok = (await login(a, k0)).data.token;
    chain.resetCalls();
    const r = await me(tok);
    check("A3c /auth/me ngay sau dang nhap dung dem do dang nhap ghi lai (Fresh ghi dem): 0 loi goi them", r === 200 && totalCalls() === 0, `${r} ${totalCalls()} loi goi`);
  }
  { const r = await login(a, stranger); check("A4 khoa la ky dung challenge cua a -> 401", says(r, 401, "Khoá này đã được thay"), show(r)); }
  { const r = await login(a, k0, { extra: { role: "admin" } }); check("A5 truong la -> 400", r.status === 400, show(r)); }
  { const r = await login(a, k0, { extra: { publicKeyHex: "0x12" } }); check("A6 publicKeyHex sai dang -> 400", says(r, 400, "publicKeyHex"), show(r)); }
  { const r = await login(a, k0, { extra: { publicKeyHex: pubOf(k1) } }); check("A7 khoa khai khac khoa da ky -> 401", says(r, 401, "Chữ ký không hợp lệ"), show(r)); }

  console.log("\n=== B. doi khoa k0 -> k1 tren chuoi (key_history::rotate_key that) ===");
  rotate(a, k0, k1);
  await expire();
  check("B0 chuoi da ghi khoa moi (rotate_key ap he qua: khoa xac thuc = khoa k1)", chain.world.chainAuth.get(norm(a)) === norm(addrOf(k1)));
  { const r = await login(a, k0); check("B1 khoa cu bi tu choi, ca khi chi muc con ghi khoa cu", says(r, 401, "Khoá này đã được thay") && (await indexKey(a)) === pubOf(k0), show(r)); }
  { const r = await login(a, k0, { withKey: false }); check("B2 khoa cu, than yeu cau cu -> 401", says(r, 401, "Khoá này đã được thay"), show(r)); }
  const s1 = await login(a, k1);
  check("B3 khoa moi dang nhap duoc, chi muc ghi khoa moi", s1.status === 200 && (await indexKey(a)) === pubOf(k1) && s1.data.entity?.address === a, show(s1));
  check("B4 phien mo bang khoa cu het hieu luc, phien moi dung duoc", (await me(s0.data.token)) === 401 && (await me(s1.data.token)) === 200);
  { const r = await call("GET", "/holder/shares", null, s0.data.token); check("B5 tuyen khac cung tu choi phien cu, noi ro ly do", says(r, 401, "Khoá của ví đã được đổi"), show(r)); }
  rotate(a, k1, k2);
  await expire();
  const s2 = await login(a, k2);
  check("B6 doi lan nua: k1 cung bi bo, k2 vao duoc", s2.status === 200 && (await me(s1.data.token)) === 401 && (await login(a, k1)).status === 401);

  {
    // 145.64/145.65: dem get_identity 5 s dang AM (vua dang nhap + /auth/me), rotate_key gui thang fullnode KHONG xoa dem.
    // Dang nhap bang khoa moi NGAY SAU doi (khong expire) phai duoc; khoa cu phai bi tu choi. Tai khoan rieng.
    const kA = Account.generate(), kB = Account.generate(), aa = addrOf(kA);
    registerDidOnChain(kA);
    await register(aa, kA); await expire();
    const sA = await login(aa, kA); await me(sA.data.token); // lam am dem
    rotate(aa, kA, kB);                                      // KHONG expire()
    const rNew = await login(aa, kB);
    check("B7 doi khoa roi dang nhap bang khoa moi NGAY (dem con am): 200, chi muc ghi khoa moi", rNew.status === 200 && (await indexKey(aa)) === pubOf(kB), show(rNew));
    const rOld = await login(aa, kA);
    check("B7b khoa cu NGAY sau doi: 401 'Khoá này đã được thay' (khong duoc vao nho dem cu)", says(rOld, 401, "Khoá này đã được thay"), show(rOld));
    await expire();
  }

  console.log("\n=== C. chuoi im lang ===");
  await expire(); // B6 vua doc chuoi; C1 can lan doc moi that
  down(true);
  check("C1 khoa da xac nhan van vao duoc (nhu truoc day)", (await login(a, k2)).status === 200);
  { const r = await login(a, k1); check("C2 khoa cu khong vao duoc khi chuoi im lang", says(r, 502, "Không đọc được quyền trên chuỗi"), show(r)); }
  { const r = await login(a, stranger); check("C3 khoa chua xac nhan -> 502, chi muc khong doi", r.status === 502 && (await indexKey(a)) === pubOf(k2), show(r)); }
  down(false);
  const k3 = Account.generate();
  rotate(a, k2, k3);
  await expire();
  down(true); // doi k2 -> k3, vi chua kip dang nhap lai thi chuoi sap
  const s3 = await login(a, k2);
  check("C4 khoang ho: chuoi sap truoc lan dang nhap dau bang khoa moi thi khoa cu con vao duoc", s3.status === 200, show(s3));
  down(false);
  await expire();
  const s4 = await login(a, k3);
  check("C5 vi dang nhap bang khoa moi: phien lot qua khoang ho bi cat", s4.status === 200 && (await me(s3.data.token)) === 401);
  await expire();
  down(true);
  { const r = await login(a, k2); check("C6 khoang ho da dong: chuoi sap lan nua khoa cu cung khong vao duoc", says(r, 502, "Không đọc được quyền trên chuỗi"), show(r)); }
  down(false);

  console.log("\n=== D. ghi danh tai khoan da doi khoa (chi muc moi) ===");
  const m0 = Account.generate(), m1 = Account.generate(), b = addrOf(m0);
  registerDidOnChain(m0);
  rotate(b, m0, m1);
  { const r = await register(b, stranger); check("D1 khoa khong thuoc dia chi -> 400", says(r, 400, "không khớp khoá công khai"), show(r)); }
  chain.state.failViews.add("get_current_key");
  { const r = await register(b, m1); check("D2 chuoi im lang -> 502, khong ghi", r.status === 502 && (await call("GET", `/entities/by-address/${b}`)).status === 404, show(r)); }
  chain.state.failViews.delete("get_current_key");
  check("D3 khoa hien hanh theo chuoi -> 201", (await register(b, m1)).status === 201);
  check("D4 dang nhap bang khoa hien hanh", (await login(b, m1)).status === 200);
  const c0 = Account.generate(), c1 = Account.generate(), c = addrOf(c0);
  registerDidOnChain(c0);
  rotate(c, c0, c1);
  await register(c, c0); // khoa cu van suy ra dia chi nen ghi danh duoc, nhung:
  check("D5 ghi danh bang khoa cu khong giup dang nhap", (await login(c, c0)).status === 401);
  check("D6 khoa hien hanh lay lai tai khoan do", (await login(c, c1)).status === 200 && (await indexKey(c)) === pubOf(c1));
} catch (e) {
  check("bo chay den het", false, e.stack);
}
await chain.close();
console.log(`\n${failed ? "FAIL" : "DAT"}: ${total - failed}/${total}`);
process.exit(failed ? 1 : 0);
