// DOI KHOA (12/12/2026): dang nhap, ghi danh va phien dang nhap sau khi chu vi doi khoa ma giu nguyen dia chi.
//
//   cd tests && MOCK_PORT=4099 API_BASE=http://localhost:4096/api node api/key-rotation.mjs
//
// Backend chay VERIFY_ONCHAIN=true, CHAIN_FULLNODE=http://localhost:4099/v1. Fullnode gia co trang thai khoa xac thuc cua tung dia
// chi va dem loi goi. Khoa xac thuc = sha3_256(khoa | 0x00) = dia chi ma chinh khoa do suy ra (accountAddress cua SDK).
//   A  tai khoan chua doi khoa    B  khoa lo khong dung tiep duoc    C  chuoi im lang    D  ghi danh tai khoan da doi khoa
//   C4-C6 la khoang ho da biet (docs/DESIGN_KEY_ROTATION.md muc 8): mo tu luc doi toi lan dang nhap dau bang khoa moi.
import { Account } from "@aptos-labs/ts-sdk";
import { createServer } from "node:http";
import { guardBases } from "../lib/guard.mjs";
guardBases(["API_BASE"]);

const BASE = process.env.API_BASE;
const PORT = Number(process.env.MOCK_PORT ?? 4099);

let total = 0, failed = 0;
const check = (name, ok, detail = "") => {
  total++; if (!ok) failed++;
  console.log(`${ok ? "  PASS" : "  FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};

// ---------- fullnode gia ----------
const norm = (a) => "0x" + String(a).replace(/^0x/, "").toLowerCase().padStart(64, "0");
const chain = { auth: new Map(), down: false, calls: new Map() };
const count = (n) => chain.calls.get(n) ?? 0;
const totalCalls = () => [...chain.calls.values()].reduce((a, b) => a + b, 0);
function view(name, args) {
  switch (name) {
    case "authority::get_root_admin": return ["0x1"];
    case "authority::is_active_admin": case "authority::is_active_issuer": case "authority::can_delegate": return [false];
    case "did_registry::has_active_did": return [true];
    case "key_history::get_current_key": { const a = norm(args[0]), k = chain.auth.get(a); return [k ? 1 : 0, "0x", k ?? a]; }
    default: return null;
  }
}
const server = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const send = (code, o) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
    if (req.url !== "/v1/view") return send(req.url.startsWith("/v1") ? 200 : 404, { chain_id: 250, ledger_version: "1" });
    const { function: fn, arguments: args } = JSON.parse(body);
    const name = fn.split("::").slice(1).join("::");
    chain.calls.set(name, count(name) + 1);
    if (chain.down) return send(500, { message: "fullnode gia: loi he thong" });
    const out = view(name, args ?? []);
    return out ? send(200, out) : send(400, { message: "Move abort" });
  });
});
await new Promise((ok, fail) => server.once("error", fail).listen(PORT, "127.0.0.1", ok));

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

try {
  const k0 = Account.generate(), k1 = Account.generate(), k2 = Account.generate(), stranger = Account.generate();
  const a = addrOf(k0);

  console.log("\n=== A. tai khoan chua doi khoa ===");
  { const c0 = totalCalls(); const r = await register(a, k0); check("A1 ghi danh khong hoi chuoi", r.status === 201 && totalCalls() === c0, show(r)); }
  const s0 = await login(a, k0, { withKey: false });
  check("A2 than yeu cau cu (khong publicKeyHex) van dang nhap duoc", s0.status === 200, show(s0));
  {
    const before = new Map(chain.calls), c0 = totalCalls();
    for (let i = 0; i < 5; i++) await login(a, k0);
    const root = count("authority::get_root_admin") - (before.get("authority::get_root_admin") ?? 0);
    check("A3 moi lan dang nhap khong qua 3 loi goi chuoi nhu truoc", totalCalls() - c0 === 15 && root === 0, `${totalCalls() - c0} loi goi / 5 lan`);
  }
  { const r = await login(a, stranger); check("A4 khoa la ky dung challenge cua a -> 401", says(r, 401, "Khoá này đã được thay"), show(r)); }
  { const r = await login(a, k0, { extra: { role: "admin" } }); check("A5 truong la -> 400", r.status === 400, show(r)); }
  { const r = await login(a, k0, { extra: { publicKeyHex: "0x12" } }); check("A6 publicKeyHex sai dang -> 400", says(r, 400, "publicKeyHex"), show(r)); }
  { const r = await login(a, k0, { extra: { publicKeyHex: pubOf(k1) } }); check("A7 khoa khai khac khoa da ky -> 401", says(r, 401, "Chữ ký không hợp lệ"), show(r)); }

  console.log("\n=== B. doi khoa k0 -> k1 tren chuoi ===");
  chain.auth.set(a, addrOf(k1));
  { const r = await login(a, k0); check("B1 khoa cu bi tu choi NGAY, ca khi chi muc con ghi khoa cu", says(r, 401, "Khoá này đã được thay") && (await indexKey(a)) === pubOf(k0), show(r)); }
  { const r = await login(a, k0, { withKey: false }); check("B2 khoa cu, than yeu cau cu -> 401", says(r, 401, "Khoá này đã được thay"), show(r)); }
  const s1 = await login(a, k1);
  check("B3 khoa moi dang nhap duoc, chi muc ghi khoa moi", s1.status === 200 && (await indexKey(a)) === pubOf(k1) && s1.data.entity?.address === a, show(s1));
  check("B4 phien mo bang khoa cu het hieu luc, phien moi dung duoc", (await me(s0.data.token)) === 401 && (await me(s1.data.token)) === 200);
  { const r = await call("GET", "/holder/shares", null, s0.data.token); check("B5 tuyen khac cung tu choi phien cu, noi ro ly do", says(r, 401, "Khoá của ví đã được đổi"), show(r)); }
  chain.auth.set(a, addrOf(k2));
  const s2 = await login(a, k2);
  check("B6 doi lan nua: k1 cung bi bo, k2 vao duoc", s2.status === 200 && (await me(s1.data.token)) === 401 && (await login(a, k1)).status === 401);

  console.log("\n=== C. chuoi im lang ===");
  chain.down = true;
  check("C1 khoa da xac nhan van vao duoc (nhu truoc day)", (await login(a, k2)).status === 200);
  { const r = await login(a, k1); check("C2 khoa cu khong vao duoc khi chuoi im lang", says(r, 502, "Không đọc được khoá"), show(r)); }
  { const r = await login(a, stranger); check("C3 khoa chua xac nhan -> 502, chi muc khong doi", r.status === 502 && (await indexKey(a)) === pubOf(k2), show(r)); }
  chain.down = false;
  const k3 = Account.generate();
  chain.auth.set(a, addrOf(k3)); chain.down = true; // doi k2 -> k3, vi chua kip dang nhap lai thi chuoi sap
  const s3 = await login(a, k2);
  check("C4 khoang ho: chuoi sap truoc lan dang nhap dau bang khoa moi thi khoa cu con vao duoc", s3.status === 200, show(s3));
  chain.down = false;
  const s4 = await login(a, k3);
  check("C5 vi dang nhap bang khoa moi: phien lot qua khoang ho bi cat", s4.status === 200 && (await me(s3.data.token)) === 401);
  chain.down = true;
  { const r = await login(a, k2); check("C6 khoang ho da dong: chuoi sap lan nua khoa cu cung khong vao duoc", says(r, 502, "Không đọc được khoá"), show(r)); }
  chain.down = false;

  console.log("\n=== D. ghi danh tai khoan da doi khoa (chi muc moi) ===");
  const m0 = Account.generate(), m1 = Account.generate(), b = addrOf(m0);
  chain.auth.set(b, addrOf(m1));
  { const r = await register(b, stranger); check("D1 khoa khong thuoc dia chi -> 400", says(r, 400, "không khớp khoá công khai"), show(r)); }
  chain.down = true;
  { const r = await register(b, m1); check("D2 chuoi im lang -> 502, khong ghi", r.status === 502 && (await call("GET", `/entities/by-address/${b}`)).status === 404, show(r)); }
  chain.down = false;
  check("D3 khoa hien hanh theo chuoi -> 201", (await register(b, m1)).status === 201);
  check("D4 dang nhap bang khoa hien hanh", (await login(b, m1)).status === 200);
  const c0 = Account.generate(), c1 = Account.generate(), c = addrOf(c0);
  chain.auth.set(c, addrOf(c1));
  await register(c, c0); // khoa cu van suy ra dia chi nen ghi danh duoc, nhung:
  check("D5 ghi danh bang khoa cu khong giup dang nhap", (await login(c, c0)).status === 401);
  check("D6 khoa hien hanh lay lai tai khoan do", (await login(c, c1)).status === 200 && (await indexKey(c)) === pubOf(c1));
} catch (e) {
  check("bo chay den het", false, e.stack);
}
server.close(); server.closeAllConnections();
console.log(`\n${failed ? "FAIL" : "DAT"}: ${total - failed}/${total}`);
process.exit(failed ? 1 : 0);
