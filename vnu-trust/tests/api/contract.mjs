// HỢP ĐỒNG API của backend Go: mã trạng thái + thông điệp TUYỆT ĐỐI cho những luật mà trước 05/12/2026 chỉ
// scripts/parity.mjs (đối chiếu TS ↔ Go) canh giữ. Backend TS đã gỡ, nên các luật đó phải được kiểm thẳng giá trị:
//   - đăng ký: DID đúng dạng did:vnu:<địa chỉ>, không nhận trường role, đăng ký trùng → 409 (S1);
//   - nhãn đếm KÝ TỰ (2–120) chứ không đếm byte, email phải đúng định dạng (H2);
//   - quyền tuyến: mọi vai trò dùng được /holder/*, /verify/history; tuyến admin vẫn chặn holder, issuer (S3);
//   - bản trình bày phải có 1–20 văn bằng (59.2), ở cả /verify/share/{token} và /record;
//   - đối soát khi offline → 409 (GD5 E2).
// Mỗi luật có một đột biến trong tests/mutation/backend.py (loại contract-Go) phải làm bộ này ĐỎ.
//
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4011/api node api/contract.mjs   (backend offline)
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { seedRole, sqlTest } from "../lib/seed.mjs";
import { fakeShareBlob } from "../lib/envelope.mjs";
import { issueBatch, plainVp, fakeTx, canonical, sha3 } from "../lib/v2.mjs";
import { didDoc, profileOf, multibaseOf } from "../lib/did-doc.mjs";
import { guardBases } from "../lib/guard.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE;
const DBN = process.env.DB_NAME ?? "vnu_trust_test";
if (DBN === "vnu_trust") { console.error("tu choi chay tren CSDL dev vnu_trust"); process.exit(2); }
// Chen thang JSON vao ipfs_objects (kho gia doc tu day): sau 137.5 #6A /ipfs/pin khong con nhan JSON la, nen muon thu
// tuyen DOC (GET /approvals, /ipfs) voi JSON la thi phai chen bang CSDL kiem thu.
const putObject = (cid, doc) => execFileSync("docker", ["exec", "-i", process.env.PG_CONTAINER ?? "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
  "-d", DBN, "-v", "ON_ERROR_STOP=1", "-qAtc", `INSERT INTO ipfs_objects (cid, content) VALUES ('${cid}', '${JSON.stringify(doc).replace(/'/g, "''")}'::jsonb)`], { stdio: ["ignore", "pipe", "pipe"] });
const fakeCidNew = () => "b" + Array.from(randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, ""), (c) => "abcdefghijklmnopqrstuvwxyz234567"[parseInt(c, 16) % 32]).join("").slice(0, 58);
const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const call = async (m, p, b, t) => {
  const r = await fetch(API + p, {
    method: m,
    headers: { ...(b ? { "content-type": "application/json" } : {}), ...(t ? { authorization: "Bearer " + t } : {}) },
    body: b ? JSON.stringify(b) : undefined,
  });
  const text = await r.text();
  let data; try { data = JSON.parse(text); } catch { data = text.slice(0, 200); }
  return { status: r.status, data };
};
const msgOf = (r) => (typeof r.data === "object" ? r.data?.error : r.data) ?? "";

const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  → ${detail}` : ""}`);
};
/** want: mã mong đợi; re: mẫu thông điệp (bắt buộc khi 4xx, để chắc test đỏ vì đúng BƯỚC đang kiểm — bài học #2). */
const expect = (name, r, want, re) =>
  check(name, r.status === want && (!re || re.test(msgOf(r))), `HTTP ${r.status} "${msgOf(r).slice(0, 90)}"`);

const health = await call("GET", "/health");
if (health.data?.data?.verifyOnChain !== false) {
  console.error(`Bộ này cần backend offline (VERIFY_ONCHAIN=false); ${API}/health trả ${JSON.stringify(health.data).slice(0, 120)}`);
  process.exit(2);
}

const newKey = () => {
  const priv = ed25519.utils.randomPrivateKey(), pub = ed25519.getPublicKey(priv);
  return { priv, pub, address: hex(sha3_256(new Uint8Array([...pub, 0x00]))) };
};
const reg = (body) => call("POST", "/entities/register", body);
const base0 = (k) => ({ address: k.address, publicKeyHex: hex(k.pub), did: `did:vnu:${k.address}`, label: "Tai khoan hop dong API" });
const DIDMSG = /DID phải đúng dạng did:vnu:/;
const UNKNOWN_ROLE = /unknown field "role"/i;

console.log(`\n=== S1. Đăng ký (${API}) ===`);
{
  const r = await reg(base0(newKey()));
  check("đăng ký không role, DID did:vnu:<địa chỉ> → 201, vai trò holder", r.status === 201 && r.data?.data?.role === "holder", `HTTP ${r.status} role=${r.data?.data?.role}`);
}
expect("DID có đoạn giữa did:vnu:holder:<địa chỉ> → 400 'DID phải đúng dạng'", await reg(((k) => ({ ...base0(k), did: `did:vnu:holder:${k.address}` }))(newKey())), 400, DIDMSG);
expect("DID trỏ địa chỉ khác → 400 'DID phải đúng dạng'", await reg({ ...base0(newKey()), did: `did:vnu:${newKey().address}` }), 400, DIDMSG);
expect("DID chữ hoa → 400 DID", await reg(((k) => ({ ...base0(k), did: `did:vnu:0x${k.address.slice(2).toUpperCase()}` }))(newKey())), 400, /DID/);
expect("DID địa chỉ ngắn → 400 DID", await reg(((k) => ({ ...base0(k), did: `did:vnu:0x${k.address.slice(3)}` }))(newKey())), 400, /DID/);
expect("gửi trường role → 400 trường lạ", await reg({ ...base0(newKey()), role: "holder" }), 400, UNKNOWN_ROLE);
expect("gửi role admin → 400 trường lạ", await reg({ ...base0(newKey()), role: "admin" }), 400, UNKNOWN_ROLE);
{
  const k = newKey();
  const a = await reg(base0(k)), b = await reg(base0(k));
  check("đăng ký lại cùng địa chỉ → 201 rồi 409 'đã được đăng ký'", a.status === 201 && b.status === 409 && /đã được đăng ký/.test(msgOf(b)), `${a.status} → ${b.status} "${msgOf(b)}"`);
}

console.log("\n=== H2. Nhãn và email ===");
const labelCase = async (name, label, want, re, extra = {}) => expect(name, await reg({ ...base0(newKey()), label, ...extra }), want, re);
await labelCase("nhãn ' a' (trim còn 1 ký tự) → 400 label", " a", 400, /label/i);
await labelCase("nhãn 1 ký tự có dấu 'á' (2 byte) → 400 label", "á", 400, /label/i);
await labelCase("nhãn 'ab' → 201", "ab", 201);
await labelCase("nhãn '  ab  ' (trim còn 2) → 201", "  ab  ", 201);
await labelCase("nhãn 120 ký tự 'á' (240 byte) → 201 (đếm ký tự, không đếm byte)", "á".repeat(120), 201);
await labelCase("nhãn 121 ký tự 'a' → 400 label", "a".repeat(121), 400, /label/i);
await labelCase("email sai định dạng → 400 email", "Co email sai", 400, /email/i, { email: "khong-phai-email" });
await labelCase("email hợp lệ → 201", "Co email dung", 201, null, { email: "nguoi.dung@vnu.edu.vn" });

// Tác nhân có vai trò: offline thì vai trò lấy từ CSDL, gieo bằng SQL vào CSDL KIỂM THỬ (seedRole từ chối vnu_trust).
async function actor(role, label) {
  const k = newKey();
  const r = await reg({ ...base0(k), label });
  if (r.status !== 201) throw new Error(`đăng ký ${role} lỗi: ${JSON.stringify(r.data)}`);
  if (role !== "holder") seedRole(k.address, role);
  const ch = await call("POST", "/auth/challenge", { address: k.address });
  const vf = await call("POST", "/auth/verify", { address: k.address, nonce: ch.data.data.nonce, signature: hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), k.priv)) });
  const a = { ...k, role, did: `did:vnu:${k.address}`, token: vf.data?.data?.token };
  a.sign = (m) => hex(ed25519.sign(new TextEncoder().encode(m), k.priv));
  return a;
}

console.log("\n=== S3. Quyền tuyến ===");
const who = {};
for (const role of ["holder", "issuer", "admin", "root"]) who[role] = await actor(role, `Tai khoan S3 ${role}`);
for (const role of ["holder", "issuer", "admin", "root"]) {
  expect(`${role} gọi GET /holder/shares → 200`, await call("GET", "/holder/shares", null, who[role].token), 200);
  expect(`${role} gọi GET /holder/presentations → 200`, await call("GET", "/holder/presentations", null, who[role].token), 200);
  expect(`${role} gọi GET /verify/history → 200`, await call("GET", "/verify/history", null, who[role].token), 200);
}
{
  const r = await call("POST", "/verify/share/khong-ton-tai-gi-ca/record", { vp: { id: "x" } }, who.holder.token);
  check("holder gọi POST /verify/share/{token}/record → không bị 403 vì vai trò", r.status !== 403 && r.status < 500, `HTTP ${r.status} "${msgOf(r).slice(0, 80)}"`);
}
for (const role of ["holder", "issuer"]) expect(`${role} vẫn bị chặn ở GET /admin/audit → 403`, await call("GET", "/admin/audit", null, who[role].token), 403);

console.log("\n=== Vòng 140. Danh sách vai trò/DID (/admin/roster/{kind}) — mã, thông điệp, thứ tự kiểm ===");
{
  const R = (kind, qs, role) => call("GET", `/admin/roster/${kind}${qs}`, null, who[role].token);
  // Thứ tự: loại danh sách (404) → quyền xem admins (403) → status (400) → limit/offset (400).
  expect("kind lạ → 404 'Không có danh sách này'", await R("khac", "", "admin"), 404, /^Không có danh sách này$/);
  expect("kind lạ + status sai → 404 (kiểm loại trước status)", await R("khac", "?status=x", "admin"), 404, /^Không có danh sách này$/);
  expect("admin xem admins → 403 (trước kiểm status)", await R("admins", "?status=x", "admin"), 403, /^Chỉ quản trị gốc xem được danh sách quản trị viên$/);
  expect("root xem admins → 200", await R("admins", "", "root"), 200);
  expect("status sai → 400 (danh sách issuers)", await R("issuers", "?status=dang-chay", "admin"), 400, /^status: phải là all hoặc một trong active, suspended, revoked, expired, parent_lost, did_inactive$/);
  expect("status rỗng → 400", await R("issuers", "?status=", "admin"), 400, /^status: phải là all hoặc một trong /);
  expect("status DID sai → 400", await R("dids", "?status=expired", "admin"), 400, /^status: phải là all hoặc một trong active, suspended, revoked$/);
  expect("status hợp lệ + limit=0 → 400 limit", await R("issuers", "?status=active&limit=0", "admin"), 400, /^limit: /);
  expect("offset âm → 400", await R("dids", "?offset=-1", "admin"), 400, /^offset: /);
  for (const role of ["holder", "issuer"]) expect(`${role} gọi /admin/roster/issuers → 403`, await R("issuers", "", role), 403);
  expect("admin gọi tuyến cũ /admin/admins → 403 (chỉ root)", await call("GET", "/admin/admins", null, who.admin.token), 403, /^Yêu cầu vai trò: root$/);
  // Offline: danh sách lấy từ chỉ mục (không bịa trạng thái khác "active"); issuer S3 phải có mặt.
  const li = await R("issuers", "?status=active&limit=100", "admin");
  const items = li.data?.data?.items ?? [];
  check("offline: issuer vừa gieo có trong danh sách issuers, trạng thái active, có tên",
    li.status === 200 && items.some((x) => x.address === who.issuer.address && x.status === "active" && x.label === "Tai khoan S3 issuer"), `HTTP ${li.status} ${items.length} mục`);
  const ov = await call("GET", "/admin/overview", null, who.admin.token);
  const ri = ov.data?.data?.roster?.issuers;
  check("offline: /admin/overview có roster.issuers.active (số)", ov.status === 200 && typeof ri?.active === "number" && ri.active >= 1, JSON.stringify(ri));
}

console.log("\n=== GD5 E2. Đối soát khi offline ===");
expect("GET /admin/reconcile (offline) → 409 'Đối soát cần chế độ on-chain'", await call("GET", "/admin/reconcile", null, who.admin.token), 409, /^Đối soát cần chế độ on-chain$/);

console.log("\n=== 59.2. Bản trình bày phải có 1–20 văn bằng ===");
{
  const issuer = await actor("issuer", "Truong kiem thu hop dong API");
  const holder = await actor("holder", "Sinh vien kiem thu hop dong API");
  for (const a of [issuer, holder]) {
    const doc = didDoc(a.did, a.pub);
    const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
    await call("POST", "/did/save", { did: a.did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
  }
  const { b, r: issued } = await issueBatch(call, API, issuer, holder, 1);
  check("cấp được một văn bằng để chia sẻ", issued.status === 201, `HTTP ${issued.status} "${msgOf(issued).slice(0, 90)}"`);
  const vp1 = plainVp(holder.did, [b.docs[0]]);
  const share = await call("POST", "/holder/presentations", {
    vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(vp1), proofValue: holder.sign(canonical(vp1)).replace(/^0x/, ""),
  }, holder.token);
  const token = share.data?.data?.share?.token;
  check("tạo được liên kết chia sẻ", share.status === 201 && !!token, `HTTP ${share.status} "${msgOf(share).slice(0, 90)}"`);
  const VP_MSG = /^Bản trình bày phải có từ 1 đến 20 văn bằng$/;
  const vpWith = (vcs) => ({ ...vp1, verifiableCredential: vcs });
  for (const [label, vcs] of [["0 văn bằng", []], ["21 văn bằng", Array.from({ length: 21 }, () => b.docs[0])], ["verifiableCredential không phải mảng", b.docs[0]]]) {
    expect(`POST /verify/share/{token} — VP ${label} → 400`, await call("POST", `/verify/share/${token}`, { vp: vpWith(vcs) }), 400, VP_MSG);
    expect(`POST /verify/share/{token}/record — VP ${label} → 400`, await call("POST", `/verify/share/${token}/record`, { vp: vpWith(vcs) }, who.admin.token), 400, VP_MSG);
  }
  for (const n of [1, 20]) {
    const r = await call("POST", `/verify/share/${token}`, { vp: vpWith(Array.from({ length: n }, () => b.docs[0])) });
    check(`POST /verify/share/{token} — VP ${n} văn bằng → không bị chặn bởi luật 1–20`, !VP_MSG.test(msgOf(r)) && r.status < 500, `HTTP ${r.status} "${msgOf(r).slice(0, 80)}"`);
  }
}

console.log("\n=== 138.19. reasonCode: đúng MỘT trong reason / reasonCode (0..8); thứ tự thân → lý do → txHash ===");
{
  // Đặc tả 138.16: thân nhận ĐÚNG MỘT trong `reason` (chuỗi) hoặc `reasonCode` (số nguyên 0..8; null = vắng).
  const dbq = (sql) => execFileSync("docker", ["exec", "-i", process.env.PG_CONTAINER ?? "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", sql]).toString().trim();
  const MISSING = /^Thiếu lý do: cần đúng một trong hai trường reason \(chuỗi\) hoặc reasonCode \(số nguyên 0\.\.8\)$/;
  const BOTH = /^Chỉ được gửi một trong hai trường reason hoặc reasonCode, không được gửi cả hai$/;
  const BADCODE = /^reasonCode: phải là số nguyên trong khoảng 0\.\.8$/;
  const BADTX = /^txHash: txHash phải là 0x \+ 64 ký tự hex$/;
  const tx = fakeTx();
  // Mọi tuyến đổi trạng thái có lý do; token vai trò đủ quyền để qua middleware (lỗi thân đứng trước kiểm quyền sâu).
  const routes = [
    ["POST", "/admin/credentials/urn:uuid:khong-ton-tai/revoke", {}, who.root],
    ["POST", "/admin/credentials/urn:uuid:khong-ton-tai/suspend", {}, who.root],
    ["POST", "/admin/credentials/urn:uuid:khong-ton-tai/reinstate", {}, who.root],
    ["POST", "/issuer/credentials/urn:uuid:khong-ton-tai/revoke", {}, who.issuer],
    ["POST", "/issuer/credentials/urn:uuid:khong-ton-tai/suspend", {}, who.issuer],
    ["POST", "/admin/credentials/batch", { action: "revoke", vcIds: ["urn:uuid:khong-ton-tai-1"] }, who.root],
    ["POST", "/issuer/review/batch", { action: "suspend", vcIds: ["urn:uuid:khong-ton-tai-1"] }, who.issuer],
    ["POST", `/admin/batches/0x${"11".repeat(32)}/revoke`, {}, who.root],
    ["POST", `/admin/dids/${newKey().address}/status`, { status: "suspended" }, who.root],
    ["POST", `/admin/authority/issuers/${newKey().address}/status`, { status: "suspended" }, who.root],
    ["POST", `/issuer/sub-issuers/${newKey().address}/status`, { status: "suspended" }, who.issuer],
    ["POST", `/admin/authority/admins/${newKey().address}/revoke`, {}, who.root],
  ];
  for (const [m, p, base, actorOf] of routes) {
    const tag = p.replace(/0x[0-9a-f]{64}|0x[0-9a-f]{64}/g, "0x…").replace(/\/urn:uuid:[^/]+/, "/{vcId}").replace(/\/(admin\/dids|admin\/authority\/(?:issuers|admins)|issuer\/sub-issuers)\/0x[0-9a-f]+/, "/$1/{a}");
    const go = (extra) => call(m, p, { ...base, ...extra }, actorOf.token);
    expect(`${tag}: thiếu cả reason và reasonCode → 400 'Thiếu lý do: cần đúng một trong hai…'`, await go({ txHash: tx }), 400, MISSING);
    expect(`${tag}: reasonCode: null và không reason (null = vắng) → 400 'Thiếu lý do'`, await go({ reasonCode: null, txHash: tx }), 400, MISSING);
    expect(`${tag}: reason: null và reasonCode: null → 400 'Thiếu lý do'`, await go({ reason: null, reasonCode: null, txHash: tx }), 400, MISSING);
    expect(`${tag}: cả reason và reasonCode → 400 'Chỉ được gửi một trong hai…'`, await go({ reason: "ly do", reasonCode: 1, txHash: tx }), 400, BOTH);
    expect(`${tag}: cả hai, reasonCode ngoài miền (99) → 400 báo 'cả hai' trước 'khoảng 0..8'`, await go({ reason: "ly do", reasonCode: 99, txHash: tx }), 400, BOTH);
    for (const [label, v] of [["9", 9], ["-1", -1], ["1.5", 1.5], ["\"1\" (chuỗi)", "1"], ["true", true], ["[] (mảng)", []], ["256", 256], ["{} (đối tượng)", {}]])
      expect(`${tag}: reasonCode ${label} → 400 'reasonCode: phải là số nguyên trong khoảng 0..8'`, await go({ reasonCode: v, txHash: tx }), 400, BADCODE);
    // Thứ tự thân → lý do → txHash: lý do sai đứng TRƯỚC txHash sai; trường lạ đứng TRƯỚC lý do.
    expect(`${tag}: reasonCode 9 + txHash sai → báo reasonCode trước txHash`, await go({ reasonCode: 9, txHash: "0x12" }), 400, BADCODE);
    expect(`${tag}: thiếu lý do + txHash sai → báo 'Thiếu lý do' trước txHash`, await go({ txHash: "0x12" }), 400, MISSING);
    expect(`${tag}: reasonCode 3 hợp lệ + txHash sai → báo txHash (qua được bước lý do)`, await go({ reasonCode: 3, txHash: "0x12" }), 400, BADTX);
    expect(`${tag}: reason chuỗi hợp lệ + txHash sai → báo txHash (đường cũ giữ nguyên)`, await go({ reason: "ly do cu", txHash: "0x12" }), 400, BADTX);
    expect(`${tag}: trường lạ + reasonCode 9 → báo trường lạ trước lý do`, await go({ reasonCode: 9, txHash: tx, extra: 1 }), 400, /unknown field "extra"/i);
    for (const code of [0, 8]) {
      const r = await go({ reasonCode: code, txHash: "0x12" });
      check(`${tag}: reasonCode ${code} (biên miền) qua được bước lý do → dừng ở txHash`, r.status === 400 && BADTX.test(msgOf(r)), `HTTP ${r.status} "${msgOf(r).slice(0, 90)}"`);
    }
  }
  // Lý do chuỗi vẫn theo luật cũ: tối thiểu 2 ký tự.
  expect("/admin/credentials/{vcId}/revoke: reason 1 ký tự → 400 'lý do tối thiểu 2 ký tự' (luật chuỗi cũ không đổi)",
    await call("POST", "/admin/credentials/urn:uuid:khong-ton-tai/revoke", { reason: "a", txHash: tx }, who.root.token), 400, /lý do tối thiểu 2 ký tự/);

  // Offline: reasonCode hợp lệ chạy hết đường ghi; CSDL lưu "RCnn" (không lưu số trần, không lưu chuỗi tự do).
  const issuer = await actor("issuer", "Truong reasonCode hop dong API");
  const holder = await actor("holder", "Sinh vien reasonCode hop dong API");
  for (const a of [issuer, holder]) {
    const doc = didDoc(a.did, a.pub);
    const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
    await call("POST", "/did/save", { did: a.did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
  }
  const { b, r: issued } = await issueBatch(call, API, issuer, holder, 6);
  check("reasonCode: cấp được lô 6 văn bằng", issued.status === 201, `HTTP ${issued.status} "${msgOf(issued).slice(0, 90)}"`);
  const stored = (vcId) => dbq(`SELECT coalesce(status_reason, '<null>') FROM credentials WHERE vc_id = '${vcId}'`);
  const id = b.vcIds, enc = encodeURIComponent;
  let r = await call("POST", `/issuer/credentials/${enc(id[0])}/suspend`, { reasonCode: 4, txHash: fakeTx() }, issuer.token);
  check("issuer tạm ngưng với reasonCode 4 → 200, status_reason = 'RC04'", r.status === 200 && r.data?.data?.status === "suspended" && stored(id[0]) === "RC04", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[0])}`);
  r = await call("POST", `/admin/credentials/${enc(id[0])}/reinstate`, { reasonCode: 0, txHash: fakeTx() }, who.root.token);
  check("admin kích hoạt lại với reasonCode 0 → 200, status_reason = 'RC00' (số 0 không bị coi là vắng)", r.status === 200 && r.data?.data?.status === "active" && stored(id[0]) === "RC00", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[0])}`);
  r = await call("POST", `/admin/credentials/${enc(id[1])}/revoke`, { reasonCode: 8, txHash: fakeTx() }, who.root.token);
  check("admin thu hồi với reasonCode 8 → 200, status_reason = 'RC08'", r.status === 200 && r.data?.data?.status === "revoked" && stored(id[1]) === "RC08", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[1])}`);
  r = await call("POST", `/admin/credentials/${enc(id[2])}/suspend`, { reason: "ly do cu", txHash: fakeTx() }, who.root.token);
  check("đường cũ: admin tạm ngưng với reason chuỗi → 200, status_reason = 'ly do cu'", r.status === 200 && stored(id[2]) === "ly do cu", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[2])}`);
  r = await call("POST", "/admin/credentials/batch", { action: "revoke", vcIds: [id[3], id[4]], reasonCode: 2, txHash: fakeTx() }, who.root.token);
  check("lô admin thu hồi với reasonCode 2 → 200, hai dòng status_reason = 'RC02'", r.status === 200 && r.data?.data?.changed?.length === 2 && stored(id[3]) === "RC02" && stored(id[4]) === "RC02", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[3])},${stored(id[4])}`);
  r = await call("POST", `/admin/batches/${b.root}/revoke`, { reasonCode: 7, txHash: fakeTx() }, who.root.token);
  check("thu hồi cả gốc Merkle với reasonCode 7 → 200, dòng còn lại (id[5]) status_reason = 'RC07'", r.status === 200 && stored(id[5]) === "RC07", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[5])}`);
}

console.log("\n=== GET /approvals/{cid} (chứng thư phê duyệt đơn vị cấp, công khai) ===");
{
  const NOAPP = /^Không có chứng thư phê duyệt tại CID này$/;
  const pin = async (json, name) => (await call("POST", "/ipfs/pin", { json, name }, who.admin.token)).data?.data?.cid;
  const issuerAddr = newKey().address;
  const cred = {
    type: "VNUDelegationCredential", name: "Trường Đại học Công nghệ (kiểm thử hợp đồng)", code: "UET-01",
    issuer: who.admin.did, issuerAddress: who.admin.address, subject: issuerAddr,
    vcTypeMask: 25, expiresAt: 0, approvedAt: "2026-12-05T00:00:00.000Z",
  };
  const cid = await pin(cred, "approval");
  check("ghim được chứng thư phê duyệt", /^b[a-z2-7]{58}$/.test(cid ?? ""), `cid=${cid}`);
  const ok = await call("GET", `/approvals/${cid}`);
  check("GET /approvals/{cid} không token → 200, data trùng khít chứng thư đã ghim (có name, code)",
    ok.status === 200 && canonical(ok.data?.data) === canonical(cred) && ok.data.data.name === cred.name && ok.data.data.code === "UET-01",
    `HTTP ${ok.status} ${JSON.stringify(ok.data?.data ?? ok.data).slice(0, 100)}`);
  // Tuyến DID không phát lại chứng thư (handlers.go GetIPFS: 'Không có nội dung công khai tại CID này').
  expect("GET /ipfs/{cid} của chứng thư phê duyệt vẫn → 404", await call("GET", `/ipfs/${cid}`), 404, /^Không có nội dung công khai tại CID này$/);
  const didDoc = { "@context": ["https://www.w3.org/ns/did/v1"], id: who.admin.did };
  expect("GET /approvals/{cid} của DID Document → 404", await call("GET", `/approvals/${await pin(didDoc, "did")}`), 404, NOAPP);
  // JSON lạ không ghim được nữa (137.5 #6A) nên chèn thẳng CSDL để thử tuyến ĐỌC.
  const seed = (doc) => { const c = fakeCidNew(); putObject(c, doc); return c; };
  const other = { type: "VNUDelegationCredentialX", name: "khong phai chung thu", subject: issuerAddr };
  expect("GET /approvals/{cid} của JSON khác type → 404", await call("GET", `/approvals/${seed(other)}`), 404, NOAPP);
  const notype = { name: "thieu type", subject: issuerAddr };
  expect("GET /approvals/{cid} của JSON không có type → 404", await call("GET", `/approvals/${seed(notype)}`), 404, NOAPP);
  // type dạng mảng (VC 2.0): GetApproval nhận cả hai dạng (isDelegationCredential).
  const arr = { ...cred, type: ["VerifiableCredential", "VNUDelegationCredential"], name: "Dang mang " + randomUUID() };
  const arrCid = await pin(arr, "approval-arr");
  check("ghim được chứng thư uỷ quyền có type dạng mảng", /^b[a-z2-7]{58}$/.test(arrCid ?? ""), `cid=${arrCid}`);
  const arrGet = await call("GET", `/approvals/${arrCid}`);
  check("GET /approvals/{cid} của chứng thư type dạng mảng → 200, data trùng khít", arrGet.status === 200 && canonical(arrGet.data?.data) === canonical(arr), `HTTP ${arrGet.status} ${msgOf(arrGet)}`);
  expect("GET /approvals/{cid} của JSON có type là mảng KHÔNG chứa VNUDelegationCredential → 404", await call("GET", `/approvals/${seed({ type: ["VerifiableCredential", "VNUDegreeCredential"], name: "x" })}`), 404, NOAPP);
  const unpinned = "b" + "a2".repeat(29);
  check("CID thử đúng dạng CIDv1", /^b[a-z2-7]{58}$/.test(unpinned));
  expect("GET /approvals/{cid} CID đúng dạng nhưng chưa ghim → 404", await call("GET", `/approvals/${unpinned}`), 404, NOAPP);
  expect("GET /approvals/abc (sai dạng) → 400", await call("GET", "/approvals/abc"), 400, /^cid: CID không đúng định dạng IPFS$/);
}

console.log("\n=== POST /ipfs/pin (chỉ DID Document hoặc chứng thư uỷ quyền) và GET /inbox/marks ===");
{
  const PINMSG = /^Chỉ ghim DID Document hoặc chứng thư uỷ quyền$/;
  const u = await actor("holder", "Ghim va hop thu marks");
  const pin = (json, tok = u.token) => call("POST", "/ipfs/pin", { json, name: "t" }, tok);
  const didok = { "@context": ["https://www.w3.org/ns/did/v1"], id: u.did, n: randomUUID() };
  const r1 = await pin(didok);
  check("ghim DID Document hợp lệ → 201, CID đúng dạng CIDv1", r1.status === 201 && /^b[a-z2-7]{58}$/.test(r1.data?.data?.cid ?? ""), `HTTP ${r1.status} "${msgOf(r1)}"`);
  const deleg = { type: "VNUDelegationCredential", name: "x " + randomUUID(), subject: u.address };
  expect("ghim chứng thư uỷ quyền type chuỗi → 201", await pin(deleg), 201);
  const r3 = await pin({ ...deleg, type: ["VerifiableCredential", "VNUDelegationCredential"] });
  check("ghim chứng thư uỷ quyền type dạng mảng → 201", r3.status === 201 && /^b[a-z2-7]{58}$/.test(r3.data?.data?.cid ?? ""), `HTTP ${r3.status} "${msgOf(r3)}"`);
  expect("ghim JSON lạ {hello} → 400 đúng thông điệp", await pin({ hello: "world" }), 400, PINMSG);
  expect("ghim JSON rỗng {} → 400", await pin({}), 400, PINMSG);
  expect("ghim VC dạng rõ (credentialSubject, type VerifiableCredential) → 400",
    await pin({ "@context": ["https://www.w3.org/ns/credentials/v2"], id: "urn:uuid:" + randomUUID(), type: ["VerifiableCredential", "VNUDegreeCredential"], credentialSubject: { id: u.did, degree: "x" } }), 400, PINMSG);
  expect("ghim type mảng không chứa VNUDelegationCredential → 400", await pin({ type: ["VerifiableCredential"], name: "x" }), 400, PINMSG);
  expect("ghim type chuỗi VNUDelegationCredentialX → 400", await pin({ type: "VNUDelegationCredentialX" }), 400, PINMSG);
  expect("ghim id không bắt đầu 'did:' (có @context) → 400", await pin({ "@context": ["https://www.w3.org/ns/did/v1"], id: "urn:uuid:" + randomUUID() }), 400, PINMSG);
  expect("ghim id 'did:' nhưng thiếu @context → 400", await pin({ id: u.did }), 400, PINMSG);
  // Thứ tự kiểm: 413 (kích thước) đến TRƯỚC 400 (loại nội dung): JSON lạ quá lớn → 413.
  const big = await pin({ x: "a".repeat(300 * 1024) });
  check("thứ tự: JSON lạ quá lớn (300 KB) → 413 (kiểm kích thước trước loại)", big.status === 413 && /vượt giới hạn/.test(msgOf(big)), `HTTP ${big.status} "${msgOf(big).slice(0, 80)}"`);
  // và 400 'json' thiếu đến trước loại nội dung
  expect("ghim thiếu json → 400 (kiểm hình dạng trước loại nội dung, thông điệp không phải 'Chỉ ghim')", await call("POST", "/ipfs/pin", { name: "t" }, u.token), 400, /^(?!Chỉ ghim)/);
  expect("ghim không đăng nhập → 401", await call("POST", "/ipfs/pin", { json: didok, name: "t" }), 401);

  const mk = await call("GET", "/inbox/marks");
  check("GET /inbox/marks không đăng nhập → 200, data có đúng khoá marks (mảng)", mk.status === 200 && Object.keys(mk.data?.data ?? {}).join() === "marks" && Array.isArray(mk.data.data.marks), `HTTP ${mk.status} ${JSON.stringify(mk.data).slice(0, 100)}`);
  check("mỗi mục marks có đúng khoá { month: YYYY-MM, seq: số nguyên ≥ 0 }, tháng tăng dần",
    (mk.data?.data?.marks ?? []).every((m, i, a) => Object.keys(m).sort().join() === "month,seq" && /^\d{4}-\d{2}$/.test(m.month) && Number.isInteger(m.seq) && m.seq >= 0 && (i === 0 || m.month > a[i - 1].month)), JSON.stringify(mk.data?.data?.marks).slice(0, 120));
  expect("GET /inbox/marks?x=1 → 400 'Tham số không được nhận: x'", await call("GET", "/inbox/marks?x=1"), 400, /^Tham số không được nhận: x$/);
  expect("GET /inbox/marks?after=0 → 400 (không nhận cả tham số của scan)", await call("GET", "/inbox/marks?after=0"), 400, /^Tham số không được nhận: after$/);
}

console.log("\n=== POST /did/save (tài liệu DID đăng ký lần đầu; kiểm nội dung rẻ → đắt, chế độ offline) ===");
// Luồng: chủ tài khoản đăng ký DID lần đầu. Mỗi ca gác MỘT rào của validateNewDIDDoc (handlers/did_update.go); 400 phải đến TRƯỚC 409 và trước giao dịch.
{
  const u = await actor("holder", "Chu DID dang ky lan dau");
  const CIDS = "b" + "c3".repeat(29);
  const sv = (doc, o = {}) => call("POST", "/did/save", { did: u.did, documentCid: CIDS, documentHash: sha3(doc), docJson: doc, txHash: fakeTx(), ...o }, u.token);
  const good = didDoc(u.did, u.pub);
  expect("docJson.id khác did → 400", await sv({ ...good, id: "did:vnu:0x" + "9".repeat(64) }), 400, /^docJson\.id phải bằng did$/);
  const noCtx = { ...good }; delete noCtx["@context"];
  expect("thiếu @context → 400", await sv(noCtx), 400, /^docJson\.@context: bắt buộc, phải là mảng$/);
  expect("@context không bắt đầu bằng ns/did/v1 → 400", await sv({ ...good, "@context": ["https://w3id.org/security/multikey/v1", "https://www.w3.org/ns/did/v1"] }), 400, /^docJson\.@context: phần tử đầu phải là https:\/\/www\.w3\.org\/ns\/did\/v1$/);
  expect("Multikey nhưng @context thiếu multikey/v1 → 400", await sv({ ...good, "@context": ["https://www.w3.org/ns/did/v1"] }), 400, /^docJson\.@context: verificationMethod dùng Multikey thì phải có https:\/\/w3id\.org\/security\/multikey\/v1$/);
  expect("khoá cấp cao lạ (service) → 400", await sv({ ...good, service: [] }), 400, /^docJson: khoá "service" không được phép$/);
  expect("khoá verificationMethod[0] khác khoá tài khoản → 400", await sv(didDoc(u.did, newKey().pub)), 400, /^docJson\.verificationMethod\[0\]: khoá không khớp khoá công khai của tài khoản đang đăng nhập$/);
  // Thứ tự rẻ → đắt: băm trước cấu trúc (id sai + băm sai ⇒ báo băm).
  expect("băm sai + id sai → 400 báo BĂM trước (băm kiểm trước cấu trúc)", await sv({ ...good, id: "did:vnu:0x" + "9".repeat(64) }, { documentHash: "0x" + "00".repeat(32) }), 400, /^Hash tài liệu không khớp nội dung/);
  // B2: đăng ký lần đầu đúng MỘT khoá, id = did#key-1, authentication/assertionMethod = [did#key-1] (mỗi ca gác một rào).
  const KEY1 = `${u.did}#key-1`, vm0 = good.verificationMethod[0];
  expect("controller cấp cao khác did → 400", await sv({ ...good, controller: "did:vnu:0x" + "9".repeat(64) }), 400, /^docJson\.controller: không hợp lệ$/);
  expect("created không phải chuỗi → 400", await sv({ ...good, created: 20261206 }), 400, /^docJson\.created: không hợp lệ$/);
  expect("verificationMethod rỗng → 400", await sv({ ...good, verificationMethod: [] }), 400, /^docJson\.verificationMethod: bắt buộc, phải là mảng không rỗng$/);
  expect("B2: verificationMethod 2 phần tử → 400 'đúng một khoá'", await sv({ ...good, verificationMethod: [vm0, { ...vm0, id: `${u.did}#key-2` }] }), 400, /^docJson\.verificationMethod: đăng ký lần đầu chỉ gồm đúng một khoá$/);
  const AUTHMSG = (k) => new RegExp(`^docJson\\.${k}: phải đúng \\["${KEY1.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"\\]$`);
  expect("B2: authentication thêm phần tử → 400", await sv({ ...good, authentication: [KEY1, `${u.did}#key-2`] }), 400, AUTHMSG("authentication"));
  const noAuth = { ...good }; delete noAuth.authentication;
  expect("B2: thiếu authentication → 400", await sv(noAuth), 400, AUTHMSG("authentication"));
  expect("B2: assertionMethod trỏ khoá khác → 400", await sv({ ...good, assertionMethod: [`${u.did}#key-2`] }), 400, AUTHMSG("assertionMethod"));
  const IDMSG = new RegExp(`^docJson\\.verificationMethod: id phải là ${KEY1.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} và controller phải là did$`);
  expect("B2: VM.id khác did#key-1 → 400", await sv({ ...good, verificationMethod: [{ ...vm0, id: `${u.did}#key-2` }] }), 400, IDMSG);
  expect("B2: VM.controller khác did → 400", await sv({ ...good, verificationMethod: [{ ...vm0, controller: "did:vnu:0x" + "9".repeat(64) }] }), 400, IDMSG);
  expect("VM có khoá lạ (service) → 400", await sv({ ...good, verificationMethod: [{ ...vm0, service: "x" }] }), 400, /^docJson\.verificationMethod: khoá "service" không được phép$/);
  expect("VM type lạ → 400", await sv({ ...good, verificationMethod: [{ ...vm0, type: "JsonWebKey2020" }] }), 400, /^docJson\.verificationMethod: type phải là Ed25519VerificationKey2020 hoặc Multikey$/);
  expect("Multikey kèm publicKeyHex → 400", await sv({ ...good, verificationMethod: [{ ...vm0, publicKeyHex: hex(u.pub) }] }), 400, /^docJson\.verificationMethod: Multikey chỉ nhận publicKeyMultibase$/);
  expect("Ed25519VerificationKey2020 có CẢ publicKeyHex và publicKeyMultibase → 400 'không đọc được'", await sv({ ...good, verificationMethod: [{ ...vm0, type: "Ed25519VerificationKey2020", publicKeyHex: hex(u.pub) }] }), 400, /^docJson\.verificationMethod: khoá công khai không đọc được/);
  // B1: multibase dài bị chặn TRƯỚC khi giải base58 (O(n^2)). Thông điệp trùng với ca 'khoá hỏng' nên chỉ thời gian phân biệt:
  // trung vị 3 lượt với chuỗi 200.000 ký tự phải dưới 500 ms (giải thật mất nhiều giây).
  {
    const longDoc = { ...good, verificationMethod: [{ ...vm0, publicKeyMultibase: "z" + "2".repeat(200000) }] };
    const ts = [];
    let last;
    for (let i = 0; i < 3; i++) { const t0 = performance.now(); last = await sv(longDoc); ts.push(performance.now() - t0); }
    ts.sort((a, b) => a - b);
    check("B1: publicKeyMultibase 200.000 ký tự → 400 'không đọc được', trung vị 3 lượt < 500 ms (chặn độ dài trước base58)",
      last.status === 400 && /^docJson\.verificationMethod: khoá công khai không đọc được/.test(msgOf(last)) && ts[1] < 500, `HTTP ${last.status} trung vị ${ts[1].toFixed(0)} ms`);
  }
  const ok = await sv(good);
  check("tài liệu hợp lệ (Multikey) → 201, version 1", ok.status === 201 && ok.data?.data?.version === 1, `HTTP ${ok.status} "${msgOf(ok).slice(0, 80)}"`);
  // Thứ tự: nội dung sai báo 400 dù DID đã ghi (400 rẻ trước 409); nội dung đúng mới gặp 409.
  expect("DID đã ghi + tài liệu sai khoá → 400 (không phải 409)", await sv(didDoc(u.did, newKey().pub)), 400, /^docJson\.verificationMethod\[0\]: khoá không khớp/);
  expect("DID đã ghi + tài liệu đúng → 409", await sv(good), 409, /^DID này đã được ghi nhận$/);
}

console.log("\n=== POST /did/update (hồ sơ DID; kiểm rẻ → đắt, chế độ offline) ===");
// Luồng: chủ DID cập nhật tài liệu (thêm vnu:profile). Mỗi ca gác MỘT bước của handlers/did_update.go; ràng buộc giao dịch ở tx-binding.mjs.
{
  const u = await actor("holder", "Chu DID cap nhat ho so");
  const nodid = await actor("holder", "Chua co DID de cap nhat");
  const other = await actor("holder", "Nguoi khac DID cap nhat");
  const legacy = didDoc(u.did, u.pub, "hex");
  const pin = await call("POST", "/ipfs/pin", { json: legacy, name: "did" }, u.token);
  const sv = await call("POST", "/did/save", { did: u.did, documentCid: pin.data?.data?.cid, documentHash: sha3(legacy), docJson: legacy, txHash: fakeTx() }, u.token);
  check("tiền đề: đăng ký DID bản cũ (publicKeyHex) → 201, version 1", sv.status === 201 && sv.data?.data?.version === 1, `HTTP ${sv.status} "${msgOf(sv).slice(0, 80)}"`);
  const CID = "b" + "a2".repeat(29);
  const upd = (doc, o = {}, tok = u.token) => call("POST", "/did/update", { did: u.did, documentCid: CID, documentHash: sha3(doc), docJson: doc, txHash: fakeTx(), expectedVersion: 1, ...o }, tok);
  const prof = (o) => didDoc(u.did, u.pub, "multibase", { "@context": [...didDoc(u.did, u.pub)["@context"], { vnu: "https://vnu.edu.vn/ns/did#" }], "vnu:profile": profileOf(o) });
  const good = prof();
  expect("trường lạ trong thân (role) → 400 trường lạ", await upd(good, { role: "admin" }), 400, UNKNOWN_ROLE);
  expect("did sai dạng → 400 'did: DID không đúng định dạng'", await upd(good, { did: "abc" }), 400, /^did: DID không đúng định dạng$/);
  expect("thiếu expectedVersion → 400", await upd(good, { expectedVersion: undefined }), 400, /^expectedVersion: số nguyên từ 1$/);
  expect("expectedVersion 0 → 400", await upd(good, { expectedVersion: 0 }), 400, /^expectedVersion: số nguyên từ 1$/);
  expect("DID của người khác → 400 'DID không khớp' (trước cả kiểm băm)", await upd(good, { did: other.did, documentHash: "0x" + "00".repeat(32) }), 400, /^DID không khớp với tài khoản đang đăng nhập$/);
  expect("băm không khớp nội dung → 400 'Hash tài liệu không khớp'", await upd(good, { documentHash: "0x" + "00".repeat(32) }), 400, /^Hash tài liệu không khớp nội dung/);
  const badId = { ...good, id: other.did };
  expect("docJson.id khác did → 400", await upd(badId), 400, /^docJson\.id phải bằng did$/);
  const noCtx = { ...good }; delete noCtx["@context"];
  expect("thiếu @context → 400", await upd(noCtx), 400, /^docJson\.@context: bắt buộc, phải là mảng$/);
  expect("chưa có DID (chưa /did/save) → 404", await call("POST", "/did/update", { did: nodid.did, documentCid: CID, documentHash: sha3(didDoc(nodid.did, nodid.pub)), docJson: didDoc(nodid.did, nodid.pub), txHash: fakeTx(), expectedVersion: 1 }, nodid.token), 404, /^Chưa có DID để cập nhật$/);
  expect("đổi khoá (khoá khác, cùng id) → 400 'không được đổi khoá'", await upd(didDoc(u.did, newKey().pub, "multibase", { "vnu:profile": profileOf() })), 400, /^docJson\.verificationMethod: không được đổi khoá/);
  expect("vnu:profile.role = root → 400", await upd(prof({ role: "root" })), 400, /^docJson\.vnu:profile\.role: phải là admin hoặc issuer$/);
  expect("vnu:profile có khoá lạ → 400", await upd(prof({ secret: 1 })), 400, /^docJson\.vnu:profile: khoá "secret" không được phép$|^docJson\.vnu:profile\.[a-z]+: khoá "secret"/);
  const noMk = { ...good, "@context": ["https://www.w3.org/ns/did/v1", { vnu: "https://vnu.edu.vn/ns/did#" }] };
  expect("verificationMethod Multikey nhưng @context thiếu multikey/v1 → 400", await upd(noMk), 400, /^docJson\.@context: verificationMethod dùng Multikey thì phải có https:\/\/w3id\.org\/security\/multikey\/v1$/);
  const { publicKeyMultibase: _drop, ...vmNoMb } = good.verificationMethod[0];
  const mkHex = { ...good, verificationMethod: [{ ...vmNoMb, publicKeyHex: "0x" + Buffer.from(u.pub).toString("hex") }] };
  expect("Multikey chỉ có publicKeyHex (không multibase) → 400 'không được đổi khoá hay nội dung'", await upd(mkHex), 400, /^docJson\.verificationMethod: không được đổi khoá/);
  // Thứ tự: băm trước cấu trúc; cấu trúc/hồ sơ (400) trước phiên bản (409).
  expect("băm sai + id sai → 400 báo BĂM trước", await upd(badId, { documentHash: "0x" + "00".repeat(32) }), 400, /^Hash tài liệu không khớp nội dung/);
  expect("hồ sơ sai + expectedVersion lệch → 400 (hồ sơ) trước 409 (phiên bản)", await upd(prof({ role: "root" }), { expectedVersion: 2 }), 400, /^docJson\.vnu:profile\.role: phải là admin hoặc issuer$/);
  // authentication / assertionMethod / VM: không được đổi so với bản trước (thông điệp riêng từng mảng).
  const KEY1 = `${u.did}#key-1`;
  expect("authentication đổi → 400 'không được đổi'", await upd({ ...good, authentication: [KEY1, `${u.did}#key-2`] }), 400, /^docJson\.authentication: không được đổi so với bản trước$/);
  expect("assertionMethod đổi → 400 'không được đổi'", await upd({ ...good, assertionMethod: [] }), 400, /^docJson\.assertionMethod: không được đổi so với bản trước$/);
  const vm0 = good.verificationMethod[0];
  expect("VM đổi id → 400 'không được đổi khoá hay nội dung'", await upd({ ...good, verificationMethod: [{ ...vm0, id: `${u.did}#key-2` }] }), 400, /^docJson\.verificationMethod: không được đổi khoá hay nội dung so với bản trước$/);
  expect("VM đổi type lạ → 400 'không được đổi khoá hay nội dung'", await upd({ ...good, verificationMethod: [{ ...vm0, type: "JsonWebKey2020" }] }), 400, /^docJson\.verificationMethod: không được đổi khoá hay nội dung so với bản trước$/);
  expect("VM thêm khoá lạ → 400 'không được đổi khoá hay nội dung'", await upd({ ...good, verificationMethod: [{ ...vm0, service: "x" }] }), 400, /^docJson\.verificationMethod: không được đổi khoá hay nội dung so với bản trước$/);
  expect("khoá cấp cao lạ (service) → 400", await upd({ ...good, service: [] }), 400, /^docJson: khoá "service" không được phép$/);
  expect("controller cấp cao khác did → 400", await upd({ ...good, controller: other.did }), 400, /^docJson\.controller: không hợp lệ$/);
  expect("created không phải chuỗi → 400", await upd({ ...good, created: 1 }), 400, /^docJson\.created: không hợp lệ$/);
  expect("updated không phải chuỗi → 400", await upd({ ...good, updated: 1 }), 400, /^docJson\.updated: không hợp lệ$/);
  expect("vnu:profile không phải đối tượng → 400", await upd({ ...good, "vnu:profile": "x" }), 400, /^docJson\.vnu:profile: phải là đối tượng$/);
  expect("tài liệu > 256 KiB → 400", await upd({ ...good, created: "x".repeat(300 * 1024) }), 400, /^docJson: vượt quá 256 KiB$/);
  // Từng luật của vnu:profile (validateDIDProfile).
  for (const [label, o, re] of [
    ["name rỗng", { name: "" }, /^docJson\.vnu:profile\.name: chuỗi 1\.\.120 ký tự$/],
    ["name 121 ký tự", { name: "x".repeat(121) }, /^docJson\.vnu:profile\.name: chuỗi 1\.\.120 ký tự$/],
    ["code 41 ký tự", { code: "x".repeat(41) }, /^docJson\.vnu:profile\.code: chuỗi tối đa 40 ký tự$/],
    ["grantedBy chữ hoa", { grantedBy: "0x" + "AB".repeat(32) }, /^docJson\.vnu:profile\.grantedBy: phải là 0x \+ 64 hex chữ thường$/],
    ["grantedByRole lạ", { grantedByRole: "holder" }, /^docJson\.vnu:profile\.grantedByRole: phải là root, admin hoặc issuer$/],
    ["grantedAt âm", { grantedAt: -1 }, /^docJson\.vnu:profile\.grantedAt: số nguyên không âm$/],
    ["roleVersion 0", { roleVersion: 0 }, /^docJson\.vnu:profile\.roleVersion: số nguyên từ 1$/],
    ["approvalCid sai dạng", { approvalCid: "abc" }, /^docJson\.vnu:profile\.approvalCid: CID không đúng định dạng IPFS$/],
  ]) expect(`vnu:profile ${label} → 400`, await upd(prof(o)), 400, re);
  expect("expectedVersion lệch chỉ mục (2 khi hiện tại 1) → 409 (offline)", await upd(good, { expectedVersion: 2 }), 409, /^Phiên bản DID hiện tại là 1, không khớp expectedVersion$/);
  const ok = await upd(good);
  check("nâng cấp Ed25519VerificationKey2020+publicKeyHex → Multikey+multibase CÙNG khoá, thêm hồ sơ → 200, version 2, tài liệu mới",
    ok.status === 200 && ok.data?.data?.version === 2 && ok.data.data.document_cid === CID && ok.data.data.doc_json?.verificationMethod?.[0]?.publicKeyMultibase === multibaseOf(u.pub) && ok.data.data.doc_json.verificationMethod[0].type === "Multikey", `HTTP ${ok.status} "${msgOf(ok).slice(0, 90)}" v=${ok.data?.data?.version}`);
  expect("cập nhật lại với expectedVersion cũ (1) → 409 'hiện tại là 2'", await upd(good), 409, /^Phiên bản DID hiện tại là 2, không khớp expectedVersion$/);
  // B3 (phải ở CUỐI khối: đổi trạng thái DID): chủ DID tự khoá -> cập nhật bị từ chối như đường trực tuyến, và kiểm trạng thái
  // đến TRƯỚC kiểm phiên bản (expectedVersion 5 lệch cũng báo trạng thái, không phải 409).
  const lock = await call("POST", "/did/self-status", { status: "suspended", txHash: fakeTx() }, u.token);
  check("tiền đề: chủ DID tự khoá (offline) → 200", lock.status === 200 && lock.data?.data?.status === "suspended", `HTTP ${lock.status} "${msgOf(lock).slice(0, 80)}"`);
  expect("B3: DID đang suspended → 400 'trạng thái \"suspended\"' (trước kiểm phiên bản)", await upd(good, { expectedVersion: 5 }), 400, /^DID trên chuỗi đang ở trạng thái "suspended"$/);
}


// ===================================================================================================================
// Vòng 143 (đặc tả .run/143/SPEC.md B1, B2, B3, B5). Backend offline: trạng thái theo CSDL + hạn; chuỗi không tham gia.
// Gieo trạng thái bằng SQL vào CSDL KIỂM THỬ (sqlTest từ chối vnu_trust). Số kỳ vọng suy ra từ cách GIEO, không đọc từ mã.
// ===================================================================================================================
console.log("\n=== R143. B1 số liệu hết hạn: /issuer/stats, /admin/analytics, lọc ?status, topIssuers ===");
const r143ids = (r) => (Array.isArray(r.data?.data) ? r.data.data.map((x) => x.vc_id).sort() : null);
const r143all = async (path, tok) => { // đọc hết các trang (limit=100) của một tuyến trả mảng
  const out = [];
  for (let off = 0; off < 5000; off += 100) {
    const r = await call("GET", `${path}${path.includes("?") ? "&" : "?"}limit=100&offset=${off}`, null, tok);
    if (r.status !== 200 || !Array.isArray(r.data?.data)) return null;
    out.push(...r.data.data);
    if (r.data.data.length < 100) break;
  }
  return out;
};
const r143set = (a) => JSON.stringify([...a].sort());
{
  const holder = await actor("holder", "Nguoi hoc R143");
  const I1 = await actor("issuer", "Don vi R143 thong ke");
  const an0 = await call("GET", "/admin/analytics", null, who.admin.token);
  const maxTop = Math.max(0, ...(an0.data?.data?.topIssuers ?? []).map((x) => x.count));
  const fillers = Math.max(0, maxTop + 1 - 6); // đủ để I1 nằm trong top 5 (thứ tự count giảm dần)
  const A = await issueBatch(call, API, I1, holder, 6);
  check("R143 B1 tiền đề: cấp lô 6 văn bằng → 201", A.r.status === 201, `HTTP ${A.r.status} "${msgOf(A.r).slice(0, 80)}"`);
  let F = null;
  if (fillers > 0) {
    F = await issueBatch(call, API, I1, holder, fillers);
    check(`R143 B1 tiền đề: cấp thêm ${fillers} văn bằng (để đơn vị vào top 5; đơn vị đứng đầu hiện có ${maxTop})`, F.r.status === 201 && fillers <= 256, `HTTP ${F.r.status} "${msgOf(F.r).slice(0, 80)}"`);
  }
  const [v0, v1, v2, v3, v4, v5] = A.b.vcIds;
  const an1 = await call("GET", "/admin/analytics", null, who.admin.token); // sau khi cấp, trước khi gieo trạng thái
  // v0 giữ active; v1 suspended; v2 revoked; v3 active nhưng hết hạn; v4 revoked + hết hạn; v5 suspended + hết hạn.
  // Luật (khớp effectiveStatuses): HẾT HẠN thắng mọi trạng thái khác ⇒ v3, v4, v5 đều là expired.
  sqlTest(`UPDATE credentials SET status='suspended' WHERE vc_id IN ('${v1}','${v5}');
           UPDATE credentials SET status='revoked' WHERE vc_id IN ('${v2}','${v4}');
           UPDATE credentials SET expires_at = now() - interval '1 hour' WHERE vc_id IN ('${v3}','${v4}','${v5}')`);
  const nF = fillers;
  const st = await call("GET", "/issuer/stats", null, I1.token);
  const sd = st.data?.data ?? {};
  check("R143 B1 /issuer/stats: expired = 3 (v3, v4, v5; hết hạn thắng thu hồi/tạm ngưng)", st.status === 200 && sd.expired === 3, `expired=${sd.expired}`);
  check(`R143 B1 /issuer/stats: active = ${1 + nF} (v0 + ${nF} cấp thêm; KHÔNG tính văn bằng hết hạn), suspended = 1, revoked = 1, total = ${6 + nF}`,
    sd.active === 1 + nF && sd.suspended === 1 && sd.revoked === 1 && sd.total === 6 + nF, JSON.stringify({ a: sd.active, s: sd.suspended, r: sd.revoked, e: sd.expired, t: sd.total }));
  const an2 = await call("GET", "/admin/analytics", null, who.admin.token);
  const c1 = an1.data?.data?.credentials ?? {}, c2 = an2.data?.data?.credentials ?? {};
  check("R143 B1 /admin/analytics: so với trước khi gieo, expired +3, active −5, suspended +1, revoked +1, total không đổi",
    an2.status === 200 && c2.expired - c1.expired === 3 && c2.active - c1.active === -5 && c2.suspended - c1.suspended === 1 && c2.revoked - c1.revoked === 1 && c2.total === c1.total,
    `Δexpired=${c2.expired - c1.expired} Δactive=${c2.active - c1.active} Δsuspended=${c2.suspended - c1.suspended} Δrevoked=${c2.revoked - c1.revoked} Δtotal=${c2.total - c1.total}`);
  // Lọc ?status (trên tuyến issuer): expired trả đúng 3; active/suspended/revoked LOẠI văn bằng hết hạn.
  const only = async (s) => (await r143all(`/issuer/credentials?status=${s}`, I1.token))?.map((x) => x.vc_id).sort();
  const gotExp = await only("expired");
  check("R143 B1 ?status=expired trả đúng {v3, v4, v5}", r143set(gotExp ?? []) === r143set([v3, v4, v5]), `trả ${gotExp?.length} mục`);
  const gotSus = await only("suspended");
  check("R143 B1 ?status=suspended trả đúng {v1} (v5 đã hết hạn nên không tính)", r143set(gotSus ?? []) === r143set([v1]), `trả ${JSON.stringify(gotSus?.map((x) => x.slice(-6)))}`);
  const gotRev = await only("revoked");
  check("R143 B1 ?status=revoked trả đúng {v2} (v4 đã hết hạn nên không tính)", r143set(gotRev ?? []) === r143set([v2]), `trả ${JSON.stringify(gotRev?.map((x) => x.slice(-6)))}`);
  const gotAct = await only("active");
  const wantAct = [v0, ...(F?.b.vcIds ?? [])];
  check(`R143 B1 ?status=active trả đúng ${wantAct.length} mục (v0 + cấp thêm), KHÔNG có v3 hết hạn`, r143set(gotAct ?? []) === r143set(wantAct) && !(gotAct ?? []).includes(v3), `trả ${gotAct?.length} mục, có v3: ${(gotAct ?? []).includes(v3)}`);
  // Mục topIssuers: revoked/suspended đếm theo cùng luật; v2 là revoked duy nhất còn hiệu lực, v1 là suspended duy nhất.
  const mine = (an2.data?.data?.topIssuers ?? []).find((x) => x.did === I1.did);
  check(`R143 B1 topIssuers: đơn vị có mặt với count = ${6 + nF}, revoked = 1, suspended = 1`, !!mine && mine.count === 6 + nF && mine.revoked === 1 && mine.suspended === 1, JSON.stringify(mine ?? "không có trong top 5"));
  check("R143 B1 topIssuers: giữ nguyên did, label, count và tối đa 5 mục", (an2.data?.data?.topIssuers ?? []).length <= 5 && !!mine && mine.label === "Don vi R143 thong ke", JSON.stringify(mine));

  console.log("\n=== R143. B5 /issuer/stats: unclaimed, roleExpiresAt (offline) ===");
  // v0 đã được người học xác nhận nhận (ack) ⇒ không tính; v1 (tạm ngưng, chưa ack) tính; v2, v3, v4, v5 (thu hồi / hết hạn) không tính;
  // các văn bằng cấp thêm đều active, chưa ack ⇒ tính. Kỳ vọng = 1 + số cấp thêm.
  const ack = await call("POST", `/inbox/${A.b.seals[0].inboxTag}/ack`, { ackSecret: A.b.seals[0].ackSecret, keep: false });
  check("R143 B5 tiền đề: ack văn bằng v0 → 200", ack.status === 200, `HTTP ${ack.status} "${msgOf(ack).slice(0, 80)}"`);
  const st2 = await call("GET", "/issuer/stats", null, I1.token);
  check(`R143 B5 unclaimed = ${1 + nF} (tạm ngưng chưa nhận + ${nF} đang hiệu lực chưa nhận; bỏ v0 đã nhận, thu hồi, hết hạn)`, st2.data?.data?.unclaimed === 1 + nF, `unclaimed=${JSON.stringify(st2.data?.data?.unclaimed)}`);
  check("R143 B5 offline: roleExpiresAt có mặt và là null (không đọc chuỗi, không làm hỏng 200)", st2.status === 200 && st2.data?.data && "roleExpiresAt" in st2.data.data && st2.data.data.roleExpiresAt === null, `roleExpiresAt=${JSON.stringify(st2.data?.data?.roleExpiresAt)}`);
  const holderStat = await call("GET", "/issuer/stats", null, holder.token);
  check("R143 B5 holder gọi /issuer/stats vẫn 403", holderStat.status === 403, `HTTP ${holderStat.status}`);
}

console.log("\n=== R143. B2 xem theo lô: /issuer/batches, /admin/issuers/{addr}/batches, ?merkleRoot= ===");
{
  const holder = await actor("holder", "Nguoi hoc R143 lo");
  const I2 = await actor("issuer", "Don vi R143 theo lo");
  const I3 = await actor("issuer", "Don vi R143 khac");
  const now = Date.now();
  const at = (msAgo) => (body) => body.items.forEach((it, i) => { it.issuedAt = new Date(now - msAgo + i * 1000).toISOString(); });
  const txA = fakeTx(), txB = fakeTx(), txC = fakeTx();
  const A = await issueBatch(call, API, I2, holder, 4, { txHash: txA, mut: at(3 * 3600e3) }); // cũ nhất
  const B = await issueBatch(call, API, I2, holder, 2, { txHash: txB, mut: at(2 * 3600e3) });
  const C = await issueBatch(call, API, I2, holder, 1, { txHash: txC, mut: at(1 * 3600e3) }); // mới nhất
  const X = await issueBatch(call, API, I3, holder, 1, { mut: at(1800e3) }); // của đơn vị khác
  check("R143 B2 tiền đề: cấp ba lô (4+2+1) cho I2 và một lô cho I3 → 201", [A, B, C, X].every((o) => o.r.status === 201), [A, B, C, X].map((o) => o.r.status).join("/"));
  const [a0, a1, a2, a3] = A.b.vcIds, [b0] = B.b.vcIds;
  // Lô A: a0 active, a1 suspended, a2 hết hạn (cả thu hồi), a3 revoked. Lô B: b0 revoked, b1 active. Lô C: active.
  sqlTest(`UPDATE credentials SET status='suspended' WHERE vc_id = '${a1}';
           UPDATE credentials SET status='revoked' WHERE vc_id IN ('${a2}','${a3}','${b0}');
           UPDATE credentials SET expires_at = now() - interval '1 hour' WHERE vc_id = '${a2}'`);
  const lab = (await call("GET", "/issuer/stats", null, I2.token)).data?.data?.byType?.find((x) => x.vcType === 1)?.label; // nguồn độc lập trong cùng API
  const L = await call("GET", "/issuer/batches", null, I2.token);
  const items = L.data?.data?.items ?? [];
  check("R143 B2 /issuer/batches → 200, { items, total } với total = 3", L.status === 200 && Array.isArray(L.data?.data?.items) && L.data.data.total === 3 && items.length === 3, `HTTP ${L.status} total=${L.data?.data?.total} n=${items.length}`);
  check("R143 B2 sắp xếp theo thời điểm cấp mới nhất trước: [C, B, A]", JSON.stringify(items.map((x) => x.merkleRoot)) === JSON.stringify([C.b.root, B.b.root, A.b.root]), items.map((x) => x.merkleRoot?.slice(0, 10)).join(","));
  const cof = (x) => x?.counts ?? {};
  const cnt = (o, active, suspended, expired, revoked, unknown) => JSON.stringify([o.active, o.suspended, o.expired, o.revoked, o.unknown]) === JSON.stringify([active, suspended, expired, revoked, unknown]);
  check("R143 B2 counts lô A (4 VC): active 1, suspended 1, expired 1 (hết hạn thắng thu hồi), revoked 1, unknown 0", cnt(cof(items[2]), 1, 1, 1, 1, 0), JSON.stringify(cof(items[2])));
  check("R143 B2 counts lô B (2 VC): active 1, suspended 0, expired 0, revoked 1, unknown 0", cnt(cof(items[1]), 1, 0, 0, 1, 0), JSON.stringify(cof(items[1])));
  check("R143 B2 counts lô C (1 VC): active 1, còn lại 0", cnt(cof(items[0]), 1, 0, 0, 0, 0), JSON.stringify(cof(items[0])));
  check("R143 B2 counts chỉ có đúng 5 khoá active, suspended, expired, revoked, unknown", JSON.stringify(Object.keys(cof(items[2])).sort()) === JSON.stringify(["active", "expired", "revoked", "suspended", "unknown"]), JSON.stringify(Object.keys(cof(items[2]))));
  const sample = (ids) => [...ids].sort()[0];
  check("R143 B2 mục lô A: count 4, vcType 1, label theo loại (khớp byType), anchorTxHash = giao dịch cấp, sampleVcId = mã nhỏ nhất",
    items[2]?.count === 4 && items[2].vcType === 1 && items[2].label === lab && !!lab && items[2].anchorTxHash === txA && items[2].sampleVcId === sample(A.b.vcIds),
    JSON.stringify({ ...items[2], counts: undefined }));
  const minIssued = new Date(now - 3 * 3600e3).toISOString();
  check("R143 B2 issuedAt của lô A = min(issued_at) = thời điểm item đầu (ISO, so theo mili giây)", Math.abs(Date.parse(items[2]?.issuedAt) - Date.parse(minIssued)) < 1, `${items[2]?.issuedAt} vs ${minIssued}`);
  check("R143 B2 mục lô B/C: count 2/1, anchorTxHash đúng, sampleVcId đúng", items[1]?.count === 2 && items[1].anchorTxHash === txB && items[1].sampleVcId === sample(B.b.vcIds) && items[0]?.count === 1 && items[0].anchorTxHash === txC && items[0].sampleVcId === sample(C.b.vcIds), JSON.stringify([items[1]?.count, items[1]?.anchorTxHash === txB, items[0]?.count]));
  // Phân trang
  const P0 = await call("GET", "/issuer/batches?limit=2&offset=0", null, I2.token), P1 = await call("GET", "/issuer/batches?limit=2&offset=2", null, I2.token);
  check("R143 B2 limit=2: trang 1 = [C, B], trang 2 = [A], total luôn 3", JSON.stringify(P0.data?.data?.items?.map((x) => x.merkleRoot)) === JSON.stringify([C.b.root, B.b.root]) && JSON.stringify(P1.data?.data?.items?.map((x) => x.merkleRoot)) === JSON.stringify([A.b.root]) && P0.data.data.total === 3 && P1.data.data.total === 3,
    `${P0.data?.data?.items?.length}/${P1.data?.data?.items?.length} total ${P0.data?.data?.total}/${P1.data?.data?.total}`);
  expect("R143 B2 limit=21 (trần 20) → 400 nhắc limit", await call("GET", "/issuer/batches?limit=21", null, I2.token), 400, /limit/);
  expect("R143 B2 limit=20 → 200", await call("GET", "/issuer/batches?limit=20", null, I2.token), 200);
  expect("R143 B2 limit=0 → 400 nhắc limit", await call("GET", "/issuer/batches?limit=0", null, I2.token), 400, /limit/);
  expect("R143 B2 offset=-1 → 400 nhắc offset", await call("GET", "/issuer/batches?offset=-1", null, I2.token), 400, /offset/);
  expect("R143 B2 khoá truy vấn lạ → 400 'Tham số không được nhận: thua'", await call("GET", "/issuer/batches?thua=1", null, I2.token), 400, /Tham số không được nhận: thua/);
  expect("R143 B2 holder gọi /issuer/batches → 403", await call("GET", "/issuer/batches", null, holder.token), 403);
  // Chỉ thấy lô của mình
  const L3 = await call("GET", "/issuer/batches", null, I3.token);
  check("R143 B2 issuer khác chỉ thấy lô của mình: I3 total 1, đúng gốc của I3, không lẫn gốc I2", L3.status === 200 && L3.data?.data?.total === 1 && L3.data.data.items?.[0]?.merkleRoot === X.b.root && L3.data.data.items[0].counts?.active === 1, JSON.stringify(L3.data?.data?.items?.map((x) => x.merkleRoot?.slice(0, 10))));
  const newcomer = await actor("issuer", "Don vi R143 chua cap");
  const L0 = await call("GET", "/issuer/batches", null, newcomer.token);
  check("R143 B2 đơn vị chưa cấp gì → 200, items là mảng rỗng (không phải null), total 0", L0.status === 200 && Array.isArray(L0.data?.data?.items) && L0.data.data.items.length === 0 && L0.data.data.total === 0, JSON.stringify(L0.data?.data));
  // Tuyến quản trị
  const AD = await call("GET", `/admin/issuers/${I2.address}/batches`, null, who.admin.token);
  check("R143 B2 /admin/issuers/{addr}/batches: admin xem được, nội dung giống tuyến issuer", AD.status === 200 && JSON.stringify(AD.data?.data) === JSON.stringify(L.data?.data), `HTTP ${AD.status} "${msgOf(AD).slice(0, 80)}"`);
  const ADp = await call("GET", `/admin/issuers/${I2.address}/batches?limit=1&offset=1`, null, who.admin.token);
  check("R143 B2 tuyến admin phân trang: limit=1&offset=1 → 1 mục = lô B, total 3", ADp.status === 200 && ADp.data?.data?.items?.length === 1 && ADp.data.data.items[0].merkleRoot === B.b.root && ADp.data.data.total === 3, JSON.stringify(ADp.data?.data?.items?.map((x) => x.merkleRoot?.slice(0, 10))));
  expect("R143 B2 tuyến admin limit=21 → 400 nhắc limit", await call("GET", `/admin/issuers/${I2.address}/batches?limit=21`, null, who.admin.token), 400, /limit/);
  expect("R143 B2 tuyến admin khoá lạ → 400", await call("GET", `/admin/issuers/${I2.address}/batches?thua=1`, null, who.admin.token), 400, /Tham số không được nhận: thua/);
  expect("R143 B2 tuyến admin địa chỉ sai → 400 'địa chỉ ví không hợp lệ'", await call("GET", "/admin/issuers/khong-phai-dia-chi/batches", null, who.admin.token), 400, /địa chỉ ví không hợp lệ/);
  expect("R143 B2 tuyến admin địa chỉ ngắn 0x12 + hex lẻ → 400", await call("GET", "/admin/issuers/0xzz/batches", null, who.admin.token), 400, /địa chỉ ví không hợp lệ/);
  expect("R143 B2 issuer gọi tuyến admin → 403", await call("GET", `/admin/issuers/${I2.address}/batches`, null, I2.token), 403);
  expect("R143 B2 holder gọi tuyến admin → 403", await call("GET", `/admin/issuers/${I2.address}/batches`, null, holder.token), 403);
  const ADe = await call("GET", `/admin/issuers/${newcomer.address}/batches`, null, who.admin.token);
  check("R143 B2 tuyến admin: địa chỉ chưa cấp gì → 200, items [] total 0", ADe.status === 200 && Array.isArray(ADe.data?.data?.items) && ADe.data.data.items.length === 0 && ADe.data.data.total === 0, JSON.stringify(ADe.data?.data));

  // /issuer/credentials?merkleRoot=
  const MR = (root, extra = "") => call("GET", `/issuer/credentials?merkleRoot=${root}${extra}`, null, I2.token);
  const mrB = await MR(B.b.root);
  check("R143 B2 /issuer/credentials?merkleRoot=<lô B> → đúng 2 văn bằng của lô B", mrB.status === 200 && r143set(r143ids(mrB) ?? []) === r143set(B.b.vcIds), `HTTP ${mrB.status} n=${r143ids(mrB)?.length}`);
  const mrA = await MR(A.b.root, "&status=suspended");
  check("R143 B2 ?merkleRoot=<lô A>&status=suspended → đúng {a1}", mrA.status === 200 && r143set(r143ids(mrA) ?? []) === r143set([a1]), `n=${r143ids(mrA)?.length}`);
  const mrAe = await MR(A.b.root, "&status=expired");
  check("R143 B2 ?merkleRoot=<lô A>&status=expired → đúng {a2}", mrAe.status === 200 && r143set(r143ids(mrAe) ?? []) === r143set([a2]), `n=${r143ids(mrAe)?.length}`);
  const mrAp = await MR(A.b.root, "&limit=3&offset=3");
  check("R143 B2 ?merkleRoot=<lô A>&limit=3&offset=3 → 1 mục (lọc kết hợp phân trang)", mrAp.status === 200 && r143ids(mrAp)?.length === 1, `n=${r143ids(mrAp)?.length}`);
  const mrX = await MR(X.b.root);
  check("R143 B2 ?merkleRoot=<gốc của đơn vị khác> → [] (chỉ trong VC của chính issuer)", mrX.status === 200 && Array.isArray(mrX.data?.data) && mrX.data.data.length === 0, `n=${mrX.data?.data?.length}`);
  for (const bad of ["xyz", "0x1234", `0x${"AB".repeat(32)}`, "ab".repeat(32)])
    expect(`R143 B2 ?merkleRoot=${bad.slice(0, 10)}… sai hình dạng → 400 'merkleRoot: phải là 0x + 64 ký tự hex chữ thường'`, await MR(bad), 400, /^merkleRoot: phải là 0x \+ 64 ký tự hex chữ thường$/);

  console.log("\n=== R143. B3 kích hoạt lại theo lô (offline) ===");
  const admB = (body) => call("POST", "/admin/credentials/batch", body, who.admin.token);
  const body = (action, ids) => ({ action, vcIds: ids, reason: "R143 mo lai", txHash: fakeTx() });
  expect("R143 B3 admin action lạ → 400 thông điệp MỚI", await admB(body("xoa", [a0])), 400, /^action: phải là suspend, revoke hoặc reinstate$/);
  expect("R143 B3 issuer cha /issuer/review/batch action=reinstate → 400 thông điệp CŨ", await call("POST", "/issuer/review/batch", body("reinstate", [a0]), I2.token), 400, /^action: phải là suspend hoặc revoke$/);
  // a0 active ⇒ bỏ qua; a1 suspended ⇒ đổi; a3 revoked ⇒ bỏ qua (hợp đồng: reinstate chỉ áp lên văn bằng đang tạm ngưng, chưa thu hồi).
  const rb = await admB(body("reinstate", [a0, a1, a3]));
  const d = rb.data?.data ?? {};
  check("R143 B3 reinstate [a0 active, a1 suspended, a3 revoked] → 200: changed [a1], skipped [a0, a3], stale []",
    rb.status === 200 && r143set(d.changed ?? []) === r143set([a1]) && r143set(d.skipped ?? []) === r143set([a0, a3]) && (d.stale ?? []).length === 0, `HTTP ${rb.status} "${msgOf(rb).slice(0, 80)}" ${JSON.stringify(d)}`);
  const g1 = await call("GET", `/admin/credentials/${encodeURIComponent(a1)}`, null, who.admin.token);
  check("R143 B3 sau reinstate: a1 có trạng thái active trong chỉ mục; a3 vẫn revoked", g1.data?.data?.status === "active" && (await call("GET", `/admin/credentials/${encodeURIComponent(a3)}`, null, who.admin.token)).data?.data?.status === "revoked", `a1=${g1.data?.data?.status}`);
  const rb2 = await admB(body("reinstate", [a0, a1]));
  check("R143 B3 reinstate lần hai (không còn văn bằng tạm ngưng) → 200, changed rỗng, skipped cả hai", rb2.status === 200 && (rb2.data?.data?.changed ?? ["x"]).length === 0 && r143set(rb2.data?.data?.skipped ?? []) === r143set([a0, a1]), `HTTP ${rb2.status} ${JSON.stringify(rb2.data?.data)}`);
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` + (failed.length ? `  — ${failed.length} FAIL` : "  — hợp đồng API của backend Go đúng"));
process.exit(failed.length ? 1 : 0);
