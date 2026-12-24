// PROFILE: offline
// HỢP ĐỒNG API của backend Go: mã trạng thái + thông điệp TUYỆT ĐỐI cho những luật mà trước 05/12/2026 chỉ
// scripts/parity.mjs (đối chiếu TS ↔ Go) canh giữ. Backend TS đã gỡ, nên các luật đó phải được kiểm thẳng giá trị:
//   - đăng ký: DID đúng dạng did:vnu:<địa chỉ>, không nhận trường role, đăng ký trùng → 409 (S1);
//   - nhãn đếm KÝ TỰ (2–120) chứ không đếm byte, email phải đúng định dạng (H2);
//   - quyền tuyến: mọi vai trò dùng được /holder/*, /verify/history; tuyến admin vẫn chặn holder, issuer (S3);
//   - bản trình bày phải có 1–20 văn bằng (59.2), ở cả /verify/share/{token} và /record;
//   - đối soát khi offline → 409 (GD5 E2).
// Mỗi luật có một đột biến trong tests/mutation/core.py (kind go; mục gốc ở tests/mutation/engine/backend.py) phải làm bộ này ĐỎ.
//
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4011/api node api/contract.mjs   (backend offline)
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { seedRole, sqlTest } from "../lib/seed.mjs";
import { fakeShareBlob } from "../lib/envelope.mjs";
import { issueBatch, buildBatch, nextIndex, anchorBody, itemsBody, nextRange, plainVp, fakeTx, rnd, canonical, sha3 } from "../lib/batch-builder.mjs";
import { didDoc, profileOf, multibaseOf } from "../lib/did-doc.mjs";
import { signDelegation } from "../lib/delegation-proof.mjs";
import { guardBases } from "../lib/guard.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE;
const DBN = process.env.DB_NAME ?? "vnu_trust_test";
if (DBN === "vnu_trust") { console.error("tu choi chay tren CSDL dev vnu_trust"); process.exit(2); }
// Chen thang JSON vao ipfs_objects (kho gia doc tu day): sau 137.5 #6A /ipfs/pin khong con nhan JSON la, nen muon thu
// tuyen DOC (GET /approvals, /ipfs) voi JSON la thi phai chen bang CSDL kiem thu.
const putObject = (cid, doc) => execFileSync("docker", ["exec", "-i", process.env.PG_CONTAINER ?? "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
  "-d", DBN, "-v", "ON_ERROR_STOP=1", "-qAtc", `INSERT INTO ipfs_objects (cid, content) VALUES ('${cid}', '${JSON.stringify(doc).replace(/'/g, "''")}'::jsonb)`], { stdio: ["ignore", "pipe", "pipe"] });
// dbq3 được khai báo ở giữa bộ (dùng sau); mục R143 đứng trước nó nên cần bản dùng sớm.
const dbqEarly = (sql) => execFileSync("docker", ["exec", "-i", process.env.PG_CONTAINER ?? "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", sql]).toString().trim();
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
  // Đổi đặc tả v3: /admin/admins là kind `council` (không còn đòi entities.role = root) -> thông điệp của middleware kiểm quyền trên chuỗi.
  expect("admin gọi /admin/admins → 403 (chỉ hội đồng)", await call("GET", "/admin/admins", null, who.admin.token), 403, /^Chỉ thành viên hội đồng \(root\) mới thực hiện được thao tác này$/);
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

console.log("\n=== v3. reasonCode là lý do DUY NHẤT (0..8); `reason` đã bỏ ⇒ trường lạ; thứ tự thân → lý do → txHash ===");
{
  // Đặc tả v3 (docs/API.md "Lý do thu hồi / tạm ngưng / kích hoạt lại: chỉ reasonCode"): thân chỉ nhận `reasonCode` (số nguyên JSON 0..8).
  // ĐỔI so với 138.19 (v2.x): bản cũ nhận ĐÚNG MỘT trong `reason` (chuỗi) | `reasonCode`, có thông điệp "Thiếu lý do: cần đúng một trong hai…"
  // và "Chỉ được gửi một trong hai…". Gói v3 bỏ lý do dạng chữ: `reason` thành trường lạ (400 từ bộ đọc JSON nghiêm ngặt), hai thông điệp trên không còn.
  const dbq = (sql) => execFileSync("docker", ["exec", "-i", process.env.PG_CONTAINER ?? "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", sql]).toString().trim();
  const MISSING = /^Thiếu reasonCode \(số nguyên 0\.\.8\)$/;
  const BADCODE = /^reasonCode: phải là số nguyên trong khoảng 0\.\.8$/;
  const REASON_GONE = /^Thân yêu cầu không đọc được: json: unknown field "reason"$/;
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
    ["POST", `/admin/authority/admins/${newKey().address}/status`, { status: "suspended" }, who.root],
    ["POST", `/issuer/sub-issuers/${newKey().address}/status`, { status: "suspended" }, who.issuer],
  ];
  for (const [m, p, base, actorOf] of routes) {
    const tag = p.replace(/0x[0-9a-f]{64}|0x[0-9a-f]{64}/g, "0x…").replace(/\/urn:uuid:[^/]+/, "/{vcId}").replace(/\/(admin\/dids|admin\/authority\/(?:issuers|admins)|issuer\/sub-issuers)\/0x[0-9a-f]+/, "/$1/{a}");
    const go = (extra) => call(m, p, { ...base, ...extra }, actorOf.token);
    expect(`${tag}: thiếu reasonCode → 400 'Thiếu reasonCode (số nguyên 0..8)'`, await go({ txHash: tx }), 400, MISSING);
    expect(`${tag}: reasonCode: null → 400 'Thiếu reasonCode' (null = vắng)`, await go({ reasonCode: null, txHash: tx }), 400, MISSING);
    expect(`${tag}: gửi trường reason (đã bỏ) → 400 trường lạ "reason"`, await go({ reason: "ly do", txHash: tx }), 400, REASON_GONE);
    expect(`${tag}: reason + reasonCode hợp lệ → vẫn 400 trường lạ "reason" (không còn 'một trong hai')`, await go({ reason: "ly do", reasonCode: 1, txHash: tx }), 400, REASON_GONE);
    expect(`${tag}: reason + reasonCode ngoài miền (99) → báo trường lạ trước giá trị`, await go({ reason: "ly do", reasonCode: 99, txHash: tx }), 400, REASON_GONE);
    expect(`${tag}: reason: null → vẫn là trường lạ`, await go({ reason: null, reasonCode: 1, txHash: tx }), 400, REASON_GONE);
    for (const [label, v] of [["9", 9], ["-1", -1], ["1.5", 1.5], ["\"1\" (chuỗi)", "1"], ["true", true], ["[] (mảng)", []], ["256", 256], ["{} (đối tượng)", {}]])
      expect(`${tag}: reasonCode ${label} → 400 'reasonCode: phải là số nguyên trong khoảng 0..8'`, await go({ reasonCode: v, txHash: tx }), 400, BADCODE);
    // Thứ tự thân → lý do → txHash: lý do sai đứng TRƯỚC txHash sai; trường lạ đứng TRƯỚC lý do.
    expect(`${tag}: reasonCode 9 + txHash sai → báo reasonCode trước txHash`, await go({ reasonCode: 9, txHash: "0x12" }), 400, BADCODE);
    expect(`${tag}: thiếu reasonCode + txHash sai → báo 'Thiếu reasonCode' trước txHash`, await go({ txHash: "0x12" }), 400, MISSING);
    expect(`${tag}: reasonCode 3 hợp lệ + txHash sai → báo txHash (qua được bước lý do)`, await go({ reasonCode: 3, txHash: "0x12" }), 400, BADTX);
    expect(`${tag}: trường lạ + reasonCode 9 → báo trường lạ trước lý do`, await go({ reasonCode: 9, txHash: tx, extra: 1 }), 400, /unknown field "extra"/i);
    for (const code of [0, 8]) {
      const r = await go({ reasonCode: code, txHash: "0x12" });
      check(`${tag}: reasonCode ${code} (biên miền) qua được bước lý do → dừng ở txHash`, r.status === 400 && BADTX.test(msgOf(r)), `HTTP ${r.status} "${msgOf(r).slice(0, 90)}"`);
    }
  }
  // Tuyến cũ /admin/authority/admins/{a}/revoke đã bỏ (thay bằng /status): 404, không phải 400 về thân.
  expect("POST /admin/authority/admins/{a}/revoke (đã bỏ, thay bằng /status) → 404 'Không có tuyến'",
    await call("POST", `/admin/authority/admins/${newKey().address}/revoke`, { reasonCode: 3, txHash: tx }, who.root.token), 404, /^Không có tuyến POST \/api\/admin\/authority\/admins\/0x[0-9a-f]+\/revoke$/);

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
  // (v3: bỏ ca "đường cũ reason chuỗi → lưu nguyên văn" — `reason` là trường lạ, đã kiểm ở trên cho mọi tuyến.)
  r = await call("POST", `/admin/credentials/${enc(id[2])}/suspend`, { reasonCode: 1, txHash: fakeTx() }, who.root.token);
  check("admin tạm ngưng với reasonCode 1 → 200, status_reason = 'RC01'", r.status === 200 && stored(id[2]) === "RC01", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[2])}`);
  r = await call("POST", "/admin/credentials/batch", { action: "revoke", vcIds: [id[3], id[4]], reasonCode: 2, txHash: fakeTx() }, who.root.token);
  check("lô admin thu hồi với reasonCode 2 → 200, hai dòng status_reason = 'RC02'", r.status === 200 && r.data?.data?.changed?.length === 2 && stored(id[3]) === "RC02" && stored(id[4]) === "RC02", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[3])},${stored(id[4])}`);
  r = await call("POST", `/admin/batches/${b.root}/revoke`, { reasonCode: 7, txHash: fakeTx() }, who.root.token);
  check("thu hồi cả gốc Merkle với reasonCode 7 → 200, dòng còn lại (id[5]) status_reason = 'RC07'", r.status === 200 && stored(id[5]) === "RC07", `HTTP ${r.status} "${msgOf(r)}" lưu=${stored(id[5])}`);
}

console.log("\n=== GET /approvals/{cid} (chứng thư phê duyệt đơn vị cấp, công khai) ===");
{
  const NOAPP = /^Không có chứng thư phê duyệt tại CID này$/;
  const pin = async (json, name) => (await call("POST", "/ipfs/pin", { json, name }, who.admin.token)).data?.data?.cid;
  // DOI DAC TA (TASK 150.8, F2; docs/API.md "Tran chong goi spam"): chung thu uy quyen chi ghim duoc khi proof do CHINH khoa cua phien ky
  // (truoc: chung thu khong proof -> 201). Cac ca 201 duoi ky that bang ma ky cua giao dien; ca khong proof giu lai va ky vong 403.
  const NOTMINE = /^Chỉ ghim được chứng thư uỷ quyền do chính bạn ký$/;
  // JSON lạ không ghim được nữa (137.5 #6A) nên chèn thẳng CSDL để thử tuyến ĐỌC.
  const seed = (doc) => { const c = fakeCidNew(); putObject(c, doc); return c; };
  const issuerAddr = newKey().address;
  const unsigned = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential", "VNUDelegationCredential"], name: "Trường Đại học Công nghệ (kiểm thử hợp đồng)", code: "UET-01",
    issuer: who.admin.did, issuerAddress: who.admin.address, subject: issuerAddr,
    vcTypeMask: 25, expiresAt: 0, approvedAt: "2026-12-05T00:00:00.000Z",
  };
  const cred = signDelegation(unsigned, who.admin);
  expect("ghim chứng thư không proof → 403 'do chính bạn ký'", await call("POST", "/ipfs/pin", { json: unsigned, name: "approval" }, who.admin.token), 403, NOTMINE);
  expect("ghim chứng thư người khác ký → 403", await call("POST", "/ipfs/pin", { json: signDelegation(unsigned, who.issuer), name: "approval" }, who.admin.token), 403, NOTMINE);
  expect("ghim chứng thư sửa sau khi ký → 403", await call("POST", "/ipfs/pin", { json: { ...cred, vcTypeMask: 31 }, name: "approval" }, who.admin.token), 403, NOTMINE);
  // Đổi đặc tả v3 (KE-HOACH-2026-12-22 M5; API.md /ipfs/pin): bỏ MỌI đường tương thích cũ, kể cả chứng thư JSON phẳng (`type` là chuỗi):
  // không ghim được và không đọc được. Chứng thư chuẩn là VC 2.0 (`type` mảng). (API.md dòng /approvals còn ghi "chuỗi hoặc mảng": cũ, mã là chuẩn.)
  const cid = await pin(cred, "approval");
  check("ghim được chứng thư phê duyệt (type mảng VC 2.0)", /^b[a-z2-7]{58}$/.test(cid ?? ""), `cid=${cid}`);
  const flat = { ...cred, type: "VNUDelegationCredential" };
  expect("ghim chứng thư dạng phẳng cũ (type chuỗi) → 400 'Chỉ ghim DID Document hoặc chứng thư uỷ quyền'", await call("POST", "/ipfs/pin", { json: flat, name: "approval" }, who.admin.token), 400, /^Chỉ ghim DID Document hoặc chứng thư uỷ quyền$/);
  expect("GET /approvals/{cid} của chứng thư dạng phẳng cũ (type chuỗi, chèn thẳng CSDL) → 404 (v3 không còn đọc)", await call("GET", `/approvals/${seed(flat)}`), 404, /^Không có chứng thư phê duyệt tại CID này$/);
  const ok = await call("GET", `/approvals/${cid}`);
  check("GET /approvals/{cid} không token → 200, data trùng khít chứng thư đã ghim (có name, code)",
    ok.status === 200 && canonical(ok.data?.data) === canonical(cred) && ok.data.data.name === cred.name && ok.data.data.code === "UET-01",
    `HTTP ${ok.status} ${JSON.stringify(ok.data?.data ?? ok.data).slice(0, 100)}`);
  // Tuyến DID không phát lại chứng thư (handlers.go GetIPFS: 'Không có nội dung công khai tại CID này').
  expect("GET /ipfs/{cid} của chứng thư phê duyệt vẫn → 404", await call("GET", `/ipfs/${cid}`), 404, /^Không có nội dung công khai tại CID này$/);
  const didDoc = { "@context": ["https://www.w3.org/ns/did/v1"], id: who.admin.did };
  expect("GET /approvals/{cid} của DID Document → 404", await call("GET", `/approvals/${await pin(didDoc, "did")}`), 404, NOAPP);
  const other = { type: "VNUDelegationCredentialX", name: "khong phai chung thu", subject: issuerAddr };
  expect("GET /approvals/{cid} của JSON khác type → 404", await call("GET", `/approvals/${seed(other)}`), 404, NOAPP);
  const notype = { name: "thieu type", subject: issuerAddr };
  expect("GET /approvals/{cid} của JSON không có type → 404", await call("GET", `/approvals/${seed(notype)}`), 404, NOAPP);
  // type dạng mảng (VC 2.0): GetApproval nhận cả hai dạng (isDelegationCredential).
  const arr = signDelegation({ ...unsigned, name: "Dang mang " + randomUUID() }, who.admin);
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
  // Đổi đặc tả v3: dạng phẳng cũ (type chuỗi) không còn ghim được (trước v3 → 201).
  expect("ghim chứng thư uỷ quyền type chuỗi (dạng cũ, bỏ ở v3) → 400", await pin(deleg), 400, PINMSG);
  // DOI DAC TA (TASK 150.8, F2): khong proof -> 403 (truoc 201); phai ky bang khoa cua chinh phien.
  const delegArr = { "@context": ["https://www.w3.org/ns/credentials/v2"], ...deleg, type: ["VerifiableCredential", "VNUDelegationCredential"], issuer: u.did };
  expect("ghim chứng thư type mảng không proof → 403", await pin(delegArr), 403, /^Chỉ ghim được chứng thư uỷ quyền do chính bạn ký$/);
  expect("ghim DID Document của người khác → 403", await pin({ "@context": ["https://www.w3.org/ns/did/v1"], id: who.admin.did }), 403, /^Chỉ ghim được DID Document của chính tài khoản đang đăng nhập$/);
  const r3 = await pin(signDelegation(delegArr, u));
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
    // v3: lô tối đa 1024 (v2: 256) nên giới hạn kiểm tiền đề nâng lên 1024.
    check(`R143 B1 tiền đề: cấp thêm ${fillers} văn bằng (để đơn vị vào top 5; đơn vị đứng đầu hiện có ${maxTop})`, F.r.status === 201 && fillers <= 1024, `HTTP ${F.r.status} "${msgOf(F.r).slice(0, 80)}"`);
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
  // Đổi đặc tả v3: danh sách lô sắp theo `anchored_at` (thời điểm NEO, do dịch vụ ghi) giảm dần, không còn theo issued_at của hàng văn bằng;
  // nên bản cũ giả `issuedAt` của hàng (at(...)) không còn tác dụng và bị bỏ. Thứ tự neo A → B → C (tuần tự) cho thứ tự mong đợi [C, B, A].
  const txA = fakeTx(), txB = fakeTx(), txC = fakeTx();
  const A = await issueBatch(call, API, I2, holder, 4, { txHash: txA }); // neo trước nhất
  const B = await issueBatch(call, API, I2, holder, 2, { txHash: txB });
  const C = await issueBatch(call, API, I2, holder, 1, { txHash: txC }); // neo sau cùng
  const X = await issueBatch(call, API, I3, holder, 1, ); // của đơn vị khác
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
  // Đổi đặc tả v3: `issuedAt` của lô = thời điểm NEO (anchored_at), không còn min(issued_at) của hàng văn bằng. Kiểm: là thời điểm đọc được,
  // nằm trong cửa sổ của bài kiểm (neo xảy ra sau `now` đầu mục), và thứ tự neo A < B < C.
  const tA = Date.parse(items[2]?.issuedAt), tB = Date.parse(items[1]?.issuedAt), tC = Date.parse(items[0]?.issuedAt);
  check("R143 B2 issuedAt của lô = thời điểm neo: đọc được, nằm sau lúc bắt đầu mục này và không ở tương lai, tăng theo thứ tự neo A ≤ B ≤ C",
    [tA, tB, tC].every(Number.isFinite) && tA >= now - 1500 && tC <= Date.now() + 1500 && tA <= tB && tB <= tC, `${items[2]?.issuedAt} ${items[1]?.issuedAt} ${items[0]?.issuedAt}`);
  // Đổi đặc tả 145.35 (mục 4): issuedAt của lô là ISO 8601 có mili giây, UTC, đúng 3 chữ số lẻ (vd 2026-12-22T10:00:00.000Z), ở MỌI phản hồi trả lô.
  const ISOMS = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
  check("R143 B2 issuedAt của lô (tuyến issuer) đúng dạng ISO 8601 mili giây UTC ^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d\\.\\d{3}Z$", items.length === 3 && items.every((x) => ISOMS.test(x.issuedAt)), items.map((x) => x.issuedAt).join(" "));
  check("R143 B2 issuedAt khớp thời điểm neo anchored_at trong CSDL (UTC, sai lệch ≤ 1 ms: chấp nhận cắt hay làm tròn mili giây)", items.every((x) => {
    const db = dbqEarly(`SELECT to_char(anchored_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') FROM vc_batches WHERE merkle_root = '${x.merkleRoot}'`);
    return Math.abs(Date.parse(x.issuedAt) - Date.parse(db.slice(0, 23) + "Z")) <= 1;
  }), items.map((x) => x.issuedAt).join(" "));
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
  check("R143 B2 issuedAt của lô (tuyến admin) cùng dạng ISO mili giây UTC", (AD.data?.data?.items ?? []).length === 3 && AD.data.data.items.every((x) => ISOMS.test(x.issuedAt)), (AD.data?.data?.items ?? []).map((x) => x.issuedAt).join(" "));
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
  const body = (action, ids) => ({ action, vcIds: ids, reasonCode: 7, txHash: fakeTx() });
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


// ============================================================================================================
// V3 — các đổi hợp đồng của gói v3 (docs/API.md "Cấp lô 2 bước", "Danh mục ngành và xếp loại", "Hội đồng", "Đổi trạng thái văn bằng").
// Mỗi ca ghi lý do khi khác bản v2: tuyến mới, tuyến bỏ, mã/thông điệp mới.
// ============================================================================================================
const dbq3 = (sql) => execFileSync("docker", ["exec", "-i", process.env.PG_CONTAINER ?? "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", sql]).toString().trim();
const NOROUTE = (m, p) => new RegExp(`^Không có tuyến ${m} /api${p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`);

console.log("\n=== v3. Tuyến đã bỏ: /issuer/credentials (cấp), /issuer/credentials/check, /issuer/status-list/free ===");
{
  const I = await actor("issuer", "Don vi tuyen cu v3");
  // Đổi đặc tả v3: cấp lô thành hai bước (POST /issuer/batches + /items); chỉ số tuần tự (/next) thay cho chỉ số ngẫu nhiên (/free).
  expect("POST /issuer/credentials (cấp một bước, đã bỏ) → 404 'Không có tuyến'", await call("POST", "/issuer/credentials", { txHash: fakeTx(), root: rnd(), vcType: 1, items: [] }, I.token), 404, NOROUTE("POST", "/issuer/credentials"));
  expect("POST /issuer/credentials/check (đã bỏ, thay bằng /batches/{root}/items/check) → 404", await call("POST", "/issuer/credentials/check", { root: rnd(), vcType: 1, items: [] }, I.token), 404, NOROUTE("POST", "/issuer/credentials/check"));
  expect("GET /issuer/status-list/free (đã bỏ, thay bằng /next) → 404", await call("GET", "/issuer/status-list/free?count=1", null, I.token), 404, NOROUTE("GET", "/issuer/status-list/free"));
  expect("GET /issuer/credentials (danh sách) vẫn còn → 200", await call("GET", "/issuer/credentials", null, I.token), 200);
}

console.log("\n=== v3. GET /issuer/status-list/next: nextIndex tuần tự ===");
{
  const I = await actor("issuer", "Don vi next v3"), H = await actor("holder", "Nguoi hoc next v3");
  const nx = (tok = I.token, qs = "") => call("GET", `/issuer/status-list/next${qs}`, null, tok);
  let r = await nx();
  check("đơn vị chưa cấp gì → 200, đúng một khoá nextIndex = 0", r.status === 200 && JSON.stringify(r.data?.data) === '{"nextIndex":0}', `HTTP ${r.status} ${JSON.stringify(r.data?.data)}`);
  expect("không đăng nhập → 401", await call("GET", "/issuer/status-list/next"), 401);
  expect("holder → 403 'Yêu cầu vai trò: issuer'", await nx(H.token), 403, /^Yêu cầu vai trò: issuer$/);
  // Đổi đặc tả 145.35: câu từ chối tham số lạ thống nhất với mọi tuyến khác ("Tham số không được nhận: <khoá>"); trước đó là "Tham số không hợp lệ: <khoá>".
  expect("tham số lạ ?count=1 → 400 'Tham số không được nhận: count' (tuyến không nhận tham số)", await nx(I.token, "?count=1"), 400, /^Tham số không được nhận: count$/);
  expect("tham số lạ ?x=1 → 400 'Tham số không được nhận: x'", await nx(I.token, "?x=1"), 400, /^Tham số không được nhận: x$/);
  const A = await issueBatch(call, API, I, H, 3);
  check("tiền đề: cấp lô 3 văn bằng chỉ số [0,3) → 201", A.r.status === 201 && A.b.indices.join() === "0,1,2" && A.anchor.data?.data?.start === 0, `HTTP ${A.r.status}`);
  r = await nx();
  check("sau lô [0,3): nextIndex = 3 (max(start + count))", r.status === 200 && r.data?.data?.nextIndex === 3, JSON.stringify(r.data?.data));
  const B = await issueBatch(call, API, I, H, 2);
  check("lô kế tiếp lấy dải liên tục [3,5) từ nextIndex", B.r.status === 201 && B.b.indices.join() === "3,4", `${B.b.indices}`);
  check("nextIndex = 5; đơn vị khác không bị ảnh hưởng (vẫn 0)", (await nx()).data?.data?.nextIndex === 5 && (await nx((await actor("issuer", "Don vi next v3 khac")).token)).data?.data?.nextIndex === 0);
  // Chỉ số tuần tự: mọi văn bằng của lô nằm đúng dải, trong CSDL status_index = start..start+n-1 theo từng văn bằng.
  const got = dbq3(`SELECT string_agg(status_index::text, ',' ORDER BY status_index) FROM credentials WHERE merkle_root = '${A.b.root}'`);
  check("CSDL: chỉ số trạng thái của lô A đúng là 0,1,2 (liên tục, không ngẫu nhiên)", got === "0,1,2", got);
}

console.log("\n=== v3. POST /issuer/batches (bước 1): thứ tự kiểm schema → biên → trùng gốc/dải ===");
{
  const I = await actor("issuer", "Don vi neo lo v3"), H = await actor("holder", "Nguoi hoc neo lo v3");
  const b = buildBatch(API, I, H, await nextRange(call, I, 3));
  const A = (o, tok = I.token) => call("POST", "/issuer/batches", { ...anchorBody(b), ...o }, tok);
  const nx2 = () => call("GET", "/issuer/status-list/next", null, I.token);
  const UNK = (f) => new RegExp(`^Thân yêu cầu không đọc được: json: unknown field "${f}"$`);
  expect("không đăng nhập → 401", await call("POST", "/issuer/batches", anchorBody(b)), 401);
  expect("holder → 403 'Yêu cầu vai trò: issuer'", await A({}, H.token), 403, /^Yêu cầu vai trò: issuer$/);
  expect("trường lạ → 400 trường lạ", await A({ foo: 1 }), 400, UNK("foo"));
  expect("trường `items` (dạng cấp một bước cũ) → 400 trường lạ", await A({ items: [] }), 400, UNK("items"));
  expect("count 0 → 400 'count: phải là số nguyên trong khoảng 1..1024'", await A({ count: 0 }), 400, /^count: phải là số nguyên trong khoảng 1\.\.1024$/);
  expect("count 1025 (> lô tối đa 1024) → 400 cùng thông điệp", await A({ count: 1025 }), 400, /^count: phải là số nguyên trong khoảng 1\.\.1024$/);
  // Đổi đặc tả 145.35 (mục 3): offline, chỉ số bắt đầu của lô phải bằng chỉ số kế tiếp của đơn vị (online chuỗi tự chặn); lệch → 409.
  // Các ca "qua được bước biên" dưới đây nay dừng ở bước này (409), tức là đã qua bước biên (không còn 400).
  const NEXT409 = (next, got) => new RegExp(`^Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là ${next}, không phải ${got}$`);
  expect("count 1024 (biên trên) qua được bước biên → không bị 400 'count'; start 5000 ≠ kế tiếp (0) → 409", await A({ count: 1024, root: rnd(), start: 5000 }), 409, NEXT409(0, 5000));
  expect("count chuỗi \"3\" → 400 (không ép kiểu)", await A({ count: "3" }), 400, /^Thân yêu cầu không đọc được: json: cannot unmarshal string into Go struct field registerBatchBody\.count of type int$/);
  expect("count 1.5 → 400 (số nguyên JSON)", await A({ count: 1.5 }), 400, /cannot unmarshal number 1\.5 into Go struct field registerBatchBody\.count/);
  expect("start âm → 400 'start: phải là số nguyên không âm'", await A({ start: -1 }), 400, /^start: phải là số nguyên không âm$/);
  expect("thiếu start → 400 'start: phải là số nguyên không âm' (bắt buộc)", await call("POST", "/issuer/batches", { txHash: fakeTx(), root: b.root, vcType: 1, count: 3 }, I.token), 400, /^start: phải là số nguyên không âm$/);
  expect("start + count > 131072 → 400", await A({ start: 131071, count: 2 }), 400, /^start \+ count không được vượt quá 131072$/);
  expect("start + count = 131072 (biên) qua được bước biên → không bị 400; start 131070 ≠ kế tiếp (0) → 409", await A({ start: 131070, count: 2, root: rnd() }), 409, NEXT409(0, 131070));
  expect("offline start = kế tiếp + 1 (chừa khoảng trống) → 409", await A({ start: b.indices[0] + 1, root: rnd() }), 409, NEXT409(0, 1));
  expect("vcType 3 (hai bit) → 400", await A({ vcType: 3 }), 400, /^vcType: vcType phải là đúng một loại văn bằng \(1, 2, 4, 8, 16 hoặc 32\)$/);
  expect("vcType 0 → 400", await A({ vcType: 0 }), 400, /^vcType: vcType phải là đúng một loại văn bằng/);
  expect("vcType 33 → 400", await A({ vcType: 33 }), 400, /^vcType: vcType phải là đúng một loại văn bằng/);
  expect("vcType chuỗi \"1\" → 400 (không ép kiểu)", await A({ vcType: "1" }), 400, /cannot unmarshal string into Go struct field registerBatchBody\.vcType/);
  expect("root sai dạng → 400", await A({ root: "0x12" }), 400, /^root: hash phải là 32 byte \(64 ký tự hex\)$/);
  expect("txHash sai dạng → 400", await A({ txHash: "0x12" }), 400, /^txHash: txHash phải là 0x \+ 64 ký tự hex$/);
  // Thứ tự: rẻ trước đắt sau. Lỗi biên (400) đứng TRƯỚC tra trùng gốc (409).
  const ok = await A({});
  check("thân hợp lệ → 201 {root, start, count}", ok.status === 201 && JSON.stringify(ok.data?.data) === JSON.stringify({ count: 3, root: b.root, start: b.indices[0] }), `HTTP ${ok.status} ${JSON.stringify(ok.data?.data ?? ok.data?.error)}`);
  expect("neo lại cùng gốc → 409 'Gốc Merkle này đã được ghi nhận'", await A({ txHash: fakeTx() }), 409, /^Gốc Merkle này đã được ghi nhận$/);
  expect("thứ tự: gốc đã có + count 0 → báo 400 (biên) trước 409 (trùng)", await A({ count: 0 }), 400, /^count: phải là số nguyên trong khoảng 1\.\.1024$/);
  const b2 = buildBatch(API, I, H, b.indices);       // gốc mới, CÙNG dải bắt đầu ở start
  // Đổi đặc tả 145.35: cùng start với lô đã neo là chồng dải (start ≠ kế tiếp) → câu "kế tiếp" đứng trước ràng buộc duy nhất của CSDL.
  expect("cùng start của đơn vị, gốc khác (chồng dải) → 409 'Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là 3, không phải 0'", await call("POST", "/issuer/batches", anchorBody(b2), I.token), 409, NEXT409(3, b.indices[0]));
  expect("start nằm giữa lô đã neo (chồng một phần) → 409", await A({ root: rnd(), start: b.indices[0] + 1, count: 1 }), 409, NEXT409(3, b.indices[0] + 1));
  {
    const b3 = buildBatch(API, I, H, await nextRange(call, I, 2));
    const ok3 = await call("POST", "/issuer/batches", anchorBody(b3), I.token);
    check("đúng chỉ số kế tiếp (3) → 201, rồi kế tiếp là 5", ok3.status === 201 && ok3.data?.data?.start === 3 && (await nx2()).data?.data?.nextIndex === 5, `HTTP ${ok3.status} ${JSON.stringify(ok3.data?.data ?? ok3.data?.error)}`);
  }
  const audit = dbq3(`SELECT count(*) FROM audit_log WHERE action = 'vc.issue' AND target = '${b.root}' AND actor = '${I.address}'`);
  check("audit vc.issue: đúng MỘT dòng cho cả lô, target = gốc Merkle (không còn một dòng mỗi văn bằng)", audit === "1", `số dòng=${audit}`);
  const det = JSON.parse(dbq3(`SELECT detail FROM audit_log WHERE action = 'vc.issue' AND target = '${b.root}'`));
  check("audit vc.issue detail có {vcType, txHash, root, start, count}", det.vcType === 1 && det.root === b.root && det.start === b.indices[0] && det.count === 3 && /^0x[0-9a-f]{64}$/.test(det.txHash), JSON.stringify(det));
}

console.log("\n=== v3. POST /issuer/batches/{root}/items (bước 2) và /items/check ===");
{
  const I = await actor("issuer", "Don vi tai lo v3"), I2 = await actor("issuer", "Don vi tai lo v3 khac"), H = await actor("holder", "Nguoi hoc tai lo v3");
  const N = 4;
  const b = buildBatch(API, I, H, await nextRange(call, I, N));
  const UP = (root, body, tok = I.token) => call("POST", `/issuer/batches/${root}/items`, body, tok);
  const CK = (root, body, tok = I.token) => call("POST", `/issuer/batches/${root}/items/check`, body, tok);
  expect("lô chưa đăng ký → 404 'Không tìm thấy lô văn bằng'", await UP(b.root, itemsBody(b)), 404, /^Không tìm thấy lô văn bằng$/);
  expect("kiểm khô lô chưa đăng ký → 404 (như tuyến thật)", await CK(b.root, itemsBody(b)), 404, /^Không tìm thấy lô văn bằng$/);
  const an = await call("POST", "/issuer/batches", anchorBody(b), I.token);
  check("tiền đề: đăng ký lô → 201", an.status === 201, `HTTP ${an.status}`);
  expect("không đăng nhập → 401", await call("POST", `/issuer/batches/${b.root}/items`, itemsBody(b)), 401);
  expect("holder → 403", await UP(b.root, itemsBody(b), H.token), 403, /^Yêu cầu vai trò: issuer$/);
  expect("gốc sai dạng trên đường dẫn → 400", await UP("0x12", itemsBody(b)), 400, /^root: hash phải là 32 byte \(64 ký tự hex\)$/);
  expect("lô của đơn vị khác → 404 'Không tìm thấy lô văn bằng' (không lộ lô tồn tại)", await UP(b.root, itemsBody(b), I2.token), 404, /^Không tìm thấy lô văn bằng$/);
  expect("trường lạ ở cấp thân → 400", await UP(b.root, { ...itemsBody(b), foo: 1 }), 400, /^Thân yêu cầu không đọc được: json: unknown field "foo"$/);
  expect("thiếu items → 400 'items: cần 1..128 văn bằng'", await UP(b.root, {}), 400, /^items: cần 1\.\.128 văn bằng$/);
  expect("items rỗng → 400 cùng thông điệp", await UP(b.root, { items: [] }), 400, /^items: cần 1\.\.128 văn bằng$/);
  expect("129 mục (> 128 mỗi lần tải) → 400 cùng thông điệp", await UP(b.root, { items: Array.from({ length: 129 }, () => itemsBody(b).items[0]) }), 400, /^items: cần 1\.\.128 văn bằng$/);
  expect("kiểm khô 129 mục → 400 (cùng giới hạn như tuyến thật)", await CK(b.root, { items: Array.from({ length: 129 }, () => itemsBody(b).items[0]) }), 400, /^items: cần 1\.\.128 văn bằng$/);
  expect("mục có trường lạ → 400", await UP(b.root, itemsBody(b, 0, 2, (x) => { x.items[1].holderDid = "did:vnu:x"; })), 400, /^Thân yêu cầu không đọc được: json: unknown field "holderDid"$/);
  expect("statusIndex ngoài dải 0..131071 → 400", await UP(b.root, itemsBody(b, 0, 1, (x) => { x.items[0].statusIndex = 131072; })), 400, /statusIndex: phải là số nguyên trong khoảng 0\.\.131071$/);
  expect("statusIndex ngoài dải của lô nhưng trong 0..131071 → 400 'nằm ngoài dải [start, start+count)'", await UP(b.root, itemsBody(b, 0, 1, (x) => { x.items[0].statusIndex = b.indices[0] + N; })),
    400, new RegExp(`^items\\[0\\] \\(${b.vcIds[0]}\\): chỉ số trạng thái ${b.indices[0] + N} nằm ngoài dải \\[${b.indices[0]}, ${b.indices[0] + N}\\) của lô$`));
  expect("vcId trùng trong yêu cầu → 400", await UP(b.root, itemsBody(b, 0, 2, (x) => { x.items[1].vcId = x.items[0].vcId; })), 400, new RegExp(`^items\\[1\\]: vcId trùng lặp trong yêu cầu: ${b.vcIds[0]}$`));
  expect("statusIndex trùng trong yêu cầu → 400", await UP(b.root, itemsBody(b, 0, 2, (x) => { x.items[1].statusIndex = x.items[0].statusIndex; })), 400, new RegExp(`^items\\[1\\] \\(${b.vcIds[1]}\\): chỉ số trạng thái ${b.indices[0]} trùng lặp trong yêu cầu$`));
  expect("contentHash sai (lá không dẫn tới gốc) → 400", await UP(b.root, itemsBody(b, 0, 1, (x) => { x.items[0].contentHash = rnd(); })), 400, new RegExp(`^items\\[0\\] \\(${b.vcIds[0]}\\): lá và bằng chứng Merkle không dẫn tới gốc ${b.root}$`));
  expect("thời hạn trước thời điểm cấp → 400 'Thời điểm hết hạn phải sau thời điểm cấp'", await UP(b.root, itemsBody(b, 0, 1, (x) => { x.items[0].expiresAt = new Date(Date.parse(x.items[0].issuedAt) - 1000).toISOString(); })), 400, /^Thời điểm hết hạn phải sau thời điểm cấp$/);
  // Không ghi gì khi bị từ chối: unclaimed vẫn 0, received 0.
  const l0 = (await call("GET", "/issuer/batches", null, I.token)).data?.data?.items?.find((x) => x.merkleRoot === b.root);
  check("mọi yêu cầu bị từ chối ở trên không ghi gì: lô có count 4, received 0, sampleVcId null", l0?.count === N && l0.received === 0 && l0.sampleVcId === null && l0.start === b.indices[0], JSON.stringify(l0 && { ...l0, counts: undefined }));
  check("…và /issuer/stats.unclaimed = 0, total = 0 (chỉ tính mục ĐÃ TẢI)", (await call("GET", "/issuer/stats", null, I.token)).data?.data?.unclaimed === 0 && (await call("GET", "/issuer/stats", null, I.token)).data?.data?.total === 0);

  // Kiểm khô: gom MỌI lỗi, không ghi.
  const dry = await CK(b.root, itemsBody(b, 0, N, (x) => { x.items[0].contentHash = rnd(); x.items[2].inboxTag = b.seals[1].inboxTag; }));
  check("kiểm khô lô 2 mục hỏng → 200 {ok:false, problems: [index 0, index 2], new, unchanged}, đúng 4 khoá",
    dry.status === 200 && dry.data?.data?.ok === false && JSON.stringify(Object.keys(dry.data.data).sort()) === '["new","ok","problems","unchanged"]' && JSON.stringify(dry.data.data.problems.map((p) => p.index)) === "[0,2]" && dry.data.data.problems.every((p) => p.vcId === b.vcIds[p.index] && typeof p.message === "string"),
    JSON.stringify(dry.data?.data).slice(0, 300));
  const dryOk = await CK(b.root, itemsBody(b));
  check("kiểm khô lô hợp lệ → 200 {ok:true, problems:[], new:4, unchanged:0}", dryOk.status === 200 && JSON.stringify(dryOk.data?.data) === '{"new":4,"ok":true,"problems":[],"unchanged":0}', JSON.stringify(dryOk.data?.data));
  check("kiểm khô không ghi gì: CSDL vẫn 0 văn bằng của lô", dbq3(`SELECT count(*) FROM credentials WHERE merkle_root = '${b.root}'`) === "0");

  // Tải theo phần: 2 + 2.
  const p1 = await UP(b.root, itemsBody(b, 0, 2));
  check("tải phần 1 (2 mục) → 201 {root, inserted: 2, unchanged: 0}", p1.status === 201 && JSON.stringify(p1.data?.data) === JSON.stringify({ inserted: 2, root: b.root, unchanged: 0 }), `HTTP ${p1.status} ${JSON.stringify(p1.data?.data ?? p1.data?.error)}`);
  const l1 = (await call("GET", "/issuer/batches", null, I.token)).data?.data?.items?.find((x) => x.merkleRoot === b.root);
  check("danh sách lô: count 4, received 2, sampleVcId khác null, counts.active = 2 (chỉ văn bằng ĐÃ TẢI)", l1?.count === N && l1.received === 2 && !!l1.sampleVcId && l1.counts?.active === 2, JSON.stringify(l1 && { c: l1.count, r: l1.received, s: l1.sampleVcId, k: l1.counts }));
  { const sx = (await call("GET", "/issuer/stats", null, I.token)).data?.data; check("/issuer/stats: total 2, unclaimed 2 (chỉ tính mục đã tải)", sx?.total === 2 && sx.unclaimed === 2, JSON.stringify(sx && { t: sx.total, u: sx.unclaimed })); }
  const again = await UP(b.root, itemsBody(b, 0, 2));
  check("tải lại đúng phần đã tải → 200 {inserted: 0, unchanged: 2} (lặp lại an toàn, không phải 409)", again.status === 200 && again.data?.data?.inserted === 0 && again.data.data.unchanged === 2, `HTTP ${again.status} ${JSON.stringify(again.data?.data ?? again.data?.error)}`);
  const mixed = await UP(b.root, itemsBody(b, 0, N));
  check("tải lô gồm 2 mục cũ + 2 mục mới → 201 {inserted: 2, unchanged: 2}", mixed.status === 201 && mixed.data?.data?.inserted === 2 && mixed.data.data.unchanged === 2, `HTTP ${mixed.status} ${JSON.stringify(mixed.data?.data ?? mixed.data?.error)}`);
  const ckAfter = await CK(b.root, itemsBody(b));
  check("kiểm khô sau khi đã tải đủ → 200 ok:true, new:0, unchanged:4", ckAfter.status === 200 && ckAfter.data?.data?.ok === true && ckAfter.data.data.new === 0 && ckAfter.data.data.unchanged === N, JSON.stringify(ckAfter.data?.data));
  const l2 = (await call("GET", "/issuer/batches", null, I.token)).data?.data?.items?.find((x) => x.merkleRoot === b.root);
  check("danh sách lô: received 4 = count", l2?.received === N, `received=${l2?.received}`);
  check("không audit từng mục: chỉ có 1 dòng vc.issue cho lô (tải không thêm dòng)", dbq3(`SELECT count(*) FROM audit_log WHERE action = 'vc.issue' AND target = '${b.root}'`) === "1");

  // Xung đột: cùng vcId nhưng nội dung khác → 409; cùng chỉ số cho vcId khác → 409. (Lô thứ hai, gốc khác.)
  const c = buildBatch(API, I, H, await nextRange(call, I, 2), { tweakDoc: (i, d) => (i === 0 ? { ...d, id: b.vcIds[0] } : d) });
  await call("POST", "/issuer/batches", anchorBody(c), I.token);
  expect("cùng vcId đã tải trong lô khác (nội dung khác) → 409 'VC này đã được ghi nhận: <vcId>'", await UP(c.root, itemsBody(c, 0, 1)), 409, new RegExp(`^VC này đã được ghi nhận: ${b.vcIds[0].replace(/[.]/g, "\\.")}$`));
  const dryC = await CK(c.root, itemsBody(c, 0, 1));
  check("kiểm khô cùng ca → 200 ok:false, problem index 0 với CÙNG thông điệp của tuyến thật", dryC.status === 200 && dryC.data?.data?.ok === false && dryC.data.data.problems?.[0]?.index === 0 && dryC.data.data.problems[0].message === `VC này đã được ghi nhận: ${b.vcIds[0]}`, JSON.stringify(dryC.data?.data));
  // Chỉ số đã cấp cho văn bằng khác: lô thứ ba CHỒNG dải với lô b (offline dịch vụ chỉ khoá trùng gốc / trùng start; chuỗi thật mới cấm chồng dải).
  const d = buildBatch(API, I, H, [b.indices[1], b.indices[1] + 1]);
  const dAn = await call("POST", "/issuer/batches", anchorBody(d), I.token);
  if (dAn.status === 201) expect("chỉ số đã cấp cho văn bằng khác (lô chồng dải) → 409 'Chỉ số trạng thái N đã được cấp cho một văn bằng khác'", await UP(d.root, itemsBody(d, 0, 1)), 409, new RegExp(`^Chỉ số trạng thái ${b.indices[1]} đã được cấp cho một văn bằng khác$`));
  else check("lô chồng dải không đăng ký được ở chế độ offline (bỏ ca chỉ số trùng)", true, `HTTP ${dAn.status}`);
}

console.log("\n=== v3. Quyền đổi trạng thái văn bằng: quản trị viên không thu hồi VC của đơn vị khác ===");
{
  const I = await actor("issuer", "Don vi quyen v3"), H = await actor("holder", "Nguoi hoc quyen v3");
  const A = await issueBatch(call, API, I, H, 4);
  const [v0, v1, v2, v3] = A.b.vcIds.map(encodeURIComponent);
  const R = (act, id, tok, code = 7) => call("POST", `/admin/credentials/${id}/${act}`, { reasonCode: code, txHash: fakeTx() }, tok);
  // Đổi so với v2: admin thu hồi được VC của mọi đơn vị. v3: chỉ hội đồng (offline: vai trò root); admin → 403 TRƯỚC khi xác minh giao dịch.
  expect("admin revoke VC đơn vị khác → 403 'Quản trị viên không thu hồi được văn bằng của đơn vị khác — hãy trình Hội đồng'", await R("revoke", v0, who.admin.token), 403, /^Quản trị viên không thu hồi được văn bằng của đơn vị khác — hãy trình Hội đồng$/);
  check("…và VC vẫn active (không ghi gì)", (await call("GET", `/admin/credentials/${v0}`, null, who.root.token)).data?.data?.status === "active");
  expect("admin suspend VC đơn vị khác → 200 (quản trị viên được tạm ngưng)", await R("suspend", v1, who.admin.token), 200);
  expect("admin reinstate VC vừa tạm ngưng → 200", await R("reinstate", v1, who.admin.token), 200);
  const stranger = await actor("issuer", "Don vi la v3");
  expect("issuer khác (không phải đơn vị cấp, không phải cấp trên) revoke qua tuyến issuer → 403 'Chỉ đơn vị cấp, đơn vị cấp trên hoặc Hội đồng mới thu hồi được văn bằng'",
    await call("POST", `/issuer/credentials/${v0}/revoke`, { reasonCode: 7, txHash: fakeTx() }, stranger.token), 403, /^Chỉ đơn vị cấp, đơn vị cấp trên hoặc Hội đồng mới thu hồi được văn bằng$|không có quyền|không phải/);
  expect("root (offline: hội đồng) revoke VC đơn vị khác → 200", await R("revoke", v2, who.root.token), 200);
  expect("holder gọi tuyến revoke của admin → 403", await R("revoke", v3, H.token), 403);
  expect("đơn vị cấp tự thu hồi → 200", await call("POST", `/issuer/credentials/${v3}/revoke`, { reasonCode: 2, txHash: fakeTx() }, I.token), 200);
}

console.log("\n=== v3. /admin/authority/admins/{a}/status (thay /revoke) ===");
{
  const S = (a, body, tok) => call("POST", `/admin/authority/admins/${a}/status`, body, tok);
  const t = newKey().address;
  expect("status lạ → 400 'status: phải là suspended, active hoặc revoked'", await S(t, { status: "xoa", reasonCode: 1, txHash: fakeTx() }, who.root.token), 400, /^status: phải là suspended, active hoặc revoked$/);
  expect("địa chỉ sai dạng → 400", await S("khong-phai-dia-chi", { status: "suspended", reasonCode: 1, txHash: fakeTx() }, who.root.token), 400, /địa chỉ ví không hợp lệ/);
  expect("thân thiếu status → 400 (status lạ '')", await S(t, { reasonCode: 1, txHash: fakeTx() }, who.root.token), 400, /^status: phải là suspended, active hoặc revoked$/);
  expect("holder → 403", await S(t, { status: "suspended", reasonCode: 1, txHash: fakeTx() }, who.holder.token), 403);
  // Thứ tự: status (400) → reasonCode (400) → txHash (400) → quyền (403).
  // Đổi đặc tả 145.35 (mục 5/6): mọi 403 "không thuộc hội đồng" dùng đúng câu của middleware council() (trước: "Chỉ tài khoản root mới thực hiện được thao tác này").
  const COUNCIL = /^Chỉ thành viên hội đồng \(root\) mới thực hiện được thao tác này$/;
  expect("revoked bởi admin (không phải hội đồng) → 403 câu council() (chỉ hội đồng thu hồi/kích hoạt lại)", await S(t, { status: "revoked", reasonCode: 1, txHash: fakeTx() }, who.admin.token), 403, COUNCIL);
  expect("active bởi admin → 403 cùng thông điệp", await S(t, { status: "active", reasonCode: 1, txHash: fakeTx() }, who.admin.token), 403, COUNCIL);
  expect("admin thu hồi DID (POST /admin/dids/{a}/status revoked) → 403 cùng câu council()", await call("POST", `/admin/dids/${t}/status`, { status: "revoked", reasonCode: 1, txHash: fakeTx() }, who.admin.token), 403, COUNCIL);
  expect("admin cấp bit uỷ quyền (vcTypeMask 33 ở /admin/authority/issuers) → 403 cùng câu council()", await call("POST", "/admin/authority/issuers", { address: t, vcTypeMask: 33, expiresAt: 0, txHash: fakeTx() }, who.admin.token), 403, COUNCIL);
  const ok = await S(t, { status: "suspended", reasonCode: 1, txHash: fakeTx() }, who.root.token);
  check("root suspended (địa chỉ chưa ghi danh) → 200 {address, txHash, appRole: null, notRegisteredInApp: true}", ok.status === 200 && ok.data?.data?.address === t && ok.data.data.appRole === null && ok.data.data.notRegisteredInApp === true, JSON.stringify(ok.data?.data ?? ok.data?.error));
  // Vai trò chỉ mục: quản trị viên bị tạm ngưng/thu hồi → holder; kích hoạt lại → admin.
  const adm = await actor("admin", "Admin bi doi trang thai v3");
  const roleOf = () => dbq3(`SELECT role FROM entities WHERE address = '${adm.address}'`);
  check("tiền đề: admin có vai trò admin trong chỉ mục", roleOf() === "admin");
  expect("root suspend admin → 200", await S(adm.address, { status: "suspended", reasonCode: 7, txHash: fakeTx() }, who.root.token), 200);
  check("sau suspend_admin: chỉ mục hạ về holder", roleOf() === "holder", roleOf());
  expect("root reactivate admin → 200", await S(adm.address, { status: "active", reasonCode: 0, txHash: fakeTx() }, who.root.token), 200);
  check("sau reactivate_admin: chỉ mục về admin", roleOf() === "admin", roleOf());
  expect("root revoke admin → 200", await S(adm.address, { status: "revoked", reasonCode: 8, txHash: fakeTx() }, who.root.token), 200);
  check("sau revoke_admin: chỉ mục holder", roleOf() === "holder", roleOf());
  check("nhật ký lưu lý do dạng RCnn (RC08 cho revoke)", dbq3(`SELECT count(*) FROM audit_log WHERE target = '${adm.address}' AND detail::text LIKE '%RC08%'`) !== "0");
}

console.log("\n=== v3. GET /api/authority/root, /api/stats, danh sách quản trị viên ===");
{
  const ROOTKEYS = ["callerIsPendingRoot", "callerIsRoot", "isOwner", "owners", "pendingRoot", "root", "rootAdmin", "source", "threshold"];
  const H64 = /^0x[0-9a-f]{64}$/;
  for (const [tag, role] of [["holder", "holder"], ["admin", "admin"], ["root", "root"]]) {
    const r = await call("GET", "/authority/root", null, who[role].token);
    const d = r.data?.data ?? {};
    check(`GET /authority/root (${tag}) → 200, đúng 9 khoá của hình dạng v3 {root, owners, threshold, isOwner, rootAdmin, pendingRoot, callerIsRoot, callerIsPendingRoot, source}`, r.status === 200 && JSON.stringify(Object.keys(d).sort()) === JSON.stringify(ROOTKEYS), `HTTP ${r.status} ${Object.keys(d).join()}`);
    check(`(${tag}) kiểu giá trị: root/rootAdmin là địa chỉ 0x+64 hex hoặc null, owners mảng hoặc null, threshold số hoặc null, isOwner/callerIsRoot/callerIsPendingRoot là boolean`,
      (d.root === null || H64.test(d.root)) && d.root === d.rootAdmin && (d.owners === null || Array.isArray(d.owners)) && (d.threshold === null || Number.isInteger(d.threshold)) && [d.isOwner, d.callerIsRoot, d.callerIsPendingRoot].every((x) => typeof x === "boolean"), JSON.stringify(d).slice(0, 220));
    check(`(${tag}) offline: source = "db-index"; isOwner = true đúng khi vai trò chỉ mục là root (offline giữ actor.Role == "root" làm hội đồng), còn lại false`, d.source === "db-index" && d.isOwner === (role === "root"), `source=${d.source} isOwner=${d.isOwner}`);
    // Đổi đặc tả 145.35 (mục 2): offline không đọc được hội đồng → owners/threshold là null ("không đọc được"), không phải [] / 0 ("hội đồng rỗng").
    check(`(${tag}) offline: owners === null và threshold === null (không phải [] / 0)`, d.owners === null && d.threshold === null, `owners=${JSON.stringify(d.owners)} threshold=${JSON.stringify(d.threshold)}`);
  }
  expect("GET /authority/root không đăng nhập → 401", await call("GET", "/authority/root"), 401);
  expect("GET /admin/authority/root: holder → 403", await call("GET", "/admin/authority/root", null, who.holder.token), 403);
  const ar = await call("GET", "/admin/authority/root", null, who.admin.token);
  check("GET /admin/authority/root (admin) → 200 cùng hình dạng", ar.status === 200 && JSON.stringify(Object.keys(ar.data?.data ?? {}).sort()) === JSON.stringify(ROOTKEYS), `HTTP ${ar.status}`);

  // /api/stats theo get_overview. Offline: tính từ chỉ mục; đối chiếu độc lập bằng SQL.
  const st = await call("GET", "/stats");
  const d = st.data?.data ?? {};
  const KEYS = ["activeAdmins", "activeDids", "activeIssuers", "admins", "batches", "batchesSource", "chainId", "contract", "credentials", "credentialsSource", "dids", "issuers", "ledgerVersion", "rootAdmin", "rosterVersion"];
  check("GET /stats → 200 không cần đăng nhập, đúng 15 khoá (admins/issuers/dids tổng, active*, rootAdmin, rosterVersion, credentials, batches)", st.status === 200 && JSON.stringify(Object.keys(d).sort()) === JSON.stringify(KEYS), `HTTP ${st.status} ${Object.keys(d).join()}`);
  // chainId offline = CHAIN_ID cấu hình của chính backend đang kiểm (môi trường thắng .env; mặc định config.go = 2, Aptos testnet).
  // Trước 24/12 ghi cứng 250: ở máy .env cũ có 250 nên xanh, CI tạo .env từ .env.example (CHAIN_ID=2) nên đỏ.
  const cfgChainId = (() => {
    if (process.env.CHAIN_ID) return Number(process.env.CHAIN_ID);
    try { const m = readFileSync(new URL("../../backend-go/.env", import.meta.url), "utf8").match(/^CHAIN_ID=(\d+)/m); if (m) return Number(m[1]); } catch { /* không có .env */ }
    return 2;
  })();
  check(`credentials = số VC trong chỉ mục (nguồn db-index), batches = số lô đã đăng ký (db-index khi offline), chainId = CHAIN_ID cấu hình (${cfgChainId})`,
    d.credentialsSource === "db-index" && d.batchesSource === "db-index" && d.chainId === cfgChainId && String(d.credentials) === dbq3("SELECT count(*) FROM credentials") && String(d.batches) === dbq3("SELECT count(*) FROM vc_batches"), JSON.stringify({ c: d.credentials, b: d.batches, cs: d.credentialsSource, bs: d.batchesSource }));
  check("admins/issuers là số nguyên ≥ active*, rosterVersion số nguyên", [d.admins, d.issuers, d.dids, d.activeAdmins, d.activeIssuers, d.activeDids, d.rosterVersion].every(Number.isInteger) && d.admins >= d.activeAdmins && d.issuers >= d.activeIssuers && d.dids >= d.activeDids, JSON.stringify(d));
  check("offline: issuers = số thực thể vai trò issuer trong chỉ mục", String(d.issuers) === dbq3("SELECT count(*) FROM entities WHERE role = 'issuer'"), `${d.issuers} vs ${dbq3("SELECT count(*) FROM entities WHERE role = 'issuer'")}`);

  // Danh sách quản trị viên: thêm trạng thái suspended.
  const RA = (qs) => call("GET", `/admin/roster/admins${qs}`, null, who.root.token);
  expect("roster admins ?status=suspended → 200 (v3 thêm trạng thái suspended cho admin)", await RA("?status=suspended"), 200);
  expect("roster admins ?status=expired → 400 (admin không có expired)", await RA("?status=expired"), 400, /^status: phải là all hoặc một trong active, suspended, revoked, did_inactive$/);
  const rr = await RA("");
  check("roster admins: thân có root (địa chỉ hoặc null) và counts có khoá suspended", rr.status === 200 && "root" in (rr.data?.data ?? {}) && "suspended" in (rr.data?.data?.counts ?? {}), JSON.stringify(rr.data?.data?.counts));
}

console.log("\n=== v3. Danh mục ngành và xếp loại (G4) ===");
{
  const I = await actor("issuer", "Don vi nganh v3"), I2 = await actor("issuer", "Don vi nganh v3 khac"), H = await actor("holder", "Nguoi hoc nganh v3");
  const P = (majors, tok = I.token) => call("PUT", "/issuer/majors", majors === undefined ? {} : { majors }, tok);
  const G = (addr, qs = "") => call("GET", `/issuers/${addr}/majors${qs}`);
  {
    const cl = await call("GET", "/catalog/classifications");
    check("GET /catalog/classifications (công khai) → 200, đúng bốn bậc cố định: Xuất sắc 4, Giỏi 3, Khá 2, Trung bình 1 (thứ tự này)",
      cl.status === 200 && JSON.stringify(cl.data?.data) === '[{"value":"Xuất sắc","rank":4},{"value":"Giỏi","rank":3},{"value":"Khá","rank":2},{"value":"Trung bình","rank":1}]', JSON.stringify(cl.data?.data));
  }
  expect("GET /issuers/{a}/majors của đơn vị chưa khai → 200 {items: [], total: 0}", await G(I.address), 200);
  check("…thân đúng {items: [], total: 0}", JSON.stringify((await G(I.address)).data?.data) === '{"items":[],"total":0}');
  expect("PUT không đăng nhập → 401", await call("PUT", "/issuer/majors", { majors: [] }), 401);
  expect("PUT bởi holder → 403 'Yêu cầu vai trò: issuer'", await P([], H.token), 403, /^Yêu cầu vai trò: issuer$/);
  expect("PUT thiếu majors → 400 'majors: bắt buộc, là một mảng'", await P(undefined), 400, /^majors: bắt buộc, là một mảng$/);
  expect("PUT majors: null → 400 cùng thông điệp", await call("PUT", "/issuer/majors", { majors: null }, I.token), 400, /^majors: bắt buộc, là một mảng$/);
  expect("PUT trường lạ → 400", await call("PUT", "/issuer/majors", { majors: [], extra: 1 }, I.token), 400, /^Thân yêu cầu không đọc được: json: unknown field "extra"$/);
  expect("PUT mục có trường lạ → 400", await P([{ code: "7480201", name: "Cong nghe", extra: 1 }]), 400, /^Thân yêu cầu không đọc được: json: unknown field "extra"$/);
  const mk = (n) => Array.from({ length: n }, (_, i) => ({ code: String(1000000 + i), name: `Nganh so ${i}` }));
  expect("PUT 201 mục (> 200) → 400 'majors: tối đa 200 mục'", await P(mk(201)), 400, /^majors: tối đa 200 mục$/);
  expect("PUT 200 mục (biên) → 200 {count: 200}", await P(mk(200)), 200);
  check("…count = 200 và total công khai = 200", (await G(I.address)).data?.data?.total === 200);
  // Thứ tự kiểm: hình dạng → từng mục (theo thứ tự mục; trong mục: mã trước tên) → trùng mã.
  for (const bad of ["748020", "74802011", "74802a1", "", " 7480201", "٧٤٨٠٢٠١"])
    expect(`PUT mã ${JSON.stringify(bad)} → 400 'majors[0].code: phải đúng 7 chữ số'`, await P([{ code: bad, name: "Cong nghe" }]), 400, /^majors\[0\]\.code: phải đúng 7 chữ số$/);
  expect("PUT tên 1 ký tự → 400 'majors[0].name: dài 2..200 ký tự'", await P([{ code: "7480201", name: "A" }]), 400, /^majors\[0\]\.name: dài 2\.\.200 ký tự$/);
  expect("PUT tên 'ab ' toàn khoảng trắng đầu/cuối (cắt còn 2) → 200", await P([{ code: "7480201", name: "  ab  " }]), 200);
  check("…tên đã cắt khoảng trắng: 'ab'", (await G(I.address)).data?.data?.items?.[0]?.name === "ab");
  expect("PUT tên 200 ký tự có dấu (đếm rune, không đếm byte) → 200", await P([{ code: "7480201", name: "á".repeat(200) }]), 200);
  expect("PUT tên 201 ký tự → 400", await P([{ code: "7480201", name: "á".repeat(201) }]), 400, /^majors\[0\]\.name: dài 2\.\.200 ký tự$/);
  expect("PUT tên rỗng sau cắt khoảng trắng → 400", await P([{ code: "7480201", name: "   " }]), 400, /^majors\[0\]\.name: dài 2\.\.200 ký tự$/);
  expect("PUT mã trùng → 400 'majors[1].code: mã ngành bị trùng'", await P([{ code: "7480201", name: "Cong nghe 1" }, { code: "7480201", name: "Cong nghe 2" }]), 400, /^majors\[1\]\.code: mã ngành bị trùng$/);
  expect("thứ tự: mã sai ở mục 2 đứng trước lỗi trùng mã → báo mã sai", await P([{ code: "7480201", name: "A1" }, { code: "bad", name: "B1" }, { code: "7480201", name: "C1" }]), 400, /^majors\[1\]\.code: phải đúng 7 chữ số$/);
  expect("thứ tự: lỗi mục (tên mục 0) đứng trước 'trùng mã'", await P([{ code: "7480201", name: "A" }, { code: "7480201", name: "Hai" }]), 400, /^majors\[0\]\.name: dài 2\.\.200 ký tự$/);
  const before = (await G(I.address)).data?.data;
  await P([{ code: "7480201", name: "A" }, { code: "7480201", name: "Hai" }]);
  check("yêu cầu bị từ chối không đổi danh mục (thay toàn bộ nguyên tử)", JSON.stringify((await G(I.address)).data?.data) === JSON.stringify(before));
  // Thay TOÀN BỘ; sắp theo code; công khai; mỗi đơn vị một danh mục.
  const rep = await P([{ code: "7480202", name: "An toan thong tin" }, { code: "7480201", name: "Cong nghe thong tin" }]);
  check("PUT thay toàn bộ → 200 {count: 2}", rep.status === 200 && JSON.stringify(rep.data?.data) === '{"count":2}', JSON.stringify(rep.data?.data ?? rep.data?.error));
  const g = await G(I.address);
  check("GET công khai (không token) sắp theo code tăng dần, total 2, chỉ còn danh mục mới", JSON.stringify(g.data?.data) === '{"items":[{"code":"7480201","name":"Cong nghe thong tin"},{"code":"7480202","name":"An toan thong tin"}],"total":2}', JSON.stringify(g.data?.data));
  check("danh mục của đơn vị khác không bị ảnh hưởng (rỗng)", JSON.stringify((await G(I2.address)).data?.data) === '{"items":[],"total":0}');
  expect("PUT majors rỗng [] → 200 {count: 0}, xoá hết", await P([]), 200);
  check("…danh mục rỗng", (await G(I.address)).data?.data?.total === 0);
  // Cách ly giữa các đơn vị: CẢ HAI cùng có mục (cùng mã 7480201); I thay toàn bộ rồi xoá hết không đụng tới I2.
  expect("I2 PUT 2 mục (có mã trùng mã của I) → 200", await P([{ code: "7480201", name: "CNTT cua don vi khac" }, { code: "7460101", name: "Toan hoc" }], I2.token), 200);
  const wantI2 = '{"items":[{"code":"7460101","name":"Toan hoc"},{"code":"7480201","name":"CNTT cua don vi khac"}],"total":2}';
  expect("I thay toàn bộ danh mục của mình → 200", await P([{ code: "7480201", name: "CNTT cua don vi 1" }]), 200);
  check("danh mục của I2 còn nguyên sau khi I thay toàn bộ (PUT của I không xoá mục của I2)", JSON.stringify((await G(I2.address)).data?.data) === wantI2, JSON.stringify((await G(I2.address)).data?.data));
  expect("I xoá hết (PUT []) → 200", await P([]), 200);
  check("danh mục của I2 còn nguyên sau khi I xoá hết", JSON.stringify((await G(I2.address)).data?.data) === wantI2, JSON.stringify((await G(I2.address)).data?.data));
  // Phân trang công khai: mặc định 50, trần 100, tham số lạ → 400.
  await P(mk(120));
  const g1 = await G(I.address);
  check("GET mặc định limit 50: 50 mục, total 120", g1.data?.data?.items?.length === 50 && g1.data.data.total === 120, `n=${g1.data?.data?.items?.length}`);
  check("GET ?limit=100 → 100 mục; ?limit=100&offset=100 → 20 mục (trang cuối)", (await G(I.address, "?limit=100")).data?.data?.items?.length === 100 && (await G(I.address, "?limit=100&offset=100")).data?.data?.items?.length === 20);
  expect("GET ?limit=101 → 400 nhắc limit", await G(I.address, "?limit=101"), 400, /limit/);
  expect("GET ?offset=-1 → 400 nhắc offset", await G(I.address, "?offset=-1"), 400, /offset/);
  expect("GET tham số lạ → 400", await G(I.address, "?q=x"), 400, /q/);
  expect("GET địa chỉ sai dạng → 400", await call("GET", "/issuers/khong-phai/majors"), 400, /địa chỉ ví không hợp lệ|address/);
  check("audit issuer.majors.update chỉ ghi {count}, không lộ tên ngành",
    dbq3(`SELECT detail::text FROM audit_log WHERE action = 'issuer.majors.update' AND actor = '${I.address}' ORDER BY id DESC LIMIT 1`) === '{"count": 120}' && !/Nganh so|Cong nghe/.test(dbq3(`SELECT string_agg(detail::text, ' ') FROM audit_log WHERE action = 'issuer.majors.update' AND actor = '${I.address}'`)));
}

// ---- 145.61 P3o: kiểm khô TIỀN NEO (POST /issuer/batches/check) và tra gộp (POST /entities/by-address) ----
console.log("\n=== v3. POST /issuer/batches/check (kiểm khô tiền neo) ===");
{
  const I = await actor("issuer", "Don vi kiem kho truoc neo"), I2 = await actor("issuer", "Don vi kiem kho khac"), H = await actor("holder", "Nguoi hoc kiem kho");
  const N = 4;
  const start0 = await nextIndex(call, I);
  const b = buildBatch(API, I, H, Array.from({ length: N }, (_, i) => start0 + i));
  const body = (mut) => { const x = { root: b.root, vcType: b.vcType, start: b.indices[0], count: N, items: structuredClone(b.items) }; if (mut) mut(x); return x; };
  const CB = (x, tok = I.token) => call("POST", "/issuer/batches/check", x, tok);
  // Đếm hàng của CHÍNH đơn vị này (CSDL dùng chung với kịch bản khác nên không đếm toàn bảng).
  const snap = () => JSON.stringify([
    dbq3(`SELECT count(*) FROM vc_batches WHERE issuer_address = '${I.address}'`),
    dbq3(`SELECT count(*) FROM credentials WHERE issuer_address = '${I.address}'`),
    dbq3(`SELECT count(*) FROM vc_envelopes WHERE vc_id IN (SELECT vc_id FROM credentials WHERE issuer_address = '${I.address}')`),
    dbq3(`SELECT count(*) FROM audit_log WHERE actor = '${I.address}'`),
    dbq3(`SELECT count(*) FROM vc_batches WHERE merkle_root = '${b.root}'`),
  ]);
  const before = snap();
  const okR = await CB(body());
  check("lô hợp lệ → 200 {ok:true, problems:[]}, đúng 2 khoá", okR.status === 200 && JSON.stringify(okR.data?.data) === '{"ok":true,"problems":[]}', JSON.stringify(okR.data));
  expect("không đăng nhập → 401", await call("POST", "/issuer/batches/check", body()), 401);
  expect("holder → 403 'Yêu cầu vai trò: issuer'", await CB(body(), H.token), 403, /^Yêu cầu vai trò: issuer$/);
  expect("trường lạ ở cấp thân → 400", await CB(body((x) => { x.txHash = rnd(); })), 400, /^Thân yêu cầu không đọc được: json: unknown field "txHash"$/);
  expect("129 mục → 400 'items: cần 1..128 văn bằng'", await CB(body((x) => { x.items = Array.from({ length: 129 }, () => b.items[0]); })), 400, /^items: cần 1\.\.128 văn bằng$/);
  expect("items rỗng → 400 cùng thông điệp", await CB(body((x) => { x.items = []; })), 400, /^items: cần 1\.\.128 văn bằng$/);
  expect("count 0 → 400 'count: phải là số nguyên trong khoảng 1..1024'", await CB(body((x) => { x.count = 0; })), 400, /^count: phải là số nguyên trong khoảng 1\.\.1024$/);
  expect("count 1025 → 400 cùng thông điệp", await CB(body((x) => { x.count = 1025; })), 400, /^count: phải là số nguyên trong khoảng 1\.\.1024$/);
  expect("thiếu count → 400 cùng thông điệp (không coi là 0)", await CB(body((x) => { delete x.count; })), 400, /^count: phải là số nguyên trong khoảng 1\.\.1024$/);
  expect("start âm → 400 'start: phải là số nguyên không âm'", await CB(body((x) => { x.start = -1; })), 400, /^start: phải là số nguyên không âm$/);
  expect("thiếu start → 400 cùng thông điệp", await CB(body((x) => { delete x.start; })), 400, /^start: phải là số nguyên không âm$/);
  expect("start + count > 131072 → 400 'start + count không được vượt quá 131072'", await CB(body((x) => { x.start = 131072 - 3; x.count = 4; })), 400, /^start \+ count không được vượt quá 131072$/);
  expect("gốc sai dạng → 400", await CB(body((x) => { x.root = "0x12"; })), 400, /^root: hash phải là 32 byte \(64 ký tự hex\)$/);
  // Thứ tự rẻ trước đắt sau: dải (400) đứng trước items (400) đứng trước start lệch (409).
  expect("count 0 + 129 mục → 400 count (dải kiểm trước items)", await CB(body((x) => { x.count = 0; x.items = Array.from({ length: 129 }, () => b.items[0]); })), 400, /^count: /);
  expect("129 mục + start lệch → 400 items (hình dạng kiểm trước start lệch 409)", await CB(body((x) => { x.start = start0 + 7; x.items = Array.from({ length: 129 }, () => b.items[0]); })), 400, /^items: cần 1\.\.128 văn bằng$/);
  const wrongStart = (s) => new RegExp(`^Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là ${start0}, không phải ${s}$`);
  expect("start lệch (sau) → 409 'Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là N, không phải S'", await CB(body((x) => { x.start = start0 + 1; })), 409, wrongStart(start0 + 1));
  if (start0 > 0) expect("start lệch (trước, chồng dải) → 409 cùng câu", await CB(body((x) => { x.start = start0 - 1; })), 409, wrongStart(start0 - 1));
  expect("start lệch + mục hỏng → 409 (start kiểm trước từng mục)", await CB(body((x) => { x.start = start0 + 2; x.items[1].contentHash = rnd(); })), 409, wrongStart(start0 + 2));
  // Mục lỗi: index khớp vị trí, vcId khớp, không ghi.
  for (const k of [0, 2, N - 1]) {
    const r = await CB(body((x) => { x.items[k].contentHash = rnd(); }));
    const p = r.data?.data?.problems ?? [];
    check(`mục ${k} hỏng (contentHash sai) → 200 ok:false, đúng 1 vấn đề, problems[0].index == ${k}, vcId khớp, thông điệp 'không dẫn tới gốc'`,
      r.status === 200 && r.data.data.ok === false && p.length === 1 && p[0].index === k && p[0].vcId === b.vcIds[k] && new RegExp(`^items\\[${k}\\] \\(${b.vcIds[k]}\\): lá và bằng chứng Merkle không dẫn tới gốc ${b.root}$`).test(p[0].message), JSON.stringify(r.data?.data).slice(0, 260));
  }
  { const r = await CB(body((x) => { x.items[0].contentHash = rnd(); x.items[3].contentHash = rnd(); }));
    check("hai mục hỏng → gom CẢ HAI: problems.index = [0,3]", JSON.stringify((r.data?.data?.problems ?? []).map((p) => p.index)) === "[0,3]", JSON.stringify(r.data?.data).slice(0, 200)); }
  { const r = await CB(body((x) => { x.items[1].vcId = x.items[0].vcId; }));
    check("vcId trùng → problem index 1 'vcId trùng lặp trong yêu cầu: <vcId>'", r.data?.data?.problems?.[0]?.index === 1 && r.data.data.problems[0].message === `items[1]: vcId trùng lặp trong yêu cầu: ${b.vcIds[0]}`, JSON.stringify(r.data?.data).slice(0, 220)); }
  { const r = await CB(body((x) => { x.items[0].statusIndex = start0 + N; }));
    check("statusIndex ngoài dải [start, start+count) → problem index 0 'nằm ngoài dải'", r.data?.data?.problems?.[0]?.index === 0 && new RegExp(`chỉ số trạng thái ${start0 + N} nằm ngoài dải \\[${start0}, ${start0 + N}\\) của lô$`).test(r.data.data.problems[0].message), JSON.stringify(r.data?.data).slice(0, 220)); }
  expect("statusIndex ngoài 0..131071 → 400 (định dạng mục)", await CB(body((x) => { x.items[0].statusIndex = 131072; })), 400, /statusIndex: phải là số nguyên trong khoảng 0\.\.131071$/);
  // vcId đã tải ở lô khác của đơn vị → problem (409 ở tuyến tải).
  const other = await issueBatch(call, API, I, H, 2);
  check("tiền đề: lô khác của đơn vị đã neo + tải", other.anchor.status === 201 && other.r.status === 201, `HTTP ${other.anchor.status}/${other.r.status}`);
  const start1 = await nextIndex(call, I);
  const c = buildBatch(API, I, H, [start1, start1 + 1], { tweakDoc: (i, d) => (i === 0 ? { ...d, id: other.b.vcIds[0] } : d) });
  { const r = await CB({ root: c.root, vcType: 1, start: start1, count: 2, items: structuredClone(c.items) });
    check("vcId đã tải ở lô khác → 200 ok:false, problems[0].index 0, 'VC này đã được ghi nhận: <vcId>' (cùng câu tuyến tải)", r.status === 200 && r.data?.data?.ok === false && r.data.data.problems?.[0]?.index === 0 && r.data.data.problems[0].message === `VC này đã được ghi nhận: ${other.b.vcIds[0]}`, JSON.stringify(r.data?.data).slice(0, 240)); }
  // Gốc đã ghi nhận → 409 (start đã khớp chỉ số kế tiếp mới).
  expect("gốc Merkle đã đăng ký → 409 'Gốc Merkle này đã được ghi nhận'", await CB({ root: other.b.root, vcType: 1, start: start1, count: 2, items: structuredClone(c.items) }), 409, /^Gốc Merkle này đã được ghi nhận$/);
  expect("gốc đã đăng ký + start lệch → 409 câu start (start kiểm trước gốc)", await CB({ root: other.b.root, vcType: 1, start: start1 + 5, count: 2, items: structuredClone(c.items) }), 409, /^Lô phải bắt đầu đúng chỉ số kế tiếp/);
  // KHÔNG GHI: sau toàn bộ yêu cầu trên, số hàng của đơn vị chỉ đổi do lô `other` (đã neo thật); đối chiếu bằng cách trừ phần của `other`.
  const after = snap();
  const [bB, cB, eB, aB, rB] = JSON.parse(before), [bA, cA, eA, aA, rA] = JSON.parse(after);
  check("ĐẾM HÀNG: vc_batches/credentials/vc_envelopes/audit_log đổi đúng bằng phần lô `other` thật (+1 lô, +2 văn bằng, +2 phong bì, +1 audit); lô kiểm khô không có hàng",
    +bA - +bB === 1 && +cA - +cB === 2 && +eA - +eB === 2 && +aA - +aB === 1 && rB === "0" && rA === "0", `trước ${before} sau ${after}`);
  // Đối chiếu độc lập: kiểm khô thêm nhiều lần KHÔNG đổi số hàng nào nữa.
  const mid = snap();
  for (let i = 0; i < 3; i++) { await CB({ root: c.root, vcType: 1, start: start1, count: 2, items: structuredClone(c.items) }); await CB({ root: c.root, vcType: 1, start: start1, count: 2, items: [] }); }
  check("ĐẾM HÀNG: 6 lần kiểm khô nữa không đổi hàng nào (trước = sau)", snap() === mid, `${mid} → ${snap()}`);
  check("kiểm khô không tiêu chỉ số: nextIndex vẫn = start1", (await nextIndex(call, I)) === start1);
  // Lô của đơn vị khác: kiểm theo chỉ số kế tiếp CỦA NGƯỜI GỌI.
  expect("đơn vị khác dùng start của đơn vị này → 409 theo next của đơn vị khác (0)", await CB({ root: c.root, vcType: 1, start: start1, count: 2, items: structuredClone(c.items) }, I2.token), 409, new RegExp(`kế tiếp là 0, không phải ${start1}$`));
}

console.log("\n=== v3. POST /entities/by-address (tra gộp hồ sơ công khai) ===");
{
  const A = await actor("holder", "Tra gop A"), B = await actor("issuer", "Tra gop B"), C = await actor("holder", "Tra gop C");
  const BA = (body, tok) => call("POST", "/entities/by-address", body, tok);
  const upper = (a) => "0x" + a.slice(2).toUpperCase();
  const ghost = "0x" + "0".repeat(60) + "beef";
  expect("rỗng ({addresses: []}) → 400 'addresses: cần 1..128 địa chỉ'", await BA({ addresses: [] }), 400, /^addresses: cần 1\.\.128 địa chỉ$/);
  expect("thiếu addresses → 400 cùng thông điệp", await BA({}), 400, /^addresses: cần 1\.\.128 địa chỉ$/);
  expect("129 địa chỉ → 400 cùng thông điệp", await BA({ addresses: Array.from({ length: 129 }, (_, i) => "0x" + (i + 1).toString(16).padStart(64, "0")) }), 400, /^addresses: cần 1\.\.128 địa chỉ$/);
  expect("trường lạ → 400", await BA({ addresses: [A.address], foo: 1 }), 400, /^Thân yêu cầu không đọc được: json: unknown field "foo"$/);
  expect("sai dạng ở vị trí 2 → 400 kèm chỉ số 'addresses[2]: địa chỉ ví không hợp lệ'", await BA({ addresses: [A.address, B.address, "khong-phai"] }), 400, /^addresses\[2\]: địa chỉ ví không hợp lệ$/);
  expect("sai dạng ở vị trí 0 → 400 'addresses[0]: …'", await BA({ addresses: ["0xZZ"] }), 400, /^addresses\[0\]: địa chỉ ví không hợp lệ$/);
  { const r = await BA({ addresses: Array.from({ length: 128 }, (_, i) => i === 0 ? A.address : "0x" + (i + 1).toString(16).padStart(64, "0")) });
    check("đúng 128 địa chỉ → 200, 128 mục", r.status === 200 && r.data?.data?.items?.length === 128, `HTTP ${r.status} n=${r.data?.data?.items?.length}`); }
  const r = await BA({ addresses: [A.address, upper(A.address), B.address, ghost, "0xbeef", C.address, A.address] });
  const it = r.data?.data?.items ?? [];
  check("trùng (hoa/thường, độ dài hex, lặp) gộp: 7 địa chỉ vào → 4 mục theo thứ tự xuất hiện đầu [A, B, ghost, C]", r.status === 200 && JSON.stringify(it.map((x) => x.address)) === JSON.stringify([A.address, B.address, ghost, C.address]), JSON.stringify(it.map((x) => x.address)));
  check("đúng 2 khoá ở thân: {items}", JSON.stringify(Object.keys(r.data?.data ?? {})) === '["items"]');
  check("địa chỉ không có → mục có address chuẩn hoá 64 hex, mọi trường khác null",
    JSON.stringify(it[2]) === JSON.stringify({ id: null, address: ghost, public_key_hex: null, did: null, role: null, label: null, email: null, created_at: null, updated_at: null }), JSON.stringify(it[2]));
  for (const [tag, x, a] of [["A", it[0], A], ["B", it[1], B], ["C", it[3], C]]) {
    const single = await call("GET", `/entities/by-address/${a.address}`);
    check(`mục ${tag} khớp từng khoá với GET /entities/by-address/{address} (kể cả label null, email null, role)`, single.status === 200 && canonical(x) === canonical(single.data.data) && x.label === null && x.email === null && x.role === a.role && x.did === a.did, `gộp ${canonical(x)} | đơn ${canonical(single.data?.data)}`.slice(0, 600));
  }
  check("đối chiếu độc lập bằng SQL: role của B trong CSDL = issuer, khoá công khai khớp", dbq3(`SELECT role || ':' || public_key_hex FROM entities WHERE address = '${B.address}'`) === `issuer:${it[1].public_key_hex}`);
  expect("không cần đăng nhập (như tuyến đơn), có token vẫn 200", await BA({ addresses: [A.address] }, A.token), 200);
}

// Phát hiện lô lạ (docs/API.md "Phát hiện lô lạ"): hợp đồng khi KHÔNG quét (profile offline). Quét thật, cảnh báo, lọc đơn vị:
// tests/api/chain-watch.mjs.
console.log("\n=== A1. Cảnh báo lô lạ: quyền, tham số, hình dạng khi không quét ===");
{
  const AD = await actor("admin", "Quan tri lo la"), I = await actor("issuer", "Don vi lo la"), H = await actor("holder", "Nguoi hoc lo la");
  const mine = await issueBatch(call, API, I, H, 2);
  const a = await call("GET", "/admin/chain-alerts", null, AD.token);
  check('tuyến quản trị khi không quét: 200, data đúng {items: [], scannedAt: null, status: "offline"}', a.status === 200 && canonical(a.data.data) === canonical({ status: "offline", scannedAt: null, items: [] }), `HTTP ${a.status} ${JSON.stringify(a.data?.data ?? a.data).slice(0, 160)}`);
  const i = await call("GET", "/issuer/chain-alerts", null, I.token);
  const d = i.data?.data ?? {};
  check("tuyến đơn vị: thêm indexedRoots [{root, anchoredAt}] của chính mình ở mọi status", i.status === 200 && JSON.stringify(Object.keys(d).sort()) === '["indexedRoots","items","scannedAt","status"]'
    && d.status === "offline" && d.items.length === 0 && d.indexedRoots.length === 1 && d.indexedRoots[0].root === mine.b.root
    && JSON.stringify(Object.keys(d.indexedRoots[0]).sort()) === '["anchoredAt","root"]' && !Number.isNaN(Date.parse(d.indexedRoots[0].anchoredAt)), `HTTP ${i.status} ${JSON.stringify(d).slice(0, 200)}`);
  const other = await actor("issuer", "Don vi chua cap lo la");
  const e = await call("GET", "/issuer/chain-alerts", null, other.token);
  check("đơn vị chưa cấp lô nào: indexedRoots là mảng rỗng, không phải null", e.status === 200 && JSON.stringify(e.data.data.indexedRoots) === "[]", JSON.stringify(e.data?.data));
  for (const p of ["/admin/chain-alerts", "/issuer/chain-alerts"]) expect(`${p} không đăng nhập → 401`, await call("GET", p), 401);
  expect("người thường → tuyến quản trị 403", await call("GET", "/admin/chain-alerts", null, H.token), 403);
  expect("người thường → tuyến đơn vị 403", await call("GET", "/issuer/chain-alerts", null, H.token), 403);
  expect("đơn vị cấp → tuyến quản trị 403", await call("GET", "/admin/chain-alerts", null, I.token), 403);
  expect("quản trị viên → tuyến đơn vị 403", await call("GET", "/issuer/chain-alerts", null, AD.token), 403);
  expect("tham số lạ (quản trị) → 400 'Tham số không được nhận: x'", await call("GET", "/admin/chain-alerts?x=1", null, AD.token), 400, /^Tham số không được nhận: x$/);
  expect("tham số lạ (đơn vị, cố chọn đơn vị khác) → 400 'Tham số không được nhận: issuer'", await call("GET", `/issuer/chain-alerts?issuer=${other.address}`, null, I.token), 400, /^Tham số không được nhận: issuer$/);
  expect("quyền kiểm trước tham số: người thường + tham số lạ → 403", await call("GET", "/admin/chain-alerts?x=1", null, H.token), 403);
}

// Vòi phí giao dịch (docs/API.md "Vòi phí giao dịch"). Profile offline không đặt GAS_TAP_KEY ⇒ vòi tắt: ca 200/409/hạn mức nằm ở
// bước kiểm thật của dịch vụ (Go unit + e2e `tests/e2e-ui/phase1.mjs` ca 2.1 có vòi bật bằng khoá thử ngẫu nhiên); ở đây chỉ hợp đồng không cần chuỗi.
console.log("\n=== v3. Vòi phí giao dịch: hình dạng, thứ tự kiểm, vòi tắt ===");
{
  const G = await actor("holder", "Nguoi hoc voi gas");
  const h = await call("GET", "/health");
  const tap = h.data?.data?.gasTap;
  check("/health: gasTap có đúng 3 khoá {amountOctas, enabled, minBalanceOctas}, không có địa chỉ ví vòi",
    h.status === 200 && JSON.stringify(Object.keys(tap ?? {}).sort()) === '["amountOctas","enabled","minBalanceOctas"]' && !/0x[0-9a-f]{40,}|address/i.test(JSON.stringify(h.data)), JSON.stringify(tap));
  check("/health: vòi tắt ⇒ enabled=false, amountOctas và minBalanceOctas là số nguyên ≥ 0",
    tap?.enabled === false && Number.isInteger(tap?.amountOctas) && tap.amountOctas >= 0 && Number.isInteger(tap?.minBalanceOctas) && tap.minBalanceOctas >= 0, JSON.stringify(tap));
  const DRIP_OFF = /^Dịch vụ chưa bật cấp phí giao dịch; hãy xin token ở trang faucet của Aptos testnet rồi thử lại$/;
  const drip = (b, t) => call("POST", "/gas/drip", b, t);
  expect("1. không JWT → 401 (kể cả khi thân hợp lệ)", await drip({}), 401);
  expect("1b. không JWT + thân có trường lạ → 401, không phải 400 (JWT kiểm trước thân)", await drip({ to: G.address }), 401);
  expect("1c. JWT sai chữ ký → 401", await drip({}, G.token.slice(0, -2) + (G.token.endsWith("AA") ? "BB" : "AA")), 401);
  expect("2. thân có trường lạ `to` → 400 'Thân yêu cầu không đọc được' (không có ô người nhận)", await drip({ to: G.address }, G.token), 400, /^Thân yêu cầu không đọc được/);
  expect("2b. thân có trường lạ `amount` → 400", await drip({ amount: 1 }, G.token), 400, /^Thân yêu cầu không đọc được/);
  expect("2c. thân có cả `address` + `amount` → 400, thân kiểm TRƯỚC 'vòi tắt'", await drip({ address: G.address, amount: 1 }, G.token), 400, /^Thân yêu cầu không đọc được/);
  expect("3. vòi tắt, thân {} → 503 đúng nguyên văn", await drip({}, G.token), 503, DRIP_OFF);
  const raw = await fetch(API + "/gas/drip", { method: "POST", headers: { authorization: "Bearer " + G.token } });
  check("3b. vòi tắt, thân rỗng (không có thân) → 503 đúng nguyên văn", raw.status === 503 && DRIP_OFF.test((await raw.json()).error ?? ""), `HTTP ${raw.status}`);
  check("3c. 503 không mang trường mã: phong bì đúng 4 khoá {success,data,error,timestamp}, data null", await (async () => { const r = await drip({}, G.token); return JSON.stringify(Object.keys(r.data).sort()) === '["data","error","success","timestamp"]' && r.data.success === false && r.data.data === null; })());
  const rows503 = dbqEarly(`SELECT count(*) FROM gas_drips WHERE address = '${G.address}'`);
  check("CSDL: các lần bị từ chối không để lại hàng gas_drips (không giữ chỗ hạn mức)", rows503 === "0", `gas_drips=${rows503}`);
}

// Đặt CUỐI bộ: lô 1024 làm đơn vị này đứng đầu top 5 (R143 B1 tính số cần cấp thêm theo đơn vị đứng đầu hiện có).
console.log("\n=== v3. Lô 1024 và tải theo cụm ≤ 128 ===");
{
  const I = await actor("issuer", "Don vi lo 1024 v3"), H = await actor("holder", "Nguoi hoc lo 1024 v3");
  const big = buildBatch(API, I, H, await nextRange(call, I, 1025));
  expect("count 1025 (vượt lô tối đa) → 400 'count: phải là số nguyên trong khoảng 1..1024'", await call("POST", "/issuer/batches", anchorBody(big), I.token), 400, /^count: phải là số nguyên trong khoảng 1\.\.1024$/);
  const full = await issueBatch(call, API, I, H, 1024);
  check("lô 1024 văn bằng: neo 201 + tải 8 cụm × 128, tổng inserted 1024", full.anchor.status === 201 && full.uploads.length === 8 && full.uploads.every((u) => u.status === 201 && u.data.data.inserted === 128) && full.r.data?.data?.inserted === 1024,
    `anchor ${full.anchor.status}, ${full.uploads.length} cụm, inserted ${full.r.data?.data?.inserted}`);
  check("CSDL: đủ 1024 văn bằng, status_index liên tục 0..1023", dbq3(`SELECT count(*) || ':' || min(status_index) || ':' || max(status_index) FROM credentials WHERE merkle_root = '${full.b.root}'`) === "1024:0:1023");
  const nx = (await call("GET", "/issuer/status-list/next", null, I.token)).data?.data?.nextIndex;
  check("nextIndex sau lô 1024 = 1024", nx === 1024, `nextIndex=${nx}`);
  const lst = (await call("GET", "/issuer/batches", null, I.token)).data?.data?.items?.[0];
  check("danh sách lô: count 1024, received 1024", lst?.count === 1024 && lst.received === 1024, `count=${lst?.count} received=${lst?.received}`);
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` + (failed.length ? `  — ${failed.length} FAIL` : "  — hợp đồng API của backend Go đúng"));
process.exit(failed.length ? 1 : 0);
