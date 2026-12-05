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
import { seedRole } from "../lib/seed.mjs";
import { fakeShareBlob } from "../lib/envelope.mjs";
import { issueBatch, plainVp, fakeTx, canonical, sha3 } from "../lib/v2.mjs";
import { guardBases } from "../lib/guard.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE;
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

console.log("\n=== GD5 E2. Đối soát khi offline ===");
expect("GET /admin/reconcile (offline) → 409 'Đối soát cần chế độ on-chain'", await call("GET", "/admin/reconcile", null, who.admin.token), 409, /^Đối soát cần chế độ on-chain$/);

console.log("\n=== 59.2. Bản trình bày phải có 1–20 văn bằng ===");
{
  const issuer = await actor("issuer", "Truong kiem thu hop dong API");
  const holder = await actor("holder", "Sinh vien kiem thu hop dong API");
  for (const a of [issuer, holder]) {
    const doc = { "@context": ["https://www.w3.org/ns/did/v1"], id: a.did };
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
  const other = { type: "VNUDelegationCredentialX", name: "khong phai chung thu", subject: issuerAddr };
  expect("GET /approvals/{cid} của JSON khác type → 404", await call("GET", `/approvals/${await pin(other, "other")}`), 404, NOAPP);
  const notype = { name: "thieu type", subject: issuerAddr };
  expect("GET /approvals/{cid} của JSON không có type → 404", await call("GET", `/approvals/${await pin(notype, "notype")}`), 404, NOAPP);
  const unpinned = "b" + "a2".repeat(29);
  check("CID thử đúng dạng CIDv1", /^b[a-z2-7]{58}$/.test(unpinned));
  expect("GET /approvals/{cid} CID đúng dạng nhưng chưa ghim → 404", await call("GET", `/approvals/${unpinned}`), 404, NOAPP);
  expect("GET /approvals/abc (sai dạng) → 400", await call("GET", "/approvals/abc"), 400, /^cid: CID không đúng định dạng IPFS$/);
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` + (failed.length ? `  — ${failed.length} FAIL` : "  — hợp đồng API của backend Go đúng"));
process.exit(failed.length ? 1 : 0);
