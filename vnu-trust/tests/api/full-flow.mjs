// PROFILE: offline
// Kiểm thử TOÀN BỘ LUỒNG NGHIỆP VỤ từ đầu đến cuối.
// Chạy được cả phần GHI nhờ VERIFY_ONCHAIN=false (không cần giao dịch thật).
//   API_BASE=http://localhost:4011/api node api/full-flow.mjs
import { ed25519 } from "@noble/curves/ed25519";
import { seedRole } from "../lib/seed.mjs";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomUUID, createHash } from "node:crypto";
import { fakeShareBlob } from "../lib/envelope.mjs";
import { issueBatch, buildBatch, anchorBody, itemsBody, nextRange, plainVp, disclose } from "../lib/batch-builder.mjs";
import { didDoc as didDocOf } from "../lib/did-doc.mjs";
import { guardBases } from "../lib/guard.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE; // bat buoc dat ro (guardBases)
const results = [];
const check = (n, ok, d = "") => { results.push({ n, ok }); console.log(`${ok ? "  PASS" : "  FAIL"}  ${n}${d ? "  → " + d : ""}`); };
const hex = (b) => "0x" + Array.from(b).map(x => x.toString(16).padStart(2, "0")).join("");
const fakeTx = () => "0x" + createHash("sha256").update(randomUUID()).digest("hex");
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]"
  : "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const sha3 = (v) => hex(sha3_256(new TextEncoder().encode(typeof v === "string" ? v : canon(v))));

async function call(m, p, b, t) {
  const r = await fetch(API + p, { method: m,
    headers: { ...(b ? {"content-type":"application/json"} : {}), ...(t ? {authorization:"Bearer "+t} : {}) },
    body: b ? JSON.stringify(b) : undefined });
  const x = await r.text(); let d; try { d = JSON.parse(x); } catch { d = x.slice(0,300); }
  return { status: r.status, data: d };
}

async function actor(role, label) {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0x00])));
  const did = `did:vnu:${address}`;
  const reg = await call("POST", "/entities/register", { address, publicKeyHex: hex(pub), did, label });
  if (reg.status !== 201) throw new Error(`đăng ký ${role}: ${JSON.stringify(reg.data)}`);
  if (role !== "holder") seedRole(address, role); // DESIGN_ROLE_UNIFY: dang ky luon la holder; vai tro offline gieo vao CSDL test
  const ch = await call("POST", "/auth/challenge", { address });
  const sig = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
  const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature: sig });
  if (vf.status !== 200) throw new Error(`đăng nhập ${role}: ${JSON.stringify(vf.data)}`);
  return { priv, pub, address, did, token: vf.data.data.token, sign: (m) => hex(ed25519.sign(new TextEncoder().encode(m), priv)) };
}

console.log(`\n### Backend: ${API}\n`);
console.log("=== 1. Thiết lập các vai trò ===");
const issuer = await actor("issuer", "Trường ĐH Công nghệ");
const holder = await actor("holder", "Nguyễn Văn A");
const verifier = await actor("verifier", "Công ty ABC");
const admin = await actor("admin", "Phòng Đào tạo");
check("Tạo 4 vai trò và đăng nhập", [issuer, holder, verifier, admin].every(a => a.token));

console.log("\n=== 2. Đăng ký DID cho holder ===");
const didDoc = didDocOf(holder.did, holder.pub);
const pin1 = await call("POST", "/ipfs/pin", { json: didDoc, name: "did-doc" }, holder.token);
check("Ghim DID Document lên IPFS", pin1.status === 201, pin1.data?.data?.cid?.slice(0, 24) + "…");
const didSave = await call("POST", "/did/save", {
  did: holder.did, documentCid: pin1.data.data.cid, documentHash: sha3(didDoc),
  docJson: didDoc, txHash: fakeTx(),
}, holder.token);
check("Lưu DID (kèm kiểm hash khớp nội dung)", didSave.status === 201);
const resolve = await call("GET", `/did/resolve?did=${encodeURIComponent(holder.did)}`);
check("Resolve DID công khai", resolve.status === 200 && resolve.data.data.did === holder.did,
  `nguồn: ${resolve.data?.data?.source}, toàn vẹn: ${resolve.data?.data?.integrityOk}`);

console.log("\n=== 3. Issuer cấp văn bằng (gói v2: lô Merkle + phong bì trong CSDL) ===");
// Gói v2: chuỗi chỉ giữ GỐC Merkle của lô + bit trạng thái; holder/CID/hash từng VC không lên chuỗi.
// Phong bì mã hoá nằm trong bảng vc_envelopes (không còn IPFS), đọc qua tuyến có xác thực.
const { b: batch, r: issue } = await issueBatch(call, API, issuer, holder, 1, {
  selective: true, fields: { "vnu:studentId": "21020123", "vnu:degreeName": "Cử nhân Công nghệ thông tin", "vnu:faculty": "Trường ĐH Công nghệ", "vnu:classification": "Giỏi" },
});
const vcId = batch.vcIds[0];
const vc = batch.docs[0];
check("Issuer cấp lô 1 VC (gốc Merkle + chữ ký + phong bì)", // v3: hai bước (neo lô rồi tải phong bì); phản hồi tổng hợp của bước 2 là {root, inserted, unchanged}
  issue.status === 201 && issue.data?.data?.inserted === 1 && issue.data?.data?.unchanged === 0 && issue.data?.data?.root === batch.root,
  `HTTP ${issue.status} ${issue.status !== 201 ? JSON.stringify(issue.data).slice(0,160) : ""}`);
// Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D3): /holder/credentials/:id/envelope đã bỏ; holder lấy phong bì ở hộp thư công khai theo thẻ.
// Đặc tả đổi 03/12/2026 (A1, .run/agent/89-spec.md S1): GET /inbox/{tag} bỏ; mở bằng POST /inbox/open-batch kèm ackSecret.
// envRes giữ hình dạng cũ {status, data:{data:{envelope, meta}}} để các phép kiểm bên dưới không đổi.
const openRes = await call("POST", "/inbox/open-batch", { items: [{ tag: batch.seals[0].inboxTag, ackSecret: batch.seals[0].ackSecret }] });
const envRes = { status: openRes.status, data: { data: openRes.data?.data?.items?.[0] } };
check("P3: phong bì ở hộp thư (mở theo thẻ + ackSecret) là bản mã — không lộ mã SV, tên văn bằng",
  envRes.status === 200 && envRes.data?.data?.status === "ok" && envRes.data?.data?.envelope?.aad === `vnu-vc:${sha3(vcId)}` && !/21020123|Công nghệ/.test(JSON.stringify(envRes.data)), `HTTP ${envRes.status}`);
check("GĐ4: phong bì không chứa địa chỉ/DID người nhận",
  !JSON.stringify(envRes.data).includes(holder.address) && !JSON.stringify(envRes.data).includes(holder.did));
check("P3: máy chủ không lưu và không trả nội dung văn bằng dạng rõ",
  issue.data?.data && !("vc_json" in issue.data.data) && !JSON.stringify(issue.data.data).includes("21020123"));
// Lô kế tiếp (chỉ số mới) để thử các thân sai; mỗi thân hỏng bị từ chối ĐÚNG bước đang kiểm.
// v3: lô kế tiếp phải đăng ký (bước 1) rồi mới thử các thân tải (bước 2) sai; chỉ số liên tục từ nextIndex.
const b2 = buildBatch(API, issuer, holder, await nextRange(call, issuer, 1));
const anchor2 = await call("POST", "/issuer/batches", anchorBody(b2, fakeTx()), issuer.token);
check("v3: neo lô kế tiếp (bước 1) → 201 {root, start, count}", anchor2.status === 201 && anchor2.data?.data?.root === b2.root && anchor2.data?.data?.start === b2.indices[0] && anchor2.data?.data?.count === 1, `HTTP ${anchor2.status} ${anchor2.data?.error ?? ""}`);
const up2 = (mut) => call("POST", `/issuer/batches/${b2.root}/items`, itemsBody(b2, 0, 1, mut), issuer.token);
const withV1 = await up2((body) => { body.items[0].vcJson = b2.docs[0]; });
check("P3: gửi kèm vcJson dạng rõ → 400 (trường lạ)", withV1.status === 400 && /unknown field "vcJson"/.test(String(withV1.data?.error)), `HTTP ${withV1.status} ${withV1.data?.error}`);
const withOld = await up2((body) => { body.items[0].ipfsCid = "b" + "a".repeat(58); body.items[0].onChainVcId = 7; });
check("Gói v2: trường của gói v1 (ipfsCid, onChainVcId) → 400 (trường lạ)", withOld.status === 400 && /unknown field "(ipfsCid|onChainVcId)"/.test(String(withOld.data?.error)), `HTTP ${withOld.status} ${withOld.data?.error}`);
const plainEnv = await up2((body) => { body.items[0].envelope = b2.docs[0]; });
check("P3: 'phong bì' là văn bằng DẠNG RÕ (không phải phong bì) → 400",
  plainEnv.status === 400 && String(plainEnv.data?.error).includes("hong bì"), `HTTP ${plainEnv.status} ${plainEnv.data?.error}`);
// v3: tải lại cùng (gốc, chỉ số, vcId, contentHash) → 200 không đổi; khác nội dung → 409; neo lại cùng gốc → 409.
const up2ok = await up2();
check("v3: tải phong bì hợp lệ → 201 {inserted: 1}", up2ok.status === 201 && up2ok.data?.data?.inserted === 1, `HTTP ${up2ok.status} ${up2ok.data?.error ?? ""}`);
const dup = await up2();
check("v3: tải lại đúng phần đã tải → 200 không đổi {inserted: 0, unchanged: 1}", dup.status === 200 && dup.data?.data?.inserted === 0 && dup.data?.data?.unchanged === 1, `HTTP ${dup.status} ${JSON.stringify(dup.data?.data)}`);
const reanchor = await call("POST", "/issuer/batches", anchorBody(batch, fakeTx()), issuer.token);
check("Neo lại đúng lô đã đăng ký → 409 'Gốc Merkle này đã được ghi nhận'", reanchor.status === 409 && /^Gốc Merkle này đã được ghi nhận/.test(String(reanchor.data?.error)), `HTTP ${reanchor.status} ${reanchor.data?.error}`);

const stats1 = await call("GET", "/issuer/stats", null, issuer.token);
// v3: lô kế tiếp (b2) giờ được tải thật ở trên nên có 2 văn bằng đang hiệu lực (trước đây b2 bị từ chối, chỉ còn 1).
check("Thống kê issuer đúng", stats1.data?.data?.active === 2, JSON.stringify(stats1.data?.data));

// Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D3): GET /holder/credentials đã bỏ (két nằm trên thiết bị holder);
// phần "meta" (chỉ số trạng thái + gốc Merkle + bằng chứng) lấy từ POST /inbox/open-batch.
const wallet = await call("GET", "/holder/credentials", null, holder.token);
check("GĐ4: GET /holder/credentials đã bỏ → 404 'Không có tuyến'", wallet.status === 404 && /Không có tuyến/.test(JSON.stringify(wallet.data)), `HTTP ${wallet.status}`);
const meta = envRes.data?.data?.meta;
check("Hộp thư trả meta: chỉ số trạng thái + gốc Merkle + bằng chứng, không còn ipfs_cid/on_chain_vc_id",
  meta?.vcId === vcId && meta.statusIndex === batch.indices[0] && meta.merkleRoot === batch.root && Array.isArray(meta.merkleProof)
  && !("ipfsCid" in meta) && !("onChainVcId" in meta), JSON.stringify(meta ?? null).slice(0, 120));

console.log("\n=== 4. Holder tạo bản trình bày và chia sẻ ===");
// Tiết lộ chọn lọc: người học chỉ đưa tên văn bằng và xếp loại, giấu mã sinh viên và khoa.
const shown = disclose(vc, ["vnu:degreeName", "vnu:classification"]);
check("Bản trình bày không chứa thuộc tính bị giấu", !/21020123|vnu:studentId|vnu:faculty|Trường ĐH/.test(JSON.stringify(shown)) && /Giỏi/.test(JSON.stringify(shown)));
const vp = { "@context": ["https://www.w3.org/2018/credentials/v1"], type: ["VerifiablePresentation"],
  holder: holder.did, verifiableCredential: [shown], created: new Date().toISOString() };
// P3: IPFS chỉ giữ bản trình bày ĐÃ MÃ HOÁ; khoá nằm trong fragment liên kết, trình
// duyệt người xác minh giải mã rồi gửi bản rõ `vp` lên tuyến xác minh.
// GD3 (DESIGN_HOLDER_CUSTODY C4): than chia se mang `blob` (khong con ghim IPFS / ipfsCid).
const vpId = `urn:uuid:${randomUUID()}`;
const vpRes = await call("POST", "/holder/presentations", {
  vpId, verifierDid: null, blob: fakeShareBlob(),
  vpHash: sha3(vp), proofValue: holder.sign(canon(vp)), challenge: null, ttlSeconds: 3600,
}, holder.token);
check("Tạo VP + liên kết chia sẻ", vpRes.status === 201 && !!vpRes.data?.data?.share?.token);
const token = vpRes.data?.data?.share?.token;

if (!token) {
  check("DỪNG: không có liên kết chia sẻ, các bước sau không chạy được", false,
    JSON.stringify(vpRes.data).slice(0, 200));
  const f = results.filter(r => !r.ok);
  console.log(`\n${results.length - f.length}/${results.length} PASS — ${f.length} FAIL`);
  process.exit(1);
}
const preview = await call("GET", `/verify/share/${token}`);
check("Bên xác minh mở được liên kết (công khai)", preview.status === 200 && !("vcIds" in preview.data.data));

console.log("\n=== 5. Xác minh đầy đủ 7 bước ===");
const noVp = await call("POST", `/verify/share/${token}`);
check("P3: xác minh không kèm bản trình bày đã giải mã → 400", noVp.status === 400, `HTTP ${noVp.status}`);
const report = await call("POST", `/verify/share/${token}`, { vp });
check("Chạy được quy trình xác minh", report.status === 200);
if (report.data?.data?.checks) {
  for (const c of report.data.data.checks) {
    console.log(`       ${c.passed ? "✓" : "✗"} ${c.name}: ${c.detail}`);
  }
}
check("Chữ ký của holder được xác minh đúng",
  report.data?.data?.checks?.find(c => c.name.includes("Chữ ký"))?.passed === true);
check("Toàn vẹn nội dung VP khớp",
  report.data?.data?.checks?.find(c => c.name.includes("Toàn vẹn"))?.passed === true);
check("Văn bằng lộ 2/4 thuộc tính: bước thuộc tính ĐẠT, kết quả hợp lệ",
  report.data?.data?.checks?.find(c => c.name === "Thuộc tính được tiết lộ khớp văn bằng")?.passed === true && report.data?.data?.overallValid === true);

// C2 (quyết định 13/11/2026): thu hồi đơn vị cấp KHÔNG làm văn bằng họ đã cấp mất hiệu
// lực — bước 6 chỉ còn là CẢNH BÁO. Trước đây bước này làm cả kết quả "không hợp lệ".
console.log("\n=== 5b. Thu hồi đơn vị cấp không làm văn bằng mất hiệu lực (C2) ===");
const revIss = await call("POST", `/admin/authority/issuers/${issuer.address}/status`,
  { status: "revoked", reasonCode: 7, txHash: fakeTx() }, admin.token);
check("Admin thu hồi quyền của đơn vị cấp", revIss.status === 200, `${revIss.status} ${JSON.stringify(revIss.data?.error ?? "")}`);
const c2 = await call("POST", `/verify/share/${token}`, { vp });
const step6 = c2.data?.data?.checks?.find((c) => c.name.includes("Đơn vị cấp"));
check("Bước 6 báo đơn vị không còn được tin cậy, dưới dạng CẢNH BÁO",
  step6?.passed === false && step6?.advisory === true, JSON.stringify(step6));
check("Văn bằng của đơn vị bị thu hồi VẪN hợp lệ cho tới khi được xem xét",
  c2.data?.data?.overallValid === true, `overallValid=${c2.data?.data?.overallValid}`);
const reIss = await call("POST", "/admin/authority/issuers",
  { address: issuer.address, vcTypeMask: 1, expiresAt: 0, txHash: fakeTx() }, admin.token);
check("Cấp lại đơn vị để các bước sau chạy tiếp", reIss.status === 201, `${reIss.status} ${JSON.stringify(reIss.data?.error ?? "")}`);

// 137.5 #1: bước "Văn bằng trong thời hạn hiệu lực" (không advisory) kiểm trên CHÍNH bản văn bằng trong VP, sau bước 5.
console.log("\n=== 5c. Thời hạn hiệu lực của văn bằng (validFrom / validUntil / hết hạn theo CSDL) ===");
const TIMEN = "Văn bằng trong thời hạn hiệu lực";
const timeStep = (rep) => rep?.checks?.find((c) => c.name === TIMEN);
const ts0 = timeStep(report.data?.data);
check("VC hợp lệ: bước 'Văn bằng trong thời hạn hiệu lực' có mặt, ĐẠT, không advisory, detail '1/1 trong thời hạn'",
  ts0?.passed === true && !ts0?.advisory && ts0?.detail === "1/1 trong thời hạn", JSON.stringify(ts0));
const names0 = report.data?.data?.checks?.map((c) => c.name) ?? [];
check("bước thời hạn nằm ngay sau bước 'Tất cả chứng chỉ còn hiệu lực'", names0.indexOf(TIMEN) === names0.indexOf("Tất cả chứng chỉ còn hiệu lực") + 1 && names0.indexOf(TIMEN) > 0, JSON.stringify(names0));
const dayMs = 86_400_000;
// Cấp một VC với o (tweakDoc / itemExpiresAt…), gói vào VP mới, tạo liên kết rồi xác minh; trả { vcId, rep }.
async function verifyTimed(o) {
  const { b: bt, r: it } = await issueBatch(call, API, issuer, holder, 1, o);
  if (it.status !== 201) return { vcId: bt.vcIds[0], issue: it, rep: null };
  // Cho theo DONG HO TUONG toi khi han da qua it nhat 1,5 s: dong ho WSL co luc lui ~0,6..1,25 s nen cho mot khoang co dinh la khong du.
  if (o.waitMs) while (Date.now() < Date.parse(o.itemExpiresAt) + 1500) await new Promise((r) => setTimeout(r, 200));
  const vpT = { "@context": ["https://www.w3.org/2018/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [bt.docs[0]], created: new Date().toISOString() };
  const sh = await call("POST", "/holder/presentations", { vpId: `urn:uuid:${randomUUID()}`, verifierDid: null, blob: fakeShareBlob(), vpHash: sha3(vpT), proofValue: holder.sign(canon(vpT)), challenge: null, ttlSeconds: 3600 }, holder.token);
  const tk = sh.data?.data?.share?.token;
  const rp = tk ? await call("POST", `/verify/share/${tk}`, { vp: vpT }) : sh;
  return { vcId: bt.vcIds[0], issue: it, rep: rp.data?.data };
}
const timeCase = async (label, o, wantPass, wantDetail) => {
  const x = await verifyTimed(o);
  const st = timeStep(x.rep);
  check(`5c ${label}`, !!x.rep && st?.passed === wantPass && !st?.advisory && st?.detail === wantDetail(x.vcId) && (wantPass ? true : x.rep.overallValid === false),
    x.rep ? `${JSON.stringify(st)} overall=${x.rep.overallValid}` : `không dựng được: HTTP ${x.issue?.status} ${JSON.stringify(x.issue?.data?.error ?? x.issue?.data).slice(0, 120)}`);
  return x;
};
const iso = (ms) => new Date(Date.now() + ms).toISOString();
const okC = await timeCase("validUntil ở tương lai → đạt, overallValid=true", { expiresAt: iso(dayMs) }, true, () => "1/1 trong thời hạn");
check("5c VC trong hạn: overallValid=true", okC.rep?.overallValid === true, `overall=${okC.rep?.overallValid} ${JSON.stringify(okC.rep?.checks?.filter((c) => !c.passed))}`);
await timeCase("validFrom ở tương lai → ĐỎ 'chưa tới ngày hiệu lực', overallValid=false", { tweakDoc: (i, d) => ({ ...d, validFrom: iso(dayMs) }) }, false, (id) => `0/1 trong thời hạn — chưa tới ngày hiệu lực: ${id}`);
await timeCase("thiếu validFrom → ĐỎ 'chưa tới ngày hiệu lực'", { tweakDoc: (i, d) => { const { validFrom: _v, ...r } = d; return r; } }, false, (id) => `0/1 trong thời hạn — chưa tới ngày hiệu lực: ${id}`);
await timeCase("validFrom sai định dạng → ĐỎ 'chưa tới ngày hiệu lực'", { tweakDoc: (i, d) => ({ ...d, validFrom: "hom qua" }) }, false, (id) => `0/1 trong thời hạn — chưa tới ngày hiệu lực: ${id}`);
await timeCase("validUntil ở quá khứ → ĐỎ 'hết hạn'", { tweakDoc: (i, d) => ({ ...d, validUntil: iso(-dayMs) }) }, false, (id) => `0/1 trong thời hạn — hết hạn: ${id}`);
await timeCase("validUntil = null (có khoá) → ĐỎ 'hết hạn'", { tweakDoc: (i, d) => ({ ...d, validUntil: null }) }, false, (id) => `0/1 trong thời hạn — hết hạn: ${id}`);
await timeCase("validUntil sai định dạng → ĐỎ 'hết hạn'", { tweakDoc: (i, d) => ({ ...d, validUntil: "xxx" }) }, false, (id) => `0/1 trong thời hạn — hết hạn: ${id}`);
await timeCase("validUntil dạng ngày thuần ở quá khứ (YYYY-MM-DD) → ĐỎ 'hết hạn'", { tweakDoc: (i, d) => ({ ...d, validUntil: "2020-01-01" }) }, false, (id) => `0/1 trong thời hạn — hết hạn: ${id}`);
// Trạng thái 'expired' theo CSDL (hạn của hàng gửi lên ở quá khứ) làm bước đỏ dù bản trình bày còn validUntil ở tương lai.
// (API từ chối expiresAt <= thời điểm cấp nên đặt hạn +2,5 s rồi chờ qua hạn.)
await timeCase("hạn theo CSDL đã qua (expiresAt hàng +2,5 s, chờ 3,5 s), bản VP còn validUntil tương lai → ĐỎ 'hết hạn'",
  { tweakDoc: (i, d) => ({ ...d, validUntil: iso(dayMs) }), itemExpiresAt: iso(2500), waitMs: 3500 }, false, (id) => `0/1 trong thời hạn — hết hạn: ${id}`);

// Không có văn bằng nào có `id` chuỗi (ids rỗng) thì bước KHÔNG được đạt "cho có" (0/0): đỏ, detail '0/0 trong thời hạn'.
{
  const { b: bn, r: itn } = await issueBatch(call, API, issuer, holder, 1);
  const { id: _id, ...noId } = bn.docs[0];
  const vpN = { "@context": ["https://www.w3.org/2018/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [noId], created: new Date().toISOString() };
  const shN = await call("POST", "/holder/presentations", { vpId: `urn:uuid:${randomUUID()}`, verifierDid: null, blob: fakeShareBlob(), vpHash: sha3(vpN), proofValue: holder.sign(canon(vpN)), challenge: null, ttlSeconds: 3600 }, holder.token);
  const repN = (await call("POST", `/verify/share/${shN.data?.data?.share?.token}`, { vp: vpN })).data?.data;
  const stN = timeStep(repN);
  check("5c VC không có id (ids rỗng) → bước thời hạn ĐỎ 'Văn bằng ... 0/0 trong thời hạn' (không đạt cho có)",
    itn.status === 201 && stN?.passed === false && stN?.detail === "0/0 trong thời hạn" && repN?.overallValid === false, JSON.stringify(stN));
}

const record = await call("POST", `/verify/share/${token}/record`, { vp }, verifier.token);
check("Verifier lưu kết quả vào lịch sử", record.status === 200);
const hist = await call("GET", "/verify/history", null, verifier.token);
check("Verifier xem được lịch sử", hist.status === 200 && hist.data.data.length >= 1);

console.log("\n=== 6. Thu hồi và hệ quả dây chuyền ===");
const revoke = await call("POST", `/issuer/credentials/${vcId}/revoke`,
  { reasonCode: 2, txHash: fakeTx() }, issuer.token);
check("Issuer thu hồi VC", revoke.status === 200);
const stats2 = await call("GET", "/issuer/stats", null, issuer.token);
check("Thống kê cập nhật sau thu hồi", stats2.data?.data?.revoked === 1, JSON.stringify(stats2.data?.data));

const reVerify = await call("POST", `/verify/share/${token}`, { vp });
check("VP chứa VC đã thu hồi -> xác minh THẤT BẠI",
  reVerify.data?.data?.overallValid === false,
  reVerify.data?.data?.credentials?.[0]?.status);

// Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D4): máy chủ không còn biết VC nào của ai nên KHÔNG chặn tạo VP chứa VC đã thu hồi
// (phép cũ "Không tạo được VP mới từ VC đã thu hồi → 400" bỏ); VP đó vẫn bị bắt ở bước 5 lúc xác minh (kiểm ngay trên, reVerify).
const newVp = await call("POST", "/holder/presentations", {
  vpId: `urn:uuid:${randomUUID()}`, verifierDid: null,
  blob: fakeShareBlob(), vpHash: sha3(vp), proofValue: holder.sign(canon(vp)),
  challenge: null, ttlSeconds: 3600,
}, holder.token);
const newTok = newVp.data?.data?.share?.token;
const newRep = newTok ? (await call("POST", `/verify/share/${newTok}`, { vp })).data?.data : null;
check("VP mới chứa VC đã thu hồi tạo được (máy chủ không biết VC) nhưng xác minh THẤT BẠI ở bước 'còn hiệu lực'",
  newVp.status === 201 && newRep?.overallValid === false && newRep?.checks?.find((c) => c.name === "Tất cả chứng chỉ còn hiệu lực")?.passed === false,
  `${newVp.status} overall=${newRep?.overallValid}`);

console.log("\n=== 7. Thu hồi liên kết chia sẻ ===");
const shares = await call("GET", "/holder/shares", null, holder.token);
const shareRows = Array.isArray(shares.data?.data) ? shares.data.data : [];
check("Holder xem danh sách liên kết đã chia sẻ", shares.status === 200 && shareRows.length >= 1);
const mine = shareRows.find(r => r.token === token) ?? shareRows[0];
check("Bộ đếm lượt xem có tăng", Number(mine?.view_count ?? mine?.viewCount ?? 0) >= 1,
  `${mine?.view_count ?? mine?.viewCount ?? "không có bản ghi"} lượt`);
const revShare = await call("DELETE", `/holder/shares/${token}`, null, holder.token);
check("Thu hồi liên kết", revShare.status === 200);
const afterRev = await call("GET", `/verify/share/${token}`);
check("Liên kết sau thu hồi trả 410", afterRev.status === 410);

console.log("\n=== 8. Quyền admin ===");
const ov = await call("GET", "/admin/overview", null, admin.token);
check("Admin xem bảng điều khiển", ov.status === 200, `${ov.data?.data?.onChain?.issuers} issuer trên chuỗi`);
const adminIssuers = await call("GET", "/admin/issuers", null, admin.token);
check("Admin liệt kê issuer kèm trạng thái chuỗi", adminIssuers.status === 200);
const holderTryAdmin = await call("GET", "/admin/overview", null, holder.token);
check("Holder không vào được tuyến admin", holderTryAdmin.status === 403);

const chk = await call("GET", `/admin/check/${issuer.address}`, null, admin.token);
check("Admin tra cứu được quyền của một địa chỉ",
  chk.status === 200 && chk.data?.data?.isActiveIssuer === true,
  `isActiveIssuer=${chk.data?.data?.isActiveIssuer}`);

// Nhật ký kiểm toán phải ghi lại đúng ba việc vừa làm trong lần chạy này.
const audit = await call("GET", "/admin/audit?limit=50", null, admin.token);
const auditMine = (Array.isArray(audit.data?.data) ? audit.data.data : [])
  // v3: `vc.issue` ghi MOT dong cho ca lo, target = goc Merkle (khong con mot dong moi van bang).
  .filter((r) => r.target === holder.did || r.target === vcId || r.target === batch.root);
const acts = new Set(auditMine.map((r) => r.action));
check("Nhật ký kiểm toán ghi lại thao tác của lần chạy này",
  audit.status === 200 && acts.has("did.save") && acts.has("vc.issue") && acts.has("vc.revoke"),
  [...acts].join(", ") || "rỗng");
check("Nhật ký ghi đúng người thực hiện",
  auditMine.find((r) => r.action === "vc.revoke")?.actor === issuer.address,
  auditMine.find((r) => r.action === "vc.revoke")?.actor?.slice(0, 18) + "…");

console.log("\n=== 9. Tra cứu công khai ===");
const lk1 = await call("GET", `/lookup?q=${encodeURIComponent(holder.did)}`);
check("Tra cứu theo DID", lk1.status === 200 && lk1.data.data.kind === "did");
const lk2 = await call("GET", `/lookup?q=${vcId}`);
check("Tra cứu theo mã VC", lk2.status === 200 && lk2.data.data.result.status === "revoked",
  lk2.data?.data?.result?.status);
const lk3 = await call("GET", `/lookup?q=${pin1.data.data.cid}`);
check("Tra cứu theo CID", lk3.status === 200 && lk3.data.data.kind === "cid");

const failed = results.filter(r => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} PASS` +
  (failed.length ? `  — ${failed.length} FAIL:\n  ${failed.map(f => f.n).join("\n  ")}` : "  — tất cả đạt"));
process.exit(failed.length ? 1 : 0);
