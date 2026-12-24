// PROFILE: offline
// CHỨNG MINH bước "Nội dung văn bằng khớp bản neo trên chuỗi" thực sự bắt được
// việc sửa nội dung — chứ không phải một bước luôn luôn xanh.
//
// Vì sao cần: một bước kiểm tra luôn PASS thì vô dụng hơn là không có, vì nó
// tạo cảm giác an toàn giả. Kịch bản này cấp một văn bằng, xác minh bản trình bày
// nguyên vẹn (phải đạt), rồi xác minh bản trình bày có nội dung bị sửa (phải hỏng
// ĐÚNG ở bước toàn vẹn).
//
// GOI V2 (25/11/2026): viết lại theo lô Merkle + phong bì. "Neo" nay là GỐC Merkle của lô (chuỗi không
// giữ hash từng VC); bước 7 băm lại VC nhận được, đối chiếu chữ ký issuer, chỉ số trạng thái, lá + bằng
// chứng lưu trong CSDL ⇒ gốc, rồi hỏi chuỗi về gốc. Chữ ký issuer được kiểm TRƯỚC bằng chứng Merkle nên
// với nội dung bị sửa, lý do nêu trong `detail` thường là chữ ký/ràng buộc, không phải "bằng chứng sai".
//
// P3 (13/11/2026): máy chủ không còn giữ nội dung văn bằng, nên không còn "sửa thẳng
// trong CSDL". Mối đe doạ thực tế là nội dung bị sửa trong BẢN TRÌNH BÀY: holder tự
// sửa rồi ký (chỉ bước 7 bắt được), hoặc bị sửa trên đường tới người xác minh.
//
//   cd tests && node api/tamper-check.mjs
//   API_BASE=http://localhost:4001/api node api/tamper-check.mjs   # lên Go
import { ed25519 } from "@noble/curves/ed25519";
import { seedRole } from "../lib/seed.mjs";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomUUID } from "node:crypto";
import { fakeShareBlob } from "../lib/envelope.mjs";
import { issueBatch, plainVp, fakeTx, diSign, disclose, sdDigest } from "../lib/batch-builder.mjs";
import { guardBases } from "../lib/guard.mjs";
import { didDoc } from "../lib/did-doc.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE; // bat buoc dat ro (guardBases)

const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]"
  : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const sha3 = (v) => hex(sha3_256(new TextEncoder().encode(typeof v === "string" ? v : canon(v))));

const call = async (m, p, b, t) => {
  const r = await fetch(API + p, {
    method: m,
    headers: { ...(b ? { "content-type": "application/json" } : {}), ...(t ? { authorization: "Bearer " + t } : {}) },
    body: b ? JSON.stringify(b) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => null) };
};

const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  → ${detail}` : ""}`);
};

async function actor(role, label) {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0x00])));
  const did = `did:vnu:${address}`;
  await call("POST", "/entities/register", { address, publicKeyHex: hex(pub), did, label });
  if (role !== "holder") seedRole(address, role); // DESIGN_ROLE_UNIFY: dang ky luon la holder; vai tro offline gieo vao CSDL test
  const ch = await call("POST", "/auth/challenge", { address });
  const sig = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
  const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature: sig });
  return { priv, pub, address, did, token: vf.data.data.token };
}

console.log("\n=== Dựng một văn bằng thật (lô Merkle, gói v2) rồi thử sửa lén ===");

const issuer = await actor("issuer", "Truong kiem thu toan ven");
const holder = await actor("holder", "Sinh vien kiem thu toan ven");
const sign = (a) => (m) => hex(ed25519.sign(new TextEncoder().encode(m), a.priv));
issuer.sign = sign(issuer); holder.sign = sign(holder);

// Cả hai bên đều phải có DID trong chỉ mục thì luồng mới chạy.
for (const a of [issuer, holder]) {
  const doc = didDoc(a.did, a.pub);
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
  await call("POST", "/did/save",
    { did: a.did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
}

// Lô 3 văn bằng: chứng minh bằng chứng Merkle đúng với từng lá chứ không chỉ lá đầu.
const { b, r: issued } = await issueBatch(call, API, issuer, holder, 3, { fields: { "vnu:gpa": "2.50" } });
check("Cấp được lô 3 văn bằng để thử nghiệm", issued.status === 201, `HTTP ${issued.status} ${issued.data?.error ?? ""}`);
const vcId = b.vcIds[1], vc = b.docs[1]; // lá giữa: bằng chứng 2 phần tử

// Holder tạo bản trình bày (bản rõ chỉ nằm ở trình duyệt; IPFS giữ bản mã) và ký nó.
// Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D4): POST /holder/presentations bỏ vcIds; máy chủ lấy vcId từ vp.verifiableCredential.
async function share(credential) {
  const vp = plainVp(holder.did, [credential]);
  // GD3 (C4): than chia se mang `blob`, khong con ghim IPFS.
  const pres = await call("POST", "/holder/presentations", {
    vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(),
    vpHash: sha3(vp), proofValue: hex(ed25519.sign(new TextEncoder().encode(canon(vp)), holder.priv)),
  }, holder.token);
  return { vp, token: pres.data?.data?.share?.token, pres };
}
const honest = await share(vc);
check("Tạo được liên kết chia sẻ", !!honest.token,
  honest.token ? "có token" : `HTTP ${honest.pres.status} ${JSON.stringify(honest.pres.data).slice(0, 200)}`);
if (!honest.token) { console.log("\n  Không tạo được liên kết, dừng sớm."); process.exit(1); }

const step = (report, name) => report?.checks?.find((c) => c.name === name);
const INTEGRITY = "Nội dung văn bằng khớp bản neo trên chuỗi";
const ALIVE = "Tất cả chứng chỉ còn hiệu lực";
const verify = async (token, vp) => (await call("POST", `/verify/share/${token}`, { vp })).data?.data;

const before = await verify(honest.token, honest.vp);
check("Văn bằng nguyên vẹn (lá giữa của lô 3): bước toàn vẹn ĐẠT và kết quả hợp lệ",
  step(before, INTEGRITY)?.passed === true && before?.overallValid === true,
  step(before, INTEGRITY)?.detail ?? "không thấy bước toàn vẹn");

// --- Kịch bản 1: holder sửa điểm rồi tự ký bản trình bày ---
// Chữ ký và hash bản trình bày đều khớp (chính holder ký), văn bằng vẫn "còn hiệu
// lực" — chỉ bước toàn vẹn (lá Merkle ↔ gốc đã neo) bắt được.
const forgedVc = JSON.parse(JSON.stringify(vc));
forgedVc.credentialSubject["vnu:gpa"] = "4.00";
const forged = await share(forgedVc);
const after = await verify(forged.token, forged.vp);
check("Holder sửa điểm rồi tự ký: bước toàn vẹn HỎNG", step(after, INTEGRITY)?.passed === false,
  step(after, INTEGRITY)?.detail ?? "không thấy bước toàn vẹn");
check("…trong khi chữ ký và hash bản trình bày vẫn đạt (nên chỉ bước 7 bắt được)",
  step(after, "Chữ ký của người trình bày")?.passed === true && step(after, "Toàn vẹn nội dung VP")?.passed === true);
check("Toàn bộ kết quả xác minh chuyển thành KHÔNG hợp lệ", after?.overallValid === false,
  `overallValid=${after?.overallValid}`);
// Bước "còn hiệu lực" VẪN đạt — đó chính là lý do phải có bước toàn vẹn riêng.
check("Bước 'còn hiệu lực' vẫn đạt — nên một mình nó KHÔNG đủ",
  step(after, ALIVE)?.passed === true, step(after, ALIVE)?.detail ?? "không thấy");

// --- Kịch bản 2: sửa bản trình bày trên đường tới người xác minh ---
const mitm = JSON.parse(JSON.stringify(honest.vp));
mitm.verifiableCredential[0].credentialSubject["vnu:gpa"] = "4.00";
const relayed = await verify(honest.token, mitm);
check("Sửa bản trình bày sau khi chia sẻ: bước hash bản trình bày VÀ bước toàn vẹn cùng HỎNG",
  step(relayed, "Toàn vẹn nội dung VP")?.passed === false && step(relayed, INTEGRITY)?.passed === false
  && relayed?.overallValid === false);

// --- Kịch bản 3 (v2): sửa nội dung VÀ giữ nguyên chữ ký cũ không đủ; kẻ sửa tự ký lại bằng khoá mình ---
// Holder không có khoá issuer: nó tự ký lại tài liệu đã sửa. Lá Merkle đã khác nên hỏng ở bằng chứng; ghi
// riêng để thấy chữ ký giả cũng không qua được lớp ràng buộc nội dung ↔ hàng đã neo (M-3).
const resigned = JSON.parse(JSON.stringify(vc));
resigned.credentialSubject["vnu:gpa"] = "4.00";
resigned.proof = { type: "Ed25519Signature2020", proofValue: holder.sign(canon({ ...resigned, proof: undefined })).replace(/^0x/, "") };
const rs = await share(resigned);
const rsRep = await verify(rs.token, rs.vp);
check("Sửa + tự ký lại bằng khoá holder (không phải issuer): bước toàn vẹn HỎNG, lý do nêu rõ chữ ký/chứng minh",
  step(rsRep, INTEGRITY)?.passed === false && /không đạt/.test(step(rsRep, INTEGRITY)?.detail ?? "") && rsRep?.overallValid === false,
  step(rsRep, INTEGRITY)?.detail);

// --- Kịch bản 4 (v2): đổi chỉ số trạng thái trong VC để trỏ sang bit của VC khác ---
const swapIdx = JSON.parse(JSON.stringify(vc));
for (const e of swapIdx.credentialStatus) e.statusListIndex = String(b.indices[0]);
const sw = await share(swapIdx);
const swRep = await verify(sw.token, sw.vp);
check("Đổi statusListIndex sang chỉ số của VC khác: bước toàn vẹn HỎNG, bước 'còn hiệu lực' vẫn đạt",
  step(swRep, INTEGRITY)?.passed === false && step(swRep, ALIVE)?.passed === true && swRep?.overallValid === false);

// --- Kịch bản 5 (v2): trình bày VC của lô khác dưới vcId của VC này (đánh tráo nội dung) ---
const other = await issueBatch(call, API, issuer, holder, 1, { fields: { "vnu:gpa": "3.90" } });
const swapped = JSON.parse(JSON.stringify(other.b.docs[0]));
swapped.id = vcId; // vcId khớp hàng đã neo, nhưng nội dung là của VC khác
const sp = await share(swapped);
const spRep = await verify(sp.token, sp.vp);
check("Đánh tráo nội dung bằng VC hợp lệ khác (đổi id cho khớp): bước toàn vẹn HỎNG",
  step(spRep, INTEGRITY)?.passed === false && spRep?.overallValid === false, step(spRep, INTEGRITY)?.detail);

// --- Kịch bản 6 (v2): chỉ lớp MERKLE bắt được ---
// Issuer (hoặc client lỗi) ký bản X nhưng neo hash của bản Y: chữ ký trên X hợp lệ, chỉ số, DID, hạn đều khớp,
// riêng lá Merkle của X không thuộc gốc đã neo. Không có kịch bản này thì xoá hẳn phép kiểm bằng chứng Merkle
// cũng không test nào đỏ (chữ ký issuer đã che mọi sửa đổi khác) — bài học #15.
let signedDoc = null;
const split = await issueBatch(call, API, issuer, holder, 1, {
  afterSign: (_i, d) => { signedDoc = structuredClone(d); d.credentialSubject["vnu:gpa"] = "4.00"; return d; },
});
check("Cấp được văn bằng 'ký bản X, neo bản Y' (máy chủ không có bản rõ nên không thấy được)", split.r.status === 201, `HTTP ${split.r.status} ${split.r.data?.error ?? ""}`);
const spl = await share(signedDoc);
const splRep = await verify(spl.token, spl.vp);
check("Bản đã ký nhưng lá Merkle không thuộc gốc: bước toàn vẹn HỎNG đúng ở bằng chứng (chữ ký vẫn khớp)",
  step(splRep, INTEGRITY)?.passed === false && !/không đạt/.test(step(splRep, INTEGRITY)?.detail ?? "") && step(splRep, ALIVE)?.passed === true && splRep?.overallValid === false,
  step(splRep, INTEGRITY)?.detail);

// --- Kịch bản 7 (v2): issuer ký đúng nhưng credentialStatus trỏ sang bit của VC khác ---
// Chỉ lớp "credentialStatus ↔ chỉ số hàng" bắt được: chữ ký và Merkle đều khớp bản này.
const idxOther = b.indices[0];
const wrongIdx = await issueBatch(call, API, issuer, holder, 1, {
  tweakDoc: (_i, d) => { for (const e of d.credentialStatus) e.statusListIndex = String(idxOther); return d; },
});
check("Cấp được văn bằng có credentialStatus trỏ nhầm chỉ số (máy chủ không có bản rõ)", wrongIdx.r.status === 201, `HTTP ${wrongIdx.r.status} ${wrongIdx.r.data?.error ?? ""}`);
const wi = await share(wrongIdx.b.docs[0]);
const wiRep = await verify(wi.token, wi.vp);
check("credentialStatus trỏ bit của VC khác (chữ ký + Merkle đều khớp): bước toàn vẹn HỎNG",
  step(wiRep, INTEGRITY)?.passed === false && step(wiRep, ALIVE)?.passed === true && wiRep?.overallValid === false, step(wiRep, INTEGRITY)?.detail);

// Xác minh không lưu trạng thái: gửi lại đúng bản gốc thì đạt trở lại.
const restored = await verify(honest.token, honest.vp);
check("Gửi lại bản trình bày gốc thì xác minh đạt trở lại", step(restored, INTEGRITY)?.passed === true && restored?.overallValid === true);

// --- Thu hồi: bước 'còn hiệu lực' ĐỎ còn bước toàn vẹn VẪN xanh (hai bước đo hai thứ khác nhau) ---
const rev = await call("POST", `/issuer/credentials/${vcId}/revoke`, { reasonCode: 2, txHash: fakeTx() }, issuer.token);
const revRep = await verify(honest.token, honest.vp);
check("Thu hồi văn bằng: 'còn hiệu lực' ĐỎ, 'nội dung khớp bản neo' vẫn XANH (nội dung đâu có đổi)",
  rev.status === 200 && step(revRep, ALIVE)?.passed === false && step(revRep, INTEGRITY)?.passed === true && revRep?.overallValid === false,
  `revoke=${rev.status} alive=${step(revRep, ALIVE)?.passed} integrity=${step(revRep, INTEGRITY)?.passed}`);

// --- Tiết lộ chọn lọc: các mục thuộc tính nằm ngoài phần băm và ký nên cần bước kiểm riêng ---
{
  const SD = "Thuộc tính được tiết lộ khớp văn bằng";
  check("Văn bằng dạng cũ: báo cáo không có bước thuộc tính", step(before, SD) === undefined);
  const { b: sb, r: sr } = await issueBatch(call, API, issuer, holder, 2, {
    selective: true, fields: { "vnu:fullName": "Nguyễn Văn Kín", "vnu:gpa": "2.50", "vnu:courses": [{ name: "Giải tích 1", credits: "3", grade: "5.5" }] } });
  check("Cấp được lô 2 văn bằng dạng tiết lộ chọn lọc", sr.status === 201, `HTTP ${sr.status} ${sr.data?.error ?? ""}`);
  const full = sb.docs[1];
  for (const [label, names] of [["đủ mục", ["vnu:fullName", "vnu:gpa", "vnu:courses"]], ["chỉ lộ điểm", ["vnu:gpa"]], ["không lộ mục nào", []]]) {
    const s = await share(disclose(full, names)); const rep = await verify(s.token, s.vp);
    check(`Tiết lộ chọn lọc, ${label}: bước toàn vẹn + bước thuộc tính ĐẠT, kết quả hợp lệ`,
      step(rep, INTEGRITY)?.passed === true && step(rep, SD)?.passed === true && step(rep, SD)?.advisory === false && rep?.overallValid === true, JSON.stringify(rep?.checks?.filter((c) => !c.passed)));
  }
  const gpa = full["vnu:disclosures"].find((x) => x[1] === "vnu:gpa");
  const tamper = {
    "sửa giá trị một mục": (d) => { d["vnu:disclosures"] = [[gpa[0], gpa[1], "4.00"]]; },
    "thêm mục bịa": (d) => { d["vnu:disclosures"].push(["A".repeat(22), "vnu:award", "Thủ khoa"]); },
    "lặp một mục": (d) => { d["vnu:disclosures"].push(gpa); },
    "mục tên id": (d) => { d["vnu:disclosures"].push(["A".repeat(22), "id", holder.did]); },
    "mục sai kiểu": (d) => { d["vnu:disclosures"] = { "vnu:gpa": "4.00" }; },
  };
  for (const [label, fn] of Object.entries(tamper)) {
    const d = structuredClone(disclose(full, ["vnu:gpa"])); fn(d);
    const s = await share(d), rep = await verify(s.token, s.vp), st = step(rep, SD);
    check(`${label}, người học tự ký lại: CHỈ bước thuộc tính HỎNG, kết quả không hợp lệ, báo cáo không nêu tên hay giá trị`,
      st?.passed === false && step(rep, INTEGRITY)?.passed === true && rep?.overallValid === false && rep.checks.filter((c) => !c.passed && !c.advisory).length === 1 && !/vnu:(gpa|award)|4\.00|2\.50|Thủ khoa/.test(JSON.stringify(rep)), st?.detail);
  }
  const own = structuredClone(disclose(full, [])), item = ["A".repeat(22), "vnu:award", "Thủ khoa"];
  own["vnu:disclosures"] = [item]; own.credentialSubject["vnu:sd"].digests = [...own.credentialSubject["vnu:sd"].digests, sdDigest(item)].sort();
  const os = await share(own), orep = await verify(os.token, os.vp);
  check("Tự thêm băm vào danh sách đã ký: bước toàn vẹn HỎNG", step(orep, INTEGRITY)?.passed === false && orep?.overallValid === false, step(orep, INTEGRITY)?.detail);
  const old = { ...structuredClone(b.docs[2]), "vnu:disclosures": [item] };
  const ls = await share(old), lrep = await verify(ls.token, ls.vp);
  check("Gắn mục thuộc tính vào văn bằng dạng cũ: bước thuộc tính HỎNG", step(lrep, SD)?.passed === false && step(lrep, INTEGRITY)?.passed === true && lrep?.overallValid === false, step(lrep, SD)?.detail);
  const mix = plainVp(holder.did, [disclose(sb.docs[0], ["vnu:gpa"]), { ...disclose(full, []), "vnu:disclosures": [[gpa[0], "vnu:gpa", "4.00"]] }]);
  const ms = await call("POST", "/holder/presentations", { vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(mix), proofValue: holder.sign(canon(mix)) }, holder.token);
  const mrep = await verify(ms.data?.data?.share?.token, mix);
  // Bản trình bày trả lời yêu cầu: Data Integrity có domain + challenge phủ cả mục được lộ. Máy chủ phải kết luận như trình duyệt.
  const reply = async (doc, edit) => {
    const vp = diSign(plainVp(holder.did, [doc]), holder.did, "authentication", (m) => ed25519.sign(m, holder.priv), undefined, { domain: `did:vnu:${"0x" + "ab".repeat(32)}`, challenge: "AbCdEfGhIjKlMnOpQrStUv" });
    const r = await call("POST", "/holder/presentations", { vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(vp), proofValue: vp.proof.proofValue }, holder.token);
    const seen = structuredClone(vp); if (edit) edit(seen.verifiableCredential[0]);
    return verify(r.data?.data?.share?.token, seen);
  };
  const r1 = await reply(disclose(full, ["vnu:gpa"]));
  check("Trả lời yêu cầu (domain, challenge) lộ một phần: báo cáo máy chủ hợp lệ", r1?.overallValid === true && step(r1, SD)?.passed === true, JSON.stringify(r1?.checks?.filter((c) => !c.passed)));
  const r2 = await reply(disclose(full, ["vnu:gpa", "vnu:fullName"]), (d) => { d["vnu:disclosures"].pop(); });
  check("… bỏ bớt mục sau khi người học ký: chữ ký người trình bày HỎNG, bước thuộc tính vẫn ĐẠT", step(r2, "Chữ ký của người trình bày")?.passed === false && step(r2, SD)?.passed === true && r2?.overallValid === false);
  check("Hai văn bằng, mục giả ở văn bằng thứ hai: nêu đúng vị trí", step(mrep, SD)?.passed === false && /^1\/2 .*Văn bằng thứ 2/.test(step(mrep, SD)?.detail ?? ""), step(mrep, SD)?.detail);
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` +
  (failed.length ? `  — ${failed.length} FAIL:\n  ${failed.map((f) => f.name).join("\n  ")}` : "  — bước toàn vẹn bắt được nội dung bị sửa"));
process.exit(failed.length ? 1 : 0);
