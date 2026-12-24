// Tao LIEN KET CHIA SE THU tren HE THONG THAT (goi production 0x9ef9, API Render, giao dien Vercel) de nguoi dung tu mo
// va xem trang xac minh: VP nhieu van bang deu hop le, va cac truong hop khong hop le.
//
//   cd frontend && CONTRACT_ADDRESS=0x9ef94ab3... ../tests/node_modules/.bin/tsx ../eval/live/demo-share.mjs          # chi in ke hoach
//   cd frontend && CONTRACT_ADDRESS=0x9ef94ab3... ../tests/node_modules/.bin/tsx ../eval/live/demo-share.mjs --go     # chay that
//
// Chung thu phe duyet (buoc 3) la VC 2.0 co chu ky cua admin (buildApprovalVc), khong con dang phang cu.
// Giao dich THAT (cong khai, khong lui duoc): bank cap gas cho 2 vi moi (2), register_did (2), admin approve_issuer (1),
// anchor_batch 3 lo (3), status_list::revoke 1 van bang (1). Khoa vi moi luu o $LIVE_HOME/wallets.json (ngoai repo).
// Ket qua (lien ket + QR) ghi vao .run/demo-<ngay>/ trong repo (khong ghi vao eval/results/).
//
// Lien ket tao ra:
//   L1  3 van bang (cu nhan, bang diem, chung chi) deu hop le                  -> ky vong: "3 van bang deu that"
//   L2  nhu L1 nhung bang diem bi SUA diem GPA sau khi cap (holder ky lai VP)   -> ky vong: khong dat (toan ven + don vi cap)
//   L3  cu nhan + chung chi da bi DON VI CAP THU HOI                           -> ky vong: khong dat (hieu luc), noi dung van hien
//   L4  cu nhan + mot van bang GIA do vi khong phai don vi cap tu ky va tu dung goc -> ky vong: khong dat (don vi cap)
import { mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { randomUUID } from "node:crypto";
import * as L from "./lib.mjs";
import { CFG, MOD, REPO } from "./config.mjs";
import { buildTree, leafOf } from "../../frontend/src/lib/merkle";
import { sealForInbox } from "../../frontend/src/lib/vcCrypto";
import { createProof } from "../../frontend/src/lib/dataIntegrity";
import { buildApprovalVc } from "../../frontend/src/lib/approvalVc";

const PROD_PKG = "0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630";
const GO = process.argv.includes("--go");
const TTL = 7 * 86_400; // 7 ngay, bang lua chon dai nhat cua giao dien
const ISSUER_NAME = "Đơn vị cấp thử nghiệm VNU-Trust (demo)";
const MOVE = (x) => BigInt(Math.round(x * 1e8));
const DAY = new Date().toISOString().slice(0, 10);
const OUTDIR = process.env.DEMO_DIR ?? `${REPO}.run/demo-${DAY}`; // DEMO_DIR: tranh ghi de thu muc cu cung ngay UTC
const req = createRequire(new URL("../../frontend/package.json", import.meta.url));
const QRCode = req("qrcode");

if (CFG.PKG !== PROD_PKG) throw new Error(`CONTRACT_ADDRESS phai la goi production ${PROD_PKG}, dang la ${CFG.PKG}`);

const PLAN = [
  "bank -> issuer 0,5 MOVE; bank -> holder 0,05 MOVE (aptos_account::transfer)",
  "POST /entities/register issuer, holder; ghim DID Document that (POST /ipfs/pin) roi register_did issuer, holder bang CID do",
  "admin: dung chung thu phe duyet dang VC 2.0 co chu ky (did:key tu chung thuc) CO TEN \"Đơn vị cấp thử nghiệm VNU-Trust (demo)\", ghim (POST /ipfs/pin), authority::approve_issuer(issuer, mask 25 = cu nhan|bang diem|chung chi, cid, bam) + POST /admin/authority/issuers",
  "issuer: 3 x vc_anchor::anchor_batch (cu nhan 1 VC, bang diem 1 VC, chung chi 2 VC) + POST /issuer/credentials",
  "holder: quet hop thu mu, giai ma, kiem, ack",
  "issuer: status_list::revoke chung chi thu 2 + POST /issuer/credentials/:vcId/revoke",
  "holder: tao 4 lien ket chia se TTL 7 ngay (L1..L4); tu xac minh moi lien ket bang verifyPayload truoc khi in",
];
if (!GO) {
  console.log("KE HOACH (chua gui gi; them --go de chay that):\n" + PLAN.map((s, i) => `  ${i + 1}. ${s}`).join("\n"));
  process.exit(0);
}

mkdirSync(OUTDIR, { recursive: true });
const rec = new L.Rec(`${OUTDIR}/log.json`, { script: "demo-share", pkg: CFG.PKG, api: CFG.API });
const call = L.mkApi(rec);
const ensure = (c, m) => { if (!c) throw new Error(m); };
const iso = (ms) => new Date(ms).toISOString();

await L.preflight(call);
const bank = L.walletNamed("bank", { create: false });
const admin = L.walletNamed("admin", { create: false });
ensure(bank && admin, "thieu vi bank/admin");
const st = L.stamp();
const issuer = L.walletNamed(`demo-${st}-issuer`);
const holder = L.walletNamed(`demo-${st}-holder`);
console.log(`issuer ${issuer.address}\nholder ${holder.address}`);

// 1. gas
for (const [w, amt] of [[issuer, 0.5], [holder, 0.05]]) {
  const t = await L.fundFrom(bank, w, MOVE(amt));
  console.log(`  cap gas ${w.name}: ${t.ok} ${t.hash}`);
}

// 2. thuc the + DID
for (const [w, label] of [[issuer, "Đơn vị cấp thử nghiệm (demo)"], [holder, "Người học thử nghiệm (demo)"]]) {
  const r = await call("POST", "/entities/register", { address: w.address, publicKeyHex: w.publicKeyHex, did: w.did, label });
  ensure(r.status === 201, `register ${w.name}: ${r.status} ${L.errText(r)}`);
  // Ghim DID Document THAT len kho tai lieu (IPFS) roi dang ky bang dung CID do; khong dung CID gia.
  await L.login(call, w);
  const pinDoc = await call("POST", "/ipfs/pin", { json: L.didDocOf(w), name: "did-doc" }, w.token);
  ensure(pinDoc.status === 200 || pinDoc.status === 201, `ghim DID doc ${w.name}: ${pinDoc.status} ${L.errText(pinDoc)}`);
  const d = await L.registerDidFast(w, { cid: pinDoc.d.cid });
  ensure(d.tx.ok, `register_did ${w.name}: ${d.tx.vm}`);
  console.log(`  DID ${w.name}: ${d.tx.hash}`);
}
for (const w of [admin, issuer, holder]) await L.login(call, w);

// 3. uy quyen don vi cap
{
  // Chung thu phe duyet co ten (dung dang IssuersTab): ghim len IPFS, CID + bam di cung giao dich.
  // Chung thu la VC 2.0 co chu ky (buildApprovalVc), proof.verificationMethod la did:key tu chung thuc.
  // Vi cua bo do thieu keyPair.publicKeyHex nen bo sung o day (createProof can de dung did:key).
  const { doc: approvalDoc, hash: approvalHash } = buildApprovalVc({
    wallet: { ...admin, keyPair: { ...admin.keyPair, publicKeyHex: admin.publicKeyHex } },
    subjectAddress: issuer.address, subjectDid: issuer.did, vcTypeMask: 25, expiresAt: 0,
    name: ISSUER_NAME, code: "DEMO-01", approvedAt: new Date().toISOString(),
  });
  const pin = await call("POST", "/ipfs/pin", { json: approvalDoc, name: `delegation-${issuer.address.slice(0, 10)}` }, admin.token);
  ensure(pin.status === 200 || pin.status === 201, `POST /ipfs/pin: ${pin.status} ${L.errText(pin)}`);
  ensure(typeof pin.d?.cid === "string" && pin.d.cid, "ghim chung thu phe duyet: thieu cid");
  const tx = await L.submit(admin, `${MOD.auth}::approve_issuer`,
    [issuer.address, "25", L.utf8Hex(pin.d.cid), approvalHash, "0"], { maxGas: 50_000 });
  ensure(tx.ok, "approve_issuer: " + tx.vm);
  const ix = await call("POST", "/admin/authority/issuers", { address: issuer.address, vcTypeMask: 25, expiresAt: 0, txHash: tx.hash }, admin.token);
  ensure(ix.status === 201, `POST /admin/authority/issuers: ${ix.status} ${L.errText(ix)}`);
  for (let i = 0; i < 20 && issuer.role !== "issuer"; i++) { await L.sleep(1500); await L.login(call, issuer); }
  ensure(issuer.role === "issuer", "issuer chua co vai tro issuer sau approve_issuer");
  console.log(`  approve_issuer: ${tx.hash}`);
}

// 4. VC dung dang giao dien (vcBuild.ts): @context v2, loai theo bit, credentialSubject theo loai, 2 muc trang thai.
const TYPE_NAME = { 1: "VNUDegreeCredential", 8: "VNUTranscriptCredential", 16: "VNUMicroCredential" };
function vcOf(iss, vcType, idx, subject, validUntil) {
  const list = (p) => `${CFG.API}/status/${iss.address}/${p}`;
  const entry = (p) => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${randomUUID()}`, type: ["VerifiableCredential", TYPE_NAME[vcType]], issuer: iss.did,
    validFrom: iso(Date.now() - 60_000), credentialSubject: { id: holder.did, ...subject },
    credentialStatus: [entry("revocation"), entry("suspension")],
    ...(validUntil ? { validUntil: iso(validUntil) } : {}),
  };
}
const NAME = "Nguyễn Văn An";
const SUBJECTS = {
  1: [{ "vnu:fullName": NAME, "vnu:dateOfBirth": "2004-03-12", "vnu:studentId": "22020001", "vnu:major": "Công nghệ thông tin",
    "vnu:faculty": "Trường Đại học Công nghệ", "vnu:graduationYear": "2026", "vnu:classification": "Giỏi" }],
  8: [{ "vnu:fullName": NAME, "vnu:studentId": "22020001", "vnu:gpa": "3.42", "vnu:totalCredits": "136",
    "vnu:courses": [{ name: "Giải tích 1", credits: "4", grade: "8.5" }, { name: "Cấu trúc dữ liệu và giải thuật", credits: "3", grade: "9.0" }, { name: "Mạng máy tính", credits: "3", grade: "7.5" }] }],
  16: [{ "vnu:fullName": NAME, "vnu:certificateName": "An toàn thông tin cơ bản", "vnu:result": "Đạt" },
    { "vnu:fullName": NAME, "vnu:certificateName": "Điện toán đám mây", "vnu:result": "Đạt" }],
};
const end = await L.inboxEnd(call);
const lots = {};
for (const vcType of [1, 8, 16]) {
  const subs = SUBJECTS[vcType];
  const fr = await call("GET", `/issuer/status-list/free?count=${subs.length}`, null, issuer.token);
  ensure(fr.status === 200, `free indices: ${fr.status} ${L.errText(fr)}`);
  const indices = fr.d.indices;
  const until = vcType === 1 ? null : Date.now() + 5 * 365 * 86_400_000;
  const bare = subs.map((s, i) => vcOf(issuer, vcType, indices[i], s, until));
  // proof Data Integrity nhung nhu vcBuild.buildCredential; contentHash (la Merkle) tren VC CHUA proof.
  const docs = bare.map((d) => createProof(d, { wallet: issuer, purpose: "assertionMethod", created: d.validFrom }));
  const hashes = bare.map((d) => L.sha3_256Hex(d));
  const { root, proofs } = buildTree(hashes.map(leafOf));
  const items = [];
  for (let i = 0; i < docs.length; i++) {
    const sealed = await sealForInbox(docs[i], L.vcIdHash(docs[i].id), [
      { address: holder.address, role: "holder", ed25519PubHex: holder.publicKeyHex },
      { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
    ]);
    L.secret(sealed.ackSecret);
    items.push({ vcId: docs[i].id, statusIndex: indices[i], contentHash: hashes[i], proofValue: docs[i].proof.proofValue,
      merkleProof: proofs[i], envelope: sealed.envelope, inboxTag: sealed.inboxTag, ackHash: sealed.ackHash,
      issuedAt: iso(Date.now() - 60_000), expiresAt: until ? iso(until) : null });
  }
  const chk = await call("POST", "/issuer/credentials/check", { root, vcType, items }, issuer.token);
  ensure(chk.status === 200 && chk.d?.ok === true, `check lo ${vcType}: ${chk.status} ${L.errText(chk)}`);
  const t = await L.submit(issuer, `${MOD.anchor}::anchor_batch`, [root, String(vcType), indices.map(String)], { maxGas: 200_000 });
  ensure(t.ok, `anchor_batch ${vcType}: ${t.vm}`);
  const p = await call("POST", "/issuer/credentials", { txHash: t.hash, root, vcType, items }, issuer.token);
  ensure(p.status === 201, `POST /issuer/credentials ${vcType}: ${p.status} ${L.errText(p)}`);
  lots[vcType] = { root, indices, docs, items, txHash: t.hash };
  console.log(`  anchor_batch loai ${vcType} (${docs.length} VC): ${t.hash}`);
}

// 5. holder nhan qua hop thu mu
const vault = new Map();
const s = await L.syncHolder(call, holder, vault, { after: end }, { expect: 4, since: L.now(), timeoutMs: 120_000 });
ensure(s.processed === 4 && s.problems.length === 0, `hop thu: xu ly ${s.processed}/4; ${s.problems.join(" | ")}`);
const entry = (vcType, i) => { const d = lots[vcType].docs[i]; const v = vault.get(d.id); ensure(v?.ok, `ket thieu ${d.id}`); return { plain: v.plain, meta: { ...v.meta, vcType } }; };

// 6. thu hoi chung chi thu 2
{
  const idx = lots[16].indices[1], vcId = lots[16].docs[1].id, reason = "Thử nghiệm: thu hồi chứng chỉ";
  const tx = await L.submit(issuer, `${MOD.sl}::revoke`, [issuer.address, [String(idx)], L.utf8Hex(reason)], { maxGas: 100_000 });
  ensure(tx.ok, "revoke: " + tx.vm);
  const p = await call("POST", `/issuer/credentials/${encodeURIComponent(vcId)}/revoke`, { reason, txHash: tx.hash }, issuer.token);
  ensure(p.status === 200, `POST revoke: ${p.status} ${L.errText(p)}`);
  console.log(`  revoke chung chi 2: ${tx.hash}`);
}

// 7. lien ket
const fake = L.randomWallet("fake-issuer"); // KHONG dang ky, KHONG co quyen: tu ky va tu dung goc Merkle
async function payloadWithFake(entries) {
  const built = await L.makePayload(call, holder, entries.filter((e) => !e.fake));
  // them van bang gia vao CUOI, roi holder ky lai VP (holder "trung thuc" voi noi dung minh dua ra)
  const fbare = vcOf(fake, 1, 7, { ...SUBJECTS[1][0], "vnu:classification": "Xuất sắc", "vnu:major": "Khoa học máy tính" });
  const fdoc = createProof(fbare, { wallet: fake, purpose: "assertionMethod", created: fbare.validFrom });
  const fh = L.sha3_256Hex(fbare);
  const ft = buildTree([leafOf(fh)]);
  const vp = createProof({ ...built.payload.vp, verifiableCredential: [...built.payload.vp.verifiableCredential, fdoc] },
    { wallet: holder, purpose: "authentication", created: built.payload.vp.proof.created });
  const payload = {
    ...built.payload, vp, holderProof: vp.proof.proofValue,
    evidence: [...built.payload.evidence, { vcId: fdoc.id, issuerAddress: fake.address, issuerPublicKeyHex: fake.publicKeyHex, vcType: 1,
      statusIndex: 7, merkleRoot: ft.root, merkleProof: ft.proofs[0], proofValue: fdoc.proof.proofValue }],
  };
  return { payload, vpHash: L.sha3_256Hex(vp), proofValue: payload.holderProof };
}
const tampered = (e) => ({ ...e, plain: { ...e.plain, credentialSubject: { ...e.plain.credentialSubject, "vnu:gpa": "3.95" } } });
const LINKS = [
  { id: "L1", title: "3 văn bằng đều hợp lệ (cử nhân, bảng điểm, chứng chỉ)", want: true, build: () => L.makePayload(call, holder, [entry(1, 0), entry(8, 0), entry(16, 0)]) },
  { id: "L2", title: "Bảng điểm bị sửa GPA 3.42 → 3.95 sau khi cấp", want: false, build: () => L.makePayload(call, holder, [entry(1, 0), tampered(entry(8, 0)), entry(16, 0)]) },
  { id: "L3", title: "Có chứng chỉ đã bị đơn vị cấp thu hồi", want: false, build: () => L.makePayload(call, holder, [entry(1, 0), entry(16, 1)]) },
  { id: "L4", title: "Có văn bằng giả do một ví không phải đơn vị cấp tự ký", want: false, build: () => payloadWithFake([entry(1, 0), { fake: true }]) },
];
const out = [];
for (const l of LINKS) {
  const built = await l.build();
  const cv = await L.clientVerify(built.payload);
  const ok = cv.report.overallValid;
  const failed = L.failedChecks(cv.report);
  ensure(ok === l.want, `${l.id}: tu xac minh ra ${ok}, ky vong ${l.want}: ${failed.join(" | ")}`);
  // L1-L3 do dung don vi cap cap: phep kiem ten phai dat va ghi dung ten. L4 (van bang gia) khong ky vong ten.
  if (l.id !== "L4") {
    const nm = cv.report.issuerNameByAddress?.[L.normAddr(issuer.address)]?.name;
    ensure(nm === ISSUER_NAME, `${l.id}: ten don vi cap tu chung thu phe duyet la ${JSON.stringify(nm)}, ky vong ${JSON.stringify(ISSUER_NAME)}`);
  }
  const sh = await L.createShare(call, holder, built, TTL, `POST /holder/presentations ${l.id}`);
  ensure(sh.res.status === 201 && sh.token, `${l.id}: tao lien ket ${sh.res.status} ${L.errText(sh.res)}`);
  const link = `${CFG.FRONTEND}/verify/${sh.token}#k=${sh.key}`;
  await QRCode.toFile(`${OUTDIR}/${l.id}.png`, link, { width: 360, margin: 1 });
  out.push({ ...l, link, expiresAt: sh.expiresAt, verdict: ok, failed });
  console.log(`  ${l.id} ${ok ? "DAT" : "KHONG DAT"} (dung ky vong) -> ${link.slice(0, 60)}…`);
}

const md = [`# Liên kết thử trên production (${DAY})`, "", `Gói ${CFG.PKG}; giao diện ${CFG.FRONTEND}; hết hạn sau 7 ngày.`,
  `Đơn vị cấp thử: \`${issuer.did}\`; người học thử: \`${holder.did}\`.`, "",
  ...out.flatMap((o) => [`## ${o.id}. ${o.title}`, "", `Kỳ vọng: ${o.want ? "đạt" : "không đạt"}; trình duyệt tự kiểm trước khi in: ${o.verdict ? "đạt" : "không đạt"}.`,
    ...(o.failed.length ? ["", "Phép kiểm không đạt: " + o.failed.join("; ")] : []), "", o.link, "", `QR: ${o.id}.png`, ""]),
  "## Giao dịch", "", ...Object.entries(lots).map(([t, l]) => `- anchor_batch loại ${t}: ${l.txHash}`)].join("\n");
writeFileSync(`${OUTDIR}/links.md`, md, { mode: 0o600 });
rec.save?.();
console.log(`\nXONG. ${OUTDIR}/links.md`);
