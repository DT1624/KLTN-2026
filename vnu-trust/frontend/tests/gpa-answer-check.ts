// Trả lời điều kiện GPA đầu-cuối (B1 mục mốc ký sẵn + C2 bước 1 bằng chứng): vpAnswer.ts, verify.ts, requestMatch.ts, vcBuild.ts.
// Văn bằng thật từ buildCredential, chữ ký và cây Merkle thật, chuỗi giả có trạng thái, trả lời đi qua niêm phong rồi mở.
// Gồm: không rò giá trị mở (r, g, "vnu:openings"), phát lại / gán nhầm bằng chứng, văn bằng và bảng điểm dạng cũ.
//   cd frontend && ../tests/node_modules/.bin/tsx tests/gpa-answer-check.ts
import { ed25519 } from "@noble/curves/ed25519";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { addressFromPublicKeyHex, sha3_256Hex, type UnlockedWallet } from "../src/lib/wallet";
import { createProof } from "../src/lib/dataIntegrity";
import { buildTree, leafOf } from "../src/lib/merkle";
import { vcIdHash } from "../src/lib/vcid";
import { buildCredential, emptyRecipient, type RecipientForm } from "../src/lib/vcBuild";
import { checkCredential, decryptShare, encryptShare, sealForInbox } from "../src/lib/vcCrypto";
import { memoryVaultStore, openVault } from "../src/lib/vault";
import { presentationPayload, verifyPayload, type PresentItem, type SharePayload } from "../src/lib/verify";
import { fakeViews, newBatch, newIssuer, newWorld, rootKeyOf } from "./support/fake-views-v3";
import { attributeNames, concealSubject, credentialContent, disclosedSubject, selectDisclosures, stripDisclosures, stripOpenings } from "../src/lib/selectiveDisclosure";
import { askedGpaMarks, buildAnswer, rememberGpaMarks, requestedNames } from "../src/lib/vpAnswer";
import { createRequest, decodeRequest, openAnswer, requestKeys, sealAnswer, type Condition, type RequestOptions } from "../src/lib/vpRequest";
import { GPA_COMMIT, GPA_MARKS, gpaClaimName, gpaMarkOf } from "../src/lib/catalog";
import { answerGaps, askedNames, conditionHolds, gpaWay, localGpaClaims, matchRequest, sendsFlatGpa, type RequestMatch } from "../src/lib/requestMatch";
import { openingOf, proveGpaAtLeast } from "../src/lib/gpaProof";
import CredentialFields from "../src/components/CredentialFields";
import DisclosurePicker from "../src/components/DisclosurePicker";
import RequestMatchBlock from "../src/components/RequestMatch";

(globalThis as any).location ??= { origin: "https://vnu-trust.test" };
let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail: unknown = "") => {
  if (ok) pass++; else fail++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail !== "" ? `  -> ${JSON.stringify(detail)}` : ""}`);
};
function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const V = mkWallet("holder"), V2 = mkWallet("holder"), H = mkWallet("holder"), issuer = mkWallet("issuer");
const keys = new Map([[issuer.address, issuer.publicKeyHex]]);
const base: RecipientForm = { ...emptyRecipient(), holderAddress: H.address, holderDid: H.did, fullName: "Hoàng Thị Ánh Tuyết", studentId: "22028334",
  gpa: "3.42", totalCredits: "136", courses: "Giải tích 1; 3; 8.5" };

const world = newWorld();
world.issuers.set(issuer.address, newIssuer());
const views = fakeViews(world);
let next = 1;
type Built = ReturnType<typeof buildCredential>;
/** Neo một văn bằng thành lô một lá; `vc` là bản đầy đủ người học giữ trong két. */
function anchor(vc: Record<string, unknown>, contentHash: string, vcId: string, proofValue: string, type = 8): PresentItem {
  const i = next++;
  const { root, proofs } = buildTree([leafOf(contentHash)]);
  world.batches.set(rootKeyOf(root), newBatch({ issuer: issuer.address, vcType: type, start: i, count: 1 }));
  return { vcId, plain: vc, meta: { issuerAddress: issuer.address, vcType: type, statusIndex: i, merkleRoot: root, merkleProof: proofs[0]!, proofValue } };
}
const item = (b: Built) => anchor(b.vc, b.contentHash, b.vcId, b.proofValue);
const issue = (gpa = base.gpa, o: Partial<RecipientForm> = {}) => item(buildCredential(issuer, 8, { ...base, gpa, ...o }, next, "", null));
const extras = (k: string) => gpaMarkOf(k) !== null || k === GPA_COMMIT;
/** Bảng điểm TRƯỚC B1/C2: `flat` = thuộc tính phẳng (trước tiết lộ chọn lọc); không thì tiết lộ chọn lọc nhưng chỉ có vnu:gpa. */
function oldTranscript(flat: boolean, gpa = base.gpa): PresentItem {
  const b = buildCredential(issuer, 8, { ...base, gpa }, next, "", null);
  const attrs = Object.fromEntries(Object.entries(disclosedSubject(b.vc)).filter(([k]) => !extras(k) && k !== "id"));
  let raw: Record<string, unknown> = credentialContent(b.vc), disclosures: unknown = null;
  if (flat) raw = { ...raw, credentialSubject: { id: H.did, ...attrs } };
  else {
    let n = 0;
    const s = concealSubject(H.did, attrs, () => Buffer.from(`${b.vcId.slice(-12)}${n++}`.padEnd(16, "x").slice(0, 16)).toString("base64url"));
    raw = { ...raw, credentialSubject: s.credentialSubject }; disclosures = s.disclosures;
  }
  const signed = createProof(raw, { wallet: issuer, purpose: "assertionMethod", created: b.issuedAt });
  return anchor(disclosures ? { ...signed, "vnu:disclosures": disclosures } : signed, sha3_256Hex(raw), b.vcId, (signed.proof as any).proofValue);
}

const gte = (value: number): Condition => ({ field: "gpa", op: "gte", value });
const make = async (o: Partial<RequestOptions>, asker = V) => {
  const p = await createRequest(asker, { ttlSeconds: 900, ...o }, async (b) => ({ expiresAt: new Date(Date.now() + b.ttlSeconds * 1000).toISOString() }));
  return { p, asker, signed: decodeRequest(p.code), req: decodeRequest(p.code).req };
};
type Req = Awaited<ReturnType<typeof make>>;
const namesFor = (r: Req, plain: Record<string, unknown>) => requestedNames(plain, askedNames(plain, r.req));
const sentBodies: string[] = [];
async function answer(r: Req, items: PresentItem[], names?: string[]): Promise<SharePayload> {
  const payload = buildAnswer(H, items, keys, r.signed, { select: (it) => selectDisclosures(it.plain, names ?? namesFor(r, it.plain)) });
  const blob = await sealAnswer(payload, r.req);
  sentBodies.push(JSON.stringify({ blob }));
  return await openAnswer(blob, r.req, requestKeys(r.asker, r.p.seed).epkPriv) as unknown as SharePayload;
}
const judge = async (r: Req, p: SharePayload) => {
  const report = await verifyPayload(p, views, Date.now() + 1000, { request: { ...r.req, receivedAt: Date.now() } });
  return { report, m: matchRequest(r.req, report, p.vp) };
};
const vcOf = (p: SharePayload, i = 0) => (p.vp.verifiableCredential as Record<string, unknown>[])[i]!;
const sentNames = (p: SharePayload, i = 0) => attributeNames(vcOf(p, i));
const proofsOf = (p: SharePayload) => ((p.vp as any)["vnu:gpaProofs"] ?? []) as { vcId: string; proof: any }[];
const green = (m: RequestMatch) => renderToStaticMarkup(createElement(RequestMatchBlock, { match: m })).includes("Đáp ứng đủ yêu cầu");
const condOf = (m: RequestMatch) => m.conditions.map((c) => c.state).join();
const reason = (m: RequestMatch) => m.conditions.map((c) => c.why ?? "").join(" | ");
/** Người trình bày sửa bản trình bày rồi tự ký lại cho đúng yêu cầu `r`: chữ ký và "trả lời đúng yêu cầu" vẫn đạt. */
function resign(p: SharePayload, r: Req, mutate: (vp: any) => void): SharePayload {
  const { proof: _p, ...vp } = structuredClone(p.vp) as any;
  mutate(vp);
  const signed = createProof(vp, { wallet: H, purpose: "authentication", domain: r.req.aud, challenge: r.req.nonce });
  return { ...p, vp: signed, holderProof: (signed.proof as any).proofValue };
}
/** Giá trị mở của văn bằng không được có mặt trong `text` ở bất kỳ dạng nào. */
function leaks(text: string, ...items: PresentItem[]): string[] {
  const out: string[] = [];
  if (text.includes("vnu:openings")) out.push("vnu:openings");
  for (const it of items) {
    const o = openingOf(it.plain);
    if (o && text.includes(o.r)) out.push("r");
  }
  if (/"g"\s*:/.test(text) || /"r"\s*:\s*"[0-9a-f]{64}"/.test(text)) out.push("g/r");
  return out;
}

console.log("== Cấp: số băm không đổi theo điểm");
{
  const counts = new Set<number>(), bare = new Set<number>(), bad: string[] = [];
  for (let g = 0; g <= 400; g++) {
    const s = `${Math.floor(g / 100)},${String(g % 100).padStart(2, "0")}`;
    const b = buildCredential(issuer, 8, { ...base, gpa: s }, 1, "", null);
    counts.add((b.vc.credentialSubject as any)["vnu:sd"].digests.length);
    if (openingOf(b.vc)?.g !== g) bad.push(s);
  }
  for (const g of ["0", "3.19", "3.20", "4.00"]) bare.add((buildCredential(issuer, 8, { ...base, gpa: g, courses: "" }, 1, "", null).vc.credentialSubject as any)["vnu:sd"].digests.length);
  check("401 mức GPA hợp lệ: cùng 10 băm (có học phần), giá trị mở đúng g", [...counts].join() === "10" && bad.length === 0, { counts: [...counts], bad: bad.slice(0, 5) });
  check("không học phần: cùng 9 băm", [...bare].join() === "9", [...bare]);
  const u = buildCredential(issuer, 8, { ...base, gpa: "8.5" }, 1, "", null);
  check("GPA không đọc được theo thang 4: không mục mốc, không cam kết, không giá trị mở",
    !attributeNames(u.vc).some(extras) && u.vc["vnu:openings"] === undefined && (u.vc.credentialSubject as any)["vnu:sd"].digests.length === 5);
  const a = buildCredential(issuer, 8, base, 1, "", null), b = buildCredential(issuer, 8, base, 2, "", null);
  check("cấp hai lần cùng điểm: cam kết và r khác nhau", openingOf(a.vc)!.r !== openingOf(b.vc)!.r && disclosedSubject(a.vc)[GPA_COMMIT] !== disclosedSubject(b.vc)[GPA_COMMIT]);
  check("giá trị mở nằm ngoài phần băm và ký", !("vnu:openings" in credentialContent(a.vc)) && !("vnu:openings" in stripDisclosures(a.vc)) && sha3_256Hex(credentialContent(a.vc)) === a.contentHash);
}

console.log("== Mốc ký sẵn (B1)");
{
  const it = issue();
  const r = await make({ types: [8], conditions: [gte(320)] });
  check("hỏi mốc 3,20: ví chỉ chọn mục khẳng định mốc đó", askedNames(it.plain, r.req).join() === "vnu:gpaGte320" && gpaWay(it.plain, namesFor(r, it.plain), 320) === "claim", askedNames(it.plain, r.req));
  const p = await answer(r, [it]);
  const { report, m } = await judge(r, p);
  check("… gửi đúng 1 mục, không điểm, không cam kết, không bằng chứng", sentNames(p).join() === "vnu:gpaGte320" && proofsOf(p).length === 0 && !JSON.stringify(p).includes("3.42"), sentNames(p));
  check("… đạt, báo xanh", m.state === true && condOf(m) === "met" && report.overallValid === true && green(m), m);
  const r36 = await make({ types: [8], conditions: [gte(360)] });
  const p36 = await answer(r36, [it]);
  const j36 = await judge(r36, p36);
  check("hỏi mốc 3,60 (điểm 3,42): mục khẳng định false ⇒ không đạt 'GPA dưới 3,60', không gửi điểm",
    sentNames(p36).join() === "vnu:gpaGte360" && j36.m.state === false && reason(j36.m) === "GPA dưới 3,60" && !JSON.stringify(p36).includes("3.42"), [sentNames(p36), reason(j36.m)]);
  const edge = issue("3.20"), below = issue("3.19");
  for (const [i, want, label] of [[edge, "met", "3,20"], [below, "unmet", "3,19"]] as const) {
    const q = await make({ types: [8], conditions: [gte(320)] });
    const j = await judge(q, await answer(q, [i]));
    check(`biên: GPA ${label} với mốc 3,20 ⇒ ${want}`, condOf(j.m) === want, j.m);
  }
}

console.log("== Mốc bất kỳ bằng bằng chứng (C2 bước 1)");
const main = issue();
const r307 = await make({ types: [8], conditions: [gte(307)] });
const p307 = await answer(r307, [main]);
{
  check("hỏi mốc 3,07: ví chọn cam kết, cách đáp là bằng chứng", askedNames(main.plain, r307.req).join() === GPA_COMMIT && gpaWay(main.plain, namesFor(r307, main.plain), 307) === "proof");
  check("… tự đối chiếu trước khi gửi: không thiếu gì", answerGaps(r307.req, [{ vcType: 8, vc: selectDisclosures(main.plain, [GPA_COMMIT]), claims: localGpaClaims(main.plain, [GPA_COMMIT], r307.req.conditions) }]).conditions.length === 0);
  check("… gửi chỉ cam kết + đúng một bằng chứng mốc 307, không có vnu:gpa hay mục mốc",
    sentNames(p307).join() === GPA_COMMIT && proofsOf(p307).length === 1 && proofsOf(p307)[0]!.proof.t === 307 && proofsOf(p307)[0]!.vcId === main.vcId && !JSON.stringify(p307).includes("3.42"), sentNames(p307));
  const { report, m } = await judge(r307, p307);
  check("… bên hỏi: đạt, kết quả bằng chứng ok, báo xanh", m.state === true && condOf(m) === "met" && report.overallValid === true && green(m)
    && JSON.stringify(report.gpaProofsByVcId?.[main.vcId]) === JSON.stringify([{ t: 307, ok: true }]), [m, report.gpaProofsByVcId]);
  const plain = await verifyPayload(p307, views, Date.now() + 1000);
  check("không mở cho yêu cầu nào: không kiểm bằng chứng, văn bằng vẫn đạt", plain.overallValid === true && JSON.stringify(plain.gpaProofsByVcId) === "{}", plain.gpaProofsByVcId);
  for (const [t, want] of [[342, "met"], [343, "unmet"], [1, "met"], [341, "met"]] as const) {
    const q = await make({ types: [8], conditions: [gte(t)] });
    const p = await answer(q, [main]);
    const j = await judge(q, p);
    check(`GPA 3,42 với mốc ${t} ⇒ ${want}${want === "unmet" ? ", không lập bằng chứng, không lộ điểm" : ""}`,
      condOf(j.m) === want && (want === "met" ? proofsOf(p).length === 1 : proofsOf(p).length === 0 && !JSON.stringify(p).includes("3.42")), [proofsOf(p).length, j.m.conditions]);
  }
  check("phía người học: mốc đúng bằng điểm (3,42) ⇒ cách đáp 'proof'", gpaWay(main.plain, [GPA_COMMIT], 342) === "proof", gpaWay(main.plain, [GPA_COMMIT], 342));
  const q = await make({ types: [8], conditions: [gte(343)] });
  check("phía người học: mốc cao hơn điểm ⇒ cách đáp 'below', có báo thiếu điều kiện",
    gpaWay(main.plain, namesFor(q, main.plain), 343) === "below" && answerGaps(q.req, [{ vcType: 8, vc: selectDisclosures(main.plain, [GPA_COMMIT]), claims: localGpaClaims(main.plain, [GPA_COMMIT], q.req.conditions) }]).conditions.length === 1);
  const two = await make({ types: [8], conditions: [gte(301), gte(339)] });
  const p2 = await answer(two, [main]);
  const j2 = await judge(two, p2);
  check("hai mốc trong một yêu cầu: hai bằng chứng, cả hai đạt", proofsOf(p2).map((x) => x.proof.t).join() === "301,339" && j2.m.state === true, [proofsOf(p2).map((x) => x.proof.t), j2.m]);
}

console.log("== Không có gì thì không xác định được");
{
  const r = await make({ types: [8], conditions: [gte(307)] });
  const p = await answer(r, [main], []);
  const { m } = await judge(r, p);
  check("người học bỏ chọn hết: không đạt, câu 'không xác định được GPA'", m.state === false && condOf(m) === "unmet" && !green(m)
    && reason(m) === "không xác định được GPA: điểm không được tiết lộ và không kèm bằng chứng" && proofsOf(p).length === 0, m);
  const stripped = resign(p307, r307, (vp) => { delete vp["vnu:gpaProofs"]; });
  const j = await judge(r307, stripped);
  check("gửi cam kết mà không kèm bằng chứng: không xác định được", j.m.state === false && /^không xác định được GPA/.test(reason(j.m)), j.m);
  const s = selectDisclosures(main.plain, []);
  check("conditionHolds: không mục, không bằng chứng ⇒ không đạt", !conditionHolds(gte(0), s).ok && !conditionHolds(gte(0), s, []).ok);
  check("conditionHolds: bằng chứng mốc khác không được dùng", !conditionHolds(gte(307), s, [{ t: 320, ok: true }]).ok);
  check("conditionHolds: bằng chứng hỏng thắng cả mục khẳng định true", conditionHolds(gte(320), selectDisclosures(main.plain, [gpaClaimName(320)]), [{ t: 320, ok: false }]).why === "bằng chứng GPA kèm theo không hợp lệ");
  const c320 = selectDisclosures(main.plain, [gpaClaimName(320)]), c360 = selectDisclosures(main.plain, [gpaClaimName(360)]);
  check("mục 'từ 3,20' = true đáp được mốc thấp hơn (2,50), không đáp mốc 3,30", conditionHolds(gte(250), c320).ok && !conditionHolds(gte(330), c320).ok);
  check("mục 'từ 3,60' = false: kết luận 'dưới' cho mốc ≥ 3,60, không kết luận gì cho mốc thấp hơn",
    conditionHolds(gte(370), c360).why === "GPA dưới 3,70" && /^không xác định được/.test(conditionHolds(gte(350), c360).why));
}

console.log("== Phát lại, gán nhầm, sửa bằng chứng");
{
  const same = await make({ types: [8], conditions: [gte(307)] });               // cùng bên hỏi, mã mới
  const elsewhere = await make({ types: [8], conditions: [gte(307)] }, V2);      // bên hỏi khác
  for (const [name, q] of [["yêu cầu khác (nonce khác)", same], ["bên hỏi khác (aud khác)", elsewhere]] as const) {
    const old = await judge(q, p307);
    check(`phát lại nguyên trả lời sang ${name}: không đạt`, old.m.state === false && old.report.gpaProofsByVcId?.[main.vcId]?.[0]?.ok === false, [old.m.problems, old.report.gpaProofsByVcId]);
    const again = await judge(q, resign(p307, q, () => {}));
    check(`… kể cả khi người giữ ký lại cho ${name}: bằng chứng cũ không khớp`, again.report.gpaProofsByVcId?.[main.vcId]?.[0]?.ok === false
      && again.m.state === false && reason(again.m) === "bằng chứng GPA kèm theo không hợp lệ", [again.m, again.report.gpaProofsByVcId]);
  }
  // nonce và aud tách riêng: dựng bằng chứng đúng mọi thứ trừ một trường.
  const open = openingOf(main.plain)!;
  const ctx = { contentHash: sha3_256Hex(credentialContent(main.plain)), vcId: main.vcId, aud: r307.req.aud, nonce: r307.req.nonce };
  for (const [k, v] of [["aud", V2.did], ["nonce", "ma-khac"], ["vcId", "urn:uuid:khac"], ["contentHash", "0x" + "00".repeat(32)]] as const) {
    const j = await judge(r307, resign(p307, r307, (vp) => { vp["vnu:gpaProofs"] = [{ vcId: main.vcId, proof: proveGpaAtLeast({ ...open, t: 307, ctx: { ...ctx, [k]: v } }) }]; }));
    check(`bằng chứng lập với ${k} khác ⇒ không đạt`, j.m.state === false && j.report.gpaProofsByVcId?.[main.vcId]?.[0]?.ok === false, j.m.conditions);
  }
  const control = await judge(r307, resign(p307, r307, (vp) => { vp["vnu:gpaProofs"] = [{ vcId: main.vcId, proof: proveGpaAtLeast({ ...open, t: 307, ctx }) }]; }));
  check("đối chứng: lập tay đúng ngữ cảnh thì đạt", control.m.state === true, control.m);
  const dup = await judge(r307, resign(p307, r307, (vp) => { vp["vnu:gpaProofs"].push(vp["vnu:gpaProofs"][0]); }));
  check("hai bằng chứng cho cùng văn bằng, cùng mốc: không nhận", dup.m.state === false && dup.report.gpaProofsByVcId?.[main.vcId]?.[0]?.ok === false, dup.m.conditions);
  const broken = await judge(r307, resign(p307, r307, (vp) => { vp["vnu:gpaProofs"][0].proof.bits[0].z0 = "0".repeat(64); }));
  check("bằng chứng bị sửa: phép điều kiện không đạt, câu nói bằng chứng không hợp lệ, không xanh", broken.m.state === false && reason(broken.m) === "bằng chứng GPA kèm theo không hợp lệ" && !green(broken.m), broken.m);
  for (const [name, junk] of [["không phải mảng", { a: 1 }], ["mảng rác", [null, 5, "x", { vcId: main.vcId }, { vcId: main.vcId, proof: null }]]] as const) {
    let out = "";
    try { const j = await judge(r307, resign(p307, r307, (vp) => { vp["vnu:gpaProofs"] = junk; })); out = String(j.m.state); } catch (e) { out = `ném ${(e as Error).message}`; }
    check(`khối bằng chứng ${name}: không ném, không đạt`, out === "false", out);
  }
  // Hai văn bằng cùng điểm: chuyển bằng chứng của A sang B.
  const a = issue(), b = issue();
  const q = await make({ types: [8], conditions: [gte(307)] });
  const pa = await answer(q, [a]), pb = await answer(q, [b]);
  const moved = await judge(q, resign(pb, q, (vp) => { vp["vnu:gpaProofs"] = [{ vcId: b.vcId, proof: proofsOf(pa)[0]!.proof }]; }));
  check("gán bằng chứng của văn bằng khác (cùng điểm) rồi ký lại: không đạt", moved.m.state === false && moved.report.gpaProofsByVcId?.[b.vcId]?.[0]?.ok === false, moved.m.conditions);
  // Điểm thấp mượn bằng chứng của văn bằng điểm cao.
  const low = issue("2.10"), high = issue("3.90");
  const q2 = await make({ types: [8], conditions: [gte(307)] });
  const pl = await answer(q2, [low]), ph = await answer(q2, [high]);
  const borrowed = await judge(q2, resign(pl, q2, (vp) => { vp["vnu:gpaProofs"] = [{ vcId: low.vcId, proof: proofsOf(ph)[0]!.proof }]; }));
  check("GPA 2,10 mượn bằng chứng của bảng điểm 3,90: không đạt", proofsOf(pl).length === 0 && borrowed.m.state === false && borrowed.report.gpaProofsByVcId?.[low.vcId]?.[0]?.ok === false, borrowed.m.conditions);
  // Bằng chứng thật của MỐC THẤP hơn, đúng ngữ cảnh, không được dùng cho mốc cao hơn được hỏi.
  const lowOpen = openingOf(low.plain)!;
  const lowProof = proveGpaAtLeast({ ...lowOpen, t: 200, ctx: { contentHash: sha3_256Hex(credentialContent(low.plain)), vcId: low.vcId, aud: q2.req.aud, nonce: q2.req.nonce } });
  const lower = await judge(q2, resign(pl, q2, (vp) => { vp["vnu:gpaProofs"] = [{ vcId: low.vcId, proof: lowProof }]; }));
  check("GPA 2,10 gửi bằng chứng mốc 2,00 (đúng ngữ cảnh) cho câu hỏi 3,07: không đạt, coi như không có", lower.m.state === false && /^không xác định được GPA/.test(reason(lower.m))
    && lower.report.gpaProofsByVcId?.[low.vcId] === undefined, [lower.m, lower.report.gpaProofsByVcId]);
  const nocommit = oldTranscript(false);
  const q3 = await make({ types: [8], conditions: [gte(307)] });
  const pn = await answer(q3, [nocommit], []);
  const forced = await judge(q3, resign(pn, q3, (vp) => { vp["vnu:gpaProofs"] = [{ vcId: nocommit.vcId, proof: proofsOf(p307)[0]!.proof }]; }));
  check("gắn bằng chứng vào văn bằng không có cam kết: không đạt", forced.m.state === false && forced.report.gpaProofsByVcId?.[nocommit.vcId]?.[0]?.ok === false, forced.m.conditions);
}

console.log("== Bản trình bày mang giá trị mở bị từ chối");
{
  const old = oldTranscript(true);
  for (const [name, p, r] of [["bảng điểm mới", p307, r307], ["bảng điểm cũ phẳng", null, null]] as const) {
    const q = r ?? await make({ types: [8], conditions: [gte(300)] });
    const src = p ?? await answer(q, [old]);
    const bad = await judge(q, resign(src, q, (vp) => { vp.verifiableCredential[0]["vnu:openings"] = main.plain["vnu:openings"]; }));
    const c = bad.report.checks.find((x) => x.id === "vc-disclosures");
    check(`${name}: chèn vnu:openings rồi ký lại ⇒ không đạt, nêu tên khoá`, bad.report.overallValid === false && bad.m.state === false && c?.passed === false && c.detail.includes("vnu:openings"), [c, bad.m.problems]);
  }
}

console.log("== Không rò giá trị mở");
{
  const it = main;
  check("đối chứng: phép dò thấy r và vnu:openings trong bản đầy đủ", leaks(JSON.stringify(it.plain), it).join() === "vnu:openings,r,g/r", leaks(JSON.stringify(it.plain), it));
  const full = presentationPayload(H, [it], keys);
  check("presentationPayload nhận NGUYÊN bản đầy đủ: vp và cả gói không còn giá trị mở", leaks(JSON.stringify(full), it).length === 0 && (vcOf(full) as any)["vnu:openings"] === undefined, leaks(JSON.stringify(full), it));
  check("… và gói đó vẫn xác minh đạt", (await verifyPayload(full, views, Date.now() + 1000)).overallValid === true);
  const unsel = buildAnswer(H, [it], keys, r307.signed);
  check("buildAnswer không truyền select: không còn giá trị mở", leaks(JSON.stringify(unsel), it).length === 0, leaks(JSON.stringify(unsel), it));
  check("bản trả lời theo yêu cầu (đã mở lại)", leaks(JSON.stringify(p307), it).length === 0, leaks(JSON.stringify(p307), it));
  const { blob, key } = await encryptShare(full as any);
  check("liên kết chia sẻ: khoá, bản mã và bản giải mã không có giá trị mở", leaks(`${JSON.stringify(blob)}${key}${JSON.stringify(await decryptShare(blob, key))}`, it).length === 0);
  check("thân gửi máy chủ khi trả lời yêu cầu (mọi lượt trên)", sentBodies.length > 10 && sentBodies.every((b) => leaks(b, it).length === 0), sentBodies.length);
  check("selectDisclosures và stripOpenings bỏ giá trị mở ở mọi lựa chọn",
    [[], [GPA_COMMIT], attributeNames(it.plain)].every((n) => leaks(JSON.stringify(selectDisclosures(it.plain, n)), it).length === 0) && leaks(JSON.stringify(stripOpenings(it.plain)), it).length === 0);
  const printed = renderToStaticMarkup(createElement(CredentialFields, { vc: it.plain })) + renderToStaticMarkup(createElement(CredentialFields, { vc: vcOf(p307) }))
    + renderToStaticMarkup(createElement(DisclosurePicker, { vc: it.plain, title: "Bảng điểm", selected: attributeNames(it.plain), onChange: () => {} }));
  const o = openingOf(it.plain)!;
  check("phần hiển thị (bản in, xem trước) không in r, khoá vnu:openings hay chuỗi cam kết",
    !printed.includes(o.r) && !printed.includes("openings") && !printed.includes(String(disclosedSubject(it.plain)[GPA_COMMIT])));
  const mem = new Map<string, string>();
  const store = { getItem: (k: string) => mem.get(k) ?? null, setItem: (k: string, v: string) => { mem.set(k, v); } };
  rememberGpaMarks(store, H.address, r307.req.aud, [307]);
  rememberGpaMarks(store, H.address, r307.req.aud, [339, 307]);
  const dump = JSON.stringify([...mem]);
  check("localStorage chỉ nhớ mốc đã đáp theo bên hỏi, không điểm, không r", askedGpaMarks(store, H.address, r307.req.aud).join() === "307,339" && askedGpaMarks(store, H.address, V2.did).length === 0
    && leaks(dump, it).length === 0 && !dump.includes(o.r) && !dump.includes("342"), dump);
  const b = buildCredential(issuer, 8, base, next, "", null), exp = { vcId: b.vcId, contentHash: b.contentHash, holderDid: H.did, statusIndex: next };
  check("két: bản đầy đủ có giá trị mở không bị báo lỗi (người học cần giữ để lập bằng chứng)", checkCredential(b.vc, exp).length === 0, checkCredential(b.vc, exp));
  const vault = openVault({ address: H.address, keyPair: { privateKey: H.keyPair.privateKey } } as any, memoryVaultStore());
  const { envelope } = await sealForInbox(b.vc, vcIdHash(b.vcId), [{ address: H.address, role: "holder", ed25519PubHex: H.publicKeyHex }, { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex }]);
  check("phong bì hộp thư (đơn vị cấp gửi máy chủ): không lộ r, khoá hay điểm dạng rõ", !JSON.stringify(envelope).includes(openingOf(b.vc)!.r) && !JSON.stringify(envelope).includes("vnu:openings") && !JSON.stringify(envelope).includes("Hoàng"));
  const tree = buildTree([leafOf(b.contentHash)]);
  let putErr = "";
  try { await vault.put("holder", b.vcId, envelope, { issuerAddress: issuer.address, issuerDid: issuer.did, holderDid: H.did, holderAddress: H.address, vcType: 8, issuedAt: b.issuedAt, expiresAt: null, statusIndex: next, merkleRoot: tree.root, merkleProof: tree.proofs[0]!, contentHash: b.contentHash, proofValue: b.proofValue, anchorTxHash: null }); } catch (e) { putErr = (e as Error).message; }
  check("két cất được bản đầy đủ", putErr === "", putErr);
}

console.log("== Văn bằng và bảng điểm dạng cũ");
for (const [label, flat] of [["phẳng", true], ["chọn lọc chưa có mốc/cam kết", false]] as const) {
  const it = oldTranscript(flat);
  const full = presentationPayload(H, [it], keys);
  const rep = await verifyPayload(full, views, Date.now() + 1000);
  check(`bảng điểm cũ (${label}): vẫn xác minh đạt`, rep.overallValid === true, rep.checks.filter((c) => c.passed !== true));
  for (const [t, want] of [[320, "met"], [307, "met"], [360, "unmet"]] as const) {
    const q = await make({ types: [8], conditions: [gte(t)] });
    check(`bảng điểm cũ (${label}), mốc ${t}: phải đáp bằng điểm thật`, askedNames(it.plain, q.req).join() === "vnu:gpa" && gpaWay(it.plain, namesFor(q, it.plain), t) === (flat ? "none" : "value"),
      [askedNames(it.plain, q.req), gpaWay(it.plain, namesFor(q, it.plain), t)]);
    const p = await answer(q, [it]);
    const j = await judge(q, p);
    check(`… ⇒ ${want}, không bằng chứng`, condOf(j.m) === want && proofsOf(p).length === 0 && disclosedSubject(vcOf(p))["vnu:gpa"] === "3.42", [j.m, sentNames(p)]);
  }
}
{
  const edge = oldTranscript(false, "3.07");
  const q = await make({ types: [8], conditions: [gte(307)] });
  const j = await judge(q, await answer(q, [edge]));
  check("bảng điểm cũ ghi đúng 3,07, mốc 3,07 (so điểm thật): đạt", condOf(j.m) === "met", j.m);
}
{
  const it = issue("8.5");
  const q = await make({ types: [8], conditions: [gte(320)] });
  const j = await judge(q, await answer(q, [it]));
  check("bảng điểm ghi GPA thang khác (8.5): không đoán, 'không đọc được theo thang 4'", j.m.state === false && reason(j.m) === 'không xác định được GPA: "8.5" không đọc được theo thang 4', j.m);
  const both = await make({ types: [8], fields: ["vnu:gpa"], conditions: [gte(307)] });
  const p = await answer(both, [main]);
  const jb = await judge(both, p);
  check("bên hỏi đòi cả điểm: gửi điểm, không lập bằng chứng, đạt", disclosedSubject(vcOf(p))["vnu:gpa"] === "3.42" && proofsOf(p).length === 0 && jb.m.state === true, [sentNames(p), jb.m]);
}

console.log("== Cảnh báo lộ điểm của văn bằng dạng phẳng (sendsFlatGpa)");
{
  const flat = oldTranscript(true), selOld = oldTranscript(false), selNew = issue();
  check("bảng điểm phẳng có điểm: gửi là lộ điểm", sendsFlatGpa(flat.plain) === true && gpaWay(flat.plain, [], 320) === "none");
  check("bảng điểm tiết lộ chọn lọc CŨ (có vnu:gpa, giấu được): không", sendsFlatGpa(selOld.plain) === false && disclosedSubject(selOld.plain)["vnu:gpa"] === "3.42");
  check("bảng điểm tiết lộ chọn lọc MỚI: không", sendsFlatGpa(selNew.plain) === false && disclosedSubject(selNew.plain)["vnu:gpa"] === "3.42");
  const noGpa = { ...flat.plain, credentialSubject: { id: H.did, "vnu:fullName": "A", "vnu:totalCredits": "136" } };
  check("phẳng không có GPA (hoặc GPA để trống): không", sendsFlatGpa(noGpa) === false && sendsFlatGpa({ ...flat.plain, credentialSubject: { id: H.did, "vnu:gpa": "" } }) === false);
}

console.log(`\ntrả lời GPA: ${pass}/${pass + fail} đạt`);
process.exit(fail ? 1 : 0);
