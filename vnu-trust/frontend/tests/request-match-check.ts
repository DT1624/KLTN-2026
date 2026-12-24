// Đối chiếu câu trả lời với yêu cầu xác minh (src/lib/requestMatch.ts) và nối tiết lộ chọn lọc vào trả lời (vpAnswer.ts).
// Văn bằng thật từ buildCredential, chữ ký và cây Merkle thật, chuỗi giả có trạng thái. Kỳ vọng viết tay theo đặc tả.
//   cd frontend && ../tests/node_modules/.bin/tsx tests/request-match-check.ts
import { ed25519 } from "@noble/curves/ed25519";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { addressFromPublicKeyHex, sha3_256Hex, type UnlockedWallet } from "../src/lib/wallet";
import { createProof } from "../src/lib/dataIntegrity";
import { buildTree, leafOf } from "../src/lib/merkle";
import { buildCredential, emptyRecipient, recipientProblem, vcKindOf, type RecipientForm } from "../src/lib/vcBuild";
import { fieldLabel, subjectView } from "../src/lib/vcDisplay";
import { fakeViews, newBatch, newIssuer, newWorld, rootKeyOf } from "./support/fake-views-v3";
import { presentationPayload, verifyPayload, type ChainViews, type PresentItem, type SharePayload } from "../src/lib/verify";
import { attributeNames, credentialContent, disclosedSubject, selectDisclosures } from "../src/lib/selectiveDisclosure";
import { buildAnswer, requestedNames } from "../src/lib/vpAnswer";
import { createRequest, decodeRequest, openAnswer, REQUESTABLE_FIELDS, requestKeys, sealAnswer, type RequestOptions } from "../src/lib/vpRequest";
import { CLASSIFICATION_RANKS, GPA_COMMIT, gpaMarkOf, thresholdName, thresholdOf } from "../src/lib/catalog";
import { answerGaps, askedNames, exactFields, conditionHolds, evalConditions, fieldsOfType, matchRequest, requiredFields, type RequestMatch } from "../src/lib/requestMatch";
import { CONDITION_OP, requestProblem } from "../src/lib/vpRequest";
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
const V = mkWallet("holder"), V2 = mkWallet("holder"), H = mkWallet("holder"), issuer = mkWallet("issuer"), issuer2 = mkWallet("issuer");
const form = { ...emptyRecipient(), holderAddress: H.address, holderDid: H.did, fullName: "Hoàng Thị Ánh Tuyết", dateOfBirth: "2004-05-17", studentId: "22028334", majorCode: "7480201",
  major: "Khoa học máy tính", faculty: "Trường Đại học Công nghệ", year: "2026", classification: "Xuất sắc", gpa: "3.42", totalCredits: "136",
  courses: "Giải tích 1; 3; 8.5", certificateName: "An toàn thông tin", result: "Đạt loại giỏi" };

console.log("== Danh sách thuộc tính khớp văn bằng cấp thật");
// Mục khẳng định xếp loại (24/12/2026) do ví tự chọn theo điều kiện, không phải trường bên hỏi chọn, nên không nằm trong fieldsOfType.
// 24/12/2026 (B1, C2 bước 1): bảng điểm thêm 4 mục mốc GPA và 1 cam kết; cũng do ví tự chọn theo điều kiện GPA nên không nằm trong fieldsOfType.
const namesOfKind = (t: number) => attributeNames(buildCredential(issuer, t, form, 1, "", null).vc).filter((n) => !thresholdOf(n) && gpaMarkOf(n) === null && n !== GPA_COMMIT);
for (const t of [1, 2, 4, 8, 16]) check(`loại ${t}: fieldsOfType đúng bằng các mục văn bằng cấp ra`, JSON.stringify([...fieldsOfType(t)].sort()) === JSON.stringify([...namesOfKind(t)].sort()), [fieldsOfType(t), namesOfKind(t)]);
check("REQUESTABLE_FIELDS đúng bằng hợp của mọi loại, không trùng",
  JSON.stringify([...REQUESTABLE_FIELDS].sort()) === JSON.stringify([...new Set([1, 2, 4, 8, 16].flatMap(namesOfKind))].sort()));
{
  // Trường nào bỏ trống mà biểu mẫu vẫn nhận và văn bằng cấp ra thiếu hẳn mục: chỉ danh sách học phần của bảng điểm.
  const optional = [1, 2, 4, 8, 16].flatMap((t) => (Object.keys(form) as (keyof RecipientForm)[]).flatMap((k) => {
    const r = { ...form, [k]: "" };
    if (recipientProblem(vcKindOf(t), r) !== null) return [];
    const left = attributeNames(buildCredential(issuer, t, r, 1, "", null).vc);
    return fieldsOfType(t).filter((f) => !left.includes(f)).map((f) => `${t}:${f}`);
  }));
  check("thuộc tính tuỳ chọn duy nhất của mọi loại: danh sách học phần của bảng điểm", optional.join() === "8:vnu:courses", optional);
}
check("mọi thuộc tính hỏi được đều có nhãn tiếng Việt", REQUESTABLE_FIELDS.every((f) => !fieldLabel(f).startsWith("vnu:")));

// ---------- chuỗi giả có trạng thái ----------
const world = { issuerOf: new Map<string, string>(), roots: new Map<string, number>(), index: new Map<string, number>(), revoked: new Set<number>(), down: false, listDown: false, didOk: true as boolean | null };
// v3: the gioi gia dung lai moi lan goi (frontend/tests/support/fake-views-v3.ts); down / didOk=null => goi gon null; listDown => lat bit sai do dai (doc duoc lo nhung khong doc duoc bit).
const views = new Proxy({} as ChainViews, {
  get: (_t, k) => {
    const fw = newWorld();
    for (const [root, type] of world.roots) {
      const i = world.index.get(root)!;
      fw.batches.set(rootKeyOf(root), newBatch({ issuer: world.issuerOf.get(root) ?? issuer.address, vcType: type, start: i, count: 1, revokedIdx: world.revoked.has(i) ? new Set([i]) : new Set(), badBitsLen: world.listDown }));
    }
    fw.issuers.set(issuer.address, newIssuer()); fw.issuers.set(issuer2.address, newIssuer());
    fw.holderActive = (a) => (a === H.address ? world.didOk === true : true);
    if (world.down || world.didOk === null) fw.nullCall = { getBundleMulti: () => true, getBatchStatus: () => true };
    return (fakeViews(fw) as unknown as Record<string, unknown>)[k as string];
  },
});
let next = 1;
/** Cấp một văn bằng và neo lô một lá. `legacy`: dạng cũ, thuộc tính phẳng. */
function issue(type: number, o: { expiresAt?: string; legacy?: boolean; classification?: string; courses?: string; year?: string; majorCode?: string; by?: UnlockedWallet } = {}): PresentItem {
  const i = next++;
  const by = o.by ?? issuer;
  const b = buildCredential(by, type, { ...form, classification: o.classification ?? form.classification, courses: o.courses ?? form.courses, year: o.year ?? form.year, majorCode: o.majorCode ?? form.majorCode }, i, o.expiresAt ?? "", null);
  let vc = b.vc, hash = b.contentHash;
  if (o.legacy) {
    // 24/12/2026: văn bằng cũ không có mục mốc GPA và cam kết.
    const raw = { ...credentialContent(b.vc), credentialSubject: Object.fromEntries(Object.entries(disclosedSubject(b.vc)).filter(([k]) => gpaMarkOf(k) === null && k !== GPA_COMMIT)) };
    vc = createProof(raw, { wallet: issuer, purpose: "assertionMethod", created: b.issuedAt }); hash = sha3_256Hex(raw);
  }
  const { root, proofs } = buildTree([leafOf(hash)]);
  world.roots.set(root, type); world.index.set(root, i); world.issuerOf.set(root, by.address);
  return { vcId: b.vcId, plain: vc, meta: { issuerAddress: by.address, vcType: type, statusIndex: i, merkleRoot: root, merkleProof: proofs[0]!, proofValue: (vc.proof as any).proofValue } };
}
const keys = new Map([[issuer.address, issuer.publicKeyHex], [issuer2.address, issuer2.publicKeyHex]]);
const make = async (o: Partial<RequestOptions>) => {
  const p = await createRequest(V, { ttlSeconds: 900, ...o }, async (b) => ({ expiresAt: new Date(Date.now() + b.ttlSeconds * 1000).toISOString() }));
  return { p, signed: decodeRequest(p.code), req: decodeRequest(p.code).req };
};
type Req = Awaited<ReturnType<typeof make>>;
/** Người học dùng lựa chọn mặc định (đúng phần được hỏi) hoặc `names`; trả lời đi qua mã hoá rồi mở lại như thật. */
async function answer(r: Req, items: PresentItem[], names?: string[]): Promise<SharePayload> {
  const payload = buildAnswer(H, items, keys, r.signed, { select: (it) => selectDisclosures(it.plain, names ?? requestedNames(it.plain, askedNames(it.plain, r.req))) });
  return await openAnswer(await sealAnswer(payload, r.req), r.req, requestKeys(V, r.p.seed).epkPriv) as unknown as SharePayload;
}
const judge = async (r: Req, p: SharePayload, now = Date.now() + 1000) => {
  const report = await verifyPayload(p, views, now, { request: { ...r.req, receivedAt: Date.now() } });
  return { report, m: matchRequest(r.req, report, p.vp) };
};
const typeOf = (m: RequestMatch) => m.types.map((t) => `${t.bit}:${t.state}`).join();
const fieldOf = (m: RequestMatch) => m.fields.map((f) => `${f.name.slice(4)}:${f.state}`).join();
const green = (m: RequestMatch) => renderToStaticMarkup(createElement(RequestMatchBlock, { match: m })).includes("Đáp ứng đủ yêu cầu");
const ANSWER = "Bản trình bày đáp ứng đúng yêu cầu", SD = "Thuộc tính được tiết lộ khớp văn bằng";

console.log("== Trả lời đủ");
const both = await make({ types: [1, 8], fields: ["vnu:fullName", "vnu:classification", "vnu:gpa"] });
{
  const items = [issue(1), issue(8)];
  const p = await answer(both, items);
  const { report, m } = await judge(both, p);
  check("đủ hai loại, đủ thuộc tính: đáp ứng đủ, khối hiện dòng xanh", m.state === true && m.problems.length === 0 && typeOf(m) === "1:received,8:received"
    && fieldOf(m) === "fullName:given,classification:given,gpa:given" && green(m), m);
  check("phép mã một lần và phép thuộc tính đều đạt, văn bằng thật", report.overallValid === true && report.checks.filter((c) => c.name === ANSWER && c.passed === true && !c.advisory).length === 1 && report.checks.filter((c) => c.name === SD && c.passed === true).length === 2);
  const text = JSON.stringify(p);
  check("mặc định chỉ lộ phần được hỏi: trả lời sau mã hoá và giải mã không chứa thuộc tính còn lại",
    ["Hoàng Thị Ánh Tuyết", "Xuất sắc", "3.42"].every((x) => text.includes(x))
    && !["2004-05-17", "22028334", "Khoa học máy tính", "Trường Đại học Công nghệ", "Giải tích 1", "\"136\"", "vnu:studentId", "vnu:dateOfBirth", "vnu:courses"].some((x) => text.includes(x)));
  check("phía người học: không còn thiếu gì", JSON.stringify(answerGaps(both.req, (p.vp.verifiableCredential as any[]).map((vc, i) => ({ vcType: items[i]!.meta.vcType, vc })))) === '{"types":[],"fields":[],"conditions":[]}'); // v2: answerGaps có thêm "conditions" (rỗng khi yêu cầu không đặt điều kiện)
}

console.log("== Thiếu hoặc sai loại");
{
  const only = await judge(both, await answer(both, [issue(1)]));
  check("thiếu một trong hai loại: nêu đúng loại thiếu, không xanh, văn bằng vẫn thật", only.m.state === false && typeOf(only.m) === "1:received,8:missing" && only.m.problems.includes("Thiếu loại văn bằng: Bảng điểm.") && !green(only.m) && only.report.overallValid === true, only.m);
  check("… thuộc tính của loại thiếu: văn bằng đã nhận không có (không nói người học giấu)", fieldOf(only.m) === "fullName:given,classification:given,gpa:absent", only.m.fields);
  const deg = await make({ types: [1] });
  const off = await judge(deg, await answer(deg, [issue(8)]));
  check("sai loại: thiếu loại đã hỏi và có văn bằng ngoài loại, không xanh dù văn bằng thật", off.m.state === false && off.report.overallValid === true && typeOf(off.m) === "1:missing"
    && off.m.problems.join("|") === "Thiếu loại văn bằng: Bằng cử nhân.|1 văn bằng không thuộc loại đã hỏi." && !green(off.m), off.m);
  const extra = await judge(deg, await answer(deg, [issue(1), issue(16)]));
  check("đủ loại nhưng kèm một văn bằng ngoài loại: không xanh", extra.m.state === false && typeOf(extra.m) === "1:received" && extra.m.problems.join() === "1 văn bằng không thuộc loại đã hỏi.", extra.m);
  const f = await make({ types: [1], fields: ["vnu:fullName"] });
  const viaOff = await judge(f, await answer(f, [issue(16)]));
  check("thuộc tính chỉ có ở văn bằng sai loại: không tính là đã đưa", fieldOf(viaOff.m) === "fullName:absent", viaOff.m.fields);
  // Người học khai sai loại trong bằng chứng: loại vẫn lấy từ chuỗi.
  const lie = issue(8); const p = buildAnswer(H, [{ ...lie, meta: { ...lie.meta, vcType: 1 } }], keys, deg.signed);
  const lied = await judge(deg, p);
  check("khai bảng điểm là bằng cử nhân: không tính là đã nhận, không xanh", lied.m.state === false && typeOf(lied.m) === "1:missing" && !green(lied.m), lied.m);
}

console.log("== Thuộc tính");
{
  const r = await make({ types: [1], fields: ["vnu:fullName", "vnu:classification", "vnu:gpa"] });
  const items = [issue(1)];
  const p = await answer(r, items, ["vnu:fullName"]);
  const { m, report } = await judge(r, p);
  check("người học giấu xếp loại; văn bằng này không có GPA: hai lý do khác nhau, kết luận thật không đổi",
    fieldOf(m) === "fullName:given,classification:withheld,gpa:absent" && m.state === false && report.overallValid === true
    && m.problems.join("|") === "Người học không đưa: Xếp loại.|Văn bằng hợp lệ đã nhận không có: Điểm trung bình (GPA).", m);
  check("phía người học cũng thấy đúng hai thuộc tính còn thiếu", answerGaps(r.req, [{ vcType: 1, vc: (p.vp.verifiableCredential as any[])[0] }]).fields.join() === "vnu:classification,vnu:gpa");
  const blank = await judge(r, await answer(r, [issue(1, { classification: "  " })], ["vnu:fullName", "vnu:classification"]));
  // v3: xếp loại trống (chỉ sau đại học được phép) KHÔNG được ghi vào văn bằng (vcBuild.buildAttributes) nên văn bằng ghi 7/8 thuộc tính của loại.
  // Còn mục bị giấu mà văn bằng không ghi đủ ⇒ không phân biệt được "người học giấu" với "đơn vị để trống" ⇒ "unclear" (nhãn trung tính), KHÔNG quy lỗi cho người học.
  // (Trước đây trường trống vẫn được ghi nên kỳ vọng là "absent"; đặc tả đổi ở T2: không ghi trường rỗng.)
  check("thuộc tính đã đưa nhưng đơn vị cấp để trống (không ghi): không rõ do ai, KHÔNG nói người học không đưa", fieldOf(blank.m) === "fullName:given,classification:unclear,gpa:absent" && !blank.m.problems.some((x) => /Người học không đưa/.test(x)), blank.m);
  const blankAll = await judge(r, await answer(r, [issue(1, { classification: "  " })], ["vnu:fullName", "vnu:dateOfBirth", "vnu:studentId", "vnu:majorCode", "vnu:major", "vnu:faculty", "vnu:graduationYear"]));
  check("… người học đưa HẾT mọi mục có trong văn bằng: chắc chắn văn bằng không có xếp loại (absent)", fieldOf(blankAll.m) === "fullName:given,classification:absent,gpa:absent", blankAll.m);
  const bare = await make({ types: [1] }), none = await answer(bare, [issue(1)]);
  check("yêu cầu không nêu thuộc tính: mặc định không lộ gì", Object.keys(disclosedSubject((none.vp.verifiableCredential as any[])[0])).join() === "id");
  check("… và vẫn đáp ứng đủ", (await judge(bare, none)).m.state === true);
  // Mục bịa: người học tự thêm GPA rồi ký lại đúng yêu cầu.
  const forged = { ...items[0]!, plain: { ...selectDisclosures(items[0]!.plain, ["vnu:fullName"]) } };
  (forged.plain["vnu:disclosures"] as unknown[]).push(["A".repeat(22), "vnu:gpa", "4.00"], ["B".repeat(22), "vnu:classification", "Xuất sắc"]);
  const fg = await judge(r, buildAnswer(H, [forged], keys, r.signed));
  check("thuộc tính tự khai không có trong văn bằng: không tính là đã đưa, văn bằng bị loại", fieldOf(fg.m) === "fullName:absent,classification:absent,gpa:absent" && typeOf(fg.m) === "1:missing" && fg.m.state === false && fg.report.overallValid === false, fg.m);
  const old = await judge(r, await answer(r, [issue(1, { legacy: true })]));
  check("văn bằng dạng cũ: đưa cả văn bằng nên xếp loại đã đưa, GPA là không có", fieldOf(old.m) === "fullName:given,classification:given,gpa:absent", old.m.fields);
}

console.log("== Bảng điểm không ghi học phần");
{
  const r = await make({ types: [8], fields: ["vnu:gpa", "vnu:courses"] });
  const bare = await judge(r, await answer(r, [issue(8, { courses: "" })]));
  check("đơn vị cấp không ghi học phần, người học giấu họ tên: không quy lỗi cho người học, cũng không khẳng định văn bằng không có",
    fieldOf(bare.m) === "gpa:given,courses:unclear" && bare.m.state === false && !bare.m.problems.some((p) => /Người học không đưa|Văn bằng hợp lệ đã nhận không có/.test(p))
    && bare.m.problems.join() === "Phần đã nhận không có: Danh sách học phần. Không rõ do người học không đưa hay văn bằng không ghi.", bare.m);
  const html = renderToStaticMarkup(createElement(RequestMatchBlock, { match: bare.m }));
  check("… nhãn trung tính trên màn hình", html.includes("Không thấy trong phần đã nhận") && !html.includes("Người học không đưa"));
  // 24/12/2026 (B1): "đưa hết mọi mục" của bảng điểm mới gồm cả mục mốc GPA và cam kết.
  const everything = issue(8, { courses: "" });
  const all = await judge(r, await answer(r, [everything], attributeNames(everything.plain)));
  check("… đưa hết mọi mục: chắc chắn văn bằng không có học phần", fieldOf(all.m) === "gpa:given,courses:absent", all.m);
  const full = await judge(r, await answer(r, [issue(8)], ["vnu:gpa"]));
  check("đối chứng: bảng điểm có học phần mà bị giấu: đủ chắc là người học không đưa", fieldOf(full.m) === "gpa:given,courses:withheld" && full.m.problems.join() === "Người học không đưa: Danh sách học phần.", full.m);
  const mix = await judge(r, await answer(r, [issue(8, { courses: "" }), issue(8)], ["vnu:gpa"]));
  check("hai bảng điểm, một bản chắc chắn giấu học phần: người học không đưa", fieldOf(mix.m) === "gpa:given,courses:withheld", mix.m);
}

console.log("== Yêu cầu không nêu thuộc tính");
{
  const NONE = "Bạn không hỏi thuộc tính nào nên không có nội dung.";
  const said = (m: RequestMatch) => renderToStaticMarkup(createElement(RequestMatchBlock, { match: m })).includes(NONE);
  const r = await make({ types: [1] });
  const empty = await judge(r, await answer(r, [issue(1)]));
  check("không hỏi thuộc tính, văn bằng giấu hết: vẫn đủ nhưng nói rõ là không có nội dung", empty.m.state === true && green(empty.m) && said(empty.m), empty.m);
  check("… người học tự đưa họ tên: không nói vậy", !said((await judge(r, await answer(r, [issue(1)], ["vnu:fullName"]))).m));
  check("… một bản giấu hết, một bản có nội dung: không nói vậy", !said((await judge(r, await answer(r, [issue(1), issue(1, { legacy: true })]))).m));
  const asked = await make({ types: [1], fields: ["vnu:fullName"] });
  check("có hỏi thuộc tính mà bị giấu hết: nói người học không đưa, không nói bạn không hỏi", !said((await judge(asked, await answer(asked, [issue(1)], []))).m));
}

console.log("== Văn bằng không hợp lệ, chuỗi không trả lời");
{
  const deg = await make({ types: [1], fields: ["vnu:fullName"] });
  const rev = issue(1); world.revoked.add(rev.meta.statusIndex!);
  const a = await judge(deg, await answer(deg, [rev]));
  check("đúng loại nhưng đã thu hồi: không tính là đã nhận, không xanh", a.m.state === false && typeOf(a.m) === "1:missing" && fieldOf(a.m) === "fullName:absent" && a.m.problems.includes("1 văn bằng gửi về không hợp lệ nên không được tính.") && !green(a.m), a.m);
  const b = await judge(deg, await answer(deg, [rev, issue(1)]));
  check("một bản thu hồi kèm một bản còn hiệu lực: đủ loại nhưng vẫn không xanh", b.m.state === false && typeOf(b.m) === "1:received" && b.m.problems.join() === "1 văn bằng gửi về không hợp lệ nên không được tính.", b.m);
  const exp = issue(1, { expiresAt: new Date(Date.now() + 5_000).toISOString() });
  const c = await judge(deg, await answer(deg, [exp]), Date.now() + 60_000);
  check("hết hạn: không tính là đã nhận", typeOf(c.m) === "1:missing" && c.m.state === false, c.m);
  const good = await answer(deg, [issue(1)]);
  world.down = true;
  const d = await judge(deg, good);
  check("chuỗi không trả lời: chưa kiểm được, không xanh và cũng không nói thiếu", d.m.state === null && typeOf(d.m) === "1:unknown" && fieldOf(d.m) === "fullName:unknown" && !green(d.m) && d.m.problems.length === 1 && /chưa trả lời/.test(d.m.problems[0]!), d.m);
  const hid = await judge(deg, await answer(deg, [issue(1)], []));
  check("… người học giấu thuộc tính, chuỗi không trả lời: chưa kiểm được, không nói văn bằng không có", hid.m.state === null && fieldOf(hid.m) === "fullName:unknown" && hid.m.problems.length === 1, hid.m);
  const any = await make({});
  const e = await judge(any, await answer(any, [issue(1)]));
  check("… yêu cầu không nêu loại, chuỗi không trả lời: cũng chưa kết luận", e.m.state === null && !green(e.m), e.m);
  world.down = false;
  check("đối chứng: chuỗi trả lời lại thì đủ", (await judge(deg, good)).m.state === true);
  world.listDown = true;
  const l = await judge(deg, good);
  check("chỉ dải bit của đơn vị cấp không đọc được (người trình bày đã kiểm xong): văn bằng chưa kiểm được, không phải đã nhận", l.m.state === null && typeOf(l.m) === "1:unknown" && fieldOf(l.m) === "fullName:unknown" && !green(l.m), l.m);
  world.listDown = false;
  world.didOk = false;
  const g = await judge(deg, good);
  check("DID người trình bày bị khoá: không văn bằng nào được tính", g.m.state === false && typeOf(g.m) === "1:missing" && !green(g.m), g.m);
  world.didOk = null;
  check("không đọc được DID người trình bày: chưa kiểm được", typeOf((await judge(deg, good)).m) === "1:unknown" && (await judge(deg, good)).m.state === null);
  world.didOk = true;
}

console.log("== Người nhận và mã một lần");
{
  const any = await make({}), anyOther = await make({});
  const items = [issue(1)];
  const ok = await judge(any, await answer(any, items));
  check("yêu cầu không nêu loại hay thuộc tính: một văn bằng hợp lệ là đủ, không có dòng đối chiếu nào", ok.m.state === true && ok.m.types.length === 0 && ok.m.fields.length === 0 && green(ok.m), ok.m);
  const replay = await judge(anyOther, buildAnswer(H, items, keys, any.signed));
  check("phát lại trả lời của yêu cầu khác: không xanh, nêu mã một lần", replay.m.state === false && /mã một lần/.test(replay.m.problems[0]!) && !green(replay.m), replay.m);
  const wrong = await judge(any, presentationPayload(H, items, keys, undefined, { domain: V2.did, challenge: any.req.nonce }));
  check("ký cho bên khác: không xanh", wrong.m.state === false && !green(wrong.m), wrong.m);
  const noCtx = await verifyPayload(buildAnswer(H, items, keys, any.signed), views, Date.now() + 1000);
  check("báo cáo không có phép mã một lần: không bao giờ là đủ", matchRequest(any.req, noCtx, { verifiableCredential: items.map((x) => x.plain) }).state === false);
  const empty = await judge(any, presentationPayload(H, [], keys, undefined, { domain: V.did, challenge: any.req.nonce }));
  check("không có văn bằng nào: không xanh", empty.m.state === false && !green(empty.m) && !empty.m.noContent, empty.m);
}

console.log("== Mã ngành (T3)");
{
  const deg = [1, 2, 4].map((t) => fieldsOfType(t));
  check("fieldsOfType 1/2/4 giống nhau và có vnu:majorCode ngay sau vnu:studentId, trước vnu:major", deg.every((x) => JSON.stringify(x) === JSON.stringify(deg[0])) && deg[0]!.indexOf("vnu:majorCode") === deg[0]!.indexOf("vnu:studentId") + 1 && deg[0]!.indexOf("vnu:major") === deg[0]!.indexOf("vnu:majorCode") + 1, deg[0]);
  check("bảng điểm và chứng chỉ không có mã ngành", !fieldsOfType(8).includes("vnu:majorCode") && !fieldsOfType(16).includes("vnu:majorCode"));
  check("REQUESTABLE_FIELDS có vnu:majorCode, có nhãn 'Mã ngành'", (REQUESTABLE_FIELDS as readonly string[]).includes("vnu:majorCode") && fieldLabel("vnu:majorCode") === "Mã ngành");
  const r = await make({ types: [1], fields: ["vnu:majorCode", "vnu:fullName"] });
  const a = await judge(r, await answer(r, [issue(1)]));
  const pr = await answer(r, [issue(1)]);
  check("yêu cầu hỏi mã ngành: người học mặc định đưa đúng mã ngành 7480201, văn bằng khớp", a.m.state === true && fieldOf(a.m) === "majorCode:given,fullName:given" && disclosedSubject((pr.vp.verifiableCredential as any[])[0])["vnu:majorCode"] === "7480201", a.m);
}

console.log("== Điều kiện giá trị (vp-request/v2)");
{
  const ISS = issuer.did, ISS2 = issuer2.did, OTHER = "did:vnu:0x" + "ee".repeat(32);
  // dựng văn bằng với các thuộc tính chọn, trả vc đã tiết lộ đúng `names`
  const vcOf = (o: Parameters<typeof issue>[1], names: string[]) => selectDisclosures(issue(1, o).plain, names) as Record<string, unknown>;
  const ALL = ["vnu:fullName", "vnu:majorCode", "vnu:classification", "vnu:graduationYear"];
  const hold = (c: any, vc: Record<string, unknown>, ranks?: any) => conditionHolds(c, vc, ranks);
  // 1. mỗi trường một phép cố định
  check("op cố định theo trường: issuer=in, majorCode=in, classification=gte, graduationYear=between", CONDITION_OP.issuer === "in" && CONDITION_OP.majorCode === "in" && CONDITION_OP.classification === "gte" && CONDITION_OP.graduationYear === "between");
  const v1 = vcOf({}, ALL);
  check("issuer in: đơn vị cấp nằm trong danh sách ⇒ đạt; ngoài ⇒ không đạt, nêu lý do", hold({ field: "issuer", op: "in", value: [OTHER, ISS] }, v1).ok && !hold({ field: "issuer", op: "in", value: [OTHER] }, v1).ok && /không nằm trong danh sách/.test(hold({ field: "issuer", op: "in", value: [OTHER] }, v1).why));
  check("majorCode in: 7480201 trong [7480201,7480202] ⇒ đạt; trong [7480202] ⇒ không đạt 'mã ngành là 7480201'", hold({ field: "majorCode", op: "in", value: ["7480202", "7480201"] }, v1).ok && hold({ field: "majorCode", op: "in", value: ["7480202"] }, v1).why === "mã ngành là 7480201");
  // 2. biên between
  const y = (year: string) => vcOf({ year }, ALL);
  const bt = (lo: number, hi: number, year: string) => hold({ field: "graduationYear", op: "between", value: [lo, hi] }, y(year)).ok;
  check("between đóng hai đầu: [2026,2026] với 2026 ⇒ đạt; [2020,2026] ⇒ đạt; [2026,2030] ⇒ đạt; [2027,2030] và [2020,2025] ⇒ không", bt(2026, 2026, "2026") && bt(2020, 2026, "2026") && bt(2026, 2030, "2026") && !bt(2027, 2030, "2026") && !bt(2020, 2025, "2026"));
  check("between: năm không phải 4 chữ số ('20260', 'abc', '26') ⇒ không đạt, nêu 'không phải số năm', không đoán", ["20260", "abc", "26"].every((v) => { const h = hold({ field: "graduationYear", op: "between", value: [1950, 2100] }, y(v)); return !h.ok && /không phải số năm/.test(h.why); }));
  // 3. gte theo rank
  const cl = (c: string, need: string, ranks?: any) => hold({ field: "classification", op: "gte", value: need }, vcOf({ classification: c }, ALL), ranks);
  check("gte theo rank: Xuất sắc ≥ Giỏi, Giỏi ≥ Giỏi đạt; Khá ≥ Giỏi, Trung bình ≥ Khá không đạt", cl("Xuất sắc", "Giỏi").ok && cl("Giỏi", "Giỏi").ok && !cl("Khá", "Giỏi").ok && !cl("Trung bình", "Khá").ok && cl("Khá", "Giỏi").why === "xếp loại là Khá");
  const custom = [{ value: "A", rank: 9 }, { value: "B", rank: 5 }, { value: "Giỏi", rank: 1 }];
  // 145.78 mục 4 (đặc tả mới): thứ bậc = hằng cố định ở giao diện; danh mục máy chủ chỉ gợi ý, giá trị khác hằng bị bỏ qua.
  // Ca cũ kỳ vọng "A ≥ B đạt theo ranks máy chủ" khoá hành vi cũ nên đổi thành: A, B không thuộc hằng ⇒ không đạt.
  check("gte: ranks máy chủ có giá trị ngoài hằng (A, B) ⇒ bị bỏ qua, không so được ⇒ không đạt; xếp loại không có trong danh mục ⇒ không đạt, không đoán", !cl("A", "B", custom).ok && !cl("Giỏi", "B", custom).ok && /không có trong danh mục nên không so được/.test(cl("Siêu", "Giỏi").why) && /"Siêu" không có trong danh mục/.test(cl("Giỏi", "Siêu").why) && !cl("Khá", "Giỏi", []).ok);
  // 145.79 mục 4: ranks máy chủ bị đảo (Trung bình cao nhất) vẫn phải theo hằng
  const flipped = [{ value: "Xuất sắc", rank: 1 }, { value: "Giỏi", rank: 2 }, { value: "Khá", rank: 3 }, { value: "Trung bình", rank: 4 }];
  check("ranks máy chủ đảo thứ bậc: 'Trung bình' KHÔNG thoả '≥ Giỏi'", !cl("Trung bình", "Giỏi", flipped).ok, JSON.stringify(cl("Trung bình", "Giỏi", flipped)));
  check("ranks máy chủ đảo thứ bậc: 'Xuất sắc' vẫn thoả '≥ Giỏi'; 'Khá' không thoả '≥ Giỏi'", cl("Xuất sắc", "Giỏi", flipped).ok && !cl("Khá", "Giỏi", flipped).ok, JSON.stringify([cl("Xuất sắc", "Giỏi", flipped), cl("Khá", "Giỏi", flipped)]));
  // 4. không lộ ⇒ trượt
  const hidden = vcOf({}, ["vnu:fullName"]);
  const hh = hold({ field: "majorCode", op: "in", value: ["7480201"] }, hidden);
  check("không tiết lộ thuộc tính được đặt điều kiện ⇒ KHÔNG đạt dù giá trị thật thoả: 'Mã ngành không được tiết lộ'", !hh.ok && hh.why === "Mã ngành không được tiết lộ", hh);
  check("không lộ xếp loại / năm tốt nghiệp cũng trượt; issuer không cần lộ (lấy từ văn bằng đã ký)", !hold({ field: "classification", op: "gte", value: "Khá" }, hidden).ok && !hold({ field: "graduationYear", op: "between", value: [2000, 2100] }, hidden).ok && hold({ field: "issuer", op: "in", value: [ISS] }, hidden).ok);
  const full = vcOf({}, Object.keys(disclosedSubject(issue(1).plain)).length ? ["vnu:fullName", "vnu:dateOfBirth", "vnu:studentId", "vnu:majorCode", "vnu:major", "vnu:faculty", "vnu:graduationYear", "vnu:classification"] : []);
  const blankCls = vcOf({ classification: "" }, ["vnu:fullName", "vnu:dateOfBirth", "vnu:studentId", "vnu:majorCode", "vnu:major", "vnu:faculty", "vnu:graduationYear"]);
  check("đưa hết mà văn bằng không có xếp loại: 'văn bằng không ghi xếp loại' (khác 'không được tiết lộ')", hold({ field: "classification", op: "gte", value: "Khá" }, blankCls).why === "văn bằng không ghi xếp loại" && full !== undefined);
  // 5. cùng một văn bằng
  const A = vcOf({ majorCode: "7480201", year: "2026" }, ALL), B = vcOf({ majorCode: "7480202", year: "2020" }, ALL);
  const conds = [{ field: "majorCode", op: "in", value: ["7480201"] }, { field: "graduationYear", op: "between", value: [2025, 2027] }] as any;
  const ev1 = evalConditions(conds, [A]), ev2 = evalConditions(conds, [B, A]);
  check("điều kiện thoả trên MỘT văn bằng ⇒ together=true; hai văn bằng mỗi cái thoả một điều kiện ⇒ từng điều kiện met nhưng together=false", ev1.together && ev1.items.every((i) => i.met) && ev2.together
    && (() => { const C = vcOf({ majorCode: "7480201", year: "2020" }, ALL), D = vcOf({ majorCode: "7480202", year: "2026" }, ALL); const e = evalConditions(conds, [C, D]); return e.items.every((i) => i.met) && !e.together; })());
  check("không có văn bằng nào ⇒ mọi điều kiện không đạt, lý do 'chưa có văn bằng hợp lệ nào', together=false", (() => { const e = evalConditions(conds, []); return e.items.every((i) => !i.met && i.why === "chưa có văn bằng hợp lệ nào") && !e.together; })());
  check("answerGaps: điều kiện chưa thoả được liệt kê kèm lý do; thoả cùng lúc thì rỗng; hai văn bằng mỗi cái một điều kiện ⇒ 'Không văn bằng nào đạt đồng thời'", (() => {
    const g1 = answerGaps({ types: [1], conditions: conds } as any, [{ vcType: 1, vc: A }]);
    const g2 = answerGaps({ types: [1], conditions: conds } as any, [{ vcType: 1, vc: B }]);
    const C = vcOf({ majorCode: "7480201", year: "2020" }, ALL), D = vcOf({ majorCode: "7480202", year: "2026" }, ALL);
    const g3 = answerGaps({ types: [1], conditions: conds } as any, [{ vcType: 1, vc: C }, { vcType: 1, vc: D }]);
    return g1.conditions.length === 0 && g2.conditions.length === 2 && /Mã ngành là một trong: 7480201 \(mã ngành là 7480202\)/.test(g2.conditions[0]!) && g3.conditions.join() === "Không văn bằng nào đạt đồng thời mọi điều kiện";
  })());
  check("requiredFields = fields của yêu cầu + thuộc tính các điều kiện cần lộ (không trùng, issuer không cần)", JSON.stringify(requiredFields({ fields: ["vnu:fullName", "vnu:majorCode"], conditions: [{ field: "majorCode", op: "in", value: ["7480201"] }, { field: "issuer", op: "in", value: [ISS] }, { field: "classification", op: "gte", value: "Giỏi" }] })) === '["vnu:fullName","vnu:majorCode","vnu:classification"]' && requiredFields({ conditions: undefined } as any).length === 0);

  // 6. qua đường đầy đủ: yêu cầu có điều kiện, người học trả lời, bộ xác minh + matchRequest
  const reqC = await make({ types: [1], conditions: [{ field: "issuer", op: "in", value: [ISS, ISS2] }, { field: "majorCode", op: "in", value: ["7480201"] }, { field: "classification", op: "gte", value: "Giỏi" }, { field: "graduationYear", op: "between", value: [2025, 2027] }] });
  const need = requiredFields(reqC.req);
  const good = await judge(reqC, await answer(reqC, [issue(1)], need));
  check("đủ 4 điều kiện trên cùng một văn bằng thật ⇒ đạt: state=true, 4 điều kiện 'met', chuỗi verify vẫn đạt", good.m.state === true && good.m.conditions.length === 4 && good.m.conditions.every((c) => c.state === "met") && good.report.overallValid === true, good.m);
  const lowCls = await judge(reqC, await answer(reqC, [issue(1, { classification: "Khá" })], need));
  check("xếp loại Khá < Giỏi ⇒ state=false, đúng một điều kiện 'unmet' (xếp loại), nêu lý do, văn bằng vẫn là thật", lowCls.m.state === false && lowCls.m.conditions.filter((c) => c.state === "unmet").length === 1 && /Xếp loại từ Giỏi trở lên/.test(lowCls.m.conditions.find((c) => c.state === "unmet")!.text) && lowCls.m.problems.some((x) => /Không đáp ứng điều kiện "Xếp loại từ Giỏi trở lên": xếp loại là Khá/.test(x)) && lowCls.report.overallValid === true, lowCls.m);
  const wrongIssuer = await judge(reqC, await answer(reqC, [issue(1, { by: issuer2 })], need));
  const reqI = await make({ types: [1], conditions: [{ field: "issuer", op: "in", value: [OTHER] }] });
  const notIn = await judge(reqI, await answer(reqI, [issue(1)], []));
  check("đơn vị cấp thứ hai (có trong danh sách) đạt; đơn vị ngoài danh sách ⇒ không đạt 'đơn vị cấp văn bằng không nằm trong danh sách'", wrongIssuer.m.state === true && notIn.m.state === false && notIn.m.problems.some((x) => /đơn vị cấp văn bằng không nằm trong danh sách/.test(x)), [wrongIssuer.m, notIn.m]);
  const hide = await judge(reqC, await answer(reqC, [issue(1)], ["vnu:fullName"]));
  check("người học KHÔNG lộ thuộc tính cần kiểm ⇒ các điều kiện về giá trị trượt (không lộ ⇒ trượt) và các thuộc tính ghi 'người học không đưa'", hide.m.state === false && hide.m.conditions.filter((c) => c.state === "unmet").length === 3 && fieldOf(hide.m) === "majorCode:withheld,graduationYear:withheld", hide.m);
  // Khẳng định ký sẵn (24/12/2026): đạt điều kiện xếp loại mà không lộ xếp loại thật.
  const RANKS = CLASSIFICATION_RANKS.map((r) => r.value), GTE = CLASSIFICATION_RANKS.map((r) => thresholdName(r.rank));
  const askC = (value: string, extra: object = {}) => make({ types: [1], conditions: [{ field: "classification", op: "gte", value }], ...extra });
  const digestCount = (vc: any) => vc.credentialSubject["vnu:sd"].digests.length;
  check("mọi xếp loại cho cùng số băm, đủ 4 mục khẳng định đúng/sai: đếm băm không suy ra được xếp loại", RANKS.length === 4 && RANKS.every((c) => {
    const vc = issue(1, { classification: c }).plain as any, subj = disclosedSubject(vc);
    return digestCount(vc) === 12 && GTE.every((g, i) => subj[g] === (RANKS.indexOf(c) <= i));
  }));
  for (const have of RANKS) for (const need of RANKS) {
    const r = await askC(need), p = await answer(r, [issue(1, { classification: have })]), j = await judge(r, p);
    const sent = attributeNames((p.vp.verifiableCredential as any[])[0]);
    const ok = RANKS.indexOf(have) <= RANKS.indexOf(need);
    check(`có ${have}, hỏi từ ${need}: ${ok ? "đạt" : "không đạt"}; chỉ gửi đúng một mục khẳng định, bản gửi không chứa mục xếp loại`,
      j.m.state === ok && j.report.overallValid === true && sent.join() === GTE[RANKS.indexOf(need)] && !JSON.stringify(p).includes('"vnu:classification"')
      && j.m.conditions[0]!.state === (ok ? "met" : "unmet") && (ok || j.m.conditions[0]!.why === `xếp loại dưới ${need}`), [sent, j.m]);
  }
  {
    const r = await askC("Giỏi"), blind = await judge(r, await answer(r, [issue(1)], []));
    check("người học bỏ chọn mục khẳng định: không đạt, lý do 'Xếp loại không được tiết lộ'", blind.m.state === false && blind.m.conditions[0]!.why === "Xếp loại không được tiết lộ", blind.m);
    const other = await judge(r, await answer(r, [issue(1)], [thresholdName(4)]));
    check("đưa mục của bậc khác bậc được hỏi: không tự suy, không đạt", other.m.state === false, other.m);
    const both = await askC("Giỏi", { fields: ["vnu:classification"] });
    const p = await answer(both, [issue(1)]);
    check("bên hỏi đòi thẳng xếp loại: gửi xếp loại thật, không gửi thêm mục khẳng định", attributeNames((p.vp.verifiableCredential as any[])[0]).join() === "vnu:classification" && (await judge(both, p)).m.state === true);
    check("askedNames: văn bằng cũ không có mục khẳng định thì rơi về xếp loại thật; exactFields không coi đó là trường bên hỏi đòi",
      askedNames(selectDisclosures(issue(1).plain, ["vnu:classification"]), r.req).join() === "vnu:classification" && exactFields(r.req).length === 0 && exactFields(both.req).join() === "vnu:classification");
    const old = selectDisclosures(issue(1).plain, ["vnu:classification"]);
    check("văn bằng cũ lộ xếp loại thật vẫn đạt điều kiện; answerGaps của mục khẳng định rỗng", conditionHolds(r.req.conditions![0]!, old).ok
      && (() => { const g = answerGaps(r.req, [{ vcType: 1, vc: selectDisclosures(issue(1).plain, [thresholdName(3)]) }]); return g.fields.length + g.conditions.length + g.types.length === 0; })());
    const odd = { credentialSubject: { id: H.did, [thresholdName(3)]: "true" } };
    check('mục khẳng định là chuỗi "true" chứ không phải boolean: không đạt', !conditionHolds(r.req.conditions![0]!, odd).ok);
    check("sau đại học bỏ trống xếp loại: không có mục khẳng định nào", !attributeNames(issue(2, { classification: "" }).plain).some((n) => thresholdOf(n)));
    const shown = subjectView(selectDisclosures(issue(1, { classification: "Khá" }).plain, [thresholdName(3)]));
    check("hiển thị: 'Xếp loại từ Giỏi trở lên: Không đạt'; bản đầy đủ không lặp mục khẳng định bên cạnh xếp loại",
      shown.rows.length === 1 && shown.rows[0]!.label === "Xếp loại từ Giỏi trở lên" && shown.rows[0]!.value === "Không đạt" && !subjectView(issue(1).plain).rows.some((x) => thresholdOf(x.key)), shown);
  }
  // cùng một văn bằng, qua bộ đối chiếu đầy đủ
  const split = await judge(reqC, await answer(reqC, [issue(1, { classification: "Khá" }), issue(1, { year: "2018" })], need));
  check("hai văn bằng, mỗi cái trượt một điều kiện khác nhau ⇒ không đạt (điều kiện phải thoả đồng thời trên CÙNG một văn bằng)", split.m.state === false && split.m.problems.some((x) => /Không có văn bằng nào đáp ứng đồng thời mọi điều kiện|Không đáp ứng điều kiện/.test(x)), split.m);
  const together = await judge(reqC, await answer(reqC, [issue(1, { classification: "Khá" }), issue(1)], need));
  check("có một văn bằng đủ điều kiện kèm một văn bằng không đủ ⇒ đạt (đủ ở một văn bằng), nhưng không có lỗi 'đồng thời'", together.m.state === true && !together.m.problems.some((x) => /đồng thời/.test(x)), together.m);
  // 7. chuỗi không trả lời ⇒ unknown
  world.down = true;
  const pend = await judge(reqC, await answer(reqC, [issue(1)], need));
  world.down = false;
  check("chuỗi không trả lời: điều kiện 'unknown' (không 'unmet'), state=null, không bao giờ đạt", pend.m.state === null && pend.m.conditions.every((c) => c.state === "unknown") && !pend.m.problems.some((x) => /Không đáp ứng điều kiện/.test(x)), pend.m);
  // 8. v1 ⇒ phiên bản cũ
  const v1code = reqC.p.code.replace(/^2\./, "1.");
  let e1 = ""; try { decodeRequest(v1code); } catch (e) { e1 = (e as Error).message; }
  check("mã phiên bản 1 ⇒ từ chối, câu nêu 'phiên bản cũ' và bảo xin yêu cầu mới (khác câu 'không hợp lệ' chung)", /\(phiên bản cũ\)\. Hãy xin bên hỏi tạo yêu cầu mới\./.test(e1), e1);
  // 9. chữ ký phủ conditions
  const sig = decodeRequest(reqC.p.code);
  const tampered = { ...sig, req: { ...sig.req, conditions: [{ field: "majorCode", op: "in", value: ["7480201", "7480202"] }, ...sig.req.conditions!.slice(1)] } } as typeof sig;
  const stripped = { ...sig, req: { ...sig.req, conditions: undefined } } as typeof sig; delete (stripped.req as any).conditions;
  check("chữ ký phủ conditions: sửa giá trị điều kiện, hoặc bỏ điều kiện ⇒ 'signature'; bản gốc ⇒ hợp lệ", requestProblem(sig) === null && requestProblem(tampered)?.code === "signature" && requestProblem(stripped)?.code === "signature");
  check("điều kiện lọt vào mã gọn KHÔNG kèm phép so (nhãn phép cố định theo trường, không có chỗ để bên gửi đổi)", (() => { const extra = JSON.parse(Buffer.from(reqC.p.code.split(".")[8]!, "base64url").toString()); return Array.isArray(extra.c) && extra.c.every((e: unknown[]) => e.length === 2 && ["i", "m", "c", "y"].includes(e[0] as string)) && !JSON.stringify(extra).includes('"gte"') && !JSON.stringify(extra).includes('"between"') && JSON.stringify(sig.req.conditions!.map((c) => c.op)) === '["in","in","gte","between"]'; })());
}

console.log(`\nđối chiếu yêu cầu: ${pass}/${pass + fail} đạt`);
process.exit(fail ? 1 : 0);
