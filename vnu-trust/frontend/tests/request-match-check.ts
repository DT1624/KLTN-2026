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
import { fieldLabel } from "../src/lib/vcDisplay";
import { presentationPayload, verifyPayload, type ChainViews, type PresentItem, type SharePayload } from "../src/lib/verify";
import { attributeNames, credentialContent, disclosedSubject, selectDisclosures } from "../src/lib/selectiveDisclosure";
import { buildAnswer, requestedNames } from "../src/lib/vpAnswer";
import { createRequest, decodeRequest, openAnswer, REQUESTABLE_FIELDS, requestKeys, sealAnswer, type RequestOptions } from "../src/lib/vpRequest";
import { answerGaps, fieldsOfType, matchRequest, type RequestMatch } from "../src/lib/requestMatch";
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
const form = { ...emptyRecipient(), holderAddress: H.address, holderDid: H.did, fullName: "Hoàng Thị Ánh Tuyết", dateOfBirth: "2004-05-17", studentId: "22028334",
  major: "Khoa học máy tính", faculty: "Trường Đại học Công nghệ", year: "2026", classification: "Xuất sắc", gpa: "3.42", totalCredits: "136",
  courses: "Giải tích 1; 3; 8.5", certificateName: "An toàn thông tin", result: "Đạt loại giỏi" };

console.log("== Danh sách thuộc tính khớp văn bằng cấp thật");
const namesOfKind = (t: number) => attributeNames(buildCredential(issuer, t, form, 1, "", null).vc);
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
const world = { roots: new Map<string, number>(), index: new Map<string, number>(), revoked: new Set<number>(), down: false, listDown: false, didOk: true as boolean | null };
const bits = (xs: Iterable<number>) => { const b = new Uint8Array(16384); for (const i of xs) b[i >> 3]! |= 0x80 >> (i & 7); return b; };
const views = {
  getRoot: async (r: string) => (world.down ? null : { exists: world.roots.has(r), issuer: issuer.address, vcType: world.roots.get(r) ?? 0, revoked: false }),
  getRootIndices: async (r: string) => (world.down ? null : [world.index.get(r)!]),
  getStatusList: async (_: string, p: number) => (world.down || world.listDown ? null : bits(p === 2 ? world.index.values() : p === 0 ? world.revoked : [])),
  hasActiveDid: async (a: string) => (world.down ? null : a === H.address ? world.didOk : true), isActiveIssuer: async () => (world.down ? null : true),
} as ChainViews;
let next = 1;
/** Cấp một văn bằng và neo lô một lá. `legacy`: dạng cũ, thuộc tính phẳng. */
function issue(type: number, o: { expiresAt?: string; legacy?: boolean; classification?: string; courses?: string } = {}): PresentItem {
  const i = next++;
  const b = buildCredential(issuer, type, { ...form, classification: o.classification ?? form.classification, courses: o.courses ?? form.courses }, i, o.expiresAt ?? "", null);
  let vc = b.vc, hash = b.contentHash;
  if (o.legacy) {
    const raw = { ...credentialContent(b.vc), credentialSubject: disclosedSubject(b.vc) };
    vc = createProof(raw, { wallet: issuer, purpose: "assertionMethod", created: b.issuedAt }); hash = sha3_256Hex(raw);
  }
  const { root, proofs } = buildTree([leafOf(hash)]);
  world.roots.set(root, type); world.index.set(root, i);
  return { vcId: b.vcId, plain: vc, meta: { issuerAddress: issuer.address, vcType: type, statusIndex: i, merkleRoot: root, merkleProof: proofs[0]!, proofValue: (vc.proof as any).proofValue } };
}
const keys = new Map([[issuer.address, issuer.publicKeyHex]]);
const make = async (o: Partial<RequestOptions>) => {
  const p = await createRequest(V, { ttlSeconds: 900, ...o }, async (b) => ({ expiresAt: new Date(Date.now() + b.ttlSeconds * 1000).toISOString() }));
  return { p, signed: decodeRequest(p.code), req: decodeRequest(p.code).req };
};
type Req = Awaited<ReturnType<typeof make>>;
/** Người học dùng lựa chọn mặc định (đúng phần được hỏi) hoặc `names`; trả lời đi qua mã hoá rồi mở lại như thật. */
async function answer(r: Req, items: PresentItem[], names?: string[]): Promise<SharePayload> {
  const payload = buildAnswer(H, items, keys, r.signed, { select: (it, fields) => selectDisclosures(it.plain, names ?? requestedNames(it.plain, fields)) });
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
  check("phía người học: không còn thiếu gì", JSON.stringify(answerGaps(both.req, (p.vp.verifiableCredential as any[]).map((vc, i) => ({ vcType: items[i]!.meta.vcType, vc })))) === '{"types":[],"fields":[]}');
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
  check("thuộc tính đã đưa nhưng đơn vị cấp để trống: văn bằng không có, không nói người học không đưa", fieldOf(blank.m) === "fullName:given,classification:absent,gpa:absent", blank.m);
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
  const all = await judge(r, await answer(r, [issue(8, { courses: "" })], ["vnu:fullName", "vnu:studentId", "vnu:gpa", "vnu:totalCredits"]));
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

console.log(`\nđối chiếu yêu cầu: ${pass}/${pass + fail} đạt`);
process.exit(fail ? 1 : 0);
