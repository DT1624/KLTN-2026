// Tiết lộ chọn lọc từng thuộc tính: vector chung với Go, cấp mới / cấp lại, bản chia sẻ không lộ thuộc tính bị giấu,
// bộ xác minh bắt mục giả, két đòi đủ mục, giao diện chọn thuộc tính.
//   cd frontend && ../tests/node_modules/.bin/tsx tests/selective-disclosure-check.ts
import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { createProof, verifyProof as verifyDI } from "../src/lib/dataIntegrity";
import { buildTree, leafOf } from "../src/lib/merkle";
import { vcIdHash } from "../src/lib/vcid";
import { buildCredential, emptyRecipient, recipientFromSubject, type RecipientForm } from "../src/lib/vcBuild";
import { checkCredential, decryptShare, encryptShare, sealForInbox } from "../src/lib/vcCrypto";
import { memoryVaultStore, openVault } from "../src/lib/vault";
import { presentationPayload, verifyPayload, type ChainViews, type SharePayload } from "../src/lib/verify";
import { fakeViews, newBatch, newIssuer, newWorld, rootKeyOf } from "./support/fake-views-v3";
import { cardOf } from "../src/lib/verifyView";
import { fieldLabel, subjectName, subjectView, vaultTitle } from "../src/lib/vcDisplay";
import {
  attributeNames, checkDisclosures, concealSubject, credentialContent, disclosedSubject, disclosureDigest, isSelective,
  MAX_ATTRIBUTES, selectDisclosures, stripDisclosures, type Disclosure,
} from "../src/lib/selectiveDisclosure";
import { GPA_COMMIT, gpaMarkOf } from "../src/lib/catalog";
import DisclosurePicker from "../src/components/DisclosurePicker";

(globalThis as any).location ??= { origin: "https://vnu-trust.test" };
let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail: unknown = "") => {
  if (ok) pass++; else fail++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail !== "" ? `  -> ${typeof detail === "string" ? detail : JSON.stringify(detail)}` : ""}`);
};
const throws = (f: () => unknown) => { try { f(); return false; } catch { return true; } };
const N_SD = "Thuộc tính được tiết lộ khớp văn bằng";

console.log("== Vector chung (Python hashlib; Go đọc cùng tệp ở internal/disclosure)");
{
  const fx = JSON.parse(readFileSync(new URL("./fixtures/selective-disclosure-vectors.json", import.meta.url), "utf8"));
  check("tệp vector đủ ca", fx.digests.length >= 7 && fx.cases.length >= 50, [fx.digests.length, fx.cases.length]);
  for (const d of fx.digests) check(`băm: ${d.name}`, disclosureDigest(d.disclosure) === d.digest, disclosureDigest(d.disclosure));
  for (const c of fx.cases) {
    const r = checkDisclosures(c.vc);
    check(`kiểm: ${c.name}`, r.problem === c.problem && r.disclosed === c.disclosed && r.hidden === c.hidden, r);
  }
  check("băm nội dung không đổi khi bỏ bớt mục", fx.cases.slice(0, 4).every((c: any) => sha3_256Hex(credentialContent(c.vc)) === fx.contentHash));
  check("số không hữu hạn không băm được", throws(() => disclosureDigest(["A".repeat(22), "vnu:gpa", Infinity])));
}

function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const issuer = mkWallet("issuer"), holder = mkWallet("holder");
const base: RecipientForm = { ...emptyRecipient(), holderAddress: holder.address, holderDid: holder.did, fullName: "Hoàng Thị Ánh Tuyết" };
const FORMS: Record<number, RecipientForm> = {
  1: { ...base, dateOfBirth: "2004-05-17", studentId: "22028334", major: "Khoa học máy tính", faculty: "Trường Đại học Công nghệ", year: "2026", classification: "Xuất sắc" },
  8: { ...base, studentId: "22028334", gpa: "3.42", totalCredits: "136", courses: "Giải tích 1; 3; 8.5\nĐại số tuyến tính; 4; 9.0" },
  16: { ...base, certificateName: "An toàn thông tin cơ bản", result: "Đạt loại giỏi" },
};
const build = (type: number, idx = 7, replaces: string | null = null) => buildCredential(issuer, type, FORMS[type]!, idx, "", replaces);
const itemsOf = (vc: Record<string, unknown>) => vc["vnu:disclosures"] as Disclosure[];
const diOk = (vc: Record<string, unknown>) => verifyDI(vc, issuer.publicKeyHex, { purpose: "assertionMethod", controllerDid: issuer.did }).ok;
/** Mọi giá trị vô hướng nằm trong một giá trị bất kỳ. */
const scalars = (v: unknown): string[] => (typeof v === "object" && v !== null ? Object.values(v).flatMap(scalars) : [String(v)]);
/** `x` có trong văn bản JSON: dạng chuỗi có ngoặc, hoặc nằm lẫn trong chuỗi khác (trừ tên mục: "vnu:classification" là phần đầu của tên mục khẳng định "vnu:classificationGte1"; chỉ xét giá trị dài, vì "2026" còn là năm của validFrom và giá trị ngắn trùng ngẫu nhiên với mã hex). */
const inText = (text: string, x: string) => text.includes(JSON.stringify(x)) || (x.length > 5 && !x.startsWith("vnu:") && text.includes(x));

console.log("== Cấp mới: ba loại văn bằng");
for (const type of [1, 8, 16]) {
  const b = build(type), items = itemsOf(b.vc), content = credentialContent(b.vc);
  const subj = b.vc.credentialSubject as any;
  check(`loại ${type}: credentialSubject chỉ có id và khối băm`, Object.keys(subj).sort().join() === "id,vnu:sd" && subj.id === holder.did);
  check(`loại ${type}: đủ mục, kiểm đạt, không ẩn mục nào`, items.length === subj["vnu:sd"].digests.length && checkDisclosures(b.vc).problem === null && checkDisclosures(b.vc).hidden === 0);
  check(`loại ${type}: mỗi mục một muối 16 byte`, new Set(items.map((d) => d[0])).size === items.length && items.every((d) => Buffer.from(d[0], "base64url").length === 16));
  const asIssued = items.map(disclosureDigest);
  check(`loại ${type}: digests là bản xếp tăng dần của băm các mục`, JSON.stringify(subj["vnu:sd"].digests) === JSON.stringify([...asIssued].sort()));
  check(`loại ${type}: contentHash và chữ ký phủ bản không có mục thuộc tính`, sha3_256Hex(content) === b.contentHash && diOk(stripDisclosures(b.vc)));
  const signedText = canonicalize(stripDisclosures(b.vc));
  const leaked = items.flatMap((d) => [d[0], ...scalars(d[2])]).filter((x) => inText(signedText, x));
  check(`loại ${type}: phần đơn vị cấp ký (gồm name, description) không chứa giá trị hay muối nào`, leaked.length === 0, leaked);
}
{
  const shuffled = Array.from({ length: 40 }, () => { const b = build(1); return itemsOf(b.vc).map(disclosureDigest).join() === (b.vc.credentialSubject as any)["vnu:sd"].digests.join(); });
  // 24/12/2026 (C2 bước 1): cam kết GPA ngẫu nhiên mỗi lần cấp nên phải dò trên CÙNG một bản. Mục mốc GPA (B1) là boolean,
  // phép dò theo giá trị không thấy được boolean (chúng được dò bằng TÊN mục ở các ca rò bên dưới).
  const one = build(8).vc;
  check("đối chứng: phép dò tìm thấy giá trị khi bản chia sẻ giữ đủ mục", itemsOf(one).filter((d) => typeof d[2] !== "boolean").flatMap((d) => scalars(d[2])).every((x) => inText(canonicalize(one), x)));
  check("đối chứng: thứ tự mục thường khác thứ tự băm (phép xếp có tác dụng)", shuffled.some((same) => !same));
  check("bảng điểm không có học phần thì không có mục học phần", !attributeNames(buildCredential(issuer, 8, { ...FORMS[8]!, courses: "" }, 7, "", null).vc).includes("vnu:courses"));
  let n = 0; const salt = () => String(n++).padStart(22, "A");
  const many = (k: number) => Object.fromEntries(Array.from({ length: k }, (_, i) => [`vnu:a${i}`, i]));
  check(`dựng: ${MAX_ATTRIBUTES} thuộc tính được, nhiều hơn thì từ chối`, !throws(() => concealSubject("did:x", many(MAX_ATTRIBUTES), salt)) && throws(() => concealSubject("did:x", many(MAX_ATTRIBUTES + 1), salt)));
  // Nửa cặp surrogate đứng lẻ: encoding/json của Go đổi thành U+FFFD nên băm hai bên lệch nhau.
  const LONE = /ký tự hỏng/, why = (v: unknown) => { try { concealSubject("did:x", { "vnu:a": v }, salt); return ""; } catch (e) { return (e as Error).message; } };
  for (const [name, v] of [["nửa đầu ở cuối", "An\ud83d"], ["nửa sau ở đầu", "\ude00An"], ["hai nửa ngược thứ tự", "\ude00\ud83d"], ["trong mảng đối tượng", [{ name: "Giải tích\ud800" }]], ["ở khoá lồng nhau", { "k\udc00": 1 }]] as [string, unknown][]) {
    check(`dựng: surrogate lẻ (${name}) thì từ chối, nói rõ lý do`, LONE.test(why(v)), why(v));
  }
  check("dựng: biểu tượng đủ cặp, tiếng Việt, số và giá trị lồng nhau vẫn nhận", why([{ "tên 😀": "Giải tích 😀", n: 3, ok: true, x: null }]) === "");
  check("cấp văn bằng có họ tên chứa surrogate lẻ thì từ chối", throws(() => buildCredential(issuer, 1, { ...FORMS[1]!, fullName: "An\ud83d" }, 7, "", null)));
  check("dựng: tên bị cấm thì từ chối", ["id", "type", "vnu:sd", "x"].every((k) => throws(() => concealSubject("did:x", { [k]: "1" }, salt))));
}

console.log("== Cấp lại từ văn bằng mới và cũ");
/** Bỏ các mục thêm ở B1/C2 (mốc GPA, cam kết): chúng suy ra từ `vnu:gpa`, cam kết ngẫu nhiên mỗi lần cấp. */
const withoutGpaExtras = (s: Record<string, unknown>) => Object.fromEntries(Object.entries(s).filter(([k]) => gpaMarkOf(k) === null && k !== GPA_COMMIT));
/** Văn bằng DẠNG CŨ: thuộc tính để phẳng trong credentialSubject, đơn vị cấp ký như trước khi có tiết lộ chọn lọc. */
function legacy(type: number, idx = 7) {
  const b = build(type, idx);
  // 24/12/2026: văn bằng cũ không có mục mốc GPA và cam kết.
  const raw = { ...credentialContent(b.vc), credentialSubject: withoutGpaExtras(disclosedSubject(b.vc)) };
  const vc = createProof(raw, { wallet: issuer, purpose: "assertionMethod", created: b.issuedAt });
  return { ...b, vc, contentHash: sha3_256Hex(raw), proofValue: (vc.proof as any).proofValue as string };
}
for (const type of [1, 8, 16]) {
  for (const [kind, old] of [["mới", build(type)], ["cũ", legacy(type)]] as const) {
    const form = recipientFromSubject(disclosedSubject(old.vc), holder.address, holder.did);
    const want = { ...FORMS[type]!, courses: FORMS[type]!.courses };
    check(`loại ${type}, văn bằng ${kind}: điền lại đúng mọi trường`, JSON.stringify(form) === JSON.stringify(want), form);
    const re = buildCredential(issuer, type, form, 9, "", old.vcId);
    check(`loại ${type}, văn bằng ${kind}: bản cấp lại là dạng mới, muối mới, trỏ về bản cũ`,
      isSelective(re.vc) && re.vc["vnu:replaces"] === old.vcId && JSON.stringify(withoutGpaExtras(disclosedSubject(re.vc))) === JSON.stringify(withoutGpaExtras(disclosedSubject(old.vc)))
      // Cấp lại sinh r mới: cam kết khác bản trước (đặc tả C2: hai lần cấp không liên kết được qua cam kết).
      && (type !== 8 || (typeof disclosedSubject(re.vc)[GPA_COMMIT] === "string" && disclosedSubject(re.vc)[GPA_COMMIT] !== disclosedSubject(old.vc)[GPA_COMMIT]))
      && !itemsOf(re.vc).some((d) => (itemsOf(old.vc) ?? []).some((o) => o[0] === d[0])));
  }
}

console.log("== Hiển thị");
{
  const full = build(8).vc, old = legacy(8).vc;
  check("bản đủ mục hiển thị y như văn bằng cũ", JSON.stringify(subjectView(full)) === JSON.stringify(subjectView(old)) && subjectView(full).rows.length === 4 && subjectView(full).courses.length === 2, subjectView(full));
  const part = selectDisclosures(full, ["vnu:gpa"]);
  const v = subjectView(part);
  // 24/12/2026: bảng điểm có 10 mục (thêm 4 mốc GPA và cam kết), trước là 5.
  check("bản chọn một thuộc tính: một dòng, 9 thuộc tính không được tiết lộ, không có học phần", v.rows.length === 1 && v.rows[0]!.label === "Điểm trung bình (GPA)" && v.hidden === 9 && v.courses.length === 0, v);
  check("không hiện khối băm thành dòng", !JSON.stringify(subjectView(full)).includes("vnu:sd"));
  check("họ tên: có khi tiết lộ, rỗng khi giấu", subjectName(full) === FORMS[8]!.fullName && subjectName(part) === "");
  check("tiêu đề trong két lấy ngành từ mục thuộc tính", vaultTitle(build(1).vc, 1) === "Bằng cử nhân: Khoa học máy tính" && vaultTitle(selectDisclosures(build(1).vc, []), 1) === "Bằng cử nhân");
  check("nhãn thuộc tính", fieldLabel("vnu:courses") === "Danh sách học phần" && fieldLabel("vnu:gpa") === "Điểm trung bình (GPA)" && fieldLabel("vnu:la") === "vnu:la");
}

console.log("== Bản chia sẻ");
const NOW = Date.now() + 60_000;
interface Sent { payload: SharePayload; views: ChainViews; full: ReturnType<typeof build>[] }
/** Neo một lô gồm các văn bằng `bs`, người học chia sẻ bản đã chọn thuộc tính theo `pick`. */
function send(bs: ReturnType<typeof build>[], type: number, pick: (vc: Record<string, unknown>) => Record<string, unknown>): Sent {
  const { root, proofs } = buildTree(bs.map((b) => leafOf(b.contentHash)));
  const items = bs.map((b, i) => ({
    vcId: b.vcId, plain: pick(b.vc),
    meta: { issuerAddress: issuer.address, vcType: type, statusIndex: 7 + i, merkleRoot: root, merkleProof: proofs[i]!, proofValue: b.proofValue },
  }));
  // v3: chuỗi giả có trạng thái (frontend/tests/support/fake-views-v3.ts): lô = dải liền kề [7, 7+n) của đơn vị cấp; xác minh dùng gói gọn get_verify_bundle_multi.
  const w = newWorld();
  w.issuers.set(issuer.address, newIssuer());
  w.batches.set(rootKeyOf(root), newBatch({ issuer: issuer.address, vcType: type, start: 7, count: bs.length }));
  const views = fakeViews(w);
  return { payload: presentationPayload(holder, items, new Map([[issuer.address, issuer.publicKeyHex]])), views, full: bs };
}
/** Người học sửa văn bằng rồi tự ký lại bản trình bày: chữ ký người trình bày vẫn đúng. */
function resign(s: Sent, mutate: (vc: any) => void): Sent {
  const vcs = structuredClone(s.payload.vp.verifiableCredential) as any[];
  mutate(vcs[0]);
  const { proof: _p, ...vp } = s.payload.vp;
  const signed = createProof({ ...vp, verifiableCredential: vcs }, { wallet: holder, purpose: "authentication" });
  return { ...s, payload: { ...s.payload, vp: signed, holderProof: (signed.proof as any).proofValue } };
}
for (const type of [1, 8, 16]) {
  const b = build(type), before = canonicalize(b.vc);
  const names = attributeNames(b.vc);
  for (const shown of [[], names.slice(0, 1), names.slice(-1), names.slice(1), names]) {
    const s = send([b], type, (vc) => selectDisclosures(vc, shown));
    const { blob, key } = await encryptShare(s.payload as any);
    const text = JSON.stringify(s.payload) + JSON.stringify(await decryptShare(blob, key));
    const hiddenItems = itemsOf(b.vc).filter((d) => !shown.includes(d[1]));
    const shownText = itemsOf(b.vc).filter((d) => shown.includes(d[1])).flatMap((d) => scalars(d[2]));
    const leaks = hiddenItems.flatMap((d) => [d[0], d[1], ...scalars(d[2])]).filter((x) => !shownText.includes(x) && inText(text, x));
    const sentItems = itemsOf((s.payload.vp.verifiableCredential as any[])[0]);
    check(`loại ${type}, lộ ${shown.length}/${names.length}: JSON bản chia sẻ không chứa tên, muối, giá trị bị giấu`,
      leaks.length === 0 && JSON.stringify(sentItems.map((d) => d[1])) === JSON.stringify(shown), leaks);
    const r = await verifyPayload(s.payload, s.views, NOW);
    const c = r.checks.find((x) => x.name === N_SD);
    check(`loại ${type}, lộ ${shown.length}/${names.length}: xác minh đạt, nêu đúng số không tiết lộ`,
      r.overallValid === true && c?.passed === true && c.group === "integrity" && !c.advisory && c.detail.includes(`${names.length - shown.length} thuộc tính không được tiết lộ`),
      r.checks.filter((x) => x.passed !== true));
  }
  check(`loại ${type}: bản trong két không bị sửa khi chọn`, canonicalize(b.vc) === before);
}
{
  // Hai văn bằng, mỗi cái một lựa chọn riêng.
  const a = build(1, 7), b = build(1, 8);
  const s = send([a, b], 1, (vc) => selectDisclosures(vc, vc.id === a.vcId ? ["vnu:major"] : ["vnu:classification"]));
  const r = await verifyPayload(s.payload, s.views, NOW);
  const [va, vb] = s.payload.vp.verifiableCredential as any[];
  check("hai văn bằng chọn khác nhau: mỗi bản chỉ lộ đúng phần của nó", r.overallValid === true && attributeNames(va).join() === "vnu:major" && attributeNames(vb).join() === "vnu:classification");
  const card = cardOf(r, va, a.vcId);
  check("thẻ xác minh: nội dung đã xác thực, tiêu đề không lộ ngành", card.contentNote === "ok" && card.title === "Bằng cử nhân" && !JSON.stringify(card).includes("Hoàng"), card.title);
  check("chọn tên không có trong văn bằng: không thêm gì", itemsOf(selectDisclosures(a.vc, ["vnu:gpa", "id"])).length === 0);
}
{
  const b = legacy(1);
  const s = send([b], 1, (vc) => selectDisclosures(vc, []));
  const r = await verifyPayload(s.payload, s.views, NOW);
  check("văn bằng cũ: chọn thuộc tính không đổi gì, vẫn xác minh đạt, không thêm phép mới",
    selectDisclosures(b.vc, []) === b.vc && r.overallValid === true && !r.checks.some((c) => c.name === N_SD), r.checks.filter((c) => c.passed !== true));
  // Dạng cũ nhất: chữ ký tách rời trên văn bằng không proof.
  const raw = credentialContent(b.vc);
  const d = send([{ ...b, vc: raw, contentHash: sha3_256Hex(raw), proofValue: signMessage(issuer, canonicalize(raw)) }], 1, (vc) => vc);
  check("văn bằng cũ chữ ký tách rời: vẫn xác minh đạt", (await verifyPayload(d.payload, d.views, NOW)).overallValid === true);
  const n = build(1), nraw = credentialContent(n.vc);
  const e = send([{ ...n, vc: { ...nraw, "vnu:disclosures": itemsOf(n.vc) }, proofValue: signMessage(issuer, canonicalize(nraw)) }], 1, (vc) => selectDisclosures(vc, ["vnu:major"]));
  check("dạng chọn lọc với chữ ký tách rời: chữ ký phủ bản không có mục", (await verifyPayload(e.payload, e.views, NOW)).overallValid === true);
}

console.log("== Người học gian lận rồi tự ký lại bản trình bày");
const other = build(8);
const forgeries: Array<[string, (vc: any) => void, string]> = [
  ["sửa giá trị một mục", (vc) => { vc["vnu:disclosures"][0][2] = "4.00"; }, "không khớp băm"],
  ["thêm mục bịa", (vc) => { vc["vnu:disclosures"].push(["A".repeat(22), "vnu:award", "Thủ khoa"]); }, "không khớp băm"],
  ["mượn mục của văn bằng khác", (vc) => { vc["vnu:disclosures"] = [itemsOf(other.vc).find((d) => d[1] === "vnu:gpa")]; }, "không khớp băm"],
  ["lặp một mục", (vc) => { vc["vnu:disclosures"].push(vc["vnu:disclosures"][0]); }, "trùng tên"],
  ["mục tên id", (vc) => { vc["vnu:disclosures"].push(["A".repeat(22), "id", "did:vnu:0x1"]); }, "tên không được phép"],
  ["mục tên __proto__", (vc) => { vc["vnu:disclosures"].push(["A".repeat(22), "__proto__", { "vnu:gpa": "4.00" }]); }, "tên không được phép"],
  ["mục sai kiểu", (vc) => { vc["vnu:disclosures"] = { "vnu:gpa": "4.00" }; }, "sai cấu trúc"],
  // Một mục nhiều hơn số băm đã ký (tính từ văn bằng, không ghi cứng).
  ["quá số băm", (vc) => { const d = itemsOf(vc); vc["vnu:disclosures"] = Array.from({ length: vc.credentialSubject["vnu:sd"].digests.length + 1 }, () => d[0]); }, "nhiều hơn số băm"],
];
for (const [name, mutate, why] of forgeries) {
  const s = resign(send([build(8)], 8, (vc) => selectDisclosures(vc, ["vnu:gpa"])), mutate);
  const r = await verifyPayload(s.payload, s.views, NOW);
  const id = s.full[0]!.vcId;
  const bad = r.checks.filter((c) => c.passed !== true);
  check(`${name}: chỉ phép thuộc tính không đạt, kết luận không hợp lệ, nội dung không được coi là xác thực`,
    bad.length === 1 && bad[0]!.name === N_SD && bad[0]!.passed === false && bad[0]!.detail.includes(why)
    && r.overallValid === false && r.authenticByVcId[id] === false && r.statusByVcId[id]?.state === "tampered", bad);
}
{
  const s = resign(send([build(8)], 8, (vc) => selectDisclosures(vc, ["vnu:gpa"])), (vc) => {
    const d = ["A".repeat(22), "vnu:award", "Thủ khoa"] as Disclosure;
    vc["vnu:disclosures"] = [d];
    vc.credentialSubject["vnu:sd"].digests = [...vc.credentialSubject["vnu:sd"].digests, disclosureDigest(d)].sort();
  });
  const r = await verifyPayload(s.payload, s.views, NOW);
  const bad = r.checks.filter((c) => c.passed === false).map((c) => c.name);
  check("thêm băm của mình vào digests: lá Merkle và chữ ký đơn vị cấp không đạt", r.overallValid === false && bad.includes("Văn bằng khớp gốc Merkle") && bad.includes("Chữ ký của đơn vị cấp"), bad);
}
{
  const s = resign(send([legacy(1)], 1, (vc) => vc), (vc) => { vc["vnu:disclosures"] = [["A".repeat(22), "vnu:classification", "Xuất sắc"]]; });
  const r = await verifyPayload(s.payload, s.views, NOW);
  check("gắn mục thuộc tính vào văn bằng cũ: không đạt", r.overallValid === false && r.checks.find((c) => c.name === N_SD)?.passed === false);
}

console.log("== Bên trung gian sửa mục sau khi người học ký");
for (const [name, mutate] of [["bỏ một mục", (d: Disclosure[]) => d.slice(1)], ["đổi thứ tự", (d: Disclosure[]) => [...d].reverse()], ["thêm mục thật bị giấu", (d: Disclosure[]) => [...d, null as any]]] as const) {
  const full = build(8);
  const s = send([full], 8, (vc) => selectDisclosures(vc, ["vnu:gpa", "vnu:totalCredits"]));
  const p = structuredClone(s.payload), vc = (p.vp.verifiableCredential as any[])[0];
  vc["vnu:disclosures"] = mutate(vc["vnu:disclosures"]).map((x: any) => x ?? itemsOf(full.vc)[0]);
  const r = await verifyPayload(p, s.views, NOW);
  const bad = r.checks.filter((c) => c.passed === false).map((c) => c.name);
  check(`${name}: chữ ký người trình bày không đạt (phủ cả các mục được lộ)`, bad.join() === "Chữ ký người trình bày" && r.overallValid === false, bad);
}

console.log("== Hộp thư và két đòi đủ mục");
{
  const b = build(8);
  const exp = { vcId: b.vcId, contentHash: b.contentHash, holderDid: holder.did, statusIndex: 7 };
  const { root, proofs } = buildTree([leafOf(b.contentHash)]);
  const metaOf = (x: ReturnType<typeof build>) => ({
    issuerAddress: issuer.address, issuerDid: issuer.did, holderDid: holder.did, holderAddress: holder.address, vcType: 8,
    issuedAt: b.issuedAt, expiresAt: null, statusIndex: 7, merkleRoot: root, merkleProof: proofs[0]!, contentHash: x.contentHash, proofValue: x.proofValue, anchorTxHash: null,
  });
  const put = async (vc: Record<string, unknown>) => {
    const vault = openVault({ address: holder.address, keyPair: { privateKey: holder.keyPair.privateKey } } as any, memoryVaultStore());
    const { envelope } = await sealForInbox(vc, vcIdHash(b.vcId), [
      { address: holder.address, role: "holder", ed25519PubHex: holder.publicKeyHex }, { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex }]);
    try { await vault.put("holder", b.vcId, envelope, metaOf(b)); return ""; } catch (e) { return (e as Error).message; }
  };
  const short = selectDisclosures(b.vc, ["vnu:gpa"]);
  const forged = structuredClone(b.vc); itemsOf(forged)[2]![2] = "4.00";
  check("bản đủ mục: không có lỗi, cất được", checkCredential(b.vc, exp).length === 0 && (await put(b.vc)) === "");
  check("thiếu mục: báo đúng số thuộc tính thiếu, không cất", checkCredential(short, exp).join() === "Thiếu 9 thuộc tính so với bản đơn vị cấp đã ký" && (await put(short)).includes("Thiếu 9 thuộc tính"), [checkCredential(short, exp), await put(short)]);
  check("mục bị sửa: báo lỗi, không cất", checkCredential(forged, exp).length === 1 && (await put(forged)).includes("không khớp băm"), checkCredential(forged, exp));
}

console.log("== Giao diện chọn thuộc tính");
{
  const b = build(8), old = legacy(1);
  const html = (vc: Record<string, unknown>, selected: string[], requested?: string[]) =>
    renderToStaticMarkup(createElement(DisclosurePicker, { vc, title: "Bảng điểm", selected, requested, onChange: () => {} }));
  const previewOf = (h: string) => h.slice(h.indexOf('role="group"'));
  const none = html(b.vc, []);
  // 24/12/2026: 10 mục (thêm mốc GPA, cam kết).
  check("mặc định: không ô nào được đánh dấu, xem trước không có giá trị nào, nêu 10 thuộc tính không tiết lộ",
    !none.includes("checked") && !["Hoàng", "3.42", "Giải tích"].some((x) => previewOf(none).includes(x)) && previewOf(none).includes("10 thuộc tính không được tiết lộ"));
  const one = html(b.vc, ["vnu:gpa"]);
  check("chọn GPA: xem trước chỉ có GPA", (one.match(/checked/g) ?? []).length === 1 && previewOf(one).includes("3.42") && !previewOf(one).includes("Hoàng"));
  check("liệt kê mọi thuộc tính kèm giá trị cho người học", ["Họ và tên", "Mã sinh viên", "Điểm trung bình (GPA)", "Tổng số tín chỉ", "Danh sách học phần", "2 học phần"].every((x) => none.includes(x)));
  const ask = html(b.vc, [], ["vnu:gpa", "vnu:major"]);
  check("yêu cầu: đánh dấu phần được hỏi, KHÔNG tự chọn, nói rõ phần văn bằng không có",
    (ask.match(/Được hỏi/g) ?? []).length === 1 && ask.includes("Chọn phần được hỏi") && !ask.includes("checked") && ask.includes("không có thuộc tính được hỏi: Ngành"));
  const legacyHtml = html(old.vc, []);
  check("văn bằng cũ: nói rõ phải đưa cả văn bằng, không có ô chọn, xem trước đủ nội dung",
    legacyHtml.includes("phải đưa cả văn bằng") && !legacyHtml.includes("checkbox") && previewOf(legacyHtml).includes("Hoàng Thị Ánh Tuyết") && previewOf(legacyHtml).includes("Xuất sắc"));
}

console.log(`\ntiết lộ chọn lọc: ${pass}/${pass + fail} đạt`);
process.exit(fail ? 1 : 0);
