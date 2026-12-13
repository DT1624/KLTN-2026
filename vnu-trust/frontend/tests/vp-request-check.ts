// Yeu cau xac minh (docs/KE-HOACH-2026-12-12.md muc 2.A): src/lib/vpRequest.ts, src/lib/vpAnswer.ts va phep CHINH
// "Bản trình bày đáp ứng đúng yêu cầu" trong verify.ts.   Chay: ../tests/node_modules/.bin/tsx tests/vp-request-check.ts
// Vi that (ed25519), cay Merkle that, ChainViews gia co trang thai. Ky vong lay tu dac ta, khong lay tu ma.
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { readFileSync } from "node:fs";
import QRCode from "qrcode";
import jsQR from "jsqr";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { createProof } from "../src/lib/dataIntegrity";
import { buildApprovalVc } from "../src/lib/approvalVc";
import { presentationPayload, verifyPayload, type ChainViews, type ClientReport, type PresentItem, type SharePayload } from "../src/lib/verify";
import {
  addressOfAud, buildRequestLink, checkAnswer, clearPending, createRequest, decodeRequest, encodeRequest, keysOfPending, loadPending, MAX_NOTE_LEN, offTypes,
  openAnswer, parseRequestLink, pollDelay, REQUEST_LABEL, requestKeys, requestProblem, requestReturnPath, savePending, sealAnswer, serverNow, signRequest, storeAnswer,
  type RequestOptions, type SignedRequest, type VpRequest,
} from "../src/lib/vpRequest";
import { buildAnswer, lookupAsker } from "../src/lib/vpAnswer";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};
const errOf = (f: () => unknown): string => { try { f(); return ""; } catch (e) { return (e as Error).message || "(khong thong diep)"; } };
const errOfA = async (f: () => Promise<unknown>): Promise<string> => { try { await f(); return ""; } catch (e) { return (e as Error).message || (e as Error).name; } };
const NAME = "Bản trình bày đáp ứng đúng yêu cầu";
const BAD = /không phải yêu cầu xác minh hợp lệ/;

function mkWallet(role: UnlockedWallet["role"] = "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pub);
  return { address, publicKeyHex: pub, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pub, address } };
}
const V = mkWallet(), V2 = mkWallet(), H = mkWallet(), issuer = mkWallet("issuer");

/** May chu gia: ghi lai than yeu cau, tra han theo ttl. */
const boxes: Array<Record<string, unknown>> = [];
const openBox = async (b: { id: string; readHash: string; ttlSeconds: number }) => {
  boxes.push(b); return { expiresAt: new Date(Date.now() + b.ttlSeconds * 1000).toISOString() };
};
const make = (w = V, o: Partial<RequestOptions> = {}) => createRequest(w, { ttlSeconds: 300, ...o }, openBox);

// ---------- A. tao, ky, ma hoa gon, doc lai ----------
console.log("\n=== A. Tao va doc yeu cau ===");
const full = await make(V, { types: [8, 1], fields: ["vnu:fullName", "vnu:gpa"], note: "  Hồ sơ tuyển dụng đợt 2  ", ttlSeconds: 900 });
const S = decodeRequest(full.code);
const K = requestKeys(V, full.seed);
check("A1 yeu cau mang du noi dung: aud = DID ben hoi, loai sap xep, thuoc tinh, loi nhan da cat khoang trang",
  S.req.aud === V.did && canonicalize(S.req.types) === "[1,8]" && canonicalize(S.req.fields) === '["vnu:fullName","vnu:gpa"]' && S.req.note === "Hồ sơ tuyển dụng đợt 2", canonicalize(S.req));
check("A1 nonce va id: 22 ky tu base64url, khac nhau", /^[A-Za-z0-9_-]{22}$/.test(S.req.nonce) && /^[A-Za-z0-9_-]{22}$/.test(S.req.id) && S.req.nonce !== S.req.id);
check("A1 epk la khoa cong khai X25519 cua khoa tam dan tu vi + seed",
  Buffer.from(x25519.getPublicKey(Buffer.from(K.epkPriv, "base64url"))).toString("base64url") === S.req.epk);
check("A1 yeu cau con han va dung chu ky => khong co van de", requestProblem(S) === null, JSON.stringify(requestProblem(S)));
check("A2 chu ky phu nhan mien + ban tuan tu hoa tat dinh (kiem doc lap bang ed25519)",
  REQUEST_LABEL === "vnu-trust/vp-request/v1" && ed25519.verify(S.sig, new TextEncoder().encode("vnu-trust/vp-request/v1\n" + canonicalize(S.req)), S.pk));
check("A2 chu ky KHONG dung cho ban khong nhan", !ed25519.verify(S.sig, new TextEncoder().encode(canonicalize(S.req)), S.pk));
check("A3 ma hoa gon roi doc lai: y nguyen", canonicalize(decodeRequest(encodeRequest(S))) === canonicalize(S));
const bare = await make();
const B = decodeRequest(bare.code);
check("A3 yeu cau toi thieu: khong co khoa types/fields/note", canonicalize(Object.keys(B.req).sort()) === '["aud","epk","exp","id","nonce","v"]' && requestProblem(B) === null);
const sent = boxes[0]!;
check("A4 may chu chi nhan id, readHash, ttlSeconds", canonicalize(Object.keys(sent).sort()) === '["id","readHash","ttlSeconds"]' && sent.id === S.req.id && sent.ttlSeconds === 900);
check("A4 readHash = SHA3-256 tren 32 byte tho cua bi mat doc", sent.readHash === "0x" + Buffer.from(sha3_256(Buffer.from(K.readSecret.slice(2), "hex"))).toString("hex"));
check("A4 phan giu tren thiet bi: khong co khoa tam hay bi mat doc", canonicalize(Object.keys(full).sort()) === '["code","seed","skew"]' && !JSON.stringify(full).includes(K.epkPriv) && !JSON.stringify(full).includes(K.readSecret.slice(2)));
check("A4 lien ket khong chua khoa tam rieng hay bi mat doc", !full.code.includes(K.epkPriv) && !full.code.includes(K.readSecret.slice(2)) && !full.code.includes(Buffer.from(K.readSecret.slice(2), "hex").toString("base64url")));
{
  const ms = Date.now() + 111_000;
  const p = await createRequest(V, { ttlSeconds: 300 }, async () => ({ expiresAt: new Date(ms).toISOString() }));
  check("A5 han trong yeu cau lay tu may chu (khong theo dong ho may minh)", decodeRequest(p.code).req.exp === Math.floor(ms / 1000));
  // May chu cham hon may nay (300 - 111) giay: do lech = -189 giay, con lai tinh theo gio may chu dung 300 giay.
  check("A5 do lech dong ho: thoi gian con lai = dung thoi han, khong phai 111 giay", Math.abs(p.skew + 189_000) < 2000 && Math.abs(ms - serverNow(p) - 300_000) < 2000, String(p.skew));
}
{
  // useWallet ghi de khoa rieng bang 0 khi khoa vi; khoa vi dung luc cho may chu thi khong duoc de lai yeu cau chu ky hong.
  const w = mkWallet(); const pub = { ...w };
  check("A7 vi bi khoa khi dang cho may chu => bao ro, khong tra ra yeu cau",
    /Ví đã khoá/.test(await errOfA(() => createRequest(pub, { ttlSeconds: 300 }, async (b) => { w.keyPair.privateKey.fill(0); return openBox(b); }))));
}
{
  const n0 = boxes.length;
  const bads: Array<[string, Partial<RequestOptions>]> = [
    ["loai uy quyen (32)", { types: [32] }], ["loai khong ton tai", { types: [3] }], ["loai trung", { types: [1, 1] }],
    ["thuoc tinh sai tien to", { fields: ["id"] }], ["thuoc tinh trung", { fields: ["vnu:gpa", "vnu:gpa"] }],
    ["loi nhan qua dai", { note: "a".repeat(MAX_NOTE_LEN + 1) }],
    ["loi nhan co ky tu doi chieu chu", { note: "abc" + String.fromCharCode(0x202e) + "def" }],
    ["loi nhan co xuong dong", { note: "abc\ndef" }],
  ];
  for (const [n, o] of bads) check(`A6 ${n} => khong tao`, BAD.test(await errOfA(() => make(V, o))));
  check("A6 yeu cau hong khong goi may chu", boxes.length === n0);
}

// ---------- B. sua tung truong ----------
console.log("\n=== B. Sua yeu cau => bi tu choi ===");
const tamper = (edit: (r: VpRequest) => void): SignedRequest => { const c = structuredClone(S); edit(c.req); return decodeRequest(encodeRequest(c)); };
const swap = (s: string) => (s[0] === "A" ? "B" : "A") + s.slice(1);
const edits: Array<[string, (r: VpRequest) => void]> = [
  ["id", (r) => { r.id = swap(r.id); }], ["nonce", (r) => { r.nonce = swap(r.nonce); }], ["epk", (r) => { r.epk = swap(r.epk); }],
  ["exp", (r) => { r.exp += 1; }], ["types", (r) => { r.types = [1]; }], ["bo types", (r) => { delete r.types; }],
  ["fields", (r) => { r.fields = ["vnu:fullName"]; }], ["bo fields", (r) => { delete r.fields; }],
  ["note", (r) => { r.note = "Khác"; }], ["bo note", (r) => { delete r.note; }],
];
for (const [n, e] of edits) check(`B1 sua ${n} => chu ky khong dung`, requestProblem(tamper(e))?.code === "signature", JSON.stringify(requestProblem(tamper(e))));
check("B2 doi aud sang DID nguoi khac (giu khoa cu) => khong phai chu DID", requestProblem(tamper((r) => { r.aud = V2.did; }))?.code === "owner");
check("B2 ke gian ky lai bang khoa minh nhung mao aud cua V => khong phai chu DID", requestProblem(signRequest({ ...V2, did: V.did }, S.req))?.code === "owner");
{
  const c = structuredClone(S); c.sig = (c.sig.startsWith("0") ? "1" : "0") + c.sig.slice(1);
  check("B3 sua chu ky => chu ky khong dung", requestProblem(c)?.code === "signature");
}
check("B4 con 1 giay: dung duoc; dung giay het han: het han",
  requestProblem(S, S.req.exp * 1000 - 1) === null && requestProblem(S, S.req.exp * 1000)?.code === "expired");
check("B4 chu ky sai VA het han => bao chu ky sai (khong chi noi het han)", requestProblem(tamper((r) => { r.note = "x"; }), S.req.exp * 1000 + 1)?.code === "signature");
const parts = full.code.split(".");
const withPart = (i: number, v: string) => parts.map((p, k) => (k === i ? v : p)).join(".");
const tail = (o: unknown) => withPart(8, Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url"));
for (const [n, c] of [
  ["rong", ""], ["thieu doan", parts.slice(0, 7).join(".")], ["thua doan", full.code + ".x"], ["phien ban 2", withPart(0, "2")],
  ["id ngan", withPart(1, "abc")], ["exp khong phai so", withPart(4, "1e9")], ["aud khong phai did:vnu", withPart(5, "did:web:a")],
  ["khoa 31 byte", withPart(6, Buffer.alloc(31).toString("base64url"))], ["phan phu khong phai JSON", tail("xx")],
  ["phan phu co truong la", tail({ z: 1 })], ["mat na loai co bit la", tail({ t: 64 })], ["mat na loai = 0", tail({ t: 0 })], ["fields rong", tail({ f: [] })],
] as Array<[string, string]>) check(`B5 ma ${n} => tu choi`, BAD.test(errOf(() => decodeRequest(c))), errOf(() => decodeRequest(c)));

for (const [n, o] of [
  ["note la doi tuong {length:5}", { n: { length: 5 } }], ["note la mang", { n: ["a"] }], ["note la so", { n: 5 }], ["note null", { n: null }], ["note rong", { n: "" }],
  ["fields la chuoi", { f: "gpa" }], ["fields la doi tuong", { f: { length: 1, 0: "gpa" } }], ["fields chua so", { f: [5] }], ["fields chua mang", { f: [["gpa"]] }], ["fields null", { f: null }],
  ["mat na loai la chuoi", { t: "1" }], ["mat na loai la mang", { t: [1] }], ["mat na loai le", { t: 1.5 }], ["mat na loai null", { t: null }],
  ["phan phu la mang", []], ["phan phu la so", 5], ["phan phu la doi tuong rong", {}], ["phan phu null", null],
] as Array<[string, unknown]>) check(`B6 ${n} => tu choi`, BAD.test(errOf(() => decodeRequest(tail(o)))), "duoc nhan");

// ---------- C. lien ket + QR ----------
console.log("\n=== C. Lien ket va QR ===");
const link = buildRequestLink("https://vnu.example", full.code);
check("C1 lien ket: moi noi dung nam sau dau #", link === `https://vnu.example/request#r=${full.code}` && new URL(link).search === "");
check("C1 doc lai tu lien ket (moi origin) => dung ma", parseRequestLink(` ${link} `) === full.code && parseRequestLink(link.replace("vnu.example", "khac.example")) === full.code);
for (const [n, t] of [["van ban thuong", "xin chao"], ["lien ket chia se", "https://vnu.example/verify/abc#k=def"], ["javascript:", `javascript:alert(1)//request#r=${full.code}`],
  ["ma o query", `https://vnu.example/request?r=${full.code}`], ["duong dan khac", `https://vnu.example/holder#r=${full.code}`], ["ma hong", "https://vnu.example/request#r=1.2.3"]] as Array<[string, string]>)
  check(`C2 ${n} => tu choi`, BAD.test(errOf(() => parseRequestLink(t))));
{
  const big = await make(V, { types: [1, 2, 4, 8, 16], note: "Đ".repeat(MAX_NOTE_LEN), fields: ["vnu:fullName", "vnu:dateOfBirth", "vnu:studentId", "vnu:major", "vnu:faculty", "vnu:graduationYear", "vnu:classification", "vnu:gpa", "vnu:totalCredits", "vnu:courses", "vnu:certificateName", "vnu:result"] });
  for (const [n, code] of [["toi thieu", bare.code], ["lon nhat", big.code]] as const) {
    const url = buildRequestLink("https://vnu-trust.example", code);
    const qr = QRCode.create(url, { errorCorrectionLevel: "L" }), m = qr.modules.size, px = 6, side = (m + 8) * px;
    const d = new Uint8ClampedArray(side * side * 4).fill(255);
    for (let y = 0; y < side; y++) for (let x = 0; x < side; x++) {
      const r = Math.floor(y / px) - 4, c = Math.floor(x / px) - 4;
      if (r >= 0 && c >= 0 && r < m && c < m && qr.modules.get(r, c)) d.fill(0, (y * side + x) * 4, (y * side + x) * 4 + 3);
    }
    check(`C3 QR yeu cau ${n} (${url.length} ky tu, ${m} o): quet lai dung nguyen van`, jsQR(d, side, side)?.data === url);
  }
}
check("C4 duong quay lai sau khi mo vi: chi nhan trang tra loi yeu cau",
  requestReturnPath({ returnTo: "/request#r=abc" }) === "/request#r=abc" && requestReturnPath({ returnTo: "https://x/request#r=a" }) === null
  && requestReturnPath({ returnTo: "//x/request#r=a" }) === null && requestReturnPath({ returnTo: "/admin" }) === null && requestReturnPath({ from: "/holder" }) === null && requestReturnPath(null) === null);

// ---------- D. ma hoa tra loi ----------
console.log("\n=== D. Ma hoa tra loi cho khoa tam ===");
const body = { v: 2, hello: "Nguyễn Văn A" };
const blob = await sealAnswer(body, S.req);
check("D1 dung nam truong may chu cho phep; epk 32, iv 12 byte", canonicalize(Object.keys(blob).sort()) === '["alg","ct","epk","iv","v"]' && Buffer.from(blob.epk, "base64").length === 32 && Buffer.from(blob.iv, "base64").length === 12);
check("D1 mo bang dung khoa tam => dung noi dung", canonicalize(await openAnswer(blob, S.req, K.epkPriv)) === canonicalize(body));
check("D1 hai lan ma hoa: khoa tam va ban ma khac nhau", (await sealAnswer(body, S.req)).epk !== blob.epk);
check("D2 khoa tam khac => khong mo duoc", (await errOfA(() => openAnswer(blob, S.req, requestKeys(V, bare.seed).epkPriv))) !== "");
check("D2 cung seed nhung vi khac => khoa khac, khong mo duoc", requestKeys(V2, full.seed).epkPriv !== K.epkPriv && (await errOfA(() => openAnswer(blob, S.req, requestKeys(V2, full.seed).epkPriv))) !== "");
check("D2 yeu cau dang cho: dung vi => dung khoa; khoa vi da doi (cung dia chi) => null, khong phai khoa sai",
  canonicalize(keysOfPending(V, { pending: full, req: S.req })) === canonicalize(K) && keysOfPending({ ...V, keyPair: V2.keyPair }, { pending: full, req: S.req }) === null);
check("D2 khoa tam va bi mat doc khac nhau, khong suy ra tu nhau bang bang so sanh truc tiep", Buffer.from(K.epkPriv, "base64url").toString("hex") !== K.readSecret.slice(2));
check("D2 khoa vi cua ben xac minh cung khong mo duoc (khoa tam doc lap voi vi)", (await errOfA(() => openAnswer(blob, S.req, Buffer.from(V.keyPair.privateKey).toString("base64url")))) !== "");
for (const [n, e] of edits) check(`D3 cung khoa tam nhung yeu cau khac o ${n} => khong mo duoc`, (await errOfA(() => openAnswer(blob, tamper(e).req, K.epkPriv))) !== "");
for (const f of ["ct", "iv", "epk"] as const) {
  const raw = Buffer.from(blob[f], "base64"); raw[0]! ^= 1;
  check(`D4 sua ${f} => khong mo duoc`, (await errOfA(() => openAnswer({ ...blob, [f]: raw.toString("base64") }, S.req, K.epkPriv))) !== "");
}

// ---------- E. giu tren thiet bi ----------
console.log("\n=== E. Giu yeu cau dang cho tren thiet bi ===");
{
  const m = new Map<string, string>();
  const kv = { get length() { return m.size; }, key: (i: number) => [...m.keys()][i] ?? null, getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) };
  m.set("khac", "giu nguyen");
  savePending(kv, V.address, full); savePending(kv, V2.address, await make(V2));
  check("E1 luu roi doc lai dung cua vi minh", loadPending(kv, V.address)?.pending.seed === full.seed && loadPending(kv, V.address)?.req.id === S.req.id);
  check("E1 vi khac khong thay yeu cau cua minh", loadPending(kv, H.address) === null);
  const bExp = S.req.exp * 1000 - full.skew, grace = 600_000; // theo gio may nay
  check("E2 het han nhung con trong an han 10 phut: van giu (tra loi co the da nop dung han)", loadPending(kv, V.address, bExp + grace - 2000)?.req.id === S.req.id);
  check("E2 qua an han => null va XOA yeu cau cua MOI vi khoi thiet bi; khong dung khoa khac", loadPending(kv, V.address, bExp + grace + 2000) === null && [...m.keys()].join() === "khac", [...m.keys()].join());
  savePending(kv, V.address, { ...full, skew: full.skew - 1_200_000 });
  check("E2 may nay nhanh 20 phut: so han theo gio may chu, khong xoa nham", loadPending(kv, V.address, bExp + 1_200_000)?.req.id === S.req.id);
  const got = { blob: await sealAnswer({ v: 2 }, S.req), at: bExp - 1, inTime: true };
  storeAnswer(kv, V.address, S.req.id, got);
  check("E6 cat tra loi cho dung yeu cau dang cho", loadPending(kv, V.address)?.pending.answer?.at === bExp - 1);
  // Tra loi da cat co han rieng: 1 gio tinh tu luc nhan, vi may chu da xoa ban cua no.
  check("E8 tra loi da cat: qua an han cua yeu cau van giu toi 1 gio sau luc nhan", loadPending(kv, V.address, bExp - 1 + 3_599_000)?.pending.answer?.at === bExp - 1);
  savePending(kv, V.address, { ...full, answer: got });
  check("E8 qua 1 gio sau luc nhan => null va xoa", loadPending(kv, V.address, got.at - full.skew + 3_600_000) === null && m.size === 1);
  savePending(kv, V.address, { ...full, answer: { ...got, at: undefined as unknown as number } });
  check("E8 moc nhan hong => null va xoa, khong giu mai", loadPending(kv, V.address) === null && m.size === 1);
  savePending(kv, V.address, { ...full, answer: got });
  clearPending(kv, V.address); storeAnswer(kv, V.address, S.req.id, got);
  check("E6 da huy: tra loi den tre KHONG lam yeu cau song lai", m.size === 1);
  savePending(kv, V.address, bare); storeAnswer(kv, V.address, S.req.id, got);
  check("E6 da tao yeu cau khac: tra loi den tre khong de len", loadPending(kv, V.address)?.req.id === B.req.id && loadPending(kv, V.address)?.pending.answer === undefined);
  m.set(`vnu-vp-request:${V.address}`, JSON.stringify({ code: full.code, epkPriv: "x", readSecret: "y" }));
  check("E4 ban ghi kieu cu (con khoa dang ro) => null va xoa", loadPending(kv, V.address) === null && m.size === 1);
  savePending(kv, V.address, full); clearPending(kv, V.address);
  check("E3 don khi xong", m.size === 1);
  m.set(`vnu-vp-request:${V.address}`, "{hong");
  check("E4 ban ghi hong => null va xoa", loadPending(kv, V.address) === null && m.size === 1);
  savePending(kv, V.address, { ...full, seed: "ngan" });
  check("E4 seed hong => null va xoa", loadPending(kv, V.address) === null && m.size === 1);
  const dead = { get length(): number { throw new Error("bi chan"); }, key: () => null, getItem: () => { throw new Error("bi chan"); }, setItem: () => { throw new Error("bi chan"); }, removeItem: () => { throw new Error("bi chan"); } };
  check("E5 kho bi chan => khong nem loi", errOf(() => { savePending(dead, V.address, full); clearPending(dead, V.address); if (loadPending(dead, V.address) !== null) throw new Error("khac null"); }) === "");
}
check("E7 tham do: 3 giay luc dau, 10 giay sau 2 phut, tab an 30 giay", pollDelay(0) === 3000 && pollDelay(119_999) === 3000 && pollDelay(120_000) === 10_000 && pollDelay(0, true) === 30_000);

// ---------- F. bo xac minh ----------
console.log("\n=== F. Phep CHINH trong bo xac minh ===");
const vcOf = (i: number) => ({
  "@context": ["https://www.w3.org/ns/credentials/v2"], id: `urn:uuid:0000000${i}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
  validFrom: new Date(Date.now() - 86_400_000).toISOString(), credentialSubject: { id: H.did, "vnu:fullName": "Nguyễn Văn A" },
  credentialStatus: ["revocation", "suspension"].map((p) => ({ type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(5 + i), statusListCredential: `https://a/status/${issuer.address}/${p}` })),
});
const vcs = [vcOf(0), vcOf(1)];
const tree = buildTree(vcs.map((v) => leafOf(sha3_256Hex(v))));
const items: PresentItem[] = vcs.map((v, i) => ({ vcId: v.id, plain: v, meta: { issuerAddress: issuer.address, vcType: 1, statusIndex: 5 + i, merkleRoot: tree.root, merkleProof: tree.proofs[i]!, proofValue: signMessage(issuer, canonicalize(v)) } }));
const keys = new Map([[issuer.address, issuer.publicKeyHex]]);
const views: ChainViews = {
  getRoot: async (r) => ({ exists: r === tree.root, issuer: issuer.address, vcType: 1, revoked: false }),
  getRootIndices: async () => [5, 6],
  getStatusList: async (_i, purpose) => { const b = new Uint8Array(16384); if (purpose === 2) b[0] = 0x80 >> 5 | 0x80 >> 6; return b; },
  hasActiveDid: async () => true, isActiveIssuer: async () => true,
};
const row = (r: ClientReport) => r.checks.filter((c) => c.name === NAME);
const good = buildAnswer(H, items, keys, S);
const rGood = await verifyPayload(good, views, undefined, { request: S.req });
check("F1 tra loi dung yeu cau => phep dat, KHONG phai tham khao, ket luan dat", row(rGood).length === 1 && row(rGood)[0]!.passed === true && !row(rGood)[0]!.advisory && rGood.overallValid === true, JSON.stringify(rGood.checks.filter((c) => c.passed !== true)));
const rNo = await verifyPayload(good, views, undefined, {});
const strip = (r: ClientReport) => ({ ...r, checks: r.checks.filter((c) => c.name !== NAME) });
check("F2 khong co ngu canh yeu cau => khong co phep nay, bao cao con lai y het", row(rNo).length === 0 && rNo.overallValid === true && canonicalize(JSON.parse(JSON.stringify(strip(rGood)))) === canonicalize(JSON.parse(JSON.stringify(rNo))));
const bad = async (n: string, p: SharePayload, want: VpRequest, re: RegExp, now?: number) => {
  const r = await verifyPayload(p, views, now, { request: want });
  const c = row(r)[0];
  check(`F3 ${n} => phep KHONG dat dung ly do, ket luan khong hop le`, c?.passed === false && re.test(c.detail) && r.overallValid === false, `${c?.passed} "${c?.detail}" ${r.overallValid}`);
  return r;
};
const mk = (o?: { domain?: string; challenge?: string }) => presentationPayload(H, items, keys, undefined, o);
const r1 = await bad("sai nonce (phat lai ban trinh bay cu)", good, B.req, /Mã một lần không phải/);
check("F3 phat lai: trang thai tung van bang ghi 'Không trả lời đúng yêu cầu', noi dung van la that", Object.values(r1.statusByVcId).every((s) => s.label === "Không trả lời đúng yêu cầu") && Object.values(r1.authenticByVcId).every((x) => x === true), JSON.stringify(r1.statusByVcId));
await bad("sai aud (ky cho ben khac, cung nonce)", mk({ domain: V2.did, challenge: S.req.nonce }), S.req, /^Bản trình bày không ghi dành cho DID của bạn\.$/);
await bad("khong ghi domain/challenge", mk(), S.req, /không ghi dành cho DID của bạn.*Mã một lần/);
await bad("het han", good, S.req, /^Yêu cầu đã hết hạn\.$/, S.req.exp * 1000);
{
  const forged = structuredClone(mk({ domain: V.did, challenge: B.req.nonce })) as SharePayload;
  (forged.vp.proof as Record<string, unknown>).challenge = S.req.nonce;
  await bad("sua challenge trong proof sau khi ky", forged, S.req, /^Bản trình bày không có chữ ký Data Integrity hợp lệ/);
  const vp = { ...good.vp } as Record<string, unknown>; delete vp.proof;
  const old = { ...good, vp: { ...vp, proof: { domain: S.req.aud, challenge: S.req.nonce } }, holderProof: signMessage(H, canonicalize(vp)) } as SharePayload;
  const rOld = await verifyPayload(old, views, undefined, {});
  check("F4 doi chung: kieu chu ky tach roi cu van dat khi khong co yeu cau", rOld.overallValid === true, JSON.stringify(rOld.checks.filter((c) => c.passed !== true)));
  await bad("chu ky tach roi kieu cu (domain/challenge tu khai, khong duoc ky phu)", old, S.req, /^Bản trình bày không có chữ ký Data Integrity hợp lệ/);
  const thief = mkWallet();
  const stolen = createProof({ ...vp, holder: H.did }, { wallet: thief, purpose: "authentication", domain: S.req.aud, challenge: S.req.nonce });
  await bad("ke la ky thay bang khoa cua no", { ...good, vp: stolen, holderProof: (stolen.proof as { proofValue: string }).proofValue, holderPublicKeyHex: thief.publicKeyHex }, S.req, /không có chữ ký Data Integrity hợp lệ/);
}
{
  const r = await verifyPayload(good, views, S.req.exp * 1000 + 60_000, { request: { ...S.req, receivedAt: S.req.exp * 1000 - 1 } });
  check("F5 nhan kip han, kiem lai voi chuoi sau do 1 phut => van dat", row(r)[0]?.passed === true && r.overallValid === true);
  const at = (ms: number, inTime?: boolean) => ({ ...S.req, receivedAt: S.req.exp * 1000 + ms, inTime });
  const r2 = await verifyPayload(good, views, undefined, { request: at(540_000, true) });
  check("F5 nop trong han, nhan sau han 9 phut (an han) => dat", row(r2)[0]?.passed === true && r2.overallValid === true, row(r2)[0]?.detail);
  await bad("nhan sau han 9 phut nhung may chu khong xac nhan nop trong han", good, at(540_000) as VpRequest, /^Yêu cầu đã hết hạn\.$/);
  await bad("may chu noi nop trong han nhung da qua an han 10 phut", good, at(600_000, true) as VpRequest, /^Yêu cầu đã hết hạn\.$/);
  await bad("nhan sau han du dong ho kiem lui lai", good, { ...S.req, receivedAt: S.req.exp * 1000 } as VpRequest, /^Yêu cầu đã hết hạn\.$/, S.req.exp * 1000 - 5000);
}
check("F5 checkAnswer: dung giay het han la khong dat", !checkAnswer(good.vp, true, S.req, S.req.exp * 1000).passed && checkAnswer(good.vp, true, S.req, S.req.exp * 1000 - 1).passed);
check("F6 van bang khac loai da hoi (loai tu chuoi)", offTypes([8], rGood.vcTypeByVcId).length === 2 && offTypes([1, 8], rGood.vcTypeByVcId).length === 0 && offTypes(undefined, rGood.vcTypeByVcId).length === 0);

// ---------- G. phia nguoi hoc ----------
console.log("\n=== G. Dung tra loi, nhan dien ben hoi ===");
const pf = good.vp.proof as Record<string, unknown>;
check("G1 ban trinh bay ky voi domain = aud, challenge = nonce", pf.domain === V.did && pf.challenge === S.req.nonce && pf.proofPurpose === "authentication");
check("G2 yeu cau bi sua => khong ky", /Chữ ký của yêu cầu không đúng/.test(errOf(() => buildAnswer(H, items, keys, tamper((r) => { r.note = "x"; })))));
check("G2 het han theo gio may nay (dong ho co the lech) => van ky, de may chu quyet", errOf(() => buildAnswer(H, items, keys, S, { now: S.req.exp * 1000 + 1 })) === "");
check("G2 chu ky sai VA het han => van khong ky", /Chữ ký của yêu cầu không đúng/.test(errOf(() => buildAnswer(H, items, keys, tamper((r) => { r.note = "x"; }), { now: S.req.exp * 1000 + 1 }))));
check("G2 khong chon van bang => khong ky", /Chưa chọn/.test(errOf(() => buildAnswer(H, [], keys, S))));
{
  const seen: unknown[] = [];
  const p = buildAnswer(H, items.slice(0, 1), keys, S, { select: (it, fields) => { seen.push(fields); return { ...it.plain, thu: 1 }; } });
  check("G3 diem noi chon thuoc tinh: nhan dung `fields`, ban tra ve nam trong ban trinh bay", canonicalize(seen) === '[["vnu:fullName","vnu:gpa"]]' && (p.vp.verifiableCredential as Array<{ thu?: number }>)[0]!.thu === 1);
}
{
  // vong du: ky -> ma hoa -> mo -> xac minh
  const got = await openAnswer(await sealAnswer(good, S.req), S.req, K.epkPriv);
  check("G4 vong du qua ban ma: bo xac minh dat", (await verifyPayload(got as unknown as SharePayload, views, undefined, { request: S.req })).overallValid === true);
}
{
  const root = mkWallet("root");
  const ap = buildApprovalVc({ wallet: root, subjectAddress: V.address, subjectDid: V.did, vcTypeMask: 1, expiresAt: 0, name: "Trường Đại học Công nghệ", code: "UET", approvedAt: new Date().toISOString() });
  const info = { approvedBy: root.address, vcTypeMask: 1, cid: "bcid", hash: ap.hash, expiresAt: 0, status: 1 };
  const av = (o: Partial<ChainViews> = {}): ChainViews => ({ ...views, getIssuerInfo: async () => info, getApprovalDoc: async () => ({ doc: ap.doc }), ...o });
  const a = await lookupAsker(V.did, av());
  check("G5 don vi dang hoat dong, chung thu khop chuoi => co ten", a.name === "Trường Đại học Công nghệ" && a.code === "UET" && a.didActive === true && a.address === addressOfAud(V.did), JSON.stringify(a));
  const noName = async (n: string, o: Partial<ChainViews>) => { const x = await lookupAsker(V.did, av(o)); check(`G6 ${n} => khong hien ten`, x.name === undefined && x.code === undefined, JSON.stringify(x)); return x; };
  await noName("khong phai don vi dang hoat dong", { isActiveIssuer: async () => false });
  await noName("chuoi khong tra loi", { isActiveIssuer: async () => null });
  await noName("chung thu bi sua ten", { getApprovalDoc: async () => ({ doc: { ...ap.doc, credentialSubject: { ...(ap.doc.credentialSubject as object), name: "Ngân hàng X" } } }) });
  await noName("chung thu cua dia chi khac", { getIssuerInfo: async () => ({ ...info, hash: sha3_256Hex(ap.doc) }), getApprovalDoc: async () => ({ doc: buildApprovalVc({ wallet: root, subjectAddress: V2.address, subjectDid: V2.did, vcTypeMask: 1, expiresAt: 0, name: "Y", approvedAt: new Date().toISOString() }).doc }) });
  await noName("khong tai duoc chung thu", { getApprovalDoc: async () => ({ missing: true }) });
  check("G7 view nem loi => didActive null (khong phai true/false)", (await noName("view nem loi", { hasActiveDid: async () => { throw new Error("429"); }, isActiveIssuer: async () => { throw new Error("429"); } })).didActive === null);
}
check("G8 giao dien nop/doc qua duong KHONG kem phien dang nhap", /postAnonymous[^\n]*\/answer/.test(readFileSync("src/pages/AnswerRequest.tsx", "utf8")) && /postAnonymous[^\n]*\/read/.test(readFileSync("src/components/VerifyRequestPanel.tsx", "utf8")));

console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
