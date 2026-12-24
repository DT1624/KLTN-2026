// Xac minh, niem phong va giai ma sau khi doi khoa (verify.ts, didProfile.ts, vcStore.ts, vault.ts, inbox.ts, recoverIssued.ts).
//   ../tests/node_modules/.bin/tsx tests/verify-key-rotation-check.ts
// Van bang, chung thu, neo lo, doi khoa deu la giao dich that len fullnode gia co trang thai (rotation-harness.ts). Gio chuoi duoc day toi
// vai giay giua cac buoc de moc neo va moc doi khoa khong trung nhau.
import { ROOT_MNEMONIC } from "../../tests/fakes/config.mjs";
import { PASS, account, authKey, calls, check, ctl, entities, errOf, finish, net, node, openTab, routes, sleep, withSession } from "./support/rotation-harness";
import type { ClientReport, SharePayload } from "../src/lib/verify";
import type { UnlockedWallet } from "../src/lib/wallet";
import type { VcEnvelope } from "../src/lib/vcCrypto";

const app = await openTab();
let ahead = 0;
/** Day gio chuoi toi 3 giay: hai su kien truoc va sau khong cung mot giay. */
const tick = () => ctl({ ledgerAhead: (ahead += 3) });
const session = { adopt: async (w: UnlockedWallet) => { await app.login(w); }, lock: () => {} };
async function rotate(address: string): Promise<UnlockedWallet> {
  await tick();
  const p = await app.prepareRotation(address, PASS);
  await app.executeRotation(address, PASS, p.publicKeyHex, session);
  await tick();
  return app.openWallet(address, PASS);
}
/** `/__rotate`: chu vi doi khoa NGOAI he thong nay, module khong thay. */
async function rotateOutside(w: UnlockedWallet): Promise<UnlockedWallet> {
  await tick();
  const next = await app.buildWallet({ passphrase: PASS, label: w.label });
  await node("/__rotate", { address: w.address, publicKeyHex: next.publicKeyHex });
  await tick();
  return { ...w, publicKeyHex: next.publicKeyHex, keyPair: { ...next.keyPair, address: w.address } };
}

// ---------- goc quan tri, don vi cap co chung thu phe duyet ----------
const root = await app.createWallet({ label: "root", passphrase: PASS, mnemonic: ROOT_MNEMONIC });
await node(`/mint?amount=100000000&address=${root.address}`, {});
await app.submitEntry(root, app.ENTRY.registerDid, [app.bytesArg(root.did), app.bytesArg("bafkrei" + "a".repeat(52)), "0x" + "11".repeat(32)]);
await app.registerEntity(root);
let cidN = 0;
/** Phe duyet `to` bang chung thu VC do `by` ky; tra CID (tai lieu dat o tuyen /approvals cua dich vu gia). */
async function approve(by: UnlockedWallet, to: UnlockedWallet, name: string, sign = app.buildApprovalVc): Promise<void> {
  const { doc, hash } = sign({ wallet: by, subjectAddress: to.address, subjectDid: to.did, vcTypeMask: 7, expiresAt: 0, name, approvedAt: new Date().toISOString() });
  const cid = "bafkrei" + String.fromCharCode(98 + cidN++).repeat(52);
  routes.set("/approvals/" + cid, doc);
  await app.submitEntry(by, app.ENTRY.approveIssuer, [to.address, app.u64Arg(7), app.bytesArg(cid), hash, "0"]);
}
const form = (h: UnlockedWallet) => ({ ...app.emptyRecipient(), holderAddress: h.address, holderDid: h.did, fullName: "Nguyen Van A",
  dateOfBirth: "2004-01-01", studentId: "22028334", major: "CNTT", faculty: "CNTT", year: "2026", classification: "Gioi" });
// v3: lo la mot DAI (start,count) va start phai bang next_index cua danh sach cua nguoi gui giao dich neo (3033 neu lech).
const nextIdx = new Map<string, number>();
type Issued = { vcId: string; plain: Record<string, unknown>; meta: any };
/** Cap mot van bang (lo mot la). `signer`: vi ky noi dung; `anchor`: vi gui giao dich neo. */
async function issue(signer: UnlockedWallet, holder: UnlockedWallet, anchor = signer): Promise<Issued> {
  const i = nextIdx.get(anchor.address) ?? 0; nextIdx.set(anchor.address, i + 1);
  const b = app.buildCredential(signer, 1, form(holder), i, null, null);
  const { root: r, proofs } = app.buildTree([app.leafOf(b.contentHash)]);
  await app.submitEntry(anchor, app.ENTRY.anchorBatch, [app.hashArg(r), app.u64Arg(1), app.u64Arg(i), app.u64Arg(1)]);
  return { vcId: b.vcId, plain: b.vc, meta: { issuerAddress: signer.address, issuerDid: signer.did, holderDid: holder.did, holderAddress: holder.address, vcType: 1,
    issuedAt: b.issuedAt, expiresAt: b.expiresIso, statusIndex: i, merkleRoot: r, merkleProof: proofs[0]!, contentHash: b.contentHash, proofValue: b.proofValue, anchorTxHash: null } };
}
/** Dung ban trinh bay dung nhu giao dien: khoa don vi cap lay tu danh ba, them khoa cu theo chuoi. */
async function present(h: UnlockedWallet, items: Issued[], audience?: { domain: string; challenge: string }): Promise<SharePayload> {
  const keys = new Map<string, string[]>();
  for (const a of new Set(items.map((x) => x.meta.issuerAddress as string))) keys.set(a, await app.issuerKeyCandidates(a, entities.get(a)!.public_key_hex));
  return app.presentationPayload(h, items, keys, undefined, audience);
}
const views = () => calls.filter((c) => c.startsWith("view ")).map((c) => c.split("::")[1]!);
const verify = async (p: SharePayload, ctx?: Parameters<typeof app.verifyPayload>[3]) => { calls.length = 0; return app.verifyPayload(p, app.chainViews(), Date.now(), ctx); };
const of = (r: ClientReport, name: string) => r.checks.find((c) => c.name === name);
const bad = (r: ClientReport) => r.checks.filter((c) => c.passed !== true).map((c) => `${c.name}=${c.passed}: ${c.detail}`).join(" | ");
const ISSUER = "Chữ ký của đơn vị cấp", HOLDER = "Chữ ký người trình bày", NAME = "Tên đơn vị cấp đã được phê duyệt", DRIFT = "Thời điểm dùng khoá của đơn vị cấp được ghi nhận";

try {
  let I = await account("Don vi cap") as UnlockedWallet, H = await account("Nguoi hoc") as UnlockedWallet;
  const I0 = I, H0 = H;
  await approve(root, I, "Truong Dai hoc Cong nghe");
  const vc1 = await issue(I, H);

  console.log("A. Chua ai doi khoa");
  {
    const p = await present(H, [vc1]);
    const r = await verify(p);
    check("A1 van bang hop le, ten don vi duoc phe duyet", r.overallValid === true && of(r, NAME)?.passed === true, bad(r));
    check("A2 mot loi goi gop cho ca khoa don vi lan khoa nguoi trinh bay, khong hoi lich su khoa", views().join() === "get_verify_bundle_multi", views().join()); // v3: verifier_view tra khoa don vi luc neo trong goi gop (1 loi goi / <=16 lo)
    calls.length = 0; await present(H, [vc1]);
    check("A3 dung ban trinh bay: don vi chua doi khoa thi khong goi chuoi", calls.length === 0, calls.join());
  }

  console.log("B. Don vi cap doi khoa");
  const oldShare = await present(H, [vc1]);
  I = await rotate(I.address);
  const vc2 = await issue(I, H);
  {
    const r = await verify(oldShare);
    check("B1 ban trinh bay cu, van bang cap truoc khi doi: van hop le", r.overallValid === true, bad(r));
    calls.length = 0;
    const p = await present(H, [vc1, vc2]);
    check("B2 moi van bang kem dung khoa da ky no, hoi lich su khoa dung mot lan", p.evidence[0]!.issuerPublicKeyHex === I0.publicKeyHex && p.evidence[1]!.issuerPublicKeyHex === I.publicKeyHex && views().join() === "get_key_history", views().join());
    const r2 = await verify(p);
    check("B3 van bang truoc va sau khi doi cung hop le trong mot ban trinh bay", r2.overallValid === true, bad(r2));
    check("B4 so loi goi: mot goi gop cho hai lo (<=16 lo/lan)", views().filter((v) => v === "get_verify_bundle_multi").length === 1 && !views().includes("get_key_history") && !views().includes("has_active_did"), views().join());
    const wrong = structuredClone(p); wrong.evidence[1]!.issuerPublicKeyHex = I0.publicKeyHex;
    check("B5 khai khoa cu cho van bang ky bang khoa moi: khong dat", (await verify(wrong)).overallValid === false);
  }
  {
    // Ke giu khoa cu ky noi dung moi; gia su lo do van duoc neo (don vi bi lua neo).
    const forged = await issue(I0, H, I);
    const r = await verify(app.presentationPayload(H, [forged], new Map([[I.address, I0.publicKeyHex]])));
    const c = of(r, ISSUER);
    check("B6 ky bang khoa cu SAU khi da doi: khong dat, noi dung ly do", r.overallValid === false && c?.passed === false && /tại thời điểm neo/.test(c.detail) && r.statusByVcId[forged.vcId]?.state === "unauthorized", c?.detail);
    const early = structuredClone(await present(H, [vc1])); early.evidence[0]!.issuerPublicKeyHex = I.publicKeyHex;
    check("B7 khoa moi cho van bang cap truoc khi doi: khong dat", (await verify(early)).overallValid === false);
    const other = await account("Nguoi la");
    // Chu ky dung, noi dung khop lo do dung don vi neo; chi khoa la khong phai cua don vi.
    const fake = await issue({ ...other, did: I.did, address: I.address }, H, I);
    const rf = await verify(app.presentationPayload(H, [fake], new Map([[I.address, other.publicKeyHex]])));
    check("B8 khoa cua nguoi khac: CHI phep chu ky don vi cap khong dat", rf.overallValid === false && rf.checks.filter((c2) => c2.passed === false).map((c2) => c2.name).join() === ISSUER, bad(rf));
  }
  {
    net.gate = (c) => (c.includes("key_history::get_key_history") ? Promise.reject(new TypeError("mat mang")) : undefined);
    const e = await errOf(present(H, [vc1])); net.gate = null;
    check("B9 khong doc duoc lich su khoa: bao loi, khong dung ban trinh bay sai khoa", /lịch sử khoá/.test(e), e);
  }

  console.log("C. Nguoi hoc doi khoa");
  const leaked = await present(H, [vc1]);
  H = await rotate(H.address);
  {
    const r = await verify(leaked), c = of(r, HOLDER);
    check("C1 ban trinh bay ky bang khoa cu: khong dat, bao tao lai", r.overallValid === false && c?.passed === false && /tạo lại/.test(c.detail), c?.detail);
    const trick = await present({ ...H0 }, [vc2, vc1]); trick.evidence[0]!.merkleRoot = "hong";
    const rt = await verify(trick);
    check("C1b bang chung dau bi co y lam hong: khoa cu van bi phat hien, van bang sau khong hien la xac thuc", of(rt, HOLDER)?.passed === false && rt.authenticByVcId[vc1.vcId] === false, bad(rt));
    // Goc viet 0X…: phep Merkle nhan, goi gop thi khong hoi duoc. Khong duoc roi ve quy tac cu (khoa goc suy ra dia chi).
    const upper = (p: SharePayload): SharePayload => { const q = structuredClone(p); for (const e of q.evidence) e.merkleRoot = "0X" + e.merkleRoot!.slice(2); return q; };
    const ru = await verify(upper(leaked));
    check("C1c goc viet 0X (goi gop khong tra du lieu cho goc nay): khoa cu van KHONG duoc tinh la dat (v3: khoa nguoi trinh bay doc rieng nen bi tu choi han, khong chi 'chua kiem')", of(ru, HOLDER)?.passed !== true && ru.overallValid !== true, `${of(ru, HOLDER)?.passed} ${bad(ru)}`);
    const badDid = structuredClone(leaked); (badDid.vp as any).holder = "did:vnu:0x12";
    check("C1d DID nguoi trinh bay hong: khong dat, khong phai 'chua kiem duoc'", of(await verify(badDid), HOLDER)?.passed === false);
    const r2 = await verify(await present(H, [vc1, vc2]));
    check("C2 ky lai bang khoa moi: van bang cu cua nguoi hoc van hop le", r2.overallValid === true, bad(r2));
    const p = await present(H, [vc1]);
    net.gate = (c2) => (c2.startsWith("view ") ? Promise.resolve(new Response("{}", { status: 500 })) : undefined);
    const r3 = await verify(p);
    check("C3 chuoi im lang: khoa nguoi trinh bay va don vi cap deu 'chua kiem duoc', khong bao gio dat", r3.overallValid === null && of(r3, HOLDER)?.passed === null && of(r3, ISSUER)?.passed === null && r3.authenticByVcId[vc1.vcId] === null, bad(r3));
    const tampered = structuredClone(p); (tampered.vp as any).holder = H.did + "0";
    check("C4 chuoi im lang nhung chu ky sai: van la khong dat", (await verify(tampered)).overallValid === false);
    const aud = "did:vnu:" + "0x" + "ab".repeat(32), nonce = app.newChallenge(), request = { aud, nonce, exp: Math.floor(Date.now() / 1000) + 600 };
    const ans = app.presentationPayload(H, [vc1], new Map([[I.address, I0.publicKeyHex]]), undefined, { domain: aud, challenge: nonce });
    const MATCH = "Bản trình bày đáp ứng đúng yêu cầu";
    const r4 = await verify(ans, { request } as any);
    check("C5 tra loi yeu cau luc chuoi im lang: chua kiem duoc, khong ket toi la tra loi sai", of(r4, MATCH)?.passed === null && r4.overallValid === null, bad(r4));
    const r5 = await verify(ans, { request: { ...request, nonce: app.newChallenge() } } as any);
    check("C6 sai ma mot lan thi van la khong dat, du chuoi im lang", of(r5, MATCH)?.passed === false);
    net.gate = null;
    check("C7 chuoi tra loi: dap ung dung yeu cau", of(await verify(ans, { request } as any), MATCH)?.passed === true);
  }

  console.log("D. Doi khoa ngoai he thong");
  {
    let J = await account("Don vi doi ngoai") as UnlockedWallet; await approve(root, J, "Don vi J");
    const before = await issue(J, H); J = await rotateOutside(J);
    const after = await issue(J, H);
    const r = await verify(app.presentationPayload(H, [before], new Map([[J.address, entities.get(J.address)!.public_key_hex]])));
    check("D1 khong chac khoa luc neo: dat kem canh bao tham khao", r.overallValid === true && of(r, DRIFT)?.passed === false && of(r, DRIFT)?.advisory === true, bad(r));
    const d2 = await verify(app.presentationPayload(H, [after], new Map([[J.address, J.publicKeyHex]])));
    // CHUA DAT (lỗi sản phẩm/đặc tả, báo 145.56): verify.ts ~735 (nhánh !issuerKeyHasHistory) chỉ nhận khoá suy ra địa chỉ; get_key_at của
    // đơn vị đổi khoá ngoài module trả (false, 2, []) nên khoá ĐANG DÙNG trên chuỗi bị coi là "không khớp địa chỉ" (v2: đạt + cảnh báo).
    check("D2 khoa dang dung tren chuoi ma lich su chua biet: dat kem canh bao", d2.overallValid === true && !!of(d2, DRIFT), `${d2.overallValid} ${bad(d2)}`);
    const stranger = await account("La");
    const f = await issue({ ...stranger, did: J.did, address: J.address }, H, J);
    const rf = await verify(app.presentationPayload(H, [f], new Map([[J.address, stranger.publicKeyHex]])));
    check("D3 trang thai khong chac KHONG nhan khoa la", of(rf, ISSUER)?.passed === false && !of(rf, DRIFT) && of(rf, "Văn bằng khớp gốc Merkle")?.passed === true, bad(rf));
    const K = await account("Hoc vien doi ngoai") as UnlockedWallet; const own = await issue(I, K); // don vi khong doi ngoai he thong: D4 chi kiem NGUOI TRINH BAY (D2 kiem don vi doi ngoai)
    const oldP = app.presentationPayload(K, [own], new Map([[I.address, I.publicKeyHex]])); const K1 = await rotateOutside(K);
    const d4a = await verify(oldP), d4b = await verify(app.presentationPayload(K1, [own], new Map([[I.address, I.publicKeyHex]])));
    check("D4 nguoi trinh bay doi ngoai he thong: khoa cu bi tu choi, khoa moi dat", of(d4a, HOLDER)?.passed === false && d4b.overallValid === true, `${of(d4a, HOLDER)?.passed} ${bad(d4b)}`);
  }

  console.log("E. Nguoi phe duyet doi khoa");
  {
    const root1 = await rotate(root.address);
    const r = await verify(await present(H, [vc1]));
    check("E1 chung thu ky truoc khi nguoi phe duyet doi khoa: ten van duoc xac nhan, khong hoi lich su", of(r, NAME)?.passed === true && !views().includes("get_key_history"), `${of(r, NAME)?.detail} ${views()}`);
    const L = await account("Don vi L") as UnlockedWallet; await approve(root1, L, "Don vi L");
    const v = await issue(L, H), r2 = await verify(await present(H, [v]));
    check("E2 chung thu ky bang khoa MOI: xac nhan qua lich su khoa, mot loi goi", of(r2, NAME)?.passed === true && views().filter((x) => x === "get_key_history").length === 1, `${of(r2, NAME)?.detail} ${views()}`);
    net.gate = (c) => (c.includes("get_key_history") ? Promise.reject(new TypeError("mat mang")) : undefined);
    check("E3 khong doc duoc lich su: chua kiem duoc, khong dat", of(await verify(await present(H, [v])), NAME)?.passed === null); net.gate = null;
    const M = await account("Don vi M") as UnlockedWallet, eve = await account("Ke gia") as UnlockedWallet;
    await approve(root1, M, "Don vi M", (i) => app.buildApprovalVc({ ...i, wallet: { ...eve, did: root.did } }));
    check("E4 chung thu ky bang khoa khong phai cua nguoi phe duyet: khong dat", of(await verify(await present(H, [await issue(M, H)])), NAME)?.passed === false);
    // Dang #key-1: tai lieu DID cua nguoi phe duyet nay ghi khoa moi.
    const N = await account("Don vi N") as UnlockedWallet;
    const { createProof } = await import("../src/lib/dataIntegrity"), { sha3_256Hex } = await import("../src/lib/wallet");
    const keyed = (signer: UnlockedWallet): typeof app.buildApprovalVc => (i) => {
      const { doc: d } = app.buildApprovalVc(i); delete d.proof;
      const doc = createProof(d, { wallet: { ...signer, did: root.did }, purpose: "assertionMethod", created: i.approvedAt }); return { doc, hash: sha3_256Hex(doc) };
    };
    await approve(root1, N, "Don vi N", keyed(root));
    routes.set("/did/by-address/" + root.address, { document: { verificationMethod: [{ id: root.did + "#key-1", type: "Multikey", publicKeyHex: root1.publicKeyHex }] } });
    check("E5 chung thu dang #key-1 ky bang khoa cu, DID nay ghi khoa moi: van xac nhan", of(await verify(await present(H, [await issue(N, H)])), NAME)?.passed === true, of(await verify(await present(H, [await issue(N, H)])), NAME)?.detail);
  }

  {
    // Ho so DID cua don vi cap dien san ten tu chung thu (DidProfileView.readGrant, trang tra loi yeu cau): cung quy tac voi bo xac minh.
    const asked: string[] = [], root1 = await app.openWallet(root.address, PASS), P = await account("Don vi ho so") as UnlockedWallet;
    const vcOf = (by: UnlockedWallet) => app.buildApprovalVc({ wallet: by, subjectAddress: P.address, subjectDid: P.did, vcTypeMask: 7, expiresAt: 0, name: "Don vi ho so", approvedAt: new Date().toISOString() });
    const nameOf = ({ doc, hash }: { doc: Record<string, unknown>; hash: string }, key: () => Promise<string | null>) =>
      app.approvedName(doc, P.address, { hash, approvedBy: root.address }, async (a) => { asked.push(a); return key(); }, app.chainViews()).then((n) => n?.name ?? "khong ten", (e: Error) => `nem: ${e.message}`);
    const old = vcOf(root), now = vcOf(root1);
    const got = [await nameOf(old, async () => root1.publicKeyHex), await nameOf(now, async () => root.publicKeyHex), await nameOf(now, async () => { throw new Error("404"); })];
    check("E6 chung thu ky bang did:key: khong hoi tai lieu DID cua nguoi phe duyet (da doi khoa, hoac khong co DID), van ra ten", got.every((n) => n === "Don vi ho so") && asked.length === 0, `${got} hoi=${asked.length}`);
    check("E7 chung thu bi sua: khong ten", (await nameOf({ doc: { ...now.doc, validFrom: "2020-01-01T00:00:00Z" }, hash: now.hash }, async () => null)) === "khong ten");
  }

  console.log("F. Don vi chua tung doi khoa (v3: goi luon co key_history; khong con che do thieu module)");
  {
    const U = await account("Don vi U") as UnlockedWallet, V = await account("Nguoi hoc V") as UnlockedWallet;
    await approve(app.openWallet ? await app.openWallet(root.address, PASS) : root, U, "Don vi U");
    const v = await issue(U, V);
    const pv = await present(V, [v]);
    const r = await verify(pv);
    check("F1 don vi chua doi khoa: dia chi suy tu khoa, van dat, khong canh bao khoa", r.overallValid === true && !of(r, DRIFT), bad(r));
    check("F2 don vi chua doi khoa: dung mot goi gop, khong hoi lich su khoa cua don vi (get_key_history con lai la cua nguoi phe duyet: root da doi khoa o muc E)", views().filter((x) => /^get_verify_bundle/.test(x)).join() === "get_verify_bundle_multi" && views().filter((x) => x === "get_key_history").length === 1, views().join());
    const w = structuredClone(await present(V, [v])); w.evidence[0]!.issuerPublicKeyHex = V.publicKeyHex;
    check("F3 khoa khac van khong dat", (await verify(w)).overallValid === false);
  }

  console.log("G. Niem phong cho nguoi nhan");
  const seal = async (x: Issued, from: UnlockedWallet, to: UnlockedWallet, live = true) => app.sealCredential(x.plain, app.vcIdHash(x.vcId), to.address, from, live ? await app.accountAuthKey(to.address) : null);
  {
    const R = await account("Nguoi nhan") as UnlockedWallet, x = await issue(I, R);
    const R1 = await rotateOutside(R); // doi khoa nhung danh ba con ghi khoa cu
    const e = await errOf(seal(x, I, R));
    check("G1 danh ba con khoa da bi thay: khong niem phong, khong lo cho khoa cu", /vừa đổi khoá/.test(e), e);
    entities.get(R.address)!.public_key_hex = R1.publicKeyHex;
    const s = await seal(x, I, R);
    check("G2 danh ba co khoa hien hanh: niem phong, chi khoa moi mo duoc", (await app.decryptCredential(s.envelope, { address: R.address, privateKey: R1.keyPair.privateKey })).id === x.vcId
      && (await errOf(app.decryptCredential(s.envelope, { address: R.address, privateKey: R.keyPair.privateKey }))) !== "");
    entities.get(R.address)!.public_key_hex = I.publicKeyHex;
    check("G3 danh ba tra khoa la: tu choi", /chưa mã hoá|không mã hoá/i.test(await errOf(seal(x, I, R))));
    check("G5 che do khong co chuoi: quy tac cu", (await errOf(seal(vc1, I, I0, false))) !== "" && (await errOf(seal(x, I, await account(), false))) === "");
  }

  {
    await app.login(I); withSession.length = 0; calls.length = 0;
    const x = await issue(I, H); await seal(x, I, H); await app.directoryKey(I.address);
    check("G6 (145.63: tuyen gop POST /entities/by-address, moi lan 1 dia chi) tra khoa nguoi nhan va khoa don vi cap KHONG kem phien: may chu khong ghep duoc ai cap cho ai, ai nhan cua ai",
      calls.filter((c) => c === "service POST /entities/by-address").length === 2 && !calls.some((c) => c.includes("/entities/by-address/")) && !withSession.some((p) => p.includes("by-address")), withSession.join() + " | " + calls.join());
  }

  console.log("G'. Kiem nguoi nhan truoc khi cap: so loi goi va nut ban");
  {
    // Truoc khi co doi khoa: hai loi goi moi nguoi nhan (DID hoat dong, chuoi DID). Biet them khoa hien hanh khong duoc ton hon.
    const people = []; for (let i = 0; i < 12; i++) people.push(await account(`Lop ${i}`) as UnlockedWallet);
    const nodeCalls = () => calls.filter((c) => !c.startsWith("service ")).length;
    const lot = (n: number) => Promise.all(people.slice(0, n).map((w) => app.checkRecipient({ holderAddress: w.address, holderDid: w.did }, true)));
    // v3: mot loi goi verifier_view::get_recipients moi lan checkRecipient (cac nguoi nhan hoi RIENG, khong gop); lo gop dem o issue-batch-check.
    {
      const seen: string[] = []; let right = true;
      for (const n of [1, 4, 12]) { calls.length = 0; const r = await lot(n); seen.push(`${n}:${nodeCalls()}`); right &&= r.every((x, i) => x.problem === null && x.authKey === people[i]!.address); }
      check("G7 v3: dung mot loi goi get_recipients moi nguoi nhan, ke ca lo mot nguoi", right && seen.join() === "1:1,4:4,12:12" && calls.every((c) => c === "view verifier_view::get_recipients"), `${seen} dung=${right} ${[...new Set(calls)]}`);
    }
    // Moi DUONG bi 429 dung mot lan.
    const busy = new Set<string>(), hit: string[] = [];
    net.gate = (c) => { if (c.startsWith("service ") || busy.has(c)) return undefined; busy.add(c); hit.push(c); return Promise.resolve(new Response('{"message":"rate limited"}', { status: 429 })); };
    const r = await lot(3).catch((e: Error) => [{ problem: e.message }]); net.gate = null;
    check("G8 nut ban (429) mot lan: thu lai, van kiem xong ca lo", r.length === 3 && r.every((x) => x.problem === null) && hit.length === 1 && hit[0] === "view verifier_view::get_recipients", `${hit} ${JSON.stringify(r)}`);
    net.gate = (c) => (c.startsWith("service ") ? undefined : Promise.resolve(new Response("{}", { status: 500 })));
    const dead = await app.checkRecipient({ holderAddress: people[0]!.address, holderDid: people[0]!.did }, true).catch((e: Error) => ({ problem: `nem: ${e.message}` })); net.gate = null;
    check("G9 chuoi khong tra loi: 'khong kiem duoc', khong phai loi cua nguoi nhan", dead.problem === app.NO_CHAIN_CHECK, String(dead.problem));
    // v3: khoa xac thuc nam ngay trong get_recipients, KHONG con doc /accounts: loi tren duong do khong anh huong.
    net.gate = (c) => (c.startsWith("GET /accounts/") ? Promise.resolve(new Response("{}", { status: 500 })) : undefined);
    calls.length = 0;
    const half = await app.checkRecipient({ holderAddress: people[0]!.address, holderDid: people[0]!.did }, true).catch((e: Error) => ({ problem: `nem: ${e.message}` })); net.gate = null;
    check("G10 khoa xac thuc lay tu get_recipients: khong goi /accounts, van kiem duoc", half.problem === null && !calls.some((c) => c.includes("/accounts/")), `${half.problem} ${calls}`);
    const bare = await app.buildWallet({ passphrase: PASS, label: "chua co DID" }), NO_DID = "Người nhận chưa có DID đang hoạt động trên chuỗi";
    check("G11 vi chua dang ky DID: noi dung ly do", (await app.checkRecipient({ holderAddress: bare.address, holderDid: "did:vnu:" + bare.address }, true)).problem === NO_DID);
    // v3: DID chua dang ky KHONG abort (get_recipients tra did_active=false), nen khong con chuoi loi 2006 de gia lap.
    const odd = `{"message":"Failed to execute function: VMError { major_status: OUT_OF_GAS, sub_status: None, message: Some(\\"0x2006::x\\") }","error_code":"invalid_input"}`;
    net.gate = (c) => (c === "view verifier_view::get_recipients" ? Promise.resolve(new Response(odd, { status: 400 })) : undefined);
    const r12 = await app.checkRecipient({ holderAddress: people[0]!.address, holderDid: people[0]!.did }, true); net.gate = null;
    check("G11c loi 400 khac: 'khong kiem duoc', khong do cho nguoi nhan", r12.problem === app.NO_CHAIN_CHECK, String(r12.problem));
    const stop = people[1]!; await app.submitEntry(await app.openWallet(root.address, PASS), app.ENTRY.suspendDid, [stop.address, 1]);
    check("G12 DID dang tam ngung: chan", (await app.checkRecipient({ holderAddress: stop.address, holderDid: stop.did }, true)).problem === NO_DID);
    check("G13 DID khai khac DID dang ky: chan", /không khớp DID đã đăng ký/.test((await app.checkRecipient({ holderAddress: people[0]!.address, holderDid: "did:vnu:x:" + people[0]!.address }, true)).problem ?? ""));
    const turned = await rotate(people[2]!.address), t = await app.checkRecipient({ holderAddress: turned.address, holderDid: turned.did }, true);
    check("G14 nguoi nhan da doi khoa: tra khoa hien hanh", t.problem === null && t.authKey === app.addressFromPublicKeyHex(turned.publicKeyHex));
  }

  console.log("H. Ket, hop thu, sao luu");
  {
    const R0 = await account("Nguoi hoc co ket") as UnlockedWallet;
    const items = [await issue(I, R0), await issue(I, R0), await issue(I, R0)];
    const store = app.memoryVaultStore(), v0 = app.openVault(R0, store);
    const sealed = []; for (const x of items) sealed.push(await seal(x, I, R0));
    await v0.put("holder", items[0]!.vcId, sealed[0]!.envelope, items[0]!.meta);
    await v0.put("pending", items[1]!.vcId, sealed[1]!.envelope, items[1]!.meta);
    await v0.put("pending", "urn:hong", { ...sealed[1]!.envelope, recipients: [] } as VcEnvelope, items[1]!.meta);
    const oldFile = await v0.exportBackup();
    check("H1 vi chua doi khoa: rekey khong lam gi", (await v0.rekey()) === 0);
    const R1 = await rotate(R0.address);
    const onlyNew: UnlockedWallet = { ...R1, retiredKeys: undefined }; // may moi chi co 12 tu moi
    const v1 = app.openVault(R1, store);
    check("H2 doi khoa, chua chuyen ket: van doc du bang khoa cu", (await v1.list("holder")).length === 1 && (await v1.list("pending")).length === 2 && v1.skipped === 0);
    check("H2b khoa moi mot minh chua doc duoc", (await app.openVault(onlyNew, store).list("holder")).length === 0);
    // dut giua chung: lan ghi thu hai hong
    let n = 0; const flaky = { ...store, put: async (r: any) => { if (++n === 2) throw new Error("het cho"); return store.put(r); } };
    await errOf(app.openVault(R1, flaky).rekey());
    check("H3 chuyen ket dut giua chung: khong mat hang nao", (await v1.list("holder")).length + (await v1.list("pending")).length === 3);
    await v1.rekey();
    const vn = app.openVault(onlyNew, store), got = await vn.get("holder", items[0]!.vcId);
    check("H4 chuyen xong: chi khoa moi cung doc va mo duoc, muc hong van con", !!got && (await app.openRecord(got, onlyNew)).problems.length === 0 && (await vn.list("pending")).length === 2 && vn.skipped === 0);
    check("H5 chay lai khong ghi gi them", (await v1.rekey()) === 0);
    await vn.acceptPending(items[1]!.vcId);
    check("H6 nhan van bang dang cho sau khi doi khoa", (await vn.list("holder")).length === 2);
    const newFile = await vn.exportBackup(), fresh = app.openVault(onlyNew, app.memoryVaultStore());
    check("H7 tep sao luu ket moi: may moi chi co 12 tu moi doc duoc, khong can khoa cu", (await fresh.importBackup(newFile)).imported === 3 && (await app.openRecord((await fresh.get("holder", items[0]!.vcId))!, onlyNew)).problems.length === 0);
    check("H8 tep sao luu ket cu: vi con khoa cu thi nhap duoc, khong con thi noi ro", (await app.openVault(R1, app.memoryVaultStore()).importBackup(oldFile)).imported === 3 && /trước khi ví đổi khoá/.test(await errOf(app.openVault(onlyNew, app.memoryVaultStore()).importBackup(oldFile))));
    // xoa giua luc chuyen: khong song lai
    const st2 = app.memoryVaultStore(); await app.openVault(R0, st2).put("holder", items[0]!.vcId, sealed[0]!.envelope, items[0]!.meta);
    const racing = { ...st2, list: async (a: string) => { const rows = await st2.list(a); for (const r of rows) await st2.delete(r.id); return rows; } };
    await app.openVault(R1, racing).rekey();
    check("H9 nguoi dung xoa dung luc dang chuyen: khong lam song lai", (await st2.list(R0.address)).length === 0);

    // hop thu: phong bi gui cho khoa cu, ve sau khi doi
    const box = sealed.map((s, i) => ({ seq: i + 1, epk: s.envelope.recipients.find((r) => r.role === "holder")!.epk, tag: s.inboxTag, s, x: items[i]! }));
    const acks: any[] = [], asked: string[] = [];
    const fetchJson = async (m: string, path: string, body?: any): Promise<any> => {
      asked.push(`${m} ${path}`);
      if (path.startsWith("/inbox/scan")) return { items: box.map(({ seq, epk, tag }) => ({ seq, epk, tag })), next: 3 };
      if (path === "/inbox/open-batch") return { items: body.items.map((it: any) => { const b = box.find((y) => y.tag === it.tag && y.s.ackSecret === it.ackSecret); return b ? { tag: it.tag, status: "ok", envelope: b.s.envelope, meta: { vcId: b.x.vcId, ...b.x.meta } } : { tag: it.tag, status: "forbidden" }; }) };
      if (path === "/inbox/ack-batch") { acks.push(...body.items); return { items: body.items.map((it: any) => ({ tag: it.tag, status: box.some((y) => y.tag === it.tag && y.s.ackSecret === it.ackSecret) ? "ok" : "forbidden" })) }; }
      return {};
    };
    const opts = { keep: false, fetchJson: fetchJson as any, into: "holder" as const, readDidCreatedAt: async () => null };
    const ib = app.openVault(R1, app.memoryVaultStore());
    const res = await app.syncInbox(R1, ib, opts);
    check("H10 vi da doi khoa nhan du phong bi gui cho khoa cu, khong loi", res.received === 3 && res.failed.length === 0 && acks.length === 3, JSON.stringify(res));
    check("H11 cat vao ket la da niem phong lai cho khoa moi", (await app.openRecord((await ib.get("holder", items[2]!.vcId))!, onlyNew)).problems.length === 0);
    const re = await app.reackAll(R1, ib, true, fetchJson as any);
    check("H12 bat giu ho sau khi doi khoa: dung the cua phong bi goc, may chu nhan", re.acked === 3 && re.failed.length === 0, JSON.stringify(re));
    const viaFile = app.openVault(onlyNew, app.memoryVaultStore()); await viaFile.importBackup(await ib.exportBackup());
    check("H13 the goc theo ca tep sao luu", (await app.reackAll(onlyNew, viaFile, true, fetchJson as any)).acked === 3);
    asked.length = 0; const single = { ...onlyNew }; localStorage.removeItem(`vnu-inbox:${R0.address}`);
    await app.syncInbox(single, app.openVault(single, app.memoryVaultStore()), opts); const a1 = asked.join();
    check("H14 chi co khoa moi: khong nhan nham la cua minh, khong mo mang cho muc khong mo duoc", a1 === "GET /inbox/scan?after=0&limit=200" || a1.startsWith("GET /inbox/marks"), a1);
  }
  {
    // Xuat tep sao luu khi viec chuyen ket chua xong hoac da hong; nhap o may CHI co khoa moi.
    const B0 = await account("Nguoi hoc sao luu") as UnlockedWallet, items = [await issue(I, B0), await issue(I, B0), await issue(I, B0)];
    const sealed = []; for (const x of items) sealed.push(await seal(x, I, B0));
    const store = app.memoryVaultStore(), v0 = app.openVault(B0, store);
    await v0.put("holder", items[0]!.vcId, sealed[0]!.envelope, items[0]!.meta); await v0.put("pending", items[1]!.vcId, sealed[1]!.envelope, items[1]!.meta);
    const B1 = await rotate(B0.address), v1 = app.openVault(B1, store);
    /** So van bang mo duoc o may chi co `w` (khong khoa cu) sau khi nhap tep. */
    const readable = async (file: any, w: UnlockedWallet) => {
      const only = { ...w, retiredKeys: undefined }, v = app.openVault(only, app.memoryVaultStore()), r = await v.importBackup(file); let ok = 0;
      for (const side of ["holder", "pending"] as const) for (const rec of await v.list(side)) if ((await app.openRecord(rec, only).catch(() => ({ problems: ["khong mo duoc"] }))).problems.length === 0) ok++;
      return `${r.imported}/${r.rejected.length}/${ok}`;
    };
    const full = app.openVault(B1, { ...store, put: async () => { throw new Error("het cho"); } });
    const e = await errOf(full.exportBackup());
    check("H21 chuyen ket hong: khong xuat tep, noi ro ly do", /chưa xuất tệp sao lưu/.test(e) && /het cho/.test(e), e || "van xuat tep");
    const f1 = await readable(await v1.exportBackup(), B1);
    check("H22 xuat khi ket chua chuyen: tep mo duoc het bang khoa moi, gom ca ngan cho", f1 === "2/0/2", `nhap/tu choi/mo duoc = ${f1}`);
    await v1.put("pending", items[2]!.vcId, sealed[2]!.envelope, items[2]!.meta); // phong bi gui cho khoa cu ve ngan cho sau khi da chuyen ket
    const f2 = await readable(await v1.exportBackup(), B1);
    check("H23 phong bi cu ve ngan cho sau do: tep van mo duoc het", f2 === "3/0/3", f2);
    // ve dung luc dang xuat, sau khi da chuyen ket
    const st3 = app.memoryVaultStore(); await app.openVault(B0, st3).put("holder", items[0]!.vcId, sealed[0]!.envelope, items[0]!.meta);
    const other = app.memoryVaultStore(); await app.openVault(B1, other).put("pending", items[2]!.vcId, sealed[2]!.envelope, items[2]!.meta);
    let lists = 0; const late = { ...st3, list: async (a: string) => { if (++lists === 2) for (const r of await other.list(a)) await st3.put(r); return st3.list(a); } };
    const f3 = await readable(await app.openVault(B1, late).exportBackup(), B1);
    check("H24 phong bi cu ve dung luc dang xuat: tep van mo duoc het", f3 === "2/0/2", f3);

    // doi khoa lan hai: the hop thu van la cua phong bi GOC
    const tags = async (v: ReturnType<typeof app.openVault>) => JSON.stringify([await v.get("holder", items[0]!.vcId), await v.get("pending", items[1]!.vcId)].map((r) => r?.inbox));
    const want = JSON.stringify([0, 1].map((i) => ({ tag: sealed[i]!.inboxTag, ackSecret: sealed[i]!.ackSecret })));
    const file1 = await v1.exportBackup(), one = await tags(v1);
    const B2 = await rotate(B0.address), v2 = app.openVault(B2, store); await v2.rekey();
    const two = await tags(v2);
    check("H25 doi khoa hai lan: chuyen ket giu the cua phong bi goc", one === want && two === want, `lan 1 ${one === want}, lan 2 ${two === want}`);
    const viaFile = app.openVault(B2, app.memoryVaultStore()); await viaFile.importBackup(file1); await viaFile.acceptPending(items[1]!.vcId);
    const got = JSON.stringify([(await viaFile.get("holder", items[0]!.vcId))?.inbox, (await viaFile.get("holder", items[1]!.vcId))?.inbox]);
    check("H26 nhap tep cua khoa lan mot sau khi doi lan hai: the goc van dung", got === want, got);
  }
  {
    // May moi khoi phuc bang 12 tu MOI: phong bi cu chua mo duoc; them lai khoa cu bang 12 tu cu thi mo duoc het.
    const words0 = (await import("../src/lib/mnemonic")).newMnemonic();
    const T0 = await app.createWallet({ label: "T", passphrase: PASS, mnemonic: words0 }); await node(`/mint?amount=100000000&address=${T0.address}`, {});
    await app.submitEntry(T0, app.ENTRY.registerDid, [app.bytesArg(T0.did), app.bytesArg("bafkrei" + "a".repeat(52)), "0x" + "11".repeat(32)]); await app.registerEntity(T0);
    const x = await issue(I, T0), s = await seal(x, I, T0); await tick();
    const p = await app.prepareRotation(T0.address, PASS); await app.executeRotation(T0.address, PASS, p.publicKeyHex, session); await tick();
    const box = async (_m: string, path: string, body?: any): Promise<any> => path.startsWith("/inbox/scan") ? { items: path.includes("after=0") ? [{ seq: 1, epk: s.envelope.recipients.find((r) => r.role === "holder")!.epk, tag: s.inboxTag }] : [], next: 1 }
      : path === "/inbox/open-batch" ? { items: body.items.map((it: any) => ({ tag: it.tag, status: it.ackSecret === s.ackSecret ? "ok" : "forbidden", envelope: s.envelope, meta: { vcId: x.vcId, ...x.meta } })) }
        : { items: (body?.items ?? []).map((it: any) => ({ tag: it.tag, status: "ok" })) };
    const opts = { keep: false, fetchJson: box as any, into: "holder" as const, readDidCreatedAt: async () => null };
    const NEWPASS = "May-moi-khac!2028"; await app.deleteKeystore(T0.address); localStorage.removeItem(`vnu-inbox:${T0.address}`);
    const T1 = await app.restoreFromMnemonic(p.mnemonic, NEWPASS, "T", T0.did, await app.accountToRestore(app.previewFromMnemonic(p.mnemonic).publicKeyHex));
    const st = app.memoryVaultStore();
    check("H16 may moi chi co 12 tu moi: phong bi gui cho khoa cu khong phai cua khoa moi", (await app.syncInbox(T1, app.openVault(T1, st), opts)).received === 0 && !T1.retiredKeys);
    const owner = await app.accountOfKey(app.previewFromMnemonic(words0).publicKeyHex);
    await app.addRetiredKey(T0.address, NEWPASS, words0); app.rescanInbox(T0.address);
    const T2 = await app.openWallet(T0.address, NEWPASS), r2 = await app.syncInbox(T2, app.openVault(T2, st), opts);
    check("H17 them 12 tu cu: quet lai tu dau, nhan duoc phong bi cu va cat cho khoa moi", owner.address === T0.address && r2.received === 1 && r2.failed.length === 0
      && (await app.openVault({ ...T2, retiredKeys: undefined }, st).list("holder")).length === 1, JSON.stringify(r2));
    check("H18 them lan hai khong nhan doi; 12 tu dang dung bi tu choi", (await app.addRetiredKey(T0.address, NEWPASS, words0).then(() => app.countRetiredKeys(T0.address))) === 1
      && /đang dùng của ví/.test(await errOf(app.addRetiredKey(T0.address, NEWPASS, p.mnemonic))));
    // Dat lai mat khau bang 12 tu moi: khoa cu con tren dia nhung ma hoa bang mat khau truoc.
    const T3 = await app.restoreFromMnemonic(p.mnemonic, PASS, "T", T0.did, await app.accountToRestore(T1.publicKeyHex));
    check("H19 dat lai mat khau: khoa cu con tren may nhung chua mo duoc", !T3.retiredKeys && (await app.countRetiredKeys(T0.address)) === 1);
    check("H20 mat khau truoc sai thi khong doi gi; dung thi mo lai duoc khoa cu", (await app.reopenRetiredKeys(T0.address, PASS, "sai")) === 0 && (await app.reopenRetiredKeys(T0.address, PASS, NEWPASS)) === 1
      && (await app.openWallet(T0.address, PASS)).retiredKeys?.[0]?.publicKeyHex === T0.publicKeyHex);
  }
  {
    // Don vi cap mat ket, khoi phuc tu phong bi tren may chu: muc don vi cap ghi dia chi, niem phong cho khoa CU.
    const P0 = await account("Don vi P") as UnlockedWallet; await approve(await app.openWallet(root.address, PASS), P0, "Don vi P");
    const R = await account("R") as UnlockedWallet, x = await issue(P0, R), s = await seal(x, P0, R), P1 = await rotate(P0.address);
    const row: any = { vc_id: x.vcId, issuer_address: P0.address, issuer_did: P0.did, vc_type: 1, issued_at: x.meta.issuedAt, expires_at: null, status_index: x.meta.statusIndex,
      merkle_root: x.meta.merkleRoot, merkle_proof: x.meta.merkleProof, content_hash: x.meta.contentHash, proof_value: x.meta.proofValue, anchor_tx_hash: null };
    const st = app.memoryVaultStore(), out = await app.recoverIssued([row], P1, { store: st, api: { get: async () => ({ envelope: s.envelope }) as any } });
    check("H15 don vi da doi khoa khoi phuc duoc nguoi nhan tu phong bi cu", out.restored.length === 1 && (await app.openVault({ ...P1, retiredKeys: undefined }, st).list("issuer")).length === 1, JSON.stringify(out));
  }
  console.log("I. Yeu cau xac minh cua ben hoi da doi khoa");
  {
    const box = async () => ({ expiresAt: new Date(Date.now() + 900_000).toISOString() });
    const Q0 = await account("Ben hoi") as UnlockedWallet; await approve(await app.openWallet(root.address, PASS), Q0, "Cong ty Q");
    const ask = async (w: UnlockedWallet) => app.decodeRequest((await app.createRequest(w, { ttlSeconds: 900 }, box)).code);
    const s0 = await ask(Q0);
    calls.length = 0; const a0 = await app.lookupAsker(Q0.did, app.chainViews());
    check("I1 ben hoi chua doi khoa: hop le, co ten, v3: get_identity + get_role + lich su khoa cua nguoi phe duyet da doi khoa o muc E", app.requestProblem(s0, undefined, a0.authKey) === null && a0.name === "Cong ty Q" && views().join() === "get_identity,get_role,get_key_history", `${a0.name} ${views()}`);
    const Q1 = await rotate(Q0.address), a1 = await app.lookupAsker(Q0.did, app.chainViews());
    check("I2 yeu cau ky bang khoa cu: chan, noi ro khoa da bi thay", /không ký bằng khoá hiện hành/.test(app.requestProblem(s0, undefined, a1.authKey)?.text ?? ""));
    const s1 = await ask(Q1);
    check("I3 ben hoi doi khoa van tao duoc yeu cau, nguoi hoc thay hop le, tra loi duoc", app.requestProblem(s1, undefined, a1.authKey) === null
      && app.buildAnswer(H, [vc1], new Map([[I.address, I0.publicKeyHex]]), s1, { askerKey: a1.authKey }).evidence.length === 1);
    net.gate = (c) => (c.startsWith("view ") ? Promise.resolve(new Response("{}", { status: 500 })) : undefined);
    const a2 = await app.lookupAsker(Q0.did, app.chainViews()); net.gate = null;
    check("I4 chuoi im lang: 'chua kiem duoc', khong noi la gia, cung khong cho gui", app.requestProblem(s1, undefined, a2.authKey)?.code === "unverified"
      && /Không đọc được chuỗi/.test(await errOf((async () => app.buildAnswer(H, [vc1], new Map(), s1, { askerKey: a2.authKey }))())));
    // Khoa goc luon suy ra dia chi, ke ca khi da lo va da bi thay: chuoi im lang thi khong phan biet duoc hai truong hop nay.
    check("I5 chuoi im lang, yeu cau ky bang khoa goc DA BI THAY: 'chua kiem duoc', khong cho gui", app.requestProblem(s0, undefined, null)?.code === "unverified"
      && /Không đọc được chuỗi/.test(await errOf((async () => app.buildAnswer(H, [vc1], new Map([[I.address, I0.publicKeyHex]]), s0, { askerKey: null }))())), JSON.stringify(app.requestProblem(s0, undefined, null)));
    const fresh = await ask(await account("Ben hoi chua doi") as UnlockedWallet);
    check("I5b chuoi im lang, ben hoi chua tung doi khoa: cung 'chua kiem duoc'", app.requestProblem(fresh, undefined, null)?.code === "unverified", JSON.stringify(app.requestProblem(fresh, undefined, null)));
    check("I5c chuoi im lang ma chu ky sai: van noi ro la sai, khong phai 'chua kiem duoc'", app.requestProblem({ ...fresh, sig: s0.sig }, undefined, null)?.code === "signature");
    const eve = await account("Ke gia") as UnlockedWallet;
    check("I6 nguoi khac ky thay: chan du ben hoi da doi khoa", app.requestProblem(app.signRequest(eve, s1.req), undefined, a1.authKey)?.code === "owner");
    const p0 = await app.createRequest(Q0, { ttlSeconds: 900 }, box);
    check("I7 yeu cau dang cho tao truoc khi doi khoa: nhan ra la khong con mo duoc", app.keysOfPending(Q1, { pending: p0, req: app.decodeRequest(p0.code).req }) === null);
  }
  check("Z khoa tren chuoi dung nhu kich ban", (await authKey(H.address)) === app.addressFromPublicKeyHex(H.publicKeyHex) && H0.publicKeyHex !== H.publicKeyHex);
} catch (e) {
  check("bo chay den het", false, String((e as Error).stack).replace(/data:[^\s)]*/g, "").slice(0, 700));
}
void sleep;
finish("Xac minh va giai ma sau khi doi khoa");
