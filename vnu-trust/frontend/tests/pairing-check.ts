// Ghep ma sinh vien voi vi (docs/KE-HOACH-2026-12-24.md muc 5): src/lib/pairing.ts va duong dien vi khi nhap danh sach (csvImport.ts).
//   Chay: ../tests/node_modules/.bin/tsx tests/pairing-check.ts
// Vi that (ed25519), dich vu gia co trang thai (hop, dong hop), chuoi gia tra khoa hien hanh. Ky vong lay tu dac ta.
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { addressFromPublicKeyHex, canonicalize, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { memoryVaultStore } from "../src/lib/vault";
import { parseRecipientsCsv, parseCsv } from "../src/lib/csvImport";
import { requestReturnPath, sealTo, type VpAnswerBlob } from "../src/lib/vpRequest";
import {
  boxIdOf, buildPairAnswer, collectAnswers, createPairBatch, decodePairLink, dropRow, encodePairLink, linksCsv, openPairStore,
  pairLinkProblem, pairsCsv, pairTable, studentsFromRecords, studentsFromText, type PairApi, type PairBatch, type WalletCheck,
} from "../src/lib/pairing";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`); };
const errOf = async (f: () => unknown): Promise<string> => { try { await f(); return ""; } catch (e) { return (e as Error).message || "(khong thong diep)"; } };

function mkWallet(address?: string): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const a = address ?? addressFromPublicKeyHex(pub);
  return { address: a, publicKeyHex: pub, did: `did:vnu:${a}`, role: "holder", label: "x", keyPair: { privateKey: priv, publicKeyHex: pub, address: a } };
}
const keyOf = (w: UnlockedWallet) => addressFromPublicKeyHex(w.publicKeyHex);
const I = mkWallet(), A = mkWallet(), B = mkWallet(), C = mkWallet();

/** Dich vu gia: dung luat cua backend-go (nop mot lan, doc khong xoa, dong moi xoa). */
const sent: string[] = [];
const boxes = new Map<string, VpAnswerBlob | null>();
let pageSize = 128, log: string[] = [];
const open = async (b: { id: string; readHash: string; days: number; ids: string[] }) => {
  sent.push(JSON.stringify(b)); b.ids.forEach((x) => boxes.set(x, null)); return { expiresAt: new Date(Date.now() + b.days * 86_400_000).toISOString() };
};
const svc: PairApi = {
  read: async (_b, { after }) => {
    log.push("read");
    const all = [...boxes].filter(([k, v]) => v && k > after).sort(([a], [b]) => (a < b ? -1 : 1)).slice(0, pageSize);
    return { items: all.map(([id, blob]) => ({ id, blob: blob! })), next: all.length === pageSize ? all.at(-1)![0] : "" };
  },
  close: async (_b, { ids }) => { log.push("close"); ids.forEach((x) => boxes.delete(x)); return {}; },
};
const auth = new Map([A, B, C].map((w) => [w.address, keyOf(w)]));
let calls = 0, chainDown = false;
const chain: WalletCheck = async (rs) => { calls++; return rs.map((r) => (chainDown ? { problem: "chuoi loi", unread: true } : auth.has(r.holderAddress) ? { problem: null, authKey: auth.get(r.holderAddress)! } : { problem: "Người nhận chưa có DID đang hoạt động trên chuỗi" })); };
const linkFor = (b: PairBatch, i: number) => decodePairLink(/#p=([^,]+)/.exec(linksCsv(b, "https://x").split("\r\n").slice(1).find((l) => l.startsWith(b.rows[i]!.student + ","))!)![1]!);
const answer = async (b: PairBatch, i: number, w: UnlockedWallet) => { const s = linkFor(b, i); boxes.set(boxIdOf(s.link.code), await buildPairAnswer(w, s, keyOf(I))); };
const saver = () => { const st = { last: null as PairBatch | null }; return { st, save: async (b: PairBatch) => { log.push("save"); st.last = structuredClone(b); } }; };

console.log("\n=== A. Danh sach ma sinh vien ===");
check("A1 mot cot, khong tieu de", studentsFromText("22020001\n22020002\n").students.join() === "22020001,22020002");
check("A2 co tieu de, lay dung cot, giu so 0 dau", studentsFromText("Họ tên;Mã sinh viên\nAn;02200001\nBình;22020002").students.join() === "02200001,22020002");
check("A3 trung, thieu, ky tu nguy hiem cho Excel deu bao dung dong", (() => { const p = studentsFromText("MSSV,x\n1,a\n1,b\n,c\n=1+1,d\n-5,e").problems; return p.length === 4 && /Dòng 3.*trùng với dòng 2/.test(p[0]!) && /Dòng 4: thiếu/.test(p[1]!) && /Dòng 5/.test(p[2]!) && /Dòng 6/.test(p[3]!); })());
check("A4 nhieu cot ma khong co cot ma sinh vien => tu choi", /Không thấy cột/.test(studentsFromText("a,b\n1,2").problems[0] ?? ""));
check("A5 o so cua Excel => bao mat so 0", /mất số 0/.test(studentsFromRecords([{ line: 1, cells: ["MSSV"], numeric: [] }, { line: 2, cells: ["2200001"], numeric: [0] }]).problems[0] ?? ""));
check("A6 qua 1024 ma => bao", /quá 1024/.test(studentsFromText(Array.from({ length: 1025 }, (_, i) => `S${i}`).join("\n")).problems[0] ?? ""));

console.log("\n=== B. Lien ket ===");
const b1 = await createPairBatch(I, ["22020001", "22020002", "22020003"], 14, open);
check("B1 than gui len dich vu khong co ma sinh vien, khong co ma lien ket, khong co vi", !b1.rows.some((r) => sent[0]!.includes(r.student) || sent[0]!.includes(r.code)) && !sent[0]!.includes(I.address.slice(2)));
check("B1 ma hop gui len theo thu tu cua ma hop, khong theo danh sach lop", (() => { const ids = (JSON.parse(sent[0]!) as { ids: string[] }).ids; return ids.join() === [...ids].sort().join() && ids.length === 3; })());
const L0 = linkFor(b1, 0);
check("B2 lien ket mang dung ma sinh vien, don vi, han 14 ngay", L0.link.student === "22020001" && L0.link.iss === I.did && Math.abs(L0.link.exp * 1000 - Date.now() - 14 * 86_400_000) < 5000);
check("B2 chu ky dung chuan (kiem doc lap)", ed25519.verify(L0.sig, new TextEncoder().encode("vnu-trust/pair-link/v1\n" + canonicalize(L0.link)), L0.pk));
check("B3 dung khoa hien hanh => khong co van de", pairLinkProblem(L0, keyOf(I)) === null);
const forged = { ...L0, link: { ...L0.link, student: "22029999" } };
check("B4 sua ma sinh vien trong lien ket => chu ky sai", pairLinkProblem(decodePairLink(encodePairLink(forged)), keyOf(I))?.code === "signature");
check("B5 nguoi khac tu ky lien ket mang DID don vi => sai chu", (() => { const pk = C.publicKeyHex.slice(2); return pairLinkProblem({ link: L0.link, pk, sig: signMessage(C, "vnu-trust/pair-link/v1\n" + canonicalize(L0.link)).replace(/^0x/, "") }, keyOf(I))?.code === "owner"; })());
check("B6 don vi da doi khoa => khoa cu khong con dung duoc", pairLinkProblem(L0, keyOf(C))?.code === "owner");
check("B7 khong doc duoc chuoi => 'chua kiem duoc', khong noi la gia", pairLinkProblem(L0, null)?.code === "unverified" && pairLinkProblem(L0, undefined)?.code === "unverified");
check("B8 qua han => canh bao het han", pairLinkProblem(L0, keyOf(I), (L0.link.exp + 1) * 1000)?.code === "expired");
check("B9 lien ket hong / thieu doan => thong bao chung", /không phải liên kết ghép/.test(await errOf(() => decodePairLink("1.a.b"))) && /không phải liên kết ghép/.test(await errOf(() => decodePairLink(""))));
check("B10 vi khong ky lien ket chua kiem duoc don vi cap", /chưa ghép được/.test(await errOf(() => buildPairAnswer(A, L0, null))));
check("B11 mo vi xong quay lai duoc trang ghep, khong quay toi trang la", requestReturnPath({ returnTo: "/pair#p=1.x" }) === "/pair#p=1.x" && requestReturnPath({ returnTo: "https://x/pair#p=1" }) === null && requestReturnPath({ returnTo: "/pairs" }) === null);

console.log("\n=== C. Nhan tra loi ===");
await answer(b1, 0, A);
check("C1 ban ma khong lo ma sinh vien hay vi", !JSON.stringify([...boxes.values()]).includes("22020001") && !JSON.stringify([...boxes.values()]).includes(A.address.slice(2, 20)));
let s = saver(); log = [];
const r1 = await collectAnswers(b1, svc, chain, s.save);
check("C2 ghep dung ma voi dung vi", r1.paired === 1 && s.st.last?.rows[0]?.state === "paired" && s.st.last.rows[0].address === A.address && s.st.last.rows[0].did === A.did && s.st.last.rows[1]?.state === "wait");
check("C3 LUU truoc roi moi dong hop", log.join() === "read,save,close", log.join());
check("C4 hop da luu bi xoa khoi dich vu, hop chua dung con nguyen", !boxes.has(boxIdOf(b1.rows[0]!.code)) && boxes.size === 2);
// luu hong giua chung: khong duoc mat tra loi
let b = r1.batch;
await answer(b, 1, B);
await errOf(() => collectAnswers(b, svc, chain, async () => { throw new Error("het cho"); }));
check("C5 luu hong => hop con nguyen, lan sau nhan lai duoc", boxes.get(boxIdOf(b.rows[1]!.code)) !== undefined);
// dong hop hong sau khi luu: doc lai khong ghep hai lan
s = saver();
await errOf(() => collectAnswers(b, { ...svc, close: async () => { throw new Error("mat mang"); } }, chain, s.save));
const again = await collectAnswers(s.st.last!, svc, chain, s.save);
check("C6 dong hop hong => lan sau chi dong, khong tinh la ghep moi", again.paired === 0 && again.bad === 0 && boxes.size === 1 && again.batch.rows[1]!.state === "paired");
b = again.batch;
// chuoi loi
await answer(b, 2, C);
chainDown = true; s = saver();
const down = await collectAnswers(b, svc, chain, s.save);
check("C7 chuoi khong tra loi => KHONG ghep, khong bao hong, hop con nguyen", down.paired === 0 && down.bad === 0 && down.unread === 1 && boxes.size === 1 && s.st.last === null);
chainDown = false;
check("C7 chuoi tro lai => ghep duoc", (await collectAnswers(b, svc, chain, s.save)).paired === 1);

console.log("\n=== D. Tra loi gia ===");
const b2 = await createPairBatch(I, ["S1", "S2", "S3", "S4", "S5"], 7, open);
const ctx = async (i: number, over: (a: Record<string, unknown>) => Record<string, unknown>, signer = A, sign = true) => {
  const sg = linkFor(b2, i); const { sha3_256Hex } = await import("../src/lib/wallet");
  const claim = { ...sg.link, address: A.address, did: A.did };
  const full = over({ ...claim, pk: signer.publicKeyHex.slice(2), sig: "" }) as Record<string, unknown>;
  const { pk: _p, sig: _s, ...rest } = full;
  if (sign) full.sig = signMessage(signer, "vnu-trust/pair/v1\n" + canonicalize(rest)).replace(/^0x/, "");
  boxes.set(boxIdOf(sg.link.code), await sealTo(full, sg.link.epk, `vnu-trust/pair-answer/v1|${sha3_256Hex(sg.link)}`));
};
await ctx(0, (a) => ({ ...a, sig: "00".repeat(64) }), A, false);           // khong ky
await ctx(1, (a) => ({ ...a, student: "S9" }));                            // trao ma sinh vien, ky lai dung
await ctx(2, (a) => a, B);                                                 // B ky thay cho vi cua A
await ctx(3, (a) => ({ ...a, extra: 1 }));                                 // truong la
{ const sg = linkFor(b2, 4); boxes.set(boxIdOf(sg.link.code), await buildPairAnswer(A, linkFor(b2, 3), keyOf(I))); } // chep tra loi cua lien ket khac
s = saver();
const bad = await collectAnswers(b2, svc, chain, s.save);
const why = bad.batch.rows.map((r) => r.why ?? "");
check("D1 khong co chu ky dung cua vi", /Chữ ký của ví không đúng/.test(why[0]!), why[0]);
check("D2 trao ma sinh vien", /không khớp liên kết/.test(why[1]!), why[1]);
check("D3 khoa khac ky thay cho vi => tu choi", /khoá hiện hành/.test(why[2]!), why[2]);
check("D4 truong la", /không khớp liên kết/.test(why[3]!), why[3]);
check("D5 chep tra loi cua lien ket khac", /Không mở được/.test(why[4]!), why[4]);
check("D6 khong dong nao duoc ghep", bad.paired === 0 && bad.bad === 5 && bad.batch.rows.every((r) => r.state === "bad" && !r.address));
{
  const b3 = await createPairBatch(I, ["K1", "K2"], 7, open);
  const rotated = mkWallet(A.address);                    // A da doi khoa: khoa cu suy ra dung dia chi nhung khong con hieu luc
  await answer(b3, 0, A); auth.set(A.address, keyOf(rotated));
  await answer(b3, 1, rotated);
  const r = await collectAnswers(b3, svc, chain, saver().save);
  check("D7 vi da doi khoa: khoa cu bi tu choi, khoa moi dat, dia chi giu nguyen", r.batch.rows[0]!.state === "bad" && r.batch.rows[1]!.state === "paired" && r.batch.rows[1]!.address === A.address);
  auth.set(A.address, keyOf(A));
  const nodid = mkWallet(), b4 = await createPairBatch(I, ["N1"], 7, open);
  await answer(b4, 0, nodid);
  check("D8 vi chua co DID => hong, kem ly do", /chưa có DID/.test((await collectAnswers(b4, svc, chain, saver().save)).batch.rows[0]!.why ?? ""));
}

console.log("\n=== E. Bang ghep, xung dot, kho ===");
const row = (student: string, w: UnlockedWallet, code = student + w.address) => ({ student, code, state: "paired" as const, address: w.address, did: w.did, at: 1 });
const mk = (id: string, rows: PairBatch["rows"]): PairBatch => ({ ...b1, id, rows });
const T1 = pairTable([mk("a", [row("S1", A), row("S2", B)]), mk("b", [row("s1", C)])]);
check("E1 mot ma hai vi (khac hoa thuong) => khong tu chon, danh dau ca hai", !T1.pairs.has("s1") && T1.pairs.get("s2")?.address === B.address && T1.conflicts.size === 2);
const T2 = pairTable([mk("a", [row("S1", A), row("S2", A), row("S3", B)])]);
check("E2 mot vi hai ma => danh dau", T2.pairs.size === 1 && T2.pairs.has("s3") && T2.conflicts.size === 2);
check("E3 bo mot ben => het mau thuan", pairTable([dropRow(mk("a", [row("S1", A), row("S2", A)]), "S1" + A.address)]).pairs.get("s2")?.address === A.address);
check("E4 ghep lai cung vi o hai dot => khong phai mau thuan", pairTable([mk("a", [row("S1", A, "x")]), mk("b", [row("S1", A, "y")])]).pairs.size === 1);
check("E5 bang tai ve chi gom cap khong mau thuan", parseCsv(pairsCsv(T1)).records.length === 2);
const mem = memoryVaultStore(), st = openPairStore(I, mem);
await st.save(b1);
const raw = JSON.stringify(await mem.list(I.address.toLowerCase()));
check("E6 kho tren thiet bi ma hoa, khong lo ma sinh vien", !raw.includes("22020001") && !raw.includes(b1.seed) && (await st.list())[0]?.rows.length === 3);
check("E7 vi khac khong mo duoc", (await openPairStore({ ...C, address: I.address }, mem).list()).length === 0);
{
  const N = mkWallet(I.address), after = openPairStore({ ...N, retiredKeys: [{ privateKey: I.keyPair.privateKey }] }, mem);
  check("E8 doi khoa: mo bang khoa cu, niem phong lai bang khoa moi", (await after.list()).length === 1 && (await openPairStore(N, mem).list()).length === 1);
}

console.log("\n=== F. Dien vi khi nhap danh sach ===");
const pairs = new Map([["22020001", { address: A.address, did: A.did }], ["22020002", { address: B.address, did: B.did }]]);
const H = "Họ và tên,Mã sinh viên,GPA,Tổng tín chỉ";
const f1 = parseRecipientsCsv(`${H}\nAn,22020001,3.4,130\nBình,22020002,3.1,130\nCường,22020009,3.0,130`, { vcType: 8, pairs });
check("F1 tep khong co cot vi: dien dung vi va DID theo ma sinh vien", f1.general.length === 0 && f1.rows[0]!.form.holderAddress === A.address && f1.rows[0]!.form.holderDid === A.did && f1.rows[1]!.problems.length === 0, JSON.stringify(f1.general.concat(f1.rows[1]?.problems ?? [])));
check("F2 ma chua ghep => loi dong noi ro", f1.rows[2]!.problems.some((p) => /22020009 chưa ghép với ví nào/.test(p)));
check("F3 khong co bang ghep => van doi cot vi nhu truoc", /Địa chỉ ví người nhận/.test(parseRecipientsCsv(`${H}\nAn,22020001,3.4,130`, { vcType: 8 }).general[0] ?? ""));
const f4 = parseRecipientsCsv(`${H},Ví,DID\nAn,22020001,3.4,130,${B.address},${B.did}`, { vcType: 8, pairs });
check("F4 tep ghi vi KHAC vi da ghep => bao loi, khong tu chon", f4.rows[0]!.problems.some((p) => /khác với ví mà mã sinh viên 22020001/.test(p)) && f4.rows[0]!.form.holderAddress === B.address);
const f5 = parseRecipientsCsv("Mã sinh viên,Họ và tên,Tên chứng chỉ,Kết quả\n22020002,Bình,Python,Đạt", { vcType: 16, pairs });
check("F5 chung chi khong co truong ma sinh vien van tra duoc vi", f5.general.length === 0 && f5.rows[0]!.form.holderAddress === B.address && f5.rows[0]!.problems.length === 0);

console.log("\n=== G. Quy mo 1024 ===");
{
  boxes.clear(); calls = 0; log = [];
  const N = 1024, big = await createPairBatch(I, Array.from({ length: N }, (_, i) => `B${i}`), 30, open);
  const t0 = performance.now();
  const ws = Array.from({ length: 300 }, () => mkWallet()); ws.forEach((w) => auth.set(w.address, keyOf(w)));
  const tl = performance.now(), csv = linksCsv(big, "https://x"); // dung MOT lan cho ca dot
  const codes = [...csv.matchAll(/#p=([^,]+)/g)].map((m) => decodePairLink(m[1]!));
  check("G0 tep 1024 lien ket dung trong duoi 5 giay", codes.length === N && performance.now() - tl < 5000, `${Math.round(performance.now() - tl)} ms`);
  for (let i = 0; i < 300; i++) boxes.set(boxIdOf(codes[i]!.link.code), await buildPairAnswer(ws[i]!, codes[i]!, keyOf(I)));
  const r = await collectAnswers(big, svc, chain, saver().save);
  check("G1 300 tra loi: doc 3 trang, 3 luot hoi chuoi, ghep du 300", r.paired === 300 && log.filter((x) => x === "read").length === 3 && calls === 3, `${r.paired} ${log.length} ${calls}`);
  console.log(`     (${Math.round(performance.now() - t0)} ms, lien ket ${encodePairLink(codes[5]!).length} ky tu)`);
  check("G2 ma hop dan tu ma lien ket theo dung dac ta", boxIdOf("abc") === Buffer.from(sha3_256(new TextEncoder().encode("vnu-trust/pair-box/v1|abc")).slice(0, 16)).toString("base64url"));
}
console.log(`\nghép mã sinh viên: ${pass}/${pass + fail} đạt`);
process.exit(fail ? 1 : 0);
