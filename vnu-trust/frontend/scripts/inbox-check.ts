// Kiem GD4 (hop thu mu) theo docs/DESIGN_HOLDER_CUSTODY.md Phu luc D, muc D1 + D6.
//
//   ../backend/node_modules/.bin/tsx scripts/inbox-check.ts
//
// API DE XUAT (dac ta D1 chua chot chu ky; test nay la bang chung do, doi thi sua tai day):
//   sealForInbox(plain, vcIdHash, to)  -> { envelope, inboxTag, ackHash, ackSecret }
//        to = [{ address, role, ed25519PubHex }, ...] (nhu encryptCredential); la phia ISSUER niem phong.
//        inboxTag  = kid cua muc holder = "0x" + hex(HKDF-SHA256(shared, salt=epk, info="vnu-trust/inbox-tag/v1", 16))
//        ackSecret = "0x" + hex(HKDF-SHA256(shared, salt=epk, info="vnu-trust/inbox-ack/v1", 32))
//        ackHash   = "0x" + hex(SHA3-256(32 byte tho cua ackSecret))   [gia dinh: bam byte tho, cung quy uoc vcIdHash]
//   inboxTagOf(env, wallet)   -> tag cua muc holder ma vi nay mo duoc, hoac null
//   ackSecretOf(env, wallet)  -> ackSecret (hex) hoac null
//   encryptCredential: giu cho moi truong hop cu (khong dung cho GD4).
// Mong doi hien tai: DO -- chua co sealForInbox / inboxTagOf / ackSecretOf, kid holder van la dia chi vi.
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import * as VC from "../src/lib/vcCrypto";
import { canonicalize } from "../src/lib/wallet";

const V = VC as unknown as Record<string, any>;
const rows: { name: string; ok: boolean }[] = [];
const check = (name: string, ok: boolean, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  → " + detail : ""}`);
};
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const wallet = () => {
  const privateKey = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(privateKey);
  return { privateKey, publicKeyHex: hex(pub), address: hex(sha3_256(new Uint8Array([...pub, 0]))) };
};
const rawHash = (v: string) => "0x" + Buffer.from(sha3_256(new TextEncoder().encode(v))).toString("hex");
const rawHashHex = (h: string) => "0x" + Buffer.from(sha3_256(Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex")))).toString("hex");
const attempt = async <T,>(f: () => Promise<T> | T): Promise<{ v?: T; err?: string }> => {
  try { return { v: await f() }; } catch (e) { return { err: String((e as Error)?.message ?? e).slice(0, 120) }; }
};
const has = (n: string) => typeof V[n] === "function";

const holder = wallet(), issuer = wallet(), stranger = wallet();
const plain = { id: "urn:uuid:11111111-1111-4111-8111-111111111111", credentialSubject: { id: `did:vnu:holder:${holder.address}`, degree: "Bachelor" } };
const vcIdHash = rawHash(plain.id);
const to = [
  { address: holder.address, role: "holder" as const, ed25519PubHex: holder.publicKeyHex },
  { address: issuer.address, role: "issuer" as const, ed25519PubHex: issuer.publicKeyHex },
];

console.log("\n=== Hop thu mu (GD4, D1): API ton tai ===");
for (const n of ["sealForInbox", "inboxTagOf", "ackSecretOf"]) check(`vcCrypto xuat ham ${n}`, has(n), has(n) ? "" : "chua co export");

console.log("\n=== Niem phong: kid holder la tag, khong phai dia chi vi ===");
const sealed = has("sealForInbox") ? await attempt(() => V.sealForInbox(plain, vcIdHash, to)) : { err: "khong co sealForInbox" };
const S = sealed.v as { envelope: VC.VcEnvelope; inboxTag: string; ackHash: string; ackSecret: string } | undefined;
check("sealForInbox tra { envelope, inboxTag, ackHash, ackSecret }",
  !!S && !!S.envelope && !!S.inboxTag && !!S.ackHash && !!S.ackSecret, sealed.err ?? "");
// Phong bi doi chung: kieu cu (kid = dia chi) de ca hai nhanh cung chay den phep kiem noi dung.
const env: VC.VcEnvelope = S?.envelope ?? (await VC.encryptCredential(plain, vcIdHash, to));
const hRec = env.recipients.filter((r) => r.role === "holder");
const iRec = env.recipients.filter((r) => r.role === "issuer");
check("Dung 1 muc holder va 1 muc issuer", hRec.length === 1 && iRec.length === 1);
check("kid holder dang ^0x[0-9a-f]{32}$ (128 bit, khong phai dia chi 256 bit)", /^0x[0-9a-f]{32}$/.test(hRec[0]?.kid ?? ""), `kid=${hRec[0]?.kid}`);
check("kid holder KHAC dia chi vi holder", (hRec[0]?.kid ?? "").toLowerCase() !== holder.address.toLowerCase());
check("kid holder == inboxTag tra ve", !!S && hRec[0]?.kid === S.inboxTag);
check("kid issuer == dia chi issuer", iRec[0]?.kid?.toLowerCase() === issuer.address.toLowerCase(), `kid=${iRec[0]?.kid}`);
const json = JSON.stringify(env);
const bare = holder.address.replace(/^0x/, "");
check("Chuoi JSON phong bi KHONG chua dia chi holder (co/khong 0x, hoa/thuong)",
  !json.includes(bare.toLowerCase()) && !json.includes(bare.toUpperCase()) && !json.toLowerCase().includes(bare.toLowerCase()),
  json.toLowerCase().includes(bare.toLowerCase()) ? "dia chi holder con nam trong phong bi" : "");
check("ackHash == SHA3-256(byte tho cua ackSecret); ackSecret 32 byte",
  !!S && /^0x[0-9a-f]{64}$/.test(S.ackSecret ?? "") && S.ackHash === rawHashHex(S.ackSecret), S ? "" : "khong co ackSecret");

console.log("\n=== Phia holder tinh lai tag / ackSecret ===");
const tagH = has("inboxTagOf") ? await attempt(() => V.inboxTagOf(env, holder)) : { err: "khong co inboxTagOf" };
check("inboxTagOf(env, holder) == kid holder", !!S && tagH.v === S.inboxTag, tagH.err ?? `v=${tagH.v}`);
const tagX = has("inboxTagOf") ? await attempt(() => V.inboxTagOf(env, stranger)) : { err: "khong co inboxTagOf" };
check("inboxTagOf(env, vi khac) == null", has("inboxTagOf") && tagX.v === null, tagX.err ?? `v=${tagX.v}`);
const ackH = has("ackSecretOf") ? await attempt(() => V.ackSecretOf(env, holder)) : { err: "khong co ackSecretOf" };
check("ackSecretOf(env, holder) = 32 byte hex va TRUNG ackSecret issuer tinh luc niem phong",
  !!S && typeof ackH.v === "string" && /^0x[0-9a-f]{64}$/.test(ackH.v) && ackH.v === S.ackSecret, ackH.err ?? `v=${ackH.v}`);
const ackX = has("ackSecretOf") ? await attempt(() => V.ackSecretOf(env, stranger)) : { err: "khong co ackSecretOf" };
check("ackSecretOf(env, vi khac) == null", has("ackSecretOf") && ackX.v === null, ackX.err ?? `v=${ackX.v}`);
const ackI = has("ackSecretOf") ? await attempt(() => V.ackSecretOf(env, issuer)) : { err: "khong co ackSecretOf" };
check("ackSecretOf(env, issuer) == null (issuer khong co ephPriv -> khong tu tinh lai duoc)", has("ackSecretOf") && ackI.v === null, ackI.err ?? `v=${ackI.v}`);

console.log("\n=== Giai ma ===");
const dh = await attempt(() => VC.decryptCredential(env, holder));
check("holder giai ma phong bi hop thu mu ra ban ro", !!dh.v && canonicalize(dh.v) === canonicalize(plain) && !!S, dh.err ?? (S ? "" : "phong bi van la kieu cu"));
const di = await attempt(() => VC.decryptCredential(env, issuer));
check("issuer van giai ma duoc (tim theo dia chi)", !!di.v && canonicalize(di.v) === canonicalize(plain), di.err ?? "");
const dx = await attempt(() => VC.decryptCredential(env, stranger));
check("vi khac giai ma => loi", !!dx.err && !dx.v, dx.err ?? "khong nem loi");

console.log("\n=== Khong lien ket duoc ===");
const s2 = has("sealForInbox") ? await attempt(() => V.sealForInbox(plain, vcIdHash, to)) : { err: "khong co sealForInbox" };
const S2 = s2.v as typeof S;
check("Hai lan niem phong cung holder cho tag KHAC nhau", !!S && !!S2 && S.inboxTag !== S2.inboxTag, s2.err ?? "");
check("...ackSecret cung khac nhau", !!S && !!S2 && S.ackSecret !== S2.ackSecret);
check("...epk muc holder khac nhau", !!S && !!S2 && S.envelope.recipients.find((r) => r.role === "holder")!.epk !== S2.envelope.recipients.find((r) => r.role === "holder")!.epk);


console.log("\n=== inboxTagFromEpk / ackHash (GD4, D3: holder so tag CUC BO tu epk) ===");
if (S && has("inboxTagFromEpk") && has("ackSecretOf")) {
  const hEpk = hRec[0]!.epk;
  check("inboxTagFromEpk(epk muc holder, vi holder) == kid", V.inboxTagFromEpk(hEpk, holder) === hRec[0]!.kid);
  const other = V.inboxTagFromEpk(hEpk, stranger);
  check("inboxTagFromEpk(epk muc holder, vi khac) la null hoac KHAC kid", other === null || other !== hRec[0]!.kid, `v=${other}`);
  const ackSec = V.ackSecretOf(env, holder) as string;
  check('ackHash == "0x"+sha3_256(32 byte tho cua ackSecretOf)',
    S.ackHash === "0x" + Buffer.from(sha3_256(Uint8Array.from(Buffer.from(ackSec.replace(/^0x/, ""), "hex")))).toString("hex"));
} else check("inboxTagFromEpk / ackSecretOf ton tai", false);

// ---------- lib/inbox.ts voi fetchJson gia + vault bo nho + localStorage gia ----------
const ls = new Map<string, string>();
(globalThis as any).localStorage = { getItem: (k: string) => ls.get(k) ?? null, setItem: (k: string, v: string) => { ls.set(k, v); } };
const IB = await import("../src/lib/inbox");
const VT = await import("../src/lib/vault");
const { vcIdHash: uiVcIdHashFn } = await import("../src/lib/vcid");
const { buildTree, leafOf } = await import("../src/lib/merkle");
const { sha3_256Hex } = await import("../src/lib/wallet");
const mkW = (w: ReturnType<typeof wallet>) => ({ address: w.address, did: `did:vnu:${w.address}`, publicKeyHex: w.publicKeyHex, keyPair: { privateKey: w.privateKey } });
const stat = (status: number) => Object.assign(new Error("http " + status), { status });

interface Srv { seq: number; tag: string; epk: string; envelope: VC.VcEnvelope; meta: any; ackSecret: string }
// Dung mot muc may chu: issuer niem phong cho `to` (holder), kem meta hop le (Merkle mot la).
async function mkItem(seq: number, to: ReturnType<typeof wallet>, o: { badMerkle?: boolean } = {}): Promise<Srv> {
  const vcId = `urn:uuid:${crypto.randomUUID()}`;
  const pl = { id: vcId, credentialSubject: { id: `did:vnu:${to.address}`, degree: "D" + seq } };
  const sl = await VC.sealForInbox(pl, uiVcIdHashFn(vcId), [
    { address: to.address, role: "holder", ed25519PubHex: to.publicKeyHex },
    { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
  ]);
  const contentHash = sha3_256Hex(pl);
  const tr = buildTree([leafOf(contentHash)]);
  const bad = buildTree([leafOf("0x" + "ab".repeat(32))]);
  const meta = {
    vcId, issuerAddress: issuer.address, issuerDid: `did:vnu:${issuer.address}`, vcType: 1, issuedAt: "2026-11-26T00:00:00.000Z", expiresAt: null,
    statusIndex: null, merkleRoot: o.badMerkle ? bad.root : tr.root, merkleProof: o.badMerkle ? bad.proofs[0]! : tr.proofs[0]!,
    contentHash, proofValue: "z" + "a".repeat(20), anchorTxHash: null,
  };
  return { seq, tag: sl.inboxTag, epk: sl.envelope.recipients.find((r) => r.role === "holder")!.epk, envelope: sl.envelope, meta, ackSecret: sl.ackSecret };
}
// May chu gia: scan tra items theo `after`; GET /inbox/{tag}; POST ack. Ghi lai moi lan goi.
function mkServer(items: Srv[], fail: Record<string, number> = {}, ackFail: Record<string, number> = {}) {
  const log: { m: string; path: string; body?: any }[] = [];
  const fetchJson = async (m: "GET" | "POST", path: string, body?: unknown): Promise<any> => {
    log.push({ m, path, body });
    if (m === "GET" && path.startsWith("/inbox/scan")) {
      const after = Number(new URL("http://x" + path).searchParams.get("after"));
      const its = items.filter((i) => i.seq > after).map((i) => ({ seq: i.seq, epk: i.epk, tag: i.tag }));
      return { items: its, next: its.length ? its[its.length - 1]!.seq : null };
    }
    const mm = path.match(/^\/inbox\/(0x[0-9a-f]{32})(\/ack)?$/);
    if (!mm) throw stat(404);
    const tag = mm[1]!;
    const it = items.find((i) => i.tag === tag);
    if (!it) throw stat(404);
    if (m === "GET") { if (fail[tag]) throw stat(fail[tag]!); return { envelope: it.envelope, meta: it.meta }; }
    if (ackFail[tag]) throw stat(ackFail[tag]!);
    return { ok: true };
  };
  return { fetchJson, log, gets: () => log.filter((l) => l.m === "GET" && !l.path.startsWith("/inbox/scan")), acks: () => log.filter((l) => l.m === "POST") };
}
const cur = (w: { address: string }) => ls.get(`vnu-inbox:${w.address.toLowerCase()}`);

console.log("\n=== lib/inbox.ts: syncInbox (a) chi tai muc khop, keep dung ===");
const hw = wallet(), o1 = wallet(), o2 = wallet();
const HW = mkW(hw);
{
  const A = await mkItem(10, hw), B = await mkItem(11, o1), C = await mkItem(12, o2);
  const srv = mkServer([A, B, C]);
  const st = VT.memoryVaultStore(); const vault = VT.openVault(HW, st);
  let puts = 0; const origPut = vault.put.bind(vault); vault.put = (async (...a: any[]) => { puts++; return (origPut as any)(...a); }) as any;
  const r = await IB.syncInbox(HW, vault, { keep: true, fetchJson: srv.fetchJson as any });
  check("(a) ket qua: received=1, failed=0", r.received === 1 && r.failed.length === 0, JSON.stringify(r));
  check("(a) dung 1 lan GET /inbox/{tag}, la tag cua muc khop (khong goi mang cho muc khong khop)",
    srv.gets().length === 1 && srv.gets()[0]!.path === `/inbox/${A.tag}`, srv.gets().map((g) => g.path).join(","));
  check("(a) dung 1 vault.put, ban nam trong ket", puts === 1 && (await vault.list("holder")).length === 1 && !!(await vault.get("holder", A.meta.vcId)));
  check("(a) dung 1 POST ack, ackSecret dung va keep == true (gia tri truyen vao)",
    srv.acks().length === 1 && srv.acks()[0]!.path === `/inbox/${A.tag}/ack` && srv.acks()[0]!.body.keep === true && srv.acks()[0]!.body.ackSecret === A.ackSecret, JSON.stringify(srv.acks()[0]?.body));
  const ai = srv.log.findIndex((l) => l.m === "POST"), gi = srv.log.findIndex((l) => l.m === "GET" && l.path === `/inbox/${A.tag}`);
  check("(a) thu tu: GET ban khop truoc ack", gi >= 0 && gi < ai);

  console.log("\n=== (b) con tro = seq cuoi; lan sau gui after dung; keep=false ===");
  check("(b) con tro vnu-inbox:<dia chi> = '12' (seq cuoi cua trang)", cur(HW) === "12", `v=${cur(HW)}`);
  const D = await mkItem(13, hw);
  const srv2 = mkServer([A, B, C, D]);
  const r2 = await IB.syncInbox(HW, vault, { keep: false, fetchJson: srv2.fetchJson as any });
  const scan = srv2.log.find((l) => l.path.startsWith("/inbox/scan"))!;
  check("(b) lan sync sau gui after=12", /[?&]after=12(&|$)/.test(scan.path), scan.path);
  check("(b) chi tai muc moi D; ack keep == false", r2.received === 1 && srv2.gets().length === 1 && srv2.gets()[0]!.path === `/inbox/${D.tag}` && srv2.acks()[0]?.body.keep === false);
  check("(b) con tro len 13", cur(HW) === "13", `v=${cur(HW)}`);
  const IB_keep = srv2.acks()[0]?.body.keep;
  check("(b) keep khong bi co dinh: hai lan goi cho hai gia tri khac nhau", IB_keep === false && srv.acks()[0]!.body.keep === true);
}

console.log("\n=== (c) GET ban khop loi => con tro dung truoc muc loi ===");
const hw3 = wallet(); const HW3 = mkW(hw3);
let c3: { X: Srv; Y: Srv; Z: Srv; vault: any };
{
  const X = await mkItem(1, hw3), Y = await mkItem(2, hw3), Z = await mkItem(3, hw3);
  const srv = mkServer([X, Y, Z], { [Y.tag]: 500 });
  const vault = VT.openVault(HW3, VT.memoryVaultStore());
  const r = await IB.syncInbox(HW3, vault, { keep: true, fetchJson: srv.fetchJson as any });
  check("(c) co 1 loi, con tro = '1' (dung truoc muc Y)", r.failed.length === 1 && cur(HW3) === "1", `failed=${r.failed.length} cursor=${cur(HW3)}`);
  const srv2 = mkServer([X, Y, Z]);
  const r2 = await IB.syncInbox(HW3, vault, { keep: true, fetchJson: srv2.fetchJson as any });
  check("(c) lan sau thu lai tu Y: scan after=1, het loi, con tro = '3', ket du 3 ban",
    /after=1(&|$)/.test(srv2.log[0]!.path) && r2.failed.length === 0 && cur(HW3) === "3" && (await vault.list("holder")).length === 3, `cursor=${cur(HW3)}`);
  c3 = { X, Y, Z, vault };
}

console.log("\n=== (d) phong bi co Merkle sai => khong put, khong ack ===");
{
  const hw4 = wallet(); const HW4 = mkW(hw4);
  const M = await mkItem(1, hw4, { badMerkle: true });
  const srv = mkServer([M]);
  const vault = VT.openVault(HW4, VT.memoryVaultStore());
  const r = await IB.syncInbox(HW4, vault, { keep: true, fetchJson: srv.fetchJson as any });
  check("(d) khong ack, ket rong, 1 loi nhac toi Merkle", srv.acks().length === 0 && (await vault.list("holder")).length === 0 && r.received === 0 && r.failed.length === 1 && /Merkle/.test(r.failed[0]!.reason), r.failed[0]?.reason ?? "");
  check("(d) con tro khong tien qua muc loi", (cur(HW4) ?? "0") === "0", `v=${cur(HW4)}`);
}

console.log("\n=== (e) reackAll ===");
{
  const { X, Y, Z, vault } = c3;
  const srv = mkServer([X, Y, Z], {}, { [Y.tag]: 404 });
  const r = await IB.reackAll(HW3, vault, true, srv.fetchJson as any);
  check("(e) ack cho moi ban trong ket (3 POST), keep=true, ackSecret dung",
    srv.acks().length === 3 && srv.acks().every((a) => a.body.keep === true) &&
    [X, Y, Z].every((it) => srv.acks().some((a) => a.path === `/inbox/${it.tag}/ack` && a.body.ackSecret === it.ackSecret)));
  check("(e) 404 => gone=1, khong tinh la loi; acked=2, failed=0", r.gone === 1 && r.acked === 2 && r.failed.length === 0, JSON.stringify(r));
  const srv3 = mkServer([X, Y, Z], {}, { [Z.tag]: 500 });
  const r3 = await IB.reackAll(HW3, vault, false, srv3.fetchJson as any);
  check("(e) loi 500 => tinh la failed (khong nuot), keep=false duoc gui", r3.failed.length === 1 && r3.gone === 0 && srv3.acks().every((a) => a.body.keep === false), JSON.stringify(r3));
}

console.log("\n=== (f) getEscrow / setEscrow ===");
{
  const a = "0x" + "e".repeat(64), b = "0x" + "d".repeat(64);
  check("(f) getEscrow mac dinh false", IB.getEscrow(a) === false);
  IB.setEscrow(a, true);
  check("(f) setEscrow(true) => true; vi khac van false; chu hoa/thuong cung khoa", IB.getEscrow(a) === true && IB.getEscrow(a.toUpperCase().replace("0X", "0x")) === true && IB.getEscrow(b) === false);
  IB.setEscrow(a, false);
  check("(f) tat lai => false", IB.getEscrow(a) === false);
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS  — ${failed.length ? failed.length + " FAIL" : "hop thu mu dung dac ta D1"}`);
process.exit(failed.length ? 1 : 0);
