// Kiem GD4 (hop thu mu) theo docs/DESIGN_HOLDER_CUSTODY.md Phu luc D, muc D1 + D6.
//
//   ../tests/node_modules/.bin/tsx tests/inbox-check.ts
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
const plain = { id: "urn:uuid:11111111-1111-4111-8111-111111111111", credentialSubject: { id: `did:vnu:${holder.address}`, degree: "Bachelor" } };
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
// May chu gia: scan tra items theo `after`; mo/ack theo lo. Ghi lai moi lan goi.
// DAC TA DOI 03/12/2026 (A1, .run/agent/89-spec.md S1): GET /inbox/{tag} bo; mo bang POST /inbox/open-batch {items:[{tag, ackSecret}]}
// (ackSecret SAI => forbidden, tag la => not_found, tung phan tu doc lap), ack bang POST /inbox/ack-batch {items:[{tag, ackSecret, keep}]}.
// Mock VAN nhan tuyen cu (GET /inbox/{tag}, POST /inbox/{tag}/ack) de MA CU chay den het va do duoc SO LOI GOI (do, khong sap).
// `fail[tag]` = ma loi cua muc do: o open-batch thanh status "forbidden" (muc loi, khong phai ca lo hong); o tuyen cu la loi HTTP.
// `ackFail[tag]` = 404 -> muc not_found; ma khac -> ca lo ack-batch nem loi HTTP (khong co status "loi" rieng trong dac ta).
function mkServer(items: Srv[], fail: Record<string, number> = {}, ackFail: Record<string, number> = {}, gone: string[] = []) {
  // gone: tag con trong scan nhung da bi don khoi kho (open/ack tra not_found)
  const find = (tag: string) => (gone.includes(tag) ? undefined : items.find((i) => i.tag === tag));
  const log: { m: string; path: string; body?: any }[] = [];
  const events: { k: "open" | "ack"; tag: string }[] = [];
  const fetchJson = async (m: "GET" | "POST", path: string, body?: unknown): Promise<any> => {
    log.push({ m, path, body });
    if (m === "GET" && path.startsWith("/inbox/scan")) {
      const after = Number(new URL("http://x" + path).searchParams.get("after"));
      const its = items.filter((i) => i.seq > after).map((i) => ({ seq: i.seq, epk: i.epk, tag: i.tag }));
      return { items: its, next: its.length ? its[its.length - 1]!.seq : null };
    }
    if (m === "POST" && path === "/inbox/open-batch") {
      const req = (body as { items: { tag: string; ackSecret: string }[] }).items;
      if (!Array.isArray(req) || req.length < 1 || req.length > 50) throw stat(400);
      return { items: req.map((r) => {
        const it = find(r.tag);
        if (!it) return { tag: r.tag, status: "not_found" };
        if (fail[r.tag] || it.ackSecret !== r.ackSecret) return { tag: r.tag, status: "forbidden" };
        events.push({ k: "open", tag: r.tag });
        return { tag: r.tag, status: "ok", envelope: it.envelope, meta: it.meta };
      }) };
    }
    if (m === "POST" && path === "/inbox/ack-batch") {
      const req = (body as { items: { tag: string; ackSecret: string; keep: boolean }[] }).items;
      if (!Array.isArray(req) || req.length < 1 || req.length > 50) throw stat(400);
      for (const r of req) if (ackFail[r.tag] && ackFail[r.tag] !== 404) throw stat(ackFail[r.tag]!);
      return { items: req.map((r) => {
        const it = find(r.tag);
        if (!it || ackFail[r.tag] === 404) return { tag: r.tag, status: "not_found" };
        if (it.ackSecret !== r.ackSecret) return { tag: r.tag, status: "forbidden" };
        events.push({ k: "ack", tag: r.tag });
        return { tag: r.tag, status: "ok" };
      }) };
    }
    const mm = path.match(/^\/inbox\/(0x[0-9a-f]{32})(\/ack)?$/);
    if (!mm) throw stat(404);
    const tag = mm[1]!;
    const it = find(tag);
    if (!it) throw stat(404);
    if (m === "GET") { if (fail[tag]) throw stat(fail[tag]!); events.push({ k: "open", tag }); return { envelope: it.envelope, meta: it.meta }; }
    if (ackFail[tag]) throw stat(ackFail[tag]!);
    events.push({ k: "ack", tag });
    return { ok: true };
  };
  // gets()/acks() chuan hoa ve "moi muc": muc mo (open-batch hoac GET cu) va muc ack (ack-batch hoac ack don cu)
  const gets = () => log.flatMap((l) => l.m === "POST" && l.path === "/inbox/open-batch" ? (l.body.items as any[]).map((i) => ({ path: `/inbox/${i.tag}`, body: i }))
    : l.m === "GET" && !l.path.startsWith("/inbox/scan") ? [{ path: l.path, body: undefined }] : []);
  const acks = () => log.flatMap((l) => l.m === "POST" && l.path === "/inbox/ack-batch" ? (l.body.items as any[]).map((i) => ({ path: `/inbox/${i.tag}/ack`, body: { ackSecret: i.ackSecret, keep: i.keep } }))
    : l.m === "POST" && /\/ack$/.test(l.path) ? [{ path: l.path, body: l.body }] : []);
  const calls = () => log.filter((l) => !l.path.startsWith("/inbox/scan")).length; // so LOI GOI mang (khong tinh quet)
  return { fetchJson, log, events, gets, acks, calls };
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
  check("(a) mo dung 1 muc, la tag cua muc khop (khong goi mang cho muc khong khop)",
    srv.gets().length === 1 && srv.gets()[0]!.path === `/inbox/${A.tag}`, srv.gets().map((g) => g.path).join(","));
  check("(a) dung 1 vault.put, ban nam trong ket", puts === 1 && (await vault.list("holder")).length === 1 && !!(await vault.get("holder", A.meta.vcId)));
  check("(a) dung 1 POST ack, ackSecret dung va keep == true (gia tri truyen vao)",
    srv.acks().length === 1 && srv.acks()[0]!.path === `/inbox/${A.tag}/ack` && srv.acks()[0]!.body.keep === true && srv.acks()[0]!.body.ackSecret === A.ackSecret, JSON.stringify(srv.acks()[0]?.body));
  const ai = srv.events.findIndex((e) => e.k === "ack"), gi = srv.events.findIndex((e) => e.k === "open" && e.tag === A.tag);
  check("(a) thu tu: mo ban khop truoc ack", gi >= 0 && gi < ai);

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

console.log("\n=== (c) luu ket loi o muc Y => con tro dung truoc muc loi ===");
// Doi 03/12/2026 (A1): truoc day (c) lam GET muc Y tra 500; mo theo lo khong con loi theo tung muc o tang HTTP, nen gay loi
// o buoc luu ket (cung la mot dang "muc loi"), khong phu thuoc giao thuc. Y.tag khong lien quan toi tuyen mang.
const hw3 = wallet(); const HW3 = mkW(hw3);
let c3: { X: Srv; Y: Srv; Z: Srv; vault: any };
{
  const X = await mkItem(1, hw3), Y = await mkItem(2, hw3), Z = await mkItem(3, hw3);
  const srv = mkServer([X, Y, Z]);
  const vault = VT.openVault(HW3, VT.memoryVaultStore());
  const origPut = vault.put.bind(vault);
  vault.put = (async (...a: any[]) => { if (a[1] === Y.meta.vcId) throw new Error("loi luu ket gia lap"); return (origPut as any)(...a); }) as any;
  const r = await IB.syncInbox(HW3, vault, { keep: true, fetchJson: srv.fetchJson as any });
  check("(c) co 1 loi, con tro = '1' (dung truoc muc Y)", r.failed.length === 1 && cur(HW3) === "1", `failed=${r.failed.length} cursor=${cur(HW3)}`);
  vault.put = origPut as any;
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
  check("(e) loi 500 => tinh la failed (khong nuot; ack theo lo thi ca lo loi nen >= 1), keep=false duoc gui", r3.failed.length >= 1 && r3.gone === 0 && srv3.acks().every((a) => a.body.keep === false), JSON.stringify(r3));
}


// ---------- S1 (03/12/2026): do SO LOI GOI MANG. Ma cu: ~2N (1 GET + 1 ack moi muc); moi: <= 2*ceil(N/50) + so trang scan + 2 ----------
console.log("\n=== (g) 120 muc khop vi => so loi goi mang theo lo ===");
const N = 120;
const hw5 = wallet(); const HW5 = mkW(hw5);
const items5: Srv[] = [];
for (let i = 0; i < N; i++) items5.push(await mkItem(100 + i, hw5));
let vault5: any;
{
  const srv = mkServer(items5);
  vault5 = VT.openVault(HW5, VT.memoryVaultStore());
  const r = await IB.syncInbox(HW5, vault5, { keep: false, fetchJson: srv.fetchJson as any });
  const scanPages = srv.log.filter((l) => l.path.startsWith("/inbox/scan")).length;
  const budget = 2 * Math.ceil(N / 50) + scanPages + 2;
  check(`(g) nhan du ${N}, khong loi, du ${N} muc duoc ack`, r.received === N && r.failed.length === 0 && srv.acks().length === N && (await vault5.list("holder")).length === N, `received=${r.received} failed=${r.failed.length} acks=${srv.acks().length}`);
  check(`(g) tong loi goi mang <= 2*ceil(N/50) + so trang scan + 2 = ${budget} (cu ~${2 * N + scanPages})`, srv.log.length <= budget, `thuc te=${srv.log.length} (scan=${scanPages})`);
  const batchSizes = srv.log.filter((l) => l.m === "POST").map((l) => (l.body?.items?.length ?? 1) as number);
  check("(g) moi loi goi POST mang <= 50 muc (tran cua tuyen lo)", batchSizes.length > 0 && batchSizes.every((n) => n >= 1 && n <= 50), batchSizes.join(","));
  check("(g) khong con goi tuyen cu GET /inbox/{tag} hay POST /inbox/{tag}/ack", srv.log.every((l) => l.path.startsWith("/inbox/scan") || l.path === "/inbox/open-batch" || l.path === "/inbox/ack-batch"), [...new Set(srv.log.map((l) => l.path.replace(/0x[0-9a-f]{32}/, "{tag}")))].slice(0, 4).join(" "));
  check("(g) ack keep=false cho moi muc, ackSecret dung", srv.acks().every((a) => a.body.keep === false) && items5.every((it) => srv.acks().some((a) => a.path === `/inbox/${it.tag}/ack` && a.body.ackSecret === it.ackSecret)));
}

console.log("\n=== (h) forbidden / not_found trong lo khong lam hong cac muc khac ===");
{
  const hw6 = wallet(); const HW6 = mkW(hw6);
  const P = await mkItem(1, hw6), Q = await mkItem(2, hw6), R2 = await mkItem(3, hw6), S2 = await mkItem(4, hw6);
  const srv = mkServer([P, Q, R2, S2], { [Q.tag]: 403 }, {}, [S2.tag]);
  const vault = VT.openVault(HW6, VT.memoryVaultStore());
  const r = await attempt(() => IB.syncInbox(HW6, vault, { keep: true, fetchJson: srv.fetchJson as any }));
  check("(h) sync khong nem loi, P va R duoc luu vao ket", !r.err && (await vault.get("holder", P.meta.vcId)) !== null && (await vault.get("holder", R2.meta.vcId)) !== null, r.err ?? "");
  check("(h) Q (forbidden) va S (not_found) KHONG vao ket", !(await vault.get("holder", Q.meta.vcId)) && !(await vault.get("holder", S2.meta.vcId)));
  check("(h) chi ack P va R (khong ack muc khong mo duoc)", srv.acks().map((a) => a.path).sort().join() === [`/inbox/${P.tag}/ack`, `/inbox/${R2.tag}/ack`].sort().join(), srv.acks().map((a) => a.path.slice(7, 17)).join());
  check("(h) not_found khong bi tinh la loi (nhu 404 cu); toi da 1 loi (forbidden)", (r.v?.failed.length ?? 99) <= 1 && r.v?.received === 2, JSON.stringify(r.v));
  check("(h) mo ca bon muc bang MOT loi goi open-batch", srv.log.filter((l) => l.path === "/inbox/open-batch").length === 1);
}

console.log("\n=== (h2) may chu tra status ok nhung phong bi khong phai cua vi nay: phai bi tu choi o phia trinh duyet ===");
{
  // Mock tra "ok" cho tag cua X nhung kem phong bi niem phong cho VI KHAC (meta cua X). Phep so ackSecretOf(envelope)===ackSecret
  // (inbox.ts, sau khi mo) la hang rao duy nhat chan viec cat phong bi sai vao ket; thieu no thi ket nhan envelope la hoac loi o buoc khac.
  const hwA = wallet(), hwB = wallet(); const HWA = mkW(hwA);
  const X = await mkItem(1, hwA), Y = await mkItem(2, hwB);
  const forged = { ...X, envelope: Y.envelope };
  const srv = mkServer([forged]);
  const vault = VT.openVault(HWA, VT.memoryVaultStore());
  const r = await attempt(() => IB.syncInbox(HWA, vault, { keep: true, fetchJson: srv.fetchJson as any }));
  check("(h2) loi 'Phong bi khong mo duoc bang vi nay' (dung ly do), received=0", !r.err && r.v?.received === 0 && (r.v?.failed ?? []).some((f: any) => /Phong bì không mở được bằng ví này/.test(f.reason)), JSON.stringify(r.v ?? r.err));
  check("(h2) ket KHONG nhan phong bi sai va KHONG ack", (await vault.get("holder", X.meta.vcId)) === null && srv.acks().length === 0);
}

console.log("\n=== (i) reackAll theo lo ===");
{
  const srv = mkServer(items5);
  const r = await IB.reackAll(HW5, vault5, true, srv.fetchJson as any);
  const budget = Math.ceil(N / 50);
  check(`(i) reackAll ${N} muc: acked=${N}, gone=0, failed=0`, r.acked === N && r.gone === 0 && r.failed.length === 0, JSON.stringify(r));
  check(`(i) so loi goi mang <= ceil(N/50) = ${budget} (cu ${N})`, srv.log.length <= budget, `thuc te=${srv.log.length}`);
  check("(i) moi muc duoc ack voi keep=true va ackSecret dung", srv.acks().length === N && srv.acks().every((a) => a.body.keep === true) && items5.every((it) => srv.acks().some((a) => a.path === `/inbox/${it.tag}/ack` && a.body.ackSecret === it.ackSecret)));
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

console.log("\n=== (p) che do into='pending' (05/12/2026): cat vao ngan cho nhan, nguoi hoc tu nhan ===");
// Dac ta: muc khop -> ngan "pending" (KHONG vao "holder"), KHONG kiem noi dung (Merkle sai / khong giai ma duoc van cat
// de nguoi hoc thay va xoa), roi ack. Phong bi bi trao (ackSecret khong khop) -> khong cat, khong ack (nhu che do holder).
// Da co trong holder/pending hoac nguoi hoc da tu choi -> khong cat lai nhung van ack (de may chu don).
{
  const hp = wallet(); const HP = mkW(hp);
  const G = await mkItem(1, hp), M = await mkItem(2, hp, { badMerkle: true }), U = await mkItem(3, hp);
  const corrupt = { ...U, envelope: { ...U.envelope, ct: U.envelope.ct.slice(0, -4) + (U.envelope.ct.endsWith("AAAA") ? "BBBB" : "AAAA") } };
  const srv = mkServer([G, M, corrupt]);
  const vault = VT.openVault(HP, VT.memoryVaultStore());
  const r = await attempt(() => IB.syncInbox(HP, vault, { keep: false, fetchJson: srv.fetchJson as any, into: "pending" }));
  const pend = await vault.list("pending");
  check("(p1) 3 muc vao ngan cho (ke ca Merkle sai, khong giai ma duoc), khong muc nao vao ket, khong loi",
    !r.err && r.v?.received === 3 && r.v?.failed.length === 0 && pend.length === 3 && (await vault.list("holder")).length === 0, JSON.stringify(r.v ?? r.err));
  check("(p1) ack du 3 muc, keep=false, con tro len 3", srv.acks().length === 3 && srv.acks().every((a) => a.body.keep === false) && cur(HP) === "3", `acks=${srv.acks().length} cur=${cur(HP)}`);
  const eM = await attempt(() => vault.acceptPending(M.meta.vcId));
  const eU = await attempt(() => vault.acceptPending(corrupt.meta.vcId));
  const eG = await attempt(() => vault.acceptPending(G.meta.vcId));
  check("(p2) nhan: hop le vao ket; Merkle sai va khong giai ma duoc bi tu choi, van o ngan cho",
    !eG.err && !!eM.err && !!eU.err && !!(await vault.get("holder", G.meta.vcId)) && (await vault.list("pending")).length === 2, `${eM.err} | ${eU.err}`);

  // dong bo lai tu dau: khong nhan doi, van ack
  ls.delete(`vnu-inbox:${hp.address.toLowerCase()}`);
  const srv2 = mkServer([G, M, corrupt]);
  const r2 = await IB.syncInbox(HP, vault, { keep: false, fetchJson: srv2.fetchJson as any, into: "pending" });
  check("(p3) dong bo lai: muc da co (ket hoac ngan cho) khong cat lai, received=0, van ack 3",
    r2.received === 0 && (await vault.list("pending")).length === 2 && srv2.acks().length === 3, JSON.stringify(r2));

  // tu choi: xoa khoi ngan cho + ghi nho; dong bo lai khong hien lai
  await vault.remove("pending", M.meta.vcId); IB.addDeclined(HP.address, M.meta.vcId);
  ls.delete(`vnu-inbox:${hp.address.toLowerCase()}`);
  const srv3 = mkServer([G, M, corrupt]);
  const r3 = await IB.syncInbox(HP, vault, { keep: false, fetchJson: srv3.fetchJson as any, into: "pending" });
  check("(p4) muc da tu choi khong quay lai ngan cho, van duoc ack",
    r3.received === 0 && !(await vault.get("pending", M.meta.vcId)) && srv3.acks().some((a) => a.path === `/inbox/${M.tag}/ack`));
  check("(p4) danh sach tu choi theo vi (vi khac khong bi anh huong)", IB.getDeclined(HP.address).has(M.meta.vcId) && !IB.getDeclined(HW.address).has(M.meta.vcId));

  // reackAll gom ca ngan cho
  const srv4 = mkServer([G, M, corrupt]);
  const rr = await IB.reackAll(HP, vault, true, srv4.fetchJson as any);
  check("(p5) reackAll ack ca ket (1) va ngan cho (1 con lai), keep=true", rr.acked === 2 && srv4.acks().every((a) => a.body.keep === true), JSON.stringify(rr));
}
{
  // phong bi bi trao trong che do pending: khong cat, khong ack
  const hA = wallet(), hB = wallet(); const HA = mkW(hA);
  const X = await mkItem(1, hA), Y = await mkItem(2, hB);
  const srv = mkServer([{ ...X, envelope: Y.envelope }]);
  const vault = VT.openVault(HA, VT.memoryVaultStore());
  const r = await IB.syncInbox(HA, vault, { keep: true, fetchJson: srv.fetchJson as any, into: "pending" });
  check("(p6) phong bi bi trao: khong vao ngan cho, khong ack, bao loi dung ly do",
    r.received === 0 && (await vault.list("pending")).length === 0 && srv.acks().length === 0 && r.failed.some((f) => /không mở được bằng ví này/.test(f.reason)), JSON.stringify(r));
}
{
  // da co trong ket (vd. nhap tu sao luu) thi khong dua vao ngan cho
  const hk = wallet(); const HK = mkW(hk);
  const K = await mkItem(1, hk);
  const vault = VT.openVault(HK, VT.memoryVaultStore());
  await vault.put("holder", K.meta.vcId, K.envelope, { ...K.meta, holderDid: HK.did, holderAddress: HK.address, merkleProof: K.meta.merkleProof });
  const srv = mkServer([K]);
  const r = await IB.syncInbox(HK, vault, { keep: false, fetchJson: srv.fetchJson as any, into: "pending" });
  check("(p7) da co trong ket => khong vao ngan cho, van ack", r.received === 0 && (await vault.list("pending")).length === 0 && srv.acks().length === 1, JSON.stringify(r));
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS  — ${failed.length ? failed.length + " FAIL" : "hop thu mu dung dac ta D1"}`);
process.exit(failed.length ? 1 : 0);
