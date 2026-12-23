// PROFILE: offline
// KIEM DAC TA docs/DESIGN_HOLDER_CUSTODY.md Phu luc C, muc C4 + C5 (phan backend):
// kho chia se CO HAN -- blob ma hoa nam trong bang share_blobs, bi XOA khi thu hoi / het han,
// va GET /ipfs/:cid khong con phat lai blob chia se.
//
// Chay tren ca hai backend (moi ben dung tai khoan RIENG, bai hoc #7). Truy van CSDL truc tiep
// bang `docker exec psql` (cung cach tx-binding.mjs) -- TU CHOI CSDL dev `vnu_trust`.
//
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4010/api node api/share-ttl.mjs
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4011/api node api/share-ttl.mjs
import { ed25519 } from "@noble/curves/ed25519";
import { seedRole } from "../lib/seed.mjs";
import { sha3_256 } from "@noble/hashes/sha3";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { fakeShareBlob, fakeEnvelope } from "../lib/envelope.mjs";
import { issueBatch, plainVp, fakeTx } from "../lib/batch-builder.mjs";
import { guardBases } from "../lib/guard.mjs";
import { didDoc } from "../lib/did-doc.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE; // bat buoc dat ro (guardBases)
const DBN = process.env.DB_NAME ?? "vnu_trust_test";
if (DBN === "vnu_trust") { console.error("tu choi chay tren CSDL dev vnu_trust"); process.exit(2); }

const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]"
  : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const sha3 = (v) => hex(sha3_256(new TextEncoder().encode(typeof v === "string" ? v : canon(v))));
const same = (a, b) => canon(a) === canon(b);

const call = async (m, p, b, t) => {
  const r = await fetch(API + p, {
    method: m,
    headers: { ...(b ? { "content-type": "application/json" } : {}), ...(t ? { authorization: "Bearer " + t } : {}) },
    body: b ? JSON.stringify(b) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => null), cc: r.headers.get("cache-control") ?? "" };
};
const noStore = (r) => /no-store/i.test(r.cc);

// SQL tren CSDL test. Loi (vd. bang chua ton tai) -> { error } de phep kiem do ro ly do, khong ne script.
function sql(q) {
  try {
    const out = execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
      "-d", DBN, "-v", "ON_ERROR_STOP=1", "-Atc", q], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
    return { out };
  } catch (e) { return { error: String(e.stderr ?? e.message).trim().split("\n")[0] }; }
}
const blobRows = (token) => {
  const r = sql(`SELECT count(*) FROM share_blobs WHERE token = '${token}'`);
  return r.error ? r : { n: Number(r.out) };
};
const blobRowJson = (token) => {
  const r = sql(`SELECT blob::text FROM share_blobs WHERE token = '${token}'`);
  if (r.error) return r;
  try { return { blob: JSON.parse(r.out) }; } catch { return { error: "khong co hang / khong phai JSON: " + r.out.slice(0, 80) }; }
};

const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  → ${detail}` : ""}`);
};
const errOf = (r) => `HTTP ${r.status} ${JSON.stringify(r.data?.error ?? r.data).slice(0, 160)}`;

async function actor(role, label) {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0x00])));
  const did = `did:vnu:${address}`;
  await call("POST", "/entities/register", { address, publicKeyHex: hex(pub), did, label });
  if (role !== "holder") seedRole(address, role); // DESIGN_ROLE_UNIFY: dang ky luon la holder; vai tro offline gieo vao CSDL test
  const ch = await call("POST", "/auth/challenge", { address });
  const sig = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
  const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature: sig });
  const a = { priv, pub, address, did, token: vf.data.data.token };
  a.sign = (m) => hex(ed25519.sign(new TextEncoder().encode(m), priv));
  return a;
}

console.log(`\n=== Kho chia se co han (C4/C5) tren ${API} ===`);
const issuer = await actor("issuer", "Truong kiem thu chia se");
const holder = await actor("holder", "Sinh vien kiem thu chia se");
const other = await actor("holder", "Sinh vien khac");

for (const a of [issuer, holder]) {
  const doc = didDoc(a.did, a.pub);
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
  await call("POST", "/did/save",
    { did: a.did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
}
const { b, r: issued } = await issueBatch(call, API, issuer, holder, 1);
if (issued.status !== 201) { console.log(`  Khong cap duoc van bang (${errOf(issued)}), dung som.`); process.exit(1); }
const vc = b.docs[0], vcId = b.vcIds[0];

// Than POST /holder/presentations theo C4: `blob` THAY CHO `ipfsCid`. Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D4): bo `vcIds`.
function presBody(extra = {}, drop = []) {
  const vp = plainVp(holder.did, [vc]);
  const body = {
    vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(),
    vpHash: sha3(vp), proofValue: holder.sign(canon(vp)).replace(/^0x/, ""), ...extra,
  };
  for (const k of drop) delete body[k];
  return body;
}
const create = (body, who = holder) => call("POST", "/holder/presentations", body, who.token);

// --- (1) Tao chia se voi blob ---
const blob1 = fakeShareBlob();
const r1 = await create(presBody({ blob: blob1 }));
const token1 = r1.data?.data?.share?.token;
check("(1) Tao chia se voi `blob` => 201 va co token", r1.status === 201 && !!token1, errOf(r1));
if (token1) {
  const row = blobRows(token1);
  check("(1) Hang co trong share_blobs (truy van CSDL)", row.n === 1, row.error ?? `so hang = ${row.n}`);
  const stored = blobRowJson(token1);
  check("(1) Blob luu trong share_blobs dung nhu da gui", !!stored.blob && same(stored.blob, blob1), stored.error ?? "");
  const g = await call("GET", `/verify/share/${token1}`);
  check("(1) GET /verify/share/:token tra DUNG blob", g.status === 200 && same(g.data?.data?.blob, blob1),
    `HTTP ${g.status} blob=${JSON.stringify(g.data?.data?.blob)?.slice(0, 60)}`);
  check("(1) ...va KHONG con tra ipfsCid", g.status === 200 && !("ipfsCid" in (g.data?.data ?? {})),
    `khoa: ${Object.keys(g.data?.data ?? {}).join(",")}`);
  // 99.4: ban ma cua lien ket chia se khong duoc nam trong cache (thu hoi roi thi khong duoc mo lai tu cache).
  check("(1) GET /verify/share/:token 200 co Cache-Control chua no-store", g.status === 200 && noStore(g), `Cache-Control="${g.cc}"`);
} else {
  for (const n of ["Hang co trong share_blobs", "Blob luu dung nhu da gui", "GET tra DUNG blob", "...va KHONG con tra ipfsCid"])
    check(`(1) ${n} [tien de: khong tao duoc chia se]`, false);
}

// --- (2) than con ipfsCid => 400 (truong la) ---
const r2a = await create(presBody({ ipfsCid: "b" + "a".repeat(58) }));
check("(2) Than co CA blob lan ipfsCid => 400, loi nhac den ipfsCid", r2a.status === 400 && /ipfsCid/.test(JSON.stringify(r2a.data)), errOf(r2a));
const r2b = await create(presBody({ ipfsCid: "b" + "a".repeat(58) }, ["blob"]));
check("(2) Than kieu cu (chi ipfsCid, khong blob) => 400, loi nhac den ipfsCid", r2b.status === 400 && /ipfsCid/.test(JSON.stringify(r2b.data)), errOf(r2b));

// --- (2b) 99.4: hai lan chia se CUNG holder, CUNG blob, vpId khac => token khac, moi token 32 ky tu [A-Za-z0-9_-] ---
{
  const sameBlob = fakeShareBlob();
  const ra = await create(presBody({ blob: sameBlob })), rb = await create(presBody({ blob: sameBlob }));
  const ta = ra.data?.data?.share?.token, tb = rb.data?.data?.share?.token;
  check("(2b) Hai lan chia se cung blob cung holder deu 201", ra.status === 201 && rb.status === 201 && !!ta && !!tb, `${errOf(ra)} | ${errOf(rb)}`);
  check("(2b) Hai token KHAC nhau", !!ta && !!tb && ta !== tb, `${ta} vs ${tb}`);
  check("(2b) Moi token dung 32 ky tu [A-Za-z0-9_-]", [ta, tb].every((t) => /^[A-Za-z0-9_-]{32}$/.test(t ?? "")), `${ta} | ${tb}`);
}

// --- (2c) 99.7 ca bien no-store: loi cung co header; tuyen khac KHONG bi lan ---
{
  const ghost = "A".repeat(32);
  const g404 = await call("GET", `/verify/share/${ghost}`);
  check("(2c) GET token la => 404 (khong phai 200)", g404.status === 404, errOf(g404));
  check("(2c) 404 token la co Cache-Control no-store", g404.status === 404 && noStore(g404), `Cache-Control="${g404.cc}"`);
  const rv = await create(presBody());
  const tv = rv.data?.data?.share?.token;
  const p400 = await call("POST", `/verify/share/${tv}`, { vp: plainVp(holder.did, [vc]), truongLa: 1 });
  check("(2c) POST co truong la => 400", p400.status === 400, errOf(p400));
  check("(2c) 400 co Cache-Control no-store", p400.status === 400 && noStore(p400), `Cache-Control="${p400.cc}"`);
  const p401 = await call("POST", `/verify/share/${tv}/record`, { vp: plainVp(holder.did, [vc]) });
  check("(2c) POST /record chua dang nhap => 401", p401.status === 401, errOf(p401));
  check("(2c) 401 co Cache-Control no-store", p401.status === 401 && noStore(p401), `Cache-Control="${p401.cc}"`);
  const hist = await call("GET", "/verify/history", null, other.token);
  check("(2c) GET /verify/history (tuyen khac) => 200 va KHONG co no-store (khong lan)", hist.status === 200 && !noStore(hist), `HTTP ${hist.status} Cache-Control="${hist.cc}"`);
  const hl = await call("GET", "/health");
  check("(2c) GET /health KHONG co no-store (khong lan)", hl.status === 200 && !noStore(hl), `HTTP ${hl.status} Cache-Control="${hl.cc}"`);
}

// --- (3) thu hoi => hang bi xoa + 410 ---
const r3 = await create(presBody());
const token3 = r3.data?.data?.share?.token;
if (!token3) check("(3) Tao chia se de thu hoi [tien de]", false, errOf(r3));
else {
  const pre = blobRows(token3);
  check("(3) Truoc khi thu hoi: hang share_blobs ton tai", pre.n === 1, pre.error ?? `so hang = ${pre.n}`);
  // (7) holder khac khong xoa duoc
  const dx = await call("DELETE", `/holder/shares/${token3}`, null, other.token);
  const keep = blobRows(token3);
  check("(7) Holder khac DELETE chia se cua nguoi khac => 403 va hang van con",
    dx.status === 403 && keep.n === 1, `${errOf(dx)}; so hang = ${keep.n ?? keep.error}`);
  const dn = await call("DELETE", `/holder/shares/${token3}`);
  check("(7) Khong dang nhap => 401", dn.status === 401, errOf(dn));
  const gKeep = await call("GET", `/verify/share/${token3}`);
  check("(7) Sau lan xoa trai phep, chia se van mo duoc (200)", gKeep.status === 200, errOf(gKeep));

  const del = await call("DELETE", `/holder/shares/${token3}`, null, holder.token);
  check("(3) Chu so huu DELETE => 200", del.status === 200, errOf(del));
  const post = blobRows(token3);
  check("(3) Sau thu hoi: hang share_blobs KHONG con", post.n === 0, post.error ?? `so hang = ${post.n}`);
  const g = await call("GET", `/verify/share/${token3}`);
  check("(3) GET sau thu hoi => 410", g.status === 410, errOf(g));
  check("(3) GET 410 sau thu hoi cung co Cache-Control no-store", g.status === 410 && noStore(g), `Cache-Control="${g.cc}"`);
  const vpR = plainVp(holder.did, [vc]);
  const pv = await call("POST", `/verify/share/${token3}`, { vp: vpR });
  check("(3) POST /verify/share/:token sau thu hoi => 410", pv.status === 410, errOf(pv));
  // 99.4: ban ghi lich su (can dang nhap) sau thu hoi cung 410; `other` la holder khac dang dang nhap, dong vai ben xac minh.
  const pr = await call("POST", `/verify/share/${token3}/record`, { vp: vpR }, other.token);
  check("(3) POST /verify/share/:token/record (da dang nhap) sau thu hoi => 410", pr.status === 410, errOf(pr));
}

// --- (4) het han => 410 va hang bi xoa ---
const r4 = await create(presBody());
const token4 = r4.data?.data?.share?.token;
if (!token4) check("(4) Tao chia se de het han [tien de]", false, errOf(r4));
else {
  const upd = sql(`UPDATE share_blobs SET expires_at = now() - interval '1 hour' WHERE token = '${token4}';` +
    ` UPDATE share_tokens SET expires_at = now() - interval '1 hour' WHERE token = '${token4}'`);
  check("(4) Dat expires_at cua share_tokens VA share_blobs ve qua khu", !upd.error, upd.error ?? "");
  const g = await call("GET", `/verify/share/${token4}`);
  check("(4) GET sau het han => 410", g.status === 410, errOf(g));
  check("(4) GET 410 sau het han co Cache-Control no-store", g.status === 410 && noStore(g), `Cache-Control="${g.cc}"`);
  const post = blobRows(token4);
  check("(4) Hang share_blobs bi xoa khi gap het han", post.n === 0, post.error ?? `so hang = ${post.n}`);
  const v = await call("POST", `/verify/share/${token4}`, { vp: plainVp(holder.did, [vc]) });
  check("(4) POST /verify/share sau het han cung => 410", v.status === 410, errOf(v));
  const vr = await call("POST", `/verify/share/${token4}/record`, { vp: plainVp(holder.did, [vc]) }, other.token);
  check("(4) POST /verify/share/:token/record (da dang nhap) sau het han => 410", vr.status === 410, errOf(vr));
}

// --- (5) GET /ipfs/<cid> khong phat lai blob chia se / phong bi; DID Document van phuc vu ---
// Dac ta doi (137.5 #6A): /ipfs/pin tu choi blob/phong bi ngay luc ghim (400). Muon van kiem GATEWAY khong phat lai chung
// (phong tuyen thu hai), ta chen thang vao ipfs_objects bang CSDL kiem thu.
const PIN_MSG = "Chỉ ghim DID Document hoặc chứng thư uỷ quyền";
const fakeCidOf = () => "b" + Array.from(randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, ""), (c) => "abcdefghijklmnopqrstuvwxyz234567"[parseInt(c, 16) % 32]).join("").slice(0, 58);
const putObj = (cid, doc) => sql(`INSERT INTO ipfs_objects (cid, content) VALUES ('${cid}', '${JSON.stringify(doc).replace(/'/g, "''")}'::jsonb)`);
{ // doi chung: cung duong chen, DID Document phai doc duoc => dung duong chen khong hong
  const cid = fakeCidOf();
  putObj(cid, { "@context": ["https://www.w3.org/ns/did/v1"], id: holder.did, ctl: randomUUID() });
  const g = await call("GET", `/ipfs/${cid}`);
  check("(5) Doi chung: DID Document chen thang CSDL => GET /ipfs/<cid> 200", g.status === 200, errOf(g));
}
for (const [label, doc] of [["blob chia se kieu cu", fakeShareBlob()], ["phong bi van bang", fakeEnvelope(sha3("urn:uuid:x"), holder.address, issuer.address)]]) {
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "x" }, holder.token);
  check(`(5) Ghim ${label} => 400 "${PIN_MSG}"`, pin.status === 400 && pin.data?.error === PIN_MSG, errOf(pin));
  const cid = fakeCidOf();
  const ins = putObj(cid, doc);
  check(`(5) Chen ${label} vao ipfs_objects thanh cong (tien de)`, !ins.error, ins.error ?? "");
  const g = await call("GET", `/ipfs/${cid}`);
  check(`(5) GET /ipfs/<cid> cua ${label} (chen thang CSDL) => 404 (gateway khong phuc vu)`, g.status === 404, errOf(g));
}
const pinnedDidDoc = { "@context": ["https://www.w3.org/ns/did/v1"], id: holder.did, note: randomUUID() };
const pinDid = await call("POST", "/ipfs/pin", { json: pinnedDidDoc, name: "did" }, holder.token);
const gd = pinDid.data?.data?.cid ? await call("GET", `/ipfs/${pinDid.data.data.cid}`) : pinDid;
check("(5) DID Document van phuc vu => 200 (doi chung, loai tru 404 do tuyen hong)", gd.status === 200, errOf(gd));

// --- (6) blob sai cau truc => 400 ---
const bad = (name, mutate) => async () => {
  const bl = fakeShareBlob(); mutate(bl);
  const r = await create(presBody({ blob: bl }));
  // Bai hoc #2: 400 vi `blob` la truong la (ma chua trien khai C4) KHONG tinh la dat.
  const wrongReason = /Unrecognized key\(s\)[^;]*'blob'|unknown field \\?"blob|ipfsCid: Required|ipfsCid/.test(JSON.stringify(r.data));
  check(`(6) Blob ${name} => 400 (vi blob sai cau truc, khong phai vi truong la/thieu ipfsCid)`, r.status === 400 && !wrongReason, errOf(r));
};
await bad("thieu ct", (x) => { delete x.ct; })();
await bad("co truong la", (x) => { x.extra = "x"; })();
await bad("thieu iv", (x) => { delete x.iv; })();
await bad("alg sai", (x) => { x.alg = "none"; })();
const rs = await create(presBody({ blob: "khong-phai-doi-tuong" }));
check("(6) blob la chuoi => 400 (dung ly do)", rs.status === 400 && !/Unrecognized key\(s\)[^;]*'blob'|unknown field \\?"blob|ipfsCid/.test(JSON.stringify(rs.data)), errOf(rs));

// --- (8) Buoc 5b o BUOC XAC MINH (GD4, DESIGN_HOLDER_CUSTODY D4): nguoi nhan so voi holder cua VP ---
// May chu khong con biet VC cua ai nen khong chan luc TAO VP; ve sinh duoc bat luc XAC MINH (buoc 7: noi dung khop ban neo).
const S7 = "Nội dung văn bằng khớp bản neo trên chuỗi";
const stepDetail = (rep) => (rep.data?.data?.checks ?? []).find((c) => c.name === S7);
{
  // (8a) `other` (holder khac) trinh bay VC cua `holder`: credentialSubject.id = holder.did != vp.holder = other.did.
  const vpO = plainVp(other.did, [vc]);
  const crO = await call("POST", "/holder/presentations", {
    vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(vpO), proofValue: other.sign(canon(vpO)).replace(/^0x/, ""),
  }, other.token);
  const tokO = crO.data?.data?.share?.token;
  check("(8a) Holder khac tao duoc VP chua VC cua nguoi khac (may chu khong biet VC cua ai) => 201", crO.status === 201 && !!tokO, errOf(crO));
  const repO = tokO ? await call("POST", `/verify/share/${tokO}`, { vp: vpO }) : null;
  check("(8a) Xac minh: overallValid=false, buoc 7 do voi 'credentialSubject.id không khớp người nhận đã ghi'",
    repO?.data?.data?.overallValid === false && stepDetail(repO)?.passed === false && /credentialSubject\.id không khớp người nhận đã ghi/.test(stepDetail(repO)?.detail ?? ""),
    stepDetail(repO)?.detail ?? errOf(repO ?? { status: 0, data: null }));
  // doi chung: chinh holder trinh bay thi dat (loai tru ly do "buoc 7 luon do")
  const vpH = plainVp(holder.did, [vc]);
  const crH = await call("POST", "/holder/presentations", {
    vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(vpH), proofValue: holder.sign(canon(vpH)).replace(/^0x/, ""),
  }, holder.token);
  const repH = await call("POST", `/verify/share/${crH.data?.data?.share?.token}`, { vp: vpH });
  check("(8a) Doi chung: dung holder trinh bay thi buoc 7 DAT", stepDetail(repH)?.passed === true, stepDetail(repH)?.detail ?? errOf(repH));

  // (8b) Tu cap: issuer cap VC cho CHINH DID cua minh (may chu khong chan o luc cap, D4). De trinh bay, issuer phai la holder cua VP:
  // doi vai tro trong CSDL TEST (khong co duong API nao cho mot thuc the giu hai vai tro).
  const self = await actor("issuer", "Truong tu cap");
  const pinS = await call("POST", "/ipfs/pin", { json: didDoc(self.did, self.pub), name: "did" }, self.token);
  await call("POST", "/did/save", { did: self.did, documentCid: pinS.data.data.cid, documentHash: sha3(didDoc(self.did, self.pub)), docJson: didDoc(self.did, self.pub), txHash: fakeTx() }, self.token);
  const { b: bs, r: rs2 } = await issueBatch(call, API, self, self, 1);
  check("(8b) May chu KHONG con chan issuer tu cap luc cap lo (D4 chuyen sang trinh duyet issuer) => 201", rs2.status === 201, errOf(rs2));
  const flip = sql(`UPDATE entities SET role = 'holder' WHERE address = '${self.address}'`);
  const vpS = plainVp(self.did, [bs.docs[0]]);
  const crS = await call("POST", "/holder/presentations", {
    vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(vpS), proofValue: self.sign(canon(vpS)).replace(/^0x/, ""),
  }, self.token);
  const repS = crS.data?.data?.share?.token ? await call("POST", `/verify/share/${crS.data.data.share.token}`, { vp: vpS }) : null;
  check("(8b) Xac minh: buoc 7 do voi 'credentialSubject.id trùng đơn vị cấp (tự cấp)', overallValid=false",
    !flip.error && repS?.data?.data?.overallValid === false && stepDetail(repS)?.passed === false && /credentialSubject\.id trùng đơn vị cấp \(tự cấp\)/.test(stepDetail(repS)?.detail ?? ""),
    flip.error ?? stepDetail(repS)?.detail ?? errOf(crS));
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` +
  (failed.length ? `  — ${failed.length} FAIL:\n  ${failed.map((f) => f.name).join("\n  ")}` : "  — kho chia se co han dung dac ta C4/C5"));
process.exit(failed.length ? 1 : 0);
