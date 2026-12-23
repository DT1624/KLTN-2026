// PROFILE: offline
// KIEM DAC TA vong 89, muc S2 (docs: .run/agent/89-spec.md): phan trang ?limit=&offset= cho 5 tuyen danh sach.
//
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4010/api node api/pagination.mjs
//
// 5 tuyen: GET /issuer/credentials, GET /admin/issuers/{addr}/credentials (+ ?merkleRoot=), GET /issuer/review/{addr}/credentials,
// GET /holder/shares, GET /verify/history. Quy uoc: limit mac dinh 50, tran 100; offset >= 0, <= MaxInt32; gia tri khong
// phai so / am / vuot tran => 400; khoa truy van la => 400; thu tu on dinh; phan hoi van la mang.
// Tuyen review o che do offline luon 403 (quan he uy quyen nam tren chuoi) nen o day chi kiem phan 400 cua tham so;
// phan trang that cua tuyen review duoc kiem o tx-binding.mjs (fullnode gia co quan he uy quyen).
// Moi backend dung tai khoan RIENG (bai hoc #7); TU CHOI CSDL dev.
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomUUID } from "node:crypto";
import { seedRole } from "../lib/seed.mjs";
import { issueBatch, sha3, canonical, fakeTx } from "../lib/batch-builder.mjs";
import { fakeShareBlob } from "../lib/envelope.mjs";
import { guardBases } from "../lib/guard.mjs";
import { didDoc } from "../lib/did-doc.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE; // bat buoc dat ro (guardBases)
const DBN = process.env.DB_NAME ?? "vnu_trust_test";
if (DBN === "vnu_trust") { console.error("tu choi chay tren CSDL dev vnu_trust"); process.exit(2); }

const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const call = async (m, p, b, t) => {
  const r = await fetch(API + p, {
    method: m,
    headers: { ...(b ? { "content-type": "application/json" } : {}), ...(t ? { authorization: "Bearer " + t } : {}) },
    body: b ? JSON.stringify(b) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => null) };
};
const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  → ${detail}` : ""}`);
};
const msg = (r) => JSON.stringify(r.data?.error ?? r.data ?? "");
const errOf = (r) => `HTTP ${r.status} ${msg(r).slice(0, 140)}`;
const list = (r) => (Array.isArray(r.data?.data) ? r.data.data : null);

async function actor(role, label) {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0x00])));
  const did = `did:vnu:${address}`;
  await call("POST", "/entities/register", { address, publicKeyHex: hex(pub), did, label });
  if (role !== "holder") seedRole(address, role);
  const ch = await call("POST", "/auth/challenge", { address });
  const sig = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
  const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature: sig });
  const a = { priv, pub, address, did, token: vf.data.data.token };
  a.sign = (m) => hex(ed25519.sign(new TextEncoder().encode(m), priv));
  return a;
}

console.log(`\n=== Phan trang danh sach (S2) tren ${API} ===`);
const issuer = await actor("issuer", "Truong kiem thu phan trang");
const holder = await actor("holder", "Sinh vien phan trang");
const verifier = await actor("holder", "Ben xac minh phan trang");
const admin = await actor("admin", "Quan tri phan trang");
for (const a of [issuer, holder]) {
  const doc = didDoc(a.did, a.pub);
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
  await call("POST", "/did/save", { did: a.did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
}

// Du lieu: 5 van bang o HAI lo (3 + 2) de loc theo merkleRoot co y nghia.
const A = await issueBatch(call, API, issuer, holder, 3);
const B = await issueBatch(call, API, issuer, holder, 2);
check("(chuan bi) cap hai lo 3 + 2 van bang", A.r.status === 201 && B.r.status === 201, `${errOf(A.r)} | ${errOf(B.r)}`);
// 5 chia se cua holder, 5 dong lich su cua ben xac minh.
const vp = { "@context": ["https://www.w3.org/2018/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [A.b.docs[0]], created: new Date().toISOString() };
let token = null;
for (let i = 0; i < 5; i++) {
  const vpId = `urn:uuid:${randomUUID()}`;
  const r = await call("POST", "/holder/presentations", { vpId, verifierDid: null, blob: fakeShareBlob(), vpHash: sha3(vp), proofValue: holder.sign(canonical(vp)), challenge: null, ttlSeconds: 3600 }, holder.token);
  token ??= r.data?.data?.share?.token;
  if (r.status !== 201) { check("(chuan bi) tao chia se " + i, false, errOf(r)); }
}
for (let i = 0; i < 5; i++) {
  const r = await call("POST", `/verify/share/${token}/record`, { vp }, verifier.token);
  if (r.status !== 200) check("(chuan bi) ghi lich su " + i, false, errOf(r));
}

// ---- Bang tuyen ----
const routes = [
  { name: "GET /issuer/credentials", path: "/issuer/credentials", tok: issuer.token, want: 5, id: (x) => x.vc_id ?? x.vcId, time: (x) => x.issued_at ?? x.issuedAt },
  { name: "GET /admin/issuers/{addr}/credentials", path: `/admin/issuers/${issuer.address}/credentials`, tok: admin.token, want: 5, id: (x) => x.vc_id ?? x.vcId, time: (x) => x.issued_at ?? x.issuedAt },
  { name: "GET /holder/shares", path: "/holder/shares", tok: holder.token, want: 5, id: (x) => x.token, time: (x) => x.created_at ?? x.createdAt },
  { name: "GET /verify/history", path: "/verify/history", tok: verifier.token, want: 5, id: (x) => x.id ?? x.token ?? JSON.stringify(x), time: (x) => x.created_at ?? x.createdAt ?? x.verified_at ?? x.verifiedAt },
];
const q = (r, qs) => call("GET", r.path + (qs ? (r.path.includes("?") ? "&" : "?") + qs : ""), null, r.tok);

for (const R of routes) {
  console.log(`\n--- ${R.name} ---`);
  const full = await q(R, "limit=100");
  const all = list(full);
  check(`${R.name}: limit=100 => 200, mang du ${R.want} muc`, full.status === 200 && all?.length === R.want, `${errOf(full)} so muc=${all?.length}`);
  const p0 = await q(R, "limit=2&offset=0"), p1 = await q(R, "limit=2&offset=2"), p2 = await q(R, "limit=2&offset=4"), p3 = await q(R, "limit=2&offset=6");
  const l0 = list(p0), l1 = list(p1), l2 = list(p2), l3 = list(p3);
  check(`${R.name}: limit=2 cho trang 2/2/1/0 muc`, l0?.length === 2 && l1?.length === 2 && l2?.length === 1 && l3?.length === 0, `${l0?.length}/${l1?.length}/${l2?.length}/${l3?.length} ${p0.status}`);
  const ids = [...(l0 ?? []), ...(l1 ?? []), ...(l2 ?? [])].map(R.id);
  check(`${R.name}: cac trang khong trung nhau, ghep lai == limit=100 theo dung thu tu`,
    new Set(ids).size === ids.length && JSON.stringify(ids) === JSON.stringify((all ?? []).map(R.id)), `${ids.length} id`);
  const again = list(await q(R, "limit=2&offset=2"));
  check(`${R.name}: thu tu on dinh giua hai lan goi`, JSON.stringify(again?.map(R.id)) === JSON.stringify(l1?.map(R.id)));
  const ts = (all ?? []).map((x) => Date.parse(R.time(x)));
  check(`${R.name}: thoi gian giam dan (khong tang)`, ts.length > 0 && ts.every((t, i) => Number.isFinite(t) && (i === 0 || t <= ts[i - 1])), ts.join(",").slice(0, 80));
  const def = await q(R, "");
  check(`${R.name}: mac dinh <= 50 muc, van la mang`, def.status === 200 && Array.isArray(list(def)) && list(def).length <= 50, errOf(def));
  const top = await q(R, "limit=101");
  check(`${R.name}: limit=101 => 400 nhac limit`, top.status === 400 && /limit/.test(msg(top)), errOf(top));
  for (const bad of ["limit=0", "limit=-1", "limit=abc", "limit=1.5", "offset=-1", "offset=abc", "offset=2147483648"]) {
    const r = await q(R, bad);
    const key = bad.split("=")[0];
    check(`${R.name}: ?${bad} => 400 nhac ${key}`, r.status === 400 && msg(r).includes(key), errOf(r));
  }
  const edge = await q(R, "offset=2147483647");
  check(`${R.name}: offset=2147483647 (MaxInt32) => 200, mang rong`, edge.status === 200 && list(edge)?.length === 0, errOf(edge));
  const unk = await q(R, "thua=1");
  check(`${R.name}: khoa truy van la => 400 nhac khoa`, unk.status === 400 && /thua/.test(msg(unk)), errOf(unk));
  const unk2 = await q(R, "limit=2&thua=1");
  check(`${R.name}: khoa la di kem limit hop le => 400`, unk2.status === 400, errOf(unk2));
}

// ---- Tham so loc giu nguyen ----
console.log("\n--- loc ---");
const fs = await call("GET", "/issuer/credentials?status=active&limit=2&offset=0", null, issuer.token);
check("GET /issuer/credentials?status=active&limit=2: giu loc status, dung 2 muc, deu active", fs.status === 200 && list(fs)?.length === 2 && list(fs).every((x) => x.status === "active"), errOf(fs));
const fr = await call("GET", "/issuer/credentials?status=revoked&limit=2", null, issuer.token);
check("GET /issuer/credentials?status=revoked&limit=2 => 200, rong (loc van hoat dong cung phan trang)", fr.status === 200 && list(fr)?.length === 0, errOf(fr));
// vong 90: nhanh co loc status cung phai ton trong offset (dot bien "bo OFFSET o nhanh status" tung song sot).
const fo0 = await call("GET", "/issuer/credentials?status=active&limit=2&offset=0", null, issuer.token);
const fo2 = await call("GET", "/issuer/credentials?status=active&limit=2&offset=2", null, issuer.token);
const fo4 = await call("GET", "/issuer/credentials?status=active&limit=2&offset=4", null, issuer.token);
const fid = (r) => (list(r) ?? []).map((x) => x.vc_id ?? x.vcId);
check("GET /issuer/credentials?status=active&limit=2&offset=2|4: trang 2 = 2 muc khong trung trang 1, trang 3 = 1 muc (offset ton trong o nhanh loc status)",
  fo0.status === 200 && fo2.status === 200 && fo4.status === 200 && fid(fo2).length === 2 && !fid(fo2).some((i) => fid(fo0).includes(i)) && fid(fo4).length === 1 && !fid(fo4).some((i) => fid(fo2).includes(i) || fid(fo0).includes(i)),
  `${fid(fo0).length}/${fid(fo2).length}/${fid(fo4).length}`);
const fb = await call("GET", "/issuer/credentials?status=sai&limit=2", null, issuer.token);
check("GET /issuer/credentials?status=sai&limit=2 => 400 (loc sai van bi tu choi)", fb.status === 400, errOf(fb));

const adm = (qs) => call("GET", `/admin/issuers/${issuer.address}/credentials${qs}`, null, admin.token);
const rootOf = (x) => x.merkle_root ?? x.merkleRoot;
const mA = await adm(`?merkleRoot=${A.b.root}`), mB = await adm(`?merkleRoot=${B.b.root}`);
check("admin ?merkleRoot=<goc lo A> => dung 3 muc, deu co goc A", mA.status === 200 && list(mA)?.length === 3 && list(mA).every((x) => rootOf(x) === A.b.root) && A.b.vcIds.every((id) => list(mA).some((x) => (x.vc_id ?? x.vcId) === id)), errOf(mA));
check("admin ?merkleRoot=<goc lo B> => dung 2 muc, deu co goc B", mB.status === 200 && list(mB)?.length === 2 && list(mB).every((x) => rootOf(x) === B.b.root), errOf(mB));
const mAp = await adm(`?merkleRoot=${A.b.root}&limit=2&offset=2`);
check("admin ?merkleRoot=A&limit=2&offset=2 => 1 muc (loc ket hop phan trang)", mAp.status === 200 && list(mAp)?.length === 1 && rootOf(list(mAp)[0]) === A.b.root, errOf(mAp));
const mN = await adm(`?merkleRoot=0x${"ab".repeat(32)}`);
check("admin ?merkleRoot=<goc la, dung dinh dang> => 200, mang rong", mN.status === 200 && list(mN)?.length === 0, errOf(mN));
for (const bad of ["xyz", "0x1234", `0x${"AB".repeat(32)}`, `${"ab".repeat(32)}`]) {
  const r = await adm(`?merkleRoot=${bad}`);
  check(`admin ?merkleRoot=${bad.slice(0, 12)}... sai dinh dang => 400 nhac merkleRoot`, r.status === 400 && /merkleRoot/.test(msg(r)), errOf(r));
}

// ---- review: tham so bi tu choi truoc (offline: quan he uy quyen khong ton tai nen 400 phai den TRUOC 403) ----
console.log("\n--- review (chi phan tham so) ---");
const rv = (qs) => call("GET", `/issuer/review/${issuer.address}/credentials${qs}`, null, issuer.token);
const r0 = await rv("");
check("GET /issuer/review/{addr}/credentials (khong tham so, offline) => 403 (khong phai sub-issuer)", r0.status === 403, errOf(r0));
for (const [qs, key] of [["?limit=101", "limit"], ["?limit=-1", "limit"], ["?limit=abc", "limit"], ["?offset=-1", "offset"], ["?thua=1", "thua"]]) {
  const r = await rv(qs);
  check(`review ${qs} => 400 nhac ${key} (kiem tham so truoc kiem quyen: re truoc, dat sau)`, r.status === 400 && msg(r).includes(key), errOf(r));
}


// ---- Vong 143 (B2): hai tuyen xem theo lo tra { items, total }; mac dinh limit 10, tran 20 (KHAC tran 100 cua cac tuyen khac) ----
console.log("\n--- R143: /issuer/batches va /admin/issuers/{addr}/batches ---");
for (const [name, path, tok] of [
  ["GET /issuer/batches", "/issuer/batches", issuer.token],
  ["GET /admin/issuers/{addr}/batches", `/admin/issuers/${issuer.address}/batches`, admin.token],
]) {
  const g = (qs) => call("GET", path + (qs ? "?" + qs : ""), null, tok);
  const items = (r) => r.data?.data?.items;
  const roots = (r) => (items(r) ?? []).map((x) => x.merkleRoot);
  const full = await g("limit=20");
  check(`R143 ${name}: limit=20 => 200, dung 2 lo (3 + 2 van bang), total 2`, full.status === 200 && items(full)?.length === 2 && full.data.data.total === 2 && JSON.stringify(items(full).map((x) => x.count).sort()) === "[2,3]", errOf(full));
  check(`R143 ${name}: hai lo la lo A va lo B da cap`, JSON.stringify(roots(full).sort()) === JSON.stringify([A.b.root, B.b.root].sort()), roots(full).join(","));
  const p0 = await g("limit=1&offset=0"), p1 = await g("limit=1&offset=1"), p2 = await g("limit=1&offset=2");
  check(`R143 ${name}: limit=1 cho trang 1/1/0 muc, total luon 2, ghep lai == limit=20`,
    items(p0)?.length === 1 && items(p1)?.length === 1 && items(p2)?.length === 0 && [p0, p1, p2].every((r) => r.data?.data?.total === 2) && JSON.stringify([...roots(p0), ...roots(p1)]) === JSON.stringify(roots(full)),
    `${items(p0)?.length}/${items(p1)?.length}/${items(p2)?.length}`);
  const def = await g("");
  check(`R143 ${name}: mac dinh 200, <= 10 muc`, def.status === 200 && Array.isArray(items(def)) && items(def).length <= 10, errOf(def));
  const t21 = await g("limit=21");
  check(`R143 ${name}: limit=21 (tran 20) => 400 nhac limit`, t21.status === 400 && /limit/.test(msg(t21)), errOf(t21));
  const t100 = await g("limit=100");
  check(`R143 ${name}: limit=100 (tran cua tuyen khac) => 400 nhac limit`, t100.status === 400 && /limit/.test(msg(t100)), errOf(t100));
  for (const bad of ["limit=0", "limit=-1", "limit=abc", "offset=-1", "offset=abc", "offset=2147483648"]) {
    const r = await g(bad), key = bad.split("=")[0];
    check(`R143 ${name}: ?${bad} => 400 nhac ${key}`, r.status === 400 && msg(r).includes(key), errOf(r));
  }
  const edge = await g("offset=2147483647");
  check(`R143 ${name}: offset=2147483647 (MaxInt32) => 200, items rong, total van 2`, edge.status === 200 && Array.isArray(items(edge)) && items(edge).length === 0 && edge.data.data.total === 2, errOf(edge));
  const unk = await g("thua=1");
  check(`R143 ${name}: khoa truy van la => 400 nhac khoa`, unk.status === 400 && /thua/.test(msg(unk)), errOf(unk));
  const unk2 = await g("limit=2&thua=1");
  check(`R143 ${name}: khoa la di kem limit hop le => 400`, unk2.status === 400 && /thua/.test(msg(unk2)), errOf(unk2));
}
{
  const r = await call("GET", "/admin/issuers/khong-phai-dia-chi/batches", null, admin.token);
  check("R143 /admin/issuers/{addr}/batches: dia chi sai => 400 'dia chi vi khong hop le' (kiem truoc truy van)", r.status === 400 && /địa chỉ ví không hợp lệ/.test(msg(r)), errOf(r));
  const f = await call("GET", `/admin/issuers/${issuer.address}/batches`, null, issuer.token);
  check("R143 /admin/issuers/{addr}/batches: issuer goi => 403", f.status === 403, errOf(f));
  const h = await call("GET", "/issuer/batches", null, holder.token);
  check("R143 /issuer/batches: holder goi => 403", h.status === 403, errOf(h));
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` +
  (failed.length ? `  — ${failed.length} FAIL:\n  ${failed.map((f) => f.name).join("\n  ")}` : "  — phan trang dung dac ta S2"));
process.exit(failed.length ? 1 : 0);
