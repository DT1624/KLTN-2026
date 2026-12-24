// PROFILE: strict-fake
// ORDER: 1   (ba bo strict-fake dung chung MOT backend, chay theo thu tu nay: tx-binding, status-signed, key-rotation)
// Kiem thu doi chieu giao dich o che do NGHIEM NGAT bang fullnode GIA CO TRANG THAI -- GOI V3.
//
//   cd tests && MOCK_PORT=4099 GO_BASE=http://localhost:4096/api node api/tx-binding.mjs
//
// Dich vu Go phai chay voi VERIFY_ONCHAIN=true, CHAIN_FULLNODE=http://localhost:4099/v1, CONTRACT_ADDRESS = goi trong chain.env.
// Fullnode gia la tests/fakes/fake-chain-v3.mjs (tu kiem 24/24 voi JSON that cua localnet): giao dich gia AP HE QUA vao trang thai
// va quyen/thu tu kiem/ma abort theo hop dong v3; cac view get_identity, get_batch_status, get_overview... doc lai tu trang thai do.
// Vi sao dung fullnode gia: muon chung minh dich vu tu choi giao dich "that nhung sai tham so" thi phai co giao dich thanh cong
// do CHINH nguoi dang dang nhap gui -- tren chuoi that dieu do doi gui giao dich (ghi len chuoi).
//
// Cau truc: D (DID), A (quyen han, root la VI DON), B (cap lo 2 buoc), C (doi trang thai van bang), V (xac minh VP),
// K (DEM LOI GOI chuoi, bai hoc 34), H (hoi dong da chu ky: root chuyen cho multisig), Z (root tro lai vi don).
// `dry: true` o chain.tx = giao dich thanh cong nhung khong ap he qua (de loi den tu buoc dang kiem, khong lech cac ca khac).
//
// Phat hien duoc kiem: S-02 (tham so khong doi chieu, dung lai giao dich), S-04, P-10, B8-T6/T7, V2 (giao dich cu), R3 (multisig
// success:true nhung Failed), R1 (thuc thi khong kem payload), quyen hoi dong doc tu chuoi, cap lo 1024 theo dai lien tuc,
// quan tri vien khong thu hoi van bang don vi khac, reasonCode duy nhat.
import { Account } from "@aptos-labs/ts-sdk";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { sealInbox, fakeShareBlob } from "../lib/envelope.mjs";
import { didDoc } from "../lib/did-doc.mjs";
import { guardBases } from "../lib/guard.mjs";
import { startFakeChain, hexOf, norm, REAL_PKG } from "../fakes/fake-chain-v3.mjs";
import { canonical, sha3, rnd, cidOf, stripProof, leafOf, buildTree, makeCall, errOf, addrOf, newActor, plainVp, randomUUID } from "../lib/v3svc.mjs";
guardBases(["GO_BASE"], { required: false });

const PORT = Number(process.env.MOCK_PORT ?? 4099);
const BASE = process.env.GO_BASE ?? "http://localhost:4096/api";
const CONTRACT = (process.env.TEST_CONTRACT_ADDRESS ?? REAL_PKG).toLowerCase(); // trung voi CONTRACT_ADDRESS ma scripts/test.sh dat cho dich vu
const VECTORS = JSON.parse(readFileSync(new URL("../../frontend/tests/fixtures/merkle-vectors.json", import.meta.url), "utf8"));
const MS_FN = "0x1::multisig_account::create_transaction";

const results = [];
const check = (name, passed, detail = "") => {
  results.push({ name, passed });
  console.log(`${passed ? "  PASS" : "  FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const expire = () => sleep(5300); // het cua so dem 5 s cua dich vu (get_identity, danh sach...)

// Tu kiem: cai dat Merkle cua bo kiem thu phai khop vector doc lap (khong tu bia gia tri ky vong).
{
  const t5 = VECTORS.trees["5"], t3 = VECTORS.trees["3"];
  const okLeaf = leafOf(VECTORS.leaf.contentHash) === VECTORS.leaf.leaf;
  const b5 = buildTree(t5.contentHashes.map(leafOf)), b3 = buildTree(t3.contentHashes.map(leafOf));
  check("tu kiem: Merkle cua bo kiem thu khop vector doc lap (la, cay 3 va 5 la, proof)",
    okLeaf && b5.root === t5.root && b3.root === t3.root && JSON.stringify(b5.proofs) === JSON.stringify(t5.proofs));
}

// ---------- chuoi gia + dich vu ----------
const R0 = Account.generate();                 // root giai doan A: MOT VI DON
const R0A = addrOf(R0);
const chain = await startFakeChain({ port: PORT, contract: CONTRACT, root: R0A });
const call = makeCall(BASE);
const C = chain.C;
const callOf = (n) => chain.state.calls.get(n) ?? 0;
const names = () => [...chain.state.calls.keys()].sort();
const total = () => [...chain.state.calls.values()].reduce((a, b) => a + b, 0);
const tx = (s, fn, args, o) => chain.tx(s, fn, args, o);
const no = (r, why) => r.status === 400 && String(errOf(r)).includes(why);
const st = (r, code, why) => r.status === code && String(errOf(r)).includes(why);
const show = (r) => `${r.status} ${errOf(r)}`;
const dig = (r) => r.data?.data;

// Quyen duoc cap bang giao dich that cua root TRUOC khi dang nhap (get_identity doc luc dang nhap).
const grantAdmin = (a) => tx(R0A, "authority::grant_admin", [a]);
const approveIssuer = (a, mask = 1, exp = 0) => tx(R0A, "authority::approve_issuer", [a, String(mask), "0x", "0x", String(exp)]);
const mkAdmin = (o = {}) => newActor(call, chain, { ...o, before: grantAdmin });
const mkIssuer = (mask = 1, o = {}) => newActor(call, chain, { ...o, before: (a) => approveIssuer(a, mask) });
const mkHolder = (o = {}) => newActor(call, chain, o);

// ---------- cap lo 2 buoc theo goi v3 ----------
const MAX_ITEMS = 128;
/** Dung lo n van bang cho `holder` voi chi so [start, start + n). o.tweakDoc, o.expiresAt, o.vcType... */
function buildBatch(who, holder, start, n, o = {}) {
  const indices = Array.from({ length: n }, (_, i) => start + i);
  const docs = indices.map((idx, i) => {
    let d = {
      "@context": ["https://www.w3.org/ns/credentials/v2"], id: "urn:uuid:" + randomUUID(), type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: who.did,
      credentialSubject: { id: holder.did, degree: "Bachelor " + i },
      credentialStatus: ["revocation", "suspension"].map((p) => ({ type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: `${BASE}/status/${who.address}/${p}` })),
      validFrom: new Date(Date.now() - 60_000).toISOString(),
    };
    if (o.expiresAt) d.validUntil = o.expiresAt;
    if (o.tweakDoc) d = o.tweakDoc(i, d, idx);
    return d;
  });
  const sigs = docs.map((d) => who.sign(canonical(d)).replace(/^0x/, ""));
  const contentHashes = docs.map((d) => sha3(stripProof(d)));
  const { root, proofs } = buildTree(contentHashes.map(leafOf));
  const seals = docs.map((d) => sealInbox(sha3(d.id), who.address));
  const items = docs.map((d, i) => ({
    vcId: d.id, statusIndex: indices[i], contentHash: contentHashes[i], proofValue: sigs[i], merkleProof: proofs[i],
    envelope: seals[i].envelope, inboxTag: seals[i].inboxTag, ackHash: seals[i].ackHash, issuedAt: new Date(Date.now() - 60_000).toISOString(), expiresAt: o.expiresAt ?? null,
  }));
  return { who, holder, vcType: o.vcType ?? 1, start, count: n, indices, docs, items, seals, root, proofs, vcIds: docs.map((d) => d.id) };
}
const nextOf = async (who) => dig(await call("GET", "/issuer/status-list/next", null, who.token))?.nextIndex;
const anchorTx = (b, o) => tx(b.who.address, "vc_anchor::anchor_batch", [b.root, String(b.vcType), String(b.start), String(b.count)], o);
const regBody = (b, txHash, mut) => { const body = { txHash, root: b.root, vcType: b.vcType, start: b.start, count: b.count }; mut?.(body); return body; };
const itemsOf = (b, from = 0, to = b.items.length) => ({ items: structuredClone(b.items.slice(from, to)) });
const register = (b, txHash, mut) => call("POST", "/issuer/batches", regBody(b, txHash, mut), b.who.token);
/** Neo + dang ky + tai het phong bi theo cum <= 128. Tra { b, reg, ups }. */
async function issue(who, holder, n, o = {}) {
  const start = o.start ?? await nextOf(who);
  const b = buildBatch(who, holder, start, n, o);
  const reg = await register(b, anchorTx(b));
  const ups = [];
  if (reg.status === 201) for (let f = 0; f < n; f += MAX_ITEMS) ups.push(await call("POST", `/issuer/batches/${b.root}/items`, itemsOf(b, f, f + MAX_ITEMS), who.token));
  return { b, reg, ups };
}
const upOk = (ups) => ups.every((u) => u.status === 201);

// ---------- hoi dong da chu ky ----------
/** Mot quyet dinh cua hoi dong: `creator` tao de xuat (1 phieu), `executor` thuc thi (them phieu cua minh) -> hash giao dich thuc thi. */
function msExec(ms, creator, executor, fn, args, o = {}) {
  tx(creator, MS_FN, [ms, chain.bcsEntry(fn, args)]);
  const payload = { type: "multisig_payload", multisig_address: ms };
  if (o.withPayload !== false) payload.transaction_payload = { type: "entry_function_payload", function: `${C}::${fn}`, type_arguments: [], arguments: args };
  const r = chain.submit(executor, payload);
  if (!r.accepted) throw new Error("thuc thi multisig bi tu choi: " + JSON.stringify(r.body));
  return r.hash;
}

async function main() {
  console.log(`\n=== Go (${BASE}) ===`);
  const health = await call("GET", "/health");
  if (health.data?.data?.verifyOnChain !== true) { check("Go: dich vu chay che do nghiem ngat", false, "verifyOnChain != true"); return; }

  const root0 = await newActor(call, chain, { acct: R0, chainDid: false });
  check("A0 root la vi don: dang nhap -> /auth/me onChain.isRoot (get_identity.is_root)", (await call("GET", "/auth/me", null, root0.token)).data?.data?.onChain?.isRoot === true);

  // ===== D. DID =====
  {
    const h = await mkHolder({ chainDid: false }), other = await mkHolder({ chainDid: false });
    const doc = didDoc(h.did, h.acct.publicKey.toUint8Array());
    const cid1 = cidOf(), cid2 = cidOf();
    const didArgs = [hexOf(h.did), hexOf(cid1), sha3(doc)];
    const save = (cid, txHash) => call("POST", "/did/save", { did: h.did, documentCid: cid, documentHash: sha3(doc), docJson: doc, txHash }, h.token);
    let r = await save(cid2, tx(h.address, "did_registry::register_did", didArgs, { dry: true }));
    check("D1 S-02 /did/save: CID khac CID trong giao dich -> 400 tham so 2", no(r, "Tham số thứ 2"), show(r));
    r = await save(cid1, tx(h.address, "did_registry::register_did", didArgs, { dry: true }));
    check("D2 P-10 /did/save: giao dich dung nhung DID CHUA ghi tren chuoi (dry) -> 400", no(r, "Không đọc được DID"), show(r));
    const good = tx(h.address, "did_registry::register_did", didArgs);
    r = await save(cid1, tx(h.address, "did_registry::suspend_own_did", [], { dry: true }));
    check("D3 B8-T7 /did/save: giao dich goi ham khac -> 400", no(r, "gọi hàm"), show(r));
    r = await save(cid1, tx(other.address, "did_registry::register_did", [hexOf(other.did), hexOf(cidOf()), rnd()]));
    check("D4 B8-T6 /did/save: giao dich cua nguoi khac -> 400", no(r, "Người gửi"), show(r));
    chain.resetCalls();
    r = await save(cid1, good);
    check("D5 S-04 /did/save: giao dich dung (dia chi chuoi in rut gon) -> 201", r.status === 201, show(r));
    check("D5b DEM: ghi DID doc giao dich tu chuoi DUNG 1 lan (by_hash)", callOf("by_hash") === 1, `by_hash=${callOf("by_hash")}`);
    r = await save(cid1, good);
    check("D5c /did/save lan hai cung DID -> 409", st(r, 409, "DID này đã được ghi nhận"), show(r));
  }
  {
    const u = await mkHolder({ chainDid: false });
    const pk = u.acct.publicKey.toUint8Array(), other = await mkHolder();
    const oldDoc = didDoc(u.did, pk, "hex"), c0 = cidOf();
    let r = await call("POST", "/did/save", { did: u.did, documentCid: c0, documentHash: sha3(oldDoc), docJson: oldDoc, txHash: tx(u.address, "did_registry::register_did", [hexOf(u.did), hexOf(c0), sha3(oldDoc)]) }, u.token);
    check("D6 tien de /did/update: DID ban cu (publicKeyHex) luu 201", r.status === 201, show(r));
    const mk = (n) => didDoc(u.did, pk, "multibase", { "vnu:profile": { name: "Don vi kiem thu", role: "issuer", grantedBy: "0x" + "ab".repeat(32), grantedByRole: "admin", grantedAt: 1796480179, roleVersion: n }, "@context": [...didDoc(u.did, pk)["@context"], { vnu: "https://vnu.edu.vn/ns/did#" }] });
    const docA = mk(1), cidA = cidOf();
    const upd = (doc, cid, expected, txHash) => call("POST", "/did/update", { did: u.did, documentCid: cid, documentHash: sha3(doc), docJson: doc, txHash, expectedVersion: expected }, u.token);
    const argsA = [hexOf(cidA), sha3(docA), "1"];
    r = await upd(docA, cidA, 1, tx(u.address, "did_registry::suspend_own_did", [], { dry: true }));
    check("D7 /did/update: giao dich goi ham khac -> 400", no(r, "gọi hàm"), show(r));
    r = await upd(docA, cidA, 1, tx(other.address, "did_registry::update_did_document", argsA, { dry: true }));
    check("D8 /did/update: giao dich cua nguoi khac -> 400", no(r, "Người gửi"), show(r));
    r = await upd(docA, cidA, 2, tx(u.address, "did_registry::update_did_document", argsA, { dry: true }));
    check("D9 /did/update: expectedVersion khai (2) khac gia tri trong giao dich (1) -> 400 tham so 3", no(r, "Tham số thứ 3"), show(r));
    r = await upd(docA, cidA, 1, tx(u.address, "did_registry::update_did_document", argsA, { dry: true }));
    check("D10 /did/update: giao dich dung nhung chuoi CHUA ghi phien ban moi (dry) -> 400", no(r, "Chuỗi chưa ghi phiên bản mới"), show(r));
    const txA = tx(u.address, "did_registry::update_did_document", argsA);
    r = await upd(docA, cidA, 1, txA);
    check("D11 /did/update: giao dich dung, chuoi len version 2 -> 200, chi muc version 2, khoa Multikey",
      r.status === 200 && dig(r)?.version === 2 && dig(r).document_cid === cidA && dig(r).doc_json?.verificationMethod?.[0]?.type === "Multikey", `${show(r)} v=${dig(r)?.version}`);
    r = await upd(docA, cidA, 1, txA);
    check("D12 /did/update: phat lai CUNG giao dich -> 409", st(r, 409, "đã được cập nhật bởi giao dịch khác"), show(r));
    const docB = mk(2), cidB = cidOf(), docC = mk(3), cidC = cidOf();
    const txB = tx(u.address, "did_registry::update_did_document", [hexOf(cidB), sha3(docB), "2"]);
    tx(u.address, "did_registry::update_did_document", [hexOf(cidC), sha3(docC), "3"]);
    r = await upd(docB, cidB, 2, txB);
    check("D13 /did/update: giao dich cu khi chuoi da co ban moi hon -> 409, khong ghi de", st(r, 409, "đã được cập nhật bởi giao dịch khác"), show(r));
    const docD = mk(4), cidD = cidOf(), argsD = [hexOf(cidD), sha3(docD), "4"];
    chain.state.failViews.add("get_did");
    r = await upd(docD, cidD, 4, tx(u.address, "did_registry::update_did_document", argsD, { dry: true }));
    chain.state.failViews.delete("get_did");
    check("D14 /did/update: get_did loi -> 400 'Khong doc duoc DID', khong ghi", r.status === 400 && errOf(r) === "Không đọc được DID này trên chuỗi — không thể đối chiếu bản cập nhật", show(r));
    // Giao dich cap nhat that (version 5) roi DID bi tu tam ngung: giao dich dung nhung DID khong con hoat dong.
    const txD = tx(u.address, "did_registry::update_did_document", argsD);
    tx(u.address, "did_registry::suspend_own_did", []);
    r = await upd(docD, cidD, 4, txD);
    check("D15 /did/update: DID tren chuoi dang suspended -> 400 dung trang thai", r.status === 400 && errOf(r) === 'DID trên chuỗi đang ở trạng thái "suspended"', show(r));
    tx(u.address, "did_registry::reactivate_own_did", []);
  }

  // ===== A. QUYEN HAN (root la VI DON) =====
  const adm1 = await mkAdmin(), adm2 = await mkAdmin(), adm3 = await mkAdmin();
  const x = await mkHolder(), y = await mkHolder();
  {
    let r = await call("POST", "/admin/authority/admins", { address: x.address, txHash: tx(R0A, "authority::grant_admin", [x.address], { dry: true }) }, adm1.token);
    check("A1 admin (khong phai root) goi tuyen hoi dong cap admin -> 403", st(r, 403, "Chỉ thành viên hội đồng"), show(r));
    r = await call("POST", "/admin/authority/admins", { address: x.address, txHash: tx(R0A, "authority::grant_admin", [y.address], { dry: true }) }, root0.token);
    check("A2 S-02 grant_admin dung cho dia chi khac -> 400 tham so 1", no(r, "Tham số thứ 1"), show(r));
    const approve = tx(adm1.address, "authority::approve_issuer", [x.address, "1", "0x", "0x", "0"], { dry: true });
    r = await call("POST", "/admin/authority/issuers", { address: y.address, vcTypeMask: 1, expiresAt: 0, txHash: approve }, adm1.token);
    check("A3 S-02 approve_issuer dung cho dia chi khac -> 400 tham so 1", no(r, "Tham số thứ 1"), show(r));
    r = await call("POST", "/admin/authority/issuers", { address: x.address, vcTypeMask: 2, expiresAt: 0, txHash: approve }, adm1.token);
    check("A4 S-02 approve_issuer khai mat na khac giao dich -> 400 tham so 2", no(r, "Tham số thứ 2"), show(r));
    const exp = Math.floor(Date.now() / 1000) + 86400 * 30;
    r = await call("POST", "/admin/authority/issuers", { address: x.address, vcTypeMask: 1, expiresAt: exp, txHash: approve }, adm1.token);
    check("A5 S-02 approve_issuer khai han khac giao dich (0) -> 400 tham so 5", no(r, "Tham số thứ 5"), show(r));
    r = await call("POST", "/admin/authority/issuers", { address: x.address, vcTypeMask: 1, expiresAt: 0, txHash: approve }, adm1.token);
    check("A6 giao dich dung nhung chuoi CHUA ghi (dry) -> 409 (hoi lai trang thai hien tai)", st(r, 409, "giao dịch đã cũ"), show(r));
    const approveX = tx(adm1.address, "authority::approve_issuer", [x.address, "1", "0x", "0x", "0"]);
    chain.resetCalls();
    r = await call("POST", "/admin/authority/issuers", { address: x.address, vcTypeMask: 1, expiresAt: 0, txHash: approveX }, adm1.token);
    check("A7 approve_issuer dung dia chi + mat na + han -> 201, chi muc issuer", r.status === 201 && dig(r)?.appRole === "issuer", show(r));
    check("A7b DEM: ghi quyen doc giao dich tu chuoi DUNG 1 lan (by_hash)", callOf("by_hash") === 1, `by_hash=${callOf("by_hash")} ${names()}`);
    r = await call("POST", "/admin/authority/issuers", { address: y.address, vcTypeMask: 33, expiresAt: 0, txHash: approveX }, adm1.token);
    // Doi dac ta 145.35 (muc 5/6): 403 "khong thuoc hoi dong" o MOI cho dung dung cau cua council() (truoc: "Chỉ root_admin (hội đồng) trên chuỗi ...").
    check("A8 cap bit uy quyen (mask 33) chi hoi dong: admin -> 403 cau council()", st(r, 403, "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác này"), show(r));

    const revokeTx = (code) => tx(adm1.address, "authority::revoke_issuer", [x.address, code], { dry: true });
    const stat = (body, token = adm1.token) => call("POST", `/admin/authority/issuers/${x.address}/status`, body, token);
    r = await stat({ status: "revoked", reason: "kiem thu", txHash: revokeTx(3) });
    check("A9 truong `reason` chu da bo -> 400 truong la", no(r, "unknown field"), show(r));
    r = await stat({ status: "revoked", txHash: revokeTx(3) });
    check("A10 thieu reasonCode -> 400", no(r, "Thiếu reasonCode"), show(r));
    r = await stat({ status: "revoked", reasonCode: 9, txHash: revokeTx(3) });
    check("A11 reasonCode 9 -> 400 (0..8)", no(r, "0..8"), show(r));
    r = await stat({ status: "revoked", reasonCode: "3", txHash: revokeTx(3) });
    check("A12 reasonCode dang chuoi \"3\" -> 400", no(r, "0..8"), show(r));
    r = await stat({ status: "revoked", reasonCode: 4, txHash: revokeTx(3) });
    check("A13 reasonCode khai (4) khac giao dich (3) -> 400 tham so 2", no(r, "Tham số thứ 2"), show(r));
    const rvx = tx(adm1.address, "authority::revoke_issuer", [x.address, 3]);
    r = await stat({ status: "revoked", reasonCode: 3, txHash: rvx });
    check("A14 thu hoi issuer bang giao dich dung (ma 3) -> 200, chi muc ha ve holder", r.status === 200 && dig(r)?.appRole === "holder", show(r));
    r = await call("POST", "/admin/authority/issuers", { address: x.address, vcTypeMask: 1, expiresAt: 0, txHash: tx(adm1.address, "authority::approve_issuer", [x.address, "1", "0x", "0x", "0"]) }, adm1.token);
    check("A15 cap lai issuer -> 201", r.status === 201, show(r));
    r = await stat({ status: "revoked", reasonCode: 3, txHash: rvx });
    check("A16 V2 phat lai revoke_issuer CU sau khi cap lai -> 409 'giao dich da cu'", st(r, 409, "giao dịch đã cũ"), show(r));
    r = await stat({ status: "suspended", reasonCode: 1, txHash: tx(adm1.address, "authority::suspend_issuer", [x.address, 1]) });
    check("A17 tam ngung issuer -> 200", r.status === 200, show(r));
    r = await stat({ status: "active", reasonCode: 0, txHash: tx(adm1.address, "authority::reactivate_issuer", [x.address, 0]) });
    check("A18 kich hoat lai issuer -> 200", r.status === 200, show(r));
    // Hop dong chi cho gia han vai tro CO HAN va han moi phai lon hon han cu (authority::renew_issuer): dung don vi z cap voi han 30 ngay.
    const z = await mkHolder(), now = Math.floor(Date.now() / 1000), expZ = now + 86400 * 30, exp2 = now + 86400 * 365;
    approveIssuer(z.address, 1, expZ);
    const renew = (e, txHash, addr = z.address) => call("POST", `/admin/authority/issuers/${addr}/renew`, { expiresAt: e, txHash }, adm1.token);
    r = await renew(exp2, tx(adm1.address, "authority::renew_issuer", [z.address, String(exp2 + 5)], { dry: true }));
    check("A19 renew_issuer khai han khac giao dich -> 400 tham so 2", no(r, "Tham số thứ 2"), show(r));
    r = await renew(exp2, tx(adm1.address, "authority::renew_issuer", [z.address, String(exp2)], { dry: true }));
    check("A19b giao dich dung nhung chuoi CHUA gia han (dry) -> 409 'giao dich da cu'", st(r, 409, "giao dịch đã cũ"), show(r));
    chain.resetCalls();
    r = await renew(exp2, tx(adm1.address, "authority::renew_issuer", [z.address, String(exp2)]));
    check("A20 renew_issuer dung han -> 200", r.status === 200, show(r));
    check("A20b DEM: gia han doc giao dich tu chuoi DUNG 1 lan (by_hash)", callOf("by_hash") === 1, `by_hash=${callOf("by_hash")}`);
    r = await renew(now - 5, rnd());
    check("A21 han o qua khu -> 400 (khong cham chuoi)", no(r, "tương lai"), show(r));
    r = await renew(exp2, tx(adm1.address, "authority::renew_issuer", [x.address, String(exp2)]), x.address);
    check("A22 vai tro VINH VIEN (han 0) khong gia han duoc: hop dong tu choi -> 400 'that bai tren chuoi'", no(r, "Giao dịch thất bại trên chuỗi"), show(r));
  }
  {
    const t = adm2;
    const sa = (addr, body, token) => call("POST", `/admin/authority/admins/${addr}/status`, body, token);
    let r = await sa(adm1.address, { status: "suspended", reasonCode: 2, txHash: rnd() }, adm1.token);
    check("A30 admin tu tam ngung chinh minh -> 400", no(r, "Không thể tự đổi trạng thái"), show(r));
    r = await sa(t.address, { status: "suspended", reasonCode: 2, txHash: tx(adm1.address, "authority::suspend_admin", [t.address, 2], { dry: true }) }, adm1.token);
    check("A31 admin tam ngung admin khac nhung chuoi CHUA ghi (dry) -> 409", st(r, 409, "giao dịch đã cũ"), show(r));
    const sx = tx(adm1.address, "authority::suspend_admin", [t.address, 2]);
    r = await sa(t.address, { status: "suspended", reasonCode: 2, txHash: sx });
    check("A32 khong dang nhap -> 401", r.status === 401, show(r));
    r = await sa(t.address, { status: "suspended", reasonCode: 2, txHash: sx }, adm1.token);
    check("A33 suspend_admin boi admin khac (1 chu ky) -> 200, chi muc ha ve holder", r.status === 200 && dig(r)?.appRole === "holder", show(r));
    r = await call("GET", "/admin/overview", null, t.token);
    check("A34 admin bi tam ngung mat quyen truy cap quan tri ngay (chuoi la nguon su that) -> 403", r.status === 403, show(r));
    r = await sa(t.address, { status: "active", reasonCode: 0, txHash: tx(R0A, "authority::reactivate_admin", [t.address, 0], { dry: true }) }, adm1.token);
    check("A35 kich hoat lai admin la viec cua root: admin goi -> 403 cau council()", st(r, 403, "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác này"), show(r));
    r = await sa(t.address, { status: "revoked", reasonCode: 0, txHash: rnd() }, adm1.token);
    check("A36 thu hoi admin la viec cua root: admin goi -> 403 cau council()", st(r, 403, "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác này"), show(r));
    r = await sa(t.address, { status: "active", reasonCode: 0, txHash: tx(R0A, "authority::reactivate_admin", [t.address, 0]) }, root0.token);
    check("A37 root (vi don) kich hoat lai admin -> 200, chi muc tro lai admin", r.status === 200 && dig(r)?.appRole === "admin", show(r));
    r = await sa(adm3.address, { status: "revoked", reasonCode: 1, txHash: tx(R0A, "authority::revoke_admin", [adm3.address, 1]) }, root0.token);
    check("A38 root thu hoi admin -> 200", r.status === 200 && dig(r)?.appRole === "holder", show(r));
    r = await sa(adm1.address, { status: "revoked", reasonCode: 9, txHash: rnd() }, root0.token);
    check("A39 reasonCode 9 -> 400", no(r, "0..8"), show(r));
    r = await sa(adm1.address, { status: "paused", reasonCode: 1, txHash: rnd() }, root0.token);
    check("A40 status la -> 400", no(r, "suspended, active hoặc revoked"), show(r));
    r = await call("POST", "/admin/authority/admins", { address: x.address, txHash: rnd() }, x.token);
    check("A41 root la vi don: holder goi tuyen hoi dong -> 403", r.status === 403, show(r));
    r = await call("GET", "/admin/authority/root", null, adm1.token);
    check("A42 GET /admin/authority/root khi root la vi don: owners/threshold null, isOwner false", r.status === 200 && dig(r)?.owners === null && dig(r)?.threshold === null && dig(r)?.isOwner === false && dig(r)?.root === norm(R0A), JSON.stringify(dig(r)));
    r = await call("GET", "/admin/authority/root", null, root0.token);
    check("A43 ... root (vi don): isOwner true, callerIsRoot true", dig(r)?.isOwner === true && dig(r)?.callerIsRoot === true, JSON.stringify(dig(r)));
    const nad = await mkHolder();
    r = await call("POST", "/admin/authority/admins", { address: nad.address, txHash: tx(R0A, "authority::grant_admin", [nad.address]) }, root0.token);
    check("A44 root (vi don) cap admin qua tuyen hoi dong -> 201", r.status === 201 && dig(r)?.appRole === "admin", show(r));
  }

  // ===== B. CAP LO 2 BUOC =====
  const issuer = await mkIssuer(3), issuer2 = await mkIssuer(1);
  const hA = await mkHolder(), hB = await mkHolder();
  const batches = [];
  {
    let r = await call("GET", "/issuer/status-list/next", null, issuer.token);
    check("B0 /status-list/next khi chua cap: nextIndex 0 (doc tu chuoi)", r.status === 200 && dig(r)?.nextIndex === 0, show(r));
    r = await call("GET", "/issuer/status-list/next?count=3", null, issuer.token);
    check("B0b /status-list/next nhan tham so la (kieu /free?count=) -> 400", r.status === 400, show(r));
    r = await call("GET", "/issuer/status-list/free?count=3", null, issuer.token);
    check("B0c tuyen cu /status-list/free da bo -> 404", r.status === 404, show(r));
    r = await call("POST", "/issuer/credentials", {}, issuer.token);
    check("B0d tuyen cu POST /issuer/credentials da bo -> 404", r.status === 404, show(r));

    const b = buildBatch(issuer, hA, 0, 3);
    r = await register(b, tx(issuer.address, "did_registry::suspend_own_did", [], { dry: true }));
    check("B1 dang ky lo bang giao dich sai ham (suspend_own_did) -> 400", no(r, "gọi hàm"), show(r));
    r = await register(b, tx(issuer2.address, "vc_anchor::anchor_batch", [b.root, "1", "0", "3"], { dry: true }));
    check("B2 dang ky lo bang giao dich cua nguoi khac -> 400", no(r, "Người gửi"), show(r));
    r = await register(b, tx(issuer.address, "vc_anchor::anchor_batch", [rnd(), "1", "0", "3"], { dry: true }));
    check("B3 S-02 goc Merkle lech -> 400 tham so 1", no(r, "Tham số thứ 1"), show(r));
    r = await register(b, tx(issuer.address, "vc_anchor::anchor_batch", [b.root, "2", "0", "3"], { dry: true }));
    check("B4 S-02 loai van bang lech -> 400 tham so 2", no(r, "Tham số thứ 2"), show(r));
    r = await register(b, tx(issuer.address, "vc_anchor::anchor_batch", [b.root, "1", "0", "4"], { dry: true }));
    check("B5 S-02 so luong lech -> 400 tham so 4", no(r, "Tham số thứ 4"), show(r));
    r = await register(b, tx(issuer.address, "vc_anchor::anchor_batch", [b.root, "1", "0", "3"], { dry: true }));
    check("B6 giao dich dung nhung chuoi CHUA co goc (dry) -> 409", st(r, 409, "chưa có gốc Merkle"), show(r));
    const forged = (over) => tx(issuer.address, "vc_anchor::anchor_batch", [b.root, "1", "0", "3"], { dry: true, events: [{ type: `${C}::vc_anchor::VCBatchAnchoredEvent`, data: { root: b.root, issuer: issuer.address, vc_type: "1", start: "0", count: "3", at: "1", ...over } }] });
    r = await register(b, forged({ count: "2" }));
    check("B7 su kien neo (count 2) lech dang ky -> 400", no(r, "Sự kiện neo"), show(r));
    r = await register(b, forged({ start: "1" }));
    check("B8 su kien neo (start 1) lech -> 400", no(r, "Sự kiện neo"), show(r));
    r = await register(b, rnd());
    check("B9 giao dich khong ton tai tren chuoi -> 400", no(r, "Không tìm thấy giao dịch"), show(r));
    for (const [mut, why, label] of [
      [(d) => { d.count = 0; }, "1..1024", "count 0"], [(d) => { d.count = 1025; }, "1..1024", "count 1025"], [(d) => { delete d.start; }, "start", "thieu start"],
      [(d) => { d.start = 131070; d.count = 5; }, "131072", "start + count vuot 131072"], [(d) => { d.extra = 1; }, "unknown field", "truong la"],
      [(d) => { d.root = "0x12"; }, "root", "root sai dang"],
    ]) { r = await register(b, anchorTx(b, { dry: true }), mut); check(`B10 than dang ky lo hong (${label}) -> 400`, no(r, why), show(r)); }
    r = await call("POST", "/issuer/batches", regBody(b, rnd()), hA.token);
    check("B11 nguoi hoc (khong phai issuer) dang ky lo -> 403", r.status === 403, show(r));
    r = await call("POST", "/issuer/batches", regBody(b, rnd()));
    check("B12 khong dang nhap -> 401", r.status === 401, show(r));
  }
  let b3;
  {
    chain.resetCalls();
    const out = await issue(issuer, hA, 3);
    b3 = out.b;
    check("B13 dang ky lo 3 (start 0, count 3) khop giao dich + su kien + chuoi -> 201", out.reg.status === 201 && dig(out.reg)?.root === b3.root && dig(out.reg)?.start === 0 && dig(out.reg)?.count === 3, show(out.reg));
    check("B13b DEM: dang ky lo doc giao dich tu chuoi DUNG 1 lan (by_hash), get_root 1 lan", callOf("by_hash") === 1 && callOf("get_root") === 1, `by_hash=${callOf("by_hash")} get_root=${callOf("get_root")} ${names()}`);
    check("B14 tai phong bi lo 3 -> 201, inserted 3", out.ups.length === 1 && out.ups[0].status === 201 && dig(out.ups[0])?.inserted === 3, show(out.ups[0]));
    let r = await call("GET", "/issuer/status-list/next", null, issuer.token);
    check("B15 /status-list/next sau lo 3: nextIndex 3 (chuoi: start + count)", dig(r)?.nextIndex === 3, show(r));
    r = await register(b3, anchorTx(b3, { dry: true }));
    check("B16 dang ky lai goc da co -> 409 'da duoc ghi nhan'", st(r, 409, "Gốc Merkle này đã được ghi nhận"), show(r));
    const up = (b, body, token = issuer.token) => call("POST", `/issuer/batches/${b.root}/items`, body, token);
    r = await up(b3, itemsOf(b3));
    check("B17 tai LAI cung (root, chi so, vcId, contentHash) -> 200 khong doi (unchanged 3)", r.status === 200 && dig(r)?.inserted === 0 && dig(r)?.unchanged === 3, show(r));
    // vcId da dung o lo khac voi noi dung khac -> 409
    const dupId = buildBatch(issuer, hA, 3, 1, { tweakDoc: (i, d) => { d.id = b3.vcIds[0]; return d; } });
    await register(dupId, anchorTx(dupId));
    r = await up(dupId, itemsOf(dupId));
    check("B18 vcId da tai o lo khac voi noi dung khac -> 409 'VC nay da duoc ghi nhan'", st(r, 409, "VC này đã được ghi nhận"), show(r));
    r = await up(b3, { items: [] });
    check("B19 tai danh sach rong -> 400 'cần 1..128'", no(r, "1..128"), show(r));
    r = await up(b3, { items: Array.from({ length: 129 }, () => b3.items[0]) });
    check("B20 tai 129 muc -> 400 'cần 1..128'", no(r, "1..128"), show(r));
    const oor = itemsOf(b3, 0, 1); oor.items[0].statusIndex = 3;
    r = await up(b3, oor);
    check("B21 chi so ngoai dai [0,3) cua lo -> 400 'nam ngoai dai'", no(r, "nằm ngoài dải"), show(r));
    const dupIdx = itemsOf(b3, 0, 2); dupIdx.items[1].statusIndex = dupIdx.items[0].statusIndex;
    r = await up(b3, dupIdx);
    check("B22 hai muc cung chi so trong mot yeu cau -> 400 'trung lap'", no(r, "trùng lặp"), show(r));
    const badProof = itemsOf(b3, 0, 1); badProof.items[0].merkleProof = [rnd()];
    r = await up(b3, badProof);
    check("B23 bang chung Merkle sai -> 400 'khong dan toi goc'", no(r, "không dẫn tới gốc"), show(r));
    const badEnv = itemsOf(b3, 0, 1); badEnv.items[0].envelope.aad = "vnu-vc:" + rnd();
    r = await up(b3, badEnv);
    check("B24 phong bi sai aad -> 400", r.status === 400, show(r));
    const extra = itemsOf(b3, 0, 1); extra.items[0].onChainVcId = "0x1";
    r = await up(b3, extra);
    check("B25 muc co truong cu (onChainVcId) -> 400 truong la", no(r, "unknown field"), show(r));
    r = await up(b3, itemsOf(b3), issuer2.token);
    check("B26 lo cua issuer khac -> 404 (khong lo ton tai)", r.status === 404, show(r));
    r = await up({ root: rnd() }, itemsOf(b3));
    check("B27 goc chua dang ky -> 404", r.status === 404, show(r));
    const chk = await call("POST", `/issuer/batches/${b3.root}/items/check`, { items: [...itemsOf(b3, 0, 2).items, { ...b3.items[2], statusIndex: 9 }] }, issuer.token);
    check("B28 /items/check gom MOI loi: ok false, 1 van de o muc 2, unchanged 2", chk.status === 200 && dig(chk)?.ok === false && dig(chk)?.problems?.length === 1 && dig(chk).problems[0].index === 2 && dig(chk).unchanged === 2, JSON.stringify(dig(chk)));
    const chk2 = await call("POST", `/issuer/batches/${b3.root}/items/check`, itemsOf(b3), issuer.token);
    check("B29 /items/check muc da tai: ok true, unchanged 3, new 0", dig(chk2)?.ok === true && dig(chk2)?.unchanged === 3 && dig(chk2)?.new === 0, JSON.stringify(dig(chk2)));
    batches.push(b3);

    // lo tai thieu: dang ky 5 nhung moi tai 3
    const part = buildBatch(issuer, hA, 4, 5);
    await register(part, anchorTx(part));
    const half = await up(part, itemsOf(part, 0, 3));
    r = await call("GET", "/issuer/batches", null, issuer.token);
    const row = dig(r)?.items?.find((g) => g.merkleRoot === part.root);
    check("B30 danh sach lo hien received 3 / count 5 (lo tai thieu)", half.status === 201 && row?.received === 3 && row?.count === 5 && row?.start === 4, JSON.stringify(row));
    const rest = await up(part, itemsOf(part, 3, 5));
    check("B31 tai not phan con lai -> 201, inserted 2", rest.status === 201 && dig(rest)?.inserted === 2, show(rest));
    batches.push(part);
  }
  {
    // lo 1024 (M2): chia 8 cum 128
    const t0 = performance.now();
    const next0 = await nextOf(issuer);
    const out = await issue(issuer, hB, 1024);
    check("B40 lo 1024 van bang: dang ky 201 + 8 cum tai 201, tong inserted 1024", out.reg.status === 201 && out.ups.length === 8 && upOk(out.ups) && out.ups.reduce((s, u) => s + dig(u).inserted, 0) === 1024, `${show(out.reg)} cum=${out.ups.map((u) => u.status)}`);
    let r = await nextOf(issuer);
    check("B41 sau lo 1024: nextIndex = start + 1024 (doc tu chuoi)", r === next0 + 1024, `${next0} -> ${r}`);
    batches.push(out.b);
    const list = await call("GET", `/issuer/credentials?merkleRoot=${out.b.root}&limit=100`, null, issuer.token);
    check("B42 danh sach van bang theo goc: 100 dong (tran trang), moi dong effective.status active theo chuoi", list.status === 200 && dig(list)?.length === 100 && dig(list).every((c) => c.effective?.status === "active" && c.effective?.source === "chain"), `${show(list)} ${Math.round(performance.now() - t0)}ms`);
    const over = buildBatch(issuer, hB, next0 + 1024, 1);
    r = await register(over, rnd(), (d) => { d.count = 1025; });
    check("B43 dang ky 1025 -> 400 truoc khi cham chuoi", no(r, "1..1024"), show(r));
    const wrong = buildBatch(issuer, hB, next0 + 1024, 1);
    r = await register(wrong, tx(issuer.address, "vc_anchor::anchor_batch", [wrong.root, "1", String(next0 + 1024 + 5), "1"], { dry: true }));
    check("B44 giao dich neo start sai (khong bang next_index) bi chuoi tu choi -> 400 'that bai tren chuoi'", no(r, "Giao dịch thất bại trên chuỗi"), show(r));
  }

  // ===== C. DOI TRANG THAI VAN BANG =====
  {
    const o = await issue(issuer, hA, 6);
    const [v0, v1, v2, v3, v4, v5] = o.b.vcIds, [i0, i1, i2, i3, i4, i5] = o.b.indices;
    const I = issuer.address;
    const rev = (id, body, token = issuer.token) => call("POST", `/issuer/credentials/${encodeURIComponent(id)}/revoke`, body, token);
    const sus = (id, body, token = issuer.token) => call("POST", `/issuer/credentials/${encodeURIComponent(id)}/suspend`, body, token);
    const eff = async (id) => dig(await call("GET", `/issuer/credentials/${encodeURIComponent(id)}`, null, issuer.token))?.effective?.status;
    let r = await rev(v0, { reasonCode: 1, txHash: tx(I, "status_list::suspend_one", [I, String(i0), 1], { dry: true }) });
    check("C1 thu hoi bang giao dich sai ham (suspend_one) -> 400", no(r, "gọi hàm"), show(r));
    r = await rev(v0, { reasonCode: 1, txHash: tx(I, "status_list::revoke_one", [I, String(i1), 1], { dry: true }) });
    check("C2 S-02 chi so lech van bang -> 400 tham so 2", no(r, "Tham số thứ 2"), show(r));
    r = await rev(v0, { reasonCode: 2, txHash: tx(I, "status_list::revoke_one", [I, String(i0), 1], { dry: true }) });
    check("C3 S-02 ma ly do lech (khai 2, giao dich 1) -> 400 tham so 3", no(r, "Tham số thứ 3"), show(r));
    r = await rev(v0, { reason: "x", reasonCode: 1, txHash: rnd() });
    check("C4 truong `reason` chu -> 400 truong la", no(r, "unknown field"), show(r));
    r = await rev(v0, { txHash: rnd() });
    check("C5 thieu reasonCode -> 400", no(r, "Thiếu reasonCode"), show(r));
    r = await rev(v0, { reasonCode: 1, txHash: tx(I, "status_list::revoke_one", [I, String(i0), 1], { dry: true }) });
    check("C6 giao dich dung nhung chuoi CHUA ghi bit (dry) -> 409 'giao dich da cu'", st(r, 409, "giao dịch đã cũ"), show(r));
    check("C6b ... VC van 'active' theo chuoi", (await eff(v0)) === "active");
    chain.resetCalls();
    const t0 = tx(I, "status_list::revoke_one", [I, String(i0), 1]);
    r = await rev(v0, { reasonCode: 1, txHash: t0 });
    check("C7 issuer tu thu hoi van bang bang revoke_one -> 200, status revoked", r.status === 200 && dig(r)?.status === "revoked", show(r));
    check("C7b DEM: doi trang thai doc giao dich DUNG 1 lan (by_hash), get_batch_status 1 lan, khong get_root", callOf("by_hash") === 1 && callOf("get_batch_status") === 1 && callOf("get_root") === 0, `by_hash=${callOf("by_hash")} get_batch_status=${callOf("get_batch_status")} get_root=${callOf("get_root")}`);
    check("C7c ... chuoi la nguon: effective.status 'revoked'", (await eff(v0)) === "revoked");
    r = await rev(v0, { reasonCode: 1, txHash: t0 });
    check("C8 thu hoi lan hai cung van bang -> 409 'da bi thu hoi'", st(r, 409, "đã bị thu hồi"), show(r));
    r = await sus(v1, { reasonCode: 2, txHash: tx(I, "status_list::suspend_one", [I, String(i1), 2]) });
    check("C9 issuer tam ngung -> 200, status suspended", r.status === 200 && dig(r)?.status === "suspended", show(r));
    r = await call("POST", `/issuer/credentials/${encodeURIComponent(v1)}/reinstate`, { reasonCode: 0, txHash: rnd() }, issuer.token);
    check("C10 issuer khong co tuyen kich hoat lai -> 404", r.status === 404, show(r));
    r = await call("POST", `/admin/credentials/${encodeURIComponent(v1)}/reinstate`, { reasonCode: 0, txHash: tx(I, "status_list::reinstate_one", [I, String(i1), 0], { dry: true }) }, issuer.token);
    check("C11 issuer goi tuyen quan tri kich hoat lai -> 403 (khong phai admin/hoi dong)", r.status === 403, show(r));
    r = await call("POST", `/admin/credentials/${encodeURIComponent(v1)}/reinstate`, { reasonCode: 0, txHash: tx(adm1.address, "status_list::reinstate_one", [I, String(i1), 0]) }, adm1.token);
    check("C12 quan tri vien kich hoat lai van bang tam ngung -> 200, status active", r.status === 200 && dig(r)?.status === "active", show(r));
    r = await call("POST", `/admin/credentials/${encodeURIComponent(v2)}/revoke`, { reasonCode: 1, txHash: rnd() }, adm1.token);
    check("C13 quan tri vien thu hoi van bang don vi khac -> 403 'trinh Hoi dong'", st(r, 403, "Quản trị viên không thu hồi được văn bằng của đơn vị khác"), show(r));
    check("C13b ... VC van active", (await eff(v2)) === "active");
    r = await call("POST", `/admin/credentials/${encodeURIComponent(v2)}/suspend`, { reasonCode: 6, txHash: tx(adm1.address, "status_list::suspend_one", [I, String(i2), 6]) }, adm1.token);
    check("C14 quan tri vien TAM NGUNG van bang don vi khac -> 200 (suspended)", r.status === 200 && dig(r)?.status === "suspended", show(r));
    r = await call("POST", `/admin/credentials/${encodeURIComponent(v2)}/reinstate`, { reasonCode: 0, txHash: tx(adm1.address, "status_list::reinstate_one", [I, String(i2), 0]) }, adm1.token);
    check("C14b ... va kich hoat lai -> 200", r.status === 200 && dig(r)?.status === "active", show(r));
    r = await call("POST", `/issuer/credentials/${encodeURIComponent(v3)}/revoke`, { reasonCode: 1, txHash: tx(issuer2.address, "did_registry::suspend_own_did", [], { dry: true }) }, issuer2.token);
    check("C15 don vi khac thu hoi van bang khong phai cua minh -> 403", r.status === 403, show(r));
    const many = (body, token = issuer.token) => call("POST", "/issuer/review/batch", body, token);
    r = await many({ action: "reinstate", vcIds: [v3], reasonCode: 0, txHash: rnd() });
    check("C16 tuyen don vi cap khong nhan 'reinstate' -> 400", no(r, "suspend hoặc revoke"), show(r));
    r = await many({ action: "suspend", vcIds: [v3, v3], reasonCode: 1, txHash: rnd() });
    check("C17 vcIds trung lap -> 400", no(r, "trùng lặp"), show(r));
    r = await many({ action: "suspend", vcIds: [v5, v3, v4], reasonCode: 1, txHash: tx(I, "status_list::suspend_many", [I, [String(i5), String(i3), String(i4)], 1], { dry: true }) });
    check("C18 chi so khong tang dan trong giao dich (hop dong tu choi) -> 400 'that bai tren chuoi'", no(r, "Giao dịch thất bại trên chuỗi"), show(r));
    const tm = tx(I, "status_list::suspend_many", [I, [String(i3), String(i4), String(i5)], 1]);
    r = await many({ action: "suspend", vcIds: [v5, v3, v4], reasonCode: 1, txHash: tm });
    check("C19 tam ngung 3 van bang bang suspend_many (dich vu sap xep tang dan) -> 200 changed 3", r.status === 200 && dig(r)?.changed?.length === 3 && dig(r)?.skipped?.length === 0 && dig(r)?.stale?.length === 0, JSON.stringify(dig(r)));
    const tr = tx(I, "status_list::revoke_many", [I, [String(i0), String(i3)], 4]);
    r = await many({ action: "revoke", vcIds: [v0, v3], reasonCode: 4, txHash: tr });
    check("C20 revoke_many: muc da thu hoi (v0) bi hop dong bo qua -> skipped [v0], changed [v3]", r.status === 200 && JSON.stringify(dig(r)?.skipped) === JSON.stringify([v0]) && JSON.stringify(dig(r)?.changed) === JSON.stringify([v3]), JSON.stringify(dig(r)));
    // Phat lai (V2): kich hoat lai v4, v5 bang admin roi gui lai giao dich tm (suspend_many) cu -> chuoi khong con 'suspended' -> 409.
    r = await call("POST", "/admin/credentials/batch", { action: "reinstate", vcIds: [v4, v5], reasonCode: 0, txHash: tx(adm1.address, "status_list::reinstate_many", [I, [String(i4), String(i5)], 0]) }, adm1.token);
    check("C21 admin kich hoat lai 2 van bang bang reinstate_many -> 200 changed 2", r.status === 200 && dig(r)?.changed?.length === 2, JSON.stringify(dig(r)));
    r = await many({ action: "suspend", vcIds: [v5, v3, v4], reasonCode: 1, txHash: tm });
    check("C22 V2 phat lai giao dich suspend_many CU khi chuoi da doi (v3 thu hoi, v4 v5 active) -> 409 'giao dich da cu'", st(r, 409, "giao dịch đã cũ"), show(r));
    // Mot van bang: dung *_one. tam ngung -> kich hoat lai -> phat lai giao dich tam ngung.
    const ts = tx(I, "status_list::suspend_one", [I, String(i5), 1]);
    r = await sus(v5, { reasonCode: 1, txHash: ts });
    check("C23 suspend_one v5 -> 200 suspended", r.status === 200 && dig(r)?.status === "suspended", show(r));
    await call("POST", `/admin/credentials/${encodeURIComponent(v5)}/reinstate`, { reasonCode: 0, txHash: tx(adm1.address, "status_list::reinstate_one", [I, String(i5), 0]) }, adm1.token);
    r = await sus(v5, { reasonCode: 1, txHash: ts });
    check("C24 V2 phat lai giao dich suspend_one CU khi chuoi da 'active' -> 409 'giao dich da cu'", st(r, 409, "giao dịch đã cũ"), show(r));
    r = await many({ action: "suspend", vcIds: [v5], reasonCode: 1, txHash: tx(I, "status_list::suspend_many", [I, [String(i5)], 1], { dry: true }) });
    check("C25 mot van bang trong tuyen nhieu: dich vu doi ham *_one, giao dich *_many -> 400 'goi ham'", no(r, "gọi hàm"), show(r));
    // 145.39: StatusChangedEvent.changed quyet dinh muc nao THUC SU doi. v1 bi thu hoi tren chuoi bang mot giao dich dich vu khong
    // duoc bao (chi muc van 'active'); giao dich revoke_many [v1, v2] sau do chi doi v2 => su kien changed=[i2]. Bo doc su kien thi
    // luat chi muc (vcCanApply) coi v1 la 'changed' (ca hai trung dich tren chuoi), kqua sai: changed [v1, v2].
    await tx(I, "status_list::revoke_one", [I, String(i1), 4]);
    const trm = tx(I, "status_list::revoke_many", [I, [String(i1), String(i2)], 4]);
    r = await many({ action: "revoke", vcIds: [v1, v2], reasonCode: 4, txHash: trm });
    check("C26 revoke_many: v1 da bi thu hoi tren chuoi truoc do (su kien changed=[i2]) -> changed [v2], skipped [v1]", r.status === 200 && JSON.stringify(dig(r)?.changed) === JSON.stringify([v2]) && JSON.stringify(dig(r)?.skipped) === JSON.stringify([v1]), JSON.stringify(dig(r)));
    // 145.39: thu tu kiem "re truoc" cua tuyen mot van bang (409 theo chi muc, TRUOC khi doc giao dich/chuoi): dung cung giao dich lan hai.
    const ts2 = tx(I, "status_list::suspend_one", [I, String(i5), 1]);
    r = await sus(v5, { reasonCode: 1, txHash: ts2 });
    check("C27 v5 (active) tam ngung -> 200 suspended", r.status === 200 && dig(r)?.status === "suspended", show(r));
    r = await sus(v5, { reasonCode: 1, txHash: ts2 });
    check("C28 tam ngung van bang DANG tam ngung -> 409 'Chi tam ngung duoc VC dang hoat dong'", st(r, 409, "Chỉ tạm ngưng được VC đang hoạt động"), show(r));
    r = await call("POST", `/admin/credentials/${encodeURIComponent(v4)}/reinstate`, { reasonCode: 0, txHash: tx(adm1.address, "status_list::reinstate_one", [I, String(i4), 0], { dry: true }) }, adm1.token);
    check("C29 kich hoat lai van bang DANG active -> 409 'Chi kich hoat lai duoc VC dang tam ngung'", st(r, 409, "Chỉ kích hoạt lại được VC đang tạm ngưng"), show(r));
    const o2c = await issue(issuer2, hA, 1);
    r = await many({ action: "suspend", vcIds: [v4, o2c.b.vcIds[0]], reasonCode: 1, txHash: rnd() });
    check("C30 lo gom van bang cua HAI don vi -> 400 'cung mot don vi cap' (truoc khi doc giao dich)", no(r, "cùng một đơn vị cấp"), show(r));
    r = await many({ action: "suspend", vcIds: [v4, v5], reasonCode: 1, txHash: tx(I, "status_list::suspend_many", [I, [String(i4)], 1], { dry: true }) });
    check("C31 S-02 danh sach chi so trong giao dich ([i4]) khac van bang khai ([v4, v5]) -> 400 tham so 2", no(r, "Tham số thứ 2"), show(r));
  }

  // ===== F. CAP LAI (vc_anchor::reissue: 5 tham so, 1 giao dich nguyen tu = neo goc moi + thu hoi chi so cu, ma 5) =====
  const eff2 = async (id) => dig(await call("GET", `/issuer/credentials/${encodeURIComponent(id)}`, null, issuer.token))?.effective?.status;
  {
    const o = await issue(issuer, hA, 3);
    const [f0, f1, f2] = o.b.vcIds, [j0, j1, j2] = o.b.indices, I = issuer.address;
    const nstart = await nextOf(issuer);
    const nb = buildBatch(issuer, hA, nstart, 1);
    const reiss = (id, b, txHash, token = issuer.token) => call("POST", `/issuer/credentials/${encodeURIComponent(id)}/reissue`, { txHash, root: b.root, vcType: b.vcType, item: structuredClone(b.items[0]) }, token);
    const rargs = (b, oldIdx, oldIss = I) => [b.root, String(b.vcType), String(b.start), oldIss, String(oldIdx)];
    const revoked = (i) => chain.world.lists.get(norm(I)).revoked.has(i);
    let r = await reiss(f0, nb, tx(I, "vc_anchor::anchor_batch", [nb.root, "1", String(nb.start), "1"], { dry: true }));
    check("F1 cap lai bang giao dich sai ham (anchor_batch) -> 400 'goi ham'", no(r, "gọi hàm"), show(r));
    const o2 = await issue(issuer2, hA, 1);
    r = await reiss(f0, nb, tx(issuer2.address, "vc_anchor::reissue", rargs(buildBatch(issuer2, hA, await nextOf(issuer2), 1), o2.b.indices[0], issuer2.address), { dry: true }));
    check("F2 cap lai bang giao dich cua nguoi khac -> 400 'Nguoi gui'", no(r, "Người gửi"), show(r));
    r = await reiss(f0, nb, tx(I, "vc_anchor::reissue", rargs(buildBatch(issuer, hA, nstart, 1), j0), { dry: true }));
    check("F3 S-02 goc moi trong giao dich khac goc khai -> 400 tham so 1", no(r, "Tham số thứ 1"), show(r));
    r = await reiss(f0, nb, tx(I, "vc_anchor::reissue", rargs(nb, j1), { dry: true }));
    check("F4 S-02 chi so cu trong giao dich (j1) khac chi so cua van bang cu (j0) -> 400 tham so 5", no(r, "Tham số thứ 5"), show(r));
    r = await reiss(f0, nb, tx(I, "vc_anchor::reissue", rargs(nb, j0), { dry: true }));
    check("F6 giao dich dung nhung chuoi CHUA ghi (dry) -> 409 (hoi lai trang thai hien tai)", r.status === 409, show(r));
    r = await reiss("urn:uuid:" + randomUUID(), nb, tx(I, "vc_anchor::reissue", rargs(nb, j0), { dry: true }));
    check("F7 van bang cu khong ton tai -> 404 (kiem CSDL truoc khi cham chuoi)", r.status === 404, show(r));
    const good = tx(I, "vc_anchor::reissue", rargs(nb, j0));
    // TASK 150.13: get_status loi => 502 (khong phai 409 "chua thu hoi"), KHONG ghi CSDL.
    chain.state.failHttp.add("get_status");
    r = await reiss(f0, nb, good);
    chain.state.failHttp.delete("get_status");
    check("F7b get_status loi => 502 'Khong doc duoc danh sach trang thai'", r.status === 502 && /Không đọc được danh sách trạng thái/.test(show(r)), show(r));
    r = await call("GET", `/issuer/credentials/${encodeURIComponent(nb.vcIds[0])}`, null, issuer.token);
    check("F7c ... khong ghi van bang moi vao CSDL", r.status === 404, show(r));
    chain.resetCalls();
    r = await reiss(f0, nb, good);
    check("F8 cap lai dung -> 201, ban ghi van bang moi", r.status === 201 && JSON.stringify(dig(r)).includes(nb.vcIds[0]), show(r));
    check("F8b DEM: cap lai doc giao dich tu chuoi DUNG 1 lan (by_hash)", callOf("by_hash") === 1, `by_hash=${callOf("by_hash")}`);
    check("F8c chuoi: chi so cu bi thu hoi, chi so moi khong", revoked(j0) && !revoked(nb.start), `${revoked(j0)} ${revoked(nb.start)}`);
    check("F8d van bang cu: effective.status revoked (theo chuoi)", (await eff2(f0)) === "revoked", String(await eff2(f0)));
    r = await reiss(f0, nb, good);
    check("F9 phat lai CUNG giao dich cap lai -> 409 (van bang cu da co ban thay)", r.status === 409, show(r));
    const nb2 = buildBatch(issuer, hA, await nextOf(issuer), 1);
    await call("POST", `/issuer/credentials/${encodeURIComponent(f1)}/revoke`, { reasonCode: 1, txHash: tx(I, "status_list::revoke_one", [I, String(j1), 1]) }, issuer.token);
    r = await reiss(f1, nb2, tx(I, "vc_anchor::reissue", rargs(nb2, j1), { dry: true }));
    check("F10 cap lai van bang DA thu hoi -> 409 (CSDL: khong con active)", r.status === 409, show(r));
    const nb3 = buildBatch(issuer2, hA, await nextOf(issuer2), 1);
    r = await reiss(f2, nb3, tx(issuer2.address, "vc_anchor::reissue", rargs(nb3, j2), { dry: true }), issuer2.token);
    check("F11 issuer khac (khong phai goc/cha) cap lai van bang cua don vi khac -> 403", r.status === 403, show(r));
    check("F11b ... chuoi khong bi cham: chi so j2 van active", !revoked(j2));
    // TASK 150.13: goc moi DA neo (anchor_batch that) nhung chi so cu CHUA thu hoi => 409 dung cau.
    const nbx = buildBatch(issuer, hA, await nextOf(issuer), 1);
    const dryTx = tx(I, "vc_anchor::reissue", rargs(nbx, j2), { dry: true }); // dung truoc khi neo: neo roi thi mo phong reissue bi abort
    tx(I, "vc_anchor::anchor_batch", [nbx.root, String(nbx.vcType), String(nbx.start), "1"]);
    r = await reiss(f2, nbx, dryTx);
    check("F12 chi so cu chua thu hoi => 409 'chua bi thu hoi'", r.status === 409 && /chưa bị thu hồi/.test(show(r)), show(r));
  }

  // ===== G. DID: quan tri (suspend_did / reactivate_did / revoke_did) va chu DID tu khoa =====
  {
    const t = await mkHolder(), t2 = await mkHolder();
    const adm = (a, body, token) => call("POST", `/admin/dids/${a}/status`, body, token);
    const didSt = (a) => chain.world.dids[chain.world.ownerToId.get(norm(a))]?.status;
    let r = await adm(t.address, { status: "suspended", reasonCode: 2, txHash: tx(adm1.address, "did_registry::suspend_own_did", [], { dry: true }) }, adm1.token);
    check("G1 khoa DID bang giao dich sai ham (suspend_own_did) -> 400 'goi ham'", no(r, "gọi hàm"), show(r));
    r = await adm(t.address, { status: "suspended", reasonCode: 2, txHash: tx(adm1.address, "authority::suspend_did", [t2.address, 2], { dry: true }) }, adm1.token);
    check("G2 S-02 DID trong giao dich khac DID khai -> 400 tham so 1", no(r, "Tham số thứ 1"), show(r));
    r = await adm(t.address, { status: "suspended", reasonCode: 2, txHash: tx(adm1.address, "authority::suspend_did", [t.address, 3], { dry: true }) }, adm1.token);
    check("G3 S-02 ma ly do khai (2) khac giao dich (3) -> 400 tham so 2", no(r, "Tham số thứ 2"), show(r));
    r = await adm(t.address, { status: "suspended", reasonCode: 2, txHash: tx(adm2.address, "authority::suspend_did", [t.address, 2], { dry: true }) }, adm1.token);
    check("G4 giao dich cua admin khac nguoi dang goi -> 400 'Nguoi gui'", no(r, "Người gửi"), show(r));
    r = await adm(t.address, { status: "suspended", reasonCode: 2, txHash: tx(adm1.address, "authority::suspend_did", [t.address, 2], { dry: true }) }, adm1.token);
    check("G5 giao dich dung nhung DID tren chuoi CHUA khoa (dry) -> 409 'khong khop thao tac'", st(r, 409, "không khớp thao tác"), show(r));
    r = await adm(t.address, { status: "suspended", reasonCode: 2, txHash: tx(adm1.address, "authority::suspend_did", [t.address, 2], { dry: true }) }, x.token);
    check("G5b nguoi hoc goi tuyen quan tri DID -> 403 (rao quyen truoc xac minh giao dich)", r.status === 403, show(r));
    const sTx = tx(adm1.address, "authority::suspend_did", [t.address, 2]);
    chain.resetCalls();
    r = await adm(t.address, { status: "suspended", reasonCode: 2, txHash: sTx }, adm1.token);
    check("G6 admin khoa DID (suspend_did, ma 2) -> 200, chuoi 'suspended'", r.status === 200 && dig(r)?.status === "suspended" && didSt(t.address) === 2, show(r) + " chain=" + didSt(t.address));
    check("G6b DEM: doc giao dich tu chuoi DUNG 1 lan (by_hash)", callOf("by_hash") === 1, `by_hash=${callOf("by_hash")}`);
    r = await adm(t.address, { status: "active", reasonCode: 0, txHash: tx(adm1.address, "authority::reactivate_did", [t.address, 0]) }, adm1.token);
    check("G7 admin mo lai DID (reactivate_did) -> 200, chuoi 'active'", r.status === 200 && dig(r)?.status === "active" && didSt(t.address) === 1, show(r) + " chain=" + didSt(t.address));
    r = await adm(t.address, { status: "suspended", reasonCode: 2, txHash: sTx }, adm1.token);
    check("G8 V2 phat lai giao dich khoa CU khi DID da 'active' -> 409 'khong khop thao tac'", st(r, 409, "không khớp thao tác"), show(r));
    r = await adm(t.address, { status: "revoked", reasonCode: 4, txHash: tx(adm1.address, "authority::revoke_did", [t.address, 4], { dry: true }) }, adm1.token);
    check("G9 thu hoi DID la viec cua hoi dong/root: admin -> 403 cau council()", st(r, 403, "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác này"), show(r));
    r = await adm(t.address, { status: "revoked", reasonCode: 4, txHash: tx(R0A, "authority::revoke_did", [t.address, 4], { dry: true }) }, root0.token);
    check("G10 root (vi don): giao dich dung nhung DID chua thu hoi (dry) -> 409", st(r, 409, "không khớp thao tác"), show(r));
    r = await adm(t.address, { status: "revoked", reasonCode: 4, txHash: tx(R0A, "authority::revoke_did", [t.address, 4]) }, root0.token);
    check("G11 root (vi don) thu hoi DID (ma 4) -> 200, chuoi 'revoked' (vinh vien)", r.status === 200 && dig(r)?.status === "revoked" && didSt(t.address) === 3, show(r) + " chain=" + didSt(t.address));
    r = await adm(t.address, { status: "active", reasonCode: 0, txHash: tx(adm1.address, "authority::reactivate_did", [t.address, 0], { dry: true }) }, adm1.token);
    check("G12 mo lai DID da thu hoi: hop dong tu choi (vinh vien) -> 400 'that bai tren chuoi', chuoi van 'revoked'", no(r, "thất bại trên chuỗi") && didSt(t.address) === 3, show(r));

    // Chu DID tu khoa / tu mo (did_registry::suspend_own_did / reactivate_own_did, khong tham so)
    const u = await mkHolder({ chainDid: false }), v = await mkHolder();
    {
      const d0 = didDoc(u.did, u.acct.publicKey.toUint8Array()), c0 = cidOf();
      const sv = await call("POST", "/did/save", { did: u.did, documentCid: c0, documentHash: sha3(d0), docJson: d0, txHash: tx(u.address, "did_registry::register_did", [hexOf(u.did), hexOf(c0), sha3(d0)]) }, u.token);
      check("G19 tien de: chu DID ghi DID (chuoi + chi muc) -> 201", sv.status === 201, show(sv));
    }
    const own = (token, body) => call("POST", "/did/self-status", body, token);
    r = await own(u.token, { status: "suspended", txHash: tx(u.address, "did_registry::update_did_document", [hexOf(cidOf()), rnd(), "1"], { dry: true }) });
    check("G20 tu khoa bang giao dich sai ham (update_did_document) -> 400 'goi ham'", no(r, "gọi hàm"), show(r));
    r = await own(u.token, { status: "suspended", txHash: tx(v.address, "did_registry::suspend_own_did", [], { dry: true }) });
    check("G21 tu khoa bang giao dich cua nguoi khac -> 400 'Nguoi gui'", no(r, "Người gửi"), show(r));
    r = await own(u.token, { status: "suspended", txHash: tx(u.address, "did_registry::suspend_own_did", [], { dry: true }) });
    check("G22 giao dich dung nhung chuoi CHUA khoa (dry) -> 409 'khong khop thao tac'", st(r, 409, "không khớp thao tác"), show(r));
    const so = tx(u.address, "did_registry::suspend_own_did", []);
    r = await own(u.token, { status: "suspended", txHash: so });
    check("G23 tu khoa dung -> 200, chuoi 'suspended'", r.status === 200 && didSt(u.address) === 2, show(r) + " chain=" + didSt(u.address));
    r = await own(u.token, { status: "active", txHash: tx(u.address, "did_registry::reactivate_own_did", []) });
    check("G24 tu mo dung -> 200, chuoi 'active'", r.status === 200 && didSt(u.address) === 1, show(r) + " chain=" + didSt(u.address));
    r = await own(u.token, { status: "suspended", txHash: so });
    check("G25 V2 phat lai giao dich tu khoa CU khi DID da 'active' -> 409 (hoi lai trang thai hien tai)", r.status === 409, show(r));
  }

  // ===== V. XAC MINH VP =====
  {
    const hv = await mkHolder({ chainDid: false });
    const docV = didDoc(hv.did, hv.acct.publicKey.toUint8Array()), cidV = cidOf();
    const sv = await call("POST", "/did/save", { did: hv.did, documentCid: cidV, documentHash: sha3(docV), docJson: docV, txHash: tx(hv.address, "did_registry::register_did", [hexOf(hv.did), hexOf(cidV), sha3(docV)]) }, hv.token);
    check("V0 tien de: DID nguoi trinh bay (chuoi + chi muc)", sv.status === 201, show(sv));
    const o = await issue(issuer, hv, 3);
    check("V1 tien de: lo 3 van bang cho nguoi trinh bay", o.reg.status === 201 && upOk(o.ups), show(o.reg));
    const I = issuer.address, [v0, v1] = o.b.docs, [i0, i1] = o.b.indices;
    const mkShare = async (docs) => {
      const vp = plainVp(hv.did, docs, { created: new Date().toISOString() });
      const res = await call("POST", "/holder/presentations", { vpId: "urn:uuid:" + randomUUID(), verifierDid: null, blob: fakeShareBlob(), vpHash: sha3(vp), proofValue: hv.sign(canonical(vp)).replace(/^0x/, ""), challenge: null, ttlSeconds: 3600 }, hv.token);
      return { vp, token: dig(res)?.share?.token, res };
    };
    const stepOf = (rep, name) => dig(rep)?.checks?.find((c) => c.name === name);
    const S5 = "Tất cả chứng chỉ còn hiệu lực", S5b = "Nội dung văn bằng khớp bản neo trên chuỗi";
    const share = await mkShare([v0]);
    check("V2 tao VP cho van bang dang hieu luc -> 201", share.res.status === 201 && !!share.token, show(share.res));
    const verify = (sh, vp = sh.vp) => call("POST", `/verify/share/${sh.token}`, { vp });
    chain.resetCalls();
    let rep = await verify(share);
    const gotRoot = callOf("get_root"), gotBatch = callOf("get_batch_status");
    check("V3 xac minh VP: buoc 'con hieu luc' + 'khop goc Merkle' xanh, overallValid", rep.status === 200 && stepOf(rep, S5)?.passed === true && stepOf(rep, S5b)?.passed === true && dig(rep).overallValid === true, `${rep.status} ${JSON.stringify(dig(rep)?.checks?.map((c) => [c.name, c.passed]))}`);
    check("V3b DEM: xac minh KHONG goi get_root (goc nam trong get_batch_status), get_batch_status DUNG 1 lan", gotRoot === 0 && gotBatch === 1, `get_root=${gotRoot} get_batch_status=${gotBatch} moi=${names()}`);
    tx(I, "status_list::revoke_one", [I, String(i0), 1]);
    rep = await verify(share);
    check("V4 bit thu hoi bat tren chuoi -> buoc 'con hieu luc' DO, status revoked, overallValid false", stepOf(rep, S5)?.passed === false && dig(rep)?.credentials?.[0]?.status === "revoked" && dig(rep)?.overallValid === false, JSON.stringify(dig(rep)?.credentials));
    const share1 = await mkShare([v1]);
    tx(I, "status_list::suspend_one", [I, String(i1), 2]);
    rep = await verify(share1);
    check("V5 bit tam ngung bat -> status suspended, buoc DO", stepOf(rep, S5)?.passed === false && dig(rep)?.credentials?.[0]?.status === "suspended", JSON.stringify(dig(rep)?.credentials));
    tx(adm1.address, "status_list::reinstate_one", [I, String(i1), 0]);
    rep = await verify(share1);
    check("V6 kich hoat lai -> status active, buoc xanh", stepOf(rep, S5)?.passed === true && dig(rep)?.credentials?.[0]?.status === "active", JSON.stringify(dig(rep)?.credentials));
    chain.state.failViews.add("get_batch_status");
    rep = await verify(share1);
    chain.state.failViews.delete("get_batch_status");
    check("V7 get_batch_status loi -> status 'unknown', buoc 'con hieu luc' va 'khop goc' DO (khong bao gio active)",
      stepOf(rep, S5)?.passed === false && dig(rep)?.credentials?.[0]?.status === "unknown" && stepOf(rep, S5b)?.passed === false && dig(rep)?.overallValid === false, JSON.stringify(dig(rep)?.credentials));
    const tampered = structuredClone(share1.vp); tampered.verifiableCredential[0].credentialSubject.degree = "PhD (gia mao)";
    rep = await verify(share1, tampered);
    check("V8 noi dung van bang bi sua -> buoc 'khop goc Merkle' DO, 'con hieu luc' van xanh", stepOf(rep, S5b)?.passed === false && stepOf(rep, S5)?.passed === true && dig(rep)?.overallValid === false, JSON.stringify(dig(rep)?.checks?.map((c) => [c.name, c.passed])));
    const share2 = await mkShare([o.b.docs[2]]);
    tx(adm1.address, "root_hold::suspend_root", [o.b.root, 7]);
    rep = await verify(share2);
    check("V9 goc Merkle bi TAM GIU -> status suspended, held true, buoc DO", dig(rep)?.credentials?.[0]?.status === "suspended" && dig(rep)?.credentials?.[0]?.held === true && stepOf(rep, S5)?.passed === false, JSON.stringify(dig(rep)?.credentials));
    tx(adm1.address, "root_hold::reinstate_root", [o.b.root]);
    const badIdx = await issue(issuer, hv, 1, { tweakDoc: (i, d, idx) => { d.credentialStatus[0].statusListIndex = String(idx + 1); return d; } });
    const control = await issue(issuer, hv, 1);
    const shBad = await mkShare([badIdx.b.docs[0]]), shCtl = await mkShare([control.b.docs[0]]);
    const repBad = await verify(shBad), repCtl = await verify(shCtl);
    check("V10 statusListIndex trong VC != chi so CSDL (proof van hop le) -> buoc 'khop goc Merkle' DO; doi chung xanh", stepOf(repBad, S5b)?.passed === false && stepOf(repCtl, S5b)?.passed === true, `bad=${stepOf(repBad, S5b)?.detail} ctl=${stepOf(repCtl, S5b)?.detail}`);
  }

  // ===== R. DANH SACH QUAN TRI TU CHUOI (R140b) + THONG SO R143 =====
  {
    const ra = (kind, q = "", token = adm1.token) => call("GET", `/admin/roster/${kind}${q}`, null, token);
    let r = await ra("loai-la");
    check("R1 roster kind la -> 404", st(r, 404, "Không có danh sách này"), show(r));
    r = await ra("admins");
    check("R2 admin KHONG xem duoc danh sach admin (chi hoi dong/root) -> 403", st(r, 403, "Chỉ quản trị gốc xem được danh sách quản trị viên"), show(r));
    r = await ra("admins", "", root0.token);
    check("R3 root (vi don) xem duoc danh sach admin -> 200", r.status === 200 && Array.isArray(dig(r)?.items), JSON.stringify(dig(r)).slice(0, 160));
    r = await ra("issuers", "?status=paused");
    check("R4 status la -> 400", no(r, "status: phải là all hoặc một trong"), show(r));
    // sau trang thai khac nhau, dung bang giao dich THAT cua root; 'expired' dung dong ho cua chuoi gia (advance)
    const pa = await mkHolder(), ps = await mkHolder(), pr = await mkHolder(), pe = await mkHolder(), pd = await mkHolder(), P = await mkHolder(), S = await mkHolder();
    approveIssuer(pa.address); approveIssuer(ps.address); approveIssuer(pr.address); approveIssuer(pd.address);
    // 'expired' do DICH VU xet theo dong ho that (han < bay gio): hop dong doi han > gio cua CHUOI, nen luc cap lui gio chuoi gia ve truoc roi tra lai.
    { const keep = chain.world.now, real = Math.floor(Date.now() / 1000); chain.setNow(real - 1000); approveIssuer(pe.address, 1, real - 500); chain.setNow(keep); }
    tx(R0A, "authority::suspend_issuer", [ps.address, 1]); tx(R0A, "authority::revoke_issuer", [pr.address, 2]);
    tx(R0A, "authority::suspend_did", [pd.address, 1]);
    const cidD = hexOf(cidOf());
    tx(R0A, "authority::approve_issuer", [P.address, "33", cidD, rnd(), "0"]);                 // co bit uy quyen (32)
    tx(P.address, "authority::approve_issuer", [S.address, "1", cidD, rnd(), "0"]);           // don vi con
    tx(R0A, "authority::suspend_issuer", [P.address, 1]);                                     // cha bi tam ngung -> con mat quyen theo cha
    await expire();
    r = await ra("issuers", "?status=all&limit=100");
    const by = Object.fromEntries((dig(r)?.items ?? []).map((i) => [i.address, i.status]));
    check("R5 roster 'issuers' tu chuoi: active / suspended / revoked / expired / did_inactive / parent_lost dung tung dia chi",
      r.status === 200 && by[norm(pa.address)] === "active" && by[norm(ps.address)] === "suspended" && by[norm(pr.address)] === "revoked" && by[norm(pe.address)] === "expired"
      && by[norm(pd.address)] === "did_inactive" && by[norm(S.address)] === "parent_lost" && by[norm(P.address)] === "suspended", JSON.stringify(by).slice(0, 400));
    r = await ra("issuers", "?status=expired&limit=100");
    check("R6 loc ?status=expired chi tra cac don vi qua han (co pe)", r.status === 200 && dig(r).items.some((i) => i.address === norm(pe.address)) && dig(r).items.every((i) => i.status === "expired"), JSON.stringify(dig(r)?.counts));
    check("R6b counts theo trang thai: moi loai da tao >= 1", ["active", "suspended", "revoked", "expired", "parent_lost", "did_inactive"].every((k) => dig(r)?.counts?.[k] >= 1), JSON.stringify(dig(r)?.counts));
    r = await ra("dids", "?status=suspended&limit=100");
    check("R7 roster 'dids' loc suspended co DID cua pd", r.status === 200 && dig(r).items.some((i) => i.owner === norm(pd.address) && i.status === "suspended"), show(r));
    // 145.39: tong quan: 'active' = so don vi DANG hoat dong (khong phai tong so); roster xoa dem sau mot yeu cau GHI thanh cong.
    const nActive = Object.values(by).filter((x) => x === "active").length;
    r = await call("GET", "/admin/overview", null, adm1.token);
    const ri = dig(r)?.roster?.issuers;
    check("R7b /admin/overview roster.issuers.active = so don vi 'active' (< tong khi co don vi bi tam ngung/thu hoi)", r.status === 200 && ri?.active === nActive && ri.active < ri.total, JSON.stringify(ri));
    await ra("issuers", "?status=all&limit=100");                          // lam nong dem
    const susp = tx(adm1.address, "authority::suspend_issuer", [pa.address, 1]);      // chuoi da doi, dich vu chua duoc bao
    // TASK 150.14b doi dac ta: chi tuyen doi quyen/DID moi xoa dem (truoc: moi yeu cau ghi, vd. PUT /issuer/majors).
    const paStatus = async () => dig(await ra("issuers", "?status=all&limit=100"))?.items?.find((i) => i.address === norm(pa.address))?.status;
    r = await call("PUT", "/issuer/majors", { majors: [] }, issuer.token);  // ghi KHONG doi quyen
    let paSt = await paStatus();
    check("R7c ghi khong lien quan quyen (majors) thanh cong: roster van tu dem (pa con 'active')", r.status === 200 && paSt === "active", `${r.status} ${paSt}`);
    r = await call("POST", `/admin/authority/issuers/${pa.address}/status`, { status: "suspended", reasonCode: 1, txHash: susp }, adm1.token);
    paSt = await paStatus();
    check("R7d tuyen doi quyen thanh cong: roster doc lai chuoi ngay (pa 'suspended')", r.status === 200 && paSt === "suspended", `${show(r)} ${paSt}`);
    // R143 B5: /issuer/stats roleExpiresAt doc tu get_role (1 loi goi)
    const T = Math.floor(Date.now() / 1000) + 86400 * 20;
    const ie = await newActor(call, chain, { before: (a) => approveIssuer(a, 1, T) });
    chain.resetCalls();
    r = await call("GET", "/issuer/stats", null, ie.token);
    check("R8 R143-B5 /issuer/stats: roleExpiresAt = han tren chuoi, DUNG 1 loi goi get_role", r.status === 200 && dig(r)?.roleExpiresAt === T && callOf("get_role") === 1, `${dig(r)?.roleExpiresAt} get_role=${callOf("get_role")}`);
    r = await call("GET", "/issuer/stats", null, issuer.token);
    check("R9 R143-B5 han 0 tren chuoi (vinh vien) -> roleExpiresAt = 0 (khac null)", r.status === 200 && dig(r)?.roleExpiresAt === 0, `${dig(r)?.roleExpiresAt}`);
    chain.state.failViews.add("get_role");
    r = await call("GET", "/issuer/stats", null, ie.token);
    chain.state.failViews.delete("get_role");
    check("R10 R143-B5 get_role loi (abort) -> 200, roleExpiresAt null, cac so lieu khac van co", r.status === 200 && dig(r)?.roleExpiresAt === null && "unclaimed" in dig(r), show(r));
    chain.state.failHttp.add("get_role");
    r = await call("GET", "/issuer/stats", null, ie.token);
    chain.state.failHttp.delete("get_role");
    check("R11 R143-B5 fullnode 500 cho get_role -> 200, roleExpiresAt null", r.status === 200 && dig(r)?.roleExpiresAt === null, show(r));
    // R143 B3: su kien StatusChangedEvent cua giao dich phai khop yeu cau
    const ob = await issue(issuer, hA, 2);
    const I = issuer.address, [w0] = ob.b.vcIds, [j0] = ob.b.indices;
    await call("POST", `/issuer/credentials/${encodeURIComponent(w0)}/suspend`, { reasonCode: 2, txHash: tx(I, "status_list::suspend_one", [I, String(j0), 2]) }, issuer.token);
    const reinst = (txHash) => call("POST", `/admin/credentials/${encodeURIComponent(w0)}/reinstate`, { reasonCode: 0, txHash }, adm1.token);
    const ev = (over) => [{ type: `${C}::status_list::StatusChangedEvent`, data: { issuer: I, action: 2, changed: [String(j0)], reason_code: 0, by: adm1.address, at: "1", ...over } }];
    const dryR = (events) => tx(adm1.address, "status_list::reinstate_one", [I, String(j0), 0], { dry: true, events });
    r = await reinst(dryR([]));
    check("R12 R143-B3 giao dich khong phat StatusChangedEvent -> 400", no(r, "StatusChangedEvent"), show(r));
    r = await reinst(dryR(ev({ action: 1 })));
    check("R13 R143-B3 su kien co action tam ngung cho yeu cau reinstate -> 400 'khong khop'", no(r, "StatusChangedEvent không khớp"), show(r));
    r = await reinst(dryR(ev({ issuer: issuer2.address })));
    check("R14 R143-B3 su kien cua don vi khac -> 400 'khong khop'", no(r, "StatusChangedEvent không khớp"), show(r));
    r = await reinst(dryR(ev({ reason_code: 5 })));
    check("R15 R143-B3 su kien co ma ly do khac -> 400 'khong khop'", no(r, "StatusChangedEvent không khớp"), show(r));
    // rao quyen dung TRUOC xac minh giao dich cua tuyen hoi dong/quan tri goc: yeu cau bi 403 KHONG goi by_hash
    chain.resetCalls();
    r = await call("POST", "/admin/authority/admins", { address: pa.address, txHash: tx(R0A, "authority::grant_admin", [pa.address], { dry: true }) }, adm1.token);
    const c403 = callOf("by_hash");
    check("R16 rao quyen TRUOC xac minh giao dich: admin goi tuyen hoi dong -> 403 va KHONG goi by_hash", r.status === 403 && c403 === 0, `${show(r)} by_hash=${c403}`);
    chain.resetCalls();
    r = await call("POST", "/admin/authority/issuers", { address: pa.address, vcTypeMask: 33, expiresAt: 0, txHash: rnd() }, adm1.token);
    check("R17 cap bit uy quyen boi admin -> 403 va KHONG goi by_hash", r.status === 403 && callOf("by_hash") === 0, `${show(r)} by_hash=${callOf("by_hash")}`);
  }

  // ===== P. P-3: FULLNODE CONG KHAI GIOI HAN TOC DO (429/503). Chi yeu cau DOC duoc thu lai (toi da 3 loi goi TONG, cho 300/900 ms
  // hoac Retry-After chan 2 s); 400/404/500 la cau tra loi that cua chuoi -> KHONG thu lai. Dem do CHINH fullnode gia (state.calls/stamps).
  {
    const hp = await mkHolder({ chainDid: false });
    const docP = didDoc(hp.did, hp.acct.publicKey.toUint8Array()), cidP = cidOf();
    await call("POST", "/did/save", { did: hp.did, documentCid: cidP, documentHash: sha3(docP), docJson: docP, txHash: tx(hp.address, "did_registry::register_did", [hexOf(hp.did), hexOf(cidP), sha3(docP)]) }, hp.token);
    const mkShareP = async (docs, who = hp) => {
      const vp = plainVp(who.did, docs, { created: new Date().toISOString() });
      const res = await call("POST", "/holder/presentations", { vpId: "urn:uuid:" + randomUUID(), verifierDid: null, blob: fakeShareBlob(), vpHash: sha3(vp), proofValue: who.sign(canonical(vp)).replace(/^0x/, ""), challenge: null, ttlSeconds: 3600 }, who.token);
      return { vp, token: dig(res)?.share?.token, res };
    };
    const stepP = (rep, name) => dig(rep)?.checks?.find((c) => c.name === name);
    const S5 = "Tất cả chứng chỉ còn hiệu lực", S6 = "Đơn vị cấp còn được tin cậy";
    const o = await issue(issuer, hp, 1);
    const sh = await mkShareP([o.b.docs[0]]);
    const ver = () => call("POST", `/verify/share/${sh.token}`, { vp: sh.vp });
    const timed = async (fn) => { const t0 = performance.now(); const res = await fn(); return { res, ms: Math.round(performance.now() - t0) }; };
    const rule = (key, status, n, retryAfter) => chain.setRateLimit(key, { left: n, status, retryAfter });
    const fresh = () => { chain.state.rl.clear(); chain.resetCalls(); };
    const stampsOf = (key) => chain.state.stamps.filter((x) => x[0] === key).map((x) => x[1]);
    const gapSum = (key) => { const t = stampsOf(key); return t.length > 1 ? t.at(-1) - t[0] : 0; };
    check("P0 tien de: lo 1 van bang + tao VP -> 201", o.reg.status === 201 && upOk(o.ups) && !!sh.token, `${show(o.reg)} ${sh.res.status}`);
    fresh();
    const b0 = await timed(ver);
    const nIss = callOf("is_active_issuer"), nBS = callOf("get_batch_status");
    check(`P1 moc: khong gioi han -> 200 overallValid, ${nIss} loi goi is_active_issuer, ${nBS} get_batch_status`, b0.res.status === 200 && dig(b0.res)?.overallValid === true && nIss === 1 && nBS === 1, `${b0.res.status} ${nIss} ${nBS}`);
    // do thoi gian bang MOC DEN cua fullnode gia; thu lai toi da 3 lan neu khoang cach vuot can tren (do tre ngau nhien cua may), nhu ban v2
    const bounded = async (status, n, retryAfter, maxGap) => {
      let out; for (let a = 1; a <= 3; a++) { fresh(); rule("is_active_issuer", status, n, retryAfter); out = await timed(ver); if (gapSum("is_active_issuer") <= maxGap) break; console.log(`  INFO  lan ${a}: khoang cach ${gapSum("is_active_issuer")} ms > ${maxGap}, thu lai`); }
      return out;
    };
    let t = await bounded(429, 2, undefined, 2500);
    check(`P2 is_active_issuer 429 x2 roi OK: /verify xanh, buoc 6 passed, DUNG ${nIss + 2} loi goi (la ${callOf("is_active_issuer")}), cho ${gapSum("is_active_issuer")} ms`,
      t.res.status === 200 && dig(t.res)?.overallValid === true && stepP(t.res, S6)?.passed === true && callOf("is_active_issuer") === nIss + 2 && gapSum("is_active_issuer") >= 1000 && gapSum("is_active_issuer") <= 2500, `${t.res.status} ${callOf("is_active_issuer")}`);
    t = await bounded(429, Infinity, undefined, 2500);
    const s6 = stepP(t.res, S6);
    check(`P3 is_active_issuer LUON 429: dung ${3 * nIss} loi goi (la ${callOf("is_active_issuer")}), buoc 6 canh bao "Khong doc duoc", /verify van 200 hop le (${t.ms} ms)`,
      t.res.status === 200 && callOf("is_active_issuer") === 3 * nIss && s6?.passed === false && s6?.advisory === true && String(s6?.detail).includes("Không đọc được") && dig(t.res)?.overallValid === true, `${t.res.status} ${callOf("is_active_issuer")} ${JSON.stringify(s6)}`);
    check(`P3b luon 429: tong cho 300+900 ms (+jitter) -> ${gapSum("is_active_issuer")} ms, trong [1100, 2500]`, gapSum("is_active_issuer") >= 1100 && gapSum("is_active_issuer") <= 2500, `${gapSum("is_active_issuer")}`);
    fresh(); rule("get_batch_status", 429, Infinity);
    t = await timed(ver);
    const cBS = callOf("get_batch_status");
    check(`P4 get_batch_status LUON 429: 'unknown', buoc 'con hieu luc' DO, DUNG 3 loi goi (la ${cBS}), khong bao gio xanh`, dig(t.res)?.credentials?.[0]?.status === "unknown" && stepP(t.res, S5)?.passed === false && dig(t.res)?.overallValid === false && cBS === 3, `${t.res.status} ${cBS} ${JSON.stringify(dig(t.res)?.credentials)}`);
    {
      await expire();                                    // het dem vai tro 5 s: phep kiem quyen THAT SU di qua view
      const go = () => call("GET", `/admin/credentials/${encodeURIComponent(o.b.vcIds[0])}`, null, adm1.token);
      fresh(); rule("get_identity", 429, Infinity);
      t = await timed(go);
      check(`P5 get_identity LUON 429: 502 "Khong doc duoc quyen tren chuoi, thu lai sau" (khong 403), DUNG 3 loi goi (la ${callOf("get_identity")}), ${t.ms} ms`, t.res.status === 502 && errOf(t.res).includes("Không đọc được quyền trên chuỗi, thử lại sau") && callOf("get_identity") === 3, `${t.res.status} ${errOf(t.res)} ${callOf("get_identity")}`);
      fresh();
      const back = await go();
      check("P5b sau khi het gioi han: yeu cau ke tiep 200 NGAY (loi 429 khong bi dem)", back.status === 200, show(back));
    }
    t = await bounded(429, 1, 10, 2300);
    check(`P6 Retry-After: 10 x1: cho chan ~2 s (khong 10 s), ${nIss + 1} loi goi, xanh (${gapSum("is_active_issuer")} ms)`, t.res.status === 200 && stepP(t.res, S6)?.passed === true && callOf("is_active_issuer") === nIss + 1 && gapSum("is_active_issuer") >= 1900 && gapSum("is_active_issuer") <= 3300, `${t.res.status} ${callOf("is_active_issuer")} ${gapSum("is_active_issuer")}`);
    t = await bounded(429, 2, 10, 3300);
    check(`P6b Retry-After: 10 x2: tong cho bi chan 3 s (2 s + 1 s), van thu lan 3 va xanh (${gapSum("is_active_issuer")} ms)`, t.res.status === 200 && stepP(t.res, S6)?.passed === true && callOf("is_active_issuer") === nIss + 2 && gapSum("is_active_issuer") >= 2800 && gapSum("is_active_issuer") <= 3400, `${t.res.status} ${callOf("is_active_issuer")} ${gapSum("is_active_issuer")}`);
    fresh(); rule("is_active_issuer", 503, 1);
    t = await timed(ver);
    check(`P7 is_active_issuer 503 x1 roi OK: thu lai, xanh, ${nIss + 1} loi goi (la ${callOf("is_active_issuer")})`, t.res.status === 200 && stepP(t.res, S6)?.passed === true && callOf("is_active_issuer") === nIss + 1, `${t.res.status} ${callOf("is_active_issuer")}`);
    fresh(); chain.state.failViews.add("is_active_issuer"); t = await timed(ver); chain.state.failViews.delete("is_active_issuer");
    check(`P8 is_active_issuer tra 400 (abort): KHONG thu lai, dung ${nIss} loi goi (la ${callOf("is_active_issuer")})`, callOf("is_active_issuer") === nIss && gapSum("is_active_issuer") === 0, `${callOf("is_active_issuer")}`);
    fresh(); rule("is_active_issuer", 404, Infinity); t = await timed(ver);
    check(`P8b is_active_issuer tra 404: KHONG thu lai, dung ${nIss} loi goi`, callOf("is_active_issuer") === nIss && gapSum("is_active_issuer") === 0, `${callOf("is_active_issuer")}`);
    fresh(); rule("is_active_issuer", 500, Infinity); t = await timed(ver);
    check(`P8c is_active_issuer tra 500: KHONG thu lai (chi 429/503 + loi mang tam), dung ${nIss} loi goi`, callOf("is_active_issuer") === nIss && gapSum("is_active_issuer") === 0, `${callOf("is_active_issuer")}`);
    fresh();
    {
      const n = await mkHolder({ chainDid: false });
      const ndoc = didDoc(n.did, n.acct.publicKey.toUint8Array()), ncid = cidOf();
      const nsave = (txHash) => call("POST", "/did/save", { did: n.did, documentCid: ncid, documentHash: sha3(ndoc), docJson: ndoc, txHash }, n.token);
      fresh(); t = await timed(() => nsave(rnd()));
      check(`P9 by_hash 404: "Khong tim thay giao dich" NGAY, DUNG 1 loi goi (la ${callOf("by_hash")}), ${t.ms} ms`, t.res.status === 400 && errOf(t.res).includes("Không tìm thấy giao dịch") && callOf("by_hash") === 1 && t.ms < 700, `${t.res.status} ${errOf(t.res)} ${callOf("by_hash")}`);
      fresh(); rule("by_hash", 429, Infinity); t = await timed(() => nsave(rnd()));
      // Doi dac ta 145.35 (muc 7): khong doc duoc chuoi (429/5xx) la 502 Upstream, KHONG BAO GIO la 400 "Không tìm thấy giao dịch" (404 that van 400, P9).
      const unreadable = (r) => r.status === 502 && !String(errOf(r)).includes("Không tìm thấy") && /^(Fullnode trả \d+|Không đọc được)/.test(String(errOf(r)));
      check(`P9b by_hash LUON 429: 502 (khong doc duoc chuoi, KHONG phai 400 'khong tim thay'), DUNG 3 loi goi (la ${callOf("by_hash")})`, unreadable(t.res) && callOf("by_hash") === 3, `${t.res.status} ${errOf(t.res)} ${callOf("by_hash")}`);
      fresh(); rule("by_hash", 500, Infinity); t = await timed(() => nsave(rnd()));
      check(`P9d by_hash LUON 500: 502, KHONG thu lai (chi 429/503 + loi mang tam), DUNG 1 loi goi (la ${callOf("by_hash")})`, unreadable(t.res) && callOf("by_hash") === 1, `${t.res.status} ${errOf(t.res)} ${callOf("by_hash")}`);
      fresh(); rule("by_hash", 503, Infinity); t = await timed(() => nsave(rnd()));
      check(`P9e by_hash LUON 503: 502, DUNG 3 loi goi (la ${callOf("by_hash")})`, unreadable(t.res) && callOf("by_hash") === 3, `${t.res.status} ${errOf(t.res)} ${callOf("by_hash")}`);
      const ntx = tx(n.address, "did_registry::register_did", [hexOf(n.did), hexOf(ncid), sha3(ndoc)]);
      fresh(); rule("by_hash", 429, 2); t = await timed(() => nsave(ntx));
      check(`P9c by_hash 429 x2 roi OK: /did/save 201, DUNG 3 loi goi (la ${callOf("by_hash")})`, t.res.status === 201 && callOf("by_hash") === 3, `${t.res.status} ${errOf(t.res)} ${callOf("by_hash")}`);
    }
    {
      // dong thoi: VP 12 VC / 2 issuer; moi view tre 80 ms de cac loi goi chong len nhau. Trang thai lo + goc: 1 lan get_batch_status cho CA HAI lo.
      const bigA = await issue(issuer, hp, 6), bigB = await issue(issuer2, hp, 6);
      const docs = [...bigA.b.docs, ...bigB.b.docs];
      const big = await mkShareP(docs);
      fresh(); chain.state.viewDelay = 80;
      t = await timed(() => call("POST", `/verify/share/${big.token}`, { vp: big.vp }));
      const mx1 = chain.state.maxInflight, bs12 = callOf("get_batch_status"), ia12 = callOf("is_active_issuer"), tot12 = total();
      check(`P10 VP 12 VC / 2 issuer: 200 overallValid, get_batch_status DUNG 1 (la ${bs12}), is_active_issuer DUNG 2 (la ${ia12}), tong ${tot12} loi goi KHONG theo so VC, dong thoi <= 4 (la ${mx1}), ${t.ms} ms`,
        t.res.status === 200 && dig(t.res)?.overallValid === true && bs12 === 1 && ia12 === 2 && tot12 <= 8 && mx1 <= 4, `${t.res.status} bs=${bs12} ia=${ia12} tot=${tot12} mx=${mx1} ${JSON.stringify(dig(t.res)?.credentials?.map((c) => c.status))}`);
      fresh();
      const many = await Promise.all(Array.from({ length: 6 }, () => call("POST", `/verify/share/${big.token}`, { vp: big.vp })));
      const mx6 = chain.state.maxInflight;
      chain.state.viewDelay = 0;
      check(`P10b 6 /verify dong thoi (12 VC): tat ca 200 overallValid, dong thoi toi fullnode <= 4 (la ${mx6}) va >= 2 (de bai do khong vo nghia)`, many.every((m) => m.status === 200 && dig(m)?.overallValid === true) && mx6 <= 4 && mx6 >= 2, `${many.map((m) => m.status)} mx=${mx6}`);
    }
  }

  // ===== K. DEM LOI GOI CHUOI (bai hoc 34: so loi goi khong tang theo so muc; nut cong khai gioi han toc do) =====
  {
    const k = await mkHolder({ chainDid: true });
    await expire();
    chain.resetCalls();
    await k.login();
    const afterLogin = callOf("get_identity"), loginNames = names();
    const me = await call("GET", "/auth/me", null, k.token);
    check("K1 dang nhap: chi get_identity, DUNG 1 lan; /auth/me ngay sau dung chung dem (van 1)", afterLogin === 1 && loginNames.join() === "get_identity" && callOf("get_identity") === 1 && me.status === 200, `${loginNames} login=${afterLogin} me=${callOf("get_identity")} ${me.status}`);
    await expire();
    chain.resetCalls();
    const s1 = await call("GET", "/stats"), s2 = await call("GET", "/stats"), s3 = await call("GET", "/stats");
    check("K2 /stats: DUNG 1 lan get_overview cho 3 yeu cau (dem 5 s), khong view nao khac", s1.status === 200 && s3.status === 200 && callOf("get_overview") === 1 && names().join() === "get_overview", `${names()} overview=${callOf("get_overview")}`);
    check("K2b /stats: dem theo trang thai: admins = tong 3 trang thai, activeAdmins <= admins", Number.isInteger(dig(s1)?.admins) && dig(s1).activeAdmins <= dig(s1).admins && dig(s1).issuers >= dig(s1).activeIssuers, JSON.stringify(dig(s1)));

    // 70 lo mot van bang: danh sach van bang cua don vi doc trang thai lo bang get_batch_status <= ceil(70 / 64)
    const kI = await mkIssuer(1), kH = await mkHolder();
    for (let i = 0; i < 70; i++) { const o = await issue(kI, kH, 1); if (o.reg.status !== 201 || !upOk(o.ups)) throw new Error(`lo ${i}: ${show(o.reg)}`); }
    chain.resetCalls();
    const lc = await call("GET", "/issuer/credentials?limit=100", null, kI.token);
    check("K3 danh sach 70 van bang (70 goc khac nhau): get_batch_status <= ceil(70/64) = 2, khong get_root, khong get_status_list", lc.status === 200 && dig(lc)?.length === 70 && callOf("get_batch_status") >= 1 && callOf("get_batch_status") <= 2 && callOf("get_root") === 0 && callOf("get_status_list") === 0, `n=${dig(lc)?.length} ${[...chain.state.calls]}`);
    chain.resetCalls();
    const lb = await call("GET", "/issuer/batches?limit=20", null, kI.token);
    check("K4 danh sach 20 lo: get_batch_status DUNG 1 lan", lb.status === 200 && dig(lb)?.items?.length === 20 && callOf("get_batch_status") === 1, `${[...chain.state.calls]}`);
    chain.resetCalls();
    await call("GET", "/issuer/credentials?limit=10", null, kI.token);
    check("K5 danh sach 10 van bang: get_batch_status DUNG 1 lan (khong tang theo so van bang)", callOf("get_batch_status") === 1, `${[...chain.state.calls]}`);

    // roster: so loi goi khong tang theo so don vi cap
    const addIssuers = (n) => { for (let i = 0; i < n; i++) { const a = addrOf(Account.generate()); tx(a, "did_registry::register_did", [hexOf(`did:vnu:${a}`), hexOf(cidOf()), rnd()]); approveIssuer(a); } };
    const roster = async () => { await expire(); chain.resetCalls(); const r = await call("GET", "/admin/roster/issuers", null, adm1.token); return { r, n: total(), by: [...chain.state.calls] }; };
    addIssuers(5);
    const small = await roster();
    addIssuers(60);
    const big = await roster();
    check("K6 roster don vi cap: doc lai day du sau khi them 60 don vi -> so loi goi KHONG tang (bang nhau, <= 6)", small.r.status === 200 && big.r.status === 200 && small.n === big.n && big.n <= 6, `${small.n} -> ${big.n}  ${JSON.stringify(big.by)}`);
    chain.resetCalls();
    await call("GET", "/admin/roster/issuers", null, adm1.token);
    check("K7 roster: yeu cau ngay sau (trong 5 s) 0 loi goi chuoi", total() === 0, `${total()}`);
    chain.resetCalls();
    const ov = await call("GET", "/admin/overview", null, adm1.token);
    check("K8 /admin/overview: so loi goi khong phu thuoc so don vi (<= 3)", ov.status === 200 && total() <= 3, `${total()} ${JSON.stringify([...chain.state.calls])}`);
  }

  await councilPhase({ root0, adm1, adm2, adm3, issuer, batches });
}

// ===== H. HOI DONG DA CHU KY (root chuyen cho multisig 2/3), Z. root tro lai vi don =====
async function councilPhase({ root0, adm1, adm2, issuer, batches }) {
  const [o1, o2, o3] = [await newActor(call, chain), await newActor(call, chain), await newActor(call, chain)];
  const MS = "0x" + randomBytes(32).toString("hex");
  chain.createMultisig({ owners: [o1.address, o2.address, o3.address], threshold: 2, address: MS });

  // --- chuyen goc hai buoc: vi don de cu multisig; multisig nhan (giao dich THUC THI) ---
  let r = await call("POST", "/admin/authority/root/propose", { address: MS, txHash: tx(R0A, "authority::propose_root", [MS]) }, root0.token);
  check("H0 root (vi don) de cu multisig lam root moi -> 200", r.status === 200, show(r));
  const acceptTx = msExec(MS, o1.address, o2.address, "authority::accept_root", []);
  r = await call("POST", "/authority/root/accept", { txHash: acceptTx }, o2.token);
  check("H1 multisig nhan quyen root: giao dich THUC THI cua hoi dong (payload tuong minh + Succeeded) -> 200", r.status === 200, show(r));
  r = await call("GET", "/admin/authority/root", null, o1.token);
  check("H2 GET /admin/authority/root: root = multisig, 3 chu so huu, nguong 2, isOwner true", r.status === 200 && dig(r)?.root === norm(MS) && dig(r)?.owners?.length === 3 && dig(r)?.threshold === 2 && dig(r)?.isOwner === true, JSON.stringify(dig(r)));
  r = await call("GET", "/admin/authority/root", null, adm1.token);
  check("H2b ... admin khong thuoc hoi dong: isOwner false", dig(r)?.isOwner === false, JSON.stringify(dig(r)));
  r = await call("POST", "/admin/authority/admins", { address: o1.address, txHash: tx(R0A, "authority::grant_admin", [o1.address], { dry: true }) }, root0.token);
  check("H3 root cu (vi don) khong con quyen hoi dong -> 403", st(r, 403, "Chỉ thành viên hội đồng"), show(r));

  // --- thuc thi hop le: payload tuong minh + Succeeded -> 200 va hoi lai trang thai ---
  const nad = await newActor(call, chain);
  chain.resetCalls();
  const okTx = msExec(MS, o1.address, o2.address, "authority::grant_admin", [nad.address]);
  r = await call("POST", "/admin/authority/admins", { address: nad.address, txHash: okTx }, o2.token);
  check("H4 hoi dong thuc thi grant_admin hop le -> 201, chi muc admin", r.status === 201 && dig(r)?.appRole === "admin", show(r));
  check("H4b DEM: giao dich thuc thi doc tu chuoi DUNG 1 lan (by_hash) roi HOI LAI trang thai (get_roles)", callOf("by_hash") === 1 && callOf("get_roles") >= 1, `by_hash=${callOf("by_hash")} ${JSON.stringify([...chain.state.calls])}`);
  r = await call("POST", "/admin/authority/admins", { address: nad.address, txHash: okTx }, o1.token);
  check("H5 nguoi KHAC (o1, khong phai nguoi thuc thi) nop giao dich thuc thi cua o2 -> 400 'nguoi gui'", no(r, "Người gửi giao dịch không khớp"), show(r));
  const ghost = Account.generate();
  const failedTx = msExec(MS, o1.address, o2.address, "authority::grant_admin", [addrOf(ghost)]);   // ghost khong co DID: lenh ben trong abort
  const outer = chain.txs.get(failedTx);
  r = await call("POST", "/admin/authority/admins", { address: addrOf(ghost), txHash: failedTx }, o2.token);
  check("H6 R3: giao dich ngoai success:true nhung co TransactionExecutionFailed -> 400 (khong tin success)", outer.success === true && no(r, "TransactionExecutionFailed"), `success=${outer.success} ${show(r)}`);
  const noPayload = msExec(MS, o1.address, o2.address, "authority::grant_admin", [nad.address], { withPayload: false });
  r = await call("POST", "/admin/authority/admins", { address: nad.address, txHash: noPayload }, o2.token);
  check("H7 R1: thuc thi KHONG kem payload (transaction_payload null) -> 400", chain.txs.get(noPayload).payload.transaction_payload === null && no(r, "payload tường minh"), show(r));
  r = await call("POST", "/admin/authority/admins", { address: nad.address, txHash: okTx }, adm1.token);
  check("H8 nguoi KHONG thuoc hoi dong (admin) goi tuyen hoi dong voi giao dich cua chu so huu -> 403", st(r, 403, "Chỉ thành viên hội đồng"), show(r));
  r = await call("POST", "/admin/authority/admins", { address: nad.address, txHash: tx(nad.address, "did_registry::suspend_own_did", [], { dry: true }) }, o1.token);
  // 145.35 (phu): kiem CA thong diep (multisig.go VerifyMultisigTx buoc 2), khong chi 400: neu bo kiem payload.type thi van 400 nhung thong diep khac.
  check("H9 thanh vien hoi dong nop giao dich THUONG (khong phai multisig) cho viec cua root -> 400 'Đây không phải giao dịch thực thi của hội đồng (cần multisig_payload, nhận \"entry_function_payload\")'", r.status === 400 && errOf(r) === 'Đây không phải giao dịch thực thi của hội đồng (cần multisig_payload, nhận "entry_function_payload")', show(r));
  r = await call("POST", "/admin/authority/admins", { address: nad.address, txHash: rnd() }, o1.token);
  check("H10 giao dich khong ton tai -> 400", no(r, "Không tìm thấy giao dịch"), show(r));

  // --- multisig_address != root: multisig khac (ms2, la admin) thuc thi xong -> tuyen quan tri vien tu choi ---
  const MS2 = "0x" + randomBytes(32).toString("hex");
  chain.createMultisig({ owners: [o1.address, o2.address, o3.address], threshold: 2, address: MS2 });
  msExec(MS2, o1.address, o2.address, "did_registry::register_did", [hexOf(`did:vnu:${norm(MS2)}`), hexOf(cidOf()), rnd()]);
  msExec(MS, o1.address, o2.address, "authority::grant_admin", [MS2]);
  const target = await newActor(call, chain);
  const otherMs = msExec(MS2, o1.address, o2.address, "authority::approve_issuer", [target.address, "1", "0x", "0x", "0"]);
  r = await call("POST", "/admin/authority/issuers", { address: target.address, vcTypeMask: 1, expiresAt: 0, txHash: otherMs }, o2.token);
  check("H11 multisig_address != root (hoi dong khac, thanh cong tren chuoi) -> 400 'khong phai root hien tai'", chain.world.issuers.has(norm(target.address)) && no(r, "không phải root hiện tại"), show(r));

  // --- hoi dong thuc hien viec cua quan tri vien: tam ngung admin, tam ngung/thu hoi van bang, thu hoi ca lo ---
  r = await call("POST", `/admin/authority/admins/${adm2.address}/status`, { status: "suspended", reasonCode: 2, txHash: msExec(MS, o1.address, o2.address, "authority::suspend_admin", [adm2.address, 2]) }, o2.token);
  check("H12 hoi dong (multisig) tam ngung admin -> 200", r.status === 200 && dig(r)?.appRole === "holder", show(r));
  const b = batches[0], I = issuer.address;
  r = await call("POST", `/admin/credentials/${encodeURIComponent(b.vcIds[1])}/revoke`, { reasonCode: 5, txHash: tx(adm1.address, "status_list::revoke_one", [I, String(b.indices[1]), 5], { dry: true }) }, adm1.token);
  check("H13 admin thu hoi van bang don vi khac bang giao dich thuong -> 403", st(r, 403, "Quản trị viên không thu hồi được"), show(r));
  const revTx = msExec(MS, o1.address, o2.address, "status_list::revoke_one", [I, String(b.indices[1]), 5]);
  r = await call("POST", `/admin/credentials/${encodeURIComponent(b.vcIds[1])}/revoke`, { reasonCode: 5, txHash: revTx }, o2.token);
  check("H14 hoi dong (multisig) thu hoi van bang don vi khac -> 200, status revoked", r.status === 200 && dig(r)?.status === "revoked", show(r));
  r = await call("POST", `/admin/credentials/${encodeURIComponent(b.vcIds[2])}/revoke`, { reasonCode: 5, txHash: revTx }, adm1.token);
  check("H15 admin nop giao dich multisig cua hoi dong de thu hoi -> 403 (chi thanh vien hoi dong)", st(r, 403, "chỉ dành cho thành viên hội đồng"), show(r));
  const part = batches[1];
  r = await call("POST", `/admin/batches/${part.root}/revoke`, { reasonCode: 6, txHash: tx(adm1.address, "vc_anchor::revoke_root", [part.root, 6], { dry: true }) }, adm1.token);
  check("H16 thu hoi ca lo la viec cua hoi dong: admin -> 403", st(r, 403, "Chỉ thành viên hội đồng"), show(r));
  r = await call("POST", `/admin/batches/${part.root}/revoke`, { reasonCode: 6, txHash: msExec(MS, o1.address, o2.address, "vc_anchor::revoke_root", [part.root, 6]) }, o2.token);
  check("H17 hoi dong thu hoi ca lo (revoke_root, ma 6) -> 200 revoked true, count 5", r.status === 200 && dig(r)?.revoked === true && dig(r)?.count === 5, show(r));
  const row = dig(await call("GET", `/issuer/credentials/${encodeURIComponent(part.vcIds[0])}`, null, issuer.token));
  check("H18 ... moi van bang cua lo: effective.status 'revoked' (theo chuoi)", row?.effective?.status === "revoked", JSON.stringify(row?.effective));
  check("H18b ... va chi muc (CSDL) cung 'revoked' cho moi hang cua goc (RevokeByMerkleRoot)", row?.status === "revoked" && dig(await call("GET", `/issuer/credentials/${encodeURIComponent(part.vcIds[4])}`, null, issuer.token))?.status === "revoked", `${row?.status}`);

  // --- chu so huu bi bo khoi hoi dong SAU khi thuc thi: tuyen quan tri vien tu choi ---
  r = await call("POST", "/admin/authority/admins", { address: o3.address, txHash: msExec(MS, o1.address, o2.address, "authority::grant_admin", [o3.address]) }, o2.token);
  check("H19 tien de: hoi dong cap admin cho o3 -> 201", r.status === 201, show(r));
  const t3 = await newActor(call, chain);
  const byO3 = msExec(MS, o1.address, o3.address, "authority::approve_issuer", [t3.address, "1", "0x", "0x", "0"]);
  const ms = chain.world.ms.get(norm(MS)), ownersBefore = [...ms.owners];
  ms.owners = ownersBefore.filter((a) => a !== norm(o3.address));
  r = await call("POST", "/admin/authority/issuers", { address: t3.address, vcTypeMask: 1, expiresAt: 0, txHash: byO3 }, o3.token);
  ms.owners = ownersBefore;
  check("H20 sender KHONG con thuoc owners(root) tren chuoi (o3 van la admin): 400 'khong thuoc hoi dong'", no(r, "không thuộc hội đồng"), show(r));
  await expire();

  // --- Z. root tro lai vi don: giao dich thuc thi cu bi tu choi, thanh vien cu mat quyen hoi dong ---
  const t4 = await newActor(call, chain);
  const stale = msExec(MS, o1.address, o3.address, "authority::approve_issuer", [t4.address, "1", "0x", "0x", "0"]);
  const W = await newActor(call, chain, { chainDid: false });
  r = await call("POST", "/admin/authority/root/propose", { address: W.address, txHash: msExec(MS, o1.address, o2.address, "authority::propose_root", [W.address]) }, o2.token);
  check("Z0 hoi dong de cu vi don W lam root moi -> 200", r.status === 200, show(r));
  r = await call("POST", "/authority/root/accept", { txHash: tx(W.address, "authority::accept_root", []) }, W.token);
  check("Z1 W (vi don) nhan quyen root bang giao dich thuong -> 200", r.status === 200 && dig(r)?.appRole === "root", show(r));
  r = await call("POST", "/admin/authority/admins", { address: nad.address, txHash: rnd() }, o1.token);
  check("Z2 root la vi don: thanh vien hoi dong CU goi tuyen hoi dong -> 403", st(r, 403, "Chỉ thành viên hội đồng"), show(r));
  r = await call("POST", "/admin/authority/issuers", { address: t4.address, vcTypeMask: 1, expiresAt: 0, txHash: stale }, o3.token);
  check("Z3 root la vi don: o3 (van la admin) nop giao dich thuc thi multisig -> 400 'root hien tai khong phai tai khoan da chu ky'", no(r, "root hiện tại không phải tài khoản đa chữ ký"), show(r));
  r = await call("GET", "/admin/authority/root", null, W.token);
  check("Z4 GET /admin/authority/root: root = W, owners null, isOwner true (root vi don)", dig(r)?.root === norm(W.address) && dig(r)?.owners === null && dig(r)?.isOwner === true, JSON.stringify(dig(r)));
  const nad2 = await newActor(call, chain);
  r = await call("POST", "/admin/authority/admins", { address: nad2.address, txHash: tx(W.address, "authority::grant_admin", [nad2.address]) }, W.token);
  check("Z5 W (root vi don) cap admin -> 201", r.status === 201 && dig(r)?.appRole === "admin", show(r));
}

try { await main(); } catch (e) { check("kich ban chay het khong ngoai le", false, String(e?.stack ?? e).split("\n").slice(0, 4).join(" | ")); }
await chain.close();
const failed = results.filter((r) => !r.passed).length;
console.log(`\n${failed ? "FAIL" : "DAT"}: ${results.length - failed}/${results.length}`);
process.exit(failed ? 1 : 0);
