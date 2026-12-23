// PROFILE: offline
// KIEM DAC TA docs/DESIGN_HOLDER_CUSTODY.md Phu luc E (GD5), phia backend, che do OFFLINE:
//   E1  kiem kho gom MOI loi:   POST /issuer/batches/{root}/items/check (v3; v2: /issuer/credentials/check) -> 200 {ok, problems:[{index,vcId,message}]}
//   E3  chuoi bam audit_log:    GET /admin/audit/verify -> {ok, checked, brokenAt}; cot prev_hash/row_hash
//   E2  doi soat (offline):     GET /admin/reconcile -> 409 "Doi soat can che do on-chain"
// (E2 che do on-chain duoc kiem o tx-binding.mjs voi fullnode gia co trang thai; E4 o tests/repo/manifest-check.sh.)
//
// Chay tren ca hai backend (moi ben dung tai khoan RIENG, bai hoc #7); CSDL truc tiep bang `docker exec psql`
// (cung cach inbox.mjs), TU CHOI CSDL dev `vnu_trust`.
//
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4010/api node api/batch-check-audit.mjs
//
// Nguyen tac (bai hoc #1, #2): thong diep ky vong cua tung loi KHONG duoc bia -- lay bang cach gui lo chi hong
// DUNG muc do len tuyen cap THAT (tuyen dung o loi dau) roi doc thong diep. Moi ca 400 kiem them thong diep de
// chung minh no 400 vi dung ly do (khong phai vi truong la hay vi tuyen khong ton tai).
//
// (Ca "xen ke hai backend" cu nam o scripts/parity.mjs, da go cung backend TS 05/12/2026.)
import { ed25519 } from "@noble/curves/ed25519";
import { seedRole } from "../lib/seed.mjs";
import { sha3_256 } from "@noble/hashes/sha3";
import { execFileSync } from "node:child_process";
import { buildBatch, nextRange, anchorBody, itemsBody, fakeTx, rnd, sha3 } from "../lib/batch-builder.mjs";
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
function sql(q) {
  try {
    const out = execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
      "-d", DBN, "-v", "ON_ERROR_STOP=1", "-Atc", q], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
    return { out };
  } catch (e) { return { error: String(e.stderr ?? e.message).trim().split("\n")[0] }; }
}
const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  → ${detail}` : ""}`);
};
const msg = (r) => JSON.stringify(r.data?.error ?? r.data ?? "");
const errOf = (r) => `HTTP ${r.status} ${JSON.stringify(r.data?.error ?? r.data).slice(0, 220)}`;
const noRoute = (r) => r.status === 404 && /Không có tuyến/.test(msg(r));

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
  const doc = didDoc(did, pub);
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
  await call("POST", "/did/save", { did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
  return a;
}

const health = await call("GET", "/health");
const offline = health.data?.data?.verifyOnChain === false;
console.log(`\n=== GD5 (E1 kiem kho gom loi, E3 chuoi bam audit, E2 offline) tren ${API} (offline=${offline}) ===`);
if (!offline) { console.log("  batch-check-audit.mjs chi chay o che do VERIFY_ONCHAIN=false"); process.exit(2); }

const issuer = await actor("issuer", "Truong kiem thu GD5");
const holder = await actor("holder", "Sinh vien kiem thu GD5");
const admin = await actor("admin", "Admin kiem thu GD5");

// ======================= E1: kiem kho gom MOI loi =======================
console.log("\n--- E1: POST /issuer/batches/{root}/items/check (v3: kiem kho cua buoc 2 cap lo) ---");
const N = 3;
const idx = await nextRange(call, issuer, N);
const b = buildBatch(API, issuer, holder, idx);
// v3: kiem kho la buoc 2 (than chi co `items`), tren lo DA dang ky (buoc 1) -- lo chua dang ky -> 404 'Khong tim thay lo van bang'.
const checkBody = (mut) => itemsBody(b, 0, N, mut);
const issueBody = checkBody;                   // tuyen that va tuyen kiem kho nhan CUNG than (khac nhau o chuyen co ghi)
const CHECK = `/issuer/batches/${b.root}/items/check`, ITEMS = `/issuer/batches/${b.root}/items`;
const notYet = await call("POST", CHECK, checkBody(), issuer.token);
check("(E1-v3) kiem kho lo CHUA dang ky -> 404 'Không tìm thấy lô văn bằng'", notYet.status === 404 && /Không tìm thấy lô văn bằng/.test(String(notYet.data?.error)), errOf(notYet));
const anchored = await call("POST", "/issuer/batches", anchorBody(b, fakeTx()), issuer.token);
check("(E1-v3) buoc 1: dang ky lo (neo) -> 201 {root, start, count}", anchored.status === 201 && anchored.data?.data?.count === N && anchored.data?.data?.start === idx[0], errOf(anchored));
// Hai loai hong KHAC NHAU, o hai muc khac nhau: Merkle o muc 0, phong bi (inboxTag != kid) o muc 2.
const corrupt0 = (body) => { body.items[0].contentHash = rnd(); };
const corrupt2 = (body) => { body.items[2].inboxTag = b.seals[1].inboxTag; };

// Thong diep that: gui lo chi hong DUNG mot muc len tuyen tai that (khong ghi gi vi bi tu choi truoc buoc ghi).
const real0 = await call("POST", ITEMS, issueBody(corrupt0), issuer.token);
const real2 = await call("POST", ITEMS, issueBody(corrupt2), issuer.token);
const M0 = real0.data?.error, M2 = real2.data?.error;
check("(E1.0) tuyen tai that: chi muc 0 hong Merkle -> 400, thong diep Merkle co chi so muc 0",
  real0.status === 400 && typeof M0 === "string" && /Merkle/.test(M0) && M0.includes(b.vcIds[0]), errOf(real0));
check("(E1.0) tuyen tai that: chi muc 2 hong phong bi (inboxTag != kid) -> 400, thong diep KHAC thong diep Merkle",
  real2.status === 400 && typeof M2 === "string" && !/Merkle/.test(M2) && M2 !== M0, errOf(real2));

const okR = await call("POST", CHECK, checkBody(), issuer.token);
const okD = okR.data?.data;
check("(E1a) lo hop le -> 200 {ok:true, problems:[]}",
  okR.status === 200 && okD?.ok === true && Array.isArray(okD?.problems) && okD.problems.length === 0, errOf(okR) + " " + JSON.stringify(okD));

const twoR = await call("POST", CHECK, checkBody((x) => { corrupt0(x); corrupt2(x); }), issuer.token);
const two = twoR.data?.data;
check("(E1b) lo 3 muc, muc 0 hong Merkle + muc 2 hong phong bi -> 200 {ok:false} (khong phai 400)",
  twoR.status === 200 && two?.ok === false, errOf(twoR));
check("(E1b) problems co DUNG 2 muc, chi so [0, 2] tang dan",
  Array.isArray(two?.problems) && JSON.stringify(two.problems.map((p) => p.index)) === "[0,2]", JSON.stringify(two?.problems));
check("(E1b) problem[0] = {index:0, vcId cua muc 0, message DUNG thong diep tuyen cap that cho loi Merkle}",
  two?.problems?.[0]?.index === 0 && two.problems[0].vcId === b.vcIds[0] && two.problems[0].message === M0, JSON.stringify(two?.problems?.[0]));
check("(E1b) problem[1] = {index:2, vcId cua muc 2, message DUNG thong diep tuyen cap that cho loi phong bi}",
  two?.problems?.[1]?.index === 2 && two.problems[1].vcId === b.vcIds[2] && two.problems[1].message === M2, JSON.stringify(two?.problems?.[1]));

const realBoth = await call("POST", ITEMS, issueBody((x) => { corrupt0(x); corrupt2(x); }), issuer.token);
check("(E1c) tuyen cap THAT voi lo 2 muc hong -> van 400, thong diep cua MUC DAU (dung o loi dau)",
  realBoth.status === 400 && realBoth.data?.error === M0, errOf(realBoth));

// Hinh dang than sai / loi cap lo van 400 nhu cu. Moi ca phai 400 vi DUNG ly do (bai hoc #2).
const unk = await call("POST", CHECK, checkBody((x) => { x.zzzTruongLa = 1; }), issuer.token);
check("(E1d) than co truong la -> 400, thong diep nhac truong la (khong phai 200)",
  unk.status === 400 && /Unrecognized[^;]*'zzzTruongLa'|unknown field \\?"zzzTruongLa/.test(msg(unk)), errOf(unk));
const unkItem = await call("POST", CHECK, checkBody((x) => { x.items[1].zzzTruongLa = 1; }), issuer.token);
check("(E1d) muc co truong la -> 400, thong diep nhac truong la",
  unkItem.status === 400 && /Unrecognized[^;]*'zzzTruongLa'|unknown field \\?"zzzTruongLa/.test(msg(unkItem)), errOf(unkItem));
const noTag = await call("POST", CHECK, checkBody((x) => { delete x.items[1].inboxTag; }), issuer.token);
check("(E1d) muc thieu inboxTag (sai hinh dang) -> van 400, thong diep nhac inboxTag",
  noTag.status === 400 && /inboxTag/.test(msg(noTag)), errOf(noTag));
// Doi dac ta v3: chi so nam trong dai [start, start+count) cua lo, KHONG con yeu cau tang nghiem ngat (goc Merkle va dai da khoa thu tu cap).
// Truoc day (v2) lo dao thu tu -> 400 'tang nghiem ngat'; nay thu tu muc tuy y -> kiem kho 200 ok:true.
const rev = await call("POST", CHECK, checkBody((x) => { x.items.reverse(); }), issuer.token);
check("(E1d, v3) thu tu muc dao nguoc -> van hop le: 200 ok:true (khong con luat 'tang nghiem ngat')",
  rev.status === 200 && rev.data?.data?.ok === true, errOf(rev));
// Loi cua CA YEU CAU (trung vcId / trung chi so / chi so ngoai dai): tuyen tai that 400 voi thong diep cua muc loi;
// kiem kho (gom moi loi) tra 200 {ok:false} voi DUNG thong diep do o problems[] (khong con 400 nhu v2: kiem kho khong bao gio dung o loi dau).
async function reqLevel(name, mut, re) {
  const real = await call("POST", ITEMS, issueBody(mut), issuer.token);
  const dry = await call("POST", CHECK, checkBody(mut), issuer.token);
  const p = dry.data?.data?.problems?.find((x) => x.index === 2);
  check(`(E1d, v3) ${name}: tuyen tai that -> 400, thong diep khop`, real.status === 400 && re.test(msg(real)), errOf(real));
  check(`(E1d, v3) ${name}: kiem kho -> 200 ok:false, problems co muc 2 voi CUNG thong diep cua tuyen that`,
    dry.status === 200 && dry.data?.data?.ok === false && !!p && p.message === real.data?.error, errOf(dry) + " " + JSON.stringify(dry.data?.data?.problems));
}
await reqLevel("statusIndex trung trong yeu cau", (x) => { x.items[2].statusIndex = x.items[0].statusIndex; }, /chỉ số trạng thái \d+ trùng lặp trong yêu cầu/);
await reqLevel("statusIndex ngoai dai [start, start+count) cua lo", (x) => { x.items[2].statusIndex = idx[0] + N; }, /chỉ số trạng thái \d+ nằm ngoài/);
await reqLevel("vcId trung trong lo", (x) => { x.items[2].vcId = x.items[0].vcId; }, /vcId trùng lặp trong yêu cầu/);

// Tai that lo hop le (buoc 2), roi kiem kho lai: v3 tai lai CUNG (goc, chi so, vcId, contentHash) la lap lai duoc -> ok:true, unchanged = 3, new = 0.
const iss1 = await call("POST", ITEMS, issueBody(), issuer.token);
check("(E1e) tuyen tai that lo hop le -> 201 {inserted: 3, unchanged: 0}", iss1.status === 201 && iss1.data?.data?.inserted === N && iss1.data?.data?.unchanged === 0, errOf(iss1));
const again = await call("POST", CHECK, checkBody(), issuer.token);
check("(E1e, v3) kiem kho lai lo da tai -> 200 ok:true, problems rong, new:0 unchanged:3 (tai lai an toan, khong con 'VC da duoc ghi nhan')",
  again.status === 200 && again.data?.data?.ok === true && again.data.data.new === 0 && again.data.data.unchanged === N && again.data.data.problems.length === 0,
  errOf(again) + " " + JSON.stringify(again.data?.data).slice(0, 300));
// vcId da tai nhung KHAC contentHash -> xung dot CSDL 409 (tuyen that) / problem 'VC nay da duoc ghi nhan' (kiem kho)
const conflict = await call("POST", CHECK, checkBody((x) => { x.items[1].contentHash = rnd(); }), issuer.token);
check("(E1e, v3) vcId da tai voi contentHash khac -> kiem kho lien quan Merkle truoc (problem index 1)", conflict.status === 200 && conflict.data?.data?.ok === false && conflict.data.data.problems.some((p) => p.index === 1), errOf(conflict) + " " + JSON.stringify(conflict.data?.data?.problems));

// Mot lo hop le thu hai de co them hang audit (neo + tai)
const idx2 = await nextRange(call, issuer, 2);
const b2 = buildBatch(API, issuer, holder, idx2);
const iss2a = await call("POST", "/issuer/batches", anchorBody(b2, fakeTx()), issuer.token);
const iss2 = await call("POST", `/issuer/batches/${b2.root}/items`, itemsBody(b2), issuer.token);
check("(E1e) dang ky + tai lo thu hai (de co them hang audit) -> 201 + 201", iss2a.status === 201 && iss2.status === 201, errOf(iss2a) + " | " + errOf(iss2));

// ======================= E3: chuoi bam audit_log =======================
console.log("\n--- E3: audit_log prev_hash/row_hash + GET /admin/audit/verify ---");
const H64 = /^0x[0-9a-f]{64}$/;
// (hanh dong sinh audit da xay ra o tren: did.save x3 va vc.issue x2 -- lay cac hang moi bang id > moc dau gd5)
const firstNew = Number(sql(`SELECT coalesce(min(id),0) FROM audit_log WHERE actor IN ('${issuer.address}','${holder.address}','${admin.address}')`).out);
const colQ = sql(`SELECT id, coalesce(prev_hash,'NULL'), coalesce(row_hash,'NULL') FROM audit_log WHERE id >= ${firstNew} ORDER BY id`);
check("(E3a) cot prev_hash/row_hash ton tai trong audit_log (truy van khong loi)", !colQ.error && firstNew > 0, colQ.error ?? `firstNew=${firstNew}`);
const newRows = (colQ.out ?? "").split("\n").filter(Boolean).map((l) => { const [id, prev, row] = l.split("|"); return { id: Number(id), prev, row }; });
check("(E3a) co it nhat 5 hang audit moi tu cac thao tac cua kich ban nay", newRows.length >= 5, `so hang=${newRows.length}`);
check("(E3a) moi hang moi co prev_hash va row_hash dang 0x+64 hex", newRows.length > 0 && newRows.every((r) => H64.test(r.prev) && H64.test(r.row)),
  JSON.stringify(newRows.find((r) => !H64.test(r.prev) || !H64.test(r.row)) ?? newRows[0]));
const prevOfFirst = newRows[0] ? sql(`SELECT coalesce((SELECT row_hash FROM audit_log WHERE id < ${newRows[0].id} AND row_hash IS NOT NULL ORDER BY id DESC LIMIT 1), '0x' || repeat('0',64))`).out : "";
check("(E3a) prev_hash cua hang n == row_hash cua hang n-1 (lien tiep, ke ca hang dau noi vao hang truoc nó)",
  newRows.length > 0 && newRows[0].prev === prevOfFirst && newRows.slice(1).every((r, i) => r.prev === newRows[i].row),
  `dau: prev=${newRows[0]?.prev?.slice(0, 12)} truoc=${prevOfFirst.slice(0, 12)}`);

const v0 = await call("GET", "/admin/audit/verify", null, admin.token);
const d0 = v0.data?.data;
check("(E3b) admin GET /admin/audit/verify -> 200 {ok:true, brokenAt:null, checked >= so hang moi}",
  v0.status === 200 && d0?.ok === true && d0?.brokenAt === null && Number.isInteger(d0?.checked) && d0.checked >= newRows.length, errOf(v0) + " " + JSON.stringify(d0));
check("(E3b) non-admin (holder) -> 403", (await call("GET", "/admin/audit/verify", null, holder.token)).status === 403);
const vIss = await call("GET", "/admin/audit/verify", null, issuer.token);
check("(E3b) non-admin (issuer) -> 403 (khong phai 404 'Khong co tuyen')", vIss.status === 403 && !noRoute(vIss), errOf(vIss));
check("(E3b) khong dang nhap -> 401", (await call("GET", "/admin/audit/verify")).status === 401);

if (newRows.length >= 5 && H64.test(newRows[0].row)) {
  const mid = newRows[Math.floor(newRows.length / 2)];
  const next = sql(`SELECT min(id) FROM audit_log WHERE id > ${mid.id}`).out;
  // --- sua detail ---
  const orig = sql(`SELECT coalesce(detail::text, 'NULL') FROM audit_log WHERE id = ${mid.id}`).out;
  const upd = sql(`UPDATE audit_log SET detail = jsonb_build_object('giaMao', true) WHERE id = ${mid.id}`);
  const v1 = await call("GET", "/admin/audit/verify", null, admin.token);
  check(`(E3c) sua detail cua hang ${mid.id} bang SQL -> ok:false, brokenAt == ${mid.id}`,
    !upd.error && v1.status === 200 && v1.data?.data?.ok === false && String(v1.data?.data?.brokenAt) === String(mid.id), (upd.error ?? "") + errOf(v1) + " " + JSON.stringify(v1.data?.data));
  sql(`UPDATE audit_log SET detail = ${orig === "NULL" ? "NULL" : `'${orig.replaceAll("'", "''")}'::jsonb`} WHERE id = ${mid.id}`);
  const v2 = await call("GET", "/admin/audit/verify", null, admin.token);
  check("(E3c) khoi phuc detail -> ok:true tro lai (khong dương tinh gia sau khi hoan tac)", v2.status === 200 && v2.data?.data?.ok === true && v2.data?.data?.brokenAt === null, JSON.stringify(v2.data?.data));
  // --- xoa mot hang giua ---
  const saved = sql(`SELECT row_to_json(a)::text FROM audit_log a WHERE id = ${mid.id}`).out;
  const del = sql(`DELETE FROM audit_log WHERE id = ${mid.id}`);
  const v3 = await call("GET", "/admin/audit/verify", null, admin.token);
  check(`(E3d) xoa hang giua ${mid.id} -> ok:false, brokenAt == hang ngay sau (${next})`,
    !del.error && v3.status === 200 && v3.data?.data?.ok === false && String(v3.data?.data?.brokenAt) === String(next), (del.error ?? "") + errOf(v3) + " " + JSON.stringify(v3.data?.data));
  const back = sql(`INSERT INTO audit_log SELECT * FROM json_populate_record(NULL::audit_log, '${saved.replaceAll("'", "''")}')`);
  const v4 = await call("GET", "/admin/audit/verify", null, admin.token);
  check("(E3d) chen lai hang da xoa -> ok:true tro lai", !back.error && v4.data?.data?.ok === true && v4.data?.data?.brokenAt === null, (back.error ?? "") + JSON.stringify(v4.data?.data));
} else {
  check("(E3c/d) bo qua sua/xoa vi chua co chuoi bam (cot prev_hash/row_hash chua co hoac chua ghi)", false, "phu thuoc E3a");
}

// --- (E3e, 59.7) GHI DONG THOI: khoa tu van tuan tu hoa moi lan ghi. Khong co khoa thi nhieu giao dich cung doc mot
// row_hash cuoi -> nhieu hang cung prev_hash -> verify do. 40 yeu cau song song deu ghi `holder.migration.lookup`.
{
  const before = Number(sql("SELECT count(*) FROM audit_log WHERE row_hash IS NOT NULL").out);
  const rs = await Promise.all(Array.from({ length: 40 }, () => call("GET", `/issuer/holders/${holder.address}/migration`, null, issuer.token)));
  const okAll = rs.every((r) => r.status === 200);
  const after = Number(sql("SELECT count(*) FROM audit_log WHERE row_hash IS NOT NULL").out);
  const dupPrev = sql("SELECT count(*) FROM (SELECT prev_hash FROM audit_log WHERE row_hash IS NOT NULL GROUP BY prev_hash HAVING count(*) > 1) x").out;
  const vc = await call("GET", "/admin/audit/verify", null, admin.token);
  check("(E3e) 40 lan ghi song song: du 40 hang moi, moi prev_hash chi dung MOT lan, verify ok:true",
    okAll && after - before === 40 && dupPrev === "0" && vc.data?.data?.ok === true && vc.data?.data?.brokenAt === null,
    `status ok=${okAll} them=${after - before} prevTrung=${dupPrev} ${JSON.stringify(vc.data?.data)}`);
}

// ======================= E2 offline =======================
console.log("\n--- E2 (offline): GET /admin/reconcile ---");
const rc = await call("GET", "/admin/reconcile", null, admin.token);
check("(E2) offline: admin GET /admin/reconcile -> 409 'Doi soat can che do on-chain' (khong noi doi nguon la chain)",
  rc.status === 409 && /Đối soát cần chế độ on-chain/.test(msg(rc)), errOf(rc));
check("(E2) offline: non-admin -> 403", (await call("GET", "/admin/reconcile", null, holder.token)).status === 403);

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` + (failed.length ? `  — ${failed.length} FAIL` : ""));
process.exit(failed.length ? 1 : 0);
