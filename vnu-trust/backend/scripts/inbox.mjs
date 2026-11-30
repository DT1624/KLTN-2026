// KIEM DAC TA docs/DESIGN_HOLDER_CUSTODY.md Phu luc D (GD4, hop thu mu), muc D2 + D3 + D6, phia backend.
//
// Chay tren ca hai backend (moi ben dung tai khoan RIENG, bai hoc #7); CSDL truc tiep bang `docker exec psql`
// (cung cach share-ttl.mjs), TU CHOI CSDL dev `vnu_trust`.
//
//   cd backend && DB_NAME=vnu_trust_test API_BASE=http://localhost:4010/api node scripts/inbox.mjs
//
// Ghi chu pham vi (khong bia tuyen): viec don `DELETE FROM vc_envelopes WHERE purge_after < now()` do ticker 1 gio
// ben trong tien trinh, KHONG co tuyen HTTP de goi => khong kiem duoc o day (D6 cho phep "ticker ngan" nhung
// khong co bien cau hinh duoc dac ta). Phep kiem don nen nam o test don vi cua tung backend.
// Gia dinh dua ra (D3 khong ghi ro): tag sai dinh dang => 400; ackSecret/ackHash la "0x"+64 hex, ackHash = SHA3-256 byte tho.
import { ed25519 } from "@noble/curves/ed25519";
import { seedRole } from "./lib-seed.mjs";
import { sha3_256 } from "@noble/hashes/sha3";
import { execFileSync } from "node:child_process";
import { buildBatch, freeIndices, batchBody, fakeTx, sha3 } from "./lib-v2.mjs";
import { guardBases } from "./lib-guard.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE ?? "http://localhost:4000/api";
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
// Bai hoc #2: 404 "Khong co tuyen" (tuyen chua ton tai) khac 404 nghiep vu (tag la); 400 do truong la/thieu
// khac 400 do phep kiem moi. Ca hai backend dung chung thong diep "Không có tuyến".
const noRoute = (r) => r.status === 404 && /Không có tuyến/.test(msg(r));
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

console.log(`\n=== Hop thu mu (GD4, D2/D3) tren ${API} ===`);
const issuer = await actor("issuer", "Truong kiem thu hop thu");
const holder = await actor("holder", "Sinh vien kiem thu hop thu");
// DID cua hai ben (nhu share-ttl) de che do nghiem ngat/offline deu chap nhan.
for (const a of [issuer, holder]) {
  const doc = { "@context": ["https://www.w3.org/ns/did/v1"], id: a.did };
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
  await call("POST", "/did/save", { did: a.did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
}

// --- (1) cap lo: items co inboxTag + ackHash, KHONG co holderDid/holderAddress ---
const N = 3;
const idx = await freeIndices(call, issuer, N);
const b = buildBatch(API, issuer, holder, idx);
// GD4: buildBatch da niem phong (b.seals).
const seals = b.seals;
const inboxBody = (mutItem) => {
  const body = batchBody(b, fakeTx());
  body.items = body.items.map((it, i) => {
    delete it.holderDid; delete it.holderAddress;
    it.envelope = structuredClone(seals[i].envelope); // clone: cac phep (1d) sua kid, khong duoc lam ban hong dung chung
    it.inboxTag = seals[i].inboxTag; it.ackHash = seals[i].ackHash;
    return it;
  });
  if (mutItem) mutItem(body);
  return body;
};

// (1a) truong cu holderDid con trong item => 400, vi TRUONG LA (bai hoc #2: doc thong diep, khong chi ma)
const bOld = inboxBody((body) => { body.items[0].holderDid = holder.did; });
const rOld = await call("POST", "/issuer/credentials", bOld, issuer.token);
check("(1a) Item con holderDid => 400, thong diep nhac holderDid (truong la)", rOld.status === 400 && /Unrecognized[^;]*'holderDid'|unknown field \\?"holderDid/.test(msg(rOld)) && !/'(inboxTag|ackHash)'|holderAddress: Required/.test(msg(rOld)), errOf(rOld));
const bOld2 = inboxBody((body) => { body.items[0].holderAddress = holder.address; });
const rOld2 = await call("POST", "/issuer/credentials", bOld2, issuer.token);
check("(1a) Item con holderAddress => 400, thong diep nhac holderAddress", rOld2.status === 400 && /Unrecognized[^;]*'holderAddress'|unknown field \\?"holderAddress/.test(msg(rOld2)) && !/'(inboxTag|ackHash)'|holderDid: Required/.test(msg(rOld2)), errOf(rOld2));

// (1b) thieu inboxTag / ackHash => 400 dung ly do
const rNoTag = await call("POST", "/issuer/credentials", inboxBody((body) => { delete body.items[0].inboxTag; }), issuer.token);
check("(1b) Thieu inboxTag => 400, thong diep nhac inboxTag", rNoTag.status === 400 && /inboxTag/.test(msg(rNoTag)) && !/holder(Did|Address): Required|Unrecognized/.test(msg(rNoTag)), errOf(rNoTag));
const rNoAck = await call("POST", "/issuer/credentials", inboxBody((body) => { delete body.items[0].ackHash; }), issuer.token);
check("(1b) Thieu ackHash => 400, thong diep nhac ackHash", rNoAck.status === 400 && /ackHash/.test(msg(rNoAck)) && !/holder(Did|Address): Required|Unrecognized/.test(msg(rNoAck)), errOf(rNoAck));
// (1c) inboxTag khac kid muc holder => 400 (assertEnvelope, D2)
const rMis = await call("POST", "/issuer/credentials", inboxBody((body) => { body.items[0].inboxTag = seals[1].inboxTag; }), issuer.token);
check("(1c) inboxTag != kid muc holder trong phong bi => 400", rMis.status === 400 && !/holder(Did|Address): Required|Unrecognized|inboxTag: Required/.test(msg(rMis)), errOf(rMis));
// (1d) kid holder la dia chi vi (kieu cu) => 400
const rAddrKid = await call("POST", "/issuer/credentials", inboxBody((body) => {
  body.items[0].envelope.recipients[0].kid = holder.address; body.items[0].inboxTag = holder.address;
}), issuer.token);
check("(1d) kid holder la dia chi vi (khong phai ^0x[0-9a-f]{32}$) => 400 (khong phai do truong la / thieu truong)", rAddrKid.status === 400 && !/holder(Did|Address): Required|Unrecognized/.test(msg(rAddrKid)), errOf(rAddrKid));

const rIssue = await call("POST", "/issuer/credentials", inboxBody(), issuer.token);
check("(1) Cap lo voi inboxTag/ackHash, khong holderDid/holderAddress => 201", rIssue.status === 201, errOf(rIssue));
if (rIssue.status !== 201) { console.log("  Khong cap duoc lo, dung som."); }
const issued = rIssue.status === 201;

// --- (2) quet khong dang nhap ---
const epkOf = (s) => s.envelope.recipients.find((r) => r.role === "holder").epk;
const scan = await call("GET", "/inbox/scan?after=0&limit=500");
const list = Array.isArray(scan.data?.data) ? scan.data.data : scan.data?.data?.items;
check("(2) GET /inbox/scan?after=0 khong dang nhap => 200", scan.status === 200 && Array.isArray(list), errOf(scan));
const mine = (list ?? []).filter((x) => seals.some((s) => epkOf(s) === x.epk));
check("(2) Quet thay du epk cua cac phong bi vua cap", issued && mine.length === N, `thay ${mine.length}/${N}`);
// Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D3, sua 26/11): scan tra { seq, epk, tag } de holder so tag cuc bo.
const tagOfEpk = (e) => seals.find((s) => epkOf(s) === e)?.inboxTag;
check("(2) Moi muc quet co dung khoa { seq, epk, tag } va tag == inboxTag da cap",
  mine.length > 0 && mine.every((x) => Object.keys(x).sort().join() === "epk,seq,tag" && x.tag === tagOfEpk(x.epk)), JSON.stringify(mine[0] ?? null));
const seqs = (list ?? []).map((x) => x.seq);
check("(2) seq tang dan", seqs.length > 0 && seqs.every((v, i) => i === 0 || v > seqs[i - 1]), `seq=${seqs.slice(0, 5)}`);
if (mine.length) {
  const after = await call("GET", `/inbox/scan?after=${mine.at(-1).seq}`);
  const l2 = Array.isArray(after.data?.data) ? after.data.data : after.data?.data?.items ?? [];
  check("(2) after=<seq cuoi> khong tra lai cac muc da thay", after.status === 200 && !l2.some((x) => mine.some((m) => m.seq === x.seq)), errOf(after));
}
const sc0 = await call("GET", "/inbox/scan?after=abc");
check("(2) after khong phai so => 400", sc0.status === 400, errOf(sc0));

// --- (3) tai theo tag ---
const T = seals[0];
const get = await call("GET", `/inbox/${T.inboxTag}`);
const g = get.data?.data;
check("(3) GET /inbox/{tag} khong dang nhap => 200 va co envelope + meta", get.status === 200 && !!g?.envelope && !!g?.meta, errOf(get));
check("(3) envelope tra ve dung phong bi da cap (kid holder = tag)",
  g?.envelope?.recipients?.find((r) => r.role === "holder")?.kid === T.inboxTag, "");
const metaKeys = ["vcId", "issuerAddress", "issuerDid", "vcType", "issuedAt", "expiresAt", "statusIndex", "merkleRoot", "merkleProof", "contentHash", "proofValue", "anchorTxHash"];
check("(3) meta co du 12 truong D3", metaKeys.every((k) => g?.meta && k in g.meta), `thieu: ${metaKeys.filter((k) => !(g?.meta && k in g.meta)).join(",")}`);
check("(3) meta.vcId / issuerAddress dung", g?.meta?.vcId === b.vcIds[0] && g?.meta?.issuerAddress === issuer.address, `vcId=${g?.meta?.vcId}`);
const body3 = JSON.stringify(get.data ?? {});
check("(3) Phan hoi KHONG co truong holder* va khong chua dia chi/DID holder",
  get.status === 200 && !/holder_?(did|address)/i.test(body3) && !body3.includes(holder.address.slice(2)) && !body3.includes(holder.did), "");
const gNone = await call("GET", `/inbox/0x${"0".repeat(32)}`);
check("(3) Tag la (dung dinh dang) => 404 nghiep vu (khong phai thieu tuyen)", gNone.status === 404 && !noRoute(gNone), errOf(gNone));
const gBad = await call("GET", `/inbox/${holder.address}`);
check("(3) Tag sai dinh dang (dia chi vi 256 bit) => 400", gBad.status === 400, errOf(gBad));

// --- (4) ack ---
const row = (tag) => {
  const r = sql(`SELECT coalesce(delivered_at::text,'NULL')||'|'||coalesce(purge_after::text,'NULL')||'|'||` +
    `coalesce((purge_after BETWEEN now() + interval '29 days 23 hours' AND now() + interval '30 days 1 hour')::text,'false') FROM vc_envelopes WHERE inbox_tag = '${tag}'`);
  if (r.error) return { error: r.error };
  const [d, p, inWin] = r.out.split("|");
  return { d, p, inWin: inWin === "true" };
};
const ack = (tag, secret, keep) => call("POST", `/inbox/${tag}/ack`, { ackSecret: secret, keep });
const wrong = "0x" + "11".repeat(32);
const before = row(T.inboxTag);
check("(4) Truoc ack: delivered_at va purge_after deu NULL", before.d === "NULL" && before.p === "NULL", before.error ?? `${before.d} | ${before.p}`);
const a1 = await ack(T.inboxTag, wrong, false);
check("(4) Ack SAI bi mat => 403", a1.status === 403, errOf(a1));
const afterBad = row(T.inboxTag);
check("(4) ...va khong doi trang thai (delivered_at van NULL)", afterBad.d === "NULL", afterBad.error ?? afterBad.d);
const a0 = await ack(T.inboxTag, "khong-phai-hex", false);
check("(4) Than ack sai dinh dang => 400 (truoc buoc bam)", a0.status === 400, errOf(a0));
const aU = await ack(`0x${"0".repeat(32)}`, T.ackSecret, false);
check("(4) Ack tag la => 404 nghiep vu (khong phai thieu tuyen)", aU.status === 404 && !noRoute(aU), errOf(aU));
const a2 = await ack(T.inboxTag, T.ackSecret, false);
check("(4) Ack DUNG, keep=false => 200", a2.status === 200, errOf(a2));
const r2 = row(T.inboxTag);
check("(4) delivered_at NOT NULL va purge_after ~ now + 30 ngay", r2.d !== "NULL" && r2.p !== "NULL" && r2.inWin, r2.error ?? `${r2.d} | ${r2.p} | trongkhoang=${r2.inWin}`);
await new Promise((r) => setTimeout(r, 1100));
const a3 = await ack(T.inboxTag, T.ackSecret, false);
const r3 = row(T.inboxTag);
check("(4) Ack lai (idempotent): 200 va delivered_at KHONG doi", a3.status === 200 && r3.d === r2.d, `${errOf(a3)}; ${r2.d} -> ${r3.d}`);
const a4 = await ack(T.inboxTag, T.ackSecret, true);
const r4 = row(T.inboxTag);
check("(4) keep=true => 200, purge_after NULL, delivered_at giu nguyen", a4.status === 200 && r4.p === "NULL" && r4.d === r2.d, `${errOf(a4)}; ${r4.d} | ${r4.p}`);
const a5 = await ack(T.inboxTag, T.ackSecret, false);
const r5 = row(T.inboxTag);
check("(4) Tat giu ho (keep=false) dat lai purge_after ~ now + 30 ngay", a5.status === 200 && r5.inWin, `${r5.p}`);
const k1 = await ack(seals[1].inboxTag, seals[1].ackSecret, true);
const rk = row(seals[1].inboxTag);
check("(4) keep=true ngay lan ack dau => purge_after NULL, delivered_at NOT NULL", k1.status === 200 && rk.p === "NULL" && rk.d !== "NULL", `${errOf(k1)}; ${rk.d} | ${rk.p}`);
const cross = await ack(seals[2].inboxTag, T.ackSecret, false);
check("(4) Bi mat cua phong bi KHAC => 403", cross.status === 403, errOf(cross));
const stillThere = await call("GET", `/inbox/${T.inboxTag}`);
check("(4) Sau ack, phong bi van tai duoc (chua den han don)", stillThere.status === 200, errOf(stillThere));

// --- (5) luoc do + tuyen cu ---
const col = sql(`SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns WHERE table_name='credentials' AND column_name IN ('holder_did','holder_address')`);
check("(5) credentials KHONG con cot holder_did / holder_address", !col.error && col.out === "", col.error ?? `con: ${col.out}`);
const cols = sql(`SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns WHERE table_name='vc_envelopes' AND column_name IN ('seq','inbox_tag','ack_hash','delivered_at','purge_after')`);
check("(5) vc_envelopes co du seq, inbox_tag, ack_hash, delivered_at, purge_after", cols.out === "ack_hash,delivered_at,inbox_tag,purge_after,seq", cols.error ?? `co: ${cols.out}`);
const pv = sql(`SELECT count(*) FROM information_schema.columns WHERE table_name='presentations' AND column_name='vc_ids'`);
check("(5) presentations KHONG con cot vc_ids", pv.out === "0", pv.error ?? `so cot: ${pv.out}`);
for (const p of ["/holder/credentials", `/holder/credentials/${b.vcIds[0]}`, `/holder/credentials/${b.vcIds[0]}/envelope`]) {
  const r = await call("GET", p, null, holder.token);
  check(`(5) GET ${p.replace(b.vcIds[0], ":id")} => 404 (tuyen da bo: 404 "Khong co tuyen")`, noRoute(r), errOf(r));
}
const lk = await call("GET", `/lookup?q=${encodeURIComponent(b.vcIds[0])}`);
const lks = JSON.stringify(lk.data ?? {});
check("(5) /lookup theo vcId tim thay van bang nhung KHONG co holderDid", lk.status === 200 && lks.includes(b.vcIds[0]) && !/holder_?did/i.test(lks) && !lks.includes(holder.did), errOf(lk));
const audN = sql(`SELECT count(*) FROM audit_log WHERE action='vc.issue' AND actor='${issuer.address}'`);
const audH = sql(`SELECT count(*) FROM audit_log WHERE action='vc.issue' AND actor='${issuer.address}' AND detail::text ILIKE '%holder%'`);
check("(5) audit vc.issue co ghi (tien de) va KHONG chua holderDid", !audN.error && Number(audN.out) > 0 && audH.out === "0",
  audN.error ?? audH.error ?? `vc.issue=${audN.out}, chua 'holder'=${audH.out}`);

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` +
  (failed.length ? `  — ${failed.length} FAIL:\n  ${failed.map((f) => f.name).join("\n  ")}` : "  — hop thu mu dung dac ta D2/D3"));
process.exit(failed.length ? 1 : 0);
