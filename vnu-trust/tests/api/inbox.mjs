// PROFILE: offline
// KIEM DAC TA docs/DESIGN_HOLDER_CUSTODY.md Phu luc D (GD4, hop thu mu), muc D2 + D3 + D6, phia backend.
//
// Chay tren ca hai backend (moi ben dung tai khoan RIENG, bai hoc #7); CSDL truc tiep bang `docker exec psql`
// (cung cach share-ttl.mjs), TU CHOI CSDL dev `vnu_trust`.
//
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4010/api node api/inbox.mjs
//
// Ghi chu pham vi (khong bia tuyen): viec don `DELETE FROM vc_envelopes WHERE purge_after < now()` do ticker 1 gio
// ben trong tien trinh, KHONG co tuyen HTTP de goi => khong kiem duoc o day (D6 cho phep "ticker ngan" nhung
// khong co bien cau hinh duoc dac ta). Phep kiem don nen nam o test don vi cua tung backend.
// Gia dinh dua ra (D3 khong ghi ro): tag sai dinh dang => 400; ackSecret/ackHash la "0x"+64 hex, ackHash = SHA3-256 byte tho.
import { ed25519 } from "@noble/curves/ed25519";
import { seedRole } from "../lib/seed.mjs";
import { sha3_256 } from "@noble/hashes/sha3";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildBatch, nextRange, anchorBody, itemsBody, fakeTx, sha3 } from "../lib/batch-builder.mjs";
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
  const doc = didDoc(a.did, a.pub);
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
  await call("POST", "/did/save", { did: a.did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
}

// --- (1) cap lo: items co inboxTag + ackHash, KHONG co holderDid/holderAddress ---
const N = 3;
const idx = await nextRange(call, issuer, N);
const b = buildBatch(API, issuer, holder, idx);
// v3: cap lo 2 buoc -- buoc 1 neo/dang ky lo, cac phep (1a)..(1d) la than buoc 2 (tai phong bi) sai.
const anchorB = await call("POST", "/issuer/batches", anchorBody(b, fakeTx()), issuer.token);
check("(1-v3) buoc 1: dang ky lo (POST /issuer/batches) => 201", anchorB.status === 201, errOf(anchorB));
const ITEMS = `/issuer/batches/${b.root}/items`;
// GD4: buildBatch da niem phong (b.seals).
const seals = b.seals;
const inboxBody = (mutItem) => {
  const body = itemsBody(b);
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
const rOld = await call("POST", ITEMS, bOld, issuer.token);
check("(1a) Item con holderDid => 400, thong diep nhac holderDid (truong la)", rOld.status === 400 && /Unrecognized[^;]*'holderDid'|unknown field \\?"holderDid/.test(msg(rOld)) && !/'(inboxTag|ackHash)'|holderAddress: Required/.test(msg(rOld)), errOf(rOld));
const bOld2 = inboxBody((body) => { body.items[0].holderAddress = holder.address; });
const rOld2 = await call("POST", ITEMS, bOld2, issuer.token);
check("(1a) Item con holderAddress => 400, thong diep nhac holderAddress", rOld2.status === 400 && /Unrecognized[^;]*'holderAddress'|unknown field \\?"holderAddress/.test(msg(rOld2)) && !/'(inboxTag|ackHash)'|holderDid: Required/.test(msg(rOld2)), errOf(rOld2));

// (1b) thieu inboxTag / ackHash => 400 dung ly do
const rNoTag = await call("POST", ITEMS, inboxBody((body) => { delete body.items[0].inboxTag; }), issuer.token);
check("(1b) Thieu inboxTag => 400, thong diep nhac inboxTag", rNoTag.status === 400 && /inboxTag/.test(msg(rNoTag)) && !/holder(Did|Address): Required|Unrecognized/.test(msg(rNoTag)), errOf(rNoTag));
const rNoAck = await call("POST", ITEMS, inboxBody((body) => { delete body.items[0].ackHash; }), issuer.token);
check("(1b) Thieu ackHash => 400, thong diep nhac ackHash", rNoAck.status === 400 && /ackHash/.test(msg(rNoAck)) && !/holder(Did|Address): Required|Unrecognized/.test(msg(rNoAck)), errOf(rNoAck));
// (1c) inboxTag khac kid muc holder => 400 (assertEnvelope, D2)
const rMis = await call("POST", ITEMS, inboxBody((body) => { body.items[0].inboxTag = seals[1].inboxTag; }), issuer.token);
check("(1c) inboxTag != kid muc holder trong phong bi => 400", rMis.status === 400 && !/holder(Did|Address): Required|Unrecognized|inboxTag: Required/.test(msg(rMis)), errOf(rMis));
// (1d) kid holder la dia chi vi (kieu cu) => 400
const rAddrKid = await call("POST", ITEMS, inboxBody((body) => {
  body.items[0].envelope.recipients[0].kid = holder.address; body.items[0].inboxTag = holder.address;
}), issuer.token);
check("(1d) kid holder la dia chi vi (khong phai ^0x[0-9a-f]{32}$) => 400 (khong phai do truong la / thieu truong)", rAddrKid.status === 400 && !/holder(Did|Address): Required|Unrecognized/.test(msg(rAddrKid)), errOf(rAddrKid));

const rIssue = await call("POST", ITEMS, inboxBody(), issuer.token);
check("(1) Cap lo voi inboxTag/ackHash, khong holderDid/holderAddress => 201", rIssue.status === 201, errOf(rIssue));
if (rIssue.status !== 201) { console.log("  Khong cap duoc lo, dung som."); }
const issued = rIssue.status === 201;

// --- (2) quet khong dang nhap ---
const epkOf = (s) => s.envelope.recipients.find((r) => r.role === "holder").epk;
// Quet HET cac trang (toi da 500 muc/trang, theo `next`): CSDL dung chung voi cac bo api khac (thu tu chay theo ten tep) nen phong bi cua bo nay
// co the nam sau trang dau; truoc day bo nay chi doc trang dau va chi xanh khi chay som, truoc cac bo cap nhieu phong bi (contract.mjs).
async function scanEverything() {
  const items = []; let after = 0, first = null;
  for (;;) {
    const r = await call("GET", `/inbox/scan?after=${after}&limit=500`);
    first ??= r;
    const page = Array.isArray(r.data?.data) ? r.data.data : r.data?.data?.items;
    if (!Array.isArray(page)) return { first, items: first === r ? undefined : items };
    items.push(...page);
    if (page.length < 500) return { first, items };
    after = r.data.data.next ?? page.at(-1).seq;
  }
}
const full = await scanEverything();
const scan = full.first;
const list = full.items;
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

const row = (tag) => {
  const r = sql(`SELECT coalesce(delivered_at::text,'NULL')||'|'||coalesce(purge_after::text,'NULL')||'|'||` +
    `coalesce((purge_after BETWEEN now() + interval '29 days 23 hours' AND now() + interval '30 days 1 hour')::text,'false') FROM vc_envelopes WHERE inbox_tag = '${tag}'`);
  if (r.error) return { error: r.error };
  const [d, p, inWin] = r.out.split("|");
  return { d, p, inWin: inWin === "true" };
};
// --- (3) mo theo tag ---
// DAC TA DOI 03/12/2026 (A1, .run/agent/89-spec.md S1): GET /inbox/{tag} BO (ai biet tag cung doc duoc meta/contentHash);
// thay bang POST /inbox/open-batch, khoa bang ackSecret: moi muc {tag, ackSecret} -> ok(+envelope+meta) | not_found | forbidden.
const T = seals[0];
const open = (items, extra) => call("POST", "/inbox/open-batch", { items, ...extra });
const callRaw = async (p, raw) => {
  const r = await fetch(API + p, { method: "POST", headers: { "content-type": "application/json" }, body: raw });
  return { status: r.status, data: await r.json().catch(() => null) };
};
const itemsOf = (r) => r.data?.data?.items;
const get = await open([{ tag: T.inboxTag, ackSecret: T.ackSecret }]);
const g = itemsOf(get)?.[0];
check("(3) POST /inbox/open-batch khong dang nhap, ackSecret dung => 200, status ok, co envelope + meta",
  get.status === 200 && g?.status === "ok" && g?.tag === T.inboxTag && !!g?.envelope && !!g?.meta, errOf(get));
check("(3) envelope tra ve dung phong bi da cap (kid holder = tag)",
  g?.envelope?.recipients?.find((r) => r.role === "holder")?.kid === T.inboxTag, "");
const metaKeys = ["vcId", "issuerAddress", "issuerDid", "vcType", "issuedAt", "expiresAt", "statusIndex", "merkleRoot", "merkleProof", "contentHash", "proofValue", "anchorTxHash"];
check("(3) meta co du 12 truong D3 va KHONG them truong nao khac", metaKeys.every((k) => g?.meta && k in g.meta) && Object.keys(g?.meta ?? {}).length === 12,
  `thieu: ${metaKeys.filter((k) => !(g?.meta && k in g.meta)).join(",")}; co: ${Object.keys(g?.meta ?? {}).join(",")}`);
check("(3) meta.vcId / issuerAddress / merkleRoot / statusIndex dung", g?.meta?.vcId === b.vcIds[0] && g?.meta?.issuerAddress === issuer.address && g?.meta?.merkleRoot === b.root && g?.meta?.statusIndex === idx[0],
  `vcId=${g?.meta?.vcId}`);
const body3 = JSON.stringify(get.data ?? {});
check("(3) Phan hoi KHONG co truong holder* va khong chua dia chi/DID holder",
  get.status === 200 && !/holder_?(did|address)/i.test(body3) && !body3.includes(holder.address.slice(2)) && !body3.includes(holder.did), "");
// Tuyen cu da bo: 404 "Khong co tuyen" (bai hoc #2: khac 404 nghiep vu "Khong tim thay hop thu")
const oldGet = await call("GET", `/inbox/${T.inboxTag}`);
check("(3) GET /inbox/{tag} (tuyen cu) => 404 'Khong co tuyen' va KHONG lo meta/contentHash", noRoute(oldGet) && !/contentHash|envelope/.test(JSON.stringify(oldGet.data ?? "")), errOf(oldGet));
const oldGet2 = await call("GET", `/inbox/${holder.address}`);
check("(3) GET /inbox/{dia chi vi} => 404 'Khong co tuyen' (khong con 400 theo dinh dang the)", noRoute(oldGet2), errOf(oldGet2));
const gNone = await open([{ tag: `0x${"0".repeat(32)}`, ackSecret: T.ackSecret }]);
check("(3) Tag la (dung dinh dang) => 200, status not_found, khong co envelope/meta", gNone.status === 200 && itemsOf(gNone)?.[0]?.status === "not_found" && !("envelope" in itemsOf(gNone)[0]) && !("meta" in itemsOf(gNone)[0]), errOf(gNone));
const gBad = await open([{ tag: holder.address, ackSecret: T.ackSecret }]);
check("(3) Tag sai dinh dang (dia chi vi 256 bit) => 400", gBad.status === 400 && /tag/.test(msg(gBad)), errOf(gBad));

// --- (3b) open-batch: hinh dang than (moi ca 400 phai la 400 vi DUNG ly do, khong vi tuyen khong ton tai) ---
console.log("\n  -- open-batch: kiem hinh dang than --");
const okItem = { tag: T.inboxTag, ackSecret: T.ackSecret };
const tagN = (i) => "0x" + i.toString(16).padStart(32, "0");
const bad400 = async (name, resP, re) => {
  const r = await resP;
  check(`(3b) ${name} => 400`, r.status === 400 && !noRoute(r) && (re ? re.test(msg(r)) : true), errOf(r));
};
await bad400("than la mang (khong phai object)", callRaw("/inbox/open-batch", "[]"));
await bad400("than la chuoi", callRaw("/inbox/open-batch", '"x"'));
await bad400("than la null", callRaw("/inbox/open-batch", "null"));
await bad400("than rong {} (thieu items)", callRaw("/inbox/open-batch", "{}"));
await bad400("items khong phai mang", callRaw("/inbox/open-batch", JSON.stringify({ items: "x" })));
await bad400("items la object", callRaw("/inbox/open-batch", JSON.stringify({ items: okItem })));
await bad400("truong la o than (thua)", open([okItem], { thua: 1 }), /thua/);
await bad400("items rong (0 phan tu)", open([]));
await bad400("51 phan tu (tran 50)", open(Array.from({ length: 51 }, (_, i) => ({ tag: tagN(i + 1), ackSecret: T.ackSecret }))));
await bad400("phan tu thieu ackSecret", open([{ tag: T.inboxTag }]), /ackSecret/);
await bad400("phan tu thieu tag", open([{ ackSecret: T.ackSecret }]), /tag/);
await bad400("phan tu ackSecret sai dinh dang", open([{ tag: T.inboxTag, ackSecret: "khong-phai-hex" }]), /ackSecret/);
await bad400("phan tu tag viet hoa", open([{ tag: T.inboxTag.toUpperCase().replace("0X", "0x"), ackSecret: T.ackSecret }]), /tag/);
await bad400("phan tu co truong la (keep)", open([{ ...okItem, keep: true }]), /keep/);
await bad400("phan tu la null", open([null]));
await bad400("phan tu la chuoi", open(["x"]));
await bad400("tag trung trong cung yeu cau", open([okItem, { tag: seals[1].inboxTag, ackSecret: seals[1].ackSecret }, okItem]));
const mixed = await open([okItem, { tag: tagN(7), ackSecret: "sai" }]);
check("(3b) 1 phan tu sai dinh dang lam hong CA yeu cau (400, khong tra ket qua tung phan)", mixed.status === 400 && !itemsOf(mixed), errOf(mixed));
const r50 = await open(Array.from({ length: 50 }, (_, i) => ({ tag: tagN(i + 1), ackSecret: T.ackSecret })));
check("(3b) dung 50 phan tu (bien tren) => 200, 50 ket qua not_found", r50.status === 200 && itemsOf(r50)?.length === 50 && itemsOf(r50).every((x) => x.status === "not_found"), errOf(r50));

// --- (3c) ket qua tung phan tu doc lap, dung thu tu gui ---
console.log("\n  -- open-batch: ket qua tung phan tu --");
const ord = await open([
  { tag: seals[2].inboxTag, ackSecret: seals[2].ackSecret },   // ok
  { tag: tagN(0xdead), ackSecret: T.ackSecret },                // not_found
  { tag: seals[0].inboxTag, ackSecret: seals[1].ackSecret },    // forbidden (bi mat cua phong bi KHAC)
  { tag: seals[1].inboxTag, ackSecret: seals[1].ackSecret },    // ok
]);
const oi = itemsOf(ord) ?? [];
check("(3c) thu tu ket qua = thu tu gui; status [ok, not_found, forbidden, ok]",
  ord.status === 200 && oi.map((x) => x.status).join() === "ok,not_found,forbidden,ok" &&
  oi.map((x) => x.tag).join() === [seals[2].inboxTag, tagN(0xdead), seals[0].inboxTag, seals[1].inboxTag].join(), errOf(ord) + " " + oi.map((x) => x.status));
check("(3c) muc ok dung phong bi + meta cua DUNG tag (khong lan sang muc khac)",
  oi[0]?.meta?.vcId === b.vcIds[2] && oi[3]?.meta?.vcId === b.vcIds[1] &&
  oi[0]?.envelope?.recipients?.find((r) => r.role === "holder")?.kid === seals[2].inboxTag, `${oi[0]?.meta?.vcId} ${oi[3]?.meta?.vcId}`);
check("(3c) forbidden / not_found KHONG lo envelope, meta, contentHash",
  [oi[1], oi[2]].every((x) => x && !("envelope" in x) && !("meta" in x)) && !/contentHash/.test(JSON.stringify([oi[1], oi[2]])), JSON.stringify([oi[1], oi[2]]));
const rev = await open([...oi.map((x, i) => ({ tag: x.tag, ackSecret: [seals[2], T, seals[1], seals[1]][i].ackSecret })).reverse()]);
check("(3c) dao thu tu gui => ket qua cung dao theo",
  rev.status === 200 && itemsOf(rev)?.map((x) => x.status).join() === "ok,forbidden,not_found,ok" && itemsOf(rev)?.[0]?.tag === seals[1].inboxTag, errOf(rev));
const sec0 = await open([{ tag: seals[0].inboxTag, ackSecret: "0x" + "00".repeat(32) }]);
check("(3c) ackSecret toan 0 (dung dinh dang, sai gia tri) => forbidden, khong phai 400", sec0.status === 200 && itemsOf(sec0)?.[0]?.status === "forbidden", errOf(sec0));
const stateOpen = row(seals[0].inboxTag);
check("(3c) open-batch KHONG doi trang thai (delivered_at van NULL ke ca khi mo ok)", stateOpen.d === "NULL" && stateOpen.p === "NULL", stateOpen.error ?? `${stateOpen.d}|${stateOpen.p}`);

// --- (4) ack ---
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
// Dac ta doi 03/12/2026 (A1): doc lai bang open-batch thay cho GET /inbox/{tag} da bo.
const stillThere = await open([{ tag: T.inboxTag, ackSecret: T.ackSecret }]);
check("(4) Sau ack, phong bi van mo duoc (chua den han don)", stillThere.status === 200 && itemsOf(stillThere)?.[0]?.status === "ok", errOf(stillThere));

// --- (4b) ack-batch (S1, dac ta 03/12/2026): ngu nghia tung phan tu = ack don; hinh dang than kiem nhu open-batch ---
console.log("\n  -- ack-batch --");
const ackB = (items, extra) => call("POST", "/inbox/ack-batch", { items, ...extra });
const ai = (s, keep = false) => ({ tag: s.inboxTag, ackSecret: s.ackSecret, keep });
const abad = async (name, resP, re) => {
  const r = await resP;
  check(`(4b) ack-batch: ${name} => 400`, r.status === 400 && !noRoute(r) && (re ? re.test(msg(r)) : true), errOf(r));
};
await abad("than la mang", callRaw("/inbox/ack-batch", "[]"));
await abad("than rong {}", callRaw("/inbox/ack-batch", "{}"));
await abad("truong la o than", ackB([ai(seals[2])], { thua: 1 }), /thua/);
await abad("items rong", ackB([]));
await abad("51 phan tu", ackB(Array.from({ length: 51 }, (_, i) => ({ tag: tagN(i + 1), ackSecret: T.ackSecret, keep: false }))));
await abad("phan tu thieu keep (nhu ack don)", ackB([{ tag: seals[2].inboxTag, ackSecret: seals[2].ackSecret }]), /keep/);
await abad("keep khong phai boolean", ackB([{ ...ai(seals[2]), keep: "true" }]), /keep/);
await abad("ackSecret sai dinh dang", ackB([{ ...ai(seals[2]), ackSecret: "khong-phai-hex" }]), /ackSecret/);
await abad("tag sai dinh dang", ackB([{ ...ai(seals[2]), tag: holder.address }]), /tag/);
await abad("phan tu co truong la", ackB([{ ...ai(seals[2]), thua: 1 }]), /thua/);
await abad("tag trung", ackB([ai(seals[2]), ai(seals[2], true)]));
const abMixed = await ackB([ai(seals[2]), { ...ai(seals[1]), ackSecret: "sai" }]);
check("(4b) 1 phan tu sai dinh dang => 400 CA yeu cau va KHONG ack phan tu hop le", abMixed.status === 400 && row(seals[2].inboxTag).d === "NULL", errOf(abMixed) + " " + row(seals[2].inboxTag).d);
const s0b = row(seals[0].inboxTag), s1b = row(seals[1].inboxTag);
const abr = await ackB([ai(seals[2], false), { tag: tagN(0xbeef), ackSecret: T.ackSecret, keep: false }, { tag: seals[0].inboxTag, ackSecret: seals[1].ackSecret, keep: true }, ai(seals[1], false)]);
const abi = itemsOf(abr) ?? [];
check("(4b) ack-batch ket qua theo thu tu gui: [ok, not_found, forbidden, ok]",
  abr.status === 200 && abi.map((x) => x.status).join() === "ok,not_found,forbidden,ok" && abi[0]?.tag === seals[2].inboxTag && abi[3]?.tag === seals[1].inboxTag, errOf(abr) + " " + JSON.stringify(abi).slice(0, 200));
const s2a = row(seals[2].inboxTag), s0a = row(seals[0].inboxTag), s1a = row(seals[1].inboxTag);
check("(4b) muc ok keep=false: delivered_at NOT NULL, purge_after ~ now + 30 ngay (nhu ack don)", s2a.d !== "NULL" && s2a.inWin, `${s2a.d} | ${s2a.p} | ${s2a.inWin}`);
check("(4b) muc forbidden KHONG doi trang thai (keep=true bi tu choi: purge_after cua seals[0] giu nguyen)", s0a.d === s0b.d && s0a.p === s0b.p, `${s0b.p} -> ${s0a.p}`);
check("(4b) muc ok tat giu ho (seals[1]: keep true -> false) dat lai purge_after ~ now + 30 ngay, delivered_at giu nguyen", s1b.p === "NULL" && s1a.inWin && s1a.d === s1b.d, `${s1b.p} -> ${s1a.p}; ${s1b.d} -> ${s1a.d}`);
const abk = await ackB([ai(seals[2], true)]);
const s2k = row(seals[2].inboxTag);
check("(4b) goi lai (idempotent) keep=true => ok, purge_after NULL, delivered_at khong doi", abk.status === 200 && itemsOf(abk)?.[0]?.status === "ok" && s2k.p === "NULL" && s2k.d === s2a.d, `${errOf(abk)}; ${s2a.d} -> ${s2k.d} | ${s2k.p}`);
const abAfter = await open([{ tag: seals[2].inboxTag, ackSecret: seals[2].ackSecret }]);
check("(4b) sau ack-batch phong bi van mo duoc bang open-batch", itemsOf(abAfter)?.[0]?.status === "ok", errOf(abAfter));

// --- (4c) bien 50 cua ack-batch; (4d) ke chi co tag (tu scan), khong co ackSecret, khong thu duoc gi tu moi phan hoi cong khai ---
console.log("\n  -- bien ack-batch + ke tan cong chi co tag --");
const ab50 = await ackB(Array.from({ length: 50 }, (_, i) => ({ tag: tagN(i + 0x1000), ackSecret: T.ackSecret, keep: false })));
check("(4c) ack-batch dung 50 phan tu (bien tren) => 200, 50 ket qua not_found", ab50.status === 200 && itemsOf(ab50)?.length === 50 && itemsOf(ab50).every((x) => x.status === "not_found"), errOf(ab50));
const secretsOf = b.items.flatMap((it) => [it.contentHash, it.proofValue, ...(it.merkleProof ?? [])]).filter(Boolean);
const leaks = (r) => { const t = JSON.stringify(r.data ?? ""); return secretsOf.filter((x) => t.includes(x)).length + (/"(contentHash|merkleProof|proofValue|content_hash|proof_value)"/.test(t) ? 1 : 0); };
const scanFull = await scanEverything();
const scanAll = scanFull.first;   // phan hoi trang dau, dua vao danh sach "ke tan cong chi co tag" ben duoi
const scanTags = (scanFull.items ?? []).filter((x) => seals.some((z) => z.inboxTag === x.tag));
check("(4d) scan cong khai tra duoc tag cua cac phong bi (tien de cua ke tan cong)", scanTags.length === seals.length, `${scanTags.length}/${seals.length}`);
const zero = "0x" + "00".repeat(T.ackSecret.replace(/^0x/, "").length / 2);
const atk = [];
atk.push(["scan", scanAll]);
atk.push(["open-batch ackSecret sai", await open(scanTags.map((x) => ({ tag: x.tag, ackSecret: zero })))]);
atk.push(["open-batch bi mat cua phong bi khac", await open(scanTags.map((x, i) => ({ tag: x.tag, ackSecret: seals[(i + 1) % seals.length].ackSecret })))]);
atk.push(["ack-batch ackSecret sai", await ackB(scanTags.map((x) => ({ tag: x.tag, ackSecret: zero, keep: true })))]);
atk.push(["ack don ackSecret sai", await ack(scanTags[0].tag, zero, true)]);
atk.push(["GET /inbox/{tag} (tuyen cu)", await call("GET", `/inbox/${scanTags[0].tag}`)]);
atk.push(["open-batch 400 (thieu ackSecret)", await open([{ tag: scanTags[0].tag }])]);
for (const [name, r] of atk) check(`(4d) ${name}: than khong chua ContentHash/merkleProof/proofValue (${r.status})`, leaks(r) === 0, `${leaks(r)} dau hieu ro ri: ${JSON.stringify(r.data).slice(0, 160)}`);
check("(4d) open-batch ackSecret sai: moi muc forbidden, khong envelope/meta", itemsOf(atk[1][1])?.every((x) => x.status === "forbidden" && !("envelope" in x) && !("meta" in x)), JSON.stringify(itemsOf(atk[1][1])).slice(0, 160));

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


// =====================================================================================================
// --- (6) GET /inbox/marks (137.5 #3) tren backend MOI (bo dem 5 phut toan cuc nen can tien trinh sach) ---
// --- (7) PurgeUnclaimedEnvelopes + INBOX_UNCLAIMED_TTL_DAYS (137.5 #2): ticker 1 gio khong goi duoc tu ngoai, nen
//         dung hai tien trinh rieng (cong 4194, PURGE_INTERVAL_SEC=1) tren CSDL kiem thu: TTL=0 (tat) roi TTL=5 ngay.
// Ban build tu chinh ma nguon backend-go (ke ca ban dang bi dot bien).
// =====================================================================================================
const GO_DIR = fileURLToPath(new URL("../../backend-go/", import.meta.url));
const SPAWN_PORT = 4194 + Number(process.env.MUT_PORT_OFFSET ?? 0); // song-song.py: moi manh mot cong
const SPAWN_BASE = `http://localhost:${SPAWN_PORT}/api`;
const work = mkdtempSync(join(tmpdir(), "inbox-purge-"));
let bin = null;
try {
  execFileSync("go", ["build", "-o", join(work, "srv"), "./cmd/server"], { cwd: GO_DIR, env: { ...process.env, GOFLAGS: "-mod=mod" }, stdio: ["ignore", "pipe", "pipe"] });
  bin = join(work, "srv");
} catch (e) { check("(6/7) dung duoc ban build backend de chay rieng", false, String(e.stderr ?? e.message).slice(0, 200)); }
let lastSpawnLog = "";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Giong backend-go/run.sh: bien da dat san trong moi truong thang tep .env (de co DB_HOST/DB_PORT/DB_PASSWORD cua may).
const dotenv = {};
if (existsSync(GO_DIR + ".env")) for (const ln of readFileSync(GO_DIR + ".env", "utf8").split("\n")) { const m = /^([A-Z_][A-Z0-9_]*)=(.*)$/.exec(ln); if (m) dotenv[m[1]] = m[2]; }
async function startSrv(ttlDays) {
  const env = { ...dotenv, ...process.env, PORT: String(SPAWN_PORT), DB_NAME: DBN, JWT_SECRET: "j".repeat(48), CONTRACT_ADDRESS: "0x" + "ab".repeat(32),
    VERIFY_ONCHAIN: "false", IPFS_PROVIDER: "mock", PINATA_JWT: "", LOG_LEVEL: "warn", PURGE_INTERVAL_SEC: "1",
    INBOX_UNCLAIMED_TTL_DAYS: String(ttlDays), RATE_LIMIT_PER_MIN: "100000", AUTH_RATE_LIMIT_PER_MIN: "5000" };
  const p = spawn(bin, [], { cwd: work, env, stdio: ["ignore", "pipe", "pipe"] });
  p.log = ""; p.stdout.on("data", (d) => (p.log += d)); p.stderr.on("data", (d) => (p.log += d));
  for (let i = 0; i < 60; i++) {
    if (p.exitCode !== null) { lastSpawnLog = `thoat ${p.exitCode}: ${p.log.slice(-300)}`; return null; }
    try { if ((await fetch(`${SPAWN_BASE}/health`)).ok) return p; } catch { /* chua len */ }
    await sleep(250);
  }
  lastSpawnLog = `khong len /health sau 15 s: ${p.log.slice(-300)}`; p.kill("SIGKILL"); return null;
}
async function stopSrv(p) {
  if (!p || p.exitCode !== null) return;
  p.kill("SIGTERM");
  for (let i = 0; i < 40 && p.exitCode === null; i++) await sleep(250);
  if (p.exitCode === null) p.kill("SIGKILL");
}
const callAt = async (base, m, pth) => { const r = await fetch(base + pth, { method: m }); return { status: r.status, data: await r.json().catch(() => null) }; };
const seqOf = (tag) => Number(sql(`SELECT seq FROM vc_envelopes WHERE inbox_tag = '${tag}'`).out);
const exists = (tag) => sql(`SELECT count(*) FROM vc_envelopes WHERE inbox_tag = '${tag}'`).out;
// 1c: don phong bi xoa them credentials.content_hash (= '') cua van bang tuong ung, GIU proof_value.
const vcOf = (tag) => sql(`SELECT vc_id FROM vc_envelopes WHERE inbox_tag = '${tag}'`).out;
const chashOf = (vc) => sql(`SELECT content_hash FROM credentials WHERE vc_id = '${vc}'`);
const pvalOf = (vc) => sql(`SELECT proof_value FROM credentials WHERE vc_id = '${vc}'`);
const sumLog = (log, msgText) => [...log.matchAll(new RegExp(`msg="${msgText}" số=(\\d+)`, "g"))].reduce((t, m) => t + Number(m[1]), 0);
const backdate = (tag, ts) => sql(`UPDATE vc_envelopes SET created_at = '${ts}' WHERE inbox_tag = '${tag}'`);
async function issueEnvs(n) {
  const ix = await nextRange(call, issuer, n);
  const bb = buildBatch(API, issuer, holder, ix);
  const ra = await call("POST", "/issuer/batches", anchorBody(bb, fakeTx()), issuer.token);
  const r = ra.status === 201 ? await call("POST", `/issuer/batches/${bb.root}/items`, itemsBody(bb), issuer.token) : ra;
  if (r.status !== 201) throw new Error("cap lo that bai: " + errOf(r));
  return bb.seals.map((x) => x);
}

let srvX = null, srvY = null;
if (bin) try {
  // ---------- (6) marks ----------
  const [m0, m1, m2, nt] = await issueEnvs(4);
  const T0 = m0.inboxTag, T1 = m1.inboxTag, T2 = m2.inboxTag, TN = nt.inboxTag;
  const setup = [backdate(T0, "2020-03-31 23:30:00+00"), backdate(T1, "2020-04-01 00:30:00+00"), backdate(T2, "2020-04-15 12:00:00+00"),
    backdate(TN, "2020-02-10 00:00:00+00"), sql(`UPDATE vc_envelopes SET inbox_tag = NULL WHERE inbox_tag = '${TN}'`)];
  const snap = (tag) => { const vc = vcOf(tag); return { vc, h: chashOf(vc).out, pv: pvalOf(vc).out }; };
  const [s0, s1, s2] = [snap(T0), snap(T1), snap(T2)]; // truoc khi bi don (7b)
  check("(7) tien de: 3 van bang cua phong bi nam 2020 co content_hash va proof_value khac rong (truoc khi don)", [s0, s1, s2].every((x) => x.vc && /^0x[0-9a-f]{64}$/.test(x.h) && x.pv.length > 20), JSON.stringify([s0, s1, s2].map((x) => [x.h.slice(0, 10), x.pv.length])));
  check("(6) tien de: gieo 3 phong bi thang 2020-03/04 (bien UTC 23:30 / 00:30) + 1 hang khong inbox_tag", setup.every((x) => !x.error), setup.map((x) => x.error).filter(Boolean).join(";"));
  srvX = await startSrv(0);
  check("(6) tien trinh backend rieng (TTL=0, tick 1s) khoi dong", !!srvX, lastSpawnLog);
  if (srvX) {
    const bad = await callAt(SPAWN_BASE, "GET", "/inbox/marks?x=1");
    check("(6) GET /inbox/marks?x=1 => 400 'Tham số không được nhận: x'", bad.status === 400 && bad.data?.error === "Tham số không được nhận: x", errOf(bad));
    const mk = await callAt(SPAWN_BASE, "GET", "/inbox/marks");
    const marks = mk.data?.data?.marks;
    check("(6) GET /inbox/marks khong dang nhap => 200, data = { marks: [...] } (dung mot khoa)", mk.status === 200 && Object.keys(mk.data?.data ?? {}).join() === "marks" && Array.isArray(marks), errOf(mk));
    check("(6) moi muc co dung khoa { month: YYYY-MM, seq: so nguyen >= 0 }, thang tang dan",
      (marks ?? []).length > 0 && marks.every((x) => Object.keys(x).sort().join() === "month,seq" && /^\d{4}-\d{2}$/.test(x.month) && Number.isInteger(x.seq) && x.seq >= 0)
      && marks.every((x, i) => i === 0 || x.month > marks[i - 1].month), JSON.stringify(marks).slice(0, 200));
    const mo = (m) => marks?.find((x) => x.month === m);
    // Gia tri ky vong tinh tu seq doc truc tiep tung hang (khong dung truy van cua may chu), ngay do chinh test dat.
    check("(6) 2020-03 (chi hang 23:30 UTC ngay 31/3): seq = seq(hang) - 1", mo("2020-03")?.seq === seqOf(T0) - 1, `${JSON.stringify(mo("2020-03"))} seq=${seqOf(T0)}`);
    check("(6) 2020-04 (00:30 UTC ngay 1/4 va 15/4): seq = min(seq) - 1 (lech UTC: 00:30Z thuoc thang 4)", mo("2020-04")?.seq === Math.min(seqOf(T1), seqOf(T2)) - 1, `${JSON.stringify(mo("2020-04"))} seq=${seqOf(T1)},${seqOf(T2)}`);
    check("(6) 2020-02 (chi co hang khong inbox_tag) KHONG xuat hien", !mo("2020-02"), JSON.stringify(mo("2020-02")));
    const curMonth = new Date().toISOString().slice(0, 7);
    check("(6) thang hien tai (UTC) co mat va seq <= seq cua lo dau - 1", !!mo(curMonth) && mo(curMonth).seq <= Math.min(...seals.map((x) => seqOf(x.inboxTag))) - 1, JSON.stringify(mo(curMonth)));
    for (const [mth, tag] of [["2020-03", T0], ["2020-04", T1]]) {
      const sc = await callAt(SPAWN_BASE, "GET", `/inbox/scan?after=${mo(mth)?.seq}&limit=1`);
      const first = sc.data?.data?.items?.[0];
      check(`(6) quet after=seq(${mth}) tra DUNG hang dau thang (seq = mark+1)`, sc.status === 200 && first?.seq === mo(mth)?.seq + 1 && first?.tag === tag, JSON.stringify(first));
    }
    // Dem 5 phut toan cuc: doi du lieu roi goi lai (cung tien trinh, < 5 phut) van tra ket qua cu.
    const [late] = await issueEnvs(1);
    backdate(late.inboxTag, "2019-12-05 08:00:00+00");
    const mk2 = await callAt(SPAWN_BASE, "GET", "/inbox/marks");
    check("(6) bo dem 5 phut: du lieu moi (2019-12) CHUA hien trong lan goi thu hai", mk2.status === 200 && !mk2.data?.data?.marks?.some((x) => x.month === "2019-12")
      && JSON.stringify(mk2.data?.data) === JSON.stringify(mk.data?.data), JSON.stringify(mk2.data?.data?.marks?.slice(0, 3)));
    // ---------- (7a) TTL=0 => tat ----------
    await sleep(3500); // >= 3 nhip don 1s
    check("(7) INBOX_UNCLAIMED_TTL_DAYS=0 => tat: 3 phong bi chua nhan tu nam 2020 VAN con sau >= 3 nhip don",
      exists(T0) === "1" && exists(T1) === "1" && exists(T2) === "1", `${exists(T0)}${exists(T1)}${exists(T2)}`);
  }
  await stopSrv(srvX); srvX = null;

  // ---------- (7b) TTL=5 ----------
  const [pNew, pEdge, pOld, pAck, pHeld, pExp] = await issueEnvs(6);
  const sn = Object.fromEntries([["pNew", pNew], ["pEdge", pEdge], ["pOld", pOld], ["pAck", pAck], ["pHeld", pHeld], ["pExp", pExp]].map(([k, v]) => [k, snap(v.inboxTag)]));
  check("(7) tien de: 6 van bang moi co content_hash va proof_value khac rong", Object.values(sn).every((x) => x.vc && /^0x[0-9a-f]{64}$/.test(x.h) && x.pv.length > 20));
  const ackR = await call("POST", "/inbox/ack-batch", { items: [{ tag: pAck.inboxTag, ackSecret: pAck.ackSecret, keep: false }, { tag: pHeld.inboxTag, ackSecret: pHeld.ackSecret, keep: true }, { tag: pExp.inboxTag, ackSecret: pExp.ackSecret, keep: false }] });
  check("(7) tien de: ack phong bi pAck (keep=false) va pHeld (keep=true) => ok", ackR.status === 200 && ackR.data?.data?.items?.every((x) => x.status === "ok"), errOf(ackR));
  const dl = (tag, iv) => sql(`UPDATE vc_envelopes SET created_at = now() - interval '${iv}' WHERE inbox_tag = '${tag}'`);
  const set7 = [dl(pNew.inboxTag, "3 days"), dl(pEdge.inboxTag, "4 days 23 hours"), dl(pOld.inboxTag, "5 days 1 hour"), dl(pAck.inboxTag, "6 days"), dl(pHeld.inboxTag, "6 days")];
  check("(7) tien de: dat created_at cho 5 phong bi (3d, 4d23h chua nhan; 5d1h chua nhan; 6d da nhan; 6d giu ho)", set7.every((x) => !x.error), set7.map((x) => x.error).filter(Boolean).join(";"));
  // pExp: da nhan (keep=false) va HET han giu ho (purge_after o qua khu) => chi duong PurgeExpiredEnvelopes xoa duoc (khong phai duong 'chua nhan').
  const pa = sql(`UPDATE vc_envelopes SET purge_after = now() - interval '1 hour' WHERE inbox_tag = '${pExp.inboxTag}'`);
  check("(7) tien de: pExp da nhan, purge_after o qua khu (1 gio truoc)", !pa.error, pa.error ?? "");
  // Gia tri doi chieu doc lap tu CSDL: so phong bi se bi moi duong don (de doi chieu so ghi o nhat ky = so hang ham tra ve).
  const nUnc = Number(sql(`SELECT count(*) FROM vc_envelopes WHERE delivered_at IS NULL AND created_at < now() - interval '5 days'`).out);
  const nExp = Number(sql(`SELECT count(*) FROM vc_envelopes WHERE purge_after < now()`).out);
  check("(7) tien de: duong 'chua nhan' se don >= 4 (T0,T1,T2,pOld); duong 'het han' >= 1 (pExp)", nUnc >= 4 && nExp >= 1, `nUnc=${nUnc} nExp=${nExp}`);
  srvY = await startSrv(5);
  check("(7) tien trinh backend rieng (TTL=5, tick 1s) khoi dong", !!srvY, lastSpawnLog);
  if (srvY) {
    let gone = false;
    for (let i = 0; i < 40 && !gone; i++) { gone = exists(pOld.inboxTag) === "0"; if (!gone) await sleep(500); }
    check("(7) chua nhan, tao 5 ngay 1 gio truoc (TTL=5 ngay) => BI XOA", gone, `con ${exists(pOld.inboxTag)}`);
    check("(7) chua nhan, tao 3 ngay truoc => KHONG bi xoa", exists(pNew.inboxTag) === "1");
    check("(7) chua nhan, tao 4 ngay 23 gio truoc (chua toi han) => KHONG bi xoa", exists(pEdge.inboxTag) === "1");
    check("(7) DA NHAN (delivered_at), tao 6 ngay truoc => KHONG bi xoa", exists(pAck.inboxTag) === "1");
    check("(7) GIU HO (ack keep=true), tao 6 ngay truoc => KHONG bi xoa", exists(pHeld.inboxTag) === "1");
    check("(7) 3 phong bi chua nhan nam 2020 (con tu (7a)) cung bi don khi bat TTL=5", exists(T0) === "0" && exists(T1) === "0" && exists(T2) === "0", `${exists(T0)}${exists(T1)}${exists(T2)}`);
    // ---- 1c: content_hash cua van bang bi xoa = '' ; proof_value con nguyen; van bang khac khong dung ----
    let expGone = false;
    for (let i = 0; i < 40 && !expGone; i++) { expGone = exists(pExp.inboxTag) === "0"; if (!expGone) await sleep(500); }
    check("(7) da nhan + purge_after o qua khu (pExp) => BI XOA (duong PurgeExpiredEnvelopes)", expGone, `con ${exists(pExp.inboxTag)}`);
    const after = (x) => ({ h: chashOf(x.vc), pv: pvalOf(x.vc) });
    const purged = [["pOld (chua nhan)", sn.pOld], ["pExp (het han giu ho)", sn.pExp], ["T0 2020", s0], ["T1 2020", s1], ["T2 2020", s2]];
    for (const [nm, x] of purged) {
      const r = after(x);
      check(`(7) ${nm}: phong bi da xoa => credentials.content_hash = '' (truoc: ${x.h.slice(0, 10)}...)`, r.h.out === "" && !r.h.error, r.h.error ?? JSON.stringify(r.h.out));
      check(`(7) ${nm}: proof_value GIU NGUYEN (khac rong, bang truoc khi don)`, r.pv.out === x.pv && x.pv.length > 20, r.pv.error ?? `${r.pv.out.slice(0, 12)}... vs ${x.pv.slice(0, 12)}...`);
    }
    for (const [nm, x] of [["pNew (3 ngay)", sn.pNew], ["pEdge (4d23h)", sn.pEdge], ["pAck (da nhan, giu ho den +30 ngay)", sn.pAck], ["pHeld (keep=true)", sn.pHeld]]) {
      const r = after(x);
      check(`(7) ${nm}: phong bi con => content_hash KHONG bi dung`, r.h.out === x.h && r.pv.out === x.pv, r.h.error ?? `${r.h.out.slice(0, 12)}... vs ${x.h.slice(0, 12)}...`);
    }
    await sleep(2500); // chac chan da co nhip don sau khi hang da xoa (nhat ky 'so' = so hang tra ve)
    check("(7) gia tri tra ve cua PurgeUnclaimedEnvelopes (nhat ky 'so', cong cac nhip) = so phong bi chua nhan qua han tinh doc lap bang SQL",
      sumLog(srvY.log, "đã dọn phong bì chưa nhận quá hạn") === nUnc, `log=${sumLog(srvY.log, "đã dọn phong bì chưa nhận quá hạn")} sql=${nUnc}`);
    check("(7) gia tri tra ve cua PurgeExpiredEnvelopes (nhat ky 'so') = so phong bi het han giu ho tinh doc lap bang SQL",
      sumLog(srvY.log, "đã dọn phong bì hộp thư quá hạn") === nExp, `log=${sumLog(srvY.log, "đã dọn phong bì hộp thư quá hạn")} sql=${nExp}`);
  }
  await stopSrv(srvY); srvY = null;
} catch (e) {
  check("(6/7) kich ban marks/purge chay het khong loi", false, String(e.message ?? e).slice(0, 200));
} finally {
  await stopSrv(srvX); await stopSrv(srvY);
  rmSync(work, { recursive: true, force: true });
}

// --- (8) lược đồ: idx_vc_envelopes_unclaimed (2k), chay schema.sql + migration hai lan khong loi ---
{
  const psqlFile = (path) => { try {
    execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-v", "ON_ERROR_STOP=1", "-q", "-f", "-"],
      { input: readFileSync(path), stdio: ["pipe", "pipe", "pipe"] }); return ""; } catch (e) { return String(e.stderr ?? e.message).trim().split("\n")[0]; } };
  const SCHEMA = fileURLToPath(new URL("../../db/schema.sql", import.meta.url));
  const MIG = fileURLToPath(new URL("../../db/migrations/2026-12-07-dev.sql", import.meta.url));
  const def = () => sql(`SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_vc_envelopes_unclaimed'`);
  const d1 = def();
  check("(8) idx_vc_envelopes_unclaimed ton tai tren vc_envelopes(created_at) WHERE delivered_at IS NULL (nap schema lan dau)",
    /ON public\.vc_envelopes USING btree \(created_at\) WHERE \(delivered_at IS NULL\)/.test(d1.out ?? ""), d1.error ?? d1.out);
  const e1 = psqlFile(SCHEMA), e2 = psqlFile(SCHEMA);
  check("(8) chay lai db/schema.sql HAI LAN tren CSDL da co du lieu => khong loi", e1 === "" && e2 === "", e1 || e2);
  const m1 = psqlFile(MIG), m2 = psqlFile(MIG);
  check("(8) chay db/migrations/2026-12-07-dev.sql hai lan => khong loi", m1 === "" && m2 === "", m1 || m2);
  const d2 = def();
  check("(8) sau khi chay lai, chi muc van la mot va dinh nghia khong doi", d2.out === d1.out && sql(`SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_vc_envelopes_unclaimed'`).out === "1", d2.error ?? d2.out);
  // chi muc co dung duoc: ke hoach truy van don 'chua nhan' (tat seqscan) phai dung chi muc nay
  const plan = sql(`SET enable_seqscan = off; EXPLAIN SELECT 1 FROM vc_envelopes WHERE delivered_at IS NULL AND created_at < now() - interval '5 days'`);
  check("(8) truy van don 'chua nhan' co the dung idx_vc_envelopes_unclaimed (EXPLAIN, tat seqscan)", /idx_vc_envelopes_unclaimed/.test(plan.out ?? ""), plan.error ?? (plan.out ?? "").slice(0, 200));
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` +
  (failed.length ? `  — ${failed.length} FAIL:\n  ${failed.map((f) => f.name).join("\n  ")}` : "  — hop thu mu dung dac ta D2/D3"));
process.exit(failed.length ? 1 : 0);
