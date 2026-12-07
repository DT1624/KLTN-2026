// Bo lien ket mau de thu bo xac minh tren PRODUCTION (cong cu, khong phai ma san pham).
//   cd frontend && CONTRACT_ADDRESS=0x9ef94ab3...b630 ../tests/node_modules/.bin/tsx ../eval/live/demo-links.mjs [--go]
// Mac dinh CHAY KHO: in ke hoach + mo phong, khong gui giao dich. --go moi gui (toi da 3 giao dich, tu vi issuer demo).
// Idempotent: trang thai o .run/demo-links/state.json; chay lai khong gui lai giao dich da co, chi tao lai lien ket + HTML.
// Moi mau = lien ket chia se do holder tao (POST /holder/presentations), mo tren https://vnu-trust.vercel.app/verify/<token>#k=<khoa>.
// "Mong doi" KHONG ghi tay: lay tu verifyPayload cua giao dien (chuoi that), roi doi chieu voi trinh duyet that.
//   Bien: TTL_DAYS (mac dinh 7), EXPIRE_MIN (han VC mau 6, mac dinh 3), ISSUER_NAME/HOLDER1_NAME/HOLDER2_NAME.
import { createRequire } from "node:module";
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as L from "./lib.mjs";
import { CFG, MOD, REPO } from "./config.mjs";
import { buildCredential, emptyRecipient, SALT_FIELD } from "../../frontend/src/lib/vcBuild";
import { sealCredential } from "../../frontend/src/lib/vcStore";
import { buildTree, leafOf } from "../../frontend/src/lib/merkle";
import { createProof, stripProof } from "../../frontend/src/lib/dataIntegrity";
import { getBackend } from "../../frontend/src/lib/backend";
import { vcIdHash } from "../../frontend/src/lib/vcid";
import { cardOf } from "../../frontend/src/lib/verifyView";

const PROD = "0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630";
const GO = process.argv.includes("--go");
const TTL_DAYS = Math.min(7, Math.max(0.01, Number(process.env.TTL_DAYS ?? 7)));
const EXPIRE_MIN = Number(process.env.EXPIRE_MIN ?? 3);
const OUT = REPO + ".run/demo-links/";
const STATE_F = OUT + "state.json", HTML_F = OUT + "index.html", SHOTS = OUT + "shots/";
const OLD_VC = "urn:uuid:9955f6f0-d5a3-42af-9421-e9d26851e949";
const LOT133_JSON = REPO + ".run/agent/133-live-salt.json";
const EXPLORER = (process.env.VITE_CHAIN_EXPLORER ?? "https://explorer.movementnetwork.xyz/txn").replace(/\/$/, "");
const explorer = (h) => `${EXPLORER}/${h}?network=testnet`;
const MAX_TX = 5;

if (CFG.PKG !== PROD) throw new Error("CONTRACT_ADDRESS phai la goi production " + PROD);
if (!/onrender\.com/.test(CFG.API)) throw new Error("API khong phai production: " + CFG.API);
mkdirSync(SHOTS, { recursive: true, mode: 0o700 });
const log = (...a) => console.log(L.scrub(a.join(" ")));
getBackend().base = CFG.API;
globalThis.location ??= { origin: new URL(CFG.API).origin };

const S = existsSync(STATE_F) ? JSON.parse(readFileSync(STATE_F, "utf8")) : { txs: [] };
const save = () => { writeFileSync(STATE_F, L.scrub(JSON.stringify(S, null, 1)), { mode: 0o600 }); chmodSync(STATE_F, 0o600); };
const ensure = (c, m) => { if (!c) throw new Error(m); };

// ---------------------------------------------------------------- vi, dang nhap
const call = L.mkApi(null);
await L.preflight(call);
const issuer = L.walletNamed(process.env.ISSUER_NAME ?? "demo-20261205234340-issuer", { create: false });
const holder1 = L.walletNamed(process.env.HOLDER1_NAME ?? "demo-20261205234340-holder", { create: false });
const holder2 = L.walletNamed(process.env.HOLDER2_NAME ?? "demo-20261205235150-holder2", { create: false });
ensure(issuer && holder1 && holder2, "thieu vi demo");
log(`Che do: ${GO ? "--go (CO THE gui giao dich)" : "CHAY KHO (khong gui giao dich)"} | goi ${CFG.PKG} | tran ${MAX_TX} giao dich`);
log(`Issuer ${issuer.address} | holder1 ${holder1.address} | holder2 ${holder2.address}`);
ensure((await L.view(`${MOD.auth}::is_active_issuer`, [issuer.address]))?.[0] === true, "issuer khong active");
const balStart = await L.balance(issuer.address);
log(`So du issuer luc bat dau: ${balStart} octa`);
if (S.balanceBefore == null) { S.balanceBefore = String(balStart); }
await L.login(call, issuer); await L.login(call, holder1); await L.login(call, holder2);
const uw = (w) => ({ address: w.address, publicKeyHex: w.publicKeyHex, did: w.did, role: w.role ?? "holder", label: w.name, keyPair: { privateKey: w.priv, publicKeyHex: w.publicKeyHex, address: w.address } });
const iw = uw(issuer);

// ---------------------------------------------------------------- danh sach van bang cua issuer
async function loadCreds() {
  const all = [];
  for (let off = 0; off < 400; off += 50) {
    const r = await call("GET", `/issuer/credentials?limit=50&offset=${off}`, null, issuer.token);
    ensure(r.status === 200, "list credentials " + r.status);
    all.push(...r.d);
    if (r.d.length < 50) break;
  }
  return new Map(all.map((c) => [c.vc_id, c]));
}
const metaOf = (c) => ({ issuerAddress: c.issuer_address, vcType: c.vc_type, statusIndex: c.status_index, merkleRoot: c.merkle_root, merkleProof: c.merkle_proof, proofValue: c.proof_value, contentHash: c.content_hash, vcId: c.vc_id });
async function entryOf(creds, vcId) {
  const c = creds.get(vcId); ensure(c, "khong thay van bang " + vcId + " trong danh sach issuer");
  const plain = await L.issuerOpenCredential(call, issuer, vcId);
  return { plain, meta: metaOf(c), status: c.status, holderDid: plain.credentialSubject?.id };
}

let creds = await loadCreds();
log(`Issuer co ${creds.size} van bang trong chi muc`);

// ---- lo 133 (co muoi) va van bang cu khong muoi
const lot133Tx = S.lot133Tx ?? JSON.parse(readFileSync(LOT133_JSON, "utf8")).tx.hash;
S.lot133Tx = lot133Tx;
let vc1 = S.vc1 ?? null;
if (!vc1) {
  for (const c of creds.values()) {
    if (c.anchor_tx_hash !== lot133Tx) continue;
    const p = await L.issuerOpenCredential(call, issuer, c.vc_id);
    if (p.credentialSubject?.id === holder1.did) { vc1 = c.vc_id; break; }
  }
  ensure(vc1, "khong thay van bang cua holder1 trong lo 133 " + lot133Tx);
  S.vc1 = vc1;
}
log(`Mau 1: van bang co muoi cua holder1 = ${vc1} (lo ${lot133Tx.slice(0, 12)}...)`);
const lot133Idx = creds.get(vc1).status_index;

// ---------------------------------------------------------------- lo moi (mau 4, 5, 6)
const txCount = () => S.txs.length;
const forms = [["Trần Văn Thu Hồi", "22020011"], ["Lê Thị Tạm Ngưng", "22020012"], ["Phạm Văn Hết Hạn", "22020013"]].map(([n, id]) => ({
  ...emptyRecipient(), holderAddress: holder1.address, holderDid: holder1.did, fullName: n, dateOfBirth: "2004-05-05", studentId: id,
  major: "Công nghệ thông tin", faculty: "Trường Đại học Công nghệ", year: "2026", classification: "Khá" }));

if (!S.batch) {
  const fr = await call("GET", "/issuer/status-list/free?count=3", null, issuer.token);
  ensure(fr.status === 200, "free " + fr.status);
  const indices = [...fr.d.indices].sort((a, b) => a - b).slice(0, 3);
  const exp = new Date(Date.now() + EXPIRE_MIN * 60_000).toISOString().slice(0, 16); // datetime-local (phut)
  // Hạn của mẫu 6: buildCredential nhận chuỗi ngày giờ như ô "Hạn dùng" của giao diện; dùng thời điểm đầy đủ để chính xác tới giây.
  const expFull = new Date(Date.now() + EXPIRE_MIN * 60_000).toISOString();
  const built = [buildCredential(iw, 1, forms[0], indices[0], "", null), buildCredential(iw, 1, forms[1], indices[1], "", null), buildCredential(iw, 1, forms[2], indices[2], expFull, null)];
  const sealed = await Promise.all(built.map((b, i) => sealCredential(b.vc, vcIdHash(b.vcId), holder1.address, iw)));
  const { root, proofs } = buildTree(built.map((b) => leafOf(b.contentHash)));
  const items = built.map((b, i) => ({ vcId: b.vcId, statusIndex: indices[i], contentHash: b.contentHash, proofValue: b.proofValue, merkleProof: proofs[i],
    envelope: sealed[i].envelope, inboxTag: sealed[i].inboxTag, ackHash: sealed[i].ackHash, issuedAt: b.issuedAt, expiresAt: b.expiresIso }));
  log(`KE HOACH: anchor_batch 1 lo 3 van bang (thu hoi / tam ngung / het han sau ${EXPIRE_MIN} phut), chi so ${indices.join(",")}, goc ${root}`);
  const chk = await call("POST", "/issuer/credentials/check", { root, vcType: 1, items }, issuer.token);
  log(`POST /issuer/credentials/check: ${chk.status} ${JSON.stringify(chk.d ?? chk.err)}`);
  ensure(chk.status === 200 && chk.d?.ok === true, "check lo khong dat: " + L.errText(chk));
  const sim = await L.simulate(issuer, `${MOD.anchor}::anchor_batch`, [root, "1", indices.map(String)], 200_000);
  log(`Mo phong anchor_batch: ok=${sim.ok} vm=${sim.vm} gas=${sim.gas}`);
  ensure(sim.ok, "mo phong anchor_batch that bai " + sim.vm);
  // mo phong thu hoi / tam ngung tren chi so cua van bang mau 1 (chi mo phong, khong gui)
  for (const fn of ["revoke", "suspend"]) {
    const s2 = await L.simulate(issuer, `${MOD.sl}::${fn}`, [issuer.address, [String(lot133Idx)], L.utf8Hex("mo phong")], 100_000);
    log(`Mo phong status_list::${fn} (chi so ${lot133Idx}, KHONG gui): ok=${s2.ok} vm=${s2.vm} gas=${s2.gas}`);
    ensure(s2.ok, `mo phong ${fn} that bai ${s2.vm}`);
  }
  if (!GO) { log("CHAY KHO: dung tai day (can --go de gui 3 giao dich: anchor_batch, revoke, suspend)."); process.exit(0); }
  ensure(txCount() < MAX_TX, "da dung het tran giao dich");
  const tx = await L.submit(issuer, `${MOD.anchor}::anchor_batch`, [root, "1", indices.map(String)], { maxGas: 200_000 });
  log(`TX anchor_batch: ${tx.hash} ok=${tx.ok} vm=${tx.vm} gas=${tx.gas}`);
  S.txs.push({ fn: "vc_anchor::anchor_batch", hash: tx.hash, gas: tx.gas, ok: tx.ok, vm: tx.vm });
  S.batch = { tx: tx.hash, root, indices, validUntil: expFull, vcRevoke: built[0].vcId, vcSuspend: built[1].vcId, vcExpire: built[2].vcId, body: { txHash: tx.hash, root, vcType: 1, items }, posted: false };
  save();
  ensure(tx.ok, "anchor_batch that bai " + tx.vm);
}
if (!S.batch.posted) {
  log("POST /issuer/credentials (chi muc lo moi)...");
  let p;
  for (let i = 0; i < 20; i++) { p = await call("POST", "/issuer/credentials", S.batch.body, issuer.token); if (p.status !== 409 && p.status < 500) break; await L.sleep(3000); }
  log(`  -> ${p.status} ${JSON.stringify(p.d ?? p.err)}`);
  ensure(p.status === 201, "POST /issuer/credentials " + p.status + " " + L.errText(p));
  S.batch.posted = true; save();
}
creds = await loadCreds();
const B = S.batch;
const idxOf = (id) => B.body.items.find((x) => x.vcId === id).statusIndex;

async function statusStep(key, fn, vcId, reason) {
  S[key] ??= null;
  if (!S[key]) {
    if (!GO) { log(`CHAY KHO: se gui status_list::${fn} cho ${vcId}`); return; }
    ensure(txCount() < MAX_TX, "da dung het tran giao dich");
    const args = [issuer.address, [String(idxOf(vcId))], L.utf8Hex(reason)];
    const sim = await L.simulate(issuer, `${MOD.sl}::${fn}`, args, 100_000);
    log(`Mo phong status_list::${fn}: ok=${sim.ok} vm=${sim.vm} gas=${sim.gas}`);
    ensure(sim.ok, `mo phong ${fn} that bai ${sim.vm}`);
    const tx = await L.submit(issuer, `${MOD.sl}::${fn}`, args, { maxGas: 100_000 });
    log(`TX ${fn}: ${tx.hash} ok=${tx.ok} vm=${tx.vm} gas=${tx.gas}`);
    S.txs.push({ fn: `status_list::${fn}`, hash: tx.hash, gas: tx.gas, ok: tx.ok, vm: tx.vm });
    S[key] = { tx: tx.hash, vcId, reason, posted: false }; save();
    ensure(tx.ok, `${fn} that bai ${tx.vm}`);
  }
  if (!S[key].posted) {
    const r = await call("POST", `/issuer/credentials/${encodeURIComponent(vcId)}/${fn}`, { reason, txHash: S[key].tx }, issuer.token);
    log(`POST /issuer/credentials/:id/${fn}: ${r.status} ${JSON.stringify(r.d ?? r.err)}`);
    ensure(r.status === 200, `POST ${fn} ${r.status} ${L.errText(r)}`);
    S[key].posted = true; save();
  }
}
await statusStep("revoke", "revoke", B.vcRevoke, "Mau 4: thu hoi de thu bo xac minh");
await statusStep("suspend", "suspend", B.vcSuspend, "Mau 5: tam ngung de thu bo xac minh");
if (!S.revoke || !S.suspend) { log("CHAY KHO: thieu buoc giao dich, dung."); process.exit(0); }
S.balanceAfter = String(await L.balance(issuer.address)); save();
log(`So du issuer: truoc ${S.balanceBefore} -> nay ${S.balanceAfter} octa; ${S.txs.length} giao dich`);

// ---------------------------------------------------------------- dung cac mau
creds = await loadCreds();
const e1 = await entryOf(creds, vc1);
const eOld = await entryOf(creds, OLD_VC);
const eRev = await entryOf(creds, B.vcRevoke), eSus = await entryOf(creds, B.vcSuspend), eExp = await entryOf(creds, B.vcExpire);
const oldIsH1 = eOld.holderDid === holder1.did;
log(`Van bang cu ${OLD_VC}: chu the ${oldIsH1 ? "la holder1" : eOld.holderDid}; co muoi=${eOld.plain[SALT_FIELD] !== undefined}`);
const sec = (n) => Math.round(n);
const ttlLong = Math.round(TTL_DAYS * 86400);
const flip = (s) => s.slice(0, 5) + (s[5] === "A" ? "B" : "A") + s.slice(6);
const clone = (e) => ({ plain: structuredClone(e.plain), meta: { ...e.meta } });

// mau 7: sua truong credentialSubject
const t7 = clone(e1); t7.plain.credentialSubject["vnu:classification"] = "Xuất sắc";
// mau 8: ky lai bang khoa ngau nhien, giu issuer cu (verificationMethod cua issuer that)
const rnd = randomBytes(32);
const bad8 = createProof(stripProof(e1.plain), { wallet: { keyPair: { privateKey: new Uint8Array(rnd) } }, purpose: "assertionMethod", created: e1.plain.proof?.created });
const t8 = { plain: bad8, meta: { ...e1.meta, proofValue: bad8.proof.proofValue } };

const SAMPLES = [
  { n: 1, title: "Văn bằng hợp lệ có muối", holder: holder1, ents: [e1], ttl: ttlLong, how: "Văn bằng của lô có muối (vnu:salt), holder1 ký bản trình bày và tạo liên kết qua POST /holder/presentations." },
  oldIsH1
    ? { n: 2, title: "Bản trình bày 2 văn bằng hợp lệ", holder: holder1, ents: [e1, eOld], ttl: ttlLong, how: "Văn bằng có muối cộng văn bằng cũ không muối của cùng holder1, một bản trình bày." }
    : { n: 2, title: "Bản trình bày 2 văn bằng hợp lệ", skip: `holder1 chỉ có 1 văn bằng hợp lệ (văn bằng cũ thuộc ${eOld.holderDid})` },
  oldIsH1
    ? { n: 3, title: "Văn bằng cũ không muối", holder: holder1, ents: [eOld], ttl: ttlLong, how: "Văn bằng cấp trước khi có muối: nội dung không có vnu:salt." }
    : { n: 3, title: "Văn bằng cũ không muối", skip: `văn bằng cũ thuộc ${eOld.holderDid}, không phải holder1` },
  { n: 4, title: "Đã bị thu hồi", holder: holder1, ents: [eRev], ttl: ttlLong, how: "Cấp mới trong lô 3 văn bằng rồi status_list::revoke + POST /issuer/credentials/:id/revoke.", tx: S.revoke.tx },
  { n: 5, title: "Đang tạm ngưng", holder: holder1, ents: [eSus], ttl: ttlLong, how: "Cùng lô mới, status_list::suspend + POST /issuer/credentials/:id/suspend.", tx: S.suspend.tx },
  { n: 6, title: "Đã hết hạn", holder: holder1, ents: [eExp], ttl: ttlLong, how: `Cùng lô mới, validUntil = lúc cấp + ${EXPIRE_MIN} phút (hạn đặt riêng từng văn bằng, dịch vụ không buộc hạn theo lô).`, tx: B.tx, waitUntil: Date.parse(B.validUntil) },
  { n: 7, title: "Nội dung bị sửa sau khi ký", holder: holder1, ents: [t7], ttl: ttlLong, how: "Sửa vnu:classification của văn bằng mẫu 1 (Giỏi → Xuất sắc), holder1 ký lại bản trình bày." },
  { n: 8, title: "Giả chữ ký đơn vị cấp", holder: holder1, ents: [t8], ttl: ttlLong, how: "Ký lại văn bằng mẫu 1 bằng khoá ngẫu nhiên, giữ nguyên issuer; holder1 ký bản trình bày." },
  { n: 9, title: "Người khác trình bày hộ", holder: holder2, ents: [e1], ttl: ttlLong, how: "holder2 ký bản trình bày chứa văn bằng của holder1 (chủ thể văn bằng ≠ người trình bày)." },
  { n: 10, title: "Liên kết hết hạn sớm", holder: holder1, ents: [e1], ttl: 900, how: "Văn bằng mẫu 1 với TTL nhỏ nhất của dịch vụ (900 s)." },
];

// ---------------------------------------------------------------- tao lien ket, xac minh thu vien
const verdictOf = (ok, n) => ok === true ? (n > 1 ? `${n} văn bằng đều thật` : "Văn bằng thật") : ok === null ? "Chưa xác minh được đầy đủ với chuỗi" : "Không xác minh được";
const gs = (s) => s === true ? "Đạt" : s === false ? "Không đạt" : "Chưa kiểm được";
const QRCode = createRequire(new URL("../../frontend/package.json", import.meta.url))("qrcode");

async function libVerify(s) {
  const built = await L.makePayload(call, s.holder, s.ents.map((e) => ({ plain: e.plain, meta: e.meta })));
  s.built = built;
  const cv = await L.clientVerify(built.payload);
  const rep = cv.report;
  const vcs = built.payload.vp.verifiableCredential ?? [];
  s.lib = {
    overallValid: rep.overallValid, verdict: verdictOf(rep.overallValid, vcs.length),
    failed: L.failedChecks(rep), failedAll: L.failedChecks(rep, true),
    unknown: (rep.checks ?? []).filter((c) => c.passed === null && !c.advisory).map((c) => `${c.group}:${c.name}`),
    passedCount: (rep.checks ?? []).filter((c) => c.passed === true).length, total: (rep.checks ?? []).length,
    checks: (rep.checks ?? []).map((c) => ({ group: c.group, name: c.name, passed: c.passed, advisory: !!c.advisory, detail: String(c.detail ?? "").slice(0, 200) })),
    groups: L.groupStates(rep),
    cards: vcs.map((vc) => { const card = cardOf(rep, vc, vc.id); return { title: card.title, label: card.status?.label ?? "", groups: Object.fromEntries(card.groups.map((g) => [g.group, gs(g.s)])) }; }),
  };
}
async function mkLink(s) {
  const sh = await L.createShare(call, s.holder, s.built, s.ttl);
  s.shareStatus = sh.res.status;
  if (sh.res.status !== 201) { s.shareError = L.errText(sh.res); log(`  mau ${s.n}: tao lien ket bi TU CHOI ${sh.res.status} ${s.shareError}`); return; }
  s.link = `${CFG.FRONTEND}/verify/${sh.token}#k=${sh.key}`; L.secret(sh.key); L.secret(sh.token);
  s.expiresAt = sh.expiresAt;
  s.qr = await QRCode.toDataURL(s.link, { width: 300, margin: 1, errorCorrectionLevel: "M" });
}

const order = [1, 2, 3, 4, 5, 7, 8, 9, 10, 6]; // mau 6 cuoi: can cho het han
const byN = new Map(SAMPLES.map((s) => [s.n, s]));
for (const n of order) {
  const s = byN.get(n);
  if (s.skip) { log(`Mau ${n}: BO (${s.skip})`); continue; }
  if (s.waitUntil && Date.now() < s.waitUntil + 5000) {
    const rest = Math.ceil((s.waitUntil + 5000 - Date.now()) / 1000);
    log(`Mau 6: cho van bang het han (${rest} s)...`);
    for (let r = rest; r > 0; r -= 10) { log(`  con ${r} s`); await L.sleep(Math.min(10, r) * 1000); }
  }
  log(`Mau ${n} (${s.title}): xac minh bang thu vien giao dien...`);
  await libVerify(s);
  log(`  thu vien: ${s.lib.verdict} | nhom ${JSON.stringify(s.lib.groups)} | the ${s.lib.cards.map((c) => c.label).join(", ")} | truot ${s.lib.failed.join(", ") || "-"}`);
  await mkLink(s);
  if (s.link) log(`  lien ket tao: het han ${s.expiresAt}`);
}

// ---------------------------------------------------------------- trinh duyet that
const rq = createRequire(new URL("../../tests/e2e-ui/package.json", import.meta.url));
const { chromium } = rq("playwright-core");
const { findChrome } = await import("../../tests/e2e-ui/lib.mjs");
const br = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
try {
  for (const n of order) {
    const s = byN.get(n);
    if (!s.link) continue;
    log(`Mau ${n}: mo tren giao dien production...`);
    const page = await (await br.newContext({ viewport: { width: 1100, height: 1000 } })).newPage();
    try {
      await page.goto(s.link, { waitUntil: "domcontentloaded", timeout: 60_000 });
      await page.getByRole("button", { name: "Xác minh", exact: true }).click({ timeout: 60_000 });
      let ui = null;
      for (let i = 0; i < 120 && !ui; i++) {
        await page.waitForTimeout(1000);
        ui = await page.evaluate(() => {
          const h2 = [...document.querySelectorAll("h2")].find((e) => /Văn bằng thật|văn bằng đều thật|Không xác minh được|Chưa xác minh được/.test(e.innerText));
          if (!h2) return null;
          const cards = [...document.querySelectorAll("li")].filter((li) => li.querySelector("h3") && li.querySelector("dl")).map((li) => {
            const h3 = li.querySelector("h3");
            const g = {};
            for (const row of li.querySelectorAll("dl > div")) {
              const k = row.querySelector("dt")?.innerText.trim(); const v = row.querySelector("dd")?.innerText.trim() ?? "";
              if (["Toàn vẹn", "Đơn vị cấp", "Hiệu lực"].includes(k)) g[k] = v;
            }
            return { title: h3.innerText.trim(), label: h3.nextElementSibling?.innerText.trim() ?? "", groups: g };
          });
          return { verdict: h2.innerText.trim(), reason: h2.nextElementSibling?.innerText.trim() ?? "", cards };
        });
      }
      ensure(ui, "khong thay ket luan tren giao dien sau 120 s");
      await page.screenshot({ path: `${SHOTS}${n}.png`, fullPage: true });
      const st = (v) => /^(Đạt|Còn hiệu lực)/.test(v) ? "Đạt" : /^Không đạt/.test(v) ? "Không đạt" : /^Chưa kiểm được/.test(v) ? "Chưa kiểm được" : v;
      ui.cards = ui.cards.map((c) => ({ ...c, groups: { integrity: st(c.groups["Toàn vẹn"] ?? ""), issuer: st(c.groups["Đơn vị cấp"] ?? ""), validity: st(c.groups["Hiệu lực"] ?? "") }, reasons: c.groups }));
      s.ui = ui;
      const diffs = [];
      if (ui.verdict !== s.lib.verdict) diffs.push(`kết luận: thư viện "${s.lib.verdict}" ≠ giao diện "${ui.verdict}"`);
      if (ui.cards.length !== s.lib.cards.length) diffs.push(`số thẻ: ${s.lib.cards.length} ≠ ${ui.cards.length}`);
      s.lib.cards.forEach((c, i) => {
        const u = ui.cards[i]; if (!u) return;
        if (c.label !== u.label) diffs.push(`nhãn thẻ ${i + 1}: "${c.label}" ≠ "${u.label}"`);
        for (const g of ["integrity", "issuer", "validity"]) if (c.groups[g] !== u.groups[g]) diffs.push(`thẻ ${i + 1} nhóm ${g}: ${c.groups[g]} ≠ ${u.groups[g]}`);
      });
      s.match = diffs.length === 0; s.diffs = diffs;
      log(`  giao dien: ${ui.verdict} | the ${ui.cards.map((c) => c.label).join(", ")} -> ${s.match ? "KHOP" : "LECH: " + diffs.join("; ")}`);
    } catch (e) { s.match = false; s.diffs = ["lỗi trình duyệt: " + e.message]; log(`  LOI trinh duyet: ${e.message}`); }
    finally { await page.context().close(); }
  }
} finally { await br.close(); }

// ---------------------------------------------------------------- HTML
const esc = (x) => String(x ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const vn = (d) => new Date(d).toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh", hour12: false });
const pill = (t, tone) => `<span class="pill ${tone}">${esc(t)}</span>`;
const toneOfState = (v) => /^Đạt|Còn hiệu lực|^Hợp lệ|Văn bằng thật|đều thật/.test(v) ? "ok" : /Chưa|Tạm ngưng/.test(v) ? "warn" : "bad";
const rows = SAMPLES.map((s) => {
  if (s.skip) return `<tr><td class="n">${s.n}</td><td><b>${esc(s.title)}</b></td><td colspan="3" class="muted">Bỏ qua: ${esc(s.skip)}</td></tr>`;
  if (!s.link) return `<tr><td class="n">${s.n}</td><td><b>${esc(s.title)}</b></td><td colspan="3"><span class="pill bad">Dịch vụ từ chối tạo liên kết</span><br><code>${esc(s.shareError)}</code> (HTTP ${esc(s.shareStatus)})<div class="muted">${esc(s.how)}</div></td></tr>`;
  const l = s.lib;
  const labels = l.cards.map((c) => pill(c.label || "—", toneOfState(c.label))).join(" ");
  const exp = `${pill(l.verdict, toneOfState(l.verdict))} ${labels}`;
  const checks = l.checks.map((c) => `<li class="${c.passed === true ? "okc" : c.passed === null ? "unk" : c.advisory ? "adv" : "bad"}">${c.passed === true ? "Đạt" : c.passed === null ? "Chưa kiểm được" : c.advisory ? "Cần lưu ý (tham khảo)" : "Không đạt"} · <i>${esc(c.group)}</i> · ${esc(c.name)}${c.passed === true ? "" : ` — ${esc(c.detail)}`}</li>`).join("");
  const cmp = s.ui ? `<p>Giao diện production: ${pill(s.ui.verdict, toneOfState(s.ui.verdict))} ${s.ui.cards.map((c) => pill(c.label || "—", toneOfState(c.label))).join(" ")} → <b>${s.match ? "khớp thư viện" : "LỆCH: " + esc(s.diffs.join("; "))}</b>${s.ui.reason ? `<br><span class="muted">${esc(s.ui.reason)}</span>` : ""}</p><a href="shots/${s.n}.png" target="_blank"><img class="shot" loading="lazy" src="shots/${s.n}.png" alt="Ảnh chụp mẫu ${s.n}"></a>` : `<p class="bad">Chưa mở được trên giao diện: ${esc((s.diffs ?? []).join("; "))}</p>`;
  const tx = s.tx ? `<p>Giao dịch: <a href="${explorer(s.tx)}" target="_blank" rel="noreferrer">${esc(s.tx)}</a></p>` : "";
  return `<tr><td class="n">${s.n}</td><td><b>${esc(s.title)}</b><div class="muted">Hết hạn liên kết: ${esc(vn(s.expiresAt))}</div></td><td>${exp}</td>
<td><a class="btn" href="${esc(s.link)}" target="_blank" rel="noreferrer">Mở</a></td>
<td><details class="qr"><summary class="btn alt">QR</summary><img src="${s.qr}" width="300" height="300" alt="QR mẫu ${s.n}"></details></td></tr>
<tr class="det"><td></td><td colspan="4"><details><summary>Chi tiết mẫu ${s.n}</summary>
<p><b>Cách tạo:</b> ${esc(s.how)}</p>${tx}
<p><b>Các phép (thư viện xác minh của giao diện, ${l.passedCount}/${l.total} đạt):</b></p><ul class="checks">${checks}</ul>${cmp}</details></td></tr>`;
}).join("\n");
const txRows = S.txs.map((t) => `<tr><td>${esc(t.fn)}</td><td><a href="${explorer(t.hash)}" target="_blank" rel="noreferrer">${esc(t.hash)}</a></td><td>${esc(t.gas)}</td></tr>`).join("");
const html = `<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VNU-Trust · Bộ liên kết mẫu kiểm thử bộ xác minh</title>
<style>
body{font:15px/1.5 system-ui,"Segoe UI",Roboto,sans-serif;color:#1b1f24;background:#fff;margin:0;padding:24px 32px;max-width:1180px}
h1{color:#0b4f9c;font-size:24px;margin:0 0 4px}.muted{color:#5b6570;font-size:13px}
.warn{border:1px solid #d9a400;background:#fff8e1;padding:10px 14px;border-radius:6px;margin:14px 0}
table{border-collapse:collapse;width:100%;margin-top:12px}th,td{border:1px solid #cfd6de;padding:8px 10px;vertical-align:top;text-align:left}
th{background:#fff;color:#0b4f9c;border-bottom:2px solid #0b4f9c}td.n{width:34px;text-align:center;font-weight:700;color:#0b4f9c}
tr.det td{border-top:none;background:#fff}
.pill{display:inline-block;padding:1px 9px;border-radius:12px;font-size:13px;font-weight:600;margin:1px 2px 1px 0;border:1px solid}
.pill.ok{color:#17692e;background:#e6f4ea;border-color:#9bd0aa}.pill.bad{color:#a4161a;background:#fdeaea;border-color:#eba5a7}.pill.warn{color:#7a5a00;background:#fff4d1;border-color:#e3c35c}
a.btn,summary.btn{display:inline-block;background:#0b4f9c;color:#fff;text-decoration:none;padding:4px 14px;border-radius:5px;font-weight:600;cursor:pointer;list-style:none}
summary.btn.alt{background:#fff;color:#0b4f9c;border:1px solid #0b4f9c}details.qr img{display:block;margin-top:8px;border:1px solid #cfd6de}
ul.checks{margin:4px 0 8px;padding-left:18px;font-size:13px}.okc{color:#17692e}.bad{color:#a4161a}.unk{color:#7a5a00}.adv{color:#7a5a00}
img.shot{max-width:520px;border:1px solid #cfd6de;margin-top:6px}code{font-size:12px;word-break:break-all}a{color:#0b4f9c;word-break:break-all}
</style></head><body>
<h1>VNU-Trust · Bộ liên kết mẫu kiểm thử bộ xác minh</h1>
<div class="muted">Tạo lúc ${esc(vn(Date.now()))} (giờ Việt Nam) · Gói hợp đồng production <code>${esc(CFG.PKG)}</code> · Giao diện ${esc(CFG.FRONTEND)} · Liên kết dài hạn sống tối đa ${esc(TTL_DAYS)} ngày; mẫu 10 sống 15 phút</div>
<p><b>Cách dùng:</b> mở liên kết → bấm “Xác minh” → đối chiếu với cột “Mong đợi” (kết luận và nhãn thẻ lấy từ kết quả chạy thật của bộ xác minh trên chuỗi).</p>
<div class="warn"><b>Cảnh báo:</b> mỗi liên kết chứa khoá giải mã (phần sau <code>#k=</code>), ai có liên kết đều xem được bản trình bày; không đăng công khai. Toàn bộ người học là dữ liệu giả.</div>
<table><thead><tr><th>#</th><th>Tình huống</th><th>Mong đợi (kết quả thật)</th><th>Liên kết</th><th>QR</th></tr></thead><tbody>
${rows}
</tbody></table>
<h3>Giao dịch chuỗi đã gửi để dựng mẫu</h3>
<table><thead><tr><th>Hàm</th><th>Mã giao dịch</th><th>Gas</th></tr></thead><tbody>${txRows}</tbody></table>
<p class="muted">Số dư ví đơn vị cấp: ${esc(S.balanceBefore)} → ${esc(S.balanceAfter ?? "")} octa (1 MOVE = 10^8 octa).</p>
</body></html>`;
writeFileSync(HTML_F, html, { mode: 0o600 }); chmodSync(HTML_F, 0o600);
S.lastRun = { at: new Date().toISOString(), samples: SAMPLES.map((s) => ({ n: s.n, skip: s.skip ?? null, shareStatus: s.shareStatus ?? null, shareError: s.shareError ?? null, expiresAt: s.expiresAt ?? null, lib: s.lib ? { verdict: s.lib.verdict, failed: s.lib.failed, groups: s.lib.groups, cards: s.lib.cards } : null, ui: s.ui ? { verdict: s.ui.verdict, reason: s.ui.reason, cards: s.ui.cards } : null, match: s.match ?? null, diffs: s.diffs ?? null })) };
save();
log(`HTML: ${HTML_F}`);
log("Bang tong ket:");
for (const s of SAMPLES) log(`  ${s.n}\t${s.skip ? "BO" : s.link ? `${s.lib.verdict} | ${s.lib.cards.map((c) => c.label).join(",")} | ui ${s.ui?.verdict ?? "?"} | ${s.match ? "KHOP" : "LECH"}` : "TU CHOI " + s.shareError}`);
