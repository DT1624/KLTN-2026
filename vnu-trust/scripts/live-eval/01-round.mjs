// MOT LUOT DO DOC LAP tren he thong that: issuer + 3 holder + verifier MOI, admin dung lai tu 00-prepare.
//
//   cd frontend && ROUND=1 ../backend/node_modules/.bin/tsx ../scripts/live-eval/01-round.mjs
//
// Bien moi truong: ROUND (mac dinh 1), K_LIST (vd "1,4,16,64,256": cac co lo; mac dinh "1,4,16,64"; luon co 1),
//   K256=1 (cu: tuong duong them 256 vao K_LIST), BIG_HOLDER=h1|rotate (lo k>16 giao het cho h1 de xac minh TOAN BO lo; mac dinh
//   rotate = chia vong 3 holder nhu cac luot 1-6), REVOKE_BIG=1 (T9: admin thu hoi ca lo lon nhat, do gas), API_BASE, ...
// Dieu kien: da chay 00-prepare.mjs --fund va nguoi dung da chay grant_admin (00-prepare.mjs --check-admin xanh).
// Ket qua: eval-live/<ngay>/raw/round-<ROUND>.json (ke ca khi loi giua chung: ghi phan da co + loi).
import * as L from "./lib.mjs";
import { MOD, RAW } from "./config.mjs";

const ROUND = Number(process.env.ROUND ?? process.argv.find((a) => /^\d+$/.test(a)) ?? 1);
// K_LIST: danh sach co lo; moi gia tri nguyen 1..256 (gioi han chain.MaxBatchItems); T9/T10/T11 can lo k=1 nen luon them 1.
const KS = (() => {
  const raw = process.env.K_LIST ?? "1,4,16,64";
  const xs = raw.split(",").map((x) => x.trim()).filter(Boolean).map(Number);
  if (!xs.length || xs.some((x) => !Number.isInteger(x) || x < 1 || x > 256)) throw new Error(`K_LIST=${raw}: moi gia tri phai la so nguyen 1..256`);
  if (process.env.K256 === "1") xs.push(256);
  const u = [...new Set(xs)].sort((a, b) => a - b);
  if (u[0] !== 1) { console.log("  (K_LIST khong co 1: them k=1 vi T8/T9/T10 dua vao lo nho nhat)"); u.unshift(1); }
  return u;
})();
const BIG_HOLDER = process.env.BIG_HOLDER ?? "rotate";
if (!["rotate", "h1"].includes(BIG_HOLDER)) throw new Error("BIG_HOLDER phai la rotate hoac h1");
const KMAX = KS[KS.length - 1];
const enc = encodeURIComponent;
const MOVE = (x) => BigInt(Math.round(x * 1e8));
const fmt = (b) => (Number(b) / 1e8).toFixed(4) + " MOVE";

const rec = new L.Rec(`${RAW}/round-${ROUND}.json`, { script: "01-round", round: ROUND, ks: KS, bigHolder: BIG_HOLDER });
const call = L.mkApi(rec);

/** Trang thai chung giua cac pha. */
const S = { lots: {}, vault: new Map(), payloads: {}, shares: {}, short: null, ready: false, didsDone: false, adminOk: false, issuerOk: false };
let bank, admin, issuer, h1, h2, h3, verifier, holders;

const ensure = (cond, msg) => { if (!cond) throw new Error("dieu kien truoc chua dat: " + msg); };
async function run(name, fn) {
  console.log(`\n===== ${name}`);
  try { await fn(); } catch (e) { rec.error(name, e); }
}
const inRange = (s, ...ok) => ok.includes(s);


/** Thu hoi goc bang ROOT qua root-ops.sh (xem 98-spec.md). Tra {ok, hash, gas, ms, msPost, vm} nhu L.submit (ms = thoi gian CLI, khong so duoc). */
async function rootRevokeRoot(root, reason) {
  const { spawnSync } = await import("node:child_process");
  const { appendFileSync, readFileSync, existsSync } = await import("node:fs");
  const { OUT } = await import("./config.mjs");
  const id = `rr${ROUND}`;
  appendFileSync(`${OUT}/root-plan.jsonl`, JSON.stringify({ id, fn: "vc_anchor::admin_revoke_root", args: [`hex:${root}`, `hex:${L.utf8Hex(reason)}`], why: `luot ${ROUND}: root thu hoi ca lo k=4` }) + "\n");
  const sh = new URL("./root-ops.sh", import.meta.url).pathname;
  const dry = spawnSync("bash", [sh, "--dry"], { env: process.env, encoding: "utf8" });
  console.log(`  root-ops --dry exit=${dry.status}: ${(dry.stdout + dry.stderr).split("\n").map((l) => l.slice(0, 150)).filter(Boolean).slice(0, 3).join(" | ")}`);
  if (dry.status !== 0) return { ok: false, vm: "root-ops --dry that bai", gas: 0, ms: 0, msPost: 0 };
  const t0 = L.now();
  const run = spawnSync("bash", [sh], { env: process.env, encoding: "utf8" });
  const ms = L.now() - t0;
  console.log(`  root-ops exit=${run.status}`);
  const r = existsSync(`${OUT}/root-result.json`) ? JSON.parse(readFileSync(`${OUT}/root-result.json`, "utf8"))[id] : null;
  if (!r?.hash) return { ok: false, vm: r?.vm_status ?? "khong co ket qua", gas: 0, ms, msPost: ms };
  const t = await L.txByHash(r.hash);
  return { ok: !!t?.success && r.ok === true, hash: r.hash, vm: t?.vm_status, gas: Number(t?.gas_used ?? 0), ms, msPost: ms, version: t?.version };
}

// ---------------------------------------------------------------- T0: chuan bi
await run("T0 rao an toan + vi + cap gas", async () => {
  const pf = await L.preflight(call);
  rec.step("T0 preflight: /health go + verifyOnChain=true + get_root_admin == ROOT", true, pf.ms, 200, pf.cold ? "yeu cau dau tien la LANH" : "", { cold: pf.cold });
  bank = L.walletNamed("bank", { create: false });
  admin = L.walletNamed("admin", { create: false });
  ensure(bank && admin, "chua co vi bank/admin: chay 00-prepare.mjs va --fund");
  const st = L.stamp();
  [issuer, h1, h2, h3, verifier] = ["issuer", "h1", "h2", "h3", "verifier"].map((r) => L.walletNamed(`r${ROUND}-${st}-${r}`));
  holders = [h1, h2, h3];
  rec.data.refs = { bank: bank.address, admin: admin.address, issuer: issuer.address, issuerDid: issuer.did, holders: holders.map((h) => h.address), verifier: verifier.address };
  const [bb, ab] = [await L.balance(bank.address), await L.balance(admin.address)];
  rec.data.refs.bankBefore = String(bb);
  rec.data.refs.adminBefore = String(ab);
  ensure(bb >= MOVE(1.2), `bank chi con ${fmt(bb)} (can >= 1,2 MOVE cho mot luot)`); // issuer 0,8 du tran gas anchor 600000*100
  ensure(ab >= MOVE(0.05), `admin chi con ${fmt(ab)}: chay 00-prepare.mjs --fund`);
  for (const [role, w, amt] of [["issuer", issuer, MOVE(0.8)], ["h1", h1, MOVE(0.1)], ["h2", h2, MOVE(0.1)], ["h3", h3, MOVE(0.1)], ["verifier", verifier, MOVE(0.05)]]) {
    const t = await L.fundFrom(bank, w, amt);
    rec.tx(`bank_transfer(${role})`, t);
  }
  S.ready = true;
});

// ---------------------------------------------------------------- T2: dang ky, dang nhap, /auth/me
await run("T2 dang ky + dang nhap + /auth/me", async () => {
  ensure(S.ready, "T0");
  for (const [role, w] of [["issuer", issuer], ["holder1", h1], ["holder2", h2], ["holder3", h3], ["verifier", verifier]]) {
    const r = await call("POST", "/entities/register", { address: w.address, publicKeyHex: w.publicKeyHex, did: w.did, label: `Live r${ROUND} ${role}` });
    rec.step(`T2 POST /entities/register ${role}`, r.status === 201, r.ms, r.status, L.errText(r));
  }
  // Am tinh: tu khai role luc dang ky -> 400 (truong la), khong con 403 hoi chuoi.
  const bad = L.randomWallet("bad");
  const rb = await call("POST", "/entities/register", { address: bad.address, publicKeyHex: bad.publicKeyHex, did: bad.did, role: "issuer", label: "tu khai vai tro" }, null, { name: "neg: POST /entities/register (role)" });
  rec.step("T2 neg: dang ky co truong role -> 400 nhac role", rb.status === 400 && /role/i.test(L.errText(rb)), rb.ms, rb.status, L.errText(rb));

  for (const [role, w] of [["admin", admin], ["issuer", issuer], ["holder1", h1], ["holder2", h2], ["holder3", h3], ["verifier", verifier]]) {
    const lg = await L.login(call, w);
    rec.step(`T2 dang nhap ${role} (challenge + verify, khong tinh cho nhip)`, true, lg.ms, 200, `vai tro trong JWT: ${w.role}; cho nhip ${L.rms(lg.waitedMs)} ms`);
  }
  const me = await call("GET", "/auth/me", null, h1.token);
  rec.step("T2 GET /auth/me holder -> role holder, chua co DID tren chuoi", me.status === 200 && me.d?.entity?.role === "holder" && me.d?.onChain?.hasActiveDid === false, me.ms, me.status, JSON.stringify({ role: me.d?.entity?.role, onChain: me.d?.onChain }));
  const ma = await call("GET", "/auth/me", null, admin.token);
  S.adminOk = ma.status === 200 && ma.d?.entity?.role === "admin" && ma.d?.onChain?.isActiveAdmin === true;
  rec.step("T2 GET /auth/me admin -> role admin (resolveRole theo chuoi)", S.adminOk, ma.ms, ma.status, S.adminOk ? "" : `role=${ma.d?.entity?.role}; nguoi dung can chay grant_admin (00-prepare.mjs --check-admin)`);
});

// ---------------------------------------------------------------- T3: DID (Pinata that) + register_did + /did/save + resolve
await run("T3 DID: ghim Pinata, register_did, /did/save, resolve, gateway", async () => {
  ensure(S.ready, "T0");
  const gateways = [];
  for (const [role, w] of [["issuer", issuer], ["holder1", h1], ["holder2", h2], ["holder3", h3]]) {
    const doc = L.didDocOf(w);
    const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did-doc" }, w.token, { name: "POST /ipfs/pin (DID doc)" });
    const tPinned = L.now();
    rec.step(`T3 POST /ipfs/pin ${role} (Pinata that)`, pin.status === 201 && !!pin.d?.cid, pin.ms, pin.status, pin.d?.cid ?? L.errText(pin));
    if (!pin.d?.cid) throw new Error("khong ghim duoc DID doc cua " + role);
    const cid = pin.d.cid;
    if (role === "issuer") rec.data.refs.issuerCid = cid;
    // Gateway cong khai tai song song, khong lam cham duong chinh.
    gateways.push(L.pollGateway(cid, tPinned).then((g) => ({ role, cid, ...g })));
    const dh = L.sha3_256Hex(doc);
    const t = await L.submit(w, `${MOD.did}::register_did`, [L.utf8Hex(w.did), L.utf8Hex(cid), dh], { maxGas: 50_000 });
    rec.tx("register_did", t, { who: role });
    if (!t.ok) throw new Error(`register_did ${role}: ${t.vm}`);
    const sv = await call("POST", "/did/save", { did: w.did, documentCid: cid, documentHash: dh, docJson: doc, txHash: t.hash }, w.token);
    rec.step(`T3 POST /did/save ${role}`, sv.status === 201, sv.ms, sv.status, L.errText(sv));
    const rs = await call("GET", `/did/resolve?did=${enc(w.did)}`);
    rec.step(`T3 GET /did/resolve ${role}: active + integrityOk + nguon chain`, rs.d?.status === "active" && rs.d?.integrityOk === true && rs.d?.source === "chain", rs.ms, rs.status, `${rs.d?.status} ${rs.d?.integrityOk} ${rs.d?.source}`);
  }
  for (const g of await Promise.all(gateways)) {
    rec.step(`T3 gateway Pinata cong khai thay CID cua ${g.role} (tu luc ghim xong)`, g.seen, g.ms, typeof g.status === "number" ? g.status : null, `${g.tries} lan thu, 429: ${g.n429}`, { cid: g.cid, seen: g.seen, tries: g.tries, gatewayN429: g.n429 });
  }
  S.didsDone = true;
});

// ---------------------------------------------------------------- T4: uy quyen don vi cap
await run("T4 approve_issuer + /admin/authority/issuers + ca am", async () => {
  ensure(S.didsDone, "T3");
  ensure(S.adminOk, "admin chua co quyen (grant_admin)");
  const tx = await L.submit(admin, `${MOD.auth}::approve_issuer`, [issuer.address, "7", "0x", "0x", "0"], { maxGas: 50_000 });
  rec.tx("approve_issuer", tx);
  ensure(tx.ok, "approve_issuer: " + tx.vm);
  const tConfirm = L.now();
  // T2: vai tro holder -> issuer: ms tu luc giao dich xac nhan toi luc /auth/me tra issuer (khong cho cho dem)
  let seen = null, polls = 0;
  while (L.now() - tConfirm < 60_000) {
    polls++;
    const me = await call("GET", "/auth/me", null, issuer.token, { name: "GET /auth/me (poll vai tro)" });
    if (me.d?.entity?.role === "issuer") { seen = L.now() - tConfirm; break; }
    await L.sleep(700);
  }
  rec.step("T2 vai tro holder->issuer: ms tu tx xac nhan toi /auth/me=issuer", seen != null, seen, 200, `${polls} lan hoi`, { polls });
  const ix = await call("POST", "/admin/authority/issuers", { address: issuer.address, vcTypeMask: 7, expiresAt: 0, txHash: tx.hash }, admin.token);
  rec.step("T4 POST /admin/authority/issuers (token admin)", ix.status === 201, ix.ms, ix.status, L.errText(ix));
  // Dang nhap lai de JWT mang vai tro issuer, nhu nguoi dung that.
  const lg = await L.login(call, issuer);
  rec.step("T4 dang nhap lai issuer -> vai tro issuer", issuer.role === "issuer", lg.ms, 200, `role=${issuer.role}`);
  S.issuerOk = issuer.role === "issuer";
  // Ca am: holder / issuer goi tuyen admin -> 403
  const a1 = await call("GET", "/admin/overview", null, h1.token, { name: "neg: GET /admin/overview (holder)" });
  rec.step("T4 neg: holder GET /admin/overview -> 403", a1.status === 403, a1.ms, a1.status, L.errText(a1));
  const a2 = await call("GET", "/admin/overview", null, issuer.token, { name: "neg: GET /admin/overview (issuer)" });
  rec.step("T4 neg: issuer GET /admin/overview -> 403", a2.status === 403, a2.ms, a2.status, L.errText(a2));
  const a3 = await call("POST", "/admin/authority/issuers", { address: h2.address, vcTypeMask: 7, expiresAt: 0, txHash: "0x" + "ab".repeat(32) }, issuer.token, { name: "neg: POST /admin/authority/issuers (issuer)" });
  rec.step("T4 neg: issuer POST /admin/authority/issuers -> 403", a3.status === 403, a3.ms, a3.status, L.errText(a3));
});

// ---------------------------------------------------------------- T5 + T6: cap lo k van bang va hop thu mu
const cursors = {};
await run("T5/T6 cap lo theo k va nhan qua hop thu mu", async () => {
  ensure(S.issuerOk, "T4 (issuer chua duoc uy quyen)");
  const end = await L.inboxEnd(call);
  for (const h of holders) cursors[h.address] = { after: end };
  rec.data.refs.inboxCursorStart = end;
  const unique = {};
  for (const k of KS) {
    await run(`T5 lo k=${k}`, async () => {
      const fr = await call("GET", `/issuer/status-list/free?count=${k}`, null, issuer.token, { name: "GET /issuer/status-list/free" });
      rec.step(`T5 GET /issuer/status-list/free?count=${k}`, fr.status === 200 && fr.d?.indices?.length === k, fr.ms, fr.status, L.errText(fr), { k });
      const indices = fr.d.indices;
      // k <= 16: tat ca cho h1 (de xac minh nhieu van bang cung mot nguoi); lo lon: chia vong cho 3 holder
      // (BIG_HOLDER=h1: lo lon cung giao het cho h1 de T8 xac minh TOAN BO lo k=64/256 trong MOT ban trinh bay)
      const holderOf = k <= 16 || BIG_HOLDER === "h1" ? () => h1 : (i) => holders[i % 3];
      const lot = await L.buildLot({ issuer, holderOf, indices });
      rec.step(`T5 dung lo k=${k} (ky tung VC, bam, cay Merkle, niem phong ma hoa)`, true, lot.buildMs, null, "", { k });
      const bodyBytes = Buffer.byteLength(JSON.stringify({ txHash: "0x" + "0".repeat(64), root: lot.root, vcType: 1, items: lot.items }));

      const chk = await call("POST", "/issuer/credentials/check", { root: lot.root, vcType: 1, items: lot.items }, issuer.token, { name: "POST /issuer/credentials/check" });
      rec.step(`T5 POST /issuer/credentials/check k=${k}`, chk.status === 200 && chk.d?.ok === true, chk.ms, chk.status, L.errText(chk), { k, bytes: bodyBytes });

      const t = await L.submit(issuer, `${MOD.anchor}::anchor_batch`, [lot.root, "1", indices.map(String)], { maxGas: 600_000 });
      rec.tx(`anchor_batch(${k})`, t, { k, overFrontendCap: t.gas > 200_000 });
      ensure(t.ok, `anchor_batch(${k}): ${t.vm}`);
      const evt = t.events.find((e) => String(e.type).endsWith("::VCBatchAnchoredEvent"));
      rec.step(`T5 su kien VCBatchAnchoredEvent dung goc k=${k}`, !!evt && String(evt.data?.root).toLowerCase() === lot.root.toLowerCase(), null, null, evt ? "" : "khong co su kien", { k });

      const p = await call("POST", "/issuer/credentials", { txHash: t.hash, root: lot.root, vcType: 1, items: lot.items }, issuer.token, { name: "POST /issuer/credentials" });
      rec.step(`T5 POST /issuer/credentials k=${k}`, p.status === 201, p.ms, p.status, L.errText(p), { k, bytes: bodyBytes });
      ensure(p.status === 201, `POST /issuer/credentials k=${k}`);
      const tIssued = L.now();
      S.lots[k] = { ...lot, txHash: t.hash, tIssued };

      // T6: moi holder quet hop thu mu, thay muc cua minh, giai ma, kiem, ack
      const count = new Map();
      lot.holders.forEach((a) => count.set(a, (count.get(a) ?? 0) + 1));
      for (const h of holders) {
        const expect = count.get(h.address);
        if (!expect) continue;
        const s = await L.syncHolder(call, h, S.vault, cursors[h.address], { expect, since: tIssued, maxProcess: k <= 16 ? Infinity : 3 });
        const med = (key) => { const xs = s.items.map((i) => i[key]).sort((a, b) => a - b); return xs.length ? xs[Math.floor(xs.length / 2)] : null; };
        rec.step(`T6 k=${k} ${h === h1 ? "h1" : h === h2 ? "h2" : "h3"}: hop thu thay muc dau (ms tu luc cap)`, s.firstSeenMs != null && s.found >= expect && s.problems.length === 0,
          s.firstSeenMs, null, `thay ${s.found}/${expect}, xu ly ${s.processed}; ${s.problems.slice(0, 2).join(" | ")}`,
          { k, allSeenMs: s.allSeenMs == null ? null : L.rms(s.allSeenMs), msGetP50: med("msGet") == null ? null : L.rms(med("msGet")), msDecryptP50: med("msDecrypt") == null ? null : Math.round(med("msDecrypt") * 100) / 100, msAckP50: med("msAck") == null ? null : L.rms(med("msAck")) });
      }
      unique[k] = lot.root;
    });
  }
  rec.data.refs.lots = Object.fromEntries(Object.entries(S.lots).map(([k, l]) => [k, { root: l.root, txHash: l.txHash, n: l.indices.length }]));
});

// ---------------------------------------------------------------- T8: xac minh ba nhom (phia trinh duyet) + so voi may chu
await run("T8 xac minh ba nhom bang verifyPayload cua giao dien", async () => {
  ensure(S.lots[1], "lo k=1");
  for (const k of KS) {
    const lot = S.lots[k];
    if (!lot) { rec.step(`T8 k=${k}: khong co lo`, false, null, null, "bo qua"); continue; }
    // Bang chung dung TRUC TIEP tu lot.docs (khong qua hop thu: hop thu k>16 chi giai ma maxProcess=3 muc). Chi lay VC cua h1:
    // VP do h1 ky, va verify.ts bat buoc credentialSubject.id == holder cua VP. BIG_HOLDER=h1 => lo nao cung la TOAN BO k VC.
    const own = lot.docs.map((_, i) => i).filter((i) => lot.holders[i] === h1.address);
    const entries = own.map((i) => L.entryOfLot(lot, i, issuer));
    if (!entries.length) { rec.step(`T8 k=${k}: h1 khong co VC nao trong lo`, false, null, null, "bo qua"); continue; }
    const nVc = entries.length;
    const built = await L.makePayload(call, h1, entries);
    S.payloads[k] = built;
    // Gioi han san pham (backend-go): ban ma lien ket chia se <= 256 KiB (envelope.go maxShareCT) va may chu chi xac minh VP <= 20 VC
    // (verify.go). Lo lon vuot gioi han => khong co lien ket; do verifyPayload truc tiep tren ban trinh bay (dung nhu trinh duyet
    // lam SAU khi giai ma lien ket) va ghi ro `viaShare:false`. Gioi han khac (loi khac 400-ban-ma) van la that bai.
    const sh = await L.createShare(call, h1, built, 3600);
    const tooBig = sh.res.status === 400 && /kích thước bản mã/.test(L.errText(sh.res));
    rec.step(`T8 POST /holder/presentations k=${k}${tooBig ? " (vuot tran ban ma 256 KiB cua lien ket: bo qua lien ket, do truc tiep)" : ""}`, (sh.res.status === 201 && !!sh.token) || tooBig, sh.res.ms, sh.res.status, L.errText(sh.res), { k, viaShare: !tooBig, payloadBytes: Buffer.byteLength(JSON.stringify(built.payload)) });
    if (!sh.token && !tooBig) continue;
    let payload2 = built.payload;
    if (sh.token) {
      S.shares[k] = sh;
      // Phia nguoi xac minh: mo lien ket (khoa o fragment), giai ma, tu kiem, roi hoi may chu de so sanh
      const open = await call("GET", `/verify/share/${sh.token}`);
      payload2 = await L.decryptShare(open.d.blob, sh.key);
      const same = L.canonicalize(payload2) === L.canonicalize(built.payload);
      rec.step(`T8 GET /verify/share/:token + giai ma khop ban goc k=${k}`, open.status === 200 && same, open.ms, open.status, same ? "" : "ban giai ma khac ban goc");
    }
    const cv = await L.clientVerify(payload2);
    // May chu chi nhan VP 1..20 VC => chi so sanh khi co lien ket va nVc <= 20.
    const compareSrv = !!sh.token && nVc <= 20;
    const srv = compareSrv ? await call("POST", `/verify/share/${sh.token}`, { vp: payload2.vp }, null) : null;
    const agree = compareSrv ? (cv.report.overallValid === true) === (srv.d?.overallValid === true) : null;
    const groups = L.groupStates(cv.report);
    // verify.ts moi doc CA DAI BIT: phai co get_status_list (3 lan/don vi cap) va KHONG co get_status. Neu khong, so do nay sai.
    const vn = cv.viewsByName ?? {};
    const viewsOk = (vn.get_status ?? 0) === 0 && vn.get_status_list === 3;
    rec.step(`T8 verifyPayload k=${k}: ba nhom xanh (${cv.views} view; get_status_list=${vn.get_status_list ?? 0}, get_status=${vn.get_status ?? 0})`, cv.report.overallValid === true && viewsOk, cv.ms, null,
      `net ${L.rms(cv.netMs)} ms (tru ${L.rms(cv.waitMs)} ms nghi giua view); ${viewsOk ? "" : "VIEW SAI: " + JSON.stringify(vn) + "; "}${L.failedChecks(cv.report).join(" | ")}`, { k, nVc, views: cv.views, viewsByName: vn, groups });
    if (compareSrv) rec.step(`T8 POST /verify/share/:token (may chu) k=${k}: cung ket luan voi trinh duyet`, srv.status === 200 && agree, srv.ms, srv.status, `server=${srv.d?.overallValid} client=${cv.report.overallValid}`, { k });
    else console.log(`  (k=${k}: khong so sanh voi may chu: ${sh.token ? `${nVc} VC > 20` : "khong co lien ket"})`);
    rec.data.verify.push({
      k, nVc, ms: L.rms(cv.ms), netMs: L.rms(cv.netMs), waitMs: L.rms(cv.waitMs), views: cv.views, viewsByName: cv.viewsByName, viewP50: cv.viewP50 == null ? null : L.rms(cv.viewP50),
      overallValid: cv.report.overallValid, groups, viaShare: !!sh.token, serverMs: srv ? L.rms(srv.ms) : null, serverOverall: srv ? srv.d?.overallValid ?? null : null, agree, file: `raw/round-${ROUND}.json`,
    });
    if (k === 1 && sh.token) {
      const rc = await call("POST", `/verify/share/${sh.token}/record`, { vp: payload2.vp }, verifier.token);
      rec.step("T8 POST /verify/share/:token/record (verifier dang nhap)", rc.status === 200, rc.ms, rc.status, L.errText(rc));
    }
  }
  rec.data.refs.shareToken = (S.shares[16] ?? S.shares[4] ?? S.shares[1])?.token ?? null; // de 02-latency doc lai
});

// ---------------------------------------------------------------- T10 (phan 1): tao lien ket TTL ngan, mo ngay
await run("T10 tao lien ket chia se TTL 60 s", async () => {
  ensure(S.payloads[1], "T8 k=1");
  const sh = await L.createShare(call, h1, S.payloads[1], 60, "POST /holder/presentations (TTL 60)");
  S.short = { token: sh.token, key: sh.key, t0: L.now(), expiresAt: sh.expiresAt };
  rec.step("T10 tao lien ket TTL 60 s", sh.res.status === 201 && !!sh.token, sh.res.ms, sh.res.status, L.errText(sh.res));
  ensure(sh.token, "khong tao duoc lien ket");
  const g = await call("GET", `/verify/share/${sh.token}`);
  rec.step("T10 mo lien ket con han -> 200", g.status === 200, g.ms, g.status, L.errText(g));
});

// ---------------------------------------------------------------- T9: tam ngung -> kich hoat lai -> thu hoi; thu hoi theo n
await run("T9 suspend -> reinstate(admin) -> revoke, revoke(n)", async () => {
  ensure(S.lots[1] && S.payloads[1], "lo k=1 + payload"); // K_LIST luon co 1
  ensure(S.adminOk, "admin");
  const L1 = S.lots[1];
  const idx1 = L1.indices[0], vc1 = L1.docs[0].id;
  const change = async ({ who, token, fn, txName, reason, route, purpose, want, expectStatus, label }) => {
    const tx = await L.submit(who, fn, [issuer.address, [String(idx1)], L.utf8Hex(reason)], { maxGas: 100_000 });
    rec.tx(txName, tx);
    ensure(tx.ok, `${txName}: ${tx.vm}`);
    const since = L.now(); // tinh tu luc giao dich xac nhan (gom ca thoi gian POST chi muc)
    const p = await call("POST", route, { reason, txHash: tx.hash }, token);
    rec.step(`T9 POST ${label} -> ${expectStatus}`, p.status === 200 && p.d?.status === expectStatus, p.ms, p.status, L.errText(p));
    const w = await L.waitBit(call, issuer.address, purpose, idx1, want, since);
    rec.step(`T9 ${label}: ms tu tx xac nhan toi /status thay bit ${purpose}=${want ? 1 : 0}`, w.seen, w.ms, null, `${w.polls} lan hoi`, { polls: w.polls });
  };
  await change({ who: issuer, token: issuer.token, fn: `${MOD.sl}::suspend`, txName: "status_list::suspend", reason: "do thu: tam ngung",
    route: `/issuer/credentials/${enc(vc1)}/suspend`, purpose: "suspension", want: true, expectStatus: "suspended", label: "issuer tam ngung VC (k=1)" });
  let cv = await L.clientVerify(S.payloads[1].payload);
  rec.step("T9 verifyPayload khi tam ngung -> nhom hieu luc do", cv.report.overallValid === false && L.failedChecks(cv.report).some((f) => /không bị tạm ngưng/.test(f)), cv.ms, null, L.failedChecks(cv.report).join(" | "), { views: cv.views });
  await change({ who: admin, token: admin.token, fn: `${MOD.sl}::reinstate`, txName: "status_list::reinstate", reason: "do thu: kich hoat lai",
    route: `/admin/credentials/${enc(vc1)}/reinstate`, purpose: "suspension", want: false, expectStatus: "active", label: "admin kich hoat lai VC (k=1)" });
  await change({ who: issuer, token: issuer.token, fn: `${MOD.sl}::revoke`, txName: "status_list::revoke", reason: "do thu: thu hoi",
    route: `/issuer/credentials/${enc(vc1)}/revoke`, purpose: "revocation", want: true, expectStatus: "revoked", label: "issuer thu hoi VC (k=1)" });
  cv = await L.clientVerify(S.payloads[1].payload);
  rec.step("T9 verifyPayload sau thu hoi -> nhom hieu luc do", cv.report.overallValid === false && L.failedChecks(cv.report).some((f) => /chưa bị thu hồi/.test(f)), cv.ms, null, L.failedChecks(cv.report).join(" | "), { views: cv.views });

  // revoke(n): gas theo so chi so. n=16 do issuer (khong co tuyen chi muc theo lo cho issuer), n=64 do admin + /admin/credentials/batch.
  if (S.lots[16]) {
    const ix = S.lots[16].indices;
    const tx = await L.submit(issuer, `${MOD.sl}::revoke`, [issuer.address, ix.map(String), L.utf8Hex("do thu: thu hoi 16")], { maxGas: 300_000 });
    rec.tx("status_list::revoke(16) issuer", tx, { k: 16 });
    if (tx.ok) {
      const w = await L.waitBit(call, issuer.address, "revocation", ix[0], true, L.now());
      rec.step("T9 revoke(16): /status thay bit", w.seen, w.ms, null, `${w.polls} lan hoi`);
    }
  }
  if (S.lots[64]) {
    const lot = S.lots[64];
    const reason = "do thu: admin thu hoi 64";
    const tx = await L.submit(admin, `${MOD.sl}::revoke`, [issuer.address, lot.indices.map(String), L.utf8Hex(reason)], { maxGas: 600_000 });
    rec.tx("status_list::revoke(64) admin", tx, { k: 64, overFrontendCap: tx.gas > 200_000 });
    if (tx.ok) {
      const since = L.now();
      const bp = await call("POST", "/admin/credentials/batch", { action: "revoke", vcIds: lot.docs.map((d) => d.id), reason, txHash: tx.hash }, admin.token);
      rec.step("T9 POST /admin/credentials/batch (revoke 64 VC)", bp.status === 200, bp.ms, bp.status, bp.status === 200 ? `changed=${bp.d?.changed?.length} stale=${bp.d?.stale?.length}` : L.errText(bp), { k: 64 });
      const w = await L.waitBit(call, issuer.address, "revocation", lot.indices[0], true, since);
      rec.step("T9 revoke(64): /status thay bit", w.seen, w.ms, null, `${w.polls} lan hoi`);
    }
  }
  // Tuy chon: admin thu hoi CA lo lon nhat (k=256: do gas giao dich thu hoi 256 chi so + POST batch 256 vcId).
  if (process.env.REVOKE_BIG === "1" && S.lots[256]) {
    const lot = S.lots[256];
    const reason = "do thu: admin thu hoi 256";
    const tx = await L.submit(admin, `${MOD.sl}::revoke`, [issuer.address, lot.indices.map(String), L.utf8Hex(reason)], { maxGas: 600_000 });
    rec.tx("status_list::revoke(256) admin", tx, { k: 256, overFrontendCap: tx.gas > 200_000 });
    if (tx.ok) {
      const since = L.now();
      const bp = await call("POST", "/admin/credentials/batch", { action: "revoke", vcIds: lot.docs.map((d) => d.id), reason, txHash: tx.hash }, admin.token);
      rec.step("T9 POST /admin/credentials/batch (revoke 256 VC)", bp.status === 200, bp.ms, bp.status, bp.status === 200 ? `changed=${bp.d?.changed?.length} stale=${bp.d?.stale?.length}` : L.errText(bp), { k: 256 });
      const w = await L.waitBit(call, issuer.address, "revocation", lot.indices[0], true, since);
      rec.step("T9 revoke(256): /status thay bit", w.seen, w.ms, null, `${w.polls} lan hoi`);
    }
  }
});

// ---------------------------------------------------------------- T10 (phan 2): het han va thu hoi lien ket
await run("T10 lien ket het han + thu hoi", async () => {
  ensure(S.short?.token, "lien ket TTL ngan");
  // Luot 1 mo som 1 s truoc han (62 s tinh tu may chay, lech voi dong ho may chu) => phan hoi 200 thay vi 410.
  // Nay doi toi share.expiresAt cua MAY CHU + 5 s. Bu lech gio: lay tieu de Date cua mot phan hoi may chu
  // (do phan giai 1 s, nen them 5 s du phong), skew = serverNow - localNow.
  let skew = 0;
  try {
    const hr = await fetch(L.CFG.API + "/health", { signal: AbortSignal.timeout(15_000) });
    const sd = Date.parse(hr.headers.get("date") ?? "");
    if (Number.isFinite(sd)) skew = sd - Date.now();
  } catch { /* khong co Date: coi nhu khong lech, van con 5 s du phong */ }
  const expMs = Date.parse(S.short.expiresAt ?? "");
  const wait = Number.isFinite(expMs)
    ? Math.max(0, expMs + 5_000 - skew - Date.now())
    : Math.max(0, 67_000 - (L.now() - S.short.t0)); // khong co expiresAt: du phong 60 s TTL + 7 s
  if (wait > 0) { console.log(`  cho ${Math.round(wait / 1000)} s cho lien ket het han (expiresAt=${S.short.expiresAt}, lech gio ${skew} ms)`); await L.sleep(wait); }
  const g = await call("GET", `/verify/share/${S.short.token}`, null, null, { name: "neg: GET /verify/share/:token (het han)" });
  rec.step("T10 neg: mo lien ket het han -> 410", inRange(g.status, 410, 404), g.ms, g.status, L.errText(g));
  const v = await call("POST", `/verify/share/${S.short.token}`, { vp: S.payloads[1].payload.vp }, null, { name: "neg: POST /verify/share/:token (het han)" });
  rec.step("T10 neg: xac minh qua lien ket het han -> 410", inRange(v.status, 410, 404), v.ms, v.status, L.errText(v));
  // Thu hoi lien ket do chinh holder
  const sh = await L.createShare(call, h1, S.payloads[1], 600, "POST /holder/presentations (de thu hoi)");
  ensure(sh.token, "tao lien ket de thu hoi");
  const o1 = await call("GET", `/verify/share/${sh.token}`);
  const rv = await call("DELETE", `/holder/shares/${sh.token}`, null, h1.token);
  rec.step("T10 DELETE /holder/shares/:token (holder thu hoi)", o1.status === 200 && rv.status === 200, rv.ms, rv.status, L.errText(rv));
  const o2 = await call("GET", `/verify/share/${sh.token}`, null, null, { name: "neg: GET /verify/share/:token (da thu hoi)" });
  rec.step("T10 neg: mo lien ket da thu hoi -> loi", o2.status >= 400 && o2.status < 500, o2.ms, o2.status, L.errText(o2));
});

// ---------------------------------------------------------------- T11: ca am va kiem tra phia chuoi
await run("T11 ca am", async () => {
  ensure(S.payloads[4] || S.payloads[1], "payload de lam hong");
  const base = S.payloads[4] ?? S.payloads[1];
  const baseTok = (S.shares[4] ?? S.shares[1])?.token;

  // (a) VP sua noi dung
  const bad = structuredClone(base.payload);
  bad.vp.verifiableCredential[0].credentialSubject["vnu:degree"] = "Tien si (gia mao)";
  const cv = await L.clientVerify(bad);
  const fails = L.failedChecks(cv.report);
  rec.step("T11 neg: VP sua noi dung -> nhom toan ven do", cv.report.overallValid === false && fails.some((f) => f.startsWith("integrity:")), cv.ms, null, fails.join(" | "), { groups: L.groupStates(cv.report), views: cv.views });
  if (baseTok) {
    const srv = await call("POST", `/verify/share/${baseTok}`, { vp: bad.vp }, null, { name: "neg: POST /verify/share/:token (VP sua)" });
    rec.step("T11 neg: may chu: VP sua -> overallValid=false", srv.status === 200 && srv.d?.overallValid === false, srv.ms, srv.status, JSON.stringify((srv.d?.checks ?? []).filter((c) => !c.passed).map((c) => c.name)).slice(0, 200));
  }

  // (b) cap lo voi giao dich khong hop le (truoc khi issuer bi thu hoi)
  if (S.issuerOk && S.lots[1]) {
    const fr = await call("GET", "/issuer/status-list/free?count=1", null, issuer.token, { name: "GET /issuer/status-list/free" });
    if (fr.status === 200) {
      const lotX = await L.buildLot({ issuer, holderOf: () => h1, indices: fr.d.indices });
      const bodyX = (txHash) => ({ txHash, root: lotX.root, vcType: 1, items: lotX.items });
      const fake = "0x" + Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex");
      const x1 = await call("POST", "/issuer/credentials", bodyX(fake), issuer.token, { name: "neg: POST /issuer/credentials (txHash bia)" });
      rec.step("T11 neg: txHash bia -> 400", x1.status === 400, x1.ms, x1.status, L.errText(x1));
      const x2 = await call("POST", "/issuer/credentials", bodyX(S.lots[1].txHash), issuer.token, { name: "neg: POST /issuer/credentials (tx cua lo khac)" });
      rec.step("T11 neg: txHash that cua lo KHAC -> 400/409", inRange(x2.status, 400, 409), x2.ms, x2.status, L.errText(x2));
      const x3 = await call("POST", "/issuer/credentials", { txHash: S.lots[1].txHash, root: S.lots[1].root, vcType: 1, items: S.lots[1].items }, issuer.token, { name: "neg: POST /issuer/credentials (phat lai)" });
      rec.step("T11 neg: phat lai chinh lo da cap -> 409", inRange(x3.status, 409, 400), x3.ms, x3.status, L.errText(x3));
    } else rec.step("T11 neg: khong lay duoc chi so trong de dung lo gia", false, fr.ms, fr.status, L.errText(fr));
  }

  // (c) admin revoke_issuer roi xac minh: canh bao "don vi con duoc tin cay" do (khong lam overallValid doi)
  if (S.adminOk && S.payloads[4]) {
    const reason = "do thu: thu hoi don vi cap";
    const tx = await L.submit(admin, `${MOD.auth}::revoke_issuer`, [issuer.address, L.utf8Hex(reason)], { maxGas: 100_000 });
    rec.tx("revoke_issuer", tx);
    if (tx.ok) {
      const p = await call("POST", `/admin/authority/issuers/${issuer.address}/status`, { status: "revoked", reason, txHash: tx.hash }, admin.token);
      rec.step("T11 POST /admin/authority/issuers/:addr/status (revoked)", p.status === 200, p.ms, p.status, L.errText(p));
      const c2 = await L.clientVerify(S.payloads[4].payload);
      const g = L.groupStates(c2.report, true);
      const adv = (c2.report.checks ?? []).filter((c) => c.advisory && c.passed === false).map((c) => c.name);
      rec.step("T11 sau revoke_issuer: nhom don vi cap do (canh bao 'con duoc tin cay')", g.issuer === "red" && adv.length > 0, c2.ms, null,
        `overallValid=${c2.report.overallValid}; canh bao do: ${adv.join(" | ")}`, { groups: g, overallValid: c2.report.overallValid, views: c2.views });
    }
  }

  // (d) admin_revoke_root: ca lo mat hieu luc
  if (S.adminOk && S.lots[4]) {
    const reason = "do thu: thu hoi ca lo";
    const lot = S.lots[4];
    // Goi 0x9ef9 (04/12): admin_revoke_root CHI ROOT duoc goi => di qua root-ops.sh (--dry roi that), doc lai tx tu fullnode.
    const tx = await rootRevokeRoot(lot.root, reason);
    rec.tx("admin_revoke_root", tx, { k: 4, signer: "root" });
    if (tx.ok) {
      const p = await call("POST", `/admin/batches/${lot.root}/revoke`, { reason, txHash: tx.hash }, admin.token);
      // Dac ta moi (goi 0x9ef9): chi root_admin tren chuoi duoc goi tuyen nay; admin thuong => 403 "Chi root_admin..." (luot 1 chay voi ky vong cu 200 => FAIL do ky vong lac hau, da ghi trong PROGRESS.md).
      rec.step("T11 POST /admin/batches/:root/revoke (admin thuong -> 403 root_admin)", p.status === 403 && /root_admin/.test(JSON.stringify(p.err ?? p.data ?? "")), p.ms, p.status, L.errText(p));
      const c3 = await L.clientVerify(S.payloads[4].payload);
      const f3 = L.failedChecks(c3.report);
      rec.step("T11 sau admin_revoke_root: nhom hieu luc do ('goc Merkle chua bi thu hoi')", c3.report.overallValid === false && f3.some((f) => /^validity:.*Gốc Merkle chưa bị thu hồi/.test(f)), c3.ms, null, f3.join(" | "), { groups: L.groupStates(c3.report), views: c3.views });
      if (S.shares[4]) {
        const srv = await call("POST", `/verify/share/${S.shares[4].token}`, { vp: S.payloads[4].payload.vp }, null, { name: "neg: POST /verify/share/:token (goc bi thu hoi)" });
        rec.step("T11 may chu: goc bi thu hoi -> overallValid=false", srv.status === 200 && srv.d?.overallValid === false, srv.ms, srv.status, `overall=${srv.d?.overallValid}`);
      }
    }
  }
});

// ---------------------------------------------------------------- ket
await run("ket: so du", async () => {
  if (!bank) return;
  rec.data.refs.bankAfter = String(await L.balance(bank.address));
  rec.data.refs.adminAfter = String(await L.balance(admin.address));
  rec.data.refs.issuerAfter = String(await L.balance(issuer.address));
  rec.data.refs.nodeStats = L.nodeStats;
  console.log(`  bank: ${fmt(BigInt(rec.data.refs.bankBefore ?? 0))} -> ${fmt(BigInt(rec.data.refs.bankAfter))}`);
});
rec.save();
console.log(`\n${rec.data.steps.filter((s) => s.ok).length}/${rec.data.steps.length} buoc dat, ${rec.data.tx.length} giao dich, 429: ${rec.n429}, loi/that bai: ${rec.failed}`);
process.exit(rec.failed ? 1 : 0);
