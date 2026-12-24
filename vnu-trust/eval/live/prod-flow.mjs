// Kiem luong that TREN PRODUCTION sau khi trien khai (ghi giao dich that, can nguoi dung duyet): vi moi xin phi tu voi cua dich vu,
// ghim DID that, hoi dong 3/5 cap quyen quan tri vien, quan tri vien phe duyet don vi cap, cap lo 3, nguoi hoc nhan qua hop thu mu,
// xac minh bang chinh verifyPayload cua giao dien, thu hoi 1, tam ngung + mo lai 1, tao lien ket chia se.
//
//   cd frontend && VNU_PROD_SETUP=<goi> CHAIN_ENV=<ban sao chain.env + COUNCIL_ADDRESS> LIVE_HOME=<thu muc vi thu> \
//     [FUND_KEY_FILE=<khoa vi cap phi, chi khi voi hong>] COUNCIL_WALLETS=~/.vnu-trust-council/wallets.json ../tests/node_modules/.bin/tsx ../eval/live/prod-flow.mjs --go
//
// Ba vi demo-* giu nguyen quyen de dung cho demo; cac buoc pha huy (thu hoi DID, quan tri vien, don vi cap, lo; doi khoa) chi dung vi tmp-* tao moi moi luot. Buoc da co tren chuoi thi bo qua (chay lai duoc),
// rieng cap lo thi moi luot cap mot lo moi. Khong in khoa; lien ket chia se ghi vao tep 600 trong LIVE_HOME.
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import "../../frontend/tests/support/fake-idb";
import { connect, walletFromKeyFile } from "../../scripts/lib/chain-tx.mjs";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const die = (m) => { console.error("LOI: " + m); process.exit(1); };
if (!process.argv.includes("--go")) die("can --go (gui giao dich that)");
for (const k of ["VNU_PROD_SETUP", "CHAIN_ENV", "LIVE_HOME", "COUNCIL_WALLETS"]) if (!process.env[k]) die("thieu " + k);
const MSIG = "0x1::multisig_account";
const chain = await connect(resolve(process.env.CHAIN_ENV), { allow: ["create_transaction", "approve_transaction"].map((f) => `${MSIG}::${f}`) });
const PKG = chain.PKG, COUNCIL = chain.env.COUNCIL_ADDRESS;
if (!COUNCIL) die("CHAIN_ENV thieu COUNCIL_ADDRESS");
Object.assign(process.env, { CONTRACT_ADDRESS: PKG, CHAIN_FULLNODE: chain.NODE, CHAIN_ID: String(chain.chainId), ROOT_ADDRESS: COUNCIL, EVAL_DATE: "prod-flow" });
process.env.VIEW_GAP_MS ??= "600";
const L = await import("./lib.mjs");
const { CFG, MOD } = L;
if (!/^https:\/\//.test(CFG.API)) die("API_BASE phai la https (production)");

const reqF = createRequire(new URL("../../frontend/package.json", import.meta.url));
const { buildSync } = reqF("esbuild");
const { ed25519 } = reqF("@noble/curves/ed25519");
const define = { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: CFG.NODE, VITE_CHAIN_ID: String(chain.chainId), VITE_CONTRACT_ADDRESS: PKG, VITE_API_GO_URL: CFG.API }) };
const bundle = async (contents) => import("data:text/javascript;base64," + Buffer.from(
  buildSync({ stdin: { contents, resolveDir: `${REPO}frontend`, loader: "ts" }, bundle: true, format: "esm", platform: "node", write: false, define }).outputFiles[0].text).toString("base64"));
const V = await bundle('export * from "./src/lib/verify"; export { rotationProofMessage } from "./src/lib/keyRotation";');
const UI = await bundle('export { buildBatch, splitParts, localBatchProblems, dryCheckParts } from "./src/lib/issueBatch"; export { lookupDirectory } from "./src/lib/vcStore"; export { emptyRecipient, recipientProblem, vcKindOf } from "./src/lib/vcBuild";');
const RQ = await bundle('export { createRequest, decodeRequest, requestKeys, sealAnswer, openAnswer } from "./src/lib/vpRequest"; export { buildAnswer } from "./src/lib/vpAnswer"; export { matchRequest, askedNames } from "./src/lib/requestMatch"; export { selectDisclosures, attributeNames } from "./src/lib/selectiveDisclosure"; export { verifyPayload, chainViews } from "./src/lib/verify";');
let apiToken = null;
Object.defineProperty(globalThis, "sessionStorage", { configurable: true, value: { getItem: () => apiToken, setItem() {}, removeItem() {} } });

const cw = JSON.parse(readFileSync(process.env.COUNCIL_WALLETS, "utf8"));
const council = [1, 2, 3].map((i) => L.mkWallet(Uint8Array.from(Buffer.from(cw[`council-${i}`].privateKeyHex.replace(/^0x/, ""), "hex")), `council-${i}`));
const [admin, issuer, holder] = ["demo-admin", "demo-issuer", "demo-holder"].map((n) => L.walletNamed(n));
const LABEL = { "demo-admin": "Quản trị viên (thử nghiệm)", "demo-issuer": "Đơn vị cấp (thử nghiệm)", "demo-holder": "Người học (thử nghiệm)", "council-2": "Hội đồng 2" };

const OUT = `${REPO}.run/prod-flow-${L.stamp()}.json`;
const call = L.mkApi(new L.Rec(OUT, { script: "prod-flow", pkg: PKG }));
const R = { pkg: PKG, council: COUNCIL, api: CFG.API, wallets: Object.fromEntries([admin, issuer, holder].map((w) => [w.name, w.address])), steps: [], txs: [] };
const save = () => writeFileSync(OUT, L.scrub(JSON.stringify(R, null, 1)));
const ensure = (c, m) => { if (!c) throw new Error(m); };
async function step(id, name, fn) {
  const t0 = performance.now();
  try { const note = (await fn()) ?? ""; R.steps.push({ id, ok: true, note }); console.log(`DAT  ${id} ${name}: ${note} (${Math.round(performance.now() - t0)} ms)`); save(); }
  catch (e) { const m = L.scrub(String(e.message)).slice(0, 600); R.steps.push({ id, ok: false, error: m }); save(); console.log(`HONG ${id} ${name}: ${m}`); process.exit(1); }
}
const tx = (label, by, t) => { R.txs.push({ label, by, hash: t.hash, ok: t.ok, gas: t.gas, vm: t.vm }); console.log(`     tx ${label} gas=${t.gas} ${t.ok ? "ok" : t.vm} ${t.hash}`); ensure(t.ok, `${label}: ${t.vm}`); return t; };
const send = async (w, m, f, args, maxGas = 50_000) => { const t = tx(f, w.name, await L.submit(w, `${PKG}::${m}::${f}`, args, { maxGas, skipSelfCheck: true })); await L.sleep(800); return t; };
const view0 = async (fn, a) => (await L.view(fn, a))?.[0];
const login = (w) => L.ensureLogin(call, w, LABEL[w.name] ?? w.name);
const POST = async (w, path, body, want) => { const r = await call("POST", path, body, w.token); ensure(want.includes(r.status), `POST ${path}: ${r.status} ${L.errText(r)}`); return r; };

const bank = process.env.FUND_KEY_FILE ? walletFromKeyFile(process.env.FUND_KEY_FILE, "bank") : null;
/** Xin phi tu voi; voi loi thi (chi khi co FUND_KEY_FILE) cap bang vi rieng va ghi ro. */
async function gas(w) {
  if ((await L.balance(w.address)) >= 10_000_000n) return "du";
  const r = await call("POST", "/gas/drip", {}, w.token);
  let how = "voi";
  if (![200, 201].includes(r.status)) { ensure(bank, `drip ${w.name}: ${r.status} ${L.errText(r)}`); await L.fundFrom(bank, w, 30_000_000); how = `VOI LOI ${r.status}, cap tay`; }
  await until(`so du ${w.name}`, async () => { const b = await L.balance(w.address); return { ok: b >= 10_000_000n, why: String(b) }; });
  return how;
}
async function did(w) {
  if (await view0(`${MOD.did}::has_active_did`, [w.address]) === true) return false;
  const doc = L.didDocOf(w);
  const pin = await POST(w, "/ipfs/pin", { json: doc, name: `did-${w.address.slice(0, 10)}` }, [200, 201]);
  const r = await L.registerDidFast(w, { cid: pin.d.cid });
  tx(`register_did ${w.name}`, w.name, r.tx);
  await POST(w, "/did/save", { did: w.did, documentCid: r.cid, documentHash: r.docHash, docJson: r.doc, txHash: r.tx.hash }, [200, 201]);
  return true;
}
async function byCouncil(m, f, args) {
  let r;
  try { r = await L.councilExec(chain, { ms: COUNCIL, c: council, votes: 3, executor: council[1], label: f, pause: 800, maxGas: 50_000, inner: { fn: `${PKG}::${m}::${f}`, args } }); }
  catch (e) { R.txs.push(...(e.txs ?? [])); throw e; }
  for (const t of r.txs) { R.txs.push(t); console.log(`     tx ${t.label} ${t.by} gas=${t.gas} ${t.hash}`); }
  return r;
}
async function approve(w, code, mask = 1) {
  const b = L.buildApproval(admin, w, { name: `Đơn vị cấp thử nghiệm ${code}`, code, mask });
  const p = await L.pinApproval(call, admin, b, w.address.slice(0, 10)); ensure(p.verified, "chua doc lai duoc chung thu");
  const t = await send(admin, "authority", "approve_issuer", [w.address, String(mask), L.utf8Hex(p.cid), b.hash, "0"]);
  await POST(admin, "/admin/authority/issuers", { address: w.address, vcTypeMask: mask, expiresAt: 0, txHash: t.hash }, [200, 201]);
  await login(w); ensure(w.role === "issuer", "vai tro dich vu: " + w.role);
  return p.cid;
}
/** Cap mot lo n van bang tu `by` cho `to` (ma cap lo cua giao dien), nguoi hoc nhan qua hop thu mu. */
async function issue(by, to, n, type = 1, over = {}) {
  const start = Number(await view0(`${MOD.sl}::next_index`, [by.address]) ?? 0);
  const rows = Array.from({ length: n }, (_, i) => ({ ...UI.emptyRecipient(), holderAddress: to.address, holderDid: to.did, fullName: "Nguyễn Văn A", dateOfBirth: "2004-05-17",
    studentId: String(22000001 + start + i), majorCode: "7480201", major: "Công nghệ thông tin", faculty: "Khoa Công nghệ thông tin", year: "2026", classification: "Giỏi", ...over }));
  for (const r of rows) { const p = UI.recipientProblem(UI.vcKindOf(type), r); ensure(!p, p); }
  apiToken = by.token;
  const dirKeys = await UI.lookupDirectory(rows.map((r) => r.holderAddress));
  const lot = await UI.buildBatch({ wallet: by, vcType: type, rows, authKeys: rows.map(() => null), start, expiresAt: "", dirKeys });
  const parts = UI.splitParts(lot.items);
  const dry = await UI.dryCheckParts(lot, parts, () => {});
  const bad = [...dry.problems.general, ...Object.values(dry.problems.byRow).flat()]; ensure(!dry.skipped && !bad.length, "kiem kho: " + bad.join(" | "));
  const after = await L.inboxEnd(call);
  const t = await send(by, "vc_anchor", "anchor_batch", [lot.root, String(type), String(start), String(n)]);
  await POST(by, "/issuer/batches", { txHash: t.hash, root: lot.root, vcType: type, start, count: n }, [201]);
  for (const part of parts) await POST(by, `/issuer/batches/${lot.root}/items`, { items: part }, [200, 201]);
  const vault = new Map();
  const s = await L.syncHolder(call, to, vault, { after }, { expect: n, since: L.now(), timeoutMs: 90_000 });
  ensure(s.processed === n && !s.problems.length, `nhan ${s.processed}/${n} ${s.problems.join(" | ")}`);
  const ids = lot.items.map((it) => it.vcId);
  return { start, ids, root: lot.root, entries: ids.map((id) => { const v = vault.get(id); ensure(v?.ok, "thieu " + id); return { plain: v.plain, meta: { ...v.meta, vcType: type } }; }) };
}
const S = {};
const verifyAs = async (who, entries) => {
  const { payload } = await L.makePayload(call, who, entries);
  const report = await V.verifyPayload(payload, V.chainViews());
  return { report, g: L.groupStates(report, false) };
};
const verify = (idx) => verifyAs(holder, idx.map((i) => S.entries[i]));
const until = async (what, fn) => { let last; for (let i = 0; i < 15; i++) { last = await fn(); if (last.ok) return last; await L.sleep(3000); } throw new Error(`${what}: ${JSON.stringify(last.why).slice(0, 400)}`); };

await step("P1", "dich vu production dung goi, root = hoi dong", async () => {
  const p = await L.preflight(call);
  ensure(p.health.gasTap?.enabled === true, "voi phi chua bat: " + JSON.stringify(p.health));
  ensure(await view0(`${MSIG}::num_signatures_required`, [COUNCIL]) == 3, "nguong hoi dong khac 3");
  return `verifyOnChain=true, voi phi bat, nguong 3`;
});
await step("P2", "vi moi: ghi danh, dang nhap, xin phi tu voi", async () => {
  const notes = [];
  for (const w of [admin, issuer, holder]) { await login(w); notes.push(`${w.name}: ${await gas(w)}`); }
  return notes.join("; ");
});
await step("P3", "DID: ghim that, register_did, /did/save, resolve", async () => {
  let n = 0;
  for (const w of [admin, issuer, holder]) {
    if (await did(w)) n++;
    const rs = await call("GET", `/did/resolve?did=${encodeURIComponent(w.did)}`, null, null, { name: "GET /did/resolve" });
    ensure(rs.status === 200, `resolve ${w.name}: ${rs.status} ${L.errText(rs)}`);
  }
  return `${n} DID moi, 3/3 phan giai duoc`;
});
await step("P4", "hoi dong 3/5 cap quyen quan tri vien", async () => {
  if (await view0(`${MOD.auth}::is_active_admin`, [admin.address]) === true) return "da co";
  const r = await byCouncil("authority", "grant_admin", [admin.address]);
  ensure(await view0(`${MOD.auth}::is_active_admin`, [admin.address]) === true, "chua active");
  await login(council[1]);
  await POST(council[1], "/admin/authority/admins", { address: admin.address, txHash: r.exec.hash }, [200, 201]);
  return `de xuat #${r.seq}, ${r.txs.length} giao dich`;
});
await step("P5", "quan tri vien phe duyet don vi cap, chung thu ghim that", async () => {
  if (await view0(`${MOD.auth}::is_active_issuer`, [issuer.address]) === true) { await login(issuer); return "da co"; }
  await login(admin); ensure(admin.role === "admin", "vai tro dich vu: " + admin.role);
  return "cid " + await approve(issuer, "DEMO");
});
await step("P6", "cap lo 3 (ma cap lo cua giao dien), neo, tai len, nhan qua hop thu mu", async () => {
  Object.assign(S, await issue(issuer, holder, 3));
  return `chi so ${S.start}..${S.start + 2}, goc ${S.root.slice(0, 14)}…, nhan 3/3`;
});
await step("P8", "xac minh 3 van bang: hop le, ba nhom xanh", async () => {
  const { report, g } = await verify([0, 1, 2]);
  ensure(report.overallValid === true && ["integrity", "issuer", "validity"].every((k) => g[k] === "green"), `${report.overallValid} ${JSON.stringify(g)} ${L.failedChecks(report).join(" | ")}`);
  return JSON.stringify(g);
});
await step("P9", "don vi cap thu hoi van bang 1: xac minh phai do, van bang 3 van hop le", async () => {
  const t = await send(issuer, "status_list", "revoke_one", [issuer.address, String(S.start), 4]);
  await POST(issuer, `/issuer/credentials/${encodeURIComponent(S.ids[0])}/revoke`, { reasonCode: 4, txHash: t.hash }, [200]);
  await until("thu hoi", async () => { const { report, g } = await verify([0]); return { ok: report.overallValid === false && g.validity === "red" && report.statusByVcId?.[S.ids[0]]?.state === "revoked", why: { g, st: report.statusByVcId } }; });
  const ok = await verify([2]); ensure(ok.report.overallValid === true, "van bang 3 bi anh huong: " + L.failedChecks(ok.report).join(" | "));
  return "dung";
});
await step("P10", "quan tri vien tam ngung roi mo lai van bang 2", async () => {
  await login(admin);
  for (const [f, route, want] of [["suspend_one", "suspend", "suspended"], ["reinstate_one", "reinstate", null]]) {
    const t = await send(admin, "status_list", f, [issuer.address, String(S.start + 1), 7]);
    await POST(admin, `/admin/credentials/${encodeURIComponent(S.ids[1])}/${route}`, { reasonCode: 7, txHash: t.hash }, [200]);
    await until(route, async () => { const { report } = await verify([1]); return { ok: want ? report.statusByVcId?.[S.ids[1]]?.state === want : report.overallValid === true, why: report.statusByVcId }; });
  }
  return "dung";
});
// ---- phan pha huy: chi vi tmp-* tao moi moi luot
const tag = L.stamp().slice(4, 12);
const [tAdmin, tIssuer, tHolder] = ["admin", "issuer", "holder"].map((n) => L.walletNamed(`tmp-${n}-${tag}`));
await step("T1", "ba vi tam: ghi danh, phi, DID", async () => { const h = []; for (const w of [tAdmin, tIssuer, tHolder]) { await login(w); h.push(await gas(w)); await did(w); } return h.join("; "); });
await step("T2", "hoi dong cap quyen vi tam; quan tri vien khac tam ngung; hoi dong kich hoat lai roi thu hoi", async () => {
  await login(council[1]);
  const g = await byCouncil("authority", "grant_admin", [tAdmin.address]);
  await POST(council[1], "/admin/authority/admins", { address: tAdmin.address, txHash: g.exec.hash }, [200, 201]);
  const path = `/admin/authority/admins/${tAdmin.address}/status`;
  const active = () => view0(`${MOD.auth}::is_active_admin`, [tAdmin.address]);
  const t = await send(admin, "authority", "suspend_admin", [tAdmin.address, 7]);
  await POST(admin, path, { status: "suspended", reasonCode: 7, txHash: t.hash }, [200]); ensure(await active() === false, "van active sau tam ngung");
  const a = await byCouncil("authority", "reactivate_admin", [tAdmin.address, 7]);
  await POST(council[1], path, { status: "active", reasonCode: 7, txHash: a.exec.hash }, [200]); ensure(await active() === true, "chua active lai");
  const v = await byCouncil("authority", "revoke_admin", [tAdmin.address, 4]);
  await POST(council[1], path, { status: "revoked", reasonCode: 4, txHash: v.exec.hash }, [200]); ensure(await active() === false, "van active sau thu hoi");
  return "dung";
});
await step("T3", "phe duyet don vi cap tam, cap lo 1 cho nguoi hoc tam, xac minh dat", async () => {
  await approve(tIssuer, "TMP", 9); S.t = await issue(tIssuer, tHolder, 1);
  const { report } = await verifyAs(tHolder, S.t.entries); ensure(report.overallValid === true, L.failedChecks(report).join(" | ")); return "dung";
});
await step("P13", "GPA: moc bat ky bang chung minh, moc ky san; khong gui diem, khong lo do mo", async () => {
  const lot = await issue(tIssuer, tHolder, 1, 8, { gpa: "3.42", totalCredits: "136", courses: "Giải tích 1; 3; 8.5" }), entry = lot.entries[0];
  const issuerKey = (await call("GET", `/entities/by-address/${tIssuer.address}`, null, null)).d.public_key_hex;
  const ask = async (value) => {
    const p = await RQ.createRequest(admin, { types: [8], conditions: [{ field: "gpa", op: "gte", value }], ttlSeconds: 900 }, async (b) => (await POST(admin, "/vp-requests", b, [200, 201])).d);
    const signed = RQ.decodeRequest(p.code), { req } = signed, { epkPriv, readSecret } = RQ.requestKeys(admin, p.seed);
    const payload = RQ.buildAnswer(tHolder, [{ vcId: entry.plain.id, plain: entry.plain, meta: entry.meta }], new Map([[tIssuer.address, issuerKey]]), signed,
      { select: (it) => RQ.selectDisclosures(it.plain, RQ.askedNames(it.plain, req)) });
    const a = await call("POST", `/vp-requests/${req.id}/answer`, { blob: await RQ.sealAnswer(payload, req) }, null); ensure([200, 201].includes(a.status), `nop: ${a.status} ${L.errText(a)}`);
    const r = await call("POST", `/vp-requests/${req.id}/read`, { readSecret }, null); ensure(r.status === 200 && r.d.blob, `doc: ${r.status} ${L.errText(r)}`);
    const got = await RQ.openAnswer(r.d.blob, req, epkPriv), text = JSON.stringify(got);
    ensure(!text.includes("3.42") && !text.includes("vnu:openings"), "tra loi lo diem hoac do mo");
    const report = await RQ.verifyPayload(got, RQ.chainViews(), Date.now(), { request: { ...req, receivedAt: Date.now() } });
    return { ok: report.overallValid, m: RQ.matchRequest(req, report, got.vp), proofs: (got.vp["vnu:gpaProofs"] ?? []).length };
  };
  const seen = [];
  for (const [value, met, proofs] of [[307, true, 1], [320, true, 0], [350, false, 0], [360, false, 0]]) {
    const x = await ask(value); seen.push(`${value / 100}=${x.m.state}`);
    ensure(x.ok === true && x.m.state === met && x.proofs === proofs, `moc ${value}: ` + JSON.stringify({ ok: x.ok, m: x.m, proofs: x.proofs }).slice(0, 400));
  }
  return "GPA that 3,42: " + seen.join(", ") + "; 3,07 dung bang chung, 3,2 dung muc ky san";
});
await step("T4", "tam giu goc Merkle roi mo lai", async () => {
  await send(admin, "root_hold", "suspend_root", [S.t.root, 7]);
  await until("tam giu", async () => { const { report } = await verifyAs(tHolder, S.t.entries); return { ok: report.overallValid !== true, why: "van dat" }; });
  await send(admin, "root_hold", "reinstate_root", [S.t.root]);
  await until("mo lai", async () => { const { report } = await verifyAs(tHolder, S.t.entries); return { ok: report.overallValid === true, why: L.failedChecks(report) }; });
  return "dung";
});
let tNew = null;
await step("T5", "nguoi hoc tam doi khoa: chu ky khoa cu bi tu choi, khoa moi dat, dang nhap bang khoa moi", async () => {
  const priv = ed25519.utils.randomPrivateKey(), pub = L.hex(ed25519.getPublicKey(priv));
  const seq = await L.seqOf(tHolder.address), authKey = (await L.node(`/accounts/${tHolder.address}`)).authentication_key;
  const msg = V.rotationProofMessage({ sequence: String(seq), address: tHolder.address, authKey, newPublicKeyHex: pub });
  tx("rotate_key", tHolder.name, await L.submit(tHolder, `${PKG}::key_history::rotate_key`, [tHolder.publicKeyHex, pub, L.hex(ed25519.sign(msg, tHolder.priv)), L.hex(ed25519.sign(msg, priv))], { maxGas: 50_000, skipSelfCheck: true, seq }));
  tNew = { ...L.mkWallet(priv, tHolder.name), address: tHolder.address, did: tHolder.did };
  await until("khoa cu bi tu choi", async () => { const { report } = await verifyAs(tHolder, S.t.entries); return { ok: report.overallValid !== true, why: "khoa cu van dat" }; });
  await until("khoa moi", async () => { const { report } = await verifyAs(tNew, S.t.entries); return { ok: report.overallValid === true, why: L.failedChecks(report) }; });
  const ch = await call("POST", "/auth/challenge", { address: tNew.address }, null);
  const { signMessage } = L;
  const vf = await call("POST", "/auth/verify", { address: tNew.address, nonce: ch.d.nonce, signature: signMessage(tNew, ch.d.message), publicKeyHex: pub }, null);
  ensure(vf.status === 200, `dang nhap khoa moi: ${vf.status} ${L.errText(vf)}`);
  const c2 = await call("POST", "/auth/challenge", { address: tNew.address }, null);
  const old = await call("POST", "/auth/verify", { address: tNew.address, nonce: c2.d.nonce, signature: signMessage(tHolder, c2.d.message) }, null);
  ensure(old.status === 401, `khoa cu van dang nhap duoc: ${old.status}`);
  return "dung";
});
await step("T6", "DID vi tam: quan tri vien tam ngung, mo lai; hoi dong thu hoi vinh vien", async () => {
  const path = `/admin/dids/${tHolder.address}/status`, act = () => view0(`${MOD.did}::has_active_did`, [tHolder.address]);
  const a = await send(admin, "authority", "suspend_did", [tHolder.address, 7]);
  await POST(admin, path, { status: "suspended", reasonCode: 7, txHash: a.hash }, [200]); ensure(await act() === false, "van active");
  const b = await send(admin, "authority", "reactivate_did", [tHolder.address, 7]);
  await POST(admin, path, { status: "active", reasonCode: 7, txHash: b.hash }, [200]); ensure(await act() === true, "chua mo lai");
  await login(council[1]);
  const r = await byCouncil("authority", "revoke_did", [tHolder.address, 4]);
  await POST(council[1], path, { status: "revoked", reasonCode: 4, txHash: r.exec.hash }, [200]); ensure(await act() === false, "van active sau thu hoi");
  const again = await L.simulate(admin, `${PKG}::authority::reactivate_did`, [tHolder.address, 7], 50_000); ensure(!again.ok, "DID da thu hoi van mo lai duoc");
  const { report } = await verifyAs(tNew, S.t.entries);
  return `mo lai bi chan (${String(again.vm).slice(0, 60)}); xac minh sau thu hoi DID: overallValid=${report.overallValid}, khong dat: ${L.failedChecks(report, true).join(" | ")}`;
});
await step("T7", "hoi dong thu hoi lo; quan tri vien thu hoi don vi cap tam", async () => {
  const r = await byCouncil("vc_anchor", "revoke_root", [S.t.root, 4]);
  await POST(council[1], `/admin/batches/${S.t.root}/revoke`, { reasonCode: 4, txHash: r.exec.hash }, [200]);
  await until("lo bi thu hoi", async () => { const { report } = await verifyAs(tNew, S.t.entries); return { ok: report.statusByVcId?.[S.t.ids[0]]?.state === "revoked", why: report.statusByVcId }; });
  const t = await send(admin, "authority", "revoke_issuer", [tIssuer.address, 4]);
  await POST(admin, `/admin/authority/issuers/${tIssuer.address}/status`, { status: "revoked", reasonCode: 4, txHash: t.hash }, [200]);
  ensure(await view0(`${MOD.auth}::is_active_issuer`, [tIssuer.address]) === false, "van active"); return "dung";
});
await step("P11", "doi soat chi muc va nhat ky; tao lien ket chia se", async () => {
  const d = await call("GET", "/admin/reconcile", null, admin.token); ensure(d.status === 200 && d.d.drift.length === 0 && d.d.unreadable.length === 0, "doi soat: " + JSON.stringify(d.d ?? L.errText(d)).slice(0, 300));
  const a = await call("GET", "/admin/audit/verify", null, admin.token); ensure(a.status === 200 && a.d.ok === true, "nhat ky: " + JSON.stringify(a.d ?? L.errText(a)));
  await login(holder);
  const links = {};
  for (const [name, i] of [["hop-le", 2], ["thu-hoi", 0]]) {
    const s = await L.createShare(call, holder, await L.makePayload(call, holder, [S.entries[i]]), 86_400);
    links[name] = s;
  }
  writeFileSync(`${process.env.LIVE_HOME}/share.json`, JSON.stringify(links), { mode: 0o600 });
  return `lech 0/${d.d.checked}, nhat ky ${a.d.checked} hang dung`;
});
await step("P12", "khang dinh ky san: hoi xep loai tu muc X, tra loi khong lo xep loai that", async () => {
  const entry = S.entries[2], real = "Giỏi";
  const names = RQ.attributeNames(entry.plain); ensure(names.filter((n) => n.startsWith("vnu:classificationGte")).length === 4, "van bang thieu muc khang dinh: " + names.join());
  const issuerKey = (await call("GET", `/entities/by-address/${issuer.address}`, null, null)).d.public_key_hex;
  const ask = async (value) => {
    const p = await RQ.createRequest(admin, { types: [1], conditions: [{ field: "classification", op: "gte", value }], ttlSeconds: 900 }, async (b) => (await POST(admin, "/vp-requests", b, [200, 201])).d);
    const signed = RQ.decodeRequest(p.code), { req } = signed, { epkPriv, readSecret } = RQ.requestKeys(admin, p.seed);
    const payload = RQ.buildAnswer(holder, [{ vcId: entry.plain.id, plain: entry.plain, meta: entry.meta }], new Map([[issuer.address, issuerKey]]), signed,
      { select: (it) => RQ.selectDisclosures(it.plain, RQ.askedNames(it.plain, req)) });
    const blob = await RQ.sealAnswer(payload, req);
    const a = await call("POST", `/vp-requests/${req.id}/answer`, { blob }, null); ensure([200, 201].includes(a.status), `nop: ${a.status} ${L.errText(a)}`);
    const again = await call("POST", `/vp-requests/${req.id}/answer`, { blob }, null); ensure(again.status === 409, "nop lan hai phai 409: " + again.status);
    const r = await call("POST", `/vp-requests/${req.id}/read`, { readSecret }, null); ensure(r.status === 200 && r.d.blob, `doc: ${r.status} ${L.errText(r)}`);
    const got = await RQ.openAnswer(r.d.blob, req, epkPriv);
    const shown = got.vp.verifiableCredential.flatMap((v) => RQ.attributeNames(v));
    ensure(!JSON.stringify(got).includes(real) && shown.length === 1 && shown[0].startsWith("vnu:classificationGte"), "lo nhieu hon muc duoc hoi: " + shown.join());
    const report = await RQ.verifyPayload(got, RQ.chainViews(), Date.now(), { request: { ...req, receivedAt: Date.now() } });
    return { ok: report.overallValid, m: RQ.matchRequest(req, report, got.vp) };
  };
  const yes = await ask("Khá"), no = await ask("Xuất sắc");
  ensure(yes.ok === true && yes.m.state === true && yes.m.conditions[0].state === "met", "tu Kha phai dat: " + JSON.stringify(yes.m));
  ensure(no.ok === true && no.m.state === false && no.m.conditions[0].state === "unmet", "tu Xuat sac phai khong dat: " + JSON.stringify(no.m));
  return "van bang Gioi: tu Kha = dat, tu Xuat sac = khong dat; tra loi chi mo 1 muc, khong co xep loai that";
});
await step("P14", "giam sat, canh bao lo la, chan truy cap trai phep", async () => {
  for (const path of ["/admin/metrics?range=24h", "/admin/chain-alerts"]) {
    const none = await call("GET", path, null, null), low = await call("GET", path, null, holder.token);
    ensure(none.status === 401 && low.status === 403, `${path}: khong dang nhap ${none.status}, nguoi hoc ${low.status}`);
  }
  const seen = [];
  for (const range of ["15m", "1h", "24h", "7d", "30d"]) { const m = await call("GET", `/admin/metrics?range=${range}`, null, admin.token); ensure(m.status === 200 && m.d.status === "ok", `metrics ${range}: ${m.status} ${m.d?.status ?? L.errText(m)}`); if (range === "15m") seen.push(`${m.d.totals?.requests} yeu cau, loi 5xx ${m.d.totals?.serverErrors}`); }
  const c = await call("GET", "/admin/chain-alerts", null, admin.token); ensure(c.status === 200 && c.d.status !== "unavailable", "chain-alerts: " + JSON.stringify(c.d ?? L.errText(c)).slice(0, 300));
  return `15 phut: ${seen}; lo la: ${c.d.status}, ${c.d.items?.length} canh bao`;
});
console.log(`\nXONG ${R.steps.length} buoc, ${R.txs.length} giao dich, 429 chuoi: ${L.nodeStats.n429}. Ghi ${OUT}`);
