// CA MOI cua goi hop dong 0xb791 tren chuoi THAT (vong 96): get_root_indices, renew_issuer (tuyen /renew), tam ngung ca lo bang admin,
// va hieu ung thu hoi lo/DID do ROOT lam (R12/R13 cua 03-flows.mjs, da chay). Dung CAC VI cua flows-state.json.
//
//   cd frontend && ../backend/node_modules/.bin/tsx ../scripts/live-eval/06-newapi.mjs   (sau 03-flows pha D)
//
// Ghi chu gioi han: D2 (thu hoi goc da xac minh => UPDATE credentials) chi chay khi nguoi goi POST /admin/batches/{root}/revoke
// la root; bo do khong co khoa root nen D2 KHONG kiem duoc o day (da kiem bang fullnode gia: e2e-ui phase3, tx-binding).
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as L from "./lib.mjs";
import { MOD, CFG, RAW } from "./config.mjs";

const S = JSON.parse(readFileSync(`${RAW}/flows-state.json`, "utf8"));
const rec = new L.Rec(`${RAW}/newapi.json`, { script: "06-newapi" });
const call = L.mkApi(rec);
const FN = (m, f) => `${MOD[m]}::${f}`;
const enc = encodeURIComponent;
const W = {};
for (const [role, v] of Object.entries(S.wallets)) {
  const w = L.walletNamed(v.name, { create: false });
  if (!w || w.address !== v.address) throw new Error(`vi ${role} khong khop`);
  W[role] = w;
}
const C = (id, desc, expect, actual, ok, extra = {}) => rec.case({ id, group: "NEW", desc, expect, actual, ok, ...extra });
const OBS = (id, desc, actual) => rec.case({ id, group: "NEW", desc, expect: "", actual, kind: "observe" });
const num = (a) => (a ?? []).map(Number);
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const reasonHex = (s) => L.utf8Hex(s);
const bogusTx = () => L.hex(randomBytes(32));
async function tx(label, w, fn, args, o = {}) { const t = await L.submit(w, fn, args, { maxGas: 150_000, ...o }); rec.tx(label, t, { who: w.name }); return t; }
async function section(name, fn) { console.log(`\n===== ${name}`); try { await fn(); } catch (e) { rec.error(name, e); } }

const { admin: A1, i1: I1, i4: I4, h1: H1, a2: A2 } = W;

await section("N0 preflight + dang nhap", async () => {
  await L.preflight(call);
  for (const w of [A1, I1, I4, H1]) await L.login(call, w);
});

// ---------------------------------------------------------------- N1 get_root_indices
await section("N1 get_root_indices khop tap chi so da cap", async () => {
  const fr = await call("GET", `/issuer/status-list/free?count=3`, null, I1.token, { name: "GET /issuer/status-list/free" });
  const indices = fr.d.indices;
  const lot = await L.buildLot({ issuer: I1, holderOf: () => H1, indices, vcType: 1 });
  const t = await tx("anchor_batch(3) N1", I1, FN("anchor", "anchor_batch"), [lot.root, "1", indices.map(String)], { maxGas: 300_000 });
  lot.txHash = t.hash;
  const post = await call("POST", "/issuer/credentials", { txHash: t.hash, root: lot.root, vcType: lot.vcType, items: lot.items }, I1.token, { name: "POST /issuer/credentials" });
  C("N1.1", "anchor 3 chi so + POST /issuer/credentials", "tx ok, 201", `tx=${t.ok} POST=${post.status}`, t.ok && post.status === 201);
  const v = await L.view(FN("anchor", "get_root_indices"), [lot.root]);
  C("N1.2", "get_root_indices(lo vua neo) == tap chi so da cap (dung thu tu)", JSON.stringify(indices), JSON.stringify(num(v?.[0])), eq(num(v?.[0]), num(indices)));
  const none = await L.view(FN("anchor", "get_root_indices"), ["0x" + "ab".repeat(32)]);
  C("N1.3", "get_root_indices(goc chua neo) == []", "[[]]", JSON.stringify(none), eq(none, [[]]));
  const old = await L.view(FN("anchor", "get_root_indices"), [S.lr.root]);
  C("N1.4", "get_root_indices(lo LR cua pha A3, da bi root thu hoi) == chi so da cap", JSON.stringify(S.lr.indices), JSON.stringify(num(old?.[0])), eq(num(old?.[0]), num(S.lr.indices)));
  S.n1 = { root: lot.root, indices: indices.map(Number), vc: lot.docs.map((d) => d.id), vcType: 1 };
  S.n1lot = lot;
});

// ---------------------------------------------------------------- N2 renew_issuer
await section("N2 renew_issuer: POST /admin/authority/issuers/{addr}/renew", async () => {
  const before = await L.view(FN("auth", "get_info"), [I4.address]);
  const oldExp = Number(before?.[4]);
  const st = Number(before?.[5]);
  OBS("N2.0", "I4 truoc khi gia han (get_info: expires_at, status)", `expires_at=${oldExp} status=${st} active=${(await L.view(FN("auth", "is_active_issuer"), [I4.address]))?.[0]}`);
  // 400: han o qua khu (kiem truoc khi xac minh giao dich)
  const past = Math.floor(Date.now() / 1000) - 3600;
  const r400 = await call("POST", `/admin/authority/issuers/${I4.address}/renew`, { expiresAt: past, txHash: bogusTx() }, A1.token);
  C("N2.1", "expiresAt qua khu -> 400 'tuong lai'", "HTTP 400 + tuong lai", `HTTP ${r400.status} ${L.errText(r400)}`, r400.status === 400 && /tương lai/.test(L.errText(r400)));
  const r400b = await call("POST", `/admin/authority/issuers/${I4.address}/renew`, { expiresAt: "abc", txHash: bogusTx() }, A1.token);
  C("N2.2", "expiresAt khong phai so -> 400", "HTTP 400", `HTTP ${r400b.status} ${L.errText(r400b)}`, r400b.status === 400);
  const r403 = await call("POST", `/admin/authority/issuers/${I4.address}/renew`, { expiresAt: Math.floor(Date.now() / 1000) + 7200, txHash: bogusTx() }, I1.token);
  C("N2.3", "issuer (khong phai admin) goi tuyen admin -> 403", "HTTP 403", `HTTP ${r403.status} ${L.errText(r403)}`, r403.status === 403);
  // giao dich that: admin A1 da cap I4 => A1 gia han (cung nguoi cap)
  const newExp = Math.floor(Date.now() / 1000) + 3600;
  const t = await tx("authority::renew_issuer I4 (admin A1)", A1, FN("auth", "renew_issuer"), [I4.address, String(newExp)]);
  C("N2.4", "A1 renew_issuer(I4, now+1h) thanh cong tren chuoi", "success", `tx=${t.ok} vm=${t.vm}`, t.ok);
  const after = await L.view(FN("auth", "get_info"), [I4.address]);
  C("N2.5", "view get_info: han doi sang newExp, status van active(1)", `expires_at=${newExp}`, `expires_at=${after?.[4]} status=${after?.[5]}`, Number(after?.[4]) === newExp && Number(after?.[5]) === 1 && Number(after?.[4]) !== oldExp);
  const act = (await L.view(FN("auth", "is_active_issuer"), [I4.address]))?.[0];
  C("N2.6", "is_active_issuer(I4) = true sau gia han", "true", String(act), act === true);
  // txHash sai ham -> 400 (dung giao dich anchor)
  const wrongFn = await call("POST", `/admin/authority/issuers/${I4.address}/renew`, { expiresAt: newExp, txHash: S.n1lot.txHash }, A1.token);
  C("N2.7", "txHash cua ham khac (anchor_batch) -> 400", "HTTP 400", `HTTP ${wrongFn.status} ${L.errText(wrongFn)}`, wrongFn.status === 400);
  // tham so lech: cung txHash nhung expiresAt khac -> 400
  const wrongArg = await call("POST", `/admin/authority/issuers/${I4.address}/renew`, { expiresAt: newExp + 60, txHash: t.hash }, A1.token);
  C("N2.8", "txHash dung nhung expiresAt khac tham so tren chuoi -> 400", "HTTP 400", `HTTP ${wrongArg.status} ${L.errText(wrongArg)}`, wrongArg.status === 400);
  const ok = await call("POST", `/admin/authority/issuers/${I4.address}/renew`, { expiresAt: newExp, txHash: t.hash }, A1.token);
  C("N2.9", "POST /renew dung -> 200", "HTTP 200", `HTTP ${ok.status} ${L.errText(ok)}`, ok.status === 200);
  const au = await call("GET", "/admin/audit?limit=20", null, A1.token);
  const txt = JSON.stringify(au.d ?? "");
  C("N2.10", "audit ghi issuer.renew cho I4", "co hang action=issuer.renew", `HTTP ${au.status} ${/issuer\.renew/.test(txt) ? "co" : "khong co"}`, au.status === 200 && /issuer\.renew/.test(txt));
  S.n2 = { newExp, txHash: t.hash };
});

// ---------------------------------------------------------------- N3 root thu hoi lo (R13): hieu ung o moi chi so
await section("N3 lo bi root thu hoi: view get_root + bit thu hoi moi chi so", async () => {
  const g = await L.view(FN("anchor", "get_root"), [S.lr.root]);
  C("N3.1", "get_root(LR).revoked = true", "exists, revoked", JSON.stringify(g), g?.[0] === true && g?.[5] === true);
  const bits = [];
  for (const ix of S.lr.indices) bits.push((await L.view(FN("sl", "get_status"), [I1.address, String(ix)]))?.slice(0, 3));
  C("N3.2", "moi chi so cua LR: (used, revoked, suspended) = (true, true, false)", "[[true,true,false],...]", JSON.stringify(bits), bits.every((b) => eq(b, [true, true, false])));
});

// ---------------------------------------------------------------- N4 admin tam ngung ca lo bang status_list::suspend
await section("N4 admin tam ngung ca lo (status_list::suspend, chi so lay tu get_root_indices)", async () => {
  const { root } = S.n1;
  const idx = num((await L.view(FN("anchor", "get_root_indices"), [root]))?.[0]);
  C("N4.0", "chi so lay tu chuoi khop lo", JSON.stringify(S.n1.indices), JSON.stringify(idx), eq(idx, S.n1.indices));
  const t = await tx("status_list::suspend ca lo N1 (admin A1)", A1, FN("sl", "suspend"), [I1.address, idx.map(String), reasonHex("do thu: tam ngung ca lo")]);
  C("N4.1", "admin A1 suspend moi chi so cua lo thanh cong", "success", `tx=${t.ok} vm=${t.vm}`, t.ok);
  const bits = [];
  for (const ix of idx) bits.push((await L.view(FN("sl", "get_status"), [I1.address, String(ix)]))?.slice(0, 3));
  C("N4.2", "moi chi so: (used, revoked, suspended) = (true, false, true)", "[[true,false,true],...]", JSON.stringify(bits), bits.every((b) => eq(b, [true, false, true])));
  const built = await L.makePayload(call, H1, [L.entryOfLot(S.n1lot, 0, I1)]);
  const cv = await L.clientVerify(built.payload);
  OBS("N4.3", "verify trinh duyet cua VC trong lo dang tam ngung", `groups=${JSON.stringify(L.groupStates(cv.report))} fails=${L.failedChecks(cv.report).join(" | ")}`);
  const g = await L.view(FN("anchor", "get_root"), [root]);
  C("N4.4", "tam ngung KHONG lam goc bi thu hoi (get_root.revoked=false)", "revoked=false", JSON.stringify(g), g?.[0] === true && g?.[5] === false);
  const t2 = await tx("status_list::reinstate ca lo N1 (admin A1)", A1, FN("sl", "reinstate"), [I1.address, idx.map(String), reasonHex("do thu: mo lai")]);
  const bits2 = [];
  for (const ix of idx) bits2.push((await L.view(FN("sl", "get_status"), [I1.address, String(ix)]))?.slice(0, 3));
  C("N4.5", "admin reinstate: (true,false,false) moi chi so", "[[true,false,false],...]", `tx=${t2.ok} ${JSON.stringify(bits2)}`, t2.ok && bits2.every((b) => eq(b, [true, false, false])));
});

// ---------------------------------------------------------------- N5 thu hoi DID: admin / root
await section("N5 thu hoi DID: admin bi tu choi, root da thu hoi (R12)", async () => {
  const { d4: D4 } = W;
  const r = await call("POST", `/admin/dids/${D4.address}/status`, { status: "revoked", reason: "do thu", txHash: bogusTx() }, A1.token);
  C("N5.1", "backend: admin thu hoi DID -> 403 root_admin", "HTTP 403", `HTTP ${r.status} ${L.errText(r)}`, r.status === 403 && /root_admin/.test(L.errText(r)));
  const sim = await L.expectAbort(A1, FN("auth", "admin_revoke_did"), [W.d5.address, reasonHex("do thu")], "0x3e9");
  C("N5.2", "chuoi: admin gui thang admin_revoke_did -> abort 0x3e9 NOT_ROOT_ADMIN", "abort 0x3e9", `${sim.got} ${sim.name}`, sim.ok);
  const act = (await L.view(FN("did", "has_active_did"), [D4.address]))?.[0];
  C("N5.3", "root da thu hoi DID d4 (has_active_did=false)", "false", String(act), act === false);
});

console.log(JSON.stringify(S.n1 ? { n1root: S.n1.root } : {}));
rec.data.refs = { n1: S.n1, n2: S.n2 };
rec.save();
{
  const cs = rec.data.cases, chk = cs.filter((c) => c.kind === "check"), bad = chk.filter((c) => !c.ok);
  console.log(`\nCa moi: ${chk.length - bad.length}/${chk.length} dat; ${rec.data.tx.length} giao dich; 429: ${rec.n429}`);
  for (const c of bad) console.log(`  KHONG DAT [${c.id}] ${c.desc} -> can: ${c.expect}; duoc: ${c.actual}`.slice(0, 400));
  process.exit(bad.length || rec.data.errors.length ? 1 : 0);
}
