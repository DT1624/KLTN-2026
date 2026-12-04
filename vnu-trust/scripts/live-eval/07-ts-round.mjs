// MOT VONG toi thieu qua backend TypeScript (:4030) tren cung CSDL + goi hop dong moi (vong 96, muc 5):
// dang nhap, vai tro, cap lo, POST /issuer/credentials, tuyen /renew (loi 400/403), tao ban trinh bay, xac minh trong trinh duyet.
// Dung CAP VI RIENG (khong dung vi cua phan Go: bai hoc #7): issuer i2, holder h2 cua flows-state.json.
//   cd frontend && API_BASE=http://localhost:4030/api ../backend/node_modules/.bin/tsx ../scripts/live-eval/07-ts-round.mjs
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as L from "./lib.mjs";
import { MOD, CFG, RAW } from "./config.mjs";

if (!/:4030\b/.test(CFG.API)) throw new Error("API_BASE phai tro vao backend TS :4030 (dang: " + CFG.API + ")");
const S = JSON.parse(readFileSync(`${RAW}/flows-state.json`, "utf8"));
const rec = new L.Rec(`${RAW}/ts-round.json`, { script: "07-ts-round", backend: "ts" });
const call = L.mkApi(rec);
const FN = (m, f) => `${MOD[m]}::${f}`;
const W = {};
for (const role of ["i2", "h2", "admin", "i1"]) {
  const v = role === "admin" ? { name: "admin", address: null } : S.wallets[role];
  const w = L.walletNamed(v.name, { create: false });
  if (!w || (v.address && w.address !== v.address)) throw new Error("vi " + role + " khong khop");
  W[role] = w;
}
const { i2: I, h2: H, admin: A, i1: I1 } = W;
const C = (id, desc, expect, actual, ok) => rec.case({ id, group: "TS", desc, expect, actual, ok });
const run = async (name, fn) => { console.log(`\n===== ${name}`); try { await fn(); } catch (e) { rec.error(name, e); } };

await run("T0 preflight (TS) + dang nhap", async () => {
  const h = await call("GET", "/health");
  C("T0.1", "health TS: backend=typescript, verifyOnChain=true", "typescript, true", JSON.stringify(h.d), h.d?.backend === "typescript" && h.d?.verifyOnChain === true);
  for (const w of [I, H, A, I1]) await L.login(call, w);
  const me = await call("GET", "/auth/me", null, I.token);
  const act = (await L.view(FN("auth", "is_active_issuer"), [I.address]))?.[0];
  C("T0.2", "TS /auth/me: vai tro khop chuoi (is_active_issuer)", `role=${act ? "issuer" : "khac"}`, `role=${me.d?.entity?.role} active=${act}`, me.status === 200 && (act ? me.d?.entity?.role === "issuer" : true));
  if (!act) throw new Error("i2 khong con la issuer active tren chuoi; doi vi");
});
await run("T1 cap lo qua TS", async () => {
  const fr = await call("GET", `/issuer/status-list/free?count=2`, null, I.token);
  C("T1.1", "TS GET /issuer/status-list/free", "200 + 2 chi so", `HTTP ${fr.status}`, fr.status === 200 && fr.d?.indices?.length === 2);
  const lot = await L.buildLot({ issuer: I, holderOf: () => H, indices: fr.d.indices, vcType: 1 });
  const t = await L.submit(I, FN("anchor", "anchor_batch"), [lot.root, "1", fr.d.indices.map(String)], { maxGas: 300_000 });
  rec.tx("anchor_batch(2) TS-round", t, { who: "i2" });
  const post = await call("POST", "/issuer/credentials", { txHash: t.hash, root: lot.root, vcType: 1, items: lot.items }, I.token);
  C("T1.2", "TS POST /issuer/credentials", "201", `HTTP ${post.status} ${L.errText(post)}`, t.ok && post.status === 201);
  const dup = await call("POST", "/issuer/credentials", { txHash: t.hash, root: lot.root, vcType: 1, items: lot.items }, I.token);
  C("T1.3", "TS: phat lai cung txHash -> 409", "409", `HTTP ${dup.status} ${L.errText(dup)}`, dup.status === 409);
  S.ts = lot;
});
await run("T2 /renew qua TS (loi 400/403, cung thong diep voi Go)", async () => {
  const past = Math.floor(Date.now() / 1000) - 3600;
  const r400 = await call("POST", `/admin/authority/issuers/${W.i1.address}/renew`, { expiresAt: past, txHash: L.hex(randomBytes(32)) }, A.token);
  C("T2.1", "TS: expiresAt qua khu -> 400 'tuong lai'", "400", `HTTP ${r400.status} ${L.errText(r400)}`, r400.status === 400 && /tương lai/.test(L.errText(r400)));
  const r403 = await call("POST", `/admin/authority/issuers/${W.i1.address}/renew`, { expiresAt: Math.floor(Date.now() / 1000) + 7200, txHash: L.hex(randomBytes(32)) }, I.token);
  C("T2.2", "TS: issuer goi tuyen admin -> 403", "403", `HTTP ${r403.status}`, r403.status === 403);
  const rv = await call("POST", `/admin/batches/${S.ts.root}/revoke`, { reason: "do thu", txHash: L.hex(randomBytes(32)) }, A.token);
  C("T2.3", "TS: admin thu hoi lo -> 403 root_admin (D1)", "403 root_admin", `HTTP ${rv.status} ${L.errText(rv)}`, rv.status === 403 && /root_admin/.test(L.errText(rv)));
});
await run("T3 ban trinh bay + xac minh", async () => {
  const built = await L.makePayload(call, H, [L.entryOfLot(S.ts, 0, I)]);
  const sh = await L.createShare(call, H, built, 600, "TS POST /holder/presentations");
  C("T3.1", "TS POST /holder/presentations", "201", `HTTP ${sh.res.status} ${L.errText(sh.res)}`, sh.res.status === 201);
  // Nut cong khai gioi han tan suat (bai hoc #23): 'unknown' = chuoi chua tra loi (429), KHONG tinh la dat; doi roi hoi lai toi 3 lan.
  let cv, g;
  for (let k = 1; k <= 3; k++) {
    await L.sleep(k === 1 ? 15_000 : 30_000);
    cv = await L.clientVerify(built.payload); g = L.groupStates(cv.report);
    console.log("  lan", k, JSON.stringify(g), "");
    if (g.validity !== "unknown") break;
  }
  const idxChk = (cv.report?.checks ?? []).find((c) => /Chỉ số thuộc đúng lô đã neo/.test(c.name));
  C("T3.3", "co phep 'Chi so thuoc dung lo da neo' (nhom hieu luc) va dat", "passed=true, group=validity", JSON.stringify(idxChk ? { group: idxChk.group, passed: idxChk.passed, advisory: idxChk.advisory } : null), idxChk?.passed === true && idxChk?.group === "validity" && !idxChk?.advisory);
  C("T3.2", "xac minh trinh duyet (ma giao dien) tren chuoi that: ba nhom xanh", "integrity,issuer,validity = green", JSON.stringify(g), g.integrity === "green" && g.issuer === "green" && g.validity === "green");
});
rec.save();
{
  const chk = rec.data.cases.filter((c) => c.kind === "check"), bad = chk.filter((c) => !c.ok);
  console.log(`\nVong TS: ${chk.length - bad.length}/${chk.length} dat; ${rec.data.tx.length} giao dich; 429: ${rec.n429}`);
  for (const c of bad) console.log(`  KHONG DAT [${c.id}] ${c.desc} -> can: ${c.expect}; duoc: ${c.actual}`.slice(0, 400));
  process.exit(bad.length || rec.data.errors.length ? 1 : 0);
}
