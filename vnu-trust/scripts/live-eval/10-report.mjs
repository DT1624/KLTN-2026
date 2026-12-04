// BUOC 10 (vong 98): bang so lieu chinh cua dot do (n, trung vi, IQR, CV), so voi 2026-12-01 khi so duoc.
//
//   EVAL_DATE=2026-12-04 node scripts/live-eval/10-report.mjs     (khong goi mang)
//
// Doc: summary.json, fee-breakdown.json, raw/round-*.json, extra/extra-tx-*.json, extra/anchor-small.json, ui/runs/run-*.json,
// va (so sanh) ../2026-12-01/summary.json, extra/ui-verify-summary.json. Ghi: SO-LIEU.md, so-lieu.json.
import { readFileSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { OUT, RAW, REPO } from "./config.mjs";
import { quantile, cv } from "./stats.mjs";

const J = (f) => JSON.parse(readFileSync(f, "utf8"));
const OLD = `${REPO}eval-live/2026-12-01`;
const S = J(`${OUT}/summary.json`), SO = existsSync(`${OLD}/summary.json`) ? J(`${OLD}/summary.json`) : null;
const st = (xs) => {
  const s = xs.filter(Number.isFinite);
  if (!s.length) return { n: 0 };
  const q1 = quantile(s, 0.25), q3 = quantile(s, 0.75), c = cv(s);
  return { n: s.length, p50: quantile(s, 0.5), q1, q3, iqr: q3 - q1, p95: quantile(s, 0.95), cv: c, min: Math.min(...s), max: Math.max(...s) };
};
const f = (x, d = 0) => (x == null || !Number.isFinite(x) ? "-" : Number(x).toFixed(d));
const row = (name, s, d = 0, cmp = "") => `| ${name} | ${s.n} | ${f(s.p50, d)} | ${f(s.iqr, d)} | ${f(s.cv, 2)}${s.cv > 0.3 ? " *" : ""} | ${cmp} |`;
const HEAD = "| phep | n | trung vi | IQR | CV | 2026-12-01 (trung vi, n) |\n|---|---|---|---|---|---|\n";
const old = (grp, key, fld = "p50") => (SO?.[grp]?.[key] ? `${f(SO[grp][key][fld] ?? SO[grp][key].gas?.p50)} (n=${SO[grp][key].n ?? SO[grp][key].gas?.n})` : "khong so duoc");
const out = { generatedAt: new Date().toISOString(), note: "* = CV > 0,3" };
let md = `# So lieu do tren he thong that, goi 0x9ef94ab3 (EVAL_DATE=2026-12-04)\n\nCV > 0,3 danh dau *. Don vi: gas = gas unit; ms = mili giay. So sanh 2026-12-01 chi khi cung ten phep do (goi cu 0x162ce175: hop dong khac).\n\n`;

// ---- A. Gas va do tre theo loai giao dich (01-round)
md += "## A. Giao dich cua 01-round (10 luot): gas\n\n" + HEAD;
out.txGas = {};
for (const [name, v] of Object.entries(S.tx).sort()) {
  if (/^bank_transfer/.test(name)) continue;
  const g = v.gas; out.txGas[name] = g;
  md += `| ${name} | ${g.n} | ${f(g.p50)} | ${f(g.iqr)} | ${f(g.cv, 2)}${g.cv > 0.3 ? " *" : ""} | ${old("tx", name)} |\n`;
}
md += "\n## A2. Do tre xac nhan giao dich (ky -> xac nhan, ms)\n\n" + HEAD;
out.txMs = {};
for (const [name, v] of Object.entries(S.tx).sort()) {
  if (/^bank_transfer/.test(name) || name === "admin_revoke_root") continue; // admin_revoke_root: ky bang CLI cua root, ms khong so duoc
  const m = v.ms; out.txMs[name] = m;
  const o = SO?.tx?.[name]?.ms; md += `| ${name} | ${m.n} | ${f(m.p50)} | ${f(m.iqr)} | ${f(m.cv, 2)}${m.cv > 0.3 ? " *" : ""} | ${o ? `${f(o.p50)} (n=${o.n})` : "khong so duoc"} |\n`;
}
md += "\n(admin_revoke_root: do ROOT ky qua movement CLI trong root-ops.sh nen ms khong so duoc voi cac giao dich ky bang ma noi bo; gas thi so duoc.)\n";

// ---- B. Gas theo k anchor_batch, tach (lo dau cua don vi f, chunk moi c)
const FB = J(`${OUT}/fee-breakdown.json`);
md += "\n## B. anchor_batch: gas theo k, tach lo dau cua don vi (f) va so chunk moi (chunksNew) (tu fee-breakdown.json)\n\n| k | f (lo dau don vi) | chunksNew | n | gas trung vi | IQR | CV |\n|---|---|---|---|---|---|---|\n";
const grp = {};
for (const r of FB.rows.filter((r) => /anchor_batch$/.test(r.fn) && r.success)) (grp[`${r.k}|${r.firstForIssuer ? 1 : 0}|${r.chunksNew ?? 0}`] ||= []).push(r.gas_used);
out.anchorByKFC = {};
for (const key of Object.keys(grp).sort((a, b) => a.split("|")[0] - b.split("|")[0] || a.localeCompare(b))) {
  const [k, ff, c] = key.split("|"); const s = st(grp[key]); out.anchorByKFC[key] = s;
  md += `| ${k} | ${ff} | ${c} | ${s.n} | ${f(s.p50)} | ${f(s.iqr)} | ${f(s.cv, 2)}${s.cv > 0.3 ? " *" : ""} |\n`;
}
md += "\nHoi quy (fee-breakdown.json):\n\n";
for (const r of FB.regressions) md += `- ${r.name}: n=${r.n}, he so=${JSON.stringify((r.coef ?? []).map((x) => Math.round(x * 10) / 10))}, R2=${r.r2 == null ? "-" : r.r2.toFixed(3)}\n`;


// ---- B3. register_did: phan tang theo so ghi bang (SmartTable them bucket/tach => phi luu tru tang)
{
  const gt = {};
  for (const r of FB.rows.filter((r) => /register_did$/.test(r.fn) && r.success)) (gt[r.writes?.table ?? "?"] ||= []).push(r.gas_used);
  md += "\n## B3. register_did (40 giao dich cua 01-round): gas theo so ghi bang (writes.table)\n\n| writes.table | n | gas trung vi | IQR | CV |\n|---|---|---|---|---|\n";
  out.registerDidByTableWrites = {};
  for (const [k, xs] of Object.entries(gt).sort()) { const t = st(xs); out.registerDidByTableWrites[k] = t; md += `| ${k} | ${t.n} | ${f(t.p50)} | ${f(t.iqr)} | ${f(t.cv, 2)}${t.cv > 0.3 ? " *" : ""} |\n`; }
}

// ---- B2. 05-anchor-small (k nho, f=0) va 08-extra-tx
const rowsX = [];
for (const fl of readdirSync(`${OUT}/extra`).filter((x) => /^extra-tx-.*\.json$/.test(x))) rowsX.push(...J(`${OUT}/extra/${fl}`).rows.filter((r) => r.ok));
const gx = {}, mx = {};
for (const r of rowsX) { (gx[r.name] ||= []).push(r.gas); (mx[r.name] ||= []).push(r.ms); }
md += "\n## C. 08-extra-tx (2 lan x N=12; don vi moi; admin ky, rieng reissue do issuer ky): gas va do tre\n\n| giao dich | n | gas trung vi | gas IQR | gas CV | ms trung vi | ms IQR | ms CV |\n|---|---|---|---|---|---|---|---|\n";
out.extra = {};
for (const name of Object.keys(gx).sort()) {
  if (/^(bank_transfer|register_did|approve_issuer)/.test(name)) continue;
  const g = st(gx[name]), m = st(mx[name]); out.extra[name] = { gas: g, ms: m };
  md += `| ${name} | ${g.n} | ${f(g.p50)} | ${f(g.iqr)} | ${f(g.cv, 2)}${g.cv > 0.3 ? " *" : ""} | ${f(m.p50)} | ${f(m.iqr)} | ${f(m.cv, 2)}${m.cv > 0.3 ? " *" : ""} |\n`;
}
if (existsSync(`${OUT}/extra/anchor-small.json`)) {
  const A = J(`${OUT}/extra/anchor-small.json`);
  md += "\n## C2. 05-anchor-small: anchor_batch k nho tren don vi da co dai bit (f=0), moi chunk c\n\n| k,c,f | n | gas trung vi | IQR | CV |\n|---|---|---|---|---|\n";
  out.anchorSmall = {};
  const g2 = {};
  for (const r of A.rows ?? []) if (r.success) (g2[`k=${r.k},c=${r.c},f=${r.f}`] ||= []).push(r.gas_used);
  for (const [key, xs] of Object.entries(g2).sort()) { const s = st(xs); out.anchorSmall[key] = s; md += `| ${key} | ${s.n} | ${f(s.p50)} | ${f(s.iqr)} | ${f(s.cv, 2)}${s.cv > 0.3 ? " *" : ""} |\n`; }
}

// ---- D. Phat hanh dau-cuoi + hop thu
const rounds = readdirSync(RAW).filter((x) => /^round-\d+\.json$/.test(x)).map((x) => J(`${RAW}/${x}`));
const e2e = {};
for (const R of rounds) {
  if (R.meta.failed > 5) continue;
  for (const k of [1, 4, 16, 64, 256]) {
    const build = R.steps.find((s) => s.name.startsWith(`T5 dung lo k=${k} `))?.ms;
    const tx = R.tx.find((t) => t.name === `anchor_batch(${k})`)?.ms;
    const post = R.steps.find((s) => s.name === `T5 POST /issuer/credentials k=${k}`)?.ms;
    if ([build, tx, post].every(Number.isFinite)) (e2e[k] ||= { build: [], tx: [], post: [], total: [] }, e2e[k].build.push(build), e2e[k].tx.push(tx), e2e[k].post.push(post), e2e[k].total.push(build + tx + post));
  }
}
md += "\n## D. Phat hanh dau-cuoi theo k (ms): dung lo (ky tung VC, cay Merkle, niem phong) + anchor_batch (ky -> xac nhan) + POST /issuer/credentials (chi muc xong)\n\n| k | n | dung lo p50 | anchor tx p50 | POST p50 | TONG p50 | TONG IQR | TONG CV |\n|---|---|---|---|---|---|---|---|\n";
out.e2e = {};
for (const k of Object.keys(e2e).map(Number).sort((a, b) => a - b)) {
  const e = e2e[k], t = st(e.total); out.e2e[k] = { build: st(e.build), tx: st(e.tx), post: st(e.post), total: t };
  md += `| ${k} | ${t.n} | ${f(st(e.build).p50)} | ${f(st(e.tx).p50)} | ${f(st(e.post).p50)} | ${f(t.p50)} | ${f(t.iqr)} | ${f(t.cv, 2)}${t.cv > 0.3 ? " *" : ""} |\n`;
}
md += "\n## D2. Nhan qua hop thu mu: thay muc DAU / thay du (ms tu luc cap)\n\n| k | n | muc dau p50 | IQR | CV | thay du p50 | IQR | CV | 2026-12-01 muc dau p50 (n) |\n|---|---|---|---|---|---|---|---|---|\n";
out.inbox = {};
for (const key of Object.keys(S.inbox).sort()) {
  const v = S.inbox[key]; out.inbox[key] = v;
  const o = SO?.inbox?.[key];
  md += `| ${v.k} | ${v.firstSeenMs.n} | ${f(v.firstSeenMs.p50)} | ${f(v.firstSeenMs.iqr)} | ${f(v.firstSeenMs.cv, 2)}${v.firstSeenMs.cv > 0.3 ? " *" : ""} | ${f(v.allSeenMs.p50)} | ${f(v.allSeenMs.iqr)} | ${f(v.allSeenMs.cv, 2)}${v.allSeenMs.cv > 0.3 ? " *" : ""} | ${o ? `${f(o.firstSeenMs.p50)} (${o.firstSeenMs.n})` : "khong so duoc"} |\n`;
}

// ---- E. Xac minh trong trinh duyet (node + verifyPayload cua giao dien) theo k
md += "\n## E. Xac minh ba nhom theo k (verifyPayload cua giao dien, qua fullnode that): tong (ms), mang (tru khoang nghi giua view), so view\n\n| k | n | tong p50 | IQR | CV | mang p50 | IQR | CV | so view | view p50 RTT | 2026-12-01 tong p50 (n), so view |\n|---|---|---|---|---|---|---|---|---|---|---|\n";
out.verify = {};
for (const key of Object.keys(S.verify).sort()) {
  const v = S.verify[key]; out.verify[key] = v; const o = SO?.verify?.[key];
  md += `| ${v.k} | ${v.n} | ${f(v.ms.p50)} | ${f(v.ms.iqr)} | ${f(v.ms.cv, 2)}${v.ms.cv > 0.3 ? " *" : ""} | ${f(v.netMs.p50)} | ${f(v.netMs.iqr)} | ${f(v.netMs.cv, 2)}${v.netMs.cv > 0.3 ? " *" : ""} | ${v.views} (${JSON.stringify(v.viewsByName)}) | ${f(v.viewRttP50)} | ${o ? `${f(o.ms.p50)} (${o.ms.n}), ${o.views}` : "khong so duoc"} |\n`;
}

// ---- F. live-check (trinh duyet that tren Vercel)
const runs = readdirSync(`${OUT}/ui/runs`).filter((x) => /^run-\d+\.json$/.test(x)).sort((a, b) => parseInt(a.slice(4)) - parseInt(b.slice(4))).map((x) => J(`${OUT}/ui/runs/${x}`));
const pick = (id) => runs.map((r) => r.rows.find((x) => x.id === id)).filter(Boolean);
const lc = (id) => { const rs = pick(id); return { ok: rs.filter((r) => r.ok), all: rs.length }; };
md += `\n## F. live-check (Playwright, ${runs.length} luot, giao dien Vercel + Go Render + fullnode that)\n\n| phep | n dat/n | trung vi (ms) | IQR | CV | ghi chu |\n|---|---|---|---|---|---|\n`;
out.liveCheck = {};
for (const [id, label] of [["2.verify", "xac minh VC hop le (ngu canh MOI = lanh: tai bundle + 8 view)"], ["2.verify-warm", "xac minh lai sau reload (NONG: cache trinh duyet)"], ["4.chain-down", "chuoi khong tra loi => 'khong dat'"], ["2.login", "nhap vi + dang nhap ky nonce"], ["2.vault", "mo ket (doc + giai ma + tinh trang chuoi)"], ["2.present", "tao ban trinh bay"]]) {
  const { ok, all } = lc(id); const s = st(ok.map((r) => r.ms)); out.liveCheck[id] = { nOk: ok.length, nAll: all, ...s };
  md += `| ${id} | ${ok.length}/${all} | ${f(s.p50)} | ${f(s.iqr)} | ${f(s.cv, 2)}${s.cv > 0.3 ? " *" : ""} | ${label} |\n`;
}
const OU = existsSync(`${OLD}/extra/ui-verify-summary.json`) ? J(`${OLD}/extra/ui-verify-summary.json`) : null;
if (OU) md += `\n2026-12-01 (goi cu, cung cach do): xac minh n=${OU.verify_ms.n} trung vi ${f(OU.verify_ms.median)} ms (IQR ${f(OU.verify_ms.iqr)}); chain-down n=${OU.chainDown_ms.n} trung vi ${f(OU.chainDown_ms.median)} ms (IQR ${f(OU.chainDown_ms.iqr)}); so view trung vi ${OU.views.median}.\n`;
const issuesAll = runs.reduce((a, r) => a + (r.issues?.length ?? 0), 0), failedRows = runs.reduce((a, r) => a + r.rows.filter((x) => !x.ok).length, 0);
md += `\nTong: ${runs.length} luot, ${failedRows} dong HONG, ${issuesAll} loi/nhieu trong console/HTTP.\n`;
out.liveCheckTotals = { runs: runs.length, failedRows, issues: issuesAll };

// ---- G. Tuyen doc cong khai
md += "\n## G. Tuyen doc cong khai cua dich vu that (02-latency, N=30 x 10 luot): ms\n\n| tuyen | n | nLanh | p50 | p95 | IQR | CV | loi | 429 |\n|---|---|---|---|---|---|---|---|---|\n";
out.publicRoutes = S.publicRoutes;
for (const [name, v] of Object.entries(S.publicRoutes)) md += `| ${name} | ${v.n} | ${v.nCold} | ${f(v.ms.p50, 1)} | ${f(v.ms.p95, 1)} | ${f(v.ms.iqr, 1)} | ${f(v.ms.cv, 2)}${v.ms.cv > 0.3 ? " *" : ""} | ${v.nErr} | ${v.n429} |\n`;
if (SO && Object.keys(SO.publicRoutes ?? {}).length === 0) md += "\n(2026-12-01 khong co phan tuyen doc cong khai trong summary.json: khong so duoc.)\n";

// ---- H. Gateway
md += `\n## H. Gateway Pinata cong khai thay CID (tu luc ghim xong): n=${S.gateway.n}, thay=${S.gateway.seen}, p50=${f(S.gateway.ms.p50)} ms, IQR=${f(S.gateway.ms.iqr)}, CV=${f(S.gateway.ms.cv, 2)}; 2026-12-01: ${SO?.gateway ? `p50=${f(SO.gateway.ms.p50)} (n=${SO.gateway.n})` : "khong so duoc"}\n`;
out.gateway = S.gateway;
writeFileSync(`${OUT}/SO-LIEU.md`, md);
writeFileSync(`${OUT}/so-lieu.json`, JSON.stringify(out, null, 1));
console.log(md.length, "bytes ->", `${OUT}/SO-LIEU.md`);
