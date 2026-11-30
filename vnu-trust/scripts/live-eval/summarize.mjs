// Gop eval-live/<ngay>/raw/*.json thanh summary.json va live-v2-compatible.json (dung khoa cua plot_v3.py).
//
//   node scripts/live-eval/summarize.mjs          (khong can tsx, khong goi mang)
//
// summary.json: meta (commit, URL, goi, root, thoi diem, node), moi giao dich {n, gas, ms, msPost: p25/p50/p75/IQR/CV},
//   moi buoc/tuyen API {p50, p95, so 429}, xac minh theo k, hop thu theo k, gateway, tuyen doc cong khai (lanh tach rieng).
// live-v2-compatible.json: {runs[], tx{<ten>:[{gas,ms,hash}]}, verify[{k,ms,file}]} -- ms cua verify la netMs
//   (da tru khoang nghi giua cac view), msWall giu thoi gian thuc.
import { readdirSync, readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { OUT, RAW, CFG, REPO, DATE } from "./config.mjs";
import { summarize, quantile } from "./stats.mjs";

const git = (...a) => { try { return execFileSync("git", a, { cwd: REPO, stdio: ["ignore", "pipe", "ignore"] }).toString().trim(); } catch { return null; } };
const load = (f) => JSON.parse(readFileSync(`${RAW}/${f}`, "utf8"));
const files = existsSync(RAW) ? readdirSync(RAW) : [];
const idOf = (f, re) => Number(f.match(re)?.[1]);
const roundFiles = files.filter((f) => /^round-\d+\.json$/.test(f)).sort((a, b) => idOf(a, /(\d+)/) - idOf(b, /(\d+)/));
const apiFiles = files.filter((f) => /^api-\d+\.json$/.test(f)).sort((a, b) => idOf(a, /(\d+)/) - idOf(b, /(\d+)/));
const rounds = roundFiles.map((f) => ({ file: `raw/${f}`, ...load(f) }));
const apis = apiFiles.map((f) => ({ file: `raw/${f}`, ...load(f) }));

const group = (rows, key) => {
  const m = new Map();
  for (const r of rows) { const k = key(r); if (!m.has(k)) m.set(k, []); m.get(k).push(r); }
  return m;
};
const obj = (m, f) => Object.fromEntries([...m].map(([k, v]) => [k, f(v)]).sort((a, b) => (a[0] < b[0] ? -1 : 1)));

// ---- giao dich
const allTx = rounds.flatMap((r) => r.tx.map((t) => ({ ...t, round: r.meta.round })));
const tx = obj(group(allTx, (t) => t.name), (xs) => {
  const ok = xs.filter((t) => t.ok);
  return {
    n: ok.length, nFailed: xs.length - ok.length,
    gas: summarize(ok.map((t) => t.gas)), ms: summarize(ok.map((t) => t.ms)), msPost: summarize(ok.map((t) => t.msPost)),
    ...(ok.some((t) => t.overFrontendCap) ? { overFrontendCap: ok.filter((t) => t.overFrontendCap).length } : {}),
  };
});

// ---- buoc kiem (steps)
const allSteps = rounds.flatMap((r) => r.steps.map((s) => ({ ...s, round: r.meta.round })));
const steps = obj(group(allSteps, (s) => s.name), (xs) => ({
  n: xs.length, nOk: xs.filter((s) => s.ok).length, ms: summarize(xs.map((s) => s.ms).filter((m) => m != null)),
  status: Object.fromEntries([...group(xs, (s) => String(s.status))].map(([k, v]) => [k, v.length])),
}));

// ---- cuoc goi API (moi cuoc goi, tru 429 da tu thu lai)
const allCalls = [...rounds, ...apis].flatMap((r) => r.calls ?? []);
const calls = obj(group(allCalls, (c) => c.name), (xs) => {
  const okx = xs.filter((c) => c.status < 400);
  return {
    n: xs.length, nErr: xs.length - okx.length, n429: xs.reduce((a, c) => a + (c.n429 ?? 0), 0),
    ms: summarize(okx.map((c) => c.ms)),
    respBytesP50: quantile(okx.map((c) => c.bytes), 0.5), reqBytesP50: quantile(xs.map((c) => c.reqBytes ?? 0), 0.5),
  };
});

// ---- xac minh theo k
const allVerify = rounds.flatMap((r) => (r.verify ?? []).map((v) => ({ ...v, round: r.meta.round })));
const verify = obj(group(allVerify, (v) => String(v.k).padStart(3, "0")), (xs) => ({
  k: xs[0].k, n: xs.length, nVc: quantile(xs.map((v) => v.nVc ?? v.k), 0.5), ms: summarize(xs.map((v) => v.ms)), netMs: summarize(xs.map((v) => v.netMs)),
  // so view theo ten (trung vi); luot cu khong ghi viewsByName thi bo qua. verify.ts moi: get_status_list=3, get_status=0.
  viewsByName: Object.fromEntries([...new Set(xs.flatMap((v) => Object.keys(v.viewsByName ?? {})))].sort().map((nm) => [nm, quantile(xs.filter((v) => v.viewsByName).map((v) => v.viewsByName[nm] ?? 0), 0.5)])),
  views: quantile(xs.map((v) => v.views), 0.5), viewRttP50: quantile(xs.map((v) => v.viewP50).filter((x) => x != null), 0.5),
  serverMs: summarize(xs.map((v) => v.serverMs).filter((x) => x != null)), allGreen: xs.filter((v) => v.overallValid === true).length, agree: xs.filter((v) => v.agree === true).length, nCompared: xs.filter((v) => v.agree != null).length,
}));

// ---- hop thu mu theo k (T6): ms tu luc cap toi luc thay muc dau
const inbox = obj(group(allSteps.filter((s) => s.name.startsWith("T6 k=") && s.ms != null), (s) => String(s.k).padStart(3, "0")), (xs) => ({
  k: xs[0].k, n: xs.length, firstSeenMs: summarize(xs.map((s) => s.ms)), allSeenMs: summarize(xs.map((s) => s.allSeenMs).filter((x) => x != null)),
  msGetP50: summarize(xs.map((s) => s.msGetP50).filter((x) => x != null)).p50 ?? null,
  msDecryptP50: summarize(xs.map((s) => s.msDecryptP50).filter((x) => x != null)).p50 ?? null,
  msAckP50: summarize(xs.map((s) => s.msAckP50).filter((x) => x != null)).p50 ?? null,
}));

// ---- gateway Pinata cong khai
const gw = allSteps.filter((s) => s.name.startsWith("T3 gateway"));
const gateway = { n: gw.length, seen: gw.filter((s) => s.seen).length, ms: summarize(gw.filter((s) => s.seen).map((s) => s.ms)), gatewayN429: gw.reduce((a, s) => a + (s.gatewayN429 ?? 0), 0) };

// ---- tuyen doc cong khai (02-latency); lanh tach rieng
const routeRows = apis.flatMap((a) => Object.entries(a.routes ?? {}).map(([name, v]) => ({ name, round: a.meta.round, samples: v.samples })));
const publicRoutes = obj(group(routeRows, (r) => r.name), (xs) => {
  const all = xs.flatMap((x) => x.samples);
  const warm = all.filter((s) => !s.cold && s.status < 400);
  return {
    n: all.length, nWarm: warm.length, nCold: all.filter((s) => s.cold).length, nErr: all.filter((s) => s.status >= 400).length,
    n429: all.reduce((a, s) => a + (s.n429 ?? 0), 0), ms: summarize(warm.map((s) => s.ms)),
    cold: all.filter((s) => s.cold).map((s) => ({ ms: s.ms, status: s.status })), bytesP50: quantile(warm.map((s) => s.bytes), 0.5),
  };
});

// ---- chi phi (octa) moi luot
const cost = rounds.map((r) => {
  const a = r.refs?.bankBefore, b = r.refs?.bankAfter;
  return { round: r.meta.round, bankSpentOctas: a != null && b != null ? String(BigInt(a) - BigInt(b)) : null, n429: r.meta.n429 ?? null, failed: r.meta.failed ?? null };
});

const faucetFile = `${RAW}/faucet-test.json`;
const faucet = existsSync(faucetFile) ? JSON.parse(readFileSync(faucetFile, "utf8")) : null;

const summary = {
  meta: {
    generatedAt: new Date().toISOString(), date: DATE,
    commit: git("rev-parse", "HEAD"), dirty: (git("status", "--porcelain") ?? "").length > 0,
    api: CFG.API, frontend: CFG.FRONTEND, fullnode: CFG.NODE, chainId: CFG.CHAIN_ID, pkg: CFG.PKG, root: CFG.ROOT, node: process.version,
    rounds: rounds.map((r) => ({ round: r.meta.round, file: r.file, startedAt: r.meta.startedAt, finishedAt: r.meta.finishedAt, failed: r.meta.failed, n429: r.meta.n429, errors: r.errors?.length ?? 0 })),
    apiRuns: apis.map((a) => ({ round: a.meta.round, file: a.file, startedAt: a.meta.startedAt, coldAtStart: a.meta.coldAtStart })),
  },
  tx, verify, inbox, gateway, steps, calls, publicRoutes, cost,
  faucet: faucet ? { status: faucet.refs?.httpStatus, ms: faucet.steps?.[0]?.ms, msToBalance: faucet.refs?.msToBalance, body: faucet.refs?.body } : null,
};

// ---- tep tuong thich plot_v3.py (khoa runs, tx, verify)
const compat = {
  source: "eval-live", date: DATE, api: CFG.API, pkg: CFG.PKG,
  runs: rounds.map((r) => ({ round: r.meta.round, file: r.file, startedAt: r.meta.startedAt, finishedAt: r.meta.finishedAt })),
  tx: obj(group(allTx.filter((t) => t.ok), (t) => t.name), (xs) => xs.map((t) => ({ gas: t.gas, ms: t.ms, hash: t.hash }))),
  verify: allVerify.map((v) => ({ k: v.k, ms: v.netMs, msWall: v.ms, file: v.file })),
};

mkdirSync(OUT, { recursive: true });
writeFileSync(`${OUT}/summary.json`, JSON.stringify(summary, null, 1));
writeFileSync(`${OUT}/live-v2-compatible.json`, JSON.stringify(compat, null, 1));
console.log(`summary.json: ${rounds.length} luot, ${apis.length} phien doc cong khai, ${Object.keys(tx).length} loai giao dich, ${allCalls.length} cuoc goi API`);
console.log(`Da ghi ${OUT}/summary.json va ${OUT}/live-v2-compatible.json`);
