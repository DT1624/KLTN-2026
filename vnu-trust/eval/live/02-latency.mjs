// T12: do tre cac tuyen doc CONG KHAI cua dich vu that (khong dang nhap), tuan tu, <= 3 yeu cau/giay.
//
//   cd frontend && ROUND=1 ../tests/node_modules/.bin/tsx ../eval/live/02-latency.mjs
//
// Doc DID/dia chi don vi cap/CID/ma chia se tu raw/round-<ROUND>.json (do 01-round ghi) hoac tu bien moi truong
// DID, ISSUER, CID, TOKEN. Moi tuyen N mau (mac dinh 30). Yeu cau DAU TIEN cua tien trinh duoc gan nhan "lanh"
// neu >= 15 phut khong ai goi (moc luu o $LIVE_HOME/ (mac dinh ~/.vnu-trust-prod-9ef9)/last-call). Ket qua: raw/api-<ROUND>.json.
import { existsSync, readFileSync } from "node:fs";
import * as L from "./lib.mjs";
import { CFG, MOD, RAW, guardApiBase } from "./config.mjs";

const ROUND = Number(process.env.ROUND ?? process.argv.find((a) => /^\d+$/.test(a)) ?? 1);
const N = Number(process.env.N ?? 30);
const GAP_MS = 350; // < 3 yeu cau/giay, do tu luc BAT DAU yeu cau nay toi luc bat dau yeu cau sau

const rec = new L.Rec(`${RAW}/api-${ROUND}.json`, { script: "02-latency", round: ROUND, n: N, gapMs: GAP_MS, coldAtStart: L.COLD_AT_START });
rec.data.routes = {};
const call = L.mkApi(rec);

function refsOf() {
  const f = `${RAW}/round-${ROUND}.json`;
  let r = {};
  if (existsSync(f)) { try { r = JSON.parse(readFileSync(f, "utf8")).refs ?? {}; } catch { /* de trong */ } }
  return {
    did: process.env.DID ?? r.issuerDid, issuer: process.env.ISSUER ?? r.issuer, cid: process.env.CID ?? r.issuerCid, token: process.env.TOKEN ?? r.shareToken,
  };
}

let first = true;
let lastStart = -Infinity;
/** Mot mau do: giu nhip, goi, ghi {ms, status, bytes, cold, n429}. */
async function sample(route, path) {
  const wait = lastStart + GAP_MS - L.now();
  if (wait > 0) await L.sleep(wait);
  lastStart = L.now();
  const r = await call("GET", path, null, null, { name: route });
  const row = { ms: Math.round(r.ms * 10) / 10, status: r.status, bytes: r.bytes, n429: r.n429, cold: first && L.COLD_AT_START };
  first = false;
  (rec.data.routes[route] ??= { path: path.split("?")[0].replace(/0x[0-9a-f]{16,}/gi, ":hex"), samples: [] }).samples.push(row);
  return r;
}

async function route(name, path, { n = N, stopIf } = {}) {
  console.log(`\n== ${name}`);
  for (let i = 0; i < n; i++) {
    const r = await sample(name, path);
    if (i === 0 && stopIf && stopIf(r)) { rec.step(`${name}: bo qua (${r.status})`, false, r.ms, r.status, L.errText(r)); return; }
  }
  const xs = rec.data.routes[name].samples.map((s) => s.ms).sort((a, b) => a - b);
  const bad = rec.data.routes[name].samples.filter((s) => s.status >= 400).length;
  rec.step(`T12 ${name}: ${n} mau tuan tu`, bad === 0, xs[Math.floor(xs.length / 2)], null, `p50 ${xs[Math.floor(xs.length / 2)]} ms, max ${xs.at(-1)} ms, loi HTTP ${bad}`);
}

async function main() {
  guardApiBase();
  // /health chinh la mau dau tien (de gan nhan lanh dung), dong thoi la rao an toan
  const h = await sample("GET /health", "/health");
  if (h.status !== 200 || h.d?.backend !== "go" || h.d?.verifyOnChain !== true) throw new Error(`/health khong dat: ${h.status} ${L.errText(h)}`);
  const ra = await L.view(`${MOD.auth}::get_root_admin`, []);
  if (L.normAddr(ra?.[0]) !== L.normAddr(CFG.ROOT)) throw new Error(`get_root_admin=${ra?.[0]} khac ROOT_ADDRESS`);
  rec.step("T12 rao an toan (backend=go, verifyOnChain=true, root dung)", true, h.ms, 200, h.ms > 3000 ? "yeu cau dau cham (lanh?)" : "");
  await route("GET /health", "/health", { n: N - 1 });

  const r = refsOf();
  if (r.did) await route("GET /did/resolve", `/did/resolve?did=${encodeURIComponent(r.did)}`);
  else rec.step("T12 GET /did/resolve: thieu DID (chay 01-round truoc hoac dat DID=)", false, null, null, "bo qua");
  if (r.issuer) await route("GET /status/:issuer/revocation", `/status/${r.issuer}/revocation`);
  else rec.step("T12 GET /status: thieu dia chi don vi cap (ISSUER=)", false, null, null, "bo qua");
  if (r.cid) await route("GET /ipfs/:cid", `/ipfs/${r.cid}`);
  else rec.step("T12 GET /ipfs/:cid: thieu CID (CID=)", false, null, null, "bo qua");
  if (r.token) await route("GET /verify/share/:token", `/verify/share/${r.token}`, { stopIf: (x) => x.status >= 400 });
  else rec.step("T12 GET /verify/share/:token: khong co ma chia se (TOKEN=)", false, null, null, "bo qua");
}

try { await main(); } catch (e) { rec.error("main", e); }
rec.save();
process.exit(rec.failed ? 1 : 0);
