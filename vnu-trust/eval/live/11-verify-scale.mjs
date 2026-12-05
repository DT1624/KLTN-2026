// Do THOI GIAN xac minh phia trinh duyet theo (U don vi cap x B lo) tren he thong that. CHI DOC view (khong giao dich, khong ghi chuoi).
//
// Cach chay (tu thu muc vnu-trust/):
//   Ke hoach (khong goi mang, chay bang node thuong):
//     CONTRACT_ADDRESS=<0x + 64 hex trong chain.env> node eval/live/11-verify-scale.mjs
//   Do that (can tsx vi lib.mjs import ma TypeScript cua giao dien; cung cach voi cac tep eval/live khac):
//     cd frontend && CONTRACT_ADDRESS=<...> ../tests/node_modules/.bin/tsx ../eval/live/11-verify-scale.mjs --go [--runs 9] [--combos 1x1,1x4,2x4,4x4,2x8]
//
// Payload v2 TONG HOP: evidence tro goc Merkle / dia chi don vi cap THAT da neo tren production (lay tu eval/results/2026-12-04/raw/round-N.json,
// moi vong la mot don vi cap, refs.lots la cac goc k=1,4,16,64,256), chi so lay bang view get_root_indices luc chuan bi (khong tinh gio).
// VC va chu ky la GIA => cac phep toan ven se do; nhung tap loi goi chuoi y het van bang that: 1 (DID nguoi giu) + 2B (get_root, get_root_indices)
// + 6U (has_active_did, is_active_issuer, get_info, 3 dai bit moi don vi); getIssuerInfo chi chay khi goc do dung dia chi neo (issuerAddress = refs.issuer).
// Ngoai view con GET /approvals/{cid} (HTTP den may chu) moi don vi, nam trong ms. Ket qua "ms" la thoi gian cua verifyPayload that, khong phai ket luan hop le.
//
// Cac to hop xen ke trong moi vong (troi mang chia deu); moi luot dung makeViews moi (clientVerify) nen khong dem cheo luot.
// 429 duoc dem rieng (nodeStats.n429); luot co 429 danh dau had429, ms cua no gom thoi gian lui/thu lai nen nguoi doc loc ra khi tinh.
// Ket qua ghi eval/results/2026-12-05-a3/raw/verify-scale.json (khong ghi de neu da co).
import { readdirSync, readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { summarize } from "./stats.mjs";

const argv = process.argv.slice(2);
const flag = (n) => argv.includes(n);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] != null ? argv[i + 1] : d; };

const PKG = String(process.env.CONTRACT_ADDRESS ?? "").toLowerCase();
if (!/^0x[0-9a-f]{64}$/.test(PKG)) {
  console.error("Thieu/sai CONTRACT_ADDRESS (phai khop ^0x[0-9a-f]{64}$; lay gia tri trong chain.env). Thoat.");
  process.exit(2);
}
const RUNS = Number(opt("--runs", "9"));
if (!Number.isInteger(RUNS) || RUNS < 1) { console.error("--runs phai la so nguyen >= 1"); process.exit(2); }
const OUT_DIR = opt("--out-dir", "2026-12-05-a3");
if (!/^[0-9a-z-]+$/.test(OUT_DIR)) { console.error("--out-dir phai la TEN thu muc con (chi [0-9a-z-], vd 2026-12-05-a3). Thoat."); process.exit(2); }
const COMBOS = opt("--combos", "1x1,1x4,2x4,4x4,2x8").split(",").map((s) => {
  const m = /^(\d+)x(\d+)$/.exec(s.trim());
  if (!m) { console.error(`to hop sai: ${s} (dang UxB)`); process.exit(2); }
  const U = Number(m[1]), B = Number(m[2]);
  if (U < 1 || B < U || B % U !== 0 || B / U > 5) { console.error(`to hop ${s}: can B chia het cho U va B/U <= 5`); process.exit(2); }
  return { U, B };
});
const KS = ["1", "4", "16", "64", "256"]; // khoa refs.lots, lay lan luot cho moi don vi
const maxU = Math.max(...COMBOS.map((c) => c.U));
const maxPer = Math.max(...COMBOS.map((c) => c.B / c.U));

// ---- doc cac vong cu: moi vong co refs.issuer + refs.lots la mot don vi cap voi cac goc da neo
const rawDir = fileURLToPath(new URL("../results/2026-12-04/raw/", import.meta.url));
const units = [];
for (const f of readdirSync(rawDir).filter((x) => /^round-\d+\.json$/.test(x)).sort((a, b) => parseInt(a.slice(6)) - parseInt(b.slice(6)))) {
  let r; try { r = JSON.parse(readFileSync(rawDir + f, "utf8")); } catch { continue; }
  const refs = r?.refs;
  if (!refs?.issuer || !refs?.lots || !refs?.holders?.[0]) continue;
  const lots = KS.filter((k) => /^0x[0-9a-f]{64}$/.test(refs.lots[k]?.root ?? "")).map((k) => ({ k, root: refs.lots[k].root }));
  if (lots.length < maxPer) continue;
  units.push({ round: f, issuer: refs.issuer.toLowerCase(), holder: refs.holders[0], lots: lots.slice(0, maxPer) });
}
const predicted = (c) => 1 + 2 * c.B + 6 * c.U;
const total = COMBOS.reduce((s, c) => s + predicted(c) * RUNS, 0);
const prep = maxU * (1 + maxPer); // get_info moi don vi + get_root_indices moi lo
console.log(`goi ${PKG}; vong cu dung duoc: ${units.length} (can >= ${maxU}); to hop: ${COMBOS.map((c) => `${c.U}x${c.B}`).join(" ")}; ${RUNS} luot/to hop`);
console.log(`so loi goi view du kien: do ${total} (${COMBOS.map((c) => `${c.U}x${c.B}:${predicted(c)}/luot`).join(", ")}) + chuan bi ${prep} = ${total + prep}; HTTP approvals: ${COMBOS.reduce((s, c) => s + c.U * RUNS, 0)}`);
if (units.length < maxU) { console.error(`khong du ${maxU} don vi trong ${rawDir}`); process.exit(2); }
if (!flag("--go")) { console.log("Chi in ke hoach. Them --go (chay bang tsx) de do that."); process.exit(0); }

// ---- do that: dat khoang nghi view truoc khi nap lib (CFG doc env luc nap). Mac dinh 0; VIEW_GAP_MS ghi de.
process.env.VIEW_GAP_MS ??= "0";
const L = await import("./lib.mjs");
const { presentationPayload } = await import("../../frontend/src/lib/verify"); // lib.mjs khong re-export; chi nap sau --go (can tsx)
L.CFG.PKG === PKG || (() => { console.error(`CFG.PKG=${L.CFG.PKG} khac CONTRACT_ADDRESS`); process.exit(2); })();
const views = L.makeViews({ n: 0, waitMs: 0, rtt: [], by: {} });

// Chuan bi (khong tinh gio): get_info kiem don vi tra loi duoc; get_root_indices lay chi so that cua tung lo.
const ready = [];
for (const u of units.slice(0, maxU + 2)) { // du phong 2 don vi neu co don vi loi
  if (ready.length >= maxU) break;
  try {
    const info = await views.getIssuerInfo(u.issuer);
    if (!info) throw new Error("get_info khong tra loi dung dinh dang");
    const lots = [];
    for (const l of u.lots) {
      const ix = await views.getRootIndices(l.root);
      if (!ix?.length) throw new Error(`goc ${l.k} khong co chi so`);
      lots.push({ ...l, idx: ix[0] });
    }
    ready.push({ ...u, lots });
  } catch (e) { console.error(`bo don vi ${u.round}: ${e.message}`); }
}
if (ready.length < maxU) { console.error(`chi ${ready.length}/${maxU} don vi dung duoc; dung.`); process.exit(1); }

const HEX64 = "0x" + "00".repeat(32);
const SIG = "0x" + "00".repeat(64);
const iso = (ms) => new Date(ms).toISOString();
// Nguoi giu tam: VP dang moi can chu ky Data Integrity that cua mot vi (khong dang ky, khong ghi chuoi).
const holderW = L.randomWallet("scale-holder");
function buildPayload(c) {
  const us = ready.slice(0, c.U), per = c.B / c.U;
  const holderDid = holderW.did;
  const items = [], issuerKeys = new Map(), ks = [];
  for (let j = 0; j < per; j++) {
    for (const u of us) {
      const lot = u.lots[j];
      const id = `urn:uuid:scale-${u.issuer.slice(2, 10)}-${lot.k}`;
      const plain = {
        "@context": ["https://www.w3.org/ns/credentials/v2"], id, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: `did:vnu:${u.issuer}`,
        validFrom: iso(Date.now() - 86_400_000), credentialSubject: { id: holderDid },
        credentialStatus: [{ statusListIndex: String(lot.idx) }],
      };
      items.push({ vcId: id, plain, meta: { issuerAddress: u.issuer, vcType: 1, statusIndex: lot.idx, merkleRoot: lot.root, merkleProof: [], proofValue: SIG } });
      issuerKeys.set(u.issuer, HEX64);
      ks.push(lot.k);
    }
  }
  // VP dang moi (credentials/v2 + proof authentication) do CHINH presentationPayload cua giao dien dung, nhu lib.mjs makePayload.
  return { payload: presentationPayload(holderW, items, issuerKeys), ks };
}

const combos = COMBOS.map((c) => ({ ...c, predictedViews: predicted(c), units: ready.slice(0, c.U).map((u) => u.round), samples: [] }));
for (let r = 0; r < RUNS; r++) {
  for (const cb of combos) { // xen ke: moi vong chay lan luot moi to hop
    const { payload, ks } = buildPayload(cb);
    cb.ks ??= ks;
    const n0 = L.nodeStats.n429, r0 = L.nodeStats.retries;
    try {
      const cv = await L.clientVerify(payload);
      const d429 = L.nodeStats.n429 - n0;
      cb.samples.push({ ms: L.rms(cv.ms), netMs: L.rms(cv.netMs), waitMs: L.rms(cv.waitMs), views: cv.views, viewsByName: cv.viewsByName,
        http: { n429: d429, retries: L.nodeStats.retries - r0 }, had429: d429 > 0 });
    } catch (e) {
      cb.samples.push({ error: L.scrub(String(e?.message ?? e)).slice(0, 200), http: { n429: L.nodeStats.n429 - n0, retries: L.nodeStats.retries - r0 }, had429: L.nodeStats.n429 > n0 });
    }
    console.log(`vong ${r + 1}/${RUNS} ${cb.U}x${cb.B}: ${JSON.stringify(cb.samples.at(-1))}`);
  }
}
for (const cb of combos) {
  // Chi tinh tren mau sach: khong loi, khong 429 (bai hoc #9: tach 429 ra khoi thoi gian). Mau tho giu nguyen o samples.
  const ok = cb.samples.filter((s) => s.ms != null && !s.had429);
  const pick = (key) => { const s = summarize(ok.map((x) => x[key])); return { p50: s.p50, p95: s.p95, min: s.min, max: s.max, cv: s.cv }; };
  cb.summary = {
    ms: pick("ms"), netMs: pick("netMs"), views: pick("views"),
    n: ok.length, n429Samples: cb.samples.filter((s) => s.had429).length, nError: cb.samples.filter((s) => s.error != null).length,
    ...(ok.length < 5 ? { insufficient: true } : {}),
  };
}
const out = {
  pkg: PKG, viewGapMs: L.CFG.VIEW_GAP, runs: RUNS, combos,
  note: "Payload v2 tong hop: evidence tro goc/dia chi/chi so THAT da neo tren production, VC va chu ky la gia nen cac phep toan ven do; tap loi goi chuoi giong het van bang that (1+2B+6U view, cong GET /approvals moi don vi). ms gom khoang nghi giua view (viewGapMs) va thoi gian lui khi 429 (luot co had429 nen loc khi tinh); netMs tru khoang nghi. Cac to hop xen ke moi vong, moi luot makeViews moi.",
};
const dir = fileURLToPath(new URL(`../results/${OUT_DIR}/raw/`, import.meta.url));
const file = dir + "verify-scale.json";
if (existsSync(file)) { console.error(`${file} da co; khong ghi de.`); process.exit(1); }
mkdirSync(dir, { recursive: true });
writeFileSync(file, JSON.stringify(out, null, 1) + "\n");
console.log(`da ghi ${file}`);
