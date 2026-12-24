// Do xac minh tren GIAO DIEN production (chi doc, 0 giao dich), nhieu luot doc lap, moi luot du 6 tinh huong:
//   2.verify       lien ket hop le (3 van bang, 3 lo, 1 don vi cap), ngu canh moi (lan dau)
//   2.verify-warm  tai lai trang roi xac minh lai (bo dem trinh duyet da nong)
//   4.chain-down   chan ket noi toi nut day du => phai "Chua xac minh duoc day du", khong bao gio hop le
//   5.revoked      lien ket co van bang da bi thu hoi => "Khong xac minh duoc"
//   6.tampered     bang diem bi sua sau khi cap => "Khong xac minh duoc"
//   7.forged       van bang do khoa khong phai don vi cap tu ky => "Khong xac minh duoc"
// Ghi runs/run-N.json (cung dang voi eval/results/2026-12-05-ui) vao thu muc OUT.
//   OUT=eval/results/2026-12-06-ui-b RUNS=12 node eval/live/measure-verify-ui.mjs
import fs from "node:fs"; import path from "node:path";
import { chromium } from "/home/tad/KLTN/vnu-trust/tests/e2e-ui/node_modules/playwright-core/index.mjs";
import { findChrome } from "/home/tad/KLTN/vnu-trust/tests/e2e-ui/lib.mjs";

const OUT = process.env.OUT ?? "/home/tad/KLTN/vnu-trust/eval/results/2026-12-06-ui-b";
const DEMO = process.env.DEMO_DIR ?? "/home/tad/KLTN/vnu-trust/.run/demo-2026-12-06";
const share = fs.readFileSync(path.join(DEMO, "share-126.txt"), "utf8").trim();
const demo = fs.readFileSync(path.join(DEMO, "links.md"), "utf8").match(/^https:\/\/vnu-trust\.vercel\.app\/verify\/\S+$/gm) ?? [];
if (demo.length !== 4) throw new Error("links.md phai co 4 lien ket");
const N = Number(process.env.RUNS ?? 12); const START = Number(process.env.START ?? 1);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const V = /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/;
fs.mkdirSync(path.join(OUT, "runs"), { recursive: true });
const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });

async function verify(link, { block = false, reload = false, watch = null, afterFirst = null } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "vi-VN" });
  if (block) await ctx.route(/movementnetwork\.xyz|aptoslabs\.com/, (r) => r.abort("connectionrefused"));
  const page = await ctx.newPage();
  if (watch) watch(page);
  await page.goto(link, { waitUntil: "networkidle" });
  const once = async () => {
    const t0 = performance.now();
    await page.getByRole("button", { name: "Xác minh", exact: true }).click();
    const h = page.locator("h2").filter({ hasText: V }).first();
    const got = await h.waitFor({ timeout: 90000 }).then(() => true, () => false);
    return { ms: Math.round(performance.now() - t0), verdict: got ? (await h.innerText()).trim() : "(khong co ket luan)" };
  };
  const first = await once();
  if (afterFirst) afterFirst();
  let warm = null;
  if (reload) { await page.reload({ waitUntil: "networkidle" }); warm = await once(); }
  await ctx.close();
  return { first, warm };
}

for (let n = START; n < START + N; n++) {
  const rows = []; const views = {}; let s429 = 0, tx = 0;
  const row = (id, ok, ms, note = "") => { rows.push({ id, ok, ms, note }); console.log(n, id, ok, ms, note); };
  const watch = (page) => {
    page.on("request", (r) => { if (/movementnetwork|aptoslabs/.test(r.url()) && r.method() === "POST") { if (/\/view$/.test(r.url())) { const f = JSON.parse(r.postData()).function.split("::").pop(); views[f] = (views[f] ?? 0) + 1; } if (/\/transactions(\?|$)/.test(r.url())) tx++; } });
    page.on("response", (r) => { if (r.status() === 429) s429++; });
  };
  let viewsCold = null;
  const ok = await verify(share, { reload: true, watch, afterFirst: () => { viewsCold = { ...views }; } });
  row("2.verify", /đều thật|Văn bằng thật/.test(ok.first.verdict), ok.first.ms, ok.first.verdict);
  row("2.verify-warm", /đều thật|Văn bằng thật/.test(ok.warm.verdict), ok.warm.ms, "tai lai + xac minh");
  const down = await verify(share, { block: true });
  row("4.chain-down", /Chưa xác minh được đầy đủ/.test(down.first.verdict), down.first.ms, down.first.verdict);
  for (const [id, i] of [["5.revoked", 2], ["6.tampered", 1], ["7.forged", 3]]) {
    const r = await verify(demo[i]);
    row(id, /Không xác minh được/.test(r.first.verdict), r.first.ms, r.first.verdict);
    await sleep(3000);
  }
  fs.writeFileSync(path.join(OUT, "runs", `run-${n}.json`), JSON.stringify({ rows, issues: tx ? [{ kind: "GIAO-DICH-CHUOI", n: tx }] : [], viewsAll: views, viewsCold, s429, tx }, null, 1));
  await sleep(15000);
}
await browser.close();
