// Do thoi gian xac minh tren giao dien production (chi doc, 0 giao dich), ban ma cuoi (ff92f10, gop phep kiem), bang lien ket 3 van bang o 3 lo cua 1 don vi cap do nguoi hoc tao qua giao dien (.run/demo-2026-12-06/share-126.txt).
// Moi luot: (a) lan lanh (ngu canh moi), (b) lan nong (tai lai), (c) chuoi chan => khong dat. Ghi runs/run-N.json cung khoa voi 2026-12-04/ui/runs.
import fs from "node:fs"; import path from "node:path";
import { chromium } from "/home/tad/KLTN/vnu-trust/tests/e2e-ui/node_modules/playwright-core/index.mjs";
import { findChrome } from "/home/tad/KLTN/vnu-trust/tests/e2e-ui/lib.mjs";
const OUT = path.dirname(new URL(import.meta.url).pathname);
const link = fs.readFileSync("/home/tad/KLTN/vnu-trust/.run/demo-2026-12-06/share-126.txt", "utf8").trim(); // lien ket nguoi hoc tao qua giao dien (3 van bang, 3 lo, 1 don vi cap)
const N = Number(process.env.RUNS ?? 12); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const V = /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/;
const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
for (let n = 1; n <= N; n++) {
  const rows = [], issues = [], views = {}; let s429 = 0, tx = 0;
  const row = (id, ok, ms, note = "") => { rows.push({ id, ok, ms, note }); console.log(n, id, ok, ms, note); };
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "vi-VN" });
  const page = await ctx.newPage();
  page.on("request", (r) => { if (/movementnetwork/.test(r.url()) && r.method() === "POST") { if (/\/view$/.test(r.url())) { const f = JSON.parse(r.postData()).function.split("::").pop(); views[f] = (views[f] ?? 0) + 1; } if (/\/transactions/.test(r.url())) tx++; } });
  page.on("response", (r) => { if (r.status() === 429) s429++; });
  await page.goto(link, { waitUntil: "networkidle" });
  let t0 = performance.now(); await page.getByRole("button", { name: "Xác minh", exact: true }).click();
  const h = page.locator("h2").filter({ hasText: V }); await h.first().waitFor({ timeout: 90000 });
  const dt = Math.round(performance.now() - t0), verdict = (await h.first().innerText()).trim();
  const total = Object.values(views).reduce((a, b) => a + b, 0);
  row("2.verify", /đều thật|thật/.test(verdict), dt, verdict);
  row("2.views", total === 13 && !views.get_status, 0, JSON.stringify({ ...views, tong: total }));
  const viewsCold = { ...views };
  t0 = performance.now(); await page.reload({ waitUntil: "networkidle" });
  await page.getByRole("button", { name: "Xác minh", exact: true }).click(); await h.first().waitFor({ timeout: 90000 });
  row("2.verify-warm", /thật/.test(await h.first().innerText()), Math.round(performance.now() - t0), "tai lai + xac minh");
  await ctx.close();
  const c2 = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "vi-VN" });
  await c2.route(/movementnetwork\.xyz/, (r) => r.abort("connectionrefused"));
  const p2 = await c2.newPage(); await p2.goto(link, { waitUntil: "networkidle" });
  t0 = performance.now(); await p2.getByRole("button", { name: "Xác minh", exact: true }).click();
  const got = await p2.locator("h2").filter({ hasText: V }).first().waitFor({ timeout: 30000 }).then(() => true, () => false);
  const dd = Math.round(performance.now() - t0), vd = got ? (await p2.locator("h2").filter({ hasText: V }).first().innerText()).trim() : "(khong co)";
  row("4.chain-down", got && !/đều thật|Văn bằng thật/.test(vd) && dd <= 10000, dd, vd);
  await c2.close();
  if (tx) issues.push({ kind: "GIAO-DICH-CHUOI", n: tx });
  fs.writeFileSync(path.join(OUT, "runs", `run-${n}.json`), JSON.stringify({ rows, issues, viewsCold, s429, tx }, null, 1));
  await sleep(15000);
}
await browser.close();
