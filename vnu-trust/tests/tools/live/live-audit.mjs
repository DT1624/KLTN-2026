// Duyet production CHI DOC bang trinh duyet: moi trang + tab + tab con cua tung vai tro; chup anh, do tran ngang, chu bi cat, khoi lap.
// Chay: node tests/tools/live/live-audit.mjs   (env: UI_LIVE, LIVE_HOME, ONLY=admin,issuer,...). Khong giao dich chuoi, khong faucet, chi bam role=tab.
// Khoa rieng khong in ra log/anh (o type=password, chi chup sau khi vao ung dung, link #k= va QR bi che).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
const { chromium } = createRequire(new URL("../../e2e-ui/package.json", import.meta.url))("playwright-core"); // playwright-core nam o tests/e2e-ui/node_modules
import { findChrome } from "../../e2e-ui/lib.mjs";

const UI = process.env.UI_LIVE ?? "https://vnu-trust.vercel.app";
const OUTD = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../e2e-ui/out", "audit-141");
const PASS = "Live-Audit!2026-xyz9"; // mat khau ephemeral cua keystore trong ho so trinh duyet tam
const W = JSON.parse(fs.readFileSync(path.join(process.env.LIVE_HOME ?? path.join(os.homedir(), ".vnu-trust-prod-9ef9"), "wallets.json"), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
fs.mkdirSync(OUTD, { recursive: true });
const slug = (s) => (s || "x").normalize("NFD").replace(/[̀-ͯ]/g, "").replace(/đ/gi, "d").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "x";

const ROLES = [
  { vai: "khach", wallet: null, pages: ["/", "/verify", "/wallet"] },
  { vai: "admin", wallet: "admin", pages: ["/account", "/admin", "/holder", "/verifier", "/issuer"] },
  { vai: "issuer", wallet: "demo-20261205234340-issuer", pages: ["/account", "/issuer", "/holder", "/verifier", "/admin"] },
  { vai: "holder", wallet: "demo-20261205234340-holder", pages: ["/account", "/holder", "/verifier", "/issuer"] },
  { vai: "verifier", wallet: "demo-20261205235150-verifier", pages: ["/account", "/verifier", "/holder"] },
];
const only = process.env.ONLY ? new Set(process.env.ONLY.split(",")) : null;

const report = { generatedAt: null, ui: UI, screens: [], roleNotes: [], txBarrier: 0, shots: [] };
let cur = null; // man hinh dang do
let curRole = "";
function issue(kind, text) {
  if (kind === "GIAO-DICH-CHUOI") report.txBarrier++;
  const t = text.replace(/0x[0-9a-f]{40,}/g, "0x..").slice(0, 200);
  const tgt = cur ?? { errors: [] };
  if (!tgt.errors.some((e) => e.kind === kind && e.text === t)) tgt.errors.push({ kind, text: t });
  if (!cur) (report.roleNotes.push(`[${curRole}] ${kind} ${t}`));
}

async function mask(page) {
  await page.addStyleTag({ content: `img[alt*="QR"],canvas{visibility:hidden!important}` }).catch(() => {});
  await page.evaluate(() => {
    for (const i of document.querySelectorAll("input")) if (i.type === "password" || /#k=/.test(i.value)) i.style.cssText += ";-webkit-text-security:disc";
    for (const el of document.querySelectorAll("body *")) if (el.children.length === 0 && /#k=|ackSecret|eyJ[A-Za-z0-9_-]{20,}/.test(el.textContent ?? "")) el.style.visibility = "hidden";
  }).catch(() => {});
}

async function newCtx(browser) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "vi-VN" });
  const page = await ctx.newPage();
  page.on("dialog", (d) => d.dismiss());
  page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) issue("console.error", m.text()); });
  page.on("pageerror", (e) => issue("pageerror", e.message));
  page.on("response", (r) => {
    const s = r.status(), u = r.url();
    if (s >= 400) {
      if (/movementnetwork|aptoslabs/.test(u) && s === 404) return; // tai nguyen chua co tren chuoi: binh thuong
      issue(s === 429 ? "http429" : "http" + s, `${r.request().method()} ${u}`);
    }
  });
  page.on("request", (r) => {
    if (/movementnetwork|aptoslabs/.test(r.url()) && r.method() === "POST" && /\/transactions/.test(r.url())) issue("GIAO-DICH-CHUOI", r.url());
  });
  return { ctx, page };
}

async function login(page, walletKey) {
  const key = W[walletKey]?.privateKeyHex; if (!key) throw new Error("khong co vi " + walletKey);
  await page.goto(UI + "/wallet", { waitUntil: "networkidle" });
  await page.getByRole("tab", { name: "Khôi phục ví" }).click();
  await page.getByRole("button", { name: "Từ khoá riêng" }).click();
  await page.locator("input[type=password]").first().fill(key);
  await page.locator("input[type=password]").nth(1).fill(PASS);
  await page.getByRole("button", { name: "Khôi phục ví", exact: true }).click();
  await Promise.race([
    page.waitForURL(/\/(holder|issuer|admin|account)/, { timeout: 60000 }),
    page.getByText(/Khoá ví|Đăng xuất/).first().waitFor({ timeout: 60000 }),
  ]).catch(() => {});
  const err = await page.locator("[role=alert]").allInnerTexts().catch(() => []);
  if (err.length && !/Khoá ví/.test(err.join())) throw new Error("dang nhap loi: " + err.join(" | ").slice(0, 150));
}

const measure = (page) => page.evaluate(() => {
  const iw = window.innerWidth, px = document.documentElement.scrollWidth - iw, off = [];
  const clipped = (el) => { const p = el.parentElement; if (!p || p === document.body) return false; return p.getBoundingClientRect().right > iw + 1 || ["auto", "scroll", "hidden", "clip"].includes(getComputedStyle(p).overflowX); };
  if (px > 0) for (const el of document.querySelectorAll("body *")) {
    const r = el.getBoundingClientRect();
    if (r.width > 0 && r.right > iw + 1 && !clipped(el)) { off.push(`${el.tagName.toLowerCase()}.${(typeof el.className === "string" ? el.className : "").trim().split(/\s+/).slice(0, 3).join(".")} right=${Math.round(r.right)} "${(el.textContent ?? "").trim().slice(0, 30)}"`); if (off.length >= 6) break; }
  }
  const cut = [];
  for (const el of document.querySelectorAll("body *")) {
    if (el.children.length) continue;
    if (!(el.scrollWidth > el.clientWidth + 1) || el.clientWidth <= 4) continue; // clientWidth<=4: an co chu y (sr-only, skip-link), khong phai chu bi cat
    const cs = getComputedStyle(el);
    if (cs.display === "inline" ) continue; // phan tu inline khong co clientWidth dang tin
    if (["auto", "scroll"].includes(cs.overflowX) || cs.textOverflow === "ellipsis") continue;
    const r = el.getBoundingClientRect(); if (r.width === 0 || cs.visibility === "hidden") continue;
    cut.push(`${el.tagName.toLowerCase()}.${(typeof el.className === "string" ? el.className : "").trim().split(/\s+/).slice(0, 3).join(".")} sw=${el.scrollWidth} cw=${el.clientWidth} ov=${cs.overflowX} "${(el.textContent ?? "").trim().slice(0, 40)}"`);
    if (cut.length >= 8) break;
  }
  return { px, off, cut };
});

async function tabsInfo(page) {
  return page.evaluate(() => {
    const lists = [...document.querySelectorAll("[role=tablist]")].filter((l) => l.getBoundingClientRect().width > 0);
    return lists.map((l) => [...l.querySelectorAll("[role=tab]")].filter((t) => t.getBoundingClientRect().width > 0).map((t) => ({ label: (t.innerText || t.getAttribute("aria-label") || "").trim().replace(/\s+/g, " "), sel: t.getAttribute("aria-selected") })));
  }).catch(() => []);
}

async function settle(page) { await page.waitForLoadState("networkidle", { timeout: 20000 }).catch(() => {}); await sleep(1500); }

async function captureScreen(page, vai, pagePath, tab, muc) {
  const id = `${vai}-${slug(pagePath)}-${slug(tab)}-${slug(muc)}`;
  const scr = { id, vai, page: pagePath, finalUrl: new URL(page.url()).pathname + new URL(page.url()).search, tab: tab || "", muc: muc || "", errors: [] };
  cur = scr; // loi den muon trong luc chup van tinh cho man nay
  await settle(page);
  scr.finalUrl = new URL(page.url()).pathname + new URL(page.url()).search;
  await mask(page);
  scr.widths = {};
  for (const w of [1440, 390]) {
    await page.setViewportSize({ width: w, height: w === 1440 ? 900 : 844 }); await sleep(500);
    await mask(page);
    const m = await measure(page);
    const f = `${id}-${w}.png`;
    await page.screenshot({ path: path.join(OUTD, f), fullPage: true }).catch((e) => { m.shotError = e.message.split("\n")[0]; });
    report.shots.push(`tests/e2e-ui/out/audit-141/${f}`);
    scr.widths[w] = { overflowPx: m.px, overflowOrigins: m.off, cut: m.cut, shot: f };
  }
  await page.setViewportSize({ width: 1440, height: 900 }); await sleep(300);
  const d = await page.evaluate(() => {
    const main = document.querySelector("main") ?? document.body;
    const vis = (e) => e.getBoundingClientRect().width > 0;
    const heads = [...document.querySelectorAll("h1,h2,h3")].filter(vis).map((h) => ({ tag: h.tagName.toLowerCase(), text: h.innerText.trim().replace(/\s+/g, " ") }));
    return { text: main.innerText, heads };
  }).catch(() => ({ text: "", heads: [] }));
  fs.writeFileSync(path.join(OUTD, id + ".txt"), d.text);
  scr.headings = d.heads;
  const dup = {}; for (const h of d.heads) if (h.tag !== "h1") dup[h.text] = (dup[h.text] ?? 0) + 1;
  scr.repeats = Object.entries(dup).filter(([, n]) => n >= 2).map(([t, n]) => `${t} x${n}`);
  scr.outOfAccount = [];
  if (!/^\/account/.test(pagePath)) for (const re of [/Phí giao dịch/i, /faucet/i, /\b\d[\d.,]*\s*(MOVE|APT)\b/]) { const m = d.text.match(re); if (m) scr.outOfAccount.push(m[0]); }
  scr.textLen = d.text.length;
  report.screens.push(scr);
  const w1 = scr.widths[1440], w2 = scr.widths[390];
  console.log(`${id.padEnd(58)} tran ${String(w1.overflowPx).padStart(4)}/${String(w2.overflowPx).padStart(4)}  cat ${w1.cut.length}/${w2.cut.length}  lap ${scr.repeats.length + scr.outOfAccount.length}  loi ${scr.errors.length}`);
  cur = null;
}

async function auditPage(page, vai, p) {
  cur = null;
  try { await page.goto(UI + p, { waitUntil: "networkidle", timeout: 60000 }); } catch (e) { report.roleNotes.push(`[${vai}] ${p} goto: ${e.message.split("\n")[0]}`); }
  await settle(page);
  const url0 = new URL(page.url());
  if (url0.pathname !== p) report.roleNotes.push(`[${vai}] ${p} -> chuyen huong ${url0.pathname}${url0.search}`);
  const denied = await page.evaluate(() => (document.querySelector("main")?.innerText ?? "").slice(0, 120)).catch(() => "");
  const lists = await tabsInfo(page);
  if (!lists.length) { await captureScreen(page, vai, p, "", ""); return; }
  const mainTabs = lists[0].map((t) => t.label);
  for (const label of mainTabs) {
    const tab = page.locator("[role=tablist]:visible").first().locator("[role=tab]:visible").nth(mainTabs.indexOf(label));
    if (!(await tab.count())) { report.roleNotes.push(`[${vai}] ${p} khong thay tab "${label}"`); continue; }
    await tab.click().catch((e) => report.roleNotes.push(`[${vai}] ${p} click tab "${label}": ${e.message.split("\n")[0]}`));
    await settle(page);
    const sub = (await tabsInfo(page)).slice(1).flat().map((t) => t.label);
    await captureScreen(page, vai, p, label, "");
    for (const s of sub) {
      const st = page.locator("[role=tablist]:visible").nth(1).locator("[role=tab]:visible").nth(sub.indexOf(s));
      if (!(await st.count())) { report.roleNotes.push(`[${vai}] ${p}/${label} khong thay tab con "${s}"`); continue; }
      await st.click().catch((e) => report.roleNotes.push(`[${vai}] ${p}/${label} click "${s}": ${e.message.split("\n")[0]}`));
      await captureScreen(page, vai, p, label, s);
    }
  }
}

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
const t0 = Date.now();
try {
  for (const R of ROLES) {
    if (only && !only.has(R.vai)) continue;
    curRole = R.vai; cur = null;
    console.log(`== ${R.vai}`);
    const { ctx, page } = await newCtx(browser);
    try {
      if (R.wallet) {
        try { await login(page, R.wallet); } catch (e) { report.roleNotes.push(`[${R.vai}] dang nhap that bai (${R.wallet}): ${e.message}`); console.log("  dang nhap that bai:", e.message); await ctx.close(); continue; }
      }
      for (const p of R.pages) { try { await auditPage(page, R.vai, p); } catch (e) { report.roleNotes.push(`[${R.vai}] ${p} loi script: ${e.message.split("\n")[0]}`); } }
    } finally { await ctx.close(); }
  }
} finally { await browser.close(); }

report.generatedAt = new Date().toISOString();
report.seconds = Math.round((Date.now() - t0) / 1000);
fs.writeFileSync(path.join(OUTD, "report.json"), JSON.stringify(report, null, 1));
console.log(`\n== TOM TAT (${report.screens.length} man, ${report.seconds}s, GIAO-DICH-CHUOI=${report.txBarrier})`);
console.log("man hinh | tran@1440/@390 | cat@1440/@390 | khoi lap | loi");
for (const s of report.screens) {
  const a = s.widths[1440], b = s.widths[390];
  console.log(`${s.id} | ${a.overflowPx}/${b.overflowPx} | ${a.cut.length}/${b.cut.length} | ${[...s.repeats, ...s.outOfAccount.map((x) => "ngoai-account:" + x)].join("; ") || "-"} | ${s.errors.map((e) => e.kind).join(",") || "-"}`);
}
for (const n of report.roleNotes) console.log("GHI CHU", n);
process.exit(report.txBarrier ? 1 : 0);
