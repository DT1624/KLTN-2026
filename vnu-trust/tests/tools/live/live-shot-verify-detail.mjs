// Chup anh trang xac minh theo PHAN TU (khong theo toa do diem anh), cho phu luc khoa luan (giao dien tu commit 7ce687d).
// CHI DOC: mo lien ket chia se co san, bam "Xac minh" (mac dinh khong gui ban trinh bay len may chu).
//   node tests/tools/live/live-shot-verify-detail.mjs
// Lien ket (chua khoa #k=) chi doc tu tep do live-check.mjs ghi (quyen 600), khong in ra; o nhap lien ket bi che truoc khi chup.
//   /tmp/live-share-link.txt          van bang con hieu luc  -> ui-05b (chi tiet mot phep), ui-05c (noi dung da xac thuc),
//                                                               ui-07v + ui-07g (chan nut day du: ket luan, nhom don vi cap)
//   /tmp/live-share-link-revoked.txt  van bang da thu hoi    -> ui-06v (ket luan), ui-06g (nhom hieu luc)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
const { chromium } = createRequire(new URL("../../e2e-ui/package.json", import.meta.url))("playwright-core"); // playwright-core nam o tests/e2e-ui/node_modules
import { findChrome, openPassed } from "../../e2e-ui/lib.mjs";

const SHOT = process.env.SHOT_DIR ?? "/home/tad/KLTN/KLTN_TranAnhDuong_22028334/figures/screenshots";
const read = (f) => { try { return fs.readFileSync(path.join(os.tmpdir(), f), "utf8").trim(); } catch { return null; } };
const okLink = read("live-share-link.txt"), revLink = read("live-share-link-revoked.txt");
const CHECK = process.env.CHECK ?? "Văn bằng khớp gốc Merkle";

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });

async function open(link, { blockChain = false } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, locale: "vi-VN" });
  if (blockChain) await ctx.route(/movementnetwork\.xyz|aptoslabs\.com/, (r) => r.abort("connectionrefused"));
  const page = await ctx.newPage();
  await page.goto(link, { waitUntil: "networkidle" });
  await page.getByRole("button", { name: "Xác minh", exact: true }).click();
  await page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ }).first().waitFor({ timeout: 90000 });
  await page.evaluate(() => { for (const i of document.querySelectorAll("input")) if (/#k=/.test(i.value)) i.style.cssText += ";-webkit-text-security:disc"; });
  await page.waitForTimeout(500);
  return { ctx, page, verdict: (await page.locator("h2").first().innerText()).trim() };
}
const verdictBlock = (page) => page.locator("section.sheet").filter({ has: page.locator("h2") }).first().locator(":scope > div").first();
// 120: khong con muc "Don vi cap" / "Lo da neo" rieng; anh trang thai don vi cap lay tu muc "Van bang trong ban trinh bay" (dong dt "Don vi cap" cua the).
const group = (page, title) => page.locator("section.sheet").filter({ has: page.locator(`h2:text-is("${title}")`) }).first();
async function shot(loc, name) { await loc.scrollIntoViewIfNeeded(); await loc.screenshot({ path: path.join(SHOT, name) }); console.log("anh", name); }

if (okLink) {
  const { ctx, page, verdict } = await open(okLink);
  console.log("hop le:", verdict);
  await openPassed(page); // moi phep nam trong <details> "Xem chi tiet phep kiem"
  const item = page.locator("li.grid").filter({ has: page.getByText(CHECK, { exact: true }) }).first();
  await item.locator("summary").first().click();
  await page.waitForTimeout(400);
  await shot(item, "ui-05b-verify-detail.png");
  await shot(page.locator("section").filter({ hasText: "Văn bằng trong bản trình bày" }).first(), "ui-05c-verify-content.png");
  await ctx.close();

  const d = await open(okLink, { blockChain: true });
  console.log("chan nut day du:", d.verdict);
  await shot(verdictBlock(d.page), "ui-07v-verify-down-verdict.png");
  await shot(group(d.page, "Văn bằng trong bản trình bày"), "ui-07g-verify-down-issuer.png");
  await d.ctx.close();
}
if (revLink) {
  const { ctx, page, verdict } = await open(revLink);
  console.log("da thu hoi:", verdict);
  await shot(verdictBlock(page), "ui-06v-verify-revoked-verdict.png");
  await shot(group(page, "Văn bằng trong bản trình bày"), "ui-06g-verify-revoked-validity.png");
  await ctx.close();
}
await browser.close();
