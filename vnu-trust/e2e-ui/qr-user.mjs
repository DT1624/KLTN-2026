// Tao MOT lien ket chia se that (han 7 ngay) cho nguoi dung; khong thu hoi. Khong giao dich chuoi.
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { chromium } from "playwright-core"; import { findChrome } from "./lib.mjs";
const UI = process.env.UI_LIVE; const PASS = "Live-Check!2026-xyz9";
const W = JSON.parse(fs.readFileSync(path.join(process.env.LIVE_HOME, "wallets.json"), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms)); const OUT = process.env.OUT_DIR;
async function login(page, walletKey) {
  const key = W[walletKey]?.privateKeyHex; if (!key) throw new Error("khong co vi " + walletKey);
  await page.goto(UI + "/wallet", { waitUntil: "networkidle" });
  await page.getByRole("tab", { name: "Khôi phục ví" }).click();
  await page.getByRole("button", { name: "Từ khoá riêng" }).click();
  await page.locator('input[type=password]').first().fill(key);
  await page.locator('input[type=password]').nth(1).fill(PASS);
  await page.getByRole("button", { name: "Khôi phục ví", exact: true }).click();
  // thanh cong khi tren trang xuat hien thanh dieu huong da dang nhap hoac URL doi
  await Promise.race([
    page.waitForURL(/\/(holder|issuer|admin|account)/, { timeout: 60000 }),
    page.getByText(/Khoá ví|Đăng xuất/).first().waitFor({ timeout: 60000 }),
  ]).catch(() => {});
  const err = await page.locator('[role=alert]').allInnerTexts().catch(() => []);
  if (err.length && !/Khoá ví/.test(err.join())) throw new Error("dang nhap loi: " + err.join(" | ").slice(0, 150));
}
async function openHolder(page) {
  await page.goto(UI + "/holder", { waitUntil: "networkidle" });
  await page.getByText(/văn bằng trên thiết bị này/).waitFor({ timeout: 90000 });
  // doi trang thai tren chuoi (get_status_list) xong: khong con 'Dang kiem tra'
  for (let i = 0; i < 40; i++) { if (!(await page.getByText("Đang kiểm tra trạng thái trên chuỗi").count())) break; await sleep(500); }
  await sleep(1000);
}


const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
try {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "vi-VN", acceptDownloads: true });
  const page = await ctx.newPage(); page.on("dialog", (d) => d.accept());
  await login(page, process.env.ACTIVE_HOLDER); await openHolder(page);
  await page.locator('article:has-text("Đang hiệu lực"), article:has-text("Còn hiệu lực")').locator('input[type=checkbox]:not([disabled])').first().check();
  await page.locator("#ttl").selectOption("604800");
  await page.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
  await page.getByRole("heading", { name: "Liên kết đã sẵn sàng" }).waitFor({ timeout: 60000 });
  const link = await page.getByLabel("Liên kết chia sẻ").inputValue();
  const exp = await page.locator("strong").filter({ hasText: /\d{4}/ }).last().innerText();
  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Tải mã QR" }).click()]);
  await dl.saveAs(path.join(OUT, "qr-cho-nguoi-dung.png"));
  fs.writeFileSync(path.join(OUT, "link-cho-nguoi-dung.txt"), link + "\n");
  console.log("LINK", link); console.log("HAN", exp, "ttl=604800s");
} finally { await browser.close(); }
