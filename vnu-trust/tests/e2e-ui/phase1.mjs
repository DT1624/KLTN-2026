// PHA 1: vi -> dang ky DID -> root cap admin -> admin duyet issuer -> issuer vao /issuer.
// Chay boi run.sh (dich vu da len). Ca hong la KET QUA, khong nan ky vong cho khop ma.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright-core";
import { PASS, ROOT_MNEMONIC } from "../fakes/config.mjs";
import { councilCall, councilCreate, councilExecute } from "./lib.mjs";

const UI = process.env.UI_BASE ?? "http://localhost:4180";
const CHAIN = process.env.CHAIN_BASE ?? "http://127.0.0.1:4189";
const OUT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "out");
fs.mkdirSync(OUT, { recursive: true });
for (const f of fs.readdirSync(OUT)) if (/^\d.*\.png$/.test(f)) fs.rmSync(path.join(OUT, f));

function findChrome() {
  if (process.env.CHROME_PATH) return process.env.CHROME_PATH;
  const root = path.join(os.homedir(), ".cache", "ms-playwright");
  for (const d of fs.readdirSync(root).filter((x) => x.startsWith("chromium_headless_shell-"))) {
    const p = path.join(root, d, "chrome-headless-shell-linux64", "chrome-headless-shell");
    if (fs.existsSync(p)) return p;
  }
  for (const d of fs.readdirSync(root).filter((x) => x.startsWith("chromium-"))) {
    const p = path.join(root, d, "chrome-linux64", "chrome");
    if (fs.existsSync(p)) return p;
  }
  throw new Error("Khong tim thay Chromium");
}

const cases = [];
const findings = [];     // loi giao dien quan sat duoc
const expected = {};
const noise = [];     // 4xx co chu y (dem)
let step = "init", shotN = 0;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rec = (id, desc, expect, actual, ok) => { cases.push({ id, desc, expect, actual: String(actual), ok: !!ok }); console.log(`${ok ? "DAT " : "HONG"} ${id} ${desc} -> ${String(actual).slice(0, 160)}`); };
const find = (kind, text, extra = {}) => {
  const f = { step, kind, text: String(text).slice(0, 400), ...extra };
  if (!findings.some((x) => x.kind === f.kind && x.text === f.text && x.url === f.url)) { findings.push(f); console.log(`  ! [${kind}] ${f.text}`); }
};

// 4xx co chu y (khong tinh la loi): tai khoan moi chua co tren chuoi, chua co DID, tra cuu thuc the chua ghi danh.
const INTENDED_4XX = [
  /^GET .*\/v1\/accounts\/0x[0-9a-f]+(\/balance\/.*)?$/,
  /^GET .*\/api\/did\/by-address\/0x[0-9a-f]+$/,
  /^GET .*\/api\/auth\/entity\/.*$/,
  /^GET .*\/api\/entities?\/.*$/,
];

function watch(page, who) {
  page.on("console", (m) => {
    if (m.type() !== "error") return;
    const loc = m.location()?.url ?? "";
    const t = m.text();
    if (/Failed to load resource/.test(t) && /\b4\d\d\b/.test(t)) {
      // Dong "Failed to load resource" cua trinh duyet cho 4xx: tinh theo phan hoi, khong tinh hai lan.
      return;
    }
    find("console.error", `[${who}] ${t}`, { url: loc });
  });
  page.on("pageerror", (e) => find("pageerror", `[${who}] ${e.message}`));
    // Tieu chi loc NHIEU (co kiem chung duoc; bang chung o lan chay 70.9: 5 GET /api/* cua trang V co loiSauNavMs=31-32 va
    // batDauSauNavMs=12-20, ngay sau page.goto): ERR_ABORTED chi bi coi la nhieu khi (1) KHONG phai yeu cau dieu huong,
    // (2) trang do vua gui yeu cau dieu huong cua khung chinh, va (3) loi den <= 500 ms sau yeu cau dieu huong do
    // (Chromium huy moi fetch dang bay khi tai lieu moi commit). Moi truong hop khac, ke ca ERR_ABORTED ngoai cua so nay,
    // van tinh la LOI. Cac yeu cau bi loc duoc ghi vao `navigationNoiseFiltered` trong bao cao de kiem toan.
    const NAV_WINDOW_MS = 500;
  const t0 = new WeakMap(); let navAt = 0;
  page.on("request", (r) => { t0.set(r, Date.now()); if (r.isNavigationRequest() && r.frame() === page.mainFrame()) navAt = Date.now(); });
  page.on("requestfailed", (r) => {
    const u = r.url(), err = r.failure()?.errorText ?? "";
    if (/movementnetwork\.xyz|aptoslabs\.com/.test(u)) return; // da bi route chan va ghi la LOI o route
    if (/net::ERR_ABORTED/.test(err) && !r.isNavigationRequest() && navAt && Date.now() - navAt <= NAV_WINDOW_MS) {
      noise.push({ who, method: r.method(), url: u, startedAfterNavMs: (t0.get(r) ?? 0) - navAt, failedAfterNavMs: Date.now() - navAt }); return;
    }
    find("requestfailed", `[${who}] ${r.method()} ${u} ${err}`);
  });
  page.on("response", (r) => {
    const s = r.status(); if (s < 400) return;
    const key = `${r.request().method()} ${r.url().split("?")[0]}`;
    // 12/12/2026: goi chua co key_history; giao dien do find_owner_by_key (khoi phuc vi, an/hien muc doi khoa) roi ve quy tac cu. Chi cho phep dung view nay.
    if (s === 400 && /^POST .*\/v1\/view$/.test(key) && /::key_history::find_owner_by_key"/.test(r.request().postData() ?? "")) { expected[key + " goi-chua-co-doi-khoa"] = (expected[key + " goi-chua-co-doi-khoa"] ?? 0) + 1; return; }
    // 137.11 (#3): vi chua co DID => view get_did_by_owner abort (400); quet hop thu coi la "khong co moc". Chi cho phep dung view nay.
    if (s === 400 && /^POST .*\/v1\/view$/.test(key)) { let fn = ""; try { fn = JSON.parse(r.request().postData() ?? "{}").function ?? ""; } catch {} if (/::did_registry::get_did_by_owner$/.test(fn)) { expected[key + " get_did_by_owner"] = (expected[key + " get_did_by_owner"] ?? 0) + 1; return; } }
    // v3 (Council.tsx goi useRoster("admins") truoc khi kiem quyen): vi KHONG phai root xem /council nhan 403 co chu y (chi ghi nhan; bao loi san pham trong bao cao)
    // 145.63: Council chi goi roster/admins khi la thanh vien hoi dong / root (useRoster enabled) => KHONG con ngoai le 403 o day: neu vi
    // ngoai van goi, 403 se bi ghi la loi san pham (va ca 3.1c o duoi do).
    if (INTENDED_4XX.some((re) => re.test(key))) { expected[key.replace(/0x[0-9a-f]{64}/g, "0x<addr>")] = (expected[key.replace(/0x[0-9a-f]{64}/g, "0x<addr>")] ?? 0) + 1; return; }
    find("http" + s, `[${who}] ${key}`, { body: undefined });
  });
}

async function newActor(browser, who) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, locale: "vi-VN", permissions: ["clipboard-read", "clipboard-write"] });
  await ctx.route("**/*", (route) => {
    const u = new URL(route.request().url());
    if (/movementnetwork\.xyz|aptoslabs\.com/.test(u.hostname)) { find("CHAM-CHUOI-THAT", `[${who}] ${route.request().method()} ${u.href}`); return route.abort(); }
    if (!["localhost", "127.0.0.1"].includes(u.hostname) && u.protocol.startsWith("http")) {
      find("REQUEST-RA-NGOAI", `[${who}] ${route.request().method()} ${u.href}`); return route.abort();
    }
    return route.continue();
  });
  const page = await ctx.newPage();
  page.on("dialog", (d) => d.accept());
  watch(page, who);
  return { ctx, page, who };
}

const BAD_TEXT = [
  [/Move abort/i, "van ban tho 'Move abort'"],
  [/\[object Object\]/, "[object Object]"],
  [/\bundefined\b/, "'undefined'"],
  [/\bNaN\b/, "'NaN'"],
  [/Failed to fetch|NetworkError|Unexpected token|SyntaxError/i, "loi trinh duyet tho"],
  [/\b(Unauthorized|Forbidden|Internal Server Error|Bad Request|Not Found)\b/, "tieng Anh lot"],
  // Lan 2 (70.7): chi bat ma hex trong ngoac don (ma abort tho). Dia chi rut gon "0x6ca8...d902" co nhan la hien thi co chu y, khong phai loi.
  [/\(0x[0-9a-f]{3,}\)/i, "ma hex chua dich"],
];

async function overflow(page) {
  return page.evaluate(() => {
    const iw = window.innerWidth, px = document.documentElement.scrollWidth - iw;
    const off = [];
    // vong 140: chi in DIEM BAT DAU tran (cha khong tran, cha khong tu cuon) de chi ra dung thu pham
    const clipped = (el) => { const p = el.parentElement; if (!p || p === document.body) return false; return p.getBoundingClientRect().right > iw + 1 || ["auto", "scroll", "hidden", "clip"].includes(getComputedStyle(p).overflowX); };
    if (px > 0) for (const el of document.querySelectorAll("body *")) {
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.right > iw + 1 && !clipped(el)) { off.push(`${el.tagName.toLowerCase()}.${(typeof el.className === "string" ? el.className : "").trim().split(/\s+/).slice(0, 3).join(".")} right=${Math.round(r.right)} "${(el.textContent ?? "").trim().slice(0, 30)}"`); if (off.length >= 6) break; }
    }
    // vong 140: neu khong chi ra duoc phan tu nao, tim nhanh gay tran bang cach an tung nhanh (an roi hoan lai ngay)
    if (px > 0 && off.length === 0) {
      const over = () => document.documentElement.scrollWidth - iw > 0;
      let node = document.body, path = [];
      for (let depth = 0; depth < 40; depth++) {
        let found = null;
        for (const c of node.children) { const d = c.style.display; c.style.display = "none"; const ok = !over(); c.style.display = d; if (ok) { found = c; break; } }
        if (!found) break;
        path.push(`${found.tagName.toLowerCase()}.${(typeof found.className === "string" ? found.className : "").trim().split(/\s+/).slice(0, 4).join(".")}`);
        node = found;
      }
      off.push("nhanh: " + path.slice(-4).join(" > ") + ` | "${(node.textContent ?? "").trim().slice(0, 40)}" w=${Math.round(node.getBoundingClientRect().width)} sw=${node.scrollWidth}`);
    }
    return { px, off };
  });
}
const mobile = []; // ket qua cuon ngang theo trang
async function inspect(a, name) {
  const { page, who } = a;
  await sleep(400);
  const url = new URL(page.url()).pathname + new URL(page.url()).search;
  // van ban loi tho
  const text = await page.evaluate(() => document.body.innerText).catch(() => "");
  for (const [re, label] of BAD_TEXT) {
    const m = text.match(re);
    if (m) { const i = text.indexOf(m[0]); find("van-ban-loi", `${label}: "...${text.slice(Math.max(0, i - 60), i + 90).replace(/\s+/g, " ")}..."`, { url, name }); }
  }
  // nut ket disabled voi nhan 'Dang ...'
  const stuck = await page.evaluate(() => [...document.querySelectorAll("button:disabled")].map((b) => b.textContent.trim()).filter((t) => /^Đang/.test(t)));
  if (stuck.length) { await sleep(2500); const s2 = await page.evaluate(() => [...document.querySelectorAll("button:disabled")].map((b) => b.textContent.trim()).filter((t) => /^Đang/.test(t))); if (s2.length) find("nut-ket-disabled", `${s2.join(" | ")}`, { url, name }); }
  shotN++;
  await page.screenshot({ path: path.join(OUT, `${String(shotN).padStart(2, "0")}-${who}-${name}.png`), fullPage: true }).catch(() => {});
  // 390x844
  await page.setViewportSize({ width: 390, height: 844 }); await sleep(350);
  const ov = await overflow(page);
  mobile.push({ who, name, url, px: ov.px, off: ov.off });
  if (ov.px > 0) { find("cuon-ngang-390", `${url} +${ov.px}px: ${ov.off.join(" ; ")}`, { name });
    shotN++; await page.screenshot({ path: path.join(OUT, `${String(shotN).padStart(2, "0")}-${who}-${name}-390.png`), fullPage: false }).catch(() => {}); }
  await page.setViewportSize({ width: 1280, height: 800 }); await sleep(150);
}

const spaGo = async (page, p) => { await page.evaluate((x) => { history.pushState({}, "", x); window.dispatchEvent(new PopStateEvent("popstate")); }, p); await sleep(500); };
const chainLog = async () => (await fetch(CHAIN + "/v1/__txs")).json();
const txCount = async (fn, sender) => (await chainLog()).log.filter((l) => l.fn === fn && (!sender || l.sender === sender) && l.success).length;
const visible = (l, t = 8000) => l.first().waitFor({ state: "visible", timeout: t }).then(() => true, () => false);
const bodyText = (page) => page.evaluate(() => document.body.innerText);

// Sau tao/khoi phuc vi, san pham to ra khong tu chuyen trang (xem ca 1.5); bo test bam nut de di tiep.
async function enterWorkspace(page) {
  await page.waitForURL(/\/(holder|issuer|admin)/, { timeout: 6000 }).catch(() => {});
  if (new URL(page.url()).pathname === "/wallet") { await page.getByRole("button", { name: "Vào khu vực làm việc" }).click(); await page.waitForURL(/\/(holder|issuer|admin)/, { timeout: 15000 }); }
}
async function createWallet(a, label, pass = PASS) {
  const { page } = a;
  await page.goto(UI + "/wallet"); await page.getByRole("tab", { name: "Tạo ví mới" }).click().catch(async () => page.getByText("Tạo ví mới").first().click());
  await page.getByLabel("Tên hiển thị").fill(label);
  await page.getByLabel("Mật khẩu ví").fill(pass);
  await page.getByLabel("Nhập lại mật khẩu").fill(pass);
  await page.getByRole("button", { name: "Tạo ví", exact: true }).click();
  await page.getByText("Bấm để hiện 12 từ").waitFor({ timeout: 20000 });
  await page.getByText("Bấm để hiện 12 từ").click();
  const words = await page.locator("ol.sheet li span:nth-child(2)").allInnerTexts();
  await page.getByRole("button", { name: "Tôi đã chép xong" }).click();
  const labels = await page.locator('label[for^="w"]').allInnerTexts();
  for (const l of labels) { const n = Number(l.match(/\d+/)[0]); await page.locator(`#w${n - 1}`).fill(words[n - 1]); }
  await page.getByRole("button", { name: "Xác nhận và vào hệ thống" }).click();
  await enterWorkspace(page);
  return words;
}
const myAddress = async (page) => { await spaGo(page, "/account"); const t = page.locator('span.hex[title^="0x"]'); await t.first().waitFor({ timeout: 10000 }); const all = await t.evaluateAll((els) => els.map((e) => e.title)); return all.find((x) => /^0x[0-9a-f]{64}$/.test(x)); };
async function lockAndUnlock(a, label, pass = PASS) {
  const { page } = a;
  await page.getByRole("button", { name: "Khoá ví" }).first().click();
  await page.waitForURL(UI + "/", { timeout: 5000 }).catch(() => {});
  await page.goto(UI + "/wallet");
  await page.getByLabel("Mật khẩu ví").fill(pass);
  await page.getByRole("button", { name: "Mở ví", exact: true }).click();
  await page.waitForURL(/\/(holder|issuer|admin)/, { timeout: 20000 });
}

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
let A, B, H, R;
try {
  A = await newActor(browser, "A"); B = await newActor(browser, "B"); H = await newActor(browser, "H"); R = await newActor(browser, "R");

  // ============ (1) Vi A ============
  step = "1-tao-vi-A";
  await A.page.goto(UI + "/wallet"); await inspect(A, "wallet-mo");
  await A.page.getByRole("tab", { name: "Tạo ví mới" }).click();
  await A.page.getByLabel("Tên hiển thị").fill("Admin A");
  await A.page.getByLabel("Mật khẩu ví").fill("abc");
  await A.page.getByLabel("Nhập lại mật khẩu").fill("abc");
  const weakDisabled = await A.page.getByRole("button", { name: "Tạo ví", exact: true }).isDisabled();
  const weakMsg = (await A.page.locator("p.text-son").allInnerTexts()).join(" | ");
  rec("1.1", "mat khau yeu bi chan", "nut 'Tao vi' tat + thong diep ve do manh", `disabled=${weakDisabled}; msg="${weakMsg}"`, weakDisabled && weakMsg.length > 5);
  await inspect(A, "tao-vi-mat-khau-yeu");
  await A.page.getByLabel("Mật khẩu ví").fill(PASS);
  await A.page.getByLabel("Nhập lại mật khẩu").fill(PASS + "x");
  await A.page.getByRole("button", { name: "Tạo ví", exact: true }).click();
  const mm = await visible(A.page.getByText("Hai ô mật khẩu không khớp"));
  rec("1.2", "hai o mat khau khong khop bi bao", "thong diep 'Hai o mat khau khong khop'", mm, mm);
  await A.page.getByLabel("Nhập lại mật khẩu").fill(PASS);
  await A.page.getByRole("button", { name: "Tạo ví", exact: true }).click();
  await A.page.getByText("Bấm để hiện 12 từ").waitFor({ timeout: 20000 });
  await inspect(A, "12-tu-an");
  await A.page.getByText("Bấm để hiện 12 từ").click();
  const words = await A.page.locator("ol.sheet li span:nth-child(2)").allInnerTexts();
  rec("1.3", "hien dung 12 tu", "12 tu, moi tu khong rong", `${words.length}: ${words.length ? "(an)" : ""}`, words.length === 12 && words.every((w) => /^[a-z]+$/.test(w)));
  await inspect(A, "12-tu-hien");
  await A.page.getByRole("button", { name: "Tôi đã chép xong" }).click();
  const qLabels = await A.page.locator('label[for^="w"]').allInnerTexts();
  const qIdx = qLabels.map((l) => Number(l.match(/\d+/)[0]) - 1);
  await A.page.locator(`#w${qIdx[0]}`).fill("saitu");
  await A.page.locator(`#w${qIdx[1]}`).fill(words[qIdx[1]]); await A.page.locator(`#w${qIdx[2]}`).fill(words[qIdx[2]]);
  const wrongBlocked = await A.page.getByRole("button", { name: "Xác nhận và vào hệ thống" }).isDisabled();
  rec("1.4", "tu xac nhan sai bi chan", "nut 'Xac nhan' tat khi 1/3 tu sai", `disabled=${wrongBlocked}; ${qLabels.length} o`, wrongBlocked && qLabels.length === 3);
  await A.page.locator(`#w${qIdx[0]}`).fill(words[qIdx[0]]);
  await inspect(A, "xac-nhan-3-tu");
  await A.page.getByRole("button", { name: "Xác nhận và vào hệ thống" }).click();
  await A.page.waitForURL(/\/(holder|issuer|admin)/, { timeout: 8000 }).catch(() => {});
  // 70.8: DAC TA = Wallet.tsx:37 (chi tu chuyen khi `arrived` den tu trang bao ve) + Wallet.tsx:53 (vao thang /wallet
  // khi vi da mo => "Vi dang mo" + nut "Vao khu vuc lam viec"). Ky vong cu (tu chuyen toi /holder) sai dac ta.
  const openNote = await visible(A.page.getByText("Ví đang mở"), 5000);
  const enterBtn = A.page.getByRole("button", { name: "Vào khu vực làm việc" });
  const hasEnter = await visible(enterBtn, 3000);
  await inspect(A, "sau-xac-nhan-3-tu");
  if (hasEnter) await enterBtn.click();
  await A.page.waitForURL(/\/holder/, { timeout: 8000 }).catch(() => {});
  rec("1.5", "tao vi xong (vao thang /wallet): thay 'Vi dang mo' + nut 'Vao khu vuc lam viec'; bam => homeFor(role)=/holder", "thay thong bao + nut; bam => /holder", `thongbao=${openNote}; nut=${hasEnter}; url=${new URL(A.page.url()).pathname}`, openNote && hasEnter && new URL(A.page.url()).pathname === "/holder");
  await inspect(A, "holder-sau-tao");

  step = "1-khoa-mo-lai";
  await A.page.getByRole("button", { name: "Khoá ví" }).first().click(); await sleep(600);
  await A.page.goto(UI + "/wallet");
  await A.page.getByLabel("Mật khẩu ví").fill("Sai-mat-khau-123!");
  await A.page.getByRole("button", { name: "Mở ví", exact: true }).click(); await sleep(1500);
  const wrongAlert = (await A.page.locator('[role=alert]').allInnerTexts()).join(" | ");
  const stillWallet = new URL(A.page.url()).pathname === "/wallet";
  rec("1.6", "mo lai sai mat khau: thong diep ro", "Alert tieng Viet noi sai mat khau, o lai trang /wallet", `url=${new URL(A.page.url()).pathname}; alert="${wrongAlert.replace(/\s+/g, " ")}"`, stillWallet && /mật khẩu/i.test(wrongAlert));
  await inspect(A, "mo-sai-mat-khau");
  await A.page.getByLabel("Mật khẩu ví").fill(PASS);
  await A.page.getByRole("button", { name: "Mở ví", exact: true }).click();
  await A.page.waitForURL(/\/holder/, { timeout: 20000 }).catch(() => {});
  rec("1.7", "mo lai dung mat khau", "vao /holder", new URL(A.page.url()).pathname, new URL(A.page.url()).pathname === "/holder");
  const addrA = await myAddress(A.page);
  await A.page.reload(); await sleep(1500);
  const afterF5 = new URL(A.page.url()).pathname; const t5 = await bodyText(A.page);
  rec("1.8", "F5 giu phien", "van o /account, khong bi day ve /wallet, van thay 'Khoa vi'", `url=${afterF5}; coKhoaVi=${/Khoá ví/.test(t5)}`, afterF5 === "/account" && /Khoá ví/.test(t5));
  await inspect(A, "account-sau-F5");
  // 1.9 (70.8): vao trang duoc bao ve khi chua mo vi => day ve /wallet; mo vi xong => `arrived` => tu chuyen (Wallet.tsx:37).
  await A.page.getByRole("button", { name: "Khoá ví" }).first().click(); await sleep(600);
  await spaGo(A.page, "/holder"); await sleep(800);
  const pushed = new URL(A.page.url()).pathname;
  await A.page.getByLabel("Mật khẩu ví").fill(PASS);
  await A.page.getByRole("button", { name: "Mở ví", exact: true }).click();
  await A.page.waitForURL(/\/holder/, { timeout: 15000 }).catch(() => {});
  rec("1.9", "vao /holder khi chua mo vi => day ve /wallet; mo vi xong => tu chuyen /holder", "/wallet roi /holder", `${pushed} -> ${new URL(A.page.url()).pathname}`, pushed === "/wallet" && new URL(A.page.url()).pathname === "/holder");
  await spaGo(A.page, "/account"); // 1.9 de lai A o /holder; buoc 2 can trang /account
  console.log("  dia chi A =", addrA);

  // ============ (2) DID cua A ============
  step = "2-gas-va-did-A";
  const balBefore = await bodyText(A.page);
  // Voi phi cua dich vu (POST /api/gas/drip): fullnode gia ghi nhan DUNG MOT giao dich 0x1::aptos_account::transfer tu dia chi voi
  // (TAP_ADDR, khoa thu ngau nhien do run.sh sinh) toi vi A; so du A tren fullnode gia tang dung bang so luong; khong con /mint.
  const TAP = process.env.TAP_ADDR;
  const balOf = async (a) => BigInt(await (await fetch(`${CHAIN}/v1/accounts/${a}/balance/0x1::aptos_coin::AptosCoin`)).json());
  const drips = async () => (await chainLog()).log.filter((l) => l.fn === "aptos_account::transfer" && l.sender === TAP && String(l.args[0]).toLowerCase() === addrA && l.success);
  const dripBefore = (await drips()).length, balChain0 = await balOf(addrA), mint0 = (await chainLog()).faucetMints;
  await A.page.getByRole("button", { name: "Nhận phí giao dịch" }).click();
  const gotTok = await visible(A.page.getByText("Đã nhận phí giao dịch"), 20000);
  const dripAfter = await drips(), mint1 = (await chainLog()).faucetMints, balChain1 = await balOf(addrA);
  const sent = dripAfter.length ? BigInt(dripAfter[dripAfter.length - 1].args[1]) : -1n;
  // Vong cap 0,3 APT hien "0,3" (vi-VN) nen 'so du > 0' = bat dau bang 1-9 HOAC 0,x khac 0. // 101.9: so du lam moi sau thong bao (truy van chay sau); doc ngay sau toast thi dua (run2: soDu="0"). Doi toi da 15 s cho so du > 0, KHONG noi kiem tra.
  let balAfter = await bodyText(A.page);
  for (let i = 0; i < 30 && !/Số dư\s*\n*\s*(?:0[.,]\d*[1-9]|[1-9])/.test(balAfter); i++) { await sleep(500); balAfter = await bodyText(A.page); }
  rec("2.1", "voi phi cua dich vu cap gas qua nut 'Nhan phi giao dich'", "thong bao da nhan + so du UI > 0 + dung 1 giao dich aptos_account::transfer tu dia chi voi toi A, so du chuoi tang dung bang so luong, khong /mint", `thongbao=${gotTok}; transfer=${dripAfter.length - dripBefore}; soLuong=${sent}; soDuChuoi ${balChain0}->${balChain1}; mints=${mint1 - mint0}; soDu="${(balAfter.match(/Số dư\s*\n*\s*([\d.,]+)/) ?? [])[1]}" (truoc="${(balBefore.match(/Số dư\s*\n*\s*([\d.,…]+)/) ?? [])[1]}")`,
    gotTok && /^0x[0-9a-f]{64}$/.test(TAP ?? "") && dripAfter.length - dripBefore === 1 && sent > 0n && balChain0 === 0n && balChain1 - balChain0 === sent && mint1 === mint0 && /Số dư\s*\n*\s*(?:0[.,]\d*[1-9]|[1-9])/.test(balAfter));
  await inspect(A, "account-sau-faucet");
  const regBtn = A.page.getByRole("button", { name: "Ký và đăng ký DID" });
  await regBtn.dblclick();
  await visible(A.page.getByText("Đã đăng ký DID"), 30000);
  await sleep(1500);
  const nReg = await txCount("did_registry::register_did", addrA);
  const nRegAll = (await chainLog()).log.filter((l) => l.fn === "did_registry::register_did");
  rec("2.2", "bam dup 'Ky va dang ky DID' khong gui 2 giao dich", "dung 1 giao dich register_did thanh cong, 0 that bai cho A", `thanhcong=${nReg}; tatca=${JSON.stringify(nRegAll.filter((l) => l.sender === addrA).map((l) => l.success))}`, nReg === 1 && nRegAll.filter((l) => l.sender === addrA).length === 1);
  await inspect(A, "account-sau-dang-ky-DID");
  const t22 = await bodyText(A.page);
  rec("2.3", "DID dang ky xong hien 'Da dang ky' + 'Dang hoat dong tren chuoi'", "ca hai huy hieu", `daDangKy=${/Đã đăng ký/.test(t22)}; tren chuoi=${/Đang hoạt động trên chuỗi/.test(t22)}`, /Đã đăng ký/.test(t22) && /Đang hoạt động trên chuỗi/.test(t22));
  const didOnChain = await (await fetch(CHAIN + "/v1/view", { method: "POST", body: JSON.stringify({ function: `${process.env.CONTRACT_ADDRESS}::did_registry::has_active_did`, arguments: [addrA] }) })).json();
  rec("2.4", "trang thai fullnode gia da ap he qua register_did", "has_active_did = [true]", JSON.stringify(didOnChain), didOnChain[0] === true);

  // ============ vi B, H ============
  step = "3-vi-B-H";
  await createWallet(B, "Issuer B"); const addrB = await myAddress(B.page);
  await B.page.getByRole("button", { name: "Ký và đăng ký DID" }).click();
  await visible(B.page.getByText("Đã đăng ký DID"), 30000); await inspect(B, "account-DID-B");
  await createWallet(H, "Holder H"); const addrH = await myAddress(H.page); await inspect(H, "account-H");
  console.log("  dia chi B =", addrB, " H =", addrH);

  // ============ (3) Root ============
  step = "3-root";
  // v3: goc = HOI DONG multisig 2/3. Thanh vien 0 dung ROOT_MNEMONIC. /council chi cho thanh vien; viec cua goc = de xuat -> phieu -> thuc thi.
  const cinfo = await councilCall({ action: "info" });
  const rosterReqs = []; const hookRoster = (r) => { if (/\/api\/admin\/roster\/admins/.test(r.url())) rosterReqs.push(r.method() + " " + r.url()); };
  A.page.on("request", hookRoster);
  await spaGo(A.page, "/council");
  const nonRoot = await visible(A.page.getByText("Trang này chỉ dành cho thành viên Hội đồng"), 10000);
  rec("3.1", "vi khong thuoc hoi dong vao /council bi bao khong du quyen", "Alert 'Trang nay chi danh cho thanh vien Hoi dong'", nonRoot, nonRoot);
  await sleep(1500); A.page.off("request", hookRoster);
  rec("3.1c", "145.63: vi khong thuoc hoi dong mo /council: KHONG goi GET /admin/roster/admins (useRoster enabled = thanh vien/root)", "0 yeu cau", `${rosterReqs.length}: ${rosterReqs.join(" ; ")}`, rosterReqs.length === 0);
  await inspect(A, "council-khong-du-quyen");
  await spaGo(A.page, "/root"); await sleep(600);
  rec("3.1b", "/root cu chuyen huong sang /council (khong con trang Root)", "url=/council", new URL(A.page.url()).pathname, new URL(A.page.url()).pathname === "/council");
  await R.page.goto(UI + "/wallet");
  await R.page.getByRole("tab", { name: "Khôi phục ví" }).click();
  await R.page.getByLabel(/Cụm từ khôi phục/).fill(ROOT_MNEMONIC);
  await R.page.getByRole("button", { name: "Kiểm tra cụm từ" }).click();
  await R.page.getByLabel("Mật khẩu cho máy này").waitFor({ timeout: 10000 });
  await inspect(R, "khoi-phuc-thanh-vien-0-buoc2");
  await R.page.getByLabel("Mật khẩu cho máy này").fill(PASS);
  await R.page.getByLabel("Nhập lại mật khẩu").fill(PASS);
  await R.page.getByRole("button", { name: "Khôi phục và đăng nhập" }).click();
  const openR = await visible(R.page.getByText("Ví đang mở"), 5000);
  const enterR = R.page.getByRole("button", { name: "Vào khu vực làm việc" });
  const hasEnterR = await visible(enterR, 3000);
  if (hasEnterR) await enterR.click();
  await R.page.waitForURL(/\/(holder|admin|issuer)/, { timeout: 8000 }).catch(() => {});
  const rootUrl = new URL(R.page.url()).pathname;
  // v3: thanh vien hoi dong KHONG co vai tro tren chuoi (root la dia chi multisig) => homeFor = /holder; muc "Hoi dong" nam trong thanh ben.
  rec("3.2a", "khoi phuc vi thanh vien hoi dong 0 bang 12 tu (vao thang /wallet): thay 'Vi dang mo' + nut; bam => /holder (thanh vien khong co vai tro tren chuoi)", "thay thong bao + nut; bam => /holder", `thongbao=${openR}; nut=${hasEnterR}; url=${rootUrl}`, openR && hasEnterR && rootUrl === "/holder");
  const addrR = await myAddress(R.page);
  const rootAddr = (await (await fetch(CHAIN + "/v1/view", { method: "POST", body: JSON.stringify({ function: `${process.env.CONTRACT_ADDRESS}::authority::get_root_admin`, arguments: [] }) })).json())[0];
  rec("3.2", "goc tren chuoi = dia chi hoi dong; vi khoi phuc tu 12 tu la thanh vien 0 cua hoi dong (multisig 2/3)", "get_root_admin == hoi dong; dia chi UI == thanh vien 0; 3 thanh vien, nguong 2",
    `root=${rootAddr}; council=${cinfo.council}; ui=${addrR}; tv0=${cinfo.members?.[0]?.address}; n=${cinfo.members?.length}; k=${cinfo.threshold}`,
    rootAddr === cinfo.council && addrR === cinfo.members?.[0]?.address && cinfo.members?.length === 3 && cinfo.threshold === 2);
  await inspect(R, "account-thanh-vien-0");
  const navCouncil = await R.page.locator('a[href="/council"]').count();
  rec("3.2b", "thanh ben co muc 'Hoi dong' cho thanh vien", ">=1 lien ket /council", navCouncil, navCouncil > 0);
  await spaGo(R.page, "/council"); await sleep(1500);
  const rootPage = await visible(R.page.getByText("Hội đồng gốc").first(), 10000);
  const ctext = await bodyText(R.page);
  rec("3.3", "thanh vien vao duoc /council: thay dia chi, nguong '2 tren 3 thanh vien', 'Ban' o dong cua minh, nguon chuoi", "khoi 'Hoi dong goc' + '2 tren 3 thanh vien' + chip Ban",
    `khoi=${rootPage}; nguong=${/2 trên 3 thành viên/.test(ctext)}; ban=${/\bBạn\b/.test(ctext)}`, rootPage && /2 trên 3 thành viên/.test(ctext) && /\bBạn\b/.test(ctext));
  await inspect(R, "council-trang");
  // 3.4: de xuat grant_admin tren giao dien (thanh vien 0 tu tinh 1 phieu) -> thanh vien 1 bo phieu -> thanh vien 0 bam Thuc thi
  const c1 = await councilCreate(R.page, "grant_admin", [addrA]);
  rec("3.4a", "tao de xuat grant_admin(A) tren giao dien: giao dich create_transaction cua thanh vien 0, hang doi tang 1", "UI 'Da tao de xuat' + 1 de xuat moi", `ui=${c1.ok}; seq=${c1.seq}; tang=${c1.created}`, c1.ok && c1.created);
  const qItem = R.page.locator("section.sheet", { has: R.page.getByRole("heading", { name: new RegExp(`^#${c1.seq} · Cấp quyền quản trị viên`) }) });
  await spaGo(R.page, "/council?muc=cho"); await sleep(1000);
  const qShown = await visible(qItem, 15000);
  const qTxt = await qItem.innerText().catch(() => "");
  const exeBefore = await qItem.getByRole("button", { name: "Thực thi", exact: true }).isEnabled().catch(() => null);
  rec("3.4b", "de xuat cho: hien dung 'Cap quyen quan tri vien' + dia chi A + '1 thuan' + 'thieu 1 phieu'; nut Thuc thi CHI bat khi (phieu + minh) >= 2", "co dia chi A, '1 thuận', 'thiếu 1 phiếu'",
    `hien=${qShown}; coA=${qTxt.includes(addrA.slice(0, 10)) && qTxt.includes(addrA.slice(-8))}; "${qTxt.replace(/\s+/g, " ").slice(0, 160)}"; thucThiBat=${exeBefore}`, qShown && qTxt.includes(addrA.slice(0, 10)) && qTxt.includes(addrA.slice(-8)) && /1 thuận/.test(qTxt) && /thiếu 1 phiếu/.test(qTxt));
  await inspect(R, "council-de-xuat-cho");
  const ap = await councilCall({ action: "approve", sequence: c1.seq, by: 1 });
  const ex = await councilExecute(R.page, c1.seq);
  const nG = (await chainLog()).log.filter((l) => l.fn === "authority::grant_admin" && l.success && l.sender === cinfo.council && l.by === addrR && l.via === "multisig");
  const isAdminOnChain = (await (await fetch(CHAIN + "/v1/view", { method: "POST", body: JSON.stringify({ function: `${process.env.CONTRACT_ADDRESS}::authority::is_active_admin`, arguments: [addrA] }) })).json())[0];
  rec("3.4", "thanh vien 1 bo phieu, thanh vien 0 bam Thuc thi: chuoi co admin moi (sender = dia chi hoi dong, via multisig, nguoi ky = thanh vien 0)", "UI 'Da thuc thi'; 1 grant_admin thanh cong sender=hoi dong; is_active_admin(A)=true",
    `vote=${ap.status}; ui=${ex}; tx=${nG.length}; isAdmin=${isAdminOnChain}`, ap.status === 200 && ex && nG.length === 1 && isAdminOnChain === true);
  await inspect(R, "council-da-thuc-thi");
  // 3.5: de xuat lap lai cho cung dia chi => khi thuc thi, chuoi tu choi (da la admin); giao dien phai noi ro, khong lo van ban tho
  const c2 = await councilCreate(R.page, "grant_admin", [addrA]);
  await councilCall({ action: "approve", sequence: c2.seq, by: 1 });
  await councilExecute(R.page, c2.seq, { okText: "ZZZ-khong-co", timeout: 8000 }).catch(() => false); // ky vong that bai tren chuoi
  let dupTxt = "";
  for (let i = 0; i < 20 && !/đã là admin/i.test(dupTxt); i++) { await sleep(500); dupTxt = (await bodyText(R.page)).replace(/\s+/g, " "); }
  const gl = (await chainLog()).log.filter((l) => l.fn === "authority::grant_admin" && l.sender === cinfo.council);
  rec("3.5", "de xuat lap cho cung dia chi: thuc thi lan 2 THAT BAI tren chuoi (da la admin), chuoi van chi co 1 grant_admin thanh cong", "2 lan thuc thi: [true,false]; vm_status nhac abort", `${JSON.stringify(gl.map((l) => l.success))}; vm="${gl[1]?.vm}"`, gl.length === 2 && gl[0].success === true && gl[1].success === false);
  rec("3.5b", "giao dien noi ro viec thuc thi that bai: thong diep doc duoc ('da la admin'), khong lo van ban tho", "co thong diep 'da la admin', khong chua 'Move abort'", `"${dupTxt.slice(0, 300)}"`, /đã là admin/i.test(dupTxt) && !/Move abort/.test(dupTxt));
  await inspect(R, "council-cap-admin-lan-2");

  // ============ (4) Admin duyet issuer ============
  step = "4-admin-A";
  await A.page.bringToFront(); await A.page.evaluate(() => window.dispatchEvent(new Event("focus"))); await sleep(2500);
  const hasAdminLink = await A.page.locator('a[href="/admin"]').count();
  rec("4.1", "A duoc cap admin, KHONG dang nhap lai van thay muc 'Quan tri' (dong bo vai tro khi lay lai tieu diem)", "co lien ket /admin trong thanh ben", `soLienKet=${hasAdminLink}`, hasAdminLink > 0);
  if (!hasAdminLink) await lockAndUnlock(A, "Admin A");
  await spaGo(A.page, "/admin?tab=cap-bang&muc=phe-duyet"); await sleep(1200); // vong 140: tab con Phe duyet moi
  const adminOk = await visible(A.page.getByText("Phê duyệt đơn vị cấp bằng").first(), 10000);
  rec("4.2", "admin vao duoc /admin tab 'Don vi cap bang'", "thay muc 'Phe duyet don vi cap bang'", `${adminOk}; url=${A.page.url().replace(UI, "")}`, adminOk);
  await inspect(A, "admin-cap-bang");
  await A.page.getByLabel(/Địa chỉ ví đơn vị/).fill(addrB);
  // 116 (A1): chung thu phe duyet bat buoc co ten don vi; nut ky tat khi thieu ten.
  const signBtn = A.page.getByRole("button", { name: "Ký và phê duyệt" });
  const noNameDisabled = await signBtn.isDisabled();
  await A.page.getByLabel("Tên đơn vị").fill("Trường Đại học Công nghệ (pha 1)");
  const enabledDefault = await signBtn.isEnabled();
  await A.page.getByLabel("Bằng cử nhân").uncheck();
  const disabledMask0 = await signBtn.isDisabled();
  const maskTxt = await A.page.getByText(/Quyền hiện tại:/).innerText();
  rec("4.3", "mask 0 thi nut 'Ky va phe duyet' tat", "mac dinh bat, bo het loai thi tat", `macDinh=${enabledDefault}; mask0Tat=${disabledMask0}; thieuTenTat=${noNameDisabled}; "${maskTxt}"`, enabledDefault && disabledMask0 && noNameDisabled);
  await inspect(A, "admin-mask-0");
  const delegBox = A.page.getByLabel(/Chứng chỉ uỷ quyền/);
  const delegDisabled = await delegBox.isDisabled();
  rec("4.4", "admin khong tich duoc bit uy quyen (chi root)", "o 'Chung chi uy quyen' bi khoa", `disabled=${delegDisabled}`, delegDisabled);
  await A.page.getByLabel("Bằng cử nhân").check(); await A.page.getByLabel("Bằng thạc sĩ").check();
  await signBtn.click();
  const approved = await visible(A.page.getByText("Đã phê duyệt đơn vị cấp bằng"), 40000);
  const nApp = await txCount("authority::approve_issuer", addrA);
  rec("4.5", "admin phe duyet issuer B (mask cu nhan+thac si)", "UI bao da phe duyet + 1 approve_issuer thanh cong tren fullnode gia", `ui=${approved}; tx=${nApp}`, approved && nApp === 1);
  await inspect(A, "admin-da-duyet-B");
  const infoB = await (await fetch(CHAIN + "/v1/view", { method: "POST", body: JSON.stringify({ function: `${process.env.CONTRACT_ADDRESS}::authority::get_role`, arguments: [addrB] }) })).json();
  rec("4.6", "fullnode gia: get_role(B) phan anh vc_type_mask=3, status=1, approved_by=A", "mask '3', status 1, approved_by A", JSON.stringify([infoB[0]?.vc_type_mask, infoB[0]?.status, infoB[0]?.approved_by]), infoB[0]?.vc_type_mask === "3" && infoB[0]?.status === 1 && BigInt(infoB[0]?.approved_by ?? 0) === BigInt(addrA));
  await spaGo(A.page, "/admin?tab=cap-bang"); await sleep(1500);
  const listed = await visible(A.page.getByText("Issuer B").first(), 8000);
  rec("4.7", "bang 'Don vi cap bang' liet ke B va 'dang hoat dong'", "thay 'Issuer B'", listed, listed);
  await inspect(A, "admin-bang-issuer");

  // ============ (5) Issuer B + holder H ============
  step = "5-issuer-B";
  await lockAndUnlock(B, "Issuer B");
  const bUrl = new URL(B.page.url()).pathname;
  rec("5.1", "B dang nhap lai sau khi duoc duyet -> vao /issuer", "URL /issuer", bUrl, bUrl === "/issuer");
  await inspect(B, "issuer-trang-chu");
  const bText = await bodyText(B.page);
  rec("5.2", "trang /issuer cua B khong co thong bao 'khong danh cho vai tro'", "khong co", /không dành cho vai trò/.test(bText), !/không dành cho vai trò/.test(bText));
  // ---- Vong 121: ho so DID khi duoc cap quyen. LUONG: duoc cap quyen -> banner -> tu ky update_did_document -> khoi "Ho so DID" doi chieu chuoi -> nguoi khac tra cuu.
  // Rao: (1) khong banner/khung khi DID da co hoso khop chuoi; (2) chi 1 giao dich, expected_version = 1; (3) moi truong quyen duoc trinh duyet doi chieu get_role (Khop chuoi), khong tin tai lieu.
  step = "5-ho-so-DID-B";
  const BANNER = "Hồ sơ DID chưa ghi quyền được cấp";
  const bannerB = await visible(B.page.getByText(BANNER), 15000);
  rec("5.2a", "B vua duoc cap quyen, DID chua co ho so: /issuer hien dai nhac", "co dong 'Ho so DID chua ghi quyen duoc cap'", bannerB, bannerB);
  await spaGo(B.page, "/account");
  const frameB = await visible(B.page.getByRole("heading", { name: "Cập nhật hồ sơ DID" }), 15000);
  const nameB = await B.page.getByLabel("Tên", { exact: true }).inputValue().catch(() => "");
  rec("5.2b", "/account: khung 'Cap nhat ho so DID' co o Ten dien san (khong rong)", "khung hien + ten khong rong", `khung=${frameB}; ten="${nameB}"`, frameB && nameB.trim().length > 0);
  await inspect(B, "account-khung-cap-nhat-ho-so");
  await B.page.getByRole("button", { name: "Cập nhật hồ sơ DID" }).click();
  const updated = await visible(B.page.getByText("Đã cập nhật hồ sơ DID"), 40000);
  const nUpd = await txCount("did_registry::update_did_document", addrB);
  const updTx = (await chainLog()).log.filter((l) => l.fn === "did_registry::update_did_document" && l.sender === addrB && l.success);
  const resolvedB = await (await fetch(CHAIN + "/v1/view", { method: "POST", body: JSON.stringify({ function: `${process.env.CONTRACT_ADDRESS}::did_registry::get_did_by_owner`, arguments: [addrB] }) })).json();
  rec("5.2c", "bam 'Cap nhat ho so DID': UI bao xong, dung 1 update_did_document thanh cong, expected_version=1, chuoi len version 2", "ui + 1 giao dich + expected '1' + version '2'", `ui=${updated}; tx=${nUpd}; expected=${JSON.stringify(updTx.map((l) => l.args?.[2]))}; version=${resolvedB[0]?.version}`, updated && nUpd === 1 && String(updTx[0]?.args?.[2]) === "1" && resolvedB[0]?.version === "2");
  await sleep(1500);
  const profText = await bodyText(B.page);
  const nMatch = (profText.match(/Khớp chuỗi/g) ?? []).length, nBad = (profText.match(/Không khớp chuỗi|Chưa kiểm được/g) ?? []).length;
  rec("5.2d", "khoi 'Ho so DID' o /account: 4 truong quyen (vai tro, cap boi, thoi diem, phien ban) deu 'Khop chuoi'", "tieu de + 4 nhan Khop chuoi + 0 nhan khac", `tieude=${/Hồ sơ DID\n/.test(profText)}; khop=${nMatch}; khac=${nBad}`, nMatch === 4 && nBad === 0);
  await inspect(B, "account-ho-so-khop-chuoi");
  const frameGone = !(await B.page.getByRole("heading", { name: "Cập nhật hồ sơ DID" }).isVisible().catch(() => false));
  await spaGo(B.page, "/issuer"); await sleep(2500);
  const bannerGone = !(await B.page.getByText(BANNER).isVisible().catch(() => false));
  rec("5.2e", "sau cap nhat: khung cap nhat va dai nhac /issuer bien mat (khong nhac lap)", "ca hai het", `khung=${!frameGone ? "con" : "het"}; dai=${!bannerGone ? "con" : "het"}`, frameGone && bannerGone);
  step = "5-tra-cuu-ho-so";
  await spaGo(H.page, "/");
  await H.page.getByPlaceholder("Dán liên kết hoặc mã cần tra").fill(`did:vnu:${addrB}`);
  await H.page.getByRole("button", { name: "Kiểm tra", exact: true }).click();
  const lookedUp = await visible(H.page.getByRole("heading", { name: "Hồ sơ DID" }), 20000);
  await sleep(2000);
  const lk = await bodyText(H.page);
  const lkMatch = (lk.match(/Khớp chuỗi/g) ?? []).length;
  rec("5.2f", "nguoi khac (H) tra cuu DID cua B o trang chu: thay khoi 'Ho so DID' va tu doi chieu chuoi (4 Khop chuoi)", "khoi hien + 4 Khop chuoi", `khoi=${lookedUp}; khop=${lkMatch}`, lookedUp && lkMatch === 4);
  await inspect(H, "tra-cuu-ho-so-DID");
  // 123 (p1/p2): quyen tren chuoi doi SAU khi ho so da ghi (get_role tra version + 1). LUONG: nguoi tra cuu thay dung 1 truong "Khong khop chuoi" (phien ban quyen),
  // 3 truong con lai van "Khop chuoi"; chu DID thay lai dai nhac cap nhat. Rao: DidProfileView doi chieu get_role that (khong luon 'Khop'); needsProfileUpdate/ProfileUpdateBanner.
  // Cac truy van doi chieu co staleTime 10 s nen cho 11 s truoc khi mo lai. Gia tri doc lap: skew=1 chi doi phien ban => dung 1 nhan lech, 3 nhan khop.
  const ctl = async (o) => (await fetch(CHAIN + "/v1/__ctl", { method: "POST", body: JSON.stringify(o) })).json();
  await ctl({ roleVersionSkew: 1 });
  await sleep(11000);
  await spaGo(H.page, "/issuer"); await sleep(500); // roi trang chu de khoi 'Ho so DID' go ra roi gan lai: truy van doi chieu (staleTime 10 s) moi duoc hoi lai
  await spaGo(H.page, "/");
  await H.page.getByPlaceholder("Dán liên kết hoặc mã cần tra").fill(`did:vnu:${addrB}`);
  await H.page.getByRole("button", { name: "Kiểm tra", exact: true }).click();
  const lookedUp2 = await visible(H.page.getByRole("heading", { name: "Hồ sơ DID" }), 20000);
  await sleep(2500);
  const lk2 = await bodyText(H.page);
  const lkBad = (lk2.match(/Không khớp chuỗi/g) ?? []).length; // regex "Khớp chuỗi" (K hoa) không trùng "Không khớp chuỗi"
  rec("5.2g", "chuoi doi quyen (get_role version+1): tra cuu DID cua B => dung 1 nhan 'Khong khop chuoi' (phien ban quyen), 3 nhan 'Khop chuoi'", "1 Khong khop + 3 Khop", `lech=${lkBad}; khop=${(lk2.match(/Khớp chuỗi/g) ?? []).length}; khoi=${lookedUp2}`, lookedUp2 && lkBad === 1 && (lk2.match(/Khớp chuỗi/g) ?? []).length === 3);
  await spaGo(B.page, "/account"); await sleep(500); await spaGo(B.page, "/issuer"); await sleep(3000);
  const bannerAgain = await visible(B.page.getByText(BANNER), 15000);
  rec("5.2h", "quyen tren chuoi doi sau khi ghi ho so: chu DID thay lai dai nhac /issuer", "dai nhac hien lai", bannerAgain, bannerAgain);
  await ctl({ roleVersionSkew: 0 });
  step = "5-holder-H";
  await spaGo(H.page, "/issuer");
  const prot = await visible(H.page.getByText("Trang này không dành cho vai trò của bạn"), 8000);
  rec("5.3", "holder H vao /issuer thay thong bao Protected", "Alert 'Trang nay khong danh cho vai tro cua ban'", prot, prot);
  await inspect(H, "issuer-bi-chan");
  await spaGo(H.page, "/admin"); await sleep(600);
  const prot2 = await visible(H.page.getByText("Trang này không dành cho vai trò của bạn"), 5000);
  rec("5.4", "holder H vao /admin cung bi chan", "Alert Protected", prot2, prot2);
  await inspect(H, "admin-bi-chan");
  // cac trang con lai de kiem tra cuon ngang
  for (const [who, a, p, n] of [["A", A, "/holder", "holder-A"], ["B", B, "/holder", "holder-B"], ["H", H, "/verifier", "verifier-H"], ["R", R, "/admin", "admin-R"], ["R", R, "/account", "account-R"]]) { step = "6-quet-" + n; await spaGo(a.page, p); await sleep(900); await inspect(a, n); }

  // ============ tong hop ============
  const ext = findings.filter((f) => ["CHAM-CHUOI-THAT", "REQUEST-RA-NGOAI"].includes(f.kind));
  rec("X.1", "khong request nao toi movementnetwork.xyz | aptoslabs.com / ngoai localhost", "0", ext.length ? ext.map((f) => f.text).join(" ; ") : "0", ext.length === 0);
  const jsErr = findings.filter((f) => ["console.error", "pageerror", "requestfailed"].includes(f.kind));
  rec("X.2", "khong co console.error/pageerror/requestfailed", "0", jsErr.length ? jsErr.map((f) => f.text).join(" ; ") : "0", jsErr.length === 0);
  const http = findings.filter((f) => /^http\d/.test(f.kind));
  rec("X.3", "khong co HTTP >=400 bat ngo", "0", http.length ? http.map((f) => f.kind + " " + f.text).join(" ; ") : "0", http.length === 0);
  const ovf = mobile.filter((m) => m.px > 0);
  rec("X.4", `khong cuon ngang o 390x844 (${mobile.length} trang da vao)`, "0 trang", ovf.length ? ovf.map((m) => `${m.who}:${m.url}+${m.px}px`).join(" ; ") : "0", ovf.length === 0);
  const txt = findings.filter((f) => ["van-ban-loi", "nut-ket-disabled"].includes(f.kind));
  rec("X.5", "khong lo van ban loi tho / nut ket disabled tren man hinh", "0", txt.length ? txt.map((f) => f.kind + ": " + f.text).join(" ; ") : "0", txt.length === 0);
} catch (e) {
  rec("FATAL", "kich ban bi ngat giua chung", "chay het", `${step}: ${e.message}`.split("\n")[0], false);
  console.error(e);
  for (const a of [A, B, H, R]) if (a) await a.page.screenshot({ path: path.join(OUT, `FATAL-${a.who}.png`), fullPage: true }).catch(() => {});
} finally {
  const final = await chainLog().catch(() => null);
  const ok = cases.filter((c) => c.ok).length;
  fs.writeFileSync(path.join(OUT, "report-phase1.json"), JSON.stringify({ summary: `${ok}/${cases.length} dat`, cases, findings, expected4xx: expected, navigationNoiseFiltered: noise, mobile, mockUnsupported: final?.unsupported ?? null, txLog: final?.log ?? null }, null, 2));
  console.log(`\n${ok}/${cases.length} dat`);
  await browser.close();
  process.exitCode = 0; // ca hong la ket qua, khong phai loi chay
}
