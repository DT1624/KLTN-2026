// Chụp ảnh giao diện cho khoá luận (bản v3): két văn bằng của người học và biên bản xác minh trong trình duyệt.
// Môi trường KIỂM THỬ: dịch vụ Go (:4001, VERIFY_ONCHAIN=false, CSDL riêng) + vite (:5173). Không ghi gì lên chuỗi:
// mọi yêu cầu tới movementnetwork.xyz bị chặn; riêng POST /view được trả lời bởi một NÚT ĐẦY ĐỦ GIẢ khớp dữ liệu
// kiểm thử (gốc tồn tại, đúng đơn vị cấp; bit trạng thái 0; DID và đơn vị đang hoạt động), để bộ xác minh trong
// trình duyệt có câu trả lời. Chú thích ảnh trong báo cáo phải ghi rõ điều này.
//
//   PLAYWRIGHT_CORE=<.../playwright-core/index.mjs> SHOT_DIR=<thư mục> node frontend/scripts/thesis-shots.mjs
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const { chromium } = await import(pathToFileURL(path.resolve(process.env.PLAYWRIGHT_CORE)).href);
const BASE = process.env.BASE ?? "http://localhost:5173";
const OUT = path.resolve(process.env.SHOT_DIR ?? path.join(os.tmpdir(), "thesis-shots"));
fs.mkdirSync(OUT, { recursive: true });
const PASS = "Vnu-Trust!2026-xyz9";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const chrome = () => {
  const root = path.join(os.homedir(), ".cache", "ms-playwright");
  const d = fs.readdirSync(root).find((x) => x.startsWith("chromium_headless_shell-"));
  return path.join(root, d, "chrome-headless-shell-linux64", "chrome-headless-shell");
};
const S = {};

async function fakeNode(route) {
  const req = route.request();
  if (req.method() === "POST" && /\/v1\/view$/.test(req.url())) {
    const fn = (req.postDataJSON()?.function ?? "").split("::").pop();
    const body = {
      get_root: [true, S.issuer ?? "0x0", "1", "1", String(Math.floor(Date.now() / 1000) - 600), false, "0"],
      get_status: [true, false, false],
      has_active_did: [true],
      is_active_issuer: [true],
    }[fn];
    if (body) return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
  }
  return route.abort();
}
async function newCtx(browser, vp = { width: 1280, height: 860 }) {
  const ctx = await browser.newContext({ viewport: vp, locale: "vi-VN" });
  await ctx.addInitScript(() => { try { localStorage.setItem("vnu_trust_backend", "go"); } catch { /* */ } });
  await ctx.route(/movementnetwork\.xyz/, fakeNode);
  const page = await ctx.newPage();
  page.on("dialog", (d) => d.accept());
  page.on("pageerror", (e) => console.log("  pageerror:", String(e.message).slice(0, 200)));
  return page;
}
const shot = async (p, name) => { await sleep(600); await p.screenshot({ path: path.join(OUT, name + ".png"), fullPage: true }); console.log("  ảnh", name); };
async function spa(page, u) {
  await page.evaluate((x) => { history.pushState({}, "", x); window.dispatchEvent(new PopStateEvent("popstate")); }, u);
  await page.waitForLoadState("networkidle").catch(() => {}); await sleep(500);
}
async function onboard(page, role, label) {
  await page.goto(BASE + "/wallet", { waitUntil: "networkidle" });
  await page.getByRole("tab", { name: "Tạo ví mới" }).click();
  await page.getByRole("radio", { name: new RegExp(role) }).check();
  await page.getByLabel("Tên hiển thị").fill(label);
  await page.getByLabel("Mật khẩu ví", { exact: true }).fill(PASS);
  await page.getByLabel("Nhập lại mật khẩu").fill(PASS);
  await page.getByRole("button", { name: "Tạo ví", exact: true }).click();
  await page.getByText("Chép 12 từ này ra giấy ngay bây giờ").waitFor({ timeout: 30000 });
  await page.getByRole("button", { name: "Bấm để hiện 12 từ" }).click();
  const words = await page.locator("ol.sheet li span.font-semibold").allTextContents();
  await page.getByRole("button", { name: "Tôi đã chép xong" }).click();
  await page.getByText("Xác nhận bạn đã chép đúng").waitFor();
  for (const l of await page.locator('label[for^="w"]').all()) {
    const id = await l.getAttribute("for"); await page.locator("#" + id).fill(words[Number(id.slice(1))]);
  }
  await page.getByRole("button", { name: "Xác nhận và vào hệ thống" }).click();
  await page.waitForURL((u) => !/\/wallet/.test(u.pathname), { timeout: 30000 });
  await spa(page, "/account");
  await page.getByRole("heading", { name: "Tài khoản", exact: true }).waitFor();
  await page.getByRole("button", { name: "Ký và đăng ký DID" }).click();
  await page.getByText("Đã đăng ký DID").first().waitFor({ timeout: 40000 });
  await sleep(500);
  const titles = await page.locator("span.hex[title]").evaluateAll((els) => els.map((e) => e.getAttribute("title")));
  return { address: titles.find((t) => /^0x[0-9a-f]{64}$/i.test(t)), did: titles.find((t) => t?.startsWith("did:")) };
}

const browser = await chromium.launch({ executablePath: chrome(), headless: true, args: ["--no-sandbox"] });
try {
  const iss = await newCtx(browser); const hol = await newCtx(browser); const ver = await newCtx(browser);
  const I = await onboard(iss, "Đơn vị cấp bằng", "Trường ĐH Công nghệ"); S.issuer = I.address;
  const H = await onboard(hol, "Người học", "Nguyễn Văn An");
  console.log("  issuer", I.address.slice(0, 10), "holder", H.address.slice(0, 10));

  await spa(iss, "/issuer");
  await iss.getByRole("tab", { name: "Cấp văn bằng mới" }).click().catch(() => {});
  await iss.getByLabel(/^Địa chỉ ví người nhận/).first().fill(H.address);
  await iss.getByLabel(/^DID người nhận/).first().fill(H.did);
  for (const [lab, v] of [["Họ và tên", "Nguyễn Văn An"], ["Mã sinh viên", "22028334"], ["Ngành", "Khoa học Máy tính"],
    ["Khoa hoặc trường", "Trường Đại học Công nghệ"], ["Năm tốt nghiệp", "2026"], ["Xếp loại", "Giỏi"]]) {
    await iss.getByLabel(new RegExp("^" + lab)).first().fill(v);
  }
  await iss.getByLabel(/^Ngày sinh/).first().fill("2004-05-17");
  await iss.getByRole("button", { name: /^Ký và cấp 1 văn bằng/ }).click();
  await iss.getByText(/Đã cấp|đã cấp/).first().waitFor({ timeout: 60000 });
  await shot(iss, "issuer-da-cap");

  await spa(hol, "/account"); await spa(hol, "/holder");
  await hol.getByRole("heading", { name: "Văn bằng của tôi" }).waitFor();
  for (let i = 0; i < 6 && !(await hol.locator("article.sheet").count()); i++) {
    await hol.getByRole("button", { name: /Kiểm tra hộp thư ngay/ }).click().catch(() => {}); await sleep(3000);
  }
  await hol.locator("article.sheet").first().waitFor({ timeout: 30000 });
  await sleep(2500);
  await shot(hol, "holder-ket");
  await hol.locator('article.sheet input[type="checkbox"]').first().check();
  await hol.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
  await hol.getByText(/Liên kết đã sẵn sàng|sẵn sàng/).first().waitFor({ timeout: 30000 });
  const link = await hol.locator('[title*="/verify/"]').first().getAttribute("title");
  console.log("  link", link?.slice(0, 60));

  await ver.goto(link, { waitUntil: "networkidle" });
  const btn = ver.getByRole("button", { name: "Xác minh", exact: true });
  if (await btn.isEnabled().catch(() => false)) await btn.click();
  await ver.getByText(/hợp lệ|Hợp lệ/).first().waitFor({ timeout: 40000 }).catch(() => {});
  await sleep(3500);
  await shot(ver, "verify-ket-qua");
} finally {
  await browser.close();
}
