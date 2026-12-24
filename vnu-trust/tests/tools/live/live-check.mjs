// Kiem he thong da chay bang trinh duyet (chi doc: khong giao dich chuoi, khong faucet).
// Chay: node tests/tools/live/live-check.mjs   (env: UI_LIVE, SHOT_DIR, LIVE_HOME, STEPS=1,2,3,4,5)
// MAC DINH LA LOCAL (giao dien :5173, dich vu :4001, vi thu o ~/.vnu-trust-dev sau eval/live/dev-flow.mjs --go): doi bang env.
// Kiem he thong that: UI_LIVE=https://vnu-trust.vercel.app LIVE_HOME=~/.vnu-trust-prod-9ef9 ACTIVE_HOLDER=... ISSUERS=... (cac vi cua
// production co ten rieng, xem wallets.json). Anh luu o SHOT_DIR (mac dinh thu muc tam, KHONG ghi de anh khoa luan).
// Vi thu: $LIVE_HOME/wallets.json, nhap bang "Tu khoa rieng" (khoa khong in ra log/anh: o nhap type=password,
// anh chi chup sau khi da vao ung dung; lien ket chia se (chua khoa #k=) va QR bi che truoc khi chup).
// Doi chieu v3 (voi ban v2): get_status_list / get_root_indices / get_status khong con duoc verify goi; moi lan xac minh phai
// la get_verify_bundle_multi (xem hang 2.idx, 2.views).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
const { chromium } = createRequire(new URL("../../e2e-ui/package.json", import.meta.url))("playwright-core"); // playwright-core nam o tests/e2e-ui/node_modules
import { findChrome, openPassed, readGroups, discloseAll } from "../../e2e-ui/lib.mjs";

const UI = process.env.UI_LIVE ?? "http://localhost:5173";
const API = process.env.API_LIVE ?? "http://localhost:4001/api";
const SHOT = process.env.SHOT_DIR ?? path.join(os.tmpdir(), "vnu-live-check-shots");
// Dia chi nut chuoi de dem view / chan giao dich / gia lap chuoi khong tra loi: testnet cong khai hoac nut tren may (mac dinh localnet :18080)
const CHAIN_RE = new RegExp(process.env.CHAIN_RE ?? "movementnetwork\\.xyz|aptoslabs\\.com|127\\.0\\.0\\.1:\\d+/v1");
const PASS = "Live-Check!2026-xyz9"; // mat khau ephemeral cua keystore trong ho so trinh duyet tam, khong phai bi mat
const W = JSON.parse(fs.readFileSync(path.join(process.env.LIVE_HOME ?? path.join(os.homedir(), ".vnu-trust-dev"), "wallets.json"), "utf8"));
const WS = (n) => Object.keys(W).find((k) => k.endsWith("-" + n) || k === n);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
fs.mkdirSync(SHOT, { recursive: true });

const rows = []; const issues = []; const shots = [];
const chainViews = {}; // ten view -> so lan
let curStep = "";
function row(id, desc, ok, ms, note = "") { rows.push({ id, desc, ok, ms, note }); console.log(`${ok ? "DAT " : "HONG"} ${id} ${desc} (${ms} ms) ${note}`); }
function issue(kind, text) { const k = `${curStep}|${kind}|${text}`; if (!issues.some((i) => i.k === k)) { issues.push({ k, step: curStep, kind, text }); console.log("  !", kind, text.slice(0, 200)); } }

async function mask(page) {
  await page.addStyleTag({ content: `img[alt*="QR"]{visibility:hidden!important}` }).catch(() => {});
  await page.evaluate(() => {
    for (const i of document.querySelectorAll("input")) if (i.type === "password" || /#k=/.test(i.value)) i.style.cssText += ";-webkit-text-security:disc";
    for (const el of document.querySelectorAll("body *")) {
      if (el.children.length === 0 && /#k=|ackSecret|eyJ[A-Za-z0-9_-]{20,}/.test(el.textContent ?? "")) el.style.visibility = "hidden";
    }
  }).catch(() => {});
}
async function shot(page, name, o = {}) {
  await sleep(o.wait ?? 600); await mask(page);
  const f = path.join(SHOT, name);
  // Anh khong qua dai: chup vung <main>, cao toi da ~1,6 lan khung nhin (trang xac minh: phan dau gom ket luan va ba nhom kiem).
  await page.evaluate(() => window.scrollTo(0, 0)).catch(() => {});
  const vh = page.viewportSize()?.height ?? 900, vw = page.viewportSize()?.width ?? 1440;
  const box = await page.locator("main").first().boundingBox().catch(() => null);
  if (box && box.width > 0 && box.height > 0) {
    const clip = { x: Math.max(0, box.x), y: Math.max(0, box.y), width: Math.min(box.width, vw), height: Math.min(box.height, Math.round(vh * 1.6)) };
    await page.screenshot({ path: f, fullPage: true, clip });
  } else {
    await page.screenshot({ path: f });
  }
  shots.push(name); console.log("  anh", name);
}

async function newCtx(browser, opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, locale: "vi-VN" });
  const page = await ctx.newPage();
  page.on("dialog", (d) => d.accept());
  page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) issue("console.error", m.text()); });
  page.on("pageerror", (e) => issue("pageerror", e.message));
  page.on("response", (r) => {
    const s = r.status(), u = r.url();
    if (/\/api\/(auth|did)/.test(u) || s >= 400) {
      if (s >= 400 && !(opts.expect4xx ?? []).some((re) => re.test(`${r.request().method()} ${u}`))) {
        if (CHAIN_RE.test(u) && s === 404) return; // tai khoan/tai nguyen chua co tren chuoi: binh thuong
        issue("http" + s, `${r.request().method()} ${u.replace(/0x[0-9a-f]{40,}/g, "0x..").slice(0, 160)}`);
      }
    }
  });
  page.on("request", (r) => {
    if (CHAIN_RE.test(r.url()) && r.method() === "POST" && /\/view$/.test(r.url())) {
      try { const fn = JSON.parse(r.postData() ?? "{}").function?.split("::").pop(); chainViews[fn] = (chainViews[fn] ?? 0) + 1; } catch { /* bo qua */ }
    }
    if (CHAIN_RE.test(r.url()) && r.method() === "POST" && /\/transactions/.test(r.url())) issue("GIAO-DICH-CHUOI", r.url()); // phai khong bao gio xay ra
  });
  return { ctx, page };
}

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

const want = new Set((process.env.STEPS ?? "1,2,3,4,5").split(","));
const t = () => Math.round(performance.now()); // dong ho don dieu (dong ho he thong WSL tung nhay)
const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
let shareLink = null;
try {
  // ---------------------------------------------------------------- B1
  if (want.has("1")) {
    curStep = "B1";
    const { ctx, page } = await newCtx(browser);
    for (const [p, name, sel, shotName] of [["/", "Trang chu", /Văn bằng số|VNU-Trust/, "ui-01-home.png"], ["/verify", "/verify", /Xác minh văn bằng/, null], ["/wallet", "/wallet", /Ví của bạn/, null]]) {
      const t0 = t(); let ok = false, note = "";
      try { const r = await page.goto(UI + p, { waitUntil: "networkidle" }); ok = r.status() === 200 && (await page.getByText(sel).first().isVisible()); note = `http ${r.status()}`; } catch (e) { note = e.message.split("\n")[0]; }
      row("1." + name, `${name} tai duoc`, ok, t() - t0, note);
      if (shotName) await shot(page, shotName);
      if (p === "/wallet") await shot(page, "ui-02-wallet.png");
    }
    await ctx.close();
  }

  // ---------------------------------------------------------------- B2 (holder, VC con hieu luc) + B4 (chuoi khong tra loi)
  const ACTIVE_HOLDER = process.env.ACTIVE_HOLDER ?? WS("holder"); // dev-holder: co VC con hieu luc sau dev-flow (lo 3: chi so 1, 2)
  if (want.has("2") || want.has("4")) {
    curStep = "B2";
    const { ctx, page } = await newCtx(browser);
    try {
      let t0 = t(); await login(page, ACTIVE_HOLDER); row("2.login", "nhap vi holder (khoa rieng) + dang nhap ky nonce", true, t() - t0);
      t0 = t(); await openHolder(page);
      const head = await page.getByText(/văn bằng trên thiết bị này/).first().innerText();
      const nAct = Number(head.match(/(\d+) còn hiệu lực/)?.[1] ?? 0);
      row("2.vault", "ket van bang hien thi van bang", /^\d+ văn bằng/.test(head) && nAct > 0, t() - t0, head);
      {
        const nCards = await page.locator("main article").count();
        const pg = await page.evaluate(() => (document.body.innerText.match(/Trang \d+\/\d+/) ?? [""])[0]);
        row("6.vault-pager", "ket: <= 12 the va co 'Trang 1/N'", nCards > 0 && nCards <= 12 && /^Trang 1\/\d+$/.test(pg), 0, `${nCards} the; ${pg}`);
      }
      await shot(page, "ui-03-vault.png");
      // chon 1 van bang con hieu luc -> tao lien ket (POST may chu, khong giao dich)
      t0 = t();
      const cb = page.locator('article:has-text("Đang hiệu lực"), article:has-text("Còn hiệu lực")').locator('input[type=checkbox]:not([disabled])').first();
      await cb.check();
      if (process.env.SHARE_TTL) await page.selectOption("#ttl", process.env.SHARE_TTL); // thoi han lien ket (giay), mac dinh cua giao dien la 1 gio
      await discloseAll(page);
      await page.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
      await page.getByRole("heading", { name: "Liên kết đã sẵn sàng" }).waitFor({ timeout: 60000 });
      shareLink = await page.getByLabel("Liên kết chia sẻ").inputValue(); // từ commit 3bd54e7 liên kết nằm trong ô nhập (readOnly), không còn là văn bản
      if (want.has("2")) {
        // Luồng QR: nút "Tải mã QR" -> PNG -> jsQR giải mã -> đúng liên kết
        t0 = t(); let qrOk = false, qrNote = "";
        try {
          const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 20000 }), page.getByRole("link", { name: "Tải mã QR" }).click()]);
          const name = dl.suggestedFilename(); const fp = path.join(os.tmpdir(), "qr-live-" + name); await dl.saveAs(fp);
          const { createRequire } = await import("node:module");
          const rq = createRequire("/home/tad/KLTN/vnu-trust/frontend/package.json");
          const { PNG } = rq("pngjs"); const jsQR = rq("jsqr");
          const png = PNG.sync.read(fs.readFileSync(fp));
          const res = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
          qrOk = !!res && res.data === shareLink && /^vnu-trust-share-[A-Za-z0-9._-]+\.png$/.test(name);
          qrNote = `${name} ${png.width}x${png.height} khop=${res?.data === shareLink}`;
          fs.unlinkSync(fp);
        } catch (e) { qrNote = e.message.split("\n")[0]; }
        row("2.qr", "tai ma QR (PNG), jsQR giai ma ra dung lien ket", qrOk, t() - t0, qrNote);
        try { fs.writeFileSync(path.join(os.tmpdir(), "live-share-link.txt"), shareLink, { mode: 0o600 }); } catch { /* bo qua */ }
      }
      row("2.present", "tao ban trinh bay (lien ket chia se)", !!shareLink, t() - t0);
      await shot(page, "ui-04-present.png");
      if (want.has("2") && shareLink) {
        for (const k of Object.keys(chainViews)) delete chainViews[k];
        const v = await newCtx(browser); curStep = "B2v";
        t0 = t();
        await v.page.goto(shareLink, { waitUntil: "networkidle" });
        await v.page.getByRole("button", { name: "Xác minh", exact: true }).click();
        const hv = v.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
        await hv.first().waitFor({ timeout: 90000 }).catch(async (e) => { console.log("  DEBUG url=", v.page.url().replace(/#.*/, "#..."), "body=", (await v.page.evaluate(() => document.body.innerText)).slice(0, 700)); throw e; });
        const verdict = (await hv.first().innerText()).trim();
        const groups = await readGroups(v.page);
        const allOk = Object.keys(groups).length === 3 && Object.values(groups).every((x) => x === "Đạt");
        row("2.verify", "xac minh: ba nhom xanh", /thật/.test(verdict) && allOk, t() - t0, `${verdict} ${JSON.stringify(groups)}`);
        await openPassed(v.page); // 117: moi phep nam trong <details> "Xem chi tiet phep kiem"
        const vbody = await v.page.evaluate(() => document.body.innerText);
        // v3: chi so thuoc lo da neo duoc doc trong goi gon (get_verify_bundle_multi), khong con get_root_indices
        row("2.idx", "co phep 'Chi so trang thai hop le' (nhom hieu luc) va dat; chuoi duoc hoi get_verify_bundle_multi, khong get_root_indices", /Chỉ số trạng thái hợp lệ/.test(vbody) && (chainViews.get_verify_bundle_multi ?? 0) > 0 && !chainViews.get_root_indices, 0, `get_verify_bundle_multi=${chainViews.get_verify_bundle_multi ?? 0}; get_root_indices=${chainViews.get_root_indices ?? 0}`);
        // v3: khong con ham doc le cua v2 (get_status, get_status_list 16 KB, snapshot); do tren trang chia se cua dung mot ban trinh bay
        const OLD_VIEWS = ["get_status", "get_status_list", "get_root_indices", "get_issuer_snapshot", "get_batch_snapshot", "get_verify_bundle"];
        row("2.views", "chuoi: goi get_verify_bundle_multi, KHONG con ham doc le cua v2", (chainViews.get_verify_bundle_multi ?? 0) > 0 && OLD_VIEWS.every((f) => !chainViews[f]), 0, JSON.stringify(chainViews));
        {
          const d = await v.page.evaluate(() => {
            const txt = document.body.innerText;
            const items = [...document.querySelectorAll("li.grid")].filter((li) => li.querySelector("p.font-semibold"));
            const cls = (li) => [...li.querySelectorAll("span")].filter((x) => x.textContent.trim() === "Đạt").map((x) => x.className);
            const adv = items.find((li) => /\(tham khảo\)/.test(li.innerText) && /Đạt/.test(li.innerText));
            const req = items.find((li) => !/\(tham khảo\)/.test(li.innerText) && /Đạt/.test(li.innerText));
            return { thamKhao: /\(tham khảo\)/.test(txt), canhBao: /\(cảnh báo\)/.test(txt), neo: /Neo lúc [^;]+; khi đó đơn vị có quyền cấp loại/.test(txt), advCls: adv ? cls(adv) : null, reqCls: req ? cls(req) : null };
          });
          const same = d.advCls && d.reqCls && d.advCls.length && JSON.stringify(d.advCls[0]) === JSON.stringify(d.reqCls[0]);
          row("6.verify-ui", "xac minh: co '(tham khao)', khong '(canh bao)', chip Dat tham khao cung mau, co dong 'Neo luc'", d.thamKhao && !d.canhBao && d.neo && !!same, 0, JSON.stringify(d));
        }
        await shot(v.page, "ui-05-verify-ok.png", { full: true });
        // Vong 98: lan "nong" = tai lai cung trang trong cung ngu canh (bo nho dem trinh duyet da co JS/CSS), roi xac minh lai.
        {
          const t1 = t();
          await v.page.reload({ waitUntil: "networkidle" });
          await v.page.getByRole("button", { name: "Xác minh", exact: true }).click();
          const hw = v.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
          await hw.first().waitFor({ timeout: 90000 });
          const vw = (await hw.first().innerText()).trim();
          row("2.verify-warm", "xac minh lan nong (tai lai trang, cung ngu canh)", /thật/.test(vw), t() - t1, vw);
        }
        await v.ctx.close(); curStep = "B2";
      }
      // B4: chuoi khong tra loi
      if (want.has("4") && shareLink) {
        curStep = "B4";
        const d = await newCtx(browser, { expect4xx: [/./] });
        await d.ctx.route(CHAIN_RE, (r) => r.abort("connectionrefused"));
        await d.page.goto(shareLink, { waitUntil: "networkidle" });
        t0 = t();
        await d.page.getByRole("button", { name: "Xác minh", exact: true }).click();
        const hv = d.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
        const got = await hv.first().waitFor({ timeout: 30000 }).then(() => true, () => false);
        const dt = t() - t0; const verdict = got ? (await hv.first().innerText()).trim() : "(khong co ket luan)";
        const body = await d.page.evaluate(() => document.body.innerText);
        const hasMsg = /không (trả lời|kết nối|đọc được)|chưa (kiểm|đối chiếu)|không phải là đạt|Không kiểm được/i.test(body);
        row("4.chain-down", "chuoi khong tra loi => KHONG dat + thong bao <= 10 s", got && !/Văn bằng thật|đều thật/.test(verdict) && dt <= 10000, dt, `${verdict}; thongBao=${hasMsg}`);
        await shot(d.page, "ui-07-verify-chain-down.png", { full: true });
        await d.ctx.close(); curStep = "B2";
      }
      // B3: van bang da thu hoi - trong ket cua chinh holder nay (co VC revoked) + man hinh co the chia se cuong buc
      if (want.has("3")) {
        curStep = "B3";
        const revN = await page.locator('article:has-text("Đã thu hồi")').count();
        row("3.vault-revoked", "ket hien huy hieu 'Da thu hoi' (doc live get_status_list)", revN > 0, 0, `${revN} van bang`);
      }
    } catch (e) { row("2.ERR", "ngat quang", false, 0, e.message.split("\n")[0]); }
    await ctx.close();
  }

  // ---------------------------------------------------------------- B3: van bang bi thu hoi (r11 h1): tao lien ket cuong buc, xac minh
  if (want.has("3")) {
    curStep = "B3";
    const rh = process.env.REVOKED_HOLDER ?? WS("holder"); // dev-holder cung giu van bang da thu hoi (lo 3 chi so 0, lo lon da thu hoi goc)
    const { ctx, page } = await newCtx(browser);
    try {
      await login(page, rh); await openHolder(page);
      const head = await page.getByText(/văn bằng trên thiết bị này/).first().innerText();
      const revN = await page.locator('article:has-text("Đã thu hồi")').count();
      row("3.vault", `ket cua ${rh.split("-").slice(-2).join("-")}: van bang bi thu hoi hien dung`, revN > 0, 0, `${head}; ${revN} huy hieu Da thu hoi`);
      await shot(page, "ui-06a-vault-revoked.png");
      // UI chan chon van bang khong con hieu luc; de kiem tuyen /verify voi VC da thu hoi, go thuoc tinh disabled cua o chon (chi o trinh duyet kiem thu)
      const art = page.locator('article:has-text("Đã thu hồi")').first();
      await art.locator('input[type=checkbox]').evaluate((el) => { el.disabled = false; });
      await art.locator('input[type=checkbox]').check();
      if (process.env.SHARE_TTL) await page.selectOption("#ttl", process.env.SHARE_TTL); // thoi han lien ket (giay), mac dinh cua giao dien la 1 gio
      await discloseAll(page);
      await page.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
      const ready = await page.getByRole("heading", { name: "Liên kết đã sẵn sàng" }).waitFor({ timeout: 60000 }).then(() => true, () => false);
      const link = ready ? await page.getByLabel("Liên kết chia sẻ").inputValue() : null;
      row("3.present", "tao lien ket cho VC da thu hoi (go disabled o kiem thu)", !!link, 0);
      if (link) { try { fs.writeFileSync(path.join(os.tmpdir(), "live-share-link-revoked.txt"), link, { mode: 0o600 }); } catch { /* bo qua */ } }
      if (link) {
        await sleep(30000); // de nut day cua fullnode cong khai nguoi (ket 222 VC vua doc het han muc)
        let v, verdict = "", body = "", t0 = t();
        for (let attempt = 1; attempt <= 3; attempt++) {
          if (v) await v.ctx.close();
          v = await newCtx(browser); t0 = t();
          await v.page.goto(link, { waitUntil: "networkidle" });
          await v.page.getByRole("button", { name: "Xác minh", exact: true }).click();
          const hv = v.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
          await hv.first().waitFor({ timeout: 90000 });
          verdict = (await hv.first().innerText()).trim(); body = await v.page.evaluate(() => document.body.innerText);
          console.log("  lan", attempt, verdict);
          if (!/Chưa xác minh được đầy đủ/.test(verdict)) break;
          await sleep(30000);
        }
        row("3.verify", "xac minh VC da thu hoi => bao bi thu hoi", !/Văn bằng thật|đều thật/.test(verdict) && /thu hồi/i.test(body), t() - t0, verdict);
        await shot(v.page, "ui-06-verify-revoked.png", { full: true });
        await v.ctx.close();
      }
    } catch (e) { row("3.ERR", "ngat quang", false, 0, e.message.split("\n")[0]); }
    await ctx.close();
  }

  // ---------------------------------------------------------------- B5 issuer / admin / lich su
  if (want.has("5")) {
    curStep = "B5";
    const cands = (process.env.ISSUERS ?? "dev-issuer,dev-issuer-2").split(",").map(WS).filter(Boolean);
    let done = false;
    for (const iw of cands) {
      const { ctx, page } = await newCtx(browser);
      try {
        const t0 = t(); await login(page, iw);
        await page.goto(UI + "/issuer", { waitUntil: "networkidle" });
        const ok = await page.getByRole("heading", { name: "Cấp văn bằng" }).waitFor({ timeout: 30000 }).then(() => true, () => false);
        if (!ok) { console.log("  issuer", iw, "khong vao duoc /issuer:", page.url()); await ctx.close(); continue; }
        await page.getByRole("tab", { name: /Cấp văn bằng mới/ }).click(); await sleep(1500);
        const btn = await page.getByRole("button", { name: /^Ký và cấp \d+ văn bằng$/ }).count();
        row("5.issuer", `issuer (${iw.split("-").pop()}): trang cap lo hien thi (khong gui)`, true, t() - t0, `nut ky ton tai=${btn > 0} (khong bam)`);
        await shot(page, "ui-08-issuer-batch.png", { full: true }); done = true;
      } catch (e) { console.log("  issuer loi", iw, e.message.split("\n")[0]); }
      await ctx.close(); if (done) break;
    }
    if (!done) row("5.issuer", "issuer: trang cap lo hien thi", false, 0, "khong co vi issuer nao con quyen");
    // admin
    {
      const { ctx, page } = await newCtx(browser);
      try {
        const t0 = t(); await login(page, process.env.ADMIN_WALLET ?? WS("admin"));
        await page.goto(UI + "/admin", { waitUntil: "networkidle" });
        await page.getByRole("tab", { name: /Đơn vị cấp bằng/ }).click();
        for (let i = 0; i < 60; i++) { if (!(await page.getByText("Đang tải").count()) && (await page.locator("table tbody tr").count())) break; await sleep(1000); }
        await sleep(1000);
        const txt = await page.evaluate(() => document.body.innerText);
        const nRows = await page.locator("table tbody tr").count();
        row("5.admin", "admin: danh sach don vi cap bang hien thi", nRows > 0, t() - t0, `${nRows} dong`);
        await shot(page, "ui-09-admin-issuers.png", { full: true });
        await page.getByRole("tab", { name: /Nhật ký và truy vết/ }).click(); await sleep(2500);
        row("5.audit", "admin: tab Nhat ky va truy vet hien thi", await page.getByRole("tab", { name: /Nhật ký/ }).isVisible(), 0);
        await shot(page, "ui-10-history.png", { full: true });
      } catch (e) { row("5.admin", "admin ngat quang", false, 0, e.message.split("\n")[0]); }
      await ctx.close();
    }
  }
  if (want.has("6")) {
    curStep = "B6";
    const cands = (process.env.HISTORY_WALLETS ?? "").split(",").filter((k) => W[k]);
    let best = null;
    // Neu chua co vi nao du > 12 dong: dang nhap vi verifier dau tien va xac minh lai lien ket B2 (ghi ban ghi lich su vao CSDL, khong giao dich chuoi).
    const need = Number(process.env.HISTORY_FILL ?? 0);
    if (need > 0 && shareLink && cands[0]) {
      const { ctx, page } = await newCtx(browser, { expect4xx: [/./] });
      try {
        await login(page, cands[0]);
        page.on("response", (r) => { if (/\/verify\/share\//.test(r.url())) console.log("   net", r.request().method(), r.status(), r.url().replace(/share\/.*/, "share/..") + (/record/.test(r.url()) ? "record" : "")); });
        for (let i = 0; i < need; i++) {
          // dieu huong trong SPA (khong tai lai) de vi con mo khoa: chi khi do trang moi gui /record
          await page.evaluate((u) => { const x = new URL(u); history.pushState(null, "", x.pathname + x.search + x.hash); window.dispatchEvent(new PopStateEvent("popstate")); }, shareLink);
          await sleep(1500);
          await page.getByRole("checkbox", { name: /Gửi bản trình bày lên máy chủ/ }).check(); // moi ghi lich su khi bat tuy chon nay (du lieu thu)
          await page.getByRole("button", { name: "Xác minh", exact: true }).click();
          await page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ }).first().waitFor({ timeout: 90000 });
          console.log("  fill", i + 1, "/", need); await sleep(1500);
        }
      } catch (e) { console.log("  fill loi", e.message.split("\n")[0]); }
      await ctx.close();
    }
    for (const hw of cands) {
      const { ctx, page } = await newCtx(browser);
      try {
        await login(page, hw);
        await page.goto(UI + "/verifier", { waitUntil: "networkidle" });
        for (let i = 0; i < 40; i++) { if (!(await page.getByText("Đang tải").count())) break; await sleep(500); }
        await sleep(800);
        const n = await page.locator("table tbody tr").count();
        const pager = await page.getByRole("button", { name: /Trang sau/ }).count();
        console.log("  lich su", hw, n, "dong, pager", pager);
        if (!best || n > best.n) { if (best) await best.ctx.close(); best = { ctx, page, n, pager, hw }; } else await ctx.close();
        if (n >= 12 && pager) break;
      } catch (e) { console.log("  lich su loi", hw, e.message.split("\n")[0]); await ctx.close(); }
    }
    if (best) {
      row("6.history", "lich su xac minh: <= 12 dong va co Pager", best.n > 0 && best.n <= 12 && best.pager > 0, 0, `${best.n} dong; pager=${best.pager}; vi=${best.hw}`);
      await shot(best.page, "ui-11-verifier-history.png", { full: true });
      await best.ctx.close();
    } else row("6.history", "khong co vi", false, 0);
  }
} finally {
  await browser.close();
  fs.writeFileSync(path.join(os.tmpdir(), "live-check-last.json"), JSON.stringify({ rows, issues, shots, chainViews }, null, 1));
  console.log("\n== TONG KET ==");
  console.log(`${rows.filter((r) => r.ok).length}/${rows.length} dat; loi/nhieu: ${issues.length}; anh: ${shots.join(", ")}`);
  for (const i of issues) console.log(" !", i.step, i.kind, i.text.slice(0, 160));
  process.exitCode = rows.every((r) => r.ok) && !issues.some((i) => i.kind === "GIAO-DICH-CHUOI") ? 0 : 1;
}
