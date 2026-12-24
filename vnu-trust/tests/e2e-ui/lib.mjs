// Khung dung chung cho phase2.mjs (phase1.mjs giu ban rieng, khong refactor). Ghi nhan loi giao dien + chup anh + 390x844.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright-core";
import { PASS, COUNCIL_MNEMONICS, COUNCIL_ADDRESS, COUNCIL_THRESHOLD } from "../fakes/config.mjs";
export { COUNCIL_MNEMONICS, COUNCIL_ADDRESS, COUNCIL_THRESHOLD };

export const UI = process.env.UI_BASE ?? "http://localhost:4180";
export const CHAIN = process.env.CHAIN_BASE ?? "http://127.0.0.1:4189";
export const CONTRACT = process.env.CONTRACT_ADDRESS;
export const OUT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "out");
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function findChrome() {
  if (process.env.CHROME_PATH) return process.env.CHROME_PATH;
  const root = path.join(os.homedir(), ".cache", "ms-playwright");
  for (const d of fs.readdirSync(root).filter((x) => x.startsWith("chromium_headless_shell-"))) {
    const p = path.join(root, d, "chrome-headless-shell-linux64", "chrome-headless-shell");
    if (fs.existsSync(p)) return p;
  }
  throw new Error("Khong tim thay Chromium");
}

const BAD_TEXT = [
  [/Move abort/i, "van ban tho 'Move abort'"],
  [/\[object Object\]/, "[object Object]"],
  [/\bundefined\b/, "'undefined'"],
  [/\bNaN\b/, "'NaN'"],
  [/Failed to fetch|NetworkError|Unexpected token|SyntaxError/i, "loi trinh duyet tho"],
  [/\b(Unauthorized|Forbidden|Internal Server Error|Bad Request|Not Found)\b/, "tieng Anh lot"],
  [/\(0x[0-9a-f]{3,}\)/i, "ma hex chua dich"],
];
const INTENDED_4XX = [
  /^GET .*\/v1\/accounts\/0x[0-9a-f]+(\/balance\/.*)?$/,
  /^GET .*\/api\/did\/by-address\/0x[0-9a-f]+$/,
  /^GET .*\/api\/entities?\/.*$/,
];

/**
 * 05/12/2026: van bang moi ve nam o muc "Van bang cho nhan"; nguoi hoc xem truoc roi bam nhan. Bam "Nhan tat ca ..."
 * (hoac "Nhan vao ket" khi chi co 1 muc) cho toi khi het muc cho. Tra true khi het muc cho, false khi het gio
 * (vd. con muc khong dat kiem tra nen khong nhan duoc).
 */
export async function acceptPending(page, ms = 60000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if ((await page.getByText(/^Văn bằng chờ nhận \(\d+\)/).count()) === 0) return true;
    const all = page.getByRole("button", { name: /^Nhận tất cả văn bằng đạt kiểm tra \([1-9]/ });
    // 120: moi lan luu phai qua khung xac nhan ("Luu ... vao ket?" + "Xac nhan luu [N van bang]"); bam nut nhan roi bam xac nhan.
    const confirm = page.getByRole("button", { name: /^Xác nhận lưu( \d+ văn bằng)?$/ });
    // Nut co the bien mat giua count() va isEnabled() (dang nhan do): hoi co han ngan, coi la chua bam duoc, khong treo 30 s.
    const bamDuoc = async (l) => (await l.count()) > 0 && (await l.first().isEnabled({ timeout: 1000 }).catch(() => false));
    if (await bamDuoc(confirm)) { await confirm.first().click(); await sleep(1000); continue; }
    if (await bamDuoc(all)) { await all.click(); await sleep(500); continue; }
    const one = page.getByRole("button", { name: "Nhận vào két" });
    if (await bamDuoc(one)) { await one.first().click(); await sleep(500); continue; }
    await sleep(500);
  }
  return false;
}


// ---------------- Hoi dong qua GIAO DIEN (dung chung cho cac pha) ----------------
// councilCreate: thanh vien (trang `page`) mo /council?action=&args= (lien ket sau), bam "Ky va tao de xuat"; tra {seq}.
// councilExecute: thanh vien bam "Thuc thi" o de xuat #seq trong hang doi (thanh vien tu tinh 1 phieu theo THIET-KE-V3 muc 9).
// councilDo = tao -> (thanh vien `by` bo phieu qua cong dieu khien cua fullnode gia) -> thuc thi tren giao dien. Chi mo trang bang SPA (khong goi lai)
export const councilCall = async (o) => { const r = await fetch(CHAIN + "/v1/__council", { method: "POST", body: JSON.stringify(o) }); return { status: r.status, ...(await r.json()) }; };
export async function councilCreate(page, action, args, { timeout = 40000 } = {}) {
  const before = (await councilCall({ action: "info" })).next;
  // Council.tsx doc ?action=&args= MOT LAN luc gan trang (useState): roi sang trang khac truoc de gan lai
  await page.evaluate(() => { history.pushState({}, "", "/account"); window.dispatchEvent(new PopStateEvent("popstate")); });
  await sleep(500);
  await page.evaluate((x) => { history.pushState({}, "", x); window.dispatchEvent(new PopStateEvent("popstate")); },
    `/council?action=${action}&args=${encodeURIComponent(JSON.stringify(args))}`);
  const btn = page.getByRole("button", { name: "Ký và tạo đề xuất" });
  await btn.waitFor({ timeout: 15000 });
  await btn.click();
  const ok = await page.getByText("Đã tạo đề xuất").first().waitFor({ timeout }).then(() => true, () => false);
  const after = (await councilCall({ action: "info" })).next;
  return { ok, seq: before, created: after === before + 1 };
}
export async function councilExecute(page, seq, { timeout = 40000, okText = "Đã thực thi", vcIds } = {}) {
  await page.evaluate(() => { history.pushState({}, "", "/council?muc=cho"); window.dispatchEvent(new PopStateEvent("popstate")); });
  const card = page.locator("section.sheet", { has: page.getByRole("heading", { name: new RegExp(`^#${seq} ·`) }) });
  await card.waitFor({ timeout: 20000 });
  const b = card.getByRole("button", { name: "Thực thi", exact: true });
  for (let i = 0; i < 40 && !(await b.isEnabled().catch(() => false)); i++) await sleep(250);
  if (vcIds?.length) { const ta = card.locator(`#ids-${seq}`); if (await ta.count()) await ta.fill(vcIds.join(" ")); }
  await b.click();
  // Sau khi thuc thi, hang doi duoc lam moi: the de xuat bien mat (va khung ket qua cung mat neu hang doi rong). Thanh cong = thay thong bao HOAC the bien mat
  // trong khi KHONG co thong bao loi (role=alert). Chua co 'Da thuc thi' on dinh: ghi nhan san pham o bao cao.
  const t0 = Date.now();
  while (Date.now() - t0 < timeout) {
    if (await page.getByText(okText).first().isVisible().catch(() => false)) return true;
    if ((await card.count()) === 0) { const al = (await page.locator("[role=alert]").allInnerTexts().catch(() => [])).join(" "); return !/Không|lỗi|bị từ chối/i.test(al); }
    if (okText === "ZZZ-khong-co") { const al = (await page.locator("[role=alert]").allInnerTexts().catch(() => [])).join(" "); if (al.trim()) return false; }
    await sleep(300);
  }
  return false;
}
export async function councilDo(page, action, args, opts = {}) {
  const c = await councilCreate(page, action, args, opts);
  if (!c.ok || !c.created) return { ...c, executed: false };
  const ap = await councilCall({ action: "approve", sequence: c.seq, by: opts.by ?? 1 });
  if (ap.status !== 200) return { ...c, executed: false, approve: ap };
  const executed = await councilExecute(page, c.seq, opts);
  return { ...c, executed };
}


// Dien MOT dong nguoi nhan trong form cap lo (<= 12 dong: moi dong la mot fieldset "Nguoi nhan N"). v3: ma nganh 7 chu so + ten nganh (don vi chua lap danh muc
// => nhap tay), xep loai chon trong danh sach (select), nam tot nghiep KHONG dien san (hotfix 144).
export async function fillRecipientRow(page, i, kind, addr, name, o = {}) {
  const fs_ = page.locator("fieldset", { hasText: `Người nhận ${i + 1}` });
  const f = (label, v) => fs_.getByLabel(new RegExp("^" + label.replace(/[()]/g, "\\$&") + "(\\s|$)")).first().fill(v);
  await f("Địa chỉ ví người nhận", addr); await f("DID người nhận", `did:vnu:${addr}`); await f("Họ và tên", name);
  if (kind === "degree") {
    await f("Ngày sinh", o.dob ?? "2000-01-31"); await f("Mã sinh viên", o.studentId ?? "21020123");
    await f("Mã ngành", o.majorCode ?? "7480201"); await f("Ngành", o.major ?? "Công nghệ thông tin");
    await f("Khoa hoặc trường", "Trường Đại học Công nghệ"); await f("Năm tốt nghiệp", o.year ?? "2024");
    await fs_.locator("select").filter({ has: page.locator("option", { hasText: "Chọn xếp loại" }) }).first().selectOption({ label: o.classification ?? "Giỏi" });
  }
  if (kind === "transcript") { await f("Mã sinh viên", "21020123"); await f("Điểm trung bình (GPA)", o.gpa ?? "3.42"); await f("Tổng số tín chỉ", "136"); }
  if (kind === "micro") { await f("Tên chứng chỉ", "An toàn thông tin cơ bản"); await f("Kết quả", "Đạt"); }
}

export function createHarness(phase) {
  const H = { noise: [], cases: [], findings: [], expected: {}, mobile: [], step: "init", shotN: 0, allow: [] /* [{re, why}] 4xx/loi co chu y theo kich ban */ };
  H.rec = (id, desc, expect, actual, ok) => { H.cases.push({ id, desc, expect, actual: String(actual), ok: !!ok }); console.log(`${ok ? "DAT " : "HONG"} ${id} ${desc} -> ${String(actual).slice(0, 200)}`); };
  H.find = (kind, text, extra = {}) => {
    const f = { step: H.step, kind, text: String(text).slice(0, 500), ...extra };
    if (H.allow.some((a) => a.re.test(`${kind} ${f.text}`))) { H.expected[`${kind} ${f.text}`.slice(0, 160)] = (H.expected[`${kind} ${f.text}`.slice(0, 160)] ?? 0) + 1; return; }
    if (!H.findings.some((x) => x.kind === f.kind && x.text === f.text && x.url === f.url)) { H.findings.push(f); console.log(`  ! [${kind}] ${f.text}`); }
  };
  H.watch = (page, who) => {
    page.on("console", (m) => {
      if (m.type() !== "error") return;
      const t = m.text();
      if (/Failed to load resource/.test(t) && /\b[45]\d\d\b/.test(t)) return; // tinh theo phan hoi
      H.find("console.error", `[${who}] ${t}`, { url: m.location()?.url ?? "" });
    });
    page.on("pageerror", (e) => H.find("pageerror", `[${who}] ${e.message}`));
    // Tieu chi loc NHIEU (co kiem chung duoc; bang chung o lan chay 70.9: 5 GET /api/* cua trang V co loiSauNavMs=31-32 va
    // batDauSauNavMs=12-20, ngay sau page.goto): ERR_ABORTED chi bi coi la nhieu khi (1) KHONG phai yeu cau dieu huong,
    // (2) trang do vua gui yeu cau dieu huong cua khung chinh, va (3) loi den <= 500 ms sau yeu cau dieu huong do
    // (Chromium huy moi fetch dang bay khi tai lieu moi commit). Moi truong hop khac, ke ca ERR_ABORTED ngoai cua so nay,
    // van tinh la LOI. Cac yeu cau bi loc duoc ghi vao `navigationNoiseFiltered` trong bao cao de kiem toan.
    const NAV_WINDOW_MS = 500;
    const t0 = new WeakMap(); let navAt = 0;
    page.on("request", (r) => { t0.set(r, Date.now()); if (r.isNavigationRequest() && r.frame() === page.mainFrame()) navAt = Date.now(); });
    page.on("requestfailed", (r) => {
      const err = r.failure()?.errorText ?? "";
      if (/movementnetwork\.xyz|aptoslabs\.com/.test(r.url())) return;
      if (/net::ERR_ABORTED/.test(err) && !r.isNavigationRequest() && navAt && Date.now() - navAt <= NAV_WINDOW_MS) {
        H.noise.push({ who, method: r.method(), url: r.url(), startedAfterNavMs: (t0.get(r) ?? 0) - navAt, failedAfterNavMs: Date.now() - navAt }); return;
      }
      H.find("requestfailed", `[${who}] ${r.method()} ${r.url()} ${err}` + (/ERR_ABORTED/.test(err) ? ` (chan doan loc: nav=${!!navAt}, batDauSauNavMs=${navAt ? (t0.get(r) ?? 0) - navAt : "n/a"}, loiSauNavMs=${navAt ? Date.now() - navAt : "n/a"}, laYeuCauDieuHuong=${r.isNavigationRequest()})` : ""));
    });
    page.on("response", (r) => {
      const s = r.status(); if (s < 400) return;
      if (s === 401) { // 145.87: chan doan X2.3 - ghi Authorization (12 ky tu dau), than phan hoi, URL trang
        (async () => { try {
          const h = await r.request().allHeaders(); const au = h["authorization"];
          const body = (await r.text().catch(() => "?")).slice(0, 160);
          console.log(`[DIAG401] t=${new Date().toISOString()} who=${who} ${r.request().method()} ${r.url().replace(/0x[0-9a-f]{64}/g, "0x<addr>")} auth=${au ? "co:" + au.replace(/^Bearer /, "").slice(0, 12) : "KHONG"} page=${page.url()} body=${body}`);
        } catch (e) { console.log("[DIAG401] loi " + e.message); } })();
      }
      const key = `${r.request().method()} ${r.url().split("?")[0]}`;
      const norm = key.replace(/0x[0-9a-f]{64}/g, "0x<addr>");
      const viewFn = /^POST .*\/v1\/view$/.test(key) ? (() => { try { return " " + (JSON.parse(r.request().postData() ?? "{}").function ?? "").split("::").slice(-2).join("::"); } catch { return ""; } })() : ""; // chan doan: ten view bi tu choi
      // 137.11 (#3): vi chua co DID thi view did_registry::get_did_by_owner abort (400); ham quet hop thu coi la "khong co moc" => quet tu dau (dac ta #3: moi loi => 0). Chi cho phep dung view nay.
      if (s === 400 && /^POST .*\/v1\/view$/.test(key)) { let fn = ""; try { fn = JSON.parse(r.request().postData() ?? "{}").function ?? ""; } catch {} if (/::did_registry::get_did_by_owner$/.test(fn)) { H.expected[norm + " get_did_by_owner"] = (H.expected[norm + " get_did_by_owner"] ?? 0) + 1; return; } }
      // 07/12/2026: fullnode that tra 400 invalid_input cho view toi module CHUA CO tren goi (verifier_view, trust_window, root_hold); bo xac minh va khoi quan tri roi ve duong cu / hien "chua ho tro". Chi cho phep dung cac module nay (key_history tu 12/12: khoi phuc vi hoi chu khoa).
      if (s === 400 && /^POST .*\/v1\/view$/.test(key)) { let fn = ""; try { fn = JSON.parse(r.request().postData() ?? "{}").function ?? ""; } catch {} if (/::(verifier_view|trust_window|root_hold|key_history)::/.test(fn)) { H.expected[norm + " goi-chua-co-module"] = (H.expected[norm + " goi-chua-co-module"] ?? 0) + 1; return; } }
      if (INTENDED_4XX.some((re) => re.test(key))) { H.expected[norm] = (H.expected[norm] ?? 0) + 1; return; }
      H.find("http" + s, `[${who}] ${norm}${viewFn}`);
    });
  };
  H.newActor = async (browser, who, opts = {}) => {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, locale: "vi-VN", acceptDownloads: true });
    await ctx.route("**/*", (route) => {
      const u = new URL(route.request().url());
      if (/movementnetwork\.xyz|aptoslabs\.com/.test(u.hostname)) { H.find("CHAM-CHUOI-THAT", `[${who}] ${route.request().method()} ${u.href}`); return route.abort(); }
      if (!["localhost", "127.0.0.1"].includes(u.hostname) && u.protocol.startsWith("http")) { H.find("REQUEST-RA-NGOAI", `[${who}] ${route.request().method()} ${u.href}`); return route.abort(); }
      if (opts.reroute) { const o = opts.reroute(u); if (o) return route.continue({ url: o }); }
      return route.continue();
    });
    const page = await ctx.newPage();
    page.on("dialog", (d) => d.accept());
    H.watch(page, who);
    return { ctx, page, who };
  };
  const overflow = (page) => page.evaluate(() => {
    const iw = window.innerWidth, px = document.documentElement.scrollWidth - iw, off = [];
    const clipped = (el) => { const p = el.parentElement; if (!p || p === document.body) return false; return p.getBoundingClientRect().right > iw + 1 || ["auto", "scroll", "hidden", "clip"].includes(getComputedStyle(p).overflowX); }; // vong 140: chi in DIEM BAT DAU tran (cha khong tran, cha khong tu cuon) de chi ra dung thu pham
    if (px > 0) for (const el of document.querySelectorAll("body *")) { const r = el.getBoundingClientRect(); if (r.width > 0 && r.right > iw + 1 && !clipped(el)) { off.push(`${el.tagName.toLowerCase()}.${(typeof el.className === "string" ? el.className : "").trim().split(/\s+/).slice(0, 3).join(".")} right=${Math.round(r.right)} "${(el.textContent ?? "").trim().slice(0, 30)}"`); if (off.length >= 6) break; } }
    return { px, off };
  });
  H.inspect = async (a, name, o = {}) => {
    const { page, who } = a; await sleep(400);
    const u = new URL(page.url()); const url = u.pathname + u.search;
    const text = await page.evaluate(() => document.body.innerText).catch(() => "");
    if (text.replace(/\s/g, "").length < 40) H.find("trang-trang", `trang gan nhu trong (${text.length} ky tu)`, { url, name });
    for (const [re, label] of BAD_TEXT) { const m = text.match(re); if (m) { const i = text.indexOf(m[0]); H.find("van-ban-loi", `${label}: "...${text.slice(Math.max(0, i - 60), i + 90).replace(/\s+/g, " ")}..."`, { url, name }); } }
    const stuck = () => page.evaluate(() => [...document.querySelectorAll("button:disabled")].map((b) => b.textContent.trim()).filter((t) => /^Đang/.test(t))).catch(() => []);
    if ((await stuck()).length && !o.noStuck) { await sleep(2500); const s2 = await stuck(); if (s2.length) H.find("nut-ket-disabled", s2.join(" | "), { url, name }); }
    H.shotN++; await page.screenshot({ path: path.join(OUT, `p${phase}-${String(H.shotN).padStart(2, "0")}-${who}-${name}.png`), fullPage: true }).catch(() => {});
    if (!o.noMobile) {
      await page.setViewportSize({ width: 390, height: 844 }); await sleep(350);
      const ov = await overflow(page).catch(() => ({ px: 0, off: [] }));
      H.mobile.push({ who, name, url, px: ov.px, off: ov.off });
      if (ov.px > 0) { H.find("cuon-ngang-390", `${url} +${ov.px}px: ${ov.off.join(" ; ")}`, { name }); H.shotN++; await page.screenshot({ path: path.join(OUT, `p${phase}-${String(H.shotN).padStart(2, "0")}-${who}-${name}-390.png`) }).catch(() => {}); }
      await page.setViewportSize({ width: 1280, height: 800 }); await sleep(150);
    }
  };
  H.spaGo = async (page, p) => { await page.evaluate((x) => { history.pushState({}, "", x); window.dispatchEvent(new PopStateEvent("popstate")); }, p); await sleep(500); };
  H.chainLog = async () => (await fetch(CHAIN + "/v1/__txs")).json();
  H.ctl = async (o) => (await fetch(CHAIN + "/v1/__ctl", { method: "POST", body: JSON.stringify(o) })).json();
  H.txOk = async (fn, sender) => (await H.chainLog()).log.filter((l) => l.fn === fn && l.success && (!sender || l.sender === sender)).length;
  H.txAll = async (fn, sender) => (await H.chainLog()).log.filter((l) => l.fn === fn && (!sender || l.sender === sender));
  H.visible = (l, t = 8000) => l.first().waitFor({ state: "visible", timeout: t }).then(() => true, () => false);
  H.body = (page) => page.evaluate(() => document.body.innerText);
  // v3: goc la HOI DONG multisig. Cong dieu khien cua fullnode gia (fake-chain-v3-http.mjs POST /v1/__council) ap giao dich nhu
  // thanh vien da ky: propose (thanh vien `by`) -> approve (`by`) -> execute (kem payload, luat R1). `round` lam ca ba (thanh vien 0, 1, 2).
  // Thanh vien 0 dung ROOT_MNEMONIC => dang nhap giao dien bang cum tu do la nguoi trong hoi dong.
  const councilCall = async (o) => { const r = await fetch(CHAIN + "/v1/__council", { method: "POST", body: JSON.stringify(o) }); return { status: r.status, ...(await r.json()) }; };
  H.council = {
    address: COUNCIL_ADDRESS, threshold: COUNCIL_THRESHOLD, mnemonics: COUNCIL_MNEMONICS,
    info: () => councilCall({ action: "info" }),
    propose: (fn, args, by = 0) => councilCall({ action: "propose", fn, args, by }),
    approve: (sequence, by = 1) => councilCall({ action: "approve", sequence, by }),
    execute: (fn, args, by = 2) => councilCall({ action: "execute", fn, args, by }),
    do: (page, action, args, opts) => councilDo(page, action, args, opts), create: councilCreate, executeUi: councilExecute,
    round: (fn, args) => councilCall({ action: "round", fn, args }), // tra {executed:true} neu hoi dong thuc thi thanh cong
  };
  H.view = async (fn, args) => (await fetch(CHAIN + "/v1/view", { method: "POST", body: JSON.stringify({ function: `${CONTRACT}::${fn}`, arguments: args }) })).json();

  H.enterWorkspace = async (page) => {
    await page.waitForURL(/\/(holder|issuer|admin)/, { timeout: 4000 }).catch(() => {});
    if (new URL(page.url()).pathname === "/wallet") { await page.getByRole("button", { name: "Vào khu vực làm việc" }).click(); await page.waitForURL(/\/(holder|issuer|admin)/, { timeout: 15000 }); }
  };
  H.createWallet = async (a, label, pass = PASS) => {
    const { page } = a;
    await page.goto(UI + "/wallet"); await page.getByRole("tab", { name: "Tạo ví mới" }).click();
    await page.getByLabel("Tên hiển thị").fill(label); await page.getByLabel("Mật khẩu ví").fill(pass); await page.getByLabel("Nhập lại mật khẩu").fill(pass);
    await page.getByRole("button", { name: "Tạo ví", exact: true }).click();
    await page.getByText("Bấm để hiện 12 từ").waitFor({ timeout: 20000 }); await page.getByText("Bấm để hiện 12 từ").click();
    const words = await page.locator("ol.sheet li span:nth-child(2)").allInnerTexts();
    await page.getByRole("button", { name: "Tôi đã chép xong" }).click();
    for (const l of await page.locator('label[for^="w"]').allInnerTexts()) { const n = Number(l.match(/\d+/)[0]); await page.locator(`#w${n - 1}`).fill(words[n - 1]); }
    await page.getByRole("button", { name: "Xác nhận và vào hệ thống" }).click();
    await H.enterWorkspace(page); a.words = words; return words;
  };
  H.myAddress = async (page) => { await H.spaGo(page, "/account"); const t = page.locator('span.hex[title^="0x"]'); await t.first().waitFor({ timeout: 10000 }); return (await t.evaluateAll((els) => els.map((e) => e.title))).find((x) => /^0x[0-9a-f]{64}$/.test(x)); };
  H.registerDid = async (a) => {
    await H.spaGo(a.page, "/account");
    await a.page.getByRole("button", { name: "Ký và đăng ký DID" }).click();
    return H.visible(a.page.getByText("Đã đăng ký DID"), 40000);
  };
  H.relogin = async (a, pass = PASS) => {
    const { page } = a;
    await page.getByRole("button", { name: "Khoá ví" }).first().click(); await sleep(500);
    await page.goto(UI + "/wallet"); await page.getByLabel("Mật khẩu ví").fill(pass);
    await page.getByRole("button", { name: "Mở ví", exact: true }).click();
    await page.waitForURL(/\/(holder|issuer|admin)/, { timeout: 20000 });
    await H.waitKeySession(page);
  };
  // useWallet ghi phiên ví vào IndexedDB KHÔNG chờ (void keySession.save): page.goto ngay sau khi mở ví có lúc
  // tải lại trang khi bản ghi chưa có => ví coi như đã khoá (pha 2 S4.32/S4.34 đỏ chập chờn 24/12). Chờ bản ghi đúng sid.
  H.waitKeySession = (page) => page.waitForFunction(() => new Promise((res) => {
    const sid = sessionStorage.getItem("vnu_trust_sid");
    if (!sid) return res(false);
    const rq = indexedDB.open("vnu-trust-session", 1);
    rq.onerror = () => res(false);
    rq.onsuccess = () => {
      try {
        const g = rq.result.transaction("sessions", "readonly").objectStore("sessions").get(sid);
        g.onsuccess = () => { res(!!g.result); rq.result.close(); };
        g.onerror = () => { res(false); rq.result.close(); };
      } catch { rq.result.close(); res(false); }
    };
  }), null, { timeout: 15000, polling: 200 });
  H.restoreWallet = async (a, words, pass = PASS) => {
    const { page } = a;
    await page.goto(UI + "/wallet"); await page.getByRole("tab", { name: "Khôi phục ví" }).click();
    await page.getByLabel(/Cụm từ khôi phục/).fill(words.join(" ")); await page.getByRole("button", { name: "Kiểm tra cụm từ" }).click();
    // Buoc nay hoi chuoi khoa thuoc dia chi nao; bi chan thi bao dung thong diep tren man hinh thay vi het gio o o mat khau.
    if (!(await page.getByLabel("Mật khẩu cho máy này").waitFor({ timeout: 30000 }).then(() => true, () => false)))
      throw new Error("khoi phuc vi bi chan: " + (await page.getByRole("alert").allInnerTexts().catch(() => [])).join(" | ").replace(/\s+/g, " ").slice(0, 160));
    await page.getByLabel("Mật khẩu cho máy này").fill(pass); await page.getByLabel("Nhập lại mật khẩu").fill(pass);
    await page.getByRole("button", { name: "Khôi phục và đăng nhập" }).click();
    await H.enterWorkspace(page);
  };
  H.report = (extra = {}) => {
    const ok = H.cases.filter((c) => c.ok).length;
    fs.writeFileSync(path.join(OUT, `report-phase${phase}.json`), JSON.stringify({ summary: `${ok}/${H.cases.length} dat`, cases: H.cases, findings: H.findings, expected4xxOrAllowed: H.expected, navigationNoiseFiltered: H.noise, mobile: H.mobile, ...extra }, null, 2));
    console.log(`\n${ok}/${H.cases.length} dat`);
  };
  return H;
}
/**
 * Tiet lo chon loc: cho phan chon thuoc tinh cua moi van bang da chon hien ra (nut tao lien ket mo), roi danh dau het.
 * Mac dinh giao dien KHONG lo thuoc tinh nao. Van bang cu khong co nut chon. `labels`: chi danh dau cac nhan nay.
 */
export async function discloseAll(page, labels) {
  const btn = page.getByRole("button", { name: "Tạo liên kết chia sẻ" });
  for (let i = 0; i < 80 && !(await btn.isEnabled().catch(() => false)); i++) await sleep(250);
  for (const b of await page.getByRole("button", { name: labels ? "Bỏ chọn hết" : "Chọn tất cả thuộc tính", exact: true }).all()) await b.click();
  for (const l of labels ?? []) await page.locator("section[aria-labelledby=share-h]").getByRole("checkbox", { name: new RegExp(`^${l}`) }).first().check();
}
// 117/120: trang xac minh theo the van bang. Cac phep nam trong <details> "Xem chi tiet phep kiem" (danh sach chi dung khi mo;
// 120: truoc day la "Xem N phep kiem dat", chi gom phep dat; nay gom MOI phep cua van bang do).
// openPassed: bam moi summary dong cho toi khi het (khoi con co the xuat hien sau khi mo), tra ve so details da mo.
export async function openPassed(page) {
  let opened = 0;
  for (let round = 0; round < 6; round++) {
    const n = await page.evaluate(() => {
      const ss = [...document.querySelectorAll("details:not([open]) > summary")].filter((s) => /^Xem chi tiết phép kiểm$/.test(s.textContent.trim()));
      ss.forEach((s) => s.click());
      return ss.length;
    });
    if (!n) break;
    opened += n; await sleep(250);
  }
  return opened;
}
// openFacts: bam moi summary "Chi tiết" (dữ kiện của từng phép kiểm: CheckFacts, chỉ dựng khi mở), tra ve so khoi da mo. Goi SAU khi doc xong cac so lieu khac
// (them chu vao trang). Chi dung de doc fact nhu 'Dạng chữ ký'.
export async function openFacts(page) {
  let opened = 0;
  for (let round = 0; round < 4; round++) {
    const n = await page.evaluate(() => {
      const ss = [...document.querySelectorAll("details:not([open]) > summary")].filter((s) => /^Chi tiết$/.test(s.textContent.trim()));
      ss.forEach((s) => s.click());
      return ss.length;
    });
    if (!n) break;
    opened += n; await sleep(250);
  }
  return opened;
}
// So dong phep kiem (li co chip Dat/Khong dat/Khong kiem duoc/Can luu y trong li > div > p.font-semibold) dang HIEN, tinh ca
// dong nam trong details dong (khong dung vi phan tu khong ton tai). Tra {visible, passedVisible}.
export function visibleCheckRows(page) {
  return page.evaluate(() => {
    const rows = [...document.querySelectorAll("li")].filter((li) => li.matches("li.grid") && li.querySelector(":scope > div > p.font-semibold"));
    const shown = rows.filter((li) => li.offsetParent !== null);
    const passed = shown.filter((li) => /(^|\n)Đạt\s*$/.test(li.innerText.trim()));
    return { visible: shown.length, passedVisible: passed.length };
  });
}

// 120: bo cuc moi bo 3 hang h3 "Dung don vi cap / Toan ven du lieu / Hieu luc van bang"; moi the van bang co 3 dong dt/dd
// "Toan ven" / "Don vi cap" / "Hieu luc" (dd: Dat | Con hieu luc | Khong dat + ly do | Chua kiem duoc). Ham nay gom ve dung
// khoa cu de cac ca e2e cu doi chieu duoc: gia tri la dd XAU NHAT trong cac the (Khong dat > Chua kiem duoc > Dat);
// "Con hieu luc" duoc coi la "Đạt" (cung y: nhom Hieu luc xanh). Chi tra du 3 khoa khi trang co the van bang voi du 3 dong.
export function readGroups(page) {
  return page.evaluate(() => {
    const KEY = { "Toàn vẹn": "Toàn vẹn dữ liệu", "Đơn vị cấp": "Đúng đơn vị cấp", "Hiệu lực": "Hiệu lực văn bằng" };
    const rank = (t) => (/^Không đạt/.test(t) ? 2 : /^Chưa kiểm được/.test(t) ? 1 : 0);
    const out = {};
    for (const dt of document.querySelectorAll("dl > div > dt")) {
      const k = KEY[dt.textContent.trim()];
      if (!k) continue;
      let t = (dt.nextElementSibling?.innerText ?? "").trim();
      if (/^Còn hiệu lực$/.test(t)) t = "Đạt";
      if (!(k in out) || rank(t) > rank(out[k])) out[k] = t;
    }
    return out;
  });
}

/**
 * Chon ma ly do trong <select> (components/ReasonSelect.tsx). Giao dien doi 07/12/2026: o ly do tu do thanh danh sach 9 ma
 * (chuoi chi ghi ma u8), mac dinh CHUA chon va nut ky tat. Nen kich ban CHON nhan, khong con go chu.
 */
export async function pickReason(page, labelRe, optionLabel) {
  const sel = page.getByLabel(labelRe);
  await sel.selectOption({ label: optionLabel });
}
export { chromium, PASS };
