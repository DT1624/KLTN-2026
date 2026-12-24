// Tab "Giam sat" (TASK 150.16) tren trinh duyet that + backend that + Postgres that; so do duoc bom san vao metrics_15m.
// Anh chup: out/monitor/*.png (de nguoi kiem xem bang mat).
import fs from "node:fs";
import path from "node:path";
import { setInterval } from "node:timers/promises";
import { sqlScript } from "../lib/seed.mjs";
import { UI, OUT, chromium, findChrome, createHarness } from "./lib.mjs";

const SHOTS = path.join(OUT, "monitor");
fs.rmSync(SHOTS, { recursive: true, force: true });
fs.mkdirSync(SHOTS, { recursive: true });
const DB = "vnu_trust_ui";
const RANGES = [["15m", "15 phút"], ["1h", "1 giờ"], ["24h", "24 giờ"], ["7d", "7 ngày"], ["30d", "30 ngày"]];
const KINDS = [["server", "Hệ thống 5xx", "serverErrors", "requests"], ["limited", "Bị hạn mức chặn 429", "limited", "requests"],
  ["client", "Yêu cầu sai 4xx", "clientErrors", "requests"], ["chain", "Nút chuỗi", "chainErrors", "chainCalls"]];

/** So do 30 ngay: deu theo nhip ngay, TRONG ca ngay thu 5 va thu 12 (tinh lui), trong 3 gio gan day, dinh loi va p95 vuot nguong. */
function seed() {
  const hist = (req, bin) => `'{${Array.from({ length: 12 }, (_, i) => (i === bin ? req : 0)).join(",")}}'`;
  const values = [];
  const size = 900_000, now = Math.floor(Date.now() / size) * size;
  const vnDayIndex = (t) => Math.floor((t + 7 * 3600_000) / 86400_000);
  const today = vnDayIndex(now);
  for (let k = 1; k < 30 * 96; k++) {
    const t = now - k * size, ago = today - vnDayIndex(t);
    if (ago === 5 || ago === 12) continue; // ca ngay trong
    if (k >= 20 && k < 32) continue; // 3 gio trong trong khoang 24h
    const hour = new Date(t + 7 * 3600_000).getUTCHours();
    const req = hour >= 8 && hour < 18 ? 60 + (k % 7) * 10 : 4 + (k % 3);
    const spike = (k >= 8 && k < 11) || (ago === 3 && hour === 14);
    const server = spike ? Math.round(req * 0.4) : 0;
    const limited = k >= 40 && k < 44 ? Math.round(req * 0.25) : 0;
    const client = k % 5 === 0 ? 1 : 0;
    const slow = (k >= 8 && k < 12) || (ago === 8 && hour === 10);
    const chain = Math.round(req * 1.5), chainErr = spike ? Math.round(chain * 0.6) : 0;
    values.push(`('${new Date(t).toISOString()}', ${req}, ${client}, ${limited}, ${server}, ${hist(req, slow ? 8 : 4 + (k % 2))}, ${3 + (k % 9)}, ${chain}, ${chainErr})`);
  }
  const ev = [];
  for (const d of [1, 2, 3, 4, 6, 9, 15, 22, 28]) {
    ev.push(`INSERT INTO verifications (vp_id, verifier_address, overall_valid, report, created_at) SELECT 'v', 'a', true, '{}', now() - interval '${d} days' FROM generate_series(1, ${d === 3 ? 140 : d})`);
    ev.push(`INSERT INTO audit_log (actor, action, created_at) SELECT 'a', 'gas.drip', now() - interval '${d} days' FROM generate_series(1, ${(d % 4) + 1})`);
    ev.push(`INSERT INTO entities (address, public_key_hex, did, role, label, created_at) SELECT '0x' || md5(random()::text), 'k', 'did:vnu:' || md5(random()::text), 'holder', 'su kien', now() - interval '${d} days' FROM generate_series(1, ${(d % 3) + 2})`);
  }
  sqlScript(`DELETE FROM metrics_15m;\nINSERT INTO metrics_15m VALUES ${values.join(",\n")};\n${ev.join(";\n")};`, DB);
}

/** Cho theo trang thai that: hoi lai `cond` toi khi dung hoac qua han. */
async function until(cond, { timeout = 15000, every = 50 } = {}) {
  const signal = AbortSignal.timeout(timeout);
  try {
    for await (const _ of setInterval(every, undefined, { signal })) if (await cond()) return true;
  } catch (e) { if (e.name !== "AbortError" && e.name !== "TimeoutError") throw e; }
  return false;
}
/** Bieu do da ve lai dung be ngang va khong con lop mo cua khoang cu. */
const settled = (page) => page.waitForFunction(() => !document.querySelector(".opacity-60")
  && [...document.querySelectorAll("section.sheet svg")].filter((s) => s.getBoundingClientRect().width > 100)
    .every((s) => Math.abs(s.getBoundingClientRect().width - s.parentElement.clientWidth) <= 1 && s.getBoundingClientRect().right <= window.innerWidth), null, { timeout: 10000 }).catch(() => {});

const H = createHarness("gs");
const { rec } = { rec: H.rec };
H.allow.push({ re: /get_did_by_owner|admin\/metrics|ERR_FAILED|ERR_CONNECTION|Failed to load resource/, why: "loi chen co chu y" });
const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
const card = (page, title) => page.locator("section.sheet", { has: page.getByRole("heading", { name: title, exact: true }) });
const shot = (page, name, full = true) => page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: full });
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
/** Chon khoang va doi cau tra loi dung khoang do. */
async function pick(page, label, id) {
  const wait = page.waitForResponse((r) => r.url().includes(`/api/admin/metrics?range=${id}`), { timeout: 15000 }).then((r) => r.json(), () => null);
  await page.getByRole("group", { name: "Khoảng thời gian" }).getByRole("button", { name: label, exact: true }).click();
  const body = await wait;
  await settled(page);
  return body?.data ?? null;
}
/** Chu trong SVG chong nhau hoac tran ra ngoai khung. */
const svgTextProblems = (page) => page.evaluate(() => {
  const out = [];
  for (const svg of document.querySelectorAll("section.sheet svg")) {
    const box = svg.getBoundingClientRect();
    if (box.width < 100) continue;
    const texts = [...svg.querySelectorAll("text")].map((t) => ({ s: t.textContent, r: t.getBoundingClientRect() }));
    const title = svg.closest("section")?.querySelector("h3")?.textContent;
    texts.forEach((a, i) => {
      if (a.r.left < box.left - 2 || a.r.right > box.right + 2) out.push(`${title}: "${a.s}" tran`);
      for (const b of texts.slice(i + 1)) {
        const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left), h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
        if (w > 1 && h > 3) out.push(`${title}: "${a.s}" chong "${b.s}" ${Math.round(w)}x${Math.round(h)}`);
      }
    });
  }
  return out;
});

let shown = null;
try {
  seed();
  // Trang /admin chi mo cho vi vai tro admin/root: vi moi, dang ky DID, hoi dong (2/3) cap quyen quan tri roi dang nhap lai.
  const A = await H.newActor(browser, "AD");
  shown = A.page;
  await H.createWallet(A, "Giam sat Admin");
  const addr = await H.myAddress(A.page);
  if (!(await H.registerDid(A))) throw new Error("khong dang ky duoc DID cua quan tri vien");
  const granted = await H.council.round("authority::grant_admin", [addr]);
  if (!granted.executed) throw new Error("hoi dong khong cap duoc quan tri vien: " + JSON.stringify(granted));
  await H.relogin(A);
  const { page } = A;
  // G15 can hai hang tong 0: chay ca bo thi pha truoc da cap/thu hoi that trong cung CSDL, nen dat issued/revoked = 0 o cau tra loi;
  // ba hang con lai >= 1 vi chay rieng vai pha thi chua co luot xac minh nao.
  await page.route("**/api/admin/metrics**", async (r) => {
    const response = await r.fetch(); const json = await response.json();
    for (const e of json.data?.events ?? []) { e.issued = 0; e.revoked = 0; for (const k of ["registered", "verified", "gasDrips"]) e[k] ||= 1; }
    await r.fulfill({ response, json });
  });
  const first = page.waitForResponse((r) => r.url().includes("/api/admin/metrics?range="), { timeout: 20000 }).then((r) => r.json(), () => null);
  await H.spaGo(page, "/admin?tab=giam-sat");
  const d24 = (await first)?.data;
  await page.getByRole("heading", { name: "Lưu lượng", exact: true }).waitFor({ timeout: 20000 });
  rec("G1.1", "mo ?tab=giam-sat: mac dinh 24 gio, du 4 the trang thai va 4 bieu do", "24h; 4 the; 4 bieu do",
    `${d24?.bucketMinutes}; ${await page.locator("li.sheet").count()}; ${await page.locator("section.sheet h3").count()}`,
    d24?.bucketMinutes === 15 && (await page.locator("li.sheet").count()) === 4 && (await page.locator("section.sheet h3").count()) === 4);
  rec("G1.2", "du lieu bom san toi duoc trang: 24h co dinh loi, p95 > 1000 va o trong", "co", `5xx=${d24?.totals.serverErrors}; diem=${d24?.points.length}; maxP95=${Math.max(...(d24?.points ?? []).map((p) => p.p95Ms ?? 0))}`,
    d24?.totals.serverErrors > 0 && d24.points.length < 96 && d24.points.some((p) => p.p95Ms > 1000));

  // TASK 151.1b: chinh trinh bay (don vi %, hang su kien rong, nhan nguong, the khong keo gian).
  const ticks = await card(page, "Tỉ lệ lỗi").locator("svg text[text-anchor=end]").allTextContents(); // SVG khong co innerText
  const axis = ticks.filter((t) => !t.includes(":"));
  rec("G14", "truc Ti le loi ghi % o ca 3 vach", "3 nhan ket thuc bang %", axis.join(" "), axis.length === 3 && axis.every((t) => t.trim().endsWith("%")));
  const rowNotes = await card(page, "Sự kiện chính theo ngày").locator("svg text[text-anchor=end]").allTextContents();
  rec("G15", "hang su kien tong 0 (Cap, Thu hoi) ghi 'khong co', hang co so van ghi tong/dinh", "2 'không có', 3 'tổng ..'", rowNotes.join(" | "),
    rowNotes.filter((t) => t === "không có").length === 2 && rowNotes.filter((t) => /^tổng [1-9]/.test(t)).length === 3 && !rowNotes.some((t) => /^tổng 0,/.test(t)));
  await page.unroute("**/api/admin/metrics**");
  const thr = await card(page, "Thời gian phản hồi (p95)").locator("svg").first().evaluate((svg) => {
    const text = [...svg.querySelectorAll("text")].find((t) => t.textContent.startsWith("Ngưỡng"));
    const paths = [...svg.querySelectorAll("path")];
    const s = getComputedStyle(text);
    return { afterData: paths.every((p) => p.compareDocumentPosition(text) & Node.DOCUMENT_POSITION_FOLLOWING), atLeft: text.getBoundingClientRect().left - svg.getBoundingClientRect().left < 80,
      halo: s.stroke !== "none" && parseFloat(s.strokeWidth) >= 3 && s.paintOrder.startsWith("stroke") };
  });
  rec("G16", "nhan nguong o dau trai, ve sau duong du lieu, co vien nen", "true x3", JSON.stringify(thr), thr.afterData && thr.atLeft && thr.halo);
  const spare = await page.locator("section.sheet").evaluateAll((els) => els.map((e) => Math.round(e.getBoundingClientRect().bottom - e.lastElementChild.getBoundingClientRect().bottom)));
  rec("G17", "1280px: the bieu do khong bi keo gian (khong co khoang trong duoi noi dung)", "<= 32 px moi the", spare.join(" "), spare.length === 4 && spare.every((v) => v <= 32));

  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
    await settled(page);
    for (const [id, label] of RANGES) {
      // 24h dang chon san: doi qua khoang khac truoc de co yeu cau moi.
      const data = await pick(page, label, id);
      const url = new URL(page.url()).searchParams.get("range");
      const traffic = await card(page, "Lưu lượng").locator("p span").first().innerText();
      const want = data ? data.totals.requests.toLocaleString("vi-VN") : null;
      // Cau tra loi co the lay tu dem cua react-query (khong goi lai): luc do chi kiem co so.
      rec(`G2.${width}.${id}`, `${width}px, ${label}: URL ghi range, tong yeu cau khop may chu`, `range=${id}; ${want}`, `range=${url}; ${traffic}`,
        url === id && (want === null ? /\d/.test(traffic) : traffic === want));
      await shot(page, `${width}-${id}`);
      const px = await overflow(page);
      rec(`G3.${width}.${id}`, `${width}px, ${label}: khong cuon ngang`, "0", px, px <= 0);
      const bad = await svgTextProblems(page);
      rec(`G4.${width}.${id}`, `${width}px, ${label}: chu trong bieu do khong chong, khong tran`, "0", bad.slice(0, 6).join(" ; ") || "0", bad.length === 0);
    }

    // Doi 4 loai loi (tren 24h).
    const data = (await pick(page, "24 giờ", "24h")) ?? d24;
    const errors = card(page, "Tỉ lệ lỗi");
    for (const [kind, label, part, whole] of KINDS) {
      const b = errors.getByRole("button", { name: label, exact: true });
      await b.click();
      const note = (await errors.locator("p").first().innerText()).replace(/\s+/g, " ");
      const want = `(${data.totals[part].toLocaleString("vi-VN")} trên ${data.totals[whole].toLocaleString("vi-VN")}`;
      // So lieu 24h co the lon dan giua hai lan doc (dich vu that dang chay): so tu so, mau so lay tu man hinh.
      const nums = note.match(/\(([\d.]+) trên ([\d.]+)/);
      const near = nums && Math.abs(Number(nums[2].replace(/\./g, "")) - data.totals[whole]) <= 100;
      rec(`G5.${width}.${kind}`, `${width}px: loai loi "${label}" doi so tong`, want, note, (await b.getAttribute("aria-pressed")) === "true" && !!near);
      await errors.screenshot({ path: path.join(SHOTS, `${width}-loi-${kind}.png`) });
    }
    await errors.getByRole("button", { name: KINDS[0][1], exact: true }).click();

    // Chu giai noi: chuot va phim.
    for (const [i, title] of ["Lưu lượng", "Tỉ lệ lỗi", "Thời gian phản hồi (p95)", "Sự kiện chính theo ngày"].entries()) {
      const c = card(page, title), plot = c.getByRole("group", { name: /Dùng phím mũi tên/ }), tip = c.getByRole("status");
      await plot.scrollIntoViewIfNeeded();
      const box = await plot.boundingBox();
      for (const [where, fx] of [["trai", 0.15], ["phai", 0.97]]) {
        await page.mouse.move(box.x + box.width * fx, box.y + box.height / 2);
        await tip.locator("> div").waitFor({ timeout: 3000 }).catch(() => {});
        const text = (await tip.innerText()).trim();
        const t = await tip.locator("> div").boundingBox().catch(() => null);
        rec(`G6.${width}.${i}.${where}`, `${width}px, ${title}: tooltip bang chuot (${where}) nam trong man hinh`, "co noi dung, khong tran",
          `${text.replace(/\n/g, " | ")} x=${t && Math.round(t.x)} w=${t && Math.round(t.width)}`, !!text && !!t && t.x >= -1 && t.x + t.width <= width + 1);
        if (where === "phai") await c.screenshot({ path: path.join(SHOTS, `${width}-tip-${i}.png`) });
      }
      await page.mouse.move(1, 1);
      await tip.locator("> div").waitFor({ state: "detached", timeout: 3000 }).catch(() => {});
      const read = async () => (await tip.innerText()).trim();
      /** Bam phim roi cho chu giai doi (het han thi tra gia tri hien co, ca se do). */
      const press = async (key) => { const was = await read(); await page.keyboard.press(key); await until(async () => (await read()) !== was, { timeout: 2000 }); return read(); };
      await plot.focus();
      await tip.locator("> div").waitFor({ timeout: 3000 }).catch(() => {});
      const end = await read(), left = await press("ArrowLeft"), home = await press("Home"), back = await press("End"), gone = await press("Escape");
      rec(`G7.${width}.${i}`, `${width}px, ${title}: phim mui ten, Home, End, Escape`, "4 noi dung dung; Escape dong",
        `${end.split("\n")[0]} / ${left.split("\n")[0]} / ${home.split("\n")[0]} / ${back.split("\n")[0]} / '${gone}'`,
        !!end && left !== end && home !== left && back === end && gone === "");
      await plot.evaluate((el) => el.blur());

      const summary = c.getByText("Xem bảng số");
      await summary.click();
      await c.locator("table").waitFor({ timeout: 3000 }).catch(() => {});
      const n = await c.locator("tbody tr").count();
      rec(`G8.${width}.${i}`, `${width}px, ${title}: bang so mo duoc, co hang`, ">0", n, n > 0 && (await c.locator("table").isVisible()));
      if (i === 1) await c.screenshot({ path: path.join(SHOTS, `${width}-bang-so.png`) });
      const px = await overflow(page);
      rec(`G9.${width}.${i}`, `${width}px, ${title}: mo bang so khong lam cuon ngang trang`, "0", px, px <= 0);
      await summary.click();
    }
  }
  await page.setViewportSize({ width: 1280, height: 900 });

  // Mat mang: doi khoang hong thi van giu so cu, noi ro la so cu.
  await page.reload(); await H.waitKeySession(page).catch(() => {});
  await page.getByRole("heading", { name: "Lưu lượng", exact: true }).waitFor({ timeout: 20000 });
  await pick(page, "24 giờ", "24h");
  const before = await card(page, "Lưu lượng").locator("p span").first().innerText();
  // Vung live phai co SAN (rong) truoc khi loi: trinh doc man hinh chi doc noi dung chen vao vung da ton tai.
  const liveBefore = await page.evaluate(() => {
    const el = [...document.querySelectorAll('[role="tabpanel"] [role="status"]')].find((e) => !e.textContent.trim() && !e.closest("section"));
    el?.setAttribute("data-thu-live", "1");
    return !!el;
  });
  await page.route("**/api/admin/metrics**", (r) => r.abort());
  await page.getByRole("group", { name: "Khoảng thời gian" }).getByRole("button", { name: "30 ngày", exact: true }).click();
  const warn = page.locator('[role="status"][data-thu-live]').filter({ hasText: "Không cập nhật được, số liệu đã cũ" });
  const seen = await H.visible(warn, 30000);
  const after = await card(page, "Lưu lượng").locator("p span").first().innerText().catch(() => "mat");
  rec("G10", "loi mang khi doi khoang: canh bao so cu nam trong vung role=status co san, GIU so 24h, ghi ro khoang dang hien", `${before}; Đang hiện số liệu 24 giờ`,
    `${liveBefore}; ${seen}; ${after}; ${(await warn.innerText().catch(() => "")).replace(/\n/g, " | ")}`, liveBefore && seen && after === before && /Đang hiện số liệu 24 giờ/.test(await warn.innerText().catch(() => "")));
  await shot(page, "1280-loi-mang-so-cu");
  // Loi ngay lan tai dau: khong co so nao de giu.
  await page.reload();
  const none = page.getByRole("alert").filter({ hasText: "Không tải được số liệu" });
  const seenNone = await H.visible(none, 40000);
  const noneText = (await none.innerText().catch(() => "")).replace(/\n/g, " | ");
  rec("G11", "loi mang ngay lan dau: bao tieng Viet (khong 'Failed to fetch'), co nut Thu lai, khong bia so", "Không kết nối được dịch vụ, hãy thử lại.; 0 bieu do", `${noneText}; ${await page.locator("section.sheet h3").count()}`,
    seenNone && noneText.includes("Không kết nối được dịch vụ, hãy thử lại.") && !/Failed to fetch/i.test(noneText) && (await page.locator("section.sheet h3").count()) === 0 && (await none.getByRole("button", { name: "Thử lại" }).count()) === 1);
  await shot(page, "1280-loi-lan-dau");
  await page.unroute("**/api/admin/metrics**");
  await none.getByRole("button", { name: "Thử lại" }).click();
  rec("G12", "bam Thu lai sau khi mang ve: co lai so", "true", await H.visible(page.getByRole("heading", { name: "Lưu lượng", exact: true }), 20000),
    await H.visible(page.getByRole("heading", { name: "Lưu lượng", exact: true }), 1000));

  // Loi HTTP tu dich vu: thong diep cua dich vu giu nguyen.
  const SVC_MSG = "Dịch vụ thử báo lỗi 151";
  await page.route("**/api/admin/metrics**", (r) => r.fulfill({ status: 500, contentType: "application/json", headers: { "access-control-allow-origin": UI },
    body: JSON.stringify({ success: false, data: null, error: SVC_MSG }) }));
  await page.reload();
  const httpErr = page.getByRole("alert").filter({ hasText: "Không tải được số liệu" });
  const seenHttp = await H.visible(httpErr, 40000);
  const httpText = (await httpErr.innerText().catch(() => "")).replace(/\n/g, " | ");
  rec("G11b", "loi HTTP: giu nguyen thong diep cua dich vu", SVC_MSG, httpText, seenHttp && httpText.includes(SVC_MSG) && !httpText.includes("Không kết nối được dịch vụ"));
  await page.unroute("**/api/admin/metrics**");

  // Thieu bang: unavailable.
  sqlScript("ALTER TABLE metrics_15m RENAME TO metrics_tam;", DB);
  try {
    // Cau tra loi duoc dem 10 s: tai lai toi khi may chu tra unavailable.
    await until(async () => {
      const resp = page.waitForResponse((r) => r.url().includes("/api/admin/metrics?range="), { timeout: 15000 }).then((r) => r.json(), () => null);
      await page.reload();
      return (await resp)?.data?.status === "unavailable";
    }, { timeout: 45000, every: 1000 });
    const empty = await H.visible(page.getByText("Chưa có bảng số đo"), 30000);
    const tiles = await page.locator("li.sheet").count();
    rec("G13", "CSDL chua co bang: trang noi ro, the trang thai van co", "true; 4", `${empty}; ${tiles}`, empty && tiles === 4);
    await page.getByRole("heading", { name: "Sự kiện chính theo ngày", exact: true }).waitFor({ timeout: 5000 }).catch(() => {});
    const titles = await page.locator("section.sheet h3").allInnerTexts();
    const since = await page.getByText(/Có số đo từ/).count();
    const chainTile = (await page.locator("li.sheet", { hasText: "Nút chuỗi" }).innerText()).replace(/\n/g, " | ");
    rec("G13b", "thieu bang: van con the su kien va chi the do; khong co 'Co so do tu'; o Nut chuoi ghi 15 phut", "Sự kiện chính theo ngày; 0; 15 phút qua",
      `${titles.join(",")}; ${since}; ${chainTile}`, titles.join(",") === "Sự kiện chính theo ngày" && since === 0 && chainTile.includes("15 phút qua") && !/30 ngày qua/.test(chainTile));
    await shot(page, "1280-unavailable");
    await page.setViewportSize({ width: 390, height: 844 }); await settled(page);
    await shot(page, "390-unavailable");
  } finally { sqlScript("ALTER TABLE metrics_tam RENAME TO metrics_15m;", DB); }
} catch (e) {
  if (shown) { console.log("  trang luc loi:", shown.url(), (await shown.locator("body").innerText().catch(() => "?")).replace(/\s+/g, " ").slice(0, 600)); await shot(shown, "loi-fatal").catch(() => {}); }
  rec("FATAL", "kich ban giam sat bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); }
finally {
  const js = H.findings.filter((f) => ["pageerror", "console.error", "CHAM-CHUOI-THAT", "REQUEST-RA-NGOAI"].includes(f.kind));
  rec("X1", "khong co pageerror/console.error bat ngo, khong goi ra ngoai", "0", js.map((f) => f.text).join(" ; ") || "0", js.length === 0);
  H.report();
  await browser.close();
}
