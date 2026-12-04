// PHA 3 (TASK 90.6): giao dien cua vong 89-90 (phan trang, giam goi nen, thu hoi lo >100) tren fullnode GIA.
// Cach dung du lieu (da chon, ghi ro):
//  - Tai khoan (admin AD, issuer B, holder H) tao THAT qua giao dien; root cap admin, duyet B (nhu pha 2).
//  - Du lieu lon duoc GIEO VAO CSDL cach ly vnu_trust_ui bang SQL (credentials + vc_envelopes) va vao fullnode gia bang
//    POST /v1/__seed (goc + chi so 'used'). Backend Go la backend THAT, fullnode gia co trang thai, nen hop thu mu,
//    phan trang, chong 429, tuyen thu hoi lo deu chay that. Van bang cua holder (P1-P3) duoc ky + niem phong that
//    bang seed-p3.mts (cung ma voi giao dien; tu kiem bang vault.put).
//  - page.route chi dung de (a) gia loi 500 cua trang thu 2 (P7), (b) gia loi giao dich buoc 2 (P8),
//    (c) tra danh sach >50 don vi/quan tri vien (P4), (d) dem goi.
// Ca hong la KET QUA (report-phase3.json); run.sh thoat != 0 neu co ca hong.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { chromium, PASS } from "./lib.mjs";
import { createHarness, findChrome, UI, OUT, sleep, CHAIN } from "./lib.mjs";
import { ROOT_MNEMONIC } from "./config.mjs";

const HERE = path.dirname(new URL(import.meta.url).pathname);
const ROOTDIR = path.resolve(HERE, "..");
const TSX = path.join(ROOTDIR, "backend/node_modules/.bin/tsx");
const DB = "vnu_trust_ui";
const DB_USER = (fs.readFileSync(path.join(ROOTDIR, ".env"), "utf8").match(/^DB_USER=(.*)$/m) ?? [])[1] ?? "vnu_trust";
const H = createHarness(3);
const { rec, inspect, spaGo, visible, body, txAll } = H;
// P3_SEGS="P3,P6" chi chay cac doan co ten bat dau bang mot trong cac tien to do (S0* va P1-gieo luon chay); de lap nhanh khi go loi.
const ONLY = (process.env.P3_SEGS ?? "").split(",").filter(Boolean);
const seg = async (name, fn) => {
  H.step = name;
  if (ONLY.length && !/^(S0|P1-gieo)/.test(name) && !ONLY.some((o) => name.startsWith(o))) return;
  try { await fn(); } catch (e) { rec("SEG-" + name, "doan kich ban bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); for (const k of Object.keys(A)) await A[k].page?.screenshot({ path: path.join(OUT, `p3-FAIL-${name}-${k}.png`), fullPage: true }).catch(() => {}); }
};
for (const f of fs.readdirSync(OUT)) if (/^p3-.*\.png$/.test(f)) fs.rmSync(path.join(OUT, f));
const A = {}, ADDR = {}, WORDS = {};

// ---------- ha tang gieo du lieu ----------
function sql(text) {
  execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", DB_USER, DB], { input: text, encoding: "utf8" });
}
const postJson = async (p, b) => { const r = await fetch(CHAIN + p, { method: "POST", body: JSON.stringify(b) }); if (!r.ok) throw new Error(`${p}: ${r.status} ${await r.text()}`); return r.json(); };
const rhex = (n) => "0x" + crypto.randomBytes(n).toString("hex");
const q = (s) => "'" + String(s).replace(/'/g, "''") + "'";
/** Lo cho admin: `chainCount` chi so 'used' tren chuoi; CSDL co `dbRows` van bang cung goc, trong do `indexed` hang dau co chi so
 *  (cac hang con lai status_index NULL, vd. du lieu cu). batch.count cua backend = so hang CSDL cung goc (credential.go batchInfoOf),
 *  KHONG phai count tren chuoi; nen "chi muc thieu" = trong lo co hang khong co chi so. */
async function seedAdminBatch({ chainCount, dbRows, indexed = dbRows }) {
  const issuer = rhex(32), root = rhex(32), ids = [];
  await postJson("/v1/__seed", { issuer, root, vcType: 16, indices: Array.from({ length: chainCount }, (_, i) => i) });
  const rows = [];
  for (let i = 0; i < dbRows; i++) {
    const id = `urn:uuid:${crypto.randomUUID()}`; ids.push(id);
    rows.push(`INSERT INTO credentials (vc_id, issuer_did, issuer_address, vc_type, content_hash, proof_value, status, issued_at, tx_hash, status_index, merkle_root, merkle_proof, anchor_tx_hash) VALUES (${q(id)}, ${q("did:vnu:" + issuer)}, ${q(issuer)}, 16, ${q(rhex(32))}, ${q(rhex(64))}, 'active', now() - interval '${dbRows - i} seconds', ${q(rhex(32))}, ${i < indexed ? i : "NULL"}, ${q(root)}, '[]'::jsonb, ${q(rhex(32))});`);
  }
  if (rows.length) sql(rows.join("\n"));
  return { issuer, root, ids };
}
const seedHolderVault = (issuerWords, holderWords, n, startIndex, tag) => {
  const out = JSON.parse(execFileSync(TSX, [path.join(HERE, "seed-p3.mts"), JSON.stringify({ issuerWords, holderWords, n, startIndex, tag })], { encoding: "utf8", maxBuffer: 1 << 28 }));
  sql(out.sql);
  return out;
};

const isInbox = (u) => /\/api\/inbox\//.test(u);
function inboxCounter(page) {
  const C = { reqs: [], s429: 0, other429: 0 };
  page.on("request", (r) => { if (isInbox(r.url())) C.reqs.push(`${r.method()} ${new URL(r.url()).pathname.replace(/^\/api/, "").replace(/\?.*/, "")}`); });
  page.on("response", (r) => { if (r.status() === 429) { if (isInbox(r.url())) C.s429++; else C.other429++; } });
  C.by = () => C.reqs.reduce((m, k) => ((m[k] = (m[k] ?? 0) + 1), m), {});
  C.n = (k) => C.reqs.filter((x) => x === k).length;
  C.reset = () => { C.reqs.length = 0; };
  return C;
}
const vaultCount = async (page) => Number(((await body(page)).match(/(\d+) văn bằng trên thiết bị/) ?? [])[1] ?? -1);
async function openHolderFresh(browser, who, words, opts = {}) {
  const a = await H.newActor(browser, who);
  if (opts.clock) await a.page.clock.install();
  await a.page.addInitScript(() => { window.__hidden = false; Object.defineProperty(document, "hidden", { configurable: true, get: () => window.__hidden }); });
  a.inbox = inboxCounter(a.page);
  await H.restoreWallet(a, words);
  await spaGo(a.page, "/holder");
  return a;
}
const waitVault = async (page, n, ms = 90000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if ((await vaultCount(page)) === n) return true; await sleep(500); } return false; };
const titles = (page) => page.locator("article h3").allInnerTexts();
const certOf = (t) => (t.match(/P3-[A-Z]-\d{3}/) ?? [])[0];
async function waitTitles(page, n, ms = 60000) { const t0 = Date.now(); while (Date.now() - t0 < ms) { const t = (await titles(page)).filter((x) => certOf(x)); if (t.length >= n) return t; await sleep(400); } return (await titles(page)).filter((x) => certOf(x)); }

// admin: tra cuu mot van bang theo ma
async function lookup(a, vcId) {
  await spaGo(a.page, "/admin?tab=van-bang"); await sleep(600);
  await a.page.getByLabel("Mã văn bằng").fill(vcId);
  // 92.11: panel cua van bang o segment truoc co the con tren trang; phai doi dung phan hoi tra cuu cua van bang NAY roi moi doc panel.
  const resp = a.page.waitForResponse((r) => r.request().method() === "GET" && r.url().includes(`/admin/credentials/${encodeURIComponent(vcId)}`) && r.status() === 200, { timeout: 20000 });
  await a.page.getByRole("button", { name: "Tra văn bằng" }).click();
  await resp;
  await a.page.getByText(/Gõ lại 8 ký tự đầu của gốc/).waitFor({ timeout: 20000 });
}
async function armBatch(a, reason, root) {
  // 92.11: khoa goc hien tren panel phai khop 8 ky tu dau cua goc lo dang thao tac (khong doc nham khoa cu)
  if (root) await a.page.getByText(new RegExp(`Gõ lại 8 ký tự đầu của gốc[^(]*\\(${root.slice(2, 10)}\\)`, "i")).waitFor({ timeout: 20000 });
  const key = (await a.page.getByText(/Gõ lại 8 ký tự đầu của gốc/).innerText()).match(/\(([0-9a-fx]+)\)/i)?.[1];
  await a.page.getByLabel(/^Lý do \(bắt buộc/).fill(reason);
  await a.page.getByLabel(/Gõ lại 8 ký tự đầu/).fill(key);
  const btn = a.page.getByRole("button", { name: "Ký và thu hồi cả lô" });
  await btn.waitFor({ timeout: 10000 });
  return btn;
}
const argIdx = (l) => (l.args[1] ?? []).map((x) => Number(x));
const lt = async (issuer) => (await H.chainLog()).log.filter((l) => l.success && (l.fn === "status_list::revoke" || l.fn === "vc_anchor::admin_revoke_root") && (l.fn === "vc_anchor::admin_revoke_root" || String(l.args[0]).toLowerCase() === issuer));
const sameSeq = (got, n) => got.length === n && got.every((v, i) => v === i);
const fnOf = (l) => l.fn.replace(/^.*::/, "");

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
try {
  // ======================= S0: tai khoan =======================
  await seg("S0-vi", async () => {
    for (const [k, label] of [["AD", "P3 Admin"], ["B", "P3 Issuer B"], ["H", "P3 Holder H"]]) {
      A[k] = await H.newActor(browser, k); WORDS[k] = await H.createWallet(A[k], label); ADDR[k] = await H.myAddress(A[k].page);
      if (!(await H.registerDid(A[k]))) throw new Error(`DID ${k} khong dang ky duoc`);
    }
    await A.H.ctx.close(); // dong tab cu cua H de no khong tu dong bo hop thu (gieo xong moi mo lai)
    rec("S0.1", "3 vi moi (AD, B, H) + DID tren chuoi", "ca ba co DID", `${ADDR.AD.slice(0, 10)} ${ADDR.B.slice(0, 10)} ${ADDR.H.slice(0, 10)}`, ADDR.AD && ADDR.B && ADDR.H);
  });
  await seg("S0-root", async () => {
    A.R = await H.newActor(browser, "R"); await H.restoreWallet(A.R, ROOT_MNEMONIC.split(" ")); ADDR.R = await H.myAddress(A.R.page);
    await spaGo(A.R.page, "/root");
    await A.R.page.getByLabel("Địa chỉ ví").fill(ADDR.AD);
    await A.R.page.getByRole("button", { name: "Ký và cấp quyền quản trị viên" }).click();
    const g = await visible(A.R.page.getByText("Đã cấp quyền quản trị viên"), 40000);
    await spaGo(A.R.page, "/admin?tab=cap-bang");
    await A.R.page.getByLabel(/Địa chỉ ví đơn vị/).fill(ADDR.B);
    await A.R.page.getByLabel(/Chứng chỉ ngắn hạn/).check();
    await A.R.page.getByRole("button", { name: "Ký và phê duyệt" }).click();
    const ap = await visible(A.R.page.getByText("Đã phê duyệt đơn vị cấp bằng"), 40000);
    rec("S0.2", "root cap admin cho AD va duyet B (mask co bit 16)", "UI bao ca hai", `grant=${g}; approve=${ap}`, g && ap);
    await H.relogin(A.AD);
  });

  // ======================= P1: ket > 20 van bang =======================
  const N = 45;
  let seeded;
  await seg("P1-gieo", async () => {
    seeded = seedHolderVault(WORDS.B.join(" "), WORDS.H.join(" "), N, 0, "A");
    await postJson("/v1/__seed", seeded.chain);
    rec("P1.0", `gieo ${N} van bang that (ky + niem phong) vao hop thu mu + goc/chi so tren fullnode gia`, `${N} hang credentials/vc_envelopes; fullnode co goc count=${N}`, `ids=${seeded.ids.length}; holder=${seeded.holder === ADDR.H}`, seeded.ids.length === N && seeded.holder === ADDR.H);
  });
  await seg("P1-ket", async () => {
    A.H1 = await openHolderFresh(browser, "H-may-moi", WORDS.H);
    const got = await waitVault(A.H1.page, N);
    const t0 = await waitTitles(A.H1.page, 20);
    const art1 = await A.H1.page.locator("article").count();
    const pager1 = (await body(A.H1.page)).match(/Trang \d+\/\d+/)?.[0];
    const seen = new Set(t0.map(certOf));
    await A.H1.page.getByRole("button", { name: /Trang sau/ }).first().click(); await sleep(800);
    const t1 = await waitTitles(A.H1.page, 20); const art2 = await A.H1.page.locator("article").count();
    t1.forEach((t) => seen.add(certOf(t)));
    await A.H1.page.getByRole("button", { name: /Trang sau/ }).first().click(); await sleep(800);
    const t2 = await waitTitles(A.H1.page, 5); const art3 = await A.H1.page.locator("article").count();
    t2.forEach((t) => seen.add(certOf(t)));
    const nextDisabled = await A.H1.page.getByRole("button", { name: /Trang sau/ }).first().isDisabled();
    rec("P1.1", `ket ${N} van bang: ${N} vao ket; trang 1 hien 20, trang 2 hien 20, trang 3 hien 5; xem du ${N}, khong trung`,
      "vaoKet=45; 20/20/5 bai; tap hop 45 ma khac nhau; 'Trang 1/3'; trang cuoi het nut Trang sau",
      `vaoKet=${got}; bai=${art1}/${art2}/${art3}; khacNhau=${seen.size}; pager=${pager1}; nutSauTrangCuoiTat=${nextDisabled}`,
      got && art1 === 20 && art2 === 20 && art3 === 5 && seen.size === N && pager1 === "Trang 1/3" && nextDisabled);
    await inspect(A.H1, "ket-45-trang-3");
    const c = A.H1.inbox, by = c.by(), total = c.reqs.length;
    // Ky vong lay tu ma (inbox.ts): scan 1 trang (<200 muc) => 1 scan; 45 ung vien <= 50 => 1 open-batch; 1 ack-batch. Khong co GET /inbox/<tag>.
    const single = c.reqs.filter((x) => x.startsWith("GET /inbox/") && x !== "GET /inbox/scan");
    rec("P1.2", "mo ket tren trinh duyet moi: dem loi goi /api/inbox/* (45 van bang) va khong 429",
      "scan=1, open-batch=1, ack-batch=1 (tong 3), khong GET /inbox/<tag>, 0 loi 429",
      `tong=${total} ${JSON.stringify(by)}; GET-don-le=${single.length}; 429(inbox)=${c.s429}; 429(khac)=${c.other429}`,
      c.n("GET /inbox/scan") === 1 && c.n("POST /inbox/open-batch") === 1 && c.n("POST /inbox/ack-batch") === 1 && total === 3 && single.length === 0 && c.s429 === 0 && c.other429 === 0);
    await A.H1.ctx.close();
  });

  // ======================= P2: chon o trang 1 + trang 2, tao lien ket =======================
  await seg("P2-chia-se", async () => {
    A.H2 = await openHolderFresh(browser, "H-chia-se", WORDS.H);
    await waitVault(A.H2.page, N); await waitTitles(A.H2.page, 20);
    const p = A.H2.page;
    const art1 = p.locator("article").first(); const name1 = certOf(await art1.locator("h3").innerText());
    await art1.getByRole("checkbox").check();
    await p.getByRole("button", { name: /Trang sau/ }).first().click(); await sleep(800); await waitTitles(p, 20);
    const art2 = p.locator("article").first(); const name2 = certOf(await art2.locator("h3").innerText());
    await art2.getByRole("checkbox").check();
    const picked = (await body(p)).match(/(\d+) văn bằng đã chọn/)?.[1];
    await p.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    const l = p.locator('span.hex[title*="/verify/"]').first();
    await l.waitFor({ timeout: 30000 }).catch(() => {});
    const link = (await l.getAttribute("title").catch(() => null)) ?? "";
    const err = (await p.locator("[role=alert], .text-son").allInnerTexts()).join(" | ").replace(/\s+/g, " ").slice(0, 160);
    const v = await H.newActor(browser, "ANON-p2");
    let verdict = "(khong co lien ket)", groups = {}, text = "";
    if (link) {
      await v.page.goto(link); await v.page.getByRole("button", { name: "Xác minh", exact: true }).click();
      const hv = v.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
      if (await visible(hv, 70000)) { await sleep(600); verdict = (await hv.first().innerText()).trim(); }
      groups = await v.page.evaluate(() => Object.fromEntries([...document.querySelectorAll("h3")].filter((h) => /Đúng đơn vị cấp|Toàn vẹn dữ liệu|Hiệu lực văn bằng/.test(h.textContent)).map((h) => [h.textContent.trim(), h.parentElement.innerText.replace(h.textContent, "").trim()])));
      text = await body(v.page);
      await inspect(v, "xac-minh-p2");
    }
    await v.ctx.close();
    const has = (n) => text.includes(n);
    rec("P2.1", "chon 1 van bang o trang 1 va 1 o trang 2, tao lien ket => ban trinh bay co du ca hai, xac minh hop le",
      "'2 van bang da chon'; co lien ket; 'Van bang that' / 3 nhom 'Dat'; trang xac minh co ca hai ma",
      `chon=${picked}; ${name1}+${name2}; link=${!!link}; err="${err}"; ${verdict} | ${JSON.stringify(groups)} | coCaHai=${has(name1)}&${has(name2)}`,
      picked === "2" && !!link && /Văn bằng thật|đều thật/.test(verdict) && Object.keys(groups).length === 3 && Object.values(groups).every((x) => x === "Đạt") && has(name1) && has(name2) && name1 !== name2);
    await A.H2.ctx.close();
  });

  // ======================= P3: tab an => khong goi hop thu =======================
  await seg("P3-tab-an", async () => {
    A.H3 = await openHolderFresh(browser, "H-tab-an", WORDS.H, { clock: true });
    await waitVault(A.H3.page, N);
    const p = A.H3.page, c = A.H3.inbox;
    await sleep(1500); // cho lan dong bo dau xong
    // DOI CHUNG: tab hien, qua 5 phut gia lap => chu ky PHAI chay (neu khong, ca kiem tra 'tab an' vo nghia).
    c.reset(); await p.clock.runFor(5 * 60_000 + 2000); await sleep(1500);
    const ctrl = c.n("GET /inbox/scan");
    // An tab, qua them 1 chu ky (moc 10 phut).
    await p.evaluate(() => { window.__hidden = true; document.dispatchEvent(new Event("visibilitychange")); });
    c.reset(); await p.clock.runFor(5 * 60_000 + 2000); await sleep(1500); // tong 10 phut gia lap: duoi han khoa nhan roi 15 phut cua vi (useWallet IDLE_LOCK_MS)
    const hiddenCalls = c.reqs.length, hiddenBy = JSON.stringify(c.by());
    // Hien lai: dung 1 lan dong bo.
    await p.evaluate(() => { window.__hidden = false; document.dispatchEvent(new Event("visibilitychange")); });
    await sleep(2500);
    const afterShow = c.n("GET /inbox/scan"), afterShowAll = c.reqs.length;
    const byShown = JSON.stringify(c.by());
    await sleep(1500);
    const later = c.reqs.length;
    const diag = (await body(p)).match(/(Đang kiểm tra hộp thư…|Kiểm tra hộp thư ngay)/)?.[0];
    rec("P3.1", "document.hidden=true (dong ho gia): qua them 1 chu ky 5 phut KHONG co loi goi hop thu; hien lai => dong bo dung 1 lan",
      "doi chung (tab hien, 5 phut) scan=1; luc an: 0 loi goi; hien lai: scan=1 va khong them",
      `doiChung=${ctrl}; khiAn=${hiddenCalls} ${hiddenBy}; sauKhiHien: scan=${afterShow} tong=${afterShowAll}; sauThem1.5s=${later}; nutHopThu='${diag}'; hidden=${await p.evaluate(() => document.hidden)}`,
      ctrl === 1 && hiddenCalls === 0 && afterShow === 1 && afterShowAll === 1 && later === 1);
    await A.H3.ctx.close();
  });

  // ======================= P4: admin > 50 muc =======================
  await seg("P4-admin-phan-trang", async () => {
    const mkRows = (n) => Array.from({ length: n }, (_, i) => ({ address: "0x" + (i + 1).toString(16).padStart(64, "0"), did: "did:vnu:0x" + (i + 1).toString(16).padStart(64, "0"), label: `Muc mau ${String(i).padStart(3, "0")}`, createdAt: new Date(Date.now() - i * 1000).toISOString(), activeOnChain: true }));
    const mock = async (page, re, getTotal, urls) => {
      await page.route(re, (route) => {
        const u = new URL(route.request().url()); urls.push(u.search);
        const limit = Number(u.searchParams.get("limit") ?? 50), off = Number(u.searchParams.get("offset") ?? 0);
        route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ success: true, data: mkRows(getTotal()).slice(off, off + limit) }) });
      });
    };
    const rowsOf = (page) => page.locator("tbody tr").count();
    const textOf = async (page, re) => re.test(await body(page));
    for (const [what, actor, url, re, label, emptyMsg] of [
      ["don vi cap", "AD", "/admin?tab=cap-bang", /\/api\/admin\/issuers\?/, "Đơn vị cấp bằng", /Không còn đơn vị cấp bằng ở trang này/],
      ["quan tri vien", "R", "/root", /\/api\/admin\/admins\?limit=50/, "Quản trị viên hiện có", /Không còn quản trị viên ở trang này/],
    ]) {
      const page = A[actor].page; let total = 60; const urls = [];
      await mock(page, re, () => total, urls);
      await spaGo(page, url); await sleep(2500);
      // chi dem bang cua phan dang xet: bang co chua 'Muc mau'
      const tbl = page.locator("table").filter({ hasText: "Muc mau" });
      const r1 = await tbl.locator("tbody tr").count();
      const has0 = await textOf(page, /Muc mau 000/); const has55 = await textOf(page, /Muc mau 055/);
      await page.getByRole("button", { name: /Trang sau/ }).first().click(); await sleep(1500);
      const r2 = await tbl.locator("tbody tr").count();
      const has55b = await textOf(page, /Muc mau 055/), has59 = await textOf(page, /Muc mau 059/), has0b = await textOf(page, /Muc mau 000/);
      const nextOff = await page.getByRole("button", { name: /Trang sau/ }).first().isDisabled();
      rec(`P4.${what === "don vi cap" ? 1 : 2}`, `admin: >50 ${what} (60 muc, page.route): trang 1 co 50, trang 2 co 10 va thay muc 55..59`,
        "trang 1: 50 hang, co muc 000, khong co muc 055; trang 2: 10 hang, co 055 va 059, het nut Trang sau; yeu cau dung limit=50&offset=0/50",
        `${r1}/${r2} hang; t1(000=${has0},055=${has55}); t2(000=${has0b},055=${has55b},059=${has59}); nutSauTat=${nextOff}; url=${JSON.stringify(urls)}`,
        r1 === 50 && !has55 && has0 && r2 === 10 && has55b && has59 && !has0b && nextOff && urls.some((s) => /limit=50&offset=0/.test(s)) && urls.some((s) => /limit=50&offset=50/.test(s)));
      // Trang cuoi rong: dung 50 muc => trang 2 rong nhung van quay lai duoc.
      total = 50;
      await page.reload(); await sleep(2500); // tai lai de ve trang 1 (spaGo cung tuyen khong dat lai trang)
      const nextBtn = page.getByRole("button", { name: /Trang sau/ }).first();
      const hasPager = await nextBtn.isVisible().catch(() => false);
      await nextBtn.click(); await sleep(1500);
      const emptyShown = await textOf(page, emptyMsg);
      const prev = page.getByRole("button", { name: /Trang trước/ }).first();
      const prevOn = await prev.isEnabled().catch(() => false);
      await prev.click(); await sleep(1500);
      const rBack = await tbl.locator("tbody tr").count();
      rec(`P4.${what === "don vi cap" ? 3 : 4}`, `admin: ${what} dung 50 muc => trang 2 rong, van quay lai duoc`,
        "co nut Trang sau; trang 2 bao 'Khong con ... o trang nay'; Trang truoc bat; quay lai thay 50 hang",
        `pager=${hasPager}; thongBaoRong=${emptyShown}; truocBat=${prevOn}; quayLai=${rBack} hang`,
        hasPager && emptyShown && prevOn && rBack === 50);
      await page.unroute(re);
    }
  });

  // ======================= P5-P8: thu hoi lo (CredentialsTab) - DAC TA MOI 03/12/2026 (goi publish) =======================
  // Truoc day P5-P8 do thu hoi lo bang 2 buoc (status_list::revoke tren chi so lay tu CSDL phan trang 100, roi admin_revoke_root) va canh bao
  // chi muc thieu (P6.1-P6.5), loi trang 2 (P7), loi buoc 2 (P8). Dac ta doi 03/12/2026 (hop dong tu lat moi bit trong admin_revoke_root; chi
  // root; chi so lay tu get_root_indices): thu hoi lo la DUNG MOT giao dich, khong phu thuoc CSDL => cac ca "canh bao chi muc thieu" (P6 cu),
  // "trang 2 loi" va "buoc 2 loi" HET Y NGHIA va duoc BO; thay bang cac ca duoi day. Ly do ghi o day: "dac ta doi 03/12/2026, goi publish".
  // GIA DINH GIAO DIEN (fixer theo): nut "Ký và thu hồi cả lô" CHI cho root; admin thuong co nut khop /tạm ngưng cả lô/i (status_list::suspend
  // chi so lay tu get_root_indices), thanh cong hien /Đã tạm ngưng cả lô/i; thu hoi lo thanh cong van hien /Đã thu hồi cả lô|Gốc này đã bị thu hồi/.
  H.allow.push({ re: /^http500 \[R\].*\/view/, why: "P8: 500 co chu y (page.route)" });
  H.allow.push({ re: /^http503 \[(R|AD)\].*\/transactions/, why: "P8: 503 co chu y (page.route)" });
  H.allow.push({ re: /^http500 \[AD\].*\/admin\/issuers\/.*\/credentials/, why: "P7: 500 co chu y (page.route)" });
  H.allow.push({ re: /^console\.error \[(R|AD)\].*(500|503)/, why: "P7/P8: loi tai nguyen co chu y" });
  const a = () => A.R; // ROOT thu hoi lo (D1/F1)
  const DONE = /Đã thu hồi cả lô|Gốc này đã bị thu hồi/;
  const revFor = (issuer) => async () => (await H.chainLog()).log.filter((l) => l.success && l.fn === "status_list::revoke" && String(l.args[0]).toLowerCase() === issuer);
  const rootTx = async (root) => (await H.chainLog()).log.filter((l) => l.fn === "vc_anchor::admin_revoke_root" && String(l.args[0]).toLowerCase() === root);
  const meta = async (issuer) => await H.view("status_list::get_list_meta", [issuer]);
  // admin thuong tra van bang: khong co o "Go lai 8 ky tu" cua thu hoi lo, nen doi theo nut "Tam ngung ca lo"
  async function lookupAdmin(who, vcId) {
    await spaGo(who.page, "/admin?tab=van-bang"); await sleep(600);
    await who.page.getByLabel("Mã văn bằng").fill(vcId);
    await who.page.getByRole("button", { name: "Tra văn bằng" }).click();
    await who.page.getByRole("button", { name: /tạm ngưng cả lô/i }).first().waitFor({ timeout: 20000 });
  }

  await seg("P5-lo-120", async () => {
    const b = await seedAdminBatch({ chainCount: 120, dbRows: 120 });
    const reqs = [];
    a().page.on("request", (r) => { if (/\/admin\/issuers\/.*\/credentials\?/.test(r.url())) reqs.push(new URL(r.url()).search); });
    await lookup(a(), b.ids[0]);
    const btn = await armBatch(a(), "Khoa don vi bi lo P5", b.root);
    await btn.click();
    const ok = await visible(a().page.getByText(DONE), 60000);
    const rr = await rootTx(b.root); const rv = await revFor(b.issuer)(); const m = await meta(b.issuer);
    rec("P5.1", "root thu hoi lo 120 van bang: DUNG MOT giao dich (admin_revoke_root cua root), 0 status_list::revoke, 0 yeu cau danh sach CSDL; chuoi: 120 bit revoked",
      "UI thanh cong; 1 admin_revoke_root thanh cong boi root; 0 status_list::revoke; 0 yeu cau /admin/issuers/*/credentials?; get_list_meta.revoked=120",
      `ui=${ok}; txRoot=${rr.length} thanhCong=${rr.filter((l) => l.success).length} boiRoot=${rr.every((l) => l.sender === ADDR.R)}; txRevoke=${rv.length}; yeuCauDanhSach=${reqs.length}; revokedTrenChuoi=${m[2]}`,
      ok && rr.length === 1 && rr[0].success && rr[0].sender === ADDR.R && rv.length === 0 && reqs.length === 0 && m[2] === "120");
    await inspect(a(), "p5-thu-hoi-lo-120");
    a().page.removeAllListeners("request");
  });

  await seg("P6a-csdl-thieu-hang", async () => {
    // Chuoi: lo 8 chi so; CSDL chi co 1 hang (du de tra cuu). Truoc day gui theo CSDL => thieu 7 chi so. Nay hop dong lat DU 8.
    const b = await seedAdminBatch({ chainCount: 8, dbRows: 1 });
    await lookup(a(), b.ids[0]);
    const btn = await armBatch(a(), "Khoa lo P6a", b.root);
    await btn.click();
    const ok = await visible(a().page.getByText(DONE), 60000);
    await sleep(1200);
    const rr = await rootTx(b.root); const rv = await revFor(b.issuer)(); const m = await meta(b.issuer);
    const t = await body(a().page);
    const warn = /Chỉ mục có|Không đọc được số văn bằng của lô|nhiều hơn/.test(t);
    const gri = ((await H.view("vc_anchor::get_root_indices", [b.root]))[0] ?? []).map(String);
    rec("P6.1", "CSDL thieu hang (chuoi 8 chi so, CSDL 1 hang): root thu hoi lo => 1 tx, du 8 bit revoked tren chuoi, khong canh bao chi muc",
      "1 admin_revoke_root; 0 status_list::revoke; get_list_meta.revoked=8; get_root_indices dai 8; khong co 'Chi muc co ...'",
      `ui=${ok}; txRoot=${rr.length}; txRevoke=${rv.length}; revokedTrenChuoi=${m[2]}; get_root_indices=${gri.length}; canhBao=${warn}`,
      ok && rr.length === 1 && rr[0].success && rv.length === 0 && m[2] === "8" && gri.length === 8 && !warn);
    await inspect(a(), "p6a-csdl-thieu");
  });

  await seg("P6b-khong-hang-nao-co-chi-so", async () => {
    // CSDL co 3 hang, KHONG hang nao co status_index (du lieu cu): thu hoi lo van lat du 3 bit tren chuoi.
    const b = await seedAdminBatch({ chainCount: 3, dbRows: 3, indexed: 0 });
    await lookup(a(), b.ids[0]);
    const btn = await armBatch(a(), "Khoa lo P6b", b.root);
    await btn.click();
    const ok = await visible(a().page.getByText(DONE), 60000);
    const rr = await rootTx(b.root); const rv = await revFor(b.issuer)(); const m = await meta(b.issuer);
    rec("P6.2", "CSDL khong hang nao co chi so (chuoi 3 chi so): root thu hoi lo => 1 tx, 3 bit revoked tren chuoi",
      "1 admin_revoke_root; 0 status_list::revoke; get_list_meta.revoked=3",
      `ui=${ok}; txRoot=${rr.length}; txRevoke=${rv.length}; revokedTrenChuoi=${m[2]}`, ok && rr.length === 1 && rr[0].success && rv.length === 0 && m[2] === "3");
    await inspect(a(), "p6b-khong-chi-so");
  });

  await seg("P6c-xoa-het-hang-sau-khi-tra-cuu", async () => {
    // Tra cuu xong roi XOA het hang CSDL cua lo (mo phong CSDL mat/chua dong bo): chuoi van la nguon su that.
    const b = await seedAdminBatch({ chainCount: 5, dbRows: 5 });
    await lookup(a(), b.ids[0]);
    const btn = await armBatch(a(), "Khoa lo P6c", b.root);
    sql(`DELETE FROM credentials WHERE merkle_root = ${q(b.root)};`);
    await btn.click();
    // Sau khi xong, giao dien tra cuu lai van bang vua xoa khoi CSDL (404) nen co the xoa thong bao: ket qua do bang CHUOI (khong bang chu tren man hinh).
    let ok = false; for (let i = 0; i < 120 && !ok; i++) { ok = (await rootTx(b.root)).some((l) => l.success); if (!ok) await sleep(500); }
    const rr = await rootTx(b.root); const rv = await revFor(b.issuer)(); const m = await meta(b.issuer);
    rec("P6.3", "xoa het hang CSDL cua lo SAU khi tra cuu: root thu hoi lo => van 1 tx, 5 bit revoked (khong phu thuoc CSDL)",
      "1 admin_revoke_root; 0 status_list::revoke; get_list_meta.revoked=5",
      `chuoiCoTx=${ok}; txRoot=${rr.length}; txRevoke=${rv.length}; revokedTrenChuoi=${m[2]}`, ok && rr.length === 1 && rr[0].success && rv.length === 0 && m[2] === "5");
    await inspect(a(), "p6c-xoa-hang");
  });

  await seg("P7-admin-khong-thay-nut-thu-hoi-lo-co-tam-ngung-lo", async () => {
    // Lo 120 chi so (> 100 cua trang CSDL), CSDL chi 3 hang; trang danh sach CSDL (neu co goi) tra 500: admin thuong KHONG co nut
    // thu hoi lo, co "Tam ngung ca lo" gui 1 tx status_list::suspend voi DU 120 chi so lay tu get_root_indices.
    const b = await seedAdminBatch({ chainCount: 120, dbRows: 3 });
    const page = A.AD.page;
    await page.route(/\/admin\/issuers\/.*\/credentials\?/, (route) => route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "loi gia lap danh sach CSDL" }) }));
    await lookupAdmin(A.AD, b.ids[0]);
    const revBtn = await page.getByRole("button", { name: /thu hồi cả lô/i }).count();
    await page.getByLabel(/^Lý do \(bắt buộc/).fill("Ra soat lo P7");
    const kb = page.getByLabel(/Gõ lại 8 ký tự đầu/); if (await kb.count()) await kb.fill(b.root.slice(2, 10));
    const before = (await txAll("status_list::suspend", ADDR.AD)).length;
    const btn = page.getByRole("button", { name: /tạm ngưng cả lô/i }).first();
    const en = await btn.isEnabled().catch(() => false);
    // 92.11: cho lan tra lai (refresh) sau giao dich xong roi moi kiem banner con hien thi (bat dot bien "luon reset")
    const refetch = en ? page.waitForResponse((r) => r.request().method() === "GET" && r.url().includes(`/admin/credentials/${encodeURIComponent(b.ids[0])}`) && r.status() === 200, { timeout: 60000 }).then(() => true, () => false) : Promise.resolve(false);
    if (en) await btn.click();
    const refetched = await refetch; await sleep(1500);
    const ok = en && refetched && await visible(page.getByText(/Đã tạm ngưng cả lô/i), 5000);
    await page.unroute(/\/admin\/issuers\/.*\/credentials\?/);
    const txs = (await txAll("status_list::suspend", ADDR.AD)).slice(before).filter((l) => l.success);
    const sent = txs.flatMap(argIdx);
    const gri = ((await H.view("vc_anchor::get_root_indices", [b.root]))[0] ?? []).map(Number);
    const m = await meta(b.issuer);
    rec("P7.1", "admin thuong tren lo 120 chi so (CSDL 3 hang, danh sach CSDL loi 500): khong co nut thu hoi lo; 'Tam ngung ca lo' gui 1 tx suspend du 120 chi so = get_root_indices",
      "0 nut thu hoi lo; 1 tx suspend cua AD voi 120 chi so == get_root_indices; get_list_meta.suspended=120; 0 admin_revoke_root cua AD",
      `nutThuHoiLo=${revBtn}; nutBat=${en}; ui=${ok}; txSuspend=${txs.length}; gui=${sent.length}; khop=${JSON.stringify(sent) === JSON.stringify(gri)}; get_root_indices=${gri.length}; suspendedTrenChuoi=${m[3]}; adminRevokeRoot=${(await rootTx(b.root)).length}`,
      revBtn === 0 && en && ok && txs.length === 1 && sent.length === 120 && JSON.stringify(sent) === JSON.stringify(gri) && m[3] === "120" && (await rootTx(b.root)).length === 0);
    await inspect(A.AD, "p7-admin-tam-ngung-lo-120");
  });

  await seg("P8-giao-dich-loi", async () => {
    // Giao dich thu hoi lo bi fullnode tu choi (503) o lan gui dau: khong co hieu ung nao tren chuoi, UI KHONG noi 'da thu hoi',
    // nut bat lai; bam lai thanh cong, dung 1 admin_revoke_root.
    const b = await seedAdminBatch({ chainCount: 3, dbRows: 3 });
    const page = a().page; let n = 0;
    await page.route(/\/v1\/transactions$/, (route) => { if (route.request().method() !== "POST") return route.continue(); n++; return n === 1 ? route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ message: "mock: giao dich loi", error_code: "internal_error" }) }) : route.continue(); });
    await lookup(a(), b.ids[0]);
    const btn = await armBatch(a(), "Khoa lo P8", b.root);
    await btn.click();
    await sleep(6000);
    const t1 = await body(page);
    const m1 = await meta(b.issuer); const rr1 = (await rootTx(b.root)).filter((l) => l.success).length;
    const saiLoi = DONE.test(t1) && !/chưa|không thành công|thất bại|lỗi/i.test(t1);
    const again = await btn.isEnabled().catch(() => false);
    if (again) await btn.click();
    const ok = again && await visible(page.getByText(DONE), 60000);
    const rr2 = (await rootTx(b.root)).filter((l) => l.success).length; const m2 = await meta(b.issuer);
    rec("P8.1", "giao dich thu hoi lo loi 503 o lan dau: 0 hieu ung tren chuoi, UI khong noi 'da thu hoi'; bam lai => 1 admin_revoke_root, 3 bit revoked",
      "lan 1: 0 admin_revoke_root thanh cong, revoked=0, khong 'Da thu hoi ca lo'; nut bat lai; lan 2: 1 tx, revoked=3",
      `lan1: txRoot=${rr1} revoked=${m1[2]} noiSaiDaThuHoi=${saiLoi}; nutBatLai=${again}; lan2: ui=${ok} txRoot=${rr2} revoked=${m2[2]}; lanGui=${n}`,
      rr1 === 0 && m1[2] === "0" && !saiLoi && again && ok && rr2 === 1 && m2[2] === "3");
    await inspect(a(), "p8");
    await page.unroute(/\/v1\/transactions$/);
  });
} finally {
  H.report({ phase: 3 });
  await browser.close();
}
