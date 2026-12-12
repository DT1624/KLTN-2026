// PHA 3 (TASK 90.6): giao dien cua vong 89-90 (phan trang 12 muc/trang theo dac ta 101, giam goi nen, thu hoi lo 120) tren fullnode GIA.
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
import { createHarness, findChrome, UI, OUT, sleep, CHAIN, acceptPending, readGroups, pickReason, discloseAll } from "./lib.mjs";
import { ROOT_MNEMONIC } from "./config.mjs";

const HERE = path.dirname(new URL(import.meta.url).pathname);
const ROOTDIR = path.resolve(HERE, "..", "..");
const TSX = path.join(ROOTDIR, "tests/node_modules/.bin/tsx");
const DB = "vnu_trust_ui";
const DB_USER = ((fs.existsSync(path.join(ROOTDIR, ".env")) ? fs.readFileSync(path.join(ROOTDIR, ".env"), "utf8") : "").match(/^DB_USER=(.*)$/m) ?? [])[1] ?? "vnu_trust";
const H = createHarness(3);
const { rec, inspect, spaGo, visible, body, txAll } = H;
// P3_SEGS="P3,P6" chi chay cac doan co ten bat dau bang mot trong cac tien to do (S0* va P1-gieo luon chay); de lap nhanh khi go loi.
const ONLY0 = (process.env.P3_SEGS ?? "").split(",").filter(Boolean);
// TASK 136.5: DEPS = {tien to doan -> cac tien to doan tien quyet}; khi co bo loc, tu keo theo (de quy) va in danh sach doan thuc chay.
// Hien chua doan nao can doan khac (kiem bang quet moi gia tri segs cua ui.py, 0 HONG tren ma goc); them dong vao day khi co.
const DEPS = {};
const closure = (xs) => { const out = new Set(xs), todo = [...xs]; while (todo.length) { for (const k of Object.keys(DEPS)) if (todo[0].startsWith(k) || k.startsWith(todo[0])) for (const d of DEPS[k]) if (!out.has(d)) { out.add(d); todo.push(d); } todo.shift(); } return [...out]; };
const ONLY = closure(ONLY0);
if (ONLY.length) console.log(`P3_SEGS: yeu cau=[${ONLY0}]; thuc chay (kem tien quyet, S0* va P1-gieo luon chay)=[${ONLY}]`);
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
// 143.7: truy van CSDL cach ly (-At: chi gia tri, cot ngan boi '|'); nguon doc lap voi giao dien va voi tuyen dich vu.
function sqlq(text) {
  return execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-At", "-v", "ON_ERROR_STOP=1", "-U", DB_USER, DB], { input: text, encoding: "utf8" }).trim();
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
const seedHolderVault = (issuerWords, holderWords, n, startIndex, tag, legacyLast = false) => {
  const out = JSON.parse(execFileSync(TSX, [path.join(HERE, "seed-p3.mts"), JSON.stringify({ issuerWords, holderWords, n, startIndex, tag, legacyLast })], { encoding: "utf8", maxBuffer: 1 << 28 }));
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
// 05/12/2026: van bang moi nam o muc cho nhan; nhan het roi moi dem so van bang trong ket.
const waitVault = async (page, n, ms = 90000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if ((await vaultCount(page)) === n) return true; await acceptPending(page, 3000); await sleep(500); } return false; };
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
  await pickReason(a.page, /^Lý do/, reason);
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
    await spaGo(A.R.page, "/root?muc=cap-quyen");
    await A.R.page.getByLabel("Địa chỉ ví").fill(ADDR.AD);
    await A.R.page.getByRole("button", { name: "Ký và cấp quyền quản trị viên" }).click();
    const g = await visible(A.R.page.getByText("Đã cấp quyền quản trị viên"), 40000);
    await spaGo(A.R.page, "/admin?tab=cap-bang&muc=phe-duyet");
    await A.R.page.getByLabel(/Địa chỉ ví đơn vị/).fill(ADDR.B);
    await A.R.page.getByLabel(/Chứng chỉ ngắn hạn/).check();
    await A.R.page.getByLabel("Tên đơn vị").fill("Trường Đại học Kinh tế (pha 3)"); // 116 (A1)
    await A.R.page.getByRole("button", { name: "Ký và phê duyệt" }).click();
    const ap = await visible(A.R.page.getByText("Đã phê duyệt đơn vị cấp bằng"), 40000);
    rec("S0.2", "root cap admin cho AD va duyet B (mask co bit 16)", "UI bao ca hai", `grant=${g}; approve=${ap}`, g && ap);
    await H.relogin(A.AD);
  });

  // ======================= P1: ket > 20 van bang =======================
  const N = 45;
  let seeded;
  await seg("P1-gieo", async () => {
    seeded = seedHolderVault(WORDS.B.join(" "), WORDS.H.join(" "), N, 0, "A", true);
    await postJson("/v1/__seed", seeded.chain);
    rec("P1.0", `gieo ${N} van bang that (ky + niem phong) vao hop thu mu + goc/chi so tren fullnode gia`, `${N} hang credentials/vc_envelopes; fullnode co goc count=${N}`, `ids=${seeded.ids.length}; holder=${seeded.holder === ADDR.H}`, seeded.ids.length === N && seeded.holder === ADDR.H);
  });
  await seg("P1-ket", async () => {
    // Dac ta 101: 12 muc/trang (truoc day 20). 45 van bang => 12/12/12/9, "Trang 1/4".
    A.H1 = await openHolderFresh(browser, "H-may-moi", WORDS.H);
    const got = await waitVault(A.H1.page, N);
    const t0 = await waitTitles(A.H1.page, 12);
    const art1 = await A.H1.page.locator("article").count();
    const pager1 = (await body(A.H1.page)).match(/Trang \d+\/\d+/)?.[0];
    const seen = new Set(t0.map(certOf));
    const arts = [art1];
    for (const want of [12, 12, 9]) {
      // tryClick (dinh nghia o P9 bang function-hoisting khong dung duoc), dung click co han: neu nut khong bam duoc thi ca hong theo so bai, khong ngat doan
      await A.H1.page.getByRole("button", { name: /Trang sau/ }).first().click({ timeout: 4000 }).catch(() => {}); await sleep(800);
      const t = await waitTitles(A.H1.page, want, 4000); arts.push(await A.H1.page.locator("article").count());
      t.forEach((x) => seen.add(certOf(x)));
    }
    const nextDisabled = await A.H1.page.getByRole("button", { name: /Trang sau/ }).first().isDisabled();
    rec("P1.1", `ket ${N} van bang: ${N} vao ket; moi trang 12 (dac ta 101); 12/12/12/9 bai; xem du ${N}, khong trung`,
      "vaoKet=45; 12/12/12/9 bai; tap hop 45 ma khac nhau; 'Trang 1/4'; trang cuoi het nut Trang sau",
      `vaoKet=${got}; bai=${arts.join("/")}; khacNhau=${seen.size}; pager=${pager1}; nutSauTrangCuoiTat=${nextDisabled}`,
      got && arts.join("/") === "12/12/12/9" && seen.size === N && pager1 === "Trang 1/4" && nextDisabled);
    await inspect(A.H1, "ket-45-trang-4");
    const c = A.H1.inbox, by = c.by(), total = c.reqs.length;
    // Ky vong lay tu ma (inbox.ts): scan 1 trang (<200 muc) => 1 scan; 45 ung vien <= 50 => 1 open-batch; 1 ack-batch. Khong co GET /inbox/<tag>.
    // 137.11 (#3, dac ta doi): ket moi chua co con tro => them DUNG 1 lan GET /inbox/marks de chon moc thang (tong 4, truoc day 3).
    const single = c.reqs.filter((x) => x.startsWith("GET /inbox/") && x !== "GET /inbox/scan" && x !== "GET /inbox/marks");
    rec("P1.2", "mo ket tren trinh duyet moi: dem loi goi /api/inbox/* (45 van bang) va khong 429",
      "marks=1, scan=1, open-batch=1, ack-batch=1 (tong 4), khong GET /inbox/<tag>, 0 loi 429",
      `tong=${total} ${JSON.stringify(by)}; GET-don-le=${single.length}; 429(inbox)=${c.s429}; 429(khac)=${c.other429}`,
      c.n("GET /inbox/marks") === 1 && c.n("GET /inbox/scan") === 1 && c.n("POST /inbox/open-batch") === 1 && c.n("POST /inbox/ack-batch") === 1 && total === 4 && single.length === 0 && c.s429 === 0 && c.other429 === 0);
    await A.H1.ctx.close();
  });

  // ======================= P2: chon o trang 1 + trang 2, tao lien ket =======================
  await seg("P2-chia-se", async () => {
    A.H2 = await openHolderFresh(browser, "H-chia-se", WORDS.H);
    await waitVault(A.H2.page, N); await waitTitles(A.H2.page, 12);
    const p = A.H2.page;
    const art1 = p.locator("article").first(); const name1 = certOf(await art1.locator("h3").innerText());
    await art1.getByRole("checkbox").check();
    await p.getByRole("button", { name: /Trang sau/ }).first().click(); await sleep(800); await waitTitles(p, 12);
    const art2 = p.locator("article").first(); const name2 = certOf(await art2.locator("h3").innerText());
    await art2.getByRole("checkbox").check();
    const picked = (await body(p)).match(/(\d+) văn bằng đã chọn/)?.[1];
    await discloseAll(p);
    await p.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    // Giao dien lien ket chia se doi (commit dbbbd85, QR): lien ket nam trong o nhap aria-label "Lien ket chia se", khong con span.hex[title]
    const l = p.getByLabel("Liên kết chia sẻ");
    await l.waitFor({ timeout: 30000 }).catch(() => {});
    const link = (await l.inputValue().catch(() => "")) ?? "";
    const err = (await p.locator("[role=alert], .text-son").allInnerTexts()).join(" | ").replace(/\s+/g, " ").slice(0, 160);
    const v = await H.newActor(browser, "ANON-p2");
    let verdict = "(khong co lien ket)", groups = {}, text = "";
    if (link) {
      await v.page.goto(link); await v.page.getByRole("button", { name: "Xác minh", exact: true }).click();
      const hv = v.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
      if (await visible(hv, 70000)) { await sleep(600); verdict = (await hv.first().innerText()).trim(); }
      groups = await readGroups(v.page);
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

  // ======================= P4: admin nhieu muc (dac ta 101: 12 muc/trang) =======================
  // Vong 140: danh sach doc tu chuoi qua GET /admin/roster/{kind}?status=&limit=&offset= tra {items,total,counts}. May chu
  // tra TONG nen giao dien biet so trang: 60 muc => "Trang x/5"; dung 12 muc => khong co nut Trang sau (khong con trang rong).
  await seg("P4-admin-phan-trang", async () => {
    const mkRows = (n) => Array.from({ length: n }, (_, i) => ({ address: "0x" + (i + 1).toString(16).padStart(64, "0"), status: "active",
      approvedBy: "0x" + "1".padStart(64, "0"), approvedByLabel: "", approvedAt: 1796000000 - i, statusUpdatedAt: 0, expiresAt: 0, vcTypeMask: 1,
      reason: "", version: 1, label: `Muc mau ${String(i).padStart(3, "0")}`, did: "", registered: true }));
    const mock = async (page, re, getTotal, urls) => {
      await page.route(re, (route) => {
        const u = new URL(route.request().url()); urls.push(u.search);
        const limit = Number(u.searchParams.get("limit") ?? 12), off = Number(u.searchParams.get("offset") ?? 0);
        const all = mkRows(getTotal());
        route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ success: true, data: { items: all.slice(off, off + limit), total: all.length, counts: { all: all.length, active: all.length } } }) });
      });
    };
    const textOf = async (page, re) => re.test(await body(page));
    for (const [what, actor, url, re] of [
      ["don vi cap", "AD", "/admin?tab=cap-bang", /\/api\/admin\/roster\/issuers\?/],
      ["quan tri vien", "R", "/root", /\/api\/admin\/roster\/admins\?/],
    ]) {
      const page = A[actor].page; let total = 60; const urls = [];
      await mock(page, re, () => total, urls);
      await spaGo(page, url); await sleep(2500);
      const tbl = page.locator("table").filter({ hasText: "Muc mau" });
      const r1 = await tbl.locator("tbody tr").count();
      const has0 = await textOf(page, /Muc mau 000/); const has12 = await textOf(page, /Muc mau 012/); const pg1 = await textOf(page, /Trang 1\/5/);
      await page.getByRole("button", { name: /Trang sau/ }).first().click({ timeout: 4000 }).catch(() => {}); await sleep(1500);
      const r2 = await tbl.locator("tbody tr").count();
      const has12b = await textOf(page, /Muc mau 012/), has23 = await textOf(page, /Muc mau 023/), has24 = await textOf(page, /Muc mau 024/), has0b = await textOf(page, /Muc mau 000/);
      for (let i = 0; i < 3; i++) { await page.getByRole("button", { name: /Trang sau/ }).first().click({ timeout: 4000 }).catch(() => {}); await sleep(900); }
      const r5 = await tbl.locator("tbody tr").count();
      const has59 = await textOf(page, /Muc mau 059/), has48 = await textOf(page, /Muc mau 048/);
      const lastOff = await page.getByRole("button", { name: /Trang sau/ }).first().isDisabled().catch(() => false);
      rec(`P4.${what === "don vi cap" ? 1 : 2}`, `admin: nhieu ${what} (60 muc, page.route /admin/roster), 12 muc/trang: trang 1 co 12 (Trang 1/5), trang 2 co 012..023, trang 5 co 048..059 va het Trang sau`,
        "trang 1: 12 hang, 000, khong 012, 'Trang 1/5'; trang 2: 12 hang, 012+023, khong 000/024; trang 5: 12 hang, 048+059, nut Trang sau tat; yeu cau status=active&limit=12&offset=0/12/48",
        `${r1}/${r2}/${r5} hang; t1(000=${has0},012=${has12},1/5=${pg1}); t2(000=${has0b},012=${has12b},023=${has23},024=${has24}); t5(048=${has48},059=${has59},sauTat=${lastOff}); url=${JSON.stringify(urls)}`,
        r1 === 12 && !has12 && has0 && pg1 && r2 === 12 && has12b && has23 && !has24 && !has0b && r5 === 12 && has48 && has59 && lastOff
          && urls.some((s) => /status=active&limit=12&offset=0/.test(s)) && urls.some((s) => /limit=12&offset=12/.test(s)) && urls.some((s) => /limit=12&offset=48/.test(s)));
      total = 12;
      await page.reload(); await sleep(2500);
      const hasPager = await page.getByRole("button", { name: /Trang sau/ }).first().isVisible().catch(() => false);
      const rOnly = await tbl.locator("tbody tr").count();
      rec(`P4.${what === "don vi cap" ? 3 : 4}`, `admin: ${what} dung 12 muc => 1 trang, khong hien nut Trang sau (may chu tra tong)`,
        "12 hang, khong co Pager", `hang=${rOnly}; pager=${hasPager}`, rOnly === 12 && !hasPager);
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
    const btn = await armBatch(a(), "Lộ khoá", b.root);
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
    const btn = await armBatch(a(), "Lộ khoá", b.root);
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
    const btn = await armBatch(a(), "Lộ khoá", b.root);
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
    const btn = await armBatch(a(), "Lộ khoá", b.root);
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
    // Dac ta 101: trang giao dien nay la 12 muc; lo 120 chi so van lon hon nhieu lan 1 trang (truoc day so voi trang 100) va chi so lay tu CHUOI, khong tu trang. CSDL chi 3 hang; trang danh sach CSDL (neu co goi) tra 500: admin thuong KHONG co nut
    // thu hoi lo, co "Tam ngung ca lo" gui 1 tx status_list::suspend voi DU 120 chi so lay tu get_root_indices.
    const b = await seedAdminBatch({ chainCount: 120, dbRows: 3 });
    const page = A.AD.page;
    await page.route(/\/admin\/issuers\/.*\/credentials\?/, (route) => route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "loi gia lap danh sach CSDL" }) }));
    await lookupAdmin(A.AD, b.ids[0]);
    const revBtn = await page.getByRole("button", { name: /thu hồi cả lô/i }).count();
    await pickReason(page, /^Lý do \(bắt buộc/, "Quyết định quản trị");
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
    const btn = await armBatch(a(), "Lộ khoá", b.root);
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

  // ======================= P9: dac ta 101 - moi danh sach giao dien 12 muc/trang =======================
  // Du lieu lon cua P9a, P9d, P9e, P9f duoc GIA LAP bang page.route (trang chi la phep cat o giao dien; backend that da duoc P4 kiem rieng);
  // P9b (Verify 15 van bang) va P9c (ReviewPanel) dung du lieu gieo that + fullnode gia co trang thai.
  // Ly do cac ca: "dac ta 101: 12 muc/trang"; ReviewPanel phai GIU cac muc da chon khi chuyen trang.
  const tryClick = (loc, ms = 4000) => loc.click({ timeout: ms }).then(() => true, () => false);
  const nextBtn = (page) => page.getByRole("button", { name: /Trang sau/ }).first();
  const prevBtn = (page) => page.getByRole("button", { name: /Trang trước/ }).first();
  const pagerTxt = async (page) => (await body(page)).match(/Trang \d+(\/\d+)?/)?.[0] ?? "(khong co Pager)";
  const mkNamed = (prefix, n) => Array.from({ length: n }, (_, i) => ({ address: "0x" + (i + 1).toString(16).padStart(64, "0"), did: "did:vnu:0x" + (i + 1).toString(16).padStart(64, "0"), label: `${prefix} ${String(i).padStart(3, "0")}`, createdAt: new Date(Date.now() - i * 1000).toISOString(), activeOnChain: true }));
  /** Gia lap danh sach phia may chu (limit/offset) va ghi lai chuoi truy van. */
  const mockList = async (page, re, rowsAll, urls, dflt = 12) => page.route(re, (route) => {
    const u = new URL(route.request().url()); urls.push(u.search);
    const limit = Number(u.searchParams.get("limit") ?? dflt), off = Number(u.searchParams.get("offset") ?? 0);
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ success: true, data: rowsAll.slice(off, off + limit) }) });
  });

  await seg("P9a-tong-quan-quan-tri-vien", async () => {
    // Vong 140: admin KHONG xem danh sach quan tri vien (chi root, o /root). Tong quan cua admin khong goi /admin/admins
    // hay /admin/roster/admins, khong co o "Quan tri vien dang hoat dong"; co o "Don vi cap bang dang hoat dong" doc tu chuoi.
    const page = A.AD.page, urls = [];
    const hook = (r) => { if (/\/api\/admin\/(admins|roster\/admins)/.test(r.url())) urls.push(r.url()); };
    page.on("request", hook);
    await spaGo(page, "/admin?tab=danh-tinh"); await sleep(1500);
    await spaGo(page, "/admin?tab=tong-quan"); await sleep(3000);
    const t = await body(page);
    page.off("request", hook);
    rec("P9.1", "OverviewTab cua admin: khong goi danh sach quan tri vien, khong co o 'Quan tri vien dang hoat dong'; co o 'Don vi cap bang dang hoat dong'",
      "0 yeu cau /admin/admins|roster/admins; khong co chu 'Quản trị viên đang hoạt động'; co 'Đơn vị cấp bằng đang hoạt động'",
      `yeuCau=${JSON.stringify(urls)}; qtv=${/Quản trị viên đang hoạt động/.test(t)}; donVi=${/Đơn vị cấp bằng đang hoạt động/.test(t)}`,
      urls.length === 0 && !/Quản trị viên đang hoạt động/.test(t) && /Đơn vị cấp bằng đang hoạt động/.test(t));
  });

  await seg("P9b-verify-15-van-bang", async () => {
    // Dac ta 101 muc 11: ban trinh bay 15 van bang => trang 1 co 12, co Pager, trang 2 co 3. (Cung kiem: muc chon giu khi sang trang o Ket.)
    const h = await openHolderFresh(browser, "H-vp15", WORDS.H);
    await waitVault(h.page, N); await waitTitles(h.page, 12);
    const p = h.page;
    const boxes = p.locator("article").getByRole("checkbox");
    for (let i = 0; i < 12; i++) await p.locator("article").nth(i).getByRole("checkbox").check();
    await p.getByRole("button", { name: /Trang sau/ }).first().click(); await sleep(800); await waitTitles(p, 12);
    for (let i = 0; i < 3; i++) await p.locator("article").nth(i).getByRole("checkbox").check();
    const picked = (await body(p)).match(/(\d+) văn bằng đã chọn/)?.[1];
    await discloseAll(p);
    await p.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    // Giao dien lien ket chia se doi (commit dbbbd85, QR): lien ket nam trong o nhap aria-label "Lien ket chia se", khong con span.hex[title]
    const l = p.getByLabel("Liên kết chia sẻ");
    await l.waitFor({ timeout: 30000 }).catch(() => {});
    const link = (await l.inputValue().catch(() => "")) ?? "";
    const v = await H.newActor(browser, "ANON-p9b");
    let n1 = -1, n2 = -1, pg1 = "(khong co Pager)", clicked = false, verdict = "(khong co lien ket)";
    if (link) {
      await v.page.goto(link); await v.page.getByRole("button", { name: "Xác minh", exact: true }).click();
      const hv = v.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
      if (await visible(hv, 70000)) { await sleep(600); verdict = (await hv.first().innerText()).trim(); }
      const sec = v.page.locator("section").filter({ has: v.page.locator("h2", { hasText: /^Văn bằng trong bản trình bày$/ }) });
      n1 = await sec.locator("li:has(h3)").count(); pg1 = await pagerTxt(v.page);
      clicked = await tryClick(nextBtn(v.page)); await sleep(800);
      n2 = await sec.locator("li:has(h3)").count();
      await inspect(v, "verify-15");
    }
    await v.ctx.close();
    rec("P9.2", "Verify: ban trinh bay 15 van bang => 'Van bang trong ban trinh bay' trang 1 co 12 muc, co Pager 'Trang 1/2', trang 2 co 3 (dac ta 101)",
      "da chon 15; co lien ket; trang 1: 12 muc, Pager 'Trang 1/2'; sang trang 2: 3 muc",
      `chon=${picked}; link=${!!link}; ${verdict}; trang1=${n1}; pager='${pg1}'; bamSau=${clicked}; trang2=${n2}`,
      picked === "15" && !!link && n1 === 12 && pg1 === "Trang 1/2" && clicked && n2 === 3);
    await h.ctx.close();
  });

  await seg("P9g-bao-cao-may-chu-chip-dat", async () => {
    // Yeu cau bo sung vong 101: o "Bao cao cua may chu (tham khao)", phep tham khao dat hien chip XANH "Dat", khong con chip xam "Tham khao".
    // Lien ket that (1 van bang), bat o "Gui ban trinh bay len may chu", xac minh voi backend Go that + fullnode gia.
    const h = await openHolderFresh(browser, "H-vp-srv", WORDS.H);
    await waitVault(h.page, N); await waitTitles(h.page, 12);
    const p = h.page;
    await p.locator("article").nth(0).getByRole("checkbox").check();
    await discloseAll(p);
    await p.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    const l = p.getByLabel("Liên kết chia sẻ");
    await l.waitFor({ timeout: 30000 }).catch(() => {});
    const link = (await l.inputValue().catch(() => "")) ?? "";
    const v = await H.newActor(browser, "ANON-p9g");
    let nAdv = -1, okChips = -1, grayThamKhao = -1, grayBadgeInDetails = -1, advTxt = "(khong co)", hasSrv = false;
    if (link) {
      await v.page.goto(link);
      await v.page.getByText(/Gửi bản trình bày lên máy chủ/).click();
      await v.page.getByRole("button", { name: "Xác minh", exact: true }).click();
      const det = v.page.locator("details").filter({ hasText: "Báo cáo của máy chủ (tham khảo)" });
      hasSrv = await visible(det, 70000);
      if (hasSrv) {
        await det.locator("summary").click(); await sleep(600);
        const rows = det.locator("ol > li");
        const advRows = rows.filter({ hasText: /Đơn vị cấp còn được tin cậy|Đơn vị cấp còn hoạt động/ });
        nAdv = await advRows.count();
        const chipTexts = []; for (let i = 0; i < nAdv; i++) chipTexts.push((await advRows.nth(i).locator("span.chip").last().innerText()).trim());
        advTxt = JSON.stringify(chipTexts);
        okChips = chipTexts.filter((t) => t === "Đạt").length;
        grayThamKhao = await det.locator("span.chip", { hasText: /^Tham khảo$/ }).count();
        grayBadgeInDetails = await det.locator("span.chip.bg-tint").count();
      }
      await inspect(v, "verify-server-report");
    }
    await v.ctx.close();
    rec("P9.7", "Bao cao may chu: phep tham khao dat hien chip xanh 'Dat'; khong con chip xam 'Tham khao' (yeu cau bo sung vong 101)",
      "co lien ket + bao cao may chu; >=1 phep tham khao (Don vi cap con duoc tin cay); moi phep la chip 'Dat'; 0 chip 'Tham khao'",
      `link=${!!link}; coBaoCao=${hasSrv}; phepThamKhao=${nAdv}; chip=${advTxt}; chipDat=${okChips}; chipThamKhao=${grayThamKhao}; chipXam=${grayBadgeInDetails}`,
      !!link && hasSrv && nAdv >= 1 && okChips === nAdv && grayThamKhao === 0);
    await h.ctx.close();
  });

  await seg("P9c-review-giu-muc-chon", async () => {
    // Dac ta 101 muc 5: ReviewPanel 12 muc/trang; muc da chon PHAI giu khi chuyen trang (2 o trang 1 + 1 o trang 2 => 3);
    // quay lai trang 1 van thay 2 muc tick; "da chon 3"; tam ngung lo gui dung 3 chi so da chon.
    const b = await seedAdminBatch({ chainCount: 30, dbRows: 30 });
    const page = A.AD.page;
    await spaGo(page, "/admin?tab=van-bang"); await sleep(1200);
    // 143.7: dac ta 143 F5 them khoi "Cac lo cua mot don vi" co o cung nhan "Dia chi don vi cap bang" tren cung tab => chi gioi han vao bang xem xet (khoi co o "Goc Merkle"); hanh vi P9c khong doi.
    await page.locator("section", { has: page.getByLabel(/^Gốc Merkle của lô/) }).getByLabel(/^Địa chỉ đơn vị cấp bằng/).fill(b.issuer);
    await page.getByRole("button", { name: "Mở danh sách" }).click();
    const boxes = page.locator('input[type="checkbox"][aria-label^="Chọn văn bằng chỉ số"]');
    await boxes.first().waitFor({ timeout: 20000 }).catch(() => {});
    const idxOf = async (i) => Number(((await boxes.nth(i).getAttribute("aria-label")) ?? "").match(/(\d+)$/)?.[1]);
    const rows1 = await boxes.count();
    const picked = [];
    for (const i of [0, 1]) { picked.push(await idxOf(i)); await boxes.nth(i).check(); }
    const hasPager = await tryClick(nextBtn(page)); await sleep(1500);
    let rows2 = -1, onP2 = "";
    if (hasPager) { rows2 = await boxes.count(); picked.push(await idxOf(0)); await boxes.nth(0).check(); onP2 = (await body(page)).match(/đã chọn\s*\d+/)?.[0] ?? ""; }
    const back = hasPager && await tryClick(prevBtn(page)); await sleep(1500);
    const stillChecked = back ? await page.locator('input[type="checkbox"][aria-label^="Chọn văn bằng chỉ số"]:checked').count() : -1;
    const shown = (await body(page)).match(/đã chọn\s*(\d+)/)?.[1] ?? "(khong thay)";
    await pickReason(page, /^Lý do \(ghi mã/, "Khác"); // khong nuot loi: thieu o chon ly do = ca hong, khong phai bo qua
    const before = (await txAll("status_list::suspend", ADDR.AD)).length;
    const act = page.getByRole("button", { name: /Ký và tạm ngưng \d+ văn bằng/ }).first();
    const label = (await act.innerText({ timeout: 3000 }).catch(() => "")).trim();
    const sent3 = label === "Ký và tạm ngưng 3 văn bằng";
    if (sent3 && (await act.isEnabled())) await act.click();
    let txs = []; for (let i = 0; i < 40 && !txs.length && sent3; i++) { txs = (await txAll("status_list::suspend", ADDR.AD)).slice(before).filter((l) => l.success); if (!txs.length) await sleep(500); }
    const sent = txs.flatMap(argIdx).sort((x, y) => x - y);
    const want = [...picked].sort((x, y) => x - y);
    const ui = sent3 ? await visible(page.getByText(/Đã tạm ngưng 3 văn bằng/), 20000) : false;
    rec("P9.3", "ReviewPanel (12 muc/trang, dac ta 101): chon 2 o trang 1 + 1 o trang 2, quay lai trang 1 van thay 2 muc tick, 'da chon 3', tam ngung gui dung 3 chi so",
      "trang 1 co 12 hop chon; co Pager; trang 2 'da chon 3'; quay lai: 2 hop tick, 'da chon 3'; nut 'Ky va tam ngung 3 van bang'; 1 tx suspend voi dung 3 chi so da chon; UI 'Da tam ngung 3 van bang'",
      `hopTrang1=${rows1}; coPager=${hasPager}; hopTrang2=${rows2}; trang2:'${onP2}'; quayLai=${back}; tickLai=${stillChecked}; hienDaChon=${shown}; nut='${label}'; daChon=${JSON.stringify(want)}; gui=${JSON.stringify(sent)}; ui=${ui}`,
      rows1 === 12 && hasPager && rows2 === 12 && /3$/.test(onP2) && back && stillChecked === 2 && shown === "3" && sent3 && JSON.stringify(sent) === JSON.stringify(want) && ui);
    await inspect(A.AD, "p9c-review");
  });

  await seg("P9d-nhat-ky-doi-nhom-ve-trang-0", async () => {
    // Dac ta 101 muc 9: AuditTab limit=12, dung Pager; dang o trang 2 ma doi nhom loc thi ve offset=0 (trang 1).
    const page = A.AD.page, urls = [], re = /\/api\/admin\/audit\?/;
    const rowsAll = Array.from({ length: 30 }, (_, i) => ({ id: 1000 - i, actor: "0x" + "a".repeat(64), action: i % 2 ? "vc.issue" : "authority.grant_admin", target: null, detail: null, created_at: new Date(Date.now() - i * 1000).toISOString() }));
    await mockList(page, re, rowsAll, urls, 50);
    await spaGo(page, "/admin?tab=nhat-ky"); await sleep(2500);
    const rowsOf = () => page.locator("table.table-interactive tbody tr").count();
    const r1 = await rowsOf();
    const clicked = await tryClick(nextBtn(page)); await sleep(1500);
    const p2 = await pagerTxt(page); const off2 = urls.some((x) => /limit=12&offset=12/.test(x));
    const nBefore = urls.length; // 101.9: trang 1 co the lay tu bo nho dem cua react-query (khong co request moi), nen KHONG dung "goi cuoi" lam bang chung; chi can khong co request offset=12 nao SAU khi doi nhom
    await page.getByLabel("Nhóm thao tác").selectOption("authority"); await sleep(1500);
    const p3 = await pagerTxt(page); const rAfter = await rowsOf();
    const lastUrl = urls[urls.length - 1] ?? ""; const after = urls.slice(nBefore);
    rec("P9.4", "AuditTab (dac ta 101): limit=12, Pager; o trang 2 doi nhom loc => ve trang 1 (offset=0)",
      "trang 1: 12 hang, limit=12&offset=0; bam Trang sau => 'Trang 2', goi offset=12; doi nhom => 'Trang 1', khong co request offset=12 nao sau khi doi nhom",
      `trang1=${r1} hang; bamSau=${clicked}; sauBam='${p2}'; goiOffset12=${off2}; sauDoiNhom='${p3}' (${rAfter} hang loc); goiCuoi=${lastUrl}; requestSauDoi=${JSON.stringify(after)}; url=${JSON.stringify(urls)}`,
      r1 === 12 && /limit=12&offset=0/.test(urls[0] ?? "") && clicked && p2 === "Trang 2" && off2 && p3 === "Trang 1" && rAfter > 0 && !after.some((x) => /offset=12/.test(x)));
    await page.unroute(re);
  });

  await seg("P9e-issuer-don-vi-con", async () => {
    // Dac ta 101 muc 4: bang don vi cap con phan trang cuc bo 12 (30 muc => 12/12/6, 'Trang 1/3'). Gia lap /auth/me (canDelegate) va /issuer/delegation.
    const page = A.B.page, reMe = /\/api\/auth\/me$/, reDel = /\/api\/issuer\/delegation$/;
    await page.route(reMe, async (route) => { const r = await route.fetch(); const j = await r.json(); if (j?.data?.onChain) j.data.onChain.canDelegate = true; await route.fulfill({ response: r, body: JSON.stringify(j) }); });
    const subs = mkNamed("Don vi con", 30).map((x) => ({ address: x.address, label: x.label, vcTypeMask: 16, expiresAt: 0, status: "active" }));
    await page.route(reDel, (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ success: true, data: { canDelegate: true, delegableMask: 16, expiresAt: 0, subIssuers: subs, source: "chain" } }) }));
    await page.goto(UI + "/issuer?tab=uy-quyen"); await sleep(3500);
    const tbl = page.locator("table").filter({ hasText: "Don vi con" });
    const counts = [await tbl.locator("tbody tr").count()]; const pg1 = await pagerTxt(page);
    const quiet = await page.locator("button.btn-quiet").filter({ hasText: /^Don vi con/ }).count();
    let ok2 = true;
    for (let i = 0; i < 2; i++) { ok2 = (await tryClick(nextBtn(page))) && ok2; await sleep(900); counts.push(await tbl.locator("tbody tr").count()); }
    rec("P9.5", "Issuer: bang don vi cap con (30 muc, gia lap) phan trang cuc bo 12/12/6, 'Trang 1/3'; nut chon don vi con trong ReviewPanel cung toi da 12",
      "12/12/6 hang; Pager 'Trang 1/3'; 12 nut don vi con o trang 1",
      `hang=${counts.join("/")}; pager='${pg1}'; bamSau=${ok2}; nutDonViCon=${quiet}`,
      counts.join("/") === "12/12/6" && pg1 === "Trang 1/3" && ok2 && quiet === 12);
    await page.unroute(reMe); await page.unroute(reDel);
  });

  await seg("P9f-verifier-lich-su", async () => {
    // Dac ta 101 muc 6: lich su xac minh limit=12 (truoc day 50), Pager; trang 2 goi offset=12.
    const page = A.AD.page, urls = [], re = /\/api\/verify\/history\?/;
    const rowsAll = Array.from({ length: 30 }, (_, i) => ({ id: `h${i}`, vp_id: `vp${i}`, overall_valid: true, report: { holderDid: "did:vnu:0x" + (i + 1).toString(16).padStart(64, "0"), credentials: [] }, created_at: new Date(Date.now() - i * 1000).toISOString() }));
    await mockList(page, re, rowsAll, urls, 50);
    await spaGo(page, "/verifier"); await sleep(2500);
    const r1 = await page.locator("tbody tr").count();
    const clicked = await tryClick(nextBtn(page)); await sleep(1500);
    const r2 = await page.locator("tbody tr").count();
    rec("P9.6", "Verifier lich su (dac ta 101): limit=12, 12 hang/trang, Pager; trang 2 goi offset=12",
      "goi dau limit=12&offset=0; 12 hang; bam Trang sau => 12 hang, goi offset=12",
      `trang1=${r1}; bamSau=${clicked}; trang2=${r2}; url=${JSON.stringify(urls)}`,
      /limit=12&offset=0/.test(urls[0] ?? "") && r1 === 12 && clicked && r2 === 12 && urls.some((x) => /limit=12&offset=12/.test(x)));
    await page.unroute(re);
  });

  // ===== P10: goi tren chuoi chua nang cap (thong diep THAT cua fullnode: 400 invalid_input) =====
  // Giao dien doi 07/12/2026: ly do la ma u8 (ReasonSelect), thu ham *_coded truoc, chi khi "thieu ham" moi ve ham cu voi ly do = NHAN cua ma;
  // them khoi "Tam ngung ca goc" (root_hold) o CredentialsTab. Fullnode gia: root_hold/trust_window/verifier_view KHONG co (view/encode tra
  // 400 "Module ModuleId {..} can't be found"); *_coded co (mac dinh) hoac khong (ctl.coded=false => 400 "could not find entry function by ...").
  await seg("P10-goi-chua-ho-tro", async () => {
    const page = A.AD.page;
    const b = await seedAdminBatch({ chainCount: 6, dbRows: 2 });
    await lookupAdmin(A.AD, b.ids[0]);
    const holdH = await visible(page.getByRole("heading", { name: "Tạm ngưng cả gốc" }), 10000);
    const missing = await visible(page.getByText("Gói hợp đồng hiện tại chưa hỗ trợ.", { exact: true }), 15000);
    const holdBtn = await page.getByRole("button", { name: /Ký và tạm ngưng cả gốc|Ký và mở lại gốc/ }).count();
    rec("P10.1", "CredentialsTab: goi chua co module root_hold (fullnode tra 400 invalid_input) => khoi 'Tam ngung ca goc' chi hien dong 'Goi hop dong hien tai chua ho tro.', khong co nut ky",
      "tieu de 'Tam ngung ca goc' + dong 'chua ho tro'; 0 nut 'Ky va tam ngung ca goc' / 'Ky va mo lai goc'", `tieuDe=${holdH}; dong=${missing}; nut=${holdBtn}`, holdH && missing && holdBtn === 0);

    // (a) goi CO *_coded: tam ngung ca lo gui suspend_coded voi ma ly do, khong gui chu
    await pickReason(page, /^Lý do \(bắt buộc/, "Lệnh pháp lý"); // ma 8
    const n0 = (await txAll("status_list::suspend", ADDR.AD)).length;
    await page.getByRole("button", { name: /tạm ngưng cả lô/i }).first().click();
    const ok1 = await visible(page.getByText(/Đã tạm ngưng cả lô/i), 40000);
    const t1 = (await txAll("status_list::suspend", ADDR.AD)).slice(n0);
    const l1 = t1[t1.length - 1];
    rec("P10.2", "goi co *_coded: 'Tam ngung ca lo' gui status_list::suspend_coded voi ma 8 (Lenh phap ly), khong gui chu; thanh cong; 6 bit tam ngung tren chuoi",
      "1 tx entry=status_list::suspend_coded, coded=true, args[2]=8, success; get_list_meta.suspended=6",
      `ui=${ok1}; tx=${t1.length}; entry=${l1?.entry}; coded=${l1?.coded}; maLyDo=${JSON.stringify(l1?.args?.[2])}; suspended=${(await meta(b.issuer))[3]}`,
      ok1 && t1.length === 1 && l1.entry === "status_list::suspend_coded" && l1.coded === true && Number(l1.args[2]) === 8 && l1.success && (await meta(b.issuer))[3] === "6");

    // (b) goi CHUA co *_coded (module van co, ham thieu): giao dien ve ham cu, ly do = NHAN cua ma ("Gian lận"), dich vu van nhan va ghi.
    const b2 = await seedAdminBatch({ chainCount: 4, dbRows: 2 });
    await H.ctl({ coded: false });
    H.allow.push({ re: /^http400 \[AD\].*\/transactions\/encode_submission/, why: "P10.3: fullnode that tu choi ham *_coded chua co (400 invalid_input) co chu y" });
    try {
      await page.reload(); // codedMissing o phia giao dien la bien module: nap lai trang de thu lai tu dau
      await lookupAdmin(A.AD, b2.ids[0]);
      await pickReason(page, /^Lý do \(bắt buộc/, "Gian lận");
      const n1 = (await txAll("status_list::suspend", ADDR.AD)).length;
      await page.getByRole("button", { name: /tạm ngưng cả lô/i }).first().click();
      const ok2 = await visible(page.getByText(/Đã tạm ngưng cả lô/i), 40000);
      const t2 = (await txAll("status_list::suspend", ADDR.AD)).slice(n1);
      const l2 = t2[t2.length - 1];
      const reasonText = l2 ? Buffer.from(String(l2.args[2]).replace(/^0x/, ""), "hex").toString("utf8") : "(khong co)";
      rec("P10.3", "goi CHUA co *_coded (400 'could not find entry function by ...::suspend_coded'): giao dien ve status_list::suspend, ly do gui la NHAN cua ma 4 ('Gian lan'), van thanh cong",
        "1 tx entry=status_list::suspend, coded=false, ly do (utf8) = 'Gian lận', success; get_list_meta.suspended=4; giao dich *_coded KHONG vao chuoi (bi tu choi o encode)",
        `ui=${ok2}; tx=${t2.length}; entry=${l2?.entry}; coded=${l2?.coded}; lyDo=${reasonText}; suspended=${(await meta(b2.issuer))[3]}; codedTrenChuoi=${t2.filter((x) => x.coded).length}`,
        ok2 && t2.length === 1 && l2.entry === "status_list::suspend" && l2.coded === false && reasonText === "Gian lận" && l2.success && (await meta(b2.issuer))[3] === "4");
    } finally {
      H.allow.pop();
      await H.ctl({ coded: true });
    }
    await inspect(A.AD, "p10-goi-chua-ho-tro");
  });

  // ======================= R141: sua bo cuc giao dien (hotfix/bo-cuc-141) =======================
  // Dac ta: A/H tai tep khoa + tep sao luu van bang o /account, /wallet khoa khong con nut 'Tai tep sao luu'; B bo muc 'Di toi';
  // C DID + 'Duoc cap boi' rut gon; D Mono giu gia tri + nut chep cung dong; E ket trong + van bang cho nhan => khong the Empty;
  // F bo tieu de 'Tinh trang van bang da cap'; G Ledger 2 muc phu du hang o 1440; neo /account#sao-luu cuon toi the Sao luu.
  await seg("R141-bo-cuc", async () => {
    const R = "R141";
    const dlFile = async (page, name, wait = 15000) => {
      const [d] = await Promise.all([page.waitForEvent("download", { timeout: wait }), page.getByRole("button", { name }).click()]);
      const f = path.join(OUT, `r141-${Date.now()}-${d.suggestedFilename()}`); await d.saveAs(f);
      const txt = fs.readFileSync(f, "utf8"); fs.rmSync(f, { force: true }); return { name: d.suggestedFilename(), txt };
    };
    const ddOf = (page, label) => page.locator("dt", { hasText: label }).first().locator("xpath=following-sibling::dd[1]");
    const HN = await H.newActor(browser, "R141-H"); const wordsN = await H.createWallet(HN, "R141 Holder");
    await H.registerDid(HN); const addrN = await H.myAddress(HN.page); const pg = HN.page;
    // --- A/H1: the 'Sao luu vi' khi vi dang mo, ket trong
    await spaGo(pg, "/account");
    const keyBtn = pg.getByRole("button", { name: "Tải tệp khoá (.json)" });
    const hasKeyBtn = await visible(keyBtn, 10000);
    const before = hasKeyBtn ? (await ddOf(pg, "Đã tải tệp sao lưu").innerText()).trim() : "(khong co nut)";
    let ks = { name: "", txt: "" }, ksAddr = "", dlErr = "";
    if (hasKeyBtn) { try { ks = await dlFile(pg, "Tải tệp khoá (.json)"); ksAddr = String(JSON.parse(ks.txt).address ?? ""); } catch (e) { dlErr = String(e.message).split("\n")[0]; } }
    await sleep(400);
    const after = hasKeyBtn ? (await ddOf(pg, "Đã tải tệp sao lưu").innerText()).trim() : "";
    rec("R141.1", "/account the 'Sao luu vi' (vi dang mo): nut 'Tai tep khoa (.json)' -> tai .json co address = vi; o 'Da tai tep sao luu' chua -> ngay",
      "co nut; truoc='chua'; tep .json co address=vi; sau la ngay (khac 'chua')",
      `nut=${hasKeyBtn}; truoc='${before}'; tep=${ks.name}; address=${ksAddr.slice(0, 12)}; sau='${after}'; loi=${dlErr}`,
      hasKeyBtn && before === "chưa" && /\.json$/.test(ks.name) && ksAddr.toLowerCase() === addrN.toLowerCase() && after !== "chưa" && /\d/.test(after));
    // --- B: khong con Section 'Di toi'
    const diToi = await pg.getByRole("heading", { name: "Đi tới" }).count();
    const taiAcc = await pg.getByRole("heading", { name: "Sao lưu ví" }).count();
    rec("R141.2", "/account khong con muc 'Di toi' (the Sao luu vi van con)", "0 tieu de 'Di toi'; 1 tieu de 'Sao luu vi'", `diToi=${diToi}; saoLuu=${taiAcc}`, diToi === 0 && taiAcc === 1);
    // --- C: DID rut gon
    const didInfo = await pg.evaluate(() => [...document.querySelectorAll("span.hex[title^='did:vnu:']")].map((e) => ({ shown: e.textContent, title: e.title,
      copy: !!e.parentElement.querySelector("button[aria-label^='Sao chép did:vnu:']") })));
    const d0 = didInfo[0];
    rec("R141.3a", "DidCard: DID hien rut gon (title day du, co nut 'Sao chep ...')", "text ngan hon title, co '…', co nut chep",
      JSON.stringify(didInfo).slice(0, 200), !!d0 && d0.shown.includes("…") && d0.shown.length < d0.title.length && d0.copy);
    // --- vi da khoa ket trong: nut van bang disabled
    const vbBtn = pg.getByRole("button", { name: /^Tải tệp sao lưu văn bằng \(\.vnuvault\)/ });
    const zero = await visible(pg.getByText(/^0 văn bằng trong két trên thiết bị này/), 10000);
    const vbDis = (await vbBtn.count()) === 1 && (await vbBtn.isDisabled());
    rec("R141.4a", "Sao luu van bang: ket trong => nut 'Tai tep sao luu van bang (.vnuvault)' disabled", "thay '0 van bang trong ket'; nut ton tai va disabled", `soKet0=${zero}; nutDisabled=${vbDis}`, zero && vbDis);
    // --- neo #sao-luu
    // Dieu huong TRONG ung dung (pushState, khong tai lai trang): trinh duyet khong tu cuon toi neo, Layout phai lam viec do.
    await spaGo(pg, "/holder"); await sleep(1200); await pg.evaluate(() => window.scrollTo(0, 0));
    await spaGo(pg, "/account#sao-luu"); await sleep(1500);
    const anc = await pg.evaluate(() => { const e = document.getElementById("sao-luu"); if (!e) return null; const r = e.getBoundingClientRect(); return { top: Math.round(r.top), bottom: Math.round(r.bottom), vh: innerHeight, sy: Math.round(scrollY) }; });
    rec("R141.5", "/account#sao-luu (dieu huong trong ung dung): <=1.5 s sau khi vao, the Sao luu nam trong khung nhin (da cuon)", "#sao-luu co top >=0 va < chieu cao khung; scrollY > 0",
      JSON.stringify(anc), !!anc && anc.top >= 0 && anc.top < anc.vh && anc.sy > 0);
    // --- E: ket trong + van bang cho nhan => khong the 'Chua co van bang nao tren thiet bi nay'
    const seedN = seedHolderVault(WORDS.B.join(" "), wordsN.join(" "), 2, 3000, "R", false);
    await postJson("/v1/__seed", seedN.chain);
    await pg.goto(UI + "/holder");
    const pend = await visible(pg.getByText(/^Văn bằng chờ nhận \(\d+\)/), 60000); await sleep(2500);
    const emptyCard = await pg.getByText("Chưa có văn bằng nào trên thiết bị này").count();
    const hint = await pg.getByText(/Két chưa có văn bằng\. Bấm Nhận vào két/).count();
    rec("R141.6", "/holder: ket trong + van bang cho nhan => khong co the 'Chua co van bang nao tren thiet bi nay'", "co muc cho nhan; 0 the Empty; 1 dong goi y 'Ket chua co van bang'",
      `choNhan=${pend}; empty=${emptyCard}; goiY=${hint}`, pend && emptyCard === 0 && hint === 1);
    // --- H2: sau khi nhan vao ket: nut van bang bat, tai duoc .vnuvault
    const accepted = await acceptPending(pg, 90000); await sleep(1000);
    await spaGo(pg, "/account");
    const two = await visible(pg.getByText(/^2 văn bằng trong két trên thiết bị này/), 15000);
    const vbEn = (await vbBtn.count()) === 1 && (await vbBtn.isEnabled());
    let vb = { name: "", txt: "" }, vbOk = false, vbErr = "";
    if (vbEn) { try { vb = await dlFile(pg, /^Tải tệp sao lưu văn bằng \(\.vnuvault\)/, 20000); vbOk = typeof JSON.parse(vb.txt) === "object"; } catch (e) { vbErr = String(e.message).split("\n")[0]; } }
    const okMsg = await visible(pg.getByText("Đã tải tệp sao lưu văn bằng."), 5000);
    rec("R141.4b", "Sao luu van bang: ket co 2 van bang => nut bat; bam => tai tep .vnuvault (JSON hop le) + thong bao",
      "2 van bang; nut enabled; tep *.vnuvault; JSON hop le; co thong bao 'Da tai tep sao luu van bang'",
      `nhan=${accepted}; soKet2=${two}; nutBat=${vbEn}; tep=${vb.name}; json=${vbOk}; tb=${okMsg}; loi=${vbErr}`,
      accepted && two && vbEn && /\.vnuvault$/.test(vb.name) && vbOk && okMsg);
    // --- A/H3: /wallet (vi da khoa) khong con nut 'Tai tep sao luu'
    await pg.getByRole("button", { name: "Khoá ví" }).first().click(); await sleep(600);
    await pg.goto(UI + "/wallet"); const openBtn = await visible(pg.getByRole("button", { name: "Mở ví", exact: true }), 10000);
    const oldBtn = await pg.getByRole("button", { name: /Tải tệp sao lưu/ }).count();
    rec("R141.7", "/wallet (vi da khoa, tab Mo vi): co nut 'Mo vi', KHONG con nut 'Tai tep sao luu'", "thay 'Mo vi'; 0 nut /Tai tep sao luu/", `moVi=${openBtn}; nutTai=${oldBtn}`, openBtn && oldBtn === 0);
    await HN.ctx.close();
    // --- D: Mono cung dong trong bang don vi cap, cot 'Nguoi cap quyen' (cua so hep de the hien loi xuong dong)
    {
      const page = A.AD.page; await page.setViewportSize({ width: 1100, height: 800 });
      await spaGo(page, "/admin?tab=cap-bang"); await sleep(2500);
      const rows = await page.evaluate(() => {
        const th = [...document.querySelectorAll("th")].findIndex((t) => t.textContent.trim() === "Người cấp quyền"); if (th < 0) return null;
        return [...document.querySelectorAll("tbody tr")].map((tr) => { const td = tr.children[th]; const v = td?.querySelector("span.hex"); const b = td?.querySelector("button[aria-label^='Sao chép']");
          return v && b ? { dy: Math.abs(b.getBoundingClientRect().top - v.getBoundingClientRect().top), shown: v.textContent } : null; }).filter(Boolean);
      });
      rec("R141.8", "Mono trong bang don vi cap (cot 'Nguoi cap quyen', cua so 1100): gia tri rut gon + nut chep cung dong", "co >=1 hang; chenh top < 8px moi hang",
        rows ? JSON.stringify(rows).slice(0, 160) : "khong thay cot", !!rows && rows.length >= 1 && rows.every((r) => r.dy < 8 && r.shown.includes("…")));
      await page.setViewportSize({ width: 1280, height: 800 });
    }
    // --- C (tiep): 'Duoc cap boi' trong DidCard cua don vi cap B cung rut gon
    {
      const page = A.B.page; await H.relogin(A.B); // B moi duoc root duyet: dang nhap lai de vai tro = issuer (S0 chua lam)
      await spaGo(page, "/account");
      if (await visible(page.getByRole("button", { name: "Cập nhật hồ sơ DID" }), 15000)) { await page.getByRole("button", { name: "Cập nhật hồ sơ DID" }).click(); await visible(page.getByText("Đã cập nhật hồ sơ DID"), 40000); }
      await visible(page.getByText("Được cấp bởi"), 20000); await sleep(800);
      const gb = await page.evaluate(() => { const dt = [...document.querySelectorAll("dt")].find((d) => d.textContent.trim() === "Được cấp bởi"); const dd = dt?.nextElementSibling; const v = dd?.querySelector("span.hex");
        return v ? { shown: v.textContent, title: v.title, copy: !!dd.querySelector("button[aria-label^='Sao chép 0x']") } : null; });
      rec("R141.3b", "DidCard: 'Duoc cap boi' hien rut gon (title day du, co nut 'Sao chep ...')", "text co '…', ngan hon title, co nut chep", JSON.stringify(gb), !!gb && gb.shown.includes("…") && gb.shown.length < gb.title.length && gb.copy);
    }
    // --- F: Issuer khong con tieu de 'Tinh trang van bang da cap'
    {
      const page = A.B.page; await spaGo(page, "/issuer");
      // 143.7: dac ta 143 F1 chuyen cum so lieu (gom bieu do thang) sang tab "Van bang da cap"; tieu de giu nguyen => bam tab roi moi doc.
      await page.getByRole("tab", { name: /^Văn bằng đã cấp/ }).click();
      const charts = await visible(page.getByRole("heading", { name: "Văn bằng cấp theo tháng" }), 20000); await sleep(800);
      const gone = await page.getByRole("heading", { name: "Tình trạng văn bằng đã cấp" }).count();
      rec("R141.9", "/issuer: co bieu do theo thang (du lieu da tai), khong con tieu de 'Tinh trang van bang da cap'", "bieu do hien; 0 tieu de", `bieuDo=${charts}; tieuDe=${gone}`, charts && gone === 0);
    }
    // --- G: Ledger 2 muc phu du hang o 1440 (admin thuong: Tong quan co 2 the)
    {
      const page = A.AD.page; await page.setViewportSize({ width: 1440, height: 900 });
      await spaGo(page, "/admin?tab=tong-quan"); await visible(page.getByText("Đơn vị cấp bằng đang hoạt động"), 20000); await sleep(1200);
      const g = await page.evaluate(() => { const dl = [...document.querySelectorAll("dl")].find((d) => /Đơn vị cấp bằng đang hoạt động/.test(d.textContent)); if (!dl) return null;
        const cards = [...dl.children]; return { n: cards.length, sum: Math.round(cards.reduce((a, c) => a + c.getBoundingClientRect().width, 0)), dl: Math.round(dl.getBoundingClientRect().width) }; });
      rec("R141.10", "Ledger 2 muc (Tong quan, admin thuong) o 1440: hai the phu >= 90% be rong luoi", "2 the; tong rong >= 0.9 * rong luoi", JSON.stringify(g), !!g && g.n === 2 && g.sum >= 0.9 * g.dl);
      await page.setViewportSize({ width: 1280, height: 800 });
    }
  });
  // ======================= R143: vong 143 (thong ke theo lo, khoi phuc nguoi nhan, kich hoat lai, bieu do ban phim) =======================
  // Dac ta .run/143/SPEC.md (F1-F7, B6). Ky vong so lay tu CSDL cach ly (SQL) va tu chuoi gia, khong lay tu chinh giao dien.
  // Doan R143a..g doc lap nhau (chi can S0 + P1-gieo); R143b/c/g dung chung lo 3 van bang gieo o R143a nen R143a dat truoc.
  const num = (t) => Number(String(t).replace(/[^\d]/g, ""));
  const R143 = {};
  const effCase = "CASE WHEN expires_at IS NOT NULL AND expires_at <= now() THEN 'expired' ELSE status::text END";
  const bCounts = () => {
    const rows = sqlq(`SELECT ${effCase} AS s, count(*) FROM credentials WHERE issuer_address = ${q(ADDR.B)} GROUP BY 1;`).split("\n").filter(Boolean).map((l) => l.split("|"));
    const m = Object.fromEntries(rows.map(([k, v]) => [k, Number(v)]));
    const g = (k) => m[k] ?? 0;
    return { active: g("active"), suspended: g("suspended"), expired: g("expired"), revoked: g("revoked"), total: Object.values(m).reduce((a, b) => a + b, 0) };
  };
  const ledgerOf = (page) => page.evaluate(() => {
    const dl = [...document.querySelectorAll("dl")].find((d) => /Tổng đã cấp/.test(d.textContent)); if (!dl) return null;
    const cards = [...dl.children];
    return { cards: cards.map((c) => ({ label: c.querySelector("dt")?.textContent.trim(), value: c.querySelector("dd")?.textContent.trim(), top: Math.round(c.getBoundingClientRect().top), w: Math.round(c.getBoundingClientRect().width) })),
      dlw: Math.round(dl.getBoundingClientRect().width) };
  });
  const issuerTab = (page, name) => page.getByRole("tab", { name }).click();

  await seg("R143a-issuer-so-lieu-trong-tab-da-cap", async () => {
    const pg = A.B.page; await H.relogin(A.B);
    // 3 van bang moi (1 lo, nguoi nhan = H, chi so 7000..7002): moi nhat cua B, phong bi con cho nhan (delivered_at NULL)
    R143.seed = seedHolderVault(WORDS.B.join(" "), WORDS.H.join(" "), 3, 7000, "Q", false);
    await postJson("/v1/__seed", R143.seed.chain);
    await spaGo(pg, "/issuer"); await visible(pg.getByRole("tab", { name: /^Văn bằng đã cấp/ }), 20000); await sleep(1500);
    const onCap = { tong: await pg.getByText("Tổng đã cấp").count(), hetHan: await pg.getByText("Hết hạn", { exact: true }).count(), thang: await pg.getByRole("heading", { name: "Văn bằng cấp theo tháng" }).count(), nguon: await pg.getByText(/^Số liệu theo chỉ mục dịch vụ/).count() };
    rec("R143.1a", "/issuer tab mac dinh 'Cap van bang moi': KHONG co cum so lieu (Ledger, bieu do thang, ghi nguon) — F1",
      "0 'Tong da cap'; 0 'Het han'; 0 tieu de 'Van bang cap theo thang'; 0 dong 'So lieu theo chi muc'", JSON.stringify(onCap),
      onCap.tong === 0 && onCap.hetHan === 0 && onCap.thang === 0 && onCap.nguon === 0);
    await issuerTab(pg, /^Văn bằng đã cấp/); await visible(pg.getByText("Tổng đã cấp"), 20000); await sleep(800);
    const led = await ledgerOf(pg); const want = bCounts();
    const labels = (led?.cards ?? []).map((c) => c.label); const vals = (led?.cards ?? []).map((c) => num(c.value));
    const wantVals = [want.active, want.suspended, want.expired, want.revoked, want.total];
    const sameRow = !!led && led.cards.every((c) => c.top === led.cards[0].top) && led.cards.reduce((a, c) => a + c.w, 0) >= 0.9 * led.dlw;
    rec("R143.1b", "tab 'Van bang da cap': Ledger 5 o dung thu tu (co 'Het han'), gia tri = dem CSDL (B1: het han thang), 1 hang o 1280",
      "nhan = [Con hieu luc, Tam ngung, Het han, Da thu hoi, Tong da cap]; gia tri khop SQL; 5 the cung hang, phu >= 90% be rong",
      `nhan=${JSON.stringify(labels)}; gia tri=${JSON.stringify(vals)}; sql=${JSON.stringify(wantVals)}; cungHang=${sameRow}`,
      JSON.stringify(labels) === JSON.stringify(["Còn hiệu lực", "Tạm ngưng", "Hết hạn", "Đã thu hồi", "Tổng đã cấp"]) && JSON.stringify(vals) === JSON.stringify(wantVals) && want.total >= 3 && sameRow);
    const unc = Number(sqlq(`SELECT count(*) FROM credentials c JOIN vc_envelopes e ON e.vc_id = c.vc_id WHERE c.issuer_address = ${q(ADDR.B)} AND e.delivered_at IS NULL AND c.status IN ('active','suspended') AND (c.expires_at IS NULL OR c.expires_at > now());`));
    const uncTxt = (await body(pg)).match(/Người học chưa nhận: ([\d.]+)/)?.[1] ?? "(khong thay)";
    const src = await pg.getByText(/^Số liệu theo chỉ mục dịch vụ; trạng thái từng văn bằng trong danh sách đọc từ chuỗi; chưa gồm trạng thái tạm giữ cả lô\.$/).count(); // 143.16: cau nguon so lieu them "chua gom trang thai tam giu ca lo" (dac ta .run/143 chinh nghia khi ghep voi dev)
    const chart = await pg.getByRole("heading", { name: "Văn bằng cấp theo tháng" }).count();
    rec("R143.1c", "tab 'Van bang da cap': 'Nguoi hoc chua nhan: N' (B5: N = phong bi chua giao, dem SQL), dong ghi nguon, bieu do thang",
      "N khop SQL va >= 3; 1 dong ghi nguon; 1 tieu de bieu do", `ui=${uncTxt}; sql=${unc}; nguon=${src}; bieuDo=${chart}`, num(uncTxt) === unc && unc >= 3 && src === 1 && chart === 1);
    await inspect(A.B, "r143-issuer-da-cap");
  });

  await seg("R143b-issuer-theo-lo", async () => {
    const pg = A.B.page; await H.relogin(A.B);
    if (!R143.seed) { R143.seed = seedHolderVault(WORDS.B.join(" "), WORDS.H.join(" "), 3, 7000, "Q", false); await postJson("/v1/__seed", R143.seed.chain); }
    await spaGo(pg, "/issuer?tab=da-cap"); await visible(pg.getByRole("button", { name: "Theo lô", exact: true }), 20000);
    const pressed = async (n) => await pg.getByRole("button", { name: n, exact: true }).getAttribute("aria-pressed");
    const p0 = [await pressed("Từng văn bằng"), await pressed("Theo lô")];
    await pg.getByRole("button", { name: "Theo lô", exact: true }).click();
    await visible(pg.getByRole("columnheader", { name: "Số văn bằng" }), 20000); await sleep(800);
    const p1 = [await pressed("Từng văn bằng"), await pressed("Theo lô")];
    const uiRows = await pg.evaluate(() => [...document.querySelectorAll("table")].find((t) => /Số văn bằng/.test(t.textContent))
      ? [...[...document.querySelectorAll("table")].find((t) => /Số văn bằng/.test(t.textContent)).querySelectorAll("tbody > tr")].filter((r) => r.children.length === 5)
        .map((r) => ({ root: r.children[0].querySelector("span.hex")?.title, count: r.children[2].textContent.trim(), status: r.children[3].textContent.trim(), btn: r.children[4].textContent.trim() })) : []);
    const sqlRows = sqlq(`SELECT merkle_root, count(*) FROM credentials WHERE issuer_address = ${q(ADDR.B)} AND merkle_root IS NOT NULL GROUP BY merkle_root ORDER BY min(issued_at) DESC, merkle_root LIMIT 10;`).split("\n").filter(Boolean).map((l) => l.split("|"));
    const same = uiRows.length === sqlRows.length && sqlRows.every(([r, c], i) => uiRows[i].root === r && num(uiRows[i].count) === Number(c));
    rec("R143.2a", "'Theo lo': nut aria-pressed doi; bang lo dung thu tu (cap moi nhat truoc) va dung SO VAN BANG moi lo (SQL)",
      "truoc [true,false] sau [false,true]; moi dong (goc, so VB) khop SQL, dong dau = lo vua gieo (3 van bang, '3 hieu luc')",
      `pressed ${JSON.stringify(p0)} -> ${JSON.stringify(p1)}; ui=${JSON.stringify(uiRows.map((r) => [r.root.slice(0, 10), r.count]))}; sql=${JSON.stringify(sqlRows.map(([r, c]) => [r.slice(0, 10), c]))}; dong1=${uiRows[0]?.status}`,
      JSON.stringify(p0) === JSON.stringify(["true", "false"]) && JSON.stringify(p1) === JSON.stringify(["false", "true"]) && same && uiRows.length >= 2
      && uiRows[0].root === R143.seed.chain.root && num(uiRows[0].count) === 3 && uiRows[0].status === "3 hiệu lực" && uiRows[0].btn === "Xem");
    const first = pg.locator("tbody > tr", { has: pg.locator(`span.hex[title="${R143.seed.chain.root}"]`) });
    await first.getByRole("button", { name: "Xem", exact: true }).click(); await sleep(1500);
    const innerT = () => pg.locator("table:not(:has(table))", { has: pg.getByRole("columnheader", { name: "Người nhận" }) });
    const sub = innerT();
    const nSub = await sub.locator("tbody tr").count();
    const idx = await sub.locator("tbody tr td.hex").allInnerTexts();
    const closeTxt = (await first.getByRole("button").last().innerText()).trim();
    await first.getByRole("button", { name: "Đóng", exact: true }).click(); await sleep(500);
    const nAfter = await innerT().count();
    rec("R143.2b", "'Theo lo' > 'Xem' mo danh sach cua DUNG lo (3 chi so 7000..7002); nut doi 'Dong' va dong lai duoc",
      "3 dong; chi so [7000,7001,7002]; nut 'Dong'; sau 'Dong' 0 bang con", `dong=${nSub}; chiSo=${JSON.stringify([...idx].sort())}; nut='${closeTxt}'; sauDong=${nAfter}`,
      nSub === 3 && JSON.stringify([...idx].map((x) => x.trim()).sort()) === JSON.stringify(["7000", "7001", "7002"]) && closeTxt === "Đóng" && nAfter === 0);
    await inspect(A.B, "r143-issuer-theo-lo");
  });

  await seg("R143c-issuer-khoi-phuc-nguoi-nhan", async () => {
    const pg = A.B.page; await H.relogin(A.B);
    if (!R143.seed) { R143.seed = seedHolderVault(WORDS.B.join(" "), WORDS.H.join(" "), 3, 7000, "Q", false); await postJson("/v1/__seed", R143.seed.chain); }
    // Xoa ket cua issuer tren thiet bi (IndexedDB), nap lai trang
    await pg.evaluate(() => new Promise((res) => { const r = indexedDB.deleteDatabase("vnu-trust-vault"); r.onsuccess = r.onerror = r.onblocked = () => res(0); setTimeout(() => res(0), 3000); }));
    const envReqs = []; const onReq = (r) => { if (/\/api\/issuer\/credentials\/[^/]+\/envelope/.test(r.url())) envReqs.push(r.url()); }; pg.on("request", onReq);
    await pg.goto(UI + "/issuer?tab=da-cap"); await visible(pg.getByText("Tổng đã cấp"), 30000); await sleep(2500);
    const rowsN = await pg.locator("table.table tbody tr").count();
    const empty = await pg.getByText("chưa có trên thiết bị", { exact: true }).count();
    const oldTxt = await pg.getByText("không có trên thiết bị này").count();
    const alertN = num((await body(pg)).match(/(\d+) văn bằng chưa có người nhận trên thiết bị này/)?.[1] ?? "-1");
    const hasBtns = (await pg.getByRole("button", { name: "Khôi phục từ máy chủ" }).count()) === 1 && (await pg.getByText("Nhập tệp sao lưu két").count()) === 1;
    rec("R143.3a", "Ket issuer tren thiet bi trong (IndexedDB da xoa): o nguoi nhan ghi 'chua co tren thiet bi' (khong con 'khong co tren thiet bi nay'), Alert dem dung + 2 nut (F7)",
      "so o trong = so dong; Alert N = so dong; 0 chuoi cu; nut 'Khoi phuc tu may chu' + 'Nhap tep sao luu ket'",
      `dong=${rowsN}; oTrong=${empty}; alert=${alertN}; chuoiCu=${oldTxt}; nut=${hasBtns}`, rowsN >= 3 && empty === rowsN && alertN === rowsN && oldTxt === 0 && hasBtns);
    await inspect(A.B, "r143-khoi-phuc-truoc", { noMobile: true });
    await pg.getByRole("button", { name: "Khôi phục từ máy chủ" }).click();
    await visible(pg.getByText(/Đã khôi phục \d+/), 60000); await sleep(1000);
    const msg = (await pg.getByText(/^Đã khôi phục \d+/).first().innerText()).trim();
    const restored = num(msg.match(/^Đã khôi phục (\d+)/)?.[1] ?? "-1");
    // 3 van bang vua gieo: chi so 7000..7002, nguoi nhan = DID cua vi H (lay tu vi tao qua giao dien, doc lap voi seed)
    const cells = await pg.evaluate(() => [...document.querySelectorAll("table.table tbody tr")].map((r) => ({ idx: r.querySelector("td.hex")?.textContent.trim(), who: r.children[1].querySelector("span.hex")?.title ?? "", txt: r.children[1].textContent.trim() })));
    const mine = cells.filter((c) => ["7000", "7001", "7002"].includes(c.idx));
    const stillEmpty = await pg.getByText("chưa có trên thiết bị", { exact: true }).count();
    const sorted = envReqs.length;
    rec("R143.3b", "'Khoi phuc tu may chu': giai ma phong bi, o nguoi nhan hien DID DUNG cua nguoi hoc (did:vnu:<vi H>), goi phong bi tuan tu MOT lan moi van bang thieu",
      "thong bao 'Da khoi phuc X' voi X = so dong thieu (404/loi = 0); 3 van bang gieo co DID = did:vnu:<H>; so loi goi envelope = so dong thieu; con trong = N - X",
      `thongBao='${msg.slice(0, 160)}'; X=${restored}; mine=${JSON.stringify(mine.map((m) => [m.idx, m.who.slice(0, 18)]))}; envelopeReqs=${sorted}; conTrong=${stillEmpty}`,
      restored >= 3 && /^Đã khôi phục \d+\.?$/.test(msg) && mine.length === 3 && mine.every((m) => m.who === `did:vnu:${ADDR.H}`) && sorted === rowsN && stillEmpty === rowsN - restored);
    pg.off("request", onReq);
    await pg.reload(); await visible(pg.getByText("Tổng đã cấp"), 30000); await sleep(2500);
    const after = await pg.evaluate(() => [...document.querySelectorAll("table.table tbody tr")].filter((r) => ["7000", "7001", "7002"].includes(r.querySelector("td.hex")?.textContent.trim())).map((r) => r.children[1].querySelector("span.hex")?.title ?? ""));
    rec("R143.3c", "Sau khi nap lai trang, nguoi nhan da khoi phuc van con (da cat vao ket, khong chi trong bo nho)", "3 van bang gieo van co did:vnu:<H>",
      JSON.stringify(after.map((x) => x.slice(0, 18))), after.length === 3 && after.every((x) => x === `did:vnu:${ADDR.H}`));
    await inspect(A.B, "r143-khoi-phuc-sau");
  });

  await seg("R143d-admin-tong-quan-can-xu-ly", async () => {
    const pg = A.AD.page; await H.relogin(A.AD);
    const ovRe = /\/api\/admin\/overview/;
    const wait = pg.waitForResponse((r) => ovRe.test(r.url()) && r.status() === 200, { timeout: 30000 });
    await pg.goto(UI + "/admin?tab=tong-quan"); // nap moi: bo nho dem react-query khong che mat phan hoi that
    const ov = (await (await wait).json()).data; // phan hoi dang {success, data} await visible(pg.getByRole("heading", { name: "Cần xử lý" }), 20000); await sleep(800);
    const s = ov.roster?.issuers; const exp = [[s?.expiringSoon ?? 0, "đơn vị sắp hết hạn uỷ quyền (≤ 30 ngày)"], [s?.byStatus?.suspended ?? 0, "đơn vị đang tạm ngưng"], [s?.byStatus?.parent_lost ?? 0, "đơn vị mất quyền theo đơn vị uỷ quyền"]].filter(([n]) => n > 0).map(([n, t]) => `${n} ${t}`);
    const sec = pg.locator("section", { has: pg.getByRole("heading", { name: "Cần xử lý" }) });
    const lines = await sec.locator("li").allInnerTexts();
    const noWork = await sec.getByText("Không có việc cần xử lý.").count();
    rec("R143.4a", "Tong quan admin (du lieu that): khoi 'Can xu ly' liet ke dung cac dong co so > 0 tu /admin/overview, hoac 'Khong co viec can xu ly.'",
      "cac dong = suy ra tu roster.issuers (expiringSoon, byStatus.suspended, byStatus.parent_lost); rong thi co dong 'Khong co viec'", `ui=${JSON.stringify(lines)}; ky vong=${JSON.stringify(exp)}; khongViec=${noWork}`,
      JSON.stringify(lines.map((x) => x.trim())) === JSON.stringify(exp) && (exp.length ? noWork === 0 : noWork === 1));
    // Du lieu gia lap (page.route): ep 2 don vi sap het han + 1 tam ngung de kiem noi dung + lien ket
    let ovHits = 0, ovShape = "", ovLog = [], ovOut = "";
    await pg.route(ovRe, async (route) => {
      ovHits++; ovLog.push(route.request().method()); const r = await route.fetch(); const j = await r.json(); const d = j.data; ovShape = JSON.stringify(d.roster?.issuers ?? null).slice(0, 120);
      d.roster = d.roster ?? {}; const base = d.roster.issuers ?? { active: 1, total: 1, byStatus: {} }; // roster.issuers co the null (chuoi gia chua doc duoc)
      d.roster.issuers = { ...base, expiringSoon: 2, byStatus: { ...(base.byStatus ?? {}), suspended: 1, parent_lost: 0 } };
      // giu tieu de CORS cua phan hoi that (giao dien :4180 goi API :4181), bo content-length/encoding vi than doi
      ovOut = JSON.stringify(d.roster).slice(0, 200);
      const hd = { ...r.headers() }; delete hd["content-length"]; delete hd["content-encoding"];
      await route.fulfill({ status: 200, headers: hd, contentType: "application/json", body: JSON.stringify(j) });
    });
    const ovSeen = []; pg.on("response", async (r) => { if (ovRe.test(r.url())) ovSeen.push(r.request().method() + " " + r.status() + " " + (await r.text().catch(() => "?")).slice(0, 220)); });
    await pg.goto(UI + "/admin?tab=tong-quan"); await visible(pg.getByRole("heading", { name: "Cần xử lý" }), 20000); await sleep(1500);
    const l2 = await sec.locator("li a").evaluateAll((as) => as.map((a) => ({ t: a.textContent.trim(), h: a.getAttribute("href") })));
    const no2 = await sec.getByText("Không có việc cần xử lý.").count();
    const dbgSec = (await sec.innerText().catch(() => "(khong co section)")).replace(/\s+/g, " ").slice(0, 160); const dbgSeen = await pg.evaluate(async () => { try { const t = localStorage.length + "/" + sessionStorage.length; return t; } catch (e) { return String(e); } });
    rec("R143.4b", "'Can xu ly' voi so lieu ep (2 sap het han, 1 tam ngung): 2 dong dung chu, moi dong la lien ket toi /admin?tab=cap-bang, khong co dong 'Khong co viec'",
      "['2 don vi sap het han uy quyen (<= 30 ngay)', '1 don vi dang tam ngung']; href cap-bang; 0 'Khong co viec'", `${JSON.stringify(l2)}; khongViec=${no2}; chanDuoc=${ovHits} ${ovLog}; gui=${ovOut}; roster.issuers goc=${ovShape}; muc='${dbgSec}'; storage=${dbgSeen}; thay=${JSON.stringify(ovSeen)}`,
      l2.length === 2 && l2[0].t === "2 đơn vị sắp hết hạn uỷ quyền (≤ 30 ngày)" && l2[1].t === "1 đơn vị đang tạm ngưng" && l2.every((x) => /tab=cap-bang/.test(x.h ?? "")) && no2 === 0);
    await pg.locator("section", { has: pg.getByRole("heading", { name: "Cần xử lý" }) }).getByRole("link").first().click(); await sleep(800);
    rec("R143.4c", "bam dong 'Can xu ly' dan toi tab cap-bang", "URL co tab=cap-bang", pg.url(), /tab=cap-bang/.test(pg.url()));
    await pg.unroute(ovRe);
    await pg.goto(UI + "/admin?tab=tong-quan"); await visible(pg.getByRole("heading", { name: "Cần xử lý" }), 20000); await sleep(1500);
    const heads = await pg.getByRole("heading", { level: 3 }).allInnerTexts();
    const h4 = await pg.getByRole("heading", { name: "Theo loại văn bằng", level: 4 }).count();
    const need = ["Lượt xác minh được ghi nhận", "Đơn vị cấp nhiều văn bằng nhất"];
    rec("R143.4d", "Tong quan: the 'Luot xac minh duoc ghi nhan', 'Don vi cap nhieu van bang nhat', h4 'Theo loai van bang' (F3, F4b/c)", "du 2 tieu de h3 + 1 h4; khong con 'Ket qua xac minh'",
      `h3=${JSON.stringify(heads)}; h4=${h4}`, need.every((n) => heads.includes(n)) && !heads.includes("Kết quả xác minh") && h4 === 1);
    await inspect(A.AD, "r143-tong-quan");
  });

  await seg("R143e-admin-lo-tam-ngung-kich-hoat-lai", async () => {
    const page = A.AD.page; await H.relogin(A.AD);
    const b = await seedAdminBatch({ chainCount: 5, dbRows: 5 });
    const dbStatus = () => Object.fromEntries(sqlq(`SELECT status::text, count(*) FROM credentials WHERE merkle_root = ${q(b.root)} GROUP BY 1;`).split("\n").filter(Boolean).map((l) => l.split("|")));
    const posts = []; const onReq = (r) => { if (r.method() === "POST" && /\/admin\/credentials\/batch$/.test(r.url())) posts.push(JSON.parse(r.postData() ?? "{}")); }; page.on("request", onReq);
    // --- (f) B6: 'Tam ngung ca lo' -> giao dich + POST /admin/credentials/batch {suspend} -> cot status trong CSDL = suspended
    await lookupAdmin(A.AD, b.ids[0]);
    // Giao dien dev (07/12): ly do la o CHON ma u8 (khong con go chu); "Quyet dinh quan tri" = ma 7.
    await pickReason(page, /^Lý do \(bắt buộc/, "Quyết định quản trị");
    const kb = page.getByLabel(/Gõ lại 8 ký tự đầu/); if (await kb.count()) await kb.fill(b.root.slice(2, 10));
    const nSus0 = (await txAll("status_list::suspend", ADDR.AD)).length;
    await page.getByRole("button", { name: /tạm ngưng cả lô/i }).first().click();
    const okUi = await visible(page.getByText(/Đã tạm ngưng cả lô/i), 60000);
    let st = {}; for (let i = 0; i < 30; i++) { st = dbStatus(); if (st.suspended === "5") break; await sleep(500); }
    const susTx = (await txAll("status_list::suspend", ADDR.AD)).slice(nSus0).filter((l) => l.success);
    const post = posts.find((p) => p.action === "suspend");
    const txKnown = post ? (await (await fetch(CHAIN + "/v1/transactions/by_hash/" + post.txHash)).json().catch(() => ({}))).success === true : false;
    rec("R143.6", "B6: 'Tam ngung ca lo' ghi CHI MUC: sau giao dich suspend_coded, giao dien POST /admin/credentials/batch {action:suspend, vcIds, reasonCode, txHash} (KHONG co reason chuoi); CSDL: 5 van bang 'suspended'",
      "1 tx entry=suspend_coded ma 7 cho 5 chi so; POST suspend dung 5 ma cua lo, reasonCode=7, khong co reason, txHash = ma tx; SQL status={suspended:5}",
      `ui=${okUi}; tx=${susTx.length}; entry=${susTx[0]?.entry}; maTx=${susTx[0]?.args?.[2]}; post=${post ? JSON.stringify({ n: post.vcIds?.length, reasonCode: post.reasonCode, reason: post.reason, tx: String(post.txHash).slice(0, 12) }) : "khong co"}; sql=${JSON.stringify(st)}`,
      okUi && susTx.length === 1 && !!post && JSON.stringify([...post.vcIds].sort()) === JSON.stringify([...b.ids].sort()) && post.reasonCode === 7 && post.reason === undefined && susTx[0].entry === "status_list::suspend_coded" && Number(susTx[0].args[2]) === 7 && /^0x[0-9a-f]{64}$/.test(post.txHash) && txKnown && JSON.stringify(st) === JSON.stringify({ suspended: "5" }));
    // --- (e) bang lo cua don vi -> 'Mo trong bang xem xet'
    await spaGo(page, "/admin?tab=van-bang"); await sleep(1200);
    const lots = page.locator("section", { has: page.getByRole("heading", { name: "Các lô của một đơn vị" }) });
    await lots.getByLabel(/^Địa chỉ đơn vị cấp bằng/).fill(b.issuer);
    await lots.getByRole("button", { name: "Xem các lô" }).click();
    const row = lots.locator("tbody > tr", { has: page.locator(`span.hex[title="${b.root}"]`) });
    await row.waitFor({ timeout: 20000 }).catch(() => {}); await sleep(500);
    const cells = (await row.count()) ? await row.first().locator("td").allInnerTexts() : [];
    const acts = (await row.count()) ? (await row.first().getByRole("button").allInnerTexts()).filter((x) => x.trim()) : [];
    rec("R143.5a", "Admin > 'Cac lo cua mot don vi' > 'Xem cac lo': dong lo co dung so van bang (5) va tinh trang doc tu chuoi ('5 tam ngung'), co 2 nut",
      "so VB '5'; tinh trang '5 tam ngung'; nut ['Thao tac ca lo','Mo trong bang xem xet']", `cells=${JSON.stringify(cells.map((c) => c.trim().slice(0, 40)))}; nut=${JSON.stringify(acts.map((x) => x.trim()))}`,
      cells.length === 5 && cells[2].trim() === "5" && cells[3].trim() === "5 tạm ngưng" && JSON.stringify(acts.map((x) => x.trim())) === JSON.stringify(["Thao tác cả lô", "Mở trong bảng xem xét"]));
    await row.first().getByRole("button", { name: "Mở trong bảng xem xét" }).click(); await sleep(1500);
    const review = page.locator("section", { has: page.getByLabel(/^Gốc Merkle của lô/) });
    const addrV = await review.getByLabel(/^Địa chỉ đơn vị cấp bằng/).inputValue(); const rootV = await review.getByLabel(/^Gốc Merkle của lô/).inputValue();
    const boxes = review.locator('input[type="checkbox"][aria-label^="Chọn văn bằng chỉ số"]');
    await boxes.first().waitFor({ timeout: 20000 }).catch(() => {}); await sleep(800);
    const nBox = await boxes.count();
    rec("R143.5b", "'Mo trong bang xem xet' do san dia chi don vi + goc Merkle vao bang xem xet va mo danh sach 5 van bang cua lo", "dia chi = don vi; goc = goc lo; 5 hop chon", `addr=${addrV === b.issuer}; goc=${rootV === b.root}; hop=${nBox}`, addrV === b.issuer && rootV === b.root && nBox === 5);
    // chon 2 van bang dau (dang tam ngung) -> kich hoat lai 2
    const idxAt = async (i) => Number(((await boxes.nth(i).getAttribute("aria-label")) ?? "").match(/(\d+)$/)?.[1]);
    const first2 = [await idxAt(0), await idxAt(1)]; await boxes.nth(0).check(); await boxes.nth(1).check();
    // ReviewPanel dev: nhan "Ly do (ghi ma len chuoi ...)", o CHON; "Cap lai" = ma 5.
    await pickReason(review, /^Lý do \(ghi mã lên chuỗi/, "Cấp lại");
    const rein = (n) => review.getByRole("button", { name: `Ký và kích hoạt lại ${n} văn bằng`, exact: true });
    const nRei0 = (await txAll("status_list::reinstate", ADDR.AD)).length;
    const enabled2 = await visible(rein(2), 10000) && await rein(2).isEnabled();
    await rein(2).click();
    const ok2 = await visible(page.getByText("Đã kích hoạt lại 2 văn bằng"), 60000);
    let rt = []; for (let i = 0; i < 30 && !rt.length; i++) { rt = (await txAll("status_list::reinstate", ADDR.AD)).slice(nRei0).filter((l) => l.success); if (!rt.length) await sleep(500); }
    const idxSent = rt.flatMap(argIdx).sort((x, y) => x - y);
    let st2 = {}; for (let i = 0; i < 30; i++) { st2 = dbStatus(); if (st2.active === "2") break; await sleep(500); }
    const m2 = await meta(b.issuer);
    const post2 = posts.find((p) => p.action === "reinstate");
    rec("R143.5c", "Kich hoat lai 2 van bang tam ngung (admin): tx status_list::reinstate_coded (KHONG phai suspend_coded) ma 5, dung 2 chi so da chon; chuoi suspended 5->3; CSDL 2 active + 3 suspended (B3); POST action=reinstate + reasonCode=5, khong co reason",
      "nut 'Ky va kich hoat lai 2 van bang' bat; UI 'Da kich hoat lai 2 van bang'; 1 tx entry=reinstate_coded ma 5, chi so = 2 da chon; get_list_meta.suspended=3; SQL {active:2,suspended:3}; POST reasonCode=5",
      `nutBat=${enabled2}; ui=${ok2}; tx=${rt.length}; entry=${rt[0]?.entry}; ma=${rt[0]?.args?.[2]}; reasonCode=${post2?.reasonCode}; reason=${post2?.reason}; gui=${JSON.stringify(idxSent)}; chon=${JSON.stringify([...first2].sort((x, y) => x - y))}; suspendedChuoi=${m2[3]}; sql=${JSON.stringify(st2)}; post=${post2?.action}/${post2?.vcIds?.length}`,
      enabled2 && ok2 && rt.length === 1 && JSON.stringify(idxSent) === JSON.stringify([...first2].sort((x, y) => x - y)) && m2[3] === "3" && st2.active === "2" && st2.suspended === "3" && post2?.vcIds?.length === 2
      && rt[0].entry === "status_list::reinstate_coded" && rt[0].coded === true && Number(rt[0].args[2]) === 5 && post2.reasonCode === 5 && post2.reason === undefined);
    // chon lan (2 hieu luc + 3 tam ngung): nut kich hoat lai KHOA + loi giai thich
    await page.getByRole("button", { name: /^Chọn tối đa/ }).click(); await sleep(500);
    const mixedBtn = review.getByRole("button", { name: /^Ký và kích hoạt lại \d+ văn bằng$/ });
    const mixedTxt = (await mixedBtn.innerText()).trim(); const mixedDis = await mixedBtn.isDisabled();
    const mixedHint = await page.getByText("Kích hoạt lại chỉ áp dụng khi mọi văn bằng đã chọn đang tạm ngưng.").count();
    rec("R143.5d", "Chon lan (2 hieu luc + 3 tam ngung): nut 'Ky va kich hoat lai 5 van bang' bi KHOA kem dong giai thich (F6: chi mo khi moi muc chon dang tam ngung)",
      "nhan '...lai 5 van bang'; disabled; 1 dong giai thich", `nhan='${mixedTxt}'; disabled=${mixedDis}; giaiThich=${mixedHint}`, mixedTxt === "Ký và kích hoạt lại 5 văn bằng" && mixedDis && mixedHint === 1);
    await page.getByRole("button", { name: "Bỏ chọn", exact: true }).click(); await sleep(300);
    await page.getByRole("button", { name: "Chọn các văn bằng đang tạm ngưng" }).click(); await sleep(500);
    const chosen3 = (await body(page)).match(/đã chọn\s*(\d+)/)?.[1];
    const nRei1 = (await txAll("status_list::reinstate", ADDR.AD)).length;
    const en3 = await visible(rein(3), 5000) && await rein(3).isEnabled();
    if (en3) await rein(3).click();
    const ok3 = en3 && await visible(page.getByText("Đã kích hoạt lại 3 văn bằng"), 60000);
    let rt3 = []; for (let i = 0; i < 30 && !rt3.length; i++) { rt3 = (await txAll("status_list::reinstate", ADDR.AD)).slice(nRei1).filter((l) => l.success); if (!rt3.length) await sleep(500); }
    const left = [0, 1, 2, 3, 4].filter((x) => !first2.includes(x));
    let st3 = {}; for (let i = 0; i < 30; i++) { st3 = dbStatus(); if (st3.active === "5") break; await sleep(500); }
    const m3 = await meta(b.issuer);
    rec("R143.5e", "'Chon cac van bang dang tam ngung' chi chon 3 muc tam ngung; 'Ky va kich hoat lai 3 van bang' -> tx dung 3 chi so con lai; trang thai ve hieu luc (chuoi suspended=0, CSDL 5 active)",
      "da chon 3; tx reinstate chi so = 3 con lai; UI 'Da kich hoat lai 3 van bang'; get_list_meta.suspended=0; SQL {active:5}",
      `daChon=${chosen3}; ui=${ok3}; gui=${JSON.stringify(rt3.flatMap(argIdx).sort((x, y) => x - y))}; conLai=${JSON.stringify(left)}; suspendedChuoi=${m3[3]}; sql=${JSON.stringify(st3)}`,
      chosen3 === "3" && ok3 && rt3.length === 1 && rt3[0].entry === "status_list::reinstate_coded" && JSON.stringify(rt3.flatMap(argIdx).sort((x, y) => x - y)) === JSON.stringify(left) && m3[3] === "0" && JSON.stringify(st3) === JSON.stringify({ active: "5" }));
    // bang lo cap nhat: '5 hieu luc'
    await lots.getByRole("button", { name: "Xem các lô" }).click().catch(() => {}); await sleep(1500);
    const cells2 = (await row.count()) ? await row.first().locator("td").allInnerTexts() : [];
    rec("R143.5f", "Bang lo sau khi kich hoat lai: tinh trang ve '5 hieu luc' (doc lai tu chuoi)", "'5 hieu luc'", JSON.stringify(cells2.map((c) => c.trim().slice(0, 30))), cells2.length === 5 && cells2[3].trim() === "5 hiệu lực");
    // Thao tac ca lo: tra sampleVcId vao khoi 'Tra van bang'
    await row.first().getByRole("button", { name: "Thao tác cả lô" }).click(); await sleep(1500);
    const idShown = await page.getByLabel("Mã văn bằng").inputValue();
    rec("R143.5g", "'Thao tac ca lo' dien ma van bang mau cua lo vao khoi 'Tra van bang'", "o 'Ma van bang' co 1 trong 5 ma cua lo", idShown, b.ids.includes(idShown));
    page.off("request", onReq);
    await inspect(A.AD, "r143-admin-lo");
  });

  await seg("R143g-bieu-do-thang-ban-phim", async () => {
    const pg = A.B.page; await H.relogin(A.B);
    if (!R143.seed) { R143.seed = seedHolderVault(WORDS.B.join(" "), WORDS.H.join(" "), 3, 7000, "Q", false); await postJson("/v1/__seed", R143.seed.chain); }
    await spaGo(pg, "/issuer?tab=da-cap"); const grp = pg.getByRole("group", { name: "Số văn bằng theo tháng" }); await visible(grp, 20000); await sleep(800);
    const btns = grp.getByRole("button"); const n = await btns.count();
    const labels = await btns.evaluateAll((bs) => bs.map((b) => b.getAttribute("aria-label")));
    const status = () => pg.locator('[role="status"]').filter({ hasText: /văn bằng$|tháng đang diễn ra/ }).first().innerText();
    const monthNow = String(new Date().getMonth() + 1).padStart(2, "0") + "/" + new Date().getFullYear();
    const cntNow = Number(sqlq(`SELECT count(*) FROM credentials WHERE issuer_address = ${q(ADDR.B)} AND date_trunc('month', issued_at AT TIME ZONE 'Asia/Ho_Chi_Minh') = date_trunc('month', now() AT TIME ZONE 'Asia/Ho_Chi_Minh');`));
    rec("R143.7a", "Bieu do thang: 12 cot la <button> co aria-label '<MM/YYYY>: N van bang'; cot cuoi (thang nay) co N = so van bang cap trong thang (SQL)",
      "12 nut trong nhom 'So van bang theo thang'; nhan dung dang; nhan cuoi = '<thang nay>: <N> van bang'", `n=${n}; dau='${labels[0]}'; cuoi='${labels[n - 1]}'; sql=${cntNow}`,
      n === 12 && labels.every((l) => /^\d{2}\/\d{4}: [\d.]+ văn bằng$/.test(l)) && labels[n - 1] === `${monthNow}: ${cntNow.toLocaleString("vi-VN")} văn bằng` && cntNow >= 3);
    const dflt = await status();
    await btns.first().focus(); await sleep(200);
    const s1 = await status(); const m1 = labels[0].split(":")[0];
    await pg.keyboard.press("Tab"); await sleep(200);
    const act = await pg.evaluate(() => document.activeElement?.getAttribute("aria-label")); const s2 = await status();
    const pressed2 = await pg.evaluate(() => [...document.querySelectorAll('[aria-label="Số văn bằng theo tháng"] button')].map((b) => b.getAttribute("aria-pressed")));
    rec("R143.7b", "Tab toi mot cot (khong can chuot): focus doi dong hien thi sang thang cua cot do; aria-pressed theo cot dang chon",
      "mac dinh = thang nay '(thang dang dien ra)'; focus cot 1 -> dong hien '<thang 1>:'; Tab -> focus cot 2 va dong hien '<thang 2>:'; chi cot 2 pressed",
      `macDinh='${dflt}'; s1='${s1}'; activeAfterTab='${act}'; s2='${s2}'; pressed=${JSON.stringify(pressed2)}`,
      dflt.includes(monthNow) && dflt.includes("(tháng đang diễn ra)") && s1.startsWith(m1 + ":") && !s1.includes("tháng đang diễn ra") && act === labels[1] && s2.startsWith(labels[1].split(":")[0] + ":") && pressed2.filter((x) => x === "true").length === 1 && pressed2[1] === "true");
    await pg.keyboard.press("Tab"); await pg.keyboard.press("Enter"); await sleep(200);
    const s3 = await status(); const act3 = await pg.evaluate(() => document.activeElement?.getAttribute("aria-label"));
    rec("R143.7c", "Enter tren cot dang focus giu dong hien thi o cot do", "dong hien '<thang 3>:' tuong ung cot dang focus", `focus='${act3}'; dong='${s3}'`, act3 === labels[2] && s3.startsWith(labels[2].split(":")[0] + ":"));
    await btns.last().focus(); await sleep(200);
    const s4 = await status();
    rec("R143.7d", "Focus cot cuoi: dong hien co '(thang dang dien ra)' va so van bang = SQL", "co '(thang dang dien ra)'; so = SQL", `dong='${s4}'; sql=${cntNow}`, s4.includes("(tháng đang diễn ra)") && num(s4.split(":")[1]) === cntNow);
  });
  // R143h (143.17): trang thai tam giu ca lo (root_hold) doc LUOI khi mo lo, khong doc cho ca trang (RootHoldNote).
  // Fullnode gia CO TRANG THAI root_hold (ctl.rootHold + /v1/__hold); dem loi goi view qua viewCalls. Dat CUOI vi doi ctl dung chung.
  await seg("R143h-lo-tam-giu-doc-luoi", async () => {
    const calls = async () => (await H.chainLog()).viewCalls["root_hold::is_root_suspended"] ?? 0;
    if (!R143.seed) { R143.seed = seedHolderVault(WORDS.B.join(" "), WORDS.H.join(" "), 3, 7000, "Q", false); await postJson("/v1/__seed", R143.seed.chain); }
    const rootI = R143.seed.chain.root;
    const b = await seedAdminBatch({ chainCount: 4, dbRows: 4 });
    await H.ctl({ rootHold: true });
    await fetch(CHAIN + "/v1/__hold", { method: "POST", body: JSON.stringify({ root: rootI, code: 4 }) });
    await fetch(CHAIN + "/v1/__hold", { method: "POST", body: JSON.stringify({ root: b.root, code: 8 }) });
    try {
      // --- issuer: tai trang 'Theo lo' KHONG goi view; 'Xem' 1 lo = dung 1 loi goi, hien canh bao
      const pg = A.B.page; await H.relogin(A.B);
      const base0 = await calls(); // bo dem viewCalls cua fullnode gia tich luy ca lan chay: moi ky vong la HIEU SO so voi moc nay
      await spaGo(pg, "/issuer?tab=da-cap"); await visible(pg.getByRole("button", { name: "Theo lô", exact: true }), 20000);
      await pg.getByRole("button", { name: "Theo lô", exact: true }).click();
      await visible(pg.getByRole("columnheader", { name: "Số văn bằng" }), 20000); await sleep(1500);
      const c0 = (await calls()) - base0; const noteBefore = await pg.getByText("Lô đang bị tạm giữ").count();
      const row = pg.locator("tbody > tr", { has: pg.locator(`span.hex[title="${rootI}"]`) });
      await row.getByRole("button", { name: "Xem", exact: true }).click();
      const shown = await visible(pg.getByText("Lô đang bị tạm giữ"), 20000); await sleep(800);
      const c1 = (await calls()) - base0; const txt = shown ? await pg.getByText("Lô đang bị tạm giữ").first().locator("xpath=..").innerText() : "";
      rec("R143.8a", "Issuer 'Theo lo' > 'Xem' lo dang bi tam giu (root_hold, ma 4): hien 'Lo dang bi tam giu' + ly do 'Gian lan'; tai trang lo = 0 loi goi is_root_suspended, mo 1 lo = 1",
        "truoc khi mo: 0 goi, 0 canh bao; sau khi mo: 1 goi, canh bao co 'Gian lận'", `goiTruoc=${c0}; canhBaoTruoc=${noteBefore}; hien=${shown}; goiSau=${c1}; noiDung=${txt.replace(/\s+/g, " ").slice(0, 120)}`,
        c0 === 0 && noteBefore === 0 && shown && c1 === 1 && /Gian lận/.test(txt));
      // --- admin: 'Xem cac lo' = 0 goi; 'Mo trong bang xem xet' = 1 goi (RootHoldNote); canh bao hien; lo khong bi giu thi khong canh bao
      await H.relogin(A.AD); const page = A.AD.page;
      await spaGo(page, "/admin?tab=van-bang"); await sleep(1200);
      const cBase = await calls();
      const lots = page.locator("section", { has: page.getByRole("heading", { name: "Các lô của một đơn vị" }) });
      await lots.getByLabel(/^Địa chỉ đơn vị cấp bằng/).fill(b.issuer);
      await lots.getByRole("button", { name: "Xem các lô" }).click();
      const arow = lots.locator("tbody > tr", { has: page.locator(`span.hex[title="${b.root}"]`) });
      await arow.waitFor({ timeout: 20000 }).catch(() => {}); await sleep(1000);
      const cList = await calls(); const noteList = await page.getByText("Lô đang bị tạm giữ").count();
      await arow.first().getByRole("button", { name: "Mở trong bảng xem xét" }).click();
      const shownA = await visible(page.getByText("Lô đang bị tạm giữ"), 20000); await sleep(800);
      const cOpen = await calls(); const txtA = shownA ? await page.getByText("Lô đang bị tạm giữ").first().locator("xpath=..").innerText() : "";
      rec("R143.8b", "Admin 'Cac lo cua mot don vi': 'Xem cac lo' = 0 loi goi is_root_suspended; 'Mo trong bang xem xet' lo dang bi tam giu (ma 8) = 1 loi goi va hien 'Lo dang bi tam giu' + 'Lenh phap ly'",
        "tai bang lo: +0 goi, 0 canh bao; mo 1 lo: +1 goi, canh bao co 'Lệnh pháp lý'", `goiCoSo=${cBase}; sauBangLo=${cList}; canhBaoBangLo=${noteList}; sauMo=${cOpen}; hien=${shownA}; noiDung=${txtA.replace(/\s+/g, " ").slice(0, 120)}`,
        cList === cBase && noteList === 0 && shownA && cOpen === cBase + 1 && /Lệnh pháp lý/.test(txtA));
      // --- lo KHONG bi giu: mo lo (khong giu) khong hien canh bao (chong canh bao luon bat)
      await fetch(CHAIN + "/v1/__hold", { method: "POST", body: JSON.stringify({ root: b.root, held: false }) });
      await page.reload(); await sleep(1500); // nap lai that: kiem DOC MOI tu chuoi, khong qua bo nho dem react-query (staleTime 10 s)
      await lots.getByLabel(/^Địa chỉ đơn vị cấp bằng/).fill(b.issuer); await lots.getByRole("button", { name: "Xem các lô" }).click();
      await arow.waitFor({ timeout: 20000 }).catch(() => {}); await sleep(800);
      const cPre = await calls();
      await arow.first().getByRole("button", { name: "Mở trong bảng xem xét" }).click(); await sleep(2500);
      rec("R143.8c", "Lo KHONG bi tam giu (da reinstate_root): mo lo goi view 1 lan va KHONG hien 'Lo dang bi tam giu'", "+1 goi, 0 canh bao", `goi=${(await calls()) - cPre}; canhBao=${await page.getByText("Lô đang bị tạm giữ").count()}`,
        (await calls()) - cPre === 1 && (await page.getByText("Lô đang bị tạm giữ").count()) === 0);
    } finally {
      await H.ctl({ rootHold: false });
    }
  });
  // KN: don vi ke nhiem (trust_window) hien o the don vi cap (trang xac minh) va o khung quan tri don vi; dem loi goi get_successor.
  await seg("KN-don-vi-ke-nhiem", async () => {
    const calls = async () => (await H.chainLog()).viewCalls["trust_window::get_successor"] ?? 0;
    const line = (pg) => pg.locator("p", { hasText: "Đơn vị này đã được thay bằng" });
    const panel = async () => {
      await A.AD.page.reload(); await sleep(1500); // doc moi, khong qua bo dem react-query
      const btn = A.AD.page.getByRole("button", { name: "Đổi trạng thái của P3 Issuer B" });
      await btn.waitFor({ timeout: 20000 }); await sleep(800); const before = await calls();
      await btn.click(); await visible(A.AD.page.getByText(/^Cửa sổ bất tín nhiệm|chưa hỗ trợ cửa sổ bất tín nhiệm/), 15000); await sleep(800);
      return { before, after: await calls(), n: await line(A.AD.page).count() };
    };
    // Lien ket chia se 3 van bang cung don vi B, dung lai cho hai luot (goi co / khong co module).
    const h = await openHolderFresh(browser, "H-kn", WORDS.H); await waitVault(h.page, N); await waitTitles(h.page, 12);
    for (let i = 0; i < 3; i++) await h.page.locator("article").nth(i).getByRole("checkbox").check();
    await h.page.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    const l = h.page.getByLabel("Liên kết chia sẻ"); await l.waitFor({ timeout: 30000 });
    const link = await l.inputValue(); await h.ctx.close();
    const verify = async (who) => {
      const v = await H.newActor(browser, who); const c0 = await calls();
      await v.page.goto(link); await v.page.getByRole("button", { name: "Xác minh", exact: true }).click();
      const hv = v.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
      await visible(hv, 70000); await sleep(600);
      const out = { verdict: (await hv.first().innerText()).trim(), n: await line(v.page).count(), title: await line(v.page).first().locator("span.hex").getAttribute("title", { timeout: 2000 }).catch(() => ""), calls: (await calls()) - c0 };
      await inspect(v, "ke-nhiem-" + who); await v.ctx.close(); return out;
    };
    await H.relogin(A.AD); await spaGo(A.AD.page, "/admin?tab=cap-bang"); await sleep(1500);
    const off = await verify("KN-chua-co-module"); const pOff = await panel();
    rec("KN.1", "goi chua co trust_window: trang xac minh va khung quan tri khong hien dong ke nhiem", "0 dong o ca hai; ket luan 3 van bang deu that", `${JSON.stringify(off)}; quanTri=${pOff.n}`,
      off.n === 0 && pOff.n === 0 && off.verdict === "3 văn bằng đều thật");
    await postJson("/v1/__successor", { issuer: ADDR.B, successor: ADDR.AD });
    await H.ctl({ trustWindow: true });
    try {
      const on = await verify("KN-co-ke-nhiem");
      rec("KN.2", "don vi da co ke nhiem: ca 3 the van bang hien 'Don vi nay da duoc thay bang' + DID; ket luan khong doi; get_successor 2 loi goi cho ca 3 van bang (B, roi don vi ke nhiem)",
        "3 dong, DID = did:vnu:<ke nhiem>, ket luan nhu KN.1, 2 loi goi", JSON.stringify(on), on.n === 3 && on.title === `did:vnu:${ADDR.AD}` && on.verdict === off.verdict && on.calls === 2);
      const base = await calls(); const p1 = await panel();
      const t = await line(A.AD.page).first().innerText().catch(() => "");
      rec("KN.3", "Quan tri don vi cap: tai danh sach = 0 loi goi get_successor, mo mot don vi = 1 va hien dong ke nhiem", "0 -> 1 loi goi; 1 dong", `moc=${base}; ${JSON.stringify(p1)}; '${t.replace(/\s+/g, " ")}'`,
        p1.before === base && p1.after === p1.before + 1 && p1.n === 1);
      await inspect(A.AD, "ke-nhiem-quan-tri");
    } finally { await H.ctl({ trustWindow: false }); }
  });
} finally {
  H.report({ phase: 3 });
  await browser.close();
}
