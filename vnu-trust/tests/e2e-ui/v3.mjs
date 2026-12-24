// PHA "v3": hanh vi rieng cua goi v3 tren trinh duyet that (doc DECISION_LOG 145.43-145.58). Chay rieng:
//   PHASES=v3 ./tests/e2e-ui/run.sh      -> out/report-phasev3.json
// Phu: a (hoi dong: de xuat -> phieu -> thuc thi, ham la, bi tu choi), b (cap lo 3 nguoi + 300 nguoi qua CSV, ngat giua chung),
//   c (admin: khong thu hoi VC don vi khac, _one/_many, tam ngung quan tri vien), d (xac minh: thu hoi 1 VC trong lo, tam ngung ca lo,
//   fullnode treo), f (in QR), g (hotfix 144). e (yeu cau xac minh v2 co dieu kien) nam o request.mjs (pha "yc").
// Gia tri ky vong lay tu dac ta (THIET-KE-V3, DECISION_LOG), khong lay tu ma san pham.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { chromium, createHarness, findChrome, UI, OUT, sleep, acceptPending, discloseAll, pickReason, fillRecipientRow, councilCall, readGroups, openPassed } from "./lib.mjs";
import { ROOT_MNEMONIC, COUNCIL_MNEMONICS } from "../fakes/config.mjs";
import { sqlTest } from "../lib/seed.mjs";
import { ed25519 } from "../../frontend/node_modules/@noble/curves/ed25519.js";

const H = createHarness("v3");
const { rec, visible, body, spaGo, txAll } = H;
const seg = async (name, fn) => { H.step = name; try { await fn(); } catch (e) { rec("SEG-" + name, "doan kich ban bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); for (const k of Object.keys(A)) await A[k]?.page?.screenshot({ path: path.join(OUT, `pv3-FAIL-${name}-${k}.png`), fullPage: true }).catch(() => {}); } };
for (const f of fs.readdirSync(OUT)) if (/^pv3-.*\.png$/.test(f)) fs.rmSync(path.join(OUT, f));
const A = {}, ADDR = {}, did = (a) => `did:vnu:${a}`;
const CONTRACT = process.env.CONTRACT_ADDRESS;
const sql = (q) => sqlTest(q, "vnu_trust_ui");
const B_NAME = "Trường Đại học Công nghệ (kiểm thử v3)";
const MASK_B = ["Bằng cử nhân", "Bảng điểm", "Chứng chỉ ngắn hạn"]; // 1 + 8 + 16
const log = async () => (await H.chainLog()).log;
const viewCalls = async () => (await H.chainLog()).viewCalls ?? {};
const isThat = (v) => /Văn bằng thật|đều thật/.test(v.verdict);
const allDat = (v) => Object.keys(v.groups).length === 3 && Object.values(v.groups).every((x) => x === "Đạt");
const gs = (v) => JSON.stringify(v.groups);
const itemsPosts = []; // moi POST /issuer/batches/{root}/items cua B: {n, status}
const KEEP = (p) => path.join(OUT, `pv3-${p}`);

async function tab(page, name) { await page.getByRole("tab", { name: new RegExp(name) }).click(); await sleep(500); }
async function openIssueForm(a, bit, nRows) {
  await spaGo(a.page, "/issuer"); await tab(a.page, "Cấp văn bằng mới");
  await a.page.locator("#vt").selectOption(String(bit));
  for (let i = 1; i < nRows; i++) await a.page.getByRole("button", { name: "Thêm người nhận" }).click();
}
async function verifyLink(browser, link, who = "ANON") {
  const a = await H.newActor(browser, who);
  try {
    await a.page.goto(link);
    await a.page.getByRole("button", { name: "Xác minh", exact: true }).click();
    const hv = a.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
    const got = await visible(hv, 70000); await sleep(500);
    const verdict = got ? (await hv.first().innerText()).trim() : "(khong co ket luan)";
    const groups = await readGroups(a.page);
    await openPassed(a.page);
    const rows = await a.page.evaluate(() => [...document.querySelectorAll("li.grid")].map((li) => ({ text: li.innerText.replace(/\s+/g, " "), chip: ([...li.querySelectorAll("span.chip")].at(-1)?.innerText ?? "").trim() })));
    return { verdict, groups, text: await body(a.page), rows };
  } finally { await a.ctx.close(); }
}
async function makeLink(a, key) {
  await spaGo(a.page, "/holder"); await sleep(800);
  const sync = a.page.getByRole("button", { name: "Kiểm tra hộp thư ngay" });
  if (await visible(sync, 8000)) await sync.click();
  await acceptPending(a.page, 60000);
  const art = a.page.locator("article").first();
  await art.waitFor({ timeout: 30000 });
  await art.getByRole("checkbox").check();
  await discloseAll(a.page);
  await a.page.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
  const l = a.page.getByLabel("Liên kết chia sẻ"); await l.waitFor({ timeout: 20000 });
  const link = await l.inputValue(); links[key] = link; return link;
}
const links = {};
const hexOf = (b) => "0x" + Buffer.from(b).toString("hex");
const sha3 = (...p) => { const h = crypto.createHash("sha3-256"); for (const x of p) h.update(x); return h.digest(); };

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
let ci = null;
try {
  // ======================= V0 tien de =======================
  await seg("V0-tien-de", async () => {
    for (const [k, label] of [["AD", "V3 Admin"], ["B", "V3 Issuer B"], ["H", "V3 Holder H"], ["K", "V3 Holder K"], ["W", "V3 Admin W"]]) {
      A[k] = await H.newActor(browser, k); await H.createWallet(A[k], label); ADDR[k] = await H.myAddress(A[k].page);
      if (!(await H.registerDid(A[k]))) throw new Error(`DID ${k} khong dang ky duoc`);
    }
    ci = await H.council.info();
    A.R = await H.newActor(browser, "R"); await H.restoreWallet(A.R, ROOT_MNEMONIC.split(" ")); ADDR.R = await H.myAddress(A.R.page);
    A.M1 = await H.newActor(browser, "M1"); await H.restoreWallet(A.M1, COUNCIL_MNEMONICS[1].split(" ")); ADDR.M1 = await H.myAddress(A.M1.page);
    const g = await H.council.do(A.R.page, "grant_admin", [ADDR.AD]);
    await H.relogin(A.AD); await spaGo(A.AD.page, "/admin?tab=cap-bang&muc=phe-duyet");
    await A.AD.page.getByLabel(/Địa chỉ ví đơn vị/).fill(ADDR.B);
    for (const l of MASK_B) await A.AD.page.getByLabel(l, { exact: true }).setChecked(true);
    await A.AD.page.getByLabel("Tên đơn vị").fill(B_NAME);
    await A.AD.page.getByRole("button", { name: "Ký và phê duyệt" }).click();
    const ap = await visible(A.AD.page.getByText("Đã phê duyệt đơn vị cấp bằng"), 40000);
    await H.relogin(A.B);
    rec("V0", "tien de: hoi dong cap admin AD (UI), AD phe duyet B (mask cu nhan + bang diem + chung chi ngan han)", "grant thuc thi; B duoc duyet", `grant=${JSON.stringify(g)}; duyet=${ap}`, g.executed && ap);
  });

  // ======================= a hoi dong =======================
  let seqA = null;
  await seg("a-de-xuat-phieu-thuc-thi", async () => {
    // Giao dien: thanh vien 0 tao de xuat cap admin cho W (tu tinh 1 phieu) -> thanh vien 1 bo phieu THUAN tren giao dien cua minh -> thanh vien 0 thuc thi.
    const { councilCreate, councilExecute } = await import("./lib.mjs");
    const c = await councilCreate(A.R.page, "grant_admin", [ADDR.W]); seqA = c.seq;
    await spaGo(A.M1.page, "/council?muc=cho");
    const card = A.M1.page.locator("section.sheet", { has: A.M1.page.getByRole("heading", { name: new RegExp(`^#${seqA} ·`) }) });
    const shown = await visible(card, 20000);
    const exeBefore = await card.getByRole("button", { name: "Thực thi", exact: true }).isEnabled().catch(() => null);
    await card.getByRole("button", { name: "Bỏ phiếu thuận", exact: true }).click();
    const voted = await visible(A.M1.page.getByText("Đã bỏ phiếu thuận"), 40000);
    await sleep(1500);
    const txt = await card.innerText().catch(() => "");
    rec("a1", "thanh vien 1 bo phieu thuan tren giao dien: UI bao 'Da bo phieu thuan'; de xuat hien '2 thuận'; chuoi co 1 approve_transaction cua thanh vien 1",
      "UI bao; '2 thuận'; 1 tx approve_transaction sender=thanh vien 1", `tao=${c.ok && c.created}; hien=${shown}; thucThiTruoc=${exeBefore}; vote=${voted}; "${txt.replace(/\s+/g, " ").slice(0, 120)}"`,
      c.ok && c.created && shown && voted && /2 thuận/.test(txt) && (await log()).filter((l) => l.fn === "multisig_account::approve_transaction" && l.by === ADDR.M1 && l.success).length === 1);
    const ex = await councilExecute(A.R.page, seqA);
    // 145.63: khung ket qua nam o TRANG (ben): the de xuat bien mat khi hang doi lam moi nhung thong bao 'Da thuc thi: ...' van con.
    const cardR = A.R.page.locator("section.sheet", { has: A.R.page.getByRole("heading", { name: new RegExp(`^#${seqA} ·`) }) });
    let frameOk = false, cardGone = false;
    for (let i = 0; i < 60 && !(cardGone && frameOk); i++) { cardGone = (await cardR.count()) === 0; frameOk = await A.R.page.getByText(/Đã thực thi: /).first().isVisible().catch(() => false); if (!(cardGone && frameOk)) await sleep(500); }
    rec("a2b", "145.63: sau khi thuc thi, the de xuat bien mat khi hang doi lam moi nhung khung ket qua cua TRANG van con ('Da thuc thi: ...')", "the=0 va khung 'Da thuc thi:' hien", `the_da_mat=${cardGone}; khung=${frameOk}`, cardGone && frameOk);
    const gl = (await log()).filter((l) => l.fn === "authority::grant_admin" && l.success && l.sender === ci.council && String(l.args[0]).replace(/^0x0*/, "") === ADDR.W.replace(/^0x0*/, ""));
    const isAdm = (await H.view("authority::is_active_admin", [ADDR.W]))[0];
    const row = sql(`select role from entities where address='${ADDR.W}'`);
    const aud = sql(`select count(*) from audit_log where target='${ADDR.W}'`);
    rec("a2", "thanh vien 0 bam Thuc thi: chuoi co admin moi (sender = hoi dong, via multisig, ky boi thanh vien 0); dich vu ghi chi muc (entities.role=admin, nhat ky kiem toan)",
      "1 grant_admin(W) thanh cong sender=hoi dong; is_active_admin=true; entities.role='admin'; audit_log >= 1", `ui=${ex}; tx=${gl.length}; by=${gl[0]?.by === ADDR.R}; via=${gl[0]?.via}; admin=${isAdm}; role=${row}; audit=${aud}`,
      ex && gl.length === 1 && gl[0].by === ADDR.R && gl[0].via === "multisig" && isAdm === true && row === "admin" && Number(aud) >= 1);
    await H.inspect(A.R, "council-da-thuc-thi");
  });
  await seg("a-giam-sat", async () => {
    // Thanh vien hoi dong KHONG co quyen quan tri vien van xem duoc so lieu giam sat, ngay o trang Hoi dong; nguoi ngoai thi khong.
    const adm = (await H.view("authority::is_active_admin", [ADDR.M1]))[0];
    const p = A.M1.page;
    await spaGo(p, "/council?muc=cho");
    const wait = p.waitForResponse((r) => r.url().includes("/api/admin/metrics?range="), { timeout: 20000 }).then((r) => r.status(), () => null);
    await p.getByRole("tab", { name: "Giám sát" }).click();
    const st = await wait, seen = await visible(p.getByRole("heading", { name: "Lưu lượng", exact: true }), 20000);
    const tiles = await p.locator("li.sheet").count();
    await H.inspect(A.M1, "council-giam-sat");
    rec("gs1", "thanh vien hoi dong (khong phai quan tri vien) mo the Giam sat o trang Hoi dong: dich vu tra 200, du 4 the trang thai", "admin=false; 200; hien; 4 the", `admin=${adm}; http=${st}; hien=${seen}; the=${tiles}; ${p.url().split("?")[1]}`,
      adm === false && st === 200 && seen && tiles === 4 && p.url().includes("muc=giam-sat"));
    await spaGo(A.B.page, "/council?muc=giam-sat");
    const denied = await visible(A.B.page.getByText("Trang này chỉ dành cho thành viên Hội đồng"), 20000), leak = await A.B.page.getByRole("heading", { name: "Lưu lượng", exact: true }).count();
    rec("gs2", "don vi cap (khong thuoc hoi dong) mo cung lien ket: bi tu choi, khong co so lieu", "tu choi; 0", `tuChoi=${denied}; ${leak}`, denied && leak === 0);
    await spaGo(A.B.page, "/");
  });
  const rejectAndRemove = async (id, label, seq) => {
    const rj = [await councilCall({ action: "reject", sequence: seq, by: 1 }), await councilCall({ action: "reject", sequence: seq, by: 2 })];
    await A.R.page.goto(UI + "/council?muc=cho"); // tai lai: tranh bang dem cu (hang doi lam moi moi 20 giay)
    const card = A.R.page.locator("section.sheet", { has: A.R.page.getByRole("heading", { name: new RegExp(`^#${seq} ·`) }) });
    await visible(card, 20000);
    const badge = /đủ phiếu chống/i.test(await card.innerText());
    const rm = card.getByRole("button", { name: "Gỡ đề xuất bị từ chối" });
    const hasBtn = await visible(rm, 8000);
    await H.inspect(A.R, `council-bi-tu-choi-${id}`);
    if (hasBtn) await rm.click();
    const gone = hasBtn && await (async () => { for (let i = 0; i < 60; i++) { if ((await card.count()) === 0) return true; await sleep(500); } return false; })();
    const rl = (await log()).filter((l) => l.fn === "multisig_account::execute_rejected_transaction" && l.success);
    return { badge, hasBtn, gone, n: rl.length, rj: rj.map((x) => x.status) };
  };
  await seg("a-ham-la", async () => {
    // Gieo de xuat voi ham KHONG co trong bang cua giao dien (authority::nuke_all) bang cong dieu khien cua fullnode gia.
    const str = (x) => Buffer.concat([Buffer.from([x.length]), Buffer.from(x)]);
    const payload = "0x00" + CONTRACT.slice(2) + str("authority").toString("hex") + str("nuke_all").toString("hex") + "0000";
    const sp = await councilCall({ action: "seed-proposal", payload, by: 0 });
    await spaGo(A.R.page, "/account"); await spaGo(A.R.page, "/council?muc=cho");
    const card = A.R.page.locator("section.sheet", { has: A.R.page.getByRole("heading", { name: new RegExp(`^#${sp.sequence} ·`) }) });
    await visible(card, 20000);
    const t = (await card.innerText()).replace(/\s+/g, " ");
    const exe = card.getByRole("button", { name: "Thực thi", exact: true });
    const dis = (await exe.count()) === 0 || (await exe.isDisabled());
    await H.inspect(A.R, "council-ham-la");
    rec("a3", "de xuat voi ham la (authority::nuke_all, gieo qua fullnode gia): hien 'Khong nhan dien duoc', nut Thuc thi khong bam duoc (tat/khong co), khong tu dich ten ham",
      "tieu de 'Không nhận diện được'; canh bao; Thuc thi tat", `"${t.slice(0, 160)}"; tat=${dis}`, /Không nhận diện được/.test(t) && /Giao diện không cho thực thi/.test(t) && dis);
    const r = await rejectAndRemove("ham-la", "la", sp.sequence);
    rec("a3b", "de xuat ham la bi 2/3 chong: 'Du phieu chong' + nut 'Go de xuat bi tu choi' (thanh vien); bam => 1 execute_rejected_transaction, de xuat het khoi hang doi",
      "badge; nut; 1 tx; the bien mat", JSON.stringify(r), r.badge && r.hasBtn && r.gone && r.n === 1);
  });
  await seg("a-bi-tu-choi", async () => {
    const { councilCreate } = await import("./lib.mjs");
    const c = await councilCreate(A.R.page, "grant_admin", [ADDR.K]);
    const before = (await log()).filter((l) => l.fn === "multisig_account::execute_rejected_transaction" && l.success).length;
    const r = await rejectAndRemove("hop-le", "hl", c.seq);
    const isAdm = (await H.view("authority::is_active_admin", [ADDR.K]))[0];
    rec("a4", "de xuat hop le (cap admin cho K) bi 2/3 chong: nut 'Go de xuat bi tu choi'; bam => go khoi hang doi, KHONG cap quyen",
      "badge; nut; +1 execute_rejected; K khong phai admin", `${JSON.stringify(r)}; truoc=${before}; K.admin=${isAdm}`, r.badge && r.hasBtn && r.gone && r.n === before + 1 && isAdm === false);
  });

  // ======================= b cap lo =======================
  let batchX = null;
  await seg("b-lo-3-nguoi", async () => {
    const byReq = new Map();
    A.B.page.on("request", (r) => { if (r.method() === "POST" && /\/issuer\/batches\/0x[0-9a-f]{64}\/items$/.test(new URL(r.url()).pathname)) { const e = { n: JSON.parse(r.postData() ?? "{}").items?.length ?? -1, status: null }; byReq.set(r, e); itemsPosts.push(e); } });
    A.B.page.on("response", (r) => { const e = byReq.get(r.request()); if (e) e.status = r.status(); });
    const nextBefore = Number((await H.view("status_list::next_index", [ADDR.B]))[0]);
    const v0 = await viewCalls(), n0 = itemsPosts.length, a0 = (await log()).filter((l) => l.fn === "vc_anchor::anchor_batch" && l.success).length;
    await openIssueForm(A.B, 16, 3);
    const who = [[ADDR.H, "Nguyen Van H"], [ADDR.K, "Tran Thi K"], [ADDR.W, "Le Van W"]];
    for (let i = 0; i < 3; i++) await fillRecipientRow(A.B.page, i, "micro", who[i][0], who[i][1]);
    await A.B.page.getByRole("button", { name: "Ký và cấp 3 văn bằng" }).click();
    const ok = await visible(A.B.page.getByText(/^Đã cấp 3 văn bằng$/), 60000);
    const v1 = await viewCalls();
    const anc = (await log()).filter((l) => l.fn === "vc_anchor::anchor_batch" && l.success).slice(a0);
    const gr = (v1["verifier_view::get_recipients"] ?? 0) - (v0["verifier_view::get_recipients"] ?? 0);
    const parts = itemsPosts.slice(n0).filter((p) => p.status >= 200 && p.status < 300);
    batchX = anc[0] ? { root: String(anc[0].args[0]).toLowerCase(), start: Number(anc[0].args[2]), count: Number(anc[0].args[3]) } : null;
    const ids = batchX ? sql(`select vc_id from credentials where merkle_root='${batchX.root}' order by status_index`).split("\n").filter(Boolean) : [];
    if (batchX) batchX.ids = ids;
    { // 145.63: sau khi neo, form duoc lam trong (1 dong rong), tranh cap trung khi bam lai
      const fsAll = A.B.page.locator("fieldset", { hasText: /Người nhận \d+/ });
      const nF = await fsAll.count();
      const nm = await fsAll.first().getByLabel(/^Họ và tên(\s|$)/).first().inputValue().catch(() => "?");
      const ad = await fsAll.first().getByLabel(/^Địa chỉ ví người nhận(\s|$)/).first().inputValue().catch(() => "?");
      rec("b1b", "145.63: sau khi lo 3 nguoi da neo, form tro ve DUNG 1 dong rong (khong con ten/dia chi da cap)", "1 fieldset; ten='' ; dia chi=''", `fieldset=${nF}; ten='${nm}'; diachi='${ad}'`, ok && nF === 1 && nm === "" && ad === "");
    }
    rec("b1", "cap lo 3 nguoi (form): DUNG 1 giao dich anchor_batch(root, 16, start=next_index, count=3); phan tai = ceil(3/128)=1; get_recipients = ceil(3/64)=1; 3 van bang duoc ghi chi muc",
      "1 anchor_batch start=next_index count=3; 1 phan 2xx; get_recipients +1; 3 credentials",
      `ui=${ok}; anchor=${anc.length}; start=${anc[0]?.args[2]}/next=${nextBefore}; count=${anc[0]?.args[3]}; phan=${parts.map((p) => p.n)}; get_recipients=${gr}; credentials=${ids.length}`,
      ok && anc.length === 1 && Number(anc[0].args[2]) === nextBefore && String(anc[0].args[3]) === "3" && String(anc[0].args[1]) === "16" && parts.length === 1 && gr === 1 && ids.length === 3);
    await H.inspect(A.B, "cap-lo-3");
  });
  await seg("b-lo-300-csv-ngat", async () => {
    // 300 nguoi nhan that: khoa Ed25519 sinh tai cho, hang entities (khoa cong khai de niem phong) + DID dang hoat dong tren fullnode gia.
    const N = 300, ppl = [];
    for (let i = 0; i < N; i++) { const priv = ed25519.utils.randomPrivateKey(), pub = ed25519.getPublicKey(priv); const addr = hexOf(sha3(Buffer.from(pub), Buffer.from([0]))); ppl.push({ addr, pub: hexOf(pub), name: `Nguoi Nhan ${String(i).padStart(3, "0")}` }); }
    sql(ppl.map((p) => `insert into entities (address, public_key_hex, did, role, label) values ('${p.addr}', '${p.pub}', 'did:vnu:${p.addr}', 'holder', '${p.name}');`).join("\n"));
    const sd = await (await fetch(process.env.CHAIN_BASE + "/v1/__didseed", { method: "POST", body: JSON.stringify({ addresses: ppl.map((p) => p.addr) }) })).json();
    const csv = "\ufeffĐịa chỉ ví người nhận;DID người nhận;Họ và tên;Tên chứng chỉ;Kết quả\n" + ppl.map((p) => `${p.addr};did:vnu:${p.addr};${p.name};An toàn thông tin cơ bản;Đạt`).join("\n") + "\n";
    const file = path.join(OUT, "pv3-300.csv"); fs.writeFileSync(file, csv);
    const nextBefore = Number((await H.view("status_list::next_index", [ADDR.B]))[0]);
    const v0 = await viewCalls(), n0 = itemsPosts.length, a0 = (await log()).filter((l) => l.fn === "vc_anchor::anchor_batch" && l.success).length;
    await spaGo(A.B.page, "/issuer"); await tab(A.B.page, "Cấp văn bằng mới");
    // Excel: tep that do LibreOffice luu, doc bang DecompressionStream cua trinh duyet; ban mat so 0 dau phai bao loi dong.
    await A.B.page.locator("#vt").selectOption("1");
    const fxDir = new URL("../../frontend/tests/fixtures/", import.meta.url).pathname;
    await A.B.page.locator('input[type=file]').setInputFiles(fxDir + "nguoi-nhan-libreoffice.xlsx");
    const x1 = await visible(A.B.page.getByText(/nguoi-nhan-libreoffice\.xlsx: 3 dòng/), 15000), x1t = await body(A.B.page);
    await A.B.page.locator('input[type=file]').setInputFiles(fxDir + "nguoi-nhan-libreoffice-mat-so-0.xlsx");
    const x2 = await visible(A.B.page.getByText(/Mã sinh viên đang là ô số/).first(), 15000);
    const dl = A.B.page.waitForEvent("download", { timeout: 15000 }); await A.B.page.getByRole("button", { name: "Tải Excel mẫu" }).click();
    const mau = path.join(OUT, "mau.xlsx"); await (await dl).saveAs(mau); await A.B.page.locator('input[type=file]').setInputFiles(mau);
    const x3 = await visible(A.B.page.getByText(/mau\.xlsx: 1 dòng/), 15000);
    rec("b0", "nhap Excel: doc duoc tep that, ma sinh vien mat so 0 thi bao loi dong, tep mau tai ve doc lai duoc nhung dong vi du khong nhap duoc",
      "3 dong, co ten 'Nguyễn Văn 1'; loi o so; tep mau 1 dong co loi; nut 'Nhập 0 người nhận' tat", `x1=${x1}; ten=${/Nguyễn Văn 1/.test(x1t)}; x2=${x2}; mau=${x3}`,
      x1 && /Nguyễn Văn 1/.test(x1t) && !/đang là ô số/.test(x1t) && x2 && x3 && (await A.B.page.getByRole("button", { name: "Nhập 0 người nhận vào lô" }).isDisabled()));
    await A.B.page.locator("#vt").selectOption("16");
    await A.B.page.locator('input[type=file]').setInputFiles(file);
    const parsed = await visible(A.B.page.getByText(/300 hợp lệ/), 20000);
    const imp = A.B.page.getByRole("button", { name: "Nhập 300 người nhận vào lô" });
    await imp.click();
    const bulk = await visible(A.B.page.getByText(/300 người nhận/), 20000);
    const nRows = await A.B.page.locator("table.table tbody tr").count();
    await H.inspect(A.B, "cap-lo-300-xem-truoc");
    // Chan POST phan 2 (500) mot lan: ngat giua chung SAU khi giao dich neo da len chuoi.
    let seen = 0; let blocked = false;
    H.allow.push({ re: /^http500 \[B\].*\/issuer\/batches\/0x(<addr>|[0-9a-f]{64})\/items$/, why: "b2: ca chan phan 2 co chu y" }, { re: /^console\.error \[B\]/, why: "b2" });
    const hook = async (route) => {
      if (route.request().method() === "POST" && !blocked && ++seen === 2) { blocked = true; return route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "loi gia lap" }) }); }
      return route.continue();
    };
    await A.B.page.route(/\/api\/issuer\/batches\/0x[0-9a-f]{64}\/items$/, hook);
    await A.B.page.getByRole("button", { name: "Ký và cấp 300 văn bằng" }).click();
    const resume = A.B.page.getByRole("button", { name: "Ghi tiếp chỉ mục" });
    await spaGo(A.B.page, "/issuer");
    const pend = await visible(resume, 90000);
    const anc = (await log()).filter((l) => l.fn === "vc_anchor::anchor_batch" && l.success).slice(a0);
    const midCreds = Number(sql(`select count(*) from credentials where merkle_root='${String(anc[0]?.args[0]).toLowerCase()}'`));
    const txt = (await body(A.B.page)).replace(/\s+/g, " ");
    await H.inspect(A.B, "cap-lo-300-gian-doan");
    await A.B.page.unroute(/\/api\/issuer\/batches\/0x[0-9a-f]{64}\/items$/, hook);
    if (pend) await resume.click();
    const root = String(anc[0]?.args[0]).toLowerCase();
    // Nut doi nhan thanh 'Dang ghi…' khi dang chay: cho den khi CSDL du 300 va nut 'Ghi tiep' het han
    let done = false;
    for (let i = 0; i < 160 && !done; i++) { await sleep(500); done = Number(sql(`select count(*) from credentials where merkle_root='${root}'`)) === 300 && (await resume.count()) === 0; }
    const creds = Number(sql(`select count(*) from credentials where merkle_root='${root}'`));
    const v1 = await viewCalls(); const gr = (v1["verifier_view::get_recipients"] ?? 0) - (v0["verifier_view::get_recipients"] ?? 0);
    const posts = itemsPosts.slice(n0); const okParts = posts.filter((p) => p.status >= 200 && p.status < 300);
    rec("b2", "nhap 300 nguoi qua CSV (bang xem truoc, nhap, cap): DUNG 1 anchor_batch(start=next_index, count=300); get_recipients = ceil(300/64)=5",
      "csv 300 hop le; bang xem truoc; 1 anchor start=next count=300; get_recipients +5", `seedDID=${JSON.stringify(sd)}; csv=${parsed}; bang=${bulk}/${nRows}hang; anchor=${anc.length}; start=${anc[0]?.args[2]}/next=${nextBefore}; count=${anc[0]?.args[3]}; get_recipients=${gr}`,
      sd.ok === N && parsed && bulk && nRows >= 13 && anc.length === 1 && Number(anc[0].args[2]) === nextBefore && String(anc[0].args[3]) === "300" && gr === 5);
    { // 145.63: lo da neo nhung phan 2 loi: dong da cap (300) van phai bi xoa khoi form (onAnchored), neu khong 'Ghi tiep' di cung bam cap lai se cap trung
      const fsAll = A.B.page.locator("fieldset", { hasText: /Người nhận \d+/ });
      const nF = await fsAll.count();
      const nm = nF ? await fsAll.first().getByLabel(/^Họ và tên(\s|$)/).first().inputValue().catch(() => "?") : "?";
      rec("b3b", "145.63: lo 300 da neo nhung ngat o phan 2: form da duoc lam trong (1 dong rong) NGAY, khong doi tai xong", "1 fieldset; ten=''", `fieldset=${nF}; ten='${nm}'`, pend && nF === 1 && nm === "");
    }
    rec("b3", "ngat o phan 2 (POST items 500): giao dich da len chuoi, giao dien giu ban ghi cho; 'Ghi tiep chi muc' hien; CSDL moi co phan 1 (128)",
      "nut 'Ghi tiếp chỉ mục'; CSDL 128 van bang truoc khi ghi tiep; thong bao chua ghi duoc chi muc", `nut=${pend}; csdl=${midCreds}; thongBao=${/chưa ghi được chỉ mục/.test(txt)}; phan=${JSON.stringify(posts.map((p) => [p.n, p.status]))}`,
      pend && midCreds === 128 && /chưa ghi được chỉ mục/.test(txt));
    rec("b4", "bam 'Ghi tiep chi muc': tiep tu PHAN DO (khong gui lai phan 1); so phan tai thanh cong = ceil(300/128)=3 (128,128,44); 300 van bang trong CSDL; het ban ghi cho",
      "tong 4 lan POST [128 ok, 128 loi, 128 ok, 44 ok]; 300 credentials; nut het", `phan=${JSON.stringify(posts.map((p) => [p.n, p.status]))}; ok=${okParts.length}; csdl=${creds}; het=${done}`,
      done && creds === 300 && okParts.length === Math.ceil(N / 128) && JSON.stringify(posts.map((p) => [p.n, p.status])) === JSON.stringify([[128, 201], [128, 500], [128, 201], [44, 201]]));
    H.allow.pop(); H.allow.pop();
  });

  // ======================= c admin =======================
  await seg("c-admin", async () => {
    if (!batchX) throw new Error("khong co lo X");
    const [idH, idK, idW] = batchX.ids; const iH = batchX.start, iK = iH + 1, iW = iH + 2;
    const L0 = (await log()).length;
    // c1: tra mot van bang cua don vi khac: khong co nut thu hoi, co CouncilNote
    await spaGo(A.AD.page, "/admin?tab=van-bang"); await sleep(800);
    await A.AD.page.getByLabel("Mã văn bằng").fill(idH);
    await A.AD.page.getByRole("button", { name: "Tra văn bằng" }).click(); await sleep(2500);
    const noRevoke = (await A.AD.page.getByRole("button", { name: "Ký và thu hồi", exact: true }).count()) === 0;
    const note = await A.AD.page.getByText(/Quản trị viên không thu hồi được văn bằng của đơn vị khác/).count();
    const link = await A.AD.page.locator('a[href="/council"]').count();
    await H.inspect(A.AD, "admin-khong-thu-hoi");
    rec("c1", "admin tra VC cua don vi khac: KHONG co nut 'Ky va thu hoi', co CouncilNote + lien ket /council", "0 nut; >=1 cau dan; >=1 lien ket", `khongNut=${noRevoke}; note=${note}; lienKet=${link}`, noRevoke && note >= 1 && link >= 1);
    // c2: bang cac van bang cua B (loc theo goc lo X): chon 1 => *_one; chon 2 => *_many
    const open = async () => {
      await spaGo(A.AD.page, "/admin?tab=van-bang"); await sleep(800);
      const form = A.AD.page.locator("form", { has: A.AD.page.getByRole("button", { name: "Mở danh sách" }) });
      await form.getByLabel(/^Địa chỉ đơn vị cấp bằng/).fill(ADDR.B);
      await form.getByLabel(/^Gốc Merkle của lô/).fill(batchX.root);
      await form.getByRole("button", { name: "Mở danh sách" }).click();
      await A.AD.page.getByLabel(`Chọn văn bằng chỉ số ${iH}`).waitFor({ timeout: 20000 });
    };
    const pick = async (idxs, on = true) => { for (const i of idxs) await A.AD.page.getByLabel(`Chọn văn bằng chỉ số ${i}`).setChecked(on); };
    await open(); await pick([iH]);
    await pickReason(A.AD.page, /^Lý do \(ghi mã/, "Khác");
    await A.AD.page.getByRole("button", { name: /^Ký và tạm ngưng 1 văn bằng$/ }).click();
    const ok1 = await visible(A.AD.page.getByText("Đã tạm ngưng 1 văn bằng"), 40000);
    await open(); await pick([iK, iW]);
    await pickReason(A.AD.page, /^Lý do \(ghi mã/, "Khác");
    await A.AD.page.getByRole("button", { name: /^Ký và tạm ngưng 2 văn bằng$/ }).click();
    const ok2 = await visible(A.AD.page.getByText("Đã tạm ngưng 2 văn bằng"), 40000);
    const L = (await log()).slice(L0);
    const one = L.filter((l) => l.fn === "status_list::suspend_one" && l.success && l.sender === ADDR.AD);
    const many = L.filter((l) => l.fn === "status_list::suspend_many" && l.success && l.sender === ADDR.AD);
    rec("c2", "admin chon 1 van bang => status_list::suspend_one(issuer, chi so, ma); chon 2 => suspend_many(issuer, [chi so..], ma)",
      "1 suspend_one chi so dau; 1 suspend_many 2 chi so; 0 giao dich khac", `ui=${ok1},${ok2}; one=${JSON.stringify(one.map((l) => l.args))}; many=${JSON.stringify(many.map((l) => l.args))}`,
      ok1 && ok2 && one.length === 1 && Number(one[0].args[1]) === iH && many.length === 1 && JSON.stringify(many[0].args[1].map(Number)) === JSON.stringify([iK, iW]));
    // kich hoat lai ca 3 (reinstate_many) de cac ca xac minh sau thay lo con hieu luc
    await open(); await A.AD.page.getByRole("button", { name: "Chọn các văn bằng đang tạm ngưng" }).click();
    await pickReason(A.AD.page, /^Lý do \(ghi mã/, "Khác");
    await A.AD.page.getByRole("button", { name: /^Ký và kích hoạt lại 3 văn bằng$/ }).click();
    const ok3 = await visible(A.AD.page.getByText("Đã kích hoạt lại 3 văn bằng"), 40000);
    const rm = (await log()).slice(L0).filter((l) => l.fn === "status_list::reinstate_many" && l.success);
    const st = []; for (const i of [iH, iK, iW]) st.push((await H.view("status_list::get_status", [ADDR.B, String(i)]))[2]);
    rec("c3", "kich hoat lai 3 van bang bang 1 reinstate_many; bit tam ngung = false het", "1 reinstate_many 3 chi so; suspended=false x3", `ui=${ok3}; tx=${rm.length}; chiSo=${JSON.stringify(rm[0]?.args[1])}; suspended=${JSON.stringify(st)}`, ok3 && rm.length === 1 && rm[0].args[1].length === 3 && st.every((x) => x === false));
    // c4: tam ngung quan tri vien khac (W)
    await spaGo(A.AD.page, "/admin?tab=danh-tinh&muc=quan-tri-vien"); await sleep(800);
    await A.AD.page.getByLabel(/^Địa chỉ ví quản trị viên/).fill(ADDR.W);
    await A.AD.page.getByRole("button", { name: "Tra quyền" }).click();
    await A.AD.page.getByRole("button", { name: "Ký và tạm ngưng quản trị viên" }).waitFor({ timeout: 20000 });
    await pickReason(A.AD.page, /^Lý do \(bắt buộc/, "Quyết định quản trị");
    await A.AD.page.getByRole("button", { name: "Ký và tạm ngưng quản trị viên" }).click();
    const ok4 = await visible(A.AD.page.getByText("Đã tạm ngưng quản trị viên"), 40000);
    const sa = (await log()).filter((l) => l.fn === "authority::suspend_admin" && l.success && l.sender === ADDR.AD && l.via === "direct");
    const wAct = (await H.view("authority::is_active_admin", [ADDR.W]))[0];
    const wRole = sql(`select role from entities where address='${ADDR.W}'`);
    rec("c4", "admin AD tam ngung quan tri vien W: 1 suspend_admin ky truc tiep boi AD (khong qua hoi dong); is_active_admin(W)=false; chi muc: W khong con la admin",
      "1 tx; admin=false; entities.role != 'admin'", `ui=${ok4}; tx=${sa.length}; ma=${sa[0]?.args[1]}; admin=${wAct}; role=${wRole}`, ok4 && sa.length === 1 && Number(sa[0].args[1]) === 7 && wAct === false && wRole !== "admin");
    await H.inspect(A.AD, "admin-tam-ngung-quan-tri-vien");
  });

  await seg("b-ghep-ma", async () => {
    // Don vi B phat lien ket cho hai ma; K mo lien ket, ky; B nhan ve roi nhap danh sach KHONG co cot vi.
    const p = A.B.page, k = A.K.page;
    await spaGo(p, "/issuer"); await tab(p, "Ghép mã sinh viên");
    await p.getByLabel("Mã sinh viên, mỗi dòng một mã").fill("02200011\n02200012\n02200011");
    const dup = await visible(p.getByText(/mã sinh viên 02200011 trùng với dòng 1/), 8000);
    await p.getByLabel("Mã sinh viên, mỗi dòng một mã").fill("02200011\n02200012");
    const reqs = []; const spy = (r) => { if (/pairings/.test(r.url())) reqs.push(r.url() + (r.postData() ?? "")); };
    p.on("request", spy); k.on("request", spy);
    await p.getByRole("button", { name: "Tạo 2 liên kết" }).click();
    const made = await visible(p.getByText("Đã tạo 2 liên kết"), 20000);
    const dl = p.waitForEvent("download", { timeout: 15000 }); await p.getByRole("button", { name: /^Tải danh sách liên kết \(2\)$/ }).click();
    const lk = path.join(OUT, "pv3-lien-ket.csv"); await (await dl).saveAs(lk);
    const url = /02200011,([^,]+)/.exec(fs.readFileSync(lk, "utf8"))[1];
    await spaGo(k, new URL(url).pathname + new URL(url).hash);
    const seen = await visible(k.getByText("02200011"), 15000);
    const btn = k.getByRole("button", { name: "Ký xác nhận và gửi" });
    const off = await btn.isDisabled();
    await k.getByRole("checkbox").check(); await btn.click({ timeout: 30000 });
    const done = await visible(k.getByText("Đã gửi xác nhận"), 20000);
    await H.inspect(A.K, "ghep-ma-sinh-vien");
    rec("p1", "phat lien ket va sinh vien ky: ma trung bi bao; nut ky tat cho toi khi xac nhan; dich vu KHONG thay ma sinh vien",
      "trung=true; tao 2; tat=true; gui xong; khong co ma trong moi yeu cau", `trung=${dup}; tao=${made}; tat=${off}; xong=${done}; yeuCau=${reqs.length}; lo=${reqs.some((r) => /0220001[12]/.test(r))}`,
      dup && made && seen && off && done && reqs.length >= 2 && !reqs.some((r) => /0220001[12]/.test(r)));
    await p.getByRole("button", { name: "Nhận trả lời mới" }).click();
    const got = await visible(p.getByText("Đã ghép thêm 1 mã sinh viên"), 20000);
    await H.inspect(A.B, "ghep-ma-don-vi");
    const left = Number(sql("select count(*) from pair_boxes"));
    await tab(p, "Cấp văn bằng mới"); await p.locator("#vt").selectOption("16");
    const file = path.join(OUT, "pv3-ghep.csv"); fs.writeFileSync(file, "\ufeffMã sinh viên;Họ và tên;Tên chứng chỉ;Kết quả\n02200011;Trần Thị K;Python;Đạt\n02200012;Lê Văn X;Python;Đạt\n");
    await p.locator("input[type=file]").setInputFiles(file);
    const one = await visible(p.getByText(/1 hợp lệ/), 15000), miss = await visible(p.getByText(/02200012 chưa ghép với ví nào/), 5000);
    await p.getByRole("button", { name: "Nhập 1 người nhận vào lô" }).click();
    const wal = await p.locator("fieldset", { hasText: /^Người nhận \d/ }).last().getByLabel(/^Địa chỉ ví người nhận(\s|$)/).first().inputValue();
    rec("p2", "don vi nhan tra loi, hop da luu bi xoa; nhap danh sach chi co ma sinh vien: tu dien dung vi cua K, ma chua ghep bao loi dong",
      "ghep 1; con 1 hop; 1 hop le; vi = K", `ghep=${got}; hop=${left}; hopLe=${one}; thieu=${miss}; vi=${wal === ADDR.K}`, got && left === 1 && one && miss && wal === ADDR.K);
    await spaGo(p, "/"); await spaGo(k, "/holder"); // bo dong vua nhap, khong cap
    p.off("request", spy); k.off("request", spy);
  });

  // ======================= d xac minh =======================
  await seg("d-xac-minh", async () => {
    if (!batchX) throw new Error("khong co lo X");
    await makeLink(A.H, "H"); await makeLink(A.K, "K");
    const vH = await verifyLink(browser, links.H), vK = await verifyLink(browser, links.K);
    rec("d1", "van bang hop le (2 nguoi hoc, cung lo): ca hai 'Van bang that', 3 nhom Dat", "that + 3 nhom Dat x2", `H: ${vH.verdict} | ${gs(vH)}; K: ${vK.verdict} | ${gs(vK)}`, isThat(vH) && allDat(vH) && isThat(vK) && allDat(vK));
    // d2: hoi dong thu hoi DUNG van bang cua H (revoke_one); van bang K cung lo van dat
    const [idH] = batchX.ids; const iH = batchX.start;
    const rc = await H.council.do(A.R.page, "revoke_status", [ADDR.B, String(iH), "4"], { vcIds: [idH] });
    const vH2 = await verifyLink(browser, links.H), vK2 = await verifyLink(browser, links.K);
    rec("d2", "hoi dong thu hoi 1 van bang (revoke_one) cua lo: lien ket cua van bang do TRUOT (Hieu luc Khong dat); van bang cung lo van 'that' + 3 nhom Dat",
      "H: khong that, Hieu luc Khong dat; K: that, Dat x3", `thuHoi=${JSON.stringify(rc)}; H: ${vH2.verdict} | ${gs(vH2)}; K: ${vK2.verdict} | ${gs(vK2)}`,
      rc.ok && rc.executed && !isThat(vH2) && /^Không đạt/.test(vH2.groups["Hiệu lực văn bằng"] ?? "") && isThat(vK2) && allDat(vK2));
    { // d5: trang xac minh song ngu, tren van bang that (K) va van bang da thu hoi (H)
      const anon = await H.newActor(browser, "ANON"), pg = anon.page;
      const h2 = () => pg.locator("h2").first().innerText();
      const open = async (link, lang) => { const u = new URL(link); if (lang) u.searchParams.set("lang", lang); await pg.goto("about:blank"); await pg.goto(u.href); await pg.locator("form button.btn-primary").click(); await pg.locator("h2").first().waitFor({ timeout: 40000 }); return h2(); };
      const en = await open(links.K, "en"), badge = await pg.getByText("Passed", { exact: true }).count();
      await pg.getByRole("button", { name: "Tiếng Việt" }).click(); const back = await h2();
      await pg.getByRole("button", { name: "English" }).click();
      const saved = await open(links.H, ""), odd = await open(links.K, "fr");
      await open(links.H, "en"); await pg.getByText("Show all checks").first().click();
      await H.inspect(anon, "xac-minh-tieng-anh");
      await anon.ctx.close();
      rec("d5", "trang xac minh tieng Anh: van bang that / bi thu hoi cho cung ket luan nhu tieng Viet; nut doi ngon ngu giu ket qua; lua chon duoc nho; ngon ngu la ve tieng Viet",
        "Genuine credential / Van bang that / Verification failed / Van bang that", `en=${en}; dat=${badge}; vi=${back}; nho=${saved}; la=${odd}`,
        en === "Genuine credential" && badge >= 2 && back === "Văn bằng thật" && saved === "Verification failed" && odd === "Văn bằng thật");
    }
    // d3: admin tam ngung CA LO bang suspend_root (1 giao dich)
    const before = (await txAll("root_hold::suspend_root", ADDR.AD)).length;
    await spaGo(A.AD.page, "/admin?tab=van-bang"); await sleep(800);
    await A.AD.page.getByLabel("Mã văn bằng").fill(batchX.ids[1]);
    await A.AD.page.getByRole("button", { name: "Tra văn bằng" }).click(); await sleep(2500);
    await pickReason(A.AD.page, /^Lý do \(bắt buộc/, "Quyết định quản trị");
    const hb = A.AD.page.getByRole("button", { name: "Ký và tạm ngưng cả lô" });
    const en = await visible(hb, 15000) && await hb.isEnabled();
    if (en) await hb.click();
    const okh = en && await visible(A.AD.page.getByText(/Đã tạm ngưng cả lô/), 40000);
    const txs = (await txAll("root_hold::suspend_root", ADDR.AD)).slice(before).filter((l) => l.success);
    const vK3 = await verifyLink(browser, links.K);
    const hrow = vK3.rows.find((r) => /Gốc Merkle không bị tạm ngưng/.test(r.text));
    rec("d3", "admin 'Tam ngung ca lo': DUNG 1 root_hold::suspend_root(goc, ma); xac minh van bang K: phep CHINH 'Goc Merkle khong bi tam ngung' TRUOT, ket luan khong 'that'",
      "1 tx suspend_root goc X; phep 'Gốc Merkle không bị tạm ngưng' chip 'Không đạt'; khong that", `nut=${en}; ui=${okh}; tx=${txs.length}; goc=${String(txs[0]?.args[0]).slice(0, 12)}; phep=${JSON.stringify(hrow)}; ${vK3.verdict} | ${gs(vK3)}`,
      en && okh && txs.length === 1 && String(txs[0].args[0]).toLowerCase() === batchX.root && !!hrow && /Không đạt/.test(hrow.chip) && !isThat(vK3));
    await H.inspect(A.AD, "admin-tam-ngung-lo");
    // d4: fullnode treo/loi => khong bao gio dat
    // Trang /council tu hoi lai chuoi moi 20 s: de mo thi nhip do co the roi vao luc co y lam chuoi loi va thanh "HTTP 500 bat ngo" (24/12).
    for (const a of Object.values(A)) if (a?.page && !a.page.isClosed() && a.page.url().includes("/council")) await spaGo(a.page, "/");
    H.allow.push({ re: /^http500 \[ANON\] POST http:\/\/127\.0\.0\.1:4189\/v1\/view/, why: "d4 failViews" }, { re: /^console\.error \[ANON\]/, why: "d4" });
    await H.ctl({ failViews: true });
    const vK4 = await verifyLink(browser, links.K); await H.ctl({ failViews: false });
    H.allow.pop(); H.allow.pop();
    rec("d4", "fullnode loi (moi view tra 500): KHONG bao gio 'that'; nhom phu thuoc chuoi khong 'Dat'", "khong that; 'Dung don vi cap' va 'Hieu luc' != Dat", `${vK4.verdict} | ${gs(vK4)}`,
      !isThat(vK4) && ["Đúng đơn vị cấp", "Hiệu lực văn bằng"].every((g) => vK4.groups[g] !== "Đạt"));
  });

  // ======================= f in QR =======================
  await seg("f-in-qr", async () => {
    const p = A.K.page;
    await spaGo(p, "/holder"); await sleep(1200);
    const art = p.locator("article").first(); await art.waitFor({ timeout: 20000 });
    await art.getByRole("checkbox").check(); await discloseAll(p);
    await p.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    const l = p.getByLabel("Liên kết chia sẻ"); await l.waitFor({ timeout: 20000 });
    for (let i = 0; i < 60 && (await l.inputValue()) === links.K; i++) await sleep(250); // cho lien ket MOI thay lien ket cu (d4)
    const full = await l.inputValue();
    await p.getByRole("link", { name: "In văn bằng" }).click();
    await p.waitForURL(/\/holder\/print/, { timeout: 10000 });
    const qr = p.getByAltText("Mã QR của liên kết chia sẻ văn bằng");
    const hasQr = await visible(qr, 15000);
    const w = hasQr ? await qr.evaluate((i) => i.naturalWidth) : 0;
    const shortTxt = (await p.getByLabel("Liên kết rút gọn").innerText()).trim();
    const tok = (full.match(/\/verify\/([^#/?]+)/) ?? [])[1] ?? "";
    const key = (full.match(/#k=(.+)$/) ?? [])[1] ?? "";
    rec("f1", "in QR: tao chia se roi 'In van bang' => /holder/print co anh QR (sinh tu lien ket day du) va lien ket rut gon CHI gom goc + 8 ky tu dau token, KHONG lo khoa giai ma (#k=...)",
      "anh QR > 0 px; rut gon = <goc>/verify/<8 ky tu>…; khong chua '#' hay khoa", `qr=${hasQr}/${w}px; rutGon="${shortTxt}"; tokenDau=${tok.slice(0, 8)}`,
      hasQr && w > 0 && shortTxt === `${new URL(full).origin}/verify/${tok.slice(0, 8)}…` && !shortTxt.includes("#") && key.length > 8 && !shortTxt.includes(key));
    const shown = await p.getByRole("button", { name: "Khoá ví" }).first().isVisible();
    await H.inspect(A.K, "in-qr", { noMobile: true });
    await p.emulateMedia({ media: "print" }); await sleep(400);
    const navHidden = !(await p.getByRole("button", { name: "Khoá ví" }).first().isVisible());
    const noPrint = !(await p.getByRole("button", { name: "In", exact: true }).isVisible());
    const sheet = await p.getByLabel("Bản in văn bằng").isVisible();
    await p.screenshot({ path: KEEP("in-qr-print.png"), fullPage: true });
    await p.emulateMedia({ media: "screen" });
    rec("f2", "che do in (emulateMedia print): thanh dieu huong va nut 'In' bi an; chi con to ban in", "man hinh: nav hien; print: nav an, nut an, to in hien", `manHinh=${shown}; navAn=${navHidden}; nutAn=${noPrint}; toIn=${sheet}`, shown && navHidden && noPrint && sheet);
  });

  // ======================= g hotfix 144 =======================
  await seg("g-hotfix-144", async () => {
    // Tai lai trang: sau lan cap bi ngat roi 'Ghi tiep chi muc', bieu mau van giu 300 dong cu (ghi nhan san pham o bao cao)
    await A.B.page.goto(UI + "/issuer"); await sleep(1500);
    await openIssueForm(A.B, 1, 1);
    const opts = await A.B.page.locator("#vt option").evaluateAll((os) => os.map((o) => o.value));
    const year = await A.B.page.locator("fieldset").getByLabel(/^Năm tốt nghiệp/).first().inputValue();
    const ph = await A.B.page.locator("fieldset").getByLabel(/^Năm tốt nghiệp/).first().getAttribute("placeholder");
    rec("g1", "hotfix 144: o loai chi hien loai B duoc phep (mask 25 => 1,8,16; khong thac si/tien si/uy quyen); o 'Nam tot nghiep' KHONG dien san (placeholder chi de goi y)",
      "tuy chon 1,8,16; nam rong", `tuyChon=${opts.join(",")}; nam="${year}"; placeholder=${ph}`, opts.join(",") === "1,8,16" && year === "");
  });
} catch (e) { rec("FATAL", "pha v3 bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); }
finally {
  H.step = "tong-hop";
  const ext = H.findings.filter((f) => ["CHAM-CHUOI-THAT", "REQUEST-RA-NGOAI"].includes(f.kind));
  rec("Xv3.1", "khong request nao toi movementnetwork.xyz | aptoslabs.com / ngoai localhost", "0", ext.length ? ext.map((f) => f.text).join(" ; ") : "0", ext.length === 0);
  const js = H.findings.filter((f) => ["console.error", "pageerror", "requestfailed"].includes(f.kind));
  rec("Xv3.2", "khong co console.error/pageerror/requestfailed ngoai cac loi co chu y", "0", js.length ? js.map((f) => f.text).join(" ; ") : "0", js.length === 0);
  const http = H.findings.filter((f) => /^http\d/.test(f.kind));
  rec("Xv3.3", "khong co HTTP >=400 bat ngo", "0", http.length ? http.map((f) => f.kind + " " + f.text).join(" ; ") : "0", http.length === 0);
  const ovf = H.mobile.filter((m) => m.px > 0);
  rec("Xv3.4", `khong cuon ngang o 390x844 (${H.mobile.length} trang da vao)`, "0 trang", ovf.length ? ovf.map((m) => `${m.who}:${m.url}+${m.px}px`).join(" ; ") : "0", ovf.length === 0);
  const tx = H.findings.filter((f) => ["van-ban-loi", "nut-ket-disabled", "trang-trang"].includes(f.kind));
  rec("Xv3.5", "khong lo van ban loi tho / nut ket disabled / trang trang", "0", tx.length ? tx.map((f) => f.kind + ": " + f.text).join(" ; ") : "0", tx.length === 0);
  const final = await H.chainLog().catch(() => null);
  H.report({ mockUnsupported: final?.unsupported ?? null, txLog: final?.log ?? null });
  await browser.close();
  process.exitCode = 0;
}
