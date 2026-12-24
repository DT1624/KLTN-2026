// PHA 2: cap van bang (don + lo), hop thu, ket, chia se, xac minh 3 nhom, thu hoi/tam ngung/cap lai, admin,
// uy quyen 2 cap, va cac loi bat buoc (chuoi khong tra loi, backend 502, byte ky sai W-01, 429).
// Tu gieo tien de (khong dua vao pha 1). Ca hong la KET QUA; moi doan (seg) bat loi rieng de cac doan sau van chay.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { chromium, PASS } from "./lib.mjs";
import { fillRecipientRow, createHarness, findChrome, UI, OUT, sleep, acceptPending, openPassed, openFacts, visibleCheckRows, readGroups, pickReason, discloseAll } from "./lib.mjs";
import { ROOT_MNEMONIC, PORTS } from "../fakes/config.mjs";
import { readStatus } from "../lib/external-status-verifier.mjs";

const GO2 = process.env.GO2_BASE ?? ""; // backend Go thu hai (AUTH_RATE_LIMIT_PER_MIN thap), neu run.sh bat
const H = createHarness(2);
const { rec, find, inspect, spaGo, visible, body, txOk, txAll, ctl } = H;
const seg = async (name, fn) => { H.step = name; try { await fn(); } catch (e) { rec("SEG-" + name, "doan kich ban bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); } };
for (const f of fs.readdirSync(OUT)) if (/^p2-.*\.png$/.test(f)) fs.rmSync(path.join(OUT, f));
const A = {}, ADDR = {}, did = (a) => `did:vnu:${a}`, links = {}, vcIds = {};
const MASK_LABELS = { 1: "Bằng cử nhân", 8: "Bảng điểm", 16: "Chứng chỉ ngắn hạn", 32: "Chứng chỉ uỷ quyền" };

async function tab(page, name) { await page.getByRole("tab", { name: new RegExp(name) }).click(); await sleep(500); }
const fillRecipient = fillRecipientRow;
async function openIssueForm(a, bit, nRows) {
  await spaGo(a.page, "/issuer"); await tab(a.page, "Cấp văn bằng mới");
  await a.page.locator("#vt").selectOption(String(bit));
  for (let i = 1; i < nRows; i++) await a.page.getByRole("button", { name: "Thêm người nhận" }).click();
}
const signIssue = (a) => a.page.getByRole("button", { name: /^Ký và cấp \d+ văn bằng$/ });
async function issueOk(a, bit, kind, recips) {
  await openIssueForm(a, bit, recips.length);
  for (let i = 0; i < recips.length; i++) await fillRecipient(a.page, i, kind, recips[i][0], recips[i][1]);
  await signIssue(a).click();
  return visible(a.page.getByText(/^Đã cấp \d+ văn bằng$/), 60000);
}
async function verifyLink(browser, link, who = "ANON") {
  const a = await H.newActor(browser, who);
  try {
    await a.page.goto(link);
    await a.page.getByRole("button", { name: "Xác minh", exact: true }).click(); // trang chi dien san lien ket, phai bam 'Xac minh'
    const hv = a.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
    const got = await visible(hv, 70000);
    await sleep(500);
    const verdict = got ? (await hv.first().innerText()).trim() : "(khong co ket luan)";
    const groups = await readGroups(a.page);
    await inspect(a, "xac-minh-" + (H.shotN + 1), { noMobile: false });
    // 117: bo cuc the van bang. Do TRUOC khi mo details: dong phep hien san, the (tieu de + badge), dong tom tat, khoi "ap cho N".
    const shownRows = await visibleCheckRows(a.page);
    const cards = await a.page.evaluate(() => [...document.querySelectorAll("li")].filter((li) => li.querySelector(":scope h3")).map((li) => ({ title: li.querySelector("h3").innerText.trim(), badge: (li.querySelector("h3").parentElement.querySelector("span.chip")?.innerText ?? "").trim(), desc: ([...li.querySelectorAll("p")].map((p) => p.innerText.trim()).find((t) => /Người học chọn từng thuộc tính để tiết lộ\.$/.test(t))) ?? "", issuerLine: ([...li.querySelectorAll("p")].map((p) => p.innerText.trim()).find((t) => /^Đơn vị cấp( khai)?:/.test(t))) ?? "" })));
    const summary = await a.page.evaluate(() => ([...document.querySelectorAll("p")].map((p) => p.innerText.trim()).find((t) => /^\d+\/\d+ văn bằng hợp lệ/.test(t))) ?? "");
    const closedText = await body(a.page);
    const opened = await openPassed(a.page); // doc moi phep o day tro di
    const sections = await a.page.evaluate(() => Object.fromEntries([...document.querySelectorAll("section")].map((sec) => [sec.querySelector("h2")?.innerText.trim() ?? "", sec.innerText])));
    const text = await body(a.page);
    await openFacts(a.page); // 123: SAU khi da doc xong text/sections; fullText gom ca dữ kiện (vd 'Dạng chữ ký')
    return { verdict, groups, text, fullText: await body(a.page), shownRows, cards, summary, closedText, opened, sections };
  } finally { await a.ctx.close(); }
}
// 117: anh toan trang cua trang xac minh (de nguoi duyet xem bo cuc the); luu o .run/agent/117-shots/.
const SHOTS = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../.run/agent/117-shots");
async function shotVerify(link, file) {
  fs.mkdirSync(SHOTS, { recursive: true });
  const a = await H.newActor(browser, "ANON");
  try {
    await a.page.goto(link);
    await a.page.getByRole("button", { name: "Xác minh", exact: true }).click();
    await visible(a.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ }), 70000);
    await sleep(800);
    await a.page.setViewportSize({ width: 1100, height: 900 });
    await a.page.screenshot({ path: path.join(SHOTS, file), fullPage: true });
    return true;
  } catch (e) { console.error("shotVerify", e.message); return false; } finally { await a.ctx.close(); }
}
// Dac ta 101 muc 14-15: doc cac phep THAM KHAO (advisory) va dong "Neo luc" tren trang xac minh. Mau lay tu class cua chip (token tailwind)
// VA tu computed style, de khong phu thuoc ten class. Ky vong KHONG lay tu ma san pham: xanh = cung mau chip 'Dat' cua phep bat buoc.
async function advView(link) {
  const a = await H.newActor(browser, "ANON");
  try {
    await a.page.goto(link);
    await a.page.getByRole("button", { name: "Xác minh", exact: true }).click();
    await visible(a.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ }), 70000);
    await sleep(500);
    await openPassed(a.page); // 120: moi phep nam trong <details> "Xem chi tiet phep kiem" cua tung the
    const r = await a.page.evaluate(() => {
      const lis = [...document.querySelectorAll("li.grid")]; // 120: chi dong phep (CheckRow); the van bang la li.flex, khong lay nham
      const row = (re) => { const li = lis.find((x) => re.test(x.innerText) && x.querySelector("span.chip")); if (!li) return null; const chip = [...li.querySelectorAll("span.chip")].at(-1); return { text: li.innerText.replace(/\s+/g, " "), chip: chip.innerText.trim(), cls: chip.className, color: getComputedStyle(chip).color }; };
      const core = lis.find((x) => /Chữ ký của đơn vị cấp hợp lệ|Gốc Merkle do đơn vị cấp neo trên chuỗi/.test(x.innerText) && x.querySelector("span.chip"));
      const coreChip = core ? [...core.querySelectorAll("span.chip")].at(-1) : null;
      return { trust: row(/Đơn vị cấp còn được tin cậy/), name: row(/Tên đơn vị cấp đã được phê duyệt/), coreOk: coreChip ? { chip: coreChip.innerText.trim(), color: getComputedStyle(coreChip).color } : null, anchorRow: row(/Gốc Merkle do đơn vị cấp neo trên chuỗi/), body: document.body.innerText };
    });
    return r;
  } finally { await a.ctx.close(); }
}
const tone = (r) => (r ? (/text-success/.test(r.cls) ? "xanh" : /text-warning/.test(r.cls) ? "vang" : /text-muted/.test(r.cls) ? "xam" : /text-son/.test(r.cls) ? "do" : "?") : "(khong co dong)");
// 116 (A1): ten/ma don vi B nhap o form phe duyet (S0.2); S4.17 doi chieu voi trang xac minh.
const B_NAME = "Trường Đại học Công nghệ (kiểm thử B)", B_CODE = "UET-B";
// A2 (116): muc "Nguoi xuat trinh" cua trang xac minh (duong client): cac dong nhan + gia tri; cat tu tieu de muc den het trang.
const presenterOf = (t) => { const i = t.indexOf("Người xuất trình"); return i < 0 ? "" : t.slice(i); };
const presenterRow = (t, label) => (presenterOf(t).match(new RegExp(`${label}\\s*\\n?\\s*([^\\n]+)`)) ?? [])[1]?.trim();
const isThat = (v) => /Văn bằng thật|đều thật/.test(v.verdict);
const allDat = (v) => Object.keys(v.groups).length === 3 && Object.values(v.groups).every((x) => x === "Đạt");
const gs = (v) => JSON.stringify(v.groups);

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
try {
  // ======================= S0 gieo tien de =======================
  await seg("S0-vi-va-DID", async () => {
    for (const [k, label] of [["AD", "P2 Admin"], ["B", "P2 Issuer B"], ["H", "P2 Holder H"], ["H3", "P2 Holder H3"], ["C", "P2 Issuer C"], ["V", "P2 Verifier V"]]) {
      A[k] = await H.newActor(browser, k); await H.createWallet(A[k], label); ADDR[k] = await H.myAddress(A[k].page);
      if (k !== "V") { const ok = await H.registerDid(A[k]); if (!ok) throw new Error(`DID ${k} khong dang ky duoc`); }
    }
    rec("S0.1", "6 vi moi (AD,B,H,H3,C,V) + DID cho 5 vi (V khong DID)", "5 register_did thanh cong", `${(await txOk("did_registry::register_did"))} (gom ca pha 1 neu da chay)`, ADDR.V && ADDR.AD);
  });
  await seg("S0-root", async () => {
    // v3: goc = hoi dong 2/3. Thanh vien 0 (ROOT_MNEMONIC) de xuat + tu thuc thi tren /council; thanh vien 1 bo phieu qua cong dieu khien cua fullnode gia.
    A.R = await H.newActor(browser, "R"); await H.restoreWallet(A.R, ROOT_MNEMONIC.split(" ")); ADDR.R = await H.myAddress(A.R.page);
    const gr = await H.council.do(A.R.page, "grant_admin", [ADDR.AD]); const g = gr.ok && gr.executed;
    // hoi dong phe duyet B voi mask 1+8+16+32 (co bit uy quyen: chi hoi dong giao duoc): chung thu uy quyen do thanh vien ky, issuer = did:vnu:<hoi dong>
    const apr = await H.council.do(A.R.page, "approve_issuer", [ADDR.B, B_NAME, B_CODE, "57", ""]); const ap = apr.ok && apr.executed;
    const info = await H.view("authority::get_role", [ADDR.B]);
    rec("S0.2", "hoi dong cap admin cho AD va phe duyet B voi mask 57 (co bit uy quyen) qua de xuat -> phieu -> thuc thi", "UI bao ca hai; get_role(B).vc_type_mask='57'", `grant=${JSON.stringify(gr)}; approve=${JSON.stringify(apr)}; mask=${info[0]?.vc_type_mask}`, g && ap && info[0]?.vc_type_mask === "57");
    await inspect(A.R, "council-duyet-B");
  });
  await seg("S0-uy-quyen-C", async () => {
    await H.relogin(A.B); await spaGo(A.B.page, "/issuer"); await sleep(1000);
    const t = A.B.page.getByRole("tab", { name: /Uỷ quyền/ });
    const hasTab = await visible(t, 8000);
    rec("S1.1", "B (issuer co bit uy quyen) thay tab 'Uy quyen' (can_delegate)", "tab hien", hasTab, hasTab);
    await t.click(); await sleep(800);
    await A.B.page.getByLabel(/Địa chỉ ví đơn vị được uỷ quyền/).fill(ADDR.C);
    const cn = A.B.page.getByLabel("Bằng cử nhân"); if (!(await cn.isChecked().catch(() => false))) await cn.check();
    await inspect(A.B, "uy-quyen-form");
    await A.B.page.getByLabel("Tên đơn vị").fill("Khoa Quản trị Kinh doanh (uỷ quyền C)"); // 116 (A1)
    await A.B.page.getByRole("button", { name: "Ký và uỷ quyền" }).click();
    const ok = await visible(A.B.page.getByText("Đã uỷ quyền"), 40000);
    const dl = await H.view("authority::get_delegator", [ADDR.C]); const inf = await H.view("authority::get_role", [ADDR.C]);
    rec("S1.2", "B uy quyen cap 2 cho C (mask cu nhan): hop dong ghi cha-con", "UI 'Da uy quyen'; get_delegator(C)=B; status 1", `ui=${ok}; delegator=${dl[0]}; status=${inf[0]?.status}`, ok && dl[0] === ADDR.B.replace(/^0x0+/, "0x") && inf[0]?.status === 1);
    await H.relogin(A.C); const u = new URL(A.C.page.url()).pathname;
    rec("S1.3", "C (sub-issuer) dang nhap lai => /issuer", "/issuer", u, u === "/issuer"); await inspect(A.C, "issuer-C");
  });
  // 144 (gop y video demo): o loai van bang chi hien loai don vi duoc phep tren chuoi; mac dinh la loai dau tien duoc phep.
  await seg("S1-loai-theo-quyen", async () => {
    const opts = async (a, want) => {
      await spaGo(a.page, "/issuer"); await tab(a.page, "Cấp văn bằng mới");
      let got = "";
      for (let i = 0; i < 30 && got !== want; i++) { got = (await a.page.locator("#vt option").evaluateAll((os) => os.map((o) => o.value))).join(","); if (got !== want) await sleep(500); }
      return { got, sel: await a.page.locator("#vt").inputValue(), note: await a.page.locator("#vt").locator("xpath=..").innerText() };
    };
    const b = await opts(A.B, "1,8,16"), c = await opts(A.C, "1");
    rec("S1.4", "o loai van bang theo mat na tren chuoi: B (57) thay cu nhan/bang diem/chung chi, khong thac si/tien si/uy quyen; C (1) chi cu nhan, chon san",
      "B: 1,8,16; C: 1, dang chon 1; co dong 'Chỉ hiện loại đơn vị được phép cấp'",
      `B=${b.got}; C=${c.got} chon=${c.sel}; ghiChu=${/Chỉ hiện loại đơn vị được phép cấp/.test(c.note)}`,
      b.got === "1,8,16" && c.got === "1" && c.sel === "1" && /Chỉ hiện loại đơn vị được phép cấp/.test(c.note));
  });

  // ======================= S2 cap van bang =======================
  await seg("S2-ca-am", async () => {
    // (a) nguoi nhan chua co DID tren chuoi
    await openIssueForm(A.B, 1, 1);
    await fillRecipient(A.B.page, 0, "degree", ADDR.V, "Nguoi Chua Co DID");
    const before = (await txAll("vc_anchor::anchor_batch", ADDR.B)).length;
    await signIssue(A.B).click(); await sleep(3500);
    const alerts = (await A.B.page.locator("[role=alert], .text-son").allInnerTexts()).join(" | ").replace(/\s+/g, " ");
    const after = (await txAll("vc_anchor::anchor_batch", ADDR.B)).length;
    rec("S2.1", "cap cho nguoi nhan chua co DID bi tu choi TRUOC khi ky", "thong diep 'chua co DID', khong co giao dich anchor_batch", `msg="${alerts.slice(0, 160)}"; anchor_batch ${before}->${after}`, /chưa có DID/i.test(alerts) && before === after);
    await inspect(A.B, "cap-nguoi-nhan-chua-DID");
    // (b) thieu truong bat buoc
    await openIssueForm(A.B, 1, 1);
    await fillRecipient(A.B.page, 0, "degree", ADDR.H, "Nguyen Van H");
    await A.B.page.locator("fieldset").getByLabel(/^Ngành(\s|$)/).fill("");
    const dis = await signIssue(A.B).isDisabled(); const hint = await body(A.B.page);
    rec("S2.2", "thieu truong bat buoc: nut ky tat + noi ro", "disabled + 'Con truong bat buoc chua dien'", `disabled=${dis}; noi=${/Còn trường bắt buộc chưa điền/.test(hint)}`, dis && /Còn trường bắt buộc chưa điền/.test(hint));
    // 144: nam tot nghiep go de thanh 8 chu so (demo 09/12 "20262026") => nut ky tat + noi ro
    await A.B.page.locator("fieldset").getByLabel(/^Ngành(\s|$)/).fill("CNTT");
    await A.B.page.locator("fieldset").getByLabel("Năm tốt nghiệp").fill("20262026");
    const disY = await signIssue(A.B).isDisabled(); const hintY = await body(A.B.page);
    rec("S2.2b", "nam tot nghiep '20262026': nut ky tat + noi ro", "disabled + 'Năm tốt nghiệp phải là 4 chữ số'", `disabled=${disY}; noi=${/Năm tốt nghiệp phải là 4 chữ số/.test(hintY)}`, disY && /Năm tốt nghiệp phải là 4 chữ số/.test(hintY));
    await A.B.page.locator("fieldset").getByLabel("Năm tốt nghiệp").fill("2024");
    // (c) DID khai khong khop dia chi
    await A.B.page.locator("fieldset").getByLabel(/^Ngành(\s|$)/).fill("CNTT");
    await A.B.page.locator("fieldset").getByLabel("DID người nhận").fill("did:vnu:0x1234");
    await signIssue(A.B).click(); await sleep(2500);
    const t3 = (await A.B.page.locator("[role=alert], .text-son").allInnerTexts()).join(" | ");
    rec("S2.3", "DID khai khong ket thuc bang dia chi vi => bi chan", "thong diep 'DID nguoi nhan phai ket thuc bang dia chi'", t3.slice(0, 140), /phải kết thúc bằng địa chỉ/.test(t3));
  });
  await seg("S2-cap-don", async () => {
    const ok1 = await issueOk(A.B, 1, "degree", [[ADDR.H, "Nguyen Van H"]]);
    const ok2 = await issueOk(A.B, 16, "micro", [[ADDR.H, "Nguyen Van H"]]);
    rec("S2.4", "B cap 1 bang cu nhan + 1 chung chi ngan han cho H (moi cai 1 lo 1 VC)", "2 anchor_batch thanh cong", `ui=${ok1},${ok2}; tx=${await txOk("vc_anchor::anchor_batch", ADDR.B)}`, ok1 && ok2 && (await txOk("vc_anchor::anchor_batch", ADDR.B)) === 2);
    await inspect(A.B, "da-cap-don");
  });
  await seg("S2-cap-lo", async () => {
    const ok = await issueOk(A.B, 8, "transcript", [[ADDR.H, "Nguyen Van H"], [ADDR.H3, "Tran Thi H3"]]);
    const roots = [...(await (await fetch(CHAIN_URL("/v1/__txs"))).json()).log].filter((l) => l.fn === "vc_anchor::anchor_batch" && l.success).length;
    rec("S2.5", "B cap LO 2 bang diem (H, H3) bang 1 giao dich neo 1 goc Merkle", "UI 'Da cap 2 van bang'; tong 3 anchor_batch", `ui=${ok}; anchor_batch=${roots}`, ok && roots === 3);
    const meta = await H.view("status_list::get_list_meta", [ADDR.B]);
    rec("S2.6", "fullnode gia: danh sach trang thai cua B da danh dau 4 chi so 'used'", "used=4, revoked=0", JSON.stringify(meta), meta[1] === "4" && meta[2] === "0");
    // 05/12/2026: lo co nguoi nhan khong co DID -> kiem HET moi dong (khong dung o dong dau), danh dau tung dong, khong giao dich;
    // nut "Bo N dong loi" bo dung cac dong do, roi cap phan con lai bang 1 giao dich. (Dat SAU S2.6 de khong doi so dem o S2.4-S2.6; dung BANG DIEM cho AD vi S6/S7 chon dong 'Chung chi'/'Bang cu nhan' dau tien.)
    {
      const nodid = "0x" + crypto.randomBytes(32).toString("hex");
      const before = (await txAll("vc_anchor::anchor_batch", ADDR.B)).length;
      await openIssueForm(A.B, 8, 3);
      await fillRecipient(A.B.page, 0, "transcript", ADDR.AD, "Quan Tri AD");
      await fillRecipient(A.B.page, 1, "transcript", ADDR.V, "Nguoi Chua Co DID");
      await fillRecipient(A.B.page, 2, "transcript", nodid, "Dia Chi Ngau Nhien");
      await signIssue(A.B).click();
      const dropBtn = A.B.page.getByRole("button", { name: "Bỏ 2 dòng lỗi" });
      const shown = await visible(dropBtn, 30000);
      const marks = (await A.B.page.locator("fieldset [role=alert]").allInnerTexts()).join(" | ").replace(/\s+/g, " ");
      const mid = (await txAll("vc_anchor::anchor_batch", ADDR.B)).length;
      rec("S2.7", "lo 3 nguoi nhan, 2 nguoi khong co DID: danh dau CA HAI dong (2 va 3), dong 1 khong bi danh dau, khong giao dich; co nut 'Bo 2 dong loi'",
        "nut hien; 'Dong 2' va 'Dong 3' co, 'Dong 1' khong; anchor_batch khong doi",
        `nut=${shown}; danhDau="${marks.slice(0, 200)}"; anchor_batch ${before}->${mid}`,
        shown && /Dòng 2:/.test(marks) && /Dòng 3:/.test(marks) && !/Dòng 1:/.test(marks) && before === mid);
      await inspect(A.B, "lo-co-dong-loi");
      if (shown) await dropBtn.click();
      await sleep(500);
      const left = await A.B.page.locator("fieldset", { hasText: /Người nhận \d+/ }).count();
      const btn = (await signIssue(A.B).innerText().catch(() => "")).trim();
      const addr0 = await A.B.page.locator("fieldset", { hasText: "Người nhận 1" }).getByLabel("Địa chỉ ví người nhận").inputValue().catch(() => "");
      await signIssue(A.B).click();
      const ok2 = await visible(A.B.page.getByText(/^Đã cấp 1 văn bằng$/), 60000);
      const after = (await txAll("vc_anchor::anchor_batch", ADDR.B)).filter((l) => l.success).length;
      const afterAll = (await txAll("vc_anchor::anchor_batch", ADDR.B)).length;
      rec("S2.8", "bam 'Bo 2 dong loi': con dung 1 dong (nguoi nhan hop le AD), cap thanh cong bang 1 giao dich",
        "con 1 dong = AD; nut 'Ky va cap 1 van bang'; UI 'Da cap 1 van bang'; them dung 1 anchor_batch",
        `conLai=${left}; dong1=${addr0.slice(0, 10)}; nut='${btn}'; ui=${ok2}; anchor_batch ${mid}->${afterAll} (thanh cong ${after})`,
        left === 1 && addr0.toLowerCase() === ADDR.AD.toLowerCase() && btn === "Ký và cấp 1 văn bằng" && ok2 && afterAll === mid + 1);
    }
    await inspect(A.B, "da-cap-lo");
  });

  // ======================= S3 holder: hop thu, ket, sao luu =======================
  await seg("S3-hop-thu-ket", async () => {
    await H.relogin(A.H); await spaGo(A.H.page, "/holder");
    await visible(A.H.page.getByRole("button", { name: "Kiểm tra hộp thư ngay" }), 15000);
    await A.H.page.getByRole("button", { name: "Kiểm tra hộp thư ngay" }).click();
    // 05/12/2026: van bang moi vao muc CHO NHAN, chua vao ket; xem truoc noi dung va ket qua kiem voi chuoi roi moi nhan.
    await A.H.page.getByText(/^Văn bằng chờ nhận \(3\)/).waitFor({ timeout: 30000 }).catch(() => {});
    await A.H.page.getByRole("button", { name: /^Nhận tất cả văn bằng đạt kiểm tra \(3\)/ }).waitFor({ timeout: 60000 }).catch(() => {});
    {
      const tp = await body(A.H.page);
      const truoc = (tp.match(/(\d+) văn bằng trong két/) ?? [])[1];
      const sec = A.H.page.locator("section").filter({ hasText: /^Văn bằng chờ nhận/ }).first();
      const st = await sec.innerText().catch(() => "");
      const okBadges = (st.match(/Đạt/g) ?? []).length;
      rec("S3.0", "dong bo hop thu: 3 van bang vao muc CHO NHAN (ket van 0); xem truoc ho ten trong noi dung; kiem chuoi: don vi cap + toan ven + hieu luc deu Dat, co goc Merkle cua lo",
        "'Van bang cho nhan (3)'; ket=0; co 'Nguyen Van H'; >=9 chip Dat; co 'Thuoc lo'; nut 'Nhan tat ca ... (3)'",
        `ket=${truoc}; hoTen=${/Nguyen Van H/.test(st)}; chipDat=${okBadges}; lo=${/Thuộc lô/.test(st)}; nut=${/Nhận tất cả văn bằng đạt kiểm tra \(3\)/.test(st)}`,
        truoc === "0" && /Nguyen Van H/.test(st) && okBadges >= 9 && /Thuộc lô/.test(st) && /Nhận tất cả văn bằng đạt kiểm tra \(3\)/.test(st));
      await inspect(A.H, "holder-cho-nhan");
    }
    // 120 (d): muc cho nhan khi /entities/by-address cua DON VI CAP loi tam thoi: "Chua kiem duoc" + nut "Kiem lai", chua nhan duoc;
    //   het loi thi bam "Kiem lai" => nhan duoc. "Nhan vao ket" va "Nhan tat ca" deu phai qua khung xac nhan; "Huy" thi KHONG luu.
    //   Ky vong doc lap tu dac ta 120 (PendingCredentials), khong lay tu ma. Chi chan khoa cua don vi B (khong chan dang nhap cua H).
    {
      const pg = A.H.page, bAddr = (ADDR.B ?? "").toLowerCase();
      // v3: khoa don vi cap tra gop bang POST /entities/by-address (dia chi nam trong than yeu cau, da dem du 64 hex), khong con GET .../by-address/<dc>.
      const bHex = bAddr.replace(/^0x0*/, "");
      const blockKey = (route) => { const r = route.request(); return (bHex && (r.url().toLowerCase().includes(bHex) || (r.postData() ?? "").toLowerCase().includes(bHex))) ? route.abort("failed") : route.continue(); };
      H.allow.push({ re: /^requestfailed \[[^\]]+\].*\/entities\/by-address(\/|\s|$)/, why: "S3.0b chan khoa don vi cap" }, { re: /^console\.error \[[^\]]+\].*(ERR_FAILED|Failed to load resource)/, why: "S3.0b chan khoa don vi cap" });
      await pg.route("**/entities/by-address**", blockKey);
      await H.relogin(A.H); await spaGo(pg, "/holder");
      await pg.getByText(/^Văn bằng chờ nhận \(3\)/).waitFor({ timeout: 30000 }).catch(() => {});
      await pg.getByText("Chưa lấy được khoá của đơn vị cấp từ máy chủ; thử kiểm lại.").first().waitFor({ timeout: 60000 }).catch(() => {});
      const t1 = await body(pg);
      const nRecheck = await pg.getByRole("button", { name: "Kiểm lại", exact: true }).count();
      const accDisabled = await pg.getByRole("button", { name: "Nhận vào két", exact: true }).evaluateAll((bs) => bs.length > 0 && bs.every((b) => b.disabled));
      const noAll = (await pg.getByRole("button", { name: /^Nhận tất cả văn bằng đạt kiểm tra \([1-9]/ }).count()) === 0;
      rec("S3.0b", "120 (d): khoa don vi cap loi tam thoi => 'Chua kiem duoc' + 'Chua lay duoc khoa cua don vi cap tu may chu; thu kiem lai.', co nut 'Kiem lai', khong nhan duoc",
        "co thong diep khoa; >=1 nut 'Kiem lai'; moi nut 'Nhan vao ket' bi khoa; khong co 'Nhan tat ca ... (N>=1)'; khong chip toan 'Dat'",
        `msg=${t1.includes("Chưa lấy được khoá của đơn vị cấp từ máy chủ; thử kiểm lại.")}; chuaKiem=${/Chưa kiểm được/.test(t1)}; kiemLai=${nRecheck}; nhanKhoa=${accDisabled}; khongNhanTatCa=${noAll}`,
        t1.includes("Chưa lấy được khoá của đơn vị cấp từ máy chủ; thử kiểm lại.") && /Chưa kiểm được/.test(t1) && nRecheck >= 1 && accDisabled && noAll);
      // 123 (y5): bam 'Kiem lai' KHI LOI VAN CON: van 'Chua kiem duoc' voi thong diep khoa + nut 'Kiem lai' (khong ket o 'dang kiem', khong mat nut), van khong nhan duoc.
      //   Rao: recheck() ghi lai keyFail khi lay khoa that bai lan nua.
      await pg.getByRole("button", { name: "Kiểm lại", exact: true }).first().click(); await sleep(2500);
      const t1b = await body(pg);
      const nRecheckB = await pg.getByRole("button", { name: "Kiểm lại", exact: true }).count();
      const accDisabledB = await pg.getByRole("button", { name: "Nhận vào két", exact: true }).evaluateAll((bs) => bs.length > 0 && bs.every((b) => b.disabled));
      const recheckEnabledB = await pg.getByRole("button", { name: "Kiểm lại", exact: true }).evaluateAll((bs) => bs.some((b) => !b.disabled));
      rec("S3.0b2", "123: bam 'Kiem lai' khi khoa don vi cap van loi => van 'Chua kiem duoc' + thong diep khoa + nut 'Kiem lai'; khong nhan duoc; khong ket o 'dang kiem'",
        "thong diep khoa con; >=1 nut 'Kiem lai' BAM DUOC lai (khong ket o trang thai dang kiem lai); 'Nhan vao ket' van bi khoa; khong 'dang kiem' o muc loi",
        `msg=${t1b.includes("Chưa lấy được khoá của đơn vị cấp từ máy chủ; thử kiểm lại.")}; kiemLai=${nRecheckB}; kiemLaiBamDuoc=${recheckEnabledB}; nhanKhoa=${accDisabledB}; dangKiem=${/đang kiểm/.test(t1b)}`,
        t1b.includes("Chưa lấy được khoá của đơn vị cấp từ máy chủ; thử kiểm lại.") && nRecheckB >= 1 && recheckEnabledB && accDisabledB && !/đang kiểm/.test(t1b));
      await pg.unroute("**/entities/by-address**", blockKey);
      await pg.getByRole("button", { name: "Kiểm lại", exact: true }).first().click();
      const okAll = await pg.getByRole("button", { name: /^Nhận tất cả văn bằng đạt kiểm tra \(3\)/ }).waitFor({ timeout: 60000 }).then(() => true, () => false);
      const accEnabled = await pg.getByRole("button", { name: "Nhận vào két", exact: true }).first().isEnabled().catch(() => false);
      rec("S3.0c", "120 (d): het loi, bam 'Kiem lai' => nhan duoc (nut 'Nhan tat ca ... (3)' va 'Nhan vao ket' mo)", "'Nhan tat ca van bang dat kiem tra (3)'; 'Nhan vao ket' bam duoc", `nhanTatCa=${okAll}; nhanMot=${accEnabled}`, okAll && accEnabled);
      // Nhan vao ket => khung xac nhan; Huy => khong luu.
      // 123.5: tieu de trong khung xac nhan (summaryOf) phai TRUNG tieu de the cho nhan (cung credentialTitle, cung trusted=true) va khong chi la nhan loai.
      //   Rao: summaryOf truyen trusted = authenticOf(vcId) === true; bo doi so => khung hien nhan loai tran.
      // 1236: the card phai co ': ' (bang diem khong co chi tiet => nhan tran theo vaultTitle, nen thu tu the khong duoc quyet dinh ca kiem); chon the dau tien co chi tiet.
      const card1 = pg.locator("li.sheet").filter({ has: pg.locator("h3", { hasText: ": " }) }).first();
      const cardTitle1 = (await card1.locator("h3").first().innerText()).trim();
      await card1.getByRole("button", { name: "Nhận vào két", exact: true }).click();
      const q1 = await visible(pg.getByText("Lưu văn bằng này vào két?"), 5000);
      const boxTitle1 = (await pg.getByRole("group", { name: "Xác nhận lưu văn bằng" }).locator("p").nth(1).innerText().catch(() => "")).trim();
      const hasConfirm1 = (await pg.getByRole("button", { name: "Xác nhận lưu", exact: true }).count()) === 1;
      // Khong co khung (vd. 'Nhan vao ket' luu thang) thi khong bam 'Huy' (khong co nut) de S3.0d van duoc ghi va DO, khong ngat ca doan.
      if (q1) await pg.getByRole("button", { name: "Huỷ", exact: true }).first().click({ timeout: 5000 }).catch(() => {});
      await sleep(500);
      const gone1 = (await pg.getByText("Lưu văn bằng này vào két?").count()) === 0;
      const kept1 = ((await body(pg)).match(/(\d+) văn bằng trong két/) ?? [])[1];
      rec("S3.0d", "120 (d): 'Nhan vao ket' hien khung 'Luu van bang nay vao ket?' + 'Xac nhan luu'; 'Huy' => khung dong, van 0 van bang trong ket, van con 3 cho nhan",
        "khung hien; 1 nut 'Xac nhan luu'; sau Huy khung mat, ket=0, cho nhan (3)", `khung=${q1}; nutXacNhan=${hasConfirm1}; khungMat=${gone1}; ket=${kept1}; con3=${/Văn bằng chờ nhận \(3\)/.test(await body(pg))}`,
        q1 && hasConfirm1 && gone1 && kept1 === "0" && /Văn bằng chờ nhận \(3\)/.test(await body(pg)));
      rec("S3.0d2", "123.5: tieu de trong khung 'Luu van bang nay vao ket?' = tieu de the cho nhan (ten van bang da xac thuc, dang '<nhan>: <chi tiet>')", "tieu de khung == tieu de the; chua ': '", `the='${cardTitle1}'; khung='${boxTitle1}'`, boxTitle1 === cardTitle1 && /: /.test(boxTitle1));
      // Nhan tat ca => khung xac nhan 'Luu 3 van bang vao ket?' + 'Xac nhan luu 3 van bang'; Huy => khong luu.
      await pg.getByRole("button", { name: /^Nhận tất cả văn bằng đạt kiểm tra \(3\)/ }).click();
      const q3 = await visible(pg.getByText("Lưu 3 văn bằng vào két?"), 5000);
      const hasConfirm3 = (await pg.getByRole("button", { name: "Xác nhận lưu 3 văn bằng", exact: true }).count()) === 1;
      if (q3) await pg.getByRole("button", { name: "Huỷ", exact: true }).first().click({ timeout: 5000 }).catch(() => {});
      await sleep(500);
      const kept3 = ((await body(pg)).match(/(\d+) văn bằng trong két/) ?? [])[1];
      rec("S3.0e", "120 (d): 'Nhan tat ca' hien khung 'Luu 3 van bang vao ket?' + 'Xac nhan luu 3 van bang'; 'Huy' => van 0 trong ket",
        "khung hien; nut 'Xac nhan luu 3 van bang'; sau Huy ket=0", `khung=${q3}; nutXacNhan=${hasConfirm3}; ket=${kept3}`, q3 && hasConfirm3 && kept3 === "0");
    }
    await acceptPending(A.H.page);
    await A.H.page.getByText(/\b3 văn bằng trong két/).waitFor({ timeout: 30000 }).catch(() => {});
    const t = await body(A.H.page); const n = (t.match(/(\d+) văn bằng trong két/) ?? [])[1];
    rec("S3.1", "H dong bo hop thu: 3 van bang (cu nhan, chung chi, bang diem) vao ket", "'3 van bang trong ket'", `ket=${n}; thong diep=${(await A.H.page.locator("[role=status]").allInnerTexts()).join(" | ").replace(/\s+/g, " ").slice(0, 150)}`, n === "3");
    await inspect(A.H, "holder-ket");
    // sao luu ket + nhap o thiet bi khac
    const [dl] = await Promise.all([A.H.page.waitForEvent("download", { timeout: 15000 }), A.H.page.getByRole("button", { name: "Tải tệp sao lưu văn bằng" }).click()]);
    const file = path.join(OUT, "vault-backup.vnuvault"); await dl.saveAs(file);
    const size = fs.statSync(file).size;
    A.H2 = await H.newActor(browser, "H-may-khac"); await H.restoreWallet(A.H2, A.H.words); await spaGo(A.H2.page, "/holder"); await sleep(1500);
    const t0 = await body(A.H2.page);
    await A.H2.page.locator('input[type=file]').setInputFiles(file); await sleep(2500);
    const t1 = await body(A.H2.page); const n1 = (t1.match(/(\d+) văn bằng trong két/) ?? [])[1];
    rec("S3.2", "xuat ket (tep>0) roi nhap o thiet bi khac (khoi phuc vi bang 12 tu): thay lai 3 van bang", "tep>0; thong diep 'Da nhap 3'; '3 van bang trong ket'", `tep=${size}B; truoc=${(t0.match(/(\d+) văn bằng trong két/) ?? [])[1]}; sau=${n1}; msg=${(t1.match(/Đã nhập[^\n]*/) ?? [])[0]}`, size > 0 && n1 === "3" && /Đã nhập 3/.test(t1));
    await inspect(A.H2, "holder-nhap-ket");
    // tep sai
    fs.writeFileSync(path.join(OUT, "bad.vnuvault"), "khong phai tep ket");
    await A.H2.page.locator('input[type=file]').setInputFiles(path.join(OUT, "bad.vnuvault")); await sleep(1500);
    const tb = (await A.H2.page.locator("[role=status]").allInnerTexts()).join(" | ");
    rec("S3.3", "nhap tep ket sai dinh dang: thong diep ro, khong lo loi tho", "'Khong nhap duoc tep'", tb.replace(/\s+/g, " ").slice(0, 160), /Không nhập được tệp/.test(tb) && !/SyntaxError|Unexpected token|undefined/.test(tb));
    await A.H2.ctx.close();
  });

  // ======================= S4 chia se + xac minh =======================
  async function makeLink(a, titleRe, key) {
    await spaGo(a.page, "/holder"); await sleep(1500);
    await acceptPending(a.page, 20000);
    const art = a.page.locator("article").filter({ hasText: titleRe }).first();
    await art.getByRole("checkbox").check();
    const prev = Object.values(links).filter((x) => typeof x === "string" && x.includes("/verify/")).at(-1) ?? "";
    await discloseAll(a.page);
    await a.page.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    // Giao dien lien ket chia se doi (commit dbbbd85, QR): lien ket nam trong o nhap aria-label "Lien ket chia se", khong con span.hex[title]
    const l = a.page.getByLabel("Liên kết chia sẻ");
    await l.waitFor({ timeout: 20000 });
    for (let i = 0; i < 40 && (await l.inputValue()) === prev; i++) await sleep(250); // cho lien ket MOI thay lien ket cu
    links[key] = await l.inputValue();
    await art.getByRole("checkbox").uncheck().catch(() => {});
    await inspect(a, "chia-se-" + key); return links[key];
  }
  await seg("S4-chia-se", async () => {
    await makeLink(A.H, /Bằng cử nhân/, "D"); await makeLink(A.H, /Chứng chỉ ngắn hạn|An toàn thông tin/, "M"); await makeLink(A.H, /Bảng điểm/, "T");
    rec("S4.1", "H tao 3 lien ket chia se co han (D, M, T)", "3 lien ket KHAC NHAU dang /verify/<token>", JSON.stringify(Object.values(links).map((l) => l.replace(UI, "").slice(0, 30))), Object.keys(links).length === 3 && new Set(Object.values(links)).size === 3 && Object.values(links).every((l) => /\/verify\/./.test(l)));
  });
  // 117: lien ket 2 van bang (D + M, cung don vi B) de do bo cuc the; D bi thu hoi o S6 nen luc do la ban "1/2 hop le".
  async function makeLink2(a, titleRes, key) {
    await spaGo(a.page, "/holder"); await sleep(1500);
    await acceptPending(a.page, 20000);
    for (const re of titleRes) await a.page.locator("article").filter({ hasText: re }).first().getByRole("checkbox").check();
    const prev = Object.values(links).filter((x) => typeof x === "string" && x.includes("/verify/")).at(-1) ?? "";
    await discloseAll(a.page);
    await a.page.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    const l = a.page.getByLabel("Liên kết chia sẻ");
    await l.waitFor({ timeout: 20000 });
    for (let i = 0; i < 40 && (await l.inputValue()) === prev; i++) await sleep(250);
    links[key] = await l.inputValue();
    for (const re of titleRes) await a.page.locator("article").filter({ hasText: re }).first().getByRole("checkbox").uncheck().catch(() => {});
    return links[key];
  }
  await seg("S4-chia-se-2", async () => {
    await makeLink2(A.H, [/Bằng cử nhân/, /Chứng chỉ ngắn hạn|An toàn thông tin/], "DM");
    rec("S4.19", "117: H tao lien ket 2 van bang (bang cu nhan + chung chi ngan han)", "lien ket moi, khac D/M/T", links.DM?.replace(UI, "").slice(0, 30), !!links.DM && ![links.D, links.M, links.T].includes(links.DM) && /\/verify\/./.test(links.DM));
  });
  // Tiet lo chon loc: bang diem chi lo GPA. Ky vong tinh tu du lieu nhap o fillRecipient (GPA 3.42, MSV 21020123, 136 tin chi, 5 thuoc tinh - khong co hoc phan => 4; tu 24/12/2026 them 4 moc GPA + 1 cam ket => 9).
  await seg("S4-chon-thuoc-tinh", async () => {
    const p = A.H.page;
    await spaGo(p, "/holder"); await sleep(1500);
    const art = p.locator("article").filter({ hasText: /Bảng điểm/ }).first();
    await art.getByRole("checkbox").check();
    const preview = p.getByRole("group", { name: /^Bên nhận sẽ thấy/ });
    await visible(preview, 20000);
    const mac = (await preview.innerText()).replace(/\s+/g, " ");
    // 24/12/2026 (B1, C2): bảng điểm thêm 4 mục mốc GPA + 1 cam kết, nên 4 mục thành 9 (chọn riêng GPA thì giấu 8, trước là 3).
    rec("S4.40", "mac dinh khong lo thuoc tinh nao: xem truoc khong co ho ten, ma SV, GPA; noi ro 9 thuoc tinh khong duoc tiet lo", "'9 thuộc tính không được tiết lộ'; khong 'Nguyen Van H', '21020123', '3.42'", mac.slice(0, 220),
      /9 thuộc tính không được tiết lộ/.test(mac) && !/Nguyen Van H|21020123|3\.42/.test(mac));
    const NONE = p.getByText(/chưa chọn thuộc tính nào: người nhận chỉ thấy loại văn bằng, đơn vị cấp và hiệu lực, không thấy họ tên/);
    const warned = await visible(NONE, 3000);
    await discloseAll(p, ["Điểm trung bình"]);
    rec("S4.40b", "chua chon thuoc tinh nao: canh bao canh nut tao lien ket, van tao duoc; chon mot thuoc tinh thi het canh bao", "thay; 0 sau khi chon", `thay=${warned} sau=${await NONE.count()}`, warned && (await NONE.count()) === 0);
    const sau = (await preview.innerText()).replace(/\s+/g, " ");
    const prev = Object.values(links).filter((x) => typeof x === "string" && x.includes("/verify/")).at(-1) ?? "";
    await p.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    const l = p.getByLabel("Liên kết chia sẻ"); await l.waitFor({ timeout: 20000 });
    for (let i = 0; i < 40 && (await l.inputValue()) === prev; i++) await sleep(250);
    links.TP = await l.inputValue();
    const v = await verifyLink(browser, links.TP);
    rec("S4.41", "chi chon GPA: ben xac minh thay GPA, KHONG thay ho ten / ma SV / tin chi; phep 'Thuoc tinh duoc tiet lo khop van bang' dat; ket luan van 'that'",
      "'3.42'; '8 thuộc tính không được tiết lộ'; khong 'Nguyen Van H', '21020123', '136'; 3 nhom Dat",
      `xemTruoc=${/3\.42/.test(sau) && !/Nguyen Van H/.test(sau)}; ${v.verdict} | ${gs(v)}; gpa=${/3\.42/.test(v.text)}; an8=${/8 thuộc tính không được tiết lộ/.test(v.text)}; hoTen=${/Nguyen Van H/.test(v.text)}; msv=${/21020123/.test(v.text)}`,
      /3\.42/.test(sau) && !/Nguyen Van H|21020123/.test(sau) && isThat(v) && allDat(v) && /3\.42/.test(v.text) && /8 thuộc tính không được tiết lộ/.test(v.text)
        && /Thuộc tính được tiết lộ khớp văn bằng/.test(v.text) && !/Nguyen Van H|21020123|Tổng số tín chỉ/.test(v.text));
  });
  await seg("S4-the-van-bang-hop-le", async () => {
    const v = await verifyLink(browser, links.DM); links.vDM = v;
    const titles = v.cards.map((c) => c.title).join(" | ");
    // Ky vong doc lap: 2 van bang chon (cu nhan + chung chi ngan han), ca hai hop le => tom tat "2/2", 2 the, moi the badge "Hop le".
    rec("S4.20", "117 (b): lien ket 2 van bang deu hop le: 0 dong phep kiem HIEN ngoai details; 2 the badge 'Hop le'; tom tat '2/2 van bang hop le'",
      "shownRows=0; the=2 badge 'Hợp lệ'; summary='2/2 văn bằng hợp lệ'; details>=1 (phep dat truy cap duoc)",
      `shown=${JSON.stringify(v.shownRows)}; cards=${JSON.stringify(v.cards.map((c) => c.badge))}; summary="${v.summary}"; opened=${v.opened}; ${titles}`,
      isThat(v) && v.shownRows.visible === 0 && v.cards.length === 2 && v.cards.every((c) => c.badge === "Hợp lệ") && v.summary === "2/2 văn bằng hợp lệ" && v.opened >= 1 && /Bằng cử nhân/.test(titles));
    // (c) 120: bo cuc moi KHONG con muc "Don vi cap" rieng va cum "(ap cho N van bang)". Moi the van bang tu hien dong
    //     "Don vi cap: <ten> · ma <code>" (vi da xac thuc). Ca 2 van bang cung don vi B => dung 2 dong, deu mang ten + ma B.
    //     Doi chieu doc lap: B_NAME/B_CODE da nhap o S0.2, khong lay tu san pham.
    const issLines = [...v.text.matchAll(/Đơn vị cấp:\s*([^\n]*)/g)].map((m) => m[1].trim());
    rec("S4.21", "120 (c): moi the van bang hien 'Don vi cap: <ten> · ma <code>'; khong con muc 'Don vi cap' rieng / '(ap cho N van bang)' / 'Lo da neo'", "2 dong 'Don vi cap: ten B · ma UET-B'; khong '(ap cho'; khong 'Cấp bởi'",
      `dong=${JSON.stringify(issLines)}; apCho=${/áp cho \d+ văn bằng/.test(v.text)}; muc=${Object.keys(v.sections).filter((k) => /^(Đơn vị cấp|Lô đã neo)$/.test(k)).join(",")}`,
      issLines.length === 2 && issLines.every((l) => l.includes(B_NAME) && l.includes(`mã ${B_CODE}`)) && !/áp cho \d+ văn bằng/.test(v.text) && !/Cấp bởi/.test(v.text) && !("Đơn vị cấp" in v.sections) && !("Lô đã neo" in v.sections));
    // (c2) Tiet lo chon loc: name/description nam trong phan ky nen chi neu loai; noi dung chi hien o dong thuoc tinh.
    rec("S4.21b", "the van bang xac thuc: tieu de chi la nhan loai, mo ta '<nhan loai>. Người học chọn từng thuộc tính để tiết lộ.', khong ho ten / nganh / ten chung chi / ten don vi",
      "2 the: 'Bằng cử nhân', 'Chứng chỉ ngắn hạn'; mo ta dung mau", JSON.stringify(v.cards.map((c) => [c.title, c.desc])),
      v.cards.map((c) => c.title).sort().join("|") === "Bằng cử nhân|Chứng chỉ ngắn hạn" && v.cards.every((c) => c.desc === `${c.title}. Người học chọn từng thuộc tính để tiết lộ.`));
    // (d) 120: moi phep nam trong <details> "Xem chi tiet phep kiem" (khong con "Xem N phep kiem dat"): khi dong khong co ten phep, khi mo co du.
    //     "Chu ky cua nguoi giu van bang" la phep cua ban trinh bay, nay chi tom o muc "Nguoi xuat trinh" (dong 'Chu ky va khoa'), khong con o chi tiet the.
    const need = ["Gốc Merkle do đơn vị cấp neo trên chuỗi", "Đơn vị cấp còn được tin cậy"]; // 126: gop phep (dac ta 06/12)
    rec("S4.22", "120 (d): phep KHONG co trong trang khi details dong; mo details => truy cap duoc; nut la 'Xem chi tiet phep kiem'", "closedText khong chua ten phep; text (da mo) chua du; co 'Xem chi tiet phep kiem'; khong 'Xem N phep kiem dat'",
      `dong=${need.map((n) => v.closedText.includes(n)).join("/")}; mo=${need.map((n) => v.text.includes(n)).join("/")}; xem=${/Xem chi tiết phép kiểm/.test(v.closedText)}; cu=${/Xem \d+ phép kiểm đạt/.test(v.closedText)}`,
      need.every((n) => !v.closedText.includes(n)) && need.every((n) => v.text.includes(n)) && /Xem chi tiết phép kiểm/.test(v.closedText) && !/Xem \d+ phép kiểm đạt/.test(v.closedText));
    // (e) 123 (E1): fact 'Dang chu ky' trong chi tiet. Van bang va ban trinh bay tao tu giao dien deu la Data Integrity (createProof): nhan
    //     'W3C Data Integrity (eddsa-jcs-2022)' cho chu ky don vi cap (moi van bang) va chu ky nguoi giu; KHONG co nhan 'Chữ ký tách rời (bản cũ)'.
    //     Duong cu co o phase 3 / unit (verify-check, 'Dạng chữ ký'). Gia tri nhan viet tay tu dac ta.
    const DI = "W3C Data Integrity (eddsa-jcs-2022)", nDI = v.fullText.split(`Dạng chữ ký\n${DI}`).length - 1, nDIalt = v.fullText.split(DI).length - 1;
    rec("S4.22b", "123 (E1): chi tiet phep kiem hien 'Dang chu ky' = Data Integrity cho van bang tao tu giao dien (moi van bang 1 nhan), khong co 'ban cu'",
      "co nhan DI dung 2 lan (fact cua phep 'Chữ ký của đơn vị cấp', moi van bang 1 lan; chu ky nguoi giu chi tom o muc 'Nguoi xuat trinh', khong co fact); khong 'Chữ ký tách rời (bản cũ)'", `nhanDI=${nDIalt}; dungCapDong=${nDI}; banCu=${/Chữ ký tách rời \(bản cũ\)/.test(v.fullText)}`,
      nDIalt === v.cards.length && v.cards.length === 2 && !/Chữ ký tách rời \(bản cũ\)/.test(v.fullText));
    rec("S4.23", "117: anh toan trang trang xac minh (tat ca hop le)", "tao 117-all-valid.png", String(await shotVerify(links.DM, "117-all-valid.png")), fs.existsSync(path.join(SHOTS, "117-all-valid.png")));
  });
  await seg("S4-xac-minh-an-danh", async () => {
    for (const k of ["D", "M", "T"]) {
      const v = await verifyLink(browser, links[k]); links["v" + k] = v;
      rec(`S4.2${k}`, `nguoi an danh mo lien ket ${k}: ket luan 'thật' + 3 nhom deu 'Dat'`, "Van bang that; 3 nhom Dat", `${v.verdict} | ${gs(v)}`, isThat(v) && allDat(v));
    }
    // 05/12/2026: van bang that => hien NOI DUNG (nhan tieng Viet) va ho ten nguoi trinh bay; khong co muc "CHUA xac thuc".
    {
      const t = links.vD?.text ?? "";
      rec("S4.16", "lien ket D (bang cu nhan, that): hien noi dung co nhan tieng Viet + ho ten nguoi trinh bay; khong co muc 'chua xac thuc'",
        "'Ho va ten' + 'Nguyen Van H'; 'Xep loai' + 'Gioi'; 'Ho ten' + 'Nguyen Van H' trong muc 'Nguoi xuat trinh'; khong 'CHUA xac thuc'",
        `hoTen=${/Họ và tên\s*Nguyen Van H/.test(t)}; xepLoai=${/Xếp loại\s*Giỏi/.test(t)}; nguoiXuatTrinh=${/Họ tên\s*Nguyen Van H/.test(presenterOf(t))}; chuaXacThuc=${/CHƯA xác thực/.test(t)}`,
        /Họ và tên\s*Nguyen Van H/.test(t) && /Xếp loại\s*Giỏi/.test(t) && /Họ tên\s*Nguyen Van H/.test(presenterOf(t)) && !/CHƯA xác thực/.test(t));
    }
    // 76.1 (dac ta 75): xac minh doc CA dai bit, khong goi get_status theo chi so (se lo chi so cho fullnode).
    // Ky vong KHONG lay tu san pham: dem request /view that o fullnode gia, tren dung mot luot mo lien ket.
    {
      const vc = async () => (await (await fetch(CHAIN_URL("/v1/__txs"))).json()).viewCalls ?? {};
      const b0 = await vc(); const v = await verifyLink(browser, links.D); const b1 = await vc();
      const d = (n) => (b1[n] ?? 0) - (b0[n] ?? 0);
      // v3: gop lo: 1 van bang = dung 1 lan get_verify_bundle_multi (<=16 van bang/lan) va khong doc tung chi so (get_status) hay ca dai bit (get_status_list)
      const all = Object.keys(b1).reduce((n, k) => n + d(k), 0);
      rec("S4.2s", "luot xac minh 1 lien ket (1 van bang): fullnode dem DUNG 1 get_verify_bundle_multi, 0 get_status, 0 get_status_list (v3: doc gop theo lo)",
        "bundle_multi=1; get_status=0; get_status_list=0; tong view <= 8", `bundle_multi=${d("verifier_view::get_verify_bundle_multi")}; get_status=${d("status_list::get_status")}; get_status_list=${d("status_list::get_status_list")}; tong=${all}; ${gs(v)}`,
        d("verifier_view::get_verify_bundle_multi") === 1 && d("status_list::get_status") === 0 && d("status_list::get_status_list") === 0 && all <= 8 && allDat(v));
    }
  });
  await seg("S4-tham-khao-dat", async () => {
    const r = await advView(links.D);
    // 126: gop phep (dac ta 06/12): 2 phep tham khao la "Đơn vị cấp còn được tin cậy" + "Tên đơn vị cấp đã được phê duyệt" (truoc: DID don vi + tin cay)
    const lbl = [r.name, r.trust].map((x) => (x ? /\(tham khảo\)/.test(x.text) && !/\(cảnh báo\)/.test(x.text) : false));
    rec("S4.14a", "101/14: 2 phep tham khao hien nhan '(tham khao)', khong con '(canh bao)'", "ca 2 dong co '(tham khao)'", `ten=${r.name?.text.slice(0, 80)}; trust=${r.trust?.text.slice(0, 80)}`, lbl.every(Boolean));
    rec("S4.14b", "101/14: phep tham khao DAT -> chu 'Dat' mau XANH, cung mau chip 'Dat' cua phep bat buoc", "chip 'Dat' xanh x2, mau == mau phep bat buoc", `ten=${r.name?.chip}/${tone(r.name)}/${r.name?.color}; trust=${r.trust?.chip}/${tone(r.trust)}/${r.trust?.color}; batBuoc=${r.coreOk?.chip}/${r.coreOk?.color}`,
      r.name?.chip === "Đạt" && r.trust?.chip === "Đạt" && tone(r.name) === "xanh" && tone(r.trust) === "xanh" && !!r.coreOk && r.name.color === r.coreOk.color && r.trust.color === r.coreOk.color);
    const m = r.body.match(/Neo lúc ([^;\n]*); khi đó đơn vị có quyền cấp loại ([^\n(]*)/);
    rec("S4.15", "101/15: hien 'Neo luc <gio:phut ngay/thang/nam>; khi do don vi co quyen cap loai <ten loai>' (van bang cua D = Bang cu nhan)", "co dong; thoi diem dang hh:mm d/m/yyyy; loai 'Bang cu nhan'", `${m ? m[0].slice(0, 120) : "(khong co dong 'Neo luc')"}`,
      !!m && /\d{1,2}:\d{2}/.test(m[1]) && /\d{1,2}\/\d{1,2}\/\d{4}/.test(m[1]) && /Bằng cử nhân/.test(m[2]));
    // 116 (A1): ten don vi cap lay tu chung thu phe duyet (get_info -> /api/approvals/{cid}, doi chieu bam). Ky vong tinh tu
    // chuoi B_NAME/B_CODE da nhap o S0.2, khong lay tu san pham. Phep la THAM KHAO (advisory) nen chip 'Dat' xanh; trang hien ten + ma.
    const nameOk = r.name?.chip === "Đạt" && tone(r.name) === "xanh";
    const shownName = r.body.includes(B_NAME) && r.body.includes(`mã ${B_CODE}`) && /Chứng thư phê duyệt khớp bản băm trên chuỗi/.test(r.body); // 120: bo chu thich '(da doi chieu tren chuoi)'; the hien 'Don vi cap: <ten> · ma <code>'; phep da mo trong details co dong chung thu phe duyet
    rec("S4.17", "116: trang xac minh lien ket (don vi B) hien ten + ma B da nhap khi phe duyet; phep 'Ten don vi cap da duoc phe duyet' Dat (xanh, tham khao)",
      "dong phep co chip 'Dat' xanh va '(tham khao)'; trang co ten B, 'ma UET-B'",
      `phep=${r.name ? `${r.name.chip}/${tone(r.name)} "${r.name.text.slice(0, 120)}"` : "(khong co dong)"}; hienTen=${shownName}`,
      !!r.name && nameOk && /\(tham khảo\)/.test(r.name.text) && shownName);
    // A2 (116): muc "Nguoi xuat trinh" (link hop le cua H): DID/khoa/thoi diem, chu ky + khoa Dat, DID con hoat dong Dat, chu thich nonce.
    // Ky vong: DID = did:vnu:<dia chi H da biet tu ADDR.H>, khong lay tu san pham.
    {
      const pt = presenterOf(r.body);
      const sig = presenterRow(r.body, "Chữ ký và khoá"), act = presenterRow(r.body, "DID còn hoạt động");
      const labels = ["DID", "Khoá đã ký bản trình bày", "Thời điểm tạo bản trình bày"].every((l) => pt.includes(l));
      const didShown = pt.includes((ADDR.H ?? "").replace(/^0x0+/, "").slice(0, 8)) || pt.includes("did:vnu:");
      const note = /Chữ ký chỉ cho biết người tạo liên kết giữ khoá; liên kết có thể đã được chuyển tiếp\./.test(pt); // 117: san pham rut gon chu thich (khong con doan nonce); ky vong doi theo ma da duyet
      rec("S4.18", "A2/116: link hop le co muc 'Nguoi xuat trinh': DID, khoa da ky, thoi diem tao, 'Chu ky va khoa' Dat, 'DID con hoat dong' Dat, chu thich nonce",
        "muc co du nhan; chu ky va khoa = Dat; DID con hoat dong = Dat; co cau chu thich + 'nonce'",
        `muc=${!!pt}; nhan=${labels}; didHienThi=${didShown}; chuKy=${sig}; didHoatDong=${act}; chuThich=${note}`,
        !!pt && labels && didShown && sig === "Đạt" && act === "Đạt" && note);
    }
  });
  await seg("S4-verifier-co-vi", async () => {
    await H.relogin(A.V); await A.V.page.goto(links.M);
    // 85.6 (A2, dac ta doi 03/12/2026): mac dinh KHONG gui ban trinh bay len may chu, nen khong co /record. Muon co lich su
    // thi nguoi xac minh phai bat tuy chon "Gui ban trinh bay len may chu".
    // 136.2: S4.3 tung do 1 lan (dong=0; hopLe=false) trong luot day du; 3 luot chay lai deu xanh (POST /record 200 ~260ms, truoc khi h2 hien).
    // Nghi do cho CO DINH: spaGo + 1500ms chua du khi /verify/history con dang tai (Spinner => 0 tr). Doi co dieu kien <= 20s,
    // dong thoi doi chieu phan hoi 2xx cua POST ghi lich su de ca khong xanh nham khi khong ghi. Ky vong khong doi.
    const _net = []; const _onR = (r) => { if (/\/api\/verify\/(share\/[^/?]+\/record|history)/.test(r.url())) _net.push(`${r.request().method()} ${r.url().replace(/^.*\/api/, "").replace(/share\/[^/]+/, "share/<t>")} ${r.status()}`); };
    A.V.page.on("response", _onR);
    await A.V.page.getByRole("checkbox").check();
    await A.V.page.getByRole("button", { name: "Xác minh", exact: true }).click(); await A.V.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh/ }).first().waitFor({ timeout: 60000 });
    await sleep(2000); await spaGo(A.V.page, "/verifier");
    await A.V.page.locator("tbody tr").filter({ hasText: "Hợp lệ" }).first().waitFor({ timeout: 20000 }).catch(() => {});
    const t = await body(A.V.page); const rows = await A.V.page.locator("tbody tr").count();
    A.V.page.off("response", _onR);
    const posted = _net.some((x) => /^POST .*\/record 2\d\d$/.test(x));
    rec("S4.3", "verifier co vi mo lien ket roi xem /verifier: co lich su, ket qua 'Hop le'", ">=1 dong, 'Hop le', POST /record 2xx", `dong=${rows}; hopLe=${/Hợp lệ/.test(t)}; postGhiLichSu2xx=${posted}; mang=[${_net.join("; ")}]`, rows >= 1 && /Hợp lệ/.test(t) && posted);
    await inspect(A.V, "verifier-lich-su");
  });

  // 137.11 (#4): "Danh cho" + ma dung mot lan trong VP. Ky vong tinh tu dau vao: audience = DID cua vi V (ADDR.V; V co vi nhung khong co DID chuoi).
  // Phep THAM KHAO: lech -> canh bao vang, ket luan VAN "Van bang that"; ma da dung -> canh bao khi mo lan 2 bang cung vi.
  async function makeLinkAud(a, titleRe, key, audience) {
    await spaGo(a.page, "/holder"); await sleep(1500);
    await acceptPending(a.page, 20000);
    const art = a.page.locator("article").filter({ hasText: titleRe }).first();
    await art.getByRole("checkbox").check();
    if (audience) {
      const au = a.page.locator("#audience");
      if (!(await visible(au, 8000))) { await a.page.screenshot({ path: path.join(OUT, "p2-s4-audience-vang.png") }); throw new Error("khong thay o 'Danh cho' (#audience); trang: " + (await body(a.page)).replace(/\s+/g, " ").slice(0, 300)); }
      await au.fill(audience);
    }
    const prev = Object.values(links).filter((x) => typeof x === "string" && x.includes("/verify/")).at(-1) ?? "";
    await discloseAll(a.page);
    await a.page.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
    const l = a.page.getByLabel("Liên kết chia sẻ");
    await l.waitFor({ timeout: 20000 });
    for (let i = 0; i < 40 && (await l.inputValue()) === prev; i++) await sleep(250);
    links[key] = await l.inputValue();
    await art.getByRole("checkbox").uncheck().catch(() => {});
    return links[key];
  }
  // Mo lien ket bang vi dang nhap cua actor; tra ket luan + muc "Nguoi xuat trinh" + dong phep canh bao (neu co).
  async function openAs(a, link) {
    await H.relogin(a); await a.page.goto(link);
    await a.page.getByRole("button", { name: "Xác minh", exact: true }).click();
    const hv = a.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
    await visible(hv, 70000); await sleep(800);
    const verdict = (await hv.first().innerText()).trim();
    const text = await body(a.page);
    const warn = await a.page.evaluate(() => {
      const li = [...document.querySelectorAll("li.grid")].find((x) => /Bản trình bày dành cho bên xác minh này|Mã dùng một lần chưa được dùng/.test(x.innerText) && x.querySelector("span.chip"));
      return li ? { text: li.innerText.replace(/\s+/g, " "), chip: [...li.querySelectorAll("span.chip")].at(-1).innerText.trim(), cls: [...li.querySelectorAll("span.chip")].at(-1).className } : null;
    });
    return { verdict, text, warn, pt: presenterOf(text) };
  }
  let audLink = "", audV1 = null;
  await seg("S4-danh-cho-tao-lien-ket", async () => {
    audLink = await makeLinkAud(A.H, /Chứng chỉ ngắn hạn|An toàn thông tin/, "AUD", did(ADDR.V));
    rec("S4.30", "137.11 (#4): H nhap 'Danh cho' = DID cua V roi tao lien ket", "lien ket moi, khac cac lien ket cu, dang /verify/<token>", audLink.replace(UI, "").slice(0, 30), !!audLink && ![links.D, links.M, links.T, links.DM].includes(audLink) && /\/verify\/./.test(audLink));
  });
  await seg("S4-danh-cho-dung-ben", async () => {
    const r = await openAs(A.V, audLink); audV1 = r;
    const audRow = presenterRow(r.text, "Dành cho"), chRow = presenterRow(r.text, "Mã dùng một lần");
    rec("S4.31", "137.11: V (dung ben nhan) mo lien ket: hang 'Danh cho' = DID cua V; ket luan 'Van bang that'",
      `hang 'Dành cho' chua ${did(ADDR.V)}; ket luan 'Văn bằng thật'`, `danhCho=${audRow}; verdict=${r.verdict}`,
      (audRow ?? "").toLowerCase().includes(did(ADDR.V).toLowerCase()) && /Văn bằng thật|đều thật/.test(r.verdict));
    rec("S4.32", "137.11: hang 'Ma dung mot lan' hien (8 ky tu dau + ...) va 'Dat (tham khao)' cho ca 2 hang; khong co dong canh bao 'Can luu y'",
      "danhCho & maMotLan co 'Đạt (tham khảo)'; khong dong canh bao", `maMotLan=${chRow}; pt=${r.pt.replace(/\s+/g, " ").slice(0, 400)}; canhBao=${r.warn?.text ?? "(khong)"}`,
      !!chRow && /^[A-Za-z0-9_-]{8}…/.test(chRow) && (r.pt.match(/Đạt \(tham khảo\)/gi) ?? []).length === 2 && !r.warn);
  });
  await seg("S4-danh-cho-sai-ben", async () => {
    const r = await openAs(A.H3, audLink); // H3 (khong dung sau S0): khong dung C vi dang nhap lai C doi trang thai vai tro cho S7.3
    const w = r.warn;
    rec("S4.33", "137.11: vi khac (H3) mo cung lien ket: canh bao vang 'Can luu y' ve ben xac minh, nhung ket luan VAN 'Van bang that'",
      "co dong 'Bản trình bày dành cho bên xác minh này' chip 'Cần lưu ý' (tham khao), noi 'không phải DID của bạn'; verdict 'Văn bằng thật'",
      `canhBao=${w ? `${w.chip} "${w.text.slice(0, 160)}"` : "(khong co)"}; verdict=${r.verdict}`,
      !!w && /cần lưu ý/i.test(w.chip) && /text-warning/.test(w.cls) && /dành cho bên xác minh này/.test(w.text) && /không phải DID của bạn/.test(w.text) && /\(tham khảo\)/.test(w.text) && /Văn bằng thật|đều thật/.test(r.verdict) && !/Không xác minh được|Chưa xác minh được đầy đủ/.test(r.verdict));
  });
  await seg("S4-danh-cho-ma-da-dung", async () => {
    const r = await openAs(A.V, audLink);
    const w = r.warn;
    rec("S4.34", "137.11: V mo lai lien ket lan 2 (cung vi): canh bao 'Ma nay da duoc xac minh tren thiet bi nay'; ket luan van 'Van bang that'; lan 1 khong co canh bao",
      "dong 'Mã dùng một lần chưa được dùng' chip 'Cần lưu ý' + 'đã được xác minh'; verdict 'Văn bằng thật'; lan 1 khong canh bao",
      `lan1=${audV1?.warn?.text ?? "(khong)"}; lan2=${w ? `${w.chip} "${w.text.slice(0, 160)}"` : "(khong co)"}; verdict=${r.verdict}`,
      !!audV1 && !audV1.warn && !!w && /cần lưu ý/i.test(w.chip) && /Mã dùng một lần chưa được dùng/.test(w.text) && /Mã này đã được xác minh/.test(w.text) && /Văn bằng thật|đều thật/.test(r.verdict));
  });
  await seg("S4-danh-cho-doi-chung", async () => {
    // doi chung: lien ket cu (links.M, tao khong co 'Danh cho') mo bang V -> khong co 2 hang moi, khong canh bao
    const r = await openAs(A.V, links.M);
    const noRows = !/Dành cho/.test(r.pt) && !/Mã dùng một lần/.test(r.pt);
    rec("S4.35", "137.11: doi chung - lien ket tao khong 'Danh cho' mo bang V: muc 'Nguoi xuat trinh' khong co hang 'Danh cho' / 'Ma dung mot lan'; khong dong canh bao; 'Van bang that'",
      "khong co 2 hang, khong canh bao, verdict 'Văn bằng thật'", `muc=${r.pt.replace(/\s+/g, " ").slice(0, 200)}; canhBao=${r.warn?.text ?? "(khong)"}; verdict=${r.verdict}`,
      r.pt.length > 0 && noRows && !r.warn && /Văn bằng thật|đều thật/.test(r.verdict));
  });

  // ======================= S5 loi chuoi khong tra loi =======================
  await seg("S5-chuoi-khong-tra-loi", async () => {
    // Loi do CHINH kich ban gay ra (chuoi 500 / ngat ket noi): khong tinh la loi bat ngo.
    // Dem loi goi view dang bay cua trang R (hang doi Hoi dong tu lam moi): het treo thi cho cac loi goi do ket thuc that
    // (xong hoac bi giao dien huy o 8 s) roi moi go mien tru. Cho theo trang thai, khong theo thoi gian co dinh.
    const VIEW = /4189\/v1\/view/, fly = { n: 0, w: [] };
    const onReq = (q) => { if (VIEW.test(q.url())) fly.n++; };
    const onEnd = (q) => { if (VIEW.test(q.url()) && fly.n > 0 && --fly.n === 0) fly.w.splice(0).forEach((f) => f()); };
    A.R.page.on("request", onReq); A.R.page.on("requestfinished", onEnd); A.R.page.on("requestfailed", onEnd);
    const waitInflightViewsDrained = async () => {
      if (fly.n > 0) await new Promise((res, rej) => { fly.w.push(res); const t = setTimeout(() => rej(new Error(`S5: ${fly.n} loi goi view cua R chua ket thuc sau 30 s`)), 30000); fly.w.push(() => clearTimeout(t)); });
      A.R.page.off("request", onReq); A.R.page.off("requestfinished", onEnd); A.R.page.off("requestfailed", onEnd);
    };
    const a5 = [{ re: /^http500 \[ANON\] POST http:\/\/127\.0\.0\.1:4189\/v1\/view/, why: "S5 failViews" }, { re: /^requestfailed \[ANON\].*4189\/v1\/view/, why: "S5 hangViews" }, { re: /^console\.error \[ANON\].*ERR_EMPTY_RESPONSE/, why: "S5 hangViews" },
      // v3: trang Hoi dong cua R (mo san) tu lam moi hang doi moi 20 s nen cung bi treo/loi khi fullnode gia treo
      { re: /^(requestfailed|http500) \[R\].*4189\/v1\/view/, why: "S5 hangViews/failViews: hang doi Hoi dong tu lam moi" }, { re: /^console\.error \[R\].*(ERR_EMPTY_RESPONSE|500)/, why: "S5" }];
    H.allow.push(...a5);
    await ctl({ failViews: true });
    const v = await verifyLink(browser, links.M); const g14 = await advView(links.M); await ctl({ failViews: false });
    rec("S5.14", "101/14: chuoi khong tra loi -> phep tham khao 'Khong kiem duoc' mau XAM (khong vang, khong do)", "chip 'Khong kiem duoc', tone xam (126: chi con phep tin cay; phep ten khong phat ra khi chua doc duoc goc)", `trust=${g14.trust?.chip}/${tone(g14.trust)}; ten=${g14.name ? "co" : "khong"}`,
      g14.trust?.chip === "Không kiểm được" && tone(g14.trust) === "xam");
    const chainGroups = ["Đúng đơn vị cấp", "Hiệu lực văn bằng"].map((g) => v.groups[g]);
    rec("S5.1", "chuoi tra 500 cho moi view: KHONG ket luan 'that'; nhom phu thuoc chuoi khong 'Dat'", "verdict != that; 'Dung don vi cap' va 'Hieu luc' != Dat", `${v.verdict} | ${gs(v)}`, !isThat(v) && chainGroups.every((x) => x !== "Đạt"));
    rec("S5.1b", "(thong tin) nhom 'Toan ven' tinh cuc bo khi chuoi hong", "ghi nhan", v.groups["Toàn vẹn dữ liệu"], true);
    // 05/12/2026: chua kiem xong don vi cap => KHONG hien noi dung; chi co muc thu gon "Xem noi dung duoc khai (CHUA xac thuc)",
    // noi dung chi dung khi mo (nen ho ten khong nam trong trang luc dong).
    rec("S5.1c", "chuoi hong: khong hien noi dung van bang/ho ten nguoi trinh bay; co muc thu gon 'noi dung duoc khai (CHUA xac thuc)'",
      "'Chua hien noi dung'; co muc thu gon; khong 'Nguyen Van H'; khong 'Ho ten nguoi trinh bay'",
      `chuaHien=${/Chưa hiện nội dung/.test(v.text)}; mucThuGon=${/Xem nội dung được khai \(CHƯA xác thực\)/.test(v.text)}; hoTen=${/Nguyen Van H/.test(v.text)}; nguoiXuatTrinhCoHoTen=${/Họ tên\s*Nguyen/.test(presenterOf(v.text))}`,
      /Chưa hiện nội dung/.test(v.text) && /Xem nội dung được khai \(CHƯA xác thực\)/.test(v.text) && !/Nguyen Van H/.test(v.text) && !/Họ tên\s*Nguyen/.test(presenterOf(v.text)));
    // 122 (A1/A12, T2): chuoi khong tra loi => the CHI hien nhan loai + dia chi don vi do nguoi trinh bay khai, danh dau chua xac thuc;
    // khong ten don vi da duyet (B_NAME), khong name/mo ta/ten chung chi (do chinh VC khai). Rao: cardOf trusted chi khi authentic===true; credentialTitle !trusted.
    rec("S5.1c2", "chuoi hong: the van bang hien 'Don vi cap khai: <DID> (chua xac thuc)', khong ten don vi B, khong name/mo ta/ten chung chi tu khai",
      "co 'Đơn vị cấp khai:' + '(chưa xác thực)'; khong 'Đơn vị cấp:' (da xac thuc); khong B_NAME; khong 'An toàn thông tin cơ bản'; khong 'Người học chọn từng thuộc tính' (mo ta tu khai)",
      `khai=${/Đơn vị cấp khai:/.test(v.text)}; chuaXT=${/\(chưa xác thực\)/.test(v.text)}; daXT=${/Đơn vị cấp:/.test(v.text)}; tenB=${v.text.includes(B_NAME)}; tenCC=${/An toàn thông tin cơ bản/.test(v.text)}; moTa=${/Người học chọn từng thuộc tính/.test(v.text)}; theBai=${JSON.stringify(v.cards.map((c) => c.title))}`,
      /Đơn vị cấp khai:/.test(v.text) && /\(chưa xác thực\)/.test(v.text) && !/Đơn vị cấp:/.test(v.text) && !v.text.includes(B_NAME) && !/An toàn thông tin cơ bản/.test(v.text) && !/Người học chọn từng thuộc tính/.test(v.text)
        && v.cards.length === 1 && v.cards[0].title === "Văn bằng (chưa xác nhận loại trên chuỗi)");
    // A2 (116): chuoi hong => muc 'Nguoi xuat trinh' van hien (phan cuc bo), nhung 'DID con hoat dong' = 'Khong doc duoc chuoi', khong 'Dat'.
    {
      const did = presenterRow(v.text, "DID còn hoạt động");
      rec("S5.1d", "chuoi hong: muc 'Nguoi xuat trinh' co dong 'DID con hoat dong' = 'Khong doc duoc chuoi' (khong phai 'Dat')", "co muc; 'DID con hoat dong' = 'Khong doc duoc chuoi'", `muc=${!!presenterOf(v.text)}; didHoatDong=${did}`, !!presenterOf(v.text) && did === "Không đọc được chuỗi");
    }
    // hangMs=6000: moi lan goi view treo 6 giay roi bi ngat; trang goi tuan tu nhieu view nen ket luan den cham nhung phai den.
    await ctl({ hangViews: true, hangMs: 6000 });
    const t0 = Date.now(); const v2 = await verifyLink(browser, links.M); await ctl({ hangViews: false });
    // Loi gọi view phat ra luc fullnode gia con treo (vd hang doi Hoi dong cua R tu lam moi) chi bi giao dien huy sau
    // FULLNODE_TIMEOUT_MS.read = 8 s: go danh sach mien tru ngay thi loi do roi vao S6 (CI 24/12, X2.2 do). Cho het han doc
    // roi moi go (khong phai sleep tuy tien: bang dung han huy cua giao dien + 1 s).
    await waitInflightViewsDrained();
    H.allow = H.allow.filter((x) => !a5.includes(x));
    rec("S5.2", "chuoi treo (moi view 6s roi dut ket noi): van KHONG 'that', trang co ket luan sau <=70s (khong quay mai)", "verdict != that, co ket luan", `${v2.verdict} | sau ${Math.round((Date.now() - t0) / 1000)}s | ${gs(v2)}`, !isThat(v2) && v2.verdict !== "(khong co ket luan)");
  });

  // ======================= S6 thu hoi / tam ngung / cap lai =======================
  const rowOf = (a, re) => a.page.locator("tbody tr").filter({ hasText: re }).first();
  async function openStatus(a, re) { await spaGo(a.page, "/issuer"); await tab(a.page, "Văn bằng đã cấp"); await sleep(1200); await rowOf(a, re).getByRole("button", { name: "Đổi trạng thái" }).click(); await sleep(500); }
  async function capVcId(a) { return a.page.locator('span.hex[title^="urn:"]').first().getAttribute("title"); }
  // 12/12/2026: ban ky cua danh sach trang thai. Ky truoc (S6.9a), thu hoi roi moi nhac ky lai (S6.9b), ky lai va kiem tu ben ngoai (S6.9c).
  const API = `http://localhost:${PORTS.go}/api`;
  const signedBox = (a) => a.page.locator("section").filter({ has: a.page.getByRole("heading", { name: "Danh sách trạng thái có chữ ký" }) });
  async function openSigned(a) { await spaGo(a.page, "/issuer"); await tab(a.page, "Văn bằng đã cấp"); await visible(signedBox(a), 20000); await sleep(800); }
  const outsideList = async (purpose, index) => {
    const doc = await (await fetch(`${API}/status/${ADDR.B}/${purpose}`)).json();
    const pub = (await (await fetch(`${API}/entities/by-address/${ADDR.B}`)).json()).data.public_key_hex;
    try { return readStatus({ doc, publicKeyHex: pub, entry: { statusPurpose: purpose, statusListIndex: String(index), statusListCredential: `${API}/status/${ADDR.B}/${purpose}` } }); } catch (e) { return e.message; }
  };
  await seg("S6-ky-danh-sach-trang-thai", async () => {
    await H.relogin(A.B); await openSigned(A.B);
    const t0 = await signedBox(A.B).innerText();
    await signedBox(A.B).getByRole("button", { name: "Ký cả hai danh sách" }).click();
    const ok = await visible(signedBox(A.B).getByRole("button", { name: "Ký lại cả hai danh sách" }), 20000);
    const t1 = await signedBox(A.B).innerText(), bits = [await outsideList("revocation", 0), await outsideList("suspension", 0)];
    rec("S6.9a", "don vi cap ky danh sach trang thai: 'Chua co ban ky' -> 'Dang khop chuoi' ca hai; ben ngoai kiem duoc chu ky", "2 'Chua co ban ky' roi 2 'Dang khop chuoi'; ben ngoai doc 0/0 hoac 0/1",
      `truoc=${t0.split("Chưa có bản ký").length - 1}; sau=${t1.split("Đang khớp chuỗi").length - 1}; bit0=${JSON.stringify(bits)}`,
      ok && t0.split("Chưa có bản ký").length === 3 && t1.split("Đang khớp chuỗi").length === 3 && bits.every((b) => b === 0 || b === 1));
    await inspect(A.B, "issuer-danh-sach-trang-thai");
  });
  await seg("S6-issuer-doi-trang-thai", async () => {
    await H.relogin(A.B);
    // M: chi lay ma, khong doi
    await openStatus(A.B, /Chứng chỉ ngắn hạn/); vcIds.M = await capVcId(A.B); await A.B.page.getByRole("button", { name: "Đóng" }).click();
    // D: thu hoi
    await openStatus(A.B, /Bằng cử nhân/); await pickReason(A.B.page, /^Lý do/, "Sai dữ liệu");
    await A.B.page.getByRole("button", { name: "Ký và thu hồi" }).click();
    const r = await visible(A.B.page.getByText("Đã thu hồi văn bằng"), 40000);
    // T cua H: tam ngung
    await openStatus(A.B, new RegExp(ADDR.H.slice(-8) + "|Bảng điểm"));
    const rowsT = await A.B.page.locator("tbody tr").filter({ hasText: /Bảng điểm/ }).count();
    await A.B.page.getByRole("button", { name: "Đóng" }).click();
    await rowOf(A.B, new RegExp(ADDR.H.slice(-8))).waitFor().catch(() => {});
    rec("S6.0", "danh sach 'Van bang da cap' cua B co cot nguoi nhan ghep tu ket (dia chi H)", "co dong chua 8 ky tu cuoi dia chi H", `bangDiem=${rowsT}`, rowsT >= 2);
    // tam ngung bang diem cua H: dong 'Bang diem' co dia chi H
    const trT = A.B.page.locator("tbody tr").filter({ hasText: /Bảng điểm/ }).filter({ has: A.B.page.locator(`span.hex[title$="${ADDR.H}"]`) }).first();
    await trT.getByRole("button", { name: "Đổi trạng thái" }).click(); await sleep(500); vcIds.T = await capVcId(A.B);
    await pickReason(A.B.page, /^Lý do/, "Khác");
    await A.B.page.getByRole("button", { name: "Ký và tạm ngưng" }).click();
    const s = await visible(A.B.page.getByText("Đã tạm ngưng văn bằng"), 40000);
    rec("S6.1", "B thu hoi bang cu nhan + tam ngung bang diem cua H", "UI bao ca hai; fullnode co revoke+suspend thanh cong", `thuHoi=${r}; tamNgung=${s}; revoke=${await txOk("status_list::revoke_one", ADDR.B)}; suspend=${await txOk("status_list::suspend_one", ADDR.B)}`, r && s && (await txOk("status_list::revoke_one", ADDR.B)) === 1 && (await txOk("status_list::suspend_one", ADDR.B)) === 1);
    await inspect(A.B, "issuer-sau-doi-trang-thai");
  });
  await seg("S6-ky-lai-sau-thu-hoi", async () => {
    // Van o trang vua tam ngung: khoi ban ky phai tu nhac, khong can tai lai trang.
    const warned = await visible(signedBox(A.B).getByText("Cần ký lại danh sách trạng thái"), 15000), t0 = await signedBox(A.B).innerText();
    rec("S6.9b", "thu hoi + tam ngung xong (khong bi chan): ca hai danh sach tu bao 'Da loi thoi' va nhac ky lai", "canh bao hien; 2 'Da loi thoi'", `nhac=${warned}; loiThoi=${t0.split("Đã lỗi thời").length - 1}`, warned && t0.split("Đã lỗi thời").length === 3);
    await signedBox(A.B).getByRole("button", { name: "Ký lại cả hai danh sách" }).click();
    const gone = await visible(signedBox(A.B).getByText("Đang khớp chuỗi").nth(1), 20000);
    // Chi so lay tu giao dich tren fullnode gia, khong lay tu san pham.
    const idx = async (fn) => Number((await txAll(fn, ADDR.B)).filter((l) => l.success).at(-1)?.args?.[1]);
    const iR = await idx("status_list::revoke_one"), iS = await idx("status_list::suspend_one");
    const got = [await outsideList("revocation", iR), await outsideList("suspension", iS), await outsideList("revocation", iS)];
    rec("S6.9c", "ky lai: ben ngoai (chi tai lieu + khoa cong khai) doc duoc bit thu hoi va tam ngung moi", "[1, 1, 0]", `chiSo=${iR}/${iS}; bit=${JSON.stringify(got)}`, gone && JSON.stringify(got) === "[1,1,0]");
  });
  await seg("S6-xac-minh-lai", async () => {
    const d = await verifyLink(browser, links.D); const t = await verifyLink(browser, links.T);
    rec("S6.2", "xac minh lai VC da THU HOI: khong 'that', nhom 'Hieu luc' = Khong dat", "verdict 'Khong xac minh duoc'; Hieu luc Khong dat", `${d.verdict} | ${gs(d)}`, !isThat(d) && /^Không đạt/.test(d.groups["Hiệu lực văn bằng"] ?? "")); // 120: dd co ca ly do
    rec("S6.3", "xac minh lai VC dang TAM NGUNG: khong 'that', nhom 'Hieu luc' khong 'Dat'", "verdict != that; Hieu luc != Dat", `${t.verdict} | ${gs(t)}`, !isThat(t) && t.groups["Hiệu lực văn bằng"] !== "Đạt");
    // 117 (a): lien ket 2 van bang, D da thu hoi, M con hop le => the D badge "Da bi thu hoi", the M "Hop le", tom tat "1/2 ... 1 da bi thu hoi".
    {
      const m = await verifyLink(browser, links.DM);
      const byTitle = (re) => m.cards.find((c) => re.test(c.title));
      const cd = byTitle(/Bằng cử nhân/), cm = byTitle(/Chứng chỉ|An toàn thông tin/);
      rec("S6.2a", "117 (a): lien ket 2 van bang co 1 van bang da THU HOI: the cu nhan co badge 'Da bi thu hoi', the con lai 'Hop le', tom tat '1 da bi thu hoi'",
        "summary='1/2 văn bằng hợp lệ · 1 đã bị thu hồi'; the cu nhan 'Đã bị thu hồi'; the chung chi 'Hợp lệ'; the thu hoi co ly do hien san",
        `summary="${m.summary}"; cards=${JSON.stringify(m.cards)}; verdict=${m.verdict}; shown=${JSON.stringify(m.shownRows)}`,
        !isThat(m) && m.summary === "1/2 văn bằng hợp lệ · 1 đã bị thu hồi" && cd?.badge === "Đã bị thu hồi" && cm?.badge === "Hợp lệ" && /1 đã bị thu hồi/.test(m.summary) && m.shownRows.visible === 0 && /Hiệu lực\s*Không đạt\s*\S/.test(m.text)); // 120: ly do nam o dong dt "Hieu luc" cua the (khong con dong phep hien san ngoai details) => shownRows=0
      rec("S6.2b", "117: lien ket 1 van bang da thu hoi: the badge 'Da bi thu hoi', tom tat '0/1 ... 1 da bi thu hoi'", "badge 'Đã bị thu hồi'; summary chua '1 đã bị thu hồi'", `summary="${d.summary}"; cards=${JSON.stringify(d.cards)}`,
        d.cards.length === 1 && d.cards[0].badge === "Đã bị thu hồi" && /1 đã bị thu hồi/.test(d.summary));
      // 120 (c): van bang bi thu hoi: dong Hieu luc 'Khong dat' + ly do; cau noi dung 'Noi dung da xac thuc · Da bi thu hoi' (noi dung van HIEN vi
      //   toan ven + don vi cap dat); nhom Toan ven / Don vi cap van 'Dat'.
      rec("S6.2d", "120 (c): van bang thu hoi: dong 'Hieu luc' Khong dat + ly do; 'Noi dung da xac thuc · Da bi thu hoi'; Toan ven + Don vi cap van Dat", "Hieu luc Khong dat kem ly do; cau noi dung co 'Đã bị thu hồi'; 2 nhom con lai Dat",
        `${gs(d)}; cauND=${/Nội dung đã xác thực · Đã bị thu hồi/.test(d.text)}`,
        /^Không đạt\s*\S/.test(d.groups["Hiệu lực văn bằng"] ?? "") && d.groups["Hiệu lực văn bằng"] !== "Không đạt" && /Nội dung đã xác thực · Đã bị thu hồi/.test(d.text) && d.groups["Toàn vẹn dữ liệu"] === "Đạt" && d.groups["Đúng đơn vị cấp"] === "Đạt");
      rec("S6.2c", "117: anh toan trang trang xac minh (co thu hoi)", "tao 117-revoked.png", String(await shotVerify(links.DM, "117-revoked.png")), fs.existsSync(path.join(SHOTS, "117-revoked.png")));
    }
    // H thay trang thai tren trang cua minh
    // F5: spaGo cung tuyen /holder khong dung lai trang (khong refetch) - nguoi dung that se tai lai trang.
    await A.H.page.reload(); await sleep(4000); const tx = await body(A.H.page);
    rec("S6.4", "trang /holder cua H hien trang thai moi (thu hoi / tam ngung) tu chuoi", "co 'Đã thu hồi' va 'Tạm ngưng|Đang khoá'", `thuHoi=${/Đã thu hồi|Thu hồi/.test(tx)}; tamNgung=${/Tạm ngưng|Đang khoá/.test(tx)}`, /Đã thu hồi|Thu hồi/.test(tx) && /Tạm ngưng|Đang khoá/.test(tx));
    await inspect(A.H, "holder-trang-thai");
  });
  await seg("S6-cap-lai", async () => {
    await spaGo(A.B.page, "/issuer"); await tab(A.B.page, "Văn bằng đã cấp"); await sleep(1200);
    const trT3 = A.B.page.locator("tbody tr").filter({ has: A.B.page.locator(`span.hex[title$="${ADDR.H3}"]`) }).first();
    await trT3.getByRole("button", { name: "Cấp lại" }).click(); await sleep(1500);
    await inspect(A.B, "cap-lai-form");
    const sign = A.B.page.getByRole("button", { name: "Ký và cấp lại" });
    const dis = await sign.isDisabled(); const hint = dis ? await body(A.B.page) : "";
    if (!dis) { await sign.click(); }
    const ok = !dis && await visible(A.B.page.getByText("Đã cấp lại văn bằng"), 60000);
    rec("S6.5", "B cap lai bang diem cua H3 (reissue: neo goc moi + thu hoi chi so cu, 1 giao dich)", "UI 'Da cap lai'; fullnode co reissue thanh cong", `nutTat=${dis}; ui=${ok}; reissue=${await txOk("vc_anchor::reissue", ADDR.B)}${dis ? "; " + (hint.match(/(Điền|Còn|Thiếu)[^\n]*/) ?? [""])[0] : ""}`, ok && (await txOk("vc_anchor::reissue", ADDR.B)) === 1);
    await inspect(A.B, "sau-cap-lai");
  });

  // 25/12/2026 (151.2b): cap lai ma GHI CHI MUC HONG. Giao dich da len chuoi, nut "Ghi lai chi muc" chi gui lai than da ky va KHONG ghi
  // ket, nen ket phai duoc ghi TRUOC khi ghi chi muc. Ban cu ghi sau: ket thieu van bang moi => trang bao nham lo cua chinh minh.
  {
    const REISSUE_URL = /\/issuer\/credentials\/[^/]+\/reissue$/;
    const FOREIGN = /lô không cấp từ thiết bị này/;
    const idbKeys = (db, store) => A.B.page.evaluate(([db, store]) => new Promise((res, rej) => {
      const rq = indexedDB.open(db);
      rq.onerror = () => rej(rq.error);
      rq.onsuccess = () => {
        const g = rq.result.transaction(store, "readonly").objectStore(store).getAllKeys();
        g.onsuccess = () => { res(g.result.map(String)); rq.result.close(); };
        g.onerror = () => { rej(g.error); rq.result.close(); };
      };
    }), [db, store]);
    const inVault = async (vcId) => (await idbKeys("vnu-trust-vault", "records")).some((k) => k.endsWith(`:issuer:${vcId}`));
    const isPending = async (txHash) => (await idbKeys("vnu-trust-pending", "pending")).includes(txHash);
    const liveRow = () => A.B.page.locator("tbody tr").filter({ hasText: /Bảng điểm/ }).filter({ hasNotText: /Đã thu hồi/ })
      .filter({ has: A.B.page.locator(`span.hex[title$="${ADDR.H3}"]`) });
    const retryBtn = () => A.B.page.getByRole("button", { name: "Ghi lại chỉ mục", exact: true });
    // Dang nhap lai (trang dung lai tu dau) va doi DUNG cau tra loi /issuer/chain-alerts cua lan mo do.
    const openFresh = async () => {
      // Chi nghe SAU khi trang moi nap (refetch cua trang cu khong tinh) va doc than ngay khi den.
      let body_ = null;
      A.B.page.once("load", () => { body_ = A.B.page.waitForResponse((r) => /\/issuer\/chain-alerts$/.test(r.url()) && r.status() === 200, { timeout: 40000 }).then((r) => r.json()); body_.catch(() => {}); });
      await H.relogin(A.B);
      const res = await body_;
      await spaGo(A.B.page, "/issuer");
      return (res.data.indexedRoots ?? []).map((x) => x.root.toLowerCase());
    };
    // Cap lai van bang dang hieu luc cua H3 voi POST .../reissue tra 500. Tra than yeu cau da chan.
    const reissueIndexDown = async () => {
      let sent = null;
      await A.B.page.route(REISSUE_URL, (r) => { sent = r.request().postDataJSON(); return r.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "loi gia khi ghi chi muc" }) }); });
      H.allow.push({ re: /^http500 \[B\] POST .*\/reissue$/, why: "S6.6/S6.7: 500 co chu y (page.route)" });
      await spaGo(A.B.page, "/issuer"); await tab(A.B.page, "Văn bằng đã cấp");
      const close = A.B.page.getByRole("button", { name: "Đóng" }); if (await close.count()) await close.first().click(); // khung cap lai cu con mo
      await liveRow().first().getByRole("button", { name: "Cấp lại" }).click();
      await A.B.page.getByRole("button", { name: "Ký và cấp lại" }).click({ timeout: 30000 });
      const errShown = await visible(A.B.page.getByText(/chưa ghi được chỉ mục \(loi gia khi ghi chi muc\)/), 60000);
      await A.B.page.unroute(REISSUE_URL); H.allow.pop();
      return { sent, errShown };
    };

    await seg("S6-cap-lai-ghi-chi-muc-hong", async () => {
      const { sent, errShown } = await reissueIndexDown();
      const vcId = sent?.item?.vcId, root = String(sent?.root).toLowerCase();
      const vaulted = await inVault(vcId), kept = await isPending(sent?.txHash);
      const warn = await A.B.page.getByText("Két trên thiết bị").count();
      rec("S6.6a", "cap lai: giao dich thanh cong, POST .../reissue 500 => van bang moi DA nam trong ket, than cho con, bao loi chi muc, khong canh bao ket",
        "errShown; ket co vcId moi; cho con txHash; 0 canh bao ket", `err=${errShown}; vcId=${String(vcId).slice(-12)}; ket=${vaulted}; cho=${kept}; canhBaoKet=${warn}`,
        errShown && !!vcId && vaulted && kept && warn === 0);
      await retryBtn().click();
      await retryBtn().waitFor({ state: "detached", timeout: 30000 });
      const indexed = await openFresh();
      const foreign = await visible(A.B.page.getByText(FOREIGN), 6000);
      await tab(A.B.page, "Văn bằng đã cấp");
      const row = await visible(liveRow(), 30000);
      let shownId = null;
      if (row) { await liveRow().first().getByRole("button", { name: "Đổi trạng thái" }).click(); shownId = await capVcId(A.B); await A.B.page.getByRole("button", { name: "Đóng" }).click(); }
      const still = await inVault(vcId), left = await isPending(sent?.txHash);
      rec("S6.6b", "bam 'Ghi lai chi muc': chi muc co goc moi, ket van co ban ghi dung nguoi nhan (H3), KHONG hien canh bao 'lo khong cap tu thiet bi nay'",
        "indexedRoots co goc; 0 canh bao; dong H3 dung vcId moi; cho da xoa", `indexed=${indexed.includes(root)}; canhBaoLo=${foreign}; dongH3=${row}; vcId=${String(shownId).slice(-12)}; ket=${still}; cho=${left}`,
        indexed.includes(root) && !foreign && row && shownId === vcId && still && !left);
    });

    await seg("S6-cap-lai-ket-va-chi-muc-hong", async () => {
      // chi kho ket hong (IndexedDB "vnu-trust-vault"); kho cho ghi chi muc van ghi duoc
      await A.B.page.evaluate(() => {
        const real = IDBObjectStore.prototype.put;
        IDBObjectStore.prototype.put = function (...a) {
          if (this.transaction.db.name === "vnu-trust-vault") throw new DOMException("het cho (gia)", "QuotaExceededError");
          return real.apply(this, a);
        };
        window.__restorePut = () => { IDBObjectStore.prototype.put = real; };
      });
      const { sent, errShown } = await reissueIndexDown();
      const vcId = sent?.item?.vcId, root = String(sent?.root).toLowerCase();
      const warn = await visible(A.B.page.getByText(/Chưa cất được 1\/1 văn bằng vào két/), 10000);
      const vaulted = await inVault(vcId), kept = await isPending(sent?.txHash), btn = await visible(retryBtn(), 10000);
      rec("S6.7", "cap lai: ca ket lan chi muc hong => hien CA HAI thong bao, than cho con de gui lai",
        "loi chi muc + canh bao ket; ket khong co vcId; cho con txHash; nut 'Ghi lai chi muc'", `err=${errShown}; canhBaoKet=${warn}; ket=${vaulted}; cho=${kept}; nut=${btn}`,
        errShown && warn && !vaulted && kept && btn);
      await A.B.page.evaluate(() => window.__restorePut());
      // Doi chung cho S6.6b: ket THAT SU thieu van bang thi bo phat hien phai keu (neu khong, "khong hien canh bao" la xanh vo nghia).
      await retryBtn().click();
      await retryBtn().waitFor({ state: "detached", timeout: 30000 });
      const indexed = await openFresh();
      const foreign = await visible(A.B.page.getByText("Có 1 lô không cấp từ thiết bị này"), 15000);
      rec("S6.8", "doi chung: ket thieu van bang thi ghi lai chi muc xong trang CO canh bao dung 1 lo", "indexedRoots co goc; 'Co 1 lo khong cap tu thiet bi nay'",
        `indexed=${indexed.includes(root)}; canhBaoLo=${foreign}`, indexed.includes(root) && foreign);
      if (foreign) await A.B.page.getByRole("button", { name: "Đúng là tôi" }).click();
    });
  }

  // ======================= S7 admin =======================
  await seg("S7-admin-tam-ngung-issuer", async () => {
    await H.relogin(A.AD); await spaGo(A.AD.page, "/admin?tab=cap-bang"); await sleep(1500);
    await A.AD.page.getByRole("button", { name: "Đổi trạng thái của P2 Issuer B" }).click(); await sleep(500);
    await pickReason(A.AD.page, /^Lý do \(ghi mã/, "Quyết định quản trị"); // v3: them o 'Ly do' cua khoi cua so bat tin nhiem
    // v3: goi CO module trust_window; admin chi mo cua so tu BAY GIO (from=0), toi da 2. Cau huong dan doi (dac ta TrustWindows.tsx:144: them 'va khong co han', 'hoac dat ngay ket thuc'); test cu giu cau cu nen do; dong/ghi de ke nhiem la viec cua hoi dong (CouncilNote).
    const twForm = await visible(A.AD.page.getByRole("button", { name: "Ký và thêm cửa sổ" }), 15000);
    const twMissing = await A.AD.page.getByText("Gói hợp đồng hiện tại chưa hỗ trợ cửa sổ bất tín nhiệm.").count();
    const twNote = await A.AD.page.getByText("Cửa sổ bắt đầu từ bây giờ và không có hạn. Muốn lùi về quá khứ hoặc đặt ngày kết thúc thì phải qua Hội đồng.").count();
    rec("S7.1w", "IssuersTab v3: co khoi 'Cua so bat tin nhiem' (nut 'Ky va them cua so'), khong con dong 'chua ho tro', noi ro cua so chi bat dau tu bay gio, lui ve qua khu la viec cua hoi dong",
      "nut 'Ký và thêm cửa sổ' hien; 0 dong 'chưa hỗ trợ'; cau 'phai qua Hoi dong'", `nut=${twForm}; chuaHoTro=${twMissing}; cauHoiDong=${twNote}`, twForm && twMissing === 0 && twNote >= 1);
    await A.AD.page.getByRole("button", { name: "Ký và tạm ngưng" }).click();
    const ok = await visible(A.AD.page.getByText("Đã tạm ngưng đơn vị"), 40000);
    {
      // v3: ma ly do u8 truyen thang vao suspend_issuer (khong con *_coded): args[1] = 7 "Quyet dinh quan tri"; fullnode gia ghi "RC07".
      const L = (await H.chainLog()).log.filter((l) => l.fn === "authority::suspend_issuer" && l.sender === ADDR.AD);
      const l = L[L.length - 1];
      rec("S7.1c", "tam ngung issuer B: giao dich authority::suspend_issuer voi ma ly do 7 (khong gui chu), thanh cong, ky truc tiep boi AD",
        "fn=authority::suspend_issuer; via=direct; args[1]=7; success", `fn=${l?.fn}; via=${l?.via}; args=${JSON.stringify(l?.args)}; success=${l?.success}`,
        !!l && l.fn === "authority::suspend_issuer" && l.via === "direct" && Number(l.args[1]) === 7 && l.success === true);
    }
    const inf = await H.view("authority::get_role", [ADDR.B]); const act = await H.view("authority::is_active_issuer", [ADDR.B]);
    rec("S7.1", "admin tam ngung issuer B", "UI 'Da tam ngung don vi'; get_role.status=3; is_active_issuer=false", `ui=${ok}; status=${inf[0]?.status}; active=${act[0]}`, ok && inf[0]?.status === 3 && act[0] === false);
    await inspect(A.AD, "admin-tam-ngung-B");
    const v = await verifyLink(browser, links.M);
    const warn = /Cần lưu ý|không còn|tạm ngưng|bị khoá|không còn được tin cậy/i.test(v.text);
    {
      const r = await advView(links.M);
      rec("S7.2b", "101/14: issuer B bi tam ngung -> 'Don vi cap con duoc tin cay' trat: chip VANG (khong do), kem cau giai thich 'van bang neo truoc do van co the hop le'; nhan '(tham khao)'", "tone vang; text co 'tam ngung|thu hoi|het han' va 'neo truoc do van co the hop le'; '(tham khao)'",
        `${tone(r.trust)}; ${r.trust?.text.slice(0, 200)}`,
        tone(r.trust) === "vang" && /tạm ngưng|thu hồi|hết hạn/.test(r.trust.text) && /trước đó vẫn có thể (hợp lệ|còn hiệu lực)/.test(r.trust.text) && /\(tham khảo\)/.test(r.trust.text));
    }
    rec("S7.2", "xac minh VC cua issuer dang bi tam ngung: co CANH BAO ro (quyet dinh #5: chi la canh bao, khong chan)", "hien canh bao ve don vi; neu 'that' thi kem 'Can luu y'", `${v.verdict} | ${gs(v)} | canhBao=${warn}`, warn);
  });
  await seg("S7-C-bi-chan-khi-cha-tam-ngung", async () => {
    await spaGo(A.C.page, "/issuer");
    A.C.page.on("dialog", (d) => d.accept());
    H.allow.push({ re: /^http403 \[C\].*issuer\/batches\/check/, why: "S7.3 kiem kho (POST /issuer/batches/check) tu choi co chu y: don vi cha bi tam ngung" });
    await openIssueForm(A.C, 1, 1); await fillRecipient(A.C.page, 0, "degree", ADDR.H3, "Tran Thi H3");
    await signIssue(A.C).click(); await sleep(6000);
    const msgs = (await A.C.page.locator("[role=alert], .text-son").allInnerTexts()).join(" | ").replace(/\s+/g, " ");
    const okTx = (await txAll("vc_anchor::anchor_batch", ADDR.C)).filter((l) => l.success).length;
    // 70.8: dac ta thuc te = "kiem kho voi backend TRUOC khi ky" (Issuer.tsx, /issuer/credentials/check) => 403 doc duoc, chua co giao dich nao.
    rec("S7.3", "C (sub-issuer) cap van bang khi issuer CHA (B) dang bi tam ngung: bi chan, thong diep doc duoc, khong co anchor_batch thanh cong", "thong diep 'quyen ... het hieu luc'; 0 anchor_batch thanh cong cua C", `msg="${msgs.replace(/\* \| /g, "").slice(0, 200)}"; anchorThanhCong=${okTx}`, /hết hiệu lực|chưa được cấp quyền/.test(msgs) && okTx === 0 && !/Move abort/.test(msgs));
    H.allow.pop();
    await inspect(A.C, "C-bi-chan");
  });
  await seg("S7-admin-thu-hoi-VC", async () => {
    // v3: admin KHONG thu hoi duoc van bang cua don vi khac (chi hoi dong): thay CouncilNote, khong co nut 'Ky va thu hoi'; hoi dong thu hoi bang revoke_one.
    await spaGo(A.AD.page, "/admin?tab=van-bang"); await sleep(1000);
    await A.AD.page.getByLabel("Mã văn bằng").fill(vcIds.M);
    await A.AD.page.getByRole("button", { name: "Tra văn bằng" }).click(); await sleep(2500);
    await inspect(A.AD, "admin-tra-VC");
    const noRevoke = (await A.AD.page.getByRole("button", { name: "Ký và thu hồi", exact: true }).count()) === 0;
    const note = await A.AD.page.getByText(/Quản trị viên không thu hồi được văn bằng của đơn vị khác/).count();
    const link = await A.AD.page.locator('a[href="/council"]').count();
    rec("S7.4a", "admin tra van bang cua don vi khac: KHONG co nut 'Ky va thu hoi', co CouncilNote dan sang /council", "0 nut; co cau 'khong thu hoi duoc'; >=1 lien ket /council", `khongNut=${noRevoke}; note=${note}; lienKet=${link}`, noRevoke && note >= 1 && link >= 1);
    const L = (await H.chainLog()).log;
    const anc = L.find((l) => l.fn === "vc_anchor::anchor_batch" && l.success && l.sender === ADDR.B && String(l.args[1]) === "16");
    const idxM = String(anc.args[2]);
    const rc = await H.council.do(A.R.page, "revoke_status", [ADDR.B, idxM, "4"], { vcIds: [vcIds.M] });
    const rv = (await H.chainLog()).log.filter((l) => l.fn === "status_list::revoke_one" && l.success && l.via === "multisig" && String(l.args[1]) === idxM);
    rec("S7.4", "hoi dong thu hoi VC (chung chi ngan han cua H) qua de xuat revoke_status -> phieu -> thuc thi", "UI thuc thi; 1 revoke_one qua multisig, sender = hoi dong", `ui=${JSON.stringify(rc)}; tx=${rv.length}; sender=${rv[0]?.sender}`, rc.ok && rc.executed && rv.length === 1 && rv[0].sender === (await H.council.info()).council);
    const v = await verifyLink(browser, links.M);
    rec("S7.5", "xac minh lai VC bi hoi dong thu hoi: khong 'that', 'Hieu luc' Khong dat", "Khong dat", `${v.verdict} | ${gs(v)}`, !isThat(v) && /^Không đạt/.test(v.groups["Hiệu lực văn bằng"] ?? ""));
  });
  // ===== S7.6-S7.12: lo van bang theo dac ta MOI (03/12/2026, goi publish). Truoc day admin thu hoi lo bang 2 buoc (status_list::revoke
  // cho moi chi so roi admin_revoke_root) va S7.7 do cac tx phu. Nay: CHI ROOT thu hoi lo, MOT giao dich, hop dong tu lat moi bit;
  // admin thuong chi "Tam ngung ca lo" (status_list::suspend voi chi so lay tu danh sach chi so cua goc doc tu chuoi (v3: view get_root, khong con get_root_indices), khong phu thuoc CSDL).
  // GIA DINH GIAO DIEN (fixer theo): CredentialsTab (tab 'Van bang') sau khi tra van bang:
  //   - nut thu hoi lo ten "Ký và thu hồi cả lô" CHI hien cho root (callerIsRoot); admin thuong KHONG thay;
  //   - nut "Tạm ngưng cả lô" (khop /tạm ngưng cả lô/i, hien cho admin va root), dung o truong "Lý do (bắt buộc...)" co san; neu giao
  //     dien doi them o "Gõ lại 8 ký tự đầu" thi test cung dien; thanh cong hien "Đã tạm ngưng cả lô";
  //   - IdentitiesTab: nut "Ký và thu hồi DID" CHI hien cho root; admin thuong chi thay "Ký và khoá DID" / "Ký và mở khoá DID".
  const BATCH_OK = /Đã thu hồi cả lô|Gốc này đã bị thu hồi/;
  const rootOfKey = async (key) => {
    const L = (await H.chainLog()).log;
    const anc = L.find((l) => l.fn === "vc_anchor::anchor_batch" && l.success && String(l.args[0]).toLowerCase().replace(/^0x/, "").startsWith(String(key).toLowerCase().replace(/^0x/, "")));
    return anc ? { root: String(anc.args[0]).toLowerCase(), indices: Array.from({ length: Number(anc.args[3]) }, (_, i) => String(Number(anc.args[2]) + i)), issuer: anc.sender } : null;
  };
  const lookupT = async (who) => {
    await spaGo(who.page, "/admin?tab=van-bang"); await sleep(800);
    await who.page.getByLabel("Mã văn bằng").fill(vcIds.T);
    await who.page.getByRole("button", { name: "Tra văn bằng" }).click(); await sleep(2500);
  };
  let batchT = null; // {root, indices, issuer} cua lo chua van bang T
  await seg("S7-admin-khong-co-nut-thu-hoi-lo", async () => {
    await lookupT(A.AD);
    const txt = await body(A.AD.page);
    // Goc lo lay tu dong "Gốc Merkle" tren man hinh (hien >= 8 ky tu hex dau); goc day du suy ra tu giao dich anchor_batch tren fullnode gia.
    const key = (txt.match(/Gốc Merkle[\s\S]{0,40}?(0x[0-9a-f]{8,64})/i) ?? [])[1] ?? (txt.match(/Gõ lại 8 ký tự đầu của gốc[^(]*\(([0-9a-fx]+)\)/i) ?? [])[1];
    batchT = key ? await rootOfKey(key) : null;
    const hasRevokeBtn = await A.AD.page.getByRole("button", { name: /thu hồi cả lô/i }).count();
    const hasSuspendBtn = await A.AD.page.getByRole("button", { name: /tạm ngưng cả lô/i }).count();
    rec("S7.6", "admin THUONG tra lo cua van bang T: KHONG thay nut thu hoi lo, CO nut 'Tam ngung ca lo' (dac ta F1)",
      "0 nut /thu hoi ca lo/; >=1 nut /tam ngung ca lo/; suy ra duoc goc lo tu chuoi", `nutThuHoiLo=${hasRevokeBtn}; nutTamNgungLo=${hasSuspendBtn}; goc=${batchT?.root?.slice(0, 12) ?? "-"}`,
      hasRevokeBtn === 0 && hasSuspendBtn >= 1 && !!batchT);
    await inspect(A.AD, "admin-lo-khong-nut-thu-hoi");
  });
  await seg("S7-admin-tam-ngung-lo", async () => {
    if (!batchT) throw new Error("khong biet goc lo T (S7.6 hong)");
    await lookupT(A.AD);
    await pickReason(A.AD.page, /^Lý do \(bắt buộc/, "Quyết định quản trị");
    const kb = A.AD.page.getByLabel(/Gõ lại 8 ký tự đầu/); if (await kb.count()) await kb.fill(batchT.root.slice(2, 10));
    const before = (await txAll("root_hold::suspend_root", ADDR.AD)).length;
    const btn = A.AD.page.getByRole("button", { name: /tạm ngưng cả lô/i }).first();
    const en = await btn.isEnabled().catch(() => false);
    if (en) await btn.click();
    const ok = en && await visible(A.AD.page.getByText(/Đã tạm ngưng cả lô/i), 40000);
    const txs = (await txAll("root_hold::suspend_root", ADDR.AD)).slice(before).filter((l) => l.success);
    const hold = await H.view("root_hold::is_root_suspended", [batchT.root]);
    const bitsTouched = (await H.chainLog()).log.filter((l) => /^status_list::(suspend|revoke)/.test(l.fn) && l.sender === ADDR.AD).length;
    rec("S7.7", "admin 'Tam ngung ca lo': DUNG 1 giao dich root_hold::suspend_root(goc, ma ly do 7), khong dung bit tung chi so; is_root_suspended = true",
      "1 tx suspend_root cua AD voi goc lo T, args[1]=7; is_root_suspended[0]=true; 0 tx status_list cua AD",
      `nutBat=${en}; ui=${ok}; tx=${txs.length}; goc=${String(txs[0]?.args?.[0]).slice(0, 12)}; ma=${txs[0]?.args?.[1]}; hold=${JSON.stringify(hold)}; statusTx=${bitsTouched}`,
      en && ok && txs.length === 1 && String(txs[0].args[0]).toLowerCase() === batchT.root && Number(txs[0].args[1]) === 7 && hold[0] === true && bitsTouched === 0);
    await inspect(A.AD, "admin-tam-ngung-lo");
  });
  await seg("S7-root-thu-hoi-lo", async () => {
    if (!batchT) throw new Error("khong biet goc lo T (S7.6 hong)");
    // v3: thu hoi CA LO = de xuat revoke_root cua hoi dong (1 giao dich revoke_root qua multisig); thanh vien khong co nut ky truc tiep
    await lookupT(A.AD);
    const directBtn = await A.AD.page.getByRole("button", { name: "Ký và thu hồi cả lô" }).count();
    const rc = await H.council.do(A.R.page, "revoke_root", [batchT.root, "3"]);
    const L = (await H.chainLog()).log; const ci = await H.council.info();
    const rr = L.filter((l) => l.fn === "vc_anchor::revoke_root" && l.success && String(l.args[0]).toLowerCase() === batchT.root);
    rec("S7.8", "hoi dong thu hoi lo: DUNG MOT giao dich vc_anchor::revoke_root qua multisig (sender = hoi dong, nguoi ky = thanh vien 0); trang tra van bang khong co nut ky truc tiep",
      "0 nut truc tiep; 1 revoke_root sender=hoi dong via multisig", `nutTrucTiep=${directBtn}; ui=${JSON.stringify(rc)}; tx=${rr.length}; sender=${rr[0]?.sender === ci.council}; via=${rr[0]?.via}`,
      directBtn === 0 && rc.ok && rc.executed && rr.length === 1 && rr[0].sender === ci.council && rr[0].via === "multisig" && rr[0].by === ADDR.R);
    const gr = await H.view("vc_anchor::get_root", [batchT.root]);
    rec("S7.9", "sau khi hoi dong thu hoi lo: get_root.revoked=true; goc het bi tam ngung khong con can (revoke thang)", "get_root[6]=true", JSON.stringify(gr), gr[6] === true);
    await inspect(A.R, "council-thu-hoi-lo");
  });
  await seg("S7-admin-khong-co-nut-thu-hoi-DID", async () => {
    await spaGo(A.AD.page, "/admin?tab=danh-tinh&muc=kiem-duyet"); await sleep(800);
    const mod = (pg) => pg.locator("section").filter({ has: pg.getByRole("heading", { name: "Kiểm duyệt DID" }) }); // tab co nhieu truong 'Dia chi vi': chi lay the 'Kiem duyet DID'
    await mod(A.AD.page).getByLabel("Địa chỉ ví").fill(ADDR.H3);
    await mod(A.AD.page).getByRole("button", { name: "Tra DID" }).click(); await sleep(2000);
    const revokeBtn = await mod(A.AD.page).getByRole("button", { name: "Ký và thu hồi DID" }).count();
    const suspendBtn = await mod(A.AD.page).getByRole("button", { name: "Ký và khoá DID" }).count();
    const rootNote = await mod(A.AD.page).locator('a[href="/council"]').count();
    rec("S7.10", "v3: admin khong co nut 'Ky va thu hoi DID' (chi khoa/mo khoa); the Kiem duyet DID co loi dan sang /council (thu hoi DID di qua de xuat hoi dong)",
      "thu hoi=0, khoa>=1, lien ket /council>=1", `thuHoi=${revokeBtn}; khoa=${suspendBtn}; lienKet=${rootNote}`, revokeBtn === 0 && suspendBtn >= 1 && rootNote >= 1);
    await inspect(A.AD, "admin-DID-khong-nut-thu-hoi");
  });
  await seg("S7-gia-han-don-vi-cap", async () => {
    // Gia han don vi cap (C5/F4): root duyet don vi X co han ngan, admin AD gia han, giu nguyen mask/trang thai, han moi > han cu.
    const soon = (days) => { const d = new Date(Date.now() + days * 86400_000); const p = (n) => String(n).padStart(2, "0"); return { local: `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`, unix: Math.floor(new Date(`${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`).getTime() / 1000) }; };
    A.X = await H.newActor(browser, "X"); await H.createWallet(A.X, "P2 Issuer X"); ADDR.X = await H.myAddress(A.X.page);
    if (!(await H.registerDid(A.X))) throw new Error("DID X khong dang ky duoc");
    const e1 = soon(2), e2 = soon(30);
    // v3: don vi khong co bit uy quyen do ADMIN phe duyet (hoi dong chi can cho bit 32)
    await H.relogin(A.AD);
    await spaGo(A.AD.page, "/admin?tab=cap-bang&muc=phe-duyet");
    await A.AD.page.getByLabel(/Địa chỉ ví đơn vị/).fill(ADDR.X);
    await A.AD.page.getByLabel(/Hạn uỷ quyền/).fill(e1.local);
    await A.AD.page.getByLabel("Tên đơn vị").fill("Viện Trần Nhân Tông (đơn vị cấp ngắn hạn)"); // 116 (A1)
    await A.AD.page.getByRole("button", { name: "Ký và phê duyệt" }).click();
    const ap = await visible(A.AD.page.getByText("Đã phê duyệt đơn vị cấp bằng"), 40000);
    const i0 = await H.view("authority::get_role", [ADDR.X]); await spaGo(A.AD.page, "/admin?tab=cap-bang"); await sleep(1500);
    const btn = A.AD.page.getByRole("button", { name: "Gia hạn của P2 Issuer X" });
    const has = await btn.count();
    if (has) { await btn.click(); await sleep(500); }
    await A.AD.page.getByLabel(/Hạn mới/).fill(e2.local).catch(() => {});
    await A.AD.page.getByRole("button", { name: "Ký và gia hạn" }).click().catch(() => {});
    const ok = await visible(A.AD.page.getByText(/Đã gia hạn đơn vị cấp/), 40000);
    const i1 = await H.view("authority::get_role", [ADDR.X]);
    const n = (await txAll("authority::renew_issuer", ADDR.AD)).filter((l) => l.success).length;
    rec("S7.11", "admin gia han don vi cap X (han 2 ngay -> 30 ngay): 1 giao dich renew_issuer; han moi dung; mask va trang thai giu nguyen",
      "nut 'Gia han cua P2 Issuer X'; UI 'Da gia han don vi cap'; get_role (v3, thay get_info): han = e2, mask khong doi, status 1; 1 renew_issuer thanh cong",
      `nut=${has}; ui=${ok}; han ${i0[0]?.expires_at} -> ${i1[0]?.expires_at} (mong ${e2.unix}); mask ${i0[0]?.vc_type_mask} -> ${i1[0]?.vc_type_mask}; status ${i0[0]?.status} -> ${i1[0]?.status}; tx=${n}; duyet=${ap}`,
      ap && has === 1 && ok && n === 1 && String(i1[0]?.expires_at) === String(e2.unix) && i1[0]?.vc_type_mask === i0[0]?.vc_type_mask && i1[0]?.status === 1 && Number(i1[0]?.expires_at) > Number(i0[0]?.expires_at));
    await inspect(A.AD, "admin-gia-han");
  });

  // ======================= S8 loi bat buoc =======================
  await seg("S8-byte-ky-sai-W01", async () => {
    await spaGo(A.H.page, "/account"); await sleep(1000);
    await ctl({ badEncode: true });
    const before = (await txAll("did_registry::suspend_own_did", ADDR.H)).length;
    await A.H.page.getByRole("button", { name: "Ký và khoá DID của tôi" }).click(); await sleep(5000);
    const t = (await A.H.page.locator("[role=alert], .text-son").allInnerTexts()).join(" | ").replace(/\s+/g, " ");
    await ctl({ badEncode: false });
    const after = (await txAll("did_registry::suspend_own_did", ADDR.H)).length;
    rec("S8.1", "fullnode tra byte encode_submission SAI (W-01): vi tu choi ky, khong co giao dich nao", "thong diep 'KHONG khop ... tu choi ky'; 0 giao dich suspend_own_did moi", `msg="${t.slice(0, 200)}"; tx ${before}->${after}`, /không khớp/i.test(t) && /từ chối ký/.test(t) && before === after);
    await inspect(A.H, "W01-tu-choi-ky");
  });
  await seg("S8-backend-502", async () => {
    // Dung H (holder, vai tro khong doi): B da bi admin tam ngung o S7 nen vai tro that cua B la "Tai khoan" - khong dung de thu 502.
    await spaGo(A.H.page, "/holder");
    await A.H.page.reload(); await sleep(3500);
    const tOk = await body(A.H.page);
    rec("S8.2a", "F5 tren /holder (backend tot): trang hien binh thuong", "co 'Van bang cua toi'", `url=${new URL(A.H.page.url()).pathname}`, /Văn bằng của tôi/.test(tOk));
    await A.H.page.route("**/api/**", (r) => r.fulfill({ status: 502, contentType: "application/json", body: JSON.stringify({ error: "Bad Gateway" }) }));
    H.allow.push({ re: /^http502|console\.error \[H\].*502/, why: "S8: 502 co chu y (page.route)" });
    await A.H.page.reload(); await sleep(5000);
    const t = await body(A.H.page); const hasMsg = /máy chủ|kết nối|thử lại|không tải|không đọc|tạm thời|gián đoạn|Bad Gateway|lỗi/i.test(t);
    const wrongRole = /không dành cho vai trò/.test(t);
    await inspect(A.H, "backend-502", { noMobile: true });
    rec("S8.2", "backend tra 502 cho moi /api: trang KHONG trang, co thong bao ve loi may chu/ket noi, khong bao sai vai tro", "noi dung > 80 ky tu; thong bao loi may chu; khong 'khong danh cho vai tro'", `kyTu=${t.replace(/\s/g, "").length}; url=${new URL(A.H.page.url()).pathname}; thongBaoLoi=${hasMsg}; baoSaiVaiTro=${wrongRole}; "${t.replace(/\s+/g, " ").slice(0, 140)}"`, t.replace(/\s/g, "").length > 80 && hasMsg && !wrongRole);
    await A.H.page.unroute("**/api/**"); H.allow.pop();
  });
  await seg("S8-429-dang-nhap", async () => {
    if (!GO2) { rec("S8.3", "429 dang nhap (backend Go thu hai AUTH_RATE_LIMIT_PER_MIN thap)", "chay duoc", "KHONG CHAY: run.sh khong bat backend thu hai (GO2_BASE rong)", false); return; }
    H.allow.push({ re: /^http429|console\.error/, why: "S8: 429 co chu y" });
    const E = await H.newActor(browser, "E", { reroute: (u) => (u.port === "4181" && /\/api\/auth\//.test(u.pathname) ? GO2 + u.pathname.replace(/^\/api/, "") + u.search : null) });
    await H.createWallet(E, "P2 Rate");
    let got429 = ""; let n = 0;
    for (; n < 8 && !got429; n++) {
      await E.page.getByRole("button", { name: "Khoá ví" }).first().click(); await sleep(300);
      await E.page.goto(UI + "/wallet"); await E.page.getByLabel("Mật khẩu ví").fill(PASS);
      await E.page.getByRole("button", { name: "Mở ví", exact: true }).click(); await sleep(2500);
      const al = (await E.page.locator("[role=alert]").allInnerTexts()).join(" | ").replace(/\s+/g, " ");
      if (al && !/mật khẩu không đúng/i.test(al)) got429 = al;
    }
    await inspect(E, "429", { noMobile: true });
    rec("S8.3", "dang nhap lien tuc vuot han muc (backend thu hai, 3 lan/phut): UI bao ro, khong ket nut", "Alert tieng Viet noi qua nhieu yeu cau/doi", `sauLan=${n}; msg="${got429.slice(0, 200)}"`, !!got429 && /quá nhiều|thử lại|chờ|giới hạn/i.test(got429) && !/429|Too Many/i.test(got429));
    H.allow.pop();
    await E.ctx.close();
  });
} catch (e) { rec("FATAL", "pha 2 bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); }
finally {
  // tong hop
  H.step = "tong-hop";
  const ext = H.findings.filter((f) => ["CHAM-CHUOI-THAT", "REQUEST-RA-NGOAI"].includes(f.kind));
  rec("X2.1", "khong request nao toi movementnetwork.xyz | aptoslabs.com / ngoai localhost", "0", ext.length ? ext.map((f) => f.text).join(" ; ") : "0", ext.length === 0);
  const js = H.findings.filter((f) => ["console.error", "pageerror", "requestfailed"].includes(f.kind));
  rec("X2.2", "khong co console.error/pageerror/requestfailed ngoai cac loi co chu y", "0", js.length ? js.map((f) => f.text).join(" ; ") : "0", js.length === 0);
  const http = H.findings.filter((f) => /^http\d/.test(f.kind));
  rec("X2.3", "khong co HTTP >=400 bat ngo", "0", http.length ? http.map((f) => f.kind + " " + f.text).join(" ; ") : "0", http.length === 0);
  const ovf = H.mobile.filter((m) => m.px > 0);
  rec("X2.4", `khong cuon ngang o 390x844 (${H.mobile.length} trang da vao)`, "0 trang", ovf.length ? ovf.map((m) => `${m.who}:${m.url}+${m.px}px`).join(" ; ") : "0", ovf.length === 0);
  const tx = H.findings.filter((f) => ["van-ban-loi", "nut-ket-disabled", "trang-trang"].includes(f.kind));
  rec("X2.5", "khong lo van ban loi tho / nut ket disabled / trang trang", "0", tx.length ? tx.map((f) => f.kind + ": " + f.text).join(" ; ") : "0", tx.length === 0);
  const final = await H.chainLog().catch(() => null);
  H.report({ mockUnsupported: final?.unsupported ?? null, txLog: final?.log ?? null });
  await browser.close();
  process.exitCode = 0;
}
function CHAIN_URL(p) { return (process.env.CHAIN_BASE ?? "http://127.0.0.1:4189") + p; }
