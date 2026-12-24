// PHA "yc": yeu cau xac minh tren trinh duyet that (docs/KE-HOACH-2026-12-12.md muc 2.A). Tu gieo tien de; chay rieng:
//   PHASES=yc ./tests/e2e-ui/run.sh      -> out/report-phaseyc.json
import { fillRecipientRow, chromium, createHarness, findChrome, UI, sleep, acceptPending, openPassed, PASS } from "./lib.mjs";
import { DB, ROOT_MNEMONIC } from "../fakes/config.mjs";
import { randomBytes } from "node:crypto";
import { sqlTest } from "../lib/seed.mjs";

const H = createHarness("yc");
const { rec, visible, body, spaGo } = H;
const seg = async (name, fn) => { H.step = name; try { await fn(); } catch (e) { rec("SEG-" + name, "doan kich ban bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); } };
const A = {}, ADDR = {}, did = (a) => `did:vnu:${a}`;
const B_NAME = "Trường Đại học Công nghệ (kiểm thử yêu cầu)", NOTE = "Hồ sơ tuyển dụng đợt 2";
const wire = []; // moi yeu cau toi /api/vp-requests cua moi ben
const fromAnswerPage = []; // moi yeu cau toi dich vu GUI TU trang /request, tru /auth/*
const watchWire = async (a) => {
  a.page.on("request", (r) => {
    const u = new URL(r.url());
    if (r.method() === "POST" && u.pathname.includes("/vp-requests")) wire.push({ who: a.who, path: u.pathname, auth: !!r.headers().authorization, body: r.postData() ?? "" });
  });
  // Trang nao goi: ghi NGAY luc goi fetch. Su kien "request" den tre hon, luc do URL co the da sang trang khac.
  await a.page.exposeFunction("__ghiGoi", (from, method, url, auth) => {
    const u = new URL(url);
    if (from === "/request" && u.port === "4181" && !u.pathname.startsWith("/api/auth/")) fromAnswerPage.push({ what: `${a.who} ${method} ${u.pathname.replace(/0x[0-9a-f]{64}/, "0x<dc>")}`, auth });
  });
  const hook = () => {
    const real = window.fetch;
    window.fetch = (u, o = {}) => { window.__ghiGoi(location.pathname, o.method ?? "GET", new URL(String(u?.url ?? u), location.href).href, new Headers(o.headers).has("authorization")); return real(u, o); };
  };
  await a.page.addInitScript(hook); await a.page.evaluate(hook);
};
const linkOf = async (p) => { const l = p.getByLabel("Liên kết yêu cầu xác minh"); await l.waitFor({ timeout: 20000 }); return l.inputValue(); };
const pendingKeys = (p) => p.evaluate(() => Object.keys(sessionStorage).filter((k) => k.startsWith("vnu-vp-request:")).length);
const createReq = async (a, { types = [], fields = [], note, ttl, minClass } = {}) => {
  await spaGo(a.page, "/verifier");
  if (minClass) { // v2: dieu kien "xep loai tu <muc> tro len" (Them dieu kien -> Truong = xep loai -> Muc toi thieu)
    await a.page.getByRole("button", { name: "Thêm điều kiện" }).click();
    await a.page.locator("#vpr-c-a0").selectOption({ label: minClass });
  }
  for (const t of types) await a.page.getByLabel(t, { exact: true }).check();
  if (fields.length) await a.page.locator("summary", { hasText: "Thuộc tính muốn xem" }).click();
  for (const f of fields) await a.page.getByLabel(f, { exact: true }).check();
  if (note) await a.page.getByLabel(/^Lời nhắn/).fill(note);
  if (ttl) await a.page.locator("#vpr-ttl").selectOption(String(ttl));
  await a.page.getByRole("button", { name: "Tạo yêu cầu" }).click();
  return linkOf(a.page);
};
const sendBtn = (p) => p.getByRole("button", { name: /^Ký và gửi/ });
/** Mo lien ket trong tab da mo vi (dieu huong trong ung dung, khong tai lai). */
const openReq = async (a, link) => { await spaGo(a.page, "/holder"); await spaGo(a.page, link.replace(UI, "")); await visible(a.page.getByText("Ai đang hỏi"), 15000); };

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
try {
  await seg("Y0-tien-de", async () => {
    for (const k of ["B", "H", "V"]) { A[k] = await H.newActor(browser, k); await H.createWallet(A[k], `YC ${k}`); ADDR[k] = await H.myAddress(A[k].page); await watchWire(A[k]); }
    for (const k of ["B", "H"]) if (!(await H.registerDid(A[k]))) throw new Error(`DID ${k}`);
    // v3: goc la hoi dong 2/3 => thanh vien 0 de xuat grant_admin (thanh vien 1 bo phieu qua fake) cho quan tri vien AD; AD phe duyet B (mask khong co bit uy quyen)
    A.R = await H.newActor(browser, "R"); await H.restoreWallet(A.R, ROOT_MNEMONIC.split(" "));
    A.AD = await H.newActor(browser, "AD"); await H.createWallet(A.AD, "YC Admin"); ADDR.AD = await H.myAddress(A.AD.page);
    if (!(await H.registerDid(A.AD))) throw new Error("DID AD");
    const gr = await H.council.do(A.R.page, "grant_admin", [ADDR.AD]); if (!gr.executed) throw new Error("hoi dong khong cap duoc admin: " + JSON.stringify(gr));
    await H.relogin(A.AD);
    A.R = A.AD; // doan sau dung A.R de ky phe duyet: nay la admin AD
    await spaGo(A.R.page, "/admin?tab=cap-bang&muc=phe-duyet");
    await A.R.page.getByLabel(/Địa chỉ ví đơn vị/).fill(ADDR.B); await A.R.page.getByLabel(/Bảng điểm/).check();
    await A.R.page.getByLabel("Tên đơn vị").fill(B_NAME); await A.R.page.getByRole("button", { name: "Ký và phê duyệt" }).click();
    if (!(await visible(A.R.page.getByText("Đã phê duyệt đơn vị cấp bằng"), 40000))) throw new Error("khong duyet duoc B");
    await H.relogin(A.B);
    for (const [bit, kind] of [[1, "degree"], [8, "transcript"]]) {
      await spaGo(A.B.page, "/issuer"); await A.B.page.getByRole("tab", { name: /Cấp văn bằng mới/ }).click(); await sleep(500);
      await A.B.page.locator("#vt").selectOption(String(bit));
      await fillRecipientRow(A.B.page, 0, kind, ADDR.H, "Nguyễn Văn Yêu Cầu");
      await A.B.page.getByRole("button", { name: /^Ký và cấp \d+ văn bằng$/ }).click();
      if (!(await visible(A.B.page.getByText(/^Đã cấp \d+ văn bằng$/), 60000))) throw new Error("khong cap duoc " + kind);
      await sleep(500);
    }
    await spaGo(A.H.page, "/holder"); await sleep(1500);
    await visible(A.H.page.getByText(/^Văn bằng chờ nhận \(2\)/), 30000); await acceptPending(A.H.page); await sleep(1500);
    const n = ((await body(A.H.page)).match(/(\d+) văn bằng trong két/) ?? [])[1];
    rec("Y0", "gieo: B duoc duyet, cap bang cu nhan + bang diem cho H, H nhan vao ket", "2 van bang trong ket", n, n === "2");
  });

  let link = "";
  await seg("Y1-tao-yeu-cau", async () => {
    link = await createReq(A.V, { types: ["Bằng cử nhân"], fields: ["Họ và tên", "Xếp loại"], note: NOTE });
    const t = await body(A.V.page);
    rec("Y1", "V tao yeu cau: lien ket /request#r=, ma QR, dem nguoc, DID cua V", "du bon thu", link.slice(0, 60),
      link.startsWith(`${UI}/request#r=2.`) && (await visible(A.V.page.getByAltText("Mã QR của yêu cầu xác minh"))) && /Còn \d+:\d\d/.test(t) && t.includes(did(ADDR.V)));
    await H.inspect(A.V, "cho-tra-loi");
    await A.V.page.reload(); const again = await linkOf(A.V.page);
    rec("Y1b", "V tai lai trang (F5): van cho dung yeu cau cu", "cung lien ket", again === link, again === link);
  });

  await seg("Y2-mo-vi-roi-quay-lai", async () => {
    const p = A.H.page;
    await p.getByRole("button", { name: "Khoá ví" }).first().click(); await sleep(500);
    await p.goto("about:blank"); await p.goto(link);
    await visible(p.getByText("Không xác định được bên hỏi là ai"), 20000);
    const t = await body(p);
    rec("Y2", "H chua mo vi van thay ai hoi (DID day du + canh bao khong ro la ai) va hoi gi", "DID V, canh bao, loai, loi nhan; khong co nut gui",
      t.replace(/\s+/g, " ").slice(0, 160), t.includes(did(ADDR.V)) && /Không xác định được bên hỏi/.test(t) && /chưa đăng ký/.test(t) && /Bằng cử nhân/.test(t) && t.includes(NOTE) && (await sendBtn(p).count()) === 0);
    await H.inspect(A.H, "yeu-cau-chua-mo-vi");
    await p.getByRole("link", { name: "Mở hoặc tạo ví" }).click();
    await p.getByLabel("Mật khẩu ví").fill(PASS); await p.getByRole("button", { name: "Mở ví", exact: true }).click();
    await p.waitForURL(/\/request#r=/, { timeout: 20000 });
    rec("Y2b", "mo vi xong quay lai DUNG yeu cau", "cung URL", p.url() === link, p.url() === link);
  });

  await seg("Y3-chon-va-gui", async () => {
    const p = A.H.page;
    const cb = p.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox");
    await cb.waitFor({ timeout: 20000 }); for (let i = 0; i < 60 && !(await cb.isEnabled()); i++) await sleep(500);
    const items = await p.locator("section", { hasText: "Chọn văn bằng để gửi" }).locator("li").allInnerTexts();
    await cb.check();
    const preview = p.getByRole("group", { name: /^Bên nhận sẽ thấy/ }); await preview.waitFor({ timeout: 20000 });
    const pv = (await preview.innerText()).replace(/\s+/g, " ");
    // Dac ta doi 24/12/2026: bang cu nhan co 8 thuoc tinh + 4 muc khang dinh xep loai = 12 muc, hoi 2 => 10 khong duoc tiet lo.
    rec("Y3a", "tich san DUNG phan duoc hoi (ho ten, xep loai); xem truoc khong co ma SV, nganh", "co 'Nguyễn Văn Yêu Cầu', 'Giỏi'; '10 thuộc tính không được tiết lộ'; khong '21020123'", pv.slice(0, 200),
      /Nguyễn Văn Yêu Cầu/.test(pv) && /Giỏi/.test(pv) && /\b10 thuộc tính không được tiết lộ/.test(pv) && !/21020123|Công nghệ thông tin/.test(pv));
    const locked = await sendBtn(p).isDisabled();
    await p.getByLabel("Tôi đã đối chiếu DID ở trên với bên đang hỏi tôi.").check();
    rec("Y3", "chi hien dung loai duoc hoi; chua xac nhan DID thi chua gui duoc", "1 muc 'Bằng cử nhân'; nut tat roi bat", `${items.length} muc; tat=${locked}; bat=${await sendBtn(p).isEnabled()}`,
      items.length === 1 && /Bằng cử nhân/.test(items[0]) && locked && (await sendBtn(p).isEnabled()));
    await H.inspect(A.H, "chon-van-bang");
    await sendBtn(p).click();
    rec("Y3b", "gui xong bao ro", "'Đã gửi trả lời'", "", await visible(p.getByText("Đã gửi trả lời"), 20000));
    await H.inspect(A.H, "da-gui");
  });

  await seg("Y4-ben-hoi-tu-nhan", async () => {
    const p = A.V.page;
    const ok = await visible(p.locator("h2").filter({ hasText: /^Văn bằng thật$/ }), 60000);
    await openPassed(p); const t = await body(p);
    rec("Y4", "V tu nhan tra loi va hien bao cao xac minh san co", "'Văn bằng thật', 'Đáp ứng đủ yêu cầu', ten don vi cap, ho ten, xep loai; khong ma SV, nganh", `${ok}; ${t.replace(/\s+/g, " ").slice(0, 200)}`,
      ok && /Đáp ứng đủ yêu cầu/.test(t) && t.includes(B_NAME) && /Nguyễn Văn Yêu Cầu/.test(t) && /Giỏi/.test(t) && !/21020123|Công nghệ thông tin/.test(t));
    await H.inspect(A.V, "bao-cao");
    rec("Y4b", "khoa tam va bi mat doc bi xoa khoi thiet bi sau khi xong", "0 khoa", await pendingKeys(p), (await pendingKeys(p)) === 0);
  });

  await seg("Y5-tra-loi-lan-hai", async () => {
    H.allow.push({ re: /http404 .*\/vp-requests\/[^/]+\/answer/, why: "Y5 nop lai yeu cau da doc xong" });
    const p = A.H.page;
    await openReq(A.H, link);
    const cb = p.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox"); await cb.waitFor({ timeout: 20000 });
    for (let i = 0; i < 60 && !(await cb.isEnabled()); i++) await sleep(500);
    await cb.check(); await p.getByLabel(/Tôi đã đối chiếu DID/).check(); await sendBtn(p).click();
    rec("Y5", "nop lai cho yeu cau da xong: bi tu choi, bao ro", "'trả lời đã được đọc'", "", await visible(p.getByText(/Yêu cầu không tồn tại hoặc trả lời đã được đọc/), 20000));
  });

  await seg("Y6-yeu-cau-bi-sua", async () => {
    const p = A.H.page, parts = link.split(".");
    const id = parts.findIndex((x) => /^[A-Za-z0-9_-]{22}$/.test(x)); parts[id + 1] = (parts[id + 1][0] === "A" ? "B" : "A") + parts[id + 1].slice(1); // nonce
    await spaGo(p, "/holder"); await spaGo(p, parts.join(".").replace(UI, ""));
    const seen = await visible(p.getByText(/Chữ ký của yêu cầu không đúng/), 10000);
    rec("Y6", "sua mot ky tu cua ma mot lan trong lien ket: khong cho tra loi", "bao chu ky sai, khong co nut gui", `${seen}; nut=${await sendBtn(p).count()}`, seen && (await sendBtn(p).count()) === 0);
    await spaGo(p, "/request#r=2.hong"); rec("Y6b", "ma hong (dang v2): bao khong doc duoc", "thong bao tieng Viet", "", await visible(p.getByText(/không phải yêu cầu xác minh hợp lệ/), 10000));
  });

  await seg("Y7-quet-QR-don-vi-co-ten", async () => {
    await createReq(A.B);
    const src = await A.B.page.getByAltText("Mã QR của yêu cầu xác minh").getAttribute("src");
    const p = A.H.page;
    await spaGo(p, "/holder"); await p.getByRole("link", { name: "Trả lời yêu cầu xác minh" }).click();
    await p.getByRole("button", { name: "Quét mã QR" }).click();
    await p.locator("#qr-scan-file").setInputFiles({ name: "yc.png", mimeType: "image/png", buffer: Buffer.from(src.split(",")[1], "base64") });
    const named = await visible(p.getByText(B_NAME), 20000); await sleep(1500);
    const t = await body(p);
    rec("Y7", "quet anh QR cua don vi duoc phe duyet: hien ten da kiem, khong bat doi chieu DID tay", "ten B; khong canh bao", `${named}`, named && !/Không xác định được bên hỏi/.test(t) && (await p.getByLabel(/Tôi đã đối chiếu DID/).count()) === 0);
    await H.inspect(A.H, "don-vi-co-ten");
    await A.B.page.getByRole("button", { name: "Huỷ yêu cầu" }).click();
    rec("Y7b", "B huy: khoa bi xoa khoi thiet bi, quay ve bieu mau", "0 khoa", await pendingKeys(A.B.page), (await pendingKeys(A.B.page)) === 0 && (await visible(A.B.page.getByRole("button", { name: "Tạo yêu cầu" }))));
  });

  // Tra loi dung NGOAI giao dien: vi cua H ky dung ban trinh bay cho dung yeu cau nhung gui bang diem thay cho bang cu nhan.
  await seg("Y9-sai-loai-dung-ngoai-giao-dien", async () => {
    const l = await createReq(A.V, { types: ["Bằng cử nhân"] });
    const sent = await A.H.page.evaluate(async ({ l, pass }) => {
      const at = (m) => import(`/src/lib/${m}.ts`);
      const [W, VT, VS, AN, RQ, API] = await Promise.all(["wallet", "vault", "vcStore", "vpAnswer", "vpRequest", "api"].map(at));
      const wallet = await W.unlockWallet((await W.listKeystores())[0].address, pass);
      const rec = (await VT.openVault(wallet).list("holder")).find((r) => r.meta.vcType === 8);
      const { plain } = await VS.openRecord(rec, wallet), signed = RQ.decodeRequest(RQ.parseRequestLink(l));
      const e = await API.api.getAnonymous(`/entities/by-address/${rec.meta.issuerAddress}`);
      const payload = AN.buildAnswer(wallet, [{ vcId: rec.vcId, plain, meta: rec.meta }], new Map([[rec.meta.issuerAddress, e.public_key_hex]]), signed);
      await API.api.postAnonymous(`/vp-requests/${signed.req.id}/answer`, { blob: await RQ.sealAnswer(payload, signed.req) });
      return rec.meta.vcType;
    }, { l, pass: PASS });
    const p = A.V.page, ok = await visible(p.locator("h2").filter({ hasText: /^Văn bằng thật$/ }), 60000), t = await body(p);
    rec("Y9", "gui bang diem that cho yeu cau bang cu nhan: KHONG co dong xanh, neu dung thieu va sai loai; ket luan that cua van bang giu nguyen",
      "'Văn bằng thật'; 'Chưa đáp ứng đủ yêu cầu'; 'Thiếu loại văn bằng: Bằng cử nhân'; '1 văn bằng không thuộc loại đã hỏi'", `loai=${sent}; that=${ok}; ${t.replace(/\s+/g, " ").match(/Đối chiếu với yêu cầu.{0,200}/)?.[0]}`,
      sent === 8 && ok && /Chưa đáp ứng đủ yêu cầu/.test(t) && /Thiếu loại văn bằng: Bằng cử nhân\./.test(t) && /1 văn bằng không thuộc loại đã hỏi/.test(t) && !/Đáp ứng đủ yêu cầu|Trả lời đúng yêu cầu/.test(t));
    await H.inspect(A.V, "sai-loai");
  });

  await seg("Y10-gui-thieu", async () => {
    const l = await createReq(A.V, { types: ["Bằng cử nhân", "Bảng điểm"], fields: ["Họ và tên", "Xếp loại"] });
    const p = A.H.page; await openReq(A.H, l);
    const list = p.locator("section", { hasText: "Chọn văn bằng để gửi" });
    const cb = list.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox"); await cb.waitFor({ timeout: 20000 });
    for (let i = 0; i < 60 && !(await cb.isEnabled()); i++) await sleep(500);
    await cb.check(); const xl = list.getByRole("checkbox", { name: /^Xếp loại(?! từ)/ }); await xl.waitFor({ timeout: 20000 }); await xl.uncheck();
    await p.getByLabel(/Tôi đã đối chiếu DID/).check();
    const t = (await body(p)).replace(/\s+/g, " ");
    rec("Y10", "nguoi hoc thay cau 'can du moi loai' va phan con thieu truoc khi gui; van gui duoc", "'Cần đủ mỗi loại'; 'Chưa có loại văn bằng: Bảng điểm'; 'Chưa đưa thuộc tính: Xếp loại'; nut bat", t.match(/Trả lời còn thiếu.{0,160}/)?.[0],
      /Cần đủ mỗi loại ít nhất một văn bằng/.test(t) && /Chưa có loại văn bằng: Bảng điểm\./.test(t) && /Chưa đưa thuộc tính: Xếp loại\./.test(t) && (await sendBtn(p).isEnabled()));
    await H.inspect(A.H, "gui-thieu"); await sendBtn(p).click();
    const v = A.V.page, ok = await visible(v.locator("h2").filter({ hasText: /^Văn bằng thật$/ }), 60000), r = (await body(v)).replace(/\s+/g, " ");
    rec("Y10b", "ben hoi thay dung phan thieu, khong co dong xanh", "'Thiếu loại văn bằng: Bảng điểm'; 'Người học không đưa: Xếp loại'", r.match(/Đối chiếu với yêu cầu.{0,240}/)?.[0],
      ok && /Thiếu loại văn bằng: Bảng điểm\./.test(r) && /Người học không đưa: Xếp loại\./.test(r) && !/Đáp ứng đủ yêu cầu/.test(r));
  });

  // ---------- B1 / C2 buoc 1 (24/12/2026): dieu kien GPA. Bang diem cua H ghi GPA 3.42 (fillRecipientRow). ----------
  const gpaRound = async (mark) => {
    const v = A.V.page, p = A.H.page;
    await spaGo(v, "/verifier");
    await v.getByRole("button", { name: "Thêm điều kiện" }).click();
    await v.locator("#vpr-c-f0").selectOption("gpa"); await v.locator("#vpr-c-a0").fill(mark);
    await v.getByLabel("Bảng điểm", { exact: true }).check();
    await v.getByRole("button", { name: "Tạo yêu cầu" }).click();
    await openReq(A.H, await linkOf(v));
    await p.locator("li", { hasText: "Bảng điểm" }).getByRole("checkbox").check({ timeout: 40000 }); // check() tu cho o bat
    const preview = p.getByRole("group", { name: /^Bên nhận sẽ thấy/ }); await preview.waitFor({ timeout: 20000 });
    await visible(p.getByText(/Chỉ chứng minh GPA từ/), 10000);
    const holder = (await body(p)).replace(/\s+/g, " "), pv = (await preview.innerText()).replace(/\s+/g, " ");
    await p.getByLabel(/Tôi đã đối chiếu DID/).check(); await sendBtn(p).click();
    const sent = await visible(p.getByText("Đã gửi trả lời"), 30000);
    const ok = await visible(v.locator("h2").filter({ hasText: /^Văn bằng thật$/ }), 60000);
    await openPassed(v);
    return { holder, pv, sent, ok, asker: (await body(v)).replace(/\s+/g, " ") };
  };
  const noScore = (t) => !/3\.42|3,42/.test(t);
  await seg("Y23-gpa-bang-chung", async () => {
    const r = await gpaRound("3,07");
    rec("Y23a", "nguoi hoc: hoi 'GPA tu 3,07' thi vi chi chung minh, khong chon diem", "'Chỉ chứng minh GPA từ 3,07, không gửi điểm.' + nhan 'Thử nghiệm'; xem truoc khong co 3.42", r.pv.slice(0, 200),
      /Chỉ chứng minh GPA từ 3,07, không gửi điểm\./.test(r.holder) && /Thử nghiệm/.test(r.holder) && noScore(r.pv));
    rec("Y23", "ben hoi: dap ung du, bang chung da kiem, KHONG thay diem", "'Đáp ứng đủ yêu cầu'; 'bằng chứng GPA từ 3,07 mà không gửi điểm'; khong 3.42", `gui=${r.sent} that=${r.ok}; ${r.asker.match(/Đối chiếu với yêu cầu.{0,200}/)?.[0]}`,
      r.sent && r.ok && /Đáp ứng đủ yêu cầu/.test(r.asker) && /bằng chứng GPA từ 3,07 mà không gửi điểm/.test(r.asker) && noScore(r.asker));
    await H.inspect(A.V, "gpa-bang-chung");
  });
  await seg("Y24-gpa-moc-ky-san", async () => {
    const r = await gpaRound("3,2");
    rec("Y24", "moc ky san 3,20: dap bang muc khang dinh, khong bang chung, khong diem", "'Đáp ứng đủ yêu cầu'; 'GPA từ 3,20 trở lên'; khong 3.42; khong cau bang chung", `gui=${r.sent} that=${r.ok}; ${r.asker.match(/Đối chiếu với yêu cầu.{0,200}/)?.[0]}`,
      /Chỉ chứng minh GPA từ 3,20, không gửi điểm\./.test(r.holder) && !/Thử nghiệm/.test(r.holder) && noScore(r.pv) && r.sent && r.ok
      && /Đáp ứng đủ yêu cầu/.test(r.asker) && /GPA từ 3,20 trở lên/.test(r.asker) && !/bằng chứng GPA/.test(r.asker) && noScore(r.asker));
    await H.inspect(A.V, "gpa-moc-ky-san");
  });

  // ---------- Vong sua 12/12: dong ho lech, tab an, vi tu khoa, huy giua chung, F5, tra loi rac ----------
  /** Dong ho may lech (chi Date.now cua trang). */
  const skew = (a, ms) => a.page.evaluate((x) => { window.__realNow ??= Date.now.bind(Date); Date.now = () => window.__realNow() + x; }, ms);
  const unlock = async (a) => { await a.page.getByLabel("Mật khẩu ví").fill(PASS); await a.page.getByRole("button", { name: "Mở ví", exact: true }).click(); await a.page.waitForURL((u) => u.pathname !== "/wallet", { timeout: 20000 }); };
  const setHidden = (a, on) => a.page.evaluate((h) => { Object.defineProperty(document, "hidden", { configurable: true, get: () => h }); Object.defineProperty(document, "visibilityState", { configurable: true, get: () => (h ? "hidden" : "visible") }); document.dispatchEvent(new Event("visibilitychange")); }, on);
  const idOf = (l) => l.split("#r=")[1].split(".")[1];
  const expireOnServer = (l) => sqlTest(`UPDATE vp_requests SET expires_at = now() - interval '1 second' WHERE id = '${idOf(l)}'`, DB);
  const reads = (l) => wire.filter((w) => w.path.endsWith(`/${idOf(l)}/read`)).length;
  const pickAndSend = async (l) => {
    const p = A.H.page;
    await openReq(A.H, l);
    const cb = p.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox"); await cb.waitFor({ timeout: 20000 });
    for (let i = 0; i < 60 && !(await cb.isEnabled()); i++) await sleep(500);
    await cb.check(); await p.getByLabel(/Tôi đã đối chiếu DID/).check(); await sendBtn(p).click();
    return visible(p.getByText("Đã gửi trả lời"), 20000);
  };
  const goodReport = async (ms = 40000) => (await visible(A.V.page.locator("h2").filter({ hasText: /^Văn bằng thật$/ }), ms)) && !/Không trả lời đúng yêu cầu/.test(await body(A.V.page));
  const newReq = (o) => createReq(A.V, { types: ["Bằng cử nhân"], ...o });

  await seg("Y11-tab-an-qua-han", async () => {
    const l = await newReq(); await sleep(4000);
    await setHidden(A.V, true); await sleep(1000); const r0 = reads(l);
    await sleep(34000); const r1 = reads(l);
    rec("Y11", "tab an: van hoi nhung thua (~30 giay mot lan)", "1-2 luot trong 34 giay", r1 - r0, r1 - r0 >= 1 && r1 - r0 <= 2);
    const sent = await pickAndSend(l); expireOnServer(l);
    await setHidden(A.V, false);
    rec("Y11b", "tra loi nop dung han, ben hoi quay lai sau han (trong an han): van nhan duoc va dat", "'Văn bằng thật'", `gui=${sent}`, sent && (await goodReport()));
  });

  await seg("Y12-dong-ho-lech", async () => {
    await spaGo(A.V.page, "/holder"); await spaGo(A.H.page, "/holder");
    // Nhay 20 phut cung lam vi tu khoa (qua 15 phut khong thao tac): mo lai duoi dong ho lech.
    for (const k of ["V", "H"]) { await skew(A[k], 20 * 60_000); await unlock(A[k]); }
    const l = await newReq({ ttl: 300 }); const t = (await body(A.V.page)).match(/Còn (\d+):/)?.[1];
    rec("Y12", "may ben hoi nhanh 20 phut, yeu cau 5 phut: dem nguoc theo gio may chu", "Còn 4: hoac 5:", t, t === "4" || t === "5");
    await openReq(A.H, l); const warned = await visible(A.H.page.getByText(/Theo đồng hồ của máy này/), 10000);
    const sent = await pickAndSend(l);
    rec("Y12b", "may nguoi hoc nhanh 20 phut: chi canh bao, van gui duoc; ben hoi nhan va dat", "canh bao; da gui; 'Văn bằng thật'", `canhBao=${warned} gui=${sent}`, warned && sent && (await goodReport()));
    await skew(A.V, 0); await skew(A.H, 0);
  });

  await seg("Y13-vi-tu-khoa", async () => {
    const p = A.V.page, l = await newReq({ ttl: 3600 });
    await skew(A.V, 16 * 60_000); // qua 15 phut khong thao tac
    const locked = await visible(p.getByLabel("Mật khẩu ví"), 15000);
    const raw = await p.evaluate(() => Object.entries(sessionStorage).filter(([k]) => k.startsWith("vnu-vp-request:")).map(([, v]) => v).join());
    const sent = await pickAndSend(l);
    if (locked) await unlock(A.V);
    rec("Y13", "vi tu khoa khi dang cho: mo lai thi ve thang /verifier va nhan duoc tra loi", "/verifier; 'Văn bằng thật'", `khoa=${locked} gui=${sent}`, locked && sent && new URL(p.url()).pathname === "/verifier" && (await goodReport()));
    rec("Y13b", "khi vi da khoa, kho tam khong con khoa tam hay bi mat doc dang ro", "khong co epkPriv/readSecret", raw.slice(0, 60), raw !== "" && !/epkPriv|readSecret/.test(raw));
    await skew(A.V, 0);
  });

  await seg("Y14-huy-khi-dang-hoi", async () => {
    const p = A.V.page, l1 = await newReq();
    const junk = { v: 1, alg: "A256GCM", epk: randomBytes(32).toString("base64"), iv: randomBytes(12).toString("base64"), ct: randomBytes(64).toString("base64") };
    let release, held; const gate = new Promise((ok) => { release = ok; }); const isHeld = new Promise((ok) => { held = ok; });
    const pat = `**/vp-requests/${idOf(l1)}/read`;
    await p.route(pat, async (route) => { held(); await gate; await route.fulfill({ status: 200, contentType: "application/json", headers: { "access-control-allow-origin": UI, "access-control-allow-credentials": "true" }, body: JSON.stringify({ success: true, data: { blob: junk, inTime: true } }) }).catch(() => {}); });
    await isHeld;
    await p.getByRole("button", { name: "Huỷ yêu cầu" }).click();
    const l2 = await newReq(); release(); await sleep(2500);
    const kept = await linkOf(p);
    await p.reload(); const after = await linkOf(p).catch(() => "(mat)");
    rec("Y14", "huy luc luot doc dang bay roi tao yeu cau moi: ban tre khong de len yeu cau moi", "van la yeu cau moi, ca sau F5", `${kept === l2} ${after === l2}`, l1 !== l2 && kept === l2 && after === l2);
    await p.unroute(pat); await p.getByRole("button", { name: "Huỷ yêu cầu" }).click();
  });

  await seg("Y15-F5-khi-dang-mo-tra-loi", async () => {
    const p = A.V.page, l = await newReq();
    let hold = true; const pat = "**/v1/view";
    await p.route(pat, async (route) => { for (let i = 0; hold && i < 120; i++) await sleep(250); await route.continue().catch(() => {}); });
    const sent = await pickAndSend(l);
    const opening = await visible(p.getByText(/Đang giải mã và đối chiếu/), 20000);
    H.allow.push({ re: /requestfailed .*\/v1\/view/, why: "Y15 tai lai trang khi view dang bi giu" });
    await p.reload(); await sleep(1000); hold = false;
    rec("Y15", "F5 khi da lay tra loi ma chua hien xong: van hien duoc bao cao", "'Văn bằng thật'", `gui=${sent} dangMo=${opening}`, sent && opening && (await goodReport()));
    await p.unroute(pat);
  });

  await seg("Y16-tra-loi-rac", async () => {
    const p = A.V.page, l = await newReq();
    const b = (n) => randomBytes(n).toString("base64");
    const r = await fetch(`http://localhost:4181/api/vp-requests/${idOf(l)}/answer`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ blob: { v: 1, alg: "A256GCM", epk: b(32), iv: b(12), ct: b(400) } }) });
    const told = await visible(p.getByText(/Đã nhận một trả lời nhưng không mở được/), 15000);
    const l2 = told ? await newReq() : "";
    rec("Y16", "ke la nop rac: bao ro khong mo duoc, tao lai duoc yeu cau moi", "bao loi; lien ket moi", `http=${r.status} bao=${told}`, r.status === 201 && told && l2.includes("/request#r=") && l2 !== l);
    await p.getByRole("button", { name: "Khoá ví" }).first().click(); await sleep(500);
    rec("Y16b", "nguoi dung tu khoa vi: yeu cau dang cho bi xoa khoi thiet bi", "0", await pendingKeys(p), (await pendingKeys(p)) === 0);
  });

  await seg("Y17-khong-tra-duoc-khoa-don-vi-cap", async () => {
    const p = A.H.page, pat = "**/api/entities/by-address";
    H.allow.push({ re: /http500 .*\/entities\/by-address(\/|\s|$)/, why: "Y17 dich vu loi khi tra khoa don vi cap" });
    const l = await createReq(A.B, { types: ["Bằng cử nhân"] });
    await spaGo(p, "/holder"); await sleep(1000);
    await p.reload(); await visible(p.getByText(/văn bằng trong két/), 20000); // bo dem truy van cu con khoa
    await p.route(pat, (route) => route.fulfill({ status: 500, contentType: "application/json", headers: { "access-control-allow-origin": UI, "access-control-allow-credentials": "true" }, body: '{"success":false,"error":"loi thu"}' }));
    await openReq(A.H, l);
    const cb = p.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox"); await cb.waitFor({ timeout: 20000 });
    for (let i = 0; i < 60 && !(await cb.isEnabled()); i++) await sleep(500);
    await cb.check();
    const c = p.getByLabel(/Tôi đã đối chiếu DID/); if (await c.count()) await c.check();
    await sendBtn(p).click();
    const told = await visible(p.getByText(/Chưa lấy được khoá công khai của đơn vị cấp/), 20000);
    await p.unroute(pat); await sendBtn(p).click();
    rec("Y17", "khong tra duoc khoa don vi cap: bao ro, KHONG dot mat luot nop; tra lai duoc thi gui duoc", "bao loi roi 'Đã gửi trả lời'", `bao=${told}`, told && (await visible(p.getByText("Đã gửi trả lời"), 20000)));
  });

  // ---------- Vong sua 13/12: bao cao ve luc tab an, yeu cau khong neu thuoc tinh, khong cat duoc tra loi, kiem lai ve tre ----------
  await seg("Y18-bao-cao-ve-luc-tab-an", async () => {
    const p = A.V.page, gone = async (ms) => { for (let i = 0; i < ms / 250 && (await pendingKeys(p)) !== 0; i++) await sleep(250); return pendingKeys(p); };
    await spaGo(p, "/verifier"); await unlock(A.V); // Y16b da tu khoa vi
    // Yeu cau 5 phut: 16 phut sau da qua ca an han 10 phut cua YEU CAU; tra loi da nhan thi co han giu rieng.
    const l = await newReq({ ttl: 300 }); await setHidden(A.V, true);
    const sent = await pickAndSend(l), drawn = await goodReport(60000), kept = await pendingKeys(p);
    await skew(A.V, 16 * 60_000);
    const locked = await visible(p.getByLabel("Mật khẩu ví"), 15000);
    await setHidden(A.V, false); if (locked) await unlock(A.V);
    rec("Y18", "bao cao ve xong khi tab an, vi tu khoa roi mo lai: van thay bao cao", "1 khoa khi an; 'Văn bằng thật'", `gui=${sent} ve=${drawn} khoa=${locked} giu=${kept}`, sent && drawn && locked && kept === 1 && (await goodReport()));
    const t = await body(p);
    rec("Y18b", "yeu cau khong neu thuoc tinh, van bang giau het: bao cao noi ro vi sao khong co noi dung", "'Bạn không hỏi thuộc tính nào nên không có nội dung.'", t.replace(/\s+/g, " ").match(/Đối chiếu với yêu cầu.{0,240}/)?.[0], t.includes("Bạn không hỏi thuộc tính nào nên không có nội dung."));
    await H.inspect(A.V, "bao-cao-khong-noi-dung");
    const left = await gone(5000);
    rec("Y18c", "da nhin thay bao cao: tra loi bi xoa khoi thiet bi", "0", left, left === 0);
    await skew(A.V, 0);
    // May ngu day: tab hien lai TRUOC khi dong ho tu khoa kip chay. Bao cao chi loe len thi chua duoc xoa.
    const l2 = await newReq({ ttl: 3600 }); await setHidden(A.V, true);
    const sent2 = await pickAndSend(l2), drawn2 = await goodReport(60000);
    await p.evaluate(() => {
      const real = window.__realNow; Date.now = () => real() + 16 * 60_000;
      Object.defineProperty(document, "hidden", { configurable: true, get: () => false }); Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
      document.dispatchEvent(new Event("visibilitychange"));
    });
    const locked2 = await visible(p.getByLabel("Mật khẩu ví"), 15000); if (locked2) await unlock(A.V);
    rec("Y18d", "tab hien lai roi vi moi tu khoa (trong 1 giay): mo lai van thay bao cao", "'Văn bằng thật'", `gui=${sent2} ve=${drawn2} khoa=${locked2}`, sent2 && drawn2 && locked2 && (await goodReport()));
    await skew(A.V, 0);
  });

  await seg("Y19-khong-cat-duoc-tra-loi", async () => {
    const p = A.V.page, l = await newReq();
    await p.evaluate(() => {
      const set = Storage.prototype.setItem, dec = SubtleCrypto.prototype.decrypt; window.__mo = 0;
      Storage.prototype.setItem = function (k, v) { if (String(k).startsWith("vnu-vp-request:")) throw new DOMException("day", "QuotaExceededError"); return set.call(this, k, v); };
      SubtleCrypto.prototype.decrypt = function (...a) { window.__mo++; return dec.apply(this, a); };
      window.__tra = () => { Storage.prototype.setItem = set; SubtleCrypto.prototype.decrypt = dec; };
    });
    const sent = await pickAndSend(l), ok = await goodReport(); await sleep(4000);
    const opened = await p.evaluate(() => { window.__tra(); return window.__mo; });
    rec("Y19", "thiet bi khong cat duoc tra loi (may chu da xoa ban cua no): mo thang tu bo nho, dung mot lan", "'Văn bằng thật'; mo 1 lan", `gui=${sent} bao=${ok} mo=${opened}`, sent && ok && opened === 1);
    if (!ok) await p.getByRole("button", { name: "Huỷ yêu cầu" }).click();
  });

  await seg("Y20-khong-neu-thuoc-tinh", async () => {
    const p = A.V.page, WARN = p.getByText("Không chọn thuộc tính nào thì bạn chỉ biết loại văn bằng, đơn vị cấp và hiệu lực; không thấy họ tên.");
    await spaGo(p, "/verifier"); await p.getByRole("button", { name: "Tạo yêu cầu" }).waitFor({ timeout: 10000 });
    const closed = await p.locator("details", { hasText: "Thuộc tính muốn xem" }).evaluate((d) => !d.open), seen = await visible(WARN, 3000);
    await H.inspect(A.V, "bieu-mau-khong-thuoc-tinh");
    await p.locator("summary", { hasText: "Thuộc tính muốn xem" }).click(); await p.getByLabel("Họ và tên", { exact: true }).check();
    const still = await WARN.count();
    await p.getByLabel("Họ và tên", { exact: true }).uncheck(); await p.locator("summary", { hasText: "Thuộc tính muốn xem" }).click();
    rec("Y20", "bieu mau: chua chon thuoc tinh thi canh bao ngay khi khoi thuoc tinh dang dong; chon roi thi thoi", "dong=true; thay; 0 sau khi chon", `dong=${closed} thay=${seen} sauKhiChon=${still}`, closed && seen && still === 0);
    const l = await newReq(); await openReq(A.H, l);
    rec("Y20b", "nguoi hoc thay ro ben hoi khong neu thuoc tinh", "'Bên hỏi không nêu thuộc tính nào.'", "", await visible(A.H.page.getByText("Bên hỏi không nêu thuộc tính nào."), 5000));
    await H.inspect(A.H, "khong-neu-thuoc-tinh");
    await p.getByRole("button", { name: "Huỷ yêu cầu" }).click();
  });

  await seg("Y21-kiem-lai-ve-tre", async () => {
    const p = A.V.page, pat = "**/v1/view";
    H.allow.push({ re: /http503 .*\/v1\/view/, why: "Y21 nut khong tra loi luc mo tra loi" });
    const l = await newReq();
    await p.route(pat, (route) => route.fulfill({ status: 503, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: '{"message":"ban"}' }));
    const sent = await pickAndSend(l), btn = p.getByRole("button", { name: "Kiểm lại với chuỗi" }), asked = await visible(btn, 90000);
    await p.unroute(pat);
    let release, held = 0; const gate = new Promise((ok) => { release = ok; });
    await p.route(pat, async (route) => { held++; await gate; await route.continue().catch(() => {}); });
    await btn.click(); for (let i = 0; i < 40 && !held; i++) await sleep(250);
    const l2 = await newReq(); release(); await sleep(6000);
    const stale = /Đối chiếu với yêu cầu|Văn bằng thật/.test(await body(p));
    rec("Y21", "kiem lai voi chuoi ve tre khi da tao yeu cau moi: khong hien bao cao cua yeu cau cu", "khong co bao cao; van cho yeu cau moi", `gui=${sent} hoi=${asked} giu=${held} baoCaoCu=${stale}`, sent && asked && held > 0 && !stale && (await linkOf(p)) === l2);
    await p.unroute(pat); await p.getByRole("button", { name: "Huỷ yêu cầu" }).click();
  });

  await seg("Y22-nguoi-hoc-mat-chuoi", async () => {
    // Khoa goc cua ben hoi co the da bi thay ma van suy ra dung dia chi, nen chua doc duoc chuoi thi chua cho gui.
    const p = A.H.page, pat = "**/v1/view", l = await newReq(), WARN = p.getByText("Chưa kiểm được bên hỏi");
    H.allow.push({ re: /http503 .*\/v1\/view/, why: "Y22 nguoi hoc mat chuoi luc mo yeu cau" });
    await p.route(pat, (route) => route.fulfill({ status: 503, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: '{"message":"ban"}' }));
    await p.goto("about:blank"); await p.goto(l); // tai lai: bo ket qua tra ben hoi con nho tu cac yeu cau truoc
    const warned = await visible(WARN, 60000), on = (await sendBtn(p).count()) > 0 && (await sendBtn(p).isEnabled());
    await H.inspect(A.H, "chua-kiem-duoc-ben-hoi");
    await p.unroute(pat); await p.getByRole("button", { name: "Kiểm lại", exact: true }).click();
    const cleared = await WARN.waitFor({ state: "detached", timeout: 30000 }).then(() => true, () => false);
    // Trang thai van bang cung doc luc mat chuoi: o chon con khoa cho toi khi kiem lai (nut rieng).
    const cb = p.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox"), locked = await cb.isDisabled();
    await p.getByRole("button", { name: "Kiểm lại trạng thái" }).click(); for (let i = 0; i < 60 && !(await cb.isEnabled()); i++) await sleep(500);
    const sent = cleared && await pickAndSend(l);
    rec("Y22", "nguoi hoc mat chuoi: chua cho gui, khong noi la gia; bam Kiem lai khi co chuoi thi gui duoc", "canh bao; nut tat; het canh bao; gui duoc", `canhBao=${warned} nutBat=${on} het=${cleared} oKhoa=${locked} gui=${sent}`, warned && !on && cleared && locked && sent);
    if (sent) await goodReport(); else await A.V.page.getByRole("button", { name: "Huỷ yêu cầu" }).click();
  });

  await seg("Y8-rieng-tu-tren-mang", async () => {
    const anon = wire.filter((w) => /\/(answer|read)$/.test(w.path)), create = wire.filter((w) => /\/vp-requests$/.test(w.path));
    rec("Y8", "nop va doc KHONG kem phien dang nhap", "0/n co Authorization", `${anon.filter((w) => w.auth).length}/${anon.length}`, anon.length > 2 && anon.every((w) => !w.auth));
    const named = fromAnswerPage.filter((x) => x.auth).map((x) => x.what), kinds = new Set(fromAnswerPage.map((x) => x.what.replace(/^\S+ /, "")));
    rec("Y8c", "moi yeu cau tu trang /request toi dich vu deu khong kem phien (tru /auth/*); co thay luot tra khoa don vi cap", "0 kem phien", [...new Set(named)].join(" ; ") || `0/${fromAnswerPage.length}`,
      named.length === 0 && kinds.has("GET /api/entities/by-address/0x<dc>"));
    const all = wire.map((w) => w.body).join("\n"), nonce = link.split("#r=")[1].split(".")[2];
    rec("Y8b", "than gui may chu khong co DID, dia chi, loi nhan, ma mot lan; tao chi co id, readHash, ttlSeconds", "khong lo",
      JSON.stringify(Object.keys(JSON.parse(create[0].body))), !all.includes("did:vnu") && !all.includes(ADDR.H.slice(2)) && !all.includes(ADDR.V.slice(2)) && !all.includes(NOTE) && !all.includes(nonce)
      && create.every((w) => Object.keys(JSON.parse(w.body)).sort().join() === "id,readHash,ttlSeconds"));
  });
  // ===== e (v3): yeu cau xac minh v2 co DIEU KIEN. Dat SAU cac ca phu thuoc trang thai chung (dem, chon dong dau).
  const okReport = async (p) => { const ok = await visible(p.locator("h2").filter({ hasText: /^Văn bằng thật$/ }), 60000); await openPassed(p); return { ok, t: await body(p) }; };
  let linkOk = "", linkNo = "";
  await seg("Y30-dieu-kien-nguoi-hoc-Gioi", async () => {
    // H da co bang cu nhan xep loai 'Giỏi' (gieo Y0). Ben hoi V dat dieu kien xep loai >= Giỏi va xin xem Xep loai.
    linkOk = await createReq(A.V, { types: ["Bằng cử nhân"], fields: ["Họ và tên", "Xếp loại"], minClass: "Giỏi" });
    const tq = await body(A.V.page);
    await openReq(A.H, linkOk);
    const pt = await body(A.H.page);
    const cb = A.H.page.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox");
    await cb.waitFor({ timeout: 20000 }); for (let i = 0; i < 60 && !(await cb.isEnabled()); i++) await sleep(500);
    await cb.check();
    const pv = A.H.page.getByRole("group", { name: /^Bên nhận sẽ thấy/ }); await pv.waitFor({ timeout: 20000 });
    const shown = (await pv.innerText()).replace(/\s+/g, " ");
    const gapTxt = await A.H.page.getByText(/Không đáp ứng điều kiện/).count();
    await A.H.page.getByLabel("Tôi đã đối chiếu DID ở trên với bên đang hỏi tôi.").check();
    await sendBtn(A.H.page).click();
    const sent = await visible(A.H.page.getByText("Đã gửi trả lời"), 20000);
    const r = await okReport(A.V.page);
    rec("Y30", "yeu cau v2 co dieu kien 'xep loai >= Gioi': nguoi hoc Gioi tiet lo Xep loai gui tra loi => ben hoi thay 'Dap ung du yeu cau', ten + xep loai Gioi; nguoi hoc KHONG thay canh bao khong dap ung",
      "form ben hoi co dieu kien; nguoi hoc thay dieu kien; 0 canh bao; gui duoc; bao cao 'Văn bằng thật' + 'Đáp ứng đủ yêu cầu' + 'Giỏi'",
      `dieuKienBenHoi=${/Xếp loại|Giỏi/.test(tq)}; nguoiHocThayDK=${/Giỏi/.test(pt)}; xemTruoc=${/Giỏi/.test(shown)}; canhBao=${gapTxt}; gui=${sent}; ${r.t.replace(/\s+/g, " ").slice(0, 160)}`,
      /Giỏi/.test(pt) && /Giỏi/.test(shown) && gapTxt === 0 && sent && r.ok && /Đáp ứng đủ yêu cầu/.test(r.t) && /Giỏi/.test(r.t) && !/Không đáp ứng điều kiện/.test(r.t));
    await H.inspect(A.V, "yc-v2-dap-ung");
  });
  await seg("Y30b-khang-dinh-ky-san", async () => {
    // Ben hoi CHI dat muc, khong doi xem xep loai: nguoi hoc dat ma khong lo xep loai that.
    const l = await createReq(A.V, { types: ["Bằng cử nhân"], minClass: "Khá" });
    await openReq(A.H, l);
    const cb = A.H.page.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox");
    await cb.check({ timeout: 50000 });   // tu cho toi khi o bat (trang thai van bang da doc xong)
    const pv = A.H.page.getByRole("group", { name: /^Bên nhận sẽ thấy/ }); await pv.waitFor({ timeout: 20000 });
    const shown = (await pv.innerText()).replace(/\s+/g, " ");
    const real = await A.H.page.getByRole("checkbox", { name: /^Xếp loại(?! từ)/ }).isChecked(), claim = await A.H.page.getByRole("checkbox", { name: /^Xếp loại từ Khá trở lên/ }).isChecked();
    const warn = await A.H.page.getByText(/Trả lời còn thiếu|lộ xếp loại thật/).count();
    await A.H.page.getByLabel("Tôi đã đối chiếu DID ở trên với bên đang hỏi tôi.").check();
    await sendBtn(A.H.page).click();
    const sent = await visible(A.H.page.getByText("Đã gửi trả lời"), 20000);
    const r = await okReport(A.V.page), t = r.t.replace(/\s+/g, " ");
    // Chi xet phan van bang: bieu mau ben tren co cau goi y chua chu "Giỏi".
    const card = (await A.V.page.locator("section", { hasText: "Văn bằng trong bản trình bày" }).last().innerText()).replace(/\s+/g, " ");
    rec("Y30b", "chi hoi muc 'tu Kha tro len': vi tu mo muc khang dinh, khong mo Xep loai; ben hoi thay dat, khong thay xep loai that 'Giỏi'",
      "o khang dinh duoc chon, o Xep loai khong; 0 canh bao; 'Đáp ứng đủ yêu cầu'; khong co chu 'Giỏi' o ca hai ben", `that=${real}; khangDinh=${claim}; canhBao=${warn}; gui=${sent}; xemTruoc=${shown.slice(0, 200)}; theVanBang=${card.slice(0, 300)}`,
      !real && claim && warn === 0 && /Xếp loại từ Khá trở lên Đạt/.test(shown) && !/Giỏi/.test(shown) && sent && r.ok && /Đáp ứng đủ yêu cầu/.test(t) && /Xếp loại từ Khá trở lên Đạt/.test(card) && !/Giỏi/.test(card));
    await H.inspect(A.V, "yc-khang-dinh-dat");
  });
  await seg("Y31-dieu-kien-nguoi-hoc-Kha", async () => {
    // K: bang cu nhan xep loai 'Khá' do B cap. Cung dieu kien >= Giỏi: giao dien noi ro khong dap ung nhung VAN cho gui; ben hoi thay 'khong dap ung'.
    A.K = await H.newActor(browser, "K"); await H.createWallet(A.K, "YC K"); ADDR.K = await H.myAddress(A.K.page); await watchWire(A.K);
    if (!(await H.registerDid(A.K))) throw new Error("DID K");
    await H.relogin(A.B); await spaGo(A.B.page, "/issuer"); await A.B.page.getByRole("tab", { name: /Cấp văn bằng mới/ }).click(); await sleep(500);
    await A.B.page.locator("#vt").selectOption("1");
    await fillRecipientRow(A.B.page, 0, "degree", ADDR.K, "Trần Thị Khá", { classification: "Khá" });
    await A.B.page.getByRole("button", { name: /^Ký và cấp \d+ văn bằng$/ }).click();
    if (!(await visible(A.B.page.getByText(/^Đã cấp \d+ văn bằng$/), 60000))) throw new Error("khong cap duoc bang Kha");
    await spaGo(A.K.page, "/holder"); await sleep(1500);
    await visible(A.K.page.getByText(/^Văn bằng chờ nhận \(1\)/), 30000); await acceptPending(A.K.page); await sleep(1000);
    linkNo = await createReq(A.V, { types: ["Bằng cử nhân"], fields: ["Họ và tên", "Xếp loại"], minClass: "Giỏi" });
    await openReq(A.K, linkNo);
    const cb = A.K.page.locator("li", { hasText: "Bằng cử nhân" }).getByRole("checkbox");
    await cb.waitFor({ timeout: 20000 }); for (let i = 0; i < 60 && !(await cb.isEnabled()); i++) await sleep(500);
    await cb.check(); await sleep(800);
    const gap = await visible(A.K.page.getByText(/Không đáp ứng điều kiện/), 10000);
    await A.K.page.getByLabel("Tôi đã đối chiếu DID ở trên với bên đang hỏi tôi.").check();
    const canSend = await sendBtn(A.K.page).isEnabled();
    await H.inspect(A.K, "yc-v2-khong-dap-ung");
    await sendBtn(A.K.page).click();
    const sent = await visible(A.K.page.getByText("Đã gửi trả lời"), 20000);
    await visible(A.V.page.locator("h2").first(), 60000); await sleep(2500); await openPassed(A.V.page);
    // Cho bao cao ve toi noi (mac mo hinh doi 2,5 s co dinh tung do khi may tai nang: luot moc ui.py 23/12 do Y31 mot lan, 4 lan khac xanh).
    await visible(A.V.page.getByText(/Không đáp ứng điều kiện/).first(), 30000);
    const t = await body(A.V.page);
    rec("Y31", "nguoi hoc xep loai 'Kha' voi dieu kien >= Gioi: canh bao 'Khong dap ung dieu kien' nhung VAN gui duoc; ben hoi thay 'khong dap ung' (khong co 'Dap ung du yeu cau')",
      "canh bao hien; nut gui bat; gui duoc; bao cao co 'Không đáp ứng điều kiện', khong 'Đáp ứng đủ yêu cầu'", `canhBao=${gap}; nutGui=${canSend}; gui=${sent}; coKhongDapUng=${/Không đáp ứng điều kiện/.test(t)}; coDapUngDu=${/Đáp ứng đủ yêu cầu/.test(t)}`,
      gap && canSend && sent && /Không đáp ứng điều kiện/.test(t) && !/Đáp ứng đủ yêu cầu/.test(t));
    await H.inspect(A.V, "yc-v2-ben-hoi-khong-dap-ung");
  });
  await seg("Y32-lien-ket-v1", async () => {
    // Lien ket phien ban 1 (nhan ky cu) khong con duoc nhan: bao ro 'phien ban cu' de nguoi hoc xin yeu cau moi.
    await spaGo(A.H.page, "/holder"); await spaGo(A.H.page, "/request#r=1.abc.def.ghi.9999999999.did.pk.sig");
    const old = await visible(A.H.page.getByText(/phiên bản cũ/), 10000);
    const hasSend = await sendBtn(A.H.page).count();
    rec("Y32", "lien ket yeu cau phien ban 1 ('r=1.…'): bao 'phien ban cu', khong co nut gui", "thay 'phiên bản cũ'; 0 nut gui", `thongBao=${old}; nutGui=${hasSend}`, old && hasSend === 0);
  });

} catch (e) { rec("FATAL", "pha yc bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); }
finally {
  H.step = "tong-hop";
  for (const [id, desc, f] of [
    ["X1", "khong cham chuoi that / ra ngoai localhost", (k) => ["CHAM-CHUOI-THAT", "REQUEST-RA-NGOAI"].includes(k)],
    ["X2", "khong loi trinh duyet", (k) => ["console.error", "pageerror", "requestfailed"].includes(k)],
    ["X3", "khong HTTP >= 400 bat ngo", (k) => /^http\d/.test(k)],
    ["X4", "khong cuon ngang 390px, van ban tho, nut ket", (k) => ["cuon-ngang-390", "van-ban-loi", "nut-ket-disabled", "trang-trang"].includes(k)],
  ]) { const xs = H.findings.filter((x) => f(x.kind)); rec(id, desc, "0", xs.map((x) => `${x.kind} ${x.text}`).join(" ; ") || "0", xs.length === 0); }
  H.report(); await browser.close();
}
