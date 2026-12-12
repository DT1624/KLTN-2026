// PHA "yc": yeu cau xac minh tren trinh duyet that (docs/KE-HOACH-2026-12-12.md muc 2.A). Tu gieo tien de; chay rieng:
//   PHASES=yc ./tests/e2e-ui/run.sh      -> out/report-phaseyc.json
import { chromium, createHarness, findChrome, UI, sleep, acceptPending, openPassed, PASS } from "./lib.mjs";
import { ROOT_MNEMONIC } from "./config.mjs";

const H = createHarness("yc");
const { rec, visible, body, spaGo } = H;
const seg = async (name, fn) => { H.step = name; try { await fn(); } catch (e) { rec("SEG-" + name, "doan kich ban bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); } };
const A = {}, ADDR = {}, did = (a) => `did:vnu:${a}`;
const B_NAME = "Trường Đại học Công nghệ (kiểm thử yêu cầu)", NOTE = "Hồ sơ tuyển dụng đợt 2";
const wire = []; // moi yeu cau toi /api/vp-requests cua moi ben
const watchWire = (a) => a.page.on("request", (r) => { const u = new URL(r.url()); if (r.method() === "POST" && u.pathname.includes("/vp-requests")) wire.push({ who: a.who, path: u.pathname, auth: !!r.headers().authorization, body: r.postData() ?? "" }); });
const linkOf = async (p) => { const l = p.getByLabel("Liên kết yêu cầu xác minh"); await l.waitFor({ timeout: 20000 }); return l.inputValue(); };
const pendingKeys = (p) => p.evaluate(() => Object.keys(sessionStorage).filter((k) => k.startsWith("vnu-vp-request:")).length);
const createReq = async (a, { types = [], fields = [], note } = {}) => {
  await spaGo(a.page, "/verifier");
  for (const t of types) await a.page.getByLabel(t, { exact: true }).check();
  if (fields.length) await a.page.locator("summary", { hasText: "Thuộc tính muốn xem" }).click();
  for (const f of fields) await a.page.getByLabel(f, { exact: true }).check();
  if (note) await a.page.getByLabel(/^Lời nhắn/).fill(note);
  await a.page.getByRole("button", { name: "Tạo yêu cầu" }).click();
  return linkOf(a.page);
};
const sendBtn = (p) => p.getByRole("button", { name: /^Ký và gửi/ });
/** Mo lien ket trong tab da mo vi (dieu huong trong ung dung, khong tai lai). */
const openReq = async (a, link) => { await spaGo(a.page, "/holder"); await spaGo(a.page, link.replace(UI, "")); await visible(a.page.getByText("Ai đang hỏi"), 15000); };

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
try {
  await seg("Y0-tien-de", async () => {
    for (const k of ["B", "H", "V"]) { A[k] = await H.newActor(browser, k); await H.createWallet(A[k], `YC ${k}`); ADDR[k] = await H.myAddress(A[k].page); watchWire(A[k]); }
    for (const k of ["B", "H"]) if (!(await H.registerDid(A[k]))) throw new Error(`DID ${k}`);
    A.R = await H.newActor(browser, "R"); await H.restoreWallet(A.R, ROOT_MNEMONIC.split(" "));
    await spaGo(A.R.page, "/admin?tab=cap-bang&muc=phe-duyet");
    await A.R.page.getByLabel(/Địa chỉ ví đơn vị/).fill(ADDR.B); await A.R.page.getByLabel(/Bảng điểm/).check();
    await A.R.page.getByLabel("Tên đơn vị").fill(B_NAME); await A.R.page.getByRole("button", { name: "Ký và phê duyệt" }).click();
    if (!(await visible(A.R.page.getByText("Đã phê duyệt đơn vị cấp bằng"), 40000))) throw new Error("khong duyet duoc B");
    await H.relogin(A.B);
    for (const [bit, kind] of [[1, "degree"], [8, "transcript"]]) {
      await spaGo(A.B.page, "/issuer"); await A.B.page.getByRole("tab", { name: /Cấp văn bằng mới/ }).click(); await sleep(500);
      await A.B.page.locator("#vt").selectOption(String(bit));
      const f = (l, v) => A.B.page.locator("fieldset", { hasText: "Người nhận 1" }).getByLabel(l).first().fill(v);
      await f("Địa chỉ ví người nhận", ADDR.H); await f("DID người nhận", did(ADDR.H)); await f("Họ và tên", "Nguyễn Văn Yêu Cầu"); await f("Mã sinh viên", "21020123");
      if (kind === "degree") { await f("Ngày sinh", "2000-01-31"); await f("Ngành", "Công nghệ thông tin"); await f("Khoa hoặc trường", "Trường Đại học Công nghệ"); await f("Năm tốt nghiệp", "2024"); await f("Xếp loại", "Giỏi"); }
      else { await f("Điểm trung bình", "3.42"); await f("Tổng số tín chỉ", "136"); }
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
      link.startsWith(`${UI}/request#r=1.`) && (await visible(A.V.page.getByAltText("Mã QR của yêu cầu xác minh"))) && /Còn \d+:\d\d/.test(t) && t.includes(did(ADDR.V)));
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
    rec("Y3a", "tich san DUNG phan duoc hoi (ho ten, xep loai); xem truoc khong co ma SV, nganh", "co 'Nguyễn Văn Yêu Cầu', 'Giỏi'; '5 thuộc tính không được tiết lộ'; khong '21020123'", pv.slice(0, 200),
      /Nguyễn Văn Yêu Cầu/.test(pv) && /Giỏi/.test(pv) && /5 thuộc tính không được tiết lộ/.test(pv) && !/21020123|Công nghệ thông tin/.test(pv));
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
    await spaGo(p, "/request#r=1.hong"); rec("Y6b", "ma hong: bao khong doc duoc", "thong bao tieng Viet", "", await visible(p.getByText(/không phải yêu cầu xác minh hợp lệ/), 10000));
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
      const e = await API.api.get(`/entities/by-address/${rec.meta.issuerAddress}`);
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
    await cb.check(); const xl = list.getByRole("checkbox", { name: /^Xếp loại/ }); await xl.waitFor({ timeout: 20000 }); await xl.uncheck();
    await p.getByLabel(/Tôi đã đối chiếu DID/).check();
    const t = (await body(p)).replace(/\s+/g, " ");
    rec("Y10", "nguoi hoc thay cau 'can du moi loai' va phan con thieu truoc khi gui; van gui duoc", "'Cần đủ mỗi loại'; 'Chưa có loại văn bằng: Bảng điểm'; 'Chưa đưa thuộc tính: Xếp loại'; nut bat", t.match(/Trả lời còn thiếu.{0,160}/)?.[0],
      /Cần đủ mỗi loại ít nhất một văn bằng/.test(t) && /Chưa có loại văn bằng: Bảng điểm\./.test(t) && /Chưa đưa thuộc tính: Xếp loại\./.test(t) && (await sendBtn(p).isEnabled()));
    await H.inspect(A.H, "gui-thieu"); await sendBtn(p).click();
    const v = A.V.page, ok = await visible(v.locator("h2").filter({ hasText: /^Văn bằng thật$/ }), 60000), r = (await body(v)).replace(/\s+/g, " ");
    rec("Y10b", "ben hoi thay dung phan thieu, khong co dong xanh", "'Thiếu loại văn bằng: Bảng điểm'; 'Người học không đưa: Xếp loại'", r.match(/Đối chiếu với yêu cầu.{0,240}/)?.[0],
      ok && /Thiếu loại văn bằng: Bảng điểm\./.test(r) && /Người học không đưa: Xếp loại\./.test(r) && !/Đáp ứng đủ yêu cầu/.test(r));
  });

  await seg("Y8-rieng-tu-tren-mang", async () => {
    const anon = wire.filter((w) => /\/(answer|read)$/.test(w.path)), create = wire.filter((w) => /\/vp-requests$/.test(w.path));
    rec("Y8", "nop va doc KHONG kem phien dang nhap", "0/n co Authorization", `${anon.filter((w) => w.auth).length}/${anon.length}`, anon.length > 2 && anon.every((w) => !w.auth));
    const all = wire.map((w) => w.body).join("\n"), nonce = link.split("#r=")[1].split(".")[2];
    rec("Y8b", "than gui may chu khong co DID, dia chi, loi nhan, ma mot lan; tao chi co id, readHash, ttlSeconds", "khong lo",
      JSON.stringify(Object.keys(JSON.parse(create[0].body))), !all.includes("did:vnu") && !all.includes(ADDR.H.slice(2)) && !all.includes(ADDR.V.slice(2)) && !all.includes(NOTE) && !all.includes(nonce)
      && create.every((w) => Object.keys(JSON.parse(w.body)).sort().join() === "id,readHash,ttlSeconds"));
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
