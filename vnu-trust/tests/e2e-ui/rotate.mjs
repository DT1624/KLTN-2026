// PHA "dk": doi khoa vi tren trinh duyet that (docs/DESIGN_KEY_ROTATION.md). Tu gieo tien de; chay rieng:
//   PHASES=dk ./tests/e2e-ui/run.sh      -> out/report-phasedk.json
// Goi tren fullnode gia CO key_history (ctl.keyHistory); run.sh bat lai backend truoc pha nay vi backend nho "goi chua co module" 10 phut.
import { chromium, createHarness, findChrome, UI, CHAIN, sleep, acceptPending, discloseAll, openPassed, PASS } from "./lib.mjs";
import { ROOT_MNEMONIC } from "../fakes/config.mjs";
import { ed25519 } from "../../frontend/node_modules/@noble/curves/ed25519.js";
import { privateKeyFromMnemonic } from "../../frontend/src/lib/mnemonic.ts";

const H = createHarness("dk");
const { rec, visible, body, spaGo } = H;
const seg = async (name, fn) => { H.step = name; try { await fn(); } catch (e) { rec("SEG-" + name, "doan kich ban bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); } };
const API = "http://localhost:4181/api", B_NAME = "Trường thử đổi khoá";
const A = {}, ADDR = {}, WORDS = {}, did = (a) => `did:vnu:${a}`;
const hex = (b) => Buffer.from(b).toString("hex");
const authKey = async (a) => (await (await fetch(`${CHAIN}/v1/accounts/${a}`)).json()).authentication_key;
const indexKey = async (a) => (await (await fetch(`${API}/entities/by-address/${a}`)).json()).data.public_key_hex;
const pubOf = (words) => "0x" + hex(ed25519.getPublicKey(privateKeyFromMnemonic(words.join(" "))));
/** Dang nhap thang vao dich vu bang khoa cua `words`, khong qua giao dien. */
async function rawLogin(address, words) {
  const post = async (p, b) => { const r = await fetch(API + p, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) }); return { status: r.status, ...(await r.json()) }; };
  const ch = await post("/auth/challenge", { address });
  const signature = "0x" + hex(ed25519.sign(new TextEncoder().encode(ch.data.message), privateKeyFromMnemonic(words.join(" "))));
  return post("/auth/verify", { address, nonce: ch.data.nonce, signature, publicKeyHex: pubOf(words) });
}
const section = (p, title) => p.locator("section").filter({ has: p.getByRole("heading", { name: title }) });
async function confirmWords(p, button) {
  await p.getByText("Bấm để hiện 12 từ").click();
  const words = await p.locator("ol.sheet li span:nth-child(2)").allInnerTexts();
  await p.getByRole("button", { name: "Tôi đã chép xong" }).click();
  for (const l of await p.locator('label[for^="w"]').allInnerTexts()) { const n = Number(l.match(/\d+/)[0]); await p.locator(`#w${n - 1}`).fill(words[n - 1]); }
  await p.getByRole("button", { name: button }).click();
  return words;
}
/** Di tu trang Tai khoan toi luc bam xac nhan doi khoa; tra 12 tu moi. */
async function startRotation(a) {
  const p = a.page;
  await spaGo(p, "/account"); await section(p, "Đổi khoá ví").waitFor({ timeout: 20000 });
  await p.locator("#rot-pass").fill(PASS); await p.getByRole("button", { name: /^(Tạo khoá mới|Làm tiếp)$/ }).click();
  await p.getByText("Bấm để hiện 12 từ").waitFor({ timeout: 30000 });
  return confirmWords(p, "Xác nhận và đổi khoá");
}
/** Doi khoa xong han: chi muc da ghi khoa moi (dang nhap lai) va trang bao xong. Khong chi nhin chu: loi nhac cua lan doi truoc co the con. */
async function finished(a, address, words) {
  for (let i = 0; i < 160 && (await indexKey(address)) !== pubOf(words); i++) await sleep(250);
  return (await indexKey(address)) === pubOf(words) && visible(a.page.getByText("Đã đổi khoá ví"), 20000);
}
async function issue(studentName) {
  const p = A.B.page;
  await spaGo(p, "/issuer"); await p.getByRole("tab", { name: /Cấp văn bằng mới/ }).click(); await sleep(500);
  await p.locator("#vt").selectOption("16");
  const f = (l, v) => p.locator("fieldset", { hasText: "Người nhận 1" }).getByLabel(l).first().fill(v);
  await f("Địa chỉ ví người nhận", ADDR.H); await f("DID người nhận", did(ADDR.H)); await f("Họ và tên", studentName); await f("Tên chứng chỉ", "An toàn thông tin"); await f("Kết quả", "Đạt");
  await p.getByRole("button", { name: /^Ký và cấp \d+ văn bằng$/ }).click();
  return visible(p.getByText(/^Đã cấp \d+ văn bằng$/), 60000);
}
async function inVault() { return Number(((await body(A.H.page)).match(/(\d+) văn bằng trong két/) ?? [])[1] ?? 0); }
/** Chon `n` van bang dau trong ket roi tao lien ket chia se. */
async function share(n) {
  const p = A.H.page; await spaGo(p, "/account"); await spaGo(p, "/holder"); await sleep(1500);
  const arts = p.locator("article").filter({ has: p.getByRole("checkbox") }); await arts.first().waitFor({ timeout: 20000 });
  for (let i = 0; i < n; i++) await arts.nth(i).getByRole("checkbox").check();
  await discloseAll(p); await p.getByRole("button", { name: "Tạo liên kết chia sẻ" }).click();
  const l = p.getByLabel("Liên kết chia sẻ"); await l.waitFor({ timeout: 20000 });
  return l.inputValue();
}
async function verify(link, name) {
  const a = await H.newActor(browser, "X");
  try {
    await a.page.goto(link); await a.page.getByRole("button", { name: "Xác minh", exact: true }).click();
    const h = a.page.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ });
    await visible(h, 70000); await openPassed(a.page); await H.inspect(a, name, { noMobile: true });
    return { verdict: (await h.first().innerText()).trim(), text: await body(a.page) };
  } finally { await a.ctx.close(); }
}
const isReal = (v) => /Văn bằng thật|đều thật/.test(v.verdict);

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
try {
  await H.ctl({ keyHistory: true });
  let oldLink = "";
  await seg("K0-tien-de", async () => {
    for (const k of ["B", "H", "V"]) { A[k] = await H.newActor(browser, k); WORDS[k] = await H.createWallet(A[k], `DK ${k}`); ADDR[k] = await H.myAddress(A[k].page); }
    for (const k of ["B", "H", "V"]) if (!(await H.registerDid(A[k]))) throw new Error(`DID ${k}`);
    // v3: hoi dong 2/3 cap admin AD; AD phe duyet B
    A.R = await H.newActor(browser, "R"); await H.restoreWallet(A.R, ROOT_MNEMONIC.split(" "));
    A.AD = await H.newActor(browser, "AD"); await H.createWallet(A.AD, "DK Admin"); ADDR.AD = await H.myAddress(A.AD.page);
    if (!(await H.registerDid(A.AD))) throw new Error("DID AD");
    const gr = await H.council.do(A.R.page, "grant_admin", [ADDR.AD]); if (!gr.executed) throw new Error("hoi dong khong cap duoc admin: " + JSON.stringify(gr));
    await H.relogin(A.AD); A.R = A.AD;
    await spaGo(A.R.page, "/admin?tab=cap-bang&muc=phe-duyet");
    await A.R.page.getByLabel(/Địa chỉ ví đơn vị/).fill(ADDR.B); await A.R.page.getByLabel(/Chứng chỉ/).first().check();
    await A.R.page.getByLabel("Tên đơn vị").fill(B_NAME); await A.R.page.getByRole("button", { name: "Ký và phê duyệt" }).click();
    if (!(await visible(A.R.page.getByText("Đã phê duyệt đơn vị cấp bằng"), 40000))) throw new Error("khong duyet duoc B");
    await H.relogin(A.B);
    const a = await issue("Người Học Một");
    await spaGo(A.H.page, "/holder"); await visible(A.H.page.getByText(/^Văn bằng chờ nhận \(1\)/), 30000); await acceptPending(A.H.page); await sleep(1000);
    oldLink = await share(1);
    const v = await verify(oldLink, "truoc-khi-doi");
    const b = await issue("Người Học Một"); // H chua nhan: phong bi niem phong cho khoa CU
    await spaGo(A.B.page, "/issuer"); await A.B.page.getByRole("tab", { name: "Văn bằng đã cấp" }).click();
    const box = section(A.B.page, "Danh sách trạng thái có chữ ký"); await box.getByRole("button", { name: "Ký cả hai danh sách" }).click();
    const signed = await visible(box.getByRole("button", { name: "Ký lại cả hai danh sách" }), 20000);
    rec("K0", "gieo: B cap hai van bang cho H (mot da nhan, mot chua), chia se dat, B ky danh sach trang thai", "du", `${a} ${b} ${v.verdict} ${signed}`, a && b && isReal(v) && signed);
  });

  await seg("K1-nguoi-hoc-doi-khoa", async () => {
    const p = A.H.page, before = await authKey(ADDR.H);
    await spaGo(p, "/account"); await section(p, "Đổi khoá ví").waitFor({ timeout: 20000 }); await H.inspect(A.H, "truoc-khi-doi-khoa");
    WORDS.H1 = await startRotation(A.H);
    const ok = await finished(A.H, ADDR.H, WORDS.H1);
    const after = await authKey(ADDR.H), mine = await H.myAddress(p);
    rec("K1", "H doi khoa tu trang Tai khoan: chuoi mang khoa moi, dia chi giu nguyen", "bao xong; khoa doi; dia chi nhu cu", `${ok}; doi=${before !== after}; ${mine === ADDR.H}`, ok && before === ADDR.H && after !== before && mine === ADDR.H);
    rec("K1b", "dich vu ghi khoa moi ngay (dang nhap lai lien)", "entities.public_key_hex = khoa cua 12 tu moi", "", (await indexKey(ADDR.H)) === pubOf(WORDS.H1));
    await H.inspect(A.H, "sau-khi-doi-khoa");
    const o = await rawLogin(ADDR.H, WORDS.H), n = await rawLogin(ADDR.H, WORDS.H1);
    rec("K1c", "khoa cu khong dang nhap duoc, khoa moi duoc", "401 'đã được thay' / 200", `${o.status} ${o.error} / ${n.status}`, o.status === 401 && /đã được thay/.test(o.error) && n.status === 200);
  });

  await seg("K2-tai-lieu-DID", async () => {
    const p = A.H.page, v0 = Number((await H.view("did_registry::get_did_by_owner", [ADDR.H]))[0].version);
    await p.reload(); await H.spaGo(p, "/account"); // dut giua hai giao dich: tai lai trang van thay viec con lai
    const btn = p.getByRole("button", { name: "Ký và ghi khoá mới vào tài liệu DID" });
    const shown = await visible(btn, 20000); await btn.click();
    const ok = await visible(p.getByText("Tài liệu DID đã ghi khoá mới"), 40000); await sleep(800);
    const d = (await (await fetch(`${API}/did/by-address/${ADDR.H}`)).json()).data, v1 = Number((await H.view("did_registry::get_did_by_owner", [ADDR.H]))[0].version);
    rec("K2", "doi khoa xong, tai lieu DID chua doi: F5 van nhac; ky xong thi chuoi tang phien ban, tai lieu khop bam", "nhac; xong; version +1; integrityOk; het nhac",
      `${shown} ${ok} ${v0}->${v1} ${d.integrityOk} con=${await btn.count()}`, shown && ok && v1 === v0 + 1 && d.integrityOk === true && (await btn.count()) === 0);
  });

  await seg("K3-van-bang-sau-khi-doi", async () => {
    const p = A.H.page;
    await spaGo(p, "/holder"); await visible(p.getByText(/^Văn bằng chờ nhận \(1\)/), 30000); const got = await acceptPending(p); await sleep(1500);
    const n = await inVault();
    rec("K3", "van bang gui cho khoa cu (truoc luc doi) van mo va nhan duoc bang vi da doi khoa", "2 van bang trong ket", `${got} ${n}`, got && n === 2);
    const bad = await verify(oldLink, "lien-ket-cu");
    rec("K3b", "lien ket tao truoc khi doi khoa: khong dat, noi phai tao lai", "Khong xac minh duoc + 'đã đổi khoá'", bad.verdict, !isReal(bad) && /đã đổi khoá/.test(bad.text));
    const v = await verify(await share(2), "lien-ket-moi");
    rec("K3c", "lien ket moi ky bang khoa moi, gom ca van bang cu", "that", v.verdict, isReal(v));
  });

  await seg("K4-don-vi-cap-doi-khoa", async () => {
    const p = A.B.page; WORDS.B1 = await startRotation(A.B);
    const ok = await finished(A.B, ADDR.B, WORDS.B1);
    const hint = /Ký lại danh sách trạng thái/.test(await body(p));
    rec("K4", "B (don vi cap) doi khoa, duoc nhac ky lai danh sach trang thai", "xong + nhac", `${ok} ${hint} ${(await indexKey(ADDR.B)) === pubOf(WORDS.B1)}`, ok && hint && (await indexKey(ADDR.B)) === pubOf(WORDS.B1));
    const v = await verify(await share(2), "don-vi-da-doi-khoa");
    rec("K4b", "van bang cap TRUOC khi don vi doi khoa van hop le, con ten don vi", "that + ten", v.verdict, isReal(v) && v.text.includes(B_NAME));
    await spaGo(p, "/issuer"); await p.getByRole("tab", { name: "Văn bằng đã cấp" }).click();
    const box = section(p, "Danh sách trạng thái có chữ ký"); await box.waitFor({ timeout: 20000 });
    const need = await visible(box.getByText("Cần ký lại danh sách trạng thái"), 20000);
    const plain = !(await (await fetch(`${API}/status/${ADDR.B}/revocation`)).json()).proof;
    await box.getByRole("button", { name: "Ký lại cả hai danh sách" }).click(); await sleep(6000);
    const again = Boolean((await (await fetch(`${API}/status/${ADDR.B}/revocation`)).json()).proof);
    rec("K4c", "ban ky danh sach trang thai bang khoa cu bi bo, phai ky lai bang khoa moi", "nhac; phat ban khong ky; ky lai thi co chu ky", `${need} ${plain} ${again}`, need && plain && again);
    const iss = await issue("Người Học Một");
    await spaGo(A.H.page, "/account"); await spaGo(A.H.page, "/holder"); await visible(A.H.page.getByText(/^Văn bằng chờ nhận \(1\)/), 30000); await acceptPending(A.H.page); await sleep(1500);
    const n = await inVault(), v3 = await verify(await share(3), "ba-van-bang");
    rec("K4d", "B cap tiep bang khoa moi; van bang truoc va sau khi doi cung hop le trong mot lien ket", "cap duoc; 3 trong ket; that", `${iss} ${n} ${v3.verdict}`, iss && n === 3 && isReal(v3));
  });

  await seg("K5-dong-tab-giua-chung", async () => {
    const p = A.V.page;
    // Co yeu cau xac minh dang cho (gan voi khoa cu).
    await spaGo(p, "/verifier"); await p.getByRole("button", { name: "Tạo yêu cầu" }).click(); await p.getByLabel("Liên kết yêu cầu xác minh").waitFor({ timeout: 20000 });
    await spaGo(p, "/account"); const warned = await visible(p.getByText(/Yêu cầu xác minh bạn đang chờ trả lời sẽ bị huỷ/), 10000);
    let sent = false;
    await p.route(/\/v1\/transactions$/, async (r) => { if (r.request().method() !== "POST") return r.continue(); await r.fetch(); sent = true; await p.close(); }); // chuoi nhan giao dich roi tab bien mat
    WORDS.V1 = await startRotation(A.V).catch(() => null);
    for (let i = 0; i < 40 && !sent; i++) await sleep(250);
    const chainMoved = (await authKey(ADDR.V)) !== ADDR.V, indexOld = (await indexKey(ADDR.V)) === pubOf(WORDS.V);
    A.V.page = await A.V.ctx.newPage(); A.V.page.on("dialog", (d) => d.accept()); H.watch(A.V.page, "V");
    const q = A.V.page; await q.goto(UI + "/wallet"); await q.getByLabel("Mật khẩu ví").fill(PASS); await q.getByRole("button", { name: "Mở ví", exact: true }).click();
    await q.waitForURL(/\/(holder|issuer|admin)/, { timeout: 20000 });
    const mine = await H.myAddress(q), done = await visible(q.getByText("Đã đổi khoá ví"), 15000);
    rec("K5", "dong tab ngay sau khi chuoi nhan giao dich: mo lai vi bang mat khau cu la vao duoc bang khoa moi, dia chi giu nguyen", "chuoi da doi, chi muc con cu -> mo lai: cung dia chi, bao da doi, chi muc moi",
      `${warned} ${chainMoved} ${indexOld} ${mine === ADDR.V} ${done}`, warned && chainMoved && indexOld && mine === ADDR.V && done && (await indexKey(ADDR.V)) !== pubOf(WORDS.V));
    const p2 = await q.evaluate(() => Object.keys(sessionStorage).filter((k) => k.startsWith("vnu-vp-request:")).length);
    rec("K5b", "yeu cau xac minh gan voi khoa cu khong con treo tren may", "0", p2, p2 === 0);
  });

  await seg("K6-yeu-cau-dang-cho", async () => {
    const p = A.V.page;
    await sleep(500); await spaGo(p, "/verifier"); await p.getByRole("button", { name: "Tạo yêu cầu" }).click(); const l = p.getByLabel("Liên kết yêu cầu xác minh"); await l.waitFor({ timeout: 20000 });
    const link = await l.inputValue(), h = A.H.page;
    await spaGo(h, "/holder"); await spaGo(h, link.replace(UI, "")); await visible(h.getByText("Ai đang hỏi"), 15000); await sleep(1500);
    const fine = !/khoá hiện hành|không do chủ/.test(await body(h));
    WORDS.V2 = await startRotation(A.V); const ok = await finished(A.V, ADDR.V, WORDS.V2); const said = /Yêu cầu xác minh đang chờ đã bị huỷ/.test(await body(p));
    await h.reload(); await H.relogin(A.H).catch(() => {}); await spaGo(h, "/holder"); await spaGo(h, link.replace(UI, ""));
    const blocked = await visible(h.getByText(/không ký bằng khoá hiện hành/), 20000);
    if (!blocked) console.log("K6 trang H:", h.url().slice(0, 80), (await body(h)).replace(/\s+/g, " ").slice(0, 900));
    rec("K6", "ben hoi da doi khoa mot lan van tao yeu cau dung; doi lan nua thi yeu cau dang cho bi huy kem loi nhac, nguoi hoc mo yeu cau cu bi chan", "hop le -> huy co nhac -> chan",
      `${fine} ${ok} ${said} ${blocked}`, fine && ok && said && blocked);
  });

  await seg("K7-khoi-phuc-may-khac", async () => {
    A.N = await H.newActor(browser, "N"); const p = A.N.page;
    await p.goto(UI + "/wallet"); await p.getByRole("tab", { name: "Khôi phục ví" }).click();
    await p.getByLabel(/Cụm từ khôi phục/).fill(WORDS.H.join(" ")); await p.getByRole("button", { name: "Kiểm tra cụm từ" }).click();
    const refused = await visible(p.getByText(/Khoá này đã được thay trên chuỗi/), 20000); await H.inspect(A.N, "12-tu-cu");
    await H.restoreWallet(A.N, WORDS.H1); const mine = await H.myAddress(p);
    rec("K7", "may khac: 12 tu cu bi tu choi ro rang; 12 tu moi ra DUNG dia chi cu", "tu choi; cung dia chi", `${refused} ${mine === ADDR.H}`, refused && mine === ADDR.H);
    await p.getByText(/^Khoá cũ để mở văn bằng/).click(); await p.locator("#old-key").fill(WORDS.H.join(" ")); await p.locator("#old-key-pass").fill(PASS);
    await p.getByRole("button", { name: "Mở khoá cũ" }).click();
    const added = await visible(p.getByText(/Khoá cũ để mở văn bằng trước khi đổi khoá \(1 khoá\)/), 30000);
    rec("K7b", "them 12 tu cu de mo van bang gui cho khoa cu", "1 khoa cu", added, added);
  });

  await seg("K9-lan-doi-do-luc-mat-chuoi", async () => {
    const a = A.N, p = a.page, pat = "**/v1/view", WARN = p.getByText("Có một lần đổi khoá chưa xong"), DOWN = p.getByText("Chưa hỏi được chuỗi");
    await spaGo(p, "/account"); const said = await visible(p.getByText(/Giữ 12 từ cũ/).first(), 20000);
    rec("K9a", "truoc va sau khi doi khoa deu dan GIU 12 tu cu", "co cau 'Giữ 12 từ cũ'", said, said);
    await p.locator("#rot-pass").fill(PASS); await p.getByRole("button", { name: "Tạo khoá mới" }).click(); await p.getByText("Bấm để hiện 12 từ").waitFor({ timeout: 30000 }); // khoa moi da nam tren may, chua xac nhan
    H.allow.push({ re: /http503 .*\/v1\/view/, why: "K9 nut khong tra loi luc mo trang tai khoan" });
    await p.route(pat, (r) => r.fulfill({ status: 503, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: '{"message":"ban"}' }));
    await H.relogin(a); await spaGo(p, "/account");
    const warned = await visible(WARN, 20000), down = await visible(DOWN, 20000); await H.inspect(a, "doi-khoa-mat-chuoi");
    await p.unroute(pat); if (down) await section(p, "Đổi khoá ví").getByRole("button", { name: "Thử lại" }).click();
    const back = await visible(p.getByRole("button", { name: "Làm tiếp" }), 20000), still = await WARN.count();
    rec("K9", "mat chuoi: van hien lan doi khoa do va bao chua hoi duoc chuoi; thu lai thi lam tiep duoc", "canh bao; bao mat chuoi; nut 'Làm tiếp'", `${warned} ${down} ${back} ${still}`, warned && down && back && still === 1);
    if (back) { await p.getByRole("button", { name: "Huỷ lần đổi khoá dở" }).click(); await visible(p.getByRole("button", { name: "Tạo khoá mới" }), 20000); }
  });

  // v3: BO K8 (goi chua co module key_history => khong hien muc doi khoa). Goi v3 luon co key_history, khong con duong "thieu ham" (isFunctionMissing da go,
  // frontend/src/lib/accountKey.ts: "v3: goi luon co key_history"). Ly do: dac ta doi (DECISION_LOG 145.43).
} catch (e) { rec("FATAL", "pha dk bi ngat", "chay het", String(e.message).split("\n")[0], false); console.error(e); }
finally {
  await H.ctl({ keyHistory: false }).catch(() => {});
  H.step = "tong-hop";
  for (const [id, desc, f] of [
    ["X1", "khong cham chuoi that / ra ngoai localhost", (k) => ["CHAM-CHUOI-THAT", "REQUEST-RA-NGOAI"].includes(k)],
    ["X2", "khong loi trinh duyet", (k) => ["console.error", "pageerror", "requestfailed"].includes(k)],
    ["X3", "khong HTTP >= 400 bat ngo", (k) => /^http\d/.test(k)],
    ["X4", "khong cuon ngang 390px, van ban tho, nut ket", (k) => ["cuon-ngang-390", "van-ban-loi", "nut-ket-disabled", "trang-trang"].includes(k)],
  ]) { const xs = H.findings.filter((x) => f(x.kind)); rec(id, desc, "0", xs.map((x) => `${x.kind} ${x.text}`).join(" ; ") || "0", xs.length === 0); }
  H.report(); await browser.close();
}
