// B2 (TASK 150.11): the "Nhieu lien ket" cua trang Xac minh trong trinh duyet that: dan 3 lien ket (1 hop le, 1 bi thu hoi, 1 hong),
// xem ba nhom ket qua, tai CSV (khong co khoa), va khong cuon ngang o be rong 390 px.
// Chi can Vite (VITE_API_GO_URL=http://localhost:4181/api, VITE_CHAIN_FULLNODE=http://127.0.0.1:4189/v1): moi yeu cau toi dich vu va
// fullnode bi chan bang route va tra loi tu du lieu gia dung o day (ban ma, chu ky, cay Merkle THAT).
//   UI_BASE=http://localhost:4180 ../node_modules/.bin/tsx bulk.mjs
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";
import { ed25519 } from "@noble/curves/ed25519";
import { findChrome, OUT } from "./lib.mjs";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage } from "../../frontend/src/lib/wallet.ts";
import { buildTree, leafOf } from "../../frontend/src/lib/merkle.ts";
import { encryptShare } from "../../frontend/src/lib/vcCrypto.ts";
import { chainReply, newBatch, newIssuer, newWorld, rootKeyOf } from "../../frontend/tests/support/fake-views-v3.ts";

const UI = process.env.UI_BASE ?? "http://localhost:4180";
const CHAIN = new URL(process.env.CHAIN_BASE ?? "http://127.0.0.1:4189");
const world = newWorld(), shares = new Map();

function mkWallet() {
  const priv = ed25519.utils.randomPrivateKey();
  const publicKeyHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(publicKeyHex);
  return { address, publicKeyHex, did: `did:vnu:${address}`, role: "issuer", label: "x", keyPair: { privateKey: priv, publicKeyHex, address } };
}
const issuer = mkWallet();
world.issuers.set(issuer.address, newIssuer());
async function mkShare(token, idx, name, revoked) {
  const holder = mkWallet(), now = new Date();
  const list = (p) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p) => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  const vc = {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
    validFrom: new Date(now.getTime() - 86_400_000).toISOString(),
    credentialSubject: { id: holder.did, "vnu:fullName": name, "vnu:major": "Cong nghe thong tin", "vnu:studentId": "22028334" },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
  const t = buildTree([leafOf(sha3_256Hex(vc))]);
  world.batches.set(rootKeyOf(t.root), newBatch({ issuer: issuer.address, vcType: 1, start: idx, count: 1, revokedIdx: new Set(revoked ? [idx] : []) }));
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [vc], created: now.toISOString() };
  const evidence = [{ vcId: vc.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: idx, merkleRoot: t.root, merkleProof: t.proofs[0], proofValue: signMessage(issuer, canonicalize(vc)) }];
  const enc = await encryptShare({ v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence });
  shares.set(token, enc.blob);
  return { token, key: enc.key, link: `${UI}/verify/${token}#k=${enc.key}` };
}

let rc = 0;
function verdict(ok, name, extra = "") { console.log(`${ok ? "DAT " : "LOI "} ${name}${ok ? "" : "  -> " + extra}`); if (!ok) rc = 1; }

const good = await mkShare("tokendathople01", 1, "Nguyen Van Dat", false);
const rev = await mkShare("tokenbithuhoi01", 2, "Tran Thi Thu", true);
const apiCalls = [], errors = [];
let views = 0, gate = null; // gate != null: giu cau tra loi kho chia se toi khi kich ban tha
const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "GET,POST,OPTIONS" };
const reply = (route, status, body) => route.fulfill({ status, headers: cors, contentType: "application/json", body: JSON.stringify(body) });

const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
try {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, locale: "vi-VN", acceptDownloads: true });
  await ctx.route("**/*", async (route) => {
    const req = route.request(), u = new URL(req.url());
    if (u.host === CHAIN.host) {
      if (req.method() === "OPTIONS") return reply(route, 200, {});
      if (req.method() !== "POST") return reply(route, 200, { chain_id: 2, ledger_version: "10", ledger_timestamp: String(Date.now() * 1000) });
      const b = JSON.parse(req.postData() ?? "{}");
      views++;
      const out = await chainReply(world, b.function, b.arguments);
      return out ? reply(route, 200, out) : reply(route, 404, { message: "khong co ham" });
    }
    if (u.port === "4181" || u.pathname.startsWith("/api/") || u.pathname.startsWith("/api-go/")) {
      if (req.method() === "OPTIONS") return reply(route, 200, {});
      apiCalls.push(`${req.method()} ${u.pathname}`);
      const m = u.pathname.match(/\/verify\/share\/([^/]+)$/);
      if (m && req.method() === "GET" && gate) await gate;
      if (m && req.method() === "GET" && shares.has(m[1])) return reply(route, 200, { success: true, data: { blob: shares.get(m[1]) } });
      return reply(route, 404, { success: false, error: "khong thay" });
    }
    if (!["localhost", "127.0.0.1"].includes(u.hostname)) return route.abort();
    return route.continue();
  });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto(`${UI}/verify`);
  await page.getByRole("tab", { name: "Nhiều liên kết" }).click();
  const box = page.getByLabel(/Liên kết chia sẻ, mỗi dòng một liên kết/);
  await box.fill([good.link, rev.link, "day khong phai lien ket"].join("\n"));
  await page.getByRole("button", { name: "Xác minh tất cả" }).click();
  const done = await page.getByText("Đã kiểm 3/3 liên kết.").waitFor({ timeout: 30000 }).then(() => true, () => false);
  const main = () => page.locator("main").innerText();
  verdict(done, "B2: 3 lien ket duoc kiem het (Da kiem 3/3)", (await main()).slice(0, 500));
  for (const [label, n] of [["Đạt", 1], ["Không đạt", 1], ["Chưa kiểm được", 1]]) {
    const c = await page.getByRole("button", { name: `${label}: ${n}`, exact: true }).count();
    verdict(c === 1, `B2: nhom "${label}: ${n}"`, (await main()).slice(0, 800));
  }
  const text = await main();
  verdict(text.includes("Nguyen Van Dat") && text.includes("Đã bị thu hồi") && text.includes("Không phải liên kết chia sẻ của hệ thống"),
    "B2: dong dat hien ho ten; dong thu hoi noi 'Da bi thu hoi'; dong hong noi ly do", text.slice(0, 900));
  await page.getByRole("button", { name: "Không đạt: 1", exact: true }).click();
  const filtered = await main();
  verdict(filtered.includes("Tran Thi Thu") && !filtered.includes("Nguyen Van Dat"), "B2: bam nhom 'Khong dat' chi con dong khong dat", filtered.slice(0, 500));
  await page.getByRole("button", { name: "Không đạt: 1", exact: true }).click();

  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForFunction(() => window.innerWidth === 390);
  const o1 = await overflow();
  await page.getByRole("button", { name: "Xuất CSV" }).click();
  await page.getByText("Tệp xuất có dữ liệu cá nhân").waitFor({ timeout: 10000 }).catch(() => {});
  const o2 = await overflow();
  fs.mkdirSync(OUT, { recursive: true });
  await page.screenshot({ path: path.join(OUT, "bulk-390.png"), fullPage: true });
  verdict(o1 <= 0 && o2 <= 0, "B2: khong cuon ngang o 390 px (ket qua, va khi mo canh bao xuat tep)", `tran ${o1}px / ${o2}px`);
  verdict((await main()).includes("Tệp xuất có dữ liệu cá nhân"), "B2: xuat tep co canh bao du lieu ca nhan truoc khi tai");
  const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 15000 }), page.getByRole("button", { name: "Tải xuống" }).click()]);
  const csv = fs.readFileSync(await dl.path(), "utf8");
  const lines = csv.trimEnd().split("\r\n");
  verdict(dl.suggestedFilename() === "ket-qua-xac-minh.csv" && csv.charCodeAt(0) === 0xfeff && lines.length === 4, "B2: tai duoc CSV co BOM, tieu de + 3 dong", `${dl.suggestedFilename()} ${lines.length}`);
  verdict(![good.key, rev.key].some((k) => csv.includes(k)) && !/#k=[A-Za-z0-9_-]/.test(csv) && csv.includes(`/verify/${good.token}`) && !csv.includes("day khong phai lien ket"),
    "B2: CSV khong chua khoa giai ma, khong chep dong hong", csv.slice(0, 600));
  verdict(/Không đạt,Đã bị thu hồi/.test(lines[2] ?? "") && /,Đạt,Hợp lệ,/.test(lines[1] ?? "") && /Chưa kiểm được/.test(lines[3] ?? ""), "B2: ba dong CSV dung ket qua theo thu tu", lines.slice(1).join(" | "));
  // GET /api/health la cua thanh trang thai chung, khong thuoc viec xac minh.
  const verifyCalls = apiCalls.filter((c) => c !== "GET /api/health");
  verdict(verifyCalls.length === 2 && verifyCalls.every((c) => /^GET .*\/verify\/share\/token/.test(c)) && !apiCalls.some((c) => c.startsWith("POST")),
    "B2: xac minh hang loat chi goi 2 GET kho chia se, khong POST (khong gui ban trinh bay len dich vu)", JSON.stringify(apiCalls));

  // Trang MOT lien ket (pages/Verify.tsx): mo lien ket roi bam ngay => dung 1 GET (dung lai ban dang tai cua phan xem truoc);
  // bam lan hai => them 1 GET; trang thai chuoi luon doc moi.
  const single = await ctx.newPage();
  single.on("pageerror", (e) => errors.push(e.message));
  apiCalls.length = 0; views = 0;
  let release;
  gate = new Promise((ok) => { release = ok; });
  const gets = () => apiCalls.filter((c) => c.startsWith("GET") && c.endsWith(`/verify/share/${good.token}`)).length;
  const button = single.getByRole("button", { name: "Xác minh", exact: true });
  // Mot luot: bam, cho co doc chuoi roi cho nut tro lai "Xac minh" (het "Dang xac minh").
  const press = async () => {
    const before = views;
    const read = single.waitForResponse((r) => new URL(r.url()).host === CHAIN.host && r.request().method() === "POST", { timeout: 30000 }).catch(() => null);
    await button.click();
    release(); // luot dau: phan xem truoc con dang tai luc bam
    await read;
    await single.locator("h2").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ/ }).first().waitFor({ timeout: 30000 }).catch(() => {});
    await single.waitForFunction(() => [...document.querySelectorAll("button")].some((b) => b.textContent.trim() === "Xác minh" && !b.disabled), null, { timeout: 30000 });
    await single.waitForLoadState("networkidle");
    return views - before;
  };
  const asked = single.waitForRequest((r) => r.method() === "GET" && r.url().endsWith(`/verify/share/${good.token}`), { timeout: 30000 });
  await single.goto(`${UI}/verify/${good.token}#k=${good.key}`);
  await asked;
  const v1 = await press();
  verdict(gets() === 1 && v1 >= 1, "A2/B2: mo lien ket roi bam Xac minh ngay (dang tai xem truoc) => 1 GET kho chia se, co doc chuoi", `GET=${gets()} view=${v1}`);
  gate = null;
  const v2 = await press();
  verdict(gets() === 2 && v2 >= 1, "A2/B2: bam lan hai => them dung 1 GET moi va doc chuoi moi", `GET=${gets()} view=${v2}`);
  verdict(errors.length === 0, "B2: khong loi trang", errors.join(" ; "));
} finally { await browser.close(); }
process.exit(rc);
