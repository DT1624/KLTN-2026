// A2 (TASK 85.1): mac dinh trang Xac minh KHONG gui ban trinh bay (dang ro) len dich vu. Chi gui khi nguoi dung bat tuy chon.
// Dac ta moi: mo trang xac minh mac dinh va bam "Xac minh" => 0 request POST toi /api/verify/share/** cua backend.
// Chay (can Vite o :4180 voi VITE_API_GO_URL=http://localhost:4181/api, KHONG can backend/fullnode vi moi /api/** bi chan va gia lap):
//   UI_BASE=http://localhost:4180 node a2-verify-default.mjs
// Moi request den backend duoc dem; backend khong ton tai that (page.route tra loi thay).
import { execFileSync } from "node:child_process";
import { chromium } from "playwright-core";
import { findChrome } from "./lib.mjs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const UI = process.env.UI_BASE ?? "http://localhost:4180";
const here = path.dirname(fileURLToPath(import.meta.url));
const tsx = path.join(here, "../backend/node_modules/.bin/tsx");
// Tao blob chia se THAT bang chinh ma hoa cua giao dien (encryptShare), khong tu che dinh dang.
// payload v2 (co evidence => trinh duyet tu xac minh) hoac legacy (chi la VP tran, khong co v/evidence => chi may chu kiem duoc).
function seal(legacy) {
  return JSON.parse(execFileSync(tsx, ["-e", `
import { encryptShare } from "${path.join(here, "../frontend/src/lib/vcCrypto.ts")}";
const vp = { holder: "did:vnu:0x${"ab".repeat(32)}", verifiableCredential: [] };
(async () => { const r = await encryptShare(${legacy ? "vp" : "{ v: 2, vp, evidence: [] }"} as any); console.log(JSON.stringify(r)); })();
`], { encoding: "utf8" }).trim().split("\n").at(-1));
}
let sealed = seal(false);

let post = [], all = [];
const browser = await chromium.launch({ executablePath: findChrome(), headless: true, args: ["--no-sandbox"] });
const ctx = await browser.newContext();
const page = await ctx.newPage();
await ctx.route("**/*", (route) => {
  const u = new URL(route.request().url());
  if (u.pathname.startsWith("/api/") || (u.port === "4181")) {
    all.push(`${route.request().method()} ${u.pathname}`);
    if (route.request().method() === "POST" && /\/verify\/share\//.test(u.pathname)) post.push(u.pathname);
    if (route.request().method() === "GET" && /\/verify\/share\/[^/]+$/.test(u.pathname))
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ success: true, data: { blob: sealed.blob, expiresAt: new Date(Date.now() + 3600e3).toISOString() } }) });
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ success: true, data: { overallValid: true, checks: [] } }) });
  }
  if (!["localhost", "127.0.0.1"].includes(u.hostname)) return route.abort();
  return route.continue();
});
let rc = 0;
function verdict(ok, name, extra = "") { console.log(`${ok ? "DAT " : "LOI "} ${name}${ok ? "" : "  -> " + extra}`); if (!ok) rc = 1; }
async function runCase(sl, { checkbox }) {
  post = []; all = []; sealed = sl;
  await page.goto("about:blank");
  await page.goto(`${UI}/verify/tokentoken0001#k=${sl.key}`);
  if (checkbox) await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: "Xác minh", exact: true }).click();
  await page.locator("h2, [role=alert]").filter({ hasText: /Văn bằng thật|đều thật|Không xác minh được|Chưa xác minh được đầy đủ|Chưa có kết quả|phiên bản cũ/ }).first().waitFor({ timeout: 30000 }).catch(() => {});
  await new Promise((r) => setTimeout(r, 1500));
  return (await page.locator("main").innerText().catch(() => "?"));
}
try {
  // Ca 1 (A2 chinh): mac dinh, checkbox tat => 0 POST
  let body = await runCase(sealed, { checkbox: false });
  console.log("  (body: " + JSON.stringify(body.slice(0, 300)) + ")");
  verdict(post.length === 0, "A2: mo trang xac minh mac dinh + bam Xac minh => 0 POST /verify/share/**", `${post.length} POST: ${JSON.stringify(post)}`);
  console.log("  (moi request /api: " + JSON.stringify(all) + ")");
  // Ca 2: bat checkbox => dung 1 POST /verify/share/<token>
  await runCase(sealed, { checkbox: true });
  verdict(post.length === 1 && /^\/api\/verify\/share\/tokentoken0001(\/record)?$/.test(post[0]), "A2: bat checkbox => dung 1 POST /verify/share/<token>", `${post.length} POST: ${JSON.stringify(post)}`);
  // Ca 3: checkbox tat + payload cu (khong co ban client) => loi huong dan, 0 POST
  body = await runCase(seal(true), { checkbox: false });
  verdict(post.length === 0 && /Gửi bản trình bày lên máy chủ/.test(body) && /phiên bản cũ/.test(body), "A2: checkbox tat + payload cu (khong client) => loi huong dan bat checkbox, 0 POST", `POST=${post.length}; body=${JSON.stringify(body.slice(0, 300))}`);
} finally { await browser.close(); }
process.exit(rc);
