// Kiem thu src/lib/pendingIndex.ts (H-1: hang doi "da len chuoi nhung chua ghi chi muc"):
//   ../backend/node_modules/.bin/tsx scripts/pending-check.ts
//
// Ghi chu ve cach chay: Node khong co IndexedDB va frontend khong co fake-indexeddb, nen test dung
// MOT IndexedDB GIA toi thieu viet tay (open / transaction / put / delete / getAll, callback bat dong bo)
// va fetch gia. Do do test kiem LOGIC cua pendingIndex.ts (thu tu luu -> POST -> xoa, giu khi loi, gui lai
// dung than), KHONG kiem IndexedDB that cua trinh duyet. Module duoc bien dich bang esbuild voi
// import.meta.env = {} (vite thuong lam viec nay).
//
// Chung minh test chuyen do: PENDING_MUT_OLD / PENDING_MUT_NEW thay MOT doan nguyen van trong ma nguon
// (trong bo nho, khong sua tep) truoc khi bien dich.
import { buildSync } from "esbuild";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

let failed = 0, total = 0;
const check = (name: string, ok: boolean, detail = "") => {
  total++;
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};

// ---------- IndexedDB gia ----------
type Rec = Record<string, unknown> & { id: string };
const store = new Map<string, Rec>();
let openMode: "ok" | "error" = "ok";
const later = (fn: () => void) => setTimeout(fn, 0);
function fakeRequest<T>(compute: () => T) {
  const req: { result?: T; onsuccess?: () => void; onerror?: () => void } = {};
  later(() => { req.result = compute(); req.onsuccess?.(); });
  return req;
}
(globalThis as any).indexedDB = {
  open() {
    const req: any = {};
    later(() => {
      if (openMode === "error") { req.onerror?.(); return; }
      const names = new Set<string>();
      req.result = {
        objectStoreNames: { contains: (n: string) => names.has(n) },
        createObjectStore: (n: string) => { names.add(n); },
        transaction: () => ({
          objectStore: () => ({
            put: (rec: Rec) => fakeRequest(() => { store.set(rec.id, structuredClone(rec)); return rec.id; }),
            delete: (id: string) => fakeRequest(() => { store.delete(id); return undefined; }),
            getAll: () => fakeRequest(() => [...store.values()].map((x) => structuredClone(x))),
          }),
        }),
      };
      req.onupgradeneeded?.();
      req.onsuccess?.();
    });
    return req;
  },
};

// ---------- fetch gia ----------
interface Call { url: string; method: string; body: unknown; storedAtCall: boolean; }
const calls: Call[] = [];
let reply: { status: number; json: unknown } = { status: 200, json: { success: true, data: { ok: true } } };
(globalThis as any).fetch = async (url: string, init: { method: string; body?: string }) => {
  const body = init.body ? JSON.parse(init.body) : undefined;
  calls.push({ url, method: init.method, body, storedAtCall: body?.txHash ? store.has(body.txHash) : false });
  return { ok: reply.status < 400, status: reply.status, text: async () => JSON.stringify(reply.json) };
};

// ---------- nap module ----------
const here = dirname(fileURLToPath(import.meta.url));
const srcPath = resolve(here, "../src/lib/pendingIndex.ts");
function load(tag: string) {
  let src = readFileSync(srcPath, "utf8");
  const o = process.env.PENDING_MUT_OLD, n = process.env.PENDING_MUT_NEW ?? "";
  if (o !== undefined) {
    if (src.split(o).length !== 2) { console.log(`  FAIL  doan dot bien xuat hien ${src.split(o).length - 1} lan`); process.exit(2); }
    src = src.replace(o, () => n);
  }
  const out = buildSync({
    stdin: { contents: src + `\nexport const __tag = ${JSON.stringify(tag)}; // esbuild bo chu thich: dung export de moi lan nap la mot module rieng\n`, resolveDir: resolve(here, "../src/lib"), loader: "ts", sourcefile: "pendingIndex.ts" },
    bundle: true, format: "esm", platform: "node", write: false,
    define: { "import.meta.env": "{}" },
  }).outputFiles[0].text;
  return import("data:text/javascript;base64," + Buffer.from(out).toString("base64")) as Promise<typeof import("../src/lib/pendingIndex")>;
}

const OWNER = "0x" + "ab".repeat(32), OTHER = "0x" + "cd".repeat(32);
const tx = (c: string) => "0x" + c.repeat(64);
const mkBody = (txHash: string, extra: Record<string, unknown> = {}) => ({ txHash, root: "0x" + "11".repeat(32), vcType: 1, items: [{ vcId: "urn:uuid:x", note: "Tiếng Việt có dấu" }], ...extra });

const m = await load("main");

// 1. luu -> liet ke theo owner
{
  const t0 = Date.now();
  const okA = await m.savePending({ id: tx("2"), owner: OWNER, path: "/issuer/credentials", body: mkBody(tx("2")), createdAt: t0 + 10, label: "lo A" });
  const okB = await m.savePending({ id: tx("1"), owner: OWNER, path: "/issuer/credentials", body: mkBody(tx("1")), createdAt: t0, label: "lo B (cu hon)" });
  const okC = await m.savePending({ id: tx("3"), owner: OTHER, path: "/issuer/credentials", body: mkBody(tx("3")), createdAt: t0, label: "cua nguoi khac" });
  check("savePending tra true khi IndexedDB ghi duoc", okA && okB && okC);
  const mine = await m.listPending(OWNER.toUpperCase().replace("0X", "0x"));
  check("listPending: chi lay payload cua owner (khong phan biet hoa/thuong), cu nhat truoc",
    mine.length === 2 && mine[0].id === tx("1") && mine[1].id === tx("2"), JSON.stringify(mine.map((x) => x.id)));
  check("listPending: owner khac khong thay payload cua nguoi nay", (await m.listPending(OTHER)).map((x) => x.id).join() === tx("3"));
  await m.removePending(tx("1")); await m.removePending(tx("2")); await m.removePending(tx("3"));
  check("removePending xoa het", (await m.listPending(OWNER)).length === 0 && (await m.listPending(OTHER)).length === 0);
}

// 2. POST thanh cong -> xoa; payload da duoc luu TRUOC khi POST
{
  calls.length = 0; reply = { status: 200, json: { success: true, data: { root: "r", count: 1 } } };
  const body = mkBody(tx("4"));
  const r = await m.postIndexWithPending<{ root: string }>({ owner: OWNER, path: "/issuer/credentials", body, label: "lo OK" });
  check("postIndexWithPending thanh cong: tra ve du lieu cua server", r.root === "r", JSON.stringify(r));
  check("postIndexWithPending thanh cong: payload da nam trong hang doi TRUOC khi POST (luu -> POST)", calls.length === 1 && calls[0].storedAtCall === true);
  check("postIndexWithPending thanh cong: hang doi trong sau khi xong (da xoa)", (await m.listPending(OWNER)).length === 0);
  check("POST dung duong dan, phuong thuc va than", calls[0].method === "POST" && calls[0].url === "/api-go/issuer/credentials" && JSON.stringify(calls[0].body) === JSON.stringify(body), `${calls[0].method} ${calls[0].url}`);
}

// 3. POST loi -> giu; thong diep neu ro hau qua + li do server
const failBody = mkBody(tx("5"), { vcType: 2 });
{
  calls.length = 0; reply = { status: 400, json: { success: false, error: "items[0] (urn:uuid:x): DID người nhận không khớp địa chỉ ví người nhận" } };
  let msg = "";
  try { await m.postIndexWithPending({ owner: OWNER, path: "/issuer/credentials", body: failBody, label: "lo loi" }); } catch (e) { msg = (e as Error).message; }
  check("POST loi: nem loi noi ro 'da len chuoi nhung chua ghi duoc chi muc' kem ly do cua server",
    msg.includes("Giao dịch đã lên chuỗi nhưng chưa ghi được chỉ mục") && msg.includes("DID người nhận không khớp địa chỉ ví người nhận"), msg);
  check("POST loi: thong diep chi dung nut 'Ghi lai chi muc' (khong bao nhap tay ma giao dich)", msg.includes("Ghi lại chỉ mục") && !/dán|nhập tay/i.test(msg), msg);
  const kept = await m.listPending(OWNER);
  check("POST loi: payload duoc GIU, nguyen than (kem txHash that), dung owner/path/label",
    kept.length === 1 && kept[0].id === tx("5") && kept[0].owner === OWNER && kept[0].path === "/issuer/credentials" && kept[0].label === "lo loi"
    && JSON.stringify(kept[0].body) === JSON.stringify(failBody), JSON.stringify(kept.map((x) => x.id)));
}

// 4. retry that bai -> van giu; retry thanh cong -> gui DUNG than da luu, roi xoa
{
  const kept = (await m.listPending(OWNER))[0];
  if (!kept) {
    check("co payload cho de thu gui lai (khong co -> bo qua cac phep retry)", false);
    console.log(`\nHang doi chi muc cho (H-1): ${total - failed}/${total} dat`);
    process.exit(1);
  }
  calls.length = 0; reply = { status: 413, json: { success: false, error: "Thân yêu cầu quá lớn" } };
  let threw = false;
  try { await m.retryPending(kept); } catch { threw = true; }
  check("retryPending loi: nem loi va van giu payload", threw && (await m.listPending(OWNER)).length === 1);
  calls.length = 0; reply = { status: 200, json: { success: true, data: {} } };
  await m.retryPending(kept);
  check("retryPending thanh cong: gui dung than da luu (txHash, vcType=2, noi dung Unicode nguyen ven) toi dung duong dan",
    calls.length === 1 && calls[0].url === "/api-go/issuer/credentials" && JSON.stringify(calls[0].body) === JSON.stringify(failBody), JSON.stringify(calls[0]?.body)?.slice(0, 120));
  check("retryPending thanh cong: payload bi xoa khoi hang doi", (await m.listPending(OWNER)).length === 0);
}

// 5. bodyBytes
{
  check("bodyBytes dem BYTE UTF-8 (khong phai ky tu)", m.bodyBytes({ a: "é" }) === new TextEncoder().encode('{"a":"é"}').length && m.bodyBytes({ a: "é" }) === 10, String(m.bodyBytes({ a: "é" })));
  check("MAX_BODY_BYTES chua duoi 2 MB cua may chu", m.MAX_BODY_BYTES < 2 * 1024 * 1024 && m.MAX_BODY_BYTES >= 1_000_000, String(m.MAX_BODY_BYTES));
}

// 6. trinh duyet khong cho ghi IndexedDB -> savePending false; loi noi ro, khong bao 'duoc giu'
{
  openMode = "error";
  const m2 = await load("noidb");
  const saved = await m2.savePending({ id: tx("6"), owner: OWNER, path: "/x", body: mkBody(tx("6")), createdAt: 1, label: "x" });
  check("IndexedDB khong mo duoc: savePending tra false", saved === false);
  reply = { status: 500, json: { success: false, error: "Lỗi máy chủ" } };
  let msg = "";
  try { await m2.postIndexWithPending({ owner: OWNER, path: "/x", body: mkBody(tx("6")), label: "x" }); } catch (e) { msg = (e as Error).message; }
  check("IndexedDB khong mo duoc + POST loi: thong diep noi 'khong cho luu du lieu cho' (khong hua giu)",
    msg.includes("không cho lưu dữ liệu chờ") && !msg.includes("Dữ liệu được giữ"), msg);
  check("IndexedDB khong mo duoc: listPending tra rong (khong nem)", (await m2.listPending(OWNER)).length === 0);
  openMode = "ok";
}

console.log(`\nHang doi chi muc cho (H-1): ${total - failed}/${total} dat`);
process.exit(failed ? 1 : 0);
