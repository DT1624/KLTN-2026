// Kiem thu src/lib/pendingIndex.ts (H-1: hang doi "da len chuoi nhung chua ghi chi muc"):
//   ../tests/node_modules/.bin/tsx tests/pending-check.ts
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

// 147.0b: api.get/post khong goi mang khi chua co phien (ApiError 401). Cac ca nay kiem tuyen CAN phien qua fetch gia,
// nen dat san mot phien gia (truoc 147.0b fetch gia tra loi bat ke Bearer).
(globalThis as any).sessionStorage ??= { getItem: () => "test-session-token", setItem: () => {}, removeItem: () => {} };
let failed = 0, total = 0;
const check = (name: string, ok: boolean, detail = "") => {
  total++;
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};

// ---------- IndexedDB gia (v2: hai kho; CSDL nho phien ban + cac kho giua cac lan open) ----------
type Rec = Record<string, unknown> & { id: string };
/** Kho theo ten, ton tai giua cac lan mo (nhu CSDL that). `store` la kho "pending" (ban 1) de cac ca cu dung nguyen. */
const dbStores = new Map<string, Map<string, Rec>>();
let dbVersion = 0;
const openedVersions: number[] = [];
let openMode: "ok" | "error" = "ok";
const later = (fn: () => void) => setTimeout(fn, 0);
function fakeRequest<T>(compute: () => T) {
  const req: { result?: T; onsuccess?: () => void; onerror?: () => void } = {};
  later(() => { req.result = compute(); req.onsuccess?.(); });
  return req;
}
const storeOf = (n: string) => { const s = dbStores.get(n); if (!s) throw new Error("NotFoundError: kho " + n); return s; };
const store = { has: (k: string) => storeOf("pending").has(k), clear: () => { for (const s of dbStores.values()) s.clear(); } };
(globalThis as any).indexedDB = {
  open(_name: string, version: number) {
    openedVersions.push(version);
    const req: any = {};
    later(() => {
      if (openMode === "error") { req.onerror?.(); return; }
      const names = { contains: (n: string) => dbStores.has(n) };
      req.result = {
        objectStoreNames: names,
        createObjectStore: (n: string) => { dbStores.set(n, new Map()); },
        transaction: (n: string) => {
          const s = storeOf(n);
          return { objectStore: () => ({
            put: (rec: Rec) => fakeRequest(() => { s.set(rec.id, structuredClone(rec)); return rec.id; }),
            delete: (id: string) => fakeRequest(() => { s.delete(id); return undefined; }),
            getAll: () => fakeRequest(() => [...s.values()].map((x) => structuredClone(x))),
          }) };
        },
      };
      if (version > dbVersion) { const old = dbVersion; dbVersion = version; req.onupgradeneeded?.({ oldVersion: old }); }
      req.onsuccess?.();
    });
    return req;
  },
};

// ---------- fetch gia ----------
interface Call { url: string; method: string; body: unknown; storedAtCall: boolean; }
const calls: Call[] = [];
let reply: { status: number; json: unknown } = { status: 200, json: { success: true, data: { ok: true } } };
/** Tra loi theo duong dan (de dung cho lo nhieu buoc): tra undefined thi dung `reply`. */
let replyFor: ((url: string, n: number) => { status: number; json: unknown } | undefined) | null = null;
(globalThis as any).fetch = async (url: string, init: { method: string; body?: string }) => {
  const body = init.body ? JSON.parse(init.body) : undefined;
  calls.push({ url, method: init.method, body, storedAtCall: body?.txHash ? store.has(body.txHash) : false });
  const r = replyFor?.(url, calls.length) ?? reply;
  return { ok: r.status < 400, status: r.status, text: async () => JSON.stringify(r.json) };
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

// 7. IndexedDB v2 (v3: kho "batches" cho lo nhieu buoc)
const ROOT = "0x" + "9a".repeat(32);
const mkParts = (n: number) => Array.from({ length: n }, (_, i) => [{ vcId: `urn:uuid:p${i}`, statusIndex: i }]) as any;
const mkBatch = (id: string, over: Record<string, unknown> = {}) => ({
  id, owner: OWNER, label: "lo " + id.slice(0, 6), createdAt: 1000,
  register: { txHash: id, root: ROOT, vcType: 1, start: 0, count: 3 }, registered: false, parts: mkParts(3), done: 0, ...over,
}) as any;
{
  dbStores.clear(); dbVersion = 0; openedVersions.length = 0;
  const m7 = await load("v2");
  await m7.listPending(OWNER);
  check("7a mo CSDL phien ban 2, co du hai kho 'pending' + 'batches'", openedVersions.join() === "2" && dbVersion === 2 && dbStores.has("pending") && dbStores.has("batches"), `${openedVersions} v${dbVersion} ${[...dbStores.keys()]}`);
}
{
  // nang cap tu ban 1: kho cu + ban ghi cu con nguyen, kho moi tao them
  dbStores.clear(); dbStores.set("pending", new Map([[tx("a"), { id: tx("a"), owner: OWNER, path: "/issuer/credentials", body: mkBody(tx("a")), createdAt: 5, label: "ban ghi cu" } as Rec]]));
  dbVersion = 1; openedVersions.length = 0;
  const mu = await load("upgrade");
  const old = await mu.listPending(OWNER);
  check("7b nang cap v1 -> v2: ban ghi o kho cu KHONG mat (nguyen noi dung)", old.length === 1 && old[0].id === tx("a") && old[0].label === "ban ghi cu" && JSON.stringify(old[0].body) === JSON.stringify(mkBody(tx("a"))), JSON.stringify(old.map((x) => x.id)));
  check("7b nang cap: kho 'batches' duoc tao them, rong; phien ban len 2", dbStores.has("batches") && (await mu.listPendingBatches(OWNER)).length === 0 && dbVersion === 2);
  check("7b hai kho tach nhau: lo vao 'batches' khong hien o listPending", (await mu.savePendingBatch(mkBatch(tx("b")))) === true && (await mu.listPending(OWNER)).length === 1 && (await mu.listPendingBatches(OWNER)).length === 1);
  await mu.removePendingBatch(tx("b")); await mu.removePending(tx("a"));
}
const mb = await load("batch");
{
  await mb.savePendingBatch(mkBatch(tx("2"), { createdAt: 20 })); await mb.savePendingBatch(mkBatch(tx("1"), { createdAt: 10 })); await mb.savePendingBatch(mkBatch(tx("3"), { owner: OTHER }));
  const mine = await mb.listPendingBatches(OWNER.toUpperCase().replace("0X", "0x"));
  check("7c listPendingBatches: chi cua owner (khong phan biet hoa/thuong), cu nhat truoc", mine.map((x: any) => x.id).join() === `${tx("1")},${tx("2")}`, JSON.stringify(mine.map((x: any) => x.id)));
  for (const i of ["1", "2", "3"]) await mb.removePendingBatch(tx(i));
  check("7c removePendingBatch xoa het", (await mb.listPendingBatches(OWNER)).length === 0 && (await mb.listPendingBatches(OTHER)).length === 0);
}
{
  // 7d: ghi tron ven lo 3 phan
  calls.length = 0; replyFor = (url) => (url.endsWith("/items") ? { status: 200, json: { success: true, data: { inserted: 2, unchanged: 1 } } } : { status: 201, json: { success: true, data: { ok: true } } });
  const b = mkBatch(tx("4")); const prog: string[] = [];
  const r = await mb.uploadPendingBatch(b, (d: number, t: number) => prog.push(`${d}/${t}`));
  check("7d lo 3 phan: 1 yeu cau dang ky + 3 yeu cau tai, dung thu tu va duong dan", calls.map((c) => c.url).join() === `/api-go/issuer/batches,/api-go/issuer/batches/${ROOT}/items,/api-go/issuer/batches/${ROOT}/items,/api-go/issuer/batches/${ROOT}/items`, calls.map((c) => c.url).join());
  check("7d dang ky gui dung than register; moi phan gui dung phan cua no theo thu tu", JSON.stringify(calls[0].body) === JSON.stringify(b.register) && [0, 1, 2].every((i) => JSON.stringify(calls[i + 1].body) === JSON.stringify({ items: b.parts[i] })));
  check("7d cong don inserted/unchanged qua cac phan (3x2, 3x1); bao tien do 0/3..3/3; ban ghi cho bi xoa", r.inserted === 6 && r.unchanged === 3 && prog.join() === "0/3,1/3,2/3,3/3" && (await mb.listPendingBatches(OWNER)).length === 0, `${JSON.stringify(r)} ${prog}`);
}
{
  // 7e: dut o phan thu 2 (chi so 1): giu ban ghi voi done=1, registered=true; tiep tuc tu phan k, khong dang ky lai
  calls.length = 0; let itemN = 0;
  replyFor = (url) => (url.endsWith("/items") ? (++itemN === 2 ? { status: 503, json: { success: false, error: "Máy chủ bận" } } : { status: 200, json: { success: true, data: { inserted: 1, unchanged: 0 } } }) : { status: 201, json: { success: true, data: {} } });
  const b = mkBatch(tx("5")); await mb.savePendingBatch(b);
  let msg = ""; try { await mb.uploadPendingBatch(b); } catch (e) { msg = (e as Error).message; }
  const kept = (await mb.listPendingBatches(OWNER))[0];
  check("7e dut o phan 2: nem loi 'moi ghi chi muc 1/3 phan' kem ly do, chi nut 'Ghi tiep chi muc'", /mới ghi chỉ mục 1\/3 phần/.test(msg) && /Máy chủ bận/.test(msg) && /Ghi tiếp chỉ mục/.test(msg), msg);
  check("7e ban ghi duoc GIU voi registered=true, done=1 (tien do thuc su ghi xuong kho)", !!kept && kept.registered === true && kept.done === 1 && kept.parts.length === 3, JSON.stringify(kept && { r: kept.registered, d: kept.done }));
  calls.length = 0; replyFor = (url) => (url.endsWith("/items") ? { status: 200, json: { success: true, data: { inserted: 1, unchanged: 0 } } } : { status: 201, json: { success: true, data: {} } });
  const r = await mb.uploadPendingBatch(kept);
  check("7e tiep tuc: KHONG dang ky lai, chi tai phan 2 va 3 (tu phan k = done)", calls.length === 2 && calls.every((c) => c.url.endsWith("/items")) && JSON.stringify(calls[0].body) === JSON.stringify({ items: kept.parts[1] }) && JSON.stringify(calls[1].body) === JSON.stringify({ items: kept.parts[2] }), calls.map((c) => c.url + JSON.stringify(c.body)).join(" | "));
  check("7e xong: ban ghi bi xoa; chi dem phan vua tai (2)", r.inserted === 2 && (await mb.listPendingBatches(OWNER)).length === 0, JSON.stringify(r));
}
{
  // 7f: 409 "Goc Merkle nay da duoc ghi nhan" khi dang ky => coi nhu xong buoc 1, tiep tuc tai
  calls.length = 0;
  replyFor = (url) => (url.endsWith("/items") ? { status: 200, json: { success: true, data: { inserted: 0, unchanged: 3 } } } : { status: 409, json: { success: false, error: "Gốc Merkle này đã được ghi nhận" } });
  const b = mkBatch(tx("6"), { parts: mkParts(1) }); let msg = "";
  let r: any; try { r = await mb.uploadPendingBatch(b); } catch (e) { msg = (e as Error).message; }
  check("7f 409 'da duoc ghi nhan': coi la xong buoc 1, van tai phan, khong bao loi", msg === "" && r?.unchanged === 3 && calls.length === 2 && calls[1].url.endsWith("/items"), `${msg} ${calls.map((c) => c.url)}`);
  // 409 khac (vd. chi so ke tiep) KHONG duoc nuot
  calls.length = 0; replyFor = () => ({ status: 409, json: { success: false, error: "start không còn là chỉ số kế tiếp" } });
  const b2 = mkBatch(tx("7")); await mb.savePendingBatch(b2); msg = "";
  try { await mb.uploadPendingBatch(b2); } catch (e) { msg = (e as Error).message; }
  const k2 = (await mb.listPendingBatches(OWNER))[0];
  check("7f 409 khac khong phai 'da ghi nhan': ném lỗi, ghi rõ 'chua dang ky lo', ban ghi giu registered=false", /được 0 phần \(chưa đăng ký lô\)/.test(msg) && calls.length === 1 && k2?.registered === false, `${msg} ${calls.length}`);
  await mb.removePendingBatch(tx("7"));
  // loi 500 khi dang ky
  calls.length = 0; replyFor = () => ({ status: 500, json: { success: false, error: "Lỗi máy chủ" } });
  const b3 = mkBatch(tx("8")); msg = "";
  try { await mb.uploadPendingBatch(b3); } catch (e) { msg = (e as Error).message; }
  check("7f loi 500 khi dang ky: ném, khong tai phan nao", /chưa đăng ký lô/.test(msg) && calls.length === 1);
  replyFor = null;
}

console.log(`\nHang doi chi muc cho (H-1): ${total - failed}/${total} dat`);
process.exit(failed ? 1 : 0);
