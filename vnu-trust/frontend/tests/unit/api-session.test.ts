// UT.api-01..05 (X2.3): lop api.ts khong duoc goi mang tuyen can phien khi khong co phien,
// va moi useQuery goi tuyen can phien phai co `enabled`.
// Chay: cd frontend && node --import tsx --test tests/unit/api-session.test.ts
//   (tsx: ln -s hoac NODE_PATH ../tests/node_modules; xem README ca nay)
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

// sessionStorage gia (Node khong co).
const store = new Map<string, string>();
(globalThis as any).sessionStorage = {
  getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
};

type Call = { url: string; init: RequestInit };
let calls: Call[] = [];
(globalThis as any).fetch = async (url: string, init: RequestInit) => {
  calls.push({ url, init });
  return new Response(JSON.stringify({ success: true, data: { ok: true } }), { status: 200 });
};

const { api, session, ApiError } = await import("../../src/lib/api");

const reset = () => { calls = []; store.clear(); };

test("UT.api-01 session rong: api.get tuyen can phien KHONG goi fetch, nem ApiError 401", async () => {
  reset();
  await assert.rejects(
    () => api.get("/holder/shares"),
    (e: any) => e instanceof ApiError && e.status === 401,
  );
  assert.equal(calls.length, 0, "khong duoc goi mang khi chua co phien");
});

test("UT.api-02 session rong: post/put/del tuyen can phien cung khong goi fetch", async () => {
  reset();
  for (const f of [() => api.post("/x", { a: 1 }), () => api.put("/x", { a: 1 }), () => api.del("/x")]) {
    await assert.rejects(f, (e: any) => e instanceof ApiError && e.status === 401);
  }
  assert.equal(calls.length, 0);
});

test("UT.api-03 session rong: getAnonymous/postAnonymous van goi fetch, khong kem Bearer", async () => {
  reset();
  await api.getAnonymous("/public/x");
  await api.postAnonymous("/inbox/poll", { t: 1 });
  assert.equal(calls.length, 2);
  for (const c of calls) assert.equal((c.init.headers as any).authorization, undefined);
});

test("UT.api-04 co token: api.get goi fetch kem Bearer", async () => {
  reset();
  session.set("tok123");
  await api.get("/holder/shares");
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/holder\/shares$/);
  assert.equal((calls[0].init.headers as any).authorization, "Bearer tok123");
});

// ---- Ra tinh: useQuery goi api.* can phien ma thieu `enabled` ----
function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(n)) out.push(p);
  }
  return out;
}

/** Lay doan useQuery( ... ) can bang ngoac (bo qua chuoi/template don gian). */
function callBody(src: string, open: number): string {
  let depth = 0, q: string | null = null;
  for (let i = open; i < src.length; i++) {
    const ch = src[i];
    if (q) { if (ch === "\\") i++; else if (ch === q) q = null; continue; }
    if (ch === '"' || ch === "'" || ch === "`") { q = ch; continue; }
    if (ch === "(") depth++;
    else if (ch === ")" && --depth === 0) return src.slice(open, i + 1);
  }
  return src.slice(open);
}

export function scanMissingEnabled(root: string): string[] {
  const bad: string[] = [];
  for (const f of walk(root)) {
    const src = readFileSync(f, "utf8");
    for (const m of src.matchAll(/\buseQuery\s*(?:<[^>(]*>)?\s*\(/g)) {
      const open = m.index! + m[0].length - 1;
      const body = callBody(src, open);
      const needsSession = /\bapi\s*\.\s*(get|post|put|del)\s*(<[^>]*>)?\s*\(/.test(body);
      if (needsSession && !/\benabled\b/.test(body)) {
        const line = src.slice(0, m.index).split("\n").length;
        bad.push(`${f}:${line}`);
      }
    }
  }
  return bad;
}

test("UT.api-05 ra tinh: useQuery goi api.get/post/put/del phai co `enabled`", () => {
  const bad = scanMissingEnabled(join(process.cwd(), "src"));
  console.log(`useQuery thieu enabled (${bad.length}):\n` + bad.map((b) => "  " + b).join("\n"));
  assert.deepEqual(bad, [], "useQuery can phien thieu enabled");
});

// ---- UT.api-06: tuyen CONG KHAI (router.go) khong duoc goi bang api.get/post/put/del (can phien) ----
// Tuyen cong khai = dong mux.Handle boc `httpx.Handler(` hoac `limited(` (auth/challenge, auth/verify)
// ma KHONG boc authed/role/onchain/staff/council. Goi bang api.* luc chua co phien se nem 401 ma khong fetch
// (rao 147.0b) nen dang nhap / ghi danh / tra cuu hong. Phai dung getAnonymous/postAnonymous.
// Ngoai le: tuyen cong khai khong co; /verify/share/{token}/record la authed nen khong nam trong tap nay.
const ROUTER = join(process.cwd(), "..", "backend-go", "internal", "handlers", "router.go");

export function publicRoutes(routerSrc: string): { method: string; re: RegExp; pat: string }[] {
  // Hang so duong dan dung trong router (vd. vpRequestsPath).
  const consts: Record<string, string> = {};
  for (const m of routerSrc.matchAll(/\b(\w+)\s*=\s*"(\/api[^"]*)"/g)) consts[m[1]] = m[2];
  for (const f of readdirSync(join(ROUTER, ".."))) {
    if (!f.endsWith(".go")) continue;
    const s = readFileSync(join(ROUTER, "..", f), "utf8");
    for (const m of s.matchAll(/\b(\w+Path)\s*=\s*"(\/api[^"]*)"/g)) consts[m[1]] = m[2];
  }
  const out: { method: string; re: RegExp; pat: string }[] = [];
  for (const line of routerSrc.split("\n")) {
    const m = line.match(/mux\.Handle\(\s*(.+)$/);
    if (!m) continue;
    const rest = m[1];
    if (/\b(authed|role|onchain|staff|council)\(/.test(rest)) continue;
    // 24/12/2026: router.go bọc tuyến công khai thêm public( (trần đồng thời chuỗi) và <tên>Gate.wrap( (tuyến đăng ký ví).
    if (!/httpx\.Handler\(|\blimited\(|\bpublic\(|\w+Gate\.wrap\(/.test(rest)) continue;
    // Chuoi dau: "METHOD /api/..." hoac "METHOD "+hang+"/suffix"
    const head = rest.match(/^"(GET|POST|PUT|DELETE) ([^"]*)"(?:\s*\+\s*(\w+)(?:\s*\+\s*"([^"]*)")?)?/);
    if (!head) continue;
    let path = head[2];
    if (head[3]) { assert.ok(consts[head[3]], `router.go dung hang ${head[3]} khong tra duoc`); path += consts[head[3]] + (head[4] ?? ""); }
    if (!path.startsWith("/api/")) continue; // /health cho ha tang
    const rel = path.slice(4); // bo "/api"
    const re = new RegExp("^" + rel.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\{[^}]+\}/g, "[^/]+") + "$");
    out.push({ method: head[1], re, pat: `${head[1]} ${rel}` });
  }
  return out;
}

const VERB: Record<string, string> = { get: "GET", post: "POST", put: "PUT", del: "DELETE" };

export function scanPublicViaSession(srcRoot: string, routes: ReturnType<typeof publicRoutes>): string[] {
  const bad: string[] = [];
  const call = /\bapi\s*\.\s*(get|post|put|del)\s*(?:<[^()]*?>)?\s*\(\s*(["'`])((?:\\.|(?!\2)[^\\])*)\2/g;
  for (const f of walk(srcRoot)) {
    if (f.endsWith(join("lib", "api.ts"))) continue;
    const src = readFileSync(f, "utf8");
    for (const m of src.matchAll(call)) {
      let p = m[3];
      if (p.startsWith("${")) continue; // duong dan dong hoan toan: khong ket luan duoc
      p = p.split("?")[0].replace(/\$\{[^}]*\}/g, "X");
      const hit = routes.find((r) => r.method === VERB[m[1]] && r.re.test(p));
      if (hit) bad.push(`${f}:${src.slice(0, m.index).split("\n").length}  api.${m[1]}("${m[3]}")  <-  ${hit.pat}`);
    }
  }
  return bad;
}

test("UT.api-06 ra tinh: tuyen cong khai (router.go) phai goi bang getAnonymous/postAnonymous, khong api.get/post", () => {
  const routes = publicRoutes(readFileSync(ROUTER, "utf8"));
  // Bao dam bo quet khong rong/lech: cac tuyen da biet phai nam trong tap cong khai, tuyen authed thi khong.
  const pats = routes.map((r) => r.pat);
  for (const want of ["GET /lookup", "POST /entities/register", "POST /auth/challenge", "POST /auth/verify",
    "GET /did/by-address/{address}", "POST /inbox/open-batch", "GET /verify/share/{token}", "POST /vp-requests/{id}/answer"]) {
    assert.ok(pats.includes(want), `thieu tuyen cong khai ${want}; co: ${pats.join(" | ")}`);
  }
  for (const no of ["POST /verify/share/{token}/record", "POST /vp-requests", "GET /auth/me", "GET /holder/shares"]) {
    assert.ok(!pats.includes(no), `tuyen ${no} la authed, khong duoc nam trong tap cong khai`);
  }
  const bad = scanPublicViaSession(join(process.cwd(), "src"), routes);
  console.log(`tuyen cong khai: ${routes.length}; goi sai bang api.* (${bad.length}):\n` + bad.map((b) => "  " + b).join("\n"));
  assert.deepEqual(bad, [], "tuyen cong khai phai dung getAnonymous/postAnonymous");
});
