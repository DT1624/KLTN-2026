// UT.retry-01..05: lop api.ts tu goi lai khi may chu ban (429/503 + Retry-After). Chay:
//   cd frontend && node --import ../tests/node_modules/tsx/dist/esm/index.mjs --test tests/unit/api-retry.test.ts
// Dac ta: chi GET va POST /auth/challenge, /entities/register duoc goi lai; toi da 3 luot; Retry-After > 10 hoac khong co => 1 luot;
// het luot thi nem dung thong diep cu cua may chu; POST co he qua (auth/verify, vp-requests/*/read, issuer/*, gas/drip) khong bao gio gui lai.
import { test } from "node:test";
import assert from "node:assert/strict";

const store = new Map<string, string>([["vnu_trust_session", "PHIEN-GIA"]]);
(globalThis as any).sessionStorage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) };

// Dong ho gia: ghi thoi gian doi roi chay ngay.
const waits: number[] = [];
const realSetTimeout = globalThis.setTimeout;
(globalThis as any).setTimeout = (f: () => void, ms = 0) => { waits.push(ms); return realSetTimeout(f, 0); };

let script: Array<{ status: number; retryAfter?: string }> = [];
let calls = 0;
let during: boolean[] = [];
(globalThis as any).fetch = async () => {
  calls++;
  during.push(retryWait.active());
  const s = script.shift() ?? script.at(-1) ?? { status: 200 };
  return s.status === 200 ? new Response(JSON.stringify({ success: true, data: { ok: 1 } }), { status: 200 })
    : new Response(JSON.stringify({ success: false, error: "may chu dang ban" }), { status: s.status, headers: s.retryAfter ? { "retry-after": s.retryAfter } : {} });
};
const { api, ApiError, retryWait } = await import("../../src/lib/api");

const reset = (s: typeof script) => { script = s; calls = 0; waits.length = 0; during = []; };
const busy = (status: number, retryAfter?: string) => Array.from({ length: 10 }, () => ({ status, ...(retryAfter ? { retryAfter } : {}) }));
const fails = (status: number) => (e: unknown) => e instanceof ApiError && e.status === status && e.message === "may chu dang ban";

test("UT.retry-01 GET 429/503 co Retry-After <= 10: toi da 3 luot, doi dung Retry-After, nem thong diep cu, retryWait ve false", async () => {
  for (const [status, ra] of [[429, "1"], [503, "10"]] as const) {
    reset(busy(status, ra));
    await assert.rejects(() => api.getAnonymous("/x"), fails(status));
    assert.equal(calls, 3);
    assert.equal(waits.length, 2);
    assert.ok(waits.every((ms) => ms >= Number(ra) * 1000 && ms < Number(ra) * 1000 + 1000), String(waits));
    assert.deepEqual(during, [false, true, true]);
    assert.equal(retryWait.active(), false);
  }
});

test("UT.retry-02 thanh cong sau mot lan ban: 2 luot, tra du lieu, retryWait ve false", async () => {
  reset([{ status: 429, retryAfter: "2" }, { status: 200 }]);
  assert.deepEqual(await api.get("/x"), { ok: 1 });
  assert.equal(calls, 2);
  assert.equal(retryWait.active(), false);
});

test("UT.retry-03 Retry-After 11, 3600, khong co; hoac ma khac 429/503: 1 luot", async () => {
  for (const s of [busy(429, "11"), busy(429, "3600"), busy(429), busy(503), busy(500, "1"), busy(404, "1")]) {
    const status = s[0]!.status;
    reset(s);
    await assert.rejects(() => api.getAnonymous("/x"), fails(status));
    assert.equal(calls, 1, `status ${status} retry-after ${s[0]!.retryAfter}`);
    assert.equal(waits.length, 0);
    assert.equal(retryWait.active(), false);
  }
});

test("UT.retry-04 POST co he qua va PUT/DELETE: 1 luot", async () => {
  for (const f of [
    () => api.postAnonymous("/auth/verify", {}), () => api.postAnonymous("/vp-requests/abc/read", {}), () => api.post("/issuer/credentials", {}),
    () => api.post("/gas/drip", {}), () => api.put("/issuer/majors", {}), () => api.del("/holder/shares/abc"),
  ]) {
    reset(busy(429, "1"));
    await assert.rejects(f, fails(429));
    assert.equal(calls, 1);
    assert.equal(waits.length, 0);
  }
});

test("UT.retry-05 auth/challenge va entities/register duoc thu lai; getAnonymous retry:false thi khong", async () => {
  for (const p of ["/auth/challenge", "/entities/register"]) {
    reset(busy(429, "1"));
    await assert.rejects(() => api.postAnonymous(p, {}), fails(429));
    assert.equal(calls, 3, p);
  }
  reset(busy(429, "1"));
  await assert.rejects(() => api.getAnonymous("/x", { retry: false }), fails(429));
  assert.equal(calls, 1);
});
