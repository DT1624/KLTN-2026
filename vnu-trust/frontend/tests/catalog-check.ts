// Danh mục xếp loại + ngành (src/lib/catalog.ts qua api.ts THẬT, fetch giả):
//   ../tests/node_modules/.bin/tsx tests/catalog-check.ts
// Kỳ vọng tính tay từ docs/API.md "Danh mục": GET /issuers/{a}/majors?limit<=100&offset (tuyến công khai, KHÔNG kèm phiên),
// PUT /issuer/majors {majors} thay toàn bộ (kèm Bearer); luật: ≤ 200 mục, mã đúng 7 chữ số, tên 2..200 ký tự (tính theo ký tự, không theo byte), mã không trùng.
import { FALLBACK_CLASSIFICATIONS, MAX_MAJORS, fetchClassifications, fetchMajors, majorsProblem, saveMajors, sortClassifications, type Major } from "../src/lib/catalog";
import { ApiError, api, session } from "../src/lib/api";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`); };
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

const store = new Map<string, string>();
Object.assign(globalThis, { sessionStorage: { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) } });
interface Req { method: string; url: string; auth: string | undefined; ctype: string | undefined; body: any }
let reqs: Req[] = [];
let handler: (r: Req) => { status: number; json?: unknown; raw?: string } = () => ({ status: 200, json: { success: true, data: null } });
globalThis.fetch = (async (url: string, init: { method: string; headers?: Record<string, string>; body?: string }) => {
  const r: Req = { method: init.method, url: String(url), auth: init.headers?.authorization, ctype: init.headers?.["content-type"], body: init.body ? JSON.parse(init.body) : undefined };
  reqs.push(r);
  const h = handler(r);
  const text = h.raw ?? JSON.stringify(h.json ?? {});
  return { ok: h.status < 400, status: h.status, text: async () => text } as Response;
}) as typeof fetch;

const mk = (n: number, from = 0): Major[] => Array.from({ length: n }, (_, i) => ({ code: String(7000000 + from + i), name: `Nganh ${from + i}` }));
const ISSUER = "0x" + "ab".repeat(32);

// ===== A. fetchMajors: phân trang =====
console.log("A. fetchMajors");
{
  const all = mk(250);
  handler = (r) => { const q = new URL(r.url, "http://x").searchParams; const off = Number(q.get("offset")), lim = Number(q.get("limit")); return { status: 200, json: { success: true, data: { items: all.slice(off, off + lim), total: all.length } } }; };
  session.set("tok-1"); reqs = [];
  const got = await fetchMajors(ISSUER);
  check("A1 250 mục ⇒ 3 trang (offset 0, 100, 200), limit luôn 100, đủ 250 mục đúng thứ tự", reqs.length === 3 && reqs.map((r) => new URL(r.url, "http://x").searchParams.get("offset")).join() === "0,100,200" && reqs.every((r) => new URL(r.url, "http://x").searchParams.get("limit") === "100") && got.length === 250 && same(got, all), `${reqs.map((r) => r.url)} ${got.length}`);
  check("A2 đường dẫn đúng /issuers/<địa chỉ>/majors", reqs.every((r) => r.method === "GET" && r.url.startsWith(`/api-go/issuers/${ISSUER}/majors?`)), reqs[0]?.url);
  check("A3 tuyến công khai: KHÔNG gửi Authorization dù đang đăng nhập (máy chủ không biết ai tra danh mục của ai)", reqs.every((r) => r.auth === undefined), JSON.stringify(reqs.map((r) => r.auth)));
  reqs = []; const exact = await fetchMajors(ISSUER);
  check("A4 (đối chứng) lần gọi lại cho kết quả như nhau, không đệm", exact.length === 250 && reqs.length === 3);
  const one = mk(100); handler = (r) => { const off = Number(new URL(r.url, "http://x").searchParams.get("offset")); return { status: 200, json: { success: true, data: { items: one.slice(off, off + 100), total: 100 } } }; };
  reqs = []; const g1 = await fetchMajors(ISSUER);
  check("A5 đúng 100 mục (total = 100) ⇒ DỪNG sau 1 trang, không hỏi trang rỗng thừa", g1.length === 100 && reqs.length === 1, String(reqs.length));
  handler = () => ({ status: 200, json: { success: true, data: { items: [], total: 0 } } }); reqs = [];
  check("A6 danh mục rỗng ⇒ [] sau 1 lời gọi", (await fetchMajors(ISSUER)).length === 0 && reqs.length === 1);
  handler = (r) => { const off = Number(new URL(r.url, "http://x").searchParams.get("offset")); return { status: 200, json: { success: true, data: { items: off === 0 ? mk(100) : [], total: 999 } } }; }; reqs = [];
  const g2 = await fetchMajors(ISSUER);
  check("A7 máy chủ trả trang rỗng dù total lớn ⇒ dừng (không lặp vô hạn)", g2.length === 100 && reqs.length === 2, `${g2.length} ${reqs.length}`);
  handler = () => ({ status: 404, json: { success: false, error: "Không tìm thấy đơn vị" } });
  let e = ""; try { await fetchMajors(ISSUER); } catch (x) { e = (x as Error).message; }
  check("A8 lỗi máy chủ ⇒ ném ApiError với thông điệp của máy chủ", e === "Không tìm thấy đơn vị", e);
  handler = () => ({ status: 200, json: { success: true, data: { items: [], total: 0 } } }); reqs = [];
  await fetchMajors("0xab cd/..");
  check("A9 địa chỉ được mã hoá URL (không chèn được đường dẫn)", reqs[0]!.url.startsWith("/api-go/issuers/0xab%20cd%2F../majors?") || reqs[0]!.url.includes("%2F"), reqs[0]!.url);
}

// ===== B. fetchClassifications, sortClassifications =====
console.log("B. Xếp loại");
{
  handler = () => ({ status: 200, json: { success: true, data: [{ value: "Khá", rank: 2 }, { value: "Xuất sắc", rank: 4 }, { value: "Giỏi", rank: 3 }] } }); reqs = [];
  const c = await fetchClassifications();
  check("B1 GET /catalog/classifications công khai (không Authorization)", reqs.length === 1 && reqs[0]!.method === "GET" && reqs[0]!.url === "/api-go/catalog/classifications" && reqs[0]!.auth === undefined && c.length === 3);
  const s = sortClassifications(c);
  check("B2 sortClassifications: cao → thấp theo rank; không đổi mảng gốc", s.map((x) => x.value).join() === "Xuất sắc,Giỏi,Khá" && c[0]!.value === "Khá");
  check("B3 danh sách dự phòng: 4 mức có thứ bậc 4>3>2>1, đã xếp từ cao xuống thấp", FALLBACK_CLASSIFICATIONS.map((x) => `${x.value}:${x.rank}`).join() === "Xuất sắc:4,Giỏi:3,Khá:2,Trung bình:1" && same(sortClassifications(FALLBACK_CLASSIFICATIONS), FALLBACK_CLASSIFICATIONS));
}

// ===== C. majorsProblem =====
console.log("C. Luật danh sách ngành");
{
  check("C1 danh sách hợp lệ / rỗng ⇒ null", majorsProblem(mk(5)) === null && majorsProblem([]) === null);
  check(`C2 trần: ${MAX_MAJORS} mục ⇒ ổn; ${MAX_MAJORS + 1} ⇒ 'Tối đa 200 ngành'`, MAX_MAJORS === 200 && majorsProblem(mk(200)) === null && majorsProblem(mk(201)) === "Tối đa 200 ngành");
  const bad = (m: Major[]) => majorsProblem(m);
  check("C3 mã 6 / 8 chữ số, chứa chữ, rỗng ⇒ 'Dòng n: mã ngành phải đúng 7 chữ số' (n tính từ 1)", bad([{ code: "123456", name: "Ab" }]) === "Dòng 1: mã ngành phải đúng 7 chữ số" && bad(mk(1).concat([{ code: "12345678", name: "Ab" }])) === "Dòng 2: mã ngành phải đúng 7 chữ số" && /Dòng 1/.test(bad([{ code: "12345a7", name: "Ab" }])!) && /Dòng 1/.test(bad([{ code: "", name: "Ab" }])!) && /Dòng 1/.test(bad([{ code: " 7480201", name: "Ab" }])!));
  check("C4 tên 1 ký tự / rỗng / toàn khoảng trắng ⇒ 'tên ngành dài 2..200 ký tự'; 2 ký tự ⇒ ổn", bad([{ code: "7480201", name: "A" }]) === "Dòng 1: tên ngành dài 2..200 ký tự" && bad([{ code: "7480201", name: "" }]) === "Dòng 1: tên ngành dài 2..200 ký tự" && bad([{ code: "7480201", name: "   " }]) === "Dòng 1: tên ngành dài 2..200 ký tự" && bad([{ code: "7480201", name: "Ab" }]) === null);
  check("C5 tên 200 ký tự ổn, 201 lỗi; cắt khoảng trắng hai đầu trước khi đếm", bad([{ code: "7480201", name: "x".repeat(200) }]) === null && /tên ngành dài/.test(bad([{ code: "7480201", name: "x".repeat(201) }])!) && bad([{ code: "7480201", name: " " + "x".repeat(200) + " " }]) === null);
  check("C6 đếm theo KÝ TỰ Unicode, không theo byte: 200 chữ có dấu (400 byte UTF-8) ổn; 150 ký tự emoji ổn (đếm theo điểm mã, 1 emoji = 1)", bad([{ code: "7480201", name: "ệ".repeat(200) }]) === null && bad([{ code: "7480201", name: "😀".repeat(150) }]) === null && /tên ngành dài/.test(bad([{ code: "7480201", name: "😀".repeat(201) }])!));
  check("C7 trùng mã ⇒ 'Dòng 3: mã ngành 7480201 bị trùng' (dòng của bản trùng thứ hai)", bad([{ code: "7480201", name: "Aa" }, { code: "7480202", name: "Bb" }, { code: "7480201", name: "Cc" }]) === "Dòng 3: mã ngành 7480201 bị trùng");
  check("C8 thứ tự kiểm: lỗi mã báo trước lỗi tên cùng dòng; lỗi dòng trước báo trước dòng sau", bad([{ code: "1", name: "A" }]) === "Dòng 1: mã ngành phải đúng 7 chữ số" && bad([{ code: "7480201", name: "A" }, { code: "1", name: "Ab" }]) === "Dòng 1: tên ngành dài 2..200 ký tự");
  check("C9 trần được kiểm TRƯỚC từng dòng (201 mục hỏng vẫn báo trần)", bad(Array.from({ length: 201 }, () => ({ code: "x", name: "" }))) === "Tối đa 200 ngành");
}

// ===== D. saveMajors: PUT, Bearer, 401 =====
console.log("D. saveMajors (api.put)");
{
  session.set("tok-xyz"); reqs = [];
  handler = () => ({ status: 200, json: { success: true, data: { count: 3 } } });
  const ms = mk(3);
  const r = await saveMajors(ms);
  check("D1 PUT /api-go/issuer/majors, thân {majors:[…]} đúng danh sách, JSON", reqs.length === 1 && reqs[0]!.method === "PUT" && reqs[0]!.url === "/api-go/issuer/majors" && same(reqs[0]!.body, { majors: ms }) && reqs[0]!.ctype === "application/json", JSON.stringify(reqs[0]));
  check("D2 kèm Bearer của phiên hiện tại (khác tuyến đọc công khai)", reqs[0]!.auth === "Bearer tok-xyz", String(reqs[0]!.auth));
  check("D3 trả {count} của máy chủ", r.count === 3);
  handler = () => ({ status: 200, json: { success: true } }); reqs = [];
  check("D4 máy chủ không trả data ⇒ count = số mục đã gửi", (await saveMajors(mk(7))).count === 7);
  handler = () => ({ status: 200, json: { success: true, data: { count: 0 } } });
  check("D4b danh sách rỗng được gửi (xoá hết) với {majors: []}: thân khác rỗng (có khoá majors)", (await saveMajors([])).count === 0 && same(reqs.at(-1)!.body, { majors: [] }));
  handler = () => ({ status: 401, json: { success: false, error: "Phiên đã hết hạn" } });
  let err: unknown; try { await saveMajors(ms); } catch (e) { err = e; }
  check("D5 401 ⇒ ném ApiError(401, thông điệp máy chủ) VÀ xoá phiên (session.get() = null)", err instanceof ApiError && err.status === 401 && err.message === "Phiên đã hết hạn" && session.get() === null, `${err} ${session.get()}`);
  session.set("tok-2"); handler = () => ({ status: 400, json: { success: false, error: "Mã ngành 7480201 bị trùng" } }); err = undefined;
  try { await saveMajors(ms); } catch (e) { err = e; }
  check("D6 400 ⇒ ApiError(400, thông điệp máy chủ); phiên GIỮ nguyên (chỉ 401 mới xoá)", err instanceof ApiError && err.status === 400 && /bị trùng/.test(err.message) && session.get() === "tok-2");
  handler = () => ({ status: 500, raw: "<html>boom</html>" }); err = undefined;
  try { await saveMajors(ms); } catch (e) { err = e; }
  check("D7 500 thân không phải JSON ⇒ ApiError(500, 'Lỗi 500')", err instanceof ApiError && err.status === 500 && err.message === "Lỗi 500");
  // đối chứng: tuyến công khai gặp 401 KHÔNG xoá phiên (không dùng phiên)
  session.set("tok-3"); handler = () => ({ status: 401, json: { success: false, error: "x" } });
  try { await fetchClassifications(); } catch { /* bỏ qua */ }
  check("D8 getAnonymous gặp 401 không xoá phiên đang có", session.get() === "tok-3");
  check("D9 api.put là hàm riêng (không phải post trá hình): dùng method PUT", typeof api.put === "function" && (await (async () => { reqs = []; handler = () => ({ status: 200, json: { success: true, data: {} } }); await api.put("/x", { a: 1 }); return reqs[0]!.method; })()) === "PUT");
}

console.log(`\n${fail === 0 ? "TAT CA DAT" : "CO LOI"}: ${pass}/${pass + fail}`);
process.exit(fail === 0 ? 0 : 1);
