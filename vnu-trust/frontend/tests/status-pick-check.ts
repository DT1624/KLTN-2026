// CHỌN CHỈ SỐ TRẠNG THÁI TRONG TRÌNH DUYỆT (2f) — logic thuần của src/lib/statusPick.ts, không mạng:
//   cd frontend && ../tests/node_modules/.bin/tsx tests/status-pick-check.ts
// Đặc tả (khớp status_list.move): dải 131.072 bit, bit i = byte i/8 mặt nạ 0x80 >> (i%8); purpose "đã dùng" = 2; mỗi khối 2048 bit.
// Rào (mỗi ca một dòng "luồng — rào"):
//   M  mặt nạ bit        — bit 0 = 0x80 của byte 0, bit 7 = 0x01; mỗi bit của byte đầu và byte cuối đọc đúng.
//   X  exclude           — chỉ số bị loại không bao giờ được chọn; loại hết thì ném.
//   F  lô vừa một khối   — lô lọt một khối 2048 bit thì MỌI chỉ số cùng floor(i/2048).
//   U  khối đủ chỗ đều   — hai khối đủ chỗ: rng khác nhau chọn được cả hai (và đều với rng thật), khối không đủ chỗ không bị chọn.
//   P  không khối nào đủ — dùng ít khối nhất, khối nhiều chỗ trống trước (không theo chỉ số khối).
//   S  kết quả           — tăng dần nghiêm ngặt, không trùng, đều là chỗ trống.
//   E  đầu vào lỗi       — hex sai độ dài/ký tự, tổng chỗ không đủ, số lượng không hợp lệ: ném, không trả thiếu.
//   R  bộ ngẫu nhiên     — lấy mẫu loại bỏ (v >= limit bị bỏ), không dùng Math.random, mặc định là crypto.getRandomValues.
import { pickFreeIndices, retryOnIndexUsed, MAX_INDEX_RETRY, STATUS_LIST_SIZE } from "../src/lib/statusPick";

let total = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  total++;
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  -> ${detail}` : ""}`);
};
const ADDR = "0x" + "ab".repeat(32);
const BYTES = STATUS_LIST_SIZE / 8;
const CH = 2048;
const hexOf = (b: Uint8Array) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
/** Dải bit mà CHỈ các chỉ số trong `free` là trống (bit 0 = 0x80 của byte 0: viết độc lập với mã sản phẩm). */
function onlyFree(free: Iterable<number>): string {
  const b = new Uint8Array(BYTES).fill(0xff);
  for (const i of free) b[Math.floor(i / 8)]! &= ~(1 << (7 - (i % 8)));
  return hexOf(b);
}
const range = (a: number, n: number) => Array.from({ length: n }, (_, k) => a + k);
const chunkOf = (i: number) => Math.floor(i / CH);
/** rng xác định: trả lần lượt các số 32-bit đã cho (big-endian), hết thì trả 0. */
function scripted(vals: number[]) {
  let k = 0;
  return (n: number): Uint8Array => {
    if (n !== 4) throw new Error(`rng(${n}) ngoài dự kiến`);
    const v = k < vals.length ? vals[k]! : 0;
    k++;
    return Uint8Array.from([(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
  };
}
// rng mặc định của test: crypto thật nhưng NGẮT sau 2 triệu lần gọi (mã sai có thể quay vô hạn trong lấy mẫu loại bỏ; thà báo đỏ còn hơn treo).
// Ca R5 gọi pickFreeIndices KHÔNG truyền rng để kiểm rng mặc định của sản phẩm.
const capped = (): ((n: number) => Uint8Array) => {
  let calls = 0;
  return (n) => { if (++calls > 2_000_000) throw new Error("rng bị gọi quá 2 triệu lần: vòng lấy mẫu không dừng"); return crypto.getRandomValues(new Uint8Array(n)); };
};
const pick = (count: number, hex: string, o: { exclude?: Set<number>; rng?: (n: number) => Uint8Array } = {}) =>
  pickFreeIndices(count, { address: ADDR, readStatusList: async () => hex, rng: capped(), ...o });
const strictlyAsc = (a: number[]) => a.every((x, i) => i === 0 || x > a[i - 1]!);
const errOf = async (p: Promise<unknown>) => { try { await p; return ""; } catch (e) { return (e as Error).message; } };

async function main() {
  // ---------- M ----------
  console.log("\n=== M. mặt nạ bit ===");
  {
    const empty = new Uint8Array(BYTES);
    empty[0] = 0x80; // bit 0 đã dùng (theo mặt nạ 0x80)
    const r = await pick(3, hexOf(empty));
    const bad = r.includes(0);
    check("M1 byte0=0x80 ⇒ chỉ số 0 ĐÃ DÙNG, không bao giờ được chọn (bit 0 = 0x80)", !bad && r.length === 3, JSON.stringify(r));
    const e1 = new Uint8Array(BYTES); e1[0] = 0x01; // bit 7 đã dùng
    check("M1 byte0=0x01 ⇒ chỉ số 7 đã dùng, chỉ số 0 trống (đối chiếu hướng bit)", !(await pick(3, hexOf(e1))).includes(7));
    let ok = 0;
    for (let bit = 0; bit < 8; bit++) {
      const r1 = await pick(1, onlyFree([bit]));
      const r2 = await pick(1, onlyFree([BYTES * 8 - 8 + bit]));
      if (r1.length === 1 && r1[0] === bit && r2.length === 1 && r2[0] === BYTES * 8 - 8 + bit) ok++;
    }
    check("M2 mỗi bit của byte đầu và byte cuối: dải chỉ trống đúng bit ấy ⇒ chọn đúng chỉ số ấy", ok === 8, `${ok}/8`);
    const r4 = await pick(4, onlyFree([0, 7, 8, STATUS_LIST_SIZE - 1]));
    check("M3 bốn chỗ trống rải ở bốn biên (0,7,8,131071), đòi 4 ⇒ đúng bốn chỉ số, tăng dần", JSON.stringify(r4) === JSON.stringify([0, 7, 8, STATUS_LIST_SIZE - 1]), JSON.stringify(r4));
    check("M4 chấp nhận tiền tố 0x và chữ HOA", JSON.stringify(await pick(1, "0x" + onlyFree([9]).toUpperCase())) === "[9]");
    let purpose = -1, asked = "", calls = 0;
    await pickFreeIndices(1, { address: ADDR, readStatusList: async (a, p) => { calls++; asked = a; purpose = p; return onlyFree([1]); } });
    check("M5 đọc dải purpose=2 (đã dùng), đúng địa chỉ, đúng một lần", purpose === 2 && asked === ADDR && calls === 1, `purpose=${purpose} calls=${calls}`);
  }

  // ---------- X ----------
  console.log("\n=== X. exclude ===");
  {
    const hex = onlyFree([5, 6, 7]);
    check("X1 exclude {6}, đòi 2 từ {5,6,7} ⇒ [5,7]", JSON.stringify(await pick(2, hex, { exclude: new Set([6]) })) === "[5,7]");
    const m = await errOf(pick(3, hex, { exclude: new Set([6]) }));
    check("X2 exclude làm không đủ chỗ ⇒ ném 'không còn đủ chỗ trống'", /không còn đủ chỗ trống/.test(m), m || "KHÔNG NÉM");
    const all = new Set(range(0, STATUS_LIST_SIZE));
    check("X3 exclude toàn dải ⇒ ném", /không còn đủ chỗ trống/.test(await errOf(pick(1, onlyFree([]), { exclude: all }))) && /không còn đủ chỗ trống/.test(await errOf(pick(1, hexOf(new Uint8Array(BYTES)), { exclude: all }))));
    // exclude làm khối 0 không còn đủ ⇒ chọn khối 1 (exclude phải tính TRƯỚC khi xét 'đủ chỗ')
    const hex2 = onlyFree([...range(0, 4), ...range(CH, 8)]);
    const r = await pick(4, hex2, { exclude: new Set([2]), rng: scripted([0]) });
    check("X4 exclude trừ vào số chỗ của khối trước khi xét đủ chỗ: khối 0 còn 3 < 4 ⇒ chọn khối 1", r.every((i) => chunkOf(i) === 1) && r.length === 4, JSON.stringify(r));
  }

  // ---------- F ----------
  console.log("\n=== F. lô vừa một khối ===");
  {
    let allOne = 0, asc = 0, runs = 0;
    for (const count of [1, 2, 17, 100, 255, 256, 1000, 2048]) {
      for (let t = 0; t < 6; t++) {
        runs++;
        const r = await pick(count, hexOf(new Uint8Array(BYTES)));
        if (r.length === count && r.every((i) => chunkOf(i) === chunkOf(r[0]!))) allOne++;
        if (strictlyAsc(r)) asc++;
      }
    }
    check(`F1 dải trống hoàn toàn: lô 1..2048 luôn nằm trọn MỘT khối (cùng floor(i/2048))`, allOne === runs, `${allOne}/${runs}`);
    check("F1 mọi kết quả tăng dần nghiêm ngặt", asc === runs, `${asc}/${runs}`);
    // dải đã dùng nhiều, chỉ còn vài khối đủ chỗ cho lô 256
    const free = [...range(7 * CH, 300), ...range(20 * CH + 5, 256), ...range(63 * CH, 100)];
    let inFit = 0;
    for (let t = 0; t < 20; t++) {
      const r = await pick(256, onlyFree(free));
      if (r.length === 256 && r.every((i) => chunkOf(i) === chunkOf(r[0]!)) && [7, 20].includes(chunkOf(r[0]!))) inFit++;
    }
    check("F2 chỉ khối 7 (300 chỗ) và 20 (256 chỗ) đủ cho lô 256 ⇒ luôn rơi vào một trong hai, không bao giờ vào khối 63 (100 chỗ)", inFit === 20, `${inFit}/20`);
  }

  // ---------- U ----------
  console.log("\n=== U. khối đủ chỗ: chọn đều ===");
  {
    const hex = onlyFree([...range(0, CH), ...range(CH, CH)]); // khối 0 và 1 trống hoàn toàn
    const a = await pick(10, hex, { rng: scripted([0]) });
    const b = await pick(10, hex, { rng: scripted([1]) });
    check("U1 rng 0 ⇒ khối 0; rng 1 ⇒ khối 1 (cả hai khối đều chọn được, theo thứ tự khối đủ chỗ)", a.every((i) => chunkOf(i) === 0) && b.every((i) => chunkOf(i) === 1), `${chunkOf(a[0]!)},${chunkOf(b[0]!)}`);
    const cnt = [0, 0];
    for (let t = 0; t < 400; t++) cnt[chunkOf((await pick(5, hex))[0]!)]!++;
    check("U2 rng thật, 400 lượt: hai khối đều được chọn, mỗi khối trong [120, 280]", cnt[0]! >= 120 && cnt[0]! <= 280 && cnt[1]! >= 120 && cnt[1]! <= 280, JSON.stringify(cnt));
    // khối 1 chỉ còn 4 chỗ < 5 ⇒ không đủ, khối 0 đủ: luôn khối 0 dù rng chỉ vào "chỉ số 1"
    const hex3 = onlyFree([...range(0, CH), ...range(CH, 4), ...range(2 * CH, CH)]);
    const r = await pick(5, hex3, { rng: scripted([1]) });
    check("U3 khối không đủ chỗ (khối 1 có 4 < 5) KHÔNG nằm trong danh sách đủ chỗ: rng=1 chọn khối đủ chỗ thứ hai (khối 2), không phải khối 1", r.every((i) => chunkOf(i) === 2), JSON.stringify(r));
    const cnt3 = new Set<number>();
    for (let t = 0; t < 100; t++) cnt3.add(chunkOf((await pick(5, hex3))[0]!));
    check("U3 rng thật: khối 1 (không đủ chỗ) không bao giờ được chọn", !cnt3.has(1) && cnt3.has(0) && cnt3.has(2), JSON.stringify([...cnt3]));
    // 3 khối đủ chỗ: v=0,1,2 → khối thứ 0,1,2 (không lệch chỉ số)
    const hex4 = onlyFree([...range(3 * CH, 10), ...range(9 * CH, 10), ...range(33 * CH, 10)]);
    const ch = [];
    for (const v of [0, 1, 2]) ch.push(chunkOf((await pick(3, hex4, { rng: scripted([v]) }))[0]!));
    check("U4 ba khối đủ chỗ (3, 9, 33): rng 0/1/2 ⇒ lần lượt khối 3, 9, 33", JSON.stringify(ch) === "[3,9,33]", JSON.stringify(ch));
  }

  // ---------- P ----------
  console.log("\n=== P. không khối nào đủ chỗ ===");
  {
    const c0 = range(0, 5), c1 = range(CH, 3), c2 = range(2 * CH, 4), c40 = range(40 * CH, 6);
    const hex = onlyFree([...c0, ...c1, ...c2, ...c40]);
    const cnts = (r: number[]) => { const m: Record<number, number> = {}; for (const i of r) m[chunkOf(i)] = (m[chunkOf(i)] ?? 0) + 1; return m; };
    let ok1 = 0, ok2 = 0, ok3 = 0;
    for (let t = 0; t < 12; t++) {
      const r10 = await pick(10, hex); // 6 (khối 40) + 4 trong khối 0 (5 chỗ)
      const m10 = cnts(r10);
      if (r10.length === 10 && m10[40] === 6 && m10[0] === 4 && Object.keys(m10).length === 2) ok1++;
      const r9 = await pick(9, hex); // 6 + 3: hai khối lớn nhất
      const m9 = cnts(r9);
      if (r9.length === 9 && m9[40] === 6 && m9[0] === 3 && Object.keys(m9).length === 2) ok2++;
      const r15 = await pick(15, hex); // 6 + 5 + 4: ba khối lớn nhất, bỏ khối 1 (3 chỗ)
      const m15 = cnts(r15);
      if (r15.length === 15 && m15[40] === 6 && m15[0] === 5 && m15[2] === 4 && m15[1] === undefined) ok3++;
    }
    check("P1 đòi 10, khối 40 (6), 0 (5), 2 (4), 1 (3): lấy hết khối 40 rồi 4 từ khối 0, đúng 2 khối (khối nhiều chỗ trước, không theo chỉ số)", ok1 === 12, `${ok1}/12`);
    check("P2 đòi 9 ⇒ 6 từ khối 40 + 3 từ khối 0, đúng 2 khối", ok2 === 12, `${ok2}/12`);
    check("P3 đòi 15 ⇒ khối 40 (6) + 0 (5) + 2 (4), bỏ khối 1 (3 chỗ, ít nhất)", ok3 === 12, `${ok3}/12`);
    const all = await pick(18, hex);
    check("P4 đòi đúng tổng chỗ (18) ⇒ lấy hết, đúng tập chỗ trống, tăng dần", JSON.stringify(all) === JSON.stringify([...c0, ...c1, ...c2, ...c40]) && strictlyAsc(all), JSON.stringify(all));
    // hoà nhau: hai khối cùng 4 chỗ, đòi 8 ⇒ cả hai; rng quyết định thứ tự nhưng kết quả vẫn đủ
    const hexT = onlyFree([...range(5 * CH, 4), ...range(6 * CH, 4), ...range(7 * CH, 1)]);
    const rT = await pick(6, hexT);
    const mT = cnts(rT);
    check("P5 hoà (4,4,1), đòi 6 ⇒ lấy từ hai khối 4-chỗ (không đụng khối 1 chỗ)", rT.length === 6 && mT[7] === undefined && Object.keys(mT).length === 2, JSON.stringify(mT));
  }

  // ---------- S ----------
  console.log("\n=== S. kết quả ===");
  {
    const base = new Uint8Array(BYTES);
    for (let i = 0; i < BYTES; i += 3) base[i] = 0xaa; // rải bit đã dùng
    const hex = hexOf(base);
    const used = (i: number) => (base[i >> 3]! & (0x80 >> (i % 8))) !== 0;
    let ok = 0, n = 0;
    for (const count of [1, 5, 64, 256, 3000, 20000]) {
      n++;
      const r = await pick(count, hex);
      if (r.length === count && strictlyAsc(r) && new Set(r).size === count && r.every((i) => i >= 0 && i < STATUS_LIST_SIZE && !used(i))) ok++;
    }
    check("S1 dải rải nhiều dạng, lô 1..20000: đủ số lượng, tăng dần nghiêm ngặt, không trùng, toàn chỗ trống, trong [0,131072)", ok === n, `${ok}/${n}`);
    const rr = await pick(256, hexOf(new Uint8Array(BYTES)), { rng: scripted([123456789, 7, 99, 3, 1, 4, 1, 5, 9, 2, 6]) });
    check("S2 kết quả không phụ thuộc thứ tự bốc: luôn tăng dần dù rng xáo", strictlyAsc(rr) && rr.length === 256);
  }

  // ---------- E ----------
  console.log("\n=== E. đầu vào lỗi ===");
  {
    const good = onlyFree(range(0, 10));
    const bad = async (hex: string) => /sai độ dài hoặc sai dạng/.test(await errOf(pick(1, hex)));
    check("E1 hex ngắn một byte ⇒ ném 'sai độ dài hoặc sai dạng'", await bad(good.slice(2)));
    check("E1 hex dài thêm một byte ⇒ ném", await bad(good + "00"));
    check("E1 hex rỗng ⇒ ném", await bad(""));
    check("E1 đúng độ dài nhưng có ký tự không phải hex ⇒ ném", await bad("zz" + good.slice(2)));
    check("E1 độ dài lẻ (cắt một ký tự) ⇒ ném", await bad(good.slice(1)));
    const m = await errOf(pick(11, good));
    check("E2 đòi 11, chỉ 10 chỗ ⇒ ném 'không còn đủ chỗ trống cho lô này'", /không còn đủ chỗ trống cho lô này/.test(m), m || "KHÔNG NÉM");
    check("E2 đòi đúng 10 ⇒ trả đủ 10", (await pick(10, good)).length === 10);
    check("E2 dải đầy ⇒ ném", /không còn đủ chỗ trống/.test(await errOf(pick(1, "ff".repeat(BYTES)))));
    for (const c of [0, -1, 1.5, NaN]) check(`E3 count=${c} ⇒ ném 'số nguyên dương'`, /số nguyên dương/.test(await errOf(pick(c, good))));
    const e = await errOf(pickFreeIndices(1, { address: ADDR, readStatusList: async () => { throw new Error("chuỗi chết"); } }));
    check("E4 đọc chuỗi lỗi ⇒ ném nguyên lỗi (nơi gọi dự phòng), không trả rỗng", e === "chuỗi chết", e);
  }

  // ---------- R ----------
  console.log("\n=== R. bộ ngẫu nhiên ===");
  {
    const hex = onlyFree([...range(0, 10), ...range(CH, 10), ...range(2 * CH, 10)]); // ba khối đủ chỗ cho lô 3
    // limit = floor(2^32/3)*3 = 4294967295: v = 0xFFFFFFFF bị loại, lấy giá trị kế
    const r = await pick(3, hex, { rng: scripted([0xffffffff, 1]) });
    check("R1 v=0xFFFFFFFF (>= limit) bị loại, rút lại v=1 ⇒ khối thứ 2 (không lấy v%3=0)", r.every((i) => chunkOf(i) === 1), JSON.stringify(r));
    const r0 = await pick(3, hex, { rng: scripted([0xffffffff, 0xffffffff, 0xffffffff, 2]) });
    check("R1 nhiều lần bị loại liên tiếp vẫn rút tiếp cho tới v hợp lệ (=2 ⇒ khối thứ 3)", r0.every((i) => chunkOf(i) === 2), JSON.stringify(r0));
    const four = onlyFree([...range(0, 10), ...range(CH, 10), ...range(2 * CH, 10), ...range(3 * CH, 10)]);
    // n=4: limit = 2^32 ⇒ không loại giá trị nào; v = 0xFFFFFFFF % 4 = 3 ⇒ khối thứ 4
    const r4 = await pick(3, four, { rng: scripted([0xffffffff]) });
    check("R2 n=4 (luỹ thừa 2): v=0xFFFFFFFF vẫn dùng, ⇒ khối thứ 4 (kiểm limit không loại nhầm)", r4.every((i) => chunkOf(i) === 3), JSON.stringify(r4));
    check("R3 rng trả thiếu byte ⇒ ném", /thiếu byte/.test(await errOf(pick(3, hex, { rng: () => new Uint8Array(2) }))));
    const rngCalls: number[] = [];
    const rr = await pick(3, hex, { rng: (n) => { rngCalls.push(n); return scripted([0])(n); } });
    check("R4 mỗi lần bốc đúng rng(4) (4 byte)", rngCalls.length > 0 && rngCalls.every((n) => n === 4) && rr.length === 3);
    // mặc định: crypto.getRandomValues, KHÔNG Math.random
    const origMR = Math.random, origGRV = crypto.getRandomValues.bind(crypto);
    let mr = 0, grv = 0;
    Math.random = () => { mr++; return origMR(); };
    (crypto as { getRandomValues: unknown }).getRandomValues = (a: ArrayBufferView) => { grv++; return origGRV(a as Uint8Array); };
    try {
      for (let t = 0; t < 10; t++) await pickFreeIndices(50, { address: ADDR, readStatusList: async () => hexOf(new Uint8Array(BYTES)) }); // KHÔNG truyền rng
    } finally {
      Math.random = origMR;
      (crypto as { getRandomValues: unknown }).getRandomValues = origGRV;
    }
    check("R5 không truyền rng: dùng crypto.getRandomValues (>0 lần), không gọi Math.random", grv > 0 && mr === 0, `getRandomValues=${grv} Math.random=${mr}`);
  }


  // ---- Y: retryOnIndexUsed (abort 3021 = chỉ số đã dùng ⇒ chọn lại, có giới hạn) ----
  // Đặc tả: mã abort 3021 (status_list E_INDEX_USED, đối chiếu errors.move ở ca Y0); thành công / mã khác ⇒ false, gọi đúng 1 lần;
  // 3021 liên tục ⇒ true sau đúng max+1 lần gọi (lần đầu + max lần thử lại); max mặc định = MAX_INDEX_RETRY.
  {
    const { readFileSync } = await import("node:fs");
    const errs = readFileSync(new URL("../../contracts-v2/sources/utils/errors.move", import.meta.url), "utf8");
    check("Y0 errors.move: 3021 là E_INDEX_USED (mã giao diện dựa vào)", /E_INDEX_USED\s*:\s*u64\s*=\s*3021/.test(errs));
    check("Y0 MAX_INDEX_RETRY mặc định = 3", MAX_INDEX_RETRY === 3, String(MAX_INDEX_RETRY));
    const run = async (codes: Array<{ ok: boolean; abortCode?: number }>, opts?: { max?: number; exclude?: Set<number> }) => {
      let n = 0; const seen: Set<number>[] = [];
      const r = await retryOnIndexUsed(async (ex) => { seen.push(ex); return codes[Math.min(n++, codes.length - 1)]!; }, opts);
      return { r, n, seen };
    };
    let o = await run([{ ok: true }]);
    check("Y1 thành công ngay ⇒ false, gọi đúng 1 lần", o.r === false && o.n === 1, JSON.stringify([o.r, o.n]));
    o = await run([{ ok: false, abortCode: 3020 }]);
    check("Y2 abort mã khác (3020) ⇒ false, KHÔNG thử lại (1 lần)", o.r === false && o.n === 1, JSON.stringify([o.r, o.n]));
    o = await run([{ ok: false }]);
    check("Y3 thất bại không có mã abort (lỗi mạng) ⇒ false, 1 lần", o.r === false && o.n === 1, JSON.stringify([o.r, o.n]));
    o = await run([{ ok: false, abortCode: 3021 }]);
    check(`Y4 3021 liên tục ⇒ true sau đúng ${MAX_INDEX_RETRY + 1} lần (1 + max)`, o.r === true && o.n === MAX_INDEX_RETRY + 1, JSON.stringify([o.r, o.n]));
    o = await run([{ ok: false, abortCode: 3021 }], { max: 1 });
    check("Y5 opts.max=1 ⇒ true sau đúng 2 lần", o.r === true && o.n === 2, JSON.stringify([o.r, o.n]));
    o = await run([{ ok: false, abortCode: 3021 }], { max: 0 });
    check("Y6 opts.max=0 ⇒ true sau đúng 1 lần (không thử lại)", o.r === true && o.n === 1, JSON.stringify([o.r, o.n]));
    o = await run([{ ok: false, abortCode: 3021 }, { ok: false, abortCode: 3021 }, { ok: true }]);
    check("Y7 3021, 3021 rồi thành công ⇒ false, đúng 3 lần", o.r === false && o.n === 3, JSON.stringify([o.r, o.n]));
    o = await run([{ ok: false, abortCode: 3021 }, { ok: false, abortCode: 3027 }]);
    check("Y8 3021 rồi mã khác ⇒ false (dừng ngay), 2 lần", o.r === false && o.n === 2, JSON.stringify([o.r, o.n]));
    o = await run([{ ok: false, abortCode: 3021 }]);
    check("Y9 mọi lần gọi nhận CÙNG MỘT Set (tích luỹ, không tạo mới mỗi vòng)", o.seen.length === 4 && o.seen.every((x) => x === o.seen[0]));
    const mine = new Set<number>([7]);
    let n2 = 0;
    const r2 = await retryOnIndexUsed(async (ex) => { ex.add(100 + n2++); return { ok: false, abortCode: 3021 }; }, { max: 2, exclude: mine });
    check("Y10 opts.exclude dùng ĐÚNG tham chiếu của nơi gọi, Set tích luỹ chỉ số từng lượt", r2 === true && mine.size === 4 && [7, 100, 101, 102].every((x) => mine.has(x)), JSON.stringify([...mine]));
    // Tích hợp với pickFreeIndices: chỉ số bị exclude không được chọn lại ở lượt sau.
    const picks: number[][] = [];
    const free = onlyFree([5, 6, 7]);
    await retryOnIndexUsed(async (ex) => {
      const got = await pickFreeIndices(1, { address: ADDR, readStatusList: async () => free, rng: scripted([0]), exclude: ex });
      picks.push(got); got.forEach((i) => ex.add(i));
      return { ok: false, abortCode: 3021 };
    }, { max: 2 });
    check("Y11 qua 3 lượt với exclude tích luỹ: 3 chỉ số khác nhau {5,6,7}", picks.length === 3 && new Set(picks.flat()).size === 3, JSON.stringify(picks));
  }

  console.log(`\n${failed === 0 ? "TẤT CẢ ĐẠT" : "CÓ LỖI"}: ${total - failed}/${total}`);
  process.exit(failed === 0 ? 0 : 1);
}
// Ngoại lệ lọt ra (vd. rng bị gọi quá 2 triệu lần do vòng lấy mẫu không dừng) là ca TRƯỢT thật, không phải lỗi nạp.
main().catch((e) => { console.log("FAIL  ngoại lệ không bắt:", e?.message ?? e); process.exit(1); });
