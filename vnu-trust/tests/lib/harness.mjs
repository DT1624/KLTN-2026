// Khung kiem thu chung cho bo MOI (thay 4 kieu tu viet: rows/PASS, pass/fail DAT/LOI, failed/total finish, rec).
// Bo cu khong bat buoc chuyen: scripts/test.sh doc JSON cua khung neu co, khong thi dem bang regex dong cuoi (danh dau ~).
//
//   import { suite } from "../lib/harness.mjs";
//   const t = suite({ tier: "api", name: "contract" });   // tier: static|unit|api|repo|system
//   t.section("A. dang ky");
//   t.check("DID sai dang -> 400", status === 400, `status=${status}`);
//   t.skip("ca can chuoi that", "khong co mang");          // TINH VAO TONG, khong lam do
//   if (!process.env.API_BASE) t.refuse("API_BASE chua dat"); // exit 2: tu choi chay (khong phai loi cua ma)
//   t.finish();                                              // in dong cuoi, ghi JSON, thoat
//
// In ra:   "  DAT  api.contract-01  ten ca"  |  "  LOI  api.contract-02  ten ca  -> chi tiet"  |  "  BO   api.contract-03  ten ca  (ly do)"
// Dong cuoi: "a/b DAT" (+ " - n LOI", " - n BO"); a = so DAT, b = TONG (gom ca BO).
// Ma thoat: 0 dat | 1 co ca LOI | 2 tu choi chay (refuse) | 3 vo (ngoai le chua bat, quen finish(), 0 ca).
// JSON (neu co TEST_REPORT_DIR): <tier>__<name>.json = { schema, tier, name, total, passed, failed, skipped, durationMs,
//   crashed, reason, cases: [{ id, name, status, detail }] (chi ca LOI/BO) }.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const EXIT = { OK: 0, FAIL: 1, REFUSED: 2, CRASH: 3 };

export function suite({ tier, name }) {
  if (!tier || !name) throw new Error("suite({tier,name}): thieu tier hoac name");
  const t0 = Date.now();
  const cases = [];            // moi ca: { id, name, status: "DAT"|"LOI"|"BO", detail }
  const rows = [];             // tuong thich: { name, ok }
  let finished = false, section = "";
  const pad = (n) => String(n).padStart(2, "0");
  const idOf = () => `${tier}.${name}-${pad(cases.length + 1)}`;

  const writeReport = (crashed, reason) => {
    const dir = process.env.TEST_REPORT_DIR;
    if (!dir) return;
    mkdirSync(dir, { recursive: true });
    const passed = cases.filter((c) => c.status === "DAT").length;
    const failed = cases.filter((c) => c.status === "LOI").length;
    const skipped = cases.filter((c) => c.status === "BO").length;
    const rep = { schema: 1, tier, name, total: cases.length, passed, failed, skipped, durationMs: Date.now() - t0,
      crashed: !!crashed, reason: reason ?? "", cases: cases.filter((c) => c.status !== "DAT") };
    writeFileSync(join(dir, `${tier}__${name}.json`), JSON.stringify(rep, null, 2));
  };
  const crash = (reason, code = EXIT.CRASH) => {
    if (finished) return;
    finished = true;
    console.error(`\nBO KHUNG VO (${tier}.${name}): ${reason}`);
    writeReport(true, reason);
    process.exitCode = code;
  };

  process.on("uncaughtException", (e) => { crash(`ngoai le: ${e?.stack ?? e}`); process.exit(EXIT.CRASH); });
  process.on("unhandledRejection", (e) => { crash(`tu choi chua bat: ${e?.stack ?? e}`); process.exit(EXIT.CRASH); });
  process.on("exit", () => { if (!finished) crash("thoat ma chua goi finish()"); });

  const t = {
    tier, name, rows, cases,
    section(title) { section = title; console.log(`\n=== ${title} ===`); },
    check(caseName, ok, detail = "") {
      const c = { id: idOf(), name: caseName, status: ok ? "DAT" : "LOI", detail: ok ? "" : String(detail), section };
      cases.push(c); rows.push({ name: caseName, ok: !!ok });
      console.log(ok ? `  DAT  ${c.id}  ${caseName}` : `  LOI  ${c.id}  ${caseName}${detail ? "  -> " + detail : ""}`);
      return !!ok;
    },
    skip(caseName, reason = "") {
      const c = { id: idOf(), name: caseName, status: "BO", detail: reason, section };
      cases.push(c); rows.push({ name: caseName, ok: true, skipped: true });
      console.log(`  BO   ${c.id}  ${caseName}${reason ? "  (" + reason + ")" : ""}`);
    },
    /** Tu choi chay (bien moi truong thieu / tro vao dev): exit 2, khong tinh la loi ma. */
    refuse(msg) {
      console.error(`TU CHOI CHAY: ${msg}`);
      finished = true;
      writeReport(false, `refused: ${msg}`);
      process.exit(EXIT.REFUSED);
    },
    summary() {
      const p = cases.filter((c) => c.status === "DAT").length, f = cases.filter((c) => c.status === "LOI").length;
      const s = cases.filter((c) => c.status === "BO").length;
      return { passed: p, failed: f, skipped: s, total: cases.length };
    },
    finish() {
      if (finished) return;
      const { passed, failed, skipped, total } = t.summary();
      if (total === 0) { crash("0 ca nao duoc ghi (bo rong coi nhu vo)"); process.exit(EXIT.CRASH); }
      finished = true;
      console.log(`\n${passed}/${total} DAT` + (failed ? ` - ${failed} LOI` : "") + (skipped ? ` - ${skipped} BO` : ""));
      writeReport(false, "");
      process.exit(failed ? EXIT.FAIL : EXIT.OK);
    },
  };
  return t;
}
