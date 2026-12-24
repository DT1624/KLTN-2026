// Doc `go test -json` tu stdin, in tom tat de doc va ghi bao cao JSON theo khung chung (tests/lib/harness.mjs):
//   cd backend-go && go test -json ./... | node ../tests/lib/gojson.mjs
// - Dem tung test (ke ca subtest) theo ket qua cuoi: pass / fail / SKIP. Test SKIP khong bi nuot im lang:
//   tom tat in so skip va ly do; FAIL_ON_SKIP=1 (CI) thi co skip la DO (thieu PostgreSQL => khong duoc xanh gia).
// - Ma thoat: 0 dat | 1 co test hong / goi hong build / co skip khi FAIL_ON_SKIP=1 | 3 khong thay test nao.
// - Ghi $TEST_REPORT_DIR/unit__go-test.json (cung schema voi harness) neu dat TEST_REPORT_DIR.
import { createInterface } from "node:readline";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const t0 = Date.now();
const state = new Map();       // "pkg|test" -> pass|fail|skip
const out = new Map();         // "pkg|test" -> dong output (de in khi hong)
const skipWhy = new Map();
const pkgs = new Map();        // pkg -> pass|fail|skip (khong co test)
const pkgOut = new Map();
const rl = createInterface({ input: process.stdin });
for await (const line of rl) {
  let e; try { e = JSON.parse(line); } catch { console.log(line); continue; }
  const k = `${e.Package ?? ""}|${e.Test ?? ""}`;
  if (e.Action === "output") {
    (e.Test ? out : pkgOut).set(e.Test ? k : e.Package, [...((e.Test ? out : pkgOut).get(e.Test ? k : e.Package) ?? []), e.Output]);
    if (e.Test && /--- SKIP|SKIP:|\.go:\d+: /.test(e.Output)) skipWhy.set(k, e.Output.trim());
    continue;
  }
  if (!["pass", "fail", "skip"].includes(e.Action)) continue;
  if (e.Test) state.set(k, e.Action); else pkgs.set(e.Package, e.Action);
}
let pass = 0, fail = 0, skip = 0;
for (const v of state.values()) { if (v === "pass") pass++; else if (v === "fail") fail++; else skip++; }
const failedPk = [...pkgs].filter(([, v]) => v === "fail").map(([p]) => p);
const nPk = [...pkgs].filter(([, v]) => v === "pass").length;
const failedTests = [...state].filter(([, v]) => v === "fail");
for (const [k] of failedTests.slice(0, 15)) { console.log(`FAIL ${k.replace("|", " ")}`); console.log((out.get(k) ?? []).join("").split("\n").slice(-12).join("\n")); }
for (const p of failedPk) if (!failedTests.some(([k]) => k.startsWith(p + "|"))) { console.log(`FAIL goi ${p} (loi build hoac panic):`); console.log((pkgOut.get(p) ?? []).join("").split("\n").slice(-15).join("\n")); }
const skips = [...state].filter(([, v]) => v === "skip").map(([k]) => k);
if (skips.length) {
  console.log(`SKIP ${skips.length} test (khong phai DAT): vi du ${skips.slice(0, 3).map((k) => k.replace("|", " ")).join("; ")}`);
  const why = [...new Set(skips.map((k) => skipWhy.get(k)).filter(Boolean))].slice(0, 2);
  for (const w of why) console.log("  ly do: " + w);
}
const total = pass + fail + skip;
const failOnSkip = process.env.FAIL_ON_SKIP === "1" && skip > 0;
const bad = fail > 0 || failedPk.length > 0 || failOnSkip;
if (failOnSkip) console.log(`FAIL FAIL_ON_SKIP=1: ${skip} test bi bo qua (thieu PostgreSQL? dat PG_BIN)`);
console.log(`${pass}/${total} DAT (${nPk} goi)` + (fail ? ` - ${fail} LOI` : "") + (skip ? ` - ${skip} BO` : ""));
const dir = process.env.TEST_REPORT_DIR;
const crashed = total === 0;
if (dir) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "unit__go-test.json"), JSON.stringify({ schema: 1, tier: "unit", name: "go-test", total, passed: pass, failed: fail + failedPk.length, skipped: skip,
    durationMs: Date.now() - t0, crashed, reason: crashed ? "khong thay test nao" : (failOnSkip ? "FAIL_ON_SKIP" : ""),
    cases: [...failedTests.map(([k]) => ({ id: k, name: k.replace("|", " "), status: "LOI", detail: "" })), ...skips.map((k) => ({ id: k, name: k.replace("|", " "), status: "BO", detail: skipWhy.get(k) ?? "" }))] }, null, 2));
}
process.exit(crashed ? 3 : bad ? 1 : 0);
