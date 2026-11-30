// Chung minh RAO AN TOAN cua cac kich ban kiem thu GHI du lieu hoat dong (su co 62.1: parity.mjs khong dat TS_BASE/GO_BASE
// nen ghi nham vao CSDL dev). Khong can dich vu, khong gui yeu cau mang nao: moi tien trinh con chay voi fetch bi CHAN
// (--import data: URL thay fetch bang ham in "FETCH-TRAP" roi thoat 99), nen neu rao hong thi test do (khong cham dev).
//   cd backend && node scripts/guard-check.mjs
import { spawnSync } from "node:child_process";
import { copyFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, basename } from "node:path";
import { baseProblem } from "./lib-guard.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok || !detail ? "" : "  -> " + detail}`); };

console.log("\n=== A. baseProblem (ham thuan) ===");
check("chua dat bien -> tu choi, noi ro 'chua duoc dat'", /chua duoc dat/.test(baseProblem("TS_BASE", undefined, {}) ?? ""));
check("chuoi rong -> tu choi", /chua duoc dat/.test(baseProblem("TS_BASE", "  ", {}) ?? ""));
for (const u of ["http://localhost:4000/api", "http://127.0.0.1:4001/api", "http://localhost:4000", "https://localhost:4001/x"]) {
  check(`${u} khong co ALLOW_DEV -> tu choi 'backend DEV'`, /backend DEV/.test(baseProblem("API_BASE", u, {}) ?? ""));
  check(`${u} ALLOW_DEV=0 -> van tu choi`, baseProblem("API_BASE", u, { ALLOW_DEV: "0" }) !== null);
  check(`${u} ALLOW_DEV=1 -> cho phep`, baseProblem("API_BASE", u, { ALLOW_DEV: "1" }) === null);
}
for (const u of ["http://localhost:4010/api", "http://localhost:4011/api", "http://localhost:4095/api", "http://localhost:4098/api"])
  check(`${u} (cach ly) -> cho phep khong can ALLOW_DEV`, baseProblem("API_BASE", u, {}) === null);
check("URL hong -> tu choi", /khong phai URL/.test(baseProblem("API_BASE", "khong-phai-url", {}) ?? ""));

console.log("\n=== B. Chay that cac kich ban: khong bien / tro vao dev -> exit 2, TRUOC moi yeu cau mang ===");
const TRAP = "data:text/javascript," + encodeURIComponent('globalThis.fetch=()=>{console.error("FETCH-TRAP");process.exit(99)}');
const clean = () => { const e = { ...process.env }; for (const k of ["API_BASE", "TS_BASE", "GO_BASE", "ALLOW_DEV"]) delete e[k]; return e; };
// [tep, thu muc chay, can chep vao frontend/ (node_noble)?, ten bien]
const TARGETS = [
  ["backend/scripts/e2e.mjs", "backend", false, ["API_BASE"]],
  ["backend/scripts/full-flow.mjs", "backend", false, ["API_BASE"]],
  ["backend/scripts/tamper-check.mjs", "backend", false, ["API_BASE"]],
  ["backend/scripts/share-ttl.mjs", "backend", false, ["API_BASE"]],
  ["backend/scripts/gd5.mjs", "backend", false, ["API_BASE"]],
  ["backend/scripts/inbox.mjs", "backend", false, ["API_BASE"]],
  ["backend/scripts/security-regression.mjs", "backend", false, ["API_BASE"]],
  ["frontend/scripts/wallet-e2e.mjs", "frontend", false, ["API_BASE"]],
  ["frontend/scripts/cross-device.mjs", "frontend", false, ["API_BASE"]],
  ["scripts/parity.mjs", "frontend", true, ["TS_BASE", "GO_BASE"]],
];
function run(t, extraEnv) {
  const [rel, cwd, copy] = t;
  let file = join(ROOT, rel), tmp = null;
  if (copy) { tmp = join(ROOT, "frontend", ".tmp-guardcheck-" + basename(rel)); copyFileSync(file, tmp); file = tmp; }
  try {
    return spawnSync("node", ["--import", TRAP, file], { cwd: join(ROOT, cwd), env: { ...clean(), ...extraEnv }, encoding: "utf8", timeout: 60000 });
  } finally { if (tmp) rmSync(tmp, { force: true }); }
}
for (const t of TARGETS) {
  const [rel, , , names] = t;
  const r0 = run(t, {});
  check(`${rel}: khong dat bien -> exit 2, 'TU CHOI CHAY', khong gui yeu cau (la exit ${r0.status})`,
    r0.status === 2 && /TU CHOI CHAY.*chua duoc dat/.test(r0.stderr) && !/FETCH-TRAP/.test(r0.stderr), (r0.stderr || "").slice(0, 200));
  const dev = Object.fromEntries(names.map((n, i) => [n, `http://localhost:${4000 + i}/api`]));
  const r1 = run(t, dev);
  check(`${rel}: tro vao :4000/:4001 khong ALLOW_DEV -> exit 2, 'backend DEV', khong gui yeu cau (la exit ${r1.status})`,
    r1.status === 2 && /TU CHOI CHAY.*backend DEV/.test(r1.stderr) && !/FETCH-TRAP/.test(r1.stderr), (r1.stderr || "").slice(0, 200));
}
// ALLOW_DEV=1 thi rao nhuong cho: kich ban phai TOI DUOC yeu cau mang dau tien (bi FETCH-TRAP chan, exit 99) -- chung minh rao khong chan oan.
{
  const t = TARGETS.find((x) => x[0].endsWith("e2e.mjs") && x[0].startsWith("backend"));
  const r = run(t, { API_BASE: "http://localhost:4000/api", ALLOW_DEV: "1" });
  check(`ALLOW_DEV=1: rao nhuong, kich ban toi yeu cau mang dau tien (bi chan gia lap, exit 99; la ${r.status})`, r.status === 99 && /FETCH-TRAP/.test(r.stderr), (r.stderr || "").slice(0, 200));
}
const tb = spawnSync("node", ["--import", TRAP, join(HERE, "tx-binding.mjs")], { cwd: join(ROOT, "backend"), env: { ...clean(), TS_BASE: "http://localhost:4000/api", GO_BASE: "http://localhost:4001/api" }, encoding: "utf8", timeout: 60000 });
check(`backend/scripts/tx-binding.mjs: TS_BASE=:4000 khong ALLOW_DEV -> exit 2, khong gui yeu cau (la exit ${tb.status})`, tb.status === 2 && /backend DEV/.test(tb.stderr) && !/FETCH-TRAP/.test(tb.stderr), (tb.stderr || "").slice(0, 200));

console.log(`\n${pass}/${pass + fail} PASS${fail ? "  — CO RAO KHONG HOAT DONG" : "  — rao an toan hoat dong"}`);
process.exit(fail ? 1 : 0);
