// Chung minh RAO AN TOAN cua cac kich ban kiem thu GHI du lieu (su co 62.1: parity.mjs khong dat TS_BASE/GO_BASE nen ghi nham
// vao CSDL dev). Khong can dich vu, khong gui yeu cau mang nao: moi tien trinh con chay voi fetch bi CHAN (--import data: URL thay
// fetch bang ham in "FETCH-TRAP" roi thoat 99), nen neu rao hong thi test do, khong cham dev.
// Danh sach kich ban TU NHAT: moi tests/api/*.mjs (khong con bang TARGETS viet tay, nen bo moi them vao la bi kiem ngay).
// Moi bo phai goi guardBases([...]) (doc ten bien tu chinh ma nguon); thieu = DO, tru bo chi doc co dong "// GUARD: none - <ly do>".
//   cd tests && node static/guard-check.mjs
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { baseProblem } from "../lib/guard.mjs";
import { suite } from "../lib/harness.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const TESTS = join(HERE, "..");
const t = suite({ tier: "static", name: "guard-check" });

t.section("A. baseProblem (ham thuan)");
t.check("chua dat bien -> tu choi, noi ro 'chua duoc dat'", /chua duoc dat/.test(baseProblem("GO_BASE", undefined, {}) ?? ""));
t.check("chuoi rong -> tu choi", /chua duoc dat/.test(baseProblem("GO_BASE", "  ", {}) ?? ""));
for (const u of ["http://localhost:4000/api", "http://127.0.0.1:4001/api", "http://localhost:4000", "https://localhost:4001/x"]) {
  t.check(`${u} khong co ALLOW_DEV -> tu choi 'backend DEV'`, /backend DEV/.test(baseProblem("API_BASE", u, {}) ?? ""));
  t.check(`${u} ALLOW_DEV=0 -> van tu choi`, baseProblem("API_BASE", u, { ALLOW_DEV: "0" }) !== null);
  t.check(`${u} ALLOW_DEV=1 -> cho phep`, baseProblem("API_BASE", u, { ALLOW_DEV: "1" }) === null);
}
for (const u of ["http://localhost:4010/api", "http://localhost:4011/api", "http://localhost:4095/api", "http://localhost:4098/api"])
  t.check(`${u} (cach ly) -> cho phep khong can ALLOW_DEV`, baseProblem("API_BASE", u, {}) === null);
t.check("URL hong -> tu choi", /khong phai URL/.test(baseProblem("API_BASE", "khong-phai-url", {}) ?? ""));

t.section("B. Chay that moi tests/api/*.mjs: khong bien / tro vao dev -> exit 2, TRUOC moi yeu cau mang");
const TRAP = "data:text/javascript," + encodeURIComponent('globalThis.fetch=()=>{console.error("FETCH-TRAP");process.exit(99)}');
const clean = () => { const e = { ...process.env }; for (const k of ["API_BASE", "TS_BASE", "GO_BASE", "ALLOW_DEV"]) delete e[k]; return e; };
const run = (file, extraEnv) => spawnSync("node", ["--import", TRAP, file], { cwd: TESTS, env: { ...clean(), ...extraEnv }, encoding: "utf8", timeout: 60000 });

// Doc ten bien + co required:false tu ma nguon.
const RE_GUARD = /guardBases\(\s*\[([^\]]*)\]\s*(?:,\s*\{([^}]*)\})?\s*\)/;
const targets = readdirSync(join(TESTS, "api")).filter((f) => f.endsWith(".mjs")).sort().map((f) => {
  const m = RE_GUARD.exec(readFileSync(join(TESTS, "api", f), "utf8"));
  return { rel: `tests/api/${f}`, file: join(TESTS, "api", f), noGuard: /^\/\/ GUARD: none\s*-\s*\S+/m.test(readFileSync(join(TESTS, "api", f), "utf8")), names: m ? [...m[1].matchAll(/["']([A-Z_]+)["']/g)].map((x) => x[1]) : null, optional: !!m?.[2] && /required:\s*false/.test(m[2]) };
});
t.check(`tim thay cac kich ban tests/api/*.mjs (${targets.length})`, targets.length >= 10, `chi thay ${targets.length}`);
for (const g of targets) {
  if (g.noGuard) { t.check(`${g.rel}: khai bao "// GUARD: none - <ly do>" (chi doc, khong ghi du lieu)`, !g.names, "vua khai bao none vua goi guardBases"); continue; }
  if (!g.names) { t.check(`${g.rel}: co goi guardBases([...]) truoc yeu cau mang`, false, "thieu guardBases: bo ghi du lieu ma khong co rao dev"); continue; }
  if (!g.optional) {
    const r0 = run(g.file, {});
    t.check(`${g.rel}: khong dat bien -> exit 2, 'TU CHOI CHAY', khong gui yeu cau (la exit ${r0.status})`,
      r0.status === 2 && /TU CHOI CHAY.*chua duoc dat/.test(r0.stderr) && !/FETCH-TRAP/.test(r0.stderr), (r0.stderr || "").slice(0, 200));
  }
  const dev = Object.fromEntries(g.names.map((n, i) => [n, `http://localhost:${4000 + i}/api`]));
  const r1 = run(g.file, dev);
  t.check(`${g.rel}: tro vao :4000/:4001 khong ALLOW_DEV -> exit 2, 'backend DEV', khong gui yeu cau (la exit ${r1.status})`,
    r1.status === 2 && /TU CHOI CHAY.*backend DEV/.test(r1.stderr) && !/FETCH-TRAP/.test(r1.stderr), (r1.stderr || "").slice(0, 200));
}
// ALLOW_DEV=1 thi rao nhuong cho: kich ban phai TOI DUOC yeu cau mang dau tien (bi FETCH-TRAP chan, exit 99): rao khong chan oan.
{
  const g = targets.find((x) => x.names && !x.optional && !x.noGuard);
  const r = run(g.file, { ...Object.fromEntries(g.names.map((n) => [n, "http://localhost:4000/api"])), ALLOW_DEV: "1" });
  t.check(`ALLOW_DEV=1 (${g.rel}): rao nhuong, toi yeu cau mang dau tien (bi chan gia lap, exit 99; la ${r.status})`, r.status === 99 && /FETCH-TRAP/.test(r.stderr), (r.stderr || "").slice(0, 200));
}
t.finish();
