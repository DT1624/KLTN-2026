// Kiem MO COI: tep kiem thu ma khong ai chay (bo khong duoc test.sh nhat, hoac tep tro giup khong ai import) => DO.
// Ly do ton tai: 3 bo (vault-key-check, fake-chain-v3-http.check, ci-plan-check) tung nam trong cay nhieu thang ma khong ai chay,
// va 5 bo thieu trong guard-check; them tep vao dung thu muc phai la du de no duoc chay, va them SAI cho phai bi bao.
//
// Luat:
//  1. Thu muc BO (tests/api, tests/static, tests/repo; frontend/tests/*.ts; frontend/tests/unit/**/*.test.ts; tests/fakes/*.check.mjs):
//     moi tep ma hay phai nam trong danh sach bo cua `test.sh --list --all`. Tep .mjs/.sh/.py de o frontend/tests (khong duoc nhat) la mo coi.
//  2. Tep TEN LA bo (*-check.*, *.check.*, *.test.*) o BAT KY dau trong tests/ va frontend/tests/ ma khong phai bo => mo coi.
//  3. Tep TRO GIUP (tests/lib, tests/fakes khac, frontend/tests/support, tests/e2e-ui): phai duoc MOT tep khac nhac toi
//     (import / lenh goi; dong chu thich khong tinh), khong thi la mo coi.
//  4. tests/ORPHAN-EXEMPT: moi dong `glob   # ly do`. Mien tru thieu ly do, hoac khop 0 tep => DO (muc thua cung do).
// Tu chung minh: dat mot tep tam NGOAI vung nhat => orphan-check phai DO (ca (2) lan (1)); go tep ra => XANH.
//   cd tests && node static/orphan-check.mjs
import { readFileSync, readdirSync, writeFileSync, rmSync, existsSync, statSync } from "node:fs";
import { join, relative, basename, extname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { suite } from "../lib/harness.mjs";

const ROOT = join(fileURLToPath(new URL("..", import.meta.url)), "..");
const SKIP_DIR = new Set(["node_modules", "out", ".git", "dist", "build", ".run"]);
const CODE = /\.(mjs|mts|ts|tsx|sh|py|js)$/;

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIR.has(e.name)) continue;
    const f = join(dir, e.name);
    if (e.isDirectory()) walk(f, out); else out.push(f);
  }
  return out;
}
const rel = (f) => relative(ROOT, f).split("\\").join("/");

function globToRe(g) {   // "*" khop ca "/"; "?" mot ky tu
  return new RegExp("^" + g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
}

export function parseExempt(text) {
  const rows = [];
  text.split("\n").forEach((line, i) => {
    if (!line.trim() || line.trim().startsWith("#")) return;
    const m = line.match(/^(\S+)\s*(?:#\s*(.*))?$/);
    rows.push({ line: i + 1, glob: m?.[1] ?? line.trim(), why: (m?.[2] ?? "").trim() });
  });
  return rows;
}

// Ho so tham chieu: noi dung moi tep ma ma/kich ban co the nhac toi tep tro giup (bo dong chu thich).
function corpus() {
  const files = [
    ...walk(join(ROOT, "tests")), ...walk(join(ROOT, "frontend/tests")), ...walk(join(ROOT, "scripts")), ...walk(join(ROOT, "eval")),
    join(ROOT, "Makefile"), ...walk(join(ROOT, "..", ".github")),
  ].filter((f) => existsSync(f) && (CODE.test(f) || /Makefile$|\.ya?ml$|\.tsv$|\.map$/.test(f)) && !/\.(md)$/.test(f));
  return files.map((f) => ({ f, text: readFileSync(f, "utf8").split("\n").filter((l) => !/^\s*(\/\/|#(?!!)|\*)/.test(l)).join("\n") }));
}
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function referenced(file, docs) {
  const name = basename(file), stem = name.replace(/\.[^.]+$/, "");
  const names = [name]; if (/\.(ts|mts|tsx)$/.test(name)) names.push(stem);
  const re = new RegExp(`(?<![\\w-])(${names.map(esc).join("|")})(?![\\w-])`);
  return docs.some((d) => d.f !== file && re.test(d.text));
}

/** Tra ve danh sach mo coi. suites = Set cac duong dan tep bo (tuong doi ROOT). */
export function findOrphans({ suites, exempt = [], extraRoots = [] }) {
  const orphans = [];
  const ex = exempt.map((e) => ({ ...e, re: globToRe(e.glob), used: false }));
  const isExempt = (r) => { let hit = false; for (const e of ex) if (e.re.test(r)) { e.used = true; hit = true; } return hit; };
  const docs = corpus();
  const files = [];
  for (const d of ["tests", "frontend/tests", ...extraRoots]) files.push(...walk(join(ROOT, d)));
  for (const f of files) {
    const r = rel(f); const name = basename(f);
    if (!CODE.test(name)) continue;
    if (/^tests\/(tools|mutation|fixtures)\//.test(r) || /\/fixtures\//.test(r)) continue;
    if (isExempt(r)) continue;
    const isSuite = suites.has(r);
    // (1) thu muc bo
    if (/^tests\/(api|static|repo)\//.test(r) && !isSuite) { orphans.push({ file: r, why: "nam o thu muc bo nhung test.sh khong nhat (thieu hau to *-check.* o tests/repo? sai duoi tep?)" }); continue; }
    if (/^frontend\/tests\/[^/]+$/.test(r) && !isSuite) { orphans.push({ file: r, why: "frontend/tests chi nhat *.ts o cap tren cung; .mjs/.sh/.py o day khong duoc chay (chuyen vao tests/api hoac support/)" }); continue; }
    if (/^frontend\/tests\/unit\//.test(r) && !isSuite) { orphans.push({ file: r, why: "unit/ chi nhat *.test.ts" }); continue; }
    if (/^tests\/fakes\/[^/]+\.check\.mjs$/.test(r) && !isSuite) { orphans.push({ file: r, why: "*.check.mjs o tests/fakes phai duoc nhat" }); continue; }
    // (2) ten la bo nhung khong phai bo
    if (/(-check|\.check|\.test)\.[a-z]+$/.test(name) && !isSuite) { orphans.push({ file: r, why: "ten la bo kiem (*-check.*, *.check.*, *.test.*) nhung test.sh khong chay: dat vao thu muc bo" }); continue; }
    // (3) tro giup khong ai dung
    if (/^(tests\/(lib|fakes|e2e-ui)|frontend\/tests\/support)\//.test(r) && !isSuite && !referenced(f, docs)) {
      orphans.push({ file: r, why: "tep tro giup khong tep nao import/goi (xoa, hoac them vao tests/ORPHAN-EXEMPT kem ly do)" });
    }
  }
  return { orphans, exemptUnused: ex.filter((e) => !e.used), exemptNoWhy: ex.filter((e) => !e.why) };
}

function loadSuites() {
  let text = "";
  const f = process.env.TEST_SUITES_FILE;
  if (f && existsSync(f)) text = readFileSync(f, "utf8");
  else {
    const r = spawnSync("bash", [join(ROOT, "scripts/test.sh"), "--list", "--porcelain", "--all"], { encoding: "utf8" });
    if (r.status !== 0) throw new Error("khong lay duoc danh sach bo: " + r.stderr.slice(0, 200));
    text = r.stdout;
  }
  const set = new Set();
  for (const l of text.split("\n")) { const c = l.split("\t"); if (c[2] && c[2] !== "-") set.add(c[2]); }
  return set;
}

const t = suite({ tier: "static", name: "orphan-check" });
const suites = loadSuites();
t.check(`doc duoc danh sach bo cua test.sh (${suites.size} tep bo)`, suites.size >= 40, `chi ${suites.size}`);
const exFile = join(ROOT, "tests/ORPHAN-EXEMPT");
const exempt = existsSync(exFile) ? parseExempt(readFileSync(exFile, "utf8")) : [];
const res = findOrphans({ suites, exempt });
if (!res.orphans.length) t.check("khong co tep kiem thu mo coi", true);
for (const o of res.orphans) t.check(`mo coi: ${o.file}`, false, o.why);
for (const e of res.exemptNoWhy) t.check(`ORPHAN-EXEMPT:${e.line} '${e.glob}' co ly do (sau dau #)`, false, "moi mien tru phai ghi ly do");
for (const e of res.exemptUnused) t.check(`ORPHAN-EXEMPT:${e.line} '${e.glob}' con khop it nhat 1 tep`, false, "khong khop tep nao: xoa dong thua");
if (exempt.length && !res.exemptNoWhy.length && !res.exemptUnused.length) t.check(`ORPHAN-EXEMPT: ${exempt.length} muc deu co ly do va con khop tep`, true);

// --- Tu chung minh ---
// Ten tep tam ghep luc chay: nguon nay khong chua nguyen ten do, nen khong tu "tham chieu" toi chinh tep tam.
const Z = "zz-orphan" + "-probe";
const probes = [
  [`frontend/tests/${Z}.mjs`, "bo .mjs de o frontend/tests (khong duoc nhat)"],
  [`tests/lib/${Z}-check.mjs`, "ten la bo (*-check.*) o thu muc tro giup"],
  [`tests/lib/${Z}-helper.mjs`, "tro giup khong ai import"],
];
for (const [p, why] of probes) {
  const abs = join(ROOT, p);
  writeFileSync(abs, "// probe tam cua orphan-check; tu xoa\nexport {};\n");
  try {
    const r = findOrphans({ suites });
    t.check(`tu chung minh: tep tam ${p} (${why}) => ĐO`, r.orphans.some((o) => o.file === p), "orphan-check khong phat hien");
  } finally { rmSync(abs, { force: true }); }
}
t.check("tu chung minh: go cac tep tam ra => khong con mo coi nao do chung", !findOrphans({ suites }).orphans.some((o) => o.file.includes(Z)));
{ // mien tru: dong co ly do che duoc tep tam; dong thua / thieu ly do bi bao
  const p = `tests/lib/${Z}-check.mjs`, abs = join(ROOT, p);
  writeFileSync(abs, "export {};\n");
  try {
    const r = findOrphans({ suites, exempt: parseExempt(`${p}   # chi de thu\ntests/lib/khong-co-tep-nay.mjs   # thua\n${p}`) });
    t.check("tu chung minh: ORPHAN-EXEMPT che duoc tep tam, bao muc thua va muc thieu ly do", !r.orphans.some((o) => o.file === p) && r.exemptUnused.length === 1 && r.exemptNoWhy.length === 1, JSON.stringify({ o: r.orphans.length, u: r.exemptUnused.length, w: r.exemptNoWhy.length }));
  } finally { rmSync(abs, { force: true }); }
}
t.finish();
