// Tu kiem khung tests/lib/harness.mjs: chay 4 bo GIA trong tien trinh con, kiem ma thoat va JSON.
//   bo dat -> 0 | bo co ca LOI -> 1 | bo quen finish() -> 3 | bo 0 ca -> 3 (+ them: ngoai le -> 3, refuse -> 2, BO tinh vao tong)
// Khung hong ma van xanh la loi tai hai cho: ma thoat sai (bo do bi coi dat) va dem ca sai (test.sh dua vao JSON).
// Them: tests/lib/gojson.mjs (bo doc `go test -json` cua tang unit) duoc cho an 3 luong GIA tren stdin: 0 test => 3; co skip + FAIL_ON_SKIP=1 => 1;
//   goi build hong (kem goi khac pass) => do. Bo doc ma luon thoat 0 la bo kiem luon xanh (bai hoc 3, 12).
//   cd tests && node static/harness-selfcheck.mjs
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { suite } from "../lib/harness.mjs";

const GOJSON = fileURLToPath(new URL("../lib/gojson.mjs", import.meta.url));
const HARNESS = fileURLToPath(new URL("../lib/harness.mjs", import.meta.url));
const t = suite({ tier: "static", name: "harness-selfcheck" });

const FAKES = {
  pass: `t.check("a", true); t.check("b", true); t.finish();`,
  fail: `t.check("a", true); t.check("b", false, "ly do"); t.finish();`,
  nofinish: `t.check("a", true);`,
  zero: `t.finish();`,
  throws: `t.check("a", true); throw new Error("boom");`,
  refuse: `t.refuse("thieu bien");`,
  skip: `t.check("a", true); t.skip("b", "can mang"); t.finish();`,
};
const dir = mkdtempSync(join(tmpdir(), "harness-"));
function run(code) {
  const src = `import { suite } from ${JSON.stringify("file://" + HARNESS)};\nconst t = suite({ tier: "static", name: "fake" });\n${code}`;
  const r = spawnSync("node", ["--input-type=module", "-e", src], { env: { ...process.env, TEST_REPORT_DIR: dir }, encoding: "utf8", timeout: 30000 });
  const f = join(dir, "static__fake.json");
  const json = existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : null;
  if (existsSync(f)) rmSync(f);
  return { status: r.status, out: r.stdout, err: r.stderr, json };
}
try {
  const p = run(FAKES.pass);
  t.check("bo dat -> ma 0", p.status === 0, `ma=${p.status}`);
  t.check("bo dat -> JSON total 2, passed 2, failed 0, crashed false", p.json?.total === 2 && p.json?.passed === 2 && p.json?.failed === 0 && p.json?.crashed === false, JSON.stringify(p.json));
  t.check("bo dat -> dong cuoi '2/2 DAT'", /^2\/2 DAT$/m.test(p.out), p.out.slice(-80));
  t.check("ma ca theo dang <tier>.<ten>-<nn>", /DAT {2}static\.fake-01 {2}a/.test(p.out) && /static\.fake-02/.test(p.out), p.out.slice(0, 200));

  const f = run(FAKES.fail);
  t.check("bo co ca LOI -> ma 1", f.status === 1, `ma=${f.status}`);
  t.check("bo LOI -> JSON failed 1 va nhac ca hong kem chi tiet", f.json?.failed === 1 && f.json?.cases?.length === 1 && f.json.cases[0].name === "b" && f.json.cases[0].detail === "ly do", JSON.stringify(f.json));
  t.check("bo LOI -> dong cuoi '1/2 DAT - 1 LOI'", /^1\/2 DAT - 1 LOI$/m.test(f.out), f.out.slice(-80));

  const n = run(FAKES.nofinish);
  t.check("bo quen finish() -> ma 3", n.status === 3, `ma=${n.status}`);
  t.check("bo quen finish() -> JSON crashed true, ly do nhac finish", n.json?.crashed === true && /finish/.test(n.json?.reason ?? ""), JSON.stringify(n.json));

  const z = run(FAKES.zero);
  t.check("bo 0 ca -> ma 3 (rong khong duoc coi la dat)", z.status === 3, `ma=${z.status}`);
  t.check("bo 0 ca -> JSON crashed true", z.json?.crashed === true, JSON.stringify(z.json));

  const x = run(FAKES.throws);
  t.check("bo nem ngoai le -> ma 3, JSON crashed, nhac thong diep ngoai le", x.status === 3 && x.json?.crashed === true && /boom/.test(x.json?.reason ?? ""), `ma=${x.status} ${JSON.stringify(x.json)}`);

  const r = run(FAKES.refuse);
  t.check("refuse -> ma 2, khong crashed", r.status === 2 && r.json?.crashed === false && /thieu bien/.test(r.json?.reason ?? "") && /TU CHOI CHAY/.test(r.err), `ma=${r.status} ${JSON.stringify(r.json)}`);

  const s = run(FAKES.skip);
  t.check("BO tinh vao tong (2 ca, 1 DAT, 1 BO), ma 0", s.status === 0 && s.json?.total === 2 && s.json?.skipped === 1 && s.json?.passed === 1 && /^1\/2 DAT - 1 BO$/m.test(s.out), `ma=${s.status} ${s.out.slice(-60)}`);
  // --- gojson.mjs: doc `go test -json` GIA tu stdin ---
  const ev = (o) => JSON.stringify(o);
  const gojson = (lines, env = {}) => {
    const r = spawnSync("node", [GOJSON], { input: lines.join("\n") + "\n", env: { ...process.env, TEST_REPORT_DIR: "", FAIL_ON_SKIP: "", ...env }, encoding: "utf8", timeout: 30000 });
    return { status: r.status, out: r.stdout };
  };
  const passT = [ev({ Action: "run", Package: "p/a", Test: "TestA" }), ev({ Action: "pass", Package: "p/a", Test: "TestA" }), ev({ Action: "pass", Package: "p/a" })];
  const g1 = gojson(passT);
  t.check("gojson: 1 test pass -> ma 0, '1/1 DAT'", g1.status === 0 && /^1\/1 DAT \(1 goi\)$/m.test(g1.out), `ma=${g1.status} ${g1.out.slice(-60)}`);
  const g0 = gojson([ev({ Action: "skip", Package: "p/a" }), ev({ Action: "pass", Package: "p/b" })]);
  t.check("gojson: 0 test (chi goi khong co test) -> ma 3, khong duoc xanh", g0.status === 3, `ma=${g0.status} ${g0.out.slice(-60)}`);
  const gs = [ev({ Action: "run", Package: "p/a", Test: "TestA" }), ev({ Action: "output", Package: "p/a", Test: "TestA", Output: "    a_test.go:9: can PostgreSQL\n" }),
    ev({ Action: "skip", Package: "p/a", Test: "TestA" }), ev({ Action: "run", Package: "p/a", Test: "TestB" }), ev({ Action: "pass", Package: "p/a", Test: "TestB" }), ev({ Action: "pass", Package: "p/a" })];
  const gsOff = gojson(gs), gsOn = gojson(gs, { FAIL_ON_SKIP: "1" });
  t.check("gojson: co skip, FAIL_ON_SKIP khong dat -> ma 0 va in '1/2 DAT - 1 BO'", gsOff.status === 0 && /^1\/2 DAT \(1 goi\) - 1 BO$/m.test(gsOff.out), `ma=${gsOff.status} ${gsOff.out.slice(-80)}`);
  t.check("gojson: co skip + FAIL_ON_SKIP=1 -> ma 1 va nhac FAIL_ON_SKIP", gsOn.status === 1 && /FAIL_ON_SKIP=1: 1 test bi bo qua/.test(gsOn.out), `ma=${gsOn.status} ${gsOn.out.slice(-120)}`);
  const gb = gojson([...passT, ev({ Action: "output", Package: "p/b", Output: "# p/b\nb.go:3:1: syntax error\n" }), ev({ Action: "fail", Package: "p/b" })]);
  t.check("gojson: goi build hong (goi khac pass) -> ma 1 va in 'FAIL goi p/b'", gb.status === 1 && /FAIL goi p\/b/.test(gb.out) && /syntax error/.test(gb.out), `ma=${gb.status} ${gb.out.slice(-120)}`);
} finally { rmSync(dir, { recursive: true, force: true }); }
t.finish();
