// Cam them `sleep(...)` / `waitForTimeout(...)` / `new Promise(... setTimeout(...))` / `setTimeout(r, ...)` (ba cach viet cung mot cho cung) vao kiem thu (cho theo thoi gian => chap chon, cham). Dem theo tep, so voi
// tests/static/sleep.baseline.json: so dem chi duoc GIAM. Tang (hoac tep moi co sleep) => DO. Giam => cung DO, kem nhac
// "ha baseline" (de khong ai them lai phan vua bo): chay `node static/no-hard-sleep.mjs --update` (chi chap nhan khi khong tep nao tang; lan dau, chua co baseline, ghi nhan hien trang).
// Phep cho dung: dung `until(cond, {timeout})` (e2e) hoac cho theo trang thai that.
//   cd tests && node static/no-hard-sleep.mjs
import { readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { suite } from "../lib/harness.mjs";

const TESTS = fileURLToPath(new URL("..", import.meta.url));
const ROOT = join(TESTS, "..");
const BASE = join(TESTS, "static", "sleep.baseline.json");
// Vung quet: kich ban e2e + tich hop API + bai kiem thu vien giao dien. Cong cu chay tay (tests/tools) khong quet.
const DIRS = [["tests/e2e-ui", /\.(mjs|mts)$/], ["tests/api", /\.mjs$/], ["tests/lib", /\.mjs$/], ["tests/fakes", /\.mjs$/], ["frontend/tests", /\.(ts|mjs)$/]];
// Mot regex, mot lan khop cho moi cho cho: `new Promise(...setTimeout(` nuot ca `setTimeout(` ben trong nen nhanh thu ba khong dem lai.
// Nhanh 3 chi bat setTimeout(<ten ham resolve>, ...) (r/res/resolve/done/ok): setTimeout(() => abort(), ..) la HAN CHOT that, khong phai cho cung.
const RE = /\b(?:sleep|waitForTimeout)\s*\(|new\s+Promise\s*\([^;]*?\bsetTimeout\s*\(|\bsetTimeout\s*\(\s*(?:r|res|resolve|done|ok)\s*,/g;
const RULE = "sleep+waitForTimeout+Promise-setTimeout+setTimeout(resolve)";   // doi RULE => --update duoc phep tang (lap baseline theo luat moi)

function scan() {
  const out = {};
  for (const [d, re] of DIRS) {
    const dir = join(ROOT, d);
    if (!existsSync(dir)) continue;
    const walk = (p) => { for (const e of readdirSync(p, { withFileTypes: true })) {
      if (e.name === "node_modules" || e.name === "out" || e.name === "fixtures") continue;
      const f = join(p, e.name);
      if (e.isDirectory()) walk(f);
      else if (re.test(e.name)) {
        const n = (readFileSync(f, "utf8").match(RE) ?? []).length;
        if (n) out[relative(ROOT, f)] = n;
      } } };
    walk(dir);
  }
  return out;
}
const cur = scan();
const baseRaw = existsSync(BASE) ? JSON.parse(readFileSync(BASE, "utf8")) : {};
const baseRule = baseRaw._rule;
const base = Object.fromEntries(Object.entries(baseRaw).filter(([k]) => !k.startsWith("_")));

if (process.argv.includes("--update")) {
  const up = Object.entries(cur).filter(([f, n]) => n > (base[f] ?? 0));
  if (existsSync(BASE) && baseRule === RULE && up.length) { console.error("khong the --update: co tep tang so sleep: " + up.map(([f]) => f).join(", ")); process.exit(1); }
  writeFileSync(BASE, JSON.stringify({ _rule: RULE, ...Object.fromEntries(Object.entries(cur).sort()) }, null, 2) + "\n");
  console.log(`da ghi ${BASE} (${Object.values(cur).reduce((a, b) => a + b, 0)} cho)`);
  process.exit(0);
}

const t = suite({ tier: "static", name: "no-hard-sleep" });
const files = [...new Set([...Object.keys(cur), ...Object.keys(base)])].sort();
t.check("co baseline (tests/static/sleep.baseline.json)", existsSync(BASE), "chay: node static/no-hard-sleep.mjs --update");
t.check("baseline lap theo luat hien hanh (_rule)", baseRule === RULE, `baseline theo luat '${baseRule ?? "cu"}', code theo '${RULE}': chay node static/no-hard-sleep.mjs --update (chi khi doi luat quet)`);
for (const f of files) {
  const c = cur[f] ?? 0, b = base[f] ?? 0;
  if (c > b) t.check(`${f}: sleep cung khong tang (${c} <= ${b})`, false, b === 0 ? `tep nay chua co sleep nao nhung nay co ${c}: dung until()/cho trang thai that` : `tang ${b} -> ${c}: dung until()/cho trang thai that`);
  else if (c < b) t.check(`${f}: sleep giam ${b} -> ${c}: ha baseline`, false, "chay: node static/no-hard-sleep.mjs --update (so dem chi duoc giam)");
  else t.check(`${f}: sleep cung khong tang (${c} <= ${b})`, true);
}
t.check(`tong ${Object.values(cur).reduce((a, b) => a + b, 0)} cho sleep cung (baseline ${Object.values(base).reduce((a, b) => a + b, 0)})`, Object.values(cur).reduce((a, b) => a + b, 0) <= Object.values(base).reduce((a, b) => a + b, 0));
t.finish();
