// Kiem guardPackage (scripts/lib/chain-tx.mjs): rao "goi khong duoc dung o cong cu van hanh" va loi thoat co chu dich VNU_PROD_SETUP.
// Dac ta (chu thich trong chain-tx.mjs): goi trong chain.env bi chan TRU KHI VNU_PROD_SETUP trung DUNG dia chi goi; goi cu trong
// FORBIDDEN_PKGS (0x9ef94ab3..., 0xd46fca9f..., 0x1fce8a06...) van cam ke ca khi mo; chain.env khong bao gio duoc dung lam --env.
// 0x4dea68fe... (goi dev tren Aptos testnet) KHONG con bi cam.
// Chay tren REPO GIA: chep nguyen ban chain-tx.mjs (tep that, byte-by-byte) vao cay tam co chain.env / chain.local.env tu tao,
// frontend/ tro ve ban that de co @noble. KHONG dong toi chain.env that.
//   node tests/repo/chain-tx-guard-check.mjs
import { mkdtempSync, mkdirSync, copyFileSync, symlinkSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { suite } from "../lib/harness.mjs";

const t = suite({ tier: "repo", name: "chain-tx-guard" });
const REAL = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const tmp = mkdtempSync(join(tmpdir(), "chain-tx-guard-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));

mkdirSync(join(tmp, "scripts", "lib"), { recursive: true });
// CHAIN_TX_SRC: chi de chung minh bo kiem DO tren ban chep da bi sua (khong dung trong CI).
const SRC = process.env.CHAIN_TX_SRC ?? join(REAL, "scripts", "lib", "chain-tx.mjs");
copyFileSync(SRC, join(tmp, "scripts", "lib", "chain-tx.mjs"));
symlinkSync(join(REAL, "frontend"), join(tmp, "frontend"));
const PROD = "0x" + "a1".repeat(32);
const OTHER = "0x" + "b2".repeat(32);
const OLD_PROD = "0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630";
const DEV_4DEA = "0x4dea68fe63040bd4b38fcf0aa894e0ce025ac8a7b96c25a13afc0a0366406231";
writeFileSync(join(tmp, "chain.env"), `CONTRACT_ADDRESS=${PROD}\nCHAIN_FULLNODE=https://api.testnet.aptoslabs.com/v1\n`);
const copyEnv = join(tmp, "prod-copy.env"); // ban sao cua chain.env o noi khac (cach dung dung: .run/prod-v3/chain.env)
writeFileSync(copyEnv, readFileSync(join(tmp, "chain.env")));

delete process.env.VNU_PROD_SETUP;
const { guardPackage, pad64 } = await import(pathToFileURL(join(tmp, "scripts", "lib", "chain-tx.mjs")).href);

const run = (envPath, pkg, prodSetup) => {
  try { return { ok: true, v: guardPackage(envPath, { CONTRACT_ADDRESS: pkg }, prodSetup) }; }
  catch (e) { return { ok: false, msg: String(e.message) }; }
};
const refused = (r, sub) => !r.ok && r.msg.includes(sub);

t.section("goi production (trong chain.env)");
let r = run(copyEnv, PROD, undefined);
t.check("khong mo (khong VNU_PROD_SETUP) -> tu choi, thong diep nhac VNU_PROD_SETUP", refused(r, "tu choi: goi " + pad64(PROD)) && r.msg.includes("VNU_PROD_SETUP"), JSON.stringify(r));
r = run(copyEnv, PROD, PROD);
t.check("mo DUNG dia chi -> cho qua, tra dia chi 0x+64 hex", r.ok && r.v === pad64(PROD), JSON.stringify(r));
r = run(copyEnv, PROD, PROD.toUpperCase().replace("0X", "0x"));
t.check("mo dung dia chi viet HOA (khong phan biet hoa thuong) -> cho qua", r.ok && r.v === pad64(PROD), JSON.stringify(r));
r = run(copyEnv, PROD, OTHER);
t.check("mo SAI dia chi -> van tu choi", refused(r, "tu choi: goi " + pad64(PROD)), JSON.stringify(r));
r = run(copyEnv, PROD, "khong-phai-dia-chi");
t.check("gia tri mo khong phai dia chi -> van tu choi", refused(r, "tu choi: goi "), JSON.stringify(r));
r = run(copyEnv, PROD, "");
t.check("gia tri mo rong -> van tu choi", refused(r, "tu choi: goi "), JSON.stringify(r));

t.section("mo bang bien moi truong VNU_PROD_SETUP (tham so mac dinh)");
process.env.VNU_PROD_SETUP = PROD;
r = (() => { try { return { ok: true, v: guardPackage(copyEnv, { CONTRACT_ADDRESS: PROD }) }; } catch (e) { return { ok: false, msg: String(e.message) }; } })();
t.check("VNU_PROD_SETUP = dia chi goi -> cho qua", r.ok && r.v === pad64(PROD), JSON.stringify(r));
process.env.VNU_PROD_SETUP = OTHER;
r = (() => { try { return { ok: true, v: guardPackage(copyEnv, { CONTRACT_ADDRESS: PROD }) }; } catch (e) { return { ok: false, msg: String(e.message) }; } })();
t.check("VNU_PROD_SETUP = dia chi khac -> tu choi", !r.ok, JSON.stringify(r));
delete process.env.VNU_PROD_SETUP;

t.section("mo khong the vuot FORBIDDEN_PKGS va chain.env-lam---env");
r = run(copyEnv, OLD_PROD, OLD_PROD);
t.check("goi production cu 0x9ef94ab3... mo bang chinh no -> VAN tu choi", refused(r, "goi production/local/cu"), JSON.stringify(r));
r = run(copyEnv, OLD_PROD, undefined);
t.check("goi cu 0x9ef94ab3... khong mo -> tu choi", refused(r, "goi production/local/cu"), JSON.stringify(r));
for (const p of ["0xd46fca9fb30d449f6b10de20622a8b5586deadf88a7004f37ce2302bcaf2516e", "0x1fce8a069d49911a3421d882eff46da74be5c83d08072dc14b96b61cddd4779c"]) {
  r = run(copyEnv, p, p);
  t.check(`goi cam ${p.slice(0, 10)}... mo bang chinh no -> VAN tu choi`, refused(r, "goi production/local/cu"), JSON.stringify(r));
}
r = run(join(tmp, "chain.env"), PROD, PROD);
t.check("chain.env lam --env, du mo dung dia chi -> tu choi 'khong duoc dung lam --env'", refused(r, "chain.env khong duoc dung lam --env"), JSON.stringify(r));
r = run(join(tmp, "chain.env"), OTHER, undefined);
t.check("chain.env lam --env (dia chi khac) -> tu choi 'khong duoc dung lam --env'", refused(r, "chain.env khong duoc dung lam --env"), JSON.stringify(r));

t.section("0x4dea68fe... (goi dev tren Aptos testnet) khong con bi cam");
r = run(copyEnv, DEV_4DEA, undefined);
t.check("0x4dea68fe... khong mo -> cho qua (khong co trong FORBIDDEN_PKGS, khong trung chain.env)", r.ok && r.v === pad64(DEV_4DEA), JSON.stringify(r));
const src = readFileSync(SRC, "utf8");
const forbidden = src.slice(src.indexOf("const FORBIDDEN_PKGS"), src.indexOf("];", src.indexOf("const FORBIDDEN_PKGS")));
t.check("FORBIDDEN_PKGS khong chua 4dea68fe, van chua 9ef94ab3", !/0x4dea68fe/.test(forbidden.replace(/\/\/.*$/gm, "")) && /0x9ef94ab3/.test(forbidden), "doi chieu nguon");
// chain.local.env van chan goi cua chinh no (rao cu giu nguyen)
writeFileSync(join(tmp, "chain.local.env"), `CONTRACT_ADDRESS=${OTHER}\n`);
r = run(copyEnv, OTHER, undefined);
t.check("goi trong chain.local.env -> van tu choi", refused(r, "tu choi: goi " + pad64(OTHER)), JSON.stringify(r));
r = run(copyEnv, DEV_4DEA, PROD);
t.check("goi la (khong o chain.env / local / cam) + VNU_PROD_SETUP cua goi KHAC -> cho qua binh thuong", r.ok, JSON.stringify(r));

t.section("dau vao sai");
r = run(copyEnv, "xyz", undefined);
t.check("CONTRACT_ADDRESS khong hop le -> loi", refused(r, "CONTRACT_ADDRESS khong hop le"), JSON.stringify(r));
t.finish();
