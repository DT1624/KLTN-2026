// Doi chieu hai backend khi cau hinh XAU: ca Go va TS phai tu choi khoi dong (exit != 0) va
// thong diep phai nhac ten bien sai. Ca doi chung: cau hinh hop le thi khong duoc co loi
// NODE_ENV / VERIFY_ONCHAIN.
//
// Khong can Docker/DB: DB tro cong chet (127.0.0.1:1), ten CSDL gia, KHONG phai vnu_trust.
// Cong PORT=4193 (khong trung cong nao cua test.sh). Moi tien trinh bi kill theo PID.
//
// Dau hieu "qua buoc cau hinh" (ca doi chung), do tu log that cua tung backend:
//   Go: cau hinh loi => stdout "khởi động thất bại ... cấu hình môi trường không hợp lệ".
//   TS: cau hinh loi => stderr "Cấu hình môi trường không hợp lệ" hoac
//       "VERIFY_ONCHAIN=false không được phép". Ca doi chung chi can KHONG co ten bien
//       NODE_ENV/VERIFY_ONCHAIN trong dau ra (loi DB ve sau khong lien quan).
// cwd cua TS la thu muc tam de dotenv KHONG doc backend/.env (env sach).
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const backend = join(here, "..");
const goDir = process.env.CG_GO_DIR || join(backend, "..", "backend-go"); // CG_GO_DIR: chi de kiem dot bien tren ban sao
const tsx = join(backend, "node_modules", ".bin", "tsx");
const work = mkdtempSync(join(tmpdir(), "cg-"));
const goBin = join(work, "cg-server");

execFileSync("go", ["build", "-o", goBin, "./cmd/server"], { cwd: goDir, env: { ...process.env, GOFLAGS: "-mod=mod" }, stdio: "inherit" });

const baseEnv = {
  PATH: process.env.PATH, HOME: process.env.HOME, GOFLAGS: "-mod=mod",
  JWT_SECRET: "x".repeat(40),
  CONTRACT_ADDRESS: "0x" + "ab".repeat(32),
  DB_HOST: "127.0.0.1", DB_PORT: "1", DB_NAME: "cg_khong_ton_tai", DB_USER: "cg", DB_PASSWORD: "cg",
  PORT: "4193", IPFS_PROVIDER: "mock",
};

const backends = {
  go: { cmd: goBin, args: [], cwd: work },
  ts: { cmd: tsx, args: [join(backend, "src", "server.ts")], cwd: work },
};

function runOnce(be, overlay, waitForExit) {
  return new Promise((resolve) => {
    const env = { ...baseEnv, ...overlay };
    for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
    const p = spawn(be.cmd, be.args, { cwd: be.cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (out += d));
    let done = false;
    const fin = (code, killed) => { if (done) return; done = true; clearTimeout(t); resolve({ code, killed, out }); };
    p.on("exit", (code) => fin(code, false));
    // ca xau: toi da 15 s de tu thoat; ca doi chung: cho 8 s roi kill theo PID
    const t = setTimeout(() => { p.kill("SIGKILL"); fin(null, true); }, waitForExit ? 15000 : 8000);
  });
}

const bad = [
  ["NODE_ENV=Production + VERIFY_ONCHAIN=false", { NODE_ENV: "Production", VERIFY_ONCHAIN: "false" }, "NODE_ENV"],
  ["NODE_ENV=prod", { NODE_ENV: "prod" }, "NODE_ENV"],
  ["VERIFY_ONCHAIN=TRUE", { VERIFY_ONCHAIN: "TRUE" }, "VERIFY_ONCHAIN"],
  ["VERIFY_ONCHAIN=1", { VERIFY_ONCHAIN: "1" }, "VERIFY_ONCHAIN"],
  ["VERIFY_ONCHAIN= (rong)", { VERIFY_ONCHAIN: "" }, "VERIFY_ONCHAIN"],
  ["NODE_ENV=production + VERIFY_ONCHAIN=false", { NODE_ENV: "production", VERIFY_ONCHAIN: "false" }, "VERIFY_ONCHAIN"],
];
const good = [
  ["NODE_ENV=development + VERIFY_ONCHAIN=false", { NODE_ENV: "development", VERIFY_ONCHAIN: "false" }],
  ["khong dat NODE_ENV, VERIFY_ONCHAIN", {}],
];

let pass = 0, total = 0;
const rec = (ok, msg) => { total++; if (ok) pass++; console.log(`${ok ? "PASS" : "FAIL"}  ${msg}`); };

try {
  for (const [name, overlay, varName] of bad) {
    for (const [bn, be] of Object.entries(backends)) {
      const r = await runOnce(be, overlay, true);
      const refused = !r.killed && r.code !== null && r.code !== 0;
      const named = r.out.includes(varName);
      rec(refused && named, `[${bn}] xau: ${name} => exit=${r.killed ? "con chay (bi kill)" : r.code}, nhac ${varName}=${named}`);
      if (!(refused && named)) console.log("      dau ra: " + r.out.trim().split("\n").slice(-3).join(" | ").slice(0, 400));
    }
  }
  for (const [name, overlay] of good) {
    for (const [bn, be] of Object.entries(backends)) {
      const r = await runOnce(be, overlay, false);
      const cfgErr = /NODE_ENV|VERIFY_ONCHAIN/.test(r.out);
      rec(!cfgErr, `[${bn}] doi chung: ${name} => khong co loi cau hinh (exit=${r.killed ? "con chay" : r.code})`);
      if (cfgErr) console.log("      dau ra: " + r.out.trim().split("\n").slice(-3).join(" | ").slice(0, 400));
    }
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
console.log(`${pass}/${total} dat`);
process.exit(pass === total ? 0 : 1);
