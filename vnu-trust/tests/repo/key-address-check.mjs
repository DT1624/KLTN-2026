// Kiem scripts/lib/key-address.mjs: khoa rieng doc tu STDIN; khong co co => dia chi (sha3_256(pub || 0x00)); --public-key => khoa cong khai.
// Doi chieu voi @noble (nguon doc lap voi cong cu): khoa NGAU NHIEN moi lan chay, khong co khoa that nao di qua day.
//   node tests/repo/key-address-check.mjs
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { suite } from "../lib/harness.mjs";

const t = suite({ tier: "repo", name: "key-address" });
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
// KEY_ADDRESS_SRC: chi de chung minh bo kiem DO tren ban chep da bi sua (khong dung trong CI).
const SCRIPT = process.env.KEY_ADDRESS_SRC ?? resolve(REPO, "scripts", "lib", "key-address.mjs");
const req = createRequire(resolve(REPO, "frontend", "package.json"));
const { ed25519 } = req("@noble/curves/ed25519");
const { sha3_256 } = req("@noble/hashes/sha3");
const hx = (b) => Buffer.from(b).toString("hex");

const run = (input, ...args) => spawnSync(process.execPath, [SCRIPT, ...args], { input, encoding: "utf8" });

for (let i = 0; i < 3; i++) {
  const seed = randomBytes(32);
  const pub = ed25519.getPublicKey(seed);
  const wantPub = "0x" + hx(pub);
  const wantAddr = "0x" + hx(sha3_256(Uint8Array.from([...pub, 0])));
  const k = hx(seed);
  let r = run(k + "\n", "--public-key");
  t.check(`khoa ngau nhien #${i + 1}: --public-key = getPublicKey cua @noble, thoat 0`, r.status === 0 && r.stdout.trim() === wantPub, `status=${r.status} out=${r.stdout.trim()} want=${wantPub}`);
  r = run("0x" + k.toUpperCase());
  t.check(`khoa #${i + 1}: khong co co => dia chi = sha3_256(pub||0x00), nhan 0x + HOA`, r.status === 0 && r.stdout.trim() === wantAddr, `status=${r.status} out=${r.stdout.trim()} want=${wantAddr}`);
  t.check(`khoa #${i + 1}: khong co co KHONG in khoa cong khai; co co KHONG in dia chi`, r.stdout.trim() !== wantPub && run(k, "--public-key").stdout.trim() !== wantAddr, "");
  t.check(`khoa #${i + 1}: khong in khoa rieng ra stdout/stderr`, !(r.stdout + r.stderr).includes(k) && !(run(k, "--public-key").stdout + run(k, "--public-key").stderr).includes(k), "");
}
let r = run("abc\n", "--public-key");
t.check("khoa sai dinh dang -> thoat 1, thong diep, stdout rong", r.status === 1 && r.stderr.includes("64 ký tự hex") && r.stdout === "", `status=${r.status} err=${r.stderr}`);
r = run("");
t.check("stdin rong -> thoat 1", r.status === 1 && r.stdout === "", `status=${r.status}`);
r = run("ab".repeat(31));
t.check("khoa 31 byte -> thoat 1 (khong co co)", r.status === 1, `status=${r.status}`);
t.finish();
