// Gieo vai tro cho kich ban OFFLINE (VERIFY_ONCHAIN=false), theo docs/DESIGN_ROLE_UNIFY.md S1/S2:
// dang ky luon la holder (khong gui role); vai tro admin/issuer/... chi co the den tu chuoi, nen kich ban offline
// ghi thang vao cot entities.role cua CSDL KIEM THU roi moi dang nhap. Tu choi CSDL dev `vnu_trust`.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const PG = process.env.PG_CONTAINER ?? "vnu_trust_postgres";
// Nguoi dung CSDL: bien moi truong > DB_USER trong .env goc (nhu scripts/lib.sh) > vnu_trust.
const ENV_FILE = fileURLToPath(new URL("../../.env", import.meta.url));
const DB_USER = process.env.DB_USER ?? ((existsSync(ENV_FILE) ? readFileSync(ENV_FILE, "utf8") : "").match(/^DB_USER=(.*)$/m) ?? [])[1] ?? "vnu_trust";

export function seedRole(address, role, dbName = process.env.DB_NAME ?? "vnu_trust_test") {
  if (dbName === "vnu_trust") throw new Error("seedRole: tu choi ghi vao CSDL dev vnu_trust");
  if (!/^0x[0-9a-f]{64}$/.test(address)) throw new Error("seedRole: dia chi khong hop le");
  if (!["holder", "issuer", "admin", "root", "verifier"].includes(role)) throw new Error("seedRole: vai tro khong hop le");
  const out = execFileSync("docker", ["exec", "-i", PG, "psql", "-U", DB_USER,
    "-d", dbName, "-v", "ON_ERROR_STOP=1", "-qAtc", `UPDATE entities SET role = '${role}' WHERE address = '${address}' RETURNING 1`],
    { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
  if (out !== "1") throw new Error(`seedRole: khong co thuc the ${address}`);
}

// Vong 143: chay mot cau SQL tren CSDL KIEM THU (tra ve dau ra dang -qAt). Dung de gieo trang thai ma API khong cho dat truc tiep
// (vd. expires_at trong qua khu, status 'suspended' ma khong qua giao dich). Tu choi CSDL dev `vnu_trust`.
export function sqlTest(sql, dbName = process.env.DB_NAME ?? "vnu_trust_test") {
  if (dbName === "vnu_trust") throw new Error("sqlTest: tu choi ghi vao CSDL dev vnu_trust");
  return execFileSync("docker", ["exec", "-i", PG, "psql", "-U", DB_USER,
    "-d", dbName, "-v", "ON_ERROR_STOP=1", "-qAtc", sql], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
}

// Gieo/doc CSDL cho kich ban LON (e2e-ui pha 3): cau lenh di qua stdin (tranh gioi han 128 KiB cua mot doi so dong lenh).
// sqlScript: chay nhieu cau ghi, khong tra gia tri. sqlQuery: tra ve dau ra -At (cot ngan boi '|'). Tu choi CSDL dev `vnu_trust`.
const guardDb = (fn, dbName) => { if (dbName === "vnu_trust") throw new Error(`${fn}: tu choi ghi vao CSDL dev vnu_trust`); };
export function sqlScript(text, dbName = process.env.DB_NAME ?? "vnu_trust_test") {
  guardDb("sqlScript", dbName);
  execFileSync("docker", ["exec", "-i", PG, "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", DB_USER, dbName], { input: text, encoding: "utf8" });
}
export function sqlQuery(text, dbName = process.env.DB_NAME ?? "vnu_trust_test") {
  guardDb("sqlQuery", dbName);
  return execFileSync("docker", ["exec", "-i", PG, "psql", "-At", "-v", "ON_ERROR_STOP=1", "-U", DB_USER, dbName], { input: text, encoding: "utf8" }).trim();
}
