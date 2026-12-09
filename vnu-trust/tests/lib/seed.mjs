// Gieo vai tro cho kich ban OFFLINE (VERIFY_ONCHAIN=false), theo docs/DESIGN_ROLE_UNIFY.md S1/S2:
// dang ky luon la holder (khong gui role); vai tro admin/issuer/... chi co the den tu chuoi, nen kich ban offline
// ghi thang vao cot entities.role cua CSDL KIEM THU roi moi dang nhap. Tu choi CSDL dev `vnu_trust`.
import { execFileSync } from "node:child_process";

const PG = process.env.PG_CONTAINER ?? "vnu_trust_postgres";

export function seedRole(address, role, dbName = process.env.DB_NAME ?? "vnu_trust_test") {
  if (dbName === "vnu_trust") throw new Error("seedRole: tu choi ghi vao CSDL dev vnu_trust");
  if (!/^0x[0-9a-f]{64}$/.test(address)) throw new Error("seedRole: dia chi khong hop le");
  if (!["holder", "issuer", "admin", "root", "verifier"].includes(role)) throw new Error("seedRole: vai tro khong hop le");
  const out = execFileSync("docker", ["exec", "-i", PG, "psql", "-U", process.env.DB_USER ?? "vnu_trust",
    "-d", dbName, "-v", "ON_ERROR_STOP=1", "-qAtc", `UPDATE entities SET role = '${role}' WHERE address = '${address}' RETURNING 1`],
    { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
  if (out !== "1") throw new Error(`seedRole: khong co thuc the ${address}`);
}

// Vong 143: chay mot cau SQL tren CSDL KIEM THU (tra ve dau ra dang -qAt). Dung de gieo trang thai ma API khong cho dat truc tiep
// (vd. expires_at trong qua khu, status 'suspended' ma khong qua giao dich). Tu choi CSDL dev `vnu_trust`.
export function sqlTest(sql, dbName = process.env.DB_NAME ?? "vnu_trust_test") {
  if (dbName === "vnu_trust") throw new Error("sqlTest: tu choi ghi vao CSDL dev vnu_trust");
  return execFileSync("docker", ["exec", "-i", PG, "psql", "-U", process.env.DB_USER ?? "vnu_trust",
    "-d", dbName, "-v", "ON_ERROR_STOP=1", "-qAtc", sql], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
}
