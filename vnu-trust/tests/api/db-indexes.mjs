// PROFILE: offline
// GUARD: none - chi doc (EXPLAIN tren CSDL kiem thu), khong ghi du lieu, khong goi mang
// Luoc do: truy van trang thai dung DUNG chi muc. Duong offline (v2) tra theo (issuer_address, status_index) va merkle_root:
// thieu chi muc thi quet toan bang credentials. Truoc day la khoi psql nam trong scripts/test.sh.
//   cd tests && DB_NAME=vnu_trust_test node api/db-indexes.mjs
import { sqlTest } from "../lib/seed.mjs";
import { suite } from "../lib/harness.mjs";

const t = suite({ tier: "api", name: "db-indexes" });
const DB = process.env.DB_NAME ?? "vnu_trust_test";
if (DB === "vnu_trust") t.refuse("tu choi chay tren CSDL dev vnu_trust");

// enable_seqscan=off: neu co chi muc phu hop thi planner PHAI dung no (khong co thi buoc phai quet tuan tu).
const plan = (where) => sqlTest(`SET enable_seqscan = off; EXPLAIN SELECT status FROM credentials WHERE ${where};`, DB);
const uses = (where, index) => { const p = plan(where); return { ok: p.includes(index), p }; };

for (const [name, where, index] of [
  ["(issuer_address, status_index) = gia tri -> uq_vc_issuer_status_index", "issuer_address = '0x1' AND status_index = 1", "uq_vc_issuer_status_index"],
  ["status_index = ANY(mang) -> uq_vc_issuer_status_index", "issuer_address = '0x1' AND status_index = ANY('{1,2}'::int[])", "uq_vc_issuer_status_index"],
  ["merkle_root = gia tri -> idx_vc_merkle_root", "merkle_root = '0x1'", "idx_vc_merkle_root"],
]) {
  const r = uses(where, index);
  t.check(name, r.ok, `thieu chi muc ${index} cho: ${where}; ke hoach: ${r.p.replace(/\n/g, " | ").slice(0, 200)}`);
}
t.finish();
