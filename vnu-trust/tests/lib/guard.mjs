// Rao an toan cho cac kich ban kiem thu GHI du lieu (dang ky tai khoan thu, cap van bang thu...).
// Su co 62.1: parity.mjs khong dat TS_BASE/GO_BASE nen mac dinh tro vao backend dev :4000/:4001 va ghi ban ghi thu
// vao CSDL dev `vnu_trust`. Nay: bien phai duoc dat RO RANG; tro vao cong dev (4000/4001) thi can ALLOW_DEV=1.
// Goi guardBases(["API_BASE"]) ngay sau cac import, TRUOC moi yeu cau mang.
export const DEV_PORTS = [4000, 4001];

/** Tra ve chuoi ly do tu choi, hoac null neu hop le. Ham thuan (khong I/O) de test truc tiep. */
export function baseProblem(name, value, env = process.env) {
  if (!value || !value.trim()) return `${name} chua duoc dat. Dat ro rang (vd. ${name}=http://localhost:4010/api, backend cach ly cua test.sh).`;
  let port;
  try { port = Number(new URL(value).port || (value.startsWith("https") ? 443 : 80)); } catch { return `${name}="${value}" khong phai URL hop le.`; }
  if (DEV_PORTS.includes(port) && env.ALLOW_DEV !== "1")
    return `${name}=${value} tro vao backend DEV (:${port}); se ghi ban ghi thu vao CSDL dev vnu_trust. Dat ALLOW_DEV=1 neu that su muon.`;
  return null;
}

/** Thoat (exit 2) neu bien nao khong an toan. `required=false`: bien vang mat thi bo qua (script co mac dinh khong phai dev). */
export function guardBases(names, { required = true } = {}) {
  for (const n of names) {
    const v = process.env[n];
    if (!v && !required) continue;
    if (v === "skip") continue; // tx-binding.mjs: "skip" = bo qua mot phia (khong phai URL, khong goi mang); dung boi backend-mutation.py
    const p = baseProblem(n, v);
    if (p) { console.error(`TU CHOI CHAY: ${p}`); process.exit(2); }
  }
}
