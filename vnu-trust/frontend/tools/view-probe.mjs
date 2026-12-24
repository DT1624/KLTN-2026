// Kiem hinh dang phan hoi cua cac view ma giao dien dung (verify.ts chainViews, recipient.ts
// checkRecipient) tren fullnode THAT. Chi goi POST /view va GET: khong ghi, khong mo phong, khong faucet.
//   V2_PACKAGE=0x... node frontend/tools/view-probe.mjs
// Mac dinh tro goi thu 0x1fce... (so do khoa luan); goc/issuer lay tu luong do tren goi thu (DECISION_LOG vong 49);
// ghi de bang V2_ROOT / V2_ISSUER. Khong tim thay thi cac phep "that" bao FAIL (khong am tham bo qua).
// CHAIN_ENV=<tep chain env> (vd chain.dev.env, .run/localnet/chain.env): doc dia chi goi/nut/goc tu tep do;
// bien V2_PACKAGE / CHAIN_FULLNODE / V2_ROOT van thang.
import { readFileSync } from "node:fs";
const ENVF = process.env.CHAIN_ENV
  ? Object.fromEntries(readFileSync(process.env.CHAIN_ENV, "utf8").split("\n")
    .filter((l) => l.includes("=") && !l.trimStart().startsWith("#"))
    .map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()]))
  : {};
const FULLNODE = process.env.CHAIN_FULLNODE || ENVF.CHAIN_FULLNODE || "https://testnet.movementnetwork.xyz/v1";
const PKG = process.env.V2_PACKAGE || ENVF.CONTRACT_ADDRESS || "0x1fce8a069d49911a3421d882eff46da74be5c83d08072dc14b96b61cddd4779c";
const REAL_ROOT = process.env.V2_ROOT || ENVF.ROOT_ADMIN_ADDRESS ||"0x7a5ab1299b40ebf4c2d28aa3a81214d71038a7ffac93e1bb625f43c27b38c8a1";
const ISSUER = process.env.V2_ISSUER || "0xa0d78a9b4d5d885d21e1a2f069fdf463de5e7069b0df4686031a9d4b100374e7";
const NO_DID = "0x" + "0".repeat(61) + "abc";

const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  -> ${detail}` : ""}`);
};
const short = (x) => JSON.stringify(x).slice(0, 220);

async function view(fn, args) {
  const res = await fetch(`${FULLNODE}/view`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ function: `${PKG}::${fn}`, type_arguments: [], arguments: args }),
    signal: AbortSignal.timeout(30000),
  });
  return { status: res.status, body: await res.json() };
}

// Ban sao cach doc trong verify.ts (dong 301-304, 308-309, 316-323) va Issuer.tsx (345-347).
const parseRoot = (r) => (!Array.isArray(r) || r.length < 6 ? null
  : { exists: r[0] === true, issuer: String(r[1]), vcType: Number(r[2]), revoked: r[5] === true });
const parseStatus = (r) => (!Array.isArray(r) || r.length < 3 ? null
  : { used: r[0] === true, revoked: r[1] === true, suspended: r[2] === true });
const utf8OfHex = (h) => new TextDecoder().decode(Uint8Array.from((h.replace(/^0x/i, "").match(/../g) ?? []).map((x) => parseInt(x, 16))));

console.log(`Fullnode ${FULLNODE}\nGoi ${PKG}\n`);
const info = await (await fetch(`${FULLNODE}/`, { signal: AbortSignal.timeout(30000) })).json();
check("chain_id 250", info.chain_id === 250, `chain_id=${info.chain_id}`);

// vc_anchor::get_root
{
  const rnd = "0x" + Array.from(crypto.getRandomValues(new Uint8Array(32)), (x) => x.toString(16).padStart(2, "0")).join("");
  const { status, body } = await view("vc_anchor::get_root", [rnd]);
  const p = parseRoot(body);
  check("get_root(goc ngau nhien): mang 7 phan tu, [0]=false", status === 200 && Array.isArray(body) && body.length === 7 && body[0] === false && p?.exists === false, short(body));
}
{
  const { status, body } = await view("vc_anchor::get_root", [REAL_ROOT]);
  const p = parseRoot(body);
  console.log("    goc that:", short(body));
  check("get_root(goc that): 7 phan tu, exists=true", status === 200 && Array.isArray(body) && body.length === 7 && p?.exists === true);
  check("get_root(goc that): issuer la dia chi 0x+64 hex", /^0x[0-9a-f]{64}$/.test(p?.issuer ?? ""), p?.issuer);
  check("get_root(goc that): vc_type, count, anchored_at la chuoi so; revoked=false", Array.isArray(body) && [2, 3, 4, 6].every((i) => typeof body[i] === "string" && /^\d+$/.test(body[i])) && Number.isFinite(p?.vcType) && p?.revoked === false, `vcType=${p?.vcType} revoked=${p?.revoked}`);
  check("get_root(goc that): issuer khop V2_ISSUER", p?.issuer === ISSUER);
}

// status_list::get_status
{
  const { status, body } = await view("status_list::get_status", [ISSUER, "0"]);
  check("get_status(issuer, '0'): 3 bool", status === 200 && Array.isArray(body) && body.length === 3 && body.every((x) => typeof x === "boolean") && parseStatus(body) !== null, short(body));
  const n = await view("status_list::get_status", [ISSUER, 0]);
  console.log("    chi so dang so JSON:", n.status, short(n.body));
}

// did_registry
{
  const { status, body } = await view("did_registry::has_active_did", [ISSUER]);
  check("has_active_did(issuer co DID) = [true]", status === 200 && Array.isArray(body) && body[0] === true, short(body));
  const n = await view("did_registry::has_active_did", [NO_DID]);
  check("has_active_did(dia chi khong DID) = [false]", n.status === 200 && Array.isArray(n.body) && n.body[0] === false, short(n.body));
}
{
  const { status, body } = await view("did_registry::get_did_by_owner", [ISSUER]);
  console.log("    get_did_by_owner:", short(body));
  const ds = body?.[0]?.did_string;
  const did = typeof ds === "string" ? utf8OfHex(ds) : "";
  check("get_did_by_owner(co DID): [ {did_string: hex} ]", status === 200 && Array.isArray(body) && typeof ds === "string" && /^0x([0-9a-f]{2})+$/.test(ds), `did_string=${String(ds).slice(0, 24)}...`);
  check("did_string giai ma utf8 = did:vnu:<owner> (Issuer.tsx:345-347)", did.endsWith(`:${ISSUER}`) && did.startsWith("did:"), did);
  check("suspended_by co mat (Account.tsx:176)", typeof body?.[0]?.suspended_by === "string", String(body?.[0]?.suspended_by));
}
{
  const { status, body } = await view("did_registry::get_did_by_owner", [NO_DID]);
  const msg = String(body?.message ?? "");
  console.log("    khong co DID:", status, msg.slice(0, 160), "| error_code=" + body?.error_code);
  check("get_did_by_owner(khong DID): HTTP 400 + abort 2006 (Issuer.tsx se vao catch)", status === 400 && /sub_status: Some\(2006\)/.test(msg), `${status} ${body?.error_code}`);
}

// authority
{
  const a = await view("authority::is_active_issuer", [ISSUER]);
  check("is_active_issuer(issuer) = [true]", a.status === 200 && Array.isArray(a.body) && a.body[0] === true, short(a.body));
  const b = await view("authority::is_active_issuer", [NO_DID]);
  check("is_active_issuer(dia chi la) = [false]", b.status === 200 && Array.isArray(b.body) && b.body[0] === false, short(b.body));
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` + (failed.length ? `  - ${failed.length} FAIL:\n  ${failed.map((f) => f.name).join("\n  ")}` : ""));
process.exit(failed.length ? 1 : 0);
