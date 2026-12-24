// Trang xác minh song ngữ: cùng một báo cáo, hai ngôn ngữ phải cho CÙNG kết luận; bản tiếng Anh không sót chữ Việt; bảng dịch đủ.
//   ../tests/node_modules/.bin/tsx tests/verify-lang-check.ts
// Chữ ký ed25519 và cây Merkle thật, chuỗi giả có trạng thái; giao diện là ClientResult thật, dựng bằng react-dom/server.
import { buildSync } from "esbuild";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { buildCredential, emptyRecipient } from "../src/lib/vcBuild";
import { credentialContent, disclosedSubject } from "../src/lib/selectiveDisclosure";
import { presentationPayload, statusOf, verifyPayload, type ChainViews, type ClientReport } from "../src/lib/verify";
import { ownChecksOf } from "../src/lib/verifyView";
import { CHECK_NAMES, type CheckId } from "../src/lib/checks";
import { checkDetailEn, checkNameEn, CHECKS_EN, EN_TABLES, factLabelEn, factValueEn, fieldLabelEn, STATUS_EN } from "../src/lib/verifyEn";
import { REASON_CODES, VC_TYPES } from "../src/lib/constants";
import { fieldLabel } from "../src/lib/vcDisplay";
import { fakeViews, newBatch, newIssuer, newWorld, rootKeyOf } from "./support/fake-views-v3";

const here = dirname(fileURLToPath(import.meta.url)), root = resolve(here, "..");
let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail: unknown = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok ? "  -> " + String(typeof detail === "string" ? detail : JSON.stringify(detail)).slice(0, 600) : ""}`);
};
(globalThis as { location?: unknown }).location = { origin: "https://vnu-trust.example.test" };
const VI = /[À-ÃÈ-ÊÌÍÒ-ÕÙÚÝà-ãè-êìíò-õùúýĂăĐđĨĩŨũƠơƯưẠ-ỹ]/;

// ---- giao diện thật ----
const tmp = mkdtempSync(join(tmpdir(), "vnu-lang-"));
buildSync({
  stdin: { contents: `
    import { createElement } from "react"; import { renderToStaticMarkup } from "react-dom/server";
    import { ClientResult } from "./src/pages/Verify"; import { LangProvider, parseLang } from "./src/hooks/useLang";
    export const render = (result, lang) => renderToStaticMarkup(createElement(LangProvider, { lang }, createElement(ClientResult, { result, verdictRef: { current: null } })));
    export { parseLang };`, resolveDir: root, loader: "ts" },
  bundle: true, format: "cjs", platform: "node", jsx: "automatic", outfile: join(tmp, "ui.cjs"), logLevel: "error",
  loader: { ".svg": "text", ".png": "dataurl", ".css": "empty" },
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: "http://127.0.0.1:9/v1", VITE_CHAIN_ID: "2", VITE_CONTRACT_ADDRESS: "0x1", VITE_API_GO_URL: "http://127.0.0.1:9/api" }) },
});
const ui = createRequire(import.meta.url)(join(tmp, "ui.cjs")) as { render: (r: unknown, lang: "vi" | "en") => string; parseLang: (x: unknown) => string | null };
rmSync(tmp, { recursive: true, force: true });

// ---- dữ liệu ----
function wallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const publicKeyHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(publicKeyHex);
  return { address, publicKeyHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex, address } };
}
const NAME = "Nguyễn Thị Ánh";
type World = ReturnType<typeof newWorld>;
interface Case { key: string; verdict: boolean | null; label: string | null; mut?: (x: { fw: World; b: ReturnType<typeof newBatch>; issuer: UnlockedWallet }) => void; sub?: string; until?: number; at?: number; tamper?: boolean; holderDown?: boolean }
const NOW = Date.now(), DAY = 86_400_000;
const CASES: Case[] = [
  { key: "hợp lệ", verdict: true, label: "Hợp lệ" },
  { key: "thu hồi", verdict: false, label: "Đã bị thu hồi", mut: ({ b }) => { b.revokedIdx.add(0); } },
  { key: "tạm ngưng", verdict: false, label: "Đang bị tạm ngưng", mut: ({ b }) => { b.suspendedIdx.add(0); } },
  { key: "cả lô thu hồi", verdict: false, label: "Đã bị thu hồi", mut: ({ b }) => { b.revoked = true; b.revokedAt = 1_760_000_000; } },
  { key: "lô tạm giữ", verdict: false, label: "Lô đang tạm ngưng", mut: ({ b, issuer }) => { b.held = true; b.heldAt = 1_760_000_000; b.heldBy = issuer.address; b.heldReason = 4; } },
  { key: "chuỗi không trả lời", verdict: null, label: "Chưa kiểm được với chuỗi", mut: ({ fw }) => { fw.nullCall = { getBundleMulti: () => true, getBatchStatus: () => true }; } },
  { key: "chưa neo", verdict: false, label: "Không do đơn vị có quyền cấp", mut: ({ fw }) => { fw.batches.clear(); } },
  { key: "bị sửa", verdict: false, label: "Bị sửa hoặc bằng chứng sai", tamper: true },
  { key: "hết hạn", verdict: false, label: "Đã hết hạn", until: NOW + 5 * DAY, at: NOW + 10 * DAY },
  { key: "chưa hiệu lực", verdict: false, label: "Chưa tới ngày hiệu lực", at: NOW - DAY },
  { key: "sai người giữ", verdict: false, label: "Không cấp cho người trình bày", sub: "did:vnu:0x" + "ab".repeat(32) },
  { key: "DID người trình bày ngừng", verdict: false, label: null, holderDown: true },
];
const TITLE = { vi: { true: "Văn bằng thật", false: "Không xác minh được", null: "Chưa xác minh được đầy đủ với chuỗi" }, en: { true: "Genuine credential", false: "Verification failed", null: "Not fully verified with the blockchain yet" } };
const seen = new Set<CheckId>();

function build(c: Case) {
  const issuer = wallet("issuer"), holder = wallet("holder");
  const form = { ...emptyRecipient(), holderAddress: holder.address, holderDid: c.sub ?? holder.did, fullName: NAME, dateOfBirth: "2004-05-17", studentId: "22028334", majorCode: "7480201", major: "Công nghệ thông tin", faculty: "Khoa CNTT", year: "2026", classification: "Giỏi" };
  const until = c.until ? new Date(c.until).toISOString() : "";
  const built = buildCredential(issuer, 1, form as never, 0, until, null);
  return { issuer, holder, built };
}
for (const c of CASES) {
  const { issuer, holder, built } = build(c);
  const hash = built.contentHash;
  const { root: mr, proofs } = buildTree([leafOf(hash)]);
  const fw = newWorld(), b = newBatch({ issuer: issuer.address, vcType: 1, start: 0, count: 1 });
  fw.batches.set(rootKeyOf(mr), b); fw.issuers.set(issuer.address, newIssuer());
  fw.holderActive = () => !c.holderDown;
  c.mut?.({ fw, b, issuer });
  const meta = { issuerAddress: issuer.address, vcType: 1, statusIndex: 0, merkleRoot: mr, merkleProof: proofs[0]!, proofValue: (built.vc.proof as { proofValue: string }).proofValue };
  const plain = c.tamper ? { ...built.vc, name: "Bằng giả" } : built.vc;
  const payload = presentationPayload(holder, [{ vcId: built.vcId, plain, meta } as never], new Map([[issuer.address, issuer.publicKeyHex]]));
  const report: ClientReport = await verifyPayload(payload, fakeViews(fw) as ChainViews, c.at ?? Date.now() + 1000);
  const st = report.statusByVcId[built.vcId];
  check(`${c.key}: kết luận và nhãn đúng như dựng`, report.overallValid === c.verdict && (c.label === null || st?.label === c.label), { o: report.overallValid, st: st?.label, bad: report.checks.filter((x) => x.passed !== true).map((x) => x.name) });
  const result = { client: report, server: null, serverErr: null, legacy: false, vp: payload.vp, evidence: payload.evidence, holderPublicKeyHex: payload.holderPublicKeyHex };
  const vi = ui.render(result, "vi"), en = ui.render(result, "en");
  const key = String(c.verdict) as "true" | "false" | "null";
  const h2 = (h: string) => /<h2[^>]*>([^<]*)<\/h2>/.exec(h)?.[1];
  check(`${c.key}: hai ngôn ngữ cùng một kết luận`, h2(vi) === TITLE.vi[key] && h2(en) === TITLE.en[key], [h2(vi), h2(en)]);
  const n = (h: string, words: string[]) => words.reduce((k, w) => k + h.split(`>${w}</span>`).length - 1, 0);
  const tally = (h: string, w: string[][]) => w.map((x) => n(h, x)).join();
  const tv = tally(vi, [["Đạt", "Còn hiệu lực"], ["Không đạt"], ["Chưa kiểm được", "Không kiểm được"]]), te = tally(en, [["Passed", "Valid"], ["Failed"], ["Not checked"]]);
  // Nhãn "Valid" ở đầu thẻ là "Hợp lệ" trong bản tiếng Việt.
  const tv2 = tally(vi, [["Đạt", "Còn hiệu lực", "Hợp lệ"], ["Không đạt"], ["Chưa kiểm được", "Không kiểm được"]]);
  check(`${c.key}: số ô đạt / không đạt / chưa kiểm được bằng nhau`, tv2 === te, { tv, tv2, te });
  // Bỏ khối ghi rõ lang="vi" (chữ đơn vị cấp đã ký) và giá trị thuộc tính của văn bằng; còn chữ Việt nào là sót dịch.
  const signed = Object.values(disclosedSubject(built.vc)).filter((x): x is string => typeof x === "string");
  let rest = en.replace(/<(p|span)[^>]*lang="vi"[^>]*>[\s\S]*?<\/\1>/g, "");
  for (const v of [...signed, "Giỏi", "Khá", "Xuất sắc", "Trung bình"].sort((x, y) => y.length - x.length)) rest = rest.split(v).join("");
  const left = [...rest.replace(/<[^>]+>/g, "\n").split("\n"), ...[...rest.matchAll(/(?:title|aria-label|placeholder)="([^"]*)"/g)].map((m) => m[1]!)].filter((x) => VI.test(x));
  check(`${c.key}: trang tiếng Anh không sót chữ Việt`, left.length === 0, left);
  for (const k of report.checks) {
    seen.add(k.id);
    const words = [checkNameEn(k), checkDetailEn(k), ...(k.facts ?? []).flatMap((f) => [factLabelEn(f.label), factValueEn(f.label, f.value)])];
    if (words.some((w) => VI.test(w) || w === "")) check(`${c.key}: phép ${k.id} dịch đủ`, false, words);
  }
  // Đổi hết tên hiển thị: kết luận không được đổi (tên không còn là khoá logic).
  const renamed = { ...report, checks: report.checks.map((k) => ({ ...k, name: "x" })) };
  check(`${c.key}: sửa tên hiển thị không đổi trạng thái`, statusOf(ownChecksOf(renamed, built.vcId), []).label === statusOf(ownChecksOf(report, built.vcId), []).label);
  if (c.key === "hợp lệ") {
    check("tiếng Anh giữ nguyên dữ liệu đã ký (họ tên), nhãn thuộc tính đã dịch", credentialContent(built.vc) !== null && en.includes(NAME) && en.includes("Full name") && en.includes("Bachelor") && vi.includes("Họ và tên"));
  }
}

console.log("== Bảng dịch đủ");
const src = readFileSync(join(root, "src/lib/verify.ts"), "utf8");
{
  const ids = Object.keys(CHECK_NAMES) as CheckId[];
  check("mọi phép kiểm có bản tiếng Anh, không trùng tên", ids.every((i) => CHECKS_EN[i]) && Object.keys(CHECKS_EN).length === ids.length && new Set(ids.map((i) => CHECKS_EN[i].name)).size === ids.length);
  check("tên tiếng Việt của phép kiểm không trùng nhau", new Set(Object.values(CHECK_NAMES)).size === ids.length);
  const used = new Set([...src.matchAll(/add\("(?:integrity|issuer|validity)", "([a-z-]+)"/g)].map((m) => m[1]));
  check("mọi mã phép kiểm đều có chỗ dùng trong bộ xác minh", ids.every((i) => used.has(i)), ids.filter((i) => !used.has(i)));
  const body = src.slice(src.indexOf("export function statusOf("), src.indexOf("const combine ="));
  const labels = [...body.replace(/\/\/.*$/gm, "").matchAll(/"([^"\n]+)"/g)].map((m) => m[1]!).filter((x) => VI.test(x));
  check(`mọi nhãn trạng thái có bản tiếng Anh (${labels.length})`, labels.length >= 12 && labels.every((l) => STATUS_EN[l] && !VI.test(STATUS_EN[l]!)), labels.filter((l) => !STATUS_EN[l]));
  const facts = [...src.matchAll(/\b(?:hex|txt|time)\("([^"]+)"/g), ...src.matchAll(/label: k === 0 \? "([^"]+)" : "/g), ...src.matchAll(/label: k === 0 \? "[^"]+" : "([^"]+)"/g)].map((m) => m[1]!);
  check(`mọi nhãn dữ kiện có bản tiếng Anh (${new Set(facts).size})`, facts.length > 30 && facts.every((l) => EN_TABLES.FACTS_EN[l]), [...new Set(facts.filter((l) => !EN_TABLES.FACTS_EN[l]))]);
  check("mọi loại văn bằng và lý do có bản tiếng Anh", [...VC_TYPES.map((x) => factValueEn("Loại đã neo (theo chuỗi)", x.label)), ...REASON_CODES.map((x) => factValueEn("Lý do", x.label))].every((x) => !VI.test(x)));
  check("lý do \"Hết hạn\" và nhãn cùng chữ dịch đúng nghĩa", factValueEn("Lý do", "Hết hạn") === "Expired" && factLabelEn("Hết hạn") === "Expires");
  const disp = readFileSync(join(root, "src/lib/vcDisplay.ts"), "utf8");
  const keys = [...disp.matchAll(/\["(vnu:[A-Za-z]+)", "/g)].map((m) => m[1]!);
  check(`mọi thuộc tính có nhãn tiếng Anh (${keys.length})`, keys.length > 10 && keys.every((k) => EN_TABLES.FIELDS_EN[k]) && fieldLabelEn("vnu:classificationGte3", fieldLabel("vnu:classificationGte3")) === "Classification \"Giỏi\" (Very good) or above");
}
console.log("== Chọn ngôn ngữ");
check("chỉ nhận vi và en, ngôn ngữ lạ về mặc định", ui.parseLang("en") === "en" && ui.parseLang("vi") === "vi" && [null, "", "fr", "EN", "en-US", "__proto__"].every((x) => ui.parseLang(x) === null));
console.log(`phép kiểm đã đi qua: ${seen.size}/${Object.keys(CHECK_NAMES).length}`);
console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
