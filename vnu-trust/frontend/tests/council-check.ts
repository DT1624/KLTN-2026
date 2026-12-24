// Hội đồng gốc, phần thuần (src/lib/council.ts) — không chuỗi, không trình duyệt:
//   ../tests/node_modules/.bin/tsx tests/council-check.ts
// Kỳ vọng tính tay từ đặc tả (docs/THIET-KE-V3.md mục 2, 9): bảng CALLS khớp ENTRY_PARAMS (kiểu BCS), mọi mẫu đề xuất mã hoá rồi giải
// lại ra đúng hàm + đối số, hàm lạ / gói lạ / payload hỏng KHÔNG được nhận diện (⇒ không thực thi), đếm phiếu theo luật
// "người thực thi tự bỏ một phiếu thuận", hàng đợi giải từ fixture THẬT (tests/fixtures/multisig/02), tuyến dịch vụ từng hàm.
import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519";
import { buildApprovalVc } from "../src/lib/approvalVc";
import { addressFromPublicKeyHex, type UnlockedWallet } from "../src/lib/wallet";
import { ENTRY_PARAMS, decodeMultisigPayload, encodeMultisigInnerPayload, normalizeAddress } from "../src/lib/bcs";
import {
  CALLS, FormError, STALE_SECONDS, TEMPLATES, assertQueueConsistent, describeCall, fullFn, missingText, parseIndices, parsePrefill, parseQueue,
  recognize, serviceFor, templateOf, votingOf, type QueueItem,
} from "../src/lib/council";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`); };
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const throws = (f: () => unknown): string => { try { f(); return ""; } catch (e) { return (e as Error).message || "(loi rong)"; } };
const athrows = async (f: () => unknown): Promise<string> => { try { await f(); return ""; } catch (e) { return (e as Error).message || "(loi rong)"; } };

const CONTRACT = "0x" + "d1".repeat(32);
const OTHER = "0x" + "e2".repeat(32);
const A1 = "0x" + "a1".repeat(32), A2 = "0x" + "a2".repeat(32), A3 = "0x" + "a3".repeat(32), A4 = "0x" + "a4".repeat(32);
const ROOT = "0x" + "bb".repeat(32);
const NOW = 1_800_000_000;

// ===== A. CALLS ↔ ENTRY_PARAMS =====
console.log("A. Bảng CALLS khớp ENTRY_PARAMS");
{
  const KIND: Record<string, string[]> = { address: ["address"], reason: ["u8"], mask: ["u64"], time: ["u64"], number: ["u64"], hash: ["bytes"], cid: ["bytes"], list: ["u64s"] };
  const keys = Object.keys(CALLS);
  check("A1 CALLS có 15 hàm (đủ các việc Hội đồng làm ở giao diện)", keys.length === 15, String(keys.length));
  for (const k of keys) {
    const p = ENTRY_PARAMS[k], c = CALLS[k]!;
    check(`A2 ${k}: có trong ENTRY_PARAMS, số đối số ${c.args.length} = ${p?.length}`, !!p && p.length === c.args.length);
    if (p) check(`A2 ${k}: kiểu từng đối số khớp (${c.args.map((a) => a.fmt).join(",")} ↔ ${p.join(",")})`, c.args.every((a, i) => (KIND[a.fmt] ?? []).includes(p[i]!)), `${p}`);
  }
  check("A3 có 14 mẫu đề xuất (revoke_status gộp revoke_one/revoke_many); mỗi mẫu có khoá và nhãn", TEMPLATES.length === 14 && TEMPLATES.every((t) => !!t.key && !!t.label), String(TEMPLATES.length));
}

{
  // 145.55: gỡ đề xuất đầu hàng đã đủ phiếu chống = multisig_account::execute_rejected_transaction(owner, multisig_account) — hàm framework, KHÔNG đi qua `via`
  // (không phải việc hội đồng thực thi bằng multisig_payload), nên KHÔNG có trong CALLS và recognize không nhận diện nó.
  check("A4 ENTRY_PARAMS có multisig_account::execute_rejected_transaction = [address]; không nằm trong CALLS (không thực thi qua multisig_payload)",
    JSON.stringify(ENTRY_PARAMS["multisig_account::execute_rejected_transaction"]) === '["address"]' && !("multisig_account::execute_rejected_transaction" in CALLS));
  const rej = recognize(encodeMultisigInnerPayload("0x1::multisig_account::execute_rejected_transaction", [A1]), "0x1");
  check("A4 đề xuất kiểu 'execute_rejected_transaction' trong hàng đợi ⇒ không nhận diện (không thực thi từ giao diện)", !rej.ok, JSON.stringify(rej));
}

// ===== B. Mẫu → mã hoá → giải mã → nhận diện =====
console.log("B. Mã hoá → giải mã → nhận diện");
const HASH = "0x" + "ab".repeat(32);
const SAMPLE: Record<string, Record<string, string>> = {
  grant_admin: { address: A1 }, suspend_admin: { address: A1, reason: "3" }, reactivate_admin: { address: A1, reason: "0" }, revoke_admin: { address: A1, reason: "8" },
  approve_issuer: { address: A2, name: "Truong Dai hoc A", code: "UETx", mask: "63", expires: "2031-01-01T00:00:00Z" },
  revoke_did: { address: A3, reason: "2" }, revoke_root: { root: HASH, reason: "1" },
  revoke_status: { issuer: A2, indices: "7", reason: "4" }, close_window: { issuer: A2, index: "0", to: "2030-01-01T00:00:00Z" },
  add_window: { issuer: A2, from: "2027-01-01T00:00:00Z", to: "", reason: "5" }, link_successor: { old: A2, successor: A3 },
  propose_root: { address: A4 }, cancel_root_transfer: {}, accept_root: {},
};
const ctx = { now: NOW, approval: async () => ({ cid: "bafkreiabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrs", hash: "0x" + "CD".repeat(32) }) };
for (const t of TEMPLATES) {
  const v = SAMPLE[t.key]; if (!v) { check(`B0 mẫu ${t.key} có dữ liệu thử`, false); continue; }
  let prop; try { prop = await t.build(v, ctx); } catch (e) { check(`B1 ${t.key}: dựng đề xuất`, false, (e as Error).message); continue; }
  const hex = encodeMultisigInnerPayload(fullFn(CONTRACT, prop.fn), prop.args);
  const rec = recognize(hex, CONTRACT);
  check(`B1 ${t.key} → ${prop.fn}: mã hoá → giải mã → nhận diện đúng hàm`, rec.ok && rec.short === prop.fn, JSON.stringify(rec));
  if (rec.ok) {
    const want = prop.args.map((x) => (Array.isArray(x) ? x.map(String) : typeof x === "number" ? x : x)); // u8 là số, u64 là chuỗi, địa chỉ/băm chuỗi
    const got = rec.args.map((x, i) => (CALLS[prop.fn]!.args[i]!.fmt === "address" ? normalizeAddress(x) : x));
    const wantN = want.map((x, i) => (CALLS[prop.fn]!.args[i]!.fmt === "address" ? normalizeAddress(x) : x));
    check(`B2 ${t.key}: đối số giải lại bằng đúng đối số đã mã hoá`, same(got, wantN), `${JSON.stringify(got)} != ${JSON.stringify(wantN)}`);
    check(`B3 ${t.key}: nhãn mô tả = nhãn bảng, số dòng = số đối số`, describeCall(prop.fn, rec.args).label === CALLS[prop.fn]!.label && describeCall(prop.fn, rec.args).rows.length === CALLS[prop.fn]!.args.length);
    check(`B4 ${t.key}: tên hàm đầy đủ trả về gắn đúng gói (chuẩn hoá bỏ số 0 đầu)`, rec.ok && rec.fn.split("::")[0] === CONTRACT && rec.fn.endsWith("::" + prop.fn));
  }
}
{
  // Mỗi hàm trong CALLS (kể cả revoke_one/revoke_many) nhận diện được — mẫu revoke_status chọn theo số chỉ số.
  const one = await templateOf("revoke_status")!.build({ issuer: A2, indices: "9", reason: "1" }, ctx);
  const many = await templateOf("revoke_status")!.build({ issuer: A2, indices: "9 3, 3\n12", reason: "1" }, ctx);
  check("B5 revoke_status: 1 chỉ số → revoke_one; nhiều → revoke_many đã sắp tăng, bỏ trùng", one.fn === "status_list::revoke_one" && many.fn === "status_list::revoke_many" && same(many.args, [normalizeAddress(A2), ["3", "9", "12"], 1]), JSON.stringify(many.args));
  const rm = recognize(encodeMultisigInnerPayload(fullFn(CONTRACT, many.fn), many.args), CONTRACT);
  check("B5 revoke_many: vector<u64> mã hoá/giải đúng", rm.ok && same(rm.args[1], ["3", "9", "12"]), JSON.stringify(rm));
}

// ===== C. Từ chối: hàm lạ / gói khác / hỏng =====
console.log("C. Từ chối không cho thực thi");
{
  const known = encodeMultisigInnerPayload(fullFn(CONTRACT, "authority::grant_admin"), [A1]);
  check("C1 payload null (chỉ có băm) ⇒ không nhận diện, nêu lý do", (() => { const r = recognize(null, CONTRACT); return !r.ok && /chỉ có băm/.test(r.why); })());
  check("C1 payload rỗng '' ⇒ không nhận diện", !recognize("", CONTRACT).ok);
  // hàm CÓ trong ENTRY_PARAMS nhưng không thuộc việc Hội đồng làm ở giao diện
  const notCouncil = encodeMultisigInnerPayload(fullFn(CONTRACT, "authority::suspend_issuer"), [A1, 1]);
  const r1 = recognize(notCouncil, CONTRACT);
  check("C2 hàm hợp lệ của gói nhưng không có trong CALLS (suspend_issuer) ⇒ không thực thi từ giao diện", !r1.ok && /suspend_issuer không nằm trong/.test(r1.why), JSON.stringify(r1));
  // hàm lạ hoàn toàn: decode ném
  const rawUnknown = (() => { const b = Buffer.from(known.slice(2), "hex"); const s = b.toString("latin1").replace("grant_admin", "grant_adminx"); return "0x" + Buffer.from(s, "latin1").toString("hex"); })();
  const r2 = recognize(rawUnknown, CONTRACT);
  check("C3 tên hàm lạ (không có trong ENTRY_PARAMS) ⇒ không nhận diện", !r2.ok && /không nhận diện được|lạ/.test(r2.why), JSON.stringify(r2));
  const r3 = recognize(encodeMultisigInnerPayload(fullFn(OTHER, "authority::grant_admin"), [A1]), CONTRACT);
  check("C4 gói khác (địa chỉ module khác) ⇒ 'không thuộc gói hợp đồng của hệ thống này'", !r3.ok && /không thuộc gói hợp đồng/.test(r3.why), JSON.stringify(r3));
  const r3b = recognize(encodeMultisigInnerPayload(fullFn(CONTRACT, "authority::grant_admin"), [A1]), "khong-phai-dia-chi");
  check("C4b địa chỉ gói tham chiếu sai dạng ⇒ không nhận diện, không ném", !r3b.ok);
  check("C5 không phải hex ⇒ không nhận diện", (() => { const r = recognize("0xzz", CONTRACT); return !r.ok && /không nhận diện được/.test(r.why); })());
  check("C6 payload cụt (bỏ 5 byte cuối) ⇒ không nhận diện", !recognize(known.slice(0, -10), CONTRACT).ok);
  check("C7 payload thừa byte ⇒ 'thừa byte'", (() => { const r = recognize(known + "00", CONTRACT); return !r.ok && /thừa byte/.test(r.why); })());
  check("C8 không phải EntryFunction (byte đầu 1 = script) ⇒ không nhận diện", (() => { const r = recognize("0x01" + known.slice(4), CONTRACT); return !r.ok && /không phải EntryFunction/.test(r.why); })());
  check("C9 địa chỉ đối số sai độ dài ⇒ không nhận diện", !recognize(known.replace("0120", "011f").slice(0, -2), CONTRACT).ok);
  // tên hàm chứa nhiều đoạn: fn không đúng dạng addr::mod::name (không thể từ decode, nhưng recognize phải giữ)
  check("C10 nhận diện chỉ trả ok khi mọi bước qua: ca hợp lệ vẫn ok (đối chứng, tránh luôn-đỏ)", recognize(known, CONTRACT).ok === true);
}

// ===== D. votingOf =====
console.log("D. Đếm phiếu");
const okRec = recognize(encodeMultisigInnerPayload(fullFn(CONTRACT, "authority::grant_admin"), [A1]), CONTRACT);
const badRec = recognize("0x00", CONTRACT);
const M = [A1, A2, A3].map(normalizeAddress);
const item = (o: Partial<QueueItem> = {}): QueueItem => ({ seq: 5, creator: M[0]!, createdAt: NOW - 100, yes: [M[0]!], no: [], payloadHex: "0x", rec: okRec, ...o });
{
  const T = 2;
  let v = votingOf(item(), T, M[1]!, true, NOW);
  check("D1 2/3: đề xuất 1 phiếu thuận, thành viên khác xem ở đầu hàng ⇒ thiếu 1 phiếu thuận (chưa tính phiếu của người thực thi), nhưng người thực thi tự bỏ 1 phiếu ⇒ canExecute", v.yes === 1 && v.no === 0 && v.missing === 1 && v.readyForMe && v.canExecute && v.canApprove && v.canReject && v.myVote === null, JSON.stringify(v));
  v = votingOf(item(), T, M[0]!, true, NOW);
  check("D2 người tạo (đã tính 1 phiếu thuận) xem: effectiveYes = 1 < 2 ⇒ chưa thực thi được; không bỏ phiếu thuận lần hai", !v.readyForMe && !v.canExecute && v.myVote === true && !v.canApprove && v.canReject, JSON.stringify(v));
  v = votingOf(item({ yes: [M[0]!, M[1]!] }), T, M[2]!, true, NOW);
  check("D3 đủ 2 phiếu thuận, người thứ 3 thực thi ⇒ canExecute; missing = 0", v.missing === 0 && v.canExecute && missingText(v.missing) === "đủ phiếu", JSON.stringify(v));
  v = votingOf(item({ yes: [M[0]!, M[1]!] }), T, M[2]!, false, NOW);
  check("D4 không ở đầu hàng ⇒ KHÔNG thực thi dù đủ phiếu (chuỗi chỉ thực thi đề xuất đầu hàng)", !v.canExecute && !v.isHead && v.readyForMe, JSON.stringify(v));
  v = votingOf(item({ yes: [M[0]!, M[1]!], rec: badRec }), T, M[2]!, true, NOW);
  check("D5 hàm không nhận diện được ⇒ canExecute luôn false, dù đủ phiếu và ở đầu hàng", !v.canExecute && v.readyForMe, JSON.stringify(v));
  v = votingOf(item({ yes: [M[0]!, M[1]!] }), T, null, true, NOW);
  check("D6 người xem không phải thành viên ⇒ không phiếu, không thực thi", !v.canApprove && !v.canReject && !v.canExecute && v.myVote === null, JSON.stringify(v));
  v = votingOf(item({ yes: [M[0]!], no: [M[1]!, M[2]!] }), T, M[0]!, true, NOW);
  check("D7 đủ 2 phiếu chống ⇒ rejected (chỉ còn đường 'đầu hàng')", v.rejected === true && v.no === 2, JSON.stringify(v));
  v = votingOf(item({ yes: [M[0]!], no: [M[1]!] }), T, M[1]!, true, NOW);
  check("D8 phiếu chống của tôi: không chống lần hai, được đổi sang thuận; chưa 'rejected' (1 < 2)", v.myVote === false && !v.canReject && v.canApprove && !v.rejected, JSON.stringify(v));
  v = votingOf(item({ createdAt: NOW - STALE_SECONDS - 1 }), T, M[1]!, true, NOW);
  check("D9 quá 7 ngày ⇒ stale", v.stale === true && votingOf(item({ createdAt: NOW - STALE_SECONDS }), T, M[1]!, true, NOW).stale === false, JSON.stringify(v));
  // ngưỡng 3/5: thiếu n phiếu
  const five = ["a1", "a2", "a3", "a4", "a5"].map((x) => normalizeAddress("0x" + x.repeat(32)));
  const base = item({ creator: five[0]!, yes: [five[0]!] });
  v = votingOf(base, 3, five[1]!, true, NOW);
  check("D10 ngưỡng 3/5, 1 phiếu thuận: missing = 2; người thực thi tự bỏ 1 ⇒ effective 2 < 3 ⇒ chưa thực thi", v.missing === 2 && !v.readyForMe && !v.canExecute && missingText(v.missing) === "thiếu 2 phiếu", JSON.stringify(v));
  v = votingOf(item({ creator: five[0]!, yes: [five[0]!, five[1]!] }), 3, five[2]!, true, NOW);
  check("D11 ngưỡng 3/5, 2 thuận + người thực thi ⇒ thực thi được (missing còn 1 vì chưa tính người thực thi)", v.missing === 1 && v.canExecute, JSON.stringify(v));
  v = votingOf(item({ creator: five[0]!, yes: [five[0]!, five[1]!] }), 3, five[1]!, true, NOW);
  check("D12 thành viên đã bỏ thuận xem: effective = 2 (không đếm đôi) < 3 ⇒ không thực thi", !v.canExecute && v.myVote === true, JSON.stringify(v));
}
check("D13 assertQueueConsistent: next − 1 − last = số đề xuất ⇒ qua; lệch ⇒ ném", throws(() => assertQueueConsistent(2, 3, 6)) === "" && /không khớp số thứ tự/.test(throws(() => assertQueueConsistent(2, 3, 7))) && /không khớp/.test(throws(() => assertQueueConsistent(0, 3, 5))));

// ===== E. parseQueue với fixture thật =====
console.log("E. Hàng đợi (fixture thật 02)");
{
  const fx = JSON.parse(readFileSync(new URL("../../tests/fixtures/multisig/02-view-pending-transactions.json", import.meta.url), "utf8")) as unknown[][];
  const payload = (fx[0]![0] as any).payload.vec[0] as string;
  const pkg = "0x" + payload.slice(4, 68);
  const q = parseQueue(fx[0], 0, pkg);
  check("E1 fixture 02: 1 đề xuất, seq = last_resolved + 1 + 0 = 1, nhận diện accept_root của đúng gói", q.length === 1 && q[0]!.seq === 1 && q[0]!.rec.ok && q[0]!.rec.short === "authority::accept_root", JSON.stringify(q[0]?.rec));
  check("E2 người tạo & phiếu thuận chuẩn hoá 64 hex; thời điểm số", q[0]!.creator === normalizeAddress("0xf3ede16e44b6d051ff22d470fcc297dd99babc09511b38dbc6fd7a387737e0c") && same(q[0]!.yes, [q[0]!.creator]) && q[0]!.no.length === 0 && q[0]!.createdAt === 1797920956, JSON.stringify(q[0]));
  check("E3 seq theo last_resolved: last=41 ⇒ 42", parseQueue(fx[0], 41, pkg)[0]!.seq === 42);
  check("E4 gói khác ⇒ vẫn đọc được hàng đợi nhưng rec.ok=false (không thực thi)", (() => { const r = parseQueue(fx[0], 0, CONTRACT)[0]!.rec; return !r.ok && /không thuộc gói/.test(r.why); })());
  const two = [fx[0]![0], { ...(fx[0]![0] as object), creator: A2, votes: { data: [{ key: A2, value: false }, { key: A3, value: true }] } }];
  const q2 = parseQueue(two, 10, pkg);
  check("E5 hai đề xuất: seq 11, 12; phiếu chống/thuận tách đúng", q2.map((x) => x.seq).join() === "11,12" && q2[1]!.no.length === 1 && q2[1]!.yes.length === 1 && q2[1]!.no[0] === normalizeAddress(A2), JSON.stringify(q2[1]));
  check("E6 payload null (chỉ có băm): đọc được, rec.ok=false", (() => { const x = { ...(fx[0]![0] as object), payload: { vec: [] } }; const r = parseQueue([x], 0, pkg)[0]!; return r.payloadHex === null && !r.rec.ok; })());
  const bad = "Hàng đợi đề xuất trả về không đúng dạng";
  check("E7 không phải mảng ⇒ ném", throws(() => parseQueue({}, 0, pkg)) === bad && throws(() => parseQueue(null, 0, pkg)) === bad);
  check("E8 phần tử hỏng (null / thiếu votes / thiếu payload / creator sai) ⇒ ném", [null, { ...(fx[0]![0] as object), votes: undefined }, { ...(fx[0]![0] as object), payload: undefined }, { ...(fx[0]![0] as object), creator: "xyz" }, { ...(fx[0]![0] as object), votes: { data: [{ key: "zz", value: true }] } }].every((x) => throws(() => parseQueue([x], 0, pkg)) === bad));
  check("E9 hàng đợi rỗng ⇒ []", parseQueue([], 5, pkg).length === 0);
}

// ===== F. serviceFor từng hàm =====
console.log("F. Tuyến dịch vụ từng hàm");
{
  const TX = "0x" + "7f".repeat(32);
  const want: Record<string, { path: string; body: Record<string, unknown> } | null> = {
    "authority::grant_admin": { path: "/admin/authority/admins", body: { address: A1, txHash: TX } },
    "authority::suspend_admin": { path: `/admin/authority/admins/${A1}/status`, body: { status: "suspended", reasonCode: 3, txHash: TX } },
    "authority::reactivate_admin": { path: `/admin/authority/admins/${A1}/status`, body: { status: "active", reasonCode: 3, txHash: TX } },
    "authority::revoke_admin": { path: `/admin/authority/admins/${A1}/status`, body: { status: "revoked", reasonCode: 3, txHash: TX } },
    "authority::approve_issuer": { path: "/admin/authority/issuers", body: { address: A1, vcTypeMask: 63, expiresAt: 0, txHash: TX } },
    "authority::propose_root": { path: "/admin/authority/root/propose", body: { address: A1, txHash: TX } },
    "authority::cancel_root_transfer": { path: "/admin/authority/root/cancel", body: { txHash: TX } },
    "authority::accept_root": { path: "/authority/root/accept", body: { txHash: TX } },
    "authority::revoke_did": { path: `/admin/dids/${A1}/status`, body: { status: "revoked", reasonCode: 3, txHash: TX } },
    "vc_anchor::revoke_root": { path: `/admin/batches/${HASH}/revoke`, body: { reasonCode: 3, txHash: TX } },
    "status_list::revoke_one": null, "status_list::revoke_many": null,
    "trust_window::add_window": null, "trust_window::close_window": null, "trust_window::link_successor": null,
  };
  const args: Record<string, unknown[]> = {
    "authority::grant_admin": [A1], "authority::suspend_admin": [A1, 3], "authority::reactivate_admin": [A1, 3], "authority::revoke_admin": [A1, 3],
    "authority::approve_issuer": [A1, "63", "0x00", HASH, "0"], "authority::propose_root": [A1], "authority::cancel_root_transfer": [], "authority::accept_root": [],
    "authority::revoke_did": [A1, 3], "vc_anchor::revoke_root": [HASH, 3], "status_list::revoke_one": [A1, "7", 3], "status_list::revoke_many": [A1, ["7", "8"], 3],
    "trust_window::add_window": [A1, "1", "0", 3], "trust_window::close_window": [A1, "0", "5"], "trust_window::link_successor": [A1, A2],
  };
  for (const k of Object.keys(CALLS)) {
    const s = serviceFor(k, args[k]!);
    const w = want[k];
    check(`F1 ${k}: ${w ? w.path : "không có tuyến (null) khi chưa có thông tin phụ"}`, w === null ? s === null : !!s && s.path === w.path && same(s.body(TX), w.body), JSON.stringify(s && { path: s.path, body: s.body(TX) }));
  }
  check("F2 hàm lạ ⇒ null", serviceFor("authority::suspend_issuer", [A1, 1]) === null && serviceFor("x::y", []) === null);
  const one = serviceFor("status_list::revoke_one", [A1, "7", 4], { vcIds: ["urn:uuid:ab c/d"] });
  check("F3 revoke_one + 1 mã văn bằng ⇒ tuyến theo mã (mã được mã hoá URL), lý do lấy ở đối số thứ 3", !!one && one.path === "/admin/credentials/urn%3Auuid%3Aab%20c%2Fd/revoke" && same(one.body(TX), { reasonCode: 4, txHash: TX }), JSON.stringify(one?.path));
  check("F4 revoke_one + 2 mã (chỉ số ↔ mã không 1-1) ⇒ null", serviceFor("status_list::revoke_one", [A1, "7", 4], { vcIds: ["a", "b"] }) === null && serviceFor("status_list::revoke_one", [A1, "7", 4], { vcIds: [] }) === null);
  const many = serviceFor("status_list::revoke_many", [A1, ["7", "8"], 5], { vcIds: ["a", "b"] });
  check("F5 revoke_many + mã văn bằng ⇒ /admin/credentials/batch, action revoke, vcIds, lý do", !!many && many.path === "/admin/credentials/batch" && same(many.body(TX), { action: "revoke", vcIds: ["a", "b"], reasonCode: 5, txHash: TX }), JSON.stringify(many?.body(TX)));
  check("F6 revoke_many không kèm mã ⇒ null", serviceFor("status_list::revoke_many", [A1, ["7"], 5], {}) === null);
  const ap = serviceFor("authority::approve_issuer", [A1, "31", "0x00", HASH, "1900000000"]);
  check("F7 approve_issuer: vcTypeMask và expiresAt là SỐ (không phải chuỗi) trong thân yêu cầu", !!ap && same(ap.body(TX), { address: A1, vcTypeMask: 31, expiresAt: 1900000000, txHash: TX }), JSON.stringify(ap?.body(TX)));
}

// ===== G. Mẫu: kiểm biểu mẫu, parsePrefill =====
console.log("G. Biểu mẫu và liên kết sâu");
{
  const T = (k: string) => templateOf(k)!;
  check("G1 địa chỉ sai ⇒ FormError nêu nhãn", /Địa chỉ: địa chỉ không hợp lệ/.test(throws(() => T("grant_admin").build({ address: "xyz" }, ctx) as never)));
  check("G2 lý do ngoài 0..8 / trống ⇒ 'Hãy chọn lý do'", ["", "9", "-1", "1.5"].every((r) => /Hãy chọn lý do/.test(throws(() => T("revoke_did").build({ address: A1, reason: r }, ctx) as never))) && throws(() => T("revoke_did").build({ address: A1, reason: "0" }, ctx) as never) === "");
  check("G3 gốc Merkle sai dạng ⇒ lỗi; hoa/thường được chuẩn hoá về thường", /0x \+ 64 ký tự hex/.test(throws(() => T("revoke_root").build({ root: "0x12", reason: "1" }, ctx) as never)) && same((T("revoke_root").build({ root: HASH.toUpperCase().replace("0X", "0x"), reason: "1" }, ctx) as { args: unknown[] }).args, [HASH, 1]));
  check("G4 parseIndices: rỗng, chữ, > 1024 ⇒ lỗi; trùng bị bỏ, sắp tăng", /Chưa nhập/.test(throws(() => parseIndices(""))) && /Chỉ số không hợp lệ: x/.test(throws(() => parseIndices("1 x"))) && /Tối đa 1024/.test(throws(() => parseIndices(Array.from({ length: 1025 }, (_, i) => i).join(" ")))) && parseIndices(Array.from({ length: 1024 }, (_, i) => i).join(",")).length === 1024 && same(parseIndices("5,2;5 1"), ["1", "2", "5"]));
  const E = async (v: Record<string, string>, c = ctx) => athrows(() => T("approve_issuer").build({ address: A2, name: "X", mask: "63", ...v }, c));
  check("G5 approve_issuer: mask 31 (thiếu bit 32) ⇒ lỗi 'bit 32'", /bit 32/.test(await E({ mask: "31" })));
  check("G5b mask 0 và 64 ⇒ 'khoảng 1..63'", /1\.\.63/.test(await E({ mask: "0" })) && /1\.\.63/.test(await E({ mask: "64" })));
  check("G5c tên trống / > 120 ký tự ⇒ lỗi; mã đơn vị > 40 ⇒ lỗi", /1\.\.120/.test(await E({ name: "" })) && /1\.\.120/.test(await E({ name: "x".repeat(121) })) && /tối đa 40/.test(await E({ code: "c".repeat(41) })) && (await E({ name: "x".repeat(120), code: "c".repeat(40) })) === "");
  check("G5d hết hạn ở quá khứ ⇒ lỗi; hợp lệ ⇒ băm hạ chữ thường, hết hạn là chuỗi giây", /tương lai/.test(await E({ expires: "2020-01-01T00:00:00Z" })) && (await E({ expires: "2099-01-01T00:00:00Z" })) === "");
  check("G5e thiếu bước dựng chứng thư ⇒ lỗi", /Thiếu bước dựng chứng thư/.test(await E({}, { now: NOW })));
  const p5 = await T("approve_issuer").build({ address: A2, name: "X", mask: "63", expires: "" }, ctx);
  check("G5f chứng thư: CID mã hoá UTF-8 hex, băm chữ thường, expires '0'", p5.args[2] === "0x" + Buffer.from("bafkreiabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrs").toString("hex") && p5.args[3] === "0x" + "cd".repeat(32) && p5.args[4] === "0", JSON.stringify(p5.args));
  const cw = T("close_window").build({ issuer: A2, index: "2", to: "" }, ctx) as { args: unknown[] };
  check("G6 close_window để trống 'đóng lúc' ⇒ now − 30 giây (SKEW), chỉ số u64 chuỗi", same(cw.args, [normalizeAddress(A2), "2", String(NOW - 30)]), JSON.stringify(cw.args));
  check("G6b close_window chỉ số âm / chữ ⇒ lỗi", ["-1", "a", ""].every((x) => /số nguyên không âm/.test(throws(() => T("close_window").build({ issuer: A2, index: x }, ctx) as never))));
  check("G7 add_window: 'Từ' ở tương lai ⇒ lỗi; 'Đến' ≤ 'Từ' ⇒ lỗi; để trống 'Đến' ⇒ 0", /tương lai/.test(throws(() => T("add_window").build({ issuer: A2, from: "2099-01-01T00:00:00Z", reason: "1" }, ctx) as never)) && /sau thời điểm bắt đầu/.test(throws(() => T("add_window").build({ issuer: A2, from: "2027-01-01T00:00:00Z", to: "2026-01-01T00:00:00Z", reason: "1" }, ctx) as never)) && (T("add_window").build({ issuer: A2, from: "2027-01-01T00:00:00Z", reason: "1" }, ctx) as { args: unknown[] }).args[2] === "0");
  check("G7b add_window ngày giờ hỏng ⇒ lỗi", /ngày giờ không hợp lệ/.test(throws(() => T("add_window").build({ issuer: A2, from: "hôm qua", reason: "1" }, ctx) as never)));
  check("G8 mẫu lỗi ném đúng FormError (để giao diện hiện lên ô)", (() => { try { T("grant_admin").build({ address: "" }, ctx); return false; } catch (e) { return e instanceof FormError; } })());

  const P = (s: string) => parsePrefill(s);
  check("G9 parsePrefill: không có action ⇒ null; mẫu lạ ⇒ null", P("") === null && P("?x=1") === null && P("?action=khong_co") === null);
  check("G10 args dạng mảng theo thứ tự ô", same(P(`?action=suspend_admin&args=${encodeURIComponent(JSON.stringify([A1, 4]))}`), { key: "suspend_admin", values: { address: A1, reason: "4" } }));
  check("G11 args dạng đối tượng theo tên ô; khoá lạ bị bỏ", same(P(`?action=revoke_did&args=${encodeURIComponent(JSON.stringify({ address: A1, reason: 2, linh_tinh: 1 }))}`), { key: "revoke_did", values: { address: A1, reason: "2" } }));
  check("G12 JSON hỏng ⇒ chọn mẫu nhưng không điền ô nào", same(P("?action=grant_admin&args={hong"), { key: "grant_admin", values: {} }));
  check("G13 bí danh revoke_one / revoke_many ⇒ mẫu revoke_status", P("?action=revoke_one")?.key === "revoke_status" && P("?action=revoke_many")?.key === "revoke_status");
  check("G14 giá trị null/thiếu không điền; số được đổi sang chuỗi", same(P(`?action=suspend_admin&args=${encodeURIComponent(JSON.stringify([A1, null]))}`), { key: "suspend_admin", values: { address: A1 } }));
}

// ===== H. Chứng thư uỷ quyền do hội đồng: issuer = did:vnu:<multisig>; ví đơn: DID của ví (145.57) =====
console.log("H. Chứng thư uỷ quyền hội đồng / ví đơn");
{
  const priv = ed25519.utils.randomPrivateKey(); const pub = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex"); const a = addressFromPublicKeyHex(pub);
  const W = { address: a, publicKeyHex: pub, did: `did:vnu:${a}`, role: "admin", label: "m", keyPair: { privateKey: priv, publicKeyHex: pub, address: a } } as UnlockedWallet;
  const MSIG = "0x" + "d7".repeat(32);
  const base = { wallet: W, subjectAddress: A2, subjectDid: `did:vnu:${A2}`, vcTypeMask: 63, expiresAt: 0, name: "Truong A", approvedAt: "2026-12-01T00:00:00.000Z" };
  const c = buildApprovalVc({ ...base, issuerAddress: MSIG });
  check("H1 chế độ hội đồng: issuer = did:vnu:<multisig> (không phải DID ví thành viên)", c.doc.issuer === `did:vnu:${MSIG}` && c.doc.issuer !== W.did, String(c.doc.issuer));
  const proof = c.doc.proof as { verificationMethod?: string } | undefined;
  check("H2 proof vẫn ký bằng khoá ví thành viên (did:key), không phải khoá multisig", typeof proof?.verificationMethod === "string" && proof.verificationMethod.startsWith("did:key:"), JSON.stringify(proof));
  const w = buildApprovalVc(base);
  check("H3 ví đơn (không issuerAddress): issuer = DID của ví", w.doc.issuer === W.did, String(w.doc.issuer));
  check("H4 băm khác nhau giữa hai chế độ (issuer nằm trong nội dung ký)", c.hash !== w.hash);
  const form = readFileSync(new URL("../src/components/CouncilForm.tsx", import.meta.url), "utf8");
  check("H5 CouncilForm chỉ truyền issuerAddress khi có multisig (ví đơn không truyền)", /\.\.\.\(multisig \? \{ issuerAddress: multisig \} : \{\}\)/.test(form));
}

// ===== I. 145.79 (rà soát 145.78 mục 2): đề xuất không nhận diện được KHÔNG được bỏ phiếu thuận; approve_issuer kiểm chứng thư =====
// Chữ ký hàm mong đợi (council.ts), để fixer cài:
//   export function checkApprovalProposal(doc: unknown, args: unknown[]): { ok: true; name?: string; code?: string } | { ok: false; why: string }
//   doc = chứng thư tải từ /approvals/{cid} (null/không phải object ⇒ ok:false); args = đối số ĐÃ GIẢI của approve_issuer
//   [địa chỉ đơn vị, mặt nạ (u64 chuỗi/số), CID (hex), băm chứng thư (0x + 64 hex), hết hạn (u64 chuỗi/số)].
//   ok:true khi: sha3_256Hex(doc) == args[3] (không phân biệt hoa/thường) VÀ credentialSubject.address == args[0] (chuẩn hoá)
//   VÀ credentialSubject.vcTypeMask == args[1] VÀ credentialSubject.expiresAt == args[4]; ok:true kèm name/code từ approvalNameOf.
console.log("I. Hội đồng: đề xuất không nhận diện + kiểm chứng thư uỷ quyền");
{
  let v = votingOf(item({ rec: badRec }), 2, M[1]!, true, NOW);
  check("I1 đề xuất không nhận diện được (!rec.ok) ⇒ canApprove = false (không bỏ phiếu thuận cho thứ không đọc được)", v.canApprove === false, JSON.stringify(v));
  check("I1b đề xuất nhận diện được vẫn canApprove = true (đối chứng)", votingOf(item(), 2, M[1]!, true, NOW).canApprove === true);
  check("I1c !rec.ok: canReject vẫn được (từ chối thứ không hiểu là an toàn)", v.canReject === true, JSON.stringify(v));

  const C = (await import("../src/lib/council")) as Record<string, any>;
  const priv = ed25519.utils.randomPrivateKey(); const pub = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex"); const a = addressFromPublicKeyHex(pub);
  const W = { address: a, publicKeyHex: pub, did: `did:vnu:${a}`, role: "admin", label: "m", keyPair: { privateKey: priv, publicKeyHex: pub, address: a } } as UnlockedWallet;
  const mk = (o: Record<string, unknown> = {}) => buildApprovalVc({ wallet: W, subjectAddress: A2, subjectDid: `did:vnu:${A2}`, vcTypeMask: 63, expiresAt: 1900000000, name: "Truong A", code: "TA", approvedAt: "2026-12-01T00:00:00.000Z", ...o } as any);
  const good = mk();
  const cidHex = "0x" + Buffer.from("bafkreiabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrs").toString("hex");
  const args = (o: { addr?: string; mask?: number | string; hash?: string; exp?: number | string } = {}) =>
    [o.addr ?? A2, String(o.mask ?? 63), cidHex, o.hash ?? good.hash, String(o.exp ?? 1900000000)];
  check("I2 hàm checkApprovalProposal có trong council.ts", typeof C.checkApprovalProposal === "function", typeof C.checkApprovalProposal);
  if (typeof C.checkApprovalProposal === "function") {
    const f = C.checkApprovalProposal as (d: unknown, a: unknown[]) => { ok: boolean; why?: string; name?: string; code?: string };
    const r0 = f(good.doc, args());
    check("I3 chứng thư khớp băm/địa chỉ/mặt nạ/hạn ⇒ ok, kèm tên 'Truong A' và mã 'TA'", r0.ok === true && r0.name === "Truong A" && r0.code === "TA", JSON.stringify(r0));
    check("I3b băm viết HOA vẫn khớp", f(good.doc, args({ hash: "0x" + good.hash.slice(2).toUpperCase() })).ok === true);
    const bad = (name: string, d: unknown, a: unknown[]) => { const r = f(d, a); check(name, r.ok === false && typeof r.why === "string" && r.why.length > 0, JSON.stringify(r)); };
    bad("I4 băm đối số lệch băm chứng thư (sha3) ⇒ chặn", good.doc, args({ hash: "0x" + "00".repeat(32) }));
    const tampered = JSON.parse(JSON.stringify(good.doc)); tampered.credentialSubject.name = "Truong B";
    bad("I4b chứng thư bị sửa sau khi neo băm (nội dung đổi, băm đối số giữ) ⇒ chặn", tampered, args());
    bad("I5 địa chỉ đơn vị đối số ≠ địa chỉ trong chứng thư ⇒ chặn", good.doc, args({ addr: A3 }));
    bad("I6 mặt nạ đối số ≠ mặt nạ trong chứng thư (chứng thư 63, đề xuất 7; băm khớp vì băm lấy theo chứng thư) ⇒ chặn", good.doc, args({ mask: 7 }));
    bad("I7 hạn đối số ≠ hạn trong chứng thư ⇒ chặn", good.doc, args({ exp: 0 }));
    bad("I8 không tải được chứng thư (null) ⇒ chặn", null, args());
    // đề xuất đối số theo chứng thư KHÁC (kẻ đề xuất ghim chứng thư mặt nạ 1 nhưng đề xuất mặt nạ 63, băm của chứng thư đó)
    const low = mk({ vcTypeMask: 1 });
    bad("I9 chứng thư mặt nạ 1 + băm khớp nhưng đối số mặt nạ 63 ⇒ chặn", low.doc, args({ hash: low.hash, mask: 63 }));
    check("I10 đối chứng: chứng thư mặt nạ 1 + đối số mặt nạ 1 + băm của nó ⇒ ok", f(low.doc, args({ hash: low.hash, mask: 1 })).ok === true);
  }
}

console.log(`\n${fail === 0 ? "TAT CA DAT" : "CO LOI"}: ${pass}/${pass + fail}`);
process.exit(fail === 0 ? 0 : 1);
