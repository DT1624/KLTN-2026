/**
 * Thí nghiệm chi phí quét hộp thư mù phía ví — chạy CHÍNH syncInbox (src/lib/inbox.ts), không cần dịch vụ.
 *
 *   cd frontend && OUT_DIR=… ROUNDS=10 SIZES=1000,10000,100000 ../tests/node_modules/.bin/tsx tools/eval-inbox.mts
 *
 * Kịch bản nặng nhất: ví khôi phục trên thiết bị mới (con trỏ = 0) phải quét TOÀN BỘ N phong bì của hệ thống,
 * không cái nào thuộc ví này. Máy chủ giả trả trang /inbox/scan đúng định dạng của dịch vụ Go (200 mục mỗi trang),
 * nên vòng lặp phân trang, phép X25519 + HKDF cho từng mục và phép so thẻ đều là mã thật của giao diện.
 * Thời gian mạng KHÔNG được đo: ghi số lời gọi và số byte JSON của các trang để ước lượng riêng.
 *
 * Kiểm tính đúng trước khi đo: trộn một phong bì THẬT của ví (sealForInbox) vào giữa các mục giả; syncInbox
 * phải gọi open-batch đúng một lần với đúng thẻ đó, và không gọi cho mục nào khác.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { writeFileSync, mkdirSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { addressFromPublicKeyHex } from "../src/lib/wallet";
import { sealForInbox } from "../src/lib/vcCrypto";
import { syncInbox, type FetchJson } from "../src/lib/inbox";
import { openVault, memoryVaultStore } from "../src/lib/vault";

const OUT = process.env.OUT_DIR ?? ".";
const ROUNDS = Number(process.env.ROUNDS ?? 10);
const SIZES = (process.env.SIZES ?? "1000,10000,100000").split(",").map(Number);
const PAGE = 200;

type Item = { seq: number; epk: string; tag: string };

function mkWallet() {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, did: `did:vnu:${address}`, publicKeyHex: pubHex, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } };
}

/** N mục giả: epk 32 byte ngẫu nhiên (base64, như dịch vụ trả), thẻ 16 byte ngẫu nhiên "0x"+hex. */
function fakeItems(n: number): Item[] {
  const out: Item[] = new Array(n);
  for (let i = 0; i < n; i++) out[i] = { seq: i + 1, epk: randomBytes(32).toString("base64"), tag: "0x" + randomBytes(16).toString("hex") };
  return out;
}

/** Máy chủ giả: GET /inbox/scan?after=&limit=; POST open-batch ghi lại thẻ được hỏi và trả not_found. */
function fakeServer(items: Item[]) {
  const st = { scanCalls: 0, scanBytes: 0, openTags: [] as string[] };
  const fetchJson: FetchJson = async <T,>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> => {
    if (method === "GET" && path.startsWith("/inbox/scan")) {
      const q = new URLSearchParams(path.split("?")[1]);
      const after = Number(q.get("after")), limit = Number(q.get("limit"));
      let lo = 0, hi = items.length;              // mục đầu tiên có seq > after
      while (lo < hi) { const m = (lo + hi) >> 1; if (items[m]!.seq > after) hi = m; else lo = m + 1; }
      const page = items.slice(lo, lo + limit);
      const res = { items: page, next: page.length ? page[page.length - 1]!.seq : after };
      st.scanCalls++;
      st.scanBytes += JSON.stringify(res).length;
      return JSON.parse(JSON.stringify(res)) as T;   // như qua mạng: ví nhận bản sao đã giải tuần tự
    }
    if (method === "POST" && path === "/inbox/open-batch") {
      const its = (body as { items: { tag: string }[] }).items;
      st.openTags.push(...its.map((x) => x.tag));
      return { items: its.map((x) => ({ tag: x.tag, status: "not_found" })) } as T;
    }
    throw new Error(`fakeServer: không hỗ trợ ${method} ${path}`);
  };
  return { st, fetchJson };
}

const now = () => performance.now();
const q = (xs: number[], p: number) => { const s = [...xs].sort((a, b) => a - b); const i = (s.length - 1) * p; const lo = Math.floor(i); return s[lo]! + (s[Math.ceil(i)]! - s[lo]!) * (i - lo); };

async function main() {
  const holder = mkWallet();
  const issuer = mkWallet();
  const vault = openVault({ address: holder.address, did: holder.did, publicKeyHex: holder.publicKeyHex, keyPair: { privateKey: holder.keyPair.privateKey } }, memoryVaultStore());

  // ---- kiểm tính đúng ----
  const sealed = await sealForInbox({ id: "urn:uuid:test", hello: "x" }, "0x" + "ab".repeat(32), [
    { address: holder.address, role: "holder", ed25519PubHex: holder.publicKeyHex },
    { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
  ]);
  const own = sealed.envelope.recipients.find((r) => r.role === "holder")!;
  const mixed = fakeItems(1000);
  mixed.splice(500, 0, { seq: 0, epk: own.epk, tag: sealed.inboxTag });
  mixed.forEach((it, i) => (it.seq = i + 1));
  const chk = fakeServer(mixed);
  await syncInbox(holder as never, vault, { keep: false, fetchJson: chk.fetchJson });
  const correct = chk.st.openTags.length === 1 && chk.st.openTags[0] === sealed.inboxTag && chk.st.scanCalls === Math.ceil(1001 / PAGE);
  console.log(`kiểm tính đúng: open-batch hỏi ${chk.st.openTags.length} thẻ, đúng thẻ của ví: ${chk.st.openTags[0] === sealed.inboxTag}, số trang ${chk.st.scanCalls} -> ${correct ? "ĐẠT" : "HỎNG"}`);
  if (!correct) process.exit(1);

  // ---- đo ----
  const results: Record<string, unknown>[] = [];
  for (const n of SIZES) {
    const items = fakeItems(n);
    const ms: number[] = [];
    let calls = 0, bytes = 0;
    for (let r = 0; r < ROUNDS; r++) {
      const srv = fakeServer(items);
      const t = now();
      const res = await syncInbox(holder as never, vault, { keep: false, fetchJson: srv.fetchJson });
      ms.push(now() - t);
      if (srv.st.openTags.length !== 0 || res.received !== 0) throw new Error("mục giả bị nhận nhầm");
      calls = srv.st.scanCalls; bytes = srv.st.scanBytes;
      if (global.gc) global.gc();
    }
    const row = { n, rounds: ROUNDS, ms, p50: q(ms, 0.5), q1: q(ms, 0.25), q3: q(ms, 0.75), min: Math.min(...ms), max: Math.max(...ms),
      perItemUs: (q(ms, 0.5) * 1000) / n, scanCalls: calls, scanBytes: bytes };
    results.push(row);
    console.log(`N=${n}: trung vị ${row.p50.toFixed(0)} ms (IQR ${row.q1.toFixed(0)}–${row.q3.toFixed(0)}, min–max ${row.min.toFixed(0)}–${row.max.toFixed(0)}), ` +
      `${row.perItemUs.toFixed(1)} µs/mục, ${calls} lời gọi scan, ${(bytes / 1e6).toFixed(2)} MB`);
  }
  mkdirSync(OUT, { recursive: true });
  writeFileSync(`${OUT}/inbox-scan.json`, JSON.stringify({ at: new Date().toISOString(), node: process.version, page: PAGE, correctness: "ĐẠT", results }, null, 1));
}
main().catch((e) => { console.error(e); process.exit(1); });
