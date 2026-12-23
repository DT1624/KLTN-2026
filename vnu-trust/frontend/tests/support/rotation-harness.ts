// Khung chung cho cac bai kiem doi khoa: MA THAT cua giao dien (src/lib, gom ca chain.ts) noi vao fullnode gia CO TRANG THAI v3
// (tests/fakes/fake-chain-v3-http.mjs, chay trong cung tien trinh; goc = vi ROOT_MNEMONIC, khong co hoi dong), dich vu gia trong bo nho, IndexedDB gia. Moi lan openTab() nap lai ma tu dau nhu mo mot the moi.
import { buildSync } from "esbuild";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import "./fake-idb";

export const here = resolve(dirname(fileURLToPath(import.meta.url)), ".."); // = frontend/tests (helper nam o support/)
// Cong rieng cho moi tien trinh, de hai bai chay canh nhau khong dung nhau.
const PORT = 20000 + (process.pid % 20000);
// @ts-ignore: .mjs khong co kieu
import { startFakeChainV3Http } from "../../../tests/fakes/fake-chain-v3-http.mjs";
import { ROOT_MNEMONIC } from "../../../tests/fakes/config.mjs";
import { privateKeyFromMnemonic } from "../../src/lib/mnemonic";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
export const NODE = `http://127.0.0.1:${PORT}/v1`, SERVICE = "http://service.test/api";
const CONTRACT = "0x" + "c0".repeat(32);
export const PASS = "Vnu-Trust!2026-xyz9", PASS2 = "Mat-khau-khac!2027";

let failed = 0, total = 0;
export const check = (name: string, ok: boolean, detail: unknown = "") => {
  total++; if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok || detail === "" ? "" : `  -> ${detail}`}`);
};
export const errOf = async (p: Promise<unknown>): Promise<string> => { try { await p; return ""; } catch (e) { return (e as Error).message; } };
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------- trinh duyet gia ----------
export const local = new Map<string, string>(), tabSession = new Map<string, string>();
const storage = (m: Map<string, string>) => ({ getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) });
Object.assign(globalThis, { localStorage: storage(local), sessionStorage: storage(tabSession), window: { dispatchEvent: () => true } });

// ---------- ma that, moi lan goi openTab() la mot the moi ----------
const code = buildSync({
  stdin: { contents: ["wallet", "keyRotation", "accountKey", "auth", "chain", "backup", "verify", "vault", "inbox", "vcStore", "vcCrypto", "vcBuild", "recoverIssued", "approvalVc", "merkle", "vcid", "vpRequest", "vpAnswer", "recipient", "didProfile"].map((m) => `export * from "./src/lib/${m}";`).join("\n"), resolveDir: resolve(here, ".."), loader: "ts" },
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: NODE, VITE_CHAIN_FAUCET: NODE, VITE_CONTRACT_ADDRESS: CONTRACT, VITE_API_GO_URL: SERVICE }) },
}).outputFiles[0].text;
export type App = typeof import("../../src/lib/wallet") & typeof import("../../src/lib/keyRotation") & typeof import("../../src/lib/accountKey")
  & typeof import("../../src/lib/auth") & typeof import("../../src/lib/chain") & typeof import("../../src/lib/backup") & typeof import("../../src/lib/verify")
  & typeof import("../../src/lib/vault") & typeof import("../../src/lib/inbox") & typeof import("../../src/lib/vcStore") & typeof import("../../src/lib/vcCrypto")
  & typeof import("../../src/lib/vcBuild") & typeof import("../../src/lib/recoverIssued") & typeof import("../../src/lib/approvalVc")
  & typeof import("../../src/lib/merkle") & typeof import("../../src/lib/vcid") & typeof import("../../src/lib/vpRequest")
  & typeof import("../../src/lib/vpAnswer") & typeof import("../../src/lib/recipient") & typeof import("../../src/lib/didProfile");
let tabs = 0;
export const openTab = async (): Promise<App> => import("data:text/javascript;base64," + Buffer.from(`${code}\n// the ${++tabs}`).toString("base64"));

// ---------- mang: dich vu gia + cua chan ----------
export const realFetch = globalThis.fetch;
export const entities = new Map<string, { public_key_hex: string; did: string }>();
/** Duong cua moi yeu cau toi DICH VU co kem phien dang nhap. */
export const withSession: string[] = [];
export const calls: string[] = []; // "<METHOD> <duong>" hoac "view <ham>"
/** Cua chan: tra Promise de thay phan hoi (treo, loi, tra gia), undefined de cho qua. */
export const net = { gate: null as ((call: string, init?: RequestInit) => Promise<Response> | undefined) | null, serviceDown: false };
export const closed = new Promise<Response>(() => {});
const reply = (status: number, data: unknown) => new Response(JSON.stringify(status < 400 ? { success: true, data } : { success: false, error: data }), { status });
const NONCE = "00000000-0000-4000-8000-000000000000." + "ab".repeat(16);
/** Tuyen GET khac cua dich vu: duong -> du lieu. */
export const routes = new Map<string, unknown>();
async function service(path: string, body: Record<string, any>): Promise<Response> {
  if (net.serviceDown) return reply(503, "dịch vụ tạm dừng");
  if (path.startsWith("/entities/by-address/")) { const e = entities.get(path.split("/").pop()!); return e ? reply(200, { address: path.split("/").pop(), role: "holder", ...e }) : reply(404, "không có"); }
  // Tra gop (backend Go EntitiesByAddressPublic): {addresses} -> {items:[{address, public_key_hex|null, ...}]}, khong co => null (khong phai 404).
  if (path === "/entities/by-address") {
    const norm = (a: string) => "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const items = [...new Set((body as unknown as { addresses: string[] }).addresses.map(norm))].map((a) => {
      const e = entities.get(a);
      return e ? { address: a, public_key_hex: e.public_key_hex, did: e.did, role: "holder" } : { address: a, public_key_hex: null, did: null, role: null };
    });
    return reply(200, { items });
  }
  if (routes.has(path)) return reply(200, routes.get(path));
  if (path === "/entities/register") { entities.set(body.address!, { public_key_hex: body.publicKeyHex!, did: body.did! }); return reply(201, {}); }
  const e = entities.get(body.address!);
  if (!e) return reply(401, "Tài khoản chưa đăng ký trong hệ thống");
  if (path === "/auth/challenge") return reply(200, { nonce: NONCE, message: app.challengeMessage(body.address!, NONCE), expiresAt: "" });
  // Nhu backend Go: chu ky kiem bang khoa gui len, khoa do phai la khoa hien hanh tren chuoi, roi chi muc ghi khoa moi.
  if (!app.verifySignature(body.publicKeyHex!, app.challengeMessage(body.address!, NONCE), body.signature!)) return reply(401, "Chữ ký không hợp lệ");
  if (await authKey(body.address!) !== app.addressFromPublicKeyHex(body.publicKeyHex!)) return reply(401, "Khoá này đã được thay");
  e.public_key_hex = body.publicKeyHex!;
  return reply(200, { token: "jwt-" + body.publicKeyHex, entity: { role: "holder", did: e.did } });
}
globalThis.fetch = (async (input: string, init?: RequestInit) => {
  const url = String(input);
  const isNode = url.startsWith(NODE), path = url.slice((isNode ? NODE : SERVICE).length);
  const body = init?.body ? JSON.parse(String(init.body)) : {};
  const call = path === "/view" ? `view ${String(body.function).split("::").slice(1).join("::")}` : `${init?.method ?? "GET"} ${path}`;
  if (!isNode && (init?.headers as Record<string, string> | undefined)?.authorization) withSession.push(path);
  calls.push((isNode ? "" : "service ") + call);
  const blocked = net.gate?.((isNode ? "" : "service ") + call, init);
  if (blocked) return blocked;
  return isNode ? realFetch(url, init) : service(path, body);
}) as typeof fetch;
export const node = async (path: string, body?: unknown) => (await realFetch(NODE + path, body === undefined ? undefined : { method: "POST", body: JSON.stringify(body) })).json() as Promise<any>;
export const ctl = (o: object) => node("/__ctl", o);
export const authKey = async (a: string) => (await node(`/accounts/${a}`)).authentication_key as string;
export const rotations = async (a: string) => (await node("/__txs")).log.filter((l: any) => l.entry === "key_history::rotate_key" && l.sender === a);

const rootPub = ed25519.getPublicKey(privateKeyFromMnemonic(ROOT_MNEMONIC));
const rootAddr = "0x" + Buffer.from(sha3_256(new Uint8Array([...rootPub, 0]))).toString("hex");
const fake = await startFakeChainV3Http({ port: PORT, contract: CONTRACT, council: false, root: rootAddr });
process.on("exit", () => { fake.close(); });

const app = await openTab(); // ban rieng cua khung: dich vu gia dung no de kiem chu ky

/** Vi moi: co gas, co DID, da ghi danh. */
export async function account(label = "Ví thử") {
  const mnemonic = (await import("../../src/lib/mnemonic")).newMnemonic();
  const w = await app.createWallet({ label, passphrase: PASS, mnemonic });
  await node(`/mint?amount=100000000&address=${w.address}`, {});
  await app.submitEntry(w, app.ENTRY.registerDid, [app.bytesArg(w.did), app.bytesArg("bafkrei" + "a".repeat(52)), "0x" + "11".repeat(32)]);
  await app.registerEntity(w);
  return { ...w, mnemonic };
}
export const finish = (title: string) => {
  console.log(`\n${title}: ${total - failed}/${total} dat`);
  process.exit(failed ? 1 : 0);
};
