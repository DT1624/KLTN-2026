/**
 * Két văn bằng trên thiết bị (GĐ1, docs/DESIGN_HOLDER_CUSTODY.md Phụ lục B).
 *
 * Mỗi bản ghi (phong bì + siêu dữ liệu + bằng chứng Merkle) được mã hoá AES-256-GCM bằng
 * khoá dẫn từ khoá riêng của ví rồi mới vào kho; kho (IndexedDB) chỉ thấy bản mã. Hàng bị
 * chép sang id khác không mở được vì AAD = id. `put()` tự kiểm trước khi ghi: hỏng thì ném
 * lỗi và không ghi gì.
 *
 * Ngăn "pending" (05/12/2026): văn bằng mới về từ hộp thư, CHƯA được người học nhận. Ghi vào ngăn
 * này KHÔNG kiểm gì (kể cả phong bì không giải mã được) để người học thấy và tự quyết: xem trước
 * rồi nhận (`acceptPending`, lúc đó mới kiểm đầy đủ như `put("holder")`) hoặc xoá.
 *
 * Ví đã đổi khoá: két mở được cả hàng và phong bì của khoá cũ, và NIÊM PHONG LẠI cho khoá đang dùng (`adoptEnvelope`, `rekey`).
 * Nhờ vậy két và tệp sao lưu két sau đó chỉ cần khoá mới; tệp sao lưu không phải mang theo khoá riêng cũ.
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { randomBytes } from "@noble/hashes/utils";
import {
  ackSecretOf, checkCredential, decryptWithAny, encryptCredential, fromB64url, inboxTagOf, openingKeys, toB64url, type VcEnvelope,
} from "./vcCrypto";
import { vcIdHash } from "./vcid";
import { leafOf, verifyProof } from "./merkle";

export type VaultSide = "holder" | "issuer" | "pending";
const SIDES: readonly VaultSide[] = ["holder", "issuer", "pending"];

export interface VaultMeta {
  issuerAddress: string; issuerDid: string;
  holderDid: string; holderAddress: string | null; // holderAddress: issuer biết, holder = chính mình
  vcType: number; issuedAt: string; expiresAt: string | null;
  statusIndex: number | null; merkleRoot: string | null; merkleProof: string[];
  contentHash: string; proofValue: string; anchorTxHash: string | null;
}
/** Thẻ và bí mật xác nhận của phong bì GỐC trong hộp thư, khi phong bì trong két đã được niêm phong lại cho khoá mới. */
export interface InboxRef { tag: string; ackSecret: string }
export interface VaultRecord { vcId: string; side: VaultSide; envelope: VcEnvelope; meta: VaultMeta; storedAt: string; inbox?: InboxRef }

/** Hàng lưu trong kho: chỉ bản mã. */
export interface VaultRow { id: string; address: string; iv: string; ct: string }
export interface VaultStore {
  put(row: VaultRow): Promise<void>;
  get(id: string): Promise<VaultRow | null>;
  list(address: string): Promise<VaultRow[]>;
  delete(id: string): Promise<void>;
}

export interface VaultBackupFile { v: 1; kind: "vnu-vault"; address: string; createdAt: string; iv: string; ct: string }

export interface VaultWallet {
  address: string; did: string; publicKeyHex: string;
  keyPair: { privateKey: Uint8Array };
  /** Khoá đã thôi dùng, chỉ để giải mã. */
  retiredKeys?: readonly { privateKey: Uint8Array }[];
}

/**
 * Khoá định danh của két: chỉ đổi khi địa chỉ, khoá hiện hành hoặc số khoá cũ đổi. Dùng làm phụ thuộc
 * của useMemo/effect để ví đổi tham chiếu (cập nhật role/did từ /auth/me) không mở lại két, không quét lại hộp thư.
 */
export function vaultIdentityKey(wallet: VaultWallet | null | undefined): string {
  return wallet ? `${wallet.address}:${wallet.publicKeyHex}:${wallet.retiredKeys?.length ?? 0}` : "";
}

export interface Vault {
  put(side: VaultSide, vcId: string, envelope: VcEnvelope, meta: VaultMeta, inbox?: InboxRef): Promise<VaultRecord>;
  get(side: VaultSide, vcId: string): Promise<VaultRecord | null>;
  list(side: VaultSide): Promise<VaultRecord[]>;
  remove(side: VaultSide, vcId: string): Promise<void>;
  /** Chuyển một văn bằng chờ nhận sang két người giữ: kiểm đầy đủ như put("holder"); hỏng thì ném lỗi, ngăn chờ giữ nguyên. */
  acceptPending(vcId: string): Promise<VaultRecord>;
  latestStoredAt(): Promise<string | null>;
  exportBackup(): Promise<VaultBackupFile>;
  importBackup(file: VaultBackupFile): Promise<{ imported: number; rejected: { vcId: string; reason: string }[] }>;
  /** Vừa đổi khoá: chuyển mọi hàng còn dùng khoá cũ sang khoá đang dùng. Đứt giữa chừng thì gọi lại làm tiếp. Trả số hàng đã chuyển. */
  rekey(): Promise<number>;
  /** Số hàng của ví này mà lần `list()` gần nhất không giải mã được. */
  readonly skipped: number;
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const normAddr = (a: string) => "0x" + a.replace(/^0x/i, "").toLowerCase().padStart(64, "0");
const bs = (u: Uint8Array) => u as unknown as BufferSource;

async function gcm(mode: "encrypt" | "decrypt", key: Uint8Array, iv: Uint8Array, data: Uint8Array, aad: string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", bs(key), { name: "AES-GCM" }, false, [mode]);
  const params = { name: "AES-GCM", iv: bs(iv), additionalData: bs(enc.encode(aad)) };
  const out = mode === "encrypt"
    ? await crypto.subtle.encrypt(params, k, bs(data))
    : await crypto.subtle.decrypt(params, k, bs(data));
  return new Uint8Array(out);
}

/** Giải mã bằng khoá đầu tiên mở được (GCM tự phát hiện khoá sai). */
async function openWith(keys: readonly Uint8Array[], box: { iv: string; ct: string }, aad: string): Promise<Uint8Array> {
  let first: unknown;
  for (const k of keys) {
    try { return await gcm("decrypt", k, fromB64url(box.iv), fromB64url(box.ct), aad); } catch (e) { first ??= e; }
  }
  throw first;
}

// ---------- Kho trong bộ nhớ (cho test) ----------

export function memoryVaultStore(): VaultStore {
  const rows = new Map<string, VaultRow>();
  const clone = (r: VaultRow): VaultRow => ({ id: r.id, address: r.address, iv: r.iv, ct: r.ct });
  return {
    put: async (r) => { rows.set(r.id, clone(r)); },
    get: async (id) => { const r = rows.get(id); return r ? clone(r) : null; },
    list: async (address) => [...rows.values()].filter((r) => r.address.toLowerCase() === address.toLowerCase()).map(clone),
    delete: async (id) => { rows.delete(id); },
  };
}

// ---------- Kho thật: IndexedDB riêng ----------

const DB_NAME = "vnu-trust-vault";
const STORE = "records";

/** `dbName`: kho mã hoá khác dùng chung cách lưu này (bảng ghép mã sinh viên, pairing.ts) có CSDL riêng. */
export function idbVaultStore(dbName: string = DB_NAME): VaultStore {
  let dbp: Promise<IDBDatabase> | null = null;
  const fail = (e?: unknown) => {
    const why = e instanceof Error ? e.message : e ? String(e) : "";
    return new Error("Thiết bị không cho lưu két (IndexedDB bị chặn hoặc lỗi)" + (why ? ": " + why : ""));
  };
  const open = (): Promise<IDBDatabase> => {
    if (!dbp) {
      dbp = new Promise<IDBDatabase>((resolve, reject) => {
        try {
          const req = indexedDB.open(dbName, 1);
          req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains(STORE)) {
              const s = db.createObjectStore(STORE, { keyPath: "id" });
              s.createIndex("address", "address", { unique: false });
            }
          };
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => reject(fail(req.error));
          req.onblocked = () => reject(fail());
        } catch (e) {
          reject(fail(e));
        }
      });
      dbp.catch(() => { dbp = null; }); // lần sau thử mở lại
    }
    return dbp;
  };
  const run = async <T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest): Promise<T> => {
    const db = await open();
    return new Promise<T>((resolve, reject) => {
      try {
        const tx = db.transaction(STORE, mode);
        let result: unknown;
        const req = fn(tx.objectStore(STORE));
        req.onsuccess = () => { result = req.result; };
        req.onerror = () => reject(fail(req.error));
        tx.oncomplete = () => resolve(result as T);
        tx.onerror = () => reject(fail(tx.error));
        tx.onabort = () => reject(fail(tx.error));
      } catch (e) {
        reject(fail(e));
      }
    });
  };
  return {
    put: async (r) => { await run<unknown>("readwrite", (s) => s.put(r)); },
    get: async (id) => (await run<VaultRow | undefined>("readonly", (s) => s.get(id))) ?? null,
    list: async (address) => (await run<VaultRow[] | undefined>("readonly", (s) => s.index("address").getAll(address))) ?? [],
    delete: async (id) => { await run<unknown>("readwrite", (s) => s.delete(id)); },
  };
}

// ---------- Két ----------

export function openVault(wallet: VaultWallet, store: VaultStore = idbVaultStore()): Vault {
  const addr = normAddr(wallet.address);
  const salt = enc.encode(addr);
  // Khoá đang dùng đứng đầu: mọi lần GHI chỉ dùng phần tử đầu, các phần tử sau chỉ để mở.
  const keys = openingKeys(wallet);
  const vaultKeys = keys.map((k) => hkdf(sha256, k.privateKey, salt, "vnu-trust/vault/v1", 32));
  const backupKeys = keys.map((k) => hkdf(sha256, k.privateKey, salt, "vnu-trust/vault-backup/v1", 32));
  const idOf = (side: VaultSide, vcId: string) => `${addr}:${side}:${vcId}`;
  let skipped = 0;

  async function seal(rec: VaultRecord): Promise<VaultRow> {
    const id = idOf(rec.side, rec.vcId);
    const iv = randomBytes(12);
    const ct = await gcm("encrypt", vaultKeys[0]!, iv, enc.encode(JSON.stringify(rec)), id);
    return { id, address: addr, iv: toB64url(iv), ct: toB64url(ct) };
  }
  /** Mở một hàng; không mở được hoặc nội dung không khớp id thì trả null. */
  async function unseal(row: VaultRow): Promise<VaultRecord | null> {
    try {
      const plain = await openWith(vaultKeys, row, row.id);
      const rec = JSON.parse(dec.decode(plain)) as VaultRecord;
      if (!rec || typeof rec.vcId !== "string" || !SIDES.includes(rec.side)) return null;
      if (idOf(rec.side, rec.vcId) !== row.id) return null;
      return rec;
    } catch {
      return null;
    }
  }
  /** Phong bì niêm phong cho khoá cũ ⇒ bản niêm phong lại cho khoá đang dùng, kèm thẻ hộp thư gốc (`inbox` nếu đã biết); còn lại giữ nguyên. */
  async function adoptEnvelope(side: VaultSide, vcId: string, envelope: VcEnvelope, opened: Awaited<ReturnType<typeof decryptWithAny>>, inbox?: InboxRef): Promise<{ envelope: VcEnvelope; inbox?: InboxRef }> {
    if (opened.key === keys[0]) return { envelope };
    const fresh = await encryptCredential(opened.plain, vcIdHash(vcId),
      [{ address: addr, role: side === "issuer" ? "issuer" : "holder", ed25519PubHex: wallet.publicKeyHex }]);
    await decryptWithAny(fresh, keys.slice(0, 1)); // khoá công khai của ví phải khớp khoá riêng, nếu không thì ném lỗi trước khi thay bản cũ
    if (inbox) return { envelope: fresh, inbox }; // đã niêm phong lại một lần: `envelope` không còn là phong bì trong hộp thư
    const tag = inboxTagOf(envelope, opened.key), ackSecret = ackSecretOf(envelope, opened.key);
    return { envelope: fresh, ...(tag && ackSecret ? { inbox: { tag, ackSecret } } : {}) };
  }
  /** `adoptEnvelope` cho một hàng trong két; phong bì không khoá nào mở được thì giữ nguyên. */
  async function readopt(rec: VaultRecord): Promise<{ rec: VaultRecord; changed: boolean }> {
    if (keys.length === 1) return { rec, changed: false };
    const opened = await decryptWithAny(rec.envelope, keys).catch(() => null); // ngăn chờ nhận có thể chứa phong bì hỏng
    if (!opened) return { rec, changed: false };
    const next = { ...rec, ...await adoptEnvelope(rec.side, rec.vcId, rec.envelope, opened, rec.inbox) };
    return { rec: next, changed: next.envelope !== rec.envelope };
  }
  const allRecords = async (): Promise<VaultRecord[]> => {
    const out: VaultRecord[] = [];
    for (const row of await store.list(addr)) {
      const rec = await unseal(row);
      if (rec) out.push(rec);
    }
    return out;
  };

  const vault: Vault = {
    get skipped() { return skipped; },

    async put(side, vcId, envelope, meta, inbox) {
      if (side === "pending") {
        // Chưa nhận: cất nguyên trạng (đã mã hoá bằng khoá két), không kiểm, để người học xem và quyết định.
        const rec: VaultRecord = { vcId, side, envelope, meta, storedAt: new Date().toISOString(), ...(inbox ? { inbox } : {}) };
        await store.put(await seal(rec));
        return rec;
      }
      let opened: Awaited<ReturnType<typeof decryptWithAny>>;
      try {
        opened = await decryptWithAny(envelope, keys);
      } catch (e) {
        throw new Error("Không giải mã được phong bì văn bằng bằng ví này, không cất vào két: " + ((e as Error).message ?? e));
      }
      const problems = checkCredential(
        opened.plain,
        { vcId, contentHash: meta.contentHash, holderDid: meta.holderDid, vcIdHash: vcIdHash(vcId), statusIndex: meta.statusIndex },
        envelope,
      );
      if (meta.merkleRoot != null && !verifyProof(leafOf(meta.contentHash), meta.merkleProof, meta.merkleRoot)) {
        problems.push("Bằng chứng Merkle không khớp gốc của lô");
      }
      if (problems.length) throw new Error("Văn bằng không đạt kiểm tra, không cất vào két: " + problems.join("; "));
      const rec: VaultRecord = { vcId, side, meta, storedAt: new Date().toISOString(), ...(inbox ? { inbox } : {}), ...await adoptEnvelope(side, vcId, envelope, opened, inbox) };
      await store.put(await seal(rec));
      // Đã có trong két người giữ (nhận, hoặc nhập từ sao lưu) thì không còn "chờ nhận" nữa.
      if (side === "holder") await store.delete(idOf("pending", vcId));
      return rec;
    },

    async get(side, vcId) {
      const row = await store.get(idOf(side, vcId));
      return row ? unseal(row) : null;
    },

    async list(side) {
      const out: VaultRecord[] = [];
      let bad = 0;
      for (const row of await store.list(addr)) {
        const rec = await unseal(row);
        if (!rec) bad++;
        else if (rec.side === side) out.push(rec);
      }
      skipped = bad;
      return out;
    },

    async remove(side, vcId) {
      await store.delete(idOf(side, vcId));
    },

    async acceptPending(vcId) {
      const p = await vault.get("pending", vcId);
      if (!p) throw new Error("Không còn văn bằng này trong danh sách chờ nhận");
      return vault.put("holder", vcId, p.envelope, p.meta, p.inbox); // put("holder") tự xoá mục chờ khi thành công
    },

    async latestStoredAt() {
      let latest: string | null = null;
      for (const r of await allRecords()) if (latest === null || r.storedAt > latest) latest = r.storedAt;
      return latest;
    },

    async rekey() {
      if (keys.length === 1) return 0;
      let moved = 0;
      for (const row of await store.list(addr)) {
        const rec = await unseal(row);
        if (!rec) continue; // không khoá nào mở được: giữ nguyên, không xoá
        const { rec: next, changed } = await readopt(rec);
        if (!changed && await openWith(vaultKeys.slice(0, 1), row, row.id).then(() => true, () => false)) continue;
        // Người dùng vừa xoá hoặc thay hàng này trong lúc chuyển thì thôi, không làm sống lại bản cũ.
        if ((await store.get(row.id))?.ct !== row.ct) continue;
        await store.put(await seal(next));
        moved++;
      }
      return moved;
    },

    async exportBackup() {
      // Tệp phải đọc được chỉ bằng khoá đang dùng: chuyển két xong đã. Không chuyển được thì không xuất một tệp thiếu ruột.
      try { await vault.rekey(); } catch (e) {
        throw new Error("Chưa chuyển xong két sang khoá mới nên chưa xuất tệp sao lưu. Hãy thử lại. Lý do: " + ((e as Error).message ?? e));
      }
      const records: VaultRecord[] = [];
      // Hộp thư có thể vừa cất thêm một phong bì của khoá cũ vào ngăn chờ, sau lượt chuyển ở trên.
      for (const rec of await allRecords()) records.push((await readopt(rec)).rec);
      const iv = randomBytes(12);
      const ct = await gcm("encrypt", backupKeys[0]!, iv, enc.encode(JSON.stringify(records)), "vnu-vault|" + addr);
      return { v: 1, kind: "vnu-vault", address: addr, createdAt: new Date().toISOString(), iv: toB64url(iv), ct: toB64url(ct) };
    },

    async importBackup(file) {
      if (!file || file.kind !== "vnu-vault" || file.v !== 1 || typeof file.iv !== "string" || typeof file.ct !== "string") {
        throw new Error("Tệp không phải tệp sao lưu két VNU-Trust (sai loại hoặc sai phiên bản).");
      }
      if (typeof file.address !== "string" || normAddr(file.address) !== addr) {
        throw new Error("Tệp sao lưu này thuộc ví khác, không thể nhập vào ví đang mở.");
      }
      let records: VaultRecord[];
      try {
        const plain = await openWith(backupKeys, file, "vnu-vault|" + addr);
        records = JSON.parse(dec.decode(plain)) as VaultRecord[];
        if (!Array.isArray(records)) throw new Error("not array");
      } catch {
        throw new Error("Tệp sao lưu bị hỏng hoặc đã bị sửa, hoặc tạo trước khi ví đổi khoá mà ví trên máy này không còn khoá cũ.");
      }
      let imported = 0;
      const rejected: { vcId: string; reason: string }[] = [];
      for (const r of records) {
        try {
          await vault.put(r.side, r.vcId, r.envelope, r.meta, r.inbox);
          imported++;
        } catch (e) {
          rejected.push({ vcId: String(r?.vcId ?? ""), reason: (e as Error).message ?? String(e) });
        }
      }
      return { imported, rejected };
    },
  };
  return vault;
}
