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
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { randomBytes } from "@noble/hashes/utils";
import { checkCredential, decryptCredential, fromB64url, toB64url, type VcEnvelope } from "./vcCrypto";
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
export interface VaultRecord { vcId: string; side: VaultSide; envelope: VcEnvelope; meta: VaultMeta; storedAt: string }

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
}

export interface Vault {
  put(side: VaultSide, vcId: string, envelope: VcEnvelope, meta: VaultMeta): Promise<VaultRecord>;
  get(side: VaultSide, vcId: string): Promise<VaultRecord | null>;
  list(side: VaultSide): Promise<VaultRecord[]>;
  remove(side: VaultSide, vcId: string): Promise<void>;
  /** Chuyển một văn bằng chờ nhận sang két người giữ: kiểm đầy đủ như put("holder"); hỏng thì ném lỗi, ngăn chờ giữ nguyên. */
  acceptPending(vcId: string): Promise<VaultRecord>;
  latestStoredAt(): Promise<string | null>;
  exportBackup(): Promise<VaultBackupFile>;
  importBackup(file: VaultBackupFile): Promise<{ imported: number; rejected: { vcId: string; reason: string }[] }>;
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

export function idbVaultStore(): VaultStore {
  let dbp: Promise<IDBDatabase> | null = null;
  const fail = (e?: unknown) => {
    const why = e instanceof Error ? e.message : e ? String(e) : "";
    return new Error("Thiết bị không cho lưu két (IndexedDB bị chặn hoặc lỗi)" + (why ? ": " + why : ""));
  };
  const open = (): Promise<IDBDatabase> => {
    if (!dbp) {
      dbp = new Promise<IDBDatabase>((resolve, reject) => {
        try {
          const req = indexedDB.open(DB_NAME, 1);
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
  const ikm = wallet.keyPair.privateKey;
  const salt = enc.encode(addr);
  const vaultKey = hkdf(sha256, ikm, salt, "vnu-trust/vault/v1", 32);
  const backupKey = hkdf(sha256, ikm, salt, "vnu-trust/vault-backup/v1", 32);
  const idOf = (side: VaultSide, vcId: string) => `${addr}:${side}:${vcId}`;
  let skipped = 0;

  async function seal(rec: VaultRecord): Promise<VaultRow> {
    const id = idOf(rec.side, rec.vcId);
    const iv = randomBytes(12);
    const ct = await gcm("encrypt", vaultKey, iv, enc.encode(JSON.stringify(rec)), id);
    return { id, address: addr, iv: toB64url(iv), ct: toB64url(ct) };
  }
  /** Mở một hàng; không mở được hoặc nội dung không khớp id thì trả null. */
  async function unseal(row: VaultRow): Promise<VaultRecord | null> {
    try {
      const plain = await gcm("decrypt", vaultKey, fromB64url(row.iv), fromB64url(row.ct), row.id);
      const rec = JSON.parse(dec.decode(plain)) as VaultRecord;
      if (!rec || typeof rec.vcId !== "string" || !SIDES.includes(rec.side)) return null;
      if (idOf(rec.side, rec.vcId) !== row.id) return null;
      return rec;
    } catch {
      return null;
    }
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

    async put(side, vcId, envelope, meta) {
      if (side === "pending") {
        // Chưa nhận: cất nguyên trạng (đã mã hoá bằng khoá két), không kiểm, để người học xem và quyết định.
        const rec: VaultRecord = { vcId, side, envelope, meta, storedAt: new Date().toISOString() };
        await store.put(await seal(rec));
        return rec;
      }
      let plain: Record<string, unknown>;
      try {
        plain = await decryptCredential(envelope, { address: wallet.address, privateKey: ikm });
      } catch (e) {
        throw new Error("Không giải mã được phong bì văn bằng bằng ví này, không cất vào két: " + ((e as Error).message ?? e));
      }
      const problems = checkCredential(
        plain,
        { vcId, contentHash: meta.contentHash, holderDid: meta.holderDid, vcIdHash: vcIdHash(vcId), statusIndex: meta.statusIndex },
        envelope,
      );
      if (meta.merkleRoot != null && !verifyProof(leafOf(meta.contentHash), meta.merkleProof, meta.merkleRoot)) {
        problems.push("Bằng chứng Merkle không khớp gốc của lô");
      }
      if (problems.length) throw new Error("Văn bằng không đạt kiểm tra, không cất vào két: " + problems.join("; "));
      const rec: VaultRecord = { vcId, side, envelope, meta, storedAt: new Date().toISOString() };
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
      return vault.put("holder", vcId, p.envelope, p.meta); // put("holder") tự xoá mục chờ khi thành công
    },

    async latestStoredAt() {
      let latest: string | null = null;
      for (const r of await allRecords()) if (latest === null || r.storedAt > latest) latest = r.storedAt;
      return latest;
    },

    async exportBackup() {
      const iv = randomBytes(12);
      const ct = await gcm("encrypt", backupKey, iv, enc.encode(JSON.stringify(await allRecords())), "vnu-vault|" + addr);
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
        const plain = await gcm("decrypt", backupKey, fromB64url(file.iv), fromB64url(file.ct), "vnu-vault|" + addr);
        records = JSON.parse(dec.decode(plain)) as VaultRecord[];
        if (!Array.isArray(records)) throw new Error("not array");
      } catch {
        throw new Error("Tệp sao lưu bị hỏng hoặc đã bị sửa, hoặc không phải của ví này.");
      }
      let imported = 0;
      const rejected: { vcId: string; reason: string }[] = [];
      for (const r of records) {
        try {
          await vault.put(r.side, r.vcId, r.envelope, r.meta);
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
