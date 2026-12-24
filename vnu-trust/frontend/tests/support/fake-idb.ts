// IndexedDB gia trong bo nho, dung ngu nghia ma wallet.ts dua vao: giao dich "readwrite" xep hang (ke ca giua cac the), loi hay huy thi
// KHONG ghi gi, `oncomplete` chi goi khi moi yeu cau trong giao dich da xong. Cai vao globalThis.indexedDB khi nap tep nay.
type Handler = (() => void) | undefined;
interface Req { result?: unknown; error?: unknown; onsuccess?: Handler; onerror?: Handler; onupgradeneeded?: Handler }

const stores = new Map<string, Map<string, unknown>>();
const later = (f: () => void) => setTimeout(f, 0);
let writers: Promise<void> = Promise.resolve();

/** Dieu khien tu bai kiem. `failWrites`: so lan ghi sap toi bi huy (het cho, loi dia). `strict`: do ben cua giao dich ghi gan nhat. */
export const idb = {
  failWrites: 0,
  lastDurability: undefined as string | undefined,
  raw: (store: string) => stores.get(store) ?? new Map<string, unknown>(),
};

(globalThis as { indexedDB?: unknown }).indexedDB = {
  open() {
    const db = {
      objectStoreNames: { contains: (n: string) => stores.has(n) },
      createObjectStore: (n: string) => { stores.set(n, new Map()); },
      close() {},
      transaction(name: string, mode: string, opts?: { durability?: string }) {
        const t: { oncomplete?: Handler; onabort?: Handler; error: Error | null; objectStore: () => unknown } = { error: null, objectStore: () => store };
        const queue: (() => void)[] = [];
        let data = stores.get(name)!;
        let started = false, aborted = false, release = () => {};
        const abort = (e: Error) => { aborted = true; t.error = e; release(); later(() => t.onabort?.()); };
        const step = () => {
          if (aborted) return;
          const job = queue.shift();
          if (job) { job(); later(step); return; }
          if (mode === "readwrite") stores.set(name, data);
          release();
          t.oncomplete?.();
        };
        const request = (run: () => unknown): Req => {
          const r: Req = {};
          queue.push(() => { r.result = run(); r.onsuccess?.(); });
          return r;
        };
        const store = {
          get: (k: string) => request(() => structuredClone(data.get(k))),
          getAll: () => request(() => [...data.values()].map((v) => structuredClone(v))),
          delete: (k: string) => request(() => { data.delete(k); }),
          put: (v: { address: string }) => request(() => {
            if (idb.failWrites > 0) { idb.failWrites--; abort(new Error("QuotaExceededError (gia)")); return undefined; }
            data.set(v.address, structuredClone(v)); return v.address;
          }),
        };
        const start = () => { if (started) return; started = true; data = mode === "readwrite" ? new Map(stores.get(name)) : stores.get(name)!; later(step); };
        if (mode === "readwrite") {
          idb.lastDurability = opts?.durability;
          const turn = writers;
          writers = new Promise<void>((ok) => { release = ok; });
          void turn.then(start);
        } else start();
        return t;
      },
    };
    const r: Req = {};
    later(() => { r.result = db; if (!stores.size) r.onupgradeneeded?.(); r.onsuccess?.(); });
    return r;
  },
};
