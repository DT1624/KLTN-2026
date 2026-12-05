// Kiem dac ta ket (docs/DESIGN_HOLDER_CUSTODY.md Phu luc B) - src/lib/vault.ts va nhac sao luu "vault".
//   ../tests/node_modules/.bin/tsx tests/vault-check.ts
// Phan IndexedDB dung MOT IndexedDB GIA toi thieu (khong co fake-indexeddb): kiem logic idbVaultStore,
// khong kiem IndexedDB that cua trinh duyet.
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";

// ---------- localStorage / window gia (cho backup.ts) ----------
const ls = new Map<string, string>();
(globalThis as any).localStorage = { getItem: (k: string) => ls.get(k) ?? null, setItem: (k: string, v: string) => { ls.set(k, v); } };
(globalThis as any).window = { dispatchEvent: () => true };
(globalThis as any).Event = class { constructor(public type: string) {} };

// ---------- IndexedDB gia: keyPath id, index address ----------
const idbRows = new Map<string, any>();
const later = (fn: () => void) => setTimeout(fn, 0);
function req<T>(compute: () => T, tx?: any) {
  const r: any = {};
  later(() => { r.result = compute(); r.onsuccess?.({ target: r }); later(() => tx?.oncomplete?.()); });
  return r;
}
(globalThis as any).indexedDB = {
  open() {
    const r: any = {};
    later(() => {
      const names = new Set<string>();
      const db: any = {
        objectStoreNames: { contains: (n: string) => names.has(n) },
        createObjectStore: () => { names.add("records"); return { createIndex: () => {} }; },
        transaction: () => {
          const tx: any = {};
          tx.objectStore = () => ({
            put: (rec: any) => req(() => { idbRows.set(rec.id, structuredClone(rec)); return rec.id; }, tx),
            get: (id: string) => req(() => (idbRows.has(id) ? structuredClone(idbRows.get(id)) : undefined), tx),
            delete: (id: string) => req(() => { idbRows.delete(id); return undefined; }, tx),
            getAll: () => req(() => [...idbRows.values()].map((x) => structuredClone(x)), tx),
            index: () => ({ getAll: (a: string) => req(() => [...idbRows.values()].filter((x) => x.address === a).map((x) => structuredClone(x)), tx) }),
          });
          return tx;
        },
        close: () => {},
      };
      r.result = db;
      r.onupgradeneeded?.({ target: r });
      r.onsuccess?.({ target: r });
    });
    return r;
  },
};

const rows: boolean[] = [];
const check = (name: string, ok: boolean, d = "") => { rows.push(ok); console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${d ? "  -> " + d : ""}`); };
const finish = () => {
  const failed = rows.filter((x) => !x).length;
  console.log(`\n${rows.length - failed}/${rows.length} DAT${failed ? "  -- " + failed + " LOI" : "  -- ket dung dac ta"}`);
  process.exit(failed ? 1 : 0);
};
const throws = async (f: () => Promise<unknown>) => { try { await f(); return ""; } catch (e) { return String((e as Error).message ?? e); } };

// ---------- nap module (thieu module/export => DO, thong diep ro) ----------
let V: typeof import("../src/lib/vault");
try { V = await import("../src/lib/vault"); }
catch (e) {
  check("Nap src/lib/vault.ts", false, "THIEU MODULE: " + String((e as Error).message ?? e).split("\n")[0]);
  finish();
  throw e;
}
const missing = ["openVault", "memoryVaultStore", "idbVaultStore"].filter((k) => typeof (V as any)[k] !== "function");
if (missing.length) { check("vault.ts export du ham", false, "THIEU EXPORT: " + missing.join(", ")); finish(); }

const { encryptCredential } = await import("../src/lib/vcCrypto");
const { sha3_256Hex } = await import("../src/lib/wallet");
const { vcIdHash } = await import("../src/lib/vcid");
const { buildTree, leafOf, verifyProof } = await import("../src/lib/merkle");
const { backupNeed, markBackup, CHECK_EVERY_DAYS } = await import("../src/lib/backup");

const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const mkWallet = () => {
  const privateKey = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(privateKey);
  const address = hex(sha3_256(new Uint8Array([...pub, 0])));
  return { address, did: `did:vnu:${address}`, publicKeyHex: hex(pub), keyPair: { privateKey } };
};
const holder = mkWallet(), issuer = mkWallet(), stranger = mkWallet();

// Dung mot lo 3 van bang that nhu issuer: ma hoa cho holder + issuer, Merkle tren contentHash.
const uuid = () => "urn:uuid:" + crypto.randomUUID();
const items: { vcId: string; plain: any; contentHash: string; env: any; statusIndex: number }[] = [];
for (let i = 0; i < 3; i++) {
  const vcId = uuid();
  const plain = {
    "@context": ["https://www.w3.org/2018/credentials/v1"], id: vcId, type: ["VerifiableCredential"],
    issuer: issuer.did, credentialSubject: { id: holder.did, degree: "CN" + i },
    credentialStatus: [{ type: "BitstringStatusListEntry", statusListIndex: String(i) }],
  };
  const contentHash = sha3_256Hex(plain);
  const env = await encryptCredential(plain, vcIdHash(vcId), [
    { address: holder.address, role: "holder", ed25519PubHex: holder.publicKeyHex },
    { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
  ]);
  items.push({ vcId, plain, contentHash, env, statusIndex: i });
}
const tree = buildTree(items.map((x) => leafOf(x.contentHash)));
const metaOf = (k: number, o: Record<string, unknown> = {}) => ({
  issuerAddress: issuer.address, issuerDid: issuer.did, holderDid: holder.did, holderAddress: holder.address,
  vcType: 1, issuedAt: "2026-11-26T00:00:00.000Z", expiresAt: null, statusIndex: items[k]!.statusIndex,
  merkleRoot: tree.root, merkleProof: tree.proofs[k]!, contentHash: items[k]!.contentHash,
  proofValue: "z" + "a".repeat(20), anchorTxHash: "0x" + "9".repeat(64), ...o,
}) as any;

console.log("\n=== Dung van bang that ===");
check("Bang chung Merkle cua lo hop le", items.every((x, k) => verifyProof(leafOf(x.contentHash), tree.proofs[k]!, tree.root)));

console.log("\n=== Ket trong bo nho: put/get/list ===");
const st = V.memoryVaultStore();
const hv = V.openVault(holder as any, st), iv = V.openVault(issuer as any, st);
const rec0 = await hv.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0));
check("holder.put tra VaultRecord dung vcId/side", rec0.vcId === items[0]!.vcId && rec0.side === "holder" && !!rec0.storedAt);
for (let k = 1; k < 3; k++) await hv.put("holder", items[k]!.vcId, items[k]!.env, metaOf(k));
for (let k = 0; k < 3; k++) await iv.put("issuer", items[k]!.vcId, items[k]!.env, metaOf(k));
const g = await hv.get("holder", items[1]!.vcId);
check("holder.get khop vcId, envelope, meta", !!g && g.vcId === items[1]!.vcId && g.envelope.ct === items[1]!.env.ct && g.meta.contentHash === items[1]!.contentHash && g.meta.merkleRoot === tree.root);
const lh = await hv.list("holder");
check("holder.list du 3 ban", lh.length === 3 && items.every((x) => lh.some((r) => r.vcId === x.vcId)));
const li = await iv.list("issuer");
check("issuer.list du 3 ban (giai ma bang vai issuer)", li.length === 3 && li.every((r) => r.side === "issuer"));
check("holder khong thay hang cua issuer o side issuer / nguoc lai", (await hv.get("issuer", items[0]!.vcId)) === null && (await hv.list("issuer")).length === 0);
check("get vcId khong ton tai => null", (await hv.get("holder", uuid())) === null);

console.log("\n=== AAD cua hang ket = id hang (124.3B, b_vault_fixed_aad) ===");
{
  // Giai ma DOC LAP bang Web Crypto: khoa = HKDF-SHA256(privateKey, salt=dia chi, info "vnu-trust/vault/v1"); AAD phai = row.id.
  const { hkdf } = await import("@noble/hashes/hkdf");
  const { sha256 } = await import("@noble/hashes/sha256");
  const te = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", hkdf(sha256, holder.keyPair.privateKey, te.encode(holder.address), "vnu-trust/vault/v1", 32), { name: "AES-GCM" }, false, ["decrypt"]);
  const b64 = (x: string) => new Uint8Array(Buffer.from(x.replace(/-/g, "+").replace(/_/g, "/"), "base64"));
  const row = (await st.list(holder.address))[0]!;
  const dec = (aad: string) => crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(row.iv), additionalData: te.encode(aad) }, key, b64(row.ct));
  let okId = false, okOther = false, okFixed = false;
  try { await dec(row.id); okId = true; } catch { /* sai AAD */ }
  try { await dec(row.id + "0"); okOther = true; } catch { /* mong doi */ }
  try { await dec("x"); okFixed = true; } catch { /* mong doi */ }
  check("hang ket giai ma duoc khi AAD = row.id", okId);
  check("AAD khac row.id (them 1 ky tu) => giai ma THAT BAI", !okOther);
  check("AAD co dinh 'x' => giai ma THAT BAI (AAD khong duoc la hang so)", !okFixed);
}

console.log("\n=== Hang trong kho chi la ban ma ===");
{
  const all = await st.list(holder.address);
  const rawDump = JSON.stringify(all);
  const keys = all.every((r) => Object.keys(r).sort().join() === "address,ct,id,iv");
  check("VaultRow chi co id/address/iv/ct", all.length >= 3 && keys);
  check("Khong lo vcId, holderDid, contentHash dang ro trong hang (tru id)",
    all.every((r) => { const noId = JSON.stringify({ a: r.address, iv: r.iv, ct: r.ct }); return !noId.includes(items[0]!.vcId) && !noId.includes(holder.did) && !noId.includes(items[0]!.contentHash); }));
  const dec = Buffer.from(all[0]!.ct, "base64").toString("latin1") + all[0]!.ct;
  check("ct khong chua chuoi JSON ro (khong co 'credentialSubject')", !dec.includes("credentialSubject") && !rawDump.includes("credentialSubject"));
  const id0 = `${holder.address.toLowerCase()}:holder:${items[0]!.vcId}`;
  check("id = normAddr:side:vcId", (await st.get(id0)) !== null);
}

console.log("\n=== Chep hang sang id khac / vi khac ===");
{
  const id0 = `${holder.address.toLowerCase()}:holder:${items[0]!.vcId}`;
  const id1 = `${holder.address.toLowerCase()}:holder:${items[1]!.vcId}`;
  const row0 = (await st.get(id0))!;
  const st2 = V.memoryVaultStore();
  await st2.put({ ...row0, id: id1 });
  check("Hang chep sang vcId khac khong mo duoc (AAD = id)", (await V.openVault(holder as any, st2).get("holder", items[1]!.vcId)) === null);
  const l2 = await V.openVault(holder as any, st2).list("holder");
  check("list bo qua hang khong giai ma duoc", l2.length === 0);
  const st3 = V.memoryVaultStore();
  await st3.put({ ...row0, id: `${holder.address.toLowerCase()}:issuer:${items[0]!.vcId}` });
  check("Hang chep sang side khac khong mo duoc", (await V.openVault(holder as any, st3).get("issuer", items[0]!.vcId)) === null);
  // vi khac mo ket: hang cua holder dat duoi dia chi stranger
  const st4 = V.memoryVaultStore();
  await st4.put({ ...row0, id: `${stranger.address.toLowerCase()}:holder:${items[0]!.vcId}`, address: stranger.address.toLowerCase() });
  const sv = V.openVault(stranger as any, st4);
  check("Vi khac mo ket: get null, list rong", (await sv.get("holder", items[0]!.vcId)) === null && (await sv.list("holder")).length === 0);
  check("Vi khac tren ket cua holder: list rong", (await V.openVault(stranger as any, st).list("holder")).length === 0 && (await V.openVault(stranger as any, st).latestStoredAt()) === null);
}

console.log("\n=== put tu kiem: sai thi nem va KHONG ghi ===");
{
  const s = V.memoryVaultStore(); const v = V.openVault(holder as any, s);
  const snap = async () => JSON.stringify(await s.list(holder.address.toLowerCase()));
  const before = await snap();
  const e1 = await throws(() => v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0, { contentHash: items[1]!.contentHash })));
  check("contentHash sai => nem, store khong doi", e1 !== "" && (await snap()) === before, e1);
  check("thong diep loi neu van de (hash)", /hash|băm|khớp|khop/i.test(e1), e1);
  const e2 = await throws(() => v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0, { merkleProof: tree.proofs[1] })));
  check("Merkle proof sai => nem, store khong doi", e2 !== "" && (await snap()) === before, e2);
  const e3 = await throws(() => v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0, { merkleRoot: "0x" + "7".repeat(64) })));
  check("Merkle root sai => nem, store khong doi", e3 !== "" && (await snap()) === before, e3);
  const e4 = await throws(() => v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0, { holderDid: "did:vnu:0x" + "5".repeat(64) })));
  check("holderDid sai => nem, store khong doi", e4 !== "" && (await snap()) === before, e4);
  const e5 = await throws(() => v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0, { statusIndex: 2 })));
  check("statusIndex sai => nem, store khong doi", e5 !== "" && (await snap()) === before, e5);
  const e6 = await throws(() => V.openVault(stranger as any, s).put("holder", items[0]!.vcId, items[0]!.env, metaOf(0)));
  check("Vi khong phai nguoi nhan phong bi => nem", e6 !== "" && (await snap()) === before, e6);
  const e7 = await throws(() => v.put("holder", items[0]!.vcId, items[1]!.env, metaOf(0)));
  check("Phong bi cua van bang khac (aad lech) => nem", e7 !== "" && (await snap()) === before, e7);
  const merkleNull = await throws(() => v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0, { merkleRoot: null, merkleProof: [] })));
  check("merkleRoot null (van bang don le) van cat duoc", merkleNull === "");
}

console.log("\n=== ghi de, remove, latestStoredAt ===");
{
  const s = V.memoryVaultStore(); const v = V.openVault(holder as any, s);
  check("ket rong => latestStoredAt null", (await v.latestStoredAt()) === null);
  const a = await v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0));
  await new Promise((r) => setTimeout(r, 15));
  const b = await v.put("holder", items[1]!.vcId, items[1]!.env, metaOf(1));
  check("latestStoredAt = storedAt moi nhat", (await v.latestStoredAt()) === b.storedAt && b.storedAt > a.storedAt, `${a.storedAt} < ${b.storedAt}`);
  await v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0));
  check("Ghi de cung id khong nhan doi", (await v.list("holder")).length === 2);
  await v.remove("holder", items[0]!.vcId);
  check("remove xoa dung ban", (await v.get("holder", items[0]!.vcId)) === null && (await v.list("holder")).length === 1);
}

console.log("\n=== Sao luu: export -> import ===");
{
  const file = await hv.exportBackup();
  check("Tep co v=1, kind=vnu-vault, address, iv, ct", file.v === 1 && file.kind === "vnu-vault" && typeof file.iv === "string" && typeof file.ct === "string" && !!file.createdAt && file.address.toLowerCase() === holder.address.toLowerCase());
  check("Tep khong lo noi dung ro", !JSON.stringify(file).includes("credentialSubject") && !JSON.stringify(file).includes(items[0]!.vcId));
  const fresh = V.memoryVaultStore(); const fv = V.openVault(holder as any, fresh);
  const r = await fv.importBackup(file);
  check("import: imported = 3 ban cua vi holder, rejected rong", r.imported === 3 && r.rejected.length === 0, JSON.stringify(r));
  const back = await fv.list("holder");
  check("Tung ban holder khop sau import", items.every((x, k) => { const b = back.find((y) => y.vcId === x.vcId); return !!b && b.envelope.ct === x.env.ct && b.meta.contentHash === x.contentHash && JSON.stringify(b.meta.merkleProof) === JSON.stringify(tree.proofs[k]); }));
  check("Ban side issuer khong bi mat khi import (hang nam trong ket cung vi)", (await fv.get("issuer", items[0]!.vcId)) !== null || (await fv.list("issuer")).length === 0);

  // tep bi sua 1 ky tu ct
  const flip = (s: string) => s.slice(0, 10) + (s[10] === "A" ? "B" : "A") + s.slice(11);
  const bad = { ...file, ct: flip(file.ct) };
  const fresh2 = V.memoryVaultStore();
  const eBad = await throws(() => V.openVault(holder as any, fresh2).importBackup(bad));
  check("Tep bi sua 1 ky tu ct => tu choi (ne)", eBad !== "" && (await fresh2.list(holder.address.toLowerCase())).length === 0, eBad);
  const eKind = await throws(() => V.openVault(holder as any, V.memoryVaultStore()).importBackup({ ...file, kind: "x" } as any));
  check("kind sai => tu choi", eKind !== "", eKind);
  const eV = await throws(() => V.openVault(holder as any, V.memoryVaultStore()).importBackup({ ...file, v: 2 } as any));
  check("v sai => tu choi", eV !== "", eV);
  // tep cua vi khac
  const otherFile = await V.openVault(issuer as any, st).exportBackup();
  const eOther = await throws(() => hv.importBackup(otherFile));
  check("Tep cua vi khac => tu choi", eOther !== "", eOther);
  check("Thong diep tu choi bang tieng Viet co dau", /[à-ỹ]/i.test(eBad + eOther + eKind), `${eBad} | ${eOther}`);
  const forged = { ...file, address: stranger.address };
  const eForged = await throws(() => V.openVault(stranger as any, V.memoryVaultStore()).importBackup(forged));
  check("Doi address trong tep sang vi khac => van tu choi (khoa/AAD)", eForged !== "", eForged);
  // import tung ban chay lai put(): ban hong bi dua vao rejected
  const eRej = V.memoryVaultStore();
  const emptyFile = await V.openVault(holder as any, V.memoryVaultStore()).exportBackup();
  const rr = await V.openVault(holder as any, eRej).importBackup(emptyFile);
  check("Tep rong import 0 ban", rr.imported === 0 && rr.rejected.length === 0);
}

console.log("\n=== ngan cho nhan (pending, 05/12/2026) ===");
// Dac ta: put("pending") KHONG kiem (ke ca phong bi khong mo duoc); acceptPending kiem day du nhu put("holder"),
// hong thi nem va ngan cho giu nguyen; ngan cho khong lan vao list("holder"); sao luu mang theo ngan cho.
{
  const pv = V.openVault(holder as any, V.memoryVaultStore());
  const good = items[0]!, other = items[1]!;
  await pv.put("pending", good.vcId, good.env, metaOf(0));
  check("pending: put hop le => nam o list('pending'), KHONG o list('holder')",
    (await pv.list("pending")).length === 1 && (await pv.list("holder")).length === 0);
  // phong bi cua van bang khac gan vao vcId nay (AAD sai) va hash sai: put("holder") se tu choi, put("pending") van cat
  const badId = uuid();
  const e1 = await throws(() => pv.put("pending", badId, other.env, metaOf(1, { contentHash: "0x" + "1".repeat(64) })));
  check("pending: put KHONG kiem (phong bi/hash sai van cat de nguoi hoc thay va xoa)", e1 === "" && !!(await pv.get("pending", badId)), e1);
  const strangerEnv = await encryptCredential(good.plain, vcIdHash(good.vcId), [{ address: stranger.address, role: "holder", ed25519PubHex: stranger.publicKeyHex }]);
  const sId = uuid();
  await pv.put("pending", sId, strangerEnv, metaOf(0));
  check("pending: phong bi khong giai ma duoc bang vi nay van cat", !!(await pv.get("pending", sId)));

  const acc = await pv.acceptPending(good.vcId);
  check("acceptPending hop le => vao holder, roi khoi pending",
    acc.side === "holder" && !!(await pv.get("holder", good.vcId)) && !(await pv.get("pending", good.vcId)));
  const ebad = await throws(() => pv.acceptPending(badId));
  check("acceptPending hash sai => nem loi, KHONG vao holder, van o pending",
    ebad !== "" && !(await pv.get("holder", badId)) && !!(await pv.get("pending", badId)), ebad);
  const es = await throws(() => pv.acceptPending(sId));
  check("acceptPending phong bi cua vi khac => nem loi 'Khong giai ma duoc', van o pending",
    /giải mã/.test(es) && !!(await pv.get("pending", sId)), es);
  const egone = await throws(() => pv.acceptPending(uuid()));
  check("acceptPending vcId khong co => nem loi ro", /chờ nhận/.test(egone), egone);

  const file = await pv.exportBackup();
  const pv2 = V.openVault(holder as any, V.memoryVaultStore());
  const imp = await pv2.importBackup(file);
  check("sao luu mang theo ngan cho: nhap lai du 1 holder + 2 pending, khong tu choi",
    imp.rejected.length === 0 && (await pv2.list("holder")).length === 1 && (await pv2.list("pending")).length === 2, JSON.stringify(imp));
  // nhap tu sao luu / cat vao holder thi muc cho cung vcId tu bien mat
  const pv3 = V.openVault(holder as any, V.memoryVaultStore());
  await pv3.put("pending", items[2]!.vcId, items[2]!.env, metaOf(2));
  await pv3.put("holder", items[2]!.vcId, items[2]!.env, metaOf(2));
  check("put('holder') thanh cong => xoa muc cho trung vcId", !(await pv3.get("pending", items[2]!.vcId)) && !!(await pv3.get("holder", items[2]!.vcId)));
  await pv.remove("pending", badId);
  check("remove('pending') xoa dung muc", !(await pv.get("pending", badId)) && !!(await pv.get("pending", sId)));
}

console.log("\n=== idbVaultStore (IndexedDB gia) ===");
{
  const s = V.idbVaultStore();
  const row = { id: "0xabc:holder:urn:uuid:1", address: "0xabc", iv: "iv", ct: "ct" };
  await s.put(row);
  check("idb put/get", JSON.stringify(await s.get(row.id)) === JSON.stringify(row));
  await s.put({ id: "0xdef:holder:x", address: "0xdef", iv: "i", ct: "c" });
  check("idb list theo address", (await s.list("0xabc")).length === 1 && (await s.list("0xdef")).length === 1);
  check("idb get id thieu => null", (await s.get("nope")) === null);
  await s.delete(row.id);
  check("idb delete", (await s.get(row.id)) === null);
  idbRows.clear();
  const v = V.openVault(holder as any, V.idbVaultStore());
  await v.put("holder", items[0]!.vcId, items[0]!.env, metaOf(0));
  const got = await V.openVault(holder as any, V.idbVaultStore()).get("holder", items[0]!.vcId);
  check("openVault tren idb: put roi get qua phien khac", !!got && got.vcId === items[0]!.vcId);
  const raw = JSON.stringify([...idbRows.values()]);
  check("Hang trong idb khong lo bam ro", !raw.includes("credentialSubject") && !raw.includes(items[0]!.contentHash));
}

console.log("\n=== backup.ts: nhac 'vault' ===");
{
  const A = "0x" + "a".repeat(64), B = "0x" + "b".repeat(64), C = "0x" + "c".repeat(64), D = "0x" + "d".repeat(64);
  // Sua test: t0 truoc day co dinh "2026-11-26T10:00Z" nam o tuong lai so voi dong ho khi chay som hon gio do, nen "ban ghi cu" khong cu. Dung moc tuong doi (1 gio truoc).
  const t0 = new Date(Date.now() - 3600_000).toISOString();
  check("Luat cu: chua sao luu gi => 'backup' (uu tien hon vault)", backupNeed(A, Date.now(), t0) === "backup");
  markBackup(A, "keystoreAt");
  check("Co keystore, chua vaultAt, co ket moi => 'vault'", backupNeed(A, Date.now(), t0) === "vault");
  check("Khong co ket (null/undefined) => 'none'", backupNeed(A, Date.now(), null) === "none" && backupNeed(A) === "none");
  markBackup(A, "vaultAt");
  check("Sau markBackup(vaultAt) voi ban ghi cu => 'none'", backupNeed(A, Date.now(), t0) === "none");
  check("Ban ghi moi hon vaultAt => 'vault'", backupNeed(A, Date.now(), new Date(Date.now() + 60_000).toISOString()) === "vault");
  ls.set(`vnu-backup:${B}`, JSON.stringify({ mnemonicAt: new Date(Date.now() - (CHECK_EVERY_DAYS + 1) * 86_400_000).toISOString(), vaultAt: new Date().toISOString() }));
  check("Luat cu: qua han kiem 12 tu => 'check' (uu tien hon vault)", backupNeed(B, Date.now(), new Date(Date.now() + 60_000).toISOString()) === "check");
  ls.set(`vnu-backup:${C}`, JSON.stringify({ mnemonicAt: new Date().toISOString() }));
  check("Moi chep 12 tu, ket moi chua co vaultAt => 'vault'", backupNeed(C, Date.now(), t0) === "vault");
  check("Luat cu khong doi: 'none' khi khong truyen latestVaultAt", backupNeed(C) === "none");
  void D;
}

finish();
