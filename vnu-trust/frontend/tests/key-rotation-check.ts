// Doi khoa vi (src/lib/keyRotation.ts, wallet.ts, accountKey.ts): dut o bat ky buoc nao cung khong mat tai khoan.
//   ../tests/node_modules/.bin/tsx tests/key-rotation-check.ts
// Khung: rotation-harness.ts. "Dong tab" = moi yeu cau mang tu thoi diem do treo mai mai; the moi = nap lai ma tu dau, cung IndexedDB.
// Vector thong diep chung minh: fixtures/rotation-proof-vector.json.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { idb } from "./support/fake-idb";
import { rotationProof } from "../../tests/lib/rotation-proof.mjs";
import { NODE, PASS, PASS2, account, authKey, calls, check, closed, ctl, entities, errOf, finish, here, local, net, node, openTab, tabSession, realFetch, rotations, sleep } from "./support/rotation-harness";

let app = await openTab();
const sessionOf = () => {
  const log: string[] = [];
  return { log, adopt: async (w: any) => { log.push("adopt " + w.publicKeyHex); await app.login(w); }, lock: () => { log.push("lock"); } };
};
const rec = async (a: string) => (await app.getKeystore(a))!;
/** Vi mo duoc bang khoa dang dieu khien tai khoan tren chuoi, va dang nhap duoc. */
async function usable(address: string, want?: string): Promise<string> {
  try {
    const w = await app.openWallet(address, PASS);
    if (want && w.publicKeyHex !== want) return "mo bang khoa khac mong doi";
    if (app.addressFromPublicKeyHex(w.publicKeyHex) !== await authKey(address)) return "khoa mo duoc khong phai khoa tren chuoi";
    if (w.address !== address) return "dia chi doi";
    await app.login(w);
    return "";
  } catch (e) { return (e as Error).message; }
}
/** Chay toi khi yeu cau `at` (lan thu n) xuat hien thi "dong tab": yeu cau do va moi yeu cau sau deu treo. */
async function closeTabAt(at: RegExp, run: () => Promise<unknown>, opts: { deliver?: boolean; nth?: number } = {}): Promise<void> {
  let n = 0, reached: () => void; const hit = new Promise<void>((ok) => { reached = ok; });
  let dead = false;
  net.gate = (call, init) => {
    if (dead) return closed;
    if (!at.test(call) || ++n < (opts.nth ?? 1)) return undefined;
    dead = true;
    if (opts.deliver) void realFetch(NODE + "/transactions", init).then(() => reached()); else reached();
    return closed;
  };
  const done = run().then(() => "xong", (e) => "loi: " + e.message);
  const r = await Promise.race([hit.then(() => ""), done]);
  if (r) check(`tien de: dut tai ${at}`, false, r);
  await sleep(30);
  net.gate = null; app = await openTab();
}
const rotateTo = (a: string, pub: string, s = sessionOf()) => app.executeRotation(a, PASS, pub, s);

try {
  console.log("A. Thong diep chung minh");
  {
    const v = JSON.parse(readFileSync(resolve(here, "fixtures/rotation-proof-vector.json"), "utf8"));
    for (const c of v.cases) {
      const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
      check(`A1 vi dung dung vector: ${c.note}`, hex(app.rotationProofMessage(c)) === c.message);
      check("A2 ban doc lap cua fullnode gia dung cung vector", hex(rotationProof(c)) === c.message);
    }
    check("A3 vector co hai ca khac nhau", v.cases.length === 2 && v.cases[0].message !== v.cases[1].message);
  }

  console.log("B. Duong thang");
  {
    const w = await account();
    const { mnemonic, publicKeyHex } = await app.prepareRotation(w.address, PASS);
    check("B1 ghi xong moi tra 12 tu: khoa moi nam tren may, ghi ben xuong dia", (await rec(w.address)).next?.publicKeyHex === publicKeyHex && idb.lastDurability === "strict", idb.lastDurability);
    check("B2 tren may khong co 12 tu hay khoa moi dang ro", !JSON.stringify(await rec(w.address)).includes(mnemonic.split(" ").slice(0, 3).join(" ")));
    check("B3 goi lai tra dung khoa do, khong sinh khoa thu hai", (await app.prepareRotation(w.address, PASS)).publicKeyHex === publicKeyHex);
    local.set(`vnu-backup:${w.address}`, JSON.stringify({ keystoreAt: "2026-01-01", vaultAt: "2026-01-01" }));
    const s = sessionOf();
    let sent: any;
    net.gate = (call, init) => { if (call === "POST /transactions") sent = { tx: JSON.parse(String(init!.body)) }; return undefined; };
    const until = async () => (await rec(w.address)).next?.sentUntil;
    net.gate = ((g) => (call, init) => { if (call === "POST /transactions/encode_submission") void until().then((u) => { sent0 = u; }); return g(call, init); })(net.gate);
    let sent0: number | undefined;
    await rotateTo(w.address, publicKeyHex, s);
    net.gate = null;
    const r = await rec(w.address);
    check("B4 khoa moi thanh khoa chinh, dia chi va DID giu nguyen", r.publicKeyHex === publicKeyHex && r.address === w.address && r.did === w.did && !r.next && r.rotated === true);
    check("B5 khoa cu con, chi de giai ma", r.retired?.length === 1 && r.retired[0]!.publicKeyHex === w.publicKeyHex);
    check("B6 dau 'sap gui' ghi TRUOC khi gui va dung bang han cua giao dich", sent0 !== undefined && String(sent0) === sent.tx.expiration_timestamp_secs, `${sent0} / ${sent?.tx.expiration_timestamp_secs}`);
    check("B7 dang nhap ngay bang khoa moi, may chu ghi khoa moi", s.log.join() === "adopt " + publicKeyHex && entities.get(w.address)!.public_key_hex === publicKeyHex, s.log.join());
    check("B8 sao luu cu het tac dung, chi 12 tu moi con tinh", Object.keys(app.getBackup(w.address)).join() === "mnemonicAt", JSON.stringify(app.getBackup(w.address)));
    const o = await app.openWallet(w.address, PASS);
    check("B9 mo lai: khoa moi de ky, khoa cu trong danh sach giai ma", o.publicKeyHex === publicKeyHex && o.retiredKeys?.[0]?.publicKeyHex === w.publicKeyHex);
    check("B10 khoa cu khong dang nhap duoc nua", /đã được thay/.test(await errOf(app.login(w))));
    check("B11 khoa cu gui giao dich: noi ro khoa da bi thay", /đã được thay trên chuỗi/.test(await errOf(app.submitEntry(w, app.ENTRY.suspendOwnDid, []))));
    // doi lan hai: khoa xac thuc khac dia chi
    const second = await app.prepareRotation(w.address, PASS);
    await rotateTo(w.address, second.publicKeyHex);
    check("B13 ghi lai viec con lai sau khi doi khoa, khong bao da huy yeu cau nao", app.rotatedNote(w.address)?.request === false);
    check("B12 doi lan hai duoc, giu ca hai khoa cu", (await usable(w.address, second.publicKeyHex)) === "" && (await rec(w.address)).retired?.length === 2);
  }

  {
    // Yeu cau xac minh dang cho gan voi khoa cu: huy va noi ro, khong im lang.
    const w = await account(), p = await app.prepareRotation(w.address, PASS);
    const kv = { ...sessionStorage, key: (i: number) => [...tabSession.keys()][i] ?? null, get length() { return tabSession.size; } } as any;
    Object.assign(globalThis, { sessionStorage: kv });
    app.savePending(kv, w.address, await app.createRequest(w, { ttlSeconds: 900 }, async () => ({ expiresAt: new Date(Date.now() + 900_000).toISOString() })));
    const had = app.loadPending(kv, w.address) !== null;
    await rotateTo(w.address, p.publicKeyHex);
    check("B14 yeu cau dang cho bi huy kem loi nhac", had && app.loadPending(kv, w.address) === null && app.rotatedNote(w.address)?.request === true);
    app.dismissRotatedNote(w.address);
    check("B15 nguoi dung an loi nhac thi khong hien lai", app.rotatedNote(w.address) === null);
  }

  console.log("C. Dut giua chung");
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS); app = await openTab();
    calls.length = 0;
    check("C1 dong tab sau khi sinh khoa, chua gui: vi van mo bang khoa cu", (await usable(w.address, w.publicKeyHex)) === "");
    check("C1b lam tiep duoc voi dung 12 tu da chep", (await app.prepareRotation(w.address, PASS)).mnemonic === p.mnemonic);
    net.gate = () => Promise.reject(new TypeError("mat mang"));
    check("C1c mat mang, chua tung gui: van mo duoc bang khoa cu", (await app.openWallet(w.address, PASS)).publicKeyHex === w.publicKeyHex);
    net.gate = null;
  }
  {
    const w = await account(); idb.failWrites = 1;
    check("C2 may khong ghi duoc khoa moi: khong dua 12 tu, vi nhu cu", (await errOf(app.prepareRotation(w.address, PASS))) !== "" && !(await rec(w.address)).next && (await usable(w.address, w.publicKeyHex)) === "");
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    const store = idb.raw("keystores"), r = structuredClone(await rec(w.address));
    r.next!.ciphertext = r.next!.ciphertext.replace(/^.{4}/, "AAAA"); store.set(w.address, r);
    check("C3 doc lai khoa moi khong duoc: khong gui giao dich", /Không mở được khoá mới/.test(await errOf(rotateTo(w.address, p.publicKeyHex))) && (await rotations(w.address)).length === 0);
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    await closeTabAt(/^POST \/transactions\/encode_submission$/, () => rotateTo(w.address, p.publicKeyHex));
    check("C4 dong tab sau khi ghi dau, truoc khi gui: vi mo bang khoa cu, hai khoa con nguyen", (await rec(w.address)).next?.sentUntil !== undefined && (await usable(w.address, w.publicKeyHex)) === "");
    await rotateTo(w.address, p.publicKeyHex);
    check("C4b lam tiep duoc", (await usable(w.address, p.publicKeyHex)) === "");
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    net.gate = (c) => (c.startsWith("POST /transactions") ? Promise.reject(new TypeError("mat mang")) : undefined);
    const e = await errOf(rotateTo(w.address, p.publicKeyHex)); net.gate = null;
    check("C5 mat mang luc gui: bao loi, vi van dung khoa cu, gui lai duoc", /Cả hai khoá vẫn còn/.test(e) && (await usable(w.address, w.publicKeyHex)) === "" && (await errOf(rotateTo(w.address, p.publicKeyHex))) === "", e);
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    await closeTabAt(/^POST \/transactions$/, () => rotateTo(w.address, p.publicKeyHex), { deliver: true });
    check("C6 giao dich da vao khoi, dong tab truoc khi nhan tra loi: lan mo sau tu hoan tat", (await rec(w.address)).publicKeyHex === w.publicKeyHex && (await usable(w.address, p.publicKeyHex)) === "" && !(await rec(w.address)).next);
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    net.gate = (c, init) => (c === "POST /transactions" ? realFetch(NODE + "/transactions", init).then(() => { throw new TypeError("mat tra loi"); }) : undefined);
    const e = await errOf(rotateTo(w.address, p.publicKeyHex)); net.gate = null;
    check("C7 giao dich vao khoi nhung mat phan hoi: hoi chuoi roi hoan tat ngay, khong bao loi", e === "" && (await usable(w.address, p.publicKeyHex)) === "", e);
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    let held: RequestInit | undefined;
    net.gate = (c, init) => { if (c !== "POST /transactions") return undefined; held = init; return Promise.reject(new TypeError("het gio cho")); };
    const e = await errOf(rotateTo(w.address, p.publicKeyHex)); net.gate = null;
    check("C8 qua han cho, chuoi chua ap: vi van mo bang khoa cu", /Cả hai khoá vẫn còn/.test(e) && (await usable(w.address, w.publicKeyHex)) === "", e);
    const stale = await app.openWallet(w.address, PASS);
    await realFetch(NODE + "/transactions", held); // chuoi nhan giao dich cu SAU do
    check("C8b giao dich vao sau: phien dang mo het gia tri, khong duoc khoi phuc qua F5", !(await app.sessionKeyStillMain(w.address, stale.publicKeyHex)));
    check("C8c lan mo sau dung khoa moi", (await usable(w.address, p.publicKeyHex)) === "");
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    await app.submitEntry(w, app.ENTRY.suspendOwnDid, []);
    const e = await errOf(rotateTo(w.address, p.publicKeyHex));
    check("C9 giao dich that bai tren chuoi (DID dang khoa, 2003): noi ro, khoa cu van dung", /mã lỗi 2003/.test(e) && (await usable(w.address, w.publicKeyHex)) === "" && !!(await rec(w.address)).next, e);
  }
  {
    const w = await app.createWallet({ label: "x", passphrase: PASS }); await node(`/mint?amount=10&address=${w.address}`, {}); await app.registerEntity(w);
    const p = await app.prepareRotation(w.address, PASS);
    const e = await errOf(rotateTo(w.address, p.publicKeyHex));
    check("C10 het gas: khoa cu van dung, khoa moi con giu", /INSUFFICIENT_BALANCE|gas/.test(e) && (await usable(w.address, w.publicKeyHex)) === "" && (await rec(w.address)).next?.publicKeyHex === p.publicKeyHex, e);
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS); let sent = false;
    net.gate = (c) => { if (c === "POST /transactions") { sent = true; return undefined; } return sent && c.startsWith("GET /accounts/") ? Promise.reject(new TypeError("mat mang")) : undefined; };
    const e = await errOf(rotateTo(w.address, p.publicKeyHex));
    check("C11 chuoi da ap nhung khong hoi lai duoc: bao chua ro, khong dong gi tren may", /chưa hỏi lại được chuỗi/.test(e) && (await rec(w.address)).publicKeyHex === w.publicKeyHex && !!(await rec(w.address)).next, e);
    const e2 = await errOf(app.openWallet(w.address, PASS));
    check("C11b da gui ma mat mang: khong mo bua bang khoa co the da bi thay", /Cả hai khoá vẫn còn trên máy/.test(e2), e2);
    net.gate = null;
    check("C11c co mang lai: tu hoan tat", (await usable(w.address, p.publicKeyHex)) === "");
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS); let n = 0;
    net.gate = (c) => { if (c === "POST /transactions") n = 1; if (n && c.startsWith("GET /accounts/") && n++ === 1) idb.failWrites = 1; return undefined; };
    await errOf(rotateTo(w.address, p.publicKeyHex)); net.gate = null; idb.failWrites = 0;
    check("C12 chuoi da ap nhung ghi xuong may loi: hai khoa con nguyen hoac da xong, mo lai duoc", (await usable(w.address, p.publicKeyHex)) === "");
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    await closeTabAt(/^GET \/accounts\//, () => rotateTo(w.address, p.publicKeyHex), { nth: 3 }); // 1: hoi truoc khi gui, 2: so thu tu, 3: hoi sau khi gui
    check("C13 dong tab giua luc chuoi da ap va luc chuyen khoa tren may", (await rec(w.address)).publicKeyHex === w.publicKeyHex && await authKey(w.address) === app.addressFromPublicKeyHex(p.publicKeyHex));
    check("C13b lan mo sau dung khoa moi", (await usable(w.address, p.publicKeyHex)) === "");
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS); const s = sessionOf();
    net.serviceDown = true;
    const e = await errOf(rotateTo(w.address, p.publicKeyHex, s)); net.serviceDown = false;
    check("C14 doi xong nhung chua dang nhap lai duoc: noi ro, khoa phien cu", /Đã đổi khoá xong/.test(e) && s.log.at(-1) === "lock", `${e} ${s.log}`);
    check("C14b mo lai thi dang nhap bang khoa moi", (await usable(w.address, p.publicKeyHex)) === "" && entities.get(w.address)!.public_key_hex === p.publicKeyHex);
  }

  console.log("D. Hai the cung doi");
  {
    const w = await account(); const tabA = app, tabB = await openTab();
    const [a, b] = await Promise.all([tabA.prepareRotation(w.address, PASS), tabB.prepareRotation(w.address, PASS)]);
    check("D1 hai the cung sinh khoa: chi mot khoa moi, cung 12 tu", a.publicKeyHex === b.publicKeyHex && a.mnemonic === b.mnemonic && (await rec(w.address)).next?.publicKeyHex === a.publicKeyHex);
    const r = await Promise.all([errOf(tabA.executeRotation(w.address, PASS, a.publicKeyHex, sessionOf())), errOf(tabB.executeRotation(w.address, PASS, b.publicKeyHex, sessionOf()))]);
    check("D2 hai the cung gui: ca hai ket thuc tren cung khoa moi, khong mat khoa", (await usable(w.address, a.publicKeyHex)) === "" && (await rec(w.address)).retired?.length === 1 && (await rotations(w.address)).filter((l: any) => l.success).length === 1, r.join(" | "));
    check("D3 the bam sau khi the kia xong: coi la xong, khong doi them lan nua", (await errOf(tabB.executeRotation(w.address, PASS, b.publicKeyHex, sessionOf()))) === "" && (await rotations(w.address)).filter((l: any) => l.success).length === 1);
  }
  {
    const w = await account(); const tabB = await openTab();
    const a = await app.prepareRotation(w.address, PASS);
    await tabB.cancelRotation(w.address); const b = await tabB.prepareRotation(w.address, PASS);
    const e = await errOf(rotateTo(w.address, a.publicKeyHex));
    check("D4 the kia da lam lai bang 12 tu khac: khong doi sang khoa ma nguoi dung chua chep", /không phải khoá của 12 từ vừa chép/.test(e) && a.publicKeyHex !== b.publicKeyHex && (await rotations(w.address)).length === 0, e);
  }
  {
    // Huy dung luc the kia ghi dau "sap gui": kiem huy dua tren ban ghi truoc do.
    const w = await account(); const tabB = await openTab(); const p = await app.prepareRotation(w.address, PASS);
    const before = (await rec(w.address)).next!;
    await tabB.markNextSent(w.address, p.publicKeyHex, 123);
    check("D5 huy khong xoa khoa ma the khac vua gui", /vừa được gửi ở thẻ khác/.test(await errOf(app.discardNextKey(w.address, before))) && (await rec(w.address)).next?.publicKeyHex === p.publicKeyHex);
  }
  {
    const w = await account(); await app.prepareRotation(w.address, PASS);
    await Promise.all([app.updateKeystoreMeta(w.address, { role: "issuer" }), (await openTab()).markNextSent(w.address, (await rec(w.address)).next!.publicKeyHex, 99)]);
    const r = await rec(w.address);
    check("D6 cap nhat vai tro cung luc khong de mat khoa moi", r.role === "issuer" && r.next?.sentUntil === 99);
  }

  console.log("E. Huy");
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    await closeTabAt(/^POST \/transactions$/, () => rotateTo(w.address, p.publicKeyHex));
    check("E1 da gui, con han: khong cho huy", /vẫn còn hạn/.test(await errOf(app.cancelRotation(w.address))) && !!(await rec(w.address)).next);
    await ctl({ ledgerAhead: 150 });
    check("E2 vua qua han giao dich: chua cho huy (chua het khoang du)", /vẫn còn hạn/.test(await errOf(app.cancelRotation(w.address))));
    await ctl({ ledgerAhead: 400 });
    check("E3 qua han han: huy duoc, vi dung khoa cu", (await errOf(app.cancelRotation(w.address))) === "" && !(await rec(w.address)).next && (await usable(w.address, w.publicKeyHex)) === "");
    await ctl({ ledgerAhead: 0 });
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    await closeTabAt(/^POST \/transactions$/, () => rotateTo(w.address, p.publicKeyHex), { deliver: true });
    await ctl({ ledgerAhead: 400 });
    check("E4 chuoi da ap khoa moi: khong huy duoc du da qua han", /không còn dùng khoá cũ/.test(await errOf(app.cancelRotation(w.address))) && (await rec(w.address)).next?.publicKeyHex === p.publicKeyHex);
    await ctl({ ledgerAhead: 0 });
  }

  console.log("F. Khoi phuc");
  const readWords = async (words: string) => app.accountToRestore(app.previewFromMnemonic(words).publicKeyHex);
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS); await rotateTo(w.address, p.publicKeyHex);
    const derived = app.previewFromMnemonic(p.mnemonic).address;
    const acc = await readWords(p.mnemonic);
    check("F1 12 tu moi dan ve dia chi cu, khong phai dia chi suy ra", acc?.address === w.address && acc.isCurrent && derived !== w.address);
    check("F2 12 tu cu: noi ro da duoc thay", /đã được thay trên chuỗi/.test(await errOf(readWords(w.mnemonic))));
    check("F3 khoa rieng cu: cung cau tra loi", /đã được thay trên chuỗi/.test(await errOf(app.accountToRestore(app.publicKeyOfPrivate(app.exportPrivateKeyHex(w))))));
    const backup = await (await app.exportKeystore(w.address)).text();
    await app.deleteKeystore(w.address);
    const r = await app.restoreFromMnemonic(p.mnemonic, PASS2, "moi", w.did, acc);
    check("F4 may moi, 12 tu moi: ra dung vi, dang nhap duoc, khong ghi danh dia chi suy ra", r.address === w.address && (await errOf(app.login(r))) === "" && !(await app.ensureRegistered(r)) && !entities.has(derived));
    const key = await app.buildImported(app.exportPrivateKeyHex(r), PASS, "k", (await app.accountToRestore(r.publicKeyHex))?.address);
    check("F5 nhap bang khoa rieng moi: dung dia chi cu", key.address === w.address);
    await app.deleteKeystore(w.address); await app.importKeystoreFile(backup);
    check("F6 tep sao luu sau khi doi: mo duoc, con khoa cu de giai ma", (await app.openWallet(w.address, PASS)).retiredKeys?.length === 1);
  }
  {
    const w = await account(); const oldFile = await (await app.exportKeystore(w.address)).text();
    const p = await app.prepareRotation(w.address, PASS); await rotateTo(w.address, p.publicKeyHex);
    const e = await errOf(app.importKeystoreFile(oldFile, app.accountAuthKey));
    check("F7 nap tep sao luu cu de len vi da doi khoa: tu choi, vi tren may giu nguyen", /mang khoá đã được thay/.test(e) && (await usable(w.address, p.publicKeyHex)) === "", e);
    const e2 = await errOf(app.restoreFromMnemonic(w.mnemonic, PASS2, "x"));
    check("F8 khoi phuc bang 12 tu cu ma khong hoi duoc chuoi: khong ghi de", /không ghi đè/.test(e2) && (await usable(w.address, p.publicKeyHex)) === "", e2);
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    const mid = await (await app.exportKeystore(w.address)).text(); // sao luu luc chua gui
    await rotateTo(w.address, p.publicKeyHex); const done = await (await app.exportKeystore(w.address)).text();
    await app.deleteKeystore(w.address); await app.importKeystoreFile(mid);
    check("F9 tep sao luu luc dang doi do, nap o may khac sau khi doi xong: tu hoan tat", (await usable(w.address, p.publicKeyHex)) === "");
    await app.importKeystoreFile(done, app.accountAuthKey);
    check("F9b nap them tep day du: khong trung khoa cu", (await rec(w.address)).retired?.length === 1);
  }
  {
    const w = await account(); await app.prepareRotation(w.address, PASS);
    const other = JSON.parse(await (await app.exportKeystore(w.address)).text());
    await app.cancelRotation(w.address); const p2 = await app.prepareRotation(w.address, PASS);
    const e = await errOf(app.importKeystoreFile(JSON.stringify(other), app.accountAuthKey));
    check("F10 tep mang khoa do KHAC khoa do tren may: khong de mat khoa nao", /hai khoá khác nhau/.test(e) && (await rec(w.address)).next?.publicKeyHex === p2.publicKeyHex, e);
    await app.markNextSent(w.address, p2.publicKeyHex, 77); const { next: _n, ...noNext } = other; void _n;
    await app.importKeystoreFile(JSON.stringify(noNext), app.accountAuthKey);
    check("F10b nap tep cung khoa chinh, khong co khoa do: giu khoa do va dau 'da gui' tren may", (await rec(w.address)).next?.sentUntil === 77);
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    check("F11 nhap 12 tu moi khi chua doi xong: chi ve vi dang doi, khong lap tai khoan moi", /lần đổi khoá chưa xong/.test(await errOf(readWords(p.mnemonic))) && !entities.has(app.previewFromMnemonic(p.mnemonic).address));
    const acc = await readWords(w.mnemonic); // quen mat khau giua chung: dat lai bang 12 tu dang dung
    await app.restoreFromMnemonic(w.mnemonic, PASS2, "x", w.did, acc);
    const e = await errOf(app.prepareRotation(w.address, PASS2));
    check("F12 dat lai mat khau giua chung: khoa do con nguyen, noi ro phai huy truoc", !!(await rec(w.address)).next && /mật khẩu ví đã đổi/.test(e), e);
    await app.cancelRotation(w.address);
    check("F12b huy roi doi lai duoc", (await errOf(app.prepareRotation(w.address, PASS2))) === "");
  }
  {
    const w = await account(); const p = await app.prepareRotation(w.address, PASS);
    await closeTabAt(/^POST \/transactions$/, () => rotateTo(w.address, p.publicKeyHex), { deliver: true });
    const acc = await readWords(p.mnemonic); // khoi phuc bang 12 tu moi trong luc may con ghi do
    check("F13 12 tu moi, giao dich da vao khoi: hoan tat roi dan ve dia chi cu", acc?.address === w.address && (await rec(w.address)).publicKeyHex === p.publicKeyHex);
    await app.restoreFromMnemonic(p.mnemonic, PASS2, "x", w.did, acc);
    check("F13b dat mat khau moi van giu khoa cu tren dia", (await rec(w.address)).retired?.[0]?.publicKeyHex === w.publicKeyHex);
  }
  {
    // Doi khoa NGOAI he thong: khong co trong key_history, framework van biet.
    const w = await account(); const words = (await import("../src/lib/mnemonic")).newMnemonic(), pub = app.previewFromMnemonic(words).publicKeyHex;
    await node("/__rotate", { address: w.address, publicKeyHex: pub });
    const acc = await readWords(words);
    check("F14 doi khoa ngoai he thong: tim dia chi qua bang cua framework", acc?.address === w.address && acc.isCurrent);
    check("F14b khoa goc cua vi do: noi ro da duoc thay", /đã được thay/.test(await errOf(readWords(w.mnemonic))));
    await app.prepareRotation(w.address, PASS);
    check("F15 may giu khoa do, chuoi mang khoa thu ba: khong dong gi, chi duong khoi phuc", /thiết bị khác/.test(await errOf(app.openWallet(w.address, PASS))) && (await rec(w.address)).publicKeyHex === w.publicKeyHex);
    const r = await app.restoreFromMnemonic(words, PASS, "x", w.did, acc);
    check("F15b khoi phuc bang khoa that: cac khoa cu va khoa do deu con tren dia", r.address === w.address && (await rec(w.address)).retired?.length === 2 && (await usable(w.address, pub)) === "");
  }
  {
    const w = await account(); net.gate = (c) => (c.startsWith("view ") ? Promise.reject(new TypeError("mat mang")) : undefined);
    check("F16 chuoi im lang, may chu ghi dung khoa nay: khoi phuc nhu truoc", (await readWords(w.mnemonic)) === undefined);
    const stranger = (await import("../src/lib/mnemonic")).newMnemonic();
    check("F17 chuoi im lang, khong ai biet khoa nay: bao thu lai, khong tu lap tai khoan", /Chưa hỏi được chuỗi/.test(await errOf(readWords(stranger))));
    net.gate = null;
  }

  console.log("G. Tai khoan chua tung doi khoa va chuoi khong tra loi view key_history");
  {
    const file = readFileSync(resolve(here, "fixtures/keystore-before-rotation.json"), "utf8"), old = JSON.parse(file);
    await app.importKeystoreFile(file);
    calls.length = 0;
    const o = await app.openWallet(old.address, PASS);
    check("G1 tep sao luu ban truoc van nap va mo duoc", o.publicKeyHex === old.publicKeyHex && o.address === old.address && !o.retiredKeys);
    check("G2 mo vi, giu phien qua F5: KHONG goi chuoi lan nao", (await app.sessionKeyStillMain(old.address, old.publicKeyHex)) && calls.length === 0, calls.join());
    const tampered = { ...old, address: "0x" + "9".repeat(64) }; await app.importKeystoreFile(JSON.stringify(tampered));
    check("G3 dia chi khong khop khoa ma tep khong ghi la da doi khoa: van bi tu choi", /không nhất quán/.test(await errOf(app.openWallet(tampered.address, PASS))));
    const w = await account();
    calls.length = 0; const a1 = await readWords(w.mnemonic);
    check("G4 goi co module: khoi phuc ton 2 loi goi doc", a1?.address === w.address && calls.filter((c) => c.startsWith("view")).length === 2 && calls.length === 2, calls.join());
    // v3: goi luon co key_history; "chuoi khong tra loi" mo phong bang failViews (fullnode loi 500 cho view nay).
    await ctl({ failViews: ["find_owner_by_key"] });
    calls.length = 0; const a2 = await readWords(w.mnemonic);
    // v3: KHONG con quy tac cu "dia chi = SHA3(khoa || 0x00)" khi thieu ham (suy dia chi tu khoa khong du khi khoa da doi). Chuoi khong tra loi duoc
    // thi chi con duong "may chu ghi dung khoa nay cho dia chi suy ra" (tai khoan chua doi khoa): accountToRestore tra undefined sau 1 lan hoi chuoi + 1 lan hoi dich vu.
    check("G5 chuoi khong tra loi find_owner_by_key: khong tu suy tai khoan; chi khi dich vu ghi dung khoa cho dia chi suy ra thi khoi phuc nhu truoc (undefined)",
      a2 === undefined && calls.join() === `view key_history::find_owner_by_key,service GET /entities/by-address/${w.address}`, `${JSON.stringify(a2)} ${calls.join()}`);
    {
      const saved = entities.get(w.address); entities.delete(w.address);
      check("G5b chuoi khong tra loi va dich vu khong biet khoa: NEM 'Chua hoi duoc chuoi' (khong rai ve quy tac cu)", /Chưa hỏi được chuỗi/.test(await errOf(readWords(w.mnemonic))));
      if (saved) entities.set(w.address, saved);
    }
    // v3 (accountKey.rotationSupported): khong co duong "goi cu"; chuoi khong tra loi => NEM loi (khong tra false), khong mat gi.
    await app.prepareRotation(w.address, PASS); const e = await errOf(app.rotationSupported(w.publicKeyHex));
    check("G6 chuoi khong tra loi: rotationSupported nem loi (khong tra false), khoa cu van dung, khong mat gi", e !== "" && e !== "" && !/^false$/.test(e) && (await usable(w.address, w.publicKeyHex)) === "", e);
    await ctl({ failViews: false });
    check("G6b chuoi tra loi lai: rotationSupported = true", (await app.rotationSupported(w.publicKeyHex)) === true);
    net.gate = (c) => (c.startsWith("view ") ? Promise.resolve(new Response(JSON.stringify({ message: "loi he thong", error_code: "internal_error" }), { status: 500 })) : undefined);
    entities.delete(w.address);
    check("G7 loi khac 'thieu ham' khong duoc coi la goi cu", /Chưa hỏi được chuỗi/.test(await errOf(readWords(w.mnemonic))));
    net.gate = null;
  }
} catch (e) {
  check("bo chay den het", false, String((e as Error).stack).replace(/data:[^\s)]*/g, "").slice(0, 600));
}
finish("Doi khoa vi");
