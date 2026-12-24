// TASK 99: QR chia se. Chay: ../tests/node_modules/.bin/tsx tests/qr-share-check.ts
// Hop dong module frontend/src/lib/qrShare.ts: parseScannedShare, shareQrFileName, buildShareLink.
// Phan A (khong phu thuoc ma moi): QRCode -> jsQR -> so link. Chung minh cong cu vong tron chay duoc.
// Phan B/C/D: bang ca hop le/khong hop le + vong tron qua module that.
// Token that: backend-go credential.go: 24 byte ngau nhien -> base64.RawURLEncoding (32 ky tu).
// Khoa that: vcCrypto.encryptShare tra toB64url(k) (k = 32 byte) => 43 ky tu base64url.
import QRCode from "qrcode";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import { randomBytes } from "node:crypto";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};
const b64u = (n: number) => randomBytes(n).toString("base64url");
const ORIGIN = "https://vnu-trust.example";

function decodeMatrix(link: string): string | null {
  const qr = QRCode.create(link, { errorCorrectionLevel: "M" });
  const n = qr.modules.size, px = 6, quiet = 4, side = (n + 2 * quiet) * px;
  const data = new Uint8ClampedArray(side * side * 4).fill(255);
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
    if (!qr.modules.get(x, y)) continue;
    for (let dy = 0; dy < px; dy++) for (let dx = 0; dx < px; dx++) {
      const o = (((y + quiet) * px + dy) * side + (x + quiet) * px + dx) * 4;
      data[o] = data[o + 1] = data[o + 2] = 0;
    }
  }
  return jsQR(data, side, side)?.data ?? null;
}
async function decodePng(link: string): Promise<string | null> {
  const url = await QRCode.toDataURL(link, { width: 320, margin: 1 });
  const buf = Buffer.from(url.split(",")[1]!, "base64");
  const png = PNG.sync.read(buf);
  return jsQR(new Uint8ClampedArray(png.data), png.width, png.height)?.data ?? null;
}

const token = b64u(24), key = b64u(32);
const link = `${ORIGIN}/verify/${encodeURIComponent(token)}#k=${key}`;

// ---- Phan A: cong cu vong tron (khong can ma moi)
check("A0 hinh dang that: token 32 ky tu, khoa 43 ky tu", token.length === 32 && key.length === 43);
check("A1 QRCode.create -> ma tran RGBA -> jsQR == link nguyen van", decodeMatrix(link) === link, String(decodeMatrix(link)));
check("A2 toDataURL(320, margin 1) -> PNG -> jsQR == link nguyen van", (await decodePng(link)) === link);
check("A3 cong cu phat hien sai khac: link cat khoa != link day du", decodeMatrix(link.split("#")[0]!) !== link);

// ---- Phan B..D: can module moi
let mod: typeof import("../src/lib/qrShare") | null = null;
try {
  mod = await import("../src/lib/qrShare");
  if (!mod.parseScannedShare || !mod.shareQrFileName || !mod.buildShareLink) throw new Error("thieu export");
} catch (e: any) {
  check("B0 module frontend/src/lib/qrShare.ts ton tai va co du 3 ham", false, String(e?.message ?? e).split("\n")[0]);
}
if (mod) {
  const { parseScannedShare, shareQrFileName, buildShareLink } = mod;
  const throwsVi = (s: string, o = ORIGIN) => { try { parseScannedShare(s, o); return null; } catch (e: any) { return String(e?.message ?? ""); } };

  // B: hop le
  const ok = (name: string, s: string, o = ORIGIN) => {
    try { const r = parseScannedShare(s, o); check(name, r.token === token && r.key === key, JSON.stringify(r)); }
    catch (e: any) { check(name, false, e?.message); }
  };
  ok("B1 URL tuyet doi cung origin", link);
  ok("B2 URL origin KHAC van tra token+khoa", `https://other.example/verify/${token}#k=${key}`);
  ok("B3 dang tran token#k=khoa", `${token}#k=${key}`);
  // B: khong hop le (phai nem Error, thong diep khong rong)
  const bad: [string, string][] = [
    ["https://evil.example/login", "khong phai lien ket chia se"],
    ["WIFI:S:x;;", "WIFI"], ["", "rong"],
    [`${ORIGIN}/verify/${token}`, "thieu #k"],
    [`${ORIGIN}/verify/${token}#k=`, "k rong"],
    [`${token}#k=`, "tran k rong"],
    [`${ORIGIN}/verify/a/b#k=${key}`, "/verify/a/b"],
    [`${ORIGIN}/admin/verify/${token}#k=${key}`, "/admin/verify/x"],
    [`${ORIGIN}/verify/..%2Fadmin#k=${key}`, "..%2F"],
    [`${ORIGIN}/verify/a%2Fb#k=${key}`, "%2F"],
    [`${ORIGIN}/verify/..#k=${key}`, ".."],
    [`${ORIGIN}/verify/#k=${key}`, "token rong"],
    [`${ORIGIN}/verify/${token}?k=${key}`, "k o query, khong o fragment"],
    [`https://x/verify/abc?k=1`, "k o query (ca thieu fragment)"],
    [`${ORIGIN}/verify/${token}/#k=${key}`, "dau / thua cuoi"],
  ];
  for (const [s, why] of bad) {
    const m = throwsVi(s);
    check(`B4 tu choi: ${why}`, m !== null && m.length > 0, m === null ? "KHONG nem loi" : "thong diep rong");
  }
  const m1 = throwsVi("https://evil.example/login");
  check("B5 thong diep la tieng Viet co dau", !!m1 && /[^\x00-\x7F]/.test(m1), String(m1));

  // C: ten tep
  const fn = shareQrFileName(token);
  check("C1 shareQrFileName = vnu-trust-share-<8 dau>.png", fn === `vnu-trust-share-${token.slice(0, 8)}.png`, fn);
  check("C2 ten tep chi [A-Za-z0-9._-]", /^[A-Za-z0-9._-]+$/.test(shareQrFileName("ab/../c\\d e:f?g*h<i>j|k")), shareQrFileName("ab/../c\\d e:f?g*h<i>j|k"));

  // D: buildShareLink
  const bl = buildShareLink(ORIGIN, token, key);
  check("D1 buildShareLink dung dinh dang", bl === link, bl);
  check("D2 link ket thuc bang '#k='+khoa nguyen van (bat dot bien cat khoa)", bl.endsWith("#k=" + key), bl);
  const tokSpecial = "ab/c d";
  check("D3 token duoc encodeURIComponent", buildShareLink(ORIGIN, tokSpecial, key) === `${ORIGIN}/verify/${encodeURIComponent(tokSpecial)}#k=${key}`);

  // E: vong tron day du
  for (let i = 0; i < 5; i++) {
    const t = b64u(24), k = b64u(32), l = buildShareLink(ORIGIN, t, k);
    const g1 = decodeMatrix(l), g2 = await decodePng(l);
    check(`E${i} vong tron ma tran: giai == link va parse ra dung token/khoa`, g1 === l && (() => { try { const r = parseScannedShare(g1!, ORIGIN); return r.token === t && r.key === k; } catch { return false; } })());
    check(`E${i}p vong tron PNG Holder: giai == link va parse ra dung token/khoa`, g2 === l && (() => { try { const r = parseScannedShare(g2!, ORIGIN); return r.token === t && r.key === k; } catch { return false; } })());
  }

  // F: moi lan chia se phai ra link/QR khac (yeu cau bat bien 99: cung tap VP khong ra cung mot link).
  const { encryptShare, decryptShare } = await import("../src/lib/vcCrypto");
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: "did:vnu:test", verifiableCredential: [{ id: "urn:vc:1" }] };
  const s1 = await encryptShare(vp), s2 = await encryptShare(vp);
  check("F1 cung VP hai lan: khoa khac", s1.key !== s2.key);
  check("F2 cung VP hai lan: iv khac", s1.blob.iv !== s2.blob.iv);
  check("F3 cung VP hai lan: ban ma khac", s1.blob.ct !== s2.blob.ct);
  const d11 = await decryptShare(s1.blob, s1.key), d22 = await decryptShare(s2.blob, s2.key);
  // Ban giai ma co khoa da sap xep (tuan tu hoa tat dinh), nen so sanh qua ham sap xep doc lap.
  const sortKeys = (v: any): any => Array.isArray(v) ? v.map(sortKeys) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])])) : v;
  check("F4 moi blob giai ma bang khoa cua chinh no", JSON.stringify(sortKeys(d11)) === JSON.stringify(sortKeys(vp)) && JSON.stringify(sortKeys(d22)) === JSON.stringify(sortKeys(vp)));
  const cross = async (b: typeof s1.blob, k: string) => { try { await decryptShare(b, k); return false; } catch { return true; } };
  check("F5 khoa nay khong giai duoc blob kia (2 chieu)", (await cross(s1.blob, s2.key)) && (await cross(s2.blob, s1.key)));
  const ta = b64u(24), tb = b64u(24);
  const la = buildShareLink(ORIGIN, ta, s1.key), lb = buildShareLink(ORIGIN, tb, s2.key);
  check("F6 hai link khac nhau", la !== lb);
  const qa = await QRCode.toDataURL(la, { width: 320, margin: 1 }), qb = await QRCode.toDataURL(lb, { width: 320, margin: 1 });
  check("F7 hai QR (dataURL) khac nhau", qa !== qb);
  check("F8 QR a giai ra link a, QR b giai ra link b", (await decodePng(la)) === la && (await decodePng(lb)) === lb);
}
// ---- G: ban in A4 (pages/PrintCredential.tsx): lien ket rut gon KHONG lo khoa; QR ma hoa DUNG lien ket co #k=
{
  const { shortLink, setPrintJob } = await import("../src/pages/PrintCredential");
  const t = b64u(24), k = b64u(32), full = `${ORIGIN}/verify/${encodeURIComponent(t)}#k=${k}`;
  const sl = shortLink(full);
  check("G1 shortLink = goc + 8 ky tu dau token + '…'", sl === `${ORIGIN}/verify/${t.slice(0, 8)}…`, sl);
  check("G2 shortLink KHONG chua '#k=' va KHONG chua khoa giai ma (cung khong 8 ky tu dau cua khoa)", !sl.includes("#") && !sl.includes("k=") && !sl.includes(k) && !sl.includes(k.slice(0, 8)), sl);
  check("G3 shortLink KHONG chua toan bo token (chi 8 ky tu dau)", !sl.includes(t) && sl.includes(t.slice(0, 8)));
  check("G4 lien ket khong co '#': giu goc, khong them dau '…' sai cho; token ngan hon 8 giu nguyen + '…'", shortLink(`${ORIGIN}/verify/abc`) === `${ORIGIN}/verify/abc…` && !shortLink(`${ORIGIN}/khac/duong`).includes("#"));
  check("G5 lien ket la (khong co /verify/): chi bo phan sau '#', van khong lo khoa", shortLink(`${ORIGIN}/khac#k=${k}`) === `${ORIGIN}/khac` && !shortLink(`${ORIGIN}/khac#k=${k}`).includes(k));
  const qr = await QRCode.toDataURL(full, { width: 480, margin: 2 }); // dung tham so cua trang in
  const png = PNG.sync.read(Buffer.from(qr.split(",")[1]!, "base64"));
  const got = jsQR(new Uint8ClampedArray(png.data), png.width, png.height)?.data ?? null;
  check("G6 QR (480 px, le 2) ma hoa DUNG lien ket day du co #k= (khong phai ban rut gon)", got === full && got.endsWith("#k=" + k) && got !== sl, String(got));
  check("G7 setPrintJob xuat ra (bien module, khong ghi storage)", typeof setPrintJob === "function" && (() => { setPrintJob({ link: full, expiresAt: "", items: [] }); setPrintJob(null); return true; })());
}

console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
