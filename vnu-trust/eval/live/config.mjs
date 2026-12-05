// Cau hinh chung cho bo do tren HE THONG THAT (khong phu thuoc goi ngoai, chay duoc bang node thuong).
//
// Moi gia tri co the ghi de bang bien moi truong. Gia tri mac dinh la moi truong da trien khai
// (Render + Vercel + Neon + Pinata, hop dong object tren Movement testnet).
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";

export const DATE = process.env.EVAL_DATE ?? "2026-11-30";
export const REPO = fileURLToPath(new URL("../../", import.meta.url)); // ket thuc bang "/"
export const OUT = `${REPO}eval/results/${DATE}`;
export const RAW = `${OUT}/raw`;
// Thu muc ngoai repo giu vi (khoa rieng) va moc thoi gian; 700/600.
export const HOME = process.env.LIVE_HOME ?? `${homedir()}/.vnu-trust-prod-9ef9`; // vi do tren goi production (04/12/2026)

export const CFG = {
  API: (process.env.API_BASE ?? "https://vnu-trust-go.onrender.com/api").replace(/\/$/, ""),
  FRONTEND: process.env.FRONTEND_URL ?? "https://vnu-trust.vercel.app",
  NODE: (process.env.CHAIN_FULLNODE ?? "https://testnet.movementnetwork.xyz/v1").replace(/\/$/, ""),
  // Cung mac dinh voi frontend/src/lib/chain.ts; chain.env khong duoc doc o day (vung cam).
  FAUCET: (process.env.CHAIN_FAUCET ?? "https://faucet.testnet.movementnetwork.xyz").replace(/\/$/, ""),
  PKG: (process.env.CONTRACT_ADDRESS ?? "0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e").toLowerCase(),
  ROOT: (process.env.ROOT_ADDRESS ?? "0x0ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3").toLowerCase(),
  GATEWAY: (process.env.IPFS_GATEWAY ?? "https://gateway.pinata.cloud/ipfs").replace(/\/$/, ""),
  CHAIN_ID: 250,
  VIEW_GAP: Number(process.env.VIEW_GAP_MS ?? 250), // khoang nghi giua hai view (nut cong khai gioi han tan suat)
  LOGIN_GAP: 6500, // ms: tran 20 yeu cau/phut/IP cho /auth/* => moi lan dang nhap (2 yeu cau) cach nhau >= 6,5 s
};

export const MOD = {
  did: `${CFG.PKG}::did_registry`,
  auth: `${CFG.PKG}::authority`,
  anchor: `${CFG.PKG}::vc_anchor`,
  sl: `${CFG.PKG}::status_list`,
};

/** Rao an toan: khong de nham vao dich vu dev (:4000/:4001) khi dang do he thong that. */
export function guardApiBase() {
  const dev = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0):(4000|4001)(\/|$)/i.test(CFG.API);
  if (dev && process.env.ALLOW_DEV !== "1") {
    throw new Error(`API_BASE=${CFG.API} tro vao dich vu dev; tu choi. Dat ALLOW_DEV=1 neu chu y.`);
  }
  if (!/^[0-9a-f]{64}$/.test(CFG.PKG.replace(/^0x/, "")) || !CFG.PKG.startsWith("0x")) {
    throw new Error("CONTRACT_ADDRESS phai la 0x + 64 hex");
  }
}
