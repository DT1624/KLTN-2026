// Gom so du con lai cua cac vi thu ve ngan hang (bank), de dung lai cho cac luot do sau.
//
//   cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/04-sweep.mjs [--dry]
//
// Voi moi vi trong $LIVE_HOME/ (mac dinh ~/.vnu-trust-prod-9ef9)/wallets.json TRU "bank" va "admin" (admin thu A1): neu so du > 0,02 MOVE
// thi chuyen (so du - 0,01 MOVE du phong phi) ve bank bang 0x1::aptos_account::transfer. Ghi raw/sweep.json.
// --dry chi in, khong gui. Day la cong cu cua bo do (khong phai chuc nang ung dung).
// 03-flows.mjs goi sweep() khi bank < 3 MOVE.
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { mkdirSync, writeFileSync, readFileSync } from "node:fs";
import * as L from "./lib.mjs";
import { RAW } from "./config.mjs";

const KEEP = new Set(["bank", "admin"]);
const THRESHOLD = 2_000_000n; // 0,02 MOVE
const RESERVE = 1_000_000n; // 0,01 MOVE de tra phi chuyen
const fmt = (b) => (Number(b) / 1e8).toFixed(4) + " MOVE";

/** Gom ve bank. Tra {moved, total (octa), rows}. */
export async function sweep({ dry = false } = {}) {
  const bank = L.walletNamed("bank", { create: false });
  if (!bank) throw new Error("chua co vi bank (chay 00-prepare.mjs)");
  const rows = [];
  let total = 0n;
  for (const { name, address } of L.listWallets()) {
    if (KEEP.has(name)) continue;
    const bal = await L.balance(address);
    if (bal <= THRESHOLD) continue;
    const amount = bal - RESERVE;
    const row = { name, address, balance: String(bal), amount: String(amount), hash: null, ok: null, vm: null, dry };
    if (!dry) {
      try {
        const w = L.walletNamed(name, { create: false });
        const t = await L.submit(w, "0x1::aptos_account::transfer", [bank.address, String(amount)], { skipSelfCheck: true, maxGas: 10_000 });
        row.hash = t.hash; row.ok = t.ok; row.vm = t.vm; row.gas = t.gas;
        if (t.ok) total += amount;
      } catch (e) {
        row.ok = false; row.vm = L.scrub(String(e.message)).slice(0, 200);
      }
    }
    console.log(`  ${dry ? "DRY " : row.ok ? "OK  " : "LOI "} ${name} ${address.slice(0, 12)}…  so du ${fmt(bal)} -> chuyen ${fmt(amount)}${row.vm && !row.ok && !dry ? "  " + row.vm : ""}`);
    rows.push(row);
  }
  const bankAfter = await L.balance(bank.address);
  const out = { at: new Date().toISOString(), dry, bank: bank.address, bankAfter: String(bankAfter), movedOcta: String(total), rows };
  if (!dry) {
    const file = `${RAW}/sweep.json`;
    let prev = { runs: [] };
    try { prev = JSON.parse(readFileSync(file, "utf8")); if (!Array.isArray(prev.runs)) prev = { runs: [] }; } catch { /* chua co */ }
    prev.runs.push(out);
    mkdirSync(RAW, { recursive: true });
    writeFileSync(file, L.scrub(JSON.stringify(prev, null, 1)));
  }
  console.log(`  sweep: ${rows.length} vi, ${dry ? "se chuyen" : "da chuyen"} ${fmt(rows.reduce((s, r) => s + BigInt(r.amount), 0n))}; bank hien ${fmt(bankAfter)}`);
  return { moved: rows.length, total, rows, bankAfter };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const dry = process.argv.includes("--dry");
  try { await sweep({ dry }); process.exit(0); }
  catch (e) { console.error("LOI:", L.scrub(e?.stack ?? String(e))); process.exit(1); }
}
