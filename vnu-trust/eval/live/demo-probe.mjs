// CHI DOC: liet ke vi thu tren production con dung duoc cho demo chia se (issuer con quyen, holder co DID, so du).
//   cd frontend && CONTRACT_ADDRESS=0x9ef9... ../tests/node_modules/.bin/tsx ../eval/live/demo-probe.mjs
import * as L from "./lib.mjs";
import { MOD } from "./config.mjs";
const ws = L.listWallets();
for (const { name, address } of ws) {
  if (!/(issuer|h1|h2|h3|bank|admin)$/.test(name)) continue;
  const bal = await L.balance(address);
  let extra = "";
  if (/issuer$/.test(name)) extra = `active_issuer=${(await L.view(`${MOD.auth}::is_active_issuer`, [address]))?.[0]}`;
  else if (/admin$/.test(name)) extra = `active_admin=${(await L.view(`${MOD.auth}::is_active_admin`, [address]))?.[0]}`;
  else extra = `has_did=${(await L.view(`${MOD.did}::has_active_did`, [address]))?.[0]}`;
  console.log(`${name.padEnd(32)} ${address.slice(0, 12)}… ${(Number(bal) / 1e8).toFixed(4)} MOVE ${extra}`);
  await L.sleep(300);
}
