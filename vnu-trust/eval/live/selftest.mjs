// Kiem nhanh makeViews().getStatusList cua bo do (khong mang that, khong CSDL): fullnode gia nho tren cong ngau nhien.
//   cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/selftest.mjs
import http from "node:http";
const seen = [];
let reply;
const srv = http.createServer((req, res) => {
  let d = ""; req.on("data", (c) => (d += c)); req.on("end", () => {
    seen.push(JSON.parse(d)); res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(reply));
  });
});
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
process.env.CHAIN_FULLNODE = `http://127.0.0.1:${srv.address().port}/v1`;
process.env.VIEW_GAP_MS = "0";
const L = await import("./lib.mjs");
let bad = 0;
const t = (name, ok, extra = "") => { console.log(`${ok ? "DAT " : "LOI "} ${name} ${extra}`); if (!ok) bad++; };
const bytes = Uint8Array.from({ length: 16384 }, (_, i) => (i * 7) & 255);
const hex = Buffer.from(bytes).toString("hex");
const c = { n: 0, waitMs: 0, rtt: [], by: {} };
const v = L.makeViews(c);
const A = "0x" + "ab".repeat(32);

reply = ["0x" + hex];
let r = await v.getStatusList(A, 2);
t("co 0x: 16384 byte, noi dung dung", r instanceof Uint8Array && r.length === 16384 && Buffer.compare(Buffer.from(r), Buffer.from(bytes)) === 0);
t("goi dung ham get_status_list", /::status_list::get_status_list$/.test(seen[0].function), seen[0].function);
t("purpose gui dang SO (bai hoc #17), issuer dung", seen[0].arguments[1] === 2 && typeof seen[0].arguments[1] === "number" && seen[0].arguments[0] === A, JSON.stringify(seen[0].arguments));
reply = [hex];
r = await v.getStatusList(A, 0);
t("khong co 0x: van doc dung", r?.length === 16384);
for (const [name, bad_] of [["ngan 1 byte", ["0x" + hex.slice(2)]], ["dai them 1 byte", ["0x" + hex + "00"]], ["ky tu khong phai hex", ["0x" + "zz" + hex.slice(2)]], ["khong phai chuoi", [123]], ["mang rong", []]]) {
  reply = bad_; r = await v.getStatusList(A, 1);
  t(`sai dinh dang (${name}) => null`, r === null);
}
t("dem view theo ten: get_status_list=7, khong co get_status", c.by.get_status_list === 7 && c.by.get_status === undefined && c.n === 7, JSON.stringify(c.by));
t("makeViews khong con getStatus (verify.ts khong dung)", v.getStatus === undefined);
// buildVc: validFrom phai parse duoc va khong o tuong lai (bo xac minh doi hieu luc theo "bay gio")
const vc = L.buildVc({ issuer: L.randomWallet("selftest"), holderDid: "did:vnu:" + A, idx: 1 });
const vf = Date.parse(vc.validFrom);
t("buildVc: validFrom parse duoc va <= bay gio", Number.isFinite(vf) && vf <= Date.now(), vc.validFrom);
srv.close();
console.log(bad ? `${bad} LOI` : "TAT CA DAT");
process.exit(bad ? 1 : 0);
