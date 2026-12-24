// Lo khong cap tu thiet bi nay (src/lib/foreignBatches.ts; docs/PHAN-TICH-TINH-NANG-NANG-CAO.md A1): khoa don vi bi lo thi ke
// gian cap qua dung giao dien, dich vu co du lo, chi ket tren thiet bi biet lo nao do chinh may nay cap. Ky vong lay tu dac ta.
//   Chay: ../tests/node_modules/.bin/tsx tests/foreign-batches-check.ts
import { foreignBatches } from "../src/lib/foreignBatches";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`); };

const root = (c: string) => "0x" + c.repeat(64);
const at = (h: number) => `2026-12-01T${String(h).padStart(2, "0")}:00:00.000Z`;
const rec = (storedAt: string, merkleRoot: string | null) => ({ storedAt, meta: { merkleRoot } as never });
const lot = (c: string, h: number) => ({ root: root(c), anchoredAt: at(h) });
const roots = (l: { root: string }[]) => l.map((b) => b.root.slice(2, 3)).join("");
const run = (name: string, got: { root: string }[], want: string) => check(name, roots(got) === want, `co '${roots(got)}', can '${want}'`);

const indexed = [lot("a", 8), lot("b", 11), lot("c", 12), lot("d", 13)];
run("ket rong (may moi / chua nhap sao luu): khong ket luan gi", foreignBatches([], indexed), "");
run("ket rong, co skip: van khong ket luan", foreignBatches([], indexed, [root("b")]), "");
run("chi muc rong: khong co gi", foreignBatches([rec(at(9), root("b"))], []), "");
// ban ghi som nhat luc 9 h: lo 'a' (8 h) co truoc khi may nay biet gi ve don vi, khong xet
run("lo khong co trong ket, neo sau ban ghi dau tien: bi neu; lo truoc do thi khong", foreignBatches([rec(at(9), root("b"))], indexed), "cd");
run("moc la ban ghi SOM NHAT, khong phu thuoc thu tu ket", foreignBatches([rec(at(12), root("c")), rec(at(10), root("b"))], indexed), "d");
run("lo neo dung thoi diem ban ghi dau tien: khong tinh la 'sau'", foreignBatches([rec(at(11), null)], [lot("b", 11), lot("c", 12)]), "c");
run("moi lo deu co trong ket: khong canh bao", foreignBatches([rec(at(7), root("a")), rec(at(9), root("b")), rec(at(9), root("c")), rec(at(9), root("d"))], indexed), "");
run("nhieu van bang cung mot lo tinh mot lan", foreignBatches([rec(at(9), root("b")), rec(at(9), root("b"))], indexed), "cd");
run("ban ghi khong co goc (merkleRoot null) van lam moc, khong che lo nao", foreignBatches([rec(at(9), null)], indexed), "bcd");
run("lo dang tai / cho ghi chi muc (skip) khong bi neu", foreignBatches([rec(at(9), root("b"))], indexed, [root("c")]), "d");
run("skip nhan ca Set (khong chi mang)", foreignBatches([rec(at(9), root("b"))], indexed, new Set([root("d")])), "c");
const UP = (c: string) => "0x" + c.repeat(64).toUpperCase();
run("so goc khong phan biet hoa/thuong (ket, skip)", foreignBatches([rec(at(9), UP("b"))], indexed, [UP("c")]), "d");
run("so goc khong phan biet hoa/thuong (chi muc viet hoa)", foreignBatches([rec(at(9), root("b"))], [{ root: UP("b"), anchoredAt: at(11) }]), "");
const one = foreignBatches([rec(at(9), root("b"))], indexed);
check("tra nguyen muc {root, anchoredAt}, giu thu tu chi muc", JSON.stringify(one) === JSON.stringify([indexed[2], indexed[3]]), JSON.stringify(one));

console.log(`\n${pass}/${pass + fail} ${fail ? "LOI" : "DAT"}`);
process.exit(fail ? 1 : 0);
