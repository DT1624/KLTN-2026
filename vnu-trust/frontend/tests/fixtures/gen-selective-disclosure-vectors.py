#!/usr/bin/env python3
"""Sinh vector tiet lo chon loc bang hashlib, doc lap voi @noble va Go. Go (internal/disclosure) va giao dien
(tests/selective-disclosure-check.ts) cung doc tep nay. Chay: python3 gen-selective-disclosure-vectors.py > selective-disclosure-vectors.json
bam muc = sha3_256("vnu-trust/sd/v1" || 0x00 || JCS([muoi, ten, gia tri])); noi dung = van bang bo proof va bo vnu:disclosures."""
import base64, copy, hashlib, json, unicodedata

def jcs(v):
    # Khoa xep theo don vi UTF-16 nhu RFC 8785 (json sort_keys xep theo diem ma, lech voi ky tu ngoai BMP).
    if isinstance(v, dict):
        return "{" + ",".join(jcs(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(v, list):
        return "[" + ",".join(map(jcs, v)) + "]"
    return json.dumps(v, ensure_ascii=False)
H = lambda b: hashlib.sha3_256(b).digest()
hx = lambda b: "0x" + b.hex()
digest = lambda d: hx(H(b"vnu-trust/sd/v1\x00" + jcs(d).encode()))
salt = lambda i: base64.urlsafe_b64encode(bytes([i]) * 16).decode().rstrip("=")
def content_hash(vc):
    return hx(H(jcs({k: v for k, v in vc.items() if k not in ("proof", "vnu:disclosures")}).encode()))

HOANG = "Hoàng Thị Ánh Tuyết"
values = [
    ("chu thuong", "vnu:fullName", "Nguyen Van A"),
    ("tieng Viet dung san (NFC)", "vnu:fullName", unicodedata.normalize("NFC", HOANG)),
    ("tieng Viet to hop (NFD), phai khac NFC", "vnu:fullName", unicodedata.normalize("NFD", HOANG)),
    ("ky tu JSON dac biet", "vnu:major", "Kinh tế & QTKD <\"A\"\\B>\n\t\u2028\u0001"),
    ("so nguyen, so le, so nho", "vnu:scores", [2026, 3.42, 0.0001, -0.5]),
    ("bang hoc phan, khoa dao thu tu", "vnu:courses", [
        {"name": "Giải tích 1", "grade": "8.5", "credits": "3"}, {"credits": "4", "name": "Đại số tuyến tính", "grade": "9"}]),
    ("khoa ngoai BMP, xep theo UTF-16", "vnu:map", {"\U0001F393": "x", "\uFFFD": "y", "ắ": "z", "a": True}),
    ("khang dinh ky san: dat", "vnu:classificationGte3", True),
    ("khang dinh ky san: khong dat", "vnu:classificationGte3", False),
]
digests = [{"name": n, "disclosure": [salt(i), k, v], "digest": digest([salt(i), k, v])} for i, (n, k, v) in enumerate(values)]

items = [[salt(16 + i), k, v] for i, (k, v) in enumerate([
    ("vnu:fullName", HOANG), ("vnu:studentId", "22028334"), ("vnu:gpa", "3.42"), ("vnu:totalCredits", "136"), ("vnu:courses", values[5][2])])]
sid = "did:vnu:0x" + "cd" * 32
def vc_of(disclosures=items, subject=None):
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2", {"vnu": "https://vnu.edu.vn/credentials/v2#"}],
        "id": "urn:uuid:00000000-0000-4000-8000-000000000002", "type": ["VerifiableCredential", "VNUTranscriptCredential"],
        "name": "Bảng điểm", "issuer": "did:vnu:0x" + "ab" * 32, "validFrom": "2026-12-12T00:00:00.000Z",
        "credentialSubject": subject if subject is not None else {"id": sid, "vnu:sd": {"alg": "sha3-256", "digests": sorted(map(digest, items))}},
        "vnu:salt": salt(99), "vnu:disclosures": copy.deepcopy(disclosures),
        "proof": {"type": "DataIntegrityProof", "proofValue": "zIgnored"},
    }
def without(vc, k):
    return {a: b for a, b in vc.items() if a != k}

SHAPE = "Có mục thuộc tính sai cấu trúc hoặc tên không được phép."
MISMATCH = "Có mục thuộc tính không khớp băm đơn vị cấp đã ký."
LIST = "Danh sách băm thuộc tính sai dạng hoặc không được sắp xếp."
BLOCK = "Khối băm thuộc tính sai cấu trúc."
cases = []
def case(name, vc, problem=None, disclosed=0, hidden=0):
    cases.append({"name": name, "vc": vc, "problem": problem, "disclosed": disclosed, "hidden": hidden})
def signed(items_, shown=None, order=sorted, sd=None, extra=None):
    """Van bang ma don vi cap da bam dung CHINH cac muc nay: chi luat cau truc moi bat duoc."""
    block = {"alg": "sha3-256", "digests": order([digest(x) for x in items_])}
    return vc_of(items_ if shown is None else shown, {"id": sid, "vnu:sd": {**block, **(sd or {})}, **(extra or {})})

case("du moi muc", vc_of(), disclosed=5)
case("lo hai muc, dao thu tu", vc_of([items[3], items[0]]), disclosed=2, hidden=3)
case("danh sach muc rong", vc_of([]), hidden=5)
case("khong co khoa vnu:disclosures", without(vc_of(), "vnu:disclosures"), hidden=5)
case("van bang cu", without(vc_of(subject={"id": sid, "vnu:fullName": HOANG}), "vnu:disclosures"))
case("van bang cu bi gan them muc", vc_of(items[:1], {"id": sid, "vnu:fullName": HOANG}), "Có mục thuộc tính kèm theo nhưng văn bằng không dùng dạng tiết lộ chọn lọc.")
case("van bang cu bi gan danh sach rong", vc_of([], {"id": sid}), "Có mục thuộc tính kèm theo nhưng văn bằng không dùng dạng tiết lộ chọn lọc.")
case("sua gia tri", vc_of([items[0], [items[2][0], "vnu:gpa", "4.00"]]), MISMATCH)
case("sua ten", vc_of([[items[2][0], "vnu:result", "3.42"]]), MISMATCH)
case("sua muoi", vc_of([[salt(77), "vnu:gpa", "3.42"]]), MISMATCH)
case("muc la khong co trong danh sach bam", vc_of([[salt(78), "vnu:award", "Thu khoa"]]), MISMATCH)
case("hoan vi trong gia tri mang", vc_of([[items[4][0], "vnu:courses", list(reversed(items[4][2]))]]), MISMATCH)
case("trung ten: cung mot muc hai lan", vc_of([items[2], items[2]]), "Có hai mục thuộc tính trùng tên.")
case("trung ten: hai muc deu duoc ky", signed([items[2], [salt(40), "vnu:gpa", "4.00"]]), "Có hai mục thuộc tính trùng tên.")
case("de thuoc tinh san co, muc duoc ky", signed(items[2:3], extra={"vnu:gpa": "2.00"}), "Có mục thuộc tính đè lên thuộc tính sẵn có của văn bằng.")
for n in ("id", "type", "@context", "__proto__", "constructor", "vnu:sd", "vnu:disclosures", "", "vnu:", "vnu:1a", "vnu:họTên", "vnu:gpa ", "vnu:gpa\n", "VNU:gpa", "vnu:" + "a" * 65):
    case(f"ten bi cam, muc duoc ky: {n[:20]!r}", signed([[salt(41), n, "x"]]), SHAPE)
for n, it in [("muc la doi tuong", {"0": "a"}), ("muc la null", None), ("muc la chuoi", "abc"), ("thieu gia tri", items[0][:2]), ("thua phan tu", items[0] + ["x"]),
              ("gia tri null", [salt(42), "vnu:gpa", None]), ("muoi ngan", ["abc", "vnu:gpa", "3"]), ("muoi la so", [1, "vnu:gpa", "3"]), ("muoi co ky tu la", ["=" * 22, "vnu:gpa", "3"]), ("ten la so", [salt(42), 5, "3"])]:
    case(n + ", muc duoc ky", signed([it]), SHAPE)
case("vnu:disclosures la doi tuong", vc_of({"vnu:gpa": "4.00"}), "Các mục thuộc tính kèm theo sai cấu trúc.")
case("vnu:disclosures la null", vc_of(None), "Các mục thuộc tính kèm theo sai cấu trúc.")
case("nhieu muc hon so bam", signed(items[:1], shown=items[:2]), "Số mục thuộc tính nhiều hơn số băm trong văn bằng.")
many = [[salt(50), f"vnu:a{i}", i] for i in range(65)]
case("64 thuoc tinh: con duoc", signed(many[:64]), disclosed=64)
case("65 thuoc tinh: qua nhieu", signed(many, shown=[]), "Văn bằng có quá nhiều thuộc tính.")
case("bam khong sap xep", signed(items, order=lambda x: sorted(x, reverse=True)), LIST)
case("bam trung nhau", signed(items[:1], order=lambda x: x + x), LIST)
case("bam viet hoa", signed(items[:1], order=lambda x: ["0x" + x[0][2:].upper()]), LIST)
case("bam khong phai chuoi", signed(items[:1], order=lambda x: [1]), LIST)
case("thuat toan khac", signed(items, sd={"alg": "sha-256"}), BLOCK)
case("khoi bam co truong la", signed(items, sd={"note": "x"}), BLOCK)
case("digests khong phai mang", signed(items, sd={"digests": "x"}), BLOCK)
case("vnu:sd la null", vc_of([], {"id": sid, "vnu:sd": None}), BLOCK)
case("credentialSubject la mang", vc_of([], [{"id": sid}]), "Có mục thuộc tính kèm theo nhưng văn bằng không dùng dạng tiết lộ chọn lọc.")

# Giu U+2028 va ky tu to hop o dang \uXXXX de tep khong bi trinh soan thao chuan hoa.
print(json.dumps({"note": "Sinh boi gen-selective-disclosure-vectors.py (hashlib). Cac ca problem dung chung Go va TS.",
                  "digests": digests, "contentHash": content_hash(vc_of()), "cases": cases}, indent=1, ensure_ascii=True))
