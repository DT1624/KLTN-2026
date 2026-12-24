# Kịch bản demo đầy đủ VNU-Trust trên production

> **Dùng khi nào:** dựng một **bộ tài khoản mới tinh** rồi trình diễn gần như mọi chức năng trên production
> (nhánh `main`, Aptos testnet, giao diện `https://vnu-trust.vercel.app`, dịch vụ
> `https://vnu-trust-go.onrender.com/api`). Mỗi bước ghi: **làm gì → màn hình hiện gì → diễn giải → kiểm ở đâu**.
> Vì sao chạy trên Aptos: [VI-SAO-APTOS.md](VI-SAO-APTOS.md).
>
> | Thông số | Giá trị |
> |---|---|
> | Gói | `0x6d9b64dc728b78814222f1fa295f98317f720fdc4caaf1f15f4a2143b476ac14` |
> | Chain id | `2` |
> | Fullnode | `https://api.testnet.aptoslabs.com/v1` |
> | Explorer | `https://explorer.aptoslabs.com/txn/<mã>?network=testnet` |
> | Phí giao dịch | APT testnet, cấp qua vòi của dịch vụ (A.3) |
> | Quản trị gốc | **Hội đồng 3/5**, trang `/council` (`/root` chuyển hướng sang đó) |
>
> **Tài liệu này không chứa khoá.** Bí mật của bộ tài khoản cất ở `~/flow-demo-aptos/` (mục B), ngoài repo.
> Tổng quan hệ thống: `docs/TONG-QUAN-PRODUCTION.md`.
>
> Nhãn nút và thông báo trích từ mã giao diện v3. Bước ghi **(có từ bản này)** chỉ chạy được khi bản giao diện và dịch vụ
> chứa tính năng đó đã lên production (pha 14).
> **Mọi bước có giao dịch đều công khai và không lùi được.**

## Mục lục

- [A. Bộ tài khoản: cần những ví nào, đặt tên ra sao](#a-bộ-tài-khoản-cần-những-ví-nào-đặt-tên-ra-sao)
- [B. Cất mật khẩu, 12 từ, tệp khoá: ở đâu, cấu trúc nào](#b-cất-mật-khẩu-12-từ-tệp-khoá-ở-đâu-cấu-trúc-nào)
- [C. Bộ lệnh kiểm chỉ đọc và cách đọc kết quả](#c-bộ-lệnh-kiểm-chỉ-đọc-và-cách-đọc-kết-quả)
- [D. Pha 0 — Tạo từng ví và 7 bước xác nhận](#d-pha-0--tạo-từng-ví-và-7-bước-xác-nhận)
- [E. Các pha demo 1–14](#e-các-pha-demo-114)
- [F. Kiểm chi tiết: DID, CID, quyền, văn bằng, trạng thái, nội dung, giao dịch, nhật ký](#f-kiểm-chi-tiết)
- [G. Số liệu kỳ vọng trước/sau buổi demo](#g-số-liệu-kỳ-vọng-trướcsau-buổi-demo)
- [H. Bản ngắn 20 phút](#h-bản-ngắn-20-phút) · [I. Không làm trên production](#i-không-làm-trên-production) · [J. Sự cố hay gặp](#j-sự-cố-hay-gặp)
- [K. Bộ tài khoản demo của gói cũ](#k-bộ-tài-khoản-demo-của-gói-cũ)

---

## A. Bộ tài khoản: cần những ví nào, đặt tên ra sao

### A.1 Ràng buộc của hợp đồng quyết định số ví

| Ràng buộc (kiểm trong hợp đồng) | Hệ quả cho bộ tài khoản |
|---|---|
| Chỉ **quản trị gốc** cấp được quản trị viên và giao được bit **Chứng chỉ uỷ quyền**; quản trị gốc là **Hội đồng 3/5** | Cần **3 thành viên Hội đồng** (đề xuất, bỏ phiếu, thực thi). Đơn vị muốn uỷ quyền tiếp phải do Hội đồng phê duyệt |
| Một ví không thể vừa là quản trị viên vừa là đơn vị cấp | Admin và đơn vị cấp là các ví khác nhau |
| Admin không khoá/thu hồi được DID của admin khác, không thu hồi DID, không thu hồi cả lô, không thu hồi văn bằng của đơn vị khác | Các việc này phải trình Hội đồng |
| Đơn vị con phải là ví **chưa từng** làm đơn vị cấp; phạm vi và hạn **không vượt** cha; tối đa 2 cấp | Cần ví riêng cho đơn vị con |
| **Kích hoạt lại** văn bằng/đơn vị đang tạm ngưng: chỉ admin | Luồng tạm ngưng → mở lại cần admin |
| Cấp lại sang ví khác chỉ khi **DID ví cũ không còn hoạt động** | Kịch bản mất khoá cần 2 ví cho cùng một người học |
| Chỉ tạo liên kết chia sẻ cho văn bằng **còn hiệu lực** | Tạo liên kết **trước** khi thu hồi/tạm ngưng/hết hạn |
| Mọi vai trò phải có **DID đang hoạt động** | Mỗi ví mới: **Ký và đăng ký DID** (phí tự xin, xem D.3) |

### A.2 Bộ tài khoản và tên đặt cho từng ví

**Tên hiển thị** là ô *Tên hiển thị \** khi tạo ví (bắt buộc, ≥ 2 ký tự). Tên này lưu trong ví trên máy **và gửi lên
máy chủ** (quản trị viên thấy ở cột *Đơn vị* / *Chủ DID*), **không** nằm trong tài liệu DID. Quy ước: **tên thật + mã
trong ngoặc**, để nhìn danh sách là biết ví nào. Ô *Email* để trống.

| Mã | Vai trò | Tên hiển thị (gõ đúng như sau) | Tên/mã ghi lên chuỗi (khi được cấp quyền) | Dùng để demo |
|---|---|---|---|---|
| **HĐ1–HĐ3** | Thành viên Hội đồng gốc | (ví có sẵn) | — | Cấp/thu hồi admin; phê duyệt đơn vị có quyền uỷ quyền; thu hồi cả lô, thu hồi DID |
| **AD1** | Quản trị viên chính | `Ban Đào tạo ĐHQGHN (AD1)` | Hồ sơ DID: *Tên* "Ban Đào tạo ĐHQGHN", *Mã* "BDT" | Phê duyệt/tạm ngưng/kích hoạt lại/gia hạn/thu hồi đơn vị; kích hoạt lại văn bằng; tạm ngưng cả lô; kiểm duyệt DID; chuyển ví; nhật ký; giám sát |
| **AD2** | Quản trị viên phụ | `Quản trị viên dự phòng (AD2)` | *Tên* "Quản trị viên dự phòng" | Bị Hội đồng thu hồi quyền ở cuối |
| **IS1** | Đơn vị cha, có quyền uỷ quyền | `Trường ĐH Công nghệ (IS1)` | Chứng thư: *Tên đơn vị* "Trường Đại học Công nghệ", *Mã* "UET" | Cấp theo lô, hạn dùng, cấp lại, thu hồi, tạm ngưng, uỷ quyền, thu hồi văn bằng của đơn vị con |
| **IS2** | Đơn vị con (IS1 uỷ quyền) | `Khoa Công nghệ thông tin (IS2)` | *Tên đơn vị* "Khoa Công nghệ thông tin", *Mã* "FIT" | Cấp giấy chứng nhận trong phạm vi hẹp (khoá ngắn hạn, NCKH sinh viên); bị tạm ngưng uỷ quyền |
| **IS3** | Đơn vị thường (AD1 phê duyệt) | `Trung tâm Ngoại ngữ - giả định (IS3)` | *Tên đơn vị* "Trung tâm Ngoại ngữ", *Mã* "TTNN" | Phê duyệt bởi admin; gia hạn; cả lô bị tạm ngưng rồi thu hồi; bị thu hồi quyền |
| **HV1** | Người học 1 ("đẹp") | `Nguyễn Văn An (HV1)` | — | Nhận, sao lưu, chia sẻ, khôi phục trên máy mới, văn bằng hết hạn, trả lời yêu cầu xác minh |
| **HV2** | Người học 2 ("gặp sự cố") | `Trần Thị Bình (HV2)` | — | Cấp nhầm → cấp lại; bị thu hồi; cả lô bị thu hồi; bị admin khoá DID |
| **HV3** | Người học 3 — ví cũ | `Lê Văn Cường - ví cũ (HV3)` | — | Mất khoá: admin khoá DID |
| **HV3b** | Người học 3 — ví mới | `Lê Văn Cường - ví mới (HV3b)` | — | Nhận văn bằng cấp lại sang ví mới |
| **XM** | Bên xác minh có tài khoản | `Viettel Solutions - tuyển dụng - giả định (XM)` | — | Lịch sử xác minh, báo cáo máy chủ, yêu cầu xác minh |
| — | Bên xác minh ẩn danh | (không cần ví) | — | Xác minh không cần tài khoản (cửa sổ ẩn danh) |

**Tổng: 10 ví mới + 3 ví Hội đồng có sẵn.** Bản rút gọn chỉ cần **5 ví mới** (AD1, IS1, IS2, HV1, HV2), mất: thu hồi
admin, phê duyệt bởi admin, thu hồi cả lô, mất khoá/chuyển ví, lịch sử xác minh.

Thông tin người học dùng khi cấp văn bằng (điền vào phiếu trước để chép cho nhanh):

| Mã | Họ và tên | Ngày sinh | Mã sinh viên | Ngành | Khoa hoặc trường |
|---|---|---|---|---|---|
| HV1 | Nguyễn Văn An | 12/03/2004 | 22020001 | Công nghệ thông tin | Trường Đại học Công nghệ |
| HV2 | Trần Thị Bình | 05/07/2004 | 22020002 | Khoa học máy tính (lần đầu **cố ý gõ sai** "Cơ khí") | Trường Đại học Công nghệ |
| HV3 | Lê Văn Cường | 21/11/2004 | 22020003 | Hệ thống thông tin | Trường Đại học Công nghệ |

### A.3 Phí giao dịch

- Mỗi lần ký, giao diện kiểm số dư ở bước *Kiểm tra / xin phí giao dịch*; **dưới 0,2 APT thì tự xin 0,3 APT cho chính
  ví đó** từ vòi của dịch vụ (`POST /api/gas/drip`) rồi mới ký. Có thể bấm trước **Nhận phí giao dịch** ở thẻ *Phí giao
  dịch* (Tài khoản).
- Vòi giới hạn **3 lần mỗi ví mỗi ngày** (còn có hạn mức theo địa chỉ mạng và toàn hệ thống) → làm pha 0 từ hôm trước,
  xem trước số dư các ví dùng nhiều (AD1, IS1, ba ví Hội đồng). Không còn faucet công khai để hệ thống gọi; nếu thẻ báo
  *Dịch vụ chưa bật cấp phí giao dịch* hoặc vòi tạm hết thì xin ở `https://aptos.dev/network/faucet`.
- Thành viên Hội đồng cũng tự trả phí cho lượt đề xuất, bỏ phiếu, thực thi của mình.
- Hệ thống **không có** chức năng chuyển token giữa các ví.

### A.4 Trình duyệt

Một trình duyệt giữ được nhiều ví (ô *Chọn ví* ở tab **Mở ví**), nhưng chiếu song song thì dùng **hồ sơ trình duyệt
riêng**: **P1** AD1/AD2 (đổi ví: **Khoá ví** → **Mở ví** → *Chọn ví*), **P2** IS1, **P3** IS2/IS3, **P4** HV1 (điện
thoại), **P5** HV2/HV3/HV3b, **P6** cửa sổ ẩn danh (bên xác minh khách), **P7** XM, **P8** HĐ1–HĐ3 (mỗi thành viên một hồ
sơ nếu được, đỡ phải đổi ví giữa các lượt phiếu).

Lưu ý: ví **tự khoá sau 15 phút** không thao tác (dưới 2 phút có chip *Khoá sau mm:ss*); cột *Người nhận* ở tab
**Văn bằng đã cấp** lấy từ két của trình duyệt đã cấp (máy chủ không biết người nhận). Mở đơn vị cấp ở hồ sơ khác thì
bấm **Khôi phục từ máy chủ** (pha 11.7); dễ nhất vẫn là IS1/IS2/IS3 luôn dùng đúng hồ sơ của mình.

---

## B. Cất mật khẩu, 12 từ, tệp khoá: ở đâu, cấu trúc nào

### B.1 Ba thứ bí mật của mỗi ví (khác nhau)

| Thứ | Là gì | Mất thì sao |
|---|---|---|
| **Mật khẩu ví** | Mở khoá bản khoá đã mã hoá **trên máy này** (AES-256-GCM, PBKDF2 600.000 vòng). Quy tắc: **≥ 10 ký tự và ≥ 3 trong 4 loại** (thường, hoa, số, ký tự đặc biệt) | Còn 12 từ thì khôi phục lại và đặt mật khẩu mới |
| **12 từ khôi phục** | Sinh ra khoá riêng. **Chỉ hiện một lần** lúc tạo ví, không xem lại được | Còn tệp khoá + mật khẩu thì vẫn vào được; mất cả hai là mất ví |
| **Tệp khoá (.json)** | Bản khoá đã mã hoá bằng mật khẩu ví; tải ở **Tài khoản → Sao lưu ví → Tải tệp khoá (.json)** | Dùng được ở máy khác **khi nhớ mật khẩu** |

Ngoài ra: **tệp két `.vnuvault`** (văn bằng trên máy, chỉ nhập lại được vào đúng ví đó) và **liên kết chia sẻ** (phần
sau `#k=` là khoá giải mã — ai có liên kết là đọc được văn bằng).

### B.2 Thư mục `~/flow-demo-aptos` (ngoài repo, chỉ chủ máy đọc được)

```
~/flow-demo-aptos/           (700)
├── TAI-KHOAN.md             (600)  tệp cấu hình: bảng tổng quan + mỗi ví một mục (B.3)
├── lay.sh                   (700)  chép một ô bí mật vào clipboard Windows, không in ra màn hình
├── AD1/ AD2/ IS1/ IS2/ IS3/ HV1/ HV2/ HV3/ HV3b/ XM/
│   ├── khoa/                       tệp khoá .json tải ở Tài khoản → Sao lưu ví
│   ├── ket/                        tệp sao lưu két .vnuvault
│   ├── khac/                       ảnh chụp, ghi chú khác
│   └── ghi-chu.md
└── chung/
    ├── lien-ket.md                 L1–L5 (chứa khoá giải mã sau #k=)
    ├── qr/                         ảnh QR tải về: L1.png …
    ├── giao-dich.tsv               BƯỚC <TAB> MÃ VÍ <TAB> HÀM <TAB> MÃ GIAO DỊCH <TAB> GHI CHÚ
    ├── ket-qua.tsv                 kết quả từng ca kiểm (docs/KE-HOACH-DEMO-2026-12-24.md)
    └── so-lieu/                    truoc.json, sau.json (mục G)
```

Dựng lại ở máy khác: chép nguyên thư mục rồi `chmod -R go= ~/flow-demo-aptos`.

**Vì sao đặt ngoài repo:** `.gitignore` chỉ chặn `git add` thường, không chặn `git add -f`, bản nén thư mục repo hay công
cụ đọc tệp trong repo. Ngoài repo thì git, CI, deploy và bản nén repo không bao giờ chạm tới. Tệp khoá/két tải từ trình
duyệt Windows nằm ở `Downloads`: chuyển vào `~/flow-demo-aptos/<MÃ>/` xong thì **xoá bản ở Downloads**. Không để thư mục
này trong OneDrive.

Tạo mật khẩu riêng cho từng ví (đủ quy tắc: có chữ hoa `D`, chữ thường, số, ký tự `-` và `!`), dán vào ô `matkhau <MÃ>`:

```bash
for m in AD1 AD2 IS1 IS2 IS3 HV1 HV2 HV3 HV3b XM; do echo "$m  Demo-$(openssl rand -hex 4)-$m!"; done
```

Đây là testnet nên cất 12 từ trong tệp `600` là chấp nhận được; với ví thật thì chỉ chép 12 từ ra giấy.

### B.3 Tệp `TAI-KHOAN.md`

- **Bảng tổng quan** (không bí mật, chiếu được): *Mã · Tên hiển thị · Vai trò · Địa chỉ · Trạng thái hiện tại*. Bộ lệnh
  kiểm (mục C) đọc địa chỉ từ bảng này, nên địa chỉ phải đủ 64 ký tự hex, trong dấu `` ` ``.
- **Mỗi ví một mục**: bảng *Tên hiển thị, Vai trò, Địa chỉ, DID, Chức năng trong demo, Thư mục*; ba khối mã một dòng
  `matkhau <MÃ>`, `khoa <MÃ>`, `tu <MÃ>` (thay chữ `CHUA-DIEN`); bảng **Trạng thái** hai cột chính *Thời gian | Trạng
  thái* (+ *Ghi chú / mã giao dịch*), mỗi lần đổi thì **thêm dòng**, không sửa dòng cũ.
- **Chép bí mật**: bấm ba lần vào dòng trong khối mã, hoặc `cd ~/flow-demo-aptos && ./lay.sh IS1 khoa` (`tu`, `matkhau`) —
  chép thẳng vào clipboard Windows, không hiện ra màn hình, tự xoá clipboard sau 45 giây. Khi chiếu màn hình chỉ dùng
  `lay.sh`; tắt *Lịch sử clipboard* (Win+V) của Windows vì lệnh tự xoá không xoá được lịch sử.
- **Khoá riêng** của ví tạo bằng giao diện không hiện ra ở đâu (ví chỉ cho 12 từ và tệp khoá đã mã hoá), nên ô `khoa`
  của bộ mới thường để `CHUA-DIEN`; 12 từ + tệp khoá là đủ để khôi phục.
- **Không ghi khoá của ví Hội đồng ở đây**: mỗi thành viên tự giữ; ba khoá đủ phiếu là điều khiển được quản trị gốc.

---

## C. Bộ lệnh kiểm chỉ đọc và cách đọc kết quả

Có sẵn `eval/live/kiem-demo.sh` trong repo (chỉ đọc chuỗi/dịch vụ, không gửi giao dịch, không cần khoá, mỗi lời gọi
chuỗi nghỉ 1 giây). Đặt rõ fullnode, gói và bộ tài khoản trước khi nạp (bộ tài khoản đọc từ bảng tổng quan của `BO=`):

```bash
cd ~/KLTN/vnu-trust
export FN=https://api.testnet.aptoslabs.com/v1
export P=0x6d9b64dc728b78814222f1fa295f98317f720fdc4caaf1f15f4a2143b476ac14
export BO=~/flow-demo-aptos/TAI-KHOAN.md
source eval/live/kiem-demo.sh && kiem_giup
```

| Lệnh | In ra | Dùng ở |
|---|---|---|
| `so_lieu` | Quản trị viên / đơn vị cấp / DID **đang hoạt động / từng có**, số lô, số văn bằng, phiên bản sổ cái | G, mọi pha |
| `so_du <địa chỉ>` | Số dư | D |
| `did <địa chỉ>` | DID, trạng thái, phiên bản, **CID**, **băm trên chuỗi**, **băm tự tính từ tài liệu tải về** → `KHỚP`, kết quả tự kiểm của dịch vụ | D, 10, F.1 |
| `tai_lieu_did <CID>` | Nguyên văn tài liệu DID (JSON) | F.1 |
| `vai_tro <địa chỉ>` | Là admin? là đơn vị cấp? uỷ quyền tiếp được? đơn vị cha; người duyệt, **mặt nạ → tên loại**, CID chứng thư, hạn, trạng thái | 1–3, 9, F.2 |
| `danh_sach_tt <đơn vị cấp>` | Số chỉ số đã cấp / thu hồi / tạm ngưng / phiên bản của danh sách trạng thái | 4, 8, G |
| `trang_thai <đơn vị> <chỉ số>` | Bit của **một** văn bằng: đã cấp, thu hồi, tạm ngưng | 8, F.4 |
| `goc <gốc Merkle>` | Lô: tồn tại, người neo, loại, số văn bằng, dải chỉ số, thu hồi cả lô, thời điểm | 4, 8, F.3 |
| `van_bang <urn:uuid:…>` | Chỉ mục công khai của văn bằng (không có nội dung) + đối chiếu lô trên chuỗi | 8, F.3 |
| `giao_dich <mã>` | Thành công?, người gửi, **hàm**, **tham số**, gas, thời điểm | mọi bước ký |
| `ds_vi` | Mã / tên / địa chỉ đọc từ bảng tổng quan (không đọc ô bí mật) | D |
| `kiem_ca_bo` | Số dư + `has_active_did` của mọi ví trong bảng tổng quan | D, cuối buổi |

Cách đọc chung: địa chỉ chuỗi có thể trả về dạng **ngắn** (bỏ số 0 đầu); `u64` là chuỗi số; văn bản (DID, CID) là hex →
`unhex`. Mặt nạ: 1 cử nhân · 2 thạc sĩ · 4 tiến sĩ · 8 bảng điểm · 16 chứng chỉ ngắn hạn · 32 uỷ quyền. Trạng thái DID:
1 hoạt động · 2 bị khoá · 3 thu hồi. Trạng thái vai trò: 1 hoạt động · 2 thu hồi · 3 tạm ngưng.

Ba nơi kiểm sau mỗi bước ký:

1. **Giao diện** — khung tiến trình đi qua *Chuẩn bị dữ liệu → Kiểm tra / xin phí giao dịch → Ký bằng khoá trong ví → Chờ
   chuỗi xác nhận → Ghi vào chỉ mục*, xong hiện khung xanh, dòng **Mã giao dịch** và liên kết **Xem trên trình duyệt
   khối**. Ghi mã vào `~/flow-demo-aptos/chung/giao-dich.tsv`.
2. **Explorer** — `https://explorer.aptoslabs.com/txn/<mã>?network=testnet`: *Success*, hàm, người gửi, tham số.
3. **Chuỗi** — `giao_dich <mã>` và các lệnh view ở từng bước.

Ô tra cứu ở **trang chủ** (không cần tài khoản) nhận DID, địa chỉ ví, mã văn bằng, CID hoặc mã giao dịch — dùng để chiếu
cho người xem thay terminal.

---

## D. Pha 0 — Tạo từng ví và 7 bước xác nhận

Làm **hôm trước**. Mở trước `https://vnu-trust-go.onrender.com/api/health` 15 phút (Render ngủ) → `{"status":"ok",
"backend":"go","verifyOnChain":true}`. Chụp số liệu gốc (sau khi nạp như mục C): `so_lieu | tee
~/flow-demo-aptos/chung/so-lieu/truoc.json`.

### D.1 Tạo một ví (lặp cho 10 ví, mỗi ví trong hồ sơ trình duyệt của nó — A.4)

1. Mở `https://vnu-trust.vercel.app/wallet` → tab **Tạo ví mới**.
2. Khung *Tài khoản* đã chọn sẵn. Điền:
   - **Tên hiển thị \*** = đúng cột A.2 (ví dụ `Ban Đào tạo ĐHQGHN (AD1)`).
   - **Email (không bắt buộc)**: để trống.
   - **Mật khẩu ví \*** và **Nhập lại mật khẩu \*** = mật khẩu đã sinh ở B.2 (ô `matkhau <MÃ>`). Dòng dưới ô phải đổi thành *Mật khẩu đạt
     yêu cầu* (chưa đạt: *Mật khẩu phải dài ít nhất 10 ký tự* / *Cần ít nhất 3 trong 4 loại…*).
3. Bấm **Tạo ví**. Hiện thẻ *Cụm từ khôi phục của bạn* — *Bước bắt buộc*, ba bước *Chép 12 từ → Xác nhận → Vào hệ thống*.
4. **Bấm để hiện 12 từ** → chép đủ 12 từ **theo đúng số thứ tự**, cách nhau một dấu cách, vào ô `tu <MÃ>` của
   `TAI-KHOAN.md` → **Tôi đã chép xong**.
   (Nút *Sao chép tạm thời* có, nhưng nên gõ tay để chắc đúng.)
5. Thẻ *Xác nhận bạn đã chép đúng* hỏi 3 từ ngẫu nhiên (*Từ số n*) → gõ → **Xác nhận và vào hệ thống**.
   Sai: *Có từ chưa đúng. Kiểm tra lại bản chép của bạn.* → **Xem lại 12 từ**.
6. Ví mới vào `/holder`. Bấm **Tài khoản** ở thanh bên.

**Diễn giải:** khoá Ed25519 sinh từ 12 từ (BIP-39, SLIP-0010) ngay trong trình duyệt; khoá được mã hoá bằng mật khẩu và
cất trong IndexedDB; máy chủ chỉ nhận địa chỉ, khoá công khai và tên hiển thị (`POST /entities/register`), không nhận
khoá hay mật khẩu. "Đăng nhập" là ký một chuỗi thử thách do máy chủ phát.

### D.2 Ghi địa chỉ

Trang **Tài khoản**, khối đầu: hoa văn danh tính, tên, huy hiệu *Tài khoản*, địa chỉ ví (bấm biểu tượng chép).
Dán địa chỉ đầy đủ vào cột *Địa chỉ* của bảng tổng quan (dạng `` `0x…` ``) và hàng *Địa chỉ*, *DID* (`did:vnu:<địa
chỉ>`) trong mục của ví; thêm dòng trạng thái *Đã tạo ví*. Kiểm: `ds_vi` in ra đúng dòng đó.

### D.3 Đăng ký DID

Thẻ **Danh tính trên chuỗi (DID)** → **Ký và đăng ký DID** (không có ô nhập). Các bước chạy lần lượt; bước *Kiểm tra /
xin phí giao dịch* tự xin 0,3 APT nếu ví còn dưới 0,2 APT. Xong: khung xanh *Đã đăng ký DID* + mã giao dịch
(thêm dòng trạng thái *Đã đăng ký DID* kèm mã).

**Diễn giải:** trình duyệt dựng **tài liệu DID** (`did:vnu:<địa chỉ>`, khoá công khai), ghim lên IPFS (được **CID**),
tính **băm SHA3-256** của tài liệu (JSON tất định: khoá sắp xếp, không khoảng trắng), rồi ký `did_registry::register_did`
ghi `(DID, CID, băm)` lên chuỗi. Chuỗi không giữ nội dung tài liệu, chỉ giữ CID + băm để ai cũng tự đối chiếu được.

### D.4 Bảy bước xác nhận cho mỗi ví (đánh dấu vào phiếu)

| # | Xác nhận | Ở đâu / lệnh | Kết quả đúng |
|---|---|---|---|
| X1 | Đăng ký DID thành công trên chuỗi | `giao_dich <mã>` | `thanh_cong: true`, `ham: …::did_registry::register_did`, `nguoi_gui` = địa chỉ ví |
| X2 | Thẻ DID khớp chuỗi | Tài khoản → thẻ DID | Huy hiệu *Đã đăng ký* + *Đang hoạt động trên chuỗi*; hàng *Mã nội dung tài liệu (CID)* `bafkrei…`; *Toàn vẹn nội dung* = **Khớp bản ghi trên chuỗi** |
| X3 | Tự đối chiếu CID và băm | `did <địa chỉ>` | `Trạng thái: 1 (đang hoạt động)`, `Phiên bản: 1`, CID như X2, dòng `Băm tự tính … → KHỚP`, `integrityOk: true`, `source: "chain"` |
| X4 | Quyền trên chuỗi đúng ban đầu | Tài khoản → *Quyền trên chuỗi* | *DID đang hoạt động* · *Không phải đơn vị cấp bằng* · *Không phải quản trị viên* |
| X5 | Có phí | `so_du <địa chỉ>` hoặc thẻ *Phí giao dịch* | Lớn hơn 0 (0,3 APT trừ phí đăng ký) |
| X6 | Sao lưu khoá | Tài khoản → **Sao lưu ví** → *Sao lưu khoá* → **Tải tệp khoá (.json)** → chuyển tệp vào `~/flow-demo-aptos/<MÃ>/khoa/` | Ô *Đã tải tệp sao lưu* đổi từ "chưa" sang ngày hôm nay; `jq -r .address ~/flow-demo-aptos/AD1/khoa/*.json` = địa chỉ ví; tệp **không** chứa khoá rõ (chỉ `ciphertext`, `salt`, `iv`, `kdf`) |
| X7 | 12 từ đúng | Cùng thẻ: ô *Gõ đủ 12 từ…* → **Kiểm tra** | *Đúng — 12 từ này khôi phục đúng ví đang mở.* (ô *Đã xác nhận chép 12 từ* và *Lần kiểm tra 12 từ gần nhất* có ngày) |

Xong 10 ví: `kiem_ca_bo` → đủ 10 dòng, mỗi ví có số dư > 0 và `[true]`. Trang chủ → ô tra cứu → dán địa chỉ một ví → *Toàn vẹn tài
liệu: Nội dung khớp mã băm trên chuỗi*.

### D.5 Ví Hội đồng (P8)

Mỗi thành viên HĐ1–HĐ3 tự mở ví của mình: `/wallet` → **Mở ví** (đã có trên máy) hoặc **Khôi phục ví** (**Bằng 12 từ** /
**Từ tệp sao lưu** / **Từ khoá riêng**; không chiếu màn hình khi nhập). Mở `/council` (hoặc nút **Hội đồng** ở đầu trang
quản trị).
- Thấy: khung **Hội đồng gốc**: *Địa chỉ*, *Ngưỡng* = *3 trên 5 thành viên*, *Thành viên* (dòng của mình có nhãn *Bạn*),
  *Đang đề cử* = *Không có*, *Nguồn dữ liệu* = *Đọc trực tiếp từ chuỗi*; ba tab con **Đề xuất chờ**, **Tạo đề xuất**,
  **Quản trị viên**. Ví không phải thành viên: *Trang này chỉ dành cho thành viên Hội đồng*.
- Kiểm: `view authority::get_root_admin ''` = *Địa chỉ* trên trang.
- Xem số dư từng ví thành viên (thẻ *Phí giao dịch* hoặc `so_du`) trước buổi.

---

## E. Các pha demo 1–14

Ký hiệu: **[Ai]** = ví đang mở. "Kiểm" = lệnh ở mục C hoặc chỗ xem trên giao diện. Sau mỗi bước ký: ghi
mã giao dịch vào `chung/giao-dich.tsv` (và dòng trạng thái của ví nếu quyền/DID đổi), chạy `giao_dich <mã>` xem hàm + tham số.

### Quy trình Hội đồng (dùng lại ở mọi bước ghi **[Hội đồng]**)

1. **[HĐ1]** `/council` → **Tạo đề xuất** → **Việc cần làm** = mẫu ghi ở bước → điền các ô → **Ký và tạo đề xuất** →
   *Đã tạo đề xuất (tính 1 phiếu thuận của bạn)*.
2. **[HĐ2]** `/council` → **Đề xuất chờ** → thẻ *#n · tên việc* → đọc *Người tạo*, *Tuổi đề xuất*, *Phiếu* và các tham số
   → **Bỏ phiếu thuận** → *Đã bỏ phiếu thuận*.
3. **[HĐ3]** cùng thẻ → **Thực thi** (lượt thực thi tính luôn phiếu thuận của HĐ3, đủ 3/5) → *Đã thực thi: tên việc*.

Chỉ đề xuất **đầu hàng đợi** thực thi được (đề xuất sau mang nhãn *Chờ đề xuất trước*), nên làm xong từng việc. Hàng đợi
tự đọc lại mỗi 20 giây. Đề xuất quá 7 ngày hiện *Đã quá 7 ngày, nên từ chối*.

### Pha 1 — Hội đồng dựng tầng quản trị (P8)

**1.1 Cấp quyền quản trị viên cho AD1.** **[Hội đồng]**, mẫu **Cấp quyền quản trị viên** (*Địa chỉ phải đã có DID hoạt
động và không đang là đơn vị cấp bằng.*), **Địa chỉ ví** = AD1.
- Ca âm kèm theo: ngay sau lượt của HĐ1 (thẻ ghi *1 thuận … cần 3 thuận — thiếu 2 phiếu*) chưa thực thi được. Chiếu rồi
  mới để HĐ2, HĐ3 làm tiếp.
- Thấy: *Đã thực thi: Cấp quyền quản trị viên*; tab **Quản trị viên** có dòng AD1.
- Diễn giải: `authority::grant_admin(AD1)` chạy dưới danh nghĩa tài khoản multisig của Hội đồng; không một khoá đơn lẻ nào
  cấp được quyền.
- Kiểm: `vai_tro <AD1>` → *Quản trị viên đang hoạt động: [true]*, *mặt nạ 0 = quản trị viên*, trạng thái 1, người duyệt =
  địa chỉ Hội đồng.

**1.2** Lặp lại cho **AD2**.

**1.3 Ca âm — đề xuất bị bác (tuỳ chọn, cần thêm HĐ4).** HĐ1 tạo một đề xuất bất kỳ (ví dụ cấp quyền cho một ví phụ) →
ba thành viên khác (HĐ2, HĐ3, HĐ4) **Bỏ phiếu chống** → nhãn *Đủ phiếu chống* → **Gỡ đề xuất bị từ chối**. Quyền trên
chuỗi không đổi.

**1.4 Phê duyệt IS1 (có quyền uỷ quyền).** **[Hội đồng]**, mẫu **Phê duyệt đơn vị cấp có quyền uỷ quyền**: **Địa chỉ ví
đơn vị** = IS1; **Tên đơn vị** "Trường Đại học Công nghệ"; **Mã đơn vị (tuỳ chọn)** "UET"; **Loại văn bằng được cấp** tích
*Bằng cử nhân, Bằng thạc sĩ, Bảng điểm, Chứng chỉ ngắn hạn* (ô uỷ quyền luôn bật); **Hết hạn** để trống.
- Thấy: HĐ2/HĐ3 thấy trên thẻ *Tên đơn vị trong chứng thư*, *Mã đơn vị trong chứng thư* để đối chiếu trước khi bỏ phiếu
  (lệch thì hiện *Chứng thư không khớp đề xuất*).
- Diễn giải: trình duyệt của HĐ1 lập **chứng thư uỷ quyền** (người cấp ghi là địa chỉ Hội đồng, chữ ký bằng khoá ví thành
  viên), ghim IPFS; đề xuất là `authority::approve_issuer(IS1, mặt nạ 59, CID, băm, hạn 0)`. 59 = 1 + 2 + 8 + 16 + 32.
- Kiểm: `vai_tro <IS1>` → *Đơn vị cấp đang hoạt động [true]*, *Được uỷ quyền tiếp [true]*, mặt nạ 59, hạn *không hạn*,
  người duyệt = Hội đồng, CID chứng thư `bafkrei…`. Xem chứng thư: `curl -s $API/approvals/<CID chứng thư> | jq`.

**1.5 [AD1 / IS1] cập nhật hồ sơ DID.** Ví AD1 (rồi IS1) → **Tài khoản**: *Quyền trên chuỗi* có *Quản trị viên đang
hoạt động* (IS1: *Đơn vị cấp bằng đang hoạt động*, *Được uỷ quyền lại*). Khung **Cập nhật hồ sơ DID** (*Bạn vừa được cấp
quyền … bởi …*) → **Tên** "Ban Đào tạo ĐHQGHN", **Mã (nếu có)** "BDT" (IS1: tên/mã điền sẵn từ chứng thư) → **Cập nhật
hồ sơ DID**.
- Thấy: *Đã cập nhật hồ sơ DID*; thẻ DID có khối **Hồ sơ DID**: *Tên*, *Mã*, *Vai trò*, *Được cấp bởi*, *Thời điểm cấp*,
  *Phiên bản quyền* — mỗi hàng đối chiếu chuỗi có nhãn **Khớp chuỗi**.
- Diễn giải: tài liệu DID mới (thêm khối `vnu:profile`) → **CID mới**, **băm mới**, `did_registry::update_did_document`.
- Kiểm: `did <AD1>` → **Phiên bản: 2**, CID khác CID ở D.4 X3, vẫn `KHỚP`. `tai_lieu_did <CID mới>` thấy khối
  `vnu:profile`. Đây là chỗ **chiếu CID**: hai phiên bản tài liệu, hai CID, chuỗi trỏ về bản mới nhất.

> Điểm nói: chỉ Hội đồng giao được bit uỷ quyền. Ở pha 2, ví AD1 thấy ô uỷ quyền bị khoá kèm *(chỉ Hội đồng)*.

### Pha 2 — Admin phê duyệt đơn vị thường (P1, ví AD1)

**2.1 Đọc tình trạng từ chuỗi.** `/admin` → **Tổng quan**: thẻ *Đơn vị cấp bằng đang hoạt động* (dòng nhỏ: từng được
phê duyệt, bao nhiêu thu hồi/hết hạn/mất quyền…) và *DID đang hoạt động* (tổng, bị khoá, thu hồi). Khung **Cần xử lý**
liệt kê *đơn vị sắp hết hạn uỷ quyền (≤ 30 ngày)*, *đơn vị đang tạm ngưng*, *đơn vị mất quyền theo đơn vị uỷ quyền* (mỗi
dòng là liên kết mở tab **Đơn vị cấp bằng**), hoặc *Không có việc cần xử lý.* Bên dưới là các biểu đồ số liệu theo chỉ mục
dịch vụ. Rồi **Đơn vị cấp bằng** → tab con **Danh sách đơn vị**: bộ lọc *Đang hoạt động · Tạm ngưng · Hết hạn · Mất quyền
theo đơn vị uỷ quyền · DID bị khoá hoặc thu hồi · Đã thu hồi · Tất cả* (mỗi nút kèm số đếm).
- Thấy: IS1 *Đang hoạt động*, *Loại văn bằng* đủ 5 loại, *Người cấp quyền* = Hội đồng.
- Kiểm: số trên thẻ = `so_lieu` (*Đơn vị cấp đang hoạt động*). Đệm đọc chuỗi 60 giây ở trang chủ, 5 giây ở trang quản trị.

**2.2 Phê duyệt IS3.** Tab con **Phê duyệt mới**: **Địa chỉ ví đơn vị** IS3; **Tên đơn vị** "Trung tâm Ngoại ngữ"; **Mã
đơn vị (tuỳ chọn)** "TTNN"; **Loại văn bằng được cấp** tích *Bảng điểm, Chứng chỉ ngắn hạn*; **Hạn uỷ quyền (để trống nếu
không hết hạn)** = 30 ngày tới → **Ký và phê duyệt** → *Đã phê duyệt đơn vị cấp bằng*.
- Kiểm: `vai_tro <IS3>` → mặt nạ 24 (*Bảng điểm, Chứng chỉ ngắn hạn*), hạn = ngày đã chọn, người duyệt = AD1,
  *Được uỷ quyền tiếp [false]*.
- Vì hạn ≤ 30 ngày: **Tổng quan** → *Cần xử lý* hiện *1 đơn vị sắp hết hạn uỷ quyền (≤ 30 ngày)*; ví IS3 mở `/issuer` →
  **Văn bằng đã cấp** thấy cảnh báo *Uỷ quyền cấp bằng của bạn hết hạn ngày …* — *Liên hệ quản trị viên để gia hạn trước
  khi uỷ quyền hết hiệu lực.*

**2.3 Ca âm.** Phê duyệt chính **AD2** làm đơn vị cấp → chuỗi từ chối: *Một địa chỉ không được vừa là admin vừa là đơn vị
cấp bằng… (mã lỗi 1016)*; quyền không đổi.

**2.4 Gia hạn IS3.** Danh sách đơn vị → dòng Trung tâm Ngoại ngữ → **Gia hạn** → **Hạn mới (giờ địa phương)** = 60 ngày
tới → **Ký và gia hạn** → *Đã gia hạn đơn vị cấp bằng*.
- Kiểm: `giao_dich` → `authority::renew_issuer`; `vai_tro <IS3>` → hạn mới; mặt nạ và trạng thái giữ nguyên. Dòng *sắp
  hết hạn* ở *Cần xử lý* biến mất (hạn > 30 ngày); IS3 thấy *Uỷ quyền cấp bằng có hiệu lực đến ngày …*.

**2.5 [IS3]** cập nhật hồ sơ DID như 1.5 (tên/mã điền sẵn từ chứng thư) → `did <IS3>` phiên bản 2.

### Pha 3 — Uỷ quyền hai cấp (P2, ví IS1)

**3.1 IS1 uỷ quyền cho IS2.** `/issuer` → tab **Uỷ quyền** → *Uỷ quyền cho đơn vị khác* (thấy *Phạm vi được giao* và
*Hạn của bạn*): **Địa chỉ ví đơn vị được uỷ quyền (đã đăng ký DID, chưa từng là đơn vị cấp bằng)** = IS2; **Hạn (để trống
= vĩnh viễn)** trống; **Tên đơn vị** "Khoa Công nghệ thông tin"; **Mã đơn vị (tuỳ chọn)** "FIT"; *Loại văn bằng được
giao* = *Chứng chỉ ngắn hạn* (giấy chứng nhận khoá ngắn hạn, NCKH) → **Ký và uỷ quyền** → *Đã uỷ quyền*; bảng *Đơn vị
được uỷ quyền do bạn cấp* có IS2.
- Diễn giải: cũng là `approve_issuer`, nhưng **người gửi là IS1**; hợp đồng kiểm IS1 có bit 32, phạm vi con ⊆ cha, hạn
  con ≤ cha, và **không cho giao bit 32** ⇒ chuỗi dừng ở 2 cấp.
- Kiểm: `vai_tro <IS2>` → mặt nạ 16, người duyệt = IS1, *Đơn vị cha* = IS1, *Được uỷ quyền tiếp [false]*.

**3.2 [IS2, P3]** **Tài khoản** → *Được uỷ quyền lại*; cập nhật hồ sơ DID; `/issuer` không có tab **Uỷ quyền**; ô
*Loại văn bằng (cả lô)* **chỉ còn Chứng chỉ ngắn hạn** (mặt nạ đọc từ chuỗi). Ô *Năm tốt nghiệp* phải đúng 4 chữ số.

### Pha 4 — Cấp văn bằng theo lô (P2 IS1, P3 IS2/IS3)

Người học gửi **địa chỉ** và **DID** (`did:vnu:0x…`, chép ở Tài khoản) cho đơn vị cấp.

**4.1 [IS1] Lô 3 bằng cử nhân.** **Cấp văn bằng mới** → *Lô văn bằng mới* → **Loại văn bằng (cả lô)** = *Bằng cử nhân*;
**Hạn dùng (để trống = vĩnh viễn)** trống. *Người nhận 1* = HV1: **Địa chỉ ví người nhận**, **DID người nhận**, **Họ và
tên**, **Ngày sinh**, **Mã sinh viên**, **Ngành**, **Khoa hoặc trường**, **Năm tốt nghiệp**, **Xếp loại** (bảng A.2).
**Thêm người nhận** → HV2 (**Ngành gõ sai "Cơ khí"**) → **Thêm người nhận** → HV3. Bộ đếm *3 / 1024 văn bằng trong lô* →
**Ký và cấp 3 văn bằng**. (Lô lớn thì nhập từ tệp Excel/CSV.)
- Thấy: tiến trình *Đã cấp lô văn bằng*, khung xanh **Đã cấp 3 văn bằng** với **Gốc Merkle của lô: 0x…** và *Giao dịch
  neo: xem trên explorer*. Chép gốc Merkle vào `chung/giao-dich.tsv` (cũng xem lại được ở **Văn bằng đã cấp** → **Theo lô**).
- Diễn giải: với từng người nhận, trình duyệt dựng văn bằng W3C, ký Ed25519 (Data Integrity), gán **chỉ số trạng thái
  trong một dải liên tục** của đơn vị, mã hoá nội dung cho **người học + đơn vị cấp** (AES-256-GCM, khoá gói X25519) và gửi
  vào **hộp thư mù**. Mỗi văn bằng thành một **lá** = SHA3(0x00 ‖ băm nội dung); 3 lá → **một gốc Merkle**; chỉ gốc + loại
  + chỉ số đầu + số lượng lên chuỗi qua `vc_anchor::anchor_batch` (tối đa 1024 một lô). **Chuỗi không có tên, ngành, người
  nhận.**
- Kiểm: `giao_dich <mã>` → `ham …::vc_anchor::anchor_batch`, tham số chỉ gồm gốc 32 byte, loại `1`, chỉ số đầu, số lượng
  `3` (không có chữ nào của nội dung). `goc <gốc>` → *tồn tại true · người neo IS1 · loại 1 · số văn bằng 3 · thu hồi cả lô
  false* và dải chỉ số. `danh_sach_tt <IS1>` → đã cấp 3. Tab **Văn bằng đã cấp**: năm ô *Còn hiệu lực · Tạm ngưng · Hết hạn
  · Đã thu hồi · Tổng đã cấp* (*Tổng đã cấp* +3), dòng *Người học chưa nhận: 3* (phong bì chưa ai nhận). Ô **Cách xem văn
  bằng đã cấp**: **Từng văn bằng** hoặc **Theo lô**.
- **Theo lô**: dòng lô vừa cấp: *3 · 3 hiệu lực*. **Xem** mở danh sách *Chỉ số trạng thái · Người nhận · Ngày cấp · Trạng
  thái* của lô; **Đóng** để thu lại. Tình trạng lô đọc từ chuỗi, không tin CSDL.

**4.2 Ca âm (trước khi ký 4.1).** Bỏ trống *Ngành* → dòng *Dòng 1: Còn trường bắt buộc chưa điền*, nút ký tắt. Dán DID
của HV2 vào dòng HV1 → *DID người nhận phải kết thúc bằng địa chỉ ví người nhận*. Gõ địa chỉ chính IS1 → *người nhận
không được là chính ví đang ký…*. Không có giao dịch.

**4.3 [IS2] Lô 2 chứng chỉ.** *Chứng chỉ ngắn hạn* → HV1, HV2: **Tên chứng chỉ** "Lập trình Python", **Kết quả** "Đạt" →
**Ký và cấp 2 văn bằng**. Kiểm: `giao_dich` người gửi = IS2, loại 16; `danh_sach_tt <IS2>` → đã cấp 2; ghi gốc.

**4.4 Ca âm.** Ở IS2 chiếu ô *Loại văn bằng (cả lô)*: không có loại ngoài phạm vi để chọn; hợp đồng cũng kiểm mặt nạ khi
neo.

**4.5 [IS3] Lô 2 bảng điểm.** *Bảng điểm* → HV2, HV3: **Mã sinh viên**, **Điểm trung bình (GPA)** "3.42", **Tổng số tín
chỉ** "136", **Học phần** (mỗi dòng `tên; tín chỉ; điểm`, ví dụ `Giải tích 1; 4; 8.5`) → **Ký và cấp 2 văn bằng**. Ghi
**gốc Merkle lô IS3** (dùng ở 8.7–8.8). Kiểm: `goc <gốc>` → loại 8, số văn bằng 2.

**4.6 [IS1] Bảng điểm có hạn.** *Bảng điểm* cho HV1, **Hạn dùng** = **bây giờ + 20 phút** → ký. Tab *Văn bằng đã cấp*:
văn bằng có ngày hết hạn. Diễn giải: hạn nằm trong nội dung đã ký (`validUntil`); hết hạn không cần giao dịch.

### Pha 5 — Người học nhận qua hộp thư mù (P4 HV1, P5 HV2/HV3)

**5.1 [HV1]** `/holder` → khối **Hộp thư nhận văn bằng** → **Kiểm tra hộp thư ngay** → *Có 4 văn bằng mới đang chờ bạn
nhận.* Khối **Văn bằng chờ nhận (4)**, mỗi thẻ có: tên văn bằng; *Tên đã đối chiếu chứng thư phê duyệt trên chuỗi*;
*Đơn vị cấp did:vnu:…*; *Gửi tới ngày …*; nội dung (*Họ và tên, Ngày sinh, Mã sinh viên, Ngành…*); ba dòng **Đúng đơn
vị cấp / Toàn vẹn / Hiệu lực** = *Đạt*; *Thuộc lô (gốc Merkle)*; *Lô trên chuỗi: 3 văn bằng, neo lúc …*; huy hiệu *Hợp
lệ*. Bấm **Nhận vào két** → khung *Lưu văn bằng này vào két?* → **Xác nhận lưu** (hoặc **Nhận tất cả văn bằng đạt kiểm
tra (4)** → **Xác nhận lưu 4 văn bằng**).
- Diễn giải: máy chủ không biết phong bì nào của ai — mỗi phong bì gắn **thẻ mù** chỉ ví nhận tính được (HKDF trên X25519).
  Trình duyệt tải các phong bì của tháng, tự nhận ra phong bì của mình, giải mã, **tự kiểm ba nhóm với chuỗi** rồi mới cho
  nhận. Nhận xong, máy chủ xoá phong bì sau 30 ngày (trừ khi bật giữ hộ).
- Kiểm: thẻ số liệu *Còn hiệu lực (trang này)* = 4, *Tổng văn bằng* = 4. Ở IS1, dòng *Người học chưa nhận* giảm theo
  số văn bằng HV1 vừa nhận (máy chủ chỉ biết phong bì đã được nhận, không biết ai nhận). Mỗi thẻ két có **Hoa văn đối chiếu**; mở
  **Chi tiết kỹ thuật** → *Chỉ số trạng thái*, *Gốc Merkle*, *Giao dịch neo gốc* (liên kết explorer) — trùng gốc đã ghi ở
  4.1/4.3/4.6, chỉ số nằm trong dải của lô; `trang_thai <IS1> <chỉ số>` → đã cấp *true* · thu hồi *false* · tạm ngưng
  *false*.

**5.2 [HV2]** như trên → 3 văn bằng (cử nhân sai ngành, chứng chỉ, bảng điểm IS3).
**5.3 [HV3]** như trên → 2 văn bằng (cử nhân, bảng điểm IS3).

**5.4 [HV1] Sao lưu két.** **Tài khoản** → *Sao lưu văn bằng* → dòng *4 văn bằng trong két trên thiết bị này.* →
**Tải tệp sao lưu văn bằng (.vnuvault)** → *Đã tải tệp sao lưu văn bằng…* → chuyển tệp vào `~/flow-demo-aptos/HV1/ket/`.
(Nút này mờ khi két trống. Ở trang **Văn bằng của tôi** khối *Két văn bằng trên thiết bị* cũng có **Tải tệp sao lưu văn
bằng** và **Nhập tệp sao lưu**.)

**5.5 Đối chiếu hoa văn.** Hoa văn của cùng một văn bằng giống nhau ở két HV1, ở trang xác minh (pha 7) — hoa văn sinh
từ mã văn bằng.

### Pha 6 — Tạo liên kết chia sẻ (làm hết TRƯỚC khi đổi trạng thái)

Ở `/holder`: tích ô chọn trên thẻ văn bằng → khung **Chia sẻ** → **chọn thuộc tính muốn tiết lộ** (mặc định không lộ
thuộc tính nào; để demo thì tích họ tên và các trường muốn chiếu) → **Thời hạn** (*15 phút / 1 giờ / 1 ngày / 7 ngày*) →
ô *Dành cho (DID hoặc tên bên xác minh, tuỳ chọn)* để trống → **Tạo liên kết chia sẻ** → *Liên kết đã sẵn sàng*: QR,
**Sao chép liên kết**, **Tải mã QR**. Dán liên kết vào `~/flow-demo-aptos/chung/lien-ket.md`, QR vào `chung/qr/`.

| Liên kết | Ai tạo | Gồm | Thời hạn | Dùng ở |
|---|---|---|---|---|
| **L1** | HV1 | Cử nhân (IS1) + Chứng chỉ (IS2) | 1 ngày | 7.1, 8.1–8.3, 9.1, 10.2 |
| **L2** | HV1 | Bảng điểm có hạn 20 phút (IS1) | 1 ngày | 7.2, 8.9 |
| **L3** | HV2 | Cả 3 văn bằng | 1 ngày | 7.3, pha 8, 10.4 |
| **L4** | HV3 | Cử nhân (IS1) | 1 ngày | 10.7 |
| **L5** | HV1 | Cử nhân | 15 phút | 7.4 |

- Diễn giải: trình duyệt ký một **bản trình bày** bằng khoá của người học, mã hoá bằng một khoá ngẫu nhiên, gửi bản mã lên
  máy chủ (giữ tới hết hạn). Khoá giải mã nằm sau `#k=` — **trình duyệt không gửi phần sau `#` lên máy chủ**. Thuộc tính
  không chọn thì bên xác minh chỉ thấy mã băm có muối.
- Kiểm: khối **Liên kết đã chia sẻ**: cột *Mã, Hết hạn, Lượt xem, Trạng thái* (*Đang hoạt động*).

### Pha 7 — Xác minh lần đầu (P6 ẩn danh)

**7.1 Mở L1** (dán vào `/verify` → **Xác minh**, hoặc quét QR, hoặc dán vào ô trang chủ). Dòng xem trước *Liên kết còn
hạn đến …, chứa 2 văn bằng.*
- Thấy: **2 văn bằng đều thật**. Mỗi văn bằng: huy hiệu **Hợp lệ**; *Đơn vị cấp: Trường Đại học Công nghệ · mã UET* (thẻ
  chứng chỉ: *Khoa Công nghệ thông tin · mã FIT*); *Lô: 0x… · 3 văn bằng trong lô trên chuỗi*; ba dòng *Toàn vẹn: Đạt ·
  Đơn vị cấp: Đạt · Hiệu lực: Còn hiệu lực*; các hàng nội dung đã tiết lộ. Mục **Người xuất trình**: *DID*, *Chữ ký và
  khoá: Đạt*, *DID còn hoạt động: Đạt*. Có nút đổi ngôn ngữ **English** / **Tiếng Việt**.
- Bung **Xem chi tiết phép kiểm** (đọc từng phép, mục F.5): *Văn bằng khớp gốc Merkle*; *Chữ ký của đơn vị cấp*; *Gốc
  Merkle do đơn vị cấp neo trên chuỗi* (*Người neo (theo chuỗi)*, *Thời điểm neo*); *Loại văn bằng khớp loại đã neo*; *Đơn
  vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo*; *Gốc Merkle chưa bị thu hồi*; *Gốc Merkle không bị tạm ngưng*; *Chỉ
  số trạng thái hợp lệ*; *Văn bằng chưa bị thu hồi*; *Văn bằng không bị tạm ngưng*; *Văn bằng trong thời hạn hiệu lực*;
  *Văn bằng cấp cho đúng người giữ*; hai phép **(tham khảo)**: *Đơn vị cấp còn được tin cậy*, *Tên đơn vị cấp đã được phê
  duyệt*.
- Kiểm chéo bằng lệnh: *Người neo* và *Thời điểm neo* = `goc <gốc>`; *Chỉ số trạng thái* nằm trong dải của lô;
  `trang_thai <IS1> <chỉ số>` = không thu hồi, không tạm ngưng.

**7.2 Mở L2** (trước hạn) → **Văn bằng thật**; *Văn bằng trong thời hạn hiệu lực* Đạt.
**7.3 Mở L3** → **3 văn bằng đều thật**.
**7.4 [HV1]** *Liên kết đã chia sẻ* → L5 → **Thu hồi liên kết** → trạng thái *Đã thu hồi*. P6 mở lại L5 → **Xác minh thất
bại** — *Liên kết đã hết hạn hoặc đã bị người giữ văn bằng thu hồi; nội dung đã bị xoá khỏi máy chủ.* Diễn giải: chỉ
đường chia sẻ bị đóng; văn bằng vẫn còn hiệu lực trên chuỗi (L1 vẫn Hợp lệ).

### Pha 8 — Vòng đời văn bằng

Sau mỗi bước, P6 bấm **Xác minh** lại liên kết ghi trong cột kỳ vọng. Mã văn bằng (`urn:uuid:…`) lấy ở hộp **Đổi trạng
thái** của IS1 hoặc ở L1/L3 → *Chi tiết* của phép *Văn bằng khớp gốc Merkle*. Ô lý do ở mọi thao tác đổi trạng thái là
**danh sách chọn** (*Khác, Lộ khoá, Sai dữ liệu, Chủ văn bằng yêu cầu, Gian lận, Cấp lại, Hết hạn, Quyết định quản trị,
Lệnh pháp lý*): chuỗi chỉ ghi mã số, không ghi văn bản tự do.

**8.1 [IS1] Tạm ngưng cử nhân của HV1.** **Văn bằng đã cấp** → dòng cử nhân HV1 → **Đổi trạng thái** → **Lý do** *Quyết
định quản trị* → **Ký và tạm ngưng** → *Đã tạm ngưng văn bằng*.
- L1: **Không xác minh được**; thẻ cử nhân **Đang bị tạm ngưng** (*Hiệu lực: Không đạt*), thẻ chứng chỉ vẫn **Hợp lệ**.
- Diễn giải: `status_list::suspend_one` bật **bit tạm ngưng** tại đúng chỉ số; mã lý do ghi lên chuỗi và nhật ký.
- IS1 → **Theo lô**: lô cử nhân đổi thành *2 hiệu lực · 1 tạm ngưng*; ô *Tạm ngưng* = 1.
- Kiểm: `trang_thai <IS1> <chỉ số>` → *tạm ngưng true*; `danh_sach_tt <IS1>` → tạm ngưng 1;
  `curl -s $API/status/<IS1>/suspension | jq .credentialSubject` (danh sách trạng thái chuẩn W3C).

**8.2 Ca âm.** IS1 không có nút kích hoạt lại (ghi chú *Đơn vị cấp bằng không tự kích hoạt lại được…*).

**8.3 [AD1] Kích hoạt lại.** `/admin` → **Văn bằng** → **Tra văn bằng** → ô *Mã văn bằng* → tra → **Lý do** → **Ký và
kích hoạt lại** → *Đã kích hoạt lại văn bằng*. L1 trở lại **2 văn bằng đều thật**. Kiểm: `status_list::reinstate_one`; tạm
ngưng = 0. Điểm nói: admin chỉ tạm ngưng và kích hoạt lại, không thu hồi văn bằng của đơn vị (màn hình ghi việc đó phải
trình Hội đồng).

**8.4 [IS1] Cấp lại cử nhân sai ngành của HV2.** Dòng cử nhân HV2 → **Cấp lại** (nội dung điền sẵn từ bản cũ) → sửa
**Ngành** "Khoa học máy tính"; giữ ví cũ → **Ký và cấp lại** → *Đã cấp lại văn bằng*.
- L3: thẻ cử nhân cũ **Đã bị thu hồi** (lý do *Cấp lại*).
- Diễn giải: `vc_anchor::reissue` — **một giao dịch** vừa thu hồi chỉ số cũ vừa neo lô mới (1 văn bằng).
- Kiểm: `giao_dich` → `reissue`; `danh_sach_tt <IS1>` → đã cấp +1, thu hồi +1; AD1 tra mã cũ → hàng *Đã được thay bằng*
  mã mới; tra mã mới → *Thay cho văn bằng* mã cũ; `van_bang <mã mới>` → gốc mới, *số văn bằng 1*.

**8.5 [HV2]** **Kiểm tra hộp thư ngay** → nhận cử nhân mới (ngành đúng); bản cũ trong két hiện *Đã thu hồi*.

**8.6 [IS1 – đơn vị cha] Thu hồi chứng chỉ của HV2 do IS2 cấp.** Tab **Uỷ quyền** → khung *Xem xét văn bằng của đơn vị cấp
dưới* → **Địa chỉ đơn vị cấp bằng** = IS2 → **Mở danh sách** → tích đúng dòng có *Chỉ số* = chỉ số chứng chỉ của HV2
(HV2 xem ở *Chi tiết kỹ thuật*) → **Lý do** *Gian lận* → **Ký và thu hồi 1 văn bằng** → *Đã đổi 1, bỏ qua 0…*.
- L3: thẻ chứng chỉ **Đã bị thu hồi**. Kiểm: người gửi = IS1, tham số đơn vị = IS2; `danh_sach_tt <IS2>` → thu hồi 1.

**8.7 [AD1] Tạm ngưng cả lô IS3.** **Văn bằng** → khung **Các lô của một đơn vị** → **Địa chỉ đơn vị cấp bằng** = IS3 →
**Xem các lô** → dòng lô bảng điểm → **Thao tác cả lô** → khối *Cả lô văn bằng* → **Lý do** → **Ký và tạm ngưng cả lô** →
*Đã tạm ngưng cả lô*.
- Thấy: khối lô có nhãn *Đang tạm ngưng*. L3: thẻ bảng điểm **Lô đang tạm ngưng**, phép *Gốc Merkle không bị tạm ngưng*
  Không đạt; bảng điểm của HV3 cũng bị (cùng lô).
- Diễn giải: **một giao dịch** `root_hold::suspend_root` giữ cả gốc Merkle, không phải đổi bit từng văn bằng.
- **Mở lại:** cùng khối → **Ký và mở lại lô** → *Đã mở lại lô* → L3 bảng điểm **Hợp lệ**.

**8.7b [AD1] Tạm ngưng và kích hoạt lại nhiều văn bằng một lần.** Cùng dòng lô → **Mở trong bảng xem xét** → khung **Xem
xét văn bằng của một đơn vị** điền sẵn đơn vị IS3 và ô **Gốc Merkle của lô (tuỳ chọn, để trống = mọi văn bằng của đơn
vị)** → tích 2 văn bằng → **Lý do** → **Ký và tạm ngưng 2 văn bằng**; sau đó **Chọn các văn bằng đang tạm ngưng** → **Ký
và kích hoạt lại 2 văn bằng**. Đơn vị cấp không thấy nút kích hoạt lại. Kiểm: `giao_dich` → `status_list::suspend_many`
rồi `reinstate_many`; `danh_sach_tt <IS3>` → tạm ngưng 0. Cuối bước **Ký và tạm ngưng cả lô** lần nữa để 8.8 có trạng thái
"tạm ngưng → thu hồi".

**8.8 [Hội đồng] Thu hồi cả lô.** AD1 chiếu khối *Cả lô văn bằng*: không có nút thu hồi, chỉ có ghi chú trình Hội đồng.
Rồi làm quy trình Hội đồng, mẫu **Thu hồi cả lô văn bằng**: **Gốc Merkle của lô** = gốc IS3, chọn lý do; lúc **Thực thi**
có thể điền ô *Mã văn bằng (tuỳ chọn, để cập nhật chỉ mục sau khi thực thi)* bằng một mã của lô. L3: thẻ bảng điểm **Đã bị
thu hồi** — phép *Gốc Merkle chưa bị thu hồi* Không đạt.
- Kiểm: hàm `vc_anchor::revoke_root`; `goc <gốc IS3>` → *thu hồi cả lô: true*, có thời điểm; `danh_sach_tt <IS3>` → thu hồi
  2.

**8.9** Sau 20 phút từ 4.6: P6 mở **L2** → **Không xác minh được**; thẻ **Đã hết hạn** — *Văn bằng trong thời hạn hiệu
lực* Không đạt. Không có giao dịch nào: hạn kiểm theo `validUntil` trong nội dung đã ký.

### Pha 9 — Quản lý đơn vị cấp

**9.1 [IS1] Tạm ngưng uỷ quyền IS2.** Tab **Uỷ quyền** → chọn **Lý do** → dòng IS2 → **Tạm ngưng uỷ quyền** → *Đã tạm
ngưng uỷ quyền*. L1 vẫn **2 văn bằng đều thật**, nhưng thẻ chứng chỉ có dòng *Tham khảo: Đơn vị cấp còn được tin cậy (cần
lưu ý)* — *Không ảnh hưởng kết luận chính*. Kiểm: `vai_tro <IS2>` → trạng thái 3 (tạm ngưng), *Đơn vị cấp đang hoạt động
[false]*. AD1 → **Tổng quan** → *Cần xử lý*: *1 đơn vị đang tạm ngưng* (bấm → tab **Đơn vị cấp bằng**, chọn bộ lọc *Tạm
ngưng*).

**9.2 [IS2]** thử cấp văn bằng mới → trang cảnh báo *Ví này chưa có quyền cấp bằng trên chuỗi*, không ký được.

**9.3 [AD1]** **Đơn vị cấp bằng** → bộ lọc *Tạm ngưng* (hoặc bấm dòng ở *Cần xử lý*) thấy Khoa CNTT → **Đổi trạng thái** → **Lý do** → **Ký và kích hoạt
lại** → *Đã kích hoạt lại đơn vị*. Cảnh báo ở L1 mất; dòng ở *Cần xử lý* mất. Kiểm: `vai_tro <IS2>` trạng thái 1.

**9.4 [AD1]** Trung tâm Ngoại ngữ → **Đổi trạng thái** → **Ký và tạm ngưng** → rồi **Ký và kích hoạt lại**. Ngay dưới hộp
này là khung *Cửa sổ bất tín nhiệm* và *Liên kết đơn vị kế nhiệm*: chỉ giới thiệu, không ký (cửa sổ chỉ Hội đồng đóng
được).

**9.5 [AD1]** Trung tâm Ngoại ngữ → **Đổi trạng thái** → **Ký và thu hồi quyền** → *Đã thu hồi quyền đơn vị*. IS3 tải lại
→ thanh bên mất **Đơn vị cấp bằng**. Danh sách đơn vị → lọc *Đã thu hồi* thấy IS3 kèm *Lý do*. Văn bằng
IS3 đã cấp **vẫn còn hiệu lực** cho tới khi được xem xét: **Văn bằng** → **Xem xét văn bằng của một đơn vị** — ở đây không
làm vì lô IS3 đã bị thu hồi ở 8.8. Kiểm: `vai_tro <IS3>` → trạng thái 2, *Đơn vị cấp đang hoạt động [false]*; `so_lieu` →
đơn vị cấp đang hoạt động −1.

### Pha 10 — Danh tính: hồ sơ DID, khoá khẩn cấp, kiểm duyệt, mất khoá

**10.1 Tra tài liệu DID.** **[AD1]** **Danh tính** → tab con **Tra cứu** → *Tra cứu tài liệu DID* → **DID** = DID của
IS1 → **Tra cứu** → *Trạng thái, Phiên bản, Mã nội dung tài liệu (CID), Toàn vẹn nội dung: Khớp bản neo, Nguồn: Chuỗi*
+ khối *Hồ sơ DID*. Song song chạy `did <IS1>` để thấy cùng CID, cùng băm, `KHỚP`.

**10.2 [HV1] Khoá khẩn cấp.** **Tài khoản** → **Khoá khẩn cấp** → đọc *Hệ quả của việc khoá* → **Ký và khoá DID của tôi**
→ *Đã khoá DID*. P6 mở **L1** → **Không xác minh được** — *DID người trình bày còn hoạt động* Không đạt. Kiểm:
`did <HV1>` → trạng thái 2; `view did_registry::has_active_did '"<HV1>"'` → `[false]`.

**10.3 [HV1]** **Ký và mở khoá DID** → L1 trở lại **2 văn bằng đều thật**.

**10.4 [AD1] Kiểm duyệt DID HV2.** **Danh tính** → **Kiểm duyệt DID** → **Địa chỉ ví** HV2 → **Tra DID** → *DID, Trạng
thái* → **Lý do** *Lộ khoá* → **Ký và khoá DID**. L3 trượt phép DID người trình bày. Rồi **Ký và mở khoá DID**. Diễn giải:
admin khoá đè — người học không tự mở được (*Quản trị viên đã khoá DID này, chỉ quản trị viên mở được*).

**10.5 Ca âm.** AD1 khoá DID của AD2 → bị chặn.

**10.6 Mất khoá.** **[AD1]** khoá DID của HV3 (chọn lý do *Lộ khoá*). Kiểm: `did <HV3>` trạng thái 2.
**10.7** P6 mở **L4** → **Không xác minh được** (DID người trình bày).

**10.8 [AD1] Ghi nhận chuyển ví.** **Danh tính** → **Chuyển ví** → **Ví cũ** HV3, **Ví mới** HV3b, **Hồ sơ xác minh
(ghi vào nhật ký)** "Đối chiếu CCCD tại phòng đào tạo ngày …" → **Ghi nhận chuyển ví** → *Đã ghi nhận: Ví cũ … chuyển
sang ví mới …*. Không có giao dịch chuỗi; nhật ký kiểm toán có hàng mới.

**10.9 [IS1]** cử nhân của HV3 → **Cấp lại** → cảnh báo *Người học đã chuyển sang ví mới* → **Cấp sang ví mới** (địa chỉ,
DID điền HV3b) → **Ký và cấp lại**. Kiểm: `reissue` với người nhận mới; `danh_sach_tt <IS1>` đã cấp +1, thu hồi +1.

**10.10 [HV3b]** **Kiểm tra hộp thư ngay** → nhận → chia sẻ 1 ngày → P6 xác minh → **Văn bằng thật**, *Văn bằng cấp cho
đúng người giữ*: DID chủ thể = DID người trình bày = HV3b.

**10.11 (Tuỳ chọn, vĩnh viễn)** Thu hồi DID của HV3 (ví cũ). AD1 ở **Kiểm duyệt DID** chỉ thấy ghi chú trình Hội đồng.
**[Hội đồng]**, mẫu **Thu hồi DID**: **Địa chỉ chủ DID** = HV3, chọn lý do → `did <HV3>` trạng thái 3.

### Pha 11 — Khôi phục trên thiết bị mới

**11.1** Hồ sơ trình duyệt mới → `/wallet` → **Khôi phục ví** → **Bằng 12 từ** → ô *Cụm từ khôi phục…* (dòng trạng thái
*Cụm từ hợp lệ*) → **Kiểm tra cụm từ** → *Tìm thấy tài khoản đã ghi danh — Địa chỉ … (vai trò)*.
**11.2** **Mật khẩu cho máy này** + nhập lại → **Khôi phục và đăng nhập** → cùng địa chỉ, cùng DID, cùng hoa văn.
**11.3** `/holder` → két **trống** (két nằm trong trình duyệt máy cũ; máy chủ không có bản đọc được).
**11.4 Cách 1** — khối *Két văn bằng trên thiết bị* → **Nhập tệp sao lưu** → tệp `ket/HV1-….vnuvault` → *Đã nhập 4 văn
bằng, từ chối 0.* Hoa văn khớp bản cũ.
**11.4b Cách 2** — **Kiểm tra hộp thư ngay** (ví khôi phục quét từ mốc tháng công khai) → văn bằng quay lại *Văn bằng chờ
nhận* → nhận. Được khi phong bì còn trên máy chủ: 30 ngày sau lần nhận đầu, hoặc vô thời hạn nếu đã bật *Cho máy chủ giữ
hộ bản mã (dự phòng mất máy)*.
**11.4c Cách 3** — quá hạn, không sao lưu, không giữ hộ: nhờ đơn vị cấp **Cấp lại** (đơn vị cấp cũng là người nhận của
phong bì nên giải mã được nội dung cũ).
**11.5 Cách 4** — **Khôi phục ví** → **Từ tệp sao lưu** → tệp `khoa/HV1-….json` → *Đã nạp ví "…". Chuyển sang tab Mở ví
để đăng nhập.* → **Mở ví** bằng mật khẩu cũ.
**11.6 Ca âm** — gõ sai một từ: *…mã kiểm tra không khớp, xem lại chính tả*; mật khẩu sai ở **Mở ví**: *Mật khẩu không đúng*.

**11.7 [IS1 ở hồ sơ mới] Khôi phục cột người nhận.** Khôi phục ví IS1 bằng 12 từ ở một hồ sơ trình duyệt khác → `/issuer`
→ **Văn bằng đã cấp**: số liệu và danh sách vẫn đủ (đọc từ dịch vụ + chuỗi), nhưng cột *Người nhận* ghi *chưa có trên thiết
bị*; khung *n văn bằng chưa có người nhận trên thiết bị này* — *Máy chủ không biết người nhận; thông tin này chỉ nằm trong
két trên thiết bị đã cấp.*
- **Khôi phục từ máy chủ** → *Khôi phục người nhận: Đã khôi phục n.* Trình duyệt tải lại phong bì của chính đơn vị (đơn
  vị cấp cũng là người nhận của phong bì), giải mã bằng khoá ví, đối chiếu băm với gốc trên chuỗi rồi ghi vào két máy này.
  Phong bì người học đã nhận quá 30 ngày (hoặc chưa nhận quá hạn lưu) thì báo *…văn bằng máy chủ không còn phong bì… — chỉ
  lấy lại được từ tệp sao lưu két*.
- **Nhập tệp sao lưu két** → chọn tệp `.vnuvault` tải ở hồ sơ cũ (Tài khoản → *Sao lưu văn bằng*) → *Đã nhập n văn bằng,
  từ chối 0.*
- Kiểm: cột *Người nhận* có địa chỉ đầy đủ; **Theo lô** → **Xem** cũng hiện người nhận.

### Pha 12 — Bên xác minh có tài khoản (P7, ví XM)

**12.1** `/verify` → dán **L1** → tích *Gửi bản trình bày lên máy chủ để lấy báo cáo tham khảo…* → **Xác minh** → kết luận
như 7.1 + mục thu gọn **Báo cáo của máy chủ (tham khảo)**; nếu lệch hiện *Kết luận khác nhau — tin kết quả của trình duyệt*.
**12.2** Xác minh **L3** → **Không xác minh được**, dòng tóm tắt dạng *1/3 văn bằng hợp lệ · …*.
**12.3** `/verifier` → **Các lần xác minh** → *Tỉ lệ hợp lệ* + bảng *Thời điểm, Người trình bày, Số văn bằng, Kết quả*
(*Hợp lệ / Không hợp lệ*). Lịch sử chỉ ghi khi ví đang mở lúc xác minh.

### Pha 13 — Kiểm toán và dọn quyền

**13.1 [AD1]** **Nhật ký và truy vết** → *Nhóm thao tác* (*Tất cả, Cấp quyền, Văn bằng, Danh tính, Chia sẻ*) → bảng
*Thời điểm, Hành động, Người thực hiện, Đối tượng* có các hàng phê duyệt, cấp, tạm ngưng/kích hoạt lại/thu hồi, chia sẻ,
DID đã làm ở trên. Bấm một dòng → *Chi tiết* (có `txHash`). **Kiểm chuỗi băm nhật ký** → *Nguyên vẹn — Đã kiểm n hàng*.
Việc do Hội đồng thực thi đối chiếu thêm bằng mã giao dịch trên explorer. (**Đối soát với chuỗi** quét TOÀN BỘ văn bằng
trong chỉ mục; công cụ bảo trì, không cần cho buổi demo.)
**13.2 [AD1]** **Danh tính** → **Tra cứu** → *Tra cứu quyền theo địa chỉ* IS1, IS2; **Danh sách DID** lọc *Bị khoá* thấy
HV3 (và *Đã thu hồi* nếu làm 10.11).
**13.3 [Hội đồng] Thu hồi quyền AD2.** HĐ1: `/council` → tab **Quản trị viên** → dòng AD2 → **Thu hồi** (mở sẵn đề xuất
*Thu hồi quyền quản trị viên*) → chọn **Lý do (ghi mã lên chuỗi)** → **Ký và tạo đề xuất**; HĐ2 bỏ phiếu, HĐ3 thực thi.
AD2 tải lại → mất **Quản trị**. Kiểm: `vai_tro <AD2>` → *Quản trị viên đang hoạt động [false]*, trạng thái 2.
**13.4** `so_lieu | tee ~/flow-demo-aptos/chung/so-lieu/sau.json` rồi so với mục G; `kiem_ca_bo` chụp số dư cuối buổi.

### Pha 14 — Tính năng thêm (có từ bản này)

Chỉ chạy khi giao diện và dịch vụ production đã có bản này.

**14.1 Yêu cầu có ngưỡng GPA, chứng minh GPA thử nghiệm (có từ bản này).**
- **[IS1]** cấp *Bảng điểm* không hạn cho HV1, GPA "3.42" (như 4.5) → **[HV1]** nhận vào két.
- **[XM]** `/verifier` → khung **Yêu cầu người học gửi văn bằng** → *Loại văn bằng* = *Bảng điểm* → **Điều kiện về giá trị
  (tuỳ chọn)** → **Thêm điều kiện** → *Trường* = *GPA từ*, ô *Thang 4* = `3,00` → **Tạo yêu cầu** → gửi liên kết cho HV1.
- **[HV1]** `/request` → **Liên kết yêu cầu** → **Mở yêu cầu** → xem *Ai đang hỏi*, *Họ muốn xem gì* → tích *Tôi đã đối
  chiếu DID ở trên với bên đang hỏi tôi.* → *Chọn văn bằng để gửi* → dòng *Chỉ chứng minh GPA từ …, không gửi điểm.* kèm
  nhãn **Thử nghiệm** → **Ký và gửi 1 văn bằng** → *Đã gửi trả lời*.
- **[XM]** mở trả lời: khung **Thử nghiệm** (*Người học gửi bằng chứng GPA từ … mà không gửi điểm, và bằng chứng đã kiểm
  đúng…*), không thấy điểm thật.
- Diễn giải: mốc 2,00 / 2,50 / 3,20 / 3,60 đơn vị cấp đã ký sẵn trong bảng điểm nên chỉ cần mở mục đó; mốc khác (ở đây
  3,00) dùng bằng chứng trên cam kết GPA và được ghi rõ là đang thử nghiệm.
- Ca âm: hỏi mốc `3,50` → HV1 thấy *GPA của bạn dưới … nên không chứng minh được mốc này; điểm không được gửi đi.*

**14.2 Xác minh hàng loạt (có từ bản này).** P6: `/verify` → tab **Nhiều liên kết** → dán mỗi dòng một liên kết (L1, L3,
L4, L5 và một dòng rác; tối đa 200), hoặc nạp tệp Excel/CSV có cột liên kết → **Xác minh tất cả** → *Đã kiểm x/y liên
kết.* → **Kết quả**, lọc theo nhóm *Đạt / Không đạt / Chưa kiểm được*. Phần chưa kiểm được: **Kiểm lại phần chưa kiểm
được**. **Xuất CSV** → cảnh báo *Tệp xuất có dữ liệu cá nhân* → **Tải xuống** hoặc **Huỷ**. Liên kết còn hạn mới mở được.

**14.3 Trang Giám sát (có từ bản này).** **[AD1]** `/admin` → **Giám sát** → chọn khoảng thời gian → ô *Nút chuỗi*, *Cơ sở
dữ liệu*, *Vòi phí*, *Lô lạ*; biểu đồ *Lưu lượng*, *Tỉ lệ lỗi*, *Thời gian phản hồi (p95)*, *Sự kiện chính theo ngày*.
Thành viên Hội đồng xem cùng số liệu ở `/council` → **Giám sát**.

**14.4 Cảnh báo lô lạ (có từ bản này).** Dịch vụ quét chuỗi định kỳ (mặc định mỗi 10 phút) tìm lô đã neo mà dịch vụ không
có. Bình thường ô *Lô lạ* ghi *Không có*. Có lô lạ thì trang quản trị và trang đơn vị cấp hiện *N lô trên chuỗi không có
trong dịch vụ*; đơn vị cấp còn có thể thấy *Có N lô không cấp từ thiết bị này. Có phải bạn không?* → **Đúng là tôi** (hay
gặp ở hồ sơ trình duyệt mới như 11.7). Không cố tạo lô lạ trên production để trình diễn.

---

## F. Kiểm chi tiết

### F.1 DID và CID (tài liệu DID)

1. **Bản ghi trên chuỗi**: `view did_registry::get_did_by_owner '"<địa chỉ>"'` → bản ghi DID (DID và CID ở dạng hex, băm,
   trạng thái, phiên bản, thời điểm, `suspended_by`). Lệnh `did` đọc và giải mã sẵn.
2. **CID**: `unhex <CID hex>` → `bafkrei…` (CIDv1, raw, sha2-256 — do IPFS tính trên tệp).
3. **Tải tài liệu**: `tai_lieu_did <CID>` (qua `$API/ipfs/<CID>`; chỉ phục vụ tài liệu DID). Đọc: `id` = `did:vnu:<địa chỉ>`,
   khoá công khai trong `verificationMethod`, khối `vnu:profile` nếu đã cập nhật hồ sơ.
4. **Băm**: `curl -s $API/ipfs/<CID> | bam_json` = SHA3-256 của JSON tất định → phải bằng băm trên chuỗi. Lệnh `did` làm
   đủ 1–4 và in `KHỚP`.
5. **Dịch vụ tự kiểm**: `curl -s $API/did/by-address/<địa chỉ> | jq` → `integrityOk: true`, `source: "chain"`.
6. **Giao diện**: thẻ DID (*Toàn vẹn nội dung: Khớp bản ghi trên chuỗi*), trang chủ tra cứu (*Nội dung khớp mã băm trên
   chuỗi*), quản trị → *Tra cứu tài liệu DID* (*Khớp bản neo*).

Phân biệt: **CID** trả lời "tệp nào trên IPFS"; **băm SHA3 trên chuỗi** trả lời "nội dung có đúng bản chủ DID đã ký
không". Sửa một ký tự của tài liệu → CID khác và băm khác.

### F.2 Quyền (vai trò)

`vai_tro <địa chỉ>` đọc `is_active_admin`, `is_active_issuer` (tính cả hạn, trạng thái và đơn vị cha), `can_delegate`,
`get_delegator` và bản ghi vai trò. Bản ghi đầy đủ có phiên bản và lý do: `view authority::get_role '"<địa chỉ>"'`. Chứng
thư uỷ quyền (tên, mã, phạm vi do người duyệt ký): `curl -s $API/approvals/<CID chứng thư> | jq`.

Số "từng cấp" tính cả vai trò đã thu hồi, nên lớn hơn số "đang hoạt động". Số đang hoạt động lấy ở `so_lieu` hoặc thẻ *…
đang hoạt động*.

### F.3 Văn bằng: cái gì ở đâu

| Ở đâu | Có gì |
|---|---|
| **Chuỗi** | Gốc Merkle của lô (`vc_anchor::get_root`: người neo, loại, chỉ số đầu, số lá, thời điểm, cờ thu hồi cả lô), tạm giữ cả lô (`root_hold`), bit thu hồi/tạm ngưng và số chỉ số đã cấp (`status_list`). **Không** có người nhận, nội dung, băm từng văn bằng |
| **Hộp thư (máy chủ)** | Phong bì **mã hoá** cho người học + đơn vị cấp, gắn thẻ mù; máy chủ không đọc được |
| **Két (trình duyệt người học)** | Văn bằng đã giải mã, kèm bằng chứng Merkle |
| **Chỉ mục (CSDL)** | Mã văn bằng → gốc, chỉ số, giao dịch neo, trạng thái (tra bằng `van_bang <urn:uuid:…>` hoặc ô trang chủ) — không có nội dung |

Mã văn bằng `urn:uuid:…` nằm trong nội dung; tra công khai: `van_bang <urn:uuid:…>` → `merkleRoot`, `anchorTxHash`,
trạng thái, rồi tự đối chiếu `goc`.

### F.4 Trạng thái một văn bằng

1. Lấy đơn vị cấp + chỉ số: két → *Chi tiết kỹ thuật* (*Chỉ số trạng thái*), hoặc hộp **Đổi trạng thái** của đơn vị cấp.
2. `trang_thai <đơn vị> <chỉ số>` → `đã cấp · thu hồi · tạm ngưng`.
3. Lô: `goc <gốc>` → *thu hồi cả lô*; tạm giữ: `view root_hold::is_root_suspended '"<gốc>"'`.
4. Hạn: trong nội dung (`validUntil`), hiện ở thẻ két và phép *Văn bằng trong thời hạn hiệu lực*.
5. Danh sách chuẩn W3C (Bitstring Status List): `curl -s $API/status/<đơn vị>/revocation | jq` (và `/suspension`).

Kết luận "còn hiệu lực" = chỉ số đã cấp **và** không thu hồi **và** không tạm ngưng **và** lô không bị thu hồi hay tạm giữ
**và** trong hạn **và** đơn vị cấp không nằm trong cửa sổ bất tín nhiệm lúc neo.

### F.5 Nội dung không bị sửa

Phép *Văn bằng khớp gốc Merkle* (trang xác minh → *Chi tiết*): bỏ `proof` và phần tiết lộ kèm theo, băm SHA3-256 nội dung
(*Mã băm nội dung*) → lá = SHA3(0x00 ‖ băm) → đi theo bằng chứng (*Số tầng bằng chứng*) lên gốc → gốc phải trùng gốc **đã
neo trên chuỗi** do **đúng đơn vị cấp** neo. Phép *Chữ ký của đơn vị cấp*: chữ ký Ed25519 trên nội dung, khoá ký phải là
khoá của đơn vị cấp tại lúc neo. Sửa một chữ trong nội dung → băm khác → lá khác → gốc khác → **Bị sửa hoặc bằng chứng
sai**. Không có API công khai trả nội dung hay bằng chứng, nên phép này chỉ làm được với liên kết chia sẻ (đúng thiết kế:
nội dung là dữ liệu cá nhân).

### F.6 Giao dịch

`giao_dich <mã>` hoặc explorer. Đọc: *thanh_cong*, *nguoi_gui* (ví đã ký; việc của Hội đồng do tài khoản multisig đứng
tên), *ham* (`<gói>::<module>::<hàm>`), *tham_so* (địa chỉ, mặt nạ, gốc, chỉ số, mã lý do), *phi_gas*.
Trang chủ → dán mã giao dịch → *Kết quả, Người gửi, Hàm được gọi*.

### F.7 Nhật ký kiểm toán

Mỗi hàng nhật ký mang băm của hàng trước (chuỗi băm). **Kiểm chuỗi băm nhật ký** tính lại toàn bộ → sửa/xoá một hàng sẽ
báo *Nhật ký bị can thiệp — …từ hàng #n*. **Đối soát với chuỗi** so trạng thái văn bằng trong CSDL với bit trên chuỗi.

---

## G. Số liệu kỳ vọng trước/sau buổi demo

Chụp `so_lieu` ở D (trước) và 13.4 (sau). Hệ thống production còn người khác dùng, nên so **mức tăng**, không so số tuyệt đối.

| Chỉ số (`so_lieu`) | Tăng sau pha 1–13 | Vì sao |
|---|---|---|
| Quản trị viên từng cấp | **+2** | AD1, AD2 |
| Quản trị viên đang hoạt động | **+1** | AD2 bị thu hồi ở 13.3 |
| Đơn vị cấp từng phê duyệt | **+3** | IS1, IS2, IS3 |
| Đơn vị cấp đang hoạt động | **+2** | IS3 bị thu hồi ở 9.5; IS2 được kích hoạt lại ở 9.3 |
| DID tổng | **+10** | 10 ví mới |
| DID đang hoạt động | **+9** | HV3 bị khoá ở 10.6 (hoặc thu hồi ở 10.11) |
| Số lô (gốc Merkle) | **+6** | 4.1, 4.3, 4.5, 4.6 + 2 lần cấp lại (8.4, 10.9) |
| Văn bằng (chỉ mục) | **+10** | 3 + 2 + 2 + 1 + 2 bản cấp lại |

Pha 14.1 thêm 1 lô và 1 văn bằng của IS1.

Theo đơn vị cấp (`danh_sach_tt`):

| Đơn vị | Đã cấp | Thu hồi | Tạm ngưng | Vì sao |
|---|---|---|---|---|
| IS1 | 6 | 2 | 0 | 3 cử nhân + 1 bảng điểm + 2 cấp lại; thu hồi = 2 bản cũ (8.4, 10.9); 8.1 tạm ngưng rồi 8.3 mở lại |
| IS2 | 2 | 1 | 0 | chứng chỉ HV2 bị IS1 thu hồi (8.6) |
| IS3 | 2 | 2 | 0 | 8.7b tạm ngưng rồi kích hoạt lại; 8.8 thu hồi cả lô |

Ở tab **Văn bằng đã cấp** của IS1 sau pha 13: *Còn hiệu lực* 3 (gồm 2 bản cấp lại) + *Hết hạn* 1 (bảng điểm 4.6) + *Đã
thu hồi* 2 = *Tổng đã cấp* 6. Lệch bảng (làm thêm/bớt bước) → đối chiếu từng dòng trong `chung/giao-dich.tsv` bằng
`giao_dich`.

---

## H. Bản ngắn 20 phút

Pha 0–6 làm **từ hôm trước** (có tài khoản, quyền, văn bằng, liên kết L1–L3). Trên buổi:

1. AD1 `/admin` → Tổng quan + Đơn vị cấp bằng (đọc từ chuỗi, lọc trạng thái) — 1 phút.
2. IS1 cấp lô 2 văn bằng cho HV1 + HV2, mở explorer: tham số chỉ có gốc, loại, chỉ số đầu, số lượng — 3 phút.
3. HV1 Kiểm tra hộp thư → nhận vào két → tạo liên kết → QR — 3 phút.
4. P6 quét QR → **Văn bằng thật**, bung phép kiểm; `did <IS1>` + `goc <gốc>` cho thấy chuỗi khớp — 3 phút.
5. IS1 tạm ngưng → xác minh lại → AD1 kích hoạt lại → xác minh lại — 4 phút.
6. L3 (đã chuẩn bị sẵn: thu hồi, cả lô, hết hạn) → từng thẻ một nhãn — 3 phút.
7. HV1 khôi phục bằng 12 từ ở hồ sơ khác + nhập tệp két — 3 phút.
8. (Nếu còn giờ) `/council`: một đề xuất đủ ba lượt — 3 phút.

## I. Không làm trên production

- Đề cử/nhận/huỷ **chuyển quyền quản trị gốc** (chỉ luyện trên bản local).
- Đổi thành viên hoặc ngưỡng của Hội đồng.
- Thu hồi DID của ví còn dùng (vĩnh viễn) — chỉ cân nhắc với ví cũ HV3.
- Thu hồi cả lô / văn bằng không do buổi demo này cấp.
- Thu hồi quyền của quản trị viên hoặc đơn vị cấp không thuộc bộ tài khoản demo.
- Mở cửa sổ bất tín nhiệm chỉ để trình diễn (đóng được phải qua Hội đồng, số cửa sổ có hạn).

## J. Sự cố hay gặp

| Triệu chứng | Xử lý |
|---|---|
| *Vòi cấp phí giao dịch đã hết lượt trong ngày, thử lại sau N giây* | Ví đã dùng đủ 3 lần (hoặc hết hạn mức chung): chờ, hoặc xin ở trang faucet của Aptos testnet |
| *Vòi cấp phí giao dịch tạm hết…* / *Dịch vụ chưa bật cấp phí giao dịch* | Xin ở `https://aptos.dev/network/faucet`, rồi ký lại |
| Lần đầu chờ lâu / 502 | Render ngủ: mở `/api/health` trước 15 phút |
| *Vai trò chưa khớp quyền trên chuỗi* | Vừa đổi quyền: tải lại trang / **Khoá ví** rồi mở lại |
| Số trên Tổng quan/trang chủ chưa đổi ngay | Đệm đọc chuỗi (5 giây quản trị, 60 giây trang chủ) — tải lại sau ít giây |
| *Giao dịch đã lên chuỗi nhưng chưa ghi được chỉ mục* | Giao dịch đã thành công; bấm **Ghi lại chỉ mục**, **đừng ký lại** |
| *Chưa xác minh được đầy đủ với chuỗi* | Fullnode giới hạn tần suất: chờ rồi xác minh lại (không bao giờ tính là đạt) |
| Đề xuất Hội đồng không có nút **Thực thi** dùng được | Chưa đủ phiếu, hoặc còn đề xuất trước trong hàng đợi (*Chờ đề xuất trước*): xử lý đề xuất đầu trước |
| *Chưa gửi được* ở **Tạo đề xuất** | Đọc thông báo kèm theo; xem số dư ví thành viên rồi thử lại |
| Ô chọn chia sẻ bị khoá | *Chưa chia sẻ được khi văn bằng chưa còn hiệu lực* — tạo liên kết trước khi đổi trạng thái |
| Cột *Người nhận* ghi *chưa có trên thiết bị* | Đang mở đơn vị cấp ở trình duyệt khác với lúc cấp → **Khôi phục từ máy chủ** hoặc **Nhập tệp sao lưu két** (11.7) |
| Tình trạng lô ở **Theo lô** khác số ở năm ô | Năm ô theo chỉ mục dịch vụ, tình trạng lô đọc thẳng chuỗi; lệch tạm thời sau một thao tác ngoài giao diện — tải lại, hoặc AD1 **Đối soát với chuỗi** |
| Ví tự khoá giữa chừng | Quá 15 phút không thao tác: **Mở ví** lại bằng mật khẩu |
| `kiem-demo.sh` báo lỗi lạ | Kiểm đã đặt `FN`, `P` đúng (mục C); fullnode 429 thì chạy lại sau vài giây |
| `kiem_ca_bo` báo chưa có ví | Bảng tổng quan của `TAI-KHOAN.md` chưa có địa chỉ đủ 64 ký tự hex trong dấu `` ` `` |

## K. Bộ tài khoản demo của gói cũ

Bộ tài khoản và liên kết mẫu tạo cho gói cũ không dùng lại cho kịch bản này: gói `0x6d9b64dc…` là gói mới, không mang theo
DID, vai trò hay văn bằng cũ. Dựng bộ mới theo pha 0 vào `~/flow-demo-aptos/`.
