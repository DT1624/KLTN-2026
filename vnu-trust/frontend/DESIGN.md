# VNU-Trust — Đặc tả giao diện bản 2 "theo nhận diện UET-VNU"

> Đặc tả giao diện hiện hành. Sửa giao diện thì sửa tệp này trước.
> Thay cho bản 1 "Mực và dấu" (17/11/2026).
> Người dùng duyệt bản 2 ngày 17/11/2026 ("áp dụng bản thiết kế 2 đi").

## 0. Vì sao đổi

Bản 1 dùng ẩn dụ "mặt bàn và tờ giấy", chữ Archivo kéo rộng, màu tím mực: đẹp riêng nhưng không gợi tới trường và người dùng
thấy "cấu trúc cũ, không tự nhiên". Bản 2 dùng lại đúng bộ token thiết kế mà uet.vnu.edu.vn đang dùng (tệp `icd-design-tokens`,
tải 17/11/2026) và màu xanh lá trong logo ĐHQGHN, để người học và cán bộ thấy quen ngay. Không có bộ nhận diện chính thức công bố
công khai; bảng dưới là thứ trang web của trường đang thực sự dùng. Không dùng logo, ảnh, tên miền của trường.

Giữ từ bản 1 (đã làm, không đổi): hoa văn đối chiếu (`lib/rosette.ts`, `Rosette.tsx`), con dấu (`Seal.tsx`), tiến trình ký có số,
`SignSheet`, bảng thuật ngữ và 9 quy tắc chữ (mục 6), nền tảng truy cập (mục 7), menu điện thoại, skip link, `useTitle`, `Field`
dùng `useId`, phông tự lưu trữ, không emoji / không "→" / không " · " / không `uppercase`.

## 1. Token

### Màu (tên lớp Tailwind → giá trị → nguồn)

Giữ tên token của bản 1 để các trang không vỡ, đổi giá trị theo vai trò; thêm token mới cho màu chính và trạng thái.

| Token | Giá trị | Vai trò | Nguồn |
|---|---|---|---|
| `primary` (DEFAULT) | `#034EA1` | nút chính, liên kết, mục đang chọn, viền "đã chọn", hoa văn | UET `--icd-color-primary` |
| `primary-hover` | `#023A7A` | rê chuột nút chính | UET |
| `primary-soft` | `#E8F1FB` | nền mục menu đang chọn, Badge info, hàng đang chọn | UET |
| `primary-soft2` | `#D4E5F7` | rê chuột trên nền primary-soft | UET |
| `ink` (DEFAULT) | `#0F172A` | chữ chính, tiêu đề | UET `--icd-color-text` |
| `ink-2` | `#334155` | chữ phụ, nhãn, đầu bảng | UET `--icd-color-text-secondary` |
| `muted` | `#64748B` | chữ mờ, gợi ý, chú thích (≥ 4,5:1 trên trắng) | UET `--icd-color-muted` |
| `subtle` | `#94A3B8` | biểu tượng phụ, đường tạm ngưng trong biểu đồ (KHÔNG dùng cho chữ) | UET |
| `paper` | `#F8FAFC` | nền trang | UET `--icd-color-surface-muted` |
| `sheet` | `#FFFFFF` | thẻ, thanh bên, đầu trang | UET `--icd-color-surface` |
| `tint` | `#EEF2F7` | nền nhẹ trung tính: chip "Hết hạn", Badge muted, rãnh biểu đồ, ô bị khoá | UET `--icd-color-surface-subtle` |
| `rule` | `#E2E8F0` | viền thẻ, dòng kẻ bảng | UET `--icd-color-border` |
| `pencil` | `#CBD5E1` | viền ô nhập, nút phụ, nét đứt "nháp" | UET `--icd-color-border-strong` |
| `success` / `success-soft` | `#15803D` / `#DCFCE7` | "Còn hiệu lực", "Đạt", đã ghi lên chuỗi | UET |
| `warning` / `warning-soft` | `#C2410C` / `#FFEDD5` | "Tạm ngưng", cảnh báo, nhắc sao lưu | UET |
| `son` / `son-dark` / `son-tint` | `#B91C1C` / `#991B1B` / `#FEE2E2` | thu hồi, lỗi, nút nguy hiểm (tên `son` giữ cho tương thích; nghĩa = danger) | UET `--icd-color-danger*` |
| `mark` / `mark-soft` | `#FFB606` / `#FFF4D6` | vạch vàng 3 px dưới đầu trang công khai; băng "Chế độ thử, chưa nối chuỗi" (`mark-soft` nền + viền dưới `mark`) | UET, màu nút giao diện Eduma |
| `vnu` | `#038141` | con dấu xác minh (Seal) | ĐHQGHN, màu chủ đạo logo |
| `ink-hover` | `#023A7A` | bí danh của primary-hover (tương thích) | — |

Quy tắc: xanh lá chỉ cho "đúng/đạt/còn hiệu lực" và con dấu; đỏ chỉ cho thu hồi/lỗi/nguy hiểm; cam cho tạm ngưng/cảnh báo; xanh
UET cho hành động và lựa chọn. Không dùng màu Tailwind mặc định trong trang (`blue-*`, `slate-*`, `emerald-*`…), không gradient.

### Chữ

- Phông duy nhất: **Inter Tight** (gói `@fontsource-variable/inter-tight`, trục `wght`; tiếng Việt: kiểm subset khi cài).
  `font-family: "Inter Tight Variable", "Inter Tight", system-ui, -apple-system, "Segoe UI", sans-serif` — như `--icd-font-sans`.
- Giá trị máy (địa chỉ, DID, mã băm, CID, mã giao dịch): `ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace`
  (phông hệ thống, không tải thêm). Bỏ Archivo và Martian Mono.
- Thang cỡ (theo `--icd-font-*`, bổ sung 2 cỡ lớn): `xs` 12/16 · `sm` 14/20 · `base` 16/24 · `lg` 18/26 · `xl` 20/28 · `2xl` 24/32 ·
  `3xl` 32/40 · `4xl` 40/48 · `5xl` 48/56. Đậm: 400 thường, 500 nhãn/menu, 600 nút/h3, 700 tiêu đề.
- Vai trò:

| Vai trò | Lớp |
|---|---|
| Tiêu đề hero trang chủ, kết luận xác minh | `text-3xl sm:text-4xl font-bold tracking-tight` |
| h1 trang | `text-2xl sm:text-3xl font-bold tracking-tight` |
| h2 (tiêu đề thẻ/mục) | `text-lg font-semibold` |
| h3 | `text-base font-semibold` |
| thân | `text-base text-ink`, đoạn văn `max-w-prose` |
| chữ phụ | `text-sm text-muted` hoặc `text-ink-2` |
| nhãn ô nhập, đầu bảng | `text-sm font-medium text-ink-2` (chữ thường) |
| nút | `text-[15px] font-semibold` |

- Lớp `wd-*` của bản 1 không còn tác dụng (Inter Tight không có trục độ rộng): XOÁ khỏi trang khi sửa; plugin giữ tạm để trang
  chưa sửa không lỗi, xoá plugin khi `grep -rn "wd-" src` = 0.

### Hình khối (theo `--icd-radius-*`, `--icd-shadow-*`)

- Bo góc: `rounded-ctrl` 6 px (nút, ô nhập, mục menu) · `rounded-sheet` 10 px (thẻ) · `rounded-lg2` 16 px (khối hero, khung lớn) ·
  `rounded-chip` 999 px (nhãn trạng thái dạng viên thuốc).
- Bóng: `shadow-card` `0 1px 2px rgba(15,23,42,.04)` cho thẻ thường; `shadow-raised` `0 2px 12px rgba(15,23,42,.06)` cho thẻ nổi
  (hero, menu điện thoại, biên bản xác minh). Không bóng nào khác.
- Focus: `outline: 2px solid #034EA1; outline-offset: 2px` + với ô nhập `box-shadow: 0 0 0 3px rgba(3,78,161,.2)` (`--icd-shadow-focus`).
- Khoảng cách theo `--icd-space-*` (4/8/12/16/24/32/40/48/64/80); điểm chạm tối thiểu 44 px (`--icd-hit`); chuyển động 150–200 ms ease.

## 2. Bố cục

### Trang công khai (chưa mở ví): khuôn cổng thông tin UET

```
┌ [hoa văn] VNU-Trust            Tra cứu   Xác minh văn bằng                    [Mở ví] ┐  nền trắng
│           Văn bằng số ĐHQGHN                                                          │
├════════════════════════ vạch vàng 3 px (mark) ═════════════════════════════════════════┤
│ (băng "Chế độ thử" nếu có)                                                            │
│  nội dung, khung max-w-6xl, nền paper                                                 │
├───────────────────────────────────────────────────────────────────────────────────────┤
│ footer trắng: VNU-Trust, danh tính và văn bằng số của ĐHQGHN trên Aptos testnet.      │
└───────────────────────────────────────────────────────────────────────────────────────┘
```

### Khu làm việc (đã mở ví): khung ứng dụng có thanh bên

```
┌──────────────┬─────────────────────────────────────────────────────────────┐
│ [hoa văn]    │ (băng "Chế độ thử" nếu có)                                  │
│ VNU-Trust    │  h1 trang                                  [hành động chính]│
│ Văn bằng số  │  mô tả một câu                                              │
│ ──────────── │  [thẻ số liệu] [thẻ số liệu] [thẻ số liệu]                  │
│ Chung        │  ┌ thẻ ─────────────────────────────────────────────────┐   │
│  Tra cứu     │  │ h2                                                    │   │
│  Xác minh…   │  │ nội dung / bảng / biểu mẫu                            │   │
│ Của tôi      │  └───────────────────────────────────────────────────────┘   │
│  Văn bằng…   │                                                             │
│  Tài khoản   │                                                             │
│ Nhà trường   │                                                             │
│  Cấp văn bằng│                                                             │
│  Quản trị    │                                                             │
│  Quản trị gốc│                                                             │
│ ──────────── │                                                             │
│ [hoa văn] Hà │                                                             │
│ Người học    │                                                             │
│ Khoá sau 1:45│                                                             │
│ [Khoá ví]    │                                                             │
│ Máy chủ [▾]  │                                                             │
└──────────────┴─────────────────────────────────────────────────────────────┘
< 1024 px: thanh bên ẩn; đầu trang trắng gồm thương hiệu + nút "Menu" mở ngăn kéo chứa đúng nội dung thanh bên.
```

- Thanh bên rộng 248 px, nền trắng, viền phải `rule`, dính (`sticky top-0 h-screen`), cuộn riêng nếu dài.
- Nhóm menu: "Chung" (Tra cứu, Xác minh văn bằng) · "Của tôi" (Văn bằng của tôi — mọi tài khoản; Tài khoản) · "Nhà trường" (Cấp văn bằng
  — issuer; Xác minh / lịch sử — mọi tài khoản đã đăng nhập; Quản trị — admin/root; Quản trị gốc — chỉ khi `callerIsRoot`). Nhóm rỗng thì ẩn
  cả nhãn nhóm. Nhãn nhóm `text-xs font-semibold text-muted` chữ thường (không chữ hoa). Mục đang chọn: nền `primary-soft`, chữ
  `primary`, `font-semibold`; mục khác `text-ink-2 hover:bg-paper`. Giữ đúng điều kiện hiện mục của bản hiện tại.
- Thẻ danh tính cuối thanh bên: `Rosette` 36 px (DID hoặc địa chỉ), tên, `roleLabel`, đếm ngược khoá (chỉ khi < 120 s, nền
  `warning-soft`, chữ `warning`), nút `btn-secondary` "Khoá ví" rộng hết thẻ. (Bộ chọn backend `BackendSwitch` đã bỏ 30/11/2026: giao diện chỉ dùng backend Go.)
- Nội dung: `main` `px-4 sm:px-8 py-6 sm:py-8`, khung `max-w-6xl`. Trang không tự bọc thêm `max-w-*` + `px-*`; trang hẹp chỉ thêm `max-w-3xl`.
- Thẻ là đơn vị bố cục chính: `Card` / `Section` đều là thẻ trắng `rounded-sheet border border-rule shadow-card p-5 sm:p-6`.
  Nhiều thẻ xếp `space-y-6`; lưới thẻ `gap-4`/`gap-6`.

## 3. Ngữ nghĩa trạng thái

| Trạng thái | Hình |
|---|---|
| Còn hiệu lực / Đạt / Đang hoạt động | chip viên thuốc nền `success-soft` chữ `success` + ✓ |
| Tạm ngưng / Đang khoá | chip nền `warning-soft` chữ `warning` + ‖ |
| Hết hạn | chip nền `tint` chữ `muted` |
| Đã thu hồi / Không đạt | chip nền `son-tint` chữ `son` + ✕ |
| Badge info / vai trò | nền `primary-soft` chữ `primary` |
| Biểu mẫu ký: nháp | `SignSheet` thẻ trắng viền **nét đứt** 1,5 px `pencil` |
| đang ký / chờ chuỗi | viền liền 1,5 px `primary` |
| đã ghi lên chuỗi | viền liền 1,5 px `success` + con dấu xanh `vnu` 44 px góc trên phải (chỉ khi `tx.submitted`) |
| lỗi | viền liền 1,5 px `son` |
| Chế độ không nối chuỗi | băng `mark-soft` + viền dưới 2 px `mark`, chữ `ink`, biểu tượng ⚠ |
| Cần bạn làm (sao lưu, sắp hết phí) | thẻ/Alert `warning-soft` |

Badge tone (API giữ `ok | warn | bad | info | muted`): ok = success-soft/success · warn = warning-soft/warning · bad = son-tint/son ·
info = primary-soft/primary · muted = tint/muted. Alert: cùng cặp màu, `rounded-sheet p-4`, biểu tượng đầu dòng cùng màu chữ đậm,
không thanh màu bên trái; bad có `role="alert"`.

## 4. Thành phần nền — thay đổi so với bản 1

- `Rosette`: màu `text-primary`. Không đổi thuật toán.
- `Seal`: màu `#038141` (`text-vnu`), chữ chạy vòng giữ nguyên ("VNU-TRUST ✦ ĐÃ XÁC MINH TRÊN CHUỖI ✦"), font Inter Tight.
- `Ledger` → hàng thẻ số liệu: lưới `grid-cols-2 lg:grid-cols-4 gap-4`, mỗi ô là thẻ trắng nhỏ `p-4`: số `text-2xl font-bold tabular-nums`,
  nhãn `text-sm text-muted`, hint `text-xs text-muted`. `Stat` cùng kiểu.
- `Section` = thẻ (như `Card`), giữ props (title/description/actions); tiêu đề h2 `text-lg font-semibold`.
- `Empty`: thẻ viền nét đứt `pencil`, nền trắng, căn trái, tiêu đề `font-semibold`, gợi ý `text-muted`, nút hành động.
- `TabBar`: hàng tab có dòng kẻ dưới `rule`; tab chọn chữ `primary` + gạch dưới 2 px `primary`; tab khác `text-ink-2`.
- `TxProgress`: danh sách bước có số trong thẻ viền `rule`; bước hiện tại chữ `primary` đậm + vòng xoay; bước đã qua ✓ `success`.
- Biểu đồ (`charts.tsx`): còn hiệu lực `bg-success`, tạm ngưng `bg-warning`, hết hạn `bg-subtle`, thu hồi `bg-son`; cột tháng `bg-primary`
  (tháng không chọn `bg-primary/40`); rãnh `bg-tint`.

## 5. Trang

- **Trang chủ**: thẻ hero lớn (`rounded-lg2 shadow-raised bg-sheet p-6 sm:p-10`) lưới `[1fr_240px]`: h1 "Kiểm tra văn bằng ĐHQGHN trong vài
  giây", đoạn mô tả, ô dán + nút "Kiểm tra" (giữ logic nhận liên kết chia sẻ); phải: `Rosette` hợp đồng 240 px + chú thích. Dưới: thẻ
  "Ai làm gì trong hệ thống" — 5 bước có số theo thứ bậc thật: Quản trị gốc → Quản trị viên → Đơn vị cấp bằng → Người học → Nhà tuyển
  dụng (lưới 5 cột từ lg, 1 cột trên điện thoại), mỗi bước một câu (như trang mẫu). Rồi hàng thẻ số liệu (danh tính, văn bằng, đơn vị cấp,
  quản trị viên) + dòng chân "Sổ đăng ký <mã> trên Aptos testnet, chain id 2, phiên bản sổ cái N." Kết quả tra cứu là thẻ.
- **Xác minh**: thẻ biên bản `shadow-raised p-6 sm:p-8` lưới `[1fr_220px]`: kết luận = vòng tròn 44 px `success-soft` chứa ✓ `success`
  + "Văn bằng thật" (`text-3xl font-bold`); không hợp lệ = vòng `son-tint` chứa ✕ + "Không xác minh được" (chữ `son`) và nêu bước hỏng.
  Bảy bước trong danh sách viền `rule` bo 10 px, mỗi hàng: số `muted`, nhãn, chip ("Đạt" success; "Không đạt" son; "Tham khảo" tint/muted;
  advisory hỏng warning). Cột phải: `Rosette` 220 px (160 trên điện thoại) + chú thích ở DƯỚI hoa văn (không để dấu đè chữ: dấu đặt
  góc trên phải của hoa văn, `top-0 right-0` lệch ra ngoài, chú thích có `mt` đủ). **Sửa lỗi bản 1**: hoa văn phải vẽ xong và hiện đủ
  sau 1,5 s (đảm bảo `seed` ổn định ngay từ lần render đầu và component không bị mount lại; nếu không chắc, chỉ bật `animate` một lần
  bằng ref).
- **Ví, Tài khoản, Người học, Cấp văn bằng, Quản trị, Quản trị gốc, Lịch sử xác minh**: nội dung đã có giữ nguyên; trình bày bằng thẻ;
  thay lớp bản 1 (`wd-*`, `text-[40px]… wd-125`, `border-ink`/`bg-ink` cho trạng thái chọn/nút) bằng lớp bản 2 (`primary`); h1 theo bảng
  vai trò; thẻ văn bằng của người học: hoa văn 72 px bên phải, thẻ đang chọn `border-primary ring-1 ring-primary`.

### Quản trị, tab "Giám sát"

Mục đích: nhìn một màn hình là biết hệ thống có ổn không.

- **Bố cục** (từ trên xuống): nhóm nút chọn khoảng (15 phút · 1 giờ · 24 giờ · 7 ngày · 30 ngày, ghi vào `?range=`) kèm "Cập nhật
  lúc …" và "Có số đo từ …" khi dữ liệu bắt đầu muộn hơn đầu khoảng; bốn ô tình trạng `grid-cols-2 lg:grid-cols-4` (Nút chuỗi, Cơ sở
  dữ liệu, Vòi phí, Lô lạ); bốn thẻ biểu đồ `lg:grid-cols-2` (Lưu lượng, Tỉ lệ lỗi, Thời gian phản hồi p95, Sự kiện chính theo
  ngày). Mỗi thẻ: tiêu đề, một số tổng của cả khoảng, biểu đồ, chú thích.
- **Màu**: ô tình trạng dùng chip cùng cặp màu ở mục 3 và luôn kèm biểu tượng + chữ (không chỉ dựa vào màu). Số lượng và thời gian
  phản hồi `primary`; tỉ lệ lỗi `son`; đường ngưỡng nét đứt `ink-2`; lưới `rule`; cột đang rê `tint`.
- **Một trục**: mỗi biểu đồ chỉ một đại lượng, một trục đứng bắt đầu từ 0, không trục phụ. Đại lượng khác đơn vị hoặc thang thì tách
  biểu đồ (sự kiện theo ngày là các hàng nhỏ, mỗi loại một hàng), loại tỉ lệ lỗi thì chọn bằng nút. Ô không có số đo để trống, không
  nối đường qua; mẫu dưới 20 vẽ vòng rỗng.
- **Bảng số gập**: mỗi thẻ có `<details>` "Xem bảng số" (đóng sẵn) chứa đúng số đã vẽ, để đọc chính xác và cho trình đọc màn hình;
  bảng viền đủ, cuộn trong khung khi dài.

## 6. Chữ trong giao diện

Giữ nguyên mục 6 của bản 1 (bảng thuật ngữ + 9 quy tắc). Bổ sung: nhãn nhóm menu "Chung", "Của tôi", "Nhà trường"; phụ đề thương hiệu
"Văn bằng số ĐHQGHN".

## 7. Nền tảng

Giữ nguyên mục 7 bản 1; vòng focus đổi sang xanh `primary`. Thanh bên/ngăn kéo: `nav aria-label="Điều hướng chính"`, ngăn kéo có
`role="dialog" aria-modal="true"`, bẫy focus đơn giản (focus vào mục đầu khi mở, Esc đóng, trả focus về nút Menu), đóng khi đổi route.

## 8. Không được đổi

Như bản 1 mục 8 (logic, `lib/chain.ts`, `lib/{bcs,wallet,mnemonic,backup,vcCrypto,vcStore,api,auth,backend,session,vcid,rosette}.ts`,
hooks, khoá AUDIT_ACTION, điều kiện phân quyền, tham số giao dịch). Chỉ đổi trình bày.

## Phụ lục: bản 1 (lịch sử)

Bản 1 "Mực và dấu" (17/11/2026) đã được bản 2 thay thế: nền tím mực, phông Archivo và Martian Mono, góc bo 2 px. Những gì còn giữ từ
bản 1 gồm hoa văn đối chiếu, con dấu, tiến trình ký có số, `SignSheet`, bảng thuật ngữ cùng 9 quy tắc chữ, nền tảng truy cập, menu
điện thoại, skip link và phông tự lưu trữ (xem mục 0). Bản 1 không còn là đặc tả hiện hành; chi tiết nằm trong lịch sử git.
