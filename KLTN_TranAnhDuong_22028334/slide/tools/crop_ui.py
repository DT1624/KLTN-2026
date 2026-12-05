"""Cắt ảnh giao diện (chụp bằng Playwright trên hệ thống thật, ../figures/screenshots) cho slide.
Khung cắt (trái, trên, phải, dưới) theo pixel, cùng vùng với báo cáo. Cần PyMuPDF (PYTHONPATH)."""
import os, pymupdf
SRC = os.path.join(os.path.dirname(__file__), '..', '..', 'figures', 'screenshots')
OUT = os.path.join(os.path.dirname(__file__), '..', 'assets')
CROPS = {
    # Khung khớp tỉ lệ ô ảnh trong build/deck.js (ảnh bị kéo giãn theo w, h của ô).
    'home':          ('ui-01-home', (50, 80, 2255, 1380)),
    'vault':         ('ui-04-present', (45, 470, 2334, 1925)),          # 5,9 x 3,75 in: thẻ văn bằng + khung chia sẻ, nút QR
    'present':       ('ui-04-present', (45, 40, 2334, 1990)),
    'verify-ok':     ('ui-05-verify-ok', (50, 723, 1850, 2215)),        # 3,45 x 2,86 in: kết luận + nhóm đơn vị cấp
    'verify-revoked-top': ('ui-06-verify-revoked', (50, 735, 1850, 982)),   # 5,9 x 0,81 in
    'verify-revoked-grp': ('ui-06-verify-revoked', (50, 2750, 1850, 2880)),
    'verify-down':   ('ui-07-verify-chain-down', (50, 723, 1850, 1980)),
    'issuer':        ('ui-08-issuer-batch', (70, 994, 2345, 2880)),      # 5,9 x 4,89 in
    'admin':         ('ui-09-admin-issuers', [(55, 140, 2330, 356), (55, 400, 2330, 800), (55, 2312, 2330, 2880)]),  # 5,9 x 3,07 in: thanh thẻ + điều kiện duyệt + bảng (ghép dọc)
}
for name, (src, box) in CROPS.items():
    pix = pymupdf.Pixmap(os.path.join(SRC, src + '.png'))
    # cắt bằng cách dựng trang tạm; nhiều khung thì ghép dọc theo thứ tự
    src_doc = pymupdf.open(); page = src_doc.new_page(width=pix.width, height=pix.height)
    page.insert_image(page.rect, pixmap=pix)
    boxes = box if isinstance(box, list) else [box]
    W = boxes[0][2] - boxes[0][0]; H = sum(b[3] - b[1] for b in boxes)
    doc = pymupdf.open(); out = doc.new_page(width=W, height=H); y = 0
    for x0, y0, x1, y1 in boxes:
        out.show_pdf_page(pymupdf.Rect(0, y, W, y + y1 - y0), src_doc, 0, clip=pymupdf.Rect(x0, y0, x1, y1)); y += y1 - y0
    zoom = min(1.0, 1600 / W)
    out.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom)).save(os.path.join(OUT, name + '.png'))
    print(name, int(W * zoom), int(H * zoom), round(W / H, 3))
