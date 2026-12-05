# Bằng chứng: mọi định danh trong hệ thống được đo theo dạng `did:vnu:<địa chỉ>`

Dùng khi hội đồng hỏi về câu ở Mục 3.3.2 ("dạng của mọi định danh trong hệ thống được đo ở Chương 4").

- Nguồn giao dịch: `vnu-trust/eval-live/2026-12-04/tx-table.json` (đợt đo Chương 4, gói `0x9ef94ab3…bb630`).
- Lọc mọi giao dịch `did_registry::register_did`: **66 giao dịch**.
- Đọc lại từng giao dịch từ nút đầy đủ công khai (`GET https://testnet.movementnetwork.xyz/v1/transactions/by_hash/<hash>`),
  giải mã tham số đầu (`did_string`, dạng hex) và so với địa chỉ người gửi.
- Kết quả (04/12/2026): **66/66** có dạng `did:vnu:0x<64 hex>` và địa chỉ trong định danh trùng địa chỉ người ký; 0 giao dịch
  mang dạng cũ `did:vnu:<vai trò>:<địa chỉ>`. Danh sách đầy đủ (hash, sender, did) ở `bang-chung-did-eval-live.json`.
- Mã sinh dạng này: `vnu-trust/frontend/src/lib/wallet.ts` (`defaultDid`), có từ commit `ee726a2`, nằm trong bản triển khai `a84795a`.

Tự kiểm lại một giao dịch bất kỳ:

```bash
curl -s https://testnet.movementnetwork.xyz/v1/transactions/by_hash/<hash> \
  | python3 -c "import sys,json; t=json.load(sys.stdin); print(t['sender'], bytes.fromhex(t['payload']['arguments'][0][2:]).decode())"
```
