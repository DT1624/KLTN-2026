# Đợt đo gộp 2026-12-06 (vòng 126)

- raw/round-1..10.json, raw/api-1..10.json (phiên đọc công khai), raw/prepare-*.json, raw/sweep.json, raw/flows-*.json, raw/newapi.json, extra/*, ui/*: CHÉP NGUYÊN từ ../2026-12-04 (đợt đo 04/12 trên gói 0x9ef94ab3…), không sửa.
- raw/round-11..20.json: 10 lượt vòng đời mới (06/12), cùng tham số (K_LIST=1,4,16,64,256, BIG_HOLDER=rotate), mỗi lượt 1 giao dịch gốc admin_revoke_root qua root-ops.sh (người dùng cho phép).
- summary.json, fee-breakdown.json: sinh lại trên đủ 20 lượt (summarize.mjs, fee-breakdown.mjs).
- fee-breakdown.json: kiểm chéo total = exec + io + ceil(storage/100) lệch 1–2 đơn vị gas ở một phần giao dịch (làm tròn phí lưu trữ của nút); số dùng trong khoá luận là total_charge_gas_units do chuỗi trả.
