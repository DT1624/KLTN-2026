/**
 * Lô không cấp từ thiết bị này. Kẻ lấy được khoá đơn vị cấp có thể cấp qua đúng giao diện, khi đó dịch vụ có đủ lô và
 * phần quét chuỗi không thấy gì; chỉ két trên thiết bị biết lô nào do chính máy này cấp. Hàm thuần.
 */
import type { IndexedRoot } from "./api";
import type { VaultRecord } from "./vault";

/**
 * `records`: bản ghi két vai "issuer"; `skip`: gốc của lô đang tải hoặc chờ ghi chỉ mục. Két chưa có bản ghi nào
 * (máy mới) thì không kết luận gì; chỉ xét lô neo sau bản ghi két đầu tiên.
 */
export function foreignBatches(
  records: readonly Pick<VaultRecord, "storedAt" | "meta">[],
  indexed: readonly IndexedRoot[],
  skip: Iterable<string> = [],
): IndexedRoot[] {
  if (!records.length) return [];
  const first = Math.min(...records.map((r) => Date.parse(r.storedAt)));
  const known = new Set<string>();
  for (const r of records) if (r.meta.merkleRoot) known.add(r.meta.merkleRoot.toLowerCase());
  for (const root of skip) known.add(root.toLowerCase());
  return indexed.filter((b) => !known.has(b.root.toLowerCase()) && Date.parse(b.anchoredAt) > first);
}
