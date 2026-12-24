import { useQuery } from "@tanstack/react-query";
import { openRecord } from "../lib/vcStore";
import type { VaultRecord } from "../lib/vault";
import type { UnlockedWallet } from "../lib/wallet";

/** Bản rõ ĐẦY ĐỦ theo mã văn bằng; mở hoặc kiểm không được một bản thì ném lỗi, không bao giờ trả thiếu. */
export async function openPlains(records: VaultRecord[], wallet: UnlockedWallet): Promise<Map<string, Record<string, unknown>>> {
  const out = new Map<string, Record<string, unknown>>();
  for (const r of records) {
    const o = await openRecord(r, wallet).catch(() => null);
    if (!o || o.problems.length > 0) throw new Error(`Chưa giải mã được (hoặc văn bằng lỗi): ${r.vcId}`);
    out.set(r.vcId, o.plain);
  }
  return out;
}

/** Bản rõ của các văn bằng đang chọn (kể cả ở trang khác của két) để người học chọn thuộc tính. `ready`: đã mở đủ mọi văn bằng. */
export function usePickedPlains(records: VaultRecord[], wallet: UnlockedWallet | null | undefined, max: number) {
  const ids = records.map((r) => r.vcId);
  const q = useQuery({
    queryKey: ["picked-plains", wallet?.address, ids.join(",")],
    queryFn: () => openPlains(records, wallet!),
    enabled: !!wallet && ids.length > 0 && ids.length <= max, retry: false, staleTime: Infinity,
    placeholderData: (prev) => prev,
  });
  return { plains: q.data, ready: ids.every((id) => q.data?.has(id)), error: q.isError ? (q.error as Error).message : null };
}
