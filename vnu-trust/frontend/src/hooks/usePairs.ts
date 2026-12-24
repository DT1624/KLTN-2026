import { useMemo } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useWallet } from "./useWallet";
import { idbVaultStore, vaultIdentityKey } from "../lib/vault";
import { openPairStore, PAIR_DB, pairTable, type PairBatch } from "../lib/pairing";

const store = idbVaultStore(PAIR_DB);

/** Các đợt ghép mã sinh viên của ví đang mở (lưu mã hoá trên thiết bị) và bảng ghép rút ra từ đó. */
export function usePairs() {
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const who = vaultIdentityKey(wallet);
  // eslint-disable-next-line react-hooks/exhaustive-deps -- `who` đổi khi địa chỉ hoặc khoá đổi; ví chỉ đổi tham chiếu thì giữ nguyên kho
  const kv = useMemo(() => (wallet ? openPairStore(wallet, store) : null), [who]);
  const key = ["pairs", who];
  const q = useQuery({ queryKey: key, queryFn: () => kv!.list(), enabled: !!kv, retry: false });
  const save = async (b: PairBatch) => { await kv!.save(b); await qc.invalidateQueries({ queryKey: ["pairs"] }); };
  const table = useMemo(() => (q.data ? pairTable(q.data) : undefined), [q.data]);
  return { batches: q.data, table, save, error: q.error as Error | null };
}
