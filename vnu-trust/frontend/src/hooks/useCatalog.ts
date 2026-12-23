import { useQuery } from "@tanstack/react-query";
import { fetchClassifications, fetchMajors, sortClassifications } from "../lib/catalog";

/** Xếp loại là danh sách cố định của hệ thống: đệm lâu (một phiên), không đọc lại khi đổi tab. */
export function useClassifications() {
  return useQuery({
    queryKey: ["catalog", "classifications"],
    queryFn: async () => sortClassifications(await fetchClassifications()),
    staleTime: 24 * 60 * 60_000, retry: 1,
  });
}

/** Danh mục ngành của một đơn vị cấp (công khai). `address` rỗng thì không gọi. */
export function useIssuerMajors(address: string | undefined) {
  return useQuery({
    queryKey: ["catalog", "majors", address],
    queryFn: () => fetchMajors(address!),
    enabled: !!address, staleTime: 60_000, retry: 1,
  });
}
