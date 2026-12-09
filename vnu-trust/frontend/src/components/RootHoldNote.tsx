import { useQuery } from "@tanstack/react-query";
import { VIEW, view, hashArg, reasonLabel, isFunctionMissing } from "../lib/chain";
import { Alert } from "./ui";

/**
 * Trạng thái tạm giữ cả lô (root_hold) của MỘT gốc Merkle, đọc LƯỜI từ chuỗi: chỉ gắn vào khi người dùng mở lô,
 * nên 1 lời gọi mỗi lô được mở và 0 lời gọi cho cả trang. Gói chưa có module (isFunctionMissing) thì ẩn;
 * lỗi khác thì nói rõ không đọc được, không coi là "không giữ".
 */
export default function RootHoldNote({ root }: { root: string }) {
  const q = useQuery({
    queryKey: ["admin", "root-hold-note", root.toLowerCase()], // dưới "admin": holdRoot làm mới cả thẻ này
    retry: false,
    queryFn: async () => {
      try {
        const r = await view<unknown[]>(VIEW.isRootSuspended, [hashArg(root)]);
        if (!Array.isArray(r) || typeof r[0] !== "boolean") throw new Error("Chuỗi trả về dữ liệu không đúng dạng");
        return { held: r[0], at: Number(r[2]), code: Number(r[3]) };
      } catch (e) {
        if (isFunctionMissing(e)) return "missing" as const;
        throw e;
      }
    },
  });
  if (q.isLoading || q.data === "missing") return null;
  if (q.isError) {
    return <p className="text-sm text-muted">Không đọc được trạng thái tạm giữ của lô (chuỗi không trả lời); chưa biết lô có đang bị tạm giữ hay không.</p>;
  }
  if (!q.data || !q.data.held) return null;
  return (
    <Alert tone="warn" title="Lô đang bị tạm giữ">
      Mọi văn bằng trong lô báo đang tạm ngưng
      {q.data.at > 0 ? ` từ ${new Date(q.data.at * 1000).toLocaleString("vi-VN")}` : ""}, lý do: {reasonLabel(q.data.code)}.
    </Alert>
  );
}
