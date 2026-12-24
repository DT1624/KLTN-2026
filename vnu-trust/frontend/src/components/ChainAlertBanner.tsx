import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, session, type ChainAlertsResponse, type IndexedRoot } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { explorerTxUrl } from "../lib/chain";
import { openVault } from "../lib/vault";
import { listPendingBatches } from "../lib/pendingIndex";
import { foreignBatches } from "../lib/foreignBatches";
import { Alert, Mono } from "./ui";

const ackKey = (address: string) => `vnu-trust:foreign-batches:${address.toLowerCase()}`;

/** Các gốc người dùng đã xác nhận "Đúng là tôi" trên thiết bị này. */
function readAck(address: string): string[] {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(ackKey(address)) ?? "[]");
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

const time = (s: string) => new Date(s).toLocaleString("vi-VN");

/**
 * Dải cảnh báo lô lạ ở trang Quản trị, Hội đồng và Cấp văn bằng. Chưa quét được thì nói là chưa quét được, không bao giờ
 * nói "không có gì lạ".
 */
export default function ChainAlertBanner({ scope }: { scope: "admin" | "council" | "issuer" }) {
  const { wallet } = useWallet();
  const [, setAckVersion] = useState(0);
  const q = useQuery({
    queryKey: [scope, "chain-alerts", wallet?.address],
    queryFn: async () => {
      const res = await api.get<ChainAlertsResponse>(scope === "issuer" ? "/issuer/chain-alerts" : "/admin/chain-alerts");
      let foreign: IndexedRoot[] = [];
      if (scope === "issuer" && wallet) {
        // Đọc két SAU câu trả lời của dịch vụ: két được ghi trước khi lô được đăng ký, nên không thiếu lô vừa cấp.
        try {
          const records = await openVault(wallet).list("issuer");
          const pending = await listPendingBatches(wallet.address);
          foreign = foreignBatches(records, res.indexedRoots ?? [], pending.map((p) => p.register.root));
        } catch {
          foreign = []; // thiết bị không đọc được két thì không có gì để so
        }
      }
      return { res, foreign };
    },
    enabled: Boolean(session.get()) && !!wallet,
    retry: false,
  });

  // Két vừa đổi (nhập sao lưu, cấp lô): so lại.
  const { refetch } = q;
  useEffect(() => {
    if (scope !== "issuer") return;
    const again = () => void refetch();
    window.addEventListener("vnu-vault", again);
    return () => window.removeEventListener("vnu-vault", again);
  }, [scope, refetch]);

  if (!q.data) return null;
  const { res, foreign } = q.data;
  const unscanned = res.status === "failed" || res.status === "stale" || res.status === "unavailable";
  const acked = wallet ? new Set(readAck(wallet.address)) : new Set<string>();
  const mine = foreign.filter((b) => !acked.has(b.root));
  if (!unscanned && !res.items.length && !mine.length) return null;

  const confirmMine = () => {
    if (!wallet) return;
    try {
      localStorage.setItem(ackKey(wallet.address), JSON.stringify([...acked, ...mine.map((b) => b.root)]));
    } catch {
      return; // không lưu được thì giữ câu hỏi
    }
    setAckVersion((v) => v + 1);
  };

  return (
    <div className="space-y-3">
      {unscanned && (
        <p className="text-sm text-muted">
          Chưa quét được chuỗi để tìm lô lạ.{res.scannedAt && ` Lần quét gần nhất: ${time(res.scannedAt)}.`}
        </p>
      )}
      {res.items.length > 0 && (
        <Alert tone="bad" title={`${res.items.length} lô trên chuỗi không có trong dịch vụ`}>
          <ul className="space-y-3">
            {res.items.map((a) => (
              <li key={`${a.issuerAddress}:${a.start}`}>
                <div>Đơn vị: {a.issuerLabel && <>{a.issuerLabel} </>}<Mono value={a.issuerAddress} /></div>
                <div>Chỉ số trạng thái: {a.count > 1 ? `${a.start} đến ${a.start + a.count - 1}` : a.start}</div>
                <div>Gốc Merkle: {a.root ? <Mono value={a.root} /> : "chưa tìm được"}</div>
                <div>
                  Giao dịch: {a.txHash
                    ? <a className="link hex break-all" href={explorerTxUrl(a.txHash)} target="_blank" rel="noreferrer">{a.txHash}</a>
                    : "chưa tìm được"}
                </div>
              </li>
            ))}
          </ul>
          {res.scannedAt && <p className="mt-2">Quét lúc {time(res.scannedAt)}.</p>}
          <p className="mt-2">
            {scope === "admin" ? (
              <>
                Nếu đơn vị không nhận các lô này: tạm ngưng đơn vị ở tab{" "}
                <Link className="link" to="?tab=cap-bang">Đơn vị cấp bằng</Link> và trình Hội đồng mở cửa sổ bất tín nhiệm.
              </>
            ) : scope === "council" ? (
              <>
                Nếu đơn vị không nhận các lô này:{" "}
                <Link className="link" to="?muc=tao">tạo đề xuất</Link> mở cửa sổ bất tín nhiệm, và báo quản trị viên tạm ngưng đơn vị.
              </>
            ) : (
              "Nếu bạn không cấp các lô này, khoá của đơn vị có thể đã bị lộ: báo quản trị viên ngay."
            )}
          </p>
        </Alert>
      )}
      {mine.length > 0 && (
        <Alert tone="warn" title={`Có ${mine.length} lô không cấp từ thiết bị này. Có phải bạn không?`}>
          <ul className="space-y-1">
            {mine.map((b) => (
              <li key={b.root}><Mono value={b.root} /> neo lúc {time(b.anchoredAt)}</li>
            ))}
          </ul>
          <p className="mt-2">Nếu không phải bạn, báo quản trị viên ngay.</p>
          <button type="button" className="btn-secondary mt-3" onClick={confirmMine}>Đúng là tôi</button>
        </Alert>
      )}
    </div>
  );
}
