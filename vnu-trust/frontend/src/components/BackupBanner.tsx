import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useWallet } from "../hooks/useWallet";
import { backupNeed, type BackupNeed } from "../lib/backup";
import { openVault } from "../lib/vault";
import { IconAlert } from "./icons";

/** Băng nhắc sao lưu dưới thanh trên (P4.3) — chỉ hiện khi ví đang mở và còn việc phải làm. */
export default function BackupBanner() {
  const { wallet } = useWallet();
  const [need, setNeed] = useState<BackupNeed>("none");
  useEffect(() => {
    if (!wallet) return;
    let alive = true;
    const update = () => {
      // Két văn bằng đọc bất đồng bộ; lỗi (IndexedDB bị chặn) thì chỉ bỏ nhắc "vault".
      openVault(wallet).latestStoredAt()
        .catch(() => null)
        .then((latest) => { if (alive) setNeed(backupNeed(wallet.address, Date.now(), latest)); });
    };
    update();
    window.addEventListener("vnu-backup", update);
    window.addEventListener("vnu-vault", update);
    return () => {
      alive = false;
      window.removeEventListener("vnu-backup", update);
      window.removeEventListener("vnu-vault", update);
    };
  }, [wallet]);
  if (!wallet || need === "none") return null;
  return (
    <div className={`bg-warning-soft text-ink ${need === "backup" ? "border-b-2 border-son" : "border-b border-rule"}`}>
      <div className="mx-auto max-w-6xl px-4 sm:px-6 py-2 text-sm flex flex-wrap items-center gap-2">
        <IconAlert className="w-4 h-4 shrink-0 text-warning" />
        <span>
          {need === "backup"
            ? "Ví này chưa được sao lưu trên máy này. Mất khoá là mất tài khoản và không đọc được văn bằng của mình."
            : need === "vault"
              ? "Bạn có văn bằng mới chưa nằm trong tệp sao lưu."
              : "Đã lâu bạn chưa kiểm tra lại 12 từ khôi phục."}
        </span>
        <Link className="link font-semibold" to={need === "vault" ? "/holder" : "/account#sao-luu"}>
          {need === "backup" ? "Sao lưu ngay" : need === "vault" ? "Tải tệp sao lưu văn bằng" : "Kiểm tra lại 12 từ"}
        </Link>
      </div>
    </div>
  );
}
