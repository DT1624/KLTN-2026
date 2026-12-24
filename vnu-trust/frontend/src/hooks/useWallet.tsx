import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { listKeystores, updateKeystoreMeta, type StoredKeystore, type UnlockedWallet } from "../lib/wallet";
import { login, logout as doLogout } from "../lib/auth";
import { useQueryClient } from "@tanstack/react-query";
import { api, session, type Role } from "../lib/api";
import { getBackend } from "../lib/backend";
import { keySession } from "../lib/session";
import { openVault } from "../lib/vault";
import { openWallet, sessionKeyStillMain } from "../lib/keyRotation";

/** Tự khoá ví sau khoảng thời gian không thao tác, để máy bỏ quên không bị lợi dụng. */
const IDLE_LOCK_MS = 15 * 60_000;

interface WalletCtx {
  wallet: UnlockedWallet | null;
  keystores: StoredKeystore[];
  loading: boolean;
  unlock: (address: string, passphrase: string) => Promise<UnlockedWallet>;
  adopt: (w: UnlockedWallet) => Promise<void>;
  lock: () => void;
  refreshKeystores: () => Promise<void>;
  /** Đồng bộ vai trò/DID theo máy chủ (không đăng nhập lại). */
  syncMeta: (role: Role, did?: string) => void;
  secondsUntilLock: number | null;
}

const Ctx = createContext<WalletCtx | null>(null);

export function WalletProvider({ children }: { children: ReactNode }) {
  const [wallet, setWallet] = useState<UnlockedWallet | null>(null);
  const [keystores, setKeystores] = useState<StoredKeystore[]>([]);
  const [loading, setLoading] = useState(true);
  const [secondsUntilLock, setSeconds] = useState<number | null>(null);
  const lastActivity = useRef(Date.now());
  const started = useRef(false);
  const openedRef = useRef(false);
  const lastTouched = useRef(0);
  const lastTouchAt = useRef(0);
  // Bộ đệm truy vấn giữ dữ liệu của tài khoản trước; đổi danh tính là xoá sạch
  // để tài khoản sau tải lại từ máy chủ, không thấy văn bằng của người khác.
  const qc = useQueryClient();

  const refreshKeystores = useCallback(async () => {
    setKeystores(await listKeystores());
  }, []);

  useEffect(() => {
    // Khoá riêng chỉ sống trong bộ nhớ tab nên tải lại trang là ví đã khoá —
    // token phiên còn trong sessionStorage thì xoá theo, kẻo phiên đăng nhập sống
    // tiếp khi không còn ai mở ví (W-06).
    // Từ 17/11: khôi phục có điều kiện qua src/lib/session.ts; không khôi phục được
    // thì vẫn xoá JWT.
    if (started.current) return;
    started.current = true;
    void (async () => {
      try {
        const r = await keySession.restore();
        const usable = r && session.get() && await sessionKeyStillMain(r.wallet.address, r.wallet.publicKeyHex);
        if (r && usable && !openedRef.current) {
          openedRef.current = true;
          setWallet(r.wallet);
          lastActivity.current = r.expiresAt - IDLE_LOCK_MS;
        } else if (!openedRef.current) {
          session.clear();
          await keySession.clear();
        }
        await keySession.purgeOrphans();
      } catch {
        if (!openedRef.current) session.clear();
      }
      await refreshKeystores().catch(() => undefined);
      setLoading(false);
    })();
  }, [refreshKeystores]);

  const lock = useCallback(() => {
    // Xoá bản ghi phiên trước khi huỷ khoá trong RAM, để F5 không khôi phục lại.
    void keySession.clear();
    // Ghi đè khoá riêng bằng 0 thay vì chỉ bỏ tham chiếu: closure nào còn giữ
    // đối tượng ví cũ (giao dịch đang dở) cũng không ký được nữa (W-06).
    setWallet((w) => {
      w?.keyPair.privateKey.fill(0);
      w?.retiredKeys?.forEach((k) => k.privateKey.fill(0));
      return null;
    });
    doLogout();
    qc.clear();
    setSeconds(null);
  }, [qc]);

  /**
   * Sau khi mở ví thì đăng nhập luôn để lấy token phiên, đồng thời **đồng bộ
   * vai trò theo máy chủ**: ví khai "holder" nhưng đã được phong admin thì phải
   * thấy menu admin, chứ không phải giữ mãi vai trò tự khai lúc tạo ví.
   */
  const finishUnlock = useCallback(async (w: UnlockedWallet): Promise<UnlockedWallet> => {
    const { role, entity } = await login(w);
    // Ưu tiên DID máy chủ đã ghi danh (ví cũ có thể mang DID dạng có đoạn vai trò).
    const did = entity.did || w.did;
    // Cụm từ ghi nhớ chỉ để hiển thị một lần lúc tạo ví — không mang vào context
    // toàn cục, nơi mọi component (và React DevTools) đọc được suốt phiên (W-03).
    const { mnemonic: _shownOnce, ...rest } = w;
    void _shownOnce;
    const synced: UnlockedWallet = { ...rest, role, did };
    if (role !== w.role || did !== w.did) await updateKeystoreMeta(w.address, { role, did }).catch(() => undefined);
    qc.clear();
    openedRef.current = true;
    setWallet(synced);
    lastActivity.current = Date.now();
    void keySession.save(synced, Date.now() + IDLE_LOCK_MS).catch(() => undefined);
    // Ví đã đổi khoá: chuyển nốt két sang khoá đang dùng (lỗi thì lần mở sau làm tiếp, két vẫn đọc được bằng khoá cũ).
    if (synced.retiredKeys) void openVault(synced).rekey().catch(() => undefined);
    return synced;
  }, [qc]);

  const unlock = useCallback(
    async (address: string, passphrase: string) => {
      const w = await openWallet(address, passphrase);
      return finishUnlock(w);
    },
    [finishUnlock],
  );

  const adopt = useCallback(
    async (w: UnlockedWallet) => {
      await finishUnlock(w);
      await refreshKeystores();
    },
    [finishUnlock, refreshKeystores],
  );

  // Đồng hồ tự khoá.
  useEffect(() => {
    if (!wallet) return;
    const bump = () => { lastActivity.current = Date.now(); };
    const events: (keyof WindowEventMap)[] = ["click", "keydown", "mousemove", "scroll", "touchstart"];
    events.forEach((e) => window.addEventListener(e, bump, { passive: true }));

    const timer = setInterval(() => {
      const left = IDLE_LOCK_MS - (Date.now() - lastActivity.current);
      setSeconds(Math.max(0, Math.ceil(left / 1000)));
      if (left <= 0) { lock(); return; }
      // Gia hạn bản ghi phiên theo hoạt động, tiết lưu ~30 s.
      if (lastActivity.current !== lastTouched.current && Date.now() - lastTouchAt.current >= 30_000) {
        lastTouched.current = lastActivity.current;
        lastTouchAt.current = Date.now();
        void keySession.touch(lastActivity.current + IDLE_LOCK_MS).catch(() => undefined);
      }
    }, 1000);

    return () => {
      events.forEach((e) => window.removeEventListener(e, bump));
      clearInterval(timer);
    };
  }, [wallet, lock]);

  /**
   * Đồng bộ vai trò và DID theo máy chủ (ưu tiên máy chủ) mà không bắt đăng nhập
   * lại: cập nhật context và keystore khi khác giá trị đang giữ. Không đổi phiên/khoá phiên.
   */
  const syncMeta = useCallback((role: Role, did?: string) => {
    setWallet((w) => {
      if (!w) return w;
      const nextDid = did || w.did;
      if (w.role === role && w.did === nextDid) return w;
      void updateKeystoreMeta(w.address, { role, did: nextDid }).catch(() => undefined);
      return { ...w, role, did: nextDid };
    });
  }, []);

  // Mỗi lần mở ví và mỗi lần cửa sổ lấy lại tiêu điểm: hỏi /auth/me (cùng khoá
  // truy vấn với useMe nên dùng chung bộ đệm) rồi đồng bộ vai trò + DID.
  const address = wallet?.address;
  useEffect(() => {
    if (!address) return;
    let cancelled = false;
    const pull = () => {
      qc.fetchQuery({
        queryKey: ["me", address, getBackend().id],
        queryFn: () => api.get<{ entity: { role: Role; did: string } }>("/auth/me"),
        // Chuyển qua lại cửa sổ không hỏi dồn; đổi ví (qc.clear) hay làm mới ["me"] vẫn hỏi ngay.
        staleTime: 60_000,
      })
        .then((me) => { if (!cancelled && me?.entity?.role) syncMeta(me.entity.role, me.entity.did); })
        .catch(() => undefined);
    };
    pull();
    window.addEventListener("focus", pull);
    return () => { cancelled = true; window.removeEventListener("focus", pull); };
  }, [address, qc, syncMeta]);

  // Token phiên mất (hết hạn hoặc bị 401) thì khoá ví theo.
  useEffect(() => {
    if (wallet && !session.get()) lock();
  });

  const value = useMemo(
    () => ({ wallet, keystores, loading, unlock, adopt, lock, refreshKeystores, syncMeta, secondsUntilLock }),
    [wallet, keystores, loading, unlock, adopt, lock, refreshKeystores, syncMeta, secondsUntilLock],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useWallet(): WalletCtx {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useWallet phải nằm trong <WalletProvider>");
  return ctx;
}
