import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useWallet } from "../hooks/useWallet";
import { useChainMode } from "../hooks/useChain";
import { api } from "../lib/api";
import { getBackend } from "../lib/backend";
import { requestGas, getBalance, formatApt, chainConfigured, FAUCET_PAGE } from "../lib/chain";
import { Section, Alert, Mono } from "./ui";

/** Dưới mức này thì một vài giao dịch nữa là hết — nhắc người dùng nạp trước. */
const LOW = 20_000_000n;

/**
 * TỰ PHỤC VỤ GAS.
 *
 * Gọi hàm entry trên chuỗi nào cũng tốn phí, nên mỗi tài khoản phải có một ít
 * token testnet. Thẻ này để họ **tự xin cho chính mình** bằng một nút bấm.
 *
 * ĐÂY KHÔNG PHẢI VÍ TIỀN: không có chuyển khoản, không có người nhận, không có
 * số tiền để gõ. Hệ thống không hề có chức năng gửi token giữa các tài khoản —
 * token duy nhất chạm tới ở đây là phí gas của chính mình.
 */
export default function GasPanel({ compact = false }: { compact?: boolean }) {
  const { wallet } = useWallet();
  const { live } = useChainMode();
  const qc = useQueryClient();
  const [err, setErr] = useState("");

  const balance = useQuery({
    queryKey: ["chain", "balance", wallet?.address],
    queryFn: () => getBalance(wallet!.address),
    enabled: Boolean(wallet) && live && chainConfigured(),
    refetchInterval: 120_000,
    refetchIntervalInBackground: false,
  });

  // Dùng chung khoá với useChainMode nên không thêm lời gọi mạng.
  const health = useQuery({
    queryKey: ["health", getBackend().id],
    queryFn: () => api.getAnonymous<{ gasTap?: { enabled: boolean } }>("/health"),
    staleTime: 30_000,
    retry: false,
  });
  // Chưa biết (health lỗi/chưa về) thì vẫn hiện nút: lỗi thật sẽ báo khi bấm.
  const tapOff = health.data?.gasTap?.enabled === false;

  const mint = useMutation({
    mutationFn: () => requestGas(wallet!.address),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["chain", "balance"] }); },
    onError: (e) => setErr((e as Error).message),
  });

  if (!wallet) return null;

  if (!live || !chainConfigured()) {
    if (compact) return null;
    return (
      <Section title="Phí giao dịch">
        <Alert tone="warn">
          Đang ở chế độ thử, chưa nối chuỗi. Không cần phí giao dịch.
        </Alert>
      </Section>
    );
  }

  const bal = balance.data ?? 0n;
  const low = bal < LOW;

  const body = (
    <>
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="label">Số dư</p>
          <p className="mt-1 text-2xl font-bold tabular-nums">
            {balance.isLoading ? "…" : formatApt(bal)}
            <span className="ml-1.5 text-base font-semibold text-muted">APT</span>
          </p>
        </div>
        {!tapOff && (
          <button className="btn-secondary" type="button" disabled={mint.isPending}
            onClick={() => mint.mutate()}>
            {mint.isPending ? "Đang nhận…" : "Nhận phí giao dịch"}
          </button>
        )}
      </div>

      {tapOff && (
        <div className="mt-4">
          <Alert tone="info" title="Dịch vụ chưa bật cấp phí giao dịch">
            Hãy xin token APT ở trang faucet của Aptos testnet cho địa chỉ ví của bạn:{" "}
            <a className="underline" href={FAUCET_PAGE} target="_blank" rel="noopener noreferrer">{FAUCET_PAGE}</a>.
            Địa chỉ ví để dán vào trang đó: <Mono value={wallet.address} />
          </Alert>
        </div>
      )}

      <div role="status" aria-live="polite">
        {mint.isSuccess && !mint.isPending && !err && (
          <p className="mt-4 text-sm">Đã nhận phí giao dịch</p>
        )}
      </div>

      {low && !balance.isLoading && (
        <div className="mt-4">
          <Alert tone="warn" title="Sắp hết phí giao dịch">
            Mỗi lần ký một giao dịch (đăng ký DID, cấp văn bằng, phê duyệt đơn vị cấp bằng) đều tốn
            một ít phí. {tapOff ? "Xin token ở trang faucet bên dưới" : "Bấm “Nhận phí giao dịch”"} để nạp trước khi thao tác.
          </Alert>
        </div>
      )}

      {err && <div className="mt-4"><Alert tone="bad" title="Không nhận được phí giao dịch">{err}</Alert></div>}

      {!compact && (
        <p className="mt-4 text-sm text-muted max-w-prose">
          Token thử nghiệm chỉ để trả phí giao dịch, không có giá trị và không chuyển được
          cho ai. Ví của bạn: <Mono value={wallet.address} />
        </p>
      )}
    </>
  );

  return compact
    ? <div className="rounded-sheet border border-rule p-4 bg-sheet">{body}</div>
    : (
      <Section title="Phí giao dịch"
        description="Mỗi lần ký cần một ít token APT để trả phí. Trên mạng thử nghiệm, bạn nhận miễn phí.">
        {body}
      </Section>
    );
}
