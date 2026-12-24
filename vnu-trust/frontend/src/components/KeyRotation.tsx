import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useWallet } from "../hooks/useWallet";
import { useChainMode, useMe } from "../hooks/useChain";
import { accountOfKey, rotationSupported } from "../lib/accountKey";
import { ensureGas } from "../lib/chain";
import { getEscrow, rescanInbox, syncInbox } from "../lib/inbox";
import {
  cancelRotation, dismissRotatedNote, executeRotation, prepareRotation, rotatedNote, RotatedNotSignedInError, sessionKeyStillMain,
} from "../lib/keyRotation";
import { isValidMnemonic, normalizeMnemonic } from "../lib/mnemonic";
import { openVault } from "../lib/vault";
import { loadPending } from "../lib/vpRequest";
import {
  addRetiredKey, addressFromPublicKeyHex, countRetiredKeys, getKeystore, previewFromMnemonic, reopenRetiredKeys, unlockWallet, type UnlockedWallet,
} from "../lib/wallet";
import MnemonicPanel from "./MnemonicPanel";
import { Alert, Section } from "./ui";

const NOTICE_KEY = "vnu-wallet-notice";
/** Ví vừa bị khoá giữa lúc đổi khoá: trang tài khoản biến mất theo, nên lời giải thích để lại cho trang Ví. */
function leaveWalletNotice(text: string) { try { sessionStorage.setItem(NOTICE_KEY, text); } catch { /* bỏ qua */ } }
export function takeWalletNotice(): string | null {
  try { const t = sessionStorage.getItem(NOTICE_KEY); sessionStorage.removeItem(NOTICE_KEY); return t; } catch { return null; }
}

/** Lần đổi khoá dở, đọc từ máy này nên biết được cả khi mất chuỗi. */
const useUnfinished = (address: string | undefined) => useQuery({
  queryKey: ["key-rotation", "pending", "local", address],
  queryFn: async () => Boolean((await getKeystore(address!))?.next),
  enabled: Boolean(address), retry: false, staleTime: Infinity,
}).data === true;
const UnfinishedAlert = () => (
  <Alert tone="warn" title="Có một lần đổi khoá chưa xong">Ví vẫn dùng khoá cũ. Làm tiếp bằng đúng 12 từ mới của lần trước, hoặc huỷ.</Alert>
);

/** Đổi khoá ví giữ nguyên địa chỉ và DID. Chỉ ẩn khi chuỗi trả lời là gói chưa có chức năng này; không hỏi được thì nói rõ. */
export default function KeyRotationCard() {
  const { wallet } = useWallet();
  const unfinished = useUnfinished(wallet?.address);
  const { live } = useChainMode();
  const supported = useQuery({
    queryKey: ["key-rotation", "supported", wallet?.publicKeyHex],
    queryFn: () => rotationSupported(wallet!.publicKeyHex),
    // Nút công khai hay trả 429 ngay sau một giao dịch: tự hỏi lại rồi mới báo "Chưa hỏi được chuỗi".
    enabled: Boolean(wallet) && live, retry: 3, retryDelay: 3000, staleTime: Infinity,
  });
  if (!wallet || !live || supported.data === false) return null;
  if (supported.data === undefined) {
    const failed = supported.errorUpdateCount > 0;
    if (!failed && !unfinished) return null; // đang hỏi lần đầu
    return (
      <div id="doi-khoa">
        <Section title="Đổi khoá ví">
          <div className="space-y-4">
            {unfinished && <UnfinishedAlert />}
            {failed ? (
              <Alert tone="warn" title="Chưa hỏi được chuỗi">
                Chưa biết đổi khoá được hay không{unfinished ? ", và lần đổi dở đã lên chuỗi hay chưa" : ""}. Không có gì bị mất.
                <button type="button" className="btn-secondary mt-3" disabled={supported.isFetching} onClick={() => { void supported.refetch(); }}>Thử lại</button>
              </Alert>
            ) : <p role="status" className="text-sm text-muted">Đang hỏi chuỗi…</p>}
          </div>
        </Section>
      </div>
    );
  }
  return (
    <div id="doi-khoa" className="space-y-6">
      <AfterRotation key={wallet.publicKeyHex} wallet={wallet} />
      <RotateSection wallet={wallet} />
      {addressFromPublicKeyHex(wallet.publicKeyHex) !== wallet.address && <OldKeysSection wallet={wallet} />}
    </div>
  );
}

function RotateSection({ wallet }: { wallet: UnlockedWallet }) {
  const { adopt, lock } = useWallet();
  const me = useMe();
  const nav = useNavigate();
  const qc = useQueryClient();
  const [pass, setPass] = useState("");
  const [words, setWords] = useState<{ mnemonic: string; publicKeyHex: string } | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [inboxWarn, setInboxWarn] = useState("");

  const leave = (text: string) => { leaveWalletNotice(text); nav("/wallet"); };
  // Lần đổi khoá dở từ trước: hỏi chuỗi ngay khi mở trang; đã được áp thì khoá đang mở là khoá cũ, phải mở lại ví.
  const pending = useQuery({
    queryKey: ["key-rotation", "pending", wallet.address, wallet.publicKeyHex],
    queryFn: async () => {
      if (await sessionKeyStillMain(wallet.address, wallet.publicKeyHex)) return Boolean((await getKeystore(wallet.address))?.next);
      lock();
      leave("Khoá của ví này đã được đổi xong. Hãy mở lại ví để dùng khoá mới.");
      return false;
    },
    retry: false, staleTime: Infinity,
  });
  const unfinished = useUnfinished(wallet.address);
  const hasUnfinished = pending.data ?? unfinished; // chuỗi im lặng thì lượt hỏi trên chưa xong
  const refresh = () => qc.invalidateQueries({ queryKey: ["key-rotation", "pending"] });

  const start = async (e: FormEvent) => {
    e.preventDefault();
    setErr(""); setInboxWarn(""); setBusy("Đang chuẩn bị khoá mới…");
    try {
      // Nhận hết văn bằng đang chờ: chúng niêm phong cho khoá hiện tại, máy khác chỉ có 12 từ mới sẽ không mở được.
      await syncInbox(wallet, openVault(wallet), { keep: getEscrow(wallet.address), into: "pending" })
        .then((r) => { if (r.failed.length) throw new Error(r.failed[0]!.reason); })
        .catch((e2: Error) => setInboxWarn(e2.message));
      setWords(await prepareRotation(wallet.address, pass));
    } catch (e2) {
      setErr((e2 as Error).message);
    } finally {
      setBusy("");
      void refresh();
    }
  };
  const send = async () => {
    if (!words) return;
    setErr(""); setBusy("Đang kiểm phí giao dịch…");
    try {
      await ensureGas(wallet.address);
      await executeRotation(wallet.address, pass, words.publicKeyHex, { adopt, lock }, {
        onPhase: (p) => setBusy(p === "waiting" ? "Đang chờ chuỗi xác nhận…" : "Đang ký…"),
      });
      setWords(null); setPass("");
    } catch (e) {
      if (e instanceof RotatedNotSignedInError) { leave(e.message); return; }
      setErr((e as Error).message);
    } finally {
      setBusy("");
      void refresh();
    }
  };
  const cancel = async () => {
    setErr(""); setBusy("Đang huỷ…");
    try { await cancelRotation(wallet.address); setWords(null); } catch (e) { setErr((e as Error).message); } finally { setBusy(""); void refresh(); }
  };

  const waitingRequest = loadPending(sessionStorage, wallet.address) !== null;
  return (
    <Section title="Đổi khoá ví"
      description="Dùng khi nghi lộ khoá hoặc 12 từ. Địa chỉ, DID, vai trò và văn bằng giữ nguyên; khoá cũ và 12 từ cũ không đăng nhập, không ký được nữa.">
      <div className="space-y-4">
        {words ? (
          <>
            {inboxWarn && <Alert tone="warn" title="Chưa nhận hết văn bằng đang chờ">{inboxWarn} Vẫn đổi khoá được: máy này giữ khoá cũ để mở chúng.</Alert>}
            {busy ? <p role="status">{busy} Đừng đóng trang.</p>
              : <MnemonicPanel mnemonic={words.mnemonic} lastStep="Đổi khoá" confirmLabel="Xác nhận và đổi khoá" onConfirmed={() => { void send(); }} />}
          </>
        ) : (
          <>
            {hasUnfinished
              ? <UnfinishedAlert />
              : <Alert tone="info" title="Sau khi đổi khoá">
                  12 từ mới thay cho 12 từ cũ. Giữ 12 từ cũ tới khi đã tải tệp sao lưu văn bằng mới và chuyển xong các thiết bị khác: chỉ chúng mở được văn bằng gửi
                  trước lúc đổi ở máy chưa có khoá cũ. Liên kết chia sẻ đã tạo không còn đạt kiểm tra, phải tạo lại.
                  {waitingRequest && " Yêu cầu xác minh bạn đang chờ trả lời sẽ bị huỷ."}
                </Alert>}
            {me.data && !me.data.onChain.hasActiveDid && <Alert tone="warn">Cần DID đang hoạt động mới đổi khoá được.</Alert>}
            <form className="flex flex-col sm:flex-row sm:items-end gap-3" onSubmit={(e) => { void start(e); }}>
              <div className="flex-1 min-w-0">
                <label className="label" htmlFor="rot-pass">Mật khẩu của ví trên máy này</label>
                <input id="rot-pass" className="input" type="password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} />
              </div>
              <button className="btn-primary" disabled={busy !== "" || pass === "" || !me.data?.onChain.hasActiveDid}>
                {busy || (hasUnfinished ? "Làm tiếp" : "Tạo khoá mới")}
              </button>
              {hasUnfinished && <button type="button" className="btn-secondary" disabled={busy !== ""} onClick={() => { void cancel(); }}>Huỷ lần đổi khoá dở</button>}
            </form>
          </>
        )}
        {err && <Alert tone="bad" title="Chưa đổi được khoá">{err}</Alert>}
      </div>
    </Section>
  );
}

/** Việc còn lại sau khi đổi khoá; hiện tới khi người dùng ẩn, kể cả khi lần đổi hoàn tất lúc mở lại ví. */
function AfterRotation({ wallet }: { wallet: UnlockedWallet }) {
  const [note, setNote] = useState(() => rotatedNote(wallet.address));
  if (!note) return null;
  return (
    <div role="status">
      <Alert tone="ok" title="Đã đổi khoá ví">
        <p>Khoá cũ không đăng nhập và không ký được nữa. Việc nên làm ngay:</p>
        <ul className="list-disc pl-5 mt-2 space-y-1">
          <li>Ghi khoá mới vào tài liệu DID, ở thẻ Danh tính trên chuỗi phía trên.</li>
          <li>Tải lại <a className="link" href="#sao-luu">tệp khoá và tệp sao lưu văn bằng</a>: tệp cũ mang khoá cũ.</li>
          <li>Giữ 12 từ cũ tới khi đã tải tệp sao lưu văn bằng mới và chuyển xong các thiết bị khác. Sau đó mới huỷ.</li>
          <li>Tạo lại liên kết chia sẻ ở <Link className="link" to="/holder">Văn bằng của tôi</Link>: bản ký bằng khoá cũ không còn đạt.</li>
          {wallet.role === "issuer" && <li>Ký lại danh sách trạng thái ở <Link className="link" to="/issuer">Đơn vị cấp bằng</Link>. Văn bằng đã cấp vẫn hợp lệ.</li>}
          {note.request && <li>Yêu cầu xác minh đang chờ đã bị huỷ vì gắn với khoá cũ: <Link className="link" to="/verifier">tạo yêu cầu mới</Link>.</li>}
        </ul>
        <button type="button" className="btn-secondary mt-3" onClick={() => { dismissRotatedNote(wallet.address); setNote(null); }}>Đã xong, ẩn mục này</button>
      </Alert>
    </div>
  );
}

/** Đưa lại khoá cũ vào ví để mở văn bằng còn niêm phong cho nó (khôi phục ở máy khác, hoặc đã đặt lại mật khẩu). */
function OldKeysSection({ wallet }: { wallet: UnlockedWallet }) {
  const { adopt } = useWallet();
  const [pass, setPass] = useState("");
  const [old, setOld] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const onDisk = useQuery({ queryKey: ["key-rotation", "retired", wallet.address, wallet.retiredKeys?.length ?? 0], queryFn: () => countRetiredKeys(wallet.address), retry: false });
  const opened = wallet.retiredKeys?.length ?? 0;
  const locked = Math.max(0, (onDisk.data ?? 0) - opened);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(""); setBusy(true);
    try {
      const phrase = normalizeMnemonic(old);
      if (isValidMnemonic(phrase)) {
        const owner = await accountOfKey(previewFromMnemonic(phrase).publicKeyHex);
        if (owner.address !== wallet.address) throw new Error("12 từ này không thuộc ví đang mở");
        await addRetiredKey(wallet.address, pass, phrase);
      } else if (locked === 0 || await reopenRetiredKeys(wallet.address, pass, old) === 0) {
        throw new Error(locked > 0 ? "Không mở được khoá cũ nào bằng 12 từ hay mật khẩu này" : "Cụm từ không hợp lệ, kiểm tra lại 12 từ cũ");
      }
      rescanInbox(wallet.address); // các lượt quét trước bỏ qua phong bì của khoá này
      setOld(""); setPass("");
      await adopt(await unlockWallet(wallet.address, pass));
    } catch (e2) {
      setErr((e2 as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <details className="sheet p-5 sm:p-6" open={locked > 0}>
      <summary className="cursor-pointer font-semibold">Khoá cũ để mở văn bằng trước khi đổi khoá ({opened} khoá)</summary>
      <div className="mt-4 space-y-4">
        {locked > 0 && <Alert tone="warn">Máy này còn {locked} khoá cũ mã hoá bằng mật khẩu trước. Nhập mật khẩu đó để mở.</Alert>}
        <p className="text-sm text-muted max-w-prose">Cần khi ví khôi phục bằng 12 từ mới không mở được văn bằng gửi trước lúc đổi khoá. Khoá cũ chỉ dùng để đọc, không ký được gì.</p>
        <form className="grid sm:grid-cols-2 gap-3" onSubmit={(e) => { void submit(e); }}>
          <div>
            <label className="label" htmlFor="old-key">{locked > 0 ? "Mật khẩu trước, hoặc 12 từ cũ" : "12 từ cũ"}</label>
            <input id="old-key" className="input" type="password" autoComplete="off" value={old} onChange={(e) => setOld(e.target.value)} />
          </div>
          <div>
            <label className="label" htmlFor="old-key-pass">Mật khẩu của ví trên máy này</label>
            <input id="old-key-pass" className="input" type="password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} />
          </div>
          <div className="sm:col-span-2"><button className="btn-secondary" disabled={busy || old.trim() === "" || pass === ""}>{busy ? "Đang mở…" : "Mở khoá cũ"}</button></div>
        </form>
        {err && <Alert tone="bad">{err}</Alert>}
      </div>
    </details>
  );
}
