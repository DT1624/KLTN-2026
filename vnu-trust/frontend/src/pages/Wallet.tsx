import { useEffect, useId, useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useWallet } from "../hooks/useWallet";
import { useTitle } from "../hooks/useTitle";
import { buildWallet, buildImported, persistWallet, restoreFromMnemonic, previewFromMnemonic,
  publicKeyOfPrivate, listKeystores, importKeystoreFile, deleteKeystore,
  checkPassphraseStrength, type Role, type UnlockedWallet } from "../lib/wallet";
import { isValidMnemonic, normalizeMnemonic } from "../lib/mnemonic";
import MnemonicPanel from "../components/MnemonicPanel";
import Pager from "../components/Pager";
import { PAGE_SIZE } from "../lib/pageSize";
import { loadPending, requestReturnPath } from "../lib/vpRequest";
import { TabBar, TabPanel, type TabDef } from "../components/Tabs";
import { markBackup } from "../lib/backup";
import type { Entity } from "../lib/api";
import { accountAuthKey } from "../lib/chain";
import { accountToRestore, type KeyAccount } from "../lib/accountKey";
import { openWallet } from "../lib/keyRotation";
import { takeWalletNotice } from "../components/KeyRotation";
import { registerEntity, lookupEntity, ensureRegistered, NotRegisteredError } from "../lib/auth";
import { Card, Alert, Mono, Spinner, Empty, Req, roleLabel, useBusyRetry } from "../components/ui";

/** Trang làm việc theo vai trò đã đồng bộ từ máy chủ. */
const homeFor = (role: Role) =>
  role === "issuer" ? "/issuer" : role === "admin" || role === "root" ? "/admin" : "/holder";

/** Sau khi mở ví: còn yêu cầu xác minh đang chờ trả lời (ví tự khoá giữa chừng) thì về đó, không thì trang theo vai trò. */
const landingFor = (w: Pick<UnlockedWallet, "address" | "role">) =>
  loadPending(sessionStorage, w.address) ? "/verifier" : homeFor(w.role);

/** Tên hiển thị mặc định khi người dùng để trống: `Tài khoản 0x1234…abcd`. */
const defaultLabel = (address: string) => `Tài khoản ${address.slice(0, 6)}…${address.slice(-4)}`;

const WALLET_TABS: TabDef[] = [
  { id: "unlock", label: "Mở ví" },
  { id: "create", label: "Tạo ví mới" },
  { id: "import", label: "Khôi phục ví" },
];

export default function WalletPage() {
  useTitle("Ví");
  const [notice] = useState(takeWalletNotice);
  const { keystores, loading, unlock, adopt, refreshKeystores, wallet } = useWallet();
  const [tab, setTab] = useState<"unlock" | "create" | "import">("unlock");
  const nav = useNavigate();
  // Mở ví để trả lời một yêu cầu xác minh: xong thì quay lại đúng yêu cầu đó.
  const back = requestReturnPath(useLocation().state);
  // Sau khi một luồng đăng nhập xong: chờ ví (đã đồng bộ vai trò) vào context rồi chuyển trang.
  const [arrived, setArrived] = useState(false);
  useEffect(() => {
    if (arrived && wallet) nav(back ?? landingFor(wallet), { replace: true });
  }, [arrived, wallet, nav, back]);
  const finish = async (w: UnlockedWallet) => {
    await adopt(w);
    setArrived(true);
  };

  if (loading) return <Spinner label="Đang đọc ví trong trình duyệt…" />;

  // Trang được dựng lại khi ví vừa mở (Layout), nên `arrived` có thể đã mất: chuyển ngay tại đây.
  if (wallet && back) return <Navigate to={back} replace />;

  if (wallet) {
    return (
      <div className="max-w-3xl space-y-6">
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">Ví của bạn</h1>
        <Alert tone="ok" title="Ví đang mở">
          Bạn đang đăng nhập với tên <strong>{wallet.label}</strong>.
        </Alert>
        <button className="btn-primary" onClick={() => nav(landingFor(wallet))}>
          Vào khu vực làm việc
        </button>
      </div>
    );
  }

  return (
    <div className="max-w-3xl space-y-6">
      <header>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">Ví của bạn</h1>
        <p className="mt-2 text-muted max-w-prose">
          Khoá riêng được tạo và mã hoá ngay trong trình duyệt này. Mật khẩu không bao giờ rời khỏi máy.
        </p>
      </header>

      {back && <Alert tone="info">Mở hoặc tạo ví để trả lời yêu cầu xác minh; xong bạn sẽ quay lại đúng yêu cầu đó.</Alert>}

      {notice && <Alert tone="warn" title="Mở lại ví">{notice}</Alert>}

      <TabBar tabs={WALLET_TABS} active={tab} onSelect={(id) => setTab(id as "unlock" | "create" | "import")} />

      <TabPanel id={tab}>
        <div className="sheet p-5 sm:p-6">
          {tab === "unlock" && (
            <UnlockPanel keystores={keystores} onUnlock={unlock} onAdopt={finish} onDeleted={refreshKeystores}
              onEmpty={() => setTab("create")} />
          )}
          {tab === "create" && <CreatePanel onDone={finish} />}
          {tab === "import" && <ImportPanel onDone={finish} onRestored={refreshKeystores} />}
        </div>
      </TabPanel>
    </div>
  );
}

function UnlockPanel({ keystores, onUnlock, onAdopt, onDeleted, onEmpty }: {
  keystores: Awaited<ReturnType<typeof import("../lib/wallet").listKeystores>>;
  onUnlock: (a: string, p: string) => Promise<unknown>;
  onAdopt: (w: UnlockedWallet) => Promise<void>;
  onDeleted: () => Promise<void>;
  onEmpty: () => void;
}) {
  const [selected, setSelected] = useState(keystores[0]?.address ?? "");
  const [pass, setPass] = useState("");
  const [err, setErr] = useState("");
  const [notReg, setNotReg] = useState(false);
  const [busy, setBusy] = useState(false);
  const retrying = useBusyRetry();
  const [pageRaw, setPage] = useState(0);
  const nav = useNavigate();
  const back = requestReturnPath(useLocation().state);
  const uid = useId();
  const pages = Math.max(1, Math.ceil(keystores.length / PAGE_SIZE));
  const page = Math.min(pageRaw, pages - 1);

  if (keystores.length === 0) {
    return (
      <Empty title="Chưa có ví nào trên trình duyệt này"
        hint="Tạo ví mới, hoặc khôi phục từ tệp sao lưu nếu bạn đã có ví ở máy khác."
        action={<button className="btn-primary" onClick={onEmpty}>Tạo ví mới</button>} />
    );
  }

  return (
    <form
      className="space-y-4"
      onSubmit={async (e) => {
        e.preventDefault();
        setErr(""); setNotReg(false); setBusy(true);
        try {
          const w = await onUnlock(selected, pass);
          setPass("");
          nav(back ?? landingFor(w as UnlockedWallet));
        } catch (e2) {
          if (e2 instanceof NotRegisteredError) setNotReg(true);
          else setErr((e2 as Error).message);
        } finally { setBusy(false); }
      }}
    >
      <div>
        <label className="label" htmlFor={`${uid}-ks`}>Chọn ví</label>
        <select id={`${uid}-ks`} className="input" value={selected} onChange={(e) => setSelected(e.target.value)}>
          {keystores.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((k) => (
            <option key={k.address} value={k.address}>
              {k.label}, {roleLabel(k.role)}, {k.address.slice(0, 10)}…{k.address.slice(-6)}
            </option>
          ))}
        </select>
        <Pager page={page} pages={pages} hasNext={page < pages - 1}
          onPage={(p) => { setPage(p); setSelected(keystores[p * PAGE_SIZE]?.address ?? ""); }} />
      </div>
      <div>
        <label className="label" htmlFor={`${uid}-pw`}>Mật khẩu ví <Req /></label>
        <input id={`${uid}-pw`} type="password" className="input" value={pass} autoComplete="current-password"
          onChange={(e) => setPass(e.target.value)} placeholder="Mật khẩu bạn đặt khi tạo ví" required />
      </div>
      {err && <Alert tone="bad">{err}</Alert>}
      {notReg && (
        <Alert tone="warn" title="Ví hợp lệ nhưng chưa có tài khoản trên máy chủ này">
          <p>Địa chỉ ví này chưa được ghi danh. Đăng ký để tiếp tục; không cần tạo ví mới.</p>
          <button type="button" className="btn-primary mt-3" disabled={busy || !pass}
            onClick={async () => {
              setErr(""); setBusy(true);
              try {
                const w = await openWallet(selected, pass);
                await ensureRegistered(w);
                await onAdopt(w);
                setPass(""); setNotReg(false);
              } catch (e2) {
                setErr((e2 as Error).message);
              } finally { setBusy(false); }
            }}>
            {busy ? retrying ?? "Đang đăng ký…" : "Đăng ký tài khoản trên máy chủ này"}
          </button>
        </Alert>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <button className="btn-primary" disabled={busy || !pass}>
          {busy ? retrying ?? "Đang mở…" : "Mở ví"}
        </button>
        <button type="button" className="btn-quiet !text-son"
          onClick={async () => {
            if (!confirm("Xoá ví này khỏi trình duyệt? Không khôi phục được nếu bạn chưa sao lưu.")) return;
            await deleteKeystore(selected);
            await onDeleted();
            setSelected("");
          }}>
          Xoá ví khỏi máy này
        </button>
      </div>
    </form>
  );
}

function StrengthNote({ strength }: { strength: { ok: boolean; message: string } | null }) {
  if (!strength) return null;
  return (
    <p className={`mt-1.5 text-sm ${strength.ok ? "text-ink" : "text-son"}`}>
      {strength.message}
    </p>
  );
}

function CreatePanel({ onDone }: { onDone: (w: UnlockedWallet) => Promise<void> }) {
  const [label, setLabel] = useState("");
  const [email, setEmail] = useState("");
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const retrying = useBusyRetry();
  const [created, setCreated] = useState<UnlockedWallet | null>(null);
  const [doneErr, setDoneErr] = useState("");
  const uid = useId();

  const strength = pass ? checkPassphraseStrength(pass) : null;

  // Ví đã đăng ký và ghi xong nhưng chưa cho vào hệ thống: bắt chép 12 từ trước đã.
  if (created?.mnemonic) {
    return (
      <Card title="Cụm từ khôi phục của bạn"
        subtitle="Bước bắt buộc. Đây là thứ duy nhất đăng nhập được ở máy khác.">
        <MnemonicPanel
          mnemonic={created.mnemonic}
          onConfirmed={() => {
            markBackup(created.address, "mnemonicAt"); // P4.3: đã chép và nhập lại đúng 12 từ
            setDoneErr("");
            onDone(created).catch((e2) => setDoneErr((e2 as Error).message));
          }}
        />
        {doneErr && <div className="mt-4"><Alert tone="bad">{doneErr}</Alert></div>}
      </Card>
    );
  }

  return (
    <form
      className="space-y-5"
      onSubmit={async (e) => {
        e.preventDefault();
        setErr("");
        if (pass !== pass2) return setErr("Hai ô mật khẩu không khớp");
        setBusy(true);
        try {
          // Dựng trong bộ nhớ → đăng ký → mới ghi IndexedDB: đăng ký lỗi thì không để keystore mồ côi.
          const w = await buildWallet({ passphrase: pass, label: label.trim() });
          await registerEntity(w, email.trim() || undefined);
          await persistWallet(w, pass);
          // Chưa đăng nhập vội — hiện 12 từ và bắt xác nhận đã chép trước.
          setCreated(w);
        } catch (e2) {
          setErr((e2 as Error).message);
        } finally { setBusy(false); }
      }}
    >
      <div className="rounded-sheet border border-primary ring-1 ring-primary bg-primary-soft/40 p-3">
        <span className="block font-semibold">Tài khoản</span>
        <span className="block text-sm text-muted mt-0.5">
          Nhận, lưu giữ, chia sẻ và xác minh văn bằng. Sau này tài khoản có thể được cấp quyền đơn vị
          cấp bằng hoặc quản trị trên chuỗi.
        </span>
      </div>

      <div>
        <label className="label" htmlFor={`${uid}-lb`}>Tên hiển thị <Req /></label>
        <input id={`${uid}-lb`} className="input" value={label} onChange={(e) => setLabel(e.target.value)}
          placeholder="Nguyễn Văn A, hoặc Trường ĐH Công nghệ" required minLength={2} />
      </div>

      <div>
        <label className="label" htmlFor={`${uid}-em`}>Email (không bắt buộc)</label>
        <input id={`${uid}-em`} type="email" className="input" value={email} onChange={(e) => setEmail(e.target.value)}
          placeholder="a@vnu.edu.vn" />
      </div>

      <div className="grid sm:grid-cols-2 gap-3">
        <div>
          <label className="label" htmlFor={`${uid}-p1`}>Mật khẩu ví <Req /></label>
          <input id={`${uid}-p1`} type="password" className="input" value={pass} autoComplete="new-password"
            onChange={(e) => setPass(e.target.value)} required />
          <StrengthNote strength={strength} />
        </div>
        <div>
          <label className="label" htmlFor={`${uid}-p2`}>Nhập lại mật khẩu <Req /></label>
          <input id={`${uid}-p2`} type="password" className="input" value={pass2} autoComplete="new-password"
            onChange={(e) => setPass2(e.target.value)} required />
        </div>
      </div>

      <Alert tone="info" title="Mật khẩu và cụm từ khôi phục là hai thứ khác nhau">
        <strong>Mật khẩu</strong> chỉ mở ví trên chính máy này. Quên mật khẩu thì vào tab Khôi phục ví,
        nhập 12 từ và đặt mật khẩu mới (không cần xoá ví trước).
        <br />
        <strong>Cụm từ 12 từ</strong> (hiện ở bước sau) mới là thứ đăng nhập được ở máy khác.
        Chúng tôi không lưu cả hai và không thể đặt lại.
      </Alert>

      {err && <Alert tone="bad">{err}</Alert>}
      <button className="btn-primary" disabled={busy || !strength?.ok}>
        {busy ? retrying ?? "Đang tạo…" : "Tạo ví"}
      </button>
    </form>
  );
}

function ImportPanel({ onDone, onRestored }: {
  onDone: (w: UnlockedWallet) => Promise<void>;
  onRestored: () => Promise<void>;
}) {
  const [mode, setMode] = useState<"phrase" | "file" | "key">("phrase");
  const [privKey, setPrivKey] = useState("");
  const [label, setLabel] = useState("");
  const [email, setEmail] = useState("");
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const retrying = useBusyRetry();
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const uid = useId();

  const modes: { id: "phrase" | "file" | "key"; label: string }[] = [
    { id: "phrase", label: "Bằng 12 từ" },
    { id: "file", label: "Từ tệp sao lưu" },
    { id: "key", label: "Từ khoá riêng" },
  ];

  return (
    <div className="space-y-4">
      <p className="text-muted max-w-prose">
        Dùng 12 từ khôi phục, tệp sao lưu hoặc khoá riêng của ví đã tạo ở máy khác.
      </p>
      <div className="flex flex-wrap gap-2" role="group" aria-label="Cách khôi phục">
        {modes.map((m) => (
          <button key={m.id} type="button" aria-pressed={mode === m.id}
            className={`rounded-ctrl border px-4 min-h-[44px] text-[15px] font-semibold ${
              mode === m.id ? "bg-primary-soft text-primary border-primary" : "bg-sheet text-ink-2 border-pencil"
            }`}
            onClick={() => setMode(m.id)}>
            {m.label}
          </button>
        ))}
      </div>

      {mode === "phrase" ? (
        <PhrasePanel onDone={onDone} />
      ) : mode === "file" ? (
        <div className="space-y-3">
          <p className="text-sm text-muted">
            Tệp sao lưu vẫn ở dạng đã mã hoá. Sau khi nạp, hãy sang tab Mở ví và nhập mật khẩu.
          </p>
          <div>
            <label className="label" htmlFor={`${uid}-file`}>Tệp sao lưu (.json)</label>
            <input id={`${uid}-file`} type="file" accept="application/json" className="input"
              onChange={async (e) => {
                setErr(""); setMsg("");
                const f = e.target.files?.[0];
                if (!f) return;
                try {
                  const rec = await importKeystoreFile(await f.text(), accountAuthKey);
                  await onRestored();
                  setMsg(`Đã nạp ví "${rec.label}". Chuyển sang tab Mở ví để đăng nhập.`);
                } catch (e2) { setErr((e2 as Error).message); }
              }} />
          </div>
          <div role="status" aria-live="polite">{msg && <Alert tone="ok">{msg}</Alert>}</div>
          {err && <Alert tone="bad">{err}</Alert>}
        </div>
      ) : (
        <form className="space-y-4"
          onSubmit={async (e) => {
            e.preventDefault(); setErr(""); setBusy(true);
            try {
              // Dựng trong bộ nhớ → tra/đăng ký máy chủ → mới ghi IndexedDB (lỗi thì không để keystore).
              // Ví đã đổi khoá thì địa chỉ không suy ra từ khoá: hỏi chuỗi, không đăng ký nhầm địa chỉ suy ra.
              const account = await accountToRestore(publicKeyOfPrivate(privKey));
              let w = await buildImported(privKey, pass, "", account?.address);
              w = { ...w, label: label.trim() || defaultLabel(w.address) };
              if ((await listKeystores()).some((k) => k.address === w.address)) {
                throw new Error("Ví này đã có sẵn trong trình duyệt");
              }
              const found = await lookupEntity(w.address);
              if (found) {
                w = { ...w, did: found.did || w.did, label: found.label || w.label };
              } else {
                await registerEntity(w, email.trim() || undefined);
              }
              await persistWallet(w, pass);
              await onDone(w);
            } catch (e2) { setErr((e2 as Error).message); }
            finally { setBusy(false); }
          }}>
          <Alert tone="warn" title="Chỉ nhập khoá riêng trên thiết bị bạn tin tưởng">
            Khoá riêng cho phép ký thay bạn. Không dán khoá này ở máy công cộng.
          </Alert>
          <div>
            <label className="label" htmlFor={`${uid}-pk`}>Khoá riêng Ed25519 <Req /></label>
            {/* type="password" + tắt tự điền: khoá riêng không vào lịch sử biểu mẫu,
                không bị kiểm chính tả gửi đi, không hiện rõ khi chia sẻ màn hình (W-10). */}
            <input id={`${uid}-pk`} className="input hex" type="password" autoComplete="off" spellCheck={false}
              value={privKey} onChange={(e) => setPrivKey(e.target.value)}
              placeholder="0x…" required />
          </div>
          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor={`${uid}-lb2`}>Tên hiển thị (không bắt buộc)</label>
              <input id={`${uid}-lb2`} className="input" value={label} onChange={(e) => setLabel(e.target.value)}
                minLength={2} placeholder="Để trống: Tài khoản 0x1234…abcd" />
            </div>
            <div>
              <label className="label" htmlFor={`${uid}-em2`}>Email (không bắt buộc)</label>
              <input id={`${uid}-em2`} type="email" className="input" value={email}
                onChange={(e) => setEmail(e.target.value)} placeholder="a@vnu.edu.vn" />
            </div>
          </div>
          <p className="text-sm text-muted">
            Địa chỉ đã có tài khoản trên máy chủ thì dùng hồ sơ sẵn có; chưa có thì tự đăng ký tài khoản mới.
          </p>
          <div>
            <label className="label" htmlFor={`${uid}-np`}>Mật khẩu mới cho ví <Req /></label>
            <input id={`${uid}-np`} type="password" className="input" value={pass} autoComplete="new-password"
              onChange={(e) => setPass(e.target.value)} required />
          </div>
          {err && <Alert tone="bad">{err}</Alert>}
          <button className="btn-primary" disabled={busy}>{busy ? retrying ?? "Đang khôi phục…" : "Khôi phục ví"}</button>
        </form>
      )}
    </div>
  );
}


/**
 * Đăng nhập trên thiết bị mới bằng 12 từ.
 *
 * Khoá được sinh lại từ chính cụm từ; địa chỉ thì hỏi chuỗi (ví có thể đã đổi khoá). Sau đó hỏi máy chủ
 * xem địa chỉ này đã ghi danh chưa: nếu rồi thì lấy luôn vai trò và tên cũ,
 * người dùng không phải nhớ và cũng không thể khai sai.
 */
function PhrasePanel({ onDone }: { onDone: (w: UnlockedWallet) => Promise<void> }) {
  const [phrase, setPhrase] = useState("");
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  // Tuyến công khai không trả tên hiển thị (P-05) — chỉ vai trò và DID.
  const [found, setFound] = useState<Entity | null>(null);
  const [checked, setChecked] = useState(false);
  // Tài khoản mà chuỗi trả lời cho khoá này; ví đã đổi khoá thì địa chỉ không suy ra từ 12 từ.
  const [account, setAccount] = useState<KeyAccount>();
  const [busy, setBusy] = useState(false);
  const retrying = useBusyRetry();
  const [err, setErr] = useState("");
  const uid = useId();

  const words = normalizeMnemonic(phrase).split(" ").filter(Boolean);
  const phraseOk = words.length === 12 && isValidMnemonic(phrase);
  const strength = pass ? checkPassphraseStrength(pass) : null;

  async function lookup() {
    setErr(""); setBusy(true); setChecked(false); setFound(null);
    try {
      const derived = previewFromMnemonic(phrase);
      const owner = await accountToRestore(derived.publicKeyHex);
      setAccount(owner);
      const address = owner?.address ?? derived.address;
      // 404 ⇒ null: chưa ghi danh, bước khôi phục sẽ đăng ký tài khoản mới. Lỗi khác thì báo.
      setFound(await lookupEntity(address));
      setChecked(true);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <Alert tone="info" title="Không cần chép tệp, không cần máy chủ giữ tài khoản">
        Khoá riêng được <strong>sinh lại</strong> từ chính 12 từ của bạn. Máy chủ chỉ lưu phần
        công khai (địa chỉ, DID, vai trò) như một cuốn danh bạ. Không có mật khẩu hay khoá
        riêng nào được lưu ở đó.
      </Alert>

      <div>
        <label className="label" htmlFor={`${uid}-phrase`}>Cụm từ khôi phục (12 từ, cách nhau bởi dấu cách) <Req /></label>
        <textarea
          id={`${uid}-phrase`}
          className="input min-h-[90px]"
          value={phrase}
          spellCheck={false}
          autoComplete="off"
          placeholder="ví dụ: effort avocado clap ..."
          onChange={(e) => { setPhrase(e.target.value); setChecked(false); setFound(null); }}
        />
        <p className={`mt-1.5 text-sm ${phraseOk ? "text-ink" : words.length ? "text-son" : "text-muted"}`}>
          {words.length === 0
            ? "Nhập đủ 12 từ"
            : phraseOk
              ? "Cụm từ hợp lệ"
              : `Đã nhập ${words.length}/12 từ${words.length === 12 ? ", nhưng mã kiểm tra không khớp, xem lại chính tả" : ""}`}
        </p>
      </div>

      {!checked ? (
        <button className="btn-primary" disabled={!phraseOk || busy} onClick={lookup}>
          {busy ? "Đang kiểm tra…" : "Kiểm tra cụm từ"}
        </button>
      ) : (
        <>
          {found ? (
            <Alert tone="ok" title="Tìm thấy tài khoản đã ghi danh">
              Địa chỉ <Mono value={found.address} /> ({roleLabel(found.role)})
            </Alert>
          ) : (
            <Alert tone="info" title="Cụm từ hợp lệ, địa chỉ này chưa có tài khoản trên máy chủ">
              Khi bạn khôi phục, hệ thống sẽ đăng ký tài khoản cho địa chỉ này rồi đăng nhập.
            </Alert>
          )}

          <form
            className="space-y-4"
            onSubmit={async (e) => {
              e.preventDefault();
              setErr("");
              if (pass !== pass2) { setErr("Hai ô mật khẩu không khớp"); return; }
              setBusy(true);
              try {
                const w = await restoreFromMnemonic(
                  phrase, pass,
                  found?.label || defaultLabel(account?.address ?? previewFromMnemonic(phrase).address),
                  found?.did,
                  account,
                );
                // Khôi phục được bằng 12 từ nghĩa là người dùng đang giữ chúng (P4.3).
                markBackup(w.address, "mnemonicAt");
                markBackup(w.address, "checkedAt");
                // Chưa ghi danh thì đăng ký (holder) rồi mới đăng nhập.
                if (!found) await ensureRegistered(w);
                await onDone(w);
              } catch (e2) {
                setErr((e2 as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            <p className="text-sm text-muted">
              Đặt mật khẩu mới để mã hoá ví trên <strong>thiết bị này</strong>. Mật khẩu là
              cục bộ cho từng máy, không cần trùng với máy cũ.
            </p>
            <div className="grid sm:grid-cols-2 gap-3">
              <div>
                <label className="label" htmlFor={`${uid}-rp1`}>Mật khẩu cho máy này <Req /></label>
                <input id={`${uid}-rp1`} type="password" className="input" value={pass}
                  autoComplete="new-password" onChange={(e) => setPass(e.target.value)} required />
                <StrengthNote strength={strength} />
              </div>
              <div>
                <label className="label" htmlFor={`${uid}-rp2`}>Nhập lại mật khẩu <Req /></label>
                <input id={`${uid}-rp2`} type="password" className="input" value={pass2}
                  autoComplete="new-password" onChange={(e) => setPass2(e.target.value)} required />
              </div>
            </div>
            {err && <Alert tone="bad">{err}</Alert>}
            <div className="flex flex-wrap gap-3">
              <button type="button" className="btn-secondary" onClick={() => { setChecked(false); setFound(null); }}>
                Nhập lại cụm từ
              </button>
              <button className="btn-primary" disabled={busy || !strength?.ok}>
                {busy ? retrying ?? "Đang khôi phục…" : "Khôi phục và đăng nhập"}
              </button>
            </div>
          </form>
        </>
      )}

      {err && !checked && <Alert tone="bad">{err}</Alert>}
    </div>
  );
}
